//! Wrong-key detection for freshly decrypted samples.

mod av1;
mod av1_tables;
mod h264_cabac;
mod h264_cabac_tables;
mod hevc;
mod vp9;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn ffmpeg_raw_format(cfg: &crate::CodecConfig) -> Option<(&'static str, u8)> {
    match cfg {
        crate::CodecConfig::Avc { config, .. } => {
            Some(("h264", config.config.length_size_minus_one + 1))
        }
        crate::CodecConfig::Hevc { config, .. } => {
            Some(("hevc", config.config.length_size_minus_one + 1))
        }
        crate::CodecConfig::Vvc { config, .. } => {
            Some(("vvc", config.config.length_size_minus_one + 1))
        }
        crate::CodecConfig::Av1 { .. } => Some(("obu", 0)),
        _ => None,
    }
}

fn append_sample_as_annexb(out: &mut Vec<u8>, sample: &[u8], length_size: u8) {
    let length_size = length_size as usize;
    let mut p = 0usize;
    while p + length_size <= sample.len() {
        let mut nal_len = 0usize;
        for b in &sample[p..p + length_size] {
            nal_len = (nal_len << 8) | *b as usize;
        }
        p += length_size;
        if nal_len == 0 || p + nal_len > sample.len() {
            break;
        }
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&sample[p..p + nal_len]);
        p += nal_len;
    }
}

fn parameter_sets_elementary(cfg: &crate::CodecConfig) -> Vec<u8> {
    let mut out = Vec::new();
    match cfg {
        crate::CodecConfig::Avc { config, .. } => {
            for sps in &config.config.sps {
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(&sps.0);
            }
            for pps in &config.config.pps {
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(&pps.0);
            }
        }
        crate::CodecConfig::Hevc { config, .. } => {
            for array in &config.config.arrays {
                for nalu in &array.nalus {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(&nalu.0);
                }
            }
        }
        crate::CodecConfig::Vvc { config, .. } => {
            for array in &config.config.arrays {
                for nalu in &array.nalus {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(nalu);
                }
            }
        }
        crate::CodecConfig::Av1 { config, .. } => {
            out.extend_from_slice(&[0x12, 0x00]); // temporal delimiter OBU
            out.extend_from_slice(&config.config_obus);
        }
        _ => {}
    }
    out
}

/// Run `ffmpeg -v error <args>` over `input` piped on stdin; any stderr line is a failure.
/// `Ok(None)` when ffmpeg cannot be run at all (the check is best-effort).
fn run_ffmpeg_on_stdin(
    args: &[&str],
    input: Vec<u8>,
    ffmpeg_path: Option<&Path>,
) -> Result<Option<()>, String> {
    let ffmpeg_bin: std::path::PathBuf = match ffmpeg_path {
        Some(p) => p.to_path_buf(),
        None => std::path::PathBuf::from("ffmpeg"),
    };

    let mut child = match Command::new(&ffmpeg_bin)
        .args(["-v", "error", "-threads", "1"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(None),
    };

    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => return Ok(None),
    };
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(_) => {
            let _ = writer.join();
            return Ok(None);
        }
    };
    let _ = writer.join();

    let stderr = String::from_utf8_lossy(&output.stderr);
    match stderr.lines().find(|l| !l.trim().is_empty()) {
        Some(line) => Err(line.to_string()),
        None => Ok(Some(())),
    }
}

/// ALAC frame header sanity check (Apple open-source `ALACDecoder::Decode` spec):
/// Every ALAC audio frame opens with a 3-bit element tag (`0` = SCE mono, `1` = CPE stereo,
/// `0..=3` for multichannel), a 4-bit `element_instance_tag` (0 for mono/stereo), and 12
/// reserved zero bits (`unused` header bits MUST be 0). Random wrong-key ciphertext fails
/// with probability `1 - 2^-19` per frame.
fn check_alac_header(channel_count: u16, samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut checked = false;
    for (i, s) in samples.iter().enumerate() {
        if s.is_empty() {
            continue;
        }
        checked = true;
        if s.len() < 3 {
            return Err(format!("ALAC sample {i}: too short ({} bytes)", s.len()));
        }
        let tag = s[0] >> 5;
        let valid_tag = match channel_count {
            1 => tag == 0,
            2 => tag == 1,
            _ => tag <= 3,
        };
        if !valid_tag {
            return Err(format!(
                "ALAC sample {i}: unexpected element tag {tag} for {channel_count}ch"
            ));
        }
        let inst = (s[0] >> 1) & 0x0f;
        if channel_count <= 2 && inst != 0 {
            return Err(format!(
                "ALAC sample {i}: non-zero element_instance_tag {inst} for {channel_count}ch"
            ));
        }
        let unused = (((s[0] & 1) as u16) << 11) | ((s[1] as u16) << 3) | ((s[2] >> 5) as u16);
        if unused != 0 {
            return Err(format!(
                "ALAC sample {i}: non-zero reserved header bits (0x{unused:03x})"
            ));
        }
    }
    Ok(checked.then_some(()))
}

/// Every (E-)AC-3 sample is one or more syncframes, so it starts with 0x0B77.
fn check_ac3_syncword(samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut checked = false;
    for s in samples.iter().filter(|s| !s.is_empty()) {
        checked = true;
        if s.len() < 2 || s[0] != 0x0B || s[1] != 0x77 {
            let b1 = s.get(1).copied().unwrap_or(0);
            return Err(format!(
                "(E-)AC-3 sample does not start with the 0x0B77 syncword (starts {:02x}{:02x})",
                s[0], b1
            ));
        }
    }
    Ok(checked.then_some(()))
}

/// Opus packet duration in 48 kHz ticks from its TOC byte (RFC 6716 §3.1/§3.2), or None if malformed.
fn opus_packet_duration(p: &[u8]) -> Option<u32> {
    let toc = *p.first()?;
    let cfg = toc >> 3;
    let fs: u32 = match cfg {
        0..=11 => [480, 960, 1920, 2880][(cfg % 4) as usize],
        12..=15 => [480, 960][(cfg % 2) as usize],
        _ => [120, 240, 480, 960][(cfg % 4) as usize],
    };
    let n = match toc & 3 {
        0 => 1,
        1 => {
            if !(p.len() - 1).is_multiple_of(2) {
                return None;
            }
            2
        }
        2 => {
            let b = *p.get(1)? as usize;
            let (l, hdr) = if b < 252 {
                (b, 2)
            } else {
                (b + 4 * (*p.get(2)? as usize), 3)
            };
            if hdr + l > p.len() {
                return None;
            }
            2
        }
        _ => {
            let m = (*p.get(1)? & 0x3F) as u32;
            if m == 0 {
                return None;
            }
            m
        }
    };
    let d = fs * n;
    (d <= 5760).then_some(d)
}

fn check_opus_toc(
    samples: &[&[u8]],
    durations: &[u32],
    last_is_frag_end: bool,
) -> Result<Option<()>, String> {
    if samples.is_empty() {
        return Ok(None);
    }
    let last = samples.len() - 1;
    let mut checked = false;
    for (i, s) in samples.iter().enumerate() {
        if s.is_empty() {
            continue;
        }
        checked = true;
        let Some(toc_dur) = opus_packet_duration(s) else {
            return Err(format!("Opus sample {i}: malformed TOC header"));
        };
        if let Some(&dur) = durations.get(i)
            && dur > 0
            && toc_dur != dur
            && !(last_is_frag_end && i == last && toc_dur > dur)
        {
            return Err(format!(
                "Opus sample {i}: TOC duration {toc_dur} != trun sample duration {dur}"
            ));
        }
    }
    Ok(checked.then_some(()))
}

fn flac_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x8005;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn check_flac_crc(samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut checked = false;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        checked = true;
        if p.len() < 8 {
            return Err(format!("FLAC sample {i}: too short ({} bytes)", p.len()));
        }
        if p[0] != 0xFF || (p[1] & 0xFE) != 0xF8 {
            return Err(format!(
                "FLAC sample {i}: bad sync {:02x}{:02x}",
                p[0], p[1]
            ));
        }
        let want = u16::from_be_bytes([p[p.len() - 2], p[p.len() - 1]]);
        let got = flac_crc16(&p[..p.len() - 2]);
        if got != want {
            return Err(format!("FLAC sample {i}: CRC-16 mismatch"));
        }
    }
    Ok(checked.then_some(()))
}

fn check_dts_sync(samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut checked = false;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        checked = true;
        if p.len() < 12 {
            return Err(format!("DTS sample {i}: too short"));
        }
        let sync = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        if sync == 0x7FFE_8001 {
            let fsize = ((((p[5] & 0x03) as usize) << 12)
                | ((p[6] as usize) << 4)
                | ((p[7] >> 4) as usize))
                + 1;
            if fsize < 96 || fsize > p.len() {
                return Err(format!(
                    "DTS sample {i}: core FSIZE {fsize} out of bounds for len {}",
                    p.len()
                ));
            }
        } else if sync != 0x6458_2025 {
            return Err(format!("DTS sample {i}: bad sync {sync:08x}"));
        }
    }
    Ok(checked.then_some(()))
}

fn check_truehd_hdr(samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut checked = false;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        checked = true;
        if p.len() < 8 {
            return Err(format!("TrueHD sample {i}: too short"));
        }
        let words = (u16::from_be_bytes([p[0], p[1]]) & 0x0FFF) as usize;
        if words * 2 != p.len() {
            return Err(format!(
                "TrueHD sample {i}: access_unit_length {} != sample len {}",
                words * 2,
                p.len()
            ));
        }
    }
    Ok(checked.then_some(()))
}

fn check_mp3_hdr(samples: &[&[u8]]) -> Result<Option<()>, String> {
    const BR_V1_L3: [u32; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const BR_V2_L3: [u32; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    const SR_V1: [u32; 4] = [44100, 48000, 32000, 0];
    const SR_V2: [u32; 4] = [22050, 24000, 16000, 0];
    const SR_V25: [u32; 4] = [11025, 12000, 8000, 0];

    let mut checked = false;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        checked = true;
        if p.len() < 4 || p[0] != 0xFF || (p[1] & 0xE0) != 0xE0 {
            return Err(format!("MPEG audio sample {i}: bad syncword"));
        }
        let ver = (p[1] >> 3) & 3;
        let layer = (p[1] >> 1) & 3;
        let br_idx = (p[2] >> 4) as usize;
        let sr_idx = ((p[2] >> 2) & 3) as usize;
        let pad = ((p[2] >> 1) & 1) as usize;
        if ver == 1 || layer == 0 || br_idx == 0 || br_idx == 15 || sr_idx == 3 {
            return Err(format!("MPEG audio sample {i}: invalid header"));
        }
        if layer == 1 {
            let br = if ver == 3 {
                BR_V1_L3[br_idx]
            } else {
                BR_V2_L3[br_idx]
            } * 1000;
            let sr = match ver {
                3 => SR_V1[sr_idx],
                2 => SR_V2[sr_idx],
                _ => SR_V25[sr_idx],
            };
            let coeff = if ver == 3 { 144 } else { 72 };
            let frame_len = (coeff * br as usize) / sr as usize + pad;
            if frame_len != p.len() {
                return Err(format!(
                    "MP3 sample {i}: frame length {frame_len} != sample len {}",
                    p.len()
                ));
            }
        }
    }
    Ok(checked.then_some(()))
}

fn check_ac4_toc(samples: &[&[u8]]) -> Result<Option<()>, String> {
    let mut prev_seq: Option<u16> = None;
    let mut prev_ver: Option<u8> = None;
    let mut count = 0usize;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        if p.len() < 2 {
            return Err(format!("AC-4 sample {i}: too short"));
        }
        let ver = p[0] >> 6;
        if ver > 2 {
            return Err(format!("AC-4 sample {i}: reserved bitstream_version {ver}"));
        }
        let seq = (((p[0] & 0x3F) as u16) << 4) | ((p[1] >> 4) as u16);
        if let Some(v) = prev_ver
            && ver != v
        {
            return Err(format!(
                "AC-4 sample {i}: bitstream_version changed {v} -> {ver}"
            ));
        }
        if let Some(s) = prev_seq
            && seq != (s + 1) & 0x3FF
        {
            return Err(format!(
                "AC-4 sample {i}: sequence_counter jump {s} -> {seq}"
            ));
        }
        prev_ver = Some(ver);
        prev_seq = Some(seq);
        count += 1;
    }
    // Need at least 2 samples to prove sequence_counter continuity; a 1-sample check is too weak.
    Ok((count >= 2).then_some(()))
}

fn check_mpegh_mhas(samples: &[&[u8]]) -> Result<Option<()>, String> {
    fn read_escaped(d: &[u8], bit: &mut usize, n1: usize, n2: usize, n3: usize) -> Option<u32> {
        let mut u = |n: usize| -> Option<u32> {
            let mut v = 0u32;
            for _ in 0..n {
                let b = *d.get(*bit >> 3)?;
                v = (v << 1) | ((b >> (7 - (*bit & 7))) & 1) as u32;
                *bit += 1;
            }
            Some(v)
        };
        let esc1 = (1u32 << n1) - 1;
        let v1 = u(n1)?;
        if v1 < esc1 {
            return Some(v1);
        }
        let esc2 = (1u32 << n2) - 1;
        let v2 = u(n2)?;
        if v2 < esc2 {
            return Some(v1 + v2);
        }
        let v3 = u(n3)?;
        Some(v1 + v2 + v3)
    }

    let mut checked = false;
    for (i, p) in samples.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        checked = true;
        if p.len() < 3 {
            return Err(format!("MPEG-H sample {i}: too short"));
        }
        let mut bit = 0usize;
        let mut packets = 0usize;
        while bit < p.len() * 8 {
            let ptype = read_escaped(p, &mut bit, 3, 8, 8)
                .ok_or_else(|| format!("MPEG-H sample {i}: truncated MHAS packet type"))?;
            let _label = read_escaped(p, &mut bit, 2, 8, 32)
                .ok_or_else(|| format!("MPEG-H sample {i}: truncated MHAS packet label"))?;
            let plen = read_escaped(p, &mut bit, 11, 24, 24)
                .ok_or_else(|| format!("MPEG-H sample {i}: truncated MHAS packet length"))?
                as usize;
            if ptype > 24 {
                return Err(format!("MPEG-H sample {i}: invalid MHAS type {ptype}"));
            }
            if !bit.is_multiple_of(8) {
                return Err(format!("MPEG-H sample {i}: unaligned MHAS payload"));
            }
            let start = bit >> 3;
            let end = start
                .checked_add(plen)
                .ok_or_else(|| format!("MPEG-H sample {i}: MHAS length overflow"))?;
            if end > p.len() {
                return Err(format!(
                    "MPEG-H sample {i}: MHAS payload {end} exceeds sample len {}",
                    p.len()
                ));
            }
            if ptype == 6 && (plen != 1 || p[start] != 0xA5) {
                return Err(format!("MPEG-H sample {i}: bad PACTYP_SYNC byte"));
            }
            bit = end * 8;
            packets += 1;
        }
        if packets == 0 {
            return Err(format!("MPEG-H sample {i}: empty MHAS stream"));
        }
    }
    Ok(checked.then_some(()))
}

/// `(profile - 1, sampling_frequency_index, channel_configuration)` for an ADTS header, from the
/// AudioSpecificConfig. Supports explicit SBR (AOT 5) and PS (AOT 29) by extracting the core AOT.
fn adts_params(esds: &crate::mp4esds::EsdsBox) -> Option<(u8, u8, u8)> {
    let dsi = esds
        .es_descriptor
        .decoder_config
        .as_ref()?
        .decoder_specific_info
        .as_ref()?;
    let data = &dsi.data;
    let mut pos = 0usize;
    let mut next = |bits: u32| {
        let v = super::read_bits(data, pos, bits);
        pos += bits as usize;
        v
    };
    let aot = next(5)?;
    let sfi = next(4)?;
    let chan = next(4)?;
    if aot == 31 || sfi == 15 || chan == 0 || chan > 7 {
        return None;
    }
    let core_aot = if aot == 5 || aot == 29 {
        next(4)?; // extension sampling frequency index
        next(5)?
    } else {
        aot
    };
    if !(1..=4).contains(&core_aot) {
        return None;
    }
    Some(((core_aot - 1) as u8, sfi as u8, chan as u8))
}

fn adts_wrap(out: &mut Vec<u8>, sample: &[u8], (profile, sfi, chan): (u8, u8, u8)) -> bool {
    let frame_len = sample.len() + 7;
    if sample.is_empty() || frame_len > 0x1FFF {
        return false;
    }
    out.extend_from_slice(&[
        0xFF,
        0xF1,
        (profile << 6) | (sfi << 2) | (chan >> 2),
        ((chan & 3) << 6) | (frame_len >> 11) as u8,
        (frame_len >> 3) as u8,
        (((frame_len & 7) as u8) << 5) | 0x1F,
        0xFC,
    ]);
    out.extend_from_slice(sample);
    true
}

/// Decode AAC / HE-AAC samples in-process with `symphonia-codec-aac`.
/// For HE-AAC (explicit SBR/PS, AOT 5/29), passes the backwards-compatible 2-byte AAC-LC core
/// AudioSpecificConfig so symphonia validates the core bitstream cleanly (~110 µs vs ~30 ms ffmpeg).
fn check_aac_symphonia(
    esds: &crate::mp4esds::EsdsBox,
    sample_rate: u32,
    samples: &[&[u8]],
) -> Result<Option<()>, String> {
    use symphonia_core::codecs::audio::well_known::CODEC_ID_AAC;
    use symphonia_core::codecs::audio::{AudioCodecParameters, AudioDecoder, AudioDecoderOptions};

    let Some(dsi) = esds
        .es_descriptor
        .decoder_config
        .as_ref()
        .and_then(|dc| dc.decoder_specific_info.as_ref())
    else {
        return Ok(None);
    };
    if dsi.data.is_empty() {
        return Ok(None);
    }
    let asc: Vec<u8> = if let Some((prof, sfi, ch)) = adts_params(esds) {
        let ot = prof + 1;
        vec![(ot << 3) | (sfi >> 1), ((sfi & 1) << 7) | (ch << 3)]
    } else {
        dsi.data.clone()
    };

    let mut prm = AudioCodecParameters::new();
    prm.for_codec(CODEC_ID_AAC)
        .with_extra_data(asc.into_boxed_slice());
    if sample_rate > 0 {
        prm.with_sample_rate(sample_rate);
    }
    let mut decoder =
        match symphonia_codec_aac::AacDecoder::try_new(&prm, &AudioDecoderOptions::default()) {
            Ok(d) => d,
            Err(_) => return Ok(None), // Unsupported ASC profile -> fall back to ffmpeg
        };

    let mut checked = 0usize;
    let mut unsupported = 0usize;
    for (i, s) in samples.iter().enumerate() {
        if s.is_empty() {
            continue;
        }
        checked += 1;
        let pkt = symphonia_core::packet::PacketRef::new(
            0,
            symphonia_core::units::Timestamp::new(i as i64 * 1024),
            symphonia_core::units::Duration::new(1024),
            s,
        );
        match decoder.decode_ref(&pkt) {
            Ok(_) => {}
            Err(symphonia_core::errors::Error::Unsupported(_)) => unsupported += 1,
            Err(e) => return Err(format!("AAC sample {i}: {e}")),
        }
    }
    // A stream that really uses CCE / in-band PCE hits them in every frame (leave it to
    // ffmpeg); a wrong key hits them only in some frames.
    match (checked, unsupported) {
        (0, _) => Ok(None),
        (c, u) if u == c => Ok(None),
        (_, 0) => Ok(Some(())),
        (c, u) => Err(format!(
            "AAC: {u} of {c} frames hit an unsupported element (CCE/PCE), the others did not"
        )),
    }
}

/// Reject AAC frames that do not open with a channel element. Needs neither symphonia nor
/// ffmpeg, so it also covers what symphonia cannot decode (more than two channels): a random
/// frame passes about three times in ten, all 16 probed frames about once in 10^8. It only
/// ever rejects; passing it proves nothing on its own. Skipped when channel configuration 0
/// puts the layout in a PCE, which may then open the frames.
fn check_aac_first_elements(
    esds: &crate::mp4esds::EsdsBox,
    samples: &[&[u8]],
) -> Result<(), String> {
    if adts_params(esds).is_none_or(|(_, _, ch)| ch == 0) {
        return Ok(());
    }
    for (i, s) in samples.iter().enumerate() {
        if !s.is_empty() && !aac_starts_with_channel_element(s) {
            return Err(format!(
                "AAC sample {i}: raw_data_block does not start with a channel element"
            ));
        }
    }
    Ok(())
}

/// Whether an AAC `raw_data_block` opens with a channel element (SCE or CPE), after any
/// leading DSE/FIL whose declared length fits in the frame. symphonia stops at the first
/// ID_END wherever it falls, so a wrong-key frame that "ends" after a few bits decodes cleanly
/// about two times in three; real encoders always put a channel element first (HE-AAC's SBR
/// and PS data ride in a FIL after it).
fn aac_starts_with_channel_element(frame: &[u8]) -> bool {
    let total = frame.len() * 8;
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: u32| -> Option<u32> {
        let v = super::read_bits(frame, *pos, n)?;
        *pos += n as usize;
        Some(v)
    };
    loop {
        let Some(id) = take(&mut pos, 3) else {
            return false;
        };
        let bytes = match id {
            0 | 1 => return true, // ID_SCE / ID_CPE
            4 => {
                // ID_DSE: element_instance_tag(4) data_byte_align_flag(1) count(8) [esc(8)]
                let (Some(_tag), Some(align), Some(mut count)) =
                    (take(&mut pos, 4), take(&mut pos, 1), take(&mut pos, 8))
                else {
                    return false;
                };
                if count == 255 {
                    let Some(esc) = take(&mut pos, 8) else {
                        return false;
                    };
                    count += esc;
                }
                if align == 1 {
                    pos = pos.next_multiple_of(8);
                }
                count as usize
            }
            6 => {
                // ID_FIL: count(4) [esc_count(8): count = 15 + esc - 1]
                let Some(mut count) = take(&mut pos, 4) else {
                    return false;
                };
                if count == 15 {
                    let Some(esc) = take(&mut pos, 8) else {
                        return false;
                    };
                    count = count + esc - 1;
                }
                count as usize
            }
            _ => return false, // END first, CCE, LFE first, PCE: not what an encoder writes
        };
        pos += bytes * 8;
        if pos > total {
            return false;
        }
    }
}

/// ffmpeg fallback for AAC profiles symphonia cannot decode.
fn check_aac_ffmpeg(
    esds: &crate::mp4esds::EsdsBox,
    samples: &[&[u8]],
    ffmpeg_path: Option<&Path>,
) -> Result<Option<()>, String> {
    let Some(params) = adts_params(esds) else {
        return Ok(None);
    };
    let mut adts = Vec::new();
    let mut wrapped = 0usize;
    for s in samples {
        if adts_wrap(&mut adts, s, params) {
            wrapped += 1;
        }
    }
    if wrapped == 0 {
        return Ok(None);
    }
    run_ffmpeg_on_stdin(
        &["-f", "aac", "-i", "-", "-f", "null", "-"],
        adts,
        ffmpeg_path,
    )
}

fn check_avc_native(
    config: &crate::avc_config::AVCConfigurationBox,
    sample: &[u8],
) -> Result<Option<()>, String> {
    let sps: Vec<&[u8]> = config.config.sps.iter().map(|n| n.0.as_slice()).collect();
    let pps: Vec<&[u8]> = config.config.pps.iter().map(|n| n.0.as_slice()).collect();
    let length_size = (config.config.length_size_minus_one + 1) as usize;
    let mut checker = h264_cabac::Checker::new(&sps, &pps);
    checker.row_only = true;
    match checker.check_sample(sample, length_size) {
        h264_cabac::Verdict::Valid { .. } => Ok(Some(())),
        h264_cabac::Verdict::Invalid { reason, mb } => {
            Err(format!("H.264 CABAC check failed: {reason} @mb{mb}"))
        }
        h264_cabac::Verdict::Unsupported(_) => Ok(None),
    }
}

fn check_hevc_native(
    config: &crate::hevc_config::HEVCConfigurationBox,
    sample: &[u8],
) -> Result<Option<()>, String> {
    let length_size = (config.config.length_size_minus_one + 1) as usize;
    if length_size == 0 || length_size > 4 || sample.is_empty() {
        return Ok(None);
    }
    let mut params: Vec<&[u8]> = Vec::new();
    for array in &config.config.arrays {
        for nalu in &array.nalus {
            params.push(&nalu.0);
        }
    }
    let checker = hevc::Checker::new(&params);
    match checker.check_sample(sample, length_size) {
        hevc::Verdict::Valid { .. } => Ok(Some(())),
        hevc::Verdict::Invalid { reason, ctb } => {
            Err(format!("HEVC CABAC check failed: {reason} @ctb{ctb}"))
        }
        hevc::Verdict::Unsupported(_) => Ok(None),
    }
}

fn check_av1_native(
    config: &crate::av1::Av1ConfigurationBox,
    sample: &[u8],
) -> Result<Option<()>, String> {
    if sample.is_empty() {
        return Ok(None);
    }
    match av1::check_av1_keyframe(&config.config_obus, sample) {
        av1::Verdict::Valid { .. } => Ok(Some(())),
        av1::Verdict::Invalid { reason, tile } => {
            Err(format!("AV1 keyframe check failed: {reason} @tile{tile}"))
        }
        av1::Verdict::Unsupported(_) => Ok(None),
    }
}

/// How many consecutive encrypted samples `check_samples` wants for this codec.
pub(crate) fn wanted_samples(cfg: &crate::CodecConfig) -> usize {
    match cfg {
        crate::CodecConfig::Ac3 { .. }
        | crate::CodecConfig::Eac3 { .. }
        | crate::CodecConfig::Eac3Joc { .. } => 4,
        // AAC: each wrong-key frame still decodes cleanly now and then, so look at more.
        crate::CodecConfig::Aac { .. } => 16,
        crate::CodecConfig::Opus { .. }
        | crate::CodecConfig::Flac { .. }
        | crate::CodecConfig::Alac { .. }
        | crate::CodecConfig::Apac { .. }
        | crate::CodecConfig::Dts { .. }
        | crate::CodecConfig::DtsX { .. }
        | crate::CodecConfig::TrueHd { .. }
        | crate::CodecConfig::MpegAudio { .. }
        | crate::CodecConfig::Ac4 { .. }
        | crate::CodecConfig::MpegH { .. } => 8,
        crate::CodecConfig::Avc { .. }
        | crate::CodecConfig::Hevc { .. }
        | crate::CodecConfig::Vp9 { .. }
        | crate::CodecConfig::Av1 { .. }
        | crate::CodecConfig::Vvc { .. } => 1,
        _ => 1,
    }
}

pub(crate) fn check_first_sample(
    cfg: &crate::CodecConfig,
    first_sample: &[u8],
    ffmpeg_path: Option<&Path>,
) -> Result<Option<()>, String> {
    check_samples_with_durations(cfg, &[first_sample], &[], false, ffmpeg_path)
}

/// Wrong-key check on freshly decrypted samples, with optional per-sample `trun` durations
/// (used by Opus TOC verification).
pub(crate) fn check_samples_with_durations(
    cfg: &crate::CodecConfig,
    samples: &[&[u8]],
    durations: &[u32],
    last_is_frag_end: bool,
    ffmpeg_path: Option<&Path>,
) -> Result<Option<()>, String> {
    check_samples_sourced(cfg, samples, durations, last_is_frag_end, ffmpeg_path)
        .map(|ok| ok.map(|_| ()))
}

/// Which check accepted a sample: the native bitstream walkers are trusted on their own, an
/// ffmpeg decode is not (it misses some wrong keys), so key selection treats them differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckSource {
    Native,
    Ffmpeg,
}

/// [`check_samples_with_durations`], also reporting which check accepted the samples.
pub(crate) fn check_samples_sourced(
    cfg: &crate::CodecConfig,
    samples: &[&[u8]],
    durations: &[u32],
    last_is_frag_end: bool,
    ffmpeg_path: Option<&Path>,
) -> Result<Option<CheckSource>, String> {
    let native = |r: Result<Option<()>, String>| r.map(|ok| ok.map(|()| CheckSource::Native));
    if samples.is_empty() {
        return Ok(None);
    }
    match cfg {
        crate::CodecConfig::Ac3 { .. }
        | crate::CodecConfig::Eac3 { .. }
        | crate::CodecConfig::Eac3Joc { .. } => return native(check_ac3_syncword(samples)),
        crate::CodecConfig::Aac {
            esds, sample_rate, ..
        } => {
            check_aac_first_elements(esds, samples)?;
            if let Some(()) = check_aac_symphonia(esds, *sample_rate, samples)? {
                return Ok(Some(CheckSource::Native));
            }
            return check_aac_ffmpeg(esds, samples, ffmpeg_path)
                .map(|ok| ok.map(|()| CheckSource::Ffmpeg));
        }
        crate::CodecConfig::Opus { .. } => {
            return native(check_opus_toc(samples, durations, last_is_frag_end));
        }
        crate::CodecConfig::Flac { .. } => return native(check_flac_crc(samples)),
        crate::CodecConfig::Alac { channel_count, .. } => {
            return native(check_alac_header(*channel_count, samples));
        }
        crate::CodecConfig::Dts { .. } | crate::CodecConfig::DtsX { .. } => {
            return native(check_dts_sync(samples));
        }
        crate::CodecConfig::TrueHd { .. } => return native(check_truehd_hdr(samples)),
        crate::CodecConfig::MpegAudio { .. } => return native(check_mp3_hdr(samples)),
        crate::CodecConfig::Ac4 { .. } => return native(check_ac4_toc(samples)),
        crate::CodecConfig::MpegH { config, .. } => {
            // Only apply MHAS framing check when mhaC carries no out-of-band mpegh3daConfig
            // (mhm1/mhm2); mha1/mha2 carries raw mpegh3daFrame without MHAS headers.
            if config.mpegh3da_config.is_empty() {
                return native(check_mpegh_mhas(samples));
            }
            return Ok(None);
        }
        crate::CodecConfig::Vp9 { .. } => {
            let first = samples[0];
            if first.is_empty() {
                return Ok(None);
            }
            return vp9::check_vp9_keyframe(first)
                .map(|()| Some(CheckSource::Native))
                .map_err(|e| format!("VP9 keyframe check failed: {e}"));
        }
        crate::CodecConfig::Avc { config, .. } => {
            if let Some(()) = check_avc_native(config, samples[0])? {
                return Ok(Some(CheckSource::Native));
            }
            // Unsupported profile (CAVLC, MBAFF, PAFF, 4:2:2, FMO) -> fall through to ffmpeg.
        }
        crate::CodecConfig::Hevc { config, .. } => {
            if let Some(()) = check_hevc_native(config, samples[0])? {
                return Ok(Some(CheckSource::Native));
            }
            // Unsupported profile (SCC / separate_colour_plane / non-I slice) -> fall through to ffmpeg.
        }
        crate::CodecConfig::Av1 { config, .. } => {
            if let Some(()) = check_av1_native(config, samples[0])? {
                return Ok(Some(CheckSource::Native));
            }
            // Unsupported profile (allow_intrabc) -> fall through to ffmpeg.
        }
        _ => {}
    }

    let Some((ffmpeg_fmt, length_size)) = ffmpeg_raw_format(cfg) else {
        return Ok(None);
    };
    let mut elementary = parameter_sets_elementary(cfg);
    let params_len = elementary.len();
    for sample in samples {
        if length_size == 0 {
            elementary.extend_from_slice(sample);
        } else {
            append_sample_as_annexb(&mut elementary, sample, length_size);
        }
    }
    if elementary.len() == params_len {
        return Ok(None);
    }
    run_ffmpeg_on_stdin(
        &["-f", ffmpeg_fmt, "-i", "-", "-f", "null", "-"],
        elementary,
        ffmpeg_path,
    )
    .map(|ok| ok.map(|()| CheckSource::Ffmpeg))
}

fn check_vp8_keyframe(sample: &[u8]) -> Result<Option<()>, String> {
    if sample.len() < 10 {
        return Err(format!("VP8 frame too short ({} bytes)", sample.len()));
    }
    // RFC 6386 §9.1: bit 0 == 0 marks a keyframe; bytes 3..6 are the 24-bit start code 9D 01 2A.
    if sample[0] & 0x01 != 0 {
        return Err("VP8 first encrypted frame is not a keyframe (frame_type != 0)".into());
    }
    if sample[3..6] != [0x9D, 0x01, 0x2A] {
        return Err(format!(
            "VP8 keyframe start code mismatch ({:02x} {:02x} {:02x}, expected 9d 01 2a)",
            sample[3], sample[4], sample[5]
        ));
    }
    let width = u16::from_le_bytes([sample[6], sample[7]]) & 0x3FFF;
    let height = u16::from_le_bytes([sample[8], sample[9]]) & 0x3FFF;
    if width == 0 || height == 0 {
        return Err(format!("VP8 keyframe has zero dimensions ({width}x{height})"));
    }
    Ok(Some(()))
}

/// Native wrong-key sanity check for freshly decrypted WebM/Matroska frames.
pub(crate) fn check_webm_samples(
    codec_id: &str,
    codec_private: &[u8],
    default_duration_ns: Option<u64>,
    frames: &[Vec<u8>],
) -> Result<Option<CheckSource>, String> {
    if frames.is_empty() {
        return Ok(None);
    }
    let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
    let native = |r: Result<Option<()>, String>| r.map(|ok| ok.map(|()| CheckSource::Native));
    match codec_id {
        "V_VP8" => native(check_vp8_keyframe(refs[0])),
        "V_VP9" => {
            if refs[0].is_empty() {
                return Ok(None);
            }
            vp9::check_vp9_keyframe(refs[0])
                .map(|()| Some(CheckSource::Native))
                .map_err(|e| format!("VP9 keyframe check failed: {e}"))
        }
        "V_AV1" => {
            if refs[0].is_empty() {
                return Ok(None);
            }
            // WebM V_AV1 CodecPrivate carries the av1C payload (4-byte header + configOBUs).
            let config_obus = if codec_private.len() >= 4 {
                &codec_private[4..]
            } else {
                &[]
            };
            match av1::check_av1_keyframe(config_obus, refs[0]) {
                av1::Verdict::Valid { .. } => Ok(Some(CheckSource::Native)),
                av1::Verdict::Invalid { reason, tile } => {
                    Err(format!("AV1 keyframe check failed: {reason} @tile{tile}"))
                }
                av1::Verdict::Unsupported(_) => Ok(None),
            }
        }
        "A_OPUS" => {
            let durations: Vec<u32> = match default_duration_ns.filter(|&ns| ns > 0) {
                Some(ns) => {
                    let ticks = ((u128::from(ns) * 48 + 500_000) / 1_000_000) as u32;
                    vec![ticks; refs.len()]
                }
                None => Vec::new(),
            };
            native(check_opus_toc(&refs, &durations, false))
        }
        "A_FLAC" => native(check_flac_crc(&refs)),
        "A_AC3" | "A_EAC3" => native(check_ac3_syncword(&refs)),
        "A_DTS" => native(check_dts_sync(&refs)),
        "A_TRUEHD" => native(check_truehd_hdr(&refs)),
        "A_MPEG/L2" | "A_MPEG/L3" => native(check_mp3_hdr(&refs)),
        _ => Ok(None),
    }
}

/// Pick up to `wanted` encrypted sample indices for probing a fragment, starting at the first
/// encrypted sync sample (falling back to the first encrypted sample if none is marked sync).
/// Returns `(indices, last_is_frag_end)`.
pub(crate) fn probe_indices(
    entries: &[crate::cenc::SampleEncryptionEntry],
    layouts: &[crate::cenc_decrypt::FragmentSampleLayout],
    wanted: usize,
) -> Option<(Vec<usize>, bool)> {
    probe_indices_by(
        entries,
        |i| layouts.get(i).is_some_and(|l| l.is_sync),
        wanted,
    )
}

/// [`probe_indices`] for any sample layout: `is_sync(i)` tells whether sample `i` is a sync sample.
pub(crate) fn probe_indices_by(
    entries: &[crate::cenc::SampleEncryptionEntry],
    is_sync: impl Fn(usize) -> bool,
    wanted: usize,
) -> Option<(Vec<usize>, bool)> {
    let first = (0..entries.len())
        .find(|&i| entries[i].is_encrypted && is_sync(i))
        .or_else(|| entries.iter().position(|e| e.is_encrypted))?;
    let indices: Vec<usize> = (first..entries.len())
        .filter(|&i| entries[i].is_encrypted)
        .take(wanted.max(1))
        .collect();
    let last_is_frag_end = *indices.last()? + 1 == entries.len();
    Some((indices, last_is_frag_end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac3_syncword_accepts_clear_and_rejects_noise() {
        let good = [0x0Bu8, 0x77, 1, 2, 3];
        let bad = [0x13u8, 0x77, 1, 2, 3];
        assert_eq!(check_ac3_syncword(&[&good, &good]), Ok(Some(())));
        assert!(check_ac3_syncword(&[&good, &bad]).is_err());
        assert_eq!(check_ac3_syncword(&[]), Ok(None));
    }

    #[test]
    fn alac_header_accepts_valid_stereo_mono_and_rejects_noise() {
        let stereo_ok = [0x20u8, 0x00, 0x04, 0x00];
        let mono_ok = [0x00u8, 0x00, 0x10, 0x00];
        let noise = [0xdeu8, 0xad, 0xbe, 0xef];
        assert_eq!(check_alac_header(2, &[&stereo_ok, &stereo_ok]), Ok(Some(())));
        assert_eq!(check_alac_header(1, &[&mono_ok]), Ok(Some(())));
        assert!(check_alac_header(2, &[&mono_ok]).is_err());
        assert!(check_alac_header(2, &[&stereo_ok, &noise]).is_err());
        assert!(check_alac_header(2, &[&[0x20u8, 0x01, 0x00]]).is_err());
        assert_eq!(check_alac_header(2, &[]), Ok(None));
    }

    #[test]
    fn adts_header_encodes_profile_rate_channels_and_length() {
        let mut out = Vec::new();
        assert!(adts_wrap(&mut out, &[0u8; 100], (1, 3, 2)));
        assert_eq!(out.len(), 107);
        assert_eq!(&out[..2], &[0xFF, 0xF1]);
        assert_eq!(out[2], (1 << 6) | (3 << 2));
        let len = ((out[3] as usize & 3) << 11) | ((out[4] as usize) << 3) | (out[5] as usize >> 5);
        assert_eq!(len, 107);
        assert_eq!(out[3] >> 6, 2, "channel configuration low bits");
    }

    #[test]
    fn adts_wrap_rejects_empty_and_oversized_samples() {
        let mut out = Vec::new();
        assert!(!adts_wrap(&mut out, &[], (1, 3, 2)));
        assert!(!adts_wrap(&mut out, &vec![0u8; 0x2000], (1, 3, 2)));
        assert!(out.is_empty());
    }

    #[test]
    fn opus_toc_matches_duration_and_allows_final_trim() {
        // config 31 (CELT FB 20 ms = 960 ticks), code 0 (1 frame) -> 0xFC.
        let pkt = [0xFCu8, 0x01, 0x02];
        assert_eq!(opus_packet_duration(&pkt), Some(960));
        assert_eq!(
            check_opus_toc(&[&pkt, &pkt], &[960, 960], true),
            Ok(Some(()))
        );
        assert_eq!(
            check_opus_toc(&[&pkt, &pkt], &[960, 312], true),
            Ok(Some(()))
        );
        assert!(check_opus_toc(&[&pkt, &pkt], &[960, 480], false).is_err());
    }

    /// Every fragment of every fixture, checked natively (no ffmpeg): the right key always
    /// passes, random wrong keys (what a wrong-key CTR/CBC decrypt amounts to) never do.
    #[test]
    fn native_checks_accept_the_right_key_and_never_a_random_one() {
        use crate::cenc_decrypt as cd;
        const KID: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        const KEY: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        // FLUX_WRONG_KEYS raises the number of random keys per fragment for a longer run.
        let wrong_keys: usize = std::env::var("FLUX_WRONG_KEYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(24);
        let no_ffmpeg = Some(Path::new("flux-test-no-ffmpeg-here"));
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut files: Vec<std::path::PathBuf> = [
            "pkg_cenc_avc_nosidx",
            "pkg_cbcs_avc",
            "pkg_cbc1_avc",
            "pkg_cens_avc",
            "b4_cenc_iv16_avc",
            "gpac_cenc_iv8_avc",
            "gpac_saiz_avc",
            "b4_cenc_hvc1",
            "pkg_cenc_hev1",
            "pkg_cbcs_hvc1",
            "gpac_cbcs_hvc1",
            "b4_cenc_aac",
            "b4_cbcs_aac",
            "pkg_cenc_ac3",
            "pkg_cbcs_eac3",
        ]
        .iter()
        .map(|f| root.join("corpus").join(format!("{f}.mp4")))
        .collect();
        let mut checkers: Vec<_> = std::fs::read_dir(root.join("checkers"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "mp4"))
            .collect();
        checkers.sort();
        files.extend(checkers);

        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_key = || {
            let mut k = [0u8; 16];
            for chunk in k.chunks_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
            k
        };
        // symphonia decodes at most two AAC channels, so these have no in-process pass: the
        // right key stays inconclusive (ffmpeg decides) and every wrong key must be rejected.
        const REJECT_ONLY: &[&str] = &["aac_mf_51_he.mp4", "aac_mf_51_lc.mp4"];
        let mut scratch = cd::DecryptScratch::default();
        let mut report = Vec::new();
        let mut misses = Vec::new();
        for file in &files {
            let name = file.file_name().unwrap().to_string_lossy().into_owned();
            let reject_only = REJECT_ONLY.contains(&name.as_str());
            let data = std::fs::read(file).unwrap();
            let mut tops = Vec::new();
            let mut pos = 0usize;
            while pos + 8 <= data.len() {
                let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                tops.push((data[pos + 4..pos + 8].to_vec(), pos, size));
                pos += size.max(8);
            }
            let (_, mo, ms) = tops.iter().find(|(t, ..)| t == b"moov").unwrap();
            let moov = &data[*mo..mo + ms];
            let tracks = cd::harvest_moov_crypto(moov).unwrap();
            let specs = cd::harvest_moov_track_specs(moov).unwrap().1;
            let trex = cd::harvest_trex_defaults(moov);
            let ids: Vec<u32> = tracks.iter().map(|t| t.track_id).collect();
            let mut dts = std::collections::BTreeMap::new();
            let (mut checked, mut skipped, mut inconclusive, mut missed) = (0usize, 0, 0, 0);
            for (_, off, size) in tops.iter().filter(|(t, ..)| t == b"moof") {
                let frags = cd::harvest_fragment(
                    *off as u64,
                    &data[*off..off + size],
                    &tracks,
                    &ids,
                    &mut dts,
                    &trex,
                    Some(&data),
                )
                .unwrap();
                for ft in frags {
                    let track = tracks.iter().find(|t| t.track_id == ft.track_id).unwrap();
                    assert_eq!(track.tenc.default_kid, KID, "{name}");
                    let cfg = &specs
                        .iter()
                        .find(|s| s.track_id == ft.track_id)
                        .unwrap()
                        .codec_config;
                    let Some((idx, last)) =
                        probe_indices(&ft.crypto, &ft.layout, wanted_samples(cfg))
                    else {
                        continue;
                    };
                    if !ft.layout[idx[0]].is_sync {
                        skipped += 1;
                        continue;
                    }
                    let durs: Vec<u32> = idx.iter().map(|&i| ft.layout[i].duration).collect();
                    let mut run = |key: &[u8; 16]| {
                        let bufs: Vec<Vec<u8>> = idx
                            .iter()
                            .map(|&i| {
                                let l = &ft.layout[i];
                                let mut b =
                                    data[l.file_offset as usize..][..l.size as usize].to_vec();
                                cd::decrypt_sample_slice(
                                    track.scheme,
                                    &track.tenc,
                                    &ft.crypto[i],
                                    key,
                                    &mut b,
                                    &mut scratch,
                                )
                                .unwrap();
                                b
                            })
                            .collect();
                        let samples: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
                        check_samples_sourced(cfg, &samples, &durs, last, no_ffmpeg)
                    };
                    let expected = if reject_only {
                        Ok(None)
                    } else {
                        Ok(Some(CheckSource::Native))
                    };
                    assert_eq!(run(&KEY), expected, "{name}: verdict on the right key");
                    checked += 1;
                    for _ in 0..wrong_keys {
                        let wrong = next_key();
                        match run(&wrong) {
                            Err(_) => {}
                            Ok(None) => inconclusive += 1,
                            Ok(Some(_)) => missed += 1,
                        }
                    }
                }
            }
            assert!(checked > 0, "{name}: no fragment was checked");
            report.push(format!(
                "{name}: {checked} fragments x {wrong_keys} wrong keys: {missed} passed, {inconclusive} \
                 inconclusive; {skipped} fragments without keyframe"
            ));
            if missed > 0 || (reject_only && inconclusive > 0) {
                misses.push(name);
            }
        }
        eprintln!(
            "{}",
            report.join(
                "
"
            )
        );
        assert!(
            misses.is_empty(),
            "random keys passed the native check on {misses:?}"
        );
    }

    /// Pack `(value, bit_count)` fields MSB first, zero-padded to a whole byte.
    fn pack_bits(fields: &[(u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bit = 0usize;
        for &(value, n) in fields {
            for k in (0..n).rev() {
                if bit.is_multiple_of(8) {
                    out.push(0);
                }
                if (value >> k) & 1 == 1 {
                    *out.last_mut().unwrap() |= 0x80 >> (bit % 8);
                }
                bit += 1;
            }
        }
        out
    }

    #[test]
    fn aac_frames_must_open_with_a_channel_element() {
        const SCE: u32 = 0;
        const CPE: u32 = 1;
        let ok = |fields: &[(u32, u32)]| aac_starts_with_channel_element(&pack_bits(fields));

        assert!(ok(&[(SCE, 3), (0, 13)]));
        assert!(ok(&[(CPE, 3), (0, 13)]));
        // FIL with two payload bytes, then a CPE.
        assert!(ok(&[(6, 3), (2, 4), (0xab, 8), (0xcd, 8), (CPE, 3)]));
        // FIL with an escaped count: 15 + 3 - 1 = 17 payload bytes.
        let mut esc = vec![(6, 3), (15, 4), (3, 8)];
        esc.extend(std::iter::repeat_n((0x5a, 8), 17));
        esc.push((SCE, 3));
        assert!(ok(&esc));
        // Empty FIL (7 bits), then a byte-aligned DSE: header ends at bit 23, one pad bit,
        // two payload bytes, then an SCE.
        assert!(ok(&[
            (6, 3),
            (0, 4),
            (4, 3),
            (0, 4),
            (1, 1),
            (2, 8),
            (0, 1),
            (0xffff, 16),
            (SCE, 3),
        ]));

        // What an encoder never writes first: END, CCE, LFE, PCE.
        for id in [7, 2, 3, 5] {
            assert!(!ok(&[(id, 3), (0, 13)]), "element id {id} first");
        }
        // A FIL longer than the frame, a frame that ends after a FIL, an empty frame.
        assert!(!ok(&[(6, 3), (10, 4), (0, 9)]));
        assert!(!ok(&[(6, 3), (0, 4)]));
        assert!(!aac_starts_with_channel_element(&[]));
    }

    #[test]
    fn ac4_toc_requires_lockstep_sequence_counter() {
        // ver=2, seq=3 -> (2<<6)|0 = 0x80, (3<<4) = 0x30; next seq=4 -> 0x80, 0x40
        let f0 = [0x80u8, 0x30, 0x00];
        let f1 = [0x80u8, 0x40, 0x00];
        let bad = [0x80u8, 0x90, 0x00];
        assert_eq!(check_ac4_toc(&[&f0, &f1]), Ok(Some(())));
        assert!(check_ac4_toc(&[&f0, &bad]).is_err());
    }
}
