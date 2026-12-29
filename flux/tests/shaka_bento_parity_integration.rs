//! End-to-end integration tests for Shaka/Bento4 parity features:
//! 1. Flexible `--key` (`<TRACK_ID>:<KEY>`, dashed UUID, `0x` prefix) + `--key-file` (text & JSON).
//! 2. Multi-`stsd` preservation in progressive MP4 (`stsd` entries 1..N + `stsc` `sdi` switching).
//! 5. `--daemon` JSON extensions (`key_file`, `in_place`, `skip_key_sanity_check`, `sample_aes`).
//! 6. FairPlay `4snf` in MP4 (valid CBCS decrypt & in-place strip vs opaque `4snf` refusal).
//! 7. WebM native wrong-key sanity check (VP8/Opus wrong key refused) + `<TRACK_NUMBER>:<KEY>`.
//! 8. CLI `--sample-aes` multi-segment multi-IV/multi-key decryption.
//! 9. Audio sample-entry extra box preservation (`btrt`, `chan`) in progressive MP4.

#![cfg(all(feature = "cli", feature = "cenc"))]

#[cfg(feature = "sample-aes")]
use std::io::Write;
use std::path::PathBuf;
#[cfg(feature = "sample-aes")]
use std::process::{Command, Stdio};

use aes::cipher::{BlockEncryptMut, KeyIvInit, StreamCipher};
use bitforge::Parse;
use flux::cli::{self, Args, CliError};
use flux::init_segment::{MovieBox, SampleEntryVariant, StblChild};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

fn unique_temp_path(name: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (stem, ext) = name
        .rsplit_once('.')
        .expect("fixture output name must have an extension");
    std::env::temp_dir().join(format!(
        "flux-parity-{}-{seq}-{stem}-{nanos}.{ext}",
        std::process::id()
    ))
}

fn base_args(input: PathBuf, output: PathBuf, keys: Vec<String>) -> Args {
    Args {
        help: None,
        version: None,
        in_positional: None,
        input: Some(input),
        output: Some(output),
        dump: false,
        json: false,
        extract_text: false,
        format: None,
        tracks: Vec::new(),
        keys,
        key_file: None,
        fragments_info: None,
        ffmpeg_path: None,
        key_sanity_check: false,
        skip_key_sanity_check: true,
        writer_buf_kb: None,
        parallel_decrypt_min_kb: None,
        io_depth: None,
        no_profile: true,
        chunks: None,
        in_place: false,
        tfdt_rebase: false,
        tfdt_base: None,
        daemon: false,
        #[cfg(feature = "sample-aes")]
        aes128: false,
        #[cfg(feature = "sample-aes")]
        sample_aes_ts: false,
    }
}

fn hex_16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for byte in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{byte:02x}");
    }
    s
}

fn uuid_16(b: &[u8; 16]) -> String {
    let h = hex_16(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn mp4_box(ty: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let len = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(body);
    out
}

fn full_box(ty: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + body.len());
    payload.push(version);
    payload.push(((flags >> 16) & 0xff) as u8);
    payload.push(((flags >> 8) & 0xff) as u8);
    payload.push((flags & 0xff) as u8);
    payload.extend_from_slice(body);
    mp4_box(ty, &payload)
}

fn encrypt_cbcs_full(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let mut out = plaintext.to_vec();
    let full_len = (out.len() / 16) * 16;
    if full_len > 0 {
        let mut enc = Aes128CbcEnc::new(key.into(), iv.into());
        for chunk in out[..full_len].chunks_exact_mut(16) {
            enc.encrypt_block_mut(chunk.into());
        }
    }
    out
}

fn encrypt_ctr_8(plaintext: &[u8], key: &[u8; 16], iv8: &[u8; 8]) -> Vec<u8> {
    let mut out = plaintext.to_vec();
    let mut ctr_block = [0u8; 16];
    ctr_block[..8].copy_from_slice(iv8);
    let mut cipher = Aes128Ctr::new(key.into(), (&ctr_block).into());
    cipher.apply_keystream(&mut out);
    out
}

fn visual_sample_entry(fourcc: &[u8; 4], width: u16, height: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0u8; 78];
    body[6..8].copy_from_slice(&1u16.to_be_bytes());
    body[24..26].copy_from_slice(&width.to_be_bytes());
    body[26..28].copy_from_slice(&height.to_be_bytes());
    body[28..32].copy_from_slice(&0x0048_0000u32.to_be_bytes());
    body[32..36].copy_from_slice(&0x0048_0000u32.to_be_bytes());
    body[40..42].copy_from_slice(&1u16.to_be_bytes());
    body[74..76].copy_from_slice(&0x0018u16.to_be_bytes());
    body[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes());
    for c in children {
        body.extend_from_slice(c);
    }
    mp4_box(fourcc, &body)
}

fn audio_sample_entry(
    fourcc: &[u8; 4],
    channels: u16,
    sample_size: u16,
    sample_rate: u32,
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut body = vec![0u8; 28];
    body[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index = 1
    body[16..18].copy_from_slice(&channels.to_be_bytes());
    body[18..20].copy_from_slice(&sample_size.to_be_bytes());
    body[24..28].copy_from_slice(&(sample_rate << 16).to_be_bytes());
    for c in children {
        body.extend_from_slice(c);
    }
    mp4_box(fourcc, &body)
}

fn build_cbcs_sinf(
    outer_fourcc: &[u8; 4],
    orig_fourcc: &[u8; 4],
    kid: &[u8; 16],
    constant_iv: &[u8; 16],
) -> Vec<u8> {
    let frma = mp4_box(b"frma", orig_fourcc);
    let schm = full_box(b"schm", 0, 0, b"cbcs\x00\x01\x00\x00");
    let mut tenc_b = Vec::new();
    tenc_b.push(0x00); // reserved
    tenc_b.push(0x00); // crypt:skip = 0:0 (full block CBC)
    tenc_b.push(1); // isProtected = 1
    tenc_b.push(0); // perSampleIVSize = 0 (constant IV)
    tenc_b.extend_from_slice(kid);
    tenc_b.push(16);
    tenc_b.extend_from_slice(constant_iv);
    let tenc = full_box(b"tenc", 1, 0, &tenc_b);
    let schi = mp4_box(b"schi", &tenc);
    let mut sinf_b = Vec::new();
    sinf_b.extend_from_slice(&frma);
    sinf_b.extend_from_slice(&schm);
    sinf_b.extend_from_slice(&schi);
    mp4_box(outer_fourcc, &sinf_b)
}

fn build_fmp4_multi_frag(
    is_audio: bool,
    stsd_entries: &[Vec<u8>],
    fragments: &[(u32, &[u8], Option<&[u8]>)], // (sdi, sample_data, optional senc)
    timescale: u32,
) -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", b"iso5\x00\x00\x02\x00iso5iso6mp41");

    let mut mvhd_b = vec![0u8; 96];
    mvhd_b[8..12].copy_from_slice(&timescale.to_be_bytes());
    mvhd_b[92..96].copy_from_slice(&2u32.to_be_bytes());
    let mvhd = full_box(b"mvhd", 0, 0, &mvhd_b);

    let mut tkhd_b = vec![0u8; 80];
    tkhd_b[8..12].copy_from_slice(&1u32.to_be_bytes());
    if !is_audio {
        tkhd_b[72..76].copy_from_slice(&(1920u32 << 16).to_be_bytes());
        tkhd_b[76..80].copy_from_slice(&(1080u32 << 16).to_be_bytes());
    }
    let tkhd = full_box(b"tkhd", 0, 3, &tkhd_b);

    let mut mdhd_b = vec![0u8; 20];
    mdhd_b[8..12].copy_from_slice(&timescale.to_be_bytes());
    let mdhd = full_box(b"mdhd", 0, 0, &mdhd_b);

    let mut hdlr_b = vec![0u8; 20];
    if is_audio {
        hdlr_b[4..8].copy_from_slice(b"soun");
        hdlr_b.extend_from_slice(b"SoundHandler\0");
    } else {
        hdlr_b[4..8].copy_from_slice(b"vide");
        hdlr_b.extend_from_slice(b"VideoHandler\0");
    }
    let hdlr = full_box(b"hdlr", 0, 0, &hdlr_b);

    let media_hdr = if is_audio {
        full_box(b"smhd", 0, 0, &[0u8; 4])
    } else {
        full_box(b"vmhd", 0, 1, &[0u8; 8])
    };
    let dref = full_box(
        b"dref",
        0,
        0,
        &[&1u32.to_be_bytes()[..], &full_box(b"url ", 0, 1, &[])].concat(),
    );
    let dinf = mp4_box(b"dinf", &dref);

    let mut stsd_b = (stsd_entries.len() as u32).to_be_bytes().to_vec();
    for e in stsd_entries {
        stsd_b.extend_from_slice(e);
    }
    let stsd = full_box(b"stsd", 0, 0, &stsd_b);
    let stts = full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    let stsc = full_box(b"stsc", 0, 0, &0u32.to_be_bytes());
    let stsz = full_box(b"stsz", 0, 0, &[0u8; 8]);
    let stco = full_box(b"stco", 0, 0, &0u32.to_be_bytes());

    let mut stbl_b = Vec::new();
    for b in [&stsd, &stts, &stsc, &stsz, &stco] {
        stbl_b.extend_from_slice(b);
    }
    let stbl = mp4_box(b"stbl", &stbl_b);

    let mut minf_b = Vec::new();
    minf_b.extend_from_slice(&media_hdr);
    minf_b.extend_from_slice(&dinf);
    minf_b.extend_from_slice(&stbl);
    let minf = mp4_box(b"minf", &minf_b);

    let mut mdia_b = Vec::new();
    mdia_b.extend_from_slice(&mdhd);
    mdia_b.extend_from_slice(&hdlr);
    mdia_b.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_b);

    let mut trak_b = Vec::new();
    trak_b.extend_from_slice(&tkhd);
    trak_b.extend_from_slice(&mdia);
    let trak = mp4_box(b"trak", &trak_b);

    let mut trex_b = Vec::new();
    trex_b.extend_from_slice(&1u32.to_be_bytes());
    trex_b.extend_from_slice(&1u32.to_be_bytes());
    trex_b.extend_from_slice(&1000u32.to_be_bytes());
    trex_b.extend_from_slice(&0u32.to_be_bytes());
    trex_b.extend_from_slice(&0u32.to_be_bytes());
    let mvex = mp4_box(b"mvex", &full_box(b"trex", 0, 0, &trex_b));

    let mut moov_b = Vec::new();
    moov_b.extend_from_slice(&mvhd);
    moov_b.extend_from_slice(&trak);
    moov_b.extend_from_slice(&mvex);
    let moov = mp4_box(b"moov", &moov_b);

    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);

    for (idx, &(sdi, sample_data, senc_box)) in fragments.iter().enumerate() {
        let seq = (idx + 1) as u32;
        let mfhd = full_box(b"mfhd", 0, 0, &seq.to_be_bytes());
        let mut tfhd_b = Vec::new();
        tfhd_b.extend_from_slice(&1u32.to_be_bytes()); // track_id = 1
        tfhd_b.extend_from_slice(&sdi.to_be_bytes()); // sample_description_index
        // flags: sample-description-index-present (0x02) | default-base-is-moof (0x020000)
        let tfhd = full_box(b"tfhd", 0, 0x020002, &tfhd_b);
        let tfdt = full_box(b"tfdt", 0, 0, &((idx as u32) * 1000).to_be_bytes());

        let make_moof = |data_offset: i32| -> Vec<u8> {
            let mut trun_b = Vec::new();
            trun_b.extend_from_slice(&1u32.to_be_bytes());
            trun_b.extend_from_slice(&data_offset.to_be_bytes());
            trun_b.extend_from_slice(&(sample_data.len() as u32).to_be_bytes());
            let trun = full_box(b"trun", 0, 0x000201, &trun_b);
            let mut traf_b = Vec::new();
            traf_b.extend_from_slice(&tfhd);
            traf_b.extend_from_slice(&tfdt);
            traf_b.extend_from_slice(&trun);
            if let Some(sb) = senc_box {
                traf_b.extend_from_slice(sb);
            }
            let traf = mp4_box(b"traf", &traf_b);
            let mut moof_b = Vec::new();
            moof_b.extend_from_slice(&mfhd);
            moof_b.extend_from_slice(&traf);
            mp4_box(b"moof", &moof_b)
        };
        let moof_len = make_moof(0).len();
        let moof = make_moof((moof_len + 8) as i32);
        let mdat = mp4_box(b"mdat", sample_data);
        out.extend_from_slice(&moof);
        out.extend_from_slice(&mdat);
    }
    out
}

fn find_box_payload<'a>(buf: &'a [u8], fourcc: &[u8; 4]) -> Option<&'a [u8]> {
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let sz = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if sz < 8 || off + sz > buf.len() {
            break;
        }
        if &buf[off + 4..off + 8] == fourcc {
            return Some(&buf[off + 8..off + sz]);
        }
        off += sz;
    }
    None
}

fn find_top_box<'a>(buf: &'a [u8], fourcc: &[u8; 4]) -> Option<&'a [u8]> {
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let sz = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if sz < 8 || off + sz > buf.len() {
            break;
        }
        if &buf[off + 4..off + 8] == fourcc {
            return Some(&buf[off..off + sz]);
        }
        off += sz;
    }
    None
}

/// Feature #1 + #2: Multi-`stsd` progressive output (`stsd` count=2, `stsc` switches sdi 1 -> 2)
/// decrypted with flexible `--key` formats (UUID, `0x`, `<TRACK_ID>:<KEY>`) and `--key-file` (JSON + text).
#[test]
fn multi_stsd_progressive_output_and_flexible_key_file_formats() {
    let kid = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8];
    let key = [0xAAu8; 16];
    let iv = [0x55u8; 16];

    // Two distinct av1C configurations (e.g. different sequence header / level).
    let av1c_1 = mp4_box(b"av1C", &[0x81, 0x04, 0x0C, 0x00]);
    let av1c_2 = mp4_box(b"av1C", &[0x81, 0x08, 0x0C, 0x00]);
    let sinf = build_cbcs_sinf(b"sinf", b"av01", &kid, &iv);
    let entry1 = visual_sample_entry(b"encv", 1920, 800, &[av1c_1, sinf.clone()]);
    let entry2 = visual_sample_entry(b"encv", 1920, 800, &[av1c_2, sinf]);

    let plain1 = vec![0x31u8; 48];
    let plain2 = vec![0x62u8; 48];
    let cipher1 = encrypt_cbcs_full(&plain1, &key, &iv);
    let cipher2 = encrypt_cbcs_full(&plain2, &key, &iv);

    let fmp4 = build_fmp4_multi_frag(
        false,
        &[entry1, entry2],
        &[(1, &cipher1, None), (2, &cipher2, None)],
        24_000,
    );

    let in_path = unique_temp_path("multi-stsd-in.mp4");
    std::fs::write(&in_path, &fmp4).unwrap();

    // 1) JSON key-file (`keys_av1.json` format with `key_id` + `key` + `key_iv`)
    let json_kf = unique_temp_path("keys.json");
    std::fs::write(
        &json_kf,
        format!(
            "{{\"key_id\": \"{}\", \"key\": \"0x{}\", \"key_iv\": \"{}\"}}",
            uuid_16(&kid),
            hex_16(&key),
            hex_16(&iv)
        ),
    )
    .unwrap();
    let out_json = unique_temp_path("multi-stsd-json.mp4");
    let mut args = base_args(in_path.clone(), out_json.clone(), vec![]);
    args.key_file = Some(json_kf.clone());
    cli::run(args).expect("decrypt with JSON --key-file must succeed");

    let out_bytes = std::fs::read(&out_json).unwrap();
    let moov_bytes = find_top_box(&out_bytes, b"moov").expect("output must contain moov");
    let moov = MovieBox::parse(moov_bytes).expect("moov must parse");
    let stbl = moov.tracks[0]
        .mdia
        .as_ref()
        .unwrap()
        .minf
        .as_ref()
        .unwrap()
        .stbl
        .as_ref()
        .unwrap();

    let stsd = stbl
        .children
        .iter()
        .find_map(|c| match c {
            StblChild::Stsd(s) => Some(s),
            _ => None,
        })
        .expect("stsd");
    assert_eq!(stsd.entries.len(), 2, "both stsd entries must be preserved");
    let (lvl1, lvl2) = match (&stsd.entries[0], &stsd.entries[1]) {
        (SampleEntryVariant::Av01(a), SampleEntryVariant::Av01(b)) => {
            (a.config.seq_level_idx_0, b.config.seq_level_idx_0)
        }
        other => panic!("expected two Av01 entries, got {other:?}"),
    };
    assert_eq!((lvl1, lvl2), (4, 8), "distinct av1C configs must stay intact");

    let stsc = stbl
        .children
        .iter()
        .find_map(|c| match c {
            StblChild::Stsc(s) => Some(s),
            _ => None,
        })
        .expect("stsc");
    assert_eq!(stsc.entries.len(), 2, "stsc must switch sample_description_index");
    assert_eq!(stsc.entries[0].first_chunk, 1);
    assert_eq!(stsc.entries[0].sample_description_index, 1);
    assert_eq!(stsc.entries[1].first_chunk, 2);
    assert_eq!(stsc.entries[1].sample_description_index, 2);

    let mdat_payload = find_box_payload(&out_bytes, b"mdat").unwrap();
    let mut expected_plain = plain1.clone();
    expected_plain.extend_from_slice(&plain2);
    assert_eq!(mdat_payload, expected_plain.as_slice());

    // 2) Bento4-style `<TRACK_ID>:<KEY>` with `0x` prefix
    let out_tid = unique_temp_path("multi-stsd-tid.mp4");
    cli::run(base_args(
        in_path.clone(),
        out_tid.clone(),
        vec![format!("1:0x{}", hex_16(&key))],
    ))
    .expect("decrypt with <TRACK_ID>:<KEY> must succeed");
    assert_eq!(
        find_box_payload(&std::fs::read(&out_tid).unwrap(), b"mdat").unwrap(),
        expected_plain.as_slice()
    );

    // 3) Text `--key-file` with comments and dashed UUID
    let txt_kf = unique_temp_path("keys.txt");
    std::fs::write(
        &txt_kf,
        format!("# comment line\n\n{}:{}\n", uuid_16(&kid), hex_16(&key)),
    )
    .unwrap();
    let out_txt = unique_temp_path("multi-stsd-txt.mp4");
    let mut args = base_args(in_path.clone(), out_txt.clone(), vec![]);
    args.key_file = Some(txt_kf.clone());
    cli::run(args).expect("decrypt with text --key-file must succeed");
    assert_eq!(
        find_box_payload(&std::fs::read(&out_txt).unwrap(), b"mdat").unwrap(),
        expected_plain.as_slice()
    );

    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&json_kf);
    let _ = std::fs::remove_file(&txt_kf);
    let _ = std::fs::remove_file(&out_json);
    let _ = std::fs::remove_file(&out_tid);
    let _ = std::fs::remove_file(&out_txt);
}

/// Feature #6: FairPlay `4snf` carrying valid CBCS decrypts cleanly (progressive & --in-place),
/// while opaque/non-CENC `4snf` is still refused with `CliError::UnsupportedSampleAes`.
#[test]
fn fairplay_4snf_valid_cbcs_decrypts_and_opaque_4snf_is_refused() {
    let kid = [0x44u8; 16];
    let key = [0x77u8; 16];
    let iv = [0x88u8; 16];

    let av1c = mp4_box(b"av1C", &[0x81, 0x04, 0x0C, 0x00]);
    let sinf_4snf = build_cbcs_sinf(b"4snf", b"av01", &kid, &iv);
    let encv = visual_sample_entry(b"encv", 1280, 720, &[av1c.clone(), sinf_4snf]);

    let plain = vec![0x9Au8; 64];
    let cipher = encrypt_cbcs_full(&plain, &key, &iv);
    let valid_fmp4 = build_fmp4_multi_frag(false, &[encv], &[(1, &cipher, None)], 24_000);

    let in_valid = unique_temp_path("valid-4snf.mp4");
    let out_valid = unique_temp_path("valid-4snf-out.mp4");
    std::fs::write(&in_valid, &valid_fmp4).unwrap();
    let key_arg = format!("{}:{}", hex_16(&kid), hex_16(&key));

    // Progressive decrypt succeeds and strips 4snf.
    cli::run(base_args(
        in_valid.clone(),
        out_valid.clone(),
        vec![key_arg.clone()],
    ))
    .expect("valid CBCS 4snf MP4 must decrypt");
    let out_bytes = std::fs::read(&out_valid).unwrap();
    assert_eq!(find_box_payload(&out_bytes, b"mdat").unwrap(), plain.as_slice());
    assert!(!out_bytes.windows(4).any(|w| w == b"4snf"), "4snf must be stripped");

    // --in-place also restores encv -> av01 and retypes 4snf -> free.
    let in_place_copy = unique_temp_path("valid-4snf-inplace.mp4");
    std::fs::write(&in_place_copy, &valid_fmp4).unwrap();
    let mut ip_args = base_args(in_place_copy.clone(), PathBuf::new(), vec![key_arg.clone()]);
    ip_args.output = None;
    ip_args.in_place = true;
    cli::run(ip_args).expect("--in-place on valid CBCS 4snf MP4 must succeed");
    let ip_bytes = std::fs::read(&in_place_copy).unwrap();
    assert!(!ip_bytes.windows(4).any(|w| w == b"4snf"), "in-place must retype 4snf -> free");
    assert!(ip_bytes.windows(4).any(|w| w == b"av01"), "in-place must restore encv -> av01");

    // Opaque non-CENC 4snf (no valid schm/tenc) must STILL be refused with UnsupportedSampleAes.
    let opaque_4snf = mp4_box(b"4snf", b"opaque-fairplay-payload");
    let opaque_encv = visual_sample_entry(b"encv", 1280, 720, &[av1c, opaque_4snf]);
    let opaque_fmp4 = build_fmp4_multi_frag(false, &[opaque_encv], &[(1, &cipher, None)], 24_000);
    let in_opaque = unique_temp_path("opaque-4snf.mp4");
    let out_opaque = unique_temp_path("opaque-4snf-out.mp4");
    std::fs::write(&in_opaque, &opaque_fmp4).unwrap();
    let err = cli::run(base_args(in_opaque.clone(), out_opaque.clone(), vec![key_arg]))
        .expect_err("opaque non-CENC 4snf must still be refused");
    assert!(
        matches!(err, CliError::UnsupportedSampleAes),
        "expected UnsupportedSampleAes, got {err:?}"
    );
    assert!(!out_opaque.exists());

    let _ = std::fs::remove_file(&in_valid);
    let _ = std::fs::remove_file(&out_valid);
    let _ = std::fs::remove_file(&in_place_copy);
    let _ = std::fs::remove_file(&in_opaque);
    let _ = std::fs::remove_file(&out_opaque);
}

/// Feature #9: Audio sample-entry extra boxes (`btrt`, `chan`) are preserved in progressive MP4.
#[test]
fn audio_extra_boxes_btrt_and_chan_preserved_in_progressive_mp4() {
    let kid = [0x91u8; 16];
    let key = [0xA2u8; 16];
    let iv = [0xB3u8; 16];

    // Minimal valid AAC-LC 48 kHz stereo esds box body (version/flags + ES_Descriptor).
    #[rustfmt::skip]
    let esds_body: &[u8] = &[
        0x00, 0x00, 0x00, 0x00, // FullBox version=0 flags=0
        0x03, 0x19,             // ES_DescrTag, len=25
        0x00, 0x01, 0x00,       // ES_ID=1, flags=0
        0x04, 0x11,             // DecoderConfigDescrTag, len=17
        0x40, 0x15,             // OTI=0x40 (AAC), streamType=audio
        0x00, 0x00, 0x00,       // bufferSizeDB
        0x00, 0x01, 0xF4, 0x00, // maxBitrate=128000
        0x00, 0x01, 0xF4, 0x00, // avgBitrate=128000
        0x05, 0x02, 0x11, 0x90, // DecSpecificInfoTag: AAC-LC 48kHz stereo
        0x06, 0x01, 0x02,       // SLConfigDescrTag
    ];
    let esds = mp4_box(b"esds", esds_body);
    let btrt_payload = [0x00, 0x00, 0x10, 0x00, 0x00, 0x03, 0xE8, 0x00, 0x00, 0x01, 0xF4, 0x00];
    let chan_payload = [0x00, 0x00, 0x00, 0x00, 0x00, 0x65, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00];
    let btrt = mp4_box(b"btrt", &btrt_payload);
    let chan = mp4_box(b"chan", &chan_payload);
    let sinf = build_cbcs_sinf(b"sinf", b"mp4a", &kid, &iv);

    let enca = audio_sample_entry(b"enca", 2, 16, 48_000, &[esds, btrt, chan, sinf]);
    let plain = vec![0x21u8; 64];
    let cipher = encrypt_cbcs_full(&plain, &key, &iv);
    let fmp4 = build_fmp4_multi_frag(true, &[enca], &[(1, &cipher, None)], 48_000);

    let in_path = unique_temp_path("audio-extra-in.mp4");
    let out_path = unique_temp_path("audio-extra-out.mp4");
    std::fs::write(&in_path, &fmp4).unwrap();

    cli::run(base_args(
        in_path.clone(),
        out_path.clone(),
        vec![format!("{}:{}", hex_16(&kid), hex_16(&key))],
    ))
    .expect("AAC fMP4 with btrt/chan must decrypt");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let moov = MovieBox::parse(find_top_box(&out_bytes, b"moov").unwrap()).unwrap();
    let stsd = moov.tracks[0]
        .mdia
        .as_ref()
        .unwrap()
        .minf
        .as_ref()
        .unwrap()
        .stbl
        .as_ref()
        .unwrap()
        .children
        .iter()
        .find_map(|c| match c {
            StblChild::Stsd(s) => Some(s),
            _ => None,
        })
        .unwrap();

    let SampleEntryVariant::Mp4a(mp4a) = &stsd.entries[0] else {
        panic!("expected Mp4a sample entry");
    };
    let got_btrt = mp4a.config_boxes.iter().find(|b| &b.box_type == b"btrt");
    let got_chan = mp4a.config_boxes.iter().find(|b| &b.box_type == b"chan");
    assert_eq!(got_btrt.map(|b| b.data.as_slice()), Some(btrt_payload.as_slice()));
    assert_eq!(got_chan.map(|b| b.data.as_slice()), Some(chan_payload.as_slice()));
    assert!(
        !mp4a.config_boxes.iter().any(|b| &b.box_type == b"sinf"),
        "sinf must not leak into decrypted audio entry"
    );

    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);
}

fn ebml_elem(id: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(id);
    let len = body.len();
    if len < 127 {
        out.push(0x80 | (len as u8));
    } else {
        assert!(len < 16383);
        out.push(0x40 | ((len >> 8) as u8));
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    out
}

/// Feature #7: WebM native wrong-key sanity check (VP8) refuses wrong keys before writing,
/// accepts right key via `<KID>:<KEY>` or `<TRACK_NUMBER>:<KEY>`.
#[test]
fn webm_wrong_key_sanity_check_and_track_number_key() {
    let kid = [0xC1u8; 16];
    let right_key = [0x5Au8; 16];
    let wrong_key = [0xE3u8; 16];
    let iv8 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // Valid minimal VP8 keyframe: bit0=0 (keyframe), start code 9D 01 2A, 320x240.
    let mut vp8_kf = vec![0x10, 0x00, 0x00, 0x9D, 0x01, 0x2A, 0x40, 0x01, 0xF0, 0x00];
    vp8_kf.extend_from_slice(&[0x00; 22]);
    let enc_vp8 = encrypt_ctr_8(&vp8_kf, &right_key, &iv8);

    let mut enc_frame = vec![0x01u8]; // signal = encrypted (non-partitioned)
    enc_frame.extend_from_slice(&iv8);
    enc_frame.extend_from_slice(&enc_vp8);

    let mut block_body = vec![0x81, 0x00, 0x00, 0x80]; // track 1, ts=0, keyframe flag
    block_body.extend_from_slice(&enc_frame);

    let ebml_hdr = ebml_elem(&[0x1A, 0x45, 0xDF, 0xA3], &ebml_elem(&[0x42, 0x82], b"webm"));
    let content_enc = ebml_elem(&[0x50, 0x35], &ebml_elem(&[0x47, 0xE2], &kid));
    let content_encoding = ebml_elem(&[0x62, 0x40], &content_enc);
    let content_encodings = ebml_elem(&[0x6D, 0x80], &content_encoding);
    let mut te_body = Vec::new();
    te_body.extend_from_slice(&ebml_elem(&[0xD7], &[1])); // TrackNumber = 1
    te_body.extend_from_slice(&ebml_elem(&[0x83], &[1])); // TrackType = Video
    te_body.extend_from_slice(&ebml_elem(&[0x86], b"V_VP8"));
    te_body.extend_from_slice(&content_encodings);
    let tracks = ebml_elem(&[0x16, 0x54, 0xAE, 0x6B], &ebml_elem(&[0xAE], &te_body));
    let cluster = ebml_elem(&[0x1F, 0x43, 0xB6, 0x75], &ebml_elem(&[0xA3], &block_body));
    let mut seg_body = tracks;
    seg_body.extend_from_slice(&cluster);
    let mut webm = ebml_hdr;
    webm.extend_from_slice(&ebml_elem(&[0x18, 0x53, 0x80, 0x67], &seg_body));

    let in_path = unique_temp_path("vp8-in.webm");
    std::fs::write(&in_path, &webm).unwrap();

    // 1) Wrong key with sanity check enabled (default) -> MUST fail and NOT write output!
    let out_wrong = unique_temp_path("vp8-wrong.webm");
    let mut args = base_args(
        in_path.clone(),
        out_wrong.clone(),
        vec![format!("{}:{}", hex_16(&kid), hex_16(&wrong_key))],
    );
    args.skip_key_sanity_check = false;
    let err = cli::run(args).expect_err("wrong WebM VP8 key must fail sanity check");
    assert!(
        matches!(err, CliError::KeySanityCheckFailed { track_id: 1, .. }),
        "expected KeySanityCheckFailed for track 1, got {err:?}"
    );
    assert!(!out_wrong.exists(), "failed WebM decrypt must not leave output file");

    // 2) Right key via `<TRACK_NUMBER>:<KEY>` (`1:<key>`) with sanity check enabled -> succeeds!
    let out_ok = unique_temp_path("vp8-ok.webm");
    let mut args = base_args(
        in_path.clone(),
        out_ok.clone(),
        vec![format!("1:{}", hex_16(&right_key))],
    );
    args.skip_key_sanity_check = false;
    cli::run(args).expect("right WebM VP8 track-number key must succeed");
    let out_bytes = std::fs::read(&out_ok).unwrap();
    assert!(
        out_bytes.windows(vp8_kf.len()).any(|w| w == vp8_kf.as_slice()),
        "decrypted WebM must contain clear VP8 keyframe"
    );

    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_wrong);
    let _ = std::fs::remove_file(&out_ok);
}

/// Feature #5 + #8: `--daemon` subprocess handles `in_place` + `key_file` + `sample_aes`
/// multi-key jobs cleanly and exits on `--quit`.
#[cfg(feature = "sample-aes")]
#[test]
fn daemon_handles_in_place_key_file_and_multi_key_sample_aes_jobs() {
    let kid = [0x61u8; 16];
    let key = [0x72u8; 16];
    let iv = [0x83u8; 16];

    // Prepare an fMP4 for in_place + key_file job
    let av1c = mp4_box(b"av1C", &[0x81, 0x04, 0x0C, 0x00]);
    let sinf = build_cbcs_sinf(b"sinf", b"av01", &kid, &iv);
    let encv = visual_sample_entry(b"encv", 640, 360, &[av1c, sinf]);
    let plain = vec![0x4Bu8; 48];
    let cipher = encrypt_cbcs_full(&plain, &key, &iv);
    let fmp4 = build_fmp4_multi_frag(false, &[encv], &[(1, &cipher, None)], 24_000);

    let ip_path = unique_temp_path("daemon-ip.mp4");
    let kf_path = unique_temp_path("daemon-keys.json");
    std::fs::write(&ip_path, &fmp4).unwrap();
    std::fs::write(
        &kf_path,
        format!("{{\"kid\":\"{}\",\"key\":\"{}\"}}", hex_16(&kid), hex_16(&key)),
    )
    .unwrap();

    // Prepare a 2-segment packed-audio SAMPLE-AES input with 2 different (key, iv) pairs.
    let key2 = [0x94u8; 16];
    let iv2 = [0xA5u8; 16];
    let make_adts = |fill: u8| -> Vec<u8> {
        let len = 7usize + 16 + 32;
        let mut f = vec![fill; len];
        f[0] = 0xFF;
        f[1] = 0xF1;
        f[2] = 0x50;
        f[3] = 0x80 | (((len >> 11) & 0x03) as u8);
        f[4] = ((len >> 3) & 0xFF) as u8;
        f[5] = (((len & 0x07) as u8) << 5) | 0x1F;
        f[6] = 0xFC;
        f
    };
    let clear_a1 = make_adts(0x1C);
    let clear_a2 = make_adts(0x2D);
    let enc_a1 = flux::aac_encrypt_frame(&key, &iv, &clear_a1).unwrap();
    let enc_a2 = flux::aac_encrypt_frame(&key2, &iv2, &clear_a2).unwrap();
    let id3_empty = b"ID3\x04\x00\x00\x00\x00\x00\x00";
    let mut packed_in = Vec::new();
    packed_in.extend_from_slice(id3_empty);
    packed_in.extend_from_slice(&enc_a1);
    packed_in.extend_from_slice(id3_empty);
    packed_in.extend_from_slice(&enc_a2);

    let sa_in = unique_temp_path("daemon-sa.aac");
    let sa_out = unique_temp_path("daemon-sa-out.aac");
    std::fs::write(&sa_in, &packed_in).unwrap();

    let bin = env!("CARGO_BIN_EXE_flux");
    let mut child = Command::new(bin)
        .arg("--daemon")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn flux --daemon");

    {
        let stdin = child.stdin.as_mut().unwrap();
        let job1 = serde_json::json!({
            "input": ip_path.to_str().unwrap(),
            "key_file": kf_path.to_str().unwrap(),
            "in_place": true,
            "skip_key_sanity_check": true
        });
        let job2 = serde_json::json!({
            "input": sa_in.to_str().unwrap(),
            "output": sa_out.to_str().unwrap(),
            "keys": [
                format!("{}:{}", hex_16(&iv), hex_16(&key)),
                format!("{}:{}", hex_16(&iv2), hex_16(&key2))
            ],
            "sample_aes": true
        });
        writeln!(stdin, "{job1}").unwrap();
        writeln!(stdin, "{job2}").unwrap();
        writeln!(stdin, "--quit").unwrap();
    }

    let output = child.wait_with_output().expect("wait flux --daemon");
    assert!(output.status.success(), "daemon must exit cleanly");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 daemon JSON responses, got: {stdout}");
    let r1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let r2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["ok"], true, "in_place + key_file job failed: {r1}");
    assert_eq!(r2["ok"], true, "multi-key sample_aes job failed: {r2}");

    // Verify in-place MP4 was decrypted and restored to av01.
    let ip_bytes = std::fs::read(&ip_path).unwrap();
    assert!(ip_bytes.windows(4).any(|w| w == b"av01"));
    assert!(ip_bytes.windows(plain.len()).any(|w| w == plain.as_slice()));

    // Verify multi-key packed-audio output matches both clear frames.
    let sa_bytes = std::fs::read(&sa_out).unwrap();
    let mut expected_a = clear_a1;
    expected_a.extend_from_slice(&clear_a2);
    assert_eq!(sa_bytes, expected_a);

    let _ = std::fs::remove_file(&ip_path);
    let _ = std::fs::remove_file(&kf_path);
    let _ = std::fs::remove_file(&sa_in);
    let _ = std::fs::remove_file(&sa_out);
}
