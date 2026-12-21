//! HLS `SAMPLE-AES` decrypt for MPEG-2 Transport Streams (H.264 + AAC) and
//! Apple FairPlay packed-audio streams (ID3v2 + ADTS AAC).

use alloc::vec::Vec;

use crate::crypto::sample_aes::{
    aac_decrypt_frame, adts_header_len, h264_decrypt_nal_with_removed,
};
use crate::error::{Error, Result};

const PACKET_LEN: usize = 188;
const SYNC_BYTE: u8 = 0x47;

const STREAM_TYPE_H264_PROTECTED: u8 = 0xDB;
const STREAM_TYPE_H264_CLEAR: u8 = 0x1B;
const STREAM_TYPE_AAC_PROTECTED: u8 = 0xCF;
const STREAM_TYPE_AAC_CLEAR: u8 = 0x0F;

const AUDIO_DESCRIPTION_OWNER: &[u8] = b"com.apple.streaming.audioDescription\0";

struct TsPacket<'a> {
    pid: u16,
    payload_unit_start: bool,
    payload_offset: usize,
    payload: &'a [u8],
}

fn parse_packet(buf: &[u8], pkt_offset: usize) -> Result<TsPacket<'_>> {
    let pkt = &buf[pkt_offset..pkt_offset + PACKET_LEN];
    if pkt[0] != SYNC_BYTE {
        return Err(Error::InvalidInput(
            "ts sample-aes: packet does not start with the 0x47 sync byte -- input is not a \
             clean 188-byte-aligned MPEG-TS stream (no resync attempted)",
        ));
    }
    let pid = (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16;
    let payload_unit_start = pkt[1] & 0x40 != 0;
    let afc = (pkt[3] >> 4) & 0x3;
    let has_payload = afc == 0x1 || afc == 0x3;
    let mut off = 4usize;
    if afc == 0x2 || afc == 0x3 {
        let af_len = pkt[4] as usize;
        off = 5 + af_len;
        if off > PACKET_LEN {
            return Err(Error::InvalidInput(
                "ts sample-aes: adaptation_field_length runs past the end of its own packet",
            ));
        }
    }
    let payload: &[u8] = if has_payload && off < PACKET_LEN {
        &pkt[off..]
    } else {
        &[]
    };
    Ok(TsPacket {
        pid,
        payload_unit_start,
        payload_offset: pkt_offset + off,
        payload,
    })
}

fn iter_packets(buf: &[u8]) -> impl Iterator<Item = Result<TsPacket<'_>>> {
    let n = buf.len() / PACKET_LEN;
    (0..n).map(move |i| parse_packet(buf, i * PACKET_LEN))
}

fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn find_pmt_pid(buf: &[u8]) -> Result<u16> {
    for pkt in iter_packets(buf) {
        let pkt = pkt?;
        if pkt.pid != 0 || !pkt.payload_unit_start || pkt.payload.is_empty() {
            continue;
        }
        let pointer = pkt.payload[0] as usize;
        let section = pkt.payload.get(1 + pointer..).unwrap_or(&[]);
        if section.len() < 8 || section[0] != 0x00 {
            return Err(Error::InvalidInput(
                "ts sample-aes: PAT section malformed or not table_id 0x00",
            ));
        }
        let section_len = (((section[1] & 0x0F) as usize) << 8) | section[2] as usize;
        let entries_start = 3 + 5;
        let entries_end = (3 + section_len).saturating_sub(4);
        if entries_end <= entries_start || entries_end > section.len() {
            return Err(Error::InvalidInput(
                "ts sample-aes: PAT has no program entries",
            ));
        }
        let mut pos = entries_start;
        while pos + 4 <= entries_end {
            let e = &section[pos..pos + 4];
            let program_number = ((e[0] as u16) << 8) | e[1] as u16;
            if program_number != 0 {
                let pmt_pid = (((e[2] & 0x1F) as u16) << 8) | e[3] as u16;
                return Ok(pmt_pid);
            }
            pos += 4;
        }
    }
    Err(Error::InvalidInput("ts sample-aes: no PAT found (PID 0)"))
}

#[derive(Clone, Copy)]
struct StreamInfo {
    stream_type: u8,
    pid: u16,
}

fn is_sample_aes_es_descriptor(tag: u8, body: &[u8]) -> bool {
    // Apple HLS SAMPLE-AES private_data_indicator_descriptor (0x0F):
    // "zavc" (H.264), "aacd" (AAC), "ac3d" (AC-3), "ec3d" (E-AC-3).
    if tag == 0x0F && matches!(body, b"zavc" | b"aacd" | b"ac3d" | b"ec3d") {
        return true;
    }
    // Apple HLS SAMPLE-AES audio_setup_information registration descriptor (0x05):
    // format_identifier "apad" + setup payload ("zaac...", "zac3...", "zec3...").
    if tag == 0x05 && body.len() >= 4 && &body[..4] == b"apad" {
        return true;
    }
    false
}

fn filter_es_descriptors(descs: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(descs.len());
    let mut i = 0usize;
    while i + 2 <= descs.len() {
        let tag = descs[i];
        let len = descs[i + 1] as usize;
        if i + 2 + len > descs.len() {
            kept.extend_from_slice(&descs[i..]);
            break;
        }
        let body = &descs[i + 2..i + 2 + len];
        if !is_sample_aes_es_descriptor(tag, body) {
            kept.extend_from_slice(&descs[i..i + 2 + len]);
        }
        i += 2 + len;
    }
    kept
}

/// Patch every PMT packet in `out` in place: rewrite protected stream_types to
/// their clear equivalents, strip Apple SAMPLE-AES ES descriptors (`zavc`,
/// `aacd`, `apad`), recompute `section_length` + MPEG-2 CRC32, and return the
/// deduplicated stream list discovered in the PMTs.
fn patch_all_pmts(out: &mut [u8], pmt_pid: u16) -> Result<Vec<StreamInfo>> {
    let mut streams: Vec<StreamInfo> = Vec::new();
    let mut found_any_pmt = false;
    let num_pkts = out.len() / PACKET_LEN;

    for pkt_idx in 0..num_pkts {
        let pkt_off = pkt_idx * PACKET_LEN;
        let (pid, pusi, payload_off, payload_len) = {
            let pkt = parse_packet(out, pkt_off)?;
            (
                pkt.pid,
                pkt.payload_unit_start,
                pkt.payload_offset,
                pkt.payload.len(),
            )
        };
        if pid != pmt_pid || !pusi || payload_len == 0 {
            continue;
        }
        let pointer = out[payload_off] as usize;
        if pointer + 1 > payload_len {
            return Err(Error::InvalidInput(
                "ts sample-aes: PMT section malformed or not table_id 0x02",
            ));
        }
        let section_start = payload_off + 1 + pointer;
        let pkt_end = pkt_off + PACKET_LEN;
        let section = &out[section_start..pkt_end];
        if section.len() < 12 || section[0] != 0x02 {
            return Err(Error::InvalidInput(
                "ts sample-aes: PMT section malformed or not table_id 0x02",
            ));
        }
        let section_len = (((section[1] & 0x0F) as usize) << 8) | section[2] as usize;
        let prog_info_len = (((section[10] & 0x0F) as usize) << 8) | section[11] as usize;
        let end = (3 + section_len).saturating_sub(4);
        if end < 12 + prog_info_len || end + 4 > section.len() {
            return Err(Error::InvalidInput(
                "ts sample-aes: PMT stream loop does not exactly cover the section (malformed \
                 ES_info_length chain)",
            ));
        }

        let mut rebuilt = Vec::with_capacity(end + 4);
        rebuilt.extend_from_slice(&section[..12 + prog_info_len]);

        let mut off = 12 + prog_info_len;
        while off + 5 <= end {
            let stream_type = section[off];
            let es_pid = (((section[off + 1] & 0x1F) as u16) << 8) | section[off + 2] as u16;
            let es_info_len =
                (((section[off + 3] & 0x0F) as usize) << 8) | section[off + 4] as usize;
            if off + 5 + es_info_len > end {
                return Err(Error::InvalidInput(
                    "ts sample-aes: PMT stream loop does not exactly cover the section (malformed \
                     ES_info_length chain)",
                ));
            }
            if !streams.iter().any(|s| s.pid == es_pid) {
                streams.push(StreamInfo {
                    stream_type,
                    pid: es_pid,
                });
            }

            let clear_type = match stream_type {
                STREAM_TYPE_H264_PROTECTED => Some(STREAM_TYPE_H264_CLEAR),
                STREAM_TYPE_AAC_PROTECTED => Some(STREAM_TYPE_AAC_CLEAR),
                _ => None,
            };

            let raw_descs = &section[off + 5..off + 5 + es_info_len];
            let new_descs = if clear_type.is_some() {
                filter_es_descriptors(raw_descs)
            } else {
                raw_descs.to_vec()
            };

            rebuilt.push(clear_type.unwrap_or(stream_type));
            rebuilt.push(section[off + 1]);
            rebuilt.push(section[off + 2]);
            rebuilt.push((section[off + 3] & 0xF0) | (((new_descs.len() >> 8) & 0x0F) as u8));
            rebuilt.push((new_descs.len() & 0xFF) as u8);
            rebuilt.extend_from_slice(&new_descs);

            off += 5 + es_info_len;
        }
        if off != end {
            return Err(Error::InvalidInput(
                "ts sample-aes: PMT stream loop does not exactly cover the section (malformed \
                 ES_info_length chain)",
            ));
        }

        let new_section_len = (rebuilt.len() - 3) + 4;
        rebuilt[1] = (rebuilt[1] & 0xF0) | (((new_section_len >> 8) & 0x0F) as u8);
        rebuilt[2] = (new_section_len & 0xFF) as u8;
        let crc = crc32_mpeg2(&rebuilt);
        rebuilt.extend_from_slice(&crc.to_be_bytes());

        let old_total = end + 4;
        out[section_start..section_start + rebuilt.len()].copy_from_slice(&rebuilt);
        if rebuilt.len() < old_total {
            out[section_start + rebuilt.len()..section_start + old_total].fill(0xFF);
        }
        found_any_pmt = true;
    }

    if !found_any_pmt {
        return Err(Error::InvalidInput(
            "ts sample-aes: no PMT found for the PID named by the PAT",
        ));
    }
    Ok(streams)
}

fn pes_header_len(payload: &[u8]) -> Result<usize> {
    if payload.len() < 9 || payload[0] != 0x00 || payload[1] != 0x00 || payload[2] != 0x01 {
        return Err(Error::InvalidInput(
            "ts sample-aes: PES packet missing 00 00 01 start code prefix",
        ));
    }
    let header_data_len = payload[8] as usize;
    let total = 9 + header_data_len;
    if total > payload.len() {
        return Err(Error::InvalidInput(
            "ts sample-aes: PES header_data_length runs past the first TS packet's payload -- \
             this module only handles a PES header fully contained in its first packet",
        ));
    }
    Ok(total)
}

struct TsSpan {
    pkt_off: usize,
    payload_off: usize,
    total_payload_len: usize,
    pes_hdr_len: usize,
}

struct PesChunk {
    es_start: usize,
    es_end: usize,
    pes_len_file_off: usize,
    pes_len_orig: u16,
    spans: Vec<TsSpan>,
}

struct GatheredPesEs {
    data: Vec<u8>,
    chunks: Vec<PesChunk>,
}

fn gather_pes_es(buf: &[u8], target_pid: u16) -> Result<GatheredPesEs> {
    let mut data = Vec::new();
    let mut chunks: Vec<PesChunk> = Vec::new();

    for (pkt_idx, pkt) in iter_packets(buf).enumerate() {
        let pkt = pkt?;
        if pkt.pid != target_pid || pkt.payload.is_empty() {
            continue;
        }
        let pkt_off = pkt_idx * PACKET_LEN;
        if pkt.payload_unit_start {
            let hlen = pes_header_len(pkt.payload)?;
            let pes_len_orig = u16::from_be_bytes([pkt.payload[4], pkt.payload[5]]);
            let es_start = data.len();
            let es_bytes = &pkt.payload[hlen..];
            data.extend_from_slice(es_bytes);
            let mut spans = Vec::new();
            spans.push(TsSpan {
                pkt_off,
                payload_off: pkt.payload_offset,
                total_payload_len: pkt.payload.len(),
                pes_hdr_len: hlen,
            });
            chunks.push(PesChunk {
                es_start,
                es_end: data.len(),
                pes_len_file_off: pkt.payload_offset + 4,
                pes_len_orig,
                spans,
            });
        } else {
            let Some(chunk) = chunks.last_mut() else {
                return Err(Error::InvalidInput(
                    "ts sample-aes: PID has a continuation packet before any PES start -- \
                     truncated/non-standard input",
                ));
            };
            data.extend_from_slice(pkt.payload);
            chunk.es_end = data.len();
            chunk.spans.push(TsSpan {
                pkt_off,
                payload_off: pkt.payload_offset,
                total_payload_len: pkt.payload.len(),
                pes_hdr_len: 0,
            });
        }
    }

    Ok(GatheredPesEs { data, chunks })
}

/// Insert or expand an MPEG-TS adaptation field inside a single 188-byte TS
/// packet so `new_payload` fits flush at the end of the packet, preserving any
/// existing adaptation-field flags/PCR/OPCR verbatim and stuffing extra bytes
/// with `0xFF`.
fn pad_ts_packet_adaptation(pkt: &mut [u8], new_payload: &[u8]) {
    debug_assert_eq!(pkt.len(), PACKET_LEN);
    debug_assert!(new_payload.len() < PACKET_LEN - 4);

    let old_afc = (pkt[3] >> 4) & 0x3;
    let mut old_af_body = [0u8; PACKET_LEN];
    let old_af_len = if old_afc == 0x2 || old_afc == 0x3 {
        let len = (pkt[4] as usize).min(PACKET_LEN - 5);
        old_af_body[..len].copy_from_slice(&pkt[5..5 + len]);
        len
    } else {
        0
    };

    let target_af_total = PACKET_LEN - 4 - new_payload.len();
    pkt[3] = (pkt[3] & 0xCF) | 0x30; // afc = 3 (adaptation field + payload)
    pkt[4] = (target_af_total - 1) as u8;
    if target_af_total >= 2 {
        if old_af_len >= 1 {
            pkt[5..5 + old_af_len].copy_from_slice(&old_af_body[..old_af_len]);
            pkt[5 + old_af_len..4 + target_af_total].fill(0xFF);
        } else {
            pkt[5] = 0x00; // adaptation flags = 0
            pkt[6..4 + target_af_total].fill(0xFF);
        }
    }
    pkt[4 + target_af_total..PACKET_LEN].copy_from_slice(new_payload);
}

/// Convert an emptied continuation TS packet into either an adaptation-only
/// packet (when it carries PCR/RAI or other non-zero adaptation flags) or a
/// standard MPEG-TS null packet (`PID 0x1FFF`).
fn neutralize_empty_ts_packet(pkt: &mut [u8]) {
    let old_afc = (pkt[3] >> 4) & 0x3;
    let keep_af = (old_afc == 0x2 || old_afc == 0x3) && pkt[4] >= 1 && pkt[5] != 0;
    if keep_af {
        let old_af_len = (pkt[4] as usize).min(PACKET_LEN - 5);
        pkt[3] = (pkt[3] & 0xCF) | 0x20; // afc = 2 (adaptation field only)
        pkt[4] = (PACKET_LEN - 5) as u8;
        pkt[5 + old_af_len..PACKET_LEN].fill(0xFF);
    } else {
        pkt[0] = SYNC_BYTE;
        pkt[1] = 0x1F;
        pkt[2] = 0xFF;
        pkt[3] = 0x10; // afc = 1, cc = 0
        pkt[4..PACKET_LEN].fill(0xFF);
    }
}

/// Re-number MPEG-TS `continuity_counter` values for `target_pid` across the
/// whole stream per ISO/IEC 13818-1 §2.4.3.2 (increments only on packets that
/// carry a payload, `afc == 1 || afc == 3`).
fn fix_continuity_counters(out: &mut [u8], target_pid: u16) {
    let mut started = false;
    let mut cc: u8 = 0;
    for pkt in out.chunks_exact_mut(PACKET_LEN) {
        let pid = (((pkt[1] & 0x1F) as u16) << 8) | pkt[2] as u16;
        if pid != target_pid {
            continue;
        }
        let afc = (pkt[3] >> 4) & 0x3;
        let has_payload = afc == 0x1 || afc == 0x3;
        if !started {
            cc = pkt[3] & 0x0F;
            started = true;
        } else if has_payload {
            cc = (cc + 1) & 0x0F;
        }
        pkt[3] = (pkt[3] & 0xF0) | cc;
    }
}

/// Write decrypted ES bytes back into `out`, using exact per-PES adaptation
/// field stuffing whenever removing SAMPLE-AES emulation-prevention bytes
/// shrank a PES chunk.
fn scatter_pes_es(
    out: &mut [u8],
    target_pid: u16,
    chunks: &[PesChunk],
    decrypted_es: &[u8],
    removed_offsets: &[usize],
) {
    let mut rem_idx = 0usize;
    let mut dec_cursor = 0usize;
    let mut need_cc_fix = false;

    for chunk in chunks {
        let mut removed_in_chunk = 0usize;
        while rem_idx < removed_offsets.len() && removed_offsets[rem_idx] < chunk.es_end {
            removed_in_chunk += 1;
            rem_idx += 1;
        }
        let orig_es_len = chunk.es_end - chunk.es_start;
        let new_es_len = orig_es_len - removed_in_chunk;
        let dec_slice = &decrypted_es[dec_cursor..dec_cursor + new_es_len];
        dec_cursor += new_es_len;

        if removed_in_chunk == 0 {
            let mut pos = 0usize;
            for span in &chunk.spans {
                let take = span.total_payload_len - span.pes_hdr_len;
                if take > 0 {
                    let dst = span.payload_off + span.pes_hdr_len;
                    out[dst..dst + take].copy_from_slice(&dec_slice[pos..pos + take]);
                    pos += take;
                }
            }
            continue;
        }

        if chunk.pes_len_orig != 0 {
            let updated = chunk.pes_len_orig.saturating_sub(removed_in_chunk as u16);
            out[chunk.pes_len_file_off..chunk.pes_len_file_off + 2]
                .copy_from_slice(&updated.to_be_bytes());
        }

        let mut pos = 0usize;
        let mut pkt_payload_buf = Vec::with_capacity(PACKET_LEN);
        for span in &chunk.spans {
            let avail = span.total_payload_len - span.pes_hdr_len;
            let take = avail.min(dec_slice.len() - pos);

            if take == avail {
                if take > 0 {
                    let dst = span.payload_off + span.pes_hdr_len;
                    out[dst..dst + take].copy_from_slice(&dec_slice[pos..pos + take]);
                    pos += take;
                }
            } else if take > 0 || span.pes_hdr_len > 0 {
                pkt_payload_buf.clear();
                if span.pes_hdr_len > 0 {
                    pkt_payload_buf.extend_from_slice(
                        &out[span.payload_off..span.payload_off + span.pes_hdr_len],
                    );
                }
                pkt_payload_buf.extend_from_slice(&dec_slice[pos..pos + take]);
                pos += take;
                pad_ts_packet_adaptation(
                    &mut out[span.pkt_off..span.pkt_off + PACKET_LEN],
                    &pkt_payload_buf,
                );
            } else {
                neutralize_empty_ts_packet(&mut out[span.pkt_off..span.pkt_off + PACKET_LEN]);
                need_cc_fix = true;
            }
        }
    }

    if need_cc_fix {
        fix_continuity_counters(out, target_pid);
    }
}

fn split_annexb_exact(es: &[u8]) -> Vec<(core::ops::Range<usize>, core::ops::Range<usize>)> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 2 < es.len() {
        if es[i] == 0 && es[i + 1] == 0 && es[i + 2] == 1 {
            let (sc_start, sc_len) = if i > 0 && es[i - 1] == 0 {
                (i - 1, 4)
            } else {
                (i, 3)
            };
            starts.push((sc_start, sc_len));
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(starts.len());
    for (idx, &(sc_start, sc_len)) in starts.iter().enumerate() {
        let nal_start = sc_start + sc_len;
        let nal_end = starts.get(idx + 1).map(|&(s, _)| s).unwrap_or(es.len());
        out.push((sc_start..nal_start, nal_start..nal_end));
    }
    out
}

fn decrypt_h264_es_tracked(
    es: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Result<(Vec<u8>, Vec<usize>)> {
    let parts = split_annexb_exact(es);
    let mut out = Vec::with_capacity(es.len());
    let mut removed = Vec::new();

    if let Some((first_sc, _)) = parts.first() {
        if first_sc.start > 0 {
            out.extend_from_slice(&es[..first_sc.start]);
        }
    } else {
        out.extend_from_slice(es);
        return Ok((out, removed));
    }

    for (sc_range, nal_range) in parts {
        out.extend_from_slice(&es[sc_range]);
        let nal = &es[nal_range.clone()];
        let (decrypted, rel_removed) = h264_decrypt_nal_with_removed(key, iv, nal);
        if decrypted.len() + rel_removed.len() != nal.len() {
            return Err(Error::InvalidInput(
                "ts sample-aes: internal mismatch between decrypted H.264 NAL length and removed \
                 emulation-prevention byte count",
            ));
        }
        out.extend_from_slice(&decrypted);
        for r in rel_removed {
            removed.push(nal_range.start + r);
        }
    }

    if out.len() + removed.len() != es.len() {
        return Err(Error::InvalidInput(
            "ts sample-aes: H.264 elementary stream length accounting mismatch after NAL-by-NAL \
             decrypt",
        ));
    }
    Ok((out, removed))
}

fn decrypt_aac_es(es: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(es.len());
    let mut i = 0usize;
    while i < es.len() {
        let frame = &es[i..];
        if frame.len() < 7 || frame[0] != 0xFF || frame[1] & 0xF0 != 0xF0 {
            return Err(Error::InvalidInput(
                "ts sample-aes: ADTS sync word not found at expected frame boundary",
            ));
        }
        let frame_len = (((frame[3] & 0x03) as usize) << 11)
            | ((frame[4] as usize) << 3)
            | ((frame[5] >> 5) as usize);
        if frame_len < adts_header_len(frame)? || i + frame_len > es.len() {
            return Err(Error::InvalidInput(
                "ts sample-aes: ADTS frame_length runs past the elementary stream",
            ));
        }
        let decrypted = aac_decrypt_frame(key, iv, &frame[..frame_len])?;
        if decrypted.len() != frame_len {
            return Err(Error::InvalidInput(
                "ts sample-aes: decrypted AAC frame length differs from its ADTS frame_length \
                 (should be impossible -- AAC sample-aes never changes byte count)",
            ));
        }
        out.extend_from_slice(&decrypted);
        i += frame_len;
    }
    Ok(out)
}

fn decode_synchsafe(b: &[u8]) -> usize {
    (((b[0] & 0x7F) as usize) << 21)
        | (((b[1] & 0x7F) as usize) << 14)
        | (((b[2] & 0x7F) as usize) << 7)
        | ((b[3] & 0x7F) as usize)
}

fn encode_synchsafe(val: usize) -> [u8; 4] {
    [
        ((val >> 21) & 0x7F) as u8,
        ((val >> 14) & 0x7F) as u8,
        ((val >> 7) & 0x7F) as u8,
        (val & 0x7F) as u8,
    ]
}

/// Strip `PRIV com.apple.streaming.audioDescription` (SAMPLE-AES setup marker)
/// from an ID3v2.3/2.4 tag while preserving other frames such as
/// `PRIV com.apple.streaming.transportStreamTimestamp`.
fn strip_audio_description_id3(tag: &[u8], out: &mut Vec<u8>) {
    if tag.len() < 10 {
        return;
    }
    let ver = tag[3];
    let flags = tag[5];
    // Only rewrite standard ID3v2.3/v2.4 tags without extended header/footer;
    // pass any unusual ID3v2 variant through untouched.
    if (ver != 3 && ver != 4) || (flags & 0x50) != 0 {
        out.extend_from_slice(tag);
        return;
    }

    let mut kept = Vec::with_capacity(tag.len() - 10);
    let mut pos = 10usize;
    while pos + 10 <= tag.len() {
        let fid = &tag[pos..pos + 4];
        if fid == [0, 0, 0, 0] {
            break;
        }
        let fsz = if ver == 4 {
            decode_synchsafe(&tag[pos + 4..pos + 8])
        } else {
            u32::from_be_bytes([tag[pos + 4], tag[pos + 5], tag[pos + 6], tag[pos + 7]]) as usize
        };
        if pos + 10 + fsz > tag.len() {
            // Malformed frame inside tag: keep the original tag intact.
            out.extend_from_slice(tag);
            return;
        }
        let body = &tag[pos + 10..pos + 10 + fsz];
        if !(fid == b"PRIV" && body.starts_with(AUDIO_DESCRIPTION_OWNER)) {
            kept.extend_from_slice(&tag[pos..pos + 10 + fsz]);
        }
        pos += 10 + fsz;
    }

    if !kept.is_empty() {
        out.extend_from_slice(&tag[..6]);
        out.extend_from_slice(&encode_synchsafe(kept.len()));
        out.extend_from_slice(&kept);
    }
}

/// True when `input` looks like HLS packed audio (ID3v2 header or ADTS AAC
/// sync word) rather than an MPEG-TS stream.
pub(crate) fn looks_like_packed_audio(input: &[u8]) -> bool {
    if input.len() >= 10 && &input[..3] == b"ID3" {
        let sz = decode_synchsafe(&input[6..10]);
        return 10 + sz <= input.len();
    }
    if input.len() >= 7 && input[0] == 0xFF && (input[1] & 0xF0) == 0xF0 {
        let flen = (((input[3] & 0x03) as usize) << 11)
            | ((input[4] as usize) << 3)
            | ((input[5] >> 5) as usize);
        return flen >= 7 && flen <= input.len();
    }
    false
}

/// Decrypt an HLS SAMPLE-AES packed-audio stream (concatenated ID3v2 tags +
/// ADTS AAC frames, such as FairPlay `.aac` or Amazon FairPlay packed audio).
pub(crate) fn decrypt_packed_audio_sample_aes(
    input: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut pos = 0usize;
    let mut frame_count = 0usize;

    while pos < input.len() {
        if pos + 10 <= input.len() && &input[pos..pos + 3] == b"ID3" {
            let sz = decode_synchsafe(&input[pos + 6..pos + 10]);
            let total = 10usize
                .checked_add(sz)
                .ok_or(Error::InvalidInput("sample-aes audio: ID3 tag size overflow"))?;
            if pos + total > input.len() {
                return Err(Error::InvalidInput(
                    "sample-aes audio: ID3 tag runs past end of input",
                ));
            }
            strip_audio_description_id3(&input[pos..pos + total], &mut out);
            pos += total;
        } else if pos + 7 <= input.len() && input[pos] == 0xFF && (input[pos + 1] & 0xF0) == 0xF0 {
            let frame = &input[pos..];
            let frame_len = (((frame[3] & 0x03) as usize) << 11)
                | ((frame[4] as usize) << 3)
                | ((frame[5] >> 5) as usize);
            if frame_len < adts_header_len(frame)? || pos + frame_len > input.len() {
                return Err(Error::InvalidInput(
                    "sample-aes audio: ADTS frame_length runs past end of input",
                ));
            }
            let decrypted = aac_decrypt_frame(key, iv, &frame[..frame_len])?;
            out.extend_from_slice(&decrypted);
            pos += frame_len;
            frame_count += 1;
        } else {
            return Err(Error::InvalidInput(
                "sample-aes audio: unexpected bytes (neither ID3v2 tag nor ADTS AAC sync word)",
            ));
        }
    }

    if frame_count == 0 {
        return Err(Error::InvalidInput(
            "sample-aes audio: input contains no ADTS AAC frames",
        ));
    }
    Ok(out)
}

pub(crate) fn decrypt_ts_sample_aes(
    input: &[u8],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> Result<Vec<u8>> {
    if looks_like_packed_audio(input) {
        return decrypt_packed_audio_sample_aes(input, key, iv);
    }

    if input.len() < PACKET_LEN || input[0] != SYNC_BYTE || input.len() % PACKET_LEN != 0 {
        return Err(Error::InvalidInput(
            "ts sample-aes: input is not a clean 188-byte-packet-aligned MPEG-TS stream or \
             ID3/ADTS packed-audio stream",
        ));
    }

    let pmt_pid = find_pmt_pid(input)?;
    let mut out = input.to_vec();
    let streams = patch_all_pmts(&mut out, pmt_pid)?;

    let video_pids: Vec<u16> = streams
        .iter()
        .filter(|s| s.stream_type == STREAM_TYPE_H264_PROTECTED)
        .map(|s| s.pid)
        .collect();
    let audio_pids: Vec<u16> = streams
        .iter()
        .filter(|s| s.stream_type == STREAM_TYPE_AAC_PROTECTED)
        .map(|s| s.pid)
        .collect();

    if video_pids.is_empty() && audio_pids.is_empty() {
        let unsupported_protected = streams.iter().any(|s| matches!(s.stream_type, 0xC1 | 0xC2));
        if unsupported_protected {
            return Err(Error::InvalidInput(
                "ts sample-aes: stream is SAMPLE-AES-protected but only carries AC-3/Enhanced \
                 AC-3 (0xC1/0xC2) protected streams -- not yet supported (only H.264 video and \
                 AAC audio are)",
            ));
        }
        return Err(Error::InvalidInput(
            "ts sample-aes: PMT carries no SAMPLE-AES-protected stream_type (0xDB/0xCF) -- \
             not a SAMPLE-AES-protected TS stream",
        ));
    }

    for vpid in video_pids {
        let gathered = gather_pes_es(input, vpid)?;
        let (decrypted, removed) = decrypt_h264_es_tracked(&gathered.data, key, iv)?;
        scatter_pes_es(&mut out, vpid, &gathered.chunks, &decrypted, &removed);
    }
    for apid in audio_pids {
        let gathered = gather_pes_es(input, apid)?;
        let decrypted = decrypt_aac_es(&gathered.data, key, iv)?;
        scatter_pes_es(&mut out, apid, &gathered.chunks, &decrypted, &[]);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sample_aes::aac_encrypt_frame;
    use alloc::vec;

    #[test]
    fn crc32_mpeg2_matches_a_known_reference_value() {
        assert_eq!(crc32_mpeg2(b"123456789"), 0x0376_E6E7);
    }

    fn ts_packet(pid: u16, pusi: bool, cc: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0xFFu8; PACKET_LEN];
        pkt[0] = SYNC_BYTE;
        pkt[1] = ((pusi as u8) << 6) | ((pid >> 8) as u8 & 0x1F);
        pkt[2] = (pid & 0xFF) as u8;
        pkt[3] = 0x10 | (cc & 0xF);
        let n = payload.len().min(PACKET_LEN - 4);
        pkt[4..4 + n].copy_from_slice(&payload[..n]);
        pkt
    }

    #[test]
    fn parse_packet_reads_pid_and_pusi() {
        let mut buf = ts_packet(0x100, true, 3, b"hello");
        buf.resize(PACKET_LEN, 0xFF);
        let pkt = parse_packet(&buf, 0).unwrap();
        assert_eq!(pkt.pid, 0x100);
        assert!(pkt.payload_unit_start);
        assert_eq!(&pkt.payload[..5], b"hello");
    }

    #[test]
    fn split_annexb_exact_covers_the_whole_input_byte_for_byte() {
        let mut es = Vec::new();
        es.extend_from_slice(&[0, 0, 1, 0x67, 0xAA, 0xBB]);
        es.extend_from_slice(&[0, 0, 0, 1, 0x41, 0xCC, 0xDD]);
        let parts = split_annexb_exact(&es);
        assert_eq!(parts.len(), 2);
        let mut rebuilt = Vec::new();
        for (sc, nal) in &parts {
            rebuilt.extend_from_slice(&es[sc.clone()]);
            rebuilt.extend_from_slice(&es[nal.clone()]);
        }
        assert_eq!(rebuilt, es);
        assert_eq!(&es[parts[0].1.clone()], &[0x67, 0xAA, 0xBB]);
        assert_eq!(&es[parts[1].1.clone()], &[0x41, 0xCC, 0xDD]);
    }

    #[test]
    fn malformed_pat_pointer_field_does_not_panic() {
        let pkt = ts_packet(0, true, 0, &[0xFF, 0x00, 0xB0]);
        assert!(find_pmt_pid(&pkt).is_err());
    }

    #[test]
    fn malformed_pmt_does_not_panic() {
        let mut p = vec![0x00u8, 0x02, 0xB0, 0xFF, 0, 0, 0, 0, 0, 0, 0xF0, 0x00];
        p.extend_from_slice(&[0x1B, 0xE1, 0x00, 0xF0, 0xFF]);
        let mut pkt = ts_packet(0x100, true, 0, &p);
        assert!(patch_all_pmts(&mut pkt, 0x100).is_err());
        let mut pkt = ts_packet(0x100, true, 0, &[0xFF]);
        assert!(patch_all_pmts(&mut pkt, 0x100).is_err());
    }

    #[test]
    fn decrypt_ts_sample_aes_rejects_non_ts_input() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        assert!(decrypt_ts_sample_aes(b"not a ts file", &key, &iv).is_err());
    }

    #[test]
    fn packed_audio_strips_audio_description_and_decrypts_adts() {
        let key = [0x3Cu8; 16];
        let iv = [0x11u8; 16];

        // Build one valid 70-byte ADTS frame (7-byte header + 63-byte body).
        let frame_len = 70usize;
        let mut clear_adts = vec![0xABu8; frame_len];
        clear_adts[0] = 0xFF;
        clear_adts[1] = 0xF1; // MPEG-4, no CRC (7-byte header)
        clear_adts[2] = 0x50;
        clear_adts[3] = 0x80 | ((frame_len >> 11) & 0x03) as u8;
        clear_adts[4] = ((frame_len >> 3) & 0xFF) as u8;
        clear_adts[5] = (((frame_len & 0x07) << 5) | 0x1F) as u8;
        clear_adts[6] = 0xFC;
        let enc_adts = aac_encrypt_frame(&key, &iv, &clear_adts).unwrap();

        // Build an ID3v2.4 tag with transportStreamTimestamp + audioDescription.
        let mut ts_priv = Vec::new();
        let ts_body = [
            b"com.apple.streaming.transportStreamTimestamp\0".as_slice(),
            &[0, 0, 0, 0, 0, 0x0D, 0x99, 0xF4],
        ]
        .concat();
        ts_priv.extend_from_slice(b"PRIV");
        ts_priv.extend_from_slice(&encode_synchsafe(ts_body.len()));
        ts_priv.extend_from_slice(&[0, 0]);
        ts_priv.extend_from_slice(&ts_body);

        let mut ad_priv = Vec::new();
        let ad_body = [
            AUDIO_DESCRIPTION_OWNER,
            b"zaac\x00\x00\x01\x02\x13\x90".as_slice(),
        ]
        .concat();
        ad_priv.extend_from_slice(b"PRIV");
        ad_priv.extend_from_slice(&encode_synchsafe(ad_body.len()));
        ad_priv.extend_from_slice(&[0, 0]);
        ad_priv.extend_from_slice(&ad_body);

        let mut enc_stream = Vec::new();
        enc_stream.extend_from_slice(b"ID3\x04\x00\x00");
        enc_stream.extend_from_slice(&encode_synchsafe(ts_priv.len() + ad_priv.len()));
        enc_stream.extend_from_slice(&ts_priv);
        enc_stream.extend_from_slice(&ad_priv);
        enc_stream.extend_from_slice(&enc_adts);

        let dec_stream = decrypt_ts_sample_aes(&enc_stream, &key, &iv).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(b"ID3\x04\x00\x00");
        expected.extend_from_slice(&encode_synchsafe(ts_priv.len()));
        expected.extend_from_slice(&ts_priv);
        expected.extend_from_slice(&clear_adts);
        assert_eq!(dec_stream, expected);
    }

    #[test]
    fn pad_ts_packet_adaptation_handles_1_2_and_many_pad_bytes() {
        for pad in [1usize, 2, 3, 10, 100] {
            let mut pkt = ts_packet(0x101, false, 1, &[0xAAu8; 184]);
            let payload_len = 184 - pad;
            let new_payload = vec![0x55u8; payload_len];
            pad_ts_packet_adaptation(&mut pkt, &new_payload);
            let parsed = parse_packet(&pkt, 0).unwrap();
            assert_eq!(parsed.pid, 0x101);
            assert_eq!(parsed.payload, new_payload.as_slice());
        }
    }
}
