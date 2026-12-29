//! End-to-end integration tests covering:
//! 1. Dolby Vision / HDR sample-entry extra box + `dav1`/`dvh1` fourcc preservation (`72b6409`).
//! 2. CBCS zero-KID `tenc` + PSSH KID propagation into `stsd_tencs` (`041e20a`).
//! 3. Microsoft PIFF TrackEncryptionBox UUID (`8974dbce-...`) inside `schi` (Bento4 #1128).
//! 4. CLI `--sample-aes` packed-audio decryption end-to-end (`4f82514`).

#![cfg(all(feature = "cli", feature = "cenc"))]

use std::path::PathBuf;

use aes::cipher::{BlockEncryptMut, KeyIvInit, StreamCipher};
use flux::cli::{self, Args};
use flux::cenc::PIFF_TRACK_ENCRYPTION_UUID;
use flux::init_segment::{MovieBox, SampleEntryVariant, StblChild};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

const PIFF_SAMPLE_ENCRYPTION_UUID: [u8; 16] = [
    0xa2, 0x39, 0x4f, 0x52, 0x5a, 0x9b, 0x4f, 0x14, 0xa2, 0x44, 0x6c, 0x42, 0x7c, 0x64, 0x8d, 0xf4,
];

fn unique_temp_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (stem, ext) = name
        .rsplit_once('.')
        .expect("fixture output name must have an extension");
    std::env::temp_dir().join(format!(
        "flux-edge-{}-{stem}-{nanos}.{ext}",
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
    body[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index = 1
    body[24..26].copy_from_slice(&width.to_be_bytes());
    body[26..28].copy_from_slice(&height.to_be_bytes());
    body[28..32].copy_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution 72 dpi
    body[32..36].copy_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution 72 dpi
    body[40..42].copy_from_slice(&1u16.to_be_bytes()); // frame_count = 1
    body[74..76].copy_from_slice(&0x0018u16.to_be_bytes()); // depth = 24
    body[76..78].copy_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1
    for c in children {
        body.extend_from_slice(c);
    }
    mp4_box(fourcc, &body)
}

fn build_video_fmp4(
    stsd_entries: &[Vec<u8>],
    pssh_boxes: &[Vec<u8>],
    sample_data: &[u8],
    senc_box: Option<&[u8]>,
    timescale: u32,
) -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", b"iso5\x00\x00\x02\x00iso5iso6mp41");

    let mut mvhd_b = vec![0u8; 96];
    mvhd_b[8..12].copy_from_slice(&timescale.to_be_bytes());
    mvhd_b[92..96].copy_from_slice(&2u32.to_be_bytes());
    let mvhd = full_box(b"mvhd", 0, 0, &mvhd_b);

    let mut tkhd_b = vec![0u8; 80];
    tkhd_b[8..12].copy_from_slice(&1u32.to_be_bytes()); // track_id = 1
    tkhd_b[72..76].copy_from_slice(&(1920u32 << 16).to_be_bytes());
    tkhd_b[76..80].copy_from_slice(&(800u32 << 16).to_be_bytes());
    let tkhd = full_box(b"tkhd", 0, 3, &tkhd_b);

    let mut mdhd_b = vec![0u8; 20];
    mdhd_b[8..12].copy_from_slice(&timescale.to_be_bytes());
    let mdhd = full_box(b"mdhd", 0, 0, &mdhd_b);

    let mut hdlr_b = vec![0u8; 20];
    hdlr_b[4..8].copy_from_slice(b"vide");
    hdlr_b.extend_from_slice(b"VideoHandler\0");
    let hdlr = full_box(b"hdlr", 0, 0, &hdlr_b);

    let vmhd = full_box(b"vmhd", 0, 1, &[0u8; 8]);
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
    minf_b.extend_from_slice(&vmhd);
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
    trex_b.extend_from_slice(&1u32.to_be_bytes()); // track_id = 1
    trex_b.extend_from_slice(&1u32.to_be_bytes()); // default_sdi = 1
    trex_b.extend_from_slice(&1000u32.to_be_bytes()); // default_duration
    trex_b.extend_from_slice(&0u32.to_be_bytes());
    trex_b.extend_from_slice(&0u32.to_be_bytes());
    let mvex = mp4_box(b"mvex", &full_box(b"trex", 0, 0, &trex_b));

    let mut moov_b = Vec::new();
    moov_b.extend_from_slice(&mvhd);
    for p in pssh_boxes {
        moov_b.extend_from_slice(p);
    }
    moov_b.extend_from_slice(&trak);
    moov_b.extend_from_slice(&mvex);
    let moov = mp4_box(b"moov", &moov_b);

    // Fragment: moof + mdat
    let mfhd = full_box(b"mfhd", 0, 0, &1u32.to_be_bytes());
    let tfhd = full_box(b"tfhd", 0, 0x020000, &1u32.to_be_bytes()); // default-base-is-moof
    let tfdt = full_box(b"tfdt", 0, 0, &0u32.to_be_bytes());

    let make_moof = |data_offset: i32| -> Vec<u8> {
        let mut trun_b = Vec::new();
        trun_b.extend_from_slice(&1u32.to_be_bytes()); // sample_count = 1
        trun_b.extend_from_slice(&data_offset.to_be_bytes());
        trun_b.extend_from_slice(&(sample_data.len() as u32).to_be_bytes());
        // flags: data_offset_present (0x1) | sample_size_present (0x200)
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

    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&moov);
    out.extend_from_slice(&moof);
    out.extend_from_slice(&mdat);
    out
}

fn find_box_bytes<'a>(buf: &'a [u8], ty: &[u8; 4]) -> Option<&'a [u8]> {
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let sz = u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if sz < 8 || off + sz > buf.len() {
            break;
        }
        if &buf[off + 4..off + 8] == ty {
            return Some(&buf[off..off + sz]);
        }
        off += sz;
    }
    None
}

#[test]
fn progressive_decrypt_preserves_dav1_fourcc_and_dv_hdr_extra_boxes() {
    let kid = [0x51u8; 16];
    let key = [0x62u8; 16];
    let civ = [0x73u8; 16];
    let plaintext = b"AV1-DOLBY-VISION-SAMPLE-PAYLOAD-0123456789ABCDEF!!";
    let ciphertext = encrypt_cbcs_full(plaintext, &key, &civ);

    // Minimal valid av1C box (4-byte header with marker=1, profile=0, level=8, 10-bit).
    let av1c = mp4_box(b"av1C", &[0x81, 0x08, 0x4C, 0x00]);
    let dvvc = mp4_box(b"dvvC", &[0x01, 0x00, 0x14, 0x16, 0x00, 0x00]);
    let colr = mp4_box(b"colr", b"nclx\x00\x09\x00\x10\x00\x09\x00");
    let mdcv = mp4_box(b"mdcv", &[0xAAu8; 24]);
    let clli = mp4_box(b"clli", &[0x03, 0xE8, 0x01, 0x90]);

    let mut tenc_b = vec![0x00, 0x00, 0x01, 0x00]; // res, 0:0 pattern (full-block cbcs), prot=1, iv_sz=0
    tenc_b.extend_from_slice(&kid);
    tenc_b.push(16);
    tenc_b.extend_from_slice(&civ);
    let tenc = full_box(b"tenc", 1, 0, &tenc_b);
    let schm = full_box(b"schm", 0, 0, &[b"cbcs".as_slice(), &0x0001_0000u32.to_be_bytes()].concat());
    let sinf = mp4_box(
        b"sinf",
        &[mp4_box(b"frma", b"dav1"), schm, mp4_box(b"schi", &tenc)].concat(),
    );

    let encv = visual_sample_entry(b"encv", 1920, 800, &[av1c, dvvc.clone(), colr.clone(), mdcv.clone(), clli.clone(), sinf]);
    let input_bytes = build_video_fmp4(&[encv], &[], &ciphertext, None, 24000);

    let in_path = unique_temp_path("dav1-hdr-in.mp4");
    let out_path = unique_temp_path("dav1-hdr-out.mp4");
    std::fs::write(&in_path, &input_bytes).unwrap();

    let key_arg = format!("{}:{}", hex_16(&kid), hex_16(&key));
    cli::run(base_args(in_path.clone(), out_path.clone(), vec![key_arg]))
        .expect("dav1 CBCS progressive decrypt must succeed");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);

    // Decrypted plaintext must be present in mdat.
    let mdat = find_box_bytes(&out_bytes, b"mdat").expect("output must have mdat");
    assert_eq!(&mdat[8..], plaintext);

    // Parse output moov and assert `dav1` fourcc + all DV/HDR extra boxes survived and `sinf` is gone.
    let moov_raw = find_box_bytes(&out_bytes, b"moov").expect("output must have moov");
    assert!(!moov_raw.windows(4).any(|w| w == b"sinf" || w == b"encv"));
    use bitforge::Parse;
    let moov = MovieBox::parse(moov_raw).expect("output moov must parse");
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
        .expect("output must have stsd");
    match &stsd.entries[0] {
        SampleEntryVariant::Av01(av1) => {
            assert_eq!(&av1.codec_type, b"dav1", "dav1 fourcc must be preserved");
            let types: Vec<[u8; 4]> = av1.extra_boxes.iter().map(|b| b.box_type).collect();
            assert_eq!(types, vec![*b"dvvC", *b"colr", *b"mdcv", *b"clli"]);
            assert_eq!(av1.extra_boxes[0].data, dvvc[8..]);
            assert_eq!(av1.extra_boxes[1].data, colr[8..]);
            assert_eq!(av1.extra_boxes[2].data, mdcv[8..]);
            assert_eq!(av1.extra_boxes[3].data, clli[8..]);
        }
        other => panic!("expected Av01/dav1 sample entry, got {other:?}"),
    }
}

#[test]
fn cbcs_zero_kid_tenc_resolves_real_kid_from_pssh_in_stsd_tencs() {
    let real_kid = [0x91u8; 16];
    let key = [0xA2u8; 16];
    let civ = [0xB3u8; 16];
    let plaintext = b"CBCS-ZERO-KID-PSSH-PROPAGATION-TEST-PAYLOAD-12345!";
    let ciphertext = encrypt_cbcs_full(plaintext, &key, &civ);

    // Widevine v1 PSSH carrying real_kid while tenc has all-zero default_kid.
    let mut pssh_b = Vec::new();
    pssh_b.extend_from_slice(&[
        0xED, 0xEF, 0x8B, 0xA9, 0x79, 0xD6, 0x4A, 0xCE, 0xA3, 0xC8, 0x27, 0xDC, 0xD5, 0x1D, 0x21,
        0xED,
    ]);
    pssh_b.extend_from_slice(&1u32.to_be_bytes());
    pssh_b.extend_from_slice(&real_kid);
    pssh_b.extend_from_slice(&0u32.to_be_bytes());
    let pssh = full_box(b"pssh", 1, 0, &pssh_b);

    let av1c = mp4_box(b"av1C", &[0x81, 0x08, 0x4C, 0x00]);
    let mut tenc_b = vec![0x00, 0x00, 0x01, 0x00];
    tenc_b.extend_from_slice(&[0u8; 16]); // zero KID in tenc!
    tenc_b.push(16);
    tenc_b.extend_from_slice(&civ);
    let tenc = full_box(b"tenc", 1, 0, &tenc_b);
    let schm = full_box(b"schm", 0, 0, &[b"cbcs".as_slice(), &0x0001_0000u32.to_be_bytes()].concat());
    let sinf = mp4_box(
        b"sinf",
        &[mp4_box(b"frma", b"av01"), schm, mp4_box(b"schi", &tenc)].concat(),
    );
    let encv = visual_sample_entry(b"encv", 1920, 800, &[av1c, sinf]);
    let input_bytes = build_video_fmp4(&[encv], &[pssh], &ciphertext, None, 24000);

    let in_path = unique_temp_path("cbcs-zero-kid-in.mp4");
    let out_path = unique_temp_path("cbcs-zero-kid-out.mp4");
    std::fs::write(&in_path, &input_bytes).unwrap();

    // Supply ONLY real_kid:key (NOT civ:key!) — must succeed because real_kid
    // was propagated from PSSH to both crypto.tenc and crypto.stsd_tencs.
    let key_arg = format!("{}:{}", hex_16(&real_kid), hex_16(&key));
    cli::run(base_args(in_path.clone(), out_path.clone(), vec![key_arg]))
        .expect("CBCS zero-KID track with PSSH must decrypt using real KID");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);

    let mdat = find_box_bytes(&out_bytes, b"mdat").expect("output must have mdat");
    assert_eq!(&mdat[8..], plaintext);
}

#[test]
fn piff_track_encryption_uuid_box_in_schi_decrypts_end_to_end() {
    let kid = [0x44u8; 16];
    let key = [0x55u8; 16];
    let iv8 = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let plaintext = b"PIFF-UUID-TENC-SMOOTH-STREAMING-SAMPLE-PAYLOAD!!!!";
    let ciphertext = encrypt_ctr_8(plaintext, &key, &iv8);

    // PIFF TrackEncryptionBox UUID inside schi (no standard `tenc` box).
    let mut piff_tenc_body = Vec::new();
    piff_tenc_body.extend_from_slice(&PIFF_TRACK_ENCRYPTION_UUID);
    piff_tenc_body.extend_from_slice(&[0u8, 0, 0, 0]); // version=0, flags=0
    piff_tenc_body.extend_from_slice(&[0x00, 0x00, 0x01]); // AlgorithmID = 1 (AES-CTR)
    piff_tenc_body.push(8); // IV_size = 8
    piff_tenc_body.extend_from_slice(&kid);
    let piff_tenc = mp4_box(b"uuid", &piff_tenc_body);

    // PIFF SampleEncryptionBox UUID inside traf.
    let mut piff_senc_body = Vec::new();
    piff_senc_body.extend_from_slice(&PIFF_SAMPLE_ENCRYPTION_UUID);
    piff_senc_body.extend_from_slice(&[0u8, 0, 0, 0]); // version=0, flags=0
    piff_senc_body.extend_from_slice(&1u32.to_be_bytes()); // sample_count = 1
    piff_senc_body.extend_from_slice(&iv8);
    let piff_senc = mp4_box(b"uuid", &piff_senc_body);

    let av1c = mp4_box(b"av1C", &[0x81, 0x08, 0x4C, 0x00]);
    let schm = full_box(b"schm", 0, 0, &[b"piff".as_slice(), &0x0001_0001u32.to_be_bytes()].concat());
    let sinf = mp4_box(
        b"sinf",
        &[mp4_box(b"frma", b"av01"), schm, mp4_box(b"schi", &piff_tenc)].concat(),
    );
    let encv = visual_sample_entry(b"encv", 1920, 800, &[av1c, sinf]);
    let input_bytes = build_video_fmp4(&[encv], &[], &ciphertext, Some(&piff_senc), 24000);

    let in_path = unique_temp_path("piff-uuid-tenc-in.mp4");
    let out_path = unique_temp_path("piff-uuid-tenc-out.mp4");
    std::fs::write(&in_path, &input_bytes).unwrap();

    let key_arg = format!("{}:{}", hex_16(&kid), hex_16(&key));
    cli::run(base_args(in_path.clone(), out_path.clone(), vec![key_arg]))
        .expect("PIFF UUID TrackEncryptionBox track must decrypt end-to-end");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);

    let mdat = find_box_bytes(&out_bytes, b"mdat").expect("output must have mdat");
    assert_eq!(&mdat[8..], plaintext);
}

#[cfg(feature = "sample-aes")]
#[test]
fn cli_sample_aes_flag_decrypts_packed_id3_adts_aac_end_to_end() {
    let key = [0x3Cu8; 16];
    let iv = [0xD5u8; 16];

    // Build 2 clear 70-byte ADTS AAC frames and encrypt them with SAMPLE-AES.
    let mut clear_frames = Vec::new();
    let mut enc_frames = Vec::new();
    for fill in [0xAAu8, 0x55u8] {
        let flen = 70usize;
        let mut f = vec![fill; flen];
        f[0] = 0xFF;
        f[1] = 0xF1; // MPEG-4, no CRC (7-byte header)
        f[2] = 0x50;
        f[3] = 0x80 | ((flen >> 11) & 0x03) as u8;
        f[4] = ((flen >> 3) & 0xFF) as u8;
        f[5] = (((flen & 0x07) << 5) | 0x1F) as u8;
        f[6] = 0xFC;
        let ef = flux::aac_encrypt_frame(&key, &iv, &f).unwrap();
        clear_frames.extend_from_slice(&f);
        enc_frames.extend_from_slice(&ef);
    }

    // Wrap with an ID3v2.4 header carrying com.apple.streaming.audioDescription.
    let owner = b"com.apple.streaming.audioDescription\0zaac\x00\x00\x01\x02";
    let mut priv_frame = b"PRIV".to_vec();
    priv_frame.extend_from_slice(&[0, 0, 0, owner.len() as u8]);
    priv_frame.extend_from_slice(&[0, 0]);
    priv_frame.extend_from_slice(owner);

    let mut packed = b"ID3\x04\x00\x00".to_vec();
    packed.extend_from_slice(&[0, 0, 0, priv_frame.len() as u8]);
    packed.extend_from_slice(&priv_frame);
    packed.extend_from_slice(&enc_frames);

    let in_path = unique_temp_path("packed-sample-aes-in.aac");
    let out_path = unique_temp_path("packed-sample-aes-out.aac");
    std::fs::write(&in_path, &packed).unwrap();

    let mut args = base_args(
        in_path.clone(),
        out_path.clone(),
        vec![format!("{}:{}", hex_16(&iv), hex_16(&key))],
    );
    args.sample_aes_ts = true;
    cli::run(args).expect("CLI --sample-aes packed AAC decrypt must succeed");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let _ = std::fs::remove_file(&in_path);
    let _ = std::fs::remove_file(&out_path);

    assert_eq!(out_bytes, clear_frames);
}
