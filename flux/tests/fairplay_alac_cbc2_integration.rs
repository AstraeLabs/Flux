#![cfg(all(feature = "cli", feature = "cenc"))]

use std::path::PathBuf;

use aes::cipher::{BlockEncryptMut, KeyIvInit};
use flux::cli::{self, Args};
use flux::init_segment::{MovieBox, SampleEntryVariant, StblChild};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;

fn unique_temp_path(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (stem, ext) = name
        .rsplit_once('.')
        .expect("fixture output name must have an extension");
    std::env::temp_dir().join(format!(
        "flux-fp-{}-{stem}-{nanos}.{ext}",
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

/// Encrypt full 16-byte blocks in AES-128-CBC (CBCS full-sample audio encryption; trailing <16 bytes stay clear).
fn encrypt_cbcs_audio(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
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

fn build_ftyp() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"isom");
    b.extend_from_slice(&0x200u32.to_be_bytes());
    b.extend_from_slice(b"isomiso6mp41");
    mp4_box(b"ftyp", &b)
}

fn build_sinf(orig_fmt: &[u8; 4], scheme: &[u8; 4], constant_iv: Option<&[u8; 16]>) -> Vec<u8> {
    let frma = mp4_box(b"frma", orig_fmt);
    let mut schm_body = Vec::new();
    schm_body.extend_from_slice(scheme);
    schm_body.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    let schm = full_box(b"schm", 0, 0, &schm_body);

    let mut sinf_body = Vec::new();
    sinf_body.extend_from_slice(&frma);
    sinf_body.extend_from_slice(&schm);

    if let Some(iv) = constant_iv {
        // tenc v1 with crypt=0, skip=0, isProtected=1, perSampleIVSize=0, default_KID=0, default_constant_IV=iv
        let mut tenc_body = Vec::new();
        tenc_body.push(0u8); // reserved
        tenc_body.push(0u8); // crypt/skip pattern (0:0 = full-block audio)
        tenc_body.push(1u8); // default_isProtected = 1
        tenc_body.push(0u8); // default_Per_Sample_IV_Size = 0
        tenc_body.extend_from_slice(&[0u8; 16]); // default_KID = all-zero
        tenc_body.push(16u8); // default_constant_IV_size = 16
        tenc_body.extend_from_slice(iv);
        let tenc = full_box(b"tenc", 1, 0, &tenc_body);
        let schi = mp4_box(b"schi", &tenc);
        sinf_body.extend_from_slice(&schi);
    }

    mp4_box(b"sinf", &sinf_body)
}

fn build_enca_entry(
    channels: u16,
    sample_size: u16,
    sample_rate: u32,
    codec_box: &[u8],
    sinf: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0u8; 6]); // reserved
    body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    body.extend_from_slice(&[0u8; 8]); // reserved
    body.extend_from_slice(&channels.to_be_bytes());
    body.extend_from_slice(&sample_size.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    body.extend_from_slice(&(sample_rate << 16).to_be_bytes());
    body.extend_from_slice(codec_box);
    body.extend_from_slice(sinf);
    mp4_box(b"enca", &body)
}

fn build_esds_aac_lc_44100_stereo() -> Vec<u8> {
    // Minimal valid ES_Descriptor with AudioSpecificConfig = 0x12 0x10 (AAC-LC, 44.1 kHz, 2 ch)
    let esds_body: [u8; 35] = [
        0x03, 0x19, 0x00, 0x01, 0x00, 0x04, 0x11, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8,
        0x00, 0x00, 0x03, 0xe8, 0x00, 0x05, 0x02, 0x12, 0x10, 0x06, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    full_box(b"esds", 0, 0, &esds_body[..27])
}

fn build_alac_cookie_24bit_96khz() -> Vec<u8> {
    // FullBox header (4 bytes version/flags=0) + 24-byte ALACSpecificConfig
    let mut cookie = vec![0u8; 28];
    cookie[4..8].copy_from_slice(&4096u32.to_be_bytes()); // frameLength
    cookie[9] = 24; // bitDepth = 24
    cookie[10] = 40; // pb
    cookie[11] = 10; // mb
    cookie[12] = 14; // kb
    cookie[13] = 2; // numChannels
    cookie[14..16].copy_from_slice(&255u16.to_be_bytes()); // maxRun
    cookie[16..20].copy_from_slice(&16384u32.to_be_bytes()); // maxFrameBytes
    cookie[20..24].copy_from_slice(&2_400_000u32.to_be_bytes()); // avgBitRate
    cookie[24..28].copy_from_slice(&96000u32.to_be_bytes()); // sampleRate
    mp4_box(b"alac", &cookie)
}

fn build_init_segment(timescale: u32, stsd_entries: &[Vec<u8>]) -> Vec<u8> {
    // mvhd v0
    let mut mvhd_body = vec![0u8; 96];
    mvhd_body[8..12].copy_from_slice(&timescale.to_be_bytes());
    mvhd_body[16..20].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
    mvhd_body[20..22].copy_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
    // unity matrix
    mvhd_body[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    mvhd_body[48..52].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    mvhd_body[64..68].copy_from_slice(&0x4000_0000u32.to_be_bytes());
    mvhd_body[92..96].copy_from_slice(&2u32.to_be_bytes()); // next_track_ID = 2
    let mvhd = full_box(b"mvhd", 0, 0, &mvhd_body);

    // tkhd v0
    let mut tkhd_body = vec![0u8; 80];
    tkhd_body[8..12].copy_from_slice(&1u32.to_be_bytes()); // track_ID = 1
    tkhd_body[28..30].copy_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    tkhd_body[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    tkhd_body[48..52].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    tkhd_body[64..68].copy_from_slice(&0x4000_0000u32.to_be_bytes());
    let tkhd = full_box(b"tkhd", 0, 3, &tkhd_body);

    // mdhd v0
    let mut mdhd_body = vec![0u8; 20];
    mdhd_body[8..12].copy_from_slice(&timescale.to_be_bytes());
    mdhd_body[16..18].copy_from_slice(&0x55c4u16.to_be_bytes()); // und
    let mdhd = full_box(b"mdhd", 0, 0, &mdhd_body);

    // hdlr
    let mut hdlr_body = Vec::new();
    hdlr_body.extend_from_slice(&0u32.to_be_bytes());
    hdlr_body.extend_from_slice(b"soun");
    hdlr_body.extend_from_slice(&[0u8; 12]);
    hdlr_body.extend_from_slice(b"SoundHandler\0");
    let hdlr = full_box(b"hdlr", 0, 0, &hdlr_body);

    // smhd + dinf + stbl
    let smhd = full_box(b"smhd", 0, 0, &[0u8; 4]);
    let url = full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::new();
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url);
    let dinf = mp4_box(b"dinf", &full_box(b"dref", 0, 0, &dref_body));

    let mut stsd_body = Vec::new();
    stsd_body.extend_from_slice(&(stsd_entries.len() as u32).to_be_bytes());
    for entry in stsd_entries {
        stsd_body.extend_from_slice(entry);
    }
    let stsd = full_box(b"stsd", 0, 0, &stsd_body);
    let stts = full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    let stsc = full_box(b"stsc", 0, 0, &0u32.to_be_bytes());
    let stsz = full_box(b"stsz", 0, 0, &[0u8; 8]);
    let stco = full_box(b"stco", 0, 0, &0u32.to_be_bytes());

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    let stbl = mp4_box(b"stbl", &stbl_body);

    let mut minf_body = Vec::new();
    minf_body.extend_from_slice(&smhd);
    minf_body.extend_from_slice(&dinf);
    minf_body.extend_from_slice(&stbl);
    let minf = mp4_box(b"minf", &minf_body);

    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    let trak = mp4_box(b"trak", &trak_body);

    // mvex/trex
    let mut trex_body = Vec::new();
    trex_body.extend_from_slice(&1u32.to_be_bytes()); // track_ID = 1
    trex_body.extend_from_slice(&1u32.to_be_bytes()); // default_sample_description_index = 1
    trex_body.extend_from_slice(&1024u32.to_be_bytes()); // default_sample_duration
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_size
    trex_body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_flags
    let mvex = mp4_box(b"mvex", &full_box(b"trex", 0, 0, &trex_body));

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mvhd);
    moov_body.extend_from_slice(&trak);
    moov_body.extend_from_slice(&mvex);
    let moov = mp4_box(b"moov", &moov_body);

    let mut out = build_ftyp();
    out.extend_from_slice(&moov);
    out
}

fn build_fragment(
    seq_num: u32,
    base_decode_time: u64,
    sample_desc_index: u32,
    sample_duration: u32,
    encrypted_samples: &[Vec<u8>],
) -> Vec<u8> {
    let mfhd = full_box(b"mfhd", 0, 0, &seq_num.to_be_bytes());

    // tfhd: default-base-is-moof (0x020000) | sample-description-index-present (0x000002)
    let mut tfhd_body = Vec::new();
    tfhd_body.extend_from_slice(&1u32.to_be_bytes()); // track_ID = 1
    tfhd_body.extend_from_slice(&sample_desc_index.to_be_bytes());
    let tfhd = full_box(b"tfhd", 0, 0x020002, &tfhd_body);

    let tfdt = full_box(b"tfdt", 1, 0, &base_decode_time.to_be_bytes());

    // Build trun with data-offset-present (0x000001) | sample-duration (0x000100) | sample-size (0x000200)
    // First compute moof size with placeholder data_offset = 0.
    let build_trun = |data_offset: i32| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(encrypted_samples.len() as u32).to_be_bytes());
        body.extend_from_slice(&data_offset.to_be_bytes());
        for s in encrypted_samples {
            body.extend_from_slice(&sample_duration.to_be_bytes());
            body.extend_from_slice(&(s.len() as u32).to_be_bytes());
        }
        full_box(b"trun", 0, 0x000301, &body)
    };

    let trun_placeholder = build_trun(0);
    let mut traf_body = Vec::new();
    traf_body.extend_from_slice(&tfhd);
    traf_body.extend_from_slice(&tfdt);
    traf_body.extend_from_slice(&trun_placeholder);
    let traf_placeholder = mp4_box(b"traf", &traf_body);

    let mut moof_body = Vec::new();
    moof_body.extend_from_slice(&mfhd);
    moof_body.extend_from_slice(&traf_placeholder);
    let moof_len = 8 + moof_body.len();
    let data_offset = (moof_len + 8) as i32; // moof size + mdat 8-byte header

    let trun = build_trun(data_offset);
    let mut traf_body = Vec::new();
    traf_body.extend_from_slice(&tfhd);
    traf_body.extend_from_slice(&tfdt);
    traf_body.extend_from_slice(&trun);
    let traf = mp4_box(b"traf", &traf_body);

    let mut moof_body = Vec::new();
    moof_body.extend_from_slice(&mfhd);
    moof_body.extend_from_slice(&traf);
    let moof = mp4_box(b"moof", &moof_body);

    let mut mdat_payload = Vec::new();
    for s in encrypted_samples {
        mdat_payload.extend_from_slice(s);
    }
    let mdat = mp4_box(b"mdat", &mdat_payload);

    let mut out = moof;
    out.extend_from_slice(&mdat);
    out
}

fn find_box<'a>(data: &'a [u8], wanted: &[u8; 4]) -> Option<&'a [u8]> {
    let mut off = 0usize;
    while off + 8 <= data.len() {
        let size = u32::from_be_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        if size < 8 || off + size > data.len() {
            return None;
        }
        if &data[off + 4..off + 8] == wanted {
            return Some(&data[off..off + size]);
        }
        off += size;
    }
    None
}

fn first_stsd_entry(moov: &MovieBox) -> &SampleEntryVariant {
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
    stbl.children
        .iter()
        .find_map(|c| match c {
            StblChild::Stsd(s) => s.entries.first(),
            _ => None,
        })
        .expect("stbl must contain stsd with at least one entry")
}

fn find_box_payload<'a>(data: &'a [u8], wanted: &[u8; 4]) -> Option<&'a [u8]> {
    find_box(data, wanted).map(|b| &b[8..])
}

#[test]
fn fairplay_cbc2_aac_progressive_decrypts_with_external_iv_key() {
    let key: [u8; 16] = [
        0x7e, 0x2e, 0x8f, 0x58, 0xa2, 0xa7, 0x0d, 0x30, 0xd2, 0xb9, 0x2c, 0xf3, 0xe2, 0xf8, 0xdb,
        0x87,
    ];
    let iv: [u8; 16] = [
        0xf7, 0xa1, 0x31, 0xdc, 0xdd, 0xef, 0x41, 0xfc, 0x32, 0x53, 0x6e, 0xac, 0xc5, 0x6d, 0x39,
        0x63,
    ];

    // 2 samples: one 53-byte (3 full blocks + 5 clear trailing bytes), one 48-byte (exact 3 blocks)
    let plain_s1: Vec<u8> = (0u8..53).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
    let plain_s2: Vec<u8> = (0u8..48).map(|i| i.wrapping_mul(13).wrapping_add(5)).collect();
    let enc_s1 = encrypt_cbcs_audio(&plain_s1, &key, &iv);
    let enc_s2 = encrypt_cbcs_audio(&plain_s2, &key, &iv);

    let esds = build_esds_aac_lc_44100_stereo();
    let sinf = build_sinf(b"mp4a", b"cbc2", None); // no tenc box!
    let enca = build_enca_entry(2, 16, 44100, &esds, &sinf);

    let mut file_bytes = build_init_segment(44100, &[enca]);
    file_bytes.extend_from_slice(&build_fragment(1, 0, 1, 1024, &[enc_s1, enc_s2]));

    let inp = unique_temp_path("cbc2-in.mp4");
    let out = unique_temp_path("cbc2-out.mp4");
    std::fs::write(&inp, &file_bytes).unwrap();

    let args = base_args(
        inp.clone(),
        out.clone(),
        vec![format!("{}:{}", hex_16(&iv), hex_16(&key))],
    );
    cli::run(args).expect("FairPlay cbc2 progressive decrypt must succeed");

    let out_bytes = std::fs::read(&out).unwrap();
    let moov_raw = find_box(&out_bytes, b"moov").expect("output must contain moov");
    let moov = <MovieBox as bitforge::Parse>::parse(moov_raw).expect("output moov must parse");
    assert!(
        matches!(first_stsd_entry(&moov), SampleEntryVariant::Mp4a(_)),
        "output sample entry must be clear mp4a"
    );

    let mdat_payload = find_box_payload(&out_bytes, b"mdat").expect("output must contain mdat");
    let mut expected = plain_s1;
    expected.extend_from_slice(&plain_s2);
    assert_eq!(mdat_payload, expected.as_slice());

    let _ = std::fs::remove_file(&inp);
    let _ = std::fs::remove_file(&out);
}

#[test]
fn fairplay_cbc2_fragments_info_decrypts_bare_fragment() {
    let key: [u8; 16] = [0x11; 16];
    let iv: [u8; 16] = [0x22; 16];

    let plain_s1: Vec<u8> = (0u8..39).map(|i| i ^ 0x5a).collect();
    let plain_s2: Vec<u8> = (0u8..64).map(|i| i.wrapping_add(0x20)).collect();
    let enc_s1 = encrypt_cbcs_audio(&plain_s1, &key, &iv);
    let enc_s2 = encrypt_cbcs_audio(&plain_s2, &key, &iv);

    let esds = build_esds_aac_lc_44100_stereo();
    let sinf = build_sinf(b"mp4a", b"cbc2", None);
    let enca = build_enca_entry(2, 16, 44100, &esds, &sinf);

    let init_bytes = build_init_segment(44100, &[enca]);
    let frag_bytes = build_fragment(1, 0, 1, 1024, &[enc_s1, enc_s2]);

    let init_path = unique_temp_path("cbc2-init.mp4");
    let frag_path = unique_temp_path("cbc2-frag.m4s");
    let out_path = unique_temp_path("cbc2-frag-out.m4s");
    std::fs::write(&init_path, &init_bytes).unwrap();
    std::fs::write(&frag_path, &frag_bytes).unwrap();

    let args = Args {
        fragments_info: Some(init_path.clone()),
        ..base_args(
            frag_path.clone(),
            out_path.clone(),
            vec![format!("{}:{}", hex_16(&iv), hex_16(&key))],
        )
    };
    cli::run(args).expect("FairPlay cbc2 --fragments-info decrypt must succeed");

    let out_bytes = std::fs::read(&out_path).unwrap();
    let mdat_payload = find_box_payload(&out_bytes, b"mdat").expect("fragment must contain mdat");
    let mut expected = plain_s1;
    expected.extend_from_slice(&plain_s2);
    assert_eq!(mdat_payload, expected.as_slice());

    let _ = std::fs::remove_file(&init_path);
    let _ = std::fs::remove_file(&frag_path);
    let _ = std::fs::remove_file(&out_path);
}

#[test]
fn fairplay_alac_multi_stsd_cbcs_progressive_and_fragments_info() {
    let pre_key: [u8; 16] = [
        0x32, 0xb8, 0xad, 0xe1, 0x76, 0x9e, 0x26, 0xb1, 0xff, 0xb8, 0x98, 0x63, 0x52, 0x79, 0x3f,
        0xc6,
    ];
    let pre_iv: [u8; 16] = [
        0x01, 0xfd, 0x9a, 0x7b, 0x55, 0xfb, 0x70, 0x21, 0xec, 0x2a, 0x74, 0x21, 0xe3, 0x8a, 0x21,
        0xf7,
    ];
    let main_key: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0x10, 0x20, 0x30, 0x40, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01, 0x02,
        0x03,
    ];
    let main_iv: [u8; 16] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];

    let mut plain_pre: Vec<u8> = (0u8..70).map(|i| i.wrapping_mul(3).wrapping_add(11)).collect();
    let mut plain_main_1: Vec<u8> = (0u8..85).map(|i| i.wrapping_mul(5).wrapping_add(2)).collect();
    let mut plain_main_2: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(9).wrapping_add(7)).collect();
    // Valid stereo ALAC frame headers (tag=ID_CPE(1), instance=0, 12 reserved zero bits -> 0x20 0x00 0x00)
    for frame in [&mut plain_pre, &mut plain_main_1, &mut plain_main_2] {
        frame[0] = 0x20;
        frame[1] = 0x00;
        frame[2] = 0x00;
    }

    let enc_pre = encrypt_cbcs_audio(&plain_pre, &pre_key, &pre_iv);
    let enc_main_1 = encrypt_cbcs_audio(&plain_main_1, &main_key, &main_iv);
    let enc_main_2 = encrypt_cbcs_audio(&plain_main_2, &main_key, &main_iv);

    let alac_box = build_alac_cookie_24bit_96khz();
    let sinf_1 = build_sinf(b"alac", b"cbcs", Some(&pre_iv));
    let sinf_2 = build_sinf(b"alac", b"cbcs", Some(&main_iv));
    // Intentionally put AudioSampleEntry.samplesize=16 (as Apple MP4 packagers often do) to verify
    // the true 24-bit depth and 96 kHz sample rate are recovered from the alac magic cookie.
    let enca_1 = build_enca_entry(2, 16, 96000, &alac_box, &sinf_1);
    let enca_2 = build_enca_entry(2, 16, 96000, &alac_box, &sinf_2);

    let init_bytes = build_init_segment(96000, &[enca_1, enca_2]);
    let frag_1 = build_fragment(1, 0, 1, 4096, &[enc_pre]);
    let frag_2 = build_fragment(2, 4096, 2, 4096, &[enc_main_1, enc_main_2]);

    let keys = vec![
        format!("{}:{}", hex_16(&pre_iv), hex_16(&pre_key)),
        format!("{}:{}", hex_16(&main_iv), hex_16(&main_key)),
    ];

    // 1) Progressive single-file decrypt across both stsd entries
    let mut full = init_bytes.clone();
    full.extend_from_slice(&frag_1);
    full.extend_from_slice(&frag_2);

    let full_in = unique_temp_path("alac-full-in.mp4");
    let full_out = unique_temp_path("alac-full-out.mp4");
    std::fs::write(&full_in, &full).unwrap();

    cli::run(base_args(full_in.clone(), full_out.clone(), keys.clone()))
        .expect("FairPlay ALAC multi-stsd progressive decrypt must succeed");

    let out_bytes = std::fs::read(&full_out).unwrap();
    let moov_raw = find_box(&out_bytes, b"moov").expect("output must contain moov");
    let moov = <MovieBox as bitforge::Parse>::parse(moov_raw).expect("output moov must parse");
    match first_stsd_entry(&moov) {
        SampleEntryVariant::Alac(alac) => {
            assert_eq!(alac.channelcount, 2);
            assert_eq!(alac.samplesize, 24);
            // AudioSampleEntry.samplerate is 16.16 fixed-point (wraps >65535 Hz); true 96 kHz lives in the alac magic cookie.
            assert_eq!(alac.samplerate >> 16, 96000 & 0xffff);
            assert_eq!(alac.config_boxes.len(), 1);
            assert_eq!(&alac.config_boxes[0].box_type, b"alac");
            assert_eq!(
                &alac.config_boxes[0].data[24..28],
                &96000u32.to_be_bytes(),
                "ALAC magic cookie must preserve 96 kHz Hi-Res sample rate"
            );
        }
        other => panic!("expected clear Alac sample entry, got {other:?}"),
    }

    // Verify Fmp4Demux reports the true 24-bit / 96 kHz Hi-Res metadata from the alac magic cookie.
    let demuxed = <flux::Fmp4Demux as bitforge::Unpackage>::unpackage(&mut flux::Fmp4Demux::new(), &out_bytes)
        .expect("demuxing decrypted Hi-Res ALAC must succeed");
    match &demuxed.tracks[0].spec.config {
        flux::CodecConfig::Alac {
            channel_count,
            sample_rate,
            sample_size,
            ..
        } => {
            assert_eq!(*channel_count, 2);
            assert_eq!(*sample_rate, 96000, "Hi-Res 96 kHz must come from alac magic cookie");
            assert_eq!(*sample_size, 24, "24-bit depth must come from alac magic cookie");
        }
        other => panic!("expected CodecConfig::Alac, got {other:?}"),
    }

    let mdat_payload = find_box_payload(&out_bytes, b"mdat").expect("output must contain mdat");
    let mut expected = plain_pre.clone();
    expected.extend_from_slice(&plain_main_1);
    expected.extend_from_slice(&plain_main_2);
    assert_eq!(mdat_payload, expected.as_slice());

    // 2) --fragments-info decrypt on each bare fragment (stsd index 1 and stsd index 2)
    let init_path = unique_temp_path("alac-init.mp4");
    let frag1_path = unique_temp_path("alac-frag1.m4s");
    let frag2_path = unique_temp_path("alac-frag2.m4s");
    let frag1_out = unique_temp_path("alac-frag1-out.m4s");
    let frag2_out = unique_temp_path("alac-frag2-out.m4s");
    std::fs::write(&init_path, &init_bytes).unwrap();
    std::fs::write(&frag1_path, &frag_1).unwrap();
    std::fs::write(&frag2_path, &frag_2).unwrap();

    cli::run(Args {
        fragments_info: Some(init_path.clone()),
        ..base_args(frag1_path.clone(), frag1_out.clone(), keys.clone())
    })
    .expect("ALAC --fragments-info frag1 (stsd 1 / prekey) must succeed");
    assert_eq!(
        find_box_payload(&std::fs::read(&frag1_out).unwrap(), b"mdat").unwrap(),
        plain_pre.as_slice()
    );

    cli::run(Args {
        fragments_info: Some(init_path.clone()),
        ..base_args(frag2_path.clone(), frag2_out.clone(), keys)
    })
    .expect("ALAC --fragments-info frag2 (stsd 2 / main key) must succeed");
    let mut expected_f2 = plain_main_1;
    expected_f2.extend_from_slice(&plain_main_2);
    assert_eq!(
        find_box_payload(&std::fs::read(&frag2_out).unwrap(), b"mdat").unwrap(),
        expected_f2.as_slice()
    );

    for p in [
        full_in, full_out, init_path, frag1_path, frag2_path, frag1_out, frag2_out,
    ] {
        let _ = std::fs::remove_file(&p);
    }
}

#[test]
fn fairplay_eac3_atmos_multi_stsd_cbcs_progressive_and_fragments_info() {
    let pre_key: [u8; 16] = [
        0x32, 0xb8, 0xad, 0xe1, 0x76, 0x9e, 0x26, 0xb1, 0xff, 0xb8, 0x98, 0x63, 0x52, 0x79, 0x3f,
        0xc6,
    ];
    let pre_iv: [u8; 16] = [
        0x01, 0xfd, 0x9a, 0x7b, 0x55, 0xfb, 0x70, 0x21, 0xec, 0x2a, 0x74, 0x21, 0xe3, 0x8a, 0x21,
        0xf7,
    ];
    let main_key: [u8; 16] = [
        0x51, 0x62, 0x73, 0x84, 0x95, 0xa6, 0xb7, 0xc8, 0xd9, 0xea, 0xfb, 0x0c, 0x1d, 0x2e, 0x3f,
        0x40,
    ];
    let main_iv: [u8; 16] = [
        0x19, 0x28, 0x37, 0x46, 0x55, 0x64, 0x73, 0x82, 0x91, 0xa0, 0xaf, 0xbe, 0xcd, 0xdc, 0xeb,
        0xfa,
    ];

    // E-AC-3 Atmos frames start with the 0x0B77 syncword.
    let mut plain_pre: Vec<u8> = (0u8..80).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
    let mut plain_main: Vec<u8> = (0u8..96).map(|i| i.wrapping_mul(11).wrapping_add(3)).collect();
    plain_pre[0] = 0x0b;
    plain_pre[1] = 0x77;
    plain_main[0] = 0x0b;
    plain_main[1] = 0x77;

    let enc_pre = encrypt_cbcs_audio(&plain_pre, &pre_key, &pre_iv);
    let enc_main = encrypt_cbcs_audio(&plain_main, &main_key, &main_iv);

    // Minimal valid dec3 box (768 kbps, 48 kHz, 5.1 + JOC Atmos flag)
    let dec3_box = mp4_box(b"dec3", &[0x0c, 0x00, 0x20, 0x0f, 0x00, 0x01, 0x10]);
    let sinf_1 = build_sinf(b"ec-3", b"cbcs", Some(&pre_iv));
    let sinf_2 = build_sinf(b"ec-3", b"cbcs", Some(&main_iv));
    let enca_1 = build_enca_entry(6, 16, 48000, &dec3_box, &sinf_1);
    let enca_2 = build_enca_entry(6, 16, 48000, &dec3_box, &sinf_2);

    let init_bytes = build_init_segment(48000, &[enca_1, enca_2]);
    let frag_1 = build_fragment(1, 0, 1, 1536, &[enc_pre]);
    let frag_2 = build_fragment(2, 1536, 2, 1536, &[enc_main]);

    let keys = vec![
        format!("{}:{}", hex_16(&pre_iv), hex_16(&pre_key)),
        format!("{}:{}", hex_16(&main_iv), hex_16(&main_key)),
    ];

    let mut full = init_bytes.clone();
    full.extend_from_slice(&frag_1);
    full.extend_from_slice(&frag_2);

    let full_in = unique_temp_path("eac3-atmos-in.mp4");
    let full_out = unique_temp_path("eac3-atmos-out.mp4");
    std::fs::write(&full_in, &full).unwrap();

    cli::run(base_args(full_in.clone(), full_out.clone(), keys.clone()))
        .expect("FairPlay E-AC-3 Atmos multi-stsd progressive decrypt must succeed");

    let out_bytes = std::fs::read(&full_out).unwrap();
    let moov_raw = find_box(&out_bytes, b"moov").expect("output must contain moov");
    let moov = <MovieBox as bitforge::Parse>::parse(moov_raw).expect("output moov must parse");
    match first_stsd_entry(&moov) {
        SampleEntryVariant::Ec3(ec3) => {
            assert_eq!(ec3.channelcount, 6);
            assert_eq!(ec3.samplerate >> 16, 48000);
        }
        other => panic!("expected clear Ec3 sample entry, got {other:?}"),
    }

    let mut expected = plain_pre.clone();
    expected.extend_from_slice(&plain_main);
    assert_eq!(find_box_payload(&out_bytes, b"mdat").unwrap(), expected.as_slice());

    let init_path = unique_temp_path("eac3-init.mp4");
    let frag2_path = unique_temp_path("eac3-frag2.m4s");
    let frag2_out = unique_temp_path("eac3-frag2-out.m4s");
    std::fs::write(&init_path, &init_bytes).unwrap();
    std::fs::write(&frag2_path, &frag_2).unwrap();

    cli::run(Args {
        fragments_info: Some(init_path.clone()),
        ..base_args(frag2_path.clone(), frag2_out.clone(), keys)
    })
    .expect("E-AC-3 Atmos --fragments-info decrypt must succeed");
    assert_eq!(
        find_box_payload(&std::fs::read(&frag2_out).unwrap(), b"mdat").unwrap(),
        plain_main.as_slice()
    );

    for p in [full_in, full_out, init_path, frag2_path, frag2_out] {
        let _ = std::fs::remove_file(&p);
    }
}

#[test]
fn fairplay_apac_spatial_audio_multi_stsd_cbcs_progressive_and_fragments_info() {
    let pre_key: [u8; 16] = [
        0x32, 0xb8, 0xad, 0xe1, 0x76, 0x9e, 0x26, 0xb1, 0xff, 0xb8, 0x98, 0x63, 0x52, 0x79, 0x3f,
        0xc6,
    ];
    let pre_iv: [u8; 16] = [
        0x01, 0xfd, 0x9a, 0x7b, 0x55, 0xfb, 0x70, 0x21, 0xec, 0x2a, 0x74, 0x21, 0xe3, 0x8a, 0x21,
        0xf7,
    ];
    let main_key: [u8; 16] = [
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let main_iv: [u8; 16] = [
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f,
        0x90,
    ];

    let plain_pre: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(13).wrapping_add(5)).collect();
    let plain_main: Vec<u8> = (0u8..96).map(|i| i.wrapping_mul(17).wrapping_add(9)).collect();

    let enc_pre = encrypt_cbcs_audio(&plain_pre, &pre_key, &pre_iv);
    let enc_main = encrypt_cbcs_audio(&plain_main, &main_key, &main_iv);

    // Apple Positional Audio Codec (APAC) opaque config box (`apmd`) preserved across unwrap
    let apmd_box = mp4_box(b"apmd", &[0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]);
    let sinf_1 = build_sinf(b"apac", b"cbcs", Some(&pre_iv));
    let sinf_2 = build_sinf(b"apac", b"cbcs", Some(&main_iv));
    let enca_1 = build_enca_entry(2, 16, 48000, &apmd_box, &sinf_1);
    let enca_2 = build_enca_entry(2, 16, 48000, &apmd_box, &sinf_2);

    let init_bytes = build_init_segment(48000, &[enca_1, enca_2]);
    let frag_1 = build_fragment(1, 0, 1, 1024, &[enc_pre]);
    let frag_2 = build_fragment(2, 1024, 2, 1024, &[enc_main]);

    let keys = vec![
        format!("{}:{}", hex_16(&pre_iv), hex_16(&pre_key)),
        format!("{}:{}", hex_16(&main_iv), hex_16(&main_key)),
    ];

    let mut full = init_bytes.clone();
    full.extend_from_slice(&frag_1);
    full.extend_from_slice(&frag_2);

    let full_in = unique_temp_path("apac-in.mp4");
    let full_out = unique_temp_path("apac-out.mp4");
    std::fs::write(&full_in, &full).unwrap();

    cli::run(base_args(full_in.clone(), full_out.clone(), keys.clone()))
        .expect("FairPlay APAC multi-stsd progressive decrypt must succeed");

    let out_bytes = std::fs::read(&full_out).unwrap();
    let moov_raw = find_box(&out_bytes, b"moov").expect("output must contain moov");
    let moov = <MovieBox as bitforge::Parse>::parse(moov_raw).expect("output moov must parse");
    match first_stsd_entry(&moov) {
        SampleEntryVariant::Apac(apac) => {
            assert_eq!(apac.channelcount, 2);
            assert_eq!(apac.samplerate >> 16, 48000);
            assert_eq!(apac.config_boxes.len(), 1);
            assert_eq!(&apac.config_boxes[0].box_type, b"apmd");
            assert_eq!(apac.config_boxes[0].data, vec![0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]);
        }
        other => panic!("expected clear Apac sample entry, got {other:?}"),
    }

    let mut expected = plain_pre.clone();
    expected.extend_from_slice(&plain_main);
    assert_eq!(find_box_payload(&out_bytes, b"mdat").unwrap(), expected.as_slice());

    let init_path = unique_temp_path("apac-init.mp4");
    let frag2_path = unique_temp_path("apac-frag2.m4s");
    let frag2_out = unique_temp_path("apac-frag2-out.m4s");
    std::fs::write(&init_path, &init_bytes).unwrap();
    std::fs::write(&frag2_path, &frag_2).unwrap();

    cli::run(Args {
        fragments_info: Some(init_path.clone()),
        ..base_args(frag2_path.clone(), frag2_out.clone(), keys)
    })
    .expect("APAC --fragments-info decrypt must succeed");
    assert_eq!(
        find_box_payload(&std::fs::read(&frag2_out).unwrap(), b"mdat").unwrap(),
        plain_main.as_slice()
    );

    for p in [full_in, full_out, init_path, frag2_path, frag2_out] {
        let _ = std::fs::remove_file(&p);
    }
}
