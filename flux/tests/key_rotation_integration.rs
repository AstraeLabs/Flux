//! Integration tests for same-KID key rotation (multiple `--key KID:KEY` entries for one KID).

use std::path::{Path, PathBuf};
use std::process::Command;

use flux::cli::{self, Args};

const KID: &str = "11223344556677889900aabbccddeeff";
const KEY_A: &str = "00112233445566778899aabbccddeeff";
const KEY_B: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const WRONG_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WRONG_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const AVC_MD5: &str = "5038fffc6f474271d8c89e4c8242ea12";
const AAC_MD5: &str = "dc21156bb871373826b2d76cb992abc2";

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corpus")
}

fn unique_temp_dir(stem: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("flux-keyrot-{}-{stem}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn base_args() -> Args {
    Args {
        help: None,
        version: None,
        in_positional: None,
        input: None,
        output: None,
        chunks: None,
        in_place: false,
        tfdt_rebase: false,
        tfdt_base: None,
        dump: false,
        json: false,
        extract_text: false,
        format: None,
        tracks: Vec::new(),
        keys: Vec::new(),
        key_file: None,
        fragments_info: None,
        ffmpeg_path: Some(PathBuf::from("nonexistent-ffmpeg-binary-for-native-test")),
        key_sanity_check: false,
        skip_key_sanity_check: false,
        writer_buf_kb: None,
        parallel_decrypt_min_kb: None,
        io_depth: None,
        no_profile: true,
        daemon: false,
        #[cfg(feature = "sample-aes")]
        aes128: false,
        #[cfg(feature = "sample-aes")]
        sample_aes_ts: false,
    }
}

/// Top-level boxes as `(fourcc, start, end)`.
fn top_boxes(data: &[u8]) -> Vec<([u8; 4], usize, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let ty: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        assert!(size >= 8 && pos + size <= data.len());
        out.push((ty, pos, pos + size));
        pos += size;
    }
    out
}

/// Split a self-contained fMP4 into `(init_bytes, vec_of_moof_mdat_regions)`.
fn split_init_and_fragments(data: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let boxes = top_boxes(data);
    let moof_starts: Vec<usize> = boxes
        .iter()
        .filter(|(ty, _, _)| ty == b"moof")
        .map(|(_, s, _)| *s)
        .collect();
    assert!(
        moof_starts.len() >= 2,
        "fixture must contain at least 2 fragments"
    );
    let init = data[..moof_starts[0]].to_vec();
    let mut frags = Vec::with_capacity(moof_starts.len());
    for i in 0..moof_starts.len() {
        let s = moof_starts[i];
        let e = moof_starts.get(i + 1).copied().unwrap_or(data.len());
        frags.push(data[s..e].to_vec());
    }
    (init, frags)
}

/// Build a real same-KID rotating-key H.264 fMP4 from two corpus fixtures:
/// init + even fragments encrypted with KEY_A, odd fragments encrypted with KEY_B,
/// all under the single KID in `tenc` (no `seig`, no in-band rotation signal).
fn build_same_kid_rotating_avc() -> (Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
    let a = std::fs::read(corpus().join("pkg_cenc_avc_nosidx.mp4")).unwrap();
    let b = std::fs::read(corpus().join("pkg_cenc_otherkey_avc.mp4")).unwrap();
    let (init_a, frags_a) = split_init_and_fragments(&a);
    let (_, frags_b) = split_init_and_fragments(&b);
    assert_eq!(frags_a.len(), frags_b.len());

    let mut combined = init_a.clone();
    let mut chosen = Vec::with_capacity(frags_a.len());
    for i in 0..frags_a.len() {
        let frag = if i % 2 == 0 {
            frags_a[i].clone()
        } else {
            frags_b[i].clone()
        };
        combined.extend_from_slice(&frag);
        chosen.push(frag);
    }
    (combined, init_a, chosen)
}

fn packet_md5(path: &Path, video: bool) -> Option<String> {
    let out = Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(path)
        .args([
            "-map",
            if video { "0:v:0" } else { "0:a:0" },
            "-c",
            "copy",
            "-f",
            "md5",
            "-",
        ])
        .output()
        .ok()?;
    assert!(
        out.status.success(),
        "ffmpeg could not read {path:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .trim_start_matches("MD5=")
            .to_string(),
    )
}

#[test]
fn same_kid_rotation_avc_works_across_all_modes_without_ffmpeg() {
    let (rotating, init_bytes, frags) = build_same_kid_rotating_avc();
    let work = unique_temp_dir("avc");
    let src = work.join("rotating.mp4");
    std::fs::write(&src, &rotating).unwrap();

    let keys_ab = vec![format!("{KID}:{KEY_A}"), format!("{KID}:{KEY_B}")];
    let keys_ba = vec![format!("{KID}:{KEY_B}"), format!("{KID}:{KEY_A}")];

    // 1. Progressive (-o), both key orderings (proves native H.264 CABAC works without ffmpeg)
    for (tag, keys) in [("ab", &keys_ab), ("ba", &keys_ba)] {
        let out = work.join(format!("prog_{tag}.mp4"));
        cli::run(Args {
            input: Some(src.clone()),
            output: Some(out.clone()),
            keys: keys.clone(),
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("progressive ({tag}) failed: {e}"));
        if let Some(md5) = packet_md5(&out, true) {
            assert_eq!(md5, AVC_MD5, "progressive ({tag}) packet md5 mismatch");
        }
    }

    // 2. --chunks -o and --chunks --in-place
    let chunks = work.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("seg_00000.mp4"), &rotating).unwrap();

    let out_chunks = work.join("chunks.mp4");
    cli::run(Args {
        chunks: Some(chunks.clone()),
        output: Some(out_chunks.clone()),
        keys: keys_ba.clone(),
        ..base_args()
    })
    .expect("--chunks -o failed on same-KID rotation");
    if let Some(md5) = packet_md5(&out_chunks, true) {
        assert_eq!(md5, AVC_MD5, "--chunks -o packet md5 mismatch");
    }

    cli::run(Args {
        chunks: Some(chunks.clone()),
        in_place: true,
        keys: keys_ba.clone(),
        ..base_args()
    })
    .expect("--chunks --in-place failed on same-KID rotation");
    if let Some(md5) = packet_md5(&chunks.join("seg_00000.mp4"), true) {
        assert_eq!(md5, AVC_MD5, "--chunks --in-place packet md5 mismatch");
    }

    // 3. --fragments-info on both frag 0 (KEY_A) and frag 1 (KEY_B) with both keys supplied
    let init_path = work.join("init.mp4");
    std::fs::write(&init_path, &init_bytes).unwrap();
    let clear_init = work.join("init_clear.mp4");
    cli::run(Args {
        input: Some(init_path.clone()),
        output: Some(clear_init.clone()),
        fragments_info: Some(init_path.clone()),
        keys: keys_ba.clone(),
        ..base_args()
    })
    .expect("rewrite clear init");

    let mut reassembled = std::fs::read(&clear_init).unwrap();
    for (i, frag) in frags.iter().enumerate() {
        let f_in = work.join(format!("frag_{i}.m4s"));
        let f_out = work.join(format!("frag_{i}_dec.m4s"));
        std::fs::write(&f_in, frag).unwrap();
        cli::run(Args {
            input: Some(f_in),
            output: Some(f_out.clone()),
            fragments_info: Some(init_path.clone()),
            keys: keys_ba.clone(),
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("--fragments-info frag {i} failed: {e}"));
        reassembled.extend_from_slice(&std::fs::read(&f_out).unwrap());
    }
    let reassembled_path = work.join("reassembled.mp4");
    std::fs::write(&reassembled_path, &reassembled).unwrap();
    if let Some(md5) = packet_md5(&reassembled_path, true) {
        assert_eq!(md5, AVC_MD5, "--fragments-info reassembled md5 mismatch");
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn same_kid_rotation_fails_cleanly_when_second_key_is_missing_or_wrong() {
    let (rotating, _, _) = build_same_kid_rotating_avc();
    let work = unique_temp_dir("avc_fail");
    let src = work.join("rotating.mp4");
    std::fs::write(&src, &rotating).unwrap();

    // Missing KEY_B: frag 0 passes with KEY_A, frag 1 must fail (not silently corrupt!)
    let out = work.join("missing_b.mp4");
    let res = cli::run(Args {
        input: Some(src.clone()),
        output: Some(out),
        keys: vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")],
        ..base_args()
    });
    assert!(
        res.is_err(),
        "progressive must reject when fragment 1 matches none of the candidate keys"
    );

    // Two wrong keys on --chunks --in-place: must fail in preflight and leave chunks untouched
    let chunks = work.join("chunks_fail");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("seg_00000.mp4"), &rotating).unwrap();
    let res = cli::run(Args {
        chunks: Some(chunks.clone()),
        in_place: true,
        keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{WRONG_2}")],
        ..base_args()
    });
    assert!(res.is_err(), "two wrong keys must be rejected");
    assert_eq!(
        std::fs::read(chunks.join("seg_00000.mp4")).unwrap(),
        rotating,
        "failed --in-place run must leave input chunks untouched"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn multi_key_same_kid_aac_picks_working_key_via_symphonia_without_ffmpeg() {
    let work = unique_temp_dir("aac");
    let src = corpus().join("b4_cenc_aac.mp4");
    let out = work.join("aac_out.mp4");

    // Put WRONG_1 first so Flux must reject it via symphonia-codec-aac and switch to KEY_A.
    cli::run(Args {
        input: Some(src),
        output: Some(out.clone()),
        keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
        ..base_args()
    })
    .expect("AAC multi-key selection via symphonia failed");

    if let Some(md5) = packet_md5(&out, false) {
        assert_eq!(md5, AAC_MD5, "AAC packet md5 mismatch");
    }
    let _ = std::fs::remove_dir_all(&work);
}

const HEVC_MD5: &str = "5b27add16f5cfb4ab5d95fb84ba9e6c9";

#[test]
fn multi_key_and_wrong_key_refusal_hevc_corpus_native_without_ffmpeg() {
    let work = unique_temp_dir("hevc");
    for fixture in [
        "b4_cenc_hvc1.mp4",
        "pkg_cenc_hev1.mp4",
        "pkg_cbcs_hvc1.mp4",
        "gpac_cbcs_hvc1.mp4",
    ] {
        let src = corpus().join(fixture);

        // 1. Wrong key alone must be refused natively without ffmpeg.
        let out_wrong = work.join(format!("wrong_{fixture}"));
        let res = cli::run(Args {
            input: Some(src.clone()),
            output: Some(out_wrong),
            keys: vec![format!("{KID}:{WRONG_1}")],
            ..base_args()
        });
        assert!(
            res.is_err(),
            "{fixture}: wrong HEVC key must be refused natively without ffmpeg"
        );

        // 2. Wrong key first + right key second must pick right key natively and match oracle MD5.
        let out_ok = work.join(format!("ok_{fixture}"));
        cli::run(Args {
            input: Some(src),
            output: Some(out_ok.clone()),
            keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("{fixture}: multi-key HEVC decrypt failed: {e}"));

        if let Some(md5) = packet_md5(&out_ok, true) {
            assert_eq!(
                md5, HEVC_MD5,
                "{fixture}: decrypted HEVC packet md5 mismatch"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// Child boxes of the box body `data[start..end]` as `(fourcc, start, end)`.
fn child_boxes(data: &[u8], mut pos: usize, end: usize) -> Vec<([u8; 4], usize, usize)> {
    let mut out = Vec::new();
    while pos + 8 <= end {
        let size = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let ty: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        assert!(size >= 8 && pos + size <= end);
        out.push((ty, pos, pos + size));
        pos += size;
    }
    out
}

/// Mark every sample of fragment `frag` (a `moof..` region) as a non-sync sample, the way a
/// sub-GOP / LL-CMAF chunk without a keyframe looks.
fn mark_fragment_non_sync(frag: &mut [u8]) {
    const NON_SYNC: u32 = 0x0001_0000;
    let (_, ms, me) = child_boxes(frag, 0, frag.len())[0];
    for (ty, ts, te) in child_boxes(frag, ms + 8, me) {
        if &ty != b"traf" {
            continue;
        }
        for (ty, bs, _) in child_boxes(frag, ts + 8, te) {
            let flags = u32::from_be_bytes(frag[bs + 8..bs + 12].try_into().unwrap()) & 0xff_ffff;
            let set = |frag: &mut [u8], at: usize| {
                let v = u32::from_be_bytes(frag[at..at + 4].try_into().unwrap()) | NON_SYNC;
                frag[at..at + 4].copy_from_slice(&v.to_be_bytes());
            };
            if &ty == b"tfhd" && flags & 0x20 != 0 {
                let mut p = bs + 16;
                for (bit, len) in [(0x1, 8), (0x2, 4), (0x8, 4), (0x10, 4)] {
                    if flags & bit != 0 {
                        p += len;
                    }
                }
                set(frag, p);
            }
            if &ty == b"trun" {
                let count = u32::from_be_bytes(frag[bs + 12..bs + 16].try_into().unwrap()) as usize;
                let mut p = bs + 16;
                if flags & 0x1 != 0 {
                    p += 4;
                }
                if flags & 0x4 != 0 {
                    set(frag, p);
                    p += 4;
                }
                for _ in 0..count {
                    for (bit, len) in [(0x100, 4), (0x200, 4), (0x400, 4), (0x800, 4)] {
                        if flags & bit != 0 {
                            if bit == 0x400 {
                                set(frag, p);
                            }
                            p += len;
                        }
                    }
                }
            }
        }
    }
}

fn concat(init: &[u8], frags: &[&[u8]]) -> Vec<u8> {
    let mut out = init.to_vec();
    for f in frags {
        out.extend_from_slice(f);
    }
    out
}

#[test]
fn a_rotation_failure_never_leaves_partial_output_or_touches_the_source() {
    // Fragment 0 uses KEY_A, fragment 1 KEY_B: [KEY_A, WRONG_1] decides fragment 0 and then
    // finds no key for fragment 1. Nothing may be written in any mode.
    let (rotating, _, _) = build_same_kid_rotating_avc();
    let work = unique_temp_dir("partial");
    let src = work.join("rotating.mp4");
    std::fs::write(&src, &rotating).unwrap();
    let keys = vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")];

    let out = work.join("out.mp4");
    let err = cli::run(Args {
        input: Some(src.clone()),
        output: Some(out.clone()),
        keys: keys.clone(),
        ..base_args()
    })
    .expect_err("-o must refuse fragment 1");
    assert!(err.to_string().contains("fragment #1"), "{err}");
    assert!(!out.exists(), "-o must not leave a partial output behind");

    let res = cli::run(Args {
        input: Some(src.clone()),
        in_place: true,
        keys: keys.clone(),
        ..base_args()
    });
    assert!(res.is_err(), "--in-place must refuse fragment 1");
    assert_eq!(
        std::fs::read(&src).unwrap(),
        rotating,
        "a refused --in-place run must leave the file untouched (fragment 0 included)"
    );

    let chunks = work.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("seg_00000.mp4"), &rotating).unwrap();
    let res = cli::run(Args {
        chunks: Some(chunks.clone()),
        output: Some(out.clone()),
        keys,
        ..base_args()
    });
    assert!(res.is_err(), "--chunks -o must refuse fragment 1");
    assert!(
        !out.exists(),
        "--chunks -o must not leave a partial output behind"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn fragments_without_a_keyframe_take_the_key_of_their_neighbours() {
    // One key for the whole file, but fragment 1 carries no sync sample (sub-GOP chunking):
    // it cannot be checked on its own and must inherit fragment 0's key, in every mode.
    let a = std::fs::read(corpus().join("pkg_cenc_avc_nosidx.mp4")).unwrap();
    let (init, mut frags) = split_init_and_fragments(&a);
    mark_fragment_non_sync(&mut frags[1]);
    let data = concat(&init, &[&frags[0], &frags[1]]);
    let work = unique_temp_dir("subgop");
    let src = work.join("subgop.mp4");
    std::fs::write(&src, &data).unwrap();

    for keys in [
        vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
        vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")],
    ] {
        let out = work.join("out.mp4");
        cli::run(Args {
            input: Some(src.clone()),
            output: Some(out.clone()),
            keys: keys.clone(),
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("-o on a sub-GOP file failed: {e}"));
        if let Some(md5) = packet_md5(&out, true) {
            assert_eq!(md5, AVC_MD5, "sub-GOP -o packet md5 mismatch");
        }

        let copy = work.join("inplace.mp4");
        std::fs::write(&copy, &data).unwrap();
        cli::run(Args {
            input: Some(copy.clone()),
            in_place: true,
            keys,
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("--in-place on a sub-GOP file failed: {e}"));
        if let Some(md5) = packet_md5(&copy, true) {
            assert_eq!(md5, AVC_MD5, "sub-GOP --in-place packet md5 mismatch");
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn a_key_change_across_fragments_without_a_keyframe_is_refused() {
    // KEY_A, then a fragment without a keyframe, then KEY_B: the key changes somewhere in
    // between and no check can tell where. Flux must refuse instead of guessing.
    let a = std::fs::read(corpus().join("pkg_cenc_avc_nosidx.mp4")).unwrap();
    let b = std::fs::read(corpus().join("pkg_cenc_otherkey_avc.mp4")).unwrap();
    let (init, mut frags_a) = split_init_and_fragments(&a);
    let (_, frags_b) = split_init_and_fragments(&b);
    mark_fragment_non_sync(&mut frags_a[1]);
    let data = concat(&init, &[&frags_a[0], &frags_a[1], &frags_b[1]]);
    let work = unique_temp_dir("ambiguous");
    let src = work.join("ambiguous.mp4");
    std::fs::write(&src, &data).unwrap();
    let keys = vec![format!("{KID}:{KEY_A}"), format!("{KID}:{KEY_B}")];

    let out = work.join("out.mp4");
    let err = cli::run(Args {
        input: Some(src.clone()),
        output: Some(out.clone()),
        keys: keys.clone(),
        ..base_args()
    })
    .expect_err("an unprovable key switch must be refused");
    assert!(err.to_string().contains("refusing to guess"), "{err}");
    assert!(!out.exists());

    let res = cli::run(Args {
        input: Some(src.clone()),
        in_place: true,
        keys,
        ..base_args()
    });
    assert!(res.is_err());
    assert_eq!(
        std::fs::read(&src).unwrap(),
        data,
        "source must stay untouched"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn progressive_input_picks_the_right_key_in_either_order() {
    // Non-fragmented (moov-only) CENC MP4: the whole track is decided on its first sync sample.
    let src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rotation/prog_cenc_avc.mp4");
    let work = unique_temp_dir("prog");
    for (tag, keys) in [
        (
            "wa",
            vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
        ),
        (
            "aw",
            vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")],
        ),
    ] {
        let out = work.join(format!("prog_{tag}.mp4"));
        cli::run(Args {
            input: Some(src.clone()),
            output: Some(out.clone()),
            keys,
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("progressive input ({tag}) failed: {e}"));
        if let Some(md5) = packet_md5(&out, true) {
            assert_eq!(
                md5, AVC_MD5,
                "progressive input ({tag}) packet md5 mismatch"
            );
        }
    }
    let out = work.join("prog_ww.mp4");
    let res = cli::run(Args {
        input: Some(src),
        output: Some(out.clone()),
        keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{WRONG_2}")],
        ..base_args()
    });
    assert!(res.is_err(), "two wrong keys must be refused");
    assert!(
        !out.exists(),
        "a refused run must not leave an output behind"
    );
    let _ = std::fs::remove_dir_all(&work);
}

const SUBGOP_MD5: &str = "f19f6a2a583c34ea6915eb06cac5b40d";

fn fixture(dir: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(dir)
        .join(name)
}

fn ffmpeg_available() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Sync flag of every sample of a `moof..` region: per-sample flags, else the trun
/// first-sample flags for sample 0, else the tfhd default.
fn sample_sync_flags(frag: &[u8]) -> Vec<bool> {
    const NON_SYNC: u32 = 0x0001_0000;
    let be = |at: usize| u32::from_be_bytes(frag[at..at + 4].try_into().unwrap());
    let mut out = Vec::new();
    let (_, ms, me) = child_boxes(frag, 0, frag.len())[0];
    for (ty, ts, te) in child_boxes(frag, ms + 8, me) {
        if &ty != b"traf" {
            continue;
        }
        let mut default = None;
        for (ty, bs, _) in child_boxes(frag, ts + 8, te) {
            let flags = be(bs + 8) & 0xff_ffff;
            if &ty == b"tfhd" && flags & 0x20 != 0 {
                let mut p = bs + 16;
                for (bit, len) in [(0x1, 8), (0x2, 4), (0x8, 4), (0x10, 4)] {
                    if flags & bit != 0 {
                        p += len;
                    }
                }
                default = Some(be(p));
            }
            if &ty == b"trun" {
                let count = be(bs + 12) as usize;
                let mut p = bs + 16;
                if flags & 0x1 != 0 {
                    p += 4;
                }
                let mut first = None;
                if flags & 0x4 != 0 {
                    first = Some(be(p));
                    p += 4;
                }
                for i in 0..count {
                    let mut f = if i == 0 { first.or(default) } else { default };
                    for bit in [0x100, 0x200, 0x400, 0x800] {
                        if flags & bit != 0 {
                            if bit == 0x400 {
                                f = Some(be(p));
                            }
                            p += 4;
                        }
                    }
                    out.push(f.expect("no sample flags in this fixture") & NON_SYNC == 0);
                }
            }
        }
    }
    out
}

/// The real sub-GOP fixture (x264, 25-frame GOP, fragments of 6 frames, cut by ffmpeg
/// `-frag_duration`): fragment 0 opens with the keyframe, 1 to 3 hold only P/B frames,
/// 4 has the second keyframe as its second sample.
fn subgop_fragments(name: &str) -> (Vec<u8>, Vec<Vec<u8>>) {
    let data = std::fs::read(fixture("rotation", name)).unwrap();
    let (init, frags) = split_init_and_fragments(&data);
    let sync: Vec<Vec<bool>> = frags.iter().map(|f| sample_sync_flags(f)).collect();
    assert!(sync[0][0], "{name}: fragment 0 must open with a keyframe");
    for (i, s) in sync.iter().enumerate().take(4).skip(1) {
        assert!(
            !s.contains(&true),
            "{name}: fragment {i} must hold no keyframe"
        );
    }
    assert!(
        !sync[4][0] && sync[4][1],
        "{name}: fragment 4 must have its keyframe mid-fragment"
    );
    (init, frags)
}

#[test]
fn a_real_sub_gop_stream_takes_the_key_its_keyframes_prove() {
    // Real P/B-only fragments, not just relabelled ones: the H.264 checker must call them
    // unverifiable (not invalid) and they must inherit the key of the keyframe fragments.
    let (init, frags) = subgop_fragments("subgop_avc_a.mp4");
    let data = concat(&init, &frags.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let work = unique_temp_dir("real_subgop");
    let src = work.join("subgop.mp4");
    std::fs::write(&src, &data).unwrap();
    for keys in [
        vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
        vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")],
        vec![format!("{KID}:{KEY_B}"), format!("{KID}:{KEY_A}")],
    ] {
        let out = work.join("out.mp4");
        cli::run(Args {
            input: Some(src.clone()),
            output: Some(out.clone()),
            keys: keys.clone(),
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("-o on the real sub-GOP stream failed: {e}"));
        if let Some(md5) = packet_md5(&out, true) {
            assert_eq!(md5, SUBGOP_MD5, "-o packet md5 mismatch");
        }

        let chunks = work.join("chunks");
        let _ = std::fs::remove_dir_all(&chunks);
        std::fs::create_dir_all(&chunks).unwrap();
        std::fs::write(chunks.join("seg_00000.mp4"), &data).unwrap();
        let out_chunks = work.join("chunks.mp4");
        cli::run(Args {
            chunks: Some(chunks.clone()),
            output: Some(out_chunks.clone()),
            keys: keys.clone(),
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("--chunks -o on the real sub-GOP stream failed: {e}"));
        if let Some(md5) = packet_md5(&out_chunks, true) {
            assert_eq!(md5, SUBGOP_MD5, "--chunks -o packet md5 mismatch");
        }

        let copy = work.join("inplace.mp4");
        std::fs::write(&copy, &data).unwrap();
        cli::run(Args {
            input: Some(copy.clone()),
            in_place: true,
            keys,
            ..base_args()
        })
        .unwrap_or_else(|e| panic!("--in-place on the real sub-GOP stream failed: {e}"));
        if let Some(md5) = packet_md5(&copy, true) {
            assert_eq!(md5, SUBGOP_MD5, "--in-place packet md5 mismatch");
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn a_key_change_inside_a_real_sub_gop_stream_is_refused() {
    // The same stream encrypted with KEY_A and with KEY_B, switching keys at fragment 2
    // (P/B only) or at fragment 4 (keyframe mid-fragment). Either way fragments 1..=3 sit
    // between a KEY_A keyframe and a KEY_B keyframe and nothing can tell where the change is.
    let (init, frags_a) = subgop_fragments("subgop_avc_a.mp4");
    let (_, frags_b) = subgop_fragments("subgop_avc_b.mp4");
    assert_eq!(frags_a.len(), frags_b.len());
    let work = unique_temp_dir("real_subgop_switch");
    let keys = vec![format!("{KID}:{KEY_A}"), format!("{KID}:{KEY_B}")];
    for switch in [2usize, 4] {
        let parts: Vec<&[u8]> = (0..frags_a.len())
            .map(|i| {
                if i < switch {
                    frags_a[i].as_slice()
                } else {
                    frags_b[i].as_slice()
                }
            })
            .collect();
        let data = concat(&init, &parts);
        let src = work.join(format!("switch_{switch}.mp4"));
        std::fs::write(&src, &data).unwrap();

        let out = work.join("out.mp4");
        let err = cli::run(Args {
            input: Some(src.clone()),
            output: Some(out.clone()),
            keys: keys.clone(),
            ..base_args()
        })
        .expect_err("a key change between keyframes must be refused");
        assert!(
            err.to_string().contains("refusing to guess"),
            "switch at {switch}: {err}"
        );
        assert!(!out.exists(), "switch at {switch}: no output may be left");

        let res = cli::run(Args {
            input: Some(src.clone()),
            in_place: true,
            keys: keys.clone(),
            ..base_args()
        });
        assert!(res.is_err(), "switch at {switch}: --in-place must refuse");
        assert_eq!(
            std::fs::read(&src).unwrap(),
            data,
            "switch at {switch}: source must stay untouched"
        );
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn rotation_streams_to_stdout_in_either_key_order() {
    let (rotating, _, _) = build_same_kid_rotating_avc();
    let work = unique_temp_dir("stdout");
    let file = work.join("rotating.mp4");
    std::fs::write(&file, &rotating).unwrap();
    let chunks = work.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("seg_00000.mp4"), &rotating).unwrap();

    let run = |input: &[&std::ffi::OsStr], keys: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flux"));
        cmd.args(input)
            .args(["-o", "-", "--no-profile", "--ffmpeg-path"])
            .arg("nonexistent-ffmpeg-binary-for-native-test");
        for k in keys {
            cmd.arg("--key").arg(format!("{KID}:{k}"));
        }
        cmd.output().unwrap()
    };
    for (tag, input) in [
        ("file", vec![file.as_os_str()]),
        ("--chunks", vec!["--chunks".as_ref(), chunks.as_os_str()]),
    ] {
        for keys in [[KEY_A, KEY_B], [KEY_B, KEY_A]] {
            let out = run(&input, &keys);
            assert!(
                out.status.success(),
                "{tag} -o -: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let path = work.join("stdout.mp4");
            std::fs::write(&path, &out.stdout).unwrap();
            if let Some(md5) = packet_md5(&path, true) {
                assert_eq!(md5, AVC_MD5, "{tag} -o - packet md5 mismatch");
            }
        }
        // Fragment 1 needs KEY_B, which is missing: refused before the first byte.
        let out = run(&input, &[KEY_A, WRONG_1]);
        assert!(!out.status.success(), "{tag} -o - must refuse fragment 1");
        assert!(out.stdout.is_empty(), "{tag}: nothing may reach stdout");
    }
    assert_eq!(std::fs::read(&file).unwrap(), rotating, "input untouched");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn aac_from_another_encoder_picks_the_right_key_mono_and_5_1() {
    // Windows Media Foundation encodes (`aac_mf`): mono AAC-LC is decided in-process by
    // symphonia; 5.1 (AAC-LC and HE-AAC) is beyond symphonia, so without ffmpeg the wrong key
    // is rejected by the first-element rule and the remaining key is taken.
    let work = unique_temp_dir("aac_mf");
    for (file, md5_clear) in [
        ("aac_mf_mono.mp4", "0ab107da5aeaf541baad12939b62d8c2"),
        ("aac_mf_51_lc.mp4", "cbca193059ac2a7339a892682a396c29"),
        ("aac_mf_51_he.mp4", "4aa33feb267cbbf18252318f83fcd249"),
    ] {
        let src = fixture("checkers", file);
        let data = std::fs::read(&src).unwrap();
        let mut runs = vec![(None, "no ffmpeg")];
        if ffmpeg_available() {
            runs.push((Some(None), "ffmpeg"));
        }
        for (ffmpeg_path, how) in runs {
            let with = |args: Args| match ffmpeg_path.clone() {
                Some(p) => Args {
                    ffmpeg_path: p,
                    ..args
                },
                None => args,
            };
            for keys in [
                vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
                vec![format!("{KID}:{KEY_A}"), format!("{KID}:{WRONG_1}")],
            ] {
                let out = work.join("out.mp4");
                cli::run(with(Args {
                    input: Some(src.clone()),
                    output: Some(out.clone()),
                    keys: keys.clone(),
                    ..base_args()
                }))
                .unwrap_or_else(|e| panic!("{file} ({how}) -o: {e}"));
                if let Some(md5) = packet_md5(&out, false) {
                    assert_eq!(md5, md5_clear, "{file} ({how}) -o packet md5 mismatch");
                }

                let copy = work.join("inplace.mp4");
                std::fs::write(&copy, &data).unwrap();
                cli::run(with(Args {
                    input: Some(copy.clone()),
                    in_place: true,
                    keys,
                    ..base_args()
                }))
                .unwrap_or_else(|e| panic!("{file} ({how}) --in-place: {e}"));
                if let Some(md5) = packet_md5(&copy, false) {
                    assert_eq!(
                        md5, md5_clear,
                        "{file} ({how}) --in-place packet md5 mismatch"
                    );
                }
            }
            let out = work.join("wrong.mp4");
            let res = cli::run(with(Args {
                input: Some(src.clone()),
                output: Some(out.clone()),
                keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{WRONG_2}")],
                ..base_args()
            }));
            assert!(
                res.is_err(),
                "{file} ({how}): two wrong keys must be refused"
            );
            assert!(!out.exists(), "{file} ({how}): no output may be left");
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

fn make_trun(vf: u32, offset: Option<i32>, first: Option<&[u8]>, n: usize, ents: &[u8]) -> Vec<u8> {
    let mut body = vf.to_be_bytes().to_vec();
    body.extend_from_slice(&(n as u32).to_be_bytes());
    if let Some(o) = offset {
        body.extend_from_slice(&o.to_be_bytes());
    }
    if let Some(f) = first {
        body.extend_from_slice(f);
    }
    body.extend_from_slice(ents);
    let mut out = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(b"trun");
    out.extend_from_slice(&body);
    out
}

/// Split the single `trun` of every fragment in two at half its samples. The second run has no
/// data_offset, so it continues where the first ends (ISO/IEC 14496-12 8.8.8), as GPAC
/// sometimes writes it. The moof grows by the new run's 16 header bytes, so the first run's
/// data_offset and the `saio` offsets that point past the run move by 16.
fn split_every_run(data: &[u8]) -> Vec<u8> {
    const GROW: usize = 16;
    let mut out = Vec::new();
    for (ty, s, e) in top_boxes(data) {
        if &ty != b"moof" {
            out.extend_from_slice(&data[s..e]);
            continue;
        }
        let mut moof_body = Vec::new();
        for (kty, ks, ke) in child_boxes(data, s + 8, e) {
            if &kty != b"traf" {
                moof_body.extend_from_slice(&data[ks..ke]);
                continue;
            }
            let mut traf_body = Vec::new();
            let parts = child_boxes(data, ks + 8, ke);
            let (_, ts, _) = parts.iter().find(|p| &p.0 == b"tfhd").copied().unwrap();
            assert!(
                be32(data, ts + 8) & 0x2_0000 != 0,
                "default-base-is-moof expected"
            );
            let (_, _, re) = parts.iter().find(|p| &p.0 == b"trun").copied().unwrap();
            let run_end = re - s; // saio offsets count from the moof start
            for (pty, ps, pe) in parts {
                match &pty {
                    b"trun" => {
                        let vf = be32(data, ps + 8);
                        let flags = vf & 0xff_ffff;
                        assert!(flags & 0x1 != 0, "source runs carry a data_offset");
                        let count = be32(data, ps + 12) as usize;
                        let offset = be32(data, ps + 16) as i32 + GROW as i32;
                        let mut p = ps + 20;
                        let first = (flags & 0x4 != 0).then(|| {
                            p += 4;
                            &data[p - 4..p]
                        });
                        let per = 4 * (flags & 0xf00).count_ones() as usize;
                        assert_eq!(pe - p, per * count);
                        let k = count / 2;
                        traf_body.extend(make_trun(
                            vf,
                            Some(offset),
                            first,
                            k,
                            &data[p..p + k * per],
                        ));
                        traf_body.extend(make_trun(
                            vf & !0x5,
                            None,
                            None,
                            count - k,
                            &data[p + k * per..pe],
                        ));
                    }
                    b"saio" => {
                        let mut b = data[ps..pe].to_vec();
                        let vf = be32(&b, 8);
                        let mut q = 12 + if vf & 1 != 0 { 8 } else { 0 };
                        let n = be32(&b, q) as usize;
                        q += 4;
                        for _ in 0..n {
                            if vf >> 24 == 0 {
                                let v = be32(&b, q) as usize;
                                if v >= run_end {
                                    b[q..q + 4].copy_from_slice(&((v + GROW) as u32).to_be_bytes());
                                }
                                q += 4;
                            } else {
                                let v = u64::from_be_bytes(b[q..q + 8].try_into().unwrap());
                                if v as usize >= run_end {
                                    b[q..q + 8].copy_from_slice(&(v + GROW as u64).to_be_bytes());
                                }
                                q += 8;
                            }
                        }
                        traf_body.extend(b);
                    }
                    _ => traf_body.extend_from_slice(&data[ps..pe]),
                }
            }
            moof_body.extend(((8 + traf_body.len()) as u32).to_be_bytes());
            moof_body.extend_from_slice(b"traf");
            moof_body.extend(traf_body);
        }
        out.extend(((8 + moof_body.len()) as u32).to_be_bytes());
        out.extend_from_slice(b"moof");
        out.extend(moof_body);
    }
    out
}

/// Every sample of a single-track fragmented file, concatenated, located the way ISO/IEC
/// 14496-12 says (a run without data_offset continues after the previous one), plus the
/// number of runs that had no data_offset. Independent of Flux and of ffmpeg.
fn spec_sample_bytes(data: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut implicit = 0;
    for (ty, s, e) in top_boxes(data) {
        if &ty != b"moof" {
            continue;
        }
        for (_, ts, te) in child_boxes(data, s + 8, e)
            .into_iter()
            .filter(|b| &b.0 == b"traf")
        {
            let parts = child_boxes(data, ts + 8, te);
            let (_, hs, _) = parts.iter().find(|p| &p.0 == b"tfhd").copied().unwrap();
            let tf_flags = be32(data, hs + 8) & 0xff_ffff;
            assert!(tf_flags & 0x2_0000 != 0 && tf_flags & 0x1 == 0);
            let mut p = hs + 16;
            let mut default_size = None;
            for (bit, len) in [(0x2, 4), (0x8, 4), (0x10, 4)] {
                if tf_flags & bit != 0 {
                    if bit == 0x10 {
                        default_size = Some(be32(data, p) as usize);
                    }
                    p += len;
                }
            }
            let mut cursor = s; // base-data-offset: the moof
            for (_, rs, _) in parts.iter().filter(|p| &p.0 == b"trun") {
                let flags = be32(data, rs + 8) & 0xff_ffff;
                let count = be32(data, rs + 12) as usize;
                let mut q = rs + 16;
                if flags & 0x1 != 0 {
                    cursor = (s as i64 + i64::from(be32(data, q) as i32)) as usize;
                    q += 4;
                } else {
                    implicit += 1;
                }
                if flags & 0x4 != 0 {
                    q += 4;
                }
                for _ in 0..count {
                    let mut size = default_size;
                    for bit in [0x100, 0x200, 0x400, 0x800] {
                        if flags & bit != 0 {
                            if bit == 0x200 {
                                size = Some(be32(data, q) as usize);
                            }
                            q += 4;
                        }
                    }
                    let size = size.expect("sample size");
                    out.extend_from_slice(&data[cursor..cursor + size]);
                    cursor += size;
                }
            }
        }
    }
    (out, implicit)
}

#[test]
fn runs_without_a_data_offset_come_out_readable_by_ffmpeg() {
    // GPAC can split a fragment's samples over several truns whose later runs have no
    // data_offset. That is valid, but ffmpeg (9.0) then reads the mdat header as sample data
    // ("Invalid NAL unit size (1835295092 ...)": 0x6d646174 is "mdat"). The fragmented output
    // (--in-place, --chunks, -o -) must stay byte-correct and give every run its offset,
    // taking the room from the freed senc so the file keeps its size.
    let original = std::fs::read(corpus().join("pkg_cenc_avc_nosidx.mp4")).unwrap();
    let split = split_every_run(&original);
    let (_, implicit) = spec_sample_bytes(&split);
    assert!(
        implicit >= 2,
        "the input must have runs without data_offset"
    );
    let work = unique_temp_dir("implicit_runs");
    let key = vec![format!("{KID}:{KEY_A}")];

    // Reference: the clear samples, from the unsplit file decrypted in place.
    let reference_file = work.join("reference.mp4");
    std::fs::write(&reference_file, &original).unwrap();
    cli::run(Args {
        input: Some(reference_file.clone()),
        in_place: true,
        keys: key.clone(),
        ..base_args()
    })
    .unwrap();
    let (reference, _) = spec_sample_bytes(&std::fs::read(&reference_file).unwrap());

    let check = |what: &str, out: &[u8]| {
        assert_eq!(
            out.len(),
            split.len(),
            "{what}: the output must keep its size"
        );
        let (samples, implicit) = spec_sample_bytes(out);
        assert!(samples == reference, "{what}: decrypted samples differ");
        assert_eq!(implicit, 0, "{what}: every run must carry a data_offset");
    };

    let in_place = work.join("in_place.mp4");
    std::fs::write(&in_place, &split).unwrap();
    cli::run(Args {
        input: Some(in_place.clone()),
        in_place: true,
        keys: key.clone(),
        ..base_args()
    })
    .unwrap();
    check("--in-place", &std::fs::read(&in_place).unwrap());

    let chunks = work.join("chunks");
    std::fs::create_dir_all(&chunks).unwrap();
    std::fs::write(chunks.join("seg_00000.mp4"), &split).unwrap();
    let chunks_out = work.join("chunks.mp4");
    cli::run(Args {
        chunks: Some(chunks.clone()),
        output: Some(chunks_out.clone()),
        keys: key.clone(),
        ..base_args()
    })
    .unwrap();
    check("--chunks -o", &std::fs::read(&chunks_out).unwrap());

    let piped = Command::new(env!("CARGO_BIN_EXE_flux"))
        .arg("--chunks")
        .arg(&chunks)
        .args(["-o", "-", "--no-profile", "--ffmpeg-path"])
        .arg("nonexistent-ffmpeg-binary-for-native-test")
        .arg("--key")
        .arg(&key[0])
        .output()
        .unwrap();
    assert!(
        piped.status.success(),
        "{}",
        String::from_utf8_lossy(&piped.stderr)
    );
    check("-o -", &piped.stdout);

    // And ffmpeg, where present, now reads the output right.
    for path in [&in_place, &chunks_out] {
        if let Some(md5) = packet_md5(path, true) {
            assert_eq!(md5, AVC_MD5, "{path:?}: ffmpeg packet md5");
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}
