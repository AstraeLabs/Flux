//! `--skip-key-sanity-check` with several keys for one KID. Its own test binary: the runtime
//! config is process-wide and set once, so the flag would leak into other tests.

use std::path::{Path, PathBuf};

use flux::cli::{self, Args};

const KID: &str = "11223344556677889900aabbccddeeff";
const KEY_A: &str = "00112233445566778899aabbccddeeff";
const WRONG_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn skipping_the_checks_is_refused_when_one_kid_has_several_keys() {
    let src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corpus/pkg_cenc_avc_nosidx.mp4");
    let out: PathBuf =
        std::env::temp_dir().join(format!("flux-skipcheck-{}.mp4", std::process::id()));
    let args = Args {
        help: None,
        version: None,
        in_positional: None,
        input: Some(src),
        output: Some(out.clone()),
        chunks: None,
        in_place: false,
        tfdt_rebase: false,
        tfdt_base: None,
        dump: false,
        json: false,
        extract_text: false,
        format: None,
        tracks: Vec::new(),
        keys: vec![format!("{KID}:{WRONG_1}"), format!("{KID}:{KEY_A}")],
        key_file: None,
        fragments_info: None,
        ffmpeg_path: None,
        key_sanity_check: false,
        skip_key_sanity_check: true,
        writer_buf_kb: None,
        parallel_decrypt_min_kb: None,
        io_depth: None,
        no_profile: true,
        daemon: false,
        #[cfg(feature = "sample-aes")]
        aes128: false,
        #[cfg(feature = "sample-aes")]
        sample_aes_ts: false,
    };
    let err = cli::run(args).expect_err("several keys need the checks");
    assert!(err.to_string().contains("--skip-key-sanity-check"), "{err}");
    assert!(!out.exists());
}
