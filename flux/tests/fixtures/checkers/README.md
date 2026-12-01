# Wrong-key checker fixtures

One small encrypted fragmented MP4 per encoder setup, for the unit test `native_checks_accept_the_right_key_and_never_a_random_one` in `src/cli/key_sanity.rs`. The test also uses 15 files from `../corpus`. For every fragment that starts with a keyframe, it checks that the right key passes the built-in check and that random keys never do (24 keys by default; set `FLUX_WRONG_KEYS` for more). The two 5.1 AAC files have no built-in pass (symphonia decodes at most two channels), so there the right key must stay inconclusive and every random key must be rejected.

Video files: 0.24 s of 320x180 video unless noted (`hevc_tiles` is 0.64 s). Audio files: 1.2 s at 48 kHz (a sine plus pink noise), 0.4 s fragments. All encrypted by ffmpeg (`-encryption_scheme cenc-aes-ctr`, `-movflags frag_keyframe`), KID `11223344556677889900aabbccddeeff`, key `00112233445566778899aabbccddeeff`. ffmpeg leaves only the first 5 bytes of each NAL unit clear, so the slice headers are encrypted too; Shaka Packager and Bento4 (in `../corpus`) keep them clear.

| File | Encoder | What it covers |
|---|---|---|
| `avc_main_slices.mp4` | x264 | H.264 Main, several slices per picture |
| `avc_high.mp4` | x264 | H.264 High |
| `hevc_10bit_wpp.mp4` | x265 | HEVC Main 10 with wavefront parallel processing |
| `hevc_slices_wpp.mp4` | x265 | HEVC, several slices with WPP |
| `hevc_tiles.mp4` | Kvazaar | HEVC tiles (320x176: Kvazaar needs multiples of 8) |
| `av1_aom_tiles.mp4` | libaom | AV1 with tiles |
| `av1_svt_tiles.mp4` | SVT-AV1 | AV1 with tiles |
| `av1_rav1e.mp4` | rav1e | AV1 |
| `vp9_1tile.mp4` | libvpx-vp9 | VP9, one tile |
| `vp9_2tiles.mp4` | libvpx-vp9 | VP9, two tile columns (640x360) |
| `aac_mf_mono.mp4` | Windows Media Foundation (`aac_mf`) | AAC-LC mono, 96 kb/s |
| `aac_mf_51_lc.mp4` | Windows Media Foundation (`aac_mf`) | AAC-LC 5.1, 192 kb/s |
| `aac_mf_51_he.mp4` | Windows Media Foundation (`aac_mf`) | HE-AAC 5.1, 96 kb/s (the encoder picks HE-AAC at this rate) |
