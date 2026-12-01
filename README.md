# Flux

Flux is a command-line tool that decrypts CENC-protected MP4 / CMAF / fMP4 media (plus some WebM and MPEG-TS) when you give it the content keys, and writes a plain, playable progressive MP4.

Supported protection schemes: `cenc` (AES-CTR), `cbcs`, `cbc1`, `cens`.

## Quick start

```bash
# Decrypt an encrypted MP4 with one key (KID:KEY, 32 hex chars each)
flux input.mp4 -o output.mp4 --key 00112233445566778899aabbccddeeff:ffeeddccbbaa99887766554433221100

# Decrypt a bare fragment using its init segment
flux fragment.m4s -o output.mp4 --fragments-info init.mp4 --key <KID>:<KEY>

# Show track metadata (add -j for JSON)
flux input.mp4 --dump
flux input.mp4 --dump --json

# Extract a WebVTT-in-MP4 subtitle track
flux input.mp4 --extract-text -o subs.vtt

# Decrypt a fragmented MP4 on top of itself (same size, no second file)
flux input.mp4 --in-place --key <KID>:<KEY>

# Same for a download split in seg_<n>.mp4 chunks, without merging them first
flux --chunks ./v_1920x1080 --in-place --key <KID>:<KEY>
ffmpeg -i "concat:seg_00000.mp4|seg_00001.mp4|..." -c copy video.mkv

# Or stream the decrypted chunks straight into ffmpeg, leaving the chunks untouched
flux --chunks ./v_1920x1080 --key <KID>:<KEY> -o - --tfdt-rebase | ffmpeg -f mp4 -i - -c copy video.mkv
```

Only `--key` values matter for decryption: keys are never read from environment variables. Note that anything passed on the command line is visible to other local users in the process list, and Flux never prints a key value in error messages.

## Options

| Flag | Description |
|---|---|
| `<IN>` / `-i, --input <PATH>` | Input file (positional or `-i`, not both). |
| `-o, --output <PATH>` | Output file. Required unless `--dump` or `--in-place`. Must differ from the input. |
| `-f, --format <FORMAT>` | Only `progressive`. Inferred from `.mp4` / `.m4v`. |
| `--tracks <IDS>` | Comma-separated track IDs to keep (default: all). |
| `-d, --dump` | Print track metadata and exit. |
| `-j, --json` | With `--dump`: pretty JSON output. |
| `--extract-text` | Extract a `wvtt` track to `.vtt` (needs `-o`; use `--tracks` if several). |
| `--key <KID:KEY>` | Content key, repeatable. The same KID may be given more than once when the service changes the key without changing the KID (see [Several keys for one KID](#several-keys-for-one-kid)). |
| `--fragments-info <INIT>` | Decrypt a bare fragment using this init segment. |
| `--in-place` | Decrypt a fragmented MP4 (or the `--chunks` set) where it is. The result is a clear fragmented MP4 of the same size: samples are decrypted at their own offsets, `senc`/`saiz`/`saio`/`sinf`/`pssh` become `free`. A `trun` without a data offset (valid, written by GPAC, but misread by ffmpeg) gets an explicit one, using room from the freed `senc`. No `-o`. Destructive: an interrupted run leaves a half-decrypted file, so use it on disposable downloads. The wrong-key check runs before anything is written, and the init is patched last. Does not support `--tracks`. |
| `--chunks <DIR>` | Read the `seg_<n>.mp4` files of `DIR` as one concatenated input (numbering must have no gaps). With `-o` the output is the decrypted fragmented MP4 (not progressive); with `--in-place` the chunks are rewritten. |
| `-o -` | With `--chunks` or a single fragmented input: stream the decrypted fMP4 to stdout, e.g. `flux --chunks DIR --key K -o - \| ffmpeg -f mp4 -i - -c copy out.mkv` (give ffmpeg `-f mp4`, it cannot probe a pipe reliably), or `flux in.mp4 --key K -o - \| ...` for a single file. No merge step and no temporary file. Not with `--fragments-info`, `-f` or `--tracks`; a non-fragmented input needs `-o FILE.mp4`. Refused when stdout is a terminal. A wrong key, truncated chunks or an IV-in-`mdat` fragment are refused up front: non-zero exit and nothing on stdout. An I/O error half way through also exits non-zero but leaves a truncated stream, so always check the exit status of both ends of the pipe. |
| `--tfdt-rebase` | With `--chunks`/`--in-place`/`-o -`: subtract the first fragment's `tfdt` from every fragment, so the timeline starts at 0 (what a live-decrypted track needs before muxing). Done while the bytes stream by, so there is no second pass over the file. |
| `--ffmpeg-path <PATH>` | `ffmpeg` binary the wrong-key check falls back to for streams it cannot parse itself (default: `ffmpeg` on `PATH`). |
| `--tfdt-base <N>` | With `--fragments-info`: subtract `N` from the decrypted fragment's `tfdt` (clamped at 0), so one-segment-per-job live decryption zeroes the timeline too. |
| `--key-sanity-check` | Run the wrong-key check on a `--fragments-info` job. |
| `--skip-key-sanity-check` | Skip the wrong-key check. Refused when a KID has several `--key` values, because the check is what picks the key. |
| `--writer-buf-kb <KB>` | Output buffer size (default 64). |
| `--parallel-decrypt-min-kb <KB>` | Size above which decryption is split across threads (default 512). |
| `--io-depth <N>` | Windows overlapped-read queue depth (default 8, ignored elsewhere). |
| `--no-profile` | Disable the timing diagnostics printed to stderr. |
| `--daemon` | Persistent mode, see below. Must be the first argument. |
| `--aes128` | Raw HLS AES-128-CBC file decrypt, `--key <IV>:<KEY>` (needs `sample-aes` feature). |
| `--sample-aes-ts` | Experimental in-place MPEG-TS SAMPLE-AES decrypt (needs `sample-aes` feature). |

There are no environment variables. Exit code is `0` on success and `1` on any error.

CENC has no integrity check: a wrong key yields garbage of the same size. So before writing anything Flux decrypts the first samples of each protected track and checks that the result is valid media. The check is on by default. Most streams are parsed in-process; `ffmpeg` (`PATH` or `--ffmpeg-path`) is only a fallback for stream variants the built-in parsers do not handle, and when it is missing those are left unchecked.

| Codec | Check | Wrong keys accepted (measured) |
|---|---|---|
| H.264 (CABAC) | built-in walk of the keyframe's I slices | 0 of 18,000 (9 files: cenc, cens, cbc1, cbcs; Main with slices, High) |
| HEVC | built-in walk of the keyframe (slices, tiles, WPP, 10-bit) | 0 of 13,000 (7 files) |
| AV1 | built-in walk of the keyframe's tiles | 0 of 6,000 (libaom, SVT-AV1, rav1e; with tiles) |
| VP9 | keyframe header, compressed header and tile start | 0 of 4,000 (1 and 2 tiles) |
| AAC, HE-AAC, 1 or 2 channels | in-process decode of 16 frames, each starting with a channel element | 0 of 9,000 (3 files, cenc and cbcs) |
| AAC, HE-AAC, more channels | each of 16 frames must start with a channel element (this can only reject), then `ffmpeg` test decode | 0 of 6,000 got past the first step (5.1 AAC-LC and HE-AAC); `ffmpeg` accepted 0 of 300 |
| AC-3 / E-AC-3 | `0x0B77` syncword on 4 samples | 0 of 4,000 (miss probability 2^-16 per sample) |
| H.264 CAVLC / MBAFF / PAFF / 4:2:2, HEVC SCC, AV1 with `allow_intrabc`, VVC | `ffmpeg` test decode | not measured; libavcodec can decode garbage without a message |
| Opus, FLAC, DTS, TrueHD, MP3, AC-4, MPEG-H | built-in header / TOC / CRC check | not measured |

Measured with random keys on the files in `flux/tests/fixtures`, one trial per fragment and key (`FLUX_WRONG_KEYS=1000 cargo test -p flux --all-features --lib native_checks_accept -- --nocapture`). For the rows marked "not measured", verify the result by decoding some of the output, for instance the last seconds with `ffmpeg -sseof -4 -i out.mp4 -f null -`.

A fragment whose samples use different keys (`seig` sample groups, key rotation) is decrypted with the key of each sample's group. Every KID it names has to be given with `--key`; a missing one is an error, never a silent fallback to the track's key.

### Several keys for one KID

Some services change the key during a stream but keep the same KID, so nothing in the file says which key a fragment uses. Give every key with its own `--key KID:KEY` (same KID, any order). Before writing anything, Flux test-decodes each fragment with the candidate keys and picks the one that gives valid media:

* A verdict from a built-in check is trusted on its own. A verdict from `ffmpeg` counts only when exactly one key passes.
* A video fragment that does not contain a keyframe (low-latency CMAF parts) cannot be test-decoded. It takes the key of the checked fragments around it. If those two keys differ, Flux cannot tell where the change happened and stops with an error rather than guess.
* A fragment that none of the keys decodes is an error.
* Nothing is written until every fragment has a key. On failure, `-o` leaves no output file and `--in-place` leaves the input untouched.

This works with `-o` (fragmented and non-fragmented input), `--chunks`, `-o -` and `--in-place`. `--skip-key-sanity-check` is refused in this case. One change goes unnoticed: if the key switches and then switches back between two keyframes that use the same key. Packagers change keys at segment boundaries, which this handles.

Inputs carrying a `4snf` box (FairPlay-style SAMPLE-AES, not CENC) are refused.

## Daemon mode

`flux --daemon` reads one JSON job per line on stdin and writes one JSON result per line on stdout. It stops on EOF or a line that is exactly `--quit`.

```json
{"input":"in.mp4","output":"out.mp4","keys":["<KID>:<KEY>"]}
{"scan":"chunk.m4s"}
```

Results look like `{"ok":true,"elapsed_ms":12}` or `{"ok":false,"error":"..."}`. Job paths are used as given, so only feed the daemon from a trusted source.

## Benchmark

Flux against Shaka Packager 3.9.3 and Bento4 `mp4decrypt` 1.6.0-641, each with its own default command line, on two real encrypted 4K HEVC video tracks of about 3.9 GB. Run in Docker (Docker Desktop / WSL2, i7-14700F, 28 threads), x86_64, **page cache dropped before every run**, median of 3 runs.

| Title | Tool | Wall (s) | CPU (s) | Peak RSS (MB) | x real time |
|---|---|---:|---:|---:|---:|
| MSS, `cenc`, 35 min | Shaka Packager | fails | | | |
| | Bento4 `mp4decrypt` | 19.4 | 14.4 | 27 | 109 |
| | **Flux** | **7.5** | 4.5 | 85 | 279 |
| | Bento4 `--fragments-info`, one process per fragment | 22.5 | 11.4 | 28 | 93 |
| | **Flux** `--daemon`, one job per fragment | **7.3** | 4.1 | 28 | 290 |
| HLS, `cbcs`, 22 min | Shaka Packager | 11.4 | 13.8 | 252 | 116 |
| | Bento4 `mp4decrypt` | 9.2 | 3.6 | 43 | 145 |
| | **Flux** | **7.1** | 3.4 | 95 | 188 |
| | Bento4 `--fragments-info`, one process per fragment | 10.8 | 4.4 | 43 | 123 |
| | **Flux** `--daemon`, one job per fragment | **7.2** | 3.7 | 50 | 184 |

* "x real time" is seconds of video decrypted per second of wall time.
* Flux rows include its default wrong-key check (`ffmpeg` on the first samples). Without it the whole-file run is 6.7 s (MSS) and 7.0 s (HLS). Other Flux modes (`--in-place`, `--chunks` with no merge step, `-o -`) are in the same range, 6 to 9 s; see `bench/README.md`.
* Every output is checked: the md5 of the clear video packets is identical for all tools, and ffmpeg decodes the result.
* Shaka Packager cannot read the PIFF `uuid` sample-encryption box of Smooth Streaming fragments (`IV cannot be empty`), so it has no MSS result.
* With a cold cache the runs are mostly bound by the virtual disk (about 500 to 600 MB/s), so no tool keeps more than one core busy on average, and some single runs are several times slower than the median. The three tools also produce different containers, so this compares workloads, not only cipher speed.

Reproduce with `bench/fetch.sh` and `bench/docker-bench.sh`, see `bench/README.md`. The inputs are not in the repository.

## Workspace

| Crate | Purpose |
|---|---|
| `flux` | Library and CLI. |
| `bitforge` | Bit reader/writer, hex, CRC, CENC enums. |
| `eventframe` | `emsg` event box handling. |
| `flux-iocp` | Windows overlapped file reads (all the `unsafe` lives here). |

Cargo features of `flux`: `std`, `serde`, `cenc` (default), `sample-aes`, and `cli` (needed for the binary).

## Build and test

Requires the Rust toolchain pinned in `rust-toolchain.toml` (1.95.0). `ffmpeg` is optional at runtime.

```bash
cargo build --locked --release -p flux --all-features
cargo test --locked --workspace --all-features
```

The binary is `target/release/flux` (`flux.exe` on Windows).

## Releases

Every push to `main` rebuilds the binaries and uploads them, with a `SHA256SUMS` file, to the `Init` release: Windows (x64, arm64), macOS (x64, arm64), Linux (glibc x64 and arm64, musl x64) and Termux (arm64, arm). Verify downloads with `sha256sum -c SHA256SUMS`.

## License

AGPL-3.0, see `LICENSE`.
