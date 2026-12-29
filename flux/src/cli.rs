use std::fmt;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bitforge::Package;

#[cfg(feature = "cenc")]
mod codec_string;
#[cfg(feature = "cenc")]
mod dump;
#[cfg(feature = "cenc")]
mod extract_text;
#[cfg(feature = "cenc")]
mod inplace;
#[cfg(feature = "cenc")]
mod key_plan;
#[cfg(feature = "cenc")]
mod key_sanity;
#[cfg(all(feature = "cli", feature = "cenc"))]
mod scan;

use crate::media::Media;
use crate::progressive::ProgressiveMux;

const BOX_FOURCC_OFFSET: usize = 4;
const ISOBMFF_LEADING_FOURCCS: [[u8; 4]; 4] = [*b"ftyp", *b"styp", *b"moov", *b"moof"];

const EBML_HEADER_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];

/// Largest single allocation/read driven by a size field read from the input.
#[cfg(feature = "cenc")]
const MAX_SINGLE_READ: u64 = 256 << 20;
/// Upper bounds for the tuning flags (KB / queue slots).
const MAX_WRITER_BUF_KB: u32 = 64 * 1024;
const MAX_PARALLEL_MIN_KB: u32 = 1 << 22;
#[cfg(all(feature = "cenc", windows))]
const MAX_IO_DEPTH: u32 = 256;
/// Longest accepted daemon job line.
#[cfg(all(feature = "cli", feature = "cenc"))]
const MAX_DAEMON_LINE: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Container {
    Mp4,
    Webm,
    Raw,
}

impl Container {
    pub fn name(&self) -> &'static str {
        match self {
            Container::Mp4 => "mp4",
            Container::Webm => "webm",
            Container::Raw => "raw",
        }
    }
}

bitforge::impl_spec_display!(Container);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputFormat {
    Progressive,
    FragmentedDecrypt,
    WebmDecrypt,
    Aes128Raw,
    TsSampleAes,
}

impl OutputFormat {
    pub fn name(&self) -> &'static str {
        match self {
            OutputFormat::Progressive => "progressive",
            OutputFormat::FragmentedDecrypt => "fragmented mp4 (size-preserving decrypt)",
            OutputFormat::WebmDecrypt => "webm (in-place decrypt)",
            OutputFormat::Aes128Raw => "raw (aes-128-cbc decrypt)",
            OutputFormat::TsSampleAes => "hls sample-aes (mpeg-ts / packed-audio decrypt)",
        }
    }

    fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "mp4" | "m4v" => Some(OutputFormat::Progressive),
            _ => None,
        }
    }
}

bitforge::impl_spec_display!(OutputFormat);

#[derive(Debug, clap::Parser)]
#[command(
    name = "flux",
    version = env!("CARGO_PKG_VERSION"),
    about = "By Arrowar",
    long_about = None,
    disable_help_flag = true,
    disable_version_flag = true
)]
pub struct Args {
    #[arg(short = 'h', long = "help", action = clap::ArgAction::Help, hide = true)]
    pub help: Option<bool>,

    #[arg(
        short = 'V',
        short_aliases = ['v'],
        long = "version",
        action = clap::ArgAction::Version,
        hide = true
    )]
    pub version: Option<bool>,

    #[arg(value_name = "IN", required_unless_present_any = ["input", "chunks"])]
    pub in_positional: Option<PathBuf>,

    #[arg(
        short = 'i',
        long = "input",
        value_name = "PATH",
        conflicts_with = "in_positional",
        help_heading = "Input/Output"
    )]
    pub input: Option<PathBuf>,

    #[arg(
        short = 'o',
        long = "output",
        value_name = "PATH",
        required_unless_present_any = ["dump", "in_place"],
        conflicts_with = "in_place",
        help_heading = "Input/Output"
    )]
    pub output: Option<PathBuf>,

    /// Read the input as the concatenation of the seg_<n>.mp4 files in DIR (no binary merge).
    /// With -o the output is the decrypted fragmented MP4, same layout and size as the
    /// concatenated input; with --in-place the chunks are rewritten where they are
    #[cfg(feature = "cenc")]
    #[arg(
        long = "chunks",
        value_name = "DIR",
        conflicts_with_all = ["in_positional", "input", "dump", "extract_text", "fragments_info"],
        help_heading = "Input/Output"
    )]
    pub chunks: Option<PathBuf>,

    /// Decrypt a fragmented MP4 (or the --chunks set) on top of itself instead of writing -o.
    /// Size-preserving: samples are decrypted at their own offsets and the encryption boxes
    /// become `free`. DESTRUCTIVE: an interrupted run leaves a half-decrypted file
    #[cfg(feature = "cenc")]
    #[arg(
        long = "in-place",
        conflicts_with_all = ["dump", "extract_text", "fragments_info"],
        help_heading = "Input/Output"
    )]
    pub in_place: bool,

    /// Rebase the fragments' baseMediaDecodeTime (tfdt) in the OUTPUT so the first
    /// one is zero (CMAF/DASH absolute tfdt -> player-friendly 0 start), mirroring
    /// `rebase_fragment_timestamps()`. tfdt is plaintext, so this patches the output
    /// bytes in flight; the input is never modified. Applies to fragmented MP4
    /// outputs (--chunks, --in-place, -o/-); ignored elsewhere.
    #[cfg(feature = "cenc")]
    #[arg(
        long = "tfdt-rebase",
        conflicts_with_all = ["dump", "extract_text", "fragments_info"],
        help_heading = "Input/Output"
    )]
    pub tfdt_rebase: bool,

    /// With --fragments-info: subtract N from the baseMediaDecodeTime (tfdt) of the decrypted
    /// fragment, so a live track's segments (one job each) share one zero. The caller reads the
    /// first segment's tfdt once and passes the same N for every segment of the track; flux keeps
    /// no state between jobs. tfdt is plaintext, so the first segment's value can be read before
    /// decrypting. Values are clamped at zero, like --tfdt-rebase
    #[cfg(feature = "cenc")]
    #[arg(
        long = "tfdt-base",
        value_name = "N",
        requires = "fragments_info",
        help_heading = "CENC decrypt"
    )]
    pub tfdt_base: Option<u64>,

    /// Output container format
    #[arg(
        short = 'f',
        long = "format",
        value_enum,
        help_heading = "Input/Output"
    )]
    pub format: Option<FormatArg>,

    /// Comma-separated track IDs to keep (default: all)
    #[arg(
        long = "tracks",
        value_name = "IDS",
        value_delimiter = ',',
        help_heading = "Input/Output"
    )]
    pub tracks: Vec<u32>,

    /// Print per-track metadata and exit (-j for pretty JSON)
    #[cfg(feature = "cenc")]
    #[arg(short = 'd', long = "dump", help_heading = "Inspect")]
    pub dump: bool,

    /// With `-d`/`--dump`: emit the metadata as pretty-printed JSON
    #[cfg(feature = "cenc")]
    #[arg(
        short = 'j',
        long = "json",
        requires = "dump",
        hide = true,
        help_heading = "Inspect"
    )]
    pub json: bool,

    /// Extract a WebVTT-in-fMP4 (wvtt) subtitle track to a plain .vtt text
    /// file (requires -o/--output). If the input has more than one WebVTT
    /// subtitle track, narrow to one first with --tracks <ID>
    #[cfg(feature = "cenc")]
    #[arg(long = "extract-text", help_heading = "Inspect")]
    pub extract_text: bool,

    /// Content key for a protected track: `<KID>:<KEY>` (32 hex chars, optional
    /// `0x` prefix or UUID hyphens) or `<TRACK_ID>:<KEY>` (numeric track ID).
    /// Repeatable; multiple keys for one KID/track enable same-KID key rotation.
    #[cfg(feature = "cenc")]
    #[arg(
        long = "key",
        value_name = "KID_OR_TRACK:KEY",
        help_heading = "CENC decrypt"
    )]
    pub keys: Vec<String>,

    /// Read `--key` specs from a text file (one `KID:KEY` / `TRACK_ID:KEY` per
    /// line, `#` comments ignored) or JSON (`{"key_id","key"}`, `{"IV","Key"}`,
    /// `{"keys":[...]}` or array of objects/strings). Avoids exposing keys in
    /// the process list.
    #[cfg(feature = "cenc")]
    #[arg(long = "key-file", value_name = "PATH", help_heading = "CENC decrypt")]
    pub key_file: Option<PathBuf>,

    /// Decrypt a bare fragment against this init segment's moov
    #[cfg(feature = "cenc")]
    #[arg(
        long = "fragments-info",
        value_name = "INIT_PATH",
        help_heading = "CENC decrypt"
    )]
    pub fragments_info: Option<PathBuf>,

    /// ffmpeg binary for the post-decrypt key-sanity check
    #[cfg(feature = "cenc")]
    #[arg(
        long = "ffmpeg-path",
        value_name = "PATH",
        help_heading = "CENC decrypt"
    )]
    pub ffmpeg_path: Option<PathBuf>,

    /// Run the key-sanity check on this --fragments-info job (off there by default)
    #[cfg(feature = "cenc")]
    #[arg(long = "key-sanity-check", help_heading = "CENC decrypt")]
    pub key_sanity_check: bool,

    /// Skip the post-decrypt wrong-key check (avoids an ffmpeg spawn per
    /// file). Doesn't affect --fragments-info (off there by default already)
    #[cfg(feature = "cenc")]
    #[arg(long = "skip-key-sanity-check", help_heading = "CENC decrypt")]
    pub skip_key_sanity_check: bool,

    /// Writer-thread output buffer size, in KB (default: 64)
    #[cfg(feature = "cenc")]
    #[arg(long = "writer-buf-kb", value_name = "KB", help_heading = "Tuning")]
    pub writer_buf_kb: Option<u32>,

    /// Byte threshold (in KB) above which a decrypt run is split across
    /// worker threads (default: 512)
    #[cfg(feature = "cenc")]
    #[arg(
        long = "parallel-decrypt-min-kb",
        value_name = "KB",
        help_heading = "Tuning"
    )]
    pub parallel_decrypt_min_kb: Option<u32>,

    /// Overlapped-read queue depth for the Windows IOCP read path (default: 8)
    #[cfg(feature = "cenc")]
    #[arg(long = "io-depth", value_name = "N", help_heading = "Tuning")]
    pub io_depth: Option<u32>,

    /// Disable the [profile] timing/per-track diagnostics (on by default).
    #[cfg(feature = "cenc")]
    #[arg(long = "no-profile", help_heading = "Diagnostics")]
    pub no_profile: bool,

    /// Persistent daemon mode: one JSON job per line on stdin, one JSON
    /// result per line on stdout, until EOF or a line that is --quit
    #[cfg(feature = "cenc")]
    #[arg(long = "daemon", help_heading = "Daemon mode")]
    pub daemon: bool,

    /// Whole-file HLS AES-128-CBC decrypt (bypasses CENC/MP4)
    #[cfg(feature = "sample-aes")]
    #[arg(
        long = "aes128",
        help_heading = "Raw HLS decrypt (bypasses CENC)"
    )]
    pub aes128: bool,

    /// HLS SAMPLE-AES decrypt for MPEG-TS (H.264/HEVC/AAC/AC-3/E-AC-3) and
    /// packed audio (ID3v2 + ADTS AAC / AC-3 / E-AC-3); also auto-detects the
    /// experimental BBTS .ts scheme with its own in-stream IV. Pair with
    /// --key <IV_or_KID>:<KEY> or --key-file <PATH>
    #[cfg(feature = "sample-aes")]
    #[arg(
        long = "sample-aes-ts",
        visible_alias = "sample-aes",
        help_heading = "Raw HLS decrypt (bypasses CENC)"
    )]
    pub sample_aes_ts: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[non_exhaustive]
pub enum FormatArg {
    Progressive,
}

impl From<FormatArg> for OutputFormat {
    fn from(a: FormatArg) -> Self {
        match a {
            FormatArg::Progressive => OutputFormat::Progressive,
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum CliError {
    Io(std::io::Error),
    Flux(crate::Error),
    UnknownContainer,
    UndeterminedFormat,
    NoTracksSelected,
    BadKey(String),
    UnsupportedSampleAes,
    KeySanityCheckFailed {
        track_id: u32,
        detail: String,
    },
    /// Several `--key` values for one KID and the checks cannot tell which fragment uses which.
    KeySelectionFailed {
        track_id: u32,
        detail: String,
    },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Io(e) => write!(f, "i/o error: {e}"),
            CliError::Flux(e) => write!(f, "flux error: {e}"),
            CliError::UnknownContainer => write!(
                f,
                "unknown input container: leading bytes match no supported format (MP4/CMAF)"
            ),
            CliError::UndeterminedFormat => write!(
                f,
                "output format not given and not inferable from the output extension; \
                 pass -f/--format"
            ),
            CliError::NoTracksSelected => {
                write!(f, "the --tracks selection matched no tracks in the input")
            }
            CliError::BadKey(reason) => {
                // `reason` is a fixed description; it must never carry the key material.
                write!(
                    f,
                    "invalid --key: {reason} (expected <32-hex-KID>:<32-hex-key>)"
                )
            }
            CliError::UnsupportedSampleAes => write!(
                f,
                "input carries a non-standard '4snf' box (SAMPLE-AES/FairPlay marker, not real \
                 CENC) -- this build has no decryptor for that scheme; use Shaka Packager instead \
                 of silently passing the track through undecrypted"
            ),
            CliError::KeySanityCheckFailed { track_id, detail } => write!(
                f,
                "decrypt likely failed: key is wrong for track {track_id}'s KID -- \
                 test-decoding the decrypted media found it invalid ({detail}). CENC/AES-CTR has \
                 no built-in integrity check, so a wrong key still produces a same-length output; \
                 this is caught by test-decoding decrypted frames instead. Nothing was written. \
                 If the key is certainly right, the checker may have misread an unusual stream: \
                 --skip-key-sanity-check skips the check (only with a single key per KID)"
            ),
            CliError::KeySelectionFailed { track_id, detail } => write!(
                f,
                "cannot tell which of the keys given for track {track_id}'s KID each fragment \
                 uses: {detail}. Nothing was written"
            ),
        }
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        CliError::Io(e)
    }
}

impl From<crate::Error> for CliError {
    fn from(e: crate::Error) -> Self {
        CliError::Flux(e)
    }
}

pub type CliResult<T> = Result<T, CliError>;

pub fn detect_container(data: &[u8]) -> CliResult<Container> {
    if data.len() >= EBML_HEADER_MAGIC.len() && data[..EBML_HEADER_MAGIC.len()] == EBML_HEADER_MAGIC
    {
        return Ok(Container::Webm);
    }
    if data.len() >= BOX_FOURCC_OFFSET + 4 {
        let fourcc = &data[BOX_FOURCC_OFFSET..BOX_FOURCC_OFFSET + 4];
        if ISOBMFF_LEADING_FOURCCS.iter().any(|f| f == fourcc) {
            return Ok(Container::Mp4);
        }
    }
    Err(CliError::UnknownContainer)
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Output {
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Opts {
    pub format: OutputFormat,
    pub tracks: Vec<u32>,
}

fn filter_for_bmff_mux(media: &Media) -> CliResult<Media> {
    let dropped: Vec<u32> = media
        .tracks
        .iter()
        .filter(|t| !t.spec.config.is_muxable_in_bmff())
        .map(|t| t.spec.track_id)
        .collect();
    if dropped.is_empty() {
        return Ok(media.clone());
    }
    eprintln!(
        "warning: dropping track(s) {dropped:?} from the progressive MP4 output \
         (no ISOBMFF carriage in this crate for their codec)"
    );
    let mut media = media.clone();
    media.tracks.retain(|t| t.spec.config.is_muxable_in_bmff());
    if media.tracks.is_empty() {
        return Err(CliError::Flux(crate::Error::InvalidInput(
            "no track is muxable in ISOBMFF",
        )));
    }
    Ok(media)
}

fn package(media: &Media, opts: &Opts) -> CliResult<Output> {
    match opts.format {
        OutputFormat::Progressive => {
            let media = filter_for_bmff_mux(media)?;
            Ok(Output::Bytes(ProgressiveMux::new(true).package(&media)?))
        }
        OutputFormat::FragmentedDecrypt => Err(CliError::Flux(crate::Error::InvalidInput(
            "fragmented decrypt never goes through the Media-IR package() path",
        ))),
        OutputFormat::WebmDecrypt => Err(CliError::Flux(crate::Error::InvalidInput(
            "webm decrypt never goes through the Media-IR package() path",
        ))),
        OutputFormat::Aes128Raw => Err(CliError::Flux(crate::Error::InvalidInput(
            "raw aes-128-cbc decrypt never goes through the Media-IR package() path",
        ))),
        OutputFormat::TsSampleAes => Err(CliError::Flux(crate::Error::InvalidInput(
            "ts sample-aes decrypt never goes through the Media-IR package() path",
        ))),
    }
}

#[cfg(feature = "cenc")]
#[derive(Default)]
struct RuntimeConfig {
    writer_buf_kb: Option<usize>,
    parallel_decrypt_min_kb: Option<usize>,
    #[cfg_attr(not(windows), allow(dead_code))]
    io_depth: Option<usize>,
    profile: Option<bool>,
}

#[cfg(feature = "cenc")]
static RUNTIME_CONFIG: std::sync::OnceLock<RuntimeConfig> = std::sync::OnceLock::new();

#[cfg(feature = "cenc")]
std::thread_local! {
    static SKIP_KEY_SANITY_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(feature = "cenc")]
fn runtime_config() -> &'static RuntimeConfig {
    RUNTIME_CONFIG.get_or_init(RuntimeConfig::default)
}

#[cfg(feature = "cenc")]
fn init_runtime_config(args: &Args) {
    SKIP_KEY_SANITY_CHECK.with(|c| c.set(args.skip_key_sanity_check));
    let _ = RUNTIME_CONFIG.set(RuntimeConfig {
        writer_buf_kb: args.writer_buf_kb.map(|v| v as usize),
        parallel_decrypt_min_kb: args.parallel_decrypt_min_kb.map(|v| v as usize),
        io_depth: args.io_depth.map(|v| v as usize),
        profile: if args.no_profile { Some(false) } else { None },
    });
}

#[cfg(feature = "cenc")]
fn profile_enabled() -> bool {
    runtime_config().profile.unwrap_or(true)
}

/// Decrypt one contiguous sample run of a fragment with `key`, then run the one-time wrong-key
/// check on it while `check_due` (single-key tracks; several-key tracks were checked per
/// fragment by the key plan before anything was written).
#[cfg(feature = "cenc")]
#[allow(clippy::too_many_arguments)]
fn decrypt_fragment_run(
    track_id: u32,
    crypto_track: &crate::cenc_decrypt::TrackCrypto,
    codec: &crate::CodecConfig,
    entries: &[crate::cenc::SampleEncryptionEntry],
    layouts: &[crate::cenc_decrypt::FragmentSampleLayout],
    key: &[u8; 16],
    key_map: &crate::cenc_decrypt::KeyMap,
    check_due: &mut bool,
    ffmpeg_path: Option<&Path>,
    buf: &mut [u8],
    scratch: &mut crate::cenc_decrypt::DecryptScratch,
    p2_crypto: &mut std::time::Duration,
) -> CliResult<()> {
    let sizes: Vec<usize> = layouts.iter().map(|l| l.size as usize).collect();
    let mut offsets: Vec<usize> = Vec::with_capacity(sizes.len());
    let mut pos = 0usize;
    for &s in &sizes {
        offsets.push(pos);
        pos = pos
            .checked_add(s)
            .ok_or_else(|| invalid("sample sizes overflow"))?;
    }
    if pos > buf.len() {
        return Err(invalid(
            "sample layout does not match the data/crypto entries",
        ));
    }

    let __s = std::time::Instant::now();
    decrypt_run_maybe_parallel(crypto_track, entries, key, key_map, buf, &sizes, scratch)?;
    *p2_crypto += __s.elapsed();

    if *check_due
        && let Some((probe_idx, last_is_frag_end)) =
            key_sanity::probe_indices(entries, layouts, key_sanity::wanted_samples(codec))
    {
        *check_due = false;
        let samples: Vec<&[u8]> = probe_idx
            .iter()
            .map(|&i| &buf[offsets[i]..offsets[i] + sizes[i]])
            .collect();
        let durs: Vec<u32> = probe_idx.iter().map(|&i| layouts[i].duration).collect();
        if let Err(detail) = key_sanity::check_samples_with_durations(
            codec,
            &samples,
            &durs,
            last_is_frag_end,
            ffmpeg_path,
        ) {
            return Err(CliError::KeySanityCheckFailed { track_id, detail });
        }
    }
    Ok(())
}

/// The key for chunk `ci` of `track_idx`: the per-fragment plan's choice when the track's KID
/// has several keys, else the track's only key. `None` for a clear track.
#[cfg(feature = "cenc")]
fn chunk_key<'k>(
    track_idx: usize,
    ci: usize,
    chunk_moof: &[usize],
    track_keys: &'k [Option<[u8; 16]>],
    track_plans: &[Option<key_plan::KeyPlan>],
    key_map: &'k crate::cenc_decrypt::KeyMap,
) -> CliResult<Option<&'k [u8; 16]>> {
    match &track_plans[track_idx] {
        Some(plan) => plan
            .key(key_map, chunk_moof[ci])
            .map(Some)
            .ok_or_else(|| invalid("no planned key for a fragment")),
        None => Ok(track_keys[track_idx].as_ref()),
    }
}

#[cfg(feature = "cenc")]
fn key_sanity_check_enabled() -> bool {
    !SKIP_KEY_SANITY_CHECK.with(std::cell::Cell::get)
}

fn writer_buf_capacity() -> usize {
    #[cfg(feature = "cenc")]
    let cli_kb = runtime_config().writer_buf_kb;
    #[cfg(not(feature = "cenc"))]
    let cli_kb: Option<usize> = None;

    cli_kb
        .map(|kb| (kb.min(MAX_WRITER_BUF_KB as usize)) * 1024)
        .unwrap_or(64 * 1024)
}

#[cfg(feature = "cenc")]
fn parallel_decrypt_threshold() -> usize {
    runtime_config()
        .parallel_decrypt_min_kb
        .map(|kb| kb.min(MAX_PARALLEL_MIN_KB as usize) * 1024)
        .unwrap_or(512 * 1024)
}

/// The content key of one sample: the KID of its `seig` sample group when the fragment rotates keys,
/// otherwise the track's own key.
#[cfg(feature = "cenc")]
fn sample_key<'a>(
    entry: &crate::cenc::SampleEncryptionEntry,
    track_key: &'a [u8; 16],
    keys: &'a crate::cenc_decrypt::KeyMap,
    allow_track_fallback: bool,
) -> Result<&'a [u8; 16], crate::Error> {
    match entry.explicit_kid {
        Some(kid) => keys
            .get(&kid)
            .or(if allow_track_fallback {
                Some(track_key)
            } else {
                None
            })
            .ok_or(crate::Error::InvalidInput(
                "no content key for this sample's seig key_id",
            )),
        None => Ok(track_key),
    }
}

#[cfg(feature = "cenc")]
fn decrypt_run_maybe_parallel(
    crypto_track: &crate::cenc_decrypt::TrackCrypto,
    entries: &[crate::cenc::SampleEncryptionEntry],
    key: &[u8; 16],
    keys: &crate::cenc_decrypt::KeyMap,
    buf: &mut [u8],
    sizes: &[usize],
    scratch: &mut crate::cenc_decrypt::DecryptScratch,
) -> CliResult<()> {
    let total: usize = sizes
        .iter()
        .try_fold(0usize, |acc, &s| acc.checked_add(s))
        .ok_or_else(|| invalid("sample sizes overflow"))?;
    if total > buf.len() || entries.len() < sizes.len() {
        return Err(invalid(
            "sample layout does not match the data/crypto entries",
        ));
    }
    let n_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);

    let zero_default_kid = crypto_track.tenc.default_kid == [0u8; 16];
    if n_threads <= 1 || total < parallel_decrypt_threshold() || sizes.len() < n_threads {
        let mut pos = 0usize;
        for (i, &size) in sizes.iter().enumerate() {
            let sample = &mut buf[pos..pos + size];
            pos += size;
            crate::cenc_decrypt::decrypt_sample_slice(
                crypto_track.scheme,
                &crypto_track.tenc,
                &entries[i],
                sample_key(&entries[i], key, keys, zero_default_kid)?,
                sample,
                scratch,
            )?;
        }
        return Ok(());
    }

    let mut samples: Vec<&mut [u8]> = Vec::with_capacity(sizes.len());
    let mut rest = buf;
    for &size in sizes {
        let (head, tail) = rest.split_at_mut(size);
        samples.push(head);
        rest = tail;
    }

    let chunk = sizes.len().div_ceil(n_threads);
    let entry_groups: Vec<&[crate::cenc::SampleEncryptionEntry]> = entries.chunks(chunk).collect();

    let error: std::sync::Mutex<Option<crate::Error>> = std::sync::Mutex::new(None);
    std::thread::scope(|s| {
        let mut sample_iter = samples.into_iter();
        for entry_group in &entry_groups {
            let group: Vec<&mut [u8]> = sample_iter.by_ref().take(chunk).collect();
            let crypto_track = &*crypto_track;
            let error = &error;
            s.spawn(move || {
                let mut scratch = crate::cenc_decrypt::DecryptScratch::default();
                for (sample, entry) in group.into_iter().zip(entry_group.iter()) {
                    let result = sample_key(entry, key, keys, zero_default_kid).and_then(|k| {
                        crate::cenc_decrypt::decrypt_sample_slice(
                            crypto_track.scheme,
                            &crypto_track.tenc,
                            entry,
                            k,
                            sample,
                            &mut scratch,
                        )
                    });
                    if let Err(e) = result {
                        *error.lock().unwrap() = Some(e);
                        return;
                    }
                }
            });
        }
    });
    if let Some(e) = error.into_inner().unwrap() {
        return Err(e.into());
    }
    Ok(())
}

fn input_path(args: &Args) -> &Path {
    args.in_positional
        .as_deref()
        .or(args.input.as_deref())
        .expect("clap requires one of <IN> or --input")
}

fn resolve_format(args: &Args) -> CliResult<OutputFormat> {
    if let Some(f) = args.format {
        return Ok(f.into());
    }
    args.output
        .as_deref()
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .and_then(OutputFormat::from_extension)
        .ok_or(CliError::UndeterminedFormat)
}

#[cfg(all(feature = "cli", feature = "cenc"))]
#[derive(serde::Deserialize)]
struct DaemonJob {
    #[serde(default)]
    input: Option<String>,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    fragments_info: Option<String>,
    #[serde(default)]
    scan: Option<String>,
    #[serde(default)]
    ffmpeg_path: Option<String>,
    #[serde(default)]
    key_sanity: bool,
    #[serde(default)]
    skip_key_sanity_check: bool,
    #[serde(default)]
    tfdt_base: Option<u64>,
    #[serde(default)]
    chunks: Option<String>,
    #[serde(default)]
    in_place: bool,
    #[serde(default)]
    tfdt_rebase: bool,
    #[serde(default)]
    aes128: bool,
    #[serde(default, alias = "sample_aes_ts")]
    sample_aes: bool,
}

#[cfg(all(feature = "cli", feature = "cenc"))]
#[derive(serde::Serialize)]
struct DaemonResult {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tracks: Option<Vec<scan::ScanTrack>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_cut: Option<u64>,
}

#[cfg(all(feature = "cli", feature = "cenc"))]
#[derive(Debug, PartialEq, Eq)]
enum LineRead {
    Eof,
    Line,
    TooLong,
}

/// Read one newline-terminated line into `buf` (terminator excluded), never holding more than
/// `max` bytes. An over-long line is drained to its end and reported as `TooLong`.
#[cfg(all(feature = "cli", feature = "cenc"))]
fn read_bounded_line<R: std::io::BufRead>(
    r: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> std::io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let (take, found) = match chunk.iter().position(|&b| b == b'\n') {
            Some(p) => (p, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(take + usize::from(found));
        if found {
            break;
        }
    }
    if too_long {
        Ok(LineRead::TooLong)
    } else if !any {
        Ok(LineRead::Eof)
    } else {
        Ok(LineRead::Line)
    }
}

#[cfg(all(feature = "cli", feature = "cenc"))]
pub fn run_daemon() -> std::process::ExitCode {
    use std::io::BufReader;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    // NOTE: `catch_unwind` below only has an effect in builds that unwind (dev/test). The
    // release profile uses `panic = "abort"`, where a panic terminates the whole daemon
    // process instead; job code must therefore return errors rather than rely on this.
    eprintln!("flux: daemon mode ready");
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut raw: Vec<u8> = Vec::new();

    loop {
        let line = match read_bounded_line(&mut reader, MAX_DAEMON_LINE, &mut raw) {
            Ok(LineRead::Eof) | Err(_) => break,
            Ok(LineRead::TooLong) => {
                let resp = "{\"ok\":false,\"error\":\"job line exceeds the maximum length (1 MiB); skipped\"}";
                if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
                    break;
                }
                continue;
            }
            Ok(LineRead::Line) => String::from_utf8_lossy(&raw).into_owned(),
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "--quit" {
            break;
        }

        let result = match serde_json::from_str::<DaemonJob>(line) {
            Ok(job) => {
                if let Some(scan_path) = job.scan {
                    let t0 = std::time::Instant::now();
                    match catch_unwind(AssertUnwindSafe(|| scan::scan_chunk(Path::new(&scan_path))))
                    {
                        Ok(Ok((tracks, scan_cut))) => DaemonResult {
                            ok: true,
                            error: None,
                            elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                            tracks: Some(tracks),
                            scan_cut,
                        },
                        Ok(Err(e)) => DaemonResult {
                            ok: false,
                            error: Some(e.to_string()),
                            elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                            tracks: None,
                            scan_cut: None,
                        },
                        Err(_) => DaemonResult {
                            ok: false,
                            error: Some("panic during scan (job aborted)".to_string()),
                            elapsed_ms: None,
                            tracks: None,
                            scan_cut: None,
                        },
                    }
                } else {
                    let t0 = std::time::Instant::now();
                    let valid_paths = if job.in_place {
                        job.input.is_some() || job.chunks.is_some()
                    } else if job.chunks.is_some() {
                        job.output.is_some()
                    } else {
                        job.input.is_some() && job.output.is_some()
                    };
                    #[cfg(not(feature = "sample-aes"))]
                    let sample_aes_unsupported = job.aes128 || job.sample_aes;
                    #[cfg(feature = "sample-aes")]
                    let sample_aes_unsupported = false;

                    if sample_aes_unsupported {
                        let mut keys = job.keys;
                        for k in keys.iter_mut() {
                            wipe_string(k);
                        }
                        DaemonResult {
                            ok: false,
                            error: Some(
                                "aes128 / sample_aes jobs require building with `--features sample-aes`"
                                    .to_string(),
                            ),
                            elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                            tracks: None,
                            scan_cut: None,
                        }
                    } else if !valid_paths {
                        let mut keys = job.keys;
                        for k in keys.iter_mut() {
                            wipe_string(k);
                        }
                        DaemonResult {
                            ok: false,
                            error: Some(if job.in_place {
                                "in_place job needs input or chunks".to_string()
                            } else if job.chunks.is_some() {
                                "chunks job needs output or in_place".to_string()
                            } else {
                                "decrypt job needs input and output".to_string()
                            }),
                            elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                            tracks: None,
                            scan_cut: None,
                        }
                    } else {
                        let format = if job.in_place
                            || job.chunks.is_some()
                            || job.aes128
                            || job.sample_aes
                            || job.output.as_deref() == Some("-")
                        {
                            None
                        } else {
                            Some(FormatArg::Progressive)
                        };
                        let args = Args {
                            help: None,
                            version: None,
                            in_positional: None,
                            input: job.input.as_ref().map(PathBuf::from),
                            output: job.output.as_ref().map(PathBuf::from),
                            dump: false,
                            json: false,
                            extract_text: false,
                            format,
                            tracks: Vec::new(),
                            keys: job.keys,
                            key_file: job.key_file.as_ref().map(PathBuf::from),
                            fragments_info: job.fragments_info.as_ref().map(PathBuf::from),
                            ffmpeg_path: job.ffmpeg_path.as_ref().map(PathBuf::from),
                            key_sanity_check: job.key_sanity,
                            skip_key_sanity_check: job.skip_key_sanity_check,
                            writer_buf_kb: None,
                            parallel_decrypt_min_kb: None,
                            io_depth: None,
                            no_profile: false,
                            chunks: job.chunks.as_ref().map(PathBuf::from),
                            in_place: job.in_place,
                            tfdt_rebase: job.tfdt_rebase,
                            tfdt_base: job.tfdt_base,
                            daemon: false,
                            #[cfg(feature = "sample-aes")]
                            aes128: job.aes128,
                            #[cfg(feature = "sample-aes")]
                            sample_aes_ts: job.sample_aes,
                        };
                        match catch_unwind(AssertUnwindSafe(|| run(args))) {
                            Ok(Ok(_)) => DaemonResult {
                                ok: true,
                                error: None,
                                elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                                tracks: None,
                                scan_cut: None,
                            },
                            Ok(Err(e)) => DaemonResult {
                                ok: false,
                                error: Some(e.to_string()),
                                elapsed_ms: Some(t0.elapsed().as_millis() as u64),
                                tracks: None,
                                scan_cut: None,
                            },
                            Err(_) => DaemonResult {
                                ok: false,
                                error: Some("panic during decrypt (job aborted)".to_string()),
                                elapsed_ms: None,
                                tracks: None,
                                scan_cut: None,
                            },
                        }
                    }
                }
            }
            Err(e) => DaemonResult {
                ok: false,
                error: Some(format!("bad job line: {e}")),
                elapsed_ms: None,
                tracks: None,
                scan_cut: None,
            },
        };

        let resp = serde_json::to_string(&result).unwrap_or_else(|_| {
            "{\"ok\":false,\"error\":\"response serialize failure\"}".to_string()
        });
        if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
            break;
        }
    }

    std::process::ExitCode::SUCCESS
}

/// Canonicalize `p`; when it does not exist yet (a fresh output), canonicalize its parent
/// and re-attach the file name so the result is still comparable.
fn canonical_or_parent(p: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(p) {
        return Some(c);
    }
    let name = p.file_name()?;
    let parent = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    Some(fs::canonicalize(parent).ok()?.join(name))
}

/// True when `a` and `b` name the same file (after resolving symlinks / `..`), including
/// the case where one of them does not exist yet.
fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (canonical_or_parent(a), canonical_or_parent(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Refuse an output path that would overwrite one of the inputs.
fn ensure_output_distinct(inputs: &[&Path], out: &Path) -> CliResult<()> {
    for i in inputs {
        if same_file(i, out) {
            return Err(CliError::Flux(crate::Error::InvalidInput(
                "output path is the same file as an input; refusing to overwrite it",
            )));
        }
    }
    Ok(())
}

pub fn run(args: Args) -> CliResult<(Container, OutputFormat)> {
    #[cfg(not(feature = "cenc"))]
    {
        let _ = args;
        return Err(CliError::Flux(crate::Error::InvalidInput(
            "this build requires the `cenc` feature (decrypt-to-progressive-MP4 is the only \
             supported operation)",
        )));
    }

    #[cfg(feature = "cenc")]
    {
        let mut args = args;
        if let Some(ref kf) = args.key_file {
            match load_key_file(kf) {
                Ok(loaded) => args.keys.extend(loaded),
                Err(e) => {
                    for k in args.keys.iter_mut() {
                        wipe_string(k);
                    }
                    return Err(e);
                }
            }
        }
        let result = run_guarded(&args);
        for k in args.keys.iter_mut() {
            wipe_string(k);
        }
        result
    }
}

#[cfg(feature = "cenc")]
fn run_guarded(args: &Args) -> CliResult<(Container, OutputFormat)> {
    if args.dump {
        return run_impl(args, None);
    }
    if args.in_place || args.chunks.is_some() {
        return run_fmp4_inplace(args);
    }
    let Some(out) = args.output.as_deref() else {
        return Err(CliError::Flux(crate::Error::InvalidInput(
            "-o/--output is required",
        )));
    };
    // `-o -` streams the decrypted fragmented MP4: a progressive file needs a seekable output.
    if out == Path::new("-") {
        if args.fragments_info.is_some() {
            return Err(invalid("-o - cannot be used with --fragments-info"));
        }
        if args.format.is_some() {
            return Err(invalid(
                "-o - writes the decrypted fragmented MP4 as it is; -f/--format does not apply",
            ));
        }
        return run_fmp4_inplace(args);
    }
    let in_path = input_path(args);
    let mut inputs: Vec<&Path> = vec![in_path];
    if let Some(init) = args.fragments_info.as_deref() {
        inputs.push(init);
    }
    ensure_output_distinct(&inputs, out)?;
    run_impl(args, Some(out))
}

/// `-o -` streams raw MP4 bytes: on a terminal that only prints garbage (and corrupts the console).
pub fn ensure_stdout_is_not_a_terminal(is_terminal: bool) -> CliResult<()> {
    if is_terminal {
        return Err(invalid(
            "refusing to write media to a terminal; pipe or redirect `-o -` (e.g. `| ffmpeg -f mp4 -i -`)",
        ));
    }
    Ok(())
}

/// `--in-place`, `--chunks` and/or `-o -`: size-preserving decrypt of a fragmented MP4.
#[cfg(feature = "cenc")]
fn run_fmp4_inplace(args: &Args) -> CliResult<(Container, OutputFormat)> {
    init_runtime_config(args);
    if !args.tracks.is_empty() {
        return Err(invalid(
            "--tracks is not supported with --in-place, --chunks or -o -",
        ));
    }
    let paths: Vec<PathBuf> = match &args.chunks {
        Some(dir) => inplace::list_chunks(dir)?,
        None => vec![input_path(args).to_path_buf()],
    };
    if args.in_place {
        let set = inplace::ChunkSet::open(&paths, true)?;
        inplace::decrypt_fmp4(
            &set,
            inplace::Dest::InPlace,
            &args.keys,
            args.ffmpeg_path.as_deref(),
            args.tfdt_rebase,
        )?;
    } else {
        let out = args
            .output
            .as_deref()
            .ok_or(CliError::Flux(crate::Error::InvalidInput(
                "-o/--output is required",
            )))?;
        let to_stdout = out == Path::new("-");
        if to_stdout {
            ensure_stdout_is_not_a_terminal(std::io::IsTerminal::is_terminal(&std::io::stdout()))?;
        } else {
            let inputs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
            ensure_output_distinct(&inputs, out)?;
        }
        let set = inplace::ChunkSet::open(&paths, false)?;
        let dest = if to_stdout {
            inplace::Dest::Stdout
        } else {
            inplace::Dest::File(out)
        };
        inplace::decrypt_fmp4(
            &set,
            dest,
            &args.keys,
            args.ffmpeg_path.as_deref(),
            args.tfdt_rebase,
        )?;
    }
    Ok((Container::Mp4, OutputFormat::FragmentedDecrypt))
}

#[cfg(feature = "cenc")]
fn run_impl(args: &Args, output: Option<&Path>) -> CliResult<(Container, OutputFormat)> {
    {
        init_runtime_config(args);
        let in_path = input_path(args).to_path_buf();

        if args.dump {
            dump::dump_streams(&in_path, &args.tracks, args.json)?;
            return Ok((Container::Mp4, OutputFormat::Progressive));
        }

        let output = output.ok_or(CliError::Flux(crate::Error::InvalidInput(
            "-o/--output is required",
        )))?;

        if args.extract_text {
            extract_text::extract_text(&in_path, &args.tracks, output)?;
            return Ok((Container::Mp4, OutputFormat::Progressive));
        }

        #[cfg(feature = "sample-aes")]
        if args.aes128 {
            let spec = args.keys.first().ok_or_else(|| {
                CliError::Flux(crate::Error::InvalidInput(
                    "--aes128 requires a --key <IV>:<KEY> value",
                ))
            })?;
            let (iv, key) = parse_key(spec)?;
            stream_decrypt_aes128_cbc(&in_path, output, &key, &iv)?;
            return Ok((Container::Raw, OutputFormat::Aes128Raw));
        }

        #[cfg(feature = "sample-aes")]
        if args.sample_aes_ts {
            if args.keys.is_empty() {
                return Err(CliError::Flux(crate::Error::InvalidInput(
                    "--sample-aes-ts requires a --key <IV_or_KID>:<KEY> value",
                )));
            }
            let key_ivs: Vec<([u8; 16], [u8; 16])> = args
                .keys
                .iter()
                .map(|spec| {
                    let (iv_or_kid, key) = parse_key(spec)?;
                    Ok((key, iv_or_kid))
                })
                .collect::<CliResult<_>>()?;
            let input = fs::read(&in_path)?;

            if crate::ts_bbts_decrypt::looks_like_bbts(&input) {
                eprintln!(
                    "flux: warning: --sample-aes-ts auto-detected the BBTS variant on this \
                     input (in-band base-IV marker found) -- this path is EXPERIMENTAL and has \
                     never been verified against real BBTS-protected content, only against a \
                     synthetic, self-built test asset. Treat its output as unverified."
                );
                let decrypted = crate::ts_bbts_decrypt::decrypt_ts_bbts(&input, &key_ivs[0].0)?;
                fs::write(output, &decrypted)?;
                return Ok((Container::Raw, OutputFormat::TsSampleAes));
            }

            let decrypted = crate::ts_sample_aes::decrypt_ts_sample_aes_multi(&input, &key_ivs)?;
            fs::write(output, &decrypted)?;
            return Ok((Container::Raw, OutputFormat::TsSampleAes));
        }

        if let Some(init_path) = &args.fragments_info {
            decrypt_fragment(
                init_path,
                &in_path,
                output,
                &args.keys,
                &args.tracks,
                args.ffmpeg_path.as_deref(),
                args.key_sanity_check,
                args.tfdt_base,
            )?;
            return Ok((Container::Mp4, OutputFormat::Progressive));
        }

        if let Some(result) = try_decrypt_webm(&in_path, output, &args.keys)? {
            return Ok(result);
        }

        if input_has_fps_marker(&in_path)? {
            return Err(CliError::UnsupportedSampleAes);
        }

        let format = resolve_format(args)?;

        let __profile = profile_enabled();
        let __tf = std::time::Instant::now();

        if format == OutputFormat::Progressive
            && stream_decrypt_to_progressive_mp4(
                &in_path,
                output,
                &args.keys,
                &args.tracks,
                args.ffmpeg_path.as_deref(),
            )?
        {
            return Ok((Container::Mp4, format));
        }

        if format == OutputFormat::Progressive
            && stream_decrypt_progressive_to_progressive_mp4(
                &in_path,
                output,
                &args.keys,
                &args.tracks,
                args.ffmpeg_path.as_deref(),
            )?
        {
            return Ok((Container::Mp4, format));
        }

        if __profile {
            eprintln!(
                "[profile][fallback] streaming path declined (input is not a fragmented moov+moof \
                 MP4/CMAF) -- falling back to whole-file in-memory decrypt+mux: {:?}",
                __tf.elapsed()
            );
        }

        let input = fs::read(&in_path)?;
        if __profile {
            eprintln!(
                "[profile][fallback] fs::read whole input: {:?} ({} bytes resident)",
                __tf.elapsed(),
                input.len()
            );
        }
        let container = detect_container(&input)?;

        let opts = Opts {
            format,
            tracks: args.tracks.clone(),
        };

        let mut media = decrypt_input(&input, container, &args.keys)?;
        if __profile {
            eprintln!(
                "[profile][fallback] decrypt_input (raw input + decrypted Media both \
                 resident): {:?}",
                __tf.elapsed()
            );
        }
        drop(input);
        if __profile {
            eprintln!(
                "[profile][fallback] dropped raw input, only decrypted Media resident: {:?}",
                __tf.elapsed()
            );
        }
        for track in &mut media.tracks {
            let new_timescale = crate::progressive::rescale_track_samples_if_needed(
                track.spec.timescale,
                track.spec.config.audio_sample_rate().unwrap_or(0),
                &mut track.samples,
            );
            if __profile && new_timescale != track.spec.timescale {
                eprintln!(
                    "[profile][fallback][track {}] timescale {} would overflow a 32-bit tick \
                     accumulator over this track's duration (known VLC classic-mp4-demuxer \
                     issue) -- rescaled to {}",
                    track.spec.track_id, track.spec.timescale, new_timescale
                );
            }
            crate::progressive::rescale_edit_list_media_time(
                &mut track.spec.edit_list,
                track.spec.timescale,
                new_timescale,
            );
            track.spec.timescale = new_timescale;
        }
        if !opts.tracks.is_empty() {
            media
                .tracks
                .retain(|t| opts.tracks.contains(&t.spec.track_id));
            if media.tracks.is_empty() {
                return Err(CliError::NoTracksSelected);
            }
        }
        let packaged = package(&media, &opts)?;
        if __profile {
            let Output::Bytes(ref b) = packaged;
            eprintln!(
                "[profile][fallback] package (decrypted Media + packaged output both \
                 resident, {} bytes packaged): {:?}",
                b.len(),
                __tf.elapsed()
            );
        }
        drop(media);
        if __profile {
            eprintln!(
                "[profile][fallback] dropped decrypted Media, only packaged output \
                 resident: {:?}",
                __tf.elapsed()
            );
        }
        write_output(output, packaged)?;
        if __profile {
            eprintln!("[profile][fallback] grand total: {:?}", __tf.elapsed());
            eprintln!("[profile] path: whole-file in-memory fallback");
        }
        Ok((container, format))
    }
}

fn write_output(out_path: &Path, out: Output) -> CliResult<()> {
    let Output::Bytes(b) = out;
    fs::write(out_path, b)?;
    Ok(())
}

#[cfg(feature = "sample-aes")]
fn stream_decrypt_aes128_cbc(
    in_path: &Path,
    out_path: &Path,
    key: &[u8; 16],
    iv: &[u8; 16],
) -> CliResult<()> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit, generic_array::GenericArray};
    type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

    let __profile = profile_enabled();
    let __t0 = std::time::Instant::now();

    const CHUNK_LEN: usize = 1 << 20;

    let mut reader = BufReader::with_capacity(CHUNK_LEN, fs::File::open(in_path)?);
    let mut writer = BufWriter::with_capacity(writer_buf_capacity(), fs::File::create(out_path)?);
    let mut dec = Aes128CbcDec::new(key.into(), iv.into());

    let mut buf = vec![0u8; CHUNK_LEN];
    let mut pending_block: Option<[u8; 16]> = None;
    let mut total_in: u64 = 0;
    let mut had_partial_tail = false;
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        total_in += filled as u64;

        let whole_len = (filled / 16) * 16;
        for block in buf[..whole_len].chunks_exact_mut(16) {
            dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
        }

        let mut pos = 0usize;
        while pos < whole_len {
            if let Some(prev) = pending_block.take() {
                writer.write_all(&prev)?;
            }
            pending_block = Some(buf[pos..pos + 16].try_into().expect("chunks_exact(16)"));
            pos += 16;
        }

        if whole_len < filled {
            had_partial_tail = true;
            if let Some(prev) = pending_block.take() {
                writer.write_all(&prev)?;
            }
            writer.write_all(&buf[whole_len..filled])?;
        }

        if filled < buf.len() {
            break;
        }
    }

    let pad_note: &'static str;
    if had_partial_tail {
        pad_note = "input length not a multiple of 16 -- trailing bytes passed through raw, no PKCS#7 check possible";
    } else if let Some(last) = pending_block {
        let pad_len = last[15] as usize;
        let valid_pkcs7 = (1..=16).contains(&pad_len)
            && last[16 - pad_len..].iter().all(|&b| b as usize == pad_len);
        if valid_pkcs7 {
            writer.write_all(&last[..16 - pad_len])?;
            pad_note = "valid PKCS#7 padding on final block, stripped";
        } else {
            writer.write_all(&last)?;
            pad_note = "no valid PKCS#7 padding on final block -- kept raw instead of stripping";
        }
    } else {
        pad_note = "empty input, nothing to decrypt";
    }

    writer.flush()?;

    if __profile {
        eprintln!(
            "[profile] aes128 stream decrypt: {:?} ({total_in} bytes in) -- {pad_note}",
            __t0.elapsed()
        );
    }

    Ok(())
}

#[cfg(feature = "cenc")]
fn decrypt_input(input: &[u8], container: Container, keys: &[String]) -> CliResult<Media> {
    use bitforge::Decrypt;

    if container != Container::Mp4 {
        return Err(CliError::Flux(crate::Error::InvalidInput(
            "--decrypt only applies to CENC-protected MP4/CMAF input",
        )));
    }
    let key_map = build_key_map(keys)?;
    if key_map.any_multiple_keys() {
        // This whole-file path decrypts each track with one key and cannot check fragments.
        return Err(invalid(
            "several --key values for one KID need a moov+moof (fragmented) or moov-only MP4 \
             input; this input layout is decrypted with a single key per KID",
        ));
    }
    let decryptor = crate::cenc_decrypt::CencDecryptor::from_fmp4(input)?;
    let mut media = decryptor.demux()?;
    decryptor.decrypt(&mut media, &key_map)?;
    Ok(media)
}

struct TopLevelBox {
    box_type: [u8; 4],
    offset: u64,
    size: u64,
}

#[cfg(feature = "cenc")]
fn scan_top_level_boxes(file: &mut fs::File) -> CliResult<Vec<TopLevelBox>> {
    use crate::box_types::{BOX_HEADER_MIN_SIZE, BoxHeader, LARGESIZE_SIZE, UUID_TYPE_SIZE};
    use bitforge::Parse;

    let file_len = file.metadata()?.len();
    let mut boxes = Vec::new();
    let mut offset = 0u64;
    let mut header_buf = [0u8; BOX_HEADER_MIN_SIZE + LARGESIZE_SIZE + UUID_TYPE_SIZE];
    while offset < file_len {
        file.seek(SeekFrom::Start(offset))?;
        let want = (file_len - offset).min(header_buf.len() as u64) as usize;
        file.read_exact(&mut header_buf[..want])?;
        let header = BoxHeader::parse(&header_buf[..want])?;
        if header.size == 0 {
            return Err(CliError::Flux(crate::Error::InvalidInput(
                "top-level box with size 0 (to-EOF) is not supported by the \
                 streaming --decrypt scan",
            )));
        }
        if header.size < BOX_HEADER_MIN_SIZE as u64 {
            return Err(CliError::Flux(crate::Error::InvalidInput(
                "top-level box size is smaller than a box header",
            )));
        }
        boxes.push(TopLevelBox {
            box_type: header.box_type.0,
            offset,
            size: header.size,
        });
        match offset.checked_add(header.size) {
            Some(end) if end <= file_len => offset = end,
            _ => break,
        }
    }
    Ok(boxes)
}

fn invalid(msg: &'static str) -> CliError {
    CliError::Flux(crate::Error::InvalidInput(msg))
}

/// `offset + size`, rejecting arithmetic wrap and boxes that run past `len`.
fn checked_box_end(offset: u64, size: u64, len: u64) -> CliResult<u64> {
    match offset.checked_add(size) {
        Some(end) if end <= len => Ok(end),
        _ => Err(invalid(
            "box extends past the end of the data (truncated or corrupt input)",
        )),
    }
}

/// Read `size` bytes at `offset`, refusing ranges beyond the file's actual length before
/// allocating anything.
#[cfg(feature = "cenc")]
fn read_region(file: &mut fs::File, offset: u64, size: u64) -> CliResult<Vec<u8>> {
    // The allocation is bounded by the real file length, so no extra cap is needed.
    let len = file.metadata()?.len();
    checked_box_end(offset, size, len)?;
    let size = usize::try_from(size).map_err(|_| invalid("box does not fit in memory"))?;
    let mut buf = vec![0u8; size];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

#[cfg(feature = "cenc")]
fn input_has_fps_marker(in_path: &Path) -> CliResult<bool> {
    let Ok(mut file) = fs::File::open(in_path) else {
        return Ok(false);
    };
    let Ok(top_level) = scan_top_level_boxes(&mut file) else {
        return Ok(false);
    };
    let mut found_4snf = false;
    let mut moov_bytes: Option<Vec<u8>> = None;
    for b in &top_level {
        if &b.box_type == b"4snf" {
            found_4snf = true;
            continue;
        }
        const CONTAINER_TYPES: [[u8; 4]; 9] = [
            *b"moov", *b"trak", *b"mdia", *b"minf", *b"stbl", *b"mvex", *b"edts", *b"udta",
            *b"moof",
        ];
        if !CONTAINER_TYPES.contains(&b.box_type) {
            continue;
        }
        let Ok(buf) = read_region(&mut file, b.offset, b.size) else {
            continue;
        };
        if buf.len() >= BOX_FOURCC_OFFSET + 4
            && box_tree_contains(&buf[BOX_FOURCC_OFFSET + 4..], b"4snf")
        {
            found_4snf = true;
        }
        if &b.box_type == b"moov" {
            moov_bytes = Some(buf);
        }
    }
    if !found_4snf {
        return Ok(false);
    }
    // FairPlay / CENC MP4s sometimes rename `sinf` to `4snf` while still carrying a
    // standard `frma` + supported `schm` (cenc/cbcs/cbc2/...) + `schi`/`tenc`. Allow
    // those through to the CENC decryptor, and keep refusing opaque/non-CENC `4snf`.
    if let Some(moov) = moov_bytes
        && let Ok(tracks) = crate::cenc_decrypt::harvest_moov_crypto(&moov)
        && tracks.iter().any(|t| t.tenc.default_is_protected != 0)
    {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(feature = "cenc")]
fn box_tree_contains(data: &[u8], target: &[u8; 4]) -> bool {
    fn scan(data: &[u8], target: &[u8; 4], depth: u32) -> bool {
        if depth > 16 {
            return false;
        }
        use crate::box_types::BoxHeader;
        use bitforge::Parse;

        let mut offset = 0usize;
        while offset + 8 <= data.len() {
            let Ok(header) = BoxHeader::parse(&data[offset..]) else {
                break;
            };
            let hdr_len = header.header_size();
            let box_size = if header.size == 0 {
                data.len() - offset
            } else {
                match usize::try_from(header.size) {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            // `box_size > remaining` instead of `offset + box_size > len` (no wrap), and
            // a box smaller than its header would never advance.
            if box_size < hdr_len || hdr_len == 0 || box_size > data.len() - offset {
                break;
            }
            if header.box_type.is(target) {
                return true;
            }
            const CONTAINER_TYPES: [[u8; 4]; 9] = [
                *b"moov", *b"trak", *b"mdia", *b"minf", *b"stbl", *b"mvex", *b"edts", *b"udta",
                *b"moof",
            ];
            let child_skip = if CONTAINER_TYPES.iter().any(|t| header.box_type.is(t)) {
                Some(hdr_len)
            } else if header.box_type.is(b"stsd") {
                Some(hdr_len + 8)
            } else if header.box_type.is(b"encv") {
                Some(hdr_len + 78)
            } else if header.box_type.is(b"enca") {
                let ver = data
                    .get(offset + hdr_len + 8..offset + hdr_len + 10)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0);
                let fixed = match ver {
                    0 => 28,
                    1 => 44,
                    2 => 64,
                    _ => 28,
                };
                Some(hdr_len + fixed)
            } else if header.box_type.is(b"encs") || header.box_type.is(b"enct") {
                Some(hdr_len + 8)
            } else {
                None
            };
            if let Some(skip) = child_skip
                && skip < box_size
                && scan(&data[offset + skip..offset + box_size], target, depth + 1)
            {
                return true;
            }
            offset += box_size;
        }
        false
    }
    scan(data, target, 0)
}

#[cfg(all(feature = "cenc", not(windows)))]
fn read_contiguous_run(
    file: &mut fs::File,
    layouts: &[crate::cenc_decrypt::FragmentSampleLayout],
    scratch: &mut Vec<u8>,
) -> CliResult<(usize, usize)> {
    let first = &layouts[0];
    let file_len = file.metadata()?.len();
    let mut run_len = 1;
    let mut end = checked_box_end(first.file_offset, first.size as u64, file_len)?;
    for layout in &layouts[1..] {
        if layout.file_offset != end {
            break;
        }
        let Ok(next_end) = checked_box_end(end, layout.size as u64, file_len) else {
            break;
        };
        if next_end - first.file_offset > MAX_SINGLE_READ {
            break;
        }
        end = next_end;
        run_len += 1;
    }
    let needed = (end - first.file_offset) as usize;
    if scratch.len() < needed {
        scratch.resize(needed, 0);
    }
    file.seek(SeekFrom::Start(first.file_offset))?;
    file.read_exact(&mut scratch[..needed])?;
    Ok((run_len, needed))
}

#[cfg(all(feature = "cenc", windows))]
fn open_sequential(path: &Path) -> std::io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
}

#[cfg(all(feature = "cenc", not(windows)))]
fn open_sequential(path: &Path) -> std::io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(feature = "cenc")]
fn split_into_contiguous_runs(
    layouts: &[crate::cenc_decrypt::FragmentSampleLayout],
) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    let mut i = 0;
    while i < layouts.len() {
        let start = layouts[i].file_offset;
        let mut end = start.saturating_add(layouts[i].size as u64);
        let mut count = 1;
        while i + count < layouts.len() && layouts[i + count].file_offset == end {
            let next = end.saturating_add(layouts[i + count].size as u64);
            if next == u64::MAX || next - start > MAX_SINGLE_READ {
                break;
            }
            end = next;
            count += 1;
        }
        runs.push((i, count));
        i += count;
    }
    runs
}

#[cfg(all(feature = "cenc", windows))]
fn io_depth() -> usize {
    runtime_config()
        .io_depth
        .filter(|&n| n > 0)
        .map(|n| n.min(MAX_IO_DEPTH as usize))
        .unwrap_or(8)
}

#[cfg(all(feature = "cenc", windows))]
#[allow(clippy::too_many_arguments)]
fn run_pass2(
    in_path: &Path,
    chunk_plan: &[(usize, usize, usize)],
    chunk_moof: &[usize],
    track_layout: &[Vec<crate::cenc_decrypt::FragmentSampleLayout>],
    track_crypto: &[Vec<crate::cenc::SampleEncryptionEntry>],
    target_track_ids: &[u32],
    track_codecs: &[crate::CodecConfig],
    crypto_tracks: &[crate::cenc_decrypt::TrackCrypto],
    track_keys: &[Option<[u8; 16]>],
    track_plans: &[Option<key_plan::KeyPlan>],
    key_map: &crate::cenc_decrypt::KeyMap,
    ffmpeg_path: Option<&Path>,
    p2_read: &mut std::time::Duration,
    p2_crypto: &mut std::time::Duration,
    buf_tx: &std::sync::mpsc::SyncSender<Vec<u8>>,
) -> CliResult<()> {
    // (chunk index, track index, first sample, sample count) per contiguous read job.
    let mut job_plan: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut jobs: Vec<(u64, usize)> = Vec::new();
    let in_len = fs::metadata(in_path)?.len();
    for (ci, &(track_idx, start, count)) in chunk_plan.iter().enumerate() {
        let layouts = &track_layout[track_idx][start..start + count];
        for (local_start, local_count) in split_into_contiguous_runs(layouts) {
            let abs_start = start + local_start;
            let file_offset = track_layout[track_idx][abs_start].file_offset;
            let byte_len: usize = track_layout[track_idx][abs_start..abs_start + local_count]
                .iter()
                .map(|l| l.size as usize)
                .sum();
            checked_box_end(file_offset, byte_len as u64, in_len)?;
            job_plan.push((ci, track_idx, abs_start, local_count));
            jobs.push((file_offset, byte_len));
        }
    }

    let queue_depth: usize = io_depth();

    let reader = flux_iocp::OverlappedReader::open(in_path)?;

    let mut pending: std::collections::HashMap<usize, std::io::Result<Vec<u8>>> =
        std::collections::HashMap::new();
    let mut next_expected = 0usize;
    let mut result: CliResult<()> = Ok(());
    let mut scratch = crate::cenc_decrypt::DecryptScratch::default();
    let key_sanity_on = key_sanity_check_enabled();
    let mut check_due: Vec<bool> = track_plans
        .iter()
        .map(|p| key_sanity_on && p.is_none())
        .collect();

    reader.read_all(&jobs, queue_depth, |job_id, r| {
        let __s = std::time::Instant::now();
        pending.insert(job_id, r);
        while let Some(r) = pending.remove(&next_expected) {
            let mut buf = match r {
                Ok(b) => b,
                Err(e) => {
                    result = Err(CliError::Io(e));
                    return false;
                }
            };
            *p2_read += __s.elapsed();

            let (ci, track_idx, start, count) = job_plan[next_expected];
            let track_id = target_track_ids[track_idx];
            let Some(crypto_track) = crypto_tracks.iter().find(|t| t.track_id == track_id) else {
                result = Err(invalid("no crypto metadata for a selected track"));
                return false;
            };
            let key = match chunk_key(track_idx, ci, chunk_moof, track_keys, track_plans, key_map) {
                Ok(k) => k,
                Err(e) => {
                    result = Err(e);
                    return false;
                }
            };
            // Clear tracks carry no per-sample crypto entries; only slice them when a key
            // is in play (the sample-count match was verified for those in the caller).
            if let Some(key) = key
                && let Err(e) = decrypt_fragment_run(
                    track_id,
                    crypto_track,
                    &track_codecs[track_idx],
                    &track_crypto[track_idx][start..start + count],
                    &track_layout[track_idx][start..start + count],
                    key,
                    key_map,
                    &mut check_due[track_idx],
                    ffmpeg_path,
                    &mut buf,
                    &mut scratch,
                    p2_crypto,
                )
            {
                result = Err(e);
                return false;
            }
            if buf_tx.send(buf).is_err() {
                result = Err(CliError::Flux(crate::Error::InvalidInput(
                    "writer thread died",
                )));
                return false;
            }
            next_expected += 1;
        }
        true
    })?;
    result
}

#[cfg(all(feature = "cenc", not(windows)))]
#[allow(clippy::too_many_arguments)]
fn run_pass2(
    file: &mut fs::File,
    chunk_plan: &[(usize, usize, usize)],
    chunk_moof: &[usize],
    track_layout: &[Vec<crate::cenc_decrypt::FragmentSampleLayout>],
    track_crypto: &[Vec<crate::cenc::SampleEncryptionEntry>],
    target_track_ids: &[u32],
    track_codecs: &[crate::CodecConfig],
    crypto_tracks: &[crate::cenc_decrypt::TrackCrypto],
    track_keys: &[Option<[u8; 16]>],
    track_plans: &[Option<key_plan::KeyPlan>],
    key_map: &crate::cenc_decrypt::KeyMap,
    ffmpeg_path: Option<&Path>,
    p2_read: &mut std::time::Duration,
    p2_crypto: &mut std::time::Duration,
    buf_tx: &std::sync::mpsc::SyncSender<Vec<u8>>,
) -> CliResult<()> {
    let mut scratch: Vec<u8> = Vec::with_capacity(4 << 20);
    let mut cbc_scratch = crate::cenc_decrypt::DecryptScratch::default();
    let key_sanity_on = key_sanity_check_enabled();
    let mut check_due: Vec<bool> = track_plans
        .iter()
        .map(|p| key_sanity_on && p.is_none())
        .collect();
    for (ci, &(track_idx, start, count)) in chunk_plan.iter().enumerate() {
        let track_id = target_track_ids[track_idx];
        let crypto_track = crypto_tracks
            .iter()
            .find(|t| t.track_id == track_id)
            .ok_or_else(|| invalid("no crypto metadata for a selected track"))?;
        let layouts = &track_layout[track_idx][start..start + count];
        let key = chunk_key(track_idx, ci, chunk_moof, track_keys, track_plans, key_map)?;

        let mut idx = 0;
        while idx < layouts.len() {
            let __s = std::time::Instant::now();
            let (run_len, run_bytes) = read_contiguous_run(file, &layouts[idx..], &mut scratch)?;
            *p2_read += __s.elapsed();
            let mut buf = scratch[..run_bytes].to_vec();
            if let Some(key) = key {
                let entries = &track_crypto[track_idx][start..start + count];
                decrypt_fragment_run(
                    track_id,
                    crypto_track,
                    &track_codecs[track_idx],
                    &entries[idx..idx + run_len],
                    &layouts[idx..idx + run_len],
                    key,
                    key_map,
                    &mut check_due[track_idx],
                    ffmpeg_path,
                    &mut buf,
                    &mut cbc_scratch,
                    p2_crypto,
                )?;
            }
            if buf_tx.send(buf).is_err() {
                return Err(CliError::Flux(crate::Error::InvalidInput(
                    "writer thread died",
                )));
            }
            idx += run_len;
        }
    }
    Ok(())
}

#[cfg(feature = "cenc")]
fn stream_decrypt_to_progressive_mp4(
    in_path: &Path,
    out_path: &Path,
    keys: &[String],
    tracks_filter: &[u32],
    ffmpeg_path: Option<&Path>,
) -> CliResult<bool> {
    use crate::cenc_decrypt;
    use crate::media::Track;
    use crate::pipeline::TrackSpec;
    use crate::progressive::{ProgressiveMux, SampleMeta};

    let __profile = profile_enabled();
    let __t0 = std::time::Instant::now();
    let mut file = open_sequential(in_path)?;

    let mut head = [0u8; BOX_FOURCC_OFFSET + 4];
    if file.read_exact(&mut head).is_err() {
        return Ok(false);
    }
    if !ISOBMFF_LEADING_FOURCCS
        .iter()
        .any(|f| f == &head[BOX_FOURCC_OFFSET..BOX_FOURCC_OFFSET + 4])
    {
        return Ok(false);
    }

    let top_level = scan_top_level_boxes(&mut file)?;
    if __profile {
        eprintln!("[profile] scan_top_level_boxes: {:?}", __t0.elapsed());
    }
    let __t1 = std::time::Instant::now();
    let Some(moov_box) = top_level.iter().find(|b| &b.box_type == b"moov") else {
        return Ok(false);
    };
    let moof_boxes: Vec<&TopLevelBox> = top_level
        .iter()
        .filter(|b| &b.box_type == b"moof")
        .collect();
    if moof_boxes.is_empty() {
        return Ok(false);
    }

    let moov_bytes = read_region(&mut file, moov_box.offset, moov_box.size)?;
    let (movie_timescale, specs) = cenc_decrypt::harvest_moov_track_specs(&moov_bytes)?;
    let mut crypto_tracks = cenc_decrypt::harvest_moov_crypto(&moov_bytes)?;
    let trex_defaults = cenc_decrypt::harvest_trex_defaults(&moov_bytes);
    drop(moov_bytes);
    if __profile {
        eprintln!("[profile] moov read+harvest: {:?}", __t1.elapsed());
    }
    let __t2 = std::time::Instant::now();

    if specs.is_empty() {
        return Err(CliError::Flux(crate::Error::UnexpectedBox {
            expected: "a protected AVC, HEVC, AV1, VP9, AAC, ALAC, or Opus track",
        }));
    }

    let key_map = build_key_map(keys)?;
    for t in &mut crypto_tracks {
        t.apply_external_iv_if_needed(&key_map);
    }

    let track_specs: Vec<_> = specs
        .into_iter()
        .filter(|s| tracks_filter.is_empty() || tracks_filter.contains(&s.track_id))
        .filter(|s| {
            let keep = s.codec_config.is_muxable_in_bmff();
            if !keep && __profile {
                eprintln!(
                    "[profile][track {}] codec={} recognized but not remuxable into the \
                     progressive output (subtitle/opaque-data track carriage) -- excluded from \
                     output, not an error",
                    s.track_id,
                    codec_label(&s.codec_config)
                );
            }
            keep
        })
        .collect();
    if track_specs.is_empty() {
        return Err(CliError::NoTracksSelected);
    }
    let target_track_ids: Vec<u32> = track_specs.iter().map(|s| s.track_id).collect();
    let track_codecs: Vec<crate::CodecConfig> =
        track_specs.iter().map(|s| s.codec_config.clone()).collect();
    let mut tracks: Vec<Track> = track_specs
        .iter()
        .map(|s| {
            let mut spec = TrackSpec::new(s.track_id, s.timescale, s.codec_config.clone());
            spec.extra_configs = s.extra_configs.clone();
            spec.edit_list = s.edit_list.clone();
            Track::new(spec, Vec::new())
        })
        .collect();

    if __profile {
        for spec in &track_specs {
            let codec = codec_label(&spec.codec_config);
            match crypto_tracks.iter().find(|t| t.track_id == spec.track_id) {
                Some(t) if t.tenc.default_is_protected != 0 => {
                    let has_key = t.resolve_default_key(&key_map).is_some();
                    eprintln!(
                        "[profile][track {}] codec={} protected: scheme={:?} \
                         kid={} iv_size={} pattern={}:{} constant_iv={} key_supplied={}",
                        spec.track_id,
                        codec,
                        t.scheme,
                        hex_kid(&t.tenc.default_kid),
                        t.tenc.default_per_sample_iv_size,
                        t.tenc.default_crypt_byte_block,
                        t.tenc.default_skip_byte_block,
                        t.tenc.default_constant_iv.is_some(),
                        has_key,
                    );
                    if !has_key {
                        eprintln!(
                            "[profile][track {}] WARNING: no --key matches this track's KID -- \
                             decrypt will fail",
                            spec.track_id
                        );
                    }
                }
                Some(_) => {
                    eprintln!(
                        "[profile][track {}] codec={} not protected (no sinf/tenc, or \
                         default_isProtected=0) -- passed through undecrypted",
                        spec.track_id, codec
                    );
                }
                None => {
                    eprintln!(
                        "[profile][track {}] codec={} no crypto metadata found (harvest_tracks \
                         skipped this track)",
                        spec.track_id, codec
                    );
                }
            }
            if is_he_aac(&spec.codec_config) {
                eprintln!(
                    "[profile][track {}] HE-AAC (SBR/PS) signaling detected -- a \
                     byte-for-byte ffmpeg framemd5 diff against mp4decrypt's (non-remuxed) \
                     output may show one extra leading silent frame here; this is a known \
                     ffmpeg fragmented-vs-progressive demux quirk, not a decrypt bug -- the \
                     decrypted audio content itself is unaffected",
                    spec.track_id
                );
            }
        }
    }

    let mut track_layout: Vec<Vec<cenc_decrypt::FragmentSampleLayout>> =
        alloc_vec_of_empty(target_track_ids.len());
    let mut track_crypto: Vec<Vec<crate::cenc::SampleEncryptionEntry>> =
        alloc_vec_of_empty(target_track_ids.len());
    let mut chunk_plan: Vec<(usize, usize, usize)> = Vec::new();
    // The moof each chunk_plan entry comes from (labels the per-fragment key plans).
    let mut chunk_moof: Vec<usize> = Vec::new();
    let mut next_dts: std::collections::BTreeMap<u32, i64> = std::collections::BTreeMap::new();
    let mut __pass1_io = std::time::Duration::ZERO;
    let mut __pass1_parse = std::time::Duration::ZERO;
    let aux_file: Option<Vec<u8>> = if let Some(first) = moof_boxes.first() {
        let first_moof = read_region(&mut file, first.offset, first.size)?;
        if cenc_decrypt::fragment_aux_info_requires_mdat(&first_moof) {
            Some(fs::read(in_path)?)
        } else {
            None
        }
    } else {
        None
    };
    for (moof_idx, moof_box) in moof_boxes.iter().enumerate() {
        let __s = std::time::Instant::now();
        let moof_bytes = read_region(&mut file, moof_box.offset, moof_box.size)?;
        __pass1_io += __s.elapsed();

        let __s = std::time::Instant::now();
        let fragment_tracks = cenc_decrypt::harvest_fragment(
            moof_box.offset,
            &moof_bytes,
            &crypto_tracks,
            &target_track_ids,
            &mut next_dts,
            &trex_defaults,
            aux_file.as_deref(),
        )?;
        for ft in fragment_tracks {
            let track_idx = target_track_ids
                .iter()
                .position(|&id| id == ft.track_id)
                .ok_or_else(|| invalid("fragment references a track that was not selected"))?;
            let start = track_layout[track_idx].len();
            let count = ft.layout.len();
            if count > 0 {
                chunk_plan.push((track_idx, start, count));
                chunk_moof.push(moof_idx);
            }
            track_layout[track_idx].extend(ft.layout);
            track_crypto[track_idx].extend(ft.crypto);
        }
        __pass1_parse += __s.elapsed();
    }
    if __profile {
        eprintln!(
            "[profile] pass1 total: {:?} (io={:?}, parse={:?}, {} moof)",
            __t2.elapsed(),
            __pass1_io,
            __pass1_parse,
            moof_boxes.len()
        );
    }
    let __t3 = std::time::Instant::now();

    let mut track_samples_meta: Vec<Vec<SampleMeta>> = track_layout
        .iter()
        .map(|layouts| {
            layouts
                .iter()
                .map(|l| SampleMeta {
                    duration: Some(l.duration),
                    composition_offset: (l.pts - l.dts) as i32,
                    size: l.size,
                    is_sync: l.is_sync,
                })
                .collect()
        })
        .collect();
    for (track_idx, track) in tracks.iter_mut().enumerate() {
        let new_timescale = crate::progressive::rescale_track_timing_if_needed(
            track.spec.timescale,
            track.spec.config.audio_sample_rate().unwrap_or(0),
            &mut track_samples_meta[track_idx],
        );
        if __profile && new_timescale != track.spec.timescale {
            eprintln!(
                "[profile][track {}] timescale {} would overflow a 32-bit tick accumulator \
                 over this track's duration (known VLC classic-mp4-demuxer issue) -- rescaled \
                 to {}",
                track.spec.track_id, track.spec.timescale, new_timescale
            );
        }
        crate::progressive::rescale_edit_list_media_time(
            &mut track.spec.edit_list,
            track.spec.timescale,
            new_timescale,
        );
        track.spec.timescale = new_timescale;
    }

    let mut track_chunks: Vec<Vec<(u64, u32, u32)>> = alloc_vec_of_empty(target_track_ids.len());
    let mut __running_offset: u64 = 0;
    for &(track_idx, start, count) in &chunk_plan {
        let max_sdi = (1 + tracks[track_idx].spec.extra_configs.len()) as u32;
        let layouts = &track_layout[track_idx][start..start + count];
        let mut sub_start = 0usize;
        while sub_start < layouts.len() {
            let raw_sdi = layouts[sub_start].sample_description_index;
            let sdi = if raw_sdi >= 1 && raw_sdi <= max_sdi {
                raw_sdi
            } else {
                1
            };
            let mut sub_len = 1usize;
            while sub_start + sub_len < layouts.len()
                && layouts[sub_start + sub_len].sample_description_index == raw_sdi
            {
                sub_len += 1;
            }
            let sub_size: u64 = layouts[sub_start..sub_start + sub_len]
                .iter()
                .map(|l| l.size as u64)
                .sum();
            track_chunks[track_idx].push((__running_offset, sub_len as u32, sdi));
            __running_offset += sub_size;
            sub_start += sub_len;
        }
    }

    let header = ProgressiveMux::new(true).open_streaming_interleaved(
        &tracks,
        movie_timescale,
        &track_samples_meta,
        &track_chunks,
    )?;
    if __profile {
        eprintln!(
            "[profile] open_streaming (build moov): {:?}",
            __t3.elapsed()
        );
    }

    // Every key is settled before the output exists: a missing or wrong key never leaves a
    // half-written file behind.
    let mut track_keys: Vec<Option<[u8; 16]>> = Vec::with_capacity(target_track_ids.len());
    let mut track_plans: Vec<Option<key_plan::KeyPlan>> =
        Vec::with_capacity(target_track_ids.len());
    let __t_plan = std::time::Instant::now();
    for (track_idx, &track_id) in target_track_ids.iter().enumerate() {
        let crypto_track = crypto_tracks
            .iter()
            .find(|t| t.track_id == track_id)
            .ok_or_else(|| invalid("no crypto metadata for a selected track"))?;
        let key = if crypto_track.tenc.default_is_protected != 0 {
            Some(
                *crypto_track
                    .resolve_default_key(&key_map)
                    .ok_or(invalid("no content key for the track's default_KID"))?,
            )
        } else {
            None
        };
        if key.is_some() && track_layout[track_idx].len() != track_crypto[track_idx].len() {
            return Err(invalid("sample count mismatch between trun and senc"));
        }
        track_keys.push(key);
        let codec = &track_codecs[track_idx];
        let plan = match key_plan::KeyPlanner::for_track(&key_map, crypto_track, codec, ffmpeg_path)
        {
            Some(mut planner) => {
                let mut last_moof = None;
                for (ci, &(t, start, count)) in chunk_plan.iter().enumerate() {
                    // A moof with two trafs for one track: its first traf decides.
                    if t != track_idx || last_moof == Some(chunk_moof[ci]) {
                        continue;
                    }
                    last_moof = Some(chunk_moof[ci]);
                    let layouts = &track_layout[track_idx][start..start + count];
                    let probe = key_plan::Probe::build(
                        codec,
                        &track_crypto[track_idx][start..start + count],
                        |i| layouts[i].is_sync,
                        |i| layouts[i].duration,
                        |i| read_region(&mut file, layouts[i].file_offset, layouts[i].size as u64),
                    )?;
                    planner.push(chunk_moof[ci], probe)?;
                }
                Some(planner.finish()?)
            }
            None => None,
        };
        track_plans.push(plan);
    }
    if __profile && track_plans.iter().any(Option::is_some) {
        eprintln!(
            "[profile] per-fragment key plan (several keys for one KID): {:?}",
            __t_plan.elapsed()
        );
    }

    let mut out_file = fs::File::create(out_path)?;
    let mut result: CliResult<()> = out_file.write_all(&header).map_err(CliError::Io);
    drop(header);
    let mut __p2_read = std::time::Duration::ZERO;
    let mut __p2_crypto = std::time::Duration::ZERO;
    let __t4 = std::time::Instant::now();

    let (buf_tx, buf_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
    let writer_handle = std::thread::spawn(move || -> std::io::Result<std::time::Duration> {
        let mut bw = std::io::BufWriter::with_capacity(writer_buf_capacity(), out_file);
        let mut written = std::time::Duration::ZERO;
        while let Ok(buf) = buf_rx.recv() {
            let __s = std::time::Instant::now();
            bw.write_all(&buf)?;
            written += __s.elapsed();
        }
        bw.flush()?;
        Ok(written)
    });

    if result.is_ok() {
        result = run_pass2(
            #[cfg(windows)]
            in_path,
            #[cfg(not(windows))]
            &mut file,
            &chunk_plan,
            &chunk_moof,
            &track_layout,
            &track_crypto,
            &target_track_ids,
            &track_codecs,
            &crypto_tracks,
            &track_keys,
            &track_plans,
            &key_map,
            ffmpeg_path,
            &mut __p2_read,
            &mut __p2_crypto,
            &buf_tx,
        );
    }
    drop(buf_tx);
    let __p2_write = match writer_handle.join() {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            if result.is_ok() {
                result = Err(CliError::Io(e));
            }
            std::time::Duration::ZERO
        }
        Err(_) => {
            if result.is_ok() {
                result = Err(CliError::Flux(crate::Error::InvalidInput(
                    "writer thread panicked",
                )));
            }
            std::time::Duration::ZERO
        }
    };
    if result.is_err() {
        let _ = fs::remove_file(out_path);
    }
    result?;
    if __profile {
        eprintln!(
            "[profile] pass2 total: {:?} (read={:?}, crypto={:?}, write={:?})",
            __t4.elapsed(),
            __p2_read,
            __p2_crypto,
            __p2_write
        );
        eprintln!("[profile] grand total: {:?}", __t0.elapsed());
        eprintln!("[profile] path: fragmented streaming (moov+moof)");
    }
    Ok(true)
}

#[cfg(feature = "cenc")]
fn hex_kid(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "cenc")]
fn read_bits(data: &[u8], bit_off: usize, bit_count: u32) -> Option<u32> {
    if bit_off + bit_count as usize > data.len() * 8 {
        return None;
    }
    let mut value: u32 = 0;
    for i in 0..bit_count as usize {
        let bit_idx = bit_off + i;
        let byte = data[bit_idx / 8];
        let bit = (byte >> (7 - (bit_idx % 8))) & 1;
        value = (value << 1) | bit as u32;
    }
    Some(value)
}

fn is_he_aac(cfg: &crate::CodecConfig) -> bool {
    let crate::CodecConfig::Aac { esds, .. } = cfg else {
        return false;
    };
    let Some(dsi) = esds
        .es_descriptor
        .decoder_config
        .as_ref()
        .and_then(|dc| dc.decoder_specific_info.as_ref())
    else {
        return false;
    };
    let data = &dsi.data;
    let mut pos: usize = 0;
    let mut next = |bits: u32| {
        let v = read_bits(data, pos, bits);
        pos += bits as usize;
        v
    };

    let Some(mut aot) = next(5) else {
        return false;
    };
    if aot == 31 {
        let Some(extra) = next(6) else {
            return false;
        };
        aot = 32 + extra;
    }
    let Some(sf_index) = next(4) else {
        return false;
    };
    if sf_index == 0xf && next(24).is_none() {
        return false;
    }
    if next(4).is_none() {
        return false;
    }

    if aot == 5 || aot == 29 {
        return true;
    }

    const GA_OBJECT_TYPES: &[u32] = &[1, 2, 3, 4, 6, 7, 17, 19, 20, 21, 22, 23];
    if !GA_OBJECT_TYPES.contains(&aot) {
        return false;
    }
    let (Some(_frame_length_flag), Some(depends_on_core)) = (next(1), next(1)) else {
        return false;
    };
    if depends_on_core == 1 && next(14).is_none() {
        return false;
    }
    if next(1).is_none() {
        return false;
    }

    matches!(next(11), Some(0x2b7)) && matches!(next(5), Some(5)) && matches!(next(1), Some(1))
}

fn codec_label(cfg: &crate::CodecConfig) -> &'static str {
    use crate::CodecConfig;
    match cfg {
        CodecConfig::Avc { codec_fourcc, .. } => match codec_fourcc {
            b"avc1" => "avc1 (H.264)",
            b"avc2" => "avc2 (H.264)",
            b"avc3" => "avc3 (H.264)",
            b"avc4" => "avc4 (H.264)",
            b"dvav" => "dvav (Dolby Vision H.264)",
            b"dva1" => "dva1 (Dolby Vision H.264)",
            _ => "avc (H.264)",
        },
        CodecConfig::Hevc { codec_fourcc, .. } => match codec_fourcc {
            b"hvc1" => "hvc1 (H.265)",
            b"hev1" => "hev1 (H.265)",
            b"hvc2" => "hvc2 (H.265)",
            b"hev2" => "hev2 (H.265)",
            b"dvhe" => "dvhe (Dolby Vision H.265)",
            b"dvh1" => "dvh1 (Dolby Vision H.265)",
            _ => "hevc (H.265)",
        },
        CodecConfig::Vvc { .. } => "vvc1/vvi1 (H.266)",
        CodecConfig::Av1 { .. } => "av01 (AV1)",
        CodecConfig::Vp9 { .. } => "vp09 (VP9)",
        CodecConfig::Aac { .. } => "mp4a (AAC)",
        CodecConfig::Ac3 { .. } => "ac-3",
        CodecConfig::Eac3 { .. } => "ec-3 (E-AC-3)",
        CodecConfig::Eac3Joc { .. } => "ec-3 (E-AC-3 JOC)",
        CodecConfig::Ac4 { .. } => "ac-4",
        CodecConfig::Opus { .. } => "Opus",
        CodecConfig::Flac { .. } => "fLaC",
        CodecConfig::Alac { .. } => "alac (ALAC)",
        CodecConfig::Apac { .. } => "apac (APAC)",
        CodecConfig::Dts { .. } => "DTS",
        CodecConfig::DtsX { .. } => "DTS:X",
        CodecConfig::TrueHd { .. } => "mlpa (TrueHD)",
        CodecConfig::MpegH { .. } => "MPEG-H 3D Audio",
        CodecConfig::MpegAudio { .. } => "MPEG-1/2 Audio",
        CodecConfig::Vorbis { .. } => "Vorbis",
        CodecConfig::Subtitle { .. } => "subtitle",
        CodecConfig::Mpeg2Video { .. } => "MPEG-2 Video",
        CodecConfig::Vp8 { .. } => "vp08 (VP8)",
    }
}

#[cfg(feature = "cenc")]
fn read_contiguous_run_stbl(
    file: &mut fs::File,
    layouts: &[crate::container::progressive_demux::StblSampleLayout],
    scratch: &mut Vec<u8>,
) -> CliResult<(usize, usize)> {
    let first = &layouts[0];
    let file_len = file.metadata()?.len();
    let mut run_len = 1;
    let mut end = checked_box_end(first.file_offset, first.size as u64, file_len)?;
    for layout in &layouts[1..] {
        if layout.file_offset != end {
            break;
        }
        let Ok(next_end) = checked_box_end(end, layout.size as u64, file_len) else {
            break;
        };
        if next_end - first.file_offset > MAX_SINGLE_READ {
            break;
        }
        end = next_end;
        run_len += 1;
    }
    let needed = (end - first.file_offset) as usize;
    if scratch.len() < needed {
        scratch.resize(needed, 0);
    }
    file.seek(SeekFrom::Start(first.file_offset))?;
    file.read_exact(&mut scratch[..needed])?;
    Ok((run_len, needed))
}

#[cfg(feature = "cenc")]
fn stream_decrypt_progressive_to_progressive_mp4(
    in_path: &Path,
    out_path: &Path,
    keys: &[String],
    tracks_filter: &[u32],
    ffmpeg_path: Option<&Path>,
) -> CliResult<bool> {
    use crate::cenc_decrypt;
    use crate::container::progressive_demux::stbl_sample_layout;
    use crate::init_segment::MovieBox;
    use crate::media::Track;
    use crate::pipeline::TrackSpec;
    use crate::progressive::{ProgressiveMux, SampleMeta};
    use bitforge::Parse;

    let __profile = profile_enabled();
    let __t0 = std::time::Instant::now();
    let mut file = open_sequential(in_path)?;

    let mut head = [0u8; BOX_FOURCC_OFFSET + 4];
    if file.read_exact(&mut head).is_err() {
        return Ok(false);
    }
    if !ISOBMFF_LEADING_FOURCCS
        .iter()
        .any(|f| f == &head[BOX_FOURCC_OFFSET..BOX_FOURCC_OFFSET + 4])
    {
        return Ok(false);
    }

    let top_level = scan_top_level_boxes(&mut file)?;
    let Some(moov_box) = top_level.iter().find(|b| &b.box_type == b"moov") else {
        return Ok(false);
    };
    if top_level.iter().any(|b| &b.box_type == b"moof") {
        return Ok(false);
    }
    if __profile {
        eprintln!(
            "[profile][progressive] scan_top_level_boxes: {:?}",
            __t0.elapsed()
        );
    }
    let __t1 = std::time::Instant::now();

    let moov_bytes = read_region(&mut file, moov_box.offset, moov_box.size)?;
    let aux_file: Vec<u8> = if cenc_decrypt::progressive_aux_info_requires_mdat(&moov_bytes) {
        fs::read(in_path)?
    } else {
        Vec::new()
    };
    let (movie_timescale, specs) = cenc_decrypt::harvest_moov_track_specs(&moov_bytes)?;
    let mut crypto_tracks = Vec::new();
    cenc_decrypt::harvest_tracks(
        if aux_file.is_empty() {
            &moov_bytes
        } else {
            &aux_file
        },
        &mut crypto_tracks,
    )?;
    let moov = MovieBox::parse(&moov_bytes)?;
    drop(moov_bytes);
    if __profile {
        eprintln!(
            "[profile][progressive] moov read+harvest: {:?}",
            __t1.elapsed()
        );
    }
    let __t2 = std::time::Instant::now();

    if specs.is_empty() {
        return Err(CliError::Flux(crate::Error::UnexpectedBox {
            expected: "a protected AVC, HEVC, AV1, VP9, AAC, or Opus track",
        }));
    }

    let key_map = build_key_map(keys)?;
    for t in &mut crypto_tracks {
        t.apply_external_iv_if_needed(&key_map);
    }

    let track_specs: Vec<_> = specs
        .into_iter()
        .filter(|s| tracks_filter.is_empty() || tracks_filter.contains(&s.track_id))
        .filter(|s| {
            let keep = s.codec_config.is_muxable_in_bmff();
            if !keep && __profile {
                eprintln!(
                    "[profile][track {}] codec={} recognized but not remuxable into the \
                     progressive output (subtitle/opaque-data track carriage) -- excluded from \
                     output, not an error",
                    s.track_id,
                    codec_label(&s.codec_config)
                );
            }
            keep
        })
        .collect();
    if track_specs.is_empty() {
        return Err(CliError::NoTracksSelected);
    }
    let target_track_ids: Vec<u32> = track_specs.iter().map(|s| s.track_id).collect();
    let track_codecs: Vec<crate::CodecConfig> =
        track_specs.iter().map(|s| s.codec_config.clone()).collect();
    let mut tracks: Vec<Track> = track_specs
        .iter()
        .map(|s| {
            let mut spec = TrackSpec::new(s.track_id, s.timescale, s.codec_config.clone());
            spec.extra_configs = s.extra_configs.clone();
            spec.edit_list = s.edit_list.clone();
            Track::new(spec, Vec::new())
        })
        .collect();

    if __profile {
        for spec in &track_specs {
            let codec = codec_label(&spec.codec_config);
            match crypto_tracks.iter().find(|t| t.track_id == spec.track_id) {
                Some(t) if t.tenc.default_is_protected != 0 => {
                    let has_key = t.resolve_default_key(&key_map).is_some();
                    eprintln!(
                        "[profile][progressive][track {}] codec={} protected: scheme={:?} \
                         kid={} iv_size={} pattern={}:{} constant_iv={} key_supplied={}",
                        spec.track_id,
                        codec,
                        t.scheme,
                        hex_kid(&t.tenc.default_kid),
                        t.tenc.default_per_sample_iv_size,
                        t.tenc.default_crypt_byte_block,
                        t.tenc.default_skip_byte_block,
                        t.tenc.default_constant_iv.is_some(),
                        has_key,
                    );
                    if !has_key {
                        eprintln!(
                            "[profile][progressive][track {}] WARNING: no --key matches this \
                             track's KID -- decrypt will fail",
                            spec.track_id
                        );
                    }
                }
                Some(_) => {
                    eprintln!(
                        "[profile][progressive][track {}] codec={} not protected (no sinf/tenc, \
                         or default_isProtected=0) -- passed through undecrypted",
                        spec.track_id, codec
                    );
                }
                None => {
                    eprintln!(
                        "[profile][progressive][track {}] codec={} no crypto metadata found \
                         (harvest_tracks skipped this track)",
                        spec.track_id, codec
                    );
                }
            }
            if is_he_aac(&spec.codec_config) {
                eprintln!(
                    "[profile][progressive][track {}] HE-AAC (SBR/PS) signaling \
                     detected -- a byte-for-byte ffmpeg framemd5 diff against mp4decrypt's \
                     (non-remuxed) output may show one extra leading silent frame here; this \
                     is a known ffmpeg fragmented-vs-progressive demux quirk, not a decrypt \
                     bug -- the decrypted audio content itself is unaffected",
                    spec.track_id
                );
            }
        }
    }

    let mut track_layout: Vec<Vec<crate::container::progressive_demux::StblSampleLayout>> =
        Vec::with_capacity(target_track_ids.len());
    for &track_id in &target_track_ids {
        let trak = moov
            .tracks
            .iter()
            .find(|t| t.tkhd.track_id == track_id)
            .ok_or_else(|| invalid("selected track not found in the moov box"))?;
        track_layout.push(stbl_sample_layout(trak)?);
    }
    if __profile {
        eprintln!(
            "[profile][progressive] stbl layout harvest: {:?}",
            __t2.elapsed()
        );
    }
    let __t3 = std::time::Instant::now();

    let mut track_samples_meta: Vec<Vec<SampleMeta>> = track_layout
        .iter()
        .map(|layouts| {
            layouts
                .iter()
                .map(|l| SampleMeta {
                    duration: Some(l.duration),
                    composition_offset: (l.pts - l.dts) as i32,
                    size: l.size,
                    is_sync: l.is_sync,
                })
                .collect()
        })
        .collect();
    for (track_idx, track) in tracks.iter_mut().enumerate() {
        let new_timescale = crate::progressive::rescale_track_timing_if_needed(
            track.spec.timescale,
            track.spec.config.audio_sample_rate().unwrap_or(0),
            &mut track_samples_meta[track_idx],
        );
        if __profile && new_timescale != track.spec.timescale {
            eprintln!(
                "[profile][progressive][track {}] timescale {} would overflow a 32-bit tick \
                 accumulator over this track's duration (known VLC classic-mp4-demuxer issue) \
                 -- rescaled to {}",
                track.spec.track_id, track.spec.timescale, new_timescale
            );
        }
        crate::progressive::rescale_edit_list_media_time(
            &mut track.spec.edit_list,
            track.spec.timescale,
            new_timescale,
        );
        track.spec.timescale = new_timescale;
    }
    // Keys are settled before the output exists. Several keys for one KID: the whole track is
    // one "fragment" here, decided on its first encrypted sync sample.
    let mut track_keys: Vec<Option<[u8; 16]>> = Vec::with_capacity(target_track_ids.len());
    let mut key_planned = vec![false; target_track_ids.len()];
    for (track_idx, &track_id) in target_track_ids.iter().enumerate() {
        let crypto_track = crypto_tracks
            .iter()
            .find(|t| t.track_id == track_id)
            .ok_or_else(|| invalid("no crypto metadata for a selected track"))?;
        if crypto_track.tenc.default_is_protected == 0 {
            track_keys.push(None);
            continue;
        }
        let layouts = &track_layout[track_idx];
        if layouts.len() != crypto_track.samples.len() {
            return Err(invalid("sample count mismatch between stbl and senc"));
        }
        let codec = &track_codecs[track_idx];
        let key = match key_plan::KeyPlanner::for_track(&key_map, crypto_track, codec, ffmpeg_path)
        {
            Some(mut planner) => {
                let probe = key_plan::Probe::build(
                    codec,
                    &crypto_track.samples,
                    |i| layouts[i].is_sync,
                    |i| layouts[i].duration,
                    |i| read_region(&mut file, layouts[i].file_offset, layouts[i].size as u64),
                )?;
                planner.push(0, probe)?;
                key_planned[track_idx] = true;
                planner.finish()?.key(&key_map, 0).copied()
            }
            None => crypto_track.resolve_default_key(&key_map).copied(),
        };
        track_keys.push(Some(
            key.ok_or(invalid("no content key for the track's default_KID"))?,
        ));
    }

    let header =
        ProgressiveMux::new(true).open_streaming(&tracks, movie_timescale, &track_samples_meta)?;
    if __profile {
        eprintln!(
            "[profile][progressive] open_streaming (build moov): {:?}",
            __t3.elapsed()
        );
    }

    let mut out_file = fs::File::create(out_path)?;
    out_file.write_all(&header)?;
    drop(header);
    let mut __p2_read = std::time::Duration::ZERO;
    let mut __p2_crypto = std::time::Duration::ZERO;
    let __t4 = std::time::Instant::now();

    let (buf_tx, buf_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
    let (free_tx, free_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    for _ in 0..2 {
        let _ = free_tx.send(Vec::with_capacity(4 << 20));
    }
    let writer_handle = std::thread::spawn(move || -> std::io::Result<std::time::Duration> {
        let mut bw = std::io::BufWriter::with_capacity(writer_buf_capacity(), out_file);
        let mut written = std::time::Duration::ZERO;
        while let Ok(buf) = buf_rx.recv() {
            let __s = std::time::Instant::now();
            bw.write_all(&buf)?;
            written += __s.elapsed();
            let _ = free_tx.send(buf);
        }
        bw.flush()?;
        Ok(written)
    });

    let mut result: CliResult<()> = Ok(());
    let mut cbc_scratch = crate::cenc_decrypt::DecryptScratch::default();
    let key_sanity_on = key_sanity_check_enabled();
    // Planned tracks were already checked; the others get the one-time check below.
    let mut key_sanity_checked = key_planned;
    'outer: for (track_idx, &track_id) in target_track_ids.iter().enumerate() {
        let Some(crypto_track) = crypto_tracks.iter().find(|t| t.track_id == track_id) else {
            result = Err(invalid("no crypto metadata for a selected track"));
            break 'outer;
        };
        let key = track_keys[track_idx];
        let layouts = &track_layout[track_idx];
        let entries = &crypto_track.samples;

        let mut idx = 0;
        while idx < layouts.len() {
            let mut buf = match free_rx.recv() {
                Ok(b) => b,
                Err(_) => break 'outer,
            };
            let __s = std::time::Instant::now();
            let (run_len, run_bytes) =
                match read_contiguous_run_stbl(&mut file, &layouts[idx..], &mut buf) {
                    Ok(v) => v,
                    Err(e) => {
                        result = Err(e);
                        break 'outer;
                    }
                };
            __p2_read += __s.elapsed();
            buf.truncate(run_bytes);
            let mut run_pos = 0usize;
            for (offset_in_run, layout) in layouts[idx..idx + run_len].iter().enumerate() {
                let size = layout.size as usize;
                let sample = &mut buf[run_pos..run_pos + size];
                run_pos += size;
                if let Some(key) = &key {
                    let __s = std::time::Instant::now();
                    if let Err(e) = cenc_decrypt::decrypt_sample_slice(
                        crypto_track.scheme,
                        &crypto_track.tenc,
                        &entries[idx + offset_in_run],
                        key,
                        sample,
                        &mut cbc_scratch,
                    ) {
                        result = Err(e.into());
                        break 'outer;
                    }
                    __p2_crypto += __s.elapsed();
                    if key_sanity_on
                        && !key_sanity_checked[track_idx]
                        && entries[idx + offset_in_run].is_encrypted
                        && layout.is_sync
                    {
                        key_sanity_checked[track_idx] = true;
                        if let Err(detail) = key_sanity::check_first_sample(
                            &track_codecs[track_idx],
                            sample,
                            ffmpeg_path,
                        ) {
                            result = Err(CliError::KeySanityCheckFailed { track_id, detail });
                            break 'outer;
                        }
                    }
                }
            }
            if buf_tx.send(buf).is_err() {
                break 'outer;
            }
            idx += run_len;
        }
    }
    drop(buf_tx);
    let __p2_write = match writer_handle.join() {
        Ok(Ok(d)) => d,
        Ok(Err(e)) => {
            if result.is_ok() {
                result = Err(CliError::Io(e));
            }
            std::time::Duration::ZERO
        }
        Err(_) => {
            if result.is_ok() {
                result = Err(CliError::Flux(crate::Error::InvalidInput(
                    "writer thread panicked",
                )));
            }
            std::time::Duration::ZERO
        }
    };
    if result.is_err() {
        let _ = fs::remove_file(out_path);
    }
    result?;
    if __profile {
        eprintln!(
            "[profile][progressive] pass2 total: {:?} (read={:?}, crypto={:?}, write={:?})",
            __t4.elapsed(),
            __p2_read,
            __p2_crypto,
            __p2_write
        );
        eprintln!("[profile][progressive] grand total: {:?}", __t0.elapsed());
        eprintln!("[profile] path: progressive streaming (moov, no moof)");
    }

    Ok(true)
}

#[cfg(feature = "cenc")]
fn scan_top_level_boxes_in_memory(data: &[u8]) -> CliResult<Vec<TopLevelBox>> {
    use crate::box_types::BoxHeader;
    use bitforge::Parse;

    let mut boxes = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let header = BoxHeader::parse(&data[offset..])?;
        if header.size == 0 {
            return Err(CliError::Flux(crate::Error::InvalidInput(
                "top-level box with size 0 (to-EOF) is not supported by \
                 --fragments-info",
            )));
        }
        if header.size < header.header_size() as u64 {
            return Err(invalid("top-level box size is smaller than its header"));
        }
        boxes.push(TopLevelBox {
            box_type: header.box_type.0,
            offset: offset as u64,
            size: header.size,
        });
        match (offset as u64).checked_add(header.size) {
            Some(end) if end <= data.len() as u64 => offset = end as usize,
            _ => break,
        }
    }
    Ok(boxes)
}

#[cfg(feature = "cenc")]
#[allow(clippy::too_many_arguments)]
fn decrypt_fragment(
    init_path: &Path,
    in_path: &Path,
    out_path: &Path,
    keys: &[String],
    tracks_filter: &[u32],
    ffmpeg_path: Option<&Path>,
    key_sanity_check: bool,
    tfdt_base: Option<u64>,
) -> CliResult<()> {
    use crate::cenc_decrypt;

    let init_bytes = fs::read(init_path)?;
    let moov_bytes = crate::media::find_top_box(&init_bytes, b"moov").ok_or(CliError::Flux(
        crate::Error::UnexpectedBox {
            expected: "moov (--fragments-info's init segment)",
        },
    ))?;
    let mut crypto_tracks = cenc_decrypt::harvest_moov_crypto(moov_bytes)?;
    let trex_defaults = cenc_decrypt::harvest_trex_defaults(moov_bytes);
    if crypto_tracks.is_empty() {
        return Err(CliError::Flux(crate::Error::UnexpectedBox {
            expected: "a protected AVC, HEVC, AV1, VP9, AAC, ALAC, or Opus track in \
                       --fragments-info's init segment",
        }));
    }
    let key_map = build_key_map(keys)?;
    for t in &mut crypto_tracks {
        t.apply_external_iv_if_needed(&key_map);
    }

    let track_codecs: std::collections::BTreeMap<u32, crate::CodecConfig> =
        if key_sanity_check || key_map.any_multiple_keys() {
            cenc_decrypt::harvest_moov_track_specs(moov_bytes)?
                .1
                .into_iter()
                .map(|s| (s.track_id, s.codec_config))
                .collect()
        } else {
            std::collections::BTreeMap::new()
        };

    let target_track_ids: Vec<u32> = crypto_tracks
        .iter()
        .map(|t| t.track_id)
        .filter(|id| tracks_filter.is_empty() || tracks_filter.contains(id))
        .collect();
    if target_track_ids.is_empty() {
        return Err(CliError::NoTracksSelected);
    }

    let mut data = fs::read(in_path)?;
    let moof_boxes: Vec<(u64, u64)> = scan_top_level_boxes_in_memory(&data)?
        .iter()
        .filter(|b| &b.box_type == b"moof")
        .map(|b| (b.offset, b.size))
        .collect();
    if moof_boxes.is_empty() {
        if crate::media::find_top_box(&data, b"moov").is_some() {
            return rewrite_init_segment_clear(&data, out_path);
        }
        return Err(CliError::Flux(crate::Error::UnexpectedBox {
            expected: "moof (--fragments-info decrypts a bare fragment segment) or moov \
                       (a bare init segment, to be rewritten with a clear stsd)",
        }));
    }

    let mut next_dts: std::collections::BTreeMap<u32, i64> = std::collections::BTreeMap::new();
    let mut harvested: Vec<Vec<cenc_decrypt::FragmentTrackSamples>> =
        Vec::with_capacity(moof_boxes.len());
    for &(moof_off, moof_size) in &moof_boxes {
        let moof_bytes = data
            .get(moof_off as usize..(moof_off + moof_size) as usize)
            .ok_or_else(|| invalid("moof extends past the end of the data"))?;
        harvested.push(cenc_decrypt::harvest_fragment(
            moof_off,
            moof_bytes,
            &crypto_tracks,
            &target_track_ids,
            &mut next_dts,
            &trex_defaults,
            Some(&data),
        )?);
    }
    let sample_bytes = |l: &cenc_decrypt::FragmentSampleLayout| -> CliResult<&[u8]> {
        let start = usize::try_from(l.file_offset).unwrap_or(usize::MAX);
        data.get(start..start.saturating_add(l.size as usize))
            .ok_or_else(|| invalid("sample extends past the end of the data"))
    };

    // Several keys for one KID: settle every fragment's key before decrypting anything.
    let mut plans: std::collections::BTreeMap<u32, key_plan::KeyPlan> =
        std::collections::BTreeMap::new();
    for crypto_track in crypto_tracks
        .iter()
        .filter(|t| target_track_ids.contains(&t.track_id))
    {
        let Some(cfg) = track_codecs.get(&crypto_track.track_id) else {
            continue;
        };
        let Some(mut planner) =
            key_plan::KeyPlanner::for_track(&key_map, crypto_track, cfg, ffmpeg_path)
        else {
            continue;
        };
        for (mi, fragment_tracks) in harvested.iter().enumerate() {
            let Some(ft) = fragment_tracks
                .iter()
                .find(|ft| ft.track_id == crypto_track.track_id)
            else {
                continue;
            };
            if ft.layout.len() != ft.crypto.len() {
                return Err(invalid("sample count mismatch between trun and senc"));
            }
            let probe = key_plan::Probe::build(
                cfg,
                &ft.crypto,
                |i| ft.layout[i].is_sync,
                |i| ft.layout[i].duration,
                |i| sample_bytes(&ft.layout[i]).map(<[u8]>::to_vec),
            )?;
            planner.push(mi, probe)?;
        }
        plans.insert(crypto_track.track_id, planner.finish()?);
    }

    let mut key_sanity_checked: std::collections::BTreeSet<u32> = plans.keys().copied().collect();
    let mut cbc_scratch = crate::cenc_decrypt::DecryptScratch::default();
    for (mi, fragment_tracks) in harvested.iter().enumerate() {
        for ft in fragment_tracks {
            let crypto_track = crypto_tracks
                .iter()
                .find(|t| t.track_id == ft.track_id)
                .expect("target_track_ids is drawn from crypto_tracks' own track_ids");
            if crypto_track.tenc.default_is_protected == 0 {
                continue;
            }
            let frag_key = *match plans.get(&ft.track_id) {
                Some(plan) => plan.key(&key_map, mi),
                None => crypto_track.resolve_default_key(&key_map),
            }
            .ok_or(invalid("no content key for the track's default_KID"))?;
            if ft.layout.len() != ft.crypto.len() {
                return Err(invalid("sample count mismatch between trun and senc"));
            }

            let sizes: Vec<usize> = ft.layout.iter().map(|l| l.size as usize).collect();
            for (run_start, run_len) in split_into_contiguous_runs(&ft.layout) {
                let run_bytes = sizes[run_start..run_start + run_len].iter().sum::<usize>();
                let buf_start =
                    usize::try_from(ft.layout[run_start].file_offset).unwrap_or(usize::MAX);
                let buf_end = buf_start.saturating_add(run_bytes);
                if buf_end > data.len() {
                    return Err(CliError::Flux(crate::Error::BufferTooShort {
                        need: buf_end,
                        have: data.len(),
                        what: "fragment sample data (trun declares more bytes than the file actually has -- likely a truncated/incomplete download)",
                    }));
                }
                decrypt_run_maybe_parallel(
                    crypto_track,
                    &ft.crypto[run_start..run_start + run_len],
                    &frag_key,
                    &key_map,
                    &mut data[buf_start..buf_end],
                    &sizes[run_start..run_start + run_len],
                    &mut cbc_scratch,
                )?;
            }

            if key_sanity_check
                && !key_sanity_checked.contains(&ft.track_id)
                && let Some(cfg) = track_codecs.get(&ft.track_id)
                && let Some((probe_idx, last_is_frag_end)) = key_sanity::probe_indices(
                    &ft.crypto,
                    &ft.layout,
                    key_sanity::wanted_samples(cfg),
                )
            {
                key_sanity_checked.insert(ft.track_id);
                let mut samples: Vec<&[u8]> = Vec::with_capacity(probe_idx.len());
                let mut durs: Vec<u32> = Vec::with_capacity(probe_idx.len());
                for &i in &probe_idx {
                    let start = usize::try_from(ft.layout[i].file_offset).unwrap_or(usize::MAX);
                    let end = start.saturating_add(sizes[i]);
                    let sample = data
                        .get(start..end)
                        .ok_or_else(|| invalid("sample extends past the end of the data"))?;
                    samples.push(sample);
                    durs.push(ft.layout[i].duration);
                }
                if let Err(detail) = key_sanity::check_samples_with_durations(
                    cfg,
                    &samples,
                    &durs,
                    last_is_frag_end,
                    ffmpeg_path,
                ) {
                    return Err(CliError::KeySanityCheckFailed {
                        track_id: ft.track_id,
                        detail,
                    });
                }
            }
        }
    }

    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    let mut bytes_removed_before = 0u64;
    for (moof_off, moof_size) in &moof_boxes {
        let moof_off = *moof_off as usize;
        let moof_end = moof_off + *moof_size as usize;
        out.extend_from_slice(&data[pos..moof_off]);
        let (mut stripped, total_removed) = cenc_decrypt::strip_sample_encryption_boxes(
            &data[moof_off..moof_end],
            bytes_removed_before,
        );
        if let Some(base) = tfdt_base {
            inplace::rebase_moof_tfdt(&mut stripped, base);
        }
        out.extend_from_slice(&stripped);
        bytes_removed_before = total_removed;
        pos = moof_end;
    }
    out.extend_from_slice(&data[pos..]);

    fs::write(out_path, &out)?;
    Ok(())
}

#[cfg(feature = "cenc")]
fn rewrite_init_segment_clear(data: &[u8], out_path: &Path) -> CliResult<()> {
    use crate::cenc_decrypt;
    use crate::pipeline::TrackSpec;

    let moov_bytes = crate::media::find_top_box(data, b"moov").ok_or(CliError::Flux(
        crate::Error::UnexpectedBox {
            expected: "moov (bare init segment)",
        },
    ))?;
    let (movie_timescale, specs) = cenc_decrypt::harvest_moov_track_specs(moov_bytes)?;
    if specs.is_empty() {
        return Err(CliError::Flux(crate::Error::UnexpectedBox {
            expected: "a protected or unprotected AVC, HEVC, AV1, VP9, AAC, or Opus track \
                       in the bare init segment",
        }));
    }
    let tracks: Vec<TrackSpec> = specs
        .into_iter()
        .filter(|s| s.codec_config.is_muxable_in_bmff())
        .map(|s| {
            let mut spec = TrackSpec::new(s.track_id, s.timescale, s.codec_config);
            spec.edit_list = s.edit_list;
            spec
        })
        .collect();
    if tracks.is_empty() {
        return Err(CliError::NoTracksSelected);
    }
    let out_bytes = crate::pipeline::build_init_segment(&tracks, movie_timescale)?;
    fs::write(out_path, &out_bytes)?;
    Ok(())
}

#[cfg(feature = "cenc")]
fn try_decrypt_webm(
    in_path: &Path,
    out_path: &Path,
    keys: &[String],
) -> CliResult<Option<(Container, OutputFormat)>> {
    let mut head = [0u8; EBML_HEADER_MAGIC.len()];
    {
        let mut file = fs::File::open(in_path)?;
        if file.read_exact(&mut head).is_err() {
            return Ok(None);
        }
    }
    if head != EBML_HEADER_MAGIC {
        return Ok(None);
    }

    let input = fs::read(in_path)?;
    let mut kid_keys: Vec<([u8; 16], [u8; 16])> = Vec::new();
    let mut track_keys: Vec<(u64, [u8; 16])> = Vec::new();
    for s in keys {
        match parse_key_spec(s)? {
            ParsedKeySpec::Kid(kid, key) => kid_keys.push((kid, key)),
            ParsedKeySpec::Track(track_id, key) => track_keys.push((u64::from(track_id), key)),
        }
    }
    let (output, probes) =
        crate::webm_decrypt::decrypt_webm_with_track_keys(&input, &kid_keys, &track_keys)?;
    if key_sanity_check_enabled() {
        for probe in &probes {
            if let Err(reason) = key_sanity::check_webm_samples(
                &probe.codec_id,
                &probe.codec_private,
                probe.default_duration_ns,
                &probe.frames,
            ) {
                return Err(CliError::KeySanityCheckFailed {
                    track_id: probe.track_number as u32,
                    detail: format!("webm ({}): {reason}", probe.codec_id),
                });
            }
        }
    }
    fs::write(out_path, &output)?;
    Ok(Some((Container::Webm, OutputFormat::WebmDecrypt)))
}

#[cfg(feature = "cenc")]
fn alloc_vec_of_empty<T>(n: usize) -> Vec<Vec<T>> {
    (0..n).map(|_| Vec::new()).collect()
}

#[cfg(feature = "cenc")]
enum ParsedKeySpec {
    Kid([u8; 16], [u8; 16]),
    Track(u32, [u8; 16]),
}

/// Parse every `--key <KID>:<KEY>` or `--key <TRACK_ID>:<KEY>` into a
/// [`KeyMap`](crate::cenc_decrypt::KeyMap). Several different keys for one KID
/// or track mean same-KID key rotation: the wrong-key checks pick each
/// fragment's key, so they cannot be switched off then.
#[cfg(feature = "cenc")]
fn build_key_map(keys: &[String]) -> CliResult<crate::cenc_decrypt::KeyMap> {
    let mut key_map = crate::cenc_decrypt::KeyMap::new();
    for spec in keys {
        match parse_key_spec(spec)? {
            ParsedKeySpec::Kid(kid, key) => key_map.add(kid, key),
            ParsedKeySpec::Track(track_id, key) => key_map.add_track_key(track_id, key),
        }
    }
    if key_map.any_multiple_keys() && !key_sanity_check_enabled() {
        return Err(invalid(
            "--skip-key-sanity-check cannot be used when one KID or track has several --key \
             values: the checks are what picks each fragment's key",
        ));
    }
    Ok(key_map)
}

#[cfg(feature = "cenc")]
fn parse_key_spec(spec: &str) -> CliResult<ParsedKeySpec> {
    // Errors carry only a fixed reason, never any part of `spec`.
    let (lhs, key_hex) = spec
        .split_once(':')
        .ok_or_else(|| CliError::BadKey("missing ':' separator".to_string()))?;
    let key = parse_hex16(key_hex)
        .ok_or_else(|| CliError::BadKey("key must be 32 hex chars".to_string()))?;
    let lhs_trimmed = lhs.trim();
    if let Some(kid) = parse_hex16(lhs_trimmed) {
        return Ok(ParsedKeySpec::Kid(kid, key));
    }
    if !lhs_trimmed.is_empty() && lhs_trimmed.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(track_id) = lhs_trimmed.parse::<u32>()
            && track_id > 0
        {
            return Ok(ParsedKeySpec::Track(track_id, key));
        }
    }
    Err(CliError::BadKey(
        "KID must be 32 hex chars (or UUID) or a positive numeric track ID".to_string(),
    ))
}

#[cfg(all(feature = "cenc", any(test, feature = "sample-aes")))]
fn parse_key(spec: &str) -> CliResult<([u8; 16], [u8; 16])> {
    // Errors carry only a fixed reason, never any part of `spec`.
    let (kid_hex, key_hex) = spec
        .split_once(':')
        .ok_or_else(|| CliError::BadKey("missing ':' separator".to_string()))?;
    let kid = parse_hex16(kid_hex)
        .ok_or_else(|| CliError::BadKey("KID must be 32 hex chars".to_string()))?;
    let key = parse_hex16(key_hex)
        .ok_or_else(|| CliError::BadKey("key must be 32 hex chars".to_string()))?;
    Ok((kid, key))
}

#[cfg(feature = "cenc")]
fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut trimmed = s.trim();
    if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        trimmed = rest;
    }
    let b = trimmed.as_bytes();
    let hex_bytes: [u8; 32] = if b.len() == 32 {
        b.try_into().ok()?
    } else if b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
    {
        let mut compact = [0u8; 32];
        compact[0..8].copy_from_slice(&b[0..8]);
        compact[8..12].copy_from_slice(&b[9..13]);
        compact[12..16].copy_from_slice(&b[14..18]);
        compact[16..20].copy_from_slice(&b[19..23]);
        compact[20..32].copy_from_slice(&b[24..36]);
        compact
    } else {
        return None;
    };
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (nibble(hex_bytes[i * 2])? << 4) | nibble(hex_bytes[i * 2 + 1])?;
    }
    Some(out)
}

#[cfg(feature = "cenc")]
fn extract_json_key_entry(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let find_ci = |names: &[&str]| -> Option<&serde_json::Value> {
        for wanted in names {
            if let Some((_, v)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(wanted)) {
                return Some(v);
            }
        }
        None
    };
    let key = find_ci(&["key"])?.as_str()?.trim();
    if let Some(kid) =
        find_ci(&["kid", "key_id", "keyid", "iv", "key_iv"]).and_then(|v| v.as_str())
    {
        return Some(format!("{}:{key}", kid.trim()));
    }
    if let Some(tid) = find_ci(&["track_id", "track", "trackid"]) {
        if let Some(n) = tid.as_u64() {
            return Some(format!("{n}:{key}"));
        }
        if let Some(s) = tid.as_str() {
            return Some(format!("{}:{key}", s.trim()));
        }
    }
    None
}

#[cfg(feature = "cenc")]
fn load_key_file(path: &Path) -> CliResult<Vec<String>> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::BadKey("key file is empty".to_string()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|_| CliError::BadKey("invalid JSON in --key-file".to_string()))?;
        let mut out = Vec::new();
        let mut push_item = |item: &serde_json::Value| -> CliResult<()> {
            match item {
                serde_json::Value::String(s) => out.push(s.trim().to_string()),
                serde_json::Value::Object(m) => {
                    if let Some(spec) = extract_json_key_entry(m) {
                        out.push(spec);
                    } else {
                        return Err(CliError::BadKey(
                            "JSON key entry missing kid/key_id/iv/track_id or key".to_string(),
                        ));
                    }
                }
                _ => {
                    return Err(CliError::BadKey(
                        "unexpected JSON element in --key-file".to_string(),
                    ));
                }
            }
            Ok(())
        };
        match &val {
            serde_json::Value::Array(arr) => {
                for item in arr {
                    push_item(item)?;
                }
            }
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::Array(arr)) = map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("keys"))
                    .map(|(_, v)| v)
                {
                    for item in arr {
                        push_item(item)?;
                    }
                } else {
                    push_item(&val)?;
                }
            }
            _ => {
                return Err(CliError::BadKey(
                    "invalid JSON root in --key-file".to_string(),
                ));
            }
        }
        if out.is_empty() {
            return Err(CliError::BadKey("no keys found in --key-file".to_string()));
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        out.push(line.to_string());
    }
    if out.is_empty() {
        return Err(CliError::BadKey("no keys found in --key-file".to_string()));
    }
    Ok(out)
}

/// Best-effort overwrite of a secret string before it is dropped.
#[cfg(feature = "cenc")]
fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&bytes);
}

#[cfg(all(test, feature = "cenc"))]
mod hardening_tests {
    use super::*;

    const KID: &str = "00112233445566778899aabbccddeeff";

    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("flux-cli-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parse_key_accepts_valid_pair() {
        let (kid, key) = parse_key(&format!("{KID}:{KID}")).unwrap();
        assert_eq!(kid[0], 0x00);
        assert_eq!(key[15], 0xff);
    }

    #[test]
    fn parse_key_errors_never_echo_the_key() {
        let secret = "deadbeefdeadbeefdeadbeefdeadbeef";
        for spec in [
            format!("{KID}:{secret}zz"),
            format!("{KID}:{}", &secret[..30]),
            format!("{secret}-{KID}"),
            format!("zz{}:{KID}", &secret[2..]),
            secret.to_string(),
        ] {
            let msg = parse_key(&spec).unwrap_err().to_string();
            assert!(!msg.contains("deadbeef"), "leaked key in: {msg}");
            assert!(!msg.contains(&spec), "leaked spec in: {msg}");
        }
        let msg = parse_key(&format!("{KID}:nothex")).unwrap_err().to_string();
        assert!(msg.contains("key must be 32 hex chars"));
        let msg = parse_key(&format!("nothex:{KID}")).unwrap_err().to_string();
        assert!(msg.contains("KID must be 32 hex chars"));
    }

    #[test]
    fn parse_hex16_rejects_non_ascii_without_panicking() {
        // 16 two-byte chars = 32 bytes: passes a naive length check, then would split a
        // char boundary when slicing the &str.
        let multibyte: String = "\u{e9}".repeat(16);
        assert_eq!(multibyte.len(), 32);
        assert_eq!(parse_hex16(&multibyte), None);
        assert_eq!(parse_hex16(&format!("{}\u{e9}", &KID[..30])), None);
        assert_eq!(parse_hex16(&format!("+{}", &KID[..31])), None);
        assert!(parse_hex16(KID).is_some());
        assert!(parse_hex16(&KID.to_uppercase()).is_some());
    }

    #[test]
    fn same_file_detects_aliases_and_nonexistent_outputs() {
        let dir = scratch_dir("samefile");
        let input = dir.join("in.mp4");
        fs::write(&input, b"x").unwrap();

        let alias = dir.join(".").join("in.mp4");
        assert!(same_file(&input, &alias));
        assert!(ensure_output_distinct(&[&input], &alias).is_err());

        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let dotdot = sub.join("..").join("in.mp4");
        assert!(ensure_output_distinct(&[&input], &dotdot).is_err());

        let fresh = dir.join("out.mp4");
        assert!(!fresh.exists());
        assert!(ensure_output_distinct(&[&input], &fresh).is_ok());
        assert!(!same_file(&input, &fresh));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checked_box_end_rejects_wrap_and_overrun() {
        assert!(checked_box_end(u64::MAX - 3, 8, u64::MAX).is_err());
        assert!(checked_box_end(u64::MAX, u64::MAX, u64::MAX).is_err());
        assert!(checked_box_end(0, 10, 5).is_err());
        assert_eq!(checked_box_end(4, 6, 10).unwrap(), 10);
    }

    #[test]
    fn in_memory_scan_keeps_truncated_trailing_box_without_failing() {
        let mut data = Vec::new();
        data.extend_from_slice(&100u32.to_be_bytes());
        data.extend_from_slice(b"free");
        data.extend_from_slice(&[0u8; 4]);
        let boxes = scan_top_level_boxes_in_memory(&data).unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].size, 100);

        let mut ok = Vec::new();
        ok.extend_from_slice(&12u32.to_be_bytes());
        ok.extend_from_slice(b"free");
        ok.extend_from_slice(&[0u8; 4]);
        let boxes = scan_top_level_boxes_in_memory(&ok).unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].size, 12);
    }

    #[test]
    fn box_tree_contains_survives_oversized_box_sizes() {
        let mut data = Vec::new();
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        data.extend_from_slice(b"moov");
        data.extend_from_slice(&[0u8; 8]);
        assert!(!box_tree_contains(&data, b"4snf"));

        let mut small = Vec::new();
        small.extend_from_slice(&4u32.to_be_bytes());
        small.extend_from_slice(b"moov");
        assert!(!box_tree_contains(&small, b"4snf"));
    }

    #[test]
    fn read_region_rejects_sizes_beyond_the_file() {
        let dir = scratch_dir("readregion");
        let p = dir.join("f.bin");
        fs::write(&p, [1u8; 64]).unwrap();
        let mut f = fs::File::open(&p).unwrap();
        assert!(read_region(&mut f, 0, u64::MAX).is_err());
        assert!(read_region(&mut f, 60, 8).is_err());
        assert!(read_region(&mut f, u64::MAX, 2).is_err());
        assert_eq!(read_region(&mut f, 60, 4).unwrap().len(), 4);
        drop(f);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "cli")]
    #[test]
    fn bounded_line_reader_caps_line_length() {
        let mut buf = Vec::new();
        let mut r = std::io::Cursor::new(b"abc\nxxxxxxxxxxxxxxxx\nok\n".to_vec());
        assert_eq!(
            read_bounded_line(&mut r, 8, &mut buf).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"abc");
        assert_eq!(
            read_bounded_line(&mut r, 8, &mut buf).unwrap(),
            LineRead::TooLong
        );
        assert_eq!(
            read_bounded_line(&mut r, 8, &mut buf).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"ok");
        assert_eq!(
            read_bounded_line(&mut r, 8, &mut buf).unwrap(),
            LineRead::Eof
        );
    }

    #[test]
    fn wipe_string_empties_the_string() {
        let mut s =
            String::from("00112233445566778899aabbccddeeff:00112233445566778899aabbccddeeff");
        wipe_string(&mut s);
        assert!(s.is_empty());
    }
}
