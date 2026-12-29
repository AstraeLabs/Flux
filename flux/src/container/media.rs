//! The any-to-any hub impls over the [`crate::ir`] media IR.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::marker::PhantomData;

use bitforge::{Parse, Unpackage};

use crate::ac3::{Ac3SpecificBox, Ec3SpecificBox};
use crate::ac4::Ac4SpecificBox;
use crate::box_types::{BOX_HEADER_MIN_SIZE, parse_box};
use crate::dts::DtsSpecificBox;
use crate::error::{Error, Result};
use crate::flac::FlacSpecificBox;
use crate::init_segment::{MovieBox, OpaqueBox, SampleEntryVariant, StblChild, TrackBox};
use crate::ir::{CodecConfig, Sample, SubtitleFormat, TrackSpec};
use crate::movie_fragment::MovieFragmentBox;
use crate::mp4esds::EsdsBox;
use crate::mpeg_legacy::{Mpeg2SeqHeader, MpegAudioFrameHeader, MpegAudioLayer};
use crate::mpegh::{MHAC_FOURCC, MHADecoderConfigurationRecord};
use crate::opus::OpusSpecificBox;

pub use crate::ir::{Media, SkippedTrack, Track, TrackEncryption};

const SAMPLE_FLAG_IS_NON_SYNC: u32 = 0x0001_0000;

const OTI_MPEG2_AUDIO: u8 = 0x69;
const OTI_MPEG1_AUDIO: u8 = 0x6B;

#[derive(Debug, Default, Clone)]
pub struct Fmp4Demux<'a> {
    _marker: PhantomData<&'a [u8]>,
}

impl Fmp4Demux<'_> {
    pub fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

struct TrackBuilder {
    spec: TrackSpec,
    samples: Vec<Sample>,
    start_decode_time: Option<u64>,
    next_dts: i64,
}

impl<'a> Unpackage for Fmp4Demux<'a> {
    type Input = &'a [u8];
    type Media = Media;
    type Error = Error;

    fn unpackage(&mut self, input: &'a [u8]) -> Result<Media> {
        let moov_bytes =
            find_top_box(input, b"moov").ok_or(Error::UnexpectedBox { expected: "moov" })?;
        let moov = MovieBox::parse(moov_bytes)?;
        let movie_timescale = moov.mvhd.timescale;

        let mut builders: Vec<TrackBuilder> = Vec::with_capacity(moov.tracks.len());
        let mut skipped: Vec<SkippedTrack> = Vec::new();
        for trak in &moov.tracks {
            match track_spec_from_trak(trak) {
                Ok(spec) => builders.push(TrackBuilder {
                    spec,
                    samples: Vec::new(),
                    start_decode_time: None,
                    next_dts: 0,
                }),
                Err(err) => skipped.push(skipped_track(err)),
            }
        }

        let mut offset = 0usize;
        let mut pending_moof: Option<(usize, MovieFragmentBox)> = None;
        while offset + BOX_HEADER_MIN_SIZE <= input.len() {
            let (bx, consumed) = parse_box(&input[offset..])?;
            let ty = bx.header.box_type.0;
            if &ty == b"moof" {
                let moof = MovieFragmentBox::parse_body(bx.body)?;
                pending_moof = Some((offset, moof));
            } else if &ty == b"mdat"
                && let Some((moof_off, moof)) = pending_moof.take()
            {
                absorb_fragment(input, moof_off, &moof, &mut builders, moov.mvex.as_ref())?;
            }
            if consumed == 0 {
                break;
            }
            offset += consumed;
        }

        let tracks = builders
            .into_iter()
            .map(|mut b| {
                refine_legacy_config(&mut b.spec.config, &b.samples);
                Track {
                    spec: b.spec,
                    samples: b.samples,
                    start_decode_time: b.start_decode_time.unwrap_or(0),
                    encryption: None,
                }
            })
            .collect();
        Ok(Media {
            tracks,
            movie_timescale,
            skipped,
        })
    }
}

fn absorb_fragment(
    file: &[u8],
    moof_off: usize,
    moof: &MovieFragmentBox,
    builders: &mut [TrackBuilder],
    mvex: Option<&crate::init_segment::MovieExtendsBox>,
) -> Result<()> {
    for traf in &moof.traf {
        let tfhd = &traf.tfhd;
        let Some(builder) = builders
            .iter_mut()
            .find(|b| b.spec.track_id == tfhd.track_id)
        else {
            continue;
        };
        let trex = mvex.and_then(|m| m.trex.iter().find(|t| t.track_id == tfhd.track_id));
        if let Some(tfdt) = &traf.tfdt {
            let base = tfdt.base_media_decode_time();
            if builder.start_decode_time.is_none() {
                builder.start_decode_time = Some(base);
            }
            builder.next_dts = i64::try_from(base).unwrap_or(i64::MAX);
        }
        let base_offset = i64::try_from(tfhd.base_data_offset.unwrap_or(moof_off as u64))
            .map_err(|_| Error::InvalidInput("tfhd base_data_offset exceeds i64"))?;
        let mut run_end = base_offset;
        for trun in &traf.trun {
            let base = if trun.data_offset.is_some() {
                base_offset
                    .checked_add(i64::from(trun.data_offset.unwrap_or(0)))
                    .ok_or(Error::InvalidInput("trun data offset overflows i64"))?
            } else {
                run_end
            };
            let mut cursor = base;
            for (i, ts) in trun.samples.iter().enumerate() {
                let size = ts
                    .sample_size
                    .or(tfhd.default_sample_size)
                    .or(trex.map(|t| t.default_sample_size))
                    .ok_or(Error::InvalidInput(
                        "trun sample has no size (no trun.sample_size, no tfhd \
                         default_sample_size, no trex default_sample_size)",
                    ))? as usize;
                let duration = ts
                    .sample_duration
                    .or(tfhd.default_sample_duration)
                    .or(trex.map(|t| t.default_sample_duration))
                    .unwrap_or(0);
                let per_sample = if i == 0 && trun.first_sample_flags.is_some() {
                    trun.first_sample_flags
                } else {
                    ts.sample_flags
                };
                let flags = per_sample
                    .or(tfhd.default_sample_flags)
                    .or(trex.map(|t| t.default_sample_flags))
                    .unwrap_or(0);
                let is_sync = flags & SAMPLE_FLAG_IS_NON_SYNC == 0;
                let composition_offset = ts.sample_composition_time_offset.unwrap_or(0);

                let start = usize::try_from(cursor)
                    .map_err(|_| Error::InvalidInput("negative sample data offset"))?;
                let end = start
                    .checked_add(size)
                    .ok_or(Error::InvalidInput("sample end offset overflows"))?;
                if end > file.len() {
                    return Err(Error::BufferTooShort {
                        need: end,
                        have: file.len(),
                        what: "fragment sample data",
                    });
                }
                let dts = builder.next_dts;
                let pts = dts.saturating_add(composition_offset);
                builder.samples.push(Sample {
                    data: file[start..end].to_vec().into(),
                    dts: Some(dts),
                    pts: Some(pts),
                    duration: Some(duration),
                    flags: crate::ir::SampleFlags::new(is_sync),
                    provenance: None,
                });
                builder.next_dts = builder.next_dts.saturating_add(duration as i64);
                cursor = cursor
                    .checked_add(size as i64)
                    .ok_or(Error::InvalidInput("sample cursor overflows i64"))?;
                run_end = cursor;
            }
        }
    }
    Ok(())
}

pub(crate) fn find_top_box<'a>(data: &'a [u8], fourcc: &[u8; 4]) -> Option<&'a [u8]> {
    let mut offset = 0usize;
    while offset + BOX_HEADER_MIN_SIZE <= data.len() {
        let (bx, consumed) = parse_box(&data[offset..]).ok()?;
        if &bx.header.box_type.0 == fourcc {
            let end = if bx.header.size == 0 {
                data.len()
            } else {
                offset.checked_add(usize::try_from(bx.header.size).ok()?)?
            };
            return data.get(offset..end);
        }
        if consumed == 0 {
            break;
        }
        offset += consumed;
    }
    None
}

pub(crate) fn track_spec_from_trak(trak: &TrackBox) -> Result<TrackSpec> {
    let track_id = trak.tkhd.track_id;
    let mdia = trak
        .mdia
        .as_ref()
        .ok_or(Error::UnexpectedBox { expected: "mdia" })?;
    let timescale = mdia
        .mdhd
        .as_ref()
        .ok_or(Error::UnexpectedBox { expected: "mdhd" })?
        .timescale;
    let minf = mdia
        .minf
        .as_ref()
        .ok_or(Error::UnexpectedBox { expected: "minf" })?;
    let stbl = minf
        .stbl
        .as_ref()
        .ok_or(Error::UnexpectedBox { expected: "stbl" })?;
    let stsd = stbl
        .children
        .iter()
        .find_map(|c| match c {
            StblChild::Stsd(s) => Some(s),
            _ => None,
        })
        .ok_or(Error::UnexpectedBox { expected: "stsd" })?;
    let entry = stsd.entries.first().ok_or(Error::UnexpectedBox {
        expected: "stsd entry",
    })?;

    let config = codec_config_from_entry(entry)?;
    let mut spec = TrackSpec::new(track_id, timescale, config);
    for extra_entry in stsd.entries.iter().skip(1) {
        if let Ok(extra_cfg) = codec_config_from_entry(extra_entry) {
            spec.extra_configs.push(extra_cfg);
        }
    }
    spec.edit_list = trak.edts.as_ref().and_then(|e| e.elst.clone());
    Ok(spec)
}

pub(crate) fn skipped_track(err: Error) -> SkippedTrack {
    let fourcc = match &err {
        Error::UnsupportedSampleEntry { fourcc } => fourcc.clone(),
        _ => String::from("unknown"),
    };
    SkippedTrack {
        fourcc,
        reason: err.to_string(),
    }
}

pub(crate) fn codec_config_from_entry(entry: &SampleEntryVariant) -> Result<CodecConfig> {
    match entry {
        SampleEntryVariant::Avc1(avc) => {
            let (width, height) = if avc.visual.width != 0 && avc.visual.height != 0 {
                (avc.visual.width, avc.visual.height)
            } else {
                avc.config
                    .config
                    .dimensions()
                    .unwrap_or((avc.visual.width, avc.visual.height))
            };
            Ok(CodecConfig::Avc {
                config: avc.config.clone(),
                width,
                height,
                codec_fourcc: avc.codec_type,
                extra_boxes: avc
                    .extra_boxes
                    .iter()
                    .map(|b| crate::init_segment::OpaqueBox::new(b.box_type, b.data.clone()))
                    .collect(),
            })
        }
        SampleEntryVariant::Hevc1(hevc) => {
            let (width, height) = if hevc.visual.width != 0 && hevc.visual.height != 0 {
                (hevc.visual.width, hevc.visual.height)
            } else {
                hevc.config
                    .config
                    .dimensions()
                    .unwrap_or((hevc.visual.width, hevc.visual.height))
            };
            Ok(CodecConfig::Hevc {
                config: hevc.config.clone(),
                width,
                height,
                codec_fourcc: hevc.codec_type,
                extra_boxes: hevc
                    .extra_boxes
                    .iter()
                    .map(|b| crate::init_segment::OpaqueBox::new(b.box_type, b.data.clone()))
                    .collect(),
            })
        }
        SampleEntryVariant::Vvc(vvc) => {
            let (width, height) = vvc
                .config
                .config
                .dimensions()
                .unwrap_or((vvc.visual.width, vvc.visual.height));
            Ok(CodecConfig::Vvc {
                config: vvc.config.clone(),
                width,
                height,
                codec_fourcc: vvc.codec_type,
                extra_boxes: vvc
                    .extra_boxes
                    .iter()
                    .map(|b| crate::init_segment::OpaqueBox::new(b.box_type, b.data.clone()))
                    .collect(),
            })
        }
        SampleEntryVariant::Av01(av1) => {
            let (width, height) = if av1.visual.width != 0 && av1.visual.height != 0 {
                (av1.visual.width, av1.visual.height)
            } else {
                av1.config
                    .dimensions()
                    .unwrap_or((av1.visual.width, av1.visual.height))
            };
            Ok(CodecConfig::Av1 {
                config: av1.config.clone(),
                width,
                height,
                codec_fourcc: av1.codec_type,
                extra_boxes: av1
                    .extra_boxes
                    .iter()
                    .map(|b| crate::init_segment::OpaqueBox::new(b.box_type, b.data.clone()))
                    .collect(),
            })
        }
        SampleEntryVariant::Vp09(vp9) => Ok(CodecConfig::Vp9 {
            config: vp9.config.clone(),
            width: vp9.visual.width,
            height: vp9.visual.height,
            extra_boxes: vp9
                .extra_boxes
                .iter()
                .map(|b| crate::init_segment::OpaqueBox::new(b.box_type, b.data.clone()))
                .collect(),
        }),
        SampleEntryVariant::Vp08(vp8) => Ok(CodecConfig::Vp8 {
            config: vp8.config.clone(),
            width: vp8.visual.width,
            height: vp8.visual.height,
        }),
        SampleEntryVariant::Mp4v(mp4v) => {
            let esds = EsdsBox::parse_body(config_box_body(&mp4v.config_boxes, b"esds")?)?;
            Ok(CodecConfig::Mpeg2Video {
                esds,
                width: mp4v.visual.width,
                height: mp4v.visual.height,
            })
        }
        SampleEntryVariant::Mp4a(mp4a) => {
            let esds = esds_from_config_boxes(&mp4a.config_boxes)?;
            let extra_boxes = collect_audio_extra_boxes(&mp4a.config_boxes, &[b"esds"]);
            let oti = esds
                .es_descriptor
                .decoder_config
                .as_ref()
                .map(|dc| dc.object_type_indication.0);
            if oti == Some(OTI_MPEG2_AUDIO) || oti == Some(OTI_MPEG1_AUDIO) {
                Ok(CodecConfig::MpegAudio {
                    esds,
                    layer: MpegAudioLayer::LayerII,
                    channel_count: mp4a.channelcount,
                    sample_rate: mp4a.samplerate >> 16,
                    sample_size: mp4a.samplesize,
                    extra_boxes,
                })
            } else {
                Ok(CodecConfig::Aac {
                    esds,
                    channel_count: mp4a.channelcount,
                    sample_rate: mp4a.samplerate >> 16,
                    sample_size: mp4a.samplesize,
                    extra_boxes,
                })
            }
        }
        SampleEntryVariant::Ac3(ac3) => {
            let config = Ac3SpecificBox::parse(config_box_body(&ac3.config_boxes, b"dac3")?)?;
            Ok(CodecConfig::Ac3 {
                config,
                channel_count: ac3.channelcount,
                sample_rate: ac3.samplerate >> 16,
                sample_size: ac3.samplesize,
                extra_boxes: collect_audio_extra_boxes(&ac3.config_boxes, &[b"dac3"]),
            })
        }
        SampleEntryVariant::Ec3(ec3) => {
            let config = Ec3SpecificBox::parse(config_box_body(&ec3.config_boxes, b"dec3")?)?;
            Ok(CodecConfig::Eac3 {
                config,
                channel_count: ec3.channelcount,
                sample_rate: ec3.samplerate >> 16,
                sample_size: ec3.samplesize,
                extra_boxes: collect_audio_extra_boxes(&ec3.config_boxes, &[b"dec3"]),
            })
        }
        SampleEntryVariant::Opus(opus) => {
            let config = OpusSpecificBox::parse(config_box_body(&opus.config_boxes, b"dOps")?)?;
            Ok(CodecConfig::Opus {
                config,
                channel_count: opus.channelcount,
                sample_rate: opus.samplerate >> 16,
                sample_size: opus.samplesize,
                extra_boxes: collect_audio_extra_boxes(&opus.config_boxes, &[b"dOps"]),
            })
        }
        SampleEntryVariant::Flac(flac) => {
            let config = FlacSpecificBox::parse(config_box_body(&flac.config_boxes, b"dfLa")?)?;
            Ok(CodecConfig::Flac {
                config,
                channel_count: flac.channelcount,
                sample_rate: flac.samplerate >> 16,
                sample_size: flac.samplesize,
                extra_boxes: collect_audio_extra_boxes(&flac.config_boxes, &[b"dfLa"]),
            })
        }
        SampleEntryVariant::Alac(alac) => {
            let magic_cookie = config_box_body(&alac.config_boxes, b"alac")?.to_vec();
            let (channel_count, sample_rate, sample_size) = alac_params_from_cookie(
                &magic_cookie,
                alac.channelcount,
                alac.samplerate >> 16,
                alac.samplesize,
            );
            Ok(CodecConfig::Alac {
                magic_cookie,
                channel_count,
                sample_rate,
                sample_size,
                extra_boxes: collect_audio_extra_boxes(&alac.config_boxes, &[b"alac"]),
            })
        }
        SampleEntryVariant::Apac(apac) => Ok(CodecConfig::Apac {
            config_boxes: collect_audio_extra_boxes(&apac.config_boxes, &[]),
            channel_count: apac.channelcount,
            sample_rate: apac.samplerate >> 16,
            sample_size: apac.samplesize,
        }),
        SampleEntryVariant::Mlpa(mlpa) => {
            let config = crate::codec::mlp::MlpSpecificBox::parse(config_box_body(
                &mlpa.config_boxes,
                b"dmlp",
            )?)?;
            Ok(CodecConfig::TrueHd {
                config,
                channel_count: mlpa.channelcount,
                sample_rate: mlpa.samplerate >> 16,
                sample_size: mlpa.samplesize,
                extra_boxes: collect_audio_extra_boxes(&mlpa.config_boxes, &[b"dmlp"]),
            })
        }
        SampleEntryVariant::Dts(dts) => {
            let body = config_box_body(&dts.config_boxes, b"ddts")
                .or_else(|_| config_box_body(&dts.config_boxes, b"udts"))?;
            let config = DtsSpecificBox::parse(body)?;
            Ok(CodecConfig::Dts {
                config,
                codec_fourcc: dts.codec_type,
                channel_count: dts.channelcount,
                sample_rate: dts.samplerate >> 16,
                sample_size: dts.samplesize,
                extra_boxes: collect_audio_extra_boxes(&dts.config_boxes, &[b"ddts", b"udts"]),
            })
        }
        SampleEntryVariant::Mha(mha) => {
            let is_multi_stream = mha.codec_type == crate::mpegh::MHM1_FOURCC
                || mha.codec_type == crate::mpegh::MHM2_FOURCC;
            let config = match config_box_body(&mha.config_boxes, &MHAC_FOURCC) {
                Ok(body) => MHADecoderConfigurationRecord::parse(body)?,
                Err(_) if is_multi_stream => {
                    MHADecoderConfigurationRecord::new(0, 0, alloc::vec::Vec::new())
                }
                Err(e) => return Err(e),
            };
            Ok(CodecConfig::MpegH {
                config,
                channel_count: mha.channelcount,
                sample_rate: mha.samplerate >> 16,
                sample_size: mha.samplesize,
                extra_boxes: collect_audio_extra_boxes(&mha.config_boxes, &[&MHAC_FOURCC]),
            })
        }
        SampleEntryVariant::Ac4(ac4) => {
            let config = Ac4SpecificBox::parse(config_box_body(
                &ac4.config_boxes,
                &crate::ac4::DAC4_FOURCC,
            )?)?;
            Ok(CodecConfig::Ac4 {
                config,
                channel_count: ac4.channelcount,
                sample_rate: ac4.samplerate >> 16,
                sample_size: ac4.samplesize,
                extra_boxes: collect_audio_extra_boxes(
                    &ac4.config_boxes,
                    &[&crate::ac4::DAC4_FOURCC],
                ),
            })
        }
        SampleEntryVariant::Stpp(_) => Ok(CodecConfig::Subtitle {
            format: SubtitleFormat::Ttml,
        }),
        SampleEntryVariant::Wvtt(_) => Ok(CodecConfig::Subtitle {
            format: SubtitleFormat::WebVtt,
        }),
        SampleEntryVariant::C608(_) => Ok(CodecConfig::Subtitle {
            format: SubtitleFormat::Cea608,
        }),
        SampleEntryVariant::Unknown(entry) => Err(Error::UnsupportedSampleEntry {
            fourcc: String::from_utf8_lossy(&entry.box_type).into_owned(),
        }),
    }
}

pub(crate) fn refine_legacy_config(config: &mut CodecConfig, samples: &[Sample]) {
    let Some(first) = samples.first() else {
        return;
    };
    match config {
        CodecConfig::Mpeg2Video { width, height, .. } => {
            if let Ok(sh) = Mpeg2SeqHeader::find(&first.data) {
                *width = sh.width;
                *height = sh.height;
            }
        }
        CodecConfig::MpegAudio { layer, .. } => {
            if let Ok(hdr) = MpegAudioFrameHeader::parse(&first.data) {
                *layer = hdr.layer;
            }
        }
        _ => {}
    }
}

fn esds_from_config_boxes(boxes: &[OpaqueBox]) -> Result<EsdsBox> {
    EsdsBox::parse_body(config_box_body(boxes, b"esds")?)
}

pub(crate) fn collect_audio_extra_boxes(
    boxes: &[OpaqueBox],
    skip_fourccs: &[&[u8; 4]],
) -> Vec<OpaqueBox> {
    boxes
        .iter()
        .filter(|b| {
            &b.box_type != b"sinf"
                && &b.box_type != b"4snf"
                && !skip_fourccs.contains(&&b.box_type)
        })
        .cloned()
        .collect()
}

pub(crate) fn config_box_body<'b>(boxes: &'b [OpaqueBox], fourcc: &[u8; 4]) -> Result<&'b [u8]> {
    boxes
        .iter()
        .find(|b| &b.box_type == fourcc)
        .map(|b| b.data.as_slice())
        .ok_or(Error::UnexpectedBox {
            expected: "config box in audio sample entry",
        })
}

/// Read `(channel_count, sample_rate, bit_depth)` from an ISO BMFF `alac` box payload
/// (4-byte FullBox version/flags + 24-byte `ALACSpecificConfig`), falling back to the
/// `AudioSampleEntry` fields (whose 16.16 fixed-point `samplerate` wraps above 65535 Hz
/// for 88.2 / 96 / 176.4 / 192 kHz Hi-Res ALAC).
pub(crate) fn alac_params_from_cookie(
    magic_cookie: &[u8],
    fallback_channels: u16,
    fallback_rate: u32,
    fallback_bits: u16,
) -> (u16, u32, u16) {
    if magic_cookie.len() < 28 {
        return (fallback_channels, fallback_rate, fallback_bits);
    }
    let bits = u16::from(magic_cookie[9]);
    let ch = u16::from(magic_cookie[13]);
    let sr = u32::from_be_bytes([
        magic_cookie[24],
        magic_cookie[25],
        magic_cookie[26],
        magic_cookie[27],
    ]);
    (
        if ch != 0 { ch } else { fallback_channels },
        if sr != 0 { sr } else { fallback_rate },
        if bits != 0 { bits } else { fallback_bits },
    )
}
