//! TS → CMAF/fMP4 remux pipeline — the muxer above the box builders.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use bitforge::Serialize;

use crate::ac4::DAC4_FOURCC;
use crate::av1::Av1SampleEntry;
use crate::dts::DDTS_FOURCC;
use crate::error::Result;
use crate::flac::DFLA_FOURCC;
use crate::init_segment::{
    Ac3SampleEntry, Ac4SampleEntry, ChunkOffsetBox, DataEntryUrlBox, DataInformationBox,
    AlacSampleEntry, ApacSampleEntry, DataReferenceBox, DtsSampleEntry, Ec3SampleEntry, FlacSampleEntry, HandlerBox, MediaBox,
    MediaHeaderBox, MediaInformationBox, MhaSampleEntry, MovieBox, MovieExtendsBox, MovieHeaderBox,
    Mp4aSampleEntry, OpaqueBox, OpusSampleEntry, SampleDescriptionBox,
    SampleEntryVariant, SampleSizeBox, SampleTableBox, SampleToChunkBox, SoundMediaHeaderBox,
    StblChild, TrackBox, TrackExtendsBox, TrackHeaderBox, VideoMediaHeaderBox,
};
use crate::mpegh::MHAC_FOURCC;
use crate::opus::DOPS_FOURCC;
use crate::sample_entries::{
    AVCSampleEntry, HEVCSampleEntry, Mp4vSampleEntry, VVCSampleEntry, VisualSampleEntryFields,
};
use crate::segments::FileTypeBox;

use crate::timing::TimeToSampleBox;
use crate::vp9::Vp9SampleEntry;

const LANG_UND: u16 = 0x55C4;
const IDENTITY_MATRIX: [i32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];
const TKHD_ENABLED_IN_MOVIE: u32 = 0x0000_0007;

pub use crate::ir::{CodecConfig, Provenance, Sample, SampleFlags, SubtitleFormat, TrackSpec};

pub fn build_init_segment(tracks: &[TrackSpec], movie_timescale: u32) -> Result<Vec<u8>> {
    let ftyp = FileTypeBox {
        major_brand: *b"iso5",
        minor_version: 512,
        compatible_brands: vec![*b"iso5", *b"iso6", *b"mp41"],
    };

    let next_track_id = tracks
        .iter()
        .map(|t| t.track_id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(crate::error::Error::InvalidInput(
            "track_id u32::MAX leaves no next_track_id",
        ))?;
    let mvhd = MovieHeaderBox {
        version: 0,
        flags: 0,
        creation_time: 0,
        modification_time: 0,
        timescale: movie_timescale,
        duration: 0,
        rate: 0x0001_0000,
        volume: 0x0100,
        matrix: IDENTITY_MATRIX,
        next_track_id,
    };

    let mut trak_boxes = Vec::with_capacity(tracks.len());
    let mut trex = Vec::with_capacity(tracks.len());
    for t in tracks {
        if !t.config.is_muxable_in_bmff() {
            return Err(unmuxable_track_error(t));
        }
        trak_boxes.push(build_trak(t)?);
        trex.push(TrackExtendsBox {
            version: 0,
            flags: 0,
            track_id: t.track_id,
            default_sample_description_index: 1,
            default_sample_duration: 0,
            default_sample_size: 0,
            default_sample_flags: 0,
        });
    }

    let moov = MovieBox {
        mvhd,
        tracks: trak_boxes,
        mvex: Some(MovieExtendsBox {
            trex,
            opaque: vec![],
        }),
        opaque: vec![],
    };

    let mut out = vec![0u8; ftyp.serialized_len() + moov.serialized_len()];
    let n1 = ftyp.serialize_into(&mut out)?;
    let n2 = moov.serialize_into(&mut out[n1..])?;
    out.truncate(n1 + n2);
    Ok(out)
}

fn unmuxable_track_error(t: &TrackSpec) -> crate::error::Error {
    match &t.config {
        CodecConfig::Vorbis { .. } => crate::error::Error::UnsupportedCodec { codec: "Vorbis" },
        _ => crate::error::Error::InvalidInput("track is not muxable in BMFF"),
    }
}

fn config_box<C: Serialize<Error = crate::error::Error>>(
    fourcc: &[u8; 4],
    config: &C,
) -> Result<OpaqueBox> {
    let mut body = vec![0u8; config.serialized_len()];
    let n = config.serialize_into(&mut body)?;
    body.truncate(n);
    Ok(OpaqueBox::new(*fourcc, body))
}

fn sample_entry_from_config(config: &CodecConfig) -> Result<SampleEntryVariant> {
    match config {
        CodecConfig::Avc {
            config,
            width,
            height,
            codec_fourcc,
            extra_boxes,
        } => Ok(SampleEntryVariant::Avc1(AVCSampleEntry {
            codec_type: *codec_fourcc,
            visual: VisualSampleEntryFields {
                data_reference_index: 1,
                width: *width,
                height: *height,
                ..VisualSampleEntryFields::default()
            },
            config: config.clone(),
            extra_boxes: extra_boxes
                .iter()
                .map(|b| crate::boxes::sample_entries::OpaqueBox {
                    box_type: b.box_type,
                    data: b.data.clone(),
                })
                .collect(),
        })),
        CodecConfig::Hevc {
            config,
            width,
            height,
            codec_fourcc,
            extra_boxes,
        } => Ok(SampleEntryVariant::Hevc1(HEVCSampleEntry {
            codec_type: *codec_fourcc,
            visual: VisualSampleEntryFields {
                data_reference_index: 1,
                width: *width,
                height: *height,
                ..VisualSampleEntryFields::default()
            },
            config: config.clone(),
            extra_boxes: extra_boxes
                .iter()
                .map(|b| crate::boxes::sample_entries::OpaqueBox {
                    box_type: b.box_type,
                    data: b.data.clone(),
                })
                .collect(),
        })),
        CodecConfig::Vvc {
            config,
            width,
            height,
            codec_fourcc,
            extra_boxes,
        } => Ok(SampleEntryVariant::Vvc(Box::new(VVCSampleEntry {
            codec_type: *codec_fourcc,
            visual: VisualSampleEntryFields {
                data_reference_index: 1,
                width: *width,
                height: *height,
                ..VisualSampleEntryFields::default()
            },
            config: config.clone(),
            extra_boxes: extra_boxes
                .iter()
                .map(|b| crate::boxes::sample_entries::OpaqueBox {
                    box_type: b.box_type,
                    data: b.data.clone(),
                })
                .collect(),
        }))),
        CodecConfig::Aac {
            esds,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut esds_full = vec![0u8; esds.serialized_len()];
            let n = esds.serialize_into(&mut esds_full)?;
            let mut config_boxes = vec![OpaqueBox::new(*b"esds", esds_full[8..n].to_vec())];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Mp4a(Box::new(Mp4aSampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: sample_rate << 16,
                config_boxes,
            })))
        }
        CodecConfig::Ac3 {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut dac3_full = vec![0u8; config.serialized_len() + 8];
            dac3_full[4..8].copy_from_slice(b"dac3");
            let n = config.serialize_into(&mut dac3_full[8..])?;
            let mut config_boxes = vec![OpaqueBox::new(*b"dac3", dac3_full[8..8 + n].to_vec())];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Ac3(Box::new(Ac3SampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Eac3 {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        }
        | CodecConfig::Eac3Joc {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut dec3_full = vec![0u8; config.serialized_len() + 8];
            dec3_full[4..8].copy_from_slice(b"dec3");
            let n = config.serialize_into(&mut dec3_full[8..])?;
            let mut config_boxes = vec![OpaqueBox::new(*b"dec3", dec3_full[8..8 + n].to_vec())];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Ec3(Box::new(Ec3SampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Av1 {
            config,
            width,
            height,
            codec_fourcc,
            extra_boxes,
        } => Ok(SampleEntryVariant::Av01(Box::new(Av1SampleEntry {
            codec_type: *codec_fourcc,
            visual: VisualSampleEntryFields {
                data_reference_index: 1,
                width: *width,
                height: *height,
                ..VisualSampleEntryFields::default()
            },
            config: config.clone(),
            extra_boxes: extra_boxes
                .iter()
                .map(|b| crate::boxes::sample_entries::OpaqueBox {
                    box_type: b.box_type,
                    data: b.data.clone(),
                })
                .collect(),
        }))),
        CodecConfig::Vp9 {
            config,
            width,
            height,
            extra_boxes,
        } => Ok(SampleEntryVariant::Vp09(Box::new(Vp9SampleEntry {
            visual: VisualSampleEntryFields {
                data_reference_index: 1,
                width: *width,
                height: *height,
                ..VisualSampleEntryFields::default()
            },
            config: config.clone(),
            extra_boxes: extra_boxes
                .iter()
                .map(|b| crate::boxes::sample_entries::OpaqueBox {
                    box_type: b.box_type,
                    data: b.data.clone(),
                })
                .collect(),
        }))),
        CodecConfig::Opus {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![config_box(&DOPS_FOURCC, config)?];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Opus(Box::new(OpusSampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Flac {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![config_box(&DFLA_FOURCC, config)?];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Flac(Box::new(FlacSampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Alac {
            magic_cookie,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![OpaqueBox::new(*b"alac", magic_cookie.clone())];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Alac(Box::new(AlacSampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Apac {
            config_boxes,
            channel_count,
            sample_rate,
            sample_size,
        } => Ok(SampleEntryVariant::Apac(Box::new(ApacSampleEntry {
            data_reference_index: 1,
            channelcount: *channel_count,
            samplesize: *sample_size,
            samplerate: (*sample_rate) << 16,
            config_boxes: config_boxes.clone(),
        }))),
        CodecConfig::Ac4 {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![config_box(&DAC4_FOURCC, config)?];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Ac4(Box::new(Ac4SampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::MpegH {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let (codec_type, mut config_boxes) = if config.mpegh3da_config.is_empty()
                && config.mpegh3da_profile_level_indication == 0
                && config.reference_channel_layout == 0
            {
                (crate::mpegh::MHM1_FOURCC, alloc::vec::Vec::new())
            } else {
                let mhac_opaque = config_box(&MHAC_FOURCC, config)?;
                let fourcc = if config.mpegh3da_config.is_empty() {
                    crate::mpegh::MHM1_FOURCC
                } else {
                    crate::mpegh::MHA1_FOURCC
                };
                (fourcc, vec![mhac_opaque])
            };
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Mha(Box::new(MhaSampleEntry {
                codec_type,
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::Mpeg2Video {
            esds,
            width,
            height,
        } => {
            let mut esds_full = vec![0u8; esds.serialized_len()];
            let n = esds.serialize_into(&mut esds_full)?;
            let esds_opaque = OpaqueBox::new(*b"esds", esds_full[8..n].to_vec());
            Ok(SampleEntryVariant::Mp4v(Box::new(Mp4vSampleEntry {
                visual: VisualSampleEntryFields {
                    data_reference_index: 1,
                    width: *width,
                    height: *height,
                    ..VisualSampleEntryFields::default()
                },
                config_boxes: vec![esds_opaque],
            })))
        }
        CodecConfig::MpegAudio {
            esds,
            layer: _,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut esds_full = vec![0u8; esds.serialized_len()];
            let n = esds.serialize_into(&mut esds_full)?;
            let mut config_boxes = vec![OpaqueBox::new(*b"esds", esds_full[8..n].to_vec())];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Mp4a(Box::new(Mp4aSampleEntry {
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: sample_rate << 16,
                config_boxes,
            })))
        }
        CodecConfig::Dts {
            config,
            codec_fourcc,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        }
        | CodecConfig::DtsX {
            config,
            codec_fourcc,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![config_box(&DDTS_FOURCC, config)?];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Dts(Box::new(DtsSampleEntry {
                codec_type: *codec_fourcc,
                data_reference_index: 1,
                channelcount: *channel_count,
                samplesize: *sample_size,
                samplerate: (*sample_rate) << 16,
                config_boxes,
            })))
        }
        CodecConfig::TrueHd {
            config,
            channel_count,
            sample_rate,
            sample_size,
            extra_boxes,
        } => {
            let mut config_boxes = vec![config_box(b"dmlp", config)?];
            config_boxes.extend(extra_boxes.iter().cloned());
            Ok(SampleEntryVariant::Mlpa(Box::new(
                crate::init_segment::MlpaSampleEntry {
                    data_reference_index: 1,
                    channelcount: *channel_count,
                    samplesize: *sample_size,
                    samplerate: (*sample_rate) << 16,
                    config_boxes,
                },
            )))
        }
        CodecConfig::Vp8 {
            config,
            width,
            height,
        } => Ok(SampleEntryVariant::Vp08(Box::new(
            crate::vp9::Vp8SampleEntry {
                visual: VisualSampleEntryFields {
                    data_reference_index: 1,
                    width: *width,
                    height: *height,
                    ..VisualSampleEntryFields::default()
                },
                config: config.clone(),
            },
        ))),
        CodecConfig::Vorbis { .. } => {
            Err(crate::error::Error::UnsupportedCodec { codec: "Vorbis" })
        }
        CodecConfig::Subtitle { format } => Ok(match format {
            crate::pipeline::SubtitleFormat::Ttml => SampleEntryVariant::Stpp(Box::new(
                crate::subtitle_entries::XmlSubtitleSampleEntry::new(""),
            )),
            crate::pipeline::SubtitleFormat::WebVtt => SampleEntryVariant::Wvtt(Box::new(
                crate::subtitle_entries::WvttSampleEntry::new(""),
            )),
            crate::pipeline::SubtitleFormat::Cea608 => SampleEntryVariant::C608(Box::new(
                crate::subtitle_entries::ClosedCaptionSampleEntry::default(),
            )),
        }),
    }
}

fn build_trak(t: &TrackSpec) -> Result<TrackBox> {
    let audio = t.config.is_audio();
    let stsd_entry = sample_entry_from_config(&t.config)?;
    let mut stsd_entries = Vec::with_capacity(1 + t.extra_configs.len());
    stsd_entries.push(stsd_entry);
    for extra in &t.extra_configs {
        stsd_entries.push(sample_entry_from_config(extra)?);
    }

    let (vmhd, smhd, nmhd, handler_type, handler_name, tkhd_w, tkhd_h) = match &t.config {
        CodecConfig::Avc { width, height, .. }
        | CodecConfig::Hevc { width, height, .. }
        | CodecConfig::Vvc { width, height, .. }
        | CodecConfig::Av1 { width, height, .. }
        | CodecConfig::Vp9 { width, height, .. }
        | CodecConfig::Mpeg2Video { width, height, .. }
        | CodecConfig::Vp8 { width, height, .. } => (
            Some(VideoMediaHeaderBox {
                version: 0,
                flags: 1,
                graphicsmode: 0,
                opcolor: [0, 0, 0],
            }),
            None,
            None,
            *b"vide",
            b"VideoHandler\0".to_vec(),
            (*width as u32) << 16,
            (*height as u32) << 16,
        ),
        CodecConfig::Aac { .. }
        | CodecConfig::Ac3 { .. }
        | CodecConfig::Eac3 { .. }
        | CodecConfig::Eac3Joc { .. }
        | CodecConfig::Opus { .. }
        | CodecConfig::Flac { .. }
        | CodecConfig::Alac { .. }
        | CodecConfig::Apac { .. }
        | CodecConfig::Ac4 { .. }
        | CodecConfig::MpegH { .. }
        | CodecConfig::MpegAudio { .. }
        | CodecConfig::Dts { .. }
        | CodecConfig::DtsX { .. }
        | CodecConfig::TrueHd { .. } => (
            None,
            Some(SoundMediaHeaderBox {
                version: 0,
                flags: 0,
                balance: 0,
            }),
            None,
            *b"soun",
            b"SoundHandler\0".to_vec(),
            0,
            0,
        ),
        CodecConfig::Vorbis { .. } => {
            return Err(crate::error::Error::UnsupportedCodec { codec: "Vorbis" });
        }
        CodecConfig::Subtitle { format } => {
            let (handler_type, handler_name) = match format {
                crate::pipeline::SubtitleFormat::Ttml => (*b"subt", b"SubtitleHandler\0".to_vec()),
                crate::pipeline::SubtitleFormat::WebVtt => {
                    (*b"text", b"SubtitleHandler\0".to_vec())
                }
                crate::pipeline::SubtitleFormat::Cea608 => {
                    (*b"subt", b"SubtitleHandler\0".to_vec())
                }
            };
            (
                None,
                None,
                Some(crate::init_segment::NullMediaHeaderBox {
                    version: 0,
                    flags: 0,
                }),
                handler_type,
                handler_name,
                0,
                0,
            )
        }
    };

    let stbl = SampleTableBox {
        children: vec![
            StblChild::Stsd(SampleDescriptionBox {
                version: 0,
                flags: 0,
                entries: stsd_entries,
            }),
            StblChild::Stts(TimeToSampleBox {
                version: 0,
                flags: 0,
                entries: vec![],
            }),
            StblChild::Stsc(SampleToChunkBox {
                version: 0,
                flags: 0,
                entries: vec![],
            }),
            StblChild::Stsz(SampleSizeBox {
                version: 0,
                flags: 0,
                sample_size: 0,
                entries: vec![],
            }),
            StblChild::Stco(ChunkOffsetBox {
                version: 0,
                flags: 0,
                entries: vec![],
            }),
        ],
    };

    let dinf = DataInformationBox {
        dref: Some(DataReferenceBox {
            version: 0,
            flags: 0,
            entries: vec![DataEntryUrlBox {
                version: 0,
                flags: 1,
                location: vec![],
            }],
        }),
        opaque: vec![],
    };

    let minf = MediaInformationBox {
        vmhd,
        smhd,
        nmhd,
        dinf: Some(dinf),
        stbl: Some(stbl),
        opaque: vec![],
    };

    let mdhd = MediaHeaderBox {
        version: 0,
        flags: 0,
        creation_time: 0,
        modification_time: 0,
        timescale: t.timescale,
        duration: 0,
        language: LANG_UND,
    };

    let hdlr = HandlerBox {
        version: 0,
        flags: 0,
        handler_type,
        name: handler_name,
    };

    let mdia = MediaBox {
        mdhd: Some(mdhd),
        hdlr: Some(hdlr),
        minf: Some(minf),
        opaque: vec![],
    };

    let tkhd = TrackHeaderBox {
        version: 0,
        flags: TKHD_ENABLED_IN_MOVIE,
        creation_time: 0,
        modification_time: 0,
        track_id: t.track_id,
        duration: 0,
        layer: 0,
        alternate_group: 0,
        volume: if audio { 0x0100 } else { 0 },
        matrix: IDENTITY_MATRIX,
        width: tkhd_w,
        height: tkhd_h,
    };

    let edts = t
        .edit_list
        .as_ref()
        .map(|elst| crate::init_segment::EditBox {
            elst: Some(elst.clone()),
            opaque: vec![],
        });

    Ok(TrackBox {
        tkhd,
        edts,
        mdia: Some(mdia),
        opaque: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timing::{EditListBox, EditListEntry};
    use crate::{AVCConfigurationBox, AVCDecoderConfigurationRecord};

    fn minimal_avc_config() -> AVCConfigurationBox {
        AVCConfigurationBox::new(AVCDecoderConfigurationRecord {
            configuration_version: 1,
            profile_indication: 66,
            profile_compatibility: 0,
            level_indication: 30,
            length_size_minus_one: 3,
            sps: vec![crate::nalu_types::AvcSps(vec![0x67, 0x42, 0x00, 0x1E])],
            pps: vec![crate::nalu_types::AvcPps(vec![0x68, 0xCE, 0x3C, 0x80])],
            chroma_format: None,
            bit_depth_luma_minus8: None,
            bit_depth_chroma_minus8: None,
            sps_ext: Vec::new(),
        })
    }

    fn minimal_avc_codec(width: u16, height: u16) -> CodecConfig {
        CodecConfig::Avc {
            config: minimal_avc_config(),
            width,
            height,
            codec_fourcc: *b"avc1",
            extra_boxes: Vec::new(),
        }
    }

    fn edit_list_with_leading_trim() -> EditListBox {
        EditListBox {
            version: 0,
            flags: 0,
            entries: vec![EditListEntry {
                segment_duration: 1000,
                media_time: 512,
                media_rate_integer: 1,
                media_rate_fraction: 0,
            }],
        }
    }

    #[test]
    fn build_trak_carries_the_source_edit_list_onto_a_video_track() {
        let mut spec = TrackSpec::new(1, 30000, minimal_avc_codec(640, 360));
        let source_elst = edit_list_with_leading_trim();
        spec.edit_list = Some(source_elst.clone());

        let trak = build_trak(&spec).expect("build_trak must succeed on a minimal AVC spec");

        let got = trak
            .edts
            .as_ref()
            .and_then(|e| e.elst.as_ref())
            .expect("video track must carry the source edit list into edts/elst");
        assert_eq!(
            got, &source_elst,
            "carried edit list must match the source verbatim"
        );
    }

    #[test]
    fn build_trak_omits_edts_when_the_source_has_no_edit_list() {
        let spec = TrackSpec::new(1, 30000, minimal_avc_codec(640, 360));
        let trak = build_trak(&spec).expect("build_trak must succeed on a minimal AVC spec");
        assert!(
            trak.edts.is_none(),
            "no source edit list means no edts in the output"
        );
    }
}
