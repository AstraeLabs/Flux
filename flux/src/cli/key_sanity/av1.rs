#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

use super::av1_tables::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid { tiles: u32 },
    Invalid { reason: &'static str, tile: u32 },
    Unsupported(&'static str),
}

// ============================================================================
// AV1 specification constants
// ============================================================================

const NUM_REF_FRAMES: usize = 8;
const MAX_SEGMENTS: usize = 8;
const SEG_LVL_ALT_Q: usize = 0;
const SEG_LVL_REF_FRAME: usize = 5;
const SEG_LVL_SKIP: usize = 6;
const SEG_LVL_MAX: usize = 8;
const MI_SIZE: usize = 4;
const MAX_TILE_WIDTH: u32 = 4096;
const MAX_TILE_AREA: u32 = 4096 * 2304;
const MAX_TILE_ROWS: u32 = 64;
const MAX_TILE_COLS: u32 = 64;
const SUPERRES_NUM: u32 = 8;
const SUPERRES_DENOM_MIN: u32 = 9;
const SUPERRES_DENOM_BITS: u32 = 3;
const SELECT_SCREEN_CONTENT_TOOLS: u32 = 2;
const SELECT_INTEGER_MV: u32 = 2;
const RESTORATION_TILESIZE_MAX: usize = 256;
const PALETTE_COLORS: usize = 8;
const PALETTE_NUM_NEIGHBORS: usize = 3;
const DELTA_Q_SMALL: u32 = 3;
const DELTA_LF_SMALL: u32 = 3;
const FRAME_LF_COUNT: usize = 4;
const NUM_BASE_LEVELS: u32 = 2;
const COEFF_BASE_RANGE: u32 = 12;
const BR_CDF_SIZE: u32 = 4;
const SIG_REF_DIFF_OFFSET_NUM: usize = 5;
const SGRPROJ_PARAMS_BITS: u32 = 4;
const SGRPROJ_PRJ_SUBEXP_K: u32 = 4;
const SGRPROJ_PRJ_BITS: i32 = 7;
const EC_PROB_SHIFT: u32 = 6;
const EC_MIN_PROB: u32 = 4;

const KEY_FRAME: u32 = 0;
const INTRA_ONLY_FRAME: u32 = 2;
const SWITCH_FRAME: u32 = 3;

const BLOCK_4X4: usize = 0;
const BLOCK_8X8: usize = 3;
const BLOCK_64X64: usize = 12;
const BLOCK_128X128: usize = 15;
const BLOCK_INVALID: usize = 22;

const PARTITION_NONE: usize = 0;
const PARTITION_HORZ: usize = 1;
const PARTITION_VERT: usize = 2;
const PARTITION_SPLIT: usize = 3;
const PARTITION_HORZ_A: usize = 4;
const PARTITION_HORZ_B: usize = 5;
const PARTITION_VERT_A: usize = 6;
const PARTITION_VERT_B: usize = 7;
const PARTITION_HORZ_4: usize = 8;
const PARTITION_VERT_4: usize = 9;

const TX_4X4: usize = 0;
const TX_8X8: usize = 1;
const TX_16X16: usize = 2;
const TX_32X32: usize = 3;
const TX_64X64: usize = 4;
const TX_4X8: usize = 5;
const TX_8X4: usize = 6;
const TX_8X16: usize = 7;
const TX_16X8: usize = 8;
const TX_16X32: usize = 9;
const TX_32X16: usize = 10;
const TX_4X16: usize = 13;
const TX_16X4: usize = 14;
const TX_8X32: usize = 15;
const TX_32X8: usize = 16;
const TX_16X64: usize = 17;
const TX_64X16: usize = 18;

const ONLY_4X4: u32 = 0;
const TX_MODE_LARGEST: u32 = 1;
const TX_MODE_SELECT: u32 = 2;

const DCT_DCT: usize = 0;
const IDTX: usize = 9;
const V_DCT: usize = 10;
const H_DCT: usize = 11;
const V_ADST: usize = 12;
const H_ADST: usize = 13;
const V_FLIPADST: usize = 14;
const H_FLIPADST: usize = 15;

const TX_SET_DCTONLY: usize = 0;
const TX_SET_INTRA_1: usize = 1;
const TX_SET_INTRA_2: usize = 2;

const TX_CLASS_2D: usize = 0;
const TX_CLASS_HORIZ: usize = 1;
const TX_CLASS_VERT: usize = 2;

const DC_PRED: usize = 0;
const V_PRED: usize = 1;
const D67_PRED: usize = 8;
const UV_CFL_PRED: usize = 13;

const RESTORE_NONE: u8 = 0;
const RESTORE_WIENER: u8 = 1;
const RESTORE_SGRPROJ: u8 = 2;

const CFL_SIGN_ZERO: u32 = 0;

const OBU_SEQUENCE_HEADER: u32 = 1;
const OBU_TEMPORAL_DELIMITER: u32 = 2;
const OBU_FRAME_HEADER: u32 = 3;
const OBU_TILE_GROUP: u32 = 4;
const OBU_METADATA: u32 = 5;
const OBU_FRAME: u32 = 6;
const OBU_REDUNDANT_FRAME_HEADER: u32 = 7;
const OBU_PADDING: u32 = 15;

const CP_BT_709: u32 = 1;
const CP_UNSPECIFIED: u32 = 2;
const TC_UNSPECIFIED: u32 = 2;
const TC_SRGB: u32 = 13;
const MC_IDENTITY: u32 = 0;
const MC_UNSPECIFIED: u32 = 2;

#[inline]
fn floor_log2(x: u32) -> u32 {
    31 - x.leading_zeros()
}

#[inline]
fn ceil_log2(x: u32) -> u32 {
    if x < 2 {
        0
    } else {
        32 - (x - 1).leading_zeros()
    }
}

#[inline]
fn block_width(b: usize) -> usize {
    4 * NUM_4X4_BLOCKS_WIDE[b]
}

#[inline]
fn block_height(b: usize) -> usize {
    4 * NUM_4X4_BLOCKS_HIGH[b]
}

#[inline]
fn clip3(lo: i32, hi: i32, x: i32) -> i32 {
    x.clamp(lo, hi)
}

#[inline]
fn round2(x: i32, n: u32) -> i32 {
    if n == 0 { x } else { (x + (1 << (n - 1))) >> n }
}

#[inline]
fn tile_log2(blk_size: u32, target: u32) -> u32 {
    let mut k = 0;
    while (blk_size << k) < target {
        k += 1;
    }
    k
}

#[inline]
fn count_units_in_frame(unit_size: usize, frame_size: usize) -> usize {
    ((frame_size + (unit_size >> 1)) / unit_size).max(1)
}

#[inline]
fn inverse_recenter(r: i32, v: i32) -> i32 {
    if v > 2 * r {
        v
    } else if v & 1 != 0 {
        r - ((v + 1) >> 1)
    } else {
        r + (v >> 1)
    }
}

fn neg_deinterleave(diff: i32, r: i32, max: i32) -> i32 {
    if r == 0 {
        return diff;
    }
    if r >= max - 1 {
        return max - diff - 1;
    }
    if 2 * r < max {
        if diff <= 2 * r {
            if diff & 1 != 0 {
                return r + ((diff + 1) >> 1);
            } else {
                return r - (diff >> 1);
            }
        }
        diff
    } else {
        if diff <= 2 * (max - r - 1) {
            if diff & 1 != 0 {
                return r + ((diff + 1) >> 1);
            } else {
                return r - (diff >> 1);
            }
        }
        max - (diff + 1)
    }
}

// ============================================================================
// Header BitReader (AV1 §4.10, §8.1)
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn bit(&mut self) -> Result<u32, &'static str> {
        let byte = self.pos >> 3;
        if byte >= self.data.len() {
            return Err("header past end of OBU");
        }
        let b = (self.data[byte] >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(b as u32)
    }

    fn f(&mut self, n: u32) -> Result<u32, &'static str> {
        let mut x: u64 = 0;
        for _ in 0..n {
            x = (x << 1) | self.bit()? as u64;
        }
        Ok(x as u32)
    }

    fn flag(&mut self) -> Result<bool, &'static str> {
        Ok(self.bit()? != 0)
    }

    fn su(&mut self, n: u32) -> Result<i32, &'static str> {
        let v = self.f(n)? as i64;
        let sign = 1i64 << (n - 1);
        Ok(if v & sign != 0 { v - 2 * sign } else { v } as i32)
    }

    fn ns(&mut self, n: u32) -> Result<u32, &'static str> {
        if n <= 1 {
            return Ok(0);
        }
        let w = floor_log2(n) + 1;
        let m = (1u32 << w) - n;
        let v = self.f(w - 1)?;
        if v < m {
            return Ok(v);
        }
        let extra = self.f(1)?;
        Ok((v << 1) - m + extra)
    }

    fn uvlc(&mut self) -> Result<u32, &'static str> {
        let mut lz = 0u32;
        loop {
            if self.bit()? != 0 {
                break;
            }
            lz += 1;
            if lz > 40 {
                return Err("uvlc too long");
            }
        }
        if lz >= 32 {
            return Ok(u32::MAX);
        }
        let v = self.f(lz)? as u64;
        Ok((v + (1u64 << lz) - 1) as u32)
    }

    fn leb128(&mut self) -> Result<u64, &'static str> {
        let mut value = 0u64;
        for i in 0..8 {
            let b = self.f(8)? as u64;
            value |= (b & 0x7f) << (i * 7);
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("leb128 > 8 bytes")
    }

    fn byte_align(&mut self) -> Result<(), &'static str> {
        while self.pos & 7 != 0 {
            if self.bit()? != 0 {
                return Err("non-zero byte_alignment bit");
            }
        }
        Ok(())
    }
}

// ============================================================================
// Multi-symbol arithmetic decoder (AV1 §8.2) + trailing_ok()
// ============================================================================

struct SymbolDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    dif: u64,
    cnt: i32,
    range: u32,
    disable_update: bool,
}

impl<'a> SymbolDecoder<'a> {
    fn new(data: &'a [u8], disable_update: bool) -> Self {
        let mut d = Self {
            data,
            pos: 0,
            dif: 0,
            cnt: -15,
            range: 1 << 15,
            disable_update,
        };
        d.refill();
        d
    }

    #[inline(always)]
    fn consumed(&self) -> i64 {
        8 * self.pos as i64 - self.cnt as i64
    }

    #[inline(always)]
    fn ran_out(&self) -> bool {
        let bits = 8 * self.data.len() as i64;
        bits - self.consumed() < -15
    }

    #[inline(always)]
    fn refill(&mut self) {
        if let Some(b) = self.data.get(self.pos..self.pos + 8) {
            let w = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let bytes = (48 - self.cnt) >> 3;
            self.dif |= !w >> (16 + self.cnt);
            self.pos += bytes as usize;
            self.cnt += 8 * bytes;
        } else {
            self.refill_bytes();
        }
    }

    #[cold]
    #[inline(never)]
    fn refill_bytes(&mut self) {
        while self.cnt <= 40 {
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            self.dif |= ((b ^ 0xFF) as u64) << (40 - self.cnt);
            self.pos += 1;
            self.cnt += 8;
        }
    }

    #[inline(always)]
    fn renormalize(&mut self) {
        let bits = self.range.leading_zeros() - 16;
        self.range <<= bits;
        self.dif <<= bits;
        self.cnt -= bits as i32;
        if self.cnt < 0 {
            self.refill();
        }
    }

    #[inline(always)]
    fn read_symbol(&mut self, cdf: &mut [u16]) -> usize {
        let n = cdf.len() - 1;
        let value = (self.dif >> 48) as u32;
        let r = self.range >> 8;
        let mut cur = self.range;
        let mut symbol = 0usize;
        let mut prev;
        loop {
            prev = cur;
            let f = (1u32 << 15) - cdf[symbol] as u32;
            cur = (r * (f >> EC_PROB_SHIFT)) >> (7 - EC_PROB_SHIFT);
            cur += EC_MIN_PROB * (n - symbol - 1) as u32;
            if value >= cur {
                break;
            }
            symbol += 1;
        }
        self.range = prev - cur;
        self.dif -= (cur as u64) << 48;
        self.renormalize();
        if !self.disable_update {
            update_cdf(cdf, symbol);
        }
        symbol
    }

    #[inline(always)]
    fn read_bool(&mut self) -> u32 {
        let mut cdf = [1u16 << 14, 1 << 15, 0];
        let prev_dis = self.disable_update;
        self.disable_update = true;
        let v = self.read_symbol(&mut cdf) as u32;
        self.disable_update = prev_dis;
        v
    }

    #[inline]
    fn read_literal(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.read_bool();
        }
        v
    }

    #[inline]
    fn read_ns(&mut self, n: u32) -> u32 {
        if n <= 1 {
            return 0;
        }
        let w = floor_log2(n) + 1;
        let m = (1u32 << w) - n;
        let v = self.read_literal(w - 1);
        if v < m {
            v
        } else {
            (v << 1) - m + self.read_literal(1)
        }
    }

    /// Exact `exit_symbol()` padding check (AV1 §8.2.4): trailing 1 bit at the end of
    /// decoded symbols followed strictly by 0 bits to the end of the tile buffer.
    fn trailing_ok(&self) -> bool {
        let bits = 8 * self.data.len() as i64;
        let consumed = self.consumed();
        let pos = consumed.min(bits);
        let max_bits = bits - consumed;
        let trailing = pos - (max_bits + 15).min(15);
        let end = pos + max_bits.max(0);
        if trailing < 0 || trailing >= bits || end > bits {
            return false;
        }
        let bit = |p: i64| (self.data[(p >> 3) as usize] >> (7 - (p & 7))) & 1;
        if bit(trailing) != 1 {
            return false;
        }
        ((trailing + 1)..end).all(|p| bit(p) == 0)
    }
}

#[inline(always)]
fn update_cdf(cdf: &mut [u16], symbol: usize) {
    let n = cdf.len() - 1;
    let cnt = cdf[n];
    let rate = 3 + (cnt > 15) as u32 + (cnt > 31) as u32 + floor_log2(n as u32).min(2);
    let (below, from) = cdf[..n - 1].split_at_mut(symbol.min(n - 1));
    for c in below {
        *c -= *c >> rate;
    }
    for c in from {
        *c += ((1u32 << 15) - *c as u32) as u16 >> rate;
    }
    cdf[n] = cnt + (cnt < 32) as u16;
}

// ============================================================================
// OBU / Sequence Header / Frame Header (KEY_FRAME / INTRA_ONLY_FRAME)
// ============================================================================

struct Obu<'a> {
    obu_type: u32,
    temporal_id: u32,
    spatial_id: u32,
    payload: &'a [u8],
}

fn read_obu(data: &[u8]) -> Result<(Obu<'_>, usize), &'static str> {
    let mut r = BitReader::new(data);
    if r.f(1)? != 0 {
        return Err("obu_forbidden_bit set");
    }
    let obu_type = r.f(4)?;
    let ext = r.flag()?;
    let has_size = r.flag()?;
    let _reserved = r.f(1)?;
    let (mut temporal_id, mut spatial_id) = (0, 0);
    if ext {
        temporal_id = r.f(3)?;
        spatial_id = r.f(2)?;
        let _ = r.f(3)?;
    }
    let size = if has_size {
        Some(r.leb128()? as usize)
    } else {
        None
    };
    let start = r.position() / 8;
    let size = size.unwrap_or_else(|| data.len().saturating_sub(start));
    let end = start.checked_add(size).ok_or("obu_size overflow")?;
    if end > data.len() {
        return Err("obu_size past end of sample");
    }
    Ok((
        Obu {
            obu_type,
            temporal_id,
            spatial_id,
            payload: &data[start..end],
        },
        end,
    ))
}

#[derive(Clone)]
struct SeqHeader {
    reduced_still_picture_header: bool,
    decoder_model_info_present: bool,
    equal_picture_interval: bool,
    buffer_removal_time_length_minus_1: u32,
    frame_presentation_time_length_minus_1: u32,
    operating_points_cnt_minus_1: usize,
    operating_point_idc: Vec<u32>,
    decoder_model_present_for_this_op: Vec<bool>,
    frame_width_bits: u32,
    frame_height_bits: u32,
    max_frame_width: u32,
    max_frame_height: u32,
    frame_id_numbers_present: bool,
    delta_frame_id_length_minus_2: u32,
    additional_frame_id_length_minus_1: u32,
    use_128x128_superblock: bool,
    enable_filter_intra: bool,
    enable_order_hint: bool,
    seq_force_screen_content_tools: u32,
    seq_force_integer_mv: u32,
    order_hint_bits: u32,
    enable_superres: bool,
    enable_cdef: bool,
    enable_restoration: bool,
    bit_depth: u32,
    mono_chrome: bool,
    num_planes: usize,
    subsampling_x: usize,
    subsampling_y: usize,
    separate_uv_delta_q: bool,
    film_grain_params_present: bool,
}

fn parse_seq_header(data: &[u8]) -> Result<SeqHeader, &'static str> {
    let mut r = BitReader::new(data);
    let seq_profile = r.f(3)?;
    if seq_profile > 2 {
        return Err("seq_profile > 2");
    }
    let _still_picture = r.flag()?;
    let reduced = r.flag()?;
    let mut decoder_model_info_present = false;
    let mut equal_picture_interval = false;
    let mut buffer_delay_length_minus_1 = 0u32;
    let mut buffer_removal_time_length_minus_1 = 0u32;
    let mut frame_presentation_time_length_minus_1 = 0u32;
    let mut operating_points_cnt_minus_1 = 0usize;
    let mut operating_point_idc = vec![0u32];
    let mut decoder_model_present_for_this_op = vec![false];
    if reduced {
        let _lvl = r.f(5)?;
    } else {
        let timing_info_present = r.flag()?;
        if timing_info_present {
            let _ = r.f(32)?;
            let _ = r.f(32)?;
            equal_picture_interval = r.flag()?;
            if equal_picture_interval {
                let _ = r.uvlc()?;
            }
            decoder_model_info_present = r.flag()?;
            if decoder_model_info_present {
                buffer_delay_length_minus_1 = r.f(5)?;
                let _ = r.f(32)?;
                buffer_removal_time_length_minus_1 = r.f(5)?;
                frame_presentation_time_length_minus_1 = r.f(5)?;
            }
        }
        let initial_display_delay_present = r.flag()?;
        operating_points_cnt_minus_1 = r.f(5)? as usize;
        operating_point_idc.clear();
        decoder_model_present_for_this_op.clear();
        for _ in 0..=operating_points_cnt_minus_1 {
            operating_point_idc.push(r.f(12)?);
            let lvl = r.f(5)?;
            if lvl > 7 {
                let _ = r.f(1)?;
            }
            let mut present = false;
            if decoder_model_info_present {
                present = r.flag()?;
                if present {
                    let n = buffer_delay_length_minus_1 + 1;
                    let _ = r.f(n)?;
                    let _ = r.f(n)?;
                    let _ = r.f(1)?;
                }
            }
            decoder_model_present_for_this_op.push(present);
            if initial_display_delay_present && r.flag()? {
                let _ = r.f(4)?;
            }
        }
    }
    let frame_width_bits = r.f(4)? + 1;
    let frame_height_bits = r.f(4)? + 1;
    let max_frame_width = r.f(frame_width_bits)? + 1;
    let max_frame_height = r.f(frame_height_bits)? + 1;
    if max_frame_width > 16384 || max_frame_height > 16384 {
        return Err("max frame size out of range");
    }
    let frame_id_numbers_present = if reduced { false } else { r.flag()? };
    let (mut delta_fid_m2, mut add_fid_m1) = (0, 0);
    if frame_id_numbers_present {
        delta_fid_m2 = r.f(4)?;
        add_fid_m1 = r.f(3)?;
    }
    let use_128x128_superblock = r.flag()?;
    let enable_filter_intra = r.flag()?;
    let _enable_intra_edge_filter = r.flag()?;
    let mut enable_order_hint = false;
    let mut seq_force_screen_content_tools = SELECT_SCREEN_CONTENT_TOOLS;
    let mut seq_force_integer_mv = SELECT_INTEGER_MV;
    let mut order_hint_bits = 0u32;
    if !reduced {
        let _ = r.f(4)?; // interintra, masked, warped, dual
        enable_order_hint = r.flag()?;
        if enable_order_hint {
            let _ = r.f(2)?; // jnt_comp, ref_frame_mvs
        }
        let seq_choose_sct = r.flag()?;
        seq_force_screen_content_tools = if seq_choose_sct {
            SELECT_SCREEN_CONTENT_TOOLS
        } else {
            r.f(1)?
        };
        if seq_force_screen_content_tools > 0 {
            let seq_choose_imv = r.flag()?;
            seq_force_integer_mv = if seq_choose_imv {
                SELECT_INTEGER_MV
            } else {
                r.f(1)?
            };
        }
        if enable_order_hint {
            order_hint_bits = r.f(3)? + 1;
        }
    }
    let enable_superres = r.flag()?;
    let enable_cdef = r.flag()?;
    let enable_restoration = r.flag()?;

    // color_config()
    let high_bd = r.flag()?;
    let bit_depth = if seq_profile == 2 && high_bd {
        if r.flag()? { 12 } else { 10 }
    } else if high_bd {
        10
    } else {
        8
    };
    let mono_chrome = if seq_profile == 1 { false } else { r.flag()? };
    let color_desc = r.flag()?;
    let (cp, tc, mc) = if color_desc {
        (r.f(8)?, r.f(8)?, r.f(8)?)
    } else {
        (CP_UNSPECIFIED, TC_UNSPECIFIED, MC_UNSPECIFIED)
    };
    let mut subsampling_x = 1usize;
    let mut subsampling_y = 1usize;
    let mut separate_uv_delta_q = false;
    if mono_chrome {
        let _range = r.flag()?;
    } else if cp == CP_BT_709 && tc == TC_SRGB && mc == MC_IDENTITY {
        subsampling_x = 0;
        subsampling_y = 0;
        separate_uv_delta_q = r.flag()?;
    } else {
        let _range = r.flag()?;
        if seq_profile == 0 {
            subsampling_x = 1;
            subsampling_y = 1;
        } else if seq_profile == 1 {
            subsampling_x = 0;
            subsampling_y = 0;
        } else if bit_depth == 12 {
            subsampling_x = r.f(1)? as usize;
            subsampling_y = if subsampling_x != 0 {
                r.f(1)? as usize
            } else {
                0
            };
        } else {
            subsampling_x = 1;
            subsampling_y = 0;
        }
        if subsampling_x != 0 && subsampling_y != 0 {
            let _csp = r.f(2)?;
        }
        separate_uv_delta_q = r.flag()?;
    }
    let film_grain_params_present = r.flag()?;

    Ok(SeqHeader {
        reduced_still_picture_header: reduced,
        decoder_model_info_present,
        equal_picture_interval,
        buffer_removal_time_length_minus_1,
        frame_presentation_time_length_minus_1,
        operating_points_cnt_minus_1,
        operating_point_idc,
        decoder_model_present_for_this_op,
        frame_width_bits,
        frame_height_bits,
        max_frame_width,
        max_frame_height,
        frame_id_numbers_present,
        delta_frame_id_length_minus_2: delta_fid_m2,
        additional_frame_id_length_minus_1: add_fid_m1,
        use_128x128_superblock,
        enable_filter_intra,
        enable_order_hint,
        seq_force_screen_content_tools,
        seq_force_integer_mv,
        order_hint_bits,
        enable_superres,
        enable_cdef,
        enable_restoration,
        bit_depth,
        mono_chrome,
        num_planes: if mono_chrome { 1 } else { 3 },
        subsampling_x,
        subsampling_y,
        separate_uv_delta_q,
        film_grain_params_present,
    })
}

#[derive(Clone, Default)]
struct TileInfo {
    cols: usize,
    rows: usize,
    cols_log2: u32,
    rows_log2: u32,
    mi_col_starts: Vec<usize>,
    mi_row_starts: Vec<usize>,
    tile_size_bytes: u32,
}

#[derive(Clone)]
struct FrameHeader {
    disable_cdf_update: bool,
    allow_screen_content_tools: bool,
    frame_height: u32,
    upscaled_width: u32,
    use_superres: bool,
    superres_denom: u32,
    mi_cols: usize,
    mi_rows: usize,
    tile_info: TileInfo,
    base_q_idx: u32,
    segmentation_enabled: bool,
    feature_enabled: [[bool; 8]; 8],
    feature_data: [[i32; 8]; 8],
    seg_id_pre_skip: bool,
    last_active_seg_id: usize,
    delta_q_present: bool,
    delta_lf_present: bool,
    delta_lf_multi: bool,
    coded_lossless: bool,
    lossless_array: [bool; 8],
    cdef_bits: u32,
    frame_restoration_type: [u8; 3],
    loop_restoration_size: [usize; 3],
    tx_mode: u32,
    reduced_tx_set: bool,
}

impl FrameHeader {
    fn get_qindex_header(&self, seg: usize) -> u32 {
        if self.segmentation_enabled && self.feature_enabled[seg][SEG_LVL_ALT_Q] {
            clip3(
                0,
                255,
                self.base_q_idx as i32 + self.feature_data[seg][SEG_LVL_ALT_Q],
            ) as u32
        } else {
            self.base_q_idx
        }
    }
}

enum HeaderOutcome {
    Ok(Box<FrameHeader>),
    Invalid(&'static str),
    Unsupported(&'static str),
}

fn parse_frame_header(
    r: &mut BitReader,
    seq: &SeqHeader,
    temporal_id: u32,
    spatial_id: u32,
) -> HeaderOutcome {
    match parse_frame_header_inner(r, seq, temporal_id, spatial_id) {
        Ok(h) => h,
        Err(reason) => HeaderOutcome::Invalid(reason),
    }
}

fn parse_frame_header_inner(
    r: &mut BitReader,
    seq: &SeqHeader,
    temporal_id: u32,
    spatial_id: u32,
) -> Result<HeaderOutcome, &'static str> {
    let id_len = if seq.frame_id_numbers_present {
        seq.additional_frame_id_length_minus_1 + seq.delta_frame_id_length_minus_2 + 3
    } else {
        0
    };
    let all_frames = (1u32 << NUM_REF_FRAMES) - 1;

    let (frame_type, show_frame, error_resilient_mode);
    if seq.reduced_still_picture_header {
        frame_type = KEY_FRAME;
        show_frame = true;
        error_resilient_mode = true;
    } else {
        if r.flag()? {
            // show_existing_frame is impossible on a standalone keyframe (no prior ref slots).
            return Ok(HeaderOutcome::Invalid("show_existing_frame in keyframe"));
        }
        frame_type = r.f(2)?;
        let frame_is_intra = frame_type == KEY_FRAME || frame_type == INTRA_ONLY_FRAME;
        if !frame_is_intra {
            // Standalone keyframe cannot reference empty slots.
            return Ok(HeaderOutcome::Invalid("non-intra frame_type in keyframe"));
        }
        show_frame = r.flag()?;
        if show_frame && seq.decoder_model_info_present && !seq.equal_picture_interval {
            let _ = r.f(seq.frame_presentation_time_length_minus_1 + 1)?;
        }
        if !show_frame {
            let _showable = r.flag()?;
        }
        error_resilient_mode =
            if frame_type == SWITCH_FRAME || (frame_type == KEY_FRAME && show_frame) {
                true
            } else {
                r.flag()?
            };
    }

    let disable_cdf_update = r.flag()?;
    let allow_screen_content_tools =
        if seq.seq_force_screen_content_tools == SELECT_SCREEN_CONTENT_TOOLS {
            r.flag()?
        } else {
            seq.seq_force_screen_content_tools != 0
        };
    if allow_screen_content_tools && seq.seq_force_integer_mv == SELECT_INTEGER_MV {
        let _ = r.flag()?;
    }
    if seq.frame_id_numbers_present {
        let _ = r.f(id_len)?;
    }
    let frame_size_override_flag = if seq.reduced_still_picture_header {
        false
    } else {
        r.flag()?
    };
    let _order_hint = r.f(seq.order_hint_bits)?;
    // frame_is_intra -> primary_ref_frame = PRIMARY_REF_NONE (not coded)

    if seq.decoder_model_info_present && r.flag()? {
        for op in 0..=seq.operating_points_cnt_minus_1 {
            if seq.decoder_model_present_for_this_op[op] {
                let idc = seq.operating_point_idc[op];
                let in_t = (idc >> temporal_id) & 1;
                let in_s = (idc >> (spatial_id + 8)) & 1;
                if idc == 0 || (in_t != 0 && in_s != 0) {
                    let _ = r.f(seq.buffer_removal_time_length_minus_1 + 1)?;
                }
            }
        }
    }

    let refresh_frame_flags = if frame_type == KEY_FRAME && show_frame {
        all_frames
    } else {
        r.f(8)?
    };
    if refresh_frame_flags != all_frames && error_resilient_mode && seq.enable_order_hint {
        for _ in 0..NUM_REF_FRAMES {
            let _ = r.f(seq.order_hint_bits)?;
        }
    }

    // frame_size() + superres_params()
    let (mut frame_width, frame_height) = if frame_size_override_flag {
        (
            r.f(seq.frame_width_bits)? + 1,
            r.f(seq.frame_height_bits)? + 1,
        )
    } else {
        (seq.max_frame_width, seq.max_frame_height)
    };
    let use_superres = if seq.enable_superres {
        r.flag()?
    } else {
        false
    };
    let superres_denom = if use_superres {
        r.f(SUPERRES_DENOM_BITS)? + SUPERRES_DENOM_MIN
    } else {
        SUPERRES_NUM
    };
    let upscaled_width = frame_width;
    frame_width = (upscaled_width * SUPERRES_NUM + superres_denom / 2) / superres_denom;
    let mi_cols = 2 * ((frame_width as usize + 7) >> 3);
    let mi_rows = 2 * ((frame_height as usize + 7) >> 3);

    // render_size()
    if r.flag()? {
        let _ = r.f(16)?;
        let _ = r.f(16)?;
    }

    if allow_screen_content_tools && upscaled_width == frame_width && r.flag()? {
        // allow_intrabc = true (screen content IBC): delegate to ffmpeg fallback.
        return Ok(HeaderOutcome::Unsupported("AV1 allow_intrabc"));
    }

    if !seq.reduced_still_picture_header && !disable_cdf_update {
        let _disable_frame_end_update_cdf = r.flag()?;
    }

    // tile_info()
    let sb128 = seq.use_128x128_superblock;
    let sb_shift = if sb128 { 5u32 } else { 4u32 };
    let sb_size = sb_shift + 2;
    let sb_cols = ((mi_cols as u32) + (1 << sb_shift) - 1) >> sb_shift;
    let sb_rows = ((mi_rows as u32) + (1 << sb_shift) - 1) >> sb_shift;
    let max_tile_width_sb = MAX_TILE_WIDTH >> sb_size;
    let mut max_tile_area_sb = MAX_TILE_AREA >> (2 * sb_size);
    let min_log2_tile_cols = tile_log2(max_tile_width_sb, sb_cols);
    let max_log2_tile_cols = tile_log2(1, sb_cols.min(MAX_TILE_COLS));
    let max_log2_tile_rows = tile_log2(1, sb_rows.min(MAX_TILE_ROWS));
    let min_log2_tiles = min_log2_tile_cols.max(tile_log2(max_tile_area_sb, sb_rows * sb_cols));
    let mut ti = TileInfo::default();
    if r.flag()? {
        ti.cols_log2 = min_log2_tile_cols;
        while ti.cols_log2 < max_log2_tile_cols && r.flag()? {
            ti.cols_log2 += 1;
        }
        let tw = (sb_cols + (1 << ti.cols_log2) - 1) >> ti.cols_log2;
        let mut s = 0;
        while s < sb_cols {
            ti.mi_col_starts.push((s << sb_shift) as usize);
            s += tw;
        }
        ti.mi_col_starts.push(mi_cols);
        ti.cols = ti.mi_col_starts.len() - 1;

        let min_log2_rows = min_log2_tiles.saturating_sub(ti.cols_log2);
        ti.rows_log2 = min_log2_rows;
        while ti.rows_log2 < max_log2_tile_rows && r.flag()? {
            ti.rows_log2 += 1;
        }
        let th = (sb_rows + (1 << ti.rows_log2) - 1) >> ti.rows_log2;
        let mut s = 0;
        while s < sb_rows {
            ti.mi_row_starts.push((s << sb_shift) as usize);
            s += th;
        }
        ti.mi_row_starts.push(mi_rows);
        ti.rows = ti.mi_row_starts.len() - 1;
    } else {
        let mut widest = 0u32;
        let mut s = 0;
        while s < sb_cols {
            ti.mi_col_starts.push((s << sb_shift) as usize);
            let max_w = (sb_cols - s).min(max_tile_width_sb);
            let sz = r.ns(max_w)? + 1;
            widest = widest.max(sz);
            s += sz;
        }
        ti.mi_col_starts.push(mi_cols);
        ti.cols = ti.mi_col_starts.len() - 1;
        ti.cols_log2 = tile_log2(1, ti.cols as u32);
        if min_log2_tiles > 0 {
            max_tile_area_sb = (sb_rows * sb_cols) >> (min_log2_tiles + 1);
        } else {
            max_tile_area_sb = sb_rows * sb_cols;
        }
        let max_tile_h = (max_tile_area_sb / widest.max(1)).max(1);
        let mut s = 0;
        while s < sb_rows {
            ti.mi_row_starts.push((s << sb_shift) as usize);
            let max_h = (sb_rows - s).min(max_tile_h);
            let sz = r.ns(max_h)? + 1;
            s += sz;
        }
        ti.mi_row_starts.push(mi_rows);
        ti.rows = ti.mi_row_starts.len() - 1;
        ti.rows_log2 = tile_log2(1, ti.rows as u32);
    }
    if ti.cols_log2 > 0 || ti.rows_log2 > 0 {
        let ctx_id = r.f(ti.rows_log2 + ti.cols_log2)? as usize;
        if ctx_id >= ti.cols * ti.rows {
            return Ok(HeaderOutcome::Invalid(
                "context_update_tile_id out of range",
            ));
        }
        ti.tile_size_bytes = r.f(2)? + 1;
    } else {
        ti.tile_size_bytes = 4;
    }

    // quantization_params()
    let base_q_idx = r.f(8)?;
    let read_dq = |r: &mut BitReader| -> Result<i32, &'static str> {
        if r.flag()? { r.su(7) } else { Ok(0) }
    };
    let delta_q_y_dc = read_dq(r)?;
    let (delta_q_u_dc, delta_q_u_ac, delta_q_v_dc, delta_q_v_ac) = if seq.num_planes > 1 {
        let diff_uv = if seq.separate_uv_delta_q {
            r.flag()?
        } else {
            false
        };
        let udc = read_dq(r)?;
        let uac = read_dq(r)?;
        if diff_uv {
            (udc, uac, read_dq(r)?, read_dq(r)?)
        } else {
            (udc, uac, udc, uac)
        }
    } else {
        (0, 0, 0, 0)
    };
    if r.flag()? {
        let _ = r.f(4)?;
        let _ = r.f(4)?;
        if seq.separate_uv_delta_q {
            let _ = r.f(4)?;
        }
    }

    // segmentation_params() (primary_ref_frame == PRIMARY_REF_NONE for intra frames)
    let segmentation_enabled = r.flag()?;
    let mut feature_enabled = [[false; 8]; 8];
    let mut feature_data = [[0i32; 8]; 8];
    if segmentation_enabled {
        for i in 0..MAX_SEGMENTS {
            for j in 0..SEG_LVL_MAX {
                let en = r.flag()?;
                feature_enabled[i][j] = en;
                if en {
                    let bits = SEGMENTATION_FEATURE_BITS[j] as u32;
                    let limit = SEGMENTATION_FEATURE_MAX[j];
                    let v = if SEGMENTATION_FEATURE_SIGNED[j] == 1 {
                        clip3(-limit, limit, r.su(1 + bits)?)
                    } else {
                        clip3(0, limit, r.f(bits)? as i32)
                    };
                    feature_data[i][j] = v;
                }
            }
        }
    }
    let mut seg_id_pre_skip = false;
    let mut last_active_seg_id = 0usize;
    for i in 0..MAX_SEGMENTS {
        for j in 0..SEG_LVL_MAX {
            if feature_enabled[i][j] {
                last_active_seg_id = i;
                if j >= SEG_LVL_REF_FRAME {
                    seg_id_pre_skip = true;
                }
            }
        }
    }

    // delta_q_params() + delta_lf_params()
    let delta_q_present = if base_q_idx > 0 { r.flag()? } else { false };
    if delta_q_present {
        let _ = r.f(2)?;
    }
    let mut delta_lf_present = false;
    let mut delta_lf_multi = false;
    if delta_q_present {
        delta_lf_present = r.flag()?;
        if delta_lf_present {
            let _ = r.f(2)?;
            delta_lf_multi = r.flag()?;
        }
    }

    let mut coded_lossless = true;
    let mut lossless_array = [false; 8];
    for seg in 0..MAX_SEGMENTS {
        let qidx = if segmentation_enabled && feature_enabled[seg][SEG_LVL_ALT_Q] {
            clip3(0, 255, base_q_idx as i32 + feature_data[seg][SEG_LVL_ALT_Q]) as u32
        } else {
            base_q_idx
        };
        let ll = qidx == 0
            && delta_q_y_dc == 0
            && delta_q_u_ac == 0
            && delta_q_u_dc == 0
            && delta_q_v_ac == 0
            && delta_q_v_dc == 0;
        lossless_array[seg] = ll;
        if !ll {
            coded_lossless = false;
        }
    }
    let all_lossless = coded_lossless && frame_width == upscaled_width;

    // loop_filter_params()
    if !coded_lossless {
        let lf0 = r.f(6)?;
        let lf1 = r.f(6)?;
        if seq.num_planes > 1 && (lf0 != 0 || lf1 != 0) {
            let _ = r.f(12)?;
        }
        let _sharpness = r.f(3)?;
        if r.flag()? && r.flag()? {
            for _ in 0..8 {
                if r.flag()? {
                    let _ = r.su(7)?;
                }
            }
            for _ in 0..2 {
                if r.flag()? {
                    let _ = r.su(7)?;
                }
            }
        }
    }

    // cdef_params()
    let mut cdef_bits = 0u32;
    if !coded_lossless && seq.enable_cdef {
        let _damping = r.f(2)?;
        cdef_bits = r.f(2)?;
        for _ in 0..(1usize << cdef_bits) {
            let _ = r.f(6)?;
            if seq.num_planes > 1 {
                let _ = r.f(6)?;
            }
        }
    }

    // lr_params()
    let mut frame_restoration_type = [RESTORE_NONE; 3];
    let mut loop_restoration_size = [0usize; 3];
    if !all_lossless && seq.enable_restoration {
        let mut uses_lr = false;
        let mut uses_chroma_lr = false;
        for i in 0..seq.num_planes {
            let t = REMAP_LR_TYPE[r.f(2)? as usize] as u8;
            frame_restoration_type[i] = t;
            if t != RESTORE_NONE {
                uses_lr = true;
                if i > 0 {
                    uses_chroma_lr = true;
                }
            }
        }
        if uses_lr {
            let mut lr_unit_shift = r.f(1)?;
            if seq.use_128x128_superblock {
                lr_unit_shift += 1;
            } else if lr_unit_shift != 0 {
                lr_unit_shift += r.f(1)?;
            }
            let s0 = RESTORATION_TILESIZE_MAX >> (2 - lr_unit_shift);
            let lr_uv_shift = if seq.subsampling_x != 0 && seq.subsampling_y != 0 && uses_chroma_lr
            {
                r.f(1)?
            } else {
                0
            };
            loop_restoration_size = [s0, s0 >> lr_uv_shift, s0 >> lr_uv_shift];
        }
    }

    // read_tx_mode()
    let tx_mode = if coded_lossless {
        ONLY_4X4
    } else if r.flag()? {
        TX_MODE_SELECT
    } else {
        TX_MODE_LARGEST
    };

    // frame_reference_mode(), skip_mode_params(), allow_warped_motion: all inferred false for intra
    let reduced_tx_set = r.flag()?;
    // global_motion_params(): no bits for intra frames

    // film_grain_params()
    if seq.film_grain_params_present && show_frame && r.flag()? {
        let _seed = r.f(16)?;
        // frame_type is intra -> update_grain = true
        let num_y = r.f(4)? as usize;
        if num_y > 14 {
            return Ok(HeaderOutcome::Invalid("film_grain num_y_points > 14"));
        }
        let mut prev_y = -1i32;
        for _ in 0..num_y {
            let v = r.f(8)? as i32;
            if v <= prev_y {
                return Ok(HeaderOutcome::Invalid("film_grain point_y not increasing"));
            }
            prev_y = v;
            let _ = r.f(8)?;
        }
        let chroma_from_luma = if seq.mono_chrome { false } else { r.flag()? };
        let (num_cb, num_cr) = if seq.mono_chrome
            || chroma_from_luma
            || (seq.subsampling_x == 1 && seq.subsampling_y == 1 && num_y == 0)
        {
            (0, 0)
        } else {
            let cb = r.f(4)? as usize;
            if cb > 10 {
                return Ok(HeaderOutcome::Invalid("film_grain num_cb_points > 10"));
            }
            let mut prev = -1i32;
            for _ in 0..cb {
                let v = r.f(8)? as i32;
                if v <= prev {
                    return Ok(HeaderOutcome::Invalid("film_grain point_cb not increasing"));
                }
                prev = v;
                let _ = r.f(8)?;
            }
            let cr = r.f(4)? as usize;
            if cr > 10 {
                return Ok(HeaderOutcome::Invalid("film_grain num_cr_points > 10"));
            }
            let mut prev = -1i32;
            for _ in 0..cr {
                let v = r.f(8)? as i32;
                if v <= prev {
                    return Ok(HeaderOutcome::Invalid("film_grain point_cr not increasing"));
                }
                prev = v;
                let _ = r.f(8)?;
            }
            (cb, cr)
        };
        let _scaling = r.f(2)?;
        let ar_lag = r.f(2)? as usize;
        let num_pos_luma = 2 * ar_lag * (ar_lag + 1);
        let num_pos_chroma = if num_y != 0 {
            for _ in 0..num_pos_luma {
                let _ = r.f(8)?;
            }
            num_pos_luma + 1
        } else {
            num_pos_luma
        };
        if chroma_from_luma || num_cb != 0 {
            for _ in 0..num_pos_chroma {
                let _ = r.f(8)?;
            }
        }
        if chroma_from_luma || num_cr != 0 {
            for _ in 0..num_pos_chroma {
                let _ = r.f(8)?;
            }
        }
        let _ = r.f(4)?; // ar_coeff_shift, grain_scale_shift
        if num_cb != 0 {
            let _ = r.f(25)?;
        }
        if num_cr != 0 {
            let _ = r.f(25)?;
        }
        let _ = r.f(2)?; // overlap, clip
    }

    Ok(HeaderOutcome::Ok(Box::new(FrameHeader {
        disable_cdf_update,
        allow_screen_content_tools,
        frame_height,
        upscaled_width,
        use_superres,
        superres_denom,
        mi_cols,
        mi_rows,
        tile_info: ti,
        base_q_idx,
        segmentation_enabled,
        feature_enabled,
        feature_data,
        seg_id_pre_skip,
        last_active_seg_id,
        delta_q_present,
        delta_lf_present,
        delta_lf_multi,
        coded_lossless,
        lossless_array,
        cdef_bits,
        frame_restoration_type,
        loop_restoration_size,
        tx_mode,
        reduced_tx_set,
    })))
}

// ============================================================================
// Intra-only CDF set + Tile syntax walker
// ============================================================================

struct IntraCdfs {
    kf_y_mode: [[[u16; 14]; 5]; 5],
    uv_mode_cfl_not_allowed: [[u16; 14]; 13],
    uv_mode_cfl_allowed: [[u16; 15]; 13],
    angle_delta: [[u16; 8]; 8],
    partition_w8: [[u16; 5]; 4],
    partition_w16: [[u16; 11]; 4],
    partition_w32: [[u16; 11]; 4],
    partition_w64: [[u16; 11]; 4],
    partition_w128: [[u16; 9]; 4],
    segment_id: [[u16; 9]; 3],
    tx_8x8: [[u16; 3]; 3],
    tx_16x16: [[u16; 4]; 3],
    tx_32x32: [[u16; 4]; 3],
    tx_64x64: [[u16; 4]; 3],
    filter_intra_mode: [u16; 6],
    filter_intra: [[u16; 3]; 22],
    skip: [[u16; 3]; 3],
    palette_y_mode: [[[u16; 3]; 3]; 7],
    palette_uv_mode: [[u16; 3]; 2],
    palette_y_size: [[u16; 8]; 7],
    palette_uv_size: [[u16; 8]; 7],
    palette_y_color: [[[u16; 9]; 5]; 7],
    palette_uv_color: [[[u16; 9]; 5]; 7],
    delta_q: [u16; 5],
    delta_lf: [u16; 5],
    delta_lf_multi: [[u16; 5]; 4],
    intra_tx_type_set1: [[[u16; 8]; 13]; 2],
    intra_tx_type_set2: [[[u16; 6]; 13]; 3],
    cfl_sign: [u16; 9],
    cfl_alpha: [[u16; 17]; 6],
    use_wiener: [u16; 3],
    use_sgrproj: [u16; 3],
    restoration_type: [u16; 4],
    txb_skip: [[[u16; 3]; 13]; 5],
    eob_pt_16: [[[u16; 6]; 2]; 2],
    eob_pt_32: [[[u16; 7]; 2]; 2],
    eob_pt_64: [[[u16; 8]; 2]; 2],
    eob_pt_128: [[[u16; 9]; 2]; 2],
    eob_pt_256: [[[u16; 10]; 2]; 2],
    eob_pt_512: [[u16; 11]; 2],
    eob_pt_1024: [[u16; 12]; 2],
    eob_extra: [[[[u16; 3]; 9]; 2]; 5],
    dc_sign: [[[u16; 3]; 3]; 2],
    coeff_base_eob: [[[[u16; 4]; 4]; 2]; 5],
    coeff_base: [[[[u16; 5]; 42]; 2]; 5],
    coeff_br: [[[[u16; 5]; 21]; 2]; 5],
}

fn palette_colors(luma: bool) -> [[[u16; 9]; 5]; 7] {
    let mut out = [[[0u16; 9]; 5]; 7];
    fn put<const N: usize>(dst: &mut [[u16; 9]; 5], src: &[[u16; N]; 5]) {
        for (d, s) in dst.iter_mut().zip(src) {
            d[..N].copy_from_slice(s);
        }
    }
    if luma {
        put(&mut out[0], &DEFAULT_PALETTE_SIZE_2_Y_COLOR_CDF);
        put(&mut out[1], &DEFAULT_PALETTE_SIZE_3_Y_COLOR_CDF);
        put(&mut out[2], &DEFAULT_PALETTE_SIZE_4_Y_COLOR_CDF);
        put(&mut out[3], &DEFAULT_PALETTE_SIZE_5_Y_COLOR_CDF);
        put(&mut out[4], &DEFAULT_PALETTE_SIZE_6_Y_COLOR_CDF);
        put(&mut out[5], &DEFAULT_PALETTE_SIZE_7_Y_COLOR_CDF);
        put(&mut out[6], &DEFAULT_PALETTE_SIZE_8_Y_COLOR_CDF);
    } else {
        put(&mut out[0], &DEFAULT_PALETTE_SIZE_2_UV_COLOR_CDF);
        put(&mut out[1], &DEFAULT_PALETTE_SIZE_3_UV_COLOR_CDF);
        put(&mut out[2], &DEFAULT_PALETTE_SIZE_4_UV_COLOR_CDF);
        put(&mut out[3], &DEFAULT_PALETTE_SIZE_5_UV_COLOR_CDF);
        put(&mut out[4], &DEFAULT_PALETTE_SIZE_6_UV_COLOR_CDF);
        put(&mut out[5], &DEFAULT_PALETTE_SIZE_7_UV_COLOR_CDF);
        put(&mut out[6], &DEFAULT_PALETTE_SIZE_8_UV_COLOR_CDF);
    }
    out
}

impl IntraCdfs {
    fn new(base_q_idx: u32) -> Box<Self> {
        let i = if base_q_idx <= 20 {
            0
        } else if base_q_idx <= 60 {
            1
        } else if base_q_idx <= 120 {
            2
        } else {
            3
        };
        Box::new(Self {
            kf_y_mode: DEFAULT_INTRA_FRAME_Y_MODE_CDF,
            uv_mode_cfl_not_allowed: DEFAULT_UV_MODE_CFL_NOT_ALLOWED_CDF,
            uv_mode_cfl_allowed: DEFAULT_UV_MODE_CFL_ALLOWED_CDF,
            angle_delta: DEFAULT_ANGLE_DELTA_CDF,
            partition_w8: DEFAULT_PARTITION_W8_CDF,
            partition_w16: DEFAULT_PARTITION_W16_CDF,
            partition_w32: DEFAULT_PARTITION_W32_CDF,
            partition_w64: DEFAULT_PARTITION_W64_CDF,
            partition_w128: DEFAULT_PARTITION_W128_CDF,
            segment_id: DEFAULT_SEGMENT_ID_CDF,
            tx_8x8: DEFAULT_TX_8X8_CDF,
            tx_16x16: DEFAULT_TX_16X16_CDF,
            tx_32x32: DEFAULT_TX_32X32_CDF,
            tx_64x64: DEFAULT_TX_64X64_CDF,
            filter_intra_mode: DEFAULT_FILTER_INTRA_MODE_CDF,
            filter_intra: DEFAULT_FILTER_INTRA_CDF,
            skip: DEFAULT_SKIP_CDF,
            palette_y_mode: DEFAULT_PALETTE_Y_MODE_CDF,
            palette_uv_mode: DEFAULT_PALETTE_UV_MODE_CDF,
            palette_y_size: DEFAULT_PALETTE_Y_SIZE_CDF,
            palette_uv_size: DEFAULT_PALETTE_UV_SIZE_CDF,
            palette_y_color: palette_colors(true),
            palette_uv_color: palette_colors(false),
            delta_q: DEFAULT_DELTA_Q_CDF,
            delta_lf: DEFAULT_DELTA_LF_CDF,
            delta_lf_multi: [DEFAULT_DELTA_LF_CDF; 4],
            intra_tx_type_set1: DEFAULT_INTRA_TX_TYPE_SET1_CDF,
            intra_tx_type_set2: DEFAULT_INTRA_TX_TYPE_SET2_CDF,
            cfl_sign: DEFAULT_CFL_SIGN_CDF,
            cfl_alpha: DEFAULT_CFL_ALPHA_CDF,
            use_wiener: DEFAULT_USE_WIENER_CDF,
            use_sgrproj: DEFAULT_USE_SGRPROJ_CDF,
            restoration_type: DEFAULT_RESTORATION_TYPE_CDF,
            txb_skip: DEFAULT_TXB_SKIP_CDF[i],
            eob_pt_16: DEFAULT_EOB_PT_16_CDF[i],
            eob_pt_32: DEFAULT_EOB_PT_32_CDF[i],
            eob_pt_64: DEFAULT_EOB_PT_64_CDF[i],
            eob_pt_128: DEFAULT_EOB_PT_128_CDF[i],
            eob_pt_256: DEFAULT_EOB_PT_256_CDF[i],
            eob_pt_512: DEFAULT_EOB_PT_512_CDF[i],
            eob_pt_1024: DEFAULT_EOB_PT_1024_CDF[i],
            eob_extra: DEFAULT_EOB_EXTRA_CDF[i],
            dc_sign: DEFAULT_DC_SIGN_CDF[i],
            coeff_base_eob: DEFAULT_COEFF_BASE_EOB_CDF[i],
            coeff_base: DEFAULT_COEFF_BASE_CDF[i],
            coeff_br: DEFAULT_COEFF_BR_CDF[i],
        })
    }
}

#[derive(Clone, Copy, Default)]
struct MiCell {
    mi_size: u8,
    skip: bool,
    y_mode: u8,
    tx_size: u8,
    segment_id: u8,
    palette_size: [u8; 2],
}

#[derive(Default)]
struct BlockState {
    mi_row: usize,
    mi_col: usize,
    mi_size: usize,
    has_chroma: bool,
    avail_u: bool,
    avail_l: bool,
    segment_id: usize,
    skip: bool,
    lossless: bool,
    y_mode: usize,
    uv_mode: usize,
    use_filter_intra: bool,
    filter_intra_mode: usize,
    palette_size_y: usize,
    palette_size_uv: usize,
    palette_colors_y: [u16; 8],
    palette_colors_u: [u16; 8],
    tx_size: usize,
}

struct TileSyntax<'a> {
    seq: &'a SeqHeader,
    hdr: &'a FrameHeader,
    sd: SymbolDecoder<'a>,
    cdf: Box<IntraCdfs>,
    mi_row_start: usize,
    mi_row_end: usize,
    mi_col_start: usize,
    mi_col_end: usize,
    tile_w: usize,
    tile_h: usize,
    mi: Vec<MiCell>,
    palette_cache_store: [Vec<[u16; 8]>; 2],
    cdef_coded: Vec<bool>,
    cdef_w: usize,
    lr_unit_rows: [usize; 3],
    lr_unit_cols: [usize; 3],
    ref_sgr_xqd: [[i32; 2]; 3],
    ref_lr_wiener: [[[i32; 3]; 2]; 3],
    read_deltas: bool,
    above_level_ctx: [Vec<u8>; 3],
    above_dc_ctx: [Vec<u8>; 3],
    left_level_ctx: [Vec<u8>; 3],
    left_dc_ctx: [Vec<u8>; 3],
    color_map: Box<[[u8; 64]; 64]>,
    quant: Box<[i32; 1024]>,
    b: BlockState,
}

impl<'a> TileSyntax<'a> {
    fn new(
        seq: &'a SeqHeader,
        hdr: &'a FrameHeader,
        data: &'a [u8],
        tile_row: usize,
        tile_col: usize,
    ) -> Self {
        let ti = &hdr.tile_info;
        let mi_row_start = ti.mi_row_starts[tile_row];
        let mi_row_end = ti.mi_row_starts[tile_row + 1];
        let mi_col_start = ti.mi_col_starts[tile_col];
        let mi_col_end = ti.mi_col_starts[tile_col + 1];
        let tile_w = (mi_col_end - mi_col_start) + 32;
        let tile_h = (mi_row_end - mi_row_start) + 32;
        let mi_len = tile_w * tile_h;
        let cdef_w = ((mi_col_end - mi_col_start) >> 4) + 3;
        let cdef_h = ((mi_row_end - mi_row_start) >> 4) + 3;
        let pal_len = if hdr.allow_screen_content_tools {
            mi_len
        } else {
            0
        };

        let mut lr_unit_rows = [0usize; 3];
        let mut lr_unit_cols = [0usize; 3];
        for plane in 0..seq.num_planes {
            if hdr.frame_restoration_type[plane] != RESTORE_NONE {
                let (sx, sy) = if plane == 0 {
                    (0, 0)
                } else {
                    (seq.subsampling_x as u32, seq.subsampling_y as u32)
                };
                let us = hdr.loop_restoration_size[plane];
                lr_unit_rows[plane] =
                    count_units_in_frame(us, round2(hdr.frame_height as i32, sy) as usize);
                lr_unit_cols[plane] =
                    count_units_in_frame(us, round2(hdr.upscaled_width as i32, sx) as usize);
            }
        }

        let cols = hdr.mi_cols + 64;
        let rows = hdr.mi_rows + 64;
        let mut ref_sgr_xqd = [[0i32; 2]; 3];
        let mut ref_lr_wiener = [[[0i32; 3]; 2]; 3];
        for plane in 0..seq.num_planes {
            for pass in 0..2 {
                ref_sgr_xqd[plane][pass] = SGRPROJ_XQD_MID[pass];
                ref_lr_wiener[plane][pass] = WIENER_TAPS_MID;
            }
        }

        Self {
            seq,
            hdr,
            sd: SymbolDecoder::new(data, hdr.disable_cdf_update),
            cdf: IntraCdfs::new(hdr.base_q_idx),
            mi_row_start,
            mi_row_end,
            mi_col_start,
            mi_col_end,
            tile_w,
            tile_h,
            mi: vec![MiCell::default(); mi_len],
            palette_cache_store: [vec![[0u16; 8]; pal_len], vec![[0u16; 8]; pal_len]],
            cdef_coded: vec![false; cdef_w * cdef_h],
            cdef_w,
            lr_unit_rows,
            lr_unit_cols,
            ref_sgr_xqd,
            ref_lr_wiener,
            read_deltas: false,
            above_level_ctx: [vec![0; cols], vec![0; cols], vec![0; cols]],
            above_dc_ctx: [vec![0; cols], vec![0; cols], vec![0; cols]],
            left_level_ctx: [vec![0; rows], vec![0; rows], vec![0; rows]],
            left_dc_ctx: [vec![0; rows], vec![0; rows], vec![0; rows]],
            color_map: Box::new([[0u8; 64]; 64]),
            quant: Box::new([0i32; 1024]),
            b: BlockState::default(),
        }
    }

    #[inline]
    fn mi_idx(&self, r: usize, c: usize) -> usize {
        (r - self.mi_row_start) * self.tile_w + (c - self.mi_col_start)
    }

    #[inline]
    fn mi(&self, r: usize, c: usize) -> &MiCell {
        &self.mi[self.mi_idx(r, c)]
    }

    #[inline]
    fn is_inside(&self, r: isize, c: isize) -> bool {
        c >= self.mi_col_start as isize
            && c < self.mi_col_end as isize
            && r >= self.mi_row_start as isize
            && r < self.mi_row_end as isize
    }

    #[inline]
    fn plane_ss(&self, plane: usize) -> (usize, usize) {
        if plane == 0 {
            (0, 0)
        } else {
            (self.seq.subsampling_x, self.seq.subsampling_y)
        }
    }

    #[inline]
    fn plane_residual_size(&self, subsize: usize, plane: usize) -> usize {
        let (sx, sy) = self.plane_ss(plane);
        SUBSAMPLED_SIZE[subsize][sx][sy]
    }

    fn decode_tile(&mut self) -> Result<(), &'static str> {
        let sb4 = if self.seq.use_128x128_superblock {
            32
        } else {
            16
        };
        let sb_size = if self.seq.use_128x128_superblock {
            BLOCK_128X128
        } else {
            BLOCK_64X64
        };
        let mut r = self.mi_row_start;
        while r < self.mi_row_end {
            for p in 0..3 {
                self.left_level_ctx[p].fill(0);
                self.left_dc_ctx[p].fill(0);
            }
            let mut c = self.mi_col_start;
            while c < self.mi_col_end {
                self.read_deltas = self.hdr.delta_q_present;
                self.clear_cdef(r, c);
                self.read_lr(r, c, sb4);
                self.decode_partition(r, c, sb_size)?;
                if self.sd.ran_out() {
                    return Err("tile data ran out");
                }
                c += sb4;
            }
            r += sb4;
        }
        if !self.sd.trailing_ok() {
            return Err("tile trailing padding mismatch");
        }
        Ok(())
    }

    fn clear_cdef(&mut self, r: usize, c: usize) {
        let cr = (r - self.mi_row_start) >> 4;
        let cc = (c - self.mi_col_start) >> 4;
        let w = self.cdef_w;
        self.cdef_coded[cr * w + cc] = false;
        if self.seq.use_128x128_superblock {
            self.cdef_coded[cr * w + cc + 1] = false;
            self.cdef_coded[(cr + 1) * w + cc] = false;
            self.cdef_coded[(cr + 1) * w + cc + 1] = false;
        }
    }

    fn read_lr(&mut self, r: usize, c: usize, sb4: usize) {
        for plane in 0..self.seq.num_planes {
            let frt = self.hdr.frame_restoration_type[plane];
            if frt == RESTORE_NONE {
                continue;
            }
            let (sub_x, sub_y) = self.plane_ss(plane);
            let unit_size = self.hdr.loop_restoration_size[plane];
            let row_start = (r * (MI_SIZE >> sub_y)).div_ceil(unit_size);
            let row_end =
                self.lr_unit_rows[plane].min(((r + sb4) * (MI_SIZE >> sub_y)).div_ceil(unit_size));
            let (num, den) = if self.hdr.use_superres {
                (
                    (MI_SIZE >> sub_x) * self.hdr.superres_denom as usize,
                    unit_size * SUPERRES_NUM as usize,
                )
            } else {
                (MI_SIZE >> sub_x, unit_size)
            };
            let col_start = (c * num).div_ceil(den);
            let col_end = self.lr_unit_cols[plane].min(((c + sb4) * num).div_ceil(den));
            for _ur in row_start..row_end {
                for _uc in col_start..col_end {
                    self.read_lr_unit(plane, frt);
                }
            }
        }
    }

    fn read_lr_unit(&mut self, plane: usize, frt: u8) {
        let rt = if frt == RESTORE_WIENER {
            if self.sd.read_symbol(&mut self.cdf.use_wiener) != 0 {
                RESTORE_WIENER
            } else {
                RESTORE_NONE
            }
        } else if frt == RESTORE_SGRPROJ {
            if self.sd.read_symbol(&mut self.cdf.use_sgrproj) != 0 {
                RESTORE_SGRPROJ
            } else {
                RESTORE_NONE
            }
        } else {
            self.sd.read_symbol(&mut self.cdf.restoration_type) as u8
        };
        if rt == RESTORE_WIENER {
            for pass in 0..2 {
                let first = if plane != 0 { 1 } else { 0 };
                for j in first..3 {
                    let v = self.decode_signed_subexp_with_ref(
                        WIENER_TAPS_MIN[j],
                        WIENER_TAPS_MAX[j] + 1,
                        WIENER_TAPS_K[j] as u32,
                        self.ref_lr_wiener[plane][pass][j],
                    );
                    self.ref_lr_wiener[plane][pass][j] = v;
                }
            }
        } else if rt == RESTORE_SGRPROJ {
            let set = self.sd.read_literal(SGRPROJ_PARAMS_BITS) as usize;
            for i in 0..2 {
                let radius = SGR_PARAMS[set][i * 2];
                let min = SGRPROJ_XQD_MIN[i];
                let max = SGRPROJ_XQD_MAX[i];
                let v = if radius != 0 {
                    self.decode_signed_subexp_with_ref(
                        min,
                        max + 1,
                        SGRPROJ_PRJ_SUBEXP_K,
                        self.ref_sgr_xqd[plane][i],
                    )
                } else if i == 1 {
                    clip3(
                        min,
                        max,
                        (1 << SGRPROJ_PRJ_BITS) - self.ref_sgr_xqd[plane][0],
                    )
                } else {
                    0
                };
                self.ref_sgr_xqd[plane][i] = v;
            }
        }
    }

    fn decode_signed_subexp_with_ref(&mut self, low: i32, high: i32, k: u32, r: i32) -> i32 {
        let mx = high - low;
        let rr = r - low;
        let v = self.decode_subexp(mx, k);
        let x = if (rr << 1) <= mx {
            inverse_recenter(rr, v)
        } else {
            mx - 1 - inverse_recenter(mx - 1 - rr, v)
        };
        x + low
    }

    fn decode_subexp(&mut self, num_syms: i32, k: u32) -> i32 {
        let mut i = 0u32;
        let mut mk = 0i32;
        loop {
            let b2 = if i != 0 { k + i - 1 } else { k };
            let a = 1i32 << b2;
            if num_syms <= mk + 3 * a {
                return self.sd.read_ns((num_syms - mk) as u32) as i32 + mk;
            } else if self.sd.read_literal(1) != 0 {
                i += 1;
                mk += a;
            } else {
                return self.sd.read_literal(b2) as i32 + mk;
            }
        }
    }

    fn partition_cdf(&mut self, bsl: usize, ctx: usize) -> &mut [u16] {
        match bsl {
            1 => &mut self.cdf.partition_w8[ctx],
            2 => &mut self.cdf.partition_w16[ctx],
            3 => &mut self.cdf.partition_w32[ctx],
            4 => &mut self.cdf.partition_w64[ctx],
            _ => &mut self.cdf.partition_w128[ctx],
        }
    }

    fn decode_partition(&mut self, r: usize, c: usize, b_size: usize) -> Result<(), &'static str> {
        if r >= self.hdr.mi_rows || c >= self.hdr.mi_cols {
            return Ok(());
        }
        let avail_u = self.is_inside(r as isize - 1, c as isize);
        let avail_l = self.is_inside(r as isize, c as isize - 1);
        let num4x4 = NUM_4X4_BLOCKS_WIDE[b_size];
        let h = num4x4 >> 1;
        let q = h >> 1;
        let has_rows = (r + h) < self.hdr.mi_rows;
        let has_cols = (c + h) < self.hdr.mi_cols;

        let partition = if b_size < BLOCK_8X8 {
            PARTITION_NONE
        } else if has_rows && has_cols {
            let bsl = MI_WIDTH_LOG2[b_size];
            let above = avail_u && MI_WIDTH_LOG2[self.mi(r - 1, c).mi_size as usize] < bsl;
            let left = avail_l && MI_HEIGHT_LOG2[self.mi(r, c - 1).mi_size as usize] < bsl;
            let ctx = left as usize * 2 + above as usize;
            let cdf = match bsl {
                1 => &mut self.cdf.partition_w8[ctx][..],
                2 => &mut self.cdf.partition_w16[ctx][..],
                3 => &mut self.cdf.partition_w32[ctx][..],
                4 => &mut self.cdf.partition_w64[ctx][..],
                _ => &mut self.cdf.partition_w128[ctx][..],
            };
            self.sd.read_symbol(cdf)
        } else if has_cols {
            let bsl = MI_WIDTH_LOG2[b_size];
            let above = avail_u && MI_WIDTH_LOG2[self.mi(r - 1, c).mi_size as usize] < bsl;
            let left = avail_l && MI_HEIGHT_LOG2[self.mi(r, c - 1).mi_size as usize] < bsl;
            let ctx = left as usize * 2 + above as usize;
            let pc = self.partition_cdf(bsl, ctx);
            let p = |i: usize| pc[i] as i32 - if i > 0 { pc[i - 1] as i32 } else { 0 };
            let mut psum = p(PARTITION_VERT)
                + p(PARTITION_SPLIT)
                + p(PARTITION_HORZ_A)
                + p(PARTITION_VERT_A)
                + p(PARTITION_VERT_B);
            if b_size != BLOCK_128X128 {
                psum += p(PARTITION_VERT_4);
            }
            let mut cdf = [((1 << 15) - psum) as u16, 1 << 15, 0];
            if self.sd.read_symbol(&mut cdf) != 0 {
                PARTITION_SPLIT
            } else {
                PARTITION_HORZ
            }
        } else if has_rows {
            let bsl = MI_WIDTH_LOG2[b_size];
            let above = avail_u && MI_WIDTH_LOG2[self.mi(r - 1, c).mi_size as usize] < bsl;
            let left = avail_l && MI_HEIGHT_LOG2[self.mi(r, c - 1).mi_size as usize] < bsl;
            let ctx = left as usize * 2 + above as usize;
            let pc = self.partition_cdf(bsl, ctx);
            let p = |i: usize| pc[i] as i32 - if i > 0 { pc[i - 1] as i32 } else { 0 };
            let mut psum = p(PARTITION_HORZ)
                + p(PARTITION_SPLIT)
                + p(PARTITION_HORZ_A)
                + p(PARTITION_HORZ_B)
                + p(PARTITION_VERT_A);
            if b_size != BLOCK_128X128 {
                psum += p(PARTITION_HORZ_4);
            }
            let mut cdf = [((1 << 15) - psum) as u16, 1 << 15, 0];
            if self.sd.read_symbol(&mut cdf) != 0 {
                PARTITION_SPLIT
            } else {
                PARTITION_VERT
            }
        } else {
            PARTITION_SPLIT
        };

        let sub_size = PARTITION_SUBSIZE[partition][b_size];
        let split_size = PARTITION_SUBSIZE[PARTITION_SPLIT][b_size];
        match partition {
            PARTITION_NONE => self.decode_block(r, c, sub_size)?,
            PARTITION_HORZ => {
                self.decode_block(r, c, sub_size)?;
                if has_rows {
                    self.decode_block(r + h, c, sub_size)?;
                }
            }
            PARTITION_VERT => {
                self.decode_block(r, c, sub_size)?;
                if has_cols {
                    self.decode_block(r, c + h, sub_size)?;
                }
            }
            PARTITION_SPLIT => {
                self.decode_partition(r, c, sub_size)?;
                self.decode_partition(r, c + h, sub_size)?;
                self.decode_partition(r + h, c, sub_size)?;
                self.decode_partition(r + h, c + h, sub_size)?;
            }
            PARTITION_HORZ_A => {
                self.decode_block(r, c, split_size)?;
                self.decode_block(r, c + h, split_size)?;
                self.decode_block(r + h, c, sub_size)?;
            }
            PARTITION_HORZ_B => {
                self.decode_block(r, c, sub_size)?;
                self.decode_block(r + h, c, split_size)?;
                self.decode_block(r + h, c + h, split_size)?;
            }
            PARTITION_VERT_A => {
                self.decode_block(r, c, split_size)?;
                self.decode_block(r + h, c, split_size)?;
                self.decode_block(r, c + h, sub_size)?;
            }
            PARTITION_VERT_B => {
                self.decode_block(r, c, sub_size)?;
                self.decode_block(r, c + h, split_size)?;
                self.decode_block(r + h, c + h, split_size)?;
            }
            PARTITION_HORZ_4 => {
                self.decode_block(r, c, sub_size)?;
                self.decode_block(r + q, c, sub_size)?;
                self.decode_block(r + q * 2, c, sub_size)?;
                if r + q * 3 < self.hdr.mi_rows {
                    self.decode_block(r + q * 3, c, sub_size)?;
                }
            }
            _ => {
                self.decode_block(r, c, sub_size)?;
                self.decode_block(r, c + q, sub_size)?;
                self.decode_block(r, c + q * 2, sub_size)?;
                if c + q * 3 < self.hdr.mi_cols {
                    self.decode_block(r, c + q * 3, sub_size)?;
                }
            }
        }
        Ok(())
    }

    fn decode_block(&mut self, r: usize, c: usize, sub_size: usize) -> Result<(), &'static str> {
        let bw4 = NUM_4X4_BLOCKS_WIDE[sub_size];
        let bh4 = NUM_4X4_BLOCKS_HIGH[sub_size];
        let ssx = self.seq.subsampling_x;
        let ssy = self.seq.subsampling_y;
        let has_chroma =
            if (bh4 == 1 && ssy != 0 && (r & 1) == 0) || (bw4 == 1 && ssx != 0 && (c & 1) == 0) {
                false
            } else {
                self.seq.num_planes > 1
            };
        if has_chroma && self.plane_residual_size(sub_size, 1) == BLOCK_INVALID {
            return Err("invalid chroma block size");
        }
        let avail_u = self.is_inside(r as isize - 1, c as isize);
        let avail_l = self.is_inside(r as isize, c as isize - 1);
        self.b = BlockState {
            mi_row: r,
            mi_col: c,
            mi_size: sub_size,
            has_chroma,
            avail_u,
            avail_l,
            ..BlockState::default()
        };

        self.intra_frame_mode_info();
        self.palette_tokens();
        self.read_tx_size();
        if self.b.skip {
            self.reset_block_context(bw4, bh4);
        } else {
            self.residual();
        }

        // Write block metadata into tile-local MI grid.
        let r0 = r - self.mi_row_start;
        let c0 = c - self.mi_col_start;
        let cell = MiCell {
            mi_size: self.b.mi_size as u8,
            skip: self.b.skip,
            y_mode: self.b.y_mode as u8,
            tx_size: self.b.tx_size as u8,
            segment_id: self.b.segment_id as u8,
            palette_size: [self.b.palette_size_y as u8, self.b.palette_size_uv as u8],
        };
        let store_pal = self.hdr.allow_screen_content_tools;
        for dy in 0..bh4 {
            if r0 + dy >= self.tile_h {
                break;
            }
            for dx in 0..bw4 {
                if c0 + dx >= self.tile_w {
                    break;
                }
                let idx = (r0 + dy) * self.tile_w + (c0 + dx);
                self.mi[idx] = cell;
                if store_pal {
                    if self.b.palette_size_y > 0 {
                        self.palette_cache_store[0][idx] = self.b.palette_colors_y;
                    }
                    if self.b.palette_size_uv > 0 {
                        self.palette_cache_store[1][idx] = self.b.palette_colors_u;
                    }
                }
            }
        }
        Ok(())
    }

    fn reset_block_context(&mut self, bw4: usize, bh4: usize) {
        let planes = if self.b.has_chroma { 3 } else { 1 };
        let (mi_row, mi_col) = (self.b.mi_row, self.b.mi_col);
        for plane in 0..planes {
            let (sx, sy) = self.plane_ss(plane);
            for i in (mi_col >> sx)..((mi_col + bw4) >> sx) {
                self.above_level_ctx[plane][i] = 0;
                self.above_dc_ctx[plane][i] = 0;
            }
            for i in (mi_row >> sy)..((mi_row + bh4) >> sy) {
                self.left_level_ctx[plane][i] = 0;
                self.left_dc_ctx[plane][i] = 0;
            }
        }
    }

    fn intra_frame_mode_info(&mut self) {
        self.b.skip = false;
        if self.hdr.seg_id_pre_skip {
            self.intra_segment_id();
        }
        self.read_skip();
        if !self.hdr.seg_id_pre_skip {
            self.intra_segment_id();
        }
        self.read_cdef();
        self.read_delta_qindex();
        self.read_delta_lf();
        self.read_deltas = false;

        let above = if self.b.avail_u {
            INTRA_MODE_CONTEXT[self.mi(self.b.mi_row - 1, self.b.mi_col).y_mode as usize]
        } else {
            0
        };
        let left = if self.b.avail_l {
            INTRA_MODE_CONTEXT[self.mi(self.b.mi_row, self.b.mi_col - 1).y_mode as usize]
        } else {
            0
        };
        self.b.y_mode = self.sd.read_symbol(&mut self.cdf.kf_y_mode[above][left]);
        if self.b.mi_size >= BLOCK_8X8 && (V_PRED..=D67_PRED).contains(&self.b.y_mode) {
            let _ = self
                .sd
                .read_symbol(&mut self.cdf.angle_delta[self.b.y_mode - V_PRED]);
        }
        if self.b.has_chroma {
            let ms = self.b.mi_size;
            let cfl_allowed = if self.b.lossless
                && SUBSAMPLED_SIZE[ms][self.seq.subsampling_x][self.seq.subsampling_y] == BLOCK_4X4
            {
                true
            } else {
                !self.b.lossless && block_width(ms).max(block_height(ms)) <= 32
            };
            let y = self.b.y_mode;
            self.b.uv_mode = if cfl_allowed {
                self.sd.read_symbol(&mut self.cdf.uv_mode_cfl_allowed[y])
            } else {
                self.sd
                    .read_symbol(&mut self.cdf.uv_mode_cfl_not_allowed[y])
            };
            if self.b.uv_mode == UV_CFL_PRED {
                let signs = self.sd.read_symbol(&mut self.cdf.cfl_sign) as u32;
                let sign_u = (signs + 1) / 3;
                let sign_v = (signs + 1) % 3;
                if sign_u != CFL_SIGN_ZERO {
                    let ctx = ((sign_u - 1) * 3 + sign_v) as usize;
                    let _ = self.sd.read_symbol(&mut self.cdf.cfl_alpha[ctx]);
                }
                if sign_v != CFL_SIGN_ZERO {
                    let ctx = ((sign_v - 1) * 3 + sign_u) as usize;
                    let _ = self.sd.read_symbol(&mut self.cdf.cfl_alpha[ctx]);
                }
            }
            if self.b.mi_size >= BLOCK_8X8 && (V_PRED..=D67_PRED).contains(&self.b.uv_mode) {
                let _ = self
                    .sd
                    .read_symbol(&mut self.cdf.angle_delta[self.b.uv_mode - V_PRED]);
            }
        }

        let ms = self.b.mi_size;
        if ms >= BLOCK_8X8
            && block_width(ms) <= 64
            && block_height(ms) <= 64
            && self.hdr.allow_screen_content_tools
        {
            self.palette_mode_info();
        }

        if self.seq.enable_filter_intra
            && self.b.y_mode == DC_PRED
            && self.b.palette_size_y == 0
            && block_width(ms).max(block_height(ms)) <= 32
        {
            self.b.use_filter_intra = self.sd.read_symbol(&mut self.cdf.filter_intra[ms]) != 0;
            if self.b.use_filter_intra {
                self.b.filter_intra_mode = self.sd.read_symbol(&mut self.cdf.filter_intra_mode);
            }
        }
    }

    fn intra_segment_id(&mut self) {
        if self.hdr.segmentation_enabled {
            let (r, c) = (self.b.mi_row, self.b.mi_col);
            let prev_ul = if self.b.avail_u && self.b.avail_l {
                self.mi(r - 1, c - 1).segment_id as i32
            } else {
                -1
            };
            let prev_u = if self.b.avail_u {
                self.mi(r - 1, c).segment_id as i32
            } else {
                -1
            };
            let prev_l = if self.b.avail_l {
                self.mi(r, c - 1).segment_id as i32
            } else {
                -1
            };
            // AV1 spec read_segment_id(): two branches pick prevU on purpose.
            #[allow(clippy::if_same_then_else)]
            let pred = if prev_u == -1 {
                if prev_l == -1 { 0 } else { prev_l }
            } else if prev_l == -1 {
                prev_u
            } else if prev_ul == prev_u {
                prev_u
            } else {
                prev_l
            };
            if self.b.skip {
                self.b.segment_id = pred as usize;
            } else {
                let ctx = if prev_ul < 0 {
                    0
                } else if prev_ul == prev_u && prev_ul == prev_l {
                    2
                } else if prev_ul == prev_u || prev_ul == prev_l || prev_u == prev_l {
                    1
                } else {
                    0
                };
                let s = self.sd.read_symbol(&mut self.cdf.segment_id[ctx]) as i32;
                let max = self.hdr.last_active_seg_id as i32 + 1;
                self.b.segment_id = neg_deinterleave(s, pred, max).clamp(0, 7) as usize;
            }
        } else {
            self.b.segment_id = 0;
        }
        self.b.lossless = self.hdr.lossless_array[self.b.segment_id];
    }

    fn read_skip(&mut self) {
        if self.hdr.seg_id_pre_skip
            && self.hdr.segmentation_enabled
            && self.hdr.feature_enabled[self.b.segment_id][SEG_LVL_SKIP]
        {
            self.b.skip = true;
        } else {
            let mut ctx = 0usize;
            if self.b.avail_u {
                ctx += self.mi(self.b.mi_row - 1, self.b.mi_col).skip as usize;
            }
            if self.b.avail_l {
                ctx += self.mi(self.b.mi_row, self.b.mi_col - 1).skip as usize;
            }
            self.b.skip = self.sd.read_symbol(&mut self.cdf.skip[ctx]) != 0;
        }
    }

    fn read_cdef(&mut self) {
        if self.b.skip || self.hdr.coded_lossless || !self.seq.enable_cdef {
            return;
        }
        let cdef_size4 = 16usize;
        let r = self.b.mi_row & !(cdef_size4 - 1);
        let c = self.b.mi_col & !(cdef_size4 - 1);
        let cr = (r - self.mi_row_start) >> 4;
        let cc = (c - self.mi_col_start) >> 4;
        let w = self.cdef_w;
        if !self.cdef_coded[cr * w + cc] {
            let _ = self.sd.read_literal(self.hdr.cdef_bits);
            let w4 = NUM_4X4_BLOCKS_WIDE[self.b.mi_size];
            let h4 = NUM_4X4_BLOCKS_HIGH[self.b.mi_size];
            let mut i = r;
            while i < r + h4 {
                let mut j = c;
                while j < c + w4 {
                    self.cdef_coded
                        [((i - self.mi_row_start) >> 4) * w + ((j - self.mi_col_start) >> 4)] =
                        true;
                    j += cdef_size4;
                }
                i += cdef_size4;
            }
        }
    }

    fn read_delta_qindex(&mut self) {
        let sb_size = if self.seq.use_128x128_superblock {
            BLOCK_128X128
        } else {
            BLOCK_64X64
        };
        if self.b.mi_size == sb_size && self.b.skip {
            return;
        }
        if self.read_deltas {
            let mut dq = self.sd.read_symbol(&mut self.cdf.delta_q) as u32;
            if dq == DELTA_Q_SMALL {
                let rem_bits = self.sd.read_literal(3) + 1;
                let _ = self.sd.read_literal(rem_bits);
                dq = 1; // nonzero
            }
            if dq != 0 {
                let _ = self.sd.read_literal(1);
            }
        }
    }

    fn read_delta_lf(&mut self) {
        let sb_size = if self.seq.use_128x128_superblock {
            BLOCK_128X128
        } else {
            BLOCK_64X64
        };
        if self.b.mi_size == sb_size && self.b.skip {
            return;
        }
        if self.read_deltas && self.hdr.delta_lf_present {
            let count = if self.hdr.delta_lf_multi {
                if self.seq.num_planes > 1 {
                    FRAME_LF_COUNT
                } else {
                    FRAME_LF_COUNT - 2
                }
            } else {
                1
            };
            for i in 0..count {
                let mut dlf = if self.hdr.delta_lf_multi {
                    self.sd.read_symbol(&mut self.cdf.delta_lf_multi[i])
                } else {
                    self.sd.read_symbol(&mut self.cdf.delta_lf)
                } as u32;
                if dlf == DELTA_LF_SMALL {
                    let n = self.sd.read_literal(3) + 1;
                    let _ = self.sd.read_literal(n);
                    dlf = 1;
                }
                if dlf != 0 {
                    let _ = self.sd.read_literal(1);
                }
            }
        }
    }

    fn get_palette_cache(&self, plane: usize) -> Vec<u16> {
        let (r, c) = (self.b.mi_row, self.b.mi_col);
        let above_n = if !(r * MI_SIZE).is_multiple_of(64) && self.b.avail_u {
            self.mi(r - 1, c).palette_size[plane] as usize
        } else {
            0
        };
        let left_n = if self.b.avail_l {
            self.mi(r, c - 1).palette_size[plane] as usize
        } else {
            0
        };
        let above = if above_n > 0 {
            self.palette_cache_store[plane][self.mi_idx(r - 1, c)]
        } else {
            [0; 8]
        };
        let left = if left_n > 0 {
            self.palette_cache_store[plane][self.mi_idx(r, c - 1)]
        } else {
            [0; 8]
        };
        let (mut ai, mut li) = (0, 0);
        let mut cache = Vec::with_capacity(16);
        while ai < above_n && li < left_n {
            let a = above[ai];
            let l = left[li];
            if l < a {
                if cache.last() != Some(&l) {
                    cache.push(l);
                }
                li += 1;
            } else {
                if cache.last() != Some(&a) {
                    cache.push(a);
                }
                ai += 1;
                if l == a {
                    li += 1;
                }
            }
        }
        while ai < above_n {
            let v = above[ai];
            ai += 1;
            if cache.last() != Some(&v) {
                cache.push(v);
            }
        }
        while li < left_n {
            let v = left[li];
            li += 1;
            if cache.last() != Some(&v) {
                cache.push(v);
            }
        }
        cache
    }

    fn palette_mode_info(&mut self) {
        let ms = self.b.mi_size;
        let bsize_ctx = MI_WIDTH_LOG2[ms] + MI_HEIGHT_LOG2[ms] - 2;
        let bd = self.seq.bit_depth;
        if self.b.y_mode == DC_PRED {
            let mut ctx = 0usize;
            if self.b.avail_u && self.mi(self.b.mi_row - 1, self.b.mi_col).palette_size[0] > 0 {
                ctx += 1;
            }
            if self.b.avail_l && self.mi(self.b.mi_row, self.b.mi_col - 1).palette_size[0] > 0 {
                ctx += 1;
            }
            if self
                .sd
                .read_symbol(&mut self.cdf.palette_y_mode[bsize_ctx][ctx])
                != 0
            {
                let n = self.sd.read_symbol(&mut self.cdf.palette_y_size[bsize_ctx]) + 2;
                self.b.palette_size_y = n;
                let cache = self.get_palette_cache(0);
                let mut colors = [0u16; 8];
                let mut idx = 0;
                for &cv in &cache {
                    if idx >= n {
                        break;
                    }
                    if self.sd.read_literal(1) != 0 {
                        colors[idx] = cv;
                        idx += 1;
                    }
                }
                if idx < n {
                    colors[idx] = self.sd.read_literal(bd) as u16;
                    idx += 1;
                }
                let mut palette_bits = 0u32;
                if idx < n {
                    palette_bits = (bd - 3) + self.sd.read_literal(2);
                }
                while idx < n {
                    let delta = self.sd.read_literal(palette_bits) as i32 + 1;
                    let v = (colors[idx - 1] as i32 + delta).min((1 << bd) - 1);
                    colors[idx] = v as u16;
                    let range = (1i32 << bd) - v - 1;
                    palette_bits = palette_bits.min(ceil_log2(range.max(0) as u32));
                    idx += 1;
                }
                colors[..n].sort_unstable();
                self.b.palette_colors_y = colors;
            }
        }
        if self.b.has_chroma && self.b.uv_mode == DC_PRED {
            let ctx = (self.b.palette_size_y > 0) as usize;
            if self.sd.read_symbol(&mut self.cdf.palette_uv_mode[ctx]) != 0 {
                let n = self
                    .sd
                    .read_symbol(&mut self.cdf.palette_uv_size[bsize_ctx])
                    + 2;
                self.b.palette_size_uv = n;
                let cache = self.get_palette_cache(1);
                let mut colors = [0u16; 8];
                let mut idx = 0;
                for &cv in &cache {
                    if idx >= n {
                        break;
                    }
                    if self.sd.read_literal(1) != 0 {
                        colors[idx] = cv;
                        idx += 1;
                    }
                }
                if idx < n {
                    colors[idx] = self.sd.read_literal(bd) as u16;
                    idx += 1;
                }
                let mut palette_bits = 0u32;
                if idx < n {
                    palette_bits = (bd - 3) + self.sd.read_literal(2);
                }
                while idx < n {
                    let delta = self.sd.read_literal(palette_bits) as i32;
                    let v = (colors[idx - 1] as i32 + delta).min((1 << bd) - 1);
                    colors[idx] = v as u16;
                    let range = (1i32 << bd) - v;
                    palette_bits = palette_bits.min(ceil_log2(range.max(0) as u32));
                    idx += 1;
                }
                colors[..n].sort_unstable();
                self.b.palette_colors_u = colors;
                if self.sd.read_literal(1) != 0 {
                    let bits = (bd - 4) + self.sd.read_literal(2);
                    let _ = self.sd.read_literal(bd);
                    for _ in 1..n {
                        let d = self.sd.read_literal(bits);
                        if d != 0 {
                            let _ = self.sd.read_literal(1);
                        }
                    }
                } else {
                    for _ in 0..n {
                        let _ = self.sd.read_literal(bd);
                    }
                }
            }
        }
    }

    fn palette_tokens(&mut self) {
        let ms = self.b.mi_size;
        let mut bw = block_width(ms);
        let mut bh = block_height(ms);
        let mut ow = bw.min((self.hdr.mi_cols - self.b.mi_col) * MI_SIZE);
        let mut oh = bh.min((self.hdr.mi_rows - self.b.mi_row) * MI_SIZE);
        if self.b.palette_size_y > 0 {
            let n = self.b.palette_size_y;
            self.color_map[0][0] = self.sd.read_ns(n as u32) as u8;
            self.read_color_map(true, n, ow, oh);
        }
        if self.b.palette_size_uv > 0 {
            let n = self.b.palette_size_uv;
            self.color_map[0][0] = self.sd.read_ns(n as u32) as u8;
            bh >>= self.seq.subsampling_y;
            bw >>= self.seq.subsampling_x;
            oh >>= self.seq.subsampling_y;
            ow >>= self.seq.subsampling_x;
            if bw < 4 {
                ow += 2;
            }
            if bh < 4 {
                oh += 2;
            }
            self.read_color_map(false, n, ow, oh);
        }
    }

    fn read_color_map(&mut self, luma: bool, n: usize, ow: usize, oh: usize) {
        for i in 1..(oh + ow - 1) {
            let j_hi = i.min(ow - 1) as isize;
            let j_lo = (i as isize - oh as isize + 1).max(0);
            let mut j = j_hi;
            while j >= j_lo {
                let ju = j as usize;
                let (order, hash) = palette_color_context(&self.color_map, i - ju, ju, n);
                let ctx = PALETTE_COLOR_CONTEXT[hash as usize] as usize;
                let cdf = if luma {
                    &mut self.cdf.palette_y_color[n - 2][ctx][..n + 1]
                } else {
                    &mut self.cdf.palette_uv_color[n - 2][ctx][..n + 1]
                };
                let s = self.sd.read_symbol(cdf);
                self.color_map[i - ju][ju] = order[s];
                j -= 1;
            }
        }
    }

    fn read_tx_size(&mut self) {
        if self.b.lossless {
            self.b.tx_size = TX_4X4;
            return;
        }
        let ms = self.b.mi_size;
        let max_rect = MAX_TX_SIZE_RECT[ms];
        let max_depth = MAX_TX_DEPTH[ms];
        self.b.tx_size = max_rect;
        if ms > BLOCK_4X4 && self.hdr.tx_mode == TX_MODE_SELECT {
            let max_w = TX_WIDTH[max_rect];
            let max_h = TX_HEIGHT[max_rect];
            let (r, c) = (self.b.mi_row, self.b.mi_col);
            let above_w = if self.b.avail_u {
                TX_WIDTH[self.mi(r - 1, c).tx_size as usize]
            } else {
                0
            };
            let left_h = if self.b.avail_l {
                TX_HEIGHT[self.mi(r, c - 1).tx_size as usize]
            } else {
                0
            };
            let ctx = (above_w >= max_w) as usize + (left_h >= max_h) as usize;
            let tx_depth = match max_depth {
                4 => self.sd.read_symbol(&mut self.cdf.tx_64x64[ctx]),
                3 => self.sd.read_symbol(&mut self.cdf.tx_32x32[ctx]),
                2 => self.sd.read_symbol(&mut self.cdf.tx_16x16[ctx]),
                _ => self.sd.read_symbol(&mut self.cdf.tx_8x8[ctx]),
            };
            for _ in 0..tx_depth {
                self.b.tx_size = SPLIT_TX_SIZE[self.b.tx_size];
            }
        }
    }

    fn get_uv_tx_size(&self, plane: usize) -> usize {
        let uv_tx = MAX_TX_SIZE_RECT[self.plane_residual_size(self.b.mi_size, plane)];
        if TX_WIDTH[uv_tx] == 64 || TX_HEIGHT[uv_tx] == 64 {
            if TX_WIDTH[uv_tx] == 16 {
                TX_16X32
            } else if TX_HEIGHT[uv_tx] == 16 {
                TX_32X16
            } else {
                TX_32X32
            }
        } else {
            uv_tx
        }
    }

    fn get_intra_tx_set(&self, tx_sz: usize) -> usize {
        let sqr = TX_SIZE_SQR[tx_sz];
        let sqr_up = TX_SIZE_SQR_UP[tx_sz];
        if sqr_up >= TX_32X32 {
            TX_SET_DCTONLY
        } else if self.hdr.reduced_tx_set || sqr == TX_16X16 {
            TX_SET_INTRA_2
        } else {
            TX_SET_INTRA_1
        }
    }

    fn residual(&mut self) {
        let ms = self.b.mi_size;
        let width_chunks = (block_width(ms) >> 6).max(1);
        let height_chunks = (block_height(ms) >> 6).max(1);
        let mi_size_chunk = if width_chunks > 1 || height_chunks > 1 {
            BLOCK_64X64
        } else {
            ms
        };
        let planes = 1 + if self.b.has_chroma { 2 } else { 0 };
        for chunk_y in 0..height_chunks {
            for chunk_x in 0..width_chunks {
                for plane in 0..planes {
                    let tx_sz = if self.b.lossless {
                        TX_4X4
                    } else if plane == 0 {
                        self.b.tx_size
                    } else {
                        self.get_uv_tx_size(plane)
                    };
                    let step_x = TX_WIDTH[tx_sz] >> 2;
                    let step_y = TX_HEIGHT[tx_sz] >> 2;
                    let plane_sz = self.plane_residual_size(mi_size_chunk, plane);
                    let num4x4_w = NUM_4X4_BLOCKS_WIDE[plane_sz];
                    let num4x4_h = NUM_4X4_BLOCKS_HIGH[plane_sz];
                    let (sub_x, sub_y) = self.plane_ss(plane);
                    let base_x = (self.b.mi_col >> sub_x) * MI_SIZE;
                    let base_y = (self.b.mi_row >> sub_y) * MI_SIZE;
                    let max_x = (self.hdr.mi_cols * MI_SIZE) >> sub_x;
                    let max_y = (self.hdr.mi_rows * MI_SIZE) >> sub_y;
                    let mut y = 0;
                    while y < num4x4_h {
                        let mut x = 0;
                        while x < num4x4_w {
                            let sx = base_x + 4 * (x + ((chunk_x << 4) >> sub_x));
                            let sy = base_y + 4 * (y + ((chunk_y << 4) >> sub_y));
                            if sx < max_x && sy < max_y {
                                self.coeffs(plane, sx, sy, tx_sz);
                            }
                            x += step_x;
                        }
                        y += step_y;
                    }
                }
            }
        }
    }

    fn all_zero_ctx(
        &self,
        plane: usize,
        tx_sz: usize,
        x4: usize,
        y4: usize,
        w4: usize,
        h4: usize,
    ) -> usize {
        let (sx, sy) = self.plane_ss(plane);
        let max_x4 = self.hdr.mi_cols >> sx;
        let max_y4 = self.hdr.mi_rows >> sy;
        let w = TX_WIDTH[tx_sz];
        let h = TX_HEIGHT[tx_sz];
        let bsize = self.plane_residual_size(self.b.mi_size, plane);
        let bw = block_width(bsize);
        let bh = block_height(bsize);
        if plane == 0 {
            let mut top = 0u8;
            let mut left = 0u8;
            for k in 0..w4 {
                if x4 + k < max_x4 {
                    top = top.max(self.above_level_ctx[0][x4 + k]);
                }
            }
            for k in 0..h4 {
                if y4 + k < max_y4 {
                    left = left.max(self.left_level_ctx[0][y4 + k]);
                }
            }
            let (top, left) = (top as usize, left as usize);
            if bw == w && bh == h {
                0
            } else if top == 0 && left == 0 {
                1
            } else if top == 0 || left == 0 {
                2 + (top.max(left) > 3) as usize
            } else if top.max(left) <= 3 {
                4
            } else if top.min(left) <= 3 {
                5
            } else {
                6
            }
        } else {
            let mut above = 0u8;
            let mut left = 0u8;
            for i in 0..w4 {
                if x4 + i < max_x4 {
                    above |= self.above_level_ctx[plane][x4 + i] | self.above_dc_ctx[plane][x4 + i];
                }
            }
            for i in 0..h4 {
                if y4 + i < max_y4 {
                    left |= self.left_level_ctx[plane][y4 + i] | self.left_dc_ctx[plane][y4 + i];
                }
            }
            let mut ctx = (above != 0) as usize + (left != 0) as usize + 7;
            if bw * bh > w * h {
                ctx += 3;
            }
            ctx
        }
    }

    fn dc_sign_ctx(&self, plane: usize, x4: usize, y4: usize, w4: usize, h4: usize) -> usize {
        let (sx, sy) = self.plane_ss(plane);
        let max_x4 = self.hdr.mi_cols >> sx;
        let max_y4 = self.hdr.mi_rows >> sy;
        let mut dc_sign = 0i32;
        for k in 0..w4 {
            if x4 + k < max_x4 {
                match self.above_dc_ctx[plane][x4 + k] {
                    1 => dc_sign -= 1,
                    2 => dc_sign += 1,
                    _ => {}
                }
            }
        }
        for k in 0..h4 {
            if y4 + k < max_y4 {
                match self.left_dc_ctx[plane][y4 + k] {
                    1 => dc_sign -= 1,
                    2 => dc_sign += 1,
                    _ => {}
                }
            }
        }
        if dc_sign < 0 {
            1
        } else if dc_sign > 0 {
            2
        } else {
            0
        }
    }

    fn coeffs(&mut self, plane: usize, start_x: usize, start_y: usize, tx_sz: usize) {
        let x4 = start_x >> 2;
        let y4 = start_y >> 2;
        let w4 = TX_WIDTH[tx_sz] >> 2;
        let h4 = TX_HEIGHT[tx_sz] >> 2;
        let tx_sz_ctx = (TX_SIZE_SQR[tx_sz] + TX_SIZE_SQR_UP[tx_sz] + 1) >> 1;
        let ptype = (plane > 0) as usize;
        let seg_eob = if tx_sz == TX_16X64 || tx_sz == TX_64X16 {
            512
        } else {
            1024.min(TX_WIDTH[tx_sz] * TX_HEIGHT[tx_sz])
        };

        let ctx = self.all_zero_ctx(plane, tx_sz, x4, y4, w4, h4);
        let all_zero = self.sd.read_symbol(&mut self.cdf.txb_skip[tx_sz_ctx][ctx]) != 0;
        let mut cul_level = 0u32;
        let mut dc_category = 0u8;

        if !all_zero {
            let plane_tx_type = if plane == 0 {
                let set = self.get_intra_tx_set(tx_sz);
                let qidx = self.hdr.get_qindex_header(self.b.segment_id);
                if !self.b.lossless && set > 0 && qidx > 0 {
                    let sqr = TX_SIZE_SQR[tx_sz];
                    let intra_dir = if self.b.use_filter_intra {
                        FILTER_INTRA_MODE_TO_INTRA_DIR[self.b.filter_intra_mode]
                    } else {
                        self.b.y_mode
                    };
                    if set == TX_SET_INTRA_1 {
                        let s = self
                            .sd
                            .read_symbol(&mut self.cdf.intra_tx_type_set1[sqr][intra_dir]);
                        TX_TYPE_INTRA_INV_SET1[s]
                    } else {
                        let s = self
                            .sd
                            .read_symbol(&mut self.cdf.intra_tx_type_set2[sqr][intra_dir]);
                        TX_TYPE_INTRA_INV_SET2[s]
                    }
                } else {
                    DCT_DCT
                }
            } else {
                let sqr_up = TX_SIZE_SQR_UP[tx_sz];
                if self.b.lossless || sqr_up > TX_32X32 {
                    DCT_DCT
                } else {
                    let set = self.get_intra_tx_set(tx_sz);
                    let t = MODE_TO_TXFM[self.b.uv_mode];
                    if TX_TYPE_IN_SET_INTRA[set][t] != 0 {
                        t
                    } else {
                        DCT_DCT
                    }
                }
            };

            let eob_multisize = TX_WIDTH_LOG2[tx_sz].min(5) + TX_HEIGHT_LOG2[tx_sz].min(5) - 4;
            let tx_class = get_tx_class(plane_tx_type);
            let ectx = if tx_class == TX_CLASS_2D { 0 } else { 1 };
            let eob_pt = 1 + match eob_multisize {
                0 => self.sd.read_symbol(&mut self.cdf.eob_pt_16[ptype][ectx]),
                1 => self.sd.read_symbol(&mut self.cdf.eob_pt_32[ptype][ectx]),
                2 => self.sd.read_symbol(&mut self.cdf.eob_pt_64[ptype][ectx]),
                3 => self.sd.read_symbol(&mut self.cdf.eob_pt_128[ptype][ectx]),
                4 => self.sd.read_symbol(&mut self.cdf.eob_pt_256[ptype][ectx]),
                5 => self.sd.read_symbol(&mut self.cdf.eob_pt_512[ptype]),
                _ => self.sd.read_symbol(&mut self.cdf.eob_pt_1024[ptype]),
            };
            let mut eob = if eob_pt < 2 {
                eob_pt
            } else {
                (1 << (eob_pt - 2)) + 1
            };
            let eob_shift = eob_pt as i32 - 3;
            if eob_shift >= 0 {
                if self
                    .sd
                    .read_symbol(&mut self.cdf.eob_extra[tx_sz_ctx][ptype][eob_pt - 3])
                    != 0
                {
                    eob += 1 << eob_shift;
                }
                let lim = (eob_pt as i32 - 2).max(0);
                for i in 1..lim {
                    if self.sd.read_bool() != 0 {
                        eob += 1 << (lim - 1 - i);
                    }
                }
            }
            let scan = scan_for(tx_sz, plane_tx_type);
            let eob = eob.min(scan.len());
            self.quant[..seg_eob].fill(0);

            let adj = ADJUSTED_TX_SIZE[tx_sz];
            let bwl = TX_WIDTH_LOG2[adj];
            let width = 1usize << bwl;
            let height = TX_HEIGHT[adj];

            for c in (0..eob).rev() {
                let pos = scan[c] as usize;
                let mut level = if c == eob - 1 {
                    let bctx = coeff_base_eob_ctx(c, bwl, height);
                    self.sd
                        .read_symbol(&mut self.cdf.coeff_base_eob[tx_sz_ctx][ptype][bctx])
                        as u32
                        + 1
                } else {
                    let row = pos >> bwl;
                    let col = pos - (row << bwl);
                    let mut mag = 0i32;
                    for idx in 0..SIG_REF_DIFF_OFFSET_NUM {
                        let rr = row as i32 + SIG_REF_DIFF_OFFSET[tx_class][idx][0];
                        let cc = col as i32 + SIG_REF_DIFF_OFFSET[tx_class][idx][1];
                        if rr >= 0 && cc >= 0 && (rr as usize) < height && (cc as usize) < width {
                            mag += self.quant[((rr as usize) << bwl) + cc as usize].min(3);
                        }
                    }
                    let mctx = ((mag + 1) >> 1).min(4) as usize;
                    let bctx = if tx_class == TX_CLASS_2D {
                        if row == 0 && col == 0 {
                            0
                        } else {
                            mctx + COEFF_BASE_CTX_OFFSET[tx_sz][row.min(4)][col.min(4)]
                        }
                    } else {
                        let idx = if tx_class == TX_CLASS_VERT { row } else { col };
                        mctx + COEFF_BASE_POS_CTX_OFFSET[idx.min(2)]
                    };
                    self.sd
                        .read_symbol(&mut self.cdf.coeff_base[tx_sz_ctx][ptype][bctx])
                        as u32
                };
                if level > NUM_BASE_LEVELS {
                    let row = pos >> bwl;
                    let col = pos - (row << bwl);
                    let mut mag = 0i32;
                    for idx in 0..3 {
                        let rr = row as i32 + MAG_REF_OFFSET_WITH_TX_CLASS[tx_class][idx][0];
                        let cc = col as i32 + MAG_REF_OFFSET_WITH_TX_CLASS[tx_class][idx][1];
                        if rr >= 0 && cc >= 0 && (rr as usize) < height && (cc as usize) < width {
                            mag += self.quant[(rr as usize) * width + cc as usize]
                                .min((COEFF_BASE_RANGE + NUM_BASE_LEVELS + 1) as i32);
                        }
                    }
                    let m = ((mag + 1) >> 1).min(6) as usize;
                    let br_ctx = if pos == 0 {
                        m
                    } else if tx_class == 0 {
                        if row < 2 && col < 2 { m + 7 } else { m + 14 }
                    } else if tx_class == 1 {
                        if col == 0 { m + 7 } else { m + 14 }
                    } else if row == 0 {
                        m + 7
                    } else {
                        m + 14
                    };
                    for _ in 0..(COEFF_BASE_RANGE / (BR_CDF_SIZE - 1)) {
                        let br = self.sd.read_symbol(
                            &mut self.cdf.coeff_br[tx_sz_ctx.min(TX_32X32)][ptype][br_ctx],
                        ) as u32;
                        level += br;
                        if br < BR_CDF_SIZE - 1 {
                            break;
                        }
                    }
                }
                self.quant[pos] = level as i32;
            }

            let dc_ctx = self.dc_sign_ctx(plane, x4, y4, w4, h4);
            for c in 0..eob {
                let pos = scan[c] as usize;
                let mut q = self.quant[pos];
                if q == 0 {
                    continue;
                }
                let sign = if c == 0 {
                    self.sd.read_symbol(&mut self.cdf.dc_sign[ptype][dc_ctx]) as u32
                } else {
                    self.sd.read_bool()
                };
                if q > (NUM_BASE_LEVELS + COEFF_BASE_RANGE) as i32 {
                    let mut length = 0u32;
                    loop {
                        length += 1;
                        if self.sd.read_bool() != 0 || length > 32 {
                            break;
                        }
                    }
                    let mut x = 1u32;
                    for _ in 0..length.saturating_sub(1) {
                        x = (x << 1) | self.sd.read_bool();
                    }
                    q = (x as u64 + (COEFF_BASE_RANGE + NUM_BASE_LEVELS) as u64)
                        .min(i32::MAX as u64) as i32;
                }
                if pos == 0 && q > 0 {
                    dc_category = if sign != 0 { 1 } else { 2 };
                }
                cul_level += (q & 0xFFFFF) as u32;
            }
            cul_level = cul_level.min(63);
        }

        for i in 0..w4 {
            self.above_level_ctx[plane][x4 + i] = cul_level as u8;
            self.above_dc_ctx[plane][x4 + i] = dc_category;
        }
        for i in 0..h4 {
            self.left_level_ctx[plane][y4 + i] = cul_level as u8;
            self.left_dc_ctx[plane][y4 + i] = dc_category;
        }
    }
}

fn palette_color_context(map: &[[u8; 64]; 64], r: usize, c: usize, n: usize) -> ([u8; 8], i32) {
    let mut scores = [0i32; PALETTE_COLORS];
    let mut order = [0u8; 8];
    for (i, o) in order.iter_mut().enumerate() {
        *o = i as u8;
    }
    if c > 0 {
        scores[map[r][c - 1] as usize] += 2;
    }
    if r > 0 && c > 0 {
        scores[map[r - 1][c - 1] as usize] += 1;
    }
    if r > 0 {
        scores[map[r - 1][c] as usize] += 2;
    }
    for i in 0..PALETTE_NUM_NEIGHBORS {
        let mut max_score = scores[i];
        let mut max_idx = i;
        for j in (i + 1)..n {
            if scores[j] > max_score {
                max_score = scores[j];
                max_idx = j;
            }
        }
        if max_idx != i {
            let ms = scores[max_idx];
            let mo = order[max_idx];
            let mut k = max_idx;
            while k > i {
                scores[k] = scores[k - 1];
                order[k] = order[k - 1];
                k -= 1;
            }
            scores[i] = ms;
            order[i] = mo;
        }
    }
    let mut hash = 0;
    for i in 0..PALETTE_NUM_NEIGHBORS {
        hash += scores[i] * PALETTE_COLOR_HASH_MULTIPLIERS[i];
    }
    (order, hash)
}

#[inline]
fn get_tx_class(tx_type: usize) -> usize {
    match tx_type {
        V_DCT | V_ADST | V_FLIPADST => TX_CLASS_VERT,
        H_DCT | H_ADST | H_FLIPADST => TX_CLASS_HORIZ,
        _ => TX_CLASS_2D,
    }
}

#[inline]
fn coeff_base_eob_ctx(c: usize, bwl: usize, height: usize) -> usize {
    if c == 0 {
        0
    } else if c <= (height << bwl) / 8 {
        1
    } else if c <= (height << bwl) / 4 {
        2
    } else {
        3
    }
}

fn default_scan(tx_sz: usize) -> &'static [u16] {
    match tx_sz {
        TX_4X4 => &DEFAULT_SCAN_4X4,
        TX_4X8 => &DEFAULT_SCAN_4X8,
        TX_8X4 => &DEFAULT_SCAN_8X4,
        TX_8X8 => &DEFAULT_SCAN_8X8,
        TX_8X16 => &DEFAULT_SCAN_8X16,
        TX_16X8 => &DEFAULT_SCAN_16X8,
        TX_16X16 => &DEFAULT_SCAN_16X16,
        TX_16X32 => &DEFAULT_SCAN_16X32,
        TX_32X16 => &DEFAULT_SCAN_32X16,
        TX_4X16 => &DEFAULT_SCAN_4X16,
        TX_16X4 => &DEFAULT_SCAN_16X4,
        TX_8X32 => &DEFAULT_SCAN_8X32,
        TX_32X8 => &DEFAULT_SCAN_32X8,
        _ => &DEFAULT_SCAN_32X32,
    }
}

fn scan_for(tx_sz: usize, t: usize) -> &'static [u16] {
    if tx_sz == TX_16X64 {
        return &DEFAULT_SCAN_16X32;
    }
    if tx_sz == TX_64X16 {
        return &DEFAULT_SCAN_32X16;
    }
    if TX_SIZE_SQR_UP[tx_sz] == TX_64X64 {
        return &DEFAULT_SCAN_32X32;
    }
    if t == IDTX {
        return default_scan(tx_sz);
    }
    if t == V_DCT || t == V_ADST || t == V_FLIPADST {
        match tx_sz {
            TX_4X4 => &MROW_SCAN_4X4,
            TX_4X8 => &MROW_SCAN_4X8,
            TX_8X4 => &MROW_SCAN_8X4,
            TX_8X8 => &MROW_SCAN_8X8,
            TX_8X16 => &MROW_SCAN_8X16,
            TX_16X8 => &MROW_SCAN_16X8,
            TX_16X16 => &MROW_SCAN_16X16,
            TX_4X16 => &MROW_SCAN_4X16,
            _ => &MROW_SCAN_16X4,
        }
    } else if t == H_DCT || t == H_ADST || t == H_FLIPADST {
        match tx_sz {
            TX_4X4 => &MCOL_SCAN_4X4,
            TX_4X8 => &MCOL_SCAN_4X8,
            TX_8X4 => &MCOL_SCAN_8X4,
            TX_8X8 => &MCOL_SCAN_8X8,
            TX_8X16 => &MCOL_SCAN_8X16,
            TX_16X8 => &MCOL_SCAN_16X8,
            TX_16X16 => &MCOL_SCAN_16X16,
            TX_4X16 => &MCOL_SCAN_4X16,
            _ => &MCOL_SCAN_16X4,
        }
    } else {
        default_scan(tx_sz)
    }
}

// ============================================================================
// Public Checker API
// ============================================================================

pub fn check_av1_keyframe(config_obus: &[u8], sample: &[u8]) -> Verdict {
    let mut seq: Option<SeqHeader> = None;

    // Parse any Sequence Header from `av1C` configOBUs first.
    let mut p = 0;
    while p < config_obus.len() {
        let Ok((obu, len)) = read_obu(&config_obus[p..]) else {
            break;
        };
        if obu.obu_type == OBU_SEQUENCE_HEADER
            && let Ok(s) = parse_seq_header(obu.payload)
        {
            seq = Some(s);
        }
        p += len;
    }

    if sample.is_empty() {
        return Verdict::Invalid {
            reason: "empty AV1 sample",
            tile: 0,
        };
    }

    let mut cur_hdr: Option<FrameHeader> = None;
    let mut total_tiles = 0u32;
    let mut seen_tiles_in_frame = 0usize;
    let mut pos = 0usize;

    while pos < sample.len() {
        let (obu, len) = match read_obu(&sample[pos..]) {
            Ok(v) => v,
            Err(reason) => {
                return Verdict::Invalid {
                    reason,
                    tile: total_tiles,
                };
            }
        };
        pos += len;

        match obu.obu_type {
            OBU_TEMPORAL_DELIMITER => {
                if !obu.payload.is_empty() {
                    return Verdict::Invalid {
                        reason: "non-empty temporal delimiter OBU",
                        tile: total_tiles,
                    };
                }
            }
            OBU_SEQUENCE_HEADER => match parse_seq_header(obu.payload) {
                Ok(s) => seq = Some(s),
                Err(reason) => {
                    return Verdict::Invalid {
                        reason,
                        tile: total_tiles,
                    };
                }
            },
            OBU_METADATA | OBU_PADDING | OBU_REDUNDANT_FRAME_HEADER => {}
            OBU_FRAME_HEADER | OBU_FRAME => {
                let Some(ref s) = seq else {
                    return Verdict::Invalid {
                        reason: "AV1 frame without sequence header",
                        tile: total_tiles,
                    };
                };
                let mut r = BitReader::new(obu.payload);
                let hdr = match parse_frame_header(&mut r, s, obu.temporal_id, obu.spatial_id) {
                    HeaderOutcome::Ok(h) => *h,
                    HeaderOutcome::Invalid(reason) => {
                        return Verdict::Invalid {
                            reason,
                            tile: total_tiles,
                        };
                    }
                    HeaderOutcome::Unsupported(reason) => {
                        return Verdict::Unsupported(reason);
                    }
                };
                if obu.obu_type == OBU_FRAME_HEADER {
                    cur_hdr = Some(hdr);
                    seen_tiles_in_frame = 0;
                } else {
                    if r.byte_align().is_err() {
                        return Verdict::Invalid {
                            reason: "bad OBU_FRAME byte_alignment",
                            tile: total_tiles,
                        };
                    }
                    let tg = &obu.payload[r.position() / 8..];
                    match check_tile_group(s, &hdr, tg) {
                        Ok(n) => {
                            total_tiles += n as u32;
                            // Validate first keyframe in temporal unit (sufficient even if
                            // a show_existing_frame / inter frame follows in the same TU).
                            if n == hdr.tile_info.cols * hdr.tile_info.rows {
                                return Verdict::Valid { tiles: total_tiles };
                            }
                            cur_hdr = Some(hdr);
                            seen_tiles_in_frame = n;
                        }
                        Err((reason, t)) => {
                            return Verdict::Invalid {
                                reason,
                                tile: total_tiles + t as u32,
                            };
                        }
                    }
                }
            }
            OBU_TILE_GROUP => {
                let (Some(s), Some(hdr)) = (&seq, &cur_hdr) else {
                    return Verdict::Invalid {
                        reason: "tile group without frame header",
                        tile: total_tiles,
                    };
                };
                match check_tile_group(s, hdr, obu.payload) {
                    Ok(n) => {
                        total_tiles += n as u32;
                        seen_tiles_in_frame += n;
                        if seen_tiles_in_frame >= hdr.tile_info.cols * hdr.tile_info.rows {
                            return Verdict::Valid { tiles: total_tiles };
                        }
                    }
                    Err((reason, t)) => {
                        return Verdict::Invalid {
                            reason,
                            tile: total_tiles + t as u32,
                        };
                    }
                }
            }
            _ => {
                return Verdict::Invalid {
                    reason: "reserved/invalid OBU type",
                    tile: total_tiles,
                };
            }
        }
    }

    if total_tiles == 0 {
        return Verdict::Invalid {
            reason: "no decoded AV1 tiles",
            tile: 0,
        };
    }
    Verdict::Valid { tiles: total_tiles }
}

fn check_tile_group(
    seq: &SeqHeader,
    hdr: &FrameHeader,
    data: &[u8],
) -> Result<usize, (&'static str, usize)> {
    let ti = &hdr.tile_info;
    let num_tiles = ti.cols * ti.rows;
    let mut r = BitReader::new(data);
    let tile_start_end = if num_tiles > 1 {
        r.flag().map_err(|e| (e, 0))?
    } else {
        false
    };
    let (tg_start, tg_end) = if num_tiles == 1 || !tile_start_end {
        (0, num_tiles - 1)
    } else {
        let bits = ti.cols_log2 + ti.rows_log2;
        let s = r.f(bits).map_err(|e| (e, 0))? as usize;
        let e = r.f(bits).map_err(|e| (e, 0))? as usize;
        (s, e)
    };
    if tg_end >= num_tiles || tg_start > tg_end {
        return Err(("tile group range out of bounds", 0));
    }
    r.byte_align().map_err(|e| (e, 0))?;
    let mut pos = r.position() / 8;

    let mut count = 0usize;
    for tile_num in tg_start..=tg_end {
        let last = tile_num == tg_end;
        let tile_size = if last {
            data.len().saturating_sub(pos)
        } else {
            let n = ti.tile_size_bytes as usize;
            if pos + n > data.len() {
                return Err(("tile_size past tile group end", tile_num));
            }
            let mut v = 0usize;
            for i in 0..n {
                v |= (data[pos + i] as usize) << (8 * i);
            }
            pos += n;
            v + 1
        };
        if tile_size == 0 || pos + tile_size > data.len() {
            return Err(("tile data past tile group end", tile_num));
        }
        let tile_bytes = &data[pos..pos + tile_size];
        pos += tile_size;

        let mut td = TileSyntax::new(seq, hdr, tile_bytes, tile_num / ti.cols, tile_num % ti.cols);
        td.decode_tile().map_err(|e| (e, tile_num))?;
        count += 1;
    }
    Ok(count)
}
