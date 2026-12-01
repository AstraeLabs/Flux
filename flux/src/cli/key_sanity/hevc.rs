#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid { ctbs: u32, slices: u32 },
    Invalid { reason: &'static str, ctb: u32 },
    Unsupported(&'static str),
}

// ============================================================================
// H.265 CABAC tables (ITU-T H.265 Tables 9-5..9-37, 9-46, 9-47, 9-50, 6.5.3)
// ============================================================================

const SAO_MERGE_FLAG_OFFSET: usize = 0;
const SAO_TYPE_IDX_OFFSET: usize = 1;
const SPLIT_CODING_UNIT_FLAG_OFFSET: usize = 2;
const CU_TRANSQUANT_BYPASS_FLAG_OFFSET: usize = 5;
const CU_QP_DELTA_OFFSET: usize = 9;
const PART_MODE_OFFSET: usize = 13;
const PREV_INTRA_LUMA_PRED_FLAG_OFFSET: usize = 17;
const INTRA_CHROMA_PRED_MODE_OFFSET: usize = 18;
const SPLIT_TRANSFORM_FLAG_OFFSET: usize = 37;
const CBF_LUMA_OFFSET: usize = 40;
const CBF_CB_CR_OFFSET: usize = 42;
const TRANSFORM_SKIP_FLAG_OFFSET: usize = 47;
const LAST_SIGNIFICANT_COEFF_X_PREFIX_OFFSET: usize = 53;
const LAST_SIGNIFICANT_COEFF_Y_PREFIX_OFFSET: usize = 71;
const SIGNIFICANT_COEFF_GROUP_FLAG_OFFSET: usize = 89;
const SIGNIFICANT_COEFF_FLAG_OFFSET: usize = 93;
const COEFF_ABS_LEVEL_GREATER1_FLAG_OFFSET: usize = 137;
const COEFF_ABS_LEVEL_GREATER2_FLAG_OFFSET: usize = 161;
const LOG2_RES_SCALE_ABS_OFFSET: usize = 167;
const RES_SCALE_SIGN_FLAG_OFFSET: usize = 175;
const CU_CHROMA_QP_OFFSET_FLAG_OFFSET: usize = 177;
const CU_CHROMA_QP_OFFSET_IDX_OFFSET: usize = 178;
const NUM_CONTEXTS: usize = 179;

/// I-slice (initType = 0) CABAC initValue table (ITU-T H.265 Tables 9-5..9-37).
#[rustfmt::skip]
const CABAC_INIT_I: [u8; NUM_CONTEXTS] = [
    153, 200, 139, 141, 157, 154, 154, 154, 154, 154, 154, 154, 154, 184, 154, 154, 154, 184, 63,
    139, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 154, 153,
    138, 138, 111, 141, 94, 138, 182, 154, 154, 139, 139, 139, 139, 139, 139, 110, 110, 124, 125,
    140, 153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63, 110, 110, 124, 125, 140,
    153, 125, 127, 140, 109, 111, 143, 127, 111, 79, 108, 123, 63, 91, 171, 134, 141, 111, 111,
    125, 110, 110, 94, 124, 108, 124, 107, 125, 141, 179, 153, 125, 107, 125, 141, 179, 153, 125,
    107, 125, 141, 179, 153, 125, 140, 139, 182, 182, 152, 136, 152, 136, 153, 136, 139, 111, 136,
    139, 111, 141, 111, 140, 92, 137, 138, 140, 152, 138, 139, 153, 74, 149, 92, 139, 107, 122,
    152, 140, 179, 166, 182, 140, 227, 122, 197, 138, 153, 136, 167, 152, 152, 154, 154, 154, 154,
    154, 154, 154, 154, 154, 154, 154, 154,
];

#[rustfmt::skip]
const LPS_RANGE: [[u8; 4]; 64] = [
    [128, 176, 208, 240], [128, 167, 197, 227], [128, 158, 187, 216], [123, 150, 178, 205],
    [116, 142, 169, 195], [111, 135, 160, 185], [105, 128, 152, 175], [100, 122, 144, 166],
    [ 95, 116, 137, 158], [ 90, 110, 130, 150], [ 85, 104, 123, 142], [ 81,  99, 117, 135],
    [ 77,  94, 111, 128], [ 73,  89, 105, 122], [ 69,  85, 100, 116], [ 66,  80,  95, 110],
    [ 62,  76,  90, 104], [ 59,  72,  86,  99], [ 56,  69,  81,  94], [ 53,  65,  77,  89],
    [ 51,  62,  73,  85], [ 48,  59,  69,  80], [ 46,  56,  66,  76], [ 43,  53,  63,  72],
    [ 41,  50,  59,  69], [ 39,  48,  56,  65], [ 37,  45,  54,  62], [ 35,  43,  51,  59],
    [ 33,  41,  48,  56], [ 32,  39,  46,  53], [ 30,  37,  43,  50], [ 29,  35,  41,  48],
    [ 27,  33,  39,  45], [ 26,  31,  37,  43], [ 24,  30,  35,  41], [ 23,  28,  33,  39],
    [ 22,  27,  32,  37], [ 21,  26,  30,  35], [ 20,  24,  29,  33], [ 19,  23,  27,  31],
    [ 18,  22,  26,  30], [ 17,  21,  25,  28], [ 16,  20,  23,  27], [ 15,  19,  22,  25],
    [ 14,  18,  21,  24], [ 14,  17,  20,  23], [ 13,  16,  19,  22], [ 12,  15,  18,  21],
    [ 12,  14,  17,  20], [ 11,  14,  16,  19], [ 11,  13,  15,  18], [ 10,  12,  15,  17],
    [ 10,  12,  14,  16], [  9,  11,  13,  15], [  9,  11,  12,  14], [  8,  10,  12,  14],
    [  8,   9,  11,  13], [  7,   9,  11,  12], [  7,   9,  10,  12], [  7,   8,  10,  11],
    [  6,   8,   9,  11], [  6,   7,   9,  10], [  6,   7,   8,   9], [  2,   2,   2,   2],
];

#[rustfmt::skip]
const NEXT_STATE_LPS: [u8; 64] = [
     0,  0,  1,  2,  2,  4,  4,  5,  6,  7,  8,  9,  9, 11, 11, 12,
    13, 13, 15, 15, 16, 16, 18, 18, 19, 19, 21, 21, 22, 22, 23, 24,
    24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32, 32, 33,
    33, 33, 34, 34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63,
];

#[rustfmt::skip]
const NEXT_STATE_MPS: [u8; 64] = [
     1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 62, 63,
];

const fn norm_shift(v: u16) -> u16 {
    let mut r = v;
    let mut n = 0;
    while r < 256 && n < 8 {
        r <<= 1;
        n += 1;
    }
    n
}

static LPS_PACKED: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut q = 0;
    while q < 4 {
        let mut p = 0;
        while p < 64 {
            let lps = LPS_RANGE[p][q] as u32;
            let shift = norm_shift(lps as u16) as u32;
            t[q * 64 + p] = lps | (shift << 8) | ((lps << shift) << 16);
            p += 1;
        }
        q += 1;
    }
    t
};

static MLPS_STATE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut s = 0;
    while s < 128 {
        let p = s >> 1;
        let mps = s as u8 & 1;
        t[s + 128] = (NEXT_STATE_MPS[p] << 1) | mps;
        let flipped = if p == 0 { 1 - mps } else { mps };
        t[127 - s] = (NEXT_STATE_LPS[p] << 1) | flipped;
        s += 1;
    }
    t
};

const CTX_IDX_MAP_4X4: [u8; 15] = [0, 1, 4, 5, 2, 3, 4, 5, 6, 6, 8, 8, 7, 7, 8];

#[rustfmt::skip]
const DIAG_SCAN4X4_X: [u8; 16] = [0, 0, 1, 0, 1, 2, 0, 1, 2, 3, 1, 2, 3, 2, 3, 3];
#[rustfmt::skip]
const DIAG_SCAN4X4_Y: [u8; 16] = [0, 1, 0, 2, 1, 0, 3, 2, 1, 0, 3, 2, 1, 3, 2, 3];

#[rustfmt::skip]
const DIAG_SCAN8X8_X: [u8; 64] = [
    0, 0, 1, 0, 1, 2, 0, 1, 2, 3, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 5, 0, 1, 2, 3, 4, 5, 6, 0, 1, 2, 3,
    4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7, 2, 3, 4, 5, 6, 7, 3, 4, 5, 6, 7, 4, 5, 6, 7, 5, 6, 7, 6, 7, 7,
];
#[rustfmt::skip]
const DIAG_SCAN8X8_Y: [u8; 64] = [
    0, 1, 0, 2, 1, 0, 3, 2, 1, 0, 4, 3, 2, 1, 0, 5, 4, 3, 2, 1, 0, 6, 5, 4, 3, 2, 1, 0, 7, 6, 5, 4,
    3, 2, 1, 0, 7, 6, 5, 4, 3, 2, 1, 7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 7, 6, 5, 4, 7, 6, 5, 7, 6, 7,
];

const MODE_422: [u32; 35] = [
    0, 1, 2, 2, 2, 2, 3, 5, 7, 8, 10, 12, 13, 15, 17, 18, 19, 20, 21, 22, 23, 23, 24, 24, 25, 25,
    26, 27, 27, 28, 28, 29, 29, 30, 31,
];

// ============================================================================
// RBSP / Emulation prevention + BitReader
// ============================================================================

/// Strip `00 00 03` emulation prevention bytes, returning `(rbsp, removed_raw_positions)`.
fn strip_epb(nal: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut rbsp = Vec::with_capacity(nal.len());
    let mut removed = Vec::new();
    let mut zeros = 0u32;
    for (i, &b) in nal.iter().enumerate() {
        if zeros >= 2 && b == 3 {
            removed.push(i);
            zeros = 0;
            continue;
        }
        rbsp.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    (rbsp, removed)
}

fn escaped_offset(unesc: usize, removed: &[usize]) -> usize {
    let mut k = 0usize;
    while k < removed.len() && removed[k] - k <= unesc {
        k += 1;
    }
    unesc + k
}

fn unescaped_offset(esc: usize, removed: &[usize]) -> usize {
    let k = removed.partition_point(|&r| r < esc);
    esc.saturating_sub(k)
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    overrun: bool,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            bit_pos: 0,
            overrun: false,
        }
    }

    fn position(&self) -> usize {
        self.bit_pos
    }

    fn byte_aligned(&self) -> bool {
        (self.bit_pos & 7) == 0
    }

    fn bit(&mut self) -> u32 {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.data.len() {
            self.overrun = true;
            self.bit_pos += 1;
            return 0;
        }
        let b = (self.data[byte_idx] >> (7 - (self.bit_pos & 7))) & 1;
        self.bit_pos += 1;
        b as u32
    }

    fn flag(&mut self) -> bool {
        self.bit() != 0
    }

    fn bits(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit();
        }
        v
    }

    fn skip(&mut self, n: usize) {
        self.bit_pos = self.bit_pos.saturating_add(n);
        if self.bit_pos > self.data.len() * 8 {
            self.overrun = true;
        }
    }

    fn ue(&mut self) -> Result<u32, &'static str> {
        let mut zeros = 0u32;
        while self.bit() == 0 {
            zeros += 1;
            if zeros > 31 || self.overrun {
                return Err("ue(v) overflow");
            }
        }
        if zeros == 0 {
            return Ok(0);
        }
        let suffix = self.bits(zeros);
        let base = 1u32.checked_shl(zeros).ok_or("ue(v) overflow")?;
        base.checked_sub(1)
            .and_then(|b| b.checked_add(suffix))
            .ok_or("ue(v) overflow")
    }

    fn se(&mut self) -> Result<i32, &'static str> {
        let u = self.ue()?;
        let mag = ((u + 1) >> 1) as i32;
        if u & 1 == 1 { Ok(mag) } else { Ok(-mag) }
    }

    fn byte_alignment(&mut self) -> Result<(), &'static str> {
        if self.bit() != 1 {
            return Err("byte_alignment stop bit 0");
        }
        while !self.byte_aligned() {
            if self.bit() != 0 {
                return Err("byte_alignment non-zero pad");
            }
        }
        if self.overrun {
            return Err("byte_alignment overrun");
        }
        Ok(())
    }
}

// ============================================================================
// CABAC Engine (ITU-T H.265 §9.3.4.3)
// ============================================================================

#[inline]
fn init_ctx_hevc(init_value: u8, qp: i32) -> u8 {
    let slope = ((init_value >> 4) as i32) * 5 - 45;
    let offset = (((init_value & 15) as i32) << 3) - 16;
    let pre = (((slope * qp.clamp(0, 51)) >> 4) + offset).clamp(1, 126);
    if pre <= 63 {
        ((63 - pre) << 1) as u8
    } else {
        (((pre - 64) << 1) | 1) as u8
    }
}

#[derive(Clone)]
struct Contexts {
    c: [u8; NUM_CONTEXTS],
    stat_coeff: [u8; 4],
}

impl Contexts {
    fn new_i_slice(qp: i32) -> Self {
        let mut c = [0u8; NUM_CONTEXTS];
        for i in 0..NUM_CONTEXTS {
            c[i] = init_ctx_hevc(CABAC_INIT_I[i], qp);
        }
        Self {
            c,
            stat_coeff: [0; 4],
        }
    }
}

struct Cabac<'a> {
    data: &'a [u8],
    pos: usize,
    low: u64,
    bits: u32,
    range: u32,
    fetched: u64,
}

impl<'a> Cabac<'a> {
    fn new(data: &'a [u8], start_byte: usize) -> Self {
        let mut c = Self {
            data,
            pos: 0,
            low: 0,
            bits: 0,
            range: 510,
            fetched: 0,
        };
        c.start_at(start_byte);
        c
    }

    fn start_at(&mut self, byte: usize) {
        self.pos = byte;
        self.low = 0;
        self.bits = 0;
        self.fetched = (byte as u64) * 8;
        self.range = 510;
        self.refill();
        self.bits -= 9;
    }

    #[inline(always)]
    fn refill(&mut self) {
        let v = match self.data.get(self.pos..self.pos + 4) {
            Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            None => self.refill_end(),
        };
        self.pos += 4;
        self.low = (self.low << 32) | v as u64;
        self.bits += 32;
        self.fetched += 32;
    }

    #[cold]
    #[inline(never)]
    fn refill_end(&self) -> u32 {
        let mut v = 0u32;
        for i in 0..4 {
            v = (v << 8) | self.data.get(self.pos + i).copied().unwrap_or(0) as u32;
        }
        v
    }

    #[inline(always)]
    fn consumed_bits(&self) -> u64 {
        self.fetched - self.bits as u64
    }

    #[inline(always)]
    fn overrun(&self) -> bool {
        self.consumed_bits() > (self.data.len() as u64) * 8
    }

    #[inline(always)]
    fn decision(&mut self, ctx: &mut u8) -> u32 {
        let state = *ctx as u32;
        let entry = LPS_PACKED[((self.range & 0xc0) | (state >> 1)) as usize];
        let mps_range = self.range - (entry & 0xff);
        let scaled = (mps_range as u64) << self.bits;
        let take_lps = self.low >= scaled;
        let mask = 0u32.wrapping_sub(take_lps as u32);
        let mps_shift = (mps_range < 256) as u32;
        let mps_norm = mps_range << mps_shift;
        self.low -= scaled & 0u64.wrapping_sub(take_lps as u64);
        self.range = mps_norm ^ ((mps_norm ^ (entry >> 16)) & mask);
        self.bits -= mps_shift ^ ((mps_shift ^ ((entry >> 8) & 0xff)) & mask);
        let next = (state as u8) ^ (mask as u8);
        *ctx = MLPS_STATE[next.wrapping_add(128) as usize];
        if self.bits < 8 {
            self.refill();
        }
        (next & 1) as u32
    }

    #[inline(always)]
    fn bypass(&mut self) -> u32 {
        self.bits -= 1;
        let scaled = (self.range as u64) << self.bits;
        let bin = (self.low >= scaled) as u64;
        self.low -= scaled & 0u64.wrapping_sub(bin);
        if self.bits < 8 {
            self.refill();
        }
        bin as u32
    }

    #[inline]
    fn bypass_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        if n < 4 {
            let mut v = 0u32;
            for _ in 0..n {
                v = (v << 1) | self.bypass();
            }
            return v;
        }
        if self.bits < n + 1 {
            self.refill();
        }
        let keep = self.bits - n;
        let ext = self.low >> keep;
        let range = self.range as u64;
        let q = ext / range;
        let rem = ext - q * range;
        self.low = (rem << keep) | (self.low & ((1u64 << keep) - 1));
        self.bits = keep;
        if self.bits < 8 {
            self.refill();
        }
        q as u32
    }

    fn bypass_bits_wide(&mut self, n: u32) -> u32 {
        if n <= 16 {
            return self.bypass_bits(n);
        }
        let hi = self.bypass_bits(n - 16);
        (hi << 16) | self.bypass_bits(16)
    }

    #[inline]
    fn align_bypass(&mut self) {
        self.range = 256;
    }

    #[inline]
    fn terminate(&mut self) -> u32 {
        self.range -= 2;
        let scaled = (self.range as u64) << self.bits;
        if self.low >= scaled {
            1
        } else {
            if self.range < 256 {
                self.range <<= 1;
                self.bits -= 1;
                if self.bits < 8 {
                    self.refill();
                }
            }
            0
        }
    }

    /// Check stop/alignment bit (1), zero padding to byte boundary, and either exact next byte
    /// offset (`Some(next)`) or only zero bytes (`cabac_zero_words`) to RBSP end (`None`).
    /// Returns the next byte position on success.
    fn trailing_ok(&self, next: Option<usize>) -> Option<usize> {
        let c = self.consumed_bits();
        if c == 0 {
            return None;
        }
        let last = c - 1;
        let byte = (last / 8) as usize;
        let &b = self.data.get(byte)?;
        let rem = 7 - (last % 8) as u32;
        if (b >> rem) & 1 != 1 {
            return None;
        }
        if rem > 0 && b & ((1u8 << rem) - 1) != 0 {
            return None;
        }
        let end = byte + 1;
        match next {
            Some(n) => (end == n).then_some(end),
            None => self.data[end.min(self.data.len())..]
                .iter()
                .all(|&x| x == 0)
                .then_some(end),
        }
    }
}

// ============================================================================
// SPS / PPS / Slice Header parsing
// ============================================================================

#[derive(Clone, Default)]
struct StRps {
    neg_count: usize,
    pos_count: usize,
}

impl StRps {
    fn num_delta_pocs(&self) -> usize {
        self.neg_count + self.pos_count
    }
}

#[derive(Clone)]
struct Sps {
    id: u32,
    chroma_format_idc: u32,
    separate_colour_plane: bool,
    width: u32,
    height: u32,
    bit_depth_luma: u32,
    bit_depth_chroma: u32,
    log2_max_poc_lsb: u32,
    log2_min_cb_size: u32,
    log2_ctb_size: u32,
    log2_min_tb_size: u32,
    log2_max_tb_size: u32,
    max_th_depth_intra: u32,
    sao_enabled: bool,
    pcm_enabled: bool,
    pcm_bit_depth_luma: u32,
    pcm_bit_depth_chroma: u32,
    log2_min_pcm_cb: u32,
    log2_max_pcm_cb: u32,
    st_rps: Vec<StRps>,
    long_term_ref_pics_present: bool,
    num_lt_ref_pics_sps: usize,
    temporal_mvp_enabled: bool,
    // Range extensions (7.3.2.2.2)
    transform_skip_context: bool,
    implicit_rdpcm: bool,
    extended_precision: bool,
    persistent_rice: bool,
    cabac_bypass_alignment: bool,
    scc_present: bool,
}

impl Sps {
    fn chroma_array_type(&self) -> u32 {
        if self.separate_colour_plane {
            0
        } else {
            self.chroma_format_idc
        }
    }

    fn sub_wh(&self) -> (usize, usize) {
        match self.chroma_array_type() {
            1 => (2, 2),
            2 => (2, 1),
            _ => (1, 1),
        }
    }

    fn ctb_size(&self) -> u32 {
        1 << self.log2_ctb_size
    }

    fn pic_width_in_ctbs(&self) -> u32 {
        self.width.div_ceil(self.ctb_size())
    }

    fn pic_height_in_ctbs(&self) -> u32 {
        self.height.div_ceil(self.ctb_size())
    }

    fn log2_transform_range(&self, bit_depth: u32) -> u32 {
        if self.extended_precision {
            15.max(bit_depth + 6)
        } else {
            15
        }
    }
}

#[derive(Clone)]
struct Pps {
    id: u32,
    sps_id: u32,
    dependent_slice_segments_enabled: bool,
    output_flag_present: bool,
    num_extra_slice_header_bits: u32,
    sign_data_hiding: bool,
    init_qp: i32,
    transform_skip_enabled: bool,
    cu_qp_delta_enabled: bool,
    diff_cu_qp_delta_depth: u32,
    slice_chroma_qp_offsets_present: bool,
    transquant_bypass_enabled: bool,
    tiles_enabled: bool,
    entropy_coding_sync: bool,
    num_tile_cols: u32,
    num_tile_rows: u32,
    uniform_spacing: bool,
    col_widths_m1: Vec<u32>,
    row_heights_m1: Vec<u32>,
    loop_filter_across_slices: bool,
    deblocking_override_enabled: bool,
    deblocking_disabled: bool,
    slice_header_extension_present: bool,
    // Range extension
    log2_max_transform_skip_size: u32,
    cross_component_prediction: bool,
    chroma_qp_offset_list: bool,
    diff_cu_chroma_qp_offset_depth: u32,
    chroma_qp_offset_list_len: usize,
    scc_present: bool,
}

fn skip_ptl(r: &mut BitReader, max_sub_layers_minus1: u32) {
    // general profile + tier + compat + constraint flags = 88 bits + 8-bit level
    r.skip(96);
    let mut sub_profile = [false; 8];
    let mut sub_level = [false; 8];
    for i in 0..max_sub_layers_minus1 as usize {
        sub_profile[i] = r.flag();
        sub_level[i] = r.flag();
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.skip(2);
        }
    }
    for i in 0..max_sub_layers_minus1 as usize {
        if sub_profile[i] {
            r.skip(88);
        }
        if sub_level[i] {
            r.skip(8);
        }
    }
}

fn skip_scaling_list_data(r: &mut BitReader) -> Result<(), &'static str> {
    for size_id in 0..4usize {
        let step = if size_id == 3 { 3 } else { 1 };
        let mut matrix_id = 0usize;
        while matrix_id < 6 {
            let pred_mode = r.flag();
            if !pred_mode {
                let _ = r.ue()?;
            } else {
                let coef_num = 64usize.min(1 << (4 + (size_id << 1)));
                if size_id > 1 {
                    let _ = r.se()?;
                }
                for _ in 0..coef_num {
                    let _ = r.se()?;
                }
            }
            matrix_id += step;
        }
    }
    Ok(())
}

fn parse_st_rps_counts(
    r: &mut BitReader,
    idx: usize,
    num_sets: usize,
    sets: &[StRps],
) -> Result<StRps, &'static str> {
    let inter = if idx != 0 { r.flag() } else { false };
    if inter {
        let delta_idx = if idx == num_sets {
            r.ue()? as usize + 1
        } else {
            1
        };
        if delta_idx > idx {
            return Err("st_rps delta_idx out of range");
        }
        let ref_set = &sets[idx - delta_idx];
        let _sign = r.bit();
        let _abs = r.ue()?;
        let n = ref_set.num_delta_pocs();
        let mut kept = 0usize;
        for _ in 0..=n {
            let used = r.flag();
            let use_delta = if !used { r.flag() } else { true };
            if use_delta {
                kept += 1;
            }
        }
        if kept > 16 {
            return Err("st_rps too large");
        }
        // Only total count matters for subsequent inter-RPS references.
        Ok(StRps {
            neg_count: kept,
            pos_count: 0,
        })
    } else {
        let num_neg = r.ue()? as usize;
        let num_pos = r.ue()? as usize;
        if num_neg > 16 || num_pos > 16 || num_neg + num_pos > 16 {
            return Err("st_rps count out of range");
        }
        for _ in 0..num_neg {
            let _ = r.ue()?;
            let _ = r.bit();
        }
        for _ in 0..num_pos {
            let _ = r.ue()?;
            let _ = r.bit();
        }
        Ok(StRps {
            neg_count: num_neg,
            pos_count: num_pos,
        })
    }
}

fn skip_sub_layer_hrd(r: &mut BitReader, cpb_cnt: u32, sub_pic: bool) -> Result<(), &'static str> {
    for _ in 0..cpb_cnt {
        let _ = r.ue()?;
        let _ = r.ue()?;
        if sub_pic {
            let _ = r.ue()?;
            let _ = r.ue()?;
        }
        r.bit();
    }
    Ok(())
}

fn skip_hrd(r: &mut BitReader, max_sub_layers_minus1: u32) -> Result<(), &'static str> {
    let nal_hrd = r.flag();
    let vcl_hrd = r.flag();
    let mut sub_pic = false;
    if nal_hrd || vcl_hrd {
        sub_pic = r.flag();
        if sub_pic {
            r.skip(19);
        }
        r.skip(8);
        if sub_pic {
            r.skip(4);
        }
        r.skip(15);
    }
    for _ in 0..=max_sub_layers_minus1 {
        let fixed_general = r.flag();
        let fixed_within_cvs = if !fixed_general { r.flag() } else { true };
        let mut low_delay = false;
        if fixed_within_cvs {
            let _ = r.ue()?;
        } else {
            low_delay = r.flag();
        }
        let cpb_cnt = if !low_delay { r.ue()? + 1 } else { 1 };
        if cpb_cnt > 32 {
            return Err("hrd cpb_cnt out of range");
        }
        if nal_hrd {
            skip_sub_layer_hrd(r, cpb_cnt, sub_pic)?;
        }
        if vcl_hrd {
            skip_sub_layer_hrd(r, cpb_cnt, sub_pic)?;
        }
    }
    Ok(())
}

fn skip_vui(r: &mut BitReader, max_sub_layers_minus1: u32) -> Result<(), &'static str> {
    if r.flag() {
        let idc = r.bits(8);
        if idc == 255 {
            r.skip(32);
        }
    }
    if r.flag() {
        r.bit();
    }
    if r.flag() {
        r.skip(4);
        if r.flag() {
            r.skip(24);
        }
    }
    if r.flag() {
        let _ = r.ue()?;
        let _ = r.ue()?;
    }
    r.skip(3);
    if r.flag() {
        for _ in 0..4 {
            let _ = r.ue()?;
        }
    }
    if r.flag() {
        r.skip(64);
        if r.flag() {
            let _ = r.ue()?;
        }
        if r.flag() {
            skip_hrd(r, max_sub_layers_minus1)?;
        }
    }
    if r.flag() {
        r.skip(3);
        for _ in 0..5 {
            let _ = r.ue()?;
        }
    }
    Ok(())
}

fn parse_sps(nal: &[u8]) -> Result<Sps, &'static str> {
    if nal.len() < 3 {
        return Err("SPS too short");
    }
    let (rbsp, _) = strip_epb(&nal[2..]);
    let mut r = BitReader::new(&rbsp);
    let _vps_id = r.bits(4);
    let max_sub_layers_minus1 = r.bits(3);
    if max_sub_layers_minus1 > 6 {
        return Err("sps_max_sub_layers_minus1 out of range");
    }
    let _temporal_nesting = r.flag();
    skip_ptl(&mut r, max_sub_layers_minus1);
    let id = r.ue()?;
    if id > 15 {
        return Err("sps_id out of range");
    }
    let chroma_format_idc = r.ue()?;
    if chroma_format_idc > 3 {
        return Err("chroma_format_idc out of range");
    }
    let separate_colour_plane = if chroma_format_idc == 3 {
        r.flag()
    } else {
        false
    };
    let width = r.ue()?;
    let height = r.ue()?;
    if width == 0 || height == 0 || width > 16888 || height > 16888 {
        return Err("picture size out of range");
    }
    if r.flag() {
        for _ in 0..4 {
            let _ = r.ue()?;
        }
    }
    let bit_depth_luma = r.ue()? + 8;
    let bit_depth_chroma = r.ue()? + 8;
    if bit_depth_luma > 16 || bit_depth_chroma > 16 {
        return Err("bit depth out of range");
    }
    let log2_max_poc_lsb = r.ue()? + 4;
    if log2_max_poc_lsb > 16 {
        return Err("log2_max_poc_lsb out of range");
    }
    let sub_layer_ordering = r.flag();
    let start = if sub_layer_ordering {
        0
    } else {
        max_sub_layers_minus1
    };
    for _ in start..=max_sub_layers_minus1 {
        let _ = r.ue()?;
        let _ = r.ue()?;
        let _ = r.ue()?;
    }
    let log2_min_cb_size = r.ue()? + 3;
    let log2_ctb_size = log2_min_cb_size + r.ue()?;
    let log2_min_tb_size = r.ue()? + 2;
    let log2_max_tb_size = log2_min_tb_size + r.ue()?;
    if !(4..=6).contains(&log2_ctb_size) || log2_min_cb_size > log2_ctb_size {
        return Err("coding block sizes out of range");
    }
    if log2_max_tb_size > 5
        || log2_min_tb_size >= log2_min_cb_size
        || log2_max_tb_size > log2_ctb_size
    {
        return Err("transform block sizes out of range");
    }
    let _max_th_depth_inter = r.ue()?;
    let max_th_depth_intra = r.ue()?;
    if r.flag() && r.flag() {
        skip_scaling_list_data(&mut r)?;
    }
    let _amp_enabled = r.flag();
    let sao_enabled = r.flag();
    let pcm_enabled = r.flag();
    let (mut pcm_bd_l, mut pcm_bd_c, mut pcm_min, mut pcm_max) = (8, 8, 3, 3);
    if pcm_enabled {
        pcm_bd_l = r.bits(4) + 1;
        pcm_bd_c = r.bits(4) + 1;
        pcm_min = r.ue()? + 3;
        pcm_max = pcm_min + r.ue()?;
        let _pcm_lf = r.flag();
        if pcm_bd_l > bit_depth_luma || pcm_bd_c > bit_depth_chroma || pcm_max > log2_ctb_size {
            return Err("PCM params out of range");
        }
    }
    let num_st = r.ue()? as usize;
    if num_st > 64 {
        return Err("num_short_term_ref_pic_sets out of range");
    }
    let mut st_rps = Vec::with_capacity(num_st);
    for i in 0..num_st {
        st_rps.push(parse_st_rps_counts(&mut r, i, num_st, &st_rps)?);
    }
    let long_term_ref_pics_present = r.flag();
    let mut num_lt_ref_pics_sps = 0usize;
    if long_term_ref_pics_present {
        num_lt_ref_pics_sps = r.ue()? as usize;
        if num_lt_ref_pics_sps > 32 {
            return Err("num_long_term_ref_pics_sps out of range");
        }
        for _ in 0..num_lt_ref_pics_sps {
            r.skip(log2_max_poc_lsb as usize + 1);
        }
    }
    let temporal_mvp_enabled = r.flag();
    let _strong_intra_smoothing = r.flag();
    if r.flag() {
        skip_vui(&mut r, max_sub_layers_minus1)?;
    }
    let mut transform_skip_context = false;
    let mut implicit_rdpcm = false;
    let mut extended_precision = false;
    let mut persistent_rice = false;
    let mut cabac_bypass_alignment = false;
    let mut scc_present = false;
    if r.flag() {
        let range = r.flag();
        let _multilayer = r.flag();
        let _ext_3d = r.flag();
        scc_present = r.flag();
        r.skip(4);
        if range {
            let _transform_skip_rot = r.flag();
            transform_skip_context = r.flag();
            implicit_rdpcm = r.flag();
            let _explicit_rdpcm = r.flag();
            extended_precision = r.flag();
            let _intra_smoothing_disabled = r.flag();
            let _high_prec_offsets = r.flag();
            persistent_rice = r.flag();
            cabac_bypass_alignment = r.flag();
        }
    }
    if r.overrun {
        return Err("SPS overrun");
    }
    Ok(Sps {
        id,
        chroma_format_idc,
        separate_colour_plane,
        width,
        height,
        bit_depth_luma,
        bit_depth_chroma,
        log2_max_poc_lsb,
        log2_min_cb_size,
        log2_ctb_size,
        log2_min_tb_size,
        log2_max_tb_size,
        max_th_depth_intra,
        sao_enabled,
        pcm_enabled,
        pcm_bit_depth_luma: pcm_bd_l,
        pcm_bit_depth_chroma: pcm_bd_c,
        log2_min_pcm_cb: pcm_min,
        log2_max_pcm_cb: pcm_max,
        st_rps,
        long_term_ref_pics_present,
        num_lt_ref_pics_sps,
        temporal_mvp_enabled,
        transform_skip_context,
        implicit_rdpcm,
        extended_precision,
        persistent_rice,
        cabac_bypass_alignment,
        scc_present,
    })
}

fn parse_pps(nal: &[u8]) -> Result<Pps, &'static str> {
    if nal.len() < 3 {
        return Err("PPS too short");
    }
    let (rbsp, _) = strip_epb(&nal[2..]);
    let mut r = BitReader::new(&rbsp);
    let id = r.ue()?;
    if id > 63 {
        return Err("pps_id out of range");
    }
    let sps_id = r.ue()?;
    if sps_id > 15 {
        return Err("pps.sps_id out of range");
    }
    let dependent_slice_segments_enabled = r.flag();
    let output_flag_present = r.flag();
    let num_extra_slice_header_bits = r.bits(3);
    let sign_data_hiding = r.flag();
    let _cabac_init_present = r.flag();
    let num_ref_l0 = r.ue()? + 1;
    let num_ref_l1 = r.ue()? + 1;
    if num_ref_l0 > 15 || num_ref_l1 > 15 {
        return Err("pps num_ref_idx out of range");
    }
    let init_qp = r.se()? + 26;
    let _constrained_intra = r.flag();
    let transform_skip_enabled = r.flag();
    let cu_qp_delta_enabled = r.flag();
    let diff_cu_qp_delta_depth = if cu_qp_delta_enabled { r.ue()? } else { 0 };
    let cb_off = r.se()?;
    let cr_off = r.se()?;
    if !(-12..=12).contains(&cb_off) || !(-12..=12).contains(&cr_off) {
        return Err("pps chroma qp offset out of range");
    }
    let slice_chroma_qp_offsets_present = r.flag();
    let _wp = r.flag();
    let _wbp = r.flag();
    let transquant_bypass_enabled = r.flag();
    let tiles_enabled = r.flag();
    let entropy_coding_sync = r.flag();
    let (mut num_tile_cols, mut num_tile_rows, mut uniform_spacing) = (1, 1, true);
    let mut col_widths_m1 = Vec::new();
    let mut row_heights_m1 = Vec::new();
    if tiles_enabled {
        num_tile_cols = r.ue()? + 1;
        num_tile_rows = r.ue()? + 1;
        if num_tile_cols > 20 || num_tile_rows > 22 {
            return Err("tile count out of range");
        }
        uniform_spacing = r.flag();
        if !uniform_spacing {
            for _ in 0..(num_tile_cols - 1) {
                col_widths_m1.push(r.ue()?);
            }
            for _ in 0..(num_tile_rows - 1) {
                row_heights_m1.push(r.ue()?);
            }
        }
        let _lf_across_tiles = r.flag();
    }
    let loop_filter_across_slices = r.flag();
    let mut deblocking_override_enabled = false;
    let mut deblocking_disabled = false;
    if r.flag() {
        deblocking_override_enabled = r.flag();
        deblocking_disabled = r.flag();
        if !deblocking_disabled {
            let b = r.se()? * 2;
            let t = r.se()? * 2;
            if !(-12..=12).contains(&b) || !(-12..=12).contains(&t) {
                return Err("pps deblocking offsets out of range");
            }
        }
    }
    if r.flag() {
        skip_scaling_list_data(&mut r)?;
    }
    let _lists_mod = r.flag();
    let _log2_par_merge = r.ue()?;
    let slice_header_extension_present = r.flag();
    let mut log2_max_transform_skip_size = 2;
    let mut cross_component_prediction = false;
    let mut chroma_qp_offset_list = false;
    let mut diff_cu_chroma_qp_offset_depth = 0;
    let mut chroma_qp_offset_list_len = 0;
    let mut scc_present = false;
    if r.flag() {
        let range_ext = r.flag();
        let _multilayer = r.flag();
        let _ext_3d = r.flag();
        scc_present = r.flag();
        r.skip(4);
        if range_ext {
            if transform_skip_enabled {
                log2_max_transform_skip_size = r.ue()? + 2;
            }
            cross_component_prediction = r.flag();
            chroma_qp_offset_list = r.flag();
            if chroma_qp_offset_list {
                diff_cu_chroma_qp_offset_depth = r.ue()?;
                let len = r.ue()? + 1;
                if len > 6 {
                    return Err("chroma_qp_offset_list_len out of range");
                }
                chroma_qp_offset_list_len = len as usize;
                for _ in 0..len {
                    let cb = r.se()?;
                    let cr = r.se()?;
                    if !(-12..=12).contains(&cb) || !(-12..=12).contains(&cr) {
                        return Err("chroma_qp_offset_list out of range");
                    }
                }
            }
            let sy = r.ue()?;
            let sc = r.ue()?;
            if log2_max_transform_skip_size > 5 || sy > 6 || sc > 6 {
                return Err("pps range ext out of range");
            }
        }
    }
    if r.overrun {
        return Err("PPS overrun");
    }
    Ok(Pps {
        id,
        sps_id,
        dependent_slice_segments_enabled,
        output_flag_present,
        num_extra_slice_header_bits,
        sign_data_hiding,
        init_qp,
        transform_skip_enabled,
        cu_qp_delta_enabled,
        diff_cu_qp_delta_depth,
        slice_chroma_qp_offsets_present,
        transquant_bypass_enabled,
        tiles_enabled,
        entropy_coding_sync,
        num_tile_cols,
        num_tile_rows,
        uniform_spacing,
        col_widths_m1,
        row_heights_m1,
        loop_filter_across_slices,
        deblocking_override_enabled,
        deblocking_disabled,
        slice_header_extension_present,
        log2_max_transform_skip_size,
        cross_component_prediction,
        chroma_qp_offset_list,
        diff_cu_chroma_qp_offset_depth,
        chroma_qp_offset_list_len,
        scc_present,
    })
}

#[derive(Clone)]
struct SliceHeader {
    pps_id: u32,
    dependent: bool,
    segment_address: u32,
    sao_luma: bool,
    sao_chroma: bool,
    slice_qp: i32,
    cu_chroma_qp_offset_enabled: bool,
    entry_points: Vec<u32>,
    data_byte_offset_rbsp: usize,
}

fn parse_entry_points(r: &mut BitReader, pps: &Pps) -> Result<Vec<u32>, &'static str> {
    let mut entry_points = Vec::new();
    if pps.tiles_enabled || pps.entropy_coding_sync {
        let n = r.ue()?;
        if n > 440 * 4 {
            return Err("num_entry_point_offsets out of range");
        }
        if n > 0 {
            let len = r.ue()? + 1;
            if len > 32 {
                return Err("offset_len_minus1 out of range");
            }
            let mut acc = 0u32;
            for _ in 0..n {
                let v = r.bits(len).checked_add(1).ok_or("entry_point overflow")?;
                acc = acc.checked_add(v).ok_or("entry_point overflow")?;
                entry_points.push(acc);
            }
        }
    }
    Ok(entry_points)
}

enum SliceHeaderParse {
    Ok(SliceHeader),
    Invalid(&'static str),
    Unsupported(&'static str),
}

fn parse_slice_header(
    rbsp: &[u8],
    nal_type: u8,
    sps_map: &BTreeMap<u32, Sps>,
    pps_map: &BTreeMap<u32, Pps>,
    prev_independent: Option<&SliceHeader>,
) -> SliceHeaderParse {
    let mut r = BitReader::new(rbsp);
    r.skip(16); // NAL header
    let first_slice_segment_in_pic = r.flag();
    if (16..=23).contains(&nal_type) {
        let _no_output_of_prior_pics = r.flag();
    }
    let Ok(pps_id) = r.ue() else {
        return SliceHeaderParse::Invalid("bad slice_pic_parameter_set_id");
    };
    let Some(pps) = pps_map.get(&pps_id) else {
        return SliceHeaderParse::Invalid("unknown PPS id");
    };
    let Some(sps) = sps_map.get(&pps.sps_id) else {
        return SliceHeaderParse::Invalid("unknown SPS id");
    };
    if sps.scc_present || pps.scc_present {
        return SliceHeaderParse::Unsupported("HEVC SCC extension");
    }
    if sps.separate_colour_plane {
        return SliceHeaderParse::Unsupported("HEVC separate_colour_plane");
    }
    let pic_size_in_ctbs = sps.pic_width_in_ctbs() * sps.pic_height_in_ctbs();
    let mut dependent = false;
    let mut segment_address = 0u32;
    if !first_slice_segment_in_pic {
        if pps.dependent_slice_segments_enabled {
            dependent = r.flag();
        }
        let bits = if pic_size_in_ctbs > 1 {
            32 - (pic_size_in_ctbs - 1).leading_zeros()
        } else {
            0
        };
        if bits > 0 {
            segment_address = r.bits(bits);
        }
        if segment_address >= pic_size_in_ctbs {
            return SliceHeaderParse::Invalid("slice_segment_address out of range");
        }
    }
    if dependent {
        let Some(ind) = prev_independent else {
            return SliceHeaderParse::Invalid("dependent slice without independent");
        };
        let Ok(entry_points) = parse_entry_points(&mut r, pps) else {
            return SliceHeaderParse::Invalid("bad entry_points");
        };
        if pps.slice_header_extension_present {
            let Ok(n) = r.ue() else {
                return SliceHeaderParse::Invalid("bad slice_header_ext");
            };
            if n > 256 {
                return SliceHeaderParse::Invalid("slice_header_ext too long");
            }
            r.skip(n as usize * 8);
        }
        if r.byte_alignment().is_err() {
            return SliceHeaderParse::Invalid("bad dependent slice byte_alignment");
        }
        let mut hdr = ind.clone();
        hdr.dependent = true;
        hdr.segment_address = segment_address;
        hdr.entry_points = entry_points;
        hdr.data_byte_offset_rbsp = r.position() / 8;
        return SliceHeaderParse::Ok(hdr);
    }

    r.skip(pps.num_extra_slice_header_bits as usize);
    let Ok(slice_type) = r.ue() else {
        return SliceHeaderParse::Invalid("bad slice_type");
    };
    if slice_type > 2 {
        return SliceHeaderParse::Invalid("slice_type out of range");
    }
    if slice_type != 2 {
        // IDR/BLA/CRA (16..=21) in non-SCC HEVC must be I-slices (slice_type == 2).
        if (16..=21).contains(&nal_type) {
            return SliceHeaderParse::Invalid("non-I slice_type in IRAP NAL");
        }
        return SliceHeaderParse::Unsupported("non-I slice");
    }
    if pps.output_flag_present {
        r.bit();
    }
    if sps.separate_colour_plane {
        r.skip(2);
    }
    let is_idr = nal_type == 19 || nal_type == 20;
    if !is_idr {
        r.skip(sps.log2_max_poc_lsb as usize);
        let st_from_sps = r.flag();
        let num_sets = sps.st_rps.len();
        if !st_from_sps {
            if parse_st_rps_counts(&mut r, num_sets, num_sets, &sps.st_rps).is_err() {
                return SliceHeaderParse::Invalid("bad slice st_rps");
            }
        } else {
            if num_sets == 0 {
                return SliceHeaderParse::Invalid("st_rps_sps_flag with 0 sets");
            }
            if num_sets > 1 {
                let bits = 32 - ((num_sets as u32) - 1).leading_zeros();
                let idx = r.bits(bits) as usize;
                if idx >= num_sets {
                    return SliceHeaderParse::Invalid("st_rps_idx out of range");
                }
            }
        }
        if sps.long_term_ref_pics_present {
            let num_lt_sps = if sps.num_lt_ref_pics_sps > 0 {
                let Ok(v) = r.ue() else {
                    return SliceHeaderParse::Invalid("bad num_lt_sps");
                };
                if v as usize > sps.num_lt_ref_pics_sps {
                    return SliceHeaderParse::Invalid("num_lt_sps out of range");
                }
                v
            } else {
                0
            };
            let Ok(num_lt_pics) = r.ue() else {
                return SliceHeaderParse::Invalid("bad num_lt_pics");
            };
            if num_lt_sps.saturating_add(num_lt_pics) > 32 {
                return SliceHeaderParse::Invalid("too many lt pics");
            }
            for i in 0..(num_lt_sps + num_lt_pics) {
                if i < num_lt_sps {
                    if sps.num_lt_ref_pics_sps > 1 {
                        let bits = 32 - ((sps.num_lt_ref_pics_sps as u32) - 1).leading_zeros();
                        let idx = r.bits(bits) as usize;
                        if idx >= sps.num_lt_ref_pics_sps {
                            return SliceHeaderParse::Invalid("lt_idx_sps out of range");
                        }
                    }
                } else {
                    r.skip(sps.log2_max_poc_lsb as usize + 1);
                }
                if r.flag() && r.ue().is_err() {
                    return SliceHeaderParse::Invalid("bad delta_poc_msb_cycle_lt");
                }
            }
        }
        if sps.temporal_mvp_enabled {
            r.bit();
        }
    }
    let mut sao_luma = false;
    let mut sao_chroma = false;
    if sps.sao_enabled {
        sao_luma = r.flag();
        if sps.chroma_array_type() != 0 {
            sao_chroma = r.flag();
        }
    }
    // slice_type == I: no ref_idx, mvd_l1_zero, cabac_init, collocated, pred_weight, merge_cand.
    let Ok(qp_delta) = r.se() else {
        return SliceHeaderParse::Invalid("bad slice_qp_delta");
    };
    let slice_qp = pps.init_qp + qp_delta;
    let qp_bd_offset = 6 * (sps.bit_depth_luma as i32 - 8);
    if slice_qp < -qp_bd_offset || slice_qp > 51 {
        return SliceHeaderParse::Invalid("SliceQpY out of range");
    }
    if pps.slice_chroma_qp_offsets_present {
        let (Ok(cb), Ok(cr)) = (r.se(), r.se()) else {
            return SliceHeaderParse::Invalid("bad slice chroma qp offset");
        };
        if !(-12..=12).contains(&cb) || !(-12..=12).contains(&cr) {
            return SliceHeaderParse::Invalid("slice chroma qp offset out of range");
        }
    }
    let mut cu_chroma_qp_offset_enabled = false;
    if pps.chroma_qp_offset_list {
        cu_chroma_qp_offset_enabled = r.flag();
    }
    let mut deblocking_disabled = pps.deblocking_disabled;
    if pps.deblocking_override_enabled && r.flag() {
        deblocking_disabled = r.flag();
        if !deblocking_disabled {
            let (Ok(b), Ok(t)) = (r.se(), r.se()) else {
                return SliceHeaderParse::Invalid("bad deblocking offsets");
            };
            if !(-6..=6).contains(&b) || !(-6..=6).contains(&t) {
                return SliceHeaderParse::Invalid("slice deblocking offsets out of range");
            }
        }
    }
    if pps.loop_filter_across_slices && (sao_luma || sao_chroma || !deblocking_disabled) {
        r.bit();
    }
    let Ok(entry_points) = parse_entry_points(&mut r, pps) else {
        return SliceHeaderParse::Invalid("bad entry_points");
    };
    if pps.slice_header_extension_present {
        let Ok(n) = r.ue() else {
            return SliceHeaderParse::Invalid("bad slice_header_ext");
        };
        if n > 256 {
            return SliceHeaderParse::Invalid("slice_header_ext too long");
        }
        r.skip(n as usize * 8);
    }
    if r.byte_alignment().is_err() {
        return SliceHeaderParse::Invalid("bad slice byte_alignment");
    }
    SliceHeaderParse::Ok(SliceHeader {
        pps_id,
        dependent: false,
        segment_address,
        sao_luma,
        sao_chroma,
        slice_qp,
        cu_chroma_qp_offset_enabled,
        entry_points,
        data_byte_offset_rbsp: r.position() / 8,
    })
}

// ============================================================================
// Tile & Scan geometry
// ============================================================================

struct PicGeom {
    w4: usize,
    h4: usize,
    wc: usize,
    hc: usize,
    log2_ctb: u32,
    col_bd: Vec<usize>,
    ctb_rs_to_ts: Vec<u32>,
    ctb_ts_to_rs: Vec<u32>,
    tile_id_ts: Vec<u16>,
    ctb_tile: Vec<u16>,
    min_tb_addr_zs: Vec<u32>,
}

impl PicGeom {
    fn build(sps: &Sps, pps: &Pps) -> Result<Self, &'static str> {
        let wc = sps.pic_width_in_ctbs() as usize;
        let hc = sps.pic_height_in_ctbs() as usize;
        let log2_ctb = sps.log2_ctb_size;
        let ctb_w4 = 1usize << (log2_ctb - 2);
        let w4 = wc * ctb_w4;
        let h4 = hc * ctb_w4;
        let nc = wc * hc;
        let n4 = w4 * h4;

        let cols = pps.num_tile_cols as usize;
        let rows = pps.num_tile_rows as usize;
        if cols > wc || rows > hc {
            return Err("tiles exceed picture CTBs");
        }
        let mut col_bd = vec![0usize; cols + 1];
        let mut row_bd = vec![0usize; rows + 1];
        if !pps.tiles_enabled {
            col_bd[1] = wc;
            row_bd[1] = hc;
        } else if pps.uniform_spacing {
            for i in 0..=cols {
                col_bd[i] = i * wc / cols;
            }
            for j in 0..=rows {
                row_bd[j] = j * hc / rows;
            }
        } else {
            let mut acc = 0usize;
            for i in 0..(cols - 1) {
                col_bd[i] = acc;
                acc += pps.col_widths_m1[i] as usize + 1;
            }
            if acc >= wc {
                return Err("tile column widths exceed picture");
            }
            col_bd[cols - 1] = acc;
            col_bd[cols] = wc;

            let mut acc_r = 0usize;
            for j in 0..(rows - 1) {
                row_bd[j] = acc_r;
                acc_r += pps.row_heights_m1[j] as usize + 1;
            }
            if acc_r >= hc {
                return Err("tile row heights exceed picture");
            }
            row_bd[rows - 1] = acc_r;
            row_bd[rows] = hc;
        }

        let mut rs_to_ts = vec![0u32; nc];
        let mut ts_to_rs = vec![0u32; nc];
        let mut tile_id_ts = vec![0u16; nc];
        for ctb_rs in 0..nc {
            let tbx = ctb_rs % wc;
            let tby = ctb_rs / wc;
            let mut tx = 0;
            for i in 0..cols {
                if tbx >= col_bd[i] {
                    tx = i;
                }
            }
            let mut ty = 0;
            for j in 0..rows {
                if tby >= row_bd[j] {
                    ty = j;
                }
            }
            let mut ts = 0usize;
            for i in 0..tx {
                ts += (row_bd[ty + 1] - row_bd[ty]) * (col_bd[i + 1] - col_bd[i]);
            }
            for j in 0..ty {
                ts += wc * (row_bd[j + 1] - row_bd[j]);
            }
            ts += (tby - row_bd[ty]) * (col_bd[tx + 1] - col_bd[tx]) + (tbx - col_bd[tx]);
            rs_to_ts[ctb_rs] = ts as u32;
            ts_to_rs[ts] = ctb_rs as u32;
            tile_id_ts[ts] = (ty * cols + tx) as u16;
        }
        let mut ctb_tile = vec![0u16; nc];
        for rs in 0..nc {
            ctb_tile[rs] = tile_id_ts[rs_to_ts[rs] as usize];
        }

        let shift = (log2_ctb - 2) as usize;
        let mut min_tb_addr_zs = vec![0u32; n4];
        for y in 0..h4 {
            for x in 0..w4 {
                let tb_x = (x << 2) >> log2_ctb;
                let tb_y = (y << 2) >> log2_ctb;
                let ctb_rs = tb_y * wc + tb_x;
                let mut v = rs_to_ts[ctb_rs] << (2 * shift);
                for i in 0..shift {
                    let m = 1usize << i;
                    if m & x != 0 {
                        v += (m * m) as u32;
                    }
                    if m & y != 0 {
                        v += (2 * m * m) as u32;
                    }
                }
                min_tb_addr_zs[y * w4 + x] = v;
            }
        }

        Ok(Self {
            w4,
            h4,
            wc,
            hc,
            log2_ctb,
            col_bd,
            ctb_rs_to_ts: rs_to_ts,
            ctb_ts_to_rs: ts_to_rs,
            tile_id_ts,
            ctb_tile,
            min_tb_addr_zs,
        })
    }

    #[inline]
    fn tile_col_idx(&self, rx: usize) -> usize {
        let mut c = 0;
        for i in 0..(self.col_bd.len() - 1) {
            if rx >= self.col_bd[i] {
                c = i;
            }
        }
        c
    }

    #[inline]
    fn tile_col_start(&self, rx: usize) -> usize {
        self.col_bd[self.tile_col_idx(rx)]
    }
}

// ============================================================================
// Sub-block scan tables for residual_coding
// ============================================================================

struct SubBlockTables {
    sig: [[[u8; 16]; 4]; 3],
    inv4: [[u8; 16]; 3],
    ctx4: [[u8; 16]; 3],
    inv_sb: [[[u8; 64]; 4]; 3],
}

#[inline]
fn scan_pos(scan_idx: u32, log2_size: u32, i: usize) -> (usize, usize) {
    match (scan_idx, log2_size) {
        (0, 0) => (0, 0),
        (0, 1) => {
            const X: [usize; 4] = [0, 0, 1, 1];
            const Y: [usize; 4] = [0, 1, 0, 1];
            (X[i], Y[i])
        }
        (0, 2) => (DIAG_SCAN4X4_X[i] as usize, DIAG_SCAN4X4_Y[i] as usize),
        (0, 3) => (DIAG_SCAN8X8_X[i] as usize, DIAG_SCAN8X8_Y[i] as usize),
        (1, l) => {
            let n = 1usize << l;
            (i % n, i / n)
        }
        (2, l) => {
            let n = 1usize << l;
            (i / n, i % n)
        }
        _ => (0, 0),
    }
}

fn sub_block_tables() -> &'static SubBlockTables {
    static T: std::sync::OnceLock<SubBlockTables> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = SubBlockTables {
            sig: [[[0; 16]; 4]; 3],
            inv4: [[0; 16]; 3],
            ctx4: [[0; 16]; 3],
            inv_sb: [[[0; 64]; 4]; 3],
        };
        for scan in 0..3 {
            for log2_sb in 0..4 {
                let w = 1usize << log2_sb;
                for i in 0..w * w {
                    let (x, y) = scan_pos(scan as u32, log2_sb as u32, i);
                    t.inv_sb[scan][log2_sb][y * w + x] = i as u8;
                }
            }
            for n in 0..16 {
                let (xp, yp) = scan_pos(scan as u32, 2, n);
                t.inv4[scan][yp * 4 + xp] = n as u8;
                if n < 15 {
                    t.ctx4[scan][n] = CTX_IDX_MAP_4X4[yp * 4 + xp];
                }
                for prev in 0..4 {
                    t.sig[scan][prev][n] = match prev {
                        0 => {
                            if xp + yp == 0 {
                                2
                            } else if xp + yp < 3 {
                                1
                            } else {
                                0
                            }
                        }
                        1 => {
                            if yp == 0 {
                                2
                            } else if yp == 1 {
                                1
                            } else {
                                0
                            }
                        }
                        2 => {
                            if xp == 0 {
                                2
                            } else if xp == 1 {
                                1
                            } else {
                                0
                            }
                        }
                        _ => 2,
                    };
                }
            }
        }
        t
    })
}

#[inline]
fn last_sig_ctx(c_idx: usize, log2: u32) -> (u32, u32) {
    if c_idx == 0 {
        (3 * (log2 - 2) + ((log2 - 1) >> 2), (log2 + 1) >> 2)
    } else {
        (15, log2 - 2)
    }
}

#[inline]
fn residual_scan_idx(log2: u32, c_idx: usize, chroma_array_type: u32, pred_mode: u32) -> u32 {
    if log2 == 2 || (log2 == 3 && (c_idx == 0 || chroma_array_type == 3)) {
        if (6..=14).contains(&pred_mode) {
            2
        } else if (22..=30).contains(&pred_mode) {
            1
        } else {
            0
        }
    } else {
        0
    }
}

#[inline]
fn intra_chroma_mode(chroma_array_type: u32, luma: u32, syn: u32) -> u32 {
    let m = match syn {
        0 => 0,
        1 => 26,
        2 => 10,
        3 => 1,
        _ => luma,
    };
    let m = if syn < 4 && m == luma { 34 } else { m };
    if chroma_array_type == 2 {
        MODE_422[m as usize]
    } else {
        m
    }
}

// ============================================================================
// Picture syntax state & I-slice CTU parser
// ============================================================================

struct PicState {
    geom: PicGeom,
    ct_depth: Vec<u8>,
    intra_mode: Vec<u8>,
    ctb_slice_addr: Vec<u32>,
    ctb_done: Vec<bool>,
    wpp_cols: usize,
    wpp_ctx: Vec<Option<Contexts>>,
    decoded_ctbs: u32,
}

impl PicState {
    fn new(geom: PicGeom) -> Self {
        let n4 = geom.w4 * geom.h4;
        let nc = geom.wc * geom.hc;
        let wpp_cols = geom.col_bd.len() - 1;
        let wpp_len = geom.hc * wpp_cols;
        Self {
            geom,
            ct_depth: vec![0; n4],
            intra_mode: vec![1; n4], // DC default
            ctb_slice_addr: vec![u32::MAX; nc],
            ctb_done: vec![false; nc],
            wpp_cols,
            wpp_ctx: vec![None; wpp_len],
            decoded_ctbs: 0,
        }
    }

    #[inline]
    fn idx4(&self, x: usize, y: usize) -> usize {
        (y >> 2) * self.geom.w4 + (x >> 2)
    }

    #[inline]
    fn fill4(buf: &mut [u8], w4: usize, x0: usize, y0: usize, w: usize, h: usize, val: u8) {
        let bx0 = x0 >> 2;
        let by0 = y0 >> 2;
        let bw = w.div_ceil(4);
        let bh = h.div_ceil(4);
        for dy in 0..bh {
            let row = (by0 + dy) * w4 + bx0;
            buf[row..row + bw].fill(val);
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn available_at(
        &self,
        pic_w: i32,
        pic_h: i32,
        cur_zs: u32,
        cur_slice_addr: u32,
        cur_tile: u16,
        xn: i32,
        yn: i32,
    ) -> bool {
        if xn < 0 || yn < 0 || xn >= pic_w || yn >= pic_h {
            return false;
        }
        let n_idx4 = self.idx4(xn as usize, yn as usize);
        if self.geom.min_tb_addr_zs[n_idx4] >= cur_zs {
            return false;
        }
        let n_ctb = ((yn as usize) >> self.geom.log2_ctb) * self.geom.wc
            + ((xn as usize) >> self.geom.log2_ctb);
        self.ctb_done[n_ctb]
            && self.ctb_slice_addr[n_ctb] == cur_slice_addr
            && self.geom.ctb_tile[n_ctb] == cur_tile
    }
}

struct CuCtx {
    x0: i32,
    y0: i32,
    log2_cb: u32,
    intra_split: bool,
    max_depth: u32,
    chroma_modes: [u32; 4],
    chroma_syntax: [u32; 4],
    bypass: bool,
}

struct SliceSyntax<'a> {
    sps: &'a Sps,
    pps: &'a Pps,
    hdr: &'a SliceHeader,
    pic: &'a mut PicState,
    cabac: Cabac<'a>,
    cx: Contexts,
    slice_addr: u32,
    ctb_addr_rs: usize,
    is_cu_qp_delta_coded: bool,
    is_cu_chroma_qp_offset_coded: bool,
}

impl<'a> SliceSyntax<'a> {
    #[inline(always)]
    fn bin(&mut self, ctx_idx: usize) -> u32 {
        self.cabac.decision(&mut self.cx.c[ctx_idx])
    }

    fn parse_sao(&mut self, rx: usize, ry: usize) -> Result<(), &'static str> {
        let ctb = self.ctb_addr_rs;
        let wc = self.pic.geom.wc;
        let mut merge_left = false;
        let mut merge_up = false;
        if rx > 0 {
            let left_in_slice = (ctb as u32) > self.slice_addr;
            let left_in_tile = self.pic.geom.ctb_tile[ctb] == self.pic.geom.ctb_tile[ctb - 1];
            if left_in_slice && left_in_tile {
                merge_left = self.bin(SAO_MERGE_FLAG_OFFSET) != 0;
            }
        }
        if ry > 0 && !merge_left {
            let up_in_slice = (ctb - wc) as u32 >= self.slice_addr;
            let up_in_tile = self.pic.geom.ctb_tile[ctb] == self.pic.geom.ctb_tile[ctb - wc];
            if up_in_slice && up_in_tile {
                merge_up = self.bin(SAO_MERGE_FLAG_OFFSET) != 0;
            }
        }
        if merge_left || merge_up {
            return Ok(());
        }
        let ncomp = if self.sps.chroma_array_type() != 0 {
            3
        } else {
            1
        };
        let mut type_idx = [0u32; 3];
        for c_idx in 0..ncomp {
            if !((self.hdr.sao_luma && c_idx == 0) || (self.hdr.sao_chroma && c_idx > 0)) {
                continue;
            }
            let bd = if c_idx == 0 {
                self.sps.bit_depth_luma
            } else {
                self.sps.bit_depth_chroma
            };
            let cmax = (1u32 << (bd.min(10) - 5)) - 1;
            if c_idx == 0 || c_idx == 1 {
                let t = if self.bin(SAO_TYPE_IDX_OFFSET) == 0 {
                    0
                } else if self.cabac.bypass() == 0 {
                    1
                } else {
                    2
                };
                type_idx[c_idx] = t;
                if c_idx == 1 {
                    type_idx[2] = t;
                }
            }
            if type_idx[c_idx] == 0 {
                continue;
            }
            let mut abs = [0u32; 4];
            for a in &mut abs {
                let mut v = 0u32;
                while v < cmax && self.cabac.bypass() != 0 {
                    v += 1;
                }
                *a = v;
            }
            if type_idx[c_idx] == 1 {
                for &a in &abs {
                    if a != 0 {
                        let _ = self.cabac.bypass();
                    }
                }
                let _ = self.cabac.bypass_bits(5);
            } else if c_idx == 0 || c_idx == 1 {
                let _ = self.cabac.bypass_bits(2);
            }
        }
        Ok(())
    }

    fn decode_ctu(&mut self, ctb_addr_rs: usize) -> Result<(), &'static str> {
        self.ctb_addr_rs = ctb_addr_rs;
        let wc = self.pic.geom.wc;
        let rx = ctb_addr_rs % wc;
        let ry = ctb_addr_rs / wc;
        self.pic.ctb_slice_addr[ctb_addr_rs] = self.slice_addr;
        // Mark current CTB done so intra-CTB neighbor z-scan availability succeeds.
        self.pic.ctb_done[ctb_addr_rs] = true;
        if self.hdr.sao_luma || self.hdr.sao_chroma {
            self.parse_sao(rx, ry)?;
        }
        let log2 = self.sps.log2_ctb_size;
        let x0 = (rx << log2) as i32;
        let y0 = (ry << log2) as i32;
        self.coding_quadtree(x0, y0, log2, 0)?;
        if self.cabac.overrun() {
            return Err("CABAC overrun in CTU");
        }
        Ok(())
    }

    fn coding_quadtree(
        &mut self,
        x0: i32,
        y0: i32,
        log2_cb: u32,
        depth: u32,
    ) -> Result<(), &'static str> {
        let size = 1i32 << log2_cb;
        let (pw, ph) = (self.sps.width as i32, self.sps.height as i32);
        let split = if x0 + size <= pw && y0 + size <= ph && log2_cb > self.sps.log2_min_cb_size {
            let cur_zs = self.pic.geom.min_tb_addr_zs[self.pic.idx4(x0 as usize, y0 as usize)];
            let cur_tile = self.pic.geom.ctb_tile[self.ctb_addr_rs];
            let mut inc = 0usize;
            if self
                .pic
                .available_at(pw, ph, cur_zs, self.slice_addr, cur_tile, x0 - 1, y0)
                && self.pic.ct_depth[self.pic.idx4((x0 - 1) as usize, y0 as usize)] as u32 > depth
            {
                inc += 1;
            }
            if self
                .pic
                .available_at(pw, ph, cur_zs, self.slice_addr, cur_tile, x0, y0 - 1)
                && self.pic.ct_depth[self.pic.idx4(x0 as usize, (y0 - 1) as usize)] as u32 > depth
            {
                inc += 1;
            }
            self.bin(SPLIT_CODING_UNIT_FLAG_OFFSET + inc) != 0
        } else {
            log2_cb > self.sps.log2_min_cb_size
        };

        if self.hdr.cu_chroma_qp_offset_enabled
            && log2_cb >= self.sps.log2_ctb_size - self.pps.diff_cu_chroma_qp_offset_depth
        {
            self.is_cu_chroma_qp_offset_coded = false;
        }
        if self.pps.cu_qp_delta_enabled
            && log2_cb >= self.sps.log2_ctb_size - self.pps.diff_cu_qp_delta_depth
        {
            self.is_cu_qp_delta_coded = false;
        }

        if split {
            let half = size / 2;
            let x1 = x0 + half;
            let y1 = y0 + half;
            self.coding_quadtree(x0, y0, log2_cb - 1, depth + 1)?;
            if x1 < pw {
                self.coding_quadtree(x1, y0, log2_cb - 1, depth + 1)?;
            }
            if y1 < ph {
                self.coding_quadtree(x0, y1, log2_cb - 1, depth + 1)?;
            }
            if x1 < pw && y1 < ph {
                self.coding_quadtree(x1, y1, log2_cb - 1, depth + 1)?;
            }
        } else {
            self.coding_unit(x0, y0, log2_cb, depth)?;
        }
        Ok(())
    }

    fn mpm_candidates(&self, xp: i32, yp: i32) -> [u32; 3] {
        let (pw, ph) = (self.sps.width as i32, self.sps.height as i32);
        let cur_zs = self.pic.geom.min_tb_addr_zs[self.pic.idx4(xp as usize, yp as usize)];
        let cur_tile = self.pic.geom.ctb_tile[self.ctb_addr_rs];
        let ctb_y0 = (yp >> self.sps.log2_ctb_size) << self.sps.log2_ctb_size;
        let cand = |xn: i32, yn: i32, is_above: bool| -> u32 {
            if is_above && yn < ctb_y0 {
                return 1;
            }
            if !self
                .pic
                .available_at(pw, ph, cur_zs, self.slice_addr, cur_tile, xn, yn)
            {
                return 1;
            }
            self.pic.intra_mode[self.pic.idx4(xn as usize, yn as usize)] as u32
        };
        let a = cand(xp - 1, yp, false);
        let b = cand(xp, yp - 1, true);
        if a == b {
            if a < 2 {
                [0, 1, 26]
            } else {
                [a, 2 + ((a + 29) % 32), 2 + ((a - 2 + 1) % 32)]
            }
        } else {
            let c = if a != 0 && b != 0 {
                0
            } else if a != 1 && b != 1 {
                1
            } else {
                26
            };
            [a, b, c]
        }
    }

    fn skip_pcm(&mut self, x0: i32, y0: i32, log2_cb: u32) -> Result<(), &'static str> {
        let n = 1usize << log2_cb;
        // After pcm_flag == 1 (terminate), align to next byte boundary with zero bits.
        let c = self.cabac.consumed_bits() as usize;
        let mut r = BitReader::new(self.cabac.data);
        r.skip(c);
        while !r.byte_aligned() {
            if r.bit() != 0 {
                return Err("non-zero pcm_alignment_zero_bit");
            }
        }
        let mut sample_bits = n * n * self.sps.pcm_bit_depth_luma as usize;
        if self.sps.chroma_array_type() != 0 {
            let (sw, sh) = self.sps.sub_wh();
            sample_bits += 2 * (n / sw) * (n / sh) * self.sps.pcm_bit_depth_chroma as usize;
        }
        r.skip(sample_bits);
        if r.overrun {
            return Err("PCM samples truncated");
        }
        let next_byte = r.position().div_ceil(8);
        if next_byte > self.cabac.data.len() {
            return Err("PCM reinit past end");
        }
        self.cabac.start_at(next_byte);
        let w4 = self.pic.geom.w4;
        PicState::fill4(
            &mut self.pic.intra_mode,
            w4,
            x0 as usize,
            y0 as usize,
            n,
            n,
            1,
        );
        Ok(())
    }

    fn coding_unit(
        &mut self,
        x0: i32,
        y0: i32,
        log2_cb: u32,
        depth: u32,
    ) -> Result<(), &'static str> {
        let n = 1i32 << log2_cb;
        let (pw, ph) = (self.sps.width as i32, self.sps.height as i32);
        let w4 = self.pic.geom.w4;
        let cw = n.min(pw - x0) as usize;
        let ch = n.min(ph - y0) as usize;

        let bypass = if self.pps.transquant_bypass_enabled {
            self.bin(CU_TRANSQUANT_BYPASS_FLAG_OFFSET) != 0
        } else {
            false
        };

        PicState::fill4(
            &mut self.pic.ct_depth,
            w4,
            x0 as usize,
            y0 as usize,
            cw,
            ch,
            depth as u8,
        );

        let intra_split = if log2_cb == self.sps.log2_min_cb_size {
            self.bin(PART_MODE_OFFSET) == 0
        } else {
            false
        };

        let pcm = if !intra_split
            && self.sps.pcm_enabled
            && log2_cb >= self.sps.log2_min_pcm_cb
            && log2_cb <= self.sps.log2_max_pcm_cb
        {
            self.cabac.terminate() != 0
        } else {
            false
        };

        if pcm {
            return self.skip_pcm(x0, y0, log2_cb);
        }

        let npu = if intra_split { 4 } else { 1 };
        let pb = if intra_split { n / 2 } else { n };
        let mut prev_flags = [false; 4];
        for f in prev_flags.iter_mut().take(npu) {
            *f = self.bin(PREV_INTRA_LUMA_PRED_FLAG_OFFSET) != 0;
        }
        let mut intra_modes = [1u32; 4];
        for i in 0..npu {
            let xp = x0 + (i as i32 % 2) * pb;
            let yp = y0 + (i as i32 / 2) * pb;
            let mode = if prev_flags[i] {
                let mut idx = 0usize;
                while idx < 2 && self.cabac.bypass() != 0 {
                    idx += 1;
                }
                self.mpm_candidates(xp, yp)[idx]
            } else {
                let rem = self.cabac.bypass_bits(5);
                let mut cands = self.mpm_candidates(xp, yp);
                cands.sort_unstable();
                let mut m = rem;
                for c in cands {
                    if m >= c {
                        m += 1;
                    }
                }
                m
            };
            intra_modes[i] = mode;
            PicState::fill4(
                &mut self.pic.intra_mode,
                w4,
                xp as usize,
                yp as usize,
                pb as usize,
                pb as usize,
                mode as u8,
            );
        }

        let cat = self.sps.chroma_array_type();
        let mut chroma_syntax = [0u32; 4];
        if cat != 0 {
            let nc = if cat == 3 { npu } else { 1 };
            for cm in chroma_syntax.iter_mut().take(nc) {
                *cm = if self.bin(INTRA_CHROMA_PRED_MODE_OFFSET) == 0 {
                    4
                } else {
                    self.cabac.bypass_bits(2)
                };
            }
        }

        let mut chroma_modes = [0u32; 4];
        for i in 0..4 {
            let luma = intra_modes[if cat == 3 { i } else { 0 }];
            let syn = chroma_syntax[if cat == 3 { i } else { 0 }];
            chroma_modes[i] = intra_chroma_mode(cat, luma, syn);
        }

        let cu = CuCtx {
            x0,
            y0,
            log2_cb,
            intra_split,
            max_depth: self.sps.max_th_depth_intra + intra_split as u32,
            chroma_modes,
            chroma_syntax,
            bypass,
        };
        self.transform_tree(&cu, x0, y0, log2_cb, 0, 0, [[true; 2]; 2])
    }

    #[allow(clippy::too_many_arguments)]
    fn transform_tree(
        &mut self,
        cu: &CuCtx,
        x0: i32,
        y0: i32,
        log2: u32,
        depth: u32,
        blk_idx: u32,
        parent_cbf_c: [[bool; 2]; 2],
    ) -> Result<(), &'static str> {
        let split = if log2 <= self.sps.log2_max_tb_size
            && log2 > self.sps.log2_min_tb_size
            && depth < cu.max_depth
            && !(cu.intra_split && depth == 0)
        {
            self.bin(SPLIT_TRANSFORM_FLAG_OFFSET + (5 - log2) as usize) != 0
        } else {
            log2 > self.sps.log2_max_tb_size || (cu.intra_split && depth == 0)
        };

        let cat = self.sps.chroma_array_type();
        let mut cbf_c = [[false; 2]; 2];
        if cat != 0 && (log2 > 2 || cat == 3) {
            for c in 0..2 {
                if depth == 0 || parent_cbf_c[c][0] {
                    cbf_c[c][0] = self.bin(CBF_CB_CR_OFFSET + depth as usize) != 0;
                    if cat == 2 && (!split || log2 == 3) {
                        cbf_c[c][1] = self.bin(CBF_CB_CR_OFFSET + depth as usize) != 0;
                    }
                }
            }
        } else if cat != 0 && log2 == 2 {
            cbf_c = parent_cbf_c;
        }

        if split {
            let half = 1i32 << (log2 - 1);
            self.transform_tree(cu, x0, y0, log2 - 1, depth + 1, 0, cbf_c)?;
            self.transform_tree(cu, x0 + half, y0, log2 - 1, depth + 1, 1, cbf_c)?;
            self.transform_tree(cu, x0, y0 + half, log2 - 1, depth + 1, 2, cbf_c)?;
            self.transform_tree(cu, x0 + half, y0 + half, log2 - 1, depth + 1, 3, cbf_c)?;
            return Ok(());
        }

        // Intra CU: cbf_luma is always coded.
        let cbf_luma = self.bin(CBF_LUMA_OFFSET + (depth == 0) as usize) != 0;
        self.transform_unit(cu, x0, y0, log2, blk_idx, cbf_luma, cbf_c)
    }

    fn delta_qp(&mut self) -> Result<(), &'static str> {
        if !self.pps.cu_qp_delta_enabled || self.is_cu_qp_delta_coded {
            return Ok(());
        }
        let mut prefix = 0u32;
        let mut ctx = CU_QP_DELTA_OFFSET;
        while prefix < 5 && self.bin(ctx) != 0 {
            prefix += 1;
            ctx = CU_QP_DELTA_OFFSET + 1;
        }
        let mut val = prefix as i32;
        if prefix >= 5 {
            let mut k = 0u32;
            let mut v = 0i32;
            loop {
                if self.cabac.bypass() != 0 {
                    v += 1 << k;
                    k += 1;
                    if k > 24 {
                        return Err("cu_qp_delta runaway");
                    }
                } else {
                    break;
                }
            }
            v += self.cabac.bypass_bits(k) as i32;
            val += v;
        }
        if val != 0 && self.cabac.bypass() != 0 {
            val = -val;
        }
        self.is_cu_qp_delta_coded = true;
        let bd_off = 6 * (self.sps.bit_depth_luma as i32 - 8);
        if val < -(26 + bd_off / 2) || val > 25 + bd_off / 2 {
            return Err("CuQpDeltaVal out of range");
        }
        Ok(())
    }

    fn chroma_qp_offset(&mut self) {
        if !self.hdr.cu_chroma_qp_offset_enabled || self.is_cu_chroma_qp_offset_coded {
            return;
        }
        let flag = self.bin(CU_CHROMA_QP_OFFSET_FLAG_OFFSET) != 0;
        let len = self.pps.chroma_qp_offset_list_len;
        if flag && len > 1 {
            let mut idx = 0usize;
            while idx + 1 < len && self.bin(CU_CHROMA_QP_OFFSET_IDX_OFFSET) != 0 {
                idx += 1;
            }
        }
        self.is_cu_chroma_qp_offset_coded = true;
    }

    #[allow(clippy::too_many_arguments)]
    fn transform_unit(
        &mut self,
        cu: &CuCtx,
        x0: i32,
        y0: i32,
        log2: u32,
        blk_idx: u32,
        cbf_luma: bool,
        cbf_c: [[bool; 2]; 2],
    ) -> Result<(), &'static str> {
        let cbf_chroma = cbf_c[0][0] || cbf_c[1][0] || cbf_c[0][1] || cbf_c[1][1];
        if cbf_luma || cbf_chroma {
            self.delta_qp()?;
            if cbf_chroma && !cu.bypass {
                self.chroma_qp_offset();
            }
        }
        let ccp = self.pps.cross_component_prediction && cbf_luma;
        if cbf_luma {
            let mode = self.pic.intra_mode[self.pic.idx4(x0 as usize, y0 as usize)] as u32;
            self.parse_residual(log2, 0, mode, cu.bypass)?;
        }
        let cat = self.sps.chroma_array_type();
        if cat != 0 {
            let log2c_opt = if log2 > 2 || cat == 3 {
                Some(if cat == 3 { log2 } else { log2 - 1 })
            } else if blk_idx == 3 {
                Some(2)
            } else {
                None
            };
            if let Some(log2c) = log2c_opt {
                let half = 1i32 << (cu.log2_cb - 1);
                let pb = if cu.intra_split && cat == 3 {
                    ((y0 - cu.y0 >= half) as usize) * 2 + (x0 - cu.x0 >= half) as usize
                } else {
                    0
                };
                let mode = cu.chroma_modes[pb];
                for c in 0..2usize {
                    if ccp && cu.chroma_syntax[pb] == 4 {
                        let mut v = 0usize;
                        while v < 4 && self.bin(LOG2_RES_SCALE_ABS_OFFSET + 4 * c + v) != 0 {
                            v += 1;
                        }
                        if v > 0 {
                            let _ = self.bin(RES_SCALE_SIGN_FLAG_OFFSET + c);
                        }
                    }
                    let n_vert = if cat == 2 { 2 } else { 1 };
                    for t in 0..n_vert {
                        if cbf_c[c][t] {
                            self.parse_residual(log2c, 1 + c, mode, cu.bypass)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn parse_residual(
        &mut self,
        log2: u32,
        c_idx: usize,
        pred_mode: u32,
        bypass: bool,
    ) -> Result<(), &'static str> {
        let n = 1usize << log2;
        let cat = self.sps.chroma_array_type();
        let scan_idx = residual_scan_idx(log2, c_idx, cat, pred_mode);
        let ts_allowed = self.pps.transform_skip_enabled
            && !bypass
            && log2 <= self.pps.log2_max_transform_skip_size;
        let transform_skip = if ts_allowed {
            self.bin(TRANSFORM_SKIP_FLAG_OFFSET + (c_idx > 0) as usize) != 0
        } else {
            false
        };
        let ts_or_bypass = transform_skip || bypass;
        let implicit_rdpcm =
            self.sps.implicit_rdpcm && ts_or_bypass && (pred_mode == 10 || pred_mode == 26);
        let ts_sig_ctx: Option<usize> = if self.sps.transform_skip_context && ts_or_bypass {
            Some(if c_idx == 0 { 42 } else { 27 + 16 })
        } else {
            None
        };
        let sb_type = (c_idx == 0) as usize * 2 + ts_or_bypass as usize;

        let (ctx_offset, ctx_shift) = last_sig_ctx(c_idx, log2);
        let c_max = (log2 << 1) - 1;
        let mut last_x_prefix = 0u32;
        while last_x_prefix < c_max
            && self.bin(
                LAST_SIGNIFICANT_COEFF_X_PREFIX_OFFSET
                    + (ctx_offset + (last_x_prefix >> ctx_shift)) as usize,
            ) != 0
        {
            last_x_prefix += 1;
        }
        let mut last_y_prefix = 0u32;
        while last_y_prefix < c_max
            && self.bin(
                LAST_SIGNIFICANT_COEFF_Y_PREFIX_OFFSET
                    + (ctx_offset + (last_y_prefix >> ctx_shift)) as usize,
            ) != 0
        {
            last_y_prefix += 1;
        }
        let mut last_x = last_x_prefix;
        if last_x_prefix > 3 {
            let nb = (last_x_prefix >> 1) - 1;
            let suffix = self.cabac.bypass_bits(nb);
            last_x = (1 << nb) * (2 + (last_x_prefix & 1)) + suffix;
        }
        let mut last_y = last_y_prefix;
        if last_y_prefix > 3 {
            let nb = (last_y_prefix >> 1) - 1;
            let suffix = self.cabac.bypass_bits(nb);
            last_y = (1 << nb) * (2 + (last_y_prefix & 1)) + suffix;
        }
        if scan_idx == 2 {
            std::mem::swap(&mut last_x, &mut last_y);
        }
        if last_x as usize >= n || last_y as usize >= n {
            return Err("last_sig_coeff out of block");
        }

        let log2_sb = log2 - 2;
        let tabs = sub_block_tables();
        let last_sub_block = tabs.inv_sb[scan_idx as usize][log2_sb as usize]
            [((last_y as usize >> 2) << log2_sb) + (last_x as usize >> 2)]
            as usize;
        let last_scan_pos = tabs.inv4[scan_idx as usize]
            [((last_y as usize & 3) << 2) + (last_x as usize & 3)]
            as usize;

        let sb_w = 1usize << log2_sb;
        let mut csbf = [0u8; 64];
        let mut greater1_ctx_state = 1u32;
        let mut first_sb_processed = true;

        let bd = if c_idx == 0 {
            self.sps.bit_depth_luma
        } else {
            self.sps.bit_depth_chroma
        };
        let log2_range = self.sps.log2_transform_range(bd);

        for i in (0..=last_sub_block).rev() {
            let (xs, ys) = scan_pos(scan_idx, log2_sb, i);
            let mut infer_sb_dc_sig = false;
            let coded = if i < last_sub_block && i > 0 {
                let mut csbf_ctx = 0u32;
                if xs < sb_w - 1 {
                    csbf_ctx += csbf[ys * sb_w + xs + 1] as u32;
                }
                if ys < sb_w - 1 {
                    csbf_ctx += csbf[(ys + 1) * sb_w + xs] as u32;
                }
                let inc = if c_idx == 0 {
                    csbf_ctx.min(1)
                } else {
                    2 + csbf_ctx.min(1)
                };
                infer_sb_dc_sig = true;
                self.bin(SIGNIFICANT_COEFF_GROUP_FLAG_OFFSET + inc as usize) != 0
            } else {
                true
            };
            csbf[ys * sb_w + xs] = coded as u8;

            let mut sig_pos = [0u8; 16];
            let mut n_sig = 0usize;
            let start_n = if i == last_sub_block {
                sig_pos[0] = last_scan_pos as u8;
                n_sig = 1;
                last_scan_pos as i32 - 1
            } else {
                15
            };

            if coded && start_n >= 0 {
                let mut prev_csbf = 0usize;
                if xs < sb_w - 1 {
                    prev_csbf += csbf[ys * sb_w + xs + 1] as usize;
                }
                if ys < sb_w - 1 {
                    prev_csbf += (csbf[(ys + 1) * sb_w + xs] as usize) << 1;
                }
                let sig_base: usize = if log2 == 2 {
                    0
                } else if c_idx == 0 {
                    (if xs + ys > 0 { 3 } else { 0 })
                        + if log2 == 3 {
                            if scan_idx == 0 { 9 } else { 15 }
                        } else {
                            21
                        }
                } else if log2 == 3 {
                    9
                } else {
                    12
                };
                let sig_ctx_off = SIGNIFICANT_COEFF_FLAG_OFFSET + if c_idx == 0 { 0 } else { 27 };
                let mut ctx_of = [0u16; 16];
                let fill = (start_n + 1) as usize;
                if let Some(c) = ts_sig_ctx {
                    ctx_of[..fill].fill((SIGNIFICANT_COEFF_FLAG_OFFSET + c) as u16);
                } else if log2 == 2 {
                    for (t, &m) in ctx_of[..fill].iter_mut().zip(&tabs.ctx4[scan_idx as usize]) {
                        *t = (sig_ctx_off + m as usize) as u16;
                    }
                } else {
                    for (t, &s) in ctx_of[..fill]
                        .iter_mut()
                        .zip(&tabs.sig[scan_idx as usize][prev_csbf])
                    {
                        *t = (sig_ctx_off + sig_base + s as usize) as u16;
                    }
                    if xs + ys == 0 && fill > 0 {
                        ctx_of[0] = sig_ctx_off as u16;
                    }
                }

                let mut nn = start_n;
                while nn > 0 {
                    let npos = nn as usize;
                    if self.bin(ctx_of[npos] as usize) != 0 {
                        sig_pos[n_sig] = npos as u8;
                        n_sig += 1;
                        infer_sb_dc_sig = false;
                    }
                    nn -= 1;
                }
                if nn == 0 {
                    if !infer_sb_dc_sig {
                        if self.bin(ctx_of[0] as usize) != 0 {
                            sig_pos[n_sig] = 0;
                            n_sig += 1;
                        }
                    } else {
                        sig_pos[n_sig] = 0;
                        n_sig += 1;
                    }
                }
            }

            if n_sig == 0 {
                continue;
            }

            let mut ctx_set = if i == 0 || c_idx > 0 { 0u32 } else { 2u32 };
            if !first_sb_processed && greater1_ctx_state == 0 {
                ctx_set += 1;
            }
            first_sb_processed = false;
            let mut greater1_ctx = 1u32;
            let mut abs_level = [1i32; 16];
            let mut last_greater1_idx: i32 = -1;
            let g1_base = COEFF_ABS_LEVEL_GREATER1_FLAG_OFFSET
                + (ctx_set * 4) as usize
                + if c_idx > 0 { 16 } else { 0 };
            for k in 0..n_sig.min(8) {
                let g1 = self.bin(g1_base + greater1_ctx.min(3) as usize) != 0;
                if greater1_ctx > 0 {
                    greater1_ctx = if g1 { 0 } else { greater1_ctx + 1 };
                }
                if g1 {
                    abs_level[k] = 2;
                    if last_greater1_idx == -1 {
                        last_greater1_idx = k as i32;
                    }
                }
            }
            greater1_ctx_state = greater1_ctx;
            let first_sig_scan_pos = sig_pos[n_sig - 1] as i32;
            let last_sig_scan_pos = sig_pos[0] as i32;
            let sign_hidden = !bypass
                && self.pps.sign_data_hiding
                && !implicit_rdpcm
                && (last_sig_scan_pos - first_sig_scan_pos > 3);
            if last_greater1_idx != -1 {
                let inc = ctx_set as usize + if c_idx > 0 { 4 } else { 0 };
                if self.bin(COEFF_ABS_LEVEL_GREATER2_FLAG_OFFSET + inc) != 0 {
                    abs_level[last_greater1_idx as usize] = 3;
                }
            }

            let n_signs = n_sig - sign_hidden as usize;
            if self.sps.cabac_bypass_alignment {
                let n_g1 = abs_level[..n_sig.min(8)]
                    .iter()
                    .filter(|&&a| a >= 2)
                    .count();
                let escape = n_sig > 8
                    || n_g1 > 1
                    || (last_greater1_idx >= 0 && abs_level[last_greater1_idx as usize] == 3);
                if escape {
                    self.cabac.align_bypass();
                }
            }
            let _signs = self.cabac.bypass_bits(n_signs as u32);

            let mut c_last_abs = 0i32;
            let mut c_last_rice = 0u32;
            let mut first_remaining = true;
            let rice_init = if self.sps.persistent_rice {
                (self.cx.stat_coeff[sb_type] / 4) as u32
            } else {
                0
            };
            for k in 0..n_sig {
                let base_level = abs_level[k];
                let threshold = if k < 8 {
                    if k as i32 == last_greater1_idx { 3 } else { 2 }
                } else {
                    1
                };
                if base_level == threshold {
                    let rice = if first_remaining {
                        rice_init
                    } else {
                        let up = c_last_rice + (c_last_abs > 3 * (1 << c_last_rice)) as u32;
                        if self.sps.persistent_rice {
                            up
                        } else {
                            up.min(4)
                        }
                    };
                    let rem = if self.sps.extended_precision {
                        decode_abs_level_remaining_limited(&mut self.cabac, rice, log2_range)?
                    } else {
                        decode_abs_level_remaining(&mut self.cabac, rice)?
                    };
                    if first_remaining && self.sps.persistent_rice {
                        let st = &mut self.cx.stat_coeff[sb_type];
                        if rem >= (3 << (*st / 4)) {
                            *st += 1;
                        } else if 2 * rem < (1 << (*st / 4)) && *st > 0 {
                            *st -= 1;
                        }
                    }
                    first_remaining = false;
                    c_last_abs = base_level + rem;
                    c_last_rice = rice;
                }
            }
        }
        if self.cabac.overrun() {
            return Err("CABAC overrun in residual_coding");
        }
        Ok(())
    }
}

#[inline]
fn decode_abs_level_remaining(cabac: &mut Cabac, rice: u32) -> Result<i32, &'static str> {
    let mut prefix = 0u32;
    while prefix < 4 && cabac.bypass() != 0 {
        prefix += 1;
    }
    if prefix < 4 {
        let suffix = cabac.bypass_bits(rice);
        return Ok(((prefix << rice) + suffix) as i32);
    }
    let mut k = rice + 1;
    let mut v = 0i32;
    loop {
        if cabac.bypass() != 0 {
            v += 1 << k;
            k += 1;
            if k > 30 {
                return Err("coeff_abs_level_remaining runaway");
            }
        } else {
            break;
        }
    }
    v += cabac.bypass_bits(k) as i32;
    Ok((4 << rice) + v)
}

#[inline]
fn decode_abs_level_remaining_limited(
    cabac: &mut Cabac,
    rice: u32,
    log2_range: u32,
) -> Result<i32, &'static str> {
    let longest = 32 - log2_range;
    let mut prefix = 0u32;
    while prefix < longest && cabac.bypass() != 0 {
        prefix += 1;
    }
    if prefix < 4 {
        let suffix = cabac.bypass_bits(rice);
        return Ok(((prefix << rice) + suffix) as i32);
    }
    let pl = prefix - 3;
    let bits = if pl == longest - 3 {
        log2_range
    } else {
        pl + rice
    };
    if bits > 32 {
        return Err("coeff_abs_level_remaining_limited runaway");
    }
    let v = cabac.bypass_bits_wide(bits) as i64;
    let base = (((1i64 << pl) - 1 + 3) << rice) + v;
    if base > i32::MAX as i64 {
        return Err("coeff_abs_level_remaining_limited overflow");
    }
    Ok(base as i32)
}

// ============================================================================
// Public Checker API
// ============================================================================

pub struct Checker {
    sps: BTreeMap<u32, Sps>,
    pps: BTreeMap<u32, Pps>,
}

impl Checker {
    /// Initialize from raw SPS/PPS NAL units (e.g. extracted from `hvcC`).
    pub fn new(param_nals: &[&[u8]]) -> Self {
        let mut sps = BTreeMap::new();
        let mut pps = BTreeMap::new();
        for &nal in param_nals {
            if nal.len() < 2 {
                continue;
            }
            let nt = (nal[0] >> 1) & 0x3f;
            match nt {
                33 => {
                    if let Ok(s) = parse_sps(nal) {
                        sps.insert(s.id, s);
                    }
                }
                34 => {
                    if let Ok(p) = parse_pps(nal) {
                        pps.insert(p.id, p);
                    }
                }
                _ => {}
            }
        }
        Self { sps, pps }
    }

    /// Check one length-prefixed HEVC keyframe sample.
    pub fn check_sample(&self, sample: &[u8], length_size: usize) -> Verdict {
        if length_size == 0 || length_size > 4 || sample.len() < length_size {
            return Verdict::Invalid {
                reason: "bad sample length",
                ctb: 0,
            };
        }
        // Parse length-prefixed NALs; allow in-band SPS/PPS updates (hev1).
        let mut sps_map = self.sps.clone();
        let mut pps_map = self.pps.clone();
        let mut slice_nals: Vec<&[u8]> = Vec::new();
        let mut pos = 0usize;
        while pos < sample.len() {
            if pos + length_size > sample.len() {
                return Verdict::Invalid {
                    reason: "truncated NAL length",
                    ctb: 0,
                };
            }
            let mut nlen = 0usize;
            for &b in &sample[pos..pos + length_size] {
                nlen = (nlen << 8) | b as usize;
            }
            pos += length_size;
            if nlen == 0 || pos + nlen > sample.len() {
                return Verdict::Invalid {
                    reason: "NAL length out of sample bounds",
                    ctb: 0,
                };
            }
            let nal = &sample[pos..pos + nlen];
            pos += nlen;
            if nal.len() < 2 {
                return Verdict::Invalid {
                    reason: "NAL shorter than 2 bytes",
                    ctb: 0,
                };
            }
            if nal[0] & 0x80 != 0 {
                return Verdict::Invalid {
                    reason: "forbidden_zero_bit set",
                    ctb: 0,
                };
            }
            let layer_id = ((nal[0] & 1) << 5) | (nal[1] >> 3);
            let tid_p1 = nal[1] & 7;
            if tid_p1 == 0 {
                return Verdict::Invalid {
                    reason: "temporal_id_plus1 == 0",
                    ctb: 0,
                };
            }
            let nt = (nal[0] >> 1) & 0x3f;
            if layer_id != 0 {
                continue;
            }
            match nt {
                33 => {
                    if let Ok(s) = parse_sps(nal) {
                        sps_map.insert(s.id, s);
                    } else {
                        return Verdict::Invalid {
                            reason: "in-band SPS parse failed",
                            ctb: 0,
                        };
                    }
                }
                34 => {
                    if let Ok(p) = parse_pps(nal) {
                        pps_map.insert(p.id, p);
                    } else {
                        return Verdict::Invalid {
                            reason: "in-band PPS parse failed",
                            ctb: 0,
                        };
                    }
                }
                0..=9 | 16..=21 => slice_nals.push(nal),
                _ => {}
            }
        }
        if slice_nals.is_empty() {
            return Verdict::Invalid {
                reason: "no VCL slice NALs",
                ctb: 0,
            };
        }

        let mut pic_opt: Option<(u32, u32, PicState)> = None;
        let mut prev_independent: Option<SliceHeader> = None;
        let mut prev_end_cx: Option<Contexts> = None;
        let mut slices_decoded = 0u32;

        for &nal in &slice_nals {
            let nt = (nal[0] >> 1) & 0x3f;
            let (rbsp, removed) = strip_epb(nal);
            let hdr = match parse_slice_header(
                &rbsp,
                nt,
                &sps_map,
                &pps_map,
                prev_independent.as_ref(),
            ) {
                SliceHeaderParse::Ok(h) => h,
                SliceHeaderParse::Invalid(reason) => {
                    return Verdict::Invalid { reason, ctb: 0 };
                }
                SliceHeaderParse::Unsupported(reason) => {
                    return Verdict::Unsupported(reason);
                }
            };
            let pps = &pps_map[&hdr.pps_id];
            let sps = &sps_map[&pps.sps_id];
            if !hdr.dependent {
                prev_independent = Some(hdr.clone());
            }

            if pic_opt.is_none() {
                let geom = match PicGeom::build(sps, pps) {
                    Ok(g) => g,
                    Err(reason) => return Verdict::Invalid { reason, ctb: 0 },
                };
                pic_opt = Some((sps.id, pps.id, PicState::new(geom)));
            }
            let (cur_sps_id, cur_pps_id, pic) = pic_opt.as_mut().unwrap();
            if *cur_sps_id != sps.id || *cur_pps_id != pps.id {
                return Verdict::Invalid {
                    reason: "mixed SPS/PPS within picture",
                    ctb: 0,
                };
            }

            // Build unescaped substream start byte offsets from escaped entry_points.
            let data_start_unesc = hdr.data_byte_offset_rbsp;
            if data_start_unesc >= rbsp.len() {
                return Verdict::Invalid {
                    reason: "slice data empty",
                    ctb: hdr.segment_address,
                };
            }
            let data_start_esc = escaped_offset(data_start_unesc, &removed);
            let mut substreams = Vec::with_capacity(hdr.entry_points.len() + 1);
            substreams.push(data_start_unesc);
            for &ep in &hdr.entry_points {
                let esc = data_start_esc + ep as usize;
                let u = unescaped_offset(esc, &removed);
                if u > rbsp.len() || u <= *substreams.last().unwrap() {
                    return Verdict::Invalid {
                        reason: "entry_point offset out of bounds",
                        ctb: hdr.segment_address,
                    };
                }
                substreams.push(u);
            }

            let slice_addr = prev_independent.as_ref().unwrap().segment_address;
            let wc = pic.geom.wc;
            let n_ctbs = wc * pic.geom.hc;
            let mut ctb_addr_rs = hdr.segment_address as usize;
            if ctb_addr_rs >= n_ctbs {
                return Verdict::Invalid {
                    reason: "segment_address out of picture",
                    ctb: ctb_addr_rs as u32,
                };
            }
            let mut ctb_addr_ts = pic.geom.ctb_rs_to_ts[ctb_addr_rs] as usize;
            let mut sub_idx = 0usize;

            // Initial context for substream 0 of this slice segment.
            let init_cx = if !hdr.dependent {
                Contexts::new_i_slice(hdr.slice_qp)
            } else {
                let rx = ctb_addr_rs % wc;
                let ry = ctb_addr_rs / wc;
                if pps.entropy_coding_sync && rx == pic.geom.tile_col_start(rx) {
                    load_wpp_or_init(pic, pps, hdr.slice_qp, slice_addr, rx, ry)
                } else {
                    prev_end_cx
                        .clone()
                        .unwrap_or_else(|| Contexts::new_i_slice(hdr.slice_qp))
                }
            };

            let mut dec = SliceSyntax {
                sps,
                pps,
                hdr: &hdr,
                pic,
                cabac: Cabac::new(&rbsp, substreams[0]),
                cx: init_cx,
                slice_addr,
                ctb_addr_rs,
                is_cu_qp_delta_coded: false,
                is_cu_chroma_qp_offset_coded: false,
            };

            loop {
                let rx = ctb_addr_rs % wc;
                let ry = ctb_addr_rs / wc;
                if let Err(reason) = dec.decode_ctu(ctb_addr_rs) {
                    return Verdict::Invalid {
                        reason,
                        ctb: ctb_addr_rs as u32,
                    };
                }
                dec.pic.decoded_ctbs += 1;

                // WPP save after second CTB in tile column (rx == tile_col_start + 1).
                if pps.entropy_coding_sync && rx == dec.pic.geom.tile_col_start(rx) + 1 {
                    let tcol = dec.pic.geom.tile_col_idx(rx);
                    dec.pic.wpp_ctx[ry * dec.pic.wpp_cols + tcol] = Some(dec.cx.clone());
                }

                let end_of_slice_segment = dec.cabac.terminate() != 0;
                if end_of_slice_segment {
                    if dec.cabac.trailing_ok(None).is_none() {
                        return Verdict::Invalid {
                            reason: "bad trailing bits after end_of_slice_segment",
                            ctb: ctb_addr_rs as u32,
                        };
                    }
                    // If entry_points were signalled, every declared substream must have been reached.
                    if !hdr.entry_points.is_empty() && sub_idx + 1 != substreams.len() {
                        return Verdict::Invalid {
                            reason: "unused entry_point substreams",
                            ctb: ctb_addr_rs as u32,
                        };
                    }
                    prev_end_cx = Some(dec.cx);
                    break;
                }

                ctb_addr_ts += 1;
                if ctb_addr_ts >= n_ctbs {
                    return Verdict::Invalid {
                        reason: "slice segment runs past picture",
                        ctb: ctb_addr_rs as u32,
                    };
                }
                ctb_addr_rs = dec.pic.geom.ctb_ts_to_rs[ctb_addr_ts] as usize;
                let new_tile = dec.pic.geom.tile_id_ts[ctb_addr_ts]
                    != dec.pic.geom.tile_id_ts[ctb_addr_ts - 1];
                let next_rx = ctb_addr_rs % wc;
                let next_ry = ctb_addr_rs / wc;
                let new_row =
                    pps.entropy_coding_sync && next_rx == dec.pic.geom.tile_col_start(next_rx);

                if new_tile || new_row {
                    if dec.cabac.terminate() != 1 {
                        return Verdict::Invalid {
                            reason: "end_of_subset_one_bit != 1",
                            ctb: ctb_addr_rs as u32,
                        };
                    }
                    sub_idx += 1;
                    let expected_next = if !hdr.entry_points.is_empty() {
                        match substreams.get(sub_idx) {
                            Some(&off) => Some(off),
                            None => {
                                return Verdict::Invalid {
                                    reason: "missing entry_point for substream",
                                    ctb: ctb_addr_rs as u32,
                                };
                            }
                        }
                    } else {
                        None
                    };
                    let next_byte = match expected_next {
                        Some(off) => match dec.cabac.trailing_ok(Some(off)) {
                            Some(b) => b,
                            None => {
                                return Verdict::Invalid {
                                    reason: "substream byte offset mismatch",
                                    ctb: ctb_addr_rs as u32,
                                };
                            }
                        },
                        None => {
                            // No entry_point_offsets: still check stop bit + byte alignment.
                            let c = dec.cabac.consumed_bits();
                            if c == 0 {
                                return Verdict::Invalid {
                                    reason: "bad subset alignment",
                                    ctb: ctb_addr_rs as u32,
                                };
                            }
                            let last = c - 1;
                            let byte = (last / 8) as usize;
                            let Some(&b) = dec.cabac.data.get(byte) else {
                                return Verdict::Invalid {
                                    reason: "subset alignment overrun",
                                    ctb: ctb_addr_rs as u32,
                                };
                            };
                            let rem = 7 - (last % 8) as u32;
                            if (b >> rem) & 1 != 1 || (rem > 0 && b & ((1u8 << rem) - 1) != 0) {
                                return Verdict::Invalid {
                                    reason: "bad subset trailing bits",
                                    ctb: ctb_addr_rs as u32,
                                };
                            }
                            byte + 1
                        }
                    };
                    if next_byte >= rbsp.len() {
                        return Verdict::Invalid {
                            reason: "next substream past RBSP end",
                            ctb: ctb_addr_rs as u32,
                        };
                    }
                    dec.cabac.start_at(next_byte);
                    dec.cx = if new_tile {
                        Contexts::new_i_slice(hdr.slice_qp)
                    } else {
                        load_wpp_or_init(dec.pic, pps, hdr.slice_qp, slice_addr, next_rx, next_ry)
                    };
                }
                if dec.cabac.overrun() {
                    return Verdict::Invalid {
                        reason: "slice data exhausted",
                        ctb: ctb_addr_rs as u32,
                    };
                }
            }
            slices_decoded += 1;
        }

        let (_, _, pic) = pic_opt.unwrap();
        let total_ctbs = (pic.geom.wc * pic.geom.hc) as u32;
        if pic.decoded_ctbs != total_ctbs {
            return Verdict::Invalid {
                reason: "incomplete picture CTB coverage",
                ctb: pic.decoded_ctbs,
            };
        }
        Verdict::Valid {
            ctbs: pic.decoded_ctbs,
            slices: slices_decoded,
        }
    }
}

fn load_wpp_or_init(
    pic: &PicState,
    _pps: &Pps,
    slice_qp: i32,
    slice_addr: u32,
    rx: usize,
    ry: usize,
) -> Contexts {
    if ry > 0 {
        let wc = pic.geom.wc;
        let tcol = pic.geom.tile_col_idx(rx);
        let tstart = pic.geom.col_bd[tcol];
        let tend = pic.geom.col_bd[tcol + 1];
        // Need CTB (tstart + 1, ry - 1) in the same tile and same slice (9.3.2.3).
        if tstart + 1 < tend {
            let src_rs = (ry - 1) * wc + tstart + 1;
            if pic.ctb_done[src_rs]
                && pic.ctb_slice_addr[src_rs] == slice_addr
                && let Some(ref saved) = pic.wpp_ctx[(ry - 1) * pic.wpp_cols + tcol]
            {
                return saved.clone();
            }
        }
    }
    Contexts::new_i_slice(slice_qp)
}
