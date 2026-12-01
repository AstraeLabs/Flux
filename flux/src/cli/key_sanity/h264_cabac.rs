use super::h264_cabac_tables::{I_MN, LAST8X8, RANGE_LPS, SIG8X8, TRANS_LPS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid { slices: u32, mbs: u32 },
    Invalid { reason: &'static str, mb: u32 },
    Unsupported(&'static str),
}

// ---------------------------------------------------------------------------------------------
// RBSP helpers

pub fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        out.push(b);
        zeros = if b == 0 { zeros + 1 } else { 0 };
    }
    out
}

struct Bits<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8], p: usize) -> Self {
        Self { d, p }
    }
    fn u(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = *self.d.get(self.p >> 3)?;
            v = (v << 1) | ((byte >> (7 - (self.p & 7))) & 1) as u32;
            self.p += 1;
        }
        Some(v)
    }
    fn flag(&mut self) -> Option<bool> {
        self.u(1).map(|v| v != 0)
    }
    fn ue(&mut self) -> Option<u32> {
        let mut z = 0;
        while self.u(1)? == 0 {
            z += 1;
            if z > 31 {
                return None;
            }
        }
        Some(((1u64 << z) - 1 + self.u(z)? as u64) as u32)
    }
    fn se(&mut self) -> Option<i32> {
        let k = self.ue()? as i64;
        Some(if k & 1 == 1 {
            ((k + 1) / 2) as i32
        } else {
            -(k / 2) as i32
        })
    }
    /// more_rbsp_data(): is there anything before the rbsp_stop_one_bit?
    fn more_rbsp_data(&self) -> bool {
        let Some(last) = self.d.iter().rposition(|&b| b != 0) else {
            return false;
        };
        let stop = last * 8 + 7 - self.d[last].trailing_zeros() as usize;
        self.p < stop
    }
}

// ---------------------------------------------------------------------------------------------
// Parameter sets

#[derive(Debug, Clone, Default)]
pub struct Sps {
    pub id: u32,
    chroma_array_type: u32,
    bit_depth_luma: u32,
    log2_max_frame_num: u32,
    poc_type: u32,
    log2_max_poc_lsb: u32,
    delta_pic_order_always_zero: bool,
    frame_mbs_only: bool,
    mbaff: bool,
    width_mbs: u32,
    height_map_units: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Pps {
    pub id: u32,
    sps_id: u32,
    cabac: bool,
    bottom_field_pic_order: bool,
    slice_groups: u32,
    pic_init_qp: i32,
    deblocking_ctrl: bool,
    redundant_pic_cnt: bool,
    transform_8x8: bool,
}

fn skip_scaling_list(b: &mut Bits, size: usize) -> Option<()> {
    let (mut last, mut next) = (8i32, 8i32);
    for _ in 0..size {
        if next != 0 {
            next = (last + b.se()? + 256) % 256;
        }
        last = if next == 0 { last } else { next };
    }
    Some(())
}

pub fn parse_sps(nal: &[u8]) -> Option<Sps> {
    let rbsp = unescape(nal);
    let mut b = Bits::new(&rbsp, 8);
    let profile = b.u(8)?;
    b.u(16)?;
    let mut s = Sps {
        id: b.ue()?,
        chroma_array_type: 1,
        bit_depth_luma: 8,
        ..Default::default()
    };
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        let cf = b.ue()?;
        let mut sep = false;
        if cf == 3 {
            sep = b.flag()?;
        }
        s.chroma_array_type = if sep { 0 } else { cf };
        s.bit_depth_luma = 8 + b.ue()?;
        b.ue()?; // bit_depth_chroma
        b.u(1)?; // qpprime_y_zero_transform_bypass
        if b.flag()? {
            for i in 0..(if cf != 3 { 8 } else { 12 }) {
                if b.flag()? {
                    skip_scaling_list(&mut b, if i < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    s.log2_max_frame_num = b.ue()? + 4;
    s.poc_type = b.ue()?;
    if s.poc_type == 0 {
        s.log2_max_poc_lsb = b.ue()? + 4;
    } else if s.poc_type == 1 {
        s.delta_pic_order_always_zero = b.flag()?;
        b.se()?;
        b.se()?;
        let n_cycle = b.ue()?;
        if n_cycle > 255 {
            return None;
        }
        for _ in 0..n_cycle {
            b.se()?;
        }
    }
    b.ue()?; // max_num_ref_frames
    b.u(1)?;
    s.width_mbs = b.ue()? + 1;
    s.height_map_units = b.ue()? + 1;
    s.frame_mbs_only = b.flag()?;
    if !s.frame_mbs_only {
        s.mbaff = b.flag()?;
    }
    Some(s)
}

pub fn parse_pps(nal: &[u8]) -> Option<Pps> {
    let rbsp = unescape(nal);
    let mut b = Bits::new(&rbsp, 8);
    let mut p = Pps {
        id: b.ue()?,
        sps_id: b.ue()?,
        ..Default::default()
    };
    p.cabac = b.flag()?;
    p.bottom_field_pic_order = b.flag()?;
    p.slice_groups = b.ue()? + 1;
    if p.slice_groups > 1 {
        return Some(p); // FMO: rejected later as unsupported
    }
    b.ue()?;
    b.ue()?;
    b.u(1)?; // weighted_pred
    b.u(2)?; // weighted_bipred_idc
    p.pic_init_qp = 26 + b.se()?;
    b.se()?; // pic_init_qs
    b.se()?; // chroma_qp_index_offset
    p.deblocking_ctrl = b.flag()?;
    b.u(1)?; // constrained_intra_pred
    p.redundant_pic_cnt = b.flag()?;
    if b.more_rbsp_data() {
        p.transform_8x8 = b.flag()?;
    }
    Some(p)
}

// ---------------------------------------------------------------------------------------------
// CABAC engine (9.3.1.2, 9.3.3.2)

struct Cabac<'a> {
    d: &'a [u8],
    p: usize, // bit position
    range: u32,
    offset: u32,
    st: [u8; 460], // (pStateIdx << 1) | valMPS
}

type R<T> = Result<T, &'static str>;

impl<'a> Cabac<'a> {
    #[inline]
    fn bits(&mut self, n: u32) -> R<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.p + n as usize > self.d.len() * 8 {
            return Err("ran out of slice data");
        }
        let by = self.p >> 3;
        let mut w = 0u32;
        for i in 0..3 {
            w = (w << 8) | *self.d.get(by + i).unwrap_or(&0) as u32;
        }
        let v = ((w << (8 + (self.p & 7))) >> (32 - n)) & ((1u32 << n) - 1);
        self.p += n as usize;
        Ok(v)
    }

    fn init_engine(&mut self) -> R<()> {
        self.range = 510;
        self.offset = self.bits(9)?;
        if self.offset >= 510 {
            return Err("codIOffset 510/511 at engine init");
        }
        Ok(())
    }

    fn init_contexts(&mut self, qp: i32) {
        let qp = qp.clamp(0, 51);
        for (i, &(m, n)) in I_MN.iter().enumerate() {
            let pre = (((m as i32 * qp) >> 4) + n as i32).clamp(1, 126);
            self.st[i] = if pre <= 63 {
                ((63 - pre) << 1) as u8
            } else {
                (((pre - 64) << 1) | 1) as u8
            };
        }
    }

    #[inline]
    fn renorm(&mut self) -> R<()> {
        if self.range < 256 {
            let n = self.range.leading_zeros() - 23;
            self.range <<= n;
            self.offset = (self.offset << n) | self.bits(n)?;
        }
        Ok(())
    }

    #[inline]
    fn d(&mut self, ctx: usize) -> R<bool> {
        let s = self.st[ctx];
        let state = (s >> 1) as usize;
        let mps = s & 1;
        let lps = RANGE_LPS[state][((self.range >> 6) & 3) as usize] as u32;
        self.range -= lps;
        let bin;
        if self.offset >= self.range {
            bin = mps ^ 1;
            self.offset -= self.range;
            self.range = lps;
            let new_mps = if state == 0 { mps ^ 1 } else { mps };
            self.st[ctx] = (TRANS_LPS[state] << 1) | new_mps;
        } else {
            bin = mps;
            self.st[ctx] = ((state as u8 + 1).min(62) << 1) | mps;
        }
        self.renorm()?;
        Ok(bin != 0)
    }

    #[inline]
    fn bypass(&mut self) -> R<u32> {
        self.offset = (self.offset << 1) | self.bits(1)?;
        if self.offset >= self.range {
            self.offset -= self.range;
            Ok(1)
        } else {
            Ok(0)
        }
    }

    fn terminate(&mut self) -> R<bool> {
        self.range -= 2;
        if self.offset >= self.range {
            Ok(true)
        } else {
            self.renorm()?;
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Macroblock layer walk

const NXN: u8 = 0;
const I16: u8 = 1;
const PCM: u8 = 2;

#[derive(Clone, Copy, Default)]
struct Mb {
    slice: u32, // 0 = not decoded
    kind: u8,
    t8: bool,
    cbp: u8, // bits 0..3 luma, bits 4..5 chroma (0..2)
    chroma_pred: u8,
    cbf_dc: u8, // bit0 luma DC, bit1 Cb DC, bit2 Cr DC
    cbf4: u16,  // luma 4x4 coded_block_flag by luma4x4BlkIdx
    cbf_ac: u8, // chroma AC: bits 0..3 Cb, 4..7 Cr
    modes: [u8; 16],
}

const fn blk_x(b: usize) -> usize {
    2 * ((b >> 2) & 1) + (b & 1)
}
const fn blk_y(b: usize) -> usize {
    2 * (b >> 3) + ((b >> 1) & 1)
}
const fn blk_at(x: usize, y: usize) -> usize {
    8 * (y >> 1) + 4 * (x >> 1) + 2 * (y & 1) + (x & 1)
}

#[derive(Clone, Copy)]
enum Nb {
    Unavail,
    Cur(usize),
    Mb(usize, usize),
}

// ctxBlockCat offsets (Table 9-40)
const CBF_OFF: [usize; 5] = [0, 4, 8, 12, 16];
const SIG_OFF: [usize; 5] = [0, 15, 29, 44, 47];
const ABS_OFF: [usize; 5] = [0, 10, 20, 30, 39];

struct Walker<'a> {
    c: Cabac<'a>,
    mbs: &'a mut [Mb],
    w: usize,
    slice: u32,
    cat: u32, // ChromaArrayType
    qpbd: i32,
    t8_allowed: bool,
    cur: Mb,
    addr: usize,
    prev_qpd_nonzero: bool,
}

impl<'a> Walker<'a> {
    fn nb_a(&self) -> Option<usize> {
        if self.addr.is_multiple_of(self.w) {
            return None;
        }
        let a = self.addr - 1;
        (self.mbs[a].slice == self.slice).then_some(a)
    }
    fn nb_b(&self) -> Option<usize> {
        if self.addr < self.w {
            return None;
        }
        let b = self.addr - self.w;
        (self.mbs[b].slice == self.slice).then_some(b)
    }
    fn left_blk(&self, blk: usize) -> Nb {
        let (x, y) = (blk_x(blk), blk_y(blk));
        if x > 0 {
            Nb::Cur(blk_at(x - 1, y))
        } else {
            self.nb_a().map_or(Nb::Unavail, |a| Nb::Mb(a, blk_at(3, y)))
        }
    }
    fn top_blk(&self, blk: usize) -> Nb {
        let (x, y) = (blk_x(blk), blk_y(blk));
        if y > 0 {
            Nb::Cur(blk_at(x, y - 1))
        } else {
            self.nb_b().map_or(Nb::Unavail, |b| Nb::Mb(b, blk_at(x, 3)))
        }
    }

    fn mb_type(&mut self) -> R<u8> {
        let ca = self
            .nb_a()
            .map_or(0, |a| (self.mbs[a].kind != NXN) as usize);
        let cb = self
            .nb_b()
            .map_or(0, |b| (self.mbs[b].kind != NXN) as usize);
        if !self.c.d(3 + ca + cb)? {
            return Ok(0);
        }
        if self.c.terminate()? {
            return Ok(25);
        }
        let mut t = 1 + 12 * self.c.d(3 + 3)? as u8;
        if self.c.d(3 + 4)? {
            t += 4 + 4 * self.c.d(3 + 5)? as u8;
        }
        t += 2 * self.c.d(3 + 6)? as u8;
        t += self.c.d(3 + 7)? as u8;
        Ok(t)
    }

    fn pred_mode_nb(&self, nb: Nb) -> Option<u8> {
        match nb {
            Nb::Unavail => None,
            Nb::Cur(i) => Some(self.cur.modes[i]),
            Nb::Mb(a, i) => Some(if self.mbs[a].kind == NXN {
                self.mbs[a].modes[i]
            } else {
                2
            }),
        }
    }

    /// Intra4x4/8x8 mode for the block whose top-left 4x4 is `blk`; checks it against
    /// neighbour availability the way libavcodec's check_intra4x4_pred_mode does.
    fn nxn_mode(&mut self, blk: usize) -> R<u8> {
        let (na, nb) = (self.left_blk(blk), self.top_blk(blk));
        let pred = match (self.pred_mode_nb(na), self.pred_mode_nb(nb)) {
            (Some(a), Some(b)) => a.min(b),
            _ => 2,
        };
        let mode = if self.c.d(68)? {
            pred
        } else {
            let rem = self.c.d(69)? as u8 | (self.c.d(69)? as u8) << 1 | (self.c.d(69)? as u8) << 2;
            if rem < pred { rem } else { rem + 1 }
        };
        let top = !matches!(nb, Nb::Unavail);
        let left = !matches!(na, Nb::Unavail);
        if !top && matches!(mode, 0 | 3 | 4 | 5 | 6 | 7) {
            return Err("intra NxN mode needs unavailable top samples");
        }
        if !left && matches!(mode, 1 | 4 | 5 | 6 | 8) {
            return Err("intra NxN mode needs unavailable left samples");
        }
        Ok(mode)
    }

    fn chroma_pred(&mut self) -> R<u8> {
        let cond = |m: &Mb| (m.kind != PCM && m.chroma_pred != 0) as usize;
        let ca = self.nb_a().map_or(0, |a| cond(&self.mbs[a]));
        let cb = self.nb_b().map_or(0, |b| cond(&self.mbs[b]));
        let m = if !self.c.d(64 + ca + cb)? {
            0
        } else if !self.c.d(67)? {
            1
        } else if !self.c.d(67)? {
            2
        } else {
            3
        };
        let (left, top) = (self.nb_a().is_some(), self.nb_b().is_some());
        if !top && (m == 2 || m == 3) {
            return Err("chroma pred mode needs unavailable top samples");
        }
        if !left && (m == 1 || m == 3) {
            return Err("chroma pred mode needs unavailable left samples");
        }
        Ok(m)
    }

    fn cbp(&mut self) -> R<u8> {
        let a = self.nb_a().map(|a| self.mbs[a]);
        let b = self.nb_b().map(|b| self.mbs[b]);
        let lbit = |n: usize| a.is_none_or(|m| m.kind == PCM || (m.cbp >> n) & 1 == 1);
        let tbit = |n: usize| b.is_none_or(|m| m.kind == PCM || (m.cbp >> n) & 1 == 1);
        let mut cbp = 0u8;
        cbp |= self.c.d(73 + !lbit(1) as usize + 2 * !tbit(2) as usize)? as u8;
        cbp |= (self
            .c
            .d(73 + (cbp & 1 == 0) as usize + 2 * !tbit(3) as usize)? as u8)
            << 1;
        cbp |= (self
            .c
            .d(73 + !lbit(3) as usize + 2 * (cbp & 1 == 0) as usize)? as u8)
            << 2;
        cbp |= (self
            .c
            .d(73 + ((cbp >> 2) & 1 == 0) as usize + 2 * ((cbp >> 1) & 1 == 0) as usize)?
            as u8)
            << 3;
        if self.cat == 1 || self.cat == 2 {
            let chroma =
                |m: Option<Mb>| m.map_or(0, |m| if m.kind == PCM { 2 } else { m.cbp >> 4 });
            let (ca, cb) = (chroma(a), chroma(b));
            let c = if !self.c.d(77 + (ca > 0) as usize + 2 * (cb > 0) as usize)? {
                0
            } else {
                1 + self
                    .c
                    .d(77 + 4 + (ca == 2) as usize + 2 * (cb == 2) as usize)?
                    as u8
            };
            cbp |= c << 4;
        }
        Ok(cbp)
    }

    fn qp_delta(&mut self) -> R<bool> {
        if !self.c.d(60 + self.prev_qpd_nonzero as usize)? {
            return Ok(false);
        }
        let limit = 2 * (26 + self.qpbd / 2) as u32;
        let mut k = 1u32;
        let mut ctx = 60 + 2;
        while self.c.d(ctx)? {
            k += 1;
            ctx = 60 + 3;
            if k > limit {
                return Err("mb_qp_delta out of range");
            }
        }
        Ok(true)
    }

    /// residual_block_cabac. `cbf_inc` None = coded_block_flag not present (8x8, inferred 1).
    fn block(&mut self, cat: usize, cbf_inc: Option<usize>, max: usize) -> R<bool> {
        if let Some(inc) = cbf_inc
            && !self.c.d(85 + CBF_OFF[cat] + inc)?
        {
            return Ok(false);
        }
        let (sig, last, abs) = if cat == 5 {
            (402, 417, 426)
        } else {
            (105 + SIG_OFF[cat], 166 + SIG_OFF[cat], 227 + ABS_OFF[cat])
        };
        let mut sigf = [false; 64];
        let mut num = max;
        let mut i = 0;
        while i + 1 < num {
            let inc = match cat {
                5 => SIG8X8[i] as usize,
                3 => i.min(2),
                _ => i,
            };
            if self.c.d(sig + inc)? {
                sigf[i] = true;
                let linc = match cat {
                    5 => LAST8X8[i] as usize,
                    3 => i.min(2),
                    _ => i,
                };
                if self.c.d(last + linc)? {
                    num = i + 1;
                }
            }
            i += 1;
        }
        sigf[num - 1] = true;
        let (mut gt1, mut eq1) = (0usize, 0usize);
        let gt1_max = if cat == 3 { 3 } else { 4 };
        for i in (0..num).rev() {
            if !sigf[i] {
                continue;
            }
            let inc0 = if gt1 != 0 { 0 } else { (1 + eq1).min(4) };
            let mut prefix = 0u32;
            if self.c.d(abs + inc0)? {
                prefix = 1;
                let inc = 5 + gt1.min(gt1_max);
                while prefix < 14 && self.c.d(abs + inc)? {
                    prefix += 1;
                }
            }
            if prefix == 14 {
                let mut k = 0;
                while self.c.bypass()? == 1 {
                    k += 1;
                    if k >= 23 {
                        return Err("coeff_abs_level escape overflow");
                    }
                }
                for _ in 0..k {
                    self.c.bypass()?;
                }
            }
            if prefix == 0 {
                eq1 += 1;
            } else {
                gt1 += 1;
            }
            self.c.bypass()?; // sign
        }
        Ok(true)
    }

    fn cbf4_of(&self, nb: Nb) -> usize {
        match nb {
            Nb::Unavail => 1,
            Nb::Cur(i) => ((self.cur.cbf4 >> i) & 1) as usize,
            Nb::Mb(a, i) => {
                let m = &self.mbs[a];
                if m.kind == PCM {
                    1
                } else {
                    ((m.cbf4 >> i) & 1) as usize
                }
            }
        }
    }

    fn luma_dc_inc(&self) -> usize {
        let f = |o: Option<usize>| match o {
            None => 1,
            Some(a) => {
                let m = &self.mbs[a];
                match m.kind {
                    PCM => 1,
                    I16 => (m.cbf_dc & 1) as usize,
                    _ => 0,
                }
            }
        };
        f(self.nb_a()) + 2 * f(self.nb_b())
    }

    fn chroma_dc_inc(&self, comp: usize) -> usize {
        let f = |o: Option<usize>| match o {
            None => 1,
            Some(a) => {
                let m = &self.mbs[a];
                if m.kind == PCM {
                    1
                } else if m.cbp >> 4 != 0 {
                    ((m.cbf_dc >> (1 + comp)) & 1) as usize
                } else {
                    0
                }
            }
        };
        f(self.nb_a()) + 2 * f(self.nb_b())
    }

    fn chroma_ac_inc(&self, comp: usize, blk: usize) -> usize {
        let nbm = |o: Option<usize>, idx: usize| match o {
            None => 1,
            Some(a) => {
                let m = &self.mbs[a];
                if m.kind == PCM {
                    1
                } else if m.cbp >> 4 == 2 {
                    ((m.cbf_ac >> (4 * comp + idx)) & 1) as usize
                } else {
                    0
                }
            }
        };
        let cur = |idx: usize| ((self.cur.cbf_ac >> (4 * comp + idx)) & 1) as usize;
        let (x, y) = (blk & 1, blk >> 1);
        let a = if x > 0 {
            cur(blk - 1)
        } else {
            nbm(self.nb_a(), blk + 1)
        };
        let b = if y > 0 {
            cur(blk - 2)
        } else {
            nbm(self.nb_b(), blk + 2)
        };
        a + 2 * b
    }

    fn macroblock(&mut self) -> R<()> {
        self.cur = Mb {
            slice: self.slice,
            modes: [2; 16],
            ..Default::default()
        };
        let t = self.mb_type()?;
        if t == 25 {
            // I_PCM: CABAC is flushed, then byte-aligned raw samples, then the engine restarts.
            if !self.c.p.is_multiple_of(8) {
                let n = 8 - (self.c.p % 8) as u32;
                if self.c.bits(n)? != 0 {
                    return Err("pcm_alignment_zero_bit not zero");
                }
            }
            let chroma = if self.cat == 0 { 0 } else { 128 };
            let bytes = (256 + chroma) * self.cur_bit_depth() / 8;
            self.c.p += bytes * 8;
            if self.c.p > self.c.d.len() * 8 {
                return Err("ran out of slice data in I_PCM");
            }
            self.c.init_engine()?;
            self.cur.kind = PCM;
            self.cur.cbp = 0x2F;
            self.cur.cbf4 = 0xFFFF;
            self.cur.cbf_dc = 7;
            self.cur.cbf_ac = 0xFF;
            self.prev_qpd_nonzero = false;
            return Ok(());
        }
        let has_residual;
        if t == 0 {
            self.cur.kind = NXN;
            if self.t8_allowed {
                let ca = self.nb_a().map_or(0, |a| self.mbs[a].t8 as usize);
                let cb = self.nb_b().map_or(0, |b| self.mbs[b].t8 as usize);
                self.cur.t8 = self.c.d(399 + ca + cb)?;
            }
            if self.cur.t8 {
                for b8 in 0..4 {
                    let m = self.nxn_mode(b8 * 4)?;
                    self.cur.modes[b8 * 4..b8 * 4 + 4].fill(m);
                }
            } else {
                for blk in 0..16 {
                    self.cur.modes[blk] = self.nxn_mode(blk)?;
                }
            }
            if self.cat == 1 || self.cat == 2 {
                self.cur.chroma_pred = self.chroma_pred()?;
            }
            self.cur.cbp = self.cbp()?;
            has_residual = self.cur.cbp != 0;
        } else {
            self.cur.kind = I16;
            let pred = (t - 1) % 4;
            let chroma = ((t - 1) / 4) % 3;
            let luma = if t >= 13 { 15 } else { 0 };
            self.cur.cbp = luma | (chroma << 4);
            let (left, top) = (self.nb_a().is_some(), self.nb_b().is_some());
            if !top && (pred == 0 || pred == 3) {
                return Err("intra 16x16 mode needs unavailable top samples");
            }
            if !left && (pred == 1 || pred == 3) {
                return Err("intra 16x16 mode needs unavailable left samples");
            }
            if self.cat == 1 || self.cat == 2 {
                self.cur.chroma_pred = self.chroma_pred()?;
            }
            has_residual = true;
        }
        if !has_residual {
            self.prev_qpd_nonzero = false;
            return Ok(());
        }
        self.prev_qpd_nonzero = self.qp_delta()?;
        // residual_luma
        if self.cur.kind == I16 {
            let inc = self.luma_dc_inc();
            if self.block(0, Some(inc), 16)? {
                self.cur.cbf_dc |= 1;
            }
        }
        for b8 in 0..4 {
            if (self.cur.cbp >> b8) & 1 == 0 {
                continue;
            }
            if self.cur.t8 {
                self.block(5, None, 64)?;
                self.cur.cbf4 |= 0xF << (b8 * 4);
                continue;
            }
            for sub in 0..4 {
                let blk = b8 * 4 + sub;
                let inc = self.cbf4_of(self.left_blk(blk)) + 2 * self.cbf4_of(self.top_blk(blk));
                let (cat, max) = if self.cur.kind == I16 {
                    (1, 15)
                } else {
                    (2, 16)
                };
                if self.block(cat, Some(inc), max)? {
                    self.cur.cbf4 |= 1 << blk;
                }
            }
        }
        // residual chroma, ChromaArrayType 1 (4:2:0)
        if self.cat == 1 {
            let cc = self.cur.cbp >> 4;
            if cc != 0 {
                for comp in 0..2 {
                    let inc = self.chroma_dc_inc(comp);
                    if self.block(3, Some(inc), 4)? {
                        self.cur.cbf_dc |= 1 << (1 + comp);
                    }
                }
            }
            if cc == 2 {
                for comp in 0..2 {
                    for blk in 0..4 {
                        let inc = self.chroma_ac_inc(comp, blk);
                        if self.block(4, Some(inc), 15)? {
                            self.cur.cbf_ac |= 1 << (4 * comp + blk);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn cur_bit_depth(&self) -> usize {
        8 + (self.qpbd / 6) as usize
    }
}

// ---------------------------------------------------------------------------------------------
// Slice header + driver

struct SliceStart {
    first_mb: u32,
    qp: i32,
    data_bit: usize,
}

fn slice_header(
    rbsp: &[u8],
    nal_type: u8,
    sps: &Sps,
    pps: &Pps,
) -> Result<Option<SliceStart>, &'static str> {
    let nri = (rbsp[0] >> 5) & 3;
    let mut b = Bits::new(rbsp, 8);
    let e = "truncated slice header";
    let first_mb = b.ue().ok_or(e)?;
    let slice_type = b.ue().ok_or(e)? % 5;
    if slice_type != 2 {
        return Ok(None); // P/B/SP/SI: not checked
    }
    b.ue().ok_or(e)?; // pps id (already resolved)
    b.u(sps.log2_max_frame_num).ok_or(e)?;
    if !sps.frame_mbs_only && b.flag().ok_or(e)? {
        return Err("field picture");
    }
    if nal_type == 5 {
        b.ue().ok_or(e)?;
    }
    if sps.poc_type == 0 {
        b.u(sps.log2_max_poc_lsb).ok_or(e)?;
        if pps.bottom_field_pic_order {
            b.se().ok_or(e)?;
        }
    } else if sps.poc_type == 1 && !sps.delta_pic_order_always_zero {
        b.se().ok_or(e)?;
        if pps.bottom_field_pic_order {
            b.se().ok_or(e)?;
        }
    }
    if pps.redundant_pic_cnt {
        b.ue().ok_or(e)?;
    }
    if nri != 0 {
        if nal_type == 5 {
            b.u(2).ok_or(e)?;
        } else if b.flag().ok_or(e)? {
            let mut steps = 0usize;
            loop {
                steps += 1;
                if steps > 64 {
                    return Err("too many memory_management_control_operations");
                }
                let op = b.ue().ok_or(e)?;
                match op {
                    0 => break,
                    1 | 3 => {
                        b.ue().ok_or(e)?;
                        if op == 3 {
                            b.ue().ok_or(e)?;
                        }
                    }
                    2 | 6 => {
                        b.ue().ok_or(e)?;
                    }
                    4 => {
                        b.ue().ok_or(e)?;
                    }
                    5 => {}
                    _ => return Err("bad memory_management_control_operation"),
                }
            }
        }
    }
    let qp = pps.pic_init_qp + b.se().ok_or(e)?;
    if pps.deblocking_ctrl {
        let idc = b.ue().ok_or(e)?;
        if idc != 1 {
            b.se().ok_or(e)?;
            b.se().ok_or(e)?;
        }
    }
    // cabac_alignment_one_bit
    while !b.p.is_multiple_of(8) {
        if b.u(1).ok_or(e)? != 1 {
            return Err("cabac_alignment_one_bit not one");
        }
    }
    Ok(Some(SliceStart {
        first_mb,
        qp,
        data_bit: b.p,
    }))
}

pub struct Checker {
    sps: Vec<Sps>,
    pps: Vec<Pps>,
    mbs: Vec<Mb>,
    /// Only walk the first row of every slice (PicWidthInMbs + 1 macroblocks): that is where
    /// a wrong key is caught; false = whole slice incl. the end-of-slice check (strongest).
    pub row_only: bool,
}

impl Checker {
    pub fn new(sps_nals: &[&[u8]], pps_nals: &[&[u8]]) -> Self {
        let mut c = Self {
            sps: Vec::new(),
            pps: Vec::new(),
            mbs: Vec::new(),
            row_only: false,
        };
        for n in sps_nals {
            c.add_nal(n);
        }
        for n in pps_nals {
            c.add_nal(n);
        }
        c
    }

    fn add_nal(&mut self, nal: &[u8]) {
        match nal.first().map(|b| b & 31) {
            Some(7) => {
                if let Some(s) = parse_sps(nal) {
                    self.sps.retain(|x| x.id != s.id);
                    self.sps.push(s);
                }
            }
            Some(8) => {
                if let Some(p) = parse_pps(nal) {
                    self.pps.retain(|x| x.id != p.id);
                    self.pps.push(p);
                }
            }
            _ => {}
        }
    }

    /// Check one decrypted, length-prefixed sample.
    pub fn check_sample(&mut self, sample: &[u8], length_size: usize) -> Verdict {
        let mut p = 0;
        let mut slices = 0u32;
        let mut total_mbs = 0u32;
        let mut slice_no = 0u32;
        let mut picture_ready = false;
        let mut saw_non_i = false;
        while p + length_size <= sample.len() {
            let mut l = 0usize;
            for &b in &sample[p..p + length_size] {
                l = (l << 8) | b as usize;
            }
            p += length_size;
            if l == 0 || p + l > sample.len() {
                return Verdict::Invalid {
                    reason: "bad NAL length",
                    mb: 0,
                };
            }
            let nal = &sample[p..p + l];
            p += l;
            let t = nal[0] & 31;
            if t == 7 || t == 8 {
                self.add_nal(nal);
                continue;
            }
            if t != 1 && t != 5 {
                continue;
            }
            let rbsp = unescape(nal);
            // Resolve pps/sps from the clear header.
            let mut hb = Bits::new(&rbsp, 8);
            let (Some(_), Some(st), Some(pps_id)) = (hb.ue(), hb.ue(), hb.ue()) else {
                return Verdict::Invalid {
                    reason: "truncated slice header",
                    mb: 0,
                };
            };
            if st > 9 {
                return Verdict::Invalid {
                    reason: "slice_type out of range",
                    mb: 0,
                };
            }
            if st % 5 != 2 {
                if t == 5 {
                    return Verdict::Invalid {
                        reason: "IDR slice that is not an I slice",
                        mb: 0,
                    };
                }
                saw_non_i = true;
                continue;
            }
            let Some(pps) = self.pps.iter().find(|x| x.id == pps_id).cloned() else {
                return Verdict::Invalid {
                    reason: "unknown pic_parameter_set_id",
                    mb: 0,
                };
            };
            let Some(sps) = self.sps.iter().find(|x| x.id == pps.sps_id).cloned() else {
                return Verdict::Unsupported("unknown SPS");
            };
            if !pps.cabac {
                return Verdict::Unsupported("CAVLC");
            }
            if pps.slice_groups > 1 {
                return Verdict::Unsupported("FMO");
            }
            if sps.mbaff {
                return Verdict::Unsupported("MBAFF");
            }
            if sps.chroma_array_type > 1 {
                return Verdict::Unsupported("4:2:2 / 4:4:4");
            }
            let ss = match slice_header(&rbsp, t, &sps, &pps) {
                Ok(Some(s)) => s,
                Ok(None) => continue,
                Err("field picture") => return Verdict::Unsupported("field picture"),
                Err(r) => return Verdict::Invalid { reason: r, mb: 0 },
            };
            let w = sps.width_mbs as usize;
            let h_units = sps.height_map_units as usize;
            let field_mul = if sps.frame_mbs_only { 1usize } else { 2usize };
            let Some(pic) = w
                .checked_mul(h_units)
                .and_then(|v| v.checked_mul(field_mul))
            else {
                return Verdict::Invalid {
                    reason: "picture dimensions overflow",
                    mb: 0,
                };
            };
            if pic == 0 || pic > 131_072 {
                return Verdict::Invalid {
                    reason: "picture dimensions out of range",
                    mb: 0,
                };
            }
            if !picture_ready || self.mbs.len() != pic {
                self.mbs.clear();
                self.mbs.resize(pic, Mb::default());
                picture_ready = true;
            }
            if ss.first_mb as usize >= pic {
                return Verdict::Invalid {
                    reason: "first_mb_in_slice past picture end",
                    mb: ss.first_mb,
                };
            }
            slice_no += 1;
            let mut wk = Walker {
                c: Cabac {
                    d: &rbsp,
                    p: ss.data_bit,
                    range: 0,
                    offset: 0,
                    st: [0; 460],
                },
                mbs: &mut self.mbs,
                w,
                slice: slice_no,
                cat: sps.chroma_array_type,
                qpbd: 6 * (sps.bit_depth_luma as i32 - 8),
                t8_allowed: pps.transform_8x8,
                cur: Mb::default(),
                addr: ss.first_mb as usize,
                prev_qpd_nonzero: false,
            };
            wk.c.init_contexts(ss.qp);
            if let Err(r) = wk.c.init_engine() {
                return Verdict::Invalid {
                    reason: r,
                    mb: ss.first_mb,
                };
            }
            let row_limit = if self.row_only { Some(w + 1) } else { None };
            let mut in_slice = 0usize;
            let mut cut = false;
            loop {
                if let Err(r) = wk.macroblock() {
                    return Verdict::Invalid {
                        reason: r,
                        mb: wk.addr as u32,
                    };
                }
                wk.mbs[wk.addr] = wk.cur;
                total_mbs += 1;
                in_slice += 1;
                if row_limit.is_some_and(|m| in_slice >= m) {
                    cut = true;
                    break;
                }
                match wk.c.terminate() {
                    Err(r) => {
                        return Verdict::Invalid {
                            reason: r,
                            mb: wk.addr as u32,
                        };
                    }
                    Ok(true) => break,
                    Ok(false) => {}
                }
                wk.addr += 1;
                if wk.addr >= pic {
                    return Verdict::Invalid {
                        reason: "slice runs past the last macroblock",
                        mb: wk.addr as u32,
                    };
                }
            }
            if cut {
                slices += 1;
                continue;
            }
            // end_of_slice_flag == 1: the last bit read is rbsp_stop_one_bit, then zero bits to
            // the byte boundary, then only cabac_zero_words.
            let c = &wk.c;
            if c.p == 0 {
                return Verdict::Invalid {
                    reason: "no rbsp_stop_one_bit after end_of_slice",
                    mb: wk.addr as u32,
                };
            }
            let last = c.p - 1;
            if (last >> 3) >= c.d.len() || (c.d[last >> 3] >> (7 - (last & 7))) & 1 != 1 {
                return Verdict::Invalid {
                    reason: "no rbsp_stop_one_bit after end_of_slice",
                    mb: wk.addr as u32,
                };
            }
            // The rest of the stop bit's byte is not checked: x264 deliberately sets a
            // pseudo-random bit there in about half of its frames, and decoders ignore it.
            let byte_end = c.p.div_ceil(8);
            if c.d[byte_end..].iter().any(|&b| b != 0) {
                return Verdict::Invalid {
                    reason: "data after end of slice",
                    mb: wk.addr as u32,
                };
            }
            slices += 1;
        }
        if slices == 0 && saw_non_i {
            // Only P/B slices in a non-IDR picture (a recovery-point frame, or a sub-GOP
            // fragment whose sync flag is off or wrong): nothing here can be checked on its own.
            // An IDR that is not an I slice was already rejected above.
            Verdict::Unsupported("no I slice in sample (P/B only)")
        } else if slices == 0 {
            Verdict::Unsupported("no slice in sample")
        } else {
            Verdict::Valid {
                slices,
                mbs: total_mbs,
            }
        }
    }
}
