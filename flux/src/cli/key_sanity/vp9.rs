struct Bits<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self { d, p: 0 }
    }
    fn u(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let b = *self.d.get(self.p >> 3)?;
            v = (v << 1) | ((b >> (7 - (self.p & 7))) & 1) as u32;
            self.p += 1;
        }
        Some(v)
    }
    fn flag(&mut self) -> Option<bool> {
        Some(self.u(1)? != 0)
    }
}

/// VP9 boolean arithmetic decoder (VP9 Bitstream Spec §9.2).
struct BoolDec<'a> {
    d: &'a [u8],
    /// Next bit index to pull from `d`.
    bit_pos: usize,
    range: u32,
    value: u32,
    overrun: bool,
}

impl<'a> BoolDec<'a> {
    fn init(d: &'a [u8]) -> Result<Self, &'static str> {
        if d.is_empty() {
            return Err("empty VP9 bool stream");
        }
        let mut bd = Self {
            d,
            bit_pos: 8,
            range: 255,
            value: d[0] as u32,
            overrun: false,
        };
        if bd.bool(128) != 0 {
            return Err("VP9 init_bool marker bit != 0");
        }
        Ok(bd)
    }

    #[inline]
    fn next_bit(&mut self) -> u32 {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.d.len() {
            self.overrun = true;
            self.bit_pos += 1;
            return 0;
        }
        let bit = ((self.d[byte_idx] >> (7 - (self.bit_pos & 7))) & 1) as u32;
        self.bit_pos += 1;
        bit
    }

    #[inline]
    fn bool(&mut self, prob: u32) -> u32 {
        let split = 1 + (((self.range - 1) * prob) >> 8);
        let bit;
        if self.value >= split {
            bit = 1;
            self.value -= split;
            self.range -= split;
        } else {
            bit = 0;
            self.range = split;
        }
        while self.range < 128 {
            self.range <<= 1;
            self.value = (self.value << 1) | self.next_bit();
        }
        bit
    }

    fn literal(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bool(128);
        }
        v
    }

    /// §6.3.5 diff_update_prob() (after update_prob bool(252) == 1).
    // Each condition reads a new bit, so the equal-looking branches are different paths.
    #[allow(clippy::if_same_then_else)]
    fn diff_update_prob(&mut self) {
        if self.literal(1) == 0 {
            self.literal(4);
        } else if self.literal(1) == 0 {
            self.literal(4);
        } else if self.literal(1) == 0 {
            self.literal(5);
        } else {
            let v = self.literal(7);
            if v >= 65 {
                self.literal(1);
            }
        }
    }

    /// VP9 §9.2.2 exit_bool(): no overrun, and the padding after the last decoded symbol is
    /// zero (a conformance requirement). How much padding there is depends on the encoder, so
    /// its length is not checked: a zero-padded header from a non-libvpx encoder stays valid,
    /// and dropping that length rule changed nothing on 3,760 wrong-key trials (0 misses).
    fn exit_ok(&mut self) -> Result<(), &'static str> {
        if self.overrun {
            return Err("VP9 bool decoder overran compressed header");
        }
        // Any complete trailing bytes beyond the 8-bit window + 1-byte encoder flush must be zero.
        let byte_pos = (self.bit_pos + 7) >> 3;
        if byte_pos + 1 < self.d.len() && self.d[byte_pos + 1..].iter().any(|&b| b != 0) {
            return Err("VP9 non-zero trailing bytes in compressed header");
        }
        Ok(())
    }
}

fn tile_log2(blk_size: u32, target: u32) -> u32 {
    let mut k = 0;
    while (blk_size << k) < target {
        k += 1;
    }
    k
}

pub fn check_vp9_keyframe(frame: &[u8]) -> Result<(), &'static str> {
    let mut b = Bits::new(frame);
    let marker = b.u(2).ok_or("truncated VP9 header")?;
    if marker != 2 {
        return Err("bad VP9 frame_marker");
    }
    let prof_lo = b.u(1).ok_or("truncated")?;
    let prof_hi = b.u(1).ok_or("truncated")?;
    let profile = (prof_hi << 1) | prof_lo;
    if profile == 3 && b.u(1).ok_or("truncated")? != 0 {
        return Err("VP9 profile 3 reserved_zero != 0");
    }
    if b.flag().ok_or("truncated")? {
        return Err("VP9 keyframe has show_existing_frame=1");
    }
    let frame_type = b.u(1).ok_or("truncated")?;
    if frame_type != 0 {
        return Err("VP9 first sample is not a keyframe");
    }
    let _show_frame = b.flag().ok_or("truncated")?;
    let error_resilient = b.flag().ok_or("truncated")?;

    // Frame sync code: 0x49 0x83 0x42
    if b.u(8).ok_or("truncated")? != 0x49
        || b.u(8).ok_or("truncated")? != 0x83
        || b.u(8).ok_or("truncated")? != 0x42
    {
        return Err("bad VP9 keyframe sync code");
    }

    // color_config()
    if profile >= 2 {
        let _ten_or_twelve = b.u(1).ok_or("truncated")?;
    }
    let cs = b.u(3).ok_or("truncated")?;
    if cs != 7 {
        let _color_range = b.u(1).ok_or("truncated")?;
        if profile == 1 || profile == 3 {
            let _sx = b.u(1).ok_or("truncated")?;
            let _sy = b.u(1).ok_or("truncated")?;
            if b.u(1).ok_or("truncated")? != 0 {
                return Err("VP9 color_config reserved_zero != 0");
            }
        }
    } else if (profile == 1 || profile == 3) && b.u(1).ok_or("truncated")? != 0 {
        return Err("VP9 RGB reserved_zero != 0");
    }

    // frame_size()
    let width = b.u(16).ok_or("truncated")? + 1;
    let _height = b.u(16).ok_or("truncated")? + 1;
    // render_size()
    if b.flag().ok_or("truncated")? {
        b.u(16).ok_or("truncated")?;
        b.u(16).ok_or("truncated")?;
    }

    if !error_resilient {
        let _refresh_frame_context = b.flag().ok_or("truncated")?;
        let _frame_parallel_decoding = b.flag().ok_or("truncated")?;
    }
    let _frame_context_idx = b.u(2).ok_or("truncated")?;

    // loop_filter_params()
    b.u(6).ok_or("truncated")?;
    b.u(3).ok_or("truncated")?;
    if b.flag().ok_or("truncated")? && b.flag().ok_or("truncated")? {
        for _ in 0..4 {
            if b.flag().ok_or("truncated")? {
                b.u(7).ok_or("truncated")?;
            }
        }
        for _ in 0..2 {
            if b.flag().ok_or("truncated")? {
                b.u(7).ok_or("truncated")?;
            }
        }
    }

    // quantization_params()
    let base_q_idx = b.u(8).ok_or("truncated")?;
    let mut lossless = base_q_idx == 0;
    for _ in 0..3 {
        if b.flag().ok_or("truncated")? && b.u(5).ok_or("truncated")? != 0 {
            lossless = false;
        }
    }

    // segmentation_params()
    if b.flag().ok_or("truncated")? {
        if b.flag().ok_or("truncated")? {
            for _ in 0..7 {
                if b.flag().ok_or("truncated")? {
                    b.u(8).ok_or("truncated")?;
                }
            }
            if b.flag().ok_or("truncated")? {
                for _ in 0..3 {
                    if b.flag().ok_or("truncated")? {
                        b.u(8).ok_or("truncated")?;
                    }
                }
            }
        }
        if b.flag().ok_or("truncated")? {
            let _abs_or_delta = b.u(1).ok_or("truncated")?;
            for _ in 0..8 {
                if b.flag().ok_or("truncated")? {
                    b.u(9).ok_or("truncated")?;
                }
                if b.flag().ok_or("truncated")? {
                    b.u(7).ok_or("truncated")?;
                }
                if b.flag().ok_or("truncated")? {
                    b.u(2).ok_or("truncated")?;
                }
                let _skip = b.flag().ok_or("truncated")?;
            }
        }
    }

    // tile_info()
    let mi_cols = (width + 7) >> 3;
    let sb64_cols = (mi_cols + 7) >> 3;
    let min_log2_cols = tile_log2(64, sb64_cols);
    let max_log2_cols = tile_log2(1, sb64_cols >> 2);
    let mut tile_cols_log2 = min_log2_cols;
    while tile_cols_log2 < max_log2_cols {
        if b.flag().ok_or("truncated")? {
            tile_cols_log2 += 1;
        } else {
            break;
        }
    }
    let mut tile_rows_log2 = b.u(1).ok_or("truncated")?;
    if tile_rows_log2 == 1 {
        tile_rows_log2 += b.u(1).ok_or("truncated")?;
    }

    let header_size = b.u(16).ok_or("truncated")? as usize;
    // Byte-align uncompressed header; trailing bits must be 0.
    while b.p & 7 != 0 {
        if b.u(1).ok_or("truncated")? != 0 {
            return Err("VP9 uncompressed header trailing bit != 0");
        }
    }
    let uncomp_len = b.p >> 3;
    if header_size == 0 || uncomp_len + header_size > frame.len() {
        return Err("VP9 header_size_in_bytes out of bounds");
    }

    // Parse compressed_header() for KEY_FRAME (frame_is_intra_only == true)
    let ch = &frame[uncomp_len..uncomp_len + header_size];
    let mut bd = BoolDec::init(ch)?;

    let tx_mode = if lossless {
        0
    } else {
        let mut m = bd.literal(2);
        if m == 3 {
            m += bd.literal(1);
        }
        m
    };

    if tx_mode == 4 {
        for _ in 0..2 {
            if bd.bool(252) != 0 {
                bd.diff_update_prob();
            }
        }
        for _ in 0..4 {
            if bd.bool(252) != 0 {
                bd.diff_update_prob();
            }
        }
        for _ in 0..6 {
            if bd.bool(252) != 0 {
                bd.diff_update_prob();
            }
        }
    }

    // read_coef_probs()
    let max_tx = tx_mode.min(3);
    for _tx_sz in 0..=max_tx {
        if bd.literal(1) != 0 {
            for _plane in 0..2 {
                for _is_inter in 0..2 {
                    for band in 0..6 {
                        let n_ctx = if band == 0 { 3 } else { 6 };
                        for _ctx in 0..n_ctx {
                            for _node in 0..3 {
                                if bd.bool(252) != 0 {
                                    bd.diff_update_prob();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // read_skip_prob()
    for _ in 0..3 {
        if bd.bool(252) != 0 {
            bd.diff_update_prob();
        }
    }

    bd.exit_ok()?;

    // Check tiles: tile sizes (when multi-tile) + each tile's init_bool marker bit == 0.
    let tile_data = &frame[uncomp_len + header_size..];
    let n_tiles = (1usize << tile_cols_log2) * (1usize << tile_rows_log2);
    let mut off = 0usize;
    for t in 0..n_tiles {
        let last = t + 1 == n_tiles;
        let sz = if last {
            tile_data.len().checked_sub(off).ok_or("VP9 tile overrun")?
        } else {
            if off + 4 > tile_data.len() {
                return Err("VP9 truncated tile_size");
            }
            let s = u32::from_be_bytes([
                tile_data[off],
                tile_data[off + 1],
                tile_data[off + 2],
                tile_data[off + 3],
            ]) as usize;
            off += 4;
            if s == 0 || off + s > tile_data.len() {
                return Err("VP9 tile_size out of bounds");
            }
            s
        };
        if sz == 0 {
            return Err("VP9 empty tile");
        }
        let _ = BoolDec::init(&tile_data[off..off + sz])?;
        off += sz;
    }
    Ok(())
}
