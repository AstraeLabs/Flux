//! HLS Sample-AES + full-segment AES-128 content protection.

use alloc::string::String;
use alloc::vec::Vec;

use aes::cipher::{
    BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7, generic_array::GenericArray,
};

use crate::error::{Error, Result};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

pub const KEY_LEN: usize = 16;
pub const BLOCK_LEN: usize = 16;

pub const NAL_TYPE_NON_IDR_SLICE: u8 = 1;
pub const NAL_TYPE_IDR_SLICE: u8 = 5;
pub const NAL_TYPE_MASK: u8 = 0x1F;
pub const H264_MIN_ENCRYPTED_NAL_LEN: usize = 48;
pub const H264_CLEAR_PREFIX_LEN: usize = 32;
pub const H264_SKIP_LEN: usize = 144;

pub const HEVC_MIN_ENCRYPTED_NAL_LEN: usize = 48;
pub const HEVC_CLEAR_PREFIX_LEN: usize = 32;
pub const HEVC_SKIP_LEN: usize = 144;

pub const AUDIO_CLEAR_LEADER_LEN: usize = 16;
pub const ADTS_HEADER_LEN_NO_CRC: usize = 7;
pub const ADTS_HEADER_LEN_WITH_CRC: usize = 9;

fn cbc_encrypt_blocks_in_place(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let mut enc = Aes128CbcEnc::new(key.into(), iv.into());
    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        let block = GenericArray::from_mut_slice(chunk);
        enc.encrypt_block_mut(block);
    }
}

fn cbc_decrypt_blocks_in_place(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let mut dec = Aes128CbcDec::new(key.into(), iv.into());
    for chunk in data.chunks_exact_mut(BLOCK_LEN) {
        let block = GenericArray::from_mut_slice(chunk);
        dec.decrypt_block_mut(block);
    }
}

pub fn aes128_encrypt_segment(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let enc = Aes128CbcEnc::new(key.into(), iv.into());
    enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

pub fn aes128_decrypt_segment(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_LEN) {
        return Err(Error::InvalidInput(
            "AES-128 segment ciphertext length not a positive multiple of 16",
        ));
    }
    let dec = Aes128CbcDec::new(key.into(), iv.into());
    dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| Error::InvalidInput("AES-128 segment PKCS#7 padding invalid"))
}

pub fn h264_nal_is_encrypted(nal: &[u8]) -> bool {
    if nal.len() <= H264_MIN_ENCRYPTED_NAL_LEN || nal.is_empty() {
        return false;
    }
    let nal_type = nal[0] & NAL_TYPE_MASK;
    nal_type == NAL_TYPE_NON_IDR_SLICE || nal_type == NAL_TYPE_IDR_SLICE
}

fn h264_unescape_with_removed(escaped: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut out = Vec::with_capacity(escaped.len());
    let mut removed = Vec::new();
    let mut i = 0;
    while i < escaped.len() {
        if i + 3 < escaped.len()
            && escaped[i] == 0x00
            && escaped[i + 1] == 0x00
            && escaped[i + 2] == 0x03
            && escaped[i + 3] <= 0x03
        {
            out.push(0x00);
            out.push(0x00);
            removed.push(i + 2);
            i += 3;
        } else {
            out.push(escaped[i]);
            i += 1;
        }
    }
    (out, removed)
}

fn h264_escape(unescaped: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(unescaped.len());
    let mut zero_run = 0usize;
    for &b in unescaped {
        if zero_run >= 2 && b <= 0x03 {
            out.push(0x03);
            zero_run = 0;
        }
        out.push(b);
        if b == 0x00 {
            zero_run += 1;
        } else {
            zero_run = 0;
        }
    }
    out
}

/// Apply Apple HLS SAMPLE-AES 1-in-10 CBC pattern to an H.264 slice NAL.
///
/// Per Apple's *MPEG-2 Stream Encryption Format for HTTP Live Streaming*:
/// - The CBC IV is initialized once per NAL unit and chains continuously across
///   all encrypted 16-byte blocks within that NAL (`offset = 32, 192, 352, ...`).
/// - A trailing block of `<= 16` bytes at the end of the NAL is left in the
///   clear (only blocks with `offset + 16 < nal.len()` are encrypted).
fn h264_transform_pattern(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    nal: &mut [u8],
    encrypt: bool,
) {
    if encrypt {
        let mut enc = Aes128CbcEnc::new(key.into(), iv.into());
        let mut offset = H264_CLEAR_PREFIX_LEN;
        while offset + BLOCK_LEN < nal.len() {
            let block = GenericArray::from_mut_slice(&mut nal[offset..offset + BLOCK_LEN]);
            enc.encrypt_block_mut(block);
            offset += BLOCK_LEN + H264_SKIP_LEN;
        }
    } else {
        let mut dec = Aes128CbcDec::new(key.into(), iv.into());
        let mut offset = H264_CLEAR_PREFIX_LEN;
        while offset + BLOCK_LEN < nal.len() {
            let block = GenericArray::from_mut_slice(&mut nal[offset..offset + BLOCK_LEN]);
            dec.decrypt_block_mut(block);
            offset += BLOCK_LEN + H264_SKIP_LEN;
        }
    }
}

/// Encrypt an already-escaped H.264 Annex-B NAL unit per Apple HLS SAMPLE-AES.
///
/// Apple's specification encrypts the Annex-B NAL as-is (preserving any H.264
/// emulation-prevention bytes already present in the clear NAL) and then
/// applies one additional layer of `00 00 03` start-code emulation prevention
/// on top of the encrypted NAL.
pub fn h264_encrypt_nal(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], nal: &[u8]) -> Vec<u8> {
    if !h264_nal_is_encrypted(nal) {
        return nal.to_vec();
    }
    let mut raw = nal.to_vec();
    h264_transform_pattern(key, iv, &mut raw, true);
    h264_escape(&raw)
}

/// Decrypt an HLS SAMPLE-AES H.264 Annex-B NAL unit, returning both the
/// decrypted NAL bytes and the sorted byte offsets within `nal` of every
/// removed SAMPLE-AES emulation-prevention (`0x03`) byte.
pub(crate) fn h264_decrypt_nal_with_removed(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    nal: &[u8],
) -> (Vec<u8>, Vec<usize>) {
    if !h264_nal_is_encrypted(nal) {
        return (nal.to_vec(), Vec::new());
    }
    let (mut raw, removed) = h264_unescape_with_removed(nal);
    if !h264_nal_is_encrypted(&raw) {
        return (nal.to_vec(), Vec::new());
    }
    h264_transform_pattern(key, iv, &mut raw, false);
    (raw, removed)
}

pub fn h264_decrypt_nal(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], nal: &[u8]) -> Vec<u8> {
    h264_decrypt_nal_with_removed(key, iv, nal).0
}

/// True when an HEVC Annex-B NAL unit is eligible for HLS SAMPLE-AES 1-in-10 encryption:
/// VCL slice NAL unit (`nal_unit_type` in `0..=31`) with length > 48 bytes.
pub fn hevc_nal_is_encrypted(nal: &[u8]) -> bool {
    if nal.len() <= HEVC_MIN_ENCRYPTED_NAL_LEN || nal.len() < 2 {
        return false;
    }
    let nal_type = (nal[0] >> 1) & 0x3F;
    nal_type <= 31
}

/// Encrypt an already-escaped HEVC Annex-B NAL unit per HLS SAMPLE-AES:
/// 32-byte clear prefix, 1-in-10 chained AES-128-CBC (trailing `<= 16` bytes left clear),
/// followed by one layer of `00 00 03` start-code emulation prevention.
pub fn hevc_encrypt_nal(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], nal: &[u8]) -> Vec<u8> {
    if !hevc_nal_is_encrypted(nal) {
        return nal.to_vec();
    }
    let mut raw = nal.to_vec();
    h264_transform_pattern(key, iv, &mut raw, true);
    h264_escape(&raw)
}

/// Decrypt an HLS SAMPLE-AES HEVC Annex-B NAL unit, returning both the decrypted
/// NAL bytes and the sorted byte offsets within `nal` of every removed
/// SAMPLE-AES emulation-prevention (`0x03`) byte.
pub(crate) fn hevc_decrypt_nal_with_removed(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    nal: &[u8],
) -> (Vec<u8>, Vec<usize>) {
    if !hevc_nal_is_encrypted(nal) {
        return (nal.to_vec(), Vec::new());
    }
    let (mut raw, removed) = h264_unescape_with_removed(nal);
    if !hevc_nal_is_encrypted(&raw) {
        return (nal.to_vec(), Vec::new());
    }
    h264_transform_pattern(key, iv, &mut raw, false);
    (raw, removed)
}

pub fn hevc_decrypt_nal(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], nal: &[u8]) -> Vec<u8> {
    hevc_decrypt_nal_with_removed(key, iv, nal).0
}

fn audio_transform(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    frame: &mut [u8],
    clear_prefix: usize,
    encrypt: bool,
) {
    if frame.len() <= clear_prefix {
        return;
    }
    let body = &mut frame[clear_prefix..];
    let whole = (body.len() / BLOCK_LEN) * BLOCK_LEN;
    if whole == 0 {
        return;
    }
    let blocks = &mut body[..whole];
    if encrypt {
        cbc_encrypt_blocks_in_place(key, iv, blocks);
    } else {
        cbc_decrypt_blocks_in_place(key, iv, blocks);
    }
}

pub fn adts_header_len(frame: &[u8]) -> Result<usize> {
    if frame.len() < ADTS_HEADER_LEN_NO_CRC {
        return Err(Error::InvalidInput("ADTS frame shorter than 7-byte header"));
    }
    let protection_absent = frame[1] & 0x01;
    Ok(if protection_absent == 1 {
        ADTS_HEADER_LEN_NO_CRC
    } else {
        ADTS_HEADER_LEN_WITH_CRC
    })
}

pub fn aac_encrypt_frame(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    frame: &[u8],
) -> Result<Vec<u8>> {
    let hdr = adts_header_len(frame)?;
    let mut out = frame.to_vec();
    audio_transform(key, iv, &mut out, hdr + AUDIO_CLEAR_LEADER_LEN, true);
    Ok(out)
}

pub fn aac_decrypt_frame(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    frame: &[u8],
) -> Result<Vec<u8>> {
    let hdr = adts_header_len(frame)?;
    let mut out = frame.to_vec();
    audio_transform(key, iv, &mut out, hdr + AUDIO_CLEAR_LEADER_LEN, false);
    Ok(out)
}

pub fn ac3_encrypt_frame(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], frame: &[u8]) -> Vec<u8> {
    let mut out = frame.to_vec();
    audio_transform(key, iv, &mut out, AUDIO_CLEAR_LEADER_LEN, true);
    out
}

pub fn ac3_decrypt_frame(key: &[u8; KEY_LEN], iv: &[u8; BLOCK_LEN], frame: &[u8]) -> Vec<u8> {
    let mut out = frame.to_vec();
    audio_transform(key, iv, &mut out, AUDIO_CLEAR_LEADER_LEN, false);
    out
}

fn eac3_transform_audio_frame(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    syncframes: &[&[u8]],
    encrypt: bool,
) -> Vec<u8> {
    let total: usize = syncframes.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(total);
    if encrypt {
        let mut enc = Aes128CbcEnc::new(key.into(), iv.into());
        for sf in syncframes {
            let start = out.len();
            out.extend_from_slice(sf);
            if sf.len() > AUDIO_CLEAR_LEADER_LEN {
                let body = &mut out[start + AUDIO_CLEAR_LEADER_LEN..];
                let whole = (body.len() / BLOCK_LEN) * BLOCK_LEN;
                for chunk in body[..whole].chunks_exact_mut(BLOCK_LEN) {
                    enc.encrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
        }
    } else {
        let mut dec = Aes128CbcDec::new(key.into(), iv.into());
        for sf in syncframes {
            let start = out.len();
            out.extend_from_slice(sf);
            if sf.len() > AUDIO_CLEAR_LEADER_LEN {
                let body = &mut out[start + AUDIO_CLEAR_LEADER_LEN..];
                let whole = (body.len() / BLOCK_LEN) * BLOCK_LEN;
                for chunk in body[..whole].chunks_exact_mut(BLOCK_LEN) {
                    dec.decrypt_block_mut(GenericArray::from_mut_slice(chunk));
                }
            }
        }
    }
    out
}

/// Encrypt one Enhanced AC-3 audio frame (one independent syncframe plus any
/// associated dependent syncframes) per Apple HLS SAMPLE-AES: each syncframe
/// leaves its first 16 bytes and any `<16`-byte trailer clear, while CBC
/// chains across syncframes within the same audio frame.
pub fn eac3_encrypt_audio_frame(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    syncframes: &[&[u8]],
) -> Vec<u8> {
    eac3_transform_audio_frame(key, iv, syncframes, true)
}

/// Decrypt one Enhanced AC-3 audio frame (one independent syncframe plus any
/// associated dependent syncframes) per Apple HLS SAMPLE-AES.
pub fn eac3_decrypt_audio_frame(
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK_LEN],
    syncframes: &[&[u8]],
) -> Vec<u8> {
    eac3_transform_audio_frame(key, iv, syncframes, false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum HlsEncryptionMethod {
    Aes128,
    SampleAes,
}

impl HlsEncryptionMethod {
    pub fn name(&self) -> &'static str {
        match self {
            HlsEncryptionMethod::Aes128 => "AES-128",
            HlsEncryptionMethod::SampleAes => "SAMPLE-AES",
        }
    }
}

bitforge::impl_spec_display!(HlsEncryptionMethod);

pub fn format_iv(iv: &[u8; BLOCK_LEN]) -> String {
    let mut s = String::with_capacity(2 + 2 * BLOCK_LEN);
    s.push_str("0x");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in iv {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn iv_from_sequence_number(media_sequence: u128) -> [u8; BLOCK_LEN] {
    media_sequence.to_be_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ExtXKey {
    pub method: HlsEncryptionMethod,
    pub uri: String,
    pub iv: Option<[u8; BLOCK_LEN]>,
    pub keyformat: Option<String>,
    pub keyformatversions: Option<String>,
}

impl ExtXKey {
    pub fn fairplay_sample_aes(skd_uri: impl Into<String>) -> Self {
        Self {
            method: HlsEncryptionMethod::SampleAes,
            uri: skd_uri.into(),
            iv: None,
            keyformat: Some(String::from("com.apple.streamingkeydelivery")),
            keyformatversions: Some(String::from("1")),
        }
    }

    pub fn aes128(uri: impl Into<String>, iv: [u8; BLOCK_LEN]) -> Self {
        Self {
            method: HlsEncryptionMethod::Aes128,
            uri: uri.into(),
            iv: Some(iv),
            keyformat: None,
            keyformatversions: None,
        }
    }

    pub fn to_tag(&self) -> String {
        let mut s = String::from("#EXT-X-KEY:METHOD=");
        s.push_str(self.method.name());
        s.push_str(",URI=\"");
        s.push_str(&self.uri);
        s.push('"');
        if let Some(iv) = self.iv {
            s.push_str(",IV=");
            s.push_str(&format_iv(&iv));
        }
        if let Some(ref kf) = self.keyformat {
            s.push_str(",KEYFORMAT=\"");
            s.push_str(kf);
            s.push('"');
        }
        if let Some(ref kfv) = self.keyformatversions {
            s.push_str(",KEYFORMATVERSIONS=\"");
            s.push_str(kfv);
            s.push('"');
        }
        s
    }
}

impl core::fmt::Display for ExtXKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_tag())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const TEST_KEY: [u8; 16] = [0x3C; 16];
    const TEST_IV: [u8; 16] = [
        0xD5, 0xFB, 0xD6, 0xB8, 0x2E, 0xD9, 0x3E, 0x4E, 0xF9, 0x8A, 0xE4, 0x09, 0x31, 0xEE, 0x33,
        0xB7,
    ];

    #[test]
    fn h264_cbc_chains_across_blocks_within_nal() {
        // Two identical plaintext blocks at offsets 32..48 and 192..208.
        // With proper CBC chaining their ciphertexts must differ; resetting the
        // IV on each block would produce identical ciphertexts.
        let mut nal = vec![0xAAu8; 300];
        nal[0] = 0x65; // IDR slice (type 5)
        nal[32..48].fill(0x11);
        nal[192..208].fill(0x11);

        let mut enc_raw = nal.clone();
        h264_transform_pattern(&TEST_KEY, &TEST_IV, &mut enc_raw, true);
        assert_ne!(
            &enc_raw[32..48],
            &enc_raw[192..208],
            "second encrypted block must chain from first block's ciphertext, not reset IV"
        );

        let enc = h264_encrypt_nal(&TEST_KEY, &TEST_IV, &nal);
        let dec = h264_decrypt_nal(&TEST_KEY, &TEST_IV, &enc);
        assert_eq!(dec, nal);
    }

    #[test]
    fn h264_leaves_exact_trailing_16_byte_block_unencrypted() {
        // Offset 32 + 4*160 = 672, total len = 688 => trailing 16 bytes at 672..688
        // must remain in the clear (offset + 16 < len is false).
        let mut nal = vec![0x55u8; 688];
        nal[0] = 0x41; // non-IDR slice (type 1)
        nal[672..688].copy_from_slice(&[
            0x0B, 0x0F, 0xB2, 0x1B, 0x82, 0x11, 0x69, 0xFA, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
            0x70, 0x80,
        ]);

        let mut enc_raw = nal.clone();
        h264_transform_pattern(&TEST_KEY, &TEST_IV, &mut enc_raw, true);
        assert_eq!(&enc_raw[672..688], &nal[672..688]);
        assert_ne!(&enc_raw[32..48], &nal[32..48]);

        let enc = h264_encrypt_nal(&TEST_KEY, &TEST_IV, &nal);
        let dec = h264_decrypt_nal(&TEST_KEY, &TEST_IV, &enc);
        assert_eq!(dec, nal);
    }

    #[test]
    fn h264_double_emulation_prevention_roundtrip_preserves_original_epb() {
        // Clear H.264 NAL already containing an emulation-prevention sequence
        // 00 00 03 00 in an unencrypted gap (offset 80..84).
        let mut nal = vec![0x44u8; 250];
        nal[0] = 0x65;
        nal[80..84].copy_from_slice(&[0x00, 0x00, 0x03, 0x00]);

        let enc = h264_encrypt_nal(&TEST_KEY, &TEST_IV, &nal);
        // Encrypted NAL must contain the double-escaped 00 00 03 03 00 sequence.
        assert!(enc.windows(5).any(|w| w == [0x00, 0x00, 0x03, 0x03, 0x00]));

        let (dec, removed) = h264_decrypt_nal_with_removed(&TEST_KEY, &TEST_IV, &enc);
        assert_eq!(dec, nal);
        assert_eq!(dec.len() + removed.len(), enc.len());
    }
}
