//! Fixed-bucket AEAD plaintext padding to prevent ciphertext length side-channels.
//!
//! Format: `u32_be(plaintext.len()) || plaintext || zero_bytes`, padded to the
//! smallest bucket `B` in a strictly ascending `buckets` slice such that
//! `4 + plaintext.len() <= B`.
//!
//! Decoding (`unpad_from_buckets`) fails closed on:
//! - invalid bucket tables (empty, non-ascending, or `< 4`),
//! - input lengths that are not an exact member of `buckets`,
//! - declared lengths that exceed `padded.len() - 4`,
//! - non-minimal bucket choices (where `4 + declared_len` fits in a smaller bucket),
//! - any non-zero trailing padding byte.

use crate::{DagError, Result};

/// Fixed header length in bytes (`u32` big-endian plaintext byte length).
pub const PAD_LEN_PREFIX_BYTES: usize = 4;

fn validate_buckets(buckets: &[usize]) -> Result<()> {
    if buckets.is_empty() {
        return Err(DagError::Crypto(
            "padding bucket table must not be empty".to_owned(),
        ));
    }
    let mut prev: Option<usize> = None;
    for &b in buckets {
        if b < PAD_LEN_PREFIX_BYTES {
            return Err(DagError::Crypto(format!(
                "padding bucket {b} must be >= {PAD_LEN_PREFIX_BYTES}"
            )));
        }
        if let Some(p) = prev
            && b <= p
        {
            return Err(DagError::Crypto(format!(
                "padding bucket table must be strictly ascending ({b} <= {p})"
            )));
        }
        prev = Some(b);
    }
    Ok(())
}

/// Pads `plaintext` as `u32_be(plaintext.len()) || plaintext || 0x00...` up to the
/// smallest bucket `B` in strictly ascending `buckets` with `4 + plaintext.len() <= B`.
///
/// Fails closed if `buckets` is invalid or `4 + plaintext.len() > max(buckets)`.
pub fn pad_to_buckets(plaintext: &[u8], buckets: &[usize]) -> Result<Vec<u8>> {
    validate_buckets(buckets)?;

    let declared_len_u32 = u32::try_from(plaintext.len()).map_err(|_| {
        DagError::Crypto("plaintext length exceeds u32::MAX for bucket padding".to_owned())
    })?;
    let required = plaintext
        .len()
        .checked_add(PAD_LEN_PREFIX_BYTES)
        .ok_or_else(|| DagError::Crypto("plaintext length overflow during padding".to_owned()))?;

    let Some(&bucket) = buckets.iter().find(|&&b| required <= b) else {
        let max_bucket = *buckets.last().expect("validated non-empty");
        return Err(DagError::Crypto(format!(
            "plaintext ({} bytes + {PAD_LEN_PREFIX_BYTES}B prefix = {required} bytes) exceeds maximum padding bucket ({max_bucket} bytes)",
            plaintext.len()
        )));
    };

    let mut out = vec![0u8; bucket];
    out[..PAD_LEN_PREFIX_BYTES].copy_from_slice(&declared_len_u32.to_be_bytes());
    out[PAD_LEN_PREFIX_BYTES..PAD_LEN_PREFIX_BYTES + plaintext.len()].copy_from_slice(plaintext);
    Ok(out)
}

/// Unpads a bucket-padded plaintext buffer produced by [`pad_to_buckets`].
///
/// Enforces:
/// 1. `padded.len()` is an exact member of `buckets` (and `>= 4`).
/// 2. `declared_len` fits within `padded.len() - 4`.
/// 3. Minimal canonical bucket: `4 + declared_len` does NOT fit in any smaller bucket.
/// 4. Every trailing padding byte after `4 + declared_len` is strictly `0x00`.
pub fn unpad_from_buckets(padded: &[u8], buckets: &[usize]) -> Result<Vec<u8>> {
    validate_buckets(buckets)?;

    let Some(bucket_idx) = buckets.iter().position(|&b| b == padded.len()) else {
        return Err(DagError::Crypto(format!(
            "padded length {} is not an exact member of allowed padding buckets",
            padded.len()
        )));
    };
    if padded.len() < PAD_LEN_PREFIX_BYTES {
        return Err(DagError::Crypto(
            "padded buffer shorter than 4-byte length prefix".to_owned(),
        ));
    }

    let len_bytes: [u8; PAD_LEN_PREFIX_BYTES] = padded[..PAD_LEN_PREFIX_BYTES]
        .try_into()
        .expect("checked length >= 4");
    let declared_len = u32::from_be_bytes(len_bytes) as usize;
    let max_payload = padded.len() - PAD_LEN_PREFIX_BYTES;
    if declared_len > max_payload {
        return Err(DagError::Crypto(format!(
            "declared plaintext length {declared_len} exceeds bucket payload capacity {max_payload}"
        )));
    }

    let required = declared_len + PAD_LEN_PREFIX_BYTES;
    if bucket_idx > 0 && required <= buckets[bucket_idx - 1] {
        return Err(DagError::Crypto(format!(
            "non-minimal padding bucket {} used for {declared_len}-byte plaintext (fits in {})",
            padded.len(),
            buckets[bucket_idx - 1]
        )));
    }

    let mut non_zero_acc = 0u8;
    for &b in &padded[required..] {
        non_zero_acc |= b;
    }
    if non_zero_acc != 0 {
        return Err(DagError::Crypto(
            "non-zero trailing padding byte rejected".to_owned(),
        ));
    }

    Ok(padded[PAD_LEN_PREFIX_BYTES..required].to_vec())
}
