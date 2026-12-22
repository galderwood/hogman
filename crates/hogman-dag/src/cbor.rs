//! Strict deterministic RFC 8949 CBOR codec over `ciborium`.
//!
//! Enforces the Hogman V2 Layer-0 canonicalization contract:
//! - Deterministic shortest-length integer encoding and definite-length items only
//! - Map keys sorted strictly in RFC 8949 §4.2.1 bytewise lexicographic order of
//!   their deterministic encodings (and integer-only keys for Layer-0 protocol objects)
//! - Floats, CBOR tags (including bignum tags), indefinite-length items, duplicate
//!   map keys, `undefined` simple values, excessive nesting, and trailing bytes are
//!   all rejected fail-closed
//! - Decode-time canonical round-trip check: every decoded CBOR payload is
//!   re-encoded canonically and rejected unless `canonical_bytes == input_bytes`
//! - Unsigned entry hashing: `BLAKE3("hogman-v2-entry-hash" || canonical_bytes)`

use std::collections::BTreeMap;

use ciborium::Value;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, Zeroizing};

use crate::{DagError, ENTRY_HASH_DOMAIN, Result};

/// Maximum permitted CBOR container nesting depth to bound recursion on untrusted input.
pub const MAX_CBOR_DEPTH: usize = 32;

/// Minimum integer representable in CBOR major type 1 without a bignum tag (`-2^64`).
const CBOR_MIN_NON_TAGGED_INT: i128 = -(1i128 << 64);
/// Maximum integer representable in CBOR major type 0 without a bignum tag (`2^64 - 1`).
const CBOR_MAX_NON_TAGGED_INT: i128 = u64::MAX as i128;

/// Trait implemented by Hogman V2 wire structs that serialize as compact,
/// canonical integer-keyed RFC 8949 CBOR maps.
pub trait CanonicalCbor: Sized {
    /// Converts `self` into an integer-keyed `ciborium::Value`.
    fn to_cbor_value(&self) -> Result<Value>;

    /// Decodes `Self` from a validated integer-keyed `ciborium::Value`.
    fn from_cbor_value(value: &Value) -> Result<Self>;

    /// Encodes `self` into canonical RFC 8949 CBOR bytes with integer map keys.
    fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        let value = self.to_cbor_value()?;
        encode_canonical_value_int_keys(&value)
    }

    /// Decodes `Self` from canonical RFC 8949 CBOR bytes with integer map keys,
    /// enforcing the full decode-time canonical round-trip byte equality check.
    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let value = decode_canonical_value_int_keys(bytes)?;
        Self::from_cbor_value(&value)
    }
}

/// Computes the domain-separated Layer-0 unsigned entry hash:
/// `BLAKE3("hogman-v2-entry-hash" || canonical_unsigned_body_bytes)`.
pub fn entry_hash(canonical_unsigned_body_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ENTRY_HASH_DOMAIN);
    hasher.update(canonical_unsigned_body_bytes);
    *hasher.finalize().as_bytes()
}

/// Recursively zeroizes heap-allocated byte and text buffers inside a CBOR [`Value`].
///
/// Note: `ciborium`'s internal streaming decoder scratch buffers are outside Rust
/// ownership and cannot be zeroized here.
pub(crate) fn zeroize_cbor_value(v: &mut Value) {
    match v {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_cbor_value(item);
            }
        }
        Value::Map(entries) => {
            for (k, val) in entries {
                zeroize_cbor_value(k);
                zeroize_cbor_value(val);
            }
        }
        Value::Tag(_, inner) => zeroize_cbor_value(inner),
        Value::Integer(_) | Value::Bool(_) | Value::Null | Value::Float(_) | _ => {}
    }
}

/// Canonicalizes a [`Value`] recursively according to RFC 8949 §4.2.1.
///
/// Rejects floats, CBOR tags, bignums outside major types 0/1, duplicate map keys,
/// nesting deeper than [`MAX_CBOR_DEPTH`], and (when `require_int_keys` is `true`)
/// any map key that is not an integer.
pub fn canonicalize_value(value: Value, require_int_keys: bool) -> Result<Value> {
    canonicalize_value_inner(value, require_int_keys, 0)
}

fn canonicalize_value_inner(value: Value, require_int_keys: bool, depth: usize) -> Result<Value> {
    if depth > MAX_CBOR_DEPTH {
        return Err(DagError::CanonicalCbor(format!(
            "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
        )));
    }

    match value {
        Value::Float(_) => Err(DagError::CanonicalCbor(
            "floating-point values are forbidden in canonical CBOR".to_owned(),
        )),
        Value::Tag(tag, mut inner) => {
            zeroize_cbor_value(&mut inner);
            Err(DagError::CanonicalCbor(format!(
                "CBOR tag {tag} is forbidden in canonical CBOR"
            )))
        }
        Value::Integer(int) => {
            let v = i128::from(int);
            if !(CBOR_MIN_NON_TAGGED_INT..=CBOR_MAX_NON_TAGGED_INT).contains(&v) {
                return Err(DagError::CanonicalCbor(
                    "integer exceeds 64-bit CBOR major type 0/1 range (bignum tags forbidden)"
                        .to_owned(),
                ));
            }
            Ok(Value::Integer(int))
        }
        Value::Bytes(_) | Value::Text(_) | Value::Bool(_) | Value::Null => Ok(value),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut iter = items.into_iter();
            while let Some(item) = iter.next() {
                match canonicalize_value_inner(item, require_int_keys, depth + 1) {
                    Ok(canon_item) => out.push(canon_item),
                    Err(e) => {
                        for v in &mut out {
                            zeroize_cbor_value(v);
                        }
                        for mut rem in iter {
                            zeroize_cbor_value(&mut rem);
                        }
                        return Err(e);
                    }
                }
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());
            let mut iter = entries.into_iter();
            while let Some((mut k, mut v)) = iter.next() {
                if require_int_keys && !matches!(k, Value::Integer(_)) {
                    zeroize_cbor_value(&mut k);
                    zeroize_cbor_value(&mut v);
                    for (mut kb, mut kc, mut vc) in encoded_entries {
                        kb.zeroize();
                        zeroize_cbor_value(&mut kc);
                        zeroize_cbor_value(&mut vc);
                    }
                    for (mut rk, mut rv) in iter {
                        zeroize_cbor_value(&mut rk);
                        zeroize_cbor_value(&mut rv);
                    }
                    return Err(DagError::CanonicalCbor(
                        "non-integer map key is forbidden in integer-keyed canonical CBOR"
                            .to_owned(),
                    ));
                }
                let k_canon = match canonicalize_value_inner(k, require_int_keys, depth + 1) {
                    Ok(kc) => kc,
                    Err(e) => {
                        zeroize_cbor_value(&mut v);
                        for (mut kb, mut kc, mut vc) in encoded_entries {
                            kb.zeroize();
                            zeroize_cbor_value(&mut kc);
                            zeroize_cbor_value(&mut vc);
                        }
                        for (mut rk, mut rv) in iter {
                            zeroize_cbor_value(&mut rk);
                            zeroize_cbor_value(&mut rv);
                        }
                        return Err(e);
                    }
                };
                let v_canon = match canonicalize_value_inner(v, require_int_keys, depth + 1) {
                    Ok(vc) => vc,
                    Err(e) => {
                        let mut k_canon = k_canon;
                        zeroize_cbor_value(&mut k_canon);
                        for (mut kb, mut kc, mut vc) in encoded_entries {
                            kb.zeroize();
                            zeroize_cbor_value(&mut kc);
                            zeroize_cbor_value(&mut vc);
                        }
                        for (mut rk, mut rv) in iter {
                            zeroize_cbor_value(&mut rk);
                            zeroize_cbor_value(&mut rv);
                        }
                        return Err(e);
                    }
                };
                let k_bytes = match serialize_raw_value(&k_canon) {
                    Ok(b) => b,
                    Err(e) => {
                        let mut k_canon = k_canon;
                        let mut v_canon = v_canon;
                        zeroize_cbor_value(&mut k_canon);
                        zeroize_cbor_value(&mut v_canon);
                        for (mut kb, mut kc, mut vc) in encoded_entries {
                            kb.zeroize();
                            zeroize_cbor_value(&mut kc);
                            zeroize_cbor_value(&mut vc);
                        }
                        for (mut rk, mut rv) in iter {
                            zeroize_cbor_value(&mut rk);
                            zeroize_cbor_value(&mut rv);
                        }
                        return Err(e);
                    }
                };
                encoded_entries.push((k_bytes, k_canon, v_canon));
            }

            // RFC 8949 §4.2.1 Core Deterministic Encoding: sort map keys in bytewise
            // lexicographic order of their deterministic encodings.
            encoded_entries.sort_by(|a, b| a.0.cmp(&b.0));

            for pair in encoded_entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    for (mut kb, mut kc, mut vc) in encoded_entries {
                        kb.zeroize();
                        zeroize_cbor_value(&mut kc);
                        zeroize_cbor_value(&mut vc);
                    }
                    return Err(DagError::CanonicalCbor(
                        "duplicate map key in canonical CBOR".to_owned(),
                    ));
                }
            }

            let sorted = encoded_entries
                .into_iter()
                .map(|(mut kb, k, v)| {
                    kb.zeroize();
                    (k, v)
                })
                .collect();
            Ok(Value::Map(sorted))
        }
        _ => Err(DagError::CanonicalCbor(
            "unsupported CBOR value variant".to_owned(),
        )),
    }
}

fn cbor_arg_header_len(arg: u64) -> usize {
    match arg {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Computes the exact (for canonical values) or tight upper-bound RFC 8949 encoded byte length
/// of `value` using saturating arithmetic, so serialization buffers can be pre-allocated without
/// reallocations that could leave partial plaintext fragments on freed heap slabs.
pub fn estimate_cbor_size(value: &Value) -> usize {
    match value {
        Value::Integer(int) => {
            let v = i128::from(*int);
            if v >= 0 {
                u64::try_from(v).map_or(9, cbor_arg_header_len)
            } else {
                u64::try_from((-1i128).saturating_sub(v)).map_or(9, cbor_arg_header_len)
            }
        }
        Value::Bytes(b) => cbor_arg_header_len(b.len() as u64).saturating_add(b.len()),
        Value::Text(s) => cbor_arg_header_len(s.len() as u64).saturating_add(s.len()),
        Value::Array(items) => items
            .iter()
            .fold(cbor_arg_header_len(items.len() as u64), |acc, item| {
                acc.saturating_add(estimate_cbor_size(item))
            }),
        Value::Map(entries) => {
            entries
                .iter()
                .fold(cbor_arg_header_len(entries.len() as u64), |acc, (k, v)| {
                    acc.saturating_add(estimate_cbor_size(k))
                        .saturating_add(estimate_cbor_size(v))
                })
        }
        Value::Tag(tag, inner) => {
            cbor_arg_header_len(*tag).saturating_add(estimate_cbor_size(inner))
        }
        Value::Bool(_) | Value::Null => 1,
        Value::Float(_) => 9,
        // `ciborium::Value` is `#[non_exhaustive]`; exotic simple values are rejected by
        // domain decoders and fall back to a 1-byte estimate here.
        _ => 1,
    }
}

fn serialize_raw_value(value: &Value) -> Result<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(estimate_cbor_size(value)));
    ciborium::ser::into_writer(value, &mut *buf)
        .map_err(|e| DagError::CanonicalCbor(format!("CBOR serialization failed: {e}")))?;
    Ok(std::mem::take(&mut *buf))
}

/// Encodes a [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes.
pub fn encode_canonical_value(value: &Value) -> Result<Vec<u8>> {
    let mut canon = canonicalize_value(value.clone(), false)?;
    let res = serialize_raw_value(&canon);
    zeroize_cbor_value(&mut canon);
    res
}

/// Encodes a [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes,
/// requiring every map key at every nesting level to be an integer.
pub fn encode_canonical_value_int_keys(value: &Value) -> Result<Vec<u8>> {
    let mut canon = canonicalize_value(value.clone(), true)?;
    let res = serialize_raw_value(&canon);
    zeroize_cbor_value(&mut canon);
    res
}

/// Decodes `input` into a [`Value`], enforcing all canonical CBOR constraints
/// and the fail-closed round-trip byte equality check (`canonical_bytes == input`).
pub fn decode_canonical_value(input: &[u8]) -> Result<Value> {
    decode_canonical_value_inner(input, false)
}

/// Decodes `input` into a [`Value`] with integer-only map keys, enforcing all
/// canonical CBOR constraints and the round-trip byte equality check.
pub fn decode_canonical_value_int_keys(input: &[u8]) -> Result<Value> {
    decode_canonical_value_inner(input, true)
}

fn decode_canonical_value_inner(input: &[u8], require_int_keys: bool) -> Result<Value> {
    if input.is_empty() {
        return Err(DagError::CanonicalCbor("empty CBOR input".to_owned()));
    }

    let mut cursor = input;
    let mut parsed: Value =
        ciborium::de::from_reader_with_recursion_limit(&mut cursor, MAX_CBOR_DEPTH + 1)
            .map_err(|e| DagError::CanonicalCbor(format!("CBOR parse failed: {e}")))?;

    if !cursor.is_empty() {
        let trailing = cursor.len();
        zeroize_cbor_value(&mut parsed);
        return Err(DagError::CanonicalCbor(format!(
            "trailing bytes after CBOR item ({trailing} extra byte(s))"
        )));
    }

    let mut canon = canonicalize_value(parsed, require_int_keys)?;
    let reencoded = match serialize_raw_value(&canon) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) => {
            zeroize_cbor_value(&mut canon);
            return Err(e);
        }
    };

    if reencoded.as_slice() != input {
        zeroize_cbor_value(&mut canon);
        return Err(DagError::CanonicalCbor(
            "non-canonical CBOR encoding rejected by round-trip byte check".to_owned(),
        ));
    }

    Ok(canon)
}

/// Serializes any [`Serialize`] value into canonical RFC 8949 CBOR bytes.
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let cbor_val = Value::serialized(value)
        .map_err(|e| DagError::CanonicalCbor(format!("failed converting value to CBOR: {e}")))?;
    encode_canonical_value(&cbor_val)
}

/// Deserializes any [`DeserializeOwned`] value from canonical RFC 8949 CBOR bytes,
/// verifying canonical encoding before deserializing into `T`.
pub fn decode_canonical<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    let canon = decode_canonical_value(input)?;
    canon
        .deserialized()
        .map_err(|e| DagError::CanonicalCbor(format!("failed decoding CBOR value: {e}")))
}

/// Constructs an integer CBOR [`Value`] from a `u64`.
#[inline]
pub fn cbor_u64(v: u64) -> Value {
    Value::Integer(v.into())
}

/// Constructs an integer CBOR [`Value`] from an `i64`.
#[inline]
pub fn cbor_i64(v: i64) -> Value {
    Value::Integer(v.into())
}

/// Constructs an integer CBOR [`Value`] from a `u16`.
#[inline]
pub fn cbor_u16(v: u16) -> Value {
    Value::Integer(v.into())
}

/// Constructs a byte-string CBOR [`Value`].
#[inline]
pub fn cbor_bytes(bytes: impl Into<Vec<u8>>) -> Value {
    Value::Bytes(bytes.into())
}

/// Constructs a text-string CBOR [`Value`].
#[inline]
pub fn cbor_text(s: impl Into<String>) -> Value {
    Value::Text(s.into())
}

/// Helper for building integer-keyed CBOR maps cleanly.
#[derive(Debug, Default)]
pub struct CborMapBuilder {
    entries: Vec<(Value, Value)>,
}

impl CborMapBuilder {
    /// Creates an empty integer-keyed CBOR map builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a `(key, value)` pair into the map.
    pub fn insert(&mut self, key: u64, value: Value) -> &mut Self {
        self.entries.push((cbor_u64(key), value));
        self
    }

    /// Inserts `(key, value)` only when `value` is `Some`.
    pub fn insert_opt(&mut self, key: u64, value: Option<Value>) -> &mut Self {
        if let Some(v) = value {
            self.entries.push((cbor_u64(key), v));
        }
        self
    }

    /// Finalizes the map as a `Value::Map`.
    pub fn build(self) -> Value {
        Value::Map(self.entries)
    }
}

/// Strict reader for integer-keyed CBOR maps that rejects missing required fields,
/// non-unsigned keys, duplicate keys, and unexpected/unknown fields.
#[derive(Debug)]
pub struct CborMapReader<'a> {
    fields: BTreeMap<u64, &'a Value>,
}

impl<'a> CborMapReader<'a> {
    /// Wraps a `Value::Map` whose keys are unsigned integers.
    pub fn new(value: &'a Value) -> Result<Self> {
        let Some(entries) = value.as_map() else {
            return Err(DagError::CanonicalCbor("expected CBOR map".to_owned()));
        };
        let mut fields = BTreeMap::new();
        for (k, v) in entries {
            let key = expect_u64(k)?;
            if fields.insert(key, v).is_some() {
                return Err(DagError::CanonicalCbor(format!(
                    "duplicate integer map key {key}"
                )));
            }
        }
        Ok(Self { fields })
    }

    /// Consumes a required integer key or returns an error if absent.
    pub fn take_required(&mut self, key: u64) -> Result<&'a Value> {
        self.fields
            .remove(&key)
            .ok_or_else(|| DagError::CanonicalCbor(format!("missing required map key {key}")))
    }

    /// Consumes an optional integer key if present.
    pub fn take_optional(&mut self, key: u64) -> Option<&'a Value> {
        self.fields.remove(&key)
    }

    /// Ensures no unconsumed/unknown keys remain in the map.
    pub fn finish(self) -> Result<()> {
        if let Some((&extra, _)) = self.fields.iter().next() {
            return Err(DagError::CanonicalCbor(format!(
                "unexpected unknown CBOR map key {extra}"
            )));
        }
        Ok(())
    }
}

/// Extracts a `u64` from a CBOR [`Value`].
pub fn expect_u64(value: &Value) -> Result<u64> {
    let Some(int) = value.as_integer() else {
        return Err(DagError::CanonicalCbor("expected CBOR integer".to_owned()));
    };
    u64::try_from(int)
        .map_err(|_| DagError::CanonicalCbor("CBOR integer out of u64 range".to_owned()))
}

/// Extracts an `i64` from a CBOR [`Value`].
pub fn expect_i64(value: &Value) -> Result<i64> {
    let Some(int) = value.as_integer() else {
        return Err(DagError::CanonicalCbor("expected CBOR integer".to_owned()));
    };
    i64::try_from(int)
        .map_err(|_| DagError::CanonicalCbor("CBOR integer out of i64 range".to_owned()))
}

/// Extracts a `u16` from a CBOR [`Value`].
pub fn expect_u16(value: &Value) -> Result<u16> {
    let v = expect_u64(value)?;
    u16::try_from(v)
        .map_err(|_| DagError::CanonicalCbor("CBOR integer out of u16 range".to_owned()))
}

/// Extracts a `bool` from a CBOR [`Value`].
pub fn expect_bool(value: &Value) -> Result<bool> {
    value
        .as_bool()
        .ok_or_else(|| DagError::CanonicalCbor("expected CBOR bool".to_owned()))
}

/// Extracts a byte slice from a CBOR [`Value`].
pub fn expect_bytes(value: &Value) -> Result<&[u8]> {
    value
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or_else(|| DagError::CanonicalCbor("expected CBOR byte string".to_owned()))
}

/// Extracts a fixed-size byte array `[u8; N]` from a CBOR [`Value`].
pub fn expect_fixed_bytes<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let slice = expect_bytes(value)?;
    slice.try_into().map_err(|_| {
        DagError::CanonicalCbor(format!(
            "expected {N}-byte CBOR byte string, got {} bytes",
            slice.len()
        ))
    })
}

/// Extracts a UTF-8 string slice from a CBOR [`Value`].
pub fn expect_text(value: &Value) -> Result<&str> {
    value
        .as_text()
        .ok_or_else(|| DagError::CanonicalCbor("expected CBOR text string".to_owned()))
}

/// Extracts a CBOR array slice from a CBOR [`Value`].
pub fn expect_array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| DagError::CanonicalCbor("expected CBOR array".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_cbor_size_matches_canonical_encoding() {
        let samples = vec![
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            cbor_u64(0),
            cbor_u64(23),
            cbor_u64(24),
            cbor_u64(0xff),
            cbor_u64(0x100),
            cbor_u64(0xffff),
            cbor_u64(0x1_0000),
            cbor_u64(u32::MAX as u64),
            cbor_u64(u32::MAX as u64 + 1),
            cbor_u64(u64::MAX),
            cbor_i64(-1),
            cbor_i64(-24),
            cbor_i64(-25),
            cbor_i64(-256),
            cbor_i64(-257),
            cbor_i64(-65536),
            cbor_i64(-65537),
            cbor_i64(i64::MIN),
            cbor_bytes(vec![]),
            cbor_bytes(vec![0xaa; 23]),
            cbor_bytes(vec![0xbb; 24]),
            cbor_bytes(vec![0xcc; 300]),
            cbor_text(""),
            cbor_text("hello world"),
            cbor_text("x".repeat(40)),
            Value::Array(vec![cbor_u64(1), cbor_text("abc"), cbor_bytes(vec![9; 30])]),
            Value::Map(vec![
                (cbor_u64(1), cbor_u64(100)),
                (cbor_u64(2), cbor_bytes(vec![1; 44 * 1024])),
                (
                    cbor_u64(24),
                    Value::Array(vec![Value::Bool(true), Value::Null]),
                ),
            ]),
        ];

        for v in samples {
            let encoded = encode_canonical_value(&v).unwrap();
            assert_eq!(estimate_cbor_size(&v), encoded.len(), "mismatch for {v:?}");
        }

        // Verify Tag and Float upper bounds against raw ciborium output.
        let tagged = Value::Tag(42, Box::new(cbor_u64(7)));
        let mut raw = Vec::new();
        ciborium::ser::into_writer(&tagged, &mut raw).unwrap();
        assert_eq!(estimate_cbor_size(&tagged), raw.len());

        let float = Value::Float(1.5);
        let mut raw_f = Vec::new();
        ciborium::ser::into_writer(&float, &mut raw_f).unwrap();
        assert!(estimate_cbor_size(&float) >= raw_f.len());
    }
}
