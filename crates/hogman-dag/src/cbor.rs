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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::{Deref, DerefMut};

use ciborium::Value;
pub use ciborium::Value as CborValue;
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
        encode_canonical_value_int_keys_owned(value)
    }

    /// Decodes `Self` from canonical RFC 8949 CBOR bytes with integer map keys,
    /// enforcing the full decode-time canonical round-trip byte equality check.
    fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        let value = ZeroizingCborValue::new(decode_canonical_value_int_keys(bytes)?);
        Self::from_cbor_value(&value)
    }
}

/// Trait implemented by individual CBOR map field types used by [`CborMapBuilder`],
/// [`CborMapReader`], and [`crate::cbor_map!`].
pub trait CborField: Sized {
    /// Encodes `self` into a [`ciborium::Value`].
    fn to_cbor_field(&self) -> Result<Value>;

    /// Decodes `Self` from a validated [`ciborium::Value`].
    fn from_cbor_field(value: &Value) -> Result<Self>;
}

impl<T: CanonicalCbor> CborField for T {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        self.to_cbor_value()
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Self::from_cbor_value(value)
    }
}

impl CborField for u8 {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u64(u64::from(*self)))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        let v = expect_u64(value)?;
        Self::try_from(v).map_err(|_| {
            DagError::CanonicalCbor(format!("CBOR integer {v} out of u8 range"))
        })
    }
}

impl CborField for u16 {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u16(*self))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_u16(value)
    }
}

impl CborField for u32 {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u32(*self))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_u32(value)
    }
}

impl CborField for u64 {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_u64(*self))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_u64(value)
    }
}

impl CborField for i64 {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_i64(*self))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_i64(value)
    }
}

impl CborField for bool {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(Value::Bool(*self))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_bool(value)
    }
}

impl CborField for String {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_text(self.as_str()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Ok(expect_text(value)?.to_owned())
    }
}

impl CborField for Vec<u8> {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_bytes(self.as_slice()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        Ok(expect_bytes(value)?.to_vec())
    }
}

impl<const N: usize> CborField for [u8; N] {
    #[inline]
    fn to_cbor_field(&self) -> Result<Value> {
        Ok(cbor_bytes(self.as_slice()))
    }

    #[inline]
    fn from_cbor_field(value: &Value) -> Result<Self> {
        expect_fixed_bytes::<N>(value)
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
pub fn zeroize_cbor_value(v: &mut Value) {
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

/// RAII guard that recursively zeroizes a [`ciborium::Value`] on drop unless unwrapped via
/// [`Self::into_inner`].
pub struct ZeroizingCborValue(Option<Value>);

impl ZeroizingCborValue {
    /// Wraps `value` so all nested byte and text buffers are zeroized on drop.
    #[inline]
    pub fn new(value: Value) -> Self {
        Self(Some(value))
    }

    /// Transfers ownership of the inner [`Value`] out of the guard without zeroizing it.
    #[inline]
    pub fn into_inner(mut self) -> Value {
        self.0.take().expect("ZeroizingCborValue already consumed")
    }
}

impl Deref for ZeroizingCborValue {
    type Target = Value;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("ZeroizingCborValue already consumed")
    }
}

impl DerefMut for ZeroizingCborValue {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
            .as_mut()
            .expect("ZeroizingCborValue already consumed")
    }
}

impl fmt::Debug for ZeroizingCborValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingCborValue").finish_non_exhaustive()
    }
}

impl Drop for ZeroizingCborValue {
    fn drop(&mut self) {
        if let Some(ref mut v) = self.0 {
            zeroize_cbor_value(v);
        }
    }
}

/// RAII guard that recursively zeroizes every [`ciborium::Value`] in a `Vec` on drop unless
/// unwrapped via [`Self::into_inner`].
pub struct ZeroizingCborVec(Vec<Value>);

impl ZeroizingCborVec {
    /// Wraps an existing `Vec<Value>` for automatic zeroization on drop.
    #[inline]
    pub fn new(items: Vec<Value>) -> Self {
        Self(items)
    }

    /// Allocates an empty guard with capacity for `cap` items.
    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    /// Transfers ownership of the inner `Vec<Value>` out without zeroizing it.
    #[inline]
    pub fn into_inner(mut self) -> Vec<Value> {
        std::mem::take(&mut self.0)
    }
}

impl Deref for ZeroizingCborVec {
    type Target = Vec<Value>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingCborVec {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for ZeroizingCborVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingCborVec")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ZeroizingCborVec {
    fn drop(&mut self) {
        for v in &mut self.0 {
            zeroize_cbor_value(v);
        }
    }
}

struct ZeroizingPairs(Vec<(Value, Value)>);

impl Drop for ZeroizingPairs {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            zeroize_cbor_value(k);
            zeroize_cbor_value(v);
        }
    }
}

struct ZeroizingKeyedEntries<K>(Vec<(K, Value, Value)>);

impl<K> ZeroizingKeyedEntries<K> {
    fn into_inner(mut self) -> Vec<(K, Value, Value)> {
        std::mem::take(&mut self.0)
    }
}

impl<K> Drop for ZeroizingKeyedEntries<K> {
    fn drop(&mut self) {
        for (_, k, v) in &mut self.0 {
            zeroize_cbor_value(k);
            zeroize_cbor_value(v);
        }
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

/// Computes the stack-allocated RFC 8949 §4.2.1 bytewise lexicographic sort key for a
/// validated non-tagged CBOR integer (`-(2^64)..=2^64-1`).
///
/// Major type 0 (`v >= 0`, first byte `0x00..=0x1b`) always sorts before major type 1
/// (`v < 0`, first byte `0x20..=0x3b`). Within each major type, shorter deterministic
/// encodings carry strictly smaller initial bytes than longer encodings, and equal-length
/// encodings compare big-endian payload bytes in ascending unsigned argument order.
#[inline]
fn cbor_int_sort_key(int: ciborium::value::Integer) -> Result<(bool, u64)> {
    let v = i128::from(int);
    if !(CBOR_MIN_NON_TAGGED_INT..=CBOR_MAX_NON_TAGGED_INT).contains(&v) {
        return Err(DagError::CanonicalCbor(
            "integer exceeds 64-bit CBOR major type 0/1 range (bignum tags forbidden)".to_owned(),
        ));
    }
    if v >= 0 {
        Ok((false, v as u64))
    } else {
        Ok((true, (-1i128 - v) as u64))
    }
}

fn canonicalize_value_inner(
    value: Value,
    require_int_keys: bool,
    depth: usize,
) -> Result<Value> {
    let value = ZeroizingCborValue::new(value);
    if depth > MAX_CBOR_DEPTH {
        return Err(DagError::CanonicalCbor(format!(
            "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
        )));
    }

    match value.into_inner() {
        Value::Float(_) => Err(DagError::CanonicalCbor(
            "floating-point values are forbidden in canonical CBOR".to_owned(),
        )),
        Value::Tag(tag, inner) => {
            let _scrub = ZeroizingCborValue::new(*inner);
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
        v @ (Value::Bytes(_) | Value::Text(_) | Value::Bool(_) | Value::Null) => Ok(v),
        Value::Array(items) => {
            let mut items = ZeroizingCborVec::new(items);
            items.reverse();
            let mut out = ZeroizingCborVec::with_capacity(items.len());
            while let Some(item) = items.pop() {
                out.push(canonicalize_value_inner(item, require_int_keys, depth + 1)?);
            }
            Ok(Value::Array(out.into_inner()))
        }
        Value::Map(entries) if require_int_keys => {
            let mut entries = ZeroizingPairs(entries);
            entries.0.reverse();
            let mut int_entries: ZeroizingKeyedEntries<(bool, u64)> =
                ZeroizingKeyedEntries(Vec::with_capacity(entries.0.len()));
            while let Some((k, v)) = entries.0.pop() {
                let k = ZeroizingCborValue::new(k);
                let v = ZeroizingCborValue::new(v);
                let Value::Integer(int) = *k else {
                    return Err(DagError::CanonicalCbor(
                        "non-integer map key is forbidden in integer-keyed canonical CBOR"
                            .to_owned(),
                    ));
                };
                let sort_key = cbor_int_sort_key(int)?;
                if depth + 1 > MAX_CBOR_DEPTH {
                    return Err(DagError::CanonicalCbor(format!(
                        "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
                    )));
                }
                let v_canon = canonicalize_value_inner(v.into_inner(), true, depth + 1)?;
                int_entries.0.push((sort_key, k.into_inner(), v_canon));
            }

            // RFC 8949 §4.2.1 bytewise order for deterministic CBOR integers.
            int_entries.0.sort_by_key(|e| e.0);
            if int_entries.0.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(DagError::CanonicalCbor(
                    "duplicate map key in canonical CBOR".to_owned(),
                ));
            }

            let sorted = int_entries
                .into_inner()
                .into_iter()
                .map(|(_, k, v)| (k, v))
                .collect();
            Ok(Value::Map(sorted))
        }
        Value::Map(entries) => {
            let mut entries = ZeroizingPairs(entries);
            entries.0.reverse();
            let mut encoded_entries: ZeroizingKeyedEntries<Zeroizing<Vec<u8>>> =
                ZeroizingKeyedEntries(Vec::with_capacity(entries.0.len()));
            while let Some((k, v)) = entries.0.pop() {
                let v = ZeroizingCborValue::new(v);
                let k_canon =
                    ZeroizingCborValue::new(canonicalize_value_inner(k, false, depth + 1)?);
                let v_canon = ZeroizingCborValue::new(canonicalize_value_inner(
                    v.into_inner(),
                    false,
                    depth + 1,
                )?);
                let k_bytes = Zeroizing::new(serialize_raw_value(&k_canon)?);
                encoded_entries
                    .0
                    .push((k_bytes, k_canon.into_inner(), v_canon.into_inner()));
            }

            // RFC 8949 §4.2.1 Core Deterministic Encoding: sort map keys in bytewise
            // lexicographic order of their deterministic encodings.
            encoded_entries.0.sort_by(|a, b| a.0.cmp(&b.0));
            if encoded_entries
                .0
                .windows(2)
                .any(|pair| pair[0].0 == pair[1].0)
            {
                return Err(DagError::CanonicalCbor(
                    "duplicate map key in canonical CBOR".to_owned(),
                ));
            }

            let sorted = encoded_entries
                .into_inner()
                .into_iter()
                .map(|(_kb, k, v)| (k, v))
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

/// Encodes an owned [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes,
/// consuming and zeroizing `value` without cloning.
pub fn encode_canonical_value_owned(value: Value) -> Result<Vec<u8>> {
    let canon = ZeroizingCborValue::new(canonicalize_value(value, false)?);
    serialize_raw_value(&canon)
}

/// Encodes a [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes.
pub fn encode_canonical_value(value: &Value) -> Result<Vec<u8>> {
    encode_canonical_value_owned(value.clone())
}

/// Encodes an owned [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes,
/// requiring every map key at every nesting level to be an integer, consuming and
/// zeroizing `value` without cloning.
pub fn encode_canonical_value_int_keys_owned(value: Value) -> Result<Vec<u8>> {
    let canon = ZeroizingCborValue::new(canonicalize_value(value, true)?);
    serialize_raw_value(&canon)
}

/// Encodes a [`Value`] into strict RFC 8949 §4.2.1 canonical CBOR bytes,
/// requiring every map key at every nesting level to be an integer.
pub fn encode_canonical_value_int_keys(value: &Value) -> Result<Vec<u8>> {
    encode_canonical_value_int_keys_owned(value.clone())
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
    let parsed = ZeroizingCborValue::new(
        ciborium::de::from_reader_with_recursion_limit(&mut cursor, MAX_CBOR_DEPTH + 1)
            .map_err(|e| DagError::CanonicalCbor(format!("CBOR parse failed: {e}")))?,
    );

    if !cursor.is_empty() {
        return Err(DagError::CanonicalCbor(format!(
            "trailing bytes after CBOR item ({} extra byte(s))",
            cursor.len()
        )));
    }

    let canon = ZeroizingCborValue::new(canonicalize_value(parsed.into_inner(), require_int_keys)?);
    let reencoded = Zeroizing::new(serialize_raw_value(&canon)?);

    if reencoded.as_slice() != input {
        return Err(DagError::CanonicalCbor(
            "non-canonical CBOR encoding rejected by round-trip byte check".to_owned(),
        ));
    }

    Ok(canon.into_inner())
}

/// Serializes any [`Serialize`] value into canonical RFC 8949 CBOR bytes.
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let cbor_val = Value::serialized(value)
        .map_err(|e| DagError::CanonicalCbor(format!("failed converting value to CBOR: {e}")))?;
    encode_canonical_value_owned(cbor_val)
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

/// Constructs an integer CBOR [`Value`] from a `u32`.
#[inline]
pub fn cbor_u32(v: u32) -> Value {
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

    /// Encodes `value` via [`CborField`] and inserts `(key, encoded)` into the map.
    pub fn insert_field<T: CborField>(&mut self, key: u64, value: &T) -> Result<&mut Self> {
        self.insert(key, value.to_cbor_field()?);
        Ok(self)
    }

    /// Encodes `value` via [`CborField`] and inserts `(key, encoded)` only when `Some`.
    pub fn insert_opt_field<T: CborField>(
        &mut self,
        key: u64,
        value: Option<&T>,
    ) -> Result<&mut Self> {
        if let Some(v) = value {
            self.insert(key, v.to_cbor_field()?);
        }
        Ok(self)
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

    /// Consumes a required integer key and decodes it via [`CborField`].
    pub fn take_field<T: CborField>(&mut self, key: u64) -> Result<T> {
        T::from_cbor_field(self.take_required(key)?)
    }

    /// Consumes an optional integer key if present and decodes it via [`CborField`].
    pub fn take_opt_field<T: CborField>(&mut self, key: u64) -> Result<Option<T>> {
        match self.take_optional(key) {
            Some(v) => Ok(Some(T::from_cbor_field(v)?)),
            None => Ok(None),
        }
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

/// Encodes an iterable of [`CborField`] items as a canonical `Value::Array`.
pub fn cbor_encode_array<'a, T: CborField + 'a>(
    items: impl IntoIterator<Item = &'a T>,
) -> Result<Value> {
    let iter = items.into_iter();
    let mut arr = Vec::with_capacity(iter.size_hint().0);
    for item in iter {
        arr.push(item.to_cbor_field()?);
    }
    Ok(Value::Array(arr))
}

/// Decodes a `Value::Array` of [`CborField`] items with an optional hard upper bound.
pub fn cbor_decode_array<T: CborField>(
    value: &Value,
    max_len: Option<usize>,
    owner: &str,
    field: &str,
) -> Result<Vec<T>> {
    let raw = expect_array(value)?;
    if let Some(limit) = max_len
        && raw.len() > limit
    {
        return Err(DagError::CanonicalCbor(format!(
            "{owner} {field} exceeds maximum {limit} (got {})",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(T::from_cbor_field(item)?);
    }
    Ok(out)
}

/// Decodes a `Value::Array` into a `BTreeSet<T>`, failing closed unless items are strictly
/// sorted ascending and unique.
pub fn cbor_decode_sorted_set<T: CborField + Ord>(
    value: &Value,
    label: &str,
) -> Result<BTreeSet<T>> {
    let mut set = BTreeSet::new();
    for item in expect_array(value)? {
        let val = T::from_cbor_field(item)?;
        if let Some(last) = set.last()
            && val <= *last
        {
            return Err(DagError::CanonicalCbor(format!(
                "{label} must be strictly sorted and unique"
            )));
        }
        set.insert(val);
    }
    Ok(set)
}

/// Decodes a `Value::Array` of record values into a `BTreeMap<K, V>` keyed by `key_fn`,
/// failing closed unless keys are strictly sorted ascending and unique.
pub fn cbor_decode_sorted_map_by_key<K: Ord, V: CborField>(
    value: &Value,
    label: &str,
    key_fn: impl Fn(&V) -> K,
) -> Result<BTreeMap<K, V>> {
    let mut map = BTreeMap::new();
    for item in expect_array(value)? {
        let rec = V::from_cbor_field(item)?;
        let key = key_fn(&rec);
        if let Some((last_k, _)) = map.last_key_value()
            && key <= *last_k
        {
            return Err(DagError::CanonicalCbor(format!(
                "{label} must be strictly sorted and unique"
            )));
        }
        map.insert(key, rec);
    }
    Ok(map)
}

/// Encodes a `BTreeMap<K, V>` as a `Value::Array` of `{0: k, 1: v}` canonical maps.
pub fn cbor_encode_sorted_pair_map<K: CborField, V: CborField>(
    map: &BTreeMap<K, V>,
) -> Result<Value> {
    let mut arr = Vec::with_capacity(map.len());
    for (k, v) in map {
        let mut item = CborMapBuilder::new();
        item.insert_field(0, k)?.insert_field(1, v)?;
        arr.push(item.build());
    }
    Ok(Value::Array(arr))
}

/// Decodes a `Value::Array` of `{0: k, 1: v}` canonical maps into a `BTreeMap<K, V>`,
/// failing closed unless keys are strictly sorted ascending and unique.
pub fn cbor_decode_sorted_pair_map<K: CborField + Ord, V: CborField>(
    value: &Value,
    label: &str,
    max_len: Option<usize>,
    forbid_empty: bool,
) -> Result<BTreeMap<K, V>> {
    let items = expect_array(value)?;
    if forbid_empty && items.is_empty() {
        return Err(DagError::CanonicalCbor(format!(
            "{label} must be omitted when empty"
        )));
    }
    if let Some(limit) = max_len
        && items.len() > limit
    {
        return Err(DagError::CanonicalCbor(format!(
            "{label} exceeds maximum of {limit} entries (got {})",
            items.len()
        )));
    }
    let mut out = BTreeMap::new();
    for item in items {
        let mut ir = CborMapReader::new(item)?;
        let k: K = ir.take_field(0)?;
        let v: V = ir.take_field(1)?;
        ir.finish()?;
        if let Some((last_k, _)) = out.last_key_value()
            && k <= *last_k
        {
            return Err(DagError::CanonicalCbor(format!(
                "{label} must be strictly sorted and unique"
            )));
        }
        out.insert(k, v);
    }
    Ok(out)
}

/// Declaratively implements [`CanonicalCbor`] (and optional unsigned signing body helpers) for
/// an integer-keyed canonical RFC 8949 CBOR map struct.
///
/// Layered strictly on top of [`CborMapBuilder`], [`CborMapReader`], and [`CborField`],
/// preserving fail-closed `r.finish()` unknown-key rejection and RAII [`ZeroizingCborValue`]
/// cleanup on decode.
#[macro_export]
macro_rules! cbor_map {
    (@encode $self:ident, $map:ident,) => {};
    (@encode $self:ident, $map:ident, $key:expr => opt $field:ident $(, $($rest:tt)*)?) => {
        $map.insert_opt_field($key, $self.$field.as_ref())?;
        $crate::cbor_map!(@encode $self, $map, $($($rest)*)?);
    };
    (@encode $self:ident, $map:ident, $key:expr => vec $( (max = $max_len:expr) )? $field:ident $(, $($rest:tt)*)?) => {
        $map.insert($key, $crate::cbor::cbor_encode_array(&$self.$field)?);
        $crate::cbor_map!(@encode $self, $map, $($($rest)*)?);
    };
    (@encode $self:ident, $map:ident, $key:expr => flag_true $field:ident $(, $($rest:tt)*)?) => {
        if $self.$field {
            $map.insert($key, $crate::cbor::CborValue::Bool(true));
        }
        $crate::cbor_map!(@encode $self, $map, $($($rest)*)?);
    };
    (@encode $self:ident, $map:ident, $key:expr => $field:ident $(, $($rest:tt)*)?) => {
        $map.insert_field($key, &$self.$field)?;
        $crate::cbor_map!(@encode $self, $map, $($($rest)*)?);
    };

    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], [$($sig_key:expr => $sig_field:ident)?],) => {{
        $(let $sig_field = $r.take_field($sig_key)?;)?
        $r.finish()?;
        $ty {
            $($acc,)*
            $($sig_field,)?
        }
    }};
    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], $sig:tt, $key:expr => opt $field:ident $(, $($rest:tt)*)?) => {{
        let $field = $r.take_opt_field($key)?;
        $crate::cbor_map!(@decode $ty, $r, [$($acc,)* $field,], $sig, $($($rest)*)?)
    }};
    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], $sig:tt, $key:expr => vec(max = $max_len:expr) $field:ident $(, $($rest:tt)*)?) => {{
        let $field = $crate::cbor::cbor_decode_array(
            $r.take_required($key)?,
            Some($max_len),
            stringify!($ty),
            stringify!($field),
        )?;
        $crate::cbor_map!(@decode $ty, $r, [$($acc,)* $field,], $sig, $($($rest)*)?)
    }};
    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], $sig:tt, $key:expr => vec $field:ident $(, $($rest:tt)*)?) => {{
        let $field = $crate::cbor::cbor_decode_array(
            $r.take_required($key)?,
            None,
            stringify!($ty),
            stringify!($field),
        )?;
        $crate::cbor_map!(@decode $ty, $r, [$($acc,)* $field,], $sig, $($($rest)*)?)
    }};
    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], $sig:tt, $key:expr => flag_true $field:ident $(, $($rest:tt)*)?) => {{
        let $field = match $r.take_optional($key) {
            Some(v) => {
                if !$crate::cbor::expect_bool(v)? {
                    return Err($crate::DagError::CanonicalCbor(format!(
                        "{} key {} ({}) must be omitted when false",
                        stringify!($ty),
                        $key,
                        stringify!($field)
                    )));
                }
                true
            }
            None => false,
        };
        $crate::cbor_map!(@decode $ty, $r, [$($acc,)* $field,], $sig, $($($rest)*)?)
    }};
    (@decode $ty:ident, $r:ident, [$($acc:ident,)*], $sig:tt, $key:expr => $field:ident $(, $($rest:tt)*)?) => {{
        let $field = $r.take_field($key)?;
        $crate::cbor_map!(@decode $ty, $r, [$($acc,)* $field,], $sig, $($($rest)*)?)
    }};

    (@impl_unsigned $ty:ident, [$($fields:tt)*],) => {};
    (@impl_unsigned $ty:ident, [$($fields:tt)*], $sig_key:expr => $sig_field:ident) => {
        impl $ty {
            fn encode_body_map(&self, include_sig: bool) -> $crate::Result<$crate::cbor::CborValue> {
                let mut map = $crate::cbor::CborMapBuilder::new();
                $crate::cbor_map!(@encode self, map, $($fields)*);
                if include_sig {
                    map.insert_field($sig_key, &self.$sig_field)?;
                }
                Ok(map.build())
            }

            fn encode_unsigned_cbor(&self) -> $crate::Result<Vec<u8>> {
                $crate::cbor::encode_canonical_value_int_keys_owned(self.encode_body_map(false)?)
            }
        }
    };

    (@to_cbor_body $self:ident, [$($fields:tt)*],) => {{
        let mut map = $crate::cbor::CborMapBuilder::new();
        $crate::cbor_map!(@encode $self, map, $($fields)*);
        Ok(map.build())
    }};
    (@to_cbor_body $self:ident, [$($fields:tt)*], $sig_key:expr => $sig_field:ident) => {
        $self.encode_body_map(true)
    };

    (
        $ty:ident
        $(, validate = $validate:path)?
        $(, validate_decode = $validate_decode:path)?
        $(, max_bytes = $max_bytes:path)?
        $(, unsigned_sig_key = $sig_key:expr => $sig_field:ident)?
        {
            $($fields:tt)*
        }
    ) => {
        $crate::cbor_map!(@impl_unsigned $ty, [$($fields)*], $($sig_key => $sig_field)?);

        impl $crate::cbor::CanonicalCbor for $ty {
            fn to_cbor_value(&self) -> $crate::Result<$crate::cbor::CborValue> {
                $($validate(self)?;)?
                $crate::cbor_map!(@to_cbor_body self, [$($fields)*], $($sig_key => $sig_field)?)
            }

            fn from_cbor_value(value: &$crate::cbor::CborValue) -> $crate::Result<Self> {
                $(
                    let est = $crate::cbor::estimate_cbor_size(value);
                    if est > $max_bytes {
                        return Err($crate::DagError::CanonicalCbor(format!(
                            "{} ({est} bytes) exceeds maximum {}",
                            stringify!($ty),
                            $max_bytes
                        )));
                    }
                )?
                let mut r = $crate::cbor::CborMapReader::new(value)?;
                let out = $crate::cbor_map!(
                    @decode $ty, r, [], [$($sig_key => $sig_field)?], $($fields)*
                );
                $($validate(&out)?;)?
                $($validate_decode(&out)?;)?
                Ok(out)
            }

            $(
                fn to_canonical_cbor(&self) -> $crate::Result<Vec<u8>> {
                    let bytes = $crate::cbor::encode_canonical_value_int_keys_owned(
                        self.to_cbor_value()?,
                    )?;
                    if bytes.len() > $max_bytes {
                        return Err($crate::DagError::CanonicalCbor(format!(
                            "{} ({} bytes) exceeds maximum {}",
                            stringify!($ty),
                            bytes.len(),
                            $max_bytes
                        )));
                    }
                    Ok(bytes)
                }

                fn from_canonical_cbor(bytes: &[u8]) -> $crate::Result<Self> {
                    if bytes.len() > $max_bytes {
                        return Err($crate::DagError::CanonicalCbor(format!(
                            "{} ({} bytes) exceeds maximum {}",
                            stringify!($ty),
                            bytes.len(),
                            $max_bytes
                        )));
                    }
                    let value = $crate::cbor::ZeroizingCborValue::new(
                        $crate::cbor::decode_canonical_value_int_keys(bytes)?,
                    );
                    Self::from_cbor_value(&value)
                }
            )?
        }
    };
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

/// Extracts a `u32` from a CBOR [`Value`].
pub fn expect_u32(value: &Value) -> Result<u32> {
    let v = expect_u64(value)?;
    u32::try_from(v)
        .map_err(|_| DagError::CanonicalCbor("CBOR integer out of u32 range".to_owned()))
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

    #[test]
    fn rfc8949_integer_map_key_sort_matches_bytewise_order_across_all_widths() {
        let int_values: Vec<i128> = vec![
            // Small (1-byte) unsigned
            0,
            1,
            2,
            10,
            23,
            // 1-byte arg unsigned
            24,
            25,
            127,
            255,
            // 2-byte arg unsigned
            256,
            257,
            0x01ff,
            0xff00,
            0xffff,
            // 4-byte arg unsigned
            0x1_0000,
            0x0102_0304,
            u32::MAX as i128,
            // 8-byte arg unsigned
            (u32::MAX as i128) + 1,
            i64::MAX as i128,
            (i64::MAX as i128) + 1,
            u64::MAX as i128,
            // Small (1-byte) negative
            -1,
            -2,
            -10,
            -24,
            // 1-byte arg negative
            -25,
            -26,
            -128,
            -256,
            // 2-byte arg negative
            -257,
            -258,
            -65536,
            // 4-byte arg negative
            -65537,
            -(u32::MAX as i128) - 1,
            // 8-byte arg negative (down to -2^64)
            -(u32::MAX as i128) - 2,
            i64::MIN as i128,
            (i64::MIN as i128) - 1,
            CBOR_MIN_NON_TAGGED_INT,
        ];

        let mut by_tuple = Vec::with_capacity(int_values.len());
        let mut by_cbor_bytes = Vec::with_capacity(int_values.len());

        for &v in &int_values {
            let int = ciborium::value::Integer::try_from(v).expect("valid CBOR integer");
            let val = Value::Integer(int);
            let encoded = serialize_raw_value(&val).expect("serialize integer");
            let sk = cbor_int_sort_key(int).expect("valid sort key");
            by_tuple.push((sk, v));
            by_cbor_bytes.push((encoded, v));
        }

        // Verify pairwise ordering equivalence across every pair (a, b).
        for i in 0..by_tuple.len() {
            for j in 0..by_tuple.len() {
                assert_eq!(
                    by_tuple[i].0.cmp(&by_tuple[j].0),
                    by_cbor_bytes[i].0.cmp(&by_cbor_bytes[j].0),
                    "order mismatch between {} and {}",
                    by_tuple[i].1,
                    by_tuple[j].1
                );
            }
        }

        // Verify full-map canonicalization produces identical bytes for int-key fast path vs
        // general bytewise-key canonicalization across reversed/shuffled key inputs.
        let map_entries: Vec<(Value, Value)> = int_values
            .iter()
            .rev()
            .enumerate()
            .map(|(idx, &v)| {
                (
                    Value::Integer(ciborium::value::Integer::try_from(v).unwrap()),
                    cbor_u64(idx as u64),
                )
            })
            .collect();
        let raw_map = Value::Map(map_entries);
        let bytes_general = encode_canonical_value(&raw_map).expect("general canonical encode");
        let bytes_int_fast =
            encode_canonical_value_int_keys(&raw_map).expect("int-key fast canonical encode");
        let bytes_int_owned = encode_canonical_value_int_keys_owned(raw_map)
            .expect("owned int-key fast canonical encode");
        assert_eq!(bytes_int_fast, bytes_general);
        assert_eq!(bytes_int_owned, bytes_general);
        assert!(decode_canonical_value_int_keys(&bytes_int_owned).is_ok());
    }
}
