//! Fixed-block padded outer envelopes, room/mailbox identifier derivations,
//! canonical `COMMS` message encoding, zero-truncation terminal-safe text
//! sanitization, binary presence, and length-prefixed wire framing.

use std::fmt;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u16, cbor_u64, decode_canonical,
    encode_canonical, expect_bytes, expect_fixed_bytes, expect_u16, expect_u64,
};
use hogman_dag::{Gmk, GroupId, is_forbidden_display_char};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    COMMS_ENVELOPE_AAD_DOMAIN, COMMS_ENVELOPE_KEY_CONTEXT, COMMS_GROUP_ID_CONTEXT,
    COMMS_MAILBOX_ID_CONTEXT, COMMS_PROTOCOL_VERSION, CommsError, ENVELOPE_PAD_BLOCK_BYTES,
    MAX_ENVELOPE_PLAINTEXT_BYTES, MAX_MESSAGE_TEXT_BYTES, MAX_WIRE_FRAME_BYTES, Result,
};

/// Length of an `XChaCha20-Poly1305` nonce in bytes.
const ENVELOPE_NONCE_LEN: usize = 24;

/// Length of a `Poly1305` authentication tag in bytes.
pub(crate) const AEAD_TAG_LEN: usize = 16;

/// Length of the big-endian plaintext length prefix inside a padded envelope.
const ENVELOPE_LEN_PREFIX_BYTES: usize = 4;

/// Length of a wire-frame big-endian length prefix in bytes.
const WIRE_FRAME_LEN_PREFIX_BYTES: usize = 4;

/// Length of a random `CommsMessage` identifier in bytes.
const MSG_ID_LEN: usize = 16;

/// Outer blind-mailbox envelope context binding a `context_id`, symmetric
/// `outer_key`, and monotonic `key_epoch`.
#[derive(Clone)]
pub struct EnvelopeContext {
    pub context_id: [u8; 32],
    outer_key: Zeroizing<[u8; 32]>,
    pub key_epoch: u64,
}

impl fmt::Debug for EnvelopeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeContext")
            .field("context_id", &hex::encode(self.context_id))
            .field("outer_key", &"[REDACTED]")
            .field("key_epoch", &self.key_epoch)
            .finish()
    }
}

impl EnvelopeContext {
    /// Creates an [`EnvelopeContext`] from explicit context parameters.
    pub fn new(context_id: [u8; 32], outer_key: [u8; 32], key_epoch: u64) -> Self {
        Self {
            context_id,
            outer_key: Zeroizing::new(outer_key),
            key_epoch,
        }
    }

    /// Creates an [`EnvelopeContext`] scoped to a Hogman V2 pen (`GroupId`, `GMK`, `gmk_epoch`).
    pub fn for_pen(group_id: GroupId, gmk: &Gmk, gmk_epoch: u64) -> Self {
        Self::new(*group_id.as_bytes(), *gmk.as_bytes(), gmk_epoch)
    }

    /// Returns the raw 32-byte outer envelope key material.
    #[inline]
    pub fn outer_key(&self) -> &[u8; 32] {
        &self.outer_key
    }
}

mod fixed_bytes_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serde_bytes::serialize(bytes.as_slice(), serializer)
        }
    }

    pub(crate) fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
            raw.try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
            })
        } else {
            let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            raw.into_vec().try_into().map_err(|v: Vec<u8>| {
                serde::de::Error::invalid_length(v.len(), &format!("{N}").as_str())
            })
        }
    }
}

mod fixed_bytes_24 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; 24],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        super::fixed_bytes_serde::serialize(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 24], D::Error> {
        super::fixed_bytes_serde::deserialize::<24, D>(deserializer)
    }
}

mod fixed_bytes_32 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; 32],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        super::fixed_bytes_serde::serialize(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 32], D::Error> {
        super::fixed_bytes_serde::deserialize::<32, D>(deserializer)
    }
}

mod fixed_bytes_16 {
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; 16],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        super::fixed_bytes_serde::serialize(bytes, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 16], D::Error> {
        super::fixed_bytes_serde::deserialize::<16, D>(deserializer)
    }
}

macro_rules! define_id_32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            /// Returns the underlying 32-byte array reference.
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Constructs from a raw 32-byte array.
            #[inline]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Encodes as lowercase hex.
            pub fn to_hex(&self) -> String {
                hex::encode(self.0)
            }

            /// Decodes from a 64-character hex string.
            pub fn from_hex(s: &str) -> Result<Self> {
                let raw = hex::decode(s).map_err(|e| {
                    CommsError::InvalidTarget(format!(
                        "invalid hex for {}: {e}",
                        stringify!($name)
                    ))
                })?;
                let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
                    CommsError::InvalidTarget(format!(
                        "{} must be 32 bytes, got {}",
                        stringify!($name),
                        v.len()
                    ))
                })?;
                Ok(Self(bytes))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                fixed_bytes_serde::serialize(&self.0, serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                fixed_bytes_serde::deserialize::<32, D>(deserializer).map(Self)
            }
        }
    };
}

define_id_32!(
    /// Immutable 32-byte MLS room identifier derived from `(context_id, room_salt)`.
    MlsRoomId
);

define_id_32!(
    /// Opaque 32-byte blind mailbox identifier derived from `(context_id, room_salt)`.
    MailboxId
);

/// Derives the immutable 32-byte [`MlsRoomId`] for `(context_id, room_salt)`.
pub fn derive_mls_room_id(context_id: &[u8; 32], room_salt: &[u8; 32]) -> MlsRoomId {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(context_id);
    input[32..].copy_from_slice(room_salt);
    MlsRoomId(blake3::derive_key(COMMS_GROUP_ID_CONTEXT, &input))
}

/// Derives the opaque 32-byte [`MailboxId`] for `(context_id, room_salt)`.
pub fn derive_mailbox_id(context_id: &[u8; 32], room_salt: &[u8; 32]) -> MailboxId {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(context_id);
    input[32..].copy_from_slice(room_salt);
    MailboxId(blake3::derive_key(COMMS_MAILBOX_ID_CONTEXT, &input))
}

/// Derives the per-room 32-byte outer envelope AEAD key, zeroizing all key-bearing
/// intermediate buffers on drop.
pub fn derive_envelope_key(ctx: &EnvelopeContext, room_salt: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new([0u8; 32 + 32 + 32 + 8]);
    input[..32].copy_from_slice(ctx.outer_key());
    input[32..64].copy_from_slice(&ctx.context_id);
    input[64..96].copy_from_slice(room_salt);
    input[96..104].copy_from_slice(&ctx.key_epoch.to_be_bytes());
    Zeroizing::new(blake3::derive_key(COMMS_ENVELOPE_KEY_CONTEXT, &*input))
}

fn envelope_aad(
    version: u16,
    mailbox_id: &MailboxId,
    key_epoch: u64,
    context_id: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(COMMS_ENVELOPE_AAD_DOMAIN.len() + 2 + 32 + 8 + 32);
    aad.extend_from_slice(COMMS_ENVELOPE_AAD_DOMAIN);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.extend_from_slice(context_id);
    aad
}

fn random_fixed<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| CommsError::Crypto("OS CSPRNG fill failed".to_owned()))?;
    Ok(buf)
}

/// Fixed-block (4 KiB) padded outer `XChaCha20-Poly1305` envelope for blind mailbox transport.
///
/// Note on CBOR wire forms: [`CanonicalCbor`] encodes `SealedEnvelope` with compact
/// integer map keys (`0..=4`), whereas `serde` (used inside `CommsWireFrame::Envelope`
/// and `CommsWireFrame::Welcome`) encodes it with string field names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u16,
    pub mailbox_id: MailboxId,
    pub key_epoch: u64,
    #[serde(with = "fixed_bytes_24")]
    pub nonce: [u8; ENVELOPE_NONCE_LEN],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

impl SealedEnvelope {
    /// Pads `plaintext` to a multiple of [`ENVELOPE_PAD_BLOCK_BYTES`] (minimum 4 KiB)
    /// and seals it under the derived outer envelope key.
    pub fn seal(ctx: &EnvelopeContext, room_salt: &[u8; 32], plaintext: &[u8]) -> Result<Self> {
        if plaintext.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
            return Err(CommsError::Envelope(format!(
                "envelope plaintext size {} exceeds maximum {MAX_ENVELOPE_PLAINTEXT_BYTES}",
                plaintext.len()
            )));
        }

        let len_u32 = u32::try_from(plaintext.len())
            .map_err(|_| CommsError::Envelope("envelope plaintext length overflow".to_owned()))?;
        let raw_len = ENVELOPE_LEN_PREFIX_BYTES + plaintext.len();
        let padded_len = raw_len.div_ceil(ENVELOPE_PAD_BLOCK_BYTES) * ENVELOPE_PAD_BLOCK_BYTES;

        let mut padded = Zeroizing::new(vec![0u8; padded_len]);
        padded[..ENVELOPE_LEN_PREFIX_BYTES].copy_from_slice(&len_u32.to_be_bytes());
        padded[ENVELOPE_LEN_PREFIX_BYTES..raw_len].copy_from_slice(plaintext);

        let mailbox_id = derive_mailbox_id(&ctx.context_id, room_salt);
        let key = derive_envelope_key(ctx, room_salt);
        let nonce: [u8; ENVELOPE_NONCE_LEN] = random_fixed()?;
        let aad = envelope_aad(
            COMMS_PROTOCOL_VERSION,
            &mailbox_id,
            ctx.key_epoch,
            &ctx.context_id,
        );

        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| CommsError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .map_err(|_| CommsError::Envelope("outer envelope encryption failed".to_owned()))?;

        Ok(Self {
            version: COMMS_PROTOCOL_VERSION,
            mailbox_id,
            key_epoch: ctx.key_epoch,
            nonce,
            ciphertext,
        })
    }

    /// Verifies envelope metadata, block alignment, AEAD authentication tag, length prefix,
    /// and all-zero trailing padding before returning the recovered plaintext.
    pub fn unseal(
        &self,
        ctx: &EnvelopeContext,
        room_salt: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if self.version != COMMS_PROTOCOL_VERSION {
            return Err(CommsError::Envelope(format!(
                "unsupported envelope version {} (expected {COMMS_PROTOCOL_VERSION})",
                self.version
            )));
        }
        if self.key_epoch != ctx.key_epoch {
            return Err(CommsError::Envelope(format!(
                "envelope key_epoch {} does not match context key_epoch {}",
                self.key_epoch, ctx.key_epoch
            )));
        }

        let expected_mailbox = derive_mailbox_id(&ctx.context_id, room_salt);
        if !bool::from(
            self.mailbox_id
                .as_bytes()
                .ct_eq(expected_mailbox.as_bytes()),
        ) {
            return Err(CommsError::Envelope(
                "envelope mailbox_id mismatch".to_owned(),
            ));
        }

        let min_ct_len = ENVELOPE_PAD_BLOCK_BYTES + AEAD_TAG_LEN;
        if self.ciphertext.len() < min_ct_len {
            return Err(CommsError::Envelope(format!(
                "envelope ciphertext too short: {} bytes (min {min_ct_len})",
                self.ciphertext.len()
            )));
        }

        let padded_len = self.ciphertext.len() - AEAD_TAG_LEN;
        if !padded_len.is_multiple_of(ENVELOPE_PAD_BLOCK_BYTES) {
            return Err(CommsError::Envelope(format!(
                "envelope padded length {padded_len} is not a multiple of {ENVELOPE_PAD_BLOCK_BYTES}"
            )));
        }

        let max_padded_len = MAX_ENVELOPE_PLAINTEXT_BYTES + ENVELOPE_PAD_BLOCK_BYTES;
        if padded_len > max_padded_len {
            return Err(CommsError::Envelope(format!(
                "envelope padded length {padded_len} exceeds maximum {max_padded_len}"
            )));
        }

        let key = derive_envelope_key(ctx, room_salt);
        let aad = envelope_aad(
            self.version,
            &self.mailbox_id,
            self.key_epoch,
            &ctx.context_id,
        );

        let cipher = XChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| CommsError::Crypto("XChaCha20-Poly1305 key init failed".to_owned()))?;
        let padded = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(self.nonce),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CommsError::Envelope("outer envelope decryption failed".to_owned()))?,
        );

        if padded.len() < ENVELOPE_LEN_PREFIX_BYTES {
            return Err(CommsError::Envelope(
                "decrypted envelope shorter than length prefix".to_owned(),
            ));
        }

        let len_bytes: [u8; ENVELOPE_LEN_PREFIX_BYTES] = padded[..ENVELOPE_LEN_PREFIX_BYTES]
            .try_into()
            .map_err(|_| CommsError::Envelope("invalid envelope length prefix".to_owned()))?;
        let plaintext_len = u32::from_be_bytes(len_bytes) as usize;
        if plaintext_len > MAX_ENVELOPE_PLAINTEXT_BYTES {
            return Err(CommsError::Envelope(format!(
                "declared plaintext length {plaintext_len} exceeds maximum {MAX_ENVELOPE_PLAINTEXT_BYTES}"
            )));
        }

        let end = ENVELOPE_LEN_PREFIX_BYTES
            .checked_add(plaintext_len)
            .ok_or_else(|| CommsError::Envelope("plaintext length overflow".to_owned()))?;
        if end > padded.len() {
            return Err(CommsError::Envelope(format!(
                "declared plaintext end {end} exceeds padded length {}",
                padded.len()
            )));
        }

        let mut pad_or = 0u8;
        for &b in &padded[end..] {
            pad_or |= b;
        }
        if pad_or != 0 {
            return Err(CommsError::Envelope(
                "non-zero trailing padding byte in envelope".to_owned(),
            ));
        }

        Ok(Zeroizing::new(
            padded[ENVELOPE_LEN_PREFIX_BYTES..end].to_vec(),
        ))
    }
}

impl CanonicalCbor for SealedEnvelope {
    fn to_cbor_value(&self) -> hogman_dag::Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u16(self.version))
            .insert(1, cbor_bytes(self.mailbox_id.0))
            .insert(2, cbor_u64(self.key_epoch))
            .insert(3, cbor_bytes(self.nonce))
            .insert(4, cbor_bytes(self.ciphertext.clone()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> hogman_dag::Result<Self> {
        let mut reader = CborMapReader::new(value)?;
        let version = expect_u16(reader.take_required(0)?)?;
        let mailbox_id = MailboxId(expect_fixed_bytes::<32>(reader.take_required(1)?)?);
        let key_epoch = expect_u64(reader.take_required(2)?)?;
        let nonce = expect_fixed_bytes::<ENVELOPE_NONCE_LEN>(reader.take_required(3)?)?;
        let ciphertext = expect_bytes(reader.take_required(4)?)?.to_vec();
        reader.finish()?;
        Ok(Self {
            version,
            mailbox_id,
            key_epoch,
            nonce,
            ciphertext,
        })
    }
}

/// Inner plaintext message payload body inside MLS application messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommsMessageBody {
    Text(String),
}

/// Canonical `COMMS` message carried inside RFC 9420 MLS application ciphertexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommsMessage {
    pub version: u16,
    #[serde(with = "fixed_bytes_16")]
    pub msg_id: [u8; MSG_ID_LEN],
    pub sent_at_unix: i64,
    pub body: CommsMessageBody,
}

impl CommsMessage {
    /// Builds a validated text message with a fresh CSPRNG `msg_id`.
    pub fn new_text(sent_at_unix: i64, text: String) -> Result<Self> {
        validate_message_text(&text)?;
        let msg_id = random_fixed::<MSG_ID_LEN>()?;
        Ok(Self {
            version: COMMS_PROTOCOL_VERSION,
            msg_id,
            sent_at_unix,
            body: CommsMessageBody::Text(text),
        })
    }

    /// Validates message invariants and encodes into canonical RFC 8949 CBOR.
    pub fn encode_canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        encode_canonical(self).map_err(CommsError::from)
    }

    /// Decodes from canonical RFC 8949 CBOR and validates message invariants.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
            return Err(CommsError::InvalidMessage(format!(
                "message CBOR size {} exceeds maximum {MAX_ENVELOPE_PLAINTEXT_BYTES}",
                bytes.len()
            )));
        }
        let msg: Self = decode_canonical(bytes).map_err(CommsError::from)?;
        msg.validate()?;
        Ok(msg)
    }

    fn validate(&self) -> Result<()> {
        if self.version != COMMS_PROTOCOL_VERSION {
            return Err(CommsError::InvalidMessage(format!(
                "unsupported message version {} (expected {COMMS_PROTOCOL_VERSION})",
                self.version
            )));
        }
        match &self.body {
            CommsMessageBody::Text(text) => validate_message_text(text),
        }
    }
}

fn validate_message_text(text: &str) -> Result<()> {
    if text.len() > MAX_MESSAGE_TEXT_BYTES {
        return Err(CommsError::InvalidMessage(format!(
            "message text length {} exceeds maximum {MAX_MESSAGE_TEXT_BYTES} bytes",
            text.len()
        )));
    }
    if text.contains('\0') {
        return Err(CommsError::InvalidMessage(
            "message text must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Sanitizes untrusted `COMMS` text for terminal/UI display with zero truncation.
///
/// Strips ANSI CSI, OSC, DCS, APC, PM, SOS, and 2-byte ESC sequences, normalizes
/// `\r\n` and `\r` to `\n`, preserves `\n`, expands `\t` to four spaces, and drops
/// every other C0/C1 control character, Hangul invisible filler, and
/// [`is_forbidden_display_char`] code point.
pub fn sanitize_comms_text(raw: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        Escape,
        EscIntermediate,
        Csi,
        Osc,
        OscEsc,
        StringSeq,
        StringSeqEsc,
    }

    let mut out = String::with_capacity(raw.len());
    let mut state = State::Normal;
    let mut pending_cr = false;

    for ch in raw.chars() {
        if state == State::Normal && pending_cr {
            pending_cr = false;
            if ch == '\n' {
                continue;
            }
        }

        let mut reprocess = true;
        while reprocess {
            reprocess = false;
            match state {
                State::Normal => match ch {
                    '\x1b' => state = State::Escape,
                    '\u{009B}' => state = State::Csi,
                    '\u{009D}' => state = State::Osc,
                    '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => state = State::StringSeq,
                    '\r' => {
                        out.push('\n');
                        pending_cr = true;
                    }
                    '\n' => out.push('\n'),
                    '\t' => out.push_str("    "),
                    c if c.is_control()
                        || is_forbidden_display_char(c)
                        || matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}') => {}
                    c => out.push(c),
                },
                State::Escape => match ch {
                    '[' => state = State::Csi,
                    ']' => state = State::Osc,
                    'P' | 'X' | '^' | '_' => state = State::StringSeq,
                    '\x1b' => state = State::Escape,
                    c if (0x20..=0x2F).contains(&(c as u32)) => state = State::EscIntermediate,
                    c if (0x30..=0x7E).contains(&(c as u32)) => state = State::Normal,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::EscIntermediate => match ch {
                    c if (0x20..=0x2F).contains(&(c as u32)) => {}
                    c if (0x30..=0x7E).contains(&(c as u32)) => state = State::Normal,
                    '\x1b' => state = State::Escape,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::Csi => match ch as u32 {
                    0x20..=0x3F => {}
                    0x40..=0x7E => state = State::Normal,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::Osc => match ch {
                    '\x07' | '\u{009C}' => state = State::Normal,
                    '\x1b' => state = State::OscEsc,
                    _ => {}
                },
                State::OscEsc => match ch {
                    '\\' => state = State::Normal,
                    '\x1b' => state = State::OscEsc,
                    _ => state = State::Osc,
                },
                State::StringSeq => match ch {
                    '\u{009C}' => state = State::Normal,
                    '\x1b' => state = State::StringSeqEsc,
                    _ => {}
                },
                State::StringSeqEsc => match ch {
                    '\\' => state = State::Normal,
                    '\x1b' => state = State::StringSeqEsc,
                    _ => state = State::StringSeq,
                },
            }
        }
    }

    out
}

/// Binary peer presence state (no console/activity leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerPresence {
    Online,
    Offline,
}

/// Presence notification frame exchanged over direct `ALPN_COMMS` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceFrame {
    pub status: PeerPresence,
    pub updated_at_unix: i64,
}

/// Top-level wire frame carried on direct `ALPN_COMMS` connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommsWireFrame {
    Envelope(SealedEnvelope),
    Welcome {
        mls_room_id: MlsRoomId,
        #[serde(with = "fixed_bytes_32")]
        room_salt: [u8; 32],
        sealed_welcome: SealedEnvelope,
    },
    KeyPackageRequest,
    KeyPackageResponse {
        #[serde(with = "serde_bytes")]
        key_package_tls: Vec<u8>,
    },
    Presence(PresenceFrame),
    Ack {
        #[serde(with = "fixed_bytes_16")]
        msg_id: [u8; MSG_ID_LEN],
    },
}

/// Encodes a [`CommsWireFrame`] as `[u32_be(cbor_len) || canonical_cbor]`, rejecting
/// total frames exceeding [`MAX_WIRE_FRAME_BYTES`].
pub fn encode_wire_frame(frame: &CommsWireFrame) -> Result<Vec<u8>> {
    let payload = encode_canonical(frame).map_err(CommsError::from)?;
    let total_len = WIRE_FRAME_LEN_PREFIX_BYTES
        .checked_add(payload.len())
        .ok_or_else(|| CommsError::InvalidMessage("wire frame length overflow".to_owned()))?;
    if total_len > MAX_WIRE_FRAME_BYTES {
        return Err(CommsError::InvalidMessage(format!(
            "wire frame size {total_len} exceeds maximum {MAX_WIRE_FRAME_BYTES}"
        )));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| CommsError::InvalidMessage("wire frame payload length overflow".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodes a length-prefixed canonical CBOR [`CommsWireFrame`], rejecting truncated,
/// oversized, or trailing-byte inputs fail-closed.
pub fn decode_wire_frame(bytes: &[u8]) -> Result<CommsWireFrame> {
    if bytes.len() < WIRE_FRAME_LEN_PREFIX_BYTES {
        return Err(CommsError::InvalidMessage(format!(
            "wire frame too short: {} bytes",
            bytes.len()
        )));
    }
    if bytes.len() > MAX_WIRE_FRAME_BYTES {
        return Err(CommsError::InvalidMessage(format!(
            "wire frame size {} exceeds maximum {MAX_WIRE_FRAME_BYTES}",
            bytes.len()
        )));
    }

    let len_bytes: [u8; WIRE_FRAME_LEN_PREFIX_BYTES] = bytes[..WIRE_FRAME_LEN_PREFIX_BYTES]
        .try_into()
        .map_err(|_| CommsError::InvalidMessage("invalid wire frame length prefix".to_owned()))?;
    let declared_len = u32::from_be_bytes(len_bytes) as usize;
    let body = &bytes[WIRE_FRAME_LEN_PREFIX_BYTES..];
    if body.len() != declared_len {
        return Err(CommsError::InvalidMessage(format!(
            "wire frame length mismatch: declared {declared_len} bytes, got {}",
            body.len()
        )));
    }

    decode_canonical(body).map_err(CommsError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(key_byte: u8, epoch: u64) -> EnvelopeContext {
        EnvelopeContext::new([0x11; 32], [key_byte; 32], epoch)
    }

    #[test]
    fn envelope_context_debug_redacts_outer_key() {
        let ctx = EnvelopeContext::new([0xAA; 32], [0xFE; 32], 7);
        let rendered = format!("{ctx:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("fefefefefe"));
        assert_eq!(ctx.outer_key(), &[0xFE; 32]);
    }

    #[test]
    fn id_hex_and_cbor_round_trip() {
        let room = derive_mls_room_id(&[0x01; 32], &[0x02; 32]);
        let mailbox = derive_mailbox_id(&[0x01; 32], &[0x02; 32]);
        assert_ne!(room.as_bytes(), mailbox.as_bytes());
        assert_eq!(MlsRoomId::from_hex(&room.to_hex()).unwrap(), room);
        assert_eq!(MailboxId::from_hex(&mailbox.to_hex()).unwrap(), mailbox);

        let encoded = encode_canonical(&mailbox).unwrap();
        // CBOR byte string header (0x58 0x20) + 32 bytes = 34 bytes
        assert_eq!(encoded.len(), 34);
        assert_eq!(decode_canonical::<MailboxId>(&encoded).unwrap(), mailbox);
        assert!(decode_canonical::<MailboxId>(&[0x44, 1, 2, 3, 4]).is_err());
    }

    #[test]
    fn sealed_envelope_padding_alignment_and_empty_plaintext() {
        let ctx = test_ctx(0x42, 3);
        let salt = [0x99; 32];

        let empty = SealedEnvelope::seal(&ctx, &salt, b"").unwrap();
        assert_eq!(
            empty.ciphertext.len(),
            ENVELOPE_PAD_BLOCK_BYTES + AEAD_TAG_LEN
        );
        assert!(empty.unseal(&ctx, &salt).unwrap().is_empty());

        let exact_block = vec![0x5Au8; ENVELOPE_PAD_BLOCK_BYTES - ENVELOPE_LEN_PREFIX_BYTES];
        let env_one = SealedEnvelope::seal(&ctx, &salt, &exact_block).unwrap();
        assert_eq!(
            env_one.ciphertext.len(),
            ENVELOPE_PAD_BLOCK_BYTES + AEAD_TAG_LEN
        );
        assert_eq!(
            &*env_one.unseal(&ctx, &salt).unwrap(),
            exact_block.as_slice()
        );

        let spills = vec![0xA5u8; ENVELOPE_PAD_BLOCK_BYTES - ENVELOPE_LEN_PREFIX_BYTES + 1];
        let env_two = SealedEnvelope::seal(&ctx, &salt, &spills).unwrap();
        assert_eq!(
            env_two.ciphertext.len(),
            2 * ENVELOPE_PAD_BLOCK_BYTES + AEAD_TAG_LEN
        );
        assert_eq!(&*env_two.unseal(&ctx, &salt).unwrap(), spills.as_slice());

        let too_big = vec![0u8; MAX_ENVELOPE_PLAINTEXT_BYTES + 1];
        assert!(SealedEnvelope::seal(&ctx, &salt, &too_big).is_err());

        let cbor = env_two.to_canonical_cbor().unwrap();
        assert_eq!(SealedEnvelope::from_canonical_cbor(&cbor).unwrap(), env_two);
    }

    #[test]
    fn sealed_envelope_rejects_wrong_key_epoch_mailbox_or_context() {
        let ctx = test_ctx(0x42, 5);
        let salt = [0x77; 32];
        let env = SealedEnvelope::seal(&ctx, &salt, b"hello").unwrap();

        let wrong_key = test_ctx(0x43, 5);
        assert!(env.unseal(&wrong_key, &salt).is_err());

        let wrong_epoch = test_ctx(0x42, 6);
        assert!(env.unseal(&wrong_epoch, &salt).is_err());

        let wrong_salt = [0x78; 32];
        assert!(env.unseal(&ctx, &wrong_salt).is_err());

        let wrong_context = EnvelopeContext::new([0x22; 32], [0x42; 32], 5);
        assert!(env.unseal(&wrong_context, &salt).is_err());
    }

    #[test]
    fn sealed_envelope_rejects_nonzero_trailing_padding() {
        let ctx = test_ctx(0x55, 1);
        let salt = [0x66; 32];
        let mailbox_id = derive_mailbox_id(&ctx.context_id, &salt);
        let key = derive_envelope_key(&ctx, &salt);
        let nonce = [0x12; ENVELOPE_NONCE_LEN];
        let aad = envelope_aad(
            COMMS_PROTOCOL_VERSION,
            &mailbox_id,
            ctx.key_epoch,
            &ctx.context_id,
        );

        let mut padded = vec![0u8; ENVELOPE_PAD_BLOCK_BYTES];
        padded[..4].copy_from_slice(&(5u32).to_be_bytes());
        padded[4..9].copy_from_slice(b"hello");
        // Tamper with trailing padding byte before encrypting under the valid key.
        padded[ENVELOPE_PAD_BLOCK_BYTES - 1] = 0x01;

        let cipher = XChaCha20Poly1305::new_from_slice(&*key).unwrap();
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .unwrap();

        let env = SealedEnvelope {
            version: COMMS_PROTOCOL_VERSION,
            mailbox_id,
            key_epoch: ctx.key_epoch,
            nonce,
            ciphertext,
        };
        assert!(env.unseal(&ctx, &salt).is_err());
    }

    #[test]
    fn comms_message_canonical_round_trip_and_validation() {
        let msg = CommsMessage::new_text(1_700_000_000, "hi there".to_owned()).unwrap();
        let bytes = msg.encode_canonical().unwrap();
        assert_eq!(CommsMessage::decode_canonical(&bytes).unwrap(), msg);

        assert!(CommsMessage::new_text(1, "bad\0text".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "a".repeat(MAX_MESSAGE_TEXT_BYTES + 1)).is_err());

        let mut bad_version = msg.clone();
        bad_version.version = COMMS_PROTOCOL_VERSION + 1;
        assert!(bad_version.encode_canonical().is_err());

        let oversized = vec![0u8; MAX_ENVELOPE_PLAINTEXT_BYTES + 1];
        assert!(CommsMessage::decode_canonical(&oversized).is_err());
    }

    #[test]
    fn sanitize_comms_text_strips_escapes_and_bidi_without_truncation() {
        let raw = concat!(
            "\x1b[31mred\x1b[0m ",
            "\x1b]0;evil title\x07",
            "\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\",
            "\x1bP1$q\x1b\\",
            "\x1b_apc\x1b\\",
            "\x1b^pm\x1b\\",
            "\x1bXsos\x1b\\",
            "\x1b7",
            "line1\r\nline2\rline3\tend",
            "\u{202E}bidi\u{200B}zw\u{FE0F}vs\u{E0041}tag",
            "\x00\x08\x7f\u{0085}",
            "\x1b[31"
        );
        let cleaned = sanitize_comms_text(raw);
        assert_eq!(cleaned, "red linkline1\nline2\nline3    endbidizwvstag");

        // Zero truncation check on large legitimate UTF-8 text.
        let long = "héllo 🌍 ".repeat(5_000);
        assert_eq!(sanitize_comms_text(&long), long);
    }

    #[test]
    fn sanitize_comms_text_strips_c1_introducers_and_hangul_fillers() {
        let raw = concat!(
            "a",
            "\u{009B}31mcsi",
            "\u{009D}0;title\u{009C}",
            "\u{0090}dcs\u{009C}",
            "\u{0098}sos\u{009C}",
            "\u{009E}pm\u{009C}",
            "\u{009F}apc\u{009C}",
            "b",
            "\u{115F}\u{1160}\u{3164}\u{FFA0}",
            "c"
        );
        assert_eq!(sanitize_comms_text(raw), "acsibc");
    }

    #[test]
    fn wire_frame_round_trip_and_strict_framing() {
        let frame = CommsWireFrame::Presence(PresenceFrame {
            status: PeerPresence::Online,
            updated_at_unix: 1_700_000_123,
        });
        let encoded = encode_wire_frame(&frame).unwrap();
        assert_eq!(decode_wire_frame(&encoded).unwrap(), frame);

        // Trailing garbage must be rejected.
        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert!(decode_wire_frame(&trailing).is_err());

        // Truncated frame must be rejected.
        assert!(decode_wire_frame(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode_wire_frame(&[0, 0, 1]).is_err());

        // Oversize frame must be rejected on both encode and decode.
        let oversized = CommsWireFrame::KeyPackageResponse {
            key_package_tls: vec![0xAB; MAX_WIRE_FRAME_BYTES],
        };
        assert!(encode_wire_frame(&oversized).is_err());
        let fake_oversized = vec![0u8; MAX_WIRE_FRAME_BYTES + 1];
        assert!(decode_wire_frame(&fake_oversized).is_err());
    }
}
