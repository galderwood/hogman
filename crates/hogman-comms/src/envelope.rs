//! Fixed-block padded outer envelopes, room/mailbox identifier derivations,
//! canonical `COMMS` message encoding, zero-truncation terminal-safe text
//! sanitization, binary presence, and length-prefixed wire framing.

use std::fmt;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_u16, cbor_u64,
    decode_canonical, encode_canonical, expect_bytes, expect_fixed_bytes, expect_i64, expect_u16,
    expect_u64,
};
use hogman_dag::{Ed25519PublicKey, Gmk, GroupId, is_forbidden_display_char};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    COMMS_ENVELOPE_AAD_DOMAIN, COMMS_ENVELOPE_KEY_CONTEXT, COMMS_GROUP_ID_CONTEXT,
    COMMS_MAILBOX_ID_CONTEXT, COMMS_PROTOCOL_VERSION, COMMS_WELCOME_TAG_CONTEXT, CommsError,
    ENVELOPE_PAD_BLOCK_BYTES, MAX_ENVELOPE_PLAINTEXT_BYTES, MAX_MESSAGE_TEXT_BYTES,
    MAX_WIRE_FRAME_BYTES, Result,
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

        impl CanonicalCbor for $name {
            fn to_cbor_value(&self) -> hogman_dag::Result<Value> {
                Ok(cbor_bytes(self.0))
            }

            fn from_cbor_value(value: &Value) -> hogman_dag::Result<Self> {
                Ok(Self(expect_fixed_bytes::<32>(value)?))
            }
        }
    };
}

define_id_32!(
    /// Immutable 32-byte MLS room identifier derived from `(context_id, room_salt, scope)`.
    MlsRoomId
);

define_id_32!(
    /// Opaque 32-byte blind mailbox identifier derived from `(context_id, room_salt)`.
    MailboxId
);

define_id_32!(
    /// Opaque 32-byte blinded recipient tag for blind-mailbox Welcome delivery.
    WelcomeTag
);

/// Derives the immutable 32-byte [`MlsRoomId`] binding `(context_id, room_salt, scope)`
/// with injective length-prefixed encoding.
pub fn derive_mls_room_id(
    context_id: &[u8],
    room_salt: &[u8; 32],
    scope: &crate::identity::RoomScope,
) -> Result<MlsRoomId> {
    let scope_bytes = crate::identity::encode_room_scope(scope)?;
    let ctx_len = u32::try_from(context_id.len())
        .map_err(|_| CommsError::InvalidTarget("context_id length exceeds u32".to_owned()))?;
    let scope_len = u32::try_from(scope_bytes.len())
        .map_err(|_| CommsError::InvalidTarget("scope encoding length exceeds u32".to_owned()))?;
    let mut hasher = blake3::Hasher::new_derive_key(COMMS_GROUP_ID_CONTEXT);
    hasher.update(&ctx_len.to_be_bytes());
    hasher.update(context_id);
    hasher.update(room_salt);
    hasher.update(&scope_len.to_be_bytes());
    hasher.update(&scope_bytes);
    Ok(MlsRoomId(*hasher.finalize().as_bytes()))
}

/// Derives the opaque 32-byte [`MailboxId`] for `(context_id, room_salt)`.
pub fn derive_mailbox_id(context_id: &[u8; 32], room_salt: &[u8; 32]) -> MailboxId {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(context_id);
    input[32..].copy_from_slice(room_salt);
    MailboxId(blake3::derive_key(COMMS_MAILBOX_ID_CONTEXT, &input))
}

/// Derives the blinded 32-byte [`WelcomeTag`] binding `(outer_key, mailbox_id, device_pubkey)`
/// so a blind mailbox cannot correlate Welcome recipients with raw Ed25519 device public keys.
pub fn derive_welcome_tag(
    ctx: &EnvelopeContext,
    mailbox_id: MailboxId,
    device_pubkey: &Ed25519PublicKey,
) -> WelcomeTag {
    let mut input = Zeroizing::new([0u8; 32 + 32 + 32]);
    input[..32].copy_from_slice(ctx.outer_key());
    input[32..64].copy_from_slice(mailbox_id.as_bytes());
    input[64..96].copy_from_slice(device_pubkey.as_bytes());
    WelcomeTag(blake3::derive_key(COMMS_WELCOME_TAG_CONTEXT, &*input))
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
/// Uses a single canonical integer-keyed RFC 8949 CBOR encoding (`0..=4`) across both
/// [`CanonicalCbor`] and [`CommsWireFrame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub version: u16,
    pub mailbox_id: MailboxId,
    pub key_epoch: u64,
    pub nonce: [u8; ENVELOPE_NONCE_LEN],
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
    if text.is_empty() {
        return Err(CommsError::InvalidMessage(
            "message text must not be empty".to_owned(),
        ));
    }
    if text.len() > MAX_MESSAGE_TEXT_BYTES {
        return Err(CommsError::InvalidMessage(format!(
            "message text length {} exceeds maximum {MAX_MESSAGE_TEXT_BYTES} bytes",
            text.len()
        )));
    }
    if let Some(bad) = text
        .chars()
        .find(|&c| c == '\x1b' || (c.is_control() && !matches!(c, '\n' | '\t')))
    {
        return Err(CommsError::InvalidMessage(format!(
            "message text contains forbidden control character \\u{{{:x}}}",
            bad as u32
        )));
    }
    Ok(())
}

/// Returns `true` for Unicode format characters (`Cf`), Mongolian free variation
/// selectors (`U+180B..=U+180D`), Hangul fillers, and Braille Pattern Blank (`U+2800`).
fn is_unicode_format_or_blank_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Sanitizes untrusted `COMMS` text for terminal/UI display with zero truncation
/// and zero swallowed characters.
///
/// Normalizes `\r\n` to `\n`, preserves `\n`, expands `\t` to four spaces,
/// escapes literal `\` as `\\`, and renders every other control character
/// (including ESC `\x1b`, lone `\r`, NUL, BEL, DEL, and C1 controls), every
/// Unicode `Cf` format character, Mongolian FVS (`U+180B..=U+180D`), Hangul
/// invisible fillers, Braille Pattern Blank (`U+2800`), and
/// [`is_forbidden_display_char`] code point visibly as `\u{x}` (lowercase hex).
pub fn sanitize_comms_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\r' if chars.peek() == Some(&'\n') => {
                chars.next();
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push_str("    "),
            '\\' => out.push_str("\\\\"),
            c if c.is_control()
                || is_forbidden_display_char(c)
                || is_unicode_format_or_blank_char(c) =>
            {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }

    out
}

/// Binary peer presence state (no console/activity leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPresence {
    Online,
    Offline,
}

/// Presence notification frame exchanged over direct `ALPN_COMMS` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceFrame {
    pub status: PeerPresence,
    pub updated_at_unix: i64,
}

impl CanonicalCbor for PresenceFrame {
    fn to_cbor_value(&self) -> hogman_dag::Result<Value> {
        let status: u64 = match self.status {
            PeerPresence::Online => 0,
            PeerPresence::Offline => 1,
        };
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(status))
            .insert(1, cbor_i64(self.updated_at_unix));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> hogman_dag::Result<Self> {
        let mut reader = CborMapReader::new(value)?;
        let status = match expect_u64(reader.take_required(0)?)? {
            0 => PeerPresence::Online,
            1 => PeerPresence::Offline,
            other => {
                return Err(hogman_dag::DagError::CanonicalCbor(format!(
                    "unknown PeerPresence discriminant {other}"
                )));
            }
        };
        let updated_at_unix = expect_i64(reader.take_required(1)?)?;
        reader.finish()?;
        Ok(Self {
            status,
            updated_at_unix,
        })
    }
}

/// Top-level wire frame carried on direct `ALPN_COMMS` connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommsWireFrame {
    Envelope(SealedEnvelope),
    Welcome {
        mls_room_id: MlsRoomId,
        room_salt: [u8; 32],
        sealed_welcome: SealedEnvelope,
    },
    KeyPackageRequest,
    KeyPackageResponse {
        key_package_tls: Vec<u8>,
    },
    Presence(PresenceFrame),
    Ack {
        msg_id: [u8; MSG_ID_LEN],
    },
}

impl CanonicalCbor for CommsWireFrame {
    fn to_cbor_value(&self) -> hogman_dag::Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::Envelope(env) => {
                map.insert(0, cbor_u64(0)).insert(1, env.to_cbor_value()?);
            }
            Self::Welcome {
                mls_room_id,
                room_salt,
                sealed_welcome,
            } => {
                map.insert(0, cbor_u64(1))
                    .insert(1, mls_room_id.to_cbor_value()?)
                    .insert(2, cbor_bytes(*room_salt))
                    .insert(3, sealed_welcome.to_cbor_value()?);
            }
            Self::KeyPackageRequest => {
                map.insert(0, cbor_u64(2));
            }
            Self::KeyPackageResponse { key_package_tls } => {
                map.insert(0, cbor_u64(3))
                    .insert(1, cbor_bytes(key_package_tls.clone()));
            }
            Self::Presence(presence) => {
                map.insert(0, cbor_u64(4))
                    .insert(1, presence.to_cbor_value()?);
            }
            Self::Ack { msg_id } => {
                map.insert(0, cbor_u64(5)).insert(1, cbor_bytes(*msg_id));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> hogman_dag::Result<Self> {
        let mut reader = CborMapReader::new(value)?;
        let tag = expect_u64(reader.take_required(0)?)?;
        let frame = match tag {
            0 => Self::Envelope(SealedEnvelope::from_cbor_value(reader.take_required(1)?)?),
            1 => Self::Welcome {
                mls_room_id: MlsRoomId::from_cbor_value(reader.take_required(1)?)?,
                room_salt: expect_fixed_bytes::<32>(reader.take_required(2)?)?,
                sealed_welcome: SealedEnvelope::from_cbor_value(reader.take_required(3)?)?,
            },
            2 => Self::KeyPackageRequest,
            3 => Self::KeyPackageResponse {
                key_package_tls: expect_bytes(reader.take_required(1)?)?.to_vec(),
            },
            4 => Self::Presence(PresenceFrame::from_cbor_value(reader.take_required(1)?)?),
            5 => Self::Ack {
                msg_id: expect_fixed_bytes::<MSG_ID_LEN>(reader.take_required(1)?)?,
            },
            other => {
                return Err(hogman_dag::DagError::CanonicalCbor(format!(
                    "unknown CommsWireFrame discriminant {other}"
                )));
            }
        };
        reader.finish()?;
        Ok(frame)
    }
}

/// Encodes a [`CommsWireFrame`] as `[u32_be(cbor_len) || canonical_cbor]`, rejecting
/// total frames exceeding [`MAX_WIRE_FRAME_BYTES`].
pub fn encode_wire_frame(frame: &CommsWireFrame) -> Result<Vec<u8>> {
    let payload = frame.to_canonical_cbor().map_err(CommsError::from)?;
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
/// oversized, non-canonical, or trailing-byte inputs fail-closed.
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

    CommsWireFrame::from_canonical_cbor(body).map_err(CommsError::from)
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
        let ctx = test_ctx(0x10, 1);
        let pen_scope = crate::identity::RoomScope::PenWide;
        let sub_scope =
            crate::identity::RoomScope::SubPen(hogman_dag::SubPenId::from_bytes([0x5A; 16]));
        let dm_scope = crate::identity::RoomScope::direct_message("alice", "bob").unwrap();
        let room = derive_mls_room_id(&[0x01; 32], &[0x02; 32], &pen_scope).unwrap();
        let room_sub = derive_mls_room_id(&[0x01; 32], &[0x02; 32], &sub_scope).unwrap();
        let room_dm = derive_mls_room_id(&[0x01; 32], &[0x02; 32], &dm_scope).unwrap();
        let room_short_ctx = derive_mls_room_id(&[0x01; 31], &[0x02; 32], &pen_scope).unwrap();
        assert_ne!(room, room_sub);
        assert_ne!(room, room_dm);
        assert_ne!(room_sub, room_dm);
        assert_ne!(room, room_short_ctx);
        let mailbox = derive_mailbox_id(&[0x01; 32], &[0x02; 32]);
        let pk_a = Ed25519PublicKey::from_bytes([0x03; 32]);
        let pk_b = Ed25519PublicKey::from_bytes([0x04; 32]);
        let tag_a = derive_welcome_tag(&ctx, mailbox, &pk_a);
        let tag_b = derive_welcome_tag(&ctx, mailbox, &pk_b);
        let tag_other_ctx = derive_welcome_tag(&test_ctx(0x11, 1), mailbox, &pk_a);

        assert_ne!(room.as_bytes(), mailbox.as_bytes());
        assert_ne!(tag_a, tag_b);
        assert_ne!(tag_a, tag_other_ctx);
        assert_ne!(tag_a.as_bytes(), pk_a.as_bytes());
        assert_eq!(MlsRoomId::from_hex(&room.to_hex()).unwrap(), room);
        assert_eq!(MailboxId::from_hex(&mailbox.to_hex()).unwrap(), mailbox);
        assert_eq!(WelcomeTag::from_hex(&tag_a.to_hex()).unwrap(), tag_a);

        let encoded = mailbox.to_canonical_cbor().unwrap();
        // CBOR byte string header (0x58 0x20) + 32 bytes = 34 bytes
        assert_eq!(encoded.len(), 34);
        assert_eq!(MailboxId::from_canonical_cbor(&encoded).unwrap(), mailbox);
        assert!(MailboxId::from_canonical_cbor(&[0x44, 1, 2, 3, 4]).is_err());
        assert_eq!(encode_canonical(&mailbox).unwrap(), encoded);
        assert_eq!(decode_canonical::<MailboxId>(&encoded).unwrap(), mailbox);

        let tag_encoded = tag_a.to_canonical_cbor().unwrap();
        assert_eq!(tag_encoded.len(), 34);
        assert_eq!(
            WelcomeTag::from_canonical_cbor(&tag_encoded).unwrap(),
            tag_a
        );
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
        let msg = CommsMessage::new_text(1_700_000_000, "hi\tthere\nline2".to_owned()).unwrap();
        let bytes = msg.encode_canonical().unwrap();
        assert_eq!(CommsMessage::decode_canonical(&bytes).unwrap(), msg);

        assert!(CommsMessage::new_text(1, String::new()).is_err());
        assert!(CommsMessage::new_text(1, "bad\0text".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "bad\x1b[31mtext".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "bad\rtext".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "bad\x07text".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "bad\u{007F}text".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "bad\u{009B}text".to_owned()).is_err());
        assert!(CommsMessage::new_text(1, "a".repeat(MAX_MESSAGE_TEXT_BYTES + 1)).is_err());

        let mut bad_version = msg.clone();
        bad_version.version = COMMS_PROTOCOL_VERSION + 1;
        assert!(bad_version.encode_canonical().is_err());

        let oversized = vec![0u8; MAX_ENVELOPE_PLAINTEXT_BYTES + 1];
        assert!(CommsMessage::decode_canonical(&oversized).is_err());
    }

    #[test]
    fn sanitize_comms_text_renders_controls_visibly_without_swallowing() {
        // Unclosed OSC/DCS/APC/PM/SOS/CSI must never swallow trailing text.
        assert_eq!(
            sanitize_comms_text("pay 10 to bob \x1b] (actually 1000, see terms)"),
            "pay 10 to bob \\u{1b}] (actually 1000, see terms)"
        );
        assert_eq!(
            sanitize_comms_text("a\x1bPkeep\x1b_keep\x1b^keep\x1bXkeep\x1b[31keep"),
            "a\\u{1b}Pkeep\\u{1b}_keep\\u{1b}^keep\\u{1b}Xkeep\\u{1b}[31keep"
        );

        let raw = concat!(
            "\x1b[31mred\x1b[0m ",
            "\x1b]0;evil title\x07",
            "line1\r\nline2\rline3\tend",
            "\u{202E}bidi\u{200B}zw\u{FE0F}vs\u{E0041}tag",
            "\x00\x08\x7f\u{0085}"
        );
        let cleaned = sanitize_comms_text(raw);
        assert_eq!(
            cleaned,
            concat!(
                "\\u{1b}[31mred\\u{1b}[0m ",
                "\\u{1b}]0;evil title\\u{7}",
                "line1\nline2\\u{d}line3    end",
                "\\u{202e}bidi\\u{200b}zw\\u{fe0f}vs\\u{e0041}tag",
                "\\u{0}\\u{8}\\u{7f}\\u{85}"
            )
        );

        // Zero truncation check on large legitimate UTF-8 text.
        let long = "héllo 🌍 ".repeat(5_000);
        assert_eq!(sanitize_comms_text(&long), long);
    }

    #[test]
    fn sanitize_comms_text_escapes_c1_introducers_and_hangul_fillers() {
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
        assert_eq!(
            sanitize_comms_text(raw),
            concat!(
                "a",
                "\\u{9b}31mcsi",
                "\\u{9d}0;title\\u{9c}",
                "\\u{90}dcs\\u{9c}",
                "\\u{98}sos\\u{9c}",
                "\\u{9e}pm\\u{9c}",
                "\\u{9f}apc\\u{9c}",
                "b",
                "\\u{115f}\\u{1160}\\u{3164}\\u{ffa0}",
                "c"
            )
        );
    }

    #[test]
    fn sanitize_comms_text_escapes_backslashes_cf_and_blanks() {
        assert_eq!(sanitize_comms_text(r"\u{202e}"), r"\\u{202e}");
        assert_eq!(sanitize_comms_text("\u{202E}"), r"\u{202e}");
        assert_eq!(sanitize_comms_text(r"a\b"), r"a\\b");

        let raw = concat!(
            "\u{FFF9}\u{FFFA}\u{FFFB}",
            "\u{1D173}\u{1D17A}",
            "\u{180B}\u{180C}\u{180D}\u{180E}",
            "\u{2800}",
            "\u{00AD}\u{061C}\u{0890}\u{110BD}\u{13430}\u{1BCA0}\u{E0001}"
        );
        assert_eq!(
            sanitize_comms_text(raw),
            concat!(
                "\\u{fff9}\\u{fffa}\\u{fffb}",
                "\\u{1d173}\\u{1d17a}",
                "\\u{180b}\\u{180c}\\u{180d}\\u{180e}",
                "\\u{2800}",
                "\\u{ad}\\u{61c}\\u{890}\\u{110bd}\\u{13430}\\u{1bca0}\\u{e0001}"
            )
        );
    }

    #[test]
    fn wire_frame_round_trip_and_strict_framing() {
        let ctx = test_ctx(0x71, 2);
        let salt = [0x82; 32];
        let env = SealedEnvelope::seal(&ctx, &salt, b"wire-envelope").unwrap();
        let env_cbor = env.to_canonical_cbor().unwrap();

        let frames = [
            CommsWireFrame::Envelope(env.clone()),
            CommsWireFrame::Welcome {
                mls_room_id: derive_mls_room_id(
                    &ctx.context_id,
                    &salt,
                    &crate::identity::RoomScope::PenWide,
                )
                .unwrap(),
                room_salt: salt,
                sealed_welcome: env,
            },
            CommsWireFrame::KeyPackageRequest,
            CommsWireFrame::KeyPackageResponse {
                key_package_tls: vec![1, 2, 3, 4],
            },
            CommsWireFrame::Presence(PresenceFrame {
                status: PeerPresence::Online,
                updated_at_unix: 1_700_000_123,
            }),
            CommsWireFrame::Presence(PresenceFrame {
                status: PeerPresence::Offline,
                updated_at_unix: -42,
            }),
            CommsWireFrame::Ack { msg_id: [0xAB; 16] },
        ];

        for frame in &frames {
            let encoded = encode_wire_frame(frame).unwrap();
            assert_eq!(decode_wire_frame(&encoded).unwrap(), *frame);
            if matches!(frame, CommsWireFrame::Envelope(_)) {
                assert!(
                    encoded[WIRE_FRAME_LEN_PREFIX_BYTES..]
                        .windows(env_cbor.len())
                        .any(|w| w == env_cbor.as_slice()),
                    "CommsWireFrame::Envelope must embed SealedEnvelope::to_canonical_cbor verbatim"
                );
            }
            if matches!(frame, CommsWireFrame::Welcome { .. }) {
                assert!(
                    encoded[WIRE_FRAME_LEN_PREFIX_BYTES..]
                        .windows(env_cbor.len())
                        .any(|w| w == env_cbor.as_slice()),
                    "CommsWireFrame::Welcome must embed SealedEnvelope::to_canonical_cbor verbatim"
                );
            }
        }

        let encoded = encode_wire_frame(&frames[4]).unwrap();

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
