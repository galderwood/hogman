//! End-to-end encrypted messaging (`COMMS`) protocol crate for Hogman V2.
//!
//! Built on RFC 9420 MLS (`openmls 0.9.2` with a custom `aws-lc-rs` crypto
//! provider, `hogman-dag` Ed25519 signing/verification, and zeroizing
//! in-memory storage), anchored directly to Layer-0 device Ed25519 keys, with
//! fixed-block padded outer envelopes (`chacha20poly1305` XChaCha20-Poly1305
//! and `blake3` key derivation) parameterized by `(context_id, outer_key)` and
//! an atomic CAS blind mailbox contract.

#![forbid(unsafe_code)]

pub mod crypto_provider;
pub mod envelope;
pub mod identity;
pub mod mailbox;
pub mod mls_session;
pub mod storage;

use openmls::prelude::Ciphersuite;
use thiserror::Error;

/// ALPN for direct peer-to-peer `COMMS` streams over per-pen `iroh` connections.
pub const ALPN_COMMS: &[u8] = b"hogman-comms/1";

/// Hogman `COMMS` wire and envelope protocol version.
pub const COMMS_PROTOCOL_VERSION: u16 = 1;

/// Audited RFC 9420 MLS ciphersuite used by `COMMS` rooms and DMs.
pub const COMMS_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Binary credential encoding version for `(GroupId, device_pubkey)`.
pub const COMMS_CREDENTIAL_VERSION: u8 = 1;

/// Fixed byte length of canonical [`identity::CommsCredential`] encoding:
/// `[version(1) || group_id(32) || device_pubkey(32)]`.
pub const COMMS_CREDENTIAL_LEN: usize = 65;

/// Fixed padding block size for outer blind-mailbox envelopes (4 KiB).
pub const ENVELOPE_PAD_BLOCK_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a single `COMMS` text message.
pub const MAX_MESSAGE_TEXT_BYTES: usize = 16 * 1024;

/// Maximum plaintext byte length accepted inside a sealed outer envelope (64 KiB).
pub const MAX_ENVELOPE_PLAINTEXT_BYTES: usize = 64 * 1024;

/// Maximum serialized wire frame size on `ALPN_COMMS` or blind mailbox APIs (128 KiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 128 * 1024;

/// Maximum number of active enrolled devices allowed in one MLS room.
pub const MAX_COMMS_ROOM_DEVICES: usize = 500;

/// Maximum encrypted local MLS state blob size (16 MiB).
pub const MAX_LOCAL_STATE_BYTES: usize = 16 * 1024 * 1024;

/// Default retention TTL for ephemeral blind mailbox envelopes (7 days).
pub const DEFAULT_MAILBOX_TTL_SECS: i64 = 7 * 86_400;

/// BLAKE3 `derive_key` context for immutable 32-byte `MlsRoomId` derivation.
pub const COMMS_GROUP_ID_CONTEXT: &str = "hogman-comms-group-id-v1";

/// BLAKE3 `derive_key` context for opaque 32-byte `MailboxId` derivation.
pub const COMMS_MAILBOX_ID_CONTEXT: &str = "hogman-comms-mailbox-v1";

/// BLAKE3 `derive_key` context for per-room outer envelope symmetric keys.
pub const COMMS_ENVELOPE_KEY_CONTEXT: &str = "hogman-comms-envelope-key-v1";

/// BLAKE3 `derive_key` context for blinded per-recipient Welcome mailbox tags.
pub const COMMS_WELCOME_TAG_CONTEXT: &str = "hogman-comms-welcome-tag-v1";

/// Domain separator prefix for outer `SealedEnvelope` AEAD associated data.
pub const COMMS_ENVELOPE_AAD_DOMAIN: &[u8] = b"hogman-comms-envelope-aad-v1";

/// BLAKE3 `derive_key` context for local encrypted MLS state persistence.
pub const COMMS_STATE_KEY_CONTEXT: &str = "hogman-comms-state-key-v1";

/// Domain separator prefix for local encrypted MLS state AEAD associated data.
pub const COMMS_STATE_AAD_DOMAIN: &[u8] = b"hogman-comms-state-aad-v1";

/// Top-level error type for `hogman-comms`.
#[derive(Debug, Error)]
pub enum CommsError {
    #[error("pen is not active (frozen or pending deletion)")]
    PenNotActive,

    #[error("unauthorized peer or credential: {0}")]
    Unauthorized(String),

    #[error("invalid credential encoding: {0}")]
    InvalidCredential(String),

    #[error("invalid target or identifier: {0}")]
    InvalidTarget(String),

    #[error("invalid message or wire frame: {0}")]
    InvalidMessage(String),

    #[error("outer envelope error: {0}")]
    Envelope(String),

    #[error("mailbox error: {0}")]
    Mailbox(String),

    #[error("MLS protocol error: {0}")]
    Mls(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("state persistence error: {0}")]
    Storage(String),

    #[error("room device capacity exceeded (max {MAX_COMMS_ROOM_DEVICES})")]
    RoomFull,

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),
}

/// Crate-wide result alias for `hogman-comms`.
pub type Result<T> = std::result::Result<T, CommsError>;
