//! Hardened HTTPS client for the `hogman-registry` V2 public API.
//!
//! Security contracts:
//! - HTTPS-by-default: refuses plaintext `http://` unless `allow_insecure_http == true` AND
//!   the host is strictly loopback (`127.0.0.1`, `::1`, or `localhost`).
//! - Disables HTTP redirects (`reqwest::redirect::Policy::none()`), enforces a 30-second
//!   request timeout, and bounds every response body to at most `8 MiB` fail-closed.
//! - Signs authenticated requests with exact 7-line `hogman-registry-auth-v2` Ed25519 proofs
//!   covering normalized authority, HTTP method, exact path+query, Unix timestamp, random
//!   single-use hex nonce, and BLAKE3 body hash.

mod client;
mod pobox;
mod types;
mod wire;

#[cfg(test)]
mod tests;

use std::time::Duration;

pub use client::RegistryClient;
pub use pobox::{
    PoboxDirectBatchResponse, PoboxDirectRejection, PoboxOpenDoorResponse, RegistrySseEvent,
};
pub use types::{
    AppendEntryResponse, CommitResponse, CreatePenResponse, DirectoryPutResponse, EntriesMeta,
    ListHostSharesResponse, PutHostSharesResponse, RecoveryChallengeResponse,
    RecoveryLookupResponse, RecoveryLookupWrap, RegistryClientError, Result, StoredEntry,
    StoredHostSharesItem, WrapUpload,
};
pub use wire::{
    canonical_request_auth_message, format_http_transport_error, normalized_url_authority,
    redact_invite_tokens,
};

/// Domain prefix signed by clients for `hogman-registry` Ed25519 HTTP request proofs.
pub const REQUEST_AUTH_DOMAIN: &str = "hogman-registry-auth-v2";

/// Request header carrying the caller's 64-hex Ed25519 public key.
pub const HEADER_PUBKEY: &str = "x-hogman-pubkey";

/// Request header carrying the Unix timestamp (seconds) bound into the signature.
pub const HEADER_TIMESTAMP: &str = "x-hogman-timestamp";

/// Request header carrying a single-use 32-hex random nonce.
pub const HEADER_NONCE: &str = "x-hogman-nonce";

/// Request header carrying the 128-hex Ed25519 request-proof signature.
pub const HEADER_SIGNATURE: &str = "x-hogman-signature";

/// Hard upper bound on any HTTP response body read from `hogman-registry` (8 MiB).
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Hard upper bound on small JSON/invite HTTP responses from `hogman-registry` (64 KiB).
pub const MAX_SMALL_BODY_BYTES: usize = 64 * 1024;

/// Hard upper bound on out-of-log `SignedDirectorySnapshot` CBOR payloads (256 KiB).
pub const MAX_DIRECTORY_BODY_BYTES: usize = 256 * 1024;

/// Hard upper bound on a canonical CBOR `SealedDeviceAddEnvelope` payload (8 KiB).
pub const MAX_DEVICE_ADD_ENVELOPE_BYTES: usize = 8 * 1024;

/// Hard cumulative upper bound on total HTTP response bytes read across all pagination
/// pages during a single entries sync (32 MiB).
pub const MAX_TOTAL_SYNC_BYTES: usize = 32 * 1024 * 1024;

/// Hard cumulative upper bound on total authority log entries accepted across all
/// pagination pages during a single entries sync.
pub const MAX_TOTAL_SYNC_ENTRIES: usize = 100_000;

/// Default request timeout applied to every `hogman-registry` HTTP call.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default page size requested when paginating `GET /v2/pens/{group_id}/entries`.
pub const DEFAULT_ENTRIES_PAGE_LIMIT: usize = 200;
