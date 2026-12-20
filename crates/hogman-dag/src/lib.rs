//! Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log,
//! hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wrapping, 24-word
//! offline recovery, domain-separated 2-step invites, and strict V2 URL
//! validation for Hogman V2.

#![forbid(unsafe_code)]

pub mod acme_proof;
pub mod cbor;
pub mod crypto;
pub mod door;
pub mod invite;
pub mod log;
pub mod names;
pub mod recovery;
pub mod state;

use thiserror::Error;

/// Hogman V2 wire/authority protocol version.
pub const PROTOCOL_VERSION: u16 = 2;

/// Crate semantic version compiled into binaries and telemetry.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// ALPN for HTTPS/WebSocket streams over per-pen `iroh` connections.
pub const ALPN_WEB: &[u8] = b"hogman-web/2";

/// ALPN for dedicated direct-only game port sharing connections.
pub const ALPN_GAME: &[u8] = b"hogman-game/2";

/// Domain separator for unsigned Layer-0 authority log entry hashes.
pub const ENTRY_HASH_DOMAIN: &[u8] = b"hogman-v2-entry-hash";

/// Domain separator for deterministic `GroupId` derivation bound to Genesis root keys.
pub const GROUP_ID_DOMAIN: &[u8] = b"hogman-v2-group-id";

/// Domain separator for the X-Wing-style hybrid `X25519 + ML-KEM-768` KEM combiner.
pub const HYBRID_KEM_DOMAIN: &[u8] = b"hogman-v2-hybrid-kem";

/// Domain separator for `WrappedGmk` AEAD Associated Data (AAD).
pub const WRAPPED_GMK_AAD_DOMAIN: &[u8] = b"hogman-v2-wrapped-gmk-aad";

/// Domain separator for `GMK` key commitment hashes.
pub const KEY_COMMIT_DOMAIN: &[u8] = b"hogman-v2-key-commit";

/// Domain separator for Owner hybrid KEM encapsulation key (`owner_ek`) Layer-0 commitments.
pub const OWNER_EK_HASH_DOMAIN: &[u8] = b"hogman-v2-owner-ek-hash";

/// Domain separator for Layer-1 `GMK` directory AEAD Associated Data (AAD).
pub const DIRECTORY_AAD_DOMAIN: &[u8] = b"hogman-v2-directory-aad";

/// Domain separator for device key Proof-of-Possession signatures.
pub const DEVICE_POP_DOMAIN: &[u8] = b"hogman-v2-device-pop";

/// BLAKE3 `derive_key` context string for per-pen HKDF transport signing keys.
pub const PEN_TRANSPORT_KEY_CONTEXT: &str = "hogman-v2-pen-transport-key";

/// Domain separator for BIP-39 24-word recovery Ed25519 signing key derivation.
pub const RECOVERY_SIG_DOMAIN: &[u8] = b"hogman-v2-recovery-sig";

/// Domain separator for BIP-39 24-word recovery `KEK_recovery` derivation.
pub const RECOVERY_KEK_DOMAIN: &[u8] = b"hogman-v2-recovery-kek";

/// Domain separator for `enc_dk_recovery` AEAD Associated Data (AAD).
pub const RECOVERY_DK_AAD_DOMAIN: &[u8] = b"hogman-v2-recovery-dk-aad";

/// Domain separator for salted Layer-0 Sub-Pen DNS scope commitments (`ns1` parity).
pub const DNS_SCOPE_DOMAIN: &[u8] = b"hogman-v2-dns-scope";

/// Domain separator for out-of-line `CheckpointBlob` hashes.
pub const CHECKPOINT_BLOB_DOMAIN: &[u8] = b"hogman-v2-checkpoint-blob";

/// Domain separator for cumulative rolling Layer-0 prefix-chain commitments.
pub const PREFIX_CHAIN_DOMAIN: &[u8] = b"hogman-v2-prefix-chain/v1";

/// Domain separator for out-of-log `RevocationAck` signed host receipts.
pub const REVOCATION_ACK_DOMAIN: &[u8] = b"hogman-v2-revocation-ack";

/// Domain separator for 2-step invitee Ed25519 Proof-of-Possession signatures.
pub const INVITE_POP_DOMAIN: &[u8] = b"hogman-v2-invite-pop";

/// Domain separator for V2 `GroupID`-bound billing proofs.
pub const PAYMENT_PROOF_V2_DOMAIN: &[u8] = b"hogman-payment-proof-v2";

/// Domain separator for V2 `GroupID`-bound cancellation proofs.
pub const CANCEL_CONFIRMED_V2_DOMAIN: &[u8] = b"hogman-cancel-confirmed/v2";

/// Retention window (in days) for archived snapshots & superseded history supporting
/// `RotateOwner` theft rollback.
pub const ROLLBACK_RETENTION_DAYS: u64 = 30;

/// Grace period (in seconds) between `DeletePen` and final irreversible deletion (72 hours).
pub const PEN_DELETE_GRACE_SECS: u64 = 72 * 3_600;

/// NIST FIPS 203 ML-KEM-768 raw public encapsulation key size in bytes.
pub const ML_KEM_768_EK_LEN: usize = 1184;

/// NIST FIPS 203 ML-KEM-768 raw secret decapsulation key size in bytes.
pub const ML_KEM_768_DK_LEN: usize = 2400;

/// NIST FIPS 203 ML-KEM-768 ciphertext size in bytes.
pub const ML_KEM_768_CT_LEN: usize = 1088;

/// X25519 raw public/private key size in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// Ed25519 public/seed key size in bytes.
pub const ED25519_PK_LEN: usize = 32;

/// Ed25519 signature size in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// Pen `GroupID` size in bytes.
pub const GROUP_ID_LEN: usize = 32;

/// Group Metadata Key (`GMK`) size in bytes.
pub const GMK_LEN: usize = 32;

/// `XChaCha20-Poly1305` random nonce size in bytes (192 bits).
pub const XCHACHA20_NONCE_LEN: usize = 24;

/// Unique Layer-0 `CertGrant` identifier size in bytes (128 bits).
pub const GRANT_ID_LEN: usize = 16;

/// Opaque Layer-0 Sub-Pen identifier size in bytes (128 bits).
pub const SUBPEN_ID_LEN: usize = 16;

/// Sub-Pen `dns_scope_commit` salt size in bytes (256 bits).
pub const SCOPE_SALT_LEN: usize = 32;

/// 2-step invite identifier size in bytes (128 bits).
pub const INVITE_ID_LEN: usize = 16;

/// Top-level error type for `hogman-dag` authority and cryptographic operations.
#[derive(Debug, Error)]
pub enum DagError {
    #[error("invalid canonical CBOR encoding: {0}")]
    CanonicalCbor(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("authority log invariant violated: {0}")]
    InvalidLog(String),

    #[error("equivocation detected at seq {seq} in owner_epoch {owner_epoch}")]
    Equivocation { owner_epoch: u64, seq: u64 },

    #[error("sequence conflict at seq {seq} in owner_epoch {owner_epoch} (not owner equivocation)")]
    SequenceConflict { owner_epoch: u64, seq: u64 },

    #[error("unauthorized authority operation: {0}")]
    Unauthorized(String),

    #[error("algorithm floor violation: {0}")]
    AlgFloorViolation(String),

    #[error("rollback rejected: {0}")]
    RollbackRejected(String),

    #[error("invalid V2 share/pen name: {0}")]
    InvalidName(String),

    #[error("invalid invite payload: {0}")]
    InvalidInvite(String),

    #[error("recovery operation failed: {0}")]
    InvalidRecovery(String),

    #[error("pen is pending deletion since seq {delete_seq}; only CancelDelete or RotateOwner is allowed")]
    PenPendingDelete { delete_seq: u64 },
}

pub type Result<T> = std::result::Result<T, DagError>;

// Ergonomic top-level re-exports for downstream crates (`hogman-registry`, `hogman-hostd`, `hogman-cli`, `hogman-mobile`).
pub use crate::acme_proof::{
    ACME_GRANT_ATTESTATION_DOMAIN, ACME_OWNER_ROTATE_ATTESTATION_DOMAIN,
    ACME_PEN_SLUG_BINDING_DOMAIN, ACME_RECOVERY_ROTATE_ATTESTATION_DOMAIN,
    ACME_SUBPEN_DELEGATE_ATTESTATION_DOMAIN, ADMISSION_VOUCHER_VERSION, AcmeGrantProofBundle,
    FRESHNESS_ATTESTATION_DOMAIN, FRESHNESS_MAX_FUTURE_SKEW_SECS, FRESHNESS_MAX_TTL_SECS,
    FreshnessAttestation, KeyRotationProof, PenSlugBinding, PenSlugBindingStatus,
    SignupAdmissionVoucher, acme_owner_rotate_payload, acme_pen_slug_binding_payload,
    acme_recovery_rotate_payload, acme_root_grant_payload, acme_subpen_delegation_payload,
    acme_subpen_grant_payload, freshness_attestation_payload, sign_acme_owner_rotate,
    sign_acme_recovery_rotate, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, sign_epoch_freshness_attestation, sign_freshness_attestation,
    sign_genesis_freshness_attestation, sign_pen_slug_binding,
    verify_acme_grant_proof_bundle_with_freshness, verify_acme_owner_rotate,
    verify_acme_recovery_rotate, verify_acme_root_grant, verify_acme_subpen_delegation,
    verify_acme_subpen_grant, verify_freshness_attestation, verify_freshness_attestation_pinned,
    verify_freshness_attestation_with_expiry, verify_freshness_attestation_with_ttl,
    verify_pen_slug_binding, verify_pen_slug_binding_status,
};
pub use crate::cbor::CanonicalCbor;
pub use crate::crypto::{
    DIRECTORY_SNAPSHOT_SIGNING_CONTEXT, DefaultDeviceNameProposal, DeviceKeyPop, DirectorySnapshot,
    DirectorySnapshotBody, DnsScopeCommit, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
    EncryptedDirectory, EntryHash, GameProtocol, Gmk, GrantId, GroupId, HOST_SHARES_AAD_DOMAIN,
    HOST_SHARES_AEAD_KEY_CONTEXT, HOST_SHARES_MAX_BYTES, HOST_SHARES_MAX_ENTRIES,
    HOST_SHARES_MIN_GAME_PORT, HOST_SHARES_PAD_BUCKETS, HOST_SHARES_SIGNING_CONTEXT,
    HOST_SHARES_VERSION_V1, HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair,
    HybridKemPublicKey, KeyCommit, MAX_DEVICE_NAME_LEN, MAX_DIRECTORY_DISPLAY_LEN,
    MAX_DIRECTORY_RELAY_URL_BYTES, MAX_DIRECTORY_RELAY_URLS, MemberProfile,
    MlKem768EncapsulationKey, MlKem768KeyPair, PAD_LEN_PREFIX_BYTES, ScopeSalt, ShareDefinition,
    SigAlg, SignedDirectorySnapshot, SignedHostShares, SubPenId, SubPenProfile, WrapAlg,
    WrappedGmk, X25519PublicKey, X25519SecretKey, compute_key_commit, compute_owner_ek_hash,
    decrypt_directory, decrypt_directory_bytes, derive_host_shares_key, derive_pen_transport_key,
    encrypt_and_sign_host_shares, encrypt_directory, encrypt_directory_bytes,
    format_device_name_for_render, is_forbidden_display_char, is_safe_device_name_display,
    normalize_and_validate_device_name, pad_to_buckets, propose_default_device_name_from_hostname,
    sanitize_default_device_name_from_hostname, sanitize_device_name_for_render, sign_device_pop,
    unpad_from_buckets, unwrap_gmk, validate_directory_display_str, validate_mlkem_ek,
    validate_relay_url, validate_x25519_public_key, verify_and_decrypt_host_shares,
    verify_device_pop, wrap_gmk,
};
pub use crate::door::{
    CloseDoorPayload, DOOR_CLOSE_SIG_DOMAIN, DOOR_CODE_ALPHABET, DOOR_CODE_LEN,
    DOOR_DEFAULT_TTL_SECS, DOOR_HEARTBEAT_INTERVAL_SECS, DOOR_HEARTBEAT_LEASE_SECS,
    DOOR_HEARTBEAT_SIG_DOMAIN, DOOR_KNOCK_COMMIT_DOMAIN, DOOR_KNOCK_META_HASH_DOMAIN,
    DOOR_KNOCK_POP_DOMAIN, DOOR_KNOCK_TTL_SECS, DOOR_MAX_LIFETIME_KNOCKS, DOOR_MAX_TTL_SECS,
    DOOR_META_AAD_DOMAIN, DOOR_META_KEM_DOMAIN, DOOR_META_PAD_LEN, DOOR_OPEN_SIG_DOMAIN,
    DOOR_SAS_DOMAIN, DoorHeartbeatPayload, DoorKnockMeta, DoorOpenerKind, DoorSasInput,
    MAX_DOOR_META_CT_LEN, OpenDoorPayload, SealedDoorKnockMeta, compute_door_knock_commitment,
    compute_door_knock_meta_hash, compute_door_sas, is_valid_door_code, open_door_knock_meta,
    parse_door_duration, seal_door_knock_meta, sign_close_door, sign_door_heartbeat,
    sign_door_knock_pop, sign_open_door, verify_close_door, verify_door_heartbeat,
    verify_door_knock_pop, verify_open_door,
};
pub use crate::invite::{
    BindKey, DEVICE_ADD_AAD_DOMAIN, DEVICE_ADD_CT_LEN, DEVICE_ADD_ENVELOPE_SIG_DOMAIN,
    DEVICE_ADD_ENVELOPE_VERSION_V1, DEVICE_ADD_ENVELOPE_VERSION_V2, DEVICE_ADD_KEM_DOMAIN,
    DEVICE_ADD_SECRETS_LEN, DOOR_DEVICE_ADD_PADDED_LEN, DeviceAddOwnerSecrets,
    DoorDeviceAddPayload, EncryptedInviteBundle,
    EncryptedSubmissionMeta, FetchToken, FetchTokenHash, INVITE_BIND_KDF_CONTEXT,
    INVITE_BIND_MAC_DOMAIN, INVITE_BUNDLE_AAD_DOMAIN, INVITE_BUNDLE_MAX_BYTES,
    INVITE_BUNDLE_OWNER_SIG_DOMAIN, INVITE_BUNDLE_PAD_BUCKETS, INVITE_BUNDLE_REQUESTER_SIG_DOMAIN,
    INVITE_FETCH_HASH_KDF_CONTEXT, INVITE_FETCH_KDF_CONTEXT, INVITE_ID_KDF_CONTEXT,
    INVITE_META_KDF_CONTEXT, INVITE_SUBMISSION_META_AAD_DOMAIN, INVITE_SUBMISSION_META_MAX_BYTES,
    INVITE_SUBMISSION_META_PAD_BUCKETS, INVITE_SUBMIT_HASH_KDF_CONTEXT, INVITE_SUBMIT_KDF_CONTEXT,
    INVITE_TOKEN_PREFIX, INVITE_TOKEN_VERSION_V1, INVITE_VERIFY_CODE_KDF_CONTEXT, InviteBindMac,
    InviteBundle, InviteId, InviteSecret, InviteSubmission, InviteSubmissionMeta,
    MAX_DEVICE_ADD_V2_CT_LEN, MAX_INVITE_TTL_SECS, MAX_MEMBER_HANDLE_LEN, SealedDeviceAddEnvelope,
    SubmitToken, SubmitTokenHash, compute_bind_mac, compute_submit_token_hash,
    decrypt_invite_bundle, decrypt_submission_meta, derive_bind_key, derive_fetch_token,
    derive_invite_id, derive_invite_meta_key, derive_invite_verify_code, derive_submit_token,
    encrypt_invite_bundle, encrypt_submission_meta, format_invite_token, format_verify_code,
    hash_fetch_token, hash_submit_token, normalize_member_handle, parse_invite_token,
    parse_verify_code, seal_device_add_envelope, seal_door_device_add_envelope, verify_fetch_token,
    verify_submit_token,
};
pub use crate::log::{
    AddDeviceOp, CancelDeleteOp, CertGrant, CertGrantScope, CheckpointBlob, CommitOwnerEkOp,
    DeletePenOp, DeviceRecord, EmitCheckpointOp, GenesisOp, GrantSubPenAdminOp, IssueCertGrantOp,
    LogOp, MAX_ADDITIONAL_REVOKE_DEVICES, RaiseAlgFloorOp, RelinkOp, RevocationAck,
    RevocationAckBody, RevokeDeviceOp, RevokeGrantOp, RevokeSubPenAdminOp, RotateOwnerOp,
    RotateRecoveryKeyOp, SelfRevokeDeviceOp, SetDeviceHostOp, SignedLogEntry, SubPenAddMemberOp,
    SubPenAdminDelegation, SubPenRemoveMemberOp, UnsignedLogEntry, WrapBlobKey,
    genesis_prefix_chain_hash, next_prefix_chain_hash,
};
pub use crate::names::{
    DEFAULT_PEN_APEX, FREE_BASE32_ALPHABET, FREE_LEGACY_MAX_BASE_LEN, FREE_LEGACY_SUFFIX_LEN,
    FREE_RANDOM_PEN_LEN, ShareLabel, compute_dns_scope_commit, is_reserved_share_slug,
    is_v2_free_random_pen_slug, is_v2_free_suffixed_pen_slug, validate_pen_apex,
    validate_pen_slug, validate_share_slug, validate_subpen_slug,
};
pub use crate::recovery::{
    EncryptedRecoveryDk, GeneratedRecoveryBundle, RecoveredAuthority, RecoveryDerivedSecrets,
    RecoveryPhrase, decrypt_recovery_dk, encrypt_recovery_dk, recover_from_entry,
    recover_gmk_from_entries,
};
pub use crate::state::{
    AcmeGrantCheck, ActiveCheckpoint, AuthorityState, EntryVerifier, EquivocationOutcome,
    MAX_IN_MEMORY_SNAPSHOTS, StateSnapshot, StrictV2Verifier, SupersededRecord,
};
