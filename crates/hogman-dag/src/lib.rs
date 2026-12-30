//! Canonical RFC 8949 CBOR codec, linear Layer-0 signed authority log,
//! hybrid `X25519 + ML-KEM-768` (`aws-lc-rs`) `GMK` wrapping, 24-word
//! offline recovery, domain-separated 2-step invites, and strict V2 URL
//! validation for Hogman V2.

#![forbid(unsafe_code)]

pub mod acme_proof;
pub mod cbor;
pub mod crypto;
pub mod log;
pub mod names;
pub mod pobox;
pub mod recovery;
pub mod state;
pub mod voucher;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

use thiserror::Error;

/// Hogman V2 wire/authority protocol version.
pub const PROTOCOL_VERSION: u16 = 2;

/// Crate semantic version compiled into binaries and telemetry.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// ALPN for HTTPS/WebSocket streams over per-pen `iroh` connections.
pub const ALPN_WEB: &[u8] = b"hogman-web/2";

/// ALPN for dedicated direct-only game port sharing connections.
pub const ALPN_GAME: &[u8] = b"hogman-game/2";

/// ALPN for generic direct-first raw bidirectional stream tunnels (`hogman listen` / `hogman dial`).
pub const ALPN_STREAM: &[u8] = b"hogman-stream/1";

/// ALPN for direct-only peer-to-peer file and folder transfers (`hogman send` / `hogman receive`).
pub const ALPN_SEND: &[u8] = b"hogman-send/1";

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

/// Domain separator for out-of-line `CheckpointBlob` hashes.
pub const CHECKPOINT_BLOB_DOMAIN: &[u8] = b"hogman-v2-checkpoint-blob";

/// Domain separator for cumulative rolling Layer-0 prefix-chain commitments.
pub const PREFIX_CHAIN_DOMAIN: &[u8] = b"hogman-v2-prefix-chain/v1";

/// Domain separator for out-of-log `RevocationAck` signed host receipts.
pub const REVOCATION_ACK_DOMAIN: &[u8] = b"hogman-v2-revocation-ack";

/// Domain separator for V2 `GroupID`-bound billing proofs.
///
/// Used by hogman-ops production billing (hogman-registry / hogman-signup).
pub const PAYMENT_PROOF_V2_DOMAIN: &[u8] = b"hogman-payment-proof-v2";

/// Domain separator for V2 `GroupID`-bound cancellation proofs.
///
/// Used by hogman-ops production billing (hogman-registry / hogman-signup).
pub const CANCEL_CONFIRMED_V2_DOMAIN: &[u8] = b"hogman-cancel-confirmed/v2";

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

/// Top-level error type for `hogman-dag` authority and cryptographic operations.
#[derive(Debug, Error)]
pub enum DagError {
    #[error("invalid canonical CBOR encoding: {0}")]
    CanonicalCbor(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("freshness error: {0}")]
    Freshness(String),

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

    #[error("invalid name: {0}")]
    InvalidName(String),

    #[error("invalid invite payload: {0}")]
    InvalidInvite(String),

    #[error("recovery operation failed: {0}")]
    InvalidRecovery(String),

    #[error("pen is pending deletion (seq {delete_seq}); run `hogman pen cancel-delete` to restore it or `hogman recover` to recover ownership")]
    PenPendingDelete { delete_seq: u64 },
}

pub type Result<T> = std::result::Result<T, DagError>;

// Ergonomic top-level re-exports for downstream crates (`hogman-registry`, `hogman-hostd`, `hogman-cli`, `hogman-mobile`).
pub use crate::acme_proof::{
    ACME_GRANT_ATTESTATION_DOMAIN, ACME_OWNER_ROTATE_ATTESTATION_DOMAIN,
    ACME_PEN_SLUG_BINDING_DOMAIN, ACME_RECOVERY_ROTATE_ATTESTATION_DOMAIN, AcmeGrantProofBundle,
    FRESHNESS_ATTESTATION_DOMAIN, FRESHNESS_MAX_FUTURE_SKEW_SECS, FRESHNESS_MAX_TTL_SECS,
    FreshnessAttestation, KeyRotationProof, PenSlugBinding, PenSlugBindingStatus,
    acme_owner_rotate_payload, acme_pen_slug_binding_payload, acme_recovery_rotate_payload,
    acme_root_grant_payload, freshness_attestation_payload, sign_acme_owner_rotate,
    sign_acme_recovery_rotate, sign_acme_root_grant, sign_epoch_freshness_attestation,
    sign_freshness_attestation, sign_genesis_freshness_attestation, sign_pen_slug_binding,
    verify_acme_grant_proof_bundle_with_freshness, verify_acme_owner_rotate,
    verify_acme_recovery_rotate, verify_acme_root_grant, verify_freshness_attestation,
    verify_freshness_attestation_pinned, verify_freshness_attestation_with_expiry,
    verify_freshness_attestation_with_ttl, verify_pen_slug_binding, verify_pen_slug_binding_status,
};
pub use crate::cbor::CanonicalCbor;
pub use crate::crypto::{
    AEAD_TAG_LEN, DIRECTORY_SNAPSHOT_SIGNING_CONTEXT, DefaultDeviceNameProposal, DeviceKeyPop,
    DirectorySnapshot, DirectorySnapshotBody, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature,
    EncryptedDirectory, EntryHash, GameProtocol, Gmk, GrantId, GroupId, HOST_SHARES_AAD_DOMAIN,
    HOST_SHARES_AEAD_KEY_CONTEXT, HOST_SHARES_MAX_BYTES, HOST_SHARES_MAX_ENTRIES,
    HOST_SHARES_MIN_GAME_PORT, HOST_SHARES_PAD_BUCKETS, HOST_SHARES_SIGNING_CONTEXT,
    HOST_SHARES_VERSION_V1, HYBRID_SEAL_AAD_HASH_DOMAIN, HYBRID_SEAL_KDF_CONTEXT, HostShareEntry,
    HostShareKind, HostSharesPayload, HybridKemKeyPair, HybridKemPublicKey, HybridSealedBox,
    KeyCommit, MAX_DEVICE_NAME_LEN, MAX_DIRECTORY_CIPHERTEXT_BYTES, MAX_DIRECTORY_DISPLAY_LEN,
    MAX_DIRECTORY_RELAY_URL_BYTES, MAX_DIRECTORY_RELAY_URLS, MAX_RETIRED_HANDLES, MEMBER_ID_LEN,
    MemberProfile, MlKem768EncapsulationKey, MlKem768KeyPair,
    PAD_LEN_PREFIX_BYTES, ShareDefinition, SigAlg, SignedDirectorySnapshot, SignedHostShares,
    WrapAlg, WrappedGmk, X25519PublicKey, X25519SecretKey, compute_key_commit,
    compute_owner_ek_hash, decrypt_directory, decrypt_directory_bytes, derive_host_shares_key,
    derive_pen_transport_key, encrypt_and_sign_host_shares, encrypt_directory,
    encrypt_directory_bytes, format_device_name_for_render, is_forbidden_display_char,
    is_safe_device_name_display, normalize_and_validate_device_name,
    pad_to_buckets, propose_default_device_name_from_hostname, sanitize_device_name_for_render,
    sign_device_pop, unpad_from_buckets, unwrap_gmk, validate_directory_display_str,
    validate_mlkem_ek, validate_relay_url, validate_x25519_public_key,
    verify_and_decrypt_host_shares, verify_device_pop, wrap_gmk,
};
pub use crate::log::{
    AddDeviceOp, CancelDeleteOp, CertGrant, CheckpointBlob, CommitOwnerEkOp, DeletePenOp,
    DeviceRecord, EmitCheckpointOp, GenesisOp, IssueCertGrantOp, LogOp,
    MAX_ADDITIONAL_REVOKE_DEVICES, RaiseAlgFloorOp, RelinkOp, RevocationAck, RevocationAckBody,
    RevokeDeviceOp, RevokeGrantOp, RotateOwnerOp, RotateRecoveryKeyOp, SelfRevokeDeviceOp,
    SetDeviceHostOp, SignedLogEntry, UnsignedLogEntry, WrapBlobKey, genesis_prefix_chain_hash,
    next_prefix_chain_hash,
};
pub use crate::names::{
    DEFAULT_PEN_APEX, FREE_BASE32_ALPHABET, FREE_LEGACY_MAX_BASE_LEN, FREE_LEGACY_SUFFIX_LEN,
    FREE_RANDOM_PEN_LEN, MAX_MEMBER_HANDLE_LEN, RESERVED_OWN_DEVICE_HANDLE, RESERVED_PEN_SLUGS,
    ShareLabel, is_reserved_pen_slug, is_reserved_share_slug, is_v2_free_random_pen_slug,
    is_v2_free_suffixed_pen_slug, normalize_member_handle, normalize_member_handle_for_write,
    validate_pen_apex, validate_pen_slug, validate_share_slug, validate_v2_pen_slug_for_tier,
};
pub use crate::recovery::{
    EncryptedRecoveryDk, GeneratedRecoveryBundle, RecoveredAuthority, RecoveryDerivedSecrets,
    RecoveryPhrase, decrypt_recovery_dk, encrypt_recovery_dk, recover_from_entry,
    recover_gmk_from_entries,
};
pub use crate::state::{
    AcmeGrantCheck, ActiveCheckpoint, AuthorityState, EntryVerifier, EquivocationOutcome,
    StrictV2Verifier,
};
pub use crate::voucher::{
    ADMISSION_VOUCHER_DOMAIN, ADMISSION_VOUCHER_MAX_SKEW_SECS, ADMISSION_VOUCHER_MAX_TTL_SECS,
    ADMISSION_VOUCHER_VERSION, AdmissionVoucherVerifier, ED25519_SPKI_PREFIX,
    MAX_ADMISSION_VOUCHER_KEY_BYTES, SignupAdmissionVoucher, VerifiedAdmissionVoucher,
    canonical_admission_voucher_message, decode_ed25519_spki_pem_bundle, encode_ed25519_spki_pem,
    sign_admission_voucher,
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::test_support::lock_boundary::LockGraph;

    /// Pure decision-core invariant: `hogman-dag` must stay strictly zero-I/O and never depend
    /// (directly or transitively) on async runtimes, networking/HTTP stacks, OS filesystem
    /// confinement crates, or platform process helpers.
    #[test]
    fn dag_purity_crate_boundary_forbids_runtime_network_and_fs_crates() {
        const FORBIDDEN: &[&str] = &[
            "tokio",
            "iroh",
            "reqwest",
            "hyper",
            "axum",
            "cap-std",
            "tempfile",
            "hogman-darwin-proc",
            "hogman-win-proc",
        ];

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        if let Some(lock) = LockGraph::from_manifest_dir(manifest_dir) {
            LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, FORBIDDEN);
            lock.assert_workspace_allowlist("hogman-dag", &["hogman-dag"]);
            lock.assert_forbidden_transitive("hogman-dag", FORBIDDEN);
        }
    }
}
