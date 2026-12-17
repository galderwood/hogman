//! Zero-CBOR canonical UTF-8 `\n`-terminated Ed25519 attestation helpers for
//! `ns1` ACME certificate grant verification (`#4322 #3`).
//!
//! Every payload format matches Go `challenge-dns` byte-for-byte so `ns1` verifies
//! cryptographic authorization chains directly over plain UTF-8 lines with zero CBOR
//! parsing and zero trust in `hogman-registry` as a signing authority:
//!
//! 1. Root grant (6 lines):
//!    `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nroot\n"`
//! 2. Sub-Pen grant (7 lines):
//!    `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nsubpen\n{dns_scope_commit_hex64}\n"`
//! 3. Sub-Pen Admin delegation (6 lines):
//!    `"hogman-v2-acme-subpen-delegate\n{group_id_hex64}\n{owner_epoch}\n{subpen_id_hex32}\n{subpen_admin_pubkey_hex64}\n{dns_scope_commit_hex64}\n"`
//! 4. Owner rotation (4 lines):
//!    `"hogman-v2-acme-owner-rotate\n{group_id_hex64}\n{owner_epoch}\n{new_pk_owner_hex64}\n"`

use serde::{Deserialize, Serialize};

use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GrantId, GroupId,
    SubPenId,
};
use crate::{DagError, Result};

/// Domain line (line 1) for Root and Sub-Pen ACME grant attestations.
pub const ACME_GRANT_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-grant";

/// Domain line (line 1) for Owner -> SubPenAdmin delegation attestations.
pub const ACME_SUBPEN_DELEGATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-subpen-delegate";

/// Domain line (line 1) for Recovery -> Owner rotation attestations.
pub const ACME_OWNER_ROTATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-owner-rotate";

/// Complete zero-CBOR cryptographic proof bundle returned by
/// [`crate::state::AuthorityState::acme_grant_proof_bundle`] for `hogman-registry`
/// to relay to `ns1` (`challenge-dns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeGrantProofBundle {
    /// Active `owner_epoch` in which the grant (and any Sub-Pen delegation) was signed.
    pub owner_epoch: u64,
    /// Active `pk_owner` for `owner_epoch`.
    pub pk_owner: Ed25519PublicKey,
    /// Active `pk_recovery` for the pen.
    pub pk_recovery: Ed25519PublicKey,
    /// Public key that signed `grant_sig` (`pk_owner` or an active `SubPenAdmin`).
    pub issuer_pubkey: Ed25519PublicKey,
    /// Strict Ed25519 signature by `issuer_pubkey` over the Root or Sub-Pen grant payload.
    pub grant_sig: Ed25519Signature,
    /// Opaque Sub-Pen identifier when this grant has `CertGrantScope::SubPen`.
    pub subpen_id: Option<SubPenId>,
    /// Strict Ed25519 signature by `pk_owner` over the Sub-Pen Admin delegation payload
    /// when `issuer_pubkey != pk_owner` (i.e. issued by a delegated `SubPenAdmin`).
    pub delegation_sig: Option<Ed25519Signature>,
    /// Strict Ed25519 signature by `pk_recovery` over the `owner_epoch` rotation payload
    /// when `owner_epoch > 1`.
    pub owner_rotate_sig: Option<Ed25519Signature>,
}

/// Formats the canonical 6-line UTF-8 `\n`-terminated Root ACME grant attestation payload:
/// `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nroot\n"`.
pub fn acme_root_grant_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
) -> Vec<u8> {
    format!(
        "{ACME_GRANT_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\nroot\n",
        group_id.to_hex(),
        owner_epoch,
        grant_id.to_hex(),
        host_pubkey.to_hex(),
    )
    .into_bytes()
}

/// Formats the canonical 7-line UTF-8 `\n`-terminated Sub-Pen ACME grant attestation payload:
/// `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nsubpen\n{dns_scope_commit_hex64}\n"`.
pub fn acme_subpen_grant_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
) -> Vec<u8> {
    format!(
        "{ACME_GRANT_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\nsubpen\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        grant_id.to_hex(),
        host_pubkey.to_hex(),
        dns_scope_commit.to_hex(),
    )
    .into_bytes()
}

/// Formats the canonical 6-line UTF-8 `\n`-terminated Sub-Pen Admin delegation attestation payload:
/// `"hogman-v2-acme-subpen-delegate\n{group_id_hex64}\n{owner_epoch}\n{subpen_id_hex32}\n{subpen_admin_pubkey_hex64}\n{dns_scope_commit_hex64}\n"`.
pub fn acme_subpen_delegation_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    subpen_id: &SubPenId,
    subpen_admin_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
) -> Vec<u8> {
    format!(
        "{ACME_SUBPEN_DELEGATE_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        subpen_id.to_hex(),
        subpen_admin_pubkey.to_hex(),
        dns_scope_commit.to_hex(),
    )
    .into_bytes()
}

/// Formats the canonical 4-line UTF-8 `\n`-terminated Owner rotation attestation payload:
/// `"hogman-v2-acme-owner-rotate\n{group_id_hex64}\n{owner_epoch}\n{new_pk_owner_hex64}\n"`.
pub fn acme_owner_rotate_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    new_pk_owner: &Ed25519PublicKey,
) -> Vec<u8> {
    format!(
        "{ACME_OWNER_ROTATE_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        new_pk_owner.to_hex(),
    )
    .into_bytes()
}

/// Signs the canonical Root ACME grant attestation payload with `owner_sk`.
pub fn sign_acme_root_grant(
    owner_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
) -> Ed25519Signature {
    let payload = acme_root_grant_payload(group_id, owner_epoch, grant_id, host_pubkey);
    owner_sk.sign(&payload)
}

/// Strictly verifies a Root ACME grant attestation signature under `owner_pk`.
pub fn verify_acme_root_grant(
    owner_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    sig: &Ed25519Signature,
) -> Result<()> {
    let payload = acme_root_grant_payload(group_id, owner_epoch, grant_id, host_pubkey);
    owner_pk.verify_strict(&payload, sig).map_err(|_| {
        DagError::Unauthorized("invalid ns1 RootPen ACME grant attestation signature".to_owned())
    })
}

/// Signs the canonical Sub-Pen ACME grant attestation payload with `issuer_sk`
/// (either active `pk_owner` or an active delegated `SubPenAdmin`).
pub fn sign_acme_subpen_grant(
    issuer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
) -> Ed25519Signature {
    let payload =
        acme_subpen_grant_payload(group_id, owner_epoch, grant_id, host_pubkey, dns_scope_commit);
    issuer_sk.sign(&payload)
}

/// Strictly verifies a Sub-Pen ACME grant attestation signature under `issuer_pk`.
pub fn verify_acme_subpen_grant(
    issuer_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
    sig: &Ed25519Signature,
) -> Result<()> {
    let payload =
        acme_subpen_grant_payload(group_id, owner_epoch, grant_id, host_pubkey, dns_scope_commit);
    issuer_pk.verify_strict(&payload, sig).map_err(|_| {
        DagError::Unauthorized("invalid ns1 SubPen ACME grant attestation signature".to_owned())
    })
}

/// Signs the canonical Sub-Pen Admin delegation attestation payload with `owner_sk`.
pub fn sign_acme_subpen_delegation(
    owner_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    subpen_id: &SubPenId,
    subpen_admin_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
) -> Ed25519Signature {
    let payload = acme_subpen_delegation_payload(
        group_id,
        owner_epoch,
        subpen_id,
        subpen_admin_pubkey,
        dns_scope_commit,
    );
    owner_sk.sign(&payload)
}

/// Strictly verifies a Sub-Pen Admin delegation attestation signature under `owner_pk`.
pub fn verify_acme_subpen_delegation(
    owner_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    subpen_id: &SubPenId,
    subpen_admin_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
    sig: &Ed25519Signature,
) -> Result<()> {
    let payload = acme_subpen_delegation_payload(
        group_id,
        owner_epoch,
        subpen_id,
        subpen_admin_pubkey,
        dns_scope_commit,
    );
    owner_pk.verify_strict(&payload, sig).map_err(|_| {
        DagError::Unauthorized(
            "invalid ns1 SubPenAdmin delegation attestation signature".to_owned(),
        )
    })
}

/// Signs the canonical Owner rotation attestation payload with `recovery_sk`.
pub fn sign_acme_owner_rotate(
    recovery_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    new_pk_owner: &Ed25519PublicKey,
) -> Ed25519Signature {
    let payload = acme_owner_rotate_payload(group_id, owner_epoch, new_pk_owner);
    recovery_sk.sign(&payload)
}

/// Strictly verifies an Owner rotation attestation signature under `recovery_pk`.
pub fn verify_acme_owner_rotate(
    recovery_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    new_pk_owner: &Ed25519PublicKey,
    sig: &Ed25519Signature,
) -> Result<()> {
    let payload = acme_owner_rotate_payload(group_id, owner_epoch, new_pk_owner);
    recovery_pk.verify_strict(&payload, sig).map_err(|_| {
        DagError::Unauthorized("invalid ns1 RotateOwner attestation signature".to_owned())
    })
}
