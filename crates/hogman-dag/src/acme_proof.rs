//! Zero-CBOR canonical UTF-8 `\n`-terminated Ed25519 attestation helpers for
//! `ns1` ACME certificate grant verification (`#4322 #3`, `#4324 #4`).
//!
//! Every payload format matches Go `challenge-dns` byte-for-byte so `ns1` verifies
//! Genesis-anchored cryptographic authorization chains directly over plain UTF-8
//! lines with zero CBOR parsing and zero trust in `hogman-registry` as a signing
//! authority:
//!
//! 1. Root grant (7 lines — includes `expires_at_unix`):
//!    `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nroot\n{expires_at_unix}\n"`
//! 2. Sub-Pen grant (8 lines — includes `expires_at_unix`):
//!    `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nsubpen\n{dns_scope_commit_hex64}\n{expires_at_unix}\n"`
//! 3. Sub-Pen Admin delegation (6 lines):
//!    `"hogman-v2-acme-subpen-delegate\n{group_id_hex64}\n{owner_epoch}\n{subpen_id_hex32}\n{subpen_admin_pubkey_hex64}\n{dns_scope_commit_hex64}\n"`
//! 4. Owner rotation (4 lines):
//!    `"hogman-v2-acme-owner-rotate\n{group_id_hex64}\n{owner_epoch}\n{new_pk_owner_hex64}\n"`
//! 5. Recovery key rotation (6 lines — dual-signed by active `pk_owner` and `old_pk_recovery`):
//!    `"hogman-v2-acme-recovery-rotate\n{group_id_hex64}\n{owner_epoch}\n{recovery_epoch}\n{old_pk_recovery_hex64}\n{new_pk_recovery_hex64}\n"`

use std::collections::BTreeSet;

use ciborium::Value;
use serde::{Deserialize, Serialize};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, expect_fixed_bytes,
    expect_u64,
};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GrantId, GroupId,
    SubPenId,
};
use crate::log::GenesisOp;
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, Result};

/// Domain line (line 1) for Root and Sub-Pen ACME grant attestations.
pub const ACME_GRANT_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-grant";

/// Domain line (line 1) for Owner -> SubPenAdmin delegation attestations.
pub const ACME_SUBPEN_DELEGATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-subpen-delegate";

/// Domain line (line 1) for Recovery -> Owner rotation attestations.
pub const ACME_OWNER_ROTATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-owner-rotate";

/// Domain line (line 1) for dual-signed Owner + old-Recovery -> new-Recovery rotation attestations.
pub const ACME_RECOVERY_ROTATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-recovery-rotate";

/// Ordered cryptographic zero-CBOR proof step linking Genesis root authority keys
/// (`genesis_pk_owner`, `genesis_pk_recovery`) to the current active `(pk_owner, pk_recovery)`
/// across arbitrary interleaved `RotateOwner` and `RotateRecoveryKey` spine ops (`#4324 #4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyRotationProof {
    /// Recovery-signed `RotateOwner` step advancing `owner_epoch` by +1.
    Owner {
        owner_epoch: u64,
        new_pk_owner: Ed25519PublicKey,
        recovery_sig: Ed25519Signature,
    },
    /// Dual-signed (`pk_owner` + `old_pk_recovery`) `RotateRecoveryKey` step advancing
    /// `recovery_epoch` by +1 within `owner_epoch`.
    Recovery {
        owner_epoch: u64,
        recovery_epoch: u64,
        new_pk_recovery: Ed25519PublicKey,
        owner_sig: Ed25519Signature,
        old_recovery_sig: Ed25519Signature,
    },
}

impl CanonicalCbor for KeyRotationProof {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        match self {
            Self::Owner {
                owner_epoch,
                new_pk_owner,
                recovery_sig,
            } => {
                map.insert(0, cbor_u64(0))
                    .insert(1, cbor_u64(*owner_epoch))
                    .insert(2, cbor_bytes(new_pk_owner.as_bytes().as_slice()))
                    .insert(3, cbor_bytes(recovery_sig.as_bytes().as_slice()));
            }
            Self::Recovery {
                owner_epoch,
                recovery_epoch,
                new_pk_recovery,
                owner_sig,
                old_recovery_sig,
            } => {
                map.insert(0, cbor_u64(1))
                    .insert(1, cbor_u64(*owner_epoch))
                    .insert(2, cbor_u64(*recovery_epoch))
                    .insert(3, cbor_bytes(new_pk_recovery.as_bytes().as_slice()))
                    .insert(4, cbor_bytes(owner_sig.as_bytes().as_slice()))
                    .insert(5, cbor_bytes(old_recovery_sig.as_bytes().as_slice()));
            }
        }
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let kind = expect_u64(r.take_required(0)?)?;
        let out = match kind {
            0 => {
                let owner_epoch = expect_u64(r.take_required(1)?)?;
                let new_pk_owner =
                    Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(2)?)?);
                let recovery_sig =
                    Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(3)?)?);
                Self::Owner {
                    owner_epoch,
                    new_pk_owner,
                    recovery_sig,
                }
            }
            1 => {
                let owner_epoch = expect_u64(r.take_required(1)?)?;
                let recovery_epoch = expect_u64(r.take_required(2)?)?;
                let new_pk_recovery =
                    Ed25519PublicKey(expect_fixed_bytes::<ED25519_PK_LEN>(r.take_required(3)?)?);
                let owner_sig =
                    Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(4)?)?);
                let old_recovery_sig =
                    Ed25519Signature(expect_fixed_bytes::<ED25519_SIG_LEN>(r.take_required(5)?)?);
                Self::Recovery {
                    owner_epoch,
                    recovery_epoch,
                    new_pk_recovery,
                    owner_sig,
                    old_recovery_sig,
                }
            }
            other => {
                return Err(DagError::CanonicalCbor(format!(
                    "unknown KeyRotationProof kind {other}"
                )));
            }
        };
        r.finish()?;
        Ok(out)
    }
}

/// Complete Genesis-anchored zero-CBOR cryptographic proof bundle returned by
/// [`crate::state::AuthorityState::acme_grant_proof_bundle`] for `hogman-registry`
/// to relay to `ns1` (`challenge-dns`).
///
/// `ns1` verifies `group_id == BLAKE3("hogman-v2-group-id" || genesis_pk_owner || genesis_pk_recovery)`,
/// replays every ordered [`KeyRotationProof`] step from Genesis `(1, 1)` to `(owner_epoch, recovery_epoch)`,
/// enforces `expires_at_unix > now_unix`, and verifies the delegation (if `issuer_pubkey != pk_owner`)
/// and grant signatures with zero CBOR parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeGrantProofBundle {
    /// Active `owner_epoch` in which the grant (and any Sub-Pen delegation) was signed.
    pub owner_epoch: u64,
    /// Active `recovery_epoch` reached after replaying `key_rotations`.
    pub recovery_epoch: u64,
    /// Genesis `pk_owner` (`owner_epoch = 1`) committed inside deterministic `group_id`.
    pub genesis_pk_owner: Ed25519PublicKey,
    /// Genesis `pk_recovery` (`recovery_epoch = 1`) committed inside deterministic `group_id`.
    pub genesis_pk_recovery: Ed25519PublicKey,
    /// Active `pk_owner` for `owner_epoch`.
    pub pk_owner: Ed25519PublicKey,
    /// Active `pk_recovery` for `recovery_epoch`.
    pub pk_recovery: Ed25519PublicKey,
    /// Public key that signed `grant_sig` (`pk_owner` or an active `SubPenAdmin`).
    pub issuer_pubkey: Ed25519PublicKey,
    /// Mandatory positive Unix timestamp (seconds) after which this grant expires.
    pub expires_at_unix: i64,
    /// Strict Ed25519 signature by `issuer_pubkey` over the Root or Sub-Pen grant payload.
    pub grant_sig: Ed25519Signature,
    /// Opaque Sub-Pen identifier when this grant has `CertGrantScope::SubPen`.
    pub subpen_id: Option<SubPenId>,
    /// Strict Ed25519 signature by `pk_owner` over the Sub-Pen Admin delegation payload
    /// when `issuer_pubkey != pk_owner` (i.e. issued by a delegated `SubPenAdmin`).
    pub delegation_sig: Option<Ed25519Signature>,
    /// Complete ordered chain of `RotateOwner` and `RotateRecoveryKey` proofs from Genesis
    /// `(owner_epoch = 1, recovery_epoch = 1)` to `(owner_epoch, recovery_epoch)`.
    pub key_rotations: Vec<KeyRotationProof>,
}

impl AcmeGrantProofBundle {
    /// End-to-end zero-CBOR verification of this proof bundle anchored to `group_id`
    /// (`BLAKE3("hogman-v2-group-id" || genesis_pk_owner || genesis_pk_recovery) == group_id`),
    /// matching Go `challenge-dns` verification rules byte-for-byte.
    ///
    /// Pass `dns_scope_commit = None` for RootPen grants and `Some(&commit)` for Sub-Pen grants.
    /// When `now_unix` is `Some(now)`, enforces `self.expires_at_unix > now`.
    pub fn verify(
        &self,
        group_id: &GroupId,
        grant_id: &GrantId,
        host_pubkey: &Ed25519PublicKey,
        dns_scope_commit: Option<&DnsScopeCommit>,
        now_unix: Option<i64>,
    ) -> Result<()> {
        self.genesis_pk_owner.validate()?;
        self.genesis_pk_recovery.validate()?;
        self.pk_owner.validate()?;
        self.pk_recovery.validate()?;
        self.issuer_pubkey.validate()?;
        host_pubkey.validate()?;

        if self.genesis_pk_owner == self.genesis_pk_recovery {
            return Err(DagError::Unauthorized(
                "genesis_pk_owner and genesis_pk_recovery must be distinct".to_owned(),
            ));
        }

        let expected_gid =
            GenesisOp::deterministic_group_id(&self.genesis_pk_owner, &self.genesis_pk_recovery);
        if expected_gid != *group_id {
            return Err(DagError::Unauthorized(
                "group_id does not match deterministic BLAKE3(genesis_pk_owner, genesis_pk_recovery)"
                    .to_owned(),
            ));
        }

        if self.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME grant expires_at_unix must be positive".to_owned(),
            ));
        }
        if let Some(now) = now_unix
            && self.expires_at_unix <= now
        {
            return Err(DagError::Unauthorized(format!(
                "ACME grant expired at {} (now {})",
                self.expires_at_unix, now
            )));
        }

        // Replay ordered key rotations strictly from Genesis (owner_epoch=1, recovery_epoch=1).
        let mut cur_owner = self.genesis_pk_owner;
        let mut cur_recovery = self.genesis_pk_recovery;
        let mut cur_owner_epoch = 1u64;
        let mut cur_recovery_epoch = 1u64;
        let mut retired_owners = BTreeSet::new();
        let mut retired_recoveries = BTreeSet::new();

        for step in &self.key_rotations {
            match step {
                KeyRotationProof::Owner {
                    owner_epoch,
                    new_pk_owner,
                    recovery_sig,
                } => {
                    let expected_epoch = cur_owner_epoch
                        .checked_add(1)
                        .ok_or_else(|| DagError::InvalidLog("owner_epoch overflow".to_owned()))?;
                    if *owner_epoch != expected_epoch {
                        return Err(DagError::Unauthorized(format!(
                            "KeyRotationProof::Owner owner_epoch must be {expected_epoch}, got {owner_epoch}"
                        )));
                    }
                    new_pk_owner.validate()?;
                    if *new_pk_owner == cur_owner
                        || *new_pk_owner == cur_recovery
                        || retired_owners.contains(new_pk_owner)
                        || retired_recoveries.contains(new_pk_owner)
                    {
                        return Err(DagError::Unauthorized(
                            "KeyRotationProof::Owner new_pk_owner must be fresh and distinct"
                                .to_owned(),
                        ));
                    }
                    verify_acme_owner_rotate(
                        &cur_recovery,
                        group_id,
                        *owner_epoch,
                        new_pk_owner,
                        recovery_sig,
                    )?;
                    retired_owners.insert(cur_owner);
                    cur_owner = *new_pk_owner;
                    cur_owner_epoch = expected_epoch;
                }
                KeyRotationProof::Recovery {
                    owner_epoch,
                    recovery_epoch,
                    new_pk_recovery,
                    owner_sig,
                    old_recovery_sig,
                } => {
                    if *owner_epoch != cur_owner_epoch {
                        return Err(DagError::Unauthorized(format!(
                            "KeyRotationProof::Recovery owner_epoch must match active {cur_owner_epoch}, got {owner_epoch}"
                        )));
                    }
                    let expected_rec_epoch = cur_recovery_epoch.checked_add(1).ok_or_else(|| {
                        DagError::InvalidLog("recovery_epoch overflow".to_owned())
                    })?;
                    if *recovery_epoch != expected_rec_epoch {
                        return Err(DagError::Unauthorized(format!(
                            "KeyRotationProof::Recovery recovery_epoch must be {expected_rec_epoch}, got {recovery_epoch}"
                        )));
                    }
                    new_pk_recovery.validate()?;
                    if *new_pk_recovery == cur_recovery
                        || *new_pk_recovery == cur_owner
                        || retired_recoveries.contains(new_pk_recovery)
                        || retired_owners.contains(new_pk_recovery)
                    {
                        return Err(DagError::Unauthorized(
                            "KeyRotationProof::Recovery new_pk_recovery must be fresh and distinct"
                                .to_owned(),
                        ));
                    }
                    verify_acme_recovery_rotate(
                        &cur_owner,
                        &cur_recovery,
                        group_id,
                        *owner_epoch,
                        *recovery_epoch,
                        new_pk_recovery,
                        owner_sig,
                        old_recovery_sig,
                    )?;
                    retired_recoveries.insert(cur_recovery);
                    cur_recovery = *new_pk_recovery;
                    cur_recovery_epoch = expected_rec_epoch;
                }
            }
        }

        if cur_owner_epoch != self.owner_epoch
            || cur_recovery_epoch != self.recovery_epoch
            || cur_owner != self.pk_owner
            || cur_recovery != self.pk_recovery
        {
            return Err(DagError::Unauthorized(
                "AcmeGrantProofBundle active keys/epochs do not match verified rotation chain"
                    .to_owned(),
            ));
        }

        match dns_scope_commit {
            None => {
                if self.subpen_id.is_some() || self.delegation_sig.is_some() {
                    return Err(DagError::Unauthorized(
                        "RootPen proof bundle must not include subpen_id or delegation_sig"
                            .to_owned(),
                    ));
                }
                if self.issuer_pubkey != cur_owner {
                    return Err(DagError::Unauthorized(
                        "RootPen grant issuer_pubkey must equal active pk_owner".to_owned(),
                    ));
                }
                verify_acme_root_grant(
                    &cur_owner,
                    group_id,
                    cur_owner_epoch,
                    grant_id,
                    host_pubkey,
                    self.expires_at_unix,
                    &self.grant_sig,
                )
            }
            Some(commit) => {
                let subpen_id = self.subpen_id.ok_or_else(|| {
                    DagError::Unauthorized(
                        "SubPen proof bundle must include subpen_id".to_owned(),
                    )
                })?;
                if self.issuer_pubkey == cur_owner {
                    if self.delegation_sig.is_some() {
                        return Err(DagError::Unauthorized(
                            "Owner-issued SubPen grant must not include delegation_sig".to_owned(),
                        ));
                    }
                } else {
                    let del_sig = self.delegation_sig.as_ref().ok_or_else(|| {
                        DagError::Unauthorized(
                            "SubPenAdmin-issued grant requires delegation_sig".to_owned(),
                        )
                    })?;
                    verify_acme_subpen_delegation(
                        &cur_owner,
                        group_id,
                        cur_owner_epoch,
                        &subpen_id,
                        &self.issuer_pubkey,
                        commit,
                        del_sig,
                    )?;
                }
                verify_acme_subpen_grant(
                    &self.issuer_pubkey,
                    group_id,
                    cur_owner_epoch,
                    grant_id,
                    host_pubkey,
                    commit,
                    self.expires_at_unix,
                    &self.grant_sig,
                )
            }
        }
    }
}

/// Formats the canonical 7-line UTF-8 `\n`-terminated Root ACME grant attestation payload:
/// `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nroot\n{expires_at_unix}\n"`.
pub fn acme_root_grant_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    expires_at_unix: i64,
) -> Vec<u8> {
    format!(
        "{ACME_GRANT_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\nroot\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        grant_id.to_hex(),
        host_pubkey.to_hex(),
        expires_at_unix,
    )
    .into_bytes()
}

/// Formats the canonical 8-line UTF-8 `\n`-terminated Sub-Pen ACME grant attestation payload:
/// `"hogman-v2-acme-grant\n{group_id_hex64}\n{owner_epoch}\n{grant_id_hex32}\n{host_pubkey_hex64}\nsubpen\n{dns_scope_commit_hex64}\n{expires_at_unix}\n"`.
pub fn acme_subpen_grant_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
    expires_at_unix: i64,
) -> Vec<u8> {
    format!(
        "{ACME_GRANT_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\nsubpen\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        grant_id.to_hex(),
        host_pubkey.to_hex(),
        dns_scope_commit.to_hex(),
        expires_at_unix,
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

/// Formats the canonical 6-line UTF-8 `\n`-terminated Recovery key rotation attestation payload:
/// `"hogman-v2-acme-recovery-rotate\n{group_id_hex64}\n{owner_epoch}\n{recovery_epoch}\n{old_pk_recovery_hex64}\n{new_pk_recovery_hex64}\n"`.
pub fn acme_recovery_rotate_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    old_pk_recovery: &Ed25519PublicKey,
    new_pk_recovery: &Ed25519PublicKey,
) -> Vec<u8> {
    format!(
        "{ACME_RECOVERY_ROTATE_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        recovery_epoch,
        old_pk_recovery.to_hex(),
        new_pk_recovery.to_hex(),
    )
    .into_bytes()
}

/// Signs the canonical 7-line Root ACME grant attestation payload with `owner_sk`.
pub fn sign_acme_root_grant(
    owner_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    expires_at_unix: i64,
) -> Ed25519Signature {
    let payload = acme_root_grant_payload(
        group_id,
        owner_epoch,
        grant_id,
        host_pubkey,
        expires_at_unix,
    );
    owner_sk.sign(&payload)
}

/// Strictly verifies a 7-line Root ACME grant attestation signature under `owner_pk`
/// (failing closed if `expires_at_unix <= 0`).
pub fn verify_acme_root_grant(
    owner_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    expires_at_unix: i64,
    sig: &Ed25519Signature,
) -> Result<()> {
    if expires_at_unix <= 0 {
        return Err(DagError::Unauthorized(
            "ns1 RootPen ACME grant expires_at_unix must be > 0".to_owned(),
        ));
    }
    let payload = acme_root_grant_payload(
        group_id,
        owner_epoch,
        grant_id,
        host_pubkey,
        expires_at_unix,
    );
    owner_pk.verify_strict(&payload, sig).map_err(|_| {
        DagError::Unauthorized("invalid ns1 RootPen ACME grant attestation signature".to_owned())
    })
}

/// Signs the canonical 8-line Sub-Pen ACME grant attestation payload with `issuer_sk`
/// (either active `pk_owner` or an active delegated `SubPenAdmin`).
pub fn sign_acme_subpen_grant(
    issuer_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
    expires_at_unix: i64,
) -> Ed25519Signature {
    let payload = acme_subpen_grant_payload(
        group_id,
        owner_epoch,
        grant_id,
        host_pubkey,
        dns_scope_commit,
        expires_at_unix,
    );
    issuer_sk.sign(&payload)
}

/// Strictly verifies an 8-line Sub-Pen ACME grant attestation signature under `issuer_pk`
/// (failing closed if `expires_at_unix <= 0`).
#[allow(clippy::too_many_arguments)]
pub fn verify_acme_subpen_grant(
    issuer_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: &DnsScopeCommit,
    expires_at_unix: i64,
    sig: &Ed25519Signature,
) -> Result<()> {
    if expires_at_unix <= 0 {
        return Err(DagError::Unauthorized(
            "ns1 SubPen ACME grant expires_at_unix must be > 0".to_owned(),
        ));
    }
    let payload = acme_subpen_grant_payload(
        group_id,
        owner_epoch,
        grant_id,
        host_pubkey,
        dns_scope_commit,
        expires_at_unix,
    );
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

/// Signs the canonical 6-line Recovery key rotation attestation payload with BOTH
/// active `owner_sk` (`pk_owner`) and `old_recovery_sk` (`old_pk_recovery`),
/// returning `(ns1_recovery_rotate_owner_sig, ns1_recovery_rotate_old_sig)`.
pub fn sign_acme_recovery_rotate(
    owner_sk: &Ed25519SecretKey,
    old_recovery_sk: &Ed25519SecretKey,
    group_id: &GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    new_pk_recovery: &Ed25519PublicKey,
) -> (Ed25519Signature, Ed25519Signature) {
    let old_pk_recovery = old_recovery_sk.public_key();
    let payload = acme_recovery_rotate_payload(
        group_id,
        owner_epoch,
        recovery_epoch,
        &old_pk_recovery,
        new_pk_recovery,
    );
    (owner_sk.sign(&payload), old_recovery_sk.sign(&payload))
}

/// Strictly verifies BOTH signatures (`owner_sig` under `owner_pk` AND `old_recovery_sig`
/// under `old_recovery_pk`) over the canonical 6-line Recovery key rotation attestation payload.
#[allow(clippy::too_many_arguments)]
pub fn verify_acme_recovery_rotate(
    owner_pk: &Ed25519PublicKey,
    old_recovery_pk: &Ed25519PublicKey,
    group_id: &GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    new_pk_recovery: &Ed25519PublicKey,
    owner_sig: &Ed25519Signature,
    old_recovery_sig: &Ed25519Signature,
) -> Result<()> {
    if owner_pk == old_recovery_pk {
        return Err(DagError::Unauthorized(
            "ns1 RotateRecoveryKey owner_pk and old_recovery_pk must be distinct".to_owned(),
        ));
    }
    let payload = acme_recovery_rotate_payload(
        group_id,
        owner_epoch,
        recovery_epoch,
        old_recovery_pk,
        new_pk_recovery,
    );
    owner_pk.verify_strict(&payload, owner_sig).map_err(|_| {
        DagError::Unauthorized(
            "invalid ns1 RotateRecoveryKey owner attestation signature".to_owned(),
        )
    })?;
    old_recovery_pk
        .verify_strict(&payload, old_recovery_sig)
        .map_err(|_| {
            DagError::Unauthorized(
                "invalid ns1 RotateRecoveryKey old-recovery attestation signature".to_owned(),
            )
        })?;
    Ok(())
}
