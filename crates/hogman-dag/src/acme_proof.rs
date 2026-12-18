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
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    cbor_u64, expect_bytes, expect_fixed_bytes, expect_i64, expect_text, expect_u16, expect_u64,
};
use crate::crypto::{
    DnsScopeCommit, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, GrantId, GroupId,
    SigAlg, SubPenId,
};
use crate::log::GenesisOp;
use crate::names::validate_pen_slug;
use crate::{DagError, ED25519_PK_LEN, ED25519_SIG_LEN, GROUP_ID_LEN, Result};

/// Domain line (line 1) for Root and Sub-Pen ACME grant attestations.
pub const ACME_GRANT_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-grant";

/// Domain line (line 1) for Owner -> SubPenAdmin delegation attestations.
pub const ACME_SUBPEN_DELEGATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-subpen-delegate";

/// Domain line (line 1) for Recovery -> Owner rotation attestations.
pub const ACME_OWNER_ROTATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-owner-rotate";

/// Domain line (line 1) for dual-signed Owner + old-Recovery -> new-Recovery rotation attestations.
pub const ACME_RECOVERY_ROTATE_ATTESTATION_DOMAIN: &str = "hogman-v2-acme-recovery-rotate";

/// Domain line (line 1) for recovery-signed freshness attestations (`M1`).
pub const FRESHNESS_ATTESTATION_DOMAIN: &str = "hogman-v2-freshness-attestation/v1";

/// Maximum permitted forward clock skew (seconds) on a [`FreshnessAttestation`] (`120 s`).
pub const FRESHNESS_MAX_FUTURE_SKEW_SECS: i64 = 120;

/// Maximum permitted TTL (seconds) for a [`FreshnessAttestation`] (`90 days`).
pub const FRESHNESS_MAX_TTL_SECS: i64 = 90 * 86_400;

/// Domain line (line 1) for owner-signed `pen_slug` ACME bindings (`R3-ops-2`).
pub const ACME_PEN_SLUG_BINDING_DOMAIN: &str = "hogman-v2-acme-pen-slug/v1";

/// Current wire version of [`SignupAdmissionVoucher`].
pub const ADMISSION_VOUCHER_VERSION: &str = "v1";

/// Ed25519-signed V2 signup admission voucher minted by `deploy/signup` and verified
/// identically by `hogman-registry` (`POST /v2/pens`) and `ns1` (`challenge-dns`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupAdmissionVoucher {
    pub version: String,
    pub group_id: String,
    pub pen_slug: String,
    pub tier: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: String,
    pub signature_hex: String,
}

impl std::fmt::Debug for SignupAdmissionVoucher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignupAdmissionVoucher")
            .field("version", &self.version)
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("tier", &self.tier)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("nonce", &"<redacted>")
            .field("signature_hex", &"<redacted>")
            .finish()
    }
}

impl SignupAdmissionVoucher {
    /// Performs strict fail-closed structural validation matching `hogman-registry` and
    /// `challenge-dns` wire rules (without checking wall-clock expiry, so already-bound
    /// pens continue restarting and renewing after the initial voucher TTL lapses).
    pub fn validate(&self) -> Result<()> {
        fn has_crlf(s: &str) -> bool {
            s.bytes().any(|b| b == b'\r' || b == b'\n')
        }
        fn is_lower_hex(s: &str) -> bool {
            s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }

        if has_crlf(&self.version)
            || has_crlf(&self.group_id)
            || has_crlf(&self.pen_slug)
            || has_crlf(&self.tier)
            || has_crlf(&self.nonce)
            || has_crlf(&self.signature_hex)
        {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: CR/LF control characters are not allowed".to_owned(),
            ));
        }
        if self.version != ADMISSION_VOUCHER_VERSION {
            return Err(DagError::Unauthorized(format!(
                "invalid admission voucher: unsupported version {:?} (expected {:?})",
                self.version, ADMISSION_VOUCHER_VERSION
            )));
        }
        if self.group_id.len() != GROUP_ID_LEN * 2 || !is_lower_hex(&self.group_id) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: group_id must be 64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        let _ = GroupId::from_hex(&self.group_id)?;
        validate_pen_slug(&self.pen_slug)?;
        if !matches!(self.tier.as_str(), "free" | "paid" | "work") {
            return Err(DagError::Unauthorized(format!(
                "invalid admission voucher: unsupported tier {:?} (expected free, paid, or work)",
                self.tier
            )));
        }
        if !(32..=64).contains(&self.nonce.len()) || !is_lower_hex(&self.nonce) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: nonce must be 32..=64 lowercase hex characters"
                    .to_owned(),
            ));
        }
        if self.signature_hex.len() != ED25519_SIG_LEN * 2 || !is_lower_hex(&self.signature_hex) {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: signature_hex must be 128 lowercase hex characters"
                    .to_owned(),
            ));
        }
        if self.issued_at <= 0 || self.expires_at <= self.issued_at {
            return Err(DagError::Unauthorized(
                "invalid admission voucher: timestamps must satisfy issued_at > 0 and expires_at > issued_at"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Recovery-signed zero-CBOR freshness attestation proving the minimum `owner_epoch`
/// and canonical head `(head_seq, head_hash)` at `issued_at_unix` until `expires_at_unix` (`M1`).
///
/// Defeats retired-owner truncated rotation chains and same-epoch rollback attacks in
/// `ns1` (`challenge-dns`), `hogman-hostd`, and `hogman-mobile` without any CBOR parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessAttestation {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub recovery_epoch: u64,
    pub head_seq: u64,
    #[serde(
        serialize_with = "crate::crypto::serialize_fixed_bytes",
        deserialize_with = "crate::crypto::deserialize_fixed_bytes"
    )]
    pub head_hash: [u8; 32],
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub sig_alg: SigAlg,
    #[serde(
        serialize_with = "crate::crypto::serialize_hex_bytes",
        deserialize_with = "crate::crypto::deserialize_hex_bytes"
    )]
    pub signature: Vec<u8>,
}

impl CanonicalCbor for FreshnessAttestation {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_u64(self.recovery_epoch))
            .insert(3, cbor_u64(self.head_seq))
            .insert(4, cbor_bytes(self.head_hash.as_slice()))
            .insert(5, cbor_i64(self.issued_at_unix))
            .insert(6, cbor_i64(self.expires_at_unix))
            .insert(7, cbor_u16(self.sig_alg.as_u16()))
            .insert(8, cbor_bytes(self.signature.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let recovery_epoch = expect_u64(r.take_required(2)?)?;
        let head_seq = expect_u64(r.take_required(3)?)?;
        let head_hash = expect_fixed_bytes::<32>(r.take_required(4)?)?;
        let issued_at_unix = expect_i64(r.take_required(5)?)?;
        let expires_at_unix = expect_i64(r.take_required(6)?)?;
        let sig_alg = SigAlg::from_u16(expect_u16(r.take_required(7)?)?)?;
        let signature = expect_bytes(r.take_required(8)?)?.to_vec();
        r.finish()?;
        Ok(Self {
            group_id,
            owner_epoch,
            recovery_epoch,
            head_seq,
            head_hash,
            issued_at_unix,
            expires_at_unix,
            sig_alg,
            signature,
        })
    }
}

/// Owner-signed zero-CBOR binding tying `(group_id, owner_epoch)` to a validated `pen_slug`
/// for `ns1` (`challenge-dns`) while keeping Layer-0 100% blind to `pen_slug` (`R3-ops-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenSlugBinding {
    pub group_id: GroupId,
    pub owner_epoch: u64,
    pub pen_slug: String,
    pub sig_alg: SigAlg,
    #[serde(
        serialize_with = "crate::crypto::serialize_hex_bytes",
        deserialize_with = "crate::crypto::deserialize_hex_bytes"
    )]
    pub signature: Vec<u8>,
}

impl CanonicalCbor for PenSlugBinding {
    fn to_cbor_value(&self) -> Result<Value> {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.group_id.as_bytes().as_slice()))
            .insert(1, cbor_u64(self.owner_epoch))
            .insert(2, cbor_text(&self.pen_slug))
            .insert(3, cbor_u16(self.sig_alg.as_u16()))
            .insert(4, cbor_bytes(self.signature.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let group_id = GroupId(expect_fixed_bytes::<GROUP_ID_LEN>(r.take_required(0)?)?);
        let owner_epoch = expect_u64(r.take_required(1)?)?;
        let pen_slug = expect_text(r.take_required(2)?)?.to_owned();
        let sig_alg = SigAlg::from_u16(expect_u16(r.take_required(3)?)?)?;
        let signature = expect_bytes(r.take_required(4)?)?.to_vec();
        r.finish()?;
        Ok(Self {
            group_id,
            owner_epoch,
            pen_slug,
            sig_alg,
            signature,
        })
    }
}

/// Verified active `(owner_epoch, recovery_epoch, pk_owner, pk_recovery)` produced by
/// replaying an ordered [`KeyRotationProof`] chain from Genesis `(1, 1)`, plus every
/// historical `owner_epoch -> pk_owner` mapping along the verified chain.
struct VerifiedKeyChain {
    owner_epoch: u64,
    recovery_epoch: u64,
    pk_owner: Ed25519PublicKey,
    pk_recovery: Ed25519PublicKey,
    owner_keys_by_epoch: std::collections::BTreeMap<u64, Ed25519PublicKey>,
}

/// Result of verifying a [`PenSlugBinding`] against a pen's Genesis-anchored key rotation chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenSlugBindingStatus {
    /// Valid owner signature matching the current active `owner_epoch`.
    Active,
    /// Valid owner signature from a superseded historical `owner_epoch < active_owner_epoch`.
    Stale {
        binding_owner_epoch: u64,
        active_owner_epoch: u64,
    },
}

fn replay_key_rotations(
    group_id: &GroupId,
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
) -> Result<VerifiedKeyChain> {
    genesis_pk_owner.validate()?;
    genesis_pk_recovery.validate()?;
    if genesis_pk_owner == genesis_pk_recovery {
        return Err(DagError::Unauthorized(
            "genesis_pk_owner and genesis_pk_recovery must be distinct".to_owned(),
        ));
    }

    let expected_gid = GenesisOp::deterministic_group_id(genesis_pk_owner, genesis_pk_recovery);
    if expected_gid != *group_id {
        return Err(DagError::Unauthorized(
            "group_id does not match deterministic BLAKE3(genesis_pk_owner, genesis_pk_recovery)"
                .to_owned(),
        ));
    }

    let mut cur_owner = *genesis_pk_owner;
    let mut cur_recovery = *genesis_pk_recovery;
    let mut cur_owner_epoch = 1u64;
    let mut cur_recovery_epoch = 1u64;
    let mut retired_owners = BTreeSet::new();
    let mut retired_recoveries = BTreeSet::new();
    let mut owner_keys_by_epoch = std::collections::BTreeMap::new();
    owner_keys_by_epoch.insert(1, cur_owner);

    for step in key_rotations {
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
                owner_keys_by_epoch.insert(cur_owner_epoch, cur_owner);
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
                let expected_rec_epoch = cur_recovery_epoch
                    .checked_add(1)
                    .ok_or_else(|| DagError::InvalidLog("recovery_epoch overflow".to_owned()))?;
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

    Ok(VerifiedKeyChain {
        owner_epoch: cur_owner_epoch,
        recovery_epoch: cur_recovery_epoch,
        pk_owner: cur_owner,
        pk_recovery: cur_recovery,
        owner_keys_by_epoch,
    })
}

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
    /// Mandatory recovery-signed freshness attestation (`M1`) proving the active
    /// `(owner_epoch, recovery_epoch)` and defeating retired-owner truncated rotation chains.
    pub freshness_attestation: FreshnessAttestation,
}

impl AcmeGrantProofBundle {
    /// Unpinned end-to-end zero-CBOR verification of this proof bundle anchored to `group_id`
    /// (`BLAKE3("hogman-v2-group-id" || genesis_pk_owner || genesis_pk_recovery) == group_id`),
    /// with **NO cross-call rollback protection** (`min_att_owner_epoch = 1`,
    /// `min_att_recovery_epoch = 1`).
    ///
    /// Pass `dns_scope_commit = None` for RootPen grants and `Some(&commit)` for Sub-Pen grants.
    /// Requires `now_unix = Some(now)` and enforces:
    /// - Grant expiry: `self.expires_at_unix > now`
    /// - Contiguous `key_rotations` replay from Genesis `(1, 1)` to `(owner_epoch, recovery_epoch)`
    /// - Mandatory recovery-signed embedded [`FreshnessAttestation`] with strict
    ///   `(owner_epoch, recovery_epoch)` equality, structural TTL bounds (`0 < TTL <= 90d`),
    ///   and strict Ed25519 verification under active `pk_recovery` — without failing on
    ///   `now >= attestation.expires_at_unix` so Day-91+ steady-state ACME renewals keep working
    ///   without rotating or bringing the offline 24-word recovery phrase online (`R2-C2`).
    ///
    /// **WARNING:** Because this method does not enforce persisted high-water marks, production
    /// verifiers (`ns1`, `hostd`, `hogman-cli`, `hogman-mobile`) MUST use [`Self::verify_pinned`]
    /// (with persisted `(max_attestation_owner_epoch, max_attestation_recovery_epoch)`) or
    /// [`Self::verify_with_freshness`] when requiring an unexpired short-lived attestation.
    pub fn verify_unpinned_no_rollback_protection(
        &self,
        group_id: &GroupId,
        grant_id: &GrantId,
        host_pubkey: &Ed25519PublicKey,
        dns_scope_commit: Option<&DnsScopeCommit>,
        now_unix: Option<i64>,
    ) -> Result<()> {
        let now = now_unix.ok_or_else(|| {
            DagError::Unauthorized(
                "AcmeGrantProofBundle verification requires explicit now_unix for grant expiry"
                    .to_owned(),
            )
        })?;
        self.verify_inner(group_id, grant_id, host_pubkey, dns_scope_commit, now, false, 1, 1)
    }

    /// End-to-end zero-CBOR verification for an already-pinned verifier (`ns1`, `hostd`,
    /// `hogman-cli`, `hogman-mobile`): enforces grant expiry (`self.expires_at_unix > now_unix`),
    /// strict `(owner_epoch, recovery_epoch)` equality on the mandatory
    /// [`FreshnessAttestation`], and the verifier's persisted monotonic high-water marks
    /// `(min_att_owner_epoch, min_att_recovery_epoch)` without rejecting Day-91+ steady-state
    /// renewals when no key rotation has occurred.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_pinned(
        &self,
        group_id: &GroupId,
        grant_id: &GrantId,
        host_pubkey: &Ed25519PublicKey,
        dns_scope_commit: Option<&DnsScopeCommit>,
        now_unix: i64,
        min_att_owner_epoch: u64,
        min_att_recovery_epoch: u64,
    ) -> Result<()> {
        self.verify_inner(
            group_id,
            grant_id,
            host_pubkey,
            dns_scope_commit,
            now_unix,
            false,
            min_att_owner_epoch,
            min_att_recovery_epoch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_inner(
        &self,
        group_id: &GroupId,
        grant_id: &GrantId,
        host_pubkey: &Ed25519PublicKey,
        dns_scope_commit: Option<&DnsScopeCommit>,
        now_unix: i64,
        enforce_freshness_expiry: bool,
        min_att_owner_epoch: u64,
        min_att_recovery_epoch: u64,
    ) -> Result<()> {
        self.pk_owner.validate()?;
        self.pk_recovery.validate()?;
        self.issuer_pubkey.validate()?;
        host_pubkey.validate()?;

        if self.expires_at_unix <= 0 {
            return Err(DagError::Unauthorized(
                "ACME grant expires_at_unix must be positive".to_owned(),
            ));
        }
        if self.expires_at_unix <= now_unix {
            return Err(DagError::Unauthorized(format!(
                "ACME grant expired at {} (now {})",
                self.expires_at_unix, now_unix
            )));
        }

        // Replay ordered key rotations strictly from Genesis (owner_epoch=1, recovery_epoch=1).
        let chain = replay_key_rotations(
            group_id,
            &self.genesis_pk_owner,
            &self.genesis_pk_recovery,
            &self.key_rotations,
        )?;
        let cur_owner_epoch = chain.owner_epoch;
        let cur_recovery_epoch = chain.recovery_epoch;
        let cur_owner = chain.pk_owner;
        let cur_recovery = chain.pk_recovery;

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

        if self.freshness_attestation.group_id != *group_id {
            return Err(DagError::Unauthorized(
                "AcmeGrantProofBundle freshness_attestation group_id mismatch".to_owned(),
            ));
        }
        if enforce_freshness_expiry {
            verify_freshness_attestation_with_ttl(
                &self.genesis_pk_owner,
                &self.genesis_pk_recovery,
                &self.key_rotations,
                &self.freshness_attestation,
                now_unix,
            )?;
        } else {
            verify_freshness_attestation_pinned(
                &self.genesis_pk_owner,
                &self.genesis_pk_recovery,
                &self.key_rotations,
                &self.freshness_attestation,
                now_unix,
                min_att_owner_epoch,
                min_att_recovery_epoch,
            )?;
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

    /// Strictly verifies this proof bundle AND enforces `now_unix < freshness_attestation.expires_at_unix`
    /// and future clock skew bounds for explicit short-lived freshness attestations.
    pub fn verify_with_freshness(
        &self,
        group_id: &GroupId,
        grant_id: &GrantId,
        host_pubkey: &Ed25519PublicKey,
        dns_scope_commit: Option<&DnsScopeCommit>,
        now_unix: i64,
    ) -> Result<()> {
        self.verify_inner(
            group_id,
            grant_id,
            host_pubkey,
            dns_scope_commit,
            now_unix,
            true,
            1,
            1,
        )
    }
}

/// Strictly verifies an [`AcmeGrantProofBundle`] requiring an attached, valid
/// recovery-signed [`FreshnessAttestation`] at `now_unix` (`M1`).
pub fn verify_acme_grant_proof_bundle_with_freshness(
    bundle: &AcmeGrantProofBundle,
    group_id: &GroupId,
    grant_id: &GrantId,
    host_pubkey: &Ed25519PublicKey,
    dns_scope_commit: Option<&DnsScopeCommit>,
    now_unix: i64,
) -> Result<()> {
    bundle.verify_with_freshness(group_id, grant_id, host_pubkey, dns_scope_commit, now_unix)
}

/// Formats the canonical 8-line UTF-8 `\n`-terminated freshness attestation payload (`M1`):
/// `"hogman-v2-freshness-attestation/v1\n{group_id_hex64}\n{owner_epoch}\n{recovery_epoch}\n{head_seq}\n{head_hash_hex64}\n{issued_at_unix}\n{expires_at_unix}\n"`.
pub fn freshness_attestation_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    head_seq: u64,
    head_hash: &[u8; 32],
    issued_at_unix: i64,
    expires_at_unix: i64,
) -> Vec<u8> {
    format!(
        "{FRESHNESS_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        recovery_epoch,
        head_seq,
        hex::encode(head_hash),
        issued_at_unix,
        expires_at_unix,
    )
    .into_bytes()
}

fn validate_freshness_shape(
    owner_epoch: u64,
    recovery_epoch: u64,
    head_seq: u64,
    head_hash: &[u8; 32],
) -> Result<()> {
    if owner_epoch < 1 || recovery_epoch < 1 {
        return Err(DagError::InvalidLog(
            "freshness attestation owner_epoch and recovery_epoch must be >= 1".to_owned(),
        ));
    }
    if head_seq == 0 {
        if owner_epoch != 1 || recovery_epoch != 1 || *head_hash != [0u8; 32] {
            return Err(DagError::InvalidLog(
                "freshness attestation with head_seq = 0 is valid only for Genesis (owner_epoch=1, recovery_epoch=1, head_hash=0)"
                    .to_owned(),
            ));
        }
    } else if *head_hash == [0u8; 32] {
        return Err(DagError::InvalidLog(
            "freshness attestation head_hash must be non-zero when head_seq >= 1".to_owned(),
        ));
    }
    Ok(())
}

fn validate_freshness_structural(issued_at_unix: i64, expires_at_unix: i64) -> Result<()> {
    if issued_at_unix <= 0 {
        return Err(DagError::Unauthorized(
            "freshness attestation issued_at_unix must be positive".to_owned(),
        ));
    }
    if expires_at_unix <= issued_at_unix {
        return Err(DagError::Unauthorized(
            "freshness attestation expires_at_unix must be > issued_at_unix".to_owned(),
        ));
    }
    let ttl = i128::from(expires_at_unix) - i128::from(issued_at_unix);
    if ttl > i128::from(FRESHNESS_MAX_TTL_SECS) {
        return Err(DagError::Unauthorized(format!(
            "freshness attestation TTL {ttl}s exceeds maximum {FRESHNESS_MAX_TTL_SECS}s (90d)"
        )));
    }
    Ok(())
}

fn validate_freshness_window(
    issued_at_unix: i64,
    expires_at_unix: i64,
    now_unix: i64,
    enforce_expiry: bool,
) -> Result<()> {
    validate_freshness_structural(issued_at_unix, expires_at_unix)?;
    if i128::from(issued_at_unix)
        > i128::from(now_unix) + i128::from(FRESHNESS_MAX_FUTURE_SKEW_SECS)
    {
        return Err(DagError::Unauthorized(format!(
            "freshness attestation issued_at_unix {issued_at_unix} exceeds now_unix {now_unix} + {FRESHNESS_MAX_FUTURE_SKEW_SECS}s skew"
        )));
    }
    if enforce_expiry && now_unix >= expires_at_unix {
        return Err(DagError::Unauthorized(format!(
            "freshness attestation expired at {expires_at_unix} (now {now_unix})"
        )));
    }
    Ok(())
}

/// Signs a recovery-backed [`FreshnessAttestation`] using active `recovery_sk` (Ed25519) (`M1`).
///
/// Supports both Genesis-embedded attestations (`owner_epoch = 1, recovery_epoch = 1,
/// head_seq = 0, head_hash = [0u8; 32]`) and rotation/head-anchored attestations
/// (`head_seq >= 1, head_hash != [0u8; 32]`).
#[allow(clippy::too_many_arguments)]
pub fn sign_freshness_attestation(
    recovery_sk: &Ed25519SecretKey,
    group_id: GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    head_seq: u64,
    head_hash: [u8; 32],
    issued_at_unix: i64,
    expires_at_unix: i64,
) -> Result<FreshnessAttestation> {
    validate_freshness_shape(owner_epoch, recovery_epoch, head_seq, &head_hash)?;
    if issued_at_unix <= 0 {
        return Err(DagError::Unauthorized(
            "freshness attestation issued_at_unix must be positive".to_owned(),
        ));
    }
    if expires_at_unix <= issued_at_unix {
        return Err(DagError::Unauthorized(
            "freshness attestation expires_at_unix must be > issued_at_unix".to_owned(),
        ));
    }
    let ttl = i128::from(expires_at_unix) - i128::from(issued_at_unix);
    if ttl > i128::from(FRESHNESS_MAX_TTL_SECS) {
        return Err(DagError::Unauthorized(format!(
            "freshness attestation TTL {ttl}s exceeds maximum {FRESHNESS_MAX_TTL_SECS}s (90d)"
        )));
    }
    let payload = freshness_attestation_payload(
        &group_id,
        owner_epoch,
        recovery_epoch,
        head_seq,
        &head_hash,
        issued_at_unix,
        expires_at_unix,
    );
    let sig = recovery_sk.sign(&payload);
    Ok(FreshnessAttestation {
        group_id,
        owner_epoch,
        recovery_epoch,
        head_seq,
        head_hash,
        issued_at_unix,
        expires_at_unix,
        sig_alg: SigAlg::Ed25519,
        signature: sig.as_bytes().to_vec(),
    })
}

/// Mints a Genesis-embedded 90-day [`FreshnessAttestation`] (`owner_epoch = 1`,
/// `recovery_epoch = 1`, `head_seq = 0`, `head_hash = [0u8; 32]`) signed by `recovery_sk`.
pub fn sign_genesis_freshness_attestation(
    recovery_sk: &Ed25519SecretKey,
    group_id: GroupId,
    issued_at_unix: i64,
) -> Result<FreshnessAttestation> {
    let expires_at_unix = issued_at_unix
        .checked_add(FRESHNESS_MAX_TTL_SECS)
        .ok_or_else(|| DagError::InvalidLog("freshness attestation expires_at_unix overflow".to_owned()))?;
    sign_freshness_attestation(
        recovery_sk,
        group_id,
        1,
        1,
        0,
        [0u8; 32],
        issued_at_unix,
        expires_at_unix,
    )
}

/// Mints a 90-day epoch/parent-anchored [`FreshnessAttestation`] (used for `RotateOwner`,
/// `RotateRecoveryKey`, and head-anchored attestations) signed by `recovery_sk`.
pub fn sign_epoch_freshness_attestation(
    recovery_sk: &Ed25519SecretKey,
    group_id: GroupId,
    owner_epoch: u64,
    recovery_epoch: u64,
    head_seq: u64,
    head_hash: [u8; 32],
    issued_at_unix: i64,
) -> Result<FreshnessAttestation> {
    let expires_at_unix = issued_at_unix
        .checked_add(FRESHNESS_MAX_TTL_SECS)
        .ok_or_else(|| DagError::InvalidLog("freshness attestation expires_at_unix overflow".to_owned()))?;
    sign_freshness_attestation(
        recovery_sk,
        group_id,
        owner_epoch,
        recovery_epoch,
        head_seq,
        head_hash,
        issued_at_unix,
        expires_at_unix,
    )
}

/// Internal verifier for spine-embedded [`FreshnessAttestation`]s inside `Genesis`,
/// `RotateOwner`, and `RotateRecoveryKey` log entries.
///
/// Enforces exact `(group_id, owner_epoch, recovery_epoch, head_seq, head_hash)` equality,
/// structural bounds (`issued_at_unix > 0`, `expires_at_unix > issued_at_unix`, `TTL <= 90d`),
/// and strict Ed25519 verification under `expected_pk_recovery`. Intentionally skips wall-clock
/// expiry and future clock-skew checks (`issued_at > now + 120s`) so historical Layer-0 logs
/// remain deterministically replayable past Day 90 and devices with a slow clock can always
/// apply fresh rotations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_embedded_freshness_attestation(
    expected_pk_recovery: &Ed25519PublicKey,
    expected_group_id: &GroupId,
    expected_owner_epoch: u64,
    expected_recovery_epoch: u64,
    expected_head_seq: u64,
    expected_head_hash: &[u8; 32],
    attestation: &FreshnessAttestation,
) -> Result<()> {
    if attestation.sig_alg != SigAlg::Ed25519 {
        return Err(DagError::Crypto(format!(
            "unsupported freshness attestation sig_alg {:?}",
            attestation.sig_alg
        )));
    }
    if attestation.group_id != *expected_group_id {
        return Err(DagError::Unauthorized(
            "embedded freshness attestation group_id mismatch".to_owned(),
        ));
    }
    if attestation.owner_epoch != expected_owner_epoch {
        return Err(DagError::RollbackRejected(format!(
            "embedded freshness attestation owner_epoch {} does not equal expected owner_epoch {}",
            attestation.owner_epoch, expected_owner_epoch
        )));
    }
    if attestation.recovery_epoch != expected_recovery_epoch {
        return Err(DagError::RollbackRejected(format!(
            "embedded freshness attestation recovery_epoch {} does not equal expected recovery_epoch {}",
            attestation.recovery_epoch, expected_recovery_epoch
        )));
    }
    if attestation.head_seq != expected_head_seq || attestation.head_hash != *expected_head_hash {
        return Err(DagError::InvalidLog(format!(
            "embedded freshness attestation (head_seq={}, head_hash) does not match expected parent seq {expected_head_seq}",
            attestation.head_seq
        )));
    }
    validate_freshness_shape(
        attestation.owner_epoch,
        attestation.recovery_epoch,
        attestation.head_seq,
        &attestation.head_hash,
    )?;
    validate_freshness_structural(attestation.issued_at_unix, attestation.expires_at_unix)?;
    let sig = Ed25519Signature::from_slice(&attestation.signature)?;
    let payload = freshness_attestation_payload(
        &attestation.group_id,
        attestation.owner_epoch,
        attestation.recovery_epoch,
        attestation.head_seq,
        &attestation.head_hash,
        attestation.issued_at_unix,
        attestation.expires_at_unix,
    );
    expected_pk_recovery
        .verify_strict(&payload, &sig)
        .map_err(|_| {
            DagError::Unauthorized("invalid embedded recovery freshness attestation signature".to_owned())
        })
}

fn verify_freshness_attestation_core(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    attestation: &FreshnessAttestation,
) -> Result<()> {
    if attestation.sig_alg != SigAlg::Ed25519 {
        return Err(DagError::Crypto(format!(
            "unsupported freshness attestation sig_alg {:?}",
            attestation.sig_alg
        )));
    }
    validate_freshness_shape(
        attestation.owner_epoch,
        attestation.recovery_epoch,
        attestation.head_seq,
        &attestation.head_hash,
    )?;

    let chain = replay_key_rotations(
        &attestation.group_id,
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
    )?;

    if chain.recovery_epoch != attestation.recovery_epoch {
        return Err(DagError::RollbackRejected(format!(
            "freshness attestation recovery_epoch {} does not match active recovery_epoch {}",
            attestation.recovery_epoch, chain.recovery_epoch
        )));
    }
    if chain.owner_epoch != attestation.owner_epoch {
        return Err(DagError::RollbackRejected(format!(
            "freshness attestation owner_epoch {} does not match active owner_epoch {} (truncated chain or old-epoch attestation replay rejected)",
            attestation.owner_epoch, chain.owner_epoch
        )));
    }

    let sig = Ed25519Signature::from_slice(&attestation.signature)?;
    let payload = freshness_attestation_payload(
        &attestation.group_id,
        attestation.owner_epoch,
        attestation.recovery_epoch,
        attestation.head_seq,
        &attestation.head_hash,
        attestation.issued_at_unix,
        attestation.expires_at_unix,
    );
    chain.pk_recovery.verify_strict(&payload, &sig).map_err(|_| {
        DagError::Unauthorized("invalid recovery freshness attestation signature".to_owned())
    })
}

/// Strictly verifies a recovery-signed [`FreshnessAttestation`] anchored to
/// `(genesis_pk_owner, genesis_pk_recovery)` and contiguous `key_rotations` at `now_unix`.
///
/// Enforces:
/// - Deterministic `group_id == BLAKE3("hogman-v2-group-id" || genesis_pk_owner || genesis_pk_recovery)`
/// - Contiguous key rotation replay from Genesis `(1, 1)`
/// - Strict epoch equality: `chain.owner_epoch == attestation.owner_epoch` AND
///   `chain.recovery_epoch == attestation.recovery_epoch` (refuses both truncated retired-owner
///   chains AND old-epoch attestation replays!)
/// - Bounded clock window (`issued_at_unix > 0`, `issued_at_unix <= now_unix + 120`,
///   `expires_at_unix > issued_at_unix`, TTL `<= 90d`, and `now_unix < expires_at_unix`
///   whenever `enforce_expiry == true`)
/// - Strict Ed25519 verification under active `pk_recovery` (rejecting weak/small-order keys).
pub fn verify_freshness_attestation_with_expiry(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    attestation: &FreshnessAttestation,
    now_unix: i64,
    enforce_expiry: bool,
) -> Result<()> {
    validate_freshness_window(
        attestation.issued_at_unix,
        attestation.expires_at_unix,
        now_unix,
        enforce_expiry,
    )?;
    verify_freshness_attestation_core(
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
        attestation,
    )
}

/// Strictly verifies an explicit short-lived recovery-signed [`FreshnessAttestation`] at
/// `now_unix`, enforcing BOTH forward clock skew (`issued_at_unix <= now_unix + 120`) and
/// wall-clock TTL expiry (`now_unix < expires_at_unix`).
pub fn verify_freshness_attestation_with_ttl(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    attestation: &FreshnessAttestation,
    now_unix: i64,
) -> Result<()> {
    verify_freshness_attestation_with_expiry(
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
        attestation,
        now_unix,
        true,
    )
}

/// Strictly verifies a recovery-signed [`FreshnessAttestation`] at `now_unix` with TTL expiry
/// enforcement (`now_unix < expires_at_unix`); delegates to [`verify_freshness_attestation_with_ttl`].
pub fn verify_freshness_attestation(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    attestation: &FreshnessAttestation,
    now_unix: i64,
) -> Result<()> {
    verify_freshness_attestation_with_ttl(
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
        attestation,
        now_unix,
    )
}

/// Strictly verifies a recovery-signed [`FreshnessAttestation`] using epoch-bound / pinned
/// verification semantics (`hostd`, `hogman-cli`, `hogman-mobile`, `ns1`):
/// - Enforces strict `(owner_epoch, recovery_epoch)` equality against `key_rotations`,
/// - Enforces persisted monotonic high-water marks
///   `attestation.owner_epoch >= min_att_owner_epoch` and
///   `attestation.recovery_epoch >= min_att_recovery_epoch`,
/// - Enforces valid signature and structural TTL bounds (`issued_at_unix > 0`,
///   `expires_at_unix > issued_at_unix`, `0 < TTL <= 90d`),
/// - Does NOT reject expired steady-state attestations past Day 90 or slow device clocks so
///   offline 24-word recovery phrases are never needed for normal renewals (`R2-C2`).
#[allow(clippy::too_many_arguments)]
pub fn verify_freshness_attestation_pinned(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    attestation: &FreshnessAttestation,
    _now_unix: i64,
    min_att_owner_epoch: u64,
    min_att_recovery_epoch: u64,
) -> Result<()> {
    validate_freshness_structural(attestation.issued_at_unix, attestation.expires_at_unix)?;
    verify_freshness_attestation_core(
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
        attestation,
    )?;
    if attestation.owner_epoch < min_att_owner_epoch {
        return Err(DagError::RollbackRejected(format!(
            "freshness attestation owner_epoch {} is below persisted high-water mark {min_att_owner_epoch}",
            attestation.owner_epoch
        )));
    }
    if attestation.recovery_epoch < min_att_recovery_epoch {
        return Err(DagError::RollbackRejected(format!(
            "freshness attestation recovery_epoch {} is below persisted high-water mark {min_att_recovery_epoch}",
            attestation.recovery_epoch
        )));
    }
    Ok(())
}

/// Formats the canonical 4-line UTF-8 `\n`-terminated owner-signed `pen_slug` binding payload (`R3-ops-2`):
/// `"hogman-v2-acme-pen-slug/v1\n{group_id_hex64}\n{owner_epoch}\n{pen_slug}\n"`.
///
/// Strictly validates `pen_slug` (rejecting CR/LF, whitespace, uppercase, `--`, and invalid chars).
pub fn acme_pen_slug_binding_payload(
    group_id: &GroupId,
    owner_epoch: u64,
    pen_slug: &str,
) -> Result<Vec<u8>> {
    validate_pen_slug(pen_slug)?;
    Ok(format!(
        "{ACME_PEN_SLUG_BINDING_DOMAIN}\n{}\n{}\n{}\n",
        group_id.to_hex(),
        owner_epoch,
        pen_slug,
    )
    .into_bytes())
}

/// Signs an owner-backed [`PenSlugBinding`] using active `owner_sk` (Ed25519) (`R3-ops-2`).
pub fn sign_pen_slug_binding(
    owner_sk: &Ed25519SecretKey,
    group_id: GroupId,
    owner_epoch: u64,
    pen_slug: &str,
) -> Result<PenSlugBinding> {
    if owner_epoch < 1 {
        return Err(DagError::InvalidLog(
            "PenSlugBinding owner_epoch must be >= 1".to_owned(),
        ));
    }
    let payload = acme_pen_slug_binding_payload(&group_id, owner_epoch, pen_slug)?;
    let sig = owner_sk.sign(&payload);
    Ok(PenSlugBinding {
        group_id,
        owner_epoch,
        pen_slug: pen_slug.to_owned(),
        sig_alg: SigAlg::Ed25519,
        signature: sig.as_bytes().to_vec(),
    })
}

/// Verifies an owner-signed [`PenSlugBinding`] anchored to
/// `(genesis_pk_owner, genesis_pk_recovery)` and contiguous `key_rotations`, distinguishing:
/// - `Ok(PenSlugBindingStatus::Active)`: valid signature under the current active `pk_owner`
///   at `chain.owner_epoch`,
/// - `Ok(PenSlugBindingStatus::Stale { .. })`: valid signature under a superseded historical
///   epoch's `pk_owner` (`binding.owner_epoch < chain.owner_epoch`),
/// - `Err(...)`: forged signature, wrong `group_id`, invalid slug, unsupported `sig_alg`,
///   or `binding.owner_epoch > chain.owner_epoch`.
pub fn verify_pen_slug_binding_status(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    binding: &PenSlugBinding,
) -> Result<PenSlugBindingStatus> {
    if binding.sig_alg != SigAlg::Ed25519 {
        return Err(DagError::Crypto(format!(
            "unsupported PenSlugBinding sig_alg {:?}",
            binding.sig_alg
        )));
    }
    if binding.owner_epoch < 1 {
        return Err(DagError::InvalidLog(
            "PenSlugBinding owner_epoch must be >= 1".to_owned(),
        ));
    }
    let payload =
        acme_pen_slug_binding_payload(&binding.group_id, binding.owner_epoch, &binding.pen_slug)?;
    let chain = replay_key_rotations(
        &binding.group_id,
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
    )?;
    if binding.owner_epoch > chain.owner_epoch {
        return Err(DagError::Unauthorized(format!(
            "PenSlugBinding owner_epoch {} exceeds active owner_epoch {}",
            binding.owner_epoch, chain.owner_epoch
        )));
    }
    let Some(expected_owner_pk) = chain.owner_keys_by_epoch.get(&binding.owner_epoch) else {
        return Err(DagError::Unauthorized(format!(
            "PenSlugBinding owner_epoch {} missing from verified key rotation chain",
            binding.owner_epoch
        )));
    };
    let sig = Ed25519Signature::from_slice(&binding.signature)?;
    expected_owner_pk
        .verify_strict(&payload, &sig)
        .map_err(|_| {
            DagError::Unauthorized("invalid owner PenSlugBinding signature".to_owned())
        })?;
    if binding.owner_epoch == chain.owner_epoch {
        Ok(PenSlugBindingStatus::Active)
    } else {
        Ok(PenSlugBindingStatus::Stale {
            binding_owner_epoch: binding.owner_epoch,
            active_owner_epoch: chain.owner_epoch,
        })
    }
}

/// Strictly verifies an owner-signed [`PenSlugBinding`] anchored to
/// `(genesis_pk_owner, genesis_pk_recovery)` and contiguous `key_rotations` (`R3-ops-2`).
///
/// Requires `binding.owner_epoch == active_owner_epoch` so retired owners can never bind
/// new slugs after ownership rotation.
pub fn verify_pen_slug_binding(
    genesis_pk_owner: &Ed25519PublicKey,
    genesis_pk_recovery: &Ed25519PublicKey,
    key_rotations: &[KeyRotationProof],
    binding: &PenSlugBinding,
) -> Result<()> {
    match verify_pen_slug_binding_status(
        genesis_pk_owner,
        genesis_pk_recovery,
        key_rotations,
        binding,
    )? {
        PenSlugBindingStatus::Active => Ok(()),
        PenSlugBindingStatus::Stale {
            binding_owner_epoch,
            active_owner_epoch,
        } => Err(DagError::Unauthorized(format!(
            "PenSlugBinding owner_epoch {binding_owner_epoch} does not match active owner_epoch {active_owner_epoch} (retired owner rejected)"
        ))),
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

#[cfg(test)]
mod voucher_tests {
    use super::*;

    fn valid_voucher() -> SignupAdmissionVoucher {
        SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".to_owned(),
            pen_slug: "myhouse-k7m2".to_owned(),
            tier: "free".to_owned(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            nonce: "abcdef0123456789abcdef0123456789".to_owned(),
            signature_hex: "f7e6b21decee9cd4d2017104b3b2d82b1c6aaa4986c4b5b8b67712b93d3e87dc6dd250fadbf6ed3d2649c4be629210c5646fb2394ef5490a4964adff622e9f08".to_owned(),
        }
    }

    #[test]
    fn signup_admission_voucher_serde_and_structural_validation() {
        let base = valid_voucher();
        base.validate().expect("valid free voucher passes");

        let mut encoded = Vec::new();
        ciborium::into_writer(&base, &mut encoded).unwrap();
        let decoded: SignupAdmissionVoucher = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(decoded, base);

        // paid & work tiers accepted
        for tier in ["paid", "work"] {
            let mut v = base.clone();
            v.tier = tier.to_owned();
            v.pen_slug = "myfarm".to_owned();
            v.validate().expect("paid/work voucher passes");
        }

        // Unknown field rejected via #[serde(deny_unknown_fields)]
        let mut val = ciborium::Value::serialized(&base).unwrap();
        if let ciborium::Value::Map(ref mut entries) = val {
            entries.push((
                ciborium::Value::Text("extra".to_owned()),
                ciborium::Value::Bool(true),
            ));
        }
        assert!(val.deserialized::<SignupAdmissionVoucher>().is_err());

        // Bad version
        let mut v = base.clone();
        v.version = "v2".to_owned();
        assert!(v.validate().is_err());

        // Uppercase or short group_id
        let mut v = base.clone();
        v.group_id = base.group_id.to_ascii_uppercase();
        assert!(v.validate().is_err());
        v.group_id = "ab".repeat(31);
        assert!(v.validate().is_err());

        // Invalid pen_slug (too short, double dash, CR/LF)
        for bad_slug in ["ab", "bad--slug", "myhouse\n", "myhouse\r"] {
            let mut v = base.clone();
            v.pen_slug = bad_slug.to_owned();
            assert!(v.validate().is_err(), "slug {bad_slug:?} must fail");
        }

        // Invalid tier
        let mut v = base.clone();
        v.tier = "enterprise".to_owned();
        assert!(v.validate().is_err());

        // Invalid nonce (too short, too long, uppercase, non-hex)
        for bad_nonce in [
            "a".repeat(31),
            "a".repeat(65),
            "A".repeat(32),
            format!("{}\n", "a".repeat(32)),
        ] {
            let mut v = base.clone();
            v.nonce = bad_nonce;
            assert!(v.validate().is_err());
        }

        // Invalid signature_hex (wrong length, uppercase)
        let mut v = base.clone();
        v.signature_hex = "a".repeat(126);
        assert!(v.validate().is_err());
        v.signature_hex = "A".repeat(128);
        assert!(v.validate().is_err());

        // Invalid timestamps
        let mut v = base.clone();
        v.issued_at = 0;
        assert!(v.validate().is_err());
        let mut v = base.clone();
        v.expires_at = v.issued_at;
        assert!(v.validate().is_err());
        let mut v = base;
        v.expires_at = v.issued_at - 1;
        assert!(v.validate().is_err());
    }

    #[test]
    fn signup_admission_voucher_debug_redacts_nonce_and_signature() {
        let voucher = valid_voucher();
        let rendered = format!("{voucher:?}");
        assert!(rendered.contains(&voucher.version));
        assert!(rendered.contains(&voucher.group_id));
        assert!(rendered.contains(&voucher.pen_slug));
        assert!(rendered.contains(&voucher.tier));
        assert!(rendered.contains(&voucher.issued_at.to_string()));
        assert!(rendered.contains(&voucher.expires_at.to_string()));
        assert!(rendered.contains("<redacted>"));
        assert!(
            !rendered.contains(&voucher.nonce),
            "Debug output MUST NOT leak voucher nonce: {rendered}"
        );
        assert!(
            !rendered.contains(&voucher.signature_hex),
            "Debug output MUST NOT leak voucher signature_hex: {rendered}"
        );
    }
}
