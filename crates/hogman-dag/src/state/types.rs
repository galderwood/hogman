use serde::{Deserialize, Serialize};

use crate::crypto::{Ed25519PublicKey, EntryHash, GrantId, GroupId, SigAlg, WrapAlg};
use crate::log::{CheckpointBlob, SignedLogEntry};
use crate::{DagError, Result};

/// Verifier abstraction separating strict V2.0 cryptographic verification
/// ([`StrictV2Verifier`]) from future algorithm-agility upgrades and tests.
pub trait EntryVerifier {
    /// Verifies signature(s) on `entry` and returns its canonical `EntryHash`.
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash>;

    /// Validates whether `sig_alg` is supported by this verifier.
    fn check_sig_alg_supported(&self, sig_alg: SigAlg) -> Result<()>;

    /// Validates whether `wrap_alg` is supported by this verifier.
    fn check_wrap_alg_supported(&self, wrap_alg: WrapAlg) -> Result<()>;

    /// Returns the current Unix timestamp (seconds) for time-aware verification hooks.
    fn current_unix_secs(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
}

/// Default production V2.0 verifier: strictly enforces Ed25519 `verify_strict`
/// (`SigAlg::Ed25519`) and hybrid `X25519 + ML-KEM-768` (`WrapAlg::X25519MlKem768`),
/// failing closed on any unimplemented algorithm tier.
#[derive(Debug, Default, Clone, Copy)]
pub struct StrictV2Verifier;

impl EntryVerifier for StrictV2Verifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash> {
        entry.verify_signatures_strict()
    }

    fn check_sig_alg_supported(&self, sig_alg: SigAlg) -> Result<()> {
        if !sig_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "signature algorithm {sig_alg:?} is not supported in V2.0"
            )));
        }
        Ok(())
    }

    fn check_wrap_alg_supported(&self, wrap_alg: WrapAlg) -> Result<()> {
        if !wrap_alg.is_implemented_v2_0() {
            return Err(DagError::Crypto(format!(
                "wrap algorithm {wrap_alg:?} is not supported in V2.0"
            )));
        }
        Ok(())
    }
}

/// Active verified Checkpoint tracked by [`super::AuthorityState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCheckpoint {
    pub entry_hash: EntryHash,
    pub blob: CheckpointBlob,
}

/// Outcome of inspecting a conflicting/duplicate Layer-0 log entry at `seq <= head_seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EquivocationOutcome {
    /// Entry matches the canonical chain entry byte-for-byte.
    Identical,
    /// Active-epoch `pk_owner` equivocation detected; the pen is now frozen until `RotateOwner`.
    Frozen { owner_epoch: u64, seq: u64 },
    /// Conflicting entry signed by a retired owner key from an older epoch; safely ignored.
    IgnoredRetiredEpoch { retired_owner_epoch: u64, seq: u64 },
}

/// Inputs for live `ns1` / `hogman-registry` ACME grant verification against Layer-0 state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeGrantCheck<'a> {
    pub group_id: GroupId,
    pub bound_pen_slug: &'a str,
    pub share_label: &'a str,
    pub grant_id: GrantId,
    pub host_pubkey: Ed25519PublicKey,
}
