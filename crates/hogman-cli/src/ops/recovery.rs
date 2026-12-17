//! Offline recovery-key attestation and owner/recovery rotation cutover helpers (`M1`, `R3-ops-2`).

use anyhow::bail;

use hogman_dag::{
    AuthorityState, Ed25519SecretKey, FRESHNESS_MAX_TTL_SECS, FreshnessAttestation, GroupId,
    PenSlugBinding, sign_freshness_attestation, sign_pen_slug_binding,
};

use crate::state::ClientStore;

/// Mints and self-verifies a 90-day recovery-signed [`FreshnessAttestation`] (`M1`)
/// for `state`'s active `(group_id, owner_epoch, recovery_epoch, head_seq, head_hash)`.
pub fn mint_freshness_attestation_for_state(
    sk_recovery: &Ed25519SecretKey,
    state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    if sk_recovery.public_key() != state.pk_recovery() {
        bail!("sk_recovery does not match active Layer-0 pk_recovery");
    }
    let expires_at_unix = now_unix
        .checked_add(FRESHNESS_MAX_TTL_SECS)
        .ok_or_else(|| anyhow::anyhow!("FreshnessAttestation expires_at_unix overflow"))?;
    let att = sign_freshness_attestation(
        sk_recovery,
        state.group_id(),
        state.owner_epoch(),
        state.recovery_epoch(),
        state.head_seq(),
        state.head_hash().0,
        now_unix,
        expires_at_unix,
    )?;
    state.verify_freshness_attestation(&att, now_unix)?;
    Ok(att)
}

/// Mints, self-verifies, and atomically persists a 90-day recovery-signed
/// [`FreshnessAttestation`] (`M1`) onto the pen's [`crate::state::PenClientRecord`].
pub fn mint_and_store_freshness_attestation(
    store: &mut ClientStore,
    group_id: &GroupId,
    sk_recovery: &Ed25519SecretKey,
    state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    if state.group_id() != *group_id {
        bail!("authority state group_id does not match target pen group_id");
    }
    let att = mint_freshness_attestation_for_state(sk_recovery, state, now_unix)?;
    let att_clone = att.clone();
    store.mutate_pen_atomic(group_id, |rec| {
        rec.max_attestation_owner_epoch = rec
            .max_attestation_owner_epoch
            .max(att_clone.owner_epoch);
        rec.max_attestation_recovery_epoch = rec
            .max_attestation_recovery_epoch
            .max(att_clone.recovery_epoch);
        rec.freshness_attestation = Some(att_clone);
        Ok(())
    })?;
    Ok(att)
}

/// Signs and self-verifies both post-`RotateOwner` cutover artifacts against the resulting
/// [`AuthorityState`]:
/// - a fresh 90-day recovery-signed [`FreshnessAttestation`] (`M1`), and
/// - a fresh owner-signed [`PenSlugBinding`] (`R3-ops-2`) under `sk_owner_new` for the new
///   `owner_epoch`.
pub fn sign_rotate_owner_cutover_artifacts(
    sk_recovery: &Ed25519SecretKey,
    sk_owner_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    pen_slug: &str,
    now_unix: i64,
) -> anyhow::Result<(FreshnessAttestation, PenSlugBinding)> {
    if sk_owner_new.public_key() != post_rotate_state.pk_owner() {
        bail!("sk_owner_new does not match post-RotateOwner active pk_owner");
    }
    let att = mint_freshness_attestation_for_state(sk_recovery, post_rotate_state, now_unix)?;
    let binding = sign_pen_slug_binding(
        sk_owner_new,
        post_rotate_state.group_id(),
        post_rotate_state.owner_epoch(),
        pen_slug,
    )?;
    post_rotate_state.verify_pen_slug_binding(&binding)?;
    Ok((att, binding))
}

/// Signs and self-verifies a fresh 90-day [`FreshnessAttestation`] (`M1`) under `sk_recovery_new`
/// immediately after a `RotateRecoveryKey` transition.
pub fn sign_rotate_recovery_freshness(
    sk_recovery_new: &Ed25519SecretKey,
    post_rotate_state: &AuthorityState,
    now_unix: i64,
) -> anyhow::Result<FreshnessAttestation> {
    mint_freshness_attestation_for_state(sk_recovery_new, post_rotate_state, now_unix)
}
