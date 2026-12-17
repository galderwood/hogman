//! Reusable Hogman V2 pen, membership, directory, sync, and `hostd` configuration
//! operations shared between the `hogman` CLI, `DaemonRuntime`, and `AdminUiServer`.

mod approve;
mod directory;
mod hostd_config;
mod invite;
mod membership;
mod subpen_grants;
mod sync;
mod sync_reconstruct;

#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use url::Url;

use hogman_dag::{
    AuthorityState, Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, InviteId,
    compute_key_commit,
};

use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord,
    decode_hybrid_kem_keypair, encode_hybrid_kem_keypair, validate_control_plane_url,
};

pub use directory::{
    AddShareOutcome, ListedShare, PublishDirectoryOutcome, RemoveShareOutcome, add_share,
    list_shares, publish_directory, remove_share,
};
pub use hostd_config::{InitHostdConfigOutcome, InitHostdConfigRequest, init_hostd_config};
pub use approve::{
    ApproveInviteOutcome, PreparedApproveInvite, approve_invite, commit_approve_invite,
    list_verified_pending_approvals, prepare_approve_invite, prepare_approve_invite_with_options,
};
pub use invite::{CreateInviteOutcome, SAS_VERIFY_CODE_WARNING, create_invite};
pub use membership::{KickDeviceOutcome, format_device_fingerprint, kick_device};
pub use subpen_grants::{
    CreateSubpenOutcome, GrantSubpenAdminOutcome, IssueCertGrantOutcome, create_subpen,
    grant_subpen_admin, issue_cert_grant,
};
pub use sync::{
    FetchedActivePenSync, FetchedPenSync, PreparedPenSync, SyncPenOutcome, apply_pen_sync_result,
    decrypt_latest_directory, fetch_pen_sync_network, prepare_pen_sync,
    sync_authority_state_from_registry, sync_owner_log_or_local, sync_pen_once,
};

pub(crate) fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Resolves a locally pinned pen by either 64-hex `GroupId` or `pen_slug`.
pub fn resolve_pen<'a>(
    store: &'a ClientStore,
    pen_or_group_id: &str,
) -> anyhow::Result<&'a PenClientRecord> {
    if let Ok(gid) = GroupId::from_hex(pen_or_group_id)
        && let Some(rec) = store.get_pen(&gid)
    {
        return Ok(rec);
    }
    store.find_by_slug(pen_or_group_id).ok_or_else(|| {
        anyhow::anyhow!("pen '{pen_or_group_id}' not found in local state")
    })
}

/// Parses a 32-hex-char 16-byte [`InviteId`].
pub fn parse_invite_id_hex(raw: &str) -> anyhow::Result<InviteId> {
    let id_raw = hex::decode(raw).context("invalid hex invite_id")?;
    let id_arr: [u8; 16] = id_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invite_id must be 16 bytes (32 hex chars)"))?;
    Ok(InviteId(id_arr))
}

/// Loads this pen's cold non-syncable `sk_owner` signing key from `keychain`.
pub fn load_owner_secret_key(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
) -> anyhow::Result<Ed25519SecretKey> {
    let raw = keychain
        .load_secret(&KeychainSlot::owner_key(group_id))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "owner signing key sk_owner not found in local keychain for pen {}",
                group_id.to_hex()
            )
        })?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt sk_owner length in local keychain"))?;
    Ok(Ed25519SecretKey::from_bytes(arr))
}

/// Persists this device's hybrid `X25519 + ML-KEM-768` keypair for `group_id` into `keychain`.
pub fn store_device_hybrid_kem(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    kem: &HybridKemKeyPair,
) -> anyhow::Result<()> {
    let encoded = encode_hybrid_kem_keypair(kem)?;
    keychain.store_secret(
        &KeychainSlot::device_hybrid_kem(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        &encoded,
    )?;
    Ok(())
}

/// Loads this device's hybrid `X25519 + ML-KEM-768` keypair for `group_id` from `keychain`.
pub fn load_device_hybrid_kem(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
) -> anyhow::Result<HybridKemKeyPair> {
    let raw = keychain
        .load_secret(&KeychainSlot::device_hybrid_kem(group_id))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "device hybrid PQ KEM keypair not found in local keychain for pen {}",
                group_id.to_hex()
            )
        })?;
    Ok(decode_hybrid_kem_keypair(&raw)?)
}

/// Persists a pen's 32-byte Group Metadata Key (`GMK`) into `keychain`.
pub fn store_pen_gmk(
    keychain: &dyn KeychainStore,
    group_id: GroupId,
    gmk: &Gmk,
) -> anyhow::Result<()> {
    keychain.store_secret(
        &KeychainSlot::pen_gmk(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        gmk.as_bytes(),
    )?;
    Ok(())
}

/// Loads a pen's persisted `GMK` from `keychain`, if present.
pub fn load_pen_gmk(keychain: &dyn KeychainStore, group_id: GroupId) -> anyhow::Result<Option<Gmk>> {
    let Some(raw) = keychain.load_secret(&KeychainSlot::pen_gmk(group_id))? else {
        return Ok(None);
    };
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt persisted GMK length in local keychain"))?;
    Ok(Some(Gmk::from_bytes(arr)))
}

/// Loads a pen's persisted `GMK` from `keychain` and verifies it matches `state.key_commit()`.
pub fn load_verified_pen_gmk(
    keychain: &dyn KeychainStore,
    state: &AuthorityState,
) -> anyhow::Result<Gmk> {
    let gmk = load_pen_gmk(keychain, state.group_id())?.ok_or_else(|| {
        anyhow::anyhow!(
            "current GMK not found in local keychain for pen {} (run `hogman sync` first)",
            state.group_id().to_hex()
        )
    })?;
    let commit = compute_key_commit(
        &state.group_id(),
        state.owner_epoch(),
        state.gmk_epoch(),
        &gmk,
    );
    if !commit.ct_eq(&state.key_commit()) {
        bail!(
            "local persisted GMK does not match Layer-0 key_commit at owner_epoch={}, gmk_epoch={} (run `hogman sync`)",
            state.owner_epoch(),
            state.gmk_epoch()
        );
    }
    Ok(gmk)
}

/// Parses and validates a list of relay URLs against the HTTPS / loopback-only policy.
pub fn parse_and_validate_relays(
    raw_urls: &[String],
    allow_insecure_http: bool,
) -> anyhow::Result<Vec<Url>> {
    let mut out = Vec::with_capacity(raw_urls.len());
    for raw in raw_urls {
        let u = Url::parse(raw).with_context(|| format!("invalid relay URL {raw:?}"))?;
        validate_control_plane_url("relay", &u, allow_insecure_http)?;
        out.push(u);
    }
    Ok(out)
}

/// Loads the device's 32-byte transport master seed from `keychain`, generating and persisting
/// one if absent.
pub fn load_or_init_master_seed(keychain: &dyn KeychainStore) -> anyhow::Result<[u8; 32]> {
    let slot = KeychainSlot::device_transport_master_seed();
    if let Some(existing) = keychain.load_secret(&slot)? {
        let arr: [u8; 32] = existing
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("corrupt device transport master seed length"))?;
        return Ok(arr);
    }
    let mut seed = [0u8; 32];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating master seed"))?;
    keychain.store_secret(&slot, KeySyncPolicy::ThisDeviceOnlyNonSynchronizable, &seed)?;
    Ok(seed)
}
