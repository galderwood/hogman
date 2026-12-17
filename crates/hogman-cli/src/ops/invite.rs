//! Reusable 1-key `hoginv_` invite creation (`#4367`, `#4391`, `#4395`).

use std::collections::BTreeSet;
use std::fmt;

use anyhow::bail;
use zeroize::Zeroizing;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, EntryHash, GroupId, InviteBundle,
    InviteId, InviteSecret, MAX_INVITE_TTL_SECS, encrypt_invite_bundle, normalize_member_handle,
};

use crate::state::{ClientStore, KeychainStore, PendingInviteRecord};

use super::directory::load_or_hydrate_directory;
use super::resolve::active_devices_for_handle;
use super::sync::{decrypt_latest_directory, sync_owner_log_or_local};
use super::{load_owner_secret_key, load_verified_pen_gmk, resolve_pen, unix_now_secs};

/// Mandatory SAS verification warning displayed to the Owner before approving any device (`#4380`).
pub const SAS_VERIFY_CODE_WARNING: &str = "Ask the joiner to read you the code shown on their screen. Don't approve on a code you got any other way.";

/// Result of creating a 1-key `hoginv_` invite.
///
/// `invite_token_oob` is wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct CreateInviteOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub invite_id: InviteId,
    pub invite_token_oob: Zeroizing<String>,
    pub expires_at_unix: i64,
    pub pinned_handle: Option<String>,
    pub ttl_secs: u64,
    pub registry_synced: bool,
}

impl fmt::Debug for CreateInviteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInviteOutcome")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("invite_id", &self.invite_id.to_hex())
            .field("invite_token_oob", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("pinned_handle", &self.pinned_handle)
            .field("ttl_secs", &self.ttl_secs)
            .field("registry_synced", &self.registry_synced)
            .finish()
    }
}

pub(super) fn collect_active_member_handles(
    dir: &DirectorySnapshot,
    state: Option<&AuthorityState>,
) -> BTreeSet<String> {
    let mut handles = BTreeSet::new();
    for (pk, profile) in &dir.members {
        if let Some(st) = state
            && !st.active_devices().contains_key(pk)
        {
            continue;
        }
        if let Ok(norm) = normalize_member_handle(&profile.handle) {
            handles.insert(norm);
        }
    }
    handles
}

/// Creates a 1-key `hoginv_` invite:
/// - Derives `invite_id`, `fetch_token`, `submit_token`, `bind_key`, and `invite_meta_key`
/// - Builds & encrypts [`InviteBundle`] with zero pre-approval member-list disclosure
///   (handle collisions are resolved at `hogman approve` per `#4395`)
/// - Registers `(submit_token_hash, fetch_token_hash, enc_bundle)` on `hogman-registry` when `!offline`
/// - Persists local `0600` [`PendingInviteRecord`] (never storing `invite_secret`, `fetch_token`, or `submit_token`).
#[allow(clippy::too_many_arguments)]
pub async fn create_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    for_handle: Option<&str>,
    ttl_secs: u64,
    offline: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<CreateInviteOutcome> {
    let max_ttl = MAX_INVITE_TTL_SECS as u64;
    if ttl_secs == 0 || ttl_secs > max_ttl {
        bail!("--ttl-secs must be between 1 and {max_ttl} (7 days), got {ttl_secs}");
    }

    let initial_rec = resolve_pen(store, pen_slug)?.clone();
    let (state_opt, client_opt, sk_owner_opt, dir, hydrated_dir_seq) = if !offline {
        let sk_owner = load_owner_secret_key(keychain, initial_rec.group_id)?;
        let (state, client_opt) = sync_owner_log_or_local(
            store,
            &initial_rec,
            &sk_owner,
            allow_insecure_http,
            false,
        )
        .await?;
        let hydrated =
            load_or_hydrate_directory(store, keychain, &state, client_opt.as_ref(), &sk_owner)
                .await?;
        (
            Some(state),
            client_opt,
            Some(sk_owner),
            hydrated.snapshot,
            hydrated.dir_seq,
        )
    } else {
        let state_opt = store.load_pen_authority_log(&initial_rec.group_id)?;
        let dir = if let Some(ref existing) = initial_rec.directory {
            existing.clone()
        } else if let Some(ref st) = state_opt
            && let Ok(gmk) = load_verified_pen_gmk(keychain, st)
            && let Some(inline) = decrypt_latest_directory(st, &gmk)
        {
            inline
        } else {
            DirectorySnapshot {
                pen_name: initial_rec.pen_slug.clone(),
                pen_slug: initial_rec.pen_slug.clone(),
                ..Default::default()
            }
        };
        let sk_owner_opt = load_owner_secret_key(keychain, initial_rec.group_id).ok();
        (state_opt, None, sk_owner_opt, dir, initial_rec.directory_seq)
    };

    let rec = store
        .get_pen(&initial_rec.group_id)
        .cloned()
        .unwrap_or(initial_rec);
    let active_handles = collect_active_member_handles(&dir, state_opt.as_ref());

    let invite_secret = InviteSecret::generate()?;
    let invite_id = invite_secret.invite_id();
    let fetch_token = invite_secret.fetch_token();
    let fetch_token_hash = fetch_token.hash();
    let submit_token = invite_secret.submit_token();
    let submit_hash = submit_token.hash();
    let bind_key = invite_secret.bind_key();
    let meta_key = Zeroizing::new(invite_secret.meta_key());

    let pinned_handle = match for_handle {
        Some(raw_for) => {
            let norm = normalize_member_handle(raw_for)?;
            if !active_handles.contains(&norm) {
                bail!(
                    "handle '{norm}' is not an active member in pen '{}'",
                    rec.pen_slug
                );
            }
            // #4433 #1: One role per handle — servers cannot share a handle via `--for`.
            if let Some(ref st) = state_opt {
                let devs = active_devices_for_handle(st, &dir, &norm);
                if devs.iter().any(|(_, is_host)| *is_host) {
                    bail!(
                        "cannot create a --for invite for handle '{norm}': '{norm}' is a server handle (one role per handle; create a separate invite for a new server)"
                    );
                }
            }
            Some(norm)
        }
        None => None,
    };

    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add(ttl_secs as i64)
        .ok_or_else(|| anyhow::anyhow!("invite expires_at_unix overflow"))?;

    // #4395: NEVER disclose active member handles or counts inside the pre-approval InviteBundle.
    // L4 (B3) + R2-1: Copy ONLY `rec.owner_signed_relay_urls` (never unsigned registry
    // `rec.allowed_relay_urls`), bind current `(owner_epoch, owner_dir_seq, active_pk_owner)`,
    // and attach an owner Ed25519 signature over the bundle + `invite_id` when this device holds
    // the active `sk_owner` for `owner_epoch`.
    let bundle_relay_urls = if rec.owner_signed_relay_urls.is_empty() {
        Vec::new()
    } else {
        super::collect_directory_relay_urls(&rec.owner_signed_relay_urls)?
    };
    let active_owner_epoch = state_opt
        .as_ref()
        .map_or(rec.owner_epoch, AuthorityState::owner_epoch)
        .max(1);
    let active_pk_owner = state_opt
        .as_ref()
        .map_or(rec.pk_owner, AuthorityState::pk_owner);
    let active_gmk_epoch = state_opt
        .as_ref()
        .map_or(rec.gmk_epoch, AuthorityState::gmk_epoch);
    let owner_dir_seq =
        if (rec.owner_epoch, rec.gmk_epoch) == (active_owner_epoch, active_gmk_epoch) {
            hydrated_dir_seq.max(rec.directory_seq)
        } else {
            hydrated_dir_seq
        };
    let mut bundle = InviteBundle {
        group_id: rec.group_id,
        genesis_hash: rec.genesis_hash,
        pk_owner: rec.genesis_pk_owner,
        pen_slug: rec.pen_slug.clone(),
        pen_apex: rec.pen_apex.clone(),
        expires_at_unix,
        registry_url: Some(rec.registry_url.to_string()),
        relay_urls: bundle_relay_urls,
        pinned_handle: pinned_handle.clone(),
        owner_sig: None,
        owner_epoch: active_owner_epoch,
        owner_dir_seq,
        active_pk_owner: Some(active_pk_owner),
    };
    if let Some(ref sk_owner) = sk_owner_opt
        && sk_owner.public_key() == bundle.effective_active_pk_owner()
    {
        bundle.sign_by_owner(sk_owner, &invite_id)?;
    }
    let enc_bundle = encrypt_invite_bundle(&invite_secret, &invite_id, &bundle, now_unix)?;

    let mut registry_synced = false;
    if let (Some(client), Some(sk_owner)) = (client_opt, sk_owner_opt) {
        client
            .register_invite(
                &sk_owner,
                &rec.group_id,
                &invite_id,
                &submit_hash,
                ttl_secs,
                Some((&fetch_token_hash, &enc_bundle)),
            )
            .await?;
        registry_synced = true;
    }

    let pending_record =
        PendingInviteRecord::new(bind_key, *meta_key, pinned_handle.clone(), expires_at_unix)?;
    store.save_pending_invite(&rec.group_id, &invite_id, &pending_record)?;

    Ok(CreateInviteOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        genesis_hash: rec.genesis_hash,
        pk_owner: rec.genesis_pk_owner,
        invite_id,
        invite_token_oob: Zeroizing::new(invite_secret.to_token_string()),
        expires_at_unix,
        pinned_handle,
        ttl_secs,
        registry_synced,
    })
}
