//! Member-initiated personal `hogman device add` invite creation (`#4664`, `#4665` §2, `#4680` §2).
//!
//! Security contract:
//! - Syncs verified Layer-0 `AuthorityState` + verified `SignedDirectorySnapshot` from
//!   `hogman-registry` using the local device's `sk_transport`.
//! - Refuses fail-closed unless `state.owner_ek_hash()` is `Some(expected)` for the current
//!   `owner_epoch` AND `dir.owner_ek` is `Some(owner_ek)` with
//!   `compute_owner_ek_hash(&owner_ek)? == *expected` (`#4680` §2 `[MUST]`).
//! - Seals ONLY `(bind_key, invite_meta_key)` to `owner_ek` via `SealedDeviceAddEnvelope`
//!   signed by `sk_transport` (never sending `InviteSecret` or `submit_token` to the registry).
//! - Signs `InviteBundle` with `is_device_add: true`, `pinned_handle: None`, and
//!   `requester_device_pubkey: Some(rec.device_pubkey)` via `sign_as_requester`.

use std::fmt;

use anyhow::bail;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use hogman_dag::{
    DeviceAddOwnerSecrets, Ed25519PublicKey, EntryHash, GroupId, InviteBundle, InviteId,
    InviteSecret, MAX_INVITE_TTL_SECS, compute_owner_ek_hash, derive_pen_transport_key,
    encrypt_invite_bundle, seal_device_add_envelope,
};

use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, KeychainStore};

use super::sync::sync_pen_once;
use super::{collect_directory_relay_urls, load_or_init_master_seed, resolve_pen, unix_now_secs};

/// Default TTL for member-initiated `hogman device add` invites (24 hours).
pub const DEFAULT_DEVICE_ADD_TTL_SECS: u64 = 86_400;

/// Canonical placeholder handle carried inside a device-add `InviteSubmissionMeta` so
/// `InviteSubmissionMeta` CBOR validation and 6-digit SAS derivation match between
/// `hogman join` and `hogman approve` while Owner approval resolves the real member handle
/// STRICTLY from Owner's live verified `DirectorySnapshot` (`#4665` §2).
pub const DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER: &str = "device-add";

/// Result of creating a member-initiated personal `hogman device add` invite.
///
/// `invite_token_oob` is wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct CreateDeviceAddOutcome {
    pub group_id: GroupId,
    pub pen_slug: String,
    pub genesis_hash: EntryHash,
    pub pk_owner: Ed25519PublicKey,
    pub requester_device_pubkey: Ed25519PublicKey,
    pub invite_id: InviteId,
    pub invite_token_oob: Zeroizing<String>,
    pub expires_at_unix: i64,
    pub ttl_secs: u64,
}

impl fmt::Debug for CreateDeviceAddOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateDeviceAddOutcome")
            .field("group_id", &self.group_id)
            .field("pen_slug", &self.pen_slug)
            .field("requester_device_pubkey", &self.requester_device_pubkey)
            .field("invite_id", &self.invite_id.to_hex())
            .field("invite_token_oob", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Creates a member-initiated personal `device add` invite on `hogman-registry`.
pub async fn create_device_add_invite(
    store: &mut ClientStore,
    keychain: &dyn KeychainStore,
    pen_slug: &str,
    ttl_secs: u64,
    allow_insecure_http: bool,
) -> anyhow::Result<CreateDeviceAddOutcome> {
    let max_ttl = MAX_INVITE_TTL_SECS as u64;
    if ttl_secs == 0 || ttl_secs > max_ttl {
        bail!("--ttl-secs must be between 1 and {max_ttl} (7 days), got {ttl_secs}");
    }

    let initial_rec = resolve_pen(store, pen_slug)?.clone();
    if initial_rec.is_quarantined() {
        bail!(
            "pen '{}' is Quarantined; cannot initiate device add",
            initial_rec.pen_slug
        );
    }

    // Sync live verified Layer-0 `AuthorityState` + verified `SignedDirectorySnapshot`
    // (validating `dir.owner_epoch == state.owner_epoch()`, monotonic `dir_seq >= highest_seen`,
    // and current `state.pk_owner()` signature).
    let sync_out = Box::pin(sync_pen_once(
        store,
        keychain,
        &initial_rec.group_id.to_hex(),
        None,
        false,
        allow_insecure_http,
    ))
    .await?;
    if sync_out.revoked {
        bail!(
            "this device has been revoked in pen '{}' and cannot initiate device add",
            sync_out.pen_slug
        );
    }
    if sync_out.frozen {
        bail!(
            "pen '{}' is frozen pending RotateOwner; cannot initiate device add",
            sync_out.pen_slug
        );
    }
    if sync_out.registry_access_denied {
        bail!(
            "registry denied access for this device in pen '{}'",
            sync_out.pen_slug
        );
    }

    let rec = store
        .get_pen(&initial_rec.group_id)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!("pen '{}' disappeared from local store", sync_out.pen_slug)
        })?;
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!("verified authority log missing for pen '{}'", rec.pen_slug)
        })?;
    if state.is_frozen() {
        bail!("pen '{}' is frozen pending RotateOwner", rec.pen_slug);
    }
    if !state.active_devices().contains_key(&rec.device_pubkey)
        || state.revoked_pubkeys().contains(&rec.device_pubkey)
    {
        bail!(
            "this device ({}) is not an active device in pen '{}'",
            rec.device_pubkey.to_hex(),
            rec.pen_slug
        );
    }

    // #4680 §2 [MUST]: Fail closed unless Layer-0 commits `owner_ek_hash` for the current
    // `owner_epoch` AND the verified directory's `owner_ek` hashes to that exact commitment.
    let expected_owner_ek_hash = state.owner_ek_hash().ok_or_else(|| {
        anyhow::anyhow!(
            "pen '{}' does not have a Layer-0 committed owner_ek_hash for owner_epoch {} yet; ask your pen owner to update Hogman and run `hogman sync`",
            rec.pen_slug,
            state.owner_epoch()
        )
    })?;
    let dir = sync_out
        .directory
        .as_ref()
        .or(rec.directory.as_ref())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "verified directory snapshot unavailable for pen '{}'; cannot verify owner_ek",
                rec.pen_slug
            )
        })?;
    let owner_ek = dir.owner_ek.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "pen '{}' directory snapshot does not publish owner_ek; ask your pen owner to run `hogman sync`",
            rec.pen_slug
        )
    })?;
    let actual_owner_ek_hash = compute_owner_ek_hash(owner_ek)?;
    if !bool::from(actual_owner_ek_hash.ct_eq(expected_owner_ek_hash)) {
        bail!(
            "directory owner_ek does not match Layer-0 committed owner_ek_hash for pen '{}' (owner_epoch={}); refusing to seal device-add envelope",
            rec.pen_slug,
            state.owner_epoch()
        );
    }

    let master_seed = load_or_init_master_seed(keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    if sk_transport.public_key() != rec.device_pubkey {
        bail!(
            "derived local device_pubkey {} does not match pinned pen record {}",
            sk_transport.public_key().to_hex(),
            rec.device_pubkey.to_hex()
        );
    }

    let invite_secret = InviteSecret::generate()?;
    let invite_id = invite_secret.invite_id();
    let fetch_token_hash = invite_secret.fetch_token().hash();
    let submit_token_hash = invite_secret.submit_token().hash();
    let bind_key = invite_secret.bind_key();
    let invite_meta_key = Zeroizing::new(invite_secret.meta_key());

    let now_unix = unix_now_secs();
    let expires_at_unix = now_unix
        .checked_add(ttl_secs as i64)
        .ok_or_else(|| anyhow::anyhow!("device-add invite expires_at_unix overflow"))?;

    let secrets = DeviceAddOwnerSecrets {
        bind_key: *bind_key.as_bytes(),
        invite_meta_key: *invite_meta_key,
    };
    let sealed_envelope = seal_device_add_envelope(
        &secrets,
        owner_ek,
        expected_owner_ek_hash,
        rec.group_id,
        state.owner_epoch(),
        invite_id,
        &sk_transport,
        expires_at_unix,
    )?;

    let bundle_relay_urls = if rec.owner_signed_relay_urls.is_empty() {
        Vec::new()
    } else {
        collect_directory_relay_urls(&rec.owner_signed_relay_urls)?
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
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: state.owner_epoch().max(1),
        owner_dir_seq: sync_out.directory_seq.max(rec.directory_seq),
        active_pk_owner: Some(state.pk_owner()),
        is_device_add: true,
        requester_device_pubkey: Some(rec.device_pubkey),
        requester_sig: None,
    };
    bundle.sign_as_requester(&sk_transport, &invite_id)?;
    let enc_bundle = encrypt_invite_bundle(&invite_secret, &invite_id, &bundle, now_unix)?;

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        allow_insecure_http,
    )?;
    client
        .register_device_add_invite(
            &sk_transport,
            &rec.group_id,
            &invite_id,
            &submit_token_hash,
            ttl_secs,
            &fetch_token_hash,
            &enc_bundle,
            &sealed_envelope,
        )
        .await?;

    Ok(CreateDeviceAddOutcome {
        group_id: rec.group_id,
        pen_slug: rec.pen_slug,
        genesis_hash: rec.genesis_hash,
        pk_owner: rec.genesis_pk_owner,
        requester_device_pubkey: rec.device_pubkey,
        invite_id,
        invite_token_oob: Zeroizing::new(invite_secret.to_token_string()),
        expires_at_unix,
        ttl_secs,
    })
}
