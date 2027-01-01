//! Unified PO Box generic envelope operations (`msg`, `shout`, `inbox`, daemon pickup).
//!
//! Security contracts (Wave 4C-2):
//! - Single wire body variant `MailBody::Envelope(AppEnvelope)` (CBOR tag `8`) across Direct
//!   (`<= 44 KiB`) and Shout (`<= 16 KiB`); never truncates oversize payloads.
//! - Never logs envelope payloads or raw bytes.
//! - Enforces mandatory single-device targeting (`RecipientTarget::Device`) for every non-`"dm"`
//!   app namespace; `@handle` fan-out is permitted strictly for `app == "dm"`.
//! - Persists verified envelopes BEFORE committing replay state and BEFORE calling `/ack`.
//! - Rejects `DeviceAddRequest` on direct/shout lanes, requires `sender_pubkey == state.pk_owner()`
//!   for pinned shouts, and never trial-decrypts shouts across `gmk_epoch`.

use std::collections::{BTreeSet, HashMap};

use anyhow::bail;
use tracing::warn;
use zeroize::Zeroize;

use hogman_dag::pobox::{
    AppEnvelope, DirectEnvelope, MAX_DIRECT_ENVELOPE_BYTES, MAX_SHOUT_ENVELOPE_BYTES, MailBody,
    MailScope, POBOX_APP_DM, POBOX_ID_LEN, POBOX_VERSION, ShoutEnvelope, SignedMailPayload,
    open_direct_mail, open_shout_mail, seal_direct_mail, seal_shout_mail, validate_app_namespace,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey,
    Ed25519Signature, Gmk, HybridKemKeyPair, HybridKemPublicKey, normalize_member_handle,
};

pub use hogman_client_core::pobox_query::{
    EnvelopeView, RecipientTarget, SendDirectOutcome, SendShoutOutcome, lookup_local_envelope,
    parse_msg_id_hex, project_envelope_meta, query_local_envelopes,
};

use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, EnvelopeLane, HotKeychainStore, PendingEnvelope, PoboxEnvelopeStore,
    cleanup_retired_agent_results_dir, cleanup_retired_sealed_secrets_dir,
};

/// Hydrates and verifies the latest encrypted directory snapshot for PO Box commands.
pub async fn load_or_hydrate_directory(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    signer_sk: &Ed25519SecretKey,
) -> anyhow::Result<DirectorySnapshot> {
    Ok(
        super::directory::load_or_hydrate_directory(store, keychain, state, client_opt, signer_sk)
            .await?
            .snapshot,
    )
}

#[cfg(test)]
thread_local! {
    static ZEROIZING_DIRECT_PAYLOAD_DROPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII wrapper around a decrypted direct-mail [`SignedMailPayload`] that guarantees `MailBody`
/// envelope buffers are zeroized on every exit path (normal scope exit, `continue`, or `?` error).
struct ZeroizingDirectPayload(SignedMailPayload);

impl ZeroizingDirectPayload {
    fn new(payload: SignedMailPayload) -> Self {
        Self(payload)
    }

    fn zeroize_body(&mut self) {
        self.0.body.zeroize();
    }
}

impl std::ops::Deref for ZeroizingDirectPayload {
    type Target = SignedMailPayload;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingDirectPayload {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingDirectPayload {
    fn drop(&mut self) {
        self.zeroize_body();
        #[cfg(test)]
        {
            debug_assert!(match &self.0.body {
                MailBody::Envelope(env) => env.app.is_empty() && env.payload.is_empty(),
                MailBody::DeviceAddRequest(_) => true,
            });
            ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.set(c.get().saturating_add(1)));
        }
    }
}

/// Maximum number of sealed direct envelopes sent per `POST /v2/pens/{group_id}/pobox/direct`.
pub const MAX_DIRECT_SEND_BATCH: usize = 32;

/// Maximum number of message IDs acknowledged per `POST /v2/pens/{group_id}/pobox/direct/ack`.
pub const MAX_DIRECT_ACK_BATCH: usize = 256;

fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut out)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating random bytes"))?;
    Ok(out)
}

/// Resolves a single exact device public key against live `state.active_devices()`, failing
/// closed if the device is unknown, inactive, or in `state.revoked_pubkeys()`.
pub fn resolve_recipient_device(
    state: &AuthorityState,
    device_pk: &Ed25519PublicKey,
) -> anyhow::Result<(Ed25519PublicKey, HybridKemPublicKey)> {
    if state.revoked_pubkeys().contains(device_pk) {
        bail!("recipient device {} has been revoked", device_pk.to_hex());
    }
    let Some(rec) = state.active_devices().get(device_pk) else {
        bail!(
            "recipient device {} is not an active device in this pen",
            device_pk.to_hex()
        );
    };
    Ok((*device_pk, rec.ek.clone()))
}

/// Metadata-only record of a newly committed direct PO Box envelope for daemon event fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedDirectMessage {
    pub app: String,
    pub msg_id_hex: String,
    pub sender_peer_id: String,
    pub received_at_unix: i64,
}

/// Metadata-only record of a newly committed `#pen` shout envelope for daemon event fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedShoutMessage {
    pub app: String,
    pub msg_id_hex: String,
    pub sender_peer_id: String,
    pub received_at_unix: i64,
}

/// Summary counters returned by [`sync_direct_inbox`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncDirectOutcome {
    pub fetched: usize,
    pub accepted: usize,
    pub duplicates_acked: usize,
    pub rejected: usize,
    pub acked: u64,
    pub swept_expired: usize,
    /// Metadata-only records for every newly committed direct envelope (never duplicates).
    pub committed: Vec<CommittedDirectMessage>,
}

/// Summary counters returned by [`sync_shouts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncShoutsOutcome {
    pub fetched: usize,
    pub accepted: usize,
    pub skipped_epoch: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub shout_cursor: u64,
    pub needs_layer0_resync: bool,
    /// Sequences observed with `env.gmk_epoch > expected_epoch` on this pass so a post-resync
    /// retry only skips previously seen future-epoch rows (never an unseen rotation that lands
    /// between the resync and the retry fetch).
    pub future_epoch_seqs: BTreeSet<u64>,
    /// Metadata-only records for every newly committed `#pen` shout (never duplicates).
    pub committed: Vec<CommittedShoutMessage>,
}

/// Resolves a member handle (with optional leading `@`) against verified
/// [`DirectorySnapshot::members`] intersected with live `state.active_devices()`,
/// explicitly excluding `state.revoked_pubkeys()`.
pub fn resolve_recipient_devices(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    raw_handle: &str,
) -> anyhow::Result<Vec<(Ed25519PublicKey, HybridKemPublicKey)>> {
    let stripped = raw_handle.trim();
    let stripped = stripped.strip_prefix('@').unwrap_or(stripped);
    let norm = normalize_member_handle(stripped)?;

    let mut targets: Vec<(Ed25519PublicKey, HybridKemPublicKey)> = dir
        .members
        .iter()
        .filter(|(pk, profile)| {
            normalize_member_handle(&profile.handle).ok().as_deref() == Some(norm.as_str())
                && !state.revoked_pubkeys().contains(*pk)
        })
        .filter_map(|(pk, _)| {
            let rec = state.active_devices().get(pk)?;
            Some((*pk, rec.ek.clone()))
        })
        .collect();
    targets.sort_by_key(|(pk, _)| *pk);

    if targets.is_empty() {
        bail!("no active non-revoked devices found for handle '@{norm}'");
    }
    Ok(targets)
}

fn is_active_non_revoked_device(state: &AuthorityState, pk: &Ed25519PublicKey) -> bool {
    state.active_devices().contains_key(pk) && !state.revoked_pubkeys().contains(pk)
}

/// Seals and sends a generic direct PO Box envelope (`MailBody::Envelope`, CBOR tag `8`,
/// `<= 44 KiB`) to either:
/// - every active non-revoked device of `@handle` (`RecipientTarget::Handle`, strictly restricted
///   to `app == "dm"`), or
/// - one exact verified active non-revoked device (`RecipientTarget::Device`, required for every
///   non-`"dm"` app namespace).
///
/// Partial success is returned explicitly in [`SendDirectOutcome`]. Never truncates oversize
/// payloads and never logs payload bytes.
#[allow(clippy::too_many_arguments)]
pub async fn send_direct_envelope(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    dir: Option<&DirectorySnapshot>,
    target: impl Into<RecipientTarget>,
    app: &str,
    payload: Vec<u8>,
    now_unix: i64,
) -> anyhow::Result<SendDirectOutcome> {
    validate_app_namespace(app)?;
    if payload.len() > MAX_DIRECT_ENVELOPE_BYTES {
        bail!(
            "direct PO Box envelope payload ({} bytes) exceeds maximum {MAX_DIRECT_ENVELOPE_BYTES} bytes (never truncated)",
            payload.len()
        );
    }

    let target = target.into();
    if app != POBOX_APP_DM && matches!(target, RecipientTarget::Handle(_)) {
        bail!(
            "app '{app}' requires single-device targeting (RecipientTarget::Device); @handle fan-out is allowed only for app '{POBOX_APP_DM}'"
        );
    }
    let targets = match target {
        RecipientTarget::Handle(raw_handle) => {
            let dir = dir.ok_or_else(|| {
                anyhow::anyhow!("verified pen directory is required to resolve '@{raw_handle}'")
            })?;
            resolve_recipient_devices(state, dir, &raw_handle)?
        }
        RecipientTarget::Device(device_pk) => vec![resolve_recipient_device(state, &device_pk)?],
    };

    let body = MailBody::Envelope(AppEnvelope::new(app, payload)?);
    let group_id = state.group_id();
    let sender_pubkey = sk_sender.public_key();

    let mut target_devices = Vec::with_capacity(targets.len());
    let mut envelopes = Vec::with_capacity(targets.len());
    let mut msg_id_to_device: HashMap<[u8; POBOX_ID_LEN], Ed25519PublicKey> =
        HashMap::with_capacity(targets.len());

    for (recipient_pk, recipient_ek) in targets {
        let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
        let mut signed = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id,
            sent_at_unix: now_unix,
            sender_pubkey,
            scope: MailScope::Direct {
                recipient_device_pubkey: recipient_pk,
            },
            body: body.clone(),
            sig: Ed25519Signature([0u8; 64]),
        };
        signed.sign(sk_sender)?;
        let env = seal_direct_mail(&recipient_ek, &signed)?;
        envelopes.push(env.to_canonical_cbor()?);
        msg_id_to_device.insert(msg_id, recipient_pk);
        target_devices.push(recipient_pk);
    }
    drop(body);

    let mut accepted_msg_ids = Vec::new();
    let mut rejected = Vec::new();
    for chunk in envelopes.chunks(MAX_DIRECT_SEND_BATCH) {
        let resp = client
            .pobox_send_direct_batch(sk_sender, &group_id, chunk)
            .await?;
        accepted_msg_ids.extend(resp.accepted);
        rejected.extend(resp.rejected);
    }

    let rejected_devices: BTreeSet<Ed25519PublicKey> =
        rejected.iter().map(|r| r.recipient_device_pubkey).collect();
    let rejected_msg_ids: BTreeSet<[u8; POBOX_ID_LEN]> = rejected.iter().map(|r| r.msg_id).collect();
    let mut seen_accepted_devices = BTreeSet::new();
    let mut accepted_devices = Vec::new();
    for msg_id in &accepted_msg_ids {
        if rejected_msg_ids.contains(msg_id) {
            continue;
        }
        let Some(&device_pk) = msg_id_to_device.get(msg_id) else {
            continue;
        };
        if rejected_devices.contains(&device_pk) {
            continue;
        }
        if seen_accepted_devices.insert(device_pk) {
            accepted_devices.push(device_pk);
        }
    }

    Ok(SendDirectOutcome {
        target_devices,
        accepted_msg_ids,
        accepted_devices,
        rejected,
    })
}

/// Seals and posts a `GMK`-encrypted `#pen` shout envelope (`MailBody::Envelope`, CBOR tag `8`,
/// `<= 16 KiB`) for `state.gmk_epoch()`.
///
/// When `pinned == true`, `sk_sender` must match `state.pk_owner()`. Otherwise `sk_sender`
/// must belong to an active non-revoked device in `state`.
#[allow(clippy::too_many_arguments)]
pub async fn send_shout_envelope(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    gmk: &Gmk,
    app: &str,
    payload: Vec<u8>,
    pinned: bool,
    now_unix: i64,
) -> anyhow::Result<SendShoutOutcome> {
    validate_app_namespace(app)?;
    if payload.len() > MAX_SHOUT_ENVELOPE_BYTES {
        bail!(
            "shout PO Box envelope payload ({} bytes) exceeds maximum {MAX_SHOUT_ENVELOPE_BYTES} bytes (never truncated)",
            payload.len()
        );
    }
    let sender_pubkey = sk_sender.public_key();
    if pinned {
        if sender_pubkey != state.pk_owner() {
            bail!("pinned shouts are an owner-only action; run this command on your owner device");
        }
    } else if !is_active_non_revoked_device(state, &sender_pubkey) {
        bail!("sender device is not active or has been revoked in this pen");
    }

    let gmk_epoch = state.gmk_epoch();
    if gmk_epoch == 0 {
        bail!("cannot send shout: pen gmk_epoch must be >= 1");
    }
    let group_id = state.group_id();
    let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
    let mut signed = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id,
        sent_at_unix: now_unix,
        sender_pubkey,
        scope: MailScope::Shout { gmk_epoch, pinned },
        body: MailBody::Envelope(AppEnvelope::new(app, payload)?),
        sig: Ed25519Signature([0u8; 64]),
    };
    signed.sign(sk_sender)?;
    let env = seal_shout_mail(gmk, &signed)?;
    let seq = client.pobox_send_shout(sk_sender, &group_id, &env).await?;

    Ok(SendShoutOutcome {
        msg_id,
        gmk_epoch,
        pinned,
        seq,
    })
}

/// Executes the direct-mail receive checklist onto the unified [`PoboxEnvelopeStore`] (holds no
/// locks across network `.await`):
///
/// 1. Decode `DirectEnvelope::from_canonical_cbor`.
/// 2. Open and verify via `open_direct_mail` (CT unpad, strict sig, group/msg_id/sender/scope/freshness).
/// 3. Enforce receiver lane-vs-body policy: `MailBody::Envelope` only (reject `DeviceAddRequest`).
/// 4. Require sender in live `state.active_devices()` and NOT in `state.revoked_pubkeys()`.
/// 5. Commit verified batch atomically via [`PoboxEnvelopeStore::record_and_store_batch_atomic`]
///    (checks `replay.json`, writes `.bin` + bounded `envelopes/index.json` BEFORE `replay.json`).
/// 6. Acknowledge `msg_id`s in chunks of `<= 256`, clean up any retired `sealed_secrets/` and
///    `agent_results/` dirs, sweep expired envelopes, and record monotonic `last_direct_poll_unix`.
pub async fn sync_direct_inbox(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    sk_device: &Ed25519SecretKey,
    device_kp: &HybridKemKeyPair,
    now_unix: i64,
) -> anyhow::Result<SyncDirectOutcome> {
    let group_id = state.group_id();
    if let Err(err) = cleanup_retired_sealed_secrets_dir(store.root_dir(), &group_id) {
        warn!(
            group_id = %group_id.to_hex(),
            %err,
            "refused or failed cleaning up retired sealed_secrets/ during direct inbox sync"
        );
    }
    if let Err(err) = cleanup_retired_agent_results_dir(store.root_dir(), &group_id) {
        warn!(
            group_id = %group_id.to_hex(),
            %err,
            "refused or failed cleaning up retired agent_results/ during direct inbox sync"
        );
    }

    let env_store = PoboxEnvelopeStore::for_store(store, group_id);
    let (_mig_outcome, mig_warnings) = env_store.migrate_legacy_v1_files_best_effort(now_unix);
    for warning in mig_warnings {
        warn!(
            group_id = %group_id.to_hex(),
            warning = %warning,
            "legacy PO Box v1 migration warning during direct inbox sync; continuing with v2 store"
        );
    }

    let my_device_pk = sk_device.public_key();
    let raw_envelopes = client.pobox_list_direct(sk_device, &group_id).await?;

    let mut outcome = SyncDirectOutcome {
        fetched: raw_envelopes.len(),
        ..Default::default()
    };
    let mut ack_ids: Vec<[u8; POBOX_ID_LEN]> = Vec::new();
    let mut pending: Vec<PendingEnvelope> = Vec::new();

    for raw_cbor in raw_envelopes {
        let env = match DirectEnvelope::from_canonical_cbor(&raw_cbor) {
            Ok(e) => e,
            Err(err) => {
                warn!(%err, "rejecting malformed direct PO Box envelope");
                outcome.rejected += 1;
                continue;
            }
        };

        let mut payload =
            match open_direct_mail(device_kp, &group_id, &my_device_pk, &env, now_unix) {
                Ok(p) => ZeroizingDirectPayload::new(p),
                Err(err) => {
                    warn!(
                        msg_id = %hex::encode(env.msg_id),
                        %err,
                        "rejecting invalid direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                    continue;
                }
            };

        if !is_active_non_revoked_device(state, &payload.sender_pubkey) {
            warn!(
                msg_id = %hex::encode(env.msg_id),
                sender = %payload.sender_pubkey.to_hex(),
                "rejecting direct PO Box envelope from inactive or revoked sender"
            );
            outcome.rejected += 1;
            continue;
        }

        let sender_pk = *payload.sender_pubkey.as_bytes();
        let sent_at_unix = payload.sent_at_unix;

        match &mut payload.body {
            MailBody::Envelope(app_env) => {
                let app = std::mem::take(&mut app_env.app);
                let raw_bytes = std::mem::take(&mut app_env.payload);
                drop(payload);
                pending.push(PendingEnvelope {
                    lane: EnvelopeLane::Direct,
                    app,
                    sender_pk,
                    msg_id: env.msg_id,
                    sent_at_unix,
                    shout_seq: None,
                    pinned: false,
                    payload: raw_bytes,
                });
            }
            MailBody::DeviceAddRequest(_) => {
                warn!(
                    msg_id = %hex::encode(env.msg_id),
                    "rejecting DeviceAddRequest delivered on direct PO Box lane"
                );
                outcome.rejected += 1;
            }
        }
    }

    if !pending.is_empty() {
        let batch = env_store.record_and_store_batch_atomic(&pending, now_unix, None)?;
        outcome.accepted = batch.accepted_count;
        outcome.duplicates_acked = batch.duplicate_count;
        for meta in batch.committed {
            outcome.committed.push(CommittedDirectMessage {
                app: meta.app,
                msg_id_hex: meta.msg_id_hex,
                sender_peer_id: meta.sender_pubkey_hex,
                received_at_unix: meta.received_at_unix,
            });
        }
        for item in pending {
            ack_ids.push(item.msg_id);
        }
    }

    for chunk in ack_ids.chunks(MAX_DIRECT_ACK_BATCH) {
        outcome.acked += client.pobox_ack_direct(sk_device, &group_id, chunk).await?;
    }

    outcome.swept_expired = env_store.sweep_expired(now_unix.max(0) as u64)?;
    env_store.record_last_direct_poll_unix(now_unix)?;
    Ok(outcome)
}

/// Executes the `#pen` shout receive checklist onto the unified [`PoboxEnvelopeStore`].
pub async fn sync_shouts(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    gmk: &Gmk,
    sk_device: &Ed25519SecretKey,
    now_unix: i64,
) -> anyhow::Result<SyncShoutsOutcome> {
    sync_shouts_with_options(
        client,
        store,
        state,
        gmk,
        sk_device,
        now_unix,
        &BTreeSet::new(),
    )
    .await
}

/// Same as [`sync_shouts`], with `skip_future_seqs` listing the specific shout sequence numbers
/// already observed with `env.gmk_epoch > state.gmk_epoch()` prior to a successful Layer-0 resync.
pub async fn sync_shouts_with_options(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    gmk: &Gmk,
    sk_device: &Ed25519SecretKey,
    now_unix: i64,
    skip_future_seqs: &BTreeSet<u64>,
) -> anyhow::Result<SyncShoutsOutcome> {
    let group_id = state.group_id();
    let expected_epoch = state.gmk_epoch();
    let env_store = PoboxEnvelopeStore::for_store(store, group_id);
    let (_mig_outcome, mig_warnings) = env_store.migrate_legacy_v1_files_best_effort(now_unix);
    for warning in mig_warnings {
        warn!(
            group_id = %group_id.to_hex(),
            warning = %warning,
            "legacy PO Box v1 migration warning during shout sync; continuing with v2 store"
        );
    }
    let start_cursor = env_store.shout_cursor()?;
    let rows = client
        .pobox_list_shouts(sk_device, &group_id, start_cursor)
        .await?;

    let mut outcome = SyncShoutsOutcome {
        fetched: rows.len(),
        shout_cursor: start_cursor,
        ..Default::default()
    };
    let mut pending_shouts: Vec<PendingEnvelope> = Vec::new();
    let mut max_seq = start_cursor;

    for (seq, raw_cbor) in rows {
        let env = match ShoutEnvelope::from_canonical_cbor(&raw_cbor) {
            Ok(e) => e,
            Err(err) => {
                warn!(seq, %err, "rejecting malformed PO Box shout envelope");
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        };

        if env.gmk_epoch < expected_epoch {
            outcome.skipped_epoch += 1;
            max_seq = max_seq.max(seq);
            continue;
        }
        if env.gmk_epoch > expected_epoch {
            outcome.skipped_epoch += 1;
            if skip_future_seqs.contains(&seq) {
                warn!(
                    seq,
                    env_gmk_epoch = env.gmk_epoch,
                    expected_epoch,
                    "skipping shout with future gmk_epoch after Layer-0 resync"
                );
                max_seq = max_seq.max(seq);
                continue;
            }
            outcome.future_epoch_seqs.insert(seq);
            outcome.needs_layer0_resync = true;
            break;
        }

        let mut payload = match open_shout_mail(gmk, &group_id, expected_epoch, &env, now_unix) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    seq,
                    msg_id = %hex::encode(env.msg_id),
                    %err,
                    "rejecting invalid PO Box shout envelope"
                );
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        };

        if env.pinned {
            if payload.sender_pubkey != state.pk_owner() {
                warn!(
                    seq,
                    msg_id = %hex::encode(env.msg_id),
                    "rejecting pinned shout not signed by pk_owner"
                );
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        } else if !is_active_non_revoked_device(state, &payload.sender_pubkey) {
            warn!(
                seq,
                msg_id = %hex::encode(env.msg_id),
                sender = %payload.sender_pubkey.to_hex(),
                "rejecting shout from inactive or revoked sender"
            );
            outcome.rejected += 1;
            max_seq = max_seq.max(seq);
            continue;
        }

        let sender_pk = *payload.sender_pubkey.as_bytes();
        let sent_at_unix = payload.sent_at_unix;
        let (app, raw_bytes) = match &mut payload.body {
            MailBody::Envelope(app_env) => (
                std::mem::take(&mut app_env.app),
                std::mem::take(&mut app_env.payload),
            ),
            MailBody::DeviceAddRequest(_) => {
                warn!(
                    seq,
                    msg_id = %hex::encode(env.msg_id),
                    "rejecting DeviceAddRequest delivered on shout lane"
                );
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        };
        drop(payload);

        pending_shouts.push(PendingEnvelope {
            lane: EnvelopeLane::Shout,
            app,
            sender_pk,
            msg_id: env.msg_id,
            sent_at_unix,
            shout_seq: Some(seq),
            pinned: env.pinned,
            payload: raw_bytes,
        });
        max_seq = max_seq.max(seq);
    }

    let batch = env_store.record_and_store_batch_atomic(&pending_shouts, now_unix, Some(max_seq))?;
    outcome.accepted = batch.accepted_count;
    outcome.duplicates = batch.duplicate_count;
    outcome.shout_cursor = batch.shout_cursor;
    for meta in batch.committed {
        outcome.committed.push(CommittedShoutMessage {
            app: meta.app,
            msg_id_hex: meta.msg_id_hex,
            sender_peer_id: meta.sender_pubkey_hex,
            received_at_unix: meta.received_at_unix,
        });
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query};
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use ciborium::Value;
    use hogman_dag::cbor::{
        CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, decode_canonical_value_int_keys,
        encode_canonical_value_int_keys, expect_array, expect_bytes, expect_fixed_bytes,
    };
    use hogman_dag::pobox::POBOX_APP_SHOUT;
    use hogman_dag::{
        AddDeviceOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, LogOp, MemberProfile,
        PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        derive_pen_transport_key, encrypt_directory, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };
    use serde::Deserialize;
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use crate::ops::{load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk};
    use crate::state::PenClientRecord;
    use hogman_test_support::InMemoryHotKeychain;

    const CONTENT_TYPE_CBOR: &str = "application/cbor";

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            hogman_net::ensure_crypto_provider();
            let rnd: [u8; 6] = random_bytes().unwrap();
            let dir = std::env::temp_dir().join(format!("hm-pobox-ops-{tag}-{}", hex::encode(rnd)));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type DirectQueueEntry = ([u8; POBOX_ID_LEN], Vec<u8>);

    #[derive(Default)]
    struct MockPoboxState {
        direct_queues: std::collections::BTreeMap<String, Vec<DirectQueueEntry>>,
        shouts: Vec<(u64, Vec<u8>)>,
        next_shout_seq: u64,
        last_acked: Vec<[u8; POBOX_ID_LEN]>,
        direct_batches_seen: Vec<usize>,
    }

    fn cbor_resp(status: StatusCode, body: Vec<u8>) -> Response {
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_CBOR),
            )],
            body,
        )
            .into_response()
    }

    async fn spawn_mock_pobox_server(
        shared: Arc<Mutex<MockPoboxState>>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        #[derive(Deserialize)]
        struct ShoutsQuery {
            after_seq: Option<u64>,
        }

        let st1 = Arc::clone(&shared);
        let st2 = Arc::clone(&shared);
        let st3 = Arc::clone(&shared);
        let st4 = Arc::clone(&shared);
        let st5 = Arc::clone(&shared);

        let app = Router::new()
            .route(
                "/v2/pens/{gid}/pobox/direct",
                post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st1);
                    async move {
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                        r.finish().unwrap();

                        let mut guard = st.lock().unwrap();
                        guard.direct_batches_seen.push(arr.len());
                        let mut accepted = Vec::new();
                        for item in arr {
                            let raw = expect_bytes(item).unwrap().to_vec();
                            let env = DirectEnvelope::from_canonical_cbor(&raw).unwrap();
                            guard
                                .direct_queues
                                .entry(env.recipient_device_pubkey.to_hex())
                                .or_default()
                                .push((env.msg_id, raw));
                            accepted.push(cbor_bytes(env.msg_id.as_slice()));
                        }
                        let mut resp_map = CborMapBuilder::new();
                        resp_map
                            .insert(1, Value::Array(accepted))
                            .insert(2, Value::Array(Vec::new()));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&resp_map.build()).unwrap(),
                        )
                    }
                })
                .get(
                    move |AxumPath(_gid): AxumPath<String>, headers: axum::http::HeaderMap| {
                        let st = Arc::clone(&st2);
                        async move {
                            let pk_hex = headers
                                .get(crate::registry_client::HEADER_PUBKEY)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_owned();
                            let guard = st.lock().unwrap();
                            let items: Vec<Value> = guard
                                .direct_queues
                                .get(&pk_hex)
                                .map(|q| {
                                    q.iter().map(|(_, raw)| Value::Bytes(raw.clone())).collect()
                                })
                                .unwrap_or_default();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(items));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/pobox/direct/ack",
                post(
                    move |AxumPath(_gid): AxumPath<String>,
                          headers: axum::http::HeaderMap,
                          body: Bytes| {
                        let st = Arc::clone(&st3);
                        async move {
                            let pk_hex = headers
                                .get(crate::registry_client::HEADER_PUBKEY)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_owned();
                            let val = decode_canonical_value_int_keys(&body).unwrap();
                            let mut r = CborMapReader::new(&val).unwrap();
                            let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                            r.finish().unwrap();

                            let mut ids = Vec::new();
                            for item in arr {
                                ids.push(expect_fixed_bytes::<POBOX_ID_LEN>(item).unwrap());
                            }
                            let mut guard = st.lock().unwrap();
                            let mut acked = 0u64;
                            if let Some(q) = guard.direct_queues.get_mut(&pk_hex) {
                                let before = q.len();
                                q.retain(|(id, _)| !ids.contains(id));
                                acked = (before - q.len()) as u64;
                            }
                            guard.last_acked.extend(ids);
                            let mut map = CborMapBuilder::new();
                            map.insert(1, cbor_u64(acked));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/pobox/shouts",
                post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st4);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.next_shout_seq += 1;
                        let seq = guard.next_shout_seq;
                        guard.shouts.push((seq, body.to_vec()));
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(seq));
                        cbor_resp(
                            StatusCode::CREATED,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                })
                .get(
                    move |AxumPath(_gid): AxumPath<String>, Query(q): Query<ShoutsQuery>| {
                        let st = Arc::clone(&st5);
                        async move {
                            let after = q.after_seq.unwrap_or(0);
                            let guard = st.lock().unwrap();
                            let rows: Vec<Value> = guard
                                .shouts
                                .iter()
                                .filter(|(seq, _)| *seq > after)
                                .map(|(seq, raw)| {
                                    Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())])
                                })
                                .collect();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(rows));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), handle)
    }

    struct TestMember {
        sk: Ed25519SecretKey,
        kp: HybridKemKeyPair,
        store: ClientStore,
        _dir: TempDirGuard,
    }

    struct TestPen {
        state: AuthorityState,
        dir: DirectorySnapshot,
        sk_owner: Ed25519SecretKey,
        gmk: Gmk,
        alice: TestMember,
        bob: TestMember,
        _bob_laptop: TestMember,
        charlie_revoked_sk: Ed25519SecretKey,
    }

    fn build_test_pen(registry_url: Url, now_unix: i64) -> TestPen {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();

        let mk_member = |tag: &str| {
            let dir = TempDirGuard::new(tag);
            let store = ClientStore::open(dir.path().to_path_buf()).unwrap();
            let kc = InMemoryHotKeychain::new();
            let seed = load_or_init_master_seed(&kc).unwrap();
            let sk = derive_pen_transport_key(&seed, &group_id);
            let kp = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&kc, group_id, &kp).unwrap();
            (sk, kp, store, dir)
        };

        let (alice_sk, alice_kp, mut alice_store, alice_dir) = mk_member("alice");
        let (bob_sk, bob_kp, mut bob_store, bob_dir) = mk_member("bob");
        let (bob2_sk, bob2_kp, mut bob2_store, bob2_dir) = mk_member("bob2");
        let charlie_sk = Ed25519SecretKey::generate().unwrap();
        let charlie_kp = HybridKemKeyPair::generate().unwrap();

        let gmk1 = Gmk::generate().unwrap();
        let gmk2 = Gmk::generate().unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "testpen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            alice_sk.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob_sk.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-phone".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob2_sk.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            charlie_sk.public_key(),
            MemberProfile {
                handle: "charlie".to_owned(),
                device_name: "charlie-old".to_owned(),
                member_id: None,
            },
        );

        let alice_ek = alice_kp.public_key().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: alice_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: alice_ek.clone(),
                initial_device_pop: sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &alice_ek,
                    &group_id,
                    1,
                    1,
                    &alice_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for (seq, sk, kp) in [
            (2u64, &bob_sk, &bob_kp),
            (3u64, &bob2_sk, &bob2_kp),
            (4u64, &charlie_sk, &charlie_kp),
        ] {
            let ek = kp.public_key().unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &group_id, &ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, &ek, &group_id, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 5,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: charlie_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    2,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        for (st, sk) in [
            (&mut alice_store, &alice_sk),
            (&mut bob_store, &bob_sk),
            (&mut bob2_store, &bob2_sk),
        ] {
            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "testpen".to_owned(),
                "p.hogpen.network".to_owned(),
                sk.public_key(),
                sk_owner.public_key(),
                rec_bundle.pk_recovery,
                state.owner_epoch(),
                state.recovery_epoch(),
                state.gmk_epoch(),
                state.head_seq(),
                state.head_hash(),
                registry_url.clone(),
                vec![],
                Some(dir.clone()),
            );
            st.upsert_pen(rec).unwrap();
            let kc = InMemoryHotKeychain::new();
            store_pen_gmk(&kc, group_id, &gmk2).unwrap();
        }

        TestPen {
            state,
            dir,
            sk_owner,
            gmk: gmk2,
            alice: TestMember {
                sk: alice_sk,
                kp: alice_kp,
                store: alice_store,
                _dir: alice_dir,
            },
            bob: TestMember {
                sk: bob_sk,
                kp: bob_kp,
                store: bob_store,
                _dir: bob_dir,
            },
            _bob_laptop: TestMember {
                sk: bob2_sk,
                kp: bob2_kp,
                store: bob2_store,
                _dir: bob2_dir,
            },
            charlie_revoked_sk: charlie_sk,
        }
    }

    #[tokio::test]
    async fn direct_flow_envelopes_single_device_replay_and_revoked() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let bob_pk = pen.bob.sk.public_key();
        let bob_laptop_pk = pen._bob_laptop.sk.public_key();

        // 1. Send "dm" to "@bob" -> fans out to BOTH bob devices.
        let dm_out = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            "@BOB",
            POBOX_APP_DM,
            b"hello bob".to_vec(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(dm_out.target_devices.len(), 2);
        assert_eq!(dm_out.accepted_msg_ids.len(), 2);
        assert!(dm_out.rejected.is_empty());

        // 2. Non-"dm" app MUST reject @handle fan-out fail-closed and succeed with exact Device!
        let app_payload = b"\x00\x01\xffraw-app-bytes".to_vec();
        assert!(
            send_direct_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                Some(&pen.dir),
                "bob",
                "ci-bot/v1",
                app_payload.clone(),
                now,
            )
            .await
            .is_err(),
            "non-dm app MUST reject @handle fan-out fail-closed"
        );
        let app_out = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            None,
            RecipientTarget::Device(bob_pk),
            "ci-bot/v1",
            app_payload.clone(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(app_out.target_devices, vec![bob_pk]);
        assert_eq!(app_out.accepted_msg_ids.len(), 1);
        assert_eq!(
            mock_state
                .lock()
                .unwrap()
                .direct_queues
                .get(&bob_laptop_pk.to_hex())
                .unwrap()
                .len(),
            1,
            "single-device app send must NOT fan out to bob's second device"
        );

        let replay_snapshot = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .clone();

        // Inject a message from revoked charlie directly into bob's queue.
        let bob_ek = pen.bob.kp.public_key().unwrap();
        let revoked_msg_id = [0x99; POBOX_ID_LEN];
        let mut revoked_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: revoked_msg_id,
            sent_at_unix: now,
            sender_pubkey: pen.charlie_revoked_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: bob_pk,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_DM, b"spoof from revoked".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        revoked_payload.sign(&pen.charlie_revoked_sk).unwrap();
        let revoked_env = seal_direct_mail(&bob_ek, &revoked_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .entry(bob_pk.to_hex())
            .or_default()
            .push((revoked_msg_id, revoked_env));

        // Bob syncs direct inbox.
        let sync_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(sync_out.fetched, 3);
        assert_eq!(sync_out.accepted, 2);
        assert_eq!(sync_out.rejected, 1); // charlie revoked
        assert_eq!(sync_out.acked, 2);

        let env_store = PoboxEnvelopeStore::for_store(&pen.bob.store, gid);
        let dms = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some(POBOX_APP_DM), None, None)
            .unwrap();
        assert_eq!(dms.len(), 1);
        let dm_id = parse_msg_id_hex(&dms[0].msg_id_hex).unwrap();
        assert_eq!(
            env_store
                .load_payload(&dms[0].sender_pubkey_hex, &dm_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"hello bob"
        );

        let ci_msgs = env_store
            .list_filtered(Some(EnvelopeLane::Direct), Some("ci-bot/v1"), None, None)
            .unwrap();
        assert_eq!(ci_msgs.len(), 1);
        let ci_id = parse_msg_id_hex(&ci_msgs[0].msg_id_hex).unwrap();
        assert_eq!(
            env_store
                .load_payload(&ci_msgs[0].sender_pubkey_hex, &ci_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            app_payload.as_slice()
        );

        // Re-deliver duplicates -> rejected from re-persisting AND acked cleanly to drain queue.
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .insert(bob_pk.to_hex(), replay_snapshot);
        let replay_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(replay_out.duplicates_acked, 2);
        assert_eq!(replay_out.accepted, 0);
        assert_eq!(replay_out.acked, 2);
        assert_eq!(env_store.list().unwrap().len(), 2);

        // Sending to revoked handle or revoked device fails closed.
        assert!(
            send_direct_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                Some(&pen.dir),
                "@charlie",
                POBOX_APP_DM,
                b"nope".to_vec(),
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_direct_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                None,
                RecipientTarget::Device(pen.charlie_revoked_sk.public_key()),
                "ci-bot/v1",
                b"{}".to_vec(),
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_direct_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                None,
                RecipientTarget::Device(bob_pk),
                "BAD APP!",
                b"{}".to_vec(),
                now,
            )
            .await
            .is_err()
        );

        server.abort();
    }

    #[tokio::test]
    async fn shout_flow_epoch_skip_pinned_owner_and_malformed_rejection() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        let s1 = send_shout_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"dinner at 6".to_vec(),
            false,
            now,
        )
        .await
        .unwrap();
        assert_eq!(s1.seq, 1);
        assert!(!s1.pinned);

        assert!(
            send_shout_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.gmk,
                POBOX_APP_SHOUT,
                b"fake pin".to_vec(),
                true,
                now,
            )
            .await
            .is_err()
        );

        let s2 = send_shout_envelope(
            &client,
            &pen.sk_owner,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"maintenance tonight".to_vec(),
            true,
            now,
        )
        .await
        .unwrap();
        assert_eq!(s2.seq, 2);
        assert!(s2.pinned);

        // Forged pinned shout signed by non-owner alice.
        let mut forged_pin = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x55; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch(),
                pinned: true,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"forged pin".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        forged_pin.sign(&pen.alice.sk).unwrap();
        mock_state.lock().unwrap().shouts.push((
            3,
            seal_shout_mail(&pen.gmk, &forged_pin)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        // Wrong-epoch shout (epoch 1) skipped without trial decrypt.
        let old_gmk = Gmk::generate().unwrap();
        let mut old_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x66; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"stale epoch".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        old_payload.sign(&pen.alice.sk).unwrap();
        mock_state.lock().unwrap().shouts.push((
            4,
            seal_shout_mail(&old_gmk, &old_payload)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        mock_state
            .lock()
            .unwrap()
            .shouts
            .push((5, vec![0xa1, 0x01, 0x02]));

        let sync_out = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(sync_out.fetched, 5);
        assert_eq!(sync_out.accepted, 2);
        assert_eq!(sync_out.skipped_epoch, 1);
        assert_eq!(sync_out.rejected, 2);
        assert_eq!(sync_out.shout_cursor, 5);

        let shouts = query_local_envelopes(
            pen.bob.store.root_dir(),
            &gid,
            "testpen",
            Some(&pen.dir),
            Some(EnvelopeLane::Shout),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(shouts.len(), 2);
        assert!(!shouts[0].pinned);
        assert_eq!(shouts[0].text.as_deref(), Some("dinner at 6"));
        assert!(shouts[1].pinned);
        assert_eq!(shouts[1].text.as_deref(), Some("maintenance tonight"));

        server.abort();
    }

    #[tokio::test]
    async fn oversize_direct_and_shout_envelopes_rejected_without_truncation() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);

        assert!(
            send_direct_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                Some(&pen.dir),
                "bob",
                POBOX_APP_DM,
                vec![b'x'; MAX_DIRECT_ENVELOPE_BYTES + 1],
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_shout_envelope(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.gmk,
                POBOX_APP_SHOUT,
                vec![b'x'; MAX_SHOUT_ENVELOPE_BYTES + 1],
                false,
                now,
            )
            .await
            .is_err()
        );
        assert!(mock_state.lock().unwrap().direct_batches_seen.is_empty());
        assert!(mock_state.lock().unwrap().shouts.is_empty());

        server.abort();
    }

    #[tokio::test]
    async fn shout_future_epoch_stops_cursor_and_decrypts_after_state_catches_up() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        send_shout_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"current epoch shout".to_vec(),
            false,
            now,
        )
        .await
        .unwrap();

        let future_gmk = Gmk::generate().unwrap();
        let mut future_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x88; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 1,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"future epoch shout".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        future_payload.sign(&pen.alice.sk).unwrap();
        mock_state.lock().unwrap().shouts.push((
            2,
            seal_shout_mail(&future_gmk, &future_payload)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        let out1 = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted, 1);
        assert_eq!(out1.skipped_epoch, 1);
        assert!(out1.needs_layer0_resync);
        assert_eq!(out1.shout_cursor, 1);

        let mut state_v3 = pen.state.clone();
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state_v3.head_seq() + 1,
            prev_hash: state_v3.head_hash(),
            owner_epoch: state_v3.owner_epoch(),
            recovery_epoch: state_v3.recovery_epoch(),
            author: pen.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: pen._bob_laptop.sk.public_key(),
                gmk_epoch: 3,
                key_commit: compute_key_commit(&gid, state_v3.owner_epoch(), 3, &future_gmk),
                recovery_wrap: wrap_gmk(
                    &future_gmk,
                    state_v3.ek_recovery(),
                    &gid,
                    state_v3.owner_epoch(),
                    3,
                    &state_v3.pk_recovery(),
                )
                .unwrap(),
                directory: encrypt_directory(
                    &future_gmk,
                    &gid,
                    state_v3.owner_epoch(),
                    3,
                    3,
                    &pen.sk_owner.public_key(),
                    &pen.dir,
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        state_v3.apply_entry(revoke, None).unwrap();

        let out2 = sync_shouts(
            &client,
            &pen.bob.store,
            &state_v3,
            &future_gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted, 1);
        assert_eq!(out2.skipped_epoch, 0);
        assert!(!out2.needs_layer0_resync);
        assert_eq!(out2.shout_cursor, 2);

        let shouts = query_local_envelopes(
            pen.bob.store.root_dir(),
            &gid,
            "testpen",
            None,
            Some(EnvelopeLane::Shout),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(shouts.len(), 2);
        assert_eq!(shouts[0].text.as_deref(), Some("current epoch shout"));
        assert_eq!(shouts[1].text.as_deref(), Some("future epoch shout"));

        server.abort();
    }

    #[tokio::test]
    async fn bogus_future_epoch_shout_blocks_initially_and_skips_on_retry() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        let bogus_gmk = Gmk::generate().unwrap();
        let mut bogus_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x91; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 99,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"bogus future shout".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        bogus_payload.sign(&pen.alice.sk).unwrap();
        mock_state.lock().unwrap().shouts.push((
            1,
            seal_shout_mail(&bogus_gmk, &bogus_payload)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        let mut valid_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x92; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch(),
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"valid after bogus".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        valid_payload.sign(&pen.alice.sk).unwrap();
        mock_state.lock().unwrap().shouts.push((
            2,
            seal_shout_mail(&pen.gmk, &valid_payload)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        let empty = BTreeSet::new();
        let out1 = sync_shouts_with_options(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
            &empty,
        )
        .await
        .unwrap();
        assert!(out1.needs_layer0_resync);
        assert_eq!(out1.skipped_epoch, 1);
        assert_eq!(out1.accepted, 0);
        assert_eq!(out1.shout_cursor, 0);
        assert_eq!(out1.future_epoch_seqs, BTreeSet::from([1]));

        let mut unseen_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x93; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 1,
                pinned: false,
            },
            body: MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_SHOUT, b"unseen future rotation".to_vec()).unwrap(),
            ),
            sig: Ed25519Signature([0u8; 64]),
        };
        unseen_payload.sign(&pen.alice.sk).unwrap();
        let unseen_gmk = Gmk::from_bytes([0x55; 32]);
        mock_state.lock().unwrap().shouts.push((
            3,
            seal_shout_mail(&unseen_gmk, &unseen_payload)
                .unwrap()
                .to_canonical_cbor()
                .unwrap(),
        ));

        let out2 = sync_shouts_with_options(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
            &out1.future_epoch_seqs,
        )
        .await
        .unwrap();
        assert!(out2.needs_layer0_resync);
        assert_eq!(out2.skipped_epoch, 2);
        assert_eq!(out2.accepted, 1);
        assert_eq!(out2.shout_cursor, 2);
        assert_eq!(out2.future_epoch_seqs, BTreeSet::from([3]));

        let shouts = query_local_envelopes(
            pen.bob.store.root_dir(),
            &gid,
            "testpen",
            None,
            Some(EnvelopeLane::Shout),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(shouts.len(), 1);
        assert_eq!(shouts[0].text.as_deref(), Some("valid after bogus"));

        server.abort();
    }

    #[test]
    fn g5_zeroizing_direct_payload_zeroizes_envelope_on_drop() {
        let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let recipient_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let group_id = hogman_dag::GroupId::generate().unwrap();
        let mk_payload = |body: MailBody| SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x42; POBOX_ID_LEN],
            sent_at_unix: 1_700_000_000,
            sender_pubkey: sender_pk,
            scope: MailScope::Direct {
                recipient_device_pubkey: recipient_pk,
            },
            body,
            sig: Ed25519Signature([0u8; 64]),
        };

        let mut env_wrapped = ZeroizingDirectPayload::new(mk_payload(MailBody::Envelope(
            AppEnvelope::new("ci-bot/v1", b"TOP-SECRET-TOKEN-MATERIAL".to_vec()).unwrap(),
        )));
        assert!(matches!(&env_wrapped.body, MailBody::Envelope(e) if !e.payload.is_empty()));
        env_wrapped.zeroize_body();
        assert!(
            matches!(&env_wrapped.body, MailBody::Envelope(e) if e.app.is_empty() && e.payload.is_empty()),
            "zeroize_body must clear and zeroize AppEnvelope buffer"
        );
        drop(env_wrapped);

        ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.set(0));
        {
            let _on_scope_exit = ZeroizingDirectPayload::new(mk_payload(MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_DM, b"SCOPE-EXIT-SECRET".to_vec()).unwrap(),
            )));
        }
        assert_eq!(ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.get()), 1);

        let early_err = (|| -> anyhow::Result<()> {
            let _on_early_return = ZeroizingDirectPayload::new(mk_payload(MailBody::Envelope(
                AppEnvelope::new(POBOX_APP_DM, b"EARLY-RETURN-SECRET".to_vec()).unwrap(),
            )));
            bail!("simulated validation failure");
        })();
        assert!(early_err.is_err());
        assert_eq!(ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.get()), 2);
    }

    #[tokio::test]
    async fn cc03_concurrent_envelope_delete_vs_sync_cannot_resurrect_wiped_envelope() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let bob_pk = pen.bob.sk.public_key();

        let payload = b"one-shot-envelope-payload-cc03";
        send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            None,
            RecipientTarget::Device(bob_pk),
            "ci-bot/v1",
            payload.to_vec(),
            now,
        )
        .await
        .unwrap();

        let unacked_snapshot = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .clone();
        assert_eq!(unacked_snapshot.len(), 1);
        let (msg_id, _) = unacked_snapshot[0].clone();

        let out1 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted, 1);

        let env_store = PoboxEnvelopeStore::for_store(&pen.bob.store, gid);
        assert!(
            env_store
                .delete(&pen.alice.sk.public_key(), &msg_id)
                .unwrap()
        );
        assert!(env_store.list().unwrap().is_empty());

        // Re-deliver unacked copy: MUST NOT resurrect the zero-wiped envelope!
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .insert(bob_pk.to_hex(), unacked_snapshot);
        let out2 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted, 0);
        assert_eq!(out2.duplicates_acked, 1);
        assert!(
            env_store.list().unwrap().is_empty(),
            "zero-wiped envelope MUST NEVER be resurrected in envelopes/index.json"
        );

        // 8-thread contention against PoboxEnvelopeStore::record_and_store_batch_atomic
        // confirms single-lock replay enforcement accepts zero post-delete duplicates.
        let root_dir = pen.bob.store.root_dir().to_path_buf();
        let sender_pk = *pen.alice.sk.public_key().as_bytes();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let rd = root_dir.clone();
            handles.push(std::thread::spawn(move || {
                let st = PoboxEnvelopeStore::new(rd, gid);
                st.record_and_store_batch_atomic(
                    &[PendingEnvelope {
                        lane: EnvelopeLane::Direct,
                        app: "ci-bot/v1".to_owned(),
                        sender_pk,
                        msg_id,
                        sent_at_unix: now,
                        shout_seq: None,
                        pinned: false,
                        payload: payload.to_vec(),
                    }],
                    now,
                    None,
                )
                .unwrap()
                .accepted_count
            }));
        }
        for h in handles {
            assert_eq!(
                h.join().unwrap(),
                0,
                "concurrent post-delete replay attempts must all accept 0"
            );
        }
        assert!(env_store.list().unwrap().is_empty());

        server.abort();
    }

    fn seal_raw_direct_envelope_for_test(
        recipient_ek: &HybridKemPublicKey,
        group_id: &hogman_dag::GroupId,
        msg_id: [u8; POBOX_ID_LEN],
        sender_device_pubkey: Ed25519PublicKey,
        recipient_device_pubkey: Ed25519PublicKey,
        raw_payload_cbor: &[u8],
    ) -> DirectEnvelope {
        use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
        use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
        use aws_lc_rs::rand::SystemRandom;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        use hogman_dag::pobox::{POBOX_DIRECT_AAD_DOMAIN, POBOX_PAD_BUCKETS};
        use hogman_dag::{
            HYBRID_SEAL_AAD_HASH_DOMAIN, HYBRID_SEAL_KDF_CONTEXT, HybridSealedBox,
            ML_KEM_768_CT_LEN, X25519PublicKey, XCHACHA20_NONCE_LEN, pad_to_buckets,
        };

        let padded = pad_to_buckets(raw_payload_cbor, POBOX_PAD_BUCKETS).unwrap();
        let mut aad = Vec::new();
        aad.extend_from_slice(POBOX_DIRECT_AAD_DOMAIN);
        aad.extend_from_slice(group_id.as_bytes());
        aad.extend_from_slice(&recipient_ek.wrap_alg.as_u16().to_be_bytes());
        aad.extend_from_slice(&msg_id);
        aad.extend_from_slice(sender_device_pubkey.as_bytes());
        aad.extend_from_slice(recipient_device_pubkey.as_bytes());

        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, recipient_ek.ek_mlkem.as_bytes()).unwrap();
        let (ct_raw, ss_mlkem_raw) = mlkem_ek.encapsulate().unwrap();
        let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw.as_ref().try_into().unwrap();
        let ss_mlkem: [u8; 32] = ss_mlkem_raw.as_ref().try_into().unwrap();

        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let eph_pub_raw = eph_priv.compute_public_key().unwrap();
        let eph_x25519_pk = X25519PublicKey::from_slice(eph_pub_raw.as_ref()).unwrap();
        let ss_x25519: [u8; 32] = agreement::agree_ephemeral(
            eph_priv,
            UnparsedPublicKey::new(&X25519, recipient_ek.ek_x25519.as_bytes()),
            (),
            |secret| Ok(secret.try_into().unwrap()),
        )
        .unwrap();

        let mut aad_hasher = blake3::Hasher::new();
        aad_hasher.update(HYBRID_SEAL_AAD_HASH_DOMAIN);
        aad_hasher.update(&aad);
        let aad_hash = *aad_hasher.finalize().as_bytes();

        let mut kdf_input = Vec::new();
        kdf_input.extend_from_slice(&ss_mlkem);
        kdf_input.extend_from_slice(&ss_x25519);
        kdf_input.extend_from_slice(&ct_mlkem);
        kdf_input.extend_from_slice(recipient_ek.ek_mlkem.as_bytes());
        kdf_input.extend_from_slice(eph_x25519_pk.as_bytes());
        kdf_input.extend_from_slice(recipient_ek.ek_x25519.as_bytes());
        kdf_input.extend_from_slice(group_id.as_bytes());
        kdf_input.extend_from_slice(&recipient_ek.wrap_alg.as_u16().to_be_bytes());
        kdf_input.extend_from_slice(&aad_hash);
        let key = blake3::derive_key(HYBRID_SEAL_KDF_CONTEXT, &kdf_input);

        let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes().unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .unwrap();

        let env = DirectEnvelope {
            group_id: *group_id,
            msg_id,
            sender_device_pubkey,
            recipient_device_pubkey,
            sealed: HybridSealedBox {
                wrap_alg: recipient_ek.wrap_alg,
                ct_mlkem,
                eph_x25519_pk,
                nonce,
                ciphertext,
            },
        };
        env.validate().unwrap();
        env
    }

    fn collect_all_files_recursive(root: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_all_files_recursive(&path, out);
                } else if path.is_file() {
                    out.push(path);
                }
            }
        }
    }

    #[tokio::test]
    async fn retired_tags_and_unknown_tag99_fail_closed_zero_leak_and_non_stalling() {
        use std::io;
        use hogman_dag::cbor::{cbor_i64, cbor_u16};
        use hogman_dag::pobox::POBOX_MAIL_DOMAIN;
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        let now = 1_760_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let alice_pk = pen.alice.sk.public_key();
        let bob_pk = pen.bob.sk.public_key();
        let bob_ek = pen.bob.kp.public_key().unwrap();

        let seal_raw_tag_envelope = |tag: u16, msg_id: [u8; POBOX_ID_LEN], canary: &str| {
            let mut scope_map = CborMapBuilder::new();
            scope_map
                .insert(0, cbor_u16(1))
                .insert(1, cbor_bytes(bob_pk.as_bytes().as_slice()));
            let mut body_map = CborMapBuilder::new();
            body_map
                .insert(0, cbor_u16(tag))
                .insert(1, cbor_bytes(canary.as_bytes()));
            let mut unsigned_map = CborMapBuilder::new();
            unsigned_map
                .insert(1, cbor_u16(POBOX_VERSION))
                .insert(2, cbor_bytes(gid.as_bytes().as_slice()))
                .insert(3, cbor_bytes(msg_id.as_slice()))
                .insert(4, cbor_i64(now))
                .insert(5, cbor_bytes(alice_pk.as_bytes().as_slice()))
                .insert(6, scope_map.build())
                .insert(7, body_map.build());
            let unsigned_val = unsigned_map.build();
            let unsigned_cbor = encode_canonical_value_int_keys(&unsigned_val).unwrap();
            let mut sig_msg = Vec::with_capacity(POBOX_MAIL_DOMAIN.len() + unsigned_cbor.len());
            sig_msg.extend_from_slice(POBOX_MAIL_DOMAIN);
            sig_msg.extend_from_slice(&unsigned_cbor);
            let sig = pen.alice.sk.sign(&sig_msg);
            let Value::Map(mut entries) = unsigned_val else {
                unreachable!();
            };
            entries.push((cbor_u64(8), cbor_bytes(sig.as_bytes().as_slice())));
            let payload_cbor = encode_canonical_value_int_keys(&Value::Map(entries)).unwrap();
            seal_raw_direct_envelope_for_test(
                &bob_ek,
                &gid,
                msg_id,
                alice_pk,
                bob_pk,
                &payload_cbor,
            )
        };

        let rejected_cases: Vec<(u16, [u8; POBOX_ID_LEN], String)> = [1u16, 2, 3, 5, 6, 7, 99]
            .into_iter()
            .map(|tag| {
                (
                    tag,
                    [tag as u8; POBOX_ID_LEN],
                    format!("https://hooks.tag{tag}-canary.example/retired-tag{tag}-secret-{tag}"),
                )
            })
            .collect();

        let mut queued_rejected: Vec<([u8; POBOX_ID_LEN], Vec<u8>)> = Vec::new();
        for (tag, msg_id, canary) in &rejected_cases {
            let env = seal_raw_tag_envelope(*tag, *msg_id, canary);
            let err = open_direct_mail(&pen.bob.kp, &gid, &bob_pk, &env, now)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("invalid PO Box MailBody tag {tag}")),
                "expected tag {tag} decode error, got: {err}"
            );
            queued_rejected.push((*msg_id, env.to_canonical_cbor().unwrap()));
        }

        {
            let mut st = mock_state.lock().unwrap();
            let q = st.direct_queues.entry(bob_pk.to_hex()).or_default();
            for item in queued_rejected {
                q.push(item);
            }
        }

        // Enqueue valid tag-8 envelopes AFTER all 7 rejected envelopes (retired tags 1,2,3,5,6,7 + unknown 99).
        send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            None,
            RecipientTarget::Device(bob_pk),
            POBOX_APP_DM,
            b"hello after retired tags".to_vec(),
            now,
        )
        .await
        .unwrap();
        send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            None,
            RecipientTarget::Device(bob_pk),
            "tag-test-app/v1",
            br#"{"status":"ok"}"#.to_vec(),
            now,
        )
        .await
        .unwrap();

        let log_buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let outcome = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();

        assert_eq!(outcome.fetched, rejected_cases.len() + 2);
        assert_eq!(outcome.rejected, rejected_cases.len());
        assert_eq!(outcome.accepted, 2);
        assert_eq!(outcome.acked, 2);
        assert_eq!(outcome.committed.len(), 2);

        let remaining_ids: Vec<[u8; POBOX_ID_LEN]> = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        let expected_remaining: Vec<[u8; POBOX_ID_LEN]> =
            rejected_cases.iter().map(|(_, id, _)| *id).collect();
        assert_eq!(remaining_ids, expected_remaining);

        let captured_logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
        for (tag, _, _) in &rejected_cases {
            assert!(
                captured_logs.contains(&format!("invalid PO Box MailBody tag {tag}")),
                "expected tag-{tag} warning in logs: {captured_logs}"
            );
        }

        let canaries: Vec<String> = rejected_cases
            .iter()
            .flat_map(|(tag, _, canary)| {
                [
                    canary.clone(),
                    format!("tag{tag}-canary.example"),
                    format!("retired-tag{tag}-secret-{tag}"),
                ]
            })
            .collect();
        for canary in &canaries {
            assert!(
                !captured_logs.contains(canary.as_str()),
                "captured tracing logs leaked canary {canary:?}: {captured_logs}"
            );
        }

        let mut state_files = Vec::new();
        collect_all_files_recursive(pen.bob.store.root_dir(), &mut state_files);
        for file_path in state_files {
            let bytes = fs::read(&file_path).unwrap();
            for canary in &canaries {
                assert!(
                    !bytes
                        .windows(canary.len())
                        .any(|w| w == canary.as_bytes()),
                    "file {} leaked canary {canary:?}",
                    file_path.display()
                );
            }
        }

        server.abort();
    }

    #[tokio::test]
    async fn send_direct_outcome_accepted_devices_filters_partial_forged_and_dual_listed_ids() {
        use std::sync::atomic::{AtomicU8, Ordering};

        let now = 1_760_000_000i64;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reg_url = Url::parse(&format!("http://{addr}")).unwrap();
        let pen = build_test_pen(reg_url.clone(), now);
        let bob_desktop_pk = pen.bob.sk.public_key();
        let bob_laptop_pk = pen._bob_laptop.sk.public_key();
        let mode = Arc::new(AtomicU8::new(0));
        let mode_srv = Arc::clone(&mode);

        let app = Router::new().route(
            "/v2/pens/{gid}/pobox/direct",
            post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                let mode = Arc::clone(&mode_srv);
                async move {
                    let val = decode_canonical_value_int_keys(&body).unwrap();
                    let mut r = CborMapReader::new(&val).unwrap();
                    let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                    r.finish().unwrap();

                    let mut envs = Vec::new();
                    for item in arr {
                        let raw = expect_bytes(item).unwrap();
                        envs.push(DirectEnvelope::from_canonical_cbor(raw).unwrap());
                    }

                    let make_rej = |pk: Ed25519PublicKey, msg_id: [u8; POBOX_ID_LEN], reason: &str| {
                        let mut m = CborMapBuilder::new();
                        m.insert(1, cbor_bytes(pk.as_bytes()))
                            .insert(2, cbor_bytes(msg_id))
                            .insert(3, Value::Text(reason.to_owned()));
                        m.build()
                    };

                    let mut accepted = Vec::new();
                    let mut rejected = Vec::new();
                    match mode.load(Ordering::SeqCst) {
                        0 => {
                            for env in &envs {
                                if env.recipient_device_pubkey == bob_desktop_pk {
                                    accepted.push(cbor_bytes(env.msg_id));
                                } else {
                                    rejected.push(make_rej(
                                        env.recipient_device_pubkey,
                                        env.msg_id,
                                        "quota_full",
                                    ));
                                }
                            }
                        }
                        1 => {
                            let forged = [0xfe; POBOX_ID_LEN];
                            accepted.push(cbor_bytes(forged));
                            if let Some(first) = envs
                                .iter()
                                .find(|e| e.recipient_device_pubkey == bob_desktop_pk)
                            {
                                accepted.push(cbor_bytes(first.msg_id));
                                accepted.push(cbor_bytes(first.msg_id));
                            }
                        }
                        2 => {
                            for env in &envs {
                                accepted.push(cbor_bytes(env.msg_id));
                                if env.recipient_device_pubkey == bob_desktop_pk {
                                    rejected.push(make_rej(
                                        env.recipient_device_pubkey,
                                        env.msg_id,
                                        "contradictory_reject",
                                    ));
                                }
                            }
                        }
                        _ => {
                            for env in &envs {
                                rejected.push(make_rej(
                                    env.recipient_device_pubkey,
                                    env.msg_id,
                                    "all_rejected",
                                ));
                            }
                        }
                    }

                    let mut resp_map = CborMapBuilder::new();
                    resp_map
                        .insert(1, Value::Array(accepted))
                        .insert(2, Value::Array(rejected));
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
                        encode_canonical_value_int_keys(&resp_map.build()).unwrap(),
                    )
                }
            }),
        );

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = RegistryClient::new(reg_url, true).unwrap();

        mode.store(0, Ordering::SeqCst);
        let out0 = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            RecipientTarget::Handle("bob".to_owned()),
            POBOX_APP_DM,
            b"partial".to_vec(),
            now,
        )
        .await
        .unwrap();
        assert_eq!(out0.target_devices.len(), 2);
        assert_eq!(out0.accepted_devices, vec![bob_desktop_pk]);
        assert_eq!(out0.rejected.len(), 1);
        assert_eq!(out0.rejected[0].recipient_device_pubkey, bob_laptop_pk);

        mode.store(1, Ordering::SeqCst);
        let out1 = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            RecipientTarget::Handle("bob".to_owned()),
            POBOX_APP_DM,
            b"forged".to_vec(),
            now + 1,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted_devices, vec![bob_desktop_pk]);

        mode.store(2, Ordering::SeqCst);
        let out2 = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            RecipientTarget::Handle("bob".to_owned()),
            POBOX_APP_DM,
            b"both".to_vec(),
            now + 2,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted_devices, vec![bob_laptop_pk]);

        mode.store(3, Ordering::SeqCst);
        let out3 = send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            RecipientTarget::Handle("bob".to_owned()),
            POBOX_APP_DM,
            b"none".to_vec(),
            now + 3,
        )
        .await
        .unwrap();
        assert!(out3.accepted_devices.is_empty());

        server.abort();
    }

    #[tokio::test]
    async fn sync_shouts_and_direct_inbox_migrate_legacy_v1_files_before_polling() {
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (reg_url, srv_handle) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let now = 1_750_000_000i64;
        let pen = build_test_pen(reg_url.clone(), now);
        let client = RegistryClient::new(reg_url, true).unwrap();
        let gid = pen.state.group_id();

        // Seed two shouts on the mock registry (seq 1 and seq 2).
        send_shout_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"seq 1 already seen in v0.2.14".to_vec(),
            false,
            now - 20,
        )
        .await
        .unwrap();
        send_shout_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"seq 2 new after upgrade".to_vec(),
            false,
            now - 10,
        )
        .await
        .unwrap();

        // Seed Bob's disk with a legacy v0.2.14 inbox.json holding shout_cursor = 1 and a DM.
        let legacy_dm_id = [0x31u8; POBOX_ID_LEN];
        let legacy_inbox_path = pen
            .bob
            .store
            .root_dir()
            .join("pobox")
            .join(gid.to_hex())
            .join("inbox.json");
        crate::state::atomic_write_private(
            &legacy_inbox_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "shout_cursor": 1,
                "entries": [{
                    "kind": "direct_text",
                    "sender_pubkey_hex": pen.alice.sk.public_key().to_hex(),
                    "msg_id_hex": hex::encode(legacy_dm_id),
                    "sent_at_unix": now - 30,
                    "received_at_unix": now - 25,
                    "body_text": "legacy dm before sync"
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // `sync_shouts` must migrate legacy inbox.json FIRST (preserving shout_cursor = 1),
        // so it only fetches seq 2 (not seq 1) and wipes inbox.json!
        let shout_out = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(shout_out.fetched, 1);
        assert_eq!(shout_out.accepted, 1);
        assert_eq!(shout_out.shout_cursor, 2);
        assert!(!legacy_inbox_path.exists());

        let env_store = PoboxEnvelopeStore::for_store(&pen.bob.store, gid);
        assert_eq!(
            env_store
                .load_payload(&pen.alice.sk.public_key().to_hex(), &legacy_dm_id)
                .unwrap()
                .unwrap()
                .as_slice(),
            b"legacy dm before sync"
        );

        // Also seed a legacy sent_dms.json and verify `sync_direct_inbox` migrates & wipes it.
        let legacy_sent_path = pen
            .bob
            .store
            .root_dir()
            .join("pobox")
            .join(gid.to_hex())
            .join("sent_dms.json");
        crate::state::atomic_write_private(
            &legacy_sent_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "msg_id_hex": hex::encode([0x41u8; POBOX_ID_LEN]),
                    "recipient": "alice",
                    "sent_at_unix": now - 15,
                    "body_text": "legacy sent echo",
                    "delivered_devices": 1
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert!(!legacy_sent_path.exists());
        let sent = env_store.list_sent().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].body_text, "legacy sent echo");

        srv_handle.abort();
    }

    #[tokio::test]
    async fn sync_direct_inbox_and_shouts_survive_corrupt_legacy_inbox_and_clean_agent_results() {
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (reg_url, srv_handle) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let now = 1_750_000_000i64;
        let pen = build_test_pen(reg_url.clone(), now);
        let client = RegistryClient::new(reg_url, true).unwrap();
        let gid = pen.state.group_id();

        let bob_pobox_dir = pen.bob.store.root_dir().join("pobox").join(gid.to_hex());
        let corrupt_inbox_path = bob_pobox_dir.join("inbox.json");
        let valid_sent_path = bob_pobox_dir.join("sent_dms.json");
        let agent_results_dir = bob_pobox_dir.join("agent_results");

        // Seed corrupt legacy inbox.json, valid legacy sent_dms.json, and retired agent_results/.
        crate::state::atomic_write_private(&corrupt_inbox_path, b"{corrupt-v1-inbox").unwrap();
        crate::state::atomic_write_private(
            &valid_sent_path,
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "msg_id_hex": hex::encode([0x51u8; POBOX_ID_LEN]),
                    "recipient": "alice",
                    "sent_at_unix": now - 15,
                    "body_text": "valid sent echo while inbox is corrupt",
                    "delivered_devices": 1
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::create_dir_all(&agent_results_dir).unwrap();
        let retired_blob = agent_results_dir.join("legacy_result.bin");
        let canary = b"RETIRED-AGENT-RESULT-CANARY-BYTES";
        fs::write(&retired_blob, canary).unwrap();
        let observer = pen.bob.store.root_dir().join("agent-result-observer");
        fs::hard_link(&retired_blob, &observer).unwrap();

        // Alice sends a fresh v2 direct DM and a fresh v2 shout.
        send_direct_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            Some(&pen.dir),
            RecipientTarget::Handle("bob".to_owned()),
            POBOX_APP_DM,
            b"new v2 direct mail despite corrupt legacy inbox".to_vec(),
            now,
        )
        .await
        .unwrap();
        send_shout_envelope(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            POBOX_APP_SHOUT,
            b"new v2 shout despite corrupt legacy inbox".to_vec(),
            false,
            now,
        )
        .await
        .unwrap();

        // Both sync_direct_inbox and sync_shouts MUST succeed without blocking new mail.
        let direct_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(direct_out.accepted, 1);
        assert_eq!(direct_out.acked, 1);

        let shout_out = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(shout_out.accepted, 1);

        // Corrupt inbox.json stays untouched; valid sent_dms.json migrated & wiped;
        // retired agent_results/ zero-wiped & removed; both new v2 envelopes stored!
        assert_eq!(fs::read(&corrupt_inbox_path).unwrap(), b"{corrupt-v1-inbox");
        assert!(!valid_sent_path.exists());
        assert!(!agent_results_dir.exists());
        let obs_bytes = fs::read(&observer).unwrap();
        assert_eq!(obs_bytes.len(), canary.len());
        assert!(
            obs_bytes.iter().all(|&b| b == 0),
            "retired agent_results blob must be zero-wiped before unlink"
        );

        let env_store = PoboxEnvelopeStore::for_store(&pen.bob.store, gid);
        assert_eq!(env_store.list().unwrap().len(), 2);
        let sent = env_store.list_sent().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].body_text, "valid sent echo while inbox is corrupt");

        srv_handle.abort();
    }
}
