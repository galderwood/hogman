//! Pen lifecycle command handlers: `init`, `kick`, and `recover`.

use std::io::BufRead;
use std::path::PathBuf;

use anyhow::bail;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, RecoveryPhrase, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
    compute_key_commit, derive_pen_transport_key, encrypt_directory, sign_device_pop, wrap_gmk,
};

use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    assert_owner_transport_key_separation, find_reactivated_devices_on_rollback,
    format_reactivated_devices_warning, load_authority_state_from_file_with_pin,
    validate_control_plane_url,
};

use super::sync::sync_authority_state_from_registry;
use super::{
    CliContext, load_or_init_master_seed, load_owner_secret_key, parse_and_validate_relays,
    store_device_hybrid_kem, store_pen_gmk,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_init(
    ctx: &CliContext,
    pen: String,
    name: String,
    apex: String,
    handle: String,
    device_name: String,
    registry: Url,
    relays: Vec<Url>,
    is_host: bool,
    offline: bool,
) -> anyhow::Result<()> {
    validate_pen_slug(&pen)?;
    validate_pen_apex(&apex)?;
    validate_control_plane_url("registry", &registry, ctx.allow_insecure_http)?;
    for relay in &relays {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;

    let sk_owner = Ed25519SecretKey::generate()?;
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )?;
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &group_id);
    assert_owner_transport_key_separation(&sk_owner, &sk_transport)?;

    let dev_kem = HybridKemKeyPair::generate()?;
    let dev_ek = dev_kem.public_key()?;
    let dev_pop = sign_device_pop(&sk_transport, &group_id, &dev_ek)?;

    let gmk = Gmk::generate()?;
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let dev_wrap = wrap_gmk(
        &gmk,
        &dev_ek,
        &group_id,
        1,
        1,
        &sk_transport.public_key(),
    )?;
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )?;

    let mut dir_snap = DirectorySnapshot {
        pen_name: name,
        pen_slug: pen.clone(),
        ..Default::default()
    };
    dir_snap.members.insert(
        sk_transport.public_key(),
        MemberProfile {
            handle,
            device_name,
        },
    );
    let enc_dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &dir_snap,
    )?;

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
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: sk_transport.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: is_host,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(&sk_owner)?;

    // Verify locally against the formal V2 AuthorityState reducer before persisting!
    let state_check = AuthorityState::from_genesis(genesis.clone())?;
    let genesis_hash = state_check.genesis_hash();
    state_check.verify_genesis_and_epoch_pin(&genesis_hash, &sk_owner.public_key(), 1)?;
    let pending = store.persist_pending_op(&genesis)?;

    keychain.store_secret(
        &KeychainSlot::owner_key(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        sk_owner.as_bytes(),
    )?;
    store_device_hybrid_kem(&keychain, group_id, &dev_kem)?;
    store_pen_gmk(&keychain, group_id, &gmk)?;

    let mut effective_relays = relays;
    let mut registry_synced = false;
    if !offline {
        let client = RegistryClient::new(registry.clone(), ctx.allow_insecure_http)?;
        let create_resp = client.create_pen(&sk_owner, &genesis, &[]).await?;
        store.clear_pending_op(&group_id, genesis.body.seq)?;
        let registry_relays = parse_and_validate_relays(
            &create_resp.allowed_relay_urls,
            ctx.allow_insecure_http,
        )?;
        if effective_relays.is_empty() {
            effective_relays = registry_relays;
        }
        registry_synced = true;
    }

    let relay_url_out = effective_relays.first().map(Url::to_string);
    let mut rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        pen.clone(),
        apex.clone(),
        sk_transport.public_key(),
        sk_owner.public_key(),
        rec_bundle.pk_recovery,
        state_check.owner_epoch(),
        state_check.recovery_epoch(),
        state_check.gmk_epoch(),
        state_check.head_seq(),
        pending.entry_hash,
        registry.clone(),
        effective_relays,
        Some(dir_snap),
    );
    rec.set_gmk(gmk)?;
    store.upsert_pen(rec)?;
    store.save_pen_authority_log(&state_check)?;

    let words = rec_bundle.phrase.to_phrase_string();
    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": group_id.to_hex(),
                "genesis_hash": genesis_hash.to_hex(),
                "pk_owner": sk_owner.public_key().to_hex(),
                "device_pubkey": sk_transport.public_key().to_hex(),
                "pk_recovery": rec_bundle.pk_recovery.to_hex(),
                "pen_slug": pen,
                "pen_apex": apex,
                "recovery_phrase": &*words,
                "registry_url": registry.to_string(),
                "relay_url": relay_url_out,
                "registry_synced": registry_synced,
            }))?
        );
    } else {
        println!("Initialized pen '{pen}' (GroupID: {})", group_id.to_hex());
        if registry_synced {
            println!("Genesis committed to registry {} (seq=1).", registry);
        } else {
            println!("Genesis op persisted locally for exact-byte POST (seq=1, offline).");
        }
        println!("Write down your 24-word offline recovery phrase (shown ONCE):");
        println!("  {}", &*words);
    }
    Ok(())
}

pub(super) async fn run_kick(
    ctx: &CliContext,
    pen: String,
    device: String,
    confirm: bool,
) -> anyhow::Result<()> {
    if !confirm {
        bail!(
            "RevokeDevice is a high-privilege Owner mutation; pass --confirm to proceed"
        );
    }
    let target_pk = Ed25519PublicKey::from_hex(&device)?;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let Some(rec) = store.find_by_slug(&pen).cloned() else {
        bail!("pen '{pen}' not found");
    };
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;

    let client = RegistryClient::new(rec.registry_url.clone(), ctx.allow_insecure_http)?;
    let (mut state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_owner, &rec.group_id).await?;

    if !state.active_devices().contains_key(&target_pk) {
        bail!(
            "device {} is not an active device in pen '{}'",
            target_pk.to_hex(),
            rec.pen_slug
        );
    }

    let new_gmk = Gmk::generate()?;
    let owner_epoch = state.owner_epoch();
    let next_gmk_epoch = state.max_seen_gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let key_commit = compute_key_commit(&rec.group_id, owner_epoch, next_gmk_epoch, &new_gmk);
    let recovery_wrap = wrap_gmk(
        &new_gmk,
        state.ek_recovery(),
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        &state.pk_recovery(),
    )?;

    let mut dir_snap = rec.directory.clone().unwrap_or_else(|| DirectorySnapshot {
        pen_name: rec.pen_slug.clone(),
        pen_slug: rec.pen_slug.clone(),
        ..Default::default()
    });
    dir_snap.members.remove(&target_pk);
    let enc_dir = encrypt_directory(
        &new_gmk,
        &rec.group_id,
        owner_epoch,
        next_gmk_epoch,
        next_seq,
        &sk_owner.public_key(),
        &dir_snap,
    )?;

    let revoke_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: rec.group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(state.ek_recovery().wrap_alg),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: target_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap,
            directory: enc_dir,
        })),
    }
    .sign(&sk_owner)?;

    state.apply_entry(revoke_entry.clone(), None)?;

    // Wrap rotated GMK to every remaining active device (excluding the revoked device).
    let mut wraps = Vec::with_capacity(state.active_devices().len());
    for (dev_pk, dev_rec) in state.active_devices() {
        let wrapped = wrap_gmk(
            &new_gmk,
            &dev_rec.ek,
            &rec.group_id,
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
        )?;
        wraps.push(WrapUpload::from_wrapped_gmk(
            owner_epoch,
            next_gmk_epoch,
            dev_pk,
            &wrapped,
        )?);
    }

    store.persist_pending_op(&revoke_entry)?;
    client
        .append_entry(&sk_owner, &rec.group_id, &revoke_entry, None, &wraps)
        .await?;
    store.clear_pending_op(&rec.group_id, revoke_entry.body.seq)?;
    let registry_synced = true;

    store_pen_gmk(&keychain, rec.group_id, &new_gmk)?;
    let mut updated_rec = store
        .get_pen(&rec.group_id)
        .cloned()
        .unwrap_or_else(|| rec.clone());
    updated_rec.head_seq = state.head_seq();
    updated_rec.head_hash = state.head_hash();
    updated_rec.gmk_epoch = state.gmk_epoch();
    updated_rec.directory = Some(dir_snap);
    store.upsert_pen(updated_rec)?;
    store.save_pen_authority_log(&state)?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "revoked_device": target_pk.to_hex(),
                "gmk_epoch": next_gmk_epoch,
                "gmk_rotated": true,
                "entry_seq": revoke_entry.body.seq,
                "registry_synced": registry_synced,
            }))?
        );
    } else {
        println!(
            "Revoked device {} in pen '{}' (GroupID: {}, seq: {}, new GMK epoch: {}, registry_synced: {})",
            target_pk.to_hex(),
            rec.pen_slug,
            rec.group_id.to_hex(),
            revoke_entry.body.seq,
            next_gmk_epoch,
            registry_synced,
        );
    }
    Ok(())
}

pub(super) fn run_recover(
    ctx: &CliContext,
    pen: String,
    rollback_to_seq: u64,
    authority_log: Option<PathBuf>,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let Some(rec) = store.find_by_slug(&pen).cloned() else {
        bail!("pen '{pen}' not found");
    };
    eprintln!("Enter 24-word BIP-39 recovery phrase on stdin:");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let phrase = RecoveryPhrase::parse(line.trim())?;
    line.zeroize();

    let derived = phrase.derive_secrets();
    if derived.pk_recovery() != rec.pk_recovery {
        bail!(
            "derived recovery public key does not match pinned pk_recovery for pen '{pen}'"
        );
    }

    let loaded_state = match authority_log {
        Some(ref path) => {
            let st = load_authority_state_from_file_with_pin(
                path,
                &rec.genesis_hash,
                &rec.genesis_pk_owner,
                rec.min_owner_epoch,
            )?;
            rec.verify_authority_state(&st)?;
            Some(st)
        }
        None => store.load_pen_authority_log(&rec.group_id)?,
    };
    let reactivated = match loaded_state {
        Some(ref st) => find_reactivated_devices_on_rollback(
            st,
            rollback_to_seq,
            rec.directory.as_ref(),
        )?,
        None => Vec::new(),
    };
    let warning = format_reactivated_devices_warning(&reactivated, rollback_to_seq);

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pen_slug": rec.pen_slug,
                "group_id": rec.group_id.to_hex(),
                "owner_epoch": rec.owner_epoch,
                "next_owner_epoch": rec.owner_epoch + 1,
                "rollback_to_seq": rollback_to_seq,
                "reactivated_devices": reactivated,
                "warning": warning,
            }))?
        );
    } else {
        println!(
            "Verified pinned pk_recovery for pen '{}' (owner_epoch={} -> {}, rollback_to_seq={rollback_to_seq}).",
            rec.pen_slug,
            rec.owner_epoch,
            rec.owner_epoch + 1
        );
        if let Some(msg) = warning {
            println!("\n{msg}");
        }
    }
    Ok(())
}
