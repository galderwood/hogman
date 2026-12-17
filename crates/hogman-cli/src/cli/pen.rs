//! Pen lifecycle command handlers: `init` and `recover`.

use std::io::BufRead;
use std::path::PathBuf;

use anyhow::bail;
use url::Url;
use zeroize::Zeroize;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RecoveryPhrase,
    SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, derive_pen_transport_key,
    encrypt_directory, normalize_member_handle, sign_device_pop,
    sign_genesis_freshness_attestation, sign_pen_slug_binding, validate_directory_display_str,
    wrap_gmk,
};

use crate::ops::{
    canonical_relay_url_str, collect_directory_relay_urls, mint_and_store_freshness_attestation,
    mint_freshness_attestation_for_state, resolve_pen, set_pen_relays, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    assert_owner_transport_key_separation, find_reactivated_devices_on_rollback,
    format_reactivated_devices_warning, is_loopback_control_plane_host,
    load_authority_state_from_file_with_pin, validate_control_plane_url,
};

use super::terminal::default_device_name;
use super::{
    CliContext, PenCommand, load_or_init_master_seed, parse_and_validate_relays,
    store_device_hybrid_kem, store_pen_gmk,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_init(
    ctx: &CliContext,
    pen: String,
    name: String,
    apex: String,
    handle: String,
    device_name: Option<String>,
    registry: Url,
    relays: Vec<Url>,
    server: bool,
    offline: bool,
    no_service: bool,
    no_browser_setup: bool,
) -> anyhow::Result<()> {
    validate_pen_slug(&pen)?;
    validate_pen_apex(&apex)?;
    validate_directory_display_str("pen_name", &name)?;
    let handle = normalize_member_handle(&handle)?;
    let device_name = device_name.unwrap_or_else(default_device_name);
    validate_directory_display_str("device_name", &device_name)?;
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

    if relays.len() > hogman_dag::MAX_DIRECTORY_RELAY_URLS {
        bail!(
            "too many --relay URLs: got {}, maximum allowed is {}",
            relays.len(),
            hogman_dag::MAX_DIRECTORY_RELAY_URLS
        );
    }
    let dir_relay_urls = if ctx.allow_insecure_http {
        let signable: Vec<Url> = relays
            .iter()
            .filter(|u| !(u.scheme() == "http" && is_loopback_control_plane_host(u)))
            .cloned()
            .collect();
        collect_directory_relay_urls(&signable)?
    } else {
        collect_directory_relay_urls(&relays)?
    };
    let pen_slug_binding = sign_pen_slug_binding(&sk_owner, group_id, 1, &pen)?;
    let mut dir_snap = DirectorySnapshot {
        pen_name: name,
        pen_slug: pen.clone(),
        pen_slug_binding: Some(pen_slug_binding.clone()),
        allowed_relay_urls: dir_relay_urls.clone(),
        ..Default::default()
    };
    dir_snap.members.insert(
        sk_transport.public_key(),
        MemberProfile {
            handle: handle.clone(),
            device_name: device_name.clone(),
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

    let genesis_freshness =
        sign_genesis_freshness_attestation(&rec_bundle.sk_recovery, group_id, unix_now_secs())?;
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
            initial_device_is_host: server,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: genesis_freshness,
        })),
    }
    .sign(&sk_owner)?;

    // Verify locally against the formal V2 AuthorityState reducer before persisting!
    let state_check = AuthorityState::from_genesis(genesis.clone())?;
    let genesis_hash = state_check.genesis_hash();
    state_check.verify_genesis_and_epoch_pin(&genesis_hash, &sk_owner.public_key(), 1)?;
    state_check.verify_pen_slug_binding(&pen_slug_binding)?;
    // M1: Mint a fresh 90-day recovery-signed FreshnessAttestation while `sk_recovery` is live.
    let freshness_att =
        mint_freshness_attestation_for_state(&rec_bundle.sk_recovery, &state_check, unix_now_secs())?;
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
    let owner_signed_relays = if dir_relay_urls.is_empty() {
        Vec::new()
    } else {
        parse_and_validate_relays(&dir_relay_urls, false)?
    };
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
    rec.record_verified_authority_head(&state_check);
    rec.owner_signed_relay_urls = owner_signed_relays;
    rec.pen_slug_binding = Some(pen_slug_binding);
    rec.freshness_attestation = Some(freshness_att);
    rec.is_host = server;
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
                "handle": handle,
                "device_name": device_name,
                "is_host": server,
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

    super::service::maybe_auto_setup_after_enrollment(
        ctx,
        offline,
        no_service,
        no_browser_setup,
        true,
        server,
    );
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
    if let Some(ref st) = loaded_state
        && derived.pk_recovery() == st.pk_recovery()
    {
        let _ = mint_and_store_freshness_attestation(
            &mut store,
            &rec.group_id,
            derived.sk_recovery(),
            st,
            unix_now_secs(),
        )?;
    }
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

pub(super) async fn run_pen(ctx: &CliContext, action: PenCommand) -> anyhow::Result<()> {
    match action {
        PenCommand::Relays { pen } => {
            let store = ClientStore::open(ctx.state_dir.clone())?;
            let rec = resolve_pen(&store, &pen)?;
            let owner_signed: Vec<String> = rec
                .owner_signed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();
            let active: Vec<String> = rec
                .allowed_relay_urls
                .iter()
                .map(canonical_relay_url_str)
                .collect();
            let using_owner_signed = !owner_signed.is_empty();

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "group_id": rec.group_id.to_hex(),
                        "pen_slug": rec.pen_slug,
                        "owner_signed_relay_urls": owner_signed,
                        "active_relay_urls": active,
                        "using_owner_signed_relays": using_owner_signed,
                    }))?
                );
            } else {
                println!("Pen '{}' (GroupID: {}):", rec.pen_slug, rec.group_id.to_hex());
                if owner_signed.is_empty() {
                    println!("  Owner-signed relays: (none — using unsigned registry relays)");
                } else {
                    println!("  Owner-signed relays (authoritative):");
                    for url in &owner_signed {
                        println!("    - {url}");
                    }
                }
                if active.is_empty() {
                    println!("  Active/registry relays: (none)");
                } else {
                    println!("  Active/registry relays:");
                    for url in &active {
                        println!("    - {url}");
                    }
                }
            }
            Ok(())
        }
        PenCommand::SetRelays {
            pen,
            relays,
            clear,
            offline,
        } => {
            if !clear && relays.is_empty() {
                bail!("pass at least one --relay <https-url> or pass --clear to clear owner-signed relays");
            }
            let validated_display = if clear {
                Vec::new()
            } else {
                collect_directory_relay_urls(&relays)?
            };
            if !ctx.json {
                if clear {
                    println!(
                        "Clearing owner-signed relay URL allowlist for pen '{pen}' (signing empty list)."
                    );
                } else {
                    println!("Signing owner-authoritative relay URL allowlist for pen '{pen}':");
                    for url in &validated_display {
                        println!("  - {url}");
                    }
                }
            }

            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let out = set_pen_relays(
                &mut store,
                &keychain,
                &pen,
                if clear { &[] } else { &relays },
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if out.owner_signed_relay_urls.is_empty() {
                println!(
                    "Published cleared owner-signed relay list for pen '{}' (dir_seq={}, {}).",
                    out.pen_slug,
                    out.dir_seq,
                    if out.registry_synced {
                        "synced to registry"
                    } else {
                        "offline"
                    }
                );
            } else {
                println!(
                    "Published {} owner-signed relay URL(s) for pen '{}' (dir_seq={}, {}).",
                    out.owner_signed_relay_urls.len(),
                    out.pen_slug,
                    out.dir_seq,
                    if out.registry_synced {
                        "synced to registry"
                    } else {
                        "offline"
                    }
                );
            }
            Ok(())
        }
    }
}
