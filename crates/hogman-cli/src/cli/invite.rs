//! 1-key `hoginv_` invite and join command handlers (`hogman invite` and `hogman join`).

use std::io::{BufRead, IsTerminal};
use std::path::Path;

use anyhow::{Context, bail};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, EntryHash, GroupId, HybridKemKeyPair, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, SigAlg, decrypt_invite_bundle,
    derive_invite_verify_code, derive_pen_transport_key, format_verify_code,
    normalize_member_handle, parse_invite_token,
};

use crate::native_host::{OFFICIAL_CHROME_WEB_STORE_URL, OFFICIAL_FIREFOX_ADDONS_URL};
use crate::ops::{create_invite, parse_invite_id_hex, unix_now_secs};
use crate::registry_client::{RegistryClient, redact_invite_tokens};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, PendingInviteOwnerPin, validate_control_plane_url,
};

use super::terminal::{default_device_name, read_secret_line_no_echo, sanitize_cli_display};
use super::{
    CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, load_or_init_master_seed,
    parse_and_validate_relays, store_device_hybrid_kem,
};

/// Exact `#4380` / `#4419` warning emitted when a positional `hoginv_` invite key is passed via argv.
pub const POSITIONAL_INVITE_ARGV_WARNING: &str = "Warning: passing invite key on the command line is visible to other users of this machine and saved in shell history. Run `hogman join` without the key or use `--stdin` on shared machines.";

#[derive(serde::Serialize)]
struct JoinOutput {
    group_id: String,
    genesis_hash: String,
    pk_owner: String,
    invite_id: String,
    device_pubkey: String,
    handle: String,
    device_name: String,
    requested_server: bool,
    verify_code: String,
    min_owner_epoch: u64,
    registry_synced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    submit_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    submission_cbor_hex: Option<String>,
}

pub(super) struct JoinCommandArgs {
    pub invite_token: Option<String>,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub server: bool,
    pub stdin: bool,
    pub registry: Url,
    pub offline: bool,
    pub no_service: bool,
    pub no_browser_setup: bool,
    pub group_id: Option<String>,
    pub genesis_hash: Option<String>,
    pub pk_owner: Option<String>,
    pub invite_id: Option<String>,
    pub relays: Vec<Url>,
    pub pen: Option<String>,
    pub apex: String,
}

struct PreparedJoin {
    group_id: GroupId,
    genesis_hash: EntryHash,
    pk_owner: Ed25519PublicKey,
    invite_id: InviteId,
    pen_slug: String,
    device_pubkey: Ed25519PublicKey,
    handle: String,
    device_name: String,
    requested_server: bool,
    verify_code: String,
    min_owner_epoch: u64,
    submit_token: hogman_dag::SubmitToken,
    submission: InviteSubmission,
    previous_device_hybrid_kem: Option<Zeroizing<Vec<u8>>>,
}

pub(super) async fn run_invite(
    ctx: &CliContext,
    pen: String,
    for_handle: Option<String>,
    ttl_secs: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let out = create_invite(
        &mut store,
        &keychain,
        &pen,
        for_handle.as_deref(),
        ttl_secs,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "genesis_hash": out.genesis_hash.to_hex(),
                "pk_owner": out.pk_owner.to_hex(),
                "invite_id": out.invite_id.to_hex(),
                "expires_at_unix": out.expires_at_unix,
                "pinned_handle": out.pinned_handle,
                "registry_synced": out.registry_synced,
                "invite_token_oob": &*out.invite_token_oob,
            }))?
        );
    } else {
        println!(
            "Created 1-key invite for pen '{}' (invite_id: {}, expires_at: {}, {})",
            out.pen_slug,
            out.invite_id.to_hex(),
            out.expires_at_unix,
            if out.registry_synced {
                "registered on hogman-registry"
            } else {
                "offline"
            }
        );
        if let Some(ref pinned) = out.pinned_handle {
            println!("  Pinned handle (--for): {pinned}");
        }
        println!("  Invite key: {}", &*out.invite_token_oob);
        println!("Share this single invite key out-of-band with the joiner.");
    }
    Ok(())
}

pub(super) async fn run_join(ctx: &CliContext, args: JoinCommandArgs) -> anyhow::Result<()> {
    run_join_inner(ctx, args)
        .await
        .map_err(|err| anyhow::anyhow!("{}", redact_invite_tokens(&format!("{err:#}"))))
}

async fn run_join_inner(ctx: &CliContext, mut args: JoinCommandArgs) -> anyhow::Result<()> {
    let raw_token = read_invite_token(args.invite_token.take(), args.stdin).await?;
    let secret = parse_invite_token(&raw_token).context("invalid 1-key invite token")?;
    drop(raw_token);

    if args.offline {
        return run_join_offline(ctx, &secret, args);
    }

    validate_control_plane_url("registry", &args.registry, ctx.allow_insecure_http)?;

    let invite_id = secret.invite_id();
    let fetch_token = secret.fetch_token();
    let submit_token = secret.submit_token();
    let bind_key = secret.bind_key();

    // Step 1: Read-only bundle fetch via fetch_token (NEVER burns the invite).
    let fetch_client = RegistryClient::new(args.registry.clone(), ctx.allow_insecure_http)?;
    let enc_bundle = fetch_client
        .fetch_invite_bundle(&invite_id, &fetch_token)
        .await?;

    // Step 2: Decrypt & verify owner-encrypted InviteBundle locally (enforces expiry/TTL <= 7d).
    let now_unix = unix_now_secs();
    let bundle = decrypt_invite_bundle(&secret, &invite_id, &enc_bundle, now_unix)?;

    // Fail closed BEFORE generating/overwriting local KEM keys or burning the invite if this
    // device already belongs to this pen (or holds a Quarantined/Frozen record for it).
    ensure_joinable_pen_state(&ctx.state_dir, &bundle.group_id, &bundle.pen_slug)?;

    // Validate bundle URLs and pin bundle fields (never let registry overwrite them per #4369 #6).
    let bundle_registry_url = match bundle.registry_url {
        Some(ref raw_reg) => {
            let parsed =
                Url::parse(raw_reg).with_context(|| format!("invalid bundle registry_url {raw_reg:?}"))?;
            validate_control_plane_url("bundle.registry_url", &parsed, ctx.allow_insecure_http)?;
            Some(parsed)
        }
        None => None,
    };
    let effective_registry = bundle_registry_url.unwrap_or(args.registry);
    let validated_relays = parse_and_validate_relays(&bundle.relay_urls, ctx.allow_insecure_http)?;
    let owner_sig_verified = bundle.has_verified_owner_signature(&invite_id);
    // #4487: Never trust an unsigned InviteBundle's owner_epoch or active_pk_owner; cap
    // unsigned invites to epoch 1 so a forged unsigned bundle cannot self-brick the invitee.
    let active_pk_owner = if owner_sig_verified {
        bundle.effective_active_pk_owner()
    } else {
        bundle.pk_owner
    };
    let bundle_owner_epoch = if owner_sig_verified {
        bundle.owner_epoch.max(1)
    } else {
        1
    };
    let bundle_owner_dir_seq = if owner_sig_verified {
        bundle.owner_dir_seq
    } else {
        0
    };
    if !validated_relays.is_empty() && !owner_sig_verified {
        tracing::warn!(
            group_id = %bundle.group_id.to_hex(),
            "InviteBundle relay_urls are not signed by active pk_owner for this invite_id; treating as advisory bootstrap relays only"
        );
    }

    // Step 3: Resolve handle BEFORE Step-2 submit (handle collisions are resolved at owner `approve`, #4395).
    let resolved_handle = match bundle.pinned_handle {
        Some(ref pinned) => {
            // #4433 #1: Fail closed BEFORE burning the invite if `--server` is used on a `--for` invite.
            if args.server {
                bail!(
                    "cannot join with --server on a --for '{pinned}' invite (one role per handle; ask the pen owner for a regular invite to add a server; your invite key was not used)"
                );
            }
            if let Some(ref raw_h) = args.handle {
                let norm = normalize_member_handle(raw_h)?;
                if norm != *pinned {
                    bail!(
                        "this invite is pinned to handle '{pinned}' (cannot join with --handle '{norm}'); your invite key was not used"
                    );
                }
            }
            pinned.clone()
        }
        None => {
            let raw_h = args.handle.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "--handle <handle> is required for this invite (your invite key was not used)"
                )
            })?;
            normalize_member_handle(raw_h)?
        }
    };

    let resolved_device_name = args.device_name.unwrap_or_else(default_device_name);
    let meta = InviteSubmissionMeta::new(&resolved_handle, &resolved_device_name, args.server)?;

    let prepared = prepare_join_submission(
        &ctx.state_dir,
        bundle.group_id,
        bundle.genesis_hash,
        bundle.pk_owner,
        active_pk_owner,
        bundle_owner_epoch,
        bundle_owner_dir_seq,
        invite_id,
        &secret,
        &bind_key,
        &meta,
        effective_registry.clone(),
        validated_relays.clone(),
        owner_sig_verified,
        bundle.pen_slug.clone(),
        bundle.pen_apex.clone(),
        false,
    )?;

    // Step 4: Submit Step-2 encrypted InviteSubmission to registry (single-use).
    let submit_client = RegistryClient::new(effective_registry, ctx.allow_insecure_http)?;
    let sub_cbor = prepared.submission.to_canonical_cbor()?;
    if let Err(err) = submit_client
        .submit_invite(
            &prepared.group_id,
            &prepared.invite_id,
            &submit_token,
            &sub_cbor,
        )
        .await
    {
        rollback_device_hybrid_kem(
            &ctx.state_dir,
            prepared.group_id,
            prepared
                .previous_device_hybrid_kem
                .as_deref()
                .map(Vec::as_slice),
        );
        return Err(err.into());
    }

    let no_service = args.no_service;
    let no_browser_setup = args.no_browser_setup;

    // Step 5: Persist pending pen record (head_seq = 0, expires_at + owner_epoch/owner_dir_seq pins
    // from bundle) ONLY after Step-2 submit succeeded!
    persist_joined_pen_record(
        &ctx.state_dir,
        prepared.group_id,
        prepared.genesis_hash,
        prepared.pk_owner,
        active_pk_owner,
        bundle_owner_epoch,
        bundle_owner_dir_seq,
        prepared.device_pubkey,
        prepared.requested_server,
        submit_client.base_url().clone(),
        validated_relays,
        owner_sig_verified,
        bundle.pen_slug,
        bundle.pen_apex,
        Some(bundle.expires_at_unix),
    )?;

    emit_join_output(ctx, &prepared, true)?;
    super::service::maybe_auto_setup_after_enrollment(
        ctx,
        false,
        no_service,
        no_browser_setup,
        !prepared.requested_server,
        prepared.requested_server,
    );
    Ok(())
}

fn run_join_offline(
    ctx: &CliContext,
    secret: &InviteSecret,
    args: JoinCommandArgs,
) -> anyhow::Result<()> {
    validate_control_plane_url("registry", &args.registry, ctx.allow_insecure_http)?;
    for relay in &args.relays {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }
    validate_pen_apex(&args.apex)?;
    if let Some(ref slug) = args.pen {
        validate_pen_slug(slug)?;
    }

    let group_id_hex = args
        .group_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--group-id is required in --offline mode"))?;
    let genesis_hash_hex = args
        .genesis_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--genesis-hash is required in --offline mode"))?;
    let pk_owner_hex = args
        .pk_owner
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--pk-owner is required in --offline mode"))?;
    let invite_id = match args.invite_id.as_deref() {
        Some(hex_id) => parse_invite_id_hex(hex_id)?,
        None => secret.invite_id(),
    };
    let raw_handle = args
        .handle
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--handle <handle> is required in --offline mode"))?;

    let gid = GroupId::from_hex(group_id_hex)?;
    let pinned_genesis_hash = EntryHash::from_hex(genesis_hash_hex)?;
    if pinned_genesis_hash == EntryHash::ZERO {
        bail!("--genesis-hash must be a non-zero 64-hex Genesis entry hash");
    }
    let pinned_pk_owner = Ed25519PublicKey::from_hex(pk_owner_hex)?;
    pinned_pk_owner.validate()?;

    let resolved_device_name = args.device_name.unwrap_or_else(default_device_name);
    let meta = InviteSubmissionMeta::new(raw_handle, &resolved_device_name, args.server)?;
    let bind_key = secret.bind_key();
    let pen_slug = args
        .pen
        .unwrap_or_else(|| format!("pen-{}", &gid.to_hex()[..12]));

    let prepared = prepare_join_submission(
        &ctx.state_dir,
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        pinned_pk_owner,
        1,
        0,
        invite_id,
        secret,
        &bind_key,
        &meta,
        args.registry,
        args.relays,
        false,
        pen_slug,
        args.apex,
        true,
    )?;

    emit_join_output(ctx, &prepared, false)
}

async fn read_invite_token(
    positional: Option<String>,
    stdin_flag: bool,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(tok) = positional {
        eprintln!("{POSITIONAL_INVITE_ARGV_WARNING}");
        return Ok(Zeroizing::new(tok));
    }
    if stdin_flag || !std::io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().lock().read_line(&mut line)?;
        let trimmed = line.trim().to_owned();
        if trimmed.is_empty() {
            bail!("no invite key provided on stdin");
        }
        return Ok(Zeroizing::new(trimmed));
    }
    let token = read_secret_line_no_echo("Paste invite key: ").await?;
    if token.is_empty() {
        bail!("no invite key entered");
    }
    Ok(token)
}

fn emit_join_output(
    ctx: &CliContext,
    prepared: &PreparedJoin,
    registry_synced: bool,
) -> anyhow::Result<()> {
    if ctx.json {
        let (submit_token, submission_cbor_hex) = if registry_synced {
            (None, None)
        } else {
            (
                Some(hex::encode(prepared.submit_token.as_bytes())),
                Some(hex::encode(prepared.submission.to_canonical_cbor()?)),
            )
        };
        let out = JoinOutput {
            group_id: prepared.group_id.to_hex(),
            genesis_hash: prepared.genesis_hash.to_hex(),
            pk_owner: prepared.pk_owner.to_hex(),
            invite_id: prepared.invite_id.to_hex(),
            device_pubkey: prepared.device_pubkey.to_hex(),
            handle: prepared.handle.clone(),
            device_name: prepared.device_name.clone(),
            requested_server: prepared.requested_server,
            verify_code: prepared.verify_code.clone(),
            min_owner_epoch: prepared.min_owner_epoch,
            registry_synced,
            submit_token,
            submission_cbor_hex,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let role = if prepared.requested_server {
            "SERVER"
        } else {
            "PERSONAL DEVICE"
        };
        println!(
            "Submitted join request for pen '{}' as '{}' ({}, {role}).",
            sanitize_cli_display(&prepared.pen_slug),
            sanitize_cli_display(&prepared.handle),
            sanitize_cli_display(&prepared.device_name),
        );
        println!("  Verification code: {}", prepared.verify_code);
        println!(
            "  Read this 6-digit code to the pen owner out-of-band so they can verify and approve you."
        );
        if prepared.requested_server {
            println!(
                "Pending owner approval — hogman-hostd will sync your keys automatically once approved."
            );
        } else {
            println!(
                "Pending owner approval — hogman daemon will sync your keys automatically once approved."
            );
            println!("Install the official Hogman browser extension:");
            println!("  Chrome / Brave / Edge / Arc / Vivaldi: {OFFICIAL_CHROME_WEB_STORE_URL}");
            println!("  Firefox / LibreWolf:                   {OFFICIAL_FIREFOX_ADDONS_URL}");
        }
    }
    Ok(())
}

fn ensure_joinable_pen_state(
    state_dir: &Path,
    gid: &GroupId,
    pen_slug: &str,
) -> anyhow::Result<()> {
    let store = ClientStore::open(state_dir.to_path_buf())?;
    if let Some(existing) = store.get_pen(gid) {
        let is_replaceable_pending =
            existing.head_seq == 0 && matches!(existing.status, PenLifecycleStatus::Active);
        if !is_replaceable_pending {
            let slug = if existing.pen_slug.is_empty() {
                pen_slug
            } else {
                existing.pen_slug.as_str()
            };
            match existing.status {
                PenLifecycleStatus::Active => bail!(
                    "already a member of pen '{slug}'; refuse to overwrite existing device key/state"
                ),
                PenLifecycleStatus::Quarantined { .. } => bail!(
                    "pen '{slug}' already exists locally in Quarantined state; refuse to overwrite existing device key/state"
                ),
                PenLifecycleStatus::Frozen { .. } => bail!(
                    "pen '{slug}' already exists locally in Frozen state; refuse to overwrite existing device key/state"
                ),
            }
        }
    }
    Ok(())
}

fn rollback_device_hybrid_kem(
    state_dir: &Path,
    gid: GroupId,
    previous_kem: Option<&[u8]>,
) {
    let Ok(keychain) = LocalFileKeychain::open(state_dir.join("keys")) else {
        return;
    };
    let slot = KeychainSlot::device_hybrid_kem(gid);
    match previous_kem {
        Some(prev) => {
            let _ = keychain.store_secret(
                &slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                prev,
            );
        }
        None => {
            let _ = keychain.delete_secret(&slot);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_join_submission(
    state_dir: &Path,
    gid: GroupId,
    pinned_genesis_hash: EntryHash,
    pinned_pk_owner: Ed25519PublicKey,
    active_pk_owner: Ed25519PublicKey,
    bundle_owner_epoch: u64,
    bundle_owner_dir_seq: u64,
    inv_id: InviteId,
    invite_secret: &InviteSecret,
    bind_key: &hogman_dag::BindKey,
    meta: &InviteSubmissionMeta,
    registry: Url,
    relays: Vec<Url>,
    owner_sig_verified: bool,
    pen_slug: String,
    apex: String,
    persist_record_immediately: bool,
) -> anyhow::Result<PreparedJoin> {
    ensure_joinable_pen_state(state_dir, &gid, &pen_slug)?;

    let keychain = LocalFileKeychain::open(state_dir.join("keys"))?;
    let previous_device_hybrid_kem = if persist_record_immediately {
        None
    } else {
        keychain.load_secret(&KeychainSlot::device_hybrid_kem(gid))?
    };
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let kem = HybridKemKeyPair::generate()?;
    let ek = kem.public_key()?;

    // Persist the device's hybrid PQ decapsulation keypair (0600) BEFORE any network call!
    store_device_hybrid_kem(&keychain, gid, &kem)?;

    let submission = InviteSubmission::create(
        invite_secret,
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        inv_id,
        &sk_transport,
        SigAlg::Ed25519,
        ek,
        meta,
    )?;
    let submit_token = invite_secret.submit_token();
    let device_pubkey = sk_transport.public_key();
    let verify_code = format_verify_code(derive_invite_verify_code(
        bind_key,
        &device_pubkey,
        &meta.handle,
        meta.requested_server,
    ));

    let min_owner_epoch = if persist_record_immediately {
        persist_joined_pen_record(
            state_dir,
            gid,
            pinned_genesis_hash,
            pinned_pk_owner,
            active_pk_owner,
            bundle_owner_epoch,
            bundle_owner_dir_seq,
            device_pubkey,
            meta.requested_server,
            registry,
            relays,
            owner_sig_verified,
            pen_slug.clone(),
            apex,
            None,
        )?
    } else if owner_sig_verified {
        bundle_owner_epoch.max(1)
    } else {
        1
    };

    Ok(PreparedJoin {
        group_id: gid,
        genesis_hash: pinned_genesis_hash,
        pk_owner: pinned_pk_owner,
        invite_id: inv_id,
        pen_slug,
        device_pubkey,
        handle: meta.handle.clone(),
        device_name: meta.device_name.clone(),
        requested_server: meta.requested_server,
        verify_code,
        min_owner_epoch,
        submit_token,
        submission,
        previous_device_hybrid_kem,
    })
}

#[allow(clippy::too_many_arguments)]
fn persist_joined_pen_record(
    state_dir: &Path,
    gid: GroupId,
    pinned_genesis_hash: EntryHash,
    pinned_pk_owner: Ed25519PublicKey,
    active_pk_owner: Ed25519PublicKey,
    bundle_owner_epoch: u64,
    bundle_owner_dir_seq: u64,
    device_pubkey: Ed25519PublicKey,
    requested_server: bool,
    registry: Url,
    relays: Vec<Url>,
    owner_sig_verified: bool,
    pen_slug: String,
    apex: String,
    pending_invite_expires_at_unix: Option<i64>,
) -> anyhow::Result<u64> {
    ensure_joinable_pen_state(state_dir, &gid, &pen_slug)?;
    let mut store = ClientStore::open(state_dir.to_path_buf())?;
    let mut rec = PenClientRecord::new_joined_pin(
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        device_pubkey,
    );
    let pinned_owner_epoch = if owner_sig_verified {
        bundle_owner_epoch.max(1)
    } else {
        1
    };
    rec.owner_epoch = pinned_owner_epoch;
    rec.min_owner_epoch = pinned_owner_epoch;
    rec.max_attestation_owner_epoch = pinned_owner_epoch;
    rec.pk_owner = if owner_sig_verified {
        active_pk_owner
    } else {
        pinned_pk_owner
    };
    rec.registry_url = registry;
    if owner_sig_verified {
        rec.directory_seq = bundle_owner_dir_seq;
        rec.pending_invite_owner_pin = Some(PendingInviteOwnerPin {
            owner_epoch: pinned_owner_epoch,
            active_pk_owner,
            owner_dir_seq: bundle_owner_dir_seq,
        });
        if !relays.is_empty() {
            rec.owner_signed_relay_urls = relays.clone();
        }
    }
    rec.allowed_relay_urls = relays;
    rec.pen_slug = pen_slug;
    rec.pen_apex = apex;
    rec.is_host = requested_server;
    rec.pending_invite_expires_at_unix = pending_invite_expires_at_unix;
    store.upsert_pen(rec)?;
    Ok(store.get_pen(&gid).expect("just upserted").min_owner_epoch)
}

/// Executes offline Step-2 `hogman join`, creating the MAC-bound [`InviteSubmission`] AND
/// immediately persisting a pinned [`PenClientRecord`] (`group_id`, `genesis_hash`,
/// `genesis_pk_owner`, `min_owner_epoch = 1`) and `0600` hybrid KEM keypair into
/// [`ClientStore`] / [`LocalFileKeychain`] (`#4324 #2c`).
#[allow(clippy::too_many_arguments)]
pub fn execute_join_with_secret(
    state_dir: &Path,
    group_id: &str,
    genesis_hash: &str,
    pk_owner: &str,
    invite_id: &str,
    invite_secret: &InviteSecret,
    handle: &str,
    device_name: Option<&str>,
    requested_server: bool,
) -> anyhow::Result<serde_json::Value> {
    let gid = GroupId::from_hex(group_id)?;
    let pinned_genesis_hash = EntryHash::from_hex(genesis_hash)?;
    if pinned_genesis_hash == EntryHash::ZERO {
        bail!("--genesis-hash must be a non-zero 64-hex Genesis entry hash");
    }
    let pinned_pk_owner = Ed25519PublicKey::from_hex(pk_owner)?;
    pinned_pk_owner.validate()?;
    let inv_id = parse_invite_id_hex(invite_id)?;
    let dev_name = device_name
        .map(ToOwned::to_owned)
        .unwrap_or_else(default_device_name);
    let meta = InviteSubmissionMeta::new(handle, &dev_name, requested_server)?;
    let bind_key = invite_secret.bind_key();

    let prepared = prepare_join_submission(
        state_dir,
        gid,
        pinned_genesis_hash,
        pinned_pk_owner,
        pinned_pk_owner,
        1,
        0,
        inv_id,
        invite_secret,
        &bind_key,
        &meta,
        Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL is valid"),
        Vec::new(),
        false,
        format!("pen-{}", &gid.to_hex()[..12]),
        DEFAULT_PEN_APEX.to_string(),
        true,
    )?;

    let _ = &prepared.submit_token;
    Ok(serde_json::to_value(JoinOutput {
        group_id: prepared.group_id.to_hex(),
        genesis_hash: prepared.genesis_hash.to_hex(),
        pk_owner: prepared.pk_owner.to_hex(),
        invite_id: prepared.invite_id.to_hex(),
        device_pubkey: prepared.device_pubkey.to_hex(),
        handle: prepared.handle,
        device_name: prepared.device_name,
        requested_server: prepared.requested_server,
        verify_code: prepared.verify_code,
        min_owner_epoch: prepared.min_owner_epoch,
        registry_synced: false,
        submit_token: None,
        submission_cbor_hex: None,
    })?)
}
