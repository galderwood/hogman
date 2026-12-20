//! 1-key `hoginv_` invite and join command handlers (`hogman invite` and `hogman join`).

use std::io::{BufRead, IsTerminal};
use std::path::Path;

use anyhow::{Context, bail};
use url::Url;
use zeroize::Zeroizing;

use hogman_dag::crypto::random_bytes;
use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, DOOR_KNOCK_TTL_SECS, DefaultDeviceNameProposal,
    DoorKnockMeta, DoorOpenerKind, DoorSasInput, Ed25519PublicKey, Ed25519Signature, EntryHash,
    GroupId, HybridKemKeyPair, InviteId, InviteSecret, InviteSubmission, InviteSubmissionMeta,
    LogOp, OpenDoorPayload, SigAlg, SignedLogEntry, compute_door_knock_commitment,
    compute_door_knock_meta_hash, compute_door_sas, decrypt_invite_bundle,
    derive_invite_verify_code, derive_pen_transport_key, format_verify_code, is_valid_door_code,
    normalize_and_validate_device_name, normalize_member_handle, parse_invite_token,
    seal_door_knock_meta, sign_device_pop, sign_door_knock_pop, verify_open_door,
};

use crate::config::{HogmanConfig, resolve_effective_pen_arg};
use crate::native_host::{OFFICIAL_CHROME_WEB_STORE_URL, OFFICIAL_FIREFOX_ADDONS_URL};
use crate::ops::{
    DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, create_invite, map_canonical_cbor_upgrade_error,
    parse_invite_id_hex, unix_now_secs,
};
use crate::registry_client::{RegistryClient, redact_invite_tokens};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, PendingInviteOwnerPin, validate_control_plane_url,
};

use super::approve::{ApprovePromptIo, StdApproveIo};
use super::style;
use super::terminal::{
    default_device_name, default_device_name_with_config, prompt_device_name_proposal_with_io,
    prompt_handle_with_io, propose_default_device_name_with_config, read_secret_line_no_echo,
    resolve_default_device_name_non_interactive, sanitize_cli_display,
};
use super::{
    CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, load_or_init_master_seed,
    note_implicit_pen, parse_and_validate_relays, store_device_hybrid_kem,
};

/// Exact `#4380` / `#4419` warning emitted when a positional `hoginv_` invite key is passed via argv.
pub const POSITIONAL_INVITE_ARGV_WARNING: &str = "Warning: passing invite key on the command line is visible to other users of this machine and saved in shell history. Run `hogman join` without the key or use `--stdin` on shared machines.";

/// Extra polling grace past `DOOR_KNOCK_TTL_SECS` after reveal succeeds so a slow approval near
/// the knock deadline still lands cleanly and persists `dev_kem` (`S5`).
const DOOR_JOINER_POST_REVEAL_GRACE_SECS: u64 = 60;
const DOOR_GENESIS_FETCH_MAX_RETRIES: usize = 2;
const DOOR_GENESIS_FETCH_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

#[derive(serde::Serialize)]
struct JoinOutput {
    group_id: String,
    genesis_hash: String,
    pk_owner: String,
    invite_id: String,
    device_pubkey: String,
    handle: String,
    device_name: String,
    is_device_add: bool,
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
    pub registry: Option<Url>,
    pub offline: bool,
    pub no_service: bool,
    pub no_browser_setup: bool,
    pub group_id: Option<String>,
    pub genesis_hash: Option<String>,
    pub pk_owner: Option<String>,
    pub invite_id: Option<String>,
    pub relays: Vec<Url>,
    pub pen: Option<String>,
    pub apex: Option<String>,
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
    is_device_add: bool,
    requested_server: bool,
    verify_code: String,
    min_owner_epoch: u64,
    submit_token: hogman_dag::SubmitToken,
    submission: InviteSubmission,
    previous_device_hybrid_kem: Option<Zeroizing<Vec<u8>>>,
}

pub(super) async fn run_invite(
    ctx: &CliContext,
    pen: Option<String>,
    ttl_secs: u64,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved);
    let out = create_invite(
        &mut store,
        &keychain,
        &resolved.pen,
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
        println!("  Invite key: {}", &*out.invite_token_oob);
        println!("Share this single invite key out-of-band with the new member.");
    }
    Ok(())
}

pub(super) async fn run_join(ctx: &CliContext, args: JoinCommandArgs) -> anyhow::Result<()> {
    run_join_inner(ctx, args)
        .await
        .map_err(|err| anyhow::anyhow!("{}", redact_invite_tokens(&format!("{err:#}"))))
}

/// Resolves `(handle, device_name)` for `hogman join` using an explicit
/// [`DefaultDeviceNameProposal`] without silent truncation (`D-56`, `#4649`, `#4665` §2, `#4675`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_join_prompts_with_proposal_io<IO: ApprovePromptIo>(
    is_device_add: bool,
    pinned_handle: Option<&str>,
    requested_server: bool,
    explicit_handle: Option<&str>,
    explicit_device_name: Option<&str>,
    default_proposal: &DefaultDeviceNameProposal,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(String, String)> {
    let resolved_handle = if is_device_add {
        // #4665 §2 [MUST]: Fail closed BEFORE burning the code if `--server` is passed on device-add.
        if requested_server {
            bail!(
                "device-add invites add a personal device only; after approval, ask your pen owner to run: hogman server enable <handle> <device>"
            );
        }
        if explicit_handle.is_some() {
            bail!(
                "--handle cannot be passed on a device-add invite (your handle is inherited from your existing member account; your invite key was not used)"
            );
        }
        DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER.to_owned()
    } else {
        match pinned_handle {
            Some(pinned) => {
                if let Some(raw_h) = explicit_handle {
                    let norm = normalize_member_handle(raw_h)?;
                    if norm != pinned {
                        bail!(
                            "this invite is pinned to handle '{pinned}' (cannot join with --handle '{norm}'); your invite key was not used"
                        );
                    }
                }
                pinned.to_owned()
            }
            None => match explicit_handle {
                Some(raw_h) => normalize_member_handle(raw_h)?,
                None if interactive => prompt_handle_with_io(io)?,
                None => bail!(
                    "--handle <handle> is required for this invite (your invite key was not used)"
                ),
            },
        }
    };

    let resolved_device_name = match explicit_device_name {
        Some(raw_dn) => normalize_and_validate_device_name(raw_dn)?,
        None if interactive => prompt_device_name_proposal_with_io(default_proposal, io)?,
        None => resolve_default_device_name_non_interactive(default_proposal)?,
    };
    Ok((resolved_handle, resolved_device_name))
}

/// Resolves `(handle, device_name)` for `hogman join`, prompting interactively in a TTY for
/// `Your handle:` (new-member invites only) and `Device name [<default>]:` with strict
/// `normalize_and_validate_device_name` validation (`#4649`, `#4665` §2, `#4675`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_join_prompts_with_io<IO: ApprovePromptIo>(
    is_device_add: bool,
    pinned_handle: Option<&str>,
    requested_server: bool,
    explicit_handle: Option<&str>,
    explicit_device_name: Option<&str>,
    config: &HogmanConfig,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(String, String)> {
    let proposal = propose_default_device_name_with_config(config);
    resolve_join_prompts_with_proposal_io(
        is_device_add,
        pinned_handle,
        requested_server,
        explicit_handle,
        explicit_device_name,
        &proposal,
        interactive,
        io,
    )
}

async fn run_join_inner(ctx: &CliContext, mut args: JoinCommandArgs) -> anyhow::Result<()> {
    // Route 8-char ephemeral Timed Door codes (`hogman open` -> `hogman join <code>`) cleanly
    // before attempting `hoginv_` invite-token parsing (`D-98`, `#4795`).
    if !args.offline
        && !args.stdin
        && let Some(ref candidate) = args.invite_token
        && is_valid_door_code(candidate.trim())
    {
        let code = candidate.trim().to_owned();
        return run_join_via_door_code(ctx, code, args).await;
    }

    let raw_token = read_invite_token(args.invite_token.take(), args.stdin).await?;
    let secret = parse_invite_token(&raw_token).context("invalid 1-key invite token")?;
    drop(raw_token);

    let effective_arg_registry = match args.registry.take() {
        Some(u) => u,
        None => match ctx.config.validated_registry_url(ctx.allow_insecure_http)? {
            Some(u) => u,
            None => Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL is valid"),
        },
    };
    let effective_arg_apex = args
        .apex
        .take()
        .or_else(|| ctx.config.apex.clone())
        .unwrap_or_else(|| DEFAULT_PEN_APEX.to_owned());

    if args.offline {
        return run_join_offline(
            ctx,
            &secret,
            args,
            effective_arg_registry,
            effective_arg_apex,
        );
    }

    let proxy = ctx.config.validated_proxy_url()?;
    validate_control_plane_url("registry", &effective_arg_registry, ctx.allow_insecure_http)?;

    let invite_id = secret.invite_id();
    let fetch_token = secret.fetch_token();
    let submit_token = secret.submit_token();
    let bind_key = secret.bind_key();

    // Step 1: Read-only bundle fetch via fetch_token (NEVER burns the invite).
    let fetch_client = RegistryClient::new_with_proxy(
        effective_arg_registry.clone(),
        ctx.allow_insecure_http,
        proxy.as_ref(),
    )?;
    let enc_bundle = fetch_client
        .fetch_invite_bundle(&invite_id, &fetch_token)
        .await
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;

    // Step 2: Decrypt & verify InviteBundle locally (enforces expiry/TTL <= 7d).
    let now_unix = unix_now_secs();
    let bundle = decrypt_invite_bundle(&secret, &invite_id, &enc_bundle, now_unix)
        .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;

    if bundle.is_device_add {
        if bundle.pinned_handle.is_some() {
            bail!("device-add invite bundle must not set pinned_handle");
        }
        bundle
            .verify_requester_signature(&invite_id)
            .context("device-add invite bundle failed requester signature verification")?;
    }

    // Fail closed BEFORE generating/overwriting local KEM keys or burning the invite if this
    // device already belongs to this pen (or holds a Quarantined/Frozen record for it).
    ensure_joinable_pen_state(&ctx.state_dir, &bundle.group_id, &bundle.pen_slug)?;

    // Validate bundle URLs and pin bundle fields (never let registry overwrite them per #4369 #6).
    let bundle_registry_url = match bundle.registry_url {
        Some(ref raw_reg) => {
            let parsed = Url::parse(raw_reg)
                .with_context(|| format!("invalid bundle registry_url {raw_reg:?}"))?;
            validate_control_plane_url("bundle.registry_url", &parsed, ctx.allow_insecure_http)?;
            Some(parsed)
        }
        None => None,
    };
    let effective_registry = bundle_registry_url.unwrap_or(effective_arg_registry);
    let validated_relays = parse_and_validate_relays(&bundle.relay_urls, ctx.allow_insecure_http)?;
    let owner_sig_verified =
        !bundle.is_device_add && bundle.has_verified_owner_signature(&invite_id);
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
    if !bundle.is_device_add && !validated_relays.is_empty() && !owner_sig_verified {
        tracing::warn!(
            group_id = %bundle.group_id.to_hex(),
            "InviteBundle relay_urls are not signed by active pk_owner for this invite_id; treating as advisory bootstrap relays only"
        );
    }

    // Step 3: Resolve handle & device_name BEFORE Step-2 submit (fails closed before burning the code).
    let interactive = std::io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    let (resolved_handle, resolved_device_name) = resolve_join_prompts_with_io(
        bundle.is_device_add,
        bundle.pinned_handle.as_deref(),
        args.server,
        args.handle.as_deref(),
        args.device_name.as_deref(),
        &ctx.config,
        interactive,
        &mut std_io,
    )?;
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
        bundle.is_device_add,
        effective_registry.clone(),
        validated_relays.clone(),
        owner_sig_verified,
        bundle.pen_slug.clone(),
        bundle.pen_apex.clone(),
        false,
    )?;

    // Step 4: Submit Step-2 encrypted InviteSubmission to registry (single-use).
    let submit_client = RegistryClient::new_with_proxy(
        effective_registry,
        ctx.allow_insecure_http,
        proxy.as_ref(),
    )?;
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
    registry: Url,
    apex: String,
) -> anyhow::Result<()> {
    validate_control_plane_url("registry", &registry, ctx.allow_insecure_http)?;
    for relay in &args.relays {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }
    validate_pen_apex(&apex)?;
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

    let resolved_device_name = match args.device_name {
        Some(raw) => normalize_and_validate_device_name(&raw)?,
        None => default_device_name_with_config(&ctx.config)?,
    };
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
        false,
        registry,
        args.relays,
        false,
        pen_slug,
        apex,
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
            is_device_add: prepared.is_device_add,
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
        if prepared.is_device_add {
            println!(
                "Submitted device-add request for pen '{}' (device '{}', {role}).",
                sanitize_cli_display(&prepared.pen_slug),
                sanitize_cli_display(&prepared.device_name),
            );
        } else {
            println!(
                "Submitted join request for pen '{}' as '{}' ({}, {role}).",
                sanitize_cli_display(&prepared.pen_slug),
                sanitize_cli_display(&prepared.handle),
                sanitize_cli_display(&prepared.device_name),
            );
        }
        let use_color = style::stdout_color(ctx.json);
        println!(
            "  Verification code: {}",
            style::code(&prepared.verify_code, use_color)
        );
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

async fn run_join_via_door_code(
    ctx: &CliContext,
    door_code: String,
    mut args: JoinCommandArgs,
) -> anyhow::Result<()> {
    if args.server {
        bail!(
            "door joins enroll personal devices only; after joining, ask your pen owner to run: hogman server enable <handle> <device>"
        );
    }
    let effective_registry = match args.registry.take() {
        Some(u) => u,
        None => match ctx.config.validated_registry_url(ctx.allow_insecure_http)? {
            Some(u) => u,
            None => Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL is valid"),
        },
    };
    let effective_apex = args
        .apex
        .take()
        .or_else(|| ctx.config.apex.clone())
        .unwrap_or_else(|| DEFAULT_PEN_APEX.to_owned());
    let proxy = ctx.config.validated_proxy_url()?;
    validate_control_plane_url("registry", &effective_registry, ctx.allow_insecure_http)?;

    let client = RegistryClient::new_with_proxy(
        effective_registry.clone(),
        ctx.allow_insecure_http,
        proxy.as_ref(),
    )?;
    let Some(door_info) = client.fetch_door_info(&door_code).await? else {
        bail!("door code '{door_code}' is not open, expired, or invalid");
    };
    let open_payload =
        OpenDoorPayload::from_canonical_cbor(&hex::decode(&door_info.open_payload_cbor_hex)?)?;
    let raw_sig: [u8; 64] = hex::decode(&door_info.opener_sig_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid opener_sig length"))?;
    let opener_sig = Ed25519Signature(raw_sig);
    verify_open_door(&open_payload, &opener_sig)?;

    if open_payload.owner_epoch > 1
        && open_payload.opener_kind == DoorOpenerKind::Member
        && open_payload.genesis_pk_owner.is_none()
    {
        bail!(
            "this pen has rotated its owner key (owner_epoch={}), but the door payload did not include genesis_pk_owner; ask the member opening the door (and the registry) to upgrade to v0.2.4+, or ask the pen owner to open the door directly",
            open_payload.owner_epoch
        );
    }

    let gid = open_payload.group_id;
    let window_id = open_payload.window_id;
    if GroupId::from_hex(&door_info.group_id_hex)? != gid {
        bail!("door info group_id mismatch");
    }
    if door_info.window_id_hex != hex::encode(window_id) {
        bail!("door info window_id mismatch");
    }
    ensure_joinable_pen_state(&ctx.state_dir, &gid, "")?;

    let interactive = std::io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    let is_member_door = open_payload.opener_kind == DoorOpenerKind::Member;
    let (handle, device_name) = resolve_join_prompts_with_io(
        is_member_door,
        None,
        false,
        args.handle.as_deref(),
        args.device_name.as_deref(),
        &ctx.config,
        interactive,
        &mut std_io,
    )?;

    let store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let previous_kem = keychain.load_secret(&KeychainSlot::device_hybrid_kem(gid))?;
    let master_seed = load_or_init_master_seed(&keychain)?;
    let sk_transport = derive_pen_transport_key(&master_seed, &gid);
    let pk_joiner = sk_transport.public_key();
    let dev_kem = HybridKemKeyPair::generate()?;
    let joiner_kem_pub = dev_kem.public_key()?;

    let knock_id: [u8; 16] = random_bytes()?;
    let knock_id_expected_hex = hex::encode(knock_id);
    let n_j: [u8; 32] = random_bytes()?;
    let meta = DoorKnockMeta::validated(&handle, &device_name)?;
    let sealed_meta = seal_door_knock_meta(
        &meta,
        &open_payload.door_kem_pk,
        &gid,
        &window_id,
        &knock_id,
    )?;
    let sealed_meta_cbor = sealed_meta.to_canonical_cbor()?;
    let commitment =
        compute_door_knock_commitment(&pk_joiner, &joiner_kem_pub, &n_j, &sealed_meta_cbor)?;
    let meta_hash = compute_door_knock_meta_hash(&meta)?;

    let commit_resp = client
        .submit_door_knock_commit(&door_code, &knock_id, &commitment, &sealed_meta)
        .await?;
    if commit_resp.knock_id_hex != knock_id_expected_hex {
        bail!("door registry returned mismatched knock_id");
    }
    let knock_id_hex = commit_resp.knock_id_hex;
    let knock_token_hex = commit_resp.knock_token_hex;

    let use_color = style::stdout_color(ctx.json);
    if !ctx.json {
        println!(
            "Connected to door '{}'. Waiting for challenge...",
            style::code(&door_code, use_color)
        );
    }

    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(DOOR_KNOCK_TTL_SECS);
    let n_opener: [u8; 32] = loop {
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for door challenge");
        }
        let st = client
            .poll_door_knock(&door_code, &knock_id_hex, &knock_token_hex)
            .await?;
        match st.state.as_str() {
            "challenge_ready" => {
                let raw = hex::decode(
                    st.n_opener_hex
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("missing n_opener in challenge"))?,
                )?;
                break raw
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid n_opener length"))?;
            }
            "rejected" | "expired" => {
                bail!(
                    "{}",
                    st.message
                        .as_deref()
                        .unwrap_or("door knock rejected or expired")
                );
            }
            _ => tokio::time::sleep(std::time::Duration::from_millis(1000)).await,
        }
    };

    let pop_sig = sign_door_knock_pop(&sk_transport, &window_id, &knock_id, &commitment);
    let device_pop = sign_device_pop(&sk_transport, &gid, &joiner_kem_pub)?;
    let kem_cbor_hex = hex::encode(joiner_kem_pub.to_canonical_cbor()?);
    client
        .submit_door_knock_reveal(
            &door_code,
            &knock_id_hex,
            &knock_token_hex,
            &pk_joiner.to_hex(),
            &kem_cbor_hex,
            &n_j,
            &hex::encode(pop_sig.as_bytes()),
            &hex::encode(device_pop.signature.as_bytes()),
        )
        .await?;

    let (_transcript_hash, sas_code) = compute_door_sas(&DoorSasInput {
        genesis_hash: open_payload.genesis_hash,
        pk_owner: open_payload.pk_owner,
        owner_epoch: open_payload.owner_epoch,
        owner_ek_hash: open_payload.owner_ek_hash,
        window_id,
        pk_opener_device: open_payload.opener_device_pubkey,
        pk_joiner,
        joiner_kem_pub,
        n_opener,
        n_j,
        meta_hash,
    })?;
    let sas_fmt = format_verify_code(sas_code);
    if !ctx.json {
        println!("  Verification code: {}", style::code(&sas_fmt, use_color));
        println!(
            "  Compare this 6-digit code over a channel outside Hogman (in person, phone call, or chat)."
        );
        println!("  Waiting for approval...");
    }

    let approval_deadline =
        deadline + std::time::Duration::from_secs(DOOR_JOINER_POST_REVEAL_GRACE_SECS);
    let final_status = loop {
        if tokio::time::Instant::now() >= approval_deadline {
            bail!("timed out waiting for door approval");
        }
        let st = client
            .poll_door_knock(&door_code, &knock_id_hex, &knock_token_hex)
            .await?;
        match st.state.as_str() {
            "approved" | "pending_owner_approval" => break st,
            "rejected" | "expired" => {
                // Restore previous KEM if any; never leave orphaned pending pen records.
                if let Some(prev) = previous_kem {
                    let _ = keychain.store_secret(
                        &KeychainSlot::device_hybrid_kem(gid),
                        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                        &prev,
                    );
                } else {
                    let _ = keychain.delete_secret(&KeychainSlot::device_hybrid_kem(gid));
                }
                bail!(
                    "{}",
                    st.message
                        .as_deref()
                        .unwrap_or("join request rejected or expired")
                );
            }
            _ => tokio::time::sleep(std::time::Duration::from_millis(1200)).await,
        }
    };

    // Validate door-returned pen_slug/pen_apex BEFORE persisting keys/records or syncing (`S3`).
    let pen_slug = final_status
        .pen_slug
        .clone()
        .unwrap_or_else(|| gid.to_hex()[..8].to_owned());
    let pen_apex = final_status.pen_apex.clone().unwrap_or(effective_apex);
    validate_pen_slug(&pen_slug).context("door returned invalid pen_slug")?;
    validate_pen_apex(&pen_apex).context("door returned invalid pen_apex")?;
    let relays = parse_and_validate_relays(&final_status.relay_urls, ctx.allow_insecure_http)
        .unwrap_or_default();

    // Pin the true immutable epoch-1 genesis_pk_owner.
    // - owner_epoch == 1: pin pk_owner (and fail closed if optional genesis_pk_owner disagrees).
    // - owner_epoch > 1 && approved: fetch and verify the Layer-0 chain, and if key 13 is present
    //   assert it matches the verified chain's genesis_pk_owner.
    // - owner_epoch > 1 && pending_owner_approval: require OpenDoorPayload key 13
    //   (genesis_pk_owner) because an unapproved joiner cannot fetch the Layer-0 chain yet.
    let pinned_genesis_pk_owner = if open_payload.owner_epoch == 1 {
        if let Some(g) = open_payload.genesis_pk_owner
            && g != open_payload.pk_owner
        {
            bail!("door payload genesis_pk_owner does not match pk_owner at owner_epoch 1");
        }
        open_payload.pk_owner
    } else if final_status.state == "approved" {
        let fetched = fetch_verified_genesis_pk_owner(&client, &sk_transport, &gid, &open_payload)
            .await
            .context(
                "failed to verify epoch-1 genesis_pk_owner for rotated pen after door approval",
            )?;
        if let Some(g) = open_payload.genesis_pk_owner
            && g != fetched
        {
            bail!(
                "door payload genesis_pk_owner does not match verified epoch-1 Genesis owner key"
            );
        }
        fetched
    } else if final_status.state == "pending_owner_approval" {
        open_payload.genesis_pk_owner.ok_or_else(|| {
            anyhow::anyhow!(
                "this pen has rotated its owner key (owner_epoch={}), but the door payload did not include genesis_pk_owner; ask the member opening the door (and the registry) to upgrade to v0.2.4+, or ask the pen owner to open the door directly",
                open_payload.owner_epoch
            )
        })?
    } else {
        bail!("unexpected door knock final state: {}", final_status.state);
    };

    // Door relays are NOT owner-signed for this joiner; store ONLY in unsigned allowed_relay_urls.
    let _ = persist_joined_pen_record(
        store.root_dir(),
        gid,
        open_payload.genesis_hash,
        pinned_genesis_pk_owner,
        open_payload.pk_owner,
        open_payload.owner_epoch,
        0,
        pk_joiner,
        false,
        effective_registry,
        relays,
        false,
        pen_slug.clone(),
        pen_apex,
        None,
    )?;
    // Store device hybrid KEM only after validation & record persistence succeed.
    store_device_hybrid_kem(&keychain, gid, &dev_kem)?;

    let mut synced = false;
    if final_status.state == "approved" {
        let mut store_mut = ClientStore::open(ctx.state_dir.clone())?;
        synced = crate::ops::sync_authority_state_from_registry(
            &mut store_mut,
            &client,
            &sk_transport,
            &gid,
        )
        .await
        .is_ok();
    }

    super::service::maybe_auto_setup_after_enrollment(
        ctx,
        false,
        args.no_service,
        args.no_browser_setup,
        true,
        false,
    );

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": final_status.state,
                "group_id": gid.to_hex(),
                "pen_slug": pen_slug,
                "verify_code": sas_fmt,
                "synced": synced,
                "invite_id_hex": final_status.invite_id_hex,
            }))?
        );
    } else if final_status.state == "approved" {
        println!(
            "{}",
            style::ok(&format!("Joined pen '{pen_slug}'!"), use_color)
        );
        if synced {
            println!("Keys and shares synced.");
        }
    } else {
        println!(
            "{}",
            style::ok(
                &format!(
                    "Device vouched for pen '{pen_slug}'! Waiting for the pen owner to run `hogman approve`."
                ),
                use_color
            )
        );
    }
    Ok(())
}

async fn fetch_verified_genesis_pk_owner(
    client: &RegistryClient,
    sk_transport: &hogman_dag::Ed25519SecretKey,
    gid: &GroupId,
    open_payload: &OpenDoorPayload,
) -> anyhow::Result<Ed25519PublicKey> {
    let mut last_err = None;
    for attempt in 0..=DOOR_GENESIS_FETCH_MAX_RETRIES {
        if attempt > 0 {
            tokio::time::sleep(DOOR_GENESIS_FETCH_RETRY_DELAY).await;
        }
        let fetched = async {
            let (mut stored, _) = client
                .fetch_entries_paginated(sk_transport, gid, 0)
                .await
                .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?;
            stored.sort_by_key(|e| e.seq);
            let mut pairs = Vec::with_capacity(stored.len());
            for item in stored {
                let blob = if let LogOp::EmitCheckpoint(ref cp_op) = item.entry.body.op {
                    Some(
                        client
                            .fetch_checkpoint_blob(sk_transport, gid, &cp_op.checkpoint_blob_hash)
                            .await
                            .map_err(|e| map_canonical_cbor_upgrade_error(e.into()))?,
                    )
                } else {
                    None
                };
                pairs.push((item.entry, blob));
            }
            extract_and_verify_genesis_pk_owner_from_entries(gid, open_payload, pairs)
        }
        .await;
        match fetched {
            Ok(pk) => return Ok(pk),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.expect("loop ran at least once"))
}

fn extract_and_verify_genesis_pk_owner_from_entries(
    gid: &GroupId,
    open_payload: &OpenDoorPayload,
    pairs: Vec<(SignedLogEntry, Option<CheckpointBlob>)>,
) -> anyhow::Result<Ed25519PublicKey> {
    let (genesis_entry, _) = pairs
        .first()
        .ok_or_else(|| anyhow::anyhow!("registry returned zero authority log entries"))?;
    if genesis_entry.body.seq != 1 {
        bail!("registry entry list does not start at Genesis (seq 1)");
    }
    if genesis_entry.body.group_id != *gid {
        bail!("Genesis group_id mismatch");
    }
    if genesis_entry.entry_hash()? != open_payload.genesis_hash {
        bail!("Genesis hash does not match signed door payload");
    }
    let LogOp::Genesis(ref gen_op) = genesis_entry.body.op else {
        bail!("seq 1 entry is not a Genesis operation");
    };
    let genesis_pk_owner = gen_op.pk_owner;
    genesis_pk_owner.validate()?;

    let contiguous = pairs
        .iter()
        .enumerate()
        .all(|(idx, (e, _))| e.body.seq == (idx as u64) + 1);
    let latest_cp_idx = pairs
        .iter()
        .enumerate()
        .skip(1)
        .rfind(|(_, (e, b))| matches!(e.body.op, LogOp::EmitCheckpoint(_)) && b.is_some())
        .map(|(i, _)| i);

    let state = if contiguous {
        let mut iter = pairs.iter().cloned();
        let (genesis, _) = iter.next().expect("checked non-empty");
        let mut st = AuthorityState::from_genesis(genesis)?;
        st.verify_genesis_and_epoch_pin(&open_payload.genesis_hash, &genesis_pk_owner, 1)?;
        for (entry, blob) in iter {
            st.apply_entry(entry, blob)?;
        }
        st
    } else {
        let cp_idx = latest_cp_idx.ok_or_else(|| {
            anyhow::anyhow!("compacted registry log is missing checkpoint entry/blob")
        })?;
        let mut full_spine = Vec::with_capacity(1 + cp_idx);
        full_spine.push(pairs[0].0.clone());
        full_spine.extend(
            pairs[1..cp_idx]
                .iter()
                .filter(|(e, _)| e.body.op.is_spine_op())
                .map(|(e, _)| e.clone()),
        );
        let (cp_entry, cp_blob_opt) = &pairs[cp_idx];
        let cp_blob = cp_blob_opt
            .as_ref()
            .expect("checkpoint blob checked present");
        let tail = &pairs[cp_idx + 1..];
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(cp_entry),
            Some(cp_blob),
            &open_payload.genesis_hash,
            &genesis_pk_owner,
            1,
            tail,
        )?
    };

    if state.group_id() != *gid {
        bail!("reconstructed authority state group_id mismatch");
    }
    if state.owner_epoch() < open_payload.owner_epoch {
        bail!(
            "registry owner_epoch {} is behind signed door owner_epoch {}",
            state.owner_epoch(),
            open_payload.owner_epoch
        );
    }
    let epoch_matched = if open_payload.owner_epoch == 1 {
        genesis_pk_owner == open_payload.pk_owner
    } else {
        pairs.iter().any(|(entry, _)| {
            matches!(
                &entry.body.op,
                LogOp::RotateOwner(ro)
                    if ro.new_owner_epoch == open_payload.owner_epoch
                        && ro.pk_owner_new == open_payload.pk_owner
            )
        })
    };
    if !epoch_matched {
        bail!(
            "verified Layer-0 chain does not match door payload (owner_epoch={})",
            open_payload.owner_epoch
        );
    }
    if state.owner_epoch() == open_payload.owner_epoch && state.pk_owner() != open_payload.pk_owner
    {
        bail!("reconstructed active pk_owner does not match signed door payload");
    }
    Ok(genesis_pk_owner)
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
                PenLifecycleStatus::PendingDelete { .. } => bail!(
                    "pen '{slug}' is pending deletion; refuse to join or overwrite existing device key/state (cancel with `hogman pen cancel-delete {slug}`)"
                ),
            }
        }
    }
    Ok(())
}

fn rollback_device_hybrid_kem(state_dir: &Path, gid: GroupId, previous_kem: Option<&[u8]>) {
    let Ok(keychain) = LocalFileKeychain::open(state_dir.join("keys")) else {
        return;
    };
    let slot = KeychainSlot::device_hybrid_kem(gid);
    match previous_kem {
        Some(prev) => {
            let _ =
                keychain.store_secret(&slot, KeySyncPolicy::ThisDeviceOnlyNonSynchronizable, prev);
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
    is_device_add: bool,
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
        is_device_add,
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
    let mut rec =
        PenClientRecord::new_joined_pin(gid, pinned_genesis_hash, pinned_pk_owner, device_pubkey);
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
    let dev_name = match device_name {
        Some(raw) => normalize_and_validate_device_name(raw)?,
        None => default_device_name()?,
    };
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
        false,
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
        is_device_add: prepared.is_device_add,
        requested_server: prepared.requested_server,
        verify_code: prepared.verify_code,
        min_owner_epoch: prepared.min_owner_epoch,
        registry_synced: false,
        submit_token: None,
        submission_cbor_hex: None,
    })?)
}
