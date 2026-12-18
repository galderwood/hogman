//! Pen lifecycle command handlers: `init` and `recover`.

use std::ffi::OsStr;
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;

use anyhow::bail;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, RecoveryPhrase, SigAlg, SignedDirectorySnapshot, SignedLogEntry,
    SignupAdmissionVoucher, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_directory, normalize_member_handle, sign_device_pop,
    sign_genesis_freshness_attestation, sign_pen_slug_binding, validate_directory_display_str,
    wrap_gmk,
};

use crate::ops::{
    apply_pinned_relay_hint, canonical_relay_url_str, collect_directory_relay_urls,
    load_owner_secret_key, load_verified_pen_gmk, mint_and_store_freshness_attestation,
    mint_freshness_attestation_for_state, resolve_pen, set_pen_relays, unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
    PenLifecycleStatus, assert_owner_transport_key_separation,
    find_reactivated_devices_on_rollback, format_reactivated_devices_warning,
    is_loopback_control_plane_host, load_authority_state_from_file_with_pin,
    validate_control_plane_url,
};

use super::admission::{
    admit_pen_via_signup, read_admission_voucher_file, read_claim_code_file,
    read_claim_code_stdin_or_prompt, validate_signup_email, validate_signup_url,
};
use super::terminal::default_device_name;
use super::{
    CliContext, PenCommand, load_or_init_master_seed, parse_and_validate_relays,
    store_device_hybrid_kem, store_pen_gmk,
};

pub(super) struct InitCommandArgs {
    pub pen: String,
    pub name: Option<String>,
    pub apex: String,
    pub handle: String,
    pub device_name: Option<String>,
    pub registry: Url,
    pub relays: Vec<Url>,
    pub server: bool,
    pub offline: bool,
    pub no_service: bool,
    pub no_browser_setup: bool,
    pub admission_voucher_file: Option<PathBuf>,
    pub claim_code_file: Option<PathBuf>,
    pub claim_code_stdin: bool,
    pub email: Option<String>,
    pub signup_url: Url,
}

enum AdmissionInput {
    None,
    Voucher(SignupAdmissionVoucher),
    ClaimCode {
        code: Zeroizing<String>,
        email: String,
        signup_url: Url,
    },
}

async fn load_admission_input(
    admission_voucher_file: Option<PathBuf>,
    claim_code_file: Option<PathBuf>,
    claim_code_stdin: bool,
    email: Option<String>,
    signup_url: Url,
    offline: bool,
) -> anyhow::Result<AdmissionInput> {
    let has_claim_source = claim_code_file.is_some() || claim_code_stdin || email.is_some();
    if admission_voucher_file.is_some() && has_claim_source {
        bail!(
            "--admission-voucher-file (or HOGMAN_ADMISSION_VOUCHER_FILE) cannot be combined with --claim-code-file, --claim-code-stdin, or --email"
        );
    }
    if claim_code_file.is_some() && claim_code_stdin {
        bail!("pass either --claim-code-file or --claim-code-stdin, not both");
    }

    if let Some(voucher_path) = admission_voucher_file {
        let voucher = read_admission_voucher_file(&voucher_path)?;
        return Ok(AdmissionInput::Voucher(voucher));
    }

    if !has_claim_source {
        return Ok(AdmissionInput::None);
    }

    if offline {
        bail!(
            "cannot redeem a signup claim code in --offline mode; run `hogman pen register` once online"
        );
    }

    validate_signup_url(&signup_url)?;
    let raw_email = email.as_deref().ok_or_else(|| {
        anyhow::anyhow!("--email <email> is required when using claim-code signup admission")
    })?;
    let norm_email = validate_signup_email(raw_email)?;

    let code = if let Some(code_path) = claim_code_file {
        read_claim_code_file(&code_path)?
    } else if claim_code_stdin || std::io::stdin().is_terminal() {
        read_claim_code_stdin_or_prompt().await?
    } else {
        bail!(
            "--email requires --claim-code-file <path> or --claim-code-stdin in non-interactive mode"
        );
    };

    Ok(AdmissionInput::ClaimCode {
        code,
        email: norm_email,
        signup_url,
    })
}

pub(super) async fn run_init(ctx: &CliContext, args: InitCommandArgs) -> anyhow::Result<()> {
    let InitCommandArgs {
        pen,
        name,
        apex,
        handle,
        device_name,
        registry,
        relays,
        server,
        offline,
        no_service,
        no_browser_setup,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
    } = args;

    validate_pen_slug(&pen)?;
    validate_pen_apex(&apex)?;
    if let Some(ref explicit_name) = name {
        validate_directory_display_str("pen_name", explicit_name)?;
    }
    let handle = normalize_member_handle(&handle)?;
    let device_name = device_name.unwrap_or_else(default_device_name);
    validate_directory_display_str("device_name", &device_name)?;
    validate_control_plane_url("registry", &registry, ctx.allow_insecure_http)?;
    for relay in &relays {
        validate_control_plane_url("relay", relay, ctx.allow_insecure_http)?;
    }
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

    let owner_signed_relays = if dir_relay_urls.is_empty() {
        Vec::new()
    } else {
        parse_and_validate_relays(&dir_relay_urls, false)?
    };

    let admission_input = load_admission_input(
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
        offline,
    )
    .await?;

    if !offline && !ctx.allow_insecure_http && matches!(admission_input, AdmissionInput::None) {
        bail!(
            "online `hogman init` requires signup admission: pass --claim-code-stdin (or --claim-code-file <path>) with --email <email>, pass --admission-voucher-file <path> (or HOGMAN_ADMISSION_VOUCHER_FILE), or pass --offline to initialize locally first"
        );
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
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_transport.public_key())?;
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )?;

    let (effective_pen, admission_voucher) = match admission_input {
        AdmissionInput::None => (pen, None),
        AdmissionInput::Voucher(voucher) => {
            if voucher.group_id != group_id.to_hex() {
                bail!(
                    "admission voucher group_id {:?} does not match generated Genesis group_id {:?}",
                    voucher.group_id,
                    group_id.to_hex()
                );
            }
            if voucher.pen_slug != pen {
                bail!(
                    "admission voucher pen_slug {:?} does not match --pen {:?}",
                    voucher.pen_slug,
                    pen
                );
            }
            (pen, Some(voucher))
        }
        AdmissionInput::ClaimCode {
            code,
            email: norm_email,
            signup_url: s_url,
        } => {
            let admitted =
                admit_pen_via_signup(&s_url, &code, &group_id, &pen, &norm_email).await?;
            (admitted.pen, Some(admitted.voucher))
        }
    };
    let display_name = name.unwrap_or_else(|| effective_pen.clone());
    validate_directory_display_str("pen_name", &display_name)?;

    let pen_slug_binding = sign_pen_slug_binding(&sk_owner, group_id, 1, &effective_pen)?;
    let mut dir_snap = DirectorySnapshot {
        pen_name: display_name,
        pen_slug: effective_pen.clone(),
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
    let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap)?;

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
    let freshness_att = mint_freshness_attestation_for_state(
        &rec_bundle.sk_recovery,
        &state_check,
        unix_now_secs(),
    )?;

    // Persist keys, pending Genesis (seq=1), authority log, adopted pen slug, and
    // admission_voucher BEFORE calling `POST /v2/pens` so a transient registry failure
    // never burns a redeemed single-use claim code (`V2`).
    let pending = store.persist_pending_op(&genesis)?;
    keychain.store_secret(
        &KeychainSlot::owner_key(group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        sk_owner.as_bytes(),
    )?;
    store_device_hybrid_kem(&keychain, group_id, &dev_kem)?;
    store_pen_gmk(&keychain, group_id, &gmk)?;

    let mut effective_relays = relays;
    let has_admission_voucher = admission_voucher.is_some();
    let mut rec = PenClientRecord::new_active(
        group_id,
        genesis_hash,
        effective_pen.clone(),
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
        effective_relays.clone(),
        Some(dir_snap),
    );
    rec.record_verified_authority_head(&state_check);
    rec.owner_signed_relay_urls = owner_signed_relays;
    rec.pen_slug_binding = Some(pen_slug_binding);
    rec.admission_voucher = admission_voucher.clone();
    rec.freshness_attestation = Some(freshness_att);
    rec.is_host = server;
    rec.set_gmk(gmk)?;
    store.upsert_pen(rec)?;
    store.save_pen_authority_log(&state_check)?;

    let mut registry_synced = false;
    if !offline {
        let client = RegistryClient::new(registry.clone(), ctx.allow_insecure_http)?;
        let create_resp = match client
            .create_pen(&sk_owner, &genesis, &[], admission_voucher.as_ref())
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                if has_admission_voucher {
                    bail!(
                        "POST /v2/pens to {registry} failed: {err}; pen '{effective_pen}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen}` before the voucher expires without spending another claim code"
                    );
                }
                bail!(
                    "POST /v2/pens to {registry} failed: {err}; pen '{effective_pen}' was saved locally — retry with `hogman pen register {effective_pen}`"
                );
            }
        };
        store.clear_pending_op(&group_id, genesis.body.seq)?;
        let registry_relays =
            parse_and_validate_relays(&create_resp.allowed_relay_urls, ctx.allow_insecure_http)?;
        if effective_relays.is_empty() && !registry_relays.is_empty() {
            effective_relays = registry_relays;
            let relays_for_store = effective_relays.clone();
            store.mutate_pen_atomic(&group_id, |updated_rec| {
                updated_rec.allowed_relay_urls = relays_for_store;
                Ok(())
            })?;
        }
        registry_synced = true;
    }

    let relay_url_out = effective_relays.first().map(Url::to_string);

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
                "pen": effective_pen,
                "pen_slug": effective_pen,
                "pen_apex": apex,
                "handle": handle,
                "device_name": device_name,
                "is_host": server,
                "recovery_phrase": &*words,
                "registry_url": registry.to_string(),
                "relay_url": relay_url_out,
                "registry_synced": registry_synced,
                "has_admission_voucher": has_admission_voucher,
            }))?
        );
    } else {
        println!(
            "Initialized pen '{effective_pen}' (GroupID: {})",
            group_id.to_hex()
        );
        if registry_synced {
            println!("Genesis committed to registry {} (seq=1).", registry);
        } else {
            println!("Genesis op persisted locally for exact-byte POST (seq=1, offline).");
        }
        let use_color = should_use_color(
            std::io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        );
        let mut callout = format_recovery_phrase_callout(&words, use_color);
        if use_color {
            println!("\n{callout}");
        } else {
            println!("{callout}");
        }
        callout.zeroize();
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

/// Returns `true` only when stdout is an interactive terminal and `NO_COLOR` is unset or empty.
pub(crate) fn should_use_color(stdout_is_tty: bool, no_color: Option<&OsStr>) -> bool {
    stdout_is_tty && no_color.is_none_or(|v| v.is_empty())
}

/// Formats the 24-word offline recovery phrase callout shown once during `hogman init`.
///
/// When `use_color` is `true` (interactive TTY with `NO_COLOR` unset/empty), renders a
/// high-contrast ANSI box with bold bright-yellow border/header and bold bright-white wrapped words.
/// When `use_color` is `false` (piped output or `NO_COLOR` set), emits clean plain text with
/// zero ANSI escape sequences.
pub(crate) fn format_recovery_phrase_callout(phrase: &str, use_color: bool) -> String {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if !use_color {
        return format!(
            "Write down your 24-word offline recovery phrase (shown ONCE):\n  {}",
            words.join(" ")
        );
    }

    const HEADER: &str =
        "IMPORTANT — WRITE DOWN YOUR 24-WORD OFFLINE RECOVERY PHRASE (SHOWN ONCE):";
    const ANSI_GOLD: &str = "\x1b[1;93m";
    const ANSI_WHITE: &str = "\x1b[1;97m";
    const ANSI_RESET: &str = "\x1b[0m";

    let mut wrapped_lines: Vec<String> = Vec::new();
    for chunk in words.chunks(6) {
        wrapped_lines.push(chunk.join(" "));
    }
    if wrapped_lines.is_empty() {
        wrapped_lines.push(String::new());
    }

    let inner_width = wrapped_lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
        .max(HEADER.chars().count());
    let horiz = "═".repeat(inner_width + 2);

    let mut out = String::new();
    out.push_str(&format!("{ANSI_GOLD}╔{horiz}╗{ANSI_RESET}\n"));
    let header_pad = " ".repeat(inner_width.saturating_sub(HEADER.chars().count()));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {HEADER}{header_pad} ║{ANSI_RESET}\n"
    ));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {} ║{ANSI_RESET}\n",
        " ".repeat(inner_width)
    ));
    for line in &wrapped_lines {
        let pad = " ".repeat(inner_width.saturating_sub(line.chars().count()));
        out.push_str(&format!(
            "{ANSI_GOLD}║ {ANSI_WHITE}{line}{pad}{ANSI_GOLD} ║{ANSI_RESET}\n"
        ));
    }
    out.push_str(&format!("{ANSI_GOLD}╚{horiz}╝{ANSI_RESET}"));
    out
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
        bail!("derived recovery public key does not match pinned pk_recovery for pen '{pen}'");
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
        Some(ref st) => {
            find_reactivated_devices_on_rollback(st, rollback_to_seq, rec.directory.as_ref())?
        }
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
                println!(
                    "Pen '{}' (GroupID: {}):",
                    rec.pen_slug,
                    rec.group_id.to_hex()
                );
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
                bail!(
                    "pass at least one --relay <https-url> or pass --clear to clear owner-signed relays"
                );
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
        PenCommand::Register(args) => run_pen_register(ctx, *args).await,
    }
}

async fn run_pen_register(
    ctx: &CliContext,
    args: super::args::PenRegisterArgs,
) -> anyhow::Result<()> {
    let super::args::PenRegisterArgs {
        pen,
        registry,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
    } = args;
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let rec = resolve_pen(&store, &pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "cannot register pen '{}' while in {:?} state",
            rec.pen_slug,
            rec.status
        );
    }

    let target_registry = registry.unwrap_or_else(|| rec.registry_url.clone());
    validate_control_plane_url("registry", &target_registry, ctx.allow_insecure_http)?;

    let sk_owner = load_owner_secret_key(&keychain, rec.group_id)?;
    let pending_genesis = store.load_pending_op(&rec.group_id, 1)?;
    let has_pending_genesis = pending_genesis.is_some();
    let genesis_entry = if let Some(pending) = pending_genesis {
        SignedLogEntry::from_canonical_cbor(&pending.canonical_cbor)?
    } else if let Some(local_state) = store.load_pen_authority_log(&rec.group_id)? {
        local_state.entry(1).cloned().ok_or_else(|| {
            anyhow::anyhow!(
                "local Genesis entry (seq=1) not found in authority log for pen '{}'",
                rec.pen_slug
            )
        })?
    } else {
        bail!(
            "local Genesis entry (seq=1) not found for pen '{}' (initialize locally with `hogman init --offline` first)",
            rec.pen_slug
        );
    };

    let genesis_state = AuthorityState::from_genesis(genesis_entry.clone())?;
    if genesis_state.group_id() != rec.group_id || genesis_state.genesis_hash() != rec.genesis_hash
    {
        bail!(
            "local Genesis entry does not match pinned (group_id, genesis_hash) for pen '{}'",
            rec.pen_slug
        );
    }
    if sk_owner.public_key() != genesis_state.pk_owner()
        || sk_owner.public_key() != rec.genesis_pk_owner
    {
        bail!(
            "local owner signing key does not match Genesis pk_owner for pen '{}'",
            rec.pen_slug
        );
    }
    let gmk = load_verified_pen_gmk(&keychain, &genesis_state)?;

    // Validate admission inputs BEFORE redeeming any single-use claim code or hitting registry.
    let admission_input = load_admission_input(
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
        false,
    )
    .await?;

    if !ctx.allow_insecure_http
        && matches!(admission_input, AdmissionInput::None)
        && rec.admission_voucher.is_none()
    {
        bail!(
            "online `hogman pen register` requires signup admission: pass --claim-code-stdin (or --claim-code-file <path>) with --email <email>, or pass --admission-voucher-file <path> (or HOGMAN_ADMISSION_VOUCHER_FILE)"
        );
    }

    let client = RegistryClient::new(target_registry.clone(), ctx.allow_insecure_http)?;

    let (effective_pen_slug, admission_voucher) = match admission_input {
        AdmissionInput::None => match rec.admission_voucher.clone() {
            Some(v) => {
                v.validate()?;
                if v.group_id != rec.group_id.to_hex() || v.pen_slug != rec.pen_slug {
                    bail!(
                        "persisted admission voucher does not match pen '{}' ({})",
                        rec.pen_slug,
                        rec.group_id.to_hex()
                    );
                }
                (rec.pen_slug.clone(), Some(v))
            }
            None => (rec.pen_slug.clone(), None),
        },
        AdmissionInput::Voucher(voucher) => {
            if voucher.group_id != rec.group_id.to_hex() {
                bail!(
                    "admission voucher group_id {:?} does not match pen '{}' group_id {:?}",
                    voucher.group_id,
                    rec.pen_slug,
                    rec.group_id.to_hex()
                );
            }
            if voucher.pen_slug != rec.pen_slug {
                bail!(
                    "admission voucher pen_slug {:?} does not match local pen_slug {:?}",
                    voucher.pen_slug,
                    rec.pen_slug
                );
            }
            (rec.pen_slug.clone(), Some(voucher))
        }
        AdmissionInput::ClaimCode {
            code,
            email: norm_email,
            signup_url: s_url,
        } => {
            // Preflight `target_registry` BEFORE spending a single-use claim code (`V2`):
            // - Already registered (200) -> refuse without calling signup.
            // - Transport / 5xx / 403 -> fail closed without calling signup.
            // - 404 Not Found -> safe to check saved voucher and redeem claim code.
            match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                Ok(Some(_meta)) => {
                    bail!(
                        "pen '{}' ({}) is already registered on {} — refusing to spend a new claim code",
                        rec.pen_slug,
                        rec.group_id.to_hex(),
                        target_registry
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    bail!(
                        "failed checking whether pen '{}' ({}) already exists on {} before spending claim code: {err}",
                        rec.pen_slug,
                        rec.group_id.to_hex(),
                        target_registry
                    );
                }
            }
            if let Some(ref saved) = rec.admission_voucher
                && saved.validate().is_ok()
                && saved.group_id == rec.group_id.to_hex()
                && unix_now_secs() <= saved.expires_at
            {
                bail!(
                    "pen '{}' already has an unexpired saved admission voucher; retry `hogman pen register {}` without a claim code to reuse it",
                    rec.pen_slug,
                    rec.pen_slug
                );
            }
            let admitted =
                admit_pen_via_signup(&s_url, &code, &rec.group_id, &rec.pen_slug, &norm_email)
                    .await?;
            (admitted.pen, Some(admitted.voucher))
        }
    };

    let pen_slug_binding = sign_pen_slug_binding(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        &effective_pen_slug,
    )?;
    genesis_state.verify_pen_slug_binding(&pen_slug_binding)?;

    let mut dir_snap = rec.directory.clone().unwrap_or_default();
    if dir_snap.pen_name.is_empty() || dir_snap.pen_name == rec.pen_slug {
        dir_snap.pen_name = effective_pen_slug.clone();
    }
    dir_snap.pen_slug = effective_pen_slug.clone();
    dir_snap.pen_slug_binding = Some(pen_slug_binding.clone());
    if dir_snap.allowed_relay_urls.is_empty() && !rec.owner_signed_relay_urls.is_empty() {
        dir_snap.allowed_relay_urls = collect_directory_relay_urls(&rec.owner_signed_relay_urls)?;
    }

    // Persist adopted slug, pen_slug_binding, admission_voucher, registry_url, and updated
    // directory into ClientStore (`0600`) BEFORE `POST /v2/pens` or `PUT /directory` so a
    // registry failure can be retried cleanly without spending another claim code (`V2`).
    let has_admission_voucher = admission_voucher.is_some();
    if has_admission_voucher {
        let slug_pre = effective_pen_slug.clone();
        let reg_pre = target_registry.clone();
        let binding_pre = pen_slug_binding.clone();
        let voucher_pre = admission_voucher.clone();
        let dir_pre = dir_snap.clone();
        store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
            updated_rec.pen_slug = slug_pre;
            updated_rec.registry_url = reg_pre;
            updated_rec.pen_slug_binding = Some(binding_pre);
            updated_rec.admission_voucher = voucher_pre;
            updated_rec.directory = Some(dir_pre);
            Ok(())
        })?;
    }

    let (plan_tier, pinned_relay_url, allowed_relay_urls) = if !has_pending_genesis {
        match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
            Ok(Some(meta)) => (
                meta.plan_tier,
                meta.pinned_relay_url,
                meta.allowed_relay_urls,
            ),
            Ok(None) => match client
                .create_pen(&sk_owner, &genesis_entry, &[], admission_voucher.as_ref())
                .await
            {
                Ok(resp) => {
                    let _ = store.clear_pending_op(&rec.group_id, 1);
                    (
                        resp.plan_tier,
                        resp.pinned_relay_url,
                        resp.allowed_relay_urls,
                    )
                }
                Err(err) => {
                    if has_admission_voucher {
                        bail!(
                            "POST /v2/pens to {target_registry} failed: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` before the voucher expires without spending another claim code"
                        );
                    }
                    return Err(err.into());
                }
            },
            Err(err) => {
                if has_admission_voucher {
                    bail!(
                        "failed checking pen '{effective_pen_slug}' status on {target_registry}: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code"
                    );
                }
                return Err(err.into());
            }
        }
    } else {
        match client
            .create_pen(&sk_owner, &genesis_entry, &[], admission_voucher.as_ref())
            .await
        {
            Ok(resp) => {
                let _ = store.clear_pending_op(&rec.group_id, 1);
                (
                    resp.plan_tier,
                    resp.pinned_relay_url,
                    resp.allowed_relay_urls,
                )
            }
            Err(RegistryClientError::HttpStatus {
                status: 409,
                message,
            }) => match client.probe_pen_exists(&sk_owner, &rec.group_id).await {
                Ok(Some(meta))
                    if meta.head_seq >= 1
                        && (meta.head_seq > 1 || meta.head_hash == rec.genesis_hash) =>
                {
                    let _ = store.clear_pending_op(&rec.group_id, 1);
                    (
                        meta.plan_tier,
                        meta.pinned_relay_url,
                        meta.allowed_relay_urls,
                    )
                }
                _ => {
                    return Err(RegistryClientError::HttpStatus {
                        status: 409,
                        message,
                    }
                    .into());
                }
            },
            Err(err) => {
                if has_admission_voucher {
                    bail!(
                        "POST /v2/pens to {target_registry} failed: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` before the voucher expires without spending another claim code"
                    );
                }
                return Err(err.into());
            }
        }
    };

    let next_dir_seq = rec.directory_seq.saturating_add(1).max(1);
    let signed_dir = SignedDirectorySnapshot::sign(
        &sk_owner,
        rec.group_id,
        genesis_state.owner_epoch(),
        genesis_state.gmk_epoch(),
        next_dir_seq,
        &gmk,
        &dir_snap,
    )?;
    let dir_cbor = signed_dir.to_canonical_cbor()?;
    if let Err(err) = client
        .put_directory(&rec.group_id, &sk_owner, &dir_cbor)
        .await
    {
        if has_admission_voucher {
            bail!(
                "PUT /v2/pens/{}/directory on {target_registry} failed: {err}; pen '{effective_pen_slug}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen_slug}` without spending another claim code",
                rec.group_id.to_hex()
            );
        }
        return Err(err.into());
    }

    let effective_relays = if !rec.owner_signed_relay_urls.is_empty() {
        let mut pinned = rec.owner_signed_relay_urls.clone();
        apply_pinned_relay_hint(&mut pinned, &pinned_relay_url);
        pinned
    } else {
        let mut reg_relays =
            parse_and_validate_relays(&allowed_relay_urls, ctx.allow_insecure_http)?;
        if reg_relays.is_empty() {
            rec.allowed_relay_urls.clone()
        } else {
            apply_pinned_relay_hint(&mut reg_relays, &pinned_relay_url);
            reg_relays
        }
    };

    let voucher_tier = admission_voucher.as_ref().map(|v| v.tier.clone());
    let slug_for_store = effective_pen_slug.clone();
    let reg_for_store = target_registry.clone();
    let relays_for_store = effective_relays.clone();
    let binding_for_store = pen_slug_binding;
    let voucher_for_store = admission_voucher;
    let dir_for_store = dir_snap;

    store.mutate_pen_atomic(&rec.group_id, |updated_rec| {
        updated_rec.pen_slug = slug_for_store;
        updated_rec.registry_url = reg_for_store;
        updated_rec.allowed_relay_urls = relays_for_store;
        updated_rec.pen_slug_binding = Some(binding_for_store);
        updated_rec.admission_voucher = voucher_for_store;
        updated_rec.directory = Some(dir_for_store);
        updated_rec.directory_seq = next_dir_seq;
        Ok(())
    })?;

    let relay_strings: Vec<String> = effective_relays
        .iter()
        .map(canonical_relay_url_str)
        .collect();
    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": rec.group_id.to_hex(),
                "genesis_hash": rec.genesis_hash.to_hex(),
                "pen": effective_pen_slug,
                "pen_slug": effective_pen_slug,
                "plan_tier": plan_tier,
                "voucher_tier": voucher_tier,
                "registry_url": target_registry.to_string(),
                "allowed_relay_urls": relay_strings,
                "dir_seq": next_dir_seq,
                "registry_synced": true,
                "has_admission_voucher": has_admission_voucher,
            }))?
        );
    } else {
        println!(
            "Registered pen '{effective_pen_slug}' (GroupID: {}) on {} (plan_tier={}, dir_seq={next_dir_seq}).",
            rec.group_id.to_hex(),
            target_registry,
            plan_tier
        );
    }
    Ok(())
}
