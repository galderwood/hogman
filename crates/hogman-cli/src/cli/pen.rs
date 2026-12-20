//! Pen lifecycle command handlers: `init` and `recover`.

use std::collections::BTreeSet;
#[cfg(test)]
use std::ffi::OsStr;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    AuthorityState, CanonicalCbor, CertGrantScope, DefaultDeviceNameProposal, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION,
    RecoveryPhrase, SigAlg, SignedDirectorySnapshot, SignedLogEntry, SignupAdmissionVoucher,
    UnsignedLogEntry, WrapAlg, compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key,
    encrypt_directory, normalize_and_validate_device_name, normalize_member_handle,
    sign_acme_root_grant, sign_device_pop, sign_genesis_freshness_attestation,
    sign_pen_slug_binding, validate_directory_display_str, wrap_gmk,
};

use crate::config::{
    HogmanConfig, config_path, load_config, resolve_effective_pen_arg, save_config,
};
use crate::ops::{
    InitHostdConfigRequest, PenDeleteSummary, apply_pinned_relay_hint, canonical_relay_url_str,
    collect_directory_relay_urls, default_acme_ns1_for_auto_init, ensure_not_pen_owner_for_leave,
    ensure_owner_ek_on_directory, execute_leave_pen, execute_pen_cancel_delete, execute_pen_delete,
    init_hostd_config, inspect_pen_for_delete, load_owner_secret_key, load_owner_secret_key_opt,
    load_verified_pen_gmk, mint_freshness_attestation_for_state, recover_rotate_owner,
    rename_member, resolve_pen, set_pen_relays, store_owner_kem_keypair, unix_now_secs,
};
use crate::registry_client::{RegistryClient, RegistryClientError};
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore,
    LocalFileKeychain, PenClientRecord, PenLifecycleStatus, assert_owner_transport_key_separation,
    format_reactivated_devices_warning, is_loopback_control_plane_host, validate_control_plane_url,
};

use super::admission::{
    DEFAULT_SIGNUP_URL, PenRequiredForPaidTier, admit_pen_via_signup_with_proxy,
    read_admission_voucher_file, read_claim_code_file, read_claim_code_stdin_or_prompt,
    read_regular_file_bounded, read_stdin_bounded, validate_pig_claim_code, validate_signup_email,
    validate_signup_url,
};
use super::approve::{ApprovePromptIo, StdApproveIo};
use super::cli_handoff::{
    CLI_HANDOFF_DEFAULT_TIMEOUT, CliHandoffOutcome, run_cli_loopback_handoff,
};
use super::style;
use super::terminal::{
    prompt_device_name_proposal_with_io, prompt_handle_with_default_io, prompt_pen_name_with_io,
    propose_default_device_name_with_config, propose_default_handle_from_os_user,
    resolve_default_device_name_non_interactive, sanitize_cli_display,
};
use super::{
    CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, MemberCommand, PenCommand,
    load_or_init_master_seed, note_implicit_pen, parse_and_validate_relays,
    store_device_hybrid_kem, store_pen_gmk,
};

/// Exact reassurance printed whenever `hogman init` (or `pen register`) fails BEFORE redeeming
/// a supplied `PIG-XXXX-XXXX` sign-up code (`#4649`).
pub const CLAIM_CODE_UNUSED_NOTICE: &str = "Your sign-up code was NOT used; it is still valid.";

/// Warning emitted on stderr when a `PIG-XXXX-XXXX` sign-up code is passed via argv (`#4651` inv. 10).
pub const POSITIONAL_CLAIM_CODE_ARGV_WARNING: &str = "Warning: passing a sign-up code on the command line can appear in shell history and process listings. Run `hogman init` without the code in a terminal or use `--claim-code-stdin` on shared machines.";

/// Arguments for `hogman init`.
///
/// Note: when `--json` is passed, `recovery_phrase` is emitted on stdout; callers should avoid
/// piping JSON output to logs or shared terminals.
pub(super) struct InitCommandArgs {
    pub code: Option<String>,
    pub pen: Option<String>,
    pub name: Option<String>,
    pub apex: Option<String>,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub registry: Option<Url>,
    pub relays: Vec<Url>,
    pub server: bool,
    pub client_only: bool,
    pub no_browser_open: bool,
    pub offline: bool,
    pub no_service: bool,
    pub no_browser_setup: bool,
    pub admission_voucher_file: Option<PathBuf>,
    pub claim_code_file: Option<PathBuf>,
    pub claim_code_stdin: bool,
    pub email: Option<String>,
    pub signup_url: Option<Url>,
}

enum AdmissionInput {
    None,
    Voucher(SignupAdmissionVoucher),
    ClaimCode {
        code: Zeroizing<String>,
        email: Option<String>,
        signup_url: Url,
    },
}

/// Resolves `(pen, handle, device_name)` for `hogman init` using an explicit
/// [`DefaultDeviceNameProposal`] without silent truncation (`D-56`, `#4649`, `#4664`, `#4675`).
pub fn resolve_init_prompts_with_proposal_io<IO: ApprovePromptIo>(
    pen: Option<&str>,
    handle: Option<&str>,
    device_name: Option<&str>,
    default_proposal: &DefaultDeviceNameProposal,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(String, String, String)> {
    let resolved_pen = match pen {
        Some(raw) => {
            validate_pen_slug(raw)?;
            raw.to_owned()
        }
        None if interactive => prompt_pen_name_with_io(io)?,
        None => bail!("--pen <slug> is required in non-interactive mode"),
    };
    let resolved_handle = match handle {
        Some(raw) => normalize_member_handle(raw)?,
        None if interactive => prompt_handle_with_default_io(None, io)?,
        None => bail!("--handle <handle> is required in non-interactive mode"),
    };
    let resolved_device_name = match device_name {
        Some(raw) => normalize_and_validate_device_name(raw)?,
        None if interactive => prompt_device_name_proposal_with_io(default_proposal, io)?,
        None => resolve_default_device_name_non_interactive(default_proposal)?,
    };
    Ok((resolved_pen, resolved_handle, resolved_device_name))
}

/// Resolves `(pen, handle, device_name)` for `hogman init`, prompting interactively in a TTY
/// (never asking upfront about server mode and never defaulting handle to `"owner"`) and
/// failing closed in non-TTY when `--pen` or `--handle` is omitted (`#4649`, `#4664`, `#4675`).
pub fn resolve_init_prompts_with_io<IO: ApprovePromptIo>(
    pen: Option<&str>,
    handle: Option<&str>,
    device_name: Option<&str>,
    config: &HogmanConfig,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(String, String, String)> {
    let proposal = propose_default_device_name_with_config(config);
    resolve_init_prompts_with_proposal_io(pen, handle, device_name, &proposal, interactive, io)
}

#[allow(clippy::too_many_arguments)]
async fn load_admission_input(
    inline_code: Option<String>,
    admission_voucher_file: Option<PathBuf>,
    claim_code_file: Option<PathBuf>,
    claim_code_stdin: bool,
    prompt_interactive_code: bool,
    email: Option<String>,
    signup_url: Url,
    offline: bool,
) -> anyhow::Result<AdmissionInput> {
    let has_claim_source =
        inline_code.is_some() || claim_code_file.is_some() || claim_code_stdin || email.is_some();
    if admission_voucher_file.is_some() && has_claim_source {
        bail!(
            "--admission-voucher-file (or HOGMAN_ADMISSION_VOUCHER_FILE) cannot be combined with a sign-up code, --claim-code-file, --claim-code-stdin, or --email"
        );
    }
    let code_source_count = usize::from(inline_code.is_some())
        + usize::from(claim_code_file.is_some())
        + usize::from(claim_code_stdin);
    if code_source_count > 1 {
        bail!(
            "pass only one sign-up code source ([CODE], --claim-code-file, or --claim-code-stdin)"
        );
    }

    if let Some(voucher_path) = admission_voucher_file {
        let voucher = read_admission_voucher_file(&voucher_path)?;
        return Ok(AdmissionInput::Voucher(voucher));
    }

    if !has_claim_source && !prompt_interactive_code {
        return Ok(AdmissionInput::None);
    }

    if offline {
        bail!(
            "cannot redeem a signup claim code in --offline mode; run `hogman pen register` once online"
        );
    }

    validate_signup_url(&signup_url)?;
    let norm_email = email.as_deref().map(validate_signup_email).transpose()?;

    let code = if let Some(raw_code) = inline_code {
        validate_pig_claim_code(&raw_code)?
    } else if let Some(code_path) = claim_code_file {
        read_claim_code_file(&code_path)?
    } else if claim_code_stdin || prompt_interactive_code || std::io::stdin().is_terminal() {
        read_claim_code_stdin_or_prompt().await?
    } else {
        bail!(
            "--email requires a sign-up code (--claim-code-stdin, --claim-code-file <path>, or [CODE]) in non-interactive mode"
        );
    };

    Ok(AdmissionInput::ClaimCode {
        code,
        email: norm_email,
        signup_url,
    })
}

fn attach_unused_code_notice(
    ctx: &CliContext,
    claim_code_supplied: bool,
    err: anyhow::Error,
) -> anyhow::Error {
    if claim_code_supplied {
        if !ctx.json {
            eprintln!("{CLAIM_CODE_UNUSED_NOTICE}");
        }
        anyhow::anyhow!("{err}\n{CLAIM_CODE_UNUSED_NOTICE}")
    } else {
        err
    }
}

fn read_os_user_env() -> Option<String> {
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    None
}

/// Returns sorted existing pen slugs in `state_dir` and a suggested default handle for
/// interactive `hogman init` (`#4889`).
///
/// Prefers this device's handle in `default_pen` (if present and valid), else the first existing
/// pen (by sorted slug) with a valid local device handle, else
/// [`propose_default_handle_from_os_user`]. Gracefully returns `(vec![], fallback)` when state
/// is missing or unreadable.
pub(crate) fn existing_pens_summary_and_default_handle(
    state_dir: &Path,
    default_pen: Option<&str>,
    os_user_raw: Option<&str>,
) -> (Vec<String>, Option<String>) {
    let store = match ClientStore::open_readonly(state_dir.to_path_buf()) {
        Ok(s) => s,
        Err(_) => return (Vec::new(), propose_default_handle_from_os_user(os_user_raw)),
    };
    let mut pens = store.list_pens();
    if pens.is_empty() {
        return (Vec::new(), propose_default_handle_from_os_user(os_user_raw));
    }
    pens.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug));

    let slugs: Vec<String> = pens.iter().map(|r| r.pen_slug.clone()).collect();
    let local_handle = |rec: &PenClientRecord| -> Option<String> {
        let raw = rec
            .directory
            .as_ref()?
            .members
            .get(&rec.device_pubkey)?
            .handle
            .as_str();
        let norm = normalize_member_handle(raw).ok()?;
        (norm != "owner").then_some(norm)
    };
    let preferred = default_pen
        .and_then(|slug| pens.iter().copied().find(|rec| rec.pen_slug == slug))
        .and_then(local_handle)
        .or_else(|| pens.iter().copied().find_map(local_handle))
        .or_else(|| propose_default_handle_from_os_user(os_user_raw));

    (slugs, preferred)
}

fn format_existing_pens_headsup(existing_pens: &[String]) -> String {
    let sanitized: Vec<String> = existing_pens
        .iter()
        .map(|s| sanitize_cli_display(s))
        .collect();
    let count = existing_pens.len();
    let noun = if count == 1 { "pen" } else { "pens" };
    format!(
        "\nThis device is already in {count} {noun} ({}). Creating a new pen — press Ctrl-C to cancel.\n\n",
        sanitized.join(", ")
    )
}

/// Formats the concise `✓ Created pen` summary line for default (`verbose == false`) `hogman init`.
pub(crate) fn format_init_created_line(
    pen_slug: &str,
    apex: &str,
    offline: bool,
    use_color: bool,
) -> String {
    let safe_slug = sanitize_cli_display(pen_slug);
    let safe_apex = sanitize_cli_display(apex);
    if offline {
        format!(
            "✓ Created pen '{}' (offline)",
            style::pen_name(&safe_slug, use_color)
        )
    } else {
        format!(
            "✓ Created pen '{}' ({safe_slug}.{safe_apex})",
            style::pen_name(&safe_slug, use_color)
        )
    }
}

/// Formats the crisp `"Ready!"` next-steps footer shown on successful human `hogman init`.
pub(crate) fn format_init_ready_footer(enable_hosting: bool) -> String {
    let mut out = String::from("\nReady! Next steps:\n");
    out.push_str("  hogman vt100                     Open the live pen console\n");
    if enable_hosting {
        out.push_str("  hogman share <name> <target>     Share a web app, folder, or game\n");
    }
    out.push_str("  hogman open                      Invite someone to join");
    out
}

/// Runs `hogman init` with explicit verbosity control (`--verbose` prints plumbing details such
/// as `GroupID`, `seq=1`/`seq=2` commit notes, and full service install paths).
///
/// Note: `init --json` emits `recovery_phrase` on stdout — avoid piping it to logs.
pub(super) async fn run_init_with_verbosity(
    ctx: &CliContext,
    args: InitCommandArgs,
    verbose: bool,
) -> anyhow::Result<()> {
    let InitCommandArgs {
        code,
        pen,
        name,
        apex,
        handle,
        device_name,
        registry,
        relays,
        server,
        client_only,
        no_browser_open,
        offline,
        no_service,
        no_browser_setup,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
    } = args;

    if server && client_only {
        bail!("--server and --client-only cannot be combined");
    }
    // D-98: hosting is enabled by default on `hogman init` unless `--client-only` is passed.
    let enable_hosting = !client_only;

    if code.is_some() {
        eprintln!("{POSITIONAL_CLAIM_CODE_ARGV_WARNING}");
    }
    let mut claim_code_supplied = code.is_some() || claim_code_file.is_some() || claim_code_stdin;

    // Pre-redemption validation & setup phase: ANY failure here happens BEFORE the sign-up
    // code is sent to the signup server, so we inform the user their code is still valid.
    let pre_res = async {
        // Validate positional/flag `PIG-XXXX-XXXX` code and all explicit flags FIRST before
        // prompting interactively or hitting the network.
        let validated_inline_code = match code {
            Some(raw) => Some(validate_pig_claim_code(&raw)?.to_string()),
            None => None,
        };

        let apex = apex
            .or_else(|| ctx.config.apex.clone())
            .unwrap_or_else(|| DEFAULT_PEN_APEX.to_owned());
        validate_pen_apex(&apex)?;
        if let Some(ref explicit_name) = name {
            validate_directory_display_str("pen_name", explicit_name)?;
        }

        let registry = match registry {
            Some(u) => u,
            None => match ctx.config.validated_registry_url(ctx.allow_insecure_http)? {
                Some(u) => u,
                None => Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL is valid"),
            },
        };
        let signup_url = match signup_url {
            Some(u) => u,
            None => match ctx.config.validated_signup_url(ctx.allow_insecure_http)? {
                Some(u) => u,
                None => Url::parse(DEFAULT_SIGNUP_URL).expect("default signup URL is valid"),
            },
        };
        let proxy = ctx.config.validated_proxy_url()?;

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

        let interactive = std::io::stdin().is_terminal() && !ctx.json;
        let has_any_admission = validated_inline_code.is_some()
            || admission_voucher_file.is_some()
            || claim_code_file.is_some()
            || claim_code_stdin
            || email.is_some();
        let prompt_interactive_code = !offline && !ctx.allow_insecure_http && !has_any_admission;
        if prompt_interactive_code && !interactive {
            bail!(
                "online `hogman init` requires signup admission in non-interactive mode: pipe a sign-up code via `--claim-code-stdin`, pass `--claim-code-file <path>` or `--admission-voucher-file <path>` (or HOGMAN_ADMISSION_VOUCHER_FILE), or pass `--offline` to initialize locally first"
            );
        }

        // For Free pens (online without explicit --pen), do NOT prompt for a pen name —
        // signup assigns an 8-char CSPRNG slug automatically (D-98, #4785).
        let needs_pen_now = offline || ctx.allow_insecure_http || admission_voucher_file.is_some();
        let mut std_io = StdApproveIo;
        let default_handle = if interactive {
            let os_user = read_os_user_env();
            let (existing_pens, suggested_handle) = existing_pens_summary_and_default_handle(
                &ctx.state_dir,
                ctx.config.default_pen.as_deref(),
                os_user.as_deref(),
            );
            if !existing_pens.is_empty() {
                std_io.write_prompt(&format_existing_pens_headsup(&existing_pens))?;
            }
            suggested_handle
        } else {
            None
        };
        let mut resolved_pen = match pen.as_deref() {
            Some(raw) => {
                validate_pen_slug(raw)?;
                raw.to_owned()
            }
            None if needs_pen_now && interactive => prompt_pen_name_with_io(&mut std_io)?,
            None if needs_pen_now => bail!("--pen <slug> is required in non-interactive mode"),
            None => String::new(),
        };
        let handle = match handle.as_deref() {
            Some(raw) => normalize_member_handle(raw)?,
            None if interactive => {
                prompt_handle_with_default_io(default_handle.as_deref(), &mut std_io)?
            }
            None => bail!("--handle <handle> is required in non-interactive mode"),
        };
        let proposal = propose_default_device_name_with_config(&ctx.config);
        let device_name = match device_name.as_deref() {
            Some(raw) => normalize_and_validate_device_name(raw)?,
            None if interactive => prompt_device_name_proposal_with_io(&proposal, &mut std_io)?,
            None => resolve_default_device_name_non_interactive(&proposal)?,
        };

        let admission_input = if prompt_interactive_code {
            validate_signup_url(&signup_url)?;
            let _ = std_io.write_prompt("\n");
            let code = match run_cli_loopback_handoff(
                &signup_url,
                !no_browser_open,
                CLI_HANDOFF_DEFAULT_TIMEOUT,
            )
            .await?
            {
                CliHandoffOutcome::Received { code, pen_slug } => {
                    if resolved_pen.is_empty()
                        && let Some(p) = pen_slug
                    {
                        resolved_pen = p;
                    }
                    code
                }
                CliHandoffOutcome::TimedOut => {
                    eprintln!("Browser hand-off timed out; paste your sign-up code manually.");
                    read_claim_code_stdin_or_prompt().await?
                }
            };
            AdmissionInput::ClaimCode {
                code,
                email: None,
                signup_url,
            }
        } else {
            load_admission_input(
                validated_inline_code,
                admission_voucher_file,
                claim_code_file,
                claim_code_stdin,
                false,
                email,
                signup_url,
                offline,
            )
            .await?
        };
        if matches!(admission_input, AdmissionInput::ClaimCode { .. }) {
            claim_code_supplied = true;
        }
        let pen = resolved_pen;

        let all_relay_strs: Vec<String> = relays.iter().map(Url::to_string).collect();
        parse_and_validate_relays(&all_relay_strs, ctx.allow_insecure_http)?;

        let store = ClientStore::open(ctx.state_dir.clone())?;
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

        Ok::<_, anyhow::Error>((
            pen,
            name,
            apex,
            handle,
            device_name,
            registry,
            relays,
            dir_relay_urls,
            owner_signed_relays,
            proxy,
            admission_input,
            store,
            keychain,
            sk_owner,
            group_id,
            rec_bundle,
            sk_transport,
            dev_kem,
            dev_ek,
            dev_pop,
            gmk,
            key_commit,
            dev_wrap,
            rec_wrap,
        ))
    }
    .await;
    let pre = pre_res.map_err(|err| attach_unused_code_notice(ctx, claim_code_supplied, err))?;

    let (
        pen,
        name,
        apex,
        handle,
        device_name,
        registry,
        relays,
        dir_relay_urls,
        owner_signed_relays,
        proxy,
        admission_input,
        mut store,
        keychain,
        sk_owner,
        group_id,
        rec_bundle,
        sk_transport,
        dev_kem,
        dev_ek,
        dev_pop,
        gmk,
        key_commit,
        dev_wrap,
        rec_wrap,
    ) = pre;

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
            let admitted = match admit_pen_via_signup_with_proxy(
                &s_url,
                &code,
                &group_id,
                &pen,
                norm_email.as_deref(),
                proxy.as_ref(),
            )
            .await
            {
                Ok(a) => a,
                Err(err) if err.is::<PenRequiredForPaidTier>() => {
                    if std::io::stdin().is_terminal() && !ctx.json {
                        let mut std_io = StdApproveIo;
                        let vanity = prompt_pen_name_with_io(&mut std_io)?;
                        admit_pen_via_signup_with_proxy(
                            &s_url,
                            &code,
                            &group_id,
                            &vanity,
                            norm_email.as_deref(),
                            proxy.as_ref(),
                        )
                        .await
                        .map_err(|e| attach_unused_code_notice(ctx, true, e))?
                    } else {
                        return Err(attach_unused_code_notice(ctx, true, err));
                    }
                }
                Err(err) => return Err(err),
            };
            (admitted.pen, Some(admitted.voucher))
        }
    };
    let display_name = name.unwrap_or_else(|| effective_pen.clone());
    validate_directory_display_str("pen_name", &display_name)?;

    let owner_kem = HybridKemKeyPair::generate()?;
    let owner_ek = owner_kem.public_key()?;
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;

    let pen_slug_binding = sign_pen_slug_binding(&sk_owner, group_id, 1, &effective_pen)?;
    let mut dir_snap = DirectorySnapshot {
        pen_name: display_name,
        pen_slug: effective_pen.clone(),
        pen_slug_binding: Some(pen_slug_binding.clone()),
        allowed_relay_urls: dir_relay_urls.clone(),
        owner_ek: Some(owner_ek),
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
            initial_device_is_host: enable_hosting,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: genesis_freshness,
            owner_ek_hash: Some(owner_ek_hash),
        })),
    }
    .sign(&sk_owner)?;

    // Verify locally against the formal V2 AuthorityState reducer before persisting!
    let mut state_check = AuthorityState::from_genesis(genesis.clone())?;
    let genesis_hash = state_check.genesis_hash();
    state_check.verify_genesis_and_epoch_pin(&genesis_hash, &sk_owner.public_key(), 1)?;
    state_check.verify_pen_slug_binding(&pen_slug_binding)?;
    // M1: Mint a fresh 90-day recovery-signed FreshnessAttestation while `sk_recovery` is live.
    let freshness_att = mint_freshness_attestation_for_state(
        &rec_bundle.sk_recovery,
        &state_check,
        unix_now_secs(),
    )?;

    let words = rec_bundle.phrase.to_phrase_string();
    let mut phrase_printed = false;
    let use_color = style::stdout_color(ctx.json);

    // Close the pre-persist recovery phrase window (`#4816` / `#100`): in human mode, emit the
    // 24-word recovery phrase strictly BEFORE `persist_pending_op` so no disk failure between
    // `persist_pending_op`, keychain writes, `upsert_pen`, and `save_pen_authority_log` can exit
    // without showing it. In `--json` mode, keep stdout clean on success and emit the phrase
    // strictly once on stderr if any persistence, registry, or JSON output step fails.
    let (mut effective_relays, has_admission_voucher) = run_with_recovery_phrase_guard(
        ctx.json,
        use_color,
        &words,
        &mut phrase_printed,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        || {
            // Persist keys, pending Genesis (seq=1), authority log, adopted pen slug, and
            // admission_voucher BEFORE calling `POST /v2/pens` so a transient registry failure
            // never burns a redeemed single-use claim code (`V2`).
            let pending = store.persist_pending_op(&genesis)?;
            keychain.store_secret(
                &KeychainSlot::owner_key(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes(),
            )?;
            store_owner_kem_keypair(&keychain, group_id, &owner_kem)?;
            store_device_hybrid_kem(&keychain, group_id, &dev_kem)?;
            store_pen_gmk(&keychain, group_id, &gmk)?;

            let effective_relays = relays;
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
            rec.is_host = enable_hosting;
            rec.set_gmk(gmk)?;
            store.upsert_pen(rec)?;
            store.save_pen_authority_log(&state_check)?;
            Ok((effective_relays, has_admission_voucher))
        },
    )?;

    if !ctx.json {
        if verbose {
            println!(
                "\nInitialized pen '{}' (GroupID: {})",
                style::pen_name(&effective_pen, use_color),
                style::code(&group_id.to_hex(), use_color)
            );
            if offline {
                println!("Genesis op persisted locally for exact-byte POST (seq=1, offline).");
            } else {
                println!("Genesis op persisted locally for exact-byte POST (seq=1).");
                println!(
                    "If registration fails, keep this phrase and retry with `hogman pen register {effective_pen}`."
                );
            }
        } else if offline {
            println!(
                "\n{}",
                format_init_created_line(&effective_pen, &apex, true, use_color)
            );
        }
    }

    let post_persist_res: anyhow::Result<bool> = async {
        let mut registry_synced = false;
        let mut host_grant_seq: Option<u64> = None;
        if !offline {
            // B3: validate any local relays strictly before calling `create_pen`.
            let pre_relay_strs: Vec<String> = effective_relays.iter().map(Url::to_string).collect();
            parse_and_validate_relays(&pre_relay_strs, ctx.allow_insecure_http)?;

            let client = RegistryClient::new_with_proxy(
                registry.clone(),
                ctx.allow_insecure_http,
                proxy.as_ref(),
            )?;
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
        registry_synced = true;
        if !ctx.json {
            if verbose {
                println!("Genesis committed to registry {registry} (seq=1).");
            } else {
                println!(
                    "\n{}",
                    format_init_created_line(&effective_pen, &apex, false, use_color)
                );
            }
        }

        if let Err(err) = store.clear_pending_op(&group_id, genesis.body.seq) {
            eprintln!(
                "Warning: could not clear pending Genesis op locally ({err}); run `hogman sync` once ready."
            );
        }
        match parse_and_validate_relays(&create_resp.allowed_relay_urls, ctx.allow_insecure_http) {
            Ok(registry_relays) => {
                if effective_relays.is_empty() && !registry_relays.is_empty() {
                    effective_relays = registry_relays;
                    let relays_for_store = effective_relays.clone();
                    if let Err(err) = store.mutate_pen_atomic(&group_id, |updated_rec| {
                        updated_rec.allowed_relay_urls = relays_for_store;
                        Ok(())
                    }) {
                        eprintln!(
                            "Warning: could not save registry relay URLs locally ({err}); run `hogman sync` once ready."
                        );
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "Warning: registry returned invalid relay URL(s) ({err}); ignoring untrusted relay list. Run `hogman sync` or `hogman pen set-relays` once connected."
                );
            }
        }

        // D-98: when default hosting is enabled, immediately grant the founding device a
        // 90-day Root-Pen ACME CertGrant (seq=2) so `hogman share` works with zero extra steps.
        // B3: failures here are non-fatal so the recovery phrase is never lost.
        if enable_hosting {
            let grant_res: anyhow::Result<u64> = async {
                let now_unix = unix_now_secs();
                let grant_id = GrantId::generate()?;
                let expires_at_unix = now_unix.saturating_add(
                    crate::ops::AUTO_SERVER_CERT_GRANT_TTL_DAYS.saturating_mul(86_400),
                );
                let ns1_grant_sig = sign_acme_root_grant(
                    &sk_owner,
                    &group_id,
                    state_check.owner_epoch(),
                    &grant_id,
                    &sk_transport.public_key(),
                    expires_at_unix,
                );
                let grant_entry = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id,
                    seq: state_check.head_seq() + 1,
                    prev_hash: state_check.head_hash(),
                    owner_epoch: state_check.owner_epoch(),
                    recovery_epoch: state_check.recovery_epoch(),
                    author: sk_owner.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: None,
                    op: LogOp::IssueCertGrant(IssueCertGrantOp {
                        grant_id,
                        host_pubkey: sk_transport.public_key(),
                        scope: CertGrantScope::RootPen,
                        expires_at_unix,
                        ns1_grant_sig,
                    }),
                }
                .sign(&sk_owner)?;
                state_check.apply_entry(grant_entry.clone(), None)?;
                store.persist_pending_op(&grant_entry)?;
                client
                    .append_entry(&sk_owner, &group_id, &grant_entry, None, &[])
                    .await?;
                store.clear_pending_op(&group_id, grant_entry.body.seq)?;
                store.save_pen_authority_log(&state_check)?;
                let auto_grant = AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: sk_transport.public_key(),
                    scope: AutoRenewScope::RootPen,
                    ttl_days: crate::ops::AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                };
                store.mutate_pen_atomic(&group_id, |updated_rec| {
                    updated_rec.record_verified_authority_head(&state_check);
                    updated_rec.auto_renew_grants.push(auto_grant);
                    Ok(())
                })?;
                Ok(grant_entry.body.seq)
            }
            .await;
            match grant_res {
                Ok(gs) => {
                    host_grant_seq = Some(gs);
                    if !ctx.json {
                        if verbose {
                            println!("Host ACME certificate grant committed (seq={gs}).");
                        } else {
                            println!("✓ Hosting enabled (HTTPS certificates ready)");
                        }
                    }
                }
                Err(err) => {
                    eprintln!(
                        "Warning: pen was created, but issuing the initial host ACME certificate grant (seq=2) failed ({err}). Run `hogman server enable {handle}` once connected."
                    );
                }
            }
        }
    }

    let mut install_hostd = enable_hosting;
    if enable_hosting && !offline && ctx.using_default_state_dir {
        let default_hostd_cfg = ctx.state_dir.join("hostd.json");
        match std::fs::symlink_metadata(&default_hostd_cfg) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let acme_ns1 = default_acme_ns1_for_auto_init(&registry, ctx.allow_insecure_http);
                if let Err(err) = init_hostd_config(
                    &mut store,
                    &keychain,
                    InitHostdConfigRequest {
                        pen: group_id.to_hex(),
                        out_path: default_hostd_cfg,
                        key_out_path: ctx.state_dir.join("hostd.key"),
                        acme_ns1,
                        acme_dir: None,
                        acme_storage_dir: None,
                        acme_contact: None,
                        bind_addrs: Vec::new(),
                        allow_insecure_http: ctx.allow_insecure_http,
                        force: false,
                    },
                ) {
                    eprintln!(
                        "Warning: could not initialize hostd.json ({err}); skipping hogman-hostd service installation."
                    );
                    install_hostd = false;
                }
            }
            Ok(_) => {
                eprintln!(
                    "Note: {} already exists; leaving existing hostd.json unchanged.",
                    default_hostd_cfg.display()
                );
            }
            Err(err) => {
                eprintln!(
                    "Warning: could not inspect {} ({err}); skipping hogman-hostd service installation.",
                    default_hostd_cfg.display()
                );
                install_hostd = false;
            }
        }
    }

    let relay_url_out = effective_relays.first().map(Url::to_string);

    if ctx.json {
        #[derive(serde::Serialize)]
        struct InitJsonOutput<'a> {
            group_id: String,
            genesis_hash: String,
            pk_owner: String,
            device_pubkey: String,
            pk_recovery: String,
            pen: &'a str,
            pen_slug: &'a str,
            pen_apex: &'a str,
            handle: &'a str,
            device_name: &'a str,
            is_host: bool,
            host_cert_grant_seq: Option<u64>,
            recovery_phrase: &'a str,
            registry_url: String,
            relay_url: Option<String>,
            registry_synced: bool,
            has_admission_voucher: bool,
        }
        let payload = InitJsonOutput {
            group_id: group_id.to_hex(),
            genesis_hash: genesis_hash.to_hex(),
            pk_owner: sk_owner.public_key().to_hex(),
            device_pubkey: sk_transport.public_key().to_hex(),
            pk_recovery: rec_bundle.pk_recovery.to_hex(),
            pen: &effective_pen,
            pen_slug: &effective_pen,
            pen_apex: &apex,
            handle: &handle,
            device_name: &device_name,
            is_host: enable_hosting,
            host_cert_grant_seq: host_grant_seq,
            recovery_phrase: &words,
            registry_url: registry.to_string(),
            relay_url: relay_url_out,
            registry_synced,
            has_admission_voucher,
        };
        let mut json_buf = Zeroizing::new(Vec::with_capacity(2048));
        serde_json::to_writer_pretty(&mut *json_buf, &payload)?;
        json_buf.push(b'\n');
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&json_buf)?;
        stdout.flush()?;
        json_buf.zeroize();
    }

        Ok(install_hostd)
    }
    .await;
    let install_hostd = match post_persist_res {
        Ok(install_hostd) => install_hostd,
        Err(err) => {
            if ctx.json
                && !phrase_printed
                && let Err(io_err) =
                    emit_recovery_phrase_callout(&mut std::io::stderr(), &words, false, false)
            {
                return Err(err.context(format!(
                    "failed writing recovery phrase to stderr ({io_err})"
                )));
            }
            return Err(err);
        }
    };

    super::service::maybe_auto_setup_after_enrollment_with_verbosity(
        ctx,
        offline,
        no_service,
        no_browser_setup,
        true,
        install_hostd,
        verbose,
    );
    if !ctx.json {
        println!("{}", format_init_ready_footer(enable_hosting));
    }
    Ok(())
}

fn emit_recovery_phrase_callout(
    out: &mut dyn Write,
    words: &Zeroizing<String>,
    use_color: bool,
    leading_blank_line: bool,
) -> std::io::Result<()> {
    let mut callout = format_recovery_phrase_callout(words, use_color);
    let res = (|| {
        if leading_blank_line {
            writeln!(out, "\n{}", &*callout)?;
        } else {
            writeln!(out, "{}", &*callout)?;
        }
        out.flush()
    })();
    callout.zeroize();
    res
}

fn run_with_recovery_phrase_guard<T, F>(
    json_mode: bool,
    use_color: bool,
    words: &Zeroizing<String>,
    phrase_printed: &mut bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    op: F,
) -> anyhow::Result<T>
where
    F: FnOnce() -> anyhow::Result<T>,
{
    if !json_mode && !*phrase_printed {
        if let Err(stdout_err) = emit_recovery_phrase_callout(stdout, words, use_color, true) {
            emit_recovery_phrase_callout(stderr, words, false, false).map_err(|stderr_err| {
                anyhow::anyhow!(
                    "failed writing recovery phrase to stdout ({stdout_err}) and stderr ({stderr_err}); aborting before persisting pen state"
                )
            })?;
        }
        *phrase_printed = true;
    }
    match op() {
        Ok(val) => Ok(val),
        Err(err) => {
            if json_mode && !*phrase_printed {
                match emit_recovery_phrase_callout(stderr, words, false, false) {
                    Ok(()) => *phrase_printed = true,
                    Err(stderr_err) => {
                        return Err(err.context(format!(
                            "failed writing recovery phrase to stderr ({stderr_err})"
                        )));
                    }
                }
            }
            Err(err)
        }
    }
}

/// Returns `true` only when stdout is an interactive terminal and `NO_COLOR` is unset or empty.
#[cfg(test)]
pub(crate) fn should_use_color(stdout_is_tty: bool, no_color: Option<&OsStr>) -> bool {
    style::should_use_color(stdout_is_tty, no_color)
}

/// Formats the 24-word offline recovery phrase callout shown once during `hogman init`.
///
/// When `use_color` is `true` (interactive TTY with `NO_COLOR` unset/empty), renders a
/// high-contrast ANSI box with bold bright-yellow border/header and bold bright-white wrapped words.
/// When `use_color` is `false` (piped output or `NO_COLOR` set), emits clean plain text with
/// zero ANSI escape sequences.
pub(crate) fn format_recovery_phrase_callout(phrase: &str, use_color: bool) -> Zeroizing<String> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if !use_color {
        const PLAIN_PREFIX: &str =
            "Write down your 24-word offline recovery phrase (shown ONCE):\n  ";
        let joined = Zeroizing::new(words.join(" "));
        let mut out = Zeroizing::new(String::with_capacity(PLAIN_PREFIX.len() + joined.len()));
        out.push_str(PLAIN_PREFIX);
        out.push_str(&joined);
        return out;
    }

    const HEADER: &str =
        "IMPORTANT — WRITE DOWN YOUR 24-WORD OFFLINE RECOVERY PHRASE (SHOWN ONCE):";
    const ANSI_GOLD: &str = "\x1b[1;93m";
    const ANSI_WHITE: &str = "\x1b[1;97m";
    const ANSI_RESET: &str = "\x1b[0m";

    let mut wrapped_lines: Vec<Zeroizing<String>> = Vec::new();
    for chunk in words.chunks(6) {
        wrapped_lines.push(Zeroizing::new(chunk.join(" ")));
    }
    if wrapped_lines.is_empty() {
        wrapped_lines.push(Zeroizing::new(String::new()));
    }

    let inner_width = wrapped_lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
        .max(HEADER.chars().count());
    let horiz = "═".repeat(inner_width + 2);
    let est_cap = (wrapped_lines.len() + 4) * (inner_width + 64);
    let mut out = Zeroizing::new(String::with_capacity(est_cap));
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
        out.push_str(ANSI_GOLD);
        out.push_str("║ ");
        out.push_str(ANSI_WHITE);
        out.push_str(line);
        out.push_str(&pad);
        out.push_str(ANSI_GOLD);
        out.push_str(" ║");
        out.push_str(ANSI_RESET);
        out.push('\n');
    }
    out.push_str(&format!("{ANSI_GOLD}╚{horiz}╝{ANSI_RESET}"));
    out
}

pub(super) async fn run_recover(
    ctx: &CliContext,
    pen: String,
    rollback_to_seq: u64,
    revoke: Vec<String>,
    authority_log: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let Some(_rec) = store.find_by_slug(&pen) else {
        bail!("pen '{pen}' not found");
    };
    let mut revoked_devices = BTreeSet::new();
    for raw_pk in revoke {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        revoked_devices.insert(pk);
    }

    eprintln!("Enter 24-word BIP-39 recovery phrase on stdin:");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let phrase = RecoveryPhrase::parse(line.trim())?;
    line.zeroize();

    let out = recover_rotate_owner(
        &mut store,
        &keychain,
        &pen,
        &phrase,
        rollback_to_seq,
        revoked_devices,
        authority_log.as_deref(),
        offline,
        ctx.allow_insecure_http,
    )
    .await?;
    let warning = format_reactivated_devices_warning(&out.reactivated_devices, rollback_to_seq);

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pen_slug": out.pen_slug,
                "group_id": out.group_id.to_hex(),
                "owner_epoch": out.previous_owner_epoch,
                "next_owner_epoch": out.new_owner_epoch,
                "pk_owner_new": out.pk_owner_new.to_hex(),
                "owner_ek_hash": out.owner_ek_hash_hex,
                "rollback_to_seq": out.rollback_to_seq,
                "entry_seq": out.entry_seq,
                "gmk_epoch": out.gmk_epoch,
                "directory_seq": out.directory_seq,
                "revoked_devices": out.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "reactivated_devices": out.reactivated_devices,
                "registry_synced": out.registry_synced,
                "warning": warning,
            }))?
        );
    } else {
        println!(
            "Rotated ownership for pen '{}' (owner_epoch={} -> {}, seq={}, gmk_epoch={}, dir_seq={}, {}).",
            sanitize_cli_display(&out.pen_slug),
            out.previous_owner_epoch,
            out.new_owner_epoch,
            out.entry_seq,
            out.gmk_epoch,
            out.directory_seq,
            if out.registry_synced {
                "synced to registry"
            } else {
                "offline"
            }
        );
        if let Some(msg) = warning {
            println!("\n{msg}");
        }
    }
    Ok(())
}

pub(super) async fn run_member(ctx: &CliContext, action: MemberCommand) -> anyhow::Result<()> {
    match action {
        MemberCommand::Rename {
            old,
            new,
            pen,
            offline,
        } => {
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let resolved = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            let out = rename_member(
                &mut store,
                &keychain,
                &resolved.pen,
                &old,
                &new,
                offline,
                ctx.allow_insecure_http,
            )
            .await?;

            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Renamed member '{}' -> '{}' across {} active device(s) in pen '{}' (dir_seq={}, {}).",
                    sanitize_cli_display(&out.old_handle),
                    sanitize_cli_display(&out.new_handle),
                    out.updated_device_count,
                    sanitize_cli_display(&out.pen_slug),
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

pub(super) async fn run_pen(ctx: &CliContext, action: PenCommand) -> anyhow::Result<()> {
    match action {
        PenCommand::Use { slug, clear } => {
            if clear {
                if config_path(&ctx.state_dir).exists() {
                    let mut cfg = load_config(&ctx.state_dir, ctx.allow_insecure_http)?;
                    cfg.default_pen = None;
                    save_config(&ctx.state_dir, &cfg, ctx.allow_insecure_http)?;
                }
                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "default_pen": serde_json::Value::Null,
                        }))?
                    );
                } else {
                    println!("Cleared default pen.");
                }
                return Ok(());
            }

            if let Some(target_slug) = slug {
                let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
                let rec = resolve_pen(&store, &target_slug)?;
                if !matches!(rec.status, PenLifecycleStatus::Active) {
                    bail!(
                        "cannot set default pen to '{}': pen is {}",
                        sanitize_cli_display(&rec.pen_slug),
                        format_lifecycle_status_label(&rec.status)
                    );
                }
                let mut cfg = load_config(&ctx.state_dir, ctx.allow_insecure_http)?;
                cfg.default_pen = Some(rec.pen_slug.clone());
                save_config(&ctx.state_dir, &cfg, ctx.allow_insecure_http)?;

                if ctx.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "default_pen": rec.pen_slug,
                        }))?
                    );
                } else {
                    println!(
                        "Default pen set to '{}'.",
                        sanitize_cli_display(&rec.pen_slug)
                    );
                }
                return Ok(());
            }

            if ctx.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "default_pen": ctx.config.default_pen,
                    }))?
                );
            } else {
                match ctx.config.default_pen.as_deref() {
                    Some(p) => println!("{}", sanitize_cli_display(p)),
                    None => println!("(none)"),
                }
            }
            Ok(())
        }
        PenCommand::Relays { pen, pen_flag } => {
            let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
            let explicit = pen.or(pen_flag);
            let resolved =
                resolve_effective_pen_arg(&store, &ctx.config, explicit.as_deref(), true)?;
            let rec = resolve_pen(&store, &resolved.pen)?;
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
            pen_flag,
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
            let mut store = ClientStore::open(ctx.state_dir.clone())?;
            let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
            let explicit = pen.or(pen_flag);
            let resolved =
                resolve_effective_pen_arg(&store, &ctx.config, explicit.as_deref(), true)?;
            note_implicit_pen(ctx, &resolved);
            let pen = resolved.pen;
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
        PenCommand::Delete {
            pen,
            confirm,
            offline,
        } => {
            let interactive = std::io::stdin().is_terminal() && !ctx.json;
            let mut std_io = StdApproveIo;
            run_pen_delete_with_io(ctx, pen, confirm, offline, interactive, &mut std_io).await
        }
        PenCommand::CancelDelete {
            pen,
            recovery,
            phrase_file,
            offline,
        } => {
            let interactive = std::io::stdin().is_terminal() && !ctx.json;
            let mut std_io = StdApproveIo;
            run_pen_cancel_delete_with_io(
                ctx,
                pen,
                recovery,
                phrase_file,
                offline,
                interactive,
                true,
                &mut std_io,
            )
            .await
        }
        PenCommand::Register(args) => run_pen_register(ctx, *args).await,
    }
}

/// Mandatory Backblaze B2 Object Lock backup retention disclosure shown on pen deletion (`D-100`).
pub const B2_BACKUP_RETENTION_DISCLOSURE: &str = "Backups: Backblaze B2 Object Lock retains encrypted pen backup data for up to 28 days after deletion.";

const MAX_RECOVERY_PHRASE_FILE_BYTES: u64 = 1024;

fn format_lifecycle_status_label(status: &PenLifecycleStatus) -> &'static str {
    match status {
        PenLifecycleStatus::Active => "active",
        PenLifecycleStatus::Quarantined { .. } => "quarantined",
        PenLifecycleStatus::Frozen { .. } => "frozen",
        PenLifecycleStatus::PendingDelete { .. } => "pending delete",
    }
}

fn format_pen_delete_summary(summary: &PenDeleteSummary) -> String {
    let slug = sanitize_cli_display(&summary.pen_slug);
    let members_word = if summary.member_count == 1 {
        "member"
    } else {
        "members"
    };
    let devices_word = if summary.device_count == 1 {
        "device"
    } else {
        "devices"
    };
    let shares_word = if summary.share_count == 1 {
        "share"
    } else {
        "shares"
    };
    let mut out = format!(
        "Pen '{}' (GroupID: {})\n  Scope: {} {members_word}, {} {devices_word}, {} {shares_word} (head_seq={})\n",
        slug,
        summary.group_id.to_hex(),
        summary.member_count,
        summary.device_count,
        summary.share_count,
        summary.head_seq,
    );
    match summary.plan_tier.as_deref() {
        Some(tier @ ("paid" | "work")) => {
            out.push_str(&format!(
                "  Plan: {tier} — active Stripe subscriptions must be cancelled before deleting a paid pen.\n"
            ));
        }
        Some(tier) => {
            out.push_str(&format!("  Plan: {}\n", sanitize_cli_display(tier)));
        }
        None => {}
    }
    if summary.already_pending_delete {
        out.push_str("  Status: already pending deletion\n");
    }
    out.push_str(&format!(
        "  Freeze window: 72-hour freeze before permanent purge (cancel with `hogman pen cancel-delete {slug}`).\n"
    ));
    out.push_str(&format!(
        "  Slug retirement: '{slug}' will be permanently retired and cannot be re-registered.\n"
    ));
    out.push_str(&format!("  {B2_BACKUP_RETENTION_DISCLOSURE}\n"));
    out
}

/// Executes `hogman pen delete <pen>` against an explicit [`ApprovePromptIo`] for deterministic
/// TTY / non-TTY / typed-slug tests (`D-100`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_pen_delete_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    confirm: Option<String>,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        config: load_config(state_dir, allow_insecure_http).unwrap_or_default(),
    };
    run_pen_delete_with_io(&ctx, pen, confirm, offline, interactive, io).await
}

async fn run_pen_delete_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    confirm: Option<String>,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let summary =
        inspect_pen_for_delete(&store, &keychain, &pen, offline, ctx.allow_insecure_http).await?;
    let slug = sanitize_cli_display(&summary.pen_slug);

    // Validate explicit --confirm (and require it in non-TTY mode) before printing the summary.
    if let Some(ref confirm_val) = confirm {
        if confirm_val != &summary.pen_slug {
            bail!(
                "confirmation slug mismatch: expected '{}', got '{}'",
                slug,
                sanitize_cli_display(confirm_val)
            );
        }
    } else if !interactive {
        bail!("non-interactive delete requires --confirm <pen-slug>");
    }

    if !ctx.json {
        let summary_text = format_pen_delete_summary(&summary);
        if interactive && confirm.is_none() {
            io.write_prompt(&summary_text)?;
        } else {
            io.write_output(&summary_text)?;
        }
    }

    if confirm.is_none() && interactive {
        io.write_prompt(&format!(
            "Type '{slug}' to confirm deletion of pen '{slug}': "
        ))?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        };
        let typed = raw.trim_end_matches(['\r', '\n']);
        if typed != summary.pen_slug {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        }
    }

    let out = execute_pen_delete(
        &mut store,
        &keychain,
        &pen,
        offline,
        ctx.allow_insecure_http,
    )
    .await?;
    let out_slug = sanitize_cli_display(&out.pen_slug);
    let cancel_cmd = format!("hogman pen cancel-delete {}", out.pen_slug);

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "delete_seq": out.delete_seq,
                "requested_at_unix": out.requested_at_unix,
                "delete_at_unix": out.delete_at_unix,
                "registry_synced": out.registry_synced,
                "freeze_window_hours": 72,
                "cancel_command": cancel_cmd,
                "backup_retention_disclosure": B2_BACKUP_RETENTION_DISCLOSURE,
            }))?
        ))?;
    } else {
        let sync_label = if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        };
        let mut msg = format!(
            "Pen '{out_slug}' entered pending delete (delete_seq={}, {sync_label}).\n",
            out.delete_seq
        );
        match out.delete_at_unix {
            Some(ts) => {
                msg.push_str(&format!(
                    "Scheduled purge: unix {ts} (72-hour freeze window).\n"
                ));
            }
            None => {
                msg.push_str("Freeze window: 72 hours before permanent purge.\n");
            }
        }
        msg.push_str(&format!(
            "To cancel deletion during the freeze window: hogman pen cancel-delete {out_slug}\n"
        ));
        msg.push_str(&format!(
            "Slug '{out_slug}' will be permanently retired after purge and cannot be re-registered.\n"
        ));
        msg.push_str(&format!("{B2_BACKUP_RETENTION_DISCLOSURE}\n"));
        io.write_output(&msg)?;
    }
    Ok(())
}

fn read_recovery_phrase_from_file(path: &Path) -> anyhow::Result<RecoveryPhrase> {
    let raw = if path == Path::new("-") {
        read_stdin_bounded(MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase")?
    } else {
        read_regular_file_bounded(path, MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase file")?
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("recovery phrase is not valid UTF-8"))?;
    let phrase = RecoveryPhrase::parse(text.trim())?;
    Ok(phrase)
}

/// Executes `hogman pen cancel-delete <pen>` against an explicit [`ApprovePromptIo`] for
/// deterministic owner-key and recovery-phrase tests (`D-100`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_pen_cancel_delete_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    json: bool,
    pen: String,
    recovery: bool,
    phrase_file: Option<PathBuf>,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http,
        config: load_config(state_dir, allow_insecure_http).unwrap_or_default(),
    };
    run_pen_cancel_delete_with_io(
        &ctx,
        pen,
        recovery,
        phrase_file,
        offline,
        interactive,
        false,
        io,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_pen_cancel_delete_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    recovery: bool,
    phrase_file: Option<PathBuf>,
    offline: bool,
    interactive: bool,
    use_no_echo_stdin: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    if recovery && phrase_file.is_some() {
        bail!("pass either --recovery or --phrase-file, not both");
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let effective_pk_owner = store
        .load_pen_authority_log_readonly(&rec.group_id)
        .ok()
        .flatten()
        .map_or(rec.pk_owner, |st| st.pk_owner());
    let has_local_owner_key = load_owner_secret_key_opt(&keychain, rec.group_id)?
        .is_some_and(|sk| sk.public_key() == effective_pk_owner);

    let recovery_phrase = if let Some(ref path) = phrase_file {
        Some(read_recovery_phrase_from_file(path)?)
    } else if recovery || !has_local_owner_key {
        if !interactive {
            bail!("non-interactive recovery cancel-delete requires --phrase-file <path|->");
        }
        let parsed = if use_no_echo_stdin {
            let line = super::terminal::read_secret_line_no_echo_with_fallback(
                "Enter 24-word BIP-39 recovery phrase: ",
                "pass the recovery phrase via --phrase-file instead",
            )
            .await?;
            RecoveryPhrase::parse(line.trim())
        } else {
            io.write_prompt("Enter 24-word BIP-39 recovery phrase: ")?;
            let Some(mut line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let res = RecoveryPhrase::parse(line.trim());
            line.zeroize();
            res
        };
        Some(parsed?)
    } else {
        None
    };

    let out = execute_pen_cancel_delete(
        &mut store,
        &keychain,
        &pen,
        recovery_phrase.as_ref(),
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "cancel_seq": out.cancel_seq,
                "cancelled_by_recovery": out.cancelled_by_recovery,
                "registry_synced": out.registry_synced,
                "gmk_restored": out.gmk_restored,
            }))?
        ))?;
    } else {
        let slug = sanitize_cli_display(&out.pen_slug);
        let auth_mode = if out.cancelled_by_recovery {
            "recovery phrase"
        } else {
            "owner key"
        };
        let sync_label = if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        };
        let gmk_label = if out.gmk_restored {
            "GMK restored"
        } else {
            "run `hogman sync` to restore GMK"
        };
        io.write_output(&format!(
            "Cancelled pending deletion for pen '{slug}' (cancel_seq={}, via {auth_mode}, {sync_label}; {gmk_label}).\n",
            out.cancel_seq
        ))?;
    }
    Ok(())
}

pub(super) async fn run_leave(
    ctx: &CliContext,
    pen: String,
    yes: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let interactive = std::io::stdin().is_terminal() && !ctx.json;
    let mut std_io = StdApproveIo;
    run_leave_pen_with_io(ctx, pen, yes, offline, interactive, &mut std_io).await
}

/// Executes `hogman leave <pen>` against an explicit [`ApprovePromptIo`] for deterministic
/// owner-guard, TTY / non-TTY confirmation, and offline-wipe tests (`D-100`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_leave_pen_with_io<IO: ApprovePromptIo>(
    state_dir: &Path,
    allow_insecure_http: bool,
    using_default_state_dir: bool,
    json: bool,
    pen: String,
    yes: bool,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let ctx = CliContext {
        state_dir: state_dir.to_path_buf(),
        using_default_state_dir,
        json,
        verbose: false,
        allow_insecure_http,
        config: load_config(state_dir, allow_insecure_http).unwrap_or_default(),
    };
    run_leave_pen_with_io(&ctx, pen, yes, offline, interactive, io).await
}

async fn run_leave_pen_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    pen: String,
    yes: bool,
    offline: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let rec = resolve_pen(&store, &pen)?.clone();
    let slug = sanitize_cli_display(&rec.pen_slug);

    // Owner guard runs BEFORE prompting so owners never waste a confirmation step.
    ensure_not_pen_owner_for_leave(&store, &keychain, &rec, None)?;

    if !yes {
        if !interactive {
            bail!("non-interactive leave requires --yes");
        }
        io.write_prompt(&format!(
            "Leave pen '{slug}' and securely wipe local keys, shares, and state on this device? [y/N]: "
        ))?;
        let Some(raw) = io.read_line()? else {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        };
        let answer = raw.trim();
        if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
            io.write_output("Cancelled.\n")?;
            return Ok(());
        }
    }

    let out = execute_leave_pen(
        &mut store,
        &keychain,
        &pen,
        offline,
        ctx.using_default_state_dir,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        io.write_output(&format!(
            "{}\n",
            serde_json::to_string_pretty(&serde_json::json!({
                "group_id": out.group_id.to_hex(),
                "pen_slug": out.pen_slug,
                "revoked_on_registry": out.revoked_on_registry,
                "already_revoked_or_pending_delete": out.already_revoked_or_pending_delete,
                "self_revoke_seq": out.self_revoke_seq,
                "offline_kick_hint": out.offline_kick_hint,
                "wipe": {
                    "hostd_wiped": out.wipe.hostd_wiped,
                    "hostd_service_uninstalled": out.wipe.hostd_service_uninstalled,
                    "daemon_service_uninstalled": out.wipe.daemon_service_uninstalled,
                    "master_seed_wiped": out.wipe.master_seed_wiped,
                    "remaining_pens": out.wipe.remaining_pens,
                },
            }))?
        ))?;
    } else {
        let out_slug = sanitize_cli_display(&out.pen_slug);
        let mut msg = if out.revoked_on_registry {
            match out.self_revoke_seq {
                Some(seq) => {
                    format!("Left pen '{out_slug}' (self-revoked on registry at seq={seq}).\n")
                }
                None => format!("Left pen '{out_slug}' (self-revoked on registry).\n"),
            }
        } else if out.already_revoked_or_pending_delete {
            format!(
                "Left pen '{out_slug}' (device was already revoked or pen is pending deletion).\n"
            )
        } else {
            format!("Left pen '{out_slug}' (registry unreachable or offline; local state wiped).\n")
        };
        if let Some(hint) = out.offline_kick_hint.as_deref() {
            msg.push_str(&format!("Warning: {}\n", sanitize_cli_display(hint)));
        }
        msg.push_str(&format!(
            "Wiped local keys, shares, authority log, and state for '{out_slug}' (remaining pens: {}).\n",
            out.wipe.remaining_pens
        ));
        if out.wipe.hostd_wiped {
            msg.push_str("  - Cleared matching hostd config, key, and ACME state.\n");
        }
        if out.wipe.hostd_service_uninstalled {
            msg.push_str("  - Uninstalled hogman-hostd background service.\n");
        }
        if out.wipe.daemon_service_uninstalled {
            msg.push_str("  - Uninstalled hogman-daemon background service.\n");
        }
        if out.wipe.master_seed_wiped {
            msg.push_str("  - Wiped transport master seed (no pens remaining).\n");
        }
        io.write_output(&msg)?;
    }
    Ok(())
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
            "cannot register pen '{}' while in {} state",
            sanitize_cli_display(&rec.pen_slug),
            format_lifecycle_status_label(&rec.status)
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

    let signup_url = match signup_url {
        Some(u) => u,
        None => match ctx.config.validated_signup_url(ctx.allow_insecure_http)? {
            Some(u) => u,
            None => Url::parse(DEFAULT_SIGNUP_URL).expect("default signup URL is valid"),
        },
    };
    let proxy = ctx.config.validated_proxy_url()?;

    // Validate admission inputs BEFORE redeeming any single-use claim code or hitting registry.
    let admission_input = load_admission_input(
        None,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        false,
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
            "online `hogman pen register` requires signup admission: pass --claim-code-stdin (or --claim-code-file <path>), or pass --admission-voucher-file <path> (or HOGMAN_ADMISSION_VOUCHER_FILE)"
        );
    }

    let client = RegistryClient::new_with_proxy(
        target_registry.clone(),
        ctx.allow_insecure_http,
        proxy.as_ref(),
    )?;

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
            let admitted = admit_pen_via_signup_with_proxy(
                &s_url,
                &code,
                &rec.group_id,
                &rec.pen_slug,
                norm_email.as_deref(),
                proxy.as_ref(),
            )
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
    ensure_owner_ek_on_directory(
        &keychain,
        &genesis_state,
        &mut dir_snap,
        rec.directory.as_ref(),
    )?;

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

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
            let dir =
                std::env::temp_dir().join(format!("hm-pen-test-{label}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn build_genesis_fixture() -> (
        GeneratedRecoveryBundle,
        hogman_dag::GroupId,
        SignedLogEntry,
        AuthorityState,
        Ed25519SecretKey,
        Ed25519SecretKey,
        Gmk,
        DirectorySnapshot,
    ) {
        let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .expect("recovery bundle");
        let sk_transport = Ed25519SecretKey::generate().expect("sk_transport");
        let owner_kem = HybridKemKeyPair::generate().expect("owner_kem");
        let dev_kem = HybridKemKeyPair::generate().expect("dev_kem");
        let gmk = Gmk::generate().expect("gmk");
        let now = unix_now_secs();
        let dev_ek = dev_kem.public_key().expect("dev_ek");
        let dev_pop = sign_device_pop(&sk_transport, &group_id, &dev_ek).expect("dev_pop");
        let owner_ek_hash =
            compute_owner_ek_hash(&owner_kem.public_key().expect("owner_ek")).expect("ek_hash");
        let dev_wrap =
            wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &sk_transport.public_key()).expect("dev wrap");
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .expect("rec wrap");
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let mut dir_snap = DirectorySnapshot {
            pen_name: "testpen".to_owned(),
            pen_slug: "testpen".to_owned(),
            ..DirectorySnapshot::default()
        };
        dir_snap.members.insert(
            sk_transport.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "hostbox".to_owned(),
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir_snap)
                .expect("encrypt dir");
        let freshness = sign_genesis_freshness_attestation(&rec_bundle.sk_recovery, group_id, now)
            .expect("freshness");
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
                initial_device_is_host: true,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: freshness,
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .expect("sign genesis");
        let state = AuthorityState::from_genesis(genesis.clone()).expect("authority state");
        (
            rec_bundle,
            group_id,
            genesis,
            state,
            sk_owner,
            sk_transport,
            gmk,
            dir_snap,
        )
    }

    #[test]
    fn recovery_phrase_guard_emits_phrase_on_save_authority_log_failure() {
        for json_mode in [false, true] {
            let tmp = TestDir::new(if json_mode { "json" } else { "human" });
            let mut store = ClientStore::open(tmp.path().to_path_buf()).expect("open store");
            // Replace `<state_dir>/logs` with a regular file so `persist_pending_op` and
            // `upsert_pen` succeed while `save_pen_authority_log` deterministically fails.
            let logs_dir = tmp.path().join("logs");
            if logs_dir.is_dir() {
                std::fs::remove_dir_all(&logs_dir).expect("remove logs dir");
            }
            std::fs::write(&logs_dir, b"not-a-directory").expect("block logs dir");

            let (rec_bundle, group_id, genesis, state, sk_owner, sk_transport, gmk, dir_snap) =
                build_genesis_fixture();
            let words = rec_bundle.phrase.to_phrase_string();
            let mut phrase_printed = false;
            let mut stdout_buf = Vec::new();
            let mut stderr_buf = Vec::new();
            let registry = Url::parse("https://registry.hogman.network").unwrap();

            let res = run_with_recovery_phrase_guard(
                json_mode,
                false,
                &words,
                &mut phrase_printed,
                &mut stdout_buf,
                &mut stderr_buf,
                || {
                    let pending = store.persist_pending_op(&genesis)?;
                    let mut rec = PenClientRecord::new_active(
                        group_id,
                        state.genesis_hash(),
                        "testpen".to_owned(),
                        DEFAULT_PEN_APEX.to_owned(),
                        sk_transport.public_key(),
                        sk_owner.public_key(),
                        rec_bundle.pk_recovery,
                        state.owner_epoch(),
                        state.recovery_epoch(),
                        state.gmk_epoch(),
                        state.head_seq(),
                        pending.entry_hash,
                        registry,
                        Vec::new(),
                        Some(dir_snap),
                    );
                    rec.record_verified_authority_head(&state);
                    rec.set_gmk(gmk)?;
                    store.upsert_pen(rec)?;
                    store.save_pen_authority_log(&state)?;
                    Ok(())
                },
            );

            assert!(
                res.is_err(),
                "expected save_pen_authority_log failure (json_mode={json_mode})"
            );
            assert!(
                store
                    .load_pending_op(&group_id, 1)
                    .expect("load pending op")
                    .is_some(),
                "pending genesis op should have been persisted before failure"
            );
            assert!(phrase_printed);

            let stdout = String::from_utf8(stdout_buf).expect("utf8 stdout");
            let stderr = String::from_utf8(stderr_buf).expect("utf8 stderr");
            let phrase_str = words.as_str();
            if json_mode {
                assert_eq!(stdout, "", "json mode must not write phrase to stdout");
                assert_eq!(
                    stderr.matches(phrase_str).count(),
                    1,
                    "json mode failure must emit recovery phrase once on stderr:\n{stderr}"
                );
            } else {
                assert_eq!(stderr, "", "human mode must not duplicate phrase on stderr");
                assert_eq!(
                    stdout.matches(phrase_str).count(),
                    1,
                    "human mode failure must emit recovery phrase once on stdout:\n{stdout}"
                );
            }
        }
    }

    #[test]
    fn recovery_phrase_guard_emits_once_in_human_mode_and_defers_in_json_success() {
        let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
        let (_, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .expect("recovery bundle");
        let words = rec_bundle.phrase.to_phrase_string();

        // Human mode success: prints once before op runs.
        let mut printed = false;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_with_recovery_phrase_guard(
            false,
            false,
            &words,
            &mut printed,
            &mut stdout,
            &mut stderr,
            || Ok(()),
        )
        .expect("ok");
        assert!(printed);
        assert_eq!(
            String::from_utf8(stdout)
                .unwrap()
                .matches(words.as_str())
                .count(),
            1
        );
        assert!(stderr.is_empty());

        // Calling again with the same `phrase_printed` flag must not print a second time.
        let mut stdout_second = Vec::new();
        let mut stderr_second = Vec::new();
        run_with_recovery_phrase_guard(
            false,
            false,
            &words,
            &mut printed,
            &mut stdout_second,
            &mut stderr_second,
            || Ok(()),
        )
        .expect("ok");
        assert!(stdout_second.is_empty());
        assert!(stderr_second.is_empty());

        // JSON mode success: neither stdout nor stderr receives the plain-text callout.
        let mut printed_json = false;
        let mut stdout_json = Vec::new();
        let mut stderr_json = Vec::new();
        run_with_recovery_phrase_guard(
            true,
            false,
            &words,
            &mut printed_json,
            &mut stdout_json,
            &mut stderr_json,
            || Ok(()),
        )
        .expect("ok");
        assert!(!printed_json);
        assert!(stdout_json.is_empty());
        assert!(stderr_json.is_empty());
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe",
            ))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe",
            ))
        }
    }

    #[test]
    fn recovery_phrase_guard_falls_back_to_stderr_and_aborts_if_both_fail() {
        let sk_owner = Ed25519SecretKey::generate().expect("sk_owner");
        let (_, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .expect("recovery bundle");
        let words = rec_bundle.phrase.to_phrase_string();

        // stdout fails -> falls back to stderr, runs op, marks phrase_printed = true.
        let mut printed_fallback = false;
        let mut stderr_buf = Vec::new();
        let mut op_ran = false;
        run_with_recovery_phrase_guard(
            false,
            true,
            &words,
            &mut printed_fallback,
            &mut FailingWriter,
            &mut stderr_buf,
            || {
                op_ran = true;
                Ok(())
            },
        )
        .expect("stderr fallback should succeed");
        assert!(printed_fallback);
        assert!(op_ran);
        let stderr = String::from_utf8(stderr_buf).unwrap();
        assert_eq!(stderr.matches(words.as_str()).count(), 1);

        // Both stdout and stderr fail -> returns Err BEFORE op runs, phrase_printed stays false.
        let mut printed_both_fail = false;
        let mut op_ran_both_fail = false;
        let err = run_with_recovery_phrase_guard(
            false,
            false,
            &words,
            &mut printed_both_fail,
            &mut FailingWriter,
            &mut FailingWriter,
            || {
                op_ran_both_fail = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!printed_both_fail);
        assert!(!op_ran_both_fail);
        assert!(err.to_string().contains("broken pipe"));
    }

    fn seed_pen_with_handle(store: &mut ClientStore, slug: &str, handle: &str) {
        let (rec_bundle, group_id, genesis, state, sk_owner, sk_transport, gmk, mut dir_snap) =
            build_genesis_fixture();
        dir_snap.pen_name = slug.to_owned();
        dir_snap.pen_slug = slug.to_owned();
        dir_snap.members.insert(
            sk_transport.public_key(),
            MemberProfile {
                handle: handle.to_owned(),
                device_name: "hostbox".to_owned(),
            },
        );
        let registry = Url::parse("https://registry.hogman.network").unwrap();
        let mut rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            slug.to_owned(),
            DEFAULT_PEN_APEX.to_owned(),
            sk_transport.public_key(),
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            registry,
            Vec::new(),
            Some(dir_snap),
        );
        rec.record_verified_authority_head(&state);
        rec.set_gmk(gmk).expect("set gmk");
        store.persist_pending_op(&genesis).expect("persist genesis");
        store.upsert_pen(rec).expect("upsert pen");
    }

    #[test]
    fn existing_pens_summary_and_default_handle_prefers_default_pen_and_os_fallback() {
        // Missing state dir gracefully falls back to OS user (or None if invalid).
        let missing = std::env::temp_dir().join("hm-pen-does-not-exist-4889");
        assert_eq!(
            existing_pens_summary_and_default_handle(&missing, None, Some("Alice")),
            (Vec::new(), Some("alice".to_owned()))
        );
        assert_eq!(
            existing_pens_summary_and_default_handle(&missing, None, Some("bad user!")),
            (Vec::new(), None)
        );
        assert_eq!(
            existing_pens_summary_and_default_handle(&missing, None, Some("owner")),
            (Vec::new(), None)
        );

        // Populated store sorts slugs and prefers `default_pen`'s local device handle.
        let tmp = TestDir::new("existing-pens");
        let mut store = ClientStore::open(tmp.path().to_path_buf()).expect("open store");
        seed_pen_with_handle(&mut store, "zebra", "zoe");
        seed_pen_with_handle(&mut store, "alpha", "alice");
        drop(store);

        let (slugs, def) =
            existing_pens_summary_and_default_handle(tmp.path(), Some("zebra"), Some("osuser"));
        assert_eq!(slugs, vec!["alpha".to_owned(), "zebra".to_owned()]);
        assert_eq!(def, Some("zoe".to_owned()));

        // Without matching `default_pen`, picks the first sorted pen's handle.
        let (slugs2, def2) =
            existing_pens_summary_and_default_handle(tmp.path(), Some("missing"), Some("osuser"));
        assert_eq!(slugs2, vec!["alpha".to_owned(), "zebra".to_owned()]);
        assert_eq!(def2, Some("alice".to_owned()));

        let headsup = format_existing_pens_headsup(&slugs);
        assert!(headsup.contains("already in 2 pens (alpha, zebra)"));
        assert!(headsup.contains("press Ctrl-C to cancel"));
    }

    #[test]
    fn init_summary_and_ready_footer_format_cleanly() {
        let online_plain = format_init_created_line("myfarm", DEFAULT_PEN_APEX, false, false);
        assert_eq!(
            online_plain,
            "✓ Created pen 'myfarm' (myfarm.p.hogpen.network)"
        );
        assert!(!online_plain.contains('\x1b'));

        let online_color = format_init_created_line("myfarm", DEFAULT_PEN_APEX, false, true);
        assert!(online_color.contains("✓ Created pen"));
        assert!(online_color.contains("(myfarm.p.hogpen.network)"));

        let offline_plain = format_init_created_line("myfarm", DEFAULT_PEN_APEX, true, false);
        assert_eq!(offline_plain, "✓ Created pen 'myfarm' (offline)");

        let footer_host = format_init_ready_footer(true);
        assert!(footer_host.starts_with("\nReady! Next steps:\n"));
        assert!(footer_host.contains("hogman vt100"));
        assert!(footer_host.contains("hogman share <name> <target>"));
        assert!(footer_host.contains("hogman open"));

        let footer_client = format_init_ready_footer(false);
        assert!(footer_client.contains("hogman vt100"));
        assert!(!footer_client.contains("hogman share"));
        assert!(footer_client.contains("hogman open"));
    }
}
