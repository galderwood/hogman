//! `hogman init` command handler, admission loading, and init prompts/formatting.

#[cfg(test)]
use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::{validate_pen_apex, validate_pen_slug};
use hogman_dag::{
    DefaultDeviceNameProposal, normalize_and_validate_device_name,
    normalize_member_handle_for_write, validate_directory_display_str,
};

use crate::cli::admission::{
    DEFAULT_SIGNUP_URL, PenRequiredForPaidTier, admit_pen_via_signup_with_proxy,
    read_admission_voucher_file, read_claim_code_file, read_claim_code_stdin_or_prompt,
    validate_pig_claim_code, validate_signup_email, validate_signup_url,
};
use crate::cli::cli_handoff::{
    CLI_HANDOFF_DEFAULT_TIMEOUT, CliHandoffOutcome, run_cli_loopback_handoff,
};
use crate::cli::knock::{ApprovePromptIo, StdApproveIo};
use crate::cli::style;
use crate::cli::terminal::{
    persist_identity_defaults_best_effort, prompt_device_name_proposal_with_io,
    prompt_handle_with_default_io, prompt_pen_name_with_io,
    propose_default_device_name_with_config, propose_default_device_name_with_store_and_config,
    propose_default_handle_with_store_and_config, read_os_user_env,
    resolve_default_device_name_non_interactive, sanitize_cli_display,
};
use crate::cli::{CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL};
use crate::config::HogmanConfig;
use crate::ops::{
    GenesisKeyDraft, PenAdmissionInput, PenGenesisParams, commit_local_pen_genesis,
    issue_founding_host_grant, prepare_pen_genesis, publish_pen_genesis_to_registry,
    validate_genesis_relays,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, OwnerCustodyKind, open_hot_keychain, open_owner_vault, validate_control_plane_url,
};

use super::recovery::{emit_recovery_phrase_callout, run_with_recovery_phrase_guard};

/// Exact reassurance printed whenever `hogman init` (or `pen register`) fails BEFORE redeeming
/// a supplied `PIG-XXXX-XXXX` sign-up code (`#4649`).
pub const CLAIM_CODE_UNUSED_NOTICE: &str = "Your sign-up code was NOT used; it is still valid.";

/// Warning emitted on stderr when a `PIG-XXXX-XXXX` sign-up code is passed via argv (`#4651` inv. 10).
pub const POSITIONAL_CLAIM_CODE_ARGV_WARNING: &str = "\
Warning: passing a sign-up code on the command line can appear in shell\n\
         history and process listings. Run `hogman init` without the code in a\n\
         terminal or use `--claim-code-stdin` on shared machines.";

/// Arguments for `hogman init`.
///
/// Note: when `--json` is passed, `recovery_phrase` is emitted on stdout; callers should avoid
/// piping JSON output to logs or shared terminals.
pub(in crate::cli) struct InitCommandArgs {
    pub code: Option<String>,
    pub pen: Option<String>,
    pub name: Option<String>,
    pub apex: Option<String>,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub registry: Option<Url>,
    pub relays: Vec<Url>,
    pub no_browser_open: bool,
    pub offline: bool,
    pub no_service: bool,
    pub no_browser_setup: bool,
    pub admission_voucher_file: Option<PathBuf>,
    pub claim_code_file: Option<PathBuf>,
    pub claim_code_stdin: bool,
    pub email: Option<String>,
    pub signup_url: Option<Url>,
    pub lock: bool,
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
    resolve_init_prompts_with_defaults_io(pen, handle, device_name, None, default_proposal, true, interactive, io)
}

#[allow(clippy::too_many_arguments)]
fn resolve_init_prompts_with_defaults_io<IO: ApprovePromptIo>(
    pen: Option<&str>,
    handle: Option<&str>,
    device_name: Option<&str>,
    default_handle: Option<&str>,
    default_proposal: &DefaultDeviceNameProposal,
    require_pen: bool,
    interactive: bool,
    io: &mut IO,
) -> anyhow::Result<(String, String, String)> {
    let resolved_pen = match pen {
        Some(raw) => {
            validate_pen_slug(raw)?;
            raw.to_owned()
        }
        None if require_pen && interactive => prompt_pen_name_with_io(io)?,
        None if require_pen => bail!("--pen <slug> is required in non-interactive mode"),
        None => String::new(),
    };
    let resolved_handle = match handle {
        Some(raw) => normalize_member_handle_for_write(raw)?,
        None if interactive => prompt_handle_with_default_io(default_handle, io)?,
        None => bail!("--handle <handle> is required in non-interactive mode"),
    };
    let resolved_device_name = match device_name {
        Some(raw) => normalize_and_validate_device_name(raw)?,
        None if interactive => prompt_device_name_proposal_with_io(default_proposal, io)?,
        None => resolve_default_device_name_non_interactive(default_proposal)?,
    };
    Ok((resolved_pen, resolved_handle, resolved_device_name))
}

pub(super) fn resolve_signup_url_from_config(
    explicit: Option<Url>,
    config: &HogmanConfig,
    allow_insecure_http: bool,
) -> anyhow::Result<Url> {
    match explicit {
        Some(u) => Ok(u),
        None => Ok(config
            .validated_signup_url(allow_insecure_http)?
            .unwrap_or_else(|| Url::parse(DEFAULT_SIGNUP_URL).expect("default signup URL is valid"))),
    }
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
    let default_handle = config.normalized_default_handle().ok().flatten().filter(|h| h != "owner");
    let proposal = propose_default_device_name_with_config(config);
    resolve_init_prompts_with_defaults_io(pen, handle, device_name, default_handle.as_deref(), &proposal, true, interactive, io)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn load_admission_input(
    inline_code: Option<String>,
    admission_voucher_file: Option<PathBuf>,
    claim_code_file: Option<PathBuf>,
    claim_code_stdin: bool,
    prompt_interactive_code: bool,
    email: Option<String>,
    signup_url: Url,
    offline: bool,
) -> anyhow::Result<PenAdmissionInput> {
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
        return Ok(PenAdmissionInput::Voucher(voucher));
    }

    if !has_claim_source && !prompt_interactive_code {
        return Ok(PenAdmissionInput::None);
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

    Ok(PenAdmissionInput::ClaimCode {
        code,
        email: norm_email,
        signup_url,
    })
}

fn attach_unused_code_notice(claim_code_supplied: bool, err: anyhow::Error) -> anyhow::Error {
    if claim_code_supplied {
        anyhow::anyhow!("{err}\n{CLAIM_CODE_UNUSED_NOTICE}")
    } else {
        err
    }
}

/// Returns sorted existing pen slugs in `state_dir` and a suggested default handle for
/// interactive `hogman init` (`#4889`, `#6101`).
#[cfg(test)]
pub(crate) fn existing_pens_summary_and_default_handle(
    state_dir: &Path,
    default_pen: Option<&str>,
    os_user_raw: Option<&str>,
) -> (Vec<String>, Option<String>) {
    let cfg = HogmanConfig {
        default_pen: default_pen.map(str::to_owned),
        ..Default::default()
    };
    existing_pens_summary_and_default_handle_with_config(state_dir, &cfg, os_user_raw)
}

pub(crate) fn existing_pens_summary_and_default_handle_with_config(
    state_dir: &Path,
    config: &HogmanConfig,
    os_user_raw: Option<&str>,
) -> (Vec<String>, Option<String>) {
    let store = ClientStore::open_readonly(state_dir.to_path_buf()).ok();
    let slugs = store
        .as_ref()
        .map(|s| {
            let mut slugs: Vec<String> = s
                .list_pens()
                .into_iter()
                .map(|r| r.pen_slug.clone())
                .collect();
            slugs.sort();
            slugs
        })
        .unwrap_or_default();
    let preferred =
        propose_default_handle_with_store_and_config(store.as_ref(), config, os_user_raw);
    (slugs, preferred)
}

pub(super) fn format_existing_pens_headsup(existing_pens: &[String]) -> String {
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
pub(crate) fn format_init_ready_footer() -> String {
    "\nReady! Next steps:\n  hogman vt100                     Open the live pen console\n  hogman share <name> <target>     Share a web app, folder, or game\n  hogman open                      Invite someone to join".to_owned()
}

/// Runs `hogman init` with explicit verbosity control (`--verbose` prints plumbing details such
/// as `GroupID`, `seq=1`/`seq=2` commit notes, and full service install paths).
///
/// Note: `init --json` emits `recovery_phrase` on stdout — avoid piping it to logs.
pub(in crate::cli) async fn run_init_with_verbosity(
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
        no_browser_open,
        offline,
        no_service,
        no_browser_setup,
        admission_voucher_file,
        claim_code_file,
        claim_code_stdin,
        email,
        signup_url,
        lock,
    } = args;

    if ctx.password_file.as_deref() == Some(Path::new("-"))
        && (claim_code_stdin || admission_voucher_file.as_deref() == Some(Path::new("-")))
    {
        bail!(
            "--password-file - cannot be combined with --claim-code-stdin or --admission-voucher-file -; pass a 0600 file path instead"
        );
    }
    // D-98 / D-136: `hogman init` always enables hosting on the founding desktop device.
    let enable_hosting = true;

    if code.is_some() {
        if style::stderr_color(ctx.json) {
            let rest = POSITIONAL_CLAIM_CODE_ARGV_WARNING
                .strip_prefix("Warning:")
                .unwrap_or(POSITIONAL_CLAIM_CODE_ARGV_WARNING);
            eprintln!("{}{rest}", style::warn("Warning:", true));
        } else {
            eprintln!("{POSITIONAL_CLAIM_CODE_ARGV_WARNING}");
        }
    }
    let mut claim_code_supplied = code.is_some() || claim_code_file.is_some() || claim_code_stdin;

    let pre_res = async {
        let validated_inline_code = code
            .map(|raw| validate_pig_claim_code(&raw).map(|z| z.to_string()))
            .transpose()?;

        let apex = apex
            .or_else(|| ctx.config.apex.clone())
            .unwrap_or_else(|| DEFAULT_PEN_APEX.to_owned());
        validate_pen_apex(&apex)?;
        crate::dev_guard::reject_prod_domain_in_dev_client("apex", &apex)?;
        if let Some(ref explicit_name) = name {
            validate_directory_display_str("pen_name", explicit_name)?;
        }

        let registry = match registry {
            Some(u) => u,
            None => ctx
                .config
                .validated_registry_url(ctx.allow_insecure_http)?
                .unwrap_or_else(|| Url::parse(DEFAULT_REGISTRY_URL).expect("default registry URL")),
        };
        let signup_url =
            resolve_signup_url_from_config(signup_url, &ctx.config, ctx.allow_insecure_http)?;
        let proxy = ctx.config.validated_proxy_url()?;
        validate_control_plane_url("registry", &registry, ctx.allow_insecure_http)?;
        let (dir_relay_urls, owner_signed_relays) =
            validate_genesis_relays(&relays, ctx.allow_insecure_http)?;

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

        let needs_pen_now = offline || ctx.allow_insecure_http || admission_voucher_file.is_some();
        let mut std_io = StdApproveIo;
        let ro_store = ClientStore::open_readonly(ctx.state_dir.clone()).ok();
        let default_handle = if interactive {
            let os_user = read_os_user_env();
            let (existing_pens, suggested_handle) =
                existing_pens_summary_and_default_handle_with_config(
                    &ctx.state_dir,
                    &ctx.config,
                    os_user.as_deref(),
                );
            if !existing_pens.is_empty() {
                std_io.write_prompt(&format_existing_pens_headsup(&existing_pens))?;
            }
            suggested_handle
        } else {
            None
        };
        let proposal =
            propose_default_device_name_with_store_and_config(ro_store.as_ref(), &ctx.config);
        let (mut resolved_pen, handle, device_name) = resolve_init_prompts_with_defaults_io(
            pen.as_deref(),
            handle.as_deref(),
            device_name.as_deref(),
            default_handle.as_deref(),
            &proposal,
            needs_pen_now,
            interactive,
            &mut std_io,
        )?;

        let owner_vault_password = if lock || ctx.password_file.is_some() {
            Some(crate::cli::key::resolve_new_password_for_cli(
                ctx.password_file.as_deref(),
                ctx.json,
                "Set local owner password for this pen (min 12 chars)",
            )?)
        } else {
            None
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
            PenAdmissionInput::ClaimCode {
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
        if matches!(admission_input, PenAdmissionInput::ClaimCode { .. }) {
            claim_code_supplied = true;
        }

        let store = ClientStore::open(ctx.state_dir.clone())?;
        let hot = open_hot_keychain(&ctx.state_dir)?;
        let owner = open_owner_vault(&ctx.state_dir)?;
        let draft = GenesisKeyDraft::generate(&hot)?;
        Ok::<_, anyhow::Error>((
            resolved_pen, apex, handle, device_name, registry, dir_relay_urls,
            owner_signed_relays, proxy, admission_input, store, hot, owner, draft,
            owner_vault_password, interactive,
        ))
    }
    .await;
    let (
        pen, apex, handle, device_name, registry, dir_relay_urls, owner_signed_relays, proxy,
        admission_input, mut store, hot, owner, draft, owner_vault_password, interactive,
    ) = pre_res.map_err(|err| attach_unused_code_notice(claim_code_supplied, err))?;

    let group_id = draft.group_id;
    let (effective_pen, admission_voucher) = match admission_input {
        PenAdmissionInput::None => (pen, None),
        PenAdmissionInput::Voucher(voucher) => {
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
        PenAdmissionInput::ClaimCode {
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
                        .map_err(|e| attach_unused_code_notice(true, e))?
                    } else {
                        return Err(attach_unused_code_notice(true, err));
                    }
                }
                Err(err) => return Err(err),
            };
            (admitted.pen, Some(admitted.voucher))
        }
    };

    let mut prepared = prepare_pen_genesis(
        draft,
        PenGenesisParams {
            pen_slug: effective_pen,
            display_name: name,
            apex,
            handle: handle.clone(),
            device_name: device_name.clone(),
            registry,
            relays,
            dir_relay_urls,
            owner_signed_relays,
            enable_hosting,
            admission_voucher,
            owner_vault_password,
        },
    )?;

    let words = Zeroizing::new(prepared.recovery_phrase().to_owned());
    let mut phrase_printed = false;
    let use_color = style::stdout_color(ctx.json);

    run_with_recovery_phrase_guard(
        ctx.json,
        use_color,
        &words,
        &mut phrase_printed,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        || commit_local_pen_genesis(&mut store, &hot, &owner, &mut prepared),
    )?;

    persist_identity_defaults_best_effort(
        &ctx.state_dir,
        ctx.allow_insecure_http,
        &handle,
        &device_name,
        interactive,
    );

    if !ctx.json {
        if verbose {
            println!(
                "\nInitialized pen '{}' (GroupID: {})",
                style::pen_name(&prepared.pen_slug, use_color),
                style::code(&prepared.group_id.to_hex(), use_color)
            );
            if offline {
                println!("Genesis op persisted locally for exact-byte POST (seq=1, offline).");
            } else {
                println!("Genesis op persisted locally for exact-byte POST (seq=1).");
                println!(
                    "If registration fails, keep this phrase and retry with `hogman pen register {}`.",
                    prepared.pen_slug
                );
            }
        } else if offline {
            println!(
                "\n{}",
                format_init_created_line(&prepared.pen_slug, &prepared.apex, true, use_color)
            );
        }
    }

    let post_persist_res: anyhow::Result<()> = async {
        let mut registry_synced = false;
        let mut host_grant_seq: Option<u64> = None;
        let mut effective_relays = prepared.relays.clone();

        if !offline {
            let client = RegistryClient::new_with_proxy(
                prepared.registry.clone(),
                ctx.allow_insecure_http,
                proxy.as_ref(),
            )?;
            let published = publish_pen_genesis_to_registry(
                &mut store,
                &client,
                &prepared,
                ctx.allow_insecure_http,
            )
            .await?;
            registry_synced = true;
            effective_relays = published.effective_relays;

            if !ctx.json {
                if verbose {
                    println!("Genesis committed to registry {} (seq=1).", prepared.registry);
                } else {
                    println!(
                        "\n{}",
                        format_init_created_line(
                            &prepared.pen_slug,
                            &prepared.apex,
                            false,
                            use_color
                        )
                    );
                }
            }
            for warning in published.warnings {
                eprintln!("{warning}");
            }

            if enable_hosting {
                match issue_founding_host_grant(&mut store, &client, &mut prepared).await {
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
                            "Warning: pen was created, but issuing the initial host ACME certificate grant (seq=2) failed ({err}). Run `hogman status --sync` once connected."
                        );
                    }
                }
            }
        }

        if ctx.json {
            let payload = serde_json::json!({
                "group_id": prepared.group_id.to_hex(),
                "genesis_hash": prepared.genesis_hash.to_hex(),
                "pk_owner": prepared.sk_owner.public_key().to_hex(),
                "device_pubkey": prepared.sk_transport.public_key().to_hex(),
                "pk_recovery": prepared.pk_recovery.to_hex(),
                "pen": &prepared.pen_slug,
                "pen_slug": &prepared.pen_slug,
                "pen_apex": &prepared.apex,
                "handle": &handle,
                "device_name": &device_name,
                "is_host": enable_hosting,
                "host_cert_grant_seq": host_grant_seq,
                "recovery_phrase": &*words,
                "registry_url": prepared.registry.to_string(),
                "relay_url": effective_relays.first().map(Url::to_string),
                "registry_synced": registry_synced,
                "has_admission_voucher": prepared.has_admission_voucher(),
                "owner_key_custody": prepared.owner_key_custody.as_str(),
            });
            let mut json_buf = Zeroizing::new(Vec::with_capacity(2048));
            serde_json::to_writer_pretty(&mut *json_buf, &payload)?;
            json_buf.push(b'\n');
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&json_buf)?;
            stdout.flush()?;
            json_buf.zeroize();
        }

        Ok(())
    }
    .await;
    if let Err(err) = post_persist_res {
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

    crate::cli::service::maybe_auto_setup_after_enrollment_with_verbosity(
        ctx,
        offline,
        no_service,
        no_browser_setup,
        true,
        verbose,
    );
    if !ctx.json {
        if prepared.owner_key_custody == OwnerCustodyKind::PasswordSealed {
            println!("✓ Owner key sealed with local owner password");
        }
        println!("{}", format_init_ready_footer());
        if prepared.owner_key_custody != OwnerCustodyKind::PasswordSealed {
            println!(
                "\nTip: run 'hogman pen lock' to protect your owner key with a local password."
            );
        }
    }
    Ok(())
}

/// Returns `true` only when stdout is an interactive terminal and `NO_COLOR` is unset or empty.
#[cfg(test)]
pub(crate) fn should_use_color(stdout_is_tty: bool, no_color: Option<&OsStr>) -> bool {
    style::should_use_color(stdout_is_tty, no_color)
}
