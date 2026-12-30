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
    AuthorityState, DefaultDeviceNameProposal, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp,
    MemberProfile, PROTOCOL_VERSION, SigAlg, SignupAdmissionVoucher, UnsignedLogEntry, WrapAlg,
    compute_key_commit, compute_owner_ek_hash, derive_pen_transport_key, encrypt_directory,
    normalize_and_validate_device_name, normalize_member_handle_for_write, sign_acme_root_grant,
    sign_device_pop, sign_genesis_freshness_attestation, sign_pen_slug_binding,
    validate_directory_display_str, wrap_gmk,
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
use crate::cli::{
    CliContext, DEFAULT_PEN_APEX, DEFAULT_REGISTRY_URL, load_or_init_master_seed,
    parse_and_validate_relays, store_device_hybrid_kem, store_pen_gmk,
};
use crate::config::HogmanConfig;
use crate::ops::{
    collect_directory_relay_urls, mint_freshness_attestation_for_state, store_owner_kem_keypair,
    unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, OwnerCustodyKind,
    OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord, assert_owner_transport_key_separation,
    is_loopback_control_plane_host, open_hot_keychain, open_owner_vault, seal_active_hgo1_bundle,
    validate_control_plane_url,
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
    pub lock: bool,
}

pub(super) enum AdmissionInput {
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
    resolve_init_prompts_with_defaults_io(
        pen,
        handle,
        device_name,
        None,
        default_proposal,
        interactive,
        io,
    )
}

fn resolve_init_prompts_with_defaults_io<IO: ApprovePromptIo>(
    pen: Option<&str>,
    handle: Option<&str>,
    device_name: Option<&str>,
    default_handle: Option<&str>,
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
    let default_handle = config
        .normalized_default_handle()
        .ok()
        .flatten()
        .filter(|h| h != "owner");
    let proposal = propose_default_device_name_with_config(config);
    resolve_init_prompts_with_defaults_io(
        pen,
        handle,
        device_name,
        default_handle.as_deref(),
        &proposal,
        interactive,
        io,
    )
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
        lock,
    } = args;

    if server && client_only {
        bail!("--server and --client-only cannot be combined");
    }
    if ctx.password_file.as_deref() == Some(Path::new("-"))
        && (claim_code_stdin || admission_voucher_file.as_deref() == Some(Path::new("-")))
    {
        bail!(
            "--password-file - cannot be combined with --claim-code-stdin or --admission-voucher-file -; pass a 0600 file path instead"
        );
    }
    // D-98: hosting is enabled by default on `hogman init` unless `--client-only` is passed.
    let enable_hosting = !client_only;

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
        crate::dev_guard::reject_prod_domain_in_dev_client("apex", &apex)?;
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
            Some(raw) => normalize_member_handle_for_write(raw)?,
            None if interactive => {
                prompt_handle_with_default_io(default_handle.as_deref(), &mut std_io)?
            }
            None => bail!("--handle <handle> is required in non-interactive mode"),
        };
        let proposal =
            propose_default_device_name_with_store_and_config(ro_store.as_ref(), &ctx.config);
        let device_name = match device_name.as_deref() {
            Some(raw) => normalize_and_validate_device_name(raw)?,
            None if interactive => prompt_device_name_proposal_with_io(&proposal, &mut std_io)?,
            None => resolve_default_device_name_non_interactive(&proposal)?,
        };

        // Opt-in owner password (`hogman init --lock` or `--password-file <path|->`): resolve
        // BEFORE `/cli` hand-off and signup admission so Ctrl-C or validation errors never burn
        // a single-use `PIG-XXXX-XXXX` claim code (`I-137` Phase 1). Default `hogman init`
        // remains frictionless with zero extra password prompt.
        let owner_vault_password: Option<Zeroizing<String>> =
            if lock || ctx.password_file.is_some() {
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
        let hot = open_hot_keychain(&ctx.state_dir)?;
        let owner = open_owner_vault(&ctx.state_dir)?;

        let sk_owner = Ed25519SecretKey::generate()?;
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )?;
        let master_seed = load_or_init_master_seed(&hot)?;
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
            hot,
            owner,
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
            owner_vault_password,
            interactive,
        ))
    }
    .await;
    let pre = pre_res.map_err(|err| attach_unused_code_notice(claim_code_supplied, err))?;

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
        hot,
        owner,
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
        owner_vault_password,
        interactive,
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
    let display_name = name.unwrap_or_else(|| effective_pen.clone());
    validate_directory_display_str("pen_name", &display_name)?;

    let owner_kem = HybridKemKeyPair::generate()?;
    let owner_ek = owner_kem.public_key()?;
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek)?;

    // Pre-seal HGO1 owner vault bundle BEFORE entering `.state.lock` so Argon2id never holds
    // the exclusive state lock and zero plaintext owner keys are ever written on `--lock`.
    let pre_sealed_owner_vault: Option<Zeroizing<Vec<u8>>> = match owner_vault_password.as_deref() {
        Some(pw) => Some(seal_active_hgo1_bundle(
            group_id,
            &sk_owner,
            Some(&owner_kem),
            pw,
        )?),
        None => None,
    };
    let owner_key_custody = if pre_sealed_owner_vault.is_some() {
        OwnerCustodyKind::PasswordSealed
    } else {
        OwnerCustodyKind::PlaintextFile
    };

    let pen_slug_binding = sign_pen_slug_binding(&sk_owner, group_id, 1, &effective_pen)?;
    let mut dir_snap = DirectorySnapshot {
        pen_name: display_name,
        pen_slug: effective_pen.clone(),
        pen_slug_binding: Some(pen_slug_binding.clone()),
        allowed_relay_urls: dir_relay_urls.clone(),
        owner_ek: Some(owner_ek),
        ..Default::default()
    };
    let owner_member_id = crate::ops::generate_nonzero_member_id()?;
    dir_snap.members.insert(
        sk_transport.public_key(),
        MemberProfile {
            handle: handle.clone(),
            device_name: device_name.clone(),
            member_id: Some(owner_member_id),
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
            // Persist pending Genesis (seq=1), keychain slots, and `logs/<gid>.json` strictly
            // BEFORE inserting the pen into `client_state.json` under ONE exclusive `.state.lock`,
            // and BEFORE calling `POST /v2/pens` so a transient registry failure never burns a
            // redeemed single-use claim code (`V2`, `CC-01`).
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
                genesis_hash,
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
            rec.owner_vault_sealed = pre_sealed_owner_vault.is_some();
            let gmk_for_keychain = gmk.clone();
            rec.set_gmk(gmk)?;
            store.insert_pen_with_authority_log_and_post_commit(
                rec,
                &state_check,
                |_rec, root_dir| {
                    ClientStore::write_pending_op_locked(root_dir, &genesis)?;
                    if let Some(ref sealed) = pre_sealed_owner_vault {
                        owner.write_sealed_active_owner_vault(group_id, sealed)?;
                    } else {
                        owner.store_owner_secret(
                            &OwnerKeySlot::OwnerSigningKey(group_id),
                            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                            sk_owner.as_bytes(),
                        )?;
                        store_owner_kem_keypair(&owner, group_id, &owner_kem)
                            .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    }
                    store_device_hybrid_kem(&hot, group_id, &dev_kem)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    store_pen_gmk(&hot, group_id, &gmk_for_keychain)
                        .map_err(|e| crate::CliError::Config(e.to_string()))?;
                    Ok(())
                },
            )?;
            Ok((effective_relays, has_admission_voucher))
        },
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

    let post_persist_res: anyhow::Result<()> = async {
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
                            "could not register pen '{effective_pen}' with the registry: {err}\nPen '{effective_pen}' and its admission voucher were saved locally — retry with `hogman pen register {effective_pen}` before the voucher expires without spending another claim code."
                        );
                    }
                    bail!(
                        "could not register pen '{effective_pen}' with the registry: {err}\nPen '{effective_pen}' was saved locally — retry with `hogman pen register {effective_pen}`."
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
                        expires_at_unix,
                        ns1_grant_sig,
                    }),
                }
                .sign(&sk_owner)?;
                state_check.apply_entry(grant_entry.clone(), None)?;
                store.persist_pending_op_if_pen_active(&grant_entry)?;
                client
                    .append_entry(&sk_owner, &group_id, &grant_entry, None, &[])
                    .await?;
                store.clear_pending_op(&group_id, grant_entry.body.seq)?;
                let auto_grant = AutoRenewGrantRecord {
                    grant_id,
                    host_pubkey: sk_transport.public_key(),
                    scope: AutoRenewScope::RootPen,
                    ttl_days: crate::ops::AUTO_SERVER_CERT_GRANT_TTL_DAYS as u64,
                    last_renewed_at_unix: now_unix,
                    expires_at_unix,
                };
                store.mutate_pen_with_locked_post_commit(
                    &group_id,
                    Some(&state_check),
                    |updated_rec| {
                        updated_rec.record_verified_authority_head(&state_check);
                        updated_rec.auto_renew_grants.push(auto_grant);
                        Ok(())
                    },
                    |_, _| Ok(()),
                )?;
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
            owner_key_custody: &'a str,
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
            owner_key_custody: owner_key_custody.as_str(),
        };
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
        if owner_key_custody == OwnerCustodyKind::PasswordSealed {
            println!("✓ Owner key sealed with local owner password");
        }
        println!("{}", format_init_ready_footer(enable_hosting));
        if owner_key_custody != OwnerCustodyKind::PasswordSealed {
            println!(
                "\nTip: run 'hogman key lock' to protect your owner key with a local password."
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
