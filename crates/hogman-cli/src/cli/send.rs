//! CLI handlers and peer resolution for direct-only P2P file/folder transfer
//! (`hogman send` and `hogman receive`, `#6178`).
//!
//! Security boundary (`#5608`):
//! - `#![forbid(unsafe_code)]`
//! - Zero owner key custody: NEVER accesses owner vaults or owner signing keys (uses only
//!   non-decrypting `pen_has_local_owner_custody` to trigger the `@swinherd` `#6272`
//!   Must-Fix #1 / `#6294` Nit 2 warning/confirmation gate on `hogman receive enable`).
//! - Phase 1 `hogman receive` is strictly interactive TTY (ZERO `--yes` auto-accept flag).

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::Serialize;

use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, format_device_name_for_render,
    normalize_member_handle, sanitize_device_name_for_render,
};

use crate::ops::device_name_matches_query;
use crate::send::{
    DEFAULT_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS, MIN_OFFER_TIMEOUT_SECS,
    SEND_DIRECT_IP_PRIVACY_NOTE, peer_short_fingerprint,
};
use crate::state::pen_has_local_owner_custody;

use super::args::{ReceiveArgs, ReceiveCommand, SendArgs};
use super::terminal::sanitize_cli_display;
use super::CliContext;

/// Interactive prompt abstraction for `hogman send` / `hogman receive` (enables deterministic
/// TTY and non-TTY unit testing without mutating global stdin/stderr).
pub trait SendPromptIo {
    fn is_tty(&self) -> bool;
    fn write_stderr(&mut self, text: &str) -> anyhow::Result<()>;
    fn read_line(&mut self) -> anyhow::Result<String>;
}

/// Production stdin/stderr prompt implementation.
#[derive(Debug, Default)]
pub struct StdSendPromptIo;

impl SendPromptIo for StdSendPromptIo {
    fn is_tty(&self) -> bool {
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn write_stderr(&mut self, text: &str) -> anyhow::Result<()> {
        let mut stderr = io::stderr();
        write!(stderr, "{text}")?;
        stderr.flush()?;
        Ok(())
    }

    fn read_line(&mut self) -> anyhow::Result<String> {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        Ok(line)
    }
}

/// Verified Layer-0 recipient resolved for `hogman send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSendPeer {
    pub peer_id: Ed25519PublicKey,
    pub handle: Option<String>,
    pub device_name: Option<String>,
    pub short_fingerprint: String,
}

impl ResolvedSendPeer {
    /// Sanitized `@handle/device` (or short hex) display label for user prompts and errors.
    pub fn short_label(&self) -> String {
        match (&self.handle, &self.device_name) {
            (Some(h), Some(d)) => format!(
                "@{}/{}",
                sanitize_cli_display(h),
                sanitize_cli_display(d)
            ),
            _ => self.peer_id.to_hex()[..12].to_owned(),
        }
    }

    /// Sanitized `@handle/device [XXXX-XXXX]` label.
    pub fn display_with_fingerprint(&self) -> String {
        format!("{} [{}]", self.short_label(), self.short_fingerprint)
    }
}

/// Resolves `hogman send <TARGET>` strictly against verified Layer-0 `AuthorityState` +
/// decrypted `DirectorySnapshot`:
/// - Accepts `64-hex` `Ed25519PublicKey`, `@handle/device` (or `handle/device`), OR bare
///   `@handle` (or `handle`).
/// - Excludes `local_device_pubkey` automatically (so `hogman send @me file.bin` between two
///   own devices works without typing `/device`!), while returning an explicit self-target
///   error if the user targets only this device.
/// - Does NOT require `is_host`.
/// - Enforces `!revoked`, active membership, and `key_alg >= min_sig_alg`.
/// - On multi-device ambiguity: prompts an interactive numbered TTY picker (`1..=N`), or
///   fails closed in non-TTY mode listing every candidate `@handle/<device> [XXXX-XXXX] peer_id=<64-hex>`.
pub fn resolve_send_target_peer(
    state: &AuthorityState,
    directory: Option<&DirectorySnapshot>,
    raw_target: &str,
    local_device_pubkey: &Ed25519PublicKey,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<ResolvedSendPeer> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        bail!("target peer must not be empty (expected @handle, @handle/device, or 64-hex peer_id)");
    }

    // 1. Exact 64-hex Ed25519PublicKey.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
        pk.validate()?;
        if &pk == local_device_pubkey {
            bail!("cannot send a file to this device itself");
        }
        if state.revoked_pubkeys().contains(&pk) {
            bail!("peer {} has been revoked in this pen", pk.to_hex());
        }
        let Some(dev) = state.active_devices().get(&pk) else {
            bail!("peer {} is not an active device in this pen", pk.to_hex());
        };
        if dev.key_alg < state.min_sig_alg() {
            bail!(
                "peer {} does not meet the pen's minimum signature algorithm policy",
                pk.to_hex()
            );
        }
        let profile = directory.and_then(|d| d.members.get(&pk));
        return Ok(ResolvedSendPeer {
            peer_id: pk,
            handle: profile.map(|p| sanitize_device_name_for_render(&p.handle)),
            device_name: profile.map(|p| format_device_name_for_render(&p.device_name, &pk)),
            short_fingerprint: peer_short_fingerprint(&pk),
        });
    }

    let Some(dir) = directory else {
        bail!(
            "no decrypted pen directory available to resolve '{}'; run `hogman sync` or pass a 64-hex peer_id",
            sanitize_cli_display(trimmed)
        );
    };

    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let (raw_handle, device_filter) = match stripped.split_once('/') {
        Some((h, d)) => {
            let h = h.trim();
            let d = d.trim();
            if h.is_empty() || d.is_empty() {
                bail!(
                    "invalid target '{}': expected @handle, @handle/device, or 64-hex peer_id",
                    sanitize_cli_display(trimmed)
                );
            }
            (h, Some(d))
        }
        None => (stripped.trim(), None),
    };

    let norm_handle = normalize_member_handle(raw_handle)?;

    let mut matches: Vec<ResolvedSendPeer> = Vec::new();
    let mut matched_self = false;
    for (pk, dev) in state.active_devices() {
        if state.revoked_pubkeys().contains(pk) || dev.key_alg < state.min_sig_alg() {
            continue;
        }
        let Some(profile) = dir.members.get(pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() != Some(norm_handle.as_str()) {
            continue;
        }
        if let Some(dev_query) = device_filter
            && !device_name_matches_query(&profile.device_name, dev_query)
        {
            continue;
        }
        if pk == local_device_pubkey {
            matched_self = true;
            continue;
        }
        matches.push(ResolvedSendPeer {
            peer_id: *pk,
            handle: Some(norm_handle.clone()),
            device_name: Some(format_device_name_for_render(&profile.device_name, pk)),
            short_fingerprint: peer_short_fingerprint(pk),
        });
    }
    matches.sort_by(|a, b| {
        a.device_name
            .cmp(&b.device_name)
            .then_with(|| a.peer_id.as_bytes().cmp(b.peer_id.as_bytes()))
    });

    match matches.len() {
        0 => {
            if matched_self {
                if device_filter.is_some() {
                    bail!("cannot send a file to this device itself");
                }
                bail!(
                    "@{} has no other active device besides this device",
                    sanitize_cli_display(&norm_handle)
                );
            }
            let revoked_match = dir.members.iter().any(|(pk, profile)| {
                state.revoked_pubkeys().contains(pk)
                    && normalize_member_handle(&profile.handle).ok().as_deref()
                        == Some(norm_handle.as_str())
                    && device_filter
                        .is_none_or(|q| device_name_matches_query(&profile.device_name, q))
            });
            if revoked_match {
                bail!(
                    "target '{}' matches only revoked device(s) in this pen",
                    sanitize_cli_display(trimmed)
                );
            }
            bail!(
                "no active device matching '{}' found in pen directory",
                sanitize_cli_display(trimmed)
            );
        }
        1 => Ok(matches.remove(0)),
        n => {
            if !prompt_io.is_tty() {
                let mut lines = String::new();
                for cand in &matches {
                    lines.push_str(&format!(
                        "\n  - @{}/{} [{}] peer_id={}",
                        sanitize_cli_display(&norm_handle),
                        sanitize_cli_display(cand.device_name.as_deref().unwrap_or("device")),
                        cand.short_fingerprint,
                        cand.peer_id.to_hex()
                    ));
                }
                bail!(
                    "target '{}' matches {n} active devices:{lines}\npass @handle/device or an exact 64-hex peer_id to disambiguate",
                    sanitize_cli_display(trimmed)
                );
            }

            let mut menu = format!(
                "Multiple active devices match '{}':\n",
                sanitize_cli_display(trimmed)
            );
            for (idx, cand) in matches.iter().enumerate() {
                menu.push_str(&format!(
                    "  [{}] @{}/{} [{}]\n",
                    idx + 1,
                    sanitize_cli_display(&norm_handle),
                    sanitize_cli_display(cand.device_name.as_deref().unwrap_or("device")),
                    cand.short_fingerprint
                ));
            }
            menu.push_str(&format!("Choose recipient [1-{n}]: "));
            prompt_io.write_stderr(&menu)?;
            let ans = prompt_io.read_line()?;
            let choice: usize = ans.trim().parse().map_err(|_| {
                anyhow::anyhow!(
                    "invalid selection {:?} (expected 1..={n})",
                    sanitize_cli_display(ans.trim())
                )
            })?;
            if choice == 0 || choice > n {
                bail!("selection {choice} out of range (expected 1..={n})");
            }
            Ok(matches.remove(choice - 1))
        }
    }
}

/// Checks whether enabling persistent `ALPN_SEND` on `pen_slug` requires the `@swinherd`
/// `#6272` Must-Fix #1 owner-vault confirmation warning, and runs it via `prompt_io`.
pub fn confirm_owner_vault_receive_enable_with_io(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    owner_vault_sealed: bool,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<bool> {
    let has_owner_custody =
        owner_vault_sealed || pen_has_local_owner_custody(state_dir, group_id);
    if !has_owner_custody {
        return Ok(true);
    }

    let warning = format!(
        "WARNING: This device holds an HGO1 owner vault / owner key for pen '{}'.\n\
         Enabling persistent `hogman receive enable` keeps an inbound `ALPN_SEND` QUIC listener active in the background on this machine.\n\
         For one-off transfers without a background listener, run `hogman receive` directly instead.\n\
         Enable persistent background receiving on this owner-vault device anyway? [y/N]: ",
        sanitize_cli_display(pen_slug)
    );
    if !prompt_io.is_tty() {
        bail!(
            "refusing to enable persistent background receiving on owner-vault device for pen '{}' without interactive TTY confirmation (use one-shot `hogman receive` or confirm interactively)",
            sanitize_cli_display(pen_slug)
        );
    }
    prompt_io.write_stderr(&warning)?;
    let ans = prompt_io.read_line()?;
    let trimmed = ans.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

/// Entrypoint for `hogman send <TARGET> <PATH> [--pen <SLUG>]`.
pub(crate) async fn run_send(ctx: &CliContext, args: SendArgs) -> anyhow::Result<()> {
    let mut prompt_io = StdSendPromptIo;
    run_send_impl(ctx, args, &mut prompt_io).await
}

async fn run_send_impl(
    ctx: &CliContext,
    args: SendArgs,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<()> {
    use crate::daemon::{default_ipc_socket_path, start_send_via_daemon_ipc};
    use crate::send::TransferIpcStreamEvent;
    use crate::send::sender::prepare_send_source;
    use crate::state::{ClientStore, PenLifecycleStatus};

    let abs_path = if args.path.is_absolute() {
        args.path.clone()
    } else {
        std::env::current_dir()?.join(&args.path)
    };

    // 1. Run strict pre-connect preflight locally (dotfile/symlink/NFC/casefold checks BEFORE dialing!).
    let preflight_path = abs_path.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare_send_source(&preflight_path))
        .await
        .map_err(|err| anyhow::anyhow!("sender preflight task panicked: {err}"))??;
    if prepared.skipped_macos_metadata > 0 && !ctx.json {
        eprintln!(
            "Skipped {} macOS metadata file(s)",
            prepared.skipped_macos_metadata
        );
    }
    drop(prepared);

    // 2. Resolve pen and recipient peer from verified Layer-0 AuthorityState + DirectorySnapshot.
    let mut store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, args.pen.as_deref(), false)?;
    let rec = crate::ops::resolve_pen(&store, &resolved_pen.pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!("pen '{}' is not active", sanitize_cli_display(&rec.pen_slug));
    }
    let state = store
        .load_pen_authority_log(&rec.group_id)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no verified local authority log found for pen '{}'; run `hogman sync`",
                sanitize_cli_display(&rec.pen_slug)
            )
        })?;
    if state.is_frozen() || state.is_pending_delete() {
        bail!(
            "pen '{}' is frozen or pending deletion",
            sanitize_cli_display(&rec.pen_slug)
        );
    }

    let peer = resolve_send_target_peer(
        &state,
        rec.directory.as_ref(),
        &args.target,
        &rec.device_pubkey,
        prompt_io,
    )?;

    let timeout_secs = args
        .timeout
        .clamp(MIN_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS);
    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);

    let mut stream = start_send_via_daemon_ipc(
        &ipc_sock,
        rec.group_id.to_hex(),
        peer.peer_id.to_hex(),
        Vec::new(),
        abs_path,
        Some(timeout_secs),
    )
    .await
    .map_err(|err| {
        anyhow::anyhow!(
            "failed starting transfer via hogman daemon (is `hogman daemon` running?): {err}"
        )
    })?;

    let ctrl_c = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(ctrl_c);

    let mut printed_progress_line = false;
    loop {
        let ev_opt = tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                if printed_progress_line && !ctx.json {
                    eprintln!();
                }
                drop(stream);
                bail!("transfer cancelled");
            }
            res = stream.next_event() => res?,
        };
        let Some(ev) = ev_opt else {
            if printed_progress_line && !ctx.json {
                eprintln!();
            }
            bail!("daemon transfer stream closed unexpectedly");
        };

        if ctx.json {
            println!("{}", serde_json::to_string(&ev)?);
            let _ = io::stdout().flush();
            match ev {
                TransferIpcStreamEvent::Completed { .. } => return Ok(()),
                TransferIpcStreamEvent::Declined { reason, .. } => {
                    bail!("transfer declined ({reason})");
                }
                TransferIpcStreamEvent::Failed { message, .. } => bail!("{message}"),
                _ => continue,
            }
        }

        match ev {
            TransferIpcStreamEvent::OfferSent {
                transfer_id,
                root_name,
                kind,
                file_count,
                total_bytes,
                ..
            } => {
                let short_id: String = transfer_id.chars().take(8).collect();
                eprintln!(
                    "Sending '{}' ({kind}, {file_count} file(s), {}) to {} [id={short_id}]",
                    sanitize_cli_display(&root_name),
                    format_bytes_human(total_bytes),
                    peer.display_with_fingerprint(),
                );
                eprintln!(
                    "Waiting for {} to accept (timeout {timeout_secs}s)...\nThey can run 'hogman receive' or open 'hogman vt100' to accept.",
                    peer.short_label(),
                );
            }
            TransferIpcStreamEvent::OfferAccepted { .. } => {
                eprintln!("Accepted by {}. Transferring directly over P2P UDP...", peer.short_label());
            }
            TransferIpcStreamEvent::Progress {
                files_done,
                file_count,
                bytes_done,
                total_bytes,
                ..
            } => {
                let pct = bytes_done
                    .saturating_mul(100)
                    .checked_div(total_bytes)
                    .map_or(100, |v| v.min(100));
                if io::stderr().is_terminal() {
                    eprint!(
                        "\r  {pct:3}% ({} / {}, {files_done}/{file_count} files)   ",
                        format_bytes_human(bytes_done),
                        format_bytes_human(total_bytes),
                    );
                    let _ = io::stderr().flush();
                    printed_progress_line = true;
                }
            }
            TransferIpcStreamEvent::Completed {
                files_verified,
                bytes_verified,
                ..
            } => {
                if printed_progress_line {
                    eprintln!();
                }
                println!(
                    "Sent and verified {files_verified} file(s) ({}) to {}.",
                    format_bytes_human(bytes_verified),
                    peer.display_with_fingerprint(),
                );
                return Ok(());
            }
            TransferIpcStreamEvent::Declined { reason, .. } => {
                if printed_progress_line {
                    eprintln!();
                }
                bail!("{} declined the transfer ({reason})", peer.short_label());
            }
            TransferIpcStreamEvent::Failed { message, .. } => {
                if printed_progress_line {
                    eprintln!();
                }
                bail!("{message}");
            }
            TransferIpcStreamEvent::OfferReceived { .. } => {}
        }
    }
}

/// Entrypoint for `hogman receive`.
pub(crate) async fn run_receive(ctx: &CliContext, args: ReceiveArgs) -> anyhow::Result<()> {
    let mut prompt_io = StdSendPromptIo;
    run_receive_impl(ctx, args, &mut prompt_io).await
}

async fn run_receive_impl(
    ctx: &CliContext,
    args: ReceiveArgs,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<()> {
    match args.action {
        Some(ReceiveCommand::List { pen, dir }) => run_receive_list(ctx, pen, dir).await,
        Some(ReceiveCommand::Decline { transfer_id, pen }) => {
            run_receive_decline(ctx, pen, transfer_id).await
        }
        Some(ReceiveCommand::Enable { pen }) => {
            run_receive_set_enabled(ctx, pen, true, prompt_io).await
        }
        Some(ReceiveCommand::Disable { pen }) => {
            run_receive_set_enabled(ctx, pen, false, prompt_io).await
        }
        Some(ReceiveCommand::Clean { pen, dir }) => run_receive_clean(ctx, pen, dir).await,
        None => run_receive_interactive(ctx, args.transfer_id, args.pen, args.dir, prompt_io).await,
    }
}

async fn run_receive_list(
    ctx: &CliContext,
    pen: Option<String>,
    dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    use crate::daemon::{default_ipc_socket_path, receive_list_via_daemon_ipc};
    use crate::state::ClientStore;

    let gid_hex = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id.to_hex())
    } else {
        None
    };

    let scan_dir = match dir {
        Some(d) => Some(if d.is_absolute() {
            d
        } else {
            std::env::current_dir()?.join(d)
        }),
        None => crate::send::resolve_default_receive_dir_path()
            .ok()
            .filter(|p| p.is_dir()),
    };

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let (offers, partials) = receive_list_via_daemon_ipc(&ipc_sock, gid_hex, scan_dir)
        .await
        .map_err(|err| {
            anyhow::anyhow!("failed listing incoming transfers from hogman daemon: {err}")
        })?;

    if ctx.json {
        #[derive(Serialize)]
        struct ReceiveListOut {
            offers: Vec<crate::send::PendingOfferSummary>,
            partials: Vec<crate::send::ResumablePartialSummary>,
        }
        println!("{}", serde_json::to_string_pretty(&ReceiveListOut { offers, partials })?);
        return Ok(());
    }

    if offers.is_empty() {
        println!("No pending incoming transfer offers.");
    } else {
        println!("Pending incoming offers ({}):", offers.len());
        for o in &offers {
            let short_id: String = o.transfer_id.chars().take(8).collect();
            let from = format_offer_sender_label(o);
            println!(
                "  {short_id}  pen={}  from={from}  item={} ({}, {} file(s), {})  expires in {}s",
                sanitize_cli_display(&o.pen_slug),
                sanitize_cli_display(&o.root_name),
                sanitize_cli_display(&o.kind),
                o.file_count,
                format_bytes_human(o.total_bytes),
                o.remaining_ttl_secs,
            );
        }
    }

    if !partials.is_empty() {
        println!("\nResumable partial transfers ({}):", partials.len());
        for p in &partials {
            let rem_hours = p.remaining_expiry_secs / 3600;
            let rem_mins = (p.remaining_expiry_secs % 3600) / 60;
            println!(
                "  {}  item={} ({})  verified {}/{}  dir={}  expires in {}h{:02}m",
                sanitize_cli_display(&p.resume_key[..8.min(p.resume_key.len())]),
                sanitize_cli_display(&p.root_name),
                sanitize_cli_display(&p.kind),
                format_bytes_human(p.verified_bytes),
                format_bytes_human(p.total_bytes),
                sanitize_cli_display(&p.dest_dir.display().to_string()),
                rem_hours,
                rem_mins,
            );
        }
    }

    Ok(())
}

async fn run_receive_decline(
    ctx: &CliContext,
    pen: Option<String>,
    transfer_id: String,
) -> anyhow::Result<()> {
    use crate::daemon::{default_ipc_socket_path, receive_decline_via_daemon_ipc};
    use crate::state::ClientStore;

    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), false)?;
    let rec = crate::ops::resolve_pen(&store, &resolved_pen.pen)?;
    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);

    let declined_id = receive_decline_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex(), transfer_id)
        .await
        .map_err(|err| anyhow::anyhow!("failed declining transfer: {err}"))?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "status": "declined",
                "transfer_id": declined_id,
                "pen": rec.pen_slug,
            }))?
        );
    } else {
        println!(
            "Declined transfer {} (30s cooldown active for sender).",
            &declined_id[..8.min(declined_id.len())]
        );
    }
    Ok(())
}

async fn run_receive_set_enabled(
    ctx: &CliContext,
    pen: Option<String>,
    enabled: bool,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<()> {
    use crate::daemon::{
        default_ipc_socket_path, is_daemon_lock_held, is_ipc_endpoint_present,
        receive_set_enabled_via_daemon_ipc,
    };
    use crate::state::{ClientStore, PenLifecycleStatus};

    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = ctx.resolve_effective_pen_or_pick(&store, pen.as_deref(), false)?;
    let rec = crate::ops::resolve_pen(&store, &resolved_pen.pen)?.clone();
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!("pen '{}' is not active", sanitize_cli_display(&rec.pen_slug));
    }
    drop(store);

    if enabled {
        let confirmed = confirm_owner_vault_receive_enable_with_io(
            &ctx.state_dir,
            &rec.group_id,
            &rec.pen_slug,
            rec.owner_vault_sealed,
            prompt_io,
        )?;
        if !confirmed {
            if !ctx.json {
                eprintln!("Aborted; persistent background receiving remains disabled.");
            }
            return Ok(());
        }
    }

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let daemon_live = is_ipc_endpoint_present(&ipc_sock) && is_daemon_lock_held(&ctx.state_dir);
    if daemon_live {
        receive_set_enabled_via_daemon_ipc(&ipc_sock, rec.group_id.to_hex(), enabled)
            .await
            .map_err(|err| anyhow::anyhow!("failed updating daemon receive setting: {err}"))?;
    } else {
        let mut rw_store = ClientStore::open(ctx.state_dir.clone())?;
        let mut updated = rw_store
            .get_pen(&rec.group_id)
            .ok_or_else(|| anyhow::anyhow!("pen '{}' not found", rec.pen_slug))?
            .clone();
        updated.accept_incoming_sends = enabled;
        rw_store.upsert_pen(updated)?;
    }

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "pen": rec.pen_slug,
                "accept_incoming_sends": enabled,
                "daemon_reloaded": daemon_live,
            }))?
        );
    } else if enabled {
        println!(
            "Always-on background receiving enabled for pen '{}' (accept_incoming_sends = true).",
            sanitize_cli_display(&rec.pen_slug)
        );
        if !daemon_live {
            eprintln!("Note: `hogman daemon` is not running yet; setting will apply when daemon starts.");
        }
    } else {
        println!(
            "Always-on background receiving disabled for pen '{}' (accept_incoming_sends = false).",
            sanitize_cli_display(&rec.pen_slug)
        );
    }

    Ok(())
}

async fn run_receive_clean(
    ctx: &CliContext,
    pen: Option<String>,
    dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    use crate::daemon::{
        default_ipc_socket_path, is_daemon_lock_held, is_ipc_endpoint_present,
        receive_clean_via_daemon_ipc,
    };
    use crate::state::ClientStore;

    let gid_hex = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id.to_hex())
    } else {
        None
    };

    let resolved_dir = match dir {
        Some(d) => Some(if d.is_absolute() {
            d
        } else {
            std::env::current_dir()?.join(d)
        }),
        None => None,
    };

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let cleaned = if is_ipc_endpoint_present(&ipc_sock) && is_daemon_lock_held(&ctx.state_dir) {
        receive_clean_via_daemon_ipc(&ipc_sock, gid_hex, resolved_dir)
            .await
            .map_err(|err| anyhow::anyhow!("failed cleaning partial transfers: {err}"))?
    } else {
        let target_dir = match resolved_dir {
            Some(d) => d,
            None => crate::send::resolve_default_receive_dir(&ctx.state_dir)?,
        };
        let cap_dir = crate::send::open_validated_receive_dir(&target_dir, &ctx.state_dir)?;
        crate::send::clean_partials_in_dir(&cap_dir, gid_hex.as_deref(), None)
    };

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({ "cleaned_count": cleaned }))?
        );
    } else {
        println!("Removed {cleaned} partial transfer staging directory(ies).");
    }
    Ok(())
}

async fn run_receive_interactive(
    ctx: &CliContext,
    transfer_id_arg: Option<String>,
    pen: Option<String>,
    dir: Option<PathBuf>,
    prompt_io: &mut dyn SendPromptIo,
) -> anyhow::Result<()> {
    use crate::daemon::{
        default_ipc_socket_path, receive_accept_via_daemon_ipc, receive_decline_via_daemon_ipc,
        receive_list_via_daemon_ipc, receive_listen_via_daemon_ipc,
    };
    use crate::send::{
        PendingOfferSummary, TransferIpcStreamEvent, open_validated_receive_dir,
        parse_transfer_kind_str, predict_collision_free_name, resolve_default_receive_dir,
        sweep_expired_partials_in_dir, unix_now_secs,
    };
    use crate::state::ClientStore;

    // Phase 1 strict TTY gate: zero silent auto-writes, zero `--yes` flag!
    if !prompt_io.is_tty() {
        bail!(
            "`hogman receive` requires an interactive TTY to confirm incoming transfers before writing to disk"
        );
    }

    // Resolve and pre-validate destination directory upfront (never falls back to $HOME or $PWD!).
    let dest_dir = match dir {
        Some(d) => {
            let abs = if d.is_absolute() {
                d
            } else {
                std::env::current_dir()?.join(d)
            };
            let cap_dir = open_validated_receive_dir(&abs, &ctx.state_dir)?;
            let _ = sweep_expired_partials_in_dir(&cap_dir, unix_now_secs());
            abs
        }
        None => {
            let default_dir = resolve_default_receive_dir(&ctx.state_dir)?;
            let cap_dir = open_validated_receive_dir(&default_dir, &ctx.state_dir)?;
            let _ = sweep_expired_partials_in_dir(&cap_dir, unix_now_secs());
            default_dir
        }
    };

    let filter_gid_hex = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id.to_hex())
    } else {
        None
    };

    let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
    let (pending_offers, _) =
        receive_list_via_daemon_ipc(&ipc_sock, filter_gid_hex.clone(), Some(dest_dir.clone()))
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed querying hogman daemon (is `hogman daemon` running?): {err}"
                )
            })?;

    // Hold any ephemeral foreground listener alive until acceptance/decline completes.
    let mut _ephemeral_listen_stream = None;

    let chosen_offer: PendingOfferSummary = if let Some(ref raw_tid) = transfer_id_arg {
        let needle = raw_tid.trim().to_ascii_lowercase();
        let matches: Vec<PendingOfferSummary> = pending_offers
            .into_iter()
            .filter(|o| o.transfer_id.starts_with(&needle))
            .collect();
        match matches.len() {
            0 => bail!("no pending incoming transfer matching '{}'", sanitize_cli_display(raw_tid)),
            1 => matches.into_iter().next().unwrap(),
            n => bail!(
                "transfer ID prefix '{}' is ambiguous ({n} matching offers); pass more characters",
                sanitize_cli_display(raw_tid)
            ),
        }
    } else if pending_offers.len() == 1 {
        pending_offers.into_iter().next().unwrap()
    } else if pending_offers.len() > 1 {
        let mut menu = format!("Pending incoming transfers ({}):\n", pending_offers.len());
        for (i, o) in pending_offers.iter().enumerate() {
            let short_id: String = o.transfer_id.chars().take(8).collect();
            menu.push_str(&format!(
                "  [{}] {short_id}  from {}  {} ({}, {})\n",
                i + 1,
                format_offer_sender_label(o),
                sanitize_cli_display(&o.root_name),
                sanitize_cli_display(&o.kind),
                format_bytes_human(o.total_bytes),
            ));
        }
        menu.push_str(&format!("Select transfer [1-{}]: ", pending_offers.len()));
        prompt_io.write_stderr(&menu)?;
        let ans = prompt_io.read_line()?;
        let choice: usize = ans
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid selection {:?}", sanitize_cli_display(ans.trim())))?;
        if choice == 0 || choice > pending_offers.len() {
            bail!("selection out of range");
        }
        pending_offers.into_iter().nth(choice - 1).unwrap()
    } else {
        // Zero pending offers: open zero-config ephemeral foreground `ALPN_SEND` listener!
        let mut listen_stream = receive_listen_via_daemon_ipc(&ipc_sock, filter_gid_hex)
            .await
            .map_err(|err| {
                anyhow::anyhow!("failed opening foreground receive listener: {err}")
            })?;
        prompt_io.write_stderr(&format!(
            "Listening for an incoming direct P2P transfer (saving to {}; Ctrl-C to stop)...\n",
            sanitize_cli_display(&dest_dir.display().to_string())
        ))?;

        let ctrl_c = super::runtime::wait_for_shutdown_signal();
        tokio::pin!(ctrl_c);

        let offer = loop {
            let ev_opt = tokio::select! {
                biased;
                _ = &mut ctrl_c => {
                    drop(listen_stream);
                    bail!("cancelled while waiting for incoming transfer");
                }
                res = listen_stream.next_event() => res?,
            };
            let Some(ev) = ev_opt else {
                bail!("daemon receive listener closed before any transfer arrived");
            };
            if let TransferIpcStreamEvent::OfferReceived { offer } = ev {
                break offer;
            }
        };
        _ephemeral_listen_stream = Some(listen_stream);
        offer
    };

    // Predict collision-free save path for explicit confirmation display.
    let kind = parse_transfer_kind_str(&chosen_offer.kind).unwrap_or(hogman_net::send::TransferKind::File);
    let cap_dest_dir = open_validated_receive_dir(&dest_dir, &ctx.state_dir)?;
    let (predicted_name, collided) =
        predict_collision_free_name(&cap_dest_dir, &chosen_offer.root_name, kind);
    let save_preview = dest_dir.join(&predicted_name);
    let collision_note = if collided {
        if kind == hogman_net::send::TransferKind::Folder {
            " (existing folder kept)"
        } else {
            " (existing file kept)"
        }
    } else {
        ""
    };
    let kind_label = if kind == hogman_net::send::TransferKind::Folder {
        format!("Folder, {} file(s)", chosen_offer.file_count)
    } else {
        "File".to_owned()
    };

    let short_id: String = chosen_offer.transfer_id.chars().take(8).collect();
    let prompt_text = format!(
        "\nIncoming transfer {short_id} (pen: {})\n  From:        {}\n  Item:        {} ({kind_label}, {})\n  Save to:     {}{collision_note}\n  Transport:   Direct P2P UDP (reveals public IP/UDP port; zero bytes relayed)\nAccept and save to this directory? [y/N]: ",
        sanitize_cli_display(&chosen_offer.pen_slug),
        format_offer_sender_label(&chosen_offer),
        sanitize_cli_display(&chosen_offer.root_name),
        format_bytes_human(chosen_offer.total_bytes),
        sanitize_cli_display(&save_preview.display().to_string()),
    );
    prompt_io.write_stderr(&prompt_text)?;
    let ans = prompt_io.read_line()?;
    let accepted = matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !accepted {
        let _ = receive_decline_via_daemon_ipc(
            &ipc_sock,
            chosen_offer.group_id.clone(),
            chosen_offer.transfer_id.clone(),
        )
        .await;
        eprintln!("Transfer declined.");
        return Ok(());
    }

    let mut accept_stream = receive_accept_via_daemon_ipc(
        &ipc_sock,
        chosen_offer.group_id.clone(),
        chosen_offer.transfer_id.clone(),
        dest_dir,
    )
    .await
    .map_err(|err| anyhow::anyhow!("failed accepting transfer: {err}"))?;

    let ctrl_c = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(ctrl_c);
    let mut printed_progress = false;
    loop {
        let ev_opt = tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                if printed_progress {
                    eprintln!();
                }
                drop(accept_stream);
                bail!("receive cancelled");
            }
            res = accept_stream.next_event() => res?,
        };
        let Some(ev) = ev_opt else {
            if printed_progress {
                eprintln!();
            }
            bail!("daemon receive stream closed unexpectedly");
        };
        match ev {
            TransferIpcStreamEvent::Progress {
                files_done,
                file_count,
                bytes_done,
                total_bytes,
                ..
            } => {
                let pct = bytes_done
                    .saturating_mul(100)
                    .checked_div(total_bytes)
                    .map_or(100, |v| v.min(100));
                if io::stderr().is_terminal() {
                    eprint!(
                        "\r  {pct:3}% ({} / {}, {files_done}/{file_count} files)   ",
                        format_bytes_human(bytes_done),
                        format_bytes_human(total_bytes),
                    );
                    let _ = io::stderr().flush();
                    printed_progress = true;
                }
            }
            TransferIpcStreamEvent::Completed {
                files_verified,
                bytes_verified,
                saved_path,
                ..
            } => {
                if printed_progress {
                    eprintln!();
                }
                let path_disp = saved_path
                    .as_ref()
                    .map(|p| sanitize_cli_display(&p.display().to_string()))
                    .unwrap_or_else(|| sanitize_cli_display(&chosen_offer.root_name));
                println!(
                    "Received and verified {files_verified} file(s) ({}) -> {path_disp}",
                    format_bytes_human(bytes_verified),
                );
                return Ok(());
            }
            TransferIpcStreamEvent::Failed { message, .. } => {
                if printed_progress {
                    eprintln!();
                }
                bail!("{message}");
            }
            _ => {}
        }
    }
}

fn format_offer_sender_label(o: &crate::send::PendingOfferSummary) -> String {
    match (&o.sender_handle, &o.sender_device_name) {
        (Some(h), Some(d)) => format!(
            "@{}/{} [{}]",
            sanitize_cli_display(h),
            sanitize_cli_display(d),
            sanitize_cli_display(&o.sender_fingerprint),
        ),
        _ => format!(
            "{} [{}]",
            &o.sender_peer_id[..12.min(o.sender_peer_id.len())],
            sanitize_cli_display(&o.sender_fingerprint),
        ),
    }
}

/// Formats a byte count cleanly for CLI progress and transfer summaries.
pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Help footer exposing the accurate direct-IP privacy note (`#6170` #4 / `#6204` #6).
pub const SEND_LONG_ABOUT: &str = "Send a file or folder directly peer-to-peer to another active device in your pen over QUIC (zero cloud storage, zero relay bulk bandwidth).\n\nPrivacy note: Direct paths reveal each side's public IP and UDP port. `hogman send` requires a direct peer-to-peer UDP path and never falls back to a relay.";

/// Help footer for `hogman receive`.
pub const RECEIVE_LONG_ABOUT: &str = "Receive direct peer-to-peer files or folders from active devices in your pen.\n\nRuns an ephemeral one-time listener when no offers are pending (zero background attack surface by default), or use `hogman receive enable` for always-on desktop receiving.\n\nPrivacy note: Direct paths reveal each side's public IP and UDP port. `hogman receive` requires a direct peer-to-peer UDP path and never falls back to a relay.";

#[allow(dead_code)]
const _ASSERT_PRIVACY_NOTE_USED: &str = SEND_DIRECT_IP_PRIVACY_NOTE;
#[allow(dead_code)]
const _ASSERT_DEFAULT_TIMEOUT_USED: u64 = DEFAULT_OFFER_TIMEOUT_SECS;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::format_daemon_event_plain;
    use crate::daemon::DaemonEvent;
    use crate::send::unix_now_secs;
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    struct MockPromptIo {
        tty: bool,
        answers: Vec<String>,
        stderr: String,
    }

    impl MockPromptIo {
        fn tty_with_answers(answers: impl IntoIterator<Item = &'static str>) -> Self {
            let mut collected: Vec<String> = answers.into_iter().map(ToOwned::to_owned).collect();
            collected.reverse();
            Self {
                tty: true,
                answers: collected,
                stderr: String::new(),
            }
        }

        fn non_tty() -> Self {
            Self {
                tty: false,
                answers: Vec::new(),
                stderr: String::new(),
            }
        }
    }

    impl SendPromptIo for MockPromptIo {
        fn is_tty(&self) -> bool {
            self.tty
        }

        fn write_stderr(&mut self, text: &str) -> anyhow::Result<()> {
            self.stderr.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> anyhow::Result<String> {
            Ok(self.answers.pop().unwrap_or_default())
        }
    }

    #[test]
    fn transfer_daemon_events_are_strictly_host_only_and_format_safely() {
        let events = [
            DaemonEvent::TransferOfferReceived {
                pen: "family".to_owned(),
                group_id: "11".repeat(32),
                transfer_id: "aa".repeat(16),
                sender_peer_id: "bb".repeat(32),
                kind: "file".to_owned(),
                root_name: "report.pdf".to_owned(),
                file_count: 1,
                total_bytes: 4096,
                expires_at_unix: 1_800_000_000,
            },
            DaemonEvent::TransferProgress {
                pen: "family".to_owned(),
                group_id: "11".repeat(32),
                transfer_id: "aa".repeat(16),
                direction: "inbound".to_owned(),
                files_done: 0,
                file_count: 1,
                bytes_done: 2048,
                total_bytes: 4096,
            },
            DaemonEvent::TransferCompleted {
                pen: "family".to_owned(),
                group_id: "11".repeat(32),
                transfer_id: "aa".repeat(16),
                direction: "inbound".to_owned(),
                files_verified: 1,
                bytes_verified: 4096,
            },
            DaemonEvent::TransferFailed {
                pen: "family".to_owned(),
                group_id: "11".repeat(32),
                transfer_id: "aa".repeat(16),
                direction: "outbound".to_owned(),
                reason: "direct_loss".to_owned(),
            },
            DaemonEvent::TransferDeclined {
                pen: "family".to_owned(),
                group_id: "11".repeat(32),
                transfer_id: "aa".repeat(16),
                direction: "inbound".to_owned(),
                reason: "user_declined".to_owned(),
            },
        ];

        for ev in &events {
            assert!(
                !ev.is_api_visible(),
                "event {} MUST have is_api_visible() == false (#5608)",
                ev.event_type()
            );
            let formatted = format_daemon_event_plain(ev);
            assert!(formatted.contains(ev.event_type()));
        }
    }

    #[test]
    fn resolve_send_target_peer_excludes_self_handles_bare_handle_and_tty_disambiguation() {
        let owner_signer = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_signer.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();

        let specs = [
            ("alice", "laptop", false),
            ("alice", "desktop", false),
            ("bob", "phone", false),
            ("bob", "mac", false),
        ];

        let first_sk = Ed25519SecretKey::generate().unwrap();
        let first_kem = HybridKemKeyPair::generate().unwrap();
        let first_ek = first_kem.public_key().unwrap();
        let mut keys = vec![first_sk.public_key()];
        let mut dir = DirectorySnapshot::default();
        dir.members.insert(
            first_sk.public_key(),
            MemberProfile {
                handle: specs[0].0.to_owned(),
                device_name: specs[0].1.to_owned(),
                member_id: None,
            },
        );

        let now = unix_now_secs();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_signer.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_signer.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: first_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: first_ek.clone(),
                initial_device_pop: sign_device_pop(&first_sk, &gid, &first_ek).unwrap(),
                initial_device_is_host: specs[0].2,
                initial_device_wrap: wrap_gmk(&gmk, &first_ek, &gid, 1, 1, &first_sk.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &gid,
                    1,
                    1,
                    1,
                    &owner_signer.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_signer)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for &(handle, dev_name, is_host) in &specs[1..] {
            let sk = Ed25519SecretKey::generate().unwrap();
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_signer.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(&sk, &gid, &ek).unwrap(),
                    is_host,
                    device_wrap: wrap_gmk(&gmk, &ek, &gid, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&owner_signer)
            .unwrap();
            state.apply_entry(add, None).unwrap();
            keys.push(sk.public_key());
            dir.members.insert(
                sk.public_key(),
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: dev_name.to_owned(),
                    member_id: None,
                },
            );
        }

        let [alice_laptop, alice_desktop, bob_phone, bob_mac] = [keys[0], keys[1], keys[2], keys[3]];

        // 1. Bare `@alice` from `alice_laptop` excludes self and resolves directly to `alice_desktop`!
        let mut non_tty = MockPromptIo::non_tty();
        let resolved =
            resolve_send_target_peer(&state, Some(&dir), "@alice", &alice_laptop, &mut non_tty)
                .expect("bare @alice from laptop must resolve unambiguously to desktop");
        assert_eq!(resolved.peer_id, alice_desktop);

        // 2. Self-target by 64-hex or `@alice/laptop` fails closed with clear message.
        assert!(
            resolve_send_target_peer(
                &state,
                Some(&dir),
                &alice_laptop.to_hex(),
                &alice_laptop,
                &mut non_tty
            )
            .unwrap_err()
            .to_string()
            .contains("this device itself")
        );
        assert!(
            resolve_send_target_peer(
                &state,
                Some(&dir),
                "@alice/laptop",
                &alice_laptop,
                &mut non_tty
            )
            .unwrap_err()
            .to_string()
            .contains("this device itself")
        );

        // 3. Ambiguous `@bob` in non-TTY fails closed listing every candidate `@handle/<device> [XXXX-XXXX] peer_id=<64-hex>`.
        let ambig_err =
            resolve_send_target_peer(&state, Some(&dir), "@bob", &alice_laptop, &mut non_tty)
                .unwrap_err()
                .to_string();
        assert!(
            ambig_err.contains("@bob/mac"),
            "missing @bob/mac:\n{ambig_err}"
        );
        assert!(
            ambig_err.contains("@bob/phone"),
            "missing @bob/phone:\n{ambig_err}"
        );
        assert!(ambig_err.contains(&bob_mac.to_hex()));
        assert!(ambig_err.contains(&bob_phone.to_hex()));

        // 4. Ambiguous `@bob` in interactive TTY picks choice 2 (`phone` after `mac` alphabetical sort).
        let mut tty = MockPromptIo::tty_with_answers(["2"]);
        let picked = resolve_send_target_peer(&state, Some(&dir), "@bob", &alice_laptop, &mut tty)
            .expect("TTY picker must pick choice 2");
        assert_eq!(picked.peer_id, bob_phone);
    }

    #[test]
    fn hgo1_owner_vault_guard_on_receive_enable_warns_and_requires_confirmation() {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random bytes");
        let root = std::env::temp_dir().join(format!("hm-send-vault-guard-{}", hex::encode(rnd)));
        let gid = GroupId([0x99u8; 32]);
        let keys_dir = root.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();

        // Without owner vault or owner key file -> passes immediately with zero prompt.
        let mut non_tty = MockPromptIo::non_tty();
        assert!(
            confirm_owner_vault_receive_enable_with_io(&root, &gid, "family", false, &mut non_tty)
                .unwrap()
        );

        // Create an HGO1 owner-vault file -> non-TTY MUST fail closed!
        std::fs::write(
            keys_dir.join(format!("owner-vault-{}.key", gid.to_hex())),
            b"HGO1dummy",
        )
        .unwrap();
        let err =
            confirm_owner_vault_receive_enable_with_io(&root, &gid, "family", false, &mut non_tty)
                .expect_err("owner-vault machine must fail closed on non-TTY receive enable");
        assert!(err.to_string().contains("owner-vault"));

        // Interactive TTY answering "n" -> returns false (aborts safely) and displays HGO1 warning!
        let mut tty_no = MockPromptIo::tty_with_answers(["n"]);
        assert!(
            !confirm_owner_vault_receive_enable_with_io(&root, &gid, "family", true, &mut tty_no)
                .unwrap()
        );
        assert!(tty_no.stderr.contains("HGO1 owner vault"));

        // Interactive TTY answering "y" -> returns true!
        let mut tty_yes = MockPromptIo::tty_with_answers(["y"]);
        assert!(
            confirm_owner_vault_receive_enable_with_io(&root, &gid, "family", true, &mut tty_yes)
                .unwrap()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
