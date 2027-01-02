//! Thin CLI wrapper for direct-only P2P file/folder transfer (`hogman send` / `hogman receive`)
//! backed by the isolated [`hogman_send`] leaf crate.
//!
//! Security boundary:
//! - `#![forbid(unsafe_code)]`
//! - Zero owner key custody, zero inbound QUIC ALPNs on receivers (sender-listens pull-only).
//! - `hogman receive` is strictly interactive TTY (ZERO `--yes` auto-accept flag).

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::bail;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use hogman_desktop_platform::app_msg::{AppMsgStreamItem, subscribe_app_messages_via_ipc};
use hogman_desktop_platform::ipc_transport::default_ipc_socket_path;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519PublicKey, format_device_name_for_render,
    normalize_member_handle, sanitize_device_name_for_render,
};
use hogman_send::{
    DEFAULT_OFFER_TIMEOUT_SECS, MAX_OFFER_TIMEOUT_SECS, MIN_OFFER_TIMEOUT_SECS, PendingOfferRecord,
    PendingOfferSummary, ReceiverAcceptParams, ResumablePartialSummary, SEND_DIRECT_IP_PRIVACY_NOTE,
    SEND_SIGNALING_APP, SenderSessionParams, TransferKind, TransferProgressEvent,
    clean_resumable_partials, decline_and_wipe_offer, format_bytes_human, list_resumable_partials,
    load_and_prune_pending_offers, open_validated_receive_dir, peer_short_fingerprint,
    predict_collision_free_name, prepare_send_source, resolve_default_receive_dir,
    resolve_default_receive_dir_path, run_receiver_accept, run_sender_session,
    sweep_expired_partials_in_dir, unix_now_secs,
};

use crate::ops::device_name_matches_query;
use crate::state::{ClientStore, PenLifecycleStatus};

use super::CliContext;
use super::args::{ReceiveArgs, ReceiveCommand, SendArgs};
use super::terminal::sanitize_cli_display;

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
/// - Accepts `64-hex` `Ed25519PublicKey`, `@handle/device` (or `handle/device`), OR bare `@handle`.
/// - Excludes `local_device_pubkey` automatically while rejecting explicit self-targeting.
/// - Does NOT require `is_host`.
/// - Enforces `!revoked`, active membership, and `key_alg >= min_sig_alg`.
/// - Prompts an interactive numbered TTY picker on multi-device ambiguity, or fails closed in
///   non-TTY mode listing every candidate `@handle/<device> [XXXX-XXXX] peer_id=<64-hex>`.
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
            "no decrypted pen directory available to resolve '{}'; run `hogman status --sync` or pass a 64-hex peer_id",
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
    let abs_path = if args.path.is_absolute() {
        args.path.clone()
    } else {
        std::env::current_dir()?.join(&args.path)
    };

    // 1. Strict local preflight before opening listener or signaling.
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
                "no verified local authority log found for pen '{}'; run `hogman status --sync`",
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
    let ipc_path = default_ipc_socket_path(&ctx.state_dir);

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferProgressEvent>();
    let json_mode = ctx.json;
    let peer_short = peer.short_label();
    let peer_full = peer.display_with_fingerprint();

    let progress_task = tokio::spawn(async move {
        let mut printed_progress_line = false;
        while let Some(ev) = progress_rx.recv().await {
            if json_mode {
                if let Ok(line) = serde_json::to_string(&ev) {
                    println!("{line}");
                    let _ = io::stdout().flush();
                }
                continue;
            }
            match ev {
                TransferProgressEvent::OfferSent {
                    transfer_id,
                    root_name,
                    kind,
                    file_count,
                    total_bytes,
                    ..
                } => {
                    let short_id: String = transfer_id.chars().take(8).collect();
                    eprintln!(
                        "Sending '{}' ({kind}, {file_count} file(s), {}) to {peer_full} [id={short_id}]",
                        sanitize_cli_display(&root_name),
                        format_bytes_human(total_bytes),
                    );
                    eprintln!(
                        "Waiting for {peer_short} to accept (timeout {timeout_secs}s)...\nThey can run `hogman inbox receive` to accept.",
                    );
                }
                TransferProgressEvent::OfferAccepted { .. } => {
                    eprintln!(
                        "Accepted by {peer_short}. Transferring directly over P2P UDP..."
                    );
                }
                TransferProgressEvent::Progress {
                    files_done,
                    file_count,
                    bytes_done,
                    total_bytes,
                    ..
                } => {
                    if io::stderr().is_terminal() {
                        let pct = bytes_done
                            .saturating_mul(100)
                            .checked_div(total_bytes)
                            .map_or(100, |v| v.min(100));
                        eprint!(
                            "\r  {pct:3}% ({} / {}, {files_done}/{file_count} files)   ",
                            format_bytes_human(bytes_done),
                            format_bytes_human(total_bytes),
                        );
                        let _ = io::stderr().flush();
                        printed_progress_line = true;
                    }
                }
                TransferProgressEvent::Completed { .. }
                | TransferProgressEvent::Declined { .. }
                | TransferProgressEvent::Failed { .. } => {
                    if printed_progress_line {
                        eprintln!();
                        printed_progress_line = false;
                    }
                }
            }
        }
        if printed_progress_line && !json_mode {
            eprintln!();
        }
    });

    let cancel = CancellationToken::new();
    let session_cancel = cancel.clone();
    let params = SenderSessionParams {
        state_dir: ctx.state_dir.clone(),
        ipc_path,
        group_id: rec.group_id,
        recipient_peer_id: peer.peer_id,
        target_label: peer.short_label(),
        prepared,
        timeout_secs,
    };

    let mut session_task =
        tokio::spawn(async move { run_sender_session(params, Some(progress_tx), session_cancel).await });

    let ctrl_c = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(ctrl_c);

    let outcome = tokio::select! {
        biased;
        _ = &mut ctrl_c => {
            cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut session_task).await;
            let _ = progress_task.await;
            bail!("transfer cancelled");
        }
        res = &mut session_task => {
            let _ = progress_task.await;
            res.map_err(|err| anyhow::anyhow!("sender task panicked: {err}"))??
        }
    };

    if !ctx.json {
        println!(
            "Sent and verified {} file(s) ({}) to {}.",
            outcome.files_verified,
            format_bytes_human(outcome.bytes_verified),
            peer.display_with_fingerprint(),
        );
    }
    Ok(())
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
        Some(ReceiveCommand::List { pen, dir }) => run_receive_list(ctx, pen, dir),
        Some(ReceiveCommand::Decline { transfer_id, pen }) => {
            run_receive_decline(ctx, pen, transfer_id).await
        }
        Some(ReceiveCommand::Clean { pen, dir }) => run_receive_clean(ctx, pen, dir),
        None => run_receive_interactive(ctx, args.transfer_id, args.pen, args.dir, prompt_io).await,
    }
}

fn run_receive_list(
    ctx: &CliContext,
    pen: Option<String>,
    dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let filter_gid = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id)
    } else {
        None
    };

    let scan_dir = match dir {
        Some(d) => Some(if d.is_absolute() {
            d
        } else {
            std::env::current_dir()?.join(d)
        }),
        None => resolve_default_receive_dir_path()
            .ok()
            .filter(|p| p.is_dir()),
    };

    let now = unix_now_secs();
    let offer_records =
        load_and_prune_pending_offers(&ctx.state_dir, filter_gid.as_ref(), now)?;
    let offers: Vec<PendingOfferSummary> = offer_records
        .iter()
        .map(|rec| rec.to_summary(now))
        .collect();
    let filter_gid_hex = filter_gid.map(|g| g.to_hex());
    let partials = list_resumable_partials(
        &ctx.state_dir,
        filter_gid_hex.as_deref(),
        scan_dir.as_deref(),
        now,
    );

    if ctx.json {
        #[derive(Serialize)]
        struct ReceiveListOut {
            offers: Vec<PendingOfferSummary>,
            partials: Vec<ResumablePartialSummary>,
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&ReceiveListOut { offers, partials })?
        );
        return Ok(());
    }

    if offers.is_empty() {
        println!("No pending incoming transfer offers.");
    } else {
        println!("Pending incoming offers ({}):", offers.len());
        for o in &offers {
            let short_id: String = o.transfer_id.chars().take(8).collect();
            let from = format_offer_summary_sender_label(o);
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
    let filter_gid = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id)
    } else {
        None
    };

    let offers =
        load_and_prune_pending_offers(&ctx.state_dir, filter_gid.as_ref(), unix_now_secs())?;
    let chosen = match_offer_by_prefix(offers, &transfer_id)?;
    let tid_hex = chosen.transfer_id_hex();
    let pen_slug = chosen.pen_slug.clone();
    let ipc_path = default_ipc_socket_path(&ctx.state_dir);

    decline_and_wipe_offer(&ctx.state_dir, &ipc_path, &chosen, "user_declined").await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "status": "declined",
                "transfer_id": tid_hex,
                "pen": pen_slug,
            }))?
        );
    } else {
        println!("Declined transfer {}.", &tid_hex[..8.min(tid_hex.len())]);
    }
    Ok(())
}

fn run_receive_clean(
    ctx: &CliContext,
    pen: Option<String>,
    dir: Option<PathBuf>,
) -> anyhow::Result<()> {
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

    let cleaned = clean_resumable_partials(
        &ctx.state_dir,
        gid_hex.as_deref(),
        resolved_dir.as_deref(),
    )?;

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
    // Strict interactive TTY gate: ZERO silent auto-writes, ZERO `--yes` flag!
    if !prompt_io.is_tty() {
        bail!(
            "`hogman inbox receive` requires an interactive TTY to confirm incoming transfers before writing to disk"
        );
    }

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

    let filter_gid = if let Some(ref slug) = pen {
        let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
        Some(crate::ops::resolve_pen(&store, slug)?.group_id)
    } else {
        None
    };

    let ipc_path = default_ipc_socket_path(&ctx.state_dir);
    let mut pending_offers =
        load_and_prune_pending_offers(&ctx.state_dir, filter_gid.as_ref(), unix_now_secs())?;

    let chosen_offer: PendingOfferRecord = if let Some(ref raw_tid) = transfer_id_arg {
        match_offer_by_prefix(pending_offers, raw_tid)?
    } else if pending_offers.len() == 1 {
        pending_offers.remove(0)
    } else if pending_offers.len() > 1 {
        let mut menu = format!("Pending incoming transfers ({}):\n", pending_offers.len());
        for (i, o) in pending_offers.iter().enumerate() {
            let tid_hex = o.transfer_id_hex();
            let short_id: String = tid_hex.chars().take(8).collect();
            menu.push_str(&format!(
                "  [{}] {short_id}  from {}  {} ({}, {})\n",
                i + 1,
                format_offer_record_sender_label(o),
                sanitize_cli_display(&o.offer.root_name),
                o.offer.kind.as_str(),
                format_bytes_human(o.offer.total_bytes),
            ));
        }
        menu.push_str(&format!("Select transfer [1-{}]: ", pending_offers.len()));
        prompt_io.write_stderr(&menu)?;
        let ans = prompt_io.read_line()?;
        let choice: usize = ans.trim().parse().map_err(|_| {
            anyhow::anyhow!("invalid selection {:?}", sanitize_cli_display(ans.trim()))
        })?;
        if choice == 0 || choice > pending_offers.len() {
            bail!("selection out of range");
        }
        pending_offers.remove(choice - 1)
    } else {
        // Zero pending offers: subscribe to live `hogman.send` app messages (ZERO inbound QUIC
        // ALPNs opened on receiver!) and wait until an offer arrives.
        let mut app_events = subscribe_app_messages_via_ipc(
            &ipc_path,
            filter_gid.map(|g| g.to_hex()),
            Some(SEND_SIGNALING_APP.to_owned()),
        )
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "failed subscribing to incoming transfer offers via hogman daemon (is `hogman daemon` running?): {err}"
            )
        })?;

        // Re-check once after subscribing so offers arriving during subscribe are never missed.
        let post_sub =
            load_and_prune_pending_offers(&ctx.state_dir, filter_gid.as_ref(), unix_now_secs())?;
        if let Some(first) = post_sub.into_iter().next() {
            first
        } else {
            prompt_io.write_stderr(&format!(
                "Waiting for an incoming direct P2P transfer (saving to {}; Ctrl-C to stop)...\n",
                sanitize_cli_display(&dest_dir.display().to_string())
            ))?;
            let ctrl_c = super::runtime::wait_for_shutdown_signal();
            tokio::pin!(ctrl_c);
            loop {
                let item = tokio::select! {
                    biased;
                    _ = &mut ctrl_c => bail!("cancelled while waiting for incoming transfer"),
                    res = app_events.next_item() => res?,
                };
                match item {
                    Some(AppMsgStreamItem::AppMessage(_)) => {
                        let next_offers = load_and_prune_pending_offers(
                            &ctx.state_dir,
                            filter_gid.as_ref(),
                            unix_now_secs(),
                        )?;
                        if let Some(first) = next_offers.into_iter().next() {
                            break first;
                        }
                    }
                    Some(
                        AppMsgStreamItem::MemberRevoked { .. }
                        | AppMsgStreamItem::PenRevoked { .. },
                    ) => {}
                    None => bail!("daemon event stream closed before any transfer arrived"),
                }
            }
        }
    };

    let kind = chosen_offer.offer.kind;
    let cap_dest_dir = open_validated_receive_dir(&dest_dir, &ctx.state_dir)?;
    let (predicted_name, collided) =
        predict_collision_free_name(&cap_dest_dir, &chosen_offer.offer.root_name, kind);
    let save_preview = dest_dir.join(&predicted_name);
    let collision_note = if collided {
        if kind == TransferKind::Folder {
            " (existing folder kept)"
        } else {
            " (existing file kept)"
        }
    } else {
        ""
    };
    let kind_label = if kind == TransferKind::Folder {
        format!("Folder, {} file(s)", chosen_offer.offer.file_count)
    } else {
        "File".to_owned()
    };

    let tid_hex = chosen_offer.transfer_id_hex();
    let short_id: String = tid_hex.chars().take(8).collect();
    let sender_label = format_offer_record_sender_label(&chosen_offer);
    let prompt_text = format!(
        "\nIncoming transfer {short_id} (pen: {})\n  From:        {sender_label}\n  Item:        {} ({kind_label}, {})\n  Save to:     {}{collision_note}\n  Transport:   Direct P2P UDP (reveals public IP/UDP port; zero bytes relayed)\nAccept and save to this directory? [y/N]: ",
        sanitize_cli_display(&chosen_offer.pen_slug),
        sanitize_cli_display(&chosen_offer.offer.root_name),
        format_bytes_human(chosen_offer.offer.total_bytes),
        sanitize_cli_display(&save_preview.display().to_string()),
    );
    prompt_io.write_stderr(&prompt_text)?;
    let ans = prompt_io.read_line()?;
    if !matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        let _ = decline_and_wipe_offer(&ctx.state_dir, &ipc_path, &chosen_offer, "user_declined")
            .await;
        eprintln!("Transfer declined.");
        return Ok(());
    }

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<TransferProgressEvent>();
    let progress_task = tokio::spawn(async move {
        let mut printed_progress = false;
        while let Some(ev) = progress_rx.recv().await {
            if let TransferProgressEvent::Progress {
                files_done,
                file_count,
                bytes_done,
                total_bytes,
                ..
            } = ev
                && io::stderr().is_terminal()
            {
                let pct = bytes_done
                    .saturating_mul(100)
                    .checked_div(total_bytes)
                    .map_or(100, |v| v.min(100));
                eprint!(
                    "\r  {pct:3}% ({} / {}, {files_done}/{file_count} files)   ",
                    format_bytes_human(bytes_done),
                    format_bytes_human(total_bytes),
                );
                let _ = io::stderr().flush();
                printed_progress = true;
            }
        }
        if printed_progress {
            eprintln!();
        }
    });

    let cancel = CancellationToken::new();
    let recv_cancel = cancel.clone();
    let params = ReceiverAcceptParams {
        state_dir: ctx.state_dir.clone(),
        ipc_path,
        offer_record: chosen_offer,
        dest_dir,
        sender_label,
    };
    let mut recv_task =
        tokio::spawn(async move { run_receiver_accept(params, Some(progress_tx), recv_cancel).await });

    let ctrl_c = super::runtime::wait_for_shutdown_signal();
    tokio::pin!(ctrl_c);

    let outcome = tokio::select! {
        biased;
        _ = &mut ctrl_c => {
            cancel.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut recv_task).await;
            let _ = progress_task.await;
            bail!("receive cancelled");
        }
        res = &mut recv_task => {
            let _ = progress_task.await;
            res.map_err(|err| anyhow::anyhow!("receiver task panicked: {err}"))??
        }
    };

    println!(
        "Received and verified {} file(s) ({}) -> {}",
        outcome.files_verified,
        format_bytes_human(outcome.bytes_verified),
        sanitize_cli_display(&outcome.saved_path.display().to_string()),
    );
    Ok(())
}

fn match_offer_by_prefix(
    offers: Vec<PendingOfferRecord>,
    raw_tid: &str,
) -> anyhow::Result<PendingOfferRecord> {
    let needle = raw_tid.trim().to_ascii_lowercase();
    if needle.is_empty() {
        bail!("transfer ID must not be empty");
    }
    let mut matches: Vec<PendingOfferRecord> = offers
        .into_iter()
        .filter(|o| o.transfer_id_hex().starts_with(&needle))
        .collect();
    match matches.len() {
        0 => bail!(
            "no pending incoming transfer matching '{}'",
            sanitize_cli_display(raw_tid)
        ),
        1 => Ok(matches.remove(0)),
        n => bail!(
            "transfer ID prefix '{}' is ambiguous ({n} matching offers); pass more characters",
            sanitize_cli_display(raw_tid)
        ),
    }
}

fn format_offer_summary_sender_label(o: &PendingOfferSummary) -> String {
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

fn format_offer_record_sender_label(o: &PendingOfferRecord) -> String {
    match (&o.sender_handle, &o.sender_device_name) {
        (Some(h), Some(d)) => format!(
            "@{}/{} [{}]",
            sanitize_cli_display(h),
            sanitize_cli_display(d),
            sanitize_cli_display(&o.sender_fingerprint),
        ),
        _ => format!(
            "{} [{}]",
            &o.sender_peer_id.to_hex()[..12],
            sanitize_cli_display(&o.sender_fingerprint),
        ),
    }
}

/// Help footer exposing the accurate direct-IP privacy note (`#6170` #4 / `#6204` #6).
pub const SEND_LONG_ABOUT: &str = "Send a file or folder directly peer-to-peer to another active device in your pen over QUIC (zero cloud storage, zero relay bulk bandwidth).\n\nPrivacy note: Direct paths reveal each side's public IP and UDP port. `hogman send` requires a direct peer-to-peer UDP path and never falls back to a relay.";

/// Help footer for `hogman receive`.
pub const RECEIVE_LONG_ABOUT: &str = "Receive direct peer-to-peer files or folders from active devices in your pen.\n\nUses a pull-only model: your device keeps zero open inbound listeners and dials the sender's one-time direct stream only after you confirm.\n\nPrivacy note: Direct paths reveal each side's public IP and UDP port. `hogman inbox receive` requires a direct peer-to-peer UDP path and never falls back to a relay.";

#[allow(dead_code)]
const _ASSERT_PRIVACY_NOTE_USED: &str = SEND_DIRECT_IP_PRIVACY_NOTE;
#[allow(dead_code)]
const _ASSERT_DEFAULT_TIMEOUT_USED: u64 = DEFAULT_OFFER_TIMEOUT_SECS;

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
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
}
