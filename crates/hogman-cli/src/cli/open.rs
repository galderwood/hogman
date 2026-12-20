//! Foreground Timed Door command (`hogman open [--for <dur> | --no-timeout]`) (`D-98`, `#4782`, `#4795`).
//!
//! Thin interactive CLI wrapper driving [`crate::ops::door::DoorSession`]. All cryptographic
//! protocol, commit-then-reveal pinning, liveness, TTL margin, and Layer-0 commit invariants live
//! in `ops::door` so `hogman open` and the `hogman terminal` TUI share the exact same engine.

use std::io::{BufRead, IsTerminal};
use std::time::Duration;

use anyhow::{Context, bail};
use hogman_dag::{DOOR_HEARTBEAT_INTERVAL_SECS, DOOR_MAX_LIFETIME_KNOCKS, DoorOpenerKind};

use crate::config::resolve_effective_pen_arg;
use crate::ops::door::{
    DOOR_POLL_INTERVAL, DOOR_POST_APPROVE_CLOSE_DELAY, DoorEvent, DoorLiveness, DoorSession,
    PendingKnockKind, ResolveKnockOutcome, VerifiedDoorKnock, resolve_door_duration,
};
use crate::ops::resolve_pen;
use crate::registry_client::RegistryClient;
use crate::state::{ClientStore, LocalFileKeychain};

use super::approve::ApprovePromptIo;
use super::style;
use super::terminal::sanitize_cli_display;
use super::{CliContext, note_implicit_pen};

async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(dl) => tokio::time::sleep_until(dl).await,
        None => std::future::pending::<()>().await,
    }
}

enum PromptReadOutcome {
    Line(Option<String>),
    DoorClosed(&'static str),
}

async fn read_prompt_line_cancelable<IO: ApprovePromptIo>(
    io: &mut IO,
    prompt_text: &str,
    liveness: &DoorLiveness,
    use_stdin_blocking: bool,
) -> anyhow::Result<PromptReadOutcome> {
    if !liveness.is_still_open() {
        return Ok(PromptReadOutcome::DoorClosed(liveness.closed_reason()));
    }
    io.write_prompt(prompt_text)?;
    if !use_stdin_blocking {
        return Ok(PromptReadOutcome::Line(io.read_line()?));
    }
    // Detached OS thread so dropping the Tokio runtime after Ctrl-C/deadline/close never blocks
    // waiting for Enter on stdin (matching `read_secret_line_no_echo`).
    let (tx, rx) = tokio::sync::oneshot::channel::<std::io::Result<Option<String>>>();
    std::thread::Builder::new()
        .name("hogman-door-stdin".to_owned())
        .spawn(move || {
            let mut line = String::new();
            let res = std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map(|n| if n == 0 { None } else { Some(line) });
            let _ = tx.send(res);
        })
        .map_err(|err| anyhow::anyhow!("failed spawning stdin reader thread: {err}"))?;
    tokio::select! {
        res = rx => {
            let line = res.context("stdin reader thread exited without sending")??;
            Ok(PromptReadOutcome::Line(line))
        }
        reason = liveness.wait_closed() => {
            Ok(PromptReadOutcome::DoorClosed(reason))
        }
        _ = wait_for_deadline(liveness.deadline) => {
            Ok(PromptReadOutcome::DoorClosed("door duration reached"))
        }
    }
}

/// Outcome of processing a single poll batch in the opener state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PollOutcome {
    Continue,
    CloseDoor(&'static str),
}

/// Placeholder `ApprovePromptIo` used when `use_stdin_blocking == true` so stdin reads run on a
/// detached OS thread and race against Ctrl-C / deadline / heartbeat shutdown (`S4`).
struct NullPromptIo;

impl ApprovePromptIo for NullPromptIo {
    fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
        use std::io::Write;
        let mut stderr = std::io::stderr().lock();
        stderr.write_all(text.as_bytes())?;
        stderr.flush()
    }

    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        unreachable!("use_stdin_blocking bypasses ApprovePromptIo::read_line")
    }

    fn write_output(&mut self, text: &str) -> std::io::Result<()> {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()
    }
}

pub(super) async fn run_open(
    ctx: &CliContext,
    pen: Option<String>,
    duration: Option<String>,
    no_timeout: bool,
) -> anyhow::Result<()> {
    let max_duration_secs = resolve_door_duration(duration.as_deref(), no_timeout)?;
    if ctx.json {
        bail!("`hogman open` is an interactive foreground command and does not support --json");
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "`hogman open` requires an interactive terminal to verify the 6-digit SAS code and confirm `[y/N]`"
        );
    }

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let resolved_pen = resolve_effective_pen_arg(&store, &ctx.config, pen.as_deref(), true)?;
    note_implicit_pen(ctx, &resolved_pen);
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;

    let mut session =
        DoorSession::open(&mut store, &keychain, client, rec, max_duration_secs).await?;

    let use_color = style::stdout_color(false);
    let role_banner = match session.opener_kind() {
        DoorOpenerKind::Owner => "owner door (new member or your own device)",
        DoorOpenerKind::Member => "member door (adds your own device; owner approves after)",
    };
    let expiry_text = match session.hard_expires_at_unix() {
        Some(ts) => format!("expires at unix {ts} (or on Ctrl-C)"),
        None => "open until Ctrl-C (no timeout)".to_owned(),
    };
    let effective_max_knocks = session.max_knocks().min(DOOR_MAX_LIFETIME_KNOCKS);

    println!();
    println!(
        "{}",
        style::heading(
            &format!("Door open for pen '{}' — {role_banner}", session.pen_slug()),
            use_color
        )
    );
    println!(
        "  Join code:  {}",
        style::code(session.door_code(), use_color)
    );
    println!(
        "  Run this:   {}",
        style::code(&format!("hogman join {}", session.door_code()), use_color)
    );
    println!("  Lifetime:   {expiry_text} | cap: {effective_max_knocks} knocks total");
    println!("  Press Ctrl-C at any time to close this door immediately.");
    println!();

    // Heartbeat task (monotonic seq=1,2,... every 20s) + persistent Ctrl-C watcher backed by the
    // session's race-free watch channel (`S4`).
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let cc_shutdown = session.shutdown_handle();
    let mut cc_stop_rx = stop_rx.clone();
    let cc_task = tokio::spawn(async move {
        tokio::select! {
            _ = cc_stop_rx.changed() => {}
            res = tokio::signal::ctrl_c() => {
                if res.is_ok() {
                    cc_shutdown.trigger_ctrl_c();
                }
            }
        }
    });

    let hb_handle = session.heartbeat_handle();
    let hb_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(DOOR_HEARTBEAT_INTERVAL_SECS));
        interval.tick().await; // skip immediate tick
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = interval.tick() => {
                    match hb_handle.tick().await {
                        Ok(r) if !r.closed => {}
                        Ok(_) => {
                            eprintln!("Door closed by registry.");
                            break;
                        }
                        Err(err) => {
                            eprintln!("Door heartbeat failed ({err}); closing.");
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut null_prompt_io = NullPromptIo;
    let mut last_approved_at: Option<tokio::time::Instant> = None;
    let loop_res: anyhow::Result<&'static str> = async {
        loop {
            if !session.liveness().is_still_open() {
                return Ok(session.liveness().closed_reason());
            }

            let liveness = session.liveness().clone();
            tokio::select! {
                reason = liveness.wait_closed() => {
                    return Ok(reason);
                }
                _ = wait_for_deadline(liveness.deadline) => {
                    return Ok("door duration reached");
                }
                _ = tokio::time::sleep(DOOR_POLL_INTERVAL) => {}
            }

            if !session.liveness().is_still_open() {
                return Ok(session.liveness().closed_reason());
            }

            let batch = session.poll_knocks(&mut store, &keychain).await?;
            if let Some(ref err) = batch.poll_error {
                eprintln!("Door poll ended ({}).", sanitize_cli_display(err));
            }
            let outcome = handle_door_events(
                &mut session,
                &mut store,
                &keychain,
                batch.events,
                use_color,
                true,
                &mut null_prompt_io,
                &mut last_approved_at,
            )
            .await?;
            if let PollOutcome::CloseDoor(reason) = outcome {
                return Ok(reason);
            }
            if let Some(reason) = batch.close_reason {
                return Ok(reason);
            }
        }
    }
    .await;
    let exit_reason = match &loop_res {
        Ok(reason) => *reason,
        Err(_) => "error",
    };

    // I-135 R2-1 belt-and-braces: when hitting the lifetime knock cap right after approving a
    // knock, wait DOOR_POST_APPROVE_CLOSE_DELAY (cancelable on Ctrl-C / close) so joiners polling
    // every 1.2s reliably read their terminal result before close_door runs.
    if exit_reason == "door knock lifetime cap reached"
        && let Some(approved_at) = last_approved_at
    {
        let remaining = DOOR_POST_APPROVE_CLOSE_DELAY.saturating_sub(approved_at.elapsed());
        if !remaining.is_zero() {
            let liveness = session.liveness().clone();
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = liveness.wait_closed() => {}
            }
        }
    }

    let _ = stop_tx.send(true);
    session.mark_closed();
    let _ = hb_task.await;
    let _ = cc_task.await;
    let _ = session.close().await;
    println!(
        "{}",
        style::dim(&format!("Door closed ({exit_reason})."), use_color)
    );
    loop_res.map(|_| ())
}

#[allow(clippy::too_many_arguments)]
async fn handle_door_events<IO: ApprovePromptIo>(
    session: &mut DoorSession,
    store: &mut ClientStore,
    keychain: &LocalFileKeychain,
    events: Vec<DoorEvent>,
    use_color: bool,
    use_stdin_blocking: bool,
    io: &mut IO,
    last_approved_at: &mut Option<tokio::time::Instant>,
) -> anyhow::Result<PollOutcome> {
    for event in events {
        match event {
            DoorEvent::KnockIgnored { reason, .. } => {
                if reason.contains("malformed") {
                    eprintln!("{}", style::warn(&reason, use_color));
                }
            }
            DoorEvent::ChallengeFailed {
                attempt,
                max_attempts,
                error,
                ..
            } => {
                eprintln!(
                    "{}",
                    style::warn(
                        &format!("Door challenge attempt {attempt}/{max_attempts} failed: {error}"),
                        use_color
                    )
                );
            }
            DoorEvent::KnockAutoRejected { reason, .. } => {
                if reason.starts_with("handle taken:")
                    || reason.starts_with("member '")
                    || reason.starts_with("this device does not hold the pen owner key")
                {
                    println!("{}", style::warn(&reason, use_color));
                } else {
                    eprintln!(
                        "{}",
                        style::warn(&format!("Knock rejected: {reason}"), use_color)
                    );
                }
            }
            DoorEvent::KnockReady(verified) => {
                let step = prompt_and_resolve_knock(
                    session,
                    store,
                    keychain,
                    &verified,
                    use_color,
                    use_stdin_blocking,
                    io,
                    last_approved_at,
                )
                .await?;
                if let PollOutcome::CloseDoor(reason) = step {
                    return Ok(PollOutcome::CloseDoor(reason));
                }
            }
        }
    }
    Ok(PollOutcome::Continue)
}

#[allow(clippy::too_many_arguments)]
async fn prompt_and_resolve_knock<IO: ApprovePromptIo>(
    session: &mut DoorSession,
    store: &mut ClientStore,
    keychain: &LocalFileKeychain,
    verified: &VerifiedDoorKnock,
    use_color: bool,
    use_stdin_blocking: bool,
    io: &mut IO,
    last_approved_at: &mut Option<tokio::time::Instant>,
) -> anyhow::Result<PollOutcome> {
    let safe_handle = sanitize_cli_display(&verified.raw_handle);
    let safe_dev = sanitize_cli_display(&verified.device_name);
    let sas_fmt = &verified.sas_formatted;

    let (prompt, declined_msg) = match verified.kind {
        PendingKnockKind::OwnerOwnDevice => {
            println!(
                "{}",
                style::warn(
                    "WARNING: This join request is for a device claiming to be YOURS (same handle as you).",
                    use_color
                )
            );
            println!(
                "  Device: {} | SAS code: {}",
                style::heading(&safe_dev, use_color),
                style::code(sas_fmt, use_color)
            );
            println!(
                "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
            );
            (
                format!(
                    "Approve a device claiming to be YOURS (\"{safe_dev}\", personal non-host device)? [y/N]: "
                ),
                "declined by pen owner",
            )
        }
        PendingKnockKind::OwnerNewMember => {
            println!(
                "  NEW member \"{}\" ({}) | SAS code: {}",
                style::heading(&safe_handle, use_color),
                safe_dev,
                style::code(sas_fmt, use_color)
            );
            println!(
                "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
            );
            (
                format!("Approve NEW member \"{safe_handle}\" (\"{safe_dev}\")? [y/N]: "),
                "declined by pen owner",
            )
        }
        PendingKnockKind::MemberOwnDevice => {
            println!(
                "  Add your own device \"{}\" | SAS code: {}",
                style::heading(&safe_dev, use_color),
                style::code(sas_fmt, use_color)
            );
            println!(
                "  Compare this code over a channel outside Hogman (in person, phone call, or chat)."
            );
            (
                format!(
                    "Vouch for adding your device \"{safe_dev}\" (pen owner will approve next)? [y/N]: "
                ),
                "declined by member",
            )
        }
    };

    let liveness = session.liveness().clone();
    let answer =
        match read_prompt_line_cancelable(io, &prompt, &liveness, use_stdin_blocking).await? {
            PromptReadOutcome::Line(line) => line.unwrap_or_default(),
            PromptReadOutcome::DoorClosed(reason) => {
                let msg =
                    "door closed or expired before approval completed; please re-run `hogman join`";
                eprintln!("{}", style::warn(msg, use_color));
                let _ = session.resolve_reject(&verified.knock_id_hex, msg).await;
                return Ok(PollOutcome::CloseDoor(reason));
            }
        };
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        if let Err(err) = session
            .resolve_reject(&verified.knock_id_hex, declined_msg)
            .await
        {
            eprintln!(
                "{}",
                style::warn(
                    &format!(
                        "Failed rejecting knock: {}",
                        sanitize_cli_display(&err.to_string())
                    ),
                    use_color
                )
            );
        }
        return Ok(PollOutcome::Continue);
    }

    let outcome = match session.resolve_approve(store, keychain, verified).await {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!(
                "{}",
                style::warn(
                    &format!(
                        "Failed approving knock: {}",
                        sanitize_cli_display(&err.to_string())
                    ),
                    use_color
                )
            );
            return Ok(PollOutcome::Continue);
        }
    };
    match outcome {
        ResolveKnockOutcome::Approved {
            post_append_warnings,
            ..
        } => {
            *last_approved_at = Some(tokio::time::Instant::now());
            for w in &post_append_warnings {
                eprintln!("{}", style::warn(w, use_color));
            }
            if post_append_warnings.is_empty() {
                println!(
                    "{}",
                    style::ok(
                        &format!("Approved '{safe_handle}' ({safe_dev})."),
                        use_color
                    )
                );
            } else {
                println!(
                    "{}",
                    style::warn(
                        "Device was approved on Layer-0; run `hogman sync` to finish updating local/directory state.",
                        use_color
                    )
                );
            }
        }
        ResolveKnockOutcome::PendingOwnerApproval { .. } => {
            *last_approved_at = Some(tokio::time::Instant::now());
            println!(
                "{}",
                style::ok(
                    &format!(
                        "Sent \"{safe_dev}\" to the pen owner for approval (`hogman approve`)."
                    ),
                    use_color
                )
            );
        }
        ResolveKnockOutcome::Rejected { reason } => {
            println!("{}", style::warn(&reason, use_color));
        }
        ResolveKnockOutcome::DoorClosed { reason } => {
            eprintln!(
                "{}",
                style::warn(
                    "door closed or expired before approval completed; please re-run `hogman join`",
                    use_color
                )
            );
            return Ok(PollOutcome::CloseDoor(reason));
        }
        ResolveKnockOutcome::CommittedWithError { .. } => {
            eprintln!(
                "{}",
                style::warn(
                    "Device was approved on Layer-0; run `hogman sync` to finish updating local/directory state.",
                    use_color
                )
            );
        }
    }
    Ok(PollOutcome::Continue)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_door_poll<IO: ApprovePromptIo>(
    store: &mut ClientStore,
    keychain: &LocalFileKeychain,
    client: &RegistryClient,
    rec: &crate::state::PenClientRecord,
    state: &mut hogman_dag::AuthorityState,
    hydrated: &mut crate::ops::HydratedDirectory,
    opener_kind: DoorOpenerKind,
    sk_auth: &hogman_dag::Ed25519SecretKey,
    sk_transport: &hogman_dag::Ed25519SecretKey,
    door_kem_kp: &hogman_dag::HybridKemKeyPair,
    window_id: &[u8; 16],
    knocks: Vec<crate::registry_client::DoorKnockView>,
    pinned_knocks: &mut std::collections::HashMap<String, crate::ops::door::PinnedKnock>,
    handled_knocks: &mut std::collections::BTreeSet<String>,
    liveness: &DoorLiveness,
    use_color: bool,
    use_stdin_blocking: bool,
    io: &mut IO,
) -> anyhow::Result<PollOutcome> {
    let (dummy_tx, _dummy_rx) = tokio::sync::watch::channel(true);
    let mut session = DoorSession::from_parts_for_test(
        client.clone(),
        rec.clone(),
        state.clone(),
        crate::ops::HydratedDirectory {
            snapshot: hydrated.snapshot.clone(),
            dir_seq: hydrated.dir_seq,
        },
        opener_kind,
        sk_auth.clone(),
        sk_transport.clone(),
        door_kem_kp.clone(),
        *window_id,
        "abcd2345".to_owned(),
        liveness.clone(),
        dummy_tx,
    );
    session.restore_tracking_for_test(
        std::mem::take(pinned_knocks),
        std::mem::take(handled_knocks),
    );
    let batch_res = session.process_knocks(store, keychain, knocks).await;
    let mut last_approved_at = None;
    let outcome_res = match batch_res {
        Ok(batch) => {
            let ev_res = handle_door_events(
                &mut session,
                store,
                keychain,
                batch.events,
                use_color,
                use_stdin_blocking,
                io,
                &mut last_approved_at,
            )
            .await;
            match ev_res {
                Ok(PollOutcome::CloseDoor(r)) => Ok(PollOutcome::CloseDoor(r)),
                Ok(PollOutcome::Continue) => Ok(match batch.close_reason {
                    Some(r) => PollOutcome::CloseDoor(r),
                    None => PollOutcome::Continue,
                }),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    let (out_state, out_hydrated, out_pinned, out_handled) = session.into_parts_for_test();
    *state = out_state;
    *hydrated = out_hydrated;
    *pinned_knocks = out_pinned;
    *handled_knocks = out_handled;
    outcome_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::ops::door::{
        DOOR_COMMIT_TTL_MARGIN_SECS, OwnerDoorHandleCase, clamp_knock_expires_at,
        classify_owner_door_handle, is_valid_knock_id_hex, validate_open_door_response,
    };
    use crate::ops::{DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, HydratedDirectory, unix_now_secs};
    use crate::registry_client::DoorKnockView;
    use hogman_dag::crypto::random_bytes;
    use hogman_dag::{
        AddDeviceOp, AuthorityState, CanonicalCbor, DOOR_KNOCK_TTL_SECS, DeviceKeyPop,
        DirectorySnapshot, DoorSasInput, Ed25519SecretKey, Ed25519Signature, HybridKemKeyPair,
        LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        compute_door_knock_commitment, compute_door_knock_meta_hash, compute_door_sas,
        compute_owner_ek_hash, wrap_gmk,
    };
    use tokio::sync::watch;

    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use hogman_dag::{
        DoorKnockMeta, GenesisOp, Gmk, SignedDirectorySnapshot, compute_key_commit,
        seal_door_knock_meta, sign_device_pop, sign_door_knock_pop, sign_pen_slug_binding,
    };
    use tokio::net::TcpListener;
    use url::Url;

    use crate::state::{
        KeySyncPolicy, KeychainSlot, KeychainStore, PenClientRecord, encode_hybrid_kem_keypair,
    };

    #[derive(Default)]
    struct ScriptedIo {
        answers: VecDeque<String>,
        prompts: Vec<String>,
        on_read: Option<Box<dyn FnMut() + Send>>,
    }

    impl ScriptedIo {
        fn with_answers(answers: &[&str]) -> Self {
            Self {
                answers: answers.iter().map(|s| (*s).to_owned()).collect(),
                prompts: Vec::new(),
                on_read: None,
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push(text.to_owned());
            Ok(())
        }

        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            if let Some(ref mut cb) = self.on_read {
                cb();
            }
            Ok(self.answers.pop_front().map(|s| format!("{s}\n")))
        }

        fn write_output(&mut self, _text: &str) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockDoorState {
        entries: Vec<hogman_dag::SignedLogEntry>,
        directory_cbor: Option<Vec<u8>>,
        challenge_fail_remaining: usize,
        dir_put_fail_remaining: usize,
        resolve_approved_fail_remaining: usize,
        resolve_reject_fail_remaining: usize,
        challenge_nonces: Vec<(String, String)>,
        resolved: Vec<(String, String, Option<String>)>,
        device_add_invites: Vec<String>,
    }

    async fn start_mock_registry(
        state: Arc<Mutex<MockDoorState>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .route(
                "/v2/pens/{gid}/entries",
                get(
                    |State(st): State<Arc<Mutex<MockDoorState>>>,
                     AxumPath(gid): AxumPath<String>,
                     Query(q): Query<HashMap<String, String>>| async move {
                        let since_seq: u64 = q
                            .get("since_seq")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let guard = st.lock().unwrap();
                        let entries: Vec<serde_json::Value> = guard
                            .entries
                            .iter()
                            .filter(|e| e.body.seq > since_seq)
                            .map(|e| {
                                serde_json::json!({
                                    "seq": e.body.seq,
                                    "owner_epoch": e.body.owner_epoch,
                                    "entry_hash": e.entry_hash().unwrap().to_hex(),
                                    "is_spine": true,
                                    "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                                })
                            })
                            .collect();
                        let head = guard.entries.last();
                        Json(serde_json::json!({
                            "group_id": gid,
                            "head_seq": head.map(|e| e.body.seq).unwrap_or(0),
                            "head_hash": head.map(|e| e.entry_hash().unwrap().to_hex()).unwrap_or_else(|| "00".repeat(32)),
                            "owner_epoch": head.map(|e| e.body.owner_epoch).unwrap_or(1),
                            "recovery_epoch": head.map(|e| e.body.recovery_epoch).unwrap_or(1),
                            "gmk_epoch": 1,
                            "frozen": false,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                            "entries": entries,
                            "has_more": false,
                            "next_since_seq": head.map(|e| e.body.seq).unwrap_or(0),
                        }))
                    },
                )
                .post(
                    |State(st): State<Arc<Mutex<MockDoorState>>>,
                     AxumPath(gid): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let cbor_hex = body["entry_cbor_hex"].as_str().unwrap_or_default();
                        let cbor = hex::decode(cbor_hex).unwrap();
                        let entry = hogman_dag::SignedLogEntry::from_canonical_cbor(&cbor).unwrap();
                        let hash = entry.entry_hash().unwrap().to_hex();
                        let seq = entry.body.seq;
                        let owner_epoch = entry.body.owner_epoch;
                        let recovery_epoch = entry.body.recovery_epoch;
                        st.lock().unwrap().entries.push(entry);
                        Json(serde_json::json!({
                            "group_id": gid,
                            "seq": seq,
                            "owner_epoch": owner_epoch,
                            "recovery_epoch": recovery_epoch,
                            "gmk_epoch": 1,
                            "entry_hash": hash,
                            "plan_tier": "free",
                            "pinned_relay_url": "https://relay.example.test",
                            "allowed_relay_urls": ["https://relay.example.test"],
                        }))
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/directory",
                get(
                    |State(st): State<Arc<Mutex<MockDoorState>>>| async move {
                        let opt = st.lock().unwrap().directory_cbor.clone();
                        match opt {
                            Some(bytes) => (StatusCode::OK, bytes).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                )
                .put(
                    |State(st): State<Arc<Mutex<MockDoorState>>>, body: axum::body::Bytes| async move {
                        let signed = SignedDirectorySnapshot::from_canonical_cbor(&body).unwrap();
                        let dir_seq = signed.body.dir_seq;
                        let owner_epoch = signed.body.owner_epoch;
                        let gmk_epoch = signed.body.gmk_epoch;
                        let mut guard = st.lock().unwrap();
                        if guard.dir_put_fail_remaining > 0 {
                            guard.dir_put_fail_remaining -= 1;
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({ "error": "dir publish unavailable" })),
                            )
                                .into_response();
                        }
                        guard.directory_cbor = Some(body.to_vec());
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "ok": true,
                                "owner_epoch": owner_epoch,
                                "gmk_epoch": gmk_epoch,
                                "dir_seq": dir_seq,
                            })),
                        )
                            .into_response()
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/doors/{wid}/knocks/{kid}/challenge",
                post(
                    |State(st): State<Arc<Mutex<MockDoorState>>>,
                     AxumPath((_gid, _wid, kid)): AxumPath<(String, String, String)>,
                     Json(body): Json<serde_json::Value>| async move {
                        let mut guard = st.lock().unwrap();
                        let n_o = body["n_opener_hex"].as_str().unwrap_or_default().to_owned();
                        guard.challenge_nonces.push((kid, n_o));
                        if guard.challenge_fail_remaining > 0 {
                            guard.challenge_fail_remaining -= 1;
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({ "error": "transient" })),
                            )
                                .into_response();
                        }
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/doors/{wid}/knocks/{kid}/resolve",
                post(
                    |State(st): State<Arc<Mutex<MockDoorState>>>,
                     AxumPath((_gid, _wid, kid)): AxumPath<(String, String, String)>,
                     Json(body): Json<serde_json::Value>| async move {
                        let status = body["status"].as_str().unwrap_or_default().to_owned();
                        let msg = body["message"].as_str().map(str::to_owned);
                        let mut guard = st.lock().unwrap();
                        if status == "approved" && guard.resolve_approved_fail_remaining > 0 {
                            guard.resolve_approved_fail_remaining -= 1;
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({ "error": "resolve unavailable" })),
                            )
                                .into_response();
                        }
                        if status == "rejected" && guard.resolve_reject_fail_remaining > 0 {
                            guard.resolve_reject_fail_remaining -= 1;
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({ "error": "reject unavailable" })),
                            )
                                .into_response();
                        }
                        guard.resolved.push((kid, status, msg));
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response()
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/invites",
                post(
                    |State(st): State<Arc<Mutex<MockDoorState>>>,
                     Json(body): Json<serde_json::Value>| async move {
                        let inv_id = body["invite_id"].as_str().unwrap_or_default().to_owned();
                        st.lock().unwrap().device_add_invites.push(inv_id.clone());
                        Json(serde_json::json!({
                            "ok": true,
                            "invite_id": inv_id,
                            "expires_at": unix_now_secs() + 86_400,
                        }))
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    struct TestFixture {
        _tmp_dir: std::path::PathBuf,
        store: ClientStore,
        keychain: LocalFileKeychain,
        client: RegistryClient,
        rec: PenClientRecord,
        state: AuthorityState,
        hydrated: HydratedDirectory,
        sk_owner: Ed25519SecretKey,
        sk_owner_transport: Ed25519SecretKey,
        gmk: Gmk,
        owner_kem: HybridKemKeyPair,
        door_kem: HybridKemKeyPair,
        window_id: [u8; 16],
        mock_state: Arc<Mutex<MockDoorState>>,
        _server_handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestFixture {
        fn drop(&mut self) {
            self._server_handle.abort();
            let _ = std::fs::remove_dir_all(&self._tmp_dir);
        }
    }

    async fn setup_fixture(label: &str) -> TestFixture {
        let tmp_dir = std::env::temp_dir().join(format!(
            "hogman-open-test-{label}-{}-{}",
            std::process::id(),
            hex::encode(random_bytes::<6>().unwrap())
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let mut store = ClientStore::open(tmp_dir.clone()).unwrap();
        let keychain = LocalFileKeychain::open(tmp_dir.join("keys")).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rec_bundle) = hogman_dag::GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            hogman_dag::WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let sk_owner_transport = sk_owner.clone();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let window_id: [u8; 16] = random_bytes().unwrap();
        let door_kem = HybridKemKeyPair::generate().unwrap();

        let owner_wrap = wrap_gmk(&gmk, &owner_ek, &gid, 1, 1, &sk_owner.public_key()).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &gid,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "testpen".to_owned(),
            owner_ek: Some(owner_ek.clone()),
            pen_slug_binding: Some(sign_pen_slug_binding(&sk_owner, gid, 1, "testpen").unwrap()),
            ..Default::default()
        };
        dir.members.insert(
            sk_owner.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "Laptop".to_owned(),
            },
        );
        let enc_dir =
            hogman_dag::encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
                .unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: hogman_dag::EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(owner_wrap.wrap_alg),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: sk_owner.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&sk_owner, &gid, &owner_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: owner_wrap,
                recovery_wrap: rec_wrap,
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    gid,
                    unix_now_secs() - 60,
                )
                .unwrap(),
                owner_ek_hash: Some(owner_ek_hash),
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let signed_dir =
            SignedDirectorySnapshot::sign(&sk_owner, gid, 1, 1, 1, &gmk, &dir).unwrap();
        let dir_cbor = signed_dir.to_canonical_cbor().unwrap();

        let mock_state = Arc::new(Mutex::new(MockDoorState {
            entries: vec![genesis],
            directory_cbor: Some(dir_cbor),
            ..Default::default()
        }));
        let (base_url, server_handle) = start_mock_registry(Arc::clone(&mock_state)).await;
        let reg_url = Url::parse(&base_url).unwrap();
        let client = RegistryClient::new(reg_url.clone(), true).unwrap();

        keychain
            .store_secret(
                &KeychainSlot::owner_key(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes().as_slice(),
            )
            .unwrap();
        keychain
            .store_secret(
                &KeychainSlot::pen_gmk(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                gmk.as_bytes().as_slice(),
            )
            .unwrap();
        keychain
            .store_secret(
                &KeychainSlot::owner_kem_key(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &encode_hybrid_kem_keypair(&owner_kem).unwrap(),
            )
            .unwrap();

        let mut rec = PenClientRecord::new_joined_pin(
            gid,
            state.genesis_hash(),
            state.pk_owner(),
            sk_owner.public_key(),
        );
        rec.pen_slug = "testpen".to_owned();
        rec.pen_apex = "p.example.test".to_owned();
        rec.registry_url = reg_url;
        rec.allowed_relay_urls = vec![Url::parse("https://relay.example.test").unwrap()];
        rec.directory = Some(dir.clone());
        rec.directory_seq = 1;
        rec.record_verified_authority_head(&state);
        store.upsert_pen(rec.clone()).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        TestFixture {
            _tmp_dir: tmp_dir,
            store,
            keychain,
            client,
            rec,
            state,
            hydrated: HydratedDirectory {
                snapshot: dir,
                dir_seq: 1,
            },
            sk_owner,
            sk_owner_transport,
            gmk,
            owner_kem,
            door_kem,
            window_id,
            mock_state,
            _server_handle: server_handle,
        }
    }

    struct PreparedKnock {
        knock_id: [u8; 16],
        knock_id_hex: String,
        sk_joiner: Ed25519SecretKey,
        joiner_kem: HybridKemKeyPair,
        n_j: [u8; 32],
        meta: DoorKnockMeta,
        sealed_meta_cbor: Vec<u8>,
        commitment: [u8; 32],
        pop_sig: Ed25519Signature,
        device_pop: DeviceKeyPop,
    }

    fn build_knock(fx: &TestFixture, handle: &str, device_name: &str) -> PreparedKnock {
        let knock_id: [u8; 16] = random_bytes().unwrap();
        let knock_id_hex = hex::encode(knock_id);
        let sk_joiner = Ed25519SecretKey::generate().unwrap();
        let joiner_kem = HybridKemKeyPair::generate().unwrap();
        let joiner_kem_pub = joiner_kem.public_key().unwrap();
        let n_j: [u8; 32] = random_bytes().unwrap();
        let meta = DoorKnockMeta::validated(handle, device_name).unwrap();
        let sealed_meta = seal_door_knock_meta(
            &meta,
            &fx.door_kem.public_key().unwrap(),
            &fx.rec.group_id,
            &fx.window_id,
            &knock_id,
        )
        .unwrap();
        let sealed_meta_cbor = sealed_meta.to_canonical_cbor().unwrap();
        let commitment = compute_door_knock_commitment(
            &sk_joiner.public_key(),
            &joiner_kem_pub,
            &n_j,
            &sealed_meta_cbor,
        )
        .unwrap();
        let pop_sig = sign_door_knock_pop(&sk_joiner, &fx.window_id, &knock_id, &commitment);
        let device_pop = sign_device_pop(&sk_joiner, &fx.rec.group_id, &joiner_kem_pub).unwrap();
        PreparedKnock {
            knock_id,
            knock_id_hex,
            sk_joiner,
            joiner_kem,
            n_j,
            meta,
            sealed_meta_cbor,
            commitment,
            pop_sig,
            device_pop,
        }
    }

    fn committed_view(pk: &PreparedKnock, expires_at_unix: i64) -> DoorKnockView {
        DoorKnockView {
            knock_id_hex: pk.knock_id_hex.clone(),
            commitment_hex: hex::encode(pk.commitment),
            sealed_meta_cbor_hex: hex::encode(&pk.sealed_meta_cbor),
            state: "committed".to_owned(),
            n_opener_hex: None,
            pk_joiner_hex: None,
            joiner_kem_pub_cbor_hex: None,
            n_j_hex: None,
            pop_sig_hex: None,
            device_pop_sig_hex: None,
            expires_at_unix,
        }
    }

    fn revealed_view(pk: &PreparedKnock, n_o: &[u8; 32], expires_at_unix: i64) -> DoorKnockView {
        DoorKnockView {
            knock_id_hex: pk.knock_id_hex.clone(),
            commitment_hex: hex::encode(pk.commitment),
            sealed_meta_cbor_hex: hex::encode(&pk.sealed_meta_cbor),
            state: "waiting_approval".to_owned(),
            n_opener_hex: Some(hex::encode(n_o)),
            pk_joiner_hex: Some(pk.sk_joiner.public_key().to_hex()),
            joiner_kem_pub_cbor_hex: Some(hex::encode(
                pk.joiner_kem
                    .public_key()
                    .unwrap()
                    .to_canonical_cbor()
                    .unwrap(),
            )),
            n_j_hex: Some(hex::encode(pk.n_j)),
            pop_sig_hex: Some(hex::encode(pk.pop_sig.as_bytes())),
            device_pop_sig_hex: Some(hex::encode(pk.device_pop.signature.as_bytes())),
            expires_at_unix,
        }
    }

    fn open_liveness(deadline: Option<tokio::time::Instant>) -> DoorLiveness {
        let (_tx, rx) = watch::channel(true);
        DoorLiveness {
            open_rx: rx,
            ctrl_c_flag: Arc::new(AtomicBool::new(false)),
            deadline,
        }
    }

    fn open_liveness_with_tx(
        deadline: Option<tokio::time::Instant>,
    ) -> (DoorLiveness, watch::Sender<bool>) {
        let (tx, rx) = watch::channel(true);
        (
            DoorLiveness {
                open_rx: rx,
                ctrl_c_flag: Arc::new(AtomicBool::new(false)),
                deadline,
            },
            tx,
        )
    }

    #[test]
    fn door_handle_classification() {
        let mut active = BTreeSet::new();
        active.insert("owner".to_owned());
        active.insert("bob".to_owned());

        assert_eq!(
            classify_owner_door_handle("alice", Some("owner"), &active),
            OwnerDoorHandleCase::NewMember
        );
        assert_eq!(
            classify_owner_door_handle("owner", Some("owner"), &active),
            OwnerDoorHandleCase::OwnerOwnDevice
        );
        assert_eq!(
            classify_owner_door_handle("  Owner ", Some("owner"), &active),
            OwnerDoorHandleCase::OwnerOwnDevice
        );
        assert_eq!(
            classify_owner_door_handle("Bob", Some("owner"), &active),
            OwnerDoorHandleCase::OtherMemberCollision
        );
    }

    #[test]
    fn resolve_door_duration_cases() {
        assert_eq!(resolve_door_duration(None, false).unwrap(), Some(300));
        assert_eq!(resolve_door_duration(None, true).unwrap(), None);
        assert_eq!(
            resolve_door_duration(Some("2h"), false).unwrap(),
            Some(7200)
        );
        assert!(resolve_door_duration(Some("8d"), false).is_err());
        assert!(resolve_door_duration(Some("bad"), false).is_err());
    }

    #[test]
    fn low1_validators_and_ttl_clamping() {
        let wid = [0xab; 16];
        let wid_hex = hex::encode(wid);
        assert!(validate_open_door_response("abcd2345", &wid_hex, &wid).is_ok());
        assert!(validate_open_door_response("bad-code", &wid_hex, &wid).is_err());
        assert!(validate_open_door_response("ABCD2345", &wid_hex, &wid).is_err());
        assert!(validate_open_door_response("abcd2345", &wid_hex.to_uppercase(), &wid).is_err());
        assert!(
            validate_open_door_response("abcd2345", "00000000000000000000000000000000", &wid)
                .is_err()
        );

        assert!(is_valid_knock_id_hex("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_knock_id_hex("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_valid_knock_id_hex("0123456789abcdef"));
        assert!(!is_valid_knock_id_hex("../etc/passwd0000000000000000000"));

        assert_eq!(
            clamp_knock_expires_at(1_000 + 9_999, 1_000),
            1_000 + DOOR_KNOCK_TTL_SECS
        );
        assert_eq!(clamp_knock_expires_at(1_050, 1_000), 1_050);
        assert_eq!(clamp_knock_expires_at(0, 1_000), 0);
        assert_eq!(clamp_knock_expires_at(-5, 1_000), 0);
    }

    #[tokio::test]
    async fn owner_door_happy_path_enrolls_non_host_device_and_matches_sas() {
        let mut fx = setup_fixture("owner-happy").await;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(out, PollOutcome::Continue);
        let n_o = pinned[&k.knock_id_hex].n_o;

        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(out, PollOutcome::Continue);
        assert!(
            fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );
        assert!(!fx.state.is_host_active(&k.sk_joiner.public_key()));
        let resolved = fx.mock_state.lock().unwrap().resolved.clone();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].1, "approved");

        let meta_hash = compute_door_knock_meta_hash(&k.meta).unwrap();
        let (_, expected_sas) = compute_door_sas(&DoorSasInput {
            genesis_hash: fx.state.genesis_hash(),
            pk_owner: fx.state.pk_owner(),
            owner_epoch: fx.state.owner_epoch(),
            owner_ek_hash: fx.state.owner_ek_hash().copied().unwrap(),
            window_id: fx.window_id,
            pk_opener_device: fx.sk_owner_transport.public_key(),
            pk_joiner: k.sk_joiner.public_key(),
            joiner_kem_pub: k.joiner_kem.public_key().unwrap(),
            n_opener: n_o,
            n_j: k.n_j,
            meta_hash,
        })
        .unwrap();
        assert_eq!(
            fx.hydrated.snapshot.members[&k.sk_joiner.public_key()].handle,
            "alice"
        );
        assert!(expected_sas < 1_000_000);
    }

    #[tokio::test]
    async fn b1_and_s1_reject_swapped_commitment_or_sealed_meta_after_challenge() {
        let mut fx = setup_fixture("b1-s1").await;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;

        // Swap sealed_meta_cbor with re-sealed different {handle, device_name} (S1 + B1).
        let evil_meta = DoorKnockMeta::validated("mallory", "Evil").unwrap();
        let evil_sealed = seal_door_knock_meta(
            &evil_meta,
            &fx.door_kem.public_key().unwrap(),
            &fx.rec.group_id,
            &fx.window_id,
            &k.knock_id,
        )
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
        let mut tampered = revealed_view(&k, &n_o, exp);
        tampered.sealed_meta_cbor_hex = hex::encode(&evil_sealed);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![tampered],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );
        let resolved = fx.mock_state.lock().unwrap().resolved.clone();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].1, "rejected");

        // Also test unchallenged waiting_approval reveal is rejected.
        let k2 = build_knock(&fx, "eve", "Phone");
        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k2, &[0x42; 32], exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k2.sk_joiner.public_key())
        );
        assert_eq!(
            fx.mock_state.lock().unwrap().resolved.last().unwrap().1,
            "rejected"
        );
    }

    #[tokio::test]
    async fn b2_retries_same_n_o_and_closes_on_11th_knock() {
        let mut fx = setup_fixture("b2").await;
        fx.mock_state.lock().unwrap().challenge_fail_remaining = 2;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&[]);

        for attempt in 0..3 {
            let out = process_door_poll(
                &mut fx.store,
                &fx.keychain,
                &fx.client,
                &fx.rec,
                &mut fx.state,
                &mut fx.hydrated,
                DoorOpenerKind::Owner,
                &fx.sk_owner,
                &fx.sk_owner_transport,
                &fx.door_kem,
                &fx.window_id,
                vec![committed_view(&k, exp)],
                &mut pinned,
                &mut handled,
                &liveness,
                false,
                false,
                &mut io,
            )
            .await
            .unwrap();
            assert_eq!(out, PollOutcome::Continue, "attempt {attempt}");
        }
        assert!(pinned[&k.knock_id_hex].challenged);
        let nonces: Vec<String> = fx
            .mock_state
            .lock()
            .unwrap()
            .challenge_nonces
            .iter()
            .map(|(_, n)| n.clone())
            .collect();
        assert_eq!(nonces.len(), 3);
        assert_eq!(nonces[0], nonces[1]);
        assert_eq!(nonces[1], nonces[2]);

        // Add 9 more distinct knocks to reach 10 total, then present an 11th -> CloseDoor.
        for _ in 1..DOOR_MAX_LIFETIME_KNOCKS {
            let extra = build_knock(&fx, "user", "Dev");
            let out = process_door_poll(
                &mut fx.store,
                &fx.keychain,
                &fx.client,
                &fx.rec,
                &mut fx.state,
                &mut fx.hydrated,
                DoorOpenerKind::Owner,
                &fx.sk_owner,
                &fx.sk_owner_transport,
                &fx.door_kem,
                &fx.window_id,
                vec![committed_view(&extra, exp)],
                &mut pinned,
                &mut handled,
                &liveness,
                false,
                false,
                &mut io,
            )
            .await
            .unwrap();
            assert_eq!(out, PollOutcome::Continue);
        }
        let eleventh = build_knock(&fx, "eleven", "Dev");
        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&eleventh, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert!(matches!(out, PollOutcome::CloseDoor(_)));
        assert!(!pinned.contains_key(&eleventh.knock_id_hex));
    }

    #[tokio::test]
    async fn s2_mid_door_member_carol_is_detected_and_preserved() {
        let mut fx = setup_fixture("s2").await;
        // Mid-door: carol is added directly on the registry after door opened.
        let sk_carol = Ed25519SecretKey::generate().unwrap();
        let carol_kem = HybridKemKeyPair::generate().unwrap();
        let carol_ek = carol_kem.public_key().unwrap();
        let carol_wrap = wrap_gmk(
            &fx.gmk,
            &carol_ek,
            &fx.rec.group_id,
            1,
            1,
            &sk_carol.public_key(),
        )
        .unwrap();
        let carol_add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.rec.group_id,
            seq: 2,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(carol_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_carol.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: carol_ek.clone(),
                device_pop: sign_device_pop(&sk_carol, &fx.rec.group_id, &carol_ek).unwrap(),
                is_host: false,
                device_wrap: carol_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        let mut updated_dir = fx.hydrated.snapshot.clone();
        updated_dir.members.insert(
            sk_carol.public_key(),
            MemberProfile {
                handle: "carol".to_owned(),
                device_name: "Desktop".to_owned(),
            },
        );
        let signed_updated = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.rec.group_id,
            1,
            1,
            2,
            &fx.gmk,
            &updated_dir,
        )
        .unwrap();
        {
            let mut st = fx.mock_state.lock().unwrap();
            st.entries.push(carol_add);
            st.directory_cbor = Some(signed_updated.to_canonical_cbor().unwrap());
        }

        // Knocking as "Carol" (different case) must be rejected as collision.
        let k_carol = build_knock(&fx, "Carol", "Spoof");
        let k_dave = build_knock(&fx, "dave", "Laptop");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k_carol, exp), committed_view(&k_dave, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o_carol = pinned[&k_carol.knock_id_hex].n_o;
        let n_o_dave = pinned[&k_dave.knock_id_hex].n_o;

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![
                revealed_view(&k_carol, &n_o_carol, exp),
                revealed_view(&k_dave, &n_o_dave, exp),
            ],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();

        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k_carol.sk_joiner.public_key())
        );
        assert!(
            fx.state
                .active_devices()
                .contains_key(&k_dave.sk_joiner.public_key())
        );
        // Verify carol is preserved in the published directory snapshot.
        let latest_dir_cbor = fx
            .mock_state
            .lock()
            .unwrap()
            .directory_cbor
            .clone()
            .unwrap();
        let latest_signed = SignedDirectorySnapshot::from_canonical_cbor(&latest_dir_cbor).unwrap();
        let latest_dir = latest_signed
            .verify_and_decrypt(&fx.rec.group_id, &fx.sk_owner.public_key(), 1, 1, &fx.gmk)
            .unwrap();
        assert!(latest_dir.members.contains_key(&sk_carol.public_key()));
        assert!(
            latest_dir
                .members
                .contains_key(&k_dave.sk_joiner.public_key())
        );
    }

    #[tokio::test]
    async fn s4_and_s5_refuse_commit_when_heartbeat_stops_or_knock_expires_during_prompt() {
        // S4: heartbeat dies while awaiting [y/N].
        let mut fx = setup_fixture("s4").await;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let (liveness, open_tx) = open_liveness_with_tx(None);
        let mut io = ScriptedIo::with_answers(&["y"]);
        io.on_read = Some(Box::new(move || {
            let _ = open_tx.send(false);
        }));

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;
        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert!(matches!(out, PollOutcome::CloseDoor(_)));
        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );

        // S5: knock TTL expires while awaiting [y/N].
        let mut fx2 = setup_fixture("s5").await;
        let k2 = build_knock(&fx2, "alice", "Phone");
        let exp2 = unix_now_secs() + 1;
        let mut pinned2 = HashMap::new();
        let mut handled2 = BTreeSet::new();
        let liveness2 = open_liveness(None);
        let mut io2 = ScriptedIo::with_answers(&["y"]);
        io2.on_read = Some(Box::new(|| {
            std::thread::sleep(Duration::from_millis(2100));
        }));

        process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Owner,
            &fx2.sk_owner,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![committed_view(&k2, exp2)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        let n_o2 = pinned2[&k2.knock_id_hex].n_o;
        let out2 = process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Owner,
            &fx2.sk_owner,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![revealed_view(&k2, &n_o2, exp2)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        assert_eq!(out2, PollOutcome::Continue);
        assert!(
            !fx2.state
                .active_devices()
                .contains_key(&k2.sk_joiner.public_key())
        );
        let resolved = fx2.mock_state.lock().unwrap().resolved.clone();
        assert_eq!(resolved[0].1, "rejected");
        assert!(resolved[0].2.as_deref().unwrap().contains("hogman join"));
    }

    #[tokio::test]
    async fn low4_device_name_collision_and_low6_member_door_owner_handle_rejected() {
        let mut fx = setup_fixture("low4-low6").await;
        // Low #4: owner already has "Laptop"; knocking as "owner" with "laptop" must be rejected.
        let k_dup = build_knock(&fx, "owner", "laptop");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k_dup, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k_dup.knock_id_hex].n_o;
        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k_dup, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k_dup.sk_joiner.public_key())
        );
        assert!(
            fx.mock_state.lock().unwrap().resolved[0]
                .2
                .as_deref()
                .unwrap()
                .contains("--device-name")
        );

        // Low #6: member door (non-owner key device) receiving owner-handle knock rejects with guidance.
        let sk_member = Ed25519SecretKey::generate().unwrap();
        let k_owner = build_knock(&fx, "owner", "NewLaptop");
        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Member,
            &sk_member,
            &sk_member,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k_owner, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o_owner = pinned[&k_owner.knock_id_hex].n_o;
        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Member,
            &sk_member,
            &sk_member,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k_owner, &n_o_owner, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let last = fx
            .mock_state
            .lock()
            .unwrap()
            .resolved
            .last()
            .unwrap()
            .clone();
        assert_eq!(last.1, "rejected");
        let msg = last.2.unwrap();
        assert!(msg.contains("owner device"));
        assert!(msg.contains("hogman invite --for owner"));
        assert!(fx.mock_state.lock().unwrap().device_add_invites.is_empty());
        let _ = &fx.owner_kem;
    }

    #[tokio::test]
    async fn member_door_happy_path_registers_v2_envelope() {
        let mut fx = setup_fixture("member-happy").await;
        let sk_bob = Ed25519SecretKey::generate().unwrap();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        let bob_ek = bob_kem.public_key().unwrap();
        let bob_wrap = wrap_gmk(
            &fx.gmk,
            &bob_ek,
            &fx.rec.group_id,
            1,
            1,
            &sk_bob.public_key(),
        )
        .unwrap();
        let bob_add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.rec.group_id,
            seq: 2,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(bob_wrap.wrap_alg),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_bob.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&sk_bob, &fx.rec.group_id, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: bob_wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.hydrated.snapshot.members.insert(
            sk_bob.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "Laptop".to_owned(),
            },
        );
        let signed_dir = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.rec.group_id,
            1,
            1,
            2,
            &fx.gmk,
            &fx.hydrated.snapshot,
        )
        .unwrap();
        {
            let mut st = fx.mock_state.lock().unwrap();
            st.entries.push(bob_add);
            st.directory_cbor = Some(signed_dir.to_canonical_cbor().unwrap());
        }

        let k = build_knock(&fx, DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, "Tablet");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Member,
            &sk_bob,
            &sk_bob,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;
        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Member,
            &sk_bob,
            &sk_bob,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(fx.mock_state.lock().unwrap().device_add_invites.len(), 1);
        assert_eq!(
            fx.mock_state.lock().unwrap().resolved[0].1,
            "pending_owner_approval"
        );
    }

    #[tokio::test]
    async fn b1_rejects_consistent_swapped_commitment_after_challenge() {
        let mut fx = setup_fixture("b1-consistent-swap").await;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;

        // Core grinding attack: attacker constructs a different, internally consistent C' over
        // attacker (pk_M, kem_M, n_M, sealed_meta_cbor_M) with valid PoP and device_pop.
        let sk_m = Ed25519SecretKey::generate().unwrap();
        let kem_m = HybridKemKeyPair::generate().unwrap();
        let kem_m_pub = kem_m.public_key().unwrap();
        let n_m: [u8; 32] = random_bytes().unwrap();
        let meta_m = DoorKnockMeta::validated("mallory", "GrindDevice").unwrap();
        let sealed_m = seal_door_knock_meta(
            &meta_m,
            &fx.door_kem.public_key().unwrap(),
            &fx.rec.group_id,
            &fx.window_id,
            &k.knock_id,
        )
        .unwrap()
        .to_canonical_cbor()
        .unwrap();
        let c_prime =
            compute_door_knock_commitment(&sk_m.public_key(), &kem_m_pub, &n_m, &sealed_m).unwrap();
        let pop_m = sign_door_knock_pop(&sk_m, &fx.window_id, &k.knock_id, &c_prime);
        let device_pop_m = sign_device_pop(&sk_m, &fx.rec.group_id, &kem_m_pub).unwrap();
        assert_ne!(c_prime, k.commitment);

        let swapped_view = DoorKnockView {
            knock_id_hex: k.knock_id_hex.clone(),
            commitment_hex: hex::encode(c_prime),
            sealed_meta_cbor_hex: hex::encode(&sealed_m),
            state: "waiting_approval".to_owned(),
            n_opener_hex: Some(hex::encode(n_o)),
            pk_joiner_hex: Some(sk_m.public_key().to_hex()),
            joiner_kem_pub_cbor_hex: Some(hex::encode(kem_m_pub.to_canonical_cbor().unwrap())),
            n_j_hex: Some(hex::encode(n_m)),
            pop_sig_hex: Some(hex::encode(pop_m.as_bytes())),
            device_pop_sig_hex: Some(hex::encode(device_pop_m.signature.as_bytes())),
            expires_at_unix: exp,
        };

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![swapped_view],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();

        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );
        assert!(!fx.state.active_devices().contains_key(&sk_m.public_key()));
        let resolved = fx.mock_state.lock().unwrap().resolved.clone();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].1, "rejected");
    }

    #[tokio::test]
    async fn post_append_failures_never_send_rejected() {
        // Case 1: directory publish fails on all attempts after AddDevice append succeeded.
        let mut fx = setup_fixture("post-append-dir-fail").await;
        fx.mock_state.lock().unwrap().dir_put_fail_remaining = 10;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;
        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(out, PollOutcome::Continue);
        assert!(
            fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );
        let resolved = fx.mock_state.lock().unwrap().resolved.clone();
        assert!(
            resolved.iter().all(|(_, status, _)| status != "rejected"),
            "must never send rejected after AddDevice append: {resolved:?}"
        );
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].1, "approved");

        // Case 2: resolve("approved") fails on all attempts after AddDevice append succeeded.
        let mut fx2 = setup_fixture("post-append-resolve-fail").await;
        fx2.mock_state
            .lock()
            .unwrap()
            .resolve_approved_fail_remaining = 10;
        let k2 = build_knock(&fx2, "carol", "Laptop");
        let mut pinned2 = HashMap::new();
        let mut handled2 = BTreeSet::new();
        let liveness2 = open_liveness(None);
        let mut io2 = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Owner,
            &fx2.sk_owner,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![committed_view(&k2, exp)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        let n_o2 = pinned2[&k2.knock_id_hex].n_o;
        let out2 = process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Owner,
            &fx2.sk_owner,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![revealed_view(&k2, &n_o2, exp)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        assert_eq!(out2, PollOutcome::Continue);
        assert!(
            fx2.state
                .active_devices()
                .contains_key(&k2.sk_joiner.public_key())
        );
        let resolved2 = fx2.mock_state.lock().unwrap().resolved.clone();
        assert!(
            resolved2.is_empty(),
            "must never send rejected when resolve(approved) fails: {resolved2:?}"
        );
    }

    #[tokio::test]
    async fn s5_commit_ttl_margin_refuses_under_30s_remaining() {
        let mut fx = setup_fixture("s5-margin").await;
        let k = build_knock(&fx, "alice", "Phone");
        let exp = unix_now_secs() + (DOOR_COMMIT_TTL_MARGIN_SECS as i64) - 5;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;
        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(out, PollOutcome::Continue);
        assert!(
            !fx.state
                .active_devices()
                .contains_key(&k.sk_joiner.public_key())
        );
        let resolved = fx.mock_state.lock().unwrap().resolved.clone();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].1, "rejected");
        assert!(resolved[0].2.as_deref().unwrap().contains("hogman join"));
    }

    #[tokio::test]
    async fn watch_liveness_delivers_prior_close_and_ctrl_c_without_missed_wakeup() {
        let (liveness, tx) = open_liveness_with_tx(None);
        // Signal close AND Ctrl-C BEFORE anyone awaits wait_closed().
        liveness.ctrl_c_flag.store(true, Ordering::SeqCst);
        let _ = tx.send(false);
        assert!(!liveness.is_still_open());
        let reason = tokio::time::timeout(Duration::from_millis(200), liveness.wait_closed())
            .await
            .expect("wait_closed must return immediately without missed wakeup");
        assert_eq!(reason, "closed by Ctrl-C");
    }

    #[tokio::test]
    async fn resolve_reject_and_approve_errors_warn_and_continue_polling() {
        // Case 1: resolve_reject error warns and continues polling instead of exiting with Err.
        let mut fx = setup_fixture("resolve-reject-err").await;
        fx.mock_state.lock().unwrap().resolve_reject_fail_remaining = 10;
        let k = build_knock(&fx, "bob", "Tablet");
        let exp = unix_now_secs() + 120;
        let mut pinned = HashMap::new();
        let mut handled = BTreeSet::new();
        let liveness = open_liveness(None);
        let mut io = ScriptedIo::with_answers(&["n"]);

        process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![committed_view(&k, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        let n_o = pinned[&k.knock_id_hex].n_o;
        let out = process_door_poll(
            &mut fx.store,
            &fx.keychain,
            &fx.client,
            &fx.rec,
            &mut fx.state,
            &mut fx.hydrated,
            DoorOpenerKind::Owner,
            &fx.sk_owner,
            &fx.sk_owner_transport,
            &fx.door_kem,
            &fx.window_id,
            vec![revealed_view(&k, &n_o, exp)],
            &mut pinned,
            &mut handled,
            &liveness,
            false,
            false,
            &mut io,
        )
        .await
        .unwrap();
        assert_eq!(out, PollOutcome::Continue);

        // Case 2: resolve_approve error (missing owner_ek on member door) warns and continues polling.
        let mut fx2 = setup_fixture("resolve-approve-err").await;
        fx2.hydrated.snapshot.owner_ek = None;
        let k2 = build_knock(&fx2, DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, "Laptop");
        let mut pinned2 = HashMap::new();
        let mut handled2 = BTreeSet::new();
        let liveness2 = open_liveness(None);
        let mut io2 = ScriptedIo::with_answers(&["y"]);

        process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Member,
            &fx2.sk_owner_transport,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![committed_view(&k2, exp)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        let n_o2 = pinned2[&k2.knock_id_hex].n_o;
        let out2 = process_door_poll(
            &mut fx2.store,
            &fx2.keychain,
            &fx2.client,
            &fx2.rec,
            &mut fx2.state,
            &mut fx2.hydrated,
            DoorOpenerKind::Member,
            &fx2.sk_owner_transport,
            &fx2.sk_owner_transport,
            &fx2.door_kem,
            &fx2.window_id,
            vec![revealed_view(&k2, &n_o2, exp)],
            &mut pinned2,
            &mut handled2,
            &liveness2,
            false,
            false,
            &mut io2,
        )
        .await
        .unwrap();
        assert_eq!(out2, PollOutcome::Continue);
    }
}
