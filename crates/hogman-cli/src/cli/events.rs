//! Live host-only daemon metadata event stream (`hogman events [--pen <slug>] [--json]`).
//!
//! Security & operational invariants:
//! - Connects strictly to host-only `<state_dir>/ipc.sock` with [`EventsConsumer::EventsCli`]
//!   (partitioned from `hogman inbox --watch` permits per `RT-1`); NEVER requires `api.sock`
//!   or `developer_api.json` and NEVER acquires `daemon.lock`.
//! - Opens local state strictly read-only via [`ClientStore::open_readonly`]; when `--pen` is
//!   specified, fails closed on unknown, ambiguous, quarantined, pending-delete, or frozen pens.
//! - Sanitizes every human-formatted string field through [`sanitize_cli_display`] with an
//!   exhaustive `match` over [`DaemonEvent`] (zero wildcards, zero secret/plaintext leakage).
//! - Flushes stdout after every line (compact single-line NDJSON under `--json`).
//! - Exits `0` on `SIGINT`/`SIGTERM`, downstream `BrokenPipe`, or target `PenRevoked` (after
//!   flushing that event); exits non-zero on any other stream EOF or IPC disconnect (`RT-10`).

#![forbid(unsafe_code)]

use std::io;

use anyhow::bail;
use hogman_dag::GroupId;
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::daemon::{
    DaemonIpcError, EventsConsumer, default_ipc_socket_path, subscribe_events_via_daemon_ipc,
};
use crate::daemon::DaemonEvent;
use crate::ops::resolve_pen;
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

use super::CliContext;
use super::runtime::wait_for_shutdown_signal;
use super::style;
use super::terminal::sanitize_cli_display;

/// Error message surfaced on unexpected stream EOF or daemon/lag disconnect (`RT-10`).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const EVENT_STREAM_CLOSED_MSG: &str =
    "event stream closed (daemon stopped or lagged; resync via hogman status --json)";

fn short_peer_id(peer_id: &str) -> String {
    let prefix: String = peer_id.chars().take(12).collect();
    sanitize_cli_display(&prefix)
}

/// Formats one [`DaemonEvent`] as a single sanitized plain-text line.
///
/// Exhaustively matches every [`DaemonEvent`] variant so future variants cannot silently fall
/// through a wildcard arm.
pub fn format_daemon_event_plain(event: &DaemonEvent) -> String {
    match event {
        DaemonEvent::MemberJoined {
            pen,
            group_id: _,
            peer_id,
            handle,
            device_name,
        } => format!(
            "[{}] member_joined @{} ({}) [{}]",
            sanitize_cli_display(pen),
            sanitize_cli_display(handle),
            sanitize_cli_display(device_name),
            short_peer_id(peer_id),
        ),
        DaemonEvent::MemberRevoked {
            pen,
            group_id: _,
            peer_id,
        } => format!(
            "[{}] member_revoked [{}]",
            sanitize_cli_display(pen),
            short_peer_id(peer_id),
        ),
        DaemonEvent::DirectoryUpdated {
            pen,
            group_id: _,
            owner_epoch,
            gmk_epoch,
            dir_seq,
            directory_etag,
        } => format!(
            "[{}] directory_updated etag={} (owner_epoch={owner_epoch} gmk_epoch={gmk_epoch} dir_seq={dir_seq})",
            sanitize_cli_display(pen),
            sanitize_cli_display(directory_etag),
        ),
        DaemonEvent::ShareUpdated {
            pen,
            group_id: _,
            share_slug,
            fqdn,
        } => format!(
            "[{}] share_updated {} ({})",
            sanitize_cli_display(pen),
            sanitize_cli_display(share_slug),
            sanitize_cli_display(fqdn),
        ),
        DaemonEvent::StreamShareUpdated {
            pen,
            group_id: _,
            slug,
            host_peer_id,
            action,
        } => format!(
            "[{}] stream_share_updated {} host=[{}] action={}",
            sanitize_cli_display(pen),
            sanitize_cli_display(slug),
            short_peer_id(host_peer_id),
            sanitize_cli_display(action),
        ),
        DaemonEvent::MessageReceived {
            pen,
            group_id: _,
            kind,
            msg_id,
            sender_peer_id,
            app,
            received_at_unix,
        } => {
            let when = style::format_unix_brief(*received_at_unix);
            let app_part = app
                .as_deref()
                .map(|a| format!(" app={}", sanitize_cli_display(a)))
                .unwrap_or_default();
            format!(
                "[{}] message_received kind={}{app_part} id={} from=[{}] ({when})",
                sanitize_cli_display(pen),
                sanitize_cli_display(kind),
                sanitize_cli_display(msg_id),
                short_peer_id(sender_peer_id),
            )
        }
        DaemonEvent::ShoutReceived {
            pen,
            group_id: _,
            msg_id,
            sender_peer_id,
            received_at_unix,
        } => {
            let when = style::format_unix_brief(*received_at_unix);
            format!(
                "[{}] shout_received id={} from=[{}] ({when})",
                sanitize_cli_display(pen),
                sanitize_cli_display(msg_id),
                short_peer_id(sender_peer_id),
            )
        }
        DaemonEvent::PenRevoked {
            pen,
            group_id: _,
            reason,
        } => format!(
            "[{}] pen_revoked reason={}",
            sanitize_cli_display(pen),
            sanitize_cli_display(reason),
        ),
        DaemonEvent::DialStateChanged {
            pen,
            group_id: _,
            name,
            service,
            peer_id,
            state,
            reason,
        } => {
            let reason_part = reason
                .as_deref()
                .map(|r| format!(" reason={}", sanitize_cli_display(r)))
                .unwrap_or_default();
            format!(
                "[{}] dial_state_changed name={} service={} peer=[{}] state={}{reason_part}",
                sanitize_cli_display(pen),
                sanitize_cli_display(name),
                sanitize_cli_display(service),
                short_peer_id(peer_id),
                sanitize_cli_display(state),
            )
        }
        DaemonEvent::WakeConfigReceived {
            pen,
            group_id: _,
            bot_peer_id,
            config_seq,
            state,
            url_host,
            path_fp,
        } => {
            let host_part = url_host
                .as_deref()
                .map(|h| format!(" host={}", sanitize_cli_display(h)))
                .unwrap_or_default();
            let path_part = path_fp
                .as_deref()
                .map(|fp| format!(" path#{}", sanitize_cli_display(fp)))
                .unwrap_or_default();
            format!(
                "[{}] wake_config_received bot=[{}] seq={config_seq} state={}{host_part}{path_part}",
                sanitize_cli_display(pen),
                short_peer_id(bot_peer_id),
                sanitize_cli_display(state),
            )
        }
        DaemonEvent::WakeConfigRotated {
            pen,
            group_id: _,
            bot_peer_id,
            config_seq,
            path_changed,
        } => format!(
            "[{}] wake_config_rotated bot=[{}] seq={config_seq} path_changed={path_changed}",
            sanitize_cli_display(pen),
            short_peer_id(bot_peer_id),
        ),
        DaemonEvent::WakeCircuitBreakerTripped {
            pen,
            group_id: _,
            bot_peer_id,
            reason,
        } => format!(
            "[{}] wake_circuit_breaker_tripped bot=[{}] reason={}",
            sanitize_cli_display(pen),
            short_peer_id(bot_peer_id),
            sanitize_cli_display(reason),
        ),
        DaemonEvent::WakeRotationRequired {
            pen,
            group_id: _,
            waker_peer_id,
            url_host,
            config_seq,
        } => format!(
            "[{}] wake_rotation_required waker=[{}] host={} seq={config_seq}",
            sanitize_cli_display(pen),
            short_peer_id(waker_peer_id),
            sanitize_cli_display(url_host),
        ),
        DaemonEvent::TransferOfferReceived {
            pen,
            group_id: _,
            transfer_id,
            sender_peer_id,
            kind,
            root_name,
            file_count,
            total_bytes,
            expires_at_unix: _,
        } => {
            let short_id: String = transfer_id.chars().take(8).collect();
            format!(
                "[{}] transfer_offer_received id={} from=[{}] kind={} name={} files={file_count} bytes={total_bytes}",
                sanitize_cli_display(pen),
                sanitize_cli_display(&short_id),
                short_peer_id(sender_peer_id),
                sanitize_cli_display(kind),
                sanitize_cli_display(root_name),
            )
        }
        DaemonEvent::TransferProgress {
            pen,
            group_id: _,
            transfer_id,
            direction,
            files_done,
            file_count,
            bytes_done,
            total_bytes,
        } => {
            let short_id: String = transfer_id.chars().take(8).collect();
            format!(
                "[{}] transfer_progress id={} dir={} files={files_done}/{file_count} bytes={bytes_done}/{total_bytes}",
                sanitize_cli_display(pen),
                sanitize_cli_display(&short_id),
                sanitize_cli_display(direction),
            )
        }
        DaemonEvent::TransferCompleted {
            pen,
            group_id: _,
            transfer_id,
            direction,
            files_verified,
            bytes_verified,
        } => {
            let short_id: String = transfer_id.chars().take(8).collect();
            format!(
                "[{}] transfer_completed id={} dir={} files={files_verified} bytes={bytes_verified}",
                sanitize_cli_display(pen),
                sanitize_cli_display(&short_id),
                sanitize_cli_display(direction),
            )
        }
        DaemonEvent::TransferFailed {
            pen,
            group_id: _,
            transfer_id,
            direction,
            reason,
        } => {
            let short_id: String = transfer_id.chars().take(8).collect();
            format!(
                "[{}] transfer_failed id={} dir={} reason={}",
                sanitize_cli_display(pen),
                sanitize_cli_display(&short_id),
                sanitize_cli_display(direction),
                sanitize_cli_display(reason),
            )
        }
        DaemonEvent::TransferDeclined {
            pen,
            group_id: _,
            transfer_id,
            direction,
            reason,
        } => {
            let short_id: String = transfer_id.chars().take(8).collect();
            format!(
                "[{}] transfer_declined id={} dir={} reason={}",
                sanitize_cli_display(pen),
                sanitize_cli_display(&short_id),
                sanitize_cli_display(direction),
                sanitize_cli_display(reason),
            )
        }
    }
}

/// Writes one [`DaemonEvent`] line (compact single-line NDJSON when `json` is `true`, sanitized
/// human summary otherwise) and immediately flushes `writer`.
///
/// Returns `Ok(false)` on [`io::ErrorKind::BrokenPipe`] so pipelines like `| head -n 1` exit
/// cleanly without panicking or emitting stderr traces.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn write_daemon_event<W: io::Write>(
    writer: &mut W,
    event: &DaemonEvent,
    json: bool,
) -> anyhow::Result<bool> {
    let line = if json {
        serde_json::to_string(event)?
    } else {
        format_daemon_event_plain(event)
    };
    match writeln!(writer, "{line}").and_then(|()| writer.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// Resolves `--pen <slug | 64-hex GroupId>` strictly against `store`, failing closed if the pen
/// is unknown, ambiguous among active pens, quarantined, pending deletion, or frozen.
pub(crate) fn resolve_active_pen_group_id_hex(
    store: &ClientStore,
    pen_arg: &str,
) -> anyhow::Result<String> {
    let rec: &PenClientRecord = if GroupId::from_hex(pen_arg).is_ok() {
        resolve_pen(store, pen_arg)?
    } else {
        let active_matches: Vec<&PenClientRecord> = store
            .list_pens()
            .into_iter()
            .filter(|r| r.pen_slug == pen_arg && matches!(r.status, PenLifecycleStatus::Active))
            .collect();
        match active_matches.as_slice() {
            [single] => single,
            [_, _, ..] => bail!(
                "multiple active pens share slug '{}'; specify a 64-hex GroupId instead",
                sanitize_cli_display(pen_arg)
            ),
            [] => resolve_pen(store, pen_arg)?,
        }
    };

    match &rec.status {
        PenLifecycleStatus::Active => Ok(rec.group_id.to_hex()),
        PenLifecycleStatus::Quarantined { .. } => bail!(
            "pen '{}' is quarantined; run `hogman recover --pen {}` before streaming events",
            sanitize_cli_display(&rec.pen_slug),
            sanitize_cli_display(&rec.pen_slug),
        ),
        PenLifecycleStatus::PendingDelete { .. } => bail!(
            "pen '{}' is pending deletion; run `hogman pen cancel-delete {}` before streaming events",
            sanitize_cli_display(&rec.pen_slug),
            sanitize_cli_display(&rec.pen_slug),
        ),
        PenLifecycleStatus::Frozen { .. } => bail!(
            "pen '{}' is frozen due to active-epoch equivocation",
            sanitize_cli_display(&rec.pen_slug),
        ),
    }
}

/// Core testable runner for `hogman events [--pen <slug>] [--json]`.
pub(crate) async fn run_events_to_writer<W: io::Write>(
    ctx: &CliContext,
    pen: Option<String>,
    writer: &mut W,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let target_group_id_hex = match pen {
        Some(pen_arg) => Some(resolve_active_pen_group_id_hex(&store, &pen_arg)?),
        None => None,
    };

    #[cfg(unix)]
    {
        let ipc_sock = default_ipc_socket_path(&ctx.state_dir);
        let mut stream = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            res = subscribe_events_via_daemon_ipc(
                &ipc_sock,
                target_group_id_hex.clone(),
                EventsConsumer::EventsCli,
            ) => res.map_err(|err| match err {
                DaemonIpcError::LocalIpc(msg) => anyhow::anyhow!(
                    "hogman daemon is not running or ipc.sock '{}' is unavailable ({}); start it with `hogman daemon` or `hogman service start`",
                    sanitize_cli_display(&ipc_sock.display().to_string()),
                    sanitize_cli_display(&msg),
                ),
                DaemonIpcError::DaemonRejected(msg) => anyhow::anyhow!(
                    "hogman daemon rejected event subscription: {}",
                    sanitize_cli_display(&msg),
                ),
            })?,
        };

        loop {
            let ev = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                res = stream.next_event() => match res {
                    Ok(Some(ev)) => ev,
                    Ok(None) => bail!("{EVENT_STREAM_CLOSED_MSG}"),
                    Err(err) => return Err(err.context(EVENT_STREAM_CLOSED_MSG)),
                },
            };

            if let Some(ref want_gid) = target_group_id_hex
                && ev.group_id() != want_gid.as_str()
            {
                continue;
            }

            let is_target_revoked = target_group_id_hex.is_some() && ev.is_pen_revoked();
            if !write_daemon_event(writer, &ev, ctx.json)? {
                return Ok(());
            }
            if is_target_revoked {
                return Ok(());
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (&target_group_id_hex, &writer, &cancel);
        bail!(
            "hogman events requires Unix ipc.sock (not yet supported on this platform until Windows named-pipe IPC lands)"
        );
    }
}

/// CLI entrypoint for `hogman events [--pen <slug>] [--json]`.
pub(super) async fn run_events(ctx: &CliContext, pen: Option<String>) -> anyhow::Result<()> {
    let cancel = CancellationToken::new();
    let sig_cancel = cancel.clone();
    let sig_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        sig_cancel.cancel();
    });
    let mut stdout = io::stdout();
    let res = run_events_to_writer(ctx, pen, &mut stdout, cancel).await;
    sig_task.abort();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    use hogman_dag::{Ed25519SecretKey, EntryHash};
    use url::Url;

    use crate::config::HogmanConfig;
    use crate::daemon::format_directory_etag;

    fn make_active_pen(slug: &str) -> PenClientRecord {
        let gid = GroupId::generate().unwrap();
        let pk = Ed25519SecretKey::generate().unwrap().public_key();
        PenClientRecord::new_active(
            gid,
            EntryHash::from_bytes([0x42; 32]),
            slug.to_owned(),
            "p.hogpen.network".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            EntryHash::from_bytes([0x42; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        )
    }

    fn all_sample_events(gid: &str) -> Vec<(&'static str, DaemonEvent)> {
        vec![
            (
                "member_joined",
                DaemonEvent::MemberJoined {
                    pen: "demo\x1b[31m".to_owned(),
                    group_id: gid.to_owned(),
                    peer_id: "aa".repeat(32),
                    handle: "alice\u{202e}spoof".to_owned(),
                    device_name: "laptop\x07\nline2".to_owned(),
                },
            ),
            (
                "member_revoked",
                DaemonEvent::MemberRevoked {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    peer_id: "🔥".repeat(8),
                },
            ),
            (
                "directory_updated",
                DaemonEvent::DirectoryUpdated {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    owner_epoch: 2,
                    gmk_epoch: 5,
                    dir_seq: 9,
                    directory_etag: format_directory_etag(2, 5, 9),
                },
            ),
            (
                "share_updated",
                DaemonEvent::ShareUpdated {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    share_slug: "docs\x1b]52;c;ZXZpbA==\x07".to_owned(),
                    fqdn: "docs--demo.p.hogpen.network".to_owned(),
                },
            ),
            (
                "stream_share_updated",
                DaemonEvent::StreamShareUpdated {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    slug: "tickets\x1b[31m".to_owned(),
                    host_peer_id: "ee".repeat(32),
                    action: "added".to_owned(),
                },
            ),
            (
                "message_received",
                DaemonEvent::MessageReceived {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    kind: "agent_result".to_owned(),
                    msg_id: "11".repeat(16),
                    sender_peer_id: "bb".repeat(32),
                    app: Some("ci-bot/v1\x1b[0m".to_owned()),
                    received_at_unix: 1_750_000_000,
                },
            ),
            (
                "shout_received",
                DaemonEvent::ShoutReceived {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    msg_id: "22".repeat(16),
                    sender_peer_id: "cc".repeat(32),
                    received_at_unix: 1_750_000_120,
                },
            ),
            (
                "pen_revoked",
                DaemonEvent::PenRevoked {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    reason: "kicked\r\nfake".to_owned(),
                },
            ),
            (
                "dial_state_changed",
                DaemonEvent::DialStateChanged {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    name: "tickets".to_owned(),
                    service: "tickets".to_owned(),
                    peer_id: "dd".repeat(32),
                    state: "denied".to_owned(),
                    reason: Some("peer_revoked\x1b[31m".to_owned()),
                },
            ),
            (
                "wake_config_received",
                DaemonEvent::WakeConfigReceived {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    bot_peer_id: "ab".repeat(32),
                    config_seq: 1,
                    state: "pending_consent\x1b[31m".to_owned(),
                    url_host: Some("hooks.example.com".to_owned()),
                    path_fp: Some("deadbeef".to_owned()),
                },
            ),
            (
                "wake_config_rotated",
                DaemonEvent::WakeConfigRotated {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    bot_peer_id: "cd".repeat(32),
                    config_seq: 2,
                    path_changed: true,
                },
            ),
            (
                "wake_circuit_breaker_tripped",
                DaemonEvent::WakeCircuitBreakerTripped {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    bot_peer_id: "ef".repeat(32),
                    reason: "consecutive_4xx\r\nfake".to_owned(),
                },
            ),
            (
                "wake_rotation_required",
                DaemonEvent::WakeRotationRequired {
                    pen: "demo".to_owned(),
                    group_id: gid.to_owned(),
                    waker_peer_id: "99".repeat(32),
                    url_host: "hooks.example.com\x07".to_owned(),
                    config_seq: 4,
                },
            ),
        ]
    }

    #[test]
    fn format_plain_and_ndjson_covers_every_event_variant_and_sanitizes_control_chars() {
        let gid = "11".repeat(32);
        for (expected_type, ev) in all_sample_events(&gid) {
            assert_eq!(ev.event_type(), expected_type);
            if matches!(
                expected_type,
                "dial_state_changed"
                    | "wake_config_received"
                    | "wake_config_rotated"
                    | "wake_circuit_breaker_tripped"
                    | "wake_rotation_required"
            ) {
                assert!(
                    !ev.is_api_visible(),
                    "{expected_type} must be hidden from api.sock (#5608)"
                );
            } else {
                assert!(ev.is_api_visible());
            }

            // Plain text: single line, zero raw ESC/BEL/BiDi/CR/LF, visibly escaped.
            let plain = format_daemon_event_plain(&ev);
            assert!(
                !plain.contains('\x1b')
                    && !plain.contains('\x07')
                    && !plain.contains('\u{202e}')
                    && !plain.contains('\n')
                    && !plain.contains('\r'),
                "unsanitized control/escape/newline leaked in plain output for {expected_type}: {plain:?}"
            );
            assert!(
                plain.contains(expected_type),
                "plain output for {expected_type} missing event tag: {plain:?}"
            );

            // NDJSON: strictly compact single line ending with '\n', exact `"type"` tag.
            let mut buf = Vec::new();
            assert!(write_daemon_event(&mut buf, &ev, true).unwrap());
            let raw = String::from_utf8(buf).unwrap();
            assert!(raw.ends_with('\n'));
            let trimmed = raw.strip_suffix('\n').unwrap();
            assert!(
                !trimmed.contains('\n'),
                "NDJSON must be strictly single-line: {raw:?}"
            );
            let parsed: serde_json::Value = serde_json::from_str(trimmed).unwrap();
            assert_eq!(parsed["type"], expected_type);
            let roundtrip: DaemonEvent = serde_json::from_str(trimmed).unwrap();
            assert_eq!(roundtrip, ev);
        }

        // Verify visible escaping (never silent deletion) on MemberJoined + ShareUpdated + PenRevoked.
        let sample = all_sample_events(&gid);
        let joined_plain = format_daemon_event_plain(&sample[0].1);
        assert!(joined_plain.contains("demo\\u{1b}[31m"));
        assert!(joined_plain.contains("@alice\\u{202e}spoof"));
        assert!(joined_plain.contains("laptop\\u{7}\\u{a}line2"));

        let share_plain = format_daemon_event_plain(&sample[3].1);
        assert!(share_plain.contains("docs\\u{1b}]52;c;ZXZpbA==\\u{7}"));

        let stream_plain = format_daemon_event_plain(&sample[4].1);
        assert!(stream_plain.contains("tickets\\u{1b}[31m"));

        let revoked_plain = format_daemon_event_plain(&sample[7].1);
        assert!(revoked_plain.contains("reason=kicked\\u{d}\\u{a}fake"));
    }

    #[test]
    fn write_daemon_event_exits_cleanly_on_broken_pipe() {
        struct BrokenPipeWriter;
        impl io::Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let ev = DaemonEvent::PenRevoked {
            pen: "demo".to_owned(),
            group_id: "aa".repeat(32),
            reason: "deleted".to_owned(),
        };
        let mut w = BrokenPipeWriter;
        assert!(
            !write_daemon_event(&mut w, &ev, true).unwrap(),
            "BrokenPipe on write must return Ok(false) cleanly"
        );
        assert!(
            !write_daemon_event(&mut w, &ev, false).unwrap(),
            "BrokenPipe on plain write must return Ok(false) cleanly"
        );
    }

    #[test]
    fn resolve_active_pen_group_id_hex_fails_closed_for_inactive_unknown_and_ambiguous_pens() {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-events-scope-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();

        let active = make_active_pen("demo");
        let active_gid = active.group_id.to_hex();
        store.upsert_pen(active).unwrap();

        let mut quarantined = make_active_pen("qpen");
        quarantined.status = PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: Some(3),
            webview_cache_purged: true,
        };
        let quarantined_gid = quarantined.group_id.to_hex();
        store.upsert_pen(quarantined).unwrap();

        let mut pending = make_active_pen("dpen");
        pending.status = PenLifecycleStatus::PendingDelete {
            delete_seq: 4,
            requested_at_unix: 1_750_000_000,
            delete_at_unix: Some(1_800_000_000),
        };
        store.upsert_pen(pending).unwrap();

        let mut frozen = make_active_pen("fpen");
        frozen.status = PenLifecycleStatus::Frozen { equiv_seq: 5 };
        store.upsert_pen(frozen).unwrap();

        // Active pen resolves by both slug and 64-hex GroupId.
        assert_eq!(
            resolve_active_pen_group_id_hex(&store, "demo").unwrap(),
            active_gid
        );
        assert_eq!(
            resolve_active_pen_group_id_hex(&store, &active_gid).unwrap(),
            active_gid
        );

        // Unknown / inactive pens fail closed.
        assert!(resolve_active_pen_group_id_hex(&store, "missing").is_err());
        assert!(
            resolve_active_pen_group_id_hex(&store, "qpen")
                .unwrap_err()
                .to_string()
                .contains("quarantined")
        );
        assert!(
            resolve_active_pen_group_id_hex(&store, &quarantined_gid)
                .unwrap_err()
                .to_string()
                .contains("quarantined")
        );
        assert!(
            resolve_active_pen_group_id_hex(&store, "dpen")
                .unwrap_err()
                .to_string()
                .contains("pending deletion")
        );
        assert!(
            resolve_active_pen_group_id_hex(&store, "fpen")
                .unwrap_err()
                .to_string()
                .contains("frozen")
        );

        // Duplicate active slug fails closed, while explicit GroupId disambiguates.
        let dup = make_active_pen("demo");
        let dup_gid = dup.group_id.to_hex();
        store.upsert_pen(dup).unwrap();
        assert!(
            resolve_active_pen_group_id_hex(&store, "demo")
                .unwrap_err()
                .to_string()
                .contains("multiple active pens")
        );
        assert_eq!(
            resolve_active_pen_group_id_hex(&store, &dup_gid).unwrap(),
            dup_gid
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn events_errors_clearly_when_daemon_not_running_and_never_touches_locks() {
        use crate::daemon::{DAEMON_LOCK_FILE_NAME, is_daemon_lock_held};

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-events-nodmn-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        store.upsert_pen(make_active_pen("demo")).unwrap();
        drop(store);

        let ctx = CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json: true,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };
        let mut out = Vec::new();
        let err = run_events_to_writer(&ctx, Some("demo".to_owned()), &mut out, CancellationToken::new())
            .await
            .expect_err("must fail when hogman daemon is not running");
        let msg = err.to_string();
        #[cfg(unix)]
        assert!(
            msg.contains("hogman daemon") && msg.contains("ipc.sock"),
            "error must clearly mention hogman daemon / ipc.sock, got: {msg}"
        );
        #[cfg(not(unix))]
        assert!(
            msg.contains("ipc.sock") && msg.contains("not yet supported"),
            "non-Unix error must clearly mention ipc.sock / not yet supported, got: {msg}"
        );
        assert!(
            !state_dir.join(DAEMON_LOCK_FILE_NAME).exists() && !is_daemon_lock_held(&state_dir),
            "hogman events must never create or acquire daemon.lock"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_ipc_events_streams_filters_revokes_and_fails_on_eof_or_lag_without_api_sock() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        use crate::daemon::{
            DAEMON_EVENT_BUS_CAPACITY, DaemonConfig, DaemonRuntime, default_api_socket_path,
            developer_api_config_path,
        };

        /// Line-oriented `io::Write` that forwards every flushed line immediately over an
        /// unbounded channel so tests can verify real-time per-line flushing deterministically.
        struct ChannelLineWriter {
            buf: Vec<u8>,
            tx: tokio::sync::mpsc::UnboundedSender<String>,
            flushes: usize,
        }

        impl ChannelLineWriter {
            fn new() -> (Self, tokio::sync::mpsc::UnboundedReceiver<String>) {
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                (
                    Self {
                        buf: Vec::new(),
                        tx,
                        flushes: 0,
                    },
                    rx,
                )
            }
        }

        impl io::Write for ChannelLineWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                if !self.buf.is_empty() {
                    let s = String::from_utf8(std::mem::take(&mut self.buf))
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                    let _ = self.tx.send(s);
                }
                Ok(())
            }
        }

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-events-live-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let pen_a = make_active_pen("alpha");
        let pen_b = make_active_pen("beta");
        let gid_a = pen_a.group_id.to_hex();
        let gid_b = pen_b.group_id.to_hex();
        {
            let mut store = ClientStore::open(state_dir.clone()).unwrap();
            store.upsert_pen(pen_a).unwrap();
            store.upsert_pen(pen_b).unwrap();
        }

        // Start daemon strictly WITHOUT developer_api.json / api.sock!
        assert!(!developer_api_config_path(&state_dir).exists());
        let mut cfg = DaemonConfig::new(state_dir.clone());
        cfg.ipc_socket_path = Some(default_ipc_socket_path(&state_dir));
        cfg.allow_relay_disabled = true;
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        let daemon = DaemonRuntime::start(cfg).await.expect("start daemon");
        assert!(
            !default_api_socket_path(&state_dir).exists(),
            "api.sock must NOT exist for host-only hogman events"
        );

        let make_ctx = |json: bool| CliContext {
            state_dir: state_dir.clone(),
            using_default_state_dir: false,
            json,
            verbose: false,
            allow_insecure_http: false,
            password_file: None,
            config: HogmanConfig::default(),
        };

        // 1. `--pen alpha --json`: ignores pen beta events, streams pen alpha events in compact
        //    NDJSON flushed per line, and exits Ok(()) immediately after emitting target PenRevoked.
        {
            let ctx = make_ctx(true);
            let cancel = CancellationToken::new();
            let (mut writer, mut rx) = ChannelLineWriter::new();
            let task = tokio::spawn(async move {
                let res = run_events_to_writer(&ctx, Some("alpha".to_owned()), &mut writer, cancel)
                    .await;
                (res, writer.flushes)
            });

            // Wait briefly for subscription to connect, then emit mixed events.
            let bus = daemon.event_bus().clone();
            let mut got_dir = None;
            for _ in 0..40 {
                bus.publish(DaemonEvent::ShareUpdated {
                    pen: "beta".to_owned(),
                    group_id: gid_b.clone(),
                    share_slug: "other".to_owned(),
                    fqdn: "other--beta.p.hogpen.network".to_owned(),
                });
                bus.publish(DaemonEvent::DirectoryUpdated {
                    pen: "alpha".to_owned(),
                    group_id: gid_a.clone(),
                    owner_epoch: 1,
                    gmk_epoch: 2,
                    dir_seq: 3,
                    directory_etag: format_directory_etag(1, 2, 3),
                });
                if let Ok(Some(line)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
                    got_dir = Some(line);
                    break;
                }
            }
            let dir_line = got_dir.expect("must receive DirectoryUpdated for alpha");
            let dir_val: serde_json::Value = serde_json::from_str(dir_line.trim()).unwrap();
            assert_eq!(dir_val["type"], "directory_updated");
            assert_eq!(dir_val["pen"], "alpha");
            assert_eq!(dir_val["group_id"], gid_a);

            // Emit MemberJoined, ShareUpdated, MessageReceived for alpha + another ignored beta event.
            bus.publish(DaemonEvent::MemberJoined {
                pen: "beta".to_owned(),
                group_id: gid_b.clone(),
                peer_id: "dd".repeat(32),
                handle: "mallory".to_owned(),
                device_name: "box".to_owned(),
            });
            bus.publish(DaemonEvent::MemberJoined {
                pen: "alpha".to_owned(),
                group_id: gid_a.clone(),
                peer_id: "aa".repeat(32),
                handle: "alice".to_owned(),
                device_name: "laptop".to_owned(),
            });
            bus.publish(DaemonEvent::ShareUpdated {
                pen: "alpha".to_owned(),
                group_id: gid_a.clone(),
                share_slug: "web".to_owned(),
                fqdn: "web--alpha.p.hogpen.network".to_owned(),
            });
            bus.publish(DaemonEvent::MessageReceived {
                pen: "alpha".to_owned(),
                group_id: gid_a.clone(),
                kind: "dm".to_owned(),
                msg_id: "33".repeat(16),
                sender_peer_id: "bb".repeat(32),
                app: None,
                received_at_unix: 1_750_000_000,
            });
            bus.publish(DaemonEvent::PenRevoked {
                pen: "alpha".to_owned(),
                group_id: gid_a.clone(),
                reason: "kicked".to_owned(),
            });

            let mut received_types = Vec::new();
            while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                for line in chunk.lines() {
                    let v: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(
                        v["group_id"], gid_a,
                        "other-pen event leaked past --pen filter: {line}"
                    );
                    received_types.push(v["type"].as_str().unwrap().to_owned());
                }
                if received_types.last().map(String::as_str) == Some("pen_revoked") {
                    break;
                }
            }
            assert!(received_types.contains(&"member_joined".to_owned()));
            assert!(received_types.contains(&"share_updated".to_owned()));
            assert!(received_types.contains(&"message_received".to_owned()));
            assert_eq!(received_types.last().map(String::as_str), Some("pen_revoked"));

            let (res, flushes) = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap();
            res.expect("single-pen stream must exit Ok(()) cleanly after emitting PenRevoked");
            assert!(flushes >= 4, "must flush after every emitted line");
        }

        // 2. Omitting `--pen` (plain text): streams ALL pens AND stays open after PenRevoked
        //    for one pen, then exits cleanly Ok(()) on cancellation (SIGINT/SIGTERM).
        {
            let ctx = make_ctx(false);
            let cancel = CancellationToken::new();
            let cancel_trigger = cancel.clone();
            let (mut writer, mut rx) = ChannelLineWriter::new();
            let task = tokio::spawn(async move {
                run_events_to_writer(&ctx, None, &mut writer, cancel).await
            });

            let bus = daemon.event_bus().clone();
            let mut got_first = None;
            for _ in 0..40 {
                bus.publish(DaemonEvent::PenRevoked {
                    pen: "alpha".to_owned(),
                    group_id: gid_a.clone(),
                    reason: "left".to_owned(),
                });
                if let Ok(Some(line)) = tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
                    got_first = Some(line);
                    break;
                }
            }
            let first = got_first.expect("must receive PenRevoked for alpha");
            assert!(first.contains("[alpha] pen_revoked reason=left"));

            // Stream must remain open for pen beta!
            bus.publish(DaemonEvent::ShoutReceived {
                pen: "beta".to_owned(),
                group_id: gid_b.clone(),
                msg_id: "44".repeat(16),
                sender_peer_id: "cc".repeat(32),
                received_at_unix: 1_750_000_060,
            });
            let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .expect("stream without --pen must continue receiving other pens after PenRevoked");
            assert!(second.contains("[beta] shout_received"));

            cancel_trigger.cancel();
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .expect("cancellation must exit cleanly Ok(())");
        }

        // 3. Slow-reader lag disconnect (> 64 events) returns non-zero Err with resync guidance.
        {
            let ctx = make_ctx(true);
            let cancel = CancellationToken::new();
            let (mut writer, mut rx) = ChannelLineWriter::new();
            let task = tokio::spawn(async move {
                run_events_to_writer(&ctx, Some("beta".to_owned()), &mut writer, cancel).await
            });

            // Wait for subscription to be live by delivering 1 event first.
            let bus = daemon.event_bus().clone();
            let mut established = false;
            for _ in 0..40 {
                bus.publish(DaemonEvent::ShoutReceived {
                    pen: "beta".to_owned(),
                    group_id: gid_b.clone(),
                    msg_id: "55".repeat(16),
                    sender_peer_id: "cc".repeat(32),
                    received_at_unix: 1_750_000_100,
                });
                if tokio::time::timeout(Duration::from_millis(50), rx.recv())
                    .await
                    .is_ok_and(|opt| opt.is_some())
                {
                    established = true;
                    break;
                }
            }
            assert!(established, "subscription must establish before lag burst");

            // Overflow the 64-slot broadcast ring synchronously before server task wakes up.
            for i in 0..(DAEMON_EVENT_BUS_CAPACITY + 16) {
                bus.publish(DaemonEvent::ShoutReceived {
                    pen: "beta".to_owned(),
                    group_id: gid_b.clone(),
                    msg_id: format!("{i:032x}"),
                    sender_peer_id: "cc".repeat(32),
                    received_at_unix: 1_750_000_200 + i as i64,
                });
            }

            let err = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .expect_err("lag disconnect must return non-zero Err");
            assert!(
                err.to_string().contains(EVENT_STREAM_CLOSED_MSG),
                "unexpected lag error: {err}"
            );
        }

        // 4. Daemon shutdown (unexpected EOF) returns non-zero Err with resync guidance.
        {
            let ctx = make_ctx(true);
            let cancel = CancellationToken::new();
            let (mut writer, mut rx) = ChannelLineWriter::new();
            let task = tokio::spawn(async move {
                run_events_to_writer(&ctx, None, &mut writer, cancel).await
            });

            let bus = daemon.event_bus().clone();
            let mut established = false;
            for _ in 0..40 {
                bus.publish(DaemonEvent::ShareUpdated {
                    pen: "beta".to_owned(),
                    group_id: gid_b.clone(),
                    share_slug: "app".to_owned(),
                    fqdn: "app--beta.p.hogpen.network".to_owned(),
                });
                if tokio::time::timeout(Duration::from_millis(50), rx.recv())
                    .await
                    .is_ok_and(|opt| opt.is_some())
                {
                    established = true;
                    break;
                }
            }
            assert!(established, "subscription must establish before daemon shutdown");

            daemon.shutdown().await;
            let err = tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .expect_err("daemon shutdown EOF must return non-zero Err");
            assert!(
                err.to_string().contains(EVENT_STREAM_CLOSED_MSG),
                "unexpected shutdown EOF error: {err}"
            );
        }

        assert!(
            !developer_api_config_path(&state_dir).exists()
                && !default_api_socket_path(&state_dir).exists(),
            "developer_api.json and api.sock must remain absent throughout"
        );
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
