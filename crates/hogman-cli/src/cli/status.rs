//! Strictly local, read-only `hogman status [--pen <slug>] [--json]` (`#4664`, `#4665` §5).
//!
//! Security invariants:
//! - Strictly local & read-only: zero network calls, zero file creations, zero mutations.
//! - NEVER prints invite IDs, keys, secrets, tokens, vouchers, proxy credentials, or grant
//!   material in either human output or `--json`.
//! - Sanitizes all display names via `sanitize_device_name_for_render` and `sanitize_cli_display`.

use std::path::Path;

use serde::Serialize;

use crate::config::HogmanConfig;
pub(crate) use crate::ops::{
    check_local_owner_readonly, collect_pen_shares_readonly, resolve_pen_owner_info,
};
pub use crate::ops::{
    DeviceStatusSummary as DeviceStatusView, MemberStatusSummary as MemberStatusView,
    PenStatusSnapshot as PenStatusView, PendingNoticeStatusSummary as PendingNoticeStatusView,
    ShareStatusSummary as ShareStatusView,
};
use crate::state::{ClientStore, open_hot_keychain};

use super::CliContext;
use super::terminal::sanitize_cli_display;

/// Machine-readable JSON output for `hogman status --json` (strictly free of keys, secrets,
/// invite IDs, tokens, or grant material per `#4665` §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_channel: Option<String>,
    pub default_pen: Option<String>,
    pub state_dir: String,
    pub hot_key_backend: String,
    pub daemon_socket_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_socket_error: Option<String>,
    pub api_socket_ready: bool,
    pub dial_socket_ready: bool,
    pub pens: Vec<PenStatusView>,
}

/// Builds a strictly read-only [`StatusReport`] from local state + config (zero network calls,
/// zero file writes).
pub fn build_status_report(
    state_dir: &Path,
    config: &HogmanConfig,
    socket_path: &Path,
    pen_filter: Option<&str>,
) -> anyhow::Result<StatusReport> {
    let local = crate::ops::build_local_status_snapshot(state_dir, config, pen_filter)?;

    let (daemon_socket_ready, raw_socket_error) =
        crate::native_host::check_daemon_socket_status(socket_path);
    let daemon_socket_error = raw_socket_error.map(|e| sanitize_cli_display(&e));
    #[cfg(unix)]
    let (api_socket_ready, dial_socket_ready) = (
        crate::native_host::check_daemon_socket_status(&crate::daemon::default_api_socket_path(
            state_dir,
        ))
        .0,
        crate::native_host::check_daemon_socket_status(
            &crate::daemon::default_api_dial_socket_path(state_dir),
        )
        .0,
    );
    #[cfg(not(unix))]
    let (api_socket_ready, dial_socket_ready) = (false, false);

    Ok(StatusReport {
        client_channel: local.client_channel,
        default_pen: local.default_pen,
        state_dir: local.state_dir,
        hot_key_backend: local.hot_key_backend,
        daemon_socket_ready,
        daemon_socket_error,
        api_socket_ready,
        dial_socket_ready,
        pens: local.pens,
    })
}

/// Renders [`StatusReport`] for human terminal output.
pub fn render_status_plain(report: &StatusReport) -> String {
    render_status_with_color(report, false)
}

pub(crate) fn render_status_with_color(report: &StatusReport, use_color: bool) -> String {
    let mut out = String::new();
    let default_label = report.default_pen.as_deref().unwrap_or("(none)");
    let daemon_label = if report.daemon_socket_ready {
        super::style::ok("running", use_color)
    } else if let Some(ref err) = report.daemon_socket_error {
        super::style::error(
            &format!("socket error ({err}) — run `hogman doctor`"),
            use_color,
        )
    } else {
        super::style::warn("not running", use_color)
    };
    #[cfg(feature = "dev-client")]
    out.push_str(&format!(
        "Client:      {}\n",
        super::style::warn("hogman-dev (dev-client, non-prod)", use_color)
    ));
    out.push_str(&format!(
        "Default pen: {}\n",
        super::style::pen_name(default_label, use_color)
    ));
    out.push_str(&format!("State dir:   {}\n", report.state_dir));
    out.push_str(&format!("Hot keys:    {}\n", report.hot_key_backend));
    out.push_str(&format!("Daemon:      {daemon_label}\n"));

    if report.pens.is_empty() {
        out.push_str("\nNo pens configured locally. Run `hogman init` or `hogman knock`.\n");
        return out;
    }

    for pen in &report.pens {
        let owner_badge = if pen.is_owner {
            if pen.owner_key_custody.as_deref()
                == Some(crate::state::OwnerCustodyKind::PasswordSealed.as_str())
            {
                " [Owner · locked]"
            } else {
                " [Owner]"
            }
        } else {
            ""
        };
        out.push_str(&format!(
            "\nPen: {} ({}) — {}{owner_badge}\n",
            super::style::pen_name(&pen.pen_slug, use_color),
            pen.pen_apex,
            super::style::heading(&pen.status, use_color)
        ));
        let meta = format!(
            "  seq={}, owner_epoch={}, gmk_epoch={}",
            pen.head_seq, pen.owner_epoch, pen.gmk_epoch
        );
        out.push_str(&format!("{}\n", super::style::dim(&meta, use_color)));
        if let Some(ref owner_handle) = pen.owner_handle
            && !owner_handle.is_empty()
        {
            out.push_str(&format!(
                "  Owner: @{}\n",
                sanitize_cli_display(owner_handle)
            ));
        }
        if !pen.members_can_host {
            out.push_str("  Policy: members_can_host=off (new non-owner joins default to client-only)\n");
        }
        let push_note = |out: &mut String, prefix: &str, body: &str, cont: &str| {
            out.push_str(&super::style::wrap_indented(body, super::style::WRAP_WIDTH, prefix, cont));
            out.push('\n');
        };
        for rh in &pen.retired_handles {
            if let Some(exp) = rh.pending_restore_expires_at_unix {
                let prefix = format!("  {} ", super::style::warn("! Pending restore:", use_color));
                let body = format!(
                    "@{} (member_id {}, expires {}) — approve with `hogman inbox approve --pen {}` or cancel with `hogman pen restore {} --cancel --pen {}`",
                    rh.handle, rh.member_id, super::style::format_unix_brief(exp), pen.pen_slug, rh.handle, pen.pen_slug,
                );
                push_note(&mut out, &prefix, &body, "    ");
            }
        }
        if let Some(delete_seq) = pen.delete_seq {
            let when = pen
                .delete_at_unix
                .map(|ts| format!(", scheduled purge {}", super::style::format_unix_brief(ts)))
                .unwrap_or_default();
            let prefix = format!("  {} ", super::style::warn("! Pending deletion:", use_color));
            let body = format!(
                "delete_seq={delete_seq}{when} (72-hour freeze window) — cancel with `hogman pen cancel-delete {}`",
                pen.pen_slug
            );
            push_note(&mut out, &prefix, &body, "    ");
        }
        for err in &pen.errors {
            let prefix = format!("  {} ", super::style::error("! Error:", use_color));
            push_note(&mut out, &prefix, err, "    ");
        }
        for warn in &pen.warnings {
            let prefix = format!("  {} ", super::style::error("! Warning:", use_color));
            push_note(&mut out, &prefix, warn, "    ");
        }
        if !pen.orphaned_share_slugs.is_empty() {
            let prefix = format!("  {} ", super::style::warn("! Orphaned shares:", use_color));
            let body = format!(
                "{} (pinned host inactive; blocked from takeover until Owner reassigns):",
                pen.orphaned_share_slugs.join(", ")
            );
            push_note(&mut out, &prefix, &body, "    ");
            for slug in &pen.orphaned_share_slugs {
                out.push_str(&format!(
                    "    hogman share assign {slug} --device <host> --pen {}\n",
                    pen.pen_slug
                ));
            }
        }
        for note in &pen.staged_recovery_keys {
            let prefix = format!("  {} ", super::style::warn("! Staged recovery key:", use_color));
            push_note(&mut out, &prefix, &format!("{note} — run `hogman status --sync`"), "    ");
        }

        out.push('\n');
        if pen.members.is_empty() {
            out.push_str("  Members: (none synced yet)\n");
        } else {
            out.push_str("  Members:\n");
            let name_width = pen
                .members
                .iter()
                .flat_map(|m| m.devices.iter())
                .map(|d| d.device_name.chars().count())
                .max()
                .unwrap_or(0)
                .clamp(1, 32);
            let share_col_width = pen
                .members
                .iter()
                .flat_map(|m| m.devices.iter())
                .filter_map(|d| d.share_count)
                .map(|n| if n == 1 { 7 } else { format!("{n} shares").len() })
                .max()
                .unwrap_or(0);
            for member in &pen.members {
                out.push_str(&format!("    {}\n", member.handle));
                for dev in &member.devices {
                    let name_pad = name_width.saturating_sub(dev.device_name.chars().count());
                    let role_padded = format!("{:<8}", dev.role);
                    let mut parts = Vec::new();
                    if let Some(n) = dev.share_count {
                        parts.push(if n == 1 { "1 share".to_owned() } else { format!("{n} shares") });
                    }
                    if let Some(m) = dev.stream_service_count.filter(|&m| m > 0) {
                        parts.push(if m == 1 { "1 stream".to_owned() } else { format!("{m} streams") });
                    }
                    let shares_text = parts.join(", ");
                    let mut row = format!(
                        "      {}{}  [{}]  {role_padded}",
                        dev.device_name,
                        " ".repeat(name_pad),
                        dev.fingerprint,
                    );
                    if share_col_width > 0 {
                        if !shares_text.is_empty() {
                            row.push_str("  ");
                            row.push_str(&shares_text);
                            if dev.is_this_device {
                                row.push_str(&" ".repeat(share_col_width.saturating_sub(shares_text.len())));
                            }
                        } else if dev.is_this_device {
                            row.push_str(&" ".repeat(share_col_width + 2));
                        }
                    }
                    if dev.is_this_device {
                        row.push_str("  ");
                        row.push_str(&super::style::pen_name("← this device", use_color));
                    }
                    out.push_str(row.trim_end());
                    out.push('\n');
                }
            }
        }

        if !pen.shares.is_empty() {
            out.push_str("\n  Shares:\n");
            let slug_width = pen
                .shares
                .iter()
                .map(|s| s.share_slug.chars().count())
                .max()
                .unwrap_or(0)
                .clamp(1, 20);
            for share in &pen.shares {
                let slug_pad = slug_width.saturating_sub(share.share_slug.chars().count());
                let target = match share.url.as_deref() {
                    Some(u) => super::style::url(u, use_color),
                    None => format!("hogman connect --pen {} {}", pen.pen_slug, share.share_slug),
                };
                let host_desc = match share.host_handle.as_deref() {
                    Some(h) if !h.is_empty() => format!("@{h}/{}", share.host_device_name),
                    _ => share.host_device_name.clone(),
                };
                let mut meta_parts = vec![share.kind.to_owned(), host_desc];
                if share.hosted_by_this_device {
                    meta_parts.push("this device".to_owned());
                }
                if !share.grant_active {
                    meta_parts.push("cert grant pending".to_owned());
                }
                out.push_str(&format!(
                    "    {}{}  {}  ({})\n",
                    share.share_slug,
                    " ".repeat(slug_pad),
                    target,
                    meta_parts.join(", "),
                ));
            }
        }

        if !pen.pending_notices.is_empty() {
            out.push_str("\n  Pending notices:\n");
            let prefix = format!("    {} ", super::style::warn("! Notice:", use_color));
            for notice in &pen.pending_notices {
                let body = match notice.kind {
                    "new_member_device" => format!(
                        "new device \"{}\" [{}] was added to your account '{}'. If you did not request this, contact your pen owner.",
                        notice.device_name.as_deref().unwrap_or("device"),
                        notice.short_fingerprint.as_deref().unwrap_or("????-????"),
                        notice.handle.as_deref().unwrap_or("your account"),
                    ),
                    "new_member_device_overflow" => format!(
                        "{} additional new device(s) were added to your account (notice queue cap reached). If you did not request this, contact your pen owner.",
                        notice.overflow_count.unwrap_or(0),
                    ),
                    "hosting_enabled" => {
                        "hosting enabled for this device; run 'hogman share' to start.".to_owned()
                    }
                    other => other.to_owned(),
                };
                push_note(&mut out, &prefix, &body, "      ");
            }
        }

        if pen.self_revokes_since_gmk_rotation > 0 {
            let prefix = format!("  {} ", super::style::warn("! Notice:", use_color));
            let body = format!(
                "{} device(s) left via self-revocation since the last GMK rotation (gmk_epoch={}). Live access is revoked; metadata key clears at the next kick of a remaining device, or immediately via `hogman pen recover --pen {} --revoke-none` (or surgical `hogman pen recover --pen {}`; requires your 24-word recovery phrase and replaces the owner key).",
                pen.self_revokes_since_gmk_rotation, pen.gmk_epoch, pen.pen_slug, pen.pen_slug
            );
            out.push('\n');
            push_note(&mut out, &prefix, &body, "    ");
        }
    }
    out
}

pub(super) fn run_status(
    ctx: &CliContext,
    default_sock: &Path,
    pen: Option<String>,
) -> anyhow::Result<()> {
    if ctx.state_dir.join("pobox_doors.json").is_file() {
        match (
            ClientStore::open(ctx.state_dir.clone()),
            open_hot_keychain(&ctx.state_dir),
        ) {
            (Ok(store), Ok(keychain)) => {
                if let Err(err) = crate::ops::pobox_door::sweep_expired_doors(&store, &keychain) {
                    tracing::warn!(%err, "failed sweeping expired PO Box doors during status");
                }
            }
            (Err(err), _) => {
                tracing::warn!(%err, "failed opening ClientStore to sweep expired PO Box doors during status");
            }
            (_, Err(err)) => {
                tracing::warn!(%err, "failed opening hot keychain to sweep expired PO Box doors during status");
            }
        }
    }
    let report = build_status_report(&ctx.state_dir, &ctx.config, default_sock, pen.as_deref())?;
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!(
            "{}",
            render_status_with_color(&report, super::style::stdout_color(ctx.json))
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use hogman_dag::{
        AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey,
        EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GroupId, HostShareKind,
        HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, ShareDefinition, SigAlg,
        SignupAdmissionVoucher, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };
    use url::Url;

    use crate::state::{
        HotKeySlot, HotKeychainStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore,
        PenClientRecord, PenLifecycleStatus, open_hot_keychain, open_owner_vault,
    };

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .expect("rng");
            Self(std::env::temp_dir().join(format!("hm-status-{label}-{}", hex::encode(rnd))))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn status_is_strictly_readonly_on_nonexistent_and_populated_state_dir() {
        let work = TempDirGuard::new("readonly");
        let missing_dir = work.path().join("never-created");
        let sock = missing_dir.join("daemon.sock");

        let report =
            build_status_report(&missing_dir, &HogmanConfig::default(), &sock, None).unwrap();
        assert!(report.pens.is_empty());
        assert_eq!(report.default_pen, None);
        assert!(!report.daemon_socket_ready);
        assert!(!report.api_socket_ready);
        assert!(!report.dial_socket_ready);
        assert!(
            !missing_dir.exists(),
            "hogman status MUST NOT create missing state_dir"
        );

        // Create a populated minimal state_dir WITHOUT .state.lock, keys/, logs/, pending/, invites/.
        let min_dir = work.path().join("minimal");
        std::fs::create_dir_all(&min_dir).unwrap();
        let before_entries: BTreeSet<_> = std::fs::read_dir(&min_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let report2 = build_status_report(
            &min_dir,
            &HogmanConfig::default(),
            &min_dir.join("d.sock"),
            None,
        )
        .unwrap();
        assert!(report2.pens.is_empty());
        let after_entries: BTreeSet<_> = std::fs::read_dir(&min_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            before_entries, after_entries,
            "hogman status MUST NOT create lockfiles or subdirectories"
        );
    }

    #[test]
    fn status_renders_members_devices_and_excludes_all_secrets() {
        let work = TempDirGuard::new("secrets");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let hot = open_hot_keychain(&state_dir).unwrap();
        let owner = open_owner_vault(&state_dir).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let owner_dev = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let server_dev = Ed25519SecretKey::generate().unwrap();
        let server_kem = HybridKemKeyPair::generate().unwrap();
        let server_ek = server_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        owner
            .store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                sk_owner.as_bytes(),
            )
            .unwrap();
        hot
            .store_hot_secret(
                &HotKeySlot::PenGmk(gid),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                gmk.as_bytes(),
            )
            .unwrap();

        let grant_id = GrantId::from_bytes([0x77; 16]);

        let mut dir = DirectorySnapshot {
            pen_name: "Home Pen".to_owned(),
            pen_slug: "homepen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "macbook-pro".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            server_dev.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas-box".to_owned(),
                member_id: None,
            },
        );
        dir.shares.insert(
            "photos--homepen".to_owned(),
            ShareDefinition {
                share_slug: "photos".to_owned(),
                host_pubkey: server_dev.public_key(),
                display_name: "Photos".to_owned(),
                grant_id: Some(grant_id),
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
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
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: owner_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek.clone(),
                initial_device_pop: sign_device_pop(&owner_dev, &gid, &owner_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(&gmk, &owner_ek, &gid, 1, 1, &owner_dev.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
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
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_srv = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: server_dev.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: server_ek.clone(),
                device_pop: sign_device_pop(&server_dev, &gid, &server_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &server_ek, &gid, 1, 1, &server_dev.public_key())
                    .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_srv, None).unwrap();

        // Inject hostile ANSI + BiDi sequences into the cached local directory to prove
        // `hogman status` sanitizes untrusted display names defensively at render time!
        let mut cached_dir = dir;
        cached_dir
            .members
            .get_mut(&owner_dev.public_key())
            .unwrap()
            .device_name = "mac\x1b[31mbook\u{202E}pro".to_owned();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "homepen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(cached_dir),
        );
        rec.record_verified_authority_head(&state);
        rec.directory_seq = 1;
        rec.admission_voucher = Some(SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: "homepen".to_owned(),
            tier: "free".to_owned(),
            issued_at: now,
            expires_at: now + 3600,
            nonce: "VOUCHER_SECRET_NONCE_999".to_owned(),
            signature_hex: "VOUCHER_SECRET_SIG_888".to_owned(),
        });
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        // Add a second pen in pending-approval (head_seq == 0) and a third in Quarantined state.
        let pending_gid = GroupId::from_bytes([0x22; 32]);
        let pending_rec = PenClientRecord::new_active(
            pending_gid,
            EntryHash::from_bytes([0x23; 32]),
            "pendingpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            0,
            0,
            EntryHash::ZERO,
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            None,
        );
        store.upsert_pen(pending_rec).unwrap();

        let q_gid = GroupId::from_bytes([0x33; 32]);
        let mut q_rec = PenClientRecord::new_active(
            q_gid,
            EntryHash::from_bytes([0x34; 32]),
            "kickedpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            owner_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            9,
            EntryHash::from_bytes([0x35; 32]),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            None,
        );
        q_rec.status = PenLifecycleStatus::Quarantined {
            revoked_at_seq: Some(9),
            reason: "revoked_secret_detail".to_owned(),
            webview_cache_purged: true,
        };
        store.upsert_pen(q_rec).unwrap();

        let cfg = HogmanConfig {
            default_pen: Some("homepen".to_owned()),
            proxy: Some("https://proxyuser:TOPSECRET_PROXY_PASS@proxy.example:8443".to_owned()),
            ..Default::default()
        };

        let report =
            build_status_report(&state_dir, &cfg, &state_dir.join("daemon.sock"), None).unwrap();
        assert_eq!(report.default_pen.as_deref(), Some("homepen"));
        assert_eq!(report.pens.len(), 3);

        let home = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "homepen")
            .unwrap();
        assert_eq!(home.status, "active");
        assert_eq!(home.group_id, gid.to_hex());
        assert_eq!(home.this_peer_id, owner_dev.public_key().to_hex());
        assert!(home.is_owner);
        assert_eq!(home.head_seq, 2);
        assert_eq!(home.owner_epoch, 1);
        assert_eq!(home.gmk_epoch, 1);
        assert_eq!(home.dir_seq, 1);
        assert_eq!(home.directory_etag, "1:1:1");
        assert_eq!(home.members.len(), 2);

        let alice = home.members.iter().find(|m| m.handle == "alice").unwrap();
        assert_eq!(alice.devices.len(), 1);
        assert!(alice.devices[0].is_this_device);
        assert_eq!(alice.devices[0].role, "personal");
        assert_eq!(alice.devices[0].fingerprint.len(), 9); // XXXX-XXXX
        assert_eq!(alice.devices[0].peer_id, owner_dev.public_key().to_hex());

        let bob = home.members.iter().find(|m| m.handle == "bob").unwrap();
        assert_eq!(bob.devices[0].role, "SERVER");
        assert_eq!(bob.devices[0].share_count, Some(1));
        assert_eq!(bob.devices[0].peer_id, server_dev.public_key().to_hex());

        let pending = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "pendingpen")
            .unwrap();
        assert_eq!(pending.status, "pending approval");

        let kicked = report
            .pens
            .iter()
            .find(|p| p.pen_slug == "kickedpen")
            .unwrap();
        assert_eq!(kicked.status, "quarantined");

        // Filter by `--pen homepen`.
        let filtered = build_status_report(
            &state_dir,
            &cfg,
            &state_dir.join("daemon.sock"),
            Some("homepen"),
        )
        .unwrap();
        assert_eq!(filtered.pens.len(), 1);
        assert_eq!(filtered.pens[0].pen_slug, "homepen");

        // #4665 §5 [MUST]: Verify NEITHER plain text NOR JSON leaks ANY secret, private key,
        // owner pubkey, invite ID, grant ID, voucher, proxy password, or raw ANSI/BiDi sequences,
        // and human-readable plain text keeps short fingerprints instead of full 64-hex peer_ids
        // or group_ids (while `--json` intentionally exposes `group_id`, `this_peer_id`, and
        // device `peer_id` for developer CLI/API workflows).
        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();

        assert!(
            plain.contains("  Owner: @alice\n"),
            "plain hogman status should display Owner: @<handle> when known:\n{plain}"
        );
        assert!(
            !plain.contains(&gid.to_hex())
                && !plain.contains(&owner_dev.public_key().to_hex())
                && !plain.contains(&server_dev.public_key().to_hex()),
            "human-readable hogman status table must keep short fingerprints only:\n{plain}"
        );
        let parsed_json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let home_json = parsed_json["pens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pen_slug"] == "homepen")
            .unwrap();
        assert_eq!(home_json["group_id"], gid.to_hex());
        assert_eq!(home_json["this_peer_id"], owner_dev.public_key().to_hex());
        assert_eq!(home_json["dir_seq"], 1);
        assert_eq!(home_json["directory_etag"], "1:1:1");
        let emitted_peer_ids: Vec<&str> = home_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|m| m["devices"].as_array().unwrap())
            .map(|d| d["peer_id"].as_str().expect("peer_id string in status --json"))
            .collect();
        assert!(emitted_peer_ids.contains(&owner_dev.public_key().to_hex().as_str()));
        assert!(emitted_peer_ids.contains(&server_dev.public_key().to_hex().as_str()));

        let forbidden = [
            hex::encode(sk_owner.as_bytes()),
            sk_owner.public_key().to_hex(),
            hex::encode(gmk.as_bytes()),
            grant_id.to_hex(),
            "VOUCHER_SECRET_NONCE_999".to_owned(),
            "VOUCHER_SECRET_SIG_888".to_owned(),
            "proxyuser".to_owned(),
            "TOPSECRET_PROXY_PASS".to_owned(),
            "\x1b".to_owned(),
            "\u{202E}".to_owned(),
        ];
        for secret in &forbidden {
            assert!(
                !plain.contains(secret.as_str()),
                "hogman status plain output MUST NOT contain secret {secret:?}:\n{plain}"
            );
            assert!(
                !json.contains(secret.as_str()),
                "hogman status --json output MUST NOT contain secret {secret:?}:\n{json}"
            );
        }
    }

    #[test]
    fn status_reports_staged_recovery_keys_without_leaking_secrets() {
        let work = TempDirGuard::new("staged");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let kc = open_owner_vault(&state_dir).unwrap();

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x33; 32]),
            "stagedpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x33; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let clean = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(clean.pens[0].staged_recovery_keys.is_empty());

        let staged_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        let staged_kem = HybridKemKeyPair::generate().unwrap();
        crate::ops::store_pending_owner_secret_key(&kc, gid, 2, &staged_sk).unwrap();
        crate::ops::store_pending_owner_kem_keypair(&kc, gid, 4, &staged_kem).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let notes = &report.pens[0].staged_recovery_keys;
        assert_eq!(notes.len(), 2);
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_key") && n.contains("owner_epoch=2"))
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_kem_key") && n.contains("owner_epoch=4"))
        );

        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();
        let sk_hex = hex::encode(staged_sk.as_bytes());
        assert!(!plain.contains(&sk_hex) && !json.contains(&sk_hex));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn status_warns_on_corrupt_and_unreadable_staged_recovery_keys() {
        let work = TempDirGuard::new("staged-corrupt");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x33; 32]),
            "corruptpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x33; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let sk_path = keys_dir.join(format!(
            "{}.key",
            OwnerKeySlot::PendingOwnerSigningKey(gid).slot_id()
        ));
        std::fs::write(&sk_path, [0xde, 0xad]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[cfg(unix)]
        {
            let kem_path = keys_dir.join(format!(
                "{}.key",
                OwnerKeySlot::PendingOwnerHybridKem(gid).slot_id()
            ));
            let target = state_dir.join("missing-target");
            std::os::unix::fs::symlink(&target, &kem_path).unwrap();
        }

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let notes = &report.pens[0].staged_recovery_keys;
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_key") && n.contains("corrupt or truncated")),
            "notes={notes:?}"
        );
        #[cfg(unix)]
        assert!(
            notes
                .iter()
                .any(|n| n.contains("pending_owner_kem_key")
                    && n.contains("could not be read safely")),
            "notes={notes:?}"
        );
        let plain = render_status_plain(&report);
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn status_surfaces_corrupt_authority_log_and_corrupt_owner_key_warnings() {
        let work = TempDirGuard::new("corrupt-log-key");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let keys_dir = state_dir.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keys_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let gid = GroupId::generate().unwrap();
        let pk = hogman_dag::Ed25519SecretKey::generate()
            .unwrap()
            .public_key();
        let rec = crate::state::PenClientRecord::new_active(
            gid,
            hogman_dag::EntryHash([0x44; 32]),
            "warnpen".to_owned(),
            "pens.example".to_owned(),
            pk,
            pk,
            pk,
            1,
            1,
            1,
            1,
            hogman_dag::EntryHash([0x44; 32]),
            Url::parse("https://registry.example").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();

        let log_path = store.authority_log_path(&gid);
        std::fs::write(&log_path, b"not-valid-cbor").unwrap();
        let owner_key_path = keys_dir.join(format!(
            "{}.key",
            OwnerKeySlot::OwnerSigningKey(gid).slot_id()
        ));
        std::fs::write(&owner_key_path, [0x11, 0x22, 0x33]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&owner_key_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let warnings = &report.pens[0].warnings;
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("authority log") && w.contains("failed to load")),
            "expected authority log warning, got: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("owner key file") && w.contains("corrupt or truncated")),
            "expected owner key warning, got: {warnings:?}"
        );
        let plain = render_status_plain(&report);
        assert!(plain.contains("! Warning:"));
    }

    #[cfg(unix)]
    #[test]
    fn status_reports_api_and_dial_socket_readiness_strictly_readonly() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let work = TempDirGuard::new("ad");
        let state_dir = work.path().to_path_buf();
        let api_dir = crate::daemon::default_api_socket_dir(&state_dir);
        std::fs::create_dir_all(&api_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&api_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let api_sock = crate::daemon::default_api_socket_path(&state_dir);
        let dial_sock = crate::daemon::default_api_dial_socket_path(&state_dir);

        let r0 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(!r0.api_socket_ready);
        assert!(!r0.dial_socket_ready);

        let _l_api = UnixListener::bind(&api_sock).unwrap();
        std::fs::set_permissions(&api_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _l_dial = UnixListener::bind(&dial_sock).unwrap();
        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o644)).unwrap();

        let r1 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(r1.api_socket_ready);
        assert!(
            !r1.dial_socket_ready,
            "0644 dial.sock MUST fail closed as not ready"
        );

        std::fs::set_permissions(&dial_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r2 = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(r2.api_socket_ready);
        assert!(r2.dial_socket_ready);
    }

    #[test]
    fn status_emits_zero_cert_grant_expiry_warnings_for_legacy_past_expiry_grant_and_reports_hot_key_backend() {
        use crate::state::{
            OwnerKeySlot, hot_key_backend_name, open_owner_vault, seal_active_hgo1_bundle,
        };
        use hogman_dag::{IssueCertGrantOp, sign_acme_root_grant};

        fn build_case(sealed: bool, remaining_days: i64) -> (StatusReport, GrantId, Ed25519PublicKey) {
            let work = TempDirGuard::new("sealed-grant");
            let state_dir = work.path().join("state");
            let mut store = ClientStore::open(state_dir.clone()).unwrap();

            let sk_owner = Ed25519SecretKey::generate().unwrap();
            let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let host_sk = Ed25519SecretKey::generate().unwrap();
            let host_kem = HybridKemKeyPair::generate().unwrap();
            let host_ek = host_kem.public_key().unwrap();
            let gmk = Gmk::generate().unwrap();
            let now = crate::ops::unix_now_secs();
            let dir = DirectorySnapshot {
                pen_name: "Seal Pen".to_owned(),
                pen_slug: "sealpen".to_owned(),
                ..Default::default()
            };
            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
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
                    pk_recovery: rb.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rb.ek_recovery.clone(),
                    enc_dk_recovery: rb.enc_dk_recovery,
                    initial_device_pubkey: host_sk.public_key(),
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_ek.clone(),
                    initial_device_pop: sign_device_pop(&host_sk, &gid, &host_ek).unwrap(),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(
                        &gmk,
                        &host_ek,
                        &gid,
                        1,
                        1,
                        &host_sk.public_key(),
                    )
                    .unwrap(),
                    recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                        .unwrap(),
                    key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                    directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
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
            .sign(&sk_owner)
            .unwrap();
            let mut state = AuthorityState::from_genesis(genesis).unwrap();

            let grant_id = GrantId::generate().unwrap();
            let exp = now + remaining_days * 86_400;
            let grant_entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: gid,
                seq: 2,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: host_sk.public_key(),
                    expires_at_unix: exp,
                    ns1_grant_sig: sign_acme_root_grant(
                        &sk_owner,
                        &gid,
                        1,
                        &grant_id,
                        &host_sk.public_key(),
                        exp,
                    ),
                }),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(grant_entry, None).unwrap();

            let mut rec = PenClientRecord::new_active(
                gid,
                state.genesis_hash(),
                "sealpen".to_owned(),
                hogman_dag::DEFAULT_PEN_APEX.to_owned(),
                host_sk.public_key(),
                sk_owner.public_key(),
                rb.pk_recovery,
                1,
                1,
                1,
                state.head_seq(),
                state.head_hash(),
                Url::parse("https://registry.hogman.example").unwrap(),
                Vec::new(),
                Some(dir),
            );
            rec.owner_vault_sealed = sealed;
            rec.cached_host_shares.insert(
                host_sk.public_key(),
                vec![hogman_dag::HostShareEntry {
                    slug: "app".to_owned(),
                    display_name: Some("App".to_owned()),
                    kind: hogman_dag::HostShareKind::Web,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            );
            store.upsert_pen(rec).unwrap();
            store.save_pen_authority_log(&state).unwrap();

            let vault = open_owner_vault(&state_dir).unwrap();
            if sealed {
                let sealed_bytes =
                    seal_active_hgo1_bundle(gid, &sk_owner, None, "status-sealed-grant-pw-123")
                        .unwrap();
                vault
                    .write_sealed_active_owner_vault(gid, &sealed_bytes)
                    .unwrap();
            } else {
                vault
                    .store_owner_secret(
                        &OwnerKeySlot::OwnerSigningKey(gid),
                        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                        sk_owner.as_bytes(),
                    )
                    .unwrap();
            }

            let report = build_status_report(
                &state_dir,
                &HogmanConfig::default(),
                &state_dir.join("daemon.sock"),
                None,
            )
            .unwrap();
            (report, grant_id, host_sk.public_key())
        }

        // D-135 Design A: CertGrants last until revoked; status emits zero grant-expiry warnings
        // or errors even on a sealed active-owner pen with a legacy near-expiry or past-expiry `> 0` grant.
        let (unsealed_3d, _, _) = build_case(false, 3);
        assert_eq!(unsealed_3d.hot_key_backend, hot_key_backend_name());
        assert!(unsealed_3d.pens[0].errors.is_empty());
        assert!(unsealed_3d.pens[0].warnings.is_empty());

        let (sealed_past, grant_id, host_pk) = build_case(true, -5);
        assert!(
            sealed_past.pens[0].errors.is_empty(),
            "legacy past-expiry grant must emit zero status errors: {:?}",
            sealed_past.pens[0].errors
        );
        assert!(
            sealed_past.pens[0].warnings.is_empty(),
            "legacy past-expiry grant must emit zero status warnings: {:?}",
            sealed_past.pens[0].warnings
        );

        let plain = render_status_plain(&sealed_past);
        let json = serde_json::to_string_pretty(&sealed_past).unwrap();
        assert!(
            plain.contains(&format!("Hot keys:    {}\n", hot_key_backend_name())),
            "plain=\n{plain}"
        );
        assert!(
            !plain.contains("hogman pen renew") && !plain.contains("CertGrant"),
            "status plain output must omit grant expiry/renewal warnings:\n{plain}"
        );
        assert!(
            !plain.contains(&grant_id.to_hex()) && !json.contains(&grant_id.to_hex()),
            "grant_id must never appear in status output"
        );
        assert!(!plain.contains(&host_pk.to_hex()));
        assert!(!json.contains("cert_grant_status"));
    }

    #[test]
    fn status_renders_clickable_web_folder_urls_and_game_connect_without_secrets() {
        use hogman_dag::{
            HostShareEntry, IssueCertGrantOp, StreamProto, sign_acme_root_grant,
        };

        let work = TempDirGuard::new("shares-urls");
        let state_dir = work.path().join("state");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_dev = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let other_host = Ed25519SecretKey::generate().unwrap();
        let other_kem = HybridKemKeyPair::generate().unwrap();
        let other_ek = other_kem.public_key().unwrap();
        let inactive_host = Ed25519SecretKey::generate().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        let grant_id = GrantId::from_bytes([0x88; 16]);
        let mut dir = DirectorySnapshot {
            pen_name: "Home Pen".to_owned(),
            pen_slug: "homepen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            host_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "mac-studio".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            other_host.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas-box".to_owned(),
                member_id: None,
            },
        );
        dir.shares.insert(
            "pendingweb--homepen".to_owned(),
            ShareDefinition {
                share_slug: "pendingweb".to_owned(),
                host_pubkey: other_host.public_key(),
                display_name: "Pending Web".to_owned(),
                grant_id: Some(grant_id),
            },
        );
        dir.shares.insert(
            "orphanweb--homepen".to_owned(),
            ShareDefinition {
                share_slug: "orphanweb".to_owned(),
                host_pubkey: inactive_host.public_key(),
                display_name: "Orphan Web".to_owned(),
                grant_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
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
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: sign_device_pop(&host_dev, &gid, &host_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_ek, &gid, 1, 1, &host_dev.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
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
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_other = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: other_host.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: other_ek.clone(),
                device_pop: sign_device_pop(&other_host, &gid, &other_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &other_ek, &gid, 1, 1, &other_host.public_key())
                    .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_other, None).unwrap();

        // Issue active CertGrant ONLY for `host_dev` (`other_host` has no CertGrant).
        let exp = now + 30 * 86_400;
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_dev.public_key(),
                expires_at_unix: exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &grant_id,
                    &host_dev.public_key(),
                    exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(grant_entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "homepen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            host_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.record_verified_authority_head(&state);
        rec.orphaned_share_slugs = BTreeSet::from(["orphanweb".to_owned()]);
        rec.host_shares_pins
            .insert(host_dev.public_key(), (state.gmk_epoch(), 1));
        rec.cached_host_shares.insert(
            host_dev.public_key(),
            vec![
                HostShareEntry {
                    slug: "photos".to_owned(),
                    display_name: Some("Photos".to_owned()),
                    kind: HostShareKind::Web,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "docs".to_owned(),
                    display_name: Some("Docs".to_owned()),
                    kind: HostShareKind::Folder,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "mcraft".to_owned(),
                    display_name: Some("Minecraft".to_owned()),
                    kind: HostShareKind::Stream,
                    stream_proto: Some(StreamProto::TcpUdp),
                    default_port: Some(25565),
                    stream_http_identity: false,
                    stream_allow_relay: false,
                },
                HostShareEntry {
                    slug: "internalrpc".to_owned(),
                    display_name: Some("Internal RPC".to_owned()),
                    kind: HostShareKind::Stream,
                    stream_proto: None,
                    default_port: None,
                    stream_http_identity: true,
                    stream_allow_relay: false,
                },
            ],
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let pen = &report.pens[0];
        let slugs: Vec<&str> = pen.shares.iter().map(|s| s.share_slug.as_str()).collect();
        assert_eq!(slugs, vec!["docs", "pendingweb", "photos"]);
        // Both `mcraft` (Game/UDP+TCP listener) and `internalrpc` (Stream/TCP listener) are
        // counted as listeners (`stream_service_count`), NEVER as browser Shares.
        let alice_dev = pen
            .members
            .iter()
            .flat_map(|m| m.devices.iter())
            .find(|d| d.is_this_device)
            .expect("local host device present");
        assert_eq!(alice_dev.share_count, Some(2));
        assert_eq!(alice_dev.stream_service_count, Some(2));

        let photos = pen.shares.iter().find(|s| s.share_slug == "photos").unwrap();
        assert_eq!(photos.kind, "web");
        assert_eq!(
            photos.url.as_deref(),
            Some("https://photos--homepen.p.hogpen.network/")
        );
        assert!(photos.grant_active);
        assert!(photos.hosted_by_this_device);

        let docs = pen.shares.iter().find(|s| s.share_slug == "docs").unwrap();
        assert_eq!(docs.kind, "folder");
        assert_eq!(
            docs.url.as_deref(),
            Some("https://docs--homepen.p.hogpen.network/")
        );
        assert!(docs.grant_active);

        let pending = pen
            .shares
            .iter()
            .find(|s| s.share_slug == "pendingweb")
            .unwrap();
        assert_eq!(pending.kind, "web");
        assert!(!pending.grant_active);
        assert_eq!(pending.host_handle.as_deref(), Some("bob"));

        let plain = render_status_plain(&report);
        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(plain.contains("  Shares:\n"), "plain=\n{plain}");
        assert!(
            plain.contains("https://photos--homepen.p.hogpen.network/"),
            "plain=\n{plain}"
        );
        assert!(
            plain.contains("https://docs--homepen.p.hogpen.network/"),
            "plain=\n{plain}"
        );
        assert!(
            plain.contains("2 shares, 2 streams"),
            "plain should summarize listener count alongside shares:\n{plain}"
        );
        assert!(
            !plain.contains("https://mcraft--homepen"),
            "Game listener must NEVER render https:// URL:\n{plain}"
        );
        assert!(
            !plain.contains("mcraft"),
            "Game listener must be excluded from browser Shares:\n{plain}"
        );
        assert!(
            !plain.contains("internalrpc"),
            "Stream listener must be excluded from browser Shares:\n{plain}"
        );
        assert!(
            plain.contains("cert grant pending"),
            "directory-only share should note pending cert grant:\n{plain}"
        );

        // Zero grant_id or 64-hex host_pubkey in shares JSON or plain output!
        assert!(!plain.contains(&grant_id.to_hex()) && !json.contains(&grant_id.to_hex()));
        assert!(!plain.contains(&host_dev.public_key().to_hex()));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let shares_json_str = serde_json::to_string(&parsed["pens"][0]["shares"]).unwrap();
        assert!(!shares_json_str.contains(&host_dev.public_key().to_hex()));
        assert!(!shares_json_str.contains(&other_host.public_key().to_hex()));
        assert!(!shares_json_str.contains(&grant_id.to_hex()));
        assert!(!shares_json_str.contains("https://mcraft--homepen"));
    }

    #[test]
    fn v0215_status_exposes_phase_b_fields_idle_host_zero_grant_warnings_and_conflict_warnings() {
        use hogman_dag::{HostShareEntry, IssueCertGrantOp, sign_acme_root_grant};

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let state_dir = std::env::temp_dir().join(format!("hm-status-v0215-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let mut store = ClientStore::open(state_dir.clone()).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let host_a = Ed25519SecretKey::generate().unwrap();
        let host_a_kem = HybridKemKeyPair::generate().unwrap();
        let host_a_ek = host_a_kem.public_key().unwrap();
        let host_b = Ed25519SecretKey::generate().unwrap();
        let host_b_kem = HybridKemKeyPair::generate().unwrap();
        let host_b_ek = host_b_kem.public_key().unwrap();
        let gmk = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();

        let mut dir = DirectorySnapshot {
            pen_name: "Phase B Pen".to_owned(),
            pen_slug: "phasebpen".to_owned(),
            members_can_host: false,
            handles_exhausted_at_unix: Some(1_780_000_000),
            ..Default::default()
        };
        dir.members.insert(
            host_a.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "mac".to_owned(),
                member_id: Some([0x11u8; 16]),
            },
        );
        dir.members.insert(
            host_b.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "nas".to_owned(),
                member_id: Some([0x22u8; 16]),
            },
        );
        dir.retired_handles.insert("former".to_owned(), [0x33u8; 16]);

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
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
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: host_a.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_a_ek.clone(),
                initial_device_pop: sign_device_pop(&host_a, &gid, &host_a_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk, &host_a_ek, &gid, 1, 1, &host_a.public_key())
                    .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(&gmk, &gid, 1, 1, 1, &sk_owner.public_key(), &dir)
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
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_b = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: host_b.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: host_b_ek.clone(),
                device_pop: sign_device_pop(&host_b, &gid, &host_b_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(&gmk, &host_b_ek, &gid, 1, 1, &host_b.public_key()).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_b, None).unwrap();

        // Issue expiring (3-day) CertGrants on idle host_a (zero HTTPS shares!) and active host_b (long grant).
        let ga_id = GrantId::generate().unwrap();
        let ga_exp = now + 3 * 86_400;
        let ga_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: ga_id,
                host_pubkey: host_a.public_key(),
                expires_at_unix: ga_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &ga_id,
                    &host_a.public_key(),
                    ga_exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(ga_entry, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "phasebpen".to_owned(),
            hogman_dag::DEFAULT_PEN_APEX.to_owned(),
            host_a.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.hogman.example").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.owner_vault_sealed = true;
        store.upsert_pen(rec.clone()).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        // 1. Sealed host_a with legacy 3-day grant and ZERO HTTPS shares -> 0 grant errors!
        let report_idle = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let pen = &report_idle.pens[0];
        assert!(pen.member_ids_active);
        assert!(pen.handles_exhausted);
        assert_eq!(pen.handles_exhausted_at_unix, Some(1_780_000_000));
        assert!(!pen.members_can_host);
        assert_eq!(pen.retired_handles.len(), 1);
        assert_eq!(pen.retired_handles[0].handle, "former");
        assert_eq!(pen.retired_handles[0].member_id, "33".repeat(16));
        assert!(pen.errors.is_empty());
        assert!(
            pen.warnings
                .iter()
                .any(|w| w.contains("retired handles reached")
                    && w.contains("latched 2026-05-28")
                    && w.contains("--clear-retired-handles")),
            "expected handles_exhausted warning: {:?}",
            pen.warnings
        );

        // 2. Multi-host unpinned share conflict -> surfaced in status warnings!
        let gb_id = GrantId::generate().unwrap();
        let gb_exp = now + 80 * 86_400;
        let gb_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 4,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gb_id,
                host_pubkey: host_b.public_key(),
                expires_at_unix: gb_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    1,
                    &gb_id,
                    &host_b.public_key(),
                    gb_exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(gb_entry, None).unwrap();
        let web_entry = HostShareEntry {
            slug: "plex".to_owned(),
            display_name: None,
            kind: HostShareKind::Web,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        rec.record_verified_authority_head(&state);
        rec.cached_host_shares
            .insert(host_a.public_key(), vec![web_entry.clone()]);
        rec.cached_host_shares
            .insert(host_b.public_key(), vec![web_entry]);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report_conflict = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        assert!(
            report_conflict.pens[0]
                .warnings
                .iter()
                .any(|w| w.contains("plex") && w.contains("hogman share assign")),
            "expected share conflict warning: {:?}",
            report_conflict.pens[0].warnings
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn status_json_exposes_this_identity_convenience_fields_and_zero_stream_count_on_hosts() {
        let tmp = TempDirGuard::new("status-dx-fields");
        let state_dir = tmp.0.clone();
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let host_dev = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let personal_dev = Ed25519SecretKey::generate().unwrap();
        let personal_kem = HybridKemKeyPair::generate().unwrap();
        let personal_ek = personal_kem.public_key().unwrap();
        let alice_mid = [0x42u8; 16];
        let bob_mid = [0x77u8; 16];

        let mut dir = DirectorySnapshot {
            pen_name: "DX Pen".to_owned(),
            pen_slug: "dxpen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            host_dev.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-srv".to_owned(),
                member_id: Some(alice_mid),
            },
        );
        dir.members.insert(
            personal_dev.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: Some(bob_mid),
            },
        );

        let now = crate::ops::unix_now_secs();
        let genesis = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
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
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery,
                initial_device_pubkey: host_dev.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek.clone(),
                initial_device_pop: sign_device_pop(&host_dev, &gid, &host_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &host_ek,
                    &gid,
                    1,
                    1,
                    &host_dev.public_key(),
                )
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
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        let add_bob = UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: personal_dev.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: personal_ek.clone(),
                device_pop: sign_device_pop(&personal_dev, &gid, &personal_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(
                    &gmk,
                    &personal_ek,
                    &gid,
                    1,
                    1,
                    &personal_dev.public_key(),
                )
                .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add_bob, None).unwrap();

        let mut rec = PenClientRecord::new_active(
            gid,
            state.genesis_hash(),
            "dxpen".to_owned(),
            "p.hogpen.network".to_owned(),
            host_dev.public_key(),
            sk_owner.public_key(),
            rb.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example.test").unwrap(),
            Vec::new(),
            Some(dir),
        );
        rec.is_host = true;
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        let report = build_status_report(
            &state_dir,
            &HogmanConfig::default(),
            &state_dir.join("daemon.sock"),
            None,
        )
        .unwrap();
        let json_val: serde_json::Value = serde_json::to_value(&report).unwrap();
        let pen_json = &json_val["pens"][0];

        assert_eq!(pen_json["this_handle"], "alice");
        assert_eq!(pen_json["this_member_id"], hex::encode(alice_mid));
        assert_eq!(pen_json["this_is_host"], true);
        assert_eq!(pen_json["stream_service_count"], 0);

        let alice_dev = pen_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["handle"] == "alice")
            .unwrap()["devices"][0]
            .clone();
        assert_eq!(alice_dev["is_host"], true);
        assert_eq!(
            alice_dev["stream_service_count"], 0,
            "host entries must emit stream_service_count: 0 unconditionally in status --json"
        );

        let bob_dev = pen_json["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["handle"] == "bob")
            .unwrap()["devices"][0]
            .clone();
        assert_eq!(bob_dev["is_host"], false);
        assert!(
            bob_dev.get("stream_service_count").is_none(),
            "personal non-host devices omit stream_service_count"
        );

        // Plain-text rendering must not clutter "0 shares" with ", 0 streams".
        let plain = render_status_plain(&report);
        assert!(
            !plain.contains("0 streams"),
            "human status output should not print '0 streams':\n{plain}"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
