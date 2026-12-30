//! Embedded per-pen `hogman-hostd` hosting orchestration inside [`super::DaemonRuntime`]:
//! - Single caller-asserted self-dial entry point (`open_local_self_dial`, `@swinherd` `#5425` Cond. 1)
//! - In-memory `HostdConfig` with `ZeroizeOnDrop` `Ed25519SecretKey` (zero plaintext `hostd.key`)
//! - Strict `#4665 §3` opt-in gate (hosting activates only when `is_host_active` AND local
//!   `pens/<gid>/shares.json` is non-empty) and per-pen `pens/<gid>/acme/` isolation (`G3`)
//! - Live Layer-0 `AuthorityState` + `PenSlugBinding`/`SignupAdmissionVoucher` sync (`G6`)
//! - Debounced `pens/*/shares.json` watcher keeping `daemon.sock` 100% read-only (`G8`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use hogman_dag::{
    AuthorityState, CheckpointBlob, DirectorySnapshot, Ed25519SecretKey, GroupId, SignedLogEntry,
    derive_pen_transport_key, normalize_member_handle,
};
use hogman_hostd::acl::{PeerIdentityMap, PeerIdentityView, is_valid_peer_handle};
use hogman_hostd::config::{
    AcmeHostdConfig, DEFAULT_ACME_PROPAGATION_DELAY_MS, DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS,
    DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER, HostdConfig, LocalShareSpec,
    LocalSharesFile, LocalStreamSpec, LocalStreamsFile, MAX_PERSISTENT_STREAMS_PER_PEN,
    TargetValidationPolicy,
};
use hogman_hostd::game_host::GameListenerSpec;
use hogman_hostd::http_proxy::ShareCertResolver;
use hogman_hostd::ssrf::{DialGuard, UpstreamPolicy, unmap_ip};
use hogman_hostd::stream_host::StreamServiceSpec;
use hogman_hostd::{EmbeddedHostdOptions, HostdServer};

use crate::blind_proxy::{BlindProxyError, SelfDialOpener};
use crate::ops::{self, ResolvedShareRoute};
use crate::state::{
    ClientStore, HotKeySlot, HotKeychainStore, PenClientRecord, PenLifecycleStatus,
    canonical_share_scope_key, open_hot_keychain,
};

use super::connects::{
    ConnectBindTarget, LocalConnectSpec, LocalConnectsFile, MAX_PERSISTENT_CONNECTS_PER_PEN,
    MAX_PERSISTENT_CONNECTS_TOTAL, default_connects_file_path,
};
use super::inbound_router::PenInboundRouter;
use super::runtime::DaemonInner;

/// Builds the GMK-free read-only [`PeerIdentityMap`] pushed by unified `hogman daemon` into
/// embedded `HostdServer` (`layer1_identity...design.md` §5.2).
///
/// Security invariants:
/// - Returns an EMPTY map fail-closed if `dir` is `None`, the pen is frozen or pending delete,
///   or `!dir.is_phase_b_identity_active()` (pre-upgrade pens omit BOTH `X-Hogman-Handle` and
///   `X-Hogman-Member-Id`).
/// - Iterates strictly over verified Layer-0 `state.active_devices()`, validates handles and
///   non-zero `member_id` fail-closed.
pub(crate) fn build_peer_identity_map(
    state: &AuthorityState,
    dir: Option<&DirectorySnapshot>,
) -> PeerIdentityMap {
    let Some(dir) = dir else {
        return HashMap::new();
    };
    if state.is_frozen() || state.is_pending_delete() || !dir.is_phase_b_identity_active() {
        return HashMap::new();
    }
    let min_sig_alg = state.min_sig_alg();
    let mut map = HashMap::with_capacity(state.active_devices().len());
    for (pk, dev) in state.active_devices() {
        if dev.key_alg < min_sig_alg || state.revoked_pubkeys().contains(pk) {
            continue;
        }
        let Some(profile) = dir.members.get(pk) else {
            continue;
        };
        let Some(member_id) = profile.member_id else {
            continue;
        };
        if member_id == [0u8; 16] {
            continue;
        }
        let Ok(norm_handle) = normalize_member_handle(&profile.handle) else {
            continue;
        };
        if !is_valid_peer_handle(&norm_handle) {
            continue;
        }
        map.insert(
            *pk,
            PeerIdentityView {
                handle: norm_handle,
                member_id,
            },
        );
    }
    map
}

/// Default polling interval for the debounced `pens/*/shares.json` watcher (`200 ms`).
pub const DEFAULT_SHARES_WATCH_INTERVAL: Duration = Duration::from_millis(200);

/// Live per-pen slot atomically pairing the active embedded [`HostdServer`] and its
/// lifecycle [`CancellationToken`] for in-process self-dial (`P1-2`).
pub(super) type SelfDialSlot = Arc<ArcSwap<Option<(Arc<HostdServer>, CancellationToken)>>>;

/// Running embedded [`HostdServer`] lifecycle handle owned by a [`super::runtime::RunningPen`].
pub(super) struct EmbeddedHostHandle {
    pub(super) server: Arc<HostdServer>,
    pub(super) cancel: CancellationToken,
    pub(super) run_task: Option<JoinHandle<()>>,
}

impl EmbeddedHostHandle {
    pub(super) fn is_running(&self) -> bool {
        self.run_task.as_ref().is_some_and(|h| !h.is_finished())
    }
}

impl Drop for EmbeddedHostHandle {
    fn drop(&mut self) {
        self.server.acl().mark_stopped();
        self.cancel.cancel();
        if let Some(run_task) = self.run_task.take() {
            run_task.abort();
        }
    }
}

/// RAII guard for an uncommitted [`EmbeddedHostHandle`] during embedded host startup so
/// task cancellation before committing into `active_pens` cannot orphan `HostdServer` or
/// leave inbound hosting ALPNs enabled on the shared pen endpoint.
struct UncommittedEmbeddedHostGuard {
    handle: Option<EmbeddedHostHandle>,
    self_dial_slot: SelfDialSlot,
    inbound_router: Arc<PenInboundRouter>,
}

impl Drop for UncommittedEmbeddedHostGuard {
    fn drop(&mut self) {
        if let Some(mut handle) = self.handle.take() {
            self.self_dial_slot.store(Arc::new(None));
            handle.server.acl().mark_stopped();
            handle.server.cancel_all_sessions_and_connections(
                hogman_hostd::acl::HOSTD_CLOSE_CODE_REVOKED,
                b"embedded host startup cancelled",
            );
            handle.cancel.cancel();
            if let Some(run_task) = handle.run_task.take() {
                run_task.abort();
            }
            self.inbound_router.clear_embedded_host();
        }
    }
}

/// Single self-dial entry point in `hogman-cli` (`@swinherd` `#5425` Condition 1, `P2-1`).
///
/// `HostdServer::handle_self_dial_web_stream` unconditionally derives peer identity inside
/// `hogman-hostd` from `self.endpoint.local_peer_id()`. No `daemon.sock`, TUI, or proxy
/// input can ever supply or spoof `peer_pubkey`.
fn open_local_self_dial(
    hostd: &Arc<HostdServer>,
    stream: tokio::io::DuplexStream,
    cancel: CancellationToken,
) {
    drop(hostd.handle_self_dial_web_stream(stream, cancel));
}

/// Builds the [`SelfDialOpener`] closure wired into a pen's [`crate::blind_proxy::IrohPenTunnelDialer`].
///
/// Loads `(HostdServer, CancellationToken)` atomically from one [`SelfDialSlot`] and returns
/// the child token wired into `handle_self_dial_web_stream` so the caller's
/// `SelfDialClientStream` drop-guard immediately cancels abandoned or slow self-dial streams (`P1-2`).
pub(super) fn make_self_dial_opener(slot: SelfDialSlot) -> SelfDialOpener {
    Arc::new(move |stream| {
        let guard = slot.load();
        let Some((hostd, host_cancel)) = guard.as_ref() else {
            return Err(BlindProxyError::UpstreamDial(
                "self-dial share is not hosted on this device".to_owned(),
            ));
        };
        if hostd.acl().is_stopped()
            || hostd.acl().is_self_revoked()
            || hostd.acl().is_unverified_fail_closed()
        {
            return Err(BlindProxyError::UpstreamDial(
                "self-dial share host is stopped".to_owned(),
            ));
        }
        let stream_cancel = host_cancel.child_token();
        open_local_self_dial(hostd, stream, stream_cancel.clone());
        Ok(stream_cancel)
    })
}

/// Safely removes cached single-SAN ACME certificates/keys under `<state_dir>/pens/<gid>/acme`
/// without following symlinks (`P1-3`: offline demotion `SetDeviceHost(false)` and confirmed
/// `RevokeDevice(self)` quarantine cleanup).
pub(super) async fn clear_pen_acme_certs_on_disk(state_dir: &Path, group_id: &GroupId) {
    let state_dir_owned = state_dir.to_path_buf();
    let gid = *group_id;
    let acme_dir_opt = tokio::task::spawn_blocking(move || {
        let pens_dir = state_dir_owned.join("pens");
        let pen_dir = pens_dir.join(gid.to_hex());
        let acme_dir = pen_dir.join("acme");

        for dir in [&state_dir_owned, &pens_dir, &pen_dir, &acme_dir] {
            match std::fs::symlink_metadata(dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        warn!(
                            path = %dir.display(),
                            group_id = %gid.to_hex(),
                            "refusing ACME disk cert cleanup through symlink or non-directory"
                        );
                        return None;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
                Err(err) => {
                    warn!(
                        path = %dir.display(),
                        group_id = %gid.to_hex(),
                        %err,
                        "failed inspecting per-pen ACME directory during cleanup"
                    );
                    return None;
                }
            }
        }
        Some(acme_dir)
    })
    .await
    .ok()
    .flatten();

    if let Some(acme_dir) = acme_dir_opt {
        hogman_hostd::clear_acme_disk_certs_on_quarantine(acme_dir).await;
    }
}

/// Stops an embedded [`HostdServer`] cleanly while keeping the shared [`ManagedPenEndpoint`],
/// outbound [`crate::blind_proxy::BlindConnectProxy`], and [`PenInboundRouter`] (including any
/// active `ALPN_SEND` transfer) alive (`G2`).
pub(super) async fn stop_embedded_host(
    mut host: EmbeddedHostHandle,
    self_dial_slot: &SelfDialSlot,
    inbound_router: &PenInboundRouter,
) {
    self_dial_slot.store(Arc::new(None));
    inbound_router.clear_embedded_host();
    host.server.acl().mark_stopped();
    host.cancel.cancel();
    if let Some(mut run_task) = host.run_task.take()
        && tokio::time::timeout(Duration::from_secs(3), &mut run_task)
            .await
            .is_err()
    {
        run_task.abort();
        let _ = run_task.await;
    }
    // Ensure all active sessions and connections are closed even if `run_task` had to be
    // aborted or exited abnormally.
    host.server.cancel_all_sessions_and_connections(
        hogman_hostd::acl::HOSTD_CLOSE_CODE_REVOKED,
        b"embedded hostd stopped",
    );
    inbound_router.clear_embedded_host();
}

/// Safely removes local `<state_dir>/pens/<gid>/streams.json` on confirmed host demotion
/// or self-revocation without following symlinks (`RT-7`), so re-enabling hosting later
/// cannot silently revive forgotten persistent listeners.
async fn clear_pen_streams_file_on_demotion(state_dir: &Path, group_id: &GroupId) {
    let streams_path = ops::default_streams_file_path(state_dir, group_id);
    let gid_hex = group_id.to_hex();
    let _ = tokio::task::spawn_blocking(move || match std::fs::symlink_metadata(&streams_path) {
        Ok(meta) if meta.file_type().is_file() => {
            if let Err(err) = std::fs::remove_file(&streams_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(
                    path = %streams_path.display(),
                    group_id = %gid_hex,
                    %err,
                    "failed removing local streams.json after host demotion/revocation"
                );
            }
        }
        Ok(_) => {
            warn!(
                path = %streams_path.display(),
                group_id = %gid_hex,
                "refusing streams.json cleanup on symlink or non-regular file"
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            warn!(
                path = %streams_path.display(),
                group_id = %gid_hex,
                %err,
                "failed inspecting streams.json during host demotion cleanup"
            );
        }
    })
    .await;
}

/// Returns `Ok(true)` iff `<state_dir>/pens/<gid>/shares.json` exists, passes strict `0600`
/// `O_NOFOLLOW` validation, and declares at least one local share (`#4665 §3` opt-in gate).
fn has_local_opt_in_shares(state_dir: &Path, group_id: &GroupId) -> anyhow::Result<bool> {
    let shares_path = ops::default_shares_file_path(state_dir, group_id);
    Ok(ops::load_local_shares_file_optional(&shares_path)?.is_some_and(|f| !f.shares.is_empty()))
}

/// Loads and validates `<state_dir>/pens/<gid>/streams.json` v2 against `dial_guard`,
/// partitioning TCP (`StreamServiceSpec`) and UDP/TCP+UDP (`GameListenerSpec`) listeners,
/// returning empty vectors when absent or empty, or `Err` fail-closed on unsafe/invalid files (`RT-3`).
fn load_local_opt_in_streams(
    state_dir: &Path,
    group_id: &GroupId,
    pen_slug: Option<&str>,
    pen_apex: &str,
    dial_guard: &DialGuard,
) -> anyhow::Result<(Vec<StreamServiceSpec>, Vec<GameListenerSpec>)> {
    let streams_path = ops::default_streams_file_path(state_dir, group_id);
    let Some(file) = ops::LocalStreamsFile::load_from_file_optional(&streams_path)? else {
        return Ok((Vec::new(), Vec::new()));
    };
    Ok(file.to_listener_specs(
        pen_slug,
        pen_apex,
        UpstreamPolicy::default(),
        dial_guard,
    )?)
}

/// Augments `resolved` with locally hosted shares from `<state_dir>/pens/<gid>/shares.json`
/// for G1 in-process self-dial when THIS device is an active host holding a valid Layer-0
/// `CertGrant` (keeping self-dial online across GMK rotation / `hogman kick` and direct
/// `shares.json` watcher reloads without overriding Owner `DirectorySnapshot` precedence or
/// anti-hijack `pinned_share_hosts`).
pub(super) fn merge_local_hosted_shares_for_self_dial(
    state: &AuthorityState,
    rec: &PenClientRecord,
    state_dir: &Path,
    now_unix: i64,
    resolved: &mut Vec<ResolvedShareRoute>,
) {
    if state.is_frozen()
        || state.is_pending_delete()
        || rec.is_quarantined()
        || rec.is_pending_delete()
        || !state.is_host_active(&rec.device_pubkey)
    {
        return;
    }
    let active_grant_exp =
        ops::active_cert_grant_expiry_for_scope(state, &rec.device_pubkey, now_unix);
    let shares_path = ops::default_shares_file_path(state_dir, &rec.group_id);
    let local_file = match ops::load_local_shares_file_optional(&shares_path) {
        Ok(Some(f)) => f,
        Ok(None) => return,
        Err(err) => {
            warn!(
                group_id = %rec.group_id.to_hex(),
                path = %shares_path.display(),
                %err,
                "failed loading local shares.json while synthesizing loopback share routes"
            );
            return;
        }
    };
    if local_file.shares.is_empty() {
        return;
    }

    let owner_claimed: std::collections::HashSet<String> = rec
        .directory
        .as_ref()
        .map(|d| {
            d.shares
                .values()
                .map(|def| canonical_share_scope_key(&def.share_slug))
                .collect()
        })
        .unwrap_or_default();
    let conflicted_scopes: std::collections::HashSet<String> =
        ops::detect_share_slug_conflicts(state, rec, now_unix)
            .into_iter()
            .filter(|c| c.pinned_host.is_none())
            .map(|c| c.scope_key)
            .collect();

    for spec in &local_file.shares {
        let scope_key = canonical_share_scope_key(&spec.slug);
        if owner_claimed.contains(&scope_key)
            || rec.orphaned_share_slugs.contains(&scope_key)
            || conflicted_scopes.contains(&scope_key)
        {
            continue;
        }
        if let Some(&pinned_pk) = rec.pinned_share_hosts.get(&scope_key)
            && pinned_pk != rec.device_pubkey
        {
            continue;
        }
        let Ok(label) = hogman_dag::names::ShareLabel::new(&spec.slug, &rec.pen_slug) else {
            continue;
        };
        let Ok(fqdn) = label.to_fqdn(&rec.pen_apex) else {
            continue;
        };
        if resolved
            .iter()
            .any(|r| r.scope_key == scope_key || r.fqdn.eq_ignore_ascii_case(&fqdn))
        {
            continue;
        }
        let kind = match spec.kind {
            ops::LocalShareKind::Web => hogman_dag::HostShareKind::Web,
            ops::LocalShareKind::Folder => hogman_dag::HostShareKind::Folder,
        };
        let Some(grant_expires_at_unix) = active_grant_exp else {
            continue;
        };
        resolved.push(ResolvedShareRoute {
            scope_key,
            share_slug: spec.slug.clone(),
            url: format!("https://{fqdn}/"),
            fqdn,
            display_name: spec.slug.clone(),
            kind,
            host_pubkey: rec.device_pubkey,
            grant_expires_at_unix,
            from_owner_directory: false,
            has_verified_host_metadata: true,
        });
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WatchedFileKind {
    Shares,
    Streams,
    Connects,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(not(unix))]
    content_hash: Option<[u8; 32]>,
}

/// Hard cap for streaming `blake3` content hashes of watched local JSON files (`256 KiB`).
/// Files exceeding this bound fail closed to `content_hash: None`.
#[cfg(any(not(unix), test))]
const MAX_WATCHED_FILE_HASH_BYTES: u64 = 256 * 1024;

#[cfg(any(not(unix), test))]
fn hash_watched_file_bounded(path: &Path) -> Option<[u8; 32]> {
    use std::io::Read as _;

    let sym = std::fs::symlink_metadata(path).ok()?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }
    if sym.len() > MAX_WATCHED_FILE_HASH_BYTES {
        return None;
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock());
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }

    let mut reader = file.take(MAX_WATCHED_FILE_HASH_BYTES.saturating_add(1));
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_WATCHED_FILE_HASH_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(*hasher.finalize().as_bytes())
}

fn stat_watched_file(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            ino: meta.ino(),
            dev: meta.dev(),
            mode: meta.mode(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return None;
            }
        }
        let content_hash = hash_watched_file_bounded(path);
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            content_hash,
        })
    }
}

impl DaemonInner {
    fn build_embedded_hostd_config(&self, rec: &PenClientRecord) -> HostdConfig {
        let shares_path = ops::default_shares_file_path(&self.config.state_dir, &rec.group_id);
        let cert_status_path = ops::default_cert_status_path(&shares_path);
        let acme_storage_dir = self
            .config
            .state_dir
            .join("pens")
            .join(rec.group_id.to_hex())
            .join("acme");

        let acme = match &self.config.acme_override {
            Some(override_cfg) => Some(override_cfg.clone()),
            None => ops::default_acme_ns1_for_auto_init(
                &rec.registry_url,
                self.config.allow_insecure_http,
            )
            .map(|ns1_url| AcmeHostdConfig {
                ns1_url,
                directory_url: None,
                fallback_directory_url: None,
                disable_gts_fallback: false,
                contact_email: None,
                custom_root_pem_path: None,
                renewal_check_interval_secs: DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS,
                propagation_delay_ms: DEFAULT_ACME_PROPAGATION_DELAY_MS,
            }),
        };

        let acme_uses_http = acme.as_ref().is_some_and(|a| {
            a.ns1_url.scheme() == "http"
                || a.directory_url
                    .as_ref()
                    .is_some_and(|d| d.scheme() == "http")
                || a.fallback_directory_url
                    .as_ref()
                    .is_some_and(|d| d.scheme() == "http")
        });
        let effective_allow_insecure_http = self.config.allow_insecure_http
            && (rec.registry_url.scheme() == "http"
                || rec.allowed_relay_urls.iter().any(|u| u.scheme() == "http")
                || acme_uses_http);

        let pen_slug_binding = rec.pen_slug_binding.clone().or_else(|| {
            rec.directory
                .as_ref()
                .and_then(|d| d.pen_slug_binding.clone())
        });
        let admission_voucher = rec.admission_voucher.clone().filter(|v| {
            v.validate().is_ok()
                && v.group_id == rec.group_id.to_hex()
                && v.pen_slug == rec.pen_slug
        });

        HostdConfig {
            group_id: rec.group_id,
            pen_apex: rec.pen_apex.clone(),
            pinned_genesis_hash: Some(rec.genesis_hash),
            pinned_pk_owner: Some(rec.genesis_pk_owner),
            min_owner_epoch: rec.min_owner_epoch.max(rec.owner_epoch).max(1),
            allowed_relay_urls: rec.allowed_relay_urls.clone(),
            allow_relay_disabled: self.config.allow_relay_disabled
                && rec.allowed_relay_urls.is_empty(),
            allow_insecure_http: effective_allow_insecure_http,
            bind_addrs: self.config.bind_addrs.clone(),
            acme_storage_dir: Some(acme_storage_dir),
            acme,
            pen_slug_binding,
            admission_voucher,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            shares_file: Some(shares_path),
            cert_status_file: Some(cert_status_path),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 10_000,
        }
    }

    async fn load_pen_transport_key(&self, rec: &PenClientRecord) -> Option<Ed25519SecretKey> {
        let _guard = self.store_lock.lock().await;
        let state_dir = self.config.state_dir.clone();
        let group_id = rec.group_id;
        let expected_pubkey = rec.device_pubkey;
        tokio::task::spawn_blocking(move || {
            let keychain = match open_hot_keychain(&state_dir) {
                Ok(kc) => kc,
                Err(err) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        %err,
                        "failed opening hot keychain while loading pen transport key for embedded hosting"
                    );
                    return None;
                }
            };
            let existing = match keychain.load_hot_secret(&HotKeySlot::DeviceTransportMasterSeed) {
                Ok(Some(secret)) => secret,
                Ok(None) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        "device transport master seed missing from keychain; skipping embedded hosting"
                    );
                    return None;
                }
                Err(err) => {
                    warn!(
                        group_id = %group_id.to_hex(),
                        %err,
                        "failed loading device transport master seed from keychain; skipping embedded hosting"
                    );
                    return None;
                }
            };
            if existing.len() != 32 {
                warn!(
                    group_id = %group_id.to_hex(),
                    len = existing.len(),
                    "corrupt device transport master seed length; skipping embedded hosting"
                );
                return None;
            }
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(existing.as_slice());
            let sk = derive_pen_transport_key(&seed, &group_id);
            drop(seed);
            if sk.public_key() != expected_pubkey {
                warn!(
                    group_id = %group_id.to_hex(),
                    "derived sk_transport does not match stored device_pubkey; skipping embedded hosting"
                );
                return None;
            }
            Some(sk)
        })
        .await
        .unwrap_or_else(|err| {
            warn!(
                group_id = %rec.group_id.to_hex(),
                %err,
                "embedded hosting transport key loader task panicked"
            );
            None
        })
    }

    /// Stops any running embedded [`HostdServer`] for `group_id` while leaving its outbound
    /// `ManagedPenEndpoint` and `BlindConnectProxy` running (`G2`).
    pub(super) async fn stop_embedded_host_for_pen(&self, group_id: &GroupId) {
        let _hosting_guard = self.hosting_lock.lock().await;
        self.stop_embedded_host_for_pen_locked(group_id).await;
    }

    async fn stop_embedded_host_for_pen_locked(&self, group_id: &GroupId) {
        let taken = {
            let mut pens = self.active_pens.lock().await;
            let Some(running) = pens.get_mut(group_id) else {
                return;
            };
            running.self_dial_slot.store(Arc::new(None));
            (
                running.embedded_host.take(),
                Arc::clone(&running.self_dial_slot),
                Arc::clone(&running.inbound_router),
            )
        };
        if let (Some(host), slot, inbound_router) = taken {
            stop_embedded_host(host, &slot, &inbound_router).await;
            info!(
                group_id = %group_id.to_hex(),
                "stopped embedded HostdServer while keeping outbound pen proxy and PenInboundRouter active"
            );
        } else {
            let (_, _, inbound_router) = taken;
            inbound_router.clear_embedded_host();
        }
    }

    /// Reloads `<state_dir>/pens/<gid>/streams.json` immediately into `group_id`'s
    /// `StreamHostRegistry` (TCP), `GameHostRegistry` (UDP/TCP+UDP), and embedded `HostdServer`
    /// (`RT-3`, `RT-7`), returning an error fail-closed if `streams.json` fails validation,
    /// collides with a live ephemeral listener, or violates `DialGuard`.
    ///
    /// Acquires `pen_config_reload_lock` (strictly outer to `reconcile_lock` -> `hosting_lock`
    /// -> `store_lock` / `active_pens` -> `pen_teardown_gen`) so IPC `ReloadStreams` serializes
    /// cleanly with `reload_pen_config` and `spawn_shares_watcher` (`I-176`).
    pub(super) async fn reload_persistent_streams_for_pen(
        self: &Arc<Self>,
        group_id: &GroupId,
    ) -> anyhow::Result<()> {
        let _reload_guard = self.pen_config_reload_lock.lock().await;
        self.reload_persistent_streams_for_pen_locked(group_id)
            .await
    }

    /// Inner implementation of [`Self::reload_persistent_streams_for_pen`].
    ///
    /// Caller MUST already hold `self.pen_config_reload_lock` so an empty-host stop here can never
    /// race an in-flight `reload_pen_config` (`I-176`).
    async fn reload_persistent_streams_for_pen_locked(
        self: &Arc<Self>,
        group_id: &GroupId,
    ) -> anyhow::Result<()> {
        if self.cancel.is_cancelled() {
            return Ok(());
        }
        let (pen_slug, pen_apex, stream_registry, game_registry, inbound_router, hostd_opt) = {
            let pens = self.active_pens.lock().await;
            let Some(running) = pens.get(group_id) else {
                anyhow::bail!("pen {} is not active in hogman daemon", group_id.to_hex());
            };
            (
                running.pen_slug.clone(),
                running.pen_apex.clone(),
                Arc::clone(&running.stream_registry),
                Arc::clone(&running.game_registry),
                Arc::clone(&running.inbound_router),
                running
                    .embedded_host
                    .as_ref()
                    .filter(|h| h.is_running())
                    .map(|h| Arc::clone(&h.server)),
            )
        };

        let state_dir = self.config.state_dir.clone();
        let gid = *group_id;
        let dg = self.dial_guard.clone();
        let slug_clone = pen_slug.clone();
        let apex_clone = pen_apex.clone();
        let (stream_specs, game_specs) = tokio::task::spawn_blocking(move || {
            load_local_opt_in_streams(&state_dir, &gid, Some(&slug_clone), &apex_clone, &dg)
        })
        .await
        .map_err(|err| anyhow::anyhow!("streams.json reload task panicked: {err}"))??;

        if let Some(hostd) = hostd_opt {
            // Reconcile both registries; validate ephemeral collisions before committing.
            for gspec in &game_specs {
                if game_registry.has_ephemeral_service(&gspec.service)
                    || stream_registry.has_ephemeral_service(&gspec.service)
                {
                    anyhow::bail!(
                        "persistent UDP/TCP+UDP listener {:?} collides with an active ephemeral `hogman listen` session",
                        gspec.service
                    );
                }
            }
            for sspec in &stream_specs {
                if game_registry.has_ephemeral_service(&sspec.service) {
                    anyhow::bail!(
                        "persistent TCP listener {:?} collides with an active ephemeral `hogman listen` session",
                        sspec.service
                    );
                }
            }
            hostd.reload_streams(stream_specs)?;
            hostd.game_host().reconcile_persistent(game_specs)?;
            let _ = hostd.recompute_alpns();
            inbound_router.sync_hosting_alpns_now();
            if hostd.active_shares().is_empty()
                && hostd.stream_registry().is_empty()
                && hostd.game_host().is_empty()
            {
                info!(
                    group_id = %group_id.to_hex(),
                    "both shares.json and streams.json/ephemeral listeners are empty; stopping embedded HostdServer"
                );
                self.stop_embedded_host_for_pen(group_id).await;
            }
            return Ok(());
        }

        // Embedded HostdServer is not currently running: reconcile persistent specs first
        // (failing closed on any ephemeral collision or validation error), then start
        // HostdServer if non-empty and `is_host_active`.
        let is_non_empty = !stream_specs.is_empty() || !game_specs.is_empty();
        stream_registry.reconcile_persistent(stream_specs, &self.dial_guard)?;
        game_registry.reconcile_persistent(
            game_specs,
            UpstreamPolicy::default(),
            &self.dial_guard,
        )?;
        if is_non_empty {
            self.reconcile_stream_host_for_pen(group_id).await;
        }
        Ok(())
    }

    /// Read-only validation of candidate `connects`, `shares`, and `streams` for one active pen
    /// against live daemon state (`DialGuard`, live ephemeral connects, `BlindConnectProxy`,
    /// `GameClientTunnel`, endpoint ports, OTHER pens' persistent connects, live ephemeral
    /// TCP & UDP `StreamListen` slugs, and `TargetValidationPolicy`) WITHOUT mutating disk or
    /// runtime state (`@swinherd` `#6204` #2 / `#6211`).
    ///
    /// Shared identically by both `DaemonIpcRequest::ValidatePenConfig` (Phase 1 pre-publish)
    /// and `DaemonIpcRequest::ReloadPenConfig` (Phase 3 reload).
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn validate_pen_config_candidate(
        &self,
        group_id: &GroupId,
        shares: &[LocalShareSpec],
        streams: &[LocalStreamSpec],
        connects: &[LocalConnectSpec],
    ) -> anyhow::Result<()> {
        if self.cancel.is_cancelled() {
            anyhow::bail!("hogman daemon is shutting down");
        }

        if connects.len() > MAX_PERSISTENT_CONNECTS_PER_PEN {
            anyhow::bail!(
                "persistent connect count {} exceeds maximum ({MAX_PERSISTENT_CONNECTS_PER_PEN}) per pen",
                connects.len()
            );
        }
        if streams.len() > MAX_PERSISTENT_STREAMS_PER_PEN {
            anyhow::bail!(
                "persistent stream listener count {} exceeds maximum ({MAX_PERSISTENT_STREAMS_PER_PEN}) per pen",
                streams.len()
            );
        }
        if shares.len().saturating_add(streams.len()) > hogman_dag::HOST_SHARES_MAX_ENTRIES {
            anyhow::bail!(
                "combined share + listener count {} exceeds HOST_SHARES_MAX_ENTRIES ({})",
                shares.len().saturating_add(streams.len()),
                hogman_dag::HOST_SHARES_MAX_ENTRIES
            );
        }

        let (
            pen_slug,
            pen_apex,
            local_device_pubkey,
            endpoint,
            stream_registry,
            game_registry,
            connect_supervisor,
            other_persistent_connects,
        ) = {
            let pens = self.active_pens.lock().await;
            let Some(running) = pens.get(group_id) else {
                anyhow::bail!("pen {} is not active in hogman daemon", group_id.to_hex());
            };
            let other_connects: usize = pens
                .iter()
                .filter(|(other_gid, _)| **other_gid != *group_id)
                .map(|(_, r)| r.connect_supervisor.persistent_connect_count())
                .sum();
            (
                running.pen_slug.clone(),
                running.pen_apex.clone(),
                running.local_device_pubkey,
                Arc::clone(&running.endpoint),
                Arc::clone(&running.stream_registry),
                Arc::clone(&running.game_registry),
                Arc::clone(&running.connect_supervisor),
                other_connects,
            )
        };

        if other_persistent_connects.saturating_add(connects.len()) > MAX_PERSISTENT_CONNECTS_TOTAL
        {
            anyhow::bail!(
                "global persistent connect cap ({MAX_PERSISTENT_CONNECTS_TOTAL}) exceeded ({other_persistent_connects} active in other pens + {} requested)",
                connects.len()
            );
        }

        // Subtract ONLY this pen's own currently-managed persistent connects when computing the
        // effective baseline `DialGuard` and `claimed_connect_tcp_binds`, keeping ALL live
        // ephemeral binds, `BlindConnectProxy`, `GameClientTunnel`, endpoint ports, and OTHER
        // pens' persistent connects protected!
        let (own_tcp_binds, own_unix_binds) =
            connect_supervisor.current_persistent_bind_snapshot().await;

        let mut ports_to_exclude = std::collections::HashSet::new();
        {
            let mut remaining_counts = self
                .port_refcounts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            for addr in &own_tcp_binds {
                let port = addr.port();
                if let Some(count) = remaining_counts.get_mut(&port) {
                    if *count <= 1 {
                        remaining_counts.remove(&port);
                        ports_to_exclude.insert(port);
                    } else {
                        *count -= 1;
                    }
                }
            }
        }

        let mut effective_claimed_tcp = self
            .claimed_connect_tcp_binds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for addr in &own_tcp_binds {
            let canonical = std::net::SocketAddr::new(unmap_ip(addr.ip()), addr.port());
            effective_claimed_tcp.remove(&canonical);
        }

        let candidate_dial_guard = self
            .dial_guard
            .snapshot_excluding(&ports_to_exclude, &own_unix_binds);

        let shares_owned = shares.to_vec();
        let streams_owned = streams.to_vec();
        let connects_owned = connects.to_vec();
        let state_dir = self.config.state_dir.clone();
        let bind_addrs = self.config.bind_addrs.clone();
        let endpoint_bound = endpoint.bound_sockets();
        let endpoint_direct = endpoint.local_addr().direct_addrs;
        let gid = *group_id;

        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            // 1. Validate candidate connects against effective baseline DialGuard + claimed TCP binds,
            //    then augment `candidate_dial_guard` with candidate connects (`RT-5` loop prevention).
            let connects_file = LocalConnectsFile::new(connects_owned);
            let validated_connects =
                connects_file.validate_entries(&local_device_pubkey, &candidate_dial_guard)?;
            let mut held_unix_guards = Vec::new();
            for conn in &validated_connects {
                match &conn.bind {
                    ConnectBindTarget::Tcp(addr) => {
                        let canonical =
                            std::net::SocketAddr::new(unmap_ip(addr.ip()), addr.port());
                        if effective_claimed_tcp.contains(&canonical) {
                            anyhow::bail!(
                                "connect {:?} bind address {canonical} is already claimed by another connect",
                                conn.name
                            );
                        }
                        if candidate_dial_guard.is_forbidden_loopback_port(canonical.port()) {
                            anyhow::bail!(
                                "connect {:?} bind port {} collides with an active local listener, proxy, endpoint, or ephemeral connect",
                                conn.name,
                                canonical.port()
                            );
                        }
                        effective_claimed_tcp.insert(canonical);
                        candidate_dial_guard.add_forbidden_port(canonical.port());
                    }
                    ConnectBindTarget::Unix(path) => {
                        let guard = candidate_dial_guard
                            .try_register_forbidden_unix_path(path.clone())
                            .map_err(|err| {
                                anyhow::anyhow!(
                                    "connect {:?} bind_unix collides with an active or persisted connect: {err}",
                                    conn.name
                                )
                            })?;
                        held_unix_guards.push(guard);
                    }
                }
            }

            // 2. Validate candidate listeners (`streams`) against augmented `DialGuard` AND
            //    live ephemeral TCP (`StreamHostRegistry`) + UDP (`GameHostRegistry`) listeners.
            let mut streams_file = LocalStreamsFile::new(streams_owned);
            streams_file.pen_slug = Some(pen_slug.clone());
            let (validated_streams, validated_games) = streams_file.to_listener_specs(
                Some(&pen_slug),
                &pen_apex,
                UpstreamPolicy::default(),
                &candidate_dial_guard,
            )?;
            let mut listener_slugs = std::collections::HashSet::with_capacity(
                validated_streams.len() + validated_games.len(),
            );
            for spec in &validated_streams {
                if stream_registry.has_ephemeral_service(&spec.service)
                    || game_registry.has_ephemeral_service(&spec.service)
                {
                    anyhow::bail!(
                        "persistent listener {:?} collides with an active ephemeral `hogman listen` session",
                        spec.service
                    );
                }
                listener_slugs.insert(spec.service.clone());
            }
            for spec in &validated_games {
                if stream_registry.has_ephemeral_service(&spec.service)
                    || game_registry.has_ephemeral_service(&spec.service)
                {
                    anyhow::bail!(
                        "persistent listener {:?} collides with an active ephemeral `hogman listen` session",
                        spec.service
                    );
                }
                listener_slugs.insert(spec.service.clone());
            }

            // 3. Validate candidate shares against `TargetValidationPolicy` built from the
            //    augmented `DialGuard` + endpoint sockets + forbidden folder roots.
            for spec in &shares_owned {
                if listener_slugs.contains(&spec.slug) {
                    anyhow::bail!(
                        "slug {:?} collides between shares and persistent listeners",
                        spec.slug
                    );
                }
            }
            let pen_dir = state_dir.join("pens").join(gid.to_hex());
            let mut forbidden_roots = vec![
                state_dir.clone(),
                state_dir.join("keys"),
                pen_dir.clone(),
                pen_dir.join("acme"),
            ];
            forbidden_roots.extend(
                candidate_dial_guard
                    .forbidden_unix_prefixes()
                    .iter()
                    .cloned(),
            );
            let target_policy = TargetValidationPolicy::with_self_listeners(
                candidate_dial_guard.snapshot_forbidden_ports(),
                endpoint_bound
                    .into_iter()
                    .chain(bind_addrs)
                    .chain(endpoint_direct),
            )
            .with_forbidden_folder_roots(forbidden_roots);

            let shares_file = LocalSharesFile::new(Some(pen_slug), shares_owned);
            let _ = shares_file.to_share_configs(&pen_apex, &target_policy)?;
            drop(held_unix_guards);
            Ok(())
        })
        .await
        .map_err(|err| anyhow::anyhow!("pen config validation task panicked: {err}"))?
    }

    /// Reads updated `shares.json`, `streams.json`, and `connects.json` for `group_id`, validates
    /// them via [`Self::validate_pen_config_candidate`], then reconciles in strict **`RT-5`**
    /// order (**connects -> shares -> streams**) and refreshes `LivePenRouteTable` +
    /// `NativeHostSnapshot` (`@swinherd` `#6204` #2 / `#6211`).
    ///
    /// Acyclic lock order (`I-176`, strictly deadlock-free across `hosting.rs` and `reconcile.rs`):
    ///   `pen_config_reload_lock`
    ///     -> `reconcile_lock`
    ///     -> `hosting_lock`
    ///     -> `store_lock` / `active_pens`
    ///     -> `pen_teardown_gen` (sync leaf, never held across `.await`).
    ///
    /// `pen_config_reload_lock` is strictly outer to every other daemon lock and `HostdServer`
    /// reload/stop operation; no inner path may ever acquire `pen_config_reload_lock` or re-enter
    /// `reload_pen_config`. Holding `pen_config_reload_lock` across `reload_pen_config`,
    /// `apply_watched_file_actions`, and `reload_persistent_streams_for_pen` prevents the
    /// debounced watcher from stopping `HostdServer` between snapshotting `hostd_opt` and
    /// `hostd.reload_shares().await?`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) async fn reload_pen_config(
        self: &Arc<Self>,
        group_id: &GroupId,
    ) -> anyhow::Result<()> {
        let _reload_guard = self.pen_config_reload_lock.lock().await;
        if self.cancel.is_cancelled() {
            anyhow::bail!("hogman daemon is shutting down");
        }

        let state_dir = self.config.state_dir.clone();
        let gid = *group_id;
        let (shares_file, streams_file, connects_file, accept_incoming_sends) = tokio::task::spawn_blocking(
            move || -> anyhow::Result<(LocalSharesFile, LocalStreamsFile, LocalConnectsFile, bool)> {
                let shares_path = ops::default_shares_file_path(&state_dir, &gid);
                let streams_path = ops::default_streams_file_path(&state_dir, &gid);
                let connects_path = default_connects_file_path(&state_dir, &gid);
                let shares = ops::load_local_shares_file_optional(&shares_path)?
                    .unwrap_or_default();
                let streams = LocalStreamsFile::load_from_file_optional(&streams_path)?
                    .unwrap_or_default();
                let connects = LocalConnectsFile::load_from_file_optional(&connects_path)?
                    .unwrap_or_default();
                let accept_sends = ClientStore::open_readonly(state_dir)
                    .ok()
                    .and_then(|s| s.get_pen(&gid).map(|r| r.accept_incoming_sends))
                    .unwrap_or(false);
                Ok((shares, streams, connects, accept_sends))
            },
        )
        .await
        .map_err(|err| anyhow::anyhow!("reload_pen_config disk read task panicked: {err}"))??;

        // Validate candidate state with the exact same validator used in Phase 1 before mutating.
        self.validate_pen_config_candidate(
            group_id,
            &shares_file.shares,
            &streams_file.streams,
            &connects_file.connects,
        )
        .await?;

        // RT-5 Step 1: Reconcile connects first so all connect TCP/UDS binds enter DialGuard before
        // shares/streams start or reload.
        self.reconcile_connects_for_pen(group_id).await?;

        // RT-5 Step 2: Reconcile shares then streams.
        let (inbound_router_opt, hostd_opt) = {
            let pens = self.active_pens.lock().await;
            (
                pens.get(group_id).map(|r| Arc::clone(&r.inbound_router)),
                pens.get(group_id)
                    .and_then(|r| r.embedded_host.as_ref())
                    .filter(|h| h.is_running())
                    .map(|h| Arc::clone(&h.server)),
            )
        };
        #[cfg(test)]
        test_hooks::maybe_pause_reload_pen_config_after_snapshot(group_id).await;
        if let Some(hostd) = hostd_opt {
            hostd.reload_shares().await?;
            if let Some(ref router) = inbound_router_opt {
                router.sync_hosting_alpns_now();
            }
            self.reload_persistent_streams_for_pen_locked(group_id)
                .await?;
        } else {
            self.reload_persistent_streams_for_pen_locked(group_id)
                .await?;
            if !shares_file.shares.is_empty() {
                self.reconcile_stream_host_for_pen(group_id).await;
            }
        }
        if let Some(router) = inbound_router_opt {
            let _ = router.set_send_persistent_enabled(accept_incoming_sends);
            #[cfg(unix)]
            if !accept_incoming_sends {
                self.transfer_manager.clear_pending_offers_for_pen(group_id);
            }
        }

        // RT-5 Step 3: Refresh LivePenRouteTable from ClientStore and publish NativeHostSnapshot.
        self.refresh_from_store().await?;
        Ok(())
    }

    /// Reconciles embedded hosting immediately for `group_id` after a live `ALPN_STREAM`
    /// service is registered or unregistered in its [`hogman_hostd::stream_host::StreamHostRegistry`].
    pub(super) async fn reconcile_stream_host_for_pen(self: &Arc<Self>, group_id: &GroupId) {
        if self.cancel.is_cancelled() {
            return;
        }
        let disk_info = {
            let _store_guard = self.store_lock.lock().await;
            let state_dir = self.config.state_dir.clone();
            let gid = *group_id;
            let authority_cache = Arc::clone(&self.authority_cache);
            tokio::task::spawn_blocking(move || -> Option<(PenClientRecord, Option<AuthorityState>, bool)> {
                let store = ClientStore::open(state_dir).ok()?;
                let rec = store.get_pen(&gid)?.clone();
                if !matches!(rec.status, PenLifecycleStatus::Active) {
                    return None;
                }
                match authority_cache.get_or_load_readonly(&store, &rec) {
                    Ok(state) => Some((rec, state.map(|arc| (*arc).clone()), false)),
                    Err(_) => Some((rec, None, true)),
                }
            })
            .await
            .ok()
            .flatten()
        };
        if let Some((rec, state, authority_log_error)) = disk_info {
            self.reconcile_embedded_host_for_pen(&rec, state, authority_log_error, None)
                .await;
        }
    }

    /// Reconciles the embedded per-pen [`HostdServer`] lifecycle against verified Layer-0 state,
    /// local opt-in `shares.json`, live `ALPN_STREAM` listeners, and latest admission metadata
    /// (`G2`, `G3`, `G6`, `#4665 §3`).
    pub(super) fn reconcile_embedded_host_for_pen<'a>(
        self: &'a Arc<Self>,
        rec: &'a PenClientRecord,
        authority_state: Option<AuthorityState>,
        authority_log_error: bool,
        sk_transport_opt: Option<Ed25519SecretKey>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.reconcile_embedded_host_for_pen_inner(
            rec,
            authority_state,
            authority_log_error,
            sk_transport_opt,
        ))
    }

    async fn reconcile_embedded_host_for_pen_inner(
        self: &Arc<Self>,
        rec: &PenClientRecord,
        authority_state: Option<AuthorityState>,
        authority_log_error: bool,
        sk_transport_opt: Option<Ed25519SecretKey>,
    ) {
        let _hosting_guard = self.hosting_lock.lock().await;
        if self.cancel.is_cancelled() {
            return;
        }

        let gid = rec.group_id;
        let snapshot = {
            let mut pens = self.active_pens.lock().await;
            let Some(running) = pens.get_mut(&gid) else {
                return;
            };
            let finished_host = if running
                .embedded_host
                .as_ref()
                .is_some_and(|h| !h.is_running())
            {
                running.self_dial_slot.store(Arc::new(None));
                running.embedded_host.take()
            } else {
                None
            };
            let existing_server = running
                .embedded_host
                .as_ref()
                .map(|h| Arc::clone(&h.server));
            (
                Arc::clone(&running.endpoint),
                Arc::clone(&running.self_dial_slot),
                Arc::clone(&running.inbound_router),
                Arc::clone(&running.stream_registry),
                Arc::clone(&running.game_registry),
                running.cancel.clone(),
                existing_server,
                finished_host,
                self.current_teardown_gen(&gid),
            )
        };

        let (
            endpoint,
            self_dial_slot,
            inbound_router,
            stream_registry,
            game_registry,
            pen_cancel,
            existing_server,
            finished_host,
            start_gen,
        ) = snapshot;

        if let Some(stale) = finished_host {
            stop_embedded_host(stale, &self_dial_slot, &inbound_router).await;
        }

        if authority_log_error {
            if let Some(hostd) = existing_server {
                hostd
                    .acl()
                    .fail_closed_unverified_state("failed loading persisted authority log");
                self.stop_embedded_host_for_pen_locked(&gid).await;
            }
            return;
        }

        // Push verified Layer-0 state (+ GMK-free Phase-B PeerIdentityMap) into any running
        // embedded HostdServer BEFORE checking `if !should_run` so demotion (`SetDeviceHost(false)`)
        // and self-revocation (`RevokeDevice(self)`) trigger `self_revoked = true` and
        // `HostdServer::run`'s `clear_acme_disk_certs_on_quarantine` path (`P1-3`).
        if let (Some(hostd), Some(state)) = (&existing_server, &authority_state) {
            let (cur_seq, cur_hash) = hostd.acl().head_seq_and_hash().await;
            let cur_min_epoch = hostd.acl().min_owner_epoch();
            let same_head = state.head_seq() == cur_seq
                && state.head_hash() == cur_hash
                && state.owner_epoch() == cur_min_epoch;
            let stale_behind_gossip =
                state.head_seq() < cur_seq && state.owner_epoch() <= cur_min_epoch;

            if !same_head && !stale_behind_gossip {
                let peer_identities = build_peer_identity_map(state, rec.directory.as_ref());
                if let Err(err) = hostd
                    .acl()
                    .replace_verified_authority_state_with_identities(
                        state.clone(),
                        BTreeMap::new(),
                        Some(peer_identities),
                    )
                    .await
                {
                    warn!(
                        group_id = %gid.to_hex(),
                        pen = %rec.pen_slug,
                        %err,
                        "embedded HostdServer rejected updated AuthorityState; failing closed"
                    );
                    hostd.acl().fail_closed_unverified_state(&err.to_string());
                    self.stop_embedded_host_for_pen_locked(&gid).await;
                    return;
                }
            }
        }

        let shares_res = {
            let state_dir = self.config.state_dir.clone();
            tokio::task::spawn_blocking(move || has_local_opt_in_shares(&state_dir, &gid))
                .await
                .unwrap_or_else(|err| {
                    Err(anyhow::anyhow!("shares opt-in check task panicked: {err}"))
                })
        };
        if let Err(ref err) = shares_res {
            warn!(
                group_id = %gid.to_hex(),
                pen = %rec.pen_slug,
                %err,
                "failed reading local shares.json during embedded hosting reconcile"
            );
        }

        let host_demoted_or_revoked = authority_state
            .as_ref()
            .is_some_and(|st| !st.is_host_active(&rec.device_pubkey));
        let state_allows_hosting = authority_state.as_ref().is_some_and(|st| {
            st.is_host_active(&rec.device_pubkey) && !st.is_frozen() && !st.is_pending_delete()
        });

        // Reconcile persistent `<state_dir>/pens/<gid>/streams.json` v2 into BOTH
        // `stream_registry` (TCP) and `game_registry` (UDP/TCP+UDP) BEFORE checking
        // `is_empty()` so listener-only hosts with 0 `shares.json` start embedded `HostdServer`
        // cleanly (with zero ACME/ALPN_WEB) and removed listeners tear down cleanly (`RT-3`, `RT-7`).
        let mut streams_file_error = false;
        if state_allows_hosting {
            let state_dir = self.config.state_dir.clone();
            let dg = self.dial_guard.clone();
            let pen_slug_for_load = rec.pen_slug.clone();
            let pen_apex_for_load = rec.pen_apex.clone();
            let streams_res = tokio::task::spawn_blocking(move || {
                load_local_opt_in_streams(
                    &state_dir,
                    &gid,
                    Some(&pen_slug_for_load),
                    &pen_apex_for_load,
                    &dg,
                )
            })
            .await
            .unwrap_or_else(|err| Err(anyhow::anyhow!("streams.json check task panicked: {err}")));
            match streams_res {
                Ok((stream_specs, game_specs)) => {
                    if let Err(err) =
                        stream_registry.reconcile_persistent(stream_specs, &self.dial_guard)
                    {
                        streams_file_error = true;
                        warn!(
                            group_id = %gid.to_hex(),
                            pen = %rec.pen_slug,
                            %err,
                            "failed reconciling persistent TCP streams.json into StreamHostRegistry (fail-closed)"
                        );
                    }
                    if let Err(err) = game_registry.reconcile_persistent(
                        game_specs,
                        UpstreamPolicy::default(),
                        &self.dial_guard,
                    ) {
                        streams_file_error = true;
                        warn!(
                            group_id = %gid.to_hex(),
                            pen = %rec.pen_slug,
                            %err,
                            "failed reconciling persistent UDP/TCP+UDP streams.json into GameHostRegistry (fail-closed)"
                        );
                    }
                }
                Err(err) => {
                    streams_file_error = true;
                    warn!(
                        group_id = %gid.to_hex(),
                        pen = %rec.pen_slug,
                        %err,
                        "failed reading local streams.json during embedded hosting reconcile (fail-closed)"
                    );
                }
            }
        }

        let has_active_stream_listeners = !stream_registry.is_empty() || !game_registry.is_empty();
        let should_run = match (&existing_server, &shares_res) {
            (_, Ok(true)) => state_allows_hosting,
            (_, Ok(false)) => {
                state_allows_hosting
                    && (has_active_stream_listeners
                        || (existing_server.is_some() && streams_file_error))
            }
            (Some(_), Err(_)) => state_allows_hosting,
            (None, Err(_)) => state_allows_hosting && has_active_stream_listeners,
        };

        if !should_run {
            if existing_server.is_some() {
                self.stop_embedded_host_for_pen_locked(&gid).await;
            } else {
                self_dial_slot.store(Arc::new(None));
                inbound_router.clear_embedded_host();
            }
            // Clear cached ACME certs and local streams.json on disk for offline demotion
            // (`existing_server == None`) and as defense-in-depth after live demotion/revocation
            // (`P1-3`, `RT-7`).
            if host_demoted_or_revoked {
                stream_registry.cancel_all();
                game_registry.cancel_all();
                clear_pen_acme_certs_on_disk(&self.config.state_dir, &gid).await;
                clear_pen_streams_file_on_demotion(&self.config.state_dir, &gid).await;
            }
            return;
        }

        let Some(state) = authority_state else {
            return;
        };

        // Case A: Embedded HostdServer is already running (AuthorityState already pushed above)
        // — reconcile PeerIdentityMap on directory-only refreshes (`same_head == true` after
        // `member rename`, `member restore`), ALPNs, and pen admission.
        if let Some(hostd) = existing_server {
            let desired_identities = build_peer_identity_map(&state, rec.directory.as_ref());
            if *hostd.acl().peer_identities_snapshot() != desired_identities {
                hostd.acl().update_peer_identities(desired_identities).await;
            }
            if let Err(err) = hostd.recompute_alpns() {
                warn!(
                    group_id = %gid.to_hex(),
                    pen = %rec.pen_slug,
                    %err,
                    "embedded HostdServer failed recomputing endpoint ALPNs"
                );
            }
            inbound_router.sync_hosting_alpns_now();
            let candidate_binding = rec.pen_slug_binding.clone().or_else(|| {
                rec.directory
                    .as_ref()
                    .and_then(|d| d.pen_slug_binding.clone())
            });
            let candidate_voucher = rec.admission_voucher.clone();
            let current_admission = hostd.active_pen_admission();
            if (current_admission.pen_slug_binding != candidate_binding
                || current_admission.admission_voucher != candidate_voucher)
                && let Err(err) = hostd
                    .update_pen_admission(candidate_binding, candidate_voucher)
                    .await
            {
                warn!(
                    group_id = %gid.to_hex(),
                    pen = %rec.pen_slug,
                    %err,
                    "embedded HostdServer rejected pen admission update; keeping previous admission state"
                );
            }
            return;
        }

        // Case B: Pen is newly eligible for embedded hosting — start HostdServer on shared endpoint.
        let sk_transport = match sk_transport_opt {
            Some(sk) => sk,
            None => match self.load_pen_transport_key(rec).await {
                Some(sk) => sk,
                None => return,
            },
        };

        let hostd_cfg = self.build_embedded_hostd_config(rec);
        let cert_resolver = ShareCertResolver::new();
        {
            let preload_cfg = hostd_cfg.clone();
            let preload_state = state.clone();
            let preload_pk = rec.device_pubkey;
            let preload_resolver = Arc::clone(&cert_resolver);
            let preload_dg = self.dial_guard.clone();
            let preload_res = tokio::task::spawn_blocking(move || {
                hogman_hostd::preload_cached_certs_for_config(
                    &preload_cfg,
                    &preload_state,
                    &preload_pk,
                    &preload_resolver,
                    Some(&preload_dg),
                )
            })
            .await;
            match preload_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warn!(
                        group_id = %gid.to_hex(),
                        pen = %rec.pen_slug,
                        %err,
                        "failed preloading cached single-SAN certs for embedded hosting"
                    );
                    return;
                }
                Err(err) => {
                    warn!(
                        group_id = %gid.to_hex(),
                        pen = %rec.pen_slug,
                        %err,
                        "cert preload task panicked for embedded hosting"
                    );
                    return;
                }
            }
        }

        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(&endpoint),
            Ed25519SecretKey::from_bytes(*sk_transport.as_bytes()),
        );
        opts.dial_guard = self.dial_guard.clone();
        opts.inbound_runtime = self.inbound_runtime_handle();
        opts.stream_registry = Some(Arc::clone(&stream_registry));
        opts.game_registry = Some(Arc::clone(&game_registry));
        opts.external_inbound_router = true;
        opts.initial_peer_identities =
            Some(build_peer_identity_map(&state, rec.directory.as_ref()));

        let inner_weak = Arc::downgrade(self);
        let daemon_rt = tokio::runtime::Handle::current();
        opts.on_external_authority_entries = Some(Arc::new(move |entries: Vec<SignedLogEntry>| {
            if let Some(inner) = inner_weak.upgrade() {
                let paired: Vec<(SignedLogEntry, Option<CheckpointBlob>)> =
                    entries.into_iter().map(|e| (e, None)).collect();
                daemon_rt.spawn(async move {
                    if let Err(err) = inner.ingest_verified_layer0_entries(&gid, paired).await {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "failed persisting externally ingested Layer-0 entries into daemon store"
                        );
                    }
                });
            }
        }));

        let server = match HostdServer::start_embedded(hostd_cfg, state, cert_resolver, opts).await
        {
            Ok(srv) => srv,
            Err(err) => {
                warn!(
                    group_id = %gid.to_hex(),
                    pen = %rec.pen_slug,
                    %err,
                    "failed starting embedded HostdServer for pen"
                );
                return;
            }
        };

        let host_cancel = pen_cancel.child_token();
        let run_srv = Arc::clone(&server);
        let run_cancel = host_cancel.clone();
        let run_rt = self
            .inbound_runtime_handle()
            .unwrap_or_else(tokio::runtime::Handle::current);
        let run_task = run_rt.spawn(async move {
            if let Err(err) = run_srv.run(run_cancel).await {
                warn!(group_id = %gid.to_hex(), %err, "embedded HostdServer run loop exited with error");
            }
        });

        let handle = EmbeddedHostHandle {
            server: Arc::clone(&server),
            cancel: host_cancel.clone(),
            run_task: Some(run_task),
        };
        // Guard the uncommitted embedded host across `active_pens.lock().await` so task
        // cancellation can never orphan `HostdServer` or leave inbound hosting ALPNs enabled.
        let mut uncommitted_guard = UncommittedEmbeddedHostGuard {
            handle: Some(handle),
            self_dial_slot: Arc::clone(&self_dial_slot),
            inbound_router: Arc::clone(&inbound_router),
        };

        let commit_ok = {
            let mut pens = self.active_pens.lock().await;
            if !self.cancel.is_cancelled()
                && self.current_teardown_gen(&gid) == start_gen
                && let Some(running) = pens.get_mut(&gid)
                && Arc::ptr_eq(&running.endpoint, &endpoint)
                && running.embedded_host.is_none()
            {
                let committed = uncommitted_guard.handle.take().expect("just set Some");
                running
                    .inbound_router
                    .attach_embedded_host(server, host_cancel);
                running.embedded_host = Some(committed);
                true
            } else {
                // Raced teardown/cancel during startup: stop the freshly started host cleanly.
                drop(pens);
                if let Some(aborted) = uncommitted_guard.handle.take() {
                    stop_embedded_host(aborted, &self_dial_slot, &inbound_router).await;
                }
                false
            }
        };

        if commit_ok {
            info!(
                pen = %rec.pen_slug,
                group_id = %gid.to_hex(),
                "started embedded HostdServer on shared pen endpoint"
            );
        }
    }

    /// Spawns a debounced `pens/*/{shares,streams,dials}.json` watcher keeping `daemon.sock`
    /// 100% read-only (`G8`, `RT-3`, `RT-7`).
    pub(super) fn spawn_shares_watcher(self: &Arc<Self>) -> JoinHandle<()> {
        let inner_weak = Arc::downgrade(self);
        let cancel = self.cancel.clone();
        let poll_interval = self
            .config
            .shares_watch_interval
            .max(Duration::from_millis(25));
        let debounce_window = (poll_interval / 2).max(Duration::from_millis(20));

        tokio::spawn(async move {
            let mut last_applied: HashMap<(GroupId, WatchedFileKind), Option<FileStamp>> =
                HashMap::new();
            let mut pending: HashMap<(GroupId, WatchedFileKind), (Option<FileStamp>, Instant)> =
                HashMap::new();

            let stat_all_for_gids = |state_dir: std::path::PathBuf, gids: Vec<GroupId>| {
                let mut out = HashMap::with_capacity(gids.len() * 3);
                for gid in gids {
                    let shares_path = ops::default_shares_file_path(&state_dir, &gid);
                    let streams_path = ops::default_streams_file_path(&state_dir, &gid);
                    let connects_path =
                        super::connects::default_connects_file_path(&state_dir, &gid);
                    out.insert((gid, WatchedFileKind::Shares), stat_watched_file(&shares_path));
                    out.insert(
                        (gid, WatchedFileKind::Streams),
                        stat_watched_file(&streams_path),
                    );
                    out.insert(
                        (gid, WatchedFileKind::Connects),
                        stat_watched_file(&connects_path),
                    );
                }
                out
            };

            // Seed initial stamps for pens that are already active at watcher start.
            if let Some(inner) = inner_weak.upgrade() {
                let initial_gids: Vec<GroupId> =
                    inner.active_pens.lock().await.keys().copied().collect();
                let state_dir = inner.config.state_dir.clone();
                let initial_stamps =
                    tokio::task::spawn_blocking(move || stat_all_for_gids(state_dir, initial_gids))
                        .await
                        .unwrap_or_default();
                for (key, stamp) in initial_stamps {
                    last_applied.insert(key, stamp);
                }
            }

            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if cancel.is_cancelled() {
                    break;
                }
                let Some(inner) = inner_weak.upgrade() else {
                    break;
                };

                let active_snapshot: Vec<(GroupId, Option<Arc<HostdServer>>)> = {
                    let pens = inner.active_pens.lock().await;
                    pens.iter()
                        .map(|(gid, running)| {
                            (
                                *gid,
                                running
                                    .embedded_host
                                    .as_ref()
                                    .filter(|h| h.is_running())
                                    .map(|h| Arc::clone(&h.server)),
                            )
                        })
                        .collect()
                };

                let active_ids: std::collections::HashSet<GroupId> =
                    active_snapshot.iter().map(|(gid, _)| *gid).collect();
                last_applied.retain(|(gid, _), _| active_ids.contains(gid));
                pending.retain(|(gid, _), _| active_ids.contains(gid));

                let stat_targets: Vec<GroupId> =
                    active_snapshot.iter().map(|(gid, _)| *gid).collect();
                let state_dir_for_stat = inner.config.state_dir.clone();
                let current_stamps: HashMap<(GroupId, WatchedFileKind), Option<FileStamp>> =
                    tokio::task::spawn_blocking(move || {
                        stat_all_for_gids(state_dir_for_stat, stat_targets)
                    })
                    .await
                    .unwrap_or_default();

                let now = Instant::now();
                let mut ready_actions: Vec<(GroupId, WatchedFileKind)> = Vec::new();

                for (gid, hostd_opt) in active_snapshot {
                    for kind in [
                        WatchedFileKind::Connects,
                        WatchedFileKind::Shares,
                        WatchedFileKind::Streams,
                    ] {
                        let key = (gid, kind);
                        let cur_stamp = current_stamps.get(&key).cloned().flatten();

                        // Initialize unseen active pens (added after watcher start).
                        last_applied.entry(key).or_insert_with(|| match kind {
                            WatchedFileKind::Connects => cur_stamp.clone(),
                            WatchedFileKind::Shares | WatchedFileKind::Streams => {
                                if hostd_opt.is_some() {
                                    cur_stamp.clone()
                                } else {
                                    None
                                }
                            }
                        });

                        let applied_stamp = last_applied.get(&key).and_then(|s| s.clone());
                        if cur_stamp == applied_stamp {
                            pending.remove(&key);
                            continue;
                        }

                        match pending.get_mut(&key) {
                            Some((prev_pending, since)) => {
                                if *prev_pending != cur_stamp {
                                    *prev_pending = cur_stamp;
                                    *since = now;
                                } else if now.duration_since(*since) >= debounce_window {
                                    pending.remove(&key);
                                    last_applied.insert(key, cur_stamp);
                                    ready_actions.push((gid, kind));
                                }
                            }
                            None => {
                                pending.insert(key, (cur_stamp, now));
                            }
                        }
                    }
                }

                // Process `Connects` BEFORE `Shares`/`Streams` so newly registered connect UDS/TCP
                // bind guards enter `DialGuard` before any `HostdServer` starts or reloads (`RT-5`).
                ready_actions.sort_by_key(|(_, kind)| match kind {
                    WatchedFileKind::Connects => 0u8,
                    WatchedFileKind::Shares => 1u8,
                    WatchedFileKind::Streams => 2u8,
                });

                inner.apply_watched_file_actions(ready_actions).await;
            }
        })
    }

    /// Applies a debounced batch of `(GroupId, WatchedFileKind)` changes under
    /// `pen_config_reload_lock` so watcher-driven reloads and empty-host stops serialize cleanly
    /// with IPC [`Self::reload_pen_config`] and [`Self::reload_persistent_streams_for_pen`]
    /// (`I-176`).
    ///
    /// Preserves strict acyclic lock order:
    ///   `pen_config_reload_lock` -> `reconcile_lock` -> `hosting_lock` -> `store_lock` / `active_pens`.
    /// Re-reads each pen's live `HostdServer` handle from `active_pens` AFTER acquiring
    /// `pen_config_reload_lock` so a pre-lock snapshot can never target a replaced or stopped host.
    async fn apply_watched_file_actions(
        self: &Arc<Self>,
        ready_actions: Vec<(GroupId, WatchedFileKind)>,
    ) {
        if ready_actions.is_empty() || self.cancel.is_cancelled() {
            return;
        }

        #[cfg(test)]
        test_hooks::notify_watcher_before_reload_lock(&ready_actions);

        let _reload_guard = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => return,
            guard = self.pen_config_reload_lock.lock() => guard,
        };
        if self.cancel.is_cancelled() {
            return;
        }

        #[cfg(test)]
        test_hooks::notify_watcher_acquired_reload_lock(&ready_actions);

        let mut needs_store_refresh = false;
        for (gid, kind) in ready_actions {
            if self.cancel.is_cancelled() {
                break;
            }
            match kind {
                WatchedFileKind::Connects => {
                    if let Err(err) = self.reconcile_connects_for_pen(&gid).await {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "ignoring invalid or unsafe connects.json change (fail-closed)"
                        );
                    }
                }
                WatchedFileKind::Shares => {
                    let hostd_opt = {
                        let pens = self.active_pens.lock().await;
                        pens.get(&gid)
                            .and_then(|r| r.embedded_host.as_ref())
                            .filter(|h| h.is_running())
                            .map(|h| Arc::clone(&h.server))
                    };
                    let shares_path = ops::default_shares_file_path(&self.config.state_dir, &gid);
                    let load_res = tokio::task::spawn_blocking(move || {
                        ops::load_local_shares_file_optional(&shares_path)
                    })
                    .await
                    .unwrap_or_else(|err| Err(anyhow::anyhow!("shares load task panicked: {err}")));
                    match load_res {
                        Ok(Some(local_file)) if !local_file.shares.is_empty() => {
                            if let Some(hostd) = hostd_opt {
                                match hostd.reload_shares().await {
                                    Ok(count) => {
                                        if let Some(router) = self
                                            .active_pens
                                            .lock()
                                            .await
                                            .get(&gid)
                                            .map(|r| Arc::clone(&r.inbound_router))
                                        {
                                            router.sync_hosting_alpns_now();
                                        }
                                        info!(
                                            group_id = %gid.to_hex(),
                                            shares = count,
                                            "debounced shares.json watcher reloaded embedded HostdServer shares"
                                        );
                                        needs_store_refresh = true;
                                    }
                                    Err(err) => {
                                        warn!(
                                            group_id = %gid.to_hex(),
                                            %err,
                                            "debounced shares.json reload failed validation; keeping existing verified share routes"
                                        );
                                    }
                                }
                            } else {
                                debug!(
                                    group_id = %gid.to_hex(),
                                    "shares.json appeared for non-hosted pen; scheduling daemon reconcile"
                                );
                                needs_store_refresh = true;
                            }
                        }
                        Ok(_) => {
                            if let Some(hostd) = hostd_opt {
                                // `RT-7` lifecycle fix: ALWAYS reconcile `reload_shares()`
                                // FIRST, then stop `HostdServer` ONLY when both shares AND
                                // `stream_registry.is_empty()` AND `game_host.is_empty()`.
                                if let Err(err) = hostd.reload_shares().await {
                                    warn!(
                                        group_id = %gid.to_hex(),
                                        %err,
                                        "failed clearing share routes during shares.json removal"
                                    );
                                }
                                if let Some(router) = self
                                    .active_pens
                                    .lock()
                                    .await
                                    .get(&gid)
                                    .map(|r| Arc::clone(&r.inbound_router))
                                {
                                    router.sync_hosting_alpns_now();
                                }
                                if hostd.stream_registry().is_empty()
                                    && hostd.game_host().is_empty()
                                {
                                    info!(
                                        group_id = %gid.to_hex(),
                                        "shares.json became empty or was removed with zero active listeners; stopping embedded HostdServer"
                                    );
                                    self.stop_embedded_host_for_pen(&gid).await;
                                } else {
                                    info!(
                                        group_id = %gid.to_hex(),
                                        "shares.json became empty or was removed while stream/game listeners remain active; cleared share routes and kept embedded HostdServer running"
                                    );
                                }
                                needs_store_refresh = true;
                            }
                        }
                        Err(err) => {
                            warn!(
                                group_id = %gid.to_hex(),
                                %err,
                                "ignoring invalid or unsafe shares.json change (fail-closed)"
                            );
                        }
                    }
                }
                WatchedFileKind::Streams => {
                    if let Err(err) = self.reload_persistent_streams_for_pen_locked(&gid).await {
                        warn!(
                            group_id = %gid.to_hex(),
                            %err,
                            "ignoring invalid or unsafe streams.json change (fail-closed)"
                        );
                    }
                }
            }
        }

        if needs_store_refresh
            && !self.cancel.is_cancelled()
            && let Err(err) = self.refresh_from_store().await
        {
            warn!(%err, "daemon shares watcher refresh_from_store failed");
        }
    }
}

#[cfg(test)]
mod test_hooks {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use hogman_dag::GroupId;
    use tokio::sync::Notify;

    use super::WatchedFileKind;

    type PauseSlot = (Arc<Notify>, Arc<Notify>);
    type WatcherProbeSlot = (Arc<Notify>, Arc<AtomicBool>);

    static RELOAD_PAUSE_HOOKS: Mutex<Option<HashMap<GroupId, PauseSlot>>> = Mutex::new(None);
    static WATCHER_LOCK_PROBES: Mutex<Option<HashMap<GroupId, WatcherProbeSlot>>> =
        Mutex::new(None);

    pub(super) struct ReloadPauseGuard {
        group_id: GroupId,
    }

    impl Drop for ReloadPauseGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = RELOAD_PAUSE_HOOKS.lock()
                && let Some(map) = guard.as_mut()
            {
                map.remove(&self.group_id);
            }
        }
    }

    pub(super) fn arm_reload_pause(
        group_id: GroupId,
    ) -> (ReloadPauseGuard, Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let mut guard = RELOAD_PAUSE_HOOKS
            .lock()
            .expect("RELOAD_PAUSE_HOOKS lock poisoned");
        guard
            .get_or_insert_with(HashMap::new)
            .insert(group_id, (Arc::clone(&entered), Arc::clone(&release)));
        (ReloadPauseGuard { group_id }, entered, release)
    }

    pub(super) async fn maybe_pause_reload_pen_config_after_snapshot(group_id: &GroupId) {
        let pair = {
            let guard = RELOAD_PAUSE_HOOKS
                .lock()
                .expect("RELOAD_PAUSE_HOOKS lock poisoned");
            guard.as_ref().and_then(|map| map.get(group_id).cloned())
        };
        if let Some((entered, release)) = pair {
            entered.notify_one();
            release.notified().await;
        }
    }

    pub(super) struct WatcherProbeGuard {
        group_id: GroupId,
    }

    impl Drop for WatcherProbeGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = WATCHER_LOCK_PROBES.lock()
                && let Some(map) = guard.as_mut()
            {
                map.remove(&self.group_id);
            }
        }
    }

    pub(super) fn arm_watcher_lock_probe(
        group_id: GroupId,
    ) -> (WatcherProbeGuard, Arc<Notify>, Arc<AtomicBool>) {
        let before_lock = Arc::new(Notify::new());
        let acquired = Arc::new(AtomicBool::new(false));
        let mut guard = WATCHER_LOCK_PROBES
            .lock()
            .expect("WATCHER_LOCK_PROBES lock poisoned");
        guard
            .get_or_insert_with(HashMap::new)
            .insert(group_id, (Arc::clone(&before_lock), Arc::clone(&acquired)));
        (WatcherProbeGuard { group_id }, before_lock, acquired)
    }

    pub(super) fn notify_watcher_before_reload_lock(ready_actions: &[(GroupId, WatchedFileKind)]) {
        let notifies: Vec<Arc<Notify>> = {
            let guard = WATCHER_LOCK_PROBES
                .lock()
                .expect("WATCHER_LOCK_PROBES lock poisoned");
            let Some(map) = guard.as_ref() else {
                return;
            };
            ready_actions
                .iter()
                .filter_map(|(gid, _)| map.get(gid).map(|(n, _)| Arc::clone(n)))
                .collect()
        };
        for notify in notifies {
            notify.notify_one();
        }
    }

    pub(super) fn notify_watcher_acquired_reload_lock(
        ready_actions: &[(GroupId, WatchedFileKind)],
    ) {
        let flags: Vec<Arc<AtomicBool>> = {
            let guard = WATCHER_LOCK_PROBES
                .lock()
                .expect("WATCHER_LOCK_PROBES lock poisoned");
            let Some(map) = guard.as_ref() else {
                return;
            };
            ready_actions
                .iter()
                .filter_map(|(gid, _)| map.get(gid).map(|(_, f)| Arc::clone(f)))
                .collect()
        };
        for flag in flags {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("read_dir");
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// Advances `i` past a Rust string literal (`"..."`, `b"..."`), raw string (`r#"..."#`,
    /// `br#"..."#`), char literal (`'a'`), line comment (`//...`), or nested block comment
    /// (`/* ... */`). Returns `true` if a literal or comment was consumed.
    fn skip_rust_comment_or_literal(bytes: &[u8], i: &mut usize) -> bool {
        let n = bytes.len();
        if *i >= n {
            return false;
        }
        // Line comment
        if bytes[*i] == b'/' && *i + 1 < n && bytes[*i + 1] == b'/' {
            *i += 2;
            while *i < n && bytes[*i] != b'\n' {
                *i += 1;
            }
            return true;
        }
        // Nested block comment
        if bytes[*i] == b'/' && *i + 1 < n && bytes[*i + 1] == b'*' {
            *i += 2;
            let mut depth = 1usize;
            while *i < n && depth > 0 {
                if bytes[*i] == b'/' && *i + 1 < n && bytes[*i + 1] == b'*' {
                    depth += 1;
                    *i += 2;
                } else if bytes[*i] == b'*' && *i + 1 < n && bytes[*i + 1] == b'/' {
                    depth -= 1;
                    *i += 2;
                } else {
                    *i += 1;
                }
            }
            return true;
        }
        // Raw string: r#"..."#, br#"..."#, cr#"..."#
        let raw_start = if bytes[*i] == b'r' {
            Some(*i + 1)
        } else if matches!(bytes[*i], b'b' | b'c') && *i + 1 < n && bytes[*i + 1] == b'r' {
            Some(*i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                j += 1;
                while j < n {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while k < n && matched < hashes && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            *i = k;
                            return true;
                        }
                    }
                    j += 1;
                }
                *i = n;
                return true;
            }
        }
        // Normal / byte / c string literal
        let str_quote = if bytes[*i] == b'"' {
            Some(*i)
        } else if matches!(bytes[*i], b'b' | b'c') && *i + 1 < n && bytes[*i + 1] == b'"' {
            Some(*i + 1)
        } else {
            None
        };
        if let Some(q) = str_quote {
            let mut j = q + 1;
            while j < n {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(n);
                } else if bytes[j] == b'"' {
                    *i = j + 1;
                    return true;
                } else {
                    j += 1;
                }
            }
            *i = n;
            return true;
        }
        // Char / byte literal (avoid confusing lifetimes like `'a` with char literals)
        if bytes[*i] == b'\'' {
            if *i + 2 < n && bytes[*i + 1] == b'\\' {
                let mut j = *i + 3;
                while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    *i = j + 1;
                    return true;
                }
            } else if *i + 2 < n && bytes[*i + 2] == b'\'' {
                *i += 3;
                return true;
            }
        }
        false
    }

    /// Checks if `bytes[pos..]` starts a `#[cfg(test)]` outer attribute (tolerating internal
    /// whitespace) and returns the index immediately after its closing `]`.
    fn match_cfg_test_attr(bytes: &[u8], pos: usize) -> Option<usize> {
        let n = bytes.len();
        if pos + 2 > n || bytes[pos] != b'#' || bytes[pos + 1] != b'[' {
            return None;
        }
        let mut i = pos + 2;
        let mut depth = 1usize;
        let start = i;
        while i < n && depth > 0 {
            if skip_rust_comment_or_literal(bytes, &mut i) {
                continue;
            }
            match bytes[i] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        if depth != 0 {
            return None;
        }
        let inner = std::str::from_utf8(&bytes[start..i - 1]).ok()?;
        let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
        (compact == "cfg(test)").then_some(i)
    }

    /// Strips ONLY actual `#[cfg(test)]`-annotated items/blocks from Rust source while
    /// preserving all following production code (including files that declare
    /// `#[cfg(test)] mod tests;` or `#[cfg(test)] use ...;` near the top of the file) and
    /// preserving original line numbers (`P2-1`).
    fn strip_cfg_test_items(src: &str) -> String {
        let bytes = src.as_bytes();
        let n = bytes.len();
        let mut out = String::with_capacity(n);
        let mut i = 0usize;

        while i < n {
            let start_i = i;
            if skip_rust_comment_or_literal(bytes, &mut i) {
                out.push_str(&src[start_i..i]);
                continue;
            }
            if let Some(after_attr) = match_cfg_test_attr(bytes, i) {
                let mut j = after_attr;
                // Skip any stacked outer attributes (e.g. `#[allow(...)]`), comments, and
                // whitespace before the annotated item itself.
                loop {
                    while j < n && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let before = j;
                    if skip_rust_comment_or_literal(bytes, &mut j) {
                        continue;
                    }
                    if j + 1 < n && bytes[j] == b'#' && bytes[j + 1] == b'[' {
                        j += 2;
                        let mut adepth = 1usize;
                        while j < n && adepth > 0 {
                            if skip_rust_comment_or_literal(bytes, &mut j) {
                                continue;
                            }
                            match bytes[j] {
                                b'[' => adepth += 1,
                                b']' => adepth -= 1,
                                _ => {}
                            }
                            j += 1;
                        }
                        continue;
                    }
                    if j == before {
                        break;
                    }
                }

                // Skip the single item annotated by `#[cfg(test)]`: either up to `;` at
                // delimiter depth 0 (e.g. `mod tests;`, `use ...;`) or through the matching
                // closing `}` of its block body (e.g. `mod tests { ... }`, `fn f() { ... }`).
                let mut brace_depth = 0usize;
                let mut paren_depth = 0usize;
                let mut bracket_depth = 0usize;
                while j < n {
                    if skip_rust_comment_or_literal(bytes, &mut j) {
                        continue;
                    }
                    match bytes[j] {
                        b'(' => {
                            paren_depth += 1;
                            j += 1;
                        }
                        b')' => {
                            paren_depth = paren_depth.saturating_sub(1);
                            j += 1;
                        }
                        b'[' => {
                            bracket_depth += 1;
                            j += 1;
                        }
                        b']' => {
                            bracket_depth = bracket_depth.saturating_sub(1);
                            j += 1;
                        }
                        b'{' => {
                            brace_depth += 1;
                            j += 1;
                        }
                        b'}' => {
                            j += 1;
                            if brace_depth > 0 {
                                brace_depth -= 1;
                                if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                                    break;
                                }
                            }
                        }
                        b';' if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                            j += 1;
                            break;
                        }
                        _ => j += 1,
                    }
                }
                // Preserve exact line numbering for diagnostics.
                for &b in &bytes[start_i..j] {
                    if b == b'\n' {
                        out.push('\n');
                    }
                }
                i = j;
                continue;
            }

            let ch = src[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    #[test]
    fn strip_cfg_test_items_preserves_production_code_after_mod_tests_decl() {
        let sample = r#"
mod tunnel;

#[cfg(test)]
mod tests;

#[cfg(test)]
use std::collections::HashMap;

pub fn prod_after_decl() {
    call_real_prod_fn();
}

#[cfg(test)]
#[allow(dead_code)]
mod inline_tests {
    fn helper() {
        let decoy = "}";
        /* nested /* } */ comment */
        handle_duplex_web_stream();
    }
}

pub fn prod_after_inline_mod() {
    still_audited();
}
"#;
        let stripped = strip_cfg_test_items(sample);
        assert!(stripped.contains("call_real_prod_fn()"));
        assert!(stripped.contains("still_audited()"));
        assert!(!stripped.contains("mod tests;"));
        assert!(!stripped.contains("handle_duplex_web_stream"));
    }

    #[test]
    fn swinherd_5425_condition1_single_caller_asserted_self_dial_call_site() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        if !manifest_dir.is_dir() {
            eprintln!("skipping source audit: relocated test binary without checkout");
            return;
        }
        let cli_src_dir = manifest_dir.join("src");
        let mut files = Vec::new();
        collect_rs_files(&cli_src_dir, &mut files);
        files.sort();

        let mut self_dial_sites: Vec<(String, usize, String)> = Vec::new();
        let mut forbidden_bypass_sites: Vec<(String, usize, String)> = Vec::new();
        for path in files {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            let content = std::fs::read_to_string(&path).expect("read source file");
            let prod_code = strip_cfg_test_items(&content);
            let rel = path
                .strip_prefix(&cli_src_dir)
                .unwrap_or(&path)
                .display()
                .to_string();
            for (idx, line) in prod_code.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains("handle_self_dial_web_stream") {
                    self_dial_sites.push((rel.clone(), idx + 1, trimmed.to_owned()));
                }
                if trimmed.contains("handle_duplex_web_stream")
                    || trimmed.contains("handle_tls_stream")
                {
                    forbidden_bypass_sites.push((rel.clone(), idx + 1, trimmed.to_owned()));
                }
            }
        }

        assert_eq!(
            self_dial_sites.len(),
            1,
            "handle_self_dial_web_stream must appear at EXACTLY ONE production call site across crates/hogman-cli/src, found: {self_dial_sites:?}"
        );
        let (rel_path, line_no, _) = &self_dial_sites[0];
        assert!(
            rel_path.ends_with("daemon/hosting.rs") || rel_path.ends_with("daemon\\hosting.rs"),
            "single self-dial call site must live in daemon/hosting.rs, found {rel_path}:{line_no}"
        );
        assert!(
            forbidden_bypass_sites.is_empty(),
            "handle_duplex_web_stream and handle_tls_stream MUST appear at ZERO production call sites in crates/hogman-cli/src, found: {forbidden_bypass_sites:?}"
        );

        let hosting_src = std::fs::read_to_string(cli_src_dir.join("daemon").join("hosting.rs"))
            .expect("read hosting.rs");
        let prod_hosting = strip_cfg_test_items(&hosting_src);
        let fn_start = prod_hosting
            .find("fn open_local_self_dial(")
            .expect("open_local_self_dial function must exist");
        let fn_body = &prod_hosting[fn_start..];
        let fn_end = fn_body.find("\n}").expect("end of open_local_self_dial");
        let fn_slice = &fn_body[..fn_end];
        assert!(
            fn_slice.contains("handle_self_dial_web_stream(stream, cancel)"),
            "open_local_self_dial MUST invoke HostdServer::handle_self_dial_web_stream(stream, cancel) with no caller-supplied peer_pubkey:\n{fn_slice}"
        );
    }

    #[test]
    fn cc13_merge_local_hosted_shares_preserves_tcp_udp_and_localhost_port() {
        use super::{load_local_opt_in_streams, merge_local_hosted_shares_for_self_dial};
        use crate::ops::{
            LOCAL_SHARES_FILE_VERSION, LocalAllowedPeers, LocalShareKind, LocalShareSpec,
            LocalSharesFile, LocalStreamSpec, LocalStreamsFile, default_shares_file_path,
            default_streams_file_path, save_local_shares_file,
        };
        use crate::state::PenClientRecord;
        use hogman_dag::{
            AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HostShareKind, HybridKemKeyPair,
            IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
            WrapAlg, compute_key_commit, encrypt_directory, sign_acme_root_grant, sign_device_pop,
            wrap_gmk,
        };
        use hogman_hostd::ssrf::DialGuard;
        use url::Url;

        hogman_net::ensure_crypto_provider();
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random suffix");
        let tmp_dir = std::env::temp_dir().join(format!("hm-cc13-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&tmp_dir).expect("create temp state dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 state dir");
        }

        let sk_owner = Ed25519SecretKey::generate().expect("owner key");
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .expect("recovery bundle");
        let sk_host = Ed25519SecretKey::generate().expect("host key");
        let dev_pk = sk_host.public_key();
        let dev_kem = HybridKemKeyPair::generate().expect("kem");
        let dev_ek = dev_kem.public_key().expect("ek");
        let dev_pop = sign_device_pop(&sk_host, &group_id, &dev_ek).expect("pop");
        let gmk = Gmk::generate().expect("gmk");
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).expect("dev wrap");
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .expect("rec wrap");

        let mut dir = DirectorySnapshot {
            pen_name: "Game Pen".to_owned(),
            pen_slug: "gamepen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "host-box".to_owned(),
                member_id: None,
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).expect("dir");
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs() as i64;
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
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: dev_pk,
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
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .expect("freshness"),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .expect("sign genesis");

        let mut state = AuthorityState::from_genesis(genesis).expect("state");
        let grant_id = GrantId::generate().expect("grant id");
        let expires_at_unix = now_unix + 3_600;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &group_id,
            state.owner_epoch(),
            &grant_id,
            &dev_pk,
            expires_at_unix,
        );
        let grant_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: dev_pk,
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)
        .expect("sign grant");
        state.apply_entry(grant_entry, None).expect("apply grant");

        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "gamepen".to_owned(),
            "pens.example".to_owned(),
            dev_pk,
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            state.head_seq(),
            state.head_hash(),
            Url::parse("https://registry.example").expect("url"),
            Vec::new(),
            None,
        );

        // 1. shares.json v2 merges Web self-dial share cleanly.
        let shares_path = default_shares_file_path(&tmp_dir, &group_id);
        let shares_file = LocalSharesFile {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug: Some("gamepen".to_owned()),
            shares: vec![LocalShareSpec {
                slug: "status".to_owned(),
                fqdn: None,
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:8080".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        };
        save_local_shares_file(&shares_path, &shares_file).expect("save shares.json");

        let mut resolved = Vec::new();
        merge_local_hosted_shares_for_self_dial(&state, &rec, &tmp_dir, now_unix, &mut resolved);
        let web = resolved
            .iter()
            .find(|r| r.share_slug == "status")
            .expect("status web share merged");
        assert_eq!(web.kind, HostShareKind::Web);

        // 2. streams.json v2 partitions UDP and TCP+UDP listeners cleanly into GameListenerSpecs!
        let streams_path = default_streams_file_path(&tmp_dir, &group_id);
        let mut streams_file = LocalStreamsFile::new(vec![
            LocalStreamSpec {
                service: "minecraft".to_owned(),
                target_tcp: Some("127.0.0.1:25565".parse().unwrap()),
                target_unix: None,
                proto: hogman_hostd::config::GameProtocol::TcpUdp,
                allowed_peers: LocalAllowedPeers::All,
                direct_only: true,
                http_identity: false,
            },
            LocalStreamSpec {
                service: "v6game".to_owned(),
                target_tcp: Some("[::1]:2456".parse().unwrap()),
                target_unix: None,
                proto: hogman_hostd::config::GameProtocol::Udp,
                allowed_peers: LocalAllowedPeers::All,
                direct_only: true,
                http_identity: false,
            },
        ]);
        streams_file.pen_slug = Some("gamepen".to_owned());
        streams_file
            .save_to_file(&streams_path)
            .expect("save streams.json v2");

        let (tcp_specs, game_specs) = load_local_opt_in_streams(
            &tmp_dir,
            &group_id,
            Some("gamepen"),
            "pens.example",
            &DialGuard::new(),
        )
        .expect("load streams.json v2");
        assert!(tcp_specs.is_empty());
        assert_eq!(game_specs.len(), 2);
        let mc = game_specs
            .iter()
            .find(|g| g.service == "minecraft")
            .expect("minecraft game listener");
        assert_eq!(mc.protocol, hogman_hostd::config::GameProtocol::TcpUdp);
        assert_eq!(mc.target, "127.0.0.1:25565".parse().unwrap());
        assert_eq!(mc.fqdn, "minecraft--gamepen.pens.example");
        let v6 = game_specs
            .iter()
            .find(|g| g.service == "v6game")
            .expect("v6game listener");
        assert_eq!(v6.protocol, hogman_hostd::config::GameProtocol::Udp);
        assert_eq!(v6.target, "[::1]:2456".parse().unwrap());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn watched_file_blake3_hash_distinguishes_same_length_same_tick_edits_and_caps_size() {
        use super::{MAX_WATCHED_FILE_HASH_BYTES, hash_watched_file_bounded};

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random");
        let dir = std::env::temp_dir().join(format!("hm-filestamp-blake3-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("shares.json");

        // Two writes of identical byte length within the same timestamp tick with different content.
        let payload_a = br#"{"version":1,"shares":[{"slug":"aaaa"}]}"#;
        let payload_b = br#"{"version":1,"shares":[{"slug":"bbbb"}]}"#;
        assert_eq!(payload_a.len(), payload_b.len());

        std::fs::write(&file_path, payload_a).unwrap();
        let hash_a = hash_watched_file_bounded(&file_path).expect("hash payload_a");
        #[cfg(not(unix))]
        let stamp_a = super::stat_watched_file(&file_path).expect("stamp_a");

        std::fs::write(&file_path, payload_b).unwrap();
        let hash_b = hash_watched_file_bounded(&file_path).expect("hash payload_b");
        #[cfg(not(unix))]
        let stamp_b = super::stat_watched_file(&file_path).expect("stamp_b");

        assert_ne!(
            hash_a, hash_b,
            "same-length writes with different content MUST produce distinct blake3 hashes"
        );
        #[cfg(not(unix))]
        {
            assert_eq!(stamp_a.len, stamp_b.len);
            assert_ne!(
                stamp_a, stamp_b,
                "Windows FileStamp MUST differ on same-length same-tick content mutation"
            );
            assert_ne!(stamp_a.content_hash, stamp_b.content_hash);
        }

        // Oversized (> 256 KiB) file must fail closed to None rather than reading unbounded bytes.
        let oversized = vec![b'x'; (MAX_WATCHED_FILE_HASH_BYTES + 1) as usize];
        std::fs::write(&file_path, &oversized).unwrap();
        assert_eq!(
            hash_watched_file_bounded(&file_path),
            None,
            "file exceeding 256 KiB must fail closed with content_hash: None"
        );
        #[cfg(not(unix))]
        {
            let oversized_stamp = super::stat_watched_file(&file_path).expect("oversized stamp");
            assert_eq!(oversized_stamp.content_hash, None);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v0215_zero_overhead_idle_host_has_no_opt_in_shares_streams_or_hosting_alpns() {
        use super::{has_local_opt_in_shares, load_local_opt_in_streams};
        use hogman_dag::GroupId;
        use hogman_hostd::ssrf::DialGuard;

        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random");
        let state_dir = std::env::temp_dir().join(format!("hm-idle-host-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let gid = GroupId::generate().unwrap();
        let dial_guard = DialGuard::new();

        // Idle desktop host (`is_host=true`, valid 90d CertGrant, 0 local shares, 0 local streams):
        // opt-in gates stay false, embedded HostdServer never starts, zero ACME certs requested!
        assert!(!has_local_opt_in_shares(&state_dir, &gid).unwrap());
        let (tcp_specs, game_specs) = load_local_opt_in_streams(
            &state_dir,
            &gid,
            Some("idlepen"),
            "pens.example",
            &dial_guard,
        )
        .unwrap();
        assert!(tcp_specs.is_empty());
        assert!(game_specs.is_empty());
        assert!(!state_dir.join("pens").join(gid.to_hex()).join("acme").exists());

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn v0215_build_peer_identity_map_empty_on_pre_phase_b_and_populated_on_phase_b_excluding_revoked()
    {
        use super::build_peer_identity_map;
        use hogman_dag::{
            AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
            GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
            PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
            compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
        };

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let dev1 = Ed25519SecretKey::generate().unwrap();
        let kem1 = HybridKemKeyPair::generate().unwrap();
        let ek1 = kem1.public_key().unwrap();
        let gmk1 = Gmk::generate().unwrap();
        let now = crate::ops::unix_now_secs();
        let mut dir_phase_a = DirectorySnapshot {
            pen_name: "IdentPen".to_owned(),
            pen_slug: "identpen".to_owned(),
            ..Default::default()
        };
        dir_phase_a.members.insert(
            dev1.public_key(),
            MemberProfile {
                handle: "Alice".to_owned(),
                device_name: "mac".to_owned(),
                member_id: None,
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
                initial_device_pubkey: dev1.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: ek1.clone(),
                initial_device_pop: sign_device_pop(&dev1, &gid, &ek1).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(&gmk1, &ek1, &gid, 1, 1, &dev1.public_key()).unwrap(),
                recovery_wrap: wrap_gmk(&gmk1, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk1),
                directory: encrypt_directory(&gmk1, &gid, 1, 1, 1, &sk_owner.public_key(), &dir_phase_a)
                    .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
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

        // Add & then revoke dev2 so it is in state.revoked_pubkeys().
        let dev2 = Ed25519SecretKey::generate().unwrap();
        let kem2 = HybridKemKeyPair::generate().unwrap();
        let ek2 = kem2.public_key().unwrap();
        let add2 = UnsignedLogEntry {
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
                device_pubkey: dev2.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek2.clone(),
                device_pop: sign_device_pop(&dev2, &gid, &ek2).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk1, &ek2, &gid, 1, 1, &dev2.public_key()).unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(add2, None).unwrap();

        let gmk2 = Gmk::generate().unwrap();
        let revoke2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 3,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: dev2.public_key(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&gid, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(&gmk2, &rb.ek_recovery, &gid, 1, 2, &rb.pk_recovery)
                    .unwrap(),
                directory: encrypt_directory(&gmk2, &gid, 1, 2, 2, &sk_owner.public_key(), &dir_phase_a)
                    .unwrap(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke2, None).unwrap();

        // 1. Pre-Phase-B directory -> EMPTY identity map (fail-closed omit).
        assert!(build_peer_identity_map(&state, Some(&dir_phase_a)).is_empty());
        assert!(build_peer_identity_map(&state, None).is_empty());

        // 2. Phase-B directory -> populates active dev1 with lowercase handle + member_id,
        //    and excludes revoked dev2 even if stale entry remains in directory!
        let mut dir_phase_b = dir_phase_a;
        dir_phase_b.members.get_mut(&dev1.public_key()).unwrap().member_id = Some([0x11u8; 16]);
        dir_phase_b.members.insert(
            dev2.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "old-box".to_owned(),
                member_id: Some([0x22u8; 16]),
            },
        );
        let map = build_peer_identity_map(&state, Some(&dir_phase_b));
        assert_eq!(map.len(), 1);
        let v1 = map.get(&dev1.public_key()).expect("active dev1 present");
        assert_eq!(v1.handle, "alice");
        assert_eq!(v1.member_id, [0x11u8; 16]);
        assert!(!map.contains_key(&dev2.public_key()));
    }

    struct I176HostingTestFixture {
        state_dir: std::path::PathBuf,
        group_id: hogman_dag::GroupId,
        peer_pk: hogman_dag::Ed25519PublicKey,
        daemon: std::sync::Arc<crate::daemon::DaemonRuntime>,
    }

    impl I176HostingTestFixture {
        async fn start(tag: &str) -> Self {
            use hogman_dag::{
                AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash,
                GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, LogOp, MemberProfile,
                PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
                derive_pen_transport_key, encrypt_directory, sign_device_pop, wrap_gmk,
            };
            use hogman_hostd::config::{
                GameProtocol, LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile,
            };
            use url::Url;

            use crate::daemon::{DaemonConfig, DaemonRuntime};
            use crate::ops::{
                default_streams_file_path, load_or_init_master_seed, store_pen_gmk, unix_now_secs,
            };
            use crate::state::{ClientStore, PenClientRecord, open_device_keychains};

            hogman_net::ensure_crypto_provider();
            let mut rnd = [0u8; 6];
            aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
                .expect("random suffix");
            let state_dir =
                std::env::temp_dir().join(format!("hm-{tag}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&state_dir).expect("create temp state dir");

            let mut store = ClientStore::open(state_dir.clone()).expect("open client store");
            let keychain = open_device_keychains(&state_dir).expect("open device keychains");
            let master_seed = load_or_init_master_seed(&keychain).expect("init master seed");

            let sk_owner = Ed25519SecretKey::generate().expect("generate owner sk");
            let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &sk_owner.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .expect("generate recovery bundle");
            let sk_host = derive_pen_transport_key(&master_seed, &group_id);
            let host_pk = sk_host.public_key();
            let host_kem = HybridKemKeyPair::generate().expect("generate host kem");
            let host_ek = host_kem.public_key().expect("host ek");
            let gmk = Gmk::generate().expect("generate gmk");
            let now = unix_now_secs();

            let mut dir = DirectorySnapshot {
                pen_name: "I176 Pen".to_owned(),
                pen_slug: "i176pen".to_owned(),
                ..Default::default()
            };
            dir.members.insert(
                host_pk,
                MemberProfile {
                    handle: "alice".to_owned(),
                    device_name: "host-box".to_owned(),
                    member_id: None,
                },
            );
            let enc_dir =
                encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir)
                    .expect("encrypt genesis directory");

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
                    initial_device_pubkey: host_pk,
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: host_ek.clone(),
                    initial_device_pop: sign_device_pop(&sk_host, &group_id, &host_ek)
                        .expect("sign host pop"),
                    initial_device_is_host: true,
                    initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk)
                        .expect("wrap host gmk"),
                    recovery_wrap: wrap_gmk(
                        &gmk,
                        &rec_bundle.ek_recovery,
                        &group_id,
                        1,
                        1,
                        &rec_bundle.pk_recovery,
                    )
                    .expect("wrap recovery gmk"),
                    key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
                    directory: enc_dir,
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                        &rec_bundle.sk_recovery,
                        group_id,
                        now - 60,
                    )
                    .expect("sign freshness"),
                    owner_ek_hash: None,
                })),
            }
            .sign(&sk_owner)
            .expect("sign genesis");

            let mut state = AuthorityState::from_genesis(genesis).expect("apply genesis");
            let peer_sk = Ed25519SecretKey::generate().expect("generate peer sk");
            let peer_pk = peer_sk.public_key();
            let peer_kem = HybridKemKeyPair::generate().expect("generate peer kem");
            let peer_ek = peer_kem.public_key().expect("peer ek");
            let add_peer = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: 2,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: peer_pk,
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: peer_ek.clone(),
                    device_pop: sign_device_pop(&peer_sk, &group_id, &peer_ek)
                        .expect("sign peer pop"),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk, &peer_ek, &group_id, 1, 1, &peer_pk)
                        .expect("wrap peer gmk"),
                })),
            }
            .sign(&sk_owner)
            .expect("sign add peer");
            state.apply_entry(add_peer, None).expect("apply add peer");

            store_pen_gmk(&keychain, group_id, &gmk).expect("store gmk");
            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "i176pen".to_owned(),
                "pens.example".to_owned(),
                host_pk,
                sk_owner.public_key(),
                rec_bundle.pk_recovery,
                state.owner_epoch(),
                state.recovery_epoch(),
                state.gmk_epoch(),
                state.head_seq(),
                state.head_hash(),
                Url::parse("http://127.0.0.1:9").unwrap(),
                Vec::new(),
                Some(dir),
            );
            store.upsert_pen(rec).expect("upsert pen");
            store
                .save_pen_authority_log(&state)
                .expect("save authority log");

            // Seed one persistent TCP stream listener (and 0 shares) so embedded HostdServer starts.
            let mut streams_file = LocalStreamsFile::new(vec![LocalStreamSpec {
                service: "rpc".to_owned(),
                proto: GameProtocol::Tcp,
                target_tcp: Some("127.0.0.1:19176".parse().unwrap()),
                target_unix: None,
                allowed_peers: LocalAllowedPeers::Explicit(vec![peer_pk.to_hex()]),
                http_identity: false,
                direct_only: true,
            }]);
            streams_file.pen_slug = Some("i176pen".to_owned());
            streams_file
                .save_to_file(&default_streams_file_path(&state_dir, &group_id))
                .expect("save initial streams.json");

            let mut cfg = DaemonConfig::new(state_dir.clone());
            cfg.allow_insecure_http = true;
            cfg.allow_relay_disabled = true;
            cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
            // Disable background watcher polling so tests drive watcher actions deterministically.
            cfg.shares_watch_interval = std::time::Duration::from_secs(3600);
            let daemon = std::sync::Arc::new(
                DaemonRuntime::start(cfg)
                    .await
                    .expect("start daemon with embedded host"),
            );

            // Confirm embedded HostdServer is actively running for the persistent stream listener.
            {
                let pens = daemon.inner.active_pens.lock().await;
                let running = pens.get(&group_id).expect("pen active in daemon");
                assert!(
                    running
                        .embedded_host
                        .as_ref()
                        .is_some_and(|h| h.is_running()),
                    "embedded HostdServer must be running for initial streams.json"
                );
            }

            Self {
                state_dir,
                group_id,
                peer_pk,
                daemon,
            }
        }

        async fn shutdown(self) {
            self.daemon.shutdown_shared().await;
            let _ = std::fs::remove_dir_all(&self.state_dir);
        }
    }

    #[tokio::test]
    async fn i176_reload_pen_config_serializes_with_shares_watcher_without_host_stopped_rollback() {
        use std::sync::atomic::Ordering;

        use hogman_hostd::config::{
            LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamsFile,
        };

        use super::{WatchedFileKind, test_hooks};
        use crate::ops::{
            default_shares_file_path, default_streams_file_path, save_local_shares_file,
        };

        let fx = I176HostingTestFixture::start("i176-race").await;
        let _ = fx.peer_pk;

        // Simulate `hogman apply` transitioning from stream-only to share-only:
        // write a new share in shares.json AND empty streams.json.
        let shares_file = LocalSharesFile::new(
            Some("i176pen".to_owned()),
            vec![LocalShareSpec {
                slug: "app".to_owned(),
                fqdn: Some("app--i176pen.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:18176".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        );
        save_local_shares_file(
            &default_shares_file_path(&fx.state_dir, &fx.group_id),
            &shares_file,
        )
        .expect("save updated shares.json");
        let mut empty_streams = LocalStreamsFile::new(Vec::new());
        empty_streams.pen_slug = Some("i176pen".to_owned());
        empty_streams
            .save_to_file(&default_streams_file_path(&fx.state_dir, &fx.group_id))
            .expect("save emptied streams.json");

        // Arm deterministic pause right after `reload_pen_config` snapshots `hostd_opt`
        // and BEFORE `hostd.reload_shares().await?`, plus a watcher lock probe.
        let (_pause_guard, reload_entered, reload_release) =
            test_hooks::arm_reload_pause(fx.group_id);
        let (_probe_guard, watcher_before_lock, watcher_acquired) =
            test_hooks::arm_watcher_lock_probe(fx.group_id);

        let inner_for_reload = std::sync::Arc::clone(&fx.daemon.inner);
        let gid = fx.group_id;
        let reload_task =
            tokio::spawn(async move { inner_for_reload.reload_pen_config(&gid).await });

        // Wait deterministically until `reload_pen_config` has snapshotted `hostd_opt` and paused.
        reload_entered.notified().await;

        // While `reload_pen_config` is paused mid-flight, trigger the watcher's Streams action
        // which sees empty streams.json and would stop the host if not serialized by
        // `pen_config_reload_lock`.
        let inner_for_watcher = std::sync::Arc::clone(&fx.daemon.inner);
        let watcher_task = tokio::spawn(async move {
            inner_for_watcher
                .apply_watched_file_actions(vec![(gid, WatchedFileKind::Streams)])
                .await;
        });

        // Wait deterministically until the watcher has reached `pen_config_reload_lock.lock()`.
        watcher_before_lock.notified().await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Watcher MUST remain blocked on `pen_config_reload_lock` and MUST NOT stop HostdServer!
        assert!(
            !watcher_acquired.load(Ordering::SeqCst),
            "watcher must block on pen_config_reload_lock while reload_pen_config is mid-flight"
        );
        assert!(
            !watcher_task.is_finished(),
            "watcher task must not finish before reload_pen_config releases pen_config_reload_lock"
        );
        {
            let pens = fx.daemon.inner.active_pens.lock().await;
            let running = pens.get(&gid).expect("pen still active");
            assert!(
                running
                    .embedded_host
                    .as_ref()
                    .is_some_and(|h| h.is_running()),
                "embedded HostdServer must remain running while reload_pen_config holds pen_config_reload_lock"
            );
        }

        // Release `reload_pen_config` -> MUST complete cleanly with ZERO `Forbidden("host stopped")`!
        reload_release.notify_one();
        reload_task
            .await
            .expect("reload_pen_config task join")
            .expect("reload_pen_config must succeed without Forbidden(host stopped) rollback");
        watcher_task
            .await
            .expect("watcher task join after reload_pen_config completes");
        assert!(
            watcher_acquired.load(Ordering::SeqCst),
            "watcher must acquire pen_config_reload_lock and finish once reload_pen_config releases it"
        );

        // Final state: embedded HostdServer is still running with the new web share active and
        // 0 stream listeners.
        {
            let pens = fx.daemon.inner.active_pens.lock().await;
            let running = pens.get(&gid).expect("pen still active");
            let host = running
                .embedded_host
                .as_ref()
                .expect("embedded HostdServer must remain running for active share");
            assert!(host.is_running(), "embedded HostdServer must still be running");
            assert!(
                host.server.stream_registry().is_empty(),
                "removed stream listener must be cleared"
            );
            assert!(
                host.server
                    .active_shares()
                    .iter()
                    .any(|s| s.fqdn == "app--i176pen.pens.example"),
                "reloaded share must remain active on embedded HostdServer"
            );
        }

        fx.shutdown().await;
    }

    #[tokio::test]
    async fn i176_watcher_still_stops_embedded_host_when_streams_and_shares_both_empty() {
        use hogman_hostd::config::{
            LocalShareKind, LocalShareSpec, LocalSharesFile, LocalStreamsFile,
        };

        use super::WatchedFileKind;
        use crate::ops::{
            default_shares_file_path, default_streams_file_path, save_local_shares_file,
        };

        let fx = I176HostingTestFixture::start("i176-empty-stop").await;
        let gid = fx.group_id;

        // 1. Streams watcher path: empty streams.json while shares.json is absent -> watcher MUST
        //    cleanly stop embedded HostdServer when no reload_pen_config is in flight.
        let mut empty_streams = LocalStreamsFile::new(Vec::new());
        empty_streams.pen_slug = Some("i176pen".to_owned());
        empty_streams
            .save_to_file(&default_streams_file_path(&fx.state_dir, &gid))
            .expect("save emptied streams.json");

        fx.daemon
            .inner
            .apply_watched_file_actions(vec![(gid, WatchedFileKind::Streams)])
            .await;

        {
            let pens = fx.daemon.inner.active_pens.lock().await;
            let running = pens.get(&gid).expect("pen still active");
            assert!(
                running.embedded_host.is_none(),
                "watcher must stop embedded HostdServer when streams.json becomes empty and shares.json is empty"
            );
        }

        // 2. Shares watcher path: re-start embedded HostdServer via shares.json, then empty
        //    shares.json while streams.json is empty -> watcher MUST stop embedded HostdServer.
        let shares_file = LocalSharesFile::new(
            Some("i176pen".to_owned()),
            vec![LocalShareSpec {
                slug: "app".to_owned(),
                fqdn: Some("app--i176pen.pens.example".to_owned()),
                kind: LocalShareKind::Web,
                upstream_url: Some("http://127.0.0.1:18177".to_owned()),
                tls_pin: None,
                root_dir: None,
                direct_only: false,
            }],
        );
        save_local_shares_file(&default_shares_file_path(&fx.state_dir, &gid), &shares_file)
            .expect("save shares.json");
        fx.daemon
            .refresh_from_store()
            .await
            .expect("refresh_from_store restarts embedded host for shares.json");
        {
            let pens = fx.daemon.inner.active_pens.lock().await;
            let running = pens.get(&gid).expect("pen still active");
            assert!(
                running
                    .embedded_host
                    .as_ref()
                    .is_some_and(|h| h.is_running()),
                "embedded HostdServer must restart when shares.json becomes non-empty"
            );
        }

        let empty_shares = LocalSharesFile::new(Some("i176pen".to_owned()), Vec::new());
        save_local_shares_file(
            &default_shares_file_path(&fx.state_dir, &gid),
            &empty_shares,
        )
        .expect("save emptied shares.json");
        fx.daemon
            .inner
            .apply_watched_file_actions(vec![(gid, WatchedFileKind::Shares)])
            .await;

        {
            let pens = fx.daemon.inner.active_pens.lock().await;
            let running = pens.get(&gid).expect("pen still active");
            assert!(
                running.embedded_host.is_none(),
                "watcher must stop embedded HostdServer when shares.json becomes empty and streams.json is empty"
            );
        }

        fx.shutdown().await;
    }
}
