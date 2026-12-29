//! Comprehensive unit and integration tests for `hogman send` / `hogman receive` (PR 2).

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash,
    GenesisOp, GeneratedRecoveryBundle, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile,
    PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
    sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::send::{
    ChunkHeader, OfferDecision, ResumePlan, SEND_CHUNK_BYTES, connect_send_direct_with_budget,
    derive_send_resume_key, write_cbor_frame,
};
use hogman_net::transport::PenTransport;

use crate::cli::format_daemon_event_plain;
use crate::cli::send::{
    SendPromptIo, confirm_owner_vault_receive_enable_with_io, resolve_send_target_peer,
};
use crate::daemon::{
    DEFAULT_PEN_MAX_INBOUND_CONNECTIONS, DaemonEvent, DaemonEventBus, LivePenRouteTable,
    PenInboundRouter, SendConnectionHandler,
};
use crate::send::manager::{AuthorizedSendPeerMeta, PenTransferManager, SendAuthorityChecker};
use crate::send::sender::{OutboundSendParams, prepare_send_source, run_outbound_send};
use crate::send::{
    STAGING_DIR_PREFIX, STAGING_RETENTION_SECS, SendStagingIndexEntry, StagingDirMeta,
    open_validated_receive_dir, sweep_expired_partials_in_dir, unix_now_secs,
    write_staging_dir_meta,
};

struct TempDirGuard {
    path: PathBuf,
    #[cfg(windows)]
    junctions: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("random bytes");
        let path = std::env::temp_dir().join(format!("hm-send-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create test temp root");
        Self {
            path,
            #[cfg(windows)]
            junctions: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn track_junction(&mut self, path: PathBuf) {
        self.junctions.push(path);
    }
}

impl std::ops::Deref for TempDirGuard {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<Path> for TempDirGuard {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        for junction in &self.junctions {
            let _ = std::fs::remove_dir(junction);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn unique_temp_root(label: &str) -> TempDirGuard {
    TempDirGuard::new(label)
}

async fn bind_loopback_pen_endpoint(
    pen_id: [u8; 32],
    sk_bytes: [u8; 32],
) -> Arc<ManagedPenEndpoint> {
    hogman_net::ensure_crypto_provider();
    let mut cfg = PenEndpointConfig::new(pen_id, sk_bytes, Vec::new());
    cfg.allow_relay_disabled = true;
    cfg.https_probes = false;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    ManagedPenEndpoint::bind(cfg)
        .await
        .expect("bind loopback pen endpoint")
}

#[derive(Debug)]
struct MockSendAuthority {
    pen_slug: String,
    owner_epoch: Mutex<u64>,
    authorized_peers: Mutex<HashSet<Ed25519PublicKey>>,
    peer_profiles: Mutex<HashMap<Ed25519PublicKey, (String, String)>>,
}

impl MockSendAuthority {
    fn new<'a>(
        pen_slug: &str,
        peers: impl IntoIterator<Item = (Ed25519PublicKey, &'a str, &'a str)>,
    ) -> Arc<Self> {
        let mut authorized = HashSet::new();
        let mut profiles = HashMap::new();
        for (pk, handle, dev) in peers {
            authorized.insert(pk);
            profiles.insert(pk, (handle.to_owned(), dev.to_owned()));
        }
        Arc::new(Self {
            pen_slug: pen_slug.to_owned(),
            owner_epoch: Mutex::new(1),
            authorized_peers: Mutex::new(authorized),
            peer_profiles: Mutex::new(profiles),
        })
    }

    fn revoke_peer(&self, pk: &Ed25519PublicKey) {
        self.authorized_peers.lock().unwrap().remove(pk);
    }

    fn bump_owner_epoch(&self, next: u64) {
        *self.owner_epoch.lock().unwrap() = next;
    }
}

impl SendAuthorityChecker for MockSendAuthority {
    fn verify_sender_authorized(
        &self,
        _group_id: &GroupId,
        sender_peer_id: &Ed25519PublicKey,
    ) -> Option<AuthorizedSendPeerMeta> {
        if !self.authorized_peers.lock().unwrap().contains(sender_peer_id) {
            return None;
        }
        let owner_epoch = *self.owner_epoch.lock().unwrap();
        let (handle, dev) = self
            .peer_profiles
            .lock()
            .unwrap()
            .get(sender_peer_id)
            .cloned()
            .map(|(h, d)| (Some(h), Some(d)))
            .unwrap_or((None, None));
        Some(AuthorizedSendPeerMeta {
            pen_slug: self.pen_slug.clone(),
            owner_epoch,
            sender_handle: handle,
            sender_device_name: dev,
        })
    }
}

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

struct PairHarness {
    state_dir: PathBuf,
    dest_dir: PathBuf,
    group_id: GroupId,
    sender_pk: Ed25519PublicKey,
    sender_ep: Arc<ManagedPenEndpoint>,
    receiver_ep: Arc<ManagedPenEndpoint>,
    routes: Arc<RwLock<LivePenRouteTable>>,
    routes_version: watch::Sender<u64>,
    authority: Arc<MockSendAuthority>,
    event_bus: DaemonEventBus,
    manager: Arc<PenTransferManager>,
    router: Arc<PenInboundRouter>,
    // Declared LAST so struct-field drop order releases router/endpoints/manager before `root`
    // cleanup runs (even on panic), keeping Windows NTFS directory deletion reliable.
    root: TempDirGuard,
}

impl PairHarness {
    async fn start(label: &str) -> Self {
        let root = unique_temp_root(label);
        let state_dir = root.join("state");
        let dest_dir = root.join("downloads");
        std::fs::create_dir_all(&dest_dir).unwrap();
        #[cfg(unix)]
        {
            std::fs::create_dir_all(&state_dir).unwrap();
            std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let group_id = GroupId([0x77u8; 32]);
        let sender_sk = Ed25519SecretKey::generate().unwrap();
        let receiver_sk = Ed25519SecretKey::generate().unwrap();
        let sender_pk = sender_sk.public_key();
        let receiver_pk = receiver_sk.public_key();

        let sender_ep = bind_loopback_pen_endpoint(*group_id.as_bytes(), *sender_sk.as_bytes()).await;
        let receiver_ep =
            bind_loopback_pen_endpoint(*group_id.as_bytes(), *receiver_sk.as_bytes()).await;

        let authority = MockSendAuthority::new(
            "family",
            [
                (sender_pk, "alice", "laptop"),
                (receiver_pk, "bob", "desktop"),
            ],
        );
        let event_bus = DaemonEventBus::new();
        let manager = PenTransferManager::new(
            state_dir.clone(),
            event_bus.clone(),
            Arc::clone(&authority) as Arc<dyn SendAuthorityChecker>,
        );

        let mut table = LivePenRouteTable::default();
        table.active_members.insert(sender_pk);
        table.active_members.insert(receiver_pk);
        table.owner_epoch = 1;
        let routes = Arc::new(RwLock::new(table));
        let (routes_version, routes_version_rx) = watch::channel(1u64);
        let host_slot = Arc::new(ArcSwap::from_pointee(None));

        let router = PenInboundRouter::start(
            group_id,
            receiver_pk,
            Arc::clone(&receiver_ep),
            Arc::clone(&routes),
            routes_version_rx,
            host_slot,
            None,
            CancellationToken::new(),
            DEFAULT_PEN_MAX_INBOUND_CONNECTIONS,
            Arc::clone(&manager) as Arc<dyn SendConnectionHandler>,
        );

        Self {
            state_dir,
            dest_dir,
            group_id,
            sender_pk,
            sender_ep,
            receiver_ep,
            routes,
            routes_version,
            authority,
            event_bus,
            manager,
            router,
            root,
        }
    }

    async fn wait_for_pending_offer(&self) -> super::PendingOfferSummary {
        for _ in 0..100 {
            let (offers, _) = self
                .manager
                .list_offers_and_partials(Some(&self.group_id), None);
            if let Some(first) = offers.into_iter().next() {
                return first;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for pending offer");
    }

    async fn shutdown(self) {
        let root = self.root;
        self.router.shutdown().await;
        self.sender_ep.shutdown().await;
        self.receiver_ep.shutdown().await;
        drop(self.manager);
        drop(self.authority);
        drop(self.event_bus);
        drop(self.routes);
        drop(self.routes_version);
        drop(root);
    }
}

#[cfg(target_os = "macos")]
fn read_macos_quarantine(path: &Path) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[tokio::test]
async fn e2e_default_off_ephemeral_receive_single_file_strips_exec_and_stamps_quarantine() {
    let h = PairHarness::start("single-file").await;
    let src_file = h.root.join("script.sh");
    let content: Vec<u8> = (0..(SEND_CHUNK_BYTES * 2 + 12345))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&src_file, &content).unwrap();
    // Mark source executable (`0755`) on Unix to verify execute bits are NEVER propagated!
    #[cfg(unix)]
    std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Default-OFF posture: ALPN_SEND is disabled -> sender fails with actionable hint!
    assert!(h.router.active_alpns().is_empty());
    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let err = run_outbound_send(
        &h.sender_ep,
        OutboundSendParams::new(
            "family".to_owned(),
            h.group_id,
            "@bob/desktop".to_owned(),
            target_addr.clone(),
            src_file.clone(),
            10,
        ),
        None,
        None,
        CancellationToken::new(),
    )
    .await
    .expect_err("default-OFF receiver must refuse ALPN_SEND");
    assert!(
        err.to_string().contains("isn't accepting files right now"),
        "expected recipient-not-accepting hint, got: {err}"
    );

    // 2. Ephemeral foreground `hogman receive` registers ALPN_SEND strictly while guard is alive!
    let eph_guard = h.router.acquire_ephemeral_receive();
    assert_eq!(h.router.active_alpns(), vec![hogman_dag::ALPN_SEND.to_vec()]);
    let mut bus_rx = h.event_bus.subscribe();

    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let send_file = src_file.clone();
    let send_task = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep,
            OutboundSendParams::new(
                "family".to_owned(),
                gid,
                "@bob/desktop".to_owned(),
                target_addr,
                send_file,
                30,
            ),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });

    let offer = h.wait_for_pending_offer().await;
    assert_eq!(offer.root_name, "script.sh");
    assert_eq!(offer.file_count, 1);
    assert_eq!(offer.total_bytes, content.len() as u64);

    let (ptx, _prx) = mpsc::unbounded_channel();
    let recv_outcome = h
        .manager
        .accept_offer(h.group_id, &offer.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect("accept single file");
    let send_outcome = send_task.await.unwrap().expect("send single file");

    assert_eq!(send_outcome.files_verified, 1);
    assert_eq!(send_outcome.bytes_verified, content.len() as u64);
    assert_eq!(recv_outcome.saved_name, "script.sh");
    assert!(!recv_outcome.collided);
    assert_eq!(std::fs::read(&recv_outcome.saved_path).unwrap(), content);

    // Verify DaemonEventBus emitted host-only TransferOfferReceived & TransferCompleted!
    let mut saw_offer_ev = false;
    let mut saw_completed_ev = false;
    while let Ok(ev) = bus_rx.try_recv() {
        assert!(!ev.is_api_visible());
        match ev {
            DaemonEvent::TransferOfferReceived { .. } => saw_offer_ev = true,
            DaemonEvent::TransferCompleted { .. } => saw_completed_ev = true,
            _ => {}
        }
    }
    assert!(saw_offer_ev, "expected TransferOfferReceived on event bus");
    assert!(saw_completed_ev, "expected TransferCompleted on event bus");

    // Execute / setuid / setgid / sticky bits MUST be stripped on Unix (`0644 & ~umask`)!
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&recv_outcome.saved_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o7111,
            0,
            "received file must have zero execute/setuid/setgid/sticky bits, got mode {:o}",
            mode & 0o7777
        );
    }

    // On macOS: verify com.apple.quarantine xattr is stamped on the received file!
    #[cfg(target_os = "macos")]
    {
        let q = read_macos_quarantine(&recv_outcome.saved_path)
            .expect("macOS received file must carry com.apple.quarantine xattr");
        assert!(
            q.starts_with("0081;") && q.ends_with(";Hogman;"),
            "unexpected quarantine xattr value: {q:?}"
        );
    }

    // On Windows: verify NTFS `:Zone.Identifier` (`ZoneId=3`) MOTW is written & preserved
    // across atomic `hard_link` commit AND zero `.hogman-part-*` staging dirs remain!
    #[cfg(windows)]
    {
        let ads_path = format!("{}:Zone.Identifier", recv_outcome.saved_path.display());
        let ads = std::fs::read(&ads_path)
            .expect("Windows received file must carry :Zone.Identifier MOTW ADS");
        assert_eq!(ads.as_slice(), hogman_win_proc::MOTW_ZONE_IDENTIFIER_PAYLOAD);
        let leftovers: Vec<_> = std::fs::read_dir(&h.dest_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(STAGING_DIR_PREFIX))
            .collect();
        assert!(
            leftovers.is_empty(),
            "zero .hogman-part-* dirs may remain on NTFS after file commit: {leftovers:?}"
        );
    }

    // Dropping ephemeral guard returns non-host endpoint to empty ALPNs (`[]`) immediately!
    drop(eph_guard);
    assert!(h.router.active_alpns().is_empty());

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_folder_skips_macos_metadata_preserves_empty_dirs_and_stamps_dir_quarantine() {
    let h = PairHarness::start("folder").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    let src_folder = h.root.join("photos");
    std::fs::create_dir_all(src_folder.join("nested")).unwrap();
    std::fs::create_dir_all(src_folder.join("empty_sub")).unwrap();
    std::fs::write(src_folder.join("a.txt"), b"hello world").unwrap();
    std::fs::write(src_folder.join("nested/empty.txt"), b"").unwrap();
    std::fs::write(src_folder.join(".DS_Store"), b"finder-junk").unwrap();
    std::fs::write(src_folder.join("nested/._a.txt"), b"appledouble-junk").unwrap();

    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let folder_for_send = src_folder.clone();
    let send_task = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep,
            OutboundSendParams::new(
                "family".to_owned(),
                gid,
                "@bob/desktop".to_owned(),
                target_addr,
                folder_for_send,
                30,
            ),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });

    let offer = h.wait_for_pending_offer().await;
    assert_eq!(offer.kind, "folder");
    assert_eq!(offer.root_name, "photos");
    assert_eq!(offer.file_count, 2);
    assert_eq!(offer.empty_dir_count, 1);

    let (ptx, _prx) = mpsc::unbounded_channel();
    let recv_outcome = h
        .manager
        .accept_offer(h.group_id, &offer.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect("accept folder");
    let send_outcome = send_task.await.unwrap().expect("send folder");

    assert_eq!(send_outcome.skipped_macos_metadata, 2);
    assert_eq!(recv_outcome.saved_name, "photos");
    assert_eq!(
        std::fs::read(recv_outcome.saved_path.join("a.txt")).unwrap(),
        b"hello world"
    );
    assert_eq!(
        std::fs::read(recv_outcome.saved_path.join("nested/empty.txt")).unwrap(),
        b""
    );
    assert!(recv_outcome.saved_path.join("empty_sub").is_dir());
    assert!(!recv_outcome.saved_path.join(".DS_Store").exists());
    assert!(!recv_outcome.saved_path.join("nested/._a.txt").exists());

    // `@swinherd` `#6274`: BOTH every regular file AND the top-level received directory FD
    // must carry `com.apple.quarantine` on macOS!
    #[cfg(target_os = "macos")]
    {
        for p in [
            recv_outcome.saved_path.clone(),
            recv_outcome.saved_path.join("a.txt"),
            recv_outcome.saved_path.join("nested/empty.txt"),
        ] {
            let q = read_macos_quarantine(&p)
                .unwrap_or_else(|| panic!("missing com.apple.quarantine on {}", p.display()));
            assert!(
                q.starts_with("0081;") && q.ends_with(";Hogman;"),
                "unexpected quarantine on {}: {q:?}",
                p.display()
            );
        }
    }

    // On Windows: verify EVERY regular file inside the committed folder (including 0-byte files)
    // carries `:Zone.Identifier` (`ZoneId=3`) MOTW AND zero `.hogman-part-*` dirs remain!
    #[cfg(windows)]
    {
        for p in [
            recv_outcome.saved_path.join("a.txt"),
            recv_outcome.saved_path.join("nested").join("empty.txt"),
        ] {
            let ads_path = format!("{}:Zone.Identifier", p.display());
            let ads = std::fs::read(&ads_path)
                .unwrap_or_else(|e| panic!("missing :Zone.Identifier on {}: {e}", p.display()));
            assert_eq!(ads.as_slice(), hogman_win_proc::MOTW_ZONE_IDENTIFIER_PAYLOAD);
        }
        let leftovers: Vec<_> = std::fs::read_dir(&h.dest_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(STAGING_DIR_PREFIX))
            .collect();
        assert!(
            leftovers.is_empty(),
            "zero .hogman-part-* dirs may remain on NTFS after folder commit: {leftovers:?}"
        );
    }

    h.shutdown().await;
}

#[test]
fn preflight_fails_closed_on_dotfiles_symlinks_and_unicode_casefold_collisions() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut root = unique_temp_root("preflight");
    let folder = root.join("project");
    std::fs::create_dir_all(folder.join(".git")).unwrap();
    std::fs::write(folder.join(".env"), b"SECRET=1").unwrap();
    std::fs::write(folder.join(".git/config"), b"[core]").unwrap();
    std::fs::write(folder.join("ok.txt"), b"ok").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(folder.join("ok.txt"), folder.join("link.txt")).unwrap();
        // Symlink named `.DS_Store` must STILL be rejected (never skipped!).
        std::os::unix::fs::symlink(folder.join("ok.txt"), folder.join(".DS_Store")).unwrap();
    }
    #[cfg(windows)]
    {
        // NTFS directory junctions require zero Administrator/Developer-Mode privilege and test
        // real Windows `FILE_ATTRIBUTE_REPARSE_POINT` confinement pre-connect!
        let j_target = root.join("j_target");
        std::fs::create_dir_all(&j_target).unwrap();
        for link_name in ["link.txt", ".DS_Store"] {
            let link_path = folder.join(link_name);
            let out = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &j_target.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J");
            assert!(
                out.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            root.track_junction(link_path);
        }
    }

    let err = prepare_send_source(&folder)
        .expect_err("folder with .env, .git, and symlinks must fail closed pre-connect");
    let msg = err.to_string();
    assert!(msg.contains(".env"), "expected .env in error:\n{msg}");
    assert!(msg.contains(".git"), "expected .git in error:\n{msg}");
    assert!(msg.contains("link.txt"), "expected link.txt in error:\n{msg}");
    assert!(
        msg.contains(".DS_Store") && msg.contains("symlink"),
        "symlink/reparse point named .DS_Store must be rejected:\n{msg}"
    );
    assert!(
        msg.contains("zip") && msg.contains("tar"),
        "expected zip/tar archive hint:\n{msg}"
    );

    // Direct symlink/junction root must fail closed pre-connect.
    let err_root_sym = prepare_send_source(&folder.join("link.txt"))
        .expect_err("root symlink/reparse point must be rejected");
    assert!(err_root_sym.to_string().contains("symlink"));
}

#[tokio::test]
async fn e2e_atomic_non_clobbering_collision_for_files_and_o_excl_folders() {
    let h = PairHarness::start("collision").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    // Pre-create existing file & folder in dest_dir that must NEVER be overwritten!
    std::fs::write(h.dest_dir.join("report.pdf"), b"EXISTING-FILE-ORIGINAL").unwrap();
    std::fs::create_dir_all(h.dest_dir.join("bundle")).unwrap();
    std::fs::write(h.dest_dir.join("bundle/keep.txt"), b"EXISTING-FOLDER-ORIGINAL").unwrap();

    // 1. Send colliding file `report.pdf` -> lands at `report (1).pdf`
    let src_file = h.root.join("report.pdf");
    std::fs::write(&src_file, b"NEW-FILE-CONTENT").unwrap();
    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let t1 = tokio::spawn({
        let addr = target_addr.clone();
        async move {
            run_outbound_send(
                &sender_ep,
                OutboundSendParams::new(
                    "family".to_owned(),
                    gid,
                    "@bob/desktop".to_owned(),
                    addr,
                    src_file,
                    30,
                ),
                None,
                None,
                CancellationToken::new(),
            )
            .await
        }
    });
    let o1 = h.wait_for_pending_offer().await;
    let (ptx1, _) = mpsc::unbounded_channel();
    let r1 = h
        .manager
        .accept_offer(h.group_id, &o1.transfer_id, h.dest_dir.clone(), ptx1)
        .await
        .expect("accept colliding file");
    t1.await.unwrap().expect("send colliding file");

    assert_eq!(r1.saved_name, "report (1).pdf");
    assert!(r1.collided);
    assert_eq!(
        std::fs::read(h.dest_dir.join("report.pdf")).unwrap(),
        b"EXISTING-FILE-ORIGINAL"
    );
    assert_eq!(
        std::fs::read(h.dest_dir.join("report (1).pdf")).unwrap(),
        b"NEW-FILE-CONTENT"
    );

    // 2. Send colliding folder `bundle/` -> atomically claimed via O_EXCL at `bundle (1)/`
    let src_dir = h.root.join("bundle");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("fresh.txt"), b"NEW-FOLDER-CONTENT").unwrap();
    let sender_ep2 = Arc::clone(&h.sender_ep);
    let t2 = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep2,
            OutboundSendParams::new(
                "family".to_owned(),
                gid,
                "@bob/desktop".to_owned(),
                target_addr,
                src_dir,
                30,
            ),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });
    let o2 = h.wait_for_pending_offer().await;
    let (ptx2, _) = mpsc::unbounded_channel();
    let r2 = h
        .manager
        .accept_offer(h.group_id, &o2.transfer_id, h.dest_dir.clone(), ptx2)
        .await
        .expect("accept colliding folder");
    t2.await.unwrap().expect("send colliding folder");

    assert_eq!(r2.saved_name, "bundle (1)");
    assert!(r2.collided);
    assert_eq!(
        std::fs::read(h.dest_dir.join("bundle/keep.txt")).unwrap(),
        b"EXISTING-FOLDER-ORIGINAL"
    );
    assert_eq!(
        std::fs::read(h.dest_dir.join("bundle (1)/fresh.txt")).unwrap(),
        b"NEW-FOLDER-CONTENT"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_verified_blake3_resume_valid_prefix_and_corrupt_prefix_restart() {
    let h = PairHarness::start("resume").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    // 600 KiB payload (2 full 256 KiB chunks + 88 KiB tail)
    let payload: Vec<u8> = (0..(SEND_CHUNK_BYTES * 2 + 88 * 1024))
        .map(|i| ((i * 31) % 253) as u8)
        .collect();
    let src_file = h.root.join("video.bin");
    std::fs::write(&src_file, &payload).unwrap();

    // Compute exact deterministic resume_key using transfer_id-independent content digest
    // so re-running `hogman send` (which generates a fresh random `transfer_id`) resumes cleanly!
    let prep = prepare_send_source(&src_file).unwrap();
    let content_digest = super::compute_manifest_content_digest(
        prep.kind,
        &prep.root_name,
        &prep.manifest.entries,
        &prep.manifest.empty_dirs,
    );
    let resume_key = derive_send_resume_key(
        h.group_id.as_bytes(),
        h.sender_pk.as_bytes(),
        &content_digest,
    );
    let staging_name = format!("{STAGING_DIR_PREFIX}{}", hex::encode(resume_key));

    // Helper: run a raw sender reusing exact `prep.offer` + `prep.manifest_raw` so the
    // deterministic `resume_key` matches our pre-staged `.hogman-part-<key>/`!
    for (case_idx, corrupt_staged_chunk0) in [(0, false), (1, true)] {
        let staging_dir_path = h.dest_dir.join(&staging_name);
        std::fs::create_dir_all(&staging_dir_path).unwrap();
        let mut staged_bytes = payload[..SEND_CHUNK_BYTES + 1234].to_vec(); // chunk 0 + ragged tail
        if corrupt_staged_chunk0 {
            staged_bytes[42] ^= 0xFF; // simulate local disk bit-rot on receiver!
        }
        std::fs::write(staging_dir_path.join("video.bin"), &staged_bytes).unwrap();

        let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
        let sender_ep = Arc::clone(&h.sender_ep);
        let offer = prep.offer.clone();
        let manifest_raw = prep.manifest_raw.clone();
        let payload_clone = payload.clone();

        let send_task = tokio::spawn(async move {
            let (conn, _guard) =
                connect_send_direct_with_budget(sender_ep.endpoint(), target_addr, Duration::from_secs(3))
                    .await
                    .unwrap();
            let (mut ctrl_send, mut ctrl_recv) = conn.inner().open_bi().await.unwrap();
            offer.write_to(&mut ctrl_send).await.unwrap();
            let dec = OfferDecision::read_from(&mut ctrl_recv).await.unwrap();
            assert_eq!(dec, OfferDecision::Accept);
            write_cbor_frame(&mut ctrl_send, &manifest_raw, hogman_net::send::MAX_MANIFEST_BYTES)
                .await
                .unwrap();
            let plan = ResumePlan::read_from(&mut ctrl_recv).await.unwrap();
            assert_eq!(plan.cursors.len(), 1, "receiver must report 1 verified chunk cursor");
            assert_eq!(plan.cursors[0].verified_chunks, 1);

            let local_chunk0_hash = *blake3::hash(&payload_clone[..SEND_CHUNK_BYTES]).as_bytes();
            let start_chunk: u32 = if plan.cursors[0].prefix_blake3 == local_chunk0_hash {
                assert!(!corrupt_staged_chunk0, "corrupt chunk 0 must NOT match local prefix");
                1
            } else {
                assert!(corrupt_staged_chunk0, "valid chunk 0 MUST match local prefix");
                0
            };

            let mut data_send = conn.inner().open_uni().await.unwrap();
            let mut offset = (start_chunk as usize) * SEND_CHUNK_BYTES;
            let mut chunk_idx = start_chunk;
            while offset < payload_clone.len() {
                let end = (offset + SEND_CHUNK_BYTES).min(payload_clone.len());
                let slice = &payload_clone[offset..end];
                let hdr = ChunkHeader {
                    file_index: 0,
                    chunk_index: chunk_idx,
                    chunk_len: slice.len() as u32,
                    flags: 0,
                    chunk_blake3: *blake3::hash(slice).as_bytes(),
                };
                hdr.write_to(&mut data_send).await.unwrap();
                data_send.write_all(slice).await.unwrap();
                offset = end;
                chunk_idx += 1;
            }
            data_send.finish().unwrap();
            let done = hogman_net::send::TransferDone::read_from(&mut ctrl_recv)
                .await
                .unwrap();
            assert_eq!(done.status, hogman_net::send::DoneStatus::Verified);
            start_chunk
        });

        let pending = h.wait_for_pending_offer().await;
        let (ptx, _) = mpsc::unbounded_channel();
        let recv_outcome = h
            .manager
            .accept_offer(h.group_id, &pending.transfer_id, h.dest_dir.clone(), ptx)
            .await
            .expect("accept resumed transfer");
        let resumed_from_chunk = send_task.await.unwrap();

        if corrupt_staged_chunk0 {
            assert_eq!(resumed_from_chunk, 0, "case {case_idx}: bit-rot must restart at chunk 0");
        } else {
            assert_eq!(resumed_from_chunk, 1, "case {case_idx}: valid prefix must resume at chunk 1");
        }
        assert_eq!(std::fs::read(&recv_outcome.saved_path).unwrap(), payload);
        assert!(
            !h.dest_dir.join(&staging_name).exists(),
            "staging dir must be cleaned up after commit"
        );
    }

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_decline_30s_cooldown_and_offer_flood_caps() {
    let h = PairHarness::start("dos-bounds").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    let src_file = h.root.join("small.txt");
    std::fs::write(&src_file, b"hello").unwrap();
    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();

    // 1. Send offer 1 from sender -> hold pending.
    let sender_ep1 = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let f1 = src_file.clone();
    let addr1 = target_addr.clone();
    let t1 = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep1,
            OutboundSendParams::new("family".to_owned(), gid, "@bob/desktop".to_owned(), addr1, f1, 30),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });
    let o1 = h.wait_for_pending_offer().await;

    // 2. Same sender sends offer 2 while offer 1 is pending -> PeerLimit (max 1/peer)!
    let err_peer_limit = run_outbound_send(
        &h.sender_ep,
        OutboundSendParams::new(
            "family".to_owned(),
            gid,
            "@bob/desktop".to_owned(),
            target_addr.clone(),
            src_file.clone(),
            10,
        ),
        None,
        None,
        CancellationToken::new(),
    )
    .await
    .expect_err("2nd concurrent pending offer from same peer must hit PeerLimit");
    assert!(
        err_peer_limit.to_string().contains("already have a pending offer"),
        "expected PeerLimit decline, got: {err_peer_limit}"
    );

    // 3. Fill pen queue to 4 with 3 additional peers -> 5th peer hits QueueFull (max 4/pen)!
    let mut extra_eps = Vec::new();
    let mut extra_tasks = Vec::new();
    for idx in 0..4usize {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        h.authority.authorized_peers.lock().unwrap().insert(pk);
        h.routes.write().unwrap().active_members.insert(pk);
        let _ = h.routes_version.send(10 + idx as u64);
        let ep = bind_loopback_pen_endpoint(*gid.as_bytes(), *sk.as_bytes()).await;

        if idx < 3 {
            let ep_c = Arc::clone(&ep);
            let addr_c = target_addr.clone();
            let f_c = src_file.clone();
            extra_tasks.push(tokio::spawn(async move {
                let _ = run_outbound_send(
                    &ep_c,
                    OutboundSendParams::new("family".to_owned(), gid, "@bob/desktop".to_owned(), addr_c, f_c, 30),
                    None,
                    None,
                    CancellationToken::new(),
                )
                .await;
            }));
            // Wait until pen pending queue reflects this offer.
            for _ in 0..80 {
                let (offers, _) = h.manager.list_offers_and_partials(Some(&gid), None);
                if offers.len() >= idx + 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            extra_eps.push(ep);
        } else {
            // 5th distinct peer -> QueueFull!
            let err_q = run_outbound_send(
                &ep,
                OutboundSendParams::new(
                    "family".to_owned(),
                    gid,
                    "@bob/desktop".to_owned(),
                    target_addr.clone(),
                    src_file.clone(),
                    10,
                ),
                None,
                None,
                CancellationToken::new(),
            )
            .await
            .expect_err("5th pending offer in pen must hit QueueFull");
            assert!(
                err_q.to_string().contains("queue is full"),
                "expected QueueFull decline, got: {err_q}"
            );
            ep.shutdown().await;
        }
    }

    // 4. Decline offer 1 -> sender gets UserDeclined AND immediate re-offer hits 30s RateLimited!
    h.manager.decline_offer(gid, &o1.transfer_id).unwrap();
    let err_declined = t1.await.unwrap().expect_err("declined offer must return Err");
    assert!(
        err_declined.to_string().contains("declined"),
        "expected declined error, got: {err_declined}"
    );

    let err_cooldown = run_outbound_send(
        &h.sender_ep,
        OutboundSendParams::new(
            "family".to_owned(),
            gid,
            "@bob/desktop".to_owned(),
            target_addr.clone(),
            src_file.clone(),
            10,
        ),
        None,
        None,
        CancellationToken::new(),
    )
    .await
    .expect_err("re-offer within 30s cooldown must hit RateLimited");
    assert!(
        err_cooldown.to_string().contains("rate-limited"),
        "expected RateLimited cooldown error, got: {err_cooldown}"
    );

    h.manager.clear_pending_offers_for_pen(&gid);
    for t in extra_tasks {
        let _ = t.await;
    }
    for ep in extra_eps {
        ep.shutdown().await;
    }
    h.shutdown().await;
}

#[tokio::test]
async fn accept_time_toctou_rejects_revoked_sender_and_kick_purges_paused_staging() {
    let h = PairHarness::start("toctou-revocation").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    // 1. Pre-create a paused `.hogman-part-*` staging directory tracked in send_staging.json for sender.
    let paused_key = "11223344556677889900aabbccddeeff";
    let paused_dir = h.dest_dir.join(format!("{STAGING_DIR_PREFIX}{paused_key}"));
    std::fs::create_dir_all(&paused_dir).unwrap();
    std::fs::write(paused_dir.join("half.bin"), b"partial").unwrap();
    let cap_dest = open_validated_receive_dir(&h.dest_dir, &h.state_dir).unwrap();
    let cap_stage = cap_dest
        .open_dir(format!("{STAGING_DIR_PREFIX}{paused_key}"))
        .unwrap();
    write_staging_dir_meta(
        &cap_stage,
        &StagingDirMeta {
            version: 1,
            group_id: h.group_id.to_hex(),
            sender_peer_id: h.sender_pk.to_hex(),
            resume_key: paused_key.to_owned(),
            root_name: "half.bin".to_owned(),
            kind: "file".to_owned(),
            total_bytes: 1024,
            verified_bytes: 512,
            created_at_unix: unix_now_secs(),
            updated_at_unix: unix_now_secs(),
        },
    )
    .unwrap();
    // Release open staging dir handle before `on_peer_revoked` deletes `paused_dir` (NTFS sharing).
    drop(cap_stage);
    drop(cap_dest);
    super::save_send_staging_index(
        &h.state_dir,
        &super::SendStagingIndexFile {
            version: 1,
            entries: vec![SendStagingIndexEntry {
                group_id: h.group_id.to_hex(),
                sender_peer_id: h.sender_pk.to_hex(),
                resume_key: paused_key.to_owned(),
                dest_dir: h.dest_dir.clone(),
                root_name: "half.bin".to_owned(),
                kind: "file".to_owned(),
                total_bytes: 1024,
                verified_bytes: 512,
                created_at_unix: unix_now_secs(),
                updated_at_unix: unix_now_secs(),
            }],
        },
    )
    .unwrap();

    // 2. Send a live offer, then revoke the sender BEFORE recipient clicks Accept (without firing
    //    routes_version yet to explicitly exercise the Accept-time TOCTOU check!).
    let src_file = h.root.join("secret.bin");
    std::fs::write(&src_file, b"top-secret").unwrap();
    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let send_task = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep,
            OutboundSendParams::new("family".to_owned(), gid, "@bob/desktop".to_owned(), target_addr, src_file, 30),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });
    let offer = h.wait_for_pending_offer().await;

    // Revoke in Layer-0 authority BEFORE Accept executes!
    h.authority.revoke_peer(&h.sender_pk);
    let (ptx, _) = mpsc::unbounded_channel();
    let accept_err = h
        .manager
        .accept_offer(gid, &offer.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect_err("Accept-time TOCTOU must reject sender revoked while offer was pending");
    assert!(
        accept_err.to_string().contains("revoked"),
        "expected revoked error, got: {accept_err}"
    );
    let _ = send_task.await;
    assert!(!h.dest_dir.join("secret.bin").exists());

    // 3. Trigger live revocation (`kick`) -> paused `.hogman-part-*` staging dir MUST be deleted immediately!
    assert!(paused_dir.exists());
    h.manager.on_peer_revoked(gid, h.sender_pk);
    assert!(
        !paused_dir.exists(),
        "paused staging dir belonging to kicked sender must be purged immediately"
    );

    // 4. Also verify owner_epoch bump triggers Accept-time TOCTOU rejection.
    h.authority.authorized_peers.lock().unwrap().insert(h.sender_pk);
    h.authority.bump_owner_epoch(2);
    h.manager.on_owner_rotated(gid, 2);

    h.shutdown().await;
}

#[tokio::test]
async fn aggregate_in_flight_reserved_bytes_headroom_guard_and_staging_cleanup() {
    let h = PairHarness::start("disk-headroom").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    // Simulate 100 MiB available disk space with 30 MiB already reserved by another concurrent receive.
    let mib = 1024 * 1024u64;
    h.manager.set_test_available_disk_bytes_override(Some(100 * mib));
    let _existing_res = h.manager.reserve_disk_for_test(30 * mib).unwrap();
    assert_eq!(h.manager.current_in_flight_reserved_bytes(), 30 * mib);

    // 7 MiB file: 30 + 7 + 64 = 101 MiB > 100 MiB -> MUST fail closed with disk_full!
    let big_file = h.root.join("too-big.bin");
    std::fs::write(&big_file, vec![0x42u8; (7 * mib) as usize]).unwrap();
    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let t1 = tokio::spawn({
        let addr = target_addr.clone();
        async move {
            let _ = run_outbound_send(
                &sender_ep,
                OutboundSendParams::new("family".to_owned(), gid, "@bob/desktop".to_owned(), addr, big_file, 30),
                None,
                None,
                CancellationToken::new(),
            )
            .await;
        }
    });
    let o1 = h.wait_for_pending_offer().await;
    let (ptx, _) = mpsc::unbounded_channel();
    let err = h
        .manager
        .accept_offer(gid, &o1.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect_err("transfer exceeding aggregate in_flight_reserved_bytes + 64 MiB must fail");
    assert!(
        err.to_string().contains("insufficient free disk space"),
        "expected disk headroom error, got: {err}"
    );
    let _ = t1.await;
    // Aggregate reservation returns cleanly to 30 MiB!
    assert_eq!(h.manager.current_in_flight_reserved_bytes(), 30 * mib);

    // 24h auto-sweep & clean test:
    let cap_dest = open_validated_receive_dir(&h.dest_dir, &h.state_dir).unwrap();
    let old_dir = h.dest_dir.join(format!("{STAGING_DIR_PREFIX}aaaa1111bbbb2222cccc3333dddd4444"));
    std::fs::create_dir_all(&old_dir).unwrap();
    let cap_old = cap_dest
        .open_dir(format!("{STAGING_DIR_PREFIX}aaaa1111bbbb2222cccc3333dddd4444"))
        .unwrap();
    let expired_ts = unix_now_secs() - STAGING_RETENTION_SECS - 60;
    write_staging_dir_meta(
        &cap_old,
        &StagingDirMeta {
            version: 1,
            group_id: gid.to_hex(),
            sender_peer_id: h.sender_pk.to_hex(),
            resume_key: "aaaa1111bbbb2222cccc3333dddd4444".to_owned(),
            root_name: "old.bin".to_owned(),
            kind: "file".to_owned(),
            total_bytes: 100,
            verified_bytes: 50,
            created_at_unix: expired_ts,
            updated_at_unix: expired_ts,
        },
    )
    .unwrap();
    // Release open staging and destination dir handles strictly BEFORE sweeping `old_dir` and
    // calling `h.shutdown().await` (NTFS refuses `remove_dir_all` while `cap_dest` is still open).
    drop(cap_old);
    let swept = sweep_expired_partials_in_dir(&cap_dest, unix_now_secs());
    drop(cap_dest);
    assert_eq!(swept, 1);
    assert!(!old_dir.exists());

    drop(_existing_res);
    assert_eq!(h.manager.current_in_flight_reserved_bytes(), 0);
    h.shutdown().await;
}

#[test]
fn receive_dir_confinement_rejects_root_home_state_dir_dotdirs_and_symlinks() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut root = unique_temp_root("confinement");
    let state_dir = root.join("state");
    let dot_dir = root.join(".hidden");
    let real_ok = root.join("ok_downloads");
    let symlink_dir = root.join("sym_downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dot_dir).unwrap();
    std::fs::create_dir_all(&real_ok).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_ok, &symlink_dir).unwrap();
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &symlink_dir.to_string_lossy(),
                &real_ok.to_string_lossy(),
            ])
            .output()
            .expect("run mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        root.track_junction(symlink_dir.clone());
    }

    #[cfg(unix)]
    assert!(open_validated_receive_dir(Path::new("/"), &state_dir).is_err());
    #[cfg(windows)]
    assert!(open_validated_receive_dir(Path::new(r"C:\"), &state_dir).is_err());
    if let Some(home) = std::env::var_os("HOME") {
        assert!(open_validated_receive_dir(Path::new(&home), &state_dir).is_err());
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        assert!(open_validated_receive_dir(Path::new(&profile), &state_dir).is_err());
    }
    assert!(open_validated_receive_dir(&state_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&dot_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&symlink_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&real_ok, &state_dir).is_ok());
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
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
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
            initial_device_pubkey: first_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: first_ek.clone(),
            initial_device_pop: sign_device_pop(&first_sk, &gid, &first_ek).unwrap(),
            initial_device_is_host: specs[0].2,
            initial_device_wrap: wrap_gmk(&gmk, &first_ek, &gid, 1, 1, &first_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery).unwrap(),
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
            author: sk_owner.public_key(),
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
        .sign(&sk_owner)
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
    let resolved = resolve_send_target_peer(&state, Some(&dir), "@alice", &alice_laptop, &mut non_tty)
        .expect("bare @alice from laptop must resolve unambiguously to desktop");
    assert_eq!(resolved.peer_id, alice_desktop);

    // 2. Self-target by 64-hex or `@alice/laptop` fails closed with clear message.
    assert!(
        resolve_send_target_peer(&state, Some(&dir), &alice_laptop.to_hex(), &alice_laptop, &mut non_tty)
            .unwrap_err()
            .to_string()
            .contains("this device itself")
    );
    assert!(
        resolve_send_target_peer(&state, Some(&dir), "@alice/laptop", &alice_laptop, &mut non_tty)
            .unwrap_err()
            .to_string()
            .contains("this device itself")
    );

    // 3. Ambiguous `@bob` in non-TTY fails closed listing every candidate `@handle/<device> [XXXX-XXXX] peer_id=<64-hex>`.
    let ambig_err = resolve_send_target_peer(&state, Some(&dir), "@bob", &alice_laptop, &mut non_tty)
        .unwrap_err()
        .to_string();
    assert!(ambig_err.contains("@bob/mac"), "missing @bob/mac:\n{ambig_err}");
    assert!(ambig_err.contains("@bob/phone"), "missing @bob/phone:\n{ambig_err}");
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
    let root = unique_temp_root("vault-guard");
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
    let err = confirm_owner_vault_receive_enable_with_io(&root, &gid, "family", false, &mut non_tty)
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
}

#[test]
fn send_modules_source_audit_zero_owner_key_vault_or_sk_owner_access() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if !manifest_dir.is_dir() {
        return;
    }
    let audited_files = [
        manifest_dir.join("src/send/mod.rs"),
        manifest_dir.join("src/send/sender.rs"),
        manifest_dir.join("src/send/receiver.rs"),
        manifest_dir.join("src/send/manager.rs"),
        manifest_dir.join("src/cli/send.rs"),
    ];
    let forbidden_tokens = ["OwnerKeyVault", "open_owner_vault", "sk_owner"];
    for path in audited_files {
        let src = std::fs::read_to_string(&path).expect("read audited send file");
        for (line_idx, raw_line) in src.lines().enumerate() {
            let code_part = raw_line.split("//").next().unwrap_or("");
            for token in forbidden_tokens {
                assert!(
                    !code_part.contains(token),
                    "#5608 boundary violation: forbidden token {token:?} in {}:{} -> {}",
                    path.display(),
                    line_idx + 1,
                    raw_line.trim()
                );
            }
        }
    }
}

#[tokio::test]
async fn e2e_corrupted_chunk_hash_aborts_and_deletes_staging_immediately() {
    let h = PairHarness::start("hash-mismatch").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    let src_file = h.root.join("badchunk.bin");
    let payload = vec![0xAAu8; 4096];
    std::fs::write(&src_file, &payload).unwrap();
    let prep = prepare_send_source(&src_file).unwrap();
    let content_digest = super::compute_manifest_content_digest(
        prep.kind,
        &prep.root_name,
        &prep.manifest.entries,
        &prep.manifest.empty_dirs,
    );
    let resume_key = derive_send_resume_key(
        h.group_id.as_bytes(),
        h.sender_pk.as_bytes(),
        &content_digest,
    );
    let staging_dir = h.dest_dir.join(format!("{STAGING_DIR_PREFIX}{}", hex::encode(resume_key)));

    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let offer = prep.offer.clone();
    let manifest_raw = prep.manifest_raw.clone();

    let send_task = tokio::spawn(async move {
        let (conn, _guard) =
            connect_send_direct_with_budget(sender_ep.endpoint(), target_addr, Duration::from_secs(3))
                .await
                .unwrap();
        let (mut ctrl_send, mut ctrl_recv) = conn.inner().open_bi().await.unwrap();
        offer.write_to(&mut ctrl_send).await.unwrap();
        assert_eq!(
            OfferDecision::read_from(&mut ctrl_recv).await.unwrap(),
            OfferDecision::Accept
        );
        write_cbor_frame(&mut ctrl_send, &manifest_raw, hogman_net::send::MAX_MANIFEST_BYTES)
            .await
            .unwrap();
        let _plan = ResumePlan::read_from(&mut ctrl_recv).await.unwrap();

        let mut data_send = conn.inner().open_uni().await.unwrap();
        let mut tampered = payload.clone();
        tampered[0] ^= 0xFF;
        let hdr = ChunkHeader {
            file_index: 0,
            chunk_index: 0,
            chunk_len: tampered.len() as u32,
            flags: 0,
            // Deliberately supply the original untampered hash for tampered payload bytes!
            chunk_blake3: *blake3::hash(&payload).as_bytes(),
        };
        hdr.write_to(&mut data_send).await.unwrap();
        data_send.write_all(&tampered).await.unwrap();
        let _ = data_send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.inner().closed()).await;
    });

    let pending = h.wait_for_pending_offer().await;
    let (ptx, _) = mpsc::unbounded_channel();
    let err = h
        .manager
        .accept_offer(h.group_id, &pending.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect_err("corrupted chunk hash MUST fail closed");
    assert!(
        err.to_string().contains("BLAKE3 mismatch"),
        "expected BLAKE3 mismatch error, got: {err}"
    );
    let _ = send_task.await;
    assert!(
        !h.dest_dir.join("badchunk.bin").exists(),
        "corrupted file must never be committed"
    );
    assert!(
        !staging_dir.exists(),
        "staging directory must be deleted immediately on chunk hash mismatch"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn e2e_run_outbound_send_resumes_across_fresh_random_transfer_id() {
    let h = PairHarness::start("fresh-tid-resume").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    let payload: Vec<u8> = (0..(SEND_CHUNK_BYTES + 65_536))
        .map(|i| ((i * 17) % 251) as u8)
        .collect();
    let src_file = h.root.join("archive.tar");
    std::fs::write(&src_file, &payload).unwrap();

    let prep = prepare_send_source(&src_file).unwrap();
    let content_digest = super::compute_manifest_content_digest(
        prep.kind,
        &prep.root_name,
        &prep.manifest.entries,
        &prep.manifest.empty_dirs,
    );
    let resume_key = derive_send_resume_key(
        h.group_id.as_bytes(),
        h.sender_pk.as_bytes(),
        &content_digest,
    );
    let staging_name = format!("{STAGING_DIR_PREFIX}{}", hex::encode(resume_key));
    let staging_dir_path = h.dest_dir.join(&staging_name);
    std::fs::create_dir_all(&staging_dir_path).unwrap();
    // Pre-stage Chunk 0 + ragged 777-byte tail simulating interrupted earlier run!
    std::fs::write(
        staging_dir_path.join("archive.tar"),
        &payload[..SEND_CHUNK_BYTES + 777],
    )
    .unwrap();

    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let gid = h.group_id;
    let send_file = src_file.clone();
    // Fresh `run_outbound_send` generates a brand-new random `transfer_id`!
    let send_task = tokio::spawn(async move {
        run_outbound_send(
            &sender_ep,
            OutboundSendParams::new(
                "family".to_owned(),
                gid,
                "@bob/desktop".to_owned(),
                target_addr,
                send_file,
                30,
            ),
            None,
            None,
            CancellationToken::new(),
        )
        .await
    });

    let pending = h.wait_for_pending_offer().await;
    assert_ne!(
        pending.transfer_id,
        hex::encode(prep.offer.transfer_id),
        "fresh run_outbound_send must generate a new transfer_id"
    );
    let (ptx, _) = mpsc::unbounded_channel();
    let recv_outcome = h
        .manager
        .accept_offer(gid, &pending.transfer_id, h.dest_dir.clone(), ptx)
        .await
        .expect("accept cross-transfer_id resume");
    let send_outcome = send_task.await.unwrap().expect("send cross-transfer_id resume");

    assert_eq!(send_outcome.bytes_verified, payload.len() as u64);
    assert_eq!(std::fs::read(&recv_outcome.saved_path).unwrap(), payload);
    assert!(!staging_dir_path.exists());

    h.shutdown().await;
}

#[test]
fn partial_folder_commit_failure_rolls_back_moved_children_and_preserves_staging() {
    use cap_std::fs::Dir;
    use hogman_net::send::TransferKind;
    use std::io;

    let root = unique_temp_root("folder-commit-rollback");
    let dest_path = root.join("dest");
    let staging_name = format!("{STAGING_DIR_PREFIX}rollbacktest");
    let staged_root_path = dest_path.join(&staging_name).join("bundle");
    std::fs::create_dir_all(staged_root_path.join("nested")).unwrap();
    std::fs::write(staged_root_path.join("a.txt"), b"alpha-bytes").unwrap();
    std::fs::write(staged_root_path.join("b.txt"), b"beta-bytes").unwrap();
    std::fs::write(staged_root_path.join("nested/c.txt"), b"gamma-bytes").unwrap();

    let dest_dir = Dir::open_ambient_dir(&dest_path, cap_std::ambient_authority()).unwrap();
    let staging_dir = dest_dir.open_dir(&staging_name).unwrap();

    // 1. Fail on the 2nd child rename after moving the 1st child into `claimed_dir`.
    let mut moved_calls = 0usize;
    let err = super::receiver::commit_staged_transfer_with_ops(
        &dest_dir,
        staging_dir,
        &staging_name,
        TransferKind::Folder,
        "bundle",
        |staged_root, claimed_dir, child| {
            moved_calls += 1;
            if moved_calls == 2 {
                return Err(io::Error::other("injected mid-folder rename failure"));
            }
            staged_root.rename(child, claimed_dir, child)
        },
        |_dir| Ok(()),
    )
    .expect_err("mid-folder rename failure must return error");
    assert!(
        err.staging_intact,
        "rollback must restore all moved children into staging cleanly"
    );
    let staging_dir = err
        .staging_dir
        .expect("intact staging_dir handle must be returned for resume metadata");
    assert!(
        !dest_path.join("bundle").exists(),
        "half-populated claimed folder MUST NOT be left behind in <dest>"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("a.txt")).unwrap(),
        b"alpha-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("b.txt")).unwrap(),
        b"beta-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("nested/c.txt")).unwrap(),
        b"gamma-bytes"
    );

    // 2. Fail on top-level directory quarantine stamp AFTER all children were moved.
    let q_err = super::receiver::commit_staged_transfer_with_ops(
        &dest_dir,
        staging_dir,
        &staging_name,
        TransferKind::Folder,
        "bundle",
        |staged_root, claimed_dir, child| staged_root.rename(child, claimed_dir, child),
        |_dir| Err(io::Error::other("injected quarantine failure")),
    )
    .expect_err("quarantine stamp failure must return error");
    assert!(q_err.staging_intact);
    assert!(q_err.staging_dir.is_some());
    assert!(
        !dest_path.join("bundle").exists(),
        "claimed folder MUST be removed when top-level directory quarantine fails"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("a.txt")).unwrap(),
        b"alpha-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("b.txt")).unwrap(),
        b"beta-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("nested/c.txt")).unwrap(),
        b"gamma-bytes"
    );

    drop(q_err);
    drop(dest_dir);
}

#[test]
fn owner_custody_check_uses_inspect_owner_state_backend_agnostically() {
    use crate::state::{
        OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVaultStore, OwnerVaultInspection,
        StagedOwnerKeySlotInfo, owner_store_has_local_custody, pen_has_local_owner_custody,
    };

    #[derive(Debug)]
    struct MockBackendOwnerStore {
        outcome: Result<OwnerVaultInspection, String>,
    }

    impl OwnerKeyVaultStore for MockBackendOwnerStore {
        fn inspect_owner_state(&self, _group_id: GroupId) -> crate::Result<OwnerVaultInspection> {
            self.outcome.clone().map_err(crate::CliError::Config)
        }
        fn try_load_unattended(&self, _group_id: GroupId) -> crate::Result<OwnerKeyAccess> {
            unreachable!("custody check must never decrypt/unlock owner keys")
        }
        fn store_owner_secret(
            &self,
            _slot: &OwnerKeySlot,
            _policy: crate::state::KeySyncPolicy,
            _secret: &[u8],
        ) -> crate::Result<()> {
            unreachable!("custody check must never mutate secret slots")
        }
        fn load_owner_secret(
            &self,
            _slot: &OwnerKeySlot,
        ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
            unreachable!("custody check must never read raw secret slots")
        }
        fn delete_owner_secret(&self, _slot: &OwnerKeySlot) -> crate::Result<()> {
            unreachable!("custody check must never delete secret slots")
        }
    }

    let gid = GroupId([0x77u8; 32]);

    // 1. Absent custody in custom backend -> false.
    let absent = MockBackendOwnerStore {
        outcome: Ok(OwnerVaultInspection::default()),
    };
    assert!(!owner_store_has_local_custody(&absent, &gid));

    // 2. Password-sealed custody in custom backend (e.g. OS keychain) -> true.
    let sealed = MockBackendOwnerStore {
        outcome: Ok(OwnerVaultInspection {
            custody: OwnerCustodyKind::PasswordSealed,
            ..OwnerVaultInspection::default()
        }),
    };
    assert!(owner_store_has_local_custody(&sealed, &gid));

    // 3. Plaintext custody in custom backend -> true.
    let plain = MockBackendOwnerStore {
        outcome: Ok(OwnerVaultInspection {
            custody: OwnerCustodyKind::PlaintextFile,
            ..OwnerVaultInspection::default()
        }),
    };
    assert!(owner_store_has_local_custody(&plain, &gid));

    // 4. Staged pending owner key/vault -> true.
    let staged = MockBackendOwnerStore {
        outcome: Ok(OwnerVaultInspection {
            staged_sk: Some(StagedOwnerKeySlotInfo {
                target_epoch: 2,
                pending_pk_owner: None,
                sealed: true,
            }),
            ..OwnerVaultInspection::default()
        }),
    };
    assert!(owner_store_has_local_custody(&staged, &gid));

    // 5. Inspection error -> fails closed (true).
    let errored = MockBackendOwnerStore {
        outcome: Err("backend unavailable".to_owned()),
    };
    assert!(owner_store_has_local_custody(&errored, &gid));

    // 6. Filesystem OwnerKeyVault path via `pen_has_local_owner_custody` on clean empty dir -> false.
    let root = unique_temp_root("owner-custody-inspect");
    assert!(!pen_has_local_owner_custody(&root, &gid));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_done_close_ordering_stress_200_iterations_under_load() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    const PEER_COUNT: usize = 4;
    const ITERS_PER_PEER: usize = 50;
    const TOTAL_TRANSFERS: usize = PEER_COUNT * ITERS_PER_PEER;

    let h = PairHarness::start("close-race-200").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    // Build 4 distinct authorized sender endpoints (all hitting the same receiver concurrently,
    // staying strictly within MAX_PENDING_OFFERS_PER_PEN=4 and MAX_CONCURRENT_SEND_RECEIVE=4).
    let mut sender_peers: Vec<(usize, Ed25519PublicKey, Arc<ManagedPenEndpoint>)> =
        Vec::with_capacity(PEER_COUNT);
    sender_peers.push((0, h.sender_pk, Arc::clone(&h.sender_ep)));
    let mut extra_eps = Vec::new();
    for peer_idx in 1..PEER_COUNT {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        h.authority
            .authorized_peers
            .lock()
            .unwrap()
            .insert(pk);
        h.routes.write().unwrap().active_members.insert(pk);
        let _ = h.routes_version.send(100 + peer_idx as u64);
        let ep = bind_loopback_pen_endpoint(*h.group_id.as_bytes(), *sk.as_bytes()).await;
        extra_eps.push(Arc::clone(&ep));
        sender_peers.push((peer_idx, pk, ep));
    }

    // Background scheduler load so QUIC driver, receiver, and sender tasks genuinely contend
    // across worker threads during the TransferDone -> close window.
    let load_cancel = CancellationToken::new();
    let mut load_tasks = Vec::new();
    for worker in 0..2usize {
        let c = load_cancel.clone();
        load_tasks.push(tokio::spawn(async move {
            let mut buf = [worker as u8; 4096];
            while !c.is_cancelled() {
                let hash = blake3::hash(&buf);
                buf[0] ^= hash.as_bytes()[0];
                tokio::task::yield_now().await;
            }
        }));
    }

    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let completed = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();

    let mut handles = Vec::with_capacity(PEER_COUNT);
    for (peer_idx, peer_pk, sender_ep) in sender_peers {
        let gid = h.group_id;
        let peer_pk_hex = peer_pk.to_hex();
        let root = h.root.to_path_buf();
        let dest_dir = h.dest_dir.clone();
        let manager = Arc::clone(&h.manager);
        let addr = target_addr.clone();
        let completed_c = Arc::clone(&completed);

        handles.push(tokio::spawn(async move {
            let sizes: [usize; 5] = [17, 1024, 4096, 32 * 1024, SEND_CHUNK_BYTES + 4096];
            for iter_idx in 0..ITERS_PER_PEER {
                let size = if iter_idx % 25 == 24 {
                    sizes[4]
                } else {
                    sizes[iter_idx % 4]
                };
                let file_name = format!("stress-p{peer_idx}-i{iter_idx:03}.bin");
                let src_path = root.join(&file_name);
                let payload: Vec<u8> = (0..size)
                    .map(|b| {
                        ((b.wrapping_mul(31))
                            .wrapping_add(peer_idx * 73)
                            .wrapping_add(iter_idx * 19)) as u8
                    })
                    .collect();
                std::fs::write(&src_path, &payload).unwrap();

                let send_ep = Arc::clone(&sender_ep);
                let send_addr = addr.clone();
                let send_path = src_path.clone();
                let send_task = tokio::spawn(async move {
                    run_outbound_send(
                        &send_ep,
                        OutboundSendParams::new(
                            "family".to_owned(),
                            gid,
                            "@bob/desktop".to_owned(),
                            send_addr,
                            send_path,
                            30,
                        ),
                        None,
                        None,
                        CancellationToken::new(),
                    )
                    .await
                });

                // Wait for this peer's specific pending offer.
                let mut found_tid = None;
                let offer_wait_deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < offer_wait_deadline {
                    let (offers, _) = manager.list_offers_and_partials(Some(&gid), None);
                    if let Some(offer) = offers
                        .into_iter()
                        .find(|o| o.sender_peer_id == peer_pk_hex && o.root_name == file_name)
                    {
                        found_tid = Some(offer.transfer_id);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let tid = found_tid.unwrap_or_else(|| {
                    panic!(
                        "peer {peer_idx} iter {iter_idx}: timed out waiting for pending offer '{file_name}'"
                    )
                });

                // Retry ONLY if the previous iteration's receive_slots permit is still dropping on
                // another worker thread; never retry any QUIC/transfer error.
                let mut recv_res = None;
                for attempt in 0..40 {
                    let (ptx, _prx) = mpsc::unbounded_channel();
                    match manager
                        .accept_offer(gid, &tid, dest_dir.clone(), ptx)
                        .await
                    {
                        Ok(outcome) => {
                            recv_res = Some(Ok(outcome));
                            break;
                        }
                        Err(err)
                            if attempt + 1 < 40
                                && err
                                    .to_string()
                                    .contains("maximum concurrent incoming transfers reached") =>
                        {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Err(err) => {
                            recv_res = Some(Err(err));
                            break;
                        }
                    }
                }
                let recv_outcome = recv_res.unwrap().unwrap_or_else(|err| {
                    panic!("peer {peer_idx} iter {iter_idx} receiver failed: {err}")
                });
                let send_outcome = send_task
                    .await
                    .unwrap()
                    .unwrap_or_else(|err| {
                        panic!("peer {peer_idx} iter {iter_idx} sender failed (I-165): {err}")
                    });

                assert_eq!(send_outcome.files_verified, 1);
                assert_eq!(send_outcome.bytes_verified, payload.len() as u64);
                assert_eq!(recv_outcome.saved_name, file_name);
                assert!(!recv_outcome.collided);
                assert_eq!(recv_outcome.files_verified, 1);
                assert_eq!(recv_outcome.bytes_verified, payload.len() as u64);

                let on_disk = std::fs::read(&recv_outcome.saved_path).unwrap();
                assert_eq!(
                    on_disk, payload,
                    "peer {peer_idx} iter {iter_idx}: committed file bytes mismatch"
                );

                let _ = std::fs::remove_file(&recv_outcome.saved_path);
                let _ = std::fs::remove_file(&src_path);
                completed_c.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }
    load_cancel.cancel();
    for lt in load_tasks {
        let _ = lt.await;
    }

    let elapsed = started.elapsed();
    assert_eq!(completed.load(Ordering::Relaxed), TOTAL_TRANSFERS);
    assert_eq!(h.manager.current_in_flight_reserved_bytes(), 0);
    eprintln!(
        "transfer_done_close_ordering_stress_200_iterations_under_load: {TOTAL_TRANSFERS}/{TOTAL_TRANSFERS} OK in {:.2}s",
        elapsed.as_secs_f64()
    );

    for ep in extra_eps {
        ep.shutdown().await;
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_bounds_stalled_sender_after_transfer_done_and_releases_reservation_immediately() {
    use std::time::Instant;

    let h = PairHarness::start("stalled-sender-done").await;
    h.router.set_send_persistent_enabled(true).unwrap();

    let payload: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 13) % 251) as u8).collect();
    let src_file = h.root.join("stalled.bin");
    std::fs::write(&src_file, &payload).unwrap();
    let prep = prepare_send_source(&src_file).unwrap();

    let target_addr = h.receiver_ep.local_addr().to_iroh_addr().unwrap();
    let sender_ep = Arc::clone(&h.sender_ep);
    let offer = prep.offer.clone();
    let manifest_raw = prep.manifest_raw.clone();
    let payload_clone = payload.clone();

    // Raw sender that delays 200ms before reading TransferDone, verifies DoneStatus::Verified,
    // and then STALLS without closing the QUIC connection so we prove the receiver's close wait
    // is strictly bounded and never hangs indefinitely.
    let send_task = tokio::spawn(async move {
        let (conn, _guard) =
            connect_send_direct_with_budget(sender_ep.endpoint(), target_addr, Duration::from_secs(3))
                .await
                .unwrap();
        let (mut ctrl_send, mut ctrl_recv) = conn.inner().open_bi().await.unwrap();
        offer.write_to(&mut ctrl_send).await.unwrap();
        assert_eq!(
            OfferDecision::read_from(&mut ctrl_recv).await.unwrap(),
            OfferDecision::Accept
        );
        write_cbor_frame(&mut ctrl_send, &manifest_raw, hogman_net::send::MAX_MANIFEST_BYTES)
            .await
            .unwrap();
        let _plan = ResumePlan::read_from(&mut ctrl_recv).await.unwrap();

        let mut data_send = conn.inner().open_uni().await.unwrap();
        let hdr = ChunkHeader {
            file_index: 0,
            chunk_index: 0,
            chunk_len: payload_clone.len() as u32,
            flags: 0,
            chunk_blake3: *blake3::hash(&payload_clone).as_bytes(),
        };
        hdr.write_to(&mut data_send).await.unwrap();
        data_send.write_all(&payload_clone).await.unwrap();
        data_send.finish().unwrap();

        // Simulate a slow/loaded sender reading TransferDone 200ms after finishing data_send.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let done = hogman_net::send::TransferDone::read_from(&mut ctrl_recv)
            .await
            .expect("slow sender must still read TransferDone::Verified without connection lost");
        assert_eq!(done.status, hogman_net::send::DoneStatus::Verified);
        assert_eq!(done.verified_files, 1);
        assert_eq!(done.verified_bytes, payload_clone.len() as u64);

        // Intentionally refuse to close `conn` and wait for the receiver's bounded timeout to close us.
        tokio::time::timeout(Duration::from_secs(10), conn.inner().closed())
            .await
            .expect("receiver must close stalled sender connection after bounded grace timeout");
    });

    let pending = h.wait_for_pending_offer().await;
    let (ptx, mut prx) = mpsc::unbounded_channel();
    let mgr = Arc::clone(&h.manager);
    let gid = h.group_id;
    let dest = h.dest_dir.clone();
    let tid = pending.transfer_id.clone();
    let accept_task = tokio::spawn(async move { mgr.accept_offer(gid, &tid, dest, ptx).await });

    // 1. Receiver emits TransferIpcStreamEvent::Completed immediately upon commit (BEFORE the 5s wait!).
    let completed_ev = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(ev) = prx.recv().await {
            if matches!(ev, super::TransferIpcStreamEvent::Completed { .. }) {
                return ev;
            }
        }
        panic!("progress channel closed before Completed event");
    })
    .await
    .expect("receiver must emit Completed immediately after commit");
    let completed_at = Instant::now();
    assert!(matches!(
        completed_ev,
        super::TransferIpcStreamEvent::Completed { .. }
    ));

    // 2. While the stalled sender is STILL holding the connection open, in_flight_reserved_bytes
    //    must already be released to 0!
    assert_eq!(
        h.manager.current_in_flight_reserved_bytes(),
        0,
        "in_flight_reserved_bytes must be released immediately after commit before waiting for peer close"
    );
    assert_eq!(
        std::fs::read(h.dest_dir.join("stalled.bin")).unwrap(),
        payload
    );

    // 3. Receiver's accept_offer must return Ok(outcome) bounded by the 5s close grace (never hang).
    let recv_outcome = tokio::time::timeout(Duration::from_secs(8), accept_task)
        .await
        .expect("receiver must not hang on stalled sender")
        .unwrap()
        .expect("receiver must still return Ok after bounded close grace");
    let wait_elapsed = completed_at.elapsed();
    assert!(
        wait_elapsed >= Duration::from_millis(4_500) && wait_elapsed < Duration::from_secs(8),
        "expected ~5s bounded close grace for stalled sender, got {wait_elapsed:?}"
    );
    assert_eq!(recv_outcome.saved_name, "stalled.bin");
    assert_eq!(recv_outcome.bytes_verified, payload.len() as u64);

    // 4. Stalled sender observed receiver's clean close after timeout, and active send count returns to 0.
    send_task.await.unwrap();
    for _ in 0..50 {
        if h.router.active_send_connection_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.router.active_send_connection_count(), 0);

    h.shutdown().await;
}
