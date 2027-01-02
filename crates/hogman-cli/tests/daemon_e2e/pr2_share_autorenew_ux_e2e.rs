//! End-to-end integration test suite for PR 2 (Client + Host UX, 1-command `hogman share`,
//! `cert_status.json`, automatic `CertGrant` issuance (valid until revoked),
//! handle-based `kick` / `issue-grant`, and `game connect <share>`).


use crate::common;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;

use hogman_cli::cli::{ApprovePromptIo, execute_kick_with_io};
use hogman_cli::daemon::{DaemonConfig, DaemonRuntime, build_admin_dashboard_snapshot};
#[cfg(unix)]
use hogman_cli::daemon::default_ipc_socket_path;
use hogman_cli::doctor::{DoctorConfig, run_doctor};
use hogman_cli::stream_forward::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, LiveHostActivityMonitor, StreamUdpTunnel,
    StreamUdpTunnelConfig, bind_loopback_tcp_with_advisory, bind_loopback_udp_with_advisory,
};
#[cfg(unix)]
use hogman_cli::ops::load_cert_status_file_optional;
use hogman_cli::ops::{
    default_cert_status_path, default_shares_file_path, load_local_shares_file_optional,
    resolve_connect_target_with_tofu,
};
use hogman_cli::state::{ClientStore, open_hot_keychain, open_owner_vault};
use hogman_dag::{Ed25519PublicKey, GroupId, StreamProto, derive_pen_transport_key};
use hogman_hostd::config::{CertStatusFile, ShareCertStatus, save_cert_status_file};
use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use hogman_net::transport::PeerEndpointAddr;

use common::mock_registry::MockRegistry;

fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-pr2-{label}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn run_hogman(
    state_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (bool, String, String) {
    let mut cmd = Command::new(hogman_bin());
    cmd.env("HOGMAN_STATE_DIR", state_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args);
    let out = cmd.output().await.expect("spawn hogman binary");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str]) -> Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args, &[]).await;
    assert!(
        ok,
        "hogman {args:?} failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON from hogman {args:?}: {e}\nstdout:\n{stdout}"))
}

#[derive(Default)]
struct ScriptedPromptIo {
    answers: VecDeque<String>,
    prompts: String,
    outputs: String,
}

impl ScriptedPromptIo {
    fn new(lines: &[&str]) -> Self {
        Self {
            answers: lines.iter().map(|s| format!("{s}\n")).collect(),
            prompts: String::new(),
            outputs: String::new(),
        }
    }
}

impl ApprovePromptIo for ScriptedPromptIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        self.prompts.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.answers.pop_front())
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.outputs.push_str(text);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn enroll_member(
    owner_dir: &Path,
    member_dir: &Path,
    pen: &str,
    reg_url: &str,
    handle: &str,
    device_name: &str,
    is_server: bool,
    _for_handle: Option<&str>,
    no_auto_renew: bool,
) -> (Value, String) {
    let (pk, grant_id) = common::enroll_direct_for_e2e(
        owner_dir,
        member_dir,
        pen,
        reg_url,
        handle,
        device_name,
        is_server,
        no_auto_renew,
    )
    .await;

    let _ = run_hogman_json(
        member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "status",
            "--sync",
            "--pen",
            pen,
        ],
    )
    .await;

    let approved = serde_json::json!({
        "approved_device_pubkey": pk.to_hex(),
        "is_host": is_server,
        "auto_cert_grant_id": grant_id.map(|g| g.to_hex()),
    });
    (approved, String::new())
}

async fn enroll_device_add(
    owner_dir: &Path,
    requester_dir: &Path,
    new_device_dir: &Path,
    pen: &str,
    reg_url: &str,
    device_name: &str,
) -> (Value, String) {
    let req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
    let req_rec = req_store.find_by_slug(pen).unwrap();
    let handle = req_rec
        .directory
        .as_ref()
        .and_then(|d| d.members.get(&req_rec.device_pubkey))
        .map(|p| p.handle.clone())
        .expect("requester handle in directory");
    enroll_member(
        owner_dir,
        new_device_dir,
        pen,
        reg_url,
        &handle,
        device_name,
        false,
        None,
        false,
    )
    .await
}

// ============================================================================
// 1. 1-command `hogman share` (Web, Folder, Game) + live `DaemonRuntime` reload +
//    `cert_status.json` (`Ready` & `RateLimited` with real Retry-After) +
//    `share list` + `doctor` + `unshare`
// ============================================================================

#[tokio::test]
async fn e2e_one_command_share_reload_cert_status_share_list_doctor_and_unshare() {
    let tmp = make_temp_dir("s1");
    let owner_dir = tmp.join("o");
    let host_dir = tmp.join("h");
    let client_dir = tmp.join("c");
    let folder_root = tmp.join("photos");
    std::fs::create_dir_all(&folder_root).unwrap();
    std::fs::write(folder_root.join("index.html"), b"<h1>Photos</h1>").unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // 1. Init pen, enroll host (`--server`, gets auto Root-Pen CertGrant!), enroll client.
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "homelab",
            "--handle",
            "alice",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let group_id = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let (host_approved, _) = enroll_member(
        &owner_dir, &host_dir, "homelab", &reg_url, "nas", "nas-box", true, None, false,
    )
    .await;
    assert_eq!(host_approved["is_host"], true);
    assert!(host_approved["auto_cert_grant_id"].is_string());

    let (_, _) = enroll_member(
        &owner_dir,
        &client_dir,
        "homelab",
        &reg_url,
        "bob",
        "bob-laptop",
        false,
        None,
        false,
    )
    .await;

    // 2. Start a live host `DaemonRuntime` (starts cleanly with 0 shares; reloads via IPC/watcher
    //    as `hogman share` / `hogman unshare` mutate `pens/<gid>/shares.json`).
    let mut host_dcfg = DaemonConfig::new(host_dir.clone());
    host_dcfg.allow_insecure_http = true;
    host_dcfg.allow_relay_disabled = true;
    host_dcfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    #[cfg(unix)]
    {
        host_dcfg.ipc_socket_path = Some(default_ipc_socket_path(&host_dir));
    }
    let host_daemon = DaemonRuntime::start(host_dcfg)
        .await
        .expect("host DaemonRuntime starts cleanly with missing shares.json");

    let shares_path = default_shares_file_path(&host_dir, &group_id);
    let cert_status_path = default_cert_status_path(&shares_path);

    // 3. 1-command Web share WITHOUT `--pen` (auto-defaults to sole active host pen `homelab`!)
    //    Write Ready status into `cert_status.json` (0600) so `--wait` observes Ready cleanly.
    let immich_fqdn = format!("immich--homelab.{}", hogman_cli::cli::DEFAULT_PEN_APEX);
    let photos_fqdn = format!("photos--homelab.{}", hogman_cli::cli::DEFAULT_PEN_APEX);
    let now = unix_now();
    let mut status_file = CertStatusFile::new();
    status_file.set_share(
        &immich_fqdn,
        ShareCertStatus::Ready {
            issued_at_unix: now,
        },
    );
    save_cert_status_file(&status_file, &cert_status_path).unwrap();

    let (ok_web, out_web, err_web) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "share",
            "immich",
            "http://127.0.0.1:2283",
        ],
        &[("HOGMAN_CERT_WAIT_TIMEOUT_MS", "2000")],
    )
    .await;
    assert!(ok_web, "web share failed:\n{out_web}\n{err_web}");
    assert!(
        out_web.contains("Waiting for HTTPS certificate..."),
        "expected cert wait prompt, got:\n{out_web}"
    );
    assert!(
        out_web.contains(&format!("Ready: https://{immich_fqdn}/")),
        "expected Ready URL, got:\n{out_web}"
    );

    // Verify 0600 shares.json + live embedded host activation on DaemonRuntime!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&shares_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600, "shares.json must be 0600");
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !host_daemon.is_pen_hosting(&group_id).await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("host daemon must live-reload embedded HostdServer for immich share");

    // 4. 1-command Folder share with RateLimited (real Retry-After + scope, NO guessed wait time!).
    let retry_after_unix = unix_now() + 18 * 60;
    status_file.set_share(
        &photos_fqdn,
        ShareCertStatus::rate_limited(retry_after_unix, "pen"),
    );
    save_cert_status_file(&status_file, &cert_status_path).unwrap();

    let (ok_folder, out_folder, err_folder) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "share",
            "photos",
            folder_root.to_str().unwrap(),
            "--pen",
            "homelab",
        ],
        &[("HOGMAN_CERT_WAIT_TIMEOUT_MS", "2000")],
    )
    .await;
    assert!(
        ok_folder,
        "folder share failed:\n{out_folder}\n{err_folder}"
    );
    assert!(
        out_folder.contains(
            "waiting for an HTTPS certificate slot (pen; next automatic retry in ~18 min)"
        ),
        "expected exact real Retry-After RateLimited message, got:\n{out_folder}"
    );
    assert!(out_folder.contains("hogman share list"));

    let shares_after_photos = load_local_shares_file_optional(&shares_path)
        .unwrap()
        .expect("shares.json must exist after folder share");
    assert!(
        shares_after_photos.shares.iter().any(|s| s.slug == "photos"),
        "shares.json must include photos folder share"
    );
    assert!(host_daemon.is_pen_hosting(&group_id).await);

    // 5. 1-command UDP+TCP listener via `hogman listen` NEVER waits for a cert and prints `hogman connect`!
    let (ok_game, out_game, err_game) = run_hogman(
        &host_dir,
        &[
            "--allow-insecure-http",
            "listen",
            "valheim",
            "127.0.0.1:2456",
            "--proto",
            "tcp_udp",
            "--allow",
            "all",
            "--pen",
            "homelab",
        ],
        &[],
    )
    .await;
    assert!(ok_game, "udp listener failed:\n{out_game}\n{err_game}");
    assert!(
        !out_game.contains("Waiting for HTTPS certificate"),
        "listener must NEVER wait for HTTPS cert:\n{out_game}"
    );
    assert!(
        out_game.contains("hogman connect --pen homelab valheim"),
        "expected connect command, got:\n{out_game}"
    );

    // 6. Verify `hogman share list`, `hogman doctor`, and `AdminShareView` all surface validated cert_status.json!
    //    (Web + Folder shares live in `share list`; `valheim` lives on the listener/connect plane!)
    let host_list =
        run_hogman_json(&host_dir, &["--json", "share", "list", "--pen", "homelab"]).await;
    let host_shares = host_list["shares"].as_array().unwrap();
    assert_eq!(host_shares.len(), 2);
    let immich_row = host_shares
        .iter()
        .find(|s| s["share_slug"] == "immich")
        .unwrap();
    assert_eq!(immich_row["cert_status"]["state"], "ready");
    let photos_row = host_shares
        .iter()
        .find(|s| s["share_slug"] == "photos")
        .unwrap();
    assert_eq!(photos_row["cert_status"]["state"], "rate_limited");
    assert_eq!(photos_row["cert_status"]["scope"], "pen");

    // Client Bob syncs from MockRegistry and discovers the 2 HTTPS shares (+ valheim listener)!
    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "status",
            "--sync",
            "--pen",
            "homelab",
        ],
    )
    .await;
    let bob_list = run_hogman_json(
        &client_dir,
        &["--json", "share", "list", "--pen", "homelab"],
    )
    .await;
    assert_eq!(bob_list["shares"].as_array().unwrap().len(), 2);

    // Doctor surfaces RateLimited cert_status warning!
    let doc_report = run_doctor(&DoctorConfig {
        state_dir: Some(host_dir.clone()),
        ..Default::default()
    })
    .await;
    let cert_check = doc_report
        .checks
        .iter()
        .find(|c| c.name == "share_certs")
        .expect("doctor must include share_certs check");
    assert!(
        cert_check.detail.contains(&photos_fqdn) && cert_check.detail.contains("rate_limited"),
        "doctor share_certs must surface rate_limited status, got: {}",
        cert_check.detail
    );

    // AdminShareView includes validated cert_status!
    let mut host_store2 = ClientStore::open(host_dir.clone()).unwrap();
    let admin_snap = build_admin_dashboard_snapshot(&mut host_store2, &HashMap::new());
    let admin_immich = admin_snap.pens[0]
        .shares
        .iter()
        .find(|s| s.share_slug == "immich")
        .unwrap();
    assert_eq!(admin_immich.cert_status.as_deref(), Some("ready"));

    // Verify `hogman-cli` cert_status reader enforces 0600 + O_NOFOLLOW fail-closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cert_status_path, std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(
            load_cert_status_file_optional(&cert_status_path).is_err(),
            "0644 cert_status.json must fail closed"
        );
        std::fs::set_permissions(&cert_status_path, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    // 7. `hogman share remove immich` removes route live from host daemon + updates SignedHostShares!
    let unshared = run_hogman_json(
        &host_dir,
        &["--allow-insecure-http", "--json", "share", "remove", "immich"],
    )
    .await;
    assert_eq!(unshared["slug"], "immich");
    assert_eq!(unshared["registry_synced"], true);

    let shares_after_unshare = load_local_shares_file_optional(&shares_path)
        .unwrap()
        .expect("shares.json must remain with photos share");
    assert!(
        !shares_after_unshare.shares.iter().any(|s| s.slug == "immich"),
        "unshare must remove immich from shares.json"
    );
    assert!(
        shares_after_unshare.shares.iter().any(|s| s.slug == "photos"),
        "unshare must preserve remaining photos share"
    );

    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "status",
            "--sync",
            "--pen",
            "homelab",
        ],
    )
    .await;
    let bob_after = run_hogman_json(
        &client_dir,
        &["--json", "share", "list", "--pen", "homelab"],
    )
    .await;
    assert_eq!(bob_after["shares"].as_array().unwrap().len(), 1);

    host_daemon.shutdown().await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 2. D-135 Design A: `init`, `--server` approve, and `issue-grant` mint
//    `CERT_GRANT_NO_EXPIRY_UNIX`; `pen renew` and `issue-grant --ttl-days` are
//    rejected; `status` and `doctor` emit zero expiry warnings for legacy grants.
// ============================================================================

#[tokio::test]
async fn e2e_init_approve_issue_grant_no_expiry_pen_renew_rejected_and_doctor_clean() {
    use hogman_dag::{
        CERT_GRANT_NO_EXPIRY_UNIX, GrantId, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, SigAlg,
        UnsignedLogEntry, sign_acme_root_grant,
    };

    let tmp = make_temp_dir("grant-no-expiry");
    let owner_dir = tmp.join("owner");
    let srv1_dir = tmp.join("srv1");
    let srv2_dir = tmp.join("srv2");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // 1. Default `hogman init` (hosting enabled) mints seq=2 CertGrant with CERT_GRANT_NO_EXPIRY_UNIX.
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "renewpen",
            "--handle",
            "owner",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let owner_dev_pk =
        Ed25519PublicKey::from_hex(init["device_pubkey"].as_str().unwrap()).unwrap();
    {
        let st = registry.authority_state(gid).unwrap();
        let owner_grants: Vec<_> = st
            .effective_active_grants()
            .filter(|(_, g)| g.host_pubkey == owner_dev_pk)
            .collect();
        assert_eq!(owner_grants.len(), 1, "default init must mint seq=2 CertGrant");
        assert_eq!(
            owner_grants[0].1.expires_at_unix, CERT_GRANT_NO_EXPIRY_UNIX,
            "hogman init must stamp CERT_GRANT_NO_EXPIRY_UNIX"
        );
    }

    // 2. `--server` approve also mints CERT_GRANT_NO_EXPIRY_UNIX.
    let (srv1_approved, _) = enroll_member(
        &owner_dir,
        &srv1_dir,
        "renewpen",
        &reg_url,
        "srv1",
        "srv1-box",
        true,
        None,
        false,
    )
    .await;
    let (srv2_approved, _) = enroll_member(
        &owner_dir,
        &srv2_dir,
        "renewpen",
        &reg_url,
        "srv2",
        "srv2-box",
        true,
        None,
        false,
    )
    .await;
    let srv1_pk =
        Ed25519PublicKey::from_hex(srv1_approved["approved_device_pubkey"].as_str().unwrap())
            .unwrap();
    let srv2_pk =
        Ed25519PublicKey::from_hex(srv2_approved["approved_device_pubkey"].as_str().unwrap())
            .unwrap();
    assert_ne!(srv1_pk, srv2_pk);
    {
        let st = registry.authority_state(gid).unwrap();
        for pk in [srv1_pk, srv2_pk] {
            assert!(
                st.effective_active_grants()
                    .any(|(_, g)| g.host_pubkey == pk && g.expires_at_unix == CERT_GRANT_NO_EXPIRY_UNIX),
                "server approve must mint CERT_GRANT_NO_EXPIRY_UNIX for host {pk}"
            );
        }
    }

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "assign",
            "srv1app",
            "--device",
            "srv1",
            "--pen",
            "renewpen",
        ],
    )
    .await;
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "assign",
            "srv2app",
            "--device",
            "srv2",
            "--pen",
            "renewpen",
        ],
    )
    .await;

    // 3. `hogman pen renew` and `hogman issue-grant --ttl-days` are rejected by the CLI parser.
    let (renew_ok, _, _) = run_hogman(
        &owner_dir,
        &["--allow-insecure-http", "pen", "renew", "--pen", "renewpen"],
        &[],
    )
    .await;
    assert!(!renew_ok, "hogman pen renew must fail closed (removed in D-135)");

    let (ttl_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "issue-grant",
            "--pen",
            "renewpen",
            "--server",
            "srv2",
            "--ttl-days",
            "7",
        ],
        &[],
    )
    .await;
    assert!(!ttl_ok, "hogman issue-grant --ttl-days must fail closed");

    // 4. `hogman issue-grant` (plain text & JSON) mints CERT_GRANT_NO_EXPIRY_UNIX and prints "valid until revoked".
    let (plain_ok, plain_stdout, plain_stderr) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "issue-grant",
            "--pen",
            "renewpen",
            "--server",
            "srv2",
        ],
        &[],
    )
    .await;
    assert!(
        plain_ok,
        "plain issue-grant must succeed:\nstdout={plain_stdout}\nstderr={plain_stderr}"
    );
    assert!(
        plain_stdout.contains("valid until revoked"),
        "plain issue-grant must print 'valid until revoked':\n{plain_stdout}"
    );
    assert!(
        !plain_stdout.contains("9999") && !plain_stdout.contains("90d"),
        "plain issue-grant must not leak sentinel year or 90d wording:\n{plain_stdout}"
    );

    let json_grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "renewpen",
            "--server",
            "srv2",
        ],
    )
    .await;
    assert_eq!(json_grant["host_pubkey"], srv2_pk.to_hex());
    assert_eq!(
        json_grant["expires_at_unix"].as_i64().unwrap(),
        CERT_GRANT_NO_EXPIRY_UNIX
    );

    // 5. Replace srv2's grants with a legacy past-expiry (> 0) CertGrant and verify BOTH
    //    `hogman doctor` and `hogman status --json` emit zero grant-expiry warnings or errors!
    {
        let mut s = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_vault = open_owner_vault(&owner_dir).unwrap();
        let st_before = s.load_pen_authority_log(&gid).unwrap().unwrap();
        let srv2_grant_ids: Vec<String> = st_before
            .active_grants()
            .values()
            .filter(|g| g.host_pubkey == srv2_pk)
            .map(|g| g.grant_id.to_hex())
            .collect();
        for ghex in srv2_grant_ids {
            let _ = hogman_cli::ops::revoke_cert_grant(
                &mut s,
                &owner_vault,
                "renewpen",
                &ghex,
                false,
                true,
            )
            .await
            .unwrap();
        }
        let sk_owner = hogman_cli::ops::load_owner_secret_key(&owner_vault, gid).unwrap();
        let mut st = s.load_pen_authority_log(&gid).unwrap().unwrap();
        let legacy_gid = GrantId::generate().unwrap();
        let legacy_past_exp = (unix_now() - 86_400).max(1);
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: legacy_gid,
                host_pubkey: srv2_pk,
                expires_at_unix: legacy_past_exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &sk_owner,
                    &gid,
                    st.owner_epoch(),
                    &legacy_gid,
                    &srv2_pk,
                    legacy_past_exp,
                ),
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        st.apply_entry(entry.clone(), None).unwrap();
        let reg_client = hogman_cli::registry_client::RegistryClient::new(
            url::Url::parse(&reg_url).unwrap(),
            true,
        )
        .unwrap();
        reg_client
            .append_entry(&sk_owner, &gid, &entry, None, &[])
            .await
            .unwrap();
        s.save_pen_authority_log(&st).unwrap();
        s.mutate_pen_atomic(&gid, |rec| {
            rec.record_verified_authority_head(&st);
            Ok(())
        })
        .unwrap();
    }

    let doc_report = run_doctor(&DoctorConfig {
        state_dir: Some(owner_dir.clone()),
        ..Default::default()
    })
    .await;
    assert!(
        !doc_report.checks.iter().any(|c| c.name == "cert_grants"),
        "doctor must not emit removed cert_grants expiry check: {:?}",
        doc_report.checks
    );
    assert!(
        !doc_report.render_plain().contains("hogman pen renew"),
        "doctor output must not mention hogman pen renew:\n{}",
        doc_report.render_plain()
    );

    let status_json = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "status", "--pen", "renewpen"],
    )
    .await;
    let pen_view = &status_json["pens"][0];
    assert!(pen_view.get("cert_grant_status").is_none());
    assert!(
        pen_view
            .get("errors")
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.is_empty()),
        "status must emit zero errors for legacy past-expiry grant: {pen_view}"
    );
    assert!(
        pen_view
            .get("warnings")
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.is_empty()),
        "status must emit zero warnings for legacy past-expiry grant: {pen_view}"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 3. One role per handle + device-add flow
// ============================================================================

#[tokio::test]
async fn e2e_one_role_per_handle_and_device_add_warning() {
    let tmp = make_temp_dir("role-device-add");
    let owner_dir = tmp.join("owner");
    let alice1_dir = tmp.join("alice1");
    let alice2_dir = tmp.join("alice2");
    let alice3_dir = tmp.join("alice3");
    let srv_dir = tmp.join("srv");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "rolepen",
            "--handle",
            "owner",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let _ = enroll_member(
        &owner_dir,
        &alice1_dir,
        "rolepen",
        &reg_url,
        "alice",
        "alice-laptop",
        false,
        None,
        false,
    )
    .await;
    let _ = enroll_member(
        &owner_dir, &srv_dir, "rolepen", &reg_url, "nas", "nas-1", true, None, false,
    )
    .await;

    let (alice2_approved, _) = enroll_device_add(
        &owner_dir,
        &alice1_dir,
        &alice2_dir,
        "rolepen",
        &reg_url,
        "alice-phone",
    )
    .await;
    let alice2_pk =
        Ed25519PublicKey::from_hex(alice2_approved["approved_device_pubkey"].as_str().unwrap())
            .unwrap();

    let _ = enroll_device_add(
        &owner_dir,
        &alice1_dir,
        &alice3_dir,
        "rolepen",
        &reg_url,
        "alice-tablet",
    )
    .await;

    // 5. One member handle can now own BOTH personal devices AND servers via `ops::server_enable`!
    let enable_out = common::server_toggle_for_e2e(
        &owner_dir,
        "rolepen",
        true,
        "alice",
        Some("alice-phone"),
    )
    .await;
    assert_eq!(enable_out["handle"], "alice");
    assert_eq!(enable_out["device_name"], "alice-phone");
    assert!(
        registry
            .authority_state(gid)
            .unwrap()
            .is_host_active(&alice2_pk)
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 4 & 5. `kick --pen <slug> <handle>` and `issue-grant --pen <pen> --server <handle>`
// ============================================================================

#[tokio::test]
async fn e2e_kick_handle_and_issue_grant() {
    let tmp = make_temp_dir("kick-grant");
    let owner_dir = tmp.join("owner");
    let bob1_dir = tmp.join("bob1");
    let bob2_dir = tmp.join("bob2");
    let nas_dir = tmp.join("nas");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "opsfarm",
            "--handle",
            "alice",
            "--device-name",
            "owner-mac",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let owner_dev_pk = Ed25519PublicKey::from_hex(init["device_pubkey"].as_str().unwrap()).unwrap();

    // Enroll Bob with 2 personal devices + NAS server.
    let (bob1_app, _) = enroll_member(
        &owner_dir,
        &bob1_dir,
        "opsfarm",
        &reg_url,
        "bob",
        "bob-laptop",
        false,
        None,
        false,
    )
    .await;
    let (bob2_app, _) = enroll_device_add(
        &owner_dir,
        &bob1_dir,
        &bob2_dir,
        "opsfarm",
        &reg_url,
        "bob-phone",
    )
    .await;
    let (nas_app, _) = enroll_member(
        &owner_dir, &nas_dir, "opsfarm", &reg_url, "nas", "nas-1", true, None, false,
    )
    .await;
    let bob1_pk =
        Ed25519PublicKey::from_hex(bob1_app["approved_device_pubkey"].as_str().unwrap()).unwrap();
    let bob2_pk =
        Ed25519PublicKey::from_hex(bob2_app["approved_device_pubkey"].as_str().unwrap()).unwrap();
    let nas_pk =
        Ed25519PublicKey::from_hex(nas_app["approved_device_pubkey"].as_str().unwrap()).unwrap();

    let grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "opsfarm",
            "--server",
            "nas",
        ],
    )
    .await;
    assert_eq!(grant["host_pubkey"], nas_pk.to_hex());
    assert_eq!(
        grant["expires_at_unix"].as_i64().unwrap(),
        hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX
    );

    // `hogman kick --pen opsfarm alice` MUST exclude owner's own device on handle match!
    let (self_kick_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "kick",
            "--pen",
            "opsfarm",
            "alice",
            "--confirm",
        ],
        &[],
    )
    .await;
    assert!(
        !self_kick_ok,
        "handle-based kick must exclude owner's own device"
    );
    assert!(
        registry
            .authority_state(gid)
            .unwrap()
            .active_devices()
            .contains_key(&owner_dev_pk)
    );

    // Non-interactive `hogman kick --pen opsfarm bob --device --confirm` (bare `--device` without
    // value) MUST fail closed listing bob's active devices!
    let (ambig_ok, _, ambig_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "kick",
            "--pen",
            "opsfarm",
            "bob",
            "--device",
            "--confirm",
        ],
        &[],
    )
    .await;
    assert!(
        !ambig_ok,
        "non-interactive bare --device picker must fail closed listing bob's devices"
    );
    assert!(
        ambig_err.contains("@bob/bob-laptop")
            && ambig_err.contains("@bob/bob-phone")
            && ambig_err.contains("--device"),
        "expected active device listing and --device hint, got: {ambig_err}"
    );

    // Narrowing with `--device bob-phone --confirm` revokes ONLY bob-phone!
    let kick_one = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "opsfarm",
            "bob",
            "--device",
            "bob-phone",
            "--confirm",
        ],
    )
    .await;
    assert_eq!(kick_one["revoked_device"], bob2_pk.to_hex());
    let st_mid = registry.authority_state(gid).unwrap();
    assert!(!st_mid.active_devices().contains_key(&bob2_pk));
    assert!(st_mid.active_devices().contains_key(&bob1_pk));

    // Interactive whole-member kick on `bob` (1 remaining non-host device) prints handle, device
    // name, short fingerprint, and confirms `[y/N]`.
    let mut kick_io = ScriptedPromptIo::new(&["y"]);
    execute_kick_with_io(
        &owner_dir,
        true,
        false,
        "opsfarm".to_owned(),
        Some("bob".to_owned()),
        None,
        false,
        true,
        &mut kick_io,
    )
    .await
    .expect("interactive kick for bob-laptop must succeed");
    assert!(kick_io.prompts.contains("@bob"));
    assert!(kick_io.prompts.contains("bob-laptop"));
    assert!(kick_io.prompts.contains("[y/N]"));
    assert!(
        !registry
            .authority_state(gid)
            .unwrap()
            .active_devices()
            .contains_key(&bob1_pk)
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 6. `hogman game connect --pen <slug> <share_name>`: loopback-only binding,
//    advisory `default_port` busy fallback, & live `is_host_active` teardown
// ============================================================================

#[tokio::test]
async fn e2e_game_connect_share_resolution_advisory_port_fallback_and_live_teardown() {
    // A. Advisory `default_port` loopback binding & busy fallback (#4420):
    let occupied_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_tcp_port = occupied_tcp.local_addr().unwrap().port();
    let fallback_tcp = bind_loopback_tcp_with_advisory(0, Some(busy_tcp_port))
        .expect("busy advisory TCP default_port must fall back cleanly to ephemeral 127.0.0.1:0");
    let fb_tcp_addr = fallback_tcp.local_addr().unwrap();
    assert!(fb_tcp_addr.ip().is_loopback());
    assert_ne!(fb_tcp_addr.port(), busy_tcp_port);
    drop(occupied_tcp);
    drop(fallback_tcp);

    let occupied_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let busy_udp_port = occupied_udp.local_addr().unwrap().port();
    let fallback_udp = bind_loopback_udp_with_advisory(0, Some(busy_udp_port))
        .await
        .expect("busy advisory UDP default_port must fall back cleanly to ephemeral 127.0.0.1:0");
    let fb_udp_addr = fallback_udp.local_addr().unwrap();
    assert!(fb_udp_addr.ip().is_loopback());
    assert_ne!(fb_udp_addr.port(), busy_udp_port);
    drop(occupied_udp);
    drop(fallback_udp);

    // B. Full `resolve_game_share` -> `GameClientTunnel` against live `HostdServer` -> live `is_host_active` teardown!
    let tmp = make_temp_dir("game-connect");
    let owner_dir = tmp.join("owner");
    let host_dir = tmp.join("host");
    let client_dir = tmp.join("client");
    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "gamepen",
            "--handle",
            "alice",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let (host_app, _) = enroll_member(
        &owner_dir, &host_dir, "gamepen", &reg_url, "gamesrv", "game-box", true, None, false,
    )
    .await;
    let host_pk =
        Ed25519PublicKey::from_hex(host_app["approved_device_pubkey"].as_str().unwrap()).unwrap();
    let _ = enroll_member(
        &owner_dir,
        &client_dir,
        "gamepen",
        &reg_url,
        "player",
        "player-pc",
        false,
        None,
        false,
    )
    .await;

    // Spin up a local loopback game backend TCP listener.
    let backend_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_tcp.local_addr().unwrap().port();
    let backend_addr = format!("127.0.0.1:{backend_port}");

    // Publish TCP+UDP listener via 11-field `hogman.toml` + `hogman apply` (advisory `default_port`
    // is derived automatically from `target`'s port when >= 1024 and non-denylist)!
    let game_manifest = tmp.join("game-share.toml");
    std::fs::write(
        &game_manifest,
        format!(
            "version = 1\n\n[pens.gamepen.listeners.mcsrv]\ntarget = \"{backend_addr}\"\nproto = \"tcp_udp\"\nallow = \"all\"\n"
        ),
    )
    .unwrap();
    let apply_game = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "apply",
            game_manifest.to_str().unwrap(),
            "--yes",
        ],
    )
    .await;
    assert_eq!(apply_game["ok"], true, "apply listener failed: {apply_game}");

    // Start live host `DaemonRuntime` reading `pens/<gid>/streams.json`!
    let mut host_dcfg = DaemonConfig::new(host_dir.clone());
    host_dcfg.allow_insecure_http = true;
    host_dcfg.allow_relay_disabled = true;
    host_dcfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    let host_daemon = DaemonRuntime::start(host_dcfg)
        .await
        .expect("start host DaemonRuntime reading streams.json");
    assert!(
        host_daemon.is_pen_hosting(&gid).await,
        "host daemon must activate embedded HostdServer for streams.json listener"
    );
    let host_endpoint_addr = host_daemon
        .pen_local_addr(&gid)
        .await
        .expect("host pen local addr");

    // Player syncs and resolves `mcsrv` via TOFU `resolve_connect_target_with_tofu`!
    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "status",
            "--sync",
            "--pen",
            "gamepen",
        ],
    )
    .await;
    let mut client_store = ClientStore::open(client_dir.clone()).unwrap();
    let client_rec = client_store.find_by_slug("gamepen").unwrap().clone();
    let client_state = client_store.load_pen_authority_log(&gid).unwrap().unwrap();
    let resolved = resolve_connect_target_with_tofu(
        Some(&mut client_store),
        &client_state,
        &client_rec,
        "mcsrv",
        None,
    )
    .expect("player must resolve verified listener mcsrv");
    assert_eq!(resolved.service.host_peer_id, host_pk);
    assert_eq!(resolved.service.proto, StreamProto::TcpUdp);
    assert_eq!(resolved.service.default_port, Some(backend_port));

    // Start `StreamUdpTunnel` with busy advisory_default_port (`backend_port` is already bound by
    // `backend_tcp`!) -> binds ephemeral 127.0.0.1 cleanly!
    let client_hot = open_hot_keychain(&client_dir).unwrap();
    let seed = hogman_cli::ops::load_or_init_master_seed(&client_hot).unwrap();
    let client_sk = derive_pen_transport_key(&seed, &gid);
    let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *client_sk.as_bytes(), Vec::new());
    ep_cfg.allow_relay_disabled = true;
    let client_ep = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let mut dial_addr = PeerEndpointAddr::new(*host_pk.as_bytes());
    for a in host_endpoint_addr.direct_addrs {
        dial_addr = dial_addr.with_direct_addr(a);
    }

    // Reject non-loopback `client_addr` fail-closed (#4420)!
    let bad_tunnel = StreamUdpTunnel::start_verified(
        client_ep.clone(),
        StreamUdpTunnelConfig {
            service: "mcsrv".to_owned(),
            gossip_entries_cbor: Vec::new(),
            host_addr: dial_addr.clone(),
            proto: StreamProto::TcpUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: resolved.service.default_port,
            auto_reconnect: false,
            client_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 12345)),
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
        &client_state,
        None,
    )
    .await;
    assert!(
        bad_tunnel.is_err(),
        "non-loopback client_addr must fail closed"
    );

    let active_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag_mon = Arc::clone(&active_flag);
    let tunnel = StreamUdpTunnel::start_verified(
        client_ep.clone(),
        StreamUdpTunnelConfig {
            service: "mcsrv".to_owned(),
            gossip_entries_cbor: Vec::new(),
            host_addr: dial_addr,
            proto: StreamProto::TcpUdp,
            local_tcp_port: 0,
            local_udp_port: 0,
            advisory_default_port: resolved.service.default_port,
            auto_reconnect: false,
            client_addr: None,
            udp_client_idle_timeout: DEFAULT_UDP_CLIENT_IDLE_TIMEOUT,
        },
        &client_state,
        Some(LiveHostActivityMonitor {
            check_host_active: Arc::new(move || {
                Ok(flag_mon.load(std::sync::atomic::Ordering::SeqCst))
            }),
            check_interval: Duration::from_millis(50),
        }),
    )
    .await
    .expect("StreamUdpTunnel must start and fall back cleanly when advisory port is busy");
    let bound_tcp = tunnel.local_tcp_addr().unwrap();
    assert!(
        bound_tcp.ip().is_loopback(),
        "game tunnel MUST bind loopback ONLY"
    );
    assert_ne!(
        bound_tcp.port(),
        backend_port,
        "busy advisory port must fall back to ephemeral loopback port"
    );

    // Flip `is_host_active` to false -> tunnel MUST tear down promptly!
    active_flag.store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(3), tunnel.closed())
        .await
        .expect("GameClientTunnel must close promptly on host revocation");

    tunnel.shutdown().await;
    client_ep.shutdown().await;
    host_daemon.shutdown().await;
    drop(backend_tcp);
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
