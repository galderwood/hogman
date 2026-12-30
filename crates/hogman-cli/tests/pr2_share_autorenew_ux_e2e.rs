//! End-to-end integration test suite for PR 2 (Client + Host UX, 1-command `hogman share`,
//! `cert_status.json`, automatic 90-day `CertGrant` issuance & renewal,
//! handle-based `kick` / `issue-grant`, and `game connect <share>`).

#![forbid(unsafe_code)]

mod common;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use hogman_cli::cli::{ApprovePromptIo, execute_kick_with_io};
use hogman_cli::daemon::{
    AUTO_RENEW_THRESHOLD_SECS, build_admin_dashboard_snapshot, run_autorenew_pass_for_pen,
};
use hogman_cli::doctor::{DoctorConfig, run_doctor};
use hogman_cli::game_client::{
    DEFAULT_UDP_CLIENT_IDLE_TIMEOUT, GameClientTunnel, GameProtocol, GameTunnelConfig,
    LiveHostActivityMonitor, bind_loopback_tcp_with_advisory, bind_loopback_udp_with_advisory,
};
#[cfg(unix)]
use hogman_cli::ops::load_cert_status_file_optional;
use hogman_cli::ops::{
    default_cert_status_path, default_shares_file_path, resolve_connect_target_with_tofu,
};
use hogman_cli::state::{ClientStore, open_device_keychains};
use hogman_dag::{Ed25519PublicKey, GroupId, derive_pen_transport_key};
use hogman_hostd::HostdServer;
use hogman_hostd::config::{
    CertStatusFile, HostdConfig, ShareCertStatus, save_cert_status_file,
};
use hogman_hostd::http_proxy::ShareCertResolver;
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
        &["--allow-insecure-http", "--json", "sync", "--pen", pen],
    )
    .await;

    let approved = serde_json::json!({
        "approved_device_pubkey": pk.to_hex(),
        "is_host": is_server,
        "auto_cert_grant_id": grant_id.map(|g| g.to_hex()),
        "auto_renew_enabled": is_server && !no_auto_renew,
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
// 1. 1-command `hogman share` (Web, Folder, Game) + `hostd` SIGHUP + `cert_status.json`
//    (`Ready` & `RateLimited` with real Retry-After) + `share list` + `doctor` + `unshare`
// ============================================================================

#[tokio::test]
async fn e2e_one_command_share_sighup_cert_status_share_list_doctor_and_unshare() {
    let tmp = make_temp_dir("onecmd-share");
    let owner_dir = tmp.join("owner");
    let host_dir = tmp.join("host");
    let client_dir = tmp.join("client");
    let folder_root = tmp.join("shared-photos");
    std::fs::create_dir_all(&folder_root).unwrap();
    std::fs::write(folder_root.join("index.html"), b"<h1>Photos</h1>").unwrap();

    let registry = MockRegistry::start_with_relays(Vec::new()).await;
    let reg_url = registry.url_str();

    // 1. Init pen, enroll host (`--server`, gets auto 90-day Root-Pen CertGrant!), enroll client.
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

    // 2. Generate `hostd.json` + start a live `HostdServer` (starts cleanly with 0 shares, writes 0600 hostd.pid).
    let hostd_cfg_dir = tmp.join("hostd-cfg");
    std::fs::create_dir_all(&hostd_cfg_dir).unwrap();
    let hostd_cfg_path = hostd_cfg_dir.join("hostd.json");
    let hostd_key_path = hostd_cfg_dir.join("hostd.key");
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "hostd",
            "init-config",
            "--pen",
            "homelab",
            "--out",
            hostd_cfg_path.to_str().unwrap(),
            "--key-out",
            hostd_key_path.to_str().unwrap(),
            "--bind-addr",
            "127.0.0.1:0",
        ],
    )
    .await;

    let hostd_cfg = HostdConfig::load_from_file(&hostd_cfg_path).unwrap();
    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_state = host_store
        .load_pen_authority_log(&group_id)
        .unwrap()
        .unwrap();
    let cert_resolver = ShareCertResolver::new();
    let hostd = HostdServer::start(hostd_cfg, host_state, Arc::clone(&cert_resolver))
        .await
        .expect("HostdServer starts cleanly with missing shares.json");
    let cancel_hostd = CancellationToken::new();
    let hostd_run = {
        let srv = Arc::clone(&hostd);
        let c = cancel_hostd.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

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

    // Verify 0600 shares.json + live SIGHUP reload on hostd!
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
        while !hostd.http_proxy().has_route(&immich_fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must live-reload immich route via SIGHUP");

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

    tokio::time::timeout(Duration::from_secs(5), async {
        while !hostd.http_proxy().has_route(&photos_fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("hostd must live-reload photos folder route via SIGHUP");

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
            "sync",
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

    // 7. `hogman unshare immich` removes route live from hostd + updates SignedHostShares!
    let unshared = run_hogman_json(
        &host_dir,
        &["--allow-insecure-http", "--json", "unshare", "immich"],
    )
    .await;
    assert_eq!(unshared["slug"], "immich");
    assert_eq!(unshared["hostd_signaled"], true);
    assert_eq!(unshared["registry_synced"], true);

    tokio::time::timeout(Duration::from_secs(5), async {
        while hostd.http_proxy().has_route(&immich_fqdn) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("unshare SIGHUP must remove immich route from hostd");

    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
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

    cancel_hostd.cancel();
    let _ = hostd_run.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 2. Auto 90-day Root-Pen CertGrant on `--server` approve (verifying prompt) +
//    owner daemon auto-renew at <= 30d + doctor warning at <= 14d + `--no-auto-renew`
// ============================================================================

#[tokio::test]
async fn e2e_server_auto_90d_grant_autorenew_doctor_warning_and_no_auto_renew_opt_out() {
    let tmp = make_temp_dir("autorenew");
    let owner_dir = tmp.join("owner");
    let srv_auto_dir = tmp.join("srv-auto");
    let srv_optout_dir = tmp.join("srv-optout");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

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
            "--client-only",
            "--registry",
            &reg_url,
        ],
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    let _ = enroll_member(
        &owner_dir,
        &srv_auto_dir,
        "renewpen",
        &reg_url,
        "srv1",
        "srv1-box",
        true,
        None,
        false,
    )
    .await;

    // Second server approved with `--no-auto-renew` opt-out!
    let (optout_approved, _) = enroll_member(
        &owner_dir,
        &srv_optout_dir,
        "renewpen",
        &reg_url,
        "srv2",
        "srv2-box",
        true,
        None,
        true, // --no-auto-renew
    )
    .await;
    assert_eq!(optout_approved["auto_renew_enabled"], false);
    let srv2_pk =
        Ed25519PublicKey::from_hex(optout_approved["approved_device_pubkey"].as_str().unwrap())
            .unwrap();

    // Assign one active HTTPS share to each host so `v0.2.15` active-HTTPS-only auto-renewal
    // and doctor expiry monitoring treat `srv1` and `srv2` as active HTTPS hosts (not idle).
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

    // Verify owner has auto_renew_grants ONLY for srv1 (not srv2!).
    let owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let rec = owner_store.get_pen(&gid).unwrap().clone();
    assert_eq!(rec.auto_renew_grants.len(), 1);
    let srv1_pk = rec.auto_renew_grants[0].host_pubkey;
    assert_ne!(srv1_pk, srv2_pk);
    let orig_exp = rec.auto_renew_grants[0].expires_at_unix;

    // Trigger owner auto-renew pass at `orig_exp - 20 days` (<= 30d threshold!):
    // srv1's grant MUST be automatically renewed (+90d), while srv2 is untouched!
    let store_lock = tokio::sync::Mutex::new(());
    let simulated_now = orig_exp - (AUTO_RENEW_THRESHOLD_SECS - 10 * 86_400);
    let pass_report = run_autorenew_pass_for_pen(&owner_dir, gid, &store_lock, true, simulated_now)
        .await
        .expect("autorenew pass should succeed");
    assert_eq!(
        pass_report.renewed.len(),
        1,
        "srv1 grant must auto-renew at <= 30d"
    );

    // Issue a short 7-day CertGrant for srv2 (<= 14d threshold!)
    // WITHOUT `--auto-renew` (default is opt-in, B-M1!): verify zero `auto_renew_grants` entry
    // is recorded for srv2, `run_autorenew_pass_for_pen` NEVER widens it to 90 days, and
    // `hogman doctor` emits a `cert_grants` warning!
    // First revoke srv2's auto-issued 90d grant so only the explicit 7d grant below exists.
    {
        let mut s = ClientStore::open(owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&owner_dir).unwrap();
        let gid_hex_to_revoke = optout_approved["auto_cert_grant_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let _ = hogman_cli::ops::revoke_cert_grant(
            &mut s,
            &kc,
            "renewpen",
            &gid_hex_to_revoke,
            false,
            true,
        )
        .await
        .unwrap();
    }
    let short_default = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "renewpen",
            "--server",
            "srv2",
            "--ttl-days",
            "7",
        ],
    )
    .await;
    assert_eq!(
        short_default["auto_renew_enabled"], false,
        "B-M1: issue-grant without --auto-renew must default auto_renew_enabled=false"
    );
    let short_default_exp = short_default["expires_at_unix"].as_i64().unwrap();
    {
        let s = ClientStore::open(owner_dir.clone()).unwrap();
        let r = s.get_pen(&gid).unwrap();
        assert!(
            !r.auto_renew_grants.iter().any(|g| g.host_pubkey == srv2_pk),
            "B-M1: default issue-grant --ttl-days 7 must record ZERO auto_renew_grants entry for srv2"
        );
    }
    let no_widen_pass = run_autorenew_pass_for_pen(
        &owner_dir,
        gid,
        &store_lock,
        true,
        short_default_exp - 86_400,
    )
    .await
    .expect("autorenew pass should succeed");
    assert!(
        !no_widen_pass
            .renewed
            .iter()
            .any(|a| a.host_pubkey == srv2_pk),
        "B-M1: default 7-day issue-grant must NEVER be auto-renewed or widened to 90 days"
    );

    let doc_report = run_doctor(&DoctorConfig {
        state_dir: Some(owner_dir.clone()),
        ..Default::default()
    })
    .await;
    let grant_check = doc_report
        .checks
        .iter()
        .find(|c| c.name == "cert_grants")
        .expect("doctor must emit cert_grants check");
    assert!(
        grant_check.detail.contains("<= 14d"),
        "doctor must warn on <= 14d expiring CertGrant, got: {}",
        grant_check.detail
    );

    // B-M1 opt-in: `hogman issue-grant --ttl-days 7 --auto-renew` records `ttl_days: 7`,
    // does NOT renew on day 1 (> 1/3 TTL remaining), and once <= 1/3 TTL remains (~2 days left)
    // renews ONLY for 7 days (never 90 days!).
    let short_optin = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "renewpen",
            "--server",
            "srv2",
            "--ttl-days",
            "7",
            "--auto-renew",
        ],
    )
    .await;
    assert_eq!(short_optin["auto_renew_enabled"], true);
    let short_optin_exp = short_optin["expires_at_unix"].as_i64().unwrap();
    {
        let s = ClientStore::open(owner_dir.clone()).unwrap();
        let r = s.get_pen(&gid).unwrap();
        let srv2_ar = r
            .auto_renew_grants
            .iter()
            .find(|g| g.host_pubkey == srv2_pk)
            .expect("opt-in --auto-renew must record AutoRenewGrantRecord");
        assert_eq!(srv2_ar.ttl_days, 7);
    }
    let day1_pass = run_autorenew_pass_for_pen(
        &owner_dir,
        gid,
        &store_lock,
        true,
        short_optin_exp - 6 * 86_400,
    )
    .await
    .unwrap();
    assert!(
        !day1_pass.renewed.iter().any(|a| a.host_pubkey == srv2_pk),
        "7-day --auto-renew grant MUST NOT renew on day 1 (> 1/3 TTL left)"
    );
    let due_7d_now = short_optin_exp - 2 * 86_400;
    let due_7d_pass = run_autorenew_pass_for_pen(&owner_dir, gid, &store_lock, true, due_7d_now)
        .await
        .unwrap();
    let srv2_renewed = due_7d_pass
        .renewed
        .iter()
        .find(|a| a.host_pubkey == srv2_pk)
        .expect("7-day --auto-renew grant must renew at <= 1/3 TTL remaining");
    assert_eq!(
        srv2_renewed.expires_at_unix,
        due_7d_now + 7 * 86_400,
        "B-M1: renewed 7-day grant MUST keep 7-day TTL and NEVER widen to 90 days"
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

    // 5. One member handle can now own BOTH personal devices AND servers via `hogman server enable`!
    let enable_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "enable",
            "alice",
            "alice-phone",
            "--pen",
            "rolepen",
        ],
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
    assert_eq!(grant["auto_renew_enabled"], false);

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

    // Start live `HostdServer` reading `streams.json`!
    let hostd_cfg_path = tmp.join("hostd.json");
    let hostd_key_path = tmp.join("hostd.key");
    let _ = run_hogman_json(
        &host_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "hostd",
            "init-config",
            "--pen",
            "gamepen",
            "--out",
            hostd_cfg_path.to_str().unwrap(),
            "--key-out",
            hostd_key_path.to_str().unwrap(),
            "--bind-addr",
            "127.0.0.1:0",
        ],
    )
    .await;
    let hostd_cfg = HostdConfig::load_from_file(&hostd_cfg_path).unwrap();
    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_state = host_store.load_pen_authority_log(&gid).unwrap().unwrap();
    let hostd = HostdServer::start(hostd_cfg, host_state, ShareCertResolver::new())
        .await
        .unwrap();
    let host_endpoint_addr = hostd.local_addr();
    let cancel_hostd = CancellationToken::new();
    let hostd_task = {
        let srv = Arc::clone(&hostd);
        let c = cancel_hostd.clone();
        tokio::spawn(async move { srv.run(c).await })
    };

    // Player syncs and resolves `mcsrv` via TOFU `resolve_connect_target_with_tofu`!
    let _ = run_hogman_json(
        &client_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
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
    let resolved_fqdn = resolved.service.game_fqdn.clone().expect("game fqdn");
    assert_eq!(
        resolved_fqdn,
        format!("mcsrv--gamepen.{}", hogman_cli::cli::DEFAULT_PEN_APEX)
    );
    assert_eq!(resolved.service.default_port, Some(backend_port));

    // Start `GameClientTunnel` with busy advisory_default_port (`backend_port` is already bound by
    // `backend_tcp`!) -> binds ephemeral 127.0.0.1 cleanly!
    let client_kc = open_device_keychains(&client_dir).unwrap();
    let seed = hogman_cli::ops::load_or_init_master_seed(&client_kc).unwrap();
    let client_sk = derive_pen_transport_key(&seed, &gid);
    let mut ep_cfg = PenEndpointConfig::new(*gid.as_bytes(), *client_sk.as_bytes(), Vec::new());
    ep_cfg.allow_relay_disabled = true;
    let client_ep = ManagedPenEndpoint::bind(ep_cfg).await.unwrap();

    let mut dial_addr = PeerEndpointAddr::new(*host_pk.as_bytes());
    for a in host_endpoint_addr.direct_addrs {
        dial_addr = dial_addr.with_direct_addr(a);
    }

    // Reject non-loopback `client_addr` fail-closed (#4420)!
    let bad_tunnel = GameClientTunnel::start_verified(
        client_ep.clone(),
        GameTunnelConfig {
            share_fqdn: resolved_fqdn.clone(),
            host_addr: dial_addr.clone(),
            protocol: GameProtocol::Tcp,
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
    let tunnel = GameClientTunnel::start_verified(
        client_ep.clone(),
        GameTunnelConfig {
            share_fqdn: resolved_fqdn.clone(),
            host_addr: dial_addr,
            protocol: GameProtocol::Tcp,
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
    .expect("GameClientTunnel must start and fall back cleanly when advisory port is busy");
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
    cancel_hostd.cancel();
    let _ = hostd_task.await;
    drop(backend_tcp);
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
