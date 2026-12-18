//! End-to-End Integration Tests for the 1-Key `hoginv_` Invite Protocol, 6-Digit Verify Code,
//! `--server` Enforcement, Required `--handle`, `--for <handle>`, Owner-Side Handle Collision
//! Resolution (`#4395`), Daemon Pending-Join Auto-Sync & TTL Expiry (`#4392`, `#4395`), and
//! Client-Side `is_host_active` Enforcement (`C4`).

#![forbid(unsafe_code)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::mock_registry::MockRegistry;
use hogman_cli::daemon::{DaemonConfig, DaemonRuntime};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain};
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GroupId, HybridKemKeyPair,
    InviteId, InviteSubmission, InviteSubmissionMeta, SigAlg, decrypt_invite_bundle,
    derive_invite_verify_code, format_verify_code, parse_invite_token,
};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn hogman_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("hogman-onekey-e2e-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

async fn run_hogman(
    state_dir: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = Command::new(hogman_bin());
    cmd.arg("--state-dir").arg(state_dir).args(args);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn hogman binary");
    if let Some(input) = stdin_payload {
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin
            .write_all(input.as_bytes())
            .await
            .expect("write stdin");
        stdin.shutdown().await.expect("close stdin");
    }

    let output = child.wait_with_output().await.expect("wait hogman");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str], stdin_payload: Option<&str>) -> Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args, stdin_payload).await;
    assert!(
        ok,
        "hogman {args:?} failed!\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from hogman {args:?}: {e}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
    })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test]
async fn onekey_invite_verify_code_handle_collision_for_pinning_and_server_gates() {
    let tmp = make_temp_dir("onekey-flow");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let bob2_dir = tmp.join("bob2");
    let alice_srv_dir = tmp.join("alice-srv");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_url = reg_url.as_str();

    // 1. `hogman init` MUST require --handle (no default "owner").
    let (init_no_handle_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "myfarm",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(!init_no_handle_ok, "init without --handle MUST fail closed");

    // `hogman init` with --handle alice and NO --device-name succeeds and defaults device-name to OS hostname.
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let gh_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();
    let gid = GroupId::from_hex(&gid_hex).unwrap();
    let gh = EntryHash::from_hex(&gh_hex).unwrap();
    let pk_owner = Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap();

    // 2. Owner creates 1-key invite -> inspect encrypted InviteBundle directly and verify
    //    it decrypts cleanly with zero pre-approval member-list disclosure (#4395).
    let inv1 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
        ],
        None,
    )
    .await;
    let tok1 = inv1["invite_token_oob"].as_str().unwrap().to_owned();
    assert!(tok1.starts_with("hoginv_"));
    let secret1 = parse_invite_token(&tok1).unwrap();
    let reg_client = RegistryClient::new(registry.public_url().clone(), true).unwrap();
    let enc_bundle1 = reg_client
        .fetch_invite_bundle(&secret1.invite_id(), &secret1.fetch_token())
        .await
        .expect("fetch encrypted bundle");
    let dec_bundle1 =
        decrypt_invite_bundle(&secret1, &secret1.invite_id(), &enc_bundle1, unix_now())
            .expect("decrypt bundle");
    assert_eq!(dec_bundle1.pinned_handle, None);
    assert_eq!(dec_bundle1.pen_slug, "myfarm");

    // 3. Positional `hogman join hoginv_... --handle bob` emits exact #4380 warning to stderr,
    //    NEVER echoes `hoginv_...` in stdout or stderr, exits 0 immediately with head_seq == 0.
    let (join1_ok, join1_stdout, join1_stderr) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            &tok1,
            "--handle",
            "bob",
            "--device-name",
            "bob-laptop",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(join1_ok, "positional join failed: {join1_stderr}");
    assert!(
        join1_stderr.contains(hogman_cli::cli::POSITIONAL_INVITE_ARGV_WARNING)
            && join1_stderr.contains("shell history")
            && join1_stderr.contains("--stdin"),
        "missing exact #4380/#4419 L2 CLI argv warning in stderr: {join1_stderr}"
    );
    assert!(!join1_stdout.contains(&tok1), "stdout leaked hoginv_ token");
    assert!(!join1_stderr.contains(&tok1), "stderr leaked hoginv_ token");
    let join1_json: Value = serde_json::from_str(&join1_stdout).unwrap();
    let bob_code = join1_json["verify_code"].as_str().unwrap().to_owned();
    let bob_pk_hex = join1_json["device_pubkey"].as_str().unwrap().to_owned();
    assert_eq!(join1_json["requested_server"], false);
    {
        let bob_store = ClientStore::open(bob_dir.clone()).unwrap();
        let bob_rec = bob_store.get_pen(&gid).expect("pending pen persisted");
        assert_eq!(bob_rec.head_seq, 0);
        assert!(bob_rec.pending_invite_expires_at_unix.is_some());
    }

    // Re-submitting the SAME single-use hoginv_ token MUST return 409 Conflict clearly & redact token!
    let (reuse_ok, _, reuse_stderr) = run_hogman(
        &tmp.join("reuse-bob"),
        &[
            "--allow-insecure-http",
            "join",
            &tok1,
            "--handle",
            "bob-dup",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(
        !reuse_ok,
        "reusing single-use invite token must fail closed"
    );
    assert!(
        reuse_stderr
            .contains("invite key was already used (single-use invite token may have leaked)"),
        "expected clear 409 message, got: {reuse_stderr}"
    );
    assert!(
        !reuse_stderr.contains(&tok1),
        "409 error leaked hoginv_ token"
    );

    // Owner approves Bob via 6-digit verify code!
    let approve1 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &bob_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve1["handle"], "bob");
    assert_eq!(approve1["is_host"], false);
    assert_eq!(approve1["is_additional_device"], false);

    // 4. #4395 Owner-side handle collision resolution WITHOUT burning the invite key:
    //    Bob2 joins requesting already-taken handle "bob" -> non-interactive approve without --handle
    //    fails closed leaving pending invite intact -> approve with --handle bob2 succeeds!
    let inv2 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
        ],
        None,
    )
    .await;
    let tok2 = inv2["invite_token_oob"].as_str().unwrap().to_owned();
    let inv2_id_hex = inv2["invite_id"].as_str().unwrap().to_owned();
    let inv2_id = InviteId(hex::decode(&inv2_id_hex).unwrap().try_into().unwrap());

    let join2 = run_hogman_json(
        &bob2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob",
            "--device-name",
            "bob-desktop",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok2}\n")),
    )
    .await;
    let bob2_code = join2["verify_code"].as_str().unwrap().to_owned();

    // Non-interactive approve WITHOUT --handle override fails closed and keeps pending invite intact!
    let (collide_ok, _, collide_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &bob2_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !collide_ok,
        "colliding handle without --handle must fail closed"
    );
    assert!(
        collide_err.contains("--handle"),
        "expected --handle guidance in error: {collide_err}"
    );
    {
        let owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        assert!(
            owner_store
                .load_pending_invite(&gid, &inv2_id)
                .unwrap()
                .is_some(),
            "pending invite MUST NOT be burned/wiped on handle collision"
        );
    }

    // Retrying with --handle bob2 succeeds using the SAME 6-digit verify code!
    let approve2 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &bob2_code,
            "--handle",
            "bob2",
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve2["handle"], "bob2");
    assert_eq!(approve2["verify_code"], bob2_code);

    // 5. #4664 + #4665 §1–2: `--for` is removed from `hogman invite`; additional devices use
    //    member-initiated `hogman device add`. `join --handle` and `join --server` fail closed
    //    BEFORE burning the code; personal join succeeds; separate server invite enforces
    //    `--confirm-server` and auto-grants a 90d RootPen cert.
    let (bad_for_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
            "--for",
            "alice",
        ],
        None,
    )
    .await;
    assert!(!bad_for_ok, "invite --for MUST be rejected in v0.2.2");

    let inv_for_alice = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "myfarm",
        ],
        None,
    )
    .await;
    let tok_alice = inv_for_alice["invite_token_oob"]
        .as_str()
        .unwrap()
        .to_owned();

    // Passing --handle on a device-add invite fails closed BEFORE Step-2 submit (leaving invite unburned!).
    let (conflict_join_ok, _, _) = run_hogman(
        &alice_srv_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "eve",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_alice}\n")),
    )
    .await;
    assert!(
        !conflict_join_ok,
        "join with --handle on a device-add invite MUST fail closed"
    );

    // #4665 §2 [MUST]: Joining with --server on a device-add invite MUST fail closed BEFORE burning!
    let (for_srv_ok, _, for_srv_err) = run_hogman(
        &alice_srv_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--server",
            "--device-name",
            "nas-1",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_alice}\n")),
    )
    .await;
    assert!(
        !for_srv_ok,
        "join --server on a device-add invite MUST fail closed"
    );
    assert!(
        for_srv_err.contains("device-add invites add a personal device only")
            && for_srv_err.contains("hogman server enable <handle> <device>"),
        "expected #4665 §2 diagnostic, got: {for_srv_err}"
    );

    // Retrying WITHOUT --handle/--server succeeds because invite was NOT burned!
    let alice_phone_dir = tmp.join("alice-phone");
    std::fs::create_dir_all(&alice_phone_dir).unwrap();
    let join_alice_phone = run_hogman_json(
        &alice_phone_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--device-name",
            "alice-phone",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_alice}\n")),
    )
    .await;
    assert_eq!(join_alice_phone["is_device_add"], true);
    assert_eq!(join_alice_phone["requested_server"], false);
    let alice_phone_code = join_alice_phone["verify_code"].as_str().unwrap().to_owned();

    let approve_alice_phone = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &alice_phone_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_alice_phone["handle"], "alice");
    assert_eq!(approve_alice_phone["is_host"], false);
    assert_eq!(approve_alice_phone["is_additional_device"], true);

    // Separate regular invite for a dedicated SERVER handle (`nas`):
    let inv_nas = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
        ],
        None,
    )
    .await;
    let tok_nas = inv_nas["invite_token_oob"].as_str().unwrap().to_owned();
    let join_nas = run_hogman_json(
        &alice_srv_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "nas",
            "--server",
            "--device-name",
            "nas-1",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_nas}\n")),
    )
    .await;
    assert_eq!(join_nas["handle"], "nas");
    assert_eq!(join_nas["requested_server"], true);
    let nas_code = join_nas["verify_code"].as_str().unwrap().to_owned();

    // Non-interactive `approve --yes` WITHOUT `--confirm-server` MUST fail closed for SERVER!
    let (no_confirm_srv_ok, _, no_confirm_srv_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &nas_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !no_confirm_srv_ok,
        "non-interactive SERVER approval without --confirm-server MUST fail closed"
    );
    assert!(
        no_confirm_srv_err.contains("--confirm-server"),
        "expected --confirm-server diagnostic, got: {no_confirm_srv_err}"
    );

    // With `--confirm-server`, approval succeeds as SERVER + auto-issues 90-day RootPen CertGrant!
    let approve_srv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &nas_code,
            "--yes",
            "--confirm-server",
        ],
        None,
    )
    .await;
    assert_eq!(approve_srv["handle"], "nas");
    assert_eq!(approve_srv["is_host"], true);
    assert_eq!(approve_srv["is_additional_device"], false);
    assert!(approve_srv["auto_cert_grant_id"].is_string());
    assert_eq!(approve_srv["auto_renew_enabled"], true);

    // 6. #4665 §2 Adversarial `device add`: crafted Step-2 submission injects handle="mallory"
    //    inside enc_meta -> `hogman approve` MUST ignore "mallory" and assign "alice" from live dir!
    let inv_adv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "myfarm",
        ],
        None,
    )
    .await;
    let tok_adv = inv_adv["invite_token_oob"].as_str().unwrap().to_owned();
    let adv_secret = parse_invite_token(&tok_adv).unwrap();
    let adv_sk = Ed25519SecretKey::generate().unwrap();
    let adv_kem = HybridKemKeyPair::generate().unwrap();
    let adv_meta = InviteSubmissionMeta::new("mallory", "spoofed-phone", false).unwrap();
    let adv_sub = InviteSubmission::create(
        &adv_secret,
        gid,
        gh,
        pk_owner,
        adv_secret.invite_id(),
        &adv_sk,
        SigAlg::Ed25519,
        adv_kem.public_key().unwrap(),
        &adv_meta,
    )
    .unwrap();
    reg_client
        .submit_invite(
            &gid,
            &adv_secret.invite_id(),
            &adv_secret.submit_token(),
            &adv_sub.to_canonical_cbor().unwrap(),
        )
        .await
        .expect("submit crafted device-add payload");
    let adv_code = format_verify_code(derive_invite_verify_code(
        &adv_secret.bind_key(),
        &adv_sk.public_key(),
        "mallory",
        false,
    ));
    let approve_adv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &adv_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(
        approve_adv["handle"], "alice",
        "#4665 §2: device-add MUST ignore joiner's submitted handle and resolve from Owner's live directory"
    );
    assert_eq!(approve_adv["is_additional_device"], true);

    // 7. C4: `hogman game connect` against Bob's PERSONAL DEVICE (is_host=false) MUST fail closed!
    let (game_ok, _, game_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "game",
            "connect",
            "--pen",
            "myfarm",
            "--share-fqdn",
            "valheim--myfarm.p.hogpen.network",
            "--peer",
            &bob_pk_hex,
        ],
        None,
    )
    .await;
    assert!(
        !game_ok,
        "hogman game connect to personal device (is_host=false) MUST fail closed"
    );
    assert!(
        game_err.contains("not an active server"),
        "expected C4 is_host_active rejection diagnostic, got: {game_err}"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn daemon_auto_syncs_pending_join_after_approval_and_cleans_up_expired_pending_pen() {
    let tmp = make_temp_dir("pending-auto-sync");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_url = reg_url.as_str();

    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "autofarm",
            "--handle",
            "alice",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init_json["group_id"].as_str().unwrap()).unwrap();

    // 1. Bob joins with 1-key hoginv_ -> exits 0 immediately with head_seq == 0.
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "autofarm",
        ],
        None,
    )
    .await;
    let tok_bob = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_bob}\n")),
    )
    .await;
    let bob_code = join_bob["verify_code"].as_str().unwrap().to_owned();

    // Start Bob's DaemonRuntime BEFORE Owner approves (#4392)!
    let mut bob_cfg = DaemonConfig::new(bob_dir.clone());
    bob_cfg.allow_insecure_http = true;
    bob_cfg.allow_relay_disabled = true;
    bob_cfg.sync_interval = Duration::from_millis(80);
    bob_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let bob_daemon = Arc::new(
        DaemonRuntime::start(bob_cfg)
            .await
            .expect("start bob daemon"),
    );

    // Before approval: pen MUST be inactive (no proxy, NativeHostSnapshot port=0/up=false,
    // AdminDashboardSnapshot status="pending"/proxy_port=None) and survive pre-approval 403 polls!
    assert!(bob_daemon.pen_proxy_addr(&gid).await.is_none());
    let pre_native = bob_daemon.current_native_snapshot().await;
    assert_eq!(pre_native.pens.len(), 1);
    assert_eq!(pre_native.pens[0].port, 0);
    assert!(!pre_native.pens[0].up);
    assert!(!pre_native.pens[0].quarantined);
    let pre_admin = bob_daemon.current_admin_snapshot().await;
    assert_eq!(pre_admin.pens.len(), 1);
    assert_eq!(pre_admin.pens[0].status, "pending");
    assert_eq!(pre_admin.pens[0].proxy_port, None);

    // Let several pre-approval 403 polls run -> MUST NOT quarantine or remove pending pen!
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(bob_daemon.pen_proxy_addr(&gid).await.is_none());
    assert_eq!(
        bob_daemon.current_admin_snapshot().await.pens[0].status,
        "pending"
    );

    // Now Owner approves Bob -> Bob's daemon MUST auto-sync and start BlindConnectProxy automatically!
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "autofarm",
            &bob_code,
            "--yes",
        ],
        None,
    )
    .await;

    let proxy_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(addr) = bob_daemon.pen_proxy_addr(&gid).await {
                return addr;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("#4392: Bob's daemon MUST auto-sync pending join and start BlindConnectProxy after Owner approves");
    assert!(proxy_addr.port() > 0);

    let post_native = bob_daemon.current_native_snapshot().await;
    assert_eq!(post_native.pens.len(), 1);
    assert_eq!(post_native.pens[0].port, proxy_addr.port());
    assert!(post_native.pens[0].up);
    let post_admin = bob_daemon.current_admin_snapshot().await;
    assert_eq!(post_admin.pens[0].status, "active");
    assert_eq!(post_admin.pens[0].proxy_port, Some(proxy_addr.port()));

    // Verify pending_invite_expires_at_unix was cleared after activation.
    {
        let bob_store = ClientStore::open(bob_dir.clone()).unwrap();
        let rec = bob_store.get_pen(&gid).unwrap();
        assert!(rec.head_seq >= 2);
        assert_eq!(rec.pending_invite_expires_at_unix, None);
    }

    bob_daemon.shutdown_shared().await;

    // 2. #4395 Expired pending pen local cleanup: Charlie joins, TTL elapses -> DaemonRuntime
    //    automatically deletes the expired pending pen and wipes its local keychain slots!
    let inv_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "autofarm",
        ],
        None,
    )
    .await;
    let tok_charlie = inv_charlie["invite_token_oob"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "charlie",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_charlie}\n")),
    )
    .await;
    {
        let mut c_store = ClientStore::open(charlie_dir.clone()).unwrap();
        let mut c_rec = c_store.get_pen(&gid).unwrap().clone();
        c_rec.pending_invite_expires_at_unix = Some(1); // already expired
        c_store.upsert_pen(c_rec).unwrap();
    }

    let mut charlie_cfg = DaemonConfig::new(charlie_dir.clone());
    charlie_cfg.allow_insecure_http = true;
    charlie_cfg.allow_relay_disabled = true;
    charlie_cfg.sync_interval = Duration::from_millis(80);
    charlie_cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
    let charlie_daemon = Arc::new(
        DaemonRuntime::start(charlie_cfg)
            .await
            .expect("start charlie daemon"),
    );

    let c_store_after = ClientStore::open(charlie_dir.clone()).unwrap();
    assert!(
        c_store_after.get_pen(&gid).is_none(),
        "#4395: expired pending pen MUST be removed locally by DaemonRuntime"
    );
    let c_kc = LocalFileKeychain::open(charlie_dir.join("keys")).unwrap();
    assert!(
        c_kc.load_secret(&KeychainSlot::device_hybrid_kem(gid))
            .unwrap()
            .is_none(),
        "expired pending pen hybrid KEM key should be cleaned up"
    );
    assert!(
        charlie_daemon
            .current_native_snapshot()
            .await
            .pens
            .is_empty()
    );

    charlie_daemon.shutdown_shared().await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn join_for_already_joined_pen_fails_closed_without_clobbering_kem_or_state() {
    use hogman_cli::state::PenLifecycleStatus;

    let tmp = make_temp_dir("h3-no-clobber");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_url = reg_url.as_str();

    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "guardfarm",
            "--handle",
            "alice",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init_json["group_id"].as_str().unwrap()).unwrap();

    // Bob joins, gets approved, and syncs to become an active member (head_seq > 0, directory, gmk_epoch).
    let inv1 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "guardfarm",
        ],
        None,
    )
    .await;
    let tok1 = inv1["invite_token_oob"].as_str().unwrap().to_owned();
    let join1 = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob",
            "--device-name",
            "bob-laptop",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok1}\n")),
    )
    .await;
    let bob_code = join1["verify_code"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "guardfarm",
            &bob_code,
            "--yes",
        ],
        None,
    )
    .await;
    let _ = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "guardfarm",
        ],
        None,
    )
    .await;

    // Snapshot Bob's active DeviceHybridKemKey and full PenClientRecord BEFORE attempting re-join.
    let kem_before = LocalFileKeychain::open(bob_dir.join("keys"))
        .unwrap()
        .load_secret(&KeychainSlot::device_hybrid_kem(gid))
        .unwrap()
        .expect("bob must have active DeviceHybridKemKey");
    let rec_before = ClientStore::open(bob_dir.clone())
        .unwrap()
        .get_pen(&gid)
        .expect("bob active pen record")
        .clone();
    assert!(rec_before.head_seq >= 2);
    assert_ne!(rec_before.pk_recovery, Ed25519PublicKey([0u8; 32]));
    assert!(rec_before.directory.is_some());
    assert!(rec_before.gmk_epoch >= 1);

    // Owner creates a new invite; Bob runs `hogman join` with it -> MUST fail closed!
    let inv2 = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "guardfarm",
        ],
        None,
    )
    .await;
    let tok2 = inv2["invite_token_oob"].as_str().unwrap().to_owned();

    let (rejoin_ok, _, rejoin_err) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob-rejoin",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok2}\n")),
    )
    .await;
    assert!(
        !rejoin_ok,
        "H3: hogman join for an already-joined active pen MUST fail closed"
    );
    assert!(
        rejoin_err.contains("already a member of pen 'guardfarm'")
            && rejoin_err.contains("refuse to overwrite"),
        "unexpected H3 error: {rejoin_err}"
    );

    // Verify BOTH DeviceHybridKemKey AND PenClientRecord are completely untouched!
    let kem_after = LocalFileKeychain::open(bob_dir.join("keys"))
        .unwrap()
        .load_secret(&KeychainSlot::device_hybrid_kem(gid))
        .unwrap()
        .expect("bob DeviceHybridKemKey must remain present");
    assert_eq!(
        kem_after.as_slice(),
        kem_before.as_slice(),
        "H3: DeviceHybridKemKey MUST NOT be overwritten when join fails closed"
    );
    let rec_after = ClientStore::open(bob_dir.clone())
        .unwrap()
        .get_pen(&gid)
        .expect("bob PenClientRecord must remain present")
        .clone();
    assert_eq!(rec_after.head_seq, rec_before.head_seq);
    assert_eq!(rec_after.head_hash, rec_before.head_hash);
    assert_eq!(rec_after.pk_recovery, rec_before.pk_recovery);
    assert_eq!(rec_after.directory, rec_before.directory);
    assert_eq!(rec_after.gmk_epoch, rec_before.gmk_epoch);
    assert_eq!(rec_after.status, rec_before.status);

    // Verify Quarantined and Frozen records ALSO fail closed without touching KEM or record!
    for status in [
        PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: Some(3),
            webview_cache_purged: true,
        },
        PenLifecycleStatus::Frozen { equiv_seq: 3 },
    ] {
        let mut store = ClientStore::open(bob_dir.clone()).unwrap();
        let mut r = rec_before.clone();
        r.status = status.clone();
        store.upsert_pen(r).unwrap();

        let (ok, _, err) = run_hogman(
            &bob_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                "--handle",
                "bob-rejoin",
                "--registry",
                reg_url,
                "--stdin",
            ],
            Some(&format!("{tok2}\n")),
        )
        .await;
        assert!(!ok, "H3: join must fail closed for {status:?}");
        assert!(err.contains("refuse to overwrite"), "unexpected err: {err}");
        let kem_check = LocalFileKeychain::open(bob_dir.join("keys"))
            .unwrap()
            .load_secret(&KeychainSlot::device_hybrid_kem(gid))
            .unwrap()
            .unwrap();
        assert_eq!(kem_check.as_slice(), kem_before.as_slice());
        assert_eq!(
            ClientStore::open(bob_dir.clone())
                .unwrap()
                .get_pen(&gid)
                .unwrap()
                .status,
            status
        );
    }

    // Also verify a Quarantined record with head_seq == 0 fails closed!
    {
        let q0_dir = tmp.join("bob-q0");
        let mut q0_store = ClientStore::open(q0_dir.clone()).unwrap();
        let mut q0_rec = hogman_cli::state::PenClientRecord::new_joined_pin(
            gid,
            rec_before.genesis_hash,
            rec_before.genesis_pk_owner,
            rec_before.device_pubkey,
        );
        q0_rec.pen_slug = "guardfarm".to_owned();
        q0_rec.status = PenLifecycleStatus::Quarantined {
            reason: "revoked".to_owned(),
            revoked_at_seq: None,
            webview_cache_purged: true,
        };
        q0_store.upsert_pen(q0_rec).unwrap();

        let (ok, _, err) = run_hogman(
            &q0_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "join",
                "--handle",
                "bob-q0",
                "--registry",
                reg_url,
                "--stdin",
            ],
            Some(&format!("{tok2}\n")),
        )
        .await;
        assert!(
            !ok,
            "H3: join must fail closed for head_seq==0 Quarantined record"
        );
        assert!(err.contains("Quarantined") && err.contains("refuse to overwrite"));
    }

    // Because Bob failed closed BEFORE Step-2 submit, tok2 was NEVER burned — Charlie can still use it!
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "charlie",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok2}\n")),
    )
    .await;
    assert_eq!(join_charlie["handle"], "charlie");

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn interactive_approve_enforces_sas_code_entry_and_exact_server_confirmation() {
    use std::collections::VecDeque;
    use std::io;

    use hogman_cli::cli::{ApprovePromptIo, VERIFY_CODE_PROMPT, execute_approve_with_io};

    struct VecApproveIo {
        inputs: VecDeque<String>,
        stderr_prompts: String,
        stdout_out: String,
    }

    impl VecApproveIo {
        fn new(lines: &[&str]) -> Self {
            Self {
                inputs: lines.iter().map(|s| format!("{s}\n")).collect(),
                stderr_prompts: String::new(),
                stdout_out: String::new(),
            }
        }
    }

    impl ApprovePromptIo for VecApproveIo {
        fn write_prompt(&mut self, text: &str) -> io::Result<()> {
            self.stderr_prompts.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.inputs.pop_front())
        }

        fn write_output(&mut self, text: &str) -> io::Result<()> {
            self.stdout_out.push_str(text);
            Ok(())
        }
    }

    let tmp = make_temp_dir("m1-interactive-approve");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let srv_dir = tmp.join("srv");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_url = reg_url.as_str();

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "sasfarm",
            "--handle",
            "alice",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;

    // 1. Bob joins as a personal device; srv joins with --server.
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "sasfarm",
        ],
        None,
    )
    .await;
    let tok_bob = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob",
            "--device-name",
            "bob-phone",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_bob}\n")),
    )
    .await;
    let bob_code = join_bob["verify_code"].as_str().unwrap().to_owned();
    let bob_digits = bob_code.replace('-', "");

    let inv_srv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "sasfarm",
        ],
        None,
    )
    .await;
    let tok_srv = inv_srv["invite_token_oob"].as_str().unwrap().to_owned();
    let join_srv = run_hogman_json(
        &srv_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "ops",
            "--device-name",
            "nas-box",
            "--server",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{tok_srv}\n")),
    )
    .await;
    let srv_code = join_srv["verify_code"].as_str().unwrap().to_owned();
    let srv_digits = srv_code.replace('-', "");

    // 2. Interactive approve without positional CODE + wrong code MUST fail closed AND NEVER
    //    print either expected code in stdout or stderr!
    let wrong_code = if bob_code == "000-000" || srv_code == "000-000" {
        "999-999"
    } else {
        "000-000"
    };
    let mut wrong_io = VecApproveIo::new(&[wrong_code]);
    let wrong_err = execute_approve_with_io(
        &owner_dir,
        true,
        false,
        "sasfarm".to_owned(),
        None,
        None,
        None,
        None,
        false,
        false,
        true,
        &mut wrong_io,
    )
    .await
    .expect_err("wrong interactive SAS verify code must fail closed");
    assert!(wrong_err.to_string().contains("no pending invite"));
    assert!(wrong_io.stdout_out.is_empty());
    assert!(wrong_io.stderr_prompts.contains(VERIFY_CODE_PROMPT));
    assert!(wrong_io.stderr_prompts.contains("role=personal"));
    assert!(wrong_io.stderr_prompts.contains("role=SERVER"));
    for secret_str in [&bob_code, &bob_digits, &srv_code, &srv_digits] {
        assert!(
            !wrong_io.stdout_out.contains(secret_str)
                && !wrong_io.stderr_prompts.contains(secret_str)
                && !wrong_err.to_string().contains(secret_str),
            "M1: interactive approve MUST NEVER leak expected verify code {secret_str}"
        );
    }

    // 3. Interactive SERVER approval: typing "y" or "yes" MUST cancel and keep invite pending!
    for weak_confirm in ["y", "yes", "server"] {
        let mut cancel_io = VecApproveIo::new(&[&srv_code, weak_confirm]);
        let cancel_err = execute_approve_with_io(
            &owner_dir,
            true,
            false,
            "sasfarm".to_owned(),
            None,
            None,
            None,
            None,
            false,
            false,
            true,
            &mut cancel_io,
        )
        .await
        .expect_err("interactive SERVER approve MUST reject y/yes/lowercase server");
        assert!(
            cancel_err.to_string().contains("SERVER"),
            "expected SERVER confirmation refusal, got: {cancel_err}"
        );
        assert!(
            cancel_io
                .stderr_prompts
                .contains("Type SERVER to approve server access for 'ops' (nas-box) and grant certificates for *.p.hogpen.network for 90 days"),
            "missing exact SERVER 90-day wildcard cert prompt: {}",
            cancel_io.stderr_prompts
        );
        assert!(cancel_io.stdout_out.is_empty());
    }

    // 4. Typing exact matching verify code + exact "SERVER" approves the server device!
    let mut srv_ok_io = VecApproveIo::new(&[&srv_code, "SERVER"]);
    execute_approve_with_io(
        &owner_dir,
        true,
        false,
        "sasfarm".to_owned(),
        None,
        None,
        None,
        None,
        false,
        false,
        true,
        &mut srv_ok_io,
    )
    .await
    .expect("matching SAS code + exact SERVER must approve server device");
    assert!(
        srv_ok_io
            .stdout_out
            .contains("Approved SERVER 'ops' (nas-box")
    );
    // Verify the pending list rendered BEFORE `VERIFY_CODE_PROMPT` did not leak srv_code!
    let (before_prompt, _) = srv_ok_io
        .stderr_prompts
        .split_once(VERIFY_CODE_PROMPT)
        .expect("prompt must contain VERIFY_CODE_PROMPT");
    assert!(
        !before_prompt.contains(&srv_code) && !before_prompt.contains(&srv_digits),
        "M1: pending list before verify-code prompt MUST NOT contain expected code:\n{before_prompt}"
    );

    // 5. Personal device approves with matching SAS code + "y".
    let mut bob_ok_io = VecApproveIo::new(&[&bob_code, "y"]);
    execute_approve_with_io(
        &owner_dir,
        true,
        false,
        "sasfarm".to_owned(),
        None,
        None,
        None,
        None,
        false,
        false,
        true,
        &mut bob_ok_io,
    )
    .await
    .expect("matching SAS code + y must approve personal device");
    assert!(
        bob_ok_io
            .stdout_out
            .contains("Approved PERSONAL DEVICE 'bob' (bob-phone")
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn m1_approve_invite_id_yes_requires_verify_code_or_matching_device() {
    let tmp = make_temp_dir("m1-approve-invite-id-device");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let carol_dir = tmp.join("carol");
    let dave_dir = tmp.join("dave");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_url = reg_url.as_str();

    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "m1farm",
            "--handle",
            "alice",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;

    // 1. Bob joins via invite 1.
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "m1farm",
        ],
        None,
    )
    .await;
    let bob_iid = inv_bob["invite_id"].as_str().unwrap().to_owned();
    let bob_tok = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "bob",
            "--device-name",
            "bob-laptop",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{bob_tok}\n")),
    )
    .await;
    let bob_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    let bob_code = join_bob["verify_code"].as_str().unwrap().to_owned();
    let wrong_pk_hex = Ed25519SecretKey::generate().unwrap().public_key().to_hex();

    // 1a. `hogman approve --pen m1farm --invite-id <id> --yes` ALONE MUST BE REFUSED!
    let (alone_ok, _, alone_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &bob_iid,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !alone_ok,
        "M1: --invite-id --yes without verify code or --device MUST be refused"
    );
    assert!(
        alone_err.contains("--device") && alone_err.contains("verify code"),
        "expected actionable M1 refusal error, got: {alone_err}"
    );

    // 1b. `--invite-id <id> --device <wrong_pubkey> --yes` MUST BE REFUSED!
    let (wrong_dev_ok, _, wrong_dev_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &bob_iid,
            "--device",
            &wrong_pk_hex,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !wrong_dev_ok,
        "M1: --invite-id --device <wrong_pubkey> --yes MUST be refused"
    );
    assert!(
        wrong_dev_err.contains("does not match"),
        "expected device mismatch error, got: {wrong_dev_err}"
    );

    // 1c. `--invite-id <id> <CODE> --device <wrong_pubkey> --yes` MUST BE REFUSED!
    let (code_wrong_dev_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &bob_iid,
            &bob_code,
            "--device",
            &wrong_pk_hex,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !code_wrong_dev_ok,
        "M1: wrong --device MUST fail closed even when CODE matches"
    );

    // 1d. Too-short (< 16 hex) --device selector MUST BE REFUSED!
    let (short_dev_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &bob_iid,
            "--device",
            &bob_pk_hex[..15],
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !short_dev_ok,
        "M1: --device prefix shorter than 16 hex chars MUST be refused"
    );

    // 1e. `--invite-id <id> --device <real_pubkey> --yes` SUCCEEDS!
    let approve_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &bob_iid,
            "--device",
            &bob_pk_hex,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_bob["approved_device_pubkey"], bob_pk_hex);
    assert_eq!(approve_bob["handle"], "bob");

    // 2. Carol joins via invite 2 -> `--invite-id <id> <CODE> --yes` SUCCEEDS!
    let inv_carol = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "m1farm",
        ],
        None,
    )
    .await;
    let carol_iid = inv_carol["invite_id"].as_str().unwrap().to_owned();
    let carol_tok = inv_carol["invite_token_oob"].as_str().unwrap().to_owned();
    let join_carol = run_hogman_json(
        &carol_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "carol",
            "--device-name",
            "carol-phone",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{carol_tok}\n")),
    )
    .await;
    let carol_code = join_carol["verify_code"].as_str().unwrap().to_owned();
    let carol_pk_hex = join_carol["device_pubkey"].as_str().unwrap().to_owned();

    let approve_carol = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &carol_iid,
            &carol_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_carol["approved_device_pubkey"], carol_pk_hex);
    assert_eq!(approve_carol["handle"], "carol");

    // 3. Dave joins via invite 3 -> `--invite-id <id> --device <16-char uppercase prefix> --yes` SUCCEEDS!
    let inv_dave = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "m1farm",
        ],
        None,
    )
    .await;
    let dave_iid = inv_dave["invite_id"].as_str().unwrap().to_owned();
    let dave_tok = inv_dave["invite_token_oob"].as_str().unwrap().to_owned();
    let join_dave = run_hogman_json(
        &dave_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--handle",
            "dave",
            "--device-name",
            "dave-desktop",
            "--registry",
            reg_url,
            "--stdin",
        ],
        Some(&format!("{dave_tok}\n")),
    )
    .await;
    let dave_pk_hex = join_dave["device_pubkey"].as_str().unwrap().to_owned();
    let dave_prefix_16 = dave_pk_hex[..16].to_ascii_uppercase();

    let approve_dave = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "m1farm",
            "--invite-id",
            &dave_iid,
            "--device",
            &dave_prefix_16,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_dave["approved_device_pubkey"], dave_pk_hex);
    assert_eq!(approve_dave["handle"], "dave");

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn m3_multiprocess_concurrent_cli_writes_preserve_all_pens_without_corruption() {
    let tmp = make_temp_dir("m3-multiprocess-lock");
    let shared_state_dir = tmp.join("shared-state");

    // Spawn 4 concurrent OS child `hogman` processes initializing distinct pens against the
    // exact same `--state-dir` simultaneously. Cross-process advisory locking + reload-and-merge
    // MUST preserve all 4 pens with zero lost updates and zero JSON corruption.
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let state_dir = shared_state_dir.clone();
        let slug = format!("mpen{i}");
        handles.push(tokio::spawn(async move {
            run_hogman(
                &state_dir,
                &[
                    "--json",
                    "init",
                    "--pen",
                    &slug,
                    "--handle",
                    "alice",
                    "--offline",
                ],
                None,
            )
            .await
        }));
    }

    for (i, h) in handles.into_iter().enumerate() {
        let (ok, stdout, stderr) = h.await.expect("child join");
        assert!(
            ok,
            "concurrent child hogman init mpen{i} failed: stdout={stdout} stderr={stderr}"
        );
    }

    let store = ClientStore::open(shared_state_dir.clone()).expect("open merged ClientStore");
    assert_eq!(
        store.list_pens().len(),
        4,
        "all 4 pens created by concurrent OS processes must survive in client_state.json"
    );
    for i in 0..4u8 {
        let slug = format!("mpen{i}");
        let rec = store
            .find_by_slug(&slug)
            .unwrap_or_else(|| panic!("missing pen {slug} after concurrent multi-process init"));
        assert_eq!(rec.head_seq, 1);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
