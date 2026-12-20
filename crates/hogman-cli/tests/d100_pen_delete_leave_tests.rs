//! Integration tests for `D-100`: `hogman pen delete <pen>`, `hogman pen cancel-delete <pen>`,
//! and `hogman leave <pen>`.
//!
//! Exercises both the compiled `hogman` binary and the testable `execute_*_with_io` entrypoints
//! against `common::mock_registry::MockRegistry`.

#![forbid(unsafe_code)]

mod common;

use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use common::mock_registry::MockRegistry;
use hogman_cli::cli::{
    ApprovePromptIo, B2_BACKUP_RETENTION_DISCLOSURE, build_status_report,
    execute_leave_pen_with_io, execute_pen_cancel_delete_with_io, execute_pen_delete_with_io,
};
use hogman_cli::config::{load_config, save_config};
use hogman_cli::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenLifecycleStatus,
};
use hogman_dag::GroupId;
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
    let dir = std::env::temp_dir().join(format!("hogman-d100-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct MockIo {
    inputs: VecDeque<Option<String>>,
    prompts: String,
    output: String,
}

impl MockIo {
    fn new(inputs: impl IntoIterator<Item = Option<String>>) -> Self {
        Self {
            inputs: inputs.into_iter().collect(),
            prompts: String::new(),
            output: String::new(),
        }
    }
}

impl ApprovePromptIo for MockIo {
    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        self.prompts.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.inputs.pop_front().unwrap_or(None))
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }
}

async fn run_hogman(
    state_dir: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = Command::new(hogman_bin());
    cmd.arg("--state-dir")
        .arg(state_dir)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hogman CLI");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let output = child.wait_with_output().await.expect("wait hogman CLI");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn run_hogman_json(state_dir: &Path, args: &[&str], stdin_data: Option<&str>) -> Value {
    let (ok, stdout, stderr) = run_hogman(state_dir, args, stdin_data).await;
    assert!(
        ok,
        "hogman {args:?} failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "hogman {args:?} did not emit valid JSON ({err}):\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    })
}

struct EnrolledPen {
    group_id: GroupId,
    group_id_hex: String,
    recovery_phrase: String,
}

async fn init_pen(owner_dir: &Path, reg_url: &str, slug: &str, handle: &str) -> EnrolledPen {
    let init_json = run_hogman_json(
        owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            slug,
            "--handle",
            handle,
            "--device-name",
            "owner-laptop",
            "--client-only",
            "--no-service",
            "--no-browser-setup",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let group_id_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let group_id = GroupId::from_hex(&group_id_hex).unwrap();
    let recovery_phrase = init_json["recovery_phrase"].as_str().unwrap().to_owned();
    EnrolledPen {
        group_id,
        group_id_hex,
        recovery_phrase,
    }
}

async fn enroll_member(
    owner_dir: &Path,
    member_dir: &Path,
    reg_url: &str,
    slug: &str,
    handle: &str,
    device_name: &str,
) {
    let inv = run_hogman_json(
        owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            slug,
            "--ttl-secs",
            "3600",
        ],
        None,
    )
    .await;
    let token = inv["invite_token_oob"].as_str().unwrap().to_owned();
    let join = run_hogman_json(
        member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            reg_url,
            "--handle",
            handle,
            "--device-name",
            device_name,
            "--no-service",
            "--no-browser-setup",
            "--stdin",
        ],
        Some(&format!("{token}\n")),
    )
    .await;
    let verify_code = join["verify_code"].as_str().unwrap().to_owned();
    run_hogman_json(
        owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            slug,
            &verify_code,
            "--yes",
        ],
        None,
    )
    .await;
    run_hogman_json(
        member_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", slug],
        None,
    )
    .await;
}

fn assert_all_six_pen_slots_wiped(state_dir: &Path, gid: GroupId) {
    let kc = LocalFileKeychain::open(state_dir.join("keys")).unwrap();
    let slots = [
        KeychainSlot::owner_key(gid),
        KeychainSlot::pending_owner_key(gid),
        KeychainSlot::owner_kem_key(gid),
        KeychainSlot::pending_owner_kem_key(gid),
        KeychainSlot::device_hybrid_kem(gid),
        KeychainSlot::pen_gmk(gid),
    ];
    for slot in &slots {
        assert!(
            kc.load_secret(slot).unwrap().is_none(),
            "expected keychain slot {} to be wiped",
            slot.slot_id()
        );
    }
}

fn write_fake_hostd_artifacts(state_dir: &Path, gid: GroupId) -> (PathBuf, PathBuf, PathBuf) {
    let hostd_json = state_dir.join("hostd.json");
    let hostd_key = state_dir.join("hostd.key");
    let acme_dir = state_dir.join("acme");
    std::fs::create_dir_all(&acme_dir).unwrap();
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": gid.to_hex(),
            "pen_slug": "stub"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(&hostd_key, [0x42u8; 32]).unwrap();
    std::fs::write(acme_dir.join("cert.pem"), b"fake-cert").unwrap();
    (hostd_json, hostd_key, acme_dir)
}

#[tokio::test]
async fn d100_pen_delete_cli_guards_and_confirmation_flow() {
    let tmp = make_temp_dir("delete-guards");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // Missing <pen> and -y/--yes must fail via clap.
    let (ok, _, _) = run_hogman(&owner_dir, &["pen", "delete"], None).await;
    assert!(!ok, "hogman pen delete without <pen> must fail");
    let (ok, _, _) = run_hogman(&owner_dir, &["pen", "delete", "alpha", "--yes"], None).await;
    assert!(!ok, "hogman pen delete must NOT accept --yes");
    let (ok, _, _) = run_hogman(&owner_dir, &["pen", "delete", "alpha", "-y"], None).await;
    assert!(!ok, "hogman pen delete must NOT accept -y");

    let pen = init_pen(&owner_dir, &reg_url, "alpha", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "alpha",
        "bob",
        "bob-laptop",
    )
    .await;

    // Set default_pen on owner to verify delete clears it.
    let mut cfg = load_config(&owner_dir, true).unwrap_or_default();
    cfg.default_pen = Some("alpha".to_owned());
    save_config(&owner_dir, &cfg, true).unwrap();

    // Configure paid plan + active subscription to verify 409 active_subscription guard.
    registry.set_pen_plan_tier(pen.group_id, "paid");
    registry.set_pen_active_subscription(pen.group_id, true);

    // Non-owner delete fails cleanly.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &member_dir,
        true,
        false,
        "alpha".to_owned(),
        Some("alpha".to_owned()),
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("non-owner must not delete pen");
    assert!(
        err.to_string().to_ascii_lowercase().contains("owner"),
        "unexpected non-owner error: {err}"
    );

    // Non-TTY without --confirm fails closed.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "alpha".to_owned(),
        None,
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("non-TTY delete without --confirm must fail");
    assert!(
        err.to_string()
            .contains("non-interactive delete requires --confirm <pen-slug>"),
        "unexpected non-TTY error: {err}"
    );

    // Mismatched --confirm fails and leaves pen Active with GMK intact.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "alpha".to_owned(),
        Some("wrong-slug".to_owned()),
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("mismatched --confirm must fail");
    assert!(
        err.to_string().contains("mismatch"),
        "unexpected mismatch error: {err}"
    );

    // Mismatched TTY typed slug cancels cleanly and renders full summary + paid warning + B2 disclosure.
    let mut io = MockIo::new([Some("wrong\n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "alpha".to_owned(),
        None,
        false,
        true,
        &mut io,
    )
    .await
    .expect("mismatched TTY input should cancel cleanly");
    assert!(io.output.contains("Cancelled."));
    assert!(io.prompts.contains("2 members"));
    assert!(io.prompts.contains("2 devices"));
    assert!(io.prompts.contains("0 shares"));
    assert!(
        io.prompts.to_ascii_lowercase().contains("paid")
            && io.prompts.to_ascii_lowercase().contains("stripe"),
        "summary must disclose paid-plan Stripe cancellation requirement:\n{}",
        io.prompts
    );
    assert!(
        io.prompts.contains("28 days") && io.prompts.contains("Backblaze B2"),
        "summary must include 28-day B2 retention disclosure:\n{}",
        io.prompts
    );

    // Paid pen with active subscription returns 409 active_subscription and keeps local state Active.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "alpha".to_owned(),
        Some("alpha".to_owned()),
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("paid pen with active subscription must refuse delete");
    assert!(
        err.to_string().contains("subscription") || err.to_string().contains("409"),
        "unexpected active_subscription error: {err}"
    );
    {
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(rec.status, PenLifecycleStatus::Active));
        let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::pen_gmk(pen.group_id))
                .unwrap()
                .is_some(),
            "GMK must remain intact after refused paid-pen delete"
        );
    }

    // Cancel subscription, then exact slug confirmation succeeds.
    registry.set_pen_active_subscription(pen.group_id, false);
    let mut io = MockIo::new([Some("alpha\n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "alpha".to_owned(),
        None,
        false,
        true,
        &mut io,
    )
    .await
    .expect("exact slug confirmation must succeed");
    assert!(io.output.contains("pending delete"));
    assert!(io.output.contains("hogman pen cancel-delete alpha"));
    assert!(io.output.contains(B2_BACKUP_RETENTION_DISCLOSURE));

    // Owner local state is PendingDelete, GMK wiped, default_pen cleared.
    {
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(
            rec.status,
            PenLifecycleStatus::PendingDelete { .. }
        ));
        let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::pen_gmk(pen.group_id))
                .unwrap()
                .is_none(),
            "owner GMK must be wiped when entering PendingDelete"
        );
        let cfg = load_config(&owner_dir, true).unwrap_or_default();
        assert!(
            cfg.default_pen.is_none(),
            "default_pen must be cleared when deleted"
        );
        let report =
            build_status_report(&owner_dir, &cfg, &owner_dir.join("daemon.sock"), None).unwrap();
        assert_eq!(report.pens[0].status, "pending delete");
        assert!(report.pens[0].delete_seq.is_some());
    }

    // Member sync transitions into PendingDelete and wipes GMK.
    let (sync_ok, sync_out, sync_err) = run_hogman(
        &member_dir,
        &["--allow-insecure-http", "sync", "--pen", "alpha"],
        None,
    )
    .await;
    assert!(sync_ok, "member sync failed:\n{sync_out}\n{sync_err}");
    assert!(
        sync_out.contains("pending deletion") && sync_out.contains("cancel-delete"),
        "member sync output should explain pending deletion:\n{sync_out}"
    );
    {
        let store = ClientStore::open_readonly(member_dir.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(
            rec.status,
            PenLifecycleStatus::PendingDelete { .. }
        ));
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::pen_gmk(pen.group_id))
                .unwrap()
                .is_none(),
            "member GMK must be wiped when syncing PendingDelete"
        );
    }

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_pen_cancel_delete_owner_key_and_recovery_phrase() {
    let tmp = make_temp_dir("cancel-delete");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "bravo", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "bravo",
        "bob",
        "bob-laptop",
    )
    .await;

    // 1. Delete -> cancel with local owner key.
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "bravo".to_owned(),
        Some("bravo".to_owned()),
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();

    let mut io = MockIo::new([]);
    execute_pen_cancel_delete_with_io(
        &owner_dir,
        true,
        true,
        "bravo".to_owned(),
        false,
        None,
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();
    let cancel_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(cancel_json["cancelled_by_recovery"], false);
    assert_eq!(cancel_json["registry_synced"], true);

    // Member re-syncs and unwraps GMK cleanly.
    let member_sync = run_hogman_json(
        &member_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "bravo"],
        None,
    )
    .await;
    assert_eq!(member_sync["pending_delete"], false);
    assert_eq!(member_sync["gmk_unwrap_ok"], true);

    // 2. Delete again -> cancel with 24-word recovery phrase via --phrase-file.
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        "bravo".to_owned(),
        Some("bravo".to_owned()),
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();

    // Non-TTY --recovery without --phrase-file fails closed.
    let mut io = MockIo::new([]);
    let err = execute_pen_cancel_delete_with_io(
        &owner_dir,
        true,
        false,
        "bravo".to_owned(),
        true,
        None,
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("non-TTY --recovery without --phrase-file must fail");
    assert!(err.to_string().contains("--phrase-file"));

    let phrase_file = tmp.join("phrase.txt");
    std::fs::write(&phrase_file, format!("{}\n", pen.recovery_phrase)).unwrap();

    #[cfg(unix)]
    {
        let symlink_path = tmp.join("phrase-link.txt");
        std::os::unix::fs::symlink(&phrase_file, &symlink_path).unwrap();
        let mut io = MockIo::new([]);
        let err = execute_pen_cancel_delete_with_io(
            &owner_dir,
            true,
            false,
            "bravo".to_owned(),
            false,
            Some(symlink_path),
            false,
            false,
            &mut io,
        )
        .await
        .expect_err("symlink phrase file must be refused via O_NOFOLLOW");
        assert!(err.to_string().contains("O_NOFOLLOW"));
    }

    let mut io = MockIo::new([]);
    execute_pen_cancel_delete_with_io(
        &owner_dir,
        true,
        true,
        "bravo".to_owned(),
        false,
        Some(phrase_file),
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();
    let cancel_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(cancel_json["cancelled_by_recovery"], true);
    assert_eq!(cancel_json["registry_synced"], true);

    let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
    assert!(matches!(
        store.get_pen(&pen.group_id).unwrap().status,
        PenLifecycleStatus::Active
    ));

    let member_sync = run_hogman_json(
        &member_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "bravo"],
        None,
    )
    .await;
    assert_eq!(member_sync["pending_delete"], false);
    assert_eq!(member_sync["gmk_unwrap_ok"], true);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_leave_owner_guard_multi_pen_wipe_and_sole_device() {
    let tmp = make_temp_dir("leave-multi");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen_a = init_pen(&owner_dir, &reg_url, "pen-alpha", "alice").await;
    let pen_b = init_pen(&owner_dir, &reg_url, "pen-beta", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "pen-alpha",
        "bob",
        "bob-laptop",
    )
    .await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "pen-beta",
        "bob",
        "bob-laptop",
    )
    .await;

    // Owner cannot leave pen (fails BEFORE prompting).
    let mut io = MockIo::new([]);
    let err = execute_leave_pen_with_io(
        &owner_dir,
        true,
        false,
        false,
        "pen-alpha".to_owned(),
        false,
        false,
        true,
        &mut io,
    )
    .await
    .expect_err("owner must be refused on leave");
    assert_eq!(
        err.to_string(),
        "cannot leave pen 'pen-alpha' because you are the pen owner; use `hogman pen delete pen-alpha` (or rotate ownership first)"
    );
    assert!(
        io.prompts.is_empty(),
        "owner guard must fire before prompting"
    );

    // Non-TTY member leave without --yes fails closed.
    let mut io = MockIo::new([]);
    let err = execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        false,
        "pen-alpha".to_owned(),
        false,
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("non-TTY leave without --yes must fail");
    assert!(
        err.to_string()
            .contains("non-interactive leave requires --yes")
    );

    // Seed synthetic hostd artifacts tied to pen-beta so leaving pen-alpha MUST preserve them.
    let (hostd_json, hostd_key, acme_dir) = write_fake_hostd_artifacts(&member_dir, pen_b.group_id);
    // Also populate pending owner slots on pen-alpha: a staged pending_owner_key MUST block
    // leave as defense-in-depth, and pending_owner_kem_key MUST be wiped once cleared.
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        for slot in [
            KeychainSlot::pending_owner_key(pen_a.group_id),
            KeychainSlot::pending_owner_kem_key(pen_a.group_id),
        ] {
            kc.store_secret(
                &slot,
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                &[0x11; 32],
            )
            .unwrap();
        }
    }
    let mut io = MockIo::new([]);
    let pending_owner_err = execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "pen-alpha".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("pending_owner_key must refuse leave as defense-in-depth");
    assert_eq!(
        pending_owner_err.to_string(),
        "cannot leave pen 'pen-alpha' because you are the pen owner; use `hogman pen delete pen-alpha` (or rotate ownership first)"
    );
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        kc.delete_secret(&KeychainSlot::pending_owner_key(pen_a.group_id))
            .unwrap();
    }
    let mut cfg = load_config(&member_dir, true).unwrap_or_default();
    cfg.default_pen = Some("pen-alpha".to_owned());
    save_config(&member_dir, &cfg, true).unwrap();

    // Member leaves pen-alpha (bob's sole/last device in pen-alpha!).
    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "pen-alpha".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();
    let leave_a: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(leave_a["revoked_on_registry"], true);
    assert!(leave_a["self_revoke_seq"].as_u64().is_some());
    assert_eq!(leave_a["wipe"]["hostd_wiped"], false);
    assert_eq!(leave_a["wipe"]["master_seed_wiped"], false);
    assert_eq!(leave_a["wipe"]["remaining_pens"], 1);

    assert_all_six_pen_slots_wiped(&member_dir, pen_a.group_id);
    assert!(hostd_json.exists(), "pen-beta hostd.json must survive");
    assert!(hostd_key.exists(), "pen-beta hostd.key must survive");
    assert!(acme_dir.exists(), "pen-beta acme/ must survive");
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::device_transport_master_seed())
                .unwrap()
                .is_some(),
            "master seed must survive while pen-beta remains"
        );
        let cfg = load_config(&member_dir, true).unwrap_or_default();
        assert!(cfg.default_pen.is_none());
    }

    // Member leaves pen-beta (0 pens remaining -> hostd + master seed wiped!).
    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "pen-beta".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .unwrap();
    let leave_b: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(leave_b["revoked_on_registry"], true);
    assert_eq!(leave_b["wipe"]["hostd_wiped"], true);
    assert_eq!(leave_b["wipe"]["master_seed_wiped"], true);
    assert_eq!(leave_b["wipe"]["remaining_pens"], 0);

    assert_all_six_pen_slots_wiped(&member_dir, pen_b.group_id);
    assert!(!hostd_json.exists());
    assert!(!hostd_key.exists());
    assert!(!acme_dir.exists());
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        assert!(
            kc.load_secret(&KeychainSlot::device_transport_master_seed())
                .unwrap()
                .is_none(),
            "master seed must be wiped when 0 pens remain"
        );
    }

    // Verify we don't leak any unused binding warning.
    let _ = &pen_a.group_id_hex;
    let _ = &pen_b.group_id_hex;

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_leave_unreachable_registry_still_wipes_and_prints_kick_hint() {
    let tmp = make_temp_dir("leave-offline");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "charlie", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "charlie",
        "bob",
        "bob-laptop",
    )
    .await;

    // Shut down the registry before member leaves.
    registry.shutdown().await;

    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        false,
        "charlie".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .expect("leave with unreachable registry must still wipe locally");

    assert!(
        io.output.contains("hogman kick bob --device bob-laptop"),
        "expected offline kick hint in output:\n{}",
        io.output
    );
    assert_all_six_pen_slots_wiped(&member_dir, pen.group_id);
    {
        let store = ClientStore::open_readonly(member_dir.clone()).unwrap();
        assert!(
            store.get_pen(&pen.group_id).is_none(),
            "left pen record must be removed locally"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
