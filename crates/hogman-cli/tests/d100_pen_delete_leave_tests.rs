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
    ApprovePromptIo, B2_BACKUP_RETENTION_DISCLOSURE, PenDeleteCliOptions, build_status_report,
    execute_leave_pen_with_io, execute_pen_cancel_delete_with_io, execute_pen_delete_with_io,
    owner_cancel_sub_payload,
};
use hogman_cli::config::{load_config, save_config};
use hogman_cli::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenLifecycleStatus,
    StoredDoorSecret, list_door_index, load_door_secret, save_door_secret,
};
use hogman_dag::GroupId;
use hogman_dag::pobox::DoorSecret;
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
    run_hogman_json(
        owner_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", slug],
        None,
    )
    .await;
    common::enroll_direct_for_e2e(
        owner_dir,
        member_dir,
        slug,
        reg_url,
        handle,
        device_name,
        false,
        false,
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: Some("alpha".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: Some("wrong-slug".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        io.prompts.contains("  Paid subscription notice:\n    Continuing cancels your yearly Stripe subscription immediately with no refund for unused time and stops hosted sync/relay right away.\n    If you cancel deletion within 72 hours (`hogman pen cancel-delete alpha`), your pen will stay paused until you start a new subscription.\n    To stop auto-renewal without deleting your pen (keeping it active through your paid year), cancel via Stripe billing instead of running `hogman pen delete`.\n"),
        "summary must contain exact Paid subscription notice:\n{}",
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: Some("alpha".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        false,
        &mut io,
    )
    .await
    .expect_err("paid pen with active subscription must refuse delete");
    assert!(
        err.to_string().contains("subscription") || err.to_string().contains("409"),
        "unexpected active_subscription error: {err}"
    );
    assert!(
        !io.output.contains("Continuing cancels")
            && !io.output.contains("Paid subscription notice:"),
        "non-interactive --confirm without --cancel-subscription must not claim continuing cancels:\n{}",
        io.output
    );
    assert!(
        io.output.contains(
            "  Plan: paid — active Stripe subscriptions block deletion; pass --cancel-subscription to cancel the subscription immediately (no refund) and delete.\n"
        ),
        "non-interactive --confirm without --cancel-subscription must mention --cancel-subscription:\n{}",
        io.output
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
        PenDeleteCliOptions {
            pen: "alpha".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        PenDeleteCliOptions {
            pen: "bravo".to_owned(),
            confirm: Some("bravo".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
        PenDeleteCliOptions {
            pen: "bravo".to_owned(),
            confirm: Some("bravo".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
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
    // Seed PO Box state + ephemeral door slots for both pens; leaving pen-alpha MUST wipe
    // pen-alpha's PO Box directory and door slot while preserving pen-beta's door slot.
    let pobox_a_dir = member_dir.join("pobox").join(&pen_a.group_id_hex);
    std::fs::create_dir_all(pobox_a_dir.join("sealed_secrets")).unwrap();
    std::fs::create_dir_all(pobox_a_dir.join("agent_results")).unwrap();
    std::fs::write(pobox_a_dir.join("inbox.json"), b"{}").unwrap();
    std::fs::write(pobox_a_dir.join("replay.json"), b"{}").unwrap();
    let sender_hex = "ab".repeat(32);
    let msg_hex = "cd".repeat(16);
    std::fs::write(
        pobox_a_dir
            .join("sealed_secrets")
            .join(format!("{sender_hex}_{msg_hex}.cbor")),
        b"sealed",
    )
    .unwrap();
    std::fs::write(
        pobox_a_dir
            .join("agent_results")
            .join(format!("{sender_hex}_{msg_hex}.bin")),
        b"agent",
    )
    .unwrap();
    let door_a_id = [0xA1u8; 16];
    let door_b_id = [0xB2u8; 16];
    {
        let st = ClientStore::open(member_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        save_door_secret(
            &st,
            &kc,
            &StoredDoorSecret {
                door_id: door_a_id,
                group_id: pen_a.group_id,
                door_dk: vec![0xaa; 32],
                door_secret: DoorSecret::from_bytes([0x11; 16]),
                expires_at_unix: 9_999_999_999,
                door_open_payload_cbor: vec![1, 2],
            },
        )
        .unwrap();
        save_door_secret(
            &st,
            &kc,
            &StoredDoorSecret {
                door_id: door_b_id,
                group_id: pen_b.group_id,
                door_dk: vec![0xbb; 32],
                door_secret: DoorSecret::from_bytes([0x22; 16]),
                expires_at_unix: 9_999_999_999,
                door_open_payload_cbor: vec![3, 4],
            },
        )
        .unwrap();
    }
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
    assert!(
        !pobox_a_dir.exists(),
        "pen-alpha PO Box directory must be wiped"
    );
    {
        let st = ClientStore::open_readonly(member_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        assert!(
            load_door_secret(&kc, &door_a_id).unwrap().is_none(),
            "pen-alpha door secret must be wiped"
        );
        assert!(
            load_door_secret(&kc, &door_b_id).unwrap().is_some(),
            "pen-beta door secret must survive"
        );
        let idx = list_door_index(&st).unwrap();
        assert_eq!(idx.len(), 1);
        assert_eq!(idx[0].door_id_hex, hex::encode(door_b_id));
    }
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
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        assert!(
            load_door_secret(&kc, &door_b_id).unwrap().is_none(),
            "pen-beta door secret must be wiped when leaving pen-beta"
        );
        assert!(
            !member_dir.join("pobox_doors.json").exists(),
            "pobox_doors.json must be removed once empty"
        );
    }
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

#[tokio::test]
async fn d100_wipe_hostd_rejects_traversal_root_curdir_protected_and_symlinks() {
    let tmp = make_temp_dir("wipe-traversal");
    let owner_dir = tmp.join("owner");
    let outside_dir = tmp.join("outside");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let victim_key = outside_dir.join("victim.key");
    std::fs::write(&victim_key, b"DO-NOT-DELETE").unwrap();
    let victim_acme_dir = outside_dir.join("victim-acme");
    std::fs::create_dir_all(&victim_acme_dir).unwrap();
    let victim_acme_file = victim_acme_dir.join("keep.pem");
    std::fs::write(&victim_acme_file, b"DO-NOT-DELETE").unwrap();

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let pen = init_pen(&owner_dir, &reg_url, "traversal", "alice").await;
    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let rec = store.get_pen(&pen.group_id).unwrap().clone();

    // Case 1: parent traversal (`..`), protected dirs (`keys`), curdir (`.`), root (`/`).
    let cases = [
        ("../outside/victim.key", "../outside/victim-acme"),
        ("keys", "logs"),
        (".", "/"),
        ("client_state.json", "pens"),
        (
            victim_key.to_str().unwrap(),
            victim_acme_dir.to_str().unwrap(),
        ),
    ];

    for (key_path, acme_path) in cases {
        let hostd_json = owner_dir.join("hostd.json");
        std::fs::write(
            &hostd_json,
            serde_json::json!({
                "group_id": pen.group_id_hex,
                "pen_slug": "traversal",
                "host_secret_key_file": key_path,
                "acme_storage_dir": acme_path,
            })
            .to_string(),
        )
        .unwrap();

        let _report = hogman_cli::ops::wipe_pen_local_state(&mut store, &kc, &rec, false, true)
            .expect("wipe must skip unsafe hostd paths without panicking");

        assert!(victim_key.exists(), "victim key deleted for {key_path}");
        assert!(
            victim_acme_file.exists(),
            "victim acme deleted for {acme_path}"
        );
        assert!(
            owner_dir.join("keys").exists(),
            "keys dir deleted for {key_path}"
        );
        assert!(
            owner_dir.join("logs").exists(),
            "logs dir deleted for {acme_path}"
        );

        // Re-seed pen record for next iteration.
        store.upsert_pen(rec.clone()).unwrap();
    }

    // Case 2: symlink intermediate directory escaping state_dir.
    #[cfg(unix)]
    {
        let link_dir = owner_dir.join("symlink-acme");
        let _ = std::fs::remove_file(&link_dir);
        std::os::unix::fs::symlink(&victim_acme_dir, &link_dir).unwrap();
        let hostd_json = owner_dir.join("hostd.json");
        std::fs::write(
            &hostd_json,
            serde_json::json!({
                "group_id": pen.group_id_hex,
                "pen_slug": "traversal",
                "host_secret_key_file": "symlink-acme/keep.pem",
                "acme_storage_dir": "symlink-acme",
            })
            .to_string(),
        )
        .unwrap();
        let _report = hogman_cli::ops::wipe_pen_local_state(&mut store, &kc, &rec, false, true)
            .expect("wipe must refuse symlinked hostd paths");
        assert!(
            victim_acme_file.exists(),
            "symlinked acme target must survive"
        );
        let _ = std::fs::remove_file(&link_dir);
    }

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_oob_cancel_delete_does_not_wedge_local_sync() {
    let tmp = make_temp_dir("oob-cancel");
    let owner_a = tmp.join("owner-a");
    let owner_b = tmp.join("owner-b");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_a, &reg_url, "delta", "alice").await;

    // Delete on owner-a -> PendingDelete.
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_a,
        true,
        false,
        PenDeleteCliOptions {
            pen: "delta".to_owned(),
            confirm: Some("delta".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        false,
        &mut io,
    )
    .await
    .unwrap();

    let head_seq_before = {
        let store = ClientStore::open_readonly(owner_a.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(
            rec.status,
            PenLifecycleStatus::PendingDelete { .. }
        ));
        rec.head_seq
    };

    // Clone minimal pinned state to owner-b (without sk_owner) and cancel out-of-band via recovery phrase.
    std::fs::create_dir_all(owner_b.join("logs")).unwrap();
    std::fs::copy(
        owner_a.join("client_state.json"),
        owner_b.join("client_state.json"),
    )
    .unwrap();
    std::fs::copy(
        owner_a
            .join("logs")
            .join(format!("{}.json", pen.group_id_hex)),
        owner_b
            .join("logs")
            .join(format!("{}.json", pen.group_id_hex)),
    )
    .unwrap();
    let phrase_file = tmp.join("delta-phrase.txt");
    std::fs::write(&phrase_file, format!("{}\n", pen.recovery_phrase)).unwrap();

    let mut io = MockIo::new([]);
    execute_pen_cancel_delete_with_io(
        &owner_b,
        true,
        true,
        "delta".to_owned(),
        false,
        Some(phrase_file),
        false,
        false,
        &mut io,
    )
    .await
    .expect("out-of-band recovery cancel-delete should succeed");

    // Calling cancel-delete on owner-a must fail cleanly WITHOUT advancing head_seq ahead of PendingDelete.
    let mut io = MockIo::new([]);
    let err = execute_pen_cancel_delete_with_io(
        &owner_a,
        true,
        false,
        "delta".to_owned(),
        false,
        None,
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("stale cancel-delete after OOB cancel must bail");
    assert!(
        err.to_string().contains("hogman sync"),
        "expected sync guidance in error: {err}"
    );
    {
        let store = ClientStore::open_readonly(owner_a.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(
            rec.status,
            PenLifecycleStatus::PendingDelete { .. }
        ));
        assert_eq!(
            rec.head_seq, head_seq_before,
            "failed cancel-delete precheck must NOT advance client_state.json head_seq"
        );
    }

    // `hogman sync` on owner-a must transition cleanly back to Active and restore GMK.
    let sync_json = run_hogman_json(
        &owner_a,
        &["--allow-insecure-http", "--json", "sync", "--pen", "delta"],
        None,
    )
    .await;
    assert_eq!(sync_json["pending_delete"], false);
    assert_eq!(sync_json["gmk_unwrap_ok"], true);
    {
        let store = ClientStore::open_readonly(owner_a.clone()).unwrap();
        let rec = store.get_pen(&pen.group_id).unwrap();
        assert!(matches!(rec.status, PenLifecycleStatus::Active));
    }

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_pen_delete_json_tty_cancel_and_cancel_flag_conflict() {
    let tmp = make_temp_dir("delete-json-eof");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "echo", "alice").await;
    registry.set_pen_plan_tier(pen.group_id, "work");
    registry.set_pen_active_subscription(pen.group_id, true);

    // Work tier displays Stripe cancellation note.
    let mut io = MockIo::new([None]); // EOF
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "echo".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        true,
        &mut io,
    )
    .await
    .expect("EOF on TTY delete prompt should cancel cleanly");
    assert!(io.output.contains("Cancelled."));
    assert!(
        io.prompts.to_ascii_lowercase().contains("stripe"),
        "work plan must show Stripe cancellation note:\n{}",
        io.prompts
    );

    // Trailing space must NOT confirm deletion.
    let mut io = MockIo::new([Some("echo \n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "echo".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        true,
        &mut io,
    )
    .await
    .expect("trailing space on TTY delete prompt should cancel cleanly");
    assert!(io.output.contains("Cancelled."));

    // `--json` with 409 active_subscription fails cleanly with empty stdout.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "echo".to_owned(),
            confirm: Some("echo".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        false,
        &mut io,
    )
    .await
    .expect_err("409 active_subscription must fail in --json mode");
    assert!(err.to_string().contains("subscription"));
    assert!(io.output.is_empty());

    // `--json` success emits valid structured JSON payload.
    registry.set_pen_active_subscription(pen.group_id, false);
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "echo".to_owned(),
            confirm: Some("echo".to_owned()),
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        false,
        &mut io,
    )
    .await
    .expect("pen delete --json should succeed");
    let del_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(del_json["pen_slug"], "echo");
    assert_eq!(del_json["registry_synced"], true);
    assert_eq!(del_json["freeze_window_hours"], 72);
    assert_eq!(del_json["cancel_command"], "hogman pen cancel-delete echo");

    // Re-running delete on already PendingDelete pen bails BEFORE prompting.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "echo".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: None,
        },
        true,
        &mut io,
    )
    .await
    .expect_err("deleting already pending-delete pen must bail early");
    assert!(err.to_string().contains("already pending deletion"));
    assert!(io.prompts.is_empty(), "must bail before prompting");

    // `--recovery` + `--phrase-file` together must be rejected.
    let phrase_file = tmp.join("echo-phrase.txt");
    std::fs::write(&phrase_file, format!("{}\n", pen.recovery_phrase)).unwrap();
    let mut io = MockIo::new([]);
    let err = execute_pen_cancel_delete_with_io(
        &owner_dir,
        true,
        false,
        "echo".to_owned(),
        true,
        Some(phrase_file),
        false,
        false,
        &mut io,
    )
    .await
    .expect_err("--recovery + --phrase-file must be rejected");
    assert!(
        err.to_string()
            .contains("pass either --recovery or --phrase-file, not both")
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_leave_allows_retired_owner_key_and_warns_on_unsigned_403() {
    let tmp = make_temp_dir("leave-retired-403");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "foxtrot", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "foxtrot",
        "bob",
        "bob-laptop",
    )
    .await;

    // Seed a retired (non-matching) sk_owner in member's keychain to simulate post-RotateOwner.
    {
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        let retired_sk = hogman_dag::Ed25519SecretKey::generate().unwrap();
        kc.store_secret(
            &KeychainSlot::owner_key(pen.group_id),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            retired_sk.as_bytes(),
        )
        .unwrap();
    }

    // Leave interactively must prompt and succeed cleanly (not rejected post-prompt).
    let mut io = MockIo::new([Some("y\n".to_owned())]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "foxtrot".to_owned(),
        false,
        false,
        true,
        &mut io,
    )
    .await
    .expect("retired sk_owner must be allowed to leave");
    assert!(io.prompts.contains("Leave pen 'foxtrot'"));
    let out_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(out_json["revoked_on_registry"], true);
    assert_all_six_pen_slots_wiped(&member_dir, pen.group_id);

    // Unsigned HTTP 403 server: leave must still print offline_kick_hint and not claim confirmed revoke.
    let member2_dir = tmp.join("member2");
    enroll_member(
        &owner_dir,
        &member2_dir,
        &reg_url,
        "foxtrot",
        "carol",
        "carol-laptop",
    )
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    {
        let mut store = ClientStore::open(member2_dir.clone()).unwrap();
        let fake_url = url::Url::parse(&format!("http://{addr}")).unwrap();
        store
            .mutate_pen_atomic(&pen.group_id, |r| {
                r.registry_url = fake_url;
                Ok(())
            })
            .unwrap();
    }

    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member2_dir,
        true,
        false,
        true,
        "foxtrot".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .expect("leave on unsigned HTTP 403 must still wipe locally");
    let leave_403: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(leave_403["already_revoked_or_pending_delete"], false);
    let hint = leave_403["offline_kick_hint"]
        .as_str()
        .expect("unsigned HTTP 403 MUST include offline_kick_hint");
    assert!(
        hint.contains("403") && hint.contains("hogman kick carol --device carol-laptop"),
        "unexpected 403 kick hint: {hint}"
    );
    assert_all_six_pen_slots_wiped(&member2_dir, pen.group_id);

    server.abort();
    let _ = server.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_wipe_hostd_rejects_case_insensitive_protected_store_entries() {
    let tmp = make_temp_dir("wipe-ci-protected");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let pen = init_pen(&owner_dir, &reg_url, "ciprot", "alice").await;
    let mut store = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let rec = store.get_pen(&pen.group_id).unwrap().clone();

    let sentinel = owner_dir.join("keys").join("keep-sentinel.bin");
    std::fs::write(&sentinel, b"DO-NOT-WIPE").unwrap();
    let client_state_path = owner_dir.join("client_state.json");
    assert!(client_state_path.exists());

    // Mixed/upper case aliases for protected store entries must be refused unconditionally.
    let hostd_json = owner_dir.join("hostd.json");
    std::fs::write(
        &hostd_json,
        serde_json::json!({
            "group_id": pen.group_id_hex,
            "pen_slug": "ciprot",
            "host_secret_key_file": "Client_State.json",
            "acme_storage_dir": "KEYS",
        })
        .to_string(),
    )
    .unwrap();

    let report = hogman_cli::ops::wipe_pen_local_state(&mut store, &kc, &rec, false, true)
        .expect("wipe must refuse case-insensitive protected entries without failing");
    assert!(report.hostd_wiped);
    assert!(!hostd_json.exists(), "matching hostd.json should be wiped");
    assert!(
        owner_dir.join("keys").exists() && sentinel.exists(),
        "keys/ and its contents must survive KEYS alias"
    );
    assert!(
        client_state_path.exists(),
        "client_state.json must survive Client_State.json alias"
    );
    let _: Value =
        serde_json::from_slice(&std::fs::read(&client_state_path).unwrap()).expect("valid json");

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[tokio::test]
async fn d100_leave_under_symlinked_parent_wipes_canonicalized_hostd_key() {
    let tmp = make_temp_dir("wipe-symlink-parent");
    let real_parent = tmp.join("real-parent");
    let link_parent = tmp.join("link-parent");
    std::fs::create_dir_all(&real_parent).unwrap();
    std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();

    let owner_dir = tmp.join("owner");
    let member_dir = link_parent.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let _pen = init_pen(&owner_dir, &reg_url, "sympar", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "sympar",
        "bob",
        "bob-host",
    )
    .await;

    let hostd_json = member_dir.join("hostd.json");
    let hostd_key = member_dir.join("hostd.key");
    {
        let mut store = ClientStore::open(member_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
        let out = hogman_cli::ops::init_hostd_config(
            &mut store,
            &kc,
            hogman_cli::ops::InitHostdConfigRequest {
                pen: "sympar".to_owned(),
                out_path: hostd_json.clone(),
                key_out_path: hostd_key.clone(),
                acme_ns1: None,
                acme_dir: None,
                acme_storage_dir: None,
                acme_contact: None,
                bind_addrs: Vec::new(),
                allow_insecure_http: true,
                force: true,
            },
        )
        .expect("init_hostd_config under symlinked parent should succeed");
        let parsed: Value = serde_json::from_slice(&std::fs::read(&hostd_json).unwrap()).unwrap();
        let recorded_key = parsed["host_secret_key_file"].as_str().unwrap();
        let real_key = std::fs::canonicalize(&hostd_key).unwrap();
        assert_eq!(PathBuf::from(recorded_key), real_key);
        assert!(out.key_path.exists());
    }

    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "sympar".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .expect("leave under symlinked parent should wipe hostd.json and canonicalized hostd.key");

    let leave_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(leave_json["wipe"]["hostd_wiped"], true);
    assert!(!hostd_json.exists(), "hostd.json must be wiped");
    assert!(
        !hostd_key.exists() && !real_parent.join("member").join("hostd.key").exists(),
        "canonicalized hostd.key must be wiped when leaving through symlinked parent"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_wipe_skips_acme_subdir_inside_other_pens_protected_acme_dir() {
    let tmp = make_temp_dir("wipe-child-protected");
    let owner_a = tmp.join("owner-a");
    let owner_b = tmp.join("owner-b");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen_a = init_pen(&owner_a, &reg_url, "child-a", "alice").await;
    let pen_b = init_pen(&owner_b, &reg_url, "child-b", "carol").await;
    enroll_member(
        &owner_a,
        &member_dir,
        &reg_url,
        "child-a",
        "bob",
        "bob-laptop",
    )
    .await;
    enroll_member(
        &owner_b,
        &member_dir,
        &reg_url,
        "child-b",
        "bob",
        "bob-laptop",
    )
    .await;

    let acme_root = member_dir.join("acme");
    let acme_sub = acme_root.join("sub");
    std::fs::create_dir_all(&acme_sub).unwrap();
    let keep_cert = acme_sub.join("keep.pem");
    std::fs::write(&keep_cert, b"PROTECTED-BY-PEN-B").unwrap();

    let hostd_b = member_dir.join("hostd-b.json");
    std::fs::write(
        &hostd_b,
        serde_json::json!({
            "group_id": pen_b.group_id_hex,
            "pen_slug": "child-b",
            "host_secret_key_file": "hostd-b.key",
            "acme_storage_dir": "acme",
        })
        .to_string(),
    )
    .unwrap();
    {
        let mut store = ClientStore::open(member_dir.clone()).unwrap();
        store
            .mutate_pen_atomic(&pen_b.group_id, |r| {
                r.hostd_config_path = Some(hostd_b.clone());
                Ok(())
            })
            .unwrap();
    }

    let hostd_a = member_dir.join("hostd.json");
    std::fs::write(
        &hostd_a,
        serde_json::json!({
            "group_id": pen_a.group_id_hex,
            "pen_slug": "child-a",
            "host_secret_key_file": "hostd-a.key",
            "acme_storage_dir": "acme/sub",
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(member_dir.join("hostd-a.key"), b"key-a").unwrap();

    let mut io = MockIo::new([]);
    execute_leave_pen_with_io(
        &member_dir,
        true,
        false,
        true,
        "child-a".to_owned(),
        true,
        false,
        false,
        &mut io,
    )
    .await
    .expect("leave child-a must succeed while skipping protected acme/sub");

    assert!(!hostd_a.exists(), "leaving pen hostd.json should be wiped");
    assert!(
        !member_dir.join("hostd-a.key").exists(),
        "leaving pen key should be wiped"
    );
    assert!(
        keep_cert.exists(),
        "acme/sub/keep.pem inside remaining pen's protected acme/ dir must survive"
    );
    assert!(hostd_b.exists(), "remaining pen hostd-b.json must survive");

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

fn assert_no_pending_ops_for_pen(state_dir: &Path, gid: GroupId) {
    let pending_dir = state_dir.join("pending");
    let prefix = format!("{}-seq", gid.to_hex());
    if let Ok(entries) = std::fs::read_dir(&pending_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            assert!(
                !name_str.starts_with(&prefix),
                "unexpected pending op left on disk after wipe: {name_str}"
            );
        }
    }
}

#[tokio::test]
async fn d100_inflight_sync_after_wipe_fails_closed_without_resurrecting_state() {
    let tmp = make_temp_dir("wipe-race-sync");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "race-sync", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "race-sync",
        "bob",
        "bob-laptop",
    )
    .await;

    let mut store_sync = ClientStore::open(member_dir.clone()).unwrap();
    let mut store_wipe = ClientStore::open(member_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
    let rec = store_wipe.get_pen(&pen.group_id).unwrap().clone();

    let prepared =
        hogman_cli::ops::prepare_pen_sync(&store_sync, &kc, "race-sync", None, true).unwrap();
    let fetched = hogman_cli::ops::fetch_pen_sync_network_with_owner_fallback(&prepared, || None)
        .await
        .unwrap();

    // Concurrent wipe runs after fetch returns and before apply acquires `.state.lock`.
    let report = hogman_cli::ops::wipe_pen_local_state(&mut store_wipe, &kc, &rec, false, true)
        .expect("wipe should succeed");
    assert_eq!(report.remaining_pens, 0);
    assert!(report.master_seed_wiped);

    let err = hogman_cli::ops::apply_pen_sync_result(
        &mut store_sync,
        &kc,
        &prepared,
        fetched,
        false,
        false,
    )
    .expect_err("apply_pen_sync_result must fail closed after wipe");
    assert!(
        err.to_string().contains("not found"),
        "unexpected error: {err}"
    );

    assert_all_six_pen_slots_wiped(&member_dir, pen.group_id);
    assert!(
        kc.load_secret(&KeychainSlot::device_transport_master_seed())
            .unwrap()
            .is_none(),
        "device transport master seed must NOT be regenerated after wipe"
    );
    assert!(
        !member_dir
            .join("logs")
            .join(format!("{}.json", pen.group_id_hex))
            .exists(),
        "logs/<gid>.json must NOT be written back after wipe"
    );
    assert!(
        !member_dir.join("hostd.json").exists(),
        "hostd.json must NOT be written back after wipe"
    );
    assert!(
        !member_dir.join("hostd.key").exists(),
        "hostd.key must NOT be written back after wipe"
    );
    assert!(
        ClientStore::open_readonly(member_dir.clone())
            .unwrap()
            .get_pen(&pen.group_id)
            .is_none(),
        "pen must remain absent from client_state.json"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_inflight_server_first_sync_after_wipe_does_not_auto_init_or_promote_owner_keys() {
    let tmp = make_temp_dir("wipe-race-server-sync");
    let owner_dir = tmp.join("owner");
    let server_dir = tmp.join("server");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "race-srv", "alice").await;
    common::enroll_direct_for_e2e(
        &owner_dir,
        &server_dir,
        "race-srv",
        &reg_url,
        "bob",
        "bob-server",
        true,
        false,
    )
    .await;
    {
        let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
        srv_store
            .mutate_pen_atomic(&pen.group_id, |r| {
                r.is_host = true;
                Ok(())
            })
            .unwrap();
    }

    // Stage real owner_key + owner_kem_key in server_dir's pending slots so a buggy
    // reconcile_staged_pending_owner_keys call would promote them.
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let server_kc = LocalFileKeychain::open(server_dir.join("keys")).unwrap();
    let owner_sk = hogman_cli::ops::load_owner_secret_key_opt(&owner_kc, pen.group_id)
        .unwrap()
        .expect("owner_sk present");
    hogman_cli::ops::store_pending_owner_secret_key(&server_kc, pen.group_id, 1, &owner_sk)
        .unwrap();
    if let Some(owner_kem) =
        hogman_cli::ops::load_owner_kem_keypair_opt(&owner_kc, pen.group_id).unwrap()
    {
        hogman_cli::ops::store_pending_owner_kem_keypair(&server_kc, pen.group_id, 1, &owner_kem)
            .unwrap();
    }

    let mut store_sync = ClientStore::open(server_dir.clone()).unwrap();
    let mut store_wipe = ClientStore::open(server_dir.clone()).unwrap();
    let rec = store_wipe.get_pen(&pen.group_id).unwrap().clone();
    assert!(rec.is_host, "server joiner should have is_host=true");
    assert_eq!(rec.head_seq, 0, "server joiner should not have synced yet");

    let prepared =
        hogman_cli::ops::prepare_pen_sync(&store_sync, &server_kc, "race-srv", None, true).unwrap();
    let fetched = hogman_cli::ops::fetch_pen_sync_network_with_owner_fallback(&prepared, || None)
        .await
        .unwrap();

    let report =
        hogman_cli::ops::wipe_pen_local_state(&mut store_wipe, &server_kc, &rec, false, true)
            .expect("wipe should succeed");
    assert_eq!(report.remaining_pens, 0);

    let err = hogman_cli::ops::apply_pen_sync_result(
        &mut store_sync,
        &server_kc,
        &prepared,
        fetched,
        false,
        false,
    )
    .expect_err("server first sync must fail closed after wipe");
    assert!(
        err.to_string().contains("not found"),
        "unexpected error: {err}"
    );

    assert_all_six_pen_slots_wiped(&server_dir, pen.group_id);
    assert!(
        server_kc
            .load_secret(&KeychainSlot::device_transport_master_seed())
            .unwrap()
            .is_none(),
        "master seed must NOT be regenerated after wipe"
    );
    assert!(
        !server_dir.join("hostd.json").exists(),
        "hostd.json must NOT exist"
    );
    assert!(
        !server_dir.join("hostd.key").exists(),
        "hostd.key must NOT exist"
    );
    assert!(
        !server_dir
            .join("logs")
            .join(format!("{}.json", pen.group_id_hex))
            .exists(),
        "logs/<gid>.json must NOT exist"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_init_hostd_config_on_stale_store_after_wipe_fails_closed() {
    let tmp = make_temp_dir("wipe-race-hostd-init");
    let owner_dir = tmp.join("owner");
    let member_dir = tmp.join("member");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "race-hostd", "alice").await;
    enroll_member(
        &owner_dir,
        &member_dir,
        &reg_url,
        "race-hostd",
        "bob",
        "bob-host",
    )
    .await;

    let mut store_stale = ClientStore::open(member_dir.clone()).unwrap();
    let mut store_wipe = ClientStore::open(member_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(member_dir.join("keys")).unwrap();
    let rec = store_wipe.get_pen(&pen.group_id).unwrap().clone();

    let report = hogman_cli::ops::wipe_pen_local_state(&mut store_wipe, &kc, &rec, false, true)
        .expect("wipe should succeed");
    assert_eq!(report.remaining_pens, 0);
    assert!(report.master_seed_wiped);

    let hostd_json = member_dir.join("hostd.json");
    let hostd_key = member_dir.join("hostd.key");
    let err = hogman_cli::ops::init_hostd_config(
        &mut store_stale,
        &kc,
        hogman_cli::ops::InitHostdConfigRequest {
            pen: "race-hostd".to_owned(),
            out_path: hostd_json.clone(),
            key_out_path: hostd_key.clone(),
            acme_ns1: None,
            acme_dir: None,
            acme_storage_dir: None,
            acme_contact: None,
            bind_addrs: Vec::new(),
            allow_insecure_http: true,
            force: true,
        },
    )
    .expect_err("init_hostd_config must fail closed after wipe");
    assert!(
        err.to_string().contains("not found"),
        "unexpected error: {err}"
    );
    assert!(!hostd_json.exists(), "hostd.json must NOT be written");
    assert!(!hostd_key.exists(), "hostd.key must NOT be written");
    assert!(
        kc.load_secret(&KeychainSlot::device_transport_master_seed())
            .unwrap()
            .is_none(),
        "device transport master seed must NOT be regenerated by init_hostd_config"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_persist_pending_op_if_pen_active_after_wipe_fails_closed() {
    let tmp = make_temp_dir("wipe-race-pending-op");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "race-pending", "alice").await;
    let mut store_stale = ClientStore::open(owner_dir.clone()).unwrap();
    let mut store_wipe = ClientStore::open(owner_dir.clone()).unwrap();
    let kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let rec = store_wipe.get_pen(&pen.group_id).unwrap().clone();

    let state = store_stale
        .load_pen_authority_log(&pen.group_id)
        .unwrap()
        .expect("authority log present");
    let entry = state.entry(1).expect("genesis entry present").clone();

    hogman_cli::ops::wipe_pen_local_state(&mut store_wipe, &kc, &rec, false, true)
        .expect("wipe should succeed");

    let err = store_stale
        .persist_pending_op_if_pen_active(&entry)
        .expect_err("persist_pending_op_if_pen_active must fail closed after wipe");
    assert!(
        err.to_string().contains("not found"),
        "unexpected error: {err}"
    );
    assert_no_pending_ops_for_pen(&owner_dir, pen.group_id);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn d100_self_revoke_surfaces_gmk_rotation_notice_for_owner_and_clears_after_kick() {
    let tmp = make_temp_dir("s-gmk-notice");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let carol_dir = tmp.join("carol");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let pen = init_pen(&owner_dir, &reg_url, "sgmk-pen", "alice").await;
    enroll_member(&owner_dir, &bob_dir, &reg_url, "sgmk-pen", "bob", "bob-dev").await;
    enroll_member(
        &owner_dir,
        &carol_dir,
        &reg_url,
        "sgmk-pen",
        "carol",
        "carol-dev",
    )
    .await;

    // Bob leaves via `hogman leave` (SelfRevokeDevice does not rotate GMK).
    let bob_leave = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "leave", "sgmk-pen", "-y"],
        None,
    )
    .await;
    assert_eq!(bob_leave["revoked_on_registry"], true);

    // Owner sync (JSON + plain) and status (JSON + plain) MUST surface the GMK notice.
    let owner_sync_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "sgmk-pen",
        ],
        None,
    )
    .await;
    assert_eq!(owner_sync_json["self_revokes_since_gmk_rotation"], 1);

    let (ok_sync, sync_stdout, sync_stderr) = run_hogman(
        &owner_dir,
        &["--allow-insecure-http", "sync", "--pen", "sgmk-pen"],
        None,
    )
    .await;
    assert!(ok_sync, "owner sync failed: {sync_stderr}");
    assert!(
        sync_stdout.contains("self-revocation since the last GMK rotation"),
        "expected GMK rotation notice in owner sync output, got:\n{sync_stdout}"
    );

    let owner_status_json =
        run_hogman_json(&owner_dir, &["--json", "status", "--pen", "sgmk-pen"], None).await;
    assert_eq!(
        owner_status_json["pens"][0]["self_revokes_since_gmk_rotation"],
        1
    );

    let (ok_status, status_stdout, status_stderr) =
        run_hogman(&owner_dir, &["status", "--pen", "sgmk-pen"], None).await;
    assert!(ok_status, "owner status failed: {status_stderr}");
    assert!(
        status_stdout.contains("self-revocation since the last GMK rotation"),
        "expected GMK rotation notice in owner status output, got:\n{status_stdout}"
    );

    // Non-owner member (Carol) MUST NOT see the owner-only GMK notice.
    let carol_sync_json = run_hogman_json(
        &carol_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "sgmk-pen",
        ],
        None,
    )
    .await;
    assert!(
        carol_sync_json
            .get("self_revokes_since_gmk_rotation")
            .is_none(),
        "non-owner sync must not emit owner-only self_revokes_since_gmk_rotation: {carol_sync_json}"
    );
    let carol_status_json =
        run_hogman_json(&carol_dir, &["--json", "status", "--pen", "sgmk-pen"], None).await;
    assert!(
        carol_status_json["pens"][0]
            .get("self_revokes_since_gmk_rotation")
            .is_none(),
        "non-owner status must not emit owner-only self_revokes_since_gmk_rotation: {carol_status_json}"
    );

    // Owner kicks Carol (RevokeDevice rotates GMK) -> counter drops back to 0.
    let carol_store = ClientStore::open_readonly(carol_dir.clone()).unwrap();
    let carol_pk = carol_store.get_pen(&pen.group_id).unwrap().device_pubkey;
    run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "sgmk-pen",
            "--device",
            &carol_pk.to_hex(),
            "--confirm",
        ],
        None,
    )
    .await;
    let mut owner_store_mut = ClientStore::open(owner_dir.clone()).unwrap();
    let post_kick_state = owner_store_mut
        .load_pen_authority_log(&pen.group_id)
        .unwrap()
        .expect("authority log present");
    assert_eq!(
        hogman_cli::ops::count_self_revokes_since_last_gmk_rotation(&post_kick_state),
        0,
        "GMK-rotating kick must reset self-revoke counter to 0"
    );

    let owner_status_after =
        run_hogman_json(&owner_dir, &["--json", "status", "--pen", "sgmk-pen"], None).await;
    assert!(
        owner_status_after["pens"][0]
            .get("self_revokes_since_gmk_rotation")
            .is_none(),
        "owner status must omit self_revokes_since_gmk_rotation after GMK rotation: {owner_status_after}"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn i141_cli_cancel_subscription_flag_prompt_and_fail_closed_guards() {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use hogman_dag::{Ed25519PublicKey, Ed25519Signature};
    use tokio::net::TcpListener;
    use url::Url;

    #[derive(Clone)]
    struct MockSignupState {
        registry: Arc<MockRegistry>,
        expected_gid: GroupId,
        expected_pk: Ed25519PublicKey,
        mode: Arc<Mutex<u16>>,
        calls: Arc<Mutex<Vec<Value>>>,
    }

    async fn handle_cancel(
        State(st): State<MockSignupState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        st.calls.lock().unwrap().push(body.clone());
        let mode = *st.mode.lock().unwrap();
        if mode == 302 {
            return (
                StatusCode::FOUND,
                Json(serde_json::json!({ "error": "redirect" })),
            );
        }
        if mode == 403 {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "owner authentication failed" })),
            );
        }
        if mode == 502 {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": "stripe unavailable" })),
            );
        }
        let gid = body["group_id"].as_str().unwrap();
        let owner_epoch = body["owner_epoch"].as_u64().unwrap();
        let ts_unix = body["ts_unix"].as_i64().unwrap();
        let nonce = body["nonce"].as_str().unwrap();
        let sig_hex = body["signature_hex"].as_str().unwrap();
        assert_eq!(gid, st.expected_gid.to_hex());
        assert_eq!(owner_epoch, 1);
        assert_eq!(nonce.len(), 32);
        assert!(
            nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        let sig_bytes: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
        let payload = owner_cancel_sub_payload(gid, owner_epoch, ts_unix, nonce);
        st.expected_pk
            .verify_strict(payload.as_bytes(), &Ed25519Signature::from_bytes(sig_bytes))
            .expect("cancel request signature must verify against pk_owner");
        st.registry
            .set_pen_active_subscription(st.expected_gid, false);
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "group_id": gid,
                "subscription_id": "sub_cli_test_001",
                "tier": "paused",
            })),
        )
    }

    let tmp = make_temp_dir("i141-cancel");
    let owner_dir = tmp.join("owner");
    let registry = Arc::new(MockRegistry::start().await);
    let reg_url = registry.url_str();
    let pen = init_pen(&owner_dir, &reg_url, "paidcancel", "alice").await;
    registry.set_pen_plan_tier(pen.group_id, "paid");
    registry.set_pen_active_subscription(pen.group_id, true);

    let pk_owner = {
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        store.get_pen(&pen.group_id).unwrap().pk_owner
    };

    let mode = Arc::new(Mutex::new(200u16));
    let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let state = MockSignupState {
        registry: registry.clone(),
        expected_gid: pen.group_id,
        expected_pk: pk_owner,
        mode: mode.clone(),
        calls: calls.clone(),
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signup_url = Url::parse(&format!("http://{}", ln.local_addr().unwrap())).unwrap();
    let app = Router::new()
        .route("/api/v2/cancel-subscription", post(handle_cancel))
        .with_state(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(ln, app).await;
    });

    // 1. --cancel-subscription + --offline fails closed before prompting.
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "paidcancel".to_owned(),
            confirm: Some("paidcancel".to_owned()),
            offline: true,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect_err("--cancel-subscription + --offline must fail");
    assert!(err.to_string().contains("--offline"));
    assert!(calls.lock().unwrap().is_empty());

    // 2. Redirect (302), 403, and 502 fail closed leaving pen Active and GMK intact.
    for fail_code in [302u16, 403, 502] {
        *mode.lock().unwrap() = fail_code;
        let mut io = MockIo::new([]);
        let err = execute_pen_delete_with_io(
            &owner_dir,
            true,
            false,
            PenDeleteCliOptions {
                pen: "paidcancel".to_owned(),
                confirm: Some("paidcancel".to_owned()),
                offline: false,
                cancel_subscription: true,
                signup_url: Some(signup_url.clone()),
            },
            false,
            &mut io,
        )
        .await
        .expect_err("failed cancel response must abort delete");
        if fail_code == 302 {
            assert!(
                err.to_string().contains("redirect"),
                "unexpected err: {err}"
            );
        } else {
            assert!(
                err.to_string().contains(&fail_code.to_string()),
                "unexpected err: {err}"
            );
        }
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        assert!(matches!(
            store.get_pen(&pen.group_id).unwrap().status,
            PenLifecycleStatus::Active
        ));
    }

    // 3. Interactive TTY 409 decline ("n\n") leaves pen Active without calling signup.
    *mode.lock().unwrap() = 200;
    calls.lock().unwrap().clear();
    let mut io = MockIo::new([Some("paidcancel\n".to_owned()), Some("n\n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "paidcancel".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: Some(signup_url.clone()),
        },
        true,
        &mut io,
    )
    .await
    .expect("declining subscription cancel must exit cleanly");
    assert!(io.output.contains("Cancelled."));
    assert!(io.prompts.contains("no refund for unused time"));
    assert!(calls.lock().unwrap().is_empty());

    // 4. Interactive TTY 409 accept ("y\n") warns about immediate cancel/no refund, cancels, and deletes.
    let mut io = MockIo::new([Some("paidcancel\n".to_owned()), Some("y\n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "paidcancel".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: Some(signup_url.clone()),
        },
        true,
        &mut io,
    )
    .await
    .expect("accepting subscription cancel must complete delete");
    assert!(
        io.prompts
            .contains("cancels your yearly Stripe subscription immediately")
    );
    assert!(io.prompts.contains("no refund for unused time"));
    assert!(io.prompts.contains("stops hosted sync/relay right away"));
    assert!(io.output.contains("sub_cli_test_001"));
    assert_eq!(calls.lock().unwrap().len(), 1);
    {
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        assert!(matches!(
            store.get_pen(&pen.group_id).unwrap().status,
            PenLifecycleStatus::PendingDelete { .. }
        ));
    }

    // 5. Non-interactive --confirm --cancel-subscription --json on a second paid pen.
    let pen2 = init_pen(&owner_dir, &reg_url, "paidjson", "alice").await;
    registry.set_pen_plan_tier(pen2.group_id, "paid");
    registry.set_pen_active_subscription(pen2.group_id, true);
    server.abort();
    let _ = server.await;

    let pk_owner2 = {
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        store.get_pen(&pen2.group_id).unwrap().pk_owner
    };
    let calls2 = Arc::new(Mutex::new(Vec::<Value>::new()));
    let state2 = MockSignupState {
        registry: registry.clone(),
        expected_gid: pen2.group_id,
        expected_pk: pk_owner2,
        mode: Arc::new(Mutex::new(200)),
        calls: calls2.clone(),
    };
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signup_url2 = Url::parse(&format!("http://{}", ln2.local_addr().unwrap())).unwrap();
    let app2 = Router::new()
        .route("/api/v2/cancel-subscription", post(handle_cancel))
        .with_state(state2);
    let server2 = tokio::spawn(async move {
        let _ = axum::serve(ln2, app2).await;
    });

    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "paidjson".to_owned(),
            confirm: Some("paidjson".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url2),
        },
        false,
        &mut io,
    )
    .await
    .expect("--cancel-subscription --json must succeed");
    let out_json: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(out_json["subscription_canceled"], true);
    assert_eq!(out_json["subscription_id"], "sub_cli_test_001");
    assert_eq!(calls2.lock().unwrap().len(), 1);

    server2.abort();
    let _ = server2.await;
    Arc::try_unwrap(registry)
        .unwrap_or_else(|_| panic!("expected sole MockRegistry owner"))
        .shutdown()
        .await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn i141_cli_cancel_subscription_skips_absent_sub_and_reports_retry_hint() {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;
    use url::Url;

    #[derive(Clone, Copy)]
    enum StubMode {
        Ok,
        NotFoundNoActiveSub,
        NotFoundUnknownPen,
        NotFoundPlainText,
    }

    #[derive(Clone)]
    struct StubSignupState {
        mode: Arc<Mutex<StubMode>>,
        calls: Arc<Mutex<usize>>,
    }

    async fn handle_cancel(
        State(st): State<StubSignupState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, String) {
        *st.calls.lock().unwrap() += 1;
        match *st.mode.lock().unwrap() {
            StubMode::NotFoundNoActiveSub => (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "no active Stripe subscription found for this pen" })
                    .to_string(),
            ),
            StubMode::NotFoundUnknownPen => (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "unknown pen" }).to_string(),
            ),
            StubMode::NotFoundPlainText => (StatusCode::NOT_FOUND, "404 page not found".to_owned()),
            StubMode::Ok => (
                StatusCode::OK,
                serde_json::json!({
                    "ok": true,
                    "group_id": body["group_id"].as_str().unwrap(),
                    "subscription_id": "sub_cli_retry_001",
                    "tier": "paused",
                })
                .to_string(),
            ),
        }
    }

    let tmp = make_temp_dir("i141-polish");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let mode = Arc::new(Mutex::new(StubMode::NotFoundNoActiveSub));
    let calls = Arc::new(Mutex::new(0usize));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signup_url = Url::parse(&format!("http://{}", ln.local_addr().unwrap())).unwrap();
    let app = Router::new()
        .route("/api/v2/cancel-subscription", post(handle_cancel))
        .with_state(StubSignupState {
            mode: mode.clone(),
            calls: calls.clone(),
        });
    let server = tokio::spawn(async move {
        let _ = axum::serve(ln, app).await;
    });

    // 1. Work tier summary renders exact 3-line Paid subscription notice (with --cancel-subscription).
    let work_pen = init_pen(&owner_dir, &reg_url, "worknotice", "alice").await;
    registry.set_pen_plan_tier(work_pen.group_id, "work");
    registry.set_pen_active_subscription(work_pen.group_id, true);
    let mut io = MockIo::new([Some("wrong\n".to_owned())]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "worknotice".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        true,
        &mut io,
    )
    .await
    .expect("mismatched confirmation cancels cleanly");
    assert!(
        io.prompts.contains("  Paid subscription notice:\n    Continuing cancels your yearly Stripe subscription immediately with no refund for unused time and stops hosted sync/relay right away.\n    If you cancel deletion within 72 hours (`hogman pen cancel-delete worknotice`), your pen will stay paused until you start a new subscription.\n    To stop auto-renewal without deleting your pen (keeping it active through your paid year), cancel via Stripe billing instead of running `hogman pen delete`.\n"),
        "work summary with --cancel-subscription must include exact Paid subscription notice:\n{}",
        io.prompts
    );
    assert_eq!(*calls.lock().unwrap(), 0);

    // 1b. Non-interactive (and TTY) --confirm without --cancel-subscription shows factual
    //     blocking note instead of "Continuing cancels..." notice.
    for is_tty in [false, true] {
        let mut io = MockIo::new([]);
        let err = execute_pen_delete_with_io(
            &owner_dir,
            true,
            false,
            PenDeleteCliOptions {
                pen: "worknotice".to_owned(),
                confirm: Some("worknotice".to_owned()),
                offline: false,
                cancel_subscription: false,
                signup_url: Some(signup_url.clone()),
            },
            is_tty,
            &mut io,
        )
        .await
        .expect_err("--confirm without --cancel-subscription must refuse active subscription");
        assert!(err.to_string().contains("subscription") || err.to_string().contains("409"));
        assert!(
            !io.output.contains("Continuing cancels")
                && !io.output.contains("Paid subscription notice:"),
            "interactive={is_tty} --confirm without --cancel-subscription must not print Continuing cancels:\n{}",
            io.output
        );
        assert!(
            io.output.contains(
                "  Plan: work — active Stripe subscriptions block deletion; pass --cancel-subscription to cancel the subscription immediately (no refund) and delete.\n"
            ),
            "interactive={is_tty} summary must mention --cancel-subscription:\n{}",
            io.output
        );
        assert_eq!(*calls.lock().unwrap(), 0);
    }

    // 2. --cancel-subscription on a free pen skips calling signup completely and deletes cleanly.
    let free_pen = init_pen(&owner_dir, &reg_url, "freeskip", "alice").await;
    registry.set_pen_plan_tier(free_pen.group_id, "free");
    registry.set_pen_active_subscription(free_pen.group_id, false);
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "freeskip".to_owned(),
            confirm: Some("freeskip".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect("--cancel-subscription on free pen must succeed without calling signup");
    let free_out: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(free_out["subscription_canceled"], false);
    assert!(free_out["subscription_id"].is_null());
    assert_eq!(*calls.lock().unwrap(), 0);

    // 3. --cancel-subscription on a paused pen skips calling signup completely and deletes cleanly.
    let paused_pen = init_pen(&owner_dir, &reg_url, "pausedskip", "alice").await;
    registry.set_pen_plan_tier(paused_pen.group_id, "paused");
    registry.set_pen_active_subscription(paused_pen.group_id, false);
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "pausedskip".to_owned(),
            confirm: Some("pausedskip".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect("--cancel-subscription on paused pen must succeed without calling signup");
    let paused_out: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(paused_out["subscription_canceled"], false);
    assert!(paused_out["subscription_id"].is_null());
    assert_eq!(*calls.lock().unwrap(), 0);

    // 4a. Generic plain-text 404 (wrong --signup-url) and unrelated JSON 404 ("unknown pen")
    //     MUST fail closed without treating them as "no active subscription".
    let gone_sub_pen = init_pen(&owner_dir, &reg_url, "paid404ok", "alice").await;
    registry.set_pen_plan_tier(gone_sub_pen.group_id, "paid");
    registry.set_pen_active_subscription(gone_sub_pen.group_id, false);

    for (stub_mode, expect_substr, label) in [
        (
            StubMode::NotFoundPlainText,
            "non-JSON response body",
            "plain-text 404",
        ),
        (
            StubMode::NotFoundUnknownPen,
            "unknown pen",
            "unrelated JSON 404",
        ),
    ] {
        *mode.lock().unwrap() = stub_mode;
        *calls.lock().unwrap() = 0;
        let mut io = MockIo::new([]);
        let err = execute_pen_delete_with_io(
            &owner_dir,
            true,
            false,
            PenDeleteCliOptions {
                pen: "paid404ok".to_owned(),
                confirm: Some("paid404ok".to_owned()),
                offline: false,
                cancel_subscription: true,
                signup_url: Some(signup_url.clone()),
            },
            false,
            &mut io,
        )
        .await
        .expect_err(&format!("{label} must fail closed"));
        let msg = err.to_string();
        assert!(
            msg.contains("HTTP 404") && msg.contains(expect_substr),
            "{label} unexpected error: {msg}"
        );
        assert_eq!(*calls.lock().unwrap(), 1);
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        assert!(matches!(
            store.get_pen(&gone_sub_pen.group_id).unwrap().status,
            PenLifecycleStatus::Active
        ));
    }

    // Wrong base path on --signup-url (route does not exist -> Axum default 404) also fails closed.
    {
        let wrong_signup_url = Url::parse(&format!(
            "{}/wrong-prefix",
            signup_url.as_str().trim_end_matches('/')
        ))
        .unwrap();
        let mut io = MockIo::new([]);
        let err = execute_pen_delete_with_io(
            &owner_dir,
            true,
            false,
            PenDeleteCliOptions {
                pen: "paid404ok".to_owned(),
                confirm: Some("paid404ok".to_owned()),
                offline: false,
                cancel_subscription: true,
                signup_url: Some(wrong_signup_url),
            },
            false,
            &mut io,
        )
        .await
        .expect_err("wrong --signup-url 404 must fail closed");
        assert!(
            err.to_string().contains("HTTP 404"),
            "unexpected wrong-URL error: {err}"
        );
        let store = ClientStore::open_readonly(owner_dir.clone()).unwrap();
        assert!(matches!(
            store.get_pen(&gone_sub_pen.group_id).unwrap().status,
            PenLifecycleStatus::Active
        ));
    }

    // 4b. --cancel-subscription when signup returns exact "no active Stripe subscription found for this pen"
    //     404 skips cleanly and deletes when no active sub blocks.
    *mode.lock().unwrap() = StubMode::NotFoundNoActiveSub;
    *calls.lock().unwrap() = 0;
    let mut io = MockIo::new([]);
    execute_pen_delete_with_io(
        &owner_dir,
        true,
        true,
        PenDeleteCliOptions {
            pen: "paid404ok".to_owned(),
            confirm: Some("paid404ok".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect(
        "exact no-active-subscription 404 must proceed cleanly when no active sub blocks delete",
    );
    let out_404: Value = serde_json::from_str(&io.output).unwrap();
    assert_eq!(out_404["subscription_canceled"], false);
    assert!(out_404["subscription_id"].is_null());
    assert_eq!(*calls.lock().unwrap(), 1);

    // 5. If signup returns no-active-subscription 404 while registry still reports active subscription, DeletePen still fails closed with 409.
    *calls.lock().unwrap() = 0;
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "worknotice".to_owned(),
            confirm: Some("worknotice".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect_err("registry 409 must still block delete after signup 404");
    assert_eq!(*calls.lock().unwrap(), 1);
    assert!(
        io.output.contains("Paid subscription notice:")
            && io
                .output
                .contains("Continuing cancels your yearly Stripe subscription immediately"),
        "non-interactive --confirm --cancel-subscription must still show Paid subscription notice:\n{}",
        io.output
    );
    assert!(
        err.to_string().contains("409") || err.to_string().contains("subscription"),
        "unexpected error: {err}"
    );
    assert!(
        !err.to_string().contains("was cancelled"),
        "404 must not emit cancelled retry hint: {err}"
    );

    // 6. Retry hint is emitted when cancel returns 200 but DeletePen fails (active_subscription left true).
    *mode.lock().unwrap() = StubMode::Ok;
    *calls.lock().unwrap() = 0;
    let mut io = MockIo::new([]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "worknotice".to_owned(),
            confirm: Some("worknotice".to_owned()),
            offline: false,
            cancel_subscription: true,
            signup_url: Some(signup_url.clone()),
        },
        false,
        &mut io,
    )
    .await
    .expect_err("delete failure after successful cancel must error with retry hint");
    assert_eq!(*calls.lock().unwrap(), 1);
    let msg = err.to_string();
    assert!(
        msg.contains("Stripe subscription sub_cli_retry_001 was cancelled (plan tier -> paused), but pen deletion failed:"),
        "missing cancel context in error: {msg}"
    );
    assert!(
        msg.contains("Re-run `hogman pen delete worknotice` to finish deleting the pen."),
        "missing retry hint in error: {msg}"
    );

    // 7. Same retry hint on interactive 409 [y/N] accept path.
    *calls.lock().unwrap() = 0;
    let mut io = MockIo::new([Some("worknotice\n".to_owned()), Some("y\n".to_owned())]);
    let err = execute_pen_delete_with_io(
        &owner_dir,
        true,
        false,
        PenDeleteCliOptions {
            pen: "worknotice".to_owned(),
            confirm: None,
            offline: false,
            cancel_subscription: false,
            signup_url: Some(signup_url),
        },
        true,
        &mut io,
    )
    .await
    .expect_err("interactive 409 cancel-then-delete failure must error with retry hint");
    assert_eq!(*calls.lock().unwrap(), 1);
    let msg = err.to_string();
    assert!(
        msg.contains("Stripe subscription sub_cli_retry_001 was cancelled (plan tier -> paused), but pen deletion failed:"),
        "missing cancel context in interactive error: {msg}"
    );
    assert!(
        msg.contains("Re-run `hogman pen delete worknotice` to finish deleting the pen."),
        "missing retry hint in interactive error: {msg}"
    );

    server.abort();
    let _ = server.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
