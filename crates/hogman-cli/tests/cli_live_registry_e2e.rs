//! Live End-to-End Integration Tests for the `hogman` V2 CLI wired to a loopback
//! in-memory mock HTTP registry (`common::mock_registry::MockRegistry`).
//!
//! Executes the actual compiled `hogman` CLI binary across independent device state
//! directories (`owner`, `bob` host, `charlie` member):
//!   `init` -> `invite` -> `join` -> `approve` -> `sync` (1.15 KB PQ GMK unwrap)
//!   -> `subpen create` -> `issue-grant` (Root + Sub-Pen)
//!   -> live `hogman-dag` `AuthorityState` ACME grant + proof-bundle verification
//!   -> `kick` (GMK rotation + remaining device wraps)
//!   -> revoked `bob` `sync`: bare HTTP 403 preserves local GMK & Active state (zero cloud kill-switch);
//!      verified owner-signed Layer-0 `RevokeDevice` confirms revocation, wipes 0600 GMK, & Quarantines
//!   -> unrevoked `charlie` & `owner` `sync` (rotated GMK epoch=2 unwrap)
//!   -> MITM key-substitution rejection during `approve`.

#![forbid(unsafe_code)]

mod common;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use common::mock_registry::MockRegistry;
use hogman_cli::state::{
    ClientStore, KeychainSlot, KeychainStore, LocalFileKeychain, PenLifecycleStatus,
};
use hogman_dag::{
    AcmeGrantCheck, CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GenesisOp,
    GrantId, GroupId, HybridKemKeyPair, InviteId, InviteSecret, InviteSubmission, ScopeSalt,
    SigAlg, SignupAdmissionVoucher,
};
use http::{StatusCode, header};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use url::Url;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn hogman_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hogman"))
}

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("hogman-cli-live-reg-{label}-{pid}-{n}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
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

#[tokio::test]
async fn cli_live_registry_full_lifecycle_init_invite_join_approve_sync_subpen_grant_kick_and_revocation()
 {
    let tmp = make_temp_dir("full");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = MockRegistry::start().await;
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // 1. Owner: `hogman init` against live registry (POST /v2/pens)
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
            "--name",
            "My Farm",
            "--client-only",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;

    let group_id_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let genesis_hash_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();
    let owner_dev_pk_hex = init_json["device_pubkey"].as_str().unwrap().to_owned();
    let pk_recovery_hex = init_json["pk_recovery"].as_str().unwrap().to_owned();
    assert_eq!(init_json["pen_slug"], "myfarm");
    assert_eq!(init_json["pen_apex"], "p.hogpen.network");
    assert_eq!(init_json["registry_synced"], true);
    assert_eq!(
        init_json["relay_url"].as_str(),
        Some("https://relay1.hogman.example/")
    );
    assert_eq!(
        init_json["recovery_phrase"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        24
    );
    assert_ne!(
        owner_dev_pk_hex, pk_owner_hex,
        "hot per-pen device_pubkey must stay strictly separate from cold pk_owner"
    );
    assert_eq!(
        GroupId::from_hex(&group_id_hex).unwrap(),
        GenesisOp::deterministic_group_id(
            &Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap(),
            &Ed25519PublicKey::from_hex(&pk_recovery_hex).unwrap(),
        )
    );

    // 2. Owner: `hogman invite` for Bob (hostd) (POST /v2/pens/{gid}/invites)
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "myfarm",
            "--ttl-secs",
            "3600",
        ],
        None,
    )
    .await;
    assert_eq!(inv_bob["group_id"], group_id_hex);
    assert_eq!(inv_bob["genesis_hash"], genesis_hash_hex);
    assert_eq!(inv_bob["pk_owner"], pk_owner_hex);
    assert_eq!(inv_bob["registry_synced"], true);
    assert!(inv_bob["expires_at_unix"].as_i64().unwrap() > 0);
    let bob_invite_id = inv_bob["invite_id"].as_str().unwrap().to_owned();
    let bob_invite_token = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    assert!(bob_invite_token.starts_with("hoginv_"));
    assert!(
        inv_bob.get("submit_token").is_none(),
        "invite --json MUST NOT emit submit_token"
    );
    assert!(
        inv_bob.get("bind_key").is_none(),
        "invite --json MUST NOT emit bind_key"
    );
    assert!(
        inv_bob.get("fetch_token").is_none(),
        "invite --json MUST NOT emit fetch_token"
    );
    assert!(
        inv_bob.get("invite_meta_key").is_none(),
        "invite --json MUST NOT emit invite_meta_key"
    );
    assert!(
        inv_bob.get("invite_secret").is_none(),
        "invite --json MUST NOT emit duplicate invite_secret"
    );

    // 3. Bob (server): `hogman join` piping 1-key hoginv_ token on stdin (bundle fetch + POST .../submit)
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            reg_url,
            "--handle",
            "bob",
            "--device-name",
            "bob-server",
            "--server",
            "--stdin",
        ],
        Some(&format!("{bob_invite_token}\n")),
    )
    .await;
    let bob_dev_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    let bob_verify_code = join_bob["verify_code"].as_str().unwrap().to_owned();
    assert_eq!(join_bob["group_id"], group_id_hex);
    assert_eq!(join_bob["genesis_hash"], genesis_hash_hex);
    assert_eq!(join_bob["pk_owner"], pk_owner_hex);
    assert_eq!(join_bob["invite_id"], bob_invite_id);
    assert_eq!(join_bob["min_owner_epoch"], 1);
    assert_eq!(join_bob["handle"], "bob");
    assert_eq!(join_bob["device_name"], "bob-server");
    assert_eq!(join_bob["requested_server"], true);
    assert_eq!(join_bob["registry_synced"], true);
    assert!(
        join_bob.get("bind_mac").is_none(),
        "join stdout MUST NOT emit bind_mac"
    );
    assert!(
        join_bob.get("submit_token").is_none(),
        "online join stdout MUST NOT emit submit_token"
    );
    assert!(
        !join_bob.to_string().contains("hoginv_"),
        "join --json MUST NEVER echo hoginv_ token"
    );

    // Bob syncing BEFORE Owner approval MUST fail closed (403 Forbidden from registry).
    let (pre_sync_ok, _, _) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert!(!pre_sync_ok, "sync before Owner approval must fail closed");

    // 4. Owner: `hogman approve <6-digit code> --yes --confirm-server` (GET invite -> verify bind_key -> POST AddDevice)
    let approve_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &bob_verify_code,
            "--yes",
            "--confirm-server",
        ],
        None,
    )
    .await;
    assert_eq!(approve_bob["group_id"], group_id_hex);
    assert_eq!(approve_bob["invite_id"], bob_invite_id);
    assert_eq!(approve_bob["approved_device_pubkey"], bob_dev_pk_hex);
    assert_eq!(approve_bob["is_host"], true);
    assert_eq!(approve_bob["entry_seq"], 2);
    assert_eq!(approve_bob["auto_cert_grant_seq"], 3);
    assert!(approve_bob["auto_cert_grant_id"].is_string());
    assert_eq!(approve_bob["auto_renew_enabled"], true);
    assert_eq!(approve_bob["gmk_epoch"], 1);
    let bob_wrap_bytes = approve_bob["wrapped_gmk_bytes"].as_u64().unwrap();
    assert!(
        (1100..=1250).contains(&bob_wrap_bytes),
        "hybrid PQ WrappedGmk should be ~1.15 KB, got {bob_wrap_bytes}"
    );

    // One-time pending invite MUST be deleted immediately after approve (re-approving fails closed).
    let (reapprove_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            "--invite-id",
            &bob_invite_id,
            &bob_verify_code,
            "--yes",
            "--confirm-server",
        ],
        None,
    )
    .await;
    assert!(
        !reapprove_ok,
        "re-approving an already-consumed invite must fail closed"
    );

    // 5. Bob: `hogman sync --group-id <gid>` (paginated entries + 1.15 KB PQ WrappedGmk unwrap)
    let sync_bob_1 = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_1["group_id"], group_id_hex);
    assert_eq!(sync_bob_1["head_seq"], 3);
    assert_eq!(sync_bob_1["owner_epoch"], 1);
    assert_eq!(sync_bob_1["gmk_epoch"], 1);
    assert_eq!(sync_bob_1["device_pubkey"], bob_dev_pk_hex);
    assert_eq!(sync_bob_1["wrapped_gmk_bytes"], bob_wrap_bytes);
    assert_eq!(sync_bob_1["gmk_unwrap_ok"], true);
    assert_eq!(sync_bob_1["revoked"], false);
    assert_eq!(sync_bob_1["layer0_revocation_confirmed"], false);
    assert_eq!(sync_bob_1["registry_access_denied"], false);
    assert_eq!(
        sync_bob_1["allowed_relay_urls"],
        serde_json::json!(["https://relay1.hogman.example"])
    );

    // Verify Bob's 0600 GMK file exists in keychain AND Bob learned `pen_slug == "myfarm"`.
    let gid = GroupId::from_hex(&group_id_hex).unwrap();
    let bob_kc = LocalFileKeychain::open(bob_dir.join("keys")).unwrap();
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_some(),
        "Bob must have persisted unwrapped GMK in 0600 keychain"
    );
    let sync_bob_by_slug = run_hogman_json(
        &bob_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_bob_by_slug["gmk_unwrap_ok"], true);

    // 6. Onboard a second non-host member Charlie so we prove GMK rotation wraps cleanly on kick.
    let inv_charlie = run_hogman_json(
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
    let charlie_token = inv_charlie["invite_token_oob"].as_str().unwrap().to_owned();
    assert!(inv_charlie.get("submit_token").is_none());
    assert!(inv_charlie.get("bind_key").is_none());
    assert!(inv_charlie.get("invite_secret").is_none());
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            reg_url,
            "--handle",
            "charlie",
            "--stdin",
        ],
        Some(&format!("{charlie_token}\n")),
    )
    .await;
    assert!(join_charlie.get("submit_token").is_none());
    assert!(join_charlie.get("bind_mac").is_none());
    let charlie_dev_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();
    let charlie_verify_code = join_charlie["verify_code"].as_str().unwrap().to_owned();
    let approve_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &charlie_verify_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_charlie["entry_seq"], 4);
    let sync_charlie_1 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_charlie_1["gmk_unwrap_ok"], true);
    assert_eq!(sync_charlie_1["gmk_epoch"], 1);
    assert_eq!(sync_charlie_1["revoked"], false);
    assert_eq!(sync_charlie_1["layer0_revocation_confirmed"], false);
    assert_eq!(sync_charlie_1["registry_access_denied"], false);

    // 7. Owner: `hogman subpen create myfarm/dev` (seq = 5)
    let subpen_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "create",
            "myfarm/dev",
        ],
        None,
    )
    .await;
    let subpen_id_hex = subpen_json["subpen_id"].as_str().unwrap().to_owned();
    let scope_salt_hex = subpen_json["scope_salt"].as_str().unwrap().to_owned();
    let dns_scope_commit_hex = subpen_json["dns_scope_commit"].as_str().unwrap().to_owned();
    assert_eq!(subpen_json["group_id"], group_id_hex);
    assert_eq!(subpen_json["subpen_slug"], "dev");
    assert_eq!(subpen_json["entry_seq"], 5);
    assert_eq!(subpen_json["registry_synced"], true);

    // 8. Owner: `hogman issue-grant` for Bob (Root-Pen scope, seq = 6)
    let root_grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "myfarm",
            "--server",
            &bob_dev_pk_hex,
            "--ttl-days",
            "30",
        ],
        None,
    )
    .await;
    let root_grant_id = root_grant["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(root_grant["group_id"], group_id_hex);
    assert_eq!(root_grant["host_pubkey"], bob_dev_pk_hex);
    assert_eq!(root_grant["scope"], "root");
    assert_eq!(root_grant["entry_seq"], 6);
    assert!(root_grant["expires_at_unix"].as_i64().unwrap() > 1_700_000_000);

    // 9. Owner: add Bob to Sub-Pen `myfarm/dev` (R2-A requires Sub-Pen membership before Sub-Pen
    //    IssueCertGrant: seq 7 = SubPenAddMember, seq 8 = auto 90d grant), then `hogman issue-grant`
    //    for Bob (Sub-Pen `dev` scope, seq = 9)
    let _add_bob_sp = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "add",
            "myfarm/dev",
            "--server",
            &bob_dev_pk_hex,
            "--no-auto-renew",
            "--yes",
        ],
        None,
    )
    .await;
    let subpen_grant = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "issue-grant",
            "--pen",
            "myfarm/dev",
            "--server",
            &bob_dev_pk_hex,
            "--scope-salt",
            &scope_salt_hex,
            "--ttl-days",
            "15",
        ],
        None,
    )
    .await;
    let subpen_grant_id = subpen_grant["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(subpen_grant["group_id"], group_id_hex);
    assert_eq!(subpen_grant["host_pubkey"], bob_dev_pk_hex);
    assert_eq!(subpen_grant["scope"], "subpen");
    assert_eq!(subpen_grant["subpen_id"], subpen_id_hex);
    assert_eq!(subpen_grant["dns_scope_commit"], dns_scope_commit_hex);
    assert_eq!(subpen_grant["entry_seq"], 9);

    // 10. Verify BOTH CLI-issued ACME grants directly against Layer-0 AuthorityState + proof bundle!
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let bob_pk = Ed25519PublicKey::from_hex(&bob_dev_pk_hex).unwrap();
    let root_gid = GrantId(hex::decode(&root_grant_id).unwrap().try_into().unwrap());
    let subpen_gid = GrantId(hex::decode(&subpen_grant_id).unwrap().try_into().unwrap());
    let scope_salt = ScopeSalt(hex::decode(&scope_salt_hex).unwrap().try_into().unwrap());

    let reg_state = registry
        .authority_state(gid)
        .expect("registry must hold verified AuthorityState");
    reg_state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: gid,
                bound_pen_slug: "myfarm",
                share_label: "photos--myfarm",
                grant_id: root_gid,
                host_pubkey: bob_pk,
                scope_salt: None,
            },
            now_unix,
        )
        .expect("Root ACME grant issued by CLI must verify against Layer-0 state");
    let root_proof = reg_state
        .acme_grant_proof_bundle(&root_gid)
        .expect("Root ACME proof bundle");
    assert_eq!(root_proof.genesis_pk_owner.to_hex(), pk_owner_hex);

    reg_state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: gid,
                bound_pen_slug: "myfarm",
                share_label: "photos--dev--myfarm",
                grant_id: subpen_gid,
                host_pubkey: bob_pk,
                scope_salt: Some(scope_salt),
            },
            now_unix,
        )
        .expect("Sub-Pen ACME grant issued by CLI must verify against Layer-0 state");
    let subpen_proof = reg_state
        .acme_grant_proof_bundle(&subpen_gid)
        .expect("Sub-Pen ACME proof bundle");
    assert_eq!(
        subpen_proof
            .subpen_id
            .map(|id| hex::encode(id.as_bytes()))
            .as_deref(),
        Some(subpen_id_hex.as_str())
    );

    // 11. Verify `hogman share url` JSON and plain text modes.
    let share_url_json = run_hogman_json(
        &owner_dir,
        &[
            "--json", "share", "url", "--pen", "myfarm", "--share", "photos", "--subpen", "dev",
        ],
        None,
    )
    .await;
    assert_eq!(
        share_url_json["fqdn"],
        "photos--dev--myfarm.p.hogpen.network"
    );
    assert_eq!(
        share_url_json["url"],
        "https://photos--dev--myfarm.p.hogpen.network/"
    );
    let (plain_ok, plain_stdout, _) = run_hogman(
        &owner_dir,
        &["share", "url", "--pen", "myfarm", "--share", "photos"],
        None,
    )
    .await;
    assert!(plain_ok);
    assert_eq!(
        plain_stdout.trim(),
        "https://photos--myfarm.p.hogpen.network/"
    );

    // 12. Owner: `hogman kick` revokes Bob and rotates GMK (epoch 1 -> 2, seq = 7)!
    let kick_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "myfarm",
            "--device",
            &bob_dev_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert_eq!(kick_bob["group_id"], group_id_hex);
    assert_eq!(kick_bob["revoked_device"], bob_dev_pk_hex);
    assert_eq!(kick_bob["gmk_epoch"], 2);
    assert_eq!(kick_bob["gmk_rotated"], true);
    assert_eq!(kick_bob["entry_seq"], 10);
    assert_eq!(kick_bob["registry_synced"], true);
    {
        let owner_store_after_kick = ClientStore::open(owner_dir.clone()).unwrap();
        let owner_rec = owner_store_after_kick.get_pen(&gid).unwrap();
        assert!(
            owner_rec.auto_renew_grants.is_empty(),
            "kick_device MUST clear local auto_renew_grants for the revoked host"
        );
    }

    // Immediately after kick, Bob's ACME grants MUST be denied by Layer-0 AuthorityState!
    let post_kick_state = registry
        .authority_state(gid)
        .expect("post-kick AuthorityState");
    assert!(
        post_kick_state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: gid,
                    bound_pen_slug: "myfarm",
                    share_label: "photos--myfarm",
                    grant_id: root_gid,
                    host_pubkey: bob_pk,
                    scope_salt: None,
                },
                now_unix,
            )
            .is_err(),
        "revoked host's ACME grant MUST be denied immediately after hogman kick"
    );

    // 13a. Zero cloud kill-switch invariant:
    //      Bob's local Layer-0 log only covers seq <= 2 (no owner-signed RevokeDevice yet).
    //      When hogman-registry returns a bare unsigned HTTP 403, `hogman sync` MUST NOT
    //      wipe Bob's 0600 GMK or quarantine the pen!
    let sync_bob_403 = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_403["registry_access_denied"], true);
    assert_eq!(sync_bob_403["revoked"], false);
    assert_eq!(sync_bob_403["layer0_revocation_confirmed"], false);
    assert_eq!(sync_bob_403["gmk_unwrap_ok"], false);
    assert_eq!(sync_bob_403["wrapped_gmk_bytes"], 0);
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_some(),
        "bare unsigned HTTP 403 from registry MUST NOT wipe local 0600 GMK (zero cloud kill-switch)"
    );
    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec_after_403 = bob_store
        .get_pen(&gid)
        .expect("Active pen record must remain intact after bare 403");
    assert_eq!(
        bob_rec_after_403.status,
        PenLifecycleStatus::Active,
        "bare unsigned HTTP 403 MUST NOT transition pen to Quarantined"
    );

    // 13b. Verified Layer-0 revocation invariant:
    //      Apply the real owner-signed Layer-0 entries (including RevokeDevice(Bob) at seq=7)
    //      directly into Bob's ClientStore (simulating peer/owner Layer-0 gossip), verifying
    //      Genesis pin + signatures. Now `hogman sync` confirms Layer-0 revocation, WIPES
    //      the 0600 GMK, and transitions the pen to Quarantined!
    let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_state = owner_store
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("Owner must have persisted verified Layer-0 authority log");
    let owner_entries: Vec<_> = (1..=owner_state.head_seq())
        .map(|seq| {
            (
                owner_state
                    .entry(seq)
                    .expect("contiguous Layer-0 entry")
                    .clone(),
                None,
            )
        })
        .collect();
    let bob_verified_revoked_state = bob_store
        .verify_and_sync_entries(&gid, owner_entries)
        .expect("Bob must accept valid owner-signed Layer-0 RevokeDevice entry");
    assert!(
        bob_verified_revoked_state
            .revoked_pubkeys()
            .contains(&Ed25519PublicKey::from_hex(&bob_dev_pk_hex).unwrap()),
        "verified Layer-0 state must list Bob in revoked_pubkeys"
    );
    bob_store
        .save_pen_authority_log(&bob_verified_revoked_state)
        .unwrap();

    let sync_bob_revoked = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob_revoked["revoked"], true);
    assert_eq!(sync_bob_revoked["layer0_revocation_confirmed"], true);
    assert_eq!(sync_bob_revoked["registry_access_denied"], true);
    assert_eq!(sync_bob_revoked["gmk_unwrap_ok"], false);
    assert_eq!(sync_bob_revoked["wrapped_gmk_bytes"], 0);
    assert_eq!(sync_bob_revoked["head_seq"], 10);
    assert_eq!(sync_bob_revoked["gmk_epoch"], 2);
    assert!(
        bob_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .is_none(),
        "Bob's local 0600 GMK MUST be wiped once verified Layer-0 RevokeDevice is applied"
    );
    let bob_store_after_l0 = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_rec = bob_store_after_l0
        .get_pen(&gid)
        .expect("Quarantined pen record preserved");
    assert!(matches!(
        bob_rec.status,
        PenLifecycleStatus::Quarantined {
            revoked_at_seq: Some(10),
            ..
        }
    ));
    assert_eq!(bob_rec.device_pubkey.to_hex(), bob_dev_pk_hex);
    assert_eq!(bob_rec.genesis_hash.to_hex(), genesis_hash_hex);
    assert_eq!(bob_rec.genesis_pk_owner.to_hex(), pk_owner_hex);
    assert_eq!(bob_rec.pk_recovery.to_hex(), pk_recovery_hex);

    // 14. Unrevoked Charlie AND Owner sync cleanly and unwrap the ROTATED GMK (epoch = 2)!
    let sync_charlie_2 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_charlie_2["head_seq"], 10);
    assert_eq!(sync_charlie_2["gmk_epoch"], 2);
    assert_eq!(sync_charlie_2["device_pubkey"], charlie_dev_pk_hex);
    assert_eq!(sync_charlie_2["gmk_unwrap_ok"], true);
    assert_eq!(sync_charlie_2["revoked"], false);
    assert_eq!(sync_charlie_2["layer0_revocation_confirmed"], false);
    assert_eq!(sync_charlie_2["registry_access_denied"], false);
    assert!(
        (1100..=1250).contains(&sync_charlie_2["wrapped_gmk_bytes"].as_u64().unwrap()),
        "rotated GMK wrap must be ~1.15 KB"
    );

    let sync_owner_2 = run_hogman_json(
        &owner_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_owner_2["head_seq"], 10);
    assert_eq!(sync_owner_2["gmk_epoch"], 2);
    assert_eq!(sync_owner_2["device_pubkey"], owner_dev_pk_hex);
    assert_eq!(sync_owner_2["gmk_unwrap_ok"], true);
    assert_eq!(sync_owner_2["revoked"], false);
    assert_eq!(sync_owner_2["layer0_revocation_confirmed"], false);
    assert_eq!(sync_owner_2["registry_access_denied"], false);

    // Verify Charlie and Owner unwrapped the exact same rotated GMK!
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let charlie_kc = LocalFileKeychain::open(charlie_dir.join("keys")).unwrap();
    assert_eq!(
        owner_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .unwrap()
            .as_slice(),
        charlie_kc
            .load_secret(&KeychainSlot::pen_gmk(gid))
            .unwrap()
            .unwrap()
            .as_slice(),
        "Owner and unrevoked member must unwrap identical rotated GMK for epoch 2"
    );

    // Also confirm store state has 2 active devices (owner + charlie) and 1 revoked (bob).
    assert_eq!(registry.count_active_entries(gid), 10);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_live_registry_rejects_mitm_key_substitution_and_unpinned_sync_and_http_without_flag() {
    let tmp = make_temp_dir("security");
    let owner_dir = tmp.join("owner");
    let stranger_dir = tmp.join("stranger");
    let registry = MockRegistry::start().await;
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // 1. Plaintext http:// loopback MUST be refused without --allow-insecure-http.
    let (http_denied_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--json",
            "init",
            "--pen",
            "secpen",
            "--handle",
            "alice",
            "--name",
            "Sec Pen",
            "--client-only",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(
        !http_denied_ok,
        "hogman init must refuse plaintext http:// without --allow-insecure-http"
    );

    // 2. Initialize pen and register invite legitimately.
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "secpen",
            "--handle",
            "alice",
            "--name",
            "Sec Pen",
            "--client-only",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let gh_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();

    // 3. Unpinned device running `hogman sync --group-id <gid>` MUST fail closed!
    let (unpinned_ok, _, _) = run_hogman(
        &stranger_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
        ],
        None,
    )
    .await;
    assert!(
        !unpinned_ok,
        "hogman sync on an unpinned pen MUST fail closed"
    );

    // 4. MITM key-substitution attack test:
    //    Suppose a compromised registry steals `submit_token` (which it cannot use to forge
    //    `bind_mac` because it never receives `bind_key`) and submits a rogue device's keys
    //    signed with a forged/wrong invite_secret. The registry accepts Step-2 (blind to
    //    bind_key), and `hogman approve` MUST detect the `bind_mac` mismatch and FAIL CLOSED!
    let inv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "secpen",
        ],
        None,
    )
    .await;
    let iid_hex = inv["invite_id"].as_str().unwrap().to_owned();
    let inv_token_oob = inv["invite_token_oob"].as_str().unwrap().to_owned();
    assert!(inv.get("submit_token").is_none());
    assert!(inv.get("bind_key").is_none());
    assert!(inv.get("invite_secret").is_none());

    // Offline `hogman join --offline --json` DOES emit `submit_token` (for manual Step-2
    // submission) and NEVER emits `bind_mac`.
    let offline_join_dir = tmp.join("offline-joiner");
    let offline_join = run_hogman_json(
        &offline_join_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--group-id",
            &gid_hex,
            "--genesis-hash",
            &gh_hex,
            "--pk-owner",
            &pk_owner_hex,
            "--invite-id",
            &iid_hex,
            "--handle",
            "offlinebob",
            "--registry",
            reg_url,
            "--stdin",
            "--offline",
        ],
        Some(&format!("{inv_token_oob}\n")),
    )
    .await;
    assert_eq!(offline_join["registry_synced"], false);
    assert_eq!(offline_join["submit_token"].as_str().unwrap().len(), 64);
    assert!(
        offline_join.get("bind_mac").is_none(),
        "offline join MUST NOT emit bind_mac"
    );

    // `hogman kick --offline` MUST fail closed (preventing orphaned local GMK state).
    let (kick_offline_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "secpen",
            "--device",
            &pk_owner_hex,
            "--confirm",
            "--offline",
        ],
        None,
    )
    .await;
    assert!(!kick_offline_ok, "hogman kick --offline MUST fail closed");

    let rogue_sk = Ed25519SecretKey::generate().unwrap();
    let rogue_kem = HybridKemKeyPair::generate().unwrap();
    let wrong_secret = InviteSecret::generate().unwrap();
    let gid = GroupId::from_hex(&gid_hex).unwrap();
    let gh = EntryHash::from_hex(&gh_hex).unwrap();
    let pk_owner = Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap();
    let iid_arr: [u8; 16] = hex::decode(&iid_hex).unwrap().try_into().unwrap();
    let iid = InviteId(iid_arr);
    let rogue_meta = hogman_dag::InviteSubmissionMeta::new("rogue", "evil-box", true).unwrap();

    let rogue_sub = InviteSubmission::create(
        &wrong_secret,
        gid,
        gh,
        pk_owner,
        iid,
        &rogue_sk,
        SigAlg::Ed25519,
        rogue_kem.public_key().unwrap(),
        &rogue_meta,
    )
    .unwrap();
    let stolen_token = hogman_dag::parse_invite_token(&inv_token_oob)
        .unwrap()
        .submit_token();

    let client =
        hogman_cli::registry_client::RegistryClient::new(registry.public_url().clone(), true)
            .unwrap();
    client
        .submit_invite(
            &gid,
            &iid,
            &stolen_token,
            &rogue_sub.to_canonical_cbor().unwrap(),
        )
        .await
        .expect("registry is blind to bind_key and accepts valid submit_token + rogue PoP");

    let rogue_pk_hex = rogue_sk.public_key().to_hex();
    let (mitm_approve_ok, _, mitm_stderr) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "secpen",
            "--invite-id",
            &iid_hex,
            "--device",
            &rogue_pk_hex,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !mitm_approve_ok,
        "hogman approve MUST reject MITM key substitution when bind_mac fails!"
    );
    assert!(
        mitm_stderr.contains("bind_mac"),
        "expected bind_mac mismatch diagnostic, got: {mitm_stderr}"
    );
    // Confirm the registry log stayed strictly at seq = 1 (rogue device NEVER admitted).
    assert_eq!(registry.count_active_entries(gid), 1);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn registry_client_enforces_pagination_no_redirect_and_response_size_cap() {
    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_cli::registry_client::{MAX_RESPONSE_BYTES, RegistryClient};

    let tmp = make_temp_dir("client-hardening");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // 1. Seed 5 entries (Genesis + 4 subpen creates) and verify multi-page pagination with limit=2.
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "pagepen",
            "--handle",
            "alice",
            "--name",
            "Page Pen",
            "--client-only",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init_json["group_id"].as_str().unwrap()).unwrap();
    for slug in ["sp1", "sp2", "sp3", "sp4"] {
        let target = format!("pagepen/{slug}");
        let _ = run_hogman_json(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "subpen",
                "create",
                &target,
            ],
            None,
        )
        .await;
    }

    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_sk_bytes: [u8; 32] = owner_kc
        .load_secret(&KeychainSlot::owner_key(gid))
        .unwrap()
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let owner_sk = Ed25519SecretKey::from_bytes(owner_sk_bytes);

    let client = RegistryClient::new(registry.public_url().clone(), true).unwrap();
    let (entries, meta) = client
        .fetch_entries_paginated_with_limit(&owner_sk, &gid, 0, 2)
        .await
        .expect("multi-page pagination must succeed");
    assert_eq!(entries.len(), 5);
    assert_eq!(meta.head_seq, 5);
    for (idx, item) in entries.iter().enumerate() {
        assert_eq!(item.seq, (idx as u64) + 1);
    }

    // 2. Spin up a tiny mock loopback server returning 302 Redirect and >8 MiB body.
    let mock_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "http://127.0.0.1:1/steal-auth")],
                )
                    .into_response()
            }),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{oe}/{ge}/{pk}",
            get(|| async {
                let oversized = vec![b'A'; MAX_RESPONSE_BYTES + 1024];
                (StatusCode::OK, oversized).into_response()
            }),
        );
    let mock_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_cancel = CancellationToken::new();
    let mock_cancel_srv = mock_cancel.clone();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app)
            .with_graceful_shutdown(async move { mock_cancel_srv.cancelled().await })
            .await;
    });

    let mock_client =
        RegistryClient::new(Url::parse(&format!("http://{mock_addr}")).unwrap(), true).unwrap();

    // Redirect MUST NOT be followed (returns HttpStatus 302 directly).
    let redirect_err = mock_client
        .fetch_entries_paginated(&owner_sk, &gid, 0)
        .await
        .expect_err("302 redirect must not be followed");
    assert_eq!(redirect_err.http_status(), Some(302));

    // >8 MiB response MUST fail closed!
    let oversize_err = mock_client
        .fetch_device_wrap(&owner_sk, &gid, 1, 1, &owner_sk.public_key())
        .await
        .expect_err(">8 MiB response body must fail closed");
    assert!(
        oversize_err.to_string().contains("exceeds")
            || oversize_err.to_string().contains("exceeded"),
        "expected size-cap error, got: {oversize_err}"
    );

    mock_cancel.cancel();
    let _ = mock_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_live_registry_rejects_truncated_log_rollback_preserves_registry_url_and_accepts_rotate_owner()
 {
    use std::collections::BTreeSet;

    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_cli::registry_client::{RegistryClient, WrapUpload};
    use hogman_dag::{
        DirectorySnapshot, EmitCheckpointOp, Gmk, LogOp, PROTOCOL_VERSION, RecoveryPhrase,
        RotateOwnerOp, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_owner_rotate, wrap_gmk,
    };

    let tmp = make_temp_dir("rollback-pin");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let dave_dir = tmp.join("dave");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // 1. Owner initializes pen (seq=1), onboards Bob (seq=2) and Charlie (seq=3), creates a
    //    subpen (seq=4), and kicks Bob (seq=5, RevokeDevice(Bob), gmk_epoch=2).
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "rbpen",
            "--handle",
            "alice",
            "--name",
            "Rollback Pin Pen",
            "--client-only",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let recovery_phrase_str = init_json["recovery_phrase"].as_str().unwrap().to_owned();
    let gid = GroupId::from_hex(&gid_hex).unwrap();

    // Onboard Bob (seq=2)
    let inv_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "rbpen",
        ],
        None,
    )
    .await;
    let bob_token = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            &reg_url,
            "--handle",
            "bob",
            "--stdin",
        ],
        Some(&format!("{bob_token}\n")),
    )
    .await;
    let bob_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    let bob_code = join_bob["verify_code"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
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
            "--group-id",
            &gid_hex,
        ],
        None,
    )
    .await;

    // Onboard Charlie (seq=3)
    let inv_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "rbpen",
        ],
        None,
    )
    .await;
    let charlie_token = inv_charlie["invite_token_oob"].as_str().unwrap().to_owned();
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            &reg_url,
            "--handle",
            "charlie",
            "--stdin",
        ],
        Some(&format!("{charlie_token}\n")),
    )
    .await;
    let charlie_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();
    let charlie_code = join_charlie["verify_code"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
            &charlie_code,
            "--yes",
        ],
        None,
    )
    .await;

    // Create subpens `ops` (seq=4) and `ops2` (seq=5), then kick Bob (seq=6, RevokeDevice(Bob)).
    for sp in ["ops", "ops2"] {
        let target = format!("rbpen/{sp}");
        let _ = run_hogman_json(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "--json",
                "subpen",
                "create",
                &target,
            ],
            None,
        )
        .await;
    }
    let kick_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "rbpen",
            "--device",
            &bob_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert_eq!(kick_bob["entry_seq"], 6);
    assert_eq!(kick_bob["gmk_epoch"], 2);

    // Charlie syncs cleanly to seq=6 (persisting RevokeDevice(Bob) + head_seq=6 pin).
    let charlie_sync_6 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
        ],
        None,
    )
    .await;
    assert_eq!(charlie_sync_6["head_seq"], 6);
    assert_eq!(charlie_sync_6["gmk_epoch"], 2);
    assert_eq!(charlie_sync_6["gmk_unwrap_ok"], true);

    // Prepare a real Step-2 InviteSubmission from Dave so Owner's `hogman approve` passes
    // Step-2 verification and reaches `sync_authority_state_from_registry` against the rogue registry.
    let inv_dave = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "invite",
            "--pen",
            "rbpen",
        ],
        None,
    )
    .await;
    let dave_iid_hex = inv_dave["invite_id"].as_str().unwrap().to_owned();
    let dave_token = inv_dave["invite_token_oob"].as_str().unwrap().to_owned();
    let _ = run_hogman_json(
        &dave_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            &reg_url,
            "--handle",
            "dave",
            "--stdin",
        ],
        Some(&format!("{dave_token}\n")),
    )
    .await;

    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let owner_sk_bytes: [u8; 32] = owner_kc
        .load_secret(&KeychainSlot::owner_key(gid))
        .unwrap()
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let owner_sk = Ed25519SecretKey::from_bytes(owner_sk_bytes);
    let honest_client = RegistryClient::new(registry.public_url().clone(), true).unwrap();
    let dave_iid_arr: [u8; 16] = hex::decode(&dave_iid_hex).unwrap().try_into().unwrap();
    let dave_iid = InviteId(dave_iid_arr);
    let dave_sub = honest_client
        .get_invite_submission(&owner_sk, &gid, &dave_iid)
        .await
        .expect("fetch Dave Step-2 submission");
    let dave_sub_hex = hex::encode(dave_sub.to_canonical_cbor().unwrap());

    // 2. Build a rogue/compromised mock registry serving a TRUNCATED log (seqs 1..=5 ONLY,
    //    cutting off RevokeDevice(Bob) at seq 6!).
    let mut owner_store_snap = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_state_6 = owner_store_snap
        .load_pen_authority_log(&gid)
        .unwrap()
        .expect("owner authority log at seq 6");
    assert_eq!(owner_state_6.head_seq(), 6);
    let seq6_hash = owner_state_6.head_hash();
    let seq5_hash = owner_state_6.entry_hash(5).unwrap();
    let truncated_entries_json: Vec<Value> = (1..=5u64)
        .map(|seq| {
            let e = owner_state_6.entry(seq).unwrap();
            serde_json::json!({
                "seq": seq,
                "owner_epoch": e.body.owner_epoch,
                "entry_hash": e.entry_hash().unwrap().to_hex(),
                "is_spine": seq == 1,
                "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
            })
        })
        .collect();
    let rogue_entries_body = serde_json::to_vec(&serde_json::json!({
        "group_id": gid_hex,
        "head_seq": 5,
        "head_hash": seq5_hash.to_hex(),
        "owner_epoch": 1,
        "recovery_epoch": 1,
        "gmk_epoch": 1,
        "frozen": false,
        "plan_tier": "free",
        "pinned_relay_url": "https://relay1.hogman.example",
        "allowed_relay_urls": ["https://relay1.hogman.example"],
        "entries": truncated_entries_json,
        "has_more": false,
        "next_since_seq": 5,
    }))
    .unwrap();
    let rogue_invite_body = serde_json::to_vec(&serde_json::json!({
        "invite_id": dave_iid_hex,
        "expires_at": 4_000_000_000i64,
        "submitted": true,
        "submission_cbor_hex": dave_sub_hex,
    }))
    .unwrap();

    let rogue_entries_arc = Arc::new(rogue_entries_body);
    let rogue_invite_arc = Arc::new(rogue_invite_body);
    let rogue_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get({
                let body = rogue_entries_arc.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}",
            get({
                let body = rogue_invite_arc.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        );
    let rogue_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let rogue_url = format!("http://{rogue_addr}");
    let rogue_cancel = CancellationToken::new();
    let rogue_cancel_srv = rogue_cancel.clone();
    let rogue_task = tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_app)
            .with_graceful_shutdown(async move { rogue_cancel_srv.cancelled().await })
            .await;
    });

    // 3. Member `hogman sync` against rogue truncated registry MUST fail closed AND preserve
    //    local authority log (RevokeDevice evidence), pinned (head_seq, head_hash), and registry_url!
    let charlie_log_path = charlie_dir.join("logs").join(format!("{gid_hex}.json"));
    let charlie_log_before = std::fs::read(&charlie_log_path).unwrap();
    let (charlie_trunc_ok, _, charlie_trunc_err) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !charlie_trunc_ok,
        "member `hogman sync` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        charlie_trunc_err.contains("rollback"),
        "expected rollback diagnostic on member sync, got: {charlie_trunc_err}"
    );
    assert_eq!(
        std::fs::read(&charlie_log_path).unwrap(),
        charlie_log_before,
        "local authority log on disk (with RevokeDevice) MUST NOT be overwritten on rejected sync"
    );
    let charlie_store_after = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_after = charlie_store_after.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_after.head_seq, 6);
    assert_eq!(charlie_rec_after.head_hash, seq6_hash);
    assert_eq!(
        charlie_rec_after.registry_url,
        *registry.public_url(),
        "one-off --registry must not mutate stored registry_url"
    );

    // 4. L3 check: one-off `--registry` on an honest alternate URL (`localhost` alias) does NOT
    //    mutate stored `rec.registry_url`, whereas `--registry <url> --save-registry` DOES persist it.
    let alt_honest_url = Url::parse(&format!(
        "http://localhost:{}",
        registry.public_url().port().unwrap()
    ))
    .unwrap();
    let sync_one_off = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            alt_honest_url.as_str().trim_end_matches('/'),
        ],
        None,
    )
    .await;
    assert_eq!(sync_one_off["gmk_unwrap_ok"], true);
    let charlie_after_one_off = ClientStore::open(charlie_dir.clone()).unwrap();
    assert_eq!(
        charlie_after_one_off.get_pen(&gid).unwrap().registry_url,
        *registry.public_url(),
        "one-off --registry without --save-registry MUST NOT overwrite persisted registry_url"
    );
    let sync_saved_reg = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            alt_honest_url.as_str().trim_end_matches('/'),
            "--save-registry",
        ],
        None,
    )
    .await;
    assert_eq!(sync_saved_reg["gmk_unwrap_ok"], true);
    let charlie_after_save_reg = ClientStore::open(charlie_dir.clone()).unwrap();
    assert_eq!(
        charlie_after_save_reg.get_pen(&gid).unwrap().registry_url,
        alt_honest_url,
        "--registry with --save-registry MUST persist updated registry_url"
    );

    // 5. Owner `hogman approve` AND `hogman kick` against rogue truncated registry MUST fail
    //    closed without erasing local authority log (RevokeDevice evidence) or pending bind_key!
    let owner_log_path = owner_dir.join("logs").join(format!("{gid_hex}.json"));
    let owner_log_before = std::fs::read(&owner_log_path).unwrap();
    {
        let mut owner_store = ClientStore::open(owner_dir.clone()).unwrap();
        let mut rec = owner_store.get_pen(&gid).unwrap().clone();
        rec.registry_url = Url::parse(&rogue_url).unwrap();
        owner_store.upsert_pen(rec).unwrap();
    }

    let dave_pk_hex = dave_sub.device_pubkey.to_hex();
    let (owner_approve_ok, _, owner_approve_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "rbpen",
            "--invite-id",
            &dave_iid_hex,
            "--device",
            &dave_pk_hex,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !owner_approve_ok,
        "owner `hogman approve` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        owner_approve_err.contains("rollback"),
        "expected rollback diagnostic on owner approve, got: {owner_approve_err}"
    );
    assert_eq!(
        std::fs::read(&owner_log_path).unwrap(),
        owner_log_before,
        "owner authority log on disk MUST remain intact after rejected approve"
    );

    let (owner_kick_ok, _, owner_kick_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "rbpen",
            "--device",
            &charlie_pk_hex,
            "--confirm",
        ],
        None,
    )
    .await;
    assert!(
        !owner_kick_ok,
        "owner `hogman kick` MUST fail closed on truncated intra-epoch log!"
    );
    assert!(
        owner_kick_err.contains("rollback"),
        "expected rollback diagnostic on owner kick, got: {owner_kick_err}"
    );
    assert_eq!(
        std::fs::read(&owner_log_path).unwrap(),
        owner_log_before,
        "owner authority log on disk MUST remain intact after rejected kick"
    );
    let owner_store_after_rogue = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_rec_after_rogue = owner_store_after_rogue.get_pen(&gid).unwrap();
    assert_eq!(owner_rec_after_rogue.head_seq, 6);
    assert_eq!(owner_rec_after_rogue.head_hash, seq6_hash);
    assert!(
        owner_store_after_rogue
            .load_pending_invite(&gid, &dave_iid)
            .unwrap()
            .is_some(),
        "rejected approve must not delete pending invite record"
    );

    // 6. Genuine `RotateOwner` (owner_epoch 1 -> 2, rolling back to seq=3 so RotateOwner is
    //    seq=4 and post-recovery EmitCheckpoint is seq=5 < pinned head_seq=6!) committed to the
    //    live registry MUST be accepted cleanly by Charlie's `hogman sync`!
    let rec_phrase = RecoveryPhrase::parse(&recovery_phrase_str).unwrap();
    let rec_secrets = rec_phrase.derive_secrets();
    let sk_recovery = rec_secrets.sk_recovery();
    let pk_recovery = rec_secrets.pk_recovery();
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let seq3_hash = owner_state_6.entry_hash(3).unwrap();
    let dir_epoch2 = DirectorySnapshot {
        pen_name: "Rollback Pin Pen".to_owned(),
        pen_slug: "rbpen".to_owned(),
        ..Default::default()
    };
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 4,
        prev_hash: seq3_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 3,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 3,
            key_commit: compute_key_commit(&gid, 2, 3, &new_gmk),
            recovery_wrap: wrap_gmk(
                &new_gmk,
                owner_state_6.ek_recovery(),
                &gid,
                2,
                3,
                &pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &new_gmk,
                &gid,
                2,
                3,
                4,
                &new_owner_sk.public_key(),
                &dir_epoch2,
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                sk_recovery,
                &gid,
                2,
                &new_owner_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                sk_recovery,
                gid,
                2,
                1,
                3,
                *owner_state_6.entry_hash(3).unwrap().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(sk_recovery)
    .unwrap();

    // Build rotated GMK wraps for all 3 devices active at rollback_to_seq=3 (owner, bob, charlie).
    let mut rotate_wraps = Vec::new();
    for seq in 1..=3u64 {
        let e = owner_state_6.entry(seq).unwrap();
        let (dev_pk, dev_ek) = match &e.body.op {
            LogOp::Genesis(g) => (g.initial_device_pubkey, &g.initial_device_ek),
            LogOp::AddDevice(a) => (a.device_pubkey, &a.device_ek),
            other => panic!("unexpected op at seq {seq}: {other:?}"),
        };
        let w = wrap_gmk(&new_gmk, dev_ek, &gid, 2, 3, &dev_pk).unwrap();
        rotate_wraps.push(WrapUpload::from_wrapped_gmk(2, 3, &dev_pk, &w).unwrap());
    }
    let rot_commit = honest_client
        .append_entry(sk_recovery, &gid, &rotate_entry, None, &rotate_wraps)
        .await
        .expect("commit genuine RotateOwner to live registry");
    assert_eq!(rot_commit.seq, 4);
    assert_eq!(rot_commit.owner_epoch, 2);
    assert_eq!(rot_commit.gmk_epoch, 3);

    // New owner emits post-recovery EmitCheckpoint at seq=5 (still < Charlie's old head_seq=6!).
    let mut post_rot_state = owner_state_6.clone();
    post_rot_state
        .apply_entry(rotate_entry.clone(), None)
        .unwrap();
    let cp_blob = post_rot_state.build_checkpoint_blob().unwrap();
    let cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: gid,
        seq: 5,
        prev_hash: post_rot_state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&new_owner_sk)
    .unwrap();
    let cp_commit = honest_client
        .append_entry(&new_owner_sk, &gid, &cp_entry, Some(&cp_blob), &[])
        .await
        .expect("commit post-RotateOwner EmitCheckpoint");
    assert_eq!(cp_commit.seq, 5);
    assert_eq!(cp_commit.owner_epoch, 2);

    // Charlie (previously pinned at owner_epoch=1, head_seq=6) syncs cleanly into
    // owner_epoch=2, head_seq=5 (< 6) and unwraps the new epoch-2 GMK!
    let charlie_sync_rot = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
        ],
        None,
    )
    .await;
    assert_eq!(charlie_sync_rot["owner_epoch"], 2);
    assert_eq!(charlie_sync_rot["head_seq"], 5);
    assert_eq!(charlie_sync_rot["gmk_epoch"], 3);
    assert_eq!(charlie_sync_rot["gmk_unwrap_ok"], true);
    let mut charlie_store_rot = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_rot = charlie_store_rot.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_rot.owner_epoch, 2);
    assert_eq!(charlie_rec_rot.min_owner_epoch, 2);
    assert_eq!(charlie_rec_rot.head_seq, 5);
    assert_eq!(charlie_rec_rot.head_hash, cp_entry.entry_hash().unwrap());
    // Persisted post-RotateOwner authority log reloads cleanly from disk!
    let charlie_reloaded = charlie_store_rot
        .load_pen_authority_log(&gid)
        .expect("reload post-RotateOwner log from disk")
        .expect("log file present");
    assert_eq!(charlie_reloaded.owner_epoch(), 2);
    assert_eq!(charlie_reloaded.head_seq(), 5);

    // After advancing to owner_epoch=2, the rogue epoch-1 registry MUST still be rejected!
    let (charlie_downgrade_ok, _, _) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &gid_hex,
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !charlie_downgrade_ok,
        "replaying epoch-1 log after advancing to owner_epoch=2 MUST fail closed"
    );

    rogue_cancel.cancel();
    let _ = rogue_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cli_live_registry_directory_shares_hostd_init_config_and_rollback_pin() {
    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;

    let tmp = make_temp_dir("dir-shares-hostd");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let charlie_dir = tmp.join("charlie");
    let registry = MockRegistry::start().await;
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // 1. Owner: `hogman init`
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
            "--name",
            "My Farm",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    let group_id_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let genesis_hash_hex = init_json["genesis_hash"].as_str().unwrap().to_owned();
    let pk_owner_hex = init_json["pk_owner"].as_str().unwrap().to_owned();
    let gid = GroupId::from_hex(&group_id_hex).unwrap();

    // 2. Onboard Bob as server (`--server`) and approve with 6-digit verify code + `--confirm-server`.
    let inv_bob = run_hogman_json(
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
    let bob_token = inv_bob["invite_token_oob"].as_str().unwrap().to_owned();
    let join_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            reg_url,
            "--handle",
            "host1",
            "--device-name",
            "nas-box",
            "--server",
            "--stdin",
        ],
        Some(&format!("{bob_token}\n")),
    )
    .await;
    let bob_pk_hex = join_bob["device_pubkey"].as_str().unwrap().to_owned();
    let bob_code = join_bob["verify_code"].as_str().unwrap().to_owned();

    let approve_bob = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &bob_code,
            "--yes",
            "--confirm-server",
        ],
        None,
    )
    .await;
    assert_eq!(approve_bob["approved_device_pubkey"], bob_pk_hex);
    assert_eq!(approve_bob["is_host"], true);
    assert_eq!(approve_bob["directory_published"], true);
    assert_eq!(approve_bob["directory_seq"], 1);

    // 3. Onboard Charlie as regular member.
    let inv_charlie = run_hogman_json(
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
    let charlie_token = inv_charlie["invite_token_oob"].as_str().unwrap().to_owned();
    let join_charlie = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--registry",
            reg_url,
            "--handle",
            "charlie",
            "--stdin",
        ],
        Some(&format!("{charlie_token}\n")),
    )
    .await;
    let charlie_pk_hex = join_charlie["device_pubkey"].as_str().unwrap().to_owned();
    let charlie_code = join_charlie["verify_code"].as_str().unwrap().to_owned();

    let approve_charlie = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "myfarm",
            &charlie_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(approve_charlie["directory_published"], true);
    assert_eq!(approve_charlie["directory_seq"], 2);

    // 4. Bob syncs so Bob has verified Layer-0 state and `pen_slug == "myfarm"`.
    let sync_bob = run_hogman_json(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_bob["gmk_unwrap_ok"], true);
    assert_eq!(sync_bob["directory_seq"], 2);

    // 5. Owner creates Sub-Pen `dev` (publishes directory dir_seq = 3).
    let subpen_dev = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "create",
            "myfarm/dev",
        ],
        None,
    )
    .await;
    assert_eq!(subpen_dev["directory_seq"], 3);

    // 6. Owner `share add` rejects non-host pubkey fail-closed.
    let (bad_share_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--host-pubkey",
            &charlie_pk_hex,
        ],
        None,
    )
    .await;
    assert!(
        !bad_share_ok,
        "share add targeting non-host device MUST fail closed"
    );

    // 7. Owner adds root share `photos` (dir_seq = 4) and Sub-Pen share `git` under `dev` (dir_seq = 5).
    let share_photos = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "photos",
            "--host-pubkey",
            &bob_pk_hex,
            "--display-name",
            "Family Photos",
        ],
        None,
    )
    .await;
    assert_eq!(share_photos["share_key"], "photos--myfarm");
    assert_eq!(share_photos["fqdn"], "photos--myfarm.p.hogpen.network");
    assert_eq!(share_photos["host_pubkey"], bob_pk_hex);
    assert_eq!(share_photos["dir_seq"], 4);
    assert_eq!(share_photos["registry_synced"], true);

    let share_git = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "add",
            "--pen",
            "myfarm",
            "--share",
            "git",
            "--subpen",
            "dev",
            "--host-pubkey",
            &bob_pk_hex,
        ],
        None,
    )
    .await;
    assert_eq!(share_git["share_key"], "git--dev--myfarm");
    assert_eq!(share_git["fqdn"], "git--dev--myfarm.p.hogpen.network");
    assert_eq!(share_git["dir_seq"], 5);

    // Capture the signed dir_seq=5 CBOR from registry for the rollback-rejection test below.
    let captured_dir_seq5_cbor = registry
        .get_directory_snapshot(&gid)
        .expect("dir_seq=5 stored on registry");

    // 8. Member Charlie runs `hogman sync` and discovers shares, FQDN, host_pubkey, member handle & Sub-Pen!
    let sync_charlie_1 = run_hogman_json(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--group-id",
            &group_id_hex,
        ],
        None,
    )
    .await;
    assert_eq!(sync_charlie_1["gmk_unwrap_ok"], true);
    assert_eq!(sync_charlie_1["directory_seq"], 5);

    let charlie_list_1 = run_hogman_json(
        &charlie_dir,
        &["--json", "share", "list", "--pen", "myfarm"],
        None,
    )
    .await;
    let listed_1 = charlie_list_1["shares"].as_array().unwrap();
    assert_eq!(listed_1.len(), 2);
    let photos_entry = listed_1
        .iter()
        .find(|s| s["share_key"] == "photos--myfarm")
        .expect("Charlie must discover photos--myfarm");
    assert_eq!(photos_entry["fqdn"], "photos--myfarm.p.hogpen.network");
    assert_eq!(photos_entry["host_pubkey"], bob_pk_hex);
    assert_eq!(photos_entry["display_name"], "Family Photos");

    let git_entry = listed_1
        .iter()
        .find(|s| s["share_key"] == "git--dev--myfarm")
        .expect("Charlie must discover git--dev--myfarm");
    assert_eq!(git_entry["fqdn"], "git--dev--myfarm.p.hogpen.network");
    assert_eq!(git_entry["host_pubkey"], bob_pk_hex);
    assert_eq!(git_entry["subpen_slug"], "dev");

    // Verify Charlie's decrypted directory also carries Bob's member handle `host1` & Sub-Pen `dev`.
    let charlie_store_1 = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_dir_snap = charlie_store_1
        .get_pen(&gid)
        .unwrap()
        .directory
        .as_ref()
        .expect("Charlie has decrypted directory");
    let bob_pk = Ed25519PublicKey::from_hex(&bob_pk_hex).unwrap();
    assert_eq!(
        charlie_dir_snap
            .members
            .get(&bob_pk)
            .map(|m| m.handle.as_str()),
        Some("host1")
    );
    assert!(charlie_dir_snap.subpens.values().any(|sp| sp.slug == "dev"));

    // 9. Owner removes `photos` (dir_seq = 6); Charlie syncs and sees removal!
    let remove_photos = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "remove",
            "--pen",
            "myfarm",
            "--share",
            "photos",
        ],
        None,
    )
    .await;
    assert_eq!(remove_photos["share_key"], "photos--myfarm");
    assert_eq!(remove_photos["dir_seq"], 6);
    assert_eq!(remove_photos["registry_synced"], true);

    let sync_charlie_2 = run_hogman_json(
        &charlie_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "myfarm"],
        None,
    )
    .await;
    assert_eq!(sync_charlie_2["directory_seq"], 6);

    let charlie_list_2 = run_hogman_json(
        &charlie_dir,
        &["--json", "share", "list", "--pen", "myfarm"],
        None,
    )
    .await;
    let listed_2 = charlie_list_2["shares"].as_array().unwrap();
    assert_eq!(listed_2.len(), 1);
    assert_eq!(listed_2[0]["share_key"], "git--dev--myfarm");

    // 10. Host Bob runs `hogman hostd init-config` -> writes 0600 key + valid 0600 hostd.json
    //     WITHOUT leaking the 64-hex host secret key to stdout!
    let hostd_cfg_path = tmp.join("hostd-out").join("hostd.json");
    let hostd_key_path = tmp.join("hostd-out").join("hostd.key");
    let acme_dir = tmp.join("hostd-out").join("acme");

    let (init_cfg_ok, init_cfg_stdout, init_cfg_stderr) = run_hogman(
        &bob_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "hostd",
            "init-config",
            "--pen",
            "myfarm",
            "--out",
            hostd_cfg_path.to_str().unwrap(),
            "--key-out",
            hostd_key_path.to_str().unwrap(),
            "--acme-ns1",
            "https://ns1.example.net",
            "--acme-storage-dir",
            acme_dir.to_str().unwrap(),
            "--acme-contact",
            "mailto:ops@example.net",
            "--bind-addr",
            "127.0.0.1:0",
        ],
        None,
    )
    .await;
    assert!(
        init_cfg_ok,
        "hostd init-config failed:\nstdout:\n{init_cfg_stdout}\nstderr:\n{init_cfg_stderr}"
    );
    let init_cfg_json: Value = serde_json::from_str(&init_cfg_stdout).unwrap();
    assert_eq!(init_cfg_json["group_id"], group_id_hex);
    assert_eq!(init_cfg_json["host_pubkey"], bob_pk_hex);
    assert_eq!(init_cfg_json["host_active_verified"], true);
    assert_eq!(init_cfg_json["acme_enabled"], true);

    let key_file_hex = std::fs::read_to_string(&hostd_key_path)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(key_file_hex.len(), 64);
    assert!(
        !init_cfg_stdout.contains(&key_file_hex),
        "hostd init-config stdout MUST NEVER leak the host secret key seed!"
    );
    assert!(
        !init_cfg_stderr.contains(&key_file_hex),
        "hostd init-config stderr MUST NEVER leak the host secret key seed!"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = std::fs::metadata(&hostd_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let cfg_mode = std::fs::metadata(&hostd_cfg_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            key_mode, 0o600,
            "hostd.key must have strict 0600 permissions"
        );
        assert_eq!(
            cfg_mode, 0o600,
            "hostd.json must have strict 0600 permissions"
        );
    }

    // Load & validate the generated hostd.json directly with real `hogman-hostd`!
    let loaded_hostd_cfg = hogman_hostd::config::HostdConfig::load_from_file(&hostd_cfg_path)
        .expect("generated hostd.json must validate cleanly with hogman_hostd::HostdConfig");
    assert_eq!(loaded_hostd_cfg.group_id, gid);
    assert_eq!(
        loaded_hostd_cfg.pinned_genesis_hash,
        Some(EntryHash::from_hex(&genesis_hash_hex).unwrap())
    );
    assert_eq!(
        loaded_hostd_cfg.pinned_pk_owner,
        Some(Ed25519PublicKey::from_hex(&pk_owner_hex).unwrap())
    );
    assert!(loaded_hostd_cfg.shares.is_empty());
    assert!(loaded_hostd_cfg.acme.is_some());
    let loaded_sk = loaded_hostd_cfg.load_host_secret_key().unwrap();
    assert_eq!(loaded_sk.public_key().to_hex(), bob_pk_hex);

    // Non-host Charlie attempting `hostd init-config` without `--force` MUST fail closed!
    let (charlie_hostd_ok, _, _) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "hostd",
            "init-config",
            "--pen",
            "myfarm",
            "--out",
            tmp.join("charlie-hostd.json").to_str().unwrap(),
            "--key-out",
            tmp.join("charlie-hostd.key").to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert!(
        !charlie_hostd_ok,
        "non-host device running hostd init-config without --force MUST fail closed"
    );

    // 11. Directory Rollback Refusal (fail-closed):
    //     Stand up a rogue registry serving the real current /entries + real /wraps +
    //     the STALE captured dir_seq=5 CBOR (which still contained removed `photos--myfarm`).
    let real_entries_snap = registry.entries_snapshot_json(gid, 0).unwrap();
    let real_entries_bytes = Arc::new(serde_json::to_vec(&real_entries_snap).unwrap());
    let charlie_pk = Ed25519PublicKey::from_hex(&charlie_pk_hex).unwrap();
    let charlie_wrap_bytes = Arc::new(
        registry
            .get_wrap_blob(hogman_dag::WrapBlobKey::new(gid, 1, 1, charlie_pk))
            .unwrap(),
    );
    let stale_dir_bytes = Arc::new(captured_dir_seq5_cbor);

    let rogue_app = Router::new()
        .route(
            "/v2/pens/{group_id}/entries",
            get({
                let body = real_entries_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/json")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}",
            get({
                let body = charlie_wrap_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/cbor")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/v2/pens/{group_id}/directory",
            get({
                let body = stale_dir_bytes.clone();
                move || {
                    let body = body.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/cbor")],
                            (*body).clone(),
                        )
                            .into_response()
                    }
                }
            }),
        );
    let rogue_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    let rogue_url = format!("http://{rogue_addr}");
    let rogue_cancel = CancellationToken::new();
    let rogue_cancel_srv = rogue_cancel.clone();
    let rogue_task = tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_app)
            .with_graceful_shutdown(async move { rogue_cancel_srv.cancelled().await })
            .await;
    });

    let (rollback_ok, _, rollback_stderr) = run_hogman(
        &charlie_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "myfarm",
            "--registry",
            &rogue_url,
        ],
        None,
    )
    .await;
    assert!(
        !rollback_ok,
        "sync receiving rolled-back directory dir_seq=5 (< pinned 6) MUST fail closed"
    );
    assert!(
        rollback_stderr.contains("directory rollback detected"),
        "expected directory rollback diagnostic, got stderr: {rollback_stderr}"
    );

    // Verify Charlie's ClientStore preserved directory_seq == 6 and did NOT resurrect `photos--myfarm`.
    let charlie_store_after = ClientStore::open(charlie_dir.clone()).unwrap();
    let charlie_rec_after = charlie_store_after.get_pen(&gid).unwrap();
    assert_eq!(charlie_rec_after.directory_seq, 6);
    assert!(
        !charlie_rec_after
            .directory
            .as_ref()
            .unwrap()
            .shares
            .contains_key("photos--myfarm"),
        "rolled-back directory MUST NOT resurrect removed share"
    );

    rogue_cancel.cancel();
    let _ = rogue_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_offline_init_pen_register_with_admission_voucher_file_and_hostd_config() {
    let tmp = make_temp_dir("voucher-pen-register");
    let owner_dir = tmp.join("owner");
    let owner_stdin_dir = tmp.join("owner-stdin");
    let registry = MockRegistry::start().await;
    registry.set_require_admission_voucher(true);
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // 1. Offline init prints both `group_id` and `pen` (and `pen_slug`) cleanly for staging scripts!
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--json",
            "init",
            "--offline",
            "--pen",
            "stagepen-k7m2",
            "--handle",
            "alice",
            "--server",
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    assert_eq!(init_json["pen"], "stagepen-k7m2");
    assert_eq!(init_json["pen_slug"], "stagepen-k7m2");
    assert_eq!(init_json["registry_synced"], false);
    let gid = GroupId::from_hex(&gid_hex).unwrap();

    // Registering WITHOUT a voucher against a voucher-enforcing registry MUST fail closed (403).
    let (no_voucher_ok, _, no_voucher_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "pen",
            "register",
            "stagepen-k7m2",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(
        !no_voucher_ok,
        "pen register without voucher must fail closed"
    );
    assert!(no_voucher_err.contains("403"), "stderr: {no_voucher_err}");

    // 2. Mint signed voucher for (group_id, stagepen-k7m2, free) into a regular file.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let voucher = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: gid_hex.clone(),
        pen_slug: "stagepen-k7m2".to_owned(),
        tier: "free".to_owned(),
        issued_at: now - 5,
        expires_at: now + 900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "de".repeat(64),
    };
    let voucher_path = tmp.join("voucher.json");
    std::fs::write(&voucher_path, serde_json::to_vec_pretty(&voucher).unwrap()).unwrap();

    // 3. `hogman pen register <slug> --registry <url> --admission-voucher-file <path> --json`
    let reg_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "pen",
            "register",
            "stagepen-k7m2",
            "--registry",
            reg_url,
            "--admission-voucher-file",
            voucher_path.to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert_eq!(reg_json["group_id"], gid_hex);
    assert_eq!(reg_json["pen"], "stagepen-k7m2");
    assert_eq!(reg_json["pen_slug"], "stagepen-k7m2");
    assert_eq!(reg_json["registry_synced"], true);
    assert_eq!(reg_json["has_admission_voucher"], true);
    assert_eq!(reg_json["dir_seq"], 1);

    // Verify POST /v2/pens captured exact admission_voucher and initial directory was published!
    assert_eq!(registry.pen_admission_voucher(gid), Some(voucher.clone()));
    assert!(
        registry.get_directory_snapshot(&gid).is_some(),
        "pen register must publish initial SignedDirectorySnapshot"
    );

    // Verify PenClientRecord persisted admission_voucher and registry_url!
    let store = ClientStore::open(owner_dir.clone()).unwrap();
    let rec = store.get_pen(&gid).unwrap();
    assert_eq!(rec.admission_voucher, Some(voucher.clone()));
    assert_eq!(
        rec.registry_url.as_str().trim_end_matches('/'),
        reg_url.trim_end_matches('/')
    );

    // 4. Verify `hogman hostd init-config` writes the exact admission_voucher into hostd.json!
    let hostd_cfg_path = tmp.join("hostd.json");
    let hostd_key_path = tmp.join("hostd.key");
    let _hostd_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "hostd",
            "init-config",
            "--pen",
            "stagepen-k7m2",
            "--out",
            hostd_cfg_path.to_str().unwrap(),
            "--key-out",
            hostd_key_path.to_str().unwrap(),
        ],
        None,
    )
    .await;
    let hostd_doc: Value =
        serde_json::from_slice(&std::fs::read(&hostd_cfg_path).unwrap()).unwrap();
    let cfg_voucher: SignupAdmissionVoucher =
        serde_json::from_value(hostd_doc["admission_voucher"].clone()).unwrap();
    assert_eq!(cfg_voucher, voucher);

    // 5. Verify `--admission-voucher-file -` (stdin) works identically!
    let init_stdin = run_hogman_json(
        &owner_stdin_dir,
        &[
            "--json",
            "init",
            "--offline",
            "--pen",
            "paidfarm",
            "--handle",
            "alice",
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let gid2_hex = init_stdin["group_id"].as_str().unwrap().to_owned();
    let gid2 = GroupId::from_hex(&gid2_hex).unwrap();
    let voucher2 = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: gid2_hex.clone(),
        pen_slug: "paidfarm".to_owned(),
        tier: "paid".to_owned(),
        issued_at: now - 5,
        expires_at: now + 900,
        nonce: "fedcba9876543210fedcba9876543210".to_owned(),
        signature_hex: "ef".repeat(64),
    };
    let voucher2_json = serde_json::to_string(&voucher2).unwrap();
    let reg2_json = run_hogman_json(
        &owner_stdin_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "pen",
            "register",
            "paidfarm",
            "--registry",
            reg_url,
            "--admission-voucher-file",
            "-",
        ],
        Some(&voucher2_json),
    )
    .await;
    assert_eq!(reg2_json["plan_tier"], "paid");
    assert_eq!(registry.pen_admission_voucher(gid2), Some(voucher2));

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_init_and_pen_register_with_claim_code_signup_adopts_free_slug_and_voucher() {
    use axum::Json;
    use axum::Router;
    use axum::routing::post;
    use std::sync::Mutex;

    let tmp = make_temp_dir("claim-code-signup");
    let registry = MockRegistry::start().await;
    registry.set_require_admission_voucher(true);
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    // Start loopback mock signup server implementing `POST /api/v2/admit-pen` byte-for-byte
    // with `deploy/signup/v2_admission.go`.
    let captured_reqs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_reqs);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signup_app = Router::new().route(
        "/api/v2/admit-pen",
        post(move |Json(req): Json<Value>| {
            let captured = Arc::clone(&captured_srv);
            async move {
                captured.lock().unwrap().push(req.clone());
                let code = req["code"].as_str().unwrap_or("");
                let gid = req["group_id"].as_str().unwrap_or("");
                let base_pen = req["pen"].as_str().unwrap_or("");
                let _email = req["email"].as_str().unwrap_or("");
                if code != "PIG-AAAA-BBBB" && code != "PIG-CCCC-DDDD" {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({ "error": "invalid sign-up code" })),
                    );
                }
                let assigned_pen = format!("{base_pen}-k7m2");
                let voucher = SignupAdmissionVoucher {
                    version: "v1".to_owned(),
                    group_id: gid.to_owned(),
                    pen_slug: assigned_pen.clone(),
                    tier: "free".to_owned(),
                    issued_at: now - 5,
                    expires_at: now + 900,
                    nonce: "0123456789abcdef0123456789abcdef".to_owned(),
                    signature_hex: "aa".repeat(64),
                };
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "ok": true,
                        "group_id": gid,
                        "pen": assigned_pen,
                        "tier": "free",
                        "vanity": false,
                        "voucher": voucher,
                    })),
                )
            }
        }),
    );
    let signup_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let signup_addr = signup_listener.local_addr().unwrap();
    let signup_url = format!("http://{signup_addr}");
    let signup_cancel = CancellationToken::new();
    let signup_cancel_srv = signup_cancel.clone();
    let signup_task = tokio::spawn(async move {
        let _ = axum::serve(signup_listener, signup_app)
            .with_graceful_shutdown(async move { signup_cancel_srv.cancelled().await })
            .await;
    });

    // 1. `hogman init` with `--claim-code-file` + `--email` + `--signup-url`
    let init_dir = tmp.join("init-claim");
    let code_file = tmp.join("claim-code.txt");
    std::fs::write(&code_file, "PIG-AAAA-BBBB\n").unwrap();

    let init_out = run_hogman_json(
        &init_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "myhouse",
            "--handle",
            "alice",
            "--server",
            "--registry",
            reg_url,
            "--claim-code-file",
            code_file.to_str().unwrap(),
            "--email",
            "Alice@Example.COM",
            "--signup-url",
            &signup_url,
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let gid1_hex = init_out["group_id"].as_str().unwrap().to_owned();
    let gid1 = GroupId::from_hex(&gid1_hex).unwrap();
    assert_eq!(init_out["pen"], "myhouse-k7m2");
    assert_eq!(init_out["pen_slug"], "myhouse-k7m2");
    assert_eq!(init_out["registry_synced"], true);
    assert_eq!(init_out["has_admission_voucher"], true);

    // Verify exact signup request JSON fields and lowercase email normalization!
    {
        let reqs = captured_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0]["code"], "PIG-AAAA-BBBB");
        assert_eq!(reqs[0]["group_id"], gid1_hex);
        assert_eq!(reqs[0]["pen"], "myhouse");
        assert_eq!(reqs[0]["email"], "alice@example.com");
    }

    // Verify PenSlugBinding was signed for the server-assigned `myhouse-k7m2` and
    // POST /v2/pens received the exact signed voucher!
    let store1 = ClientStore::open(init_dir.clone()).unwrap();
    let rec1 = store1.get_pen(&gid1).unwrap();
    assert_eq!(rec1.pen_slug, "myhouse-k7m2");
    let binding1 = rec1
        .pen_slug_binding
        .as_ref()
        .expect("pen_slug_binding signed");
    assert_eq!(binding1.pen_slug, "myhouse-k7m2");
    let reg_state1 = registry.authority_state(gid1).unwrap();
    reg_state1
        .verify_pen_slug_binding(binding1)
        .expect("PenSlugBinding must verify against Layer-0 AuthorityState");
    let reg_voucher1 = registry
        .pen_admission_voucher(gid1)
        .expect("registry captured admission_voucher");
    assert_eq!(reg_voucher1.pen_slug, "myhouse-k7m2");
    assert_eq!(reg_voucher1.group_id, gid1_hex);
    assert_eq!(rec1.admission_voucher, Some(reg_voucher1));

    // 2. `hogman init --offline` -> `hogman pen register --claim-code-stdin` adopts server-assigned
    //    `<base>-<4char>` slug, re-signs `PenSlugBinding`, and publishes updated `DirectorySnapshot`!
    let reg_dir = tmp.join("offline-then-claim");
    let off_out = run_hogman_json(
        &reg_dir,
        &[
            "--json",
            "init",
            "--offline",
            "--pen",
            "cabin",
            "--handle",
            "bob",
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let gid2_hex = off_out["group_id"].as_str().unwrap().to_owned();
    let gid2 = GroupId::from_hex(&gid2_hex).unwrap();

    let reg_out = run_hogman_json(
        &reg_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "pen",
            "register",
            "cabin",
            "--registry",
            reg_url,
            "--claim-code-stdin",
            "--email",
            "bob@example.com",
            "--signup-url",
            &signup_url,
        ],
        Some("PIG-CCCC-DDDD\n"),
    )
    .await;
    assert_eq!(reg_out["pen"], "cabin-k7m2");
    assert_eq!(reg_out["pen_slug"], "cabin-k7m2");
    assert_eq!(reg_out["has_admission_voucher"], true);

    let store2 = ClientStore::open(reg_dir.clone()).unwrap();
    let rec2 = store2.get_pen(&gid2).unwrap();
    assert_eq!(rec2.pen_slug, "cabin-k7m2");
    let binding2 = rec2.pen_slug_binding.as_ref().expect("re-signed binding");
    assert_eq!(binding2.pen_slug, "cabin-k7m2");
    registry
        .authority_state(gid2)
        .unwrap()
        .verify_pen_slug_binding(binding2)
        .expect("re-signed PenSlugBinding verifies");
    assert_eq!(
        registry.pen_admission_voucher(gid2).unwrap().pen_slug,
        "cabin-k7m2"
    );

    signup_cancel.cancel();
    let _ = signup_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_admission_voucher_and_claim_code_fail_closed_on_mismatch_symlink_and_oversized() {
    let tmp = make_temp_dir("voucher-fail-closed");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    registry.set_require_admission_voucher(true);
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--json",
            "init",
            "--offline",
            "--pen",
            "guardpen-k7m2",
            "--handle",
            "alice",
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let gid_hex = init_json["group_id"].as_str().unwrap().to_owned();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let valid_voucher = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: gid_hex,
        pen_slug: "guardpen-k7m2".to_owned(),
        tier: "free".to_owned(),
        issued_at: now - 5,
        expires_at: now + 900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "bb".repeat(64),
    };

    // 1. Mismatched group_id fails closed BEFORE touching registry.
    let mut wrong_gid = valid_voucher.clone();
    wrong_gid.group_id = "99".repeat(32);
    let wrong_gid_path = tmp.join("wrong-gid.json");
    std::fs::write(&wrong_gid_path, serde_json::to_vec(&wrong_gid).unwrap()).unwrap();
    let (ok, _, err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "guardpen-k7m2",
            "--registry",
            reg_url,
            "--admission-voucher-file",
            wrong_gid_path.to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert!(!ok, "mismatched voucher group_id MUST fail closed");
    assert!(err.contains("group_id"), "stderr: {err}");

    // 2. Mismatched pen_slug fails closed.
    let mut wrong_slug = valid_voucher.clone();
    wrong_slug.pen_slug = "otherpen-k7m2".to_owned();
    let wrong_slug_path = tmp.join("wrong-slug.json");
    std::fs::write(&wrong_slug_path, serde_json::to_vec(&wrong_slug).unwrap()).unwrap();
    let (ok, _, err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "guardpen-k7m2",
            "--registry",
            reg_url,
            "--admission-voucher-file",
            wrong_slug_path.to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert!(!ok, "mismatched voucher pen_slug MUST fail closed");
    assert!(err.contains("pen_slug"), "stderr: {err}");

    // 3. Symlinked voucher file fails closed (O_NOFOLLOW).
    let real_voucher_path = tmp.join("real-voucher.json");
    std::fs::write(
        &real_voucher_path,
        serde_json::to_vec(&valid_voucher).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        let sym_voucher_path = tmp.join("sym-voucher.json");
        std::os::unix::fs::symlink(&real_voucher_path, &sym_voucher_path).unwrap();
        let (ok, _, err) = run_hogman(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "pen",
                "register",
                "guardpen-k7m2",
                "--registry",
                reg_url,
                "--admission-voucher-file",
                sym_voucher_path.to_str().unwrap(),
            ],
            None,
        )
        .await;
        assert!(
            !ok,
            "symlinked voucher file MUST fail closed via O_NOFOLLOW"
        );
        assert!(
            err.contains("O_NOFOLLOW") || err.contains("symlink"),
            "stderr: {err}"
        );
    }

    // 4. Oversized (> 16 KiB) voucher file fails closed.
    let big_voucher_path = tmp.join("big-voucher.json");
    std::fs::write(&big_voucher_path, vec![b' '; 16 * 1024 + 1]).unwrap();
    let (ok, _, err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "guardpen-k7m2",
            "--registry",
            reg_url,
            "--admission-voucher-file",
            big_voucher_path.to_str().unwrap(),
        ],
        None,
    )
    .await;
    assert!(!ok, "oversized (>16 KiB) voucher file MUST fail closed");
    assert!(
        err.contains("size") || err.contains("limit"),
        "stderr: {err}"
    );

    // 5. Symlinked & oversized (> 256 B) claim-code files fail closed.
    let big_code_path = tmp.join("big-code.txt");
    std::fs::write(&big_code_path, "A".repeat(257)).unwrap();
    let (ok, _, err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "guardpen-k7m2",
            "--registry",
            reg_url,
            "--claim-code-file",
            big_code_path.to_str().unwrap(),
            "--email",
            "alice@example.com",
            "--signup-url",
            "http://127.0.0.1:9",
        ],
        None,
    )
    .await;
    assert!(!ok, "oversized (>256 B) claim-code file MUST fail closed");
    assert!(
        err.contains("size") || err.contains("limit"),
        "stderr: {err}"
    );

    #[cfg(unix)]
    {
        let real_code = tmp.join("real-code.txt");
        std::fs::write(&real_code, "PIG-AAAA-BBBB\n").unwrap();
        let sym_code = tmp.join("sym-code.txt");
        std::os::unix::fs::symlink(&real_code, &sym_code).unwrap();
        let (ok, _, err) = run_hogman(
            &owner_dir,
            &[
                "--allow-insecure-http",
                "pen",
                "register",
                "guardpen-k7m2",
                "--registry",
                reg_url,
                "--claim-code-file",
                sym_code.to_str().unwrap(),
                "--email",
                "alice@example.com",
                "--signup-url",
                "http://127.0.0.1:9",
            ],
            None,
        )
        .await;
        assert!(
            !ok,
            "symlinked claim-code file MUST fail closed via O_NOFOLLOW"
        );
        assert!(
            err.contains("O_NOFOLLOW") || err.contains("symlink"),
            "stderr: {err}"
        );
    }

    // 6. Redirect (302) from signup server fails closed without following redirects!
    let redir_app = axum::Router::new().route(
        "/api/v2/admit-pen",
        axum::routing::post(|| async {
            (
                StatusCode::FOUND,
                [(header::LOCATION, "http://127.0.0.1:9/evil")],
            )
        }),
    );
    let redir_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_url = format!("http://{redir_addr}");
    let redir_cancel = CancellationToken::new();
    let redir_cancel_srv = redir_cancel.clone();
    let redir_task = tokio::spawn(async move {
        let _ = axum::serve(redir_listener, redir_app)
            .with_graceful_shutdown(async move { redir_cancel_srv.cancelled().await })
            .await;
    });

    let (ok, _, err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "guardpen-k7m2",
            "--registry",
            reg_url,
            "--claim-code-stdin",
            "--email",
            "alice@example.com",
            "--signup-url",
            &redir_url,
        ],
        Some("PIG-AAAA-BBBB\n"),
    )
    .await;
    assert!(!ok, "redirect from /api/v2/admit-pen MUST fail closed");
    assert!(err.contains("redirect"), "stderr: {err}");

    redir_cancel.cancel();
    let _ = redir_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_v2_init_saves_voucher_before_create_pen_and_pen_register_resumes_without_resending_claim_code()
 {
    use axum::Json;
    use axum::Router;
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = make_temp_dir("v2-init-resume");
    let owner_dir = tmp.join("owner");
    let registry = MockRegistry::start().await;
    registry.set_require_admission_voucher(true);
    // Simulate transient 503 outage on POST /v2/pens during `hogman init`.
    registry.set_create_pen_status(Some((
        StatusCode::SERVICE_UNAVAILABLE,
        "registry temporarily unavailable".to_owned(),
    )));
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    let redeem_count = Arc::new(AtomicUsize::new(0));
    let redeem_srv = Arc::clone(&redeem_count);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signup_app = Router::new().route(
        "/api/v2/admit-pen",
        post(move |Json(req): Json<Value>| {
            let counter = Arc::clone(&redeem_srv);
            async move {
                let n = counter.fetch_add(1, Ordering::SeqCst);
                if n > 0 {
                    return (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({ "error": "claim code already redeemed" })),
                    );
                }
                let gid = req["group_id"].as_str().unwrap_or("");
                let base_pen = req["pen"].as_str().unwrap_or("");
                let assigned_pen = format!("{base_pen}-k7m2");
                let voucher = SignupAdmissionVoucher {
                    version: "v1".to_owned(),
                    group_id: gid.to_owned(),
                    pen_slug: assigned_pen.clone(),
                    tier: "free".to_owned(),
                    issued_at: now - 5,
                    expires_at: now + 900,
                    nonce: "0123456789abcdef0123456789abcdef".to_owned(),
                    signature_hex: "cc".repeat(64),
                };
                (
                    StatusCode::CREATED,
                    Json(serde_json::json!({
                        "ok": true,
                        "group_id": gid,
                        "pen": assigned_pen,
                        "tier": "free",
                        "voucher": voucher,
                    })),
                )
            }
        }),
    );
    let signup_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let signup_addr = signup_listener.local_addr().unwrap();
    let signup_url = format!("http://{signup_addr}");
    let signup_cancel = CancellationToken::new();
    let signup_cancel_srv = signup_cancel.clone();
    let signup_task = tokio::spawn(async move {
        let _ = axum::serve(signup_listener, signup_app)
            .with_graceful_shutdown(async move { signup_cancel_srv.cancelled().await })
            .await;
    });

    let code_file = tmp.join("code.txt");
    std::fs::write(&code_file, "PIG-ONCE-0001\n").unwrap();

    // 1. `hogman init` redeems the single-use code (count=1), persists the adopted slug + voucher
    //    + pending Genesis (seq=1) locally, then fails when POST /v2/pens returns 503.
    let (init_ok, _, init_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "recoverme",
            "--handle",
            "alice",
            "--registry",
            reg_url,
            "--claim-code-file",
            code_file.to_str().unwrap(),
            "--email",
            "alice@example.com",
            "--signup-url",
            &signup_url,
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    assert!(!init_ok, "init must report POST /v2/pens 503 failure");
    assert_eq!(
        redeem_count.load(Ordering::SeqCst),
        1,
        "signup /api/v2/admit-pen must have been called exactly once"
    );
    assert!(
        init_err.contains("hogman pen register recoverme-k7m2"),
        "error must include exact retry command with adopted slug: {init_err}"
    );

    // Verify local ClientStore durably persisted adopted slug, voucher, binding, and pending op 1!
    let store_after_fail = ClientStore::open(owner_dir.clone()).unwrap();
    let saved_rec = store_after_fail
        .find_by_slug("recoverme-k7m2")
        .expect("adopted free slug must be persisted locally before POST /v2/pens");
    let gid = saved_rec.group_id;
    let saved_voucher = saved_rec
        .admission_voucher
        .clone()
        .expect("admission voucher must be persisted locally before POST /v2/pens");
    assert_eq!(saved_voucher.pen_slug, "recoverme-k7m2");
    assert_eq!(
        saved_rec
            .pen_slug_binding
            .as_ref()
            .map(|b| b.pen_slug.as_str()),
        Some("recoverme-k7m2")
    );
    assert!(
        store_after_fail.load_pending_op(&gid, 1).unwrap().is_some(),
        "pending Genesis seq=1 must remain persisted on POST /v2/pens failure"
    );

    // 2. Registry recovers for POST /v2/pens, but PUT /directory hits a transient 503.
    registry.set_create_pen_status(None);
    registry.set_put_directory_status(Some((
        StatusCode::SERVICE_UNAVAILABLE,
        "directory temporarily unavailable".to_owned(),
    )));

    // Passing a claim code while an unexpired saved voucher is present MUST fail closed
    // WITHOUT calling signup a second time!
    let (dup_code_ok, _, dup_code_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "recoverme-k7m2",
            "--registry",
            reg_url,
            "--claim-code-file",
            code_file.to_str().unwrap(),
            "--email",
            "alice@example.com",
            "--signup-url",
            &signup_url,
        ],
        None,
    )
    .await;
    assert!(
        !dup_code_ok,
        "must refuse spending a second claim code when unexpired voucher exists"
    );
    assert!(
        dup_code_err.contains("unexpired saved admission voucher"),
        "stderr: {dup_code_err}"
    );
    assert_eq!(redeem_count.load(Ordering::SeqCst), 1);

    // Retry WITHOUT any claim code: POST /v2/pens lands Genesis, clears pending op 1,
    // and then PUT /directory fails 503.
    let (dir_fail_ok, _, dir_fail_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "recoverme-k7m2",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert!(!dir_fail_ok, "must surface PUT /directory 503 failure");
    assert!(
        dir_fail_err.contains("hogman pen register recoverme-k7m2"),
        "stderr: {dir_fail_err}"
    );
    assert_eq!(redeem_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        registry.pen_admission_voucher(gid),
        Some(saved_voucher.clone())
    );
    assert!(registry.get_directory_snapshot(&gid).is_none());

    // 3. Clear PUT /directory fault and retry `hogman pen register recoverme-k7m2` (still NO
    //    claim code!): resumes cleanly, skips duplicate POST /v2/pens, publishes directory!
    registry.set_put_directory_status(None);
    let reg_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "pen",
            "register",
            "recoverme-k7m2",
            "--registry",
            reg_url,
        ],
        None,
    )
    .await;
    assert_eq!(reg_out["group_id"], gid.to_hex());
    assert_eq!(reg_out["pen"], "recoverme-k7m2");
    assert_eq!(reg_out["pen_slug"], "recoverme-k7m2");
    assert_eq!(reg_out["registry_synced"], true);
    assert_eq!(reg_out["has_admission_voucher"], true);
    assert_eq!(reg_out["dir_seq"], 1);
    assert!(
        registry.get_directory_snapshot(&gid).is_some(),
        "resumed pen register must publish initial SignedDirectorySnapshot"
    );
    assert_eq!(
        redeem_count.load(Ordering::SeqCst),
        1,
        "signup /api/v2/admit-pen MUST NEVER be called a second time across retries"
    );

    signup_cancel.cancel();
    let _ = signup_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_v2_pen_register_with_claim_code_never_calls_signup_when_pen_already_exists_or_registry_down()
 {
    use axum::Json;
    use axum::Router;
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = make_temp_dir("v2-no-burn-existing");
    let owner_dir = tmp.join("owner");
    let offline_dir = tmp.join("offline");
    let registry = MockRegistry::start().await;
    let reg_url_owned = registry.url_str();
    let reg_url = reg_url_owned.as_str();

    let redeem_count = Arc::new(AtomicUsize::new(0));
    let redeem_srv = Arc::clone(&redeem_count);
    let signup_app = Router::new().route(
        "/api/v2/admit-pen",
        post(move |Json(_req): Json<Value>| {
            let counter = Arc::clone(&redeem_srv);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "should never be called" })),
                )
            }
        }),
    );
    let signup_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let signup_addr = signup_listener.local_addr().unwrap();
    let signup_url = format!("http://{signup_addr}");
    let signup_cancel = CancellationToken::new();
    let signup_cancel_srv = signup_cancel.clone();
    let signup_task = tokio::spawn(async move {
        let _ = axum::serve(signup_listener, signup_app)
            .with_graceful_shutdown(async move { signup_cancel_srv.cancelled().await })
            .await;
    });

    // 1. Initialize and register `alreadyreg` on the mock registry first (no voucher).
    let init_json = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "alreadyreg",
            "--handle",
            "alice",
            "--registry",
            reg_url,
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    assert_eq!(init_json["registry_synced"], true);

    let code_file = tmp.join("unspent-code.txt");
    std::fs::write(&code_file, "PIG-KEEP-SAFE\n").unwrap();

    // Attempting `hogman pen register alreadyreg --claim-code-file ...` MUST detect that the
    // pen already exists on target_registry and bail with 0 calls to /api/v2/admit-pen!
    let (ok_existing, _, err_existing) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "alreadyreg",
            "--registry",
            reg_url,
            "--claim-code-file",
            code_file.to_str().unwrap(),
            "--email",
            "alice@example.com",
            "--signup-url",
            &signup_url,
        ],
        None,
    )
    .await;
    assert!(
        !ok_existing,
        "pen register with claim code must fail for already-registered pen"
    );
    assert!(
        err_existing.contains("already registered"),
        "expected already-registered refusal, got stderr: {err_existing}"
    );
    assert_eq!(
        redeem_count.load(Ordering::SeqCst),
        0,
        "/api/v2/admit-pen MUST NEVER be called when pen already exists on registry"
    );

    // 2. When target_registry is down/unreachable, `pen register --claim-code-file` MUST also
    //    bail BEFORE calling /api/v2/admit-pen (0 redemptions)!
    let _off_json = run_hogman_json(
        &offline_dir,
        &[
            "--json",
            "init",
            "--offline",
            "--pen",
            "regdown",
            "--handle",
            "alice",
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;
    let (ok_down, _, err_down) = run_hogman(
        &offline_dir,
        &[
            "--allow-insecure-http",
            "pen",
            "register",
            "regdown",
            "--registry",
            "http://127.0.0.1:9",
            "--claim-code-file",
            code_file.to_str().unwrap(),
            "--email",
            "alice@example.com",
            "--signup-url",
            &signup_url,
        ],
        None,
    )
    .await;
    assert!(
        !ok_down,
        "pen register with claim code must fail when registry is unreachable"
    );
    assert!(
        err_down.contains("before spending claim code"),
        "expected preflight failure before spending code, got stderr: {err_down}"
    );
    assert_eq!(
        redeem_count.load(Ordering::SeqCst),
        0,
        "/api/v2/admit-pen MUST NEVER be called when target_registry is unreachable"
    );

    signup_cancel.cancel();
    let _ = signup_task.await;
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
