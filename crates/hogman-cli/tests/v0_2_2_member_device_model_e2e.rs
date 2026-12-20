//! Comprehensive end-to-end tests for Hogman `v0.2.2` member/device model, owner KEM,
//! `hogman device add`, `hogman server enable|disable`, uniform `hogman share` hosting gate,
//! positional `hogman subpen` `--server` isolation, sync notices, and atomic `hogman kick --all`.

mod common;

use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use common::mock_registry::MockRegistry;

use hogman_cli::cli::{
    ApprovePromptIo, ServerCommand, execute_approve_with_options_io, execute_server_with_io,
};
use hogman_cli::ops::{
    DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, create_device_add_invite,
    format_short_device_fingerprint, load_owner_kem_keypair_opt, sync_pen_once,
};
use hogman_cli::registry_client::RegistryClient;
use hogman_cli::state::{
    ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore, LocalFileKeychain, PenClientRecord,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, CertGrantScope, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId,
    HybridKemKeyPair, InviteSubmission, InviteSubmissionMeta, LogOp, MemberProfile,
    PROTOCOL_VERSION, SigAlg, SignedDirectorySnapshot, SubPenId, UnsignedLogEntry, WrapAlg,
    compute_key_commit, compute_owner_ek_hash, derive_invite_verify_code, derive_pen_transport_key,
    encrypt_directory, format_verify_code, parse_invite_token, sign_device_pop, wrap_gmk,
};

fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("hm-v022-{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn run_hogman(
    state_dir: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = Command::new(hogman_bin());
    cmd.env("HOGMAN_STATE_DIR", state_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("HOGMAN_CERT_WAIT_TIMEOUT_MS", "200")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hogman");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);
    }
    let output = child.wait_with_output().await.expect("wait hogman");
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
        "hogman {:?} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}",
        args
    );
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from hogman {:?}: {e}\nstdout:\n{stdout}",
            args
        )
    })
}

struct ScriptedPromptIo {
    inputs: VecDeque<String>,
    prompts: String,
    outputs: String,
}

impl ScriptedPromptIo {
    fn new(lines: &[&str]) -> Self {
        Self {
            inputs: lines.iter().map(|s| format!("{s}\n")).collect(),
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
        Ok(self.inputs.pop_front())
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.outputs.push_str(text);
        Ok(())
    }
}

async fn enroll_new_member(
    owner_dir: &Path,
    member_dir: &Path,
    pen: &str,
    reg_url: &str,
    handle: &str,
    device_name: &str,
    is_server: bool,
) -> (Value, Ed25519PublicKey) {
    let inv = run_hogman_json(
        owner_dir,
        &["--allow-insecure-http", "--json", "invite", "--pen", pen],
        None,
    )
    .await;
    let tok = inv["invite_token_oob"].as_str().unwrap().to_owned();

    let mut join_args = vec![
        "--allow-insecure-http",
        "--json",
        "join",
        "--stdin",
        "--handle",
        handle,
        "--device-name",
        device_name,
        "--registry",
        reg_url,
    ];
    if is_server {
        join_args.push("--server");
    }
    let joined = run_hogman_json(member_dir, &join_args, Some(&format!("{tok}\n"))).await;
    let code = joined["verify_code"].as_str().unwrap().to_owned();

    let mut approve_args = vec![
        "--allow-insecure-http",
        "--json",
        "approve",
        "--pen",
        pen,
        &code,
        "--yes",
    ];
    if is_server {
        approve_args.push("--confirm-server");
    }
    let approved = run_hogman_json(owner_dir, &approve_args, None).await;
    let pk =
        Ed25519PublicKey::from_hex(approved["approved_device_pubkey"].as_str().unwrap()).unwrap();

    let _ = run_hogman_json(
        member_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", pen],
        None,
    )
    .await;
    (approved, pk)
}

// ============================================================================
// 1. Owner KEM on `init` & `recover` (`RotateOwner`), plus legacy pen upgrade
//    via `CommitOwnerEk` and fail-closed `owner_ek_hash` validation (`#4680` §2)
// ============================================================================

#[tokio::test]
async fn e2e_owner_kem_init_recover_rotation_and_legacy_commit_owner_ek() {
    let tmp = make_temp_dir("owner-kem");
    let owner_dir = tmp.join("owner");
    let alice_dir = tmp.join("alice");
    let alice2_dir = tmp.join("alice2");
    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // 1. `hogman init` generates fresh owner_kem, persists KeychainSlot::owner_kem_key,
    //    commits GenesisOp.owner_ek_hash, and sets DirectorySnapshot.owner_ek!
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "kempen",
            "--handle",
            "owner",
            "--device-name",
            "owner-mac",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let phrase = init["recovery_phrase"].as_str().unwrap().to_owned();

    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let init_owner_kem = load_owner_kem_keypair_opt(&owner_kc, gid)
        .unwrap()
        .expect("init must persist owner_kem_key in keychain");
    let init_owner_ek = init_owner_kem.public_key().unwrap();
    let init_owner_ek_hash = compute_owner_ek_hash(&init_owner_ek).unwrap();

    let st_init = registry.authority_state(gid).unwrap();
    assert_eq!(st_init.owner_ek_hash(), Some(&init_owner_ek_hash));
    let owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    assert_eq!(
        owner_store
            .get_pen(&gid)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .owner_ek
            .as_ref(),
        Some(&init_owner_ek),
        "init must publish DirectorySnapshot.owner_ek matching GenesisOp.owner_ek_hash"
    );

    // Enroll Alice so we can verify device-add envelopes before and after RotateOwner.
    let (_alice_app, _alice_pk) = enroll_new_member(
        &owner_dir,
        &alice_dir,
        "kempen",
        &reg_url,
        "alice",
        "alice-laptop",
        false,
    )
    .await;
    let pre_rotate_seq = registry.authority_state(gid).unwrap().head_seq();

    // Create a pre-RotateOwner device-add invite sealed to epoch 1's owner_ek.
    let pre_rot_inv = run_hogman_json(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "kempen",
        ],
        None,
    )
    .await;
    let pre_rot_tok = pre_rot_inv["invite_token_oob"].as_str().unwrap().to_owned();
    let pre_rot_join = run_hogman_json(
        &alice2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "alice-phone",
            "--registry",
            &reg_url,
        ],
        Some(&format!("{pre_rot_tok}\n")),
    )
    .await;
    let pre_rot_code = pre_rot_join["verify_code"].as_str().unwrap().to_owned();

    // 2. `hogman recover` (`RotateOwner`) ALWAYS generates a fresh `owner_kem_new`, sets
    //    `RotateOwnerOp.owner_ek_hash = Some(...)`, rotates local `owner_kem_key` away from the
    //    old key, and publishes `DirectorySnapshot.owner_ek = Some(owner_ek_new)` (`#4680` §2)!
    let recover = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "recover",
            "--pen",
            "kempen",
            "--rollback-to-seq",
            &pre_rotate_seq.to_string(),
        ],
        Some(&format!("{phrase}\n")),
    )
    .await;
    assert_eq!(recover["next_owner_epoch"], 2);
    assert_eq!(recover["registry_synced"], true);

    let rotated_owner_kem = load_owner_kem_keypair_opt(&owner_kc, gid)
        .unwrap()
        .expect("recover must persist fresh owner_kem_key");
    let rotated_owner_ek = rotated_owner_kem.public_key().unwrap();
    let rotated_owner_ek_hash = compute_owner_ek_hash(&rotated_owner_ek).unwrap();
    assert_ne!(
        rotated_owner_ek, init_owner_ek,
        "#4680 §2: RotateOwner MUST rotate away from the previous owner_kem"
    );
    assert_ne!(rotated_owner_ek_hash, init_owner_ek_hash);

    let st_rot = registry.authority_state(gid).unwrap();
    assert_eq!(st_rot.owner_epoch(), 2);
    assert_eq!(st_rot.owner_ek_hash(), Some(&rotated_owner_ek_hash));
    let owner_store_after = ClientStore::open(owner_dir.clone()).unwrap();
    assert_eq!(
        owner_store_after
            .get_pen(&gid)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .owner_ek
            .as_ref(),
        Some(&rotated_owner_ek)
    );

    // Pre-rotation epoch-1 device-add invite MUST NOT be approved after RotateOwner!
    let (stale_app_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "kempen",
            &pre_rot_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !stale_app_ok,
        "epoch-1 device-add envelope must be rejected after RotateOwner to epoch 2"
    );

    // After Alice syncs to epoch 2, a NEW `hogman device add` sealed to `rotated_owner_ek` succeeds!
    let _ = run_hogman_json(
        &alice_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "kempen"],
        None,
    )
    .await;
    let post_rot_inv = run_hogman_json(
        &alice_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "kempen",
        ],
        None,
    )
    .await;
    let post_rot_tok = post_rot_inv["invite_token_oob"]
        .as_str()
        .unwrap()
        .to_owned();
    let alice3_dir = tmp.join("alice3");
    let post_rot_join = run_hogman_json(
        &alice3_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "alice-tablet",
            "--registry",
            &reg_url,
        ],
        Some(&format!("{post_rot_tok}\n")),
    )
    .await;
    let post_rot_code = post_rot_join["verify_code"].as_str().unwrap().to_owned();
    let post_rot_app = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "kempen",
            &post_rot_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(post_rot_app["handle"], "alice");
    assert_eq!(post_rot_app["device_name"], "alice-tablet");
    assert_eq!(post_rot_app["is_host"], false);

    // 3. Legacy pre-v0.2.2 pen (`owner_ek_hash: None`):
    //    - Member `device add` MUST refuse fail-closed while `owner_ek_hash` is absent.
    //    - Owner `sync` auto-appends `CommitOwnerEk` and publishes `dir_seq + 1` with `owner_ek`.
    //    - Tampered `DirectorySnapshot.owner_ek` mismatching Layer-0 `owner_ek_hash` MUST fail closed!
    let leg_owner_dir = tmp.join("legacy-owner");
    let leg_member_dir = tmp.join("legacy-member");
    std::fs::create_dir_all(&leg_owner_dir).unwrap();
    std::fs::create_dir_all(&leg_member_dir).unwrap();

    let mut leg_owner_store = ClientStore::open(leg_owner_dir.clone()).unwrap();
    let leg_owner_kc = LocalFileKeychain::open(leg_owner_dir.join("keys")).unwrap();
    let leg_sk_owner = Ed25519SecretKey::generate().unwrap();
    let (leg_gid, leg_rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &leg_sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    leg_owner_kc
        .store_secret(
            &KeychainSlot::owner_key(leg_gid),
            KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
            leg_sk_owner.as_bytes(),
        )
        .unwrap();
    let leg_owner_seed = hogman_cli::ops::load_or_init_master_seed(&leg_owner_kc).unwrap();
    let leg_owner_dev_sk = derive_pen_transport_key(&leg_owner_seed, &leg_gid);
    let leg_owner_dev_pk = leg_owner_dev_sk.public_key();
    let leg_owner_dev_kem = HybridKemKeyPair::generate().unwrap();
    hogman_cli::ops::store_device_hybrid_kem(&leg_owner_kc, leg_gid, &leg_owner_dev_kem).unwrap();
    let leg_owner_dev_ek = leg_owner_dev_kem.public_key().unwrap();
    let leg_owner_dev_pop =
        sign_device_pop(&leg_owner_dev_sk, &leg_gid, &leg_owner_dev_ek).unwrap();

    let leg_gmk = Gmk::generate().unwrap();
    hogman_cli::ops::store_pen_gmk(&leg_owner_kc, leg_gid, &leg_gmk).unwrap();
    let leg_kc_commit = compute_key_commit(&leg_gid, 1, 1, &leg_gmk);
    let leg_dev_wrap = wrap_gmk(
        &leg_gmk,
        &leg_owner_dev_ek,
        &leg_gid,
        1,
        1,
        &leg_owner_dev_pk,
    )
    .unwrap();
    let leg_rec_wrap = wrap_gmk(
        &leg_gmk,
        &leg_rec_bundle.ek_recovery,
        &leg_gid,
        1,
        1,
        &leg_rec_bundle.pk_recovery,
    )
    .unwrap();
    let mut leg_dir = DirectorySnapshot {
        pen_name: "Legacy Pen".to_owned(),
        pen_slug: "legpen".to_owned(),
        owner_ek: None,
        ..Default::default()
    };
    leg_dir.members.insert(
        leg_owner_dev_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "legacy-box".to_owned(),
        },
    );
    let leg_enc_dir = encrypt_directory(
        &leg_gmk,
        &leg_gid,
        1,
        1,
        1,
        &leg_sk_owner.public_key(),
        &leg_dir,
    )
    .unwrap();
    let leg_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: leg_gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: leg_sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: leg_sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: leg_rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: leg_rec_bundle.ek_recovery,
            enc_dk_recovery: leg_rec_bundle.enc_dk_recovery,
            initial_device_pubkey: leg_owner_dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: leg_owner_dev_ek,
            initial_device_pop: leg_owner_dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: leg_dev_wrap,
            recovery_wrap: leg_rec_wrap,
            key_commit: leg_kc_commit,
            directory: leg_enc_dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &leg_rec_bundle.sk_recovery,
                leg_gid,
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
    .sign(&leg_sk_owner)
    .unwrap();

    let reg_client = RegistryClient::new(registry.public_url().clone(), true).unwrap();
    reg_client
        .create_pen(&leg_sk_owner, &leg_genesis, &[], None)
        .await
        .unwrap();
    let leg_state = AuthorityState::from_genesis(leg_genesis).unwrap();
    assert!(leg_state.owner_ek_hash().is_none());

    let leg_rec = PenClientRecord::new_active(
        leg_gid,
        leg_state.genesis_hash(),
        "legpen".to_owned(),
        "p.hogpen.network".to_owned(),
        leg_owner_dev_pk,
        leg_sk_owner.public_key(),
        leg_rec_bundle.pk_recovery,
        1,
        1,
        1,
        1,
        leg_state.head_hash(),
        registry.public_url().clone(),
        Vec::new(),
        Some(leg_dir.clone()),
    );
    leg_owner_store.upsert_pen(leg_rec).unwrap();
    leg_owner_store.save_pen_authority_log(&leg_state).unwrap();

    // Enroll a member into the legacy pen (still owner_ek_hash == None).
    let _ = enroll_new_member(
        &leg_owner_dir,
        &leg_member_dir,
        "legpen",
        &reg_url,
        "bob",
        "bob-lap",
        false,
    )
    .await;
    assert!(
        registry
            .authority_state(leg_gid)
            .unwrap()
            .owner_ek_hash()
            .is_none(),
        "legacy pen still has owner_ek_hash == None before Owner sync"
    );

    // Member `hogman device add` MUST refuse fail-closed when owner_ek_hash is absent!
    let (leg_dev_add_ok, _, leg_dev_add_err) = run_hogman(
        &leg_member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "legpen",
        ],
        None,
    )
    .await;
    assert!(
        !leg_dev_add_ok,
        "device add MUST fail closed when owner_ek_hash is None"
    );
    assert!(
        leg_dev_add_err.contains("owner_ek_hash") || leg_dev_add_err.contains("hogman sync"),
        "expected upgrade hint, got: {leg_dev_add_err}"
    );

    // Owner runs `hogman sync` -> auto-commits `CommitOwnerEk` and publishes `owner_ek`!
    let leg_sync = run_hogman_json(
        &leg_owner_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "legpen"],
        None,
    )
    .await;
    assert_eq!(leg_sync["committed_owner_ek"], true);
    let leg_st_upgraded = registry.authority_state(leg_gid).unwrap();
    let upgraded_hash = *leg_st_upgraded
        .owner_ek_hash()
        .expect("Owner sync must commit owner_ek_hash on legacy pen");
    let upgraded_owner_kem = load_owner_kem_keypair_opt(&leg_owner_kc, leg_gid)
        .unwrap()
        .expect("Owner sync must persist owner_kem_key");
    assert_eq!(
        compute_owner_ek_hash(&upgraded_owner_kem.public_key().unwrap()).unwrap(),
        upgraded_hash
    );

    // Tamper `DirectorySnapshot.owner_ek` to a mismatched key (signed by owner to simulate
    // mismatched directory vs Layer-0 commit) -> member `device add` MUST refuse fail-closed!
    let mut leg_owner_store_re = ClientStore::open(leg_owner_dir.clone()).unwrap();
    let leg_rec_now = leg_owner_store_re.get_pen(&leg_gid).unwrap().clone();
    let mut tampered_dir = leg_rec_now.directory.clone().unwrap();
    let wrong_kem = HybridKemKeyPair::generate().unwrap();
    tampered_dir.owner_ek = Some(wrong_kem.public_key().unwrap());
    let next_bad_dir_seq = leg_rec_now.directory_seq + 1;
    let bad_signed_dir = SignedDirectorySnapshot::sign(
        &leg_sk_owner,
        leg_gid,
        1,
        1,
        next_bad_dir_seq,
        &leg_gmk,
        &tampered_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &leg_gid,
            &leg_sk_owner,
            &bad_signed_dir.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let (mismatch_ok, _, mismatch_err) = run_hogman(
        &leg_member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "legpen",
        ],
        None,
    )
    .await;
    assert!(
        !mismatch_ok,
        "#4680 §2 [MUST]: device add MUST refuse fail-closed when DirectorySnapshot.owner_ek mismatches Layer-0 owner_ek_hash"
    );
    assert!(
        mismatch_err.contains("mismatch") || mismatch_err.contains("owner_ek_hash"),
        "expected mismatch diagnostic, got: {mismatch_err}"
    );

    // Restore valid `owner_ek` at `dir_seq + 1` -> member `device add` succeeds cleanly!
    let mut fixed_dir = tampered_dir;
    fixed_dir.owner_ek = Some(upgraded_owner_kem.public_key().unwrap());
    let good_signed_dir = SignedDirectorySnapshot::sign(
        &leg_sk_owner,
        leg_gid,
        1,
        1,
        next_bad_dir_seq + 1,
        &leg_gmk,
        &fixed_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &leg_gid,
            &leg_sk_owner,
            &good_signed_dir.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    let ok_dev_add = run_hogman_json(
        &leg_member_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "legpen",
        ],
        None,
    )
    .await;
    assert!(
        ok_dev_add["invite_token_oob"]
            .as_str()
            .unwrap()
            .starts_with("hoginv_")
    );

    // Silence unused mut warning on leg_owner_store_re.
    let _ = leg_owner_store_re.reload();

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 2. Device-add adversarial checks: revoked requester, requested_server=true,
//    per-member device-name collision (`#4675`), stolen-device prompt (`#4665`)
// ============================================================================

#[tokio::test]
async fn e2e_device_add_revoked_requester_server_flag_and_name_collision_refused() {
    let tmp = make_temp_dir("devadd-guards");
    let owner_dir = tmp.join("owner");
    let alice1_dir = tmp.join("alice1");
    let alice_dup_dir = tmp.join("alice-dup");
    let charlie1_dir = tmp.join("charlie1");
    let charlie2_dir = tmp.join("charlie2");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();
    let reg_client = RegistryClient::new(registry.public_url().clone(), true).unwrap();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "guardpen",
            "--handle",
            "owner",
            "--device-name",
            "owner-mac",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let gh = EntryHash::from_hex(init["genesis_hash"].as_str().unwrap()).unwrap();
    let pk_owner = Ed25519PublicKey::from_hex(init["pk_owner"].as_str().unwrap()).unwrap();

    let (_, _alice1_pk) = enroll_new_member(
        &owner_dir,
        &alice1_dir,
        "guardpen",
        &reg_url,
        "alice",
        "alice-laptop",
        false,
    )
    .await;
    let (_, charlie1_pk) = enroll_new_member(
        &owner_dir,
        &charlie1_dir,
        "guardpen",
        &reg_url,
        "charlie",
        "charlie-laptop",
        false,
    )
    .await;

    // 1. Per-member device-name collision (`#4675`): alice already has "alice-laptop"; a device-add
    //    submission claiming "alice-laptop" MUST fail closed at `approve`!
    let dup_inv = run_hogman_json(
        &alice1_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "guardpen",
        ],
        None,
    )
    .await;
    let dup_tok = dup_inv["invite_token_oob"].as_str().unwrap().to_owned();
    let dup_join = run_hogman_json(
        &alice_dup_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "alice-laptop",
            "--registry",
            &reg_url,
        ],
        Some(&format!("{dup_tok}\n")),
    )
    .await;
    let dup_code = dup_join["verify_code"].as_str().unwrap().to_owned();
    let (dup_app_ok, _, dup_app_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "guardpen",
            &dup_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !dup_app_ok,
        "#4675: duplicate per-member device name MUST fail closed at approve"
    );
    assert!(
        dup_app_err.contains("already has an active device named"),
        "expected per-member device-name collision error, got: {dup_app_err}"
    );

    // 2. Forged Step-2 `InviteSubmissionMeta { requested_server: true }` on a device-add invite
    //    MUST fail closed at `approve` (`#4665` §2 [MUST])!
    let mut a1_store = ClientStore::open(alice1_dir.clone()).unwrap();
    let a1_kc = LocalFileKeychain::open(alice1_dir.join("keys")).unwrap();
    let srv_forged_inv = create_device_add_invite(&mut a1_store, &a1_kc, "guardpen", 600, true)
        .await
        .unwrap();
    let srv_secret = parse_invite_token(&srv_forged_inv.invite_token_oob).unwrap();
    let srv_sk = Ed25519SecretKey::generate().unwrap();
    let srv_kem = HybridKemKeyPair::generate().unwrap();
    let forged_meta =
        InviteSubmissionMeta::new(DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER, "evil-nas", true)
            .unwrap();
    let forged_sub = InviteSubmission::create(
        &srv_secret,
        gid,
        gh,
        pk_owner,
        srv_forged_inv.invite_id,
        &srv_sk,
        SigAlg::Ed25519,
        srv_kem.public_key().unwrap(),
        &forged_meta,
    )
    .unwrap();
    reg_client
        .submit_invite(
            &gid,
            &srv_forged_inv.invite_id,
            &srv_secret.submit_token(),
            &forged_sub.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    let forged_code = format_verify_code(derive_invite_verify_code(
        &srv_secret.bind_key(),
        &srv_sk.public_key(),
        DEVICE_ADD_SUBMISSION_HANDLE_PLACEHOLDER,
        true,
    ));
    let (forged_srv_ok, _, forged_srv_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "guardpen",
            "--invite-id",
            &srv_forged_inv.invite_id.to_hex(),
            &forged_code,
            "--yes",
            "--confirm-server",
        ],
        None,
    )
    .await;
    assert!(
        !forged_srv_ok,
        "#4665 §2 [MUST]: approve MUST reject requested_server=true on a device-add invite"
    );
    assert!(
        forged_srv_err.contains("personal device") || forged_srv_err.contains("server"),
        "expected server-rejection message, got: {forged_srv_err}"
    );

    // 3. Revoked requester device: charlie creates a device-add invite, charlie2 submits Step-2,
    //    then Owner kicks charlie1 BEFORE approving -> `approve` MUST refuse fail-closed!
    let c_inv = run_hogman_json(
        &charlie1_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "guardpen",
        ],
        None,
    )
    .await;
    let c_tok = c_inv["invite_token_oob"].as_str().unwrap().to_owned();
    let c_inv_id = c_inv["invite_id"].as_str().unwrap().to_owned();
    let c_join = run_hogman_json(
        &charlie2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "charlie-phone",
            "--registry",
            &reg_url,
        ],
        Some(&format!("{c_tok}\n")),
    )
    .await;
    let c_code = c_join["verify_code"].as_str().unwrap().to_owned();

    // Kick charlie1 before approving charlie2!
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "guardpen",
            &charlie1_pk.to_hex(),
            "--yes",
        ],
        None,
    )
    .await;

    let (revoked_req_ok, _, _) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "guardpen",
            "--invite-id",
            &c_inv_id,
            &c_code,
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !revoked_req_ok,
        "#4665 §2: device-add invite from a revoked requester MUST be rejected at approve"
    );

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 3. Server enable/disable (with TTY multi-device picker + fingerprints),
//    uniform `hogman share` hosting gate (`#4669`), sync notices (`#4665` §2–3),
//    positional `subpen add|remove` `--server` isolation (`#4665` §4),
//    and atomic `hogman kick <handle> --all` (`#4665` §5, `#4680` §4)
// ============================================================================

#[tokio::test]
async fn e2e_server_enable_disable_share_gate_sync_notices_subpen_isolation_and_atomic_kick() {
    let tmp = make_temp_dir("full-v022");
    let owner_dir = tmp.join("owner");
    let alice1_dir = tmp.join("alice1");
    let alice2_dir = tmp.join("alice2");
    let alice3_dir = tmp.join("alice3");
    let bob_dir = tmp.join("bob");
    let share_folder = tmp.join("public-docs");
    std::fs::create_dir_all(&share_folder).unwrap();
    std::fs::write(share_folder.join("index.html"), b"<h1>Docs</h1>").unwrap();

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    // 1. Init pen (owner starts as personal device, `is_host = false`).
    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "v22pen",
            "--handle",
            "owner",
            "--device-name",
            "owner-mac",
            "--client-only",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();
    let owner_dev_pk = Ed25519PublicKey::from_hex(init["device_pubkey"].as_str().unwrap()).unwrap();

    // Enroll Alice (personal `alice-laptop`) and Bob (personal `bob-pc`).
    let (_, alice1_pk) = enroll_new_member(
        &owner_dir,
        &alice1_dir,
        "v22pen",
        &reg_url,
        "alice",
        "alice-laptop",
        false,
    )
    .await;
    let (_, bob_pk) = enroll_new_member(
        &owner_dir, &bob_dir, "v22pen", &reg_url, "bob", "bob-pc", false,
    )
    .await;

    // 2. Uniform `hogman share` hosting gate (`#4669`):
    //    - Owner device (`is_host=false`) fails closed with exact owner hint (NO hidden mutation!).
    let (owner_share_ok, _, owner_share_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "share",
            "docs",
            share_folder.to_str().unwrap(),
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    assert!(
        !owner_share_ok,
        "owner personal device must fail closed on share"
    );
    assert!(
        owner_share_err.contains(
            "Hosting is not enabled on this computer (owner-mac). Run: hogman server enable owner owner-mac"
        ),
        "unexpected owner hosting gate error: {owner_share_err}"
    );
    assert!(
        !registry
            .authority_state(gid)
            .unwrap()
            .is_host_active(&owner_dev_pk),
        "#4669: hogman share MUST NOT implicitly mutate is_host for owner"
    );

    //    - Member device (`is_host=false`) fails closed with exact member hint!
    let (mem_share_ok, _, mem_share_err) = run_hogman(
        &alice1_dir,
        &[
            "--allow-insecure-http",
            "share",
            "docs",
            share_folder.to_str().unwrap(),
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    assert!(
        !mem_share_ok,
        "member personal device must fail closed on share"
    );
    assert!(
        mem_share_err.contains(
            "Hosting is not enabled on this computer (alice-laptop). Ask your pen owner to run: hogman server enable alice alice-laptop"
        ),
        "unexpected member hosting gate error: {mem_share_err}"
    );

    // 3. Alice adds `alice-phone` via `hogman device add`, Owner approves interactively!
    let a2_inv = run_hogman_json(
        &alice1_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    let a2_tok = a2_inv["invite_token_oob"].as_str().unwrap().to_owned();
    let a2_join = run_hogman_json(
        &alice2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "alice-phone",
            "--registry",
            &reg_url,
        ],
        Some(&format!("{a2_tok}\n")),
    )
    .await;
    let a2_code = a2_join["verify_code"].as_str().unwrap().to_owned();
    let alice2_pk = Ed25519PublicKey::from_hex(a2_join["device_pubkey"].as_str().unwrap()).unwrap();

    let mut approve_io = ScriptedPromptIo::new(&[&a2_code, "y"]);
    execute_approve_with_options_io(
        &owner_dir,
        true,
        false,
        "v22pen".to_owned(),
        None,
        None,
        None,
        None,
        false,
        false,
        false,
        None,
        true,
        &mut approve_io,
    )
    .await
    .expect("interactive device-add approve must succeed");
    assert!(
        approve_io.prompts.contains(
            "alice's alice-laptop is requesting a NEW device \"alice-phone\". Confirm with alice directly before approving."
        ),
        "missing #4665 §2 stolen-device warning:\n{}",
        approve_io.prompts
    );

    // Sync alice2 so it has initial active state (`is_host == false`).
    let _ = run_hogman_json(
        &alice2_dir,
        &["--allow-insecure-http", "--json", "sync", "--pen", "v22pen"],
        None,
    )
    .await;

    // 4. `#4665` §2 Sync "new device added" notice on `alice-laptop`!
    let (a1_sync_ok, a1_sync_stdout, a1_sync_stderr) = run_hogman(
        &alice1_dir,
        &["--allow-insecure-http", "sync", "--pen", "v22pen"],
        None,
    )
    .await;
    assert!(a1_sync_ok, "alice1 sync failed: {a1_sync_stderr}");
    assert!(
        a1_sync_stdout.contains("Notice: new device \"alice-phone\"")
            && a1_sync_stdout.contains("was added to your account 'alice' in pen 'v22pen'"),
        "expected #4665 §2 new-device-added notice on alice-laptop sync, got:\n{a1_sync_stdout}"
    );

    // 5. `hogman server enable` multi-device picker (`#4673`, `#4675`):
    //    - Non-TTY without `[device]` fails closed listing both devices with short fingerprints!
    let (non_tty_ok, _, non_tty_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "server",
            "enable",
            "alice",
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    assert!(
        !non_tty_ok,
        "non-TTY server enable on multi-device handle without [device] MUST fail closed"
    );
    let a1_short_fp = format_short_device_fingerprint(&alice1_pk);
    let a2_short_fp = format_short_device_fingerprint(&alice2_pk);
    assert!(
        non_tty_err.contains(&a1_short_fp) && non_tty_err.contains(&a2_short_fp),
        "non-TTY error must show short fingerprints for all devices, got: {non_tty_err}"
    );

    //    - Interactive TTY picker displays `[1] alice-laptop (<FP>) [personal]` and
    //      `[2] alice-phone (<FP>) [personal]`, and choosing `2` enables `alice-phone`!
    let mut srv_pick_io = ScriptedPromptIo::new(&["2"]);
    execute_server_with_io(
        &owner_dir,
        true,
        false,
        ServerCommand::Enable {
            handle: "alice".to_owned(),
            device: None,
            pen: Some("v22pen".to_owned()),
            no_auto_renew: false,
        },
        true,
        &mut srv_pick_io,
    )
    .await
    .expect("interactive server enable picker must succeed");
    assert!(
        srv_pick_io
            .prompts
            .contains(&format!("[1] alice-laptop ({a1_short_fp}) [personal]"))
            && srv_pick_io
                .prompts
                .contains(&format!("[2] alice-phone ({a2_short_fp}) [personal]")),
        "picker must show exact [N] <name> (<XXXX-XXXX>) [personal|SERVER] format:\n{}",
        srv_pick_io.prompts
    );

    let st_after_enable = registry.authority_state(gid).unwrap();
    assert!(st_after_enable.is_host_active(&alice2_pk));
    assert!(!st_after_enable.is_host_active(&alice1_pk));
    assert!(
        st_after_enable
            .active_grants()
            .values()
            .any(|g| g.host_pubkey == alice2_pk && matches!(g.scope, CertGrantScope::RootPen)),
        "server enable must chain a 90-day Root-Pen CertGrant"
    );

    // 6. `#4665` §3 [MUST]: Sync on `alice-phone` after remote `is_host: false -> true` MUST emit
    //    hosting-enabled notice and MUST NOT auto-create `hostd.json` or `hostd.key`!
    let (a2_sync_ok, a2_sync_stdout, a2_sync_stderr) = run_hogman(
        &alice2_dir,
        &["--allow-insecure-http", "sync", "--pen", "v22pen"],
        None,
    )
    .await;
    assert!(a2_sync_ok, "alice2 sync failed: {a2_sync_stderr}");
    assert!(
        a2_sync_stdout.contains(
            "Hosting enabled for this device in pen 'v22pen'; run 'hogman share' to start."
        ),
        "expected #4665 §3 hosting-enabled notice on sync, got:\n{a2_sync_stdout}"
    );
    assert!(
        !alice2_dir.join("hostd.json").exists() && !alice2_dir.join("hostd.key").exists(),
        "#4665 §3 [MUST]: hogman sync MUST NOT auto-initialize hostd.json/hostd.key on remote is_host flip"
    );

    // Now local `hogman share` on `alice-phone` succeeds AND auto-initializes `hostd.json` + `hostd.key`!
    let share_ok = run_hogman_json(
        &alice2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "share",
            "docs",
            share_folder.to_str().unwrap(),
            "--pen",
            "v22pen",
            "--no-wait",
        ],
        None,
    )
    .await;
    assert_eq!(share_ok["slug"], "docs");
    assert!(
        alice2_dir.join("hostd.json").exists() && alice2_dir.join("hostd.key").exists(),
        "local `hogman share` on an enabled host must auto-initialize hostd.json and hostd.key"
    );

    // 7. Positional Sub-Pen isolation (`#4664`, `#4665` §4):
    //    `alice` owns BOTH personal `alice-laptop` AND server `alice-phone`!
    let sp = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "create",
            "v22pen/media",
        ],
        None,
    )
    .await;
    let sp_id = SubPenId::from_hex(sp["subpen_id"].as_str().unwrap()).unwrap();

    // `subpen add v22pen/media alice --yes` adds ONLY personal `alice-laptop` (NEVER `alice-phone`, 0 grants)!
    let add_alice_personal = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "add",
            "v22pen/media",
            "alice",
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(
        add_alice_personal["added_devices"],
        serde_json::json!([alice1_pk.to_hex()])
    );
    assert_eq!(
        add_alice_personal["issued_grants"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "#4665 §4 [MUST]: positional handle subpen add MUST issue zero CertGrants"
    );
    let st_sp1 = registry.authority_state(gid).unwrap();
    assert!(st_sp1.subpen_members()[&sp_id].contains(&alice1_pk));
    assert!(
        !st_sp1.subpen_members()[&sp_id].contains(&alice2_pk),
        "#4665 §4 [MUST]: positional handle subpen add MUST NEVER include server devices"
    );

    // `subpen add v22pen/media --server alice-laptop --yes` (personal device) MUST fail closed!
    let (bad_srv_sp_ok, _, bad_srv_sp_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "subpen",
            "add",
            "v22pen/media",
            "--server",
            "alice-laptop",
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !bad_srv_sp_ok,
        "subpen add --server on a personal device MUST fail closed"
    );
    assert!(
        bad_srv_sp_err.contains("is not enabled as a server")
            && bad_srv_sp_err.contains("hogman server enable"),
        "expected server-enable guidance, got: {bad_srv_sp_err}"
    );

    // `subpen add v22pen/media --server alice-phone --yes` authorizes server + scoped Sub-Pen grant!
    let add_alice_srv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "add",
            "v22pen/media",
            "--server",
            "alice-phone",
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(
        add_alice_srv["added_devices"],
        serde_json::json!([alice2_pk.to_hex()])
    );
    assert_eq!(add_alice_srv["issued_grants"].as_array().unwrap().len(), 1);
    let sp_grant_hex = add_alice_srv["issued_grants"][0]
        .as_str()
        .unwrap()
        .to_owned();

    // `subpen remove v22pen/media --server alice-phone --yes` atomically revokes the Sub-Pen grant
    // while leaving personal `alice-laptop` in the Sub-Pen!
    let seq_before_sp_rm = registry.authority_state(gid).unwrap().head_seq();
    let rm_alice_srv = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "remove",
            "v22pen/media",
            "--server",
            "alice-phone",
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(
        rm_alice_srv["revoked_grants"],
        serde_json::json!([sp_grant_hex])
    );
    let st_after_sp_rm = registry.authority_state(gid).unwrap();
    assert_eq!(
        st_after_sp_rm.head_seq(),
        seq_before_sp_rm + 2,
        "N2: subpen remove must emit explicit RevokeGrant + SubPenRemoveMember (2 ops)"
    );
    let sp_grant_id = hogman_dag::GrantId::from_hex(&sp_grant_hex).unwrap();
    assert!(
        st_after_sp_rm.revoked_grants().contains(&sp_grant_id),
        "N2: old Sub-Pen grant must be permanently recorded in revoked_grants"
    );
    assert!(
        st_after_sp_rm.active_grants().get(&sp_grant_id).is_none(),
        "N2: old Sub-Pen grant must be removed from raw active_grants"
    );
    assert!(
        st_after_sp_rm
            .acme_grant_proof_bundle(&sp_grant_id)
            .is_err(),
        "N2: old Sub-Pen grant must fail acme_grant_proof_bundle"
    );
    assert!(st_after_sp_rm.subpen_members()[&sp_id].contains(&alice1_pk));
    assert!(!st_after_sp_rm.subpen_members()[&sp_id].contains(&alice2_pk));

    // Re-add `alice-phone` to Sub-Pen: prove old `sp_grant_id` STILL fails `acme_grant_proof_bundle`
    // even after re-adding, then verify `hogman server disable alice alice-phone` revokes BOTH
    // the Root-Pen grant AND the newly issued Sub-Pen grant (2 total) + clears auto_renew_grants!
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "add",
            "v22pen/media",
            "--server",
            "alice-phone",
            "--yes",
        ],
        None,
    )
    .await;
    let st_after_readd = registry.authority_state(gid).unwrap();
    assert!(
        st_after_readd
            .acme_grant_proof_bundle(&sp_grant_id)
            .is_err(),
        "N2: previously revoked Sub-Pen grant MUST stay permanently invalid even after re-adding server"
    );
    let dis_out = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "disable",
            "alice",
            "alice-phone",
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    // N2: Prior Sub-Pen grant was permanently revoked on `subpen remove`; re-adding issued one
    // new Sub-Pen grant alongside the Root-Pen grant (2 total), both revoked by SetDeviceHost(false).
    assert_eq!(dis_out["revoked_grants"].as_array().unwrap().len(), 2);
    let st_after_dis = registry.authority_state(gid).unwrap();
    assert!(!st_after_dis.is_host_active(&alice2_pk));
    assert!(
        !st_after_dis
            .active_grants()
            .values()
            .any(|g| g.host_pubkey == alice2_pk),
        "SetDeviceHost(false) must atomically revoke ALL Root-Pen and Sub-Pen grants"
    );
    let owner_store_dis = ClientStore::open(owner_dir.clone()).unwrap();
    assert!(
        !owner_store_dis
            .get_pen(&gid)
            .unwrap()
            .auto_renew_grants
            .iter()
            .any(|g| g.host_pubkey == alice2_pk),
        "server disable must clear all local auto_renew_grants for disabled host"
    );

    // Re-enable `alice-phone` AND add a 3rd device `alice-tablet` so `alice` owns 2 personal + 1 server!
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "enable",
            "alice",
            "alice-phone",
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    let a3_inv = run_hogman_json(
        &alice1_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "v22pen",
        ],
        None,
    )
    .await;
    let a3_join = run_hogman_json(
        &alice3_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "alice-tablet",
            "--registry",
            &reg_url,
        ],
        Some(&format!(
            "{}\n",
            a3_inv["invite_token_oob"].as_str().unwrap()
        )),
    )
    .await;
    let alice3_pk = Ed25519PublicKey::from_hex(a3_join["device_pubkey"].as_str().unwrap()).unwrap();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "v22pen",
            a3_join["verify_code"].as_str().unwrap(),
            "--yes",
        ],
        None,
    )
    .await;

    // 8. Atomic `hogman kick alice --all --yes` (`#4664`, `#4665` §5, `#4680` §4):
    //    Revokes ALL 3 of alice's mixed personal + server devices in ONE single `RevokeDevice` op
    //    with ONE `gmk_epoch` increment, preserving `owner_ek` and surviving members!
    let st_pre_kick = registry.authority_state(gid).unwrap();
    let seq_before_kick = st_pre_kick.head_seq();
    let gmk_before_kick = st_pre_kick.gmk_epoch();

    let kick_all = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "kick",
            "--pen",
            "v22pen",
            "alice",
            "--all",
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(kick_all["count"], 3);
    assert_eq!(kick_all["entry_seq"], seq_before_kick + 1);
    assert_eq!(kick_all["gmk_epoch"], gmk_before_kick + 1);

    let st_post_kick = registry.authority_state(gid).unwrap();
    assert_eq!(
        st_post_kick.head_seq(),
        seq_before_kick + 1,
        "kick --all MUST emit exactly ONE Layer-0 RevokeDevice entry"
    );
    assert_eq!(
        st_post_kick.gmk_epoch(),
        gmk_before_kick + 1,
        "kick --all MUST rotate GMK exactly ONCE"
    );
    for revoked_pk in [alice1_pk, alice2_pk, alice3_pk] {
        assert!(!st_post_kick.active_devices().contains_key(&revoked_pk));
        assert!(st_post_kick.revoked_pubkeys().contains(&revoked_pk));
    }
    assert!(st_post_kick.active_devices().contains_key(&owner_dev_pk));
    assert!(st_post_kick.active_devices().contains_key(&bob_pk));
    assert!(
        !st_post_kick
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == alice2_pk),
        "atomic kick --all must invalidate server CertGrants"
    );

    // Verify `owner_ek` survived the kick directory update and surviving member `bob` syncs cleanly!
    let owner_store_final = ClientStore::open(owner_dir.clone()).unwrap();
    assert!(
        owner_store_final
            .get_pen(&gid)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .owner_ek
            .is_some(),
        "DirectorySnapshot.owner_ek must be preserved across kick"
    );
    assert!(
        owner_store_final
            .get_pen(&gid)
            .unwrap()
            .auto_renew_grants
            .is_empty(),
        "atomic kick --all must clear auto_renew_grants for revoked server"
    );

    let mut bob_store = ClientStore::open(bob_dir.clone()).unwrap();
    let bob_kc = LocalFileKeychain::open(bob_dir.join("keys")).unwrap();
    let bob_sync = sync_pen_once(&mut bob_store, &bob_kc, "v22pen", None, false, true)
        .await
        .expect("surviving member bob must unwrap post-kick GMK cleanly");
    assert_eq!(bob_sync.gmk_epoch, gmk_before_kick + 1);
    assert!(bob_sync.gmk_unwrap_ok);

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn e2e_server_and_subpen_disambiguation_edge_cases() {
    let tmp = make_temp_dir("disambig");
    let owner_dir = tmp.join("owner");
    let bob_dir = tmp.join("bob");
    let carol_dir = tmp.join("carol");
    let alice1_dir = tmp.join("alice1");
    let alice2_dir = tmp.join("alice2");

    let registry = MockRegistry::start().await;
    let reg_url = registry.url_str();

    let init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "edgepen",
            "--handle",
            "owner",
            "--device-name",
            "owner-mac",
            "--registry",
            &reg_url,
        ],
        None,
    )
    .await;
    let gid = GroupId::from_hex(init["group_id"].as_str().unwrap()).unwrap();

    // Enroll two server-only members sharing the SAME device_name ("nas-box").
    let (_, bob_pk) = enroll_new_member(
        &owner_dir, &bob_dir, "edgepen", &reg_url, "bob", "nas-box", true,
    )
    .await;
    let (_, carol_pk) = enroll_new_member(
        &owner_dir, &carol_dir, "edgepen", &reg_url, "carol", "nas-box", true,
    )
    .await;

    // Create Sub-Pen `edgepen/lab`.
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "create",
            "edgepen/lab",
        ],
        None,
    )
    .await;

    // 1. Server-only handle `bob`: `subpen add edgepen/lab bob --yes` MUST fail closed instructing `--server <device>`!
    let (srv_only_ok, _, srv_only_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "subpen",
            "add",
            "edgepen/lab",
            "bob",
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !srv_only_ok,
        "server-only handle must fail closed on positional subpen add"
    );
    assert!(
        srv_only_err.contains("--server"),
        "expected --server hint for server-only handle, got: {srv_only_err}"
    );

    // 2. Ambiguous `--server nas-box` across bob and carol MUST fail closed with fingerprints + 64-hex pubkeys!
    let (ambig_srv_ok, _, ambig_srv_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "subpen",
            "add",
            "edgepen/lab",
            "--server",
            "nas-box",
            "--yes",
        ],
        None,
    )
    .await;
    assert!(
        !ambig_srv_ok,
        "ambiguous --server name across members must fail closed"
    );
    assert!(
        ambig_srv_err.contains(&format_short_device_fingerprint(&bob_pk))
            && ambig_srv_err.contains(&format_short_device_fingerprint(&carol_pk))
            && ambig_srv_err.contains(&bob_pk.to_hex()),
        "ambiguous --server error must display fingerprints and 64-hex pubkeys, got: {ambig_srv_err}"
    );

    // Passing exact 64-hex pubkey resolves cleanly!
    let exact_add = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "subpen",
            "add",
            "edgepen/lab",
            "--server",
            &bob_pk.to_hex(),
            "--yes",
        ],
        None,
    )
    .await;
    assert_eq!(
        exact_add["added_devices"],
        serde_json::json!([bob_pk.to_hex()])
    );
    assert_eq!(exact_add["issued_grants"].as_array().unwrap().len(), 1);

    // 3. Colliding legacy device names under one member (`alice` having two devices named
    //    `workstation` in DirectorySnapshot) -> non-TTY `server enable alice workstation` fails
    //    closed showing fingerprints & 64-hex pubkeys, and exact 64-hex succeeds!
    let (_, alice1_pk) = enroll_new_member(
        &owner_dir,
        &alice1_dir,
        "edgepen",
        &reg_url,
        "alice",
        "workstation",
        false,
    )
    .await;
    let inv_a2 = run_hogman_json(
        &alice1_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "device",
            "add",
            "--pen",
            "edgepen",
        ],
        None,
    )
    .await;
    let join_a2 = run_hogman_json(
        &alice2_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "join",
            "--stdin",
            "--device-name",
            "workstation-2",
            "--registry",
            &reg_url,
        ],
        Some(&format!(
            "{}\n",
            inv_a2["invite_token_oob"].as_str().unwrap()
        )),
    )
    .await;
    let alice2_pk = Ed25519PublicKey::from_hex(join_a2["device_pubkey"].as_str().unwrap()).unwrap();
    let _ = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "approve",
            "--pen",
            "edgepen",
            join_a2["verify_code"].as_str().unwrap(),
            "--yes",
        ],
        None,
    )
    .await;

    // Simulate pre-v0.2.2 directory where both of alice's devices share device_name "workstation".
    let owner_store = ClientStore::open(owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
    let sk_owner = hogman_cli::ops::load_owner_secret_key(&owner_kc, gid).unwrap();
    let gmk = hogman_cli::ops::load_pen_gmk(&owner_kc, gid)
        .unwrap()
        .unwrap();
    let rec = owner_store.get_pen(&gid).unwrap().clone();
    let mut legacy_dir = rec.directory.clone().unwrap();
    legacy_dir.members.get_mut(&alice2_pk).unwrap().device_name = "workstation".to_owned();
    let signed_legacy = SignedDirectorySnapshot::sign(
        &sk_owner,
        gid,
        rec.owner_epoch,
        rec.gmk_epoch,
        rec.directory_seq + 1,
        &gmk,
        &legacy_dir,
    )
    .unwrap();
    let reg_client = RegistryClient::new(registry.public_url().clone(), true).unwrap();
    reg_client
        .put_directory(&gid, &sk_owner, &signed_legacy.to_canonical_cbor().unwrap())
        .await
        .unwrap();

    let (coll_ok, _, coll_err) = run_hogman(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "server",
            "enable",
            "alice",
            "workstation",
            "--pen",
            "edgepen",
        ],
        None,
    )
    .await;
    assert!(
        !coll_ok,
        "colliding device names in non-TTY server enable must fail closed"
    );
    assert!(
        coll_err.contains(&format_short_device_fingerprint(&alice1_pk))
            && coll_err.contains(&format_short_device_fingerprint(&alice2_pk))
            && coll_err.contains(&alice2_pk.to_hex()),
        "colliding device name error must show fingerprints and 64-hex pubkeys, got: {coll_err}"
    );

    let enable_by_pk = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "server",
            "enable",
            "alice",
            &alice2_pk.to_hex(),
            "--pen",
            "edgepen",
        ],
        None,
    )
    .await;
    assert_eq!(enable_by_pk["device_pubkey"], alice2_pk.to_hex());

    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn n7_and_s10_subprocess_ignores_ambient_proxy_env_doctor_warns_and_json_warns_argv_code() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let tmp = make_temp_dir("n7-proxy-env");
    let owner_dir = tmp.join("owner");
    std::fs::create_dir_all(&owner_dir).unwrap();

    // 1. Bind a local trap TCP listener simulating an ambient proxy that MUST NEVER be dialed!
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits = std::sync::Arc::new(AtomicUsize::new(0));
    let trap_hits_bg = std::sync::Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = trap_listener.accept().await {
            trap_hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    // 2. Bind a loopback relay `/ping` responder + live `MockRegistry`.
    let ping_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ping_addr = ping_listener.local_addr().unwrap();
    let ping_task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = ping_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let registry = MockRegistry::start().await;

    let _init = run_hogman_json(
        &owner_dir,
        &[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "proxypen",
            "--handle",
            "alice",
            "--device-name",
            "alice-mac",
            "--registry",
            registry.public_url().as_str(),
            "--no-service",
            "--no-browser-setup",
        ],
        None,
    )
    .await;

    let trap_proxy_url = format!("http://trapuser:SECRET_TRAP_PASS@{trap_addr}");

    // 3. Run `hogman sync` subprocess with ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY pointing at trap!
    let sync_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &owner_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("HTTP_PROXY", &trap_proxy_url)
        .env("HTTPS_PROXY", &trap_proxy_url)
        .env("ALL_PROXY", &trap_proxy_url)
        .env("http_proxy", &trap_proxy_url)
        .env("https_proxy", &trap_proxy_url)
        .env("all_proxy", &trap_proxy_url)
        .args([
            "--allow-insecure-http",
            "--json",
            "sync",
            "--pen",
            "proxypen",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run hogman sync with ambient proxy env");
    assert!(
        sync_out.status.success(),
        "hogman sync must bypass ambient proxy env vars; stderr:\n{}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "N7: hogman sync subprocess MUST make ZERO connections to ambient proxy trap"
    );

    // 4. Run `hogman doctor --json` subprocess with ambient proxy env vars set & config.proxy unset!
    let doc_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &owner_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .env("HTTP_PROXY", &trap_proxy_url)
        .env("HTTPS_PROXY", &trap_proxy_url)
        .env("ALL_PROXY", &trap_proxy_url)
        .args([
            "--allow-insecure-http",
            "--json",
            "doctor",
            "--relay",
            &format!("http://{ping_addr}"),
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run hogman doctor with ambient proxy env");
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    let doc_stderr = String::from_utf8_lossy(&doc_out.stderr);
    assert!(
        doc_out.status.success(),
        "hogman doctor must succeed against loopback ping; stdout:\n{doc_stdout}\nstderr:\n{doc_stderr}"
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "N7: hogman doctor subprocess MUST make ZERO connections to ambient proxy trap"
    );
    let doc_json: Value = serde_json::from_str(&doc_stdout).expect("valid doctor JSON");
    let env_check = doc_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == "env_proxy_ignored")
        .expect("N7: doctor must emit env_proxy_ignored warning when proxy env vars are set");
    assert_eq!(env_check["status"], "warn");
    let detail = env_check["detail"].as_str().unwrap_or("");
    assert!(
        detail.contains("HTTPS_PROXY")
            && detail.contains("HTTP_PROXY")
            && detail.contains("~/.hogman/config.json")
            && detail.contains("\"proxy\""),
        "unexpected env_proxy_ignored detail: {detail}"
    );
    assert!(
        !doc_stdout.contains("SECRET_TRAP_PASS")
            && !doc_stderr.contains("SECRET_TRAP_PASS")
            && !doc_stdout.contains("trapuser"),
        "N7: doctor must NEVER echo raw proxy env credentials"
    );

    // 5. S10: Positional argv claim-code warning MUST be emitted to stderr EVEN when `--json` is set!
    let s10_dir = tmp.join("s10-json-code");
    std::fs::create_dir_all(&s10_dir).unwrap();
    let s10_out = Command::new(hogman_bin())
        .env("HOGMAN_STATE_DIR", &s10_dir)
        .env("HOGMAN_NO_SERVICE", "1")
        .args([
            "--json",
            "init",
            "PIG-ABCD-EFGH",
            "--offline",
            "--pen",
            "s10pen",
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--no-service",
            "--no-browser-setup",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run hogman --json init with positional code");
    assert!(
        !s10_out.status.success(),
        "offline init with claim code must fail before redemption"
    );
    let s10_stderr = String::from_utf8_lossy(&s10_out.stderr);
    assert!(
        s10_stderr.contains(hogman_cli::cli::POSITIONAL_CLAIM_CODE_ARGV_WARNING),
        "S10: positional argv claim-code warning MUST be emitted to stderr even under --json, got:\n{s10_stderr}"
    );

    trap_task.abort();
    ping_task.abort();
    registry.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
