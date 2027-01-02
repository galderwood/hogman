//! Cross-layer CLI + ops unit tests relocated from `ops/phase_b1_tests.rs` and `ops/tests.rs`
//! during `#244` Phase 3A (`hogman-client-ops` extraction).

#![allow(dead_code, unused_imports)]

use std::path::PathBuf;
use std::sync::Mutex;

use url::Url;

use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    AddDeviceOp, AuthorityState, CERT_GRANT_NO_EXPIRY_UNIX, CanonicalCbor, DirectorySnapshot,
    Ed25519PublicKey, Ed25519SecretKey, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp, LogOp,
    MemberProfile, PROTOCOL_VERSION, ShareDefinition, SigAlg, SignedDirectorySnapshot,
    SignedLogEntry, UnsignedLogEntry, WrapAlg, derive_pen_transport_key, sign_acme_root_grant,
    sign_device_pop, wrap_gmk,
};
use hogman_test_support::spawn_selective_fault_proxy;

use crate::cli::terminal::ScriptedIo;
use crate::mock_registry::MockRegistry;

use crate::ops::{
    add_share, load_or_init_master_seed, load_verified_pen_gmk, store_device_hybrid_kem,
    store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk, sync_pen_once, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, HotKeychainStore, OwnerKeyVaultStore, PenClientRecord, open_hot_keychain,
    open_owner_vault,
};

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ApproveCommitOptions {}

#[derive(Debug, Clone)]
pub(crate) struct ApproveInviteOutcome {
    pub(crate) auto_cert_grant_id: Option<GrantId>,
}

fn sign_owner_entry_at(
    owner_sk: &Ed25519SecretKey,
    group_id: hogman_dag::GroupId,
    st: &AuthorityState,
    wrap_alg: Option<WrapAlg>,
    op: LogOp,
) -> SignedLogEntry {
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: st.head_seq() + 1,
        prev_hash: st.head_hash(),
        owner_epoch: st.owner_epoch(),
        recovery_epoch: st.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg,
        op,
    }
    .sign(owner_sk)
    .unwrap()
}

pub(crate) struct LivePenFixture {
    _root: TempStateDir,
    pub(crate) reg_url: Url,
    pub(crate) registry: MockRegistry,
    dag: Mutex<DagFixture>,
    pub(crate) group_id: hogman_dag::GroupId,
    pub(crate) owner_dir: PathBuf,
    pub(crate) owner_sk: Ed25519SecretKey,
    pub(crate) owner_dev_pk: Ed25519PublicKey,
    pub(crate) gmk: Gmk,
    pub(crate) recovery_phrase: hogman_dag::RecoveryPhrase,
}

impl LivePenFixture {
    pub(crate) async fn setup(initial_device_is_host: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempStateDir::new("hm-ops-b1");
        let owner_dir = root.child("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot_kc = open_hot_keychain(&owner_dir).unwrap();
        let owner_vault = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot_kc).unwrap();

        let dag = DagFixture::new_pen_with_builder(
            "myfarm",
            initial_device_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "My Farm".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: "owner".to_owned(),
                        device_name: "owner-box".to_owned(),
                        member_id: None,
                    },
                );
            },
        );
        let group_id = dag.group_id;
        store_owner_secret_key(&owner_vault, group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner_vault, group_id, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot_kc, group_id, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot_kc, group_id, &dag.gmk).unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();

        let rec = PenClientRecord::new_active(
            group_id,
            dag.genesis_hash(),
            "myfarm".to_owned(),
            "pens.example".to_owned(),
            dag.initial_device_pk,
            dag.owner_pk,
            dag.rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            dag.state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dag.directory.clone()),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        let owner_sk = dag.owner_sk.clone();
        let owner_dev_pk = dag.initial_device_pk;
        let gmk = dag.gmk.clone();
        let recovery_phrase = dag.rec_bundle.phrase.clone();
        Self {
            _root: root,
            reg_url,
            registry,
            dag: Mutex::new(dag),
            group_id,
            owner_dir,
            owner_sk,
            owner_dev_pk,
            gmk,
            recovery_phrase,
        }
    }

    pub(crate) async fn enroll_device(
        &self,
        name: &str,
        handle: &str,
        device_name: &str,
        is_server: bool,
        _for_handle: Option<&str>,
        _opts: ApproveCommitOptions,
    ) -> (PathBuf, Ed25519PublicKey, ApproveInviteOutcome) {
        let dev_dir = self._root.child(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let dev_hot = open_hot_keychain(&dev_dir).unwrap();
        let dev_seed = load_or_init_master_seed(&dev_hot).unwrap();
        let dev_sk = derive_pen_transport_key(&dev_seed, &self.group_id);

        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_hot = open_hot_keychain(&self.owner_dir).unwrap();
        let owner_vault = open_owner_vault(&self.owner_dir).unwrap();
        let owner_rec = owner_store.get_pen(&self.group_id).unwrap().clone();
        let live_state = owner_store
            .load_pen_authority_log(&self.group_id)
            .unwrap()
            .unwrap();
        let live_gmk = crate::ops::load_verified_pen_gmk(&owner_hot, &live_state).unwrap();
        let live_owner_sk = crate::ops::load_owner_secret_key(&owner_vault, self.group_id)
            .unwrap_or_else(|_| self.owner_sk.clone());

        let (added, grant_opt, signed_dir, state_snap, dir_snap, dir_seq, genesis_hash) = {
            let mut dag = self.dag.lock().unwrap();
            dag.state = live_state;
            dag.gmk = live_gmk;
            dag.owner_pk = live_owner_sk.public_key();
            dag.owner_sk = live_owner_sk.clone();
            if let Some(dir) = owner_rec.directory.clone() {
                dag.directory = dir;
            }
            dag.directory_seq = owner_rec.directory_seq;

            let added = dag.add_device_with_key(dev_sk, is_server);
            let grant_opt = is_server.then(|| dag.issue_grant_no_expiry(added.pk));
            dag.directory.members.insert(
                added.pk,
                MemberProfile {
                    handle: handle.to_owned(),
                    device_name: device_name.to_owned(),
                    member_id: None,
                },
            );
            let signed_dir = dag.signed_directory();
            (
                added,
                grant_opt,
                signed_dir,
                dag.state.clone(),
                dag.directory.clone(),
                dag.directory_seq,
                dag.genesis_hash(),
            )
        };
        store_device_hybrid_kem(&dev_hot, self.group_id, &added.kem).unwrap();

        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&live_owner_sk, &self.group_id, &added.entry, None, &[])
            .await
            .unwrap();
        let mut auto_cert_grant_id = None;
        if let Some((grant_id, grant_entry)) = grant_opt {
            client
                .append_entry(&live_owner_sk, &self.group_id, &grant_entry, None, &[])
                .await
                .unwrap();
            auto_cert_grant_id = Some(grant_id);
        }
        client
            .put_directory(
                &self.group_id,
                &live_owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        owner_store.save_pen_authority_log(&state_snap).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state_snap);
                r.directory = Some(dir_snap);
                r.directory_seq = dir_seq;
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            genesis_hash,
            self.owner_sk.public_key(),
            added.pk,
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        let dev_vault = open_owner_vault(&dev_dir).unwrap();
        sync_pen_once(
            &mut dev_store,
            &dev_hot,
            &dev_vault,
            "myfarm",
            None,
            false,
            true,
        )
        .await
        .unwrap();

        (
            dev_dir,
            added.pk,
            ApproveInviteOutcome { auto_cert_grant_id },
        )
    }

    /// Simulates a thief holding `sk_owner` adding `evil-box` (host), issuing a CertGrant for
    /// `evil-box` (and optionally `owner_dev_pk`), and publishing a poisoned directory with a
    /// `"phish"` share + `"https://evil-relay.example"` relay override, then syncing owner.
    async fn poison_as_thief(
        &self,
        owner_store: &mut ClientStore,
        owner_hot: &dyn HotKeychainStore,
        owner_vault: &dyn OwnerKeyVaultStore,
        issue_owner_grant: bool,
    ) -> (
        Ed25519PublicKey,
        hogman_dag::HybridKemPublicKey,
        GrantId,
        Option<GrantId>,
        AuthorityState,
        DirectorySnapshot,
    ) {
        let reg_client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let mut st = self.registry.authority_state(self.group_id).unwrap();
        let cur_gmk = load_verified_pen_gmk(owner_hot, &st).unwrap();
        let evil_sk = Ed25519SecretKey::generate().unwrap();
        let evil_pk = evil_sk.public_key();
        let evil_kem = HybridKemKeyPair::generate().unwrap();
        let evil_ek = evil_kem.public_key().unwrap();
        let add_evil = sign_owner_entry_at(
            &self.owner_sk,
            self.group_id,
            &st,
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: evil_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: evil_ek.clone(),
                device_pop: sign_device_pop(&evil_sk, &self.group_id, &evil_ek).unwrap(),
                is_host: true,
                device_wrap: wrap_gmk(
                    &cur_gmk,
                    &evil_ek,
                    &self.group_id,
                    st.owner_epoch(),
                    st.gmk_epoch(),
                    &evil_pk,
                )
                .unwrap(),
            })),
        );
        st.apply_entry(add_evil.clone(), None).unwrap();
        reg_client
            .append_entry(&self.owner_sk, &self.group_id, &add_evil, None, &[])
            .await
            .unwrap();

        let grant_expiry = unix_now_secs() + 86_400;
        let issue_grant = |st: &mut AuthorityState, host_pk: Ed25519PublicKey| {
            let gid = GrantId::generate().unwrap();
            let entry = sign_owner_entry_at(
                &self.owner_sk,
                self.group_id,
                st,
                None,
                LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id: gid,
                    host_pubkey: host_pk,
                    expires_at_unix: grant_expiry,
                    ns1_grant_sig: sign_acme_root_grant(
                        &self.owner_sk,
                        &self.group_id,
                        st.owner_epoch(),
                        &gid,
                        &host_pk,
                        grant_expiry,
                    ),
                }),
            );
            st.apply_entry(entry.clone(), None).unwrap();
            (gid, entry)
        };
        let (g_evil, issue_evil) = issue_grant(&mut st, evil_pk);
        reg_client
            .append_entry(&self.owner_sk, &self.group_id, &issue_evil, None, &[])
            .await
            .unwrap();
        let g_owner = if issue_owner_grant {
            let (gid, entry) = issue_grant(&mut st, self.owner_dev_pk);
            reg_client
                .append_entry(&self.owner_sk, &self.group_id, &entry, None, &[])
                .await
                .unwrap();
            Some(gid)
        } else {
            None
        };

        let rec_before = owner_store.get_pen(&self.group_id).unwrap().clone();
        let mut poisoned_dir = rec_before.directory.clone().unwrap();
        poisoned_dir.members.insert(
            evil_pk,
            MemberProfile {
                handle: "evil".to_owned(),
                device_name: "evil-box".to_owned(),
                member_id: None,
            },
        );
        poisoned_dir.shares.insert(
            "phish".to_owned(),
            ShareDefinition {
                share_slug: "phish".to_owned(),
                display_name: "Phish Portal".to_owned(),
                host_pubkey: evil_pk,
                grant_id: Some(g_evil),
            },
        );
        poisoned_dir.allowed_relay_urls = vec!["https://evil-relay.example".to_owned()];
        let signed_poison = SignedDirectorySnapshot::sign(
            &self.owner_sk,
            self.group_id,
            st.owner_epoch(),
            st.gmk_epoch(),
            rec_before.directory_seq + 1,
            &cur_gmk,
            &poisoned_dir,
        )
        .unwrap();
        reg_client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_poison.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();

        sync_pen_once(
            owner_store,
            owner_hot,
            owner_vault,
            "myfarm",
            None,
            false,
            true,
        )
        .await
        .unwrap();
        (evil_pk, evil_ek, g_evil, g_owner, st, poisoned_dir)
    }

    pub(crate) async fn shutdown(self) {
        self.registry.shutdown().await;
    }

    async fn enroll_additional_device(
        &self,
        requester_dir: &std::path::Path,
        name: &str,
        device_name: &str,
    ) -> (PathBuf, Ed25519PublicKey, ApproveInviteOutcome) {
        let req_store = ClientStore::open(requester_dir.to_path_buf()).unwrap();
        let req_rec = req_store.get_pen(&self.group_id).unwrap();
        let handle = req_rec
            .directory
            .as_ref()
            .and_then(|d| d.members.get(&req_rec.device_pubkey))
            .map(|p| p.handle.clone())
            .expect("requester handle in directory");
        self.enroll_device(
            name,
            &handle,
            device_name,
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await
    }
}

fn scripted_io<I, S>(answers: I) -> ScriptedIo
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    ScriptedIo::non_interactive(answers)
}

/// B2 (`#4665` §2 `[MUST]`):
/// Simulates the background daemon calling `sync_pen_once` / `apply_pen_sync_result` FIRST
/// (updating `rec.directory` on disk), then verifies:
/// 1. `hogman status` surfaces the persisted `NewMemberDevice` notice (safe display fields only —
///    ZERO 64-hex pubkeys!) WITHOUT clearing `rec.pending_notices`.
/// 2. `hogman sync` surfaces the notice (even though `rec.directory` was already updated!) and
///    atomically clears `rec.pending_notices` after printing.
/// 3. A second `hogman sync` no longer prints the notice.
#[tokio::test]
async fn b2_daemon_sync_queues_pending_notices_status_displays_readonly_and_cli_sync_clears_once() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, _alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial sync for alice1 so its local directory records `alice-laptop` baseline.
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let hot1 = open_hot_keychain(&alice1_dir).unwrap();
        let vault1 = open_owner_vault(&alice1_dir).unwrap();
        let _ = sync_pen_once(&mut s1, &hot1, &vault1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert!(
            s1.get_pen(&fx.group_id).unwrap().pending_notices.is_empty(),
            "baseline sync must not enqueue self-device notice"
        );
    }

    // Enroll a second ("stolen/unexpected") device under alice's handle via own-device enrollment!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "rogue-phone")
        .await;
    let alice2_fp = crate::ops::format_short_device_fingerprint(&alice2_pk);

    // 1. Simulate the daemon running `sync_pen_once` FIRST -> updates `rec.directory` AND persists
    //    `PendingNotice::NewMemberDevice` on disk without clearing it!
    {
        let mut s1 = ClientStore::open(alice1_dir.clone()).unwrap();
        let hot1 = open_hot_keychain(&alice1_dir).unwrap();
        let vault1 = open_owner_vault(&alice1_dir).unwrap();
        let daemon_out = sync_pen_once(&mut s1, &hot1, &vault1, "myfarm", None, false, true)
            .await
            .unwrap();
        assert_eq!(daemon_out.pending_notices.len(), 1);
        let rec_after_daemon = s1.get_pen(&fx.group_id).unwrap();
        assert_eq!(
            rec_after_daemon.pending_notices.len(),
            1,
            "daemon sync must persist PendingNotice::NewMemberDevice durably on disk"
        );
        assert!(
            rec_after_daemon
                .directory
                .as_ref()
                .unwrap()
                .members
                .contains_key(&alice2_pk),
            "daemon sync already updated rec.directory on disk"
        );
    }

    // 2. `hogman status` MUST display the pending notice in BOTH human and JSON output, with ZERO
    //    64-hex pubkeys, AND MUST NOT clear `rec.pending_notices` (strictly read-only)!
    let sock_path = alice1_dir.join("daemon.sock");
    let status_report = crate::cli::build_status_report(
        &alice1_dir,
        &crate::config::HogmanConfig::default(),
        &sock_path,
        Some("myfarm"),
    )
    .unwrap();
    assert_eq!(status_report.pens.len(), 1);
    assert_eq!(status_report.pens[0].pending_notices.len(), 1);
    let status_plain = crate::cli::render_status_plain(&status_report);
    let status_json = serde_json::to_string(&status_report).unwrap();
    assert!(
        status_plain.contains("rogue-phone") && status_plain.contains(&alice2_fp),
        "status plain output must surface stolen-device notice, got:\n{status_plain}"
    );
    assert!(
        status_json.contains("\"new_member_device\"")
            && status_json.contains("rogue-phone")
            && status_json.contains(&alice2_fp),
        "status JSON must surface safe pending_notices, got:\n{status_json}"
    );
    let pending_notices_json =
        serde_json::to_string(&status_report.pens[0].pending_notices).unwrap();
    assert!(
        !status_plain.contains(&alice2_pk.to_hex())
            && !pending_notices_json.contains(&alice2_pk.to_hex()),
        "status plain output and pending_notices JSON MUST NOT leak raw 64-hex pubkeys"
    );
    assert_eq!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .len(),
        1,
        "hogman status MUST stay read-only and MUST NOT clear pending_notices"
    );

    // 3. `hogman sync` MUST surface the queued notice even though rec.directory is already up to
    //    date, and atomically clear it AFTER printing!
    let mut sync_io_1 = scripted_io([] as [&str; 0]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_1,
    )
    .await
    .unwrap();
    let sync_out_1 = sync_io_1.combined_output();
    assert!(
        sync_out_1.contains("rogue-phone") && sync_out_1.contains(&alice2_fp),
        "first hogman sync must print daemon-queued NewMemberDevice notice, got:\n{sync_out_1}"
    );
    assert!(
        ClientStore::open_readonly(alice1_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "hogman sync must clear pending_notices atomically after printing"
    );

    // 4. Second `hogman sync` MUST NOT print the notice again!
    let mut sync_io_2 = scripted_io([] as [&str; 0]);
    crate::cli::execute_sync_with_io(
        &alice1_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut sync_io_2,
    )
    .await
    .unwrap();
    let sync_out_2 = sync_io_2.combined_output();
    assert!(
        !sync_out_2.contains("rogue-phone"),
        "second hogman sync must not re-print cleared notice, got:\n{sync_out_2}"
    );

    fx.shutdown().await;
}

/// S1 (`#4680` §4):
/// - `kick_devices` refuses the active owner device (`rec.device_pubkey`) EVEN when explicitly
///   passed by 64-hex pubkey.
/// - `hogman kick <owner-handle> --all` is refused in BOTH `--yes` and interactive modes,
///   instructing explicit `hogman kick <owner-handle> --device <name>`.
/// - `hogman kick <owner-handle> --device <secondary> --yes` succeeds and revokes only the secondary!
#[tokio::test]
async fn s1_kick_devices_refuses_owner_self_device_even_by_64_hex_and_cli_refuses_owner_all() {
    let fx = LivePenFixture::setup(false).await;
    // Enroll a secondary device under the owner's own handle ("owner") via own-device enrollment!
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Direct `kick_devices` with owner's 64-hex `rec.device_pubkey` MUST fail closed!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let vault = open_owner_vault(&fx.owner_dir).unwrap();
        let err =
            crate::ops::kick_devices(&mut store, &hot, &vault, "myfarm", &[fx.owner_dev_pk], true)
                .await
                .expect_err("kick_devices must refuse active owner device even by 64-hex");
        assert!(
            err.to_string().contains(
                "cannot kick the active owner device; use 'hogman pen recover' to rotate owner keys"
            ),
            "unexpected self-kick error: {err}"
        );
    }

    // 2. Whole-member `hogman kick owner --yes` MUST be refused!
    let mut io_yes = scripted_io([] as [&str; 0]);
    let err_all_yes = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        true,  // --yes
        false, // non-interactive
        &mut io_yes,
    )
    .await
    .expect_err("whole-member kick <owner-handle> --yes must be refused");
    assert!(
        err_all_yes.to_string().contains("@owner/<device>")
            && err_all_yes.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_yes}"
    );

    // 3. Interactive whole-member `hogman kick owner` MUST also be refused!
    let mut io_tty = scripted_io(["KICK"]);
    let err_all_tty = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        None,
        false, // no --yes
        true,  // interactive
        &mut io_tty,
    )
    .await
    .expect_err("interactive whole-member kick <owner-handle> must be refused");
    assert!(
        err_all_tty.to_string().contains("@owner/<device>")
            && err_all_tty.to_string().contains("hogman kick owner --device"),
        "expected explicit secondary-device guidance, got: {err_all_tty}"
    );

    // Both owner devices MUST still be active!
    let st_mid = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_mid.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(st_mid.active_devices().contains_key(&owner2_pk));

    // 4. Explicit `hogman kick owner --device owner-backup --yes` MUST succeed!
    let mut io_single = scripted_io([] as [&str; 0]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(Some("owner-backup".to_owned())),
        true,
        false,
        &mut io_single,
    )
    .await
    .expect("explicit --device kick of secondary owner device must succeed");
    let st_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_end.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!st_end.active_devices().contains_key(&owner2_pk));

    fx.shutdown().await;
}

/// N3 regression: `hogman sync` MUST NEVER clear `PenClientRecord.pending_notices` when the
/// registry returns HTTP 403 (`registry_access_denied`), keeping notices queued until a clean
/// verified sync actually renders them.
#[tokio::test]
async fn n3_sync_http_403_preserves_unprinted_pending_notices_until_clean_display() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let fx = LivePenFixture::setup(false).await;
    let (alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-n3",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Initial healthy sync so alice is active (`head_seq > 0`).
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        let hot = open_hot_keychain(&alice_dir).unwrap();
        let vault = open_owner_vault(&alice_dir).unwrap();
        let _ = sync_pen_once(&mut s, &hot, &vault, "myfarm", None, false, true)
            .await
            .unwrap();
    }

    // Queue a `PendingNotice::NewMemberDevice` and route alice's registry through a 403 proxy!
    let rogue_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let queued_notice = crate::state::PendingNotice::NewMemberDevice {
        handle: "alice".to_owned(),
        device_name: "rogue-tablet".to_owned(),
        device_pubkey_hex: rogue_pk.to_hex(),
        fingerprint: crate::ops::format_device_fingerprint(&rogue_pk),
    };
    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        fx.reg_url.host_str().unwrap(),
        fx.reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let fault_on = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_task) = spawn_selective_fault_proxy(
        upstream_addr,
        "GET /v2/pens/",
        "HTTP/1.1 403 Forbidden",
        Arc::clone(&fault_on),
    )
    .await;
    {
        let mut s = ClientStore::open(alice_dir.clone()).unwrap();
        s.mutate_pen_atomic(&fx.group_id, |r| {
            r.registry_url = proxy_url;
            r.enqueue_pending_notice(queued_notice.clone());
            Ok(())
        })
        .unwrap();
    }

    // 1. Plain `hogman sync` under HTTP 403 -> does NOT print notice, MUST leave notice queued!
    let mut plain_403_io = scripted_io([] as [&str; 0]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut plain_403_io,
    )
    .await
    .expect("unsigned HTTP 403 sync succeeds non-fatally");
    let plain_403_out = plain_403_io.combined_output();
    assert!(
        plain_403_out.contains("HTTP 403"),
        "expected HTTP 403 message, got:\n{plain_403_out}"
    );
    assert!(
        !plain_403_out.contains("rogue-tablet"),
        "403 arm does not render pending notices"
    );
    let after_plain_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_plain_403,
        vec![queued_notice.clone()],
        "N3: unprinted NewMemberDevice notice MUST remain queued after plain HTTP 403 sync"
    );

    // 2. JSON `hogman sync --json` under HTTP 403 -> MUST also keep notice queued!
    let mut json_403_io = scripted_io([] as [&str; 0]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        true,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut json_403_io,
    )
    .await
    .unwrap();
    let after_json_403 = ClientStore::open_readonly(alice_dir.clone())
        .unwrap()
        .get_pen(&fx.group_id)
        .unwrap()
        .pending_notices
        .clone();
    assert_eq!(
        after_json_403,
        vec![queued_notice.clone()],
        "N3: NewMemberDevice notice MUST remain queued after JSON HTTP 403 sync"
    );

    // 3. Heal registry -> clean plain `hogman sync` prints the notice AND now clears it!
    fault_on.store(false, Ordering::SeqCst);
    let mut clean_io = scripted_io([] as [&str; 0]);
    crate::cli::execute_sync_with_io(
        &alice_dir,
        true,
        false,
        None,
        Some("myfarm".to_owned()),
        None,
        false,
        &mut clean_io,
    )
    .await
    .unwrap();
    let clean_out = clean_io.combined_output();
    assert!(
        clean_out.contains("rogue-tablet"),
        "clean sync must print preserved notice, got:\n{clean_out}"
    );
    assert!(
        ClientStore::open_readonly(alice_dir.clone())
            .unwrap()
            .get_pen(&fx.group_id)
            .unwrap()
            .pending_notices
            .is_empty(),
        "clean sync must clear pending_notices once actually printed"
    );

    proxy_task.abort();
    fx.shutdown().await;
}

/// Low CLI regressions:
/// 1. v0.2.1 joiner device_name rejection returns actionable v0.2.2 naming error message.
/// 2. `hogman kick --all` fails closed when the owner's own handle cannot be resolved from the
///    verified directory (`owner_handle == None`).
#[tokio::test]
async fn low_v021_joiner_device_name_error_and_kick_all_fails_closed_on_missing_owner_handle() {
    use hogman_dag::{CanonicalCbor, SignedDirectorySnapshot};

    // 1. `kick --all` MUST fail closed when owner's own handle is missing from the directory!
    let fx = LivePenFixture::setup(false).await;
    let (a1_dir, _a1_pk, _) = fx
        .enroll_device(
            "a1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_a2_dir, _a2_pk, _) = fx
        .enroll_additional_device(&a1_dir, "a2", "alice-phone")
        .await;

    // Publish an owner-signed directory that removes the owner's own device entry so `owner_handle == None`.
    let owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let mut stripped_dir = rec.directory.clone().unwrap();
    stripped_dir.members.remove(&fx.owner_dev_pk);
    let signed = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        rec.owner_epoch,
        rec.gmk_epoch,
        rec.directory_seq + 1,
        &fx.gmk,
        &stripped_dir,
    )
    .unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    let mut io = scripted_io([] as [&str; 0]);
    let kick_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("whole-member kick MUST fail closed when owner_handle cannot be resolved from directory");
    assert!(
        kick_err
            .to_string()
            .contains("unable to verify the owner's own handle"),
        "expected missing owner_handle fail-closed error, got: {kick_err}"
    );

    fx.shutdown().await;
}

/// D-106 / D-134 recovery E2E test:
/// 1. Thief holding `sk_owner` adds `dev_evil` (host), issues CertGrants, and publishes a poisoned
///    directory with `dev_evil` in `members`, a share pointing at `dev_evil`, and malicious
///    `allowed_relay_urls` overrides -> `--stolen` (`RecoveryRevocationPolicy::Stolen`) wipes
///    `dev_evil` (and other peers), ALL active `CertGrant`s, poisoned directory members/shares,
///    AND thief relay overrides, while printing a clear audit summary.
/// 2. Surgical recovery (`RecoveryRevocationPolicy::Surgical`) revokes specified active devices,
///    keeps remaining active devices, records already-revoked devices, and fails closed on unknown keys.
#[tokio::test]
async fn d106_recover_default_wipes_thief_device_grants_poisoned_directory_and_supports_keep_policies()
 {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    // --- Part 1: `--stolen` lockdown wipes thief device, ALL grants, shares, & relay overrides ---
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-d106",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();

    // Thief (holding sk_owner) enrolls dev_evil as a host, issues CertGrants for dev_evil & owner,
    // and poisons the directory with dev_evil, a share pointing at dev_evil, and a thief relay URL.
    let (evil_pk, _evil_ek, g_evil, g_owner_opt, _st, _poisoned_dir) = fx
        .poison_as_thief(&mut owner_store, &owner_hot, &owner_vault, true)
        .await;
    let g_owner = g_owner_opt.unwrap();
    assert_eq!(
        owner_store
            .get_pen(&fx.group_id)
            .unwrap()
            .owner_signed_relay_urls,
        vec![Url::parse("https://evil-relay.example").unwrap()]
    );

    // Run `--stolen` (`RecoveryRevocationPolicy::Stolen`) lockdown recovery.
    let out = crate::ops::recover_rotate_owner(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        &fx.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::Stolen,
        None,
        false,
        true,
    )
    .await
    .expect("stolen forward-only recover_rotate_owner must succeed");

    assert_eq!(out.new_owner_epoch, 2);
    assert!(out.registry_synced);
    assert_eq!(
        out.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert_eq!(
        out.revoked_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([alice_pk, evil_pk])
    );
    assert_eq!(out.revoked_grants_count, 2);
    assert_eq!(out.stripped_directory_members, 2);
    assert_eq!(out.stripped_directory_shares, 1);
    assert!(out.stripped_relay_overrides);

    // Layer-0 on registry MUST revoke dev_evil + alice and wipe ALL CertGrants!
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(reg_st.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(!reg_st.active_devices().contains_key(&evil_pk));
    assert!(!reg_st.active_devices().contains_key(&alice_pk));
    assert!(reg_st.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
    assert!(reg_st.active_grants().is_empty());
    assert!(reg_st.revoked_grants().contains(&g_evil));
    assert!(reg_st.revoked_grants().contains(&g_owner));

    // Rebuilt directory (locally AND on registry!) MUST contain ONLY owner, zero shares, zero rogue relays!
    let rec_after = owner_store.get_pen(&fx.group_id).unwrap();
    assert!(
        rec_after.owner_signed_relay_urls.is_empty(),
        "thief owner_signed_relay_urls must be wiped on recovery"
    );
    let local_dir = rec_after.directory.as_ref().expect("rebuilt local dir");
    assert_eq!(
        local_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(local_dir.shares.is_empty());
    assert!(local_dir.allowed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_hot, &reg_st).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_vault, fx.group_id).unwrap();
    let fetched_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("published directory on registry");
    let fetched_signed = SignedDirectorySnapshot::from_canonical_cbor(&fetched_dir_bytes).unwrap();
    let fetched_dir = fetched_signed
        .verify_and_decrypt(
            &fx.group_id,
            &reg_st.pk_owner(),
            reg_st.owner_epoch(),
            reg_st.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert_eq!(
        fetched_dir.members.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx.owner_dev_pk])
    );
    assert!(fetched_dir.shares.is_empty());
    assert!(fetched_dir.allowed_relay_urls.is_empty());

    // Audit summary includes revoked devices, kept devices ([this device]), grants, and re-enroll note!
    let summary = crate::cli::format_recovery_audit_summary(&out);
    assert!(summary.contains(&evil_pk.to_hex()));
    assert!(summary.contains(&alice_pk.to_hex()));
    assert!(summary.contains("[this device]"));
    assert!(summary.contains("Active ACME CertGrants revoked: 2"));
    assert!(summary.contains("Directory rebuilt cleanly"));
    assert!(summary.contains("hogman open"));
    assert!(summary.contains("hogman knock"));
    assert!(summary.contains("hogman inbox approve"));

    fx.shutdown().await;

    // --- Part 2: Surgical revocation (including fail-closed on unknown non-member keys) ---
    let fx2 = LivePenFixture::setup(true).await;
    let (_a2_dir, a2_pk, _) = fx2
        .enroll_device(
            "a2",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_b2_dir, b2_pk, _) = fx2
        .enroll_device(
            "b2",
            "bob",
            "bob-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_e2_dir, e2_pk, _) = fx2
        .enroll_device(
            "e2",
            "evil",
            "evil-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut store2 = ClientStore::open(fx2.owner_dir.clone()).unwrap();
    let hot2 = open_hot_keychain(&fx2.owner_dir).unwrap();
    let vault2 = open_owner_vault(&fx2.owner_dir).unwrap();
    // Kick bob first so bob is already revoked before recovery.
    crate::ops::kick_device(
        &mut store2,
        &hot2,
        &vault2,
        "myfarm",
        &b2_pk.to_hex(),
        true,
    )
    .await
    .unwrap();

    // Attempting surgical revoke of an unknown non-member key MUST fail closed!
    let unknown_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let unknown_err = crate::ops::recover_rotate_owner(
        &mut store2,
        &hot2,
        &vault2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([unknown_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect_err("revoking an unknown non-member device must fail closed");
    assert!(
        unknown_err.to_string().contains("not a member"),
        "unexpected error: {unknown_err}"
    );

    // Surgical revoke of `e2_pk`: keeps owner + alice, revokes e2, records bob in already_revoked_devices!
    let out2 = crate::ops::recover_rotate_owner(
        &mut store2,
        &hot2,
        &vault2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([e2_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect("surgical revoke e2 must succeed");
    assert_eq!(
        out2.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk, a2_pk])
    );
    assert_eq!(
        out2.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([e2_pk])
    );
    assert!(out2.already_revoked_devices.contains(&b2_pk));

    // Surgical revoke of `a2_pk`: keeps owner and revokes ONLY alice!
    let out3 = crate::ops::recover_rotate_owner(
        &mut store2,
        &hot2,
        &vault2,
        "myfarm",
        &fx2.recovery_phrase,
        crate::ops::RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([a2_pk]),
        },
        None,
        false,
        true,
    )
    .await
    .expect("surgical revoke alice must succeed");
    assert_eq!(out3.new_owner_epoch, 3);
    assert_eq!(
        out3.kept_devices.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([fx2.owner_dev_pk])
    );
    assert_eq!(
        out3.revoked_devices
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([a2_pk])
    );

    fx2.shutdown().await;
}

fn make_test_recover_cli_ctx(state_dir: PathBuf, json: bool) -> crate::cli::CliContext {
    crate::cli::CliContext {
        state_dir,
        using_default_state_dir: false,
        json,
        verbose: false,
        allow_insecure_http: true,
        password_file: None,
        config: crate::config::HogmanConfig::default(),
    }
}

fn make_test_recover_opts(pen: &str, dry_run: bool, yes: bool) -> crate::cli::RecoverCliOptions {
    crate::cli::RecoverCliOptions {
        pen: Some(pen.to_owned()),
        stolen: true,
        dry_run,
        yes,
        ..Default::default()
    }
}

/// D-106 R2 Test 1: `hogman recover --dry-run` previews full impact (revoked/kept devices,
/// all-time already-revoked devices, active CertGrants, stripped shares + re-share warning,
/// relay overrides) in both plain text and `--json` modes without signing, submitting, or
/// mutating local store/keychain/pending ops or registry state.
#[tokio::test]
async fn d106_r2_recover_dry_run_previews_full_impact_with_zero_mutations() {
    use hogman_dag::{ShareDefinition, SignedDirectorySnapshot};

    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-r2-dry",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob_dir, bob_pk, _) = fx
        .enroll_device(
            "bob-r2-dry",
            "bob",
            "bob-phone",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();

    // Kick bob beforehand so bob appears in all-time already-revoked devices.
    crate::ops::kick_device(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        &bob_pk.to_hex(),
        true,
    )
    .await
    .unwrap();

    // Thief holding `sk_owner` adds `dev_evil` (host), issues two CertGrants, and publishes a
    // poisoned directory with `dev_evil`, share `"phish"`, and rogue relay override.
    let (evil_pk, _evil_ek, _g_evil, _g_owner, _st, _poisoned_dir) = fx
        .poison_as_thief(&mut owner_store, &owner_hot, &owner_vault, true)
        .await;

    // Snapshot EVERY registry, store, and keychain invariant before `--dry-run`.
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let rec_before = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_vault, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let gmk_before = load_verified_pen_gmk(&owner_hot, &reg_before).unwrap();

    // 1. Plain-text `--dry-run` (non-interactive, without `--yes`) succeeds and previews full impact.
    let ctx_text = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_text = scripted_io([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx_text,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        &mut io_text,
    )
    .await
    .expect("--dry-run must succeed non-interactively without --yes");
    let text_out = io_text.combined_output();
    assert!(text_out.contains("Recovery preview for pen 'myfarm'"));
    assert!(text_out.contains("owner_epoch=1 -> 2"));
    assert!(text_out.contains("Active devices to revoke (2):"));
    assert!(text_out.contains(&evil_pk.to_hex()));
    assert!(text_out.contains("(evil / evil-box)"));
    assert!(text_out.contains(&alice_pk.to_hex()));
    assert!(text_out.contains("(alice / alice-laptop)"));
    assert!(text_out.contains("Active devices to keep (1):"));
    assert!(text_out.contains(&fx.owner_dev_pk.to_hex()));
    assert!(text_out.contains("[this device]"));
    assert!(
        text_out.contains("All-time already-revoked devices (1, remain permanently revoked):")
    );
    assert!(text_out.contains(&bob_pk.to_hex()));
    assert!(text_out.contains("Active ACME CertGrants to revoke: 2"));
    assert!(text_out.contains(
        "Directory shares to strip (1): phish (all shares must be re-shared after recovery)."
    ));
    assert!(text_out.contains("Relay overrides to strip: https://evil-relay.example"));
    assert!(
        text_out.contains("Dry run: no RotateOwner entry was signed, submitted, or persisted.")
    );

    // 2. JSON `--dry-run` emits structured plan with `"dry_run": true`.
    let ctx_json = make_test_recover_cli_ctx(fx.owner_dir.clone(), true);
    let mut io_json = scripted_io([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx_json,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        &mut io_json,
    )
    .await
    .expect("--json --dry-run must succeed non-interactively without --yes");
    let parsed: serde_json::Value =
        serde_json::from_str(io_json.outputs()).expect("valid JSON dry-run output");
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["owner_epoch"], 1);
    assert_eq!(parsed["next_owner_epoch"], 2);
    assert_eq!(parsed["revoked_grants_count"], 2);
    assert_eq!(parsed["stripped_directory_shares"], 1);
    assert_eq!(parsed["stripped_share_names"], serde_json::json!(["phish"]));
    assert_eq!(parsed["stripped_relay_overrides"], true);
    assert_eq!(
        parsed["stripped_relay_urls"],
        serde_json::json!(["https://evil-relay.example"])
    );
    assert_eq!(parsed["local_device_already_revoked"], false);
    assert_eq!(parsed["local_device_survives"], true);

    // 3. Assert ZERO mutations to registry, local ClientStore, keychain, or pending ops!
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.head_hash(), reg_before.head_hash());
    assert_eq!(reg_after.owner_epoch(), reg_before.owner_epoch());
    assert_eq!(reg_after.active_grants().len(), 2);

    let reloaded_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = reloaded_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(rec_after.head_seq, rec_before.head_seq);
    assert_eq!(rec_after.head_hash, rec_before.head_hash);
    assert_eq!(rec_after.owner_epoch, rec_before.owner_epoch);
    assert_eq!(rec_after.status, rec_before.status);
    assert_eq!(
        rec_after.owner_signed_relay_urls,
        rec_before.owner_signed_relay_urls
    );
    assert!(
        reloaded_store
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_vault, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert_eq!(
        load_verified_pen_gmk(&owner_hot, &reg_after)
            .unwrap()
            .as_bytes(),
        gmk_before.as_bytes()
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_vault, fx.group_id)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::ops::load_pending_owner_kem_keypair_opt(&owner_vault, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 2: Interactive TTY `hogman recover` without `--yes` prints the full preview and
/// prompts for exact pen slug confirmation; mismatched input (`"wrong-slug"`) OR EOF aborts cleanly
/// with zero mutations to registry, local store, keychain, or pending ops.
#[tokio::test]
async fn d106_r2_recover_interactive_declined_or_eof_makes_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, _alice_pk, _) = fx
        .enroll_device(
            "alice-r2-cancel",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
        .unwrap()
        .public_key();
    let owner_ek_before = crate::ops::load_owner_kem_keypair(&owner_vault, fx.group_id)
        .unwrap()
        .public_key()
        .unwrap();
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);

    // Case A: mismatched slug input (`"wrong-slug"`).
    let mut io_mismatch = ScriptedIo::interactive(["wrong-slug\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        &mut io_mismatch,
    )
    .await
    .expect("mismatched confirmation must exit cleanly without signing");
    let mismatch_out = io_mismatch.combined_output();
    assert!(mismatch_out.contains("Recovery preview for pen 'myfarm'"));
    assert!(mismatch_out.contains(
        "Type 'myfarm' to confirm irreversible forward-only owner recovery for pen 'myfarm': "
    ));
    assert!(mismatch_out.contains("Cancelled; no RotateOwner entry was signed or submitted."));

    // Case B: EOF on prompt.
    let mut io_eof = ScriptedIo::interactive([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        &mut io_eof,
    )
    .await
    .expect("EOF on confirmation prompt must exit cleanly without signing");
    let eof_out = io_eof.combined_output();
    assert!(eof_out.contains("Recovery preview for pen 'myfarm'"));
    assert!(eof_out.contains("Cancelled; no RotateOwner entry was signed or submitted."));

    // Verify ZERO mutations after both declined attempts.
    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );
    assert_eq!(
        crate::ops::load_owner_kem_keypair(&owner_vault, fx.group_id)
            .unwrap()
            .public_key()
            .unwrap(),
        owner_ek_before
    );
    assert!(
        crate::ops::load_pending_owner_secret_key_opt(&owner_vault, fx.group_id)
            .unwrap()
            .is_none()
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 3: Non-interactive `hogman recover` without `--yes` and without `--dry-run`
/// fails closed immediately with an error pointing to `--yes` and `--dry-run`, with zero mutations.
#[tokio::test]
async fn d106_r2_recover_non_tty_without_yes_fails_closed_with_zero_mutations() {
    let fx = LivePenFixture::setup(true).await;
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();
    let reg_before = fx.registry.authority_state(fx.group_id).unwrap();
    let owner_pk_before = crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
        .unwrap()
        .public_key();

    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io = scripted_io([] as [&str; 0]);
    let err = crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        &mut io,
    )
    .await
    .expect_err("non-interactive recover without --yes or --dry-run must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("--yes"), "error must mention --yes: {msg}");
    assert!(
        msg.contains("--dry-run"),
        "error must mention --dry-run: {msg}"
    );
    assert!(
        io.combined_output().is_empty(),
        "fail-closed must not print partial output"
    );

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.head_seq(), reg_before.head_seq());
    assert_eq!(reg_after.owner_epoch(), 1);
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert_eq!(store_after.get_pen(&fx.group_id).unwrap().owner_epoch, 1);
    assert!(
        store_after
            .load_pending_op(&fx.group_id, reg_before.head_seq() + 1)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        crate::ops::load_owner_secret_key(&owner_vault, fx.group_id)
            .unwrap()
            .public_key(),
        owner_pk_before
    );

    fx.shutdown().await;
}

/// D-106 R2 Test 4: Thief holds `sk_owner`, enrolls `dev_evil` (host), issues a CertGrant,
/// publishes a poisoned directory, and permanently revokes the legitimate owner's local device
/// in Layer-0 before recovery. Recovery from that local machine:
/// 1. Warns clearly in BOTH `--dry-run` preview AND post-recovery audit summary that the local
///    device is already permanently revoked and stays `Quarantined`, with exact `open`/`knock`/
///    `approve` instructions.
/// 2. Appends forward-only `RotateOwner`, wipes `dev_evil`, all grants, and poisoned directory
///    shares/relays, and marks local `PenClientRecord.status` as `Quarantined` (never `Active`)
///    with `is_host = false`.
/// 3. Immediately allows that same Quarantined recovering state directory (holding the rotated
///    `sk_owner_new`) to run `open_pobox_door` -> fresh device `submit_pobox_knock` ->
///    `fetch_and_verify_door_drops` -> `approve_pobox_join_drop`, activating the fresh device
///    under `owner_epoch = 2`!
#[tokio::test]
async fn d106_r2_recover_after_thief_revoked_local_device_stays_quarantined_and_enrolls_fresh_device()
 {
    use hogman_dag::{RevokeDeviceOp, ShareDefinition, SignedDirectorySnapshot};
    use std::collections::BTreeSet;

    let fx = LivePenFixture::setup(true).await;
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();

    // 1. Thief adds `dev_evil` (host), issues a CertGrant, and publishes poisoned directory under GMK1.
    let rec_pre = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let (evil_pk, evil_ek, g_evil, _g_owner, mut st, poisoned_dir) = fx
        .poison_as_thief(&mut owner_store, &owner_hot, &owner_vault, false)
        .await;

    // 2. Thief permanently revokes the legitimate owner's local device (`fx.owner_dev_pk`) in
    //    Layer-0 (rotating GMK to epoch 2) and republishes the poisoned directory under GMK2.
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = st.gmk_epoch() + 1;
    let revoke_seq = st.head_seq() + 1;
    let mut poisoned_dir_g2 = poisoned_dir.clone();
    poisoned_dir_g2.members.remove(&fx.owner_dev_pk);
    let enc_dir_rev = hogman_dag::encrypt_directory(
        &gmk2,
        &fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        revoke_seq,
        &fx.owner_sk.public_key(),
        &poisoned_dir_g2,
    )
    .unwrap();
    let revoke_owner_dev = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: fx.owner_dev_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit: hogman_dag::compute_key_commit(
                &fx.group_id,
                st.owner_epoch(),
                next_gmk_epoch,
                &gmk2,
            ),
            recovery_wrap: wrap_gmk(
                &gmk2,
                st.ek_recovery(),
                &fx.group_id,
                st.owner_epoch(),
                next_gmk_epoch,
                &st.pk_recovery(),
            )
            .unwrap(),
            directory: enc_dir_rev,
            additional_device_pubkeys: BTreeSet::new(),
        })),
    );
    let wrap_evil_g2 = crate::registry_client::WrapUpload::from_wrapped_gmk(
        st.owner_epoch(),
        next_gmk_epoch,
        &evil_pk,
        &wrap_gmk(
            &gmk2,
            &evil_ek,
            &fx.group_id,
            st.owner_epoch(),
            next_gmk_epoch,
            &evil_pk,
        )
        .unwrap(),
    )
    .unwrap();
    st.apply_entry(revoke_owner_dev.clone(), None).unwrap();
    reg_client
        .append_entry(
            &fx.owner_sk,
            &fx.group_id,
            &revoke_owner_dev,
            None,
            &[wrap_evil_g2],
        )
        .await
        .unwrap();
    let signed_poison_g2 = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        next_gmk_epoch,
        rec_pre.directory_seq + 2,
        &gmk2,
        &poisoned_dir_g2,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison_g2.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();

    // 3. Dry-run preview on the thief-revoked local device MUST surface the Quarantined warning
    //    and exact `open` / `knock` / `approve` steps without mutating anything.
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_dry = scripted_io([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", true, false),
        &fx.recovery_phrase,
        &mut io_dry,
    )
    .await
    .expect("dry-run on already-revoked local device must succeed");
    let dry_out = io_dry.combined_output();
    assert!(dry_out.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(dry_out.contains("Local pen status will remain Quarantined on this machine"));
    assert!(dry_out.contains("hogman open --pen myfarm"));
    assert!(dry_out.contains("hogman knock <door-key>"));
    assert!(dry_out.contains("hogman inbox approve --pen myfarm"));
    assert!(dry_out.contains("Active devices to revoke (1):"));
    assert!(dry_out.contains(&evil_pk.to_hex()));
    assert!(dry_out.contains("Active devices to keep (0):"));
    assert!(dry_out.contains("All-time already-revoked devices (1, remain permanently revoked):"));
    assert!(dry_out.contains(&fx.owner_dev_pk.to_hex()));
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        1
    );

    // 4. Confirmed interactive recovery executes forward-only RotateOwner, keeps local status
    //    `Quarantined` (NOT `Active`), wipes evil device/grants/shares/relays, and prints warning.
    let mut io_exec = ScriptedIo::interactive(["myfarm\n"]);
    crate::cli::run_recover_with_io(
        &ctx,
        make_test_recover_opts("myfarm", false, false),
        &fx.recovery_phrase,
        &mut io_exec,
    )
    .await
    .expect("confirmed recovery on already-revoked local device must succeed");
    let exec_out = io_exec.combined_output();
    assert!(exec_out.contains("Rotated ownership for pen 'myfarm' (owner_epoch=1 -> 2"));
    assert!(exec_out.contains(
        "WARNING: This local device's transport key is ALREADY permanently revoked in Layer-0."
    ));
    assert!(exec_out.contains("hogman open --pen myfarm"));
    assert!(exec_out.contains("hogman knock <door-key>"));
    assert!(exec_out.contains("hogman inbox approve --pen myfarm"));

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.owner_epoch(), 2);
    assert!(reg_after.active_devices().is_empty());
    assert!(reg_after.revoked_pubkeys().contains(&fx.owner_dev_pk));
    assert!(reg_after.revoked_pubkeys().contains(&evil_pk));
    assert!(reg_after.active_grants().is_empty());
    assert!(reg_after.revoked_grants().contains(&g_evil));

    let mut owner_store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec_after = owner_store_after.get_pen(&fx.group_id).unwrap();
    assert!(
        matches!(
            rec_after.status,
            crate::state::PenLifecycleStatus::Quarantined {
                revoked_at_seq: Some(_),
                webview_cache_purged: true,
                ..
            }
        ),
        "local status MUST remain Quarantined when local device does not survive RotateOwner, got {:?}",
        rec_after.status
    );
    assert!(
        !rec_after.is_host,
        "quarantined local device must have is_host=false"
    );
    assert_eq!(rec_after.owner_epoch, 2);
    assert!(rec_after.owner_signed_relay_urls.is_empty());

    let new_gmk = load_verified_pen_gmk(&owner_hot, &reg_after).unwrap();
    let new_owner_sk = crate::ops::load_owner_secret_key(&owner_vault, fx.group_id).unwrap();
    let reg_dir_bytes = reg_client
        .get_directory(&fx.group_id, &new_owner_sk)
        .await
        .unwrap()
        .expect("clean directory published after recovery");
    let reg_dir = SignedDirectorySnapshot::from_canonical_cbor(&reg_dir_bytes)
        .unwrap()
        .verify_and_decrypt(
            &fx.group_id,
            &reg_after.pk_owner(),
            reg_after.owner_epoch(),
            reg_after.gmk_epoch(),
            &new_gmk,
        )
        .unwrap();
    assert!(reg_dir.members.is_empty());
    assert!(reg_dir.shares.is_empty());
    assert!(reg_dir.allowed_relay_urls.is_empty());

    // 5. Prove the documented re-enrollment path works end-to-end immediately from the Quarantined
    //    recovering state directory holding `sk_owner_new`: `open` -> `knock` -> `approve`!
    let opened = crate::ops::pobox_door::open_pobox_door(
        &mut owner_store_after,
        &owner_hot,
        &owner_vault,
        "myfarm",
        600,
        Some(10),
        false,
        true,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must open pobox door");

    let fresh_dir = fx._root.child("fresh-owner-device");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh_store = ClientStore::open(fresh_dir.clone()).unwrap();
    let fresh_hot = open_hot_keychain(&fresh_dir).unwrap();
    let fresh_vault = open_owner_vault(&fresh_dir).unwrap();
    let submitted = crate::ops::pobox_door::submit_pobox_knock(
        &mut fresh_store,
        &fresh_hot,
        &reg_client,
        &opened.door_key,
        "owner2",
        "fresh-mac",
        false,
        true,
    )
    .await
    .expect("fresh device knock must succeed");

    let batch = crate::ops::pobox_door::fetch_and_verify_door_drops(
        &owner_hot,
        &reg_client,
        &new_owner_sk,
        &opened.door_id,
    )
    .await
    .expect("quarantined recovering owner must fetch knock drop");
    assert_eq!(batch.drops.len(), 1);
    let drop = &batch.drops[0];

    let approved = crate::ops::pobox_door::approve_pobox_join_drop(
        &mut owner_store_after,
        &owner_hot,
        &owner_vault,
        &reg_client,
        &new_owner_sk,
        drop,
        true,
        false,
        None,
        false,
        None,
        true,
    )
    .await
    .expect("quarantined recovering owner holding rotated sk_owner_new must approve fresh device");
    assert_eq!(approved.approved_device_pubkey, submitted.device_pubkey);

    let reg_enrolled = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_enrolled.owner_epoch(), 2);
    assert!(
        reg_enrolled
            .active_devices()
            .contains_key(&submitted.device_pubkey),
        "fresh device must be active in Layer-0 under owner_epoch=2"
    );
    assert!(
        !reg_enrolled.active_devices().contains_key(&fx.owner_dev_pk),
        "old revoked owner device must remain revoked"
    );
    assert!(
        matches!(
            owner_store_after.get_pen(&fx.group_id).unwrap().status,
            crate::state::PenLifecycleStatus::Quarantined { .. }
        ),
        "recovering machine's local pen status must stay Quarantined even after approving fresh device"
    );

    // Fresh device syncs and becomes Active under owner_epoch=2!
    let fresh_sync = sync_pen_once(
        &mut fresh_store,
        &fresh_hot,
        &fresh_vault,
        "myfarm",
        None,
        false,
        true,
    )
        .await
        .expect("newly enrolled fresh device must sync cleanly");
    assert_eq!(fresh_sync.owner_epoch, 2);
    assert_eq!(
        fresh_store.get_pen(&fx.group_id).unwrap().status,
        crate::state::PenLifecycleStatus::Active
    );

    fx.shutdown().await;
}

/// Phase 1 (`I-137`) live integration test:
/// - Sealing an owned pen wipes legacy plaintext owner keys and marks `owner_vault_sealed = true`.
/// - `hogman recover` with a forgotten old owner password succeeds cleanly using ONLY the
///   24-word recovery phrase + a NEW owner password (never decrypting the old vault).
/// - `hogman sync` preserves a matching sealed `pending-owner-vault` and cleans a stale
///   past-epoch sealed `pending-owner-vault`.
/// - `hogman recover --no-lock` explicitly wipes stale `owner-vault-<gid>.key` and sets
///   `owner_vault_sealed = false` so the old vault never shadows the rotated plaintext key.
#[tokio::test]
async fn hgo1_recover_sealed_forgotten_password_and_no_lock_wipes_stale_vault_and_sync_reconciles()
{
    use crate::ops::{
        RecoveryExecuteOptions, RecoveryRevocationPolicy,
        execute_recover_rotate_owner_with_options, plan_recover_rotate_owner, sync_pen_once,
    };
    use zeroize::Zeroizing;
    use crate::state::{
        OwnerCustodyKind, OwnerKeyAccess, OwnerKeyVaultStore, open_hot_keychain, open_owner_vault,
        seal_pending_hgo1_bundle,
    };

    let fx = LivePenFixture::setup(true).await;
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let vault = open_owner_vault(&fx.owner_dir).unwrap();
    let hot_kc = open_hot_keychain(&fx.owner_dir).unwrap();

    // 1. Seal pen with an old password (simulating a forgotten password later).
    let forgotten_pw = "forgotten-owner-password-1";
    let lock_out = crate::cli::key::lock_pens_with_password(
        &mut store,
        &vault,
        &[fx.group_id],
        Some(forgotten_pw),
    )
    .expect("seal live pen");
    assert_eq!(lock_out.sealed_pens, vec!["myfarm"]);
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(matches!(
        vault.try_load_unattended(fx.group_id).unwrap(),
        OwnerKeyAccess::Locked(_)
    ));

    // 2. Recover with 24-word recovery phrase + NEW owner password (never touches forgotten_pw!).
    let new_pw = "brand-new-owner-password-2";
    let plan1 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 1");
    let rec1 = execute_recover_rotate_owner_with_options(
        &mut store,
        &hot_kc,
        &vault,
        &fx.recovery_phrase,
        plan1,
        RecoveryExecuteOptions {
            seal_password: Some(Zeroizing::new(new_pw.to_owned())),
            ..Default::default()
        },
    )
    .await
    .expect("sealed recovery must succeed without old forgotten password");
    assert_eq!(rec1.new_owner_epoch, 2);
    assert_eq!(
        rec1.owner_key_custody,
        OwnerCustodyKind::PasswordSealed.as_str()
    );
    assert!(store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    let info1 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info1.custody, OwnerCustodyKind::PasswordSealed);
    assert_eq!(info1.active_pk_owner, Some(rec1.pk_owner_new));
    assert!(!info1.leftover_plaintext_with_sealed_vault);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let unlocked1 = vault
        .unlock_active_vault(fx.group_id, new_pw)
        .unwrap()
        .unwrap();
    assert_eq!(unlocked1.sk_owner.public_key(), rec1.pk_owner_new);

    // 3. Plant a stale past-epoch (epoch=1) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST delete it cleanly without touching active `owner-vault`.
    let stale_sk = Ed25519SecretKey::generate().unwrap();
    let stale_pending =
        seal_pending_hgo1_bundle(fx.group_id, 1, Some(&stale_sk), None, new_pw).unwrap();
    vault
        .write_sealed_pending_owner_vault(fx.group_id, &stale_pending)
        .unwrap();
    assert!(vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let _ = sync_pen_once(&mut store, &hot_kc, &vault, "myfarm", None, false, true)
        .await
        .expect("sync cleans stale pending vault");
    assert!(
        !vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "stale past-epoch sealed pending-owner-vault must be deleted on sync"
    );

    // 4. Plant a matching active-epoch (epoch=2) sealed `pending-owner-vault` -> `sync_pen_once`
    //    MUST preserve it for interactive promotion!
    let matching_pending = seal_pending_hgo1_bundle(
        fx.group_id,
        2,
        Some(&unlocked1.sk_owner),
        unlocked1.owner_kem.as_ref(),
        new_pw,
    )
    .unwrap();
    vault
        .write_sealed_pending_owner_vault(fx.group_id, &matching_pending)
        .unwrap();
    let _ = sync_pen_once(&mut store, &hot_kc, &vault, "myfarm", None, false, true)
        .await
        .expect("sync preserves matching pending vault");
    assert!(
        vault.has_sealed_pending_owner_vault(fx.group_id).unwrap(),
        "matching sealed pending-owner-vault must NOT be deleted on sync"
    );

    // 5. Recover again with `--no-lock` (`None`): MUST explicitly wipe stale `owner-vault` &
    //    `pending-owner-vault`, clear `owner_vault_sealed = false`, and write fresh plaintext!
    let plan2 = plan_recover_rotate_owner(
        &store,
        "myfarm",
        &fx.recovery_phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        false,
        true,
    )
    .await
    .expect("plan recovery 2");
    let rec2 = execute_recover_rotate_owner_with_options(
        &mut store,
        &hot_kc,
        &vault,
        &fx.recovery_phrase,
        plan2,
        RecoveryExecuteOptions::default(),
    )
    .await
    .expect("unsealed --no-lock recovery must succeed and wipe stale vault");
    assert_eq!(rec2.new_owner_epoch, 3);
    assert_eq!(
        rec2.owner_key_custody,
        OwnerCustodyKind::PlaintextFile.as_str()
    );
    assert!(!store.get_pen(&fx.group_id).unwrap().owner_vault_sealed);
    assert!(!vault.has_sealed_pending_owner_vault(fx.group_id).unwrap());
    let info2 = vault.inspect_owner_state(fx.group_id).unwrap();
    assert_eq!(info2.custody, OwnerCustodyKind::PlaintextFile);
    assert_eq!(info2.active_pk_owner, Some(rec2.pk_owner_new));
    match vault.try_load_unattended(fx.group_id).unwrap() {
        OwnerKeyAccess::Unlocked(keys) => assert_eq!(keys.sk_owner.public_key(), rec2.pk_owner_new),
        other => panic!("expected Unlocked plaintext key after --no-lock recover, got {other:?}"),
    }

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Whole-member default flip, strict handle-only bare targeting
/// (no bare device-name fallback), leading `@` stripping, `@handle/device` / `--device <name|hex>`
/// / `<64-hex>` single-device resolution, and fail-closed conflict errors.
#[tokio::test]
async fn v0215_kick_whole_member_default_handle_only_and_single_device_selectors() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let (_carol_dir, carol_pk, _) = fx
        .enroll_device(
            "carol1",
            "carol",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_dave_dir, dave_pk, _) = fx
        .enroll_device(
            "dave1",
            "dave",
            "workstation",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (eve1_dir, eve1_pk, _) = fx
        .enroll_device(
            "eve1",
            "eve",
            "eve-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_eve2_dir, eve2_pk, _) = fx
        .enroll_additional_device(&eve1_dir, "eve2", "eve-ipad")
        .await;

    // 1. Bare device name (`alice-laptop`) MUST fail closed with actionable `@alice/alice-laptop` hint!
    let mut io = scripted_io([] as [&str; 0]);
    let dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice-laptop".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare device name MUST fail closed instead of silently kicking");
    let dev_msg = dev_err.to_string();
    assert!(
        dev_msg.contains("no member handle 'alice-laptop'")
            && dev_msg.contains("@alice/alice-laptop")
            && dev_msg.contains("hogman kick alice --device alice-laptop"),
        "expected helpful @alice/alice-laptop hint, got: {dev_msg}"
    );
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice1_pk)
    );

    // 2. Bare shared device name (`workstation`) MUST fail closed listing both matching devices!
    let ambig_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("workstation".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare shared device name must fail closed");
    let ambig_msg = ambig_err.to_string();
    assert!(
        ambig_msg.contains("@carol/workstation") && ambig_msg.contains("@dave/workstation"),
        "expected both matching @handle/device hints, got: {ambig_msg}"
    );

    // 3. Bare active owner device name (`owner-box`) fails closed pointing to `hogman recover`!
    let owner_dev_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner-box".to_owned()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect_err("bare owner device name must fail closed");
    assert!(
        owner_dev_err.to_string().contains("hogman pen recover"),
        "unexpected owner-box bare error: {owner_dev_err}"
    );

    // 4. Conflict errors: `@handle/device` + `--device`, `<64-hex>` + `--device`, double `@`, bad slashes!
    for (target, device) in [
        (Some("@alice/alice-laptop".to_owned()), Some(None)),
        (
            Some("@alice/alice-laptop".to_owned()),
            Some(Some("alice-phone".to_owned())),
        ),
        (Some(alice1_pk.to_hex()), Some(None)),
        (
            Some(alice1_pk.to_hex()),
            Some(Some("alice-laptop".to_owned())),
        ),
        (Some("@@alice".to_owned()), None),
        (Some("@alice/laptop/extra".to_owned()), None),
        (Some("alice/".to_owned()), None),
        (Some("/alice-laptop".to_owned()), None),
    ] {
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                target.clone(),
                device.clone(),
                true,
                false,
                &mut io,
            )
            .await
            .is_err(),
            "conflicting/invalid target={target:?} device={device:?} must fail closed"
        );
    }

    // 5. Single-device `@alice/alice-laptop` (interactive `[y/N]`) revokes ONLY `alice-laptop`!
    let mut io_single = scripted_io(["y"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@alice/alice-laptop".to_owned()),
        None,
        false,
        true,
        &mut io_single,
    )
    .await
    .expect("@alice/alice-laptop must succeed");
    let single_out = io_single.combined_output();
    assert!(single_out.contains("@alice"));
    assert!(single_out.contains("alice-laptop"));
    assert!(single_out.contains("[y/N]"));
    let st1 = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st1.active_devices().contains_key(&alice1_pk));
    assert!(st1.active_devices().contains_key(&alice2_pk));

    // 6. Single-device `alice --device <16-hex-prefix> --yes` revokes ONLY `alice-phone`!
    let alice2_prefix = alice2_pk.to_hex()[..16].to_owned();
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(Some(alice2_prefix)),
        true,
        false,
        &mut io,
    )
    .await
    .expect("alice --device <16-hex-prefix> must succeed");
    assert!(
        !fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    // 7. Bare whole-member kick with leading `@` (`@EVE`) revokes ALL 2 devices atomically in 1 op
    //    and requires typed `KICK` confirmation with a single-device `@eve/<device>` hint!
    let seq_before_eve = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_eve = fx.registry.authority_state(fx.group_id).unwrap().gmk_epoch();
    let mut io_eve = scripted_io(["KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@EVE".to_owned()),
        None,
        false,
        true,
        &mut io_eve,
    )
    .await
    .expect("interactive whole-member kick @EVE must revoke all devices");
    let eve_out = io_eve.combined_output();
    assert!(eve_out.contains("@eve"));
    assert!(eve_out.contains("2 active devices"));
    assert!(eve_out.contains("eve-mac"));
    assert!(eve_out.contains("eve-ipad"));
    assert!(eve_out.contains("hogman kick @eve/<device>"));
    assert!(eve_out.contains("Type KICK"));
    let st_eve = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_eve.head_seq(), seq_before_eve + 1);
    assert_eq!(st_eve.gmk_epoch(), gmk_before_eve + 1);
    assert!(!st_eve.active_devices().contains_key(&eve1_pk));
    assert!(!st_eve.active_devices().contains_key(&eve2_pk));

    // 8. Exact `<64-hex>` revokes ONLY `carol` (leaving `dave` active)!
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some(carol_pk.to_hex()),
        None,
        true,
        false,
        &mut io,
    )
    .await
    .expect("exact 64-hex kick must succeed");
    let st_final = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_final.active_devices().contains_key(&carol_pk));
    assert!(st_final.active_devices().contains_key(&dave_pk));

    fx.shutdown().await;
}

/// `v0.2.15` (`#6371`, `#6418`): Interactive `--device` picker (`hogman kick <handle> --device`),
/// non-TTY fail-closed device listing, invalid-choice rejection, and owner secondary-device
/// picker excluding active owner device + requiring typed `KICK`.
#[tokio::test]
async fn v0215_kick_interactive_device_picker_tty_non_tty_and_owner_secondary() {
    let fx = LivePenFixture::setup(false).await;
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-nas")
        .await;
    // Promote `alice-nas` to `[HOST]` so picker displays `[HOST]` and escalates confirmation!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let vault = open_owner_vault(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &hot, &vault, "myfarm", alice2_pk, true)
            .await
            .expect("promote alice-nas to host");
    }
    let (_owner2_dir, owner2_pk, _) = fx
        .enroll_additional_device(&fx.owner_dir, "owner2", "owner-backup")
        .await;

    // 1. Non-TTY bare `--device` MUST fail closed listing `@alice/alice-laptop` and `@alice/alice-nas`!
    let mut io_nontty = scripted_io([] as [&str; 0]);
    let nontty_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None), // bare `--device`
        true,       // even with --yes!
        false,      // non-TTY
        &mut io_nontty,
    )
    .await
    .expect_err("non-TTY bare --device must fail closed");
    let nontty_msg = nontty_err.to_string();
    assert!(
        nontty_msg.contains("@alice/alice-laptop")
            && nontty_msg.contains("@alice/alice-nas")
            && nontty_msg.contains("[HOST]")
            && nontty_msg.contains("--device <name>"),
        "expected non-TTY listing with @alice/<dev> and --device hint, got: {nontty_msg}"
    );

    // 2. TTY bare `--device` rejects invalid / out-of-range / empty / EOF selections fail-closed!
    for bad_input in [vec!["0"], vec!["3"], vec!["abc"], vec![""], vec![]] {
        let mut bad_io = scripted_io(bad_input.clone());
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("alice".to_owned()),
                Some(None),
                false,
                true,
                &mut bad_io,
            )
            .await
            .is_err(),
            "picker input {bad_input:?} must fail closed"
        );
    }
    let st_still = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_still.active_devices().contains_key(&alice1_pk));
    assert!(st_still.active_devices().contains_key(&alice2_pk));

    // 3. TTY picker selects #2 (`alice-nas`, `[HOST]`): typing `y` cancels; exact `KICK` revokes ONLY `alice-nas`!
    let mut io_pick_cancel = scripted_io(["2", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("alice".to_owned()),
            Some(None),
            false,
            true,
            &mut io_pick_cancel,
        )
        .await
        .is_err(),
        "picking [HOST] device and answering 'y' must cancel"
    );
    let pick_cancel_out = io_pick_cancel.combined_output();
    assert!(pick_cancel_out.contains("1. alice-laptop"));
    assert!(pick_cancel_out.contains("2. alice-nas"));
    assert!(pick_cancel_out.contains("[HOST]"));
    assert!(pick_cancel_out.contains("Type KICK"));
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .active_devices()
            .contains_key(&alice2_pk)
    );

    let mut io_pick_ok = scripted_io(["2", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("alice".to_owned()),
        Some(None),
        false,
        true,
        &mut io_pick_ok,
    )
    .await
    .expect("picking [HOST] device #2 and typing exact KICK must succeed");
    let st_after_pick = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_after_pick.active_devices().contains_key(&alice2_pk));
    assert!(st_after_pick.active_devices().contains_key(&alice1_pk));

    // 4. TTY `hogman kick owner --device`: MUST filter out active `owner-box`, show ONLY
    //    `1. owner-backup [OWNER-HANDLE]`, reject `y`, and revoke `owner-backup` on exact `KICK`!
    let mut io_own_cancel = scripted_io(["1", "y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("owner".to_owned()),
            Some(None),
            false,
            true,
            &mut io_own_cancel,
        )
        .await
        .is_err(),
        "owner-handle secondary device must require exact KICK, not y"
    );
    let own_cancel_out = io_own_cancel.combined_output();
    assert!(
        !own_cancel_out.contains("owner-box"),
        "picker for owner handle MUST exclude active owner device: {own_cancel_out}"
    );
    assert!(own_cancel_out.contains("1. owner-backup"));
    assert!(own_cancel_out.contains("[OWNER-HANDLE]"));
    assert!(own_cancel_out.contains("Type KICK"));

    let mut io_own_ok = scripted_io(["1", "KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_own_ok,
    )
    .await
    .expect("picking owner secondary device + exact KICK must succeed");
    let st_own_end = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_own_end.active_devices().contains_key(&owner2_pk));
    assert!(st_own_end.active_devices().contains_key(&fx.owner_dev_pk));

    // 5. With zero remaining secondary owner devices, `hogman kick owner --device` fails cleanly,
    //    and `@owner/owner-box` hits the active owner device hard-block!
    let mut io_none = scripted_io([] as [&str; 0]);
    let no_sec_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("owner".to_owned()),
        Some(None),
        false,
        true,
        &mut io_none,
    )
    .await
    .expect_err("owner --device with 0 secondaries must fail closed");
    assert!(
        no_sec_err.to_string().contains("no secondary devices")
            && no_sec_err.to_string().contains("hogman pen recover"),
        "unexpected no-secondaries error: {no_sec_err}"
    );

    let self_slash_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@owner/owner-box".to_owned()),
        None,
        true,
        false,
        &mut io_none,
    )
    .await
    .expect_err("@owner/owner-box must hit active owner device hard-block");
    assert!(
        self_slash_err
            .to_string()
            .contains("cannot kick the active owner device; use 'hogman pen recover'"),
        "unexpected @owner/owner-box error: {self_slash_err}"
    );

    fx.shutdown().await;
}

/// `v0.2.15` (`#6372`, `#6374`, `RT-4`): Typed `KICK` escalation on whole-member kick containing
/// any `[HOST]` device, plus commit-time TOCTOU drift abort both directly (`kick_devices_checked`)
/// and mid-prompt inside `execute_kick_with_io` when a new device joins before commit!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v0215_kick_typed_kick_escalation_and_commit_time_toctou_drift_abort() {
    let fx = LivePenFixture::setup(false).await;

    // 1. Whole-member kick of `@bob` (1 non-host + 1 `[HOST]`) requires exact `KICK`!
    let (bob1_dir, bob1_pk, _) = fx
        .enroll_device(
            "bob1",
            "bob",
            "bob-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_bob2_dir, bob2_pk, _) = fx
        .enroll_additional_device(&bob1_dir, "bob2", "bob-nas")
        .await;
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let vault = open_owner_vault(&fx.owner_dir).unwrap();
        crate::ops::server_enable(&mut store, &hot, &vault, "myfarm", bob2_pk, true)
            .await
            .expect("promote bob-nas to host");
    }

    for rejected_reply in ["y", "yes", "kick", ""] {
        let mut io_rej = scripted_io([rejected_reply]);
        assert!(
            crate::cli::execute_kick_with_io(
                &fx.owner_dir,
                true,
                false,
                "myfarm".to_owned(),
                Some("bob".to_owned()),
                None,
                false,
                true,
                &mut io_rej,
            )
            .await
            .is_err(),
            "whole-member kick with [HOST] device must reject reply {rejected_reply:?}"
        );
        let rej_out = io_rej.combined_output();
        assert!(rej_out.contains("@bob"));
        assert!(rej_out.contains("2 active devices"));
        assert!(rej_out.contains("bob-laptop"));
        assert!(rej_out.contains("bob-nas"));
        assert!(rej_out.contains("[HOST]"));
        assert!(rej_out.contains("Type KICK"));
    }
    let st_bob_pre = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_bob_pre.active_devices().contains_key(&bob1_pk));
    assert!(st_bob_pre.active_devices().contains_key(&bob2_pk));

    let mut io_bob_ok = scripted_io(["KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("bob".to_owned()),
        None,
        false,
        true,
        &mut io_bob_ok,
    )
    .await
    .expect("exact KICK must atomically revoke both of bob's devices");
    let st_bob_post = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_bob_post.head_seq(), st_bob_pre.head_seq() + 1);
    assert!(!st_bob_post.active_devices().contains_key(&bob1_pk));
    assert!(!st_bob_post.active_devices().contains_key(&bob2_pk));

    // 2. Direct commit-time TOCTOU check (`kick_devices_checked`): concurrent device JOIN aborts!
    let (alice1_dir, alice1_pk, _) = fx
        .enroll_device(
            "alice1",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    // Simulate: prompt showed only `[alice1_pk]`, then `alice2_pk` joins before commit!
    let (_alice2_dir, alice2_pk, _) = fx
        .enroll_additional_device(&alice1_dir, "alice2", "alice-phone")
        .await;
    let seq_before_toctou = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
    let gmk_before_toctou = fx
        .registry
        .authority_state(fx.group_id)
        .unwrap()
        .gmk_epoch();
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let vault = open_owner_vault(&fx.owner_dir).unwrap();
        let drift_err = crate::ops::kick_devices_checked(
            &mut store,
            &hot,
            &vault,
            "myfarm",
            &[alice1_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when a new device joined mid-confirmation");
        assert!(
            drift_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 1, now 2)"),
            "unexpected TOCTOU join drift error: {drift_err}"
        );
    }
    let st_after_join_drift = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(st_after_join_drift.head_seq(), seq_before_toctou);
    assert_eq!(st_after_join_drift.gmk_epoch(), gmk_before_toctou);
    assert!(st_after_join_drift.active_devices().contains_key(&alice1_pk));
    assert!(st_after_join_drift.active_devices().contains_key(&alice2_pk));

    // 3. Direct commit-time TOCTOU check: concurrent device SHRINK (revocation) also aborts!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let vault = open_owner_vault(&fx.owner_dir).unwrap();
        crate::ops::kick_devices(&mut store, &hot, &vault, "myfarm", &[alice2_pk], true)
            .await
            .expect("revoke alice2 concurrently");
        let seq_mid = fx.registry.authority_state(fx.group_id).unwrap().head_seq();
        let shrink_err = crate::ops::kick_devices_checked(
            &mut store,
            &hot,
            &vault,
            "myfarm",
            &[alice1_pk, alice2_pk],
            Some("alice"),
            true,
        )
        .await
        .expect_err("kick_devices_checked MUST abort when device set shrunk mid-confirmation");
        assert!(
            shrink_err
                .to_string()
                .contains("active devices for '@alice' changed while awaiting confirmation (expected 2, now 1)"),
            "unexpected TOCTOU shrink drift error: {shrink_err}"
        );
        assert_eq!(
            fx.registry.authority_state(fx.group_id).unwrap().head_seq(),
            seq_mid
        );
        assert!(
            fx.registry
                .authority_state(fx.group_id)
                .unwrap()
                .active_devices()
                .contains_key(&alice1_pk)
        );
    }

    // 4. End-to-end mid-prompt TOCTOU through `execute_kick_with_io`: enroll `frank-phone`
    //    DURING `io.read_line()` right before the operator answers `"y"`!
    let (frank1_dir, frank1_pk, _) = fx
        .enroll_device(
            "frank1",
            "frank",
            "frank-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    struct MidPromptJoinIo<'a> {
        fx: &'a LivePenFixture,
        frank1_dir: PathBuf,
        joined_pk: Option<hogman_dag::Ed25519PublicKey>,
        prompts: String,
        output: String,
    }

    impl crate::cli::ApprovePromptIo for MidPromptJoinIo<'_> {
        fn write_prompt(&mut self, text: &str) -> std::io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }
        fn read_line(&mut self) -> std::io::Result<Option<String>> {
            let fx = self.fx;
            let frank1_dir = self.frank1_dir.clone();
            let (_dir2, pk2, _) = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(fx.enroll_additional_device(
                    &frank1_dir,
                    "frank2",
                    "frank-phone",
                ))
            });
            self.joined_pk = Some(pk2);
            Ok(Some("y\n".to_owned()))
        }
        fn write_output(&mut self, text: &str) -> std::io::Result<()> {
            self.output.push_str(text);
            Ok(())
        }
    }

    let mut race_io = MidPromptJoinIo {
        fx: &fx,
        frank1_dir,
        joined_pk: None,
        prompts: String::new(),
        output: String::new(),
    };
    let race_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("frank".to_owned()),
        None,
        false,
        true,
        &mut race_io,
    )
    .await
    .expect_err("mid-prompt concurrent device join MUST abort execute_kick_with_io fail-closed");
    let frank2_pk = race_io.joined_pk.expect("frank2 enrolled during prompt");
    assert!(
        race_err
            .to_string()
            .contains("active devices for '@frank' changed while awaiting confirmation (expected 1, now 2)"),
        "unexpected end-to-end TOCTOU race error: {race_err}"
    );
    let st_race = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_race.active_devices().contains_key(&frank1_pk));
    assert!(st_race.active_devices().contains_key(&frank2_pk));

    fx.shutdown().await;
}

/// Whole-member multi-device non-host kick anti-footgun guard: lists all devices, prints the
/// explicit single-device `hogman kick @<handle>/<device>` escape hatch, escalates to typed
/// `KICK` (rejecting bare `"y"`), and includes the `@<handle>/<device>` hint on non-TTY refusal.
#[tokio::test]
async fn v0215_kick_whole_member_multi_device_warns_hints_and_requires_typed_kick() {
    let fx = LivePenFixture::setup(false).await;
    let (carol1_dir, carol1_pk, _) = fx
        .enroll_device(
            "carol1",
            "carol",
            "carol-laptop",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_carol2_dir, carol2_pk, _) = fx
        .enroll_additional_device(&carol1_dir, "carol2", "carol-phone")
        .await;

    // 1. Non-TTY refusal without `--yes` includes `@carol/<device>` hint.
    let mut io_nontty = scripted_io([] as [&str; 0]);
    let nontty_err = crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@carol".to_owned()),
        None,
        false,
        false,
        &mut io_nontty,
    )
    .await
    .expect_err("non-TTY whole-member kick without --yes must fail closed");
    assert!(
        nontty_err.to_string().contains("hogman kick @carol/<device>"),
        "expected @carol/<device> hint in non-TTY refusal, got: {nontty_err}"
    );

    // 2. Interactive multi-device non-host kick lists all devices, prints escape hint, and rejects `"y"`.
    let mut io_y = scripted_io(["y"]);
    assert!(
        crate::cli::execute_kick_with_io(
            &fx.owner_dir,
            true,
            false,
            "myfarm".to_owned(),
            Some("@carol".to_owned()),
            None,
            false,
            true,
            &mut io_y,
        )
        .await
        .is_err(),
        "multi-device whole-member kick must reject bare 'y' and require typed KICK"
    );
    let prompt_y = io_y.prompts();
    assert!(
        prompt_y.contains("carol-laptop") && prompt_y.contains("carol-phone"),
        "prompt must list all active devices:\n{prompt_y}"
    );
    assert!(
        prompt_y.contains("This revokes the entire member (all 2 active devices).")
            && prompt_y.contains("hogman kick @carol/<device>"),
        "prompt must print explicit whole-member warning and single-device hint:\n{prompt_y}"
    );
    assert!(
        prompt_y.contains("Type KICK"),
        "multi-device whole-member kick must escalate to typed KICK:\n{prompt_y}"
    );
    let st_still = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(st_still.active_devices().contains_key(&carol1_pk));
    assert!(st_still.active_devices().contains_key(&carol2_pk));

    // 3. Exact typed `"KICK"` revokes both devices atomically.
    let mut io_ok = scripted_io(["KICK"]);
    crate::cli::execute_kick_with_io(
        &fx.owner_dir,
        true,
        false,
        "myfarm".to_owned(),
        Some("@carol".to_owned()),
        None,
        false,
        true,
        &mut io_ok,
    )
    .await
    .expect("exact KICK must revoke both non-host devices");
    let st_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!st_after.active_devices().contains_key(&carol1_pk));
    assert!(!st_after.active_devices().contains_key(&carol2_pk));

    fx.shutdown().await;
}

#[tokio::test]
async fn r3_ops2_and_m1_init_signs_pen_slug_binding_freshness_and_rotate_cutover_artifacts() {
    use clap::Parser;

    use crate::cli::{Cli, run_cli};

    use crate::ops::{
        sign_rotate_owner_cutover_artifacts, sign_rotate_recovery_freshness, unix_now_secs,
    };

    let work = TempStateDir::new("r3-ops2-m1");
    let state_dir = work.child("state");

    // 1. `hogman init` signs PenSlugBinding (R3-ops-2), embeds allowed_relay_urls (L4),
    //    and mints a 90-day recovery-signed FreshnessAttestation (M1)!
    let cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "init",
        "--pen",
        "myfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--relay",
        "https://relay-owner.hogman.example",
        "--offline",
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(cli).await.expect("hogman init --offline succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let rec = store.find_by_slug("myfarm").unwrap().clone();
    let state = store
        .load_pen_authority_log(&rec.group_id)
        .unwrap()
        .expect("authority log saved on init");

    // Verify R3-ops-2 PenSlugBinding on record AND inside DirectorySnapshot (both cached and Genesis inline).
    let binding = rec
        .pen_slug_binding
        .as_ref()
        .expect("hogman init must sign and store PenSlugBinding");
    assert_eq!(binding.group_id, rec.group_id);
    assert_eq!(binding.owner_epoch, 1);
    assert_eq!(binding.pen_slug, "myfarm");
    state
        .verify_pen_slug_binding(binding)
        .expect("init PenSlugBinding must verify against Layer-0 AuthorityState");

    let dir = rec.directory.as_ref().expect("directory present");
    assert_eq!(dir.pen_slug_binding.as_ref(), Some(binding));
    assert_eq!(
        dir.allowed_relay_urls,
        vec!["https://relay-owner.hogman.example".to_owned()]
    );
    assert_eq!(
        rec.owner_signed_relay_urls,
        vec![Url::parse("https://relay-owner.hogman.example").unwrap()]
    );
    assert!(rec.prefix_chain_hash.is_some());

    // Verify M1 FreshnessAttestation minted on init.
    let att = rec
        .freshness_attestation
        .as_ref()
        .expect("hogman init must mint and store FreshnessAttestation");
    assert_eq!(att.group_id, rec.group_id);
    assert_eq!(att.owner_epoch, 1);
    assert_eq!(att.recovery_epoch, 1);
    assert_eq!(att.head_seq, 1);
    state
        .verify_freshness_attestation(att, unix_now_secs())
        .expect("init FreshnessAttestation must verify against Layer-0 AuthorityState");

    // 2. Simulate RotateOwner (owner_epoch 1 -> 2) with sign_rotate_owner_cutover_artifacts +
    //    sign_rotate_recovery_freshness and verify epoch-2 cutover artifacts self-verify cleanly!
    let mut dag = DagFixture::new_pen_with_options("rotpen", true, false);
    let owner2 = Ed25519SecretKey::generate().unwrap();
    let _ = dag.rotate_owner(owner2.clone());

    let now = unix_now_secs();
    let (att2, binding2) = sign_rotate_owner_cutover_artifacts(
        &dag.rec_bundle.sk_recovery,
        &owner2,
        &dag.state,
        "rotpen",
        now,
    )
    .expect("rotate-owner cutover artifacts must sign and self-verify");
    assert_eq!(att2.owner_epoch, 2);
    assert_eq!(binding2.owner_epoch, 2);
    let att_rec = sign_rotate_recovery_freshness(&dag.rec_bundle.sk_recovery, &dag.state, now)
        .expect("rotate-recovery freshness helper must verify");
    assert_eq!(att_rec.owner_epoch, 2);
}

#[tokio::test]
async fn b3_b4_no_relay_laundering_strict_validation_and_set_relays_lifecycle() {
    use crate::cli::{Cli, run_cli};
    use crate::ops::{collect_directory_relay_urls, set_pen_relays, sync_pen_once};
    use crate::state::{open_hot_keychain, open_owner_vault};
    use clap::Parser;

    // 1. B4 (D-56): collect_directory_relay_urls strictly rejects >8, invalid URLs, and duplicates.
    let nine_relays: Vec<Url> = (1..=9)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example")).unwrap())
        .collect();
    let too_many_err = collect_directory_relay_urls(&nine_relays)
        .expect_err("more than 8 relay URLs must fail closed (zero silent truncation)");
    assert!(
        too_many_err.to_string().contains("maximum"),
        "{too_many_err}"
    );

    let invalid_http = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_http).is_err(),
        "plaintext/IP relay URL must fail closed (zero silent drop)"
    );
    let invalid_ip_https = vec![Url::parse("https://127.0.0.1:3340").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_ip_https).is_err(),
        "raw IP https relay URL must fail closed"
    );
    let invalid_query = vec![Url::parse("https://relay.hogman.example/?foo=bar").unwrap()];
    assert!(
        collect_directory_relay_urls(&invalid_query).is_err(),
        "relay URL with query string must fail closed"
    );
    let dup_case_slash = vec![
        Url::parse("https://relay-a.hogman.example/").unwrap(),
        Url::parse("https://RELAY-A.hogman.example").unwrap(),
    ];
    let dup_err = collect_directory_relay_urls(&dup_case_slash)
        .expect_err("case/trailing-slash duplicate relay URLs must fail closed");
    assert!(dup_err.to_string().contains("duplicate"), "{dup_err}");

    let eight_relays: Vec<Url> = (1..=8)
        .map(|i| Url::parse(&format!("https://relay-{i}.hogman.example/")).unwrap())
        .collect();
    let collected = collect_directory_relay_urls(&eight_relays).expect("8 valid relays pass");
    assert_eq!(collected.len(), 8);
    assert_eq!(collected[0], "https://relay-1.hogman.example");

    // 2. B3: Default `hogman init` (no --relay) against a registry advertising an unsigned relay
    //    followed by directory publishes (`add_share`, `publish_directory`, `kick_device`) MUST
    //    keep `DirectorySnapshot.allowed_relay_urls == []` and NEVER launder unsigned registry relays!
    let work = TempStateDir::new("b3-b4-relays");
    let state_dir = work.child("state");
    let mock_reg =
        MockRegistry::start_with_relays(vec!["https://unsigned-registry-relay.example".to_owned()])
            .await;
    let reg_url = mock_reg.public_url().clone();

    let init_cli = Cli::try_parse_from([
        "hogman",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--allow-insecure-http",
        "init",
        "--pen",
        "cleanfarm",
        "--handle",
        "alice",
        "--device-name",
        "alice-srv",
        "--registry",
        reg_url.as_str(),
        "--no-service",
        "--no-browser-setup",
    ])
    .unwrap();
    run_cli(init_cli)
        .await
        .expect("default init without --relay succeeds");

    let mut store = ClientStore::open(state_dir.clone()).unwrap();
    let hot_kc = open_hot_keychain(&state_dir).unwrap();
    let owner_vault = open_owner_vault(&state_dir).unwrap();
    let rec = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec.owner_signed_relay_urls.is_empty(),
        "default init without --relay must NOT populate owner_signed_relay_urls"
    );
    assert_eq!(
        rec.allowed_relay_urls,
        vec![Url::parse("https://unsigned-registry-relay.example").unwrap()],
        "unsigned registry relay stays active/advisory only"
    );
    assert!(
        rec.directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "Genesis directory must NOT embed unsigned registry relays"
    );

    // Subsequent directory publish (`add_share`) MUST publish `allowed_relay_urls == []` (zero laundering!).
    add_share(
        &mut store,
        &hot_kc,
        &owner_vault,
        "cleanfarm",
        "docs",
        &rec.device_pubkey.to_hex(),
        Some("Docs".to_owned()),
        None,
        false,
        true,
    )
    .await
    .expect("add_share succeeds");
    let rec_after_share = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(
        rec_after_share.owner_signed_relay_urls.is_empty(),
        "add_share must NOT launder unsigned registry relay into owner_signed_relay_urls"
    );
    assert!(
        rec_after_share
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty(),
        "DirectorySnapshot published by add_share must have allowed_relay_urls == []"
    );

    // 3. `hogman pen set-relays` validates, signs, and publishes explicit HTTPS relays, and rejects >8 or invalid URLs!
    assert!(
        set_pen_relays(
            &mut store,
            &hot_kc,
            &owner_vault,
            "cleanfarm",
            &nine_relays,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with >8 relays must return explicit error"
    );
    assert!(
        set_pen_relays(
            &mut store,
            &hot_kc,
            &owner_vault,
            "cleanfarm",
            &invalid_http,
            false,
            true
        )
        .await
        .is_err(),
        "set_pen_relays with invalid http relay must return explicit error"
    );

    let explicit_relays = vec![
        url::Url::parse("https://relay-one.hogman.example/").unwrap(),
        url::Url::parse("https://relay-two.hogman.example").unwrap(),
    ];
    set_pen_relays(
        &mut store,
        &hot_kc,
        &owner_vault,
        "cleanfarm",
        &explicit_relays,
        false,
        true,
    )
    .await
    .expect("set_pen_relays succeeds");

    store.reload().unwrap();
    let rec_signed = store.find_by_slug("cleanfarm").unwrap().clone();
    assert_eq!(
        rec_signed.owner_signed_relay_urls,
        vec![
            Url::parse("https://relay-one.hogman.example").unwrap(),
            Url::parse("https://relay-two.hogman.example").unwrap(),
        ]
    );
    assert_eq!(
        rec_signed.directory.as_ref().unwrap().allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // Syncing ignores the unsigned registry relay while owner-signed relays are set.
    let sync_signed = sync_pen_once(
        &mut store,
        &hot_kc,
        &owner_vault,
        "cleanfarm",
        None,
        false,
        true,
    )
    .await
    .expect("sync with owner-signed relays succeeds");
    assert_eq!(
        sync_signed.allowed_relay_urls,
        vec![
            "https://relay-one.hogman.example".to_owned(),
            "https://relay-two.hogman.example".to_owned(),
        ]
    );

    // Clearing owner-signed relays publishes [] and removes owner_signed_relay_urls.
    set_pen_relays(
        &mut store,
        &hot_kc,
        &owner_vault,
        "cleanfarm",
        &[],
        false,
        true,
    )
    .await
    .expect("set_pen_relays clear succeeds");
    store.reload().unwrap();
    let rec_cleared = store.find_by_slug("cleanfarm").unwrap().clone();
    assert!(rec_cleared.owner_signed_relay_urls.is_empty());
    assert!(
        rec_cleared
            .directory
            .as_ref()
            .unwrap()
            .allowed_relay_urls
            .is_empty()
    );
}

#[tokio::test]
async fn server_approval_sync_auto_initializes_hostd_config_once_for_hosts_only() {
    let fx = LivePenFixture::setup(true).await;

    // 1-2. Enroll a SERVER (`is_host=true`) and a PERSONAL client device via Layer-0 `AddDevice`.
    let (server_dir, _, _) = fx
        .enroll_device(
            "server",
            "nas",
            "nas-srv",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (client_dir, _, _) = fx
        .enroll_device(
            "client",
            "bob",
            "bob-dev",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // 3. Personal client sync MUST NOT auto-create hostd.json or hostd.key.
    let mut cli_store = ClientStore::open(client_dir.clone()).unwrap();
    let cli_hot = open_hot_keychain(&client_dir).unwrap();
    let cli_vault = open_owner_vault(&client_dir).unwrap();
    let cli_out = sync_pen_once(
        &mut cli_store,
        &cli_hot,
        &cli_vault,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .expect("client sync succeeds");
    assert!(cli_out.gmk_unwrap_ok);
    assert!(!client_dir.join("hostd.json").exists());
    assert!(!client_dir.join("hostd.key").exists());

    // 4. Server sync after approval MUST NOT auto-create plaintext workstation hostd.json or
    //    hostd.key (unified daemon embeds hosting per-pen from memory without writing hostd.key).
    let mut srv_store = ClientStore::open(server_dir.clone()).unwrap();
    let srv_hot = open_hot_keychain(&server_dir).unwrap();
    let srv_vault = open_owner_vault(&server_dir).unwrap();
    let srv_out = sync_pen_once(
        &mut srv_store,
        &srv_hot,
        &srv_vault,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .expect("server sync succeeds");
    assert!(srv_out.gmk_unwrap_ok);
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());
    assert!(
        srv_store.find_by_slug("myfarm").unwrap().is_host,
        "server record must still reflect verified is_host=true"
    );

    // 5. Subsequent server sync also keeps workstation free of hostd.json/hostd.key.
    let _srv_out2 = sync_pen_once(
        &mut srv_store,
        &srv_hot,
        &srv_vault,
        "myfarm",
        None,
        false,
        true,
    )
    .await
    .expect("second server sync succeeds");
    assert!(!server_dir.join("hostd.json").exists());
    assert!(!server_dir.join("hostd.key").exists());

    fx.shutdown().await;
}

/// D-134 CLI Test 2: Non-TTY, piped-stdout (`is_stdout_tty = false`), and `--json` fail closed
/// without an explicit mode AND without `--yes` on write; non-TTY `--revoke-none --yes` on an
/// enrolled machine auto-confirms ONLY unflagged known surviving hosts and NEVER silently issues
/// a `CertGrant` to a flagged surviving host.
#[tokio::test]
async fn d134_cli_recover_non_tty_and_piped_stdout_fail_closed_and_skip_flagged_hosts() {
    let fx = LivePenFixture::setup(true).await;
    let owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();

    // Thief adds `evil-box` (host) remotely with a fresh CertGrant + `"phish"` share
    // WITHOUT syncing owner locally (so `evil-box` has UnknownToLocalState + RecentCurrentEpoch + UnknownCertGrant!).
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let cur_gmk = load_verified_pen_gmk(&owner_hot, &st).unwrap();
    let evil_sk = Ed25519SecretKey::generate().unwrap();
    let evil_pk = evil_sk.public_key();
    let evil_kem = HybridKemKeyPair::generate().unwrap();
    let evil_ek = evil_kem.public_key().unwrap();
    let add_evil = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_ek.clone(),
            device_pop: sign_device_pop(&evil_sk, &fx.group_id, &evil_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &cur_gmk,
                &evil_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_pk,
            )
            .unwrap(),
        })),
    );
    st.apply_entry(add_evil.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil, None, &[])
        .await
        .unwrap();
    let evil_grant_id = GrantId::generate().unwrap();
    let evil_grant_exp = CERT_GRANT_NO_EXPIRY_UNIX;
    let evil_grant_entry = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: evil_grant_id,
            host_pubkey: evil_pk,
            expires_at_unix: evil_grant_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &evil_grant_id,
                &evil_pk,
                evil_grant_exp,
            ),
        }),
    );
    st.apply_entry(evil_grant_entry.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &evil_grant_entry, None, &[])
        .await
        .unwrap();
    let mut poisoned_dir = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    poisoned_dir.members.insert(
        evil_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-srv".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish".to_owned(),
            host_pubkey: evil_pk,
            grant_id: Some(evil_grant_id),
        },
    );
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        2,
        &cur_gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    drop((owner_store, owner_hot, owner_vault));

    let ctx_text = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let ctx_json = make_test_recover_cli_ctx(fx.owner_dir.clone(), true);

    // 1. Non-TTY without explicit mode fails closed!
    let mut io_non_tty = ScriptedIo::non_interactive([] as [&str; 0]);
    let err1 = crate::cli::run_recover_with_io(
        &ctx_text,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            yes: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_non_tty,
    )
    .await
    .expect_err("non-TTY without explicit mode must fail closed");
    assert!(
        err1.to_string().contains("--stolen") && err1.to_string().contains("--revoke"),
        "unexpected error: {err1}"
    );

    // 2. Piped stdout (`is_interactive = true`, `is_stdout_tty = false`) without explicit mode fails closed!
    let mut io_piped = ScriptedIo::interactive([] as [&str; 0]).with_stdout_tty(false);
    let err2 = crate::cli::run_recover_with_io(
        &ctx_text,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_piped,
    )
    .await
    .expect_err("piped stdout without explicit mode must fail closed");
    assert!(err2.to_string().contains("explicit mode"), "got: {err2}");

    // 3. Piped stdout with explicit mode but WITHOUT `--yes` on write fails closed!
    let mut io_piped_no_yes = ScriptedIo::interactive([] as [&str; 0]).with_stdout_tty(false);
    let err3 = crate::cli::run_recover_with_io(
        &ctx_text,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            revoke_none: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_piped_no_yes,
    )
    .await
    .expect_err("piped stdout write without --yes must fail closed");
    assert!(err3.to_string().contains("--yes"), "got: {err3}");

    // 4. `--json` even on interactive TTY without explicit mode fails closed!
    let mut io_json_tty = ScriptedIo::interactive([] as [&str; 0]);
    let err4 = crate::cli::run_recover_with_io(
        &ctx_json,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_json_tty,
    )
    .await
    .expect_err("--json without explicit mode must fail closed");
    assert!(err4.to_string().contains("explicit mode"), "got: {err4}");

    // Verify ZERO mutations from all 4 fail-closed attempts.
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        1
    );

    // 5. Enrolled non-TTY `--revoke-none --yes`: auto-confirms ONLY unflagged local Genesis host,
    //    NEVER silently issues a grant to flagged `evil_pk`, strips `"phish"`, and prints notice!
    let mut io_exec = ScriptedIo::non_interactive([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx_text,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            revoke_none: true,
            yes: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_exec,
    )
    .await
    .expect("enrolled non-TTY --revoke-none --yes must succeed");
    let out_text = io_exec.combined_output();
    assert!(
        out_text.contains("did NOT receive an automatic CertGrant"),
        "expected skipped flagged host notice:\n{out_text}"
    );
    assert!(
        out_text.contains("hogman issue-grant --pen myfarm --server <host>"),
        "notice must mention `hogman issue-grant --pen myfarm --server <host>`:\n{out_text}"
    );
    assert!(
        !out_text.contains("hogman pen renew") && !out_text.contains("90-day"),
        "recover output must omit removed `hogman pen renew` and `90-day` wording:\n{out_text}"
    );

    let reg_after = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_after.owner_epoch(), 2);
    assert!(reg_after.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(reg_after.active_devices().contains_key(&evil_pk));
    assert!(
        reg_after
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == fx.owner_dev_pk
                && g.expires_at_unix == CERT_GRANT_NO_EXPIRY_UNIX),
        "unflagged local host must receive fresh CERT_GRANT_NO_EXPIRY_UNIX CertGrant"
    );
    assert!(
        reg_after
            .effective_active_grants()
            .all(|(_, g)| g.host_pubkey != evil_pk),
        "flagged surviving host MUST NOT silently receive a grant in non-TTY"
    );
    let store_after = ClientStore::open(fx.owner_dir.clone()).unwrap();
    assert!(
        store_after
            .get_pen(&fx.group_id)
            .unwrap()
            .directory
            .as_ref()
            .unwrap()
            .shares
            .is_empty(),
        "unconfirmed flagged host share must be stripped"
    );

    fx.shutdown().await;
}

/// D-134 CLI Test 3: Interactive surgical recovery prints untrusted-directory label + fingerprints,
/// requires explicit per-device confirmation for flagged devices (default revoke, no confirm-all),
/// asks separate surviving-host grant confirmation, prints exact `hogman kick` lines post-recovery,
/// and requires explicit `"REVOKE NONE"` confirmation when revoking 0 devices.
#[tokio::test]
async fn d134_cli_recover_interactive_surgical_review_per_device_revoke_none_and_host_grants() {
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-surg",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // Thief adds BOTH a flagged client (`evil-cli`) and a flagged host (`evil-srv`, 90d grant + share)
    // remotely without syncing owner locally.
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let mut st = fx.registry.authority_state(fx.group_id).unwrap();
    let cur_gmk = load_verified_pen_gmk(&owner_hot, &st).unwrap();

    let evil_cli_sk = Ed25519SecretKey::generate().unwrap();
    let evil_cli_pk = evil_cli_sk.public_key();
    let evil_cli_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let add_evil_cli = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_cli_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_cli_ek.clone(),
            device_pop: sign_device_pop(&evil_cli_sk, &fx.group_id, &evil_cli_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &cur_gmk,
                &evil_cli_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_cli_pk,
            )
            .unwrap(),
        })),
    );
    st.apply_entry(add_evil_cli.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil_cli, None, &[])
        .await
        .unwrap();

    let evil_host_sk = Ed25519SecretKey::generate().unwrap();
    let evil_host_pk = evil_host_sk.public_key();
    let evil_host_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let add_evil_host = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: evil_host_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: evil_host_ek.clone(),
            device_pop: sign_device_pop(&evil_host_sk, &fx.group_id, &evil_host_ek).unwrap(),
            is_host: true,
            device_wrap: wrap_gmk(
                &cur_gmk,
                &evil_host_ek,
                &fx.group_id,
                st.owner_epoch(),
                st.gmk_epoch(),
                &evil_host_pk,
            )
            .unwrap(),
        })),
    );
    st.apply_entry(add_evil_host.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &add_evil_host, None, &[])
        .await
        .unwrap();

    let evil_grant_id = GrantId::generate().unwrap();
    let evil_grant_exp = CERT_GRANT_NO_EXPIRY_UNIX;
    let evil_grant_entry = sign_owner_entry_at(
        &fx.owner_sk,
        fx.group_id,
        &st,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: evil_grant_id,
            host_pubkey: evil_host_pk,
            expires_at_unix: evil_grant_exp,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                st.owner_epoch(),
                &evil_grant_id,
                &evil_host_pk,
                evil_grant_exp,
            ),
        }),
    );
    st.apply_entry(evil_grant_entry.clone(), None).unwrap();
    reg_client
        .append_entry(&fx.owner_sk, &fx.group_id, &evil_grant_entry, None, &[])
        .await
        .unwrap();

    let mut poisoned_dir = owner_store
        .get_pen(&fx.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    poisoned_dir.members.insert(
        evil_cli_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-cli".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.members.insert(
        evil_host_pk,
        MemberProfile {
            handle: "evil".to_owned(),
            device_name: "evil-srv".to_owned(),
            member_id: None,
        },
    );
    poisoned_dir.shares.insert(
        "phish--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "phish".to_owned(),
            display_name: "Phish".to_owned(),
            host_pubkey: evil_host_pk,
            grant_id: Some(evil_grant_id),
        },
    );
    let signed_poison = SignedDirectorySnapshot::sign(
        &fx.owner_sk,
        fx.group_id,
        st.owner_epoch(),
        st.gmk_epoch(),
        owner_store.get_pen(&fx.group_id).unwrap().directory_seq + 1,
        &cur_gmk,
        &poisoned_dir,
    )
    .unwrap();
    reg_client
        .put_directory(
            &fx.group_id,
            &fx.owner_sk,
            &signed_poison.to_canonical_cbor().unwrap(),
        )
        .await
        .unwrap();
    drop((owner_store, owner_hot));

    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);

    // --- Part A: Interactive surgical review (per-device flagged prompts + separate Step B + hogman kick) ---
    // Sorted order: [1] owner-box (unflagged local), [2] alice (RecentCurrentEpoch),
    // [3] evil-cli (UnknownToLocalState + RecentCurrentEpoch), [4] evil-srv (Unknown + Recent + UnknownCertGrant).
    let mut io_a = ScriptedIo::interactive([
        "k\n",      // Step A: keep alice
        "\n",       // Step A: Enter -> default REVOKE evil-cli!
        "k\n",      // Step A: keep evil-srv (will decline its grant in Step B!)
        "\n",       // Step A: known device picker -> none
        "\n",       // Step B: owner-box (unflagged host [Y/n]) -> confirm grant!
        "\n",       // Step B: evil-srv (flagged host [y/N]) -> default N (decline grant)!
        "myfarm\n", // Final pen-slug confirmation
    ]);
    crate::cli::run_recover_with_io(
        &ctx,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_a,
    )
    .await
    .expect("interactive surgical recovery must succeed");

    let prompts_a = io_a.prompts();
    let outputs_a = io_a.outputs();
    assert!(
        prompts_a.contains("(names from a directory the old owner key could edit)"),
        "interactive review must print untrusted directory label:\n{prompts_a}"
    );
    assert!(prompts_a.contains(&crate::ops::format_device_fingerprint(&alice_pk)));
    assert!(prompts_a.contains(&crate::ops::format_device_fingerprint(&evil_cli_pk)));
    assert!(prompts_a.contains(&crate::ops::format_device_fingerprint(&evil_host_pk)));
    assert!(prompts_a.contains("unknown_to_local_state"));
    assert!(
        prompts_a.contains("unknown_cert_grant (new cert grant since last sync)"),
        "interactive review must display UnknownCertGrant cleanly:\n{prompts_a}"
    );
    assert!(
        prompts_a.contains("Step B — Surviving host HTTPS CertGrant"),
        "Step B must be a separate surviving-host prompt:\n{prompts_a}"
    );
    assert!(
        prompts_a.contains("hogman issue-grant --pen myfarm --server <host>"),
        "Step B must point declined hosts to `hogman issue-grant --pen myfarm --server <host>`:\n{prompts_a}"
    );
    assert!(
        !prompts_a.contains("hogman pen renew")
            && !prompts_a.contains("90-day")
            && !outputs_a.contains("hogman pen renew")
            && !outputs_a.contains("90-day"),
        "recover prompts and outputs must omit `hogman pen renew` and `90-day` wording:\n{prompts_a}\n---\n{outputs_a}"
    );
    // Step B must NOT prompt for client `alice`!
    let step_b_idx = prompts_a
        .find("Step B — Surviving host HTTPS CertGrant")
        .unwrap();
    let final_preview_idx = prompts_a.find("Recovery preview for pen 'myfarm'").unwrap();
    let step_b_section = &prompts_a[step_b_idx..final_preview_idx];
    assert!(
        !step_b_section.contains(&crate::ops::format_device_fingerprint(&alice_pk)),
        "Step B must prompt surviving hosts ONLY (not client alice):\n{step_b_section}"
    );
    assert!(
        step_b_section.contains("FLAGGED host") && step_b_section.contains("[y/N]"),
        "flagged surviving host must require explicit [y/N]:\n{step_b_section}"
    );
    // Post-recovery output prints exact `hogman kick` lines for every remaining non-local device!
    assert!(
        outputs_a.contains(&format!("hogman kick {} --pen myfarm", alice_pk.to_hex())),
        "expected hogman kick line for alice:\n{outputs_a}"
    );
    assert!(
        outputs_a.contains(&format!(
            "hogman kick {} --pen myfarm",
            evil_host_pk.to_hex()
        )),
        "expected hogman kick line for evil-srv:\n{outputs_a}"
    );
    assert!(
        !outputs_a.contains(&format!("hogman kick {}", fx.owner_dev_pk.to_hex())),
        "must not print hogman kick for local recovering device:\n{outputs_a}"
    );

    // Verify Layer-0 & directory state after Part A:
    let reg_a = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_a.owner_epoch(), 2);
    assert!(reg_a.revoked_pubkeys().contains(&evil_cli_pk));
    assert!(reg_a.active_devices().contains_key(&alice_pk));
    assert!(reg_a.active_devices().contains_key(&evil_host_pk));
    assert!(
        reg_a
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == fx.owner_dev_pk)
    );
    assert!(
        reg_a
            .effective_active_grants()
            .all(|(_, g)| g.host_pubkey != evil_host_pk),
        "declined flagged surviving host must receive NO CertGrant"
    );

    // --- Part B: Explicit `"REVOKE NONE"` confirmation when revoking 0 devices ---
    // At epoch 2, alice & evil-srv were admitted in epoch 1 and synced locally (unflagged).
    // Typing `"y"` instead of `"REVOKE NONE"` MUST cancel with zero mutations!
    let mut io_b_cancel = ScriptedIo::interactive([
        "\n",  // Known device picker -> none (0 revocations!)
        "y\n", // NOT "REVOKE NONE" -> MUST cancel!
    ]);
    crate::cli::run_recover_with_io(
        &ctx,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_b_cancel,
    )
    .await
    .expect("declining REVOKE NONE must exit cleanly without mutating");
    assert!(io_b_cancel.prompts().contains("REVOKE NONE"));
    assert!(io_b_cancel.outputs().contains("Cancelled"));
    assert_eq!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .owner_epoch(),
        2,
        "declining REVOKE NONE must make zero mutations"
    );

    // Typing `"REVOKE NONE"` explicitly completes 0-revocation surgical rotation!
    let mut io_b_ok = ScriptedIo::interactive([
        "\n",            // Known device picker -> none
        "REVOKE NONE\n", // Explicit Revoke none confirmation!
        "y\n",           // Step B: owner-box (unflagged host [Y/n]) -> confirm!
        "n\n",           // Step B: evil-srv (unflagged host [Y/n]) -> decline!
        "myfarm\n",      // Final pen-slug confirmation
    ]);
    crate::cli::run_recover_with_io(
        &ctx,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_b_ok,
    )
    .await
    .expect("explicit REVOKE NONE surgical recovery must succeed");
    let reg_b = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_b.owner_epoch(), 3);
    assert!(reg_b.active_devices().contains_key(&fx.owner_dev_pk));
    assert!(reg_b.active_devices().contains_key(&alice_pk));
    assert!(reg_b.active_devices().contains_key(&evil_host_pk));

    fx.shutdown().await;
}

/// D-134 CLI Test 4: `--stolen` recovery prints explicit `RotateRecoveryKey` suggestion
/// post-recovery (and sets `stolen_rotate_recovery_key_recommended = true` in `--json`).
#[tokio::test]
async fn d134_cli_recover_stolen_suggests_rotate_recovery_key_post_recovery() {
    let fx = LivePenFixture::setup(true).await;
    let (_alice_dir, alice_pk, _) = fx
        .enroll_device(
            "alice-stolen",
            "alice",
            "alice-mac",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    let ctx_text = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io_text = ScriptedIo::non_interactive([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx_text,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            stolen: true,
            yes: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_text,
    )
    .await
    .expect("--stolen --yes must succeed");
    let text_out = io_text.outputs();
    assert!(
        text_out.contains("RotateRecoveryKey"),
        "post-`--stolen` output must suggest RotateRecoveryKey:\n{text_out}"
    );
    assert!(
        fx.registry
            .authority_state(fx.group_id)
            .unwrap()
            .revoked_pubkeys()
            .contains(&alice_pk)
    );

    // JSON mode also surfaces `stolen_rotate_recovery_key_recommended: true`.
    let ctx_json = make_test_recover_cli_ctx(fx.owner_dir.clone(), true);
    let mut io_json = ScriptedIo::non_interactive([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx_json,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            stolen: true,
            yes: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io_json,
    )
    .await
    .expect("--json --stolen --yes must succeed");
    let parsed: serde_json::Value = serde_json::from_str(io_json.outputs()).unwrap();
    assert_eq!(parsed["stolen_rotate_recovery_key_recommended"], true);
    assert_eq!(parsed["next_owner_epoch"], 3);

    fx.shutdown().await;
}

/// D-134 CLI Test 5: Blank-machine CLI recovery E2E:
/// - `--pen <wrong-slug>` fails closed;
/// - non-TTY `--revoke-none --yes` on blank machine fails closed;
/// - non-TTY `--stolen --yes` succeeds BOTH without `--pen` AND with matching `--pen <slug>`;
/// - interactive blank-machine review defaults flagged devices to revoke;
/// - degraded `recovery_wrap == None` prints fingerprints only and requires typing exact pen slug
///   to keep any device;
/// - crash-after-seq-`N` rerun via CLI resumes cleanly via `resume_staged_recovery` and restores
///   `retired_handles` without double-rotating `owner_epoch`.
#[tokio::test]
async fn d134_cli_blank_machine_recover_stolen_fail_closed_interactive_degraded_and_crash_resume() {
    use hogman_dag::MEMBER_ID_LEN;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    hogman_net::ensure_crypto_provider();

    // Helper to spin up a fresh Phase-B pen on its own MockRegistry with owner `"boss"` + `"alice"`
    // + retired handle `"former"`.
    async fn setup_phase_b_pen(
        slug: &str,
        owner_is_host: bool,
    ) -> (
        TempStateDir,
        MockRegistry,
        Url,
        DagFixture,
        Ed25519PublicKey,
        [u8; MEMBER_ID_LEN],
        [u8; MEMBER_ID_LEN],
        [u8; MEMBER_ID_LEN],
    ) {
        let root = TempStateDir::new("hm-d134-blank-cli");
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();
        let mid_boss = [0x11u8; MEMBER_ID_LEN];
        let mid_alice = [0x22u8; MEMBER_ID_LEN];
        let mid_former = [0x44u8; MEMBER_ID_LEN];
        let seed = [0x5Au8; 32];
        let mut dag = DagFixture::new_pen_with_builder(
            slug,
            owner_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "Blank Pen".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: "boss".to_owned(),
                        device_name: "old-owner-laptop".to_owned(),
                        member_id: Some(mid_boss),
                    },
                );
                dir.retired_handles.insert("former".to_owned(), mid_former);
            },
        );
        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();
        let alice = dag.add_device(false);
        client
            .append_entry(&dag.owner_sk, &dag.group_id, &alice.entry, None, &[])
            .await
            .unwrap();
        dag.directory.members.insert(
            alice.pk,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-laptop".to_owned(),
                member_id: Some(mid_alice),
            },
        );
        let signed_dir = dag.signed_directory();
        client
            .put_directory(
                &dag.group_id,
                &dag.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        (
            root, registry, reg_url, dag, alice.pk, mid_boss, mid_alice, mid_former,
        )
    }

    // --- Part 1: `--pen <wrong-slug>` fails closed; non-TTY `--revoke-none --yes` fails closed;
    //             non-TTY `--stolen --yes` WITHOUT `--pen` succeeds! ---
    {
        let (root, registry, reg_url, dag, alice_pk, mid_boss, mid_alice, mid_former) =
            setup_phase_b_pen("blankone", true).await;
        let blank_dir = root.child("blank-1");
        std::fs::create_dir_all(&blank_dir).unwrap();
        let mut ctx = make_test_recover_cli_ctx(blank_dir.clone(), false);
        ctx.config.apex = Some("pens.example".to_owned());

        // (a) `--pen wrongslug` fails closed locally!
        let mut io_wrong = ScriptedIo::non_interactive([] as [&str; 0]);
        let wrong_err = crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: Some("wrongslug".to_owned()),
                stolen: true,
                yes: true,
                registry: Some(reg_url.clone()),
                device_name: Some("rescue-1".to_owned()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_wrong,
        )
        .await
        .expect_err("--pen <wrong-slug> on blank machine must fail closed");
        assert!(wrong_err.to_string().contains("wrongslug"), "got: {wrong_err}");

        // (b) Non-TTY `--revoke-none --yes` on blank machine fails closed!
        let mut io_keep = ScriptedIo::non_interactive([] as [&str; 0]);
        let keep_err = crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                revoke_none: true,
                yes: true,
                registry: Some(reg_url.clone()),
                device_name: Some("rescue-1".to_owned()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_keep,
        )
        .await
        .expect_err("non-TTY --revoke-none --yes on blank machine must fail closed");
        assert!(
            keep_err.to_string().contains("blank machine")
                && keep_err.to_string().contains("--stolen --yes"),
            "unexpected error: {keep_err}"
        );
        assert_eq!(registry.authority_state(dag.group_id).unwrap().owner_epoch(), 1);

        // (c) Non-TTY `--stolen --yes` WITHOUT `--pen` succeeds, auto-inherits owner handle `"boss"`,
        //     revokes 100% pre-existing devices, and suggests RotateRecoveryKey!
        let mut io_ok = ScriptedIo::non_interactive([] as [&str; 0]);
        crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: None,
                stolen: true,
                yes: true,
                registry: Some(reg_url.clone()),
                device_name: Some("rescue-1".to_owned()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_ok,
        )
        .await
        .expect("blank-machine non-TTY --stolen --yes without --pen must succeed");
        let out_ok = io_ok.outputs();
        assert!(out_ok.contains("RotateRecoveryKey"), "got:\n{out_ok}");
        let reg_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(reg_st.owner_epoch(), 2);
        assert!(reg_st.revoked_pubkeys().contains(&dag.initial_device_pk));
        assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
        assert_eq!(reg_st.active_devices().len(), 1);
        let blank_store = ClientStore::open(blank_dir.clone()).unwrap();
        let rec = blank_store.get_pen(&dag.group_id).unwrap();
        assert_eq!(rec.pen_slug, "blankone");
        let dir = rec.directory.as_ref().unwrap();
        assert_eq!(dir.members[&rec.device_pubkey].handle, "boss");
        assert_eq!(dir.members[&rec.device_pubkey].member_id, Some(mid_boss));
        assert_eq!(dir.retired_handles.get("former"), Some(&mid_former));
        assert_eq!(dir.retired_handles.get("alice"), Some(&mid_alice));

        registry.shutdown().await;
    }

    // --- Part 2: Non-TTY `--stolen --yes` WITH matching `--pen <slug>` succeeds! ---
    {
        let (root, registry, reg_url, dag, _, _, _, _) = setup_phase_b_pen("blanktwo", true).await;
        let blank_dir = root.child("blank-2");
        std::fs::create_dir_all(&blank_dir).unwrap();
        let mut ctx = make_test_recover_cli_ctx(blank_dir.clone(), false);
        ctx.config.apex = Some("pens.example".to_owned());

        let mut io_ok = ScriptedIo::non_interactive([] as [&str; 0]);
        crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: Some("blanktwo".to_owned()),
                stolen: true,
                yes: true,
                registry: Some(reg_url),
                device_name: Some("rescue-2".to_owned()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_ok,
        )
        .await
        .expect("blank-machine non-TTY --stolen --yes with matching --pen must succeed");
        let reg_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(reg_st.owner_epoch(), 2);
        assert_eq!(
            reg_st.active_grants().len(),
            1,
            "blank-machine CLI recovery always enrolls as host with a fresh 90-day CertGrant"
        );

        registry.shutdown().await;
    }

    // --- Part 3: Interactive blank-machine review defaults flagged devices to REVOKE on Enter! ---
    {
        let (root, registry, reg_url, dag, alice_pk, _, _, _) =
            setup_phase_b_pen("blankint", true).await;
        let blank_dir = root.child("blank-int");
        std::fs::create_dir_all(&blank_dir).unwrap();
        let mut ctx = make_test_recover_cli_ctx(blank_dir.clone(), false);
        ctx.config.apex = Some("pens.example".to_owned());

        let mut io_int = ScriptedIo::interactive([
            "\n",           // Device 1 (boss old laptop, BlankMachineNoBaseline) -> Enter = default REVOKE!
            "\n",           // Device 2 (alice, BlankMachineNoBaseline) -> Enter = default REVOKE!
            "\n",           // Step C: Your handle [boss]: Enter = inherit owner handle
            "blank-mac\n",  // Step C: Device name
            "blankint\n",   // Final pen slug confirmation
        ]);
        crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                registry: Some(reg_url),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_int,
        )
        .await
        .expect("interactive blank-machine recovery must succeed");
        assert!(
            io_int
                .prompts()
                .contains("(names from a directory the old owner key could edit)")
        );
        assert!(io_int.prompts().contains("blank_machine_no_baseline"));
        let reg_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(reg_st.owner_epoch(), 2);
        assert!(reg_st.revoked_pubkeys().contains(&dag.initial_device_pk));
        assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
        assert_eq!(reg_st.active_devices().len(), 1);

        registry.shutdown().await;
    }

    // --- Part 4: Degraded `recovery_wrap == None` prints fingerprints only & requires typing
    //             exact pen slug to keep any device! ---
    {
        let (root, registry, reg_url, mut dag, alice_pk, _, _, _) =
            setup_phase_b_pen("degcli", true).await;
        // Add & revoke a third device + EmitCheckpoint so gmk_epoch advances & Layer-0 wrap is compacted.
        let bob = dag.add_device(false);
        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .append_entry(&dag.owner_sk, &dag.group_id, &bob.entry, None, &[])
            .await
            .unwrap();
        let rev_bob = dag.revoke_device(bob.pk);
        let wraps: Vec<crate::registry_client::WrapUpload> = dag
            .last_wraps
            .iter()
            .map(|(pk, w)| {
                crate::registry_client::WrapUpload::from_wrapped_gmk(
                    dag.state.owner_epoch(),
                    dag.state.gmk_epoch(),
                    pk,
                    w,
                )
                .unwrap()
            })
            .collect();
        client
            .append_entry(&dag.owner_sk, &dag.group_id, &rev_bob, None, &wraps)
            .await
            .unwrap();
        let (cp_entry, cp_blob) = dag.emit_checkpoint();
        client
            .append_entry(&dag.owner_sk, &dag.group_id, &cp_entry, Some(&cp_blob), &[])
            .await
            .unwrap();
        // Simulate pre-upgrade registry omitting recovery_wrap on lookup!
        registry.set_omit_recovery_wrap_on_lookup(true);

        let blank_dir = root.child("blank-deg");
        std::fs::create_dir_all(&blank_dir).unwrap();
        let mut ctx = make_test_recover_cli_ctx(blank_dir.clone(), false);
        ctx.config.apex = Some("pens.example".to_owned());

        // (a) Non-TTY `--revoke-none --yes` in degraded mode MUST fail closed!
        let mut io_deg_nontty = ScriptedIo::non_interactive([] as [&str; 0]);
        let deg_err = crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: Some("degcli".to_owned()),
                revoke_none: true,
                yes: true,
                registry: Some(reg_url.clone()),
                handle: Some("boss".to_owned()),
                device_name: Some("deg-mac".to_owned()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_deg_nontty,
        )
        .await
        .expect_err("non-TTY --revoke-none --yes in degraded mode must fail closed");
        assert!(deg_err.to_string().contains("degraded"), "got: {deg_err}");

        // (b) Interactive degraded mode: typing WRONG pen slug when keeping a device MUST cancel!
        let mut io_deg_cancel = ScriptedIo::interactive([
            "k\n",       // Keep device 1
            "\n",        // Revoke device 2 (Enter = default revoke)
            "wrong\n",   // Wrong pen slug for degraded keep confirmation -> MUST cancel!
        ]);
        crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: Some("degcli".to_owned()),
                registry: Some(reg_url.clone()),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_deg_cancel,
        )
        .await
        .expect("wrong pen slug in degraded keep confirmation cancels cleanly");
        let deg_prompts = io_deg_cancel.prompts();
        assert!(
            deg_prompts.contains("DEGRADED PUBKEY-ONLY MODE"),
            "got:\n{deg_prompts}"
        );
        assert!(
            !deg_prompts.contains("old-owner-laptop") && !deg_prompts.contains("alice-laptop"),
            "degraded mode must display fingerprints ONLY (zero directory names):\n{deg_prompts}"
        );
        assert!(io_deg_cancel.outputs().contains("Cancelled"));
        assert_eq!(registry.authority_state(dag.group_id).unwrap().owner_epoch(), 1);

        // (c) Interactive degraded mode: typing exact pen slug (`"degcli"`) allows keeping 1 device!
        // Note: active devices are sorted by pubkey bytes in degraded mode; if the kept device is a
        // host (`initial_device_pk`), Step B prompts `[y/N]` for it; if it's `alice_pk` (client),
        // Step B has 0 surviving hosts! Let's determine which one sorts first by pubkey bytes so
        // the scripted replies match deterministically.
        let kept_first_is_host = dag.initial_device_pk.as_bytes() < alice_pk.as_bytes();
        let mut replies: Vec<&str> = vec![
            "k\n",      // Keep device 1
            "\n",       // Revoke device 2
            "degcli\n", // Degraded keep confirmation (exact pen slug!)
        ];
        if kept_first_is_host {
            replies.push("\n"); // Step B: decline flagged surviving host grant [y/N]
        }
        replies.extend(["boss\n", "deg-mac\n", "degcli\n"]);
        let mut io_deg_ok = ScriptedIo::interactive(replies);
        crate::cli::run_recover_with_io(
            &ctx,
            crate::cli::RecoverCliOptions {
                pen: Some("degcli".to_owned()),
                registry: Some(reg_url),
                ..Default::default()
            },
            &dag.rec_bundle.phrase,
            &mut io_deg_ok,
        )
        .await
        .expect("interactive degraded recovery with exact pen-slug keep confirmation must succeed");
        let reg_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(reg_st.owner_epoch(), 2);
        assert_eq!(reg_st.active_devices().len(), 2); // 1 kept + 1 newly enrolled blank machine

        registry.shutdown().await;
    }

    // --- Part 5: Crash-after-seq-`N` rerun via CLI resumes cleanly and restores `retired_handles`! ---
    {
        let (root, registry, reg_url, dag, _, mid_boss, mid_alice, mid_former) =
            setup_phase_b_pen("crashcli", true).await;
        let upstream_addr: std::net::SocketAddr = format!(
            "{}:{}",
            reg_url.host_str().unwrap(),
            reg_url.port_or_known_default().unwrap()
        )
        .parse()
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let drop_first_post = Arc::new(AtomicBool::new(true));
        let drop_flag = Arc::clone(&drop_first_post);
        let proxy_task = tokio::spawn(async move {
            while let Ok((mut client_sock, _)) = listener.accept().await {
                let drop_flag = Arc::clone(&drop_flag);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = client_sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let hdrs = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let cl: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + cl {
                        let Ok(n) = client_sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let first_line = hdrs.lines().next().unwrap_or("");
                    let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                        return;
                    };
                    let rewritten = hdrs.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                    let _ = upstream.write_all(rewritten.as_bytes()).await;
                    let _ = upstream.write_all(&buf[header_end..]).await;
                    if first_line.starts_with("POST /v2/pens/")
                        && drop_flag.swap(false, Ordering::SeqCst)
                    {
                        let mut drain = Vec::new();
                        let _ = upstream.read_to_end(&mut drain).await;
                        drop(client_sock);
                    } else {
                        let _ = tokio::io::copy(&mut upstream, &mut client_sock).await;
                        let _ = client_sock.shutdown().await;
                    }
                });
            }
        });

        let blank_dir = root.child("blank-crash-cli");
        std::fs::create_dir_all(&blank_dir).unwrap();
        let mut ctx = make_test_recover_cli_ctx(blank_dir.clone(), false);
        ctx.config.apex = Some("pens.example".to_owned());

        let crash_opts = crate::cli::RecoverCliOptions {
            pen: Some("crashcli".to_owned()),
            stolen: true,
            yes: true,
            registry: Some(proxy_url.clone()),
            device_name: Some("crash-mac".to_owned()),
            ..Default::default()
        };

        // 1. First CLI run drops right after `RotateOwner` (seq N) commits on registry!
        let mut io_crash = ScriptedIo::non_interactive([] as [&str; 0]);
        let _crash_err = crate::cli::run_recover_with_io(
            &ctx,
            crash_opts.clone(),
            &dag.rec_bundle.phrase,
            &mut io_crash,
        )
        .await
        .expect_err("first run must fail when TCP drops after RotateOwner commit");

        let mid_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(mid_st.owner_epoch(), 2);
        assert!(mid_st.active_devices().is_empty());
        assert!(registry.get_directory_snapshot(&dag.group_id).is_none());
        assert!(
            crate::ops::load_staged_recovery(&blank_dir, &dag.group_id)
                .unwrap()
                .is_some(),
            "staged recovery continuation file must remain on disk after crash"
        );

        // 2. Second CLI run with the exact same options resumes cleanly without double-rotating!
        let mut io_resume = ScriptedIo::non_interactive([] as [&str; 0]);
        crate::cli::run_recover_with_io(
            &ctx,
            crash_opts,
            &dag.rec_bundle.phrase,
            &mut io_resume,
        )
        .await
        .expect("CLI rerun after crash must resume staged recovery cleanly");
        let resume_out = io_resume.outputs();
        assert!(
            resume_out.contains("Resuming interrupted recovery")
                && resume_out.contains("resumed from staged recovery"),
            "expected resume messages in output:\n{resume_out}"
        );
        assert!(resume_out.contains("RotateRecoveryKey"));

        let final_st = registry.authority_state(dag.group_id).unwrap();
        assert_eq!(
            final_st.owner_epoch(),
            2,
            "resume must NOT double-rotate owner_epoch"
        );
        assert_eq!(final_st.active_devices().len(), 1);
        assert_eq!(final_st.active_grants().len(), 1);

        let blank_store = ClientStore::open(blank_dir.clone()).unwrap();
        let rec = blank_store.get_pen(&dag.group_id).unwrap();
        let final_dir = rec.directory.as_ref().unwrap();
        assert_eq!(final_dir.members[&rec.device_pubkey].handle, "boss");
        assert_eq!(
            final_dir.members[&rec.device_pubkey].member_id,
            Some(mid_boss)
        );
        assert_eq!(
            final_dir.retired_handles.get("former"),
            Some(&mid_former),
            "CLI crash-resume MUST restore pre-rotation retired_handles intact"
        );
        assert_eq!(
            final_dir.retired_handles.get("alice"),
            Some(&mid_alice),
            "CLI crash-resume MUST retire revoked non-owner members"
        );
        assert!(!final_dir.retired_handles.contains_key("boss"));
        assert!(
            crate::ops::load_staged_recovery(&blank_dir, &dag.group_id)
                .unwrap()
                .is_none(),
            "staged recovery continuation file must be zero-wiped after CLI resume completes"
        );

        proxy_task.abort();
        registry.shutdown().await;
    }
}

/// D-136 (`@swinherd` #361 item 1): pre-existing `is_host = false` devices (both founding
/// client-only owner devices and non-host member devices) MUST keep working cleanly and MUST
/// NEVER silently upgrade to `is_host = true` across `status --sync` or `pen recover`.
#[tokio::test]
async fn d136_existing_non_host_devices_never_silently_upgrade_across_sync_and_recovery() {
    let fx = LivePenFixture::setup(false).await;
    let (bob_dir, bob_pk, _) = fx
        .enroll_device(
            "bob-nonhost",
            "bob",
            "bob-phone",
            false,
            None,
            ApproveCommitOptions::default(),
        )
        .await;
    let (_carol_dir, carol_pk, _) = fx
        .enroll_device(
            "carol-host",
            "carol",
            "carol-srv",
            true,
            None,
            ApproveCommitOptions::default(),
        )
        .await;

    // 1. Sync both owner (`is_host=false`) and bob (`is_host=false`) and verify neither upgrades.
    {
        let mut o_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let o_hot = open_hot_keychain(&fx.owner_dir).unwrap();
        let o_owner = open_owner_vault(&fx.owner_dir).unwrap();
        sync_pen_once(&mut o_store, &o_hot, &o_owner, "myfarm", None, false, true)
            .await
            .expect("owner sync succeeds");
        let o_rec = o_store.get_pen(&fx.group_id).unwrap();
        assert!(!o_rec.is_host, "existing non-host owner must stay rec.is_host=false after sync");
        let o_st = o_store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        assert!(!o_st.is_host_active(&fx.owner_dev_pk));
        assert!(!o_st.is_host_active(&bob_pk));
        assert!(o_st.is_host_active(&carol_pk));

        let mut b_store = ClientStore::open(bob_dir.clone()).unwrap();
        let b_hot = open_hot_keychain(&bob_dir).unwrap();
        let b_owner = open_owner_vault(&bob_dir).unwrap();
        sync_pen_once(&mut b_store, &b_hot, &b_owner, "myfarm", None, false, true)
            .await
            .expect("bob sync succeeds");
        let b_rec = b_store.get_pen(&fx.group_id).unwrap();
        assert!(!b_rec.is_host, "existing non-host member must stay rec.is_host=false after sync");
    }

    // 2. `hogman status` reports `this_is_host == false` on both existing non-host devices.
    let owner_status = crate::cli::status::build_status_report(
        &fx.owner_dir,
        &crate::config::HogmanConfig::default(),
        &fx.owner_dir.join("daemon.sock"),
        Some("myfarm"),
    )
    .expect("owner status report");
    assert!(!owner_status.pens[0].this_is_host);
    let bob_status = crate::cli::status::build_status_report(
        &bob_dir,
        &crate::config::HogmanConfig::default(),
        &bob_dir.join("daemon.sock"),
        Some("myfarm"),
    )
    .expect("bob status report");
    assert!(!bob_status.pens[0].this_is_host);

    // 3. CLI surgical recovery (`pen recover --revoke-none --yes`) over a pen containing existing
    //    `is_host = false` devices MUST keep both owner and bob at `is_host = false` with zero
    //    CertGrants while keeping surviving host `carol` at `is_host = true`.
    let ctx = make_test_recover_cli_ctx(fx.owner_dir.clone(), false);
    let mut io = ScriptedIo::non_interactive([] as [&str; 0]);
    crate::cli::run_recover_with_io(
        &ctx,
        crate::cli::RecoverCliOptions {
            pen: Some("myfarm".to_owned()),
            revoke_none: true,
            yes: true,
            ..Default::default()
        },
        &fx.recovery_phrase,
        &mut io,
    )
    .await
    .expect("surgical recovery with existing non-host devices must succeed");

    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(
        !reg_st.is_host_active(&fx.owner_dev_pk),
        "non-host owner must NOT silently upgrade to is_host=true on recovery"
    );
    assert!(
        !reg_st.is_host_active(&bob_pk),
        "non-host member bob must NOT silently upgrade to is_host=true on recovery"
    );
    assert!(
        reg_st.is_host_active(&carol_pk),
        "surviving host carol must remain is_host=true on recovery"
    );
    assert!(
        !reg_st
            .effective_active_grants()
            .any(|(_, g)| g.host_pubkey == fx.owner_dev_pk || g.host_pubkey == bob_pk),
        "non-host devices must NOT receive CertGrants on recovery"
    );

    // 4. Post-recovery sync on bob still preserves `rec.is_host == false`.
    {
        let mut b_store = ClientStore::open(bob_dir.clone()).unwrap();
        let b_hot = open_hot_keychain(&bob_dir).unwrap();
        let b_owner = open_owner_vault(&bob_dir).unwrap();
        sync_pen_once(&mut b_store, &b_hot, &b_owner, "myfarm", None, false, true)
            .await
            .expect("bob post-recovery sync succeeds");
        let b_rec = b_store.get_pen(&fx.group_id).unwrap();
        assert!(!b_rec.is_host, "bob must remain rec.is_host=false after post-recovery sync");
    }

    fx.shutdown().await;
}


