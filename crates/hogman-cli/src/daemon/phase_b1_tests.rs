//! Unit tests for PR 2 Phase B1 `daemon` features:
//! - Anti-hijack share pinning (`#4395`): Host B with valid CertGrant NEVER hijacks Host A's share
//! - SSE `event: host_shares` waking daemon sync
//! - Owner & `SubPenAdmin` local-only `0600` automatic `CertGrant` renewal (`#4416`, `#4433` #4)
//! - `ApproveDevice` `--server` prompt text (`*.<pen_apex>` 90 days) & Admin UI zero auto-renew
//! - `<= 14d` expiring `CertGrant` warnings and `auto_renew_audit` in Admin UI snapshots.

use std::collections::HashMap;
use std::path::PathBuf;

use tokio::sync::Mutex;
use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AuthorityState, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
    GenesisOp, Gmk, HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair,
    InviteSubmission, InviteSubmissionMeta, LogOp, MemberProfile, PROTOCOL_VERSION,
    RevokeSubPenAdminOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_and_sign_host_shares, encrypt_directory, parse_invite_token,
    sign_device_pop, wrap_gmk,
};

use crate::mock_registry::MockRegistry;

use crate::admin_ui::{
    AdminActionExecutor, AdminActionPromptInput, ApproveInviteActionRequest,
    IssueCertGrantActionRequest,
};
use crate::ops::{
    self, ApproveCommitOptions, PenTarget, SubpenTargetSelector,
    commit_approve_invite_with_options, create_invite, create_subpen, grant_subpen_admin,
    issue_cert_grant, load_or_init_master_seed, prepare_approve_invite, revoke_cert_grant,
    store_device_hybrid_kem, store_pen_gmk, subpen_add_target, sync_pen_once, unix_now_secs,
    update_share_host_pin,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore,
    LocalFileKeychain, PenClientRecord, canonical_share_scope_key,
};

use super::autorenew::{
    AUTO_RENEW_THRESHOLD_SECS, CandidateDecision, apply_committed_renewal_locally,
    collect_expiring_cert_grants, evaluate_candidate_under_lock, run_autorenew_pass_for_pen,
};
use super::executor::LiveAdminActionExecutor;
use super::resolver::LivePenRouteTable;
use super::snapshots::build_admin_dashboard_snapshot;
use super::sync_loop::{SseEvent, SseLineParser, should_wake_sync};

fn unique_tmp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DaemonFixture {
    root: PathBuf,
    reg_url: Url,
    registry: MockRegistry,
    group_id: hogman_dag::GroupId,
    owner_dir: PathBuf,
    owner_sk: Ed25519SecretKey,
}

impl DaemonFixture {
    async fn setup() -> Self {
        let root = unique_tmp_dir("hm-daemon-b1");
        let owner_dir = root.join("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let keychain = LocalFileKeychain::open(owner_dir.join("keys")).unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        keychain
            .store_secret(
                &KeychainSlot::owner_key(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .unwrap();

        let seed = load_or_init_master_seed(&keychain).unwrap();
        let owner_dev_sk = derive_pen_transport_key(&seed, &group_id);
        let owner_dev_pk = owner_dev_sk.public_key();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&keychain, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_pop = sign_device_pop(&owner_dev_sk, &group_id, &owner_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&keychain, group_id, &gmk).unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let dev_wrap = wrap_gmk(&gmk, &owner_ek, &group_id, 1, 1, &owner_dev_pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "My Farm".to_owned(),
            pen_slug: "myfarm".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            owner_dev_pk,
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "owner-box".to_owned(),
            },
        );
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir).unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: owner_dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: owner_ek,
                initial_device_pop: owner_pop,
                initial_device_is_host: false,
                initial_device_wrap: dev_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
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
        .sign(&owner_sk)
        .unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&owner_sk, &genesis, &[], None)
            .await
            .unwrap();
        let state = AuthorityState::from_genesis(genesis).unwrap();
        let rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "myfarm".to_owned(),
            "pens.example".to_owned(),
            owner_dev_pk,
            owner_sk.public_key(),
            rec_bundle.pk_recovery,
            1,
            1,
            1,
            1,
            state.head_hash(),
            reg_url.clone(),
            vec![Url::parse("https://relay.example.net").unwrap()],
            Some(dir),
        );
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        Self {
            root,
            reg_url,
            registry,
            group_id,
            owner_dir,
            owner_sk,
        }
    }

    async fn enroll(
        &self,
        name: &str,
        handle: &str,
        device_name: &str,
        is_server: bool,
    ) -> (PathBuf, Ed25519SecretKey, ops::ApproveInviteOutcome) {
        let dev_dir = self.root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = LocalFileKeychain::open(self.owner_dir.join("keys")).unwrap();
        let inv = create_invite(&mut owner_store, &owner_kc, "myfarm", 600, false, true)
            .await
            .unwrap();
        let secret = parse_invite_token(&inv.invite_token_oob).unwrap();

        let dev_kc = LocalFileKeychain::open(dev_dir.join("keys")).unwrap();
        let seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = derive_pen_transport_key(&seed, &self.group_id);
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let meta = InviteSubmissionMeta::new(handle, device_name, is_server).unwrap();
        let sub = InviteSubmission::create(
            &secret,
            self.group_id,
            owner_store.get_pen(&self.group_id).unwrap().genesis_hash,
            self.owner_sk.public_key(),
            inv.invite_id,
            &dev_sk,
            SigAlg::Ed25519,
            dev_ek,
            &meta,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let cbor = hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap();
        client
            .submit_invite(
                &self.group_id,
                &inv.invite_id,
                &secret.submit_token(),
                &cbor,
            )
            .await
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            owner_store.get_pen(&self.group_id).unwrap().genesis_hash,
            self.owner_sk.public_key(),
            dev_sk.public_key(),
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();

        let prepared = prepare_approve_invite(
            &mut owner_store,
            &owner_kc,
            "myfarm",
            &inv.invite_id.to_hex(),
            None,
            false,
            true,
        )
        .await
        .unwrap();
        let outcome = commit_approve_invite_with_options(
            &mut owner_store,
            &owner_kc,
            &prepared,
            &ApproveCommitOptions::default(),
            true,
        )
        .await
        .unwrap();
        sync_pen_once(&mut dev_store, &dev_kc, "myfarm", None, false, true)
            .await
            .unwrap();
        (dev_dir, dev_sk, outcome)
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn sse_host_shares_event_wakes_daemon_sync() {
    let mk = |ev: &str| SseEvent {
        event: Some(ev.to_owned()),
        data: "{}".to_owned(),
    };
    assert!(should_wake_sync(&mk("host_shares")));
    assert!(should_wake_sync(&mk("directory_updated")));
    assert!(should_wake_sync(&mk("log_entry")));
    assert!(!should_wake_sync(&mk("ping")));

    let mut parser = SseLineParser::default();
    let events = parser
        .push_bytes(b"event: host_shares\ndata: {\"host\":\"abcd\"}\n\n")
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event.as_deref(), Some("host_shares"));
    assert!(should_wake_sync(&events[0]));
}

/// Mandatory `#4395` anti-hijack test:
/// Host A owns share `plex`, Host B ALSO holds a valid `CertGrant` covering Root-Pen and
/// advertises `plex` (both while Host A serves `plex` AND after Host A drops `plex`) ->
/// traffic for `plex` MUST NEVER route to Host B until the owner explicitly confirms!
#[tokio::test]
async fn anti_hijack_host_b_with_valid_cert_never_hijacks_host_a_share_even_after_drop() {
    let fx = DaemonFixture::setup().await;
    let (_a_dir, host_a_sk, _) = fx.enroll("host-a", "hosta", "box-a", true).await;
    let (_b_dir, host_b_sk, _) = fx.enroll("host-b", "hostb", "box-b", true).await;
    let host_a_pk = host_a_sk.public_key();
    let host_b_pk = host_b_sk.public_key();

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let gmk = ops::load_pen_gmk(&owner_kc, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // 1. Host A publishes `plex` (seq=1) -> client syncs -> pinned to Host A & routes ONLY to Host A.
    let plex_entry = HostShareEntry {
        slug: "plex".to_owned(),
        subpen_slug: None,
        kind: HostShareKind::Web,
        display_name: Some("Host A Plex".to_owned()),
        game_proto: None,
        default_port: None,
    };
    let signed_a1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_a_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_a_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![plex_entry.clone()],
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_a_sk, &fx.group_id, &signed_a1)
        .await
        .unwrap();

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let label = ShareLabel::new("plex", None, "myfarm").unwrap();
    let now = unix_now_secs();
    {
        let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
        let st = owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let table = LivePenRouteTable::from_verified_state(&st, &rec, HashMap::new(), now);
        let addr = table
            .resolve_at(&label, now)
            .expect("Host A plex should resolve");
        assert_eq!(addr.peer_id, *host_a_pk.as_bytes());
    }

    // 2. Host B (which ALSO holds a valid RootPen CertGrant!) advertises `plex` -> MUST still route to Host A!
    let signed_b1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_b_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_b_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![plex_entry.clone()],
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_b_sk, &fx.group_id, &signed_b1)
        .await
        .unwrap();
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    {
        let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
        let st = owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let table = LivePenRouteTable::from_verified_state(&st, &rec, HashMap::new(), now);
        let addr = table
            .resolve_at(&label, now)
            .expect("Host A plex must stay pinned");
        assert_eq!(
            addr.peer_id,
            *host_a_pk.as_bytes(),
            "#4395: Host B advertising same slug MUST NOT hijack Host A"
        );
    }

    // 3. Host A drops `plex` (`shares: []`, seq=2) while Host B STILL advertises `plex` with a valid cert!
    //    Traffic MUST NOT silently transfer to Host B (resolve MUST return None)!
    let signed_a2 = encrypt_and_sign_host_shares(
        &gmk,
        &host_a_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_a_pk,
            gmk_epoch: 1,
            shares_seq: 2,
            shares: Vec::new(),
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_a_sk, &fx.group_id, &signed_a2)
        .await
        .unwrap();
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    {
        let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
        let st = owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let table = LivePenRouteTable::from_verified_state(&st, &rec, HashMap::new(), now);
        assert!(
            table.resolve_at(&label, now).is_none(),
            "#4395: after Host A drops `plex`, traffic MUST NEVER silently transfer to Host B"
        );
    }

    // 4. Only after explicit owner pin update does `plex` route to Host B.
    let scope_key = canonical_share_scope_key(None, "plex");
    update_share_host_pin(&mut owner_store, &fx.group_id, &scope_key, host_b_pk).unwrap();
    {
        let rec = owner_store.get_pen(&fx.group_id).unwrap().clone();
        let st = owner_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        let table = LivePenRouteTable::from_verified_state(&st, &rec, HashMap::new(), now);
        let addr = table
            .resolve_at(&label, now)
            .expect("explicit pin transfer should route to Host B");
        assert_eq!(addr.peer_id, *host_b_pk.as_bytes());
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn autorenew_renews_due_root_and_subpen_grants_and_refuses_revoked_or_unauthorized() {
    let fx = DaemonFixture::setup().await;
    let (_host_dir, host_sk, approve_host) = fx.enroll("host", "nas", "nas-1", true).await;
    let (admin_dir, admin_sk, _) = fx.enroll("sp-admin", "carol", "carol-mac", false).await;
    let host_pk = host_sk.public_key();
    let admin_pk = admin_sk.public_key();
    let initial_root_grant_id = approve_host.auto_cert_grant_id.unwrap();
    let initial_root_exp = approve_host.auto_cert_expires_at_unix.unwrap();

    let lock = Mutex::new(());

    // 1. Not due (> 30d remaining): skipped without renewing.
    let now_early = initial_root_exp - (AUTO_RENEW_THRESHOLD_SECS + 10_000);
    let r1 = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_early)
        .await
        .unwrap();
    assert!(r1.renewed.is_empty());
    assert_eq!(r1.skipped_not_due, 1);

    // 2. Due (<= 30d remaining): Owner auto-renews RootPen grant, records audit entry!
    let now_due = initial_root_exp - (AUTO_RENEW_THRESHOLD_SECS - 3_600);
    let r2 = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due)
        .await
        .unwrap();
    assert_eq!(r2.renewed.len(), 1);
    assert_eq!(r2.renewed[0].old_grant_id, initial_root_grant_id);
    assert_ne!(r2.renewed[0].new_grant_id, initial_root_grant_id);
    assert_eq!(r2.renewed[0].host_pubkey, host_pk);
    assert_eq!(r2.renewed[0].scope_label, "root");
    let renewed_root_id = r2.renewed[0].new_grant_id;

    // Admin UI snapshot surfaces auto_renew_audit AND hides expiry warning since fresh 90d grant exists!
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let snap = build_admin_dashboard_snapshot(&mut s, &HashMap::new());
        assert_eq!(snap.pens[0].auto_renew_audit.len(), 1);
        assert_eq!(
            snap.pens[0].auto_renew_audit[0].new_grant_id_hex,
            renewed_root_id.to_hex()
        );
        assert!(snap.pens[0].expiring_cert_grants.is_empty());
    }

    // 3. Revoke the renewed grant, then re-inject stale record locally -> auto-renew MUST refuse & prune!
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        revoke_cert_grant(
            &mut s,
            &kc,
            "myfarm",
            &renewed_root_id.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
        let mut rec = s.get_pen(&fx.group_id).unwrap().clone();
        rec.record_auto_renew_grant(AutoRenewGrantRecord {
            grant_id: renewed_root_id,
            host_pubkey: host_pk,
            scope: AutoRenewScope::RootPen,
            ttl_days: 90,
            last_renewed_at_unix: now_due,
            expires_at_unix: now_due + 100,
        });
        s.upsert_pen(rec).unwrap();
    }
    let r3 = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due + 50)
        .await
        .unwrap();
    assert!(
        r3.renewed.is_empty(),
        "revoked grant MUST NEVER be auto-renewed"
    );
    assert_eq!(r3.pruned, 1);

    // 4. SubPenAdmin (without sk_owner!) auto-renews ONLY its own Sub-Pen grant and NEVER widens to RootPen!
    let sp = {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let created = create_subpen(&mut s, &kc, "myfarm", "dev", None, false, true)
            .await
            .unwrap();
        grant_subpen_admin(
            &mut s,
            &kc,
            "myfarm",
            "dev",
            &admin_pk.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
        created
    };

    // SubPenAdmin syncs & runs `subpen_add_handle` on `myfarm/dev` for `nas` -> records local Sub-Pen auto-renew!
    let (sp_grant_id, sp_grant_exp) = {
        let mut admin_store = ClientStore::open(admin_dir.clone()).unwrap();
        let admin_kc = LocalFileKeychain::open(admin_dir.join("keys")).unwrap();
        sync_pen_once(&mut admin_store, &admin_kc, "myfarm", None, false, true)
            .await
            .unwrap();
        let add_out = subpen_add_target(
            &mut admin_store,
            &admin_kc,
            &PenTarget {
                pen_slug: "myfarm".to_owned(),
                subpen_slug: Some("dev".to_owned()),
            },
            SubpenTargetSelector::ServerDevice("nas-1"),
            false,
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(add_out.issued_grants.len(), 1);
        let rec = admin_store.get_pen(&fx.group_id).unwrap().clone();
        let ar = rec.auto_renew_grants[0].clone();
        // Tamper a RootPen auto-renew entry into SubPenAdmin's local store to prove fail-closed scope confinement!
        let mut rec2 = rec;
        rec2.record_auto_renew_grant(AutoRenewGrantRecord {
            grant_id: initial_root_grant_id,
            host_pubkey: host_pk,
            scope: AutoRenewScope::RootPen,
            ttl_days: 90,
            last_renewed_at_unix: 1,
            expires_at_unix: initial_root_exp,
        });
        admin_store.upsert_pen(rec2).unwrap();
        (ar.grant_id, ar.expires_at_unix)
    };

    let sp_due_now = sp_grant_exp - (AUTO_RENEW_THRESHOLD_SECS - 1_000);
    let r4 = run_autorenew_pass_for_pen(&admin_dir, fx.group_id, &lock, true, sp_due_now)
        .await
        .unwrap();
    assert_eq!(
        r4.renewed.len(),
        1,
        "SubPenAdmin must renew its own Sub-Pen grant"
    );
    assert_eq!(r4.renewed[0].old_grant_id, sp_grant_id);
    assert_eq!(r4.renewed[0].scope_label, "subpen:dev");
    assert_eq!(
        r4.pruned, 1,
        "SubPenAdmin MUST prune & refuse tampered RootPen entry"
    );

    // 5. After Owner revokes SubPenAdmin, SubPenAdmin auto-renew MUST refuse & prune!
    {
        let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
        let (mut st, _) = ops::sync_authority_state_from_registry(
            &mut owner_store,
            &client,
            &fx.owner_sk,
            &fx.group_id,
        )
        .await
        .unwrap();
        let rev_admin = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: st.head_seq() + 1,
            prev_hash: st.head_hash(),
            owner_epoch: st.owner_epoch(),
            recovery_epoch: st.recovery_epoch(),
            author: fx.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::RevokeSubPenAdmin(RevokeSubPenAdminOp {
                subpen_id: sp.subpen_id,
                device_pubkey: admin_pk,
            }),
        }
        .sign(&fx.owner_sk)
        .unwrap();
        st.apply_entry(rev_admin.clone(), None).unwrap();
        client
            .append_entry(&fx.owner_sk, &fx.group_id, &rev_admin, None, &[])
            .await
            .unwrap();
    }
    let far_future = r4.renewed[0].expires_at_unix - 1_000;
    let r5 = run_autorenew_pass_for_pen(&admin_dir, fx.group_id, &lock, true, far_future)
        .await
        .unwrap();
    assert!(
        r5.renewed.is_empty(),
        "revoked SubPenAdmin MUST NOT auto-renew"
    );
    assert_eq!(r5.pruned, 1);

    fx.shutdown().await;
}

#[tokio::test]
async fn server_approve_prompt_warns_90d_wildcard_certs_and_admin_ui_never_sets_autorenew() {
    let fx = DaemonFixture::setup().await;
    let srv_dir = fx.root.join("srv-ui");
    std::fs::create_dir_all(&srv_dir).unwrap();

    // Prepare a pending --server invite submission.
    let (inv_id, srv_pk) = {
        let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let inv = create_invite(&mut owner_store, &owner_kc, "myfarm", 600, false, true)
            .await
            .unwrap();
        let secret = parse_invite_token(&inv.invite_token_oob).unwrap();
        let srv_kc = LocalFileKeychain::open(srv_dir.join("keys")).unwrap();
        let seed = load_or_init_master_seed(&srv_kc).unwrap();
        let srv_sk = derive_pen_transport_key(&seed, &fx.group_id);
        let srv_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&srv_kc, fx.group_id, &srv_kem).unwrap();
        let srv_ek = srv_kem.public_key().unwrap();
        let meta = InviteSubmissionMeta::new("srv1", "nas-ui", true).unwrap();
        let sub = InviteSubmission::create(
            &secret,
            fx.group_id,
            owner_store.get_pen(&fx.group_id).unwrap().genesis_hash,
            fx.owner_sk.public_key(),
            inv.invite_id,
            &srv_sk,
            SigAlg::Ed25519,
            srv_ek,
            &meta,
        )
        .unwrap();
        let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
        let cbor = hogman_dag::CanonicalCbor::to_canonical_cbor(&sub).unwrap();
        client
            .submit_invite(&fx.group_id, &inv.invite_id, &secret.submit_token(), &cbor)
            .await
            .unwrap();
        (inv.invite_id, srv_sk.public_key())
    };

    let exec = LiveAdminActionExecutor::standalone(fx.owner_dir.clone(), true);
    let approve_req = ApproveInviteActionRequest {
        pen: "myfarm".to_owned(),
        invite_id: inv_id.to_hex(),
        override_handle: None,
        downgrade_to_personal: false,
        pinned_device_pubkey_hex: Some(srv_pk.to_hex()),
    };
    let prepared = exec
        .prepare_action_prompt(AdminActionPromptInput::ApproveInvite(&approve_req))
        .await
        .unwrap();
    assert!(prepared.prompt.requires_server_confirm);
    assert!(
        prepared
            .prompt
            .summary
            .contains("and grant certificates for *.pens.example for 90 days"),
        "expected 90-day wildcard cert warning in prompt summary, got: {}",
        prepared.prompt.summary
    );

    // Execute approve_invite + issue_cert_grant via Admin UI executor -> MUST NEVER set auto_renew_grants (#4416)!
    let _ = exec.approve_invite(approve_req).await.unwrap();
    let _ = exec
        .issue_cert_grant(IssueCertGrantActionRequest {
            pen: "myfarm".to_owned(),
            host_pubkey: srv_pk.to_hex(),
            subpen: None,
            scope_salt: None,
            ttl_days: Some(10),
            offline: Some(false),
        })
        .await
        .unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = store.get_pen(&fx.group_id).unwrap().clone();
    assert!(
        rec.auto_renew_grants.is_empty(),
        "#4416: Admin UI MUST NEVER populate local auto_renew_grants"
    );

    // Verify collect_expiring_cert_grants & snapshot warn when only <= 14d remains.
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let near_exp = unix_now_secs() + 80 * 86_400; // 10 days before the 90-day auto grant expires
    let expiring = collect_expiring_cert_grants(&st, &rec, near_exp);
    assert_eq!(expiring.len(), 1);
    assert_eq!(expiring[0].host_pubkey, srv_pk);

    // Issue a fresh 90-day grant via CLI ops (default auto_renew=false) and verify at `now` it is NOT expiring.
    let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let _ = issue_cert_grant(
        &mut store,
        &kc,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: None,
        },
        &srv_pk.to_hex(),
        None,
        90,
        false,
        false,
        true,
    )
    .await
    .unwrap();
    let snap = build_admin_dashboard_snapshot(&mut store, &HashMap::new());
    assert!(snap.pens[0].expiring_cert_grants.is_empty());

    fx.shutdown().await;
}

/// Regression test for MEDIUM #2:
/// A lower-`AddDevice`-seq active server with ZERO Sub-Pen `beta` `CertGrant` advertising
/// `beta/app` MUST NOT squat `pinned_share_hosts["beta/app"]` or block a higher-seq authorized
/// server `HostB` holding a valid Sub-Pen `beta` `CertGrant`.
#[tokio::test]
async fn unpinned_subpen_share_requires_active_cert_grant_and_blocks_unauthorized_squatting() {
    let fx = DaemonFixture::setup().await;
    // Enroll HostA FIRST (lower AddDevice seq) and HostB SECOND (higher AddDevice seq).
    let (_a_dir, host_a_sk, _) = fx.enroll("host-a", "hosta", "box-a", true).await;
    let (_b_dir, host_b_sk, _) = fx.enroll("host-b", "hostb", "box-b", true).await;
    let host_a_pk = host_a_sk.public_key();
    let host_b_pk = host_b_sk.public_key();

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
    let gmk = ops::load_pen_gmk(&owner_kc, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Create Sub-Pen `beta` and authorize ONLY HostB (NOT HostA!) on `myfarm/beta`.
    let _beta = create_subpen(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        "beta",
        None,
        false,
        true,
    )
    .await
    .unwrap();
    let add_b = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: Some("beta".to_owned()),
        },
        SubpenTargetSelector::ServerDevice("box-b"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(add_b.issued_grants.len(), 1);

    let beta_app_entry = HostShareEntry {
        slug: "app".to_owned(),
        subpen_slug: Some("beta".to_owned()),
        kind: HostShareKind::Web,
        display_name: Some("Beta App".to_owned()),
        game_proto: None,
        default_port: None,
    };

    // 1. Unauthorized lower-seq HostA advertises `beta/app` FIRST.
    let signed_a1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_a_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_a_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![beta_app_entry.clone()],
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_a_sk, &fx.group_id, &signed_a1)
        .await
        .unwrap();

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let beta_scope_key = canonical_share_scope_key(Some("beta"), "app");
    let rec_after_a = owner_store.get_pen(&fx.group_id).unwrap().clone();
    assert!(
        !rec_after_a.pinned_share_hosts.contains_key(&beta_scope_key),
        "unauthorized server HostA with zero beta CertGrant MUST NOT squat pinned_share_hosts[\"beta/app\"]"
    );

    // 2. Authorized higher-seq HostB now advertises `beta/app` while HostA STILL advertises it.
    let signed_b1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_b_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_b_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![beta_app_entry.clone()],
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_b_sk, &fx.group_id, &signed_b1)
        .await
        .unwrap();

    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let now = unix_now_secs();
    let rec_after_b = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let st = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        rec_after_b.pinned_share_hosts.get(&beta_scope_key),
        Some(&host_b_pk),
        "authorized server HostB must claim pinned_share_hosts[\"beta/app\"] despite higher AddDevice seq"
    );

    // Also verify resolve_effective_pen_shares directly with an unpinned record selects HostB (not HostA).
    let mut unpinned_rec = rec_after_b.clone();
    unpinned_rec.pinned_share_hosts.remove(&beta_scope_key);
    let direct_routes = ops::resolve_effective_pen_shares(&st, &unpinned_rec, now);
    let beta_route = direct_routes
        .iter()
        .find(|r| r.scope_key == beta_scope_key)
        .expect("beta/app must resolve to authorized HostB when unpinned");
    assert_eq!(beta_route.host_pubkey, host_b_pk);

    let label = ShareLabel::new("app", Some("beta"), "myfarm").unwrap();
    let table = LivePenRouteTable::from_verified_state(&st, &rec_after_b, HashMap::new(), now);
    let addr = table
        .resolve_at(&label, now)
        .expect("HostB beta/app should route cleanly");
    assert_eq!(addr.peer_id, *host_b_pk.as_bytes());

    // 3. Preserve #4395 immutability: if HostB drops `beta/app` AND HostA is later granted `beta`,
    //    the existing pin MUST stay on HostB and NEVER silently transfer to HostA!
    let _ = subpen_add_target(
        &mut owner_store,
        &owner_kc,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: Some("beta".to_owned()),
        },
        SubpenTargetSelector::ServerDevice("box-a"),
        false,
        false,
        true,
    )
    .await
    .unwrap();
    let signed_b2 = encrypt_and_sign_host_shares(
        &gmk,
        &host_b_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_b_pk,
            gmk_epoch: 1,
            shares_seq: 2,
            shares: Vec::new(),
        },
    )
    .unwrap();
    client
        .put_host_shares(&host_b_sk, &fx.group_id, &signed_b2)
        .await
        .unwrap();
    sync_pen_once(&mut owner_store, &owner_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let rec_after_drop = owner_store.get_pen(&fx.group_id).unwrap().clone();
    let st_after_drop = owner_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        rec_after_drop.pinned_share_hosts.get(&beta_scope_key),
        Some(&host_b_pk),
        "existing anti-hijack pin MUST NOT transfer away from HostB without explicit confirmation"
    );
    let table_after_drop = LivePenRouteTable::from_verified_state(
        &st_after_drop,
        &rec_after_drop,
        HashMap::new(),
        now,
    );
    assert!(
        table_after_drop.resolve_at(&label, now).is_none(),
        "HostA MUST NOT take over pinned beta/app after HostB drops it"
    );

    fx.shutdown().await;
}

/// Regression test for MEDIUM #3:
/// When a concurrent sync already lands the newly committed auto-renew `IssueCertGrant` entry
/// in the local authority log while `client.append_entry` is in flight, the post-commit step
/// MUST STILL replace `old_grant_id` with `new_grant_id`, record `auto_renew_audit`, and
/// ensure a second reconcile pass does NOT mint a duplicate grant.
#[tokio::test]
async fn autorenew_post_commit_handles_concurrent_sync_without_duplicate_grant() {
    let fx = DaemonFixture::setup().await;
    let (_host_dir, _host_sk, approve_host) = fx.enroll("host", "nas", "nas-1", true).await;
    let old_grant_id = approve_host.auto_cert_grant_id.unwrap();
    let initial_exp = approve_host.auto_cert_expires_at_unix.unwrap();
    let now_due = initial_exp - (AUTO_RENEW_THRESHOLD_SECS - 3_600);

    // 1. Prepare a due renewal candidate under lock (exactly as run_autorenew_pass_for_pen does).
    let prep = {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let rec = store.get_pen(&fx.group_id).unwrap().clone();
        let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        let cand = rec.auto_renew_grants[0].clone();
        assert_eq!(cand.grant_id, old_grant_id);
        match evaluate_candidate_under_lock(&rec, &st, &kc, &cand, now_due).unwrap() {
            CandidateDecision::Ready(p) => *p,
            _ => panic!("expected CandidateDecision::Ready for due grant"),
        }
    };
    let new_grant_id = prep.new_grant_id;
    let new_entry_seq = prep.entry.body.seq;
    let audit_entry = crate::state::AutoRenewAuditEntry {
        timestamp_unix: now_due,
        old_grant_id: prep.old_grant_id,
        new_grant_id: prep.new_grant_id,
        host_pubkey: prep.host_pubkey,
        scope_label: prep.scope_label.clone(),
        expires_at_unix: prep.expires_at_unix,
    };

    // 2. Commit entry to registry (lock-free network POST).
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    client
        .append_entry(&prep.signer_sk, &fx.group_id, &prep.entry, None, &[])
        .await
        .unwrap();

    // 3. Simulate a concurrent SSE/reconcile sync landing `new_entry_seq` into local disk state
    //    BEFORE post-commit runs!
    {
        let mut sync_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        sync_pen_once(&mut sync_store, &kc, "myfarm", None, false, true)
            .await
            .unwrap();
        let synced_st = sync_store
            .load_pen_authority_log(&fx.group_id)
            .unwrap()
            .unwrap();
        assert!(synced_st.head_seq() >= new_entry_seq);
        assert!(synced_st.active_grants().contains_key(&new_grant_id));
        let synced_rec = sync_store.get_pen(&fx.group_id).unwrap();
        assert_eq!(synced_rec.auto_renew_grants[0].grant_id, old_grant_id);
        assert!(synced_rec.auto_renew_audit.is_empty());
    }

    // 4. Now run the post-commit local state update -> MUST STILL replace old_grant_id with
    //    new_grant_id and record auto_renew_audit even though head_seq already landed!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let committed =
            apply_committed_renewal_locally(&mut store, fx.group_id, prep, &audit_entry, now_due)
                .unwrap();
        assert!(
            committed,
            "post-commit must succeed even after concurrent sync landed the entry"
        );
    }

    {
        let reloaded = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let rec = reloaded.get_pen(&fx.group_id).unwrap();
        assert_eq!(rec.auto_renew_grants.len(), 1);
        assert_eq!(rec.auto_renew_grants[0].grant_id, new_grant_id);
        assert_eq!(rec.auto_renew_audit.len(), 1);
        assert_eq!(rec.auto_renew_audit[0].old_grant_id, old_grant_id);
        assert_eq!(rec.auto_renew_audit[0].new_grant_id, new_grant_id);
    }

    // 5. A second reconcile pass at the same timestamp MUST NOT mint a duplicate grant!
    let lock = Mutex::new(());
    let pass2 = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due)
        .await
        .unwrap();
    assert!(
        pass2.renewed.is_empty(),
        "second reconcile pass MUST NOT mint a duplicate grant after concurrent sync"
    );
    assert_eq!(pass2.skipped_not_due, 1);

    let mut final_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let final_st = final_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        final_st.active_grants().len(),
        2,
        "only initial + single renewed grant should exist (zero duplicates)"
    );

    fx.shutdown().await;
}

/// Regression test for B-M1:
/// 1. Explicit `issue_cert_grant` with `ttl_days = 7` and `auto_renew = false` (default)
///    records ZERO `auto_renew_grants` entry and `run_autorenew_pass_for_pen` NEVER renews
///    or widens it to 90 days.
/// 2. Explicit `issue_cert_grant` with `ttl_days = 7` and `auto_renew = true` (opt-in)
///    records `ttl_days = 7`, does NOT renew on day 1 (`> 1/3` TTL remaining), and once
///    `<= 1/3` TTL remains (~2 days left) renews ONLY for 7 days (never 90 days!).
#[tokio::test]
async fn issue_grant_short_ttl_is_opt_in_and_autorenew_preserves_ttl_without_widening_to_90d() {
    let fx = DaemonFixture::setup().await;
    let (_host_dir, host_sk, approve_host) = fx.enroll("host", "nas", "nas-1", true).await;
    let host_pk = host_sk.public_key();
    let initial_root_gid = approve_host.auto_cert_grant_id.unwrap();

    // Clear the automatic 90d RootPen auto-renew so we test explicit `issue_cert_grant` in isolation.
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let sp = create_subpen(&mut store, &kc, "myfarm", "short", None, false, true)
            .await
            .unwrap();
        // R2-A: Layer-0 requires the server host to be a member of the Sub-Pen before issuing
        // a Sub-Pen CertGrant; add `nas-1` to `short` and revoke the auto-issued 90d grant so
        // we test explicit short-TTL `issue_cert_grant` in isolation.
        let sp_target_add = PenTarget {
            pen_slug: "myfarm".to_owned(),
            subpen_slug: Some(sp.subpen_slug.clone()),
        };
        let add_srv = subpen_add_target(
            &mut store,
            &kc,
            &sp_target_add,
            SubpenTargetSelector::ServerDevice("nas-1"),
            true,
            false,
            true,
        )
        .await
        .unwrap();
        for gid in add_srv.issued_grants {
            let _ = revoke_cert_grant(&mut store, &kc, "myfarm", &gid.to_hex(), false, true)
                .await
                .unwrap();
        }
        let _ = revoke_cert_grant(
            &mut store,
            &kc,
            "myfarm",
            &initial_root_gid.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
        assert!(
            store
                .get_pen(&fx.group_id)
                .unwrap()
                .auto_renew_grants
                .is_empty()
        );
    }

    let lock = Mutex::new(());
    let sp_target = PenTarget {
        pen_slug: "myfarm".to_owned(),
        subpen_slug: Some("short".to_owned()),
    };

    // 1. Default `issue_cert_grant` (`ttl_days = 7`, `auto_renew = false`):
    //    records ZERO `auto_renew_grants` and NEVER gets renewed or widened to 90 days!
    let g_default = {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let out = issue_cert_grant(
            &mut store,
            &kc,
            &sp_target,
            &host_pk.to_hex(),
            None,
            7,
            false,
            false,
            true,
        )
        .await
        .unwrap();
        assert!(!out.auto_renew_enabled);
        assert!(
            store
                .get_pen(&fx.group_id)
                .unwrap()
                .auto_renew_grants
                .is_empty(),
            "B-M1: default issue-grant without --auto-renew MUST record zero auto_renew_grants"
        );
        out
    };

    // Even when < 1 day remains, auto-renew MUST NOT renew or widen the opt-out 7d grant!
    let r_optout = run_autorenew_pass_for_pen(
        &fx.owner_dir,
        fx.group_id,
        &lock,
        true,
        g_default.expires_at_unix - 12 * 3_600,
    )
    .await
    .unwrap();
    assert!(r_optout.renewed.is_empty());

    // 2. Opt-in `issue_cert_grant` (`ttl_days = 7`, `auto_renew = true`):
    //    records `ttl_days == 7`, skips day 1 (`> 1/3` TTL left), and renews ONLY for 7 days
    //    once `<= 1/3` TTL remains (~2 days left)!
    let g_optin = {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = LocalFileKeychain::open(fx.owner_dir.join("keys")).unwrap();
        let out = issue_cert_grant(
            &mut store,
            &kc,
            &sp_target,
            &host_pk.to_hex(),
            None,
            7,
            true,
            false,
            true,
        )
        .await
        .unwrap();
        assert!(out.auto_renew_enabled);
        let rec = store.get_pen(&fx.group_id).unwrap();
        assert_eq!(rec.auto_renew_grants.len(), 1);
        assert_eq!(rec.auto_renew_grants[0].grant_id, out.grant_id);
        assert_eq!(rec.auto_renew_grants[0].ttl_days, 7);
        out
    };

    // Day 1 (6 days remaining > 7d/3 = 2d 8h): MUST NOT renew on first tick!
    let day1_now = g_optin.expires_at_unix - 6 * 86_400;
    let r_day1 = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, day1_now)
        .await
        .unwrap();
    assert!(
        r_day1.renewed.is_empty(),
        "7-day grant MUST NOT renew on day 1 (> 1/3 TTL remaining)"
    );
    assert_eq!(r_day1.skipped_not_due, 1);

    // 2 days remaining (<= 7d/3 = 2d 8h): MUST renew for EXACTLY 7 days (NEVER 90 days)!
    let due_now = g_optin.expires_at_unix - 2 * 86_400;
    let r_due = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, due_now)
        .await
        .unwrap();
    assert_eq!(r_due.renewed.len(), 1);
    assert_eq!(r_due.renewed[0].old_grant_id, g_optin.grant_id);
    assert_eq!(
        r_due.renewed[0].expires_at_unix,
        due_now + 7 * 86_400,
        "B-M1: auto-renew MUST preserve exact 7-day TTL and NEVER widen to 90 days"
    );

    // Verify replacement local record ALSO retains `ttl_days == 7` and Layer-0 grant matches!
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = store.get_pen(&fx.group_id).unwrap();
    assert_eq!(rec.auto_renew_grants.len(), 1);
    assert_eq!(
        rec.auto_renew_grants[0].grant_id,
        r_due.renewed[0].new_grant_id
    );
    assert_eq!(rec.auto_renew_grants[0].ttl_days, 7);
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let live_renewed = st
        .active_grants()
        .get(&r_due.renewed[0].new_grant_id)
        .unwrap();
    assert_eq!(live_renewed.expires_at_unix, due_now + 7 * 86_400);

    fx.shutdown().await;
}
