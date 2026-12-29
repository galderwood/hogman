//! Unit tests for PR 2 Phase B1 `daemon` features:
//! - Anti-hijack share pinning (`#4395`): Host B with valid CertGrant NEVER hijacks Host A's share
//! - SSE `event: host_shares` waking daemon sync
//! - Owner local-only `0600` automatic `CertGrant` renewal
//! - `<= 14d` expiring `CertGrant` warnings and `auto_renew_audit` in snapshots.

use std::collections::HashMap;
use std::path::PathBuf;

use tokio::sync::Mutex;
use url::Url;

use hogman_dag::names::ShareLabel;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HostShareEntry, HostShareKind,
    HostSharesPayload, HybridKemKeyPair, IssueCertGrantOp, LogOp, MemberProfile, PROTOCOL_VERSION,
    SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_and_sign_host_shares, encrypt_directory,
    sign_acme_root_grant, sign_device_pop, wrap_gmk,
};

struct EnrollOutcome {
    auto_cert_grant_id: Option<GrantId>,
    auto_cert_expires_at_unix: Option<i64>,
}

use crate::mock_registry::MockRegistry;

use crate::ops::{
    self, PenTarget, issue_cert_grant, load_or_init_master_seed, load_verified_pen_gmk,
    revoke_cert_grant, store_device_hybrid_kem, store_pen_gmk, sync_pen_once, unix_now_secs,
    update_share_host_pin,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    AutoRenewGrantRecord, AutoRenewScope, ClientStore, KeySyncPolicy, KeychainSlot, KeychainStore,
    open_device_keychains, PenClientRecord, canonical_share_scope_key,
};

use super::autorenew::{
    AUTO_RENEW_THRESHOLD_SECS, CandidateDecision, apply_committed_renewal_locally,
    collect_expiring_cert_grants, evaluate_candidate_under_lock, run_autorenew_pass_for_pen,
};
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
        let keychain = open_device_keychains(&owner_dir).unwrap();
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
                member_id: None,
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
    ) -> (PathBuf, Ed25519SecretKey, EnrollOutcome) {
        let dev_dir = self.root.join(name);
        std::fs::create_dir_all(&dev_dir).unwrap();
        let mut owner_store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let owner_kc = open_device_keychains(&self.owner_dir).unwrap();
        let owner_rec = owner_store.get_pen(&self.group_id).unwrap().clone();
        let mut state = owner_store
            .load_pen_authority_log(&self.group_id)
            .unwrap()
            .unwrap();
        let gmk = load_verified_pen_gmk(&owner_kc, &state).unwrap();

        let dev_kc = open_device_keychains(&dev_dir).unwrap();
        let seed = load_or_init_master_seed(&dev_kc).unwrap();
        let dev_sk = derive_pen_transport_key(&seed, &self.group_id);
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_kc, self.group_id, &dev_kem).unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let pop = sign_device_pop(&dev_sk, &self.group_id, &dev_ek).unwrap();
        let wrap = wrap_gmk(
            &gmk,
            &dev_ek,
            &self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            &dev_sk.public_key(),
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let add = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev_ek,
                device_pop: pop,
                is_host: is_server,
                device_wrap: wrap,
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        state.apply_entry(add.clone(), None).unwrap();
        client
            .append_entry(&self.owner_sk, &self.group_id, &add, None, &[])
            .await
            .unwrap();
        let mut auto_cert_grant_id = None;
        let mut auto_cert_expires_at_unix = None;
        if is_server {
            let grant_id = GrantId::generate().unwrap();
            let expires_at_unix = unix_now_secs() + 90 * 86_400;
            let ns1_grant_sig = sign_acme_root_grant(
                &self.owner_sk,
                &self.group_id,
                state.owner_epoch(),
                &grant_id,
                &dev_sk.public_key(),
                expires_at_unix,
            );
            let grant = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: self.owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::IssueCertGrant(IssueCertGrantOp {
                    grant_id,
                    host_pubkey: dev_sk.public_key(),
                    expires_at_unix,
                    ns1_grant_sig,
                }),
            }
            .sign(&self.owner_sk)
            .unwrap();
            state.apply_entry(grant.clone(), None).unwrap();
            client
                .append_entry(&self.owner_sk, &self.group_id, &grant, None, &[])
                .await
                .unwrap();
            auto_cert_grant_id = Some(grant_id);
            auto_cert_expires_at_unix = Some(expires_at_unix);
        }
        let mut dir = owner_rec.directory.clone().unwrap();
        dir.members.insert(
            dev_sk.public_key(),
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id: None,
            },
        );
        let dir_seq = owner_rec.directory_seq + 1;
        let signed_dir = SignedDirectorySnapshot::sign(
            &self.owner_sk,
            self.group_id,
            state.owner_epoch(),
            state.gmk_epoch(),
            dir_seq,
            &gmk,
            &dir,
        )
        .unwrap();
        client
            .put_directory(
                &self.group_id,
                &self.owner_sk,
                &signed_dir.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        let new_auto_grant = auto_cert_grant_id
            .zip(auto_cert_expires_at_unix)
            .map(|(gid, exp)| AutoRenewGrantRecord {
                grant_id: gid,
                host_pubkey: dev_sk.public_key(),
                scope: AutoRenewScope::RootPen,
                ttl_days: 90,
                last_renewed_at_unix: unix_now_secs(),
                expires_at_unix: exp,
            });
        owner_store.save_pen_authority_log(&state).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state);
                r.directory = Some(dir);
                r.directory_seq = dir_seq;
                if let Some(g) = new_auto_grant.clone() {
                    r.auto_renew_grants.push(g);
                }
                Ok(())
            })
            .unwrap();

        let mut dev_store = ClientStore::open(dev_dir.clone()).unwrap();
        let mut dev_rec = PenClientRecord::new_joined_pin(
            self.group_id,
            owner_rec.genesis_hash,
            self.owner_sk.public_key(),
            dev_sk.public_key(),
        );
        dev_rec.registry_url = self.reg_url.clone();
        dev_rec.pen_slug = "myfarm".to_owned();
        dev_rec.pen_apex = "pens.example".to_owned();
        dev_store.upsert_pen(dev_rec).unwrap();
        sync_pen_once(&mut dev_store, &dev_kc, "myfarm", None, false, true)
            .await
            .unwrap();
        (
            dev_dir,
            dev_sk,
            EnrollOutcome {
                auto_cert_grant_id,
                auto_cert_expires_at_unix,
            },
        )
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
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let gmk = ops::load_pen_gmk(&owner_kc, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // 1. Host A publishes `plex` (seq=1) -> client syncs -> pinned to Host A & routes ONLY to Host A.
    let plex_entry = HostShareEntry {
        slug: "plex".to_owned(),
        kind: HostShareKind::Web,
        display_name: Some("Host A Plex".to_owned()),
        game_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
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
    let label = ShareLabel::new("plex", "myfarm").unwrap();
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
    let scope_key = canonical_share_scope_key("plex");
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

fn attach_active_web_share_in_cache(
    store: &mut ClientStore,
    group_id: hogman_dag::GroupId,
    host_pk: hogman_dag::Ed25519PublicKey,
    slug: &str,
) {
    store
        .mutate_pen_atomic(&group_id, |rec| {
            rec.cached_host_shares.insert(
                host_pk,
                vec![HostShareEntry {
                    slug: slug.to_owned(),
                    kind: HostShareKind::Web,
                    display_name: Some(slug.to_owned()),
                    game_proto: None,
                    default_port: None,
                    stream_http_identity: false,
                    stream_allow_relay: false,
                }],
            );
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn autorenew_renews_due_grants_and_refuses_revoked_or_unauthorized() {
    let fx = DaemonFixture::setup().await;
    let (_host_dir, host_sk, approve_host) = fx.enroll("host", "nas", "nas-1", true).await;
    let (member_dir, _member_sk, _) = fx.enroll("member", "carol", "carol-mac", false).await;
    let host_pk = host_sk.public_key();
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        attach_active_web_share_in_cache(&mut s, fx.group_id, host_pk, "app");
    }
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
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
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

    // 4. Non-owner device (without sk_owner) MUST prune & refuse tampered auto-renew entry!
    {
        let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
        let member_kc = open_device_keychains(&member_dir).unwrap();
        sync_pen_once(&mut member_store, &member_kc, "myfarm", None, false, true)
            .await
            .unwrap();
        attach_active_web_share_in_cache(&mut member_store, fx.group_id, host_pk, "app");
        let mut rec = member_store.get_pen(&fx.group_id).unwrap().clone();
        rec.record_auto_renew_grant(AutoRenewGrantRecord {
            grant_id: initial_root_grant_id,
            host_pubkey: host_pk,
            scope: AutoRenewScope::RootPen,
            ttl_days: 90,
            last_renewed_at_unix: 1,
            expires_at_unix: initial_root_exp,
        });
        member_store.upsert_pen(rec).unwrap();
    }
    let r4 = run_autorenew_pass_for_pen(&member_dir, fx.group_id, &lock, true, now_due + 100)
        .await
        .unwrap();
    assert!(
        r4.renewed.is_empty(),
        "non-owner device MUST NOT auto-renew"
    );
    assert_eq!(r4.pruned, 1);

    fx.shutdown().await;
}

#[tokio::test]
async fn expiring_cert_grants_and_snapshot_warn_within_14_days() {
    let fx = DaemonFixture::setup().await;
    let (_srv_dir, srv_sk, _) = fx.enroll("srv-snap", "srv1", "nas-snap", true).await;
    let srv_pk = srv_sk.public_key();
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, srv_pk, "snap-app");
    let kc = open_device_keychains(&fx.owner_dir).unwrap();

    // Verify collect_expiring_cert_grants warns when only <= 14d remains.
    let rec = store.get_pen(&fx.group_id).unwrap().clone();
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let near_exp = unix_now_secs() + 80 * 86_400; // 10 days before the 90-day auto grant expires
    let expiring = collect_expiring_cert_grants(&st, &rec, Some(&fx.owner_dir), near_exp);
    assert_eq!(expiring.len(), 1);
    assert_eq!(expiring[0].host_pubkey, srv_pk);

    // Issue a fresh 90-day grant via CLI ops (default auto_renew=false) and verify at `now` it is NOT expiring.
    let _ = issue_cert_grant(
        &mut store,
        &kc,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &srv_pk.to_hex(),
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
/// A lower-`AddDevice`-seq active server with ZERO active `CertGrant` advertising
/// `app` MUST NOT squat `pinned_share_hosts["app"]` or block a higher-seq authorized
/// server `HostB` holding a valid `CertGrant`.
#[tokio::test]
async fn unpinned_share_requires_active_cert_grant_and_blocks_unauthorized_squatting() {
    let fx = DaemonFixture::setup().await;
    // Enroll HostA FIRST (lower AddDevice seq) and HostB SECOND (higher AddDevice seq).
    let (_a_dir, host_a_sk, approve_a) = fx.enroll("host-a", "hosta", "box-a", true).await;
    let (_b_dir, host_b_sk, _) = fx.enroll("host-b", "hostb", "box-b", true).await;
    let host_a_pk = host_a_sk.public_key();
    let host_b_pk = host_b_sk.public_key();

    let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
    let gmk = ops::load_pen_gmk(&owner_kc, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Revoke HostA's auto-issued CertGrant so ONLY HostB holds an active CertGrant.
    let grant_a = approve_a.auto_cert_grant_id.unwrap();
    revoke_cert_grant(
        &mut owner_store,
        &owner_kc,
        "myfarm",
        &grant_a.to_hex(),
        false,
        true,
    )
    .await
    .unwrap();

    let app_entry = HostShareEntry {
        slug: "app".to_owned(),
        kind: HostShareKind::Web,
        display_name: Some("App".to_owned()),
        game_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };

    // 1. Unauthorized lower-seq HostA advertises `app` FIRST.
    let signed_a1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_a_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_a_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![app_entry.clone()],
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
    let scope_key = canonical_share_scope_key("app");
    let rec_after_a = owner_store.get_pen(&fx.group_id).unwrap().clone();
    assert!(
        !rec_after_a.pinned_share_hosts.contains_key(&scope_key),
        "unauthorized server HostA with zero CertGrant MUST NOT squat pinned_share_hosts[\"app\"]"
    );

    // 2. Authorized higher-seq HostB now advertises `app` while HostA STILL advertises it.
    let signed_b1 = encrypt_and_sign_host_shares(
        &gmk,
        &host_b_sk,
        &HostSharesPayload {
            group_id: fx.group_id,
            host_pubkey: host_b_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![app_entry.clone()],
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
        rec_after_b.pinned_share_hosts.get(&scope_key),
        Some(&host_b_pk),
        "authorized server HostB must claim pinned_share_hosts[\"app\"] despite higher AddDevice seq"
    );

    // Also verify resolve_effective_pen_shares directly with an unpinned record selects HostB (not HostA).
    let mut unpinned_rec = rec_after_b.clone();
    unpinned_rec.pinned_share_hosts.remove(&scope_key);
    let direct_routes = ops::resolve_effective_pen_shares(&st, &unpinned_rec, now);
    let route = direct_routes
        .iter()
        .find(|r| r.scope_key == scope_key)
        .expect("app must resolve to authorized HostB when unpinned");
    assert_eq!(route.host_pubkey, host_b_pk);

    let label = ShareLabel::new("app", "myfarm").unwrap();
    let table = LivePenRouteTable::from_verified_state(&st, &rec_after_b, HashMap::new(), now);
    let addr = table
        .resolve_at(&label, now)
        .expect("HostB app should route cleanly");
    assert_eq!(addr.peer_id, *host_b_pk.as_bytes());

    // 3. Preserve #4395 immutability: if HostB drops `app` AND HostA is later granted a CertGrant,
    //    the existing pin MUST stay on HostB and NEVER silently transfer to HostA!
    let _ = issue_cert_grant(
        &mut owner_store,
        &owner_kc,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &host_a_pk.to_hex(),
        90,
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
        rec_after_drop.pinned_share_hosts.get(&scope_key),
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
        "HostA MUST NOT take over pinned app after HostB drops it"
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
    let (_host_dir, host_sk, approve_host) = fx.enroll("host", "nas", "nas-1", true).await;
    let old_grant_id = approve_host.auto_cert_grant_id.unwrap();
    let initial_exp = approve_host.auto_cert_expires_at_unix.unwrap();
    let now_due = initial_exp - (AUTO_RENEW_THRESHOLD_SECS - 3_600);

    // 1. Prepare a due renewal candidate under lock (exactly as run_autorenew_pass_for_pen does).
    let prep = {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        attach_active_web_share_in_cache(&mut store, fx.group_id, host_sk.public_key(), "nas-app");
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let rec = store.get_pen(&fx.group_id).unwrap().clone();
        let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        let cand = rec.auto_renew_grants[0].clone();
        assert_eq!(cand.grant_id, old_grant_id);
        match evaluate_candidate_under_lock(&rec, &st, &kc, &cand, Some(&fx.owner_dir), now_due)
            .unwrap()
        {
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
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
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
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        attach_active_web_share_in_cache(&mut s, fx.group_id, host_pk, "short-ttl-app");
    }
    let initial_root_gid = approve_host.auto_cert_grant_id.unwrap();

    // Clear the automatic 90d auto-renew so we test explicit `issue_cert_grant` in isolation.
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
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
    let pen_target = PenTarget {
        pen_slug: "myfarm".to_owned(),
    };

    // 1. Default `issue_cert_grant` (`ttl_days = 7`, `auto_renew = false`):
    //    records ZERO `auto_renew_grants` and NEVER gets renewed or widened to 90 days!
    let g_default = {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let out = issue_cert_grant(
            &mut store,
            &kc,
            &pen_target,
            &host_pk.to_hex(),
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
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let out = issue_cert_grant(
            &mut store,
            &kc,
            &pen_target,
            &host_pk.to_hex(),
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

/// Regression test (`G5`): `evaluate_candidate_under_lock` MUST NOT call `load_secret` on
/// `KeychainSlot::owner_key(group_id)` when a grant is outside its renewal window (`NotDue`),
/// and MUST load it once the grant enters its renewal window.
#[tokio::test]
async fn g5_autorenew_evaluate_candidate_never_loads_owner_key_when_not_due() {
    use std::sync::Mutex as StdMutex;
    use zeroize::Zeroizing;

    use crate::state::InMemoryKeychain;

    #[derive(Debug)]
    struct SpyKeychain {
        inner: InMemoryKeychain,
        loaded_slots: StdMutex<Vec<KeychainSlot>>,
    }

    impl SpyKeychain {
        fn new() -> Self {
            Self {
                inner: InMemoryKeychain::new(),
                loaded_slots: StdMutex::new(Vec::new()),
            }
        }

        fn owner_key_loads(&self, group_id: hogman_dag::GroupId) -> usize {
            let target = KeychainSlot::owner_key(group_id);
            self.loaded_slots
                .lock()
                .expect("spy mutex poisoned")
                .iter()
                .filter(|slot| *slot == &target)
                .count()
        }
    }

    impl crate::state::HotKeychainStore for SpyKeychain {
        fn store_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_hot_secret(
            &self,
            slot: &crate::state::HotKeySlot,
        ) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_hot_secret(&self, slot: &crate::state::HotKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl crate::state::OwnerKeyVaultStore for SpyKeychain {
        fn inspect_owner_state(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerVaultInspection> {
            crate::state::inspect_owner_state_from_owner_slots(self, group_id)
        }

        fn try_load_unattended(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<crate::state::OwnerKeyAccess> {
            crate::state::try_load_unattended_from_owner_slots(self, group_id)
        }

        fn store_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.store_secret(&slot.to_keychain_slot(), policy, secret)
        }

        fn load_owner_secret(
            &self,
            slot: &crate::state::OwnerKeySlot,
        ) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
            self.load_secret(&slot.to_keychain_slot())
        }

        fn delete_owner_secret(&self, slot: &crate::state::OwnerKeySlot) -> crate::Result<()> {
            self.delete_secret(&slot.to_keychain_slot())
        }
    }

    impl KeychainStore for SpyKeychain {
        fn store_secret(
            &self,
            slot: &KeychainSlot,
            policy: KeySyncPolicy,
            secret: &[u8],
        ) -> crate::Result<()> {
            self.inner.store_secret(slot, policy, secret)
        }

        fn load_secret(&self, slot: &KeychainSlot) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
            self.loaded_slots
                .lock()
                .expect("spy mutex poisoned")
                .push(slot.clone());
            self.inner.load_secret(slot)
        }

        fn delete_secret(&self, slot: &KeychainSlot) -> crate::Result<()> {
            self.inner.delete_secret(slot)
        }
    }

    let fx = DaemonFixture::setup().await;
    let (_host_dir, host_sk, approve_host) = fx.enroll("host-g5", "nas", "nas-g5", true).await;
    let initial_exp = approve_host.auto_cert_expires_at_unix.unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, host_sk.public_key(), "g5-app");
    let rec = store.get_pen(&fx.group_id).unwrap().clone();
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let cand = rec.auto_renew_grants[0].clone();

    let spy = SpyKeychain::new();
    spy.store_secret(
        &KeychainSlot::owner_key(fx.group_id),
        KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
        fx.owner_sk.as_bytes(),
    )
    .unwrap();

    // Outside renewal window (> 30d left): NotDue with ZERO owner_key loads.
    let now_early = initial_exp - (AUTO_RENEW_THRESHOLD_SECS + 10_000);
    let early_dec =
        evaluate_candidate_under_lock(&rec, &st, &spy, &cand, Some(&fx.owner_dir), now_early)
            .unwrap();
    assert!(matches!(early_dec, CandidateDecision::NotDue));
    assert_eq!(
        spy.owner_key_loads(fx.group_id),
        0,
        "evaluate_candidate_under_lock must never load sk_owner when grant is NotDue"
    );

    // Inside renewal window (<= 30d left): loads sk_owner exactly once and returns Ready.
    let now_due = initial_exp - (AUTO_RENEW_THRESHOLD_SECS - 3_600);
    let due_dec =
        evaluate_candidate_under_lock(&rec, &st, &spy, &cand, Some(&fx.owner_dir), now_due)
            .unwrap();
    assert!(matches!(due_dec, CandidateDecision::Ready(_)));
    assert_eq!(
        spy.owner_key_loads(fx.group_id),
        1,
        "evaluate_candidate_under_lock must load sk_owner once when renewal is due"
    );

    fx.shutdown().await;
}

/// Regression test (`I-137` Phase 0): a locked sealed `OwnerKeyVault` MUST return
/// `CandidateDecision::NeedsOwnerUnlock` (NEVER `Prune`) when a grant is due, MUST leave
/// `auto_renew_grants` intact during `run_autorenew_pass_for_pen`, MUST still return `NotDue`
/// without touching `try_load_unattended` before the window, and MUST still prune if
/// `public_meta.active_pk_owner` proves this machine is a retired former owner.
#[tokio::test]
async fn phase0_autorenew_locked_vault_returns_needs_owner_unlock_and_never_prunes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    use crate::state::{
        HGO1_VAULT_MAGIC, OwnerCustodyKind, OwnerKeyAccess, OwnerKeySlot, OwnerKeyVaultStore,
        OwnerVaultInspection,
    };

    #[derive(Debug)]
    struct MockLockedVault {
        active_pk_owner: Option<hogman_dag::Ed25519PublicKey>,
        unattended_calls: AtomicUsize,
    }

    impl OwnerKeyVaultStore for MockLockedVault {
        fn inspect_owner_state(
            &self,
            _group_id: hogman_dag::GroupId,
        ) -> crate::Result<OwnerVaultInspection> {
            Ok(OwnerVaultInspection {
                custody: OwnerCustodyKind::PasswordSealed,
                active_pk_owner: self.active_pk_owner,
                ..OwnerVaultInspection::default()
            })
        }

        fn try_load_unattended(
            &self,
            group_id: hogman_dag::GroupId,
        ) -> crate::Result<OwnerKeyAccess> {
            self.unattended_calls.fetch_add(1, Ordering::AcqRel);
            Ok(OwnerKeyAccess::Locked(Box::new(
                self.inspect_owner_state(group_id)?,
            )))
        }

        fn store_owner_secret(
            &self,
            _slot: &OwnerKeySlot,
            _policy: KeySyncPolicy,
            _secret: &[u8],
        ) -> crate::Result<()> {
            unreachable!()
        }

        fn load_owner_secret(
            &self,
            _slot: &OwnerKeySlot,
        ) -> crate::Result<Option<Zeroizing<Vec<u8>>>> {
            Ok(None)
        }

        fn delete_owner_secret(&self, _slot: &OwnerKeySlot) -> crate::Result<()> {
            Ok(())
        }
    }

    let fx = DaemonFixture::setup().await;
    let (_host_dir, host_sk, approve_host) = fx.enroll("host-lock", "nas", "nas-lock", true).await;
    let initial_exp = approve_host.auto_cert_expires_at_unix.unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, host_sk.public_key(), "lock-app");
    let rec = store.get_pen(&fx.group_id).unwrap().clone();
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let cand = rec.auto_renew_grants[0].clone();

    let locked_active = MockLockedVault {
        active_pk_owner: Some(fx.owner_sk.public_key()),
        unattended_calls: AtomicUsize::new(0),
    };

    // 1. NotDue short-circuits before calling try_load_unattended.
    let now_early = initial_exp - (AUTO_RENEW_THRESHOLD_SECS + 10_000);
    assert!(matches!(
        evaluate_candidate_under_lock(
            &rec,
            &st,
            &locked_active,
            &cand,
            Some(&fx.owner_dir),
            now_early
        )
        .unwrap(),
        CandidateDecision::NotDue
    ));
    assert_eq!(locked_active.unattended_calls.load(Ordering::Acquire), 0);

    // 2. Due grant against locked active owner vault -> NeedsOwnerUnlock (NEVER Prune!).
    let now_due = initial_exp - (AUTO_RENEW_THRESHOLD_SECS - 3_600);
    assert!(matches!(
        evaluate_candidate_under_lock(
            &rec,
            &st,
            &locked_active,
            &cand,
            Some(&fx.owner_dir),
            now_due
        )
        .unwrap(),
        CandidateDecision::NeedsOwnerUnlock
    ));
    assert_eq!(locked_active.unattended_calls.load(Ordering::Acquire), 1);

    // 3. Due grant against locked RETIRED owner vault -> Prune cleanly.
    let retired_pk = hogman_dag::Ed25519SecretKey::generate()
        .unwrap()
        .public_key();
    let locked_retired = MockLockedVault {
        active_pk_owner: Some(retired_pk),
        unattended_calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        evaluate_candidate_under_lock(
            &rec,
            &st,
            &locked_retired,
            &cand,
            Some(&fx.owner_dir),
            now_due
        )
        .unwrap(),
        CandidateDecision::Prune { .. }
    ));

    // 4. End-to-end run_autorenew_pass_for_pen with an HGO1 sealed vault file on disk MUST
    //    report `needs_owner_unlock == 1`, `pruned == 0`, and preserve `auto_renew_grants`.
    let vault_path = fx
        .owner_dir
        .join("keys")
        .join(format!("owner-vault-{}.key", fx.group_id.to_hex()));
    let mut fake_hgo1 = Vec::from(HGO1_VAULT_MAGIC.as_slice());
    fake_hgo1.extend_from_slice(&[0xa0]);
    crate::state::atomic_write_private(&vault_path, &fake_hgo1).unwrap();

    let lock = tokio::sync::Mutex::new(());
    let report = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due)
        .await
        .expect("run_autorenew_pass_for_pen with locked vault");
    assert_eq!(report.needs_owner_unlock, 1);
    assert_eq!(report.pruned, 0);
    assert!(report.renewed.is_empty());

    let after_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let after_rec = after_store.get_pen(&fx.group_id).unwrap();
    assert_eq!(
        after_rec.auto_renew_grants.len(),
        1,
        "locked owner vault MUST NOT prune auto_renew_grants"
    );
    assert_eq!(after_rec.auto_renew_grants[0].grant_id, cand.grant_id);

    fx.shutdown().await;
}

/// Verifies `ops::renew_due_cert_grants` (`hogman grant renew`) renews both due tracked
/// `auto_renew_grants` (preserving TTL & updating audit/tracking) and untracked active hosts
/// expiring within `<= 30 d`, and is idempotent when run again immediately.
#[tokio::test]
async fn phase0_grant_renew_renews_due_tracked_and_untracked_expiring_grants() {
    let fx = DaemonFixture::setup().await;
    let (_h1_dir, h1_sk, approve_h1) = fx.enroll("host-r1", "nas1", "nas-r1", true).await;
    let (_h2_dir, h2_sk, approve_h2) = fx.enroll("host-r2", "nas2", "nas-r2", true).await;
    let h1_exp = approve_h1.auto_cert_expires_at_unix.unwrap();
    let h2_exp = approve_h2.auto_cert_expires_at_unix.unwrap();
    let h1_pk = h1_sk.public_key();
    let h2_pk = h2_sk.public_key();
    let h1_orig_gid = approve_h1.auto_cert_grant_id.unwrap();

    // Remove host 2 from `auto_renew_grants` to prove Pass 2 also renews untracked expiring hosts.
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, h1_pk, "r1-app");
    attach_active_web_share_in_cache(&mut store, fx.group_id, h2_pk, "r2-app");
    store
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.auto_renew_grants.retain(|g| g.host_pubkey != h2_pk);
            Ok(())
        })
        .unwrap();

    let keychain = crate::state::open_device_keychains(&fx.owner_dir).unwrap();
    let now_due = h1_exp.max(h2_exp) - (20 * 86_400);

    let out = crate::ops::renew_due_cert_grants(
        &mut store,
        &keychain,
        &fx.group_id.to_hex(),
        false,
        true,
        now_due,
    )
    .await
    .expect("renew_due_cert_grants");
    assert_eq!(out.renewed.len(), 2, "must renew both tracked and untracked due hosts");
    assert_eq!(out.pruned, 0);
    assert!(out.registry_synced);
    let tracked_item = out
        .renewed
        .iter()
        .find(|i| i.from_auto_renew)
        .expect("tracked renewal item");
    assert_eq!(tracked_item.old_grant_id, Some(h1_orig_gid));
    assert_ne!(tracked_item.new_grant_id, h1_orig_gid);
    let untracked_item = out
        .renewed
        .iter()
        .find(|i| !i.from_auto_renew)
        .expect("untracked renewal item");
    assert_eq!(untracked_item.host_pubkey, h2_pk);

    // Re-running immediately should report 0 due renewals.
    let out2 = crate::ops::renew_due_cert_grants(
        &mut store,
        &keychain,
        &fx.group_id.to_hex(),
        false,
        true,
        now_due,
    )
    .await
    .expect("idempotent second renew_due_cert_grants");
    assert!(out2.renewed.is_empty());
    assert!(out2.earliest_remaining_secs.unwrap_or(0) > 80 * 86_400);

    fx.shutdown().await;
}

/// Regression test (`v0.2.15` §3.3 / `RT-6`):
/// 1. Idle desktop hosts with 0 HTTPS shares (or only Game/Stream shares) generate ZERO
///    background auto-renewals, ZERO `hogman grant renew` writes, and ZERO `collect_expiring_cert_grants`
///    warnings/failures (`status`/`doctor`).
/// 2. Adding a Web/Folder share before day 90 resumes auto-renewal immediately.
/// 3. Once an idle host's initial 90-day grant expires unused, the auto-renew tracking entry is
///    pruned cleanly.
#[tokio::test]
async fn v0215_idle_host_zero_autorenew_churn_and_resumes_when_https_share_added_or_prunes_after_expiry()
{
    let fx = DaemonFixture::setup().await;
    let (_h1_dir, h1_sk, approve_h1) = fx.enroll("idle-h1", "alice", "alice-mac", true).await;
    let (_h2_dir, h2_sk, approve_h2) = fx.enroll("idle-h2", "bob", "bob-linux", true).await;
    let h1_pk = h1_sk.public_key();
    let h2_pk = h2_sk.public_key();
    let exp1 = approve_h1.auto_cert_expires_at_unix.unwrap();
    let exp2 = approve_h2.auto_cert_expires_at_unix.unwrap();

    // Give h1 a Game-only share (still non-HTTPS!) and h2 zero shares.
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        store
            .mutate_pen_atomic(&fx.group_id, |rec| {
                rec.cached_host_shares.insert(
                    h1_pk,
                    vec![HostShareEntry {
                        slug: "mcraft".to_owned(),
                        display_name: None,
                        kind: HostShareKind::Game,
                        game_proto: Some(hogman_dag::GameProtocol::Tcp),
                        default_port: Some(25565),
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    }],
                );
                Ok(())
            })
            .unwrap();
    }

    let lock = Mutex::new(());
    let now_due = exp1.max(exp2) - (10 * 86_400); // 10 days before expiry (inside 30d & 14d windows)

    // 1. Both idle hosts skipped cleanly: 0 renewals, 0 prunes, 0 expiring warnings!
    let r_idle = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due)
        .await
        .unwrap();
    assert!(r_idle.renewed.is_empty());
    assert_eq!(r_idle.skipped_idle_host, 2);
    assert_eq!(r_idle.pruned, 0);
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let kc = open_device_keychains(&fx.owner_dir).unwrap();
        let rec = store.get_pen(&fx.group_id).unwrap().clone();
        let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        assert!(
            collect_expiring_cert_grants(&st, &rec, Some(&fx.owner_dir), now_due).is_empty(),
            "idle hosts with 0 HTTPS shares must produce zero status/doctor expiry warnings"
        );
        let manual = crate::ops::renew_due_cert_grants(
            &mut store,
            &kc,
            &fx.group_id.to_hex(),
            false,
            true,
            now_due,
        )
        .await
        .unwrap();
        assert!(
            manual.renewed.is_empty(),
            "manual grant renew must skip idle hosts without HTTPS shares"
        );
        // Tracking entries stay intact until expiry so enabling HTTPS before day 90 resumes!
        assert_eq!(store.get_pen(&fx.group_id).unwrap().auto_renew_grants.len(), 2);
    }

    // 2. Host 1 activates an HTTPS Web share before day 90 -> auto-renewal immediately renews h1 ONLY!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        attach_active_web_share_in_cache(&mut store, fx.group_id, h1_pk, "photos");
    }
    let r_wake = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_due)
        .await
        .unwrap();
    assert_eq!(r_wake.renewed.len(), 1);
    assert_eq!(r_wake.renewed[0].host_pubkey, h1_pk);
    assert_eq!(r_wake.skipped_idle_host, 1);

    // 3. Past day 90, idle Host 2's unused grant expires -> pruned cleanly!
    let now_after_exp = exp2 + 3_600;
    let r_exp = run_autorenew_pass_for_pen(&fx.owner_dir, fx.group_id, &lock, true, now_after_exp)
        .await
        .unwrap();
    assert_eq!(r_exp.pruned, 1, "expired unused idle grant must prune cleanly");
    let store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let rec = store.get_pen(&fx.group_id).unwrap();
    assert!(!rec.auto_renew_grants.iter().any(|g| g.host_pubkey == h2_pk));

    fx.shutdown().await;
}

/// Regression test (`v0.2.15` §3.3): when a desktop host with `is_host=true` attempts to create
/// its first HTTPS share after its initial 90-day `CertGrant` expired unused (or without any
/// active grant), `publish_host_share` fails fast with an actionable `hogman server enable` hint,
/// while a `Game` share succeeds with zero `CertGrant`!
#[tokio::test]
async fn v0215_expired_unused_cert_grant_fails_fast_on_first_https_share_with_server_enable_guidance()
{
    let fx = DaemonFixture::setup().await;
    let (host_dir, host_sk, approve_host) = fx.enroll("exp-host", "alice", "alice-box", true).await;
    let host_pk = host_sk.public_key();
    let orig_grant_id = approve_host.auto_cert_grant_id.unwrap();

    // Revoke the initial grant (simulating no active CertGrant on an active host).
    {
        let mut owner_store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner_kc = open_device_keychains(&fx.owner_dir).unwrap();
        revoke_cert_grant(
            &mut owner_store,
            &owner_kc,
            "myfarm",
            &orig_grant_id.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
    }

    // Sync host so it sees `is_host=true` with zero active CertGrants.
    let mut host_store = ClientStore::open(host_dir.clone()).unwrap();
    let host_kc = open_device_keychains(&host_dir).unwrap();
    sync_pen_once(&mut host_store, &host_kc, "myfarm", None, false, true)
        .await
        .unwrap();
    let st = host_store
        .load_pen_authority_log(&fx.group_id)
        .unwrap()
        .unwrap();
    assert!(st.is_host_active(&host_pk));

    // 1. First HTTPS Web share fails fast with `hogman server enable` guidance!
    let web_err = ops::publish_host_share(
        &mut host_store,
        &host_kc,
        ops::PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "myfarm".to_owned(),
            },
            slug: "photos".to_owned(),
            target: ops::PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
                identity_headers: false,
                allow_lan_identity_headers: false,
            },
            display_name: None,
            direct_only: false,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("HTTPS share without active CertGrant must fail fast");
    let msg = web_err.to_string();
    assert!(
        msg.contains("hogman server enable") && msg.contains("@alice/alice-box"),
        "expected actionable server enable guidance, got: {msg}"
    );

    // 2. Game share succeeds cleanly without any CertGrant!
    let game_out = ops::publish_host_share(
        &mut host_store,
        &host_kc,
        ops::PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "myfarm".to_owned(),
            },
            slug: "mcraft".to_owned(),
            target: ops::PublishShareTarget::Game {
                proto: hogman_dag::GameProtocol::Tcp,
                backend_addr: "127.0.0.1:25565".to_owned(),
                default_port: Some(25565),
            },
            display_name: None,
            direct_only: false,
            shares_file_override: None,
            pid_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("Game share must succeed even when host has no active CertGrant");
    assert_eq!(game_out.kind, HostShareKind::Game);

    fx.shutdown().await;
}
