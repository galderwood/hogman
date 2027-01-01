//! Unit tests for PR 2 Phase B1 `daemon` features:
//! - Anti-hijack share pinning (`#4395`): Host B with valid CertGrant NEVER hijacks Host A's share
//! - SSE `event: host_shares` waking daemon sync
//! - Owner local-only `0600` automatic `CertGrant` renewal
//! - `<= 14d` expiring `CertGrant` warnings in snapshots and `hogman grant renew`.

use std::collections::HashMap;
use std::path::PathBuf;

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
    self, PenTarget, RENEW_GRANT_THRESHOLD_SECS, collect_expiring_cert_grants, issue_cert_grant,
    load_or_init_master_seed, load_verified_pen_gmk, revoke_cert_grant, store_device_hybrid_kem,
    store_pen_gmk, sync_pen_once, unix_now_secs, update_share_host_pin,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, KeySyncPolicy, OwnerKeySlot, OwnerKeyVaultStore, PenClientRecord,
    canonical_share_scope_key, open_hot_keychain, open_owner_vault,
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
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let owner = open_owner_vault(&owner_dir).unwrap();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        owner
            .store_owner_secret(
                &OwnerKeySlot::OwnerSigningKey(group_id),
                KeySyncPolicy::ThisDeviceOnlyNonSynchronizable,
                owner_sk.as_bytes(),
            )
            .unwrap();

        let seed = load_or_init_master_seed(&hot).unwrap();
        let owner_dev_sk = derive_pen_transport_key(&seed, &group_id);
        let owner_dev_pk = owner_dev_sk.public_key();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&hot, group_id, &owner_kem).unwrap();
        let owner_ek = owner_kem.public_key().unwrap();
        let owner_pop = sign_device_pop(&owner_dev_sk, &group_id, &owner_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        store_pen_gmk(&hot, group_id, &gmk).unwrap();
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
        let owner_hot = open_hot_keychain(&self.owner_dir).unwrap();
        let owner_rec = owner_store.get_pen(&self.group_id).unwrap().clone();
        let mut state = owner_store
            .load_pen_authority_log(&self.group_id)
            .unwrap()
            .unwrap();
        let gmk = load_verified_pen_gmk(&owner_hot, &state).unwrap();

        let dev_hot = open_hot_keychain(&dev_dir).unwrap();
        let dev_owner = open_owner_vault(&dev_dir).unwrap();
        let seed = load_or_init_master_seed(&dev_hot).unwrap();
        let dev_sk = derive_pen_transport_key(&seed, &self.group_id);
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        store_device_hybrid_kem(&dev_hot, self.group_id, &dev_kem).unwrap();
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
        owner_store.save_pen_authority_log(&state).unwrap();
        owner_store
            .mutate_pen_atomic(&self.group_id, |r| {
                r.record_verified_authority_head(&state);
                r.directory = Some(dir);
                r.directory_seq = dir_seq;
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
        sync_pen_once(
            &mut dev_store,
            &dev_hot,
            &dev_owner,
            "myfarm",
            None,
            false,
            true,
        )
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
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();
    let gmk = ops::load_pen_gmk(&owner_hot, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // 1. Host A publishes `plex` (seq=1) -> client syncs -> pinned to Host A & routes ONLY to Host A.
    let plex_entry = HostShareEntry {
        slug: "plex".to_owned(),
        kind: HostShareKind::Web,
        display_name: Some("Host A Plex".to_owned()),
        stream_proto: None,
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

    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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
    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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
    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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
                    stream_proto: None,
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
async fn grant_renew_renews_due_grants_and_refuses_revoked_or_unauthorized() {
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

    // 1. Not due (> 30d remaining): skipped without renewing.
    let now_early = initial_root_exp - (RENEW_GRANT_THRESHOLD_SECS + 10_000);
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        let r1 = ops::renew_due_cert_grants(
            &mut s,
            &owner,
            &fx.group_id.to_hex(),
            90,
            false,
            true,
            now_early,
        )
        .await
        .unwrap();
        assert!(r1.renewed.is_empty());
        assert_eq!(r1.skipped_not_due, 1);
    }

    // 2. Due (<= 30d remaining): Owner renews RootPen grant cleanly.
    let now_due = initial_root_exp - (RENEW_GRANT_THRESHOLD_SECS - 3_600);
    let renewed_root_id = {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        let r2 = ops::renew_due_cert_grants(
            &mut s,
            &owner,
            &fx.group_id.to_hex(),
            90,
            false,
            true,
            now_due,
        )
        .await
        .unwrap();
        assert_eq!(r2.renewed.len(), 1);
        assert_eq!(r2.renewed[0].old_grant_id, Some(initial_root_grant_id));
        assert_ne!(r2.renewed[0].new_grant_id, initial_root_grant_id);
        assert_eq!(r2.renewed[0].host_pubkey, host_pk);
        assert_eq!(r2.renewed[0].ttl_days, 90);
        // Snapshot hides expiry warning since a fresh 90d grant exists.
        let snap = build_admin_dashboard_snapshot(&mut s, &HashMap::new());
        assert!(snap.pens[0].expiring_cert_grants.is_empty());
        r2.renewed[0].new_grant_id
    };

    // 3. Revoke both grants -> neither collect_expiring_cert_grants nor renew_due_cert_grants revives a revoked grant.
    {
        let mut s = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        revoke_cert_grant(
            &mut s,
            &owner,
            "myfarm",
            &renewed_root_id.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
        revoke_cert_grant(
            &mut s,
            &owner,
            "myfarm",
            &initial_root_grant_id.to_hex(),
            false,
            true,
        )
        .await
        .unwrap();
        let r3 = ops::renew_due_cert_grants(
            &mut s,
            &owner,
            &fx.group_id.to_hex(),
            90,
            false,
            true,
            now_due + 50,
        )
        .await
        .unwrap();
        assert!(
            r3.renewed.is_empty(),
            "revoked grant MUST NEVER be renewed"
        );
    }

    // 4. Non-owner device (without sk_owner) MUST fail closed on renew_due_cert_grants.
    {
        let mut member_store = ClientStore::open(member_dir.clone()).unwrap();
        let member_hot = open_hot_keychain(&member_dir).unwrap();
        let member_owner = open_owner_vault(&member_dir).unwrap();
        sync_pen_once(
            &mut member_store,
            &member_hot,
            &member_owner,
            "myfarm",
            None,
            false,
            true,
        )
        .await
        .unwrap();
        attach_active_web_share_in_cache(&mut member_store, fx.group_id, host_pk, "app");
        let err = ops::renew_due_cert_grants(
            &mut member_store,
            &member_owner,
            &fx.group_id.to_hex(),
            90,
            false,
            true,
            now_due + 100,
        )
        .await
        .expect_err("non-owner device MUST NOT renew CertGrants");
        assert!(
            err.to_string().contains("owner"),
            "unexpected non-owner renew error: {err}"
        );
    }

    fx.shutdown().await;
}

#[tokio::test]
async fn expiring_cert_grants_and_snapshot_warn_within_14_days() {
    let fx = DaemonFixture::setup().await;
    let (_srv_dir, srv_sk, _) = fx.enroll("srv-snap", "srv1", "nas-snap", true).await;
    let srv_pk = srv_sk.public_key();
    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, srv_pk, "snap-app");
    let hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner = open_owner_vault(&fx.owner_dir).unwrap();

    // Verify collect_expiring_cert_grants warns when only <= 14d remains.
    let rec = store.get_pen(&fx.group_id).unwrap().clone();
    let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
    let near_exp = unix_now_secs() + 80 * 86_400; // 10 days before the 90-day auto grant expires
    let expiring = collect_expiring_cert_grants(&st, &rec, Some(&fx.owner_dir), near_exp);
    assert_eq!(expiring.len(), 1);
    assert_eq!(expiring[0].host_pubkey, srv_pk);

    // Issue a fresh 90-day grant via CLI ops and verify at `now` it is NOT expiring.
    let _ = issue_cert_grant(
        &mut store,
        &hot,
        &owner,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &srv_pk.to_hex(),
        90,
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
    let owner_hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner_vault = open_owner_vault(&fx.owner_dir).unwrap();
    let gmk = ops::load_pen_gmk(&owner_hot, fx.group_id).unwrap().unwrap();
    let client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();

    // Revoke HostA's auto-issued CertGrant so ONLY HostB holds an active CertGrant.
    let grant_a = approve_a.auto_cert_grant_id.unwrap();
    revoke_cert_grant(
        &mut owner_store,
        &owner_vault,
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
        stream_proto: None,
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

    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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

    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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
        &owner_hot,
        &owner_vault,
        &PenTarget {
            pen_slug: "myfarm".to_owned(),
        },
        &host_a_pk.to_hex(),
        90,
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
    sync_pen_once(
        &mut owner_store,
        &owner_hot,
        &owner_vault,
        "myfarm",
        None,
        false,
        true,
    )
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

/// Verifies `ops::renew_due_cert_grants` (`hogman grant renew`) inspects live
/// `AuthorityState.effective_active_grants()`, renews every active HTTPS host expiring within
/// `<= 30 d` using the requested `--ttl-days` (default 90d), and is idempotent immediately after.
#[tokio::test]
async fn phase0_grant_renew_renews_due_expiring_grants_from_live_authority_state() {
    let fx = DaemonFixture::setup().await;
    let (_h1_dir, h1_sk, approve_h1) = fx.enroll("host-r1", "nas1", "nas-r1", true).await;
    let (_h2_dir, h2_sk, approve_h2) = fx.enroll("host-r2", "nas2", "nas-r2", true).await;
    let h1_exp = approve_h1.auto_cert_expires_at_unix.unwrap();
    let h2_exp = approve_h2.auto_cert_expires_at_unix.unwrap();
    let h1_pk = h1_sk.public_key();
    let h2_pk = h2_sk.public_key();
    let h1_orig_gid = approve_h1.auto_cert_grant_id.unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    attach_active_web_share_in_cache(&mut store, fx.group_id, h1_pk, "r1-app");
    attach_active_web_share_in_cache(&mut store, fx.group_id, h2_pk, "r2-app");

    let owner = open_owner_vault(&fx.owner_dir).unwrap();
    let now_due = h1_exp.max(h2_exp) - (20 * 86_400);

    let out = crate::ops::renew_due_cert_grants(
        &mut store,
        &owner,
        &fx.group_id.to_hex(),
        90,
        false,
        true,
        now_due,
    )
    .await
    .expect("renew_due_cert_grants");
    assert_eq!(out.renewed.len(), 2, "must renew both due active HTTPS hosts");
    assert!(out.registry_synced);
    let h1_item = out
        .renewed
        .iter()
        .find(|i| i.host_pubkey == h1_pk)
        .expect("h1 renewal item");
    assert_eq!(h1_item.old_grant_id, Some(h1_orig_gid));
    assert_ne!(h1_item.new_grant_id, h1_orig_gid);
    assert_eq!(h1_item.ttl_days, 90);
    assert!(out.renewed.iter().any(|i| i.host_pubkey == h2_pk));

    // Re-running immediately should report 0 due renewals and skipped_not_due == 2.
    let out2 = crate::ops::renew_due_cert_grants(
        &mut store,
        &owner,
        &fx.group_id.to_hex(),
        90,
        false,
        true,
        now_due,
    )
    .await
    .expect("idempotent second renew_due_cert_grants");
    assert!(out2.renewed.is_empty());
    assert_eq!(out2.skipped_not_due, 2);
    assert!(out2.earliest_remaining_secs.unwrap_or(0) > 80 * 86_400);

    // Custom `--ttl-days` (e.g. 14d) applies exact TTL when due later.
    let now_due_again = now_due + 70 * 86_400;
    let out3 = crate::ops::renew_due_cert_grants(
        &mut store,
        &owner,
        &fx.group_id.to_hex(),
        14,
        false,
        true,
        now_due_again,
    )
    .await
    .expect("renew_due_cert_grants with custom ttl_days");
    assert_eq!(out3.renewed.len(), 2);
    assert!(
        out3.renewed
            .iter()
            .all(|i| i.ttl_days == 14 && i.expires_at_unix == now_due_again + 14 * 86_400),
        "custom --ttl-days must be applied without widening to 90 days"
    );

    fx.shutdown().await;
}

/// Regression test (`v0.2.15` §3.3 / `RT-6`):
/// 1. Idle desktop hosts with 0 HTTPS shares (or only Stream shares) generate ZERO
///    `hogman grant renew` writes and ZERO `collect_expiring_cert_grants` warnings (`status`/`doctor`).
/// 2. Adding a Web/Folder share before day 90 immediately enables both expiry warnings and
///    `hogman grant renew` for that host only.
#[tokio::test]
async fn v0215_idle_host_zero_grant_renew_churn_and_resumes_when_https_share_added() {
    let fx = DaemonFixture::setup().await;
    let (_h1_dir, h1_sk, approve_h1) = fx.enroll("idle-h1", "alice", "alice-mac", true).await;
    let (_h2_dir, h2_sk, approve_h2) = fx.enroll("idle-h2", "bob", "bob-linux", true).await;
    let h1_pk = h1_sk.public_key();
    let h2_pk = h2_sk.public_key();
    let exp1 = approve_h1.auto_cert_expires_at_unix.unwrap();
    let exp2 = approve_h2.auto_cert_expires_at_unix.unwrap();

    // Give h1 a Stream-only share (still non-HTTPS!) and h2 zero shares.
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        store
            .mutate_pen_atomic(&fx.group_id, |rec| {
                rec.cached_host_shares.insert(
                    h1_pk,
                    vec![HostShareEntry {
                        slug: "mcraft".to_owned(),
                        display_name: None,
                        kind: HostShareKind::Stream,
                        stream_proto: Some(hogman_dag::StreamProto::TcpUdp),
                        default_port: Some(25565),
                        stream_http_identity: false,
                        stream_allow_relay: false,
                    }],
                );
                Ok(())
            })
            .unwrap();
    }

    let now_due = exp1.max(exp2) - (10 * 86_400); // 10 days before expiry (inside 30d & 14d windows)

    // 1. Both idle hosts skipped cleanly: 0 expiring warnings and 0 renewals!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        let rec = store.get_pen(&fx.group_id).unwrap().clone();
        let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        assert!(
            collect_expiring_cert_grants(&st, &rec, Some(&fx.owner_dir), now_due).is_empty(),
            "idle hosts with 0 HTTPS shares must produce zero status/doctor expiry warnings"
        );
        let manual = crate::ops::renew_due_cert_grants(
            &mut store,
            &owner,
            &fx.group_id.to_hex(),
            90,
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
    }

    // 2. Host 1 activates an HTTPS Web share before day 90 -> warning + grant renew cover h1 ONLY!
    {
        let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        attach_active_web_share_in_cache(&mut store, fx.group_id, h1_pk, "photos");
        let rec = store.get_pen(&fx.group_id).unwrap().clone();
        let st = store.load_pen_authority_log(&fx.group_id).unwrap().unwrap();
        let exp = collect_expiring_cert_grants(&st, &rec, Some(&fx.owner_dir), now_due);
        assert_eq!(exp.len(), 1);
        assert_eq!(exp[0].host_pubkey, h1_pk);
        let renewed = crate::ops::renew_due_cert_grants(
            &mut store,
            &owner,
            &fx.group_id.to_hex(),
            90,
            false,
            true,
            now_due,
        )
        .await
        .unwrap();
        assert_eq!(renewed.renewed.len(), 1);
        assert_eq!(renewed.renewed[0].host_pubkey, h1_pk);
        assert!(!renewed.renewed.iter().any(|r| r.host_pubkey == h2_pk));
    }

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
        let owner = open_owner_vault(&fx.owner_dir).unwrap();
        revoke_cert_grant(
            &mut owner_store,
            &owner,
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
    let host_hot = open_hot_keychain(&host_dir).unwrap();
    let host_owner = open_owner_vault(&host_dir).unwrap();
    sync_pen_once(
        &mut host_store,
        &host_hot,
        &host_owner,
        "myfarm",
        None,
        false,
        true,
    )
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
        &host_hot,
        ops::PublishHostShareRequest {
            pen_target: PenTarget {
                pen_slug: "myfarm".to_owned(),
            },
            slug: "photos".to_owned(),
            target: ops::PublishShareTarget::Web {
                url: "http://127.0.0.1:8080".to_owned(),
                tls_pin: None,
            },
            direct_only: false,
            shares_file_override: None,
            forbidden_self_ports: Vec::new(),
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect_err("HTTPS share without active CertGrant must fail fast");
    let msg = web_err.to_string();
    assert!(
        msg.contains("hogman pen renew --pen myfarm") && !msg.contains("hogman server enable"),
        "expected actionable pen renew guidance without removed server enable, got: {msg}"
    );

    // 2. UDP/TCP+UDP listener (`hogman listen --proto tcp_udp`) succeeds cleanly without any CertGrant!
    let game_spec = hogman_hostd::config::LocalStreamSpec::tcp_udp(
        "mcraft",
        "127.0.0.1:25565".parse().unwrap(),
        hogman_hostd::config::LocalAllowedPeers::All,
    );
    let game_out = ops::publish_host_stream_service(
        &mut host_store,
        &host_hot,
        ops::PublishHostStreamRequest {
            pen_target: PenTarget {
                pen_slug: "myfarm".to_owned(),
            },
            spec: game_spec,
            offline: false,
            allow_insecure_http: true,
        },
    )
    .await
    .expect("UDP/game listener must succeed even when host has no active CertGrant");
    assert_eq!(game_out.service, "mcraft");
    assert!(game_out.registry_synced);

    fx.shutdown().await;
}
