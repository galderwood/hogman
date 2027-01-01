//! Comprehensive Phase 1 tests for `D-134`:
//! - Zero-downtime surgical `hogman pen recover` (`--revoke`, `--revoke-none`, confirmed vs
//!   unconfirmed surviving hosts, immediate local host shares republish)
//! - All 5+1 risk signals (`UnknownToLocalState`, `RecentCurrentEpoch`,
//!   `CompactedAdmissionUnknown`, `UnknownCertGrant`, `BlankMachineNoBaseline`,
//!   `DegradedDirectoryUnavailable`) including `EmitCheckpoint` compaction evasion
//! - Blank-machine 24-word recovery (surgical + `--stolen`, strict owner-only handle/member_id
//!   inheritance, Phase-B 0-survivor fix, `--client-only`)
//! - Backfilled `recovery_wrap_cbor_hex` verified against `key_commit()`, tampered/stale wrap
//!   fail-closed, stale-head entries fail-closed
//! - Duplicate `pk_recovery` uniform `404`, challenge replay rejection, unauthenticated/bad-sig
//!   non-consumption
//! - Degraded pre-upgrade compacted pen (`recovery_wrap == None`)
//! - Crash-after-seq-`N` resume (both before and after key promotion) restoring `retired_handles`

use std::collections::BTreeSet;
use std::path::PathBuf;

use url::Url;

use hogman_dag::test_support::{DagFixture, TempStateDir};
use hogman_dag::{
    CERT_GRANT_NO_EXPIRY_UNIX, CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, Gmk, GrantId,
    GroupId, HybridKemKeyPair, MEMBER_ID_LEN, MemberProfile, RecoveryPhrase, ShareDefinition,
    SignedDirectorySnapshot, derive_pen_transport_key, wrap_gmk,
};

use crate::mock_registry::MockRegistry;
use crate::ops::{
    BlankMachineEnrollConfig, LOCAL_SHARES_FILE_VERSION, LocalShareKind, LocalShareSpec,
    LocalSharesFile, RecoveryDeviceRiskFlag, RecoveryExecuteOptions, RecoveryRevocationPolicy,
    default_shares_file_path, execute_recover_rotate_owner_phase1_only,
    execute_recover_rotate_owner_with_options, format_device_fingerprint, load_or_init_master_seed,
    load_owner_secret_key, load_staged_recovery, load_verified_pen_gmk, plan_blank_machine_recovery,
    plan_recover_rotate_owner_with_options, resume_staged_recovery, save_local_shares_file,
    store_device_hybrid_kem, store_owner_kem_keypair, store_owner_secret_key, store_pen_gmk,
    sync_pen_once, unix_now_secs,
};
use crate::registry_client::{RegistryClient, WrapUpload};
use crate::state::{ClientStore, PenClientRecord, open_hot_keychain, open_owner_vault};

struct D134Fixture {
    root: TempStateDir,
    registry: MockRegistry,
    reg_url: Url,
    owner_dir: PathBuf,
    dag: DagFixture,
    group_id: GroupId,
}

impl D134Fixture {
    async fn setup(slug: &str, owner_handle: &str, owner_is_host: bool, phase_b: bool) -> Self {
        hogman_net::ensure_crypto_provider();
        let root = TempStateDir::new("hm-d134");
        let owner_dir = root.child("owner");
        std::fs::create_dir_all(&owner_dir).unwrap();
        let registry = MockRegistry::start().await;
        let reg_url = registry.public_url().clone();

        let mut store = ClientStore::open(owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&owner_dir).unwrap();
        let owner = open_owner_vault(&owner_dir).unwrap();
        let seed = load_or_init_master_seed(&hot).unwrap();

        let owner_mid = phase_b.then_some([0x11u8; MEMBER_ID_LEN]);
        let dag = DagFixture::new_pen_with_builder(
            slug,
            owner_is_host,
            true,
            |gid| derive_pen_transport_key(&seed, gid),
            |dir, _, _, dev_pk| {
                dir.pen_name = "Test Farm".to_owned();
                dir.members.insert(
                    *dev_pk,
                    MemberProfile {
                        handle: owner_handle.to_owned(),
                        device_name: "owner-laptop".to_owned(),
                        member_id: owner_mid,
                    },
                );
            },
        );
        let group_id = dag.group_id;
        store_owner_secret_key(&owner, group_id, &dag.owner_sk).unwrap();
        store_owner_kem_keypair(&owner, group_id, dag.owner_kem.as_ref().unwrap()).unwrap();
        store_device_hybrid_kem(&hot, group_id, &dag.initial_device_kem).unwrap();
        store_pen_gmk(&hot, group_id, &dag.gmk).unwrap();

        let client = RegistryClient::new(reg_url.clone(), true).unwrap();
        client
            .create_pen(&dag.owner_sk, dag.genesis_entry(), &[], None)
            .await
            .unwrap();

        let mut rec = PenClientRecord::new_active(
            group_id,
            dag.genesis_hash(),
            slug.to_owned(),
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
            vec![Url::parse("https://relay1.hogman.example").unwrap()],
            Some(dag.directory.clone()),
        );
        rec.is_host = owner_is_host;
        rec.record_verified_authority_head(&dag.state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&dag.state).unwrap();

        Self {
            root,
            registry,
            reg_url,
            owner_dir,
            dag,
            group_id,
        }
    }

    async fn add_device_on_registry(
        &mut self,
        handle: &str,
        device_name: &str,
        is_host: bool,
        member_id: Option<[u8; MEMBER_ID_LEN]>,
        grant_ttl_secs: Option<i64>,
    ) -> (Ed25519PublicKey, Option<GrantId>) {
        let added = self.dag.add_device(is_host);
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &added.entry, None, &[])
            .await
            .unwrap();

        self.dag.directory.members.insert(
            added.pk,
            MemberProfile {
                handle: handle.to_owned(),
                device_name: device_name.to_owned(),
                member_id,
            },
        );

        let grant_id = if let Some(ttl) = grant_ttl_secs {
            let (gid, grant_entry) = if ttl == CERT_GRANT_NO_EXPIRY_UNIX {
                self.dag.issue_grant_no_expiry(added.pk)
            } else {
                self.dag.issue_grant(added.pk, ttl)
            };
            client
                .append_entry(&self.dag.owner_sk, &self.group_id, &grant_entry, None, &[])
                .await
                .unwrap();
            Some(gid)
        } else {
            None
        };

        (added.pk, grant_id)
    }

    async fn promote_device_to_host_with_grant_on_registry(
        &mut self,
        pk: Ed25519PublicKey,
    ) -> GrantId {
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        let set_host = self.dag.set_device_host(pk, true);
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &set_host, None, &[])
            .await
            .unwrap();
        let (gid, grant_entry) = self.dag.issue_grant_no_expiry(pk);
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &grant_entry, None, &[])
            .await
            .unwrap();
        gid
    }

    async fn issue_owner_device_grant(&mut self) -> GrantId {
        let (gid, grant_entry) = self.dag.issue_grant_no_expiry(self.dag.initial_device_pk);
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(&self.dag.owner_sk, &self.group_id, &grant_entry, None, &[])
            .await
            .unwrap();
        gid
    }

    async fn publish_current_directory(&mut self) -> u64 {
        let dir_seq = self.dag.directory_seq + 1;
        let signed = SignedDirectorySnapshot::sign(
            &self.dag.owner_sk,
            self.group_id,
            self.dag.state.owner_epoch(),
            self.dag.state.gmk_epoch(),
            dir_seq,
            &self.dag.gmk,
            &self.dag.directory,
        )
        .unwrap();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .put_directory(
                &self.group_id,
                &self.dag.owner_sk,
                &signed.to_canonical_cbor().unwrap(),
            )
            .await
            .unwrap();
        self.dag.directory_seq = dir_seq;
        dir_seq
    }

    fn sync_local_owner_record_to_dag(&self) {
        let mut store = ClientStore::open(self.owner_dir.clone()).unwrap();
        let hot = open_hot_keychain(&self.owner_dir).unwrap();
        store_pen_gmk(&hot, self.group_id, &self.dag.gmk).unwrap();
        store
            .mutate_pen_with_locked_post_commit(
                &self.group_id,
                Some(&self.dag.state),
                |r| {
                    r.record_verified_authority_head(&self.dag.state);
                    r.owner_epoch = self.dag.state.owner_epoch();
                    r.gmk_epoch = self.dag.state.gmk_epoch();
                    r.directory = Some(self.dag.directory.clone());
                    r.directory_seq = self.dag.directory_seq;
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .unwrap();
    }

    async fn emit_checkpoint_on_registry(&mut self) {
        let (cp_entry, cp_blob) = self.dag.emit_checkpoint();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(
                &self.dag.owner_sk,
                &self.group_id,
                &cp_entry,
                Some(&cp_blob),
                &[],
            )
            .await
            .unwrap();
    }

    async fn revoke_device_on_registry(&mut self, pk: Ed25519PublicKey) {
        let rev_entry = self.dag.revoke_device(pk);
        let wraps: Vec<WrapUpload> = self
            .dag
            .last_wraps
            .iter()
            .map(|(dev_pk, wrapped)| {
                WrapUpload::from_wrapped_gmk(
                    self.dag.state.owner_epoch(),
                    self.dag.state.gmk_epoch(),
                    dev_pk,
                    wrapped,
                )
                .unwrap()
            })
            .collect();
        let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
        client
            .append_entry(
                &self.dag.owner_sk,
                &self.group_id,
                &rev_entry,
                None,
                &wraps,
            )
            .await
            .unwrap();
    }

    async fn shutdown(self) {
        self.registry.shutdown().await;
    }
}

#[tokio::test]
async fn d134_surgical_zero_downtime_reissues_confirmed_hosts_strips_unconfirmed_and_republishes_local_shares()
{
    let mut fx = D134Fixture::setup("surgfarm", "owner", true, true).await;
    let owner_dev_pk = fx.dag.initial_device_pk;
    let _owner_old_grant = fx.issue_owner_device_grant().await;

    let (lost_laptop_pk, _) = fx
        .add_device_on_registry("owner", "lost-laptop", false, Some([0x11; 16]), None)
        .await;
    let (h1_pk, h1_old_grant) = fx
        .add_device_on_registry(
            "ops",
            "homebox",
            true,
            Some([0x22; 16]),
            Some(40 * 86_400),
        )
        .await;
    let (h2_pk, h2_old_grant) = fx
        .add_device_on_registry(
            "bob",
            "unconfirmed-srv",
            true,
            Some([0x33; 16]),
            Some(40 * 86_400),
        )
        .await;
    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-mac", false, Some([0x44; 16]), None)
        .await;

    // Populate directory shares for h1 ("docs") and h2 ("sketchy"), plus rogue relay override!
    fx.dag.directory.shares.insert(
        "docs--surgfarm".to_owned(),
        ShareDefinition {
            share_slug: "docs".to_owned(),
            display_name: "Docs".to_owned(),
            host_pubkey: h1_pk,
            grant_id: h1_old_grant,
        },
    );
    fx.dag.directory.shares.insert(
        "sketchy--surgfarm".to_owned(),
        ShareDefinition {
            share_slug: "sketchy".to_owned(),
            display_name: "Sketchy".to_owned(),
            host_pubkey: h2_pk,
            grant_id: h2_old_grant,
        },
    );
    fx.dag.directory.allowed_relay_urls = vec!["https://thief-relay.example".to_owned()];
    fx.publish_current_directory().await;
    fx.sync_local_owner_record_to_dag();

    // Seed local shares.json on owner host so Step 4 immediately republishes local shares at gmk_epoch=2!
    let shares_path = default_shares_file_path(&fx.owner_dir, &fx.group_id);
    let local_shares = LocalSharesFile {
        version: LOCAL_SHARES_FILE_VERSION,
        pen_slug: Some("surgfarm".to_owned()),
        shares: vec![LocalShareSpec {
            slug: "localapp".to_owned(),
            fqdn: Some("localapp--surgfarm.pens.example".to_owned()),
            kind: LocalShareKind::Web,
            upstream_url: Some("http://127.0.0.1:8080".to_owned()),
            tls_pin: None,
            root_dir: None,
            direct_only: false,
        }],
    };
    save_local_shares_file(&shares_path, &local_shares).unwrap();

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner = open_owner_vault(&fx.owner_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let plan = plan_recover_rotate_owner_with_options(
        &store,
        "surgfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([lost_laptop_pk]),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .expect("surgical plan must succeed");

    assert!(!plan.is_blank_machine);
    assert!(!plan.degraded_pubkey_only);
    assert_eq!(plan.revoked_devices, vec![lost_laptop_pk]);
    assert_eq!(plan.surviving_hosts.len(), 3); // owner_dev_pk, h1_pk, h2_pk
    let h1_sum = plan
        .surviving_hosts
        .iter()
        .find(|d| d.device_pubkey == h1_pk)
        .unwrap();
    assert_eq!(h1_sum.had_active_shares, vec!["docs".to_owned()]);
    assert_eq!(h1_sum.fingerprint, format_device_fingerprint(&h1_pk));
    assert!(h1_sum.kick_command.contains(&h1_pk.to_hex()));

    // Confirm ONLY owner_dev_pk and h1_pk (leave h2_pk unconfirmed!).
    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([owner_dev_pk, h1_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .expect("surgical zero-downtime execute must succeed");

    assert_eq!(out.new_owner_epoch, 2);
    assert_eq!(out.gmk_epoch, 2);
    assert_eq!(out.directory_seq, 1);
    assert!(out.local_host_shares_republished);
    assert!(!out.resumed_from_staged_recovery);
    assert_eq!(out.reissued_grants.len(), 2);
    assert_eq!(out.preserved_share_names, vec!["docs--surgfarm".to_owned()]);
    assert_eq!(out.stripped_share_names, vec!["sketchy--surgfarm".to_owned()]);
    assert!(out.stripped_relay_overrides);

    // Verify Layer-0 state on registry:
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(reg_st.owner_epoch(), 2);
    assert!(reg_st.revoked_pubkeys().contains(&lost_laptop_pk));
    assert!(reg_st.active_devices().contains_key(&owner_dev_pk));
    assert!(reg_st.active_devices().contains_key(&h1_pk));
    assert!(reg_st.active_devices().contains_key(&h2_pk)); // stays active!
    assert!(reg_st.active_devices().contains_key(&alice_pk));
    // Old grants MUST be revoked unconditionally!
    assert!(reg_st.revoked_grants().contains(&h1_old_grant.unwrap()));
    assert!(reg_st.revoked_grants().contains(&h2_old_grant.unwrap()));
    // Confirmed hosts have fresh epoch-2 grants; unconfirmed h2 has ZERO active grants!
    let new_h1_grant = out
        .reissued_grants
        .iter()
        .find(|g| g.host_pubkey == h1_pk)
        .expect("h1 must receive fresh 90-day CertGrant");
    assert!(reg_st.active_grants().contains_key(&new_h1_grant.grant_id));
    assert!(
        reg_st
            .effective_active_grants()
            .all(|(_, g)| g.host_pubkey != h2_pk),
        "unconfirmed surviving host h2 must NOT receive a new CertGrant"
    );

    // Verify published directory on registry preserves h1's share with updated grant_id, strips h2's share, clears relays!
    let owner_sk_2 = load_owner_secret_key(&owner, fx.group_id).unwrap();
    let gmk2 = load_verified_pen_gmk(&hot, &reg_st).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let dir_cbor = reg_client
        .get_directory(&fx.group_id, &owner_sk_2)
        .await
        .unwrap()
        .expect("directory must be published");
    let reg_dir = SignedDirectorySnapshot::from_canonical_cbor(&dir_cbor)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &reg_st.pk_owner(), 2, 2, &gmk2)
        .unwrap();
    assert!(reg_dir.allowed_relay_urls.is_empty());
    assert_eq!(reg_dir.shares.len(), 1);
    assert_eq!(
        reg_dir.shares["docs--surgfarm"].grant_id,
        Some(new_h1_grant.grant_id)
    );
    assert!(!reg_dir.shares.contains_key("sketchy--surgfarm"));

    // Local host shares were immediately republished to registry at gmk_epoch = 2!
    assert_eq!(fx.registry.count_host_shares(fx.group_id), 1);
    // Staged recovery continuation file was cleaned up!
    assert!(
        load_staged_recovery(&fx.owner_dir, &fx.group_id)
            .unwrap()
            .is_none()
    );

    // Also verify `--revoke-none` (Surgical with empty set) keeps ALL remaining devices!
    let plan_none = plan_recover_rotate_owner_with_options(
        &store,
        "surgfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(plan_none.revoked_devices.is_empty());
    assert_eq!(plan_none.kept_devices.len(), 4);
    let out_none = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        &phrase,
        plan_none,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([h1_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .unwrap();
    assert_eq!(out_none.new_owner_epoch, 3);
    assert!(out_none.revoked_devices.is_empty());
    assert_eq!(out_none.kept_devices.len(), 4);
    assert_eq!(out_none.reissued_grants.len(), 1);

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_all_risk_signals_and_emit_checkpoint_compaction_evasion() {
    let mut fx = D134Fixture::setup("riskfarm", "owner", true, true).await;

    // Known host added and synced BEFORE theft with CERT_GRANT_NO_EXPIRY_UNIX (must NOT trigger
    // UnknownCertGrant false positives!).
    let (known_host_pk, _) = fx
        .add_device_on_registry(
            "ops",
            "known-srv",
            true,
            Some([0x22; 16]),
            Some(CERT_GRANT_NO_EXPIRY_UNIX),
        )
        .await;
    // Known client added and synced BEFORE theft (is_host=false, no grant) that the thief will
    // later promote via SetDeviceHost(true) + IssueCertGrant (M11 attack!).
    let (promoted_client_pk, _) = fx
        .add_device_on_registry("ops", "known-laptop", false, Some([0x22; 16]), None)
        .await;
    fx.publish_current_directory().await;
    fx.sync_local_owner_record_to_dag();

    // Now thief (holding stolen sk_owner) promotes the already-known synced client to a host with
    // a new CertGrant AND adds both an evil client and an evil host with CERT_GRANT_NO_EXPIRY_UNIX
    // remotely (without syncing local owner_dir!).
    let _promoted_grant = fx
        .promote_device_to_host_with_grant_on_registry(promoted_client_pk)
        .await;
    let (evil_client_pk, _) = fx
        .add_device_on_registry("evil", "evil-client", false, Some([0x33; 16]), None)
        .await;
    let (evil_host_pk, _) = fx
        .add_device_on_registry(
            "evil",
            "evil-host",
            true,
            Some([0x33; 16]),
            Some(CERT_GRANT_NO_EXPIRY_UNIX),
        )
        .await;
    fx.publish_current_directory().await;

    let store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    // 1. Pre-checkpoint: inspect risk flags across ALL surviving devices (clients AND hosts!).
    let plan1 = plan_recover_rotate_owner_with_options(
        &store,
        "riskfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();

    let find = |pk: Ed25519PublicKey| {
        plan1
            .kept_device_summaries
            .iter()
            .find(|d| d.device_pubkey == pk)
            .cloned()
            .unwrap()
    };

    // Known host with CERT_GRANT_NO_EXPIRY_UNIX produces ZERO UnknownCertGrant false positives!
    let known_sum = find(known_host_pk);
    assert!(known_sum.has_active_cert_grant);
    assert!(
        !known_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState)
    );
    assert!(
        !known_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "known host with CERT_GRANT_NO_EXPIRY_UNIX already in pre-sync baseline must NOT trigger UnknownCertGrant"
    );
    assert!(
        known_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::RecentCurrentEpoch)
    );
    assert!(!known_sum.default_revoke);

    // M11: Already-known synced device promoted by thief via SetDeviceHost(true) + IssueCertGrant
    // MUST trigger UnknownCertGrant with default_revoke = true even though UnknownToLocalState is false!
    let promoted_sum = find(promoted_client_pk);
    assert!(promoted_sum.is_host);
    assert!(promoted_sum.has_active_cert_grant);
    assert!(
        !promoted_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState),
        "promoted device was already in pre-sync local state"
    );
    assert!(
        promoted_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "thief-issued CertGrant on already-known device MUST trigger UnknownCertGrant"
    );
    assert!(
        promoted_sum.default_revoke,
        "UnknownCertGrant MUST set default_revoke = true (M11)"
    );

    let ec_sum = find(evil_client_pk);
    assert!(!ec_sum.is_host);
    assert!(!ec_sum.has_active_cert_grant);
    assert!(
        ec_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState)
    );
    assert!(
        ec_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::RecentCurrentEpoch)
    );
    assert!(ec_sum.default_revoke);

    let eh_sum = find(evil_host_pk);
    assert!(eh_sum.is_host);
    assert!(eh_sum.has_active_cert_grant);
    assert!(
        eh_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState)
    );
    assert!(
        eh_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::RecentCurrentEpoch)
    );
    assert!(
        eh_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant)
    );
    assert!(eh_sum.default_revoke);

    // 2. Thief runs EmitCheckpoint to compact away AddDevice / SetDeviceHost entries!
    //    (a) BEFORE victim syncs: enrolled recovery MUST NOT be blocked by thief's EmitCheckpoint
    //        compaction jump, UnknownCertGrant MUST survive compaction for BOTH promoted_client_pk
    //        and evil_host_pk, AND known_host_pk STILL produces zero UnknownCertGrant false positives!
    fx.emit_checkpoint_on_registry().await;

    let plan2 = plan_recover_rotate_owner_with_options(
        &store,
        "riskfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .expect("enrolled recovery planning MUST succeed even after thief compacts local pinned head_seq");

    let known_comp = plan2
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == known_host_pk)
        .unwrap();
    assert!(known_comp.has_active_cert_grant);
    assert!(
        !known_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "known host grant_id preserved across CheckpointBlob must still produce ZERO UnknownCertGrant false positives"
    );

    let promoted_comp = plan2
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == promoted_client_pk)
        .unwrap();
    assert!(promoted_comp.has_active_cert_grant);
    assert!(
        promoted_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "M11: UnknownCertGrant on thief-promoted known device MUST survive EmitCheckpoint compaction"
    );
    assert!(promoted_comp.default_revoke);

    let ec_comp = plan2
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == evil_client_pk)
        .unwrap();
    assert!(ec_comp.admitted_at_seq.is_none());
    assert!(
        ec_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState)
    );
    assert!(
        ec_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::CompactedAdmissionUnknown),
        "client admitted before EmitCheckpoint must trigger CompactedAdmissionUnknown"
    );
    assert!(ec_comp.default_revoke);

    let eh_comp = plan2
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == evil_host_pk)
        .unwrap();
    assert!(eh_comp.admitted_at_seq.is_none());
    assert!(
        eh_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownToLocalState)
    );
    assert!(
        eh_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::CompactedAdmissionUnknown)
    );
    assert!(
        eh_comp
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "UnknownCertGrant MUST survive EmitCheckpoint compaction"
    );
    assert!(eh_comp.default_revoke);

    //    (b) Also verify that even if local pre-sync directory already contained evil devices
    //        (e.g. victim synced directory before compaction), CompactedAdmissionUnknown +
    //        UnknownCertGrant STILL fire and default_revoke remains true!
    let mut store_mut = ClientStore::open(fx.owner_dir.clone()).unwrap();
    store_mut
        .mutate_pen_atomic(&fx.group_id, |r| {
            r.directory = Some(fx.dag.directory.clone());
            Ok(())
        })
        .unwrap();
    let plan3 = plan_recover_rotate_owner_with_options(
        &store_mut,
        "riskfarm",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    let eh_synced = plan3
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == evil_host_pk)
        .unwrap();
    assert!(
        eh_synced
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::CompactedAdmissionUnknown)
    );
    assert!(
        eh_synced
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant)
    );
    assert!(eh_synced.default_revoke);

    //    (c) And executing RotateOwner after thief's EmitCheckpoint compaction succeeds cleanly
    //        (unblocked recovery invariant) and re-issues CERT_GRANT_NO_EXPIRY_UNIX!
    let hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner = open_owner_vault(&fx.owner_dir).unwrap();
    let rec_out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store_mut,
        &hot,
        &owner,
        &phrase,
        plan2
            .with_policy(RecoveryRevocationPolicy::Surgical {
                revoked_devices: BTreeSet::from([evil_client_pk, evil_host_pk, promoted_client_pk]),
            })
            .unwrap(),
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([known_host_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .expect("RotateOwner after thief EmitCheckpoint compaction MUST succeed");
    assert_eq!(rec_out.new_owner_epoch, 2);
    assert_eq!(rec_out.reissued_grants.len(), 1);
    assert_eq!(rec_out.reissued_grants[0].host_pubkey, known_host_pk);
    assert_eq!(
        rec_out.reissued_grants[0].expires_at_unix,
        CERT_GRANT_NO_EXPIRY_UNIX
    );

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_blank_machine_surgical_and_owner_handle_inheritance_never_hijacks_member() {
    let mut fx = D134Fixture::setup("blankpen", "boss", true, true).await;
    let lost_owner_dev = fx.dag.initial_device_pk;
    let mid_boss = [0x11u8; MEMBER_ID_LEN];
    let mid_srv = [0x22u8; MEMBER_ID_LEN];
    let mid_alice = [0x33u8; MEMBER_ID_LEN];
    let mid_former = [0x44u8; MEMBER_ID_LEN];

    let (h1_pk, h1_old_grant) = fx
        .add_device_on_registry("srv", "home-srv", true, Some(mid_srv), Some(40 * 86_400))
        .await;
    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-laptop", false, Some(mid_alice), None)
        .await;
    fx.dag
        .directory
        .retired_handles
        .insert("former".to_owned(), mid_former);
    fx.dag.directory.shares.insert(
        "web--blankpen".to_owned(),
        ShareDefinition {
            share_slug: "web".to_owned(),
            display_name: "Web".to_owned(),
            host_pubkey: h1_pk,
            grant_id: h1_old_grant,
        },
    );
    fx.publish_current_directory().await;

    // Brand-new blank machine with empty state directory!
    let blank_dir = fx.root.child("blank-machine");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let mut blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let blank_hot = open_hot_keychain(&blank_dir).unwrap();
    let blank_owner = open_owner_vault(&blank_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    // 1. Mismatched expected_pen_slug MUST fail closed!
    let slug_err = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([lost_owner_dev]),
        },
        Some("wrongslug"),
        true,
        false,
    )
    .await
    .expect_err("expected_pen_slug mismatch must fail closed");
    assert!(slug_err.to_string().contains("wrongslug"));

    // 2. Valid blank-machine plan verifies BlankMachineNoBaseline + owner handle inheritance!
    let plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([lost_owner_dev]),
        },
        Some("blankpen"),
        true,
        false,
    )
    .await
    .expect("blank-machine surgical plan must succeed");
    assert!(plan.is_blank_machine);
    assert!(!plan.degraded_pubkey_only);
    assert_eq!(plan.pen_slug, "blankpen");
    assert_eq!(plan.owner_inheritable_handle.as_deref(), Some("boss"));
    assert_eq!(plan.owner_inheritable_member_id, Some(mid_boss));
    for dev in &plan.kept_device_summaries {
        assert!(
            dev.risk_flags
                .contains(&RecoveryDeviceRiskFlag::BlankMachineNoBaseline)
        );
        assert!(dev.default_revoke);
    }

    // 3. Attempting to inherit another member's handle ("alice") MUST FAIL CLOSED!
    let hijack_err = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        plan.clone(),
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([h1_pk]),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: Some("alice".to_owned()),
                device_name: "new-mac".to_owned(),
                client_only: false,
                pen_slug_override: None,
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect_err("blank machine MUST NOT inherit another member's handle");
    assert!(hijack_err.to_string().contains("another active member"));

    // 4. Execute surgical blank-machine recovery inheriting owner's own handle automatically!
    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([h1_pk]),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: None, // auto-inherits "boss" + mid_boss
                device_name: "new-mac".to_owned(),
                client_only: false,
                pen_slug_override: None,
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect("blank-machine surgical recovery must succeed");

    let new_dev_pk = out
        .blank_machine_enrolled_device
        .expect("blank machine must enroll local device");
    assert_eq!(out.new_owner_epoch, 2);
    assert_eq!(out.blank_machine_add_device_seq, Some(out.entry_seq + 1));
    assert_eq!(out.reissued_grants.len(), 2); // h1_pk AND new_dev_pk
    assert_eq!(out.preserved_share_names, vec!["web--blankpen".to_owned()]);

    // Verify RotateOwner inline directory did NOT retire "boss"!
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    let gmk2 = load_verified_pen_gmk(&blank_hot, &reg_st).unwrap();
    let owner_sk_2 = load_owner_secret_key(&blank_owner, fx.group_id).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let dir_cbor = reg_client
        .get_directory(&fx.group_id, &owner_sk_2)
        .await
        .unwrap()
        .unwrap();
    let final_dir = SignedDirectorySnapshot::from_canonical_cbor(&dir_cbor)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &reg_st.pk_owner(), 2, 2, &gmk2)
        .unwrap();
    assert_eq!(final_dir.members[&new_dev_pk].handle, "boss");
    assert_eq!(final_dir.members[&new_dev_pk].member_id, Some(mid_boss));
    assert!(!final_dir.retired_handles.contains_key("boss"));
    assert_eq!(final_dir.retired_handles.get("former"), Some(&mid_former));
    assert!(final_dir.members.contains_key(&h1_pk));
    assert!(final_dir.members.contains_key(&alice_pk));
    assert!(final_dir.shares.contains_key("web--blankpen"));

    // Blank machine is Active and passes full sync_pen_once cleanly!
    sync_pen_once(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        "blankpen",
        None,
        false,
        true,
    )
    .await
    .expect("post-recovery sync on blank machine must succeed");

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_blank_machine_stolen_phase_b_zero_survivor_restores_retired_handles_and_client_only()
{
    let mut fx = D134Fixture::setup("stolenpen", "boss", true, true).await;
    let mid_boss = [0x11u8; MEMBER_ID_LEN];
    let mid_alice = [0x22u8; MEMBER_ID_LEN];
    let mid_former = [0x44u8; MEMBER_ID_LEN];

    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-box", true, Some(mid_alice), Some(40 * 86_400))
        .await;
    fx.dag
        .directory
        .retired_handles
        .insert("former".to_owned(), mid_former);
    fx.publish_current_directory().await;

    let blank_dir = fx.root.child("blank-stolen");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let mut blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let blank_hot = open_hot_keychain(&blank_dir).unwrap();
    let blank_owner = open_owner_vault(&blank_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("stolenpen"),
        true,
        false,
    )
    .await
    .unwrap();
    // Stolen on blank machine revokes 100% of pre-existing active devices!
    assert!(plan.kept_devices.is_empty());
    assert_eq!(plan.revoked_devices.len(), 2);

    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::new(),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: None,
                device_name: "clean-laptop".to_owned(),
                client_only: true, // client-only opt-out!
                pen_slug_override: None,
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect("blank-machine --stolen Phase-B recovery must succeed");

    let new_dev_pk = out.blank_machine_enrolled_device.unwrap();
    assert!(
        out.reissued_grants.is_empty(),
        "client_only blank machine must NOT receive a CertGrant"
    );
    let reg_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert!(!reg_st.is_host_active(&new_dev_pk));
    assert!(reg_st.revoked_pubkeys().contains(&alice_pk));
    assert!(reg_st.revoked_pubkeys().contains(&fx.dag.initial_device_pk));

    let gmk2 = load_verified_pen_gmk(&blank_hot, &reg_st).unwrap();
    let owner_sk_2 = load_owner_secret_key(&blank_owner, fx.group_id).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let dir_cbor = reg_client
        .get_directory(&fx.group_id, &owner_sk_2)
        .await
        .unwrap()
        .unwrap();
    let final_dir = SignedDirectorySnapshot::from_canonical_cbor(&dir_cbor)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &reg_st.pk_owner(), 2, 2, &gmk2)
        .unwrap();
    final_dir.validate_display_fields().unwrap();
    assert_eq!(final_dir.members[&new_dev_pk].handle, "boss");
    assert_eq!(final_dir.members[&new_dev_pk].member_id, Some(mid_boss));
    assert_eq!(final_dir.retired_handles.get("former"), Some(&mid_former));
    assert_eq!(final_dir.retired_handles.get("alice"), Some(&mid_alice));
    assert!(!final_dir.retired_handles.contains_key("boss"));

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_compacted_pen_backfilled_lookup_wrap_tampered_stale_wrap_and_stale_head_fail_closed()
{
    let mut fx = D134Fixture::setup("compfarm", "owner", true, true).await;
    let (bob_pk, _) = fx
        .add_device_on_registry("bob", "bob-box", false, Some([0x22; 16]), None)
        .await;
    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-box", false, Some([0x33; 16]), None)
        .await;
    fx.publish_current_directory().await;

    // Revoke bob -> advances gmk_epoch to 2! Then EmitCheckpoint -> compacts away RevokeDevice
    // so NO uncompacted Layer-0 entry holds a recovery_wrap for gmk_epoch = 2!
    let pre_revoke_seq = fx.dag.state.head_seq();
    let epoch1_wrap_cbor = fx
        .dag
        .genesis_entry()
        .body
        .op
        .recovery_wrap_info()
        .unwrap()
        .2
        .to_canonical_cbor()
        .unwrap();
    fx.revoke_device_on_registry(bob_pk).await;
    fx.dag.directory.members.remove(&bob_pk);
    fx.publish_current_directory().await;
    fx.emit_checkpoint_on_registry().await;
    assert_eq!(fx.dag.state.gmk_epoch(), 2);

    let blank_dir = fx.root.child("blank-comp");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    // 1. Backfilled recovery_wrap_cbor_hex from /v2/recovery/lookup unwraps GMK verified against
    //    key_commit() and decrypts full /directory!
    let plan_ok = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        Some("compfarm"),
        true,
        false,
    )
    .await
    .expect("compacted pen with valid backfilled recovery_wrap must decrypt directory");
    assert!(!plan_ok.degraded_pubkey_only);
    let alice_sum = plan_ok
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == alice_pk)
        .unwrap();
    assert_eq!(alice_sum.handle.as_deref(), Some("alice"));

    // 2. Tampered lookup wrap (wrong GMK wrapped for (1, 2)) MUST FAIL CLOSED (never degrade)!
    let bogus_gmk = Gmk::generate().unwrap();
    let bogus_wrap = wrap_gmk(
        &bogus_gmk,
        fx.dag.state.ek_recovery(),
        &fx.group_id,
        1,
        2,
        &fx.dag.state.pk_recovery(),
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    fx.registry
        .set_override_recovery_wrap_on_lookup(Some((1, 2, bogus_wrap)));
    let tampered_err = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        true,
        false,
    )
    .await
    .expect_err("tampered lookup recovery_wrap MUST fail closed");
    assert!(
        tampered_err.to_string().contains("unwrap_gmk")
            || tampered_err.to_string().contains("key_commit"),
        "unexpected error: {tampered_err}"
    );

    // 3. Stale lookup wrap (mismatched gmk_epoch = 1 while head is gmk_epoch = 2) MUST FAIL CLOSED!
    fx.registry
        .set_override_recovery_wrap_on_lookup(Some((1, 1, epoch1_wrap_cbor)));
    let stale_wrap_err = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        true,
        false,
    )
    .await
    .expect_err("stale lookup recovery_wrap MUST fail closed");
    assert!(stale_wrap_err.to_string().contains("stale or mismatched"));

    // 4. Stale log served on GET /entries (`stale_head_limit_on_entries`) MUST fail closed!
    fx.registry.set_override_recovery_wrap_on_lookup(None);
    fx.registry
        .set_stale_head_limit_on_entries(Some(pre_revoke_seq));
    let stale_entries_err = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        true,
        false,
    )
    .await
    .expect_err("stale entries prefix with mismatched lookup wrap MUST fail closed");
    assert!(stale_entries_err
        .to_string()
        .contains("stale or mismatched"));

    // Also test same-gmk_epoch stale head (extra AddDevice after checkpoint) -> RotateOwner POST fails closed!
    fx.registry.set_stale_head_limit_on_entries(None);
    let post_cp_seq = fx.dag.state.head_seq();
    let _ = fx
        .add_device_on_registry("carol", "carol-box", false, Some([0x55; 16]), None)
        .await;
    fx.registry
        .set_stale_head_limit_on_entries(Some(post_cp_seq));
    let stale_plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("compfarm"),
        true,
        false,
    )
    .await
    .expect("same-epoch stale log parses before RotateOwner");
    let mut blank_store_mut = blank_store;
    let blank_hot = open_hot_keychain(&blank_dir).unwrap();
    let blank_owner = open_owner_vault(&blank_dir).unwrap();
    let append_err = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store_mut,
        &blank_hot,
        &blank_owner,
        &phrase,
        stale_plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::new(),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: None,
                device_name: "new-box".to_owned(),
                client_only: true,
                pen_slug_override: None,
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect_err("RotateOwner built against stale head MUST fail closed on registry");
    assert!(!append_err.to_string().is_empty());

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_duplicate_pk_recovery_uniform_404_replay_rejection_and_bad_sig_no_consume() {
    hogman_net::ensure_crypto_provider();
    let registry = MockRegistry::start().await;
    let client = RegistryClient::new(registry.public_url().clone(), true).unwrap();

    let shared_phrase = RecoveryPhrase::generate().unwrap();
    let shared_derived = shared_phrase.derive_secrets();

    // Helper to build a pen Genesis using a specific shared RecoveryPhrase (different sk_owner -> different GroupId!).
    let create_pen_with_phrase = |phrase: &RecoveryPhrase| {
        let derived = phrase.derive_secrets();
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let group_id = hogman_dag::GenesisOp::deterministic_group_id(&owner_pk, &derived.pk_recovery());
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_kem = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kem.public_key().unwrap();
        let dev_pop = hogman_dag::sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap();
        let rec_kem = HybridKemKeyPair::generate().unwrap();
        let ek_rec = rec_kem.public_key().unwrap();
        let enc_dk_rec = hogman_dag::encrypt_recovery_dk(
            derived.kek_recovery(),
            &group_id,
            1,
            &derived.pk_recovery(),
            &rec_kem,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = hogman_dag::compute_key_commit(&group_id, 1, 1, &gmk);
        let init_wrap = hogman_dag::wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_sk.public_key()).unwrap();
        let rec_wrap = hogman_dag::wrap_gmk(&gmk, &ek_rec, &group_id, 1, 1, &derived.pk_recovery()).unwrap();
        let dir = hogman_dag::DirectorySnapshot {
            pen_name: "Dup".to_owned(),
            pen_slug: "duppen".to_owned(),
            ..Default::default()
        };
        let enc_dir = hogman_dag::encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &dir).unwrap();
        let fresh = hogman_dag::sign_epoch_freshness_attestation(
            derived.sk_recovery(),
            group_id,
            1,
            1,
            0,
            [0u8; 32],
            unix_now_secs(),
        )
        .unwrap();
        let genesis = hogman_dag::UnsignedLogEntry {
            protocol_version: hogman_dag::PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: hogman_dag::EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: hogman_dag::SigAlg::Ed25519,
            wrap_alg: Some(hogman_dag::WrapAlg::X25519MlKem768),
            op: hogman_dag::LogOp::Genesis(Box::new(hogman_dag::GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: hogman_dag::SigAlg::Ed25519,
                pk_recovery: derived.pk_recovery(),
                recovery_key_alg: hogman_dag::SigAlg::Ed25519,
                ek_recovery: ek_rec,
                enc_dk_recovery: enc_dk_rec,
                initial_device_pubkey: dev_sk.public_key(),
                initial_device_key_alg: hogman_dag::SigAlg::Ed25519,
                initial_device_ek: dev_ek,
                initial_device_pop: dev_pop,
                initial_device_is_host: true,
                initial_device_wrap: init_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: hogman_dag::SigAlg::Ed25519,
                min_wrap_alg: hogman_dag::WrapAlg::X25519MlKem768,
                freshness_attestation: fresh,
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        (owner_sk, group_id, genesis)
    };

    // 1. Unknown phrase -> uniform 404 (Ok(None)).
    let ch0 = client.request_recovery_challenge().await.unwrap();
    assert!(
        client
            .lookup_recovery_pen(shared_derived.sk_recovery(), &ch0.challenge_hex)
            .await
            .unwrap()
            .is_none()
    );

    // 2. Register Pen #1 with shared_phrase -> unique match succeeds, AND challenge replay fails!
    let (sk1, gid1, gen1) = create_pen_with_phrase(&shared_phrase);
    client.create_pen(&sk1, &gen1, &[], None).await.unwrap();

    // Verify tampered Ed25519 signature does NOT consume the challenge!
    let ch1 = client.request_recovery_challenge().await.unwrap();
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = format!(
            "{}:{}",
            registry.public_url().host_str().unwrap(),
            registry.public_url().port_or_known_default().unwrap()
        );
        let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let body = serde_json::json!({"challenge_hex": ch1.challenge_hex}).to_string();
        let raw_req = format!(
            "POST /v2/recovery/lookup HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-hogman-pubkey: {}\r\nx-hogman-timestamp: {}\r\nx-hogman-nonce: 00112233445566778899aabbccddeeff\r\nx-hogman-signature: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
            shared_derived.pk_recovery().to_hex(),
            unix_now_secs(),
            "00".repeat(64)
        );
        sock.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp_buf = String::new();
        sock.read_to_string(&mut resp_buf).await.unwrap();
        assert!(
            resp_buf.starts_with("HTTP/1.1 401"),
            "invalid signature must return 401, got: {resp_buf}"
        );
    }

    // Real signed lookup with that SAME ch1 STILL succeeds!
    let found = client
        .lookup_recovery_pen(shared_derived.sk_recovery(), &ch1.challenge_hex)
        .await
        .unwrap()
        .expect("unconsumed challenge after bad sig must succeed");
    assert_eq!(found.group_id, gid1);

    // Replaying ch1 MUST be rejected with 401!
    let replay_err = client
        .lookup_recovery_pen(shared_derived.sk_recovery(), &ch1.challenge_hex)
        .await
        .expect_err("replayed recovery challenge must fail");
    assert_eq!(replay_err.http_status(), Some(401));

    // 3. Register Pen #2 sharing the EXACT same RecoveryPhrase -> lookup MUST return uniform 404 (NEVER pick one)!
    let (sk2, gid2, gen2) = create_pen_with_phrase(&shared_phrase);
    assert_ne!(gid1, gid2);
    client.create_pen(&sk2, &gen2, &[], None).await.unwrap();

    let ch2 = client.request_recovery_challenge().await.unwrap();
    assert!(
        client
            .lookup_recovery_pen(shared_derived.sk_recovery(), &ch2.challenge_hex)
            .await
            .unwrap()
            .is_none(),
        "duplicate pk_recovery across >1 pens MUST return uniform 404 (never pick one)"
    );

    registry.shutdown().await;
}

#[tokio::test]
async fn d134_degraded_pre_upgrade_compacted_pen_omitted_wrap_pubkey_only_mode() {
    let mut fx = D134Fixture::setup("degpen", "owner", true, true).await;
    let (bob_pk, _) = fx
        .add_device_on_registry("bob", "bob-box", false, Some([0x22; 16]), None)
        .await;
    let (alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-box", true, Some([0x33; 16]), Some(40 * 86_400))
        .await;
    fx.publish_current_directory().await;

    // Rotate GMK via RevokeDevice(bob) + compact via EmitCheckpoint -> Layer-0 wrap for gmk_epoch=2 is gone.
    fx.revoke_device_on_registry(bob_pk).await;
    fx.emit_checkpoint_on_registry().await;
    // Simulate pre-upgrade registry omitting recovery_wrap_* (`None`).
    fx.registry.set_omit_recovery_wrap_on_lookup(true);

    let blank_dir = fx.root.child("blank-degraded");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let mut blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let blank_hot = open_hot_keychain(&blank_dir).unwrap();
    let blank_owner = open_owner_vault(&blank_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        true,
        false,
    )
    .await
    .expect("pre-upgrade omitted wrap must degrade cleanly to pubkey-only mode");

    assert!(plan.degraded_pubkey_only);
    assert_eq!(plan.kept_device_summaries.len(), 2); // owner_dev_pk + alice_pk
    for dev in &plan.kept_device_summaries {
        assert!(
            dev.risk_flags
                .contains(&RecoveryDeviceRiskFlag::DegradedDirectoryUnavailable)
        );
        assert!(dev.default_revoke);
        assert!(dev.handle.is_none());
        assert!(dev.device_name.is_none());
        assert!(!dev.fingerprint.is_empty());
    }

    // Revoke alice via `with_policy` (zero extra lookup round-trips!) and execute cleanly!
    let plan2 = plan
        .with_policy(RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::from([alice_pk]),
        })
        .unwrap();
    let out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        plan2,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::new(),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: Some("owner".to_owned()),
                device_name: "rescue-mac".to_owned(),
                client_only: false,
                pen_slug_override: Some("degpen".to_owned()),
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect("degraded pubkey-only recovery must complete cleanly");
    assert!(out.degraded_pubkey_only);
    assert_eq!(out.pen_slug, "degpen");
    assert_eq!(out.new_owner_epoch, 2);

    fx.shutdown().await;
}

#[tokio::test]
async fn d134_crash_after_rotate_owner_resume_restores_retired_handles_both_cases() {
    // --- Crash Case B: Blank-machine --stolen Phase-B pen killed right after seq N ---
    let mut fx = D134Fixture::setup("crashpen", "boss", true, true).await;
    let mid_boss = [0x11u8; MEMBER_ID_LEN];
    let mid_alice = [0x22u8; MEMBER_ID_LEN];
    let mid_former = [0x44u8; MEMBER_ID_LEN];
    let (_alice_pk, _) = fx
        .add_device_on_registry("alice", "alice-box", true, Some(mid_alice), Some(40 * 86_400))
        .await;
    fx.dag
        .directory
        .retired_handles
        .insert("former".to_owned(), mid_former);
    fx.publish_current_directory().await;

    let blank_dir = fx.root.child("blank-crash");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let mut blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let blank_hot = open_hot_keychain(&blank_dir).unwrap();
    let blank_owner = open_owner_vault(&blank_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("crashpen"),
        true,
        false,
    )
    .await
    .unwrap();

    // Simulate process kill right after seq N (RotateOwner)!
    let (gid, target_epoch, rot_seq) = Box::pin(execute_recover_rotate_owner_phase1_only(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::new(),
            blank_machine_enroll: Some(BlankMachineEnrollConfig {
                handle: None,
                device_name: "resumed-mac".to_owned(),
                client_only: false,
                pen_slug_override: None,
                pen_apex_override: Some("pens.example".to_owned()),
            }),
            seal_password: None,
        },
    ))
    .await
    .expect("phase1-only RotateOwner must commit seq N");
    assert_eq!(gid, fx.group_id);
    assert_eq!(target_epoch, 2);

    // Registry is stuck at seq N with 0 active devices and NO /directory yet; staged file exists!
    let mid_st = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(mid_st.head_seq(), rot_seq);
    assert_eq!(mid_st.owner_epoch(), 2);
    assert!(mid_st.active_devices().is_empty());
    assert!(fx.registry.get_directory_snapshot(&fx.group_id).is_none());
    assert!(
        load_staged_recovery(&blank_dir, &fx.group_id)
            .unwrap()
            .is_some()
    );

    // Rerun recovery via `plan_blank_machine_recovery` -> detects staged resume and finishes cleanly!
    let resume_plan = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        None,
        true,
        false,
    )
    .await
    .expect("rerun plan after crash must succeed");
    assert!(resume_plan.has_staged_resume);

    let resumed_out = Box::pin(execute_recover_rotate_owner_with_options(
        &mut blank_store,
        &blank_hot,
        &blank_owner,
        &phrase,
        resume_plan,
        RecoveryExecuteOptions::default(),
    ))
    .await
    .expect("crash-resume must finish AddDevice + IssueCertGrant + PUT /directory");

    assert!(resumed_out.resumed_from_staged_recovery);
    assert_eq!(resumed_out.new_owner_epoch, 2, "must NOT double-rotate owner_epoch");
    assert_eq!(resumed_out.entry_seq, rot_seq);
    assert_eq!(resumed_out.blank_machine_add_device_seq, Some(rot_seq + 1));
    assert_eq!(resumed_out.reissued_grants.len(), 1);
    assert_eq!(resumed_out.directory_seq, 1);

    let final_st = fx.registry.authority_state(fx.group_id).unwrap();
    let new_dev_pk = resumed_out.blank_machine_enrolled_device.unwrap();
    assert!(final_st.is_host_active(&new_dev_pk));
    assert_eq!(final_st.head_seq(), rot_seq + 2); // AddDevice + IssueCertGrant

    let gmk2 = load_verified_pen_gmk(&blank_hot, &final_st).unwrap();
    let owner_sk_2 = load_owner_secret_key(&blank_owner, fx.group_id).unwrap();
    let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
    let dir_cbor = reg_client
        .get_directory(&fx.group_id, &owner_sk_2)
        .await
        .unwrap()
        .expect("PUT /directory must land on resume");
    let final_dir = SignedDirectorySnapshot::from_canonical_cbor(&dir_cbor)
        .unwrap()
        .verify_and_decrypt(&fx.group_id, &final_st.pk_owner(), 2, 2, &gmk2)
        .unwrap();
    final_dir.validate_display_fields().unwrap();
    assert_eq!(final_dir.members[&new_dev_pk].handle, "boss");
    assert_eq!(final_dir.members[&new_dev_pk].member_id, Some(mid_boss));
    assert_eq!(
        final_dir.retired_handles.get("former"),
        Some(&mid_former),
        "crash-resume MUST restore pre-rotation retired_handles intact"
    );
    assert_eq!(
        final_dir.retired_handles.get("alice"),
        Some(&mid_alice),
        "crash-resume MUST retire revoked non-owner members"
    );
    assert!(!final_dir.retired_handles.contains_key("boss"));
    assert!(
        load_staged_recovery(&blank_dir, &fx.group_id)
            .unwrap()
            .is_none(),
        "staged recovery state must be zero-wiped after resume completes"
    );

    fx.shutdown().await;

    // --- Crash Case A: Enrolled surgical recovery killed right after registry commits seq N
    //     BEFORE client promotes pending owner keys, then resumed via `resume_staged_recovery`! ---
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let mut fx2 = D134Fixture::setup("crashdrop", "owner", true, true).await;
    let mid_h1 = [0x66u8; MEMBER_ID_LEN];
    let mid_old = [0x77u8; MEMBER_ID_LEN];
    let (h1_pk, h1_old_grant) = fx2
        .add_device_on_registry("ops", "srv1", true, Some(mid_h1), Some(40 * 86_400))
        .await;
    fx2.dag
        .directory
        .retired_handles
        .insert("oldmember".to_owned(), mid_old);
    fx2.dag.directory.shares.insert(
        "app--crashdrop".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "App".to_owned(),
            host_pubkey: h1_pk,
            grant_id: h1_old_grant,
        },
    );
    fx2.publish_current_directory().await;
    fx2.sync_local_owner_record_to_dag();

    let upstream_addr: std::net::SocketAddr = format!(
        "{}:{}",
        fx2.reg_url.host_str().unwrap(),
        fx2.reg_url.port_or_known_default().unwrap()
    )
    .parse()
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client_sock, _)) = listener.accept().await {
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
                if first_line.starts_with("POST /v2/pens/") {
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

    let mut o_store = ClientStore::open(fx2.owner_dir.clone()).unwrap();
    let o_hot = open_hot_keychain(&fx2.owner_dir).unwrap();
    let o_owner = open_owner_vault(&fx2.owner_dir).unwrap();
    let phrase2 = fx2.dag.rec_bundle.phrase.clone();
    o_store
        .mutate_pen_atomic(&fx2.group_id, |r| {
            r.registry_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
            Ok(())
        })
        .unwrap();

    let plan2 = plan_recover_rotate_owner_with_options(
        &o_store,
        "crashdrop",
        &phrase2,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    let _drop_err = Box::pin(execute_recover_rotate_owner_with_options(
        &mut o_store,
        &o_hot,
        &o_owner,
        &phrase2,
        plan2,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([h1_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .expect_err("dropped HTTP response after commit must error");

    // Restore direct registry URL (also rewrite staged file's registry_url? No, proxy passes GET/PUT
    // through cleanly EXCEPT POST /entries! Let's kill proxy & patch staged URL or let direct call resume.)
    proxy_task.abort();
    o_store
        .mutate_pen_atomic(&fx2.group_id, |r| {
            r.registry_url = fx2.reg_url.clone();
            Ok(())
        })
        .unwrap();
    // Update registry_url inside staged file to direct reg_url so resume hits live registry directly.
    let mut staged_on_disk = load_staged_recovery(&fx2.owner_dir, &fx2.group_id)
        .unwrap()
        .expect("staged file must exist after dropped POST");
    staged_on_disk.registry_url = fx2.reg_url.clone();
    let staged_path = fx2
        .owner_dir
        .join("pending")
        .join(format!("{}-recover.json", fx2.group_id.to_hex()));
    std::fs::write(&staged_path, serde_json::to_vec_pretty(&staged_on_disk).unwrap()).unwrap();

    // Resume directly via `resume_staged_recovery`!
    let resumed2 = Box::pin(resume_staged_recovery(
        &mut o_store,
        &o_hot,
        &o_owner,
        &phrase2,
        fx2.group_id,
        None,
        true,
    ))
    .await
    .expect("resume_staged_recovery after pre-promotion crash must succeed");

    assert!(resumed2.resumed_from_staged_recovery);
    assert_eq!(resumed2.new_owner_epoch, 2);
    assert_eq!(resumed2.reissued_grants.len(), 1);
    assert_eq!(resumed2.reissued_grants[0].host_pubkey, h1_pk);
    assert_eq!(
        resumed2.preserved_share_names,
        vec!["app--crashdrop".to_owned()]
    );
    let final_st2 = fx2.registry.authority_state(fx2.group_id).unwrap();
    assert_eq!(
        load_owner_secret_key(&o_owner, fx2.group_id)
            .unwrap()
            .public_key(),
        final_st2.pk_owner(),
        "resume must promote pending owner key to active slot"
    );
    let dir2 = o_store
        .get_pen(&fx2.group_id)
        .unwrap()
        .directory
        .clone()
        .unwrap();
    assert_eq!(dir2.retired_handles.get("oldmember"), Some(&mid_old));
    assert_eq!(
        dir2.shares["app--crashdrop"].grant_id,
        Some(resumed2.reissued_grants[0].grant_id)
    );
    assert!(
        load_staged_recovery(&fx2.owner_dir, &fx2.group_id)
            .unwrap()
            .is_none()
    );

    fx2.shutdown().await;
}

/// Regression test killing mutation M7 (`recovery.rs:1887`): blank-machine planning MUST fail
/// closed whenever `GET /v2/pens/{group_id}/entries` top-level metadata (`head_seq`,
/// `owner_epoch`, or `frozen`) disagrees with the cryptographically verified authority log head.
#[tokio::test]
async fn d134_blank_machine_entries_metadata_mismatch_fails_closed() {
    use crate::mock_registry::EntriesMetaOverride;

    let fx = D134Fixture::setup("metahead", "owner", true, true).await;
    let blank_dir = fx.root.child("blank-meta");
    std::fs::create_dir_all(&blank_dir).unwrap();
    let blank_store = ClientStore::open(blank_dir.clone()).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();
    let real_head_seq = fx.dag.state.head_seq();
    let real_owner_epoch = fx.dag.state.owner_epoch();

    // 1. Mismatched `head_seq` MUST fail closed.
    fx.registry
        .set_entries_meta_override(Some(EntriesMetaOverride {
            head_seq: Some(real_head_seq + 1),
            ..Default::default()
        }));
    let err_head_seq = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("metahead"),
        true,
        false,
    )
    .await
    .expect_err("mismatched /entries head_seq must fail closed");
    assert!(
        err_head_seq
            .to_string()
            .contains("disagrees with cryptographically verified authority log head"),
        "unexpected head_seq mismatch error: {err_head_seq}"
    );

    // 2. Mismatched `owner_epoch` MUST fail closed.
    fx.registry
        .set_entries_meta_override(Some(EntriesMetaOverride {
            owner_epoch: Some(real_owner_epoch + 1),
            ..Default::default()
        }));
    let err_epoch = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("metahead"),
        true,
        false,
    )
    .await
    .expect_err("mismatched /entries owner_epoch must fail closed");
    assert!(
        err_epoch
            .to_string()
            .contains("disagrees with cryptographically verified authority log head"),
        "unexpected owner_epoch mismatch error: {err_epoch}"
    );

    // 3. Mismatched `frozen` flag MUST fail closed.
    fx.registry
        .set_entries_meta_override(Some(EntriesMetaOverride {
            frozen: Some(true),
            ..Default::default()
        }));
    let err_frozen = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("metahead"),
        true,
        false,
    )
    .await
    .expect_err("mismatched /entries frozen flag must fail closed");
    assert!(
        err_frozen
            .to_string()
            .contains("disagrees with cryptographically verified authority log head"),
        "unexpected frozen mismatch error: {err_frozen}"
    );

    // 4. Clearing the metadata fault restores clean blank-machine planning.
    fx.registry.set_entries_meta_override(None);
    let plan_ok = plan_blank_machine_recovery(
        &blank_store,
        fx.reg_url.clone(),
        &phrase,
        RecoveryRevocationPolicy::Stolen,
        Some("metahead"),
        true,
        false,
    )
    .await
    .expect("matching /entries metadata must plan cleanly");
    assert_eq!(plan_ok.group_id, fx.group_id);

    fx.shutdown().await;
}

/// Regression test killing mutation M12 (`recovery.rs:2186`): passing a surviving client-only
/// device (`is_host == false`) inside `confirmed_surviving_hosts` MUST bail fail-closed BEFORE
/// signing or appending any `RotateOwner` or `IssueCertGrant` entry.
#[tokio::test]
async fn d134_confirmed_surviving_hosts_rejects_client_only_survivor_with_zero_mutations() {
    let mut fx = D134Fixture::setup("clientonlychk", "owner", true, true).await;
    let (client_pk, _) = fx
        .add_device_on_registry("alice", "alice-phone", false, Some([0x22; 16]), None)
        .await;
    fx.publish_current_directory().await;

    let mut store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let hot = open_hot_keychain(&fx.owner_dir).unwrap();
    let owner = open_owner_vault(&fx.owner_dir).unwrap();
    let phrase = fx.dag.rec_bundle.phrase.clone();

    let pre_state = fx.registry.authority_state(fx.group_id).unwrap();
    let pre_head_seq = pre_state.head_seq();
    let pre_owner_epoch = pre_state.owner_epoch();
    let pre_grants = pre_state.active_grants().clone();
    assert!(!pre_state.is_host_active(&client_pk));

    let plan = plan_recover_rotate_owner_with_options(
        &store,
        "clientonlychk",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .unwrap();
    assert!(plan.kept_devices.contains(&client_pk));

    let err = Box::pin(execute_recover_rotate_owner_with_options(
        &mut store,
        &hot,
        &owner,
        &phrase,
        plan,
        RecoveryExecuteOptions {
            confirmed_surviving_hosts: BTreeSet::from([client_pk]),
            blank_machine_enroll: None,
            seal_password: None,
        },
    ))
    .await
    .expect_err("passing a client-only survivor in confirmed_surviving_hosts must fail closed");
    assert!(
        err.to_string().contains("not an active host"),
        "expected non-host error, got: {err}"
    );

    // Registry MUST remain completely untouched (zero RotateOwner, zero IssueCertGrant)!
    let post_state = fx.registry.authority_state(fx.group_id).unwrap();
    assert_eq!(post_state.head_seq(), pre_head_seq);
    assert_eq!(post_state.owner_epoch(), pre_owner_epoch);
    assert_eq!(post_state.active_grants(), &pre_grants);
    assert!(
        load_staged_recovery(&fx.owner_dir, &fx.group_id)
            .unwrap()
            .is_none(),
        "pre-flight rejection must not leave staged recovery state"
    );

    fx.shutdown().await;
}

/// Negative security regression test (`@swinherd` #297): a malicious registry serves a forged,
/// self-consistent Genesis log reusing the victim's public `pk_recovery` and `ek_recovery` under
/// an attacker-controlled `pk_owner`. Blank-machine recovery MUST fail closed at
/// `decrypt_recovery_dk` (with ZERO degraded fallback, ZERO entries signed or submitted, and
/// ZERO local state written) both when the attacker copies the victim's `enc_dk_recovery` (AAD
/// binds `group_id`) and when the attacker seals a bogus `enc_dk_recovery` under an attacker KEK.
#[tokio::test]
async fn d134_blank_machine_forged_fake_pen_reusing_victim_pk_recovery_fails_closed() {
    use hogman_dag::{
        DirectorySnapshot, EntryHash, GenesisOp, LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, encrypt_recovery_dk, sign_device_pop,
        sign_genesis_freshness_attestation,
    };

    // Victim's real pen (attacker knows only the victim's public Genesis fields).
    let victim_fx = D134Fixture::setup("victimpen", "victim", true, true).await;
    let victim_phrase = victim_fx.dag.rec_bundle.phrase.clone();
    let victim_pk_recovery = victim_fx.dag.rec_bundle.pk_recovery;
    let victim_ek_recovery = victim_fx.dag.rec_bundle.ek_recovery.clone();
    let victim_enc_dk_recovery = victim_fx.dag.rec_bundle.enc_dk_recovery.clone();

    // Helper building a 100% Layer-0 self-consistent forged Genesis reusing victim's public
    // `pk_recovery` + `ek_recovery` under an attacker's own `pk_owner`, using either a copied
    // victim `enc_dk_recovery` (wrong group_id AAD) or an attacker-sealed `enc_dk_recovery`
    // (wrong KEK).
    let build_forged_genesis = |use_copied_victim_enc_dk: bool| {
        let attacker_owner_sk = Ed25519SecretKey::generate().unwrap();
        let attacker_owner_pk = attacker_owner_sk.public_key();
        let forged_group_id =
            GenesisOp::deterministic_group_id(&attacker_owner_pk, &victim_pk_recovery);
        assert_ne!(forged_group_id, victim_fx.group_id);

        let attacker_dev_sk = Ed25519SecretKey::generate().unwrap();
        let attacker_dev_pk = attacker_dev_sk.public_key();
        let attacker_dev_kem =
            HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        let attacker_dev_ek = attacker_dev_kem.public_key().unwrap();
        let attacker_dev_pop =
            sign_device_pop(&attacker_dev_sk, &forged_group_id, &attacker_dev_ek).unwrap();

        let forged_gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&forged_group_id, 1, 1, &forged_gmk);
        let initial_device_wrap = wrap_gmk(
            &forged_gmk,
            &attacker_dev_ek,
            &forged_group_id,
            1,
            1,
            &attacker_dev_pk,
        )
        .unwrap();
        let recovery_wrap = wrap_gmk(
            &forged_gmk,
            &victim_ek_recovery,
            &forged_group_id,
            1,
            1,
            &victim_pk_recovery,
        )
        .unwrap();

        let enc_dk_recovery = if use_copied_victim_enc_dk {
            victim_enc_dk_recovery.clone()
        } else {
            let attacker_dummy_kem =
                HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
            let wrong_kek = [0xAAu8; 32];
            encrypt_recovery_dk(
                &wrong_kek,
                &forged_group_id,
                1,
                &victim_pk_recovery,
                &attacker_dummy_kem,
            )
            .unwrap()
        };

        let mut dir = DirectorySnapshot {
            pen_name: "Fake Victim Pen".to_owned(),
            pen_slug: "victimpen".to_owned(),
            ..DirectorySnapshot::default()
        };
        dir.members.insert(
            attacker_dev_pk,
            MemberProfile {
                handle: "victim".to_owned(),
                device_name: "mac-mini".to_owned(),
                member_id: Some([0x99u8; MEMBER_ID_LEN]),
            },
        );
        let enc_dir = encrypt_directory(
            &forged_gmk,
            &forged_group_id,
            1,
            1,
            1,
            &attacker_owner_pk,
            &dir,
        )
        .unwrap();

        // Worst-case defense-in-depth fixture: even if a forged Genesis passes Layer-0 signature
        // verification (reusing victim's pk_recovery + ek_recovery under attacker's pk_owner),
        // `decrypt_recovery_dk` MUST reject it without the victim's `kek_recovery` + `group_id` AAD!
        let freshness_attestation = sign_genesis_freshness_attestation(
            &victim_fx.dag.rec_bundle.sk_recovery,
            forged_group_id,
            unix_now_secs() - 60,
        )
        .unwrap();

        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: forged_group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: attacker_owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: attacker_owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: victim_pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: victim_ek_recovery.clone(),
                enc_dk_recovery,
                initial_device_pubkey: attacker_dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: attacker_dev_ek,
                initial_device_pop: attacker_dev_pop,
                initial_device_is_host: true,
                initial_device_wrap,
                recovery_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation,
                owner_ek_hash: None,
            })),
        }
        .sign(&attacker_owner_sk)
        .unwrap();
        (forged_group_id, attacker_owner_sk, entry)
    };

    for (label, use_copied_victim_enc_dk) in [
        ("copied victim enc_dk_recovery (group_id AAD mismatch)", true),
        ("attacker-sealed enc_dk_recovery (wrong KEK)", false),
    ] {
        let evil_reg = MockRegistry::start().await;
        let evil_url = evil_reg.public_url().clone();
        let (forged_group_id, attacker_owner_sk, forged_genesis) =
            build_forged_genesis(use_copied_victim_enc_dk);
        let evil_client = RegistryClient::new(evil_url.clone(), true).unwrap();
        evil_client
            .create_pen(&attacker_owner_sk, &forged_genesis, &[], None)
            .await
            .expect("forged self-consistent Genesis accepted by malicious registry");

        let blank_dir = victim_fx
            .root
            .child(if use_copied_victim_enc_dk {
                "blank-fake-copied"
            } else {
                "blank-fake-kek"
            });
        std::fs::create_dir_all(&blank_dir).unwrap();
        let blank_store = ClientStore::open(blank_dir.clone()).unwrap();

        // 1. Normal lookup (with recovery_wrap): MUST fail closed at decrypt_recovery_dk.
        let err_normal = plan_blank_machine_recovery(
            &blank_store,
            evil_url.clone(),
            &victim_phrase,
            RecoveryRevocationPolicy::Stolen,
            Some("victimpen"),
            true,
            false,
        )
        .await
        .expect_err("forged fake pen must fail closed on blank-machine planning");
        assert!(
            err_normal.to_string().contains("decrypt recovery KEM key")
                || err_normal.to_string().contains("recovery"),
            "{label}: unexpected normal error: {err_normal}"
        );

        // 2. Degraded-bait lookup (`omit_recovery_wrap_on_lookup = true`): MUST still fail closed
        //    at decrypt_recovery_dk and NEVER fall back to degraded pubkey-only recovery!
        evil_reg.set_omit_recovery_wrap_on_lookup(true);
        let err_degraded_bait = plan_blank_machine_recovery(
            &blank_store,
            evil_url.clone(),
            &victim_phrase,
            RecoveryRevocationPolicy::Stolen,
            Some("victimpen"),
            true,
            false,
        )
        .await
        .expect_err("forged fake pen with omitted lookup wrap must NOT degrade-fallback");
        assert!(
            err_degraded_bait
                .to_string()
                .contains("decrypt recovery KEM key")
                || err_degraded_bait.to_string().contains("recovery"),
            "{label}: unexpected degraded-bait error: {err_degraded_bait}"
        );

        // Zero entries signed/submitted on malicious registry, zero local state/staged files!
        let st_after = evil_reg.authority_state(forged_group_id).unwrap();
        assert_eq!(st_after.head_seq(), 1, "{label}: nothing may be appended");
        assert_eq!(st_after.owner_epoch(), 1, "{label}: owner_epoch unchanged");
        assert!(blank_store.list_pens().is_empty());
        assert!(
            load_staged_recovery(&blank_dir, &forged_group_id)
                .unwrap()
                .is_none()
        );

        evil_reg.shutdown().await;
    }

    victim_fx.shutdown().await;
}

/// Regression test for Signal 4 fail-closed behavior (`#396`/`#398`): when an enrolled machine's
/// local pre-sync authority log file is missing or deleted, Signal 4 (`UnknownCertGrant`) MUST
/// fail closed and fire for any active host holding a `CertGrant` instead of silently skipping.
#[tokio::test]
async fn d135_missing_local_pre_sync_log_fails_closed_with_unknown_cert_grant() {
    let mut fx = D134Fixture::setup("missinglog", "owner", true, true).await;

    let (known_host_pk, _) = fx
        .add_device_on_registry(
            "ops",
            "known-srv",
            true,
            Some([0x22; 16]),
            Some(CERT_GRANT_NO_EXPIRY_UNIX),
        )
        .await;
    let (known_client_pk, _) = fx
        .add_device_on_registry("ops", "known-laptop", false, Some([0x22; 16]), None)
        .await;
    fx.publish_current_directory().await;
    fx.sync_local_owner_record_to_dag();

    let store = ClientStore::open(fx.owner_dir.clone()).unwrap();
    let log_path = store.authority_log_path(&fx.group_id);
    assert!(
        log_path.exists(),
        "precondition: synced enrolled machine must have a local authority log file"
    );
    std::fs::remove_file(&log_path).expect("delete local pre-sync authority log");
    assert!(!log_path.exists());

    let phrase = fx.dag.rec_bundle.phrase.clone();
    let plan = plan_recover_rotate_owner_with_options(
        &store,
        "missinglog",
        &phrase,
        RecoveryRevocationPolicy::Surgical {
            revoked_devices: BTreeSet::new(),
        },
        None,
        false,
        true,
        false,
    )
    .await
    .expect("enrolled recovery planning must succeed when fetching from registry");

    let host_sum = plan
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == known_host_pk)
        .expect("active host must be present in recovery plan");
    assert!(host_sum.has_active_cert_grant);
    assert!(
        host_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "Signal 4 must fail closed with UnknownCertGrant when local pre-sync authority log is missing"
    );
    assert!(
        host_sum.default_revoke,
        "non-local host flagged with UnknownCertGrant must default to revoke"
    );

    let client_sum = plan
        .kept_device_summaries
        .iter()
        .find(|d| d.device_pubkey == known_client_pk)
        .expect("active client must be present in recovery plan");
    assert!(!client_sum.has_active_cert_grant);
    assert!(
        !client_sum
            .risk_flags
            .contains(&RecoveryDeviceRiskFlag::UnknownCertGrant),
        "client with no active CertGrant must not receive UnknownCertGrant"
    );

    fx.shutdown().await;
}
