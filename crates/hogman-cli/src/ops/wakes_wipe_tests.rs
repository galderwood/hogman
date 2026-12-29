//! Exhaustive regression tests covering every `wakes.json` wipe & purge hook across
//! `ops/sync/apply.rs`, `ops/sync/fetch.rs`, `ops/pen_lifecycle.rs`, `ops/recovery.rs`,
//! `state/storage.rs`, and `ops/pen_wipe.rs`, plus `Frozen` preservation guarantees.
//! (Hooks 6 & 7 in `daemon/revocation.rs` are covered alongside `evaluate_local_state_transition`
//! in `daemon::tests`.)

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use url::Url;

use hogman_dag::pobox::{
    POBOX_ID_LEN, SignedWakeConfig, WAKE_CONFIG_VERSION, WAKE_DEFAULT_MAX_PER_DAY,
    WAKE_DEFAULT_MIN_INTERVAL_SECS, WakeAction, WakeUpsertConfig,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DeletePenOp, DirectorySnapshot, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GroupId, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp,
    SetDeviceHostOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
    derive_pen_transport_key, encrypt_directory, sign_device_pop,
    sign_genesis_freshness_attestation, wrap_gmk,
};

use crate::ops::{
    FetchedActivePenSync, FetchedPenSync, PreparedPenSync, RecoveryRevocationPolicy,
    apply_pen_sync_result_split, execute_pen_delete, execute_recover_rotate_owner,
    load_or_init_master_seed, plan_recover_rotate_owner, store_device_hybrid_kem,
    store_owner_secret_key, store_pen_gmk, wipe_pen_local_state,
};
use crate::registry_client::{EntriesMeta, RegistryClientError};
use crate::state::{
    ClientStore, InMemoryKeychain, LocalManualWakeInput, PenClientRecord, PenLifecycleStatus,
    WakeBindingState, WakeHookSecrets, WakeSlotRejection, WakeSlotReservation,
    ingest_signed_wake_config_atomic, load_pen_wakes_readonly, pen_wakes_file_path,
    reserve_wake_slot_atomic, set_local_manual_wake_atomic, trust_wake_binding_atomic,
};

static WIPE_TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = WIPE_TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hogman-wakes-wipe-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct PenFixture {
    _tmp: TempDirGuard,
    store: ClientStore,
    kc: InMemoryKeychain,
    group_id: GroupId,
    sk_owner: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    local_sk: Ed25519SecretKey,
    local_kp: HybridKemKeyPair,
    bot_a_sk: Ed25519SecretKey,
    bot_b_sk: Ed25519SecretKey,
    dir: DirectorySnapshot,
    state: AuthorityState,
    rec: PenClientRecord,
}

impl PenFixture {
    fn new(tag: &str, now: i64) -> Self {
        let tmp = TempDirGuard::new(tag);
        let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
        let kc = InMemoryKeychain::new();
        let master_seed = load_or_init_master_seed(&kc).unwrap();

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();

        let local_sk = derive_pen_transport_key(&master_seed, &group_id);
        let local_kp = HybridKemKeyPair::generate().unwrap();
        let local_ek = local_kp.public_key().unwrap();

        let bot_a_sk = Ed25519SecretKey::generate().unwrap();
        let bot_a_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();

        let bot_b_sk = Ed25519SecretKey::generate().unwrap();
        let bot_b_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();

        let gmk1 = Gmk::from_bytes([0x42; 32]);
        let mut dir = DirectorySnapshot {
            pen_name: "Wipe Test Pen".to_owned(),
            pen_slug: "wipe-test-pen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            local_sk.public_key(),
            MemberProfile {
                handle: "owner".to_owned(),
                device_name: "local-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bot_a_sk.public_key(),
            MemberProfile {
                handle: "bota".to_owned(),
                device_name: "bot-a".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bot_b_sk.public_key(),
            MemberProfile {
                handle: "botb".to_owned(),
                device_name: "bot-b".to_owned(),
                member_id: None,
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: local_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: local_ek.clone(),
                initial_device_pop: sign_device_pop(&local_sk, &group_id, &local_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &local_ek,
                    &group_id,
                    1,
                    1,
                    &local_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis).unwrap();
        for (bot_sk, bot_ek) in [(&bot_a_sk, &bot_a_ek), (&bot_b_sk, &bot_b_ek)] {
            let add = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: bot_sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: bot_ek.clone(),
                    device_pop: sign_device_pop(bot_sk, &group_id, bot_ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, bot_ek, &group_id, 1, 1, &bot_sk.public_key())
                        .unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(add, None).unwrap();
        }

        let mut rec = PenClientRecord::new_active(
            group_id,
            state.genesis_hash(),
            "wipe-test-pen".to_owned(),
            "hogman.example".to_owned(),
            local_sk.public_key(),
            sk_owner.public_key(),
            rec_bundle.pk_recovery,
            state.owner_epoch(),
            state.recovery_epoch(),
            state.gmk_epoch(),
            state.head_seq(),
            state.head_hash(),
            Url::parse("http://127.0.0.1:9").unwrap(),
            vec![Url::parse("https://relay.example").unwrap()],
            Some(dir.clone()),
        );
        rec.record_verified_authority_head(&state);

        store_owner_secret_key(&kc, group_id, &sk_owner).unwrap();
        store_device_hybrid_kem(&kc, group_id, &local_kp).unwrap();
        store_pen_gmk(&kc, group_id, &gmk1).unwrap();
        store.upsert_pen(rec.clone()).unwrap();
        store.save_pen_authority_log(&state).unwrap();

        Self {
            _tmp: tmp,
            store,
            kc,
            group_id,
            sk_owner,
            rec_bundle,
            local_sk,
            local_kp,
            bot_a_sk,
            bot_b_sk,
            dir,
            state,
            rec,
        }
    }

    fn seed_wakes(&self, now: i64) -> PathBuf {
        for (idx, (bot_sk, host)) in [
            (&self.bot_a_sk, "hooks.bot-a.example"),
            (&self.bot_b_sk, "hooks.bot-b.example"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut cfg = SignedWakeConfig {
                version: WAKE_CONFIG_VERSION,
                group_id: self.group_id,
                bot_device_pubkey: bot_sk.public_key(),
                waker_device_pubkey: self.local_sk.public_key(),
                config_seq: (idx as u64) + 3,
                action: WakeAction::Upsert(WakeUpsertConfig {
                    target_url: format!("https://{host}/v1/secret-hook-{idx}"),
                    authorization: Some(format!("Bearer wake-test-canary-token-0{}", idx + 1)),
                    accept: None,
                    static_body: br#"{"wake":true}"#.to_vec(),
                    min_interval_secs: WAKE_DEFAULT_MIN_INTERVAL_SECS,
                    max_per_day: WAKE_DEFAULT_MAX_PER_DAY,
                    expires_at_unix: Some(now + 86_400),
                }),
                sig: Ed25519Signature([0u8; 64]),
            };
            cfg.sign(bot_sk).unwrap();
            ingest_signed_wake_config_atomic(
                self.store.root_dir(),
                &self.group_id,
                *bot_sk.public_key().as_bytes(),
                [(idx as u8) + 1; POBOX_ID_LEN],
                now,
                now,
                &cfg,
            )
            .unwrap();
            trust_wake_binding_atomic(
                self.store.root_dir(),
                &self.group_id,
                &bot_sk.public_key(),
                host,
                None,
                None,
                now,
            )
            .unwrap();
        }
        let path = pen_wakes_file_path(self.store.root_dir(), &self.group_id);
        assert!(path.exists(), "wakes.json must exist after seeding");
        path
    }

    fn prepared(&self) -> PreparedPenSync {
        PreparedPenSync {
            rec: self.store.get_pen(&self.group_id).unwrap().clone(),
            target_registry: Url::parse("http://127.0.0.1:9").unwrap(),
            proxy_url: None,
            allow_insecure_http: true,
            sk_transport: self.local_sk.clone(),
            kem_kp: Some(self.local_kp.clone()),
            has_local_gmk: true,
            local_authority_state: Some(self.state.clone()),
        }
    }

    fn append_revoke(&mut self, target: Ed25519PublicKey) -> Gmk {
        let gmk2 = Gmk::from_bytes([0x99; 32]);
        let next_epoch = self.state.gmk_epoch() + 1;
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: next_epoch,
                key_commit: compute_key_commit(
                    &self.group_id,
                    self.state.owner_epoch(),
                    next_epoch,
                    &gmk2,
                ),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &self.rec_bundle.ek_recovery,
                    &self.group_id,
                    self.state.owner_epoch(),
                    next_epoch,
                    &self.rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &self.group_id,
                    self.state.owner_epoch(),
                    next_epoch,
                    self.state.head_seq() + 1,
                    &self.sk_owner.public_key(),
                    &self.dir,
                )
                .unwrap(),
                additional_device_pubkeys: BTreeSet::new(),
            })),
        }
        .sign(&self.sk_owner)
        .unwrap();
        self.state.apply_entry(entry, None).unwrap();
        gmk2
    }

    fn append_delete_pen(&mut self, now: i64) {
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::DeletePen(DeletePenOp {
                requested_at_unix: now as u64,
            }),
        }
        .sign(&self.sk_owner)
        .unwrap();
        self.state.apply_entry(entry, None).unwrap();
    }

    fn append_freeze_equivocation(&mut self) {
        let conflicting_seq2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: 2,
            prev_hash: self.state.genesis_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: self.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: self.local_sk.public_key(),
                is_host: true,
            }),
        }
        .sign(&self.sk_owner)
        .unwrap();
        let _ = self
            .state
            .observe_conflicting_entry(&conflicting_seq2)
            .unwrap();
        assert!(self.state.is_frozen());
    }
}

#[test]
fn wipe_hooks_1_2_3_and_frozen_in_sync_apply() {
    let now = 1_760_000_000i64;

    // Hook 1: ops/sync/apply.rs FetchedPenSync::Revoked -> wipes wakes.json.
    {
        let mut fx = PenFixture::new("apply-revoked", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_revoke(fx.local_sk.public_key());
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::Revoked {
                state: Box::new(fx.state.clone()),
            },
            false,
            false,
        )
        .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 1: Revoked sync must wipe wakes.json"
        );
    }

    // Hook 2: ops/sync/apply.rs FetchedPenSync::PendingDelete -> wipes wakes.json.
    {
        let mut fx = PenFixture::new("apply-pd", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_delete_pen(now);
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::PendingDelete {
                state: Box::new(fx.state.clone()),
                delete_at_unix: Some(now + 72 * 3600),
            },
            false,
            false,
        )
        .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 2: PendingDelete sync must wipe wakes.json"
        );
    }

    // Frozen preservation: FetchedPenSync::Frozen preserves wakes.json while blocking slot reservation.
    {
        let mut fx = PenFixture::new("apply-frozen", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_freeze_equivocation();
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::Frozen {
                state: Box::new(fx.state.clone()),
            },
            false,
            false,
        )
        .unwrap();
        assert!(
            wakes_path.exists(),
            "Frozen sync must intentionally preserve wakes.json"
        );
        assert!(matches!(
            reserve_wake_slot_atomic(
                fx.store.root_dir(),
                &fx.group_id,
                &fx.bot_a_sk.public_key(),
                now,
                false
            )
            .unwrap(),
            WakeSlotReservation::Rejected(WakeSlotRejection::PenNotActive)
        ));
    }

    // Hook 3: ops/sync/apply.rs FetchedPenSync::Active -> purges revoked bot wakes while keeping active bot.
    {
        let mut fx = PenFixture::new("apply-active-purge", now);
        let _wakes_path = fx.seed_wakes(now);
        let gmk2 = fx.append_revoke(fx.bot_a_sk.public_key());
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::Active(Box::new(FetchedActivePenSync {
                state: fx.state.clone(),
                meta: EntriesMeta {
                    group_id: fx.group_id,
                    head_seq: fx.state.head_seq(),
                    head_hash: fx.state.head_hash(),
                    owner_epoch: fx.state.owner_epoch(),
                    recovery_epoch: fx.state.recovery_epoch(),
                    gmk_epoch: fx.state.gmk_epoch(),
                    frozen: false,
                    delete_at_unix: None,
                    plan_tier: "free".to_owned(),
                    pinned_relay_url: String::new(),
                    allowed_relay_urls: Vec::new(),
                },
                authority_log_changed: true,
                gmk: gmk2,
                wrapped_gmk_bytes: 0,
                resolved_dir: fx.rec.directory.clone(),
                new_dir_seq: 0,
                from_signed_directory: false,
                fetched_host_shares: Vec::new(),
                allowed_relays: vec![Url::parse("https://relay.example").unwrap()],
            })),
            false,
            false,
        )
        .unwrap();

        let wakes = load_pen_wakes_readonly(fx.store.root_dir(), &fx.group_id).unwrap();
        let rec_a = &wakes.bindings[&fx.bot_a_sk.public_key().to_hex()];
        assert_eq!(rec_a.state, WakeBindingState::Cleared);
        assert!(rec_a.secrets.is_none());
        assert_eq!(rec_a.last_seen_config_seq, 3);

        let rec_b = &wakes.bindings[&fx.bot_b_sk.public_key().to_hex()];
        assert_eq!(rec_b.state, WakeBindingState::Trusted);
        assert!(rec_b.secrets.is_some());
    }
}

#[test]
fn wipe_hooks_4_5_and_frozen_in_sync_fetch_403_local_proof() {
    let now = 1_760_000_000i64;
    let err_403 = || RegistryClientError::HttpStatus {
        status: 403,
        code: Some("forbidden".to_owned()),
        message: "forbidden".to_owned(),
    };

    // Hook 4: ops/sync/fetch.rs RevokeDevice(self) 403 local proof -> wipes wakes.json.
    {
        let mut fx = PenFixture::new("fetch-403-revoked", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_revoke(fx.local_sk.public_key());
        fx.store.save_pen_authority_log(&fx.state).unwrap();
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::RegistryAccessDenied(err_403()),
            false,
            false,
        )
        .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 4: 403 local RevokeDevice(self) proof must wipe wakes.json"
        );
    }

    // Hook 5: ops/sync/fetch.rs DeletePen 403 local proof -> wipes wakes.json.
    {
        let mut fx = PenFixture::new("fetch-403-pd", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_delete_pen(now);
        fx.store.save_pen_authority_log(&fx.state).unwrap();
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::RegistryAccessDenied(err_403()),
            false,
            false,
        )
        .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 5: 403 local DeletePen proof must wipe wakes.json"
        );
    }

    // Frozen 403 local proof preserves wakes.json.
    {
        let mut fx = PenFixture::new("fetch-403-frozen", now);
        let wakes_path = fx.seed_wakes(now);
        fx.append_freeze_equivocation();
        fx.store.save_pen_authority_log(&fx.state).unwrap();
        let prep = fx.prepared();
        apply_pen_sync_result_split(
            &mut fx.store,
            &fx.kc,
            &fx.kc,
            &prep,
            FetchedPenSync::RegistryAccessDenied(err_403()),
            false,
            false,
        )
        .unwrap();
        assert!(
            wakes_path.exists(),
            "403 local Frozen proof must preserve wakes.json"
        );
    }
}

#[tokio::test]
async fn wipe_hook_8_execute_pen_delete() {
    let now = 1_760_000_000i64;
    let mut fx = PenFixture::new("pen-delete", now);
    let wakes_path = fx.seed_wakes(now);

    execute_pen_delete(&mut fx.store, &fx.kc, "wipe-test-pen", true, true)
        .await
        .unwrap();
    assert!(
        !wakes_path.exists(),
        "Hook 8: execute_pen_delete must wipe wakes.json"
    );
}

#[tokio::test]
async fn wipe_hook_9_rotate_owner_quarantined_wipes_and_surviving_purges() {
    let now = 1_760_000_000i64;

    // 9a: Local device revoked during RotateOwner -> Quarantined -> wipes entire wakes.json.
    {
        let mut fx = PenFixture::new("rotate-quarantined", now);
        let wakes_path = fx.seed_wakes(now);
        let policy = RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: BTreeSet::from([fx.local_sk.public_key()]),
        };
        let plan = plan_recover_rotate_owner(
            &fx.store,
            "wipe-test-pen",
            &fx.rec_bundle.phrase,
            policy,
            None,
            true,
            true,
        )
        .await
        .unwrap();
        assert!(!plan.local_device_survives);
        execute_recover_rotate_owner(&mut fx.store, &fx.kc, &fx.rec_bundle.phrase, plan)
            .await
            .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 9a: RotateOwner resulting in Quarantined must wipe wakes.json"
        );
    }

    // 9b: Local device survives RotateOwner while bot_a is revoked -> purges bot_a, keeps bot_b.
    {
        let mut fx = PenFixture::new("rotate-surviving", now);
        let wakes_path = fx.seed_wakes(now);
        let policy = RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: BTreeSet::from([fx.bot_a_sk.public_key()]),
        };
        let plan = plan_recover_rotate_owner(
            &fx.store,
            "wipe-test-pen",
            &fx.rec_bundle.phrase,
            policy,
            None,
            true,
            true,
        )
        .await
        .unwrap();
        assert!(plan.local_device_survives);
        execute_recover_rotate_owner(&mut fx.store, &fx.kc, &fx.rec_bundle.phrase, plan)
            .await
            .unwrap();
        assert!(wakes_path.exists());
        let wakes = load_pen_wakes_readonly(fx.store.root_dir(), &fx.group_id).unwrap();
        assert_eq!(
            wakes.bindings[&fx.bot_a_sk.public_key().to_hex()].state,
            WakeBindingState::Cleared
        );
        assert!(wakes.bindings[&fx.bot_a_sk.public_key().to_hex()].secrets.is_none());
        assert_eq!(
            wakes.bindings[&fx.bot_b_sk.public_key().to_hex()].state,
            WakeBindingState::Trusted
        );
        assert!(wakes.bindings[&fx.bot_b_sk.public_key().to_hex()].secrets.is_some());
    }
}

#[test]
fn wipe_hooks_10_11_12_quarantine_sweep_and_pen_wipe_before_budget() {
    let now = 1_760_000_000i64;

    // Hook 10: state/storage.rs ClientStore::quarantine_pen -> wipes wakes.json.
    {
        let mut fx = PenFixture::new("store-quarantine", now);
        let wakes_path = fx.seed_wakes(now);
        fx.store
            .quarantine_pen(&fx.group_id, "revoked", Some(5))
            .unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 10: ClientStore::quarantine_pen must wipe wakes.json"
        );
    }

    // Hook 11: state/storage.rs sweep_non_active_pen_gmks -> wipes Quarantined & PendingDelete,
    //          preserves Frozen & Active!
    {
        let tmp = TempDirGuard::new("store-sweep");
        let mut store = ClientStore::open(tmp.path().to_path_buf()).unwrap();
        let kc = InMemoryKeychain::new();
        let bot_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let owner_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let rec_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();

        let cases = [
            (GroupId([0xA1; 32]), "active-pen", PenLifecycleStatus::Active),
            (
                GroupId([0xA2; 32]),
                "frozen-pen",
                PenLifecycleStatus::Frozen { equiv_seq: 2 },
            ),
            (
                GroupId([0xA3; 32]),
                "quarantined-pen",
                PenLifecycleStatus::Quarantined {
                    reason: "revoked".to_owned(),
                    revoked_at_seq: Some(3),
                    webview_cache_purged: true,
                },
            ),
            (
                GroupId([0xA4; 32]),
                "pending-delete-pen",
                PenLifecycleStatus::PendingDelete {
                    delete_seq: 4,
                    requested_at_unix: now as u64,
                    delete_at_unix: Some(now + 72 * 3600),
                },
            ),
        ];

        for (gid, slug, status) in &cases {
            let mut rec = PenClientRecord::new_active(
                *gid,
                EntryHash([0x11; 32]),
                (*slug).to_owned(),
                "hogman.example".to_owned(),
                dev_pk,
                owner_pk,
                rec_pk,
                1,
                1,
                1,
                1,
                EntryHash([0x11; 32]),
                Url::parse("http://127.0.0.1:9").unwrap(),
                vec![Url::parse("https://relay.example").unwrap()],
                None,
            );
            rec.status = status.clone();
            store.upsert_pen(rec).unwrap();
            store_pen_gmk(&kc, *gid, &Gmk::from_bytes([0x33; 32])).unwrap();
            set_local_manual_wake_atomic(
                store.root_dir(),
                gid,
                &bot_pk,
                LocalManualWakeInput {
                    secrets: WakeHookSecrets {
                        target_url: format!("https://hooks.{slug}.example/v1/hook"),
                        authorization: Some("Bearer wake-test-canary-token-01".to_owned()),
                        accept: None,
                        static_body: br#"{}"#.to_vec(),
                    },
                    min_interval_secs: 60,
                    max_per_day: 100,
                    expires_at_unix: None,
                },
                now,
            )
            .unwrap();
        }

        assert_eq!(store.sweep_non_active_pen_gmks(&kc).unwrap(), 3);
        assert!(pen_wakes_file_path(store.root_dir(), &cases[0].0).exists()); // Active preserved
        assert!(pen_wakes_file_path(store.root_dir(), &cases[1].0).exists()); // Frozen preserved
        assert!(!pen_wakes_file_path(store.root_dir(), &cases[2].0).exists()); // Quarantined wiped
        assert!(!pen_wakes_file_path(store.root_dir(), &cases[3].0).exists()); // PendingDelete wiped
    }

    // Hook 12: ops/pen_wipe.rs wipe_pen_local_state wipes wakes.json BEFORE the 4096-entry budget.
    {
        let mut fx = PenFixture::new("pen-wipe-budget", now);
        let wakes_path = fx.seed_wakes(now);

        // Crowd `pens/<gid>/a_crowd/` with 4200 files so the 4096-entry directory traversal
        // budget is exhausted BEFORE reaching `wakes.json`; explicit pre-budget wipe MUST still
        // delete `wakes.json`.
        let crowd_dir = fx
            .store
            .root_dir()
            .join("pens")
            .join(fx.group_id.to_hex())
            .join("a_crowd");
        fs::create_dir_all(&crowd_dir).unwrap();
        for i in 0..4_200usize {
            fs::write(crowd_dir.join(format!("f{i:04}")), b"x").unwrap();
        }

        let rec = fx.rec.clone();
        wipe_pen_local_state(&mut fx.store, &fx.kc, &rec, false, true).unwrap();
        assert!(
            !wakes_path.exists(),
            "Hook 12: wipe_pen_local_state MUST wipe wakes.json before the 4096-entry directory budget"
        );
    }
}
