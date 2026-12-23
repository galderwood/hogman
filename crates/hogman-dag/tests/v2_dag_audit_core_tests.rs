//! Regression tests for V2 DAG audit core fixes (`CORE-1`, `CORE-4`, `CORE-5`, `CORE-8`)
//! and canonical voucher/slug primitives (`CL-4`).

use std::collections::BTreeSet;

use hogman_dag::acme_proof::{sign_acme_owner_rotate, sign_epoch_freshness_attestation};
use hogman_dag::cbor::CanonicalCbor;
use hogman_dag::crypto::{
    AEAD_TAG_LEN, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EncryptedDirectory,
    EntryHash, Gmk, GroupId, HybridKemKeyPair, MAX_DIRECTORY_CIPHERTEXT_BYTES, SigAlg, WrapAlg,
    compute_key_commit, decrypt_directory_bytes, encrypt_directory, encrypt_directory_bytes,
    sign_device_pop, wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, EmitCheckpointOp, GenesisOp, LogOp, RelinkOp, RevokeDeviceOp, RotateOwnerOp,
    SetDeviceHostOp, SignedLogEntry, UnsignedLogEntry,
};
use hogman_dag::recovery::GeneratedRecoveryBundle;
use hogman_dag::state::{AuthorityState, MAX_IN_MEMORY_SNAPSHOTS};
use hogman_dag::{DagError, PROTOCOL_VERSION};

const TEST_NOW_UNIX: i64 = 1_750_000_000;
const DIR_CT_CAP: usize = MAX_DIRECTORY_CIPHERTEXT_BYTES;

struct TestDevice {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    kp: HybridKemKeyPair,
}

impl TestDevice {
    fn new() -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
        Self { sk, pk, kp }
    }
}

struct PenFixture {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    d1: TestDevice,
    gmk: Gmk,
    genesis: SignedLogEntry,
    state: AuthorityState,
}

impl PenFixture {
    fn new() -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let d1 = TestDevice::new();
        let d1_ek = d1.kp.public_key().unwrap();
        let d1_pop = sign_device_pop(&d1.sk, &group_id, &d1_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&group_id, 1, 1, &gmk);
        let d1_wrap = wrap_gmk(&gmk, &d1_ek, &group_id, 1, 1, &d1.pk).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &gmk,
            &group_id,
            1,
            1,
            1,
            &owner_pk,
            &DirectorySnapshot::default(),
        )
        .unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_pk,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: d1.pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: d1_ek,
                initial_device_pop: d1_pop,
                initial_device_is_host: false,
                initial_device_wrap: d1_wrap,
                recovery_wrap: rec_wrap,
                key_commit: kc,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    TEST_NOW_UNIX,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        Self {
            group_id,
            owner_sk,
            rec_bundle,
            d1,
            gmk,
            genesis,
            state,
        }
    }

    fn sign_next(
        &self,
        signer_sk: &Ed25519SecretKey,
        wrap_alg: Option<WrapAlg>,
        op: LogOp,
    ) -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: signer_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(signer_sk)
        .unwrap()
    }

    fn make_add_device(&self, dev: &TestDevice, is_host: bool) -> SignedLogEntry {
        let ek = dev.kp.public_key().unwrap();
        let pop = sign_device_pop(&dev.sk, &self.group_id, &ek).unwrap();
        let wrap = wrap_gmk(
            &self.gmk,
            &ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev.pk,
        )
        .unwrap();
        self.sign_next(
            &self.owner_sk,
            Some(WrapAlg::X25519MlKem768),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        )
    }

    fn make_revoke_device(&mut self, dev_pk: Ed25519PublicKey) -> SignedLogEntry {
        let next_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let kc = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &next_gmk,
        );
        let rec_wrap = wrap_gmk(
            &next_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        self.gmk = next_gmk;
        self.sign_next(
            &self.owner_sk,
            Some(WrapAlg::X25519MlKem768),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: dev_pk,
                gmk_epoch: next_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        )
    }

    fn make_checkpoint(&self) -> (SignedLogEntry, hogman_dag::CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let entry = self.sign_next(
            &self.owner_sk,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        );
        (entry, blob)
    }

    fn make_set_device_host(&self, dev_pk: Ed25519PublicKey, is_host: bool) -> SignedLogEntry {
        self.sign_next(
            &self.owner_sk,
            None,
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: dev_pk,
                is_host,
            }),
        )
    }

    fn make_rotate_owner_with_gmk(
        &self,
        new_owner_sk: &Ed25519SecretKey,
        rb_seq: u64,
        gmk_epoch: u64,
        revoked: BTreeSet<Ed25519PublicKey>,
    ) -> (SignedLogEntry, Gmk) {
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_owner_pk = new_owner_sk.public_key();
        let new_gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&self.group_id, new_owner_epoch, gmk_epoch, &new_gmk);
        let rec_wrap = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            gmk_epoch,
            rb_seq + 1,
            &self.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let prev_hash = self.state.entry_hash(rb_seq).unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: rb_seq + 1,
            prev_hash,
            owner_epoch: new_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: rb_seq,
                revoked_device_pubkeys: revoked,
                gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &self.rec_bundle.sk_recovery,
                    &self.group_id,
                    new_owner_epoch,
                    &new_owner_pk,
                ),
                freshness_attestation: sign_epoch_freshness_attestation(
                    &self.rec_bundle.sk_recovery,
                    self.group_id,
                    new_owner_epoch,
                    self.state.recovery_epoch(),
                    rb_seq,
                    *prev_hash.as_bytes(),
                    TEST_NOW_UNIX,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .unwrap();
        (entry, new_gmk)
    }
}

/// CORE-1: Replaying an active chain where `RotateOwner` rolled back a GMK-rotating op
/// (`[Genesis(gmk=1), AddDevice(d2), RotateOwner(ep=2, rb=2, seq=3, gmk=3)]`) MUST succeed,
/// while `op.gmk_epoch <= max_seen_gmk_epoch` MUST still fail closed with `RollbackRejected`.
#[test]
fn core1_rotate_owner_active_chain_replay_and_monotonicity() {
    let mut fx = PenFixture::new();
    let d2 = TestDevice::new();
    let e2 = fx.make_add_device(&d2, false);
    fx.state.apply_entry(e2.clone(), None).unwrap();

    // Thief revokes honest d2 at seq 3, bumping max_seen_gmk_epoch to 2.
    let e3_thief_revoke = fx.make_revoke_device(d2.pk);
    fx.state.apply_entry(e3_thief_revoke, None).unwrap();
    assert_eq!(fx.state.max_seen_gmk_epoch(), 2);

    // Owner recovery rolls back to seq 2 with gmk_epoch = 3 (> max_seen_gmk_epoch = 2).
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (e3_rotate, _gmk3) = fx.make_rotate_owner_with_gmk(&own2_sk, 2, 3, BTreeSet::new());
    fx.state.apply_entry(e3_rotate.clone(), None).unwrap();
    fx.state.check_invariants().unwrap();
    assert_eq!(fx.state.gmk_epoch(), 3);
    assert_eq!(fx.state.max_seen_gmk_epoch(), 3);

    // Active-chain replay on a fresh device (or post-30d-GC registry reload) sees only:
    // [Genesis(gmk=1), AddDevice(d2), RotateOwner(ep=2, rb=2, seq=3, gmk=3)].
    let mut replayed = AuthorityState::from_genesis(fx.genesis.clone()).unwrap();
    replayed.apply_entry(e2, None).unwrap();
    replayed
        .apply_entry(e3_rotate, None)
        .expect("CORE-1: active-chain replay of RotateOwner jumping over rolled-back gmk_epoch must succeed");
    replayed.check_invariants().unwrap();
    assert_eq!(replayed.head_seq(), 3);
    assert_eq!(replayed.owner_epoch(), 2);
    assert_eq!(replayed.gmk_epoch(), 3);
    assert_eq!(replayed.max_seen_gmk_epoch(), 3);

    // Non-monotonic gmk_epoch (<= max_seen_gmk_epoch) MUST still be rejected!
    let own3_sk = Ed25519SecretKey::generate().unwrap();
    for bad_gmk in [0u64, 1, 2, 3] {
        let (bad_ro, _) = fx.make_rotate_owner_with_gmk(&own3_sk, 3, bad_gmk, BTreeSet::new());
        let err = fx
            .state
            .apply_entry(bad_ro, None)
            .expect_err("non-monotonic gmk_epoch must fail");
        assert!(
            matches!(err, DagError::RollbackRejected(_)),
            "expected RollbackRejected for gmk_epoch={bad_gmk}, got {err:?}"
        );
    }
}

/// CORE-4: Cold-started Node B whose anchor checkpoint compacted a GMK rotation must use
/// `cp.blob.key_commit` (not seq-1 `Genesis` `KC_1`) when reconstructing evicted snapshots
/// containing subsequent `EmitCheckpoint` entries, staying 100% in consensus with full-history Node A.
#[test]
fn core4_cold_start_key_commit_reconstruction_node_a_vs_node_b() {
    let mut node_a = PenFixture::new();
    let d2 = TestDevice::new();
    let e2 = node_a.make_add_device(&d2, false);
    node_a.state.apply_entry(e2, None).unwrap();

    // seq 3: RevokeDevice(d2) -> rotates GMK to epoch 2 (KC_2 != KC_1).
    let e3 = node_a.make_revoke_device(d2.pk);
    node_a.state.apply_entry(e3, None).unwrap();
    assert_eq!(node_a.state.gmk_epoch(), 2);

    // seq 4: EmitCheckpoint (cp4) compacting the seq-3 GMK rotation.
    let (e4_cp, cp4_blob) = node_a.make_checkpoint();
    assert_eq!(e4_cp.body.seq, 4);
    assert_eq!(cp4_blob.gmk_epoch, 2);
    node_a
        .state
        .apply_entry(e4_cp.clone(), Some(cp4_blob.clone()))
        .unwrap();

    // Node B cold-starts from ([seq1 Genesis], cp4) with seq 2 & seq 3 compacted away.
    let genesis_hash = node_a.state.genesis_hash();
    let genesis_pk_owner = node_a.state.genesis_pk_owner();
    let mut node_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&node_a.genesis),
        Some(&e4_cp),
        Some(&cp4_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .expect("cold-start Node B from ([seq1], cp4)");

    // Apply 68 non-GMK ops (seqs 5..=72) to BOTH Node A and Node B, including an
    // EmitCheckpoint at seq 6 (hashed with KC_2) and a later EmitCheckpoint at seq 72
    // so seqs 5, 6, and 7 are all evicted from the 64-entry hot snapshot cache while
    // cp4 (Node B's anchor checkpoint) remains pinned!
    let mut is_host = true;
    for step in 0..68 {
        if step == 1 || step == 67 {
            // seq 6 and seq 72: EmitCheckpoint whose CheckpointBlob commits to KC_2.
            let (cp_entry, cp_blob) = node_a.make_checkpoint();
            node_a
                .state
                .apply_entry(cp_entry.clone(), Some(cp_blob.clone()))
                .unwrap();
            node_b.apply_entry(cp_entry, Some(cp_blob)).unwrap();
        } else {
            let toggle = node_a.make_set_device_host(node_a.d1.pk, is_host);
            is_host = !is_host;
            node_a.state.apply_entry(toggle.clone(), None).unwrap();
            node_b.apply_entry(toggle, None).unwrap();
        }
    }
    assert_eq!(node_a.state.head_seq(), 72);
    assert_eq!(node_b.head_seq(), 72);
    assert!(!node_a.state.has_snapshot(6));
    assert!(!node_b.has_snapshot(6));
    assert!(!node_a.state.has_snapshot(7));
    assert!(!node_b.has_snapshot(7));

    // RotateOwner(ep=2, rb=7, seq=8): BOTH Node A and Node B must reconstruct seq 7
    // (replaying EmitCheckpoint at seq 6 with KC_2) and accept identically!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (ro_entry, _) = node_a.make_rotate_owner_with_gmk(&own2_sk, 7, 3, BTreeSet::new());
    node_a
        .state
        .apply_entry(ro_entry.clone(), None)
        .expect("Node A must accept RotateOwner(rb=7)");
    node_b
        .apply_entry(ro_entry, None)
        .expect("CORE-4: cold-started Node B must also accept RotateOwner(rb=7) with KC_2");

    node_a.state.check_invariants().unwrap();
    node_b.check_invariants().unwrap();
    assert_eq!(node_a.state.head_seq(), node_b.head_seq());
    assert_eq!(node_a.state.head_hash(), node_b.head_hash());
    assert_eq!(node_a.state.key_commit(), node_b.key_commit());
    assert_eq!(node_a.state.prefix_chain_hash(), node_b.prefix_chain_hash());
}

/// CORE-5: `EncryptedDirectory` enforces a deterministic upper cap (`256 KiB` ciphertext)
/// on CBOR decode/encode, encrypt/decrypt, and Layer-0 ops (strictly rejecting `cap + 1`
/// and `1 MiB` blobs without truncation, while accepting exact `cap`).
#[test]
fn core5_encrypted_directory_enforces_max_ciphertext_cap() {
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId([0x42; 32]);
    let author_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // Exact cap plaintext -> ciphertext length == DIR_CT_CAP passes!
    let max_plain = vec![0x5Au8; DIR_CT_CAP - AEAD_TAG_LEN];
    let exact_enc =
        encrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &author_pk, &max_plain).unwrap();
    assert_eq!(exact_enc.ciphertext.len(), DIR_CT_CAP);
    let exact_cbor = exact_enc.to_canonical_cbor().unwrap();
    let decoded = EncryptedDirectory::from_canonical_cbor(&exact_cbor).unwrap();
    assert_eq!(decoded, exact_enc);
    let roundtrip =
        decrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &author_pk, &decoded).unwrap();
    assert_eq!(roundtrip, max_plain);

    // cap + 1 plaintext MUST be rejected before encryption (never truncated).
    let over_plain = vec![0x5Au8; DIR_CT_CAP - AEAD_TAG_LEN + 1];
    assert!(
        encrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &author_pk, &over_plain).is_err(),
        "CORE-5: plaintext producing cap + 1 ciphertext must fail closed"
    );

    // Raw CBOR carrying cap + 1 ciphertext MUST fail closed on EncryptedDirectory decode.
    let over_dir_val = ciborium::Value::Map(vec![
        (
            ciborium::Value::Integer(0.into()),
            ciborium::Value::Bytes(vec![0x11; 24]),
        ),
        (
            ciborium::Value::Integer(1.into()),
            ciborium::Value::Bytes(vec![0xAA; DIR_CT_CAP + 1]),
        ),
    ]);
    let over_dir_cbor = hogman_dag::cbor::encode_canonical_value_int_keys(&over_dir_val).unwrap();
    assert!(
        EncryptedDirectory::from_canonical_cbor(&over_dir_cbor).is_err(),
        "CORE-5: cap + 1 EncryptedDirectory CBOR must be rejected"
    );

    // Oversized in-memory EncryptedDirectory MUST fail closed on decrypt and Layer-0 Relink.
    let over_dir = EncryptedDirectory {
        nonce: [0x22; 24],
        ciphertext: vec![0xBB; DIR_CT_CAP + 1],
    };
    assert!(
        decrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &author_pk, &over_dir).is_err(),
        "CORE-5: cap + 1 EncryptedDirectory must be rejected on decrypt"
    );

    let mut fx = PenFixture::new();
    let d_new = TestDevice::new();
    let d_new_ek = d_new.kp.public_key().unwrap();
    let d_new_pop = sign_device_pop(&d_new.sk, &fx.group_id, &d_new_ek).unwrap();
    let next_gmk = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &next_gmk);
    let rec_wrap2 = wrap_gmk(
        &next_gmk,
        fx.state.ek_recovery(),
        &fx.group_id,
        1,
        2,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let smuggled_relink = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 2,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Relink(Box::new(RelinkOp {
            old_device_pubkey: fx.d1.pk,
            new_device_pubkey: d_new.pk,
            new_device_key_alg: SigAlg::Ed25519,
            new_device_ek: d_new_ek,
            new_device_pop: d_new_pop,
            is_host: false,
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: EncryptedDirectory {
                nonce: [0x33; 24],
                ciphertext: vec![0xCC; 1024 * 1024],
            },
        })),
    };
    let relink_rejected = match smuggled_relink.sign(&fx.owner_sk) {
        Err(_) => true,
        Ok(signed) => fx.state.apply_entry(signed, None).is_err(),
    };
    assert!(
        relink_rejected,
        "CORE-5: 1 MiB Relink directory blob must be rejected"
    );
}

/// CORE-8 (Case 1): 6-entry multi-epoch sequence where `cp5` evicts earlier-epoch `cp2`
/// (`2 < min_floor=3`), then `RotateOwner(ep=3, rb=4)` restores `cp2` as active checkpoint.
/// `state.check_invariants()` MUST pass (`cp2` re-pinned in `self.snapshots`).
#[test]
fn core8_multi_epoch_rotate_owner_repins_evicted_checkpoint() {
    let mut fx = PenFixture::new();

    // seq 2: cp2 (owner_epoch=1)
    let (e2_cp, cp2_blob) = fx.make_checkpoint();
    assert_eq!(e2_cp.body.seq, 2);
    fx.state.apply_entry(e2_cp, Some(cp2_blob)).unwrap();

    // seq 3: RotateOwner(ep=2, rb=2, seq=3) -> min_floor = 3, active_cp = cp2 (seq 2).
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (e3_ro, gmk2) = fx.make_rotate_owner_with_gmk(&own2_sk, 2, 2, BTreeSet::new());
    fx.state.apply_entry(e3_ro, None).unwrap();
    fx.owner_sk = own2_sk;
    fx.gmk = gmk2;
    fx.state.check_invariants().unwrap();

    // seq 4: AddDevice(d2) in owner_epoch=2 (still anchored on cp2).
    let d2 = TestDevice::new();
    let e4_add = fx.make_add_device(&d2, false);
    assert_eq!(e4_add.body.seq, 4);
    fx.state.apply_entry(e4_add, None).unwrap();

    // seq 5: cp5 (owner_epoch=2) -> active_cp switches to 5, evicting seq 2 (< min_floor=3)!
    let (e5_cp, cp5_blob) = fx.make_checkpoint();
    assert_eq!(e5_cp.body.seq, 5);
    fx.state.apply_entry(e5_cp, Some(cp5_blob)).unwrap();
    assert!(!fx.state.has_snapshot(2));
    fx.state.check_invariants().unwrap();

    // seq 5: RotateOwner(ep=3, rb=4, seq=5) rolls back cp5 and restores cp2!
    let own3_sk = Ed25519SecretKey::generate().unwrap();
    let (e5_ro, _gmk3) = fx.make_rotate_owner_with_gmk(&own3_sk, 4, 3, BTreeSet::new());
    fx.state.apply_entry(e5_ro, None).unwrap();

    assert_eq!(fx.state.last_checkpoint_seq(), Some(2));
    assert!(
        fx.state.has_snapshot(2),
        "CORE-8: restored active checkpoint cp2 must be re-pinned in snapshots"
    );
    fx.state
        .check_invariants()
        .expect("CORE-8: check_invariants must pass after multi-epoch RotateOwner restoring cp2");
}

/// CORE-8 (Case 2): 71-entry single-epoch eviction sequence where `cp71` evicts `cp2`
/// beyond `MAX_IN_MEMORY_SNAPSHOTS`, then `RotateOwner(ep=2, rb=3, seq=4)` restores `cp2`.
/// Re-pinning MUST succeed even though `owner_epoch`/`pk_owner`/`key_rotations`/`freshness`
/// advance to epoch 2, and `state.check_invariants()` MUST pass.
#[test]
fn core8_single_epoch_71_entry_eviction_rotate_owner_repins_checkpoint() {
    let mut fx = PenFixture::new();

    // seq 2: cp2 (owner_epoch=1)
    let (e2_cp, cp2_blob) = fx.make_checkpoint();
    assert_eq!(e2_cp.body.seq, 2);
    fx.state.apply_entry(e2_cp, Some(cp2_blob)).unwrap();

    // seqs 3..=70: 68 non-checkpoint ops (> MAX_IN_MEMORY_SNAPSHOTS = 64).
    let mut is_host = true;
    for _ in 0..(MAX_IN_MEMORY_SNAPSHOTS + 4) {
        let toggle = fx.make_set_device_host(fx.d1.pk, is_host);
        is_host = !is_host;
        fx.state.apply_entry(toggle, None).unwrap();
    }
    assert_eq!(fx.state.head_seq(), 70);

    // seq 71: cp71 -> switches active_cp from 2 to 71 and evicts seq 2 from snapshots!
    let (e71_cp, cp71_blob) = fx.make_checkpoint();
    assert_eq!(e71_cp.body.seq, 71);
    fx.state.apply_entry(e71_cp, Some(cp71_blob)).unwrap();
    assert!(!fx.state.has_snapshot(2));
    assert!(!fx.state.has_snapshot(3));
    fx.state.check_invariants().unwrap();

    // RotateOwner(ep=2, rb=3, seq=4): rolls back cp71 and restores cp2!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (e4_ro, _) = fx.make_rotate_owner_with_gmk(&own2_sk, 3, 2, BTreeSet::new());
    fx.state.apply_entry(e4_ro, None).unwrap();

    assert_eq!(fx.state.last_checkpoint_seq(), Some(2));
    assert!(
        fx.state.has_snapshot(2),
        "CORE-8: restored active checkpoint cp2 must be re-pinned in snapshots after 71-entry eviction"
    );
    fx.state
        .check_invariants()
        .expect("CORE-8: check_invariants must pass after single-epoch 71-entry eviction rollback");
}

/// CORE-4 (companion case): Cold-started Node B ALSO tracks a newer GMK rotation occurring
/// AFTER the anchor checkpoint `cp4` (e.g., `RevokeDevice` at seq 5 -> `KC_3`, `cp6` -> `KC_3`,
/// then 66+ non-GMK ops evicting seqs 5-7, then `RotateOwner(ep=2, rb=7, seq=8)`).
#[test]
fn core4_cold_start_key_commit_tracks_post_anchor_gmk_rotation() {
    let mut node_a = PenFixture::new();
    let d2 = TestDevice::new();
    let d3 = TestDevice::new();
    let e2 = node_a.make_add_device(&d2, false);
    node_a.state.apply_entry(e2, None).unwrap();
    let e3 = node_a.make_add_device(&d3, false);
    node_a.state.apply_entry(e3, None).unwrap();
    // seq 4: RevokeDevice(d2) -> KC_2, gmk_epoch=2.
    let e4 = node_a.make_revoke_device(d2.pk);
    node_a.state.apply_entry(e4, None).unwrap();
    // seq 5: cp5 compacting seq 4 (KC_2).
    let (e5_cp, cp5_blob) = node_a.make_checkpoint();
    node_a
        .state
        .apply_entry(e5_cp.clone(), Some(cp5_blob.clone()))
        .unwrap();

    let genesis_hash = node_a.state.genesis_hash();
    let genesis_pk_owner = node_a.state.genesis_pk_owner();
    let mut node_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&node_a.genesis),
        Some(&e5_cp),
        Some(&cp5_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();

    // seq 6: post-anchor RevokeDevice(d3) -> KC_3, gmk_epoch=3!
    let e6_rev = node_a.make_revoke_device(d3.pk);
    node_a.state.apply_entry(e6_rev.clone(), None).unwrap();
    node_b.apply_entry(e6_rev, None).unwrap();

    // seq 7: cp7 (hashed with KC_3), seq 8: toggle, ..., seq 73: cp73 (evicts seqs 6, 7, 8).
    let mut is_host = true;
    for step in 0..67 {
        if step == 0 || step == 66 {
            let (cp_entry, cp_blob) = node_a.make_checkpoint();
            node_a
                .state
                .apply_entry(cp_entry.clone(), Some(cp_blob.clone()))
                .unwrap();
            node_b.apply_entry(cp_entry, Some(cp_blob)).unwrap();
        } else {
            let toggle = node_a.make_set_device_host(node_a.d1.pk, is_host);
            is_host = !is_host;
            node_a.state.apply_entry(toggle.clone(), None).unwrap();
            node_b.apply_entry(toggle, None).unwrap();
        }
    }
    assert!(!node_b.has_snapshot(7));
    assert!(!node_b.has_snapshot(8));

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let (ro_entry, _) = node_a.make_rotate_owner_with_gmk(&own2_sk, 8, 4, BTreeSet::new());
    node_a.state.apply_entry(ro_entry.clone(), None).unwrap();
    node_b
        .apply_entry(ro_entry, None)
        .expect("cold-started Node B must use post-anchor KC_3 when newer than anchor cp5");
    node_a.state.check_invariants().unwrap();
    node_b.check_invariants().unwrap();
    assert_eq!(node_a.state.head_hash(), node_b.head_hash());
}

/// CL-4: Canonical reserved pen slugs, tier slug validation, and admission voucher primitives
/// exported at `hogman_dag` root.
#[test]
fn cl4_reserved_pen_slugs_and_tier_validation_and_voucher_root_exports() {
    use hogman_dag::{
        ADMISSION_VOUCHER_DOMAIN, ADMISSION_VOUCHER_VERSION, AdmissionVoucherVerifier,
        ED25519_SPKI_PREFIX, RESERVED_PEN_SLUGS, SignupAdmissionVoucher,
        canonical_admission_voucher_message, decode_ed25519_spki_pem_bundle,
        encode_ed25519_spki_pem, is_reserved_pen_slug, sign_admission_voucher,
        validate_v2_pen_slug_for_tier,
    };

    assert_eq!(RESERVED_PEN_SLUGS.len(), 17);
    assert_eq!(ADMISSION_VOUCHER_DOMAIN, "hogman-v2-signup-voucher/v1");
    assert_eq!(ADMISSION_VOUCHER_VERSION, "v1");
    assert_eq!(ED25519_SPKI_PREFIX.len(), 12);

    // Every canonical reserved slug + admin-* + ns[0-9]* is reserved.
    for slug in RESERVED_PEN_SLUGS {
        assert!(is_reserved_pen_slug(slug), "{slug} must be reserved");
        assert!(validate_v2_pen_slug_for_tier(slug, "paid").is_err());
        assert!(validate_v2_pen_slug_for_tier(slug, "work").is_err());
        assert!(validate_v2_pen_slug_for_tier(slug, "free").is_err());
    }
    for reserved in ["admin-ops", "admin-1", "ns", "ns0", "ns1", "ns99"] {
        assert!(is_reserved_pen_slug(reserved), "{reserved} must be reserved");
        assert!(validate_v2_pen_slug_for_tier(reserved, "paid").is_err());
    }
    // `nsfoo` is NOT reserved for pen slugs (only `ns[0-9]*`).
    assert!(!is_reserved_pen_slug("nsfoo"));
    assert!(validate_v2_pen_slug_for_tier("nsfoo", "paid").is_ok());

    // Free-tier slug rules: 8-char base32 random and legacy <base>-<4char> accepted;
    // bare vanity slugs and reserved-base suffixed slugs rejected.
    assert!(validate_v2_pen_slug_for_tier("abcdefgh", "free").is_ok());
    assert!(validate_v2_pen_slug_for_tier("k7m2p9q4", "free").is_ok());
    assert!(validate_v2_pen_slug_for_tier("myhouse-k7m2", "free").is_ok());
    assert!(validate_v2_pen_slug_for_tier("cabin-ab12", "free").is_ok());
    assert!(validate_v2_pen_slug_for_tier("cabin", "free").is_err());
    assert!(validate_v2_pen_slug_for_tier("www-ab12", "free").is_err());
    assert!(validate_v2_pen_slug_for_tier("home-k7m2", "free").is_err());
    assert!(validate_v2_pen_slug_for_tier("ns1-k7m2", "free").is_err());
    assert!(validate_v2_pen_slug_for_tier("hogman-k7m2", "free").is_err());

    // Paid, personal, work allow non-reserved vanity slugs; unknown tier & uppercase fail closed.
    for tier in ["paid", "personal", "work"] {
        assert!(validate_v2_pen_slug_for_tier("cabin", tier).is_ok());
        assert!(validate_v2_pen_slug_for_tier("myhouse-k7m2", tier).is_ok());
    }
    assert!(validate_v2_pen_slug_for_tier("cabin", "enterprise").is_err());
    assert!(validate_v2_pen_slug_for_tier("cabin", "").is_err());
    assert!(validate_v2_pen_slug_for_tier("CABIN", "paid").is_err());
    assert!(validate_v2_pen_slug_for_tier("ab", "paid").is_err());
    assert!(validate_v2_pen_slug_for_tier("bad--slug", "paid").is_err());

    // End-to-end root re-export smoke test for SPKI PEM + verifier + redacted Debug.
    let seed = [0x77u8; 32];
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pem = encode_ed25519_spki_pem(&sk.verifying_key());
    let keys = decode_ed25519_spki_pem_bundle(pem.as_bytes()).unwrap();
    assert_eq!(keys.len(), 1);
    let verifier = AdmissionVoucherVerifier::new(keys).unwrap();
    let gid = GroupId([0x88; 32]);
    let voucher = sign_admission_voucher(
        &sk,
        SignupAdmissionVoucher {
            version: ADMISSION_VOUCHER_VERSION.to_owned(),
            group_id: gid.to_hex(),
            pen_slug: "myfarm".to_owned(),
            tier: "paid".to_owned(),
            issued_at: TEST_NOW_UNIX - 10,
            expires_at: TEST_NOW_UNIX + 600,
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            signature_hex: String::new(),
        },
    )
    .unwrap();
    assert!(
        canonical_admission_voucher_message(&voucher)
            .starts_with(b"hogman-v2-signup-voucher/v1\nv1\n")
    );
    let dbg = format!("{voucher:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains(&voucher.nonce));
    assert!(!dbg.contains(&voucher.signature_hex));
    let verified = verifier
        .verify_for_binding(&voucher, &gid, "myfarm", "personal", TEST_NOW_UNIX)
        .unwrap();
    assert_eq!(verified.group_id, gid);
    assert_eq!(verified.pen_slug, "myfarm");
    assert_eq!(verified.tier, "paid");
}
