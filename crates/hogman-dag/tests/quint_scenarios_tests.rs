//! Exhaustive state-machine tests mirroring ALL 12 formal Quint scenarios in
//! `formal/hogman_v2.qnt` (7 positive protocol/adversarial scenarios + 5 negative
//! invariant/defense scenarios) with real Ed25519 + hybrid `X25519 + ML-KEM-768`
//! cryptography and canonical RFC 8949 CBOR verification.

use std::collections::BTreeSet;

use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_epoch_freshness_attestation, sign_genesis_freshness_attestation,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

fn test_now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60
}
use hogman_dag::cbor::CanonicalCbor;
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GrantId, GroupId,
    HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair, SigAlg, WrapAlg,
    compute_key_commit, compute_owner_ek_hash, encrypt_and_sign_host_shares, encrypt_directory,
    sign_device_pop, unwrap_gmk, wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, CancelDeleteOp, CommitOwnerEkOp, DeletePenOp, EmitCheckpointOp, GenesisOp,
    IssueCertGrantOp, LogOp, RaiseAlgFloorOp, RelinkOp, RevokeDeviceOp, RevokeGrantOp,
    RotateOwnerOp, RotateRecoveryKeyOp, SelfRevokeDeviceOp, SetDeviceHostOp, SignedLogEntry,
    UnsignedLogEntry, WrapBlobKey,
};
use hogman_dag::recovery::{GeneratedRecoveryBundle, RecoveryPhrase, recover_gmk_from_entries};
use hogman_dag::state::{
    AcmeGrantCheck, AuthorityState, EntryVerifier, EquivocationOutcome, StrictV2Verifier,
};
use hogman_dag::{DagError, PEN_DELETE_GRACE_SECS, PROTOCOL_VERSION, Result};

/// Test harness actor representing a device or host with real Ed25519 + hybrid KEM keys.
struct TestDevice {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    key_alg: SigAlg,
    kp: HybridKemKeyPair,
}

impl TestDevice {
    fn new(key_alg: SigAlg, wrap_alg: WrapAlg) -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(wrap_alg).unwrap();
        Self {
            sk,
            pk,
            key_alg,
            kp,
        }
    }
}

/// Test verifier supporting future algorithm floor tiers (1, 2, 3) while STILL
/// strictly enforcing Ed25519 `verify_strict` and co-signature rules. Used to test
/// `RaiseAlgFloor` upgrades through the exact production `AuthorityState` reducer.
struct TestAgilityVerifier;

impl EntryVerifier for TestAgilityVerifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash> {
        // Real Ed25519 strict verification on author and co_signer.
        let hash = entry.body.entry_hash()?;
        entry
            .body
            .author
            .verify_strict(hash.as_bytes(), &entry.signature)?;
        if matches!(entry.body.op, LogOp::RotateRecoveryKey(_)) {
            let co_pk = entry
                .body
                .co_signer
                .ok_or_else(|| DagError::Unauthorized("missing co_signer".to_owned()))?;
            let co_sig = entry
                .co_signature
                .as_ref()
                .ok_or_else(|| DagError::Unauthorized("missing co_signature".to_owned()))?;
            if co_pk == entry.body.author {
                return Err(DagError::Unauthorized(
                    "author and co_signer must differ".to_owned(),
                ));
            }
            co_pk.verify_strict(hash.as_bytes(), co_sig)?;
        } else if entry.body.co_signer.is_some() || entry.co_signature.is_some() {
            return Err(DagError::InvalidLog("unexpected co_signer".to_owned()));
        }
        Ok(hash)
    }

    fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> Result<()> {
        Ok(())
    }

    fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> Result<()> {
        Ok(())
    }
}

struct PenFixture {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    d1: TestDevice,
    gmk: Gmk,
    state: AuthorityState,
}

impl PenFixture {
    fn new_v2() -> Self {
        Self::new_with_algs(
            SigAlg::Ed25519,
            SigAlg::Ed25519,
            WrapAlg::X25519MlKem768,
            SigAlg::Ed25519,
            WrapAlg::X25519MlKem768,
            &StrictV2Verifier,
        )
    }

    fn new_with_algs<V: EntryVerifier>(
        owner_key_alg: SigAlg,
        rec_key_alg: SigAlg,
        rec_wrap_alg: WrapAlg,
        d1_key_alg: SigAlg,
        d1_wrap_alg: WrapAlg,
        verifier: &V,
    ) -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, rec_wrap_alg).unwrap();
        let d1 = TestDevice::new(d1_key_alg, d1_wrap_alg);
        let d1_ek = d1.kp.public_key().unwrap();
        let d1_pop = sign_device_pop(&d1.sk, &group_id, &d1_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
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
            wrap_alg: Some(rec_wrap_alg),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: rec_key_alg,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
                initial_device_pubkey: d1.pk,
                initial_device_key_alg: d1.key_alg,
                initial_device_ek: d1_ek,
                initial_device_pop: d1_pop,
                initial_device_is_host: false,
                initial_device_wrap: d1_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        // Exercise canonical CBOR round-trip on Genesis!
        let cbor = genesis.to_canonical_cbor().unwrap();
        let decoded = SignedLogEntry::from_canonical_cbor(&cbor).unwrap();
        let state = AuthorityState::from_genesis_with_verifier(decoded, verifier).unwrap();
        state.check_invariants().unwrap();

        Self {
            group_id,
            owner_sk,
            rec_bundle,
            d1,
            gmk,
            state,
        }
    }

    fn sign_next(
        &self,
        author_sk: &Ed25519SecretKey,
        sig_alg: SigAlg,
        wrap_alg: Option<WrapAlg>,
        op: LogOp,
    ) -> SignedLogEntry {
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: author_sk.public_key(),
            co_signer: None,
            sig_alg,
            wrap_alg,
            op,
        }
        .sign(author_sk)
        .unwrap();
        // Always round-trip through canonical CBOR to prove wire determinism.
        let bytes = entry.to_canonical_cbor().unwrap();
        SignedLogEntry::from_canonical_cbor(&bytes).unwrap()
    }

    fn make_add_device(
        &self,
        actor_sk: &Ed25519SecretKey,
        dev: &TestDevice,
        is_host: bool,
        sig_alg: SigAlg,
    ) -> SignedLogEntry {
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
            actor_sk,
            sig_alg,
            Some(ek.wrap_alg),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk,
                device_key_alg: dev.key_alg,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        )
    }

    fn make_revoke_device(
        &self,
        actor_sk: &Ed25519SecretKey,
        target: Ed25519PublicKey,
        sig_alg: SigAlg,
    ) -> (SignedLogEntry, Gmk) {
        let new_gmk = Gmk::generate().unwrap();
        let new_gmk_epoch = self.state.gmk_epoch() + 1;
        let kc = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            &new_gmk,
        );
        let rec_wrap = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            &self.state.pk_recovery(),
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            self.state.owner_epoch(),
            new_gmk_epoch,
            self.state.head_seq() + 1,
            &actor_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let entry = self.sign_next(
            actor_sk,
            sig_alg,
            Some(self.state.ek_recovery().wrap_alg),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: new_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        );
        (entry, new_gmk)
    }

    fn make_checkpoint(
        &self,
        actor_sk: &Ed25519SecretKey,
        sig_alg: SigAlg,
    ) -> (SignedLogEntry, hogman_dag::CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        // Round-trip CheckpointBlob through canonical CBOR.
        let blob_bytes = blob.to_canonical_cbor().unwrap();
        let blob = hogman_dag::CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap();
        let blob_hash = blob.blob_hash().unwrap();
        let entry = self.sign_next(
            actor_sk,
            sig_alg,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob_hash,
            }),
        );
        (entry, blob)
    }
}

/// Quint Scenario 1 (`testHappyPathAndRecoveryRotationTest`):
/// Happy path + pen-wide ACME grant + Owner-only `RotateRecoveryKey` rejected +
/// Co-signed `RotateRecoveryKey` accepted + Checkpoint preserves spine ops (`Genesis` & `RotateRecoveryKey`).
#[test]
fn quint_01_happy_path_and_recovery_rotation() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    let e3 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    // Owner issues a pen-wide CertGrant for host h1.
    let g1 = GrantId::generate().unwrap();
    let e5 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e5, None).unwrap();
    assert!(fx.state.active_grants().contains_key(&g1));

    // Live ns1/registry ACME verification succeeds.
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: g1,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("valid pen-wide ACME grant");

    // Prepare recovery key #2.
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let gmk_epoch2 = fx.state.gmk_epoch() + 1;
    let kc2 = compute_key_commit(&fx.group_id, 1, gmk_epoch2, &gmk2);
    let rec2_wrap = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        gmk_epoch2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        gmk_epoch2,
        fx.state.head_seq() + 1,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();

    let (rot_owner_sig, rot_old_rec_sig) = sign_acme_recovery_rotate(
        &fx.owner_sk,
        &fx.rec_bundle.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let rot_op = RotateRecoveryKeyOp {
        new_recovery_epoch: 2,
        pk_recovery_new: rec2.pk_recovery,
        pk_recovery_new_alg: SigAlg::Ed25519,
        ek_recovery_new: rec2.ek_recovery.clone(),
        enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
        gmk_epoch: gmk_epoch2,
        key_commit: kc2,
        recovery_wrap: rec2_wrap,
        directory: dir2,
        ns1_recovery_rotate_owner_sig: rot_owner_sig,
        ns1_recovery_rotate_old_sig: rot_old_rec_sig,
        freshness_attestation: sign_epoch_freshness_attestation(
            &rec2.sk_recovery,
            fx.group_id,
            1,
            2,
            fx.state.head_seq(),
            *fx.state.head_hash().as_bytes(),
            test_now_unix(),
        )
        .unwrap(),
    };

    // Owner-only (no co_signer) MUST be rejected!
    let owner_only = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_op.clone())),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert!(fx.state.apply_entry(owner_only, None).is_err());
    assert_eq!(fx.state.recovery_epoch(), 1);

    // Owner self-co-signed (co_signer == pk_owner) MUST also be rejected!
    let self_cosigned = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: Some(fx.owner_sk.public_key()),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_op.clone())),
    }
    .co_sign(&fx.owner_sk, &fx.owner_sk)
    .unwrap();
    assert!(fx.state.apply_entry(self_cosigned, None).is_err());
    assert_eq!(fx.state.recovery_epoch(), 1);

    // Properly co-signed by BOTH pk_owner AND pk_recovery -> SUCCEEDS!
    let cosigned = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: Some(fx.rec_bundle.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_op)),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    let rot_seq = cosigned.body.seq;
    fx.state.apply_entry(cosigned.clone(), None).unwrap();
    fx.gmk = gmk2.clone();
    assert_eq!(fx.state.recovery_epoch(), 2);
    assert_eq!(fx.state.pk_recovery(), rec2.pk_recovery);

    // Verify new 24-word phrase recovers GMK2, while old phrase CANNOT!
    let phrase2 = RecoveryPhrase::parse(&rec2.phrase.to_phrase_string()).unwrap();
    let (_, rec_gmk2) = recover_gmk_from_entries(&phrase2, &cosigned, &cosigned).unwrap();
    assert_eq!(rec_gmk2, gmk2);
    let old_phrase = RecoveryPhrase::parse(&fx.rec_bundle.phrase.to_phrase_string()).unwrap();
    assert!(recover_gmk_from_entries(&old_phrase, &cosigned, &cosigned).is_err());

    // EmitCheckpoint compacts non-spine ops but NEVER prunes Genesis (1) or RotateRecoveryKey!
    let (cp_entry, cp_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp_entry, Some(cp_blob)).unwrap();
    assert!(fx.state.checkpoint().is_some());
    assert!(fx.state.active_seqs().contains(&1));
    assert!(fx.state.active_seqs().contains(&rot_seq));
    assert!(!fx.state.active_seqs().contains(&2));
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 2 (D-106 `testStolenLaptopForwardRotateOwnerAfterThiefCheckpointTest`):
/// 24-word mnemonic -> stolen laptop revokes `d2`, adds `d_evil`, & emits thief Checkpoint ->
/// forward-only `RotateOwner` appends strictly at `head_seq + 1`, revokes stolen laptop `d1`
/// and `d_evil`, keeps `d2` permanently revoked, preserves `h1` and the checkpoint, advances
/// strict `gmk_epoch + 1`, and avoids `WrapBlobKey` collision.
#[test]
fn quint_02_stolen_laptop_forward_rotate_owner_after_thief_checkpoint() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d_evil = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    // seq 2: AddDevice(d2), seq 3: AddDevice(h1, is_host=true)
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();
    let e3 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    // Thief steals laptop (holding owner_sk & d1), kicks d2 (seq 4, gmk=2), and adds d_evil (seq 5).
    let (e4, thief_gmk2) = fx.make_revoke_device(&fx.owner_sk, d2.pk, SigAlg::Ed25519);
    let thief_wrap_key_gmk2 = WrapBlobKey::new(fx.group_id, 1, 2, h1.pk);
    fx.state.apply_entry(e4, None).unwrap();
    fx.gmk = thief_gmk2;

    let e5 = fx.make_add_device(&fx.owner_sk, &d_evil, true, SigAlg::Ed25519);
    fx.state.apply_entry(e5, None).unwrap();

    // Quarantined device retains its pk_recovery pin.
    assert_eq!(
        fx.state.quarantined_pins().get(&d2.pk),
        Some(&fx.rec_bundle.pk_recovery)
    );

    // Thief emits a Checkpoint at seq 6 immediately compacting seqs 2..=5.
    let (thief_cp_entry, thief_cp_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state
        .apply_entry(thief_cp_entry, Some(thief_cp_blob))
        .unwrap();
    assert!(fx.state.checkpoint().is_some());
    assert_eq!(fx.state.last_checkpoint_seq(), Some(6));
    assert!(!fx.state.active_seqs().contains(&3));
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 6]));

    // Victim enters ONLY the 24-word offline phrase on a new device, recovers sk_recovery + dk_recovery + GMK!
    let genesis_entry = fx.state.entry(1).unwrap().clone();
    let phrase = RecoveryPhrase::parse(&fx.rec_bundle.phrase.to_phrase_string()).unwrap();
    let (recovered, _recovered_gmk1) =
        recover_gmk_from_entries(&phrase, &genesis_entry, &genesis_entry).unwrap();

    // Victim rotates owner forward to own2 at seq 7, revoking stolen laptop d1 and d_evil!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let own2_pk = own2_sk.public_key();
    let gmk3 = Gmk::generate().unwrap();
    let new_owner_epoch = 2;
    let new_gmk_epoch = fx.state.gmk_epoch() + 1;
    assert_eq!(new_gmk_epoch, 3);
    let head_seq = fx.state.head_seq();
    let head_hash = fx.state.head_hash();
    let kc3 = compute_key_commit(&fx.group_id, new_owner_epoch, new_gmk_epoch, &gmk3);
    let rec_wrap3 = wrap_gmk(
        &gmk3,
        &recovered.dk_recovery.public_key().unwrap(),
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &recovered.sk_recovery.public_key(),
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        head_seq + 1,
        &recovered.sk_recovery.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();

    let mut revoked_stolen = BTreeSet::new();
    revoked_stolen.insert(fx.d1.pk);
    revoked_stolen.insert(d_evil.pk);

    let rotate_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: head_seq + 1,
        prev_hash: head_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: 1,
        author: recovered.sk_recovery.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new: own2_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: revoked_stolen,
            gmk_epoch: new_gmk_epoch,
            key_commit: kc3,
            recovery_wrap: rec_wrap3,
            directory: dir3,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &recovered.sk_recovery,
                &fx.group_id,
                new_owner_epoch,
                &own2_pk,
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &recovered.sk_recovery,
                fx.group_id,
                new_owner_epoch,
                1,
                head_seq,
                *head_hash.as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&recovered.sk_recovery)
    .unwrap();

    fx.state.apply_entry(rotate_owner.clone(), None).unwrap();

    // Verify forward-only recovery safety & monotonic revocation!
    assert_eq!(fx.state.head_seq(), 7);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.pk_owner(), own2_pk);
    assert!(fx.state.is_host_active(&h1.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&fx.d1.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d_evil.pk));
    assert!(!fx.state.active_devices().contains_key(&fx.d1.pk));
    assert!(!fx.state.active_devices().contains_key(&d_evil.pk));
    assert_eq!(fx.state.last_checkpoint_seq(), Some(6)); // Checkpoint preserved intact!
    assert_eq!(fx.state.gmk_epoch(), 3);

    // Post-rotation WrapBlobKey non-collision check!
    let post_rotate_key = fx.state.wrap_blob_key_for(h1.pk);
    assert_eq!(
        post_rotate_key,
        WrapBlobKey::new(fx.group_id, 2, 3, h1.pk)
    );
    assert_ne!(post_rotate_key, thief_wrap_key_gmk2);
    assert!(
        !fx.state
            .expected_wrap_blob_keys()
            .contains(&fx.state.wrap_blob_key_for(fx.d1.pk))
    );

    // Verify surviving h1 unwraps new GMK3 and 24-word phrase unwraps GMK3 from RotateOwner!
    let h1_wrap3 = wrap_gmk(
        &gmk3,
        &h1.kp.public_key().unwrap(),
        &fx.group_id,
        2,
        3,
        &h1.pk,
    )
    .unwrap();
    let h1_unwrapped = unwrap_gmk(&h1_wrap3, &h1.kp, &fx.group_id, 2, 3, &h1.pk, &kc3).unwrap();
    assert_eq!(h1_unwrapped, gmk3);
    let (_, rec_gmk3) = recover_gmk_from_entries(&phrase, &genesis_entry, &rotate_owner).unwrap();
    assert_eq!(rec_gmk3, gmk3);

    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 3 (`testEquivocationFreezeAndRetiredEpochIgnoredTest`):
/// Active-epoch `pk_owner` equivocation freezes pen -> blocks normal writes & ACME ->
/// `RotateOwner` unfreezes -> retired-epoch fork from `own1` is ignored without freezing.
#[test]
fn quint_03_equivocation_freeze_unfreeze_and_retired_epoch_ignored() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d3 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d4 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    // seq 2: AddDevice(d2)
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // Build two conflicting valid entries by active pk_owner at seq 3!
    let e3_a = fx.make_add_device(&fx.owner_sk, &d3, false, SigAlg::Ed25519);
    let e3_b = fx.make_add_device(&fx.owner_sk, &d4, false, SigAlg::Ed25519);
    fx.state.apply_entry(e3_a, None).unwrap();

    // Observing conflicting e3_b FREEZES the pen!
    let outcome = fx.state.observe_conflicting_entry(&e3_b).unwrap();
    assert_eq!(
        outcome,
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 3
        }
    );
    assert!(fx.state.is_frozen());
    assert_eq!(fx.state.equiv_seq(), Some(3));

    // Normal writes while frozen MUST fail closed!
    let blocked = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    assert!(matches!(
        fx.state.apply_entry(blocked, None),
        Err(DagError::Equivocation {
            owner_epoch: 1,
            seq: 3
        })
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner unfreezes the pen and moves to owner_epoch = 2 at seq 4!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 2, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        2,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let head_seq = fx.state.head_seq();
    let head_hash = fx.state.head_hash();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        2,
        2,
        head_seq + 1,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut rev = BTreeSet::new();
    rev.insert(fx.d1.pk);
    let rotate = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: head_seq + 1,
        prev_hash: head_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: rev,
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                head_seq,
                *head_hash.as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(rotate, None).unwrap();
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);

    // Retired owner (own1) emits an epoch-1 conflicting entry at seq 2 -> IGNORED without freezing!
    let retired_fork = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 2,
        prev_hash: fx.state.entry_hash(1).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x55; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    let retired_outcome = fx.state.observe_conflicting_entry(&retired_fork).unwrap();
    assert_eq!(
        retired_outcome,
        EquivocationOutcome::IgnoredRetiredEpoch {
            retired_owner_epoch: 1,
            seq: 2
        }
    );
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.retired_equiv_ignored_count(), 1);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 4 (`testEquivocationOnRotateRecoveryKeyStillRecoverableTest`):
/// Equivocation at seq 3 (`RotateRecoveryKey`) rejects non-forward `RotateOwner` at `seq = 3`,
/// and ALWAYS unfreezes via forward-only `RotateOwner` at `seq = 4` (`prev_hash = hash(3)`).
#[test]
fn quint_04_equivocation_on_rotate_recovery_key_recoverable_via_pinning() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // seq 3: co-signed RotateRecoveryKey -> rec2
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rec2_wrap = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        3,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (rot_rec_owner_sig, rot_rec_old_sig) = sign_acme_recovery_rotate(
        &fx.owner_sk,
        &fx.rec_bundle.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: Some(fx.rec_bundle.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec2_wrap,
            directory: dir2,
            ns1_recovery_rotate_owner_sig: rot_rec_owner_sig,
            ns1_recovery_rotate_old_sig: rot_rec_old_sig,
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                1,
                2,
                fx.state.head_seq(),
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
        })),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(rot_rec, None).unwrap();

    // Active owner equivocates at seq 3!
    let equiv_at_3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.entry_hash(2).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x33; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&equiv_at_3).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 3
        }
    );

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let kc3 = compute_key_commit(&fx.group_id, 2, 3, &gmk3);
    let rec2_wrap3 = wrap_gmk(
        &gmk3,
        &rec2.ek_recovery,
        &fx.group_id,
        2,
        3,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        4,
        &rec2.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut rev = BTreeSet::new();
    rev.insert(fx.d1.pk);

    // Attempt non-forward RotateOwner at seq 3 (prev_hash = hash(2)) -> REJECTED!
    let bad_rb2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.entry_hash(2).unwrap(),
        owner_epoch: 2,
        recovery_epoch: 2,
        author: rec2.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: rev.clone(),
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec2_wrap3.clone(),
            directory: dir3.clone(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                2,
                2,
                2,
                *fx.state.entry_hash(2).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec2.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rb2, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner at seq 4 (prev_hash = hash(3)) -> SUCCEEDS!
    let good_pin3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 2,
        recovery_epoch: 2,
        author: rec2.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: rev,
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec2_wrap3,
            directory: dir3,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                2,
                2,
                3,
                *fx.state.entry_hash(3).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec2.sk_recovery)
    .unwrap();
    fx.state.apply_entry(good_pin3, None).unwrap();
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.recovery_epoch(), 2);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 5 (`testUnauthorizedGrantAndDnsScopeHijackRejectedTest`):
/// Non-owner `IssueCertGrant` / `RevokeGrant` rejections and
/// cross-pen / malformed-URL / 3-label / reserved / revoked-grant ACME hijack rejection.
#[test]
fn quint_05_unauthorized_grant_and_dns_scope_hijack_rejected() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    for (dev, is_host) in [(&d2, false), (&h1, true)] {
        let e = fx.make_add_device(&fx.owner_sk, dev, is_host, SigAlg::Ed25519);
        fx.state.apply_entry(e, None).unwrap();
    }

    // Malicious non-owner d2 tries to issue a CertGrant -> REJECTED!
    let g1 = GrantId::generate().unwrap();
    let bad_grant = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &d2.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_grant, None),
        Err(DagError::Unauthorized(_))
    ));

    // Valid pen-wide CertGrant g1 issued by owner succeeds!
    let good_grant = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(good_grant, None).unwrap();

    // Non-owner cannot revoke the owner's grant.
    let bad_rev = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::RevokeGrant(RevokeGrantOp { grant_id: g1 }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_rev, None),
        Err(DagError::Unauthorized(_))
    ));

    // ACME hijack rejections: cross-pen, short share, 3-label, `--`, dot, reserved!
    for label in [
        "app1--pen2",       // cross-pen
        "ab--pen1",         // len(share) < 3
        "app1--sub1--pen1", // removed 3-label grammar
        "x--y--pen1",       // extra delimiter
        "a.b--pen1",        // dot
        "home--pen1",       // reserved
    ] {
        assert!(
            fx.state
                .verify_acme_grant_at(
                    &AcmeGrantCheck {
                        group_id: fx.group_id,
                        bound_pen_slug: "pen1",
                        share_label: label,
                        grant_id: g1,
                        host_pubkey: h1.pk,
                    },
                    TEST_GRANT_EXPIRY_UNIX - 1,
                )
                .is_err(),
            "expected ACME check to reject {label:?}"
        );
    }

    // RevokeGrant by owner immediately kills ACME validation!
    let rev_g1 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::RevokeGrant(RevokeGrantOp { grant_id: g1 }),
    );
    fx.state.apply_entry(rev_g1, None).unwrap();
    assert!(fx.state.revoked_grants().contains(&g1));
    assert!(
        fx.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: fx.group_id,
                    bound_pen_slug: "pen1",
                    share_label: "app1--pen1",
                    grant_id: g1,
                    host_pubkey: h1.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 6 (D-106 `testAlgFloorDowngradeRelinkAndCompactionTest`):
/// `RaiseAlgFloor` recovery-lockout guard + weak-key/sig rejection + Owner-only `Relink` +
/// immediate compaction + monotonic algorithm floor carry-forward across forward-only `RotateOwner`.
#[test]
fn quint_06_alg_floor_downgrade_relink_and_compaction() {
    let verifier = TestAgilityVerifier;
    // Active owner & recovery keys support tier 2; initial floor is tier 1.
    let mut fx = PenFixture::new_with_algs(
        SigAlg::HybridEd25519MlDsa65,
        SigAlg::HybridEd25519MlDsa65,
        WrapAlg::ReservedHybridTier2,
        SigAlg::ReservedTier3,
        WrapAlg::ReservedHybridTier3,
        &verifier,
    );

    let h1 = TestDevice::new(SigAlg::ReservedTier3, WrapAlg::ReservedHybridTier3);
    let h2 = TestDevice::new(SigAlg::ReservedTier3, WrapAlg::ReservedHybridTier3);
    let d2 = TestDevice::new(SigAlg::ReservedTier3, WrapAlg::ReservedHybridTier3);
    let d_weak = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    // seq 2: AddDevice(h1, is_host=true)
    let e2 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state
        .apply_entry_with_verifier(e2, None, &verifier)
        .unwrap();

    // RaiseAlgFloor(3, 3) REJECTED because active pk_owner/pk_recovery only support tier 2!
    let bad_raise3 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::ReservedTier3,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier3,
        }),
    );
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(bad_raise3, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));
    assert_eq!(fx.state.min_sig_alg(), SigAlg::Ed25519);

    // seq 3: RaiseAlgFloor(2, 2) SUCCEEDS!
    let good_raise2 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    );
    fx.state
        .apply_entry_with_verifier(good_raise2, None, &verifier)
        .unwrap();
    assert_eq!(fx.state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(fx.state.min_wrap_alg(), WrapAlg::ReservedHybridTier2);

    // Writing with sig_alg = 1 below floor 2 -> REJECTED!
    let low_sig = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    assert!(matches!(
        fx.state.apply_entry_with_verifier(low_sig, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Admitting d_weak (key_alg = 1) even with sig_alg = 2 -> REJECTED!
    let weak_dev = fx.make_add_device(&fx.owner_sk, &d_weak, false, SigAlg::HybridEd25519MlDsa65);
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(weak_dev, None, &verifier),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Non-owner Relink MUST be rejected (strictly Owner-only!).
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        fx.state.ek_recovery(),
        &fx.group_id,
        1,
        2,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        4,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let h2_ek = h2.kp.public_key().unwrap();
    let h2_pop = sign_device_pop(&h2.sk, &fx.group_id, &h2_ek).unwrap();
    let relink_op = RelinkOp {
        old_device_pubkey: h1.pk,
        new_device_pubkey: h2.pk,
        new_device_key_alg: h2.key_alg,
        new_device_ek: h2_ek,
        new_device_pop: h2_pop,
        is_host: true,
        gmk_epoch: 2,
        key_commit: kc2,
        recovery_wrap: rec_wrap2,
        directory: dir2,
    };
    let non_owner_relink = fx.sign_next(
        &h1.sk,
        SigAlg::HybridEd25519MlDsa65,
        Some(WrapAlg::ReservedHybridTier2),
        LogOp::Relink(Box::new(relink_op.clone())),
    );
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(non_owner_relink, None, &verifier),
        Err(DagError::Unauthorized(_))
    ));

    // seq 4: Owner Relink(h1 -> h2, is_host=true) SUCCEEDS!
    let owner_relink = fx.sign_next(
        &fx.owner_sk,
        SigAlg::HybridEd25519MlDsa65,
        Some(WrapAlg::ReservedHybridTier2),
        LogOp::Relink(Box::new(relink_op)),
    );
    fx.state
        .apply_entry_with_verifier(owner_relink, None, &verifier)
        .unwrap();
    assert!(fx.state.revoked_pubkeys().contains(&h1.pk));
    assert!(fx.state.is_host_active(&h2.pk));

    // seq 5: EmitCheckpoint immediately compacts seqs 2..=4 while preserving floor=2!
    let seq2_hash = fx.state.entry_hash(2).unwrap();
    let (cp_entry, cp_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::HybridEd25519MlDsa65);
    fx.state
        .apply_entry_with_verifier(cp_entry, Some(cp_blob), &verifier)
        .unwrap();
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 5]));

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let kc3 = compute_key_commit(&fx.group_id, 2, 3, &gmk3);
    let rec_wrap3 = wrap_gmk(
        &gmk3,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        3,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let mut rev_d1 = BTreeSet::new();
    rev_d1.insert(fx.d1.pk);

    // Non-forward RotateOwner attempting to branch from compacted seq 2 -> REJECTED!
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        3,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let bad_non_forward = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: seq2_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::HybridEd25519MlDsa65,
            revoked_device_pubkeys: rev_d1.clone(),
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec_wrap3.clone(),
            directory: dir3,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                2,
                *seq2_hash.as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state
            .apply_entry_with_verifier(bad_non_forward, None, &verifier),
        Err(DagError::RollbackRejected(_))
    ));

    // Forward-only RotateOwner at seq 6 -> SUCCEEDS and carries forward floor=2!
    let dir_at_6 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        6,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let forward_ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 6,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::HybridEd25519MlDsa65,
            revoked_device_pubkeys: rev_d1,
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec_wrap3,
            directory: dir_at_6,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                5,
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state
        .apply_entry_with_verifier(forward_ro, None, &verifier)
        .unwrap();
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(fx.state.min_wrap_alg(), WrapAlg::ReservedHybridTier2);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 7 (D-106 `testImmediateCompactionAndForwardRotateOwnerAfterFreezeTest`):
/// Checkpoint #2 immediately compacts Checkpoint #1 at seq 2 (while preserving spine seqs `{1, 3}`),
/// active-owner equivocation at seq 4 freezes the pen, non-forward `RotateOwner` at seq 4 is
/// rejected, and forward-only `RotateOwner` at seq 5 unfreezes while preserving Checkpoint #2!
#[test]
fn quint_07_immediate_compaction_and_forward_rotate_owner_after_freeze() {
    let mut fx = PenFixture::new_v2();

    // seq 2: EmitCheckpoint #1
    let (cp1_entry, cp1_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp1_entry, Some(cp1_blob)).unwrap();

    // seq 3: RotateRecoveryKey -> rec2 (spine op)
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 1, 2, &gmk2);
    let rec2_wrap = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        2,
        3,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (rot_rec_owner_sig, rot_rec_old_sig) = sign_acme_recovery_rotate(
        &fx.owner_sk,
        &fx.rec_bundle.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: Some(fx.rec_bundle.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec2_wrap,
            directory: dir2,
            ns1_recovery_rotate_owner_sig: rot_rec_owner_sig,
            ns1_recovery_rotate_old_sig: rot_rec_old_sig,
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                1,
                2,
                fx.state.head_seq(),
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
        })),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(rot_rec, None).unwrap();

    // seq 4: EmitCheckpoint #2 (immediately compacts seq 2!)
    let (cp2_entry, cp2_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp2_entry, Some(cp2_blob)).unwrap();
    assert!(!fx.state.active_seqs().contains(&2));
    assert_eq!(fx.state.active_seqs(), &BTreeSet::from([1, 3, 4]));

    // Active owner equivocates at seq 4 -> pen frozen with equiv_seq = 4.
    let equiv_at_4 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x44; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&equiv_at_4).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 4
        }
    );

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let kc3 = compute_key_commit(&fx.group_id, 2, 3, &gmk3);
    let rec2_wrap3 = wrap_gmk(
        &gmk3,
        &rec2.ek_recovery,
        &fx.group_id,
        2,
        3,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        4,
        &rec2.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut rev_d1 = BTreeSet::new();
    rev_d1.insert(fx.d1.pk);

    // Non-forward RotateOwner attempting to branch at seq 3 -> REJECTED!
    let bad_rb3 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 2,
        recovery_epoch: 2,
        author: rec2.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: rev_d1.clone(),
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec2_wrap3.clone(),
            directory: dir3,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                2,
                2,
                3,
                *fx.state.entry_hash(3).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec2.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rb3, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_frozen());

    // Forward-only RotateOwner at seq 5 (prev_hash = hash(4)) -> SUCCEEDS and preserves cp2!
    let dir5 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        3,
        5,
        &rec2.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let good_pin4 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 5,
        prev_hash: fx.state.entry_hash(4).unwrap(),
        owner_epoch: 2,
        recovery_epoch: 2,
        author: rec2.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: rev_d1,
            gmk_epoch: 3,
            key_commit: kc3,
            recovery_wrap: rec2_wrap3,
            directory: dir5,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                2,
                2,
                4,
                *fx.state.entry_hash(4).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec2.sk_recovery)
    .unwrap();
    fx.state.apply_entry(good_pin4, None).unwrap();
    assert!(!fx.state.is_frozen());
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.last_checkpoint_seq(), Some(4));

    // EmitCheckpoint #3 by own2 succeeds and all invariants hold!
    let (cp3_entry, cp3_blob) = fx.make_checkpoint(&own2_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp3_entry, Some(cp3_blob)).unwrap();
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 8: Forged equivocation ignored; genuine active-epoch equivocation
/// blocks both subsequent writes AND live ACME grant verification.
#[test]
fn quint_08_neg_forged_equivocation_and_frozen_acme_blocked() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();
    let e3 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    let root_g = GrantId::generate().unwrap();
    let e4 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_g,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &root_g,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // Forged equivocation signed by non-owner (d2) MUST NOT freeze pen!
    let forged_equiv = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: d2.pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0x99; 32]),
        }),
    }
    .sign(&d2.sk)
    .unwrap();
    assert!(fx.state.observe_conflicting_entry(&forged_equiv).is_err());
    assert!(!fx.state.is_frozen());

    // Real active-owner equivocation freezes pen and immediately blocks live ACME!
    let real_equiv = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4,
        prev_hash: fx.state.entry_hash(3).unwrap(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: EntryHash([0xaa; 32]),
        }),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert_eq!(
        fx.state.observe_conflicting_entry(&real_equiv).unwrap(),
        EquivocationOutcome::Frozen {
            owner_epoch: 1,
            seq: 4
        }
    );
    assert!(matches!(
        fx.state.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: root_g,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        ),
        Err(DagError::Equivocation {
            owner_epoch: 1,
            seq: 4
        })
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 9: Production `StrictV2Verifier` enforces V2.0 recovery-lockout
/// guard and duplicate EK rejection.
#[test]
fn quint_09_neg_strict_v2_alg_floor_and_duplicate_ek() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // Production StrictV2Verifier rejects RaiseAlgFloor(2, 1) on V2.0 Ed25519 keys.
    let v2_raise = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::X25519MlKem768,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(v2_raise, None),
        Err(DagError::AlgFloorViolation(_))
    ));

    // Duplicate device hybrid EK (reusing d2's EK on a new device d3) MUST be rejected!
    let d3_sk = Ed25519SecretKey::generate().unwrap();
    let d3_pk = d3_sk.public_key();
    let reused_ek = d2.kp.public_key().unwrap();
    let reused_pop = sign_device_pop(&d3_sk, &fx.group_id, &reused_ek).unwrap();
    let reused_wrap = wrap_gmk(&fx.gmk, &reused_ek, &fx.group_id, 1, 1, &d3_pk).unwrap();
    let dup_ek_entry = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: d3_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: reused_ek,
            device_pop: reused_pop,
            is_host: false,
            device_wrap: reused_wrap,
        })),
    );
    assert!(matches!(
        fx.state.apply_entry(dup_ek_entry, None),
        Err(DagError::InvalidKey(_))
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 10: Malformed `RotateOwner` (non-`pk_recovery` signer,
/// non-monotonic `gmk_epoch`, wrong `prev_hash`, wrong `seq`) rejected fail-closed.
#[test]
fn quint_10_neg_malformed_rotate_owner_rejected() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk_bad = Gmk::generate().unwrap();
    let kc_bad = compute_key_commit(&fx.group_id, 2, 1, &gmk_bad);
    let rec_wrap_bad = wrap_gmk(
        &gmk_bad,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        1,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir_bad = encrypt_directory(
        &gmk_bad,
        &fx.group_id,
        2,
        1,
        3,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();

    // Non-monotonic gmk_epoch = 1 (must be gmk_epoch + 1 = 2)!
    let non_mono_ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 1,
            key_commit: kc_bad,
            recovery_wrap: rec_wrap_bad.clone(),
            directory: dir_bad.clone(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                2,
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(non_mono_ro, None),
        Err(DagError::RollbackRejected(_))
    ));

    // Owner trying to sign RotateOwner -> REJECTED!
    let owner_ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc_bad,
            recovery_wrap: rec_wrap_bad.clone(),
            directory: dir_bad.clone(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.owner_sk,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.owner_sk,
                fx.group_id,
                2,
                1,
                2,
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(owner_ro, None),
        Err(DagError::Unauthorized(_))
    ));

    // Wrong prev_hash on RotateOwner -> REJECTED!
    let wrong_prev = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: EntryHash([0xfe; 32]),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc_bad,
            recovery_wrap: rec_wrap_bad,
            directory: dir_bad,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                2,
                *fx.state.head_hash().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(wrong_prev, None),
        Err(DagError::RollbackRejected(_))
    ));
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 11: Tampered `CheckpointBlob` dropping a revoked key AND
/// post-compaction key resurrection via `AddDevice` are both rejected fail-closed.
#[test]
fn quint_11_neg_tampered_checkpoint_and_key_resurrection_rejected() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    let (rev_d2, gmk2) = fx.make_revoke_device(&fx.owner_sk, d2.pk, SigAlg::Ed25519);
    fx.state.apply_entry(rev_d2, None).unwrap();
    fx.gmk = gmk2;

    let mut tampered_blob = fx.state.build_checkpoint_blob().unwrap();
    tampered_blob.revoked_pubkeys.remove(&d2.pk);
    let tampered_cp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: tampered_blob.blob_hash().unwrap(),
        }),
    );
    assert!(
        fx.state
            .apply_entry(tampered_cp, Some(tampered_blob))
            .is_err()
    );

    let (good_cp, good_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(good_cp, Some(good_blob)).unwrap();
    let resurrect_d2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    assert!(fx.state.apply_entry(resurrect_d2, None).is_err());
    fx.state.check_invariants().unwrap();
}

/// Quint Negative Test 12: Revoking a host immediately invalidates its active `CertGrant`,
/// and `ever_grants` prevents replaying a rolled-back `grant_id` after `RotateOwner`.
#[test]
fn quint_12_neg_revoked_host_and_rolled_back_grant_replay_rejected() {
    let mut fx = PenFixture::new_v2();
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    let root_g = GrantId::generate().unwrap();
    let e3 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_g,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &root_g,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app1--pen1",
                grant_id: root_g,
                host_pubkey: h1.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("active root grant succeeds");

    // Forward-only RotateOwner at seq 4 wipes `root_g` (moves to revoked_grants & retains in ever_grants).
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let kc2 = compute_key_commit(&fx.group_id, 2, 2, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        2,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let head_seq = fx.state.head_seq();
    let head_hash = fx.state.head_hash();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        2,
        2,
        head_seq + 1,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let fwd_ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: head_seq + 1,
        prev_hash: head_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: own2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                head_seq,
                *head_hash.as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(fwd_ro, None).unwrap();
    assert!(fx.state.active_grants().is_empty());
    assert!(fx.state.revoked_grants().contains(&root_g));

    // Replaying wiped `root_g` MUST be rejected (`ever_grants` + `revoked_grants` monotonic)!
    let replay_grant = fx.sign_next(
        &own2_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_g,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &own2_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &root_g,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    assert!(fx.state.apply_entry(replay_grant, None).is_err());

    // Issue fresh grant, then revoke host h1 -> ACME immediately rejected!
    let fresh_g = GrantId::generate().unwrap();
    let issue_fresh = fx.sign_next(
        &own2_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: fresh_g,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &own2_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &fresh_g,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(issue_fresh, None).unwrap();
    let (rev_h1, _) = fx.make_revoke_device(&own2_sk, h1.pk, SigAlg::Ed25519);
    fx.state.apply_entry(rev_h1, None).unwrap();
    assert!(!fx.state.is_grant_valid(&fx.state.active_grants()[&fresh_g]));
    assert!(fx.state.acme_grant_proof_bundle(&fresh_g).is_err());
    assert!(
        fx.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: fx.group_id,
                    bound_pen_slug: "pen1",
                    share_label: "app1--pen1",
                    grant_id: fresh_g,
                    host_pubkey: h1.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 13 (`testSetDeviceHostAndBatchRevokeAndCommitOwnerEkTest`):
/// End-to-end mirror of v0.2.2 Quint spec covering one-shot `CommitOwnerEk`, `SetDeviceHost`
/// enable/disable with atomic grant revocation & `SignedHostShares` gating,
/// atomic batch `RevokeDevice`, and last-device guard.
#[test]
fn quint_13_set_device_host_batch_revoke_and_commit_owner_ek() {
    let mut fx = PenFixture::new_v2();
    assert!(fx.state.owner_ek_hash().is_none());

    // 1. Legacy pen commits owner_ek_hash once; second CommitOwnerEk in same epoch rejected.
    let owner_kem1 = HybridKemKeyPair::generate().unwrap();
    let owner_ek_hash1 = compute_owner_ek_hash(&owner_kem1.public_key().unwrap()).unwrap();
    let owner_kem2 = HybridKemKeyPair::generate().unwrap();
    let owner_ek_hash2 = compute_owner_ek_hash(&owner_kem2.public_key().unwrap()).unwrap();

    let e_commit1 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: owner_ek_hash1,
        }),
    );
    fx.state.apply_entry(e_commit1, None).unwrap();
    assert_eq!(fx.state.owner_ek_hash(), Some(&owner_ek_hash1));

    let e_commit2 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: owner_ek_hash2,
        }),
    );
    assert!(fx.state.apply_entry(e_commit2, None).is_err());
    assert_eq!(fx.state.owner_ek_hash(), Some(&owner_ek_hash1));

    // 2. Add client devices d2 and d3 and test SetDeviceHost guards.
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d3 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e_add_d2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e_add_d2, None).unwrap();
    let e_add_d3 = fx.make_add_device(&fx.owner_sk, &d3, false, SigAlg::Ed25519);
    fx.state.apply_entry(e_add_d3, None).unwrap();

    // Non-owner and no-op SetDeviceHost rejected.
    let e_non_owner = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_non_owner, None),
        Err(DagError::Unauthorized(_))
    ));
    let e_noop = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: false,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_noop, None),
        Err(DagError::InvalidLog(_))
    ));

    // Owner enables d2 as host.
    let e_enable = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    fx.state.apply_entry(e_enable, None).unwrap();
    assert!(fx.state.is_host_active(&d2.pk));

    // Issue pen-wide grant for d2 and verify SignedHostShares accepted.
    let g_root = GrantId::generate().unwrap();
    let e_g_root = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: d2.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_root,
                &d2.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e_g_root, None).unwrap();

    let shares_payload = HostSharesPayload {
        group_id: fx.group_id,
        host_pubkey: d2.pk,
        gmk_epoch: fx.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "app1".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&fx.gmk, &d2.sk, &shares_payload).unwrap();
    assert_eq!(
        fx.state
            .verify_host_shares(&fx.gmk, &signed_shares)
            .unwrap(),
        shares_payload
    );

    // Disable host role on d2 -> atomically revokes grant and rejects SignedHostShares!
    let e_disable = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: false,
        }),
    );
    fx.state.apply_entry(e_disable, None).unwrap();
    assert!(!fx.state.is_host_active(&d2.pk));
    assert!(!fx.state.active_grants().contains_key(&g_root));
    assert!(fx.state.revoked_grants().contains(&g_root));
    assert!(matches!(
        fx.state.verify_host_shares(&fx.gmk, &signed_shares),
        Err(DagError::Unauthorized(_))
    ));

    // Atomic batch RevokeDevice(d2 + d3) in one GMK rotation, then reject revoking last device d1.
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = fx.state.gmk_epoch() + 1;
    let kc = compute_key_commit(
        &fx.group_id,
        fx.state.owner_epoch(),
        new_gmk_epoch,
        &new_gmk,
    );
    let rec_wrap = wrap_gmk(
        &new_gmk,
        fx.state.ek_recovery(),
        &fx.group_id,
        fx.state.owner_epoch(),
        new_gmk_epoch,
        &fx.state.pk_recovery(),
    )
    .unwrap();
    let dir = encrypt_directory(
        &new_gmk,
        &fx.group_id,
        fx.state.owner_epoch(),
        new_gmk_epoch,
        fx.state.head_seq() + 1,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut extra = BTreeSet::new();
    extra.insert(d3.pk);
    let e_batch_rev = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: d2.pk,
            gmk_epoch: new_gmk_epoch,
            key_commit: kc,
            recovery_wrap: rec_wrap,
            directory: dir,
            additional_device_pubkeys: extra,
        })),
    );
    fx.state.apply_entry(e_batch_rev, None).unwrap();
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(!fx.state.active_devices().contains_key(&d3.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d3.pk));

    // Revoking the last remaining device d1 MUST be rejected!
    let (e_rev_last, _) = fx.make_revoke_device(&fx.owner_sk, fx.d1.pk, SigAlg::Ed25519);
    assert!(matches!(
        fx.state.apply_entry(e_rev_last, None),
        Err(DagError::InvalidLog(_))
    ));
    assert!(fx.state.active_devices().contains_key(&fx.d1.pk));
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testDeletePenCancelByOwnerTest`):
/// Full `DeletePen` -> blocks normal ops / `EmitCheckpoint` / ACME / `SignedHostShares` /
/// `is_grant_valid` while keeping `is_host_active` true -> `CancelDelete` by owner restores
/// normal operation.
#[test]
fn quint_d100_delete_pen_cancel_by_owner_and_blocks() {
    assert_eq!(PEN_DELETE_GRACE_SECS, 72 * 3_600);

    let mut fx = PenFixture::new_v2();
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    // seq 2: AddDevice(h1, is_host=true)
    let e2 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // seq 3: RootPen IssueCertGrant for h1
    let g_root = GrantId([0xD1; 16]);
    let e3 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: h1.pk,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_root,
                &h1.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();
    let grant = fx.state.active_grants().get(&g_root).unwrap().clone();
    assert!(fx.state.is_grant_valid(&grant));

    let shares_payload = HostSharesPayload {
        group_id: fx.group_id,
        host_pubkey: h1.pk,
        gmk_epoch: fx.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "app1".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            game_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&fx.gmk, &h1.sk, &shares_payload).unwrap();
    assert!(fx.state.verify_host_shares(&fx.gmk, &signed_shares).is_ok());

    // Reject DeletePen with requested_at_unix == 0 or grace-deadline i64 overflow in
    // canonical CBOR encode, canonical CBOR decode, and apply_entry.
    let overflow_cases = [
        0u64,
        (i64::MAX as u64) - PEN_DELETE_GRACE_SECS + 1,
        i64::MAX as u64,
        u64::MAX,
    ];
    for bad_ts in overflow_cases {
        let bad_op = LogOp::DeletePen(DeletePenOp {
            requested_at_unix: bad_ts,
        });
        assert!(
            matches!(bad_op.to_canonical_cbor(), Err(DagError::CanonicalCbor(_))),
            "DeletePen with requested_at_unix={bad_ts} must be rejected at canonical CBOR encode"
        );
        let bad_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: fx.state.owner_epoch(),
            recovery_epoch: fx.state.recovery_epoch(),
            author: fx.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: bad_op,
        };
        assert!(
            matches!(
                bad_entry.clone().sign(&fx.owner_sk),
                Err(DagError::CanonicalCbor(_))
            ),
            "DeletePen with requested_at_unix={bad_ts} must be rejected when signing"
        );
        let forged_signed = SignedLogEntry {
            body: bad_entry,
            signature: hogman_dag::Ed25519Signature([0u8; 64]),
            co_signature: None,
        };
        assert!(
            fx.state.apply_entry(forged_signed, None).is_err(),
            "DeletePen with requested_at_unix={bad_ts} must be rejected by apply_entry"
        );
        let raw_cbor_val = ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(0u64.into()),
                ciborium::Value::Integer(17u64.into()),
            ),
            (
                ciborium::Value::Integer(1u64.into()),
                ciborium::Value::Integer(bad_ts.into()),
            ),
        ]);
        let mut raw_cbor = Vec::new();
        ciborium::into_writer(&raw_cbor_val, &mut raw_cbor).unwrap();
        assert!(
            matches!(
                LogOp::from_canonical_cbor(&raw_cbor),
                Err(DagError::CanonicalCbor(_))
            ),
            "DeletePen with requested_at_unix={bad_ts} must be rejected at canonical CBOR decode"
        );
    }

    // Reject CancelDelete with delete_seq < 2 at canonical CBOR decode time.
    for bad_seq in [0u64, 1u64] {
        let bad_cancel = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: fx.state.owner_epoch(),
            recovery_epoch: fx.state.recovery_epoch(),
            author: fx.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::CancelDelete(CancelDeleteOp {
                delete_seq: bad_seq,
            }),
        }
        .sign(&fx.owner_sk)
        .unwrap();
        let bad_cbor = bad_cancel.to_canonical_cbor().unwrap();
        assert!(
            matches!(
                SignedLogEntry::from_canonical_cbor(&bad_cbor),
                Err(DagError::CanonicalCbor(_))
            ),
            "CancelDelete with delete_seq={bad_seq} must be rejected at canonical CBOR decode"
        );
    }

    // Reject DeletePen signed by non-owner or with wrap_alg set.
    let bad_author = fx.sign_next(
        &h1.sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_author, None),
        Err(DagError::Unauthorized(_))
    ));
    let bad_wrap = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        Some(WrapAlg::X25519MlKem768),
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_000,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // CancelDelete when not pending deletion must fail.
    let cancel_not_pending = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq: 3 }),
    );
    assert!(matches!(
        fx.state.apply_entry(cancel_not_pending, None),
        Err(DagError::InvalidLog(_))
    ));

    // seq 4: valid DeletePen (CBOR round-tripped via sign_next).
    let delete_seq = fx.state.head_seq() + 1;
    let e_del = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_123,
        }),
    );
    fx.state.apply_entry(e_del, None).unwrap();
    assert!(fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), Some(delete_seq));
    assert_eq!(
        fx.state.pending_delete_requested_at_unix(),
        Some(1_700_000_123)
    );
    // Grants are invalidated, but is_host_active remains true (SSE stays alive).
    assert!(!fx.state.is_grant_valid(&grant));
    assert!(fx.state.effective_active_grants().next().is_none());
    assert!(fx.state.is_host_active(&h1.pk));

    let acme_req = AcmeGrantCheck {
        group_id: fx.group_id,
        bound_pen_slug: "pen1",
        share_label: "app1-pen1",
        grant_id: g_root,
        host_pubkey: h1.pk,
    };
    assert!(matches!(
        fx.state.verify_acme_grant_at(&acme_req, test_now_unix()),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    assert!(matches!(
        fx.state.acme_grant_proof_bundle(&g_root),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    assert!(matches!(
        fx.state.verify_host_shares(&fx.gmk, &signed_shares),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));

    // Normal ops, EmitCheckpoint, second DeletePen, and SelfRevokeDevice are ALL blocked.
    let blocked_add = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    assert!(matches!(
        fx.state.apply_entry(blocked_add, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let cp_blob = fx.state.build_checkpoint_blob().unwrap();
    let blocked_cp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob.blob_hash().unwrap(),
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_cp, Some(cp_blob)),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let blocked_del2 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_200,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_del2, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));
    let blocked_self = fx.sign_next(
        &h1.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: h1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(blocked_self, None),
        Err(DagError::PenPendingDelete { delete_seq: ds }) if ds == delete_seq
    ));

    // CancelDelete rejects wrong delete_seq, unauthorized signer, and wrap_alg.
    let bad_seq = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete_seq - 1,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_seq, None),
        Err(DagError::InvalidLog(_))
    ));
    let bad_cancel_signer = fx.sign_next(
        &h1.sk,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_cancel_signer, None),
        Err(DagError::Unauthorized(_))
    ));
    let bad_cancel_wrap = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        Some(WrapAlg::X25519MlKem768),
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_cancel_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    fx.state.check_invariants().unwrap();

    // seq 5: CancelDelete by active pk_owner clears pending delete and restores everything.
    let e_cancel = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    fx.state.apply_entry(e_cancel, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    assert!(fx.state.is_grant_valid(&grant));
    assert!(fx.state.verify_host_shares(&fx.gmk, &signed_shares).is_ok());

    // EmitCheckpoint works again after CancelDelete.
    let cp_blob2 = fx.state.build_checkpoint_blob().unwrap();
    let e_cp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob2.blob_hash().unwrap(),
        }),
    );
    fx.state.apply_entry(e_cp, Some(cp_blob2)).unwrap();
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testDeletePenCancelByRecoveryTest`):
/// `pk_recovery` can cancel a pending `DeletePen`.
#[test]
fn quint_d100_delete_pen_cancel_by_recovery() {
    let mut fx = PenFixture::new_v2();
    let delete_seq = fx.state.head_seq() + 1;
    let e_del = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_000_500,
        }),
    );
    fx.state.apply_entry(e_del, None).unwrap();
    assert!(fx.state.is_pending_delete());

    let e_cancel = fx.sign_next(
        &fx.rec_bundle.sk_recovery,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    );
    fx.state.apply_entry(e_cancel, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (D-106 `testDeletePenCancelledByForwardRotateOwnerTest`):
/// Forward-only `RotateOwner` appends strictly at `head_seq + 1` even while `pending_delete` is
/// active, unconditionally clearing `pending_delete` and rejecting non-forward `seq`.
#[test]
fn quint_d100_delete_pen_cancelled_by_forward_rotate_owner() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // seq 3: DeletePen
    let e3 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_001_000,
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();
    assert!(fx.state.is_pending_delete());

    let make_rotate = |fx: &PenFixture, parent_seq: u64| {
        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let own2_pk = own2_sk.public_key();
        let gmk2 = Gmk::generate().unwrap();
        let new_owner_epoch = fx.state.owner_epoch() + 1;
        let new_gmk_epoch = fx.state.gmk_epoch() + 1;
        let kc2 = compute_key_commit(&fx.group_id, new_owner_epoch, new_gmk_epoch, &gmk2);
        let rec_wrap2 = wrap_gmk(
            &gmk2,
            fx.state.ek_recovery(),
            &fx.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            &fx.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir2 = encrypt_directory(
            &gmk2,
            &fx.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            parent_seq + 1,
            &fx.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let mut rev = BTreeSet::new();
        rev.insert(fx.d1.pk);
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: parent_seq + 1,
            prev_hash: fx.state.entry_hash(parent_seq).unwrap(),
            owner_epoch: new_owner_epoch,
            recovery_epoch: fx.state.recovery_epoch(),
            author: fx.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch,
                pk_owner_new: own2_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: rev,
                gmk_epoch: new_gmk_epoch,
                key_commit: kc2,
                recovery_wrap: rec_wrap2,
                directory: dir2,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &fx.rec_bundle.sk_recovery,
                    &fx.group_id,
                    new_owner_epoch,
                    &own2_pk,
                ),
                freshness_attestation: sign_epoch_freshness_attestation(
                    &fx.rec_bundle.sk_recovery,
                    fx.group_id,
                    new_owner_epoch,
                    fx.state.recovery_epoch(),
                    parent_seq,
                    *fx.state.entry_hash(parent_seq).unwrap().as_bytes(),
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&fx.rec_bundle.sk_recovery)
        .unwrap()
    };

    // Non-forward RotateOwner attempting seq = 3 (parent_seq = 2) MUST be rejected.
    let bad_non_forward = make_rotate(&fx, 2);
    assert!(matches!(
        fx.state.apply_entry(bad_non_forward, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_pending_delete());

    // Forward-only RotateOwner at seq = 4 (parent_seq = 3) succeeds and clears pending_delete!
    let ok_forward = make_rotate(&fx, 3);
    fx.state.apply_entry(ok_forward, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    assert_eq!(fx.state.head_seq(), 4);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert!(fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&fx.d1.pk));
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testSelfRevokeDeviceLastDeviceTest`):
/// `SelfRevokeDevice` rejects owner/recovery/other-device/wrap_alg,
/// bypasses the last-device guard leaving `active_devices` empty, does not rotate `GMK`,
/// and satisfies `check_invariants()`.
#[test]
fn quint_d100_self_revoke_device_last_device_and_auth() {
    let mut fx = PenFixture::new_v2();
    let other = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let gmk_before = fx.state.gmk_epoch();

    // Reject owner, recovery, other device, and wrap_alg.
    let by_owner = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.d1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_owner, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_owner_self = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.owner_sk.public_key(),
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_owner_self, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_rec = fx.sign_next(
        &fx.rec_bundle.sk_recovery,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.rec_bundle.pk_recovery,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_rec, None),
        Err(DagError::Unauthorized(_))
    ));
    let by_other = fx.sign_next(
        &other.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.d1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(by_other, None),
        Err(DagError::Unauthorized(_))
    ));
    let with_wrap = fx.sign_next(
        &fx.d1.sk,
        SigAlg::Ed25519,
        Some(WrapAlg::X25519MlKem768),
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.d1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(with_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // SelfRevokeDevice on the LAST active device succeeds!
    let e_self = fx.sign_next(
        &fx.d1.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.d1.pk,
        }),
    );
    fx.state.apply_entry(e_self, None).unwrap();
    assert!(fx.state.active_devices().is_empty());
    assert!(fx.state.revoked_pubkeys().contains(&fx.d1.pk));
    assert_eq!(
        fx.state.quarantined_pins().get(&fx.d1.pk),
        Some(&fx.rec_bundle.pk_recovery)
    );
    assert_eq!(fx.state.gmk_epoch(), gmk_before);
    fx.state.check_invariants().unwrap();

    // Second self-revoke by the already-revoked device must fail.
    let e_self2 = fx.sign_next(
        &fx.d1.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: fx.d1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(e_self2, None),
        Err(DagError::InvalidLog(_))
    ));
}

/// Verifies immediate checkpoint compaction across `DeletePen`, `CancelDelete`, and
/// `SelfRevokeDevice`, followed by forward-only `RotateOwner` and cold-start equivalence.
#[test]
fn quint_d100_compaction_and_forward_rotate_owner_across_delete_and_self_revoke() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();

    // seq 3: DeletePen
    let del_seq = fx.state.head_seq() + 1;
    let e3 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: 1_700_002_000,
        }),
    );
    fx.state.apply_entry(e3, None).unwrap();

    // seq 4: CancelDelete
    let e4 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: del_seq,
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // seq 5: SelfRevokeDevice(d2)
    let e5 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: d2.pk,
        }),
    );
    fx.state.apply_entry(e5, None).unwrap();

    // Push 70 EmitCheckpoints; every EmitCheckpoint immediately compacts older non-spine entries.
    let mut last_cp = None;
    for _ in 0..70 {
        let blob = fx.state.build_checkpoint_blob().unwrap();
        let entry = fx.sign_next(
            &fx.owner_sk,
            SigAlg::Ed25519,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        );
        fx.state.apply_entry(entry.clone(), Some(blob.clone())).unwrap();
        assert_eq!(fx.state.active_seqs().len(), 2);
        last_cp = Some((entry, blob));
    }
    let (last_cp_entry, last_cp_blob) = last_cp.unwrap();
    assert!(!fx.state.active_seqs().contains(&3));
    assert!(!fx.state.active_seqs().contains(&4));
    assert!(!fx.state.active_seqs().contains(&5));

    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let own2_pk = own2_sk.public_key();
    let gmk2 = Gmk::generate().unwrap();
    let new_owner_epoch = fx.state.owner_epoch() + 1;
    let new_gmk_epoch = fx.state.gmk_epoch() + 1;
    let head_seq = fx.state.head_seq();
    let head_hash = fx.state.head_hash();
    let kc2 = compute_key_commit(&fx.group_id, new_owner_epoch, new_gmk_epoch, &gmk2);
    let rec_wrap2 = wrap_gmk(
        &gmk2,
        fx.state.ek_recovery(),
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        head_seq + 1,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: head_seq + 1,
        prev_hash: head_hash,
        owner_epoch: new_owner_epoch,
        recovery_epoch: fx.state.recovery_epoch(),
        author: fx.rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch,
            pk_owner_new: own2_pk,
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: new_gmk_epoch,
            key_commit: kc2,
            recovery_wrap: rec_wrap2,
            directory: dir2,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                new_owner_epoch,
                &own2_pk,
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                new_owner_epoch,
                fx.state.recovery_epoch(),
                head_seq,
                *head_hash.as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();

    fx.state.apply_entry(ro.clone(), None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    fx.state.check_invariants().unwrap();

    // Cold-start from [genesis] + latest checkpoint + [ro] matches live state!
    let genesis_entry = fx.state.entry(1).unwrap().clone();
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis_entry],
        Some(&last_cp_entry),
        Some(&last_cp_blob),
        &fx.state.genesis_hash(),
        &fx.state.genesis_pk_owner(),
        2,
        &[(ro, None)],
    )
    .unwrap();
    assert_eq!(cold.head_hash(), fx.state.head_hash());
    assert_eq!(cold.revoked_pubkeys(), fx.state.revoked_pubkeys());
    assert_eq!(cold.active_seqs(), fx.state.active_seqs());
    cold.check_invariants().unwrap();
}
