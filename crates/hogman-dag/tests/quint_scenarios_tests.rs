//! Exhaustive state-machine tests mirroring ALL 12 formal Quint scenarios in
//! `formal/hogman_v2.qnt` (7 positive protocol/adversarial scenarios + 5 negative
//! invariant/defense scenarios) with real Ed25519 + hybrid `X25519 + ML-KEM-768`
//! cryptography and canonical RFC 8949 CBOR verification.

use std::collections::BTreeSet;

use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_acme_subpen_delegation, sign_acme_subpen_grant, sign_epoch_freshness_attestation,
    sign_genesis_freshness_attestation,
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
    HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair, ScopeSalt, SigAlg,
    SubPenId, WrapAlg, compute_key_commit, compute_owner_ek_hash, encrypt_and_sign_host_shares,
    encrypt_directory, sign_device_pop, unwrap_gmk, wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, CancelDeleteOp, CertGrantScope, CommitOwnerEkOp, DeletePenOp, EmitCheckpointOp,
    GenesisOp, GrantSubPenAdminOp, IssueCertGrantOp, LogOp, RaiseAlgFloorOp, RelinkOp,
    RevokeDeviceOp, RevokeGrantOp, RevokeSubPenAdminOp, RotateOwnerOp, RotateRecoveryKeyOp,
    SelfRevokeDeviceOp, SetDeviceHostOp, SignedLogEntry, SubPenAddMemberOp, SubPenRemoveMemberOp,
    UnsignedLogEntry, WrapBlobKey,
};
use hogman_dag::names::compute_dns_scope_commit;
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
        let new_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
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
/// Happy path + Sub-Pen ACME grant + Owner-only `RotateRecoveryKey` rejected +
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

    let sub1 = SubPenId::generate().unwrap();
    let salt1 = ScopeSalt::generate().unwrap();
    let commit1 = compute_dns_scope_commit(&fx.group_id, "sub1", &salt1).unwrap();
    let e4 = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
            dns_scope_commit: commit1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &d2.pk,
                &commit1,
            ),
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // Add h1 to sub1 before issuing a Sub-Pen CertGrant (S3: Sub-Pen membership required).
    let e4b = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: h1.pk,
        }),
    );
    fx.state.apply_entry(e4b, None).unwrap();

    // Sub-Pen Admin d2 issues a scoped CertGrant for host h1.
    let g1 = GrantId::generate().unwrap();
    let e5 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &d2.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                &commit1,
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
                share_label: "app1--sub1--pen1",
                grant_id: g1,
                host_pubkey: h1.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("valid Sub-Pen ACME grant");

    // Prepare recovery key #2.
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let gmk_epoch2 = fx.state.max_seen_gmk_epoch() + 1;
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

/// Quint Scenario 2 (`testStolenLaptopRollbackThroughThiefCheckpointTest`):
/// 24-word mnemonic -> stolen laptop revokes honest devices & emits thief Checkpoint ->
/// `RotateOwner` rolls back through thief Checkpoint, unquarantines honest devices,
/// revokes stolen laptop, advances monotonic `gmk_epoch`, and avoids `WrapBlobKey` collision.
#[test]
fn quint_02_stolen_laptop_rollback_through_thief_checkpoint() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    // seq 2: AddDevice(d2), seq 3: AddDevice(h1, is_host=true)
    let e2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();
    let e3 = fx.make_add_device(&fx.owner_sk, &h1, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    fx.state.advance_day(45);

    // Thief steals laptop (holding owner_sk & d1) and kicks d2 (seq 4, gmk=2) and h1 (seq 5, gmk=3).
    let (e4, thief_gmk2) = fx.make_revoke_device(&fx.owner_sk, d2.pk, SigAlg::Ed25519);
    let thief_wrap_key_gmk2 = WrapBlobKey::new(fx.group_id, 1, 2, d2.pk);
    fx.state.apply_entry(e4, None).unwrap();
    fx.gmk = thief_gmk2;

    let (e5, thief_gmk3) = fx.make_revoke_device(&fx.owner_sk, h1.pk, SigAlg::Ed25519);
    let thief_wrap_key_gmk3 = WrapBlobKey::new(fx.group_id, 1, 3, d2.pk);
    fx.state.apply_entry(e5, None).unwrap();
    fx.gmk = thief_gmk3;

    // Quarantined honest devices still retain their pk_recovery pin!
    assert_eq!(
        fx.state.quarantined_pins().get(&d2.pk),
        Some(&fx.rec_bundle.pk_recovery)
    );
    assert_eq!(
        fx.state.quarantined_pins().get(&h1.pk),
        Some(&fx.rec_bundle.pk_recovery)
    );

    // Thief emits a Checkpoint at seq 6 compacting seqs 2..=5.
    let (thief_cp_entry, thief_cp_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state
        .apply_entry(thief_cp_entry, Some(thief_cp_blob))
        .unwrap();
    assert!(fx.state.checkpoint().is_some());
    assert!(!fx.state.active_seqs().contains(&3));

    // 10 days pass (still within 30-day retention window) and GC runs.
    fx.state.advance_day(10);
    fx.state.gc_expired_archive();

    // Victim enters ONLY the 24-word offline phrase on a new device, recovers sk_recovery + dk_recovery + GMK!
    let genesis_entry = fx.state.entry(1).unwrap().clone();
    let phrase = RecoveryPhrase::parse(&fx.rec_bundle.phrase.to_phrase_string()).unwrap();
    let (recovered, _recovered_gmk1) =
        recover_gmk_from_entries(&phrase, &genesis_entry, &genesis_entry).unwrap();

    // Victim rotates owner to own2, rolling back to seq 3 and revoking stolen laptop d1!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let own2_pk = own2_sk.public_key();
    let gmk4 = Gmk::generate().unwrap();
    let new_owner_epoch = 2;
    let new_gmk_epoch = fx.state.max_seen_gmk_epoch() + 1;
    assert_eq!(new_gmk_epoch, 4);
    let kc4 = compute_key_commit(&fx.group_id, new_owner_epoch, new_gmk_epoch, &gmk4);
    let rec_wrap4 = wrap_gmk(
        &gmk4,
        &recovered.dk_recovery.public_key().unwrap(),
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        &recovered.sk_recovery.public_key(),
    )
    .unwrap();
    let dir4 = encrypt_directory(
        &gmk4,
        &fx.group_id,
        new_owner_epoch,
        new_gmk_epoch,
        4,
        &recovered.sk_recovery.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();

    let mut revoked_stolen = BTreeSet::new();
    revoked_stolen.insert(fx.d1.pk);

    let rotate_owner = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 4, // rollback_to_seq (3) + 1
        prev_hash: fx.state.entry_hash(3).unwrap(),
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
            rollback_to_seq: 3,
            revoked_device_pubkeys: revoked_stolen,
            gmk_epoch: new_gmk_epoch,
            key_commit: kc4,
            recovery_wrap: rec_wrap4,
            directory: dir4,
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
                3,
                *fx.state.entry_hash(3).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&recovered.sk_recovery)
    .unwrap();

    fx.state.apply_entry(rotate_owner.clone(), None).unwrap();

    // Verify full rollback safety & recovery!
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.pk_owner(), own2_pk);
    assert!(fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.is_host_active(&h1.pk));
    assert!(!fx.state.quarantined_pins().contains_key(&d2.pk));
    assert!(!fx.state.quarantined_pins().contains_key(&h1.pk));
    assert!(fx.state.revoked_pubkeys().contains(&fx.d1.pk));
    assert!(!fx.state.active_devices().contains_key(&fx.d1.pk));
    assert!(fx.state.checkpoint().is_none()); // Thief Checkpoint discarded!
    assert_eq!(fx.state.gmk_epoch(), 4);

    // Post-rollback WrapBlobKey non-collision check (Quint fix #3)!
    let post_rollback_key = fx.state.wrap_blob_key_for(d2.pk);
    assert_eq!(
        post_rollback_key,
        WrapBlobKey::new(fx.group_id, 2, 4, d2.pk)
    );
    assert_ne!(post_rollback_key, thief_wrap_key_gmk2);
    assert_ne!(post_rollback_key, thief_wrap_key_gmk3);
    assert!(
        !fx.state
            .expected_wrap_blob_keys()
            .contains(&fx.state.wrap_blob_key_for(fx.d1.pk))
    );

    // Verify restored d2 unwraps new GMK4 and 24-word phrase unwraps GMK4 from RotateOwner!
    let d2_wrap4 = wrap_gmk(
        &gmk4,
        &d2.kp.public_key().unwrap(),
        &fx.group_id,
        2,
        4,
        &d2.pk,
    )
    .unwrap();
    let d2_unwrapped = unwrap_gmk(&d2_wrap4, &d2.kp, &fx.group_id, 2, 4, &d2.pk, &kc4).unwrap();
    assert_eq!(d2_unwrapped, gmk4);
    let (_, rec_gmk4) = recover_gmk_from_entries(&phrase, &genesis_entry, &rotate_owner).unwrap();
    assert_eq!(rec_gmk4, gmk4);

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

    // RotateOwner unfreezes the pen and moves to owner_epoch = 2!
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
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        2,
        2,
        3,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut rev = BTreeSet::new();
    rev.insert(fx.d1.pk);
    let rotate = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3, // rb_seq = 2 -> seq = 3
        prev_hash: fx.state.entry_hash(2).unwrap(),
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
            rollback_to_seq: 2,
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
                2,
                *fx.state.entry_hash(2).unwrap().as_bytes(),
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
/// Equivocation at seq 3 (`RotateRecoveryKey`) cannot roll back to seq 2 (< `last_rec_rot_seq`),
/// but CAN anchor directly at `rollback_to_seq = 3` via `prev_hash` pinning!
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

    // Attempt rollback to seq 2 (before RotateRecoveryKey at seq 3) -> REJECTED!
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
            rollback_to_seq: 2,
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

    // Pin directly at seq 3 (prev_hash = hash(3), seq = 4) -> SUCCEEDS!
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
            rollback_to_seq: 3,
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

/// Quint Scenario 5 (`testMaliciousSubPenAdminAndDnsScopeHijackRejectedTest`):
/// Sub-Pen Admin anti-kick on BOTH `RevokeSubPenAdmin` and `SubPenRemoveMember`,
/// cross-Sub-Pen / root-pen / cross-pen / malformed-URL / revoked-grant ACME hijack rejection.
#[test]
fn quint_05_malicious_subpen_admin_and_dns_scope_hijack_rejected() {
    let mut fx = PenFixture::new_v2();
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d3 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let h1 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);

    for (dev, is_host) in [(&d2, false), (&d3, false), (&h1, true)] {
        let e = fx.make_add_device(&fx.owner_sk, dev, is_host, SigAlg::Ed25519);
        fx.state.apply_entry(e, None).unwrap();
    }

    let sub1 = SubPenId::generate().unwrap();
    let sub2 = SubPenId::generate().unwrap();
    let salt1 = ScopeSalt::generate().unwrap();
    let salt2 = ScopeSalt::generate().unwrap();
    let commit1 = compute_dns_scope_commit(&fx.group_id, "sub1", &salt1).unwrap();
    let commit2 = compute_dns_scope_commit(&fx.group_id, "sub2", &salt2).unwrap();

    // Owner grants sub1 admin to d2 and d3, and sub2 admin to d3.
    for (sp, dev, commit) in [
        (sub1, d2.pk, commit1),
        (sub1, d3.pk, commit1),
        (sub2, d3.pk, commit2),
    ] {
        let e = fx.sign_next(
            &fx.owner_sk,
            SigAlg::Ed25519,
            None,
            LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id: sp,
                device_pubkey: dev,
                dns_scope_commit: commit,
                ns1_delegation_sig: sign_acme_subpen_delegation(
                    &fx.owner_sk,
                    &fx.group_id,
                    fx.state.owner_epoch(),
                    &sp,
                    &dev,
                    &commit,
                ),
            }),
        );
        fx.state.apply_entry(e, None).unwrap();
    }

    // Anti-kick #1: Sub-Pen Admin d2 tries RevokeSubPenAdmin on fellow admin d3 -> REJECTED!
    let kick_admin = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::RevokeSubPenAdmin(RevokeSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: d3.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(kick_admin, None),
        Err(DagError::Unauthorized(_))
    ));
    assert!(fx.state.subpen_admins()[&sub1].contains(&d3.pk));

    // Anti-kick #2: Sub-Pen Admin d2 tries SubPenRemoveMember on fellow admin d3 -> REJECTED!
    let rm_admin = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sub1,
            device_pubkey: d3.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(rm_admin, None),
        Err(DagError::Unauthorized(_))
    ));
    assert!(fx.state.subpen_members()[&sub1].contains(&d3.pk));

    // Sub-Pen Admin d2 CAN add and remove normal non-admin member h1 in sub1.
    let add_h1 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: h1.pk,
        }),
    );
    fx.state.apply_entry(add_h1, None).unwrap();
    let rm_h1 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sub1,
            device_pubkey: h1.pk,
        }),
    );
    fx.state.apply_entry(rm_h1, None).unwrap();

    // Malicious d2 tries to issue RootPen CertGrant -> REJECTED!
    let g1 = GrantId::generate().unwrap();
    let bad_root = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            scope: CertGrantScope::RootPen,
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
    assert!(fx.state.apply_entry(bad_root, None).is_err());

    // Malicious d2 tries to issue CertGrant for sub2 (not admin of sub2!) -> REJECTED!
    let bad_sub2 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub2,
                dns_scope_commit: commit2,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &d2.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                &commit2,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    assert!(fx.state.apply_entry(bad_sub2, None).is_err());

    // Malicious d2 tries to issue CertGrant for sub1 with forged commit2 -> REJECTED!
    let bad_commit = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit2,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &d2.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                &commit2,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    assert!(fx.state.apply_entry(bad_commit, None).is_err());

    // Add h1 to sub1 before issuing a Sub-Pen CertGrant (S3: Sub-Pen membership required).
    let join_h1_sub1 = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: h1.pk,
        }),
    );
    fx.state.apply_entry(join_h1_sub1, None).unwrap();

    // Valid Sub-Pen CertGrant g1 issued by d2 for sub1 succeeds!
    let good_grant = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: h1.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &d2.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &h1.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(good_grant, None).unwrap();

    // ACME hijack rejections: cross-pen, short share, `--`, dot, reserved, root scope, cross-subpen!
    for (label, salt) in [
        ("app1--sub1--pen2", Some(salt1)), // cross-pen
        ("ab--sub1--pen1", Some(salt1)),   // len(share) < 3
        ("x--y--sub1--pen1", Some(salt1)), // double dash
        ("a.b--sub1--pen1", Some(salt1)),  // dot
        ("home--sub1--pen1", Some(salt1)), // reserved
        ("app1--pen1", None),              // root share using subpen grant
        ("app1--sub2--pen1", Some(salt2)), // cross-subpen
        ("app1--sub1--pen1", Some(salt2)), // wrong salt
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
                        scope_salt: salt,
                    },
                    TEST_GRANT_EXPIRY_UNIX - 1,
                )
                .is_err(),
            "expected ACME check to reject {label:?}"
        );
    }

    // RevokeGrant immediately kills ACME validation!
    let rev_g1 = fx.sign_next(
        &d2.sk,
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
                    share_label: "app1--sub1--pen1",
                    grant_id: g1,
                    host_pubkey: h1.pk,
                    scope_salt: Some(salt1),
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 6 (`testAlgFloorDowngradeRelinkAndRetentionExpiryTest`):
/// `RaiseAlgFloor` recovery-lockout guard + weak-key/sig rejection + Owner-only `Relink` +
/// 30-day retention expiry + monotonic algorithm floor carry-forward across `RotateOwner`.
#[test]
fn quint_06_alg_floor_downgrade_relink_and_retention_expiry() {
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

    // Also test rolling back BEFORE RaiseAlgFloor (seq 2, still retained before GC!) carries forward floor=2!
    let mut clone_before_gc = fx.state.clone();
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
    let mut rev_d1 = BTreeSet::new();
    rev_d1.insert(fx.d1.pk);
    let rb_to_2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.entry_hash(2).unwrap(),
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
            rollback_to_seq: 2,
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
                *fx.state.entry_hash(2).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    clone_before_gc
        .apply_entry_with_verifier(rb_to_2.clone(), None, &verifier)
        .unwrap();
    // Floor MUST NOT downgrade to 1 even though snap(2) had floor=1!
    assert_eq!(clone_before_gc.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    assert_eq!(clone_before_gc.min_wrap_alg(), WrapAlg::ReservedHybridTier2);
    clone_before_gc.check_invariants().unwrap();

    // seq 5: EmitCheckpoint -> advance 31 days -> GC -> rollback to expired seq 2 REJECTED -> seq 5 SUCCEEDS!
    let (cp_entry, cp_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::HybridEd25519MlDsa65);
    fx.state
        .apply_entry_with_verifier(cp_entry, Some(cp_blob), &verifier)
        .unwrap();
    fx.state.advance_day(31);
    fx.state.gc_expired_archive();

    assert!(matches!(
        fx.state.apply_entry_with_verifier(rb_to_2, None, &verifier),
        Err(DagError::RollbackRejected(_))
    ));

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
    let rb_to_5 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 6,
        prev_hash: fx.state.entry_hash(5).unwrap(),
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
            rollback_to_seq: 5,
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
                *fx.state.entry_hash(5).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state
        .apply_entry_with_verifier(rb_to_5, None, &verifier)
        .unwrap();
    assert_eq!(fx.state.owner_epoch(), 2);
    assert_eq!(fx.state.min_sig_alg(), SigAlg::HybridEd25519MlDsa65);
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 7 (`testRotateOwnerNeverResurrectsGcCheckpointTest`):
/// Reconstructibility guard rejects rolling back to a spine `RotateRecoveryKey` at seq 3
/// whose snapshot depends on a >30d GC'd Checkpoint #1 at seq 2, while allowing pinning
/// directly at finalized Checkpoint #2 at seq 4!
#[test]
fn quint_07_rotate_owner_never_resurrects_gc_checkpoint() {
    let mut fx = PenFixture::new_v2();

    // seq 2: EmitCheckpoint #1
    let (cp1_entry, cp1_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp1_entry, Some(cp1_blob)).unwrap();

    // seq 3: RotateRecoveryKey -> rec2 (spine op; snap[3] references cp1 at seq 2)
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

    // seq 4: EmitCheckpoint #2 (compacts seq 2!)
    let (cp2_entry, cp2_blob) = fx.make_checkpoint(&fx.owner_sk, SigAlg::Ed25519);
    fx.state.apply_entry(cp2_entry, Some(cp2_blob)).unwrap();

    // Advance 42 days (>30d) and run GC -> seq 2 snapshot is purged!
    fx.state.advance_day(42);
    fx.state.gc_expired_archive();
    assert!(!fx.state.has_snapshot(2));
    assert!(fx.state.has_snapshot(3)); // spine op retained
    assert!(fx.state.has_snapshot(4)); // active Checkpoint #2 retained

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

    // Rolling back to seq 3 would resurrect GC'd Checkpoint #1 at seq 2 -> REJECTED!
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
            rollback_to_seq: 3,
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

    // Pinning canonical finalized Checkpoint #2 at seq 4 -> SUCCEEDS!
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
            rollback_to_seq: 4,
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
            scope: CertGrantScope::RootPen,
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
                scope_salt: None,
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
/// guard, duplicate EK rejection, and Sub-Pen scope commit immutability.
#[test]
fn quint_09_neg_strict_v2_alg_floor_duplicate_ek_and_commit_immutability() {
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

    // GrantSubPenAdmin establishes dns_scope_commit; second grant cannot overwrite it!
    let sub1 = SubPenId::generate().unwrap();
    let c1 = compute_dns_scope_commit(&fx.group_id, "sub1", &ScopeSalt([0x01; 32])).unwrap();
    let c2 = compute_dns_scope_commit(&fx.group_id, "sub1", &ScopeSalt([0x02; 32])).unwrap();
    let g_first = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
            dns_scope_commit: c1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &d2.pk,
                &c1,
            ),
        }),
    );
    fx.state.apply_entry(g_first, None).unwrap();

    let g_overwrite = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: fx.d1.pk,
            dns_scope_commit: c2,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &fx.d1.pk,
                &c2,
            ),
        }),
    );
    assert!(fx.state.apply_entry(g_overwrite, None).is_err());

    // Owner demotes d2 via RevokeSubPenAdmin, then removes d2 via SubPenRemoveMember.
    let demote = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::RevokeSubPenAdmin(RevokeSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
        }),
    );
    fx.state.apply_entry(demote, None).unwrap();
    assert!(!fx.state.is_subpen_admin_active(&d2.pk, &sub1));

    // Demoted d2 can no longer add members.
    let unauthorized_add = fx.sign_next(
        &d2.sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: fx.d1.pk,
        }),
    );
    assert!(matches!(
        fx.state.apply_entry(unauthorized_add, None),
        Err(DagError::Unauthorized(_))
    ));

    // Now that d2 is no longer a SubPenAdmin, Owner can remove d2 from Sub-Pen members.
    let rm_member = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
        }),
    );
    fx.state.apply_entry(rm_member, None).unwrap();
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

    // Non-monotonic gmk_epoch = 1 (must be max_seen_gmk_epoch + 1 = 2)!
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
            rollback_to_seq: 2,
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
            rollback_to_seq: 2,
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
            rollback_to_seq: 2,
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
            scope: CertGrantScope::RootPen,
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
                scope_salt: None,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("active root grant succeeds");

    // Roll back before e3 (to seq 2) via RotateOwner.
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
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        2,
        2,
        3,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let rb_ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 3,
        prev_hash: fx.state.entry_hash(2).unwrap(),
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
            rollback_to_seq: 2,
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
                2,
                *fx.state.entry_hash(2).unwrap().as_bytes(),
                test_now_unix(),
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(rb_ro, None).unwrap();

    // Replaying rolled-back `root_g` MUST be rejected (`ever_grants` preserved across rollback)!
    let replay_grant = fx.sign_next(
        &own2_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: root_g,
            host_pubkey: h1.pk,
            scope: CertGrantScope::RootPen,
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
            scope: CertGrantScope::RootPen,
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
                    scope_salt: None,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    fx.state.check_invariants().unwrap();
}

/// Quint Scenario 13 (`testSetDeviceHostAndBatchRevokeAndCommitOwnerEkTest`):
/// End-to-end mirror of v0.2.2 Quint spec covering one-shot `CommitOwnerEk`, `SetDeviceHost`
/// enable/disable with atomic RootPen + SubPen grant revocation & `SignedHostShares` gating,
/// Sub-Pen non-escalation on enable, atomic batch `RevokeDevice`, and last-device guard.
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

    // 2. Add client devices d2 and d3, establish sub1, and test SetDeviceHost guards.
    let d2 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let d3 = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let e_add_d2 = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(e_add_d2, None).unwrap();
    let e_add_d3 = fx.make_add_device(&fx.owner_sk, &d3, false, SigAlg::Ed25519);
    fx.state.apply_entry(e_add_d3, None).unwrap();

    let sub1 = SubPenId::generate().unwrap();
    let salt1 = ScopeSalt::generate().unwrap();
    let commit1 = compute_dns_scope_commit(&fx.group_id, "sub1", &salt1).unwrap();
    let e_sp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: fx.d1.pk,
            dns_scope_commit: commit1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &fx.d1.pk,
                &commit1,
            ),
        }),
    );
    fx.state.apply_entry(e_sp, None).unwrap();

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

    // Owner enables d2 as host -> NEVER grants Sub-Pen membership/admin/grants.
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
    assert!(!fx.state.subpen_members()[&sub1].contains(&d2.pk));
    assert!(!fx.state.subpen_admins()[&sub1].contains(&d2.pk));

    // Add d2 explicitly to sub1 before issuing a Sub-Pen grant (S3).
    let e_add_d2_sp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
        }),
    );
    fx.state.apply_entry(e_add_d2_sp, None).unwrap();

    // Issue RootPen + SubPen grants for d2 and verify SignedHostShares accepted.
    let g_root = GrantId::generate().unwrap();
    let e_g_root = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: d2.pk,
            scope: CertGrantScope::RootPen,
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

    let g_sub = GrantId::generate().unwrap();
    let e_g_sub = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_sub,
            host_pubkey: d2.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_sub,
                &d2.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e_g_sub, None).unwrap();

    let shares_payload = HostSharesPayload {
        group_id: fx.group_id,
        host_pubkey: d2.pk,
        gmk_epoch: fx.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "app1".to_owned(),
            subpen_slug: None,
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            game_proto: None,
            default_port: None,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&fx.gmk, &d2.sk, &shares_payload).unwrap();
    assert_eq!(
        fx.state
            .verify_host_shares(&fx.gmk, &signed_shares)
            .unwrap(),
        shares_payload
    );

    // Disable host role on d2 -> atomically revokes BOTH grants and rejects SignedHostShares!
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
    assert!(!fx.state.active_grants().contains_key(&g_sub));
    assert!(fx.state.revoked_grants().contains(&g_root));
    assert!(fx.state.revoked_grants().contains(&g_sub));
    assert!(matches!(
        fx.state.verify_host_shares(&fx.gmk, &signed_shares),
        Err(DagError::Unauthorized(_))
    ));

    // Atomic batch RevokeDevice(d2 + d3) in one GMK rotation, then reject revoking last device d1.
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = fx.state.max_seen_gmk_epoch() + 1;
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
            scope: CertGrantScope::RootPen,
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
            subpen_slug: None,
            kind: HostShareKind::Web,
            display_name: Some("App 1".to_owned()),
            game_proto: None,
            default_port: None,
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
        scope_salt: None,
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

/// Quint D-100 (`testDeletePenRollbackByRotateOwnerTest`):
/// `RotateOwner` rejects rolling back onto a `pending_delete` snapshot and succeeds on an
/// earlier snapshot, clearing `pending_delete`.
#[test]
fn quint_d100_delete_pen_rollback_by_rotate_owner() {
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

    let make_rotate = |fx: &PenFixture, rb_seq: u64| {
        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let own2_pk = own2_sk.public_key();
        let gmk2 = Gmk::generate().unwrap();
        let new_owner_epoch = fx.state.owner_epoch() + 1;
        let new_gmk_epoch = fx.state.max_seen_gmk_epoch() + 1;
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
            rb_seq + 1,
            &fx.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let mut rev = BTreeSet::new();
        rev.insert(fx.d1.pk);
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: rb_seq + 1,
            prev_hash: fx.state.entry_hash(rb_seq).unwrap(),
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
                rollback_to_seq: rb_seq,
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
                    rb_seq,
                    *fx.state.entry_hash(rb_seq).unwrap().as_bytes(),
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&fx.rec_bundle.sk_recovery)
        .unwrap()
    };

    // Rolling back to seq 3 (pending-delete snapshot) MUST be rejected.
    let bad_rb = make_rotate(&fx, 3);
    assert!(matches!(
        fx.state.apply_entry(bad_rb, None),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(fx.state.is_pending_delete());

    // Rolling back to seq 2 (pre-delete snapshot) succeeds and clears pending_delete.
    let ok_rb = make_rotate(&fx, 2);
    fx.state.apply_entry(ok_rb, None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert_eq!(fx.state.pending_delete_seq(), None);
    assert_eq!(fx.state.pending_delete_requested_at_unix(), None);
    assert_eq!(fx.state.owner_epoch(), 2);
    assert!(fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&fx.d1.pk));
    fx.state.check_invariants().unwrap();
}

/// Quint D-100 (`testSelfRevokeDeviceLastDeviceTest`):
/// `SelfRevokeDevice` rejects owner/recovery/other-device/wrap_alg, cleans Sub-Pen state,
/// bypasses the last-device guard leaving `active_devices` empty, does not rotate `GMK`,
/// and satisfies `check_invariants()`.
#[test]
fn quint_d100_self_revoke_device_last_device_and_auth() {
    let mut fx = PenFixture::new_v2();
    let other = TestDevice::new(SigAlg::Ed25519, WrapAlg::X25519MlKem768);
    let sp_id = SubPenId([0x77; 16]);
    let salt = ScopeSalt([0x88; 32]);
    let commit = compute_dns_scope_commit(&fx.group_id, "team1", &salt).unwrap();

    // Grant d1 SubPenAdmin so we verify full Sub-Pen cleanup on SelfRevokeDevice.
    let e_sp = fx.sign_next(
        &fx.owner_sk,
        SigAlg::Ed25519,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sp_id,
            device_pubkey: fx.d1.pk,
            dns_scope_commit: commit,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sp_id,
                &fx.d1.pk,
                &commit,
            ),
        }),
    );
    fx.state.apply_entry(e_sp, None).unwrap();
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
    assert!(
        !fx.state
            .subpen_members()
            .get(&sp_id)
            .is_some_and(|s| s.contains(&fx.d1.pk))
    );
    assert!(
        !fx.state
            .subpen_admins()
            .get(&sp_id)
            .is_some_and(|s| s.contains(&fx.d1.pk))
    );
    assert!(
        !fx.state
            .subpen_admin_delegations()
            .contains_key(&(sp_id, fx.d1.pk))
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

/// Verifies `reconstruct_snapshot_at` replays `DeletePen`, `CancelDelete`, and
/// `SelfRevokeDevice` accurately after hot-cache snapshot eviction.
#[test]
fn quint_d100_snapshot_reconstruction_across_delete_and_self_revoke() {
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

    // Push > MAX_IN_MEMORY_SNAPSHOTS checkpoints so seqs 3, 4, 5 are evicted from hot cache.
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
        fx.state.apply_entry(entry, Some(blob)).unwrap();
    }
    assert!(!fx.state.has_snapshot(3));
    assert!(!fx.state.has_snapshot(4));
    assert!(!fx.state.has_snapshot(5));

    let make_rotate = |fx: &PenFixture, rb_seq: u64| {
        let own2_sk = Ed25519SecretKey::generate().unwrap();
        let own2_pk = own2_sk.public_key();
        let gmk2 = Gmk::generate().unwrap();
        let new_owner_epoch = fx.state.owner_epoch() + 1;
        let new_gmk_epoch = fx.state.max_seen_gmk_epoch() + 1;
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
            rb_seq + 1,
            &fx.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: rb_seq + 1,
            prev_hash: fx.state.entry_hash(rb_seq).unwrap(),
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
                rollback_to_seq: rb_seq,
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
                    rb_seq,
                    *fx.state.entry_hash(rb_seq).unwrap().as_bytes(),
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&fx.rec_bundle.sk_recovery)
        .unwrap()
    };

    // Reconstructed seq 3 MUST be recognized as pending_delete and rejected.
    assert!(matches!(
        fx.state.apply_entry(make_rotate(&fx, 3), None),
        Err(DagError::RollbackRejected(_))
    ));
    // Reconstructed seq 5 replays DeletePen -> CancelDelete -> SelfRevokeDevice(d2),
    // so d2 MUST be revoked and pending_delete MUST be false.
    fx.state.apply_entry(make_rotate(&fx, 5), None).unwrap();
    assert!(!fx.state.is_pending_delete());
    assert!(!fx.state.active_devices().contains_key(&d2.pk));
    assert!(fx.state.revoked_pubkeys().contains(&d2.pk));
    fx.state.check_invariants().unwrap();
}
