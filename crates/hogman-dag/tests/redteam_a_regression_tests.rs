//! Regression tests for Red Team A findings in `hogman-dag`:
//! - A-H1: `CertGrant.issuer_pubkey` tracking, CheckpointBlob round-trip, and revocation enforcement
//! - A-C2: `AuthorityState::from_spine_and_checkpoint` cold-start reconstruction after 30d GC
//! - A-M1: Complete algorithm support enforcement across all ops (cannot brick V2.0 pen)
//! - A-M2: Canonical ordering & uniqueness on `CheckpointBlob` and `DirectorySnapshot`
//! - A-L1: CBOR parser recursion limit prevents stack overflow on deeply nested input

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use hogman_dag::acme_proof::{
    KeyRotationProof, sign_acme_owner_rotate, sign_acme_recovery_rotate, sign_acme_root_grant,
    sign_acme_subpen_delegation, sign_acme_subpen_grant, verify_acme_owner_rotate,
    verify_acme_subpen_delegation, verify_acme_subpen_grant,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;
use hogman_dag::cbor::{
    CanonicalCbor, MAX_CBOR_DEPTH, cbor_bytes, cbor_text, cbor_u64, decode_canonical_value,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys,
};
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, Gmk, GrantId, GroupId,
    HybridKemKeyPair, MemberProfile, ScopeSalt, ShareDefinition, SigAlg, SubPenId, SubPenProfile,
    WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_dag::log::{
    AddDeviceOp, CertGrant, CertGrantScope, CheckpointBlob, EmitCheckpointOp, GenesisOp,
    GrantSubPenAdminOp, IssueCertGrantOp, LogOp, RaiseAlgFloorOp, RelinkOp, RevokeDeviceOp,
    RevokeSubPenAdminOp, RotateOwnerOp, RotateRecoveryKeyOp, SignedLogEntry, SubPenAddMemberOp,
    UnsignedLogEntry,
};
use hogman_dag::names::compute_dns_scope_commit;
use hogman_dag::recovery::GeneratedRecoveryBundle;
use hogman_dag::state::{AcmeGrantCheck, AuthorityState, EntryVerifier, StrictV2Verifier};
use hogman_dag::{DagError, PROTOCOL_VERSION, Result};

struct TestDevice {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    kp: HybridKemKeyPair,
}

impl TestDevice {
    fn new(wrap_alg: WrapAlg) -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate_with_alg(wrap_alg).unwrap();
        Self { sk, pk, kp }
    }
}

/// Test verifier that permits higher algorithm tiers (for testing mixed/upgrade edge cases).
struct PermissiveAgilityVerifier;

impl EntryVerifier for PermissiveAgilityVerifier {
    fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> Result<EntryHash> {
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
            co_pk.verify_strict(hash.as_bytes(), co_sig)?;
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

struct PenHarness {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    genesis: SignedLogEntry,
    state: AuthorityState,
}

impl PenHarness {
    fn new_v2() -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let d1 = TestDevice::new(WrapAlg::X25519MlKem768);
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

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        Self {
            group_id,
            owner_sk,
            rec_bundle,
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

    fn make_add_device(
        &self,
        signer_sk: &Ed25519SecretKey,
        dev: &TestDevice,
        is_host: bool,
        key_alg: SigAlg,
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
            signer_sk,
            Some(ek.wrap_alg),
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev.pk,
                device_key_alg: key_alg,
                device_ek: ek,
                device_pop: pop,
                is_host,
                device_wrap: wrap,
            })),
        )
    }

    fn make_revoke_device(
        &mut self,
        signer_sk: &Ed25519SecretKey,
        target: Ed25519PublicKey,
    ) -> SignedLogEntry {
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
            &signer_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        self.gmk = new_gmk;
        self.sign_next(
            signer_sk,
            Some(self.state.ek_recovery().wrap_alg),
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: new_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: BTreeSet::new(),
            })),
        )
    }

    fn make_checkpoint(&self, signer_sk: &Ed25519SecretKey) -> (SignedLogEntry, CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let blob_hash = blob.blob_hash().unwrap();
        let entry = self.sign_next(
            signer_sk,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob_hash,
            }),
        );
        (entry, blob)
    }
}

/// A-H1: `CertGrant.issuer_pubkey` is populated from `entry.body.author`,
/// round-trips across `CheckpointBlob`, and revoking a Sub-Pen Admin (or rotating
/// owner) immediately invalidates grants issued by that revoked authority.
#[test]
fn redteam_a_h1_cert_grant_issuer_pubkey_enforced_and_persisted() {
    let mut fx = PenHarness::new_v2();
    let admin = TestDevice::new(WrapAlg::X25519MlKem768);
    let host = TestDevice::new(WrapAlg::X25519MlKem768);

    let e2 = fx.make_add_device(&fx.owner_sk, &admin, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();
    let e3 = fx.make_add_device(&fx.owner_sk, &host, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    let sub1 = SubPenId::generate().unwrap();
    let salt1 = ScopeSalt::generate().unwrap();
    let commit1 = compute_dns_scope_commit(&fx.group_id, "eng", &salt1).unwrap();
    let e4 = fx.sign_next(
        &fx.owner_sk,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: admin.pk,
            dns_scope_commit: commit1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &admin.pk,
                &commit1,
            ),
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // Add host to sub1 before issuing Sub-Pen CertGrants (S3).
    let e4b = fx.sign_next(
        &admin.sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: host.pk,
        }),
    );
    fx.state.apply_entry(e4b, None).unwrap();

    // Admin issues g_admin; Owner issues g_owner_sub and g_owner_root.
    let g_admin = GrantId::generate().unwrap();
    let e5 = fx.sign_next(
        &admin.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_admin,
            host_pubkey: host.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &admin.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_admin,
                &host.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e5, None).unwrap();
    assert_eq!(fx.state.active_grants()[&g_admin].issuer_pubkey, admin.pk);

    let g_owner_sub = GrantId::generate().unwrap();
    let e6 = fx.sign_next(
        &fx.owner_sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_owner_sub,
            host_pubkey: host.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_owner_sub,
                &host.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e6, None).unwrap();
    assert_eq!(
        fx.state.active_grants()[&g_owner_sub].issuer_pubkey,
        fx.owner_sk.public_key()
    );

    let g_root = GrantId::generate().unwrap();
    let e7 = fx.sign_next(
        &fx.owner_sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: host.pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_root_grant(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g_root,
                &host.pk,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e7, None).unwrap();
    assert_eq!(
        fx.state.active_grants()[&g_root].issuer_pubkey,
        fx.owner_sk.public_key()
    );

    // Emit checkpoint and verify issuer_pubkey round-trips via canonical CBOR.
    let (cp_entry, cp_blob) = fx.make_checkpoint(&fx.owner_sk);
    let cp_cbor = cp_blob.to_canonical_cbor().unwrap();
    let decoded_blob = CheckpointBlob::from_canonical_cbor(&cp_cbor).unwrap();
    assert_eq!(decoded_blob, cp_blob);
    assert_eq!(decoded_blob.active_grants[&g_admin].issuer_pubkey, admin.pk);
    assert_eq!(
        decoded_blob.active_grants[&g_root].issuer_pubkey,
        fx.owner_sk.public_key()
    );
    fx.state
        .apply_entry(cp_entry.clone(), Some(cp_blob.clone()))
        .unwrap();

    // All three grants succeed before revocation.
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--eng--pen1",
                grant_id: g_admin,
                host_pubkey: host.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("admin grant active");
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--eng--pen1",
                grant_id: g_owner_sub,
                host_pubkey: host.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("owner subpen grant active");

    // Revoke SubPenAdmin `admin`: g_admin MUST immediately fail, while g_owner_sub stays valid!
    let e_rev_admin = fx.sign_next(
        &fx.owner_sk,
        None,
        LogOp::RevokeSubPenAdmin(RevokeSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: admin.pk,
        }),
    );
    fx.state.apply_entry(e_rev_admin.clone(), None).unwrap();

    assert!(matches!(
        fx.state.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--eng--pen1",
                grant_id: g_admin,
                host_pubkey: host.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        ),
        Err(DagError::Unauthorized(_))
    ));
    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--eng--pen1",
                grant_id: g_owner_sub,
                host_pubkey: host.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("owner-issued subpen grant remains valid");

    // RotateOwner pinning at current head invalidates grants issued by retired pk_owner!
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = fx.state.max_seen_gmk_epoch() + 1;
    let kc = compute_key_commit(&fx.group_id, 2, new_gmk_epoch, &new_gmk);
    let rec_wrap = wrap_gmk(
        &new_gmk,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        new_gmk_epoch,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir = encrypt_directory(
        &new_gmk,
        &fx.group_id,
        2,
        new_gmk_epoch,
        fx.state.head_seq() + 1,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let ro = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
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
            rollback_to_seq: fx.state.head_seq(),
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: new_gmk_epoch,
            key_commit: kc,
            recovery_wrap: rec_wrap,
            directory: dir,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                fx.state.head_seq(),
                *fx.state.head_hash().as_bytes(),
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
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(ro, None).unwrap();

    assert!(matches!(
        fx.state.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--pen1",
                grant_id: g_root,
                host_pubkey: host.pk,
                scope_salt: None,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        ),
        Err(DagError::Unauthorized(_))
    ));
}

/// A-C2: Cold-start reconstruction via `AuthorityState::from_spine_and_checkpoint`
/// succeeds when pre-checkpoint non-spine rows have been GC'd, matches full replay
/// state exactly, enforces all spine & blob checks, and rejects tampered inputs.
#[test]
fn redteam_a_c2_cold_start_from_spine_and_checkpoint_after_gc() {
    let mut fx = PenHarness::new_v2();
    let admin = TestDevice::new(WrapAlg::X25519MlKem768);
    let host = TestDevice::new(WrapAlg::X25519MlKem768);
    let d3 = TestDevice::new(WrapAlg::X25519MlKem768);
    let d4 = TestDevice::new(WrapAlg::X25519MlKem768);
    let d5 = TestDevice::new(WrapAlg::X25519MlKem768);

    // seq 2..5: non-spine ops (will be GC'd before checkpoint!)
    let e2 = fx.make_add_device(&fx.owner_sk, &admin, false, SigAlg::Ed25519);
    fx.state.apply_entry(e2, None).unwrap();
    let e3 = fx.make_add_device(&fx.owner_sk, &host, true, SigAlg::Ed25519);
    fx.state.apply_entry(e3, None).unwrap();

    let sub1 = SubPenId::generate().unwrap();
    let salt1 = ScopeSalt::generate().unwrap();
    let commit1 = compute_dns_scope_commit(&fx.group_id, "ops", &salt1).unwrap();
    let e4 = fx.sign_next(
        &fx.owner_sk,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: admin.pk,
            dns_scope_commit: commit1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &fx.owner_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &admin.pk,
                &commit1,
            ),
        }),
    );
    fx.state.apply_entry(e4, None).unwrap();

    // Add host to sub1 before issuing Sub-Pen CertGrant g1 (S3).
    let e4b = fx.sign_next(
        &admin.sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: host.pk,
        }),
    );
    fx.state.apply_entry(e4b, None).unwrap();

    let g1 = GrantId::generate().unwrap();
    let e5 = fx.sign_next(
        &admin.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g1,
            host_pubkey: host.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &admin.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g1,
                &host.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e5, None).unwrap();

    // SPINE OP RotateRecoveryKey (must survive GC!)
    let rot_rec_seq = fx.state.head_seq() + 1;
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let gmk_ep2 = fx.state.max_seen_gmk_epoch() + 1;
    let kc2 = compute_key_commit(&fx.group_id, 1, gmk_ep2, &gmk2);
    let rec2_wrap = wrap_gmk(
        &gmk2,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        gmk_ep2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir2 = encrypt_directory(
        &gmk2,
        &fx.group_id,
        1,
        gmk_ep2,
        rot_rec_seq,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (e6_owner_sig, e6_old_rec_sig) = sign_acme_recovery_rotate(
        &fx.owner_sk,
        &fx.rec_bundle.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let e6_rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: rot_rec_seq,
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
            gmk_epoch: gmk_ep2,
            key_commit: kc2,
            recovery_wrap: rec2_wrap,
            directory: dir2,
            ns1_recovery_rotate_owner_sig: e6_owner_sig,
            ns1_recovery_rotate_old_sig: e6_old_rec_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                1,
                2,
                fx.state.head_seq(),
                *fx.state.head_hash().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
        })),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    fx.state.apply_entry(e6_rot_rec.clone(), None).unwrap();
    fx.gmk = gmk2;

    // seq 7: non-spine AddDevice(d3) (will be GC'd)
    let e7 = fx.make_add_device(&fx.owner_sk, &d3, false, SigAlg::Ed25519);
    fx.state.apply_entry(e7, None).unwrap();

    // SPINE OP RotateOwner (signed by rec2, installs own2, revokes d3!)
    let rb_seq = fx.state.head_seq();
    let rot_own_seq = rb_seq + 1;
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let gmk_ep3 = fx.state.max_seen_gmk_epoch() + 1;
    let kc3 = compute_key_commit(&fx.group_id, 2, gmk_ep3, &gmk3);
    let rec3_wrap = wrap_gmk(
        &gmk3,
        &rec2.ek_recovery,
        &fx.group_id,
        2,
        gmk_ep3,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir3 = encrypt_directory(
        &gmk3,
        &fx.group_id,
        2,
        gmk_ep3,
        rot_own_seq,
        &rec2.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let mut rev_d3 = BTreeSet::new();
    rev_d3.insert(d3.pk);
    let e8_rot_own = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: rot_own_seq,
        prev_hash: fx.state.head_hash(),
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
            rollback_to_seq: rb_seq,
            revoked_device_pubkeys: rev_d3,
            gmk_epoch: gmk_ep3,
            key_commit: kc3,
            recovery_wrap: rec3_wrap,
            directory: dir3,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                2,
                2,
                rb_seq,
                *fx.state.head_hash().as_bytes(),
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
    .sign(&rec2.sk_recovery)
    .unwrap();
    fx.state.apply_entry(e8_rot_own.clone(), None).unwrap();
    fx.gmk = gmk3;

    // seq 9: non-spine AddDevice(d4) (will be GC'd)
    let e9 = fx.make_add_device(&own2_sk, &d4, false, SigAlg::Ed25519);
    fx.state.apply_entry(e9, None).unwrap();

    // seq 10..11: own2 refreshes SubPenAdmin delegation & admin issues epoch-2 grant g2
    // (proving both pre-rotation epoch-1 grant rejection AND epoch-2 proof bundle persistence across GC!)
    let e10_redel = fx.sign_next(
        &own2_sk,
        None,
        LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: sub1,
            device_pubkey: admin.pk,
            dns_scope_commit: commit1,
            ns1_delegation_sig: sign_acme_subpen_delegation(
                &own2_sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &sub1,
                &admin.pk,
                &commit1,
            ),
        }),
    );
    fx.state.apply_entry(e10_redel, None).unwrap();

    let g2 = GrantId::generate().unwrap();
    let e11_g2 = fx.sign_next(
        &admin.sk,
        None,
        LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g2,
            host_pubkey: host.pk,
            scope: CertGrantScope::SubPen {
                subpen_id: sub1,
                dns_scope_commit: commit1,
            },
            expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
            ns1_grant_sig: sign_acme_subpen_grant(
                &admin.sk,
                &fx.group_id,
                fx.state.owner_epoch(),
                &g2,
                &host.pk,
                &commit1,
                TEST_GRANT_EXPIRY_UNIX,
            ),
        }),
    );
    fx.state.apply_entry(e11_g2, None).unwrap();

    // seq 12: EmitCheckpoint
    let (e10_cp, cp10_blob) = fx.make_checkpoint(&own2_sk);
    let cp_seq = e10_cp.body.seq;
    fx.state
        .apply_entry(e10_cp.clone(), Some(cp10_blob.clone()))
        .unwrap();

    // seq 13..14: post-checkpoint tail entries
    let e11 = fx.make_add_device(&own2_sk, &d5, false, SigAlg::Ed25519);
    fx.state.apply_entry(e11.clone(), None).unwrap();
    let e12 = fx.make_revoke_device(&own2_sk, d4.pk);
    fx.state.apply_entry(e12.clone(), None).unwrap();

    let genesis_hash = fx.state.genesis_hash();
    let genesis_pk_owner = fx.state.genesis_pk_owner();
    let full_spine = vec![fx.genesis.clone(), e6_rot_rec.clone(), e8_rot_own.clone()];
    // Simulate >30d GC: reconstruct strictly from Genesis + spine [seq 6, seq 8] + checkpoint + tail!
    let mut cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &full_spine,
        Some(&e10_cp),
        Some(&cp10_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[(e11.clone(), None), (e12.clone(), None)],
    )
    .expect("cold-start reconstruction must succeed");
    cold.check_invariants().unwrap();
    assert_eq!(cold.prefix_chain_hash(), fx.state.prefix_chain_hash());

    // Exact state parity with full replay!
    assert_eq!(cold.head_seq(), fx.state.head_seq());
    assert_eq!(cold.head_hash(), fx.state.head_hash());
    assert_eq!(cold.owner_epoch(), fx.state.owner_epoch());
    assert_eq!(cold.pk_owner(), fx.state.pk_owner());
    assert_eq!(cold.recovery_epoch(), fx.state.recovery_epoch());
    assert_eq!(cold.pk_recovery(), fx.state.pk_recovery());
    assert_eq!(cold.ek_recovery(), fx.state.ek_recovery());
    assert_eq!(cold.enc_dk_recovery(), fx.state.enc_dk_recovery());
    assert_eq!(cold.gmk_epoch(), fx.state.gmk_epoch());
    assert_eq!(cold.max_seen_gmk_epoch(), fx.state.max_seen_gmk_epoch());
    assert_eq!(cold.key_commit(), fx.state.key_commit());
    assert_eq!(cold.active_devices(), fx.state.active_devices());
    assert_eq!(cold.revoked_pubkeys(), fx.state.revoked_pubkeys());
    assert_eq!(cold.subpen_members(), fx.state.subpen_members());
    assert_eq!(cold.subpen_admins(), fx.state.subpen_admins());
    assert_eq!(cold.subpen_commits(), fx.state.subpen_commits());
    assert_eq!(cold.active_grants(), fx.state.active_grants());
    assert_eq!(cold.revoked_grants(), fx.state.revoked_grants());
    assert_eq!(cold.active_grants()[&g1].issuer_pubkey, admin.pk);

    // Pre-rotation epoch-1 grant g1 is rejected under owner_epoch=2 (#4322 #3).
    assert!(matches!(
        cold.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "svc--ops--pen1",
                grant_id: g1,
                host_pubkey: host.pk,
                scope_salt: Some(salt1),
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        ),
        Err(DagError::Unauthorized(_))
    ));

    // Epoch-2 grant g2 succeeds on cold-started state AND yields a verifiable zero-CBOR ns1 proof bundle!
    cold.verify_acme_grant_at(
        &AcmeGrantCheck {
            group_id: fx.group_id,
            bound_pen_slug: "pen1",
            share_label: "svc--ops--pen1",
            grant_id: g2,
            host_pubkey: host.pk,
            scope_salt: Some(salt1),
        },
        TEST_GRANT_EXPIRY_UNIX - 1,
    )
    .expect("reconstructed epoch-2 ACME grant valid");
    let proof = cold.acme_grant_proof_bundle(&g2).expect("proof bundle");
    assert_eq!(proof.owner_epoch, 2);
    assert_eq!(proof.recovery_epoch, 2);
    assert_eq!(proof.genesis_pk_owner, fx.owner_sk.public_key());
    assert_eq!(proof.genesis_pk_recovery, fx.rec_bundle.pk_recovery);
    assert_eq!(proof.pk_owner, own2_sk.public_key());
    assert_eq!(proof.pk_recovery, rec2.pk_recovery);
    assert_eq!(proof.issuer_pubkey, admin.pk);
    assert_eq!(proof.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(proof.subpen_id, Some(sub1));
    assert_eq!(proof.key_rotations.len(), 2);
    proof
        .verify_unpinned_no_rollback_protection(
            &fx.group_id,
            &g2,
            &host.pk,
            Some(&commit1),
            Some(TEST_GRANT_EXPIRY_UNIX - 1),
        )
        .expect("full Genesis-anchored proof bundle verifies after cold-start GC");
    let KeyRotationProof::Owner { recovery_sig, .. } = &proof.key_rotations[1] else {
        panic!("expected Owner rotation at index 1");
    };
    verify_acme_owner_rotate(
        &proof.pk_recovery,
        &fx.group_id,
        proof.owner_epoch,
        &proof.pk_owner,
        recovery_sig,
    )
    .expect("verify ns1 owner rotate sig");
    verify_acme_subpen_delegation(
        &proof.pk_owner,
        &fx.group_id,
        proof.owner_epoch,
        &sub1,
        &proof.issuer_pubkey,
        &commit1,
        &proof.delegation_sig.expect("delegation sig"),
    )
    .expect("verify ns1 delegation sig");
    verify_acme_subpen_grant(
        &proof.issuer_pubkey,
        &fx.group_id,
        proof.owner_epoch,
        &g2,
        &host.pk,
        &commit1,
        proof.expires_at_unix,
        &proof.grant_sig,
    )
    .expect("verify ns1 subpen grant sig");

    // Subsequent RotateOwner rolling back to checkpoint MUST succeed on cold-started state!
    let own3_sk = Ed25519SecretKey::generate().unwrap();
    let gmk4 = Gmk::generate().unwrap();
    let gmk_ep4 = cold.max_seen_gmk_epoch() + 1;
    let kc4 = compute_key_commit(&fx.group_id, 3, gmk_ep4, &gmk4);
    let rec4_wrap = wrap_gmk(
        &gmk4,
        &rec2.ek_recovery,
        &fx.group_id,
        3,
        gmk_ep4,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir4 = encrypt_directory(
        &gmk4,
        &fx.group_id,
        3,
        gmk_ep4,
        cp_seq + 1,
        &rec2.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let rb_to_cp10 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: cp_seq + 1,
        prev_hash: cold.entry_hash(cp_seq).unwrap(),
        owner_epoch: 3,
        recovery_epoch: 2,
        author: rec2.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 3,
            pk_owner_new: own3_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: cp_seq,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: gmk_ep4,
            key_commit: kc4,
            recovery_wrap: rec4_wrap,
            directory: dir4,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec2.sk_recovery,
                &fx.group_id,
                3,
                &own3_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                3,
                2,
                cp_seq,
                *cold.entry_hash(cp_seq).unwrap().as_bytes(),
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
    .sign(&rec2.sk_recovery)
    .unwrap();
    cold.apply_entry(rb_to_cp10, None)
        .expect("RotateOwner rollback to anchor checkpoint must succeed");
    cold.check_invariants().unwrap();

    // Negative tests:
    // 1. Tampered CheckpointBlob (blob_hash mismatch) -> rejected!
    let mut tampered_blob = cp10_blob.clone();
    tampered_blob.revoked_pubkeys.clear();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(&e10_cp),
            Some(&tampered_blob),
            &genesis_hash,
            &genesis_pk_owner,
            1,
            &[],
        )
        .is_err()
    );

    // 2. Omitting spine RotateOwner -> EmitCheckpoint epoch/author mismatch -> rejected!
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[fx.genesis.clone(), e6_rot_rec.clone()],
            Some(&e10_cp),
            Some(&cp10_blob),
            &genesis_hash,
            &genesis_pk_owner,
            1,
            &[],
        )
        .is_err()
    );

    // 3. Forged EmitCheckpoint signed by retired owner_sk (epoch 1) after RotateOwner -> rejected!
    let forged_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: 10,
        prev_hash: e10_cp.body.prev_hash,
        owner_epoch: 2,
        recovery_epoch: 2,
        author: fx.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: e10_cp.body.op.clone(),
    }
    .sign(&fx.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(&forged_cp),
            Some(&cp10_blob),
            &genesis_hash,
            &genesis_pk_owner,
            1,
            &[],
        )
        .is_err()
    );

    // 4. Non-spine entry passed inside spine_entries -> rejected!
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[fx.genesis.clone(), e11],
            Some(&e10_cp),
            Some(&cp10_blob),
            &genesis_hash,
            &genesis_pk_owner,
            1,
            &[],
        )
        .is_err()
    );

    // 5. Tail entry with seq <= cp_seq -> rejected!
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &full_spine,
            Some(&e10_cp),
            Some(&cp10_blob),
            &genesis_hash,
            &genesis_pk_owner,
            1,
            &[(e10_cp.clone(), Some(cp10_blob.clone()))],
        )
        .is_err()
    );
}

/// A-M1: `StrictV2Verifier` enforces algorithm support on EVERY key/floor algorithm field
/// (`Genesis`, `AddDevice`, `Relink`, `RotateOwner`, `RotateRecoveryKey`, `RaiseAlgFloor`)
/// and prevents `RaiseAlgFloor(HybridEd25519MlDsa65)` from bricking a V2.0 pen.
#[test]
fn redteam_a_m1_alg_support_checked_on_all_ops_and_cannot_brick_v2_pen() {
    // 1. Genesis with unsupported owner_key_alg / recovery_key_alg / initial_device_key_alg rejected!
    let base = PenHarness::new_v2();
    let LogOp::Genesis(orig_g) = &base.genesis.body.op else {
        unreachable!();
    };
    for field_idx in 0..3 {
        let mut g = orig_g.as_ref().clone();
        match field_idx {
            0 => g.owner_key_alg = SigAlg::HybridEd25519MlDsa65,
            1 => g.recovery_key_alg = SigAlg::HybridEd25519MlDsa65,
            2 => g.initial_device_key_alg = SigAlg::HybridEd25519MlDsa65,
            _ => unreachable!(),
        }
        let bad_gen = UnsignedLogEntry {
            op: LogOp::Genesis(Box::new(g)),
            ..base.genesis.body.clone()
        }
        .sign(&base.owner_sk)
        .unwrap();
        assert!(
            matches!(
                AuthorityState::from_genesis(bad_gen),
                Err(DagError::Crypto(_))
            ),
            "Genesis field_idx={field_idx} with unsupported SigAlg must be rejected"
        );
    }

    // 2. Even if state was constructed with upgraded owner+recovery keys under a permissive
    //    verifier, StrictV2Verifier MUST STILL reject RaiseAlgFloor(HybridEd25519MlDsa65)!
    let mut upgraded_g = orig_g.as_ref().clone();
    upgraded_g.owner_key_alg = SigAlg::HybridEd25519MlDsa65;
    upgraded_g.recovery_key_alg = SigAlg::HybridEd25519MlDsa65;
    let upgraded_gen = UnsignedLogEntry {
        op: LogOp::Genesis(Box::new(upgraded_g)),
        ..base.genesis.body.clone()
    }
    .sign(&base.owner_sk)
    .unwrap();
    let mut upgraded_state =
        AuthorityState::from_genesis_with_verifier(upgraded_gen, &PermissiveAgilityVerifier)
            .expect("permissive verifier accepts upgraded key_alg");
    let brick_attempt = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: base.group_id,
        seq: 2,
        prev_hash: upgraded_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: base.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::X25519MlKem768,
        }),
    }
    .sign(&base.owner_sk)
    .unwrap();
    assert!(matches!(
        upgraded_state.apply_entry_with_verifier(brick_attempt, None, &StrictV2Verifier),
        Err(DagError::Crypto(_))
    ));
    assert_eq!(upgraded_state.min_sig_alg(), SigAlg::Ed25519);

    // 3. AddDevice, Relink, RotateOwner, RotateRecoveryKey with unsupported key_alg rejected!
    let mut fx = PenHarness::new_v2();
    let d2 = TestDevice::new(WrapAlg::X25519MlKem768);
    let bad_add = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::HybridEd25519MlDsa65);
    assert!(matches!(
        fx.state.apply_entry(bad_add, None),
        Err(DagError::Crypto(_))
    ));

    // Add valid d2 so we can test Relink, RotateOwner, RotateRecoveryKey.
    let ok_add = fx.make_add_device(&fx.owner_sk, &d2, false, SigAlg::Ed25519);
    fx.state.apply_entry(ok_add, None).unwrap();

    // Relink with unsupported new_device_key_alg
    let d3 = TestDevice::new(WrapAlg::X25519MlKem768);
    let d3_ek = d3.kp.public_key().unwrap();
    let d3_pop = sign_device_pop(&d3.sk, &fx.group_id, &d3_ek).unwrap();
    let gmk_relink = Gmk::generate().unwrap();
    let kc_relink = compute_key_commit(&fx.group_id, 1, 2, &gmk_relink);
    let rec_wrap_relink = wrap_gmk(
        &gmk_relink,
        fx.state.ek_recovery(),
        &fx.group_id,
        1,
        2,
        &fx.state.pk_recovery(),
    )
    .unwrap();
    let dir_relink = encrypt_directory(
        &gmk_relink,
        &fx.group_id,
        1,
        2,
        3,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let bad_relink = fx.sign_next(
        &fx.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::Relink(Box::new(RelinkOp {
            old_device_pubkey: d2.pk,
            new_device_pubkey: d3.pk,
            new_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            new_device_ek: d3_ek,
            new_device_pop: d3_pop,
            is_host: false,
            gmk_epoch: 2,
            key_commit: kc_relink,
            recovery_wrap: rec_wrap_relink,
            directory: dir_relink,
        })),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_relink, None),
        Err(DagError::Crypto(_))
    ));

    // RotateRecoveryKey with unsupported pk_recovery_new_alg
    let rec2 = GeneratedRecoveryBundle::generate(&fx.group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk_rr = Gmk::generate().unwrap();
    let kc_rr = compute_key_commit(&fx.group_id, 1, 2, &gmk_rr);
    let rec_wrap_rr = wrap_gmk(
        &gmk_rr,
        &rec2.ek_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    )
    .unwrap();
    let dir_rr = encrypt_directory(
        &gmk_rr,
        &fx.group_id,
        1,
        2,
        3,
        &fx.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let (bad_rr_owner_sig, bad_rr_old_sig) = sign_acme_recovery_rotate(
        &fx.owner_sk,
        &fx.rec_bundle.sk_recovery,
        &fx.group_id,
        1,
        2,
        &rec2.pk_recovery,
    );
    let bad_rot_rec = UnsignedLogEntry {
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
            pk_recovery_new_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 2,
            key_commit: kc_rr,
            recovery_wrap: rec_wrap_rr,
            directory: dir_rr,
            ns1_recovery_rotate_owner_sig: bad_rr_owner_sig,
            ns1_recovery_rotate_old_sig: bad_rr_old_sig,
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                fx.group_id,
                1,
                2,
                fx.state.head_seq(),
                *fx.state.head_hash().as_bytes(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
        })),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rot_rec, None),
        Err(DagError::Crypto(_))
    ));

    // RotateOwner with unsupported pk_owner_new_alg
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk_ro = Gmk::generate().unwrap();
    let kc_ro = compute_key_commit(&fx.group_id, 2, 2, &gmk_ro);
    let rec_wrap_ro = wrap_gmk(
        &gmk_ro,
        fx.state.ek_recovery(),
        &fx.group_id,
        2,
        2,
        &fx.rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir_ro = encrypt_directory(
        &gmk_ro,
        &fx.group_id,
        2,
        2,
        3,
        &fx.rec_bundle.pk_recovery,
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let bad_rot_own = UnsignedLogEntry {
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
            pk_owner_new_alg: SigAlg::HybridEd25519MlDsa65,
            rollback_to_seq: 2,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: kc_ro,
            recovery_wrap: rec_wrap_ro,
            directory: dir_ro,
            ns1_rotate_sig: sign_acme_owner_rotate(
                &fx.rec_bundle.sk_recovery,
                &fx.group_id,
                2,
                &own2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &fx.rec_bundle.sk_recovery,
                fx.group_id,
                2,
                1,
                2,
                *fx.state.head_hash().as_bytes(),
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
    .sign(&fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rot_own, None),
        Err(DagError::Crypto(_))
    ));

    // Pen remains completely functional under V2.0 Ed25519!
    let d_ok = TestDevice::new(WrapAlg::X25519MlKem768);
    let e_ok = fx.make_add_device(&fx.owner_sk, &d_ok, false, SigAlg::Ed25519);
    fx.state.apply_entry(e_ok, None).unwrap();
    fx.state.check_invariants().unwrap();
}

/// A-M2: `CheckpointBlob::from_canonical_cbor` and `DirectorySnapshot::from_canonical_cbor`
/// reject out-of-order arrays, duplicate nested elements, and non-canonical round-trips.
#[test]
fn redteam_a_m2_canonical_uniqueness_checkpoint_and_directory() {
    // --- DirectorySnapshot ---
    let mut pk_a = [0u8; 32];
    let mut pk_b = [0u8; 32];
    pk_a[0] = 0x10;
    pk_b[0] = 0x20;
    let pk_a = Ed25519PublicKey(pk_a);
    let pk_b = Ed25519PublicKey(pk_b);

    let sp_a = SubPenId([0x01; 16]);
    let sp_b = SubPenId([0x02; 16]);

    let mut members = BTreeMap::new();
    members.insert(
        pk_a,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
        },
    );
    members.insert(
        pk_b,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "phone".to_owned(),
        },
    );
    let mut subpens = BTreeMap::new();
    subpens.insert(
        sp_a,
        SubPenProfile {
            name: "Alpha".to_owned(),
            slug: "alpha".to_owned(),
            scope_salt: ScopeSalt([0x11; 32]),
        },
    );
    subpens.insert(
        sp_b,
        SubPenProfile {
            name: "Beta".to_owned(),
            slug: "beta".to_owned(),
            scope_salt: ScopeSalt([0x22; 32]),
        },
    );
    let mut shares = BTreeMap::new();
    shares.insert(
        "aaa".to_owned(),
        ShareDefinition {
            share_slug: "aaa".to_owned(),
            display_name: "A".to_owned(),
            subpen_id: None,
            host_pubkey: pk_a,
            grant_id: None,
        },
    );
    shares.insert(
        "bbb".to_owned(),
        ShareDefinition {
            share_slug: "bbb".to_owned(),
            display_name: "B".to_owned(),
            subpen_id: Some(sp_a),
            host_pubkey: pk_b,
            grant_id: None,
        },
    );

    let snap = DirectorySnapshot {
        pen_name: "Test Pen".to_owned(),
        pen_slug: "testpen".to_owned(),
        members,
        subpens,
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
    };
    let canon_bytes = snap.to_canonical_cbor().unwrap();
    assert_eq!(
        DirectorySnapshot::from_canonical_cbor(&canon_bytes).unwrap(),
        snap
    );

    // Reverse each array field (members=2, subpens=3, shares=4) -> MUST reject!
    for field_key in [2u64, 3, 4] {
        let mut val = snap.to_cbor_value().unwrap();
        if let Value::Map(ref mut entries) = val {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(field_key)
                    && let Value::Array(ref mut arr) = *v
                {
                    arr.reverse();
                }
            }
        }
        let non_canon = encode_canonical_value_int_keys(&val).unwrap();
        assert!(
            matches!(
                DirectorySnapshot::from_canonical_cbor(&non_canon),
                Err(DagError::CanonicalCbor(_))
            ),
            "unsorted DirectorySnapshot field {field_key} must be rejected"
        );
    }

    // --- CheckpointBlob ---
    let mut fx = PenHarness::new_v2();
    let d_a = TestDevice::new(WrapAlg::X25519MlKem768);
    let d_b = TestDevice::new(WrapAlg::X25519MlKem768);
    let d_rev1 = TestDevice::new(WrapAlg::X25519MlKem768);
    let d_rev2 = TestDevice::new(WrapAlg::X25519MlKem768);
    for d in [&d_a, &d_b, &d_rev1, &d_rev2] {
        let e = fx.make_add_device(&fx.owner_sk, d, true, SigAlg::Ed25519);
        fx.state.apply_entry(e, None).unwrap();
    }
    let owner_sk_clone = fx.owner_sk.clone();
    let e_r1 = fx.make_revoke_device(&owner_sk_clone, d_rev1.pk);
    fx.state.apply_entry(e_r1, None).unwrap();
    let e_r2 = fx.make_revoke_device(&owner_sk_clone, d_rev2.pk);
    fx.state.apply_entry(e_r2, None).unwrap();

    let commit_a = compute_dns_scope_commit(&fx.group_id, "sp-a", &ScopeSalt([0x01; 32])).unwrap();
    let commit_b = compute_dns_scope_commit(&fx.group_id, "sp-b", &ScopeSalt([0x02; 32])).unwrap();
    for (sp_id, dev_pk, commit) in [
        (sp_a, d_a.pk, commit_a),
        (sp_a, d_b.pk, commit_a),
        (sp_b, d_a.pk, commit_b),
    ] {
        let e = fx.sign_next(
            &fx.owner_sk,
            None,
            LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id: sp_id,
                device_pubkey: dev_pk,
                dns_scope_commit: commit,
                ns1_delegation_sig: sign_acme_subpen_delegation(
                    &fx.owner_sk,
                    &fx.group_id,
                    fx.state.owner_epoch(),
                    &sp_id,
                    &dev_pk,
                    &commit,
                ),
            }),
        );
        fx.state.apply_entry(e, None).unwrap();
    }

    let g_a = GrantId([0x01; 16]);
    let g_b = GrantId([0x02; 16]);
    for gid in [g_a, g_b] {
        let e = fx.sign_next(
            &fx.owner_sk,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: d_a.pk,
                scope: CertGrantScope::RootPen,
                expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
                ns1_grant_sig: sign_acme_root_grant(
                    &fx.owner_sk,
                    &fx.group_id,
                    fx.state.owner_epoch(),
                    &gid,
                    &d_a.pk,
                    TEST_GRANT_EXPIRY_UNIX,
                ),
            }),
        );
        fx.state.apply_entry(e, None).unwrap();
    }

    let mut blob = fx.state.build_checkpoint_blob().unwrap();
    blob.revoked_grants.insert(GrantId([0xaa; 16]));
    blob.revoked_grants.insert(GrantId([0xbb; 16]));
    let blob_bytes = blob.to_canonical_cbor().unwrap();
    assert_eq!(
        CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap(),
        blob
    );

    // Reverse every array field (15..=22) -> MUST reject!
    for field_key in 15u64..=22 {
        let mut val = blob.to_cbor_value().unwrap();
        if let Value::Map(ref mut entries) = val {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(field_key)
                    && let Value::Array(ref mut arr) = *v
                {
                    assert!(arr.len() >= 2, "field {field_key} needs >=2 elements");
                    arr.reverse();
                }
            }
        }
        let non_canon = encode_canonical_value_int_keys(&val).unwrap();
        assert!(
            matches!(
                CheckpointBlob::from_canonical_cbor(&non_canon),
                Err(DagError::CanonicalCbor(_))
            ),
            "unsorted CheckpointBlob field {field_key} must be rejected"
        );
    }

    // Duplicate & reversed inner device arrays inside subpen_members (17) and subpen_admins (18) -> MUST reject!
    for field_key in [17u64, 18] {
        // Reversed inner array
        let mut val_rev = blob.to_cbor_value().unwrap();
        if let Value::Map(ref mut entries) = val_rev {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(field_key)
                    && let Value::Array(ref mut outer) = *v
                    && let Value::Map(ref mut item_map) = outer[0]
                {
                    for (ik, iv) in item_map.iter_mut() {
                        if *ik == cbor_u64(1)
                            && let Value::Array(ref mut inner) = *iv
                        {
                            assert!(inner.len() >= 2);
                            inner.reverse();
                        }
                    }
                }
            }
        }
        let non_canon_rev = encode_canonical_value_int_keys(&val_rev).unwrap();
        assert!(matches!(
            CheckpointBlob::from_canonical_cbor(&non_canon_rev),
            Err(DagError::CanonicalCbor(_))
        ));

        // Duplicate inner element
        let mut val_dup = blob.to_cbor_value().unwrap();
        if let Value::Map(ref mut entries) = val_dup {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(field_key)
                    && let Value::Array(ref mut outer) = *v
                    && let Value::Map(ref mut item_map) = outer[0]
                {
                    for (ik, iv) in item_map.iter_mut() {
                        if *ik == cbor_u64(1)
                            && let Value::Array(ref mut inner) = *iv
                        {
                            let first = inner[0].clone();
                            inner.insert(0, first);
                        }
                    }
                }
            }
        }
        let non_canon_dup = encode_canonical_value_int_keys(&val_dup).unwrap();
        assert!(matches!(
            CheckpointBlob::from_canonical_cbor(&non_canon_dup),
            Err(DagError::CanonicalCbor(_))
        ));
    }

    // Direct CertGrant round-trip includes issuer_pubkey, owner_epoch, ns1_grant_sig, and expires_at_unix.
    let grant = CertGrant {
        grant_id: g_a,
        host_pubkey: d_a.pk,
        scope: CertGrantScope::RootPen,
        issuer_pubkey: fx.owner_sk.public_key(),
        owner_epoch: 1,
        ns1_grant_sig: sign_acme_root_grant(
            &fx.owner_sk,
            &fx.group_id,
            1,
            &g_a,
            &d_a.pk,
            TEST_GRANT_EXPIRY_UNIX,
        ),
        expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
    };
    let g_bytes = grant.to_canonical_cbor().unwrap();
    assert_eq!(CertGrant::from_canonical_cbor(&g_bytes).unwrap(), grant);

    // Sanity-check unused import helper coverage
    let _ = (cbor_bytes(b""), cbor_text(""));
}

/// A-L1: Deeply nested CBOR input is rejected during parsing by `from_reader_with_recursion_limit`
/// without stack overflow.
#[test]
fn redteam_a_l1_cbor_recursion_limit_prevents_stack_overflow() {
    // 5000 nested 1-element CBOR arrays: 0x81 repeated 5000 times, terminated by 0x01.
    let mut deeply_nested = vec![0x81u8; 5000];
    deeply_nested.push(0x01);

    assert!(matches!(
        decode_canonical_value(&deeply_nested),
        Err(DagError::CanonicalCbor(_))
    ));
    assert!(matches!(
        decode_canonical_value_int_keys(&deeply_nested),
        Err(DagError::CanonicalCbor(_))
    ));

    // Just over MAX_CBOR_DEPTH also rejected cleanly.
    let mut over_limit = vec![0x81u8; MAX_CBOR_DEPTH + 2];
    over_limit.push(0x01);
    assert!(matches!(
        decode_canonical_value(&over_limit),
        Err(DagError::CanonicalCbor(_))
    ));

    // Moderate nesting well within MAX_CBOR_DEPTH succeeds.
    let mut ok_nested = vec![0x81u8; 10];
    ok_nested.push(0x01);
    assert!(decode_canonical_value(&ok_nested).is_ok());
}
