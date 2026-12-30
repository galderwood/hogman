//! Regression tests for Red Team A findings in `hogman-dag`:
//! - A-H1: `CertGrant.issuer_pubkey` tracking, CheckpointBlob round-trip, and revocation enforcement
//! - A-C2: `AuthorityState::from_spine_and_checkpoint` cold-start reconstruction after checkpoint compaction
//! - A-M1: Complete algorithm support enforcement across all ops (cannot brick V2.0 pen)
//! - A-M2: Canonical ordering & uniqueness on `CheckpointBlob` and `DirectorySnapshot`
//! - A-L1: CBOR parser recursion limit prevents stack overflow on deeply nested input

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use hogman_dag::acme_proof::{
    KeyRotationProof, sign_acme_root_grant, verify_acme_owner_rotate,
};
use hogman_dag::cbor::{
    CanonicalCbor, MAX_CBOR_DEPTH, cbor_bytes, cbor_text, cbor_u64, decode_canonical_value,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys,
};
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GrantId, HybridKemKeyPair,
    MemberProfile, ShareDefinition, SigAlg, WrapAlg,
};
use hogman_dag::log::{
    CertGrant, CheckpointBlob, LogOp, RaiseAlgFloorOp, SignedLogEntry, UnsignedLogEntry,
};
use hogman_dag::state::{AcmeGrantCheck, AuthorityState, EntryVerifier, StrictV2Verifier};
use hogman_dag::test_support::DagFixture;
use hogman_dag::{DagError, PROTOCOL_VERSION, Result};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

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

/// A-H1: `CertGrant.issuer_pubkey` is populated from `entry.body.author`,
/// round-trips across `CheckpointBlob`, and rotating owner immediately invalidates
/// grants issued by the retired owner.
#[test]
fn redteam_a_h1_cert_grant_issuer_pubkey_enforced_and_persisted() {
    let mut fx = DagFixture::new_pen("pen1");
    let host = fx.add_device(true);

    let g_root = GrantId::generate().unwrap();
    fx.issue_grant_with_id(host.pk, g_root, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(fx.state.active_grants()[&g_root].issuer_pubkey, fx.owner_pk);

    // Emit checkpoint and verify issuer_pubkey round-trips via canonical CBOR.
    let (_cp_entry, cp_blob) = fx.emit_checkpoint();
    let cp_cbor = cp_blob.to_canonical_cbor().unwrap();
    let decoded_blob = CheckpointBlob::from_canonical_cbor(&cp_cbor).unwrap();
    assert_eq!(decoded_blob, cp_blob);
    assert_eq!(decoded_blob.active_grants[&g_root].issuer_pubkey, fx.owner_pk);

    fx.state
        .verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--pen1",
                grant_id: g_root,
                host_pubkey: host.pk,
            },
            TEST_GRANT_EXPIRY_UNIX - 1,
        )
        .expect("grant active");

    // Forward-only RotateOwner unconditionally revokes grants issued by retired pk_owner!
    fx.rotate_owner(Ed25519SecretKey::generate().unwrap());

    assert!(matches!(
        fx.state.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "app--pen1",
                grant_id: g_root,
                host_pubkey: host.pk,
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
    let mut fx = DagFixture::new_pen("pen1");
    let genesis = fx.genesis_entry().clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_owner_sk = fx.owner_sk.clone();
    let genesis_pk_owner = fx.owner_pk;
    let genesis_pk_recovery = fx.rec_bundle.pk_recovery;

    // seq 2..4: non-spine ops (will be GC'd before checkpoint!)
    let _admin = fx.add_device(false);
    let host = fx.add_device(true);
    let g1 = GrantId::generate().unwrap();
    fx.issue_grant_with_id(host.pk, g1, TEST_GRANT_EXPIRY_UNIX);

    // SPINE OP RotateRecoveryKey (must survive GC!)
    let (_old_rec, e6_rot_rec) = fx.rotate_recovery();
    let rec2_pk = fx.rec_bundle.pk_recovery;

    // non-spine AddDevice(d3) (will be GC'd)
    let d3 = fx.add_device(false);

    // SPINE OP RotateOwner (signed by rec2, installs own2, revokes d3!)
    let own2_sk = Ed25519SecretKey::generate().unwrap();
    let own2_pk = own2_sk.public_key();
    let e8_rot_own = fx.rotate_owner_with_options(own2_sk, BTreeSet::from([d3.pk]), None);

    // non-spine AddDevice(d4) (will be GC'd)
    let d4 = fx.add_device(false);

    // own2 issues epoch-2 grant g2
    // (proving both pre-rotation epoch-1 grant rejection AND epoch-2 proof bundle persistence across GC!)
    let g2 = GrantId::generate().unwrap();
    fx.issue_grant_with_id(host.pk, g2, TEST_GRANT_EXPIRY_UNIX);

    // EmitCheckpoint
    let (e10_cp, cp10_blob) = fx.emit_checkpoint();

    // post-checkpoint tail entries
    let e11 = fx.add_device(false).entry;
    let e12 = fx.revoke_device(d4.pk);

    let full_spine = vec![genesis.clone(), e6_rot_rec.clone(), e8_rot_own.clone()];
    // Reconstruct strictly from Genesis + spine + checkpoint + tail after compaction.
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
    assert_eq!(cold.key_commit(), fx.state.key_commit());
    assert_eq!(cold.active_devices(), fx.state.active_devices());
    assert_eq!(cold.revoked_pubkeys(), fx.state.revoked_pubkeys());
    assert_eq!(cold.active_grants(), fx.state.active_grants());
    assert_eq!(cold.revoked_grants(), fx.state.revoked_grants());
    assert!(!cold.active_grants().contains_key(&g1));
    assert!(cold.revoked_grants().contains(&g1));
    assert_eq!(cold.active_grants()[&g2].issuer_pubkey, own2_pk);

    // Pre-rotation epoch-1 grant g1 is rejected under owner_epoch=2 (#4322 #3).
    assert!(matches!(
        cold.verify_acme_grant_at(
            &AcmeGrantCheck {
                group_id: fx.group_id,
                bound_pen_slug: "pen1",
                share_label: "svc--pen1",
                grant_id: g1,
                host_pubkey: host.pk,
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
            share_label: "svc--pen1",
            grant_id: g2,
            host_pubkey: host.pk,
        },
        TEST_GRANT_EXPIRY_UNIX - 1,
    )
    .expect("reconstructed epoch-2 ACME grant valid");
    let proof = cold.acme_grant_proof_bundle(&g2).expect("proof bundle");
    assert_eq!(proof.owner_epoch, 2);
    assert_eq!(proof.recovery_epoch, 2);
    assert_eq!(proof.genesis_pk_owner, genesis_pk_owner);
    assert_eq!(proof.genesis_pk_recovery, genesis_pk_recovery);
    assert_eq!(proof.pk_owner, own2_pk);
    assert_eq!(proof.pk_recovery, rec2_pk);
    assert_eq!(proof.issuer_pubkey, own2_pk);
    assert_eq!(proof.expires_at_unix, TEST_GRANT_EXPIRY_UNIX);
    assert_eq!(proof.key_rotations.len(), 2);
    proof
        .verify_unpinned_no_rollback_protection(
            &fx.group_id,
            &g2,
            &host.pk,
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

    // Subsequent forward-only RotateOwner MUST succeed on cold-started state!
    let own3_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (forward_ro, _) = fx.build_rotate_owner_at(
        cold.head_seq(),
        cold.head_hash(),
        own3_pk,
        BTreeSet::new(),
        None,
    );
    cold.apply_entry(forward_ro, None)
        .expect("forward-only RotateOwner on cold-started state must succeed");
    assert!(cold.active_grants().is_empty());
    assert!(cold.revoked_grants().contains(&g2));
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
            &[genesis.clone(), e6_rot_rec.clone()],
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
        author: genesis_pk_owner,
        ..e10_cp.body.clone()
    }
    .sign(&genesis_owner_sk)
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
            &[genesis, e11],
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
    let base = DagFixture::new_pen("pen1");
    let genesis = base.genesis_entry();
    let LogOp::Genesis(orig_g) = &genesis.body.op else {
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
            ..genesis.body.clone()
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
        ..genesis.body.clone()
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
        author: base.owner_pk,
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
    let mut fx = DagFixture::new_pen("pen1");
    let d2_sk = Ed25519SecretKey::generate().unwrap();
    let d2_kem = HybridKemKeyPair::generate().unwrap();
    let mut bad_add_body = fx
        .build_add_device_entry(&fx.owner_sk, &d2_sk, &d2_kem, false)
        .body;
    if let LogOp::AddDevice(ref mut add) = bad_add_body.op {
        add.device_key_alg = SigAlg::HybridEd25519MlDsa65;
    }
    let bad_add = bad_add_body.sign(&fx.owner_sk).unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_add, None),
        Err(DagError::Crypto(_))
    ));

    // Add valid d2 so we can test Relink, RotateOwner, RotateRecoveryKey.
    let d2 = fx.add_device_with_key(d2_sk, false);

    // Relink with unsupported new_device_key_alg
    let d3_sk = Ed25519SecretKey::generate().unwrap();
    let d3_kem = HybridKemKeyPair::generate().unwrap();
    let (mut relink_op, _) = fx.build_relink_op(d2.pk, &d3_sk, &d3_kem, false);
    relink_op.new_device_key_alg = SigAlg::HybridEd25519MlDsa65;
    let bad_relink = fx.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::Relink(Box::new(relink_op)),
    );
    assert!(matches!(
        fx.state.apply_entry(bad_relink, None),
        Err(DagError::Crypto(_))
    ));

    // RotateRecoveryKey with unsupported pk_recovery_new_alg
    let (_, mut rot_rec_op, _) = fx.build_rotate_recovery_op();
    rot_rec_op.pk_recovery_new_alg = SigAlg::HybridEd25519MlDsa65;
    let bad_rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: fx.group_id,
        seq: fx.state.head_seq() + 1,
        prev_hash: fx.state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 2,
        author: fx.owner_pk,
        co_signer: Some(fx.rec_bundle.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(rot_rec_op)),
    }
    .co_sign(&fx.owner_sk, &fx.rec_bundle.sk_recovery)
    .unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rot_rec, None),
        Err(DagError::Crypto(_))
    ));

    // RotateOwner with unsupported pk_owner_new_alg
    let own2_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (rot_template, _) = fx.build_rotate_owner_at(
        fx.state.head_seq(),
        fx.state.head_hash(),
        own2_pk,
        BTreeSet::new(),
        None,
    );
    let mut bad_rot_body = rot_template.body;
    if let LogOp::RotateOwner(ref mut ro) = bad_rot_body.op {
        ro.pk_owner_new_alg = SigAlg::HybridEd25519MlDsa65;
    }
    let bad_rot_own = bad_rot_body.sign(&fx.rec_bundle.sk_recovery).unwrap();
    assert!(matches!(
        fx.state.apply_entry(bad_rot_own, None),
        Err(DagError::Crypto(_))
    ));

    // Pen remains completely functional under V2.0 Ed25519!
    let _ = fx.add_device(false);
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

    let mut members = BTreeMap::new();
    members.insert(
        pk_a,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    members.insert(
        pk_b,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "phone".to_owned(),
            member_id: None,
        },
    );
    let mut shares = BTreeMap::new();
    shares.insert(
        "aaa".to_owned(),
        ShareDefinition {
            share_slug: "aaa".to_owned(),
            display_name: "A".to_owned(),
            host_pubkey: pk_a,
            grant_id: None,
        },
    );
    shares.insert(
        "bbb".to_owned(),
        ShareDefinition {
            share_slug: "bbb".to_owned(),
            display_name: "B".to_owned(),
            host_pubkey: pk_b,
            grant_id: None,
        },
    );

    let snap = DirectorySnapshot {
        pen_name: "Test Pen".to_owned(),
        pen_slug: "testpen".to_owned(),
        members,
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
        retired_handles: BTreeMap::new(),
        handles_exhausted_at_unix: None,
        members_can_host: true,
    };
    let canon_bytes = snap.to_canonical_cbor().unwrap();
    assert_eq!(
        DirectorySnapshot::from_canonical_cbor(&canon_bytes).unwrap(),
        snap
    );

    // Reverse each array field (members=2, shares=4) -> MUST reject!
    for field_key in [2u64, 4] {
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
    let mut fx = DagFixture::new_pen("pen1");
    let d_a = fx.add_device(true);
    let _d_b = fx.add_device(true);
    let d_rev1 = fx.add_device(true);
    let d_rev2 = fx.add_device(true);
    fx.revoke_device(d_rev1.pk);
    fx.revoke_device(d_rev2.pk);

    let g_a = GrantId([0x01; 16]);
    let g_b = GrantId([0x02; 16]);
    for gid in [g_a, g_b] {
        fx.issue_grant_with_id(d_a.pk, gid, TEST_GRANT_EXPIRY_UNIX);
    }

    let mut blob = fx.state.build_checkpoint_blob().unwrap();
    blob.revoked_grants.insert(GrantId([0xaa; 16]));
    blob.revoked_grants.insert(GrantId([0xbb; 16]));
    let blob_bytes = blob.to_canonical_cbor().unwrap();
    assert_eq!(
        CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap(),
        blob
    );

    // Reverse every sorted array field (14, 15, 16, 17) -> MUST reject!
    for field_key in [14u64, 15, 16, 17] {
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

    // Direct CertGrant round-trip includes issuer_pubkey, owner_epoch, ns1_grant_sig, and expires_at_unix.
    let grant = CertGrant {
        grant_id: g_a,
        host_pubkey: d_a.pk,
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
