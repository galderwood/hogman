//! Comprehensive unit & security regression tests for Hogman `v0.2.2` Phase 1A (`#4664`,
//! `#4665`, `#4675`, `#4680`):
//! - Layer-0 `SetDeviceHost` (tag 15) & `CommitOwnerEk` (tag 16) + fail-closed unknown discriminants
//! - Atomic grant revocation on `SetDeviceHost(false)`, `RevokeDevice` (single & batch),
//!   `Relink`, and `RotateOwner`
//! - Atomic batch `RevokeDevice.additional_device_pubkeys` bounds, last-device guard, & CBOR compat
//! - `owner_ek_hash` in Genesis / `RotateOwner` / `CheckpointBlob` + `owner_ek` in `DirectorySnapshot`
//! - `SealedDeviceAddEnvelope` + `InviteBundle` device-add mode + `#4665` §1 leak containment
//! - Strict device name normalization, hostname sanitizer, and render-time terminal defense.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, cbor_bytes, cbor_text, cbor_u64, encode_canonical_value_int_keys,
};
use hogman_dag::test_support::DagFixture;
use hogman_dag::{
    AcmeGrantCheck, AuthorityState, CommitOwnerEkOp, DagError, DefaultDeviceNameProposal,
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EmitCheckpointOp, GrantId,
    HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair, LogOp,
    MAX_ADDITIONAL_REVOKE_DEVICES, MAX_DEVICE_NAME_LEN, MemberProfile, PROTOCOL_VERSION,
    RevokeGrantOp, SetDeviceHostOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_owner_ek_hash,
    encrypt_and_sign_host_shares, format_device_name_for_render, is_forbidden_display_char,
    is_safe_device_name_display, normalize_and_validate_device_name,
    propose_default_device_name_from_hostname, sanitize_device_name_for_render,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

#[test]
fn set_device_host_enable_disable_grants_host_shares_checkpoint_and_rollback() {
    // Founding device is_host mirrors Genesis initial_device_is_host (invariant (e)).
    let pen_server_genesis = DagFixture::new_pen_with_options("homelab", true, false);
    assert!(
        pen_server_genesis
            .state
            .is_host_active(&pen_server_genesis.initial_device_pk)
    );
    assert!(
        pen_server_genesis.state.active_devices()[&pen_server_genesis.initial_device_pk].is_host
    );

    let mut pen = DagFixture::new_pen("homelab");
    assert!(!pen.state.is_host_active(&pen.initial_device_pk));
    assert!(!pen.state.active_devices()[&pen.initial_device_pk].is_host);

    let d2 = pen.add_device(false);
    let d3 = pen.add_device(false);
    let unknown_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // Non-owner SetDeviceHost rejected (invariant (a)).
    let non_owner = pen.sign_as(
        &d2.sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(non_owner, None),
        Err(DagError::Unauthorized(_))
    ));

    // SetDeviceHost carrying wrap_alg rejected (must not rotate GMK).
    let bad_wrap = pen.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(bad_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // Unknown device rejected.
    let unknown_dev = pen.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: unknown_pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(unknown_dev, None),
        Err(DagError::InvalidLog(_))
    ));

    // No-op (already false -> false) rejected.
    let noop_false = pen.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: false,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(noop_false, None),
        Err(DagError::InvalidLog(_))
    ));

    // Enable host role on d2 -> succeeds without GMK rotation.
    let gmk_epoch_before = pen.state.gmk_epoch();
    pen.set_device_host(d2.pk, true);
    assert_eq!(pen.state.gmk_epoch(), gmk_epoch_before);
    assert!(pen.state.is_host_active(&d2.pk));
    assert!(pen.state.active_grants().is_empty());

    // No-op (already true -> true) rejected.
    let noop_true = pen.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(noop_true, None),
        Err(DagError::InvalidLog(_))
    ));

    // Issue a pen-wide CertGrant to d2, and sign HostShares.
    let g_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(d2.pk, g_root, TEST_GRANT_EXPIRY_UNIX);

    let shares_payload = HostSharesPayload {
        group_id: pen.group_id,
        host_pubkey: d2.pk,
        gmk_epoch: pen.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "portal".to_owned(),
            kind: HostShareKind::Web,
            display_name: Some("Portal".to_owned()),
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&pen.gmk, &d2.sk, &shares_payload).unwrap();
    assert_eq!(
        pen.state
            .verify_host_shares(&pen.gmk, &signed_shares)
            .unwrap(),
        shares_payload
    );

    // Disable host role on d2 -> atomically revokes grant (invariant (b))
    // AND immediately rejects SignedHostShares (invariant (d))!
    pen.set_device_host(d2.pk, false);
    assert!(!pen.state.is_host_active(&d2.pk));
    assert!(!pen.state.active_grants().contains_key(&g_root));
    assert!(pen.state.revoked_grants().contains(&g_root));
    assert!(
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "portal--homelab",
                    grant_id: g_root,
                    host_pubkey: d2.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    assert!(matches!(
        pen.state.verify_host_shares(&pen.gmk, &signed_shares),
        Err(DagError::Unauthorized(_))
    ));
    pen.state.check_invariants().unwrap();

    // Emit checkpoint & cold-start verify parity.
    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(pen.genesis_entry()),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    assert!(!cold.is_host_active(&d2.pk));
    assert!(cold.active_grants().is_empty());
    assert!(cold.revoked_grants().contains(&g_root));
    cold.check_invariants().unwrap();

    // Revoke d3, then confirm SetDeviceHost on revoked device fails closed.
    pen.revoke_device(d3.pk);
    let host_revoked = pen.sign_owner_op(
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d3.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(host_revoked, None),
        Err(DagError::InvalidLog(_))
    ));

    // Re-enable host role on d2 and issue a new grant, then apply forward-only RotateOwner:
    // RotateOwner preserves d2's host status and d3's permanent revocation while revoking ALL
    // active CertGrants unconditionally.
    pen.set_device_host(d2.pk, true);
    let g_root2 = GrantId::generate().unwrap();
    pen.issue_grant_with_id(d2.pk, g_root2, TEST_GRANT_EXPIRY_UNIX);
    assert!(pen.state.is_host_active(&d2.pk));
    assert!(pen.state.active_grants().contains_key(&g_root2));

    let head_before_ro = pen.state.head_seq();
    pen.rotate_owner(Ed25519SecretKey::generate().unwrap());
    assert_eq!(pen.state.head_seq(), head_before_ro + 1);
    assert!(pen.state.is_host_active(&d2.pk));
    assert!(pen.state.revoked_pubkeys().contains(&d3.pk));
    assert!(pen.state.active_grants().is_empty());
    assert!(pen.state.revoked_grants().contains(&g_root));
    assert!(pen.state.revoked_grants().contains(&g_root2));
    pen.state.check_invariants().unwrap();
}

#[test]
fn unknown_log_op_discriminants_and_extra_keys_fail_closed() {
    // Unknown and removed Sub-Pen discriminants (0, 5..=8, 17, 99, 255) MUST fail closed.
    for bad_tag in [0u64, 5, 6, 7, 8, 17, 99, 255] {
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_u64(bad_tag));
        let bytes = encode_canonical_value_int_keys(&map.build()).unwrap();
        assert!(
            LogOp::from_canonical_cbor(&bytes).is_err(),
            "LogOp discriminant {bad_tag} must fail closed"
        );
    }

    // Valid SetDeviceHost (tag 15) round-trip + reject unknown key 3.
    let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let sdh = LogOp::SetDeviceHost(SetDeviceHostOp {
        device_pubkey: dev_pk,
        is_host: true,
    });
    let sdh_cbor = sdh.to_canonical_cbor().unwrap();
    assert_eq!(LogOp::from_canonical_cbor(&sdh_cbor).unwrap(), sdh);

    let mut bad_sdh = CborMapBuilder::new();
    bad_sdh
        .insert(0, cbor_u64(15))
        .insert(1, cbor_bytes(dev_pk.as_bytes().as_slice()))
        .insert(2, Value::Bool(true))
        .insert(3, cbor_text("extra"));
    let bad_sdh_cbor = encode_canonical_value_int_keys(&bad_sdh.build()).unwrap();
    assert!(LogOp::from_canonical_cbor(&bad_sdh_cbor).is_err());

    // Valid CommitOwnerEk (tag 16) round-trip + reject unknown key 2.
    let ek_hash = [0x42u8; 32];
    let coe = LogOp::CommitOwnerEk(CommitOwnerEkOp {
        owner_ek_hash: ek_hash,
    });
    let coe_cbor = coe.to_canonical_cbor().unwrap();
    assert_eq!(LogOp::from_canonical_cbor(&coe_cbor).unwrap(), coe);

    let mut bad_coe = CborMapBuilder::new();
    bad_coe
        .insert(0, cbor_u64(16))
        .insert(1, cbor_bytes(ek_hash.as_slice()))
        .insert(2, cbor_u64(1));
    let bad_coe_cbor = encode_canonical_value_int_keys(&bad_coe.build()).unwrap();
    assert!(LogOp::from_canonical_cbor(&bad_coe_cbor).is_err());
}

#[test]
fn commit_owner_ek_one_shot_legacy_upgrade_and_rotate_owner_overwrite() {
    // 1. Legacy Genesis (owner_ek_hash = None).
    let mut pen = DagFixture::new_pen("homelab");
    let genesis = pen.genesis_entry().clone();
    assert_eq!(pen.state.owner_ek_hash(), None);

    let owner_kem1 = HybridKemKeyPair::generate().unwrap();
    let hash1 = compute_owner_ek_hash(&owner_kem1.public_key().unwrap()).unwrap();
    let owner_kem2 = HybridKemKeyPair::generate().unwrap();
    let hash2 = compute_owner_ek_hash(&owner_kem2.public_key().unwrap()).unwrap();
    let owner_kem3 = HybridKemKeyPair::generate().unwrap();
    let hash3 = compute_owner_ek_hash(&owner_kem3.public_key().unwrap()).unwrap();

    // Non-owner CommitOwnerEk rejected.
    let bad_actor = pen.sign_as(
        &pen.initial_device_sk,
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash1,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(bad_actor, None),
        Err(DagError::Unauthorized(_))
    ));

    // CommitOwnerEk with wrap_alg set rejected.
    let bad_wrap = pen.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash1,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(bad_wrap, None),
        Err(DagError::InvalidLog(_))
    ));

    // First CommitOwnerEk succeeds.
    let commit1 = pen.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash1,
        }),
    );
    pen.state.apply_entry(commit1, None).unwrap();
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash1));

    // Second CommitOwnerEk in same owner_epoch MUST be rejected!
    let commit_again = pen.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash2,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(commit_again, None),
        Err(DagError::InvalidLog(_))
    ));
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash1));

    // EmitCheckpoint preserves owner_ek_hash across cold-start hydration even though Genesis had None.
    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    assert_eq!(cp_blob.owner_ek_hash, Some(hash1));
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    assert_eq!(cold.owner_ek_hash(), Some(&hash1));
    cold.check_invariants().unwrap();

    // RotateOwner omitting owner_ek_hash (None) MUST clear owner_ek_hash to None,
    // allowing a fresh one-shot CommitOwnerEk in epoch 2!
    let ro2 = pen.rotate_owner(Ed25519SecretKey::generate().unwrap());
    assert_eq!(pen.state.owner_epoch(), 2);
    assert_eq!(pen.state.owner_ek_hash(), None);

    let commit_ep2 = pen.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash2,
        }),
    );
    pen.state.apply_entry(commit_ep2, None).unwrap();
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash2));

    // RotateOwner with Some(hash3) sets new hash and rejects CommitOwnerEk in epoch 3!
    let ro3 = pen.rotate_owner_with_options(
        Ed25519SecretKey::generate().unwrap(),
        BTreeSet::new(),
        Some(hash3),
    );
    assert_eq!(pen.state.owner_epoch(), 3);
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash3));

    let commit_ep3_blocked = pen.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash1,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(commit_ep3_blocked, None),
        Err(DagError::InvalidLog(_))
    ));

    // Cold-start checkpoint tampering: dropping spine-committed hash3 MUST fail closed!
    let (cp3_entry, cp3_blob) = pen.emit_checkpoint();
    let spine = vec![genesis, ro2, ro3];
    let cold3 = AuthorityState::from_spine_and_checkpoint_with_pin(
        &spine,
        Some(&cp3_entry),
        Some(&cp3_blob),
        &pen.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        3,
        &[],
    )
    .unwrap();
    assert_eq!(cold3.owner_ek_hash(), Some(&hash3));

    let mut forged_blob = cp3_blob;
    forged_blob.owner_ek_hash = None;
    let forged_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: cp3_entry.body.seq,
        prev_hash: cp3_entry.body.prev_hash,
        owner_epoch: cp3_entry.body.owner_epoch,
        recovery_epoch: cp3_entry.body.recovery_epoch,
        author: pen.owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: forged_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &spine,
            Some(&forged_cp_entry),
            Some(&forged_blob),
            &pen.genesis_hash(),
            &pen.state.genesis_pk_owner(),
            3,
            &[],
        )
        .is_err(),
        "CheckpointBlob dropping spine-committed owner_ek_hash must fail closed"
    );
}

#[test]
fn batch_revoke_device_atomic_grants_bounds_and_cbor_compat() {
    let mut pen = DagFixture::new_pen_with_options("homelab", true, false);
    let h1 = pen.add_device(true);
    let h2 = pen.add_device(true);
    let d3 = pen.add_device(false);

    // 1. Byte-for-byte CBOR compatibility for single-device RevokeDevice (key 6 omitted when empty).
    let (single_op, _) = pen.build_revoke_device_op(d3.pk, BTreeSet::new());
    let encoded_single = LogOp::RevokeDevice(Box::new(single_op.clone()))
        .to_canonical_cbor()
        .unwrap();
    let mut legacy_map = CborMapBuilder::new();
    legacy_map
        .insert(0, cbor_u64(3))
        .insert(1, cbor_bytes(single_op.device_pubkey.as_bytes().as_slice()))
        .insert(2, cbor_u64(single_op.gmk_epoch))
        .insert(3, cbor_bytes(single_op.key_commit.as_bytes().as_slice()))
        .insert(4, single_op.recovery_wrap.to_cbor_value().unwrap())
        .insert(5, single_op.directory.to_cbor_value().unwrap());
    let expected_legacy_cbor = encode_canonical_value_int_keys(&legacy_map.build()).unwrap();
    assert_eq!(
        encoded_single, expected_legacy_cbor,
        "single-device RevokeDevice CBOR must be byte-for-byte identical to pre-v0.2.2"
    );

    // Explicit empty array at key 6 rejected as non-canonical.
    let mut empty_extra_map = CborMapBuilder::new();
    empty_extra_map
        .insert(0, cbor_u64(3))
        .insert(1, cbor_bytes(single_op.device_pubkey.as_bytes().as_slice()))
        .insert(2, cbor_u64(single_op.gmk_epoch))
        .insert(3, cbor_bytes(single_op.key_commit.as_bytes().as_slice()))
        .insert(4, single_op.recovery_wrap.to_cbor_value().unwrap())
        .insert(5, single_op.directory.to_cbor_value().unwrap())
        .insert(6, Value::Array(vec![]));
    let empty_extra_cbor = encode_canonical_value_int_keys(&empty_extra_map.build()).unwrap();
    assert!(LogOp::from_canonical_cbor(&empty_extra_cbor).is_err());

    // Duplicate device_pubkey inside additional_device_pubkeys rejected on encode & decode.
    let (dup_op, _) = pen.build_revoke_device_op(d3.pk, BTreeSet::from([d3.pk]));
    assert!(
        LogOp::RevokeDevice(Box::new(dup_op))
            .to_canonical_cbor()
            .is_err()
    );

    // Exceeding MAX_ADDITIONAL_REVOKE_DEVICES (64) rejected on CBOR encode & decode.
    let mut over_max = BTreeSet::new();
    for _ in 0..=MAX_ADDITIONAL_REVOKE_DEVICES {
        over_max.insert(Ed25519SecretKey::generate().unwrap().public_key());
    }
    assert_eq!(over_max.len(), MAX_ADDITIONAL_REVOKE_DEVICES + 1);
    let (over_op, _) = pen.build_revoke_device_op(d3.pk, over_max.clone());
    assert!(
        LogOp::RevokeDevice(Box::new(over_op))
            .to_canonical_cbor()
            .is_err()
    );
    let mut over_map = CborMapBuilder::new();
    over_map
        .insert(0, cbor_u64(3))
        .insert(1, cbor_bytes(single_op.device_pubkey.as_bytes().as_slice()))
        .insert(2, cbor_u64(single_op.gmk_epoch))
        .insert(3, cbor_bytes(single_op.key_commit.as_bytes().as_slice()))
        .insert(4, single_op.recovery_wrap.to_cbor_value().unwrap())
        .insert(5, single_op.directory.to_cbor_value().unwrap())
        .insert(
            6,
            Value::Array(
                over_max
                    .iter()
                    .map(|pk| cbor_bytes(pk.as_bytes().as_slice()))
                    .collect(),
            ),
        );
    let over_cbor = encode_canonical_value_int_keys(&over_map.build()).unwrap();
    assert!(LogOp::from_canonical_cbor(&over_cbor).is_err());

    // 2. Atomic batch revocation of h1 + h2 + d3 with active grants!
    let g_h1_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(h1.pk, g_h1_root, TEST_GRANT_EXPIRY_UNIX);
    let g_h2_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(h2.pk, g_h2_root, TEST_GRANT_EXPIRY_UNIX);
    let g_d1_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(pen.initial_device_pk, g_d1_root, TEST_GRANT_EXPIRY_UNIX);

    // Attempt to revoke ALL active devices (including d1) -> MUST be rejected!
    let (revoke_all_op, _) =
        pen.build_revoke_device_op(pen.initial_device_pk, BTreeSet::from([h1.pk, h2.pk, d3.pk]));
    let revoke_all_entry = pen.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(revoke_all_op)),
    );
    assert!(matches!(
        pen.state.apply_entry(revoke_all_entry, None),
        Err(DagError::InvalidLog(_))
    ));

    // Batch revoke h1 + h2 + d3 (leaving d1 active) -> SUCCEEDS in ONE GMK epoch bump!
    let prev_gmk_epoch = pen.state.gmk_epoch();
    let batch_entry = pen.revoke_devices(h1.pk, BTreeSet::from([h2.pk, d3.pk]));
    let LogOp::RevokeDevice(ref batch_op) = batch_entry.body.op else {
        panic!("expected RevokeDevice");
    };
    assert_eq!(batch_op.all_revoked_devices().len(), 3);

    assert_eq!(pen.state.gmk_epoch(), prev_gmk_epoch + 1);
    for rev_pk in [h1.pk, h2.pk, d3.pk] {
        assert!(!pen.state.active_devices().contains_key(&rev_pk));
        assert!(!pen.state.is_host_active(&rev_pk));
        assert!(pen.state.revoked_pubkeys().contains(&rev_pk));
        assert!(pen.state.quarantined_pins().contains_key(&rev_pk));
    }
    // Every grant of h1 and h2 is immediately operationally invalid (B1: raw grants map
    // preserved for v0.2.1 replay compatibility, while is_grant_valid / effective_active_grants /
    // acme_grant_proof_bundle fail closed); d1's grant remains valid!
    for gid in [g_h1_root, g_h2_root] {
        let g = &pen.state.active_grants()[&gid];
        assert!(!pen.state.is_grant_valid(g));
        assert!(pen.state.acme_grant_proof_bundle(&gid).is_err());
    }
    let effective_ids: BTreeSet<GrantId> = pen
        .state
        .effective_active_grants()
        .map(|(&gid, _)| gid)
        .collect();
    assert_eq!(effective_ids, BTreeSet::from([g_d1_root]));
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_d1_root])
    );
    pen.state.check_invariants().unwrap();

    // 3. Exact boundary test: 64 additional devices (65 total revoked in 1 batch) succeeds!
    let mut batch65 = Vec::with_capacity(MAX_ADDITIONAL_REVOKE_DEVICES + 1);
    for _ in 0..=MAX_ADDITIONAL_REVOKE_DEVICES {
        batch65.push(pen.add_device(false).pk);
    }
    let primary = batch65[0];
    let additional_64: BTreeSet<Ed25519PublicKey> = batch65[1..].iter().copied().collect();
    assert_eq!(additional_64.len(), MAX_ADDITIONAL_REVOKE_DEVICES);
    pen.revoke_devices(primary, additional_64);
    assert_eq!(pen.state.active_devices().len(), 1);
    assert!(pen.state.active_devices().contains_key(&pen.initial_device_pk));
    pen.state.check_invariants().unwrap();
}

#[test]
fn relink_and_rotate_owner_atomic_grant_revocation() {
    let mut pen = DagFixture::new_pen_with_options("homelab", true, false);
    let h1 = pen.add_device(true);
    let h2 = pen.add_device(true);
    let h1_new_sk = Ed25519SecretKey::generate().unwrap();
    let h1_new_pk = h1_new_sk.public_key();
    let h1_new_kem = HybridKemKeyPair::generate().unwrap();

    let g_h1_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(h1.pk, g_h1_root, TEST_GRANT_EXPIRY_UNIX);
    let g_h2_root = GrantId::generate().unwrap();
    pen.issue_grant_with_id(h2.pk, g_h2_root, TEST_GRANT_EXPIRY_UNIX);

    // 1. Relink(h1 -> h1_new) immediately invalidates all grants of h1!
    let (relink_op, new_gmk) = pen.build_relink_op(h1.pk, &h1_new_sk, &h1_new_kem, true);
    let relink_e = pen.sign_owner_op(
        Some(WrapAlg::X25519MlKem768),
        LogOp::Relink(Box::new(relink_op)),
    );
    pen.state.apply_entry(relink_e, None).unwrap();
    pen.gmk = new_gmk;
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_root])
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_h1_root).is_err());
    assert!(pen.state.is_host_active(&h1_new_pk));
    pen.state.check_invariants().unwrap();

    // 2. Forward-only RotateOwner revoking `h2` MUST immediately revoke `h2` AND
    //    wipe all active CertGrants unconditionally!
    pen.rotate_owner_with_options(
        Ed25519SecretKey::generate().unwrap(),
        BTreeSet::from([h2.pk]),
        None,
    );
    assert!(!pen.state.active_devices().contains_key(&h2.pk));
    assert!(pen.state.active_grants().is_empty());
    assert!(pen.state.revoked_grants().contains(&g_h1_root));
    assert!(pen.state.revoked_grants().contains(&g_h2_root));
    assert!(pen.state.acme_grant_proof_bundle(&g_h2_root).is_err());
    assert_eq!(pen.state.effective_active_grants().count(), 0);
    pen.state.check_invariants().unwrap();
}

#[test]
fn device_name_validation_hostname_sanitizer_and_render_defense() {
    // 1. Strict normalization & validation (reject, NEVER silently truncate).
    assert_eq!(
        normalize_and_validate_device_name("laptop").unwrap(),
        "laptop"
    );
    assert_eq!(
        normalize_and_validate_device_name("Workstation-01").unwrap(),
        "workstation-01"
    );
    assert_eq!(normalize_and_validate_device_name("0").unwrap(), "0");
    let max_valid = "a".repeat(MAX_DEVICE_NAME_LEN);
    assert_eq!(
        normalize_and_validate_device_name(&max_valid).unwrap(),
        max_valid
    );

    let over_max = "a".repeat(MAX_DEVICE_NAME_LEN + 1);
    for bad in [
        "",
        " ",
        " laptop",
        "laptop ",
        "my laptop",
        "workstation.local",
        "workstation_01",
        "-leading-dash",
        &over_max,
        "bad\x1b[31mred",
        "bad\x00null",
        "bad\nline",
        "bad\rreturn",
        "bad\x7fdel",
        "bad\u{009B}csi",
        "bad\u{202E}bidi",
        "bad\u{2066}isolate",
        "bad\u{200B}zwsp",
        "bad\u{FEFF}bom",
        "bad\u{00AD}shy",
        "bad\u{E0001}tag",
        "café",
    ] {
        assert!(
            normalize_and_validate_device_name(bad).is_err(),
            "device name {bad:?} MUST be rejected"
        );
    }

    // 2. OS hostname default proposal: UTF-8-safe (S4) & NEVER silently truncates (S6/D-56).
    let valid_cases = [
        ("Alice-MacBook-Air.local", "alice-macbook-air"),
        ("Workstation-Pro.LOCAL.", "workstation-pro"),
        ("Bob's Studio Mac.local", "bob-s-studio-mac"),
        ("server_01.internal.lan", "server-01-internal-lan"),
        ("\x1b[31mEvilHost\x1b[0m.local", "evilhost"),
        // S4 non-ASCII UTF-8 char-boundary panic regressions:
        ("Jane\u{2019}s Mac", "jane-s-mac"),
        ("Jane\u{2019}s Mac.local", "jane-s-mac"),
        ("\u{20AC}abcde", "abcde"),
        ("\u{20AC}abcde.LOCAL.", "abcde"),
    ];
    for (raw, expected) in valid_cases {
        assert_eq!(
            propose_default_device_name_from_hostname(raw),
            DefaultDeviceNameProposal::Valid(expected.to_owned()),
            "hostname {raw:?} proposed unexpectedly"
        );
        assert_eq!(
            normalize_and_validate_device_name(expected).unwrap(),
            expected,
            "proposed hostname {expected:?} must pass strict device name validation"
        );
    }

    // Overlong hostname MUST return TooLong(full_slug) (never slice [..32])!
    let long_host = "very-long-workstation-hostname-exceeding-32-chars.local";
    assert_eq!(
        propose_default_device_name_from_hostname(long_host),
        DefaultDeviceNameProposal::TooLong(
            "very-long-workstation-hostname-exceeding-32-chars".to_owned()
        )
    );

    // Empty / punctuation-only hostnames return Empty!
    for empty_host in ["   ---!!!.local  ", ""] {
        assert_eq!(
            propose_default_device_name_from_hostname(empty_host),
            DefaultDeviceNameProposal::Empty
        );
    }

    // 3. Exported shared forbidden-char predicate (S5) + render-time defense without truncation (S6).
    for forbidden in [
        '\x00',
        '\x1b',
        '\x7f',
        '\u{0085}',
        '\u{009B}',
        '\u{00AD}',
        '\u{034F}',
        '\u{061C}',
        '\u{180E}',
        '\u{200B}',
        '\u{200E}',
        '\u{200F}',
        '\u{202E}',
        '\u{2060}',
        '\u{2066}',
        '\u{2069}',
        '\u{FE0F}',
        '\u{FEFF}',
        '\u{E0001}',
        '\u{E0100}',
    ] {
        assert!(
            is_forbidden_display_char(forbidden),
            "U+{:04X} must be classified forbidden",
            forbidden as u32
        );
    }
    assert!(!is_forbidden_display_char('a'));
    assert!(!is_forbidden_display_char(' '));
    assert!(!is_forbidden_display_char('-'));

    assert!(is_safe_device_name_display("Workstation-Mini.local"));
    assert!(!is_safe_device_name_display("\x1b[31mred\x1b[0m"));
    assert!(!is_safe_device_name_display("evil\u{202E}txt"));
    assert!(!is_safe_device_name_display("zero\u{200B}width"));
    assert!(!is_safe_device_name_display("macbook-pr\u{043e}"));
    assert!(!is_safe_device_name_display(&"x".repeat(65)));

    assert_eq!(
        sanitize_device_name_for_render("Workstation-Mini.local"),
        "Workstation-Mini.local"
    );
    assert_eq!(
        sanitize_device_name_for_render("\x1b[31mred\x1b[0m"),
        "\\u{001B}[31mred\\u{001B}[0m"
    );
    assert_eq!(
        sanitize_device_name_for_render("\x1b]0;spoofed-title\x07safe-host"),
        "\\u{001B}]0;spoofed-title\\u{0007}safe-host"
    );
    assert_eq!(
        sanitize_device_name_for_render("\u{009B}32mgreen\u{202E}\u{200B}\x00\n"),
        "\\u{009B}32mgreen\\u{202E}\\u{200B}\\u{0000}\\u{000A}"
    );
    assert_eq!(
        sanitize_device_name_for_render("macbook-pr\u{043e}"),
        "macbook-pr\\u{043E}"
    );
    // D-56: zero silent truncation for overlong names!
    let long_120 = "x".repeat(120);
    assert_eq!(sanitize_device_name_for_render(&long_120), long_120);

    let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let short_fp = hex::encode(&dev_pk.as_bytes()[..6]);
    assert_eq!(
        format_device_name_for_render("Workstation-Mini.local", &dev_pk),
        "Workstation-Mini.local"
    );
    for hostile in [
        "\x1b[31mred\x1b[0m",
        "\x1b]2;title\x1b\\host",
        "a\u{202E}b\u{200B}c\u{FEFF}d\x07",
        "macbook-pr\u{043e}",
        &long_120,
    ] {
        let rendered = sanitize_device_name_for_render(hostile);
        assert!(
            rendered
                .chars()
                .all(|c| c.is_ascii() && !is_forbidden_display_char(c)),
            "sanitized output {rendered:?} must contain strictly printable ASCII"
        );
        let formatted = format_device_name_for_render(hostile, &dev_pk);
        assert_eq!(formatted, format!("[non-standard-name:{short_fp}]"));
        assert!(is_safe_device_name_display(&formatted));
    }

    // Legacy DirectorySnapshot device name (dots + uppercase) stays valid while zero-width /
    // ANSI / BiDi characters are rejected fail-closed!
    let mut legacy_members = BTreeMap::new();
    legacy_members.insert(
        dev_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "Workstation-Mini.local".to_owned(),
            member_id: None,
        },
    );
    let legacy_snap = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members: legacy_members,
        shares: BTreeMap::new(),
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
        retired_handles: BTreeMap::new(),
        handles_exhausted_at_unix: None,
        members_can_host: true,
    };
    legacy_snap.validate_display_fields().unwrap();

    for poisoned_name in ["bad\u{200B}zwsp", "bad\x1b[31mansi", "bad\u{202E}bidi"] {
        let mut bad_snap = legacy_snap.clone();
        bad_snap.members.get_mut(&dev_pk).unwrap().device_name = poisoned_name.to_owned();
        assert!(
            bad_snap.validate_display_fields().is_err(),
            "DirectorySnapshot must reject poisoned display string {poisoned_name:?}"
        );
    }
}

#[test]
fn b1_legacy_log_replay_revoke_device_compatibility() {
    // Regression 1: Base-format (v0.2.1) log:
    //   IssueCertGrant(h) -> RevokeDevice(h) -> EmitCheckpoint
    // Both live replay and checkpoint cold-start MUST PASS while is_grant_valid /
    // acme_grant_proof_bundle / verify_acme_grant_at IMMEDIATELY fail closed!
    let mut pen = DagFixture::new_pen_with_options("homelab", true, false);
    let genesis = pen.genesis_entry().clone();
    let h = pen.add_device(true);
    let g_root = GrantId::generate().unwrap();
    let e_issue_root = pen.issue_grant_with_id(h.pk, g_root, TEST_GRANT_EXPIRY_UNIX);
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_root])
    );
    pen.state.acme_grant_proof_bundle(&g_root).unwrap();

    let e_rev_h = pen.revoke_device(h.pk);

    // Raw grants map preserves the inert v0.2.1 grant entry (no blob hash drift!),
    // while operational validity and ACME proofs fail closed immediately!
    assert!(pen.state.active_grants().contains_key(&g_root));
    assert!(!pen.state.revoked_grants().contains(&g_root));
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_root])
    );
    assert!(
        pen.state
            .effective_active_grants()
            .all(|(&gid, _)| gid != g_root)
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_root).is_err());
    assert!(
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "app--homelab",
                    grant_id: g_root,
                    host_pubkey: h.pk,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );

    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    assert!(cp_blob.active_grants.contains_key(&g_root));
    assert!(!cp_blob.revoked_grants.contains(&g_root));
    pen.state.check_invariants().unwrap();

    // Full live replay from Genesis through EmitCheckpoint passes cleanly.
    let mut replayed = AuthorityState::from_genesis(genesis.clone()).unwrap();
    replayed.apply_entry(h.entry, None).unwrap();
    replayed.apply_entry(e_issue_root, None).unwrap();
    replayed.apply_entry(e_rev_h, None).unwrap();
    replayed
        .apply_entry(cp_entry.clone(), Some(cp_blob.clone()))
        .unwrap();
    replayed.check_invariants().unwrap();
    assert!(!replayed.is_grant_valid(&replayed.active_grants()[&g_root]));
    assert!(replayed.acme_grant_proof_bundle(&g_root).is_err());

    // Cold-start from Genesis + EmitCheckpoint passes cleanly and fails closed on inert grant.
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    cold.check_invariants().unwrap();
    assert!(!cold.is_grant_valid(&cold.active_grants()[&g_root]));
    assert!(cold.acme_grant_proof_bundle(&g_root).is_err());

    // Regression 2: Base-format log: IssueCertGrant(h) -> RevokeDevice(h) -> RevokeGrant(g) PASSES!
    pen.revoke_grant(g_root);
    assert!(!pen.state.active_grants().contains_key(&g_root));
    assert!(pen.state.revoked_grants().contains(&g_root));
    // Second explicit RevokeGrant(g_root) still fails closed.
    let e_double_revoke = pen.sign_owner_op(None, LogOp::RevokeGrant(RevokeGrantOp { grant_id: g_root }));
    assert!(pen.state.apply_entry(e_double_revoke, None).is_err());
    pen.state.check_invariants().unwrap();

    // Regression 3: CheckpointBlob forging an un-evicted grant on an ACTIVE non-host device
    // (is_host == false) MUST still be rejected fail-closed!
    let g_d1 = GrantId::generate().unwrap();
    pen.issue_grant_with_id(pen.initial_device_pk, g_d1, TEST_GRANT_EXPIRY_UNIX);
    let mut forged_blob = pen.state.build_checkpoint_blob().unwrap();
    forged_blob
        .active_devices
        .get_mut(&pen.initial_device_pk)
        .unwrap()
        .is_host = false;
    assert!(forged_blob.active_grants.contains_key(&g_d1));
    let forged_cp_entry = pen.sign_owner_op(
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: forged_blob.blob_hash().unwrap(),
        }),
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&genesis),
            Some(&forged_cp_entry),
            Some(&forged_blob),
            &pen.genesis_hash(),
            &pen.state.genesis_pk_owner(),
            1,
            &[],
        )
        .is_err(),
        "CheckpointBlob with grant on active non-host device must fail closed"
    );
}
