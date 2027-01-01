use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use hogman_dag::test_support::DagFixture;
use hogman_dag::{
    AddDeviceOp, AuthorityState, CancelDeleteOp, CanonicalCbor, CheckpointBlob, CommitOwnerEkOp,
    DagError, DeletePenOp, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EmitCheckpointOp,
    EntryHash, EntryVerifier, FRESHNESS_MAX_TTL_SECS, GeneratedRecoveryBundle, GenesisOp, Gmk,
    GrantId, HybridKemKeyPair, LogOp, PROTOCOL_VERSION, RaiseAlgFloorOp, SelfRevokeDeviceOp,
    SetDeviceHostOp, SigAlg, SignedLogEntry, UnsignedLogEntry, WrapAlg, compute_key_commit,
    encrypt_directory, sign_device_pop, sign_freshness_attestation, wrap_gmk,
};

use super::*;
use crate::HostdError;
use crate::http_proxy::ShareCertResolver;

fn new_host_fixture() -> DagFixture {
    DagFixture::new_pen_with_options("mypen", true, false)
}

fn sign_op_on(
    state: &AuthorityState,
    signer_sk: &Ed25519SecretKey,
    wrap_alg: Option<WrapAlg>,
    op: LogOp,
) -> SignedLogEntry {
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: state.group_id(),
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: signer_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg,
        op,
    }
    .sign(signer_sk)
    .unwrap()
}

fn sign_add_device_on(
    state: &AuthorityState,
    owner_sk: &Ed25519SecretKey,
    gmk: &Gmk,
    dev_sk: &Ed25519SecretKey,
) -> SignedLogEntry {
    let group_id = state.group_id();
    let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let ek = kem.public_key().unwrap();
    let pop = sign_device_pop(dev_sk, &group_id, &ek).unwrap();
    let wrap = wrap_gmk(
        gmk,
        &ek,
        &group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &dev_sk.public_key(),
    )
    .unwrap();
    sign_op_on(
        state,
        owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: ek,
            device_pop: pop,
            is_host: false,
            device_wrap: wrap,
        })),
    )
}

fn sign_cp_from_blob(
    state: &AuthorityState,
    signer_sk: &Ed25519SecretKey,
    blob: &CheckpointBlob,
) -> SignedLogEntry {
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: state.group_id(),
        seq: blob.seq,
        prev_hash: blob.prev_hash,
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: signer_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: blob.blob_hash().unwrap(),
        }),
    }
    .sign(signer_sk)
    .unwrap()
}

fn emit_cp_on(
    state: &AuthorityState,
    signer_sk: &Ed25519SecretKey,
) -> (SignedLogEntry, CheckpointBlob) {
    let blob = state.build_checkpoint_blob().unwrap();
    let entry = sign_cp_from_blob(state, signer_sk, &blob);
    (entry, blob)
}

#[derive(Debug, Default)]
struct RecordingConnCloser {
    closed_code: Mutex<Option<u32>>,
}

impl RecordingConnCloser {
    fn closed_code(&self) -> Option<u32> {
        *self.closed_code.lock().expect("poisoned")
    }
}

impl ConnectionCloser for RecordingConnCloser {
    fn close_connection(&self, code: u32, _reason: &[u8]) {
        *self.closed_code.lock().expect("poisoned") = Some(code);
    }
}

fn make_test_certified_key(fqdn: &str) -> Arc<rustls::sign::CertifiedKey> {
    hogman_net::ensure_crypto_provider();
    let ck = rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key_der =
        rustls_pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).unwrap();
    Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der], signing_key))
}

#[tokio::test]
async fn monotonic_min_owner_epoch_advances_and_rejects_downgrade() {
    let mut fx = new_host_fixture();
    let host_sk = fx.initial_device_sk.clone();
    let host_pk = fx.initial_device_pk;
    let state_epoch1 = fx.state.clone();
    let genesis_hash = state_epoch1.genesis_hash();
    let genesis_pk_owner = state_epoch1.genesis_pk_owner();

    // Start controller at epoch 1.
    let acl = AclController::with_pin(
        state_epoch1.clone(),
        host_pk,
        Some(host_sk.clone()),
        genesis_hash,
        genesis_pk_owner,
        1,
    )
    .unwrap();
    assert_eq!(acl.min_owner_epoch(), 1);

    // Apply RotateOwner advancing owner_epoch 1 -> 2.
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let rotate_entry = fx.rotate_owner(owner2_sk);

    acl.apply_log_entry(rotate_entry, None).await.unwrap();
    assert_eq!(
        acl.min_owner_epoch(),
        2,
        "min_owner_epoch must advance monotonically to 2"
    );

    // Replacing live epoch-2 state with older epoch-1 state MUST fail closed!
    assert!(
        acl.replace_verified_authority_state(state_epoch1.clone(), BTreeMap::new())
            .await
            .is_err(),
        "downgrading live owner_epoch=2 state back to epoch=1 MUST fail closed"
    );

    // Initializing AclController with older epoch-1 state when min_owner_epoch=2 MUST fail closed!
    assert!(
        AclController::with_pin(
            state_epoch1,
            host_pk,
            Some(host_sk),
            genesis_hash,
            genesis_pk_owner,
            2,
        )
        .is_err(),
        "starting with older owner_epoch=1 against min_owner_epoch=2 MUST fail closed"
    );
}

#[tokio::test]
async fn find_active_cert_grant_for_scope_handles_expiry_revocation_and_latest_pick() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let mut rev_rx = acl.subscribe_state_rev();
    assert_eq!(*rev_rx.borrow(), 0);

    let now = 1_750_000_000i64;
    assert!(acl.find_active_cert_grant().await.is_none());

    let mut expected_rev = 0u64;

    // Add second host device (`other_host`) with is_host = true.
    let other_host = fx.add_device(true);
    acl.apply_log_entry(other_host.entry, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);

    // Issue a RootPen grant for `other_host.pk` -> MUST NOT match `host_pk`.
    let entry_other = fx.issue_grant_with_id(
        other_host.pk,
        GrantId([0x01; 16]),
        hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX,
    );
    acl.apply_log_entry(entry_other, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(
        acl.find_active_cert_grant().await.is_none(),
        "grant belonging to another host must not match"
    );

    // Issue legacy past-expiry (> 0), finite, and CERT_GRANT_NO_EXPIRY_UNIX grants for `host_pk`.
    for (gid, exp) in [
        (GrantId([0x10; 16]), now - 10),
        (GrantId([0x11; 16]), now + 1_000),
        (GrantId([0x12; 16]), hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX),
    ] {
        let e = fx.issue_grant_with_id(host_pk, gid, exp);
        acl.apply_log_entry(e, None).await.unwrap();
        expected_rev += 1;
        assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    }

    // Picks deterministic grant with largest (expires_at_unix, grant_id) -> 0x12.
    let best = acl
        .find_active_cert_grant()
        .await
        .expect("active RootPen grant");
    assert_eq!(best.grant_id, GrantId([0x12; 16]));
    assert_eq!(best.expires_at_unix, hogman_dag::CERT_GRANT_NO_EXPIRY_UNIX);

    // Revoke 0x12 -> falls back to 0x11.
    let revoke_g2 = fx.revoke_grant(GrantId([0x12; 16]));
    acl.apply_log_entry(revoke_g2, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);

    let fallback = acl
        .find_active_cert_grant()
        .await
        .expect("should fall back to remaining valid RootPen grant");
    assert_eq!(fallback.grant_id, GrantId([0x11; 16]));

    // Revoke 0x11 -> D-135 Design A: legacy past-expiry (> 0) grant 0x10 STILL remains active!
    let revoke_g1 = fx.revoke_grant(GrantId([0x11; 16]));
    acl.apply_log_entry(revoke_g1, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);

    let legacy_active = acl
        .find_active_cert_grant()
        .await
        .expect("D-135: legacy past-expiry (> 0) grant must remain active until revoked");
    assert_eq!(legacy_active.grant_id, GrantId([0x10; 16]));
    assert_eq!(legacy_active.expires_at_unix, now - 10);

    // Revoke 0x10 -> no active grants remain.
    let revoke_g0 = fx.revoke_grant(GrantId([0x10; 16]));
    acl.apply_log_entry(revoke_g0, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(acl.find_active_cert_grant().await.is_none());
}

#[tokio::test]
async fn d135_legacy_past_expiry_grant_stays_active_for_tls_until_host_or_grant_revoked() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let peer = fx.add_device(false);

    // Issue a legacy grant whose nominal timestamp is far in the past (still > 0).
    let legacy_past_exp: i64 = 1_600_000_000;
    let gid = GrantId([0xD5; 16]);
    fx.issue_grant_with_id(host_pk, gid, legacy_past_exp);

    // Pure state preflight & live AclController both treat it as active.
    let state_grant = find_active_cert_grant_in_state(&fx.state, &host_pk)
        .expect("legacy past-expiry (> 0) grant must remain active while host is active");
    assert_eq!(state_grant.grant_id, gid);
    assert_eq!(state_grant.expires_at_unix, legacy_past_exp);

    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "legacy--mypen.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));
    assert_eq!(acl.find_active_cert_grant().await.unwrap().grant_id, gid);
    assert!(cert_resolver.has_cert(fqdn));

    // Kicking the host (RevokeDevice) immediately clears find_active_cert_grant AND TLS certs!
    let _other = peer;
    let revoke_host = fx.revoke_device(host_pk);
    let outcome = acl.apply_log_entry(revoke_host, None).await.unwrap();
    assert!(outcome.self_revoked);
    assert!(acl.find_active_cert_grant().await.is_none());
    assert!(find_active_cert_grant_in_state(&fx.state, &host_pk).is_none());
    assert!(cert_resolver.is_empty());
}

#[test]
fn verify_state_against_pin_enforces_checkpoint_prefix_binding_and_same_epoch_fork_rejection() {
    let fx = new_host_fixture();
    let genesis = fx.genesis_entry().clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_pk_owner = fx.owner_pk;
    let base_state = fx.state.clone();

    // Branch A (legitimate): seq 2 adds peer A.
    let mut state_a = base_state.clone();
    let peer_a = Ed25519SecretKey::generate().unwrap();
    let e2_a = sign_add_device_on(&state_a, &fx.owner_sk, &fx.gmk, &peer_a);
    state_a.apply_entry(e2_a, None).unwrap();

    // Pin captured at seq 2 on branch A.
    let pin_seq2 = AuthorityPinRecord::from_state(&state_a, 1);

    // 1. Direct checkpoint at seq 3 (cp.seq == pin.head_seq + 1) extending branch A -> ACCEPTED.
    let (cp3_a, blob3_a) = emit_cp_on(&state_a, &fx.owner_sk);
    let cold_cp3_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp3_a),
        Some(&blob3_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_cp3_a, &pin_seq2)
        .expect("cp at pin.head_seq + 1 matching prev_hash & prefix_chain_hash must verify");

    // 2. Forked branch B at seq 2 + checkpoint at seq 3 -> REJECTED!
    let mut state_b = base_state;
    let peer_b = Ed25519SecretKey::generate().unwrap();
    let e2_b = sign_add_device_on(&state_b, &fx.owner_sk, &fx.gmk, &peer_b);
    state_b.apply_entry(e2_b, None).unwrap();
    let (cp3_b, blob3_b) = emit_cp_on(&state_b, &fx.owner_sk);
    let cold_cp3_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp3_b),
        Some(&blob3_b),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp3_b, &pin_seq2).is_err(),
        "forked checkpoint at seq 3 MUST fail pin verification"
    );

    // 3. Chained checkpoint: pin at cp3_a (seq 3, head_is_checkpoint=true), add seq 4, emit cp5_a -> ACCEPTED.
    let mut state_a_after_cp3 = state_a.clone();
    state_a_after_cp3.apply_entry(cp3_a, Some(blob3_a)).unwrap();
    let pin_cp3 = AuthorityPinRecord::from_state(&state_a_after_cp3, 1);
    let peer_a4 = Ed25519SecretKey::generate().unwrap();
    let e4_a = sign_add_device_on(&state_a_after_cp3, &fx.owner_sk, &fx.gmk, &peer_a4);
    state_a_after_cp3.apply_entry(e4_a, None).unwrap();
    let (cp5_a, blob5_a) = emit_cp_on(&state_a_after_cp3, &fx.owner_sk);
    let cold_cp5_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp5_a),
        Some(&blob5_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_cp5_a, &pin_cp3)
        .expect("checkpoint chaining prev_checkpoint_seq == Some(3) & matching hash must verify");

    // 4. Forked checkpoint chain from cp3_b -> cp5_b against pin_cp3 -> REJECTED!
    let mut state_b_after_cp3 = state_b;
    state_b_after_cp3.apply_entry(cp3_b, Some(blob3_b)).unwrap();
    let peer_b4 = Ed25519SecretKey::generate().unwrap();
    let e4_b = sign_add_device_on(&state_b_after_cp3, &fx.owner_sk, &fx.gmk, &peer_b4);
    state_b_after_cp3.apply_entry(e4_b, None).unwrap();
    let (cp5_b, blob5_b) = emit_cp_on(&state_b_after_cp3, &fx.owner_sk);
    let cold_cp5_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp5_b),
        Some(&blob5_b),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp5_b, &pin_cp3).is_err(),
        "forked checkpoint chain with mismatched prev_checkpoint_hash MUST fail pin verification"
    );

    // 5. Same-epoch unlinked compacted jump (pin at seq 2, checkpoint at seq 4 with no direct link):
    //    MUST fail without recovery FreshnessAttestation, and SUCCEED with valid FreshnessAttestation!
    let mut state_a_skip = state_a.clone();
    let peer_a3 = Ed25519SecretKey::generate().unwrap();
    let e3_a = sign_add_device_on(&state_a_skip, &fx.owner_sk, &fx.gmk, &peer_a3);
    state_a_skip.apply_entry(e3_a, None).unwrap();
    let (cp4_a, blob4_a) = emit_cp_on(&state_a_skip, &fx.owner_sk);
    let cold_cp4_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp4_a),
        Some(&blob4_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp4_a, &pin_seq2).is_err(),
        "unlinked same-epoch compacted jump (cp.seq >= pin.head_seq + 2) MUST fail closed without freshness attestation"
    );

    let now_unix = 1_750_000_000i64;
    let valid_att = sign_freshness_attestation(
        &fx.rec_bundle.sk_recovery,
        fx.group_id,
        1,
        1,
        cold_cp4_a.head_seq(),
        *cold_cp4_a.head_hash().as_bytes(),
        now_unix - 10,
        now_unix + 3_600,
    )
    .unwrap();
    verify_state_against_pin_with_freshness(&cold_cp4_a, &pin_seq2, Some((&valid_att, now_unix)))
        .expect("recovery-signed FreshnessAttestation covering compacted checkpoint must verify");

    // Expired freshness attestation MUST fail closed.
    assert!(
        verify_state_against_pin_with_freshness(
            &cold_cp4_a,
            &pin_seq2,
            Some((&valid_att, now_unix + 3_600)),
        )
        .is_err()
    );

    // 6. Recovery-anchored RotateOwner (owner_epoch 1 -> 2) followed by checkpoint at seq 4:
    //    spine carries RotateOwner, so higher owner_epoch succeeds without FreshnessAttestation.
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let (rot, _new_gmk) = fx.build_rotate_owner_at(
        state_a.head_seq(),
        state_a.head_hash(),
        new_owner_sk.public_key(),
        BTreeSet::new(),
        None,
    );
    let mut state_rot = state_a;
    state_rot.apply_entry(rot.clone(), None).unwrap();
    let (cp_rot, blob_rot) = emit_cp_on(&state_rot, &new_owner_sk);
    let cold_rot = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot],
        Some(&cp_rot),
        Some(&blob_rot),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_rot, &pin_seq2).expect(
        "compacted checkpoint after recovery-anchored RotateOwner (owner_epoch 2 > 1) must verify",
    );
}

#[test]
fn security_preaudit_h1_h2_rejects_cross_epoch_freshness_bypass_and_forged_prev_checkpoint_on_non_checkpoint_pin()
 {
    let mut fx = new_host_fixture();
    let genesis = fx.genesis_entry().clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_pk_owner = fx.owner_pk;

    // Build epoch-1 log up to seq 10 and mint a valid owner_epoch=1 attestation at head_seq=10.
    let _p2 = fx.add_device(false);
    let ep1_at_2 = fx.state.clone();
    for _ in 0..8 {
        fx.add_device(false);
    }
    assert_eq!(fx.state.head_seq(), 10);

    let now_unix = 1_780_000_000i64;
    let att_ep1_seq10 = sign_freshness_attestation(
        &fx.rec_bundle.sk_recovery,
        fx.group_id,
        1,
        1,
        fx.state.head_seq(),
        *fx.state.head_hash().as_bytes(),
        now_unix - 10,
        now_unix + FRESHNESS_MAX_TTL_SECS - 10,
    )
    .unwrap();

    // --- HIGH #2: Forged CheckpointBlob claiming prev_checkpoint_seq == Some(pin.head_seq)
    //     against a NON-checkpoint pin (head_is_checkpoint == false) MUST BE REJECTED! ---
    let pin_non_cp_seq2 = AuthorityPinRecord::from_state(&ep1_at_2, 1);
    let mut ep1_at_4 = ep1_at_2.clone();
    for _ in 0..2 {
        let peer = Ed25519SecretKey::generate().unwrap();
        let e = sign_add_device_on(&ep1_at_4, &fx.owner_sk, &fx.gmk, &peer);
        ep1_at_4.apply_entry(e, None).unwrap();
    }
    let mut forged_prev_cp_blob = ep1_at_4.build_checkpoint_blob().unwrap();
    assert_eq!(forged_prev_cp_blob.seq, 5);
    forged_prev_cp_blob.prev_checkpoint_seq = Some(ep1_at_2.head_seq());
    forged_prev_cp_blob.prev_checkpoint_hash = Some(ep1_at_2.head_hash());
    let forged_prev_cp_entry = sign_cp_from_blob(&ep1_at_4, &fx.owner_sk, &forged_prev_cp_blob);
    let cold_forged_prev_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&forged_prev_cp_entry),
        Some(&forged_prev_cp_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_forged_prev_cp, &pin_non_cp_seq2).is_err(),
        "forged prev_checkpoint_seq against non-checkpoint pin MUST be rejected"
    );

    // --- HIGH #1: Valid owner_epoch=1 attestation with head_seq=10 CANNOT bypass
    //     a forged owner_epoch=2 compacted checkpoint at seq=15! ---
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let rot_op = fx.rotate_owner(owner2_sk.clone());
    let ep2_base = fx.state.clone();

    let mut ep2_honest = ep2_base.clone();
    let peer_ep2_honest = Ed25519SecretKey::generate().unwrap();
    let e_honest = sign_add_device_on(&ep2_honest, &owner2_sk, &fx.gmk, &peer_ep2_honest);
    ep2_honest.apply_entry(e_honest, None).unwrap();
    let pin_ep2_seq12 = AuthorityPinRecord::from_state(&ep2_honest, 2);

    // Diverged owner_epoch=2 fork compacted at seq=15.
    let mut ep2_forged = ep2_base;
    for _ in 0..3 {
        let peer = Ed25519SecretKey::generate().unwrap();
        let e = sign_add_device_on(&ep2_forged, &owner2_sk, &fx.gmk, &peer);
        ep2_forged.apply_entry(e, None).unwrap();
    }
    let forged_cp_blob = ep2_forged.build_checkpoint_blob().unwrap();
    assert_eq!(forged_cp_blob.seq, 15);
    let forged_cp_entry = sign_cp_from_blob(&ep2_forged, &owner2_sk, &forged_cp_blob);
    let cold_forged_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot_op],
        Some(&forged_cp_entry),
        Some(&forged_cp_blob),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();

    let err_h1 = verify_state_against_pin_with_freshness(
        &cold_forged_cp,
        &pin_ep2_seq12,
        Some((&att_ep1_seq10, now_unix)),
    )
    .expect_err(
        "owner_epoch=1 attestation (head_seq=10) MUST NOT bypass owner_epoch=2 checkpoint at seq=15",
    );
    assert!(
        err_h1.to_string().contains("owner_epoch"),
        "expected owner_epoch mismatch error, got: {err_h1}"
    );
}

#[tokio::test]
async fn b1_b2_hostd_pin_verifies_embedded_freshness_and_rejects_old_epoch_replay() {
    let mut fx = new_host_fixture();
    let ep1_state = fx.state.clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_pk_owner = fx.owner_pk;

    let acl = AclController::with_pin(
        ep1_state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
        genesis_hash,
        genesis_pk_owner,
        1,
    )
    .expect("init AclController");

    // RotateOwner (1 -> 2)
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let rot_own = fx.rotate_owner(owner2_sk);
    acl.apply_log_entry(rot_own, None).await.unwrap();

    // RotateRecoveryKey (1 -> 2)
    let (_prev_rec, rot_rec) = fx.rotate_recovery();
    acl.apply_log_entry(rot_rec, None).await.unwrap();

    // Live AclController high-water marks MUST record max_attestation_owner_epoch=2 & max_attestation_recovery_epoch=2!
    assert_eq!(acl.max_attestation_owner_epoch(), 2);
    assert_eq!(acl.max_attestation_recovery_epoch(), 2);

    // Replaying epoch-1 state against epoch-2 pin MUST fail closed both via AclController and verify_state_against_pin!
    assert!(
        acl.replace_verified_authority_state(ep1_state.clone(), BTreeMap::new())
            .await
            .is_err(),
        "replaying epoch-1 state against live epoch-2 controller MUST be rejected"
    );
    let pin = AuthorityPinRecord::from_state(&fx.state, 2);
    assert_eq!(pin.max_attestation_owner_epoch, 2);
    assert_eq!(pin.max_attestation_recovery_epoch, 2);
    assert!(
        verify_state_against_pin(&ep1_state, &pin).is_err(),
        "replaying epoch-1 state/attestation against epoch-2 pin MUST be rejected"
    );
    let mut att_hwm_only_pin = AuthorityPinRecord::from_state(&ep1_state, 1);
    att_hwm_only_pin.max_attestation_owner_epoch = 2;
    assert!(
        verify_state_against_pin(&ep1_state, &att_hwm_only_pin).is_err(),
        "max_attestation_owner_epoch=2 MUST reject epoch-1 embedded attestation unconditionally"
    );
}

#[test]
fn lower_hostd_plus_one_checkpoint_rejects_dropped_revocations_and_lowered_alg_floors() {
    struct PermissiveVerifier;
    impl EntryVerifier for PermissiveVerifier {
        fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> hogman_dag::Result<EntryHash> {
            let hash = entry.body.entry_hash()?;
            entry
                .body
                .author
                .verify_strict(hash.as_bytes(), &entry.signature)?;
            Ok(hash)
        }
        fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
        fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
    }

    let mut fx = new_host_fixture();
    let genesis = fx.genesis_entry().clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_pk_owner = fx.owner_pk;

    // Add peer, revoke peer, issue grant, revoke grant -> pin captures both revocations!
    let peer = fx.add_device(false);
    fx.revoke_device(peer.pk);

    let grant_id = GrantId([0x77; 16]);
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    fx.issue_grant_with_id(fx.initial_device_pk, grant_id, exp);
    fx.revoke_grant(grant_id);

    let pin = AuthorityPinRecord::from_state(&fx.state, 1);
    assert!(pin.revoked_pubkeys.contains(&peer.pk));
    assert!(pin.revoked_grants.contains(&grant_id));

    // 1. Forged +1 checkpoint dropping revoked_pubkeys MUST be rejected!
    let mut drop_pk_blob = fx.state.build_checkpoint_blob().unwrap();
    drop_pk_blob.revoked_pubkeys.remove(&peer.pk);
    let drop_pk_cp = sign_cp_from_blob(&fx.state, &fx.owner_sk, &drop_pk_blob);
    let cold_drop_pk = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_pk_cp),
        Some(&drop_pk_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_drop_pk, &pin).is_err(),
        "+1 checkpoint dropping revoked_pubkeys MUST be rejected"
    );

    // 2. Forged +1 checkpoint dropping revoked_grants MUST be rejected!
    let mut drop_gr_blob = fx.state.build_checkpoint_blob().unwrap();
    drop_gr_blob.revoked_grants.remove(&grant_id);
    let drop_gr_cp = sign_cp_from_blob(&fx.state, &fx.owner_sk, &drop_gr_blob);
    let cold_drop_gr = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_gr_cp),
        Some(&drop_gr_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_drop_gr, &pin).is_err(),
        "+1 checkpoint dropping revoked_grants MUST be rejected"
    );

    // 3. Forged +1 checkpoint lowering min_sig_alg or min_wrap_alg MUST be rejected!
    let owner_sk = &fx.owner_sk;
    let host_sk = &fx.initial_device_sk;
    let (alg_gid, alg_rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::ReservedHybridTier2,
    )
    .unwrap();
    let mut alg_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    alg_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_pop = sign_device_pop(host_sk, &alg_gid, &alg_ek).unwrap();
    let alg_gmk = Gmk::generate().unwrap();
    let mut alg_host_wrap =
        wrap_gmk(&alg_gmk, &alg_ek, &alg_gid, 1, 1, &host_sk.public_key()).unwrap();
    alg_host_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut alg_rec_wrap = wrap_gmk(
        &alg_gmk,
        &alg_rec.ek_recovery,
        &alg_gid,
        1,
        1,
        &alg_rec.pk_recovery,
    )
    .unwrap();
    alg_rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: alg_rec.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: alg_rec.ek_recovery.clone(),
            enc_dk_recovery: alg_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            initial_device_ek: alg_ek,
            initial_device_pop: alg_pop,
            initial_device_is_host: true,
            initial_device_wrap: alg_host_wrap,
            recovery_wrap: alg_rec_wrap,
            key_commit: compute_key_commit(&alg_gid, 1, 1, &alg_gmk),
            directory: encrypt_directory(
                &alg_gmk,
                &alg_gid,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &alg_rec.sk_recovery,
                alg_gid,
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
    .sign(owner_sk)
    .unwrap();
    let mut alg_state =
        AuthorityState::from_genesis_with_verifier(alg_genesis.clone(), &PermissiveVerifier)
            .unwrap();
    let raise = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 2,
        prev_hash: alg_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(owner_sk)
    .unwrap();
    alg_state
        .apply_entry_with_verifier(raise, None, &PermissiveVerifier)
        .unwrap();
    let alg_pin = AuthorityPinRecord::from_state(&alg_state, 1);

    let mut lower_sig_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_sig_blob.min_sig_alg = SigAlg::Ed25519;
    let lower_sig_cp = sign_cp_from_blob(&alg_state, owner_sk, &lower_sig_blob);
    let cold_lower_sig = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_sig_cp),
        Some(&lower_sig_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_lower_sig, &alg_pin).is_err(),
        "+1 checkpoint lowering min_sig_alg MUST be rejected"
    );

    let mut lower_wrap_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_wrap_blob.min_wrap_alg = WrapAlg::X25519MlKem768;
    let lower_wrap_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: lower_wrap_blob.seq,
        prev_hash: lower_wrap_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_wrap_blob.blob_hash().unwrap(),
        }),
    }
    .sign(owner_sk)
    .unwrap();
    let cold_lower_wrap = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_wrap_cp),
        Some(&lower_wrap_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_lower_wrap, &alg_pin).is_err(),
        "+1 checkpoint lowering min_wrap_alg MUST be rejected"
    );
}

#[tokio::test]
async fn v022_set_device_host_false_cancels_sessions_connections_clears_certs_and_revokes_grants_without_revoke_grant()
 {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let peer = fx.add_device(false);

    let now = 1_800_000_000i64;
    fx.issue_grant_with_id(host_pk, GrantId([0xA1; 16]), now + 86_400);

    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(
        "app--mypen.p.hogpen.network",
        make_test_certified_key("app--mypen.p.hogpen.network"),
    );
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));
    assert_eq!(cert_resolver.len(), 1);
    assert!(acl.find_active_cert_grant().await.is_some());

    let root_session = acl
        .register_and_authorize(peer.pk)
        .await
        .expect("root session authorized");
    let conn_closer = Arc::new(RecordingConnCloser::default());
    let _conn_guard = acl
        .register_and_authorize_connection(
            peer.pk,
            Arc::clone(&conn_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .expect("peer connection authorized");

    let mut state_rev_rx = acl.subscribe_state_rev();
    let rev_before = *state_rev_rx.borrow_and_update();
    let self_revoked_tok = acl.self_revoked_token();
    assert!(!self_revoked_tok.is_cancelled());

    // Apply ONLY SetDeviceHost(self, false) — NO separate RevokeGrant op!
    let disable_host = fx.set_device_host(host_pk, false);
    let outcome = acl
        .apply_log_entry(disable_host, None)
        .await
        .expect("SetDeviceHost(false) must apply cleanly");

    assert!(
        outcome.self_revoked,
        "SetDeviceHost(false) on self must set self_revoked"
    );
    assert!(acl.is_self_revoked());
    assert!(
        self_revoked_tok.is_cancelled(),
        "self_revoked_token must fire for HostdServer teardown"
    );
    assert!(
        root_session.token().is_cancelled(),
        "active Root-Pen share session must be cancelled"
    );
    assert_eq!(
        conn_closer.closed_code(),
        Some(HOSTD_CLOSE_CODE_REVOKED),
        "active peer connection must be closed with HOSTD_CLOSE_CODE_REVOKED"
    );
    assert!(
        cert_resolver.is_empty(),
        "attached ShareCertResolver must be cleared immediately"
    );
    assert!(
        acl.find_active_cert_grant().await.is_none(),
        "RootPen CertGrant must be invalidated without any separate RevokeGrant"
    );
    assert_eq!(
        *state_rev_rx.borrow_and_update(),
        rev_before + 1,
        "state_rev_tx must wake on SetDeviceHost"
    );
    assert!(
        acl.register_and_authorize(peer.pk).await.is_err(),
        "new peer sessions must be rejected once hostd is disabled via SetDeviceHost(false)"
    );
}

#[tokio::test]
async fn v022_batch_revoke_device_kicks_all_revoked_peers_in_one_op() {
    let mut fx = new_host_fixture();
    let p1 = fx.add_device(false);
    let p2 = fx.add_device(false);
    let p3 = fx.add_device(false);
    let stay = fx.add_device(false);

    let acl = AclController::new(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    )
    .unwrap();
    let mut state_rev_rx = acl.subscribe_state_rev();
    let rev_before = *state_rev_rx.borrow_and_update();

    let mut sessions = Vec::new();
    let mut closers = Vec::new();
    let mut conn_guards = Vec::new();
    for pk in [p1.pk, p2.pk, p3.pk, stay.pk] {
        let root_s = acl.register_and_authorize(pk).await.unwrap();
        let closer = Arc::new(RecordingConnCloser::default());
        let guard = acl
            .register_and_authorize_connection(pk, Arc::clone(&closer) as Arc<dyn ConnectionCloser>)
            .await
            .unwrap();
        sessions.push((pk, root_s));
        closers.push((pk, closer));
        conn_guards.push(guard);
    }

    // Revoke p1 + additional {p2, p3} in ONE batch RevokeDevice op.
    let batch_revoke = fx.revoke_devices(p1.pk, BTreeSet::from([p2.pk, p3.pk]));
    let outcome = acl
        .apply_log_entry(batch_revoke, None)
        .await
        .expect("batch RevokeDevice must apply cleanly");

    let kicked_set: BTreeSet<_> = outcome.root_kicked_peers.iter().copied().collect();
    assert_eq!(kicked_set.len(), 3);
    assert!(kicked_set.contains(&p1.pk));
    assert!(kicked_set.contains(&p2.pk));
    assert!(kicked_set.contains(&p3.pk));
    assert!(!kicked_set.contains(&stay.pk));
    assert!(!outcome.self_revoked);
    assert_eq!(*state_rev_rx.borrow_and_update(), rev_before + 1);

    for (pk, root_s) in &sessions {
        if *pk == stay.pk {
            assert!(
                !root_s.token().is_cancelled(),
                "unrevoked peer root session must stay live"
            );
        } else {
            assert!(
                root_s.token().is_cancelled(),
                "revoked peer root session must be cancelled"
            );
        }
    }
    for (pk, closer) in &closers {
        if *pk == stay.pk {
            assert_eq!(
                closer.closed_code(),
                None,
                "unrevoked peer connection must stay open"
            );
        } else {
            assert_eq!(
                closer.closed_code(),
                Some(HOSTD_CLOSE_CODE_REVOKED),
                "every peer in batch RevokeDevice must have its connection closed immediately"
            );
        }
    }
    drop(conn_guards);
}

#[tokio::test]
async fn v022_commit_owner_ek_wakes_state_rev_tx() {
    let fx = new_host_fixture();
    let acl = AclController::new(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    )
    .unwrap();
    let mut rev_rx = acl.subscribe_state_rev();
    let expected_rev = *rev_rx.borrow_and_update();

    let commit_ek = fx.sign_owner_op(
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0xCD; 32],
        }),
    );
    acl.apply_log_entry(commit_ek, None).await.unwrap();
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev + 1);
}

#[tokio::test]
async fn d100_delete_pen_and_cancel_delete_manage_sessions_certs_and_grants_without_self_revoke() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let peer = fx.add_device(false);

    let now = 1_800_000_000i64;
    let grant_id = GrantId([0xD1; 16]);
    fx.issue_grant_with_id(host_pk, grant_id, now + 86_400);

    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--delpen.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));
    assert_eq!(cert_resolver.len(), 1);

    assert_eq!(
        acl.find_active_cert_grant()
            .await
            .expect("grant active before DeletePen")
            .grant_id,
        grant_id
    );

    let session = acl
        .register_and_authorize(peer.pk)
        .await
        .expect("session authorized before DeletePen");
    let conn_closer = Arc::new(RecordingConnCloser::default());
    let _conn_guard = acl
        .register_and_authorize_connection(
            peer.pk,
            Arc::clone(&conn_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .expect("connection authorized before DeletePen");

    let mut rev_rx = acl.subscribe_state_rev();
    let mut expected_rev = *rev_rx.borrow_and_update();
    let self_revoked_tok = acl.self_revoked_token();

    // 1. DeletePen by owner: cancels active sessions & conns with HOSTD_CLOSE_CODE_PENDING_DELETE,
    //    clears certs, rejects new scopes, hides cert grants, keeps self_revoked false.
    let delete_entry = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: now as u64,
        }),
    );
    let delete_seq = delete_entry.body.seq;
    fx.state.apply_entry(delete_entry.clone(), None).unwrap();

    let del_outcome = acl
        .apply_log_entry(delete_entry, None)
        .await
        .expect("DeletePen must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(del_outcome.pen_pending_delete);
    assert!(!del_outcome.pen_frozen);
    assert!(!del_outcome.self_revoked);
    assert!(acl.is_pending_delete().await);
    assert!(!acl.is_self_revoked());
    assert!(
        !self_revoked_tok.is_cancelled(),
        "DeletePen must NOT cancel self_revoked_token so registry watch stays alive for CancelDelete"
    );
    assert!(session.token().is_cancelled());
    assert_eq!(
        conn_closer.closed_code(),
        Some(HOSTD_CLOSE_CODE_PENDING_DELETE)
    );
    assert!(
        cert_resolver.is_empty(),
        "DeletePen must clear cached TLS certificates"
    );
    assert!(
        acl.find_active_cert_grant().await.is_none(),
        "DeletePen must disable active CertGrant lookup"
    );
    assert!(
        find_active_cert_grant_in_state(&fx.state, &host_pk).is_none(),
        "find_active_cert_grant_in_state must return None while pending deletion"
    );
    let denied_err = acl
        .register_and_authorize(peer.pk)
        .await
        .expect_err("new peer scope must be rejected while pending deletion");
    assert!(
        denied_err.to_string().contains("pending deletion"),
        "unexpected error: {denied_err}"
    );

    // 2. Re-attaching a resolver while pending deletion must also clear it.
    let late_resolver = ShareCertResolver::new();
    late_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&late_resolver));
    assert!(
        late_resolver.is_empty(),
        "attach_cert_resolver must clear certs while pen is pending deletion"
    );

    // 3. CancelDelete by owner clears pending delete, wakes state_rev_tx, and restores
    //    peer authorization, cert grant visibility, and serving on the attached resolver.
    let cancel_entry = fx.sign_owner_op(None, LogOp::CancelDelete(CancelDeleteOp { delete_seq }));
    fx.state.apply_entry(cancel_entry.clone(), None).unwrap();

    let cancel_outcome = acl
        .apply_log_entry(cancel_entry, None)
        .await
        .expect("CancelDelete by owner must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(!cancel_outcome.pen_pending_delete);
    assert!(!cancel_outcome.self_revoked);
    assert!(!acl.is_pending_delete().await);
    assert_eq!(
        acl.find_active_cert_grant()
            .await
            .expect("grant restored after CancelDelete")
            .grant_id,
        grant_id
    );
    let _restored_session = acl
        .register_and_authorize(peer.pk)
        .await
        .expect("peer authorization must be restored after CancelDelete");
    late_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    assert!(
        late_resolver.has_cert(fqdn),
        "attached ShareCertResolver handle must remain usable after CancelDelete"
    );

    // 4. CancelDelete by recovery key also restores state cleanly.
    let delete_entry_2 = fx.sign_owner_op(
        None,
        LogOp::DeletePen(DeletePenOp {
            requested_at_unix: (now + 10) as u64,
        }),
    );
    let delete_seq_2 = delete_entry_2.body.seq;
    fx.state.apply_entry(delete_entry_2.clone(), None).unwrap();
    acl.apply_log_entry(delete_entry_2, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(late_resolver.is_empty());

    let cancel_by_recovery = fx.sign_as(
        &fx.rec_bundle.sk_recovery,
        None,
        LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete_seq_2,
        }),
    );
    let rec_cancel_outcome = acl
        .apply_log_entry(cancel_by_recovery, None)
        .await
        .expect("CancelDelete by recovery key must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(!rec_cancel_outcome.pen_pending_delete);
    assert!(!acl.is_pending_delete().await);
    assert_eq!(
        acl.find_active_cert_grant()
            .await
            .expect("grant restored after recovery CancelDelete")
            .grant_id,
        grant_id
    );
}

#[tokio::test]
async fn d100_self_revoke_other_peer_kicks_peer_without_gmk_rotation_or_host_quarantine() {
    let mut fx = new_host_fixture();
    let peer_a = fx.add_device(false);
    let peer_b = fx.add_device(false);

    let initial_gmk_epoch = fx.state.gmk_epoch();
    let acl = AclController::new(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    )
    .unwrap();
    let sess_a = acl.register_and_authorize(peer_a.pk).await.unwrap();
    let sess_b = acl.register_and_authorize(peer_b.pk).await.unwrap();
    let closer_a = Arc::new(RecordingConnCloser::default());
    let _conn_a = acl
        .register_and_authorize_connection(
            peer_a.pk,
            Arc::clone(&closer_a) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let closer_b = Arc::new(RecordingConnCloser::default());
    let _conn_b = acl
        .register_and_authorize_connection(
            peer_b.pk,
            Arc::clone(&closer_b) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    let self_revoke_a = fx.sign_as(
        &peer_a.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_a.pk,
        }),
    );
    fx.state.apply_entry(self_revoke_a.clone(), None).unwrap();

    let outcome = acl
        .apply_log_entry(self_revoke_a, None)
        .await
        .expect("SelfRevokeDevice by peer must apply cleanly");

    assert_eq!(fx.state.gmk_epoch(), initial_gmk_epoch, "GMK must NOT rotate");
    assert_eq!(outcome.root_kicked_peers, vec![peer_a.pk]);
    assert!(!outcome.self_revoked);
    assert!(!outcome.pen_pending_delete);
    assert!(!acl.is_self_revoked());
    assert!(!acl.self_revoked_token().is_cancelled());
    assert!(sess_a.token().is_cancelled());
    assert_eq!(closer_a.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(!sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), None);
}

#[tokio::test]
async fn d100_self_revoke_own_host_triggers_full_quarantine_teardown() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let peer = fx.add_device(false);

    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--selfhost.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));

    let peer_session = acl.register_and_authorize(peer.pk).await.unwrap();
    let peer_closer = Arc::new(RecordingConnCloser::default());
    let _peer_conn = acl
        .register_and_authorize_connection(
            peer.pk,
            Arc::clone(&peer_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let self_revoked_tok = acl.self_revoked_token();

    let self_revoke_host = fx.sign_as(
        &fx.initial_device_sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: host_pk,
        }),
    );

    let outcome = acl
        .apply_log_entry(self_revoke_host, None)
        .await
        .expect("SelfRevokeDevice on own host must apply cleanly");

    assert!(outcome.self_revoked);
    assert!(acl.is_self_revoked());
    assert!(self_revoked_tok.is_cancelled());
    assert!(cert_resolver.is_empty());
    assert!(peer_session.token().is_cancelled());
    assert_eq!(peer_closer.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(acl.register_and_authorize(peer.pk).await.is_err());
}

#[tokio::test]
async fn g6_replace_verified_authority_state_fail_closed_and_external_entries_hook() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let peer_a = fx.add_device(false);
    let peer_b = fx.add_device(false);
    let prev_state = fx.state.clone();

    let acl = AclController::new(fx.state.clone(), host_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();

    let forwarded_entries: Arc<Mutex<Vec<SignedLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let forwarded_clone = Arc::clone(&forwarded_entries);
    acl.set_on_external_entries_hook(Some(Arc::new(move |entries| {
        forwarded_clone.lock().unwrap().extend(entries);
    })));

    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--g6test.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));

    let sess_a = acl.register_and_authorize(peer_a.pk).await.unwrap();
    let closer_a = Arc::new(RecordingConnCloser::default());
    let _conn_a = acl
        .register_and_authorize_connection(
            peer_a.pk,
            Arc::clone(&closer_a) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    let sess_b = acl.register_and_authorize(peer_b.pk).await.unwrap();
    let closer_b = Arc::new(RecordingConnCloser::default());
    let _conn_b = acl
        .register_and_authorize_connection(
            peer_b.pk,
            Arc::clone(&closer_b) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    // 1. replace_verified_authority_state kicks peer_a without invoking on_external_entries.
    let revoke_a = fx.sign_as(
        &peer_a.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_a.pk,
        }),
    );
    fx.state.apply_entry(revoke_a, None).unwrap();

    let mut rev_rx = acl.subscribe_state_rev();
    let rev_before = *rev_rx.borrow_and_update();
    acl.replace_verified_authority_state(fx.state.clone(), BTreeMap::new())
        .await
        .expect("verified replacement state must apply cleanly");
    assert_eq!(*rev_rx.borrow_and_update(), rev_before + 1);
    assert!(sess_a.token().is_cancelled());
    assert_eq!(closer_a.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(!sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), None);
    assert!(
        forwarded_entries.lock().unwrap().is_empty(),
        "daemon-pushed replace_verified_authority_state must not echo back to external hook"
    );

    // 2. Rollback to prev_state (older head_seq) MUST be rejected.
    let rollback_err = acl
        .replace_verified_authority_state(prev_state, BTreeMap::new())
        .await
        .expect_err("rollback to older head_seq must be rejected");
    assert!(
        rollback_err.to_string().contains("rollback"),
        "unexpected rollback error: {rollback_err}"
    );

    // 3. Peer gossip entry revoking peer_b IS forwarded to on_external_entries hook.
    let revoke_b = fx.sign_as(
        &peer_b.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_b.pk,
        }),
    );
    let gossip_cbor = revoke_b.to_canonical_cbor().unwrap();
    let applied = acl
        .ingest_peer_gossip_cbor(&[gossip_cbor])
        .await
        .expect("gossip entry must apply cleanly");
    assert_eq!(applied, 1);
    assert!(sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert_eq!(forwarded_entries.lock().unwrap().len(), 1);
    assert_eq!(
        forwarded_entries.lock().unwrap()[0].body.seq,
        revoke_b.body.seq
    );

    // 4. fail_closed_unverified_state immediately quarantines, clears certs, cancels host sessions.
    let host_sess = acl.register_and_authorize(host_pk).await.unwrap();
    let host_closer = Arc::new(RecordingConnCloser::default());
    let _host_conn = acl
        .register_and_authorize_connection(
            host_pk,
            Arc::clone(&host_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let self_revoked_tok = acl.self_revoked_token();
    let rev_before_fc = *rev_rx.borrow_and_update();

    acl.fail_closed_unverified_state("unverified daemon snapshot");

    assert!(acl.is_unverified_fail_closed());
    assert!(
        !acl.is_self_revoked(),
        "fail_closed_unverified_state must not set self_revoked so cached ACME disk certs are preserved"
    );
    assert!(self_revoked_tok.is_cancelled());
    assert!(cert_resolver.is_empty());
    assert!(host_sess.token().is_cancelled());
    assert_eq!(host_closer.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert_eq!(*rev_rx.borrow_and_update(), rev_before_fc + 1);
    assert!(acl.register_and_authorize(host_pk).await.is_err());
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_same_epoch_unfreeze_and_stays_frozen() {
    let fx = new_host_fixture();
    let base_state = fx.state.clone();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();
    let peer_c_sk = Ed25519SecretKey::generate().unwrap();

    // Two conflicting owner-signed entries at (owner_epoch=1, seq=2).
    let entry_2a = sign_add_device_on(&base_state, &fx.owner_sk, &fx.gmk, &peer_a_sk);
    let entry_2b = sign_add_device_on(&base_state, &fx.owner_sk, &fx.gmk, &peer_b_sk);

    let mut unfrozen_longer = base_state.clone();
    unfrozen_longer.apply_entry(entry_2a.clone(), None).unwrap();
    let entry_3a = sign_add_device_on(&unfrozen_longer, &fx.owner_sk, &fx.gmk, &peer_c_sk);
    unfrozen_longer.apply_entry(entry_3a, None).unwrap();
    assert!(!unfrozen_longer.is_frozen());
    assert_eq!(unfrozen_longer.owner_epoch(), 1);
    assert_eq!(unfrozen_longer.head_seq(), 3);

    // Freeze the AclController at (owner_epoch=1, seq=2) by applying 2a then conflicting 2b.
    let acl = AclController::new(
        base_state,
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    )
    .unwrap();
    acl.apply_log_entry(entry_2a, None).await.unwrap();
    let eq_err = acl
        .apply_log_entry(entry_2b, None)
        .await
        .expect_err("conflicting same-epoch entry must trigger equivocation freeze");
    assert!(matches!(
        eq_err,
        HostdError::Dag(DagError::Equivocation { .. })
    ));
    assert!(acl.is_frozen().await);

    // Replacing with an unfrozen same-epoch state MUST be rejected and keep controller frozen!
    let replace_err = acl
        .replace_verified_authority_state(unfrozen_longer, BTreeMap::new())
        .await
        .expect_err("frozen AclController must reject same-epoch unfrozen replacement");
    assert!(
        matches!(
            replace_err,
            HostdError::Dag(DagError::Equivocation {
                owner_epoch: 1,
                seq: 2
            })
        ),
        "unexpected error: {replace_err:?}"
    );
    assert!(acl.is_frozen().await, "controller must remain frozen");
    assert_eq!(acl.head_seq().await, 2);
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_longer_same_epoch_equivocating_fork() {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let host_sk = fx.initial_device_sk.clone();

    // seq=2: add other_host; seq=3: promote other_host; seq=4: issue a CertGrant.
    let other_host = fx.add_device(false);
    fx.set_device_host(other_host.pk, true);
    let grant_id = GrantId([0x77; 16]);
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    fx.issue_grant_with_id(host_pk, grant_id, exp);
    let common = fx.state.clone();
    assert_eq!(common.head_seq(), 4);

    // Case A: Canonical state has seq=5 RevokeGrant; longer fork has seq=5', 6' dropping RevokeGrant!
    let mut state_revoke_grant = common.clone();
    let revoke_grant = sign_op_on(
        &state_revoke_grant,
        &fx.owner_sk,
        None,
        LogOp::RevokeGrant(hogman_dag::RevokeGrantOp { grant_id }),
    );
    state_revoke_grant.apply_entry(revoke_grant, None).unwrap();
    assert_eq!(state_revoke_grant.head_seq(), 5);

    let mut longer_fork = common.clone();
    for _ in 0..2 {
        let fork_dev = Ed25519SecretKey::generate().unwrap();
        let e = sign_add_device_on(&longer_fork, &fx.owner_sk, &fx.gmk, &fork_dev);
        longer_fork.apply_entry(e, None).unwrap();
    }
    assert_eq!(longer_fork.head_seq(), 6);

    let acl_a = AclController::new(state_revoke_grant, host_pk, Some(host_sk.clone())).unwrap();
    assert!(
        acl_a
            .replace_verified_authority_state(longer_fork.clone(), BTreeMap::new())
            .await
            .is_err(),
        "longer same-epoch fork dropping RevokeGrant must be rejected"
    );
    assert_eq!(acl_a.head_seq().await, 5);

    // Case B: Canonical state has seq=5 SetDeviceHost(other_host, false) (no revoked_grants or
    // revoked_pubkeys change!); longer fork seq=5', 6' with different hash at seq=5 MUST STILL
    // be rejected by entry_hash(5) continuity check!
    let mut state_demote = common;
    let demote_other = sign_op_on(
        &state_demote,
        &fx.owner_sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: other_host.pk,
            is_host: false,
        }),
    );
    state_demote.apply_entry(demote_other, None).unwrap();

    let acl_b = AclController::new(state_demote, host_pk, Some(host_sk)).unwrap();
    assert!(
        acl_b
            .replace_verified_authority_state(longer_fork, BTreeMap::new())
            .await
            .is_err(),
        "longer same-epoch fork diverging from seq=5 SetDeviceHost(false) hash must be rejected"
    );
    assert_eq!(acl_b.head_seq().await, 5);
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_resurrection_after_fail_closed_stop_or_quarantine()
 {
    let mut fx = new_host_fixture();
    let host_pk = fx.initial_device_pk;
    let host_sk = fx.initial_device_sk.clone();
    let state1 = fx.state.clone();

    let peer = Ed25519SecretKey::generate().unwrap();
    let mut state2 = state1.clone();
    let add_peer = sign_add_device_on(&state2, &fx.owner_sk, &fx.gmk, &peer);
    state2.apply_entry(add_peer, None).unwrap();

    // 1. After fail_closed_unverified_state -> replacement MUST fail closed.
    let acl_unverified = AclController::new(state1.clone(), host_pk, Some(host_sk.clone())).unwrap();
    acl_unverified.fail_closed_unverified_state("unverified snapshot");
    assert!(acl_unverified.is_unverified_fail_closed());
    assert!(!acl_unverified.is_self_revoked());
    assert!(matches!(
        acl_unverified
            .replace_verified_authority_state(state2.clone(), BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert_eq!(acl_unverified.head_seq().await, 1);

    // 2. After mark_stopped -> replacement MUST fail closed.
    let acl_stopped = AclController::new(state1.clone(), host_pk, Some(host_sk.clone())).unwrap();
    acl_stopped.mark_stopped();
    assert!(acl_stopped.is_stopped());
    assert!(!acl_stopped.is_self_revoked());
    assert!(matches!(
        acl_stopped
            .replace_verified_authority_state(state2, BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert_eq!(acl_stopped.head_seq().await, 1);

    // 3. After true self-revocation (SetDeviceHost(false)) -> replacement MUST fail closed.
    let acl_revoked = AclController::new(state1, host_pk, Some(host_sk)).unwrap();
    let demote_self = fx.set_device_host(host_pk, false);
    acl_revoked
        .apply_log_entry(demote_self, None)
        .await
        .unwrap();
    assert!(acl_revoked.is_self_revoked());

    fx.set_device_host(host_pk, true);
    assert!(matches!(
        acl_revoked
            .replace_verified_authority_state(fx.state.clone(), BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert!(acl_revoked.is_self_revoked());
    assert_eq!(acl_revoked.head_seq().await, 2);
}

#[tokio::test]
async fn ingest_log_batch_forwards_equivocating_entry_to_on_external_entries() {
    let fx = new_host_fixture();
    let base_state = fx.state.clone();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();

    // Two conflicting owner-signed entries at (owner_epoch=1, seq=2).
    let entry_2a = sign_add_device_on(&base_state, &fx.owner_sk, &fx.gmk, &peer_a_sk);
    let entry_2b = sign_add_device_on(&base_state, &fx.owner_sk, &fx.gmk, &peer_b_sk);
    let expected_hash = entry_2b.entry_hash().unwrap();

    let mut state = base_state;
    state.apply_entry(entry_2a, None).unwrap();

    let acl = AclController::new(state, fx.initial_device_pk, Some(fx.initial_device_sk.clone()))
        .unwrap();
    let forwarded: Arc<Mutex<Vec<SignedLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let forwarded_clone = Arc::clone(&forwarded);
    acl.set_on_external_entries_hook(Some(Arc::new(move |entries| {
        forwarded_clone.lock().unwrap().extend(entries);
    })));

    let err = acl
        .ingest_log_batch(vec![(entry_2b, None)])
        .await
        .expect_err("equivocating entry must return DagError::Equivocation");
    assert!(matches!(
        err,
        HostdError::Dag(DagError::Equivocation {
            owner_epoch: 1,
            seq: 2
        })
    ));
    assert!(acl.is_frozen().await);

    let captured = forwarded.lock().unwrap();
    assert_eq!(
        captured.len(),
        1,
        "ingest_log_batch MUST forward conflicting equivocating entry to on_external_entries"
    );
    assert_eq!(captured[0].body.seq, 2);
    assert_eq!(captured[0].entry_hash().unwrap(), expected_hash);
}

#[test]
fn in_memory_pin_scales_beyond_2000_revocations_across_epochs_with_d106_intact() {
    let fx = new_host_fixture();
    let genesis = fx.genesis_entry().clone();
    let genesis_hash = fx.genesis_hash();
    let genesis_pk_owner = fx.owner_pk;
    let base_state = fx.state.clone();

    // Epoch 1: build a verified checkpoint with 1,200 revoked device keys and 100 revoked grants
    // (~85 KiB compact JSON — already exceeding the former 64 KiB pin cap).
    let mut epoch1_revoked_pks = BTreeSet::new();
    for i in 0u32..1_200 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed[4] = 0xE1;
        epoch1_revoked_pks.insert(Ed25519SecretKey::from_bytes(seed).public_key());
    }
    let mut epoch1_revoked_grants = BTreeSet::new();
    for i in 0u32..100 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_le_bytes());
        gid_bytes[4] = 0xA1;
        epoch1_revoked_grants.insert(GrantId(gid_bytes));
    }

    let mut cp_blob_e1 = base_state.build_checkpoint_blob().unwrap();
    // Simulate a compacted checkpoint after 1,499 historical add/revoke operations (non-contiguous
    // from genesis seq=1, matching real compacted Layer-0 logs).
    cp_blob_e1.seq = 1_500;
    cp_blob_e1.prev_hash = EntryHash([0x11; 32]);
    cp_blob_e1.revoked_pubkeys = epoch1_revoked_pks.clone();
    cp_blob_e1.revoked_grants = epoch1_revoked_grants.clone();
    let cp_entry_e1 = sign_cp_from_blob(&base_state, &fx.owner_sk, &cp_blob_e1);

    let state_e1 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp_entry_e1),
        Some(&cp_blob_e1),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert_eq!(state_e1.revoked_pubkeys().len(), 1_200);
    assert_eq!(state_e1.revoked_grants().len(), 100);

    let e1_pin = AuthorityPinRecord::from_state(&state_e1, 1);

    // Epoch 2: RotateOwner (owner_epoch 1 -> 2), then emit a checkpoint adding 1,000 more revoked
    // devices and 50 more revoked grants (total 2,200 revoked devices + 150 revoked grants).
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let (rot_entry, _new_gmk) = fx.build_rotate_owner_at(
        state_e1.head_seq(),
        state_e1.head_hash(),
        new_owner_sk.public_key(),
        BTreeSet::new(),
        None,
    );

    let mut state_e2 = state_e1;
    state_e2.apply_entry(rot_entry.clone(), None).unwrap();

    let mut all_revoked_pks = epoch1_revoked_pks.clone();
    for i in 0u32..1_000 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed[4] = 0xE2;
        all_revoked_pks.insert(Ed25519SecretKey::from_bytes(seed).public_key());
    }
    let mut all_revoked_grants = epoch1_revoked_grants;
    for i in 0u32..50 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_le_bytes());
        gid_bytes[4] = 0xA2;
        all_revoked_grants.insert(GrantId(gid_bytes));
    }

    let mut cp_blob_e2 = state_e2.build_checkpoint_blob().unwrap();
    cp_blob_e2.seq = 3_000;
    cp_blob_e2.prev_hash = EntryHash([0x22; 32]);
    cp_blob_e2.revoked_pubkeys = all_revoked_pks.clone();
    cp_blob_e2.revoked_grants = all_revoked_grants.clone();
    let cp_entry_e2 = sign_cp_from_blob(&state_e2, &new_owner_sk, &cp_blob_e2);

    let final_state = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis.clone(), rot_entry.clone()],
        Some(&cp_entry_e2),
        Some(&cp_blob_e2),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();
    assert_eq!(final_state.revoked_pubkeys().len(), 2_200);
    assert_eq!(final_state.revoked_grants().len(), 150);

    // Verify D-106 cross-epoch subset check passes against the epoch-1 pin.
    verify_state_against_pin(&final_state, &e1_pin)
        .expect("D-106 cross-epoch subset check must pass when all revocations are retained");

    let e2_pin = AuthorityPinRecord::from_state(&final_state, 2);
    assert_eq!(e2_pin.revoked_pubkeys, all_revoked_pks);
    assert_eq!(e2_pin.revoked_grants, all_revoked_grants);
    verify_state_against_pin(&final_state, &e2_pin)
        .expect("epoch-2 state must verify cleanly against epoch-2 pin");

    // D-106 negative check: dropping even ONE epoch-1 revoked device across epochs MUST fail closed!
    let mut dropped_pks = all_revoked_pks;
    let victim_e1_pk = *epoch1_revoked_pks.first().unwrap();
    assert!(dropped_pks.remove(&victim_e1_pk));
    let mut bad_blob = state_e2.build_checkpoint_blob().unwrap();
    bad_blob.seq = 3_000;
    bad_blob.prev_hash = EntryHash([0x33; 32]);
    bad_blob.revoked_pubkeys = dropped_pks;
    bad_blob.revoked_grants = all_revoked_grants;
    let bad_cp_entry = sign_cp_from_blob(&state_e2, &new_owner_sk, &bad_blob);
    let bad_state = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot_entry],
        Some(&bad_cp_entry),
        Some(&bad_blob),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&bad_state, &e1_pin).is_err(),
        "D-106 MUST reject dropping any revoked device across epochs"
    );
}

#[tokio::test]
async fn peer_identities_update_prune_on_revoke_and_clear_on_rotate_owner_and_stop() {
    let mut fx = new_host_fixture();
    let peer = fx.add_device(false);

    let acl = AclController::new(
        fx.state.clone(),
        fx.initial_device_pk,
        Some(fx.initial_device_sk.clone()),
    )
    .unwrap();
    assert!(acl.peer_identity(&peer.pk).is_none());

    // 1. update_peer_identities filters out unknown/invalid entries and keeps valid active ones.
    let mut map: PeerIdentityMap = HashMap::new();
    let mid_host = [0x11; 16];
    let mid_peer = [0x22; 16];
    map.insert(
        acl.host_pubkey(),
        PeerIdentityView {
            handle: "owner".to_owned(),
            device_name: "owner-host".to_owned(),
            member_id: mid_host,
        },
    );
    map.insert(
        peer.pk,
        PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: mid_peer,
        },
    );
    // Stranger not in active_devices must be filtered out fail-closed.
    let stranger = Ed25519SecretKey::generate().unwrap().public_key();
    map.insert(
        stranger,
        PeerIdentityView {
            handle: "stranger".to_owned(),
            device_name: "unknown-box".to_owned(),
            member_id: [0x33; 16],
        },
    );
    acl.update_peer_identities(map).await;

    assert_eq!(
        acl.peer_identity(&peer.pk),
        Some(PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: mid_peer,
        })
    );
    assert!(acl.peer_identity(&stranger).is_none());

    // 2. Gossip/direct-push revoke immediately prunes the kicked peer while keeping host.
    let peer2 = fx.add_device(false);
    acl.apply_log_entry(peer2.entry, None).await.unwrap();

    let mut map2: PeerIdentityMap = HashMap::new();
    map2.insert(
        acl.host_pubkey(),
        PeerIdentityView {
            handle: "owner".to_owned(),
            device_name: "owner-host".to_owned(),
            member_id: mid_host,
        },
    );
    map2.insert(
        peer.pk,
        PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: mid_peer,
        },
    );
    map2.insert(
        peer2.pk,
        PeerIdentityView {
            handle: "bob".to_owned(),
            device_name: "bob-box".to_owned(),
            member_id: [0x44; 16],
        },
    );
    acl.update_peer_identities(map2).await;
    assert!(acl.peer_identity(&peer2.pk).is_some());

    let revoke_peer2 = fx.sign_as(
        &peer2.sk,
        None,
        LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer2.pk,
        }),
    );
    acl.apply_log_entry(revoke_peer2.clone(), None)
        .await
        .unwrap();
    fx.state.apply_entry(revoke_peer2, None).unwrap();
    assert!(
        acl.peer_identity(&peer2.pk).is_none(),
        "revoked peer MUST be pruned immediately from peer_identities"
    );
    assert!(
        acl.peer_identity(&peer.pk).is_some(),
        "surviving peer identity must remain present after sibling revoke"
    );

    // 3. Explicit RotateOwner via gossip/apply MUST clear peer_identities completely!
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let rotate_entry = fx.rotate_owner(new_owner_sk);
    let gossip_cbor = rotate_entry.to_canonical_cbor().unwrap();
    acl.ingest_peer_gossip_cbor(&[gossip_cbor]).await.unwrap();
    assert!(
        acl.peer_identities_snapshot().is_empty(),
        "RotateOwner via gossip MUST clear peer_identities completely to empty"
    );
    assert!(acl.peer_identity(&peer.pk).is_none());

    // 4. mark_stopped clears peer_identities fail-closed.
    let mut map3: PeerIdentityMap = HashMap::new();
    let peer_pk: Ed25519PublicKey = peer.pk;
    map3.insert(
        peer_pk,
        PeerIdentityView {
            handle: "alice-new".to_owned(),
            device_name: "alice-laptop".to_owned(),
            member_id: mid_peer,
        },
    );
    acl.update_peer_identities(map3).await;
    assert!(acl.peer_identity(&peer_pk).is_some());
    acl.mark_stopped();
    assert!(acl.peer_identities_snapshot().is_empty());
    assert!(acl.peer_identity(&peer_pk).is_none());
}
