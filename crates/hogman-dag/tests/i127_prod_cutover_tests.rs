//! Regression tests for I-127 prod-cutover blockers in `hogman-dag`:
//! - `M1`: Recovery-signed zero-CBOR `FreshnessAttestation`, `AcmeGrantProofBundle`
//!   freshness verification, and `AuthorityState::verify_freshness_attestation`.
//! - Checkpoint prefix binding (`genesis_hash`, `last_spine_seq`/`last_spine_hash`,
//!   `prev_checkpoint_seq`/`prev_checkpoint_hash`, and rolling `prefix_chain_hash`).
//! - `R3-ops-2`: Owner-signed zero-CBOR `PenSlugBinding` and `DirectorySnapshot` carriage.
//! - `L4`: Owner-signed `DirectorySnapshot.allowed_relay_urls` strict validation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use hogman_dag::{
    ACME_PEN_SLUG_BINDING_DOMAIN, AcmeGrantProofBundle, AddDeviceOp, AuthorityState, CanonicalCbor,
    CheckpointBlob, DagError, DirectorySnapshot, DirectorySnapshotBody, Ed25519SecretKey,
    EmitCheckpointOp, EntryHash, FRESHNESS_ATTESTATION_DOMAIN, FRESHNESS_MAX_FUTURE_SKEW_SECS,
    FRESHNESS_MAX_TTL_SECS, FreshnessAttestation, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId,
    GroupId, HybridKemKeyPair, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, PenSlugBinding,
    PenSlugBindingStatus, RotateOwnerOp, RotateRecoveryKeyOp, SigAlg, SignedDirectorySnapshot,
    SignedLogEntry, UnsignedLogEntry, WrapAlg, acme_pen_slug_binding_payload, compute_key_commit,
    decrypt_directory, encrypt_directory, encrypt_directory_bytes, freshness_attestation_payload,
    genesis_prefix_chain_hash, next_prefix_chain_hash, sign_acme_owner_rotate,
    sign_acme_recovery_rotate, sign_acme_root_grant, sign_device_pop,
    sign_epoch_freshness_attestation, sign_freshness_attestation,
    sign_genesis_freshness_attestation, sign_pen_slug_binding, validate_relay_url,
    verify_acme_grant_proof_bundle_with_freshness, verify_freshness_attestation,
    verify_freshness_attestation_pinned, verify_freshness_attestation_with_ttl,
    verify_pen_slug_binding, wrap_gmk,
};

fn test_now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_780_000_000)
}

struct TestPen {
    group_id: GroupId,
    genesis: SignedLogEntry,
    genesis_hash: EntryHash,
    genesis_pk_owner: hogman_dag::Ed25519PublicKey,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    gmk: Gmk,
    state: AuthorityState,
}

impl TestPen {
    fn new() -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();

        let init_sk = Ed25519SecretKey::generate().unwrap();
        let init_pk = init_sk.public_key();
        let init_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let init_pop = sign_device_pop(&init_sk, &group_id, &init_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let init_wrap = wrap_gmk(&gmk, &init_ek, &group_id, 1, 1, &init_pk).unwrap();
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

        let genesis_att = sign_genesis_freshness_attestation(
            &rec_bundle.sk_recovery,
            group_id,
            test_now_unix() - 60,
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
                initial_device_pubkey: init_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: init_ek,
                initial_device_pop: init_pop,
                initial_device_is_host: true,
                initial_device_wrap: init_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: genesis_att,
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
        let genesis_hash = state.genesis_hash();
        Self {
            group_id,
            genesis,
            genesis_hash,
            genesis_pk_owner: owner_pk,
            owner_sk,
            rec_bundle,
            gmk,
            state,
        }
    }

    fn add_device(&mut self, is_host: bool) -> (Ed25519SecretKey, SignedLogEntry) {
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_pk = dev_sk.public_key();
        let dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let dev_pop = sign_device_pop(&dev_sk, &self.group_id, &dev_ek).unwrap();
        let dev_wrap = wrap_gmk(
            &self.gmk,
            &dev_ek,
            &self.group_id,
            self.state.owner_epoch(),
            self.state.gmk_epoch(),
            &dev_pk,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: dev_ek,
                device_pop: dev_pop,
                is_host,
                device_wrap: dev_wrap,
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        (dev_sk, entry)
    }

    fn emit_checkpoint(&mut self) -> (SignedLogEntry, hogman_dag::CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let blob_hash = blob.blob_hash().unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob_hash,
            }),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state
            .apply_entry(entry.clone(), Some(blob.clone()))
            .unwrap();
        (entry, blob)
    }

    fn rotate_owner(&mut self) -> (Ed25519SecretKey, SignedLogEntry) {
        let old_owner_sk = self.owner_sk.clone();
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let new_owner_pk = new_owner_sk.public_key();
        let next_owner_epoch = self.state.owner_epoch() + 1;
        let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let next_gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(&self.group_id, next_owner_epoch, next_gmk_epoch, &next_gmk);
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &self.rec_bundle.ek_recovery,
            &self.group_id,
            next_owner_epoch,
            next_gmk_epoch,
            &self.rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = encrypt_directory(
            &next_gmk,
            &self.group_id,
            next_owner_epoch,
            next_gmk_epoch,
            self.state.head_seq() + 1,
            &self.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let rotate_att = sign_epoch_freshness_attestation(
            &self.rec_bundle.sk_recovery,
            self.group_id,
            next_owner_epoch,
            self.state.recovery_epoch(),
            self.state.head_seq(),
            *self.state.head_hash().as_bytes(),
            test_now_unix() - 60,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: next_owner_epoch,
            recovery_epoch: self.state.recovery_epoch(),
            author: self.rec_bundle.pk_recovery,
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: next_owner_epoch,
                pk_owner_new: new_owner_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                rollback_to_seq: self.state.head_seq(),
                revoked_device_pubkeys: BTreeSet::new(),
                gmk_epoch: next_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                ns1_rotate_sig: sign_acme_owner_rotate(
                    &self.rec_bundle.sk_recovery,
                    &self.group_id,
                    next_owner_epoch,
                    &new_owner_pk,
                ),
                freshness_attestation: rotate_att,
                owner_ek_hash: None,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.owner_sk = new_owner_sk;
        self.gmk = next_gmk;
        (old_owner_sk, entry)
    }

    fn rotate_recovery(&mut self) -> SignedLogEntry {
        let new_rec_epoch = self.state.recovery_epoch() + 1;
        let new_rec = GeneratedRecoveryBundle::generate(
            &self.group_id,
            new_rec_epoch,
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let next_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let next_gmk = Gmk::generate().unwrap();
        let kc = compute_key_commit(
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &next_gmk,
        );
        let rec_wrap = wrap_gmk(
            &next_gmk,
            &new_rec.ek_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            next_gmk_epoch,
            &new_rec.pk_recovery,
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
        let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
            &self.owner_sk,
            &self.rec_bundle.sk_recovery,
            &self.group_id,
            self.state.owner_epoch(),
            new_rec_epoch,
            &new_rec.pk_recovery,
        );
        let rotate_rec_att = sign_epoch_freshness_attestation(
            &new_rec.sk_recovery,
            self.group_id,
            self.state.owner_epoch(),
            new_rec_epoch,
            self.state.head_seq(),
            *self.state.head_hash().as_bytes(),
            test_now_unix() - 60,
        )
        .unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: new_rec_epoch,
            author: self.owner_sk.public_key(),
            co_signer: Some(self.rec_bundle.pk_recovery),
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                new_recovery_epoch: new_rec_epoch,
                pk_recovery_new: new_rec.pk_recovery,
                pk_recovery_new_alg: SigAlg::Ed25519,
                ek_recovery_new: new_rec.ek_recovery.clone(),
                enc_dk_recovery_new: new_rec.enc_dk_recovery.clone(),
                gmk_epoch: next_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                ns1_recovery_rotate_owner_sig: owner_sig,
                ns1_recovery_rotate_old_sig: old_rec_sig,
                freshness_attestation: rotate_rec_att,
            })),
        }
        .co_sign(&self.owner_sk, &self.rec_bundle.sk_recovery)
        .unwrap();
        self.state.apply_entry(entry.clone(), None).unwrap();
        self.rec_bundle = new_rec;
        self.gmk = next_gmk;
        entry
    }

    fn issue_root_grant(&mut self, host_pk: hogman_dag::Ed25519PublicKey, grant_id: GrantId) {
        let grant_expiry_unix = test_now_unix() + 7 * 86_400;
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: host_pk,
                expires_at_unix: grant_expiry_unix,
                ns1_grant_sig: sign_acme_root_grant(
                    &self.owner_sk,
                    &self.group_id,
                    self.state.owner_epoch(),
                    &grant_id,
                    &host_pk,
                    grant_expiry_unix,
                ),
            }),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(entry, None).unwrap();
    }
}

#[test]
fn m1_freshness_attestation_signing_verification_and_negative_cases() {
    let now_unix = test_now_unix();
    let mut pen = TestPen::new();
    let (host_sk, _) = pen.add_device(true);
    let host_pk = host_sk.public_key();
    let grant_ep1 = GrantId([0x11; 16]);
    pen.issue_root_grant(host_pk, grant_ep1);
    let ep1_state = pen.state.clone();
    let ep1_bundle = pen.state.acme_grant_proof_bundle(&grant_ep1).unwrap();

    // Rotate owner (1 -> 2), rotate recovery (1 -> 2), then issue epoch-2 grant.
    let (_old_owner_sk, _rot_o2) = pen.rotate_owner();
    let _rot_r2 = pen.rotate_recovery();
    let grant_ep2 = GrantId([0x22; 16]);
    pen.issue_root_grant(host_pk, grant_ep2);

    let head_seq = pen.state.head_seq();
    let head_hash = *pen.state.head_hash().as_bytes();
    let issued_at = now_unix - 60;
    let expires_at = now_unix + 30 * 86_400;

    // Exact canonical zero-CBOR UTF-8 line-delimited message parity for Go `challenge-dns`.
    let expected_msg = format!(
        "{FRESHNESS_ATTESTATION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        pen.group_id.to_hex(),
        2,
        2,
        head_seq,
        hex::encode(head_hash),
        issued_at,
        expires_at
    );
    assert_eq!(
        freshness_attestation_payload(
            &pen.group_id,
            2,
            2,
            head_seq,
            &head_hash,
            issued_at,
            expires_at,
        ),
        expected_msg.as_bytes()
    );

    let att = sign_freshness_attestation(
        &pen.rec_bundle.sk_recovery,
        pen.group_id,
        2,
        2,
        head_seq,
        head_hash,
        issued_at,
        expires_at,
    )
    .expect("sign valid freshness attestation");

    // Canonical CBOR round-trip.
    let cbor = att.to_canonical_cbor().unwrap();
    assert_eq!(
        FreshnessAttestation::from_canonical_cbor(&cbor).unwrap(),
        att
    );

    // Valid standalone verification and AuthorityState verification.
    verify_freshness_attestation(
        &pen.state.genesis_pk_owner(),
        &pen.state.genesis_pk_recovery(),
        pen.state.key_rotations(),
        &att,
        now_unix,
    )
    .expect("valid attestation verifies");
    pen.state
        .verify_freshness_attestation(&att, now_unix)
        .expect("AuthorityState::verify_freshness_attestation succeeds");

    // Valid AcmeGrantProofBundle automatically carries mandatory embedded freshness attestation!
    let mut ep2_bundle = pen.state.acme_grant_proof_bundle(&grant_ep2).unwrap();
    assert_eq!(ep2_bundle.freshness_attestation.owner_epoch, 2);
    assert_eq!(ep2_bundle.freshness_attestation.recovery_epoch, 2);
    ep2_bundle
        .verify_unpinned_no_rollback_protection(&pen.group_id, &grant_ep2, &host_pk, Some(now_unix))
        .expect("bundle automatically verifies with embedded Layer-0 freshness attestation");
    verify_acme_grant_proof_bundle_with_freshness(
        &ep2_bundle,
        &pen.group_id,
        &grant_ep2,
        &host_pk,
        now_unix,
    )
    .expect("verify_acme_grant_proof_bundle_with_freshness succeeds automatically");

    // Replacing with head-anchored attestation also verifies.
    ep2_bundle.freshness_attestation = att.clone();
    ep2_bundle
        .verify_unpinned_no_rollback_protection(&pen.group_id, &grant_ep2, &host_pk, Some(now_unix))
        .expect("bundle with head-anchored freshness verifies");
    verify_acme_grant_proof_bundle_with_freshness(
        &ep2_bundle,
        &pen.group_id,
        &grant_ep2,
        &host_pk,
        now_unix,
    )
    .expect("verify_acme_grant_proof_bundle_with_freshness succeeds");
    // Unpinned verify MUST fail closed when now_unix is None!
    assert!(
        ep2_bundle
            .verify_unpinned_no_rollback_protection(&pen.group_id, &grant_ep2, &host_pk, None)
            .is_err()
    );

    // Negative 1: Retired-owner truncated rotation chain (owner_epoch 1 < att.owner_epoch 2) REJECTED!
    let mut pen_trunc = TestPen::new();
    let (h_trunc, _) = pen_trunc.add_device(true);
    let g_trunc = GrantId([0x33; 16]);
    pen_trunc.issue_root_grant(h_trunc.public_key(), g_trunc);
    let trunc_ep1_state = pen_trunc.state.clone();
    let mut trunc_ep1_bundle = pen_trunc.state.acme_grant_proof_bundle(&g_trunc).unwrap();
    let _ = pen_trunc.rotate_owner();
    let att_ep2_rec1 = sign_freshness_attestation(
        &pen_trunc.rec_bundle.sk_recovery,
        pen_trunc.group_id,
        2,
        1,
        pen_trunc.state.head_seq(),
        *pen_trunc.state.head_hash().as_bytes(),
        issued_at,
        expires_at,
    )
    .unwrap();
    let trunc_err = verify_freshness_attestation(
        &trunc_ep1_state.genesis_pk_owner(),
        &trunc_ep1_state.genesis_pk_recovery(),
        trunc_ep1_state.key_rotations(),
        &att_ep2_rec1,
        now_unix,
    )
    .expect_err("truncated epoch-1 chain MUST be rejected against epoch-2 freshness attestation");
    assert!(matches!(trunc_err, DagError::RollbackRejected(_)));
    assert!(matches!(
        trunc_ep1_state.verify_freshness_attestation(&att_ep2_rec1, now_unix),
        Err(DagError::RollbackRejected(_))
    ));
    trunc_ep1_bundle.freshness_attestation = att_ep2_rec1;
    assert!(matches!(
        trunc_ep1_bundle.verify_unpinned_no_rollback_protection(
            &pen_trunc.group_id,
            &g_trunc,
            &h_trunc.public_key(),
            Some(now_unix),
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // Also reject epoch-1 state/bundle against epoch-2/rec-2 attestation (recovery_epoch mismatch).
    assert!(
        ep1_state
            .verify_freshness_attestation(&att, now_unix)
            .is_err()
    );
    let mut bad_ep1_bundle = ep1_bundle;
    bad_ep1_bundle.freshness_attestation = att.clone();
    assert!(
        bad_ep1_bundle
            .verify_unpinned_no_rollback_protection(
                &pen.group_id,
                &grant_ep1,
                &host_pk,
                Some(now_unix)
            )
            .is_err()
    );

    // Negative 2: Expired (now >= expires_at), future skew (> +120s), expires <= issued, TTL > 90d!
    assert!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &att,
            expires_at,
        )
        .is_err()
    );
    assert!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &att,
            issued_at - FRESHNESS_MAX_FUTURE_SKEW_SECS - 1,
        )
        .is_err()
    );
    // Exact +120s future skew boundary succeeds.
    verify_freshness_attestation(
        &pen.state.genesis_pk_owner(),
        &pen.state.genesis_pk_recovery(),
        pen.state.key_rotations(),
        &att,
        issued_at - FRESHNESS_MAX_FUTURE_SKEW_SECS,
    )
    .expect("+120s skew boundary should be accepted");

    assert!(
        sign_freshness_attestation(
            &pen.rec_bundle.sk_recovery,
            pen.group_id,
            2,
            2,
            head_seq,
            head_hash,
            issued_at,
            issued_at,
        )
        .is_err()
    );
    assert!(
        sign_freshness_attestation(
            &pen.rec_bundle.sk_recovery,
            pen.group_id,
            2,
            2,
            head_seq,
            head_hash,
            issued_at,
            issued_at + FRESHNESS_MAX_TTL_SECS + 1,
        )
        .is_err()
    );
    // Manually crafted oversized TTL (> 90d) rejected at verification time too!
    let mut over_ttl = att.clone();
    over_ttl.expires_at_unix = over_ttl.issued_at_unix + FRESHNESS_MAX_TTL_SECS + 1;
    let over_ttl_payload = freshness_attestation_payload(
        &over_ttl.group_id,
        over_ttl.owner_epoch,
        over_ttl.recovery_epoch,
        over_ttl.head_seq,
        &over_ttl.head_hash,
        over_ttl.issued_at_unix,
        over_ttl.expires_at_unix,
    );
    over_ttl.signature = pen
        .rec_bundle
        .sk_recovery
        .sign(&over_ttl_payload)
        .as_bytes()
        .to_vec();
    assert!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &over_ttl,
            now_unix,
        )
        .is_err()
    );

    // Negative 3: Wrong group_id, forged signature, same-epoch rollback, and head_hash divergence!
    let mut wrong_gid = att.clone();
    wrong_gid.group_id = GroupId([0xEE; 32]);
    assert!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &wrong_gid,
            now_unix,
        )
        .is_err()
    );

    let mut forged_sig = att.clone();
    forged_sig.signature[0] ^= 0xFF;
    assert!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &forged_sig,
            now_unix,
        )
        .is_err()
    );

    // Same-epoch ahead-of-state attestation -> RollbackRejected on AuthorityState!
    let ahead_att = sign_freshness_attestation(
        &pen.rec_bundle.sk_recovery,
        pen.group_id,
        2,
        2,
        head_seq + 1,
        [0x77; 32],
        issued_at,
        expires_at,
    )
    .unwrap();
    assert!(matches!(
        pen.state.verify_freshness_attestation(&ahead_att, now_unix),
        Err(DagError::RollbackRejected(_))
    ));

    // Same-epoch diverging head_hash at identical head_seq -> RollbackRejected!
    let mut diverged_hash = head_hash;
    diverged_hash[0] ^= 0x01;
    let diverged_att = sign_freshness_attestation(
        &pen.rec_bundle.sk_recovery,
        pen.group_id,
        2,
        2,
        head_seq,
        diverged_hash,
        issued_at,
        expires_at,
    )
    .unwrap();
    assert!(matches!(
        pen.state
            .verify_freshness_attestation(&diverged_att, now_unix),
        Err(DagError::RollbackRejected(_))
    ));
}

#[test]
fn checkpoint_prefix_binding_chains_and_rejects_forged_genesis_or_spine() {
    let mut pen = TestPen::new();
    let expected_pch_1 = genesis_prefix_chain_hash(&pen.genesis_hash);
    assert_eq!(pen.state.prefix_chain_hash(), expected_pch_1);
    assert_eq!(pen.state.last_spine_seq(), 1);
    assert_eq!(pen.state.last_spine_hash(), pen.genesis_hash);
    assert_eq!(pen.state.last_checkpoint_seq(), None);
    assert_eq!(pen.state.last_checkpoint_hash(), None);

    // seq 2: AddDevice
    let (_d2, e2) = pen.add_device(false);
    let h2 = e2.entry_hash().unwrap();
    let expected_pch_2 = next_prefix_chain_hash(&expected_pch_1, &h2);
    assert_eq!(pen.state.prefix_chain_hash(), expected_pch_2);

    // seq 3: EmitCheckpoint #1
    let (cp1_entry, cp1_blob) = pen.emit_checkpoint();
    let h3 = cp1_entry.entry_hash().unwrap();
    assert_eq!(cp1_blob.genesis_hash, pen.genesis_hash);
    assert_eq!(cp1_blob.last_spine_seq, 1);
    assert_eq!(cp1_blob.last_spine_hash, pen.genesis_hash);
    assert_eq!(cp1_blob.prev_checkpoint_seq, None);
    assert_eq!(cp1_blob.prev_checkpoint_hash, None);
    assert_eq!(cp1_blob.prefix_chain_hash, expected_pch_2);
    let expected_pch_3 = next_prefix_chain_hash(&expected_pch_2, &h3);
    assert_eq!(pen.state.prefix_chain_hash(), expected_pch_3);
    assert_eq!(pen.state.last_checkpoint_seq(), Some(3));
    assert_eq!(pen.state.last_checkpoint_hash(), Some(h3));

    // seq 4: RotateOwner (spine op), seq 5: AddDevice, seq 6: EmitCheckpoint #2
    let (_old_owner, rot_o2) = pen.rotate_owner();
    let h4 = rot_o2.entry_hash().unwrap();
    assert_eq!(pen.state.last_spine_seq(), 4);
    assert_eq!(pen.state.last_spine_hash(), h4);
    let (_d3, _e5) = pen.add_device(false);
    let (cp2_entry, cp2_blob) = pen.emit_checkpoint();
    let h6 = cp2_entry.entry_hash().unwrap();
    assert_eq!(cp2_blob.genesis_hash, pen.genesis_hash);
    assert_eq!(cp2_blob.last_spine_seq, 4);
    assert_eq!(cp2_blob.last_spine_hash, h4);
    assert_eq!(cp2_blob.prev_checkpoint_seq, Some(3));
    assert_eq!(cp2_blob.prev_checkpoint_hash, Some(h3));
    assert_eq!(pen.state.last_checkpoint_seq(), Some(6));
    assert_eq!(pen.state.last_checkpoint_hash(), Some(h6));

    // Cold-start from Genesis + spine [rot_o2] + cp2 restores exact prefix_chain_hash and checkpoint link!
    let mut cold = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[pen.genesis.clone(), rot_o2.clone()],
        Some(&cp2_entry),
        Some(&cp2_blob),
        &pen.genesis_hash,
        &pen.genesis_pk_owner,
        2,
        &[],
    )
    .expect("cold start with chained checkpoint succeeds");
    assert_eq!(cold.genesis_hash(), pen.genesis_hash);
    assert_eq!(cold.last_spine_seq(), 4);
    assert_eq!(cold.last_spine_hash(), h4);
    assert_eq!(cold.last_checkpoint_seq(), Some(6));
    assert_eq!(cold.last_checkpoint_hash(), Some(h6));
    assert_eq!(cold.prefix_chain_hash(), pen.state.prefix_chain_hash());

    // Emitting Checkpoint #3 on both live and cold-started states produces BYTE-FOR-BYTE identical blobs!
    let live_next_blob = pen.state.build_checkpoint_blob().unwrap();
    let cold_next_blob = cold.build_checkpoint_blob().unwrap();
    assert_eq!(cold_next_blob, live_next_blob);
    assert_eq!(cold_next_blob.prev_checkpoint_seq, Some(6));
    assert_eq!(cold_next_blob.prev_checkpoint_hash, Some(h6));
    let (cp3_entry, cp3_blob) = pen.emit_checkpoint();
    cold.apply_entry(cp3_entry, Some(cp3_blob)).unwrap();
    assert_eq!(cold.prefix_chain_hash(), pen.state.prefix_chain_hash());
    cold.check_invariants().unwrap();

    // Negative: Forged CheckpointBlob signed by owner with wrong genesis_hash -> REJECTED!
    let mut forged_gen_blob = cp2_blob.clone();
    forged_gen_blob.genesis_hash = EntryHash([0xDD; 32]);
    let forged_gen_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: cp2_entry.body.seq,
        prev_hash: cp2_entry.body.prev_hash,
        owner_epoch: cp2_entry.body.owner_epoch,
        recovery_epoch: cp2_entry.body.recovery_epoch,
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: forged_gen_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), rot_o2.clone()],
            Some(&forged_gen_cp),
            Some(&forged_gen_blob),
            &pen.genesis_hash,
            &pen.genesis_pk_owner,
            2,
            &[],
        )
        .is_err(),
        "forged CheckpointBlob with wrong genesis_hash MUST be rejected"
    );

    // Negative: Forged CheckpointBlob with wrong last_spine_hash -> REJECTED!
    let mut forged_spine_blob = cp2_blob.clone();
    forged_spine_blob.last_spine_hash = EntryHash([0xCC; 32]);
    let forged_spine_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: cp2_entry.body.seq,
        prev_hash: cp2_entry.body.prev_hash,
        owner_epoch: cp2_entry.body.owner_epoch,
        recovery_epoch: cp2_entry.body.recovery_epoch,
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: forged_spine_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), rot_o2.clone()],
            Some(&forged_spine_cp),
            Some(&forged_spine_blob),
            &pen.genesis_hash,
            &pen.genesis_pk_owner,
            2,
            &[],
        )
        .is_err(),
        "forged CheckpointBlob with wrong last_spine_hash MUST be rejected"
    );

    // Negative: Forged CheckpointBlob with zero prefix_chain_hash -> REJECTED!
    let mut zero_pch_blob = cp2_blob.clone();
    zero_pch_blob.prefix_chain_hash = EntryHash::ZERO;
    let zero_pch_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: cp2_entry.body.seq,
        prev_hash: cp2_entry.body.prev_hash,
        owner_epoch: cp2_entry.body.owner_epoch,
        recovery_epoch: cp2_entry.body.recovery_epoch,
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: zero_pch_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), rot_o2],
            Some(&zero_pch_cp),
            Some(&zero_pch_blob),
            &pen.genesis_hash,
            &pen.genesis_pk_owner,
            2,
            &[],
        )
        .is_err(),
        "forged CheckpointBlob with zero prefix_chain_hash MUST be rejected"
    );
}

#[test]
fn r3_ops_2_pen_slug_binding_and_directory_carriage() {
    let mut pen = TestPen::new();
    let expected_payload = format!(
        "{ACME_PEN_SLUG_BINDING_DOMAIN}\n{}\n1\nmyfarm\n",
        pen.group_id.to_hex()
    );
    assert_eq!(
        acme_pen_slug_binding_payload(&pen.group_id, 1, "myfarm").unwrap(),
        expected_payload.as_bytes()
    );

    let binding_ep1 = sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 1, "myfarm").unwrap();
    verify_pen_slug_binding(
        &pen.state.genesis_pk_owner(),
        &pen.state.genesis_pk_recovery(),
        pen.state.key_rotations(),
        &binding_ep1,
    )
    .expect("epoch-1 PenSlugBinding verifies");
    pen.state
        .verify_pen_slug_binding(&binding_ep1)
        .expect("AuthorityState verifies epoch-1 PenSlugBinding");

    // Canonical CBOR round-trip.
    let cbor = binding_ep1.to_canonical_cbor().unwrap();
    assert_eq!(
        PenSlugBinding::from_canonical_cbor(&cbor).unwrap(),
        binding_ep1
    );

    // Carriage inside GMK-encrypted DirectorySnapshot (Layer-0 remains 100% blind to pen_slug).
    let dir_snap = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        pen_slug_binding: Some(binding_ep1.clone()),
        ..Default::default()
    };
    let signed_dir =
        SignedDirectorySnapshot::sign(&pen.owner_sk, pen.group_id, 1, 1, 1, &pen.gmk, &dir_snap)
            .unwrap();
    let opened = signed_dir
        .verify_and_decrypt(&pen.group_id, &pen.owner_sk.public_key(), 1, 1, &pen.gmk)
        .unwrap();
    assert_eq!(opened.pen_slug_binding, Some(binding_ep1.clone()));

    // Mismatched directory pen_slug vs pen_slug_binding rejected!
    let mismatched_dir = DirectorySnapshot {
        pen_name: "Other".to_owned(),
        pen_slug: "otherpen".to_owned(),
        pen_slug_binding: Some(binding_ep1.clone()),
        ..Default::default()
    };
    assert!(
        SignedDirectorySnapshot::sign(
            &pen.owner_sk,
            pen.group_id,
            1,
            1,
            1,
            &pen.gmk,
            &mismatched_dir,
        )
        .is_err()
    );

    // Invalid slugs (CR/LF/whitespace/uppercase/double-hyphen/too-short) rejected!
    for bad_slug in [
        "my\nfarm",
        "my\rfarm",
        "my farm",
        "MyFarm",
        "my--farm",
        "ab",
        "aaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 1, bad_slug).is_err());
    }

    // Rotate owner (1 -> 2): retired epoch-1 binding MUST be rejected!
    let (old_owner_sk, _) = pen.rotate_owner();
    assert!(pen.state.verify_pen_slug_binding(&binding_ep1).is_err());
    // Retired owner signing an epoch-2 binding MUST also be rejected!
    let forged_by_retired =
        sign_pen_slug_binding(&old_owner_sk, pen.group_id, 2, "myfarm").unwrap();
    assert!(
        pen.state
            .verify_pen_slug_binding(&forged_by_retired)
            .is_err()
    );

    // Active epoch-2 owner signing epoch-2 binding SUCCEEDS!
    let binding_ep2 = sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 2, "myfarm").unwrap();
    pen.state
        .verify_pen_slug_binding(&binding_ep2)
        .expect("epoch-2 active owner PenSlugBinding verifies");

    // Wrong group_id rejected!
    let mut wrong_gid = binding_ep2.clone();
    wrong_gid.group_id = GroupId([0xAB; 32]);
    assert!(pen.state.verify_pen_slug_binding(&wrong_gid).is_err());
}

#[test]
fn l4_owner_signed_directory_allowed_relay_urls_validation() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let group_id = GroupId::generate().unwrap();
    let gmk = Gmk::generate().unwrap();

    // Valid relay URLs (up to 8 unique https:// DNS URLs) round-trip cleanly.
    let valid_relays = vec![
        "https://relay1.example.net".to_owned(),
        "https://relay2.example.net:8443".to_owned(),
        "https://relay3.example.net/v2".to_owned(),
    ];
    for u in &valid_relays {
        validate_relay_url(u).unwrap();
    }
    let snap = DirectorySnapshot {
        pen_name: "Relay Pen".to_owned(),
        pen_slug: "relaypen".to_owned(),
        allowed_relay_urls: valid_relays.clone(),
        ..Default::default()
    };
    let signed = SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk, &snap).unwrap();
    let opened = signed
        .verify_and_decrypt(&group_id, &owner_pk, 1, 1, &gmk)
        .unwrap();
    assert_eq!(opened.allowed_relay_urls, valid_relays);

    // Exactly 8 unique valid URLs succeeds; 9 URLs MUST be rejected!
    let eight: Vec<String> = (1..=8)
        .map(|i| format!("https://r{i}.relay.example"))
        .collect();
    let snap_8 = DirectorySnapshot {
        allowed_relay_urls: eight.clone(),
        ..Default::default()
    };
    encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &snap_8).unwrap();

    let mut nine = eight;
    nine.push("https://r9.relay.example".to_owned());
    let snap_9 = DirectorySnapshot {
        allowed_relay_urls: nine,
        ..Default::default()
    };
    assert!(encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &snap_9).is_err());

    // Duplicate URLs (including trailing-slash variant) rejected!
    let dup_snap = DirectorySnapshot {
        allowed_relay_urls: vec![
            "https://relay.example".to_owned(),
            "https://relay.example/".to_owned(),
        ],
        ..Default::default()
    };
    assert!(encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &dup_snap).is_err());

    // Invalid relay URLs rejected at BOTH encrypt/sign AND low-level open/decrypt!
    let overlong = format!("https://{}.example", "a".repeat(250));
    let invalid_urls = [
        "",
        "http://relay.example",
        "HTTPS://relay.example",
        "wss://relay.example",
        "https://127.0.0.1",
        "https://127.0.0.1:443",
        "https://[::1]",
        "https://[::1]:8443",
        "https://192.168.1.10",
        "https://localhost",
        "https://user:pass@relay.example",
        "https://relay.example?token=1",
        "https://relay.example#frag",
        "https://relay.example/a/../b",
        "https://relay.example:0",
        "https://relay.example:99999",
        "https://relay.example\n",
        "https://relay example.net",
        overlong.as_str(),
    ];
    for bad in invalid_urls {
        assert!(
            validate_relay_url(bad).is_err(),
            "expected invalid relay URL {bad:?} to be rejected"
        );
        let bad_snap = DirectorySnapshot {
            allowed_relay_urls: vec![bad.to_owned()],
            ..Default::default()
        };
        assert!(encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &bad_snap).is_err());
        assert!(
            SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk, &bad_snap).is_err()
        );

        // Bypass high-level encrypt to ensure decrypt_directory / verify_and_decrypt ALSO fail closed!
        let raw_cbor = bad_snap.to_canonical_cbor().unwrap();
        let raw_enc =
            encrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &owner_pk, &raw_cbor).unwrap();
        assert!(
            decrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &raw_enc).is_err(),
            "decrypt_directory MUST fail closed on tampered invalid relay URL {bad:?}"
        );
        let body = DirectorySnapshotBody {
            group_id,
            owner_epoch: 1,
            gmk_epoch: 1,
            dir_seq: 1,
            author: owner_pk,
            directory: raw_enc,
        };
        let mut msg = hogman_dag::DIRECTORY_SNAPSHOT_SIGNING_CONTEXT.to_vec();
        msg.extend_from_slice(&body.to_canonical_cbor().unwrap());
        let signed = SignedDirectorySnapshot {
            body,
            signature: owner_sk.sign(&msg),
        };
        assert!(
            signed
                .verify_and_decrypt(&group_id, &owner_pk, 1, 1, &gmk)
                .is_err(),
            "verify_and_decrypt MUST fail closed on invalid relay URL {bad:?}"
        );
    }
}

#[test]
fn verify_freshness_attestation_fails_closed_on_unlinked_same_epoch_compaction_past_att_seq() {
    let now_unix = test_now_unix();
    let mut pen = TestPen::new();
    let (_d2, e2) = pen.add_device(false); // seq 2
    let att_seq2 = sign_freshness_attestation(
        &pen.rec_bundle.sk_recovery,
        pen.group_id,
        1,
        1,
        e2.body.seq,
        e2.entry_hash().unwrap().0,
        now_unix - 60,
        now_unix + FRESHNESS_MAX_TTL_SECS - 60,
    )
    .unwrap();

    // Advance seq 3, 4 and emit checkpoint at seq 5 (compacts past seq 2 with NO direct link to seq 2).
    let (_d3, _e3) = pen.add_device(false); // seq 3
    let (_d4, _e4) = pen.add_device(false); // seq 4
    let (cp5_entry, cp5_blob) = pen.emit_checkpoint(); // seq 5
    let cold_unlinked = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&pen.genesis),
        Some(&cp5_entry),
        Some(&cp5_blob),
        &pen.genesis_hash,
        &pen.genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(cold_unlinked.entry_hash(att_seq2.head_seq).is_none());

    // Unlinked same-epoch compaction past att.head_seq MUST fail closed with RollbackRejected!
    let err = cold_unlinked
        .verify_freshness_attestation(&att_seq2, now_unix)
        .expect_err("unlinked same-epoch compaction past att.head_seq must fail closed");
    assert!(
        matches!(err, DagError::RollbackRejected(_)),
        "expected RollbackRejected, got {err:?}"
    );

    // Control 1: Directly linked checkpoint (cp.blob.seq == att.head_seq + 1 && prev_hash == att.head_hash) MUST succeed.
    let mut pen_direct = TestPen::new();
    let (_dd2, de2) = pen_direct.add_device(false); // seq 2
    let att_direct = sign_freshness_attestation(
        &pen_direct.rec_bundle.sk_recovery,
        pen_direct.group_id,
        1,
        1,
        de2.body.seq,
        de2.entry_hash().unwrap().0,
        now_unix - 60,
        now_unix + FRESHNESS_MAX_TTL_SECS - 60,
    )
    .unwrap();
    let (cp3_entry, cp3_blob) = pen_direct.emit_checkpoint(); // seq 3
    let cold_direct = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&pen_direct.genesis),
        Some(&cp3_entry),
        Some(&cp3_blob),
        &pen_direct.genesis_hash,
        &pen_direct.genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    cold_direct
        .verify_freshness_attestation(&att_direct, now_unix)
        .expect("directly linked +1 checkpoint matching prev_hash must succeed");

    // Control 2: Chained checkpoint (prev_checkpoint_seq == Some(att.head_seq) && matching hash) MUST succeed.
    let att_cp3 = sign_freshness_attestation(
        &pen_direct.rec_bundle.sk_recovery,
        pen_direct.group_id,
        1,
        1,
        cp3_entry.body.seq,
        cp3_entry.entry_hash().unwrap().0,
        now_unix - 60,
        now_unix + FRESHNESS_MAX_TTL_SECS - 60,
    )
    .unwrap();
    let (_dd4, _de4) = pen_direct.add_device(false); // seq 4
    let (cp5_linked_entry, cp5_linked_blob) = pen_direct.emit_checkpoint(); // seq 5 chained to cp3
    let cold_chained = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&pen_direct.genesis),
        Some(&cp5_linked_entry),
        Some(&cp5_linked_blob),
        &pen_direct.genesis_hash,
        &pen_direct.genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    cold_chained
        .verify_freshness_attestation(&att_cp3, now_unix)
        .expect("chained checkpoint matching prev_checkpoint_seq/hash must succeed");
}

#[test]
fn b1_b2_embedded_freshness_strict_epoch_replay_missing_fields_and_day91_pinned() {
    let now_unix = test_now_unix();
    let mut pen = TestPen::new();
    let (host_sk, _) = pen.add_device(true);
    let host_pk = host_sk.public_key();
    let grant_ep1 = GrantId([0x41; 16]);
    pen.issue_root_grant(host_pk, grant_ep1);

    let att_ep1 = pen.state.latest_freshness_attestation().clone();
    assert_eq!(att_ep1.owner_epoch, 1);
    assert_eq!(att_ep1.recovery_epoch, 1);
    let ep1_bundle = pen.state.acme_grant_proof_bundle(&grant_ep1).unwrap();

    // RotateOwner (1 -> 2) automatically mints & embeds epoch (2, 1) attestation.
    let (_old_owner_sk, rot_o2) = pen.rotate_owner();
    assert_eq!(pen.state.latest_freshness_attestation().owner_epoch, 2);
    assert_eq!(pen.state.latest_freshness_attestation().recovery_epoch, 1);
    let att_ep2_rec1 = pen.state.latest_freshness_attestation().clone();

    // B2: Replaying epoch-1 attestation against epoch-2 chain MUST be REJECTED (strict equality)!
    assert!(matches!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &att_ep1,
            now_unix,
        ),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(matches!(
        pen.state.verify_freshness_attestation(&att_ep1, now_unix),
        Err(DagError::RollbackRejected(_))
    ));

    // RotateRecoveryKey (1 -> 2) automatically mints & embeds epoch (2, 2) attestation.
    let rot_r2 = pen.rotate_recovery();
    assert_eq!(pen.state.latest_freshness_attestation().owner_epoch, 2);
    assert_eq!(pen.state.latest_freshness_attestation().recovery_epoch, 2);
    // Replaying (owner=2, recovery=1) attestation against (2, 2) chain MUST be REJECTED!
    assert!(matches!(
        verify_freshness_attestation(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &att_ep2_rec1,
            now_unix,
        ),
        Err(DagError::RollbackRejected(_))
    ));
    assert!(matches!(
        verify_freshness_attestation_pinned(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &att_ep2_rec1,
            now_unix,
            2,
            2,
        ),
        Err(DagError::RollbackRejected(_))
    ));

    // Simulate Day-91 steady-state cert renewal: owner renews the CertGrant (valid through Day 98)
    // while the offline recovery key stays in cold storage and the rotation attestation is 91d old!
    let day_91 = pen.state.latest_freshness_attestation().expires_at_unix + 86_400;
    let grant_ep2 = GrantId([0x42; 16]);
    let renewed_grant_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: pen.state.head_seq() + 1,
        prev_hash: pen.state.head_hash(),
        owner_epoch: pen.state.owner_epoch(),
        recovery_epoch: pen.state.recovery_epoch(),
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: grant_ep2,
            host_pubkey: host_pk,
            expires_at_unix: day_91 + 7 * 86_400,
            ns1_grant_sig: sign_acme_root_grant(
                &pen.owner_sk,
                &pen.group_id,
                pen.state.owner_epoch(),
                &grant_ep2,
                &host_pk,
                day_91 + 7 * 86_400,
            ),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    pen.state.apply_entry(renewed_grant_entry, None).unwrap();
    let ep2_bundle = pen.state.acme_grant_proof_bundle(&grant_ep2).unwrap();

    // R2-C2: Day-91+ steady-state renewal MUST keep working through BOTH
    // `verify_unpinned_no_rollback_protection` and `verify_pinned` without rotating or bringing
    // the offline 24-word recovery phrase online, while explicit short-lived TTL helpers
    // (`verify_with_freshness` / `verify_freshness_attestation_with_ttl`) still reject expired
    // attestations!
    ep2_bundle
        .verify_unpinned_no_rollback_protection(&pen.group_id, &grant_ep2, &host_pk, Some(day_91))
        .expect("R2-C2: AcmeGrantProofBundle::verify_unpinned_no_rollback_protection MUST succeed past Day 90 without rotation");
    ep2_bundle
        .verify_pinned(&pen.group_id, &grant_ep2, &host_pk, day_91, 2, 2)
        .expect("pinned steady-state verify MUST succeed past Day 90 without offline recovery");
    assert!(
        ep2_bundle
            .verify_with_freshness(&pen.group_id, &grant_ep2, &host_pk, day_91)
            .is_err(),
        "explicit short-lived verify_with_freshness MUST reject expired attestation at Day 91+"
    );
    assert!(
        verify_freshness_attestation_with_ttl(
            &pen.state.genesis_pk_owner(),
            &pen.state.genesis_pk_recovery(),
            pen.state.key_rotations(),
            &ep2_bundle.freshness_attestation,
            day_91,
        )
        .is_err(),
        "explicit verify_freshness_attestation_with_ttl MUST reject expired attestation at Day 91+"
    );
    // Grant expiry ITSELF is still strictly enforced past Day 90!
    assert!(
        ep2_bundle
            .verify_unpinned_no_rollback_protection(
                &pen.group_id,
                &grant_ep2,
                &host_pk,
                Some(day_91 + 7 * 86_400),
            )
            .is_err(),
        "AcmeGrantProofBundle::verify_unpinned_no_rollback_protection MUST still reject expired CertGrant"
    );
    // Pinned verifier at high-water mark (2, 1) MUST reject old epoch-1 bundle even before expiry!
    assert!(matches!(
        ep1_bundle.verify_pinned(&pen.group_id, &grant_ep1, &host_pk, now_unix, 2, 1),
        Err(DagError::RollbackRejected(_))
    ));

    // Omitted freshness_attestation in AcmeGrantProofBundle serialized map MUST fail closed!
    let mut bundle_val = ciborium::Value::serialized(&ep2_bundle).unwrap();
    if let ciborium::Value::Map(ref mut entries) = bundle_val {
        entries.retain(|(k, _)| *k != ciborium::Value::Text("freshness_attestation".to_owned()));
    }
    assert!(
        bundle_val.deserialized::<AcmeGrantProofBundle>().is_err(),
        "AcmeGrantProofBundle missing freshness_attestation MUST fail closed"
    );

    // CheckpointBlob carries mandatory freshness_attestation; omitting key 32 or swapping an
    // old-epoch attestation into a cold-start checkpoint MUST fail closed!
    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    assert_eq!(cp_blob.freshness_attestation.owner_epoch, 2);
    assert_eq!(cp_blob.freshness_attestation.recovery_epoch, 2);

    let mut cp_val = cp_blob.to_cbor_value().unwrap();
    if let ciborium::Value::Map(ref mut entries) = cp_val {
        entries.retain(|(k, _)| *k != ciborium::Value::Integer(32.into()));
    }
    assert!(
        CheckpointBlob::from_cbor_value(&cp_val).is_err(),
        "CheckpointBlob missing CBOR key 32 (freshness_attestation) MUST fail closed"
    );

    let mut stale_att_blob = cp_blob.clone();
    stale_att_blob.freshness_attestation = att_ep1;
    let stale_att_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: pen.group_id,
        seq: cp_entry.body.seq,
        prev_hash: cp_entry.body.prev_hash,
        owner_epoch: cp_entry.body.owner_epoch,
        recovery_epoch: cp_entry.body.recovery_epoch,
        author: pen.owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: stale_att_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&pen.owner_sk)
    .unwrap();
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            &[pen.genesis.clone(), rot_o2, rot_r2],
            Some(&stale_att_cp),
            Some(&stale_att_blob),
            &pen.genesis_hash,
            &pen.genesis_pk_owner,
            2,
            &[],
        )
        .is_err(),
        "cold-start checkpoint carrying old-epoch freshness_attestation MUST fail closed"
    );
}

#[test]
fn c5_pen_slug_binding_status_distinguishes_active_stale_and_forged() {
    let mut pen = TestPen::new();
    let binding_ep1 = sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 1, "myfarm").unwrap();
    assert_eq!(
        pen.state
            .verify_pen_slug_binding_status(&binding_ep1)
            .unwrap(),
        PenSlugBindingStatus::Active
    );

    // RotateOwner (1 -> 2): genuinely epoch-1-signed binding is Stale (not forged!),
    // while forged epoch-1 signature, forged epoch-2 signature, and future epoch fail closed.
    let (_old_owner_sk, _) = pen.rotate_owner();
    assert_eq!(
        pen.state
            .verify_pen_slug_binding_status(&binding_ep1)
            .unwrap(),
        PenSlugBindingStatus::Stale {
            binding_owner_epoch: 1,
            active_owner_epoch: 2,
        }
    );

    let mut forged_stale = binding_ep1;
    forged_stale.signature[0] ^= 0x55;
    assert!(
        pen.state
            .verify_pen_slug_binding_status(&forged_stale)
            .is_err(),
        "forged stale-epoch PenSlugBinding MUST still fail closed"
    );

    let future_binding = sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 3, "myfarm").unwrap();
    assert!(
        pen.state
            .verify_pen_slug_binding_status(&future_binding)
            .is_err(),
        "future-epoch PenSlugBinding MUST fail closed"
    );

    let binding_ep2 = sign_pen_slug_binding(&pen.owner_sk, pen.group_id, 2, "myfarm").unwrap();
    assert_eq!(
        pen.state
            .verify_pen_slug_binding_status(&binding_ep2)
            .unwrap(),
        PenSlugBindingStatus::Active
    );
}

#[test]
fn lower_directory_snapshot_legacy_cbor_without_key_6_decodes_cleanly() {
    let legacy_map = ciborium::Value::Map(vec![
        (
            ciborium::Value::Integer(0.into()),
            ciborium::Value::Text("Legacy Pen".to_owned()),
        ),
        (
            ciborium::Value::Integer(1.into()),
            ciborium::Value::Text("legacypen".to_owned()),
        ),
        (
            ciborium::Value::Integer(2.into()),
            ciborium::Value::Array(vec![]),
        ),
        (
            ciborium::Value::Integer(4.into()),
            ciborium::Value::Array(vec![]),
        ),
    ]);
    let mut legacy_bytes = Vec::new();
    ciborium::into_writer(&legacy_map, &mut legacy_bytes).unwrap();
    let decoded = DirectorySnapshot::from_canonical_cbor(&legacy_bytes)
        .expect("legacy V2 DirectorySnapshot without CBOR key 6 MUST decode cleanly");
    assert_eq!(decoded.pen_name, "Legacy Pen");
    assert_eq!(decoded.pen_slug, "legacypen");
    assert!(decoded.allowed_relay_urls.is_empty());

    // When key 6 IS present with an invalid relay URL, validation MUST still fail closed!
    let mut bad_entries = match legacy_map {
        ciborium::Value::Map(e) => e,
        _ => unreachable!(),
    };
    bad_entries.push((
        ciborium::Value::Integer(6.into()),
        ciborium::Value::Array(vec![ciborium::Value::Text(
            "http://insecure-relay.example".to_owned(),
        )]),
    ));
    let bad_decoded = DirectorySnapshot::from_cbor_value(&ciborium::Value::Map(bad_entries))
        .expect("raw CBOR shape decodes");
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let owner_pk = Ed25519SecretKey::generate().unwrap().public_key();
    assert!(
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &bad_decoded).is_err(),
        "invalid relay URL present in key 6 MUST fail closed"
    );
}

#[test]
fn slow_clock_device_can_apply_fresh_genesis_rotate_owner_and_rotate_recovery() {
    use hogman_dag::{EntryVerifier, StrictV2Verifier};

    struct SlowClockVerifier(i64);
    impl EntryVerifier for SlowClockVerifier {
        fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> hogman_dag::Result<EntryHash> {
            StrictV2Verifier.verify_entry_signatures(entry)
        }
        fn check_sig_alg_supported(&self, sig_alg: SigAlg) -> hogman_dag::Result<()> {
            StrictV2Verifier.check_sig_alg_supported(sig_alg)
        }
        fn check_wrap_alg_supported(&self, wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
            StrictV2Verifier.check_wrap_alg_supported(wrap_alg)
        }
        fn current_unix_secs(&self) -> i64 {
            self.0
        }
    }

    // Build Genesis + RotateOwner + RotateRecoveryKey with real current wall clock, then
    // replay all three on a device whose clock is 1 hour (3600s > 120s) behind!
    let mut pen = TestPen::new();
    let genesis_entry = pen.state.entry(1).unwrap().clone();
    let (_old_owner_sk, rot_owner_entry) = pen.rotate_owner();
    let rot_rec_entry = pen.rotate_recovery();

    let slow_now = test_now_unix() - 3_600;
    let slow_verifier = SlowClockVerifier(slow_now);

    let mut replayed =
        AuthorityState::from_genesis_with_verifier(genesis_entry.clone(), &slow_verifier)
            .expect("slow-clock device MUST apply fresh Genesis embedded attestation");
    replayed
        .apply_entry_with_verifier(rot_owner_entry.clone(), None, &slow_verifier)
        .expect("slow-clock device MUST apply fresh RotateOwner embedded attestation");
    replayed
        .apply_entry_with_verifier(rot_rec_entry.clone(), None, &slow_verifier)
        .expect("slow-clock device MUST apply fresh RotateRecoveryKey embedded attestation");
    replayed
        .verify_latest_freshness_attestation_pinned(slow_now, 2, 2)
        .expect("pinned steady-state attestation verification MUST tolerate slow clock");

    // Cold-start checkpoint replay on the slow-clock device must also succeed cleanly.
    let (cp_entry, cp_blob) = pen.emit_checkpoint();
    let cold = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        &[genesis_entry, rot_owner_entry, rot_rec_entry],
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash,
        &pen.state.genesis_pk_owner(),
        2,
        &[],
        &slow_verifier,
    )
    .expect("slow-clock cold-start replay MUST succeed");
    assert_eq!(cold.owner_epoch(), 2);
    assert_eq!(cold.recovery_epoch(), 2);
}

#[test]
fn clean_post_subpen_wire_replays_and_legacy_subpen_keys_or_ops_fail_closed() {
    use ciborium::Value;
    use hogman_dag::cbor::encode_canonical_value_int_keys;

    let int_key = |k: u64| Value::Integer(k.into());

    let mut pen = TestPen::new();
    let (host_sk, _add_host_entry) = pen.add_device(true);
    let host_pk = host_sk.public_key();
    pen.issue_root_grant(host_pk, GrantId([0x44; 16]));
    let grant_seq = pen.state.head_seq();
    let grant_entry = pen.state.entry(grant_seq).unwrap().clone();
    let (cp_entry, cp_blob) = pen.emit_checkpoint();

    // Clean post-Sub-Pen IssueCertGrant + EmitCheckpoint + DirectorySnapshot round-trip and replay cleanly.
    let grant_cbor = grant_entry.body.op.to_canonical_cbor().unwrap();
    assert_eq!(
        LogOp::from_canonical_cbor(&grant_cbor).unwrap(),
        grant_entry.body.op
    );
    let cp_blob_cbor = cp_blob.to_canonical_cbor().unwrap();
    assert_eq!(
        CheckpointBlob::from_canonical_cbor(&cp_blob_cbor).unwrap(),
        cp_blob
    );
    let dir = DirectorySnapshot::default();
    let dir_cbor = dir.to_canonical_cbor().unwrap();
    assert_eq!(
        DirectorySnapshot::from_canonical_cbor(&dir_cbor).unwrap(),
        dir
    );

    let replayed = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[pen.state.entry(1).unwrap().clone()],
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.genesis_hash,
        &pen.genesis_pk_owner,
        1,
        &[],
    )
    .expect("clean post-Sub-Pen spine + checkpoint must replay");
    assert_eq!(replayed.head_seq(), pen.state.head_seq());

    // Legacy Sub-Pen key 3 (RootPen scope marker `{0: 0}`) on IssueCertGrant must fail closed.
    let Value::Map(mut grant_map) = grant_entry.body.op.to_cbor_value().unwrap() else {
        panic!("IssueCertGrant must encode as CBOR map");
    };
    grant_map.push((
        int_key(3),
        Value::Map(vec![(int_key(0), Value::Integer(0.into()))]),
    ));
    let legacy_grant_cbor = encode_canonical_value_int_keys(&Value::Map(grant_map)).unwrap();
    assert!(matches!(
        LogOp::from_canonical_cbor(&legacy_grant_cbor),
        Err(DagError::CanonicalCbor(_))
    ));

    // Legacy Sub-Pen key 3 (`subpens: []`) on DirectorySnapshot must fail closed.
    let Value::Map(mut dir_map) = dir.to_cbor_value().unwrap() else {
        panic!("DirectorySnapshot must encode as CBOR map");
    };
    dir_map.push((int_key(3), Value::Array(Vec::new())));
    let legacy_dir_cbor = encode_canonical_value_int_keys(&Value::Map(dir_map)).unwrap();
    assert!(matches!(
        DirectorySnapshot::from_canonical_cbor(&legacy_dir_cbor),
        Err(DagError::CanonicalCbor(_))
    ));

    // Legacy Sub-Pen op discriminants 5..=8 must fail closed with DagError::CanonicalCbor.
    for tag in 5u64..=8 {
        let legacy_op_cbor = encode_canonical_value_int_keys(&Value::Map(vec![(
            int_key(0),
            Value::Integer(tag.into()),
        )]))
        .unwrap();
        assert!(matches!(
            LogOp::from_canonical_cbor(&legacy_op_cbor),
            Err(DagError::CanonicalCbor(_))
        ));
    }
}
