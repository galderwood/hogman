//! Layer-0 `SubPenAdmin` scope-confinement negative tests (`#4433` #4).
//!
//! Proves that `AuthorityState::apply_entry` (`crates/hogman-dag/src/state/apply_subpen.rs`)
//! fails closed whenever a delegated `SubPenAdmin` attempts to:
//! 1. Sign a `RootPen` `IssueCertGrant` (or `RevokeGrant` on a `RootPen` grant), or
//! 2. Sign a `SubPen` `IssueCertGrant` (or `RevokeGrant`) targeting a *different* Sub-Pen.

use hogman_dag::{
    AddDeviceOp, AuthorityState, CertGrantScope, DagError, DirectorySnapshot, Ed25519SecretKey,
    EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GrantSubPenAdminOp,
    HybridKemKeyPair, IssueCertGrantOp, LogOp, PROTOCOL_VERSION, RevokeGrantOp, ScopeSalt, SigAlg,
    SubPenAddMemberOp, SubPenId, UnsignedLogEntry, WrapAlg, compute_dns_scope_commit,
    compute_key_commit, encrypt_directory, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, sign_device_pop, wrap_gmk,
};

struct SubPenScopeFixture {
    state: AuthorityState,
    sk_owner: Ed25519SecretKey,
    sk_host: Ed25519SecretKey,
    sk_admin_a: Ed25519SecretKey,
    sk_admin_b: Ed25519SecretKey,
    subpen_a: SubPenId,
    commit_a: hogman_dag::DnsScopeCommit,
    subpen_b: SubPenId,
    commit_b: hogman_dag::DnsScopeCommit,
}

fn build_subpen_scope_fixture() -> SubPenScopeFixture {
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();

    let sk_host = Ed25519SecretKey::generate().unwrap();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &sk_host.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir = DirectorySnapshot {
        pen_name: "Scope Test".to_owned(),
        pen_slug: "scopetest".to_owned(),
        ..Default::default()
    };
    let enc_dir =
        encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

    // Seq 1: Genesis with active host H.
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
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: sk_host.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek,
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: host_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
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
    .sign(&sk_owner)
    .unwrap();
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    // Seq 2 & 3: Add personal devices Admin A and Admin B.
    let sk_admin_a = Ed25519SecretKey::generate().unwrap();
    let sk_admin_b = Ed25519SecretKey::generate().unwrap();
    for sk_dev in [&sk_admin_a, &sk_admin_b] {
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(sk_dev, &group_id, &ek).unwrap();
        let wrap = wrap_gmk(&gmk, &ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_dev.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(entry, None).unwrap();
    }

    // Seq 4: Create Sub-Pen A with Admin A.
    let subpen_a = SubPenId::generate().unwrap();
    let salt_a = ScopeSalt::generate().unwrap();
    let commit_a = compute_dns_scope_commit(&group_id, "alpha", &salt_a).unwrap();
    let del_a = sign_acme_subpen_delegation(
        &sk_owner,
        &group_id,
        1,
        &subpen_a,
        &sk_admin_a.public_key(),
        &commit_a,
    );
    let grant_a = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: subpen_a,
            device_pubkey: sk_admin_a.public_key(),
            dns_scope_commit: commit_a,
            ns1_delegation_sig: del_a,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(grant_a, None).unwrap();

    // Seq 5: Create Sub-Pen B with Admin B.
    let subpen_b = SubPenId::generate().unwrap();
    let salt_b = ScopeSalt::generate().unwrap();
    let commit_b = compute_dns_scope_commit(&group_id, "bravo", &salt_b).unwrap();
    let del_b = sign_acme_subpen_delegation(
        &sk_owner,
        &group_id,
        1,
        &subpen_b,
        &sk_admin_b.public_key(),
        &commit_b,
    );
    let grant_b = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
            subpen_id: subpen_b,
            device_pubkey: sk_admin_b.public_key(),
            dns_scope_commit: commit_b,
            ns1_delegation_sig: del_b,
        }),
    }
    .sign(&sk_owner)
    .unwrap();
    state.apply_entry(grant_b, None).unwrap();

    SubPenScopeFixture {
        state,
        sk_owner,
        sk_host,
        sk_admin_a,
        sk_admin_b,
        subpen_a,
        commit_a,
        subpen_b,
        commit_b,
    }
}

#[test]
fn subpen_admin_cannot_issue_root_pen_or_cross_subpen_cert_grants() {
    let mut fix = build_subpen_scope_fixture();
    let group_id = fix.state.group_id();
    let host_pk = fix.sk_host.public_key();
    let expires_at = 2_000_000_000i64;

    // 1. SubPenAdmin(A) attempting to sign a Root-Pen IssueCertGrant MUST fail closed!
    let forged_root_grant_id = GrantId::generate().unwrap();
    let forged_root_sig = sign_acme_root_grant(
        &fix.sk_admin_a,
        &group_id,
        fix.state.owner_epoch(),
        &forged_root_grant_id,
        &host_pk,
        expires_at,
    );
    let forged_root_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: fix.state.head_seq() + 1,
        prev_hash: fix.state.head_hash(),
        owner_epoch: fix.state.owner_epoch(),
        recovery_epoch: fix.state.recovery_epoch(),
        author: fix.sk_admin_a.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: forged_root_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: expires_at,
            ns1_grant_sig: forged_root_sig,
        }),
    }
    .sign(&fix.sk_admin_a)
    .unwrap();

    let root_err = fix
        .state
        .apply_entry(forged_root_entry, None)
        .expect_err("SubPenAdmin MUST be rejected when signing a Root-Pen IssueCertGrant");
    assert!(
        matches!(root_err, DagError::Unauthorized(_)),
        "expected Unauthorized for SubPenAdmin Root-Pen grant, got: {root_err:?}"
    );
    assert!(
        !fix.state
            .active_grants()
            .contains_key(&forged_root_grant_id),
        "rejected Root-Pen grant must not enter active_grants"
    );

    // 2. SubPenAdmin(A) attempting to sign a Sub-Pen B IssueCertGrant MUST fail closed!
    let forged_cross_grant_id = GrantId::generate().unwrap();
    let forged_cross_sig = sign_acme_subpen_grant(
        &fix.sk_admin_a,
        &group_id,
        fix.state.owner_epoch(),
        &forged_cross_grant_id,
        &host_pk,
        &fix.commit_b,
        expires_at,
    );
    let forged_cross_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: fix.state.head_seq() + 1,
        prev_hash: fix.state.head_hash(),
        owner_epoch: fix.state.owner_epoch(),
        recovery_epoch: fix.state.recovery_epoch(),
        author: fix.sk_admin_a.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: forged_cross_grant_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id: fix.subpen_b,
                dns_scope_commit: fix.commit_b,
            },
            expires_at_unix: expires_at,
            ns1_grant_sig: forged_cross_sig,
        }),
    }
    .sign(&fix.sk_admin_a)
    .unwrap();

    let cross_err = fix
        .state
        .apply_entry(forged_cross_entry, None)
        .expect_err("SubPenAdmin(A) MUST be rejected when signing a Sub-Pen B IssueCertGrant");
    assert!(
        matches!(cross_err, DagError::Unauthorized(_)),
        "expected Unauthorized for cross-Sub-Pen grant, got: {cross_err:?}"
    );
    assert!(
        !fix.state
            .active_grants()
            .contains_key(&forged_cross_grant_id),
        "rejected cross-Sub-Pen grant must not enter active_grants"
    );

    // 3. Control: SubPenAdmin(A) adds host_pk to Sub-Pen A (S3) and CAN issue a Sub-Pen A grant,
    //    Owner CAN issue RootPen, and SubPenAdmin(B) CAN issue Sub-Pen B.
    let add_host_a = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: fix.state.head_seq() + 1,
        prev_hash: fix.state.head_hash(),
        owner_epoch: fix.state.owner_epoch(),
        recovery_epoch: fix.state.recovery_epoch(),
        author: fix.sk_admin_a.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: fix.subpen_a,
            device_pubkey: host_pk,
        }),
    }
    .sign(&fix.sk_admin_a)
    .unwrap();
    fix.state
        .apply_entry(add_host_a, None)
        .expect("SubPenAdmin(A) must be allowed to add host to Sub-Pen A");

    let valid_a_id = GrantId::generate().unwrap();
    let valid_a_sig = sign_acme_subpen_grant(
        &fix.sk_admin_a,
        &group_id,
        fix.state.owner_epoch(),
        &valid_a_id,
        &host_pk,
        &fix.commit_a,
        expires_at,
    );
    let valid_a_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: fix.state.head_seq() + 1,
        prev_hash: fix.state.head_hash(),
        owner_epoch: fix.state.owner_epoch(),
        recovery_epoch: fix.state.recovery_epoch(),
        author: fix.sk_admin_a.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: valid_a_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::SubPen {
                subpen_id: fix.subpen_a,
                dns_scope_commit: fix.commit_a,
            },
            expires_at_unix: expires_at,
            ns1_grant_sig: valid_a_sig,
        }),
    }
    .sign(&fix.sk_admin_a)
    .unwrap();
    fix.state
        .apply_entry(valid_a_entry, None)
        .expect("SubPenAdmin(A) must be allowed to issue Sub-Pen A grant");

    let valid_root_id = GrantId::generate().unwrap();
    let valid_root_sig = sign_acme_root_grant(
        &fix.sk_owner,
        &group_id,
        fix.state.owner_epoch(),
        &valid_root_id,
        &host_pk,
        expires_at,
    );
    let valid_root_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: fix.state.head_seq() + 1,
        prev_hash: fix.state.head_hash(),
        owner_epoch: fix.state.owner_epoch(),
        recovery_epoch: fix.state.recovery_epoch(),
        author: fix.sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: valid_root_id,
            host_pubkey: host_pk,
            scope: CertGrantScope::RootPen,
            expires_at_unix: expires_at,
            ns1_grant_sig: valid_root_sig,
        }),
    }
    .sign(&fix.sk_owner)
    .unwrap();
    fix.state
        .apply_entry(valid_root_entry, None)
        .expect("Owner must be allowed to issue RootPen grant");

    // 4. Bonus confinement check: SubPenAdmin(B) cannot revoke Sub-Pen A's or RootPen's grants!
    for target_grant_id in [valid_a_id, valid_root_id] {
        let revoke_attempt = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: fix.state.head_seq() + 1,
            prev_hash: fix.state.head_hash(),
            owner_epoch: fix.state.owner_epoch(),
            recovery_epoch: fix.state.recovery_epoch(),
            author: fix.sk_admin_b.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::RevokeGrant(RevokeGrantOp {
                grant_id: target_grant_id,
            }),
        }
        .sign(&fix.sk_admin_b)
        .unwrap();
        let err = fix
            .state
            .apply_entry(revoke_attempt, None)
            .expect_err("SubPenAdmin(B) MUST NOT revoke RootPen or Sub-Pen A grant");
        assert!(matches!(err, DagError::Unauthorized(_)));
    }
}
