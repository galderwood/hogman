//! Comprehensive unit & security regression tests for Hogman `v0.2.2` Phase 1A (`#4664`,
//! `#4665`, `#4675`, `#4680`):
//! - Layer-0 `SetDeviceHost` (tag 15) & `CommitOwnerEk` (tag 16) + fail-closed unknown discriminants
//! - Atomic grant revocation on `SetDeviceHost(false)`, `RevokeDevice` (single & batch),
//!   `Relink`, `SubPenRemoveMember`, and `RotateOwner`
//! - Atomic batch `RevokeDevice.additional_device_pubkeys` bounds, last-device guard, & CBOR compat
//! - `owner_ek_hash` in Genesis / `RotateOwner` / `CheckpointBlob` + `owner_ek` in `DirectorySnapshot`
//! - `SealedDeviceAddEnvelope` + `InviteBundle` device-add mode + `#4665` §1 leak containment
//! - Strict device name normalization, hostname sanitizer, and render-time terminal defense.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use hogman_dag::acme_proof::{
    sign_acme_owner_rotate, sign_acme_root_grant, sign_acme_subpen_delegation,
    sign_acme_subpen_grant, sign_epoch_freshness_attestation, sign_genesis_freshness_attestation,
};
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, cbor_bytes, cbor_text, cbor_u64, decode_canonical,
    encode_canonical, encode_canonical_value_int_keys,
};
use hogman_dag::{
    AcmeGrantCheck, AddDeviceOp, AuthorityState, CertGrantScope, CheckpointBlob, CommitOwnerEkOp,
    DEFAULT_PEN_APEX, DagError, DefaultDeviceNameProposal, DeviceAddOwnerSecrets,
    DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, EmitCheckpointOp, EntryHash,
    GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, GrantSubPenAdminOp, GroupId, HostShareEntry,
    HostShareKind, HostSharesPayload, HybridKemKeyPair, HybridKemPublicKey, InviteBundle, InviteId,
    InviteSecret, InviteSubmission, InviteSubmissionMeta, IssueCertGrantOp, LogOp,
    MAX_ADDITIONAL_REVOKE_DEVICES, MAX_DEVICE_NAME_LEN, MAX_IN_MEMORY_SNAPSHOTS, MemberProfile,
    MlKem768EncapsulationKey, OWNER_EK_HASH_DOMAIN, PROTOCOL_VERSION, RelinkOp, RevokeDeviceOp,
    RevokeGrantOp, RotateOwnerOp, ScopeSalt, SealedDeviceAddEnvelope, SetDeviceHostOp, SigAlg,
    SignedLogEntry, SubPenAddMemberOp, SubPenId, SubPenRemoveMemberOp, SubmitToken,
    UnsignedLogEntry, WrapAlg, X25519PublicKey, compute_dns_scope_commit, compute_key_commit,
    compute_owner_ek_hash, decrypt_directory, decrypt_invite_bundle, decrypt_submission_meta,
    encrypt_and_sign_host_shares, encrypt_directory, encrypt_invite_bundle,
    format_device_name_for_render, is_forbidden_display_char, is_safe_device_name_display,
    normalize_and_validate_device_name, propose_default_device_name_from_hostname,
    sanitize_default_device_name_from_hostname, sanitize_device_name_for_render,
    seal_device_add_envelope, sign_device_pop, verify_submit_token, wrap_gmk,
};

const TEST_GRANT_EXPIRY_UNIX: i64 = 1_800_000_000;

fn test_now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60
}

struct Dev {
    sk: Ed25519SecretKey,
    pk: Ed25519PublicKey,
    kp: HybridKemKeyPair,
}

impl Dev {
    fn new() -> Self {
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let kp = HybridKemKeyPair::generate().unwrap();
        Self { sk, pk, kp }
    }
}

struct TestPen {
    group_id: GroupId,
    owner_sk: Ed25519SecretKey,
    rec_bundle: GeneratedRecoveryBundle,
    d1: Dev,
    gmk: Gmk,
    genesis: SignedLogEntry,
    state: AuthorityState,
}

impl TestPen {
    fn new(initial_device_is_host: bool, owner_ek_hash: Option<[u8; 32]>) -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let owner_pk = owner_sk.public_key();
        let (group_id, rec_bundle) =
            GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
                .unwrap();
        let d1 = Dev::new();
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
                initial_device_is_host,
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
                owner_ek_hash,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let bytes = genesis.to_canonical_cbor().unwrap();
        let decoded = SignedLogEntry::from_canonical_cbor(&bytes).unwrap();
        let state = AuthorityState::from_genesis(decoded.clone()).unwrap();
        state.check_invariants().unwrap();

        Self {
            group_id,
            owner_sk,
            rec_bundle,
            d1,
            gmk,
            genesis: decoded,
            state,
        }
    }

    fn sign_next(
        &self,
        signer_sk: &Ed25519SecretKey,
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
            author: signer_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg,
            op,
        }
        .sign(signer_sk)
        .unwrap();
        let bytes = entry.to_canonical_cbor().unwrap();
        SignedLogEntry::from_canonical_cbor(&bytes).unwrap()
    }

    fn add_device(&mut self, dev: &Dev, is_host: bool) -> SignedLogEntry {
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
        let e = self.sign_next(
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
        );
        self.state.apply_entry(e.clone(), None).unwrap();
        e
    }

    fn make_revoke_op(
        &self,
        target: Ed25519PublicKey,
        additional: BTreeSet<Ed25519PublicKey>,
    ) -> (RevokeDeviceOp, Gmk) {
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
            &self.owner_sk.public_key(),
            &DirectorySnapshot::default(),
        )
        .unwrap();
        (
            RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: new_gmk_epoch,
                key_commit: kc,
                recovery_wrap: rec_wrap,
                directory: dir,
                additional_device_pubkeys: additional,
            },
            new_gmk,
        )
    }

    fn issue_root_grant(&mut self, host_pk: Ed25519PublicKey) -> GrantId {
        let gid = GrantId::generate().unwrap();
        let e = self.sign_next(
            &self.owner_sk,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: host_pk,
                scope: CertGrantScope::RootPen,
                expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
                ns1_grant_sig: sign_acme_root_grant(
                    &self.owner_sk,
                    &self.group_id,
                    self.state.owner_epoch(),
                    &gid,
                    &host_pk,
                    TEST_GRANT_EXPIRY_UNIX,
                ),
            }),
        );
        self.state.apply_entry(e, None).unwrap();
        gid
    }

    fn create_subpen(
        &mut self,
        slug: &str,
        admin_pk: Ed25519PublicKey,
    ) -> (SubPenId, ScopeSalt, hogman_dag::DnsScopeCommit) {
        let subpen_id = SubPenId::generate().unwrap();
        let salt = ScopeSalt::generate().unwrap();
        let commit = compute_dns_scope_commit(&self.group_id, slug, &salt).unwrap();
        let e = self.sign_next(
            &self.owner_sk,
            None,
            LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id,
                device_pubkey: admin_pk,
                dns_scope_commit: commit,
                ns1_delegation_sig: sign_acme_subpen_delegation(
                    &self.owner_sk,
                    &self.group_id,
                    self.state.owner_epoch(),
                    &subpen_id,
                    &admin_pk,
                    &commit,
                ),
            }),
        );
        self.state.apply_entry(e, None).unwrap();
        (subpen_id, salt, commit)
    }

    fn issue_subpen_grant(
        &mut self,
        host_pk: Ed25519PublicKey,
        subpen_id: SubPenId,
        commit: hogman_dag::DnsScopeCommit,
    ) -> GrantId {
        let gid = GrantId::generate().unwrap();
        let e = self.sign_next(
            &self.owner_sk,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: host_pk,
                scope: CertGrantScope::SubPen {
                    subpen_id,
                    dns_scope_commit: commit,
                },
                expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
                ns1_grant_sig: sign_acme_subpen_grant(
                    &self.owner_sk,
                    &self.group_id,
                    self.state.owner_epoch(),
                    &gid,
                    &host_pk,
                    &commit,
                    TEST_GRANT_EXPIRY_UNIX,
                ),
            }),
        );
        self.state.apply_entry(e, None).unwrap();
        gid
    }

    fn emit_checkpoint(&mut self) -> (SignedLogEntry, CheckpointBlob) {
        let blob = self.state.build_checkpoint_blob().unwrap();
        let blob_bytes = blob.to_canonical_cbor().unwrap();
        let blob = CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap();
        let e = self.sign_next(
            &self.owner_sk,
            None,
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        );
        self.state
            .apply_entry(e.clone(), Some(blob.clone()))
            .unwrap();
        (e, blob)
    }

    fn rotate_owner(
        &mut self,
        rollback_to_seq: u64,
        revoked: BTreeSet<Ed25519PublicKey>,
        owner_ek_hash: Option<[u8; 32]>,
    ) -> (Ed25519SecretKey, SignedLogEntry) {
        let new_owner_sk = Ed25519SecretKey::generate().unwrap();
        let new_owner_pk = new_owner_sk.public_key();
        let new_owner_epoch = self.state.owner_epoch() + 1;
        let new_gmk = Gmk::generate().unwrap();
        let new_gmk_epoch = self.state.max_seen_gmk_epoch() + 1;
        let kc = compute_key_commit(&self.group_id, new_owner_epoch, new_gmk_epoch, &new_gmk);
        let rec_wrap = wrap_gmk(
            &new_gmk,
            self.state.ek_recovery(),
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            &self.state.pk_recovery(),
        )
        .unwrap();
        let dir = encrypt_directory(
            &new_gmk,
            &self.group_id,
            new_owner_epoch,
            new_gmk_epoch,
            rollback_to_seq + 1,
            &self.rec_bundle.pk_recovery,
            &DirectorySnapshot::default(),
        )
        .unwrap();
        let rb_hash = self.state.entry_hash(rollback_to_seq).unwrap();
        let ro = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.group_id,
            seq: rollback_to_seq + 1,
            prev_hash: rb_hash,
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
                rollback_to_seq,
                revoked_device_pubkeys: revoked,
                gmk_epoch: new_gmk_epoch,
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
                    rollback_to_seq,
                    *rb_hash.as_bytes(),
                    test_now_unix(),
                )
                .unwrap(),
                owner_ek_hash,
            })),
        }
        .sign(&self.rec_bundle.sk_recovery)
        .unwrap();
        let bytes = ro.to_canonical_cbor().unwrap();
        let ro = SignedLogEntry::from_canonical_cbor(&bytes).unwrap();
        self.state.apply_entry(ro.clone(), None).unwrap();
        self.owner_sk = new_owner_sk.clone();
        self.gmk = new_gmk;
        (new_owner_sk, ro)
    }
}

#[test]
fn set_device_host_enable_disable_grants_host_shares_checkpoint_and_rollback() {
    // Founding device is_host mirrors Genesis initial_device_is_host (invariant (e)).
    let pen_server_genesis = TestPen::new(true, None);
    assert!(
        pen_server_genesis
            .state
            .is_host_active(&pen_server_genesis.d1.pk)
    );
    assert!(pen_server_genesis.state.active_devices()[&pen_server_genesis.d1.pk].is_host);

    let mut pen = TestPen::new(false, None);
    assert!(!pen.state.is_host_active(&pen.d1.pk));
    assert!(!pen.state.active_devices()[&pen.d1.pk].is_host);

    let d2 = Dev::new();
    let d3 = Dev::new();
    let unknown = Dev::new();
    pen.add_device(&d2, false);
    pen.add_device(&d3, false);

    // Establish a Sub-Pen so we can verify enabling host role never escalates Sub-Pen scope (f).
    let (sub1, salt1, commit1) = pen.create_subpen("ops", pen.d1.pk);

    // Non-owner SetDeviceHost rejected (invariant (a)).
    let non_owner = pen.sign_next(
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
    let bad_wrap = pen.sign_next(
        &pen.owner_sk,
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
    let unknown_dev = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: unknown.pk,
            is_host: true,
        }),
    );
    assert!(matches!(
        pen.state.apply_entry(unknown_dev, None),
        Err(DagError::InvalidLog(_))
    ));

    // No-op (already false -> false) rejected.
    let noop_false = pen.sign_next(
        &pen.owner_sk,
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

    // Enable host role on d2 -> succeeds without GMK rotation or Sub-Pen escalation.
    let gmk_epoch_before = pen.state.gmk_epoch();
    let enable_d2 = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: true,
        }),
    );
    pen.state.apply_entry(enable_d2, None).unwrap();
    assert_eq!(pen.state.gmk_epoch(), gmk_epoch_before);
    assert!(pen.state.is_host_active(&d2.pk));
    assert!(!pen.state.subpen_members()[&sub1].contains(&d2.pk));
    assert!(!pen.state.subpen_admins()[&sub1].contains(&d2.pk));
    assert!(pen.state.active_grants().is_empty());

    // No-op (already true -> true) rejected.
    let noop_true = pen.sign_next(
        &pen.owner_sk,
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

    // Add d2 to sub1 explicitly (S3: Sub-Pen IssueCertGrant requires Sub-Pen membership),
    // then issue BOTH a RootPen and a SubPen CertGrant to d2, and sign HostShares.
    let add_d2_sp = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: d2.pk,
        }),
    );
    pen.state.apply_entry(add_d2_sp, None).unwrap();

    let g_root = pen.issue_root_grant(d2.pk);
    let g_sub = pen.issue_subpen_grant(d2.pk, sub1, commit1);
    let seq_with_grants = pen.state.head_seq();

    let shares_payload = HostSharesPayload {
        group_id: pen.group_id,
        host_pubkey: d2.pk,
        gmk_epoch: pen.state.gmk_epoch(),
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "portal".to_owned(),
            subpen_slug: None,
            kind: HostShareKind::Web,
            display_name: Some("Portal".to_owned()),
            game_proto: None,
            default_port: None,
        }],
    };
    let signed_shares = encrypt_and_sign_host_shares(&pen.gmk, &d2.sk, &shares_payload).unwrap();
    assert_eq!(
        pen.state
            .verify_host_shares(&pen.gmk, &signed_shares)
            .unwrap(),
        shares_payload
    );

    // Disable host role on d2 -> atomically revokes BOTH RootPen & SubPen grants (invariant (b))
    // AND immediately rejects SignedHostShares (invariant (d))!
    let disable_d2 = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: d2.pk,
            is_host: false,
        }),
    );
    pen.state.apply_entry(disable_d2, None).unwrap();
    assert!(!pen.state.is_host_active(&d2.pk));
    assert!(!pen.state.active_grants().contains_key(&g_root));
    assert!(!pen.state.active_grants().contains_key(&g_sub));
    assert!(pen.state.revoked_grants().contains(&g_root));
    assert!(pen.state.revoked_grants().contains(&g_sub));
    assert!(
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "portal--homelab",
                    grant_id: g_root,
                    host_pubkey: d2.pk,
                    scope_salt: None,
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );
    assert!(
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "portal--ops--homelab",
                    grant_id: g_sub,
                    host_pubkey: d2.pk,
                    scope_salt: Some(salt1),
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
        std::slice::from_ref(&pen.genesis),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.state.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    assert!(!cold.is_host_active(&d2.pk));
    assert!(cold.active_grants().is_empty());
    assert!(cold.revoked_grants().contains(&g_root));
    assert!(cold.revoked_grants().contains(&g_sub));
    cold.check_invariants().unwrap();

    // Revoke d3, then confirm SetDeviceHost on revoked device fails closed.
    let (rev_d3_op, gmk2) = pen.make_revoke_op(d3.pk, BTreeSet::new());
    let rev_d3 = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(rev_d3_op)),
    );
    pen.state.apply_entry(rev_d3, None).unwrap();
    pen.gmk = gmk2;
    let host_revoked = pen.sign_next(
        &pen.owner_sk,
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

    // Toggle d2 enough times to evict hot rollback snapshots (> MAX_IN_MEMORY_SNAPSHOTS) so
    // RotateOwner exercises `reconstruct_snapshot_at` replaying `SetDeviceHost`!
    let mut toggle = true;
    for _ in 0..(MAX_IN_MEMORY_SNAPSHOTS + 6) {
        let e = pen.sign_next(
            &pen.owner_sk,
            None,
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: d2.pk,
                is_host: toggle,
            }),
        );
        pen.state.apply_entry(e, None).unwrap();
        toggle = !toggle;
    }
    assert!(!pen.state.has_snapshot(seq_with_grants));

    // Roll back across evicted snapshots to `seq_with_grants` (right before disable_d2) ->
    // d2 is host again and grants at seq_with_grants are restored in snapshot!
    pen.rotate_owner(seq_with_grants, BTreeSet::new(), None);
    assert!(pen.state.is_host_active(&d2.pk));
    assert!(pen.state.active_grants().contains_key(&g_root));
    assert!(pen.state.active_grants().contains_key(&g_sub));
    assert!(!pen.state.revoked_grants().contains(&g_root));
    pen.state.check_invariants().unwrap();
}

#[test]
fn unknown_log_op_discriminants_and_extra_keys_fail_closed() {
    // Unknown discriminants (0, 17, 99) MUST fail closed.
    for bad_tag in [0u64, 17, 99, 255] {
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
    let mut pen = TestPen::new(false, None);
    assert_eq!(pen.state.owner_ek_hash(), None);

    let owner_kem1 = HybridKemKeyPair::generate().unwrap();
    let hash1 = compute_owner_ek_hash(&owner_kem1.public_key().unwrap()).unwrap();
    let owner_kem2 = HybridKemKeyPair::generate().unwrap();
    let hash2 = compute_owner_ek_hash(&owner_kem2.public_key().unwrap()).unwrap();
    let owner_kem3 = HybridKemKeyPair::generate().unwrap();
    let hash3 = compute_owner_ek_hash(&owner_kem3.public_key().unwrap()).unwrap();

    // Non-owner CommitOwnerEk rejected.
    let bad_actor = pen.sign_next(
        &pen.d1.sk,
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
    let bad_wrap = pen.sign_next(
        &pen.owner_sk,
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
    let commit1 = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash1,
        }),
    );
    pen.state.apply_entry(commit1, None).unwrap();
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash1));

    // Second CommitOwnerEk in same owner_epoch MUST be rejected!
    let commit_again = pen.sign_next(
        &pen.owner_sk,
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
        std::slice::from_ref(&pen.genesis),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.state.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    assert_eq!(cold.owner_ek_hash(), Some(&hash1));
    cold.check_invariants().unwrap();

    // RotateOwner omitting owner_ek_hash (None) MUST clear owner_ek_hash to None,
    // allowing a fresh one-shot CommitOwnerEk in epoch 2!
    let (_own2_sk, ro2) = pen.rotate_owner(pen.state.head_seq(), BTreeSet::new(), None);
    assert_eq!(pen.state.owner_epoch(), 2);
    assert_eq!(pen.state.owner_ek_hash(), None);

    let commit_ep2 = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: hash2,
        }),
    );
    pen.state.apply_entry(commit_ep2, None).unwrap();
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash2));

    // RotateOwner with Some(hash3) sets new hash and rejects CommitOwnerEk in epoch 3!
    let (_own3_sk, ro3) = pen.rotate_owner(pen.state.head_seq(), BTreeSet::new(), Some(hash3));
    assert_eq!(pen.state.owner_epoch(), 3);
    assert_eq!(pen.state.owner_ek_hash(), Some(&hash3));

    let commit_ep3_blocked = pen.sign_next(
        &pen.owner_sk,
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
    let spine = vec![pen.genesis.clone(), ro2, ro3];
    let cold3 = AuthorityState::from_spine_and_checkpoint_with_pin(
        &spine,
        Some(&cp3_entry),
        Some(&cp3_blob),
        &pen.state.genesis_hash(),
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
        author: pen.owner_sk.public_key(),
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
            &pen.state.genesis_hash(),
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
    let mut pen = TestPen::new(true, None);
    let h1 = Dev::new();
    let h2 = Dev::new();
    let d3 = Dev::new();
    pen.add_device(&h1, true);
    pen.add_device(&h2, true);
    pen.add_device(&d3, false);

    // 1. Byte-for-byte CBOR compatibility for single-device RevokeDevice (key 6 omitted when empty).
    let (single_op, _) = pen.make_revoke_op(d3.pk, BTreeSet::new());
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
    let mut dup_set = BTreeSet::new();
    dup_set.insert(d3.pk);
    let (dup_op, _) = pen.make_revoke_op(d3.pk, dup_set);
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
    let (over_op, _) = pen.make_revoke_op(d3.pk, over_max.clone());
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

    // 2. Atomic batch revocation of h1 + h2 + d3 with active RootPen & SubPen grants!
    let (sub1, _, commit1) = pen.create_subpen("team", h1.pk);
    let add_h2_sp = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: h2.pk,
        }),
    );
    pen.state.apply_entry(add_h2_sp, None).unwrap();

    let g_h1_root = pen.issue_root_grant(h1.pk);
    let g_h1_sub = pen.issue_subpen_grant(h1.pk, sub1, commit1);
    let g_h2_root = pen.issue_root_grant(h2.pk);
    let g_d1_root = pen.issue_root_grant(pen.d1.pk);

    // Attempt to revoke ALL active devices (including d1) -> MUST be rejected!
    let mut all_four_extra = BTreeSet::new();
    all_four_extra.insert(h1.pk);
    all_four_extra.insert(h2.pk);
    all_four_extra.insert(d3.pk);
    let (revoke_all_op, _) = pen.make_revoke_op(pen.d1.pk, all_four_extra);
    let revoke_all_entry = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(revoke_all_op)),
    );
    assert!(matches!(
        pen.state.apply_entry(revoke_all_entry, None),
        Err(DagError::InvalidLog(_))
    ));

    // Batch revoke h1 + h2 + d3 (leaving d1 active) -> SUCCEEDS in ONE GMK epoch bump!
    let prev_gmk_epoch = pen.state.gmk_epoch();
    let mut extra = BTreeSet::new();
    extra.insert(h2.pk);
    extra.insert(d3.pk);
    let (batch_op, gmk2) = pen.make_revoke_op(h1.pk, extra);
    assert_eq!(batch_op.all_revoked_devices().len(), 3);
    let batch_entry = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(batch_op)),
    );
    pen.state.apply_entry(batch_entry, None).unwrap();
    pen.gmk = gmk2;

    assert_eq!(pen.state.gmk_epoch(), prev_gmk_epoch + 1);
    for rev_pk in [h1.pk, h2.pk, d3.pk] {
        assert!(!pen.state.active_devices().contains_key(&rev_pk));
        assert!(!pen.state.is_host_active(&rev_pk));
        assert!(pen.state.revoked_pubkeys().contains(&rev_pk));
        assert!(pen.state.quarantined_pins().contains_key(&rev_pk));
        assert!(!pen.state.subpen_members()[&sub1].contains(&rev_pk));
        assert!(!pen.state.subpen_admins()[&sub1].contains(&rev_pk));
    }
    // Every grant of h1 and h2 is immediately operationally invalid (B1: raw grants map
    // preserved for v0.2.1 replay compatibility, while is_grant_valid / effective_active_grants /
    // acme_grant_proof_bundle fail closed); d1's grant remains valid!
    for gid in [g_h1_root, g_h1_sub, g_h2_root] {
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
        let dev = Dev::new();
        pen.add_device(&dev, false);
        batch65.push(dev.pk);
    }
    let primary = batch65[0];
    let additional_64: BTreeSet<Ed25519PublicKey> = batch65[1..].iter().copied().collect();
    assert_eq!(additional_64.len(), MAX_ADDITIONAL_REVOKE_DEVICES);
    let (op65, gmk3) = pen.make_revoke_op(primary, additional_64);
    let e65 = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(op65)),
    );
    pen.state.apply_entry(e65, None).unwrap();
    pen.gmk = gmk3;
    assert_eq!(pen.state.active_devices().len(), 1);
    assert!(pen.state.active_devices().contains_key(&pen.d1.pk));
    pen.state.check_invariants().unwrap();
}

#[test]
fn relink_subpen_remove_member_and_rotate_owner_atomic_grant_revocation() {
    let mut pen = TestPen::new(true, None);
    let h1 = Dev::new();
    let h1_new = Dev::new();
    let h2 = Dev::new();
    pen.add_device(&h1, true);
    pen.add_device(&h2, true);

    let (sub1, _, commit1) = pen.create_subpen("alpha", pen.d1.pk);
    let (sub2, _, commit2) = pen.create_subpen("beta", pen.d1.pk);
    for (sp, dev_pk) in [(sub1, h1.pk), (sub2, h1.pk), (sub1, h2.pk)] {
        let e = pen.sign_next(
            &pen.owner_sk,
            None,
            LogOp::SubPenAddMember(SubPenAddMemberOp {
                subpen_id: sp,
                device_pubkey: dev_pk,
            }),
        );
        pen.state.apply_entry(e, None).unwrap();
    }

    let g_h1_root = pen.issue_root_grant(h1.pk);
    let g_h1_sub1 = pen.issue_subpen_grant(h1.pk, sub1, commit1);
    let g_h1_sub2 = pen.issue_subpen_grant(h1.pk, sub2, commit2);
    let g_h2_root = pen.issue_root_grant(h2.pk);
    let g_h2_sub1 = pen.issue_subpen_grant(h2.pk, sub1, commit1);
    let seq_before_mutations = pen.state.head_seq();

    // 1. SubPenRemoveMember(sub1, h1) immediately invalidates ONLY h1's sub1 grant
    //    (B1: raw grants map preserves inert entry for legacy replay compatibility).
    let rem_h1_sub1 = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sub1,
            device_pubkey: h1.pk,
        }),
    );
    pen.state.apply_entry(rem_h1_sub1, None).unwrap();
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_sub1])
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_h1_sub1).is_err());
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_root])
    );
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_sub2])
    );
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h2_sub1])
    );

    // 2. Relink(h1 -> h1_new) immediately invalidates all remaining grants of h1!
    let new_gmk = Gmk::generate().unwrap();
    let new_gmk_epoch = pen.state.max_seen_gmk_epoch() + 1;
    let kc = compute_key_commit(
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        &new_gmk,
    );
    let rec_wrap = wrap_gmk(
        &new_gmk,
        pen.state.ek_recovery(),
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        &pen.state.pk_recovery(),
    )
    .unwrap();
    let dir = encrypt_directory(
        &new_gmk,
        &pen.group_id,
        pen.state.owner_epoch(),
        new_gmk_epoch,
        pen.state.head_seq() + 1,
        &pen.owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let h1_new_ek = h1_new.kp.public_key().unwrap();
    let h1_new_pop = sign_device_pop(&h1_new.sk, &pen.group_id, &h1_new_ek).unwrap();
    let relink_e = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::Relink(Box::new(RelinkOp {
            old_device_pubkey: h1.pk,
            new_device_pubkey: h1_new.pk,
            new_device_key_alg: SigAlg::Ed25519,
            new_device_ek: h1_new_ek,
            new_device_pop: h1_new_pop,
            is_host: true,
            gmk_epoch: new_gmk_epoch,
            key_commit: kc,
            recovery_wrap: rec_wrap,
            directory: dir,
        })),
    );
    pen.state.apply_entry(relink_e, None).unwrap();
    pen.gmk = new_gmk;
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_root])
    );
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h1_sub2])
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_h1_root).is_err());
    assert!(pen.state.acme_grant_proof_bundle(&g_h1_sub2).is_err());
    assert!(pen.state.is_host_active(&h1_new.pk));
    pen.state.check_invariants().unwrap();

    // 3. RotateOwner rolling back to `seq_before_mutations` while revoking `h2` MUST
    //    immediately invalidate h2's grants (and all superseded epoch-1 grants)!
    let mut rev_h2 = BTreeSet::new();
    rev_h2.insert(h2.pk);
    pen.rotate_owner(seq_before_mutations, rev_h2, None);
    assert!(!pen.state.active_devices().contains_key(&h2.pk));
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h2_root])
    );
    assert!(
        !pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_h2_sub1])
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_h2_root).is_err());
    assert!(pen.state.acme_grant_proof_bundle(&g_h2_sub1).is_err());
    assert_eq!(pen.state.effective_active_grants().count(), 0);
    pen.state.check_invariants().unwrap();
}

#[test]
fn owner_ek_directory_sealed_device_add_envelope_and_leak_containment() {
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let wrong_owner_kem = HybridKemKeyPair::generate().unwrap();

    // 1. compute_owner_ek_hash exact BLAKE3 formula + invalid key rejection.
    let ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let mut manual_hasher = blake3::Hasher::new();
    manual_hasher.update(OWNER_EK_HASH_DOMAIN);
    manual_hasher.update(&owner_ek.to_canonical_cbor().unwrap());
    assert_eq!(ek_hash, *manual_hasher.finalize().as_bytes());

    let bad_x25519_ek = HybridKemPublicKey {
        wrap_alg: WrapAlg::X25519MlKem768,
        ek_x25519: X25519PublicKey([0u8; 32]),
        ek_mlkem: owner_ek.ek_mlkem.clone(),
    };
    assert!(compute_owner_ek_hash(&bad_x25519_ek).is_err());

    let mut bad_mlkem_bytes = *owner_ek.ek_mlkem.as_bytes();
    bad_mlkem_bytes[0] = 0xFF;
    bad_mlkem_bytes[1] = 0xFF; // 12-bit coeff 0xFFF = 4095 >= 3329
    let bad_mlkem_ek = HybridKemPublicKey {
        wrap_alg: WrapAlg::X25519MlKem768,
        ek_x25519: owner_ek.ek_x25519,
        ek_mlkem: MlKem768EncapsulationKey(bad_mlkem_bytes),
    };
    assert!(compute_owner_ek_hash(&bad_mlkem_ek).is_err());

    // 2. DirectorySnapshot.owner_ek roundtrip + key-7 omission when None + bad key rejection.
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();

    let snap_with_ek = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members: BTreeMap::new(),
        subpens: BTreeMap::new(),
        shares: BTreeMap::new(),
        pen_slug_binding: None,
        allowed_relay_urls: vec!["https://relay.example.net".to_owned()],
        owner_ek: Some(owner_ek.clone()),
    };
    let enc_dir = encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &snap_with_ek).unwrap();
    let dec_dir = decrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &enc_dir).unwrap();
    assert_eq!(dec_dir, snap_with_ek);
    assert_eq!(
        compute_owner_ek_hash(dec_dir.owner_ek.as_ref().unwrap()).unwrap(),
        ek_hash
    );

    // Bad owner_ek inside DirectorySnapshot fails decode & validate_display_fields.
    let mut bad_dir_map = CborMapBuilder::new();
    bad_dir_map
        .insert(0, cbor_text("Lab"))
        .insert(1, cbor_text("homelab"))
        .insert(2, Value::Array(vec![]))
        .insert(3, Value::Array(vec![]))
        .insert(4, Value::Array(vec![]))
        .insert(7, bad_x25519_ek.to_cbor_value().unwrap());
    let bad_dir_cbor = encode_canonical_value_int_keys(&bad_dir_map.build()).unwrap();
    assert!(DirectorySnapshot::from_canonical_cbor(&bad_dir_cbor).is_err());

    // 3. SealedDeviceAddEnvelope roundtrip + every tamper & splice rejection!
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let requester_sk = Ed25519SecretKey::generate().unwrap();
    let other_sk = Ed25519SecretKey::generate().unwrap();
    let now = 1_750_000_000i64;
    let expires = now + 3600;

    let secrets = DeviceAddOwnerSecrets {
        bind_key: *secret.bind_key().as_bytes(),
        invite_meta_key: secret.meta_key(),
    };
    // Mismatched expected_owner_ek_hash rejected inside seal_device_add_envelope (#4680 §2).
    let wrong_ek_hash = [0xAA; 32];
    assert!(
        seal_device_add_envelope(
            &secrets,
            &owner_ek,
            &wrong_ek_hash,
            group_id,
            2,
            invite_id,
            &requester_sk,
            expires,
        )
        .is_err()
    );

    let env = seal_device_add_envelope(
        &secrets,
        &owner_ek,
        &ek_hash,
        group_id,
        2,
        invite_id,
        &requester_sk,
        expires,
    )
    .unwrap();

    // Canonical integer-keyed CBOR & generic serde CBOR round-trips.
    let env_cbor = env.to_canonical_cbor().unwrap();
    let env_dec = SealedDeviceAddEnvelope::from_canonical_cbor(&env_cbor).unwrap();
    assert_eq!(env_dec, env);
    let env_serde_bytes = encode_canonical(&env).unwrap();
    let env_from_serde: SealedDeviceAddEnvelope = decode_canonical(&env_serde_bytes).unwrap();
    assert_eq!(env_from_serde, env);

    // Custom serde Deserialize enforces validate_envelope_shape() (bad version, low-order X25519).
    let mut bad_ver_env = env.clone();
    bad_ver_env.version = 2;
    let bad_ver_serde = encode_canonical(&bad_ver_env).unwrap();
    assert!(decode_canonical::<SealedDeviceAddEnvelope>(&bad_ver_serde).is_err());

    let mut bad_eph_env = env.clone();
    bad_eph_env.eph_x25519_pk = X25519PublicKey([0u8; 32]);
    let bad_eph_serde = encode_canonical(&bad_eph_env).unwrap();
    assert!(decode_canonical::<SealedDeviceAddEnvelope>(&bad_eph_serde).is_err());

    // Blind registry sig check + owner open round-trip.
    env_dec.verify_device_add_envelope_sig().unwrap();
    let opened = env_dec
        .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
        .unwrap();
    assert_eq!(opened, secrets);

    // Wrong owner_epoch / wrong group_id / wrong invite_id / wrong owner_kem rejected.
    assert!(
        env_dec
            .open_device_add_envelope(&owner_kem, &group_id, 1, &invite_id)
            .is_err()
    );
    assert!(
        env_dec
            .open_device_add_envelope(&owner_kem, &GroupId::generate().unwrap(), 2, &invite_id)
            .is_err()
    );
    assert!(
        env_dec
            .open_device_add_envelope(&owner_kem, &group_id, 2, &InviteId::generate().unwrap())
            .is_err()
    );
    assert!(
        env_dec
            .open_device_add_envelope(&wrong_owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    // Tampered owner_ek_hash, ciphertext, requester, expires_at_unix, nonce, ct_mlkem rejected.
    let mut bad_hash = env_dec.clone();
    bad_hash.owner_ek_hash[0] ^= 0xFF;
    assert!(bad_hash.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_hash
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_ct = env_dec.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(bad_ct.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_ct
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_req = env_dec.clone();
    bad_req.requester_device_pubkey = other_sk.public_key();
    assert!(bad_req.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_req
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_exp = env_dec.clone();
    bad_exp.expires_at_unix += 1;
    assert!(bad_exp.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_exp
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_nonce = env_dec.clone();
    bad_nonce.nonce[0] ^= 0x80;
    assert!(bad_nonce.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_nonce
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_mlkem_ct = env_dec.clone();
    bad_mlkem_ct.ct_mlkem[0] ^= 0x40;
    assert!(bad_mlkem_ct.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_mlkem_ct
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    let mut bad_eph_pk = env_dec.clone();
    bad_eph_pk.eph_x25519_pk = HybridKemKeyPair::generate()
        .unwrap()
        .public_key()
        .unwrap()
        .ek_x25519;
    assert!(bad_eph_pk.verify_device_add_envelope_sig().is_err());
    assert!(
        bad_eph_pk
            .open_device_add_envelope(&owner_kem, &group_id, 2, &invite_id)
            .is_err()
    );

    // 4. InviteBundle device-add mode: sign_as_requester, verify_requester_signature,
    //    and strict rejection of pinned_handle when is_device_add == true.
    let genesis_hash = EntryHash([0x33; 32]);
    let mut da_bundle = InviteBundle {
        group_id,
        genesis_hash,
        pk_owner: owner_pk,
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: expires,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec!["https://relay.example.net".to_owned()],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 7,
        active_pk_owner: Some(owner_pk),
        is_device_add: true,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    da_bundle
        .sign_as_requester(&requester_sk, &invite_id)
        .unwrap();
    assert_eq!(
        da_bundle.requester_device_pubkey,
        Some(requester_sk.public_key())
    );
    da_bundle.verify_requester_signature(&invite_id).unwrap();

    // Roundtrip through encrypted InviteBundle!
    let enc_bundle = encrypt_invite_bundle(&secret, &invite_id, &da_bundle, now).unwrap();
    let dec_bundle = decrypt_invite_bundle(&secret, &invite_id, &enc_bundle, now).unwrap();
    assert_eq!(dec_bundle, da_bundle);
    dec_bundle.verify_requester_signature(&invite_id).unwrap();

    // Re-wrapping under different invite_id or tampering with relay_urls fails verification.
    assert!(
        dec_bundle
            .verify_requester_signature(&InviteId::generate().unwrap())
            .is_err()
    );
    let mut tampered_relays = dec_bundle.clone();
    tampered_relays
        .relay_urls
        .push("https://evil.example.net".to_owned());
    assert!(
        tampered_relays
            .verify_requester_signature(&invite_id)
            .is_err()
    );

    // Device-add InviteBundle MUST reject pinned_handle.is_some()!
    let mut bad_pinned = dec_bundle;
    bad_pinned.pinned_handle = Some("alice".to_owned());
    assert!(bad_pinned.validate().is_err());
    assert!(bad_pinned.to_canonical_cbor().is_err());

    // 5. #4665 §1 Leak-Containment Proof:
    //    Even if an attacker compromises the decrypted `(bind_key, invite_meta_key)`:
    //    (a) they CANNOT derive `submit_token` matching the registry's `submit_token_hash`
    //        (which requires `InviteSecret`, never placed in `SealedDeviceAddEnvelope`), and
    //    (b) they CANNOT forge an `AddDevice` Layer-0 entry without `sk_owner`!
    let real_submit_token = secret.submit_token();
    let registered_submit_hash = real_submit_token.hash();
    verify_submit_token(&real_submit_token, &registered_submit_hash).unwrap();

    // Neither leaked key can authenticate Step-2 submission.
    assert_ne!(opened.bind_key, *real_submit_token.as_bytes());
    assert_ne!(opened.invite_meta_key, *real_submit_token.as_bytes());
    assert_ne!(opened.bind_key, *secret.as_bytes());
    assert_ne!(opened.invite_meta_key, *secret.as_bytes());
    assert!(
        verify_submit_token(
            &SubmitToken::from_bytes(opened.bind_key),
            &registered_submit_hash
        )
        .is_err()
    );
    assert!(
        verify_submit_token(
            &SubmitToken::from_bytes(opened.invite_meta_key),
            &registered_submit_hash
        )
        .is_err()
    );

    // Meanwhile, the Owner CAN verify an honest Step-2 InviteSubmission using ONLY `opened`!
    let new_dev = Dev::new();
    let sub_meta = InviteSubmissionMeta::new("alice", "alice-tablet", false).unwrap();
    let submission = InviteSubmission::create(
        &secret,
        group_id,
        genesis_hash,
        owner_pk,
        invite_id,
        &new_dev.sk,
        SigAlg::Ed25519,
        new_dev.kp.public_key().unwrap(),
        &sub_meta,
    )
    .unwrap();
    submission
        .verify(
            &hogman_dag::BindKey::from_bytes(opened.bind_key),
            &group_id,
            &genesis_hash,
            &owner_pk,
            &invite_id,
        )
        .unwrap();
    assert_eq!(
        submission.decrypt_meta(&opened.invite_meta_key).unwrap(),
        sub_meta
    );

    // And an attacker holding the leaked secrets + requester_sk STILL cannot append AddDevice
    // to AuthorityState without `sk_owner`!
    let mut pen = TestPen::new(false, Some(ek_hash));
    let attacker_ek = new_dev.kp.public_key().unwrap();
    let forged_add = pen.sign_next(
        &requester_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: new_dev.pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: attacker_ek.clone(),
            device_pop: sign_device_pop(&new_dev.sk, &pen.group_id, &attacker_ek).unwrap(),
            is_host: false,
            device_wrap: wrap_gmk(
                &pen.gmk,
                &attacker_ek,
                &pen.group_id,
                pen.state.owner_epoch(),
                pen.state.gmk_epoch(),
                &new_dev.pk,
            )
            .unwrap(),
        })),
    );
    assert!(matches!(
        pen.state.apply_entry(forged_add, None),
        Err(DagError::Unauthorized(_))
    ));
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
        let got = sanitize_default_device_name_from_hostname(raw).unwrap();
        assert_eq!(got, expected, "hostname {raw:?} sanitized unexpectedly");
        assert_eq!(
            normalize_and_validate_device_name(&got).unwrap(),
            got,
            "sanitized hostname {got:?} must pass strict device name validation"
        );
    }

    // Overlong hostname MUST return TooLong(full_slug) (never slice [..32]) and fail closed in sanitize!
    let long_host = "very-long-workstation-hostname-exceeding-32-chars.local";
    assert_eq!(
        propose_default_device_name_from_hostname(long_host),
        DefaultDeviceNameProposal::TooLong(
            "very-long-workstation-hostname-exceeding-32-chars".to_owned()
        )
    );
    assert!(sanitize_default_device_name_from_hostname(long_host).is_err());

    // Empty / punctuation-only hostnames return Empty and fail closed in sanitize!
    for empty_host in ["   ---!!!.local  ", ""] {
        assert_eq!(
            propose_default_device_name_from_hostname(empty_host),
            DefaultDeviceNameProposal::Empty
        );
        assert!(sanitize_default_device_name_from_hostname(empty_host).is_err());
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

    // S5 / v0.2.1 joiner compat:
    // - `InviteSubmissionMeta::new` enforces strict canonical device names so v0.2.2 joiners
    //   always emit canonical names (rejecting Cyrillic homoglyphs, spaces, dots, etc.).
    // - `InviteSubmissionMeta::validate` / `from_canonical_cbor` / `decrypt_submission_meta`
    //   accept legacy v0.2.1 display-valid names (e.g. `"Janes-MacBook-Pro.local"`) so owners
    //   can decode pending v0.2.1 joins and surface a clear upgrade prompt at approval time,
    //   while still rejecting control, ANSI, BiDi, and zero-width characters fail-closed!
    assert!(InviteSubmissionMeta::new("alice", "macbook-pr\u{043e}", false).is_err());
    assert!(InviteSubmissionMeta::new("alice", "workstation.local", false).is_err());
    assert!(InviteSubmissionMeta::new("alice", "Janes-MacBook-Pro.local", false).is_err());
    assert!(InviteSubmissionMeta::new("alice", "my laptop", false).is_err());

    let invite_secret = InviteSecret::generate().unwrap();
    let invite_id = invite_secret.invite_id();
    let meta_key = invite_secret.meta_key();
    let encrypt_raw_meta = |handle: &str, device_name: &str, nonce: [u8; 24]| {
        let mut raw_map = CborMapBuilder::new();
        raw_map
            .insert(0, cbor_text(handle))
            .insert(1, cbor_text(device_name))
            .insert(2, Value::Bool(false));
        let raw_cbor = encode_canonical_value_int_keys(&raw_map.build()).unwrap();
        let padded =
            hogman_dag::pad_to_buckets(&raw_cbor, hogman_dag::INVITE_SUBMISSION_META_PAD_BUCKETS)
                .unwrap();
        let mut aad = Vec::new();
        aad.extend_from_slice(hogman_dag::INVITE_SUBMISSION_META_AAD_DOMAIN);
        aad.push(hogman_dag::INVITE_TOKEN_VERSION_V1);
        aad.extend_from_slice(invite_id.as_bytes());
        aad.extend_from_slice(dev_pk.as_bytes());
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&meta_key).unwrap();
        let ct = cipher
            .encrypt(
                &chacha20poly1305::XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .unwrap();
        (
            raw_cbor,
            hogman_dag::EncryptedSubmissionMeta {
                version: hogman_dag::INVITE_TOKEN_VERSION_V1,
                nonce,
                ciphertext: ct,
            },
        )
    };

    // v0.2.1-style joiner meta ("Janes-MacBook-Pro.local") decodes cleanly!
    let legacy_meta = InviteSubmissionMeta {
        handle: "jane".to_owned(),
        device_name: "Janes-MacBook-Pro.local".to_owned(),
        requested_server: false,
    };
    legacy_meta.validate().unwrap();
    let (legacy_cbor, legacy_enc) =
        encrypt_raw_meta("jane", "Janes-MacBook-Pro.local", [0x44u8; 24]);
    assert_eq!(
        InviteSubmissionMeta::from_canonical_cbor(&legacy_cbor).unwrap(),
        legacy_meta
    );
    assert_eq!(
        decrypt_submission_meta(&meta_key, &invite_id, &dev_pk, &legacy_enc).unwrap(),
        legacy_meta
    );

    // Poisoned control / ANSI / BiDi / zero-width device names STILL fail closed on decode & decrypt!
    for (idx, poisoned_name) in ["bad\u{200B}zwsp", "bad\x1b[31mansi", "bad\u{202E}bidi"]
        .into_iter()
        .enumerate()
    {
        let poisoned_meta = InviteSubmissionMeta {
            handle: "alice".to_owned(),
            device_name: poisoned_name.to_owned(),
            requested_server: false,
        };
        assert!(poisoned_meta.validate().is_err());
        let (forged_cbor, forged_enc) =
            encrypt_raw_meta("alice", poisoned_name, [0x55u8 + idx as u8; 24]);
        assert!(InviteSubmissionMeta::from_canonical_cbor(&forged_cbor).is_err());
        assert!(decrypt_submission_meta(&meta_key, &invite_id, &dev_pk, &forged_enc).is_err());
    }

    // Legacy DirectorySnapshot device name (dots + uppercase) stays valid while zero-width /
    // ANSI / BiDi characters are rejected fail-closed!
    let mut legacy_members = BTreeMap::new();
    legacy_members.insert(
        dev_pk,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "Workstation-Mini.local".to_owned(),
        },
    );
    let legacy_snap = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members: legacy_members,
        subpens: BTreeMap::new(),
        shares: BTreeMap::new(),
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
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
fn b1_legacy_log_replay_revoke_device_and_subpen_remove_member_compatibility() {
    // Regression 1: Base-format (v0.2.1) log:
    //   IssueCertGrant(h) -> RevokeDevice(h) -> EmitCheckpoint
    // Both live replay and checkpoint cold-start MUST PASS while is_grant_valid /
    // acme_grant_proof_bundle / verify_acme_grant_at IMMEDIATELY fail closed!
    let mut pen = TestPen::new(true, None);
    let h = Dev::new();
    let e_add_h = pen.add_device(&h, true);
    let g_root = pen.issue_root_grant(h.pk);
    let e_issue_root = pen.state.entry(pen.state.head_seq()).unwrap().clone();
    assert!(
        pen.state
            .is_grant_valid(&pen.state.active_grants()[&g_root])
    );
    pen.state.acme_grant_proof_bundle(&g_root).unwrap();

    let (rev_h_op, gmk2) = pen.make_revoke_op(h.pk, BTreeSet::new());
    let e_rev_h = pen.sign_next(
        &pen.owner_sk,
        Some(WrapAlg::X25519MlKem768),
        LogOp::RevokeDevice(Box::new(rev_h_op)),
    );
    pen.state.apply_entry(e_rev_h.clone(), None).unwrap();
    pen.gmk = gmk2;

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
                    scope_salt: None,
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
    let mut replayed = AuthorityState::from_genesis(pen.genesis.clone()).unwrap();
    replayed.apply_entry(e_add_h, None).unwrap();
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
        std::slice::from_ref(&pen.genesis),
        Some(&cp_entry),
        Some(&cp_blob),
        &pen.state.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    cold.check_invariants().unwrap();
    assert!(!cold.is_grant_valid(&cold.active_grants()[&g_root]));
    assert!(cold.acme_grant_proof_bundle(&g_root).is_err());

    // Regression 2: Base-format log: IssueCertGrant(h) -> RevokeDevice(h) -> RevokeGrant(g) PASSES!
    let e_revoke_g = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::RevokeGrant(RevokeGrantOp { grant_id: g_root }),
    );
    pen.state.apply_entry(e_revoke_g, None).unwrap();
    assert!(!pen.state.active_grants().contains_key(&g_root));
    assert!(pen.state.revoked_grants().contains(&g_root));
    // Second explicit RevokeGrant(g_root) still fails closed.
    let e_double_revoke = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::RevokeGrant(RevokeGrantOp { grant_id: g_root }),
    );
    assert!(pen.state.apply_entry(e_double_revoke, None).is_err());
    pen.state.check_invariants().unwrap();

    // Regression 3: Base-format log:
    //   IssueCertGrant(h2, subpen) -> SubPenRemoveMember(subpen, h2) -> EmitCheckpoint -> RevokeGrant(g_sub)
    let h2 = Dev::new();
    pen.add_device(&h2, true);
    let (sub1, salt1, commit1) = pen.create_subpen("ops", pen.d1.pk);
    let e_add_sp = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: h2.pk,
        }),
    );
    pen.state.apply_entry(e_add_sp, None).unwrap();
    let g_sub = pen.issue_subpen_grant(h2.pk, sub1, commit1);
    assert!(pen.state.is_grant_valid(&pen.state.active_grants()[&g_sub]));
    pen.state.acme_grant_proof_bundle(&g_sub).unwrap();

    let e_rem_sp = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::SubPenRemoveMember(SubPenRemoveMemberOp {
            subpen_id: sub1,
            device_pubkey: h2.pk,
        }),
    );
    pen.state.apply_entry(e_rem_sp, None).unwrap();

    // Immediately invalid for ACME and proof bundles, while raw grants preserves v0.2.1 state!
    assert!(pen.state.active_grants().contains_key(&g_sub));
    assert!(!pen.state.revoked_grants().contains(&g_sub));
    assert!(!pen.state.is_grant_valid(&pen.state.active_grants()[&g_sub]));
    assert!(
        pen.state
            .effective_active_grants()
            .all(|(&gid, _)| gid != g_sub)
    );
    assert!(pen.state.acme_grant_proof_bundle(&g_sub).is_err());
    assert!(
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "app--ops--homelab",
                    grant_id: g_sub,
                    host_pubkey: h2.pk,
                    scope_salt: Some(salt1),
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .is_err()
    );

    // EmitCheckpoint + cold-start PASS cleanly.
    let (cp2_entry, cp2_blob) = pen.emit_checkpoint();
    let cold2 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&pen.genesis),
        Some(&cp2_entry),
        Some(&cp2_blob),
        &pen.state.genesis_hash(),
        &pen.state.genesis_pk_owner(),
        1,
        &[],
    )
    .unwrap();
    cold2.check_invariants().unwrap();
    assert!(!cold2.is_grant_valid(&cold2.active_grants()[&g_sub]));
    assert!(cold2.acme_grant_proof_bundle(&g_sub).is_err());

    // Subsequent explicit RevokeGrant(g_sub) PASSES!
    let e_revoke_sub = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::RevokeGrant(RevokeGrantOp { grant_id: g_sub }),
    );
    pen.state.apply_entry(e_revoke_sub, None).unwrap();
    assert!(!pen.state.active_grants().contains_key(&g_sub));
    assert!(pen.state.revoked_grants().contains(&g_sub));
    pen.state.check_invariants().unwrap();

    // Regression 4: CheckpointBlob forging an un-evicted grant on an ACTIVE non-host device
    // (is_host == false) MUST still be rejected fail-closed!
    let g_d1 = pen.issue_root_grant(pen.d1.pk);
    let mut forged_blob = pen.state.build_checkpoint_blob().unwrap();
    forged_blob
        .active_devices
        .get_mut(&pen.d1.pk)
        .unwrap()
        .is_host = false;
    assert!(forged_blob.active_grants.contains_key(&g_d1));
    let forged_cp_entry = pen.sign_next(
        &pen.owner_sk,
        None,
        LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: forged_blob.blob_hash().unwrap(),
        }),
    );
    assert!(
        AuthorityState::from_spine_and_checkpoint_with_pin(
            std::slice::from_ref(&pen.genesis),
            Some(&forged_cp_entry),
            Some(&forged_blob),
            &pen.state.genesis_hash(),
            &pen.state.genesis_pk_owner(),
            1,
            &[],
        )
        .is_err(),
        "CheckpointBlob with grant on active non-host device must fail closed"
    );
}

#[test]
fn s3_subpen_issue_cert_grant_requires_subpen_membership() {
    let mut pen = TestPen::new(true, None);
    let admin = Dev::new();
    let outsider_host = Dev::new();
    pen.add_device(&admin, false);
    pen.add_device(&outsider_host, true);

    let (sub1, salt1, commit1) = pen.create_subpen("ops", admin.pk);
    assert!(!pen.state.subpen_members()[&sub1].contains(&outsider_host.pk));

    // N1: Legacy v0.2.1 logs may contain Sub-Pen IssueCertGrant entries (signed by Owner or
    // SubPenAdmin) for a host that is NOT in subpen_members. Layer-0 apply MUST accept them for
    // replay compatibility WHILE is_grant_valid, effective_active_grants, acme_grant_proof_bundle,
    // and verify_acme_grant_at ALL reject them fail-closed!
    let mut legacy_gids = Vec::new();
    for signer_sk in [&pen.owner_sk, &admin.sk] {
        let gid = GrantId::generate().unwrap();
        let legacy_grant = pen.sign_next(
            signer_sk,
            None,
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: outsider_host.pk,
                scope: CertGrantScope::SubPen {
                    subpen_id: sub1,
                    dns_scope_commit: commit1,
                },
                expires_at_unix: TEST_GRANT_EXPIRY_UNIX,
                ns1_grant_sig: sign_acme_subpen_grant(
                    signer_sk,
                    &pen.group_id,
                    pen.state.owner_epoch(),
                    &gid,
                    &outsider_host.pk,
                    &commit1,
                    TEST_GRANT_EXPIRY_UNIX,
                ),
            }),
        );
        pen.state.apply_entry(legacy_grant, None).unwrap();
        pen.state.check_invariants().unwrap();

        assert!(pen.state.active_grants().contains_key(&gid));
        assert!(
            !pen.state.is_grant_valid(&pen.state.active_grants()[&gid]),
            "non-member Sub-Pen grant MUST be inert before SubPenAddMember"
        );
        assert!(
            pen.state
                .effective_active_grants()
                .all(|(&active_id, _)| active_id != gid)
        );
        assert!(pen.state.acme_grant_proof_bundle(&gid).is_err());
        assert!(
            pen.state
                .verify_acme_grant_at(
                    &AcmeGrantCheck {
                        group_id: pen.group_id,
                        bound_pen_slug: "homelab",
                        share_label: "svc--ops--homelab",
                        grant_id: gid,
                        host_pubkey: outsider_host.pk,
                        scope_salt: Some(salt1),
                    },
                    TEST_GRANT_EXPIRY_UNIX - 1,
                )
                .is_err()
        );
        legacy_gids.push(gid);
    }

    // Adding outsider_host to sub1 makes the Sub-Pen grant operationally valid for ACME.
    let e_join = pen.sign_next(
        &admin.sk,
        None,
        LogOp::SubPenAddMember(SubPenAddMemberOp {
            subpen_id: sub1,
            device_pubkey: outsider_host.pk,
        }),
    );
    pen.state.apply_entry(e_join, None).unwrap();
    for &gid in &legacy_gids {
        assert!(pen.state.is_grant_valid(&pen.state.active_grants()[&gid]));
        pen.state.acme_grant_proof_bundle(&gid).unwrap();
        pen.state
            .verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: pen.group_id,
                    bound_pen_slug: "homelab",
                    share_label: "svc--ops--homelab",
                    grant_id: gid,
                    host_pubkey: outsider_host.pk,
                    scope_salt: Some(salt1),
                },
                TEST_GRANT_EXPIRY_UNIX - 1,
            )
            .unwrap();
    }
    pen.state.check_invariants().unwrap();
}

#[derive(Debug)]
struct GoldenFixtureEntry {
    seq: u64,
    op: String,
    entry_cbor_hex: String,
    checkpoint_blob_cbor_hex: String,
}

#[derive(Debug)]
struct GoldenFixture {
    pen_slug: String,
    subpen_slug: String,
    scope_salt_hex: String,
    subpen_id_hex: String,
    group_id_hex: String,
    genesis_hash_hex: String,
    genesis_pk_owner_hex: String,
    host_pubkey_hex: String,
    grant_id_hex: String,
    grant_expires_at_unix: i64,
    entries: Vec<GoldenFixtureEntry>,
}

fn parse_golden_fixture_json(raw: &str) -> GoldenFixture {
    fn extract_str(block: &str, key: &str) -> String {
        let needle = format!("\"{key}\": \"");
        let start = block
            .find(&needle)
            .unwrap_or_else(|| panic!("missing JSON string key {key:?}"))
            + needle.len();
        let rest = &block[start..];
        let end = rest
            .find('"')
            .unwrap_or_else(|| panic!("unterminated JSON string for {key:?}"));
        rest[..end].to_owned()
    }
    fn extract_num(block: &str, key: &str) -> i64 {
        let needle = format!("\"{key}\": ");
        let start = block
            .find(&needle)
            .unwrap_or_else(|| panic!("missing JSON numeric key {key:?}"))
            + needle.len();
        let rest = &block[start..];
        let num_str: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        num_str
            .parse::<i64>()
            .unwrap_or_else(|e| panic!("invalid JSON number for {key:?}: {e}"))
    }

    let entries_marker = "\"entries\": [";
    let entries_start =
        raw.find(entries_marker).expect("missing entries array") + entries_marker.len();
    let header = &raw[..entries_start];
    let entries_body = &raw[entries_start..];
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while let Some(obj_open) = entries_body[offset..].find('{') {
        let abs_open = offset + obj_open;
        let obj_close = entries_body[abs_open..]
            .find('}')
            .expect("unterminated entry object");
        let block = &entries_body[abs_open..abs_open + obj_close + 1];
        entries.push(GoldenFixtureEntry {
            seq: extract_num(block, "seq") as u64,
            op: extract_str(block, "op"),
            entry_cbor_hex: extract_str(block, "entry_cbor_hex"),
            checkpoint_blob_cbor_hex: extract_str(block, "checkpoint_blob_cbor_hex"),
        });
        offset = abs_open + obj_close + 1;
    }

    GoldenFixture {
        pen_slug: extract_str(header, "pen_slug"),
        subpen_slug: extract_str(header, "subpen_slug"),
        scope_salt_hex: extract_str(header, "scope_salt_hex"),
        subpen_id_hex: extract_str(header, "subpen_id_hex"),
        group_id_hex: extract_str(header, "group_id_hex"),
        genesis_hash_hex: extract_str(header, "genesis_hash_hex"),
        genesis_pk_owner_hex: extract_str(header, "genesis_pk_owner_hex"),
        host_pubkey_hex: extract_str(header, "host_pubkey_hex"),
        grant_id_hex: extract_str(header, "grant_id_hex"),
        grant_expires_at_unix: extract_num(header, "grant_expires_at_unix"),
        entries,
    }
}

fn decode_hex_fixed<const N: usize>(hex_str: &str) -> [u8; N] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    bytes.try_into().expect("expected fixed length")
}

#[test]
fn n1_real_v021_base_17dfd2c_golden_fixtures_replay_and_cold_start() {
    // Fixture 1: Real v0.2.1 (base commit 17dfd2c) canonical CBOR sequence:
    //   Genesis -> AddDevice(host) -> IssueCertGrant(Root) -> RevokeDevice(host)
    //   -> EmitCheckpoint (with CheckpointBlob) -> RevokeGrant
    let fx1 = parse_golden_fixture_json(include_str!(
        "testdata/v021_base_17dfd2c_revoke_grant_checkpoint.json"
    ));
    assert_eq!(fx1.entries.len(), 6);
    let fx1_group_id = GroupId(decode_hex_fixed::<32>(&fx1.group_id_hex));
    let fx1_genesis_hash = EntryHash(decode_hex_fixed::<32>(&fx1.genesis_hash_hex));
    let fx1_genesis_pk_owner = Ed25519PublicKey(decode_hex_fixed::<32>(&fx1.genesis_pk_owner_hex));
    let fx1_host_pk = Ed25519PublicKey(decode_hex_fixed::<32>(&fx1.host_pubkey_hex));
    let fx1_grant_id = GrantId(decode_hex_fixed::<16>(&fx1.grant_id_hex));

    let fx1_decoded: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = fx1
        .entries
        .iter()
        .map(|item| {
            let entry_bytes = hex::decode(&item.entry_cbor_hex).unwrap();
            let entry = SignedLogEntry::from_canonical_cbor(&entry_bytes).unwrap();
            assert_eq!(entry.body.seq, item.seq);
            let blob = if item.checkpoint_blob_cbor_hex.is_empty() {
                None
            } else {
                let blob_bytes = hex::decode(&item.checkpoint_blob_cbor_hex).unwrap();
                Some(CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap())
            };
            (entry, blob)
        })
        .collect();

    let fx1_genesis = fx1_decoded[0].0.clone();
    let mut state1 = AuthorityState::from_genesis(fx1_genesis.clone()).unwrap();
    assert_eq!(state1.group_id(), fx1_group_id);
    assert_eq!(state1.genesis_hash(), fx1_genesis_hash);
    assert_eq!(state1.genesis_pk_owner(), fx1_genesis_pk_owner);
    state1.check_invariants().unwrap();

    for (idx, ((entry, blob), meta)) in fx1_decoded.iter().zip(&fx1.entries).enumerate().skip(1) {
        state1.apply_entry(entry.clone(), blob.clone()).unwrap();
        state1.check_invariants().unwrap();
        match (idx + 1, meta.op.as_str()) {
            (3, "IssueCertGrant") => {
                assert!(state1.is_grant_valid(&state1.active_grants()[&fx1_grant_id]));
                state1.acme_grant_proof_bundle(&fx1_grant_id).unwrap();
            }
            (4, "RevokeDevice") | (5, "EmitCheckpoint") => {
                assert!(state1.active_grants().contains_key(&fx1_grant_id));
                assert!(!state1.is_grant_valid(&state1.active_grants()[&fx1_grant_id]));
                assert!(
                    state1
                        .effective_active_grants()
                        .all(|(&gid, _)| gid != fx1_grant_id)
                );
                assert!(state1.acme_grant_proof_bundle(&fx1_grant_id).is_err());
                assert!(
                    state1
                        .verify_acme_grant_at(
                            &AcmeGrantCheck {
                                group_id: fx1_group_id,
                                bound_pen_slug: &fx1.pen_slug,
                                share_label: &format!("app--{}", fx1.pen_slug),
                                grant_id: fx1_grant_id,
                                host_pubkey: fx1_host_pk,
                                scope_salt: None,
                            },
                            fx1.grant_expires_at_unix - 1,
                        )
                        .is_err()
                );
            }
            (6, "RevokeGrant") => {
                assert!(!state1.active_grants().contains_key(&fx1_grant_id));
                assert!(state1.revoked_grants().contains(&fx1_grant_id));
                assert!(state1.acme_grant_proof_bundle(&fx1_grant_id).is_err());
            }
            _ => {}
        }
    }

    // Cold-start from CheckpointBlob at seq 5 (RevokeDevice already applied, grant still in raw active_grants)
    // and replay seq 6 (RevokeGrant) on top!
    let (cp1_entry, cp1_blob) = &fx1_decoded[4];
    let mut cold1 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&fx1_genesis),
        Some(cp1_entry),
        cp1_blob.as_ref(),
        &fx1_genesis_hash,
        &fx1_genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    cold1.check_invariants().unwrap();
    assert!(!cold1.is_grant_valid(&cold1.active_grants()[&fx1_grant_id]));
    assert!(cold1.acme_grant_proof_bundle(&fx1_grant_id).is_err());
    cold1.apply_entry(fx1_decoded[5].0.clone(), None).unwrap();
    cold1.check_invariants().unwrap();
    assert!(cold1.revoked_grants().contains(&fx1_grant_id));

    // Fixture 2: Real v0.2.1 (base commit 17dfd2c) canonical CBOR sequence:
    //   Genesis -> AddDevice(host) -> GrantSubPenAdmin(owner/admin)
    //   -> IssueCertGrant(SubPen, host NOT in subpen_members) -> EmitCheckpoint #1
    //   -> SubPenAddMember(host) -> SubPenRemoveMember(host) -> EmitCheckpoint #2 -> RevokeGrant
    let fx2 = parse_golden_fixture_json(include_str!(
        "testdata/v021_base_17dfd2c_subpen_nonmember_grant.json"
    ));
    assert_eq!(fx2.entries.len(), 9);
    let fx2_group_id = GroupId(decode_hex_fixed::<32>(&fx2.group_id_hex));
    let fx2_genesis_hash = EntryHash(decode_hex_fixed::<32>(&fx2.genesis_hash_hex));
    let fx2_genesis_pk_owner = Ed25519PublicKey(decode_hex_fixed::<32>(&fx2.genesis_pk_owner_hex));
    let fx2_host_pk = Ed25519PublicKey(decode_hex_fixed::<32>(&fx2.host_pubkey_hex));
    let fx2_grant_id = GrantId(decode_hex_fixed::<16>(&fx2.grant_id_hex));
    let fx2_subpen_id = SubPenId(decode_hex_fixed::<16>(&fx2.subpen_id_hex));
    let fx2_salt = ScopeSalt(decode_hex_fixed::<32>(&fx2.scope_salt_hex));
    let fx2_share_label = format!("app--{}--{}", fx2.subpen_slug, fx2.pen_slug);

    let fx2_decoded: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = fx2
        .entries
        .iter()
        .map(|item| {
            let entry_bytes = hex::decode(&item.entry_cbor_hex).unwrap();
            let entry = SignedLogEntry::from_canonical_cbor(&entry_bytes).unwrap();
            assert_eq!(entry.body.seq, item.seq);
            let blob = if item.checkpoint_blob_cbor_hex.is_empty() {
                None
            } else {
                let blob_bytes = hex::decode(&item.checkpoint_blob_cbor_hex).unwrap();
                Some(CheckpointBlob::from_canonical_cbor(&blob_bytes).unwrap())
            };
            (entry, blob)
        })
        .collect();

    let fx2_genesis = fx2_decoded[0].0.clone();
    let mut state2 = AuthorityState::from_genesis(fx2_genesis.clone()).unwrap();
    assert_eq!(state2.group_id(), fx2_group_id);
    assert_eq!(state2.genesis_hash(), fx2_genesis_hash);
    assert_eq!(state2.genesis_pk_owner(), fx2_genesis_pk_owner);
    state2.check_invariants().unwrap();

    let assert_fx2_grant_inert = |st: &AuthorityState, phase: &str| {
        assert!(
            st.active_grants().contains_key(&fx2_grant_id),
            "{phase}: raw active_grants must preserve legacy grant for checkpoint/RevokeGrant compat"
        );
        assert!(
            !st.is_grant_valid(&st.active_grants()[&fx2_grant_id]),
            "{phase}: non-member Sub-Pen grant MUST be inert"
        );
        assert!(
            st.effective_active_grants()
                .all(|(&gid, _)| gid != fx2_grant_id),
            "{phase}: non-member Sub-Pen grant MUST NOT appear in effective_active_grants"
        );
        assert!(
            st.acme_grant_proof_bundle(&fx2_grant_id).is_err(),
            "{phase}: acme_grant_proof_bundle MUST reject non-member Sub-Pen grant"
        );
        assert!(
            st.verify_acme_grant_at(
                &AcmeGrantCheck {
                    group_id: fx2_group_id,
                    bound_pen_slug: &fx2.pen_slug,
                    share_label: &fx2_share_label,
                    grant_id: fx2_grant_id,
                    host_pubkey: fx2_host_pk,
                    scope_salt: Some(fx2_salt),
                },
                fx2.grant_expires_at_unix - 1,
            )
            .is_err(),
            "{phase}: verify_acme_grant_at MUST reject non-member Sub-Pen grant"
        );
    };

    for (idx, ((entry, blob), meta)) in fx2_decoded.iter().zip(&fx2.entries).enumerate().skip(1) {
        state2.apply_entry(entry.clone(), blob.clone()).unwrap();
        state2.check_invariants().unwrap();
        match (idx + 1, meta.op.as_str()) {
            (4, "IssueCertGrant") => {
                assert!(!state2.subpen_members()[&fx2_subpen_id].contains(&fx2_host_pk));
                assert_fx2_grant_inert(&state2, "replay seq 4 (before SubPenAddMember)");
            }
            (5, "EmitCheckpoint") => {
                assert_fx2_grant_inert(&state2, "replay seq 5 (checkpoint #1 before add)");
            }
            (6, "SubPenAddMember") => {
                assert!(state2.subpen_members()[&fx2_subpen_id].contains(&fx2_host_pk));
                assert!(state2.is_grant_valid(&state2.active_grants()[&fx2_grant_id]));
                state2.acme_grant_proof_bundle(&fx2_grant_id).unwrap();
                state2
                    .verify_acme_grant_at(
                        &AcmeGrantCheck {
                            group_id: fx2_group_id,
                            bound_pen_slug: &fx2.pen_slug,
                            share_label: &fx2_share_label,
                            grant_id: fx2_grant_id,
                            host_pubkey: fx2_host_pk,
                            scope_salt: Some(fx2_salt),
                        },
                        fx2.grant_expires_at_unix - 1,
                    )
                    .unwrap();
            }
            (7, "SubPenRemoveMember") => {
                assert!(!state2.subpen_members()[&fx2_subpen_id].contains(&fx2_host_pk));
                assert_fx2_grant_inert(&state2, "replay seq 7 (after SubPenRemoveMember)");
            }
            (8, "EmitCheckpoint") => {
                assert_fx2_grant_inert(&state2, "replay seq 8 (checkpoint #2 after remove)");
            }
            (9, "RevokeGrant") => {
                assert!(!state2.active_grants().contains_key(&fx2_grant_id));
                assert!(state2.revoked_grants().contains(&fx2_grant_id));
                assert!(state2.acme_grant_proof_bundle(&fx2_grant_id).is_err());
            }
            _ => {}
        }
    }

    // Cold-start from CheckpointBlob #1 (seq 5: BEFORE SubPenAddMember) and replay seq 6..=9.
    let (cp2a_entry, cp2a_blob) = &fx2_decoded[4];
    let mut cold2a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&fx2_genesis),
        Some(cp2a_entry),
        cp2a_blob.as_ref(),
        &fx2_genesis_hash,
        &fx2_genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    cold2a.check_invariants().unwrap();
    assert_fx2_grant_inert(&cold2a, "cold-start checkpoint #1 (before SubPenAddMember)");
    for (entry, blob) in &fx2_decoded[5..] {
        cold2a.apply_entry(entry.clone(), blob.clone()).unwrap();
        cold2a.check_invariants().unwrap();
    }
    assert!(cold2a.revoked_grants().contains(&fx2_grant_id));

    // Cold-start from CheckpointBlob #2 (seq 8: AFTER SubPenRemoveMember) and replay seq 9.
    let (cp2b_entry, cp2b_blob) = &fx2_decoded[7];
    let mut cold2b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&fx2_genesis),
        Some(cp2b_entry),
        cp2b_blob.as_ref(),
        &fx2_genesis_hash,
        &fx2_genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    cold2b.check_invariants().unwrap();
    assert_fx2_grant_inert(
        &cold2b,
        "cold-start checkpoint #2 (after SubPenRemoveMember)",
    );
    cold2b.apply_entry(fx2_decoded[8].0.clone(), None).unwrap();
    cold2b.check_invariants().unwrap();
    assert!(cold2b.revoked_grants().contains(&fx2_grant_id));
}
