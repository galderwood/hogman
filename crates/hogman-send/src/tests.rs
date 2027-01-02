//! Comprehensive security, wire, path, signaling, lockfile, confinement, and duplex transfer
//! test suite for the isolated `hogman-send` leaf crate.

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use rand::Rng;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use hogman_desktop_platform::ephemeral_stream::{EphemeralStreamIo, EphemeralStreamToken};
use hogman_client_core::state::{
    ClientStore, EnvelopeLane, PenClientRecord, PendingEnvelope, PoboxEnvelopeStore,
    PoboxReplayCache,
};
use hogman_dag::cbor::{
    CborMapBuilder, cbor_bytes, cbor_text, cbor_u16, cbor_u64, encode_canonical_value_int_keys,
};
use hogman_dag::{
    AddDeviceOp, AuthorityState, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey,
    EntryHash, GeneratedRecoveryBundle, GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp,
    MemberProfile, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg,
    compute_key_commit, encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation,
    wrap_gmk,
};

use super::*;

struct TempDirGuard {
    path: PathBuf,
    #[cfg(windows)]
    junctions: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("hm-send-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create test temp root");
        Self {
            path,
            #[cfg(windows)]
            junctions: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn track_junction(&mut self, path: PathBuf) {
        self.junctions.push(path);
    }
}

impl std::ops::Deref for TempDirGuard {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl AsRef<Path> for TempDirGuard {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        for junction in &self.junctions {
            let _ = std::fs::remove_dir(junction);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn unique_temp_root(label: &str) -> TempDirGuard {
    TempDirGuard::new(label)
}

#[cfg(target_os = "macos")]
fn read_macos_quarantine(path: &Path) -> Option<String> {
    let out = std::process::Command::new("xattr")
        .arg("-p")
        .arg("com.apple.quarantine")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn sample_manifest_and_offer() -> (TransferOffer, TransferManifest, Vec<u8>) {
    let transfer_id = [0x42u8; 16];
    let manifest = TransferManifest {
        version: SEND_WIRE_VERSION,
        transfer_id,
        entries: vec![
            ManifestEntry {
                rel_path: "photos/beach.jpg".to_owned(),
                size_bytes: 1024,
                file_blake3: *blake3::hash(b"beach").as_bytes(),
            },
            ManifestEntry {
                rel_path: "photos/nested/readme.txt".to_owned(),
                size_bytes: 512,
                file_blake3: *blake3::hash(b"readme").as_bytes(),
            },
        ],
        empty_dirs: vec!["photos/empty".to_owned()],
    };
    let manifest_raw = manifest.to_canonical_cbor().expect("encode manifest");
    let manifest_blake3 = *blake3::hash(&manifest_raw).as_bytes();
    let offer = TransferOffer {
        version: SEND_WIRE_VERSION,
        transfer_id,
        kind: TransferKind::Folder,
        root_name: "photos".to_owned(),
        file_count: 2,
        empty_dir_count: 1,
        total_bytes: 1536,
        chunk_size: SEND_CHUNK_BYTES as u32,
        manifest_bytes: manifest_raw.len() as u32,
        manifest_blake3,
    };
    (offer, manifest, manifest_raw)
}

struct TestPenFixture {
    gid: GroupId,
    owner_sk: Ed25519SecretKey,
    alice_sk: Ed25519SecretKey,
    bob_sk: Ed25519SecretKey,
    state: AuthorityState,
    dir: DirectorySnapshot,
    gmk: Gmk,
}

impl TestPenFixture {
    fn new(now: i64) -> Self {
        let owner_sk = Ed25519SecretKey::generate().unwrap();
        let (gid, rb) = GeneratedRecoveryBundle::generate_for_genesis(
            &owner_sk.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let gmk = Gmk::generate().unwrap();

        let alice_sk = Ed25519SecretKey::generate().unwrap();
        let alice_kem = HybridKemKeyPair::generate().unwrap();
        let alice_ek = alice_kem.public_key().unwrap();

        let bob_sk = Ed25519SecretKey::generate().unwrap();
        let bob_kem = HybridKemKeyPair::generate().unwrap();
        let bob_ek = bob_kem.public_key().unwrap();

        let mut dir = DirectorySnapshot::default();
        dir.members.insert(
            alice_sk.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: Some([0x11u8; 16]),
            },
        );
        dir.members.insert(
            bob_sk.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "desktop".to_owned(),
                member_id: Some([0x22u8; 16]),
            },
        );

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_sk.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rb.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rb.ek_recovery.clone(),
                enc_dk_recovery: rb.enc_dk_recovery.clone(),
                initial_device_pubkey: alice_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: alice_ek.clone(),
                initial_device_pop: sign_device_pop(&alice_sk, &gid, &alice_ek).unwrap(),
                initial_device_is_host: false,
                initial_device_wrap: wrap_gmk(
                    &gmk,
                    &alice_ek,
                    &gid,
                    1,
                    1,
                    &alice_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(&gmk, &rb.ek_recovery, &gid, 1, 1, &rb.pk_recovery)
                    .unwrap(),
                key_commit: compute_key_commit(&gid, 1, 1, &gmk),
                directory: encrypt_directory(
                    &gmk,
                    &gid,
                    1,
                    1,
                    1,
                    &owner_sk.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rb.sk_recovery,
                    gid,
                    now - 10,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&owner_sk)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let add_bob = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: 2,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: bob_sk.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: bob_ek.clone(),
                device_pop: sign_device_pop(&bob_sk, &gid, &bob_ek).unwrap(),
                is_host: false,
                device_wrap: wrap_gmk(&gmk, &bob_ek, &gid, 1, 1, &bob_sk.public_key()).unwrap(),
            })),
        }
        .sign(&owner_sk)
        .unwrap();
        state.apply_entry(add_bob, None).unwrap();

        Self {
            gid,
            owner_sk,
            alice_sk,
            bob_sk,
            state,
            dir,
            gmk,
        }
    }

    fn revoke_device(&mut self, target: Ed25519PublicKey) {
        let new_gmk = Gmk::generate().unwrap();
        let next_gmk_epoch = self.state.gmk_epoch() + 1;
        let rec_ek = self.state.ek_recovery().clone();
        let rec_pk = self.state.pk_recovery();
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: self.gid,
            seq: self.state.head_seq() + 1,
            prev_hash: self.state.head_hash(),
            owner_epoch: self.state.owner_epoch(),
            recovery_epoch: self.state.recovery_epoch(),
            author: self.owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: target,
                gmk_epoch: next_gmk_epoch,
                recovery_wrap: wrap_gmk(
                    &new_gmk,
                    &rec_ek,
                    &self.gid,
                    self.state.owner_epoch(),
                    next_gmk_epoch,
                    &rec_pk,
                )
                .unwrap(),
                key_commit: compute_key_commit(
                    &self.gid,
                    self.state.owner_epoch(),
                    next_gmk_epoch,
                    &new_gmk,
                ),
                directory: encrypt_directory(
                    &new_gmk,
                    &self.gid,
                    self.state.owner_epoch(),
                    next_gmk_epoch,
                    self.state.head_seq() + 1,
                    &self.owner_sk.public_key(),
                    &self.dir,
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&self.owner_sk)
        .unwrap();
        self.state.apply_entry(revoke, None).unwrap();
        self.gmk = new_gmk;
    }

    fn seed_client_store(&self, state_dir: &Path, local_pk: Ed25519PublicKey) -> ClientStore {
        let mut store = ClientStore::open(state_dir.to_path_buf()).unwrap();
        let mut rec = PenClientRecord::new_joined_pin(
            self.gid,
            self.state.genesis_hash(),
            self.owner_sk.public_key(),
            local_pk,
        );
        rec.pen_slug = "family".to_owned();
        rec.directory = Some(self.dir.clone());
        rec.record_verified_authority_head(&self.state);
        store.upsert_pen(rec).unwrap();
        store.save_pen_authority_log(&self.state).unwrap();
        store
    }
}

// ============================================================================
// 1. Self-Boundary Isolation Audit (LockGraph + Cargo.toml + src/, #6634)
// ============================================================================

#[test]
fn hogman_send_crate_boundary_enforces_strict_leaf_isolation() {
    use hogman_dag::test_support::lock_boundary::LockGraph;

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(graph) = LockGraph::from_manifest_dir(manifest_dir) else {
        // Guard for relocated Windows `.exe` test binaries without a source checkout (#6634).
        eprintln!("skipping Cargo.lock/source boundary check: relocated test binary without checkout");
        return;
    };

    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

    // RT-12a check: hogman-send MUST NOT define a `dev-client` feature.
    assert!(
        !cargo_toml.contains("dev-client ="),
        "RT-12a violation: hogman-send/Cargo.toml must not define a `dev-client` feature"
    );

    // Direct workspace dependencies strictly allowlisted to the 5 leaf/platform dependencies.
    graph.assert_direct_workspace_allowlist(
        "hogman-send",
        &[
            "hogman-dag",
            "hogman-client-core",
            "hogman-desktop-platform",
            "hogman-darwin-proc",
            "hogman-win-proc",
        ],
    );

    // Direct dependencies (Cargo.lock & Cargo.toml) MUST exclude hogman-net, iroh, and all
    // upper-layer/server/UI/keychain/owner-key crates.
    let forbidden_direct = [
        "hogman-net",
        "iroh",
        "hogman-daemon",
        "hogman-hostd",
        "hogman-owner-keys",
        "hogman-client-ops",
        "hogman-host-ops",
        "hogman-api-server",
        "hogman-tui",
        "hogman-cli",
        "hogman-acme",
        "hogman-test-support",
        "argon2",
        "clap",
        "ratatui",
        "crossterm",
        "axum",
    ];
    graph.assert_forbidden_direct("hogman-send", &forbidden_direct);
    LockGraph::assert_forbidden_in_cargo_toml(manifest_dir, &forbidden_direct);

    // Full transitive closure in Cargo.lock via BFS.
    // (Note: `hogman-client-core` currently depends on `hogman-net`, so `hogman-net`/`iroh` are
    // strictly forbidden in direct deps, Cargo.toml, and src/ above, matching `rt15_client_core_crate_boundary`.)
    let visited = graph.transitive_closure("hogman-send");
    assert!(
        visited.len() > 10,
        "sanity check: expected non-trivial transitive closure for hogman-send, got {}",
        visited.len()
    );

    let forbidden_transitive = [
        "hogman-daemon",
        "hogman-hostd",
        "hogman-owner-keys",
        "hogman-client-ops",
        "hogman-host-ops",
        "hogman-api-server",
        "hogman-tui",
        "hogman-cli",
        "hogman-acme",
        "hogman-test-support",
        "argon2",
        "clap",
        "ratatui",
        "crossterm",
        "axum",
    ];
    graph.assert_forbidden_transitive("hogman-send", &forbidden_transitive);

    // Production source audit inside crates/hogman-send/src (excluding tests.rs):
    // strictly zero direct hogman_net, iroh, owner-key, daemon, hostd, or UI tokens.
    let forbidden_src_tokens = [
        "hogman_net",
        "iroh::",
        "use iroh",
        "hogman_daemon",
        "hogman_hostd",
        "hogman_owner_keys",
        "hogman_client_ops",
        "hogman_host_ops",
        "hogman_api_server",
        "hogman_tui",
        "hogman_cli::",
        "use hogman_cli;",
        "OwnerKeyVault",
        "sk_owner",
        "HGO1",
        "HotKeychain",
        "RegistryClient",
        "argon2",
        "clap::",
        "ratatui",
    ];
    let src_dir = manifest_dir.join("src");
    for entry in std::fs::read_dir(&src_dir).expect("read hogman-send/src") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let code_only: String = raw
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//")
            })
            .collect::<Vec<_>>()
            .join("\n");
        for tok in forbidden_src_tokens {
            assert!(
                !code_only.contains(tok),
                "crate-boundary source audit failed: {} contains forbidden token {tok:?}",
                path.display()
            );
        }
    }
}

// ============================================================================
// 2. Wire & Single-Bi-Stream Framing Tests (ported from hogman-net/src/send)
// ============================================================================

#[tokio::test]
async fn send_cbor_messages_round_trip_and_reject_invalid_frames_fail_closed() {
    let (offer, manifest, manifest_raw) = sample_manifest_and_offer();

    // TransferOffer validation
    offer.validate().unwrap();
    let mut bad_ver = offer.clone();
    bad_ver.version = 2;
    assert!(bad_ver.validate().is_err());

    // TransferManifest verified round-trip
    let mut manifest_wire = Vec::new();
    manifest.write_to(&mut manifest_wire).await.unwrap();
    let decoded_manifest =
        TransferManifest::read_verified_from(&mut manifest_wire.as_slice(), &offer)
            .await
            .unwrap();
    assert_eq!(decoded_manifest, manifest);

    // Reject TransferManifest > 2 MiB BEFORE reading payload (D-56)
    let huge_manifest = ((MAX_MANIFEST_BYTES + 1) as u32).to_be_bytes().to_vec();
    let err = read_cbor_frame(&mut huge_manifest.as_slice(), MAX_MANIFEST_BYTES)
        .await
        .unwrap_err();
    assert!(matches!(err, SendError::Framing(_)));

    // Reject manifest_blake3 mismatch
    let mut bad_hash_offer = offer.clone();
    bad_hash_offer.manifest_blake3[0] ^= 0xFF;
    assert!(
        TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_hash_offer).is_err()
    );

    // Reject file_count mismatch
    let mut bad_count_offer = offer.clone();
    bad_count_offer.file_count = 3;
    assert!(
        TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_count_offer).is_err()
    );

    // Reject total_bytes mismatch
    let mut bad_bytes_offer = offer.clone();
    bad_bytes_offer.total_bytes = 9999;
    assert!(
        TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_bytes_offer).is_err()
    );

    // Reject total_bytes overflow inside TransferManifest
    let overflow_manifest = TransferManifest {
        version: SEND_WIRE_VERSION,
        transfer_id: [1u8; 16],
        entries: vec![
            ManifestEntry {
                rel_path: "dir/a.bin".to_owned(),
                size_bytes: u64::MAX,
                file_blake3: [2u8; 32],
            },
            ManifestEntry {
                rel_path: "dir/b.bin".to_owned(),
                size_bytes: 1,
                file_blake3: [3u8; 32],
            },
        ],
        empty_dirs: Vec::new(),
    };
    assert!(overflow_manifest.to_canonical_cbor().is_err());

    // Reject unknown CBOR key on TransferAbort
    let mut extra_map = CborMapBuilder::new();
    extra_map.insert(1, cbor_u16(1));
    extra_map.insert(2, cbor_bytes(offer.transfer_id));
    extra_map.insert(3, cbor_u64(1));
    extra_map.insert(99, cbor_u64(7));
    let extra_cbor = encode_canonical_value_int_keys(&extra_map.build()).unwrap();
    assert!(TransferAbort::from_canonical_cbor(&extra_cbor).is_err());

    // ResumePlan round-trip + read_resume_or_abort disjointness with 0x03 TransferAbort
    let plan = ResumePlan {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        cursors: vec![ResumeCursor {
            file_index: 0,
            verified_chunks: 1,
            prefix_blake3: *blake3::hash(b"prefix").as_bytes(),
        }],
    };
    let mut plan_wire = Vec::new();
    plan.write_to(&mut plan_wire).await.unwrap();
    assert_eq!(plan_wire[0], 0x00, "ResumePlan length prefix must start with 0x00");
    assert_eq!(
        read_resume_or_abort(&mut plan_wire.as_slice())
            .await
            .unwrap(),
        ReceiverResumeOrAbort::Resume(plan.clone())
    );
    plan.validate_against_manifest(&manifest).unwrap();

    // Reject out-of-order / duplicate ResumeCursor file_index
    let dup_plan = ResumePlan {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        cursors: vec![
            ResumeCursor {
                file_index: 1,
                verified_chunks: 1,
                prefix_blake3: [0u8; 32],
            },
            ResumeCursor {
                file_index: 1,
                verified_chunks: 1,
                prefix_blake3: [0u8; 32],
            },
        ],
    };
    assert!(dup_plan.to_canonical_cbor().is_err());

    // TransferDone round-trip + read_done_or_abort disjointness with 0x03 TransferAbort
    let done_ok = TransferDone {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        status: DoneStatus::Verified,
        verified_files: 2,
        verified_bytes: 1536,
        abort_reason: None,
    };
    let mut done_wire = Vec::new();
    done_ok.write_to(&mut done_wire).await.unwrap();
    assert_eq!(done_wire[0], 0x00, "TransferDone length prefix must start with 0x00");
    assert_eq!(
        read_done_or_abort(&mut done_wire.as_slice())
            .await
            .unwrap(),
        ReceiverDoneOrAbort::Done(done_ok.clone())
    );

    let abort = TransferAbort {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        reason: AbortReason::Revoked,
    };
    let mut abort_tagged = Vec::new();
    write_tagged_abort(&mut abort_tagged, abort).await.unwrap();
    assert_eq!(abort_tagged[0], FRAME_TAG_ABORT);
    assert_eq!(
        read_resume_or_abort(&mut abort_tagged.as_slice())
            .await
            .unwrap(),
        ReceiverResumeOrAbort::Abort(abort)
    );
    assert_eq!(
        read_done_or_abort(&mut abort_tagged.as_slice())
            .await
            .unwrap(),
        ReceiverDoneOrAbort::Abort(abort)
    );

    // Verified with abort_reason OR Aborted without abort_reason rejected
    assert!(
        TransferDone {
            abort_reason: Some(AbortReason::Cancelled),
            ..done_ok
        }
        .to_canonical_cbor()
        .is_err()
    );
    assert!(
        TransferDone {
            version: SEND_WIRE_VERSION,
            transfer_id: offer.transfer_id,
            status: DoneStatus::Aborted,
            verified_files: 0,
            verified_bytes: 0,
            abort_reason: None,
        }
        .to_canonical_cbor()
        .is_err()
    );

    // Non-canonical CBOR (string map key) rejected
    let non_canon = Value::Map(vec![(cbor_text("version"), cbor_u16(1))]);
    let mut non_canon_bytes = Vec::new();
    ciborium::ser::into_writer(&non_canon, &mut non_canon_bytes).unwrap();
    assert!(TransferAbort::from_canonical_cbor(&non_canon_bytes).is_err());

    // Deterministic resume key stability
    let k1 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
    let k2 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
    let k3 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[4u8; 32]);
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[tokio::test]
async fn chunk_header_48_byte_layout_and_validation() {
    let digest = *blake3::hash(b"chunk payload").as_bytes();
    let hdr = ChunkHeader {
        file_index: 0x0102_0304,
        chunk_index: 0x0506_0708,
        chunk_len: SEND_CHUNK_BYTES as u32,
        flags: 0,
        chunk_blake3: digest,
    };
    let encoded = hdr.encode().unwrap();
    assert_eq!(encoded.len(), CHUNK_HEADER_LEN);
    assert_eq!(&encoded[0..4], &0x0102_0304u32.to_be_bytes());
    assert_eq!(&encoded[4..8], &0x0506_0708u32.to_be_bytes());
    assert_eq!(&encoded[8..12], &(SEND_CHUNK_BYTES as u32).to_be_bytes());
    assert_eq!(&encoded[12..16], &0u32.to_be_bytes());
    assert_eq!(&encoded[16..48], &digest);

    assert_eq!(ChunkHeader::decode(&encoded).unwrap(), hdr);
    assert_eq!(ChunkHeader::decode_slice(&encoded).unwrap(), hdr);
    assert!(ChunkHeader::decode_slice(&encoded[..47]).is_err());

    let mut wire = Vec::new();
    hdr.write_to(&mut wire).await.unwrap();
    assert_eq!(
        ChunkHeader::read_from(&mut wire.as_slice()).await.unwrap(),
        hdr
    );

    // Reject chunk_len > 256 KiB
    let mut bad_len = hdr;
    bad_len.chunk_len = (SEND_CHUNK_BYTES as u32) + 1;
    assert!(bad_len.encode().is_err());
    let mut raw_bad_len = encoded;
    raw_bad_len[8..12].copy_from_slice(&((SEND_CHUNK_BYTES as u32) + 1).to_be_bytes());
    assert!(ChunkHeader::decode(&raw_bad_len).is_err());

    // Reject non-zero flags
    let mut bad_flags = hdr;
    bad_flags.flags = 1;
    assert!(bad_flags.encode().is_err());
    let mut raw_bad_flags = encoded;
    raw_bad_flags[12..16].copy_from_slice(&1u32.to_be_bytes());
    assert!(ChunkHeader::decode(&raw_bad_flags).is_err());
}

// ============================================================================
// 3. Path & Unicode-17 Casefold / APFS Tests (ported verbatim from hogman-net)
// ============================================================================

#[test]
fn path_validator_rejects_hostile_segments_and_full_unicode_casefold_collisions() {
    assert!(validate_send_root_name("report.pdf").is_ok());
    assert!(validate_send_rel_path("photos/2026/caf\u{00e9}.jpg").is_ok());
    assert!(validate_send_rel_path("dir/COM0.txt").is_ok());

    let long_seg = "a".repeat(256);
    let deep_path = (0..33).map(|_| "d").collect::<Vec<_>>().join("/");
    for bad in [
        "",
        ".",
        "..",
        ".env",
        ".DS_Store",
        "._appledouble",
        "dir/.git/config",
        "dir/../escape",
        "/abs/path",
        "trailing/",
        "double//slash",
        "win\\sep",
        "drive:file",
        "null\0byte",
        "ctrl\x07bell",
        "del\x7fname",
        "bidi\u{202E}txt.exe",
        "trailing.",
        "trailing ",
        "CON",
        "con",
        "NUL.txt",
        "com1",
        "COM9.tar.gz",
        "lpt1.log",
        "CON .txt",
        "AUX",
        "PRN.pdf",
        "cafe\u{0301}.txt",
        long_seg.as_str(),
        deep_path.as_str(),
    ] {
        assert!(
            validate_send_rel_path(bad).is_err(),
            "expected invalid rel_path {bad:?} to be rejected"
        );
    }

    assert_eq!(
        canonical_casefold_segment("A.txt"),
        canonical_casefold_segment("a.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{00C4}.txt"),
        canonical_casefold_segment("\u{00E4}.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{00DF}.txt"),
        canonical_casefold_segment("SS.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{03C2}.txt"),
        canonical_casefold_segment("\u{03A3}.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{0130}.txt"),
        canonical_casefold_segment("i\u{0307}.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{FB01}.txt"),
        canonical_casefold_segment("fi.txt")
    );

    let make_entry = |p: &str| ManifestEntry {
        rel_path: p.to_owned(),
        size_bytes: 1,
        file_blake3: [0u8; 32],
    };

    let colliding_pairs: &[(&str, &str, &str)] = &[
        ("exact duplicate", "box/a.txt", "box/a.txt"),
        ("NFC vs NFD", "box/caf\u{00E9}.txt", "box/cafe\u{0301}.txt"),
        ("ASCII case", "box/A.txt", "box/a.txt"),
        ("non-ASCII case", "box/\u{00C4}.txt", "box/\u{00E4}.txt"),
        ("German sharp S vs SS", "box/\u{00DF}.txt", "box/SS.txt"),
        ("Greek final sigma vs Sigma", "box/\u{03C2}.txt", "box/\u{03A3}.txt"),
        ("Turkish dotted I", "box/\u{0130}.txt", "box/i\u{0307}.txt"),
        ("fi ligature", "box/\u{FB01}.txt", "box/fi.txt"),
        ("file vs dir prefix", "box/foo", "box/foo/bar.txt"),
        ("file vs dir case-folded prefix", "box/\u{00DF}", "box/SS/bar.txt"),
        ("dir casing mismatch", "box/Dir/a.txt", "box/dir/b.txt"),
    ];
    for &(label, p1, p2) in colliding_pairs {
        let entries = vec![make_entry(p1), make_entry(p2)];
        assert!(
            validate_manifest_entries(TransferKind::Folder, "box", &entries, &[]).is_err(),
            "manifest collision '{label}' ({p1:?} vs {p2:?}) MUST be rejected"
        );
    }

    assert!(
        validate_manifest_entries(
            TransferKind::Folder,
            "box",
            &[make_entry("other/a.txt")],
            &[]
        )
        .is_err()
    );
}

#[test]
fn path_validator_rejects_win32_forbidden_chars_and_console_devices() {
    for bad in [
        "<",
        ">",
        "\"",
        "|",
        "?",
        "*",
        "a<b.txt",
        "a>b.txt",
        "say\"hi\".txt",
        "a|b.txt",
        "report?v=1.txt",
        "glob*.txt",
        "dir/sub<1>/file.txt",
        "dir/sub>1/file.txt",
        "dir/sub\"1/file.txt",
        "dir/sub|1/file.txt",
        "dir/sub?1/file.txt",
        "dir/sub*1/file.txt",
        "CONIN$",
        "conin$",
        "ConIn$",
        "conin$.txt",
        "CONIN$ .txt",
        "CONIN$.tar.gz",
        "dir/conin$.log",
        "CONOUT$",
        "conout$",
        "ConOut$",
        "conout$.txt",
        "CONOUT$ .txt",
        "CONOUT$.tar.gz",
        "dir/CONOUT$.bin",
    ] {
        assert!(
            validate_send_rel_path(bad).is_err(),
            "expected Win32-forbidden wire path {bad:?} to be rejected"
        );
    }

    for ok in [
        "CONIN.txt",
        "CONOUT.txt",
        "dollars$100.txt",
        "COM0.txt",
        "dir/CONIN_backup.log",
    ] {
        assert!(
            validate_send_rel_path(ok).is_ok(),
            "expected safe wire path {ok:?} to be accepted"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_apfs_tempdir_verifies_nfc_nfd_and_full_unicode_casefold_collisions() {
    let tmp = unique_temp_root("apfs");
    let pairs: &[(&str, &str, &str)] = &[
        ("café NFC vs NFD", "caf\u{00E9}", "cafe\u{0301}"),
        ("Ä vs ä", "\u{00C4}.txt", "\u{00E4}.txt"),
        ("ß vs SS", "\u{00DF}.txt", "SS.txt"),
        ("ς vs Σ", "\u{03C2}.txt", "\u{03A3}.txt"),
    ];

    for &(label, a, b) in pairs {
        let p_a = tmp.join(a);
        let p_b = tmp.join(b);
        std::fs::write(&p_a, b"first").expect("write first apfs file");
        let apfs_collided = p_b.exists();
        let _ = std::fs::remove_file(&p_a);

        let entries = vec![
            ManifestEntry {
                rel_path: format!("root/{a}"),
                size_bytes: 5,
                file_blake3: [0u8; 32],
            },
            ManifestEntry {
                rel_path: format!("root/{b}"),
                size_bytes: 5,
                file_blake3: [1u8; 32],
            },
        ];
        assert!(
            validate_manifest_entries(TransferKind::Folder, "root", &entries, &[]).is_err(),
            "validate_manifest_entries must reject APFS collision pair '{label}' (apfs_collided={apfs_collided})"
        );
        if label.contains("NFC vs NFD") {
            assert!(
                apfs_collided,
                "APFS must treat NFC and NFD café as the same file"
            );
        }
    }
}

// ============================================================================
// 4. Signaling, Replay Tombstone & Cross-Process Advisory Lockfile Tests
// ============================================================================

#[test]
fn signaling_json_round_trip_redacted_debug_and_agent_result_wipe_tombstone() {
    let now = unix_now_secs().max(1_760_000_000);
    let root = unique_temp_root("signaling");
    let state_dir = root.join("bob_state");
    let mut pen = TestPenFixture::new(now);
    let mut store = pen.seed_client_store(&state_dir, pen.bob_sk.public_key());

    let (offer, _, _) = sample_manifest_and_offer();
    let tok = EphemeralStreamToken::generate().unwrap();
    let tok_hex = tok.to_hex().to_string();
    let offer_msg = SendSignalMessage::from_offer(&offer, &tok, now + 300).unwrap();

    // Redacted Debug MUST NEVER expose stream_token hex!
    let dbg_str = format!("{offer_msg:?}");
    assert!(
        !dbg_str.contains(&tok_hex),
        "SendSignalMessage Debug must redact stream_token: {dbg_str}"
    );
    assert!(dbg_str.contains("<redacted>"));

    // Exact §4.2 JSON round-trip and parse_offer verification.
    let offer_json = serde_json::to_vec(&offer_msg).unwrap();
    let parsed: SendSignalMessage = serde_json::from_slice(&offer_json).unwrap();
    let (parsed_offer, parsed_tok, parsed_exp) = parsed.parse_offer().unwrap();
    assert_eq!(parsed_offer, offer);
    assert_eq!(parsed_tok.as_bytes(), tok.as_bytes());
    assert_eq!(parsed_exp, now + 300);

    // Helper storing a signed hogman.send envelope in Bob's local PoboxEnvelopeStore.
    let env_store = PoboxEnvelopeStore::for_store(&store, pen.gid);
    let store_env = |sender_pk: Ed25519PublicKey, msg_id: [u8; 16], payload: &[u8]| {
        env_store
            .record_and_store_batch_atomic(
                &[PendingEnvelope {
                    lane: EnvelopeLane::Direct,
                    app: SEND_SIGNALING_APP.to_owned(),
                    sender_pk: *sender_pk.as_bytes(),
                    msg_id,
                    sent_at_unix: now,
                    shout_seq: None,
                    pinned: false,
                    payload: payload.to_vec(),
                }],
                now,
                None,
            )
            .unwrap();
    };

    // 1. Live unexpired offer + expired offer + cancelled offer + malformed blob!
    let live_msg_id = [0xA1u8; 16];
    store_env(pen.alice_sk.public_key(), live_msg_id, &offer_json);

    let mut expired_offer = offer.clone();
    expired_offer.transfer_id = [0xE1u8; 16];
    let exp_msg = SendSignalMessage::from_offer(&expired_offer, &tok, now - 5).unwrap();
    store_env(
        pen.alice_sk.public_key(),
        [0xA2u8; 16],
        &serde_json::to_vec(&exp_msg).unwrap(),
    );

    let mut cancelled_offer = offer.clone();
    cancelled_offer.transfer_id = [0xC1u8; 16];
    let canc_offer_msg = SendSignalMessage::from_offer(&cancelled_offer, &tok, now + 300).unwrap();
    let cancel_msg = SendSignalMessage::cancel(hex::encode(cancelled_offer.transfer_id));
    store_env(
        pen.alice_sk.public_key(),
        [0xA3u8; 16],
        &serde_json::to_vec(&canc_offer_msg).unwrap(),
    );
    store_env(
        pen.alice_sk.public_key(),
        [0xA4u8; 16],
        &serde_json::to_vec(&cancel_msg).unwrap(),
    );

    // Malformed JSON blob must also be auto-wiped!
    store_env(pen.alice_sk.public_key(), [0xA5u8; 16], b"{not-valid-json");

    // 0. Read-only inspection (`load_pending_offers_readonly`) MUST filter down to the exact same
    //    single live offer while leaving EVERY blob untouched and writing ZERO replay tombstones!
    let replay_path = state_dir
        .join("pobox")
        .join(pen.gid.to_hex())
        .join("replay.json");
    let replay_before = std::fs::read(&replay_path).ok();
    let metas_before = env_store
        .list_filtered(Some(EnvelopeLane::Direct), Some(SEND_SIGNALING_APP), None, None)
        .unwrap();
    let readonly = load_pending_offers_readonly(&state_dir, Some(&pen.gid), now).unwrap();
    assert_eq!(readonly.len(), 1, "readonly view must show only live uncancelled offer");
    assert_eq!(readonly[0].offer.transfer_id, offer.transfer_id);
    assert_eq!(readonly[0].msg_id, live_msg_id);
    let metas_after_ro = env_store
        .list_filtered(Some(EnvelopeLane::Direct), Some(SEND_SIGNALING_APP), None, None)
        .unwrap();
    assert_eq!(
        metas_after_ro.len(),
        metas_before.len(),
        "load_pending_offers_readonly must NEVER delete expired, cancelled, or malformed blobs"
    );
    assert_eq!(
        std::fs::read(&replay_path).ok(),
        replay_before,
        "load_pending_offers_readonly must NEVER modify replay.json or write tombstones"
    );

    let pending = load_and_prune_pending_offers(&state_dir, Some(&pen.gid), now).unwrap();
    assert_eq!(pending.len(), 1, "only live uncancelled offer should survive");
    assert_eq!(pending[0].offer.transfer_id, offer.transfer_id);
    assert_eq!(pending[0].msg_id, live_msg_id);
    assert_eq!(pending[0].sender_handle.as_deref(), Some("alice"));
    assert_eq!(pending[0].sender_device_name.as_deref(), Some("laptop"));

    // Wipe live offer and verify replay.json tombstone prevents resurrection!
    assert!(
        wipe_signal_blob(
            &state_dir,
            &pen.gid,
            &pen.alice_sk.public_key(),
            &live_msg_id
        )
        .unwrap()
    );
    let pending_after_wipe = load_and_prune_pending_offers(&state_dir, Some(&pen.gid), now).unwrap();
    assert!(pending_after_wipe.is_empty());

    let mut replay = PoboxReplayCache::load_from_path(&replay_path).unwrap();
    assert!(
        !replay
            .check_and_record(*pen.alice_sk.public_key().as_bytes(), live_msg_id, now, now)
            .unwrap(),
        "wiped offer msg_id must remain tombstoned in replay.json"
    );

    // 2. Revoking Alice causes any new offer from Alice to be auto-wiped fail-closed!
    let post_revoke_id = [0xB1u8; 16];
    store_env(pen.alice_sk.public_key(), post_revoke_id, &offer_json);
    pen.revoke_device(pen.alice_sk.public_key());
    store.save_pen_authority_log(&pen.state).unwrap();

    let pending_revoked = load_and_prune_pending_offers(&state_dir, Some(&pen.gid), now).unwrap();
    assert!(
        pending_revoked.is_empty(),
        "offer from revoked sender must be refused and wiped immediately"
    );
    assert!(
        !wipe_signal_blob(
            &state_dir,
            &pen.gid,
            &pen.alice_sk.public_key(),
            &post_revoke_id
        )
        .unwrap(),
        "revoked sender offer blob must already have been wiped"
    );
}

#[test]
fn cross_process_advisory_lockfile_enforces_concurrency_cap_headroom_and_stale_sweep() {
    let root = unique_temp_root("lockfile");
    let state_dir = root.join("state");
    let fake_free = 100 * 1024 * 1024; // 100 MiB simulated free space

    // 1. Reserve 20 MiB + 15 MiB = 35 MiB (+ 64 MiB headroom = 99 MiB <= 100 MiB -> OK).
    let r1 = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx1",
        fake_free,
        20 * 1024 * 1024,
    )
    .expect("first 20 MiB reservation must succeed");
    let r2 = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx2",
        fake_free,
        15 * 1024 * 1024,
    )
    .expect("second 15 MiB reservation must succeed");

    // 2. Third reservation of 5 MiB would require 40 + 64 = 104 MiB > 100 MiB -> MUST FAIL!
    let err_disk = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx3",
        fake_free,
        5 * 1024 * 1024,
    )
    .expect_err("aggregate headroom + 64 MiB must reject 3rd receive");
    assert!(
        err_disk.to_string().contains("insufficient free disk space"),
        "expected disk full error, got: {err_disk}"
    );

    // 3. Up to MAX_CONCURRENT_SEND_RECEIVE (4) tiny reservations succeed; 5th MUST fail!
    let r3 = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx3",
        fake_free,
        1024,
    )
    .expect("3rd concurrent receive must succeed");
    let r4 = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx4",
        fake_free,
        1024,
    )
    .expect("4th concurrent receive must succeed");

    let err_cap = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx5",
        fake_free,
        1024,
    )
    .expect_err("5th concurrent receive must fail at MAX_CONCURRENT_SEND_RECEIVE = 4");
    assert!(
        err_cap.to_string().contains("concurrent incoming transfers"),
        "expected concurrency cap error, got: {err_cap}"
    );

    // 4. Simulate a stale crashed lockfile left on disk (unlocked) -> auto-swept cleanly!
    let active_dir = state_dir.join(SEND_ACTIVE_DIR_NAME);
    std::fs::write(active_dir.join("crashed99.lock"), b"1").unwrap();
    std::fs::write(
        active_dir.join("crashed99.bytes"),
        br#"{"reserved_bytes":999999999}"#,
    )
    .unwrap();

    drop(r4);
    let r5 = CrossProcessReceiveReservation::acquire_with_available_bytes(
        &state_dir,
        "tx5",
        fake_free,
        1024,
    )
    .expect("stale crashed lockfile must be swept so 4th live slot succeeds");
    assert!(!active_dir.join("crashed99.lock").exists());
    assert!(!active_dir.join("crashed99.bytes").exists());

    drop(r1);
    drop(r2);
    drop(r3);
    drop(r5);
    assert!(!active_dir.join("tx1.lock").exists());
    assert!(!active_dir.join("tx5.lock").exists());
}

// ============================================================================
// 5. Full-Duplex Protocol Tests over `tokio::io::duplex` & `FramedWinPipeIo`
// ============================================================================

async fn run_duplex_pair<IO>(
    sender_io: IO,
    receiver_io: IO,
    mut prepared: PreparedSend,
    state_dir: &Path,
    dest_dir_path: &Path,
    gid: GroupId,
    sender_pk: Ed25519PublicKey,
) -> (
    anyhow::Result<OutboundSendOutcome>,
    std::result::Result<ReceiveCompletedOutcome, ReceiveAbortError>,
)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let offer = prepared.offer.clone();
    let dest_path = dest_dir_path.to_path_buf();
    let state_path = state_dir.to_path_buf();
    let tid_hex = hex::encode(offer.transfer_id);

    let send_task = tokio::spawn(async move {
        stream_send_over_io(sender_io, &mut prepared, None, CancellationToken::new()).await
    });

    let recv_task = tokio::spawn(async move {
        let cap_dir = open_validated_receive_dir(&dest_path, &state_path).expect("dest cap dir");
        let mut resv = CrossProcessReceiveReservation::acquire(
            &state_path,
            &tid_hex,
            &cap_dir,
            offer.total_bytes,
        )
        .expect("acquire lockfile reservation");
        let st_upd = state_path.clone();
        let st_rem = state_path.clone();
        let on_upd = move |e: SendStagingIndexEntry| upsert_send_staging_index_entry(&st_upd, e);
        let on_rem = move |k: &str| remove_send_staging_index_entry(&st_rem, k);
        stream_receive_over_io(
            receiver_io,
            ReceiveIoParams {
                group_id: gid,
                sender_peer_id: sender_pk,
                offer: &offer,
                dest_dir: &cap_dir,
                dest_dir_path: &dest_path,
                disk_reservation: &mut resv,
                progress_tx: None,
                on_staging_update: &on_upd,
                on_staging_remove: &on_rem,
            },
            CancellationToken::new(),
        )
        .await
    });

    let (send_res, recv_res) = tokio::join!(send_task, recv_task);
    (send_res.unwrap(), recv_res.unwrap())
}

#[tokio::test]
async fn duplex_single_file_strips_exec_stamps_quarantine_motw_and_supports_win_framing() {
    let root = unique_temp_root("duplex-file");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_file = root.join("tool.sh");
    let payload: Vec<u8> = (0..(SEND_CHUNK_BYTES * 2 + 12345))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&src_file, &payload).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&src_file, std::fs::Permissions::from_mode(0o755)).unwrap();

    let gid = GroupId([0x31u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // Test BOTH unframed duplex (Unix raw UDS parity) AND FramedWinPipeIo (`win_stdio_v1` parity)!
    for (idx, framed) in [false, true].into_iter().enumerate() {
        let prepared = prepare_send_source(&src_file).unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (s_io, r_io) = if framed {
            (
                EphemeralStreamIo::from_framed_duplex(a),
                EphemeralStreamIo::from_framed_duplex(b),
            )
        } else {
            (
                EphemeralStreamIo::from_duplex(a),
                EphemeralStreamIo::from_duplex(b),
            )
        };

        let (send_res, recv_res) =
            run_duplex_pair(s_io, r_io, prepared, &state_dir, &dest_dir, gid, sender_pk).await;
        let send_out = send_res.expect("sender must succeed");
        let recv_out = recv_res.expect("receiver must succeed");

        assert_eq!(send_out.files_verified, 1);
        assert_eq!(send_out.bytes_verified, payload.len() as u64);
        assert_eq!(recv_out.files_verified, 1);
        assert_eq!(recv_out.bytes_verified, payload.len() as u64);
        assert_eq!(recv_out.collided, idx > 0);
        assert_eq!(std::fs::read(&recv_out.saved_path).unwrap(), payload);

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&recv_out.saved_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o7111,
                0,
                "received file must have zero execute/setuid/setgid/sticky bits, got mode {:o}",
                mode & 0o7777
            );
        }

        #[cfg(target_os = "macos")]
        {
            let q = read_macos_quarantine(&recv_out.saved_path)
                .expect("macOS received file must carry com.apple.quarantine xattr");
            assert!(
                q.starts_with("0081;") && q.ends_with(";Hogman;"),
                "unexpected quarantine xattr value: {q:?}"
            );
        }

        #[cfg(windows)]
        {
            let ads_path = format!("{}:Zone.Identifier", recv_out.saved_path.display());
            let ads = std::fs::read(&ads_path)
                .expect("Windows received file must carry :Zone.Identifier MOTW ADS");
            assert_eq!(ads.as_slice(), hogman_win_proc::MOTW_ZONE_IDENTIFIER_PAYLOAD);
            let leftovers: Vec<_> = std::fs::read_dir(&dest_dir)
                .unwrap()
                .filter_map(std::result::Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(STAGING_DIR_PREFIX))
                .collect();
            assert!(
                leftovers.is_empty(),
                "zero .hogman-part-* dirs may remain on NTFS after file commit: {leftovers:?}"
            );
        }
    }
}

#[tokio::test]
async fn duplex_folder_skips_macos_metadata_preserves_empty_dirs_and_stamps_dir_quarantine() {
    let root = unique_temp_root("duplex-folder");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_folder = root.join("photos");
    std::fs::create_dir_all(src_folder.join("nested")).unwrap();
    std::fs::create_dir_all(src_folder.join("empty_sub")).unwrap();
    std::fs::write(src_folder.join("a.txt"), b"hello world").unwrap();
    std::fs::write(src_folder.join("nested/empty.txt"), b"").unwrap();
    std::fs::write(src_folder.join(".DS_Store"), b"finder-junk").unwrap();
    std::fs::write(src_folder.join("nested/._a.txt"), b"appledouble-junk").unwrap();

    let prepared = prepare_send_source(&src_folder).unwrap();
    assert_eq!(prepared.skipped_macos_metadata, 2);
    assert_eq!(prepared.offer.kind, TransferKind::Folder);
    assert_eq!(prepared.offer.file_count, 2);
    assert_eq!(prepared.offer.empty_dir_count, 1);

    let gid = GroupId([0x32u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (a, b) = tokio::io::duplex(64 * 1024);

    let (send_res, recv_res) =
        run_duplex_pair(a, b, prepared, &state_dir, &dest_dir, gid, sender_pk).await;
    let send_out = send_res.unwrap();
    let recv_out = recv_res.unwrap();

    assert_eq!(send_out.skipped_macos_metadata, 2);
    assert_eq!(recv_out.saved_name, "photos");
    assert_eq!(
        std::fs::read(recv_out.saved_path.join("a.txt")).unwrap(),
        b"hello world"
    );
    assert_eq!(
        std::fs::read(recv_out.saved_path.join("nested/empty.txt")).unwrap(),
        b""
    );
    assert!(recv_out.saved_path.join("empty_sub").is_dir());
    assert!(!recv_out.saved_path.join(".DS_Store").exists());
    assert!(!recv_out.saved_path.join("nested/._a.txt").exists());

    #[cfg(target_os = "macos")]
    {
        for p in [
            recv_out.saved_path.clone(),
            recv_out.saved_path.join("a.txt"),
            recv_out.saved_path.join("nested/empty.txt"),
        ] {
            let q = read_macos_quarantine(&p)
                .unwrap_or_else(|| panic!("missing com.apple.quarantine on {}", p.display()));
            assert!(
                q.starts_with("0081;") && q.ends_with(";Hogman;"),
                "unexpected quarantine on {}: {q:?}",
                p.display()
            );
        }
    }

    #[cfg(windows)]
    {
        for p in [
            recv_out.saved_path.join("a.txt"),
            recv_out.saved_path.join("nested").join("empty.txt"),
        ] {
            let ads_path = format!("{}:Zone.Identifier", p.display());
            let ads = std::fs::read(&ads_path)
                .unwrap_or_else(|e| panic!("missing :Zone.Identifier on {}: {e}", p.display()));
            assert_eq!(ads.as_slice(), hogman_win_proc::MOTW_ZONE_IDENTIFIER_PAYLOAD);
        }
        let leftovers: Vec<_> = std::fs::read_dir(&dest_dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(STAGING_DIR_PREFIX))
            .collect();
        assert!(
            leftovers.is_empty(),
            "zero .hogman-part-* dirs may remain on NTFS after folder commit: {leftovers:?}"
        );
    }
}

#[test]
fn preflight_fails_closed_on_dotfiles_symlinks_junctions_and_unicode_casefold_collisions() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut root = unique_temp_root("preflight");
    let folder = root.join("project");
    std::fs::create_dir_all(folder.join(".git")).unwrap();
    std::fs::write(folder.join(".env"), b"SECRET=1").unwrap();
    std::fs::write(folder.join(".git/config"), b"[core]").unwrap();
    std::fs::write(folder.join("ok.txt"), b"ok").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(folder.join("ok.txt"), folder.join("link.txt")).unwrap();
        // Symlink named `.DS_Store` must STILL be rejected (never skipped!).
        std::os::unix::fs::symlink(folder.join("ok.txt"), folder.join(".DS_Store")).unwrap();
    }
    #[cfg(windows)]
    {
        let j_target = root.join("j_target");
        std::fs::create_dir_all(&j_target).unwrap();
        for link_name in ["link.txt", ".DS_Store"] {
            let link_path = folder.join(link_name);
            let out = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &j_target.to_string_lossy(),
                ])
                .output()
                .expect("run mklink /J");
            assert!(
                out.status.success(),
                "mklink /J failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            root.track_junction(link_path);
        }
    }

    let err = prepare_send_source(&folder)
        .expect_err("folder with .env, .git, and symlinks must fail closed pre-connect");
    let msg = err.to_string();
    assert!(msg.contains(".env"), "expected .env in error:\n{msg}");
    assert!(msg.contains(".git"), "expected .git in error:\n{msg}");
    assert!(msg.contains("link.txt"), "expected link.txt in error:\n{msg}");
    assert!(
        msg.contains(".DS_Store") && msg.contains("symlink"),
        "symlink/reparse point named .DS_Store must be rejected:\n{msg}"
    );
    assert!(
        msg.contains("zip") && msg.contains("tar"),
        "expected zip/tar archive hint:\n{msg}"
    );

    let err_root_sym = prepare_send_source(&folder.join("link.txt"))
        .expect_err("root symlink/reparse point must be rejected");
    assert!(err_root_sym.to_string().contains("symlink"));
}

#[tokio::test]
async fn duplex_atomic_non_clobbering_collision_for_files_and_o_excl_folders() {
    let root = unique_temp_root("collision");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    // Existing file & folder in dest MUST NEVER be clobbered!
    std::fs::write(dest_dir.join("report.pdf"), b"existing-original").unwrap();
    std::fs::create_dir_all(dest_dir.join("docs")).unwrap();
    std::fs::write(dest_dir.join("docs/keep.txt"), b"keep-me").unwrap();

    let gid = GroupId([0x33u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // 1. File collision -> report (1).pdf
    let src_file = root.join("report.pdf");
    std::fs::write(&src_file, b"new-pdf-payload").unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (s, r) = run_duplex_pair(
        a,
        b,
        prepare_send_source(&src_file).unwrap(),
        &state_dir,
        &dest_dir,
        gid,
        sender_pk,
    )
    .await;
    s.unwrap();
    let recv_file = r.unwrap();
    assert!(recv_file.collided);
    assert_eq!(recv_file.saved_name, "report (1).pdf");
    assert_eq!(
        std::fs::read(dest_dir.join("report.pdf")).unwrap(),
        b"existing-original"
    );
    assert_eq!(
        std::fs::read(&recv_file.saved_path).unwrap(),
        b"new-pdf-payload"
    );

    // 2. Folder collision -> docs (1)
    let src_folder = root.join("docs");
    std::fs::create_dir_all(&src_folder).unwrap();
    std::fs::write(src_folder.join("new.txt"), b"fresh").unwrap();
    let (a2, b2) = tokio::io::duplex(64 * 1024);
    let (s2, r2) = run_duplex_pair(
        a2,
        b2,
        prepare_send_source(&src_folder).unwrap(),
        &state_dir,
        &dest_dir,
        gid,
        sender_pk,
    )
    .await;
    s2.unwrap();
    let recv_folder = r2.unwrap();
    assert!(recv_folder.collided);
    assert_eq!(recv_folder.saved_name, "docs (1)");
    assert_eq!(
        std::fs::read(dest_dir.join("docs/keep.txt")).unwrap(),
        b"keep-me"
    );
    assert_eq!(
        std::fs::read(recv_folder.saved_path.join("new.txt")).unwrap(),
        b"fresh"
    );
}

#[tokio::test]
async fn duplex_verified_blake3_resume_valid_prefix_corrupt_prefix_and_fresh_transfer_id() {
    let root = unique_temp_root("resume");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    // 3-chunk file (768 KiB) so we can verify chunk-0 resume and corrupt-prefix restart!
    let src_file = root.join("archive.bin");
    let payload: Vec<u8> = (0..(SEND_CHUNK_BYTES * 3))
        .map(|i| ((i * 7) % 253) as u8)
        .collect();
    std::fs::write(&src_file, &payload).unwrap();

    let gid = GroupId([0x34u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // Attempt 1: send manifest + chunk 0 only, then drop sender stream abruptly to simulate drop!
    let p1 = prepare_send_source(&src_file).unwrap();
    let content_digest = compute_manifest_content_digest(
        p1.offer.kind,
        &p1.offer.root_name,
        &p1.manifest.entries,
        &p1.manifest.empty_dirs,
    );
    let resume_key_hex = hex::encode(derive_send_resume_key(
        gid.as_bytes(),
        sender_pk.as_bytes(),
        &content_digest,
    ));
    let staging_path = dest_dir.join(format!("{STAGING_DIR_PREFIX}{resume_key_hex}"));

    let (mut s1, r1) = tokio::io::duplex(64 * 1024);
    let offer1 = p1.offer.clone();
    let mraw1 = p1.manifest_raw.clone();
    let partial_sender = tokio::spawn(async move {
        write_cbor_frame(&mut s1, &mraw1, MAX_MANIFEST_BYTES)
            .await
            .unwrap();
        let plan = read_resume_or_abort(&mut s1).await.unwrap();
        assert!(matches!(plan, ReceiverResumeOrAbort::Resume(ref rp) if rp.cursors.is_empty()));
        let chunk0 = &payload[..SEND_CHUNK_BYTES];
        let hdr0 = ChunkHeader {
            file_index: 0,
            chunk_index: 0,
            chunk_len: SEND_CHUNK_BYTES as u32,
            flags: 0,
            chunk_blake3: *blake3::hash(chunk0).as_bytes(),
        };
        write_tagged_chunk(&mut s1, &hdr0, chunk0).await.unwrap();
        s1.flush().await.unwrap();
        // Drop abruptly (EOF mid-transfer)!
    });

    let cap_dir = open_validated_receive_dir(&dest_dir, &state_dir).unwrap();
    let mut resv1 = CrossProcessReceiveReservation::acquire(
        &state_dir,
        &hex::encode(offer1.transfer_id),
        &cap_dir,
        offer1.total_bytes,
    )
    .unwrap();
    let st_u = state_dir.clone();
    let st_r = state_dir.clone();
    let abort1 = stream_receive_over_io(
        r1,
        ReceiveIoParams {
            group_id: gid,
            sender_peer_id: sender_pk,
            offer: &offer1,
            dest_dir: &cap_dir,
            dest_dir_path: &dest_dir,
            disk_reservation: &mut resv1,
            progress_tx: None,
            on_staging_update: &move |e| upsert_send_staging_index_entry(&st_u, e),
            on_staging_remove: &move |k| remove_send_staging_index_entry(&st_r, k),
        },
        CancellationToken::new(),
    )
    .await
    .expect_err("dropped stream must abort");
    partial_sender.await.unwrap();
    drop(resv1);

    assert!(
        abort1.preserve_staging_for_resume,
        "network drop must preserve staging for 24h resume"
    );
    assert!(
        staging_path.is_dir(),
        "staging dir must remain after network drop"
    );

    // Attempt 2: Re-run prepare_send_source (FRESH random transfer_id!) -> MUST resume from chunk 1!
    let p2 = prepare_send_source(&src_file).unwrap();
    assert_ne!(p2.offer.transfer_id, p1.offer.transfer_id);

    // Spy wrapper to prove receiver requested `verified_chunks == 1` on ResumePlan!
    let (mut s2, r2) = tokio::io::duplex(64 * 1024);
    let offer2 = p2.offer.clone();
    let cap_dir2 = open_validated_receive_dir(&dest_dir, &state_dir).unwrap();
    let mut resv2 = CrossProcessReceiveReservation::acquire(
        &state_dir,
        &hex::encode(offer2.transfer_id),
        &cap_dir2,
        offer2.total_bytes,
    )
    .unwrap();
    let recv2_task = tokio::spawn({
        let state_dir = state_dir.clone();
        let dest_dir = dest_dir.clone();
        async move {
            let st_u = state_dir.clone();
            let st_r = state_dir.clone();
            stream_receive_over_io(
                r2,
                ReceiveIoParams {
                    group_id: gid,
                    sender_peer_id: sender_pk,
                    offer: &offer2,
                    dest_dir: &cap_dir2,
                    dest_dir_path: &dest_dir,
                    disk_reservation: &mut resv2,
                    progress_tx: None,
                    on_staging_update: &move |e| upsert_send_staging_index_entry(&st_u, e),
                    on_staging_remove: &move |k| remove_send_staging_index_entry(&st_r, k),
                },
                CancellationToken::new(),
            )
            .await
        }
    });

    // Verify manually that ResumePlan reports verified_chunks == 1, then corrupt staged chunk 0
    // on a separate test run below. Here let's finish Attempt 2 cleanly!
    write_cbor_frame(&mut s2, &p2.manifest_raw, MAX_MANIFEST_BYTES)
        .await
        .unwrap();
    let ReceiverResumeOrAbort::Resume(plan2) = read_resume_or_abort(&mut s2).await.unwrap() else {
        panic!("expected ResumePlan");
    };
    assert_eq!(plan2.cursors.len(), 1);
    assert_eq!(plan2.cursors[0].file_index, 0);
    assert_eq!(plan2.cursors[0].verified_chunks, 1);

    let full_bytes = std::fs::read(&src_file).unwrap();
    assert_eq!(
        plan2.cursors[0].prefix_blake3,
        *blake3::hash(&full_bytes[..SEND_CHUNK_BYTES]).as_bytes()
    );
    // Stream remaining chunks 1 and 2 only!
    for ci in 1..3u32 {
        let start = (ci as usize) * SEND_CHUNK_BYTES;
        let slice = &full_bytes[start..start + SEND_CHUNK_BYTES];
        let hdr = ChunkHeader {
            file_index: 0,
            chunk_index: ci,
            chunk_len: slice.len() as u32,
            flags: 0,
            chunk_blake3: *blake3::hash(slice).as_bytes(),
        };
        write_tagged_chunk(&mut s2, &hdr, slice).await.unwrap();
    }
    write_end_of_data(&mut s2).await.unwrap();
    let ReceiverDoneOrAbort::Done(done2) = read_done_or_abort(&mut s2).await.unwrap() else {
        panic!("expected TransferDone::Verified");
    };
    assert_eq!(done2.status, DoneStatus::Verified);
    drop(s2);

    let out2 = recv2_task.await.unwrap().expect("resumed receive ok");
    assert_eq!(std::fs::read(&out2.saved_path).unwrap(), full_bytes);
    assert!(!staging_path.exists());

    // Attempt 3: Pre-seed a CORRUPTED staged chunk 0 (bit-rot) -> real `stream_send_over_io`
    // detects `prefix_blake3` mismatch and cleanly restarts file from chunk 0!
    std::fs::create_dir_all(&staging_path).unwrap();
    let mut bad_prefix = vec![0xFFu8; SEND_CHUNK_BYTES];
    bad_prefix[0] ^= 0x42;
    std::fs::write(staging_path.join("archive.bin"), &bad_prefix).unwrap();

    let p3 = prepare_send_source(&src_file).unwrap();
    let (a3, b3) = tokio::io::duplex(64 * 1024);
    let (s3, r3) = run_duplex_pair(a3, b3, p3, &state_dir, &dest_dir, gid, sender_pk).await;
    s3.expect("corrupt-prefix restart sender ok");
    let out3 = r3.expect("corrupt-prefix restart receiver ok");
    assert_eq!(std::fs::read(&out3.saved_path).unwrap(), full_bytes);
    assert!(!staging_path.exists());
}

#[tokio::test]
async fn duplex_corrupted_chunk_hash_aborts_and_deletes_staging_immediately() {
    let root = unique_temp_root("bad-chunk");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_file = root.join("data.bin");
    let payload = vec![0x55u8; 4096];
    std::fs::write(&src_file, &payload).unwrap();

    let p = prepare_send_source(&src_file).unwrap();
    let gid = GroupId([0x35u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let content_digest = compute_manifest_content_digest(
        p.offer.kind,
        &p.offer.root_name,
        &p.manifest.entries,
        &p.manifest.empty_dirs,
    );
    let staging_path = dest_dir.join(format!(
        "{STAGING_DIR_PREFIX}{}",
        hex::encode(derive_send_resume_key(
            gid.as_bytes(),
            sender_pk.as_bytes(),
            &content_digest,
        ))
    ));

    let (mut s, r) = tokio::io::duplex(64 * 1024);
    let offer = p.offer.clone();
    let mraw = p.manifest_raw.clone();

    let bad_sender = tokio::spawn(async move {
        write_cbor_frame(&mut s, &mraw, MAX_MANIFEST_BYTES)
            .await
            .unwrap();
        let _ = read_resume_or_abort(&mut s).await.unwrap();
        let mut tampered = payload.clone();
        tampered[0] ^= 0xFF;
        let hdr = ChunkHeader {
            file_index: 0,
            chunk_index: 0,
            chunk_len: payload.len() as u32,
            flags: 0,
            chunk_blake3: *blake3::hash(&payload).as_bytes(), // original hash != tampered bytes
        };
        write_tagged_chunk(&mut s, &hdr, &tampered).await.unwrap();
        s.flush().await.unwrap();
        read_done_or_abort(&mut s).await.unwrap()
    });

    let cap_dir = open_validated_receive_dir(&dest_dir, &state_dir).unwrap();
    let mut resv = CrossProcessReceiveReservation::acquire(
        &state_dir,
        &hex::encode(offer.transfer_id),
        &cap_dir,
        offer.total_bytes,
    )
    .unwrap();
    let st_u = state_dir.clone();
    let st_r = state_dir.clone();
    let err = stream_receive_over_io(
        r,
        ReceiveIoParams {
            group_id: gid,
            sender_peer_id: sender_pk,
            offer: &offer,
            dest_dir: &cap_dir,
            dest_dir_path: &dest_dir,
            disk_reservation: &mut resv,
            progress_tx: None,
            on_staging_update: &move |e| upsert_send_staging_index_entry(&st_u, e),
            on_staging_remove: &move |k| remove_send_staging_index_entry(&st_r, k),
        },
        CancellationToken::new(),
    )
    .await
    .expect_err("tampered chunk must fail closed");

    let peer_resp = bad_sender.await.unwrap();
    assert!(matches!(
        peer_resp,
        ReceiverDoneOrAbort::Abort(TransferAbort {
            reason: AbortReason::HashMismatch,
            ..
        })
    ));
    assert_eq!(err.reason_token, "hash_mismatch");
    assert!(!err.preserve_staging_for_resume);
    assert!(
        !staging_path.exists(),
        "corrupted chunk abort MUST drop all handles and purge staging immediately (including NTFS)"
    );
    assert!(!dest_dir.join("data.bin").exists());
}

#[tokio::test]
async fn duplex_manifest_hash_mismatch_rejects_before_creating_staging() {
    let root = unique_temp_root("bad-manifest");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_file = root.join("secret.txt");
    std::fs::write(&src_file, b"payload").unwrap();
    let p = prepare_send_source(&src_file).unwrap();
    let mut bad_offer = p.offer.clone();
    bad_offer.manifest_blake3[0] ^= 0x01;

    let gid = GroupId([0x36u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (mut s, r) = tokio::io::duplex(64 * 1024);

    let sender_task = tokio::spawn(async move {
        write_cbor_frame(&mut s, &p.manifest_raw, MAX_MANIFEST_BYTES)
            .await
            .unwrap();
        read_resume_or_abort(&mut s).await.unwrap()
    });

    let cap_dir = open_validated_receive_dir(&dest_dir, &state_dir).unwrap();
    let mut resv = CrossProcessReceiveReservation::acquire(
        &state_dir,
        &hex::encode(bad_offer.transfer_id),
        &cap_dir,
        bad_offer.total_bytes,
    )
    .unwrap();
    let st_u = state_dir.clone();
    let st_r = state_dir.clone();
    let err = stream_receive_over_io(
        r,
        ReceiveIoParams {
            group_id: gid,
            sender_peer_id: sender_pk,
            offer: &bad_offer,
            dest_dir: &cap_dir,
            dest_dir_path: &dest_dir,
            disk_reservation: &mut resv,
            progress_tx: None,
            on_staging_update: &move |e| upsert_send_staging_index_entry(&st_u, e),
            on_staging_remove: &move |k| remove_send_staging_index_entry(&st_r, k),
        },
        CancellationToken::new(),
    )
    .await
    .expect_err("manifest hash mismatch must fail closed");

    let resp = sender_task.await.unwrap();
    assert!(matches!(
        resp,
        ReceiverResumeOrAbort::Abort(TransferAbort {
            reason: AbortReason::ManifestMismatch,
            ..
        })
    ));
    assert_eq!(err.reason_token, "manifest_invalid");
    let entries: Vec<_> = std::fs::read_dir(&dest_dir).unwrap().collect();
    assert!(
        entries.is_empty(),
        "zero staging directories may be created before manifest_blake3 verification"
    );
}

#[tokio::test]
async fn duplex_sender_mid_transfer_mutation_aborts_fast_and_purges_staging() {
    let root = unique_temp_root("mutation");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_file = root.join("mutable.bin");
    std::fs::write(&src_file, vec![0xAAu8; 4096]).unwrap();
    let prepared = prepare_send_source(&src_file).unwrap();

    // Mutate the file contents AFTER preflight hashing!
    std::fs::write(&src_file, vec![0xBBu8; 4096]).unwrap();

    let gid = GroupId([0x37u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let (a, b) = tokio::io::duplex(64 * 1024);

    let (send_res, recv_res) =
        run_duplex_pair(a, b, prepared, &state_dir, &dest_dir, gid, sender_pk).await;
    let send_err = send_res.expect_err("sender must detect mid-transfer mutation");
    assert!(
        send_err.to_string().contains("modified during transfer"),
        "unexpected sender mutation error: {send_err}"
    );
    let recv_err = recv_res.expect_err("receiver must receive sender abort");
    assert!(!recv_err.preserve_staging_for_resume);
    let entries: Vec<_> = std::fs::read_dir(&dest_dir).unwrap().collect();
    assert!(
        entries.is_empty(),
        "receiver must purge staging when sender aborts on mutation"
    );
}

#[test]
fn receive_dir_confinement_rejects_root_home_state_dir_dotdirs_and_symlinks() {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut root = unique_temp_root("confinement");
    let state_dir = root.join("state");
    let dot_dir = root.join(".hidden");
    let real_ok = root.join("ok_downloads");
    let symlink_dir = root.join("sym_downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dot_dir).unwrap();
    std::fs::create_dir_all(&real_ok).unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_ok, &symlink_dir).unwrap();
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &symlink_dir.to_string_lossy(),
                &real_ok.to_string_lossy(),
            ])
            .output()
            .expect("run mklink /J");
        assert!(
            out.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        root.track_junction(symlink_dir.clone());
    }

    #[cfg(unix)]
    assert!(open_validated_receive_dir(Path::new("/"), &state_dir).is_err());
    #[cfg(windows)]
    assert!(open_validated_receive_dir(Path::new(r"C:\"), &state_dir).is_err());
    if let Some(home) = std::env::var_os("HOME") {
        assert!(open_validated_receive_dir(Path::new(&home), &state_dir).is_err());
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        assert!(open_validated_receive_dir(Path::new(&profile), &state_dir).is_err());
    }
    assert!(open_validated_receive_dir(&state_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&dot_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&symlink_dir, &state_dir).is_err());
    assert!(open_validated_receive_dir(&real_ok, &state_dir).is_ok());
}

#[test]
fn partial_folder_commit_failure_rolls_back_moved_children_and_preserves_staging() {
    use cap_std::fs::Dir;
    use std::io;

    let root = unique_temp_root("folder-commit-rollback");
    let dest_path = root.join("dest");
    let staging_name = format!("{STAGING_DIR_PREFIX}rollbacktest");
    let staged_root_path = dest_path.join(&staging_name).join("bundle");
    std::fs::create_dir_all(staged_root_path.join("nested")).unwrap();
    std::fs::write(staged_root_path.join("a.txt"), b"alpha-bytes").unwrap();
    std::fs::write(staged_root_path.join("b.txt"), b"beta-bytes").unwrap();
    std::fs::write(staged_root_path.join("nested/c.txt"), b"gamma-bytes").unwrap();

    let dest_dir = Dir::open_ambient_dir(&dest_path, cap_std::ambient_authority()).unwrap();
    let staging_dir = dest_dir.open_dir(&staging_name).unwrap();

    let mut moved_calls = 0usize;
    let err = super::receiver::commit_staged_transfer_with_ops(
        &dest_dir,
        staging_dir,
        &staging_name,
        TransferKind::Folder,
        "bundle",
        |staged_root, claimed_dir, child| {
            moved_calls += 1;
            if moved_calls == 2 {
                return Err(io::Error::other("injected mid-folder rename failure"));
            }
            staged_root.rename(child, claimed_dir, child)
        },
        |_dir| Ok(()),
    )
    .expect_err("mid-folder rename failure must return error");
    assert!(
        err.staging_intact,
        "rollback must restore all moved children into staging cleanly"
    );
    let staging_dir = err
        .staging_dir
        .expect("intact staging_dir handle must be returned for resume metadata");
    assert!(
        !dest_path.join("bundle").exists(),
        "half-populated claimed folder MUST NOT be left behind in <dest>"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("a.txt")).unwrap(),
        b"alpha-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("b.txt")).unwrap(),
        b"beta-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("nested/c.txt")).unwrap(),
        b"gamma-bytes"
    );

    let q_err = super::receiver::commit_staged_transfer_with_ops(
        &dest_dir,
        staging_dir,
        &staging_name,
        TransferKind::Folder,
        "bundle",
        |staged_root, claimed_dir, child| staged_root.rename(child, claimed_dir, child),
        |_dir| Err(io::Error::other("injected quarantine failure")),
    )
    .expect_err("quarantine stamp failure must return error");
    assert!(q_err.staging_intact);
    assert!(q_err.staging_dir.is_some());
    assert!(
        !dest_path.join("bundle").exists(),
        "claimed folder MUST be removed when top-level directory quarantine fails"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("a.txt")).unwrap(),
        b"alpha-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("b.txt")).unwrap(),
        b"beta-bytes"
    );
    assert_eq!(
        std::fs::read(staged_root_path.join("nested/c.txt")).unwrap(),
        b"gamma-bytes"
    );

    drop(q_err);
    drop(dest_dir);
}

#[test]
fn purge_stale_and_revoked_staging_wipes_revoked_sender_and_expired_partials() {
    let now = unix_now_secs().max(1_760_000_000);
    let root = unique_temp_root("purge-staging");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&dest_dir).unwrap();

    let mut pen = TestPenFixture::new(now);
    let mut store = pen.seed_client_store(&state_dir, pen.bob_sk.public_key());

    let rk_expired = "11111111111111111111111111111111";
    let rk_revoked = "22222222222222222222222222222222";
    let dir_expired = dest_dir.join(format!("{STAGING_DIR_PREFIX}{rk_expired}"));
    let dir_revoked = dest_dir.join(format!("{STAGING_DIR_PREFIX}{rk_revoked}"));
    std::fs::create_dir_all(&dir_expired).unwrap();
    std::fs::create_dir_all(&dir_revoked).unwrap();

    upsert_send_staging_index_entry(
        &state_dir,
        SendStagingIndexEntry {
            group_id: pen.gid.to_hex(),
            sender_peer_id: pen.alice_sk.public_key().to_hex(),
            resume_key: rk_expired.to_owned(),
            dest_dir: dest_dir.clone(),
            root_name: "old.bin".to_owned(),
            kind: "file".to_owned(),
            total_bytes: 100,
            verified_bytes: 50,
            created_at_unix: now - STAGING_RETENTION_SECS - 10,
            updated_at_unix: now - STAGING_RETENTION_SECS - 10,
        },
    );
    upsert_send_staging_index_entry(
        &state_dir,
        SendStagingIndexEntry {
            group_id: pen.gid.to_hex(),
            sender_peer_id: pen.alice_sk.public_key().to_hex(),
            resume_key: rk_revoked.to_owned(),
            dest_dir: dest_dir.clone(),
            root_name: "active.bin".to_owned(),
            kind: "file".to_owned(),
            total_bytes: 100,
            verified_bytes: 50,
            created_at_unix: now - 10,
            updated_at_unix: now - 10,
        },
    );

    // First sweep removes ONLY expired partial while Alice is still active.
    assert_eq!(purge_stale_and_revoked_staging(&state_dir, now), 1);
    assert!(!dir_expired.exists());
    assert!(dir_revoked.exists());

    // Revoking Alice causes the second sweep to purge Alice's active staging immediately!
    pen.revoke_device(pen.alice_sk.public_key());
    store.save_pen_authority_log(&pen.state).unwrap();
    assert_eq!(purge_stale_and_revoked_staging(&state_dir, now), 1);
    assert!(!dir_revoked.exists());
    assert!(load_send_staging_index(&state_dir).entries.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplex_concurrent_stress_50_iterations_transfer_done_ordering() {
    let root = unique_temp_root("stress-50");
    let state_dir = root.join("state");
    let dest_dir = root.join("downloads");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&dest_dir).unwrap();

    let src_file = root.join("tiny.bin");
    std::fs::write(&src_file, b"small-file-stress-payload").unwrap();

    let gid = GroupId([0x38u8; 32]);
    let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();

    for i in 0..50usize {
        let prepared = prepare_send_source(&src_file).unwrap();
        let (a, b) = tokio::io::duplex(16 * 1024);
        let (s, r) =
            run_duplex_pair(a, b, prepared, &state_dir, &dest_dir, gid, sender_pk).await;
        s.unwrap_or_else(|e| panic!("iteration {i} sender failed: {e}"));
        r.unwrap_or_else(|e| panic!("iteration {i} receiver failed: {e}"));
    }

    let _ = (Duration::from_secs(0), Arc::new(()), mpsc::unbounded_channel::<u8>());
}
