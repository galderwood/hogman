use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;

use super::*;

#[test]
fn acl_sequence_ordering_resync_and_revocation_hook() {
    let metrics = Arc::new(RelayMetrics::new());
    let store = AclStore::new(metrics.clone());
    assert!(!store.is_ready());

    let kicked = Arc::new(Mutex::new(Vec::<PeerId>::new()));
    let kicked_clone = kicked.clone();
    store.register_revocation_hook(Arc::new(move |peers| {
        kicked_clone.lock().unwrap().extend_from_slice(peers);
    }));

    let g1 = [0x11; 32];
    let p1 = [0xA1; 32];
    let p2 = [0xA2; 32];

    // Snapshot seq=1 initializes store and sets readiness.
    let out = store
        .apply_update(AclUpdate::Snapshot {
            seq: 1,
            entries: vec![AclEntry::from_raw(p1, g1, PlanTier::Paid, true)],
        })
        .unwrap();
    assert!(matches!(
        out,
        ApplyOutcome::Applied {
            applied_seq: 1,
            ..
        }
    ));
    assert!(store.is_ready());
    assert_eq!(
        store.lookup_active(&p1),
        Some(PeerAcl {
            group_id: g1,
            tier: PlanTier::Paid,
            active: true,
        })
    );

    // Stale seq <= 1 ignored idempotently.
    assert_eq!(
        store
            .apply_update(AclUpdate::Delta {
                seq: 1,
                upserts: vec![],
                revocations_hex: vec![hex::encode(p1)],
            })
            .unwrap(),
        ApplyOutcome::IgnoredStale {
            applied_seq: 1,
            received_seq: 1
        }
    );
    assert!(store.lookup_active(&p1).is_some());

    // Gap seq=3 (> 1 + 1) triggers ResyncRequired without applying.
    assert_eq!(
        store
            .apply_update(AclUpdate::Delta {
                seq: 3,
                upserts: vec![AclEntry::from_raw(p2, g1, PlanTier::Free, true)],
                revocations_hex: vec![],
            })
            .unwrap(),
        ApplyOutcome::ResyncRequired {
            applied_seq: 1,
            expected_seq: 2,
            received_seq: 3,
        }
    );
    assert!(store.lookup_active(&p2).is_none());

    // Exact delta seq=2 adds p2 and revokes p1 -> hook fires for p1.
    let out = store
        .apply_update(AclUpdate::Delta {
            seq: 2,
            upserts: vec![AclEntry::from_raw(p2, g1, PlanTier::Free, true)],
            revocations_hex: vec![hex::encode(p1)],
        })
        .unwrap();
    assert_eq!(
        out,
        ApplyOutcome::Applied {
            applied_seq: 2,
            revoked_peers: vec![p1],
        }
    );
    assert!(store.lookup_active(&p1).is_none());
    assert!(store.lookup_active(&p2).is_some());
    assert_eq!(*kicked.lock().unwrap(), vec![p1]);
}

#[test]
fn signed_on_disk_snapshot_roundtrip_and_tamper_rejection() {
    let signing_key = SigningKey::from_bytes(&[0x55; 32]);
    let verifying_key = signing_key.verifying_key();

    let dir = std::env::temp_dir().join(format!(
        "hogman-relay-acl-test-{}",
        std::process::id()
    ));
    let path = dir.join("acl-snapshot.json");
    let _ = std::fs::remove_file(&path);

    let metrics = Arc::new(RelayMetrics::new());
    let store = AclStore::with_persistence(
        metrics.clone(),
        SnapshotPersistence {
            path: path.clone(),
            signing_key: signing_key.clone(),
        },
    );

    let p1 = [0x01; 32];
    let g1 = [0x99; 32];
    store
        .apply_update(AclUpdate::Snapshot {
            seq: 42,
            entries: vec![AclEntry::from_raw(p1, g1, PlanTier::Paid, true)],
        })
        .unwrap();

    // Reload into a fresh store using the verifying key -> succeeds and marks ready.
    let restored = AclStore::new(Arc::new(RelayMetrics::new()));
    let seq = restored
        .load_verified_snapshot_from_disk(&path, &verifying_key)
        .expect("verified reload");
    assert_eq!(seq, 42);
    assert!(restored.is_ready());
    assert!(restored.lookup_active(&p1).is_some());

    // Wrong verifying key -> fail closed!
    let wrong_vk = SigningKey::from_bytes(&[0x66; 32]).verifying_key();
    assert!(load_verified_snapshot(&path, &wrong_vk).is_err());

    // Tampered JSON payload -> fail closed!
    let mut raw = std::fs::read_to_string(&path).unwrap();
    raw = raw.replace("\"seq\":42", "\"seq\":43");
    std::fs::write(&path, raw).unwrap();
    assert!(load_verified_snapshot(&path, &verifying_key).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn push_auth_masks_debug_and_verifies_bearer_and_mtls() {
    #[derive(Debug)]
    struct TestMtls(AtomicUsize);
    impl MtlsAuthorizer for TestMtls {
        fn authorize_peer_certs(&self, cert_chain_der: &[Vec<u8>]) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            cert_chain_der.first().is_some_and(|c| c == b"trusted-cert")
        }
    }

    let auth = AclPushAuth::bearer("super-secret-bearer")
        .with_mtls(Arc::new(TestMtls(AtomicUsize::new(0))));
    assert!(!format!("{auth:?}").contains("super-secret-bearer"));
    assert!(!auth.verify(Some("Bearer wrong"), Some(&[b"trusted-cert".to_vec()])));
    assert!(!auth.verify(Some("Bearer super-secret-bearer"), None));
    assert!(!auth.verify(
        Some("Bearer super-secret-bearer"),
        Some(&[b"evil-cert".to_vec()])
    ));
    assert!(auth.verify(
        Some("Bearer super-secret-bearer"),
        Some(&[b"trusted-cert".to_vec()])
    ));
}
