use hogman_dag::{
    CanonicalCbor, DEVICE_ADD_CT_LEN, DEVICE_ADD_ENVELOPE_VERSION_V1,
    DEVICE_ADD_ENVELOPE_VERSION_V2, DeviceAddOwnerSecrets, DoorDeviceAddPayload, Ed25519SecretKey,
    GroupId, HybridKemKeyPair, InviteId, SealedDeviceAddEnvelope, compute_owner_ek_hash,
    is_v2_free_random_pen_slug, is_v2_free_suffixed_pen_slug, seal_device_add_envelope,
    seal_door_device_add_envelope, sign_device_pop,
};

#[test]
fn free_slug_validators_cover_random_and_legacy_suffixed() {
    assert!(is_v2_free_random_pen_slug("k7m2x9q4"));
    assert!(is_v2_free_random_pen_slug("abcdefgh"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9q"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9q4a"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9q0"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9qo"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9q1"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9ql"));
    assert!(!is_v2_free_random_pen_slug("k7m2x9qi"));
    assert!(!is_v2_free_random_pen_slug("K7M2X9Q4"));
    assert!(!is_v2_free_random_pen_slug("home-k7m2"));

    assert!(is_v2_free_suffixed_pen_slug("myhouse-k7m2"));
    assert!(is_v2_free_suffixed_pen_slug("abc-0af9"));
    assert!(!is_v2_free_suffixed_pen_slug("k7m2x9q4"));
    assert!(!is_v2_free_suffixed_pen_slug("ab-k7m2"));
    assert!(!is_v2_free_suffixed_pen_slug("home-k7m"));
    assert!(!is_v2_free_suffixed_pen_slug("home-k7m2z"));
    assert!(!is_v2_free_suffixed_pen_slug("bad--slug-k7m2"));
}

#[test]
fn sealed_device_add_v1_and_v2_roundtrip_and_isolation() {
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let other_kem = HybridKemKeyPair::generate().unwrap();
    let requester_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_kem = HybridKemKeyPair::generate().unwrap();
    let group_id = GroupId([0x42; 32]);
    let invite_id_v1 = InviteId([0x10; 16]);
    let invite_id_v2 = InviteId([0x20; 16]);
    let expires_at = 1_800_000_000;

    // v1 unchanged
    let secrets = DeviceAddOwnerSecrets {
        bind_key: [0x11; 32],
        invite_meta_key: [0x22; 32],
    };
    let env_v1 = seal_device_add_envelope(
        &secrets,
        &owner_ek,
        &owner_ek_hash,
        group_id,
        1,
        invite_id_v1,
        &requester_sk,
        expires_at,
    )
    .unwrap();
    assert_eq!(env_v1.version, DEVICE_ADD_ENVELOPE_VERSION_V1);
    assert_eq!(env_v1.ciphertext.len(), DEVICE_ADD_CT_LEN);
    let cbor_v1 = env_v1.to_canonical_cbor().unwrap();
    let decoded_v1 = SealedDeviceAddEnvelope::from_canonical_cbor(&cbor_v1).unwrap();
    assert_eq!(
        decoded_v1
            .open_device_add_envelope(&owner_kem, &group_id, 1, &invite_id_v1)
            .unwrap(),
        secrets
    );
    assert!(
        decoded_v1
            .open_door_device_add_envelope(&owner_kem, &group_id, 1, &invite_id_v1)
            .is_err()
    );

    // v2 for member-opened Timed Door
    let new_dev_kem_pub = new_dev_kem.public_key().unwrap();
    let device_pop = sign_device_pop(&new_dev_sk, &group_id, &new_dev_kem_pub).unwrap();
    let payload = DoorDeviceAddPayload {
        pk_new_device: new_dev_sk.public_key(),
        new_kem_pub: new_dev_kem_pub,
        device_name: "laptop-2".to_owned(),
        door_transcript_hash: [0xAB; 32],
        device_pop,
    };
    let env_v2 = seal_door_device_add_envelope(
        &payload,
        &owner_ek,
        &owner_ek_hash,
        group_id,
        1,
        invite_id_v2,
        &requester_sk,
        expires_at,
    )
    .unwrap();
    assert_eq!(env_v2.version, DEVICE_ADD_ENVELOPE_VERSION_V2);
    let cbor_v2 = env_v2.to_canonical_cbor().unwrap();
    let decoded_v2 = SealedDeviceAddEnvelope::from_canonical_cbor(&cbor_v2).unwrap();
    decoded_v2.verify_device_add_envelope_sig().unwrap();
    assert_eq!(
        decoded_v2
            .open_door_device_add_envelope(&owner_kem, &group_id, 1, &invite_id_v2)
            .unwrap(),
        payload
    );
    // Cannot be opened as v1
    assert!(
        decoded_v2
            .open_device_add_envelope(&owner_kem, &group_id, 1, &invite_id_v2)
            .is_err()
    );
    // Wrong key / epoch / invite_id fail
    assert!(
        decoded_v2
            .open_door_device_add_envelope(&other_kem, &group_id, 1, &invite_id_v2)
            .is_err()
    );
    assert!(
        decoded_v2
            .open_door_device_add_envelope(&owner_kem, &group_id, 2, &invite_id_v2)
            .is_err()
    );
    assert!(
        decoded_v2
            .open_door_device_add_envelope(&owner_kem, &group_id, 1, &invite_id_v1)
            .is_err()
    );
    // Canonical CBOR roundtrip equality
    let cbor_rt = decoded_v2.to_canonical_cbor().unwrap();
    assert_eq!(cbor_rt, cbor_v2);
    // Tamper ciphertext fails sig check
    let mut tampered = env_v2;
    tampered.ciphertext[0] ^= 0x01;
    assert!(tampered.verify_device_add_envelope_sig().is_err());
}
