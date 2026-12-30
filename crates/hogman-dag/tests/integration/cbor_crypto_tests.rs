//! Canonical RFC 8949 CBOR codec and post-quantum hybrid cryptography tests.

use std::collections::BTreeMap;

use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, MAX_CBOR_DEPTH, cbor_bytes, cbor_text, cbor_u64, decode_canonical,
    decode_canonical_value, decode_canonical_value_int_keys, encode_canonical,
    encode_canonical_value, encode_canonical_value_int_keys, entry_hash,
};
use hogman_dag::crypto::{
    DIRECTORY_SNAPSHOT_SIGNING_CONTEXT, DirectorySnapshot, DirectorySnapshotBody, Ed25519PublicKey,
    Ed25519SecretKey, Ed25519Signature, EntryHash, Gmk, GroupId, HybridKemKeyPair, KeyCommit,
    MemberProfile, MlKem768EncapsulationKey, MlKem768KeyPair, ShareDefinition,
    SignedDirectorySnapshot, WrapAlg, X25519PublicKey, compute_key_commit, decrypt_directory,
    derive_pen_transport_key, encrypt_directory, sign_device_pop, unwrap_gmk, validate_mlkem_ek,
    validate_x25519_public_key, verify_device_pop, wrap_gmk,
};
use hogman_dag::log::{RevocationAck, RevocationAckBody, WrapBlobKey};
use hogman_dag::{DagError, ML_KEM_768_EK_LEN};

#[test]
fn canonical_cbor_round_trip_and_sorting() {
    // Unsorted map keys get sorted deterministically per RFC 8949 §4.2.1.
    let val = Value::Map(vec![
        (cbor_u64(24), cbor_text("twenty-four")),
        (cbor_u64(2), cbor_text("two")),
        (cbor_u64(0), cbor_text("zero")),
        (cbor_u64(10), cbor_text("ten")),
    ]);
    let encoded = encode_canonical_value_int_keys(&val).expect("canonical encode");
    let decoded = decode_canonical_value_int_keys(&encoded).expect("canonical decode");
    let map = decoded.as_map().expect("map");
    let keys: Vec<u64> = map
        .iter()
        .map(|(k, _)| u64::try_from(k.as_integer().unwrap()).unwrap())
        .collect();
    assert_eq!(keys, vec![0, 2, 10, 24]);

    // Text-keyed map sorts bytewise lexicographically (shorter strings first because length prefix < longer).
    let text_map = Value::Map(vec![
        (cbor_text("bb"), cbor_u64(2)),
        (cbor_text("a"), cbor_u64(1)),
        (cbor_text("aa"), cbor_u64(3)),
    ]);
    let encoded_text = encode_canonical_value(&text_map).expect("encode text map");
    let decoded_text = decode_canonical_value(&encoded_text).expect("decode text map");
    let tkeys: Vec<&str> = decoded_text
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_text().unwrap())
        .collect();
    assert_eq!(tkeys, vec!["a", "aa", "bb"]);
    // Int-key-only decoder must reject text keys.
    assert!(matches!(
        decode_canonical_value_int_keys(&encoded_text),
        Err(DagError::CanonicalCbor(_))
    ));
}

#[test]
fn canonical_cbor_rejects_floats_tags_indefinite_duplicates_nonminimal_and_trailing() {
    // 1. Floats: f16 (0xf9 0x3c 0x00 = 1.0), f32 (0xfa ...), f64 (0xfb ...)
    let f16_bytes = [0xf9, 0x3c, 0x00];
    let f32_bytes = [0xfa, 0x3f, 0x80, 0x00, 0x00];
    let f64_bytes = [0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    for raw in [&f16_bytes[..], &f32_bytes[..], &f64_bytes[..]] {
        assert!(matches!(
            decode_canonical_value(raw),
            Err(DagError::CanonicalCbor(_))
        ));
    }
    assert!(matches!(
        encode_canonical(&1.5_f64),
        Err(DagError::CanonicalCbor(_))
    ));

    // 2. CBOR tags: standard tag 0 ("2026-01-01"), small bignum Tag(2, 0x01), huge bignum Tag(2, 2^72)
    let tag0 = [0xc0, 0x61, b'a'];
    let bignum_small = [0xc2, 0x41, 0x01];
    let bignum_huge = [0xc2, 0x4a, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let bignum_neg_huge = [0xc3, 0x4a, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for raw in [
        &tag0[..],
        &bignum_small[..],
        &bignum_huge[..],
        &bignum_neg_huge[..],
    ] {
        assert!(matches!(
            decode_canonical_value(raw),
            Err(DagError::CanonicalCbor(_))
        ));
    }

    // 3. Indefinite-length array, map, byte string, text string
    let indef_array = [0x9f, 0x01, 0x02, 0xff];
    let indef_map = [0xbf, 0x01, 0x02, 0xff];
    let indef_bytes = [0x5f, 0x41, 0xaa, 0xff];
    let indef_text = [0x7f, 0x61, b'a', 0xff];
    for raw in [
        &indef_array[..],
        &indef_map[..],
        &indef_bytes[..],
        &indef_text[..],
    ] {
        assert!(matches!(
            decode_canonical_value(raw),
            Err(DagError::CanonicalCbor(_))
        ));
    }

    // 4. Duplicate map keys: {1: 1, 1: 2} = 0xa2 0x01 0x01 0x01 0x02
    let dup_int_map = [0xa2, 0x01, 0x01, 0x01, 0x02];
    assert!(matches!(
        decode_canonical_value(&dup_int_map),
        Err(DagError::CanonicalCbor(_))
    ));
    let dup_text_map = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
    assert!(matches!(
        decode_canonical_value(&dup_text_map),
        Err(DagError::CanonicalCbor(_))
    ));

    // 5. Unsorted map keys: {2: 1, 1: 2} = 0xa2 0x02 0x01 0x01 0x02
    let unsorted_map = [0xa2, 0x02, 0x01, 0x01, 0x02];
    assert!(matches!(
        decode_canonical_value(&unsorted_map),
        Err(DagError::CanonicalCbor(_))
    ));

    // 6. Non-minimal integer encoding: 5 encoded as 0x18 0x05 instead of 0x05
    let non_minimal_int = [0x18, 0x05];
    assert!(matches!(
        decode_canonical_value(&non_minimal_int),
        Err(DagError::CanonicalCbor(_))
    ));

    // 7. Undefined simple value (0xf7)
    assert!(matches!(
        decode_canonical_value(&[0xf7]),
        Err(DagError::CanonicalCbor(_))
    ));

    // 8. Trailing bytes after valid CBOR item (0x01 followed by 0x00)
    assert!(matches!(
        decode_canonical_value(&[0x01, 0x00]),
        Err(DagError::CanonicalCbor(_))
    ));

    // 9. Empty input
    assert!(matches!(
        decode_canonical_value(&[]),
        Err(DagError::CanonicalCbor(_))
    ));

    // 10. Excessive nesting depth > MAX_CBOR_DEPTH
    let mut nested = Value::Integer(1.into());
    for _ in 0..=(MAX_CBOR_DEPTH + 1) {
        nested = Value::Array(vec![nested]);
    }
    assert!(matches!(
        encode_canonical_value(&nested),
        Err(DagError::CanonicalCbor(_))
    ));
}

#[test]
fn entry_hash_domain_separation_and_serde_round_trip() {
    let val = Value::Map(vec![(cbor_u64(0), cbor_bytes(b"hello".as_slice()))]);
    let bytes = encode_canonical_value_int_keys(&val).unwrap();
    let h1 = entry_hash(&bytes);
    let h2 = entry_hash(&bytes);
    assert_eq!(h1, h2);
    // Must differ from plain un-domain-separated BLAKE3.
    assert_ne!(h1, *blake3::hash(&bytes).as_bytes());

    let mut expected = blake3::Hasher::new();
    expected.update(b"hogman-v2-entry-hash");
    expected.update(&bytes);
    assert_eq!(h1, *expected.finalize().as_bytes());

    let key = WrapBlobKey::new(
        GroupId([0xaa; 32]),
        2,
        4,
        Ed25519SecretKey::generate().unwrap().public_key(),
    );
    let key_cbor = key.to_canonical_cbor().unwrap();
    let decoded_key = WrapBlobKey::from_canonical_cbor(&key_cbor).unwrap();
    assert_eq!(key, decoded_key);

    // Generic encode_canonical / decode_canonical also work cleanly.
    let gen_cbor = encode_canonical(&key).unwrap();
    let gen_decoded: WrapBlobKey = decode_canonical(&gen_cbor).unwrap();
    assert_eq!(key, gen_decoded);
}

#[test]
fn ed25519_strict_verify_rejects_malleability_and_weak_keys() {
    let sk = Ed25519SecretKey::generate().unwrap();
    let pk = sk.public_key();
    let msg = b"hogman-v2-authority-test";
    let sig = sk.sign(msg);
    pk.verify_strict(msg, &sig).expect("valid signature");

    // Wrong message fails.
    assert!(pk.verify_strict(b"tampered", &sig).is_err());

    // Tampered signature byte fails.
    let mut bad_sig = sig;
    bad_sig.0[63] ^= 0x01;
    assert!(pk.verify_strict(msg, &bad_sig).is_err());

    // Small-order identity Ed25519 public key (0x01, 0x00..0x00) rejected.
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 0x01;
    assert!(Ed25519PublicKey(weak_pk).validate().is_err());

    // Malleable signature (adding curve order L to S makes S >= L -> verify_strict rejects!).
    let l_bytes: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut malleable = sig.0;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(malleable[32 + i]) + u16::from(l_bytes[i]) + carry;
        malleable[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry == 0 {
        assert!(pk.verify_strict(msg, &Ed25519Signature(malleable)).is_err());
    }
}

#[test]
fn per_pen_hkdf_transport_key_derivation_is_independent_and_deterministic() {
    let master_seed = [0x42u8; 32];
    let g1 = GroupId([0x01u8; 32]);
    let g2 = GroupId([0x02u8; 32]);

    let sk1_a = derive_pen_transport_key(&master_seed, &g1);
    let sk1_b = derive_pen_transport_key(&master_seed, &g1);
    let sk2 = derive_pen_transport_key(&master_seed, &g2);
    let sk_other_seed = derive_pen_transport_key(&[0x43u8; 32], &g1);

    assert_eq!(sk1_a.public_key(), sk1_b.public_key());
    assert_ne!(sk1_a.public_key(), sk2.public_key());
    assert_ne!(sk1_a.public_key(), sk_other_seed.public_key());
}

#[test]
fn x25519_small_order_and_mlkem_invalid_ek_rejected() {
    // Reject all-zero and all known small-order X25519 public keys + high-bit variants.
    let bad_x25519: Vec<[u8; 32]> = vec![
        [0u8; 32],
        {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        },
        {
            let mut b = [0u8; 32];
            b[31] = 0x80; // 0 with high bit set
            b
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
    ];
    for raw in bad_x25519 {
        assert!(
            validate_x25519_public_key(&X25519PublicKey(raw)).is_err(),
            "expected small-order X25519 key to be rejected"
        );
    }

    // Reject invalid FIPS 203 ML-KEM-768 encapsulation key (all 0xff => 12-bit coeffs = 4095 >= 3329).
    let bad_mlkem = MlKem768EncapsulationKey([0xffu8; ML_KEM_768_EK_LEN]);
    assert!(validate_mlkem_ek(&bad_mlkem).is_err());

    // Verify deserialized ML-KEM-768 keypair round-trip AND mismatch rejection.
    let kp1 = MlKem768KeyPair::generate().unwrap();
    let kp2 = MlKem768KeyPair::generate().unwrap();
    let restored = MlKem768KeyPair::from_raw_parts(*kp1.dk_bytes(), *kp1.ek().as_bytes())
        .expect("restored dk+ek must succeed");
    assert_eq!(restored.ek(), kp1.ek());

    // Mismatched (dk1, ek2) must fail closed!
    assert!(MlKem768KeyPair::from_raw_parts(*kp1.dk_bytes(), *kp2.ek().as_bytes()).is_err());
}

#[test]
fn hybrid_gmk_wrap_unwrap_deserialized_and_tamper_rejection() {
    let group_id = GroupId::generate().unwrap();
    let target_sk = Ed25519SecretKey::generate().unwrap();
    let target_pk = target_sk.public_key();
    let other_pk = Ed25519SecretKey::generate().unwrap().public_key();

    let recipient_kp = HybridKemKeyPair::generate().unwrap();
    let recipient_ek = recipient_kp.public_key().unwrap();

    // Restore from raw serialized parts (tests aws-lc-rs deserialized dk + stored ek path!).
    let restored_kp = HybridKemKeyPair::from_raw_parts(
        WrapAlg::X25519MlKem768,
        *recipient_kp.mlkem().dk_bytes(),
        *recipient_kp.mlkem().ek().as_bytes(),
        *recipient_kp.x25519_secret().as_bytes(),
        *recipient_ek.ek_x25519.as_bytes(),
    )
    .expect("restore hybrid keypair");

    let gmk = Gmk::generate().unwrap();
    let owner_epoch = 2;
    let gmk_epoch = 5;
    let commit = compute_key_commit(&group_id, owner_epoch, gmk_epoch, &gmk);

    let wrapped = wrap_gmk(
        &gmk,
        &recipient_ek,
        &group_id,
        owner_epoch,
        gmk_epoch,
        &target_pk,
    )
    .expect("wrap gmk");

    // Envelope CBOR size should be ~1.2 KB (raw payload ~1.16 KB).
    let wrapped_cbor = wrapped.to_canonical_cbor().unwrap();
    assert!(
        (1190..=1260).contains(&wrapped_cbor.len()),
        "unexpected WrappedGmk CBOR size: {}",
        wrapped_cbor.len()
    );
    let wrapped_decoded = hogman_dag::WrappedGmk::from_canonical_cbor(&wrapped_cbor).unwrap();

    let unwrapped = unwrap_gmk(
        &wrapped_decoded,
        &restored_kp,
        &group_id,
        owner_epoch,
        gmk_epoch,
        &target_pk,
        &commit,
    )
    .expect("unwrap gmk with restored keypair");
    assert_eq!(unwrapped, gmk);

    // Tamper 1: wrong key_commit (split-key attack!)
    let bad_commit = KeyCommit([0x99; 32]);
    assert!(
        unwrap_gmk(
            &wrapped,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch,
            &target_pk,
            &bad_commit,
        )
        .is_err()
    );

    // Tamper 2: wrong owner_epoch / gmk_epoch / group_id / target_pubkey (transcript & AAD bound!)
    assert!(
        unwrap_gmk(
            &wrapped,
            &restored_kp,
            &group_id,
            owner_epoch + 1,
            gmk_epoch,
            &target_pk,
            &commit,
        )
        .is_err()
    );
    assert!(
        unwrap_gmk(
            &wrapped,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch + 1,
            &target_pk,
            &commit,
        )
        .is_err()
    );
    assert!(
        unwrap_gmk(
            &wrapped,
            &restored_kp,
            &GroupId([0x77; 32]),
            owner_epoch,
            gmk_epoch,
            &target_pk,
            &commit,
        )
        .is_err()
    );
    assert!(
        unwrap_gmk(
            &wrapped,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch,
            &other_pk,
            &commit,
        )
        .is_err()
    );

    // Tamper 3: flip 1 bit in ML-KEM ciphertext, ephemeral X25519 PK, nonce, or AEAD ciphertext
    let mut bad_ct = wrapped.clone();
    bad_ct.ct_mlkem[0] ^= 0x01;
    assert!(
        unwrap_gmk(
            &bad_ct,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch,
            &target_pk,
            &commit,
        )
        .is_err()
    );

    let mut bad_eph = wrapped.clone();
    bad_eph.eph_x25519_pk.0[0] ^= 0x01;
    assert!(
        unwrap_gmk(
            &bad_eph,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch,
            &target_pk,
            &commit,
        )
        .is_err()
    );

    let mut bad_aead = wrapped.clone();
    bad_aead.ciphertext[0] ^= 0x01;
    assert!(
        unwrap_gmk(
            &bad_aead,
            &restored_kp,
            &group_id,
            owner_epoch,
            gmk_epoch,
            &target_pk,
            &commit,
        )
        .is_err()
    );
}

#[test]
fn directory_encryption_device_pop_and_revocation_ack() {
    let group_id = GroupId::generate().unwrap();
    let author_sk = Ed25519SecretKey::generate().unwrap();
    let author_pk = author_sk.public_key();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let gmk = Gmk::generate().unwrap();

    let mut members = BTreeMap::new();
    members.insert(
        author_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    let mut shares = BTreeMap::new();
    shares.insert(
        "media".to_owned(),
        ShareDefinition {
            share_slug: "media".to_owned(),
            display_name: "Media Server".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    let snapshot = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members,
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
        retired_handles: BTreeMap::new(),
        handles_exhausted_at_unix: None,
        members_can_host: true,
    };

    let enc = encrypt_directory(&gmk, &group_id, 1, 2, 7, &author_pk, &snapshot).unwrap();
    let dec = decrypt_directory(&gmk, &group_id, 1, 2, 7, &author_pk, &enc).unwrap();
    assert_eq!(dec, snapshot);

    // Wrong AAD field (seq, gmk_epoch, owner_epoch, author_pubkey, group_id) must fail closed.
    assert!(decrypt_directory(&gmk, &group_id, 1, 2, 8, &author_pk, &enc).is_err());
    assert!(decrypt_directory(&gmk, &group_id, 1, 3, 7, &author_pk, &enc).is_err());
    assert!(decrypt_directory(&gmk, &group_id, 2, 2, 7, &author_pk, &enc).is_err());
    assert!(decrypt_directory(&gmk, &group_id, 1, 2, 7, &host_pk, &enc).is_err());
    assert!(
        decrypt_directory(
            &Gmk::generate().unwrap(),
            &group_id,
            1,
            2,
            7,
            &author_pk,
            &enc
        )
        .is_err()
    );

    // DeviceKeyPop verification
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let pop = sign_device_pop(&host_sk, &group_id, &dev_ek).unwrap();
    verify_device_pop(&host_pk, &group_id, &dev_ek, &pop).unwrap();
    assert!(verify_device_pop(&author_pk, &group_id, &dev_ek, &pop).is_err());
    assert!(verify_device_pop(&host_pk, &GroupId([0x12; 32]), &dev_ek, &pop).is_err());

    // RevocationAck round-trip & tamper rejection
    let ack = RevocationAckBody {
        group_id,
        host_pubkey: host_pk,
        owner_epoch: 1,
        acked_seq: 9,
        acked_entry_hash: EntryHash([0xab; 32]),
        timestamp_unix: 1_760_000_000,
    }
    .sign(&host_sk)
    .unwrap();
    let ack_cbor = ack.to_canonical_cbor().unwrap();
    let ack_dec = RevocationAck::from_canonical_cbor(&ack_cbor).unwrap();
    ack_dec.verify().unwrap();
    let mut bad_ack = ack_dec;
    bad_ack.body.acked_seq += 1;
    assert!(bad_ack.verify().is_err());
}

#[test]
fn signed_directory_snapshot_roundtrip_and_rejections() {
    assert_eq!(
        DIRECTORY_SNAPSHOT_SIGNING_CONTEXT,
        b"hogman-v2-directory-snapshot"
    );

    let group_id = GroupId::generate().unwrap();
    let other_group_id = GroupId::generate().unwrap();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let other_owner_sk = Ed25519SecretKey::generate().unwrap();
    let other_owner_pk = other_owner_sk.public_key();
    let host_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let gmk = Gmk::generate().unwrap();
    let wrong_gmk = Gmk::generate().unwrap();

    let mut shares = BTreeMap::new();
    shares.insert(
        "photos--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "photos".to_owned(),
            display_name: "Photos".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    let snapshot = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        members: BTreeMap::new(),
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
        retired_handles: BTreeMap::new(),
        handles_exhausted_at_unix: None,
        members_can_host: true,
    };

    // dir_seq == 0 rejected at sign time
    assert!(
        SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 0, &gmk, &snapshot).is_err(),
        "dir_seq == 0 must be rejected at sign time"
    );

    let signed = SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 2, 3, &gmk, &snapshot)
        .expect("sign directory snapshot");
    let cbor = signed.to_canonical_cbor().expect("canonical encode");
    let decoded = SignedDirectorySnapshot::from_canonical_cbor(&cbor).expect("canonical decode");
    assert_eq!(decoded, signed);

    // Valid verify_signature & verify_and_decrypt round-trip
    decoded.verify_signature(&owner_pk).expect("valid sig");
    let plain = decoded
        .verify_and_decrypt(&group_id, &owner_pk, 1, 2, &gmk)
        .expect("valid verify_and_decrypt");
    assert_eq!(plain, snapshot);

    // Wrong owner rejected
    assert!(decoded.verify_signature(&other_owner_pk).is_err());
    assert!(
        decoded
            .verify_and_decrypt(&group_id, &other_owner_pk, 1, 2, &gmk)
            .is_err()
    );

    // Wrong group_id / owner_epoch / gmk_epoch / gmk rejected
    assert!(
        decoded
            .verify_and_decrypt(&other_group_id, &owner_pk, 1, 2, &gmk)
            .is_err()
    );
    assert!(
        decoded
            .verify_and_decrypt(&group_id, &owner_pk, 2, 2, &gmk)
            .is_err()
    );
    assert!(
        decoded
            .verify_and_decrypt(&group_id, &owner_pk, 1, 3, &gmk)
            .is_err()
    );
    assert!(
        decoded
            .verify_and_decrypt(&group_id, &owner_pk, 1, 2, &wrong_gmk)
            .is_err()
    );

    // Tampered CBOR bytes rejected (either canonical CBOR error or signature failure)
    let mut tampered_cbor = cbor.clone();
    let last_idx = tampered_cbor.len() - 1;
    tampered_cbor[last_idx] ^= 0x01;
    if let Ok(tampered_decoded) = SignedDirectorySnapshot::from_canonical_cbor(&tampered_cbor) {
        assert!(tampered_decoded.verify_signature(&owner_pk).is_err());
    }

    // Tampered body field rejected by verify_signature
    let mut tampered_body = decoded.clone();
    tampered_body.body.dir_seq = 4;
    assert!(tampered_body.verify_signature(&owner_pk).is_err());

    // Mutated dir_seq == 0 rejected by verify_signature & to_canonical_cbor
    let mut zero_seq = decoded.clone();
    zero_seq.body.dir_seq = 0;
    assert!(zero_seq.verify_signature(&owner_pk).is_err());
    assert!(zero_seq.to_canonical_cbor().is_err());

    // Manually crafted CBOR with dir_seq == 0 rejected on decode
    let raw_zero_body = Value::Map(vec![
        (cbor_u64(0), cbor_bytes(group_id.as_bytes().as_slice())),
        (cbor_u64(1), cbor_u64(1)),
        (cbor_u64(2), cbor_u64(2)),
        (cbor_u64(3), cbor_u64(0)),
        (cbor_u64(4), cbor_bytes(owner_pk.as_bytes().as_slice())),
        (cbor_u64(5), decoded.body.directory.to_cbor_value().unwrap()),
    ]);
    let raw_zero_body_cbor = encode_canonical_value_int_keys(&raw_zero_body).unwrap();
    assert!(DirectorySnapshotBody::from_canonical_cbor(&raw_zero_body_cbor).is_err());

    let raw_zero_signed = Value::Map(vec![
        (cbor_u64(0), raw_zero_body),
        (
            cbor_u64(1),
            cbor_bytes(decoded.signature.as_bytes().as_slice()),
        ),
    ]);
    let raw_zero_signed_cbor = encode_canonical_value_int_keys(&raw_zero_signed).unwrap();
    assert!(SignedDirectorySnapshot::from_canonical_cbor(&raw_zero_signed_cbor).is_err());
}

#[test]
fn directory_display_str_validation_and_decrypt_reject_control_bidi_and_overlong_names() {
    use hogman_dag::{
        MAX_DIRECTORY_DISPLAY_LEN, encrypt_directory_bytes, validate_directory_display_str,
    };

    // Valid printable display names up to 64 chars (including empty default) pass.
    assert!(validate_directory_display_str("display_name", "").is_ok());
    assert!(
        validate_directory_display_str("display_name", &"a".repeat(MAX_DIRECTORY_DISPLAY_LEN))
            .is_ok()
    );
    assert!(validate_directory_display_str("display_name", "Family Photos 2026").is_ok());

    // Over-length (>64 chars), ASCII controls, DEL, C1 controls, and Unicode BiDi controls fail closed.
    let bad_inputs = [
        "a".repeat(MAX_DIRECTORY_DISPLAY_LEN + 1),
        "bad\x00null".to_owned(),
        "bad\x1b[31mred".to_owned(),
        "bad\nline".to_owned(),
        "bad\rreturn".to_owned(),
        "bad\ttab".to_owned(),
        "bad\x7fdel".to_owned(),
        "bad\u{0080}c1".to_owned(),
        "bad\u{009b}csi".to_owned(),
        "bad\u{202e}rlo".to_owned(),
        "bad\u{2066}lri".to_owned(),
        "bad\u{200e}lrm".to_owned(),
        "bad\u{200f}rlm".to_owned(),
        "bad\u{061c}alm".to_owned(),
    ];
    for bad in &bad_inputs {
        assert!(
            validate_directory_display_str("display_name", bad).is_err(),
            "expected validate_directory_display_str to reject {bad:?}"
        );
    }

    // Craft a poisoned encrypted directory using low-level encrypt_directory_bytes and verify
    // decrypt_directory + SignedDirectorySnapshot::verify_and_decrypt BOTH fail closed.
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let host_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let group_id = GroupId([0x44u8; 32]);
    let gmk = Gmk::generate().unwrap();

    let mut poisoned = DirectorySnapshot {
        pen_name: "Safe Pen".to_owned(),
        pen_slug: "myfarm".to_owned(),
        ..Default::default()
    };
    poisoned.shares.insert(
        "app--myfarm".to_owned(),
        ShareDefinition {
            share_slug: "app".to_owned(),
            display_name: "Evil\x1b[2K\rSpoof\u{202e}".to_owned(),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );

    // High-level encrypt_directory and SignedDirectorySnapshot::sign refuse poisoned display strings.
    assert!(encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &poisoned).is_err());
    assert!(SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk, &poisoned).is_err());

    // Low-level encrypted poisoned CBOR MUST be rejected by decrypt_directory and verify_and_decrypt!
    let raw_plain = poisoned.to_canonical_cbor().unwrap();
    let raw_enc = encrypt_directory_bytes(&gmk, &group_id, 1, 1, 1, &owner_pk, &raw_plain).unwrap();
    assert!(
        decrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_pk, &raw_enc).is_err(),
        "decrypt_directory MUST fail closed on poisoned display_name"
    );

    let body = DirectorySnapshotBody {
        group_id,
        owner_epoch: 1,
        gmk_epoch: 1,
        dir_seq: 1,
        author: owner_pk,
        directory: raw_enc,
    };
    let mut msg = Vec::from(hogman_dag::DIRECTORY_SNAPSHOT_SIGNING_CONTEXT);
    msg.extend_from_slice(&body.to_canonical_cbor().unwrap());
    let signed = SignedDirectorySnapshot {
        body,
        signature: owner_sk.sign(&msg),
    };
    assert!(
        signed
            .verify_and_decrypt(&group_id, &owner_pk, 1, 1, &gmk)
            .is_err(),
        "SignedDirectorySnapshot::verify_and_decrypt MUST fail closed on poisoned display_name"
    );
}

#[test]
fn cbor_map_golden_wire_parity() {
    use std::collections::BTreeSet;
    use hogman_dag::acme_proof::{FreshnessAttestation, KeyRotationProof, PenSlugBinding};
    use hogman_dag::crypto::{
        HostShareEntry, HostShareKind, HostSharesPayload, HybridKemPublicKey, StreamProto,
        HybridSealedBox, SigAlg, SignedHostShares, WrappedGmk, X25519SecretKey,
    };
    use hogman_dag::log::{
        AddDeviceOp, CancelDeleteOp, CertGrant, CheckpointBlob, CommitOwnerEkOp, DeletePenOp,
        DeviceRecord, EmitCheckpointOp, GenesisOp, IssueCertGrantOp, LogOp, RaiseAlgFloorOp,
        RelinkOp, RevokeDeviceOp, RevokeGrantOp, RotateOwnerOp, RotateRecoveryKeyOp,
        SelfRevokeDeviceOp, SetDeviceHostOp, SignedLogEntry, UnsignedLogEntry,
    };
    use hogman_dag::pobox::{
        DeviceAddBody, DirectEnvelope, DoorKind, DoorOpenPayload, KnockPayload, MailBody,
        MailScope, OwnerEnvelope, POBOX_VERSION, ShoutEnvelope, SignedMailPayload,
    };
    use hogman_dag::recovery::{EncryptedRecoveryDk, RECOVERY_DK_CIPHERTEXT_LEN};
    use hogman_dag::voucher::SignupAdmissionVoucher;
    use hogman_dag::{GrantId, ML_KEM_768_CT_LEN, PROTOCOL_VERSION, XCHACHA20_NONCE_LEN};

    let owner_sk = Ed25519SecretKey::from_bytes([0x11; 32]);
    let owner_pk = owner_sk.public_key();
    let rec_sk = Ed25519SecretKey::from_bytes([0x22; 32]);
    let rec_pk = rec_sk.public_key();
    let dev_sk = Ed25519SecretKey::from_bytes([0x33; 32]);
    let dev_pk = dev_sk.public_key();
    let dev2_pk = Ed25519SecretKey::from_bytes([0x44; 32]).public_key();
    let group_id = GroupId([0xaa; 32]);
    let grant_id = GrantId([0xbb; 16]);
    let entry_hash_val = EntryHash([0xcc; 32]);
    let key_commit = KeyCommit([0xdd; 32]);
    let sig = Ed25519Signature([0xee; 64]);

    let x25519_pk = X25519SecretKey::from_bytes([0x55; 32])
        .unwrap()
        .public_key()
        .unwrap();
    let ek = HybridKemPublicKey {
        wrap_alg: WrapAlg::X25519MlKem768,
        ek_x25519: x25519_pk,
        ek_mlkem: MlKem768EncapsulationKey([0x01; ML_KEM_768_EK_LEN]),
    };
    ek.validate().expect("deterministic HybridKemPublicKey valid");

    let wrapped_gmk = WrappedGmk {
        wrap_alg: WrapAlg::X25519MlKem768,
        ct_mlkem: [0x21; ML_KEM_768_CT_LEN],
        eph_x25519_pk: x25519_pk,
        nonce: [0x22; XCHACHA20_NONCE_LEN],
        ciphertext: [0x23; 48],
    };
    let enc_dir = hogman_dag::crypto::EncryptedDirectory {
        nonce: [0x24; XCHACHA20_NONCE_LEN],
        ciphertext: vec![0x25; 64],
    };
    let enc_rec_dk = EncryptedRecoveryDk {
        nonce: [0x26; XCHACHA20_NONCE_LEN],
        ciphertext: vec![0x27; RECOVERY_DK_CIPHERTEXT_LEN],
    };
    let freshness = FreshnessAttestation {
        group_id,
        owner_epoch: 1,
        recovery_epoch: 1,
        head_seq: 0,
        head_hash: [0u8; 32],
        issued_at_unix: 1_750_000_000,
        expires_at_unix: 1_750_086_400,
        sig_alg: SigAlg::Ed25519,
        signature: vec![0x28; 64],
    };
    let binding = PenSlugBinding {
        group_id,
        owner_epoch: 1,
        pen_slug: "myfarm".to_owned(),
        sig_alg: SigAlg::Ed25519,
        signature: vec![0x29; 64],
    };
    let rot_owner_proof = KeyRotationProof::Owner {
        owner_epoch: 2,
        new_pk_owner: dev2_pk,
        recovery_sig: sig,
    };
    let rot_rec_proof = KeyRotationProof::Recovery {
        owner_epoch: 2,
        recovery_epoch: 2,
        new_pk_recovery: dev_pk,
        owner_sig: sig,
        old_recovery_sig: sig,
    };
    let dev_pop = sign_device_pop(&dev_sk, &group_id, &ek).unwrap();

    let cert_grant = CertGrant {
        grant_id,
        host_pubkey: dev_pk,
        issuer_pubkey: owner_pk,
        owner_epoch: 1,
        ns1_grant_sig: sig,
        expires_at_unix: 1_800_000_000,
    };
    let dev_rec = DeviceRecord {
        device_pubkey: dev_pk,
        key_alg: SigAlg::Ed25519,
        ek: ek.clone(),
        is_host: true,
    };
    let wrap_blob_key = WrapBlobKey::new(group_id, 1, 2, dev_pk);
    let rev_ack_body = RevocationAckBody {
        group_id,
        host_pubkey: dev_pk,
        owner_epoch: 1,
        acked_seq: 5,
        acked_entry_hash: entry_hash_val,
        timestamp_unix: 1_750_000_000,
    };
    let rev_ack = RevocationAck {
        body: rev_ack_body.clone(),
        signature: sig,
    };

    let unsigned_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: entry_hash_val,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: Some(rec_pk),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: entry_hash_val,
        }),
    };
    let signed_entry = SignedLogEntry {
        body: unsigned_entry.clone(),
        signature: sig,
        co_signature: Some(sig),
    };

    let mut active_devices = BTreeMap::new();
    active_devices.insert(dev_pk, dev_rec.clone());
    let mut revoked_pubkeys = BTreeSet::new();
    revoked_pubkeys.insert(dev2_pk);
    let mut active_grants = BTreeMap::new();
    active_grants.insert(grant_id, cert_grant.clone());
    let mut revoked_grants = BTreeSet::new();
    revoked_grants.insert(GrantId([0xbc; 16]));
    let checkpoint_blob = CheckpointBlob {
        group_id,
        seq: 10,
        prev_hash: entry_hash_val,
        owner_epoch: 2,
        recovery_epoch: 2,
        pk_owner: owner_pk,
        owner_key_alg: SigAlg::Ed25519,
        pk_recovery: rec_pk,
        recovery_key_alg: SigAlg::Ed25519,
        ek_recovery: ek.clone(),
        min_sig_alg: SigAlg::Ed25519,
        min_wrap_alg: WrapAlg::X25519MlKem768,
        gmk_epoch: 3,
        key_commit,
        active_devices,
        revoked_pubkeys: revoked_pubkeys.clone(),
        active_grants,
        revoked_grants,
        genesis_pk_owner: owner_pk,
        genesis_pk_recovery: rec_pk,
        key_rotations: vec![rot_owner_proof.clone(), rot_rec_proof.clone()],
        genesis_hash: entry_hash_val,
        last_spine_seq: 1,
        last_spine_hash: entry_hash_val,
        prev_checkpoint_seq: Some(5),
        prev_checkpoint_hash: Some(entry_hash_val),
        prefix_chain_hash: entry_hash_val,
        freshness_attestation: freshness.clone(),
        owner_ek_hash: Some([0x77; 32]),
    };

    let member_profile_some = MemberProfile {
        handle: "alice".to_owned(),
        device_name: "laptop".to_owned(),
        member_id: Some([0x12; 16]),
    };
    let member_profile_none = MemberProfile {
        handle: "bob".to_owned(),
        device_name: "desktop".to_owned(),
        member_id: None,
    };
    let share_def = ShareDefinition {
        share_slug: "app".to_owned(),
        display_name: "My App".to_owned(),
        host_pubkey: dev_pk,
        grant_id: Some(grant_id),
    };
    let mut dir_members = BTreeMap::new();
    dir_members.insert(dev_pk, member_profile_some.clone());
    let mut dir_shares = BTreeMap::new();
    dir_shares.insert("app".to_owned(), share_def.clone());
    let mut retired_handles = BTreeMap::new();
    retired_handles.insert("carol".to_owned(), [0x13; 16]);
    let dir_snap = DirectorySnapshot {
        pen_name: "Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        members: dir_members,
        shares: dir_shares,
        pen_slug_binding: Some(binding.clone()),
        allowed_relay_urls: vec!["https://relay.example.com".to_owned()],
        owner_ek: Some(ek.clone()),
        retired_handles,
        handles_exhausted_at_unix: Some(1_750_000_000),
        members_can_host: false,
    };
    let dir_snap_body = DirectorySnapshotBody {
        group_id,
        owner_epoch: 1,
        gmk_epoch: 1,
        dir_seq: 1,
        author: owner_pk,
        directory: enc_dir.clone(),
    };
    let signed_dir_snap = SignedDirectorySnapshot {
        body: dir_snap_body.clone(),
        signature: sig,
    };

    let host_share_stream = HostShareEntry {
        slug: "ssh-box".to_owned(),
        kind: HostShareKind::Stream,
        display_name: Some("SSH".to_owned()),
        stream_proto: None,
        default_port: Some(2222),
        stream_http_identity: true,
        stream_allow_relay: true,
    };
    let host_share_udp_stream = HostShareEntry {
        slug: "mc1".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: Some(StreamProto::TcpUdp),
        default_port: Some(25565),
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    let host_shares_payload = HostSharesPayload {
        group_id,
        host_pubkey: dev_pk,
        gmk_epoch: 1,
        shares_seq: 2,
        shares: vec![host_share_udp_stream.clone(), host_share_stream.clone()],
    };
    let signed_host_shares = SignedHostShares {
        version: hogman_dag::crypto::HOST_SHARES_VERSION_V1,
        group_id,
        host_pubkey: dev_pk,
        gmk_epoch: 1,
        shares_seq: 2,
        nonce: [0x31; XCHACHA20_NONCE_LEN],
        ciphertext: vec![0x32; 64],
        signature: sig,
    };

    let sealed_box = HybridSealedBox {
        wrap_alg: WrapAlg::X25519MlKem768,
        ct_mlkem: [0x41; ML_KEM_768_CT_LEN],
        eph_x25519_pk: x25519_pk,
        nonce: [0x42; XCHACHA20_NONCE_LEN],
        ciphertext: vec![0x43; 4096 + 16],
    };

    let mut door_open = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id: [0x51; 16],
        group_id,
        genesis_hash: entry_hash_val,
        owner_epoch: 2,
        pk_owner: owner_pk,
        genesis_pk_owner: Some(rec_pk),
        owner_ek_hash: Some([0x52; 32]),
        pen_slug: "myfarm".to_owned(),
        pen_apex: "hogman.test".to_owned(),
        relay_urls: vec!["https://relay.example.com".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: owner_pk,
        door_ek: ek.clone(),
        opened_at_unix: 1_750_000_000,
        expires_at_unix: 1_750_003_600,
        max_drops: 10,
        sig,
    };
    door_open.sign(&owner_sk).unwrap();

    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: [0x51; 16],
        group_id,
        opener_pubkey: owner_pk,
        pk_device: dev_pk,
        device_key_alg: SigAlg::Ed25519,
        ek_device: ek.clone(),
        device_pop: dev_pop,
        handle: "alice".to_owned(),
        device_name: "laptop".to_owned(),
        wants_host: false,
        sent_at_unix: 1_750_000_100,
        sig,
    };
    knock.sign(&dev_sk).unwrap();
    let device_add_body = DeviceAddBody {
        knock_payload: knock.clone(),
    };

    let mut signed_mail = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x61; 16],
        sent_at_unix: 1_750_000_200,
        sender_pubkey: dev_pk,
        scope: MailScope::Direct {
            recipient_device_pubkey: owner_pk,
        },
        body: MailBody::TextMessage("hello".to_owned()),
        sig,
    };
    signed_mail.sign(&dev_sk).unwrap();

    let direct_env = DirectEnvelope {
        group_id,
        msg_id: [0x61; 16],
        sender_device_pubkey: dev_pk,
        recipient_device_pubkey: owner_pk,
        sealed: sealed_box.clone(),
    };
    let owner_env = OwnerEnvelope {
        group_id,
        owner_epoch: 1,
        msg_id: [0x62; 16],
        sender_device_pubkey: dev_pk,
        sealed: sealed_box.clone(),
    };
    let shout_env = ShoutEnvelope {
        group_id,
        gmk_epoch: 1,
        pinned: true,
        msg_id: [0x63; 16],
        sender_pubkey: owner_pk,
        nonce: [0x64; XCHACHA20_NONCE_LEN],
        ciphertext: vec![0x65; 4096 + 16],
    };

    let voucher = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: group_id.to_hex(),
        pen_slug: "myfarm".to_owned(),
        tier: "paid".to_owned(),
        issued_at: 1_750_000_000,
        expires_at: 1_750_003_600,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: hex::encode([0x71u8; 64]),
    };

    let log_ops: Vec<(&str, LogOp)> = vec![
        (
            "LogOp::Genesis",
            LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: owner_pk,
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_pk,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: ek.clone(),
                enc_dk_recovery: enc_rec_dk.clone(),
                initial_device_pubkey: dev_pk,
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: ek.clone(),
                initial_device_pop: dev_pop,
                initial_device_is_host: true,
                initial_device_wrap: wrapped_gmk.clone(),
                recovery_wrap: wrapped_gmk.clone(),
                key_commit,
                directory: enc_dir.clone(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: freshness.clone(),
                owner_ek_hash: Some([0x78; 32]),
            })),
        ),
        (
            "LogOp::AddDevice",
            LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: dev_pk,
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek.clone(),
                device_pop: dev_pop,
                is_host: false,
                device_wrap: wrapped_gmk.clone(),
            })),
        ),
        (
            "LogOp::RevokeDevice",
            LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: dev_pk,
                gmk_epoch: 2,
                key_commit,
                recovery_wrap: wrapped_gmk.clone(),
                directory: enc_dir.clone(),
                additional_device_pubkeys: revoked_pubkeys.clone(),
            })),
        ),
        (
            "LogOp::Relink",
            LogOp::Relink(Box::new(RelinkOp {
                old_device_pubkey: dev2_pk,
                new_device_pubkey: dev_pk,
                new_device_key_alg: SigAlg::Ed25519,
                new_device_ek: ek.clone(),
                new_device_pop: dev_pop,
                is_host: true,
                gmk_epoch: 2,
                key_commit,
                recovery_wrap: wrapped_gmk.clone(),
                directory: enc_dir.clone(),
            })),
        ),
        (
            "LogOp::IssueCertGrant",
            LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: dev_pk,
                expires_at_unix: 1_800_000_000,
                ns1_grant_sig: sig,
            }),
        ),
        (
            "LogOp::RevokeGrant",
            LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
        ),
        (
            "LogOp::EmitCheckpoint",
            LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: entry_hash_val,
            }),
        ),
        (
            "LogOp::RaiseAlgFloor",
            LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
                new_min_sig_alg: SigAlg::Ed25519,
                new_min_wrap_alg: WrapAlg::X25519MlKem768,
            }),
        ),
        (
            "LogOp::RotateOwner",
            LogOp::RotateOwner(Box::new(RotateOwnerOp {
                new_owner_epoch: 2,
                pk_owner_new: dev2_pk,
                pk_owner_new_alg: SigAlg::Ed25519,
                revoked_device_pubkeys: revoked_pubkeys.clone(),
                gmk_epoch: 2,
                key_commit,
                recovery_wrap: wrapped_gmk.clone(),
                directory: enc_dir.clone(),
                ns1_rotate_sig: sig,
                freshness_attestation: freshness.clone(),
                owner_ek_hash: Some([0x79; 32]),
            })),
        ),
        (
            "LogOp::RotateRecoveryKey",
            LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
                new_recovery_epoch: 2,
                pk_recovery_new: dev2_pk,
                pk_recovery_new_alg: SigAlg::Ed25519,
                ek_recovery_new: ek.clone(),
                enc_dk_recovery_new: enc_rec_dk.clone(),
                gmk_epoch: 2,
                key_commit,
                recovery_wrap: wrapped_gmk.clone(),
                directory: enc_dir.clone(),
                ns1_recovery_rotate_owner_sig: sig,
                ns1_recovery_rotate_old_sig: sig,
                freshness_attestation: freshness.clone(),
            })),
        ),
        (
            "LogOp::SetDeviceHost",
            LogOp::SetDeviceHost(SetDeviceHostOp {
                device_pubkey: dev_pk,
                is_host: false,
            }),
        ),
        (
            "LogOp::CommitOwnerEk",
            LogOp::CommitOwnerEk(CommitOwnerEkOp {
                owner_ek_hash: [0x7a; 32],
            }),
        ),
        (
            "LogOp::DeletePen",
            LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_750_000_000,
            }),
        ),
        (
            "LogOp::CancelDelete",
            LogOp::CancelDelete(CancelDeleteOp { delete_seq: 3 }),
        ),
        (
            "LogOp::SelfRevokeDevice",
            LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: dev_pk,
            }),
        ),
    ];

    fn capture<'a, T: CanonicalCbor + PartialEq + std::fmt::Debug>(
        name: &'a str,
        val: &T,
    ) -> (&'a str, usize, String) {
        let bytes = val.to_canonical_cbor().expect(name);
        let decoded = T::from_canonical_cbor(&bytes).expect(name);
        assert_eq!(&decoded, val, "round-trip mismatch for {name}");
        (name, bytes.len(), blake3::hash(&bytes).to_hex().to_string())
    }

    let mut actual = vec![
        capture("WrapBlobKey", &wrap_blob_key),
        capture("CertGrant", &cert_grant),
        capture("DeviceRecord", &dev_rec),
        capture("RevocationAckBody", &rev_ack_body),
        capture("RevocationAck", &rev_ack),
        capture("UnsignedLogEntry", &unsigned_entry),
        capture("SignedLogEntry", &signed_entry),
        capture("CheckpointBlob", &checkpoint_blob),
        capture("HybridKemPublicKey", &ek),
        capture("WrappedGmk", &wrapped_gmk),
        capture("HybridSealedBox", &sealed_box),
        capture("MemberProfile(some)", &member_profile_some),
        capture("MemberProfile(none)", &member_profile_none),
        capture("ShareDefinition", &share_def),
        capture("DirectorySnapshot", &dir_snap),
        capture("EncryptedDirectory", &enc_dir),
        capture("DirectorySnapshotBody", &dir_snap_body),
        capture("SignedDirectorySnapshot", &signed_dir_snap),
        capture("HostShareEntry(stream)", &host_share_stream),
        capture("HostShareEntry(stream_udp)", &host_share_udp_stream),
        capture("HostSharesPayload", &host_shares_payload),
        capture("SignedHostShares", &signed_host_shares),
        capture("EncryptedRecoveryDk", &enc_rec_dk),
        capture("FreshnessAttestation", &freshness),
        capture("PenSlugBinding", &binding),
        capture("KeyRotationProof::Owner", &rot_owner_proof),
        capture("KeyRotationProof::Recovery", &rot_rec_proof),
        capture("DoorOpenPayload", &door_open),
        capture("KnockPayload", &knock),
        capture("DeviceAddBody", &device_add_body),
        capture(
            "MailScope::Direct",
            &MailScope::Direct {
                recipient_device_pubkey: owner_pk,
            },
        ),
        capture("MailScope::Owner", &MailScope::Owner { owner_epoch: 2 }),
        capture(
            "MailScope::Shout",
            &MailScope::Shout {
                gmk_epoch: 3,
                pinned: true,
            },
        ),
        capture("MailBody::Text", &MailBody::TextMessage("hi".to_owned())),
        capture("MailBody::Secret", &MailBody::SecretDrop(vec![1, 2, 3])),
        capture("MailBody::Agent", &MailBody::AgentResult(vec![4, 5])),
        capture(
            "MailBody::DeviceAdd",
            &MailBody::DeviceAddRequest(Box::new(device_add_body.clone())),
        ),
        capture("MailBody::SendOffer", &MailBody::SendOffer(vec![6, 7])),
        capture("MailBody::SendDecision", &MailBody::SendDecision(vec![8])),
        capture("SignedMailPayload", &signed_mail),
        capture("DirectEnvelope", &direct_env),
        capture("OwnerEnvelope", &owner_env),
        capture("ShoutEnvelope", &shout_env),
    ];
    for (name, op) in &log_ops {
        actual.push(capture(name, op));
    }
    let knock_unsigned = knock.canonical_cbor_without_sig().unwrap();
    actual.push((
        "KnockPayload::unsigned",
        knock_unsigned.len(),
        blake3::hash(&knock_unsigned).to_hex().to_string(),
    ));
    let voucher_cbor = encode_canonical(&voucher).unwrap();
    actual.push((
        "SignupAdmissionVoucher",
        voucher_cbor.len(),
        blake3::hash(&voucher_cbor).to_hex().to_string(),
    ));

    let expected: &[(&str, usize, &str)] = &[
        ("WrapBlobKey", 75, "3383855d7efba8c0049a92621b43dc79821ef199d7bf5b1821131bb0987d87d6"),
        ("CertGrant", 164, "be7280e65dbe83266940a7f929bd3770799fc52b6707067756cece09d05ef872"),
        ("DeviceRecord", 1267, "e40704de5d0b8df7512391d4267f8bc1996e2bfbbc9bb0f3d263625461cc58bb"),
        ("RevocationAckBody", 116, "6e5fe1879f811cf0a60fc68a15705bb5bb8d5845d11544b5c4ca35bb4bbce05f"),
        ("RevocationAck", 185, "f82c6ed92030a30aa915ff07ce319dcc1a69633e11f07e3cd2e253ac0d7149ef"),
        ("UnsignedLogEntry", 192, "ce93c97e9de36640a11628b04f514e61efa91ac88fe187b9bc2df0fec473e4ef"),
        ("SignedLogEntry", 328, "b66efa062441dfa03cbf58eb3b4d118704e250c97d5662e6c02eea32e2cc6357"),
        ("CheckpointBlob", 3608, "d35b3710dff24c139727a8c3bd77ff042f05bcc14975e912fa480a825b3aec10"),
        ("HybridKemPublicKey", 1226, "ac457c8e3be1d6d465419cfe6be7ea682b81070c9dfc49c3ed5ae6afe01e754d"),
        ("WrappedGmk", 1208, "625319e5601c91d48ad969e66b919ed3918cf148c2a8f52a996ad0d2f4bf86f7"),
        ("HybridSealedBox", 5273, "001b5aef153687fa6e085785137359ca4bb9611cf318b3ee6f17bb8ea1a6e3d6"),
        ("MemberProfile(some)", 34, "8d945f3862a584586d993761a458013bc6ac1de10a2a8854cf23f9ca9be63fec"),
        ("MemberProfile(none)", 15, "1cba3929e4d53a1d51503f8b478c454d4e38416d46da568ed8c7d37c2fef37ce"),
        ("ShareDefinition", 67, "fe521127027f171c03a3915c0e2f0e659f4f45ea5d2ad7fd3806b5e528bf557f"),
        ("DirectorySnapshot", 1572, "a87f878fdba9cebdc72c073ebe604bd78a25e72f79c6257632ae3ec3e88b82b9"),
        ("EncryptedDirectory", 95, "7d493af4980bbf270895d4f312208c7cc1917213e4c8651ba74a596e0eb87590"),
        ("DirectorySnapshotBody", 173, "4b583087e558d6ac131fa274772e5e89d4ea27371ad3f3e6bcf960969a144891"),
        ("SignedDirectorySnapshot", 242, "56bc07493cdd42fe284488851ae9e4a6ccb015bff17cf3472395286cf2607e7f"),
        ("HostShareEntry(stream)", 25, "cdbb54412a455f4c4d0b4c270d1309e77d908444455099164f120e0758bdc918"),
        ("HostShareEntry(stream_udp)", 14, "7922ea0428a6748a36917403f08d429b305c648b950860283e8ac67b44c03abd"),
        ("HostSharesPayload", 116, "5517bf9fe09025af0a26698c8407e168dcb1e3280f593d6556735f92e232e775"),
        ("SignedHostShares", 238, "4a6b358493f6f8d5b866e8ac04e5496df488918b895b8b00215e977d446107d0"),
        ("EncryptedRecoveryDk", 3696, "bcf6e58c99fe5a4e9a5f2604bb5223ae71fedae33bcc336c8155b865b2d7268c"),
        ("FreshnessAttestation", 158, "8e903c09187d783563f1e4f0ce816908b5aa90212f7911cf63bd7fd3c52aa667"),
        ("PenSlugBinding", 115, "7498133acecaef51d36c578285e9d20f55143acbdb8910f637d83b03207f33c7"),
        ("KeyRotationProof::Owner", 107, "c8a7af4b92f8cfefe857af29d3f4d46a91a2ef31c095ffa5da3ec9c98090d1e0"),
        ("KeyRotationProof::Recovery", 176, "9361b8f317a791efb141e1c16a9b279720f0d0801de4bc8dfca4c5228d45a65c"),
        ("DoorOpenPayload", 1593, "c6fc2bae738cdc2e091e3697c7f1b114ac2db279454e965e655a2c20b6b9fede"),
        ("KnockPayload", 1512, "187bb7d1af7e3fb1283e6a1e98c73db51927615c588fa4c0217c3b4780636271"),
        ("DeviceAddBody", 1514, "fedab509d812539f8b2ee3f0c266dfb641444776018d4ba838ddffc0aece6d82"),
        ("MailScope::Direct", 38, "9a59d6c74bbfea74e9d39add8c67ce48236729bb9dac322315f604367c9ee79f"),
        ("MailScope::Owner", 5, "75c77f718b9009fdfa99099b7638f8fe0f0c47142e22ec1725d27c06999b7c63"),
        ("MailScope::Shout", 7, "5b0dca5fcfc8db4cfa0e25c07b702f53a969ed2533346b3e5c1c2fa74898976f"),
        ("MailBody::Text", 7, "94404d0c064943245579a8b03696f9acedd6c08ad817ea84e4310ce16ccc52e0"),
        ("MailBody::Secret", 8, "c5b4c22f7d422e5b29df36c34b46031806abc935e196cc164948e20f9b8191db"),
        ("MailBody::Agent", 7, "4f9bb2ccfa5aae549f0be5481c71f4156110a86096daf3ae3bc08c38796863b0"),
        ("MailBody::DeviceAdd", 1518, "cd8e1a0ca3c86783847ba894e77f6287e4fbda67c36f6fab682ca086398238c3"),
        ("MailBody::SendOffer", 7, "ecfc2a4caf69a621344053158ecc045233aea848be0397c6362c47648028c53e"),
        ("MailBody::SendDecision", 6, "4d113cc720aed8f9b50545e462f4d3b9566c1d0a42a335663ee4b986cc00a476"),
        ("SignedMailPayload", 214, "a0a598b529cbe46a1609c0be15a6b6a5f3f8681e6080e5a00f7db2fb751137cb"),
        ("DirectEnvelope", 5398, "e78fde6f8f075115d2118e6af850aa8718b68feedcac54ff9a331032e28b85ad"),
        ("OwnerEnvelope", 5365, "500e9818cd12cb1a156c3c9f47f22bc7b99b05c38783b4116d8285628d080328"),
        ("ShoutEnvelope", 4236, "99876fc654cb238fbfef912cc39f2e5ce5ad759d610a51d98e086767a15e9113"),
        ("LogOp::Genesis", 9081, "5b00a63517025085eceeec9857aeaa1cd456793f9584634b03fe890459a6eebd"),
        ("LogOp::AddDevice", 2545, "e9d9399f97581879d1f696b24797b3b3bc23cda66bf66a89b6b4844256990502"),
        ("LogOp::RevokeDevice", 1416, "96a1cbeafe4c6139f6c71fd9e71670313492ba5c4f30a72a3e1d074d677b65c3"),
        ("LogOp::Relink", 2713, "48f6b13a0a34544e2e885310fdbe2d587752a448b632f2e1e3349b5e9247005b"),
        ("LogOp::IssueCertGrant", 129, "267329bcae9a44580babeaf9e4beaf9bce49c54da38e242621c877eb01ed2c18"),
        ("LogOp::RevokeGrant", 21, "657f630b60e6860f922424b1b8a7f6c2698fc64768a8c185c11fb5e93308eddf"),
        ("LogOp::EmitCheckpoint", 38, "9398d851fc33dff8c66aea10c8eec5527ff5f4717973a31695484ee3946a96ca"),
        ("LogOp::RaiseAlgFloor", 7, "f8e914b9cb284ca0e2c7958af0db999f5b8351b457a9b6f27315b127db3d77ec"),
        ("LogOp::RotateOwner", 1681, "da29fe6a6c76ad4349b913a52cbec237d2578e737ed100e880ff333fdcb34c5c"),
        ("LogOp::RotateRecoveryKey", 6601, "5b244e44a658390be7ab5d379ae5ecdfdda67cdde6ad8b8c3c143def550b43a2"),
        ("LogOp::SetDeviceHost", 40, "1884795b5fbfb42dd6e6b788a7711dbcebf88688f48d946db8a052fff34055d4"),
        ("LogOp::CommitOwnerEk", 38, "cde9415275c00e7d6bf191cfc41753d29b0e776fced6cf42d1878f8d5ccf6c6f"),
        ("LogOp::DeletePen", 9, "c4abab4068fd92e3e95baa63bf0fc5faff780fc57336dcc043d066a363e6ea3a"),
        ("LogOp::CancelDelete", 5, "e120765cc5e1ff7dc937bb6ddf5176a228ee14ad35f60c8f5da667e34f9ecd76"),
        ("LogOp::SelfRevokeDevice", 38, "b49f8f8011e91c3cd3b40eb8e1ff191c5ad48811df5fb1563f9c5bff95ee6756"),
        ("KnockPayload::unsigned", 1445, "c4d406f5c22d0bd194238f28212d8b5da88b8c0c41e01459f45b0d6ca50a6fb9"),
        ("SignupAdmissionVoucher", 328, "3179aa41cd88eafc8f12aa111da59820e75e26a4ee3ca498047ef01fdff9ced3"),
    ];

    assert_eq!(actual.len(), expected.len());
    for ((name, len, hash), &(exp_name, exp_len, exp_hash)) in actual.iter().zip(expected.iter()) {
        assert_eq!(*name, exp_name);
        assert_eq!(*len, exp_len, "canonical CBOR byte length drift for {name}");
        assert_eq!(
            hash.as_str(),
            exp_hash,
            "canonical CBOR RFC 8949 wire byte drift for {name}"
        );
    }
    // Also verify all 3 signed PO Box payloads verify their signatures cleanly.
    door_open.verify().expect("DoorOpenPayload verify");
    knock.verify().expect("KnockPayload verify");
    signed_mail.verify().expect("SignedMailPayload verify");
}
