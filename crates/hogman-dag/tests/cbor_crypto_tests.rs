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
    MemberProfile, MlKem768EncapsulationKey, MlKem768KeyPair, ScopeSalt, ShareDefinition,
    SignedDirectorySnapshot, SubPenId, SubPenProfile, WrapAlg, X25519PublicKey, compute_key_commit,
    decrypt_directory, derive_pen_transport_key, encrypt_directory, sign_device_pop, unwrap_gmk,
    validate_mlkem_ek, validate_x25519_public_key, verify_device_pop, wrap_gmk,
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

    let subpen_id = SubPenId::generate().unwrap();
    let mut members = BTreeMap::new();
    members.insert(
        author_pk,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "laptop".to_owned(),
        },
    );
    let mut subpens = BTreeMap::new();
    subpens.insert(
        subpen_id,
        SubPenProfile {
            name: "Family Media".to_owned(),
            slug: "family".to_owned(),
            scope_salt: ScopeSalt::generate().unwrap(),
        },
    );
    let mut shares = BTreeMap::new();
    shares.insert(
        "media".to_owned(),
        ShareDefinition {
            share_slug: "media".to_owned(),
            display_name: "Media Server".to_owned(),
            subpen_id: Some(subpen_id),
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    let snapshot = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members,
        subpens,
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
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
            subpen_id: None,
            host_pubkey: host_pk,
            grant_id: None,
        },
    );
    let snapshot = DirectorySnapshot {
        pen_name: "My Farm".to_owned(),
        pen_slug: "myfarm".to_owned(),
        members: BTreeMap::new(),
        subpens: BTreeMap::new(),
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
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
            subpen_id: None,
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
