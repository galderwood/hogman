//! Unit & security tests for shared fixed-bucket AEAD padding and the GMK-encrypted,
//! host-signed [`SignedHostShares`] protocol (`#4393`, `#4395`, `#4417`, `#4419`, `#4420`).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, cbor_bytes, cbor_text, cbor_u16, cbor_u64,
    decode_canonical_value_int_keys, encode_canonical_value_int_keys,
};
use hogman_dag::{
    Ed25519SecretKey, Gmk, GroupId, HOST_SHARES_AAD_DOMAIN, HOST_SHARES_MAX_BYTES,
    HOST_SHARES_MAX_ENTRIES, HOST_SHARES_MIN_GAME_PORT, HOST_SHARES_PAD_BUCKETS,
    HOST_SHARES_SIGNING_CONTEXT, HOST_SHARES_VERSION_V1, HostShareEntry, HostShareKind,
    HostSharesPayload, SignedHostShares, StreamProto, derive_host_shares_key,
    encrypt_and_sign_host_shares, pad_to_buckets, unpad_from_buckets,
    verify_and_decrypt_host_shares,
};

#[test]
fn bucket_padding_exact_boundaries_minimal_canonical_and_fail_closed_checks() {
    let buckets = &[16, 32, 64];

    // Empty plaintext -> 4 + 0 = 4 <= 16 -> bucket 16.
    let p0 = pad_to_buckets(&[], buckets).unwrap();
    assert_eq!(p0.len(), 16);
    assert_eq!(&p0[..4], &0u32.to_be_bytes());
    assert!(p0[4..].iter().all(|&b| b == 0));
    assert_eq!(unpad_from_buckets(&p0, buckets).unwrap(), Vec::<u8>::new());

    // Exact fit in smallest bucket: 4 + 12 = 16 -> bucket 16.
    let data12 = vec![0xAB; 12];
    let p12 = pad_to_buckets(&data12, buckets).unwrap();
    assert_eq!(p12.len(), 16);
    assert_eq!(unpad_from_buckets(&p12, buckets).unwrap(), data12);

    // 1 byte over smallest bucket: 4 + 13 = 17 -> bucket 32.
    let data13 = vec![0xCD; 13];
    let p13 = pad_to_buckets(&data13, buckets).unwrap();
    assert_eq!(p13.len(), 32);
    assert_eq!(unpad_from_buckets(&p13, buckets).unwrap(), data13);

    // Exact fit in largest bucket: 4 + 60 = 64 -> bucket 64.
    let data60 = vec![0xEF; 60];
    let p60 = pad_to_buckets(&data60, buckets).unwrap();
    assert_eq!(p60.len(), 64);
    assert_eq!(unpad_from_buckets(&p60, buckets).unwrap(), data60);

    // Exceeds largest bucket: 4 + 61 = 65 > 64 -> rejected fail-closed!
    assert!(pad_to_buckets(&[0x11; 61], buckets).is_err());

    // Invalid bucket tables rejected on both pad & unpad.
    assert!(pad_to_buckets(b"hi", &[]).is_err());
    assert!(pad_to_buckets(b"hi", &[3]).is_err());
    assert!(pad_to_buckets(b"hi", &[32, 32]).is_err());
    assert!(pad_to_buckets(b"hi", &[32, 16]).is_err());
    assert!(unpad_from_buckets(&p0, &[]).is_err());
    assert!(unpad_from_buckets(&p0, &[32, 16]).is_err());

    // Non-member padded length rejected.
    let mut wrong_len = p0.clone();
    wrong_len.push(0);
    assert!(unpad_from_buckets(&wrong_len, buckets).is_err());
    assert!(unpad_from_buckets(&[0u8; 4], buckets).is_err());

    // Declared length exceeding bucket payload capacity rejected.
    let mut overflow_len = vec![0u8; 16];
    overflow_len[..4].copy_from_slice(&13u32.to_be_bytes());
    assert!(unpad_from_buckets(&overflow_len, buckets).is_err());
    let mut huge_len = vec![0u8; 16];
    huge_len[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(unpad_from_buckets(&huge_len, buckets).is_err());

    // Non-minimal bucket rejected (12 bytes fits in 16, must NOT be accepted in 32!).
    let mut non_minimal = vec![0u8; 32];
    non_minimal[..4].copy_from_slice(&12u32.to_be_bytes());
    non_minimal[4..16].copy_from_slice(&data12);
    assert!(
        unpad_from_buckets(&non_minimal, buckets).is_err(),
        "non-minimal bucket encoding must be rejected"
    );

    // Non-zero trailing padding byte (first, middle, or last) MUST fail closed!
    for pos in [17usize, 24, 31] {
        let mut dirty = p13.clone();
        dirty[pos] = 0x01;
        assert!(
            unpad_from_buckets(&dirty, buckets).is_err(),
            "non-zero padding byte at index {pos} must be rejected"
        );
    }
}

fn sample_payload(group_id: GroupId, host_sk: &Ed25519SecretKey) -> HostSharesPayload {
    HostSharesPayload {
        group_id,
        host_pubkey: host_sk.public_key(),
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![
            HostShareEntry {
                slug: "files".to_owned(),
                kind: HostShareKind::Folder,
                display_name: Some("Shared Photos".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "mc-server".to_owned(),
                kind: HostShareKind::Stream,
                display_name: Some("Survival World".to_owned()),
                stream_proto: None,
                default_port: Some(25565),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "valheim".to_owned(),
                kind: HostShareKind::Stream,
                display_name: None,
                stream_proto: Some(StreamProto::TcpUdp),
                default_port: Some(HOST_SHARES_MIN_GAME_PORT),
                stream_http_identity: false,
                stream_allow_relay: false,
            },
            HostShareEntry {
                slug: "web".to_owned(),
                kind: HostShareKind::Web,
                display_name: Some("Home Dashboard".to_owned()),
                stream_proto: None,
                default_port: None,
                stream_http_identity: false,
                stream_allow_relay: false,
            },
        ],
    }
}

#[test]
fn signed_host_shares_roundtrip_length_hiding_and_domain_separation() {
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();

    // AEAD key is strictly domain-separated from raw GMK and across group_ids.
    let derived_key = derive_host_shares_key(&gmk, &group_id);
    assert_ne!(&derived_key, gmk.as_bytes());
    let other_gid = GroupId::generate().unwrap();
    assert_ne!(derived_key, derive_host_shares_key(&gmk, &other_gid));

    let payload = sample_payload(group_id, &host_sk);
    let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();

    // Registry-blind verification succeeds without GMK.
    signed.verify_signature_only().unwrap();

    // Canonical CBOR roundtrip stays <= 32 KiB and hides plaintext share slugs/names.
    let cbor = signed.to_canonical_cbor().unwrap();
    assert!(cbor.len() <= HOST_SHARES_MAX_BYTES);
    for secret_word in [
        b"files".as_slice(),
        b"Shared Photos",
        b"mc-server",
        b"Survival World",
    ] {
        assert!(
            !cbor.windows(secret_word.len()).any(|w| w == secret_word),
            "SignedHostShares CBOR leaked plaintext bytes"
        );
    }

    let decoded = SignedHostShares::from_canonical_cbor(&cbor).unwrap();
    assert_eq!(decoded, signed);
    let decrypted = verify_and_decrypt_host_shares(&gmk, &group_id, &host_pk, &decoded).unwrap();
    assert_eq!(decrypted, payload);

    // Different payload sizes within the same 512B bucket yield IDENTICAL ciphertext & CBOR lengths!
    let tiny_payload = HostSharesPayload {
        group_id,
        host_pubkey: host_pk,
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![],
    };
    let signed_tiny = encrypt_and_sign_host_shares(&gmk, &host_sk, &tiny_payload).unwrap();
    assert_eq!(signed.ciphertext.len(), HOST_SHARES_PAD_BUCKETS[0] + 16);
    assert_eq!(signed.ciphertext.len(), signed_tiny.ciphertext.len());
    assert_eq!(
        signed.to_canonical_cbor().unwrap().len(),
        signed_tiny.to_canonical_cbor().unwrap().len()
    );
}

#[test]
fn signed_host_shares_rejects_wrong_keys_tampering_swapped_headers_and_oversized() {
    let gmk = Gmk::generate().unwrap();
    let wrong_gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let wrong_group_id = GroupId::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let other_sk = Ed25519SecretKey::generate().unwrap();
    let other_pk = other_sk.public_key();

    let payload = sample_payload(group_id, &host_sk);

    // Encrypting with wrong host_sk != payload.host_pubkey rejected.
    assert!(encrypt_and_sign_host_shares(&gmk, &other_sk, &payload).is_err());

    let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();

    // Wrong GMK, wrong group_id, wrong host_pubkey rejected on decrypt.
    assert!(verify_and_decrypt_host_shares(&wrong_gmk, &group_id, &host_pk, &signed).is_err());
    assert!(verify_and_decrypt_host_shares(&gmk, &wrong_group_id, &host_pk, &signed).is_err());
    assert!(verify_and_decrypt_host_shares(&gmk, &group_id, &other_pk, &signed).is_err());

    // Swapping gmk_epoch / shares_seq / group_id / nonce / ciphertext / signature fails verify_signature_only!
    let mut bad_epoch = signed.clone();
    bad_epoch.gmk_epoch = 2;
    assert!(bad_epoch.verify_signature_only().is_err());

    let mut bad_seq = signed.clone();
    bad_seq.shares_seq = 2;
    assert!(bad_seq.verify_signature_only().is_err());

    let mut bad_gid = signed.clone();
    bad_gid.group_id = wrong_group_id;
    assert!(bad_gid.verify_signature_only().is_err());

    let mut bad_sig = signed.clone();
    bad_sig.signature.0[0] ^= 0x01;
    assert!(bad_sig.verify_signature_only().is_err());

    let mut bad_ct = signed.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(bad_ct.verify_signature_only().is_err());

    let mut bad_nonce = signed.clone();
    bad_nonce.nonce[0] ^= 0x01;
    assert!(bad_nonce.verify_signature_only().is_err());

    let mut bad_ver = signed.clone();
    bad_ver.version = 0x02;
    assert!(bad_ver.verify_signature_only().is_err());
    assert!(bad_ver.to_canonical_cbor().is_err());

    let mut zero_epoch = signed.clone();
    zero_epoch.gmk_epoch = 0;
    assert!(zero_epoch.verify_signature_only().is_err());

    let mut zero_seq = signed.clone();
    zero_seq.shares_seq = 0;
    assert!(zero_seq.verify_signature_only().is_err());

    let mut short_ct = signed.clone();
    short_ct.ciphertext = vec![0xAA; 15];
    assert!(short_ct.verify_signature_only().is_err());

    // Even if a malicious host re-signs an envelope whose outer gmk_epoch != inner payload gmk_epoch,
    // verify_and_decrypt_host_shares MUST reject it!
    let inner_cbor = payload.to_canonical_cbor().unwrap(); // gmk_epoch = 1
    let padded = pad_to_buckets(&inner_cbor, HOST_SHARES_PAD_BUCKETS).unwrap();
    let key = derive_host_shares_key(&gmk, &group_id);
    let nonce = [0x42u8; 24];
    let mut forged_aad = Vec::new();
    forged_aad.extend_from_slice(HOST_SHARES_AAD_DOMAIN);
    forged_aad.push(HOST_SHARES_VERSION_V1);
    forged_aad.extend_from_slice(group_id.as_bytes());
    forged_aad.extend_from_slice(host_pk.as_bytes());
    forged_aad.extend_from_slice(&2u64.to_be_bytes()); // mismatched outer gmk_epoch = 2
    forged_aad.extend_from_slice(&1u64.to_be_bytes());
    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let forged_ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &padded,
                aad: &forged_aad,
            },
        )
        .unwrap();
    let mut forged_sign_in = Vec::new();
    forged_sign_in.extend_from_slice(HOST_SHARES_SIGNING_CONTEXT);
    forged_sign_in.push(HOST_SHARES_VERSION_V1);
    forged_sign_in.extend_from_slice(group_id.as_bytes());
    forged_sign_in.extend_from_slice(host_pk.as_bytes());
    forged_sign_in.extend_from_slice(&2u64.to_be_bytes());
    forged_sign_in.extend_from_slice(&1u64.to_be_bytes());
    forged_sign_in.extend_from_slice(&nonce);
    forged_sign_in.extend_from_slice(&(forged_ct.len() as u64).to_be_bytes());
    forged_sign_in.extend_from_slice(&forged_ct);
    let forged = SignedHostShares {
        version: HOST_SHARES_VERSION_V1,
        group_id,
        host_pubkey: host_pk,
        gmk_epoch: 2,
        shares_seq: 1,
        nonce,
        ciphertext: forged_ct,
        signature: host_sk.sign(&forged_sign_in),
    };
    forged.verify_signature_only().unwrap(); // blind registry sees valid signature
    assert!(
        verify_and_decrypt_host_shares(&gmk, &group_id, &host_pk, &forged).is_err(),
        "mismatched inner vs outer gmk_epoch must fail closed on decrypt"
    );

    // Oversized (> 32 KiB) rejected on both encode and decode!
    let mut oversized = signed;
    oversized.ciphertext = vec![0xAA; HOST_SHARES_MAX_BYTES];
    assert!(oversized.to_canonical_cbor().is_err());
    assert!(oversized.verify_signature_only().is_err());
    assert!(SignedHostShares::from_canonical_cbor(&vec![0x00; HOST_SHARES_MAX_BYTES + 1]).is_err());
}

#[test]
fn host_share_entry_and_payload_validation_enforces_game_ports_sorting_and_unknown_cbor_keys() {
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();

    // 1. Legacy HostShareKind tag 3 (retired Game) MUST fail closed!
    assert!(
        HostShareKind::from_u8(3).is_err(),
        "retired HostShareKind tag 3 must fail closed"
    );
    assert!(
        HostShareKind::parse_strict("game").is_err(),
        "retired HostShareKind::parse_strict(\"game\") must fail closed"
    );
    let mut legacy_game_map = CborMapBuilder::new();
    legacy_game_map
        .insert(0, cbor_text("minecraft"))
        .insert(2, cbor_u64(3))
        .insert(4, cbor_u64(2))
        .insert(5, cbor_u16(25565));
    let legacy_game_cbor = encode_canonical_value_int_keys(&legacy_game_map.build()).unwrap();
    assert!(
        HostShareEntry::from_canonical_cbor(&legacy_game_cbor).is_err(),
        "CBOR HostShareKind tag 3 (retired Game) must fail closed on decode"
    );

    // 2. Stream default_port < 1024 rejected; >= 1024 accepted; None accepted.
    for bad_port in [0u16, 22, 80, 443, 1023] {
        let entry = HostShareEntry {
            slug: "minecraft".to_owned(),
            kind: HostShareKind::Stream,
            display_name: None,
            stream_proto: Some(StreamProto::Udp),
            default_port: Some(bad_port),
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        assert!(
            entry.validate().is_err(),
            "port {bad_port} must be rejected"
        );
        // Also ensure raw CBOR decoding rejects default_port < 1024!
        let mut raw_map = CborMapBuilder::new();
        raw_map
            .insert(0, cbor_text("minecraft"))
            .insert(2, cbor_u64(4))
            .insert(4, cbor_u64(2))
            .insert(5, cbor_u16(bad_port));
        let raw_cbor = encode_canonical_value_int_keys(&raw_map.build()).unwrap();
        assert!(HostShareEntry::from_canonical_cbor(&raw_cbor).is_err());
    }
    let udp_no_port = HostShareEntry {
        slug: "minecraft".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: Some(StreamProto::Udp),
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    udp_no_port.validate().unwrap();
    assert_eq!(udp_no_port.effective_stream_proto(), Some(StreamProto::Udp));

    // 3. Non-Stream (Web, Folder) rejects stream_proto and default_port.
    for kind in [HostShareKind::Web, HostShareKind::Folder] {
        let with_proto = HostShareEntry {
            slug: "photos".to_owned(),
            kind,
            display_name: None,
            stream_proto: Some(StreamProto::Udp),
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        assert!(with_proto.validate().is_err());

        let with_port = HostShareEntry {
            slug: "photos".to_owned(),
            kind,
            display_name: None,
            stream_proto: None,
            default_port: Some(8080),
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        assert!(with_port.validate().is_err());
    }

    // 4. Unknown enum tags & strings strictly rejected (never coerced).
    assert!(HostShareKind::from_u8(0).is_err());
    assert!(HostShareKind::from_u8(3).is_err());
    assert_eq!(HostShareKind::from_u8(4).unwrap(), HostShareKind::Stream);
    assert_eq!(HostShareKind::parse_strict("stream").unwrap(), HostShareKind::Stream);
    assert!(HostShareKind::from_u8(5).is_err());
    assert!(HostShareKind::parse_strict("http").is_err());
    assert!(StreamProto::from_u8(0).is_err());
    assert_eq!(StreamProto::from_u8(1).unwrap(), StreamProto::Tcp);
    assert_eq!(StreamProto::from_u8(2).unwrap(), StreamProto::Udp);
    assert_eq!(StreamProto::from_u8(3).unwrap(), StreamProto::TcpUdp);
    assert!(StreamProto::from_u8(4).is_err());
    assert!(StreamProto::parse_strict("quic").is_err());
    assert!(StreamProto::Tcp.allows_tcp() && !StreamProto::Tcp.allows_udp());
    assert!(!StreamProto::Udp.allows_tcp() && StreamProto::Udp.allows_udp());
    assert!(StreamProto::TcpUdp.allows_tcp() && StreamProto::TcpUdp.allows_udp());

    let mut bad_kind_map = CborMapBuilder::new();
    bad_kind_map
        .insert(0, cbor_text("photos"))
        .insert(2, cbor_u64(99));
    let bad_kind_cbor = encode_canonical_value_int_keys(&bad_kind_map.build()).unwrap();
    assert!(HostShareEntry::from_canonical_cbor(&bad_kind_cbor).is_err());

    let mut bad_proto_map = CborMapBuilder::new();
    bad_proto_map
        .insert(0, cbor_text("minecraft"))
        .insert(2, cbor_u64(4))
        .insert(4, cbor_u64(77));
    let bad_proto_cbor = encode_canonical_value_int_keys(&bad_proto_map.build()).unwrap();
    assert!(HostShareEntry::from_canonical_cbor(&bad_proto_cbor).is_err());

    // 5. Reserved share slug, BiDi display_name rejected.
    let bad_slug = HostShareEntry {
        slug: "admin".to_owned(),
        kind: HostShareKind::Web,
        display_name: None,
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    assert!(bad_slug.validate().is_err());

    let bad_display = HostShareEntry {
        slug: "photos".to_owned(),
        kind: HostShareKind::Web,
        display_name: Some("Bad\u{202E}Name".to_owned()),
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    assert!(bad_display.validate().is_err());

    // 6. Unsorted or duplicate slug entries rejected!
    let e_a = HostShareEntry {
        slug: "alpha".to_owned(),
        kind: HostShareKind::Web,
        display_name: None,
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    let e_b = HostShareEntry {
        slug: "bravo".to_owned(),
        kind: HostShareKind::Web,
        display_name: None,
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    let unsorted = HostSharesPayload {
        group_id,
        host_pubkey: host_pk,
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![e_b.clone(), e_a.clone()],
    };
    assert!(unsorted.validate().is_err());
    assert!(encrypt_and_sign_host_shares(&gmk, &host_sk, &unsorted).is_err());

    let duplicate = HostSharesPayload {
        group_id,
        host_pubkey: host_pk,
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![e_a.clone(), e_a],
    };
    assert!(duplicate.validate().is_err());

    // 7. Exceeding HOST_SHARES_MAX_ENTRIES (256) rejected.
    let too_many: Vec<HostShareEntry> = (0..=HOST_SHARES_MAX_ENTRIES)
        .map(|i| HostShareEntry {
            slug: format!("s{i:04}"),
            kind: HostShareKind::Web,
            display_name: None,
            stream_proto: None,
            default_port: None,
            stream_http_identity: false,
            stream_allow_relay: false,
        })
        .collect();
    let over_entries = HostSharesPayload {
        group_id,
        host_pubkey: host_pk,
        gmk_epoch: 1,
        shares_seq: 1,
        shares: too_many,
    };
    assert!(over_entries.validate().is_err());

    // 8. Unknown CBOR map keys rejected fail-closed in HostShareEntry, HostSharesPayload, SignedHostShares.
    let mut extra_entry = CborMapBuilder::new();
    extra_entry
        .insert(0, cbor_text("photos"))
        .insert(2, cbor_u64(1))
        .insert(99, cbor_text("extra"));
    let extra_entry_cbor = encode_canonical_value_int_keys(&extra_entry.build()).unwrap();
    assert!(HostShareEntry::from_canonical_cbor(&extra_entry_cbor).is_err());

    let mut extra_payload = CborMapBuilder::new();
    extra_payload
        .insert(0, cbor_bytes(group_id.as_bytes().as_slice()))
        .insert(1, cbor_bytes(host_pk.as_bytes().as_slice()))
        .insert(2, cbor_u64(1))
        .insert(3, cbor_u64(1))
        .insert(4, Value::Array(vec![]))
        .insert(77, cbor_u64(0));
    let extra_payload_cbor = encode_canonical_value_int_keys(&extra_payload.build()).unwrap();
    assert!(HostSharesPayload::from_canonical_cbor(&extra_payload_cbor).is_err());

    let signed =
        encrypt_and_sign_host_shares(&gmk, &host_sk, &sample_payload(group_id, &host_sk)).unwrap();
    let mut extra_signed = CborMapBuilder::new();
    extra_signed
        .insert(0, cbor_u64(u64::from(signed.version)))
        .insert(1, cbor_bytes(signed.group_id.as_bytes().as_slice()))
        .insert(2, cbor_bytes(signed.host_pubkey.as_bytes().as_slice()))
        .insert(3, cbor_u64(signed.gmk_epoch))
        .insert(4, cbor_u64(signed.shares_seq))
        .insert(5, cbor_bytes(signed.nonce.as_slice()))
        .insert(6, cbor_bytes(signed.ciphertext.as_slice()))
        .insert(7, cbor_bytes(signed.signature.as_bytes().as_slice()))
        .insert(88, cbor_text("unexpected"));
    let extra_signed_cbor = encode_canonical_value_int_keys(&extra_signed.build()).unwrap();
    assert!(SignedHostShares::from_canonical_cbor(&extra_signed_cbor).is_err());
}

#[test]
fn host_share_kind_stream_canonical_cbor_bijection_and_fail_closed_validation() {
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();

    // 1. Explicit helper methods cover every variant cleanly.
    assert!(HostShareKind::Web.requires_cert_grant());
    assert!(HostShareKind::Folder.requires_cert_grant());
    assert!(!HostShareKind::Stream.requires_cert_grant());
    assert!(HostShareKind::Web.has_https_url());
    assert!(HostShareKind::Folder.has_https_url());
    assert!(!HostShareKind::Stream.has_https_url());
    assert_eq!(HostShareKind::Stream.as_u8(), 4);
    assert_eq!(HostShareKind::Stream.as_str(), "stream");

    // 2. Canonical CBOR roundtrip for all 4 `(stream_http_identity, stream_allow_relay)` combos,
    //    verifying keys 6 & 7 are omitted when false and emitted as Bool(true) when true!
    for (idx, (http_id, allow_relay)) in [
        (false, false),
        (true, false),
        (false, true),
        (true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let entry = HostShareEntry {
            slug: format!("svc-{idx}"),
            kind: HostShareKind::Stream,
            display_name: None,
            stream_proto: None,
            default_port: None,
            stream_http_identity: http_id,
            stream_allow_relay: allow_relay,
        };
        assert_eq!(entry.effective_stream_proto(), Some(StreamProto::Tcp));
        let bytes = entry.to_canonical_cbor().unwrap();
        let decoded = HostShareEntry::from_canonical_cbor(&bytes).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.to_canonical_cbor().unwrap(), bytes);

        // Inspect raw CBOR map keys to prove keys 6/7 are omitted when false and Bool(true) when true.
        let val = decode_canonical_value_int_keys(&bytes).unwrap();
        let map = val.as_map().expect("CBOR map");
        let has_key = |k: u64| {
            map.iter()
                .find(|(mk, _)| mk.as_integer().and_then(|i| u64::try_from(i).ok()) == Some(k))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            has_key(6),
            if http_id { Some(Value::Bool(true)) } else { None },
            "key 6 canonical encoding mismatch for ({http_id}, {allow_relay})"
        );
        assert_eq!(
            has_key(7),
            if allow_relay {
                Some(Value::Bool(true))
            } else {
                None
            },
            "key 7 canonical encoding mismatch for ({http_id}, {allow_relay})"
        );

        // Full SignedHostShares encrypt/sign/verify/decrypt roundtrip!
        let payload = HostSharesPayload {
            group_id,
            host_pubkey: host_pk,
            gmk_epoch: 1,
            shares_seq: (idx as u64) + 1,
            shares: vec![entry],
        };
        let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();
        let decrypted =
            verify_and_decrypt_host_shares(&gmk, &group_id, &host_pk, &signed).unwrap();
        assert_eq!(decrypted, payload);
    }

    // 2b. Canonical CBOR roundtrip for Udp (key 4 = 2) and TcpUdp (key 4 = 3) streams!
    for (proto, expected_tag) in [(StreamProto::Udp, 2u64), (StreamProto::TcpUdp, 3u64)] {
        let entry = HostShareEntry {
            slug: "valheim".to_owned(),
            kind: HostShareKind::Stream,
            display_name: Some("Valheim".to_owned()),
            stream_proto: Some(proto),
            default_port: Some(2456),
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        assert_eq!(entry.effective_stream_proto(), Some(proto));
        let bytes = entry.to_canonical_cbor().unwrap();
        let decoded = HostShareEntry::from_canonical_cbor(&bytes).unwrap();
        assert_eq!(decoded, entry);
        let val = decode_canonical_value_int_keys(&bytes).unwrap();
        let map = val.as_map().expect("CBOR map");
        let proto_val = map
            .iter()
            .find(|(k, _)| k.as_integer().and_then(|i| u64::try_from(i).ok()) == Some(4))
            .map(|(_, v)| v.clone());
        assert_eq!(proto_val, Some(cbor_u64(expected_tag)));
    }

    // 3. RT-9 strict canonical CBOR bijection: explicitly encoding Bool(false) on key 6 or key 7
    //    MUST be rejected fail-closed on decode!
    for bad_key in [6u64, 7u64] {
        let mut raw_map = CborMapBuilder::new();
        raw_map
            .insert(0, cbor_text("tickets"))
            .insert(2, cbor_u64(4))
            .insert(bad_key, Value::Bool(false));
        let raw_cbor = encode_canonical_value_int_keys(&raw_map.build()).unwrap();
        let err = HostShareEntry::from_canonical_cbor(&raw_cbor)
            .expect_err("explicit Bool(false) on stream hint key MUST fail closed");
        assert!(
            err.to_string().contains("omitted when false"),
            "unexpected error for key {bad_key}: {err}"
        );

        // Non-boolean value on key 6/7 also rejected fail-closed.
        let mut non_bool_map = CborMapBuilder::new();
        non_bool_map
            .insert(0, cbor_text("tickets"))
            .insert(2, cbor_u64(4))
            .insert(bad_key, cbor_u64(1));
        let non_bool_cbor = encode_canonical_value_int_keys(&non_bool_map.build()).unwrap();
        assert!(HostShareEntry::from_canonical_cbor(&non_bool_cbor).is_err());
    }

    // 4. Keys 6 & 7 are rejected fail-closed on Web, Folder, AND non-TCP Stream (Udp, TcpUdp).
    for (kind, tag, stream_proto) in [
        (HostShareKind::Web, 1u64, None),
        (HostShareKind::Folder, 2u64, None),
        (HostShareKind::Stream, 4u64, Some(StreamProto::Udp)),
        (HostShareKind::Stream, 4u64, Some(StreamProto::TcpUdp)),
    ] {
        for (http_id, allow_relay, bad_key) in [(true, false, 6u64), (false, true, 7u64)] {
            let entry = HostShareEntry {
                slug: "app".to_owned(),
                kind,
                display_name: None,
                stream_proto,
                default_port: None,
                stream_http_identity: http_id,
                stream_allow_relay: allow_relay,
            };
            assert!(
                entry.validate().is_err(),
                "kind={kind:?} proto={stream_proto:?} must reject stream hints ({http_id}, {allow_relay})"
            );
            assert!(entry.to_canonical_cbor().is_err());

            let mut raw_map = CborMapBuilder::new();
            raw_map
                .insert(0, cbor_text("app"))
                .insert(2, cbor_u64(tag))
                .insert_opt(4, stream_proto.map(|p| cbor_u64(u64::from(p.as_u8()))))
                .insert(bad_key, Value::Bool(true));
            let raw_cbor = encode_canonical_value_int_keys(&raw_map.build()).unwrap();
            assert!(
                HostShareEntry::from_canonical_cbor(&raw_cbor).is_err(),
                "CBOR decode must reject key {bad_key} on kind={kind:?} proto={stream_proto:?}"
            );
        }
    }

    // 5. Explicit `stream_proto = Tcp (1)` is rejected fail-closed for canonical uniqueness,
    //    while `default_port` is accepted for unprivileged ports (>= 1024) and rejected for < 1024.
    let stream_with_explicit_tcp = HostShareEntry {
        slug: "tickets".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: Some(StreamProto::Tcp),
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    assert!(stream_with_explicit_tcp.validate().is_err());
    let mut raw_stream_proto = CborMapBuilder::new();
    raw_stream_proto
        .insert(0, cbor_text("tickets"))
        .insert(2, cbor_u64(4))
        .insert(4, cbor_u64(1));
    assert!(
        HostShareEntry::from_canonical_cbor(
            &encode_canonical_value_int_keys(&raw_stream_proto.build()).unwrap()
        )
        .is_err(),
        "explicit CBOR stream_proto = 1 (tcp) must fail closed"
    );

    let stream_with_privileged_port = HostShareEntry {
        slug: "tickets".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: None,
        default_port: Some(80),
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    assert!(stream_with_privileged_port.validate().is_err());
    let mut raw_stream_priv_port = CborMapBuilder::new();
    raw_stream_priv_port
        .insert(0, cbor_text("tickets"))
        .insert(2, cbor_u64(4))
        .insert(5, cbor_u16(80));
    assert!(
        HostShareEntry::from_canonical_cbor(
            &encode_canonical_value_int_keys(&raw_stream_priv_port.build()).unwrap()
        )
        .is_err()
    );
}

#[test]
fn host_share_kind_stream_optional_default_port_reader_compat() {
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();

    // 1. Stream with default_port: None matches exact v0.2.14 CBOR bytes (no key 4 or 5).
    let stream_no_port = HostShareEntry {
        slug: "minecraft".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: None,
        default_port: None,
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    let encoded_no_port = stream_no_port.to_canonical_cbor().unwrap();
    let mut v0214_map = CborMapBuilder::new();
    v0214_map
        .insert(0, cbor_text("minecraft"))
        .insert(2, cbor_u64(4));
    let expected_v0214_bytes = encode_canonical_value_int_keys(&v0214_map.build()).unwrap();
    assert_eq!(
        encoded_no_port, expected_v0214_bytes,
        "HostShareKind::Stream with default_port: None must stay byte-identical to v0.2.14"
    );
    assert_eq!(
        HostShareEntry::from_canonical_cbor(&expected_v0214_bytes).unwrap(),
        stream_no_port
    );

    // 2. Stream with default_port: Some(25565) (and boundary ports 1024, 65535) validates,
    //    canonical-round-trips, and survives SignedHostShares encrypt/decrypt.
    for port in [HOST_SHARES_MIN_GAME_PORT, 25565, u16::MAX] {
        let entry = HostShareEntry {
            slug: "minecraft".to_owned(),
            kind: HostShareKind::Stream,
            display_name: Some("Survival".to_owned()),
            stream_proto: None,
            default_port: Some(port),
            stream_http_identity: true,
            stream_allow_relay: true,
        };
        entry.validate().unwrap();
        let bytes = entry.to_canonical_cbor().unwrap();
        let decoded = HostShareEntry::from_canonical_cbor(&bytes).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.to_canonical_cbor().unwrap(), bytes);

        let val = decode_canonical_value_int_keys(&bytes).unwrap();
        let map = val.as_map().expect("CBOR map");
        let port_val = map
            .iter()
            .find(|(k, _)| k.as_integer().and_then(|i| u64::try_from(i).ok()) == Some(5))
            .map(|(_, v)| v.clone());
        assert_eq!(port_val, Some(cbor_u16(port)));

        let payload = HostSharesPayload {
            group_id,
            host_pubkey: host_pk,
            gmk_epoch: 1,
            shares_seq: 1,
            shares: vec![entry],
        };
        let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();
        let decrypted =
            verify_and_decrypt_host_shares(&gmk, &group_id, &host_pk, &signed).unwrap();
        assert_eq!(decrypted, payload);
    }

    // 3. Stream with default_port < 1024 fails validation and CBOR decode.
    for bad_port in [0u16, 22, 80, 443, 1023] {
        let entry = HostShareEntry {
            slug: "minecraft".to_owned(),
            kind: HostShareKind::Stream,
            display_name: None,
            stream_proto: None,
            default_port: Some(bad_port),
            stream_http_identity: false,
            stream_allow_relay: false,
        };
        assert!(
            entry.validate().is_err(),
            "Stream default_port {bad_port} must fail validation"
        );
        assert!(entry.to_canonical_cbor().is_err());

        let mut raw_map = CborMapBuilder::new();
        raw_map
            .insert(0, cbor_text("minecraft"))
            .insert(2, cbor_u64(4))
            .insert(5, cbor_u16(bad_port));
        let raw_cbor = encode_canonical_value_int_keys(&raw_map.build()).unwrap();
        assert!(
            HostShareEntry::from_canonical_cbor(&raw_cbor).is_err(),
            "Stream CBOR decode must reject default_port {bad_port}"
        );
    }

    // 4. Stream with explicit stream_proto: Some(StreamProto::Tcp) fails validation even with valid default_port.
    let stream_proto_and_port = HostShareEntry {
        slug: "minecraft".to_owned(),
        kind: HostShareKind::Stream,
        display_name: None,
        stream_proto: Some(StreamProto::Tcp),
        default_port: Some(25565),
        stream_http_identity: false,
        stream_allow_relay: false,
    };
    assert!(stream_proto_and_port.validate().is_err());
    assert!(stream_proto_and_port.to_canonical_cbor().is_err());
}
