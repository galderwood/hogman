//! Unit & security tests for 1-key `hoginv_` invites, versioned `blake3::derive_key` KDFs,
//! handle normalization, 6-digit verify codes, encrypted `InviteBundle`,
//! and registry-blind encrypted `InviteSubmissionMeta` (`#4369`, `#4380`, `#4385`, `#4388`, `#4391`, `#4395`).

use ciborium::Value;
use data_encoding::BASE64URL_NOPAD;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, cbor_bytes, cbor_i64, cbor_text, cbor_u64,
    encode_canonical_value_int_keys,
};
use hogman_dag::{
    DEFAULT_PEN_APEX, Ed25519SecretKey, EncryptedInviteBundle, EncryptedSubmissionMeta, EntryHash,
    GroupId, HybridKemKeyPair, INVITE_BIND_KDF_CONTEXT, INVITE_BIND_MAC_DOMAIN,
    INVITE_BUNDLE_MAX_BYTES, INVITE_BUNDLE_PAD_BUCKETS, INVITE_FETCH_HASH_KDF_CONTEXT,
    INVITE_FETCH_KDF_CONTEXT, INVITE_ID_KDF_CONTEXT, INVITE_META_KDF_CONTEXT,
    INVITE_SUBMISSION_META_MAX_BYTES, INVITE_SUBMISSION_META_PAD_BUCKETS,
    INVITE_SUBMIT_HASH_KDF_CONTEXT, INVITE_SUBMIT_KDF_CONTEXT, INVITE_TOKEN_PREFIX,
    INVITE_TOKEN_VERSION_V1, INVITE_VERIFY_CODE_KDF_CONTEXT, InviteBundle, InviteId, InviteSecret,
    InviteSubmission, InviteSubmissionMeta, MAX_INVITE_TTL_SECS, SigAlg, compute_bind_mac,
    decrypt_invite_bundle, decrypt_submission_meta, derive_bind_key, derive_fetch_token,
    derive_invite_id, derive_invite_meta_key, derive_invite_verify_code, derive_submit_token,
    encrypt_invite_bundle, encrypt_submission_meta, format_invite_token, format_verify_code,
    hash_fetch_token, hash_submit_token, normalize_member_handle, parse_invite_token,
    parse_verify_code, verify_fetch_token, verify_submit_token,
};

#[test]
fn hoginv_token_roundtrip_and_strict_rejection() {
    let secret = InviteSecret::generate().unwrap();
    let token = format_invite_token(&secret);
    assert!(token.starts_with(INVITE_TOKEN_PREFIX));
    // 7 ("hoginv_") + 44 (base64url of 33 bytes) = 51 chars
    assert_eq!(token.len(), 51);
    assert!(!token.contains('='));

    let parsed = parse_invite_token(&token).unwrap();
    assert_eq!(parsed.as_bytes(), secret.as_bytes());

    // Whitespace trimming allowed around valid token.
    let parsed_ws = parse_invite_token(&format!("  \t{token}\r\n")).unwrap();
    assert_eq!(parsed_ws.as_bytes(), secret.as_bytes());

    // Bad prefixes rejected.
    assert!(parse_invite_token("").is_err());
    assert!(parse_invite_token(&token.replacen("hoginv_", "hogman_", 1)).is_err());
    assert!(parse_invite_token(&token.replacen("hoginv_", "HOGINV_", 1)).is_err());
    assert!(parse_invite_token(&token[INVITE_TOKEN_PREFIX.len()..]).is_err());

    // Padding rejected.
    assert!(parse_invite_token(&format!("{token}=")).is_err());
    assert!(parse_invite_token(&format!("{token}==")).is_err());

    // Standard base64 characters ('+', '/') rejected.
    let mut bad_chars = [0xFFu8; 33];
    bad_chars[0] = INVITE_TOKEN_VERSION_V1;
    let std_b64 = data_encoding::BASE64_NOPAD.encode(&bad_chars);
    assert!(std_b64.contains('/') || std_b64.contains('+'));
    assert!(parse_invite_token(&format!("{INVITE_TOKEN_PREFIX}{std_b64}")).is_err());

    // Wrong version byte rejected.
    for bad_ver in [0x00u8, 0x02, 0xFF] {
        let mut raw = [0x42u8; 33];
        raw[0] = bad_ver;
        let bad_tok = format!("{INVITE_TOKEN_PREFIX}{}", BASE64URL_NOPAD.encode(&raw));
        assert!(
            parse_invite_token(&bad_tok).is_err(),
            "version 0x{bad_ver:02x} must be rejected"
        );
    }

    // Wrong length (32B or 34B) and non-canonical trailing bits rejected.
    let short_raw = [INVITE_TOKEN_VERSION_V1; 32];
    let short_tok = format!(
        "{INVITE_TOKEN_PREFIX}{}",
        BASE64URL_NOPAD.encode(&short_raw)
    );
    assert!(parse_invite_token(&short_tok).is_err());
    // Non-canonical trailing bits on 32-byte payload (last char modified to set unused bits).
    let mut non_canon_chars: Vec<u8> = BASE64URL_NOPAD.encode(&short_raw).into_bytes();
    *non_canon_chars.last_mut().unwrap() = b'B'; // sets trailing bit
    let non_canon_tok = format!(
        "{INVITE_TOKEN_PREFIX}{}",
        String::from_utf8(non_canon_chars).unwrap()
    );
    assert!(parse_invite_token(&non_canon_tok).is_err());

    let long_raw = [INVITE_TOKEN_VERSION_V1; 34];
    let long_tok = format!("{INVITE_TOKEN_PREFIX}{}", BASE64URL_NOPAD.encode(&long_raw));
    assert!(parse_invite_token(&long_tok).is_err());

    // All-zero 32-byte secret MUST be rejected!
    let mut zero_secret_raw = [0u8; 33];
    zero_secret_raw[0] = INVITE_TOKEN_VERSION_V1;
    let zero_tok = format!(
        "{INVITE_TOKEN_PREFIX}{}",
        BASE64URL_NOPAD.encode(&zero_secret_raw)
    );
    assert!(parse_invite_token(&zero_tok).is_err());
}

#[test]
fn versioned_blake3_derive_key_kdfs_are_domain_separated_and_exact() {
    let secret = InviteSecret::from_bytes([0x5A; 32]);

    let invite_id = derive_invite_id(&secret);
    let expected_id = blake3::derive_key(INVITE_ID_KDF_CONTEXT, secret.as_bytes());
    assert_eq!(invite_id.as_bytes(), &expected_id[..16]);

    let fetch_token = derive_fetch_token(&secret);
    assert_eq!(
        fetch_token.as_bytes(),
        &blake3::derive_key(INVITE_FETCH_KDF_CONTEXT, secret.as_bytes())
    );
    let fetch_hash = hash_fetch_token(&fetch_token);
    assert_eq!(
        fetch_hash.as_bytes(),
        &blake3::derive_key(INVITE_FETCH_HASH_KDF_CONTEXT, fetch_token.as_bytes())
    );
    verify_fetch_token(&fetch_token, &fetch_hash).unwrap();

    let submit_token = derive_submit_token(&secret);
    assert_eq!(
        submit_token.as_bytes(),
        &blake3::derive_key(INVITE_SUBMIT_KDF_CONTEXT, secret.as_bytes())
    );
    let submit_hash = hash_submit_token(&submit_token);
    assert_eq!(
        submit_hash.as_bytes(),
        &blake3::derive_key(INVITE_SUBMIT_HASH_KDF_CONTEXT, submit_token.as_bytes())
    );
    verify_submit_token(&submit_token, &submit_hash).unwrap();

    let bind_key = derive_bind_key(&secret);
    assert_eq!(
        bind_key.as_bytes(),
        &blake3::derive_key(INVITE_BIND_KDF_CONTEXT, secret.as_bytes())
    );

    let meta_key = derive_invite_meta_key(&secret);
    assert_eq!(
        meta_key,
        blake3::derive_key(INVITE_META_KDF_CONTEXT, secret.as_bytes())
    );

    // Every derived 32-byte key/hash must be pairwise distinct.
    let all_32 = [
        *fetch_token.as_bytes(),
        *fetch_hash.as_bytes(),
        *submit_token.as_bytes(),
        *submit_hash.as_bytes(),
        *bind_key.as_bytes(),
        meta_key,
    ];
    for i in 0..all_32.len() {
        for j in (i + 1)..all_32.len() {
            assert_ne!(all_32[i], all_32[j], "KDF outputs {i} and {j} collided");
        }
    }

    // Wrong secret fails constant-time verifiers.
    let other = InviteSecret::from_bytes([0xA5; 32]);
    assert!(verify_fetch_token(&other.fetch_token(), &fetch_hash).is_err());
    assert!(verify_submit_token(&other.submit_token(), &submit_hash).is_err());
}

#[test]
fn handle_normalization_enforces_strict_ascii() {
    assert_eq!(normalize_member_handle("alice").unwrap(), "alice");
    assert_eq!(
        normalize_member_handle("  Alice_01-dev  ").unwrap(),
        "alice_01-dev"
    );
    assert_eq!(normalize_member_handle("0").unwrap(), "0");
    assert_eq!(
        normalize_member_handle(&"a".repeat(32)).unwrap(),
        "a".repeat(32)
    );

    for bad in [
        "",
        "   ",
        &"a".repeat(33),
        "-alice",
        "_alice",
        "alice bob",
        "alice.bob",
        "alice@example",
        "alice\x00",
        "alice\x07",
        "alice\x7f",
        "alice\u{202E}bob",
        "\u{2028}alice",
        "alice\u{200F}",
        "Éclair",
        "ünicode",
        "alice\nbob",
    ] {
        assert!(
            normalize_member_handle(bad).is_err(),
            "expected handle {bad:?} to be rejected"
        );
    }
}

#[test]
fn verify_code_binds_server_flag_and_handle_and_parses_strictly() {
    let secret = InviteSecret::generate().unwrap();
    let bind_key = secret.bind_key();
    let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let other_dev_pk = Ed25519SecretKey::generate().unwrap().public_key();

    // Verify exact golden derivation: u64::from_be_bytes(digest[..8]) % 1_000_000.
    let code_client = derive_invite_verify_code(&bind_key, &dev_pk, "alice", false);
    assert!(code_client < 1_000_000);
    let mut manual_in = Vec::new();
    manual_in.extend_from_slice(bind_key.as_bytes());
    manual_in.extend_from_slice(dev_pk.as_bytes());
    manual_in.push(0u8);
    manual_in.extend_from_slice(b"alice");
    let manual_digest = blake3::derive_key(INVITE_VERIFY_CODE_KDF_CONTEXT, &manual_in);
    let expected = (u64::from_be_bytes(manual_digest[..8].try_into().unwrap()) % 1_000_000) as u32;
    assert_eq!(code_client, expected);

    // Flipping requested_server, handle, device_pubkey, or bind_key changes the code.
    let code_server = derive_invite_verify_code(&bind_key, &dev_pk, "alice", true);
    let code_bob = derive_invite_verify_code(&bind_key, &dev_pk, "bob", false);
    let code_other_dev = derive_invite_verify_code(&bind_key, &other_dev_pk, "alice", false);
    assert_ne!(code_client, code_server);
    assert_ne!(code_client, code_bob);
    assert_ne!(code_client, code_other_dev);

    // Formatting and strict parsing.
    assert_eq!(format_verify_code(0), "000-000");
    assert_eq!(format_verify_code(42), "000-042");
    assert_eq!(format_verify_code(482_917), "482-917");

    assert_eq!(parse_verify_code("482-917").unwrap(), 482_917);
    assert_eq!(parse_verify_code("482917").unwrap(), 482_917);
    assert_eq!(parse_verify_code("  000-042\n").unwrap(), 42);
    assert_eq!(parse_verify_code("000000").unwrap(), 0);

    for bad in [
        "",
        "48291",
        "4829170",
        "48-2917",
        "4829-17",
        "482 917",
        "482--917",
        "+482917",
        "-482917",
        "482-91a",
        "٤٨٢-٩١٧",
    ] {
        assert!(
            parse_verify_code(bad).is_err(),
            "expected verify code {bad:?} to be rejected"
        );
    }
}

#[test]
fn encrypted_invite_bundle_roundtrip_expiry_aad_unknown_keys_and_size_bounds() {
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let now = 1_750_000_000i64;

    let bundle = InviteBundle {
        group_id: GroupId::generate().unwrap(),
        genesis_hash: EntryHash([0x77; 32]),
        pk_owner: owner_sk.public_key(),
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec!["https://relay1.example.net".to_owned()],
        pinned_handle: Some("alice".to_owned()),
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 5,
        active_pk_owner: Some(owner_sk.public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };

    let enc = encrypt_invite_bundle(&secret, &invite_id, &bundle, now).unwrap();
    let enc_cbor = enc.to_canonical_cbor().unwrap();
    assert!(
        enc_cbor.len() <= INVITE_BUNDLE_MAX_BYTES,
        "bundle must fit in <= 4096 bytes, got {}",
        enc_cbor.len()
    );
    let enc_decoded = EncryptedInviteBundle::from_canonical_cbor(&enc_cbor).unwrap();
    let decrypted = decrypt_invite_bundle(&secret, &invite_id, &enc_decoded, now + 100).unwrap();
    assert_eq!(decrypted, bundle);

    // Client MUST reject expired bundle even if registry serves it!
    assert!(
        decrypt_invite_bundle(&secret, &invite_id, &enc_decoded, bundle.expires_at_unix).is_err()
    );
    assert!(
        decrypt_invite_bundle(
            &secret,
            &invite_id,
            &enc_decoded,
            bundle.expires_at_unix + 1
        )
        .is_err()
    );
    // Reject encrypting already-expired or over-max-TTL bundle.
    assert!(encrypt_invite_bundle(&secret, &invite_id, &bundle, bundle.expires_at_unix).is_err());
    let mut over_ttl = bundle.clone();
    over_ttl.expires_at_unix = now + MAX_INVITE_TTL_SECS + 1;
    assert!(encrypt_invite_bundle(&secret, &invite_id, &over_ttl, now).is_err());
    // Client also rejects bundle whose expires_at exceeds now + MAX_INVITE_TTL_SECS.
    assert!(
        decrypt_invite_bundle(
            &secret,
            &invite_id,
            &enc_decoded,
            bundle.expires_at_unix - MAX_INVITE_TTL_SECS - 1
        )
        .is_err()
    );

    // Wrong secret or wrong invite_id (AAD mismatch) rejected.
    let wrong_secret = InviteSecret::generate().unwrap();
    assert!(decrypt_invite_bundle(&wrong_secret, &invite_id, &enc_decoded, now).is_err());
    assert!(
        decrypt_invite_bundle(&secret, &InviteId::generate().unwrap(), &enc_decoded, now).is_err()
    );

    // Tampered ciphertext or nonce rejected.
    let mut tampered = enc_decoded.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(decrypt_invite_bundle(&secret, &invite_id, &tampered, now).is_err());
    let mut tampered_nonce = enc_decoded.clone();
    tampered_nonce.nonce[0] ^= 0x01;
    assert!(decrypt_invite_bundle(&secret, &invite_id, &tampered_nonce, now).is_err());

    // Unknown CBOR map key in EncryptedInviteBundle MUST fail closed.
    let mut bad_enc_map = CborMapBuilder::new();
    bad_enc_map
        .insert(0, cbor_u64(u64::from(INVITE_TOKEN_VERSION_V1)))
        .insert(1, cbor_bytes(enc.nonce.as_slice()))
        .insert(2, cbor_bytes(enc.ciphertext.as_slice()))
        .insert(99, cbor_text("extra"));
    let bad_enc_cbor = encode_canonical_value_int_keys(&bad_enc_map.build()).unwrap();
    assert!(EncryptedInviteBundle::from_canonical_cbor(&bad_enc_cbor).is_err());

    // Unknown CBOR map key in InviteBundle MUST fail closed.
    let mut bad_bundle_map = CborMapBuilder::new();
    bad_bundle_map
        .insert(0, cbor_bytes(bundle.group_id.as_bytes().as_slice()))
        .insert(1, cbor_bytes(bundle.genesis_hash.as_bytes().as_slice()))
        .insert(2, cbor_bytes(bundle.pk_owner.as_bytes().as_slice()))
        .insert(3, cbor_text(&bundle.pen_slug))
        .insert(4, cbor_text(&bundle.pen_apex))
        .insert(5, cbor_i64(bundle.expires_at_unix))
        .insert(7, Value::Array(vec![]))
        .insert(10, cbor_u64(1))
        .insert(11, cbor_u64(0))
        .insert(42, cbor_text("unknown"));
    let bad_bundle_cbor = encode_canonical_value_int_keys(&bad_bundle_map.build()).unwrap();
    assert!(InviteBundle::from_canonical_cbor(&bad_bundle_cbor).is_err());

    // Oversized (> 4096 bytes) bundle rejected on both encrypt and decode.
    let mut huge_bundle = bundle.clone();
    huge_bundle.relay_urls = (0..120)
        .map(|i| format!("https://relay-{i:03}.example.net/very-long-relay-path-segment"))
        .collect();
    assert!(encrypt_invite_bundle(&secret, &invite_id, &huge_bundle, now).is_err());

    let oversized_enc = EncryptedInviteBundle {
        version: INVITE_TOKEN_VERSION_V1,
        nonce: [0x11; 24],
        ciphertext: vec![0xAA; INVITE_BUNDLE_MAX_BYTES],
    };
    assert!(oversized_enc.to_canonical_cbor().is_err());
    assert!(
        EncryptedInviteBundle::from_canonical_cbor(&vec![0x00; INVITE_BUNDLE_MAX_BYTES + 1])
            .is_err()
    );

    // Non-normalized pinned_handle rejected.
    let mut bad_pinned = bundle;
    bad_pinned.pinned_handle = Some("Alice".to_owned());
    assert!(encrypt_invite_bundle(&secret, &invite_id, &bad_pinned, now).is_err());
}

#[test]
fn encrypted_submission_meta_and_submission_bind_requested_server_registry_blind() {
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let bind_key = secret.bind_key();
    let meta_key = secret.meta_key();
    let group_id = GroupId::generate().unwrap();
    let genesis_hash = EntryHash([0x88; 32]);
    let owner_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_pk = dev_sk.public_key();
    let dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();

    let meta_client = InviteSubmissionMeta::new("  Alice_1 ", "alice-macbook", false).unwrap();
    assert_eq!(meta_client.handle, "alice_1");
    assert_eq!(meta_client.device_name, "alice-macbook");
    let meta_server = InviteSubmissionMeta::new("alice_1", "home-nas", true).unwrap();

    // Direct encrypt/decrypt meta round-trip & AAD checks.
    let enc_meta = encrypt_submission_meta(&meta_key, &invite_id, &dev_pk, &meta_server).unwrap();
    let enc_meta_cbor = enc_meta.to_canonical_cbor().unwrap();
    assert!(enc_meta_cbor.len() <= INVITE_SUBMISSION_META_MAX_BYTES);
    let dec_meta = decrypt_submission_meta(
        &meta_key,
        &invite_id,
        &dev_pk,
        &EncryptedSubmissionMeta::from_canonical_cbor(&enc_meta_cbor).unwrap(),
    )
    .unwrap();
    assert_eq!(dec_meta, meta_server);

    // Wrong key, wrong invite_id, or wrong device_pubkey MUST fail AAD decryption.
    assert!(decrypt_submission_meta(&[0x99; 32], &invite_id, &dev_pk, &enc_meta).is_err());
    assert!(
        decrypt_submission_meta(
            &meta_key,
            &InviteId::generate().unwrap(),
            &dev_pk,
            &enc_meta
        )
        .is_err()
    );
    let other_dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    assert!(decrypt_submission_meta(&meta_key, &invite_id, &other_dev_pk, &enc_meta).is_err());

    // Oversized EncryptedSubmissionMeta (> 1024B) rejected.
    let oversized_meta = EncryptedSubmissionMeta {
        version: INVITE_TOKEN_VERSION_V1,
        nonce: [0x22; 24],
        ciphertext: vec![0xBB; INVITE_SUBMISSION_META_MAX_BYTES],
    };
    assert!(oversized_meta.to_canonical_cbor().is_err());
    assert!(
        EncryptedSubmissionMeta::from_canonical_cbor(&vec![
            0u8;
            INVITE_SUBMISSION_META_MAX_BYTES + 1
        ])
        .is_err()
    );

    // Invalid handle or BiDi control in device_name rejected.
    assert!(InviteSubmissionMeta::new("-bad", "Laptop", false).is_err());
    assert!(InviteSubmissionMeta::new("alice", "Bad\u{202E}Name", false).is_err());

    // Build two InviteSubmissions: requested_server = false vs true.
    let sub_client = InviteSubmission::create(
        &secret,
        group_id,
        genesis_hash,
        owner_pk,
        invite_id,
        &dev_sk,
        SigAlg::Ed25519,
        dev_ek.clone(),
        &meta_client,
    )
    .unwrap();
    let sub_server = InviteSubmission::create(
        &secret,
        group_id,
        genesis_hash,
        owner_pk,
        invite_id,
        &dev_sk,
        SigAlg::Ed25519,
        dev_ek.clone(),
        &meta_server,
    )
    .unwrap();

    // Canonical CBOR bytes MUST NOT leak plaintext handle or device_name to registry!
    let cbor_client = sub_client.to_canonical_cbor().unwrap();
    assert!(
        !cbor_client
            .windows(b"alice_1".len())
            .any(|w| w == b"alice_1")
    );
    assert!(
        !cbor_client
            .windows(b"Alice's MacBook".len())
            .any(|w| w == b"Alice's MacBook")
    );

    // Both submissions pass blind registry PoP verification and full owner verify+decrypt.
    sub_client.verify_public_pops().unwrap();
    sub_server.verify_public_pops().unwrap();
    assert_eq!(
        sub_client
            .verify_and_decrypt(&secret, &group_id, &genesis_hash, &owner_pk, &invite_id)
            .unwrap(),
        meta_client
    );
    assert_eq!(
        sub_server
            .verify_and_decrypt(&secret, &group_id, &genesis_hash, &owner_pk, &invite_id)
            .unwrap(),
        meta_server
    );

    // Flipping requested_server by swapping enc_meta MUST fail BOTH bind_mac AND invitee_pop!
    let mut swapped_meta = sub_client.clone();
    swapped_meta.enc_meta = sub_server.enc_meta.clone();

    // 1. bind_mac fails independently:
    let mac_for_client = compute_bind_mac(
        &bind_key,
        &group_id,
        &genesis_hash,
        &owner_pk,
        &invite_id,
        &dev_pk,
        &dev_ek,
        &sub_client.enc_meta,
    )
    .unwrap();
    let mac_for_server = compute_bind_mac(
        &bind_key,
        &group_id,
        &genesis_hash,
        &owner_pk,
        &invite_id,
        &dev_pk,
        &dev_ek,
        &sub_server.enc_meta,
    )
    .unwrap();
    assert_ne!(mac_for_client, mac_for_server);
    assert!(
        swapped_meta
            .verify(&bind_key, &group_id, &genesis_hash, &owner_pk, &invite_id)
            .is_err()
    );

    // 2. invitee_pop fails independently (even if bind_mac were recomputed!):
    assert!(swapped_meta.verify_public_pops().is_err());
    swapped_meta.bind_mac = mac_for_server;
    assert!(
        swapped_meta
            .verify(&bind_key, &group_id, &genesis_hash, &owner_pk, &invite_id)
            .is_err()
    );
}

#[test]
fn invite_bundle_and_submission_meta_padding_hide_lengths_and_bind_mac_uses_domain_tag() {
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let meta_key = secret.meta_key();
    let bind_key = secret.bind_key();
    let group_id = GroupId::generate().unwrap();
    let genesis_hash = EntryHash([0x55; 32]);
    let owner_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let dev_pk = Ed25519SecretKey::generate().unwrap().public_key();
    let dev_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let now = 1_750_000_000i64;

    // 1. InviteSubmissionMeta: short vs long handle + device_name within bucket 256 produce
    //    IDENTICAL ciphertext lengths (256 + 16 = 272) and identical CBOR lengths!
    let meta_short = InviteSubmissionMeta::new("a", "x", false).unwrap();
    let meta_medium = InviteSubmissionMeta::new(
        "alice_long_member_handle_1234",
        "workstation-pro-upstairs-office",
        true,
    )
    .unwrap();
    let enc_short = encrypt_submission_meta(&meta_key, &invite_id, &dev_pk, &meta_short).unwrap();
    let enc_medium = encrypt_submission_meta(&meta_key, &invite_id, &dev_pk, &meta_medium).unwrap();
    assert_eq!(
        enc_short.ciphertext.len(),
        INVITE_SUBMISSION_META_PAD_BUCKETS[0] + 16
    );
    assert_eq!(enc_short.ciphertext.len(), enc_medium.ciphertext.len());
    assert_eq!(
        enc_short.to_canonical_cbor().unwrap().len(),
        enc_medium.to_canonical_cbor().unwrap().len()
    );
    assert!(enc_medium.to_canonical_cbor().unwrap().len() <= INVITE_SUBMISSION_META_MAX_BYTES);

    // 2. InviteBundle: short vs longer bundle fields within bucket 512 produce IDENTICAL
    //    ciphertext lengths (512 + 16 = 528) and identical CBOR lengths!
    let bundle_short = InviteBundle {
        group_id,
        genesis_hash,
        pk_owner: owner_pk,
        pen_slug: "pen".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 3600,
        registry_url: None,
        relay_urls: vec![],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 0,
        active_pk_owner: Some(owner_pk),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    let bundle_longer = InviteBundle {
        group_id,
        genesis_hash,
        pk_owner: owner_pk,
        pen_slug: "homelab-production".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec![
            "https://relay-1.example.net".to_owned(),
            "https://relay-2.example.net".to_owned(),
        ],
        pinned_handle: Some("alice_long_member_handle".to_owned()),
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 42,
        active_pk_owner: Some(owner_pk),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    let enc_b_short = encrypt_invite_bundle(&secret, &invite_id, &bundle_short, now).unwrap();
    let enc_b_longer = encrypt_invite_bundle(&secret, &invite_id, &bundle_longer, now).unwrap();
    assert_eq!(
        enc_b_short.ciphertext.len(),
        INVITE_BUNDLE_PAD_BUCKETS[0] + 16
    );
    assert_eq!(enc_b_short.ciphertext.len(), enc_b_longer.ciphertext.len());
    assert_eq!(
        enc_b_short.to_canonical_cbor().unwrap().len(),
        enc_b_longer.to_canonical_cbor().unwrap().len()
    );

    // Bundle crossing 512B moves cleanly into 1024B bucket and stays <= 4096B even in max bucket.
    let mut bundle_large = bundle_longer.clone();
    bundle_large.relay_urls = (0..18)
        .map(|i| format!("https://relay-{i:02}.example.net/v2/path"))
        .collect();
    let enc_b_large = encrypt_invite_bundle(&secret, &invite_id, &bundle_large, now).unwrap();
    assert_eq!(
        enc_b_large.ciphertext.len(),
        INVITE_BUNDLE_PAD_BUCKETS[1] + 16
    );
    assert!(enc_b_large.to_canonical_cbor().unwrap().len() <= INVITE_BUNDLE_MAX_BYTES);
    assert_eq!(
        decrypt_invite_bundle(&secret, &invite_id, &enc_b_large, now).unwrap(),
        bundle_large
    );

    // 3. compute_bind_mac MUST prefix INVITE_BIND_MAC_DOMAIN = b"hogman-v2-invite-bind-mac\x01"
    //    (85a-N1) at the front of the keyed BLAKE3 input.
    assert_eq!(INVITE_BIND_MAC_DOMAIN, b"hogman-v2-invite-bind-mac\x01");
    let enc_meta_cbor = enc_short.to_canonical_cbor().unwrap();
    let computed_mac = compute_bind_mac(
        &bind_key,
        &group_id,
        &genesis_hash,
        &owner_pk,
        &invite_id,
        &dev_pk,
        &dev_ek,
        &enc_short,
    )
    .unwrap();

    let mut manual = blake3::Hasher::new_keyed(bind_key.as_bytes());
    manual.update(b"hogman-v2-invite-bind-mac\x01");
    manual.update(group_id.as_bytes());
    manual.update(genesis_hash.as_bytes());
    manual.update(owner_pk.as_bytes());
    manual.update(invite_id.as_bytes());
    manual.update(dev_pk.as_bytes());
    manual.update(dev_ek.ek_x25519.as_bytes());
    manual.update(dev_ek.ek_mlkem.as_bytes());
    manual.update(&dev_ek.wrap_alg.as_u16().to_be_bytes());
    manual.update(&(enc_meta_cbor.len() as u32).to_be_bytes());
    manual.update(&enc_meta_cbor);
    assert_eq!(computed_mac.as_bytes(), manual.finalize().as_bytes());
}

#[test]
fn r2_1_invite_bundle_owner_sig_binds_invite_id_owner_epoch_dir_seq_and_active_pk_owner() {
    let genesis_owner_sk = Ed25519SecretKey::generate().unwrap();
    let epoch2_owner_sk = Ed25519SecretKey::generate().unwrap();
    let secret_a = InviteSecret::generate().unwrap();
    let secret_b = InviteSecret::generate().unwrap();
    let invite_id_a = secret_a.invite_id();
    let invite_id_b = secret_b.invite_id();
    let now = 1_750_000_000i64;

    // 1. Epoch-1 bundle signed for invite_id_a MUST verify under invite_id_a,
    //    and MUST FAIL if re-wrapped under invite_id_b or if owner_dir_seq is tampered!
    let mut bundle_ep1 = InviteBundle {
        group_id: GroupId::generate().unwrap(),
        genesis_hash: EntryHash([0x22; 32]),
        pk_owner: genesis_owner_sk.public_key(),
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec!["https://relay.example.net".to_owned()],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 5,
        active_pk_owner: Some(genesis_owner_sk.public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    bundle_ep1
        .sign_by_owner(&genesis_owner_sk, &invite_id_a)
        .expect("epoch-1 owner signs bundle");
    bundle_ep1
        .verify_owner_signature(&genesis_owner_sk.public_key(), &invite_id_a)
        .expect("signature verifies for original invite_id_a");
    assert!(bundle_ep1.has_verified_owner_signature(&invite_id_a));

    assert!(
        bundle_ep1
            .verify_owner_signature(&genesis_owner_sk.public_key(), &invite_id_b)
            .is_err(),
        "re-wrapping owner_sig under a different invite_id MUST fail verify_owner_signature"
    );
    assert!(
        !bundle_ep1.has_verified_owner_signature(&invite_id_b),
        "re-wrapping owner_sig under a different invite_id MUST fail has_verified_owner_signature"
    );

    let mut tampered_dir_seq = bundle_ep1.clone();
    tampered_dir_seq.owner_dir_seq = 0;
    assert!(
        tampered_dir_seq
            .verify_owner_signature(&genesis_owner_sk.public_key(), &invite_id_a)
            .is_err(),
        "tampering with owner_dir_seq MUST invalidate owner_sig"
    );

    // 2. Epoch-2 (post-RotateOwner) bundle MUST be signed by epoch-2 active_pk_owner,
    //    and retired epoch-1 genesis key MUST NOT verify against epoch-2 pk_owner!
    let mut bundle_ep2 = InviteBundle {
        group_id: bundle_ep1.group_id,
        genesis_hash: bundle_ep1.genesis_hash,
        pk_owner: genesis_owner_sk.public_key(),
        pen_slug: "homelab".to_owned(),
        pen_apex: DEFAULT_PEN_APEX.to_owned(),
        expires_at_unix: now + 3600,
        registry_url: Some("https://registry.example.net".to_owned()),
        relay_urls: vec!["https://relay2.example.net".to_owned()],
        pinned_handle: None,
        owner_sig: None,
        owner_epoch: 2,
        owner_dir_seq: 9,
        active_pk_owner: Some(epoch2_owner_sk.public_key()),
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    assert!(
        bundle_ep2
            .sign_by_owner(&genesis_owner_sk, &invite_id_a)
            .is_err(),
        "retired epoch-1 genesis key MUST NOT sign an epoch-2 InviteBundle"
    );
    bundle_ep2
        .sign_by_owner(&epoch2_owner_sk, &invite_id_a)
        .expect("epoch-2 active owner signs epoch-2 InviteBundle");
    bundle_ep2
        .verify_owner_signature(&epoch2_owner_sk.public_key(), &invite_id_a)
        .expect("epoch-2 active owner signature verifies");
    assert!(
        bundle_ep1
            .verify_owner_signature(&epoch2_owner_sk.public_key(), &invite_id_a)
            .is_err(),
        "retired epoch-1 bundle MUST NOT verify against epoch-2 active pk_owner"
    );

    // 3. Structural owner_epoch / active_pk_owner invariants fail closed.
    let mut bad_zero_epoch = bundle_ep1.clone();
    bad_zero_epoch.owner_epoch = 0;
    assert!(bad_zero_epoch.validate().is_err());

    let mut bad_ep2_no_active = bundle_ep2.clone();
    bad_ep2_no_active.active_pk_owner = None;
    assert!(bad_ep2_no_active.validate().is_err());

    let mut bad_ep2_genesis_active = bundle_ep2.clone();
    bad_ep2_genesis_active.active_pk_owner = Some(genesis_owner_sk.public_key());
    assert!(bad_ep2_genesis_active.validate().is_err());

    let mut bad_ep1_wrong_active = bundle_ep1;
    bad_ep1_wrong_active.active_pk_owner = Some(epoch2_owner_sk.public_key());
    assert!(bad_ep1_wrong_active.validate().is_err());
}
