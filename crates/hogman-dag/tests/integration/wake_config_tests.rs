//! Unit, crypto-binding, adversarial URL/header/body, and v0.2.12 tag-5 backwards-compatibility
//! regression tests for `SignedWakeConfig` and `MailBody::WakeConfig` (Design v2.1 PR 1).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, cbor_i64, cbor_text, cbor_u16,
    cbor_u32, cbor_u64, decode_canonical_value_int_keys, encode_canonical_value_int_keys,
    expect_u16, zeroize_cbor_value,
};
use hogman_dag::pobox::{
    DirectEnvelope, MAX_WAKE_ACCEPT_BYTES, MAX_WAKE_AUTHORIZATION_BYTES, MAX_WAKE_CONFIG_BYTES,
    MAX_WAKE_CONFIG_TTL_SECS, MAX_WAKE_STATIC_BODY_BYTES, MAX_WAKE_STATIC_BODY_JSON_DEPTH,
    MAX_WAKE_TARGET_URL_BYTES, MailBody, MailScope, POBOX_CLOCK_SKEW_SECS, POBOX_DIRECT_AAD_DOMAIN,
    POBOX_ID_LEN, POBOX_MAIL_DOMAIN, POBOX_PAD_BUCKETS, POBOX_VERSION, POBOX_WAKE_CONFIG_DOMAIN,
    ParsedWakeUrl, SignedMailPayload, SignedWakeConfig, WAKE_CONFIG_VERSION,
    WAKE_DEFAULT_MAX_PER_DAY, WAKE_DEFAULT_MIN_INTERVAL_SECS, WAKE_MAX_PER_DAY_MAX,
    WAKE_MAX_PER_DAY_MIN, WAKE_MIN_INTERVAL_MAX_SECS, WAKE_MIN_INTERVAL_MIN_SECS, WakeAction,
    WakeUpsertConfig, compute_wake_path_fp, open_direct_mail, seal_direct_mail,
    validate_json_nesting_depth, validate_wake_accept, validate_wake_authorization,
    validate_wake_static_body, validate_wake_target_url,
};
use hogman_dag::{
    AEAD_TAG_LEN, DagError, Ed25519SecretKey, Ed25519Signature, GroupId, HYBRID_SEAL_AAD_HASH_DOMAIN,
    HYBRID_SEAL_KDF_CONTEXT, HybridKemKeyPair, unpad_from_buckets,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const NOW_UNIX: i64 = 1_760_000_000;

#[allow(clippy::too_many_arguments)]
fn make_signed_upsert(
    group_id: GroupId,
    bot_sk: &Ed25519SecretKey,
    waker_sk: &Ed25519SecretKey,
    config_seq: u64,
    target_url: &str,
    authorization: Option<&str>,
    accept: Option<&str>,
    static_body: &[u8],
    expires_at_unix: Option<i64>,
) -> SignedWakeConfig {
    let mut cfg = SignedWakeConfig {
        version: WAKE_CONFIG_VERSION,
        group_id,
        bot_device_pubkey: bot_sk.public_key(),
        waker_device_pubkey: waker_sk.public_key(),
        config_seq,
        action: WakeAction::Upsert(WakeUpsertConfig {
            target_url: target_url.to_owned(),
            authorization: authorization.map(str::to_owned),
            accept: accept.map(str::to_owned),
            static_body: static_body.to_vec(),
            min_interval_secs: WAKE_DEFAULT_MIN_INTERVAL_SECS,
            max_per_day: WAKE_DEFAULT_MAX_PER_DAY,
            expires_at_unix,
        }),
        sig: Ed25519Signature([0u8; 64]),
    };
    cfg.sign(bot_sk).unwrap();
    cfg
}

fn make_direct_wake_mail(
    group_id: GroupId,
    sender_sk: &Ed25519SecretKey,
    recipient_pk: hogman_dag::Ed25519PublicKey,
    wake_cbor: Vec<u8>,
    sent_at_unix: i64,
) -> SignedMailPayload {
    let mut payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x33; POBOX_ID_LEN],
        sent_at_unix,
        sender_pubkey: sender_sk.public_key(),
        scope: MailScope::Direct {
            recipient_device_pubkey: recipient_pk,
        },
        body: MailBody::WakeConfig(wake_cbor),
        sig: Ed25519Signature([0u8; 64]),
    };
    payload.sign(sender_sk).unwrap();
    payload
}

/// Decrypts a real `DirectEnvelope` to raw padded plaintext using the recipient's hybrid KEM
/// keypair without calling `SignedMailPayload::from_canonical_cbor` (mirroring v0.2.12's
/// `open_hybrid_raw` step before `MailBody` decoding).
fn decrypt_direct_envelope_raw_for_test(
    recipient_kp: &HybridKemKeyPair,
    env: &DirectEnvelope,
) -> Zeroizing<Vec<u8>> {
    let mut aad = Vec::new();
    aad.extend_from_slice(POBOX_DIRECT_AAD_DOMAIN);
    aad.extend_from_slice(env.group_id.as_bytes());
    aad.extend_from_slice(&env.sealed.wrap_alg.as_u16().to_be_bytes());
    aad.extend_from_slice(&env.msg_id);
    aad.extend_from_slice(env.sender_device_pubkey.as_bytes());
    aad.extend_from_slice(env.recipient_device_pubkey.as_bytes());

    let ek_x25519 = recipient_kp.x25519_secret().public_key().unwrap();
    let ss_mlkem = recipient_kp.mlkem().decapsulate(&env.sealed.ct_mlkem).unwrap();
    let ss_x25519 = recipient_kp
        .x25519_secret()
        .agree(&env.sealed.eph_x25519_pk)
        .unwrap();

    let mut aad_hasher = blake3::Hasher::new();
    aad_hasher.update(HYBRID_SEAL_AAD_HASH_DOMAIN);
    aad_hasher.update(&aad);
    let aad_hash = *aad_hasher.finalize().as_bytes();

    let mut kdf_input = Zeroizing::new(Vec::new());
    kdf_input.extend_from_slice(ss_mlkem.as_ref());
    kdf_input.extend_from_slice(ss_x25519.as_ref());
    kdf_input.extend_from_slice(&env.sealed.ct_mlkem);
    kdf_input.extend_from_slice(recipient_kp.mlkem().ek().as_bytes());
    kdf_input.extend_from_slice(env.sealed.eph_x25519_pk.as_bytes());
    kdf_input.extend_from_slice(ek_x25519.as_bytes());
    kdf_input.extend_from_slice(env.group_id.as_bytes());
    kdf_input.extend_from_slice(&env.sealed.wrap_alg.as_u16().to_be_bytes());
    kdf_input.extend_from_slice(&aad_hash);
    let key = Zeroizing::new(blake3::derive_key(HYBRID_SEAL_KDF_CONTEXT, &kdf_input));

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap();
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(env.sealed.nonce),
                Payload {
                    msg: &env.sealed.ciphertext,
                    aad: &aad,
                },
            )
            .unwrap(),
    );
    Zeroizing::new(unpad_from_buckets(&padded, POBOX_PAD_BUCKETS).unwrap())
}

fn assert_all_cbor_buffers_empty(v: &Value) {
    match v {
        Value::Bytes(b) => assert!(b.is_empty(), "CBOR Bytes buffer not zeroized"),
        Value::Text(s) => assert!(s.is_empty(), "CBOR Text buffer not zeroized"),
        Value::Array(items) => {
            for item in items {
                assert_all_cbor_buffers_empty(item);
            }
        }
        Value::Map(entries) => {
            for (k, val) in entries {
                assert_all_cbor_buffers_empty(k);
                assert_all_cbor_buffers_empty(val);
            }
        }
        Value::Tag(_, inner) => assert_all_cbor_buffers_empty(inner),
        Value::Integer(_) | Value::Bool(_) | Value::Null | Value::Float(_) | _ => {}
    }
}

fn assert_no_canaries(text: &str, canaries: &[&str], context: &str) {
    for &c in canaries {
        assert!(
            !text.contains(c),
            "{context} leaked canary substring {c:?} in: {text}"
        );
    }
}

#[test]
fn legacy_v0212_decoder_tag5_zero_leak_zeroize_and_current_tag6_zero_leak() {
    let group_id = GroupId([0x11; 32]);
    let bot_sk = Ed25519SecretKey::generate().unwrap();
    let waker_sk = Ed25519SecretKey::generate().unwrap();
    let waker_kp = HybridKemKeyPair::generate().unwrap();

    let url_canary =
        "https://hooks.v0212-canary.example/v1/hooks/path-secret-canary-42?tok=query-canary-43";
    let auth_canary = "Bearer wake-test-canary-token-01";
    let accept_canary = "application/vnd.v0212-accept-canary+json";
    let body_canary = r#"{"event":"v0212-body-canary-44"}"#;
    let canaries = [
        url_canary,
        "v0212-canary.example",
        "path-secret-canary-42",
        "query-canary-43",
        auth_canary,
        "wake-test-canary-token-01",
        accept_canary,
        body_canary,
        "v0212-body-canary-44",
    ];

    let cfg = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        1,
        url_canary,
        Some(auth_canary),
        Some(accept_canary),
        body_canary.as_bytes(),
        Some(NOW_UNIX + 3_600),
    );
    let wake_cbor = Zeroizing::new(cfg.to_canonical_cbor().unwrap());
    let mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_sk.public_key(),
        wake_cbor.to_vec(),
        NOW_UNIX,
    );
    let env = seal_direct_mail(&waker_kp.public_key().unwrap(), &mail).unwrap();

    // 1. Decrypt real DirectEnvelope -> unpad -> decode canonical CBOR -> legacy tag 1..=4 decode
    //    -> unconditional post-error zeroize_cbor_value.
    let raw = decrypt_direct_envelope_raw_for_test(&waker_kp, &env);
    let mut value = decode_canonical_value_int_keys(&raw).unwrap();

    let legacy_res: hogman_dag::Result<()> = (|| {
        let mut r = CborMapReader::new(&value)?;
        let body_val = r.take_required(7)?;
        let mut br = CborMapReader::new(body_val)?;
        let tag = expect_u16(br.take_required(0)?)?;
        match tag {
            1..=4 => Ok(()),
            other => Err(DagError::CanonicalCbor(format!(
                "invalid PO Box MailBody tag {other}"
            ))),
        }
    })();
    zeroize_cbor_value(&mut value);
    assert_all_cbor_buffers_empty(&value);

    let err_str = legacy_res.unwrap_err().to_string();
    assert!(
        err_str.contains("invalid PO Box MailBody tag 5"),
        "expected tag-5 legacy error, got: {err_str}"
    );
    assert_no_canaries(&err_str, &canaries, "legacy tag-5 error");

    // 2. Current SignedMailPayload::from_canonical_cbor on next unknown MailBody tag (tag 8,
    //    since tags 6 = SendOffer and 7 = SendDecision are allocated in v0.2.15) containing
    //    canaries must fail closed without leaking payload bytes.
    let unknown_tag_canary =
        "https://hooks.tag8-canary.example/secret-tag8-99 Bearer wake-test-canary-token-01";
    let mut scope_map = CborMapBuilder::new();
    scope_map
        .insert(0, cbor_u16(1))
        .insert(1, cbor_bytes(waker_sk.public_key().as_bytes().as_slice()));
    let mut body_map = CborMapBuilder::new();
    body_map
        .insert(0, cbor_u16(8))
        .insert(1, cbor_bytes(unknown_tag_canary.as_bytes()));
    let mut payload_map = CborMapBuilder::new();
    payload_map
        .insert(1, cbor_u16(POBOX_VERSION))
        .insert(2, cbor_bytes(group_id.as_bytes().as_slice()))
        .insert(3, cbor_bytes([0x66u8; POBOX_ID_LEN].as_slice()))
        .insert(4, cbor_i64(NOW_UNIX))
        .insert(5, cbor_bytes(bot_sk.public_key().as_bytes().as_slice()))
        .insert(6, scope_map.build())
        .insert(7, body_map.build())
        .insert(8, cbor_bytes([0xAAu8; 64].as_slice()));
    let unknown_tag_cbor = encode_canonical_value_int_keys(&payload_map.build()).unwrap();

    let unknown_tag_err = SignedMailPayload::from_canonical_cbor(&unknown_tag_cbor)
        .unwrap_err()
        .to_string();
    assert!(
        unknown_tag_err.contains("invalid PO Box MailBody tag 8"),
        "expected tag-8 error, got: {unknown_tag_err}"
    );
    assert_no_canaries(
        &unknown_tag_err,
        &[
            unknown_tag_canary,
            "tag8-canary.example",
            "secret-tag8-99",
            "wake-test-canary-token-01",
        ],
        "unknown tag-8 error",
    );
}

#[test]
fn roundtrip_upsert_full_minimal_clear_4kib_bucket_fit_and_path_fp() {
    let group_id = GroupId([0x21; 32]);
    let other_group_id = GroupId([0x22; 32]);
    let bot_sk = Ed25519SecretKey::generate().unwrap();
    let other_bot_sk = Ed25519SecretKey::generate().unwrap();
    let waker_sk = Ed25519SecretKey::generate().unwrap();
    let waker_kp = HybridKemKeyPair::generate().unwrap();

    // 1. Full Upsert round-trip + DirectEnvelope end-to-end.
    let full = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        1,
        "https://hooks.example.com:443/v1/trigger/alpha?env=prod",
        Some("Bearer wake-test-canary-token-01"),
        Some("application/vnd.github+json"),
        br#"{"event_type":"hogman.wake"}"#,
        Some(NOW_UNIX + 86_400),
    );
    let full_cbor = full.to_canonical_cbor().unwrap();
    let full_dec = SignedWakeConfig::from_canonical_cbor(&full_cbor).unwrap();
    assert_eq!(full_dec, full);
    full_dec.verify().unwrap();
    full_dec.validate_expiry_for_publish(NOW_UNIX).unwrap();
    full_dec.validate_expiry_for_receipt(NOW_UNIX).unwrap();

    let full_mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_sk.public_key(),
        full_cbor,
        NOW_UNIX,
    );
    let full_env = seal_direct_mail(&waker_kp.public_key().unwrap(), &full_mail).unwrap();
    assert_eq!(
        full_env.sealed.ciphertext.len() - AEAD_TAG_LEN,
        POBOX_PAD_BUCKETS[0],
        "full WakeConfig must fit inside the smallest 4 KiB POBOX_PAD_BUCKETS[0] bucket"
    );
    let opened_mail = open_direct_mail(
        &waker_kp,
        &group_id,
        &waker_sk.public_key(),
        &full_env,
        NOW_UNIX,
    )
    .unwrap();
    let opened_cfg =
        SignedWakeConfig::open_from_direct_mail(&opened_mail, &waker_sk.public_key(), NOW_UNIX)
            .unwrap();
    assert_eq!(opened_cfg, full);

    // 2. Max-sized Upsert (1024 B URL + 512 B auth + 128 B accept + 512 B body) STILL fits in 4 KiB bucket!
    let url_prefix = "https://hooks.example.com/";
    let max_url = format!("{url_prefix}{}", "a".repeat(MAX_WAKE_TARGET_URL_BYTES - url_prefix.len()));
    assert_eq!(max_url.len(), MAX_WAKE_TARGET_URL_BYTES);
    let max_auth = format!("Bearer {}", "t".repeat(MAX_WAKE_AUTHORIZATION_BYTES - 7));
    assert_eq!(max_auth.len(), MAX_WAKE_AUTHORIZATION_BYTES);
    let max_accept = format!("application/{}", "x".repeat(MAX_WAKE_ACCEPT_BYTES - 12));
    assert_eq!(max_accept.len(), MAX_WAKE_ACCEPT_BYTES);
    let body_prefix = r#"{"k":""#;
    let body_suffix = r#""}"#;
    let max_body = format!(
        "{body_prefix}{}{body_suffix}",
        "b".repeat(MAX_WAKE_STATIC_BODY_BYTES - body_prefix.len() - body_suffix.len())
    );
    assert_eq!(max_body.len(), MAX_WAKE_STATIC_BODY_BYTES);

    let max_cfg = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        2,
        &max_url,
        Some(&max_auth),
        Some(&max_accept),
        max_body.as_bytes(),
        Some(NOW_UNIX + MAX_WAKE_CONFIG_TTL_SECS),
    );
    let max_cbor = max_cfg.to_canonical_cbor().unwrap();
    assert!(max_cbor.len() <= MAX_WAKE_CONFIG_BYTES);
    let max_mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_sk.public_key(),
        max_cbor,
        NOW_UNIX,
    );
    let max_env = seal_direct_mail(&waker_kp.public_key().unwrap(), &max_mail).unwrap();
    assert_eq!(
        max_env.sealed.ciphertext.len() - AEAD_TAG_LEN,
        POBOX_PAD_BUCKETS[0],
        "max-field WakeConfig DirectEnvelope must still fit in 4096 B bucket"
    );

    // 3. Minimal Upsert (no optional fields, `{}` body).
    let minimal = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        3,
        "https://hooks.example.com",
        None,
        None,
        b"{}",
        None,
    );
    let min_dec = SignedWakeConfig::from_canonical_cbor(&minimal.to_canonical_cbor().unwrap()).unwrap();
    assert_eq!(min_dec, minimal);
    min_dec.verify().unwrap();

    // 4. Clear round-trip.
    let mut clear = SignedWakeConfig {
        version: WAKE_CONFIG_VERSION,
        group_id,
        bot_device_pubkey: bot_sk.public_key(),
        waker_device_pubkey: waker_sk.public_key(),
        config_seq: 4,
        action: WakeAction::Clear,
        sig: Ed25519Signature([0u8; 64]),
    };
    clear.sign(&bot_sk).unwrap();
    let clear_cbor = clear.to_canonical_cbor().unwrap();
    let clear_dec = SignedWakeConfig::from_canonical_cbor(&clear_cbor).unwrap();
    assert_eq!(clear_dec, clear);
    clear_dec.verify().unwrap();
    assert_eq!(clear_dec.path_fp().unwrap(), None);
    clear_dec.validate_expiry_for_publish(NOW_UNIX).unwrap();
    clear_dec.validate_expiry_for_receipt(NOW_UNIX).unwrap();

    // 5. path_fp domain separation & normalization equivalence.
    let fp1 = full.path_fp().unwrap().unwrap();
    assert_eq!(fp1.len(), 8);
    assert!(fp1.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

    let same_norm = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        10,
        "https://HOOKS.EXAMPLE.COM./v1/trigger/alpha?env=prod",
        None,
        None,
        b"{}",
        None,
    );
    assert_eq!(same_norm.path_fp().unwrap().as_deref(), Some(fp1.as_str()));

    let root_a = make_signed_upsert(group_id, &bot_sk, &waker_sk, 11, "https://hooks.example.com", None, None, b"{}", None);
    let root_b = make_signed_upsert(group_id, &bot_sk, &waker_sk, 12, "https://HOOKS.EXAMPLE.COM.:443/", None, None, b"{}", None);
    assert_eq!(root_a.path_fp().unwrap(), root_b.path_fp().unwrap());

    let q_a = make_signed_upsert(group_id, &bot_sk, &waker_sk, 13, "https://hooks.example.com?k=1", None, None, b"{}", None);
    let q_b = make_signed_upsert(group_id, &bot_sk, &waker_sk, 14, "https://hooks.example.com/?k=1", None, None, b"{}", None);
    assert_eq!(q_a.path_fp().unwrap(), q_b.path_fp().unwrap());

    let diff_path = compute_wake_path_fp(&group_id, &bot_sk.public_key(), "/v1/trigger/beta?env=prod");
    let diff_group = compute_wake_path_fp(&other_group_id, &bot_sk.public_key(), "/v1/trigger/alpha?env=prod");
    let diff_bot = compute_wake_path_fp(&group_id, &other_bot_sk.public_key(), "/v1/trigger/alpha?env=prod");
    assert_ne!(fp1, diff_path);
    assert_ne!(fp1, diff_group);
    assert_ne!(fp1, diff_bot);
}

#[test]
fn crypto_binding_cbor_scope_expiry_and_rate_limit_negative_tests() {
    let group_id = GroupId([0x31; 32]);
    let other_group_id = GroupId([0x32; 32]);
    let bot_sk = Ed25519SecretKey::generate().unwrap();
    let other_bot_sk = Ed25519SecretKey::generate().unwrap();
    let waker_a_sk = Ed25519SecretKey::generate().unwrap();
    let waker_b_sk = Ed25519SecretKey::generate().unwrap();

    let cfg = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_a_sk,
        1,
        "https://hooks.example.com/v1/bot",
        Some("Bearer wake-test-canary-token-01"),
        None,
        b"{}",
        Some(NOW_UNIX + 3_600),
    );

    // Wrong sig bit flip
    let mut bad_sig = cfg.clone();
    bad_sig.sig.0[0] ^= 0x80;
    assert!(bad_sig.verify().is_err());

    // Wrong signing key rejected by sign()
    let mut wrong_signer = cfg.clone();
    assert!(wrong_signer.sign(&other_bot_sk).is_err());

    // Wrong signature domain (signed with POBOX_MAIL_DOMAIN instead of POBOX_WAKE_CONFIG_DOMAIN)
    let raw_cbor = cfg.to_canonical_cbor().unwrap();
    let mut val = decode_canonical_value_int_keys(&raw_cbor).unwrap();
    if let Value::Map(ref mut entries) = val {
        entries.retain(|(k, _)| *k != cbor_u64(14));
    }
    let unsigned_body = encode_canonical_value_int_keys(&val).unwrap();
    let mut wrong_domain_msg = Vec::new();
    wrong_domain_msg.extend_from_slice(POBOX_MAIL_DOMAIN);
    wrong_domain_msg.extend_from_slice(&unsigned_body);
    let mut wrong_domain_cfg = cfg.clone();
    wrong_domain_cfg.sig = bot_sk.sign(&wrong_domain_msg);
    assert!(wrong_domain_cfg.verify().is_err());

    // Verify positive domain check matches POBOX_WAKE_CONFIG_DOMAIN
    let mut right_domain_msg = Vec::new();
    right_domain_msg.extend_from_slice(POBOX_WAKE_CONFIG_DOMAIN);
    right_domain_msg.extend_from_slice(&unsigned_body);
    assert!(bot_sk.public_key().verify_strict(&right_domain_msg, &cfg.sig).is_ok());

    // Cross-waker forwarding: waker A forwards bot's SignedWakeConfig inside a direct mail to waker B
    let forwarded_by_a = make_direct_wake_mail(
        group_id,
        &waker_a_sk,
        waker_b_sk.public_key(),
        raw_cbor.clone(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(&forwarded_by_a, &waker_b_sk.public_key(), NOW_UNIX)
            .is_err()
    );
    // Even if bot itself mistakenly sent waker_a's SignedWakeConfig in a direct mail to waker_b:
    let misaddressed = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_b_sk.public_key(),
        raw_cbor.clone(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(&misaddressed, &waker_b_sk.public_key(), NOW_UNIX)
            .is_err()
    );
    // Wrong expected_recipient_pubkey
    let valid_mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_a_sk.public_key(),
        raw_cbor.clone(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(&valid_mail, &waker_b_sk.public_key(), NOW_UNIX)
            .is_err()
    );

    // Wrong group_id between outer mail and inner wake config
    let wrong_group_mail = make_direct_wake_mail(
        other_group_id,
        &bot_sk,
        waker_a_sk.public_key(),
        raw_cbor.clone(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(
            &wrong_group_mail,
            &waker_a_sk.public_key(),
            NOW_UNIX
        )
        .is_err()
    );

    // Wrong bot_device_pubkey vs outer sender_pubkey
    let wrong_sender_mail = make_direct_wake_mail(
        group_id,
        &other_bot_sk,
        waker_a_sk.public_key(),
        raw_cbor.clone(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(
            &wrong_sender_mail,
            &waker_a_sk.public_key(),
            NOW_UNIX
        )
        .is_err()
    );

    // Non-WakeConfig body fails open_from_direct_mail
    let mut text_mail = valid_mail.clone();
    text_mail.body = MailBody::TextMessage("hello".to_owned());
    text_mail.sign(&bot_sk).unwrap();
    assert!(
        SignedWakeConfig::open_from_direct_mail(&text_mail, &waker_a_sk.public_key(), NOW_UNIX)
            .is_err()
    );

    // MailScope::Shout and MailScope::Owner MUST reject MailBody::WakeConfig
    let shout_wake = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x44; POBOX_ID_LEN],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: bot_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: false,
        },
        body: MailBody::WakeConfig(raw_cbor.clone()),
        sig: Ed25519Signature([0u8; 64]),
    };
    assert!(shout_wake.validate().is_err());
    assert!(
        SignedWakeConfig::open_from_direct_mail(&shout_wake, &waker_a_sk.public_key(), NOW_UNIX)
            .is_err()
    );
    assert!(
        cfg.verify_for_direct_mail(&shout_wake, &waker_a_sk.public_key(), NOW_UNIX)
            .is_err()
    );

    let owner_wake = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x45; POBOX_ID_LEN],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: bot_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::WakeConfig(raw_cbor.clone()),
        sig: Ed25519Signature([0u8; 64]),
    };
    assert!(owner_wake.validate().is_err());
    assert!(
        SignedWakeConfig::open_from_direct_mail(&owner_wake, &waker_a_sk.public_key(), NOW_UNIX)
            .is_err()
    );

    // Empty and oversized MailBody::WakeConfig rejected
    assert!(MailBody::WakeConfig(vec![]).validate().is_err());
    assert!(
        MailBody::WakeConfig(vec![0u8; MAX_WAKE_CONFIG_BYTES + 1])
            .validate()
            .is_err()
    );
    assert!(SignedWakeConfig::from_canonical_cbor(&vec![0u8; MAX_WAKE_CONFIG_BYTES + 1]).is_err());

    // Unknown CBOR map key 99 rejected
    let mut with_extra = decode_canonical_value_int_keys(&raw_cbor).unwrap();
    if let Value::Map(ref mut entries) = with_extra {
        entries.push((cbor_u64(99), Value::Bool(true)));
    }
    let extra_cbor = encode_canonical_value_int_keys(&with_extra).unwrap();
    assert!(SignedWakeConfig::from_canonical_cbor(&extra_cbor).is_err());

    // Trailing bytes rejected and u32 overflow on key 11 / key 12 rejected by expect_u32
    let mut with_trailing = raw_cbor.clone();
    with_trailing.push(0x00);
    assert!(SignedWakeConfig::from_canonical_cbor(&with_trailing).is_err());
    for u32_key in [11u64, 12u64] {
        let mut map = decode_canonical_value_int_keys(&raw_cbor).unwrap();
        if let Value::Map(ref mut entries) = map {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(u32_key) {
                    *v = cbor_u64(u64::from(u32::MAX) + 1);
                }
            }
        }
        let mutated = encode_canonical_value_int_keys(&map).unwrap();
        assert!(SignedWakeConfig::from_canonical_cbor(&mutated).is_err());
    }

    // Clear with ANY stray upsert field (keys 7..=13) rejected fail-closed!
    let mut clear = SignedWakeConfig {
        version: WAKE_CONFIG_VERSION,
        group_id,
        bot_device_pubkey: bot_sk.public_key(),
        waker_device_pubkey: waker_a_sk.public_key(),
        config_seq: 2,
        action: WakeAction::Clear,
        sig: Ed25519Signature([0u8; 64]),
    };
    clear.sign(&bot_sk).unwrap();
    let clear_cbor = clear.to_canonical_cbor().unwrap();
    for (stray_key, stray_val) in [
        (7u64, cbor_text("https://hooks.example.com/a")),
        (8, cbor_text("Bearer wake-test-canary-token-01")),
        (9, cbor_text("application/json")),
        (10, cbor_bytes(b"{}".as_slice())),
        (11, cbor_u32(60)),
        (12, cbor_u32(100)),
        (13, cbor_i64(NOW_UNIX + 3_600)),
    ] {
        let mut map = decode_canonical_value_int_keys(&clear_cbor).unwrap();
        if let Value::Map(ref mut entries) = map {
            entries.push((cbor_u64(stray_key), stray_val));
        }
        let mutated = encode_canonical_value_int_keys(&map).unwrap();
        assert!(
            SignedWakeConfig::from_canonical_cbor(&mutated).is_err(),
            "Clear with stray upsert key {stray_key} must fail closed"
        );
    }

    // Invalid action tags (0, 3) rejected
    for bad_tag in [0u16, 3u16] {
        let mut map = decode_canonical_value_int_keys(&clear_cbor).unwrap();
        if let Value::Map(ref mut entries) = map {
            for (k, v) in entries.iter_mut() {
                if *k == cbor_u64(6) {
                    *v = cbor_u16(bad_tag);
                }
            }
        }
        let mutated = encode_canonical_value_int_keys(&map).unwrap();
        assert!(SignedWakeConfig::from_canonical_cbor(&mutated).is_err());
    }

    // Version != 1 and config_seq == 0 rejected
    let mut bad_ver = cfg.clone();
    bad_ver.version = 2;
    assert!(bad_ver.validate().is_err());
    let mut bad_seq = cfg.clone();
    bad_seq.config_seq = 0;
    assert!(bad_seq.validate().is_err());

    // Rate-limit / budget boundaries
    let set_limits = |min_int: u32, max_day: u32| {
        let mut c = cfg.clone();
        if let WakeAction::Upsert(ref mut u) = c.action {
            u.min_interval_secs = min_int;
            u.max_per_day = max_day;
        }
        c.validate()
    };
    assert!(set_limits(WAKE_MIN_INTERVAL_MIN_SECS - 1, WAKE_DEFAULT_MAX_PER_DAY).is_err());
    assert!(set_limits(0, WAKE_DEFAULT_MAX_PER_DAY).is_err());
    assert!(set_limits(WAKE_MIN_INTERVAL_MAX_SECS + 1, WAKE_DEFAULT_MAX_PER_DAY).is_err());
    assert!(set_limits(WAKE_MIN_INTERVAL_MIN_SECS, WAKE_MAX_PER_DAY_MIN).is_ok());
    assert!(set_limits(WAKE_MIN_INTERVAL_MAX_SECS, WAKE_MAX_PER_DAY_MAX).is_ok());
    assert!(set_limits(WAKE_DEFAULT_MIN_INTERVAL_SECS, WAKE_MAX_PER_DAY_MIN - 1).is_err());
    assert!(set_limits(WAKE_DEFAULT_MIN_INTERVAL_SECS, WAKE_MAX_PER_DAY_MAX + 1).is_err());

    // Expiry boundaries (validate, publish, receipt, open_from_direct_mail)
    for bad_exp in [0i64, -1, -1_000] {
        let mut c = cfg.clone();
        if let WakeAction::Upsert(ref mut u) = c.action {
            u.expires_at_unix = Some(bad_exp);
        }
        assert!(c.validate().is_err());
    }

    let make_with_exp = |exp: i64| {
        make_signed_upsert(
            group_id,
            &bot_sk,
            &waker_a_sk,
            5,
            "https://hooks.example.com/v1/exp",
            None,
            None,
            b"{}",
            Some(exp),
        )
    };
    assert!(make_with_exp(NOW_UNIX).validate_expiry_for_publish(NOW_UNIX).is_err());
    assert!(make_with_exp(NOW_UNIX - 1).validate_expiry_for_publish(NOW_UNIX).is_err());
    assert!(make_with_exp(NOW_UNIX + 1).validate_expiry_for_publish(NOW_UNIX).is_ok());
    assert!(
        make_with_exp(NOW_UNIX + MAX_WAKE_CONFIG_TTL_SECS)
            .validate_expiry_for_publish(NOW_UNIX)
            .is_ok()
    );
    assert!(
        make_with_exp(NOW_UNIX + MAX_WAKE_CONFIG_TTL_SECS + 1)
            .validate_expiry_for_publish(NOW_UNIX)
            .is_err()
    );

    assert!(make_with_exp(NOW_UNIX).validate_expiry_for_receipt(NOW_UNIX).is_err());
    assert!(make_with_exp(NOW_UNIX - 1).validate_expiry_for_receipt(NOW_UNIX).is_err());
    assert!(make_with_exp(NOW_UNIX + 1).validate_expiry_for_receipt(NOW_UNIX).is_ok());
    assert!(
        make_with_exp(NOW_UNIX + MAX_WAKE_CONFIG_TTL_SECS + POBOX_CLOCK_SKEW_SECS)
            .validate_expiry_for_receipt(NOW_UNIX)
            .is_ok()
    );
    assert!(
        make_with_exp(NOW_UNIX + MAX_WAKE_CONFIG_TTL_SECS + POBOX_CLOCK_SKEW_SECS + 1)
            .validate_expiry_for_receipt(NOW_UNIX)
            .is_err()
    );

    let expired_cfg = make_with_exp(NOW_UNIX);
    let expired_mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_a_sk.public_key(),
        expired_cfg.to_canonical_cbor().unwrap(),
        NOW_UNIX,
    );
    assert!(
        SignedWakeConfig::open_from_direct_mail(&expired_mail, &waker_a_sk.public_key(), NOW_UNIX)
            .is_err()
    );
}

#[test]
fn adversarial_url_host_header_and_body_validation_zero_canary_leak() {
    let url_canary = "canary-url-secret-771";
    let cgnat_url = format!("https://{}.{}.0.1/hook/{url_canary}", 100, 64);
    let too_long_url = format!(
        "https://hooks.example.com/{url_canary}/{}",
        "a".repeat(MAX_WAKE_TARGET_URL_BYTES)
    );
    let overlong_label_url = format!("https://{}.example.com/{url_canary}", "a".repeat(64));
    let overlong_fqdn_url = format!(
        "https://{}.{}.{}.{}.{}.com/{url_canary}",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50),
        "d".repeat(50),
        "e".repeat(55)
    );

    let invalid_urls: Vec<String> = vec![
        String::new(),
        too_long_url,
        // Schemes
        format!("http://hooks.example.com/{url_canary}"),
        format!("HTTPS://hooks.example.com/{url_canary}"),
        format!("Https://hooks.example.com/{url_canary}"),
        format!("ftp://hooks.example.com/{url_canary}"),
        format!("hooks.example.com/{url_canary}"),
        // IP literals (IPv4, CGNAT, IMDS, IPv6, decimal, hex, octal, shorthand)
        format!("https://127.0.0.1/{url_canary}"),
        format!("https://8.8.8.8/{url_canary}"),
        format!("https://169.254.169.254/latest/{url_canary}"),
        format!("https://192.168.1.10/{url_canary}"),
        cgnat_url,
        format!("https://[::1]/{url_canary}"),
        format!("https://[2001:db8::1]:443/{url_canary}"),
        format!("https://[::ffff:127.0.0.1]/{url_canary}"),
        format!("https://2130706433/{url_canary}"),
        format!("https://0x7f000001/{url_canary}"),
        format!("https://017700000001/{url_canary}"),
        format!("https://0177.0.0.1/{url_canary}"),
        format!("https://0x7f.0.0.0x1/{url_canary}"),
        format!("https://127.0.0.0x01/{url_canary}"),
        format!("https://127.1/{url_canary}"),
        // Non-ASCII / IDN / BiDi / whitespace / control / NUL
        format!("https://b\u{00fc}cher.example/{url_canary}"),
        format!("https://hooks.example.com/{url_canary}\u{202e}txt"),
        format!("https://hooks.example.com/{url_canary} space"),
        format!(" https://hooks.example.com/{url_canary}"),
        format!("https://hooks.example.com/{url_canary}\r\nX-Inject: 1"),
        format!("https://hooks.example.com/{url_canary}\0tail"),
        format!("https://hooks.example.com/{url_canary}\x7f"),
        // Ports
        format!("https://hooks.example.com:80/{url_canary}"),
        format!("https://hooks.example.com:8443/{url_canary}"),
        format!("https://hooks.example.com:0/{url_canary}"),
        format!("https://hooks.example.com:0443/{url_canary}"),
        format!("https://hooks.example.com:+443/{url_canary}"),
        format!("https://hooks.example.com:/{url_canary}"),
        format!("https://hooks.example.com:443:443/{url_canary}"),
        // Authority empty / userinfo
        "https://".to_owned(),
        format!("https:///{url_canary}"),
        format!("https://?{url_canary}"),
        format!("https://user:pass@hooks.example.com/{url_canary}"),
        format!("https://user@hooks.example.com/{url_canary}"),
        format!("https://@hooks.example.com/{url_canary}"),
        // Fragments & backslashes
        format!("https://hooks.example.com/{url_canary}#frag"),
        format!("https://hooks.example.com\\{url_canary}"),
        format!("https://hooks.example.com/a\\{url_canary}"),
        // Dot path segments & WHATWG-mutated path chars
        format!("https://hooks.example.com/./{url_canary}"),
        format!("https://hooks.example.com/../{url_canary}"),
        format!("https://hooks.example.com/{url_canary}/."),
        format!("https://hooks.example.com/{url_canary}/.."),
        format!("https://hooks.example.com/%2e/{url_canary}"),
        format!("https://hooks.example.com/%2e%2e/{url_canary}"),
        format!("https://hooks.example.com/%2E/{url_canary}"),
        format!("https://hooks.example.com/.%2e/{url_canary}"),
        format!("https://hooks.example.com/%2e./{url_canary}"),
        format!("https://hooks.example.com/{url_canary}\""),
        format!("https://hooks.example.com/{url_canary}<x>"),
        format!("https://hooks.example.com/{url_canary}`cmd`"),
        format!("https://hooks.example.com/{{{url_canary}}}"),
        // Blocked hostnames
        format!("https://localhost/{url_canary}"),
        format!("https://sub.localhost/{url_canary}"),
        format!("https://printer.local/{url_canary}"),
        format!("https://api.internal/{url_canary}"),
        format!("https://router.home.arpa/{url_canary}"),
        format!("https://home.arpa/{url_canary}"),
        format!("https://metadata/{url_canary}"),
        format!("https://metadata.google.internal/{url_canary}"),
        format!("https://sub.metadata.google.internal/{url_canary}"),
        format!("https://metadata.goog/{url_canary}"),
        format!("https://metadata.goog./{url_canary}"),
        format!("https://sub.metadata.goog/{url_canary}"),
        format!("https://metadata.azure.com/{url_canary}"),
        format!("https://instance-data/{url_canary}"),
        format!("https://instance-data.ec2.internal/{url_canary}"),
        format!("https://metadata.tencentyun.com/{url_canary}"),
        format!("https://metadata.packet.net/{url_canary}"),
        // DNS syntax edge cases
        format!("https://hooks.example.com../{url_canary}"),
        format!("https://.hooks.example.com/{url_canary}"),
        format!("https://hooks..example.com/{url_canary}"),
        format!("https://intranet/{url_canary}"),
        format!("https://-bad.example.com/{url_canary}"),
        format!("https://bad-.example.com/{url_canary}"),
        format!("https://my_hook.example.com/{url_canary}"),
        overlong_label_url,
        overlong_fqdn_url,
    ];

    for bad_url in &invalid_urls {
        let err = validate_wake_target_url(bad_url).unwrap_err().to_string();
        assert_no_canaries(&err, &[url_canary, "hooks.example.com", "user:pass"], "URL validator error");
    }

    // Valid URL edge cases: punycode preserved verbatim, single trailing dot, @ in path/query, port 443.
    let puny = validate_wake_target_url("https://XN--BCHER-KVA.EXAMPLE:443/hook").unwrap();
    assert_eq!(puny.url_host, "xn--bcher-kva.example");
    assert_eq!(puny.normalized_path_and_query, "/hook");

    let trail_dot = validate_wake_target_url("https://Hooks.Example.Com./v1/h").unwrap();
    assert_eq!(trail_dot.url_host, "hooks.example.com");
    assert_eq!(trail_dot.normalized_path_and_query, "/v1/h");

    let at_in_path_query =
        validate_wake_target_url("https://hooks.example.com/bots/@alice/wake?actor=a@b.example")
            .unwrap();
    assert_eq!(at_in_path_query.url_host, "hooks.example.com");
    assert_eq!(
        at_in_path_query.normalized_path_and_query,
        "/bots/@alice/wake?actor=a@b.example"
    );

    let query_no_slash = validate_wake_target_url("https://hooks.example.com?token=abc").unwrap();
    assert_eq!(query_no_slash.normalized_path_and_query, "/?token=abc");

    // Header validation (authorization & accept) — zero canary leakage
    let hdr_canary = "wake-test-canary-token-01";
    let bad_auths = [
        String::new(),
        format!(" {hdr_canary}"),
        format!("{hdr_canary} "),
        format!("{hdr_canary}\r\nInjected: 1"),
        format!("{hdr_canary}\nInjected: 1"),
        format!("{hdr_canary}\0tail"),
        format!("{hdr_canary}\ttab"),
        format!("{hdr_canary}\x7f"),
        format!("{hdr_canary}\u{00e9}"),
        format!("{hdr_canary}{}", "x".repeat(MAX_WAKE_AUTHORIZATION_BYTES)),
    ];
    for bad in &bad_auths {
        let err = validate_wake_authorization(bad).unwrap_err().to_string();
        assert_no_canaries(&err, &[hdr_canary, "Injected"], "authorization validator error");
    }
    assert!(validate_wake_authorization(&format!("Bearer {hdr_canary}")).is_ok());

    let bad_accepts = [
        String::new(),
        format!(" {hdr_canary}"),
        format!("{hdr_canary} "),
        format!("{hdr_canary}\r\nX: 1"),
        format!("{hdr_canary}\0"),
        format!("{hdr_canary}{}", "x".repeat(MAX_WAKE_ACCEPT_BYTES)),
    ];
    for bad in &bad_accepts {
        let err = validate_wake_accept(bad).unwrap_err().to_string();
        assert_no_canaries(&err, &[hdr_canary], "accept validator error");
    }
    assert!(validate_wake_accept("application/vnd.github+json").is_ok());

    // Static body validation & JSON nesting depth — zero canary leakage
    let body_canary = "wake-body-secret-canary-88";
    let depth_16 = format!(
        "{}{}{}",
        r#"{"a":"#.repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH - 1),
        r#"{"v":1}"#,
        "}".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH - 1)
    );
    let depth_17 = format!(
        "{}{{\"v\":\"{body_canary}\"}}{}",
        r#"{"a":"#.repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH),
        "}".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH)
    );
    assert!(validate_json_nesting_depth(depth_16.as_bytes(), MAX_WAKE_STATIC_BODY_JSON_DEPTH).is_ok());
    assert!(validate_wake_static_body(depth_16.as_bytes()).is_ok());

    let depth_17_err = validate_wake_static_body(depth_17.as_bytes()).unwrap_err().to_string();
    assert_no_canaries(&depth_17_err, &[body_canary], "depth-17 error");

    // Brackets inside escaped JSON string must NOT trigger depth limit.
    let escaped_brackets = br#"{"msg":"{{{{{{{{{{{{{{{{{{{{[[[[\\\"}}}}]]]]"}"#;
    assert!(validate_wake_static_body(escaped_brackets).is_ok());

    let over_512 = format!(r#"{{"k":"{body_canary}{}"}}"#, "z".repeat(MAX_WAKE_STATIC_BODY_BYTES));
    let invalid_bodies: Vec<Vec<u8>> = vec![
        vec![],
        b"{".to_vec(),
        over_512.into_bytes(),
        vec![b'{', 0xFF, b'}'],
        format!(r#"["{body_canary}"]"#).into_bytes(),
        b"null".to_vec(),
        b"true".to_vec(),
        b"12345".to_vec(),
        format!(r#""{body_canary}""#).into_bytes(),
        format!(r#"{{bad:"{body_canary}"}}"#).into_bytes(),
        format!(r#"{{"k":"{body_canary}"}} trailing"#).into_bytes(),
        format!(r#"{{"k":"{body_canary}""#).into_bytes(),
    ];
    for bad in &invalid_bodies {
        let err = validate_wake_static_body(bad).unwrap_err().to_string();
        assert_no_canaries(&err, &[body_canary], "static_body validator error");
    }
    assert!(validate_wake_static_body(b"{}").is_ok());
}

fn assert_send_sync_clone_zeroize_on_drop<T: Send + Sync + Clone + ZeroizeOnDrop>() {}

#[test]
fn traits_zeroize_and_redacted_debug() {
    assert_send_sync_clone_zeroize_on_drop::<ParsedWakeUrl>();
    assert_send_sync_clone_zeroize_on_drop::<WakeUpsertConfig>();
    assert_send_sync_clone_zeroize_on_drop::<WakeAction>();
    assert_send_sync_clone_zeroize_on_drop::<SignedWakeConfig>();
    assert_send_sync_clone_zeroize_on_drop::<MailBody>();
    assert_send_sync_clone_zeroize_on_drop::<SignedMailPayload>();

    let group_id = GroupId([0x77; 32]);
    let bot_sk = Ed25519SecretKey::generate().unwrap();
    let waker_sk = Ed25519SecretKey::generate().unwrap();

    let url_canary =
        "https://hooks.debug-canary.example/v1/secret-path-999?token=debug-query-998";
    let auth_canary = "Bearer wake-test-canary-token-01";
    let accept_canary = "application/vnd.debug-accept-997+json";
    let body_canary = r#"{"secret":"debug-body-996"}"#;
    let secret_canaries = [
        "secret-path-999",
        "debug-query-998",
        auth_canary,
        "wake-test-canary-token-01",
        accept_canary,
        "debug-accept-997",
        body_canary,
        "debug-body-996",
    ];

    let mut parsed = validate_wake_target_url(url_canary).unwrap();
    let parsed_dbg = format!("{parsed:?}");
    assert!(parsed_dbg.contains("hooks.debug-canary.example"));
    assert_no_canaries(&parsed_dbg, &secret_canaries, "ParsedWakeUrl Debug");
    parsed.zeroize();
    assert!(parsed.url_host.is_empty());
    assert!(parsed.normalized_path_and_query.is_empty());

    let mut cfg = make_signed_upsert(
        group_id,
        &bot_sk,
        &waker_sk,
        7,
        url_canary,
        Some(auth_canary),
        Some(accept_canary),
        body_canary.as_bytes(),
        Some(NOW_UNIX + 3_600),
    );
    let cfg_dbg = format!("{cfg:?}");
    assert_no_canaries(&cfg_dbg, &secret_canaries, "SignedWakeConfig Debug");
    assert_no_canaries(&cfg_dbg, &[url_canary, "hooks.debug-canary.example"], "SignedWakeConfig Debug URL");

    let action_dbg = format!("{:?}", cfg.action);
    assert_no_canaries(&action_dbg, &secret_canaries, "WakeAction Debug");
    assert_no_canaries(&action_dbg, &[url_canary, "hooks.debug-canary.example"], "WakeAction Debug URL");

    let mail = make_direct_wake_mail(
        group_id,
        &bot_sk,
        waker_sk.public_key(),
        cfg.to_canonical_cbor().unwrap(),
        NOW_UNIX,
    );
    let mail_dbg = format!("{mail:?}");
    assert!(mail_dbg.contains("WakeConfig(len="));
    assert_no_canaries(&mail_dbg, &secret_canaries, "SignedMailPayload Debug");

    cfg.zeroize();
    assert_eq!(cfg.config_seq, 0);
    assert_eq!(cfg.sig.0, [0u8; 64]);
    match &cfg.action {
        WakeAction::Upsert(u) => {
            assert!(u.target_url.is_empty());
            assert!(u.authorization.is_none());
            assert!(u.accept.is_none());
            assert!(u.static_body.is_empty());
            assert_eq!(u.min_interval_secs, 0);
            assert_eq!(u.max_per_day, 0);
            assert!(u.expires_at_unix.is_none());
        }
        WakeAction::Clear => panic!("expected Upsert variant after zeroize"),
    }
}
