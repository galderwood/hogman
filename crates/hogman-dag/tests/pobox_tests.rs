//! Unit and adversarial tests for the Unified PO Box crypto primitives and wire types (Draft v5).

use hogman_dag::cbor::CanonicalCbor;
use hogman_dag::pobox::{
    DeviceAddBody, DirectEnvelope, DoorKind, DoorOpenPayload, KnockPayload, MAX_DOOR_DROP_BYTES,
    MAX_POBOX_ENVELOPE_BYTES, MAX_SECRET_DROP_BYTES, MAX_TEXT_MESSAGE_BYTES, MailBody, MailScope,
    POBOX_CLOCK_SKEW_SECS, POBOX_DEFAULT_MAX_DROPS, POBOX_MAX_DROPS_LIMIT, POBOX_TTL_SECS,
    POBOX_VERSION, ShoutEnvelope, SignedMailPayload, compute_door_sas, open_direct_mail,
    open_door_drop, open_owner_mail, open_shout_mail, parse_door_key, seal_direct_mail,
    seal_door_drop, seal_owner_mail, seal_shout_mail, verify_door_payload_bytes,
};
use hogman_dag::{
    Ed25519SecretKey, Ed25519Signature, EntryHash, Gmk, GroupId, HybridKemKeyPair, HybridSealedBox,
    SigAlg, WrapAlg, X25519PublicKey, compute_owner_ek_hash, open_hybrid_raw, seal_hybrid_raw,
    sign_device_pop,
};

const NOW_UNIX: i64 = 1_760_000_000;

#[allow(clippy::too_many_arguments)]
fn make_door(
    group_id: GroupId,
    owner_sk: &Ed25519SecretKey,
    opener_sk: &Ed25519SecretKey,
    door_kind: DoorKind,
    owner_epoch: u64,
    genesis_pk_owner: Option<hogman_dag::Ed25519PublicKey>,
    owner_ek_hash: Option<[u8; 32]>,
    ttl_secs: i64,
) -> (DoorOpenPayload, HybridKemKeyPair) {
    let door_kp = HybridKemKeyPair::generate().unwrap();
    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id: [0x11; 16],
        group_id,
        genesis_hash: EntryHash([0x22; 32]),
        owner_epoch,
        pk_owner: owner_sk.public_key(),
        genesis_pk_owner,
        owner_ek_hash,
        pen_slug: "homelab".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        relay_urls: vec!["https://relay.example/".to_owned()],
        door_kind,
        opener_pubkey: opener_sk.public_key(),
        door_ek: door_kp.public_key().unwrap(),
        opened_at_unix: NOW_UNIX,
        expires_at_unix: NOW_UNIX + ttl_secs,
        max_drops: POBOX_DEFAULT_MAX_DROPS,
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    door.sign(opener_sk).unwrap();
    (door, door_kp)
}

fn make_knock(
    door: &DoorOpenPayload,
    dev_sk: &Ed25519SecretKey,
    handle: &str,
    device_name: &str,
    wants_host: bool,
    sent_at_unix: i64,
) -> (KnockPayload, HybridKemKeyPair) {
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let ek_device = dev_kp.public_key().unwrap();
    let device_pop = sign_device_pop(dev_sk, &door.group_id, &ek_device).unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: door.door_id,
        group_id: door.group_id,
        opener_pubkey: door.opener_pubkey,
        pk_device: dev_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device,
        device_pop,
        handle: handle.to_owned(),
        device_name: device_name.to_owned(),
        wants_host,
        sent_at_unix,
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    knock.sign(dev_sk).unwrap();
    (knock, dev_kp)
}

#[test]
fn hybrid_seal_roundtrip_and_adversarial_failures() {
    let kp = HybridKemKeyPair::generate().unwrap();
    let ek = kp.public_key().unwrap();
    let other_kp = HybridKemKeyPair::generate().unwrap();
    let group_id = GroupId([0xAA; 32]);
    let other_group = GroupId([0xBB; 32]);
    let aad = b"test-aad-v1";
    let pt = b"hello post-quantum hybrid seal";

    let sealed = seal_hybrid_raw(&ek, &group_id, aad, pt).unwrap();
    let cbor = sealed.to_canonical_cbor().unwrap();
    let decoded = HybridSealedBox::from_canonical_cbor(&cbor).unwrap();
    assert_eq!(
        open_hybrid_raw(&kp, &group_id, aad, &decoded)
            .unwrap()
            .as_slice(),
        pt
    );

    // Wrong keypair, wrong group_id, wrong AAD, tampered ciphertext must all fail closed.
    assert!(open_hybrid_raw(&other_kp, &group_id, aad, &decoded).is_err());
    assert!(open_hybrid_raw(&kp, &other_group, aad, &decoded).is_err());
    assert!(open_hybrid_raw(&kp, &group_id, b"other-aad", &decoded).is_err());

    let mut tampered = decoded.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(open_hybrid_raw(&kp, &group_id, aad, &tampered).is_err());

    // Small-order X25519 ephemeral public key must fail closed on open.
    let mut small_order = decoded.clone();
    small_order.eph_x25519_pk = X25519PublicKey([0u8; 32]);
    assert!(open_hybrid_raw(&kp, &group_id, aad, &small_order).is_err());

    // Small-order X25519 recipient public key (order 2 point [1, 0, ...]) must fail closed on seal.
    let mut bad_ek = ek.clone();
    let mut order2 = [0u8; 32];
    order2[0] = 1;
    bad_ek.ek_x25519 = X25519PublicKey(order2);
    assert!(seal_hybrid_raw(&bad_ek, &group_id, aad, pt).is_err());

    // Unimplemented reserved WrapAlg tier must fail closed on seal and decode.
    let mut reserved_ek = ek;
    reserved_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    assert!(seal_hybrid_raw(&reserved_ek, &group_id, aad, pt).is_err());

    let mut reserved_box = decoded.clone();
    reserved_box.wrap_alg = WrapAlg::ReservedHybridTier2;
    assert!(reserved_box.validate().is_err());

    // Undersized ciphertext (< 16 B Poly1305 tag) must fail closed on encode/decode.
    let mut short_ct = decoded;
    short_ct.ciphertext.truncate(15);
    assert!(short_ct.to_canonical_cbor().is_err());

    // Oversized raw CBOR must fail pre-decode bound check.
    let huge = vec![0u8; MAX_POBOX_ENVELOPE_BYTES + 1];
    assert!(HybridSealedBox::from_canonical_cbor(&huge).is_err());
    assert!(DirectEnvelope::from_canonical_cbor(&huge).is_err());
    assert!(ShoutEnvelope::from_canonical_cbor(&huge).is_err());
    assert!(DoorOpenPayload::from_canonical_cbor(&vec![0u8; MAX_DOOR_DROP_BYTES + 1]).is_err());
    assert!(KnockPayload::from_canonical_cbor(&vec![0u8; MAX_DOOR_DROP_BYTES + 1]).is_err());
}

#[test]
fn parse_door_key_rejects_malformed_inputs() {
    let valid_id = "AAAAAAAAAAAAAAAAAAAAAA"; // 16 zero bytes
    let valid_hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes
    let valid_secret = "BBBBBBBBBBBBBBBBBBBBBA"; // 16 bytes with zero trailing bits
    let valid = format!("hgd1.{valid_id}.{valid_hash}.{valid_secret}");
    assert!(parse_door_key(&valid).is_ok());

    let giant = format!("hgd1.{}.{valid_hash}.{valid_secret}", "A".repeat(4096));
    let old_three_part = format!("hgd1.{valid_id}.{valid_hash}");
    let non_canonical_trailing = format!("hgd1.AAAAAAAAAAAAAAAAAAAAAB.{valid_hash}.{valid_secret}");
    for bad in [
        "",
        "hgd1_",
        old_three_part.as_str(),
        non_canonical_trailing.as_str(),
        "HGD1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        "hgd1.AAAAAAAAAAAAAAAAAAAAAA=.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        "hgd1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA.",
        "hgd1.AAAAAAAAA AAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        "hgd1.AAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        "hgd1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAA",
        "hgd1.éAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        giant.as_str(),
    ] {
        assert!(parse_door_key(bad).is_err(), "expected error for {bad:?}");
    }
}

#[test]
fn door_key_pinning_drop_roundtrip_wire_size_and_sas() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let joiner_sk = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId([0x42; 32]);

    let (door, door_kp) = make_door(
        group_id,
        &owner_sk,
        &owner_sk,
        DoorKind::JoinPen,
        1,
        None,
        None,
        600,
    );
    door.verify_active_at(NOW_UNIX).unwrap();
    assert!(
        door.verify_active_at(door.expires_at_unix + POBOX_CLOCK_SKEW_SECS + 1)
            .is_err()
    );
    let door_cbor = door.to_canonical_cbor().unwrap();
    let door_secret = [0x7Eu8; 16];
    let key = door.format_door_key(&door_secret).unwrap();
    assert!(key.starts_with("hgd1."));
    let (parsed_id, parsed_pin, parsed_secret) = parse_door_key(&key).unwrap();
    assert_eq!(parsed_id, door.door_id);
    assert_eq!(parsed_secret, door_secret);

    // Undomained raw BLAKE3 hash must NOT match domain-separated payload_pin.
    let raw_hash = *blake3::hash(&door_cbor).as_bytes();
    assert!(verify_door_payload_bytes(&door_cbor, &parsed_id, &raw_hash).is_err());

    // Unsigned door must refuse to format a door key.
    let mut unsigned_door = door.clone();
    unsigned_door.sig = Ed25519Signature::from_bytes([0u8; 64]);
    assert!(unsigned_door.format_door_key(&door_secret).is_err());

    let verified_door = verify_door_payload_bytes(&door_cbor, &parsed_id, &parsed_pin).unwrap();
    assert_eq!(verified_door, door);

    // Tampered payload byte must fail constant-time hash check BEFORE decode.
    let mut tampered_cbor = door_cbor.clone();
    tampered_cbor[0] ^= 0x01;
    assert!(verify_door_payload_bytes(&tampered_cbor, &parsed_id, &parsed_pin).is_err());

    // Wrong door_id expectation must fail.
    let wrong_id = [0x99; 16];
    assert!(verify_door_payload_bytes(&door_cbor, &wrong_id, &parsed_pin).is_err());

    // Door drop roundtrip + 8 KiB wire ceiling check.
    let (knock, _) = make_knock(
        &door,
        &joiner_sk,
        "alice",
        "alice-laptop",
        true,
        NOW_UNIX + 5,
    );
    let sealed_drop = seal_door_drop(&door, &door_secret, &knock).unwrap();
    let drop_wire = sealed_drop.to_canonical_cbor().unwrap();
    assert!(
        drop_wire.len() <= MAX_DOOR_DROP_BYTES,
        "door drop wire {} bytes exceeded {MAX_DOOR_DROP_BYTES}",
        drop_wire.len()
    );
    let opened = open_door_drop(&door, &door_secret, &door_kp, &sealed_drop).unwrap();
    assert_eq!(opened, knock);

    // Wrong door_secret must fail closed (registry cannot forge drop without door_secret).
    let mut wrong_secret = door_secret;
    wrong_secret[0] ^= 0x01;
    assert!(open_door_drop(&door, &wrong_secret, &door_kp, &sealed_drop).is_err());

    // Non-4096 padded door drop must fail BEFORE KEM/AEAD.
    let mut bad_bucket = sealed_drop;
    bad_bucket.ciphertext.resize(5000 + 16, 0);
    assert!(open_door_drop(&door, &door_secret, &door_kp, &bad_bucket).is_err());

    // Full-transcript SAS format & sensitivity to wants_host / device_name.
    let sas = compute_door_sas(&door_cbor, &knock).unwrap();
    assert_eq!(sas.len(), 7);
    assert_eq!(sas.as_bytes()[3], b'-');
    assert!(compute_door_sas(&[], &knock).is_err());
    let (knock_personal, _) = make_knock(
        &door,
        &joiner_sk,
        "alice",
        "alice-laptop",
        false,
        NOW_UNIX + 5,
    );
    let sas_personal = compute_door_sas(&door_cbor, &knock_personal).unwrap();
    assert_ne!(sas, sas_personal);

    // Unimplemented SigAlg on KnockPayload must fail closed.
    let mut bad_alg_knock = knock.clone();
    bad_alg_knock.device_key_alg = SigAlg::ReservedTier3;
    assert!(bad_alg_knock.validate().is_err());

    // Out-of-window knock timestamp must fail.
    let (late_knock, _) = make_knock(
        &door,
        &joiner_sk,
        "alice",
        "alice-laptop",
        false,
        door.expires_at_unix + POBOX_CLOCK_SKEW_SECS + 1,
    );
    assert!(seal_door_drop(&door, &door_secret, &late_knock).is_err());

    // DoorOpenPayload negative/zero timestamp, zero genesis_hash, duplicate relay URLs, epoch-1 genesis_pk_owner.
    let mut bad_ts = door.clone();
    bad_ts.opened_at_unix = 0;
    assert!(bad_ts.validate().is_err());

    let mut bad_genesis = door.clone();
    bad_genesis.genesis_hash = EntryHash::ZERO;
    assert!(bad_genesis.validate().is_err());

    let mut dup_relays = door.clone();
    dup_relays.relay_urls = vec![
        "https://relay.example/".to_owned(),
        "https://relay.example".to_owned(),
    ];
    assert!(dup_relays.validate().is_err());

    let mut epoch1_gpk = door.clone();
    epoch1_gpk.genesis_pk_owner = Some(joiner_sk.public_key());
    assert!(epoch1_gpk.validate().is_err());

    // AddOwnDevice at owner_epoch > 1 without genesis_pk_owner must fail closed.
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let mut bad_door = door.clone();
    bad_door.door_kind = DoorKind::AddOwnDevice;
    bad_door.opener_pubkey = member_sk.public_key();
    bad_door.owner_epoch = 2;
    bad_door.genesis_pk_owner = None;
    assert!(bad_door.validate().is_err());

    // AddOwnDevice rejects wants_host == true (with distinct genesis_pk_owner at owner_epoch 2).
    let old_owner_sk = Ed25519SecretKey::generate().unwrap();
    let (member_door, _) = make_door(
        group_id,
        &owner_sk,
        &member_sk,
        DoorKind::AddOwnDevice,
        2,
        Some(old_owner_sk.public_key()),
        None,
        600,
    );
    let (host_knock, _) = make_knock(
        &member_door,
        &joiner_sk,
        "bob",
        "bob-srv",
        true,
        NOW_UNIX + 1,
    );
    assert!(seal_door_drop(&member_door, &door_secret, &host_knock).is_err());

    // TTL > 7d and max_drops > 10 (POBOX_MAX_DROPS_LIMIT) must fail validation.
    let mut bad_ttl = door.clone();
    bad_ttl.expires_at_unix = bad_ttl.opened_at_unix + POBOX_TTL_SECS + 1;
    assert!(bad_ttl.validate().is_err());
    assert_eq!(POBOX_MAX_DROPS_LIMIT, 10);
    let mut bad_drops = door;
    bad_drops.max_drops = 11;
    assert!(bad_drops.validate().is_err());
}

#[test]
fn direct_mail_max_secret_drop_fits_under_56k_and_checks_bindings() {
    let sender_sk = Ed25519SecretKey::generate().unwrap();
    let recip_sk = Ed25519SecretKey::generate().unwrap();
    let recip_kp = HybridKemKeyPair::generate().unwrap();
    let recip_ek = recip_kp.public_key().unwrap();
    let group_id = GroupId([0x10; 32]);

    let max_secret = vec![0x5Au8; MAX_SECRET_DROP_BYTES];
    let mut payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x33; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: sender_sk.public_key(),
        scope: MailScope::Direct {
            recipient_device_pubkey: recip_sk.public_key(),
        },
        body: MailBody::SecretDrop(max_secret),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    payload.sign(&sender_sk).unwrap();
    payload.verify_freshness(NOW_UNIX).unwrap();
    assert!(
        payload
            .verify_freshness(NOW_UNIX + POBOX_TTL_SECS + POBOX_CLOCK_SKEW_SECS + 1)
            .is_err()
    );
    assert!(
        payload
            .verify_freshness(NOW_UNIX - POBOX_CLOCK_SKEW_SECS - 1)
            .is_err()
    );

    let env = seal_direct_mail(&recip_ek, &payload).unwrap();
    let env_wire = env.to_canonical_cbor().unwrap();
    assert!(
        env_wire.len() <= MAX_POBOX_ENVELOPE_BYTES,
        "max SecretDrop DirectEnvelope {} bytes exceeded {MAX_POBOX_ENVELOPE_BYTES}",
        env_wire.len()
    );
    let opened =
        open_direct_mail(&recip_kp, &group_id, &recip_sk.public_key(), &env, NOW_UNIX).unwrap();
    assert_eq!(opened, payload);

    // Expired freshness window fails inside open_direct_mail.
    assert!(
        open_direct_mail(
            &recip_kp,
            &group_id,
            &recip_sk.public_key(),
            &env,
            NOW_UNIX + POBOX_TTL_SECS + POBOX_CLOCK_SKEW_SECS + 1,
        )
        .is_err()
    );

    // Non-bucket ciphertext length fails envelope validation.
    let mut bad_ct = env.clone();
    bad_ct.sealed.ciphertext.resize(5000 + 16, 0);
    assert!(bad_ct.validate().is_err());

    // Oversized SecretDrop and TextMessage must fail closed.
    let mut too_big = payload.clone();
    too_big.body = MailBody::SecretDrop(vec![0u8; MAX_SECRET_DROP_BYTES + 1]);
    assert!(too_big.validate().is_err());
    too_big.body = MailBody::TextMessage("a".repeat(MAX_TEXT_MESSAGE_BYTES + 1));
    assert!(too_big.validate().is_err());

    // Zero/negative sent_at_unix must fail closed.
    let mut zero_ts = payload;
    zero_ts.sent_at_unix = 0;
    assert!(zero_ts.validate().is_err());

    // Tampered outer sender_pubkey or msg_id must fail AEAD open.
    let mut swapped_sender = env.clone();
    swapped_sender.sender_device_pubkey = recip_sk.public_key();
    assert!(
        open_direct_mail(
            &recip_kp,
            &group_id,
            &recip_sk.public_key(),
            &swapped_sender,
            NOW_UNIX
        )
        .is_err()
    );
    let mut swapped_id = env;
    swapped_id.msg_id[0] ^= 0xFF;
    assert!(
        open_direct_mail(
            &recip_kp,
            &group_id,
            &recip_sk.public_key(),
            &swapped_id,
            NOW_UNIX
        )
        .is_err()
    );
}

#[test]
fn owner_lane_device_add_roundtrip_and_spoofing_rejection() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_kp = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let other_sk = Ed25519SecretKey::generate().unwrap();
    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId([0x77; 32]);

    let (door, _) = make_door(
        group_id,
        &owner_sk,
        &member_sk,
        DoorKind::AddOwnDevice,
        1,
        None,
        Some(owner_ek_hash),
        600,
    );
    let (knock, _) = make_knock(&door, &new_dev_sk, "bob", "bob-phone", false, NOW_UNIX + 10);

    let mut payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x55; 16],
        sent_at_unix: NOW_UNIX + 12,
        sender_pubkey: member_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(DeviceAddBody {
            knock_payload: knock,
        })),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    payload.sign(&member_sk).unwrap();

    // Wrong owner_ek_hash commitment must fail on seal.
    let mut bad_hash = owner_ek_hash;
    bad_hash[0] ^= 1;
    assert!(seal_owner_mail(&owner_ek, &bad_hash, &payload).is_err());

    let env = seal_owner_mail(&owner_ek, &owner_ek_hash, &payload).unwrap();
    let opened = open_owner_mail(&owner_kp, &group_id, 1, &env, NOW_UNIX + 12).unwrap();
    assert_eq!(opened, payload);

    // Wrong owner_epoch must fail closed.
    assert!(open_owner_mail(&owner_kp, &group_id, 2, &env, NOW_UNIX + 12).is_err());

    // Spoofed knock from another opener must fail on seal.
    let mut spoofed = payload.clone();
    spoofed.sender_pubkey = other_sk.public_key();
    spoofed.sign(&other_sk).unwrap();
    assert!(seal_owner_mail(&owner_ek, &owner_ek_hash, &spoofed).is_err());

    // Stale knock (> 7d + 120s older than outer payload) must fail on seal.
    let mut stale_payload = payload;
    stale_payload.sent_at_unix = NOW_UNIX + 10 + POBOX_TTL_SECS + POBOX_CLOCK_SKEW_SECS + 1;
    stale_payload.sign(&member_sk).unwrap();
    assert!(seal_owner_mail(&owner_ek, &owner_ek_hash, &stale_payload).is_err());

    // wants_host == true in DeviceAddRequest must fail closed.
    let (host_knock, _) = make_knock(&door, &new_dev_sk, "bob", "bob-srv", true, NOW_UNIX + 10);
    let bad_body = DeviceAddBody {
        knock_payload: host_knock,
    };
    assert!(bad_body.validate().is_err());
}

#[test]
fn shout_roundtrip_pinned_binding_epoch_zero_and_secret_drop_forbidden() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let gmk = Gmk::generate().unwrap();
    let next_gmk = Gmk::generate().unwrap();
    let group_id = GroupId([0x99; 32]);

    // SecretDrop and AgentResult are strictly forbidden in #pen shouts.
    let bad_shout = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x01; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: member_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: false,
        },
        body: MailBody::SecretDrop(b"nope".to_vec()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    assert!(bad_shout.validate().is_err());

    let bad_agent_shout = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x04; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: member_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: false,
        },
        body: MailBody::AgentResult(b"nope".to_vec()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    assert!(bad_agent_shout.validate().is_err());

    // gmk_epoch == 0 must fail closed.
    let epoch0 = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x03; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: owner_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 0,
            pinned: false,
        },
        body: MailBody::TextMessage("invalid epoch".to_owned()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    assert!(epoch0.validate().is_err());

    let mut pinned = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x02; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: owner_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: true,
        },
        body: MailBody::TextMessage("maintenance tonight at 22:00 UTC".to_owned()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    pinned.sign(&owner_sk).unwrap();

    let env = seal_shout_mail(&gmk, &pinned).unwrap();
    let opened = open_shout_mail(&gmk, &group_id, 1, &env, NOW_UNIX).unwrap();
    assert_eq!(opened, pinned);

    // Wrong GMK, wrong epoch, expected_gmk_epoch == 0, or flipped `pinned` bit must fail closed.
    assert!(open_shout_mail(&next_gmk, &group_id, 1, &env, NOW_UNIX).is_err());
    assert!(open_shout_mail(&gmk, &group_id, 2, &env, NOW_UNIX).is_err());
    assert!(open_shout_mail(&gmk, &group_id, 0, &env, NOW_UNIX).is_err());
    let mut unpinned = env;
    unpinned.pinned = false;
    assert!(open_shout_mail(&gmk, &group_id, 1, &unpinned, NOW_UNIX).is_err());
}
