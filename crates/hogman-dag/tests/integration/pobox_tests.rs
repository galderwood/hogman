//! Unit and adversarial tests for the Unified PO Box crypto primitives and wire types (Draft v5).

use ciborium::Value;
use hogman_dag::cbor::{
    CanonicalCbor, cbor_u64, decode_canonical_value_int_keys, encode_canonical_value_int_keys,
};
use hogman_dag::pobox::{
    DeviceAddBody, DirectEnvelope, DoorKind, DoorOpenPayload, DoorSecret, KnockPayload,
    MAX_DOOR_DROP_BYTES, MAX_POBOX_ENVELOPE_BYTES, MAX_SECRET_DROP_BYTES, MAX_SEND_DECISION_BYTES,
    MAX_SEND_OFFER_BYTES, MAX_TEXT_MESSAGE_BYTES, MailBody, MailScope, OwnerEnvelope,
    POBOX_CLOCK_SKEW_SECS, POBOX_DEFAULT_MAX_DROPS, POBOX_MAX_DROPS_LIMIT,
    POBOX_SHOUT_PAD_BUCKETS, POBOX_TTL_SECS, POBOX_VERSION, ShoutEnvelope, SignedMailPayload,
    compute_door_drop_id, compute_door_sas, open_direct_mail, open_door_drop, open_owner_mail,
    open_shout_mail, parse_door_key, seal_direct_mail, seal_door_drop, seal_owner_mail,
    seal_shout_mail, verify_door_payload_bytes,
};
use hogman_dag::{
    AEAD_TAG_LEN, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, EntryHash, Gmk, GroupId,
    HybridKemKeyPair, HybridSealedBox, KeyCommit, SigAlg, WrapAlg, WrappedGmk, compute_key_commit,
    compute_owner_ek_hash, sign_device_pop, unwrap_gmk,
};
use subtle::ConstantTimeEq;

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
fn oversized_cbor_rejected_pre_decode() {
    // Oversized raw CBOR must fail pre-decode bound check.
    let huge = vec![0u8; MAX_POBOX_ENVELOPE_BYTES + 1];
    assert!(HybridSealedBox::from_canonical_cbor(&huge).is_err());
    assert!(DirectEnvelope::from_canonical_cbor(&huge).is_err());
    assert!(OwnerEnvelope::from_canonical_cbor(&huge).is_err());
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
    let lead_space = format!(" {valid}");
    let trail_space = format!("{valid} ");
    let lead_nl = format!("\n{valid}");
    let trail_nl = format!("{valid}\n");
    let lead_nbsp = format!("\u{00A0}{valid}");
    let trail_nbsp = format!("{valid}\u{00A0}");
    let lead_em = format!("\u{2003}{valid}");
    let trail_em = format!("{valid}\u{2003}");
    for bad in [
        "",
        "hgd1_",
        old_three_part.as_str(),
        non_canonical_trailing.as_str(),
        lead_space.as_str(),
        trail_space.as_str(),
        lead_nl.as_str(),
        trail_nl.as_str(),
        lead_nbsp.as_str(),
        trail_nbsp.as_str(),
        lead_em.as_str(),
        trail_em.as_str(),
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
    let door_secret = DoorSecret::from_bytes([0x7Eu8; 16]);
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

    // Wrong door_secret, wrong door_kp, and tampered ciphertext must all collapse to the exact same error.
    let mut wrong_secret_bytes = *door_secret.as_bytes();
    wrong_secret_bytes[0] ^= 0x01;
    let wrong_secret = DoorSecret::from_bytes(wrong_secret_bytes);
    let other_door_kp = HybridKemKeyPair::generate().unwrap();
    let mut tampered_drop = sealed_drop.clone();
    tampered_drop.ciphertext[0] ^= 0x01;

    let err_wrong_secret =
        open_door_drop(&door, &wrong_secret, &door_kp, &sealed_drop).unwrap_err();
    let err_wrong_kp =
        open_door_drop(&door, &door_secret, &other_door_kp, &sealed_drop).unwrap_err();
    let err_tampered = open_door_drop(&door, &door_secret, &door_kp, &tampered_drop).unwrap_err();
    assert_eq!(err_wrong_secret.to_string(), err_wrong_kp.to_string());
    assert_eq!(err_wrong_secret.to_string(), err_tampered.to_string());

    // Non-4096 padded door drop must fail BEFORE KEM/AEAD.
    let mut bad_bucket = sealed_drop;
    bad_bucket.ciphertext.resize(5000 + 16, 0);
    assert!(open_door_drop(&door, &door_secret, &door_kp, &bad_bucket).is_err());

    // Full-transcript SAS format & sensitivity to wants_host / device_name.
    let sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();
    assert_eq!(sas.len(), 7);
    assert_eq!(sas.as_bytes()[3], b'-');
    assert!(compute_door_sas(&door, &[], &knock).is_err());
    let (knock_personal, _) = make_knock(
        &door,
        &joiner_sk,
        "alice",
        "alice-laptop",
        false,
        NOW_UNIX + 5,
    );
    let sas_personal = compute_door_sas(&door, &door_cbor, &knock_personal).unwrap();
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

    // TTL > 7d and max_drops > 100 (POBOX_MAX_DROPS_LIMIT) must fail validation.
    let mut bad_ttl = door.clone();
    bad_ttl.expires_at_unix = bad_ttl.opened_at_unix + POBOX_TTL_SECS + 1;
    assert!(bad_ttl.validate().is_err());
    assert_eq!(POBOX_DEFAULT_MAX_DROPS, 100);
    assert_eq!(POBOX_MAX_DROPS_LIMIT, 100);
    let mut max_ok = door.clone();
    max_ok.max_drops = 100;
    assert!(max_ok.validate().is_ok());
    let mut bad_drops = door;
    bad_drops.max_drops = 101;
    assert!(bad_drops.validate().is_err());

    // Door drop IDs are deterministic and domain-separated from raw BLAKE3.
    let drop_id = compute_door_drop_id(b"sample-sealed-cbor");
    assert_eq!(drop_id, compute_door_drop_id(b"sample-sealed-cbor"));
    assert_ne!(drop_id, compute_door_drop_id(b"other-sealed-cbor"));
    assert_ne!(drop_id, *blake3::hash(b"sample-sealed-cbor").as_bytes());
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

fn fixture_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in fixture"))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated value for {key} in fixture"));
    rest[..end].to_owned()
}

fn fixture_bytes<const N: usize>(json: &str, key: &str) -> [u8; N] {
    hex::decode(fixture_field(json, key))
        .unwrap()
        .try_into()
        .unwrap()
}

fn load_fixture_kem_kp() -> HybridKemKeyPair {
    let json = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/wrapped_gmk_v2_vector.json"));
    let wrap_alg = WrapAlg::from_u16(fixture_field(json, "wrap_alg").parse().unwrap()).unwrap();
    let dk_mlkem = fixture_bytes(json, "mlkem_dk");
    let ek_mlkem = fixture_bytes(json, "mlkem_ek");
    let sk_x25519 = fixture_bytes(json, "x25519_seed");
    let ek_x25519 = fixture_bytes(json, "x25519_ek");
    HybridKemKeyPair::from_raw_parts(wrap_alg, dk_mlkem, ek_mlkem, sk_x25519, ek_x25519).unwrap()
}

#[test]
fn wrapped_gmk_frozen_decrypt_vector() {
    let json = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/wrapped_gmk_v2_vector.json"));
    let kp = load_fixture_kem_kp();
    let group_id = GroupId(fixture_bytes(json, "group_id"));
    let owner_epoch: u64 = fixture_field(json, "owner_epoch").parse().unwrap();
    let gmk_epoch: u64 = fixture_field(json, "gmk_epoch").parse().unwrap();
    let target_pubkey = Ed25519PublicKey(fixture_bytes(json, "target_pubkey"));
    let wrapped_cbor = hex::decode(fixture_field(json, "wrapped_gmk_cbor")).unwrap();
    let expected_gmk = Gmk::from_bytes(fixture_bytes(json, "expected_gmk"));
    let expected_commit = KeyCommit(fixture_bytes(json, "expected_key_commit"));

    let wrapped = WrappedGmk::from_canonical_cbor(&wrapped_cbor).unwrap();
    let actual_gmk = unwrap_gmk(
        &wrapped,
        &kp,
        &group_id,
        owner_epoch,
        gmk_epoch,
        &target_pubkey,
        &expected_commit,
    )
    .unwrap();
    assert_eq!(actual_gmk, expected_gmk);
    assert_eq!(
        compute_key_commit(&group_id, owner_epoch, gmk_epoch, &actual_gmk),
        expected_commit
    );
}

#[test]
fn redacted_debug_never_leaks_plaintext_or_secret() {
    let secret = DoorSecret::from_bytes([0xAB; 16]);
    let secret_dbg = format!("{secret:?}");
    assert!(secret_dbg.contains("DoorSecret"));
    assert!(!secret_dbg.contains("171")); // 0xAB
    assert!(!secret_dbg.to_ascii_lowercase().contains("ab"));

    let secret_body = MailBody::SecretDrop(b"TOPSECRET".to_vec());
    let secret_body_dbg = format!("{secret_body:?}");
    assert_eq!(secret_body_dbg, "SecretDrop(len=9)");
    assert!(!secret_body_dbg.contains("TOPSECRET"));
    assert!(!secret_body_dbg.contains("84")); // b'T'

    let agent_body = MailBody::AgentResult(b"TOPSECRET".to_vec());
    let agent_body_dbg = format!("{agent_body:?}");
    assert_eq!(agent_body_dbg, "AgentResult(len=9)");
    assert!(!agent_body_dbg.contains("TOPSECRET"));

    let text_body = MailBody::TextMessage("TOPSECRET".to_owned());
    let text_body_dbg = format!("{text_body:?}");
    assert_eq!(text_body_dbg, "TextMessage(len=9)");
    assert!(!text_body_dbg.contains("TOPSECRET"));

    let sender_sk = Ed25519SecretKey::from_bytes([0x12; 32]);
    let recip_sk = Ed25519SecretKey::from_bytes([0x34; 32]);
    let payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id: GroupId([0x56; 32]),
        msg_id: [0x78; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: sender_sk.public_key(),
        scope: MailScope::Direct {
            recipient_device_pubkey: recip_sk.public_key(),
        },
        body: MailBody::SecretDrop(b"TOPSECRET".to_vec()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    let payload_dbg = format!("{payload:?}");
    assert!(payload_dbg.contains("SecretDrop(len=9)"));
    assert!(!payload_dbg.contains("TOPSECRET"));
}

#[test]
fn door_secret_generate_and_ct_eq() {
    let a = DoorSecret::generate().unwrap();
    let b = DoorSecret::generate().unwrap();
    let a_copy = DoorSecret::from_bytes(*a.as_bytes());
    assert!(bool::from(a.ct_eq(&a_copy)));
    assert_eq!(a, a_copy);
    assert!(!bool::from(a.ct_eq(&b)));
    assert_ne!(a, b);
}

fn with_extra_key_99(cbor_bytes: &[u8]) -> Vec<u8> {
    let mut val = decode_canonical_value_int_keys(cbor_bytes).unwrap();
    let Value::Map(ref mut entries) = val else {
        panic!("expected CBOR map");
    };
    entries.push((cbor_u64(99), Value::Bool(true)));
    encode_canonical_value_int_keys(&val).unwrap()
}

#[test]
fn unknown_key_99_rejected_on_all_wire_types() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let member_sk = Ed25519SecretKey::generate().unwrap();
    let recip_sk = Ed25519SecretKey::generate().unwrap();
    let recip_kp = HybridKemKeyPair::generate().unwrap();
    let owner_kp = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kp.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let new_dev_sk = Ed25519SecretKey::generate().unwrap();
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId([0x42; 32]);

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
    assert!(
        DoorOpenPayload::from_canonical_cbor(&with_extra_key_99(
            &door.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );

    let (knock, _) = make_knock(&door, &new_dev_sk, "bob", "bob-phone", false, NOW_UNIX + 5);
    assert!(
        KnockPayload::from_canonical_cbor(&with_extra_key_99(&knock.to_canonical_cbor().unwrap()))
            .is_err()
    );

    let device_add = DeviceAddBody {
        knock_payload: knock,
    };
    assert!(
        DeviceAddBody::from_canonical_cbor(&with_extra_key_99(
            &device_add.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );

    let scope = MailScope::Direct {
        recipient_device_pubkey: recip_sk.public_key(),
    };
    assert!(
        MailScope::from_canonical_cbor(&with_extra_key_99(&scope.to_canonical_cbor().unwrap()))
            .is_err()
    );

    let body = MailBody::TextMessage("hello".to_owned());
    assert!(
        MailBody::from_canonical_cbor(&with_extra_key_99(&body.to_canonical_cbor().unwrap()))
            .is_err()
    );

    let mut direct_payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x11; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: member_sk.public_key(),
        scope,
        body,
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    direct_payload.sign(&member_sk).unwrap();
    assert!(
        SignedMailPayload::from_canonical_cbor(&with_extra_key_99(
            &direct_payload.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );

    let direct_env = seal_direct_mail(&recip_kp.public_key().unwrap(), &direct_payload).unwrap();
    assert!(
        DirectEnvelope::from_canonical_cbor(&with_extra_key_99(
            &direct_env.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );
    assert!(
        HybridSealedBox::from_canonical_cbor(&with_extra_key_99(
            &direct_env.sealed.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );

    let mut owner_payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x22; 16],
        sent_at_unix: NOW_UNIX + 5,
        sender_pubkey: member_sk.public_key(),
        scope: MailScope::Owner { owner_epoch: 1 },
        body: MailBody::DeviceAddRequest(Box::new(device_add)),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    owner_payload.sign(&member_sk).unwrap();
    let owner_env = seal_owner_mail(&owner_ek, &owner_ek_hash, &owner_payload).unwrap();
    assert!(
        OwnerEnvelope::from_canonical_cbor(&with_extra_key_99(
            &owner_env.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );

    let mut shout_payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x33; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: owner_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: false,
        },
        body: MailBody::TextMessage("shout".to_owned()),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    shout_payload.sign(&owner_sk).unwrap();
    let shout_env = seal_shout_mail(&gmk, &shout_payload).unwrap();
    assert!(
        ShoutEnvelope::from_canonical_cbor(&with_extra_key_99(
            &shout_env.to_canonical_cbor().unwrap()
        ))
        .is_err()
    );
}

#[test]
fn compute_door_sas_known_answer_and_mismatch_rejection() {
    let owner_sk = Ed25519SecretKey::from_bytes([0x01; 32]);
    let joiner_sk = Ed25519SecretKey::from_bytes([0x02; 32]);
    let group_id = GroupId([0x42; 32]);
    let kem_kp = load_fixture_kem_kp();
    let kem_ek = kem_kp.public_key().unwrap();

    let mut door = DoorOpenPayload {
        version: POBOX_VERSION,
        door_id: [0x11; 16],
        group_id,
        genesis_hash: EntryHash([0x22; 32]),
        owner_epoch: 1,
        pk_owner: owner_sk.public_key(),
        genesis_pk_owner: None,
        owner_ek_hash: None,
        pen_slug: "homelab".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        relay_urls: vec!["https://relay.example/".to_owned()],
        door_kind: DoorKind::JoinPen,
        opener_pubkey: owner_sk.public_key(),
        door_ek: kem_ek.clone(),
        opened_at_unix: NOW_UNIX,
        expires_at_unix: NOW_UNIX + 600,
        // Keep fixed literal `10` so the frozen SAS known-answer vector below stays pinned.
        max_drops: 10,
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    door.sign(&owner_sk).unwrap();
    let door_cbor = door.to_canonical_cbor().unwrap();

    let device_pop = sign_device_pop(&joiner_sk, &group_id, &kem_ek).unwrap();
    let mut knock = KnockPayload {
        version: POBOX_VERSION,
        door_id: door.door_id,
        group_id,
        opener_pubkey: door.opener_pubkey,
        pk_device: joiner_sk.public_key(),
        device_key_alg: SigAlg::Ed25519,
        ek_device: kem_ek,
        device_pop,
        handle: "alice".to_owned(),
        device_name: "alice-laptop".to_owned(),
        wants_host: false,
        sent_at_unix: NOW_UNIX + 5,
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    knock.sign(&joiner_sk).unwrap();

    let sas = compute_door_sas(&door, &door_cbor, &knock).unwrap();
    assert_eq!(sas, "482-189");

    // Mismatched door_open_payload_cbor must fail.
    let mut bad_cbor = door_cbor.clone();
    *bad_cbor.last_mut().unwrap() ^= 0x01;
    assert!(compute_door_sas(&door, &bad_cbor, &knock).is_err());

    // Mismatched knock.door_id must fail.
    let mut bad_knock = knock;
    bad_knock.door_id[0] ^= 0x01;
    assert!(compute_door_sas(&door, &door_cbor, &bad_knock).is_err());
}

#[test]
fn shout_bucket_cap_max_text_and_reject_oversized_bucket() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let gmk = Gmk::generate().unwrap();
    let group_id = GroupId([0x61; 32]);

    let mut max_shout = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id: [0x71; 16],
        sent_at_unix: NOW_UNIX,
        sender_pubkey: owner_sk.public_key(),
        scope: MailScope::Shout {
            gmk_epoch: 1,
            pinned: true,
        },
        body: MailBody::TextMessage("x".repeat(MAX_TEXT_MESSAGE_BYTES)),
        sig: Ed25519Signature::from_bytes([0u8; 64]),
    };
    max_shout.sign(&owner_sk).unwrap();
    let raw_len = max_shout.to_canonical_cbor().unwrap().len();
    let env = seal_shout_mail(&gmk, &max_shout).unwrap();
    let pt_len = env.ciphertext.len() - AEAD_TAG_LEN;
    assert_eq!(raw_len, 16_564);
    assert_eq!(pt_len, *POBOX_SHOUT_PAD_BUCKETS.last().unwrap());
    assert_eq!(pt_len, 20_480);

    let opened = open_shout_mail(&gmk, &group_id, 1, &env, NOW_UNIX).unwrap();
    assert_eq!(opened, max_shout);

    // 24576 + 16 ciphertext must be rejected by ShoutEnvelope::validate.
    let mut oversized = env;
    oversized.ciphertext.resize(24576 + AEAD_TAG_LEN, 0);
    assert!(oversized.validate().is_err());
}

#[test]
fn mail_body_send_offer_and_send_decision_cbor_bounds_scope_zeroize_and_redacted_debug() {
    use hogman_dag::DagError;
    use zeroize::Zeroize;

    assert_eq!(MAX_SEND_OFFER_BYTES, 16 * 1024);
    assert_eq!(MAX_SEND_DECISION_BYTES, 4 * 1024);

    let sender_sk = Ed25519SecretKey::generate().unwrap();
    let recip_sk = Ed25519SecretKey::generate().unwrap();
    let recip_kp = HybridKemKeyPair::generate().unwrap();
    let recip_ek = recip_kp.public_key().unwrap();
    let group_id = GroupId([0x84; 32]);

    // 1. Canonical CBOR encode/decode (exact tags 6 and 7) at boundary sizes (1 byte and max).
    let offer_min = MailBody::SendOffer(vec![0xA1]);
    let offer_max = MailBody::SendOffer(vec![0x5Au8; MAX_SEND_OFFER_BYTES]);
    let decision_min = MailBody::SendDecision(vec![0xB2]);
    let decision_max = MailBody::SendDecision(vec![0x3Cu8; MAX_SEND_DECISION_BYTES]);

    for (body, expected_tag) in [
        (&offer_min, 6u64),
        (&offer_max, 6u64),
        (&decision_min, 7u64),
        (&decision_max, 7u64),
    ] {
        let cbor = body.to_canonical_cbor().unwrap();
        let val = decode_canonical_value_int_keys(&cbor).unwrap();
        let map = val.as_map().expect("MailBody CBOR map");
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].0, cbor_u64(0));
        assert_eq!(map[0].1, cbor_u64(expected_tag));
        let decoded = MailBody::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(&decoded, body);
        assert!(
            MailBody::from_canonical_cbor(&with_extra_key_99(&cbor)).is_err(),
            "extra CBOR key must be rejected for tag {expected_tag}"
        );
    }

    // 2. Empty and oversized payloads fail validation and CBOR decode fail-closed.
    assert!(MailBody::SendOffer(vec![]).validate().is_err());
    assert!(MailBody::SendOffer(vec![]).to_canonical_cbor().is_err());
    assert!(
        MailBody::SendOffer(vec![0x11; MAX_SEND_OFFER_BYTES + 1])
            .validate()
            .is_err()
    );
    assert!(MailBody::SendDecision(vec![]).validate().is_err());
    assert!(MailBody::SendDecision(vec![]).to_canonical_cbor().is_err());
    assert!(
        MailBody::SendDecision(vec![0x22; MAX_SEND_DECISION_BYTES + 1])
            .validate()
            .is_err()
    );

    // Raw CBOR empty / oversize payloads also fail decode.
    for (tag, bad_bytes) in [
        (6u64, vec![]),
        (6u64, vec![0xAA; MAX_SEND_OFFER_BYTES + 1]),
        (7u64, vec![]),
        (7u64, vec![0xBB; MAX_SEND_DECISION_BYTES + 1]),
    ] {
        let raw = Value::Map(vec![
            (cbor_u64(0), cbor_u64(tag)),
            (cbor_u64(1), Value::Bytes(bad_bytes)),
        ]);
        let bytes = encode_canonical_value_int_keys(&raw).unwrap();
        assert!(
            MailBody::from_canonical_cbor(&bytes).is_err(),
            "raw CBOR tag {tag} with invalid length must fail decode"
        );
    }

    // 3. Direct lane round-trip (sign, seal_direct_mail, open_direct_mail) works at max sizes.
    for (idx, body) in [offer_max, decision_max].into_iter().enumerate() {
        let mut payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0xC0 + idx as u8; 16],
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: recip_sk.public_key(),
            },
            body,
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        payload.sign(&sender_sk).unwrap();
        let env = seal_direct_mail(&recip_ek, &payload).unwrap();
        let wire = env.to_canonical_cbor().unwrap();
        assert!(wire.len() <= MAX_POBOX_ENVELOPE_BYTES);
        let opened =
            open_direct_mail(&recip_kp, &group_id, &recip_sk.public_key(), &env, NOW_UNIX).unwrap();
        assert_eq!(opened, payload);
    }

    // 4. Owner and Shout scopes MUST reject SendOffer and SendDecision fail-closed.
    for body in [
        MailBody::SendOffer(b"offer-cbor".to_vec()),
        MailBody::SendDecision(b"decision-cbor".to_vec()),
    ] {
        let owner_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0xD1; 16],
            sent_at_unix: NOW_UNIX,
            sender_pubkey: sender_sk.public_key(),
            scope: MailScope::Owner { owner_epoch: 1 },
            body: body.clone(),
            sig: Ed25519Signature::from_bytes([0u8; 64]),
        };
        assert!(matches!(
            owner_payload.validate(),
            Err(DagError::Unauthorized(_))
        ));

        for pinned in [false, true] {
            let shout_payload = SignedMailPayload {
                version: POBOX_VERSION,
                group_id,
                msg_id: [0xD2; 16],
                sent_at_unix: NOW_UNIX,
                sender_pubkey: sender_sk.public_key(),
                scope: MailScope::Shout {
                    gmk_epoch: 1,
                    pinned,
                },
                body: body.clone(),
                sig: Ed25519Signature::from_bytes([0u8; 64]),
            };
            assert!(matches!(
                shout_payload.validate(),
                Err(DagError::Unauthorized(_))
            ));
        }
    }

    // 5. Redacted Debug and Zeroize invariants.
    let mut dbg_offer = MailBody::SendOffer(b"OFFER-SENSITIVE-FILENAME".to_vec());
    let dbg_offer_str = format!("{dbg_offer:?}");
    assert_eq!(dbg_offer_str, "SendOffer(len=24)");
    assert!(!dbg_offer_str.contains("OFFER-SENSITIVE-FILENAME"));
    dbg_offer.zeroize();
    assert!(matches!(&dbg_offer, MailBody::SendOffer(b) if b.is_empty()));

    let mut dbg_decision = MailBody::SendDecision(b"DECISION-SENSITIVE-NOTE".to_vec());
    let dbg_decision_str = format!("{dbg_decision:?}");
    assert_eq!(dbg_decision_str, "SendDecision(len=23)");
    assert!(!dbg_decision_str.contains("DECISION-SENSITIVE-NOTE"));
    dbg_decision.zeroize();
    assert!(matches!(&dbg_decision, MailBody::SendDecision(b) if b.is_empty()));
}
