use std::collections::BTreeMap;

use ciborium::Value;
use hogman_dag::cbor::{
    CborMapBuilder, cbor_bytes, cbor_i64, cbor_text, encode_canonical_value_int_keys_owned,
};
use hogman_dag::{
    CanonicalCbor, DagError, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey, Gmk, GroupId,
    MAX_DIRECTORY_CIPHERTEXT_BYTES, MAX_RETIRED_HANDLES, MEMBER_ID_LEN, MemberProfile,
    RESERVED_OWN_DEVICE_HANDLE, ShareDefinition, SignedDirectorySnapshot, decrypt_directory,
    encrypt_directory, normalize_member_handle, normalize_member_handle_for_write,
};

fn pk_from_byte(b: u8) -> Ed25519PublicKey {
    let mut raw = [0u8; 32];
    raw[0] = b;
    raw[31] = b.wrapping_add(1);
    Ed25519PublicKey(raw)
}

fn mid_from_byte(b: u8) -> [u8; MEMBER_ID_LEN] {
    let mut id = [0u8; MEMBER_ID_LEN];
    id[0] = b;
    id[15] = b.wrapping_add(7);
    id
}

#[test]
fn phase_a_cbor_is_byte_identical_to_v0213_when_new_fields_unset() {
    let pk_owner = pk_from_byte(0x10);
    let pk_peer = pk_from_byte(0x20);

    let mut members = BTreeMap::new();
    members.insert(
        pk_owner,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );
    members.insert(
        pk_peer,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "desktop".to_owned(),
            member_id: None,
        },
    );

    let mut shares = BTreeMap::new();
    shares.insert(
        "media".to_owned(),
        ShareDefinition {
            share_slug: "media".to_owned(),
            display_name: "Media".to_owned(),
            host_pubkey: pk_owner,
            grant_id: None,
        },
    );

    let snapshot = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members,
        shares,
        pen_slug_binding: None,
        allowed_relay_urls: vec!["https://relay.example.com".to_owned()],
        owner_ek: None,
        retired_handles: BTreeMap::new(),
        handles_exhausted_at_unix: None,
        members_can_host: true,
    };

    assert!(!snapshot.is_phase_b_identity_active());
    assert!(!snapshot.handles_exhausted());

    let encoded = snapshot.to_canonical_cbor().expect("encode Phase A snapshot");

    // Build exact v0.2.13 wire CBOR (zero key 2 on MemberProfile, zero key 8/9 on DirectorySnapshot).
    let build_v0213_profile = |h: &str, d: &str| {
        let mut m = CborMapBuilder::new();
        m.insert(0, cbor_text(h)).insert(1, cbor_text(d));
        m.build()
    };
    let mut mem_item_1 = CborMapBuilder::new();
    mem_item_1
        .insert(0, cbor_bytes(pk_owner.as_bytes().as_slice()))
        .insert(1, build_v0213_profile("alice", "laptop"));
    let mut mem_item_2 = CborMapBuilder::new();
    mem_item_2
        .insert(0, cbor_bytes(pk_peer.as_bytes().as_slice()))
        .insert(1, build_v0213_profile("bob", "desktop"));

    let mut share_def = CborMapBuilder::new();
    share_def
        .insert(0, cbor_text("media"))
        .insert(1, cbor_text("Media"))
        .insert(3, cbor_bytes(pk_owner.as_bytes().as_slice()));
    let mut share_item = CborMapBuilder::new();
    share_item
        .insert(0, cbor_text("media"))
        .insert(1, share_def.build());

    let mut root = CborMapBuilder::new();
    root.insert(0, cbor_text("Home Lab"))
        .insert(1, cbor_text("homelab"))
        .insert(2, Value::Array(vec![mem_item_1.build(), mem_item_2.build()]))
        .insert(4, Value::Array(vec![share_item.build()]))
        .insert(6, Value::Array(vec![cbor_text("https://relay.example.com")]));
    let expected_v0213_bytes = encode_canonical_value_int_keys_owned(root.build()).unwrap();

    assert_eq!(
        encoded, expected_v0213_bytes,
        "Phase A DirectorySnapshot CBOR MUST be byte-for-byte identical to v0.2.13"
    );

    let decoded = DirectorySnapshot::from_canonical_cbor(&expected_v0213_bytes)
        .expect("decode v0.2.13 bytes");
    assert_eq!(decoded, snapshot);
}

#[test]
fn phase_b_reader_decodes_keys_2_8_and_9_including_renamed_shared_member_id() {
    let pk_alice_1 = pk_from_byte(0x10);
    let pk_alice_2 = pk_from_byte(0x11);
    let pk_bob = pk_from_byte(0x20);
    let mid_alice = mid_from_byte(0xA1);
    let mid_bob = mid_from_byte(0xB2);
    let mid_charlie = mid_from_byte(0xC3);

    // Active member `alicia` (two devices sharing `mid_alice`) renamed from `alice`:
    // `retired_handles["alice"] == mid_alice` MUST be accepted alongside active `alicia`!
    let mut members = BTreeMap::new();
    members.insert(
        pk_alice_1,
        MemberProfile {
            handle: "alicia".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: Some(mid_alice),
        },
    );
    members.insert(
        pk_alice_2,
        MemberProfile {
            handle: "alicia".to_owned(),
            device_name: "phone".to_owned(),
            member_id: Some(mid_alice),
        },
    );
    members.insert(
        pk_bob,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "workstation".to_owned(),
            member_id: Some(mid_bob),
        },
    );

    let mut retired_handles = BTreeMap::new();
    retired_handles.insert("alice".to_owned(), mid_alice);
    retired_handles.insert("charlie".to_owned(), mid_charlie);

    let snap = DirectorySnapshot {
        pen_name: "Phase B Pen".to_owned(),
        pen_slug: "phaseb".to_owned(),
        members,
        shares: BTreeMap::new(),
        pen_slug_binding: None,
        allowed_relay_urls: Vec::new(),
        owner_ek: None,
        retired_handles,
        handles_exhausted_at_unix: Some(1_775_000_123),
        members_can_host: true,
    };

    assert!(snap.is_phase_b_identity_active());
    assert!(snap.handles_exhausted());
    snap.validate_display_fields().expect("valid Phase B snapshot");

    let cbor = snap.to_canonical_cbor().expect("canonical encode Phase B");
    let decoded = DirectorySnapshot::from_canonical_cbor(&cbor).expect("canonical decode Phase B");
    assert_eq!(decoded, snap);
    assert!(decoded.is_phase_b_identity_active());
    assert!(decoded.handles_exhausted());
    assert_eq!(decoded.handles_exhausted_at_unix, Some(1_775_000_123));

    // Verify encrypted inline + signed out-of-log round-trips.
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let gmk = Gmk::generate().unwrap();

    let enc = encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &snap).unwrap();
    let dec = decrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &enc).unwrap();
    assert_eq!(dec, snap);

    let signed = SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 2, &gmk, &snap).unwrap();
    let signed_cbor = signed.to_canonical_cbor().unwrap();
    let signed_dec = SignedDirectorySnapshot::from_canonical_cbor(&signed_cbor).unwrap();
    let verified = signed_dec
        .verify_and_decrypt(&group_id, &sk_owner.public_key(), 1, 1, &gmk)
        .unwrap();
    assert_eq!(verified, snap);

    // Verify JSON serde round-trip encodes member_id & retired_handles as lowercase 32-hex strings.
    let json_text = serde_json::to_string(&snap).unwrap();
    assert!(json_text.contains(&hex::encode(mid_alice)));
    assert!(json_text.contains(&hex::encode(mid_charlie)));
    let json_dec: DirectorySnapshot = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json_dec, snap);

    // Verify exact MAX_RETIRED_HANDLES (512) boundary succeeds and stays well within 256 KiB cap.
    let mut full_retired = BTreeMap::new();
    for i in 0..MAX_RETIRED_HANDLES {
        let mut id = [0u8; MEMBER_ID_LEN];
        id[0] = ((i + 1) & 0xff) as u8;
        id[1] = (((i + 1) >> 8) & 0xff) as u8;
        id[15] = 0x99;
        full_retired.insert(format!("retired-handle-{i:04}-padding-xxxx"), id);
    }
    let mut at_cap = snap.clone();
    at_cap.retired_handles = full_retired;
    let cap_cbor = at_cap
        .to_canonical_cbor()
        .expect("512 retired handles must encode cleanly");
    assert!(
        cap_cbor.len() < MAX_DIRECTORY_CIPHERTEXT_BYTES / 4,
        "512 retired handles should fit comfortably inside 256 KiB cap (got {} bytes)",
        cap_cbor.len()
    );
    let cap_dec = DirectorySnapshot::from_canonical_cbor(&cap_cbor)
        .expect("512 retired handles must decode cleanly");
    assert_eq!(cap_dec.retired_handles.len(), MAX_RETIRED_HANDLES);
}

#[test]
fn phase_b_reader_rejects_all_malformed_and_invariant_violating_payloads() {
    let pk_a = pk_from_byte(0x10);
    let pk_b = pk_from_byte(0x20);
    let mid_a = mid_from_byte(0x11);
    let mid_b = mid_from_byte(0x22);

    let make_valid_phase_b = || {
        let mut members = BTreeMap::new();
        members.insert(
            pk_a,
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "laptop".to_owned(),
                member_id: Some(mid_a),
            },
        );
        DirectorySnapshot {
            pen_name: "Test".to_owned(),
            pen_slug: "test".to_owned(),
            members,
            shares: BTreeMap::new(),
            pen_slug_binding: None,
            allowed_relay_urls: Vec::new(),
            owner_ek: None,
            retired_handles: BTreeMap::new(),
            handles_exhausted_at_unix: None,
            members_can_host: true,
        }
    };

    // Helper to build raw CBOR DirectorySnapshot with custom members/key8/key9 values.
    let encode_raw_dir = |members_val: Value, key8: Option<Value>, key9: Option<Value>| {
        let mut m = CborMapBuilder::new();
        m.insert(0, cbor_text("Test"))
            .insert(1, cbor_text("test"))
            .insert(2, members_val)
            .insert(4, Value::Array(vec![]))
            .insert_opt(8, key8)
            .insert_opt(9, key9);
        encode_canonical_value_int_keys_owned(m.build()).unwrap()
    };

    let valid_member_entry = |pk: Ed25519PublicKey, h: &str, d: &str, mid: Option<&[u8]>| {
        let mut prof = CborMapBuilder::new();
        prof.insert(0, cbor_text(h))
            .insert(1, cbor_text(d))
            .insert_opt(2, mid.map(cbor_bytes));
        let mut item = CborMapBuilder::new();
        item.insert(0, cbor_bytes(pk.as_bytes().as_slice()))
            .insert(1, prof.build());
        item.build()
    };

    // 1. All-zero member_id on MemberProfile rejected on encode & decode.
    let mut zero_mid = make_valid_phase_b();
    zero_mid.members.get_mut(&pk_a).unwrap().member_id = Some([0u8; MEMBER_ID_LEN]);
    assert!(zero_mid.to_canonical_cbor().is_err());
    let raw_zero_mid = encode_raw_dir(
        Value::Array(vec![valid_member_entry(
            pk_a,
            "alice",
            "laptop",
            Some(&[0u8; MEMBER_ID_LEN]),
        )]),
        None,
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_zero_mid).is_err());

    // 2. Wrong member_id byte lengths (15 and 17) rejected on decode.
    for bad_len in [15usize, 17] {
        let bad_bytes = vec![0x42u8; bad_len];
        let raw = encode_raw_dir(
            Value::Array(vec![valid_member_entry(
                pk_a,
                "alice",
                "laptop",
                Some(&bad_bytes),
            )]),
            None,
            None,
        );
        assert!(
            DirectorySnapshot::from_canonical_cbor(&raw).is_err(),
            "member_id length {bad_len} must be rejected"
        );
    }

    // 3. Empty retired_handles array on key 8 rejected.
    let raw_empty_key8 = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_empty_key8).is_err());

    // 4. Malformed nested retired_handles entry (unknown key 2) rejected.
    let mut bad_retired_entry = CborMapBuilder::new();
    bad_retired_entry
        .insert(0, cbor_text("old"))
        .insert(1, cbor_bytes(mid_b.as_slice()))
        .insert(2, cbor_text("extra"));
    let raw_bad_nested = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![bad_retired_entry.build()])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_bad_nested).is_err());

    // 5. All-zero member_id inside retired_handles rejected.
    let mut zero_retired_entry = CborMapBuilder::new();
    zero_retired_entry
        .insert(0, cbor_text("old"))
        .insert(1, cbor_bytes([0u8; MEMBER_ID_LEN].as_slice()));
    let raw_zero_retired = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![zero_retired_entry.build()])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_zero_retired).is_err());

    // 6. Unsorted and duplicate retired_handles rejected.
    let make_ret_item = |h: &str, id: [u8; MEMBER_ID_LEN]| {
        let mut m = CborMapBuilder::new();
        m.insert(0, cbor_text(h))
            .insert(1, cbor_bytes(id.as_slice()));
        m.build()
    };
    let raw_unsorted = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![
            make_ret_item("zoe", mid_b),
            make_ret_item("bob", mid_b),
        ])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_unsorted).is_err());

    let raw_dup = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![
            make_ret_item("bob", mid_b),
            make_ret_item("bob", mid_b),
        ])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_dup).is_err());

    // 7. Unnormalized handles in retired_handles rejected.
    for bad_handle in ["Bob", " bob", "bad handle!", ""] {
        let raw = encode_raw_dir(
            Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
            Some(Value::Array(vec![make_ret_item(bad_handle, mid_b)])),
            None,
        );
        assert!(
            DirectorySnapshot::from_canonical_cbor(&raw).is_err(),
            "unnormalized retired handle {bad_handle:?} must be rejected"
        );
    }

    // 8. > MAX_RETIRED_HANDLES (513) rejected on both encode & decode.
    let mut over_cap = make_valid_phase_b();
    let mut over_cap_arr = Vec::with_capacity(MAX_RETIRED_HANDLES + 1);
    for i in 0..=MAX_RETIRED_HANDLES {
        let h = format!("ret-{i:04}");
        over_cap.retired_handles.insert(h.clone(), mid_b);
        over_cap_arr.push(make_ret_item(&h, mid_b));
    }
    assert!(over_cap.to_canonical_cbor().is_err());
    let raw_over_cap = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(over_cap_arr)),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_over_cap).is_err());

    // 9. Handle present in BOTH active members AND retired_handles rejected (exact & case variant).
    let mut overlap = make_valid_phase_b();
    overlap.retired_handles.insert("alice".to_owned(), mid_b);
    assert!(overlap.to_canonical_cbor().is_err());
    let raw_overlap = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "Alice", "laptop", Some(&mid_a))]),
        Some(Value::Array(vec![make_ret_item("alice", mid_b)])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_overlap).is_err());

    // 10. handles_exhausted_at_unix <= 0 or non-integer (e.g. bool/text) rejected.
    for bad_key9 in [
        cbor_i64(0),
        cbor_i64(-1),
        cbor_i64(i64::MIN),
        Value::Bool(true),
        cbor_text("1775000000"),
    ] {
        let raw = encode_raw_dir(
            Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a))]),
            None,
            Some(bad_key9.clone()),
        );
        assert!(
            DirectorySnapshot::from_canonical_cbor(&raw).is_err(),
            "key 9 value {bad_key9:?} must be rejected"
        );
    }

    // 11. Strengthened Invariant 4: mixed Some/None member_id rejected.
    let mut mixed = make_valid_phase_b();
    mixed.members.insert(
        pk_b,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "phone".to_owned(),
            member_id: None,
        },
    );
    assert!(mixed.to_canonical_cbor().is_err());
    let raw_mixed = encode_raw_dir(
        Value::Array(vec![
            valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a)),
            valid_member_entry(pk_b, "bob", "phone", None),
        ]),
        None,
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_mixed).is_err());

    // 12. Same normalized handle with different member_ids rejected.
    let raw_same_handle_diff_id = encode_raw_dir(
        Value::Array(vec![
            valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a)),
            valid_member_entry(pk_b, "Alice", "phone", Some(&mid_b)),
        ]),
        None,
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_same_handle_diff_id).is_err());

    // 13. Different normalized handles sharing the same member_id rejected.
    let raw_diff_handle_same_id = encode_raw_dir(
        Value::Array(vec![
            valid_member_entry(pk_a, "alice", "laptop", Some(&mid_a)),
            valid_member_entry(pk_b, "bob", "phone", Some(&mid_a)),
        ]),
        None,
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_diff_handle_same_id).is_err());

    // 14. retired_handles or handles_exhausted_at_unix on pre-upgrade (None member_id) or empty
    //     members directory rejected fail-closed.
    let raw_retired_pre_upgrade = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", None)]),
        Some(Value::Array(vec![make_ret_item("bob", mid_b)])),
        None,
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_retired_pre_upgrade).is_err());

    let raw_exhausted_pre_upgrade = encode_raw_dir(
        Value::Array(vec![valid_member_entry(pk_a, "alice", "laptop", None)]),
        None,
        Some(cbor_i64(1_775_000_000)),
    );
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_exhausted_pre_upgrade).is_err());

    let raw_exhausted_empty_members =
        encode_raw_dir(Value::Array(vec![]), None, Some(cbor_i64(1_775_000_000)));
    assert!(DirectorySnapshot::from_canonical_cbor(&raw_exhausted_empty_members).is_err());
}

#[test]
fn reserved_own_device_handle_rejected_on_write_but_accepted_for_read_compat() {
    assert_eq!(RESERVED_OWN_DEVICE_HANDLE, "own-device");

    for raw in ["own-device", "OWN-DEVICE", "  Own-Device \n"] {
        let err = normalize_member_handle_for_write(raw)
            .expect_err("write path must reject reserved 'own-device' handle");
        assert!(
            matches!(err, DagError::InvalidName(ref msg) if msg.contains("reserved")),
            "unexpected error for {raw:?}: {err:?}"
        );

        assert_eq!(
            normalize_member_handle(raw).expect("read-compat must still accept 'own-device'"),
            "own-device"
        );
    }

    assert_eq!(
        normalize_member_handle_for_write("  Alice-1 ").unwrap(),
        "alice-1"
    );

    // Pre-existing directory snapshot with handle "own-device" remains read-compatible.
    let pk = pk_from_byte(0x42);
    let mut members = BTreeMap::new();
    members.insert(
        pk,
        MemberProfile {
            handle: "own-device".to_owned(),
            device_name: "legacy-box".to_owned(),
            member_id: None,
        },
    );
    let snap = DirectorySnapshot {
        pen_name: "Legacy".to_owned(),
        pen_slug: "legacy".to_owned(),
        members,
        ..Default::default()
    };
    let cbor = snap.to_canonical_cbor().unwrap();
    let dec = DirectorySnapshot::from_canonical_cbor(&cbor).unwrap();
    dec.validate_display_fields().unwrap();
    assert_eq!(dec, snap);
}

#[test]
fn uses_phase_b_identity_and_remove_devices_and_retire_phase_b_handles() {
    let pk_owner = pk_from_byte(0x01);
    let pk_alice_1 = pk_from_byte(0x10);
    let pk_alice_2 = pk_from_byte(0x11);
    let pk_bob = pk_from_byte(0x20);
    let pk_carol = pk_from_byte(0x30);
    let mid_owner = mid_from_byte(0x01);
    let mid_alice = mid_from_byte(0xA1);
    let mid_bob = mid_from_byte(0xB2);
    let mid_carol = mid_from_byte(0xC3);

    // 1. Phase-A snapshot: uses_phase_b_identity() is false; removing devices leaves
    //    retired_handles empty and handles_exhausted_at_unix = None.
    let mut phase_a = DirectorySnapshot {
        pen_name: "Phase A".to_owned(),
        pen_slug: "phasea".to_owned(),
        ..Default::default()
    };
    phase_a.members.insert(
        pk_owner,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "mac".to_owned(),
            member_id: None,
        },
    );
    phase_a.members.insert(
        pk_bob,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "box".to_owned(),
            member_id: None,
        },
    );
    assert!(!phase_a.uses_phase_b_identity());
    phase_a.remove_devices_and_retire_phase_b_handles(&[pk_bob], 1_775_000_000);
    assert!(!phase_a.members.contains_key(&pk_bob));
    assert!(phase_a.retired_handles.is_empty());
    assert_eq!(phase_a.handles_exhausted_at_unix, None);
    assert!(!phase_a.uses_phase_b_identity());

    // 2. Phase-B snapshot: removing 1 of 2 devices for @alice keeps @alice active (NOT retired);
    //    removing the last device for @alice retires ("alice", mid_alice).
    let mut phase_b = DirectorySnapshot {
        pen_name: "Phase B".to_owned(),
        pen_slug: "phaseb".to_owned(),
        ..Default::default()
    };
    phase_b.members.insert(
        pk_owner,
        MemberProfile {
            handle: "owner".to_owned(),
            device_name: "mac".to_owned(),
            member_id: Some(mid_owner),
        },
    );
    phase_b.members.insert(
        pk_alice_1,
        MemberProfile {
            handle: "Alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: Some(mid_alice),
        },
    );
    phase_b.members.insert(
        pk_alice_2,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "phone".to_owned(),
            member_id: Some(mid_alice),
        },
    );
    phase_b.members.insert(
        pk_bob,
        MemberProfile {
            handle: "bob".to_owned(),
            device_name: "desktop".to_owned(),
            member_id: Some(mid_bob),
        },
    );
    phase_b.members.insert(
        pk_carol,
        MemberProfile {
            handle: "carol".to_owned(),
            device_name: "server".to_owned(),
            member_id: Some(mid_carol),
        },
    );
    assert!(phase_b.uses_phase_b_identity());

    phase_b.remove_devices_and_retire_phase_b_handles(&[pk_alice_1], 1_775_000_100);
    assert!(!phase_b.members.contains_key(&pk_alice_1));
    assert!(phase_b.members.contains_key(&pk_alice_2));
    assert!(
        !phase_b.retired_handles.contains_key("alice"),
        "removing 1 of 2 devices for @alice must NOT retire 'alice'"
    );
    phase_b.validate_display_fields().unwrap();

    phase_b.remove_devices_and_retire_phase_b_handles(&[pk_alice_2], 1_775_000_200);
    assert!(!phase_b.members.contains_key(&pk_alice_2));
    assert_eq!(phase_b.retired_handles.get("alice"), Some(&mid_alice));
    assert_eq!(phase_b.handles_exhausted_at_unix, None);
    phase_b.validate_display_fields().unwrap();

    // 3. At MAX_RETIRED_HANDLES (512) cap: removing @bob's last device keeps all 512 entries,
    //    sets handles_exhausted_at_unix = Some(now_unix.max(1)), and passes validation + CBOR!
    let mut i = 0usize;
    while phase_b.retired_handles.len() < MAX_RETIRED_HANDLES {
        let mut id = [0u8; MEMBER_ID_LEN];
        id[0] = ((i + 1) & 0xff) as u8;
        id[1] = (((i + 1) >> 8) & 0xff) as u8;
        id[15] = 0x77;
        phase_b.retired_handles.insert(format!("filler-{i:04}"), id);
        i += 1;
    }
    assert_eq!(phase_b.retired_handles.len(), MAX_RETIRED_HANDLES);

    phase_b.remove_devices_and_retire_phase_b_handles(&[pk_bob], 1_775_000_300);
    assert!(!phase_b.members.contains_key(&pk_bob));
    assert_eq!(phase_b.retired_handles.len(), MAX_RETIRED_HANDLES);
    assert!(!phase_b.retired_handles.contains_key("bob"));
    assert_eq!(phase_b.handles_exhausted_at_unix, Some(1_775_000_300));
    phase_b.validate_display_fields().unwrap();
    let rt = DirectorySnapshot::from_canonical_cbor(&phase_b.to_canonical_cbor().unwrap()).unwrap();
    assert_eq!(rt, phase_b);

    // Subsequent removal preserves the original handles_exhausted_at_unix timestamp.
    phase_b.remove_devices_and_retire_phase_b_handles(&[pk_carol], 1_775_000_999);
    assert!(!phase_b.members.contains_key(&pk_carol));
    assert_eq!(phase_b.retired_handles.len(), MAX_RETIRED_HANDLES);
    assert_eq!(phase_b.handles_exhausted_at_unix, Some(1_775_000_300));
    phase_b.validate_display_fields().unwrap();

    // Non-positive clock clamps handles_exhausted_at_unix to Some(1) so invariants hold.
    let mut clamp_snap = phase_b.clone();
    clamp_snap.handles_exhausted_at_unix = None;
    clamp_snap.members.insert(
        pk_carol,
        MemberProfile {
            handle: "carol".to_owned(),
            device_name: "server".to_owned(),
            member_id: Some(mid_carol),
        },
    );
    clamp_snap.remove_devices_and_retire_phase_b_handles(&[pk_carol], 0);
    assert_eq!(clamp_snap.handles_exhausted_at_unix, Some(1));
    clamp_snap.validate_display_fields().unwrap();
}

#[test]
fn directory_snapshot_key_10_members_can_host_canonical_encoding_and_rejections() {
    let default_snap = DirectorySnapshot::default();
    assert!(
        default_snap.members_can_host,
        "DirectorySnapshot::default() must set members_can_host = true"
    );

    let pk_owner = pk_from_byte(0x10);
    let mut members = BTreeMap::new();
    members.insert(
        pk_owner,
        MemberProfile {
            handle: "alice".to_owned(),
            device_name: "laptop".to_owned(),
            member_id: None,
        },
    );

    // 1. Default members_can_host == true MUST omit CBOR key 10 (exact pre-key-10 bytes).
    let snap_default = DirectorySnapshot {
        pen_name: "Home Lab".to_owned(),
        pen_slug: "homelab".to_owned(),
        members: members.clone(),
        ..Default::default()
    };
    assert!(snap_default.members_can_host);
    let default_cbor = snap_default.to_canonical_cbor().unwrap();

    let mut prof = CborMapBuilder::new();
    prof.insert(0, cbor_text("alice"))
        .insert(1, cbor_text("laptop"));
    let mut mem_item = CborMapBuilder::new();
    mem_item
        .insert(0, cbor_bytes(pk_owner.as_bytes().as_slice()))
        .insert(1, prof.build());
    let mut pre_key10_root = CborMapBuilder::new();
    pre_key10_root
        .insert(0, cbor_text("Home Lab"))
        .insert(1, cbor_text("homelab"))
        .insert(2, Value::Array(vec![mem_item.build()]))
        .insert(4, Value::Array(vec![]));
    let expected_pre_key10 = encode_canonical_value_int_keys_owned(pre_key10_root.build()).unwrap();
    assert_eq!(
        default_cbor, expected_pre_key10,
        "members_can_host: true MUST omit CBOR key 10 for byte compatibility with v0.2.14"
    );

    let decoded_default = DirectorySnapshot::from_canonical_cbor(&expected_pre_key10).unwrap();
    assert!(decoded_default.members_can_host);
    assert_eq!(decoded_default, snap_default);

    // JSON serde also omits members_can_host when true and defaults missing field to true.
    let default_json = serde_json::to_string(&snap_default).unwrap();
    assert!(!default_json.contains("members_can_host"));
    let json_roundtrip: DirectorySnapshot = serde_json::from_str(&default_json).unwrap();
    assert!(json_roundtrip.members_can_host);
    assert_eq!(json_roundtrip, snap_default);

    // 2. members_can_host == false encodes CBOR key 10: false and round-trips cleanly
    //    (including encrypted inline and SignedDirectorySnapshot).
    let mut snap_disabled = snap_default.clone();
    snap_disabled.members_can_host = false;
    let disabled_cbor = snap_disabled.to_canonical_cbor().unwrap();
    assert_ne!(disabled_cbor, default_cbor);
    let decoded_disabled = DirectorySnapshot::from_canonical_cbor(&disabled_cbor).unwrap();
    assert!(!decoded_disabled.members_can_host);
    assert_eq!(decoded_disabled, snap_disabled);

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId::generate().unwrap();
    let gmk = Gmk::generate().unwrap();
    let signed =
        SignedDirectorySnapshot::sign(&sk_owner, group_id, 1, 1, 1, &gmk, &snap_disabled).unwrap();
    let verified = signed
        .verify_and_decrypt(&group_id, &sk_owner.public_key(), 1, 1, &gmk)
        .unwrap();
    assert!(!verified.members_can_host);
    assert_eq!(verified, snap_disabled);

    let disabled_json = serde_json::to_string(&snap_disabled).unwrap();
    assert!(disabled_json.contains("\"members_can_host\":false"));
    let disabled_json_rt: DirectorySnapshot = serde_json::from_str(&disabled_json).unwrap();
    assert!(!disabled_json_rt.members_can_host);
    assert_eq!(disabled_json_rt, snap_disabled);

    // 3. Explicit key 10: true (or non-bool) on the wire MUST fail closed with CanonicalCbor.
    let mut explicit_true_root = CborMapBuilder::new();
    explicit_true_root
        .insert(0, cbor_text("Home Lab"))
        .insert(1, cbor_text("homelab"))
        .insert(2, Value::Array(vec![]))
        .insert(4, Value::Array(vec![]))
        .insert(10, Value::Bool(true));
    let explicit_true_cbor =
        encode_canonical_value_int_keys_owned(explicit_true_root.build()).unwrap();
    let err = DirectorySnapshot::from_canonical_cbor(&explicit_true_cbor)
        .expect_err("explicit key 10: true MUST be rejected fail-closed");
    assert!(
        matches!(err, DagError::CanonicalCbor(ref msg) if msg.contains("omitted when true")),
        "expected CanonicalCbor error for key 10: true, got: {err:?}"
    );

    let mut non_bool_root = CborMapBuilder::new();
    non_bool_root
        .insert(0, cbor_text("Home Lab"))
        .insert(1, cbor_text("homelab"))
        .insert(2, Value::Array(vec![]))
        .insert(4, Value::Array(vec![]))
        .insert(10, cbor_i64(0));
    let non_bool_cbor = encode_canonical_value_int_keys_owned(non_bool_root.build()).unwrap();
    assert!(matches!(
        DirectorySnapshot::from_canonical_cbor(&non_bool_cbor),
        Err(DagError::CanonicalCbor(_))
    ));
}
