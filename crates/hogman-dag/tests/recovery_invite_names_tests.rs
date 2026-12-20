//! Tests for 24-word BIP-39 offline recovery, 2-step MITM-proof invites,
//! V2 URL grammar validation, and exact `dns_scope_commit` test vector parity.

use hogman_dag::PROTOCOL_VERSION;
use hogman_dag::cbor::CanonicalCbor;
use hogman_dag::crypto::{
    DirectorySnapshot, Ed25519SecretKey, EntryHash, Gmk, GroupId, HybridKemKeyPair, ScopeSalt,
    SigAlg, WrapAlg, compute_key_commit, encrypt_directory, sign_device_pop, wrap_gmk,
};
use hogman_dag::invite::{
    InviteId, InviteSecret, InviteSubmission, InviteSubmissionMeta, compute_submit_token_hash,
    derive_bind_key, derive_submit_token, verify_submit_token,
};
use hogman_dag::log::{GenesisOp, LogOp, UnsignedLogEntry};
use hogman_dag::names::{
    DEFAULT_PEN_APEX, ShareLabel, compute_dns_scope_commit, is_reserved_share_slug,
    validate_pen_apex, validate_pen_slug, validate_share_slug, validate_subpen_slug,
};
use hogman_dag::recovery::{
    GeneratedRecoveryBundle, RecoveryPhrase, decrypt_recovery_dk, encrypt_recovery_dk,
    recover_gmk_from_entries,
};

#[test]
fn recovery_24_word_phrase_and_gmk_unwrapping_from_genesis() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let owner_pk = owner_sk.public_key();
    let (group_id, rec_bundle) =
        GeneratedRecoveryBundle::generate_for_genesis(&owner_pk, WrapAlg::X25519MlKem768)
            .expect("generate recovery bundle");
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_pk = dev_sk.public_key();
    let dev_kp = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kp.public_key().unwrap();
    let dev_pop = sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap();

    let phrase_str = rec_bundle.phrase.to_phrase_string();
    assert_eq!(phrase_str.split_whitespace().count(), 24);

    // Reject 12-word phrases and invalid checksums.
    assert!(
        RecoveryPhrase::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        )
        .is_err()
    );
    assert!(RecoveryPhrase::parse("not a valid mnemonic phrase at all").is_err());

    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let dev_wrap = wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_pk).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &owner_pk,
        &DirectorySnapshot::default(),
    )
    .unwrap();

    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_pk,
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek,
            initial_device_pop: dev_pop,
            initial_device_is_host: false,
            initial_device_wrap: dev_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: dir,
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec_bundle.sk_recovery,
                group_id,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64
                    - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    // Round-trip Genesis through canonical CBOR (simulating network fetch on a brand new device).
    let genesis_bytes = genesis.to_canonical_cbor().unwrap();
    let fetched_genesis = hogman_dag::SignedLogEntry::from_canonical_cbor(&genesis_bytes).unwrap();

    // Recover strictly from the 24-word string + Genesis entry!
    let reparsed_phrase = RecoveryPhrase::parse(&phrase_str).unwrap();
    let (recovered, recovered_gmk) =
        recover_gmk_from_entries(&reparsed_phrase, &fetched_genesis, &fetched_genesis)
            .expect("recover GMK from 24-word phrase + Genesis");
    assert_eq!(recovered.sk_recovery.public_key(), rec_bundle.pk_recovery);
    assert_eq!(recovered_gmk, gmk);

    // Wrong 24-word phrase MUST fail closed.
    let wrong_phrase = RecoveryPhrase::generate().unwrap();
    assert!(recover_gmk_from_entries(&wrong_phrase, &fetched_genesis, &fetched_genesis).is_err());

    // Tampered recovery epoch AAD on enc_dk_recovery MUST fail closed.
    let derived = reparsed_phrase.derive_secrets();
    let enc_again = encrypt_recovery_dk(
        derived.kek_recovery(),
        &group_id,
        1,
        &rec_bundle.pk_recovery,
        &rec_bundle.dk_recovery,
    )
    .unwrap();
    assert!(
        decrypt_recovery_dk(
            derived.kek_recovery(),
            &group_id,
            2, // wrong recovery_epoch in AAD!
            &rec_bundle.pk_recovery,
            &rec_bundle.ek_recovery,
            &enc_again,
        )
        .is_err()
    );
}

#[test]
fn two_step_invite_submit_token_bind_key_and_mitm_rejection() {
    let group_id = GroupId::generate().unwrap();
    let genesis_hash = EntryHash([0x42; 32]);
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let pk_owner = owner_sk.public_key();
    let invite_id = InviteId::generate().unwrap();
    let invite_secret = InviteSecret::generate().unwrap();

    // Step 1: Owner registers BLAKE3(submit_token) on hogman-registry; keeps bind_key local.
    let submit_token = derive_submit_token(&invite_secret);
    let submit_token_hash = compute_submit_token_hash(&submit_token);
    let bind_key = derive_bind_key(&invite_secret);
    assert_ne!(submit_token.as_bytes(), bind_key.as_bytes());
    assert_ne!(submit_token_hash.as_bytes(), submit_token.as_bytes());

    // Registry verifies presented submit_token in constant time.
    verify_submit_token(&submit_token, &submit_token_hash).unwrap();
    let wrong_secret = InviteSecret::generate().unwrap();
    assert!(verify_submit_token(&wrong_secret.submit_token(), &submit_token_hash).is_err());

    // Step 2: Invitee posts InviteSubmission bound with bind_key + Ed25519 PoP
    // pinning BOTH genesis_hash and pk_owner (#4322 #1) with encrypted metadata (#4391).
    let invitee_sk = Ed25519SecretKey::generate().unwrap();
    let invitee_kp = HybridKemKeyPair::generate().unwrap();
    let invitee_ek = invitee_kp.public_key().unwrap();
    let meta = InviteSubmissionMeta::new("alice", "Laptop", false).unwrap();
    let submission = InviteSubmission::create(
        &invite_secret,
        group_id,
        genesis_hash,
        pk_owner,
        invite_id,
        &invitee_sk,
        SigAlg::Ed25519,
        invitee_ek,
        &meta,
    )
    .expect("create submission");

    let sub_cbor = submission.to_canonical_cbor().unwrap();
    let decoded = InviteSubmission::from_canonical_cbor(&sub_cbor).unwrap();
    decoded
        .verify(&bind_key, &group_id, &genesis_hash, &pk_owner, &invite_id)
        .expect("honest submission verifies");
    assert_eq!(
        decoded
            .verify_and_decrypt(
                &invite_secret,
                &group_id,
                &genesis_hash,
                &pk_owner,
                &invite_id
            )
            .unwrap(),
        meta
    );

    // MITM Attack 1: Compromised registry replaces invitee's keypair with attacker's keypair
    // (attacker knows submit_token but NEVER knows bind_key!).
    let attacker_sk = Ed25519SecretKey::generate().unwrap();
    let attacker_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    let forged_submission = InviteSubmission::create(
        &wrong_secret, // attacker guesses/fabricates secret since they don't have bind_key
        group_id,
        genesis_hash,
        pk_owner,
        invite_id,
        &attacker_sk,
        SigAlg::Ed25519,
        attacker_ek.clone(),
        &meta,
    )
    .unwrap();
    assert!(
        forged_submission
            .verify(&bind_key, &group_id, &genesis_hash, &pk_owner, &invite_id)
            .is_err()
    );

    // MITM Attack 2: Compromised registry substitutes only ek_x25519 or ek_mlkem while keeping
    // original bind_mac & device_pubkey.
    let mut swapped_ek = decoded.clone();
    swapped_ek.device_ek = attacker_ek;
    assert!(
        swapped_ek
            .verify(&bind_key, &group_id, &genesis_hash, &pk_owner, &invite_id)
            .is_err()
    );

    // MITM Attack 3: Cross-invite replay or fake-pen swap (wrong invite_id, group_id, genesis_hash, or pk_owner).
    assert!(
        decoded
            .verify(
                &bind_key,
                &group_id,
                &genesis_hash,
                &pk_owner,
                &InviteId::generate().unwrap()
            )
            .is_err()
    );
    assert!(
        decoded
            .verify(
                &bind_key,
                &GroupId::generate().unwrap(),
                &genesis_hash,
                &pk_owner,
                &invite_id
            )
            .is_err()
    );
    assert!(
        decoded
            .verify(
                &bind_key,
                &group_id,
                &EntryHash([0x99; 32]),
                &pk_owner,
                &invite_id
            )
            .is_err()
    );
    assert!(
        decoded
            .verify(
                &bind_key,
                &group_id,
                &genesis_hash,
                &attacker_sk.public_key(),
                &invite_id
            )
            .is_err()
    );
}

#[test]
fn url_grammar_validation_and_dns_scope_commit_test_vector() {
    // Valid root & Sub-Pen labels (including max 63-byte label: 20 + 2 + 19 + 2 + 20 = 63).
    let root = ShareLabel::parse("app1--pen1").expect("valid root label");
    assert_eq!(root.share(), "app1");
    assert_eq!(root.subpen(), None);
    assert_eq!(root.pen(), "pen1");
    assert_eq!(
        root.to_fqdn("pens.example").unwrap(),
        "app1--pen1.pens.example"
    );

    let sub = ShareLabel::parse("app1--a--pen1").expect("1-char subpen allowed");
    assert_eq!(sub.subpen(), Some("a"));

    let max_label = format!("{}--{}--{}", "a".repeat(20), "b".repeat(19), "c".repeat(20));
    assert_eq!(max_label.len(), 63);
    let parsed_max = ShareLabel::parse(&max_label).expect("max 63-byte label allowed");
    assert_eq!(parsed_max.as_label(), max_label);

    let parsed_fqdn =
        ShareLabel::parse_fqdn("media--family--homelab.pens.example", "pens.example").unwrap();
    assert_eq!(parsed_fqdn.share(), "media");
    assert_eq!(parsed_fqdn.subpen(), Some("family"));
    assert_eq!(parsed_fqdn.pen(), "homelab");

    // Invalid labels & slugs
    let invalid_labels = [
        "ab--pen1",             // share len < 3 (would place `--` at positions 3-4 / R-LDH!)
        "xn--pen1",             // Punycode prefix (also share len < 3)
        "app1--ab",             // pen len < 3
        "x--y--pen1--extra",    // 4 parts
        "singlelabel",          // 1 part
        "a.b--pen1",            // dot in label
        "*.app1--pen1",         // wildcard
        "App1--pen1",           // uppercase
        "-app--pen1",           // leading hyphen
        "app---pen1",           // double dash / trailing hyphen
        "home--pen1",           // reserved share
        "admin--pen1",          // reserved share
        "console--pen1",        // reserved share
        "ns1--pen1",            // reserved ns*
        "ns99--pen1",           // reserved ns*
        "_psl--pen1",           // reserved _psl
        "_dmarc--pen1",         // reserved _dmarc
        "app1----pen1",         // empty subpen
        "app1--sub--pen--more", // too many segments
    ];
    for bad in invalid_labels {
        assert!(
            ShareLabel::parse(bad).is_err(),
            "expected invalid label {bad:?} to be rejected"
        );
    }

    assert!(is_reserved_share_slug("home"));
    assert!(is_reserved_share_slug("admin"));
    assert!(is_reserved_share_slug("console"));
    assert!(is_reserved_share_slug("ns1"));
    assert!(is_reserved_share_slug("nsfoo"));
    assert!(is_reserved_share_slug("_psl"));
    assert!(is_reserved_share_slug("_dmarc"));
    assert!(!is_reserved_share_slug("app1"));

    assert!(validate_share_slug(&"a".repeat(21)).is_err());
    assert!(validate_subpen_slug(&"b".repeat(20)).is_err());
    assert!(validate_pen_slug(&"c".repeat(21)).is_err());
    assert!(validate_subpen_slug("a--b").is_err());

    // Exact deterministic dns_scope_commit golden test vector matching Go `ns1` (`v2_grammar.go`) byte-for-byte:
    //   BLAKE3("hogman-v2-dns-scope" || group_id[32] || "eng" || scope_salt[32])
    let group_id =
        GroupId::from_hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
            .unwrap();
    let scope_salt =
        ScopeSalt::from_hex("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")
            .unwrap();
    let commit = compute_dns_scope_commit(&group_id, "eng", &scope_salt).unwrap();
    const EXPECTED_DNS_SCOPE_COMMIT_HEX: &str =
        "cebad8f162a885146750764da1b4f0536f5d41bd3d142cddc32c4b59c4e914b5";
    assert_eq!(commit.to_hex(), EXPECTED_DNS_SCOPE_COMMIT_HEX);

    // Cross-pen and cross-Sub-Pen commitments must differ.
    let other_pen_commit =
        compute_dns_scope_commit(&GroupId([0x12u8; 32]), "eng", &scope_salt).unwrap();
    let other_subpen_commit = compute_dns_scope_commit(&group_id, "ops", &scope_salt).unwrap();
    let other_salt_commit =
        compute_dns_scope_commit(&group_id, "eng", &ScopeSalt([0x23u8; 32])).unwrap();
    assert_ne!(commit, other_pen_commit);
    assert_ne!(commit, other_subpen_commit);
    assert_ne!(commit, other_salt_commit);
}

#[test]
fn production_default_pen_apex_p_hogpen_network_validates_strictly() {
    assert_eq!(DEFAULT_PEN_APEX, "p.hogpen.network");
    validate_pen_apex(DEFAULT_PEN_APEX).expect("multi-label p.hogpen.network valid");

    let root = ShareLabel::parse_fqdn("share--pen.p.hogpen.network", DEFAULT_PEN_APEX)
        .expect("root share on p.hogpen.network");
    assert_eq!(root.share(), "share");
    assert_eq!(root.subpen(), None);
    assert_eq!(root.pen(), "pen");
    assert_eq!(
        root.to_fqdn(DEFAULT_PEN_APEX).unwrap(),
        "share--pen.p.hogpen.network"
    );

    let sub = ShareLabel::parse_fqdn("share--subpen--pen.p.hogpen.network", DEFAULT_PEN_APEX)
        .expect("subpen share on p.hogpen.network");
    assert_eq!(sub.share(), "share");
    assert_eq!(sub.subpen(), Some("subpen"));
    assert_eq!(sub.pen(), "pen");
    assert_eq!(
        sub.to_fqdn(DEFAULT_PEN_APEX).unwrap(),
        "share--subpen--pen.p.hogpen.network"
    );

    // Reject multi-label prefixes before `.p.hogpen.network`, parent domain, and bare apex.
    for bad in [
        "a.share--pen.p.hogpen.network",
        "share--pen.sub.p.hogpen.network",
        "share--pen.hogpen.network",
        "share--pen.otherp.hogpen.network",
        "p.hogpen.network",
    ] {
        assert!(
            ShareLabel::parse_fqdn(bad, DEFAULT_PEN_APEX).is_err(),
            "expected invalid FQDN rejection for {bad:?}"
        );
    }
}
