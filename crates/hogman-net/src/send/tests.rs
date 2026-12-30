use std::time::Duration;

use ciborium::Value;
use hogman_dag::cbor::{CborMapBuilder, cbor_bytes, cbor_text, cbor_u16, cbor_u32, cbor_u64, encode_canonical_value_int_keys};
use iroh::endpoint::VarInt;

use super::*;
use crate::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
use crate::game::{
    GAME_CLOSE_CODE_BARRIER_TIMEOUT, GAME_CLOSE_CODE_RELAY_FALLBACK, WEB_DIRECT_ONLY_STOP_CODE,
    is_direct_selected,
};
use crate::stream::ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES;
use crate::transport::{PeerConnection, PenTransport};
use crate::{ALPN_SEND, NetError};

async fn bind_loopback_endpoint(
    pen_id: [u8; 32],
    key_byte: u8,
    alpns: Vec<Vec<u8>>,
) -> std::sync::Arc<ManagedPenEndpoint> {
    crate::ensure_crypto_provider();
    let mut cfg = PenEndpointConfig::new(pen_id, [key_byte; 32], Vec::new());
    cfg.allow_relay_disabled = true;
    cfg.https_probes = false;
    cfg.alpns = alpns;
    cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
    ManagedPenEndpoint::bind(cfg)
        .await
        .expect("bind loopback endpoint")
}

fn sample_manifest_and_offer() -> (TransferOffer, TransferManifest, Vec<u8>) {
    let transfer_id = [0x42u8; 16];
    let manifest = TransferManifest {
        version: SEND_WIRE_VERSION,
        transfer_id,
        entries: vec![
            ManifestEntry {
                rel_path: "photos/beach.jpg".to_owned(),
                size_bytes: 1024,
                file_blake3: *blake3::hash(b"beach").as_bytes(),
            },
            ManifestEntry {
                rel_path: "photos/nested/readme.txt".to_owned(),
                size_bytes: 512,
                file_blake3: *blake3::hash(b"readme").as_bytes(),
            },
        ],
        empty_dirs: vec!["photos/empty".to_owned()],
    };
    let manifest_raw = manifest.to_canonical_cbor().expect("encode manifest");
    let manifest_blake3 = *blake3::hash(&manifest_raw).as_bytes();
    let offer = TransferOffer {
        version: SEND_WIRE_VERSION,
        transfer_id,
        kind: TransferKind::Folder,
        root_name: "photos".to_owned(),
        file_count: 2,
        empty_dir_count: 1,
        total_bytes: 1536,
        chunk_size: SEND_CHUNK_BYTES as u32,
        manifest_bytes: manifest_raw.len() as u32,
        manifest_blake3,
    };
    (offer, manifest, manifest_raw)
}

#[test]
fn send_close_codes_are_distinct_from_all_existing_transport_and_hostd_codes() {
    let send_codes = [
        SEND_CLOSE_CODE_RELAY_FALLBACK,
        SEND_CLOSE_CODE_BARRIER_TIMEOUT,
        SEND_CLOSE_CODE_HASH_MISMATCH,
        SEND_CLOSE_CODE_REVOKED,
        SEND_CLOSE_CODE_DISABLED,
        SEND_CLOSE_CODE_PROTOCOL_ERROR,
        SEND_CLOSE_CODE_CANCELLED,
    ];
    let other_codes = [
        GAME_CLOSE_CODE_RELAY_FALLBACK,
        GAME_CLOSE_CODE_BARRIER_TIMEOUT,
        WEB_DIRECT_ONLY_STOP_CODE,
        // HOSTD_CLOSE_CODE_* (0x484F_5301..=0x484F_5304)
        0x484F_5301,
        0x484F_5302,
        0x484F_5303,
        0x484F_5304,
    ];

    let mut all = std::collections::HashSet::new();
    for code in send_codes.into_iter().chain(other_codes) {
        assert!(all.insert(code), "duplicate close code 0x{code:08x}");
    }
}

#[test]
fn send_server_transport_config_clamps_initial_receive_window_to_256kib() {
    assert_eq!(SEND_STREAM_RECEIVE_WINDOW_BYTES, 8 * 1024 * 1024);
    assert_eq!(SEND_CONN_RECEIVE_WINDOW_BYTES, 16 * 1024 * 1024);
    assert_eq!(SEND_CONN_SEND_WINDOW_BYTES, 16 * 1024 * 1024);
    assert_eq!(SEND_KEEP_ALIVE_INTERVAL, Duration::from_secs(5));
    assert_eq!(SEND_MAX_IDLE_TIMEOUT, Duration::from_secs(90));

    let srv_dbg = format!("{:?}", send_server_transport_config());
    assert!(
        srv_dbg.contains(&format!("receive_window: {ENDPOINT_INITIAL_RECEIVE_WINDOW_BYTES}"))
            && srv_dbg.contains("receive_window: 262144"),
        "send_server_transport_config must clamp initial receive_window to 256 KiB: {srv_dbg}"
    );
    assert!(
        srv_dbg.contains("keep_alive_interval: Some(5s)")
            && srv_dbg.contains("default_path_keep_alive_interval: Some(5s)")
            && srv_dbg.contains("max_idle_timeout: Some(90000)"),
        "send_server_transport_config must set 5s keepalive and 90s idle timeout: {srv_dbg}"
    );

    let cli_dbg = format!("{:?}", send_client_transport_config());
    assert!(
        cli_dbg.contains("receive_window: 16777216")
            && cli_dbg.contains("send_window: 16777216")
            && cli_dbg.contains("keep_alive_interval: Some(5s)")
            && cli_dbg.contains("max_idle_timeout: Some(90000)"),
        "send_client_transport_config mismatch: {cli_dbg}"
    );
}

#[tokio::test]
async fn send_cbor_messages_round_trip_and_reject_invalid_frames_fail_closed() {
    let (offer, manifest, manifest_raw) = sample_manifest_and_offer();

    // TransferOffer round-trip via length-prefixed framing
    let mut offer_wire = Vec::new();
    offer.write_to(&mut offer_wire).await.unwrap();
    let decoded_offer = TransferOffer::read_from(&mut offer_wire.as_slice())
        .await
        .unwrap();
    assert_eq!(decoded_offer, offer);

    // Reject TransferOffer > 16 KiB BEFORE reading payload (D-56)
    let huge_prefix = ((MAX_OFFER_BYTES + 1) as u32).to_be_bytes().to_vec();
    let err = TransferOffer::read_from(&mut huge_prefix.as_slice())
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::Framing(_)),
        "oversize offer must fail with Framing before payload read, got {err:?}"
    );

    // Reject bad version
    let mut bad_ver = offer.clone();
    bad_ver.version = 2;
    assert!(bad_ver.to_canonical_cbor().is_err());

    // Reject unknown CBOR key on TransferOffer
    let mut extra_map = CborMapBuilder::new();
    extra_map.insert(1, cbor_u16(1));
    extra_map.insert(2, cbor_bytes(offer.transfer_id));
    extra_map.insert(3, cbor_u64(1));
    extra_map.insert(4, cbor_text("a.txt"));
    extra_map.insert(5, cbor_u32(1));
    extra_map.insert(7, cbor_u64(10));
    extra_map.insert(8, cbor_u32(SEND_CHUNK_BYTES as u32));
    extra_map.insert(9, cbor_u32(64));
    extra_map.insert(10, cbor_bytes([0x11u8; 32]));
    extra_map.insert(99, cbor_u64(7));
    let extra_cbor = encode_canonical_value_int_keys(&extra_map.build()).unwrap();
    assert!(TransferOffer::from_canonical_cbor(&extra_cbor).is_err());

    // OfferDecision round-trip (Accept + every DeclineReason)
    for decision in [
        OfferDecision::Accept,
        OfferDecision::Decline {
            reason: DeclineReason::UserDeclined,
        },
        OfferDecision::Decline {
            reason: DeclineReason::Expired,
        },
        OfferDecision::Decline {
            reason: DeclineReason::QueueFull,
        },
        OfferDecision::Decline {
            reason: DeclineReason::PeerLimit,
        },
        OfferDecision::Decline {
            reason: DeclineReason::RateLimited,
        },
        OfferDecision::Decline {
            reason: DeclineReason::InvalidOffer,
        },
    ] {
        let mut buf = Vec::new();
        decision.write_to(&mut buf).await.unwrap();
        let got = OfferDecision::read_from(&mut buf.as_slice()).await.unwrap();
        assert_eq!(got, decision);
    }

    // Reject OfferDecision::Accept carrying a decline reason or unknown key
    let mut bad_dec = CborMapBuilder::new();
    bad_dec.insert(1, cbor_u16(1));
    bad_dec.insert(2, cbor_u64(1)); // Accept
    bad_dec.insert(3, cbor_u64(1)); // forbidden reason
    let bad_dec_cbor = encode_canonical_value_int_keys(&bad_dec.build()).unwrap();
    assert!(OfferDecision::from_canonical_cbor(&bad_dec_cbor).is_err());

    // TransferManifest verified round-trip
    let mut manifest_wire = Vec::new();
    manifest.write_to(&mut manifest_wire).await.unwrap();
    let decoded_manifest =
        TransferManifest::read_verified_from(&mut manifest_wire.as_slice(), &offer)
            .await
            .unwrap();
    assert_eq!(decoded_manifest, manifest);

    // Reject TransferManifest > 2 MiB BEFORE reading payload
    let huge_manifest = ((MAX_MANIFEST_BYTES + 1) as u32).to_be_bytes().to_vec();
    let err = read_cbor_frame(&mut huge_manifest.as_slice(), MAX_MANIFEST_BYTES)
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::Framing(_)));

    // Reject manifest_blake3 mismatch
    let mut bad_hash_offer = offer.clone();
    bad_hash_offer.manifest_blake3[0] ^= 0xFF;
    assert!(TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_hash_offer).is_err());

    // Reject file_count mismatch (recomputed hash so it reaches count check!)
    let mut bad_count_offer = offer.clone();
    bad_count_offer.file_count = 3;
    assert!(
        TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_count_offer).is_err()
    );

    // Reject total_bytes mismatch
    let mut bad_bytes_offer = offer.clone();
    bad_bytes_offer.total_bytes = 9999;
    assert!(
        TransferManifest::from_canonical_cbor_verified(&manifest_raw, &bad_bytes_offer).is_err()
    );

    // Reject total_bytes overflow inside TransferManifest
    let overflow_manifest = TransferManifest {
        version: SEND_WIRE_VERSION,
        transfer_id: [1u8; 16],
        entries: vec![
            ManifestEntry {
                rel_path: "dir/a.bin".to_owned(),
                size_bytes: u64::MAX,
                file_blake3: [2u8; 32],
            },
            ManifestEntry {
                rel_path: "dir/b.bin".to_owned(),
                size_bytes: 1,
                file_blake3: [3u8; 32],
            },
        ],
        empty_dirs: Vec::new(),
    };
    assert!(overflow_manifest.to_canonical_cbor().is_err());

    // ResumePlan round-trip + manifest validation
    let plan = ResumePlan {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        cursors: vec![ResumeCursor {
            file_index: 0,
            verified_chunks: 1,
            prefix_blake3: *blake3::hash(b"prefix").as_bytes(),
        }],
    };
    let mut plan_wire = Vec::new();
    plan.write_to(&mut plan_wire).await.unwrap();
    let decoded_plan = ResumePlan::read_from(&mut plan_wire.as_slice())
        .await
        .unwrap();
    assert_eq!(decoded_plan, plan);
    decoded_plan.validate_against_manifest(&manifest).unwrap();

    // Reject out-of-order / duplicate ResumeCursor file_index
    let dup_plan = ResumePlan {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        cursors: vec![
            ResumeCursor {
                file_index: 1,
                verified_chunks: 1,
                prefix_blake3: [0u8; 32],
            },
            ResumeCursor {
                file_index: 1,
                verified_chunks: 1,
                prefix_blake3: [0u8; 32],
            },
        ],
    };
    assert!(dup_plan.to_canonical_cbor().is_err());

    // TransferDone round-trip (Verified + Aborted) and invalid combos rejected
    let done_ok = TransferDone {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        status: DoneStatus::Verified,
        verified_files: 2,
        verified_bytes: 1536,
        abort_reason: None,
    };
    let mut done_wire = Vec::new();
    done_ok.write_to(&mut done_wire).await.unwrap();
    assert_eq!(
        TransferDone::read_from(&mut done_wire.as_slice())
            .await
            .unwrap(),
        done_ok
    );

    let done_abort = TransferDone {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        status: DoneStatus::Aborted,
        verified_files: 1,
        verified_bytes: 1024,
        abort_reason: Some(AbortReason::HashMismatch),
    };
    let done_abort_cbor = done_abort.to_canonical_cbor().unwrap();
    assert_eq!(
        TransferDone::from_canonical_cbor(&done_abort_cbor).unwrap(),
        done_abort
    );

    // Verified with abort_reason OR Aborted without abort_reason rejected
    assert!(
        TransferDone {
            abort_reason: Some(AbortReason::Cancelled),
            ..done_ok
        }
        .to_canonical_cbor()
        .is_err()
    );
    assert!(
        TransferDone {
            abort_reason: None,
            ..done_abort
        }
        .to_canonical_cbor()
        .is_err()
    );

    // TransferAbort round-trip
    let abort = TransferAbort {
        version: SEND_WIRE_VERSION,
        transfer_id: offer.transfer_id,
        reason: AbortReason::Revoked,
    };
    let mut abort_wire = Vec::new();
    abort.write_to(&mut abort_wire).await.unwrap();
    assert_eq!(
        TransferAbort::read_from(&mut abort_wire.as_slice())
            .await
            .unwrap(),
        abort
    );

    // Non-canonical CBOR (string map key) rejected
    let non_canon = Value::Map(vec![(cbor_text("version"), cbor_u16(1))]);
    let mut non_canon_bytes = Vec::new();
    ciborium::ser::into_writer(&non_canon, &mut non_canon_bytes).unwrap();
    assert!(OfferDecision::from_canonical_cbor(&non_canon_bytes).is_err());

    // Deterministic resume key stability
    let k1 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
    let k2 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[3u8; 32]);
    let k3 = derive_send_resume_key(&[1u8; 32], &[2u8; 32], &[4u8; 32]);
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[tokio::test]
async fn chunk_header_48_byte_layout_and_validation() {
    let digest = *blake3::hash(b"chunk payload").as_bytes();
    let hdr = ChunkHeader {
        file_index: 0x0102_0304,
        chunk_index: 0x0506_0708,
        chunk_len: SEND_CHUNK_BYTES as u32,
        flags: 0,
        chunk_blake3: digest,
    };
    let encoded = hdr.encode().unwrap();
    assert_eq!(encoded.len(), CHUNK_HEADER_LEN);
    assert_eq!(&encoded[0..4], &0x0102_0304u32.to_be_bytes());
    assert_eq!(&encoded[4..8], &0x0506_0708u32.to_be_bytes());
    assert_eq!(&encoded[8..12], &(SEND_CHUNK_BYTES as u32).to_be_bytes());
    assert_eq!(&encoded[12..16], &0u32.to_be_bytes());
    assert_eq!(&encoded[16..48], &digest);

    assert_eq!(ChunkHeader::decode(&encoded).unwrap(), hdr);
    assert_eq!(ChunkHeader::decode_slice(&encoded).unwrap(), hdr);
    assert!(ChunkHeader::decode_slice(&encoded[..47]).is_err());

    // Async write/read round-trip
    let mut wire = Vec::new();
    hdr.write_to(&mut wire).await.unwrap();
    assert_eq!(ChunkHeader::read_from(&mut wire.as_slice()).await.unwrap(), hdr);

    // Reject chunk_len > 256 KiB
    let mut bad_len = hdr;
    bad_len.chunk_len = (SEND_CHUNK_BYTES as u32) + 1;
    assert!(bad_len.encode().is_err());
    let mut raw_bad_len = encoded;
    raw_bad_len[8..12].copy_from_slice(&((SEND_CHUNK_BYTES as u32) + 1).to_be_bytes());
    assert!(ChunkHeader::decode(&raw_bad_len).is_err());

    // Reject non-zero flags
    let mut bad_flags = hdr;
    bad_flags.flags = 1;
    assert!(bad_flags.encode().is_err());
    let mut raw_bad_flags = encoded;
    raw_bad_flags[12..16].copy_from_slice(&1u32.to_be_bytes());
    assert!(ChunkHeader::decode(&raw_bad_flags).is_err());
}

#[test]
fn path_validator_rejects_hostile_segments_and_full_unicode_casefold_collisions() {
    // Valid paths
    assert!(validate_send_root_name("report.pdf").is_ok());
    assert!(validate_send_rel_path("photos/2026/caf\u{00e9}.jpg").is_ok());
    assert!(validate_send_rel_path("dir/COM0.txt").is_ok());

    // Hostile segments
    let long_seg = "a".repeat(256);
    let deep_path = (0..33).map(|_| "d").collect::<Vec<_>>().join("/");
    for bad in [
        "",
        ".",
        "..",
        ".env",
        ".DS_Store",
        "._appledouble",
        "dir/.git/config",
        "dir/../escape",
        "/abs/path",
        "trailing/",
        "double//slash",
        "win\\sep",
        "drive:file",
        "null\0byte",
        "ctrl\x07bell",
        "del\x7fname",
        "bidi\u{202E}txt.exe",
        "trailing.",
        "trailing ",
        "CON",
        "con",
        "NUL.txt",
        "com1",
        "COM9.tar.gz",
        "lpt1.log",
        "CON .txt",
        "AUX",
        "PRN.pdf",
        // Non-NFC Unicode (NFD e + combining acute U+0301)
        "cafe\u{0301}.txt",
        // Overlong segment & excessive depth
        long_seg.as_str(),
        deep_path.as_str(),
    ] {
        assert!(
            validate_send_rel_path(bad).is_err(),
            "expected invalid rel_path {bad:?} to be rejected"
        );
    }

    // Full Unicode case-folding equivalence checks (@swinherd #6274)
    assert_eq!(
        canonical_casefold_segment("A.txt"),
        canonical_casefold_segment("a.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{00C4}.txt"), // Ä.txt
        canonical_casefold_segment("\u{00E4}.txt")  // ä.txt
    );
    assert_eq!(
        canonical_casefold_segment("\u{00DF}.txt"), // ß.txt
        canonical_casefold_segment("SS.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{03C2}.txt"), // Greek final sigma ς.txt
        canonical_casefold_segment("\u{03A3}.txt")  // Greek capital sigma Σ.txt
    );
    assert_eq!(
        canonical_casefold_segment("\u{0130}.txt"),      // Turkish İ.txt
        canonical_casefold_segment("i\u{0307}.txt")
    );
    assert_eq!(
        canonical_casefold_segment("\u{FB01}.txt"), // ﬁ.txt ligature
        canonical_casefold_segment("fi.txt")
    );

    let make_entry = |p: &str| ManifestEntry {
        rel_path: p.to_owned(),
        size_bytes: 1,
        file_blake3: [0u8; 32],
    };

    // Manifest collision suite: every pair MUST be rejected!
    let colliding_pairs: &[(&str, &str, &str)] = &[
        ("exact duplicate", "box/a.txt", "box/a.txt"),
        ("NFC vs NFD", "box/caf\u{00E9}.txt", "box/cafe\u{0301}.txt"),
        ("ASCII case", "box/A.txt", "box/a.txt"),
        ("non-ASCII case", "box/\u{00C4}.txt", "box/\u{00E4}.txt"),
        ("German sharp S vs SS", "box/\u{00DF}.txt", "box/SS.txt"),
        ("Greek final sigma vs Sigma", "box/\u{03C2}.txt", "box/\u{03A3}.txt"),
        ("Turkish dotted I", "box/\u{0130}.txt", "box/i\u{0307}.txt"),
        ("fi ligature", "box/\u{FB01}.txt", "box/fi.txt"),
        ("file vs dir prefix", "box/foo", "box/foo/bar.txt"),
        ("file vs dir case-folded prefix", "box/\u{00DF}", "box/SS/bar.txt"),
        ("dir casing mismatch", "box/Dir/a.txt", "box/dir/b.txt"),
    ];
    for &(label, p1, p2) in colliding_pairs {
        let entries = vec![make_entry(p1), make_entry(p2)];
        assert!(
            validate_manifest_entries(TransferKind::Folder, "box", &entries, &[]).is_err(),
            "manifest collision '{label}' ({p1:?} vs {p2:?}) MUST be rejected"
        );
    }

    // Folder containment check: sibling outside root_name rejected
    assert!(
        validate_manifest_entries(
            TransferKind::Folder,
            "box",
            &[make_entry("other/a.txt")],
            &[]
        )
        .is_err()
    );
}

#[test]
fn path_validator_rejects_win32_forbidden_chars_and_console_devices() {
    for bad in [
        "<",
        ">",
        "\"",
        "|",
        "?",
        "*",
        "a<b.txt",
        "a>b.txt",
        "say\"hi\".txt",
        "a|b.txt",
        "report?v=1.txt",
        "glob*.txt",
        "dir/sub<1>/file.txt",
        "dir/sub>1/file.txt",
        "dir/sub\"1/file.txt",
        "dir/sub|1/file.txt",
        "dir/sub?1/file.txt",
        "dir/sub*1/file.txt",
        "CONIN$",
        "conin$",
        "ConIn$",
        "conin$.txt",
        "CONIN$ .txt",
        "CONIN$.tar.gz",
        "dir/conin$.log",
        "CONOUT$",
        "conout$",
        "ConOut$",
        "conout$.txt",
        "CONOUT$ .txt",
        "CONOUT$.tar.gz",
        "dir/CONOUT$.bin",
    ] {
        assert!(
            validate_send_rel_path(bad).is_err(),
            "expected Win32-forbidden wire path {bad:?} to be rejected"
        );
    }

    // Valid lookalikes remain accepted.
    for ok in [
        "CONIN.txt",
        "CONOUT.txt",
        "dollars$100.txt",
        "COM0.txt",
        "dir/CONIN_backup.log",
    ] {
        assert!(
            validate_send_rel_path(ok).is_ok(),
            "expected safe wire path {ok:?} to be accepted"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_apfs_tempdir_verifies_nfc_nfd_and_full_unicode_casefold_collisions() {
    // Ground-truth verification on macOS APFS: confirm that our manifest validator rejects every
    // filename pair that collapses onto the same APFS directory entry (`café` NFC/NFD,
    // `Ä.txt`/`ä.txt`, `ß.txt`/`SS.txt`, and `ς.txt`/`Σ.txt`).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unix time")
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("hm-apfs-send-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("create apfs temp dir");

    let pairs: &[(&str, &str, &str)] = &[
        ("café NFC vs NFD", "caf\u{00E9}", "cafe\u{0301}"),
        ("Ä vs ä", "\u{00C4}.txt", "\u{00E4}.txt"),
        ("ß vs SS", "\u{00DF}.txt", "SS.txt"),
        ("ς vs Σ", "\u{03C2}.txt", "\u{03A3}.txt"),
    ];

    for &(label, a, b) in pairs {
        let p_a = tmp.join(a);
        let p_b = tmp.join(b);
        std::fs::write(&p_a, b"first").expect("write first apfs file");
        let apfs_collided = p_b.exists();
        let _ = std::fs::remove_file(&p_a);

        // Regardless of whether the current macOS volume is case-sensitive or case-insensitive APFS,
        // our wire validator MUST unconditionally reject all four pairs fail-closed!
        let entries = vec![
            ManifestEntry {
                rel_path: format!("root/{a}"),
                size_bytes: 5,
                file_blake3: [0u8; 32],
            },
            ManifestEntry {
                rel_path: format!("root/{b}"),
                size_bytes: 5,
                file_blake3: [1u8; 32],
            },
        ];
        assert!(
            validate_manifest_entries(TransferKind::Folder, "root", &entries, &[]).is_err(),
            "validate_manifest_entries must reject APFS collision pair '{label}' (apfs_collided={apfs_collided})"
        );
        // On standard macOS case-insensitive APFS, NFC/NFD (`café`) ALWAYS collides on every APFS volume!
        if label.contains("NFC vs NFD") {
            assert!(
                apfs_collided,
                "APFS must treat NFC and NFD café as the same file"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn send_direct_loopback_enforces_256kib_pre_consent_window_and_promotes_to_16mib() {
    let pen_id = [0x91u8; 32];
    let server_ep = bind_loopback_endpoint(pen_id, 0xA1, vec![ALPN_SEND.to_vec()]).await;
    let client_ep = bind_loopback_endpoint(pen_id, 0xA2, Vec::new()).await;

    let send_srv_cfg = std::sync::Arc::new(
        server_ep
            .endpoint()
            .create_server_config_builder(vec![ALPN_SEND.to_vec()])
            .set_transport_config(send_server_transport_config())
            .build(),
    );

    let (promote_tx, promote_rx) = tokio::sync::oneshot::channel::<()>();
    let (drained_tx, drained_rx) = tokio::sync::oneshot::channel::<()>();

    let server_bg = server_ep.clone();
    let srv_task = tokio::spawn(async move {
        let incoming = server_bg.endpoint().accept().await.expect("incoming");
        let conn = incoming
            .accept_with(send_srv_cfg)
            .expect("accept_with send cfg")
            .await
            .expect("accept conn");
        let _direct_guard = enforce_send_direct_only(&conn, Duration::from_secs(3))
            .await
            .expect("enforce_send_direct_only");
        let (_send, mut recv) = conn.accept_bi().await.expect("accept_bi");

        // Wait until client confirms its 512 KiB burst stalls at <= 256 KiB before promoting.
        promote_rx.await.expect("promote signal");
        promote_send_receive_window(&conn);

        let mut drained = vec![0u8; 512 * 1024];
        recv.read_exact(&mut drained)
            .await
            .expect("drain 512 KiB post-promotion");
        let _ = drained_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    });

    let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();
    let (cli_conn, _cli_guard) =
        connect_send_direct_with_budget(client_ep.endpoint(), server_addr, Duration::from_secs(3))
            .await
            .expect("connect_send_direct");
    assert_eq!(cli_conn.alpn(), ALPN_SEND);
    assert!(is_direct_selected(cli_conn.inner()));

    let (mut send, _recv) = cli_conn.inner().open_bi().await.expect("open_bi");
    let payload = vec![0x5Au8; 512 * 1024];
    {
        let write_fut = send.write_all(&payload);
        tokio::pin!(write_fut);
        let pre_promote = tokio::time::timeout(Duration::from_millis(250), &mut write_fut).await;
        assert!(
            pre_promote.is_err(),
            "512 KiB write MUST stall at <= 256 KiB fail-closed receive window prior to promote_send_receive_window"
        );

        promote_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), &mut write_fut)
            .await
            .expect("512 KiB write must unblock after 16 MiB promotion")
            .expect("write_all ok");
    }
    send.finish().expect("finish send");
    tokio::time::timeout(Duration::from_secs(3), drained_rx)
        .await
        .expect("server must finish draining 512 KiB")
        .expect("drained signal");

    cli_conn.close(SEND_CLOSE_CODE_CANCELLED, b"done");
    srv_task.await.expect("server task");
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}

#[tokio::test]
async fn connect_send_direct_maps_refused_and_disabled_to_send_disabled_by_peer() {
    let pen_id = [0x92u8; 32];
    let server_ep = bind_loopback_endpoint(pen_id, 0xB1, Vec::new()).await;
    let client_ep = bind_loopback_endpoint(pen_id, 0xB2, Vec::new()).await;

    // 1. Server calls incoming.refuse() when ALPN_SEND is disabled -> SendDisabledByPeer
    let server_bg = server_ep.clone();
    let refuse_task = tokio::spawn(async move {
        let incoming = server_bg.endpoint().accept().await.expect("incoming");
        incoming.refuse();
    });
    let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();
    let err = connect_send_direct_with_budget(
        client_ep.endpoint(),
        server_addr.clone(),
        Duration::from_secs(3),
    )
    .await
    .expect_err("refused ALPN_SEND must fail");
    assert!(
        matches!(err, NetError::SendDisabledByPeer),
        "incoming.refuse() on ALPN_SEND must map to NetError::SendDisabledByPeer, got {err:?}"
    );
    refuse_task.await.expect("refuse task");

    // 2. Server advertises only ALPN_WEB (not ALPN_SEND) -> TLS no_application_protocol -> SendDisabledByPeer
    let web_only_ep = bind_loopback_endpoint(pen_id, 0xB3, vec![crate::ALPN_WEB.to_vec()]).await;
    let web_only_bg = web_only_ep.clone();
    let web_only_task = tokio::spawn(async move {
        let incoming = web_only_bg.endpoint().accept().await.expect("incoming");
        let _ = incoming.await;
    });
    let web_only_addr = web_only_ep.local_addr().to_iroh_addr().unwrap();
    let err2 = connect_send_direct_with_budget(
        client_ep.endpoint(),
        web_only_addr,
        Duration::from_secs(3),
    )
    .await
    .expect_err("ALPN mismatch on ALPN_SEND must fail");
    assert!(
        matches!(err2, NetError::SendDisabledByPeer),
        "ALPN mismatch on ALPN_SEND must map to NetError::SendDisabledByPeer, got {err2:?}"
    );
    web_only_task.await.expect("web_only task");
    web_only_ep.shutdown().await;

    // 3. Direct-only close code classification checks
    let barrier_err = crate::game::direct::classify_connecting_connection_error(
        ALPN_SEND,
        &iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
            error_code: VarInt::from_u32(SEND_CLOSE_CODE_BARRIER_TIMEOUT),
            reason: b"direct barrier".as_slice().into(),
        }),
    )
    .0;
    assert!(matches!(barrier_err, NetError::DirectPathRequired));

    let disabled_err = crate::game::direct::classify_connecting_connection_error(
        ALPN_SEND,
        &iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
            error_code: VarInt::from_u32(SEND_CLOSE_CODE_DISABLED),
            reason: b"send disabled".as_slice().into(),
        }),
    )
    .0;
    assert!(matches!(disabled_err, NetError::SendDisabledByPeer));

    client_ep.shutdown().await;
    server_ep.shutdown().await;
}
