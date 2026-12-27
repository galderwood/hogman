use http::{StatusCode, header};
use url::Url;

use super::client::{MAX_ERROR_BODY_BYTES, ensure_success_status};
use super::*;

#[test]
fn enforces_https_by_default_and_loopback_only_insecure_opt_in() {
    assert!(
        RegistryClient::new(Url::parse("https://registry.example.net").unwrap(), false).is_ok()
    );
    assert!(
        RegistryClient::new(Url::parse("http://127.0.0.1:8080").unwrap(), false).is_err(),
        "loopback http:// must fail without allow_insecure_http"
    );
    assert!(
        RegistryClient::new(Url::parse("http://127.0.0.1:8080").unwrap(), true).is_ok(),
        "loopback http:// succeeds with allow_insecure_http=true"
    );
    assert!(
        RegistryClient::new(Url::parse("http://[::1]:8080").unwrap(), true).is_ok(),
        "IPv6 loopback http:// succeeds with allow_insecure_http=true"
    );
    assert!(
        RegistryClient::new(Url::parse("http://localhost:8080").unwrap(), true).is_ok(),
        "localhost http:// succeeds with allow_insecure_http=true"
    );
    assert!(
        RegistryClient::new(Url::parse("http://registry.example.net").unwrap(), true).is_err(),
        "non-loopback http:// MUST fail even with allow_insecure_http=true"
    );
    assert!(
        RegistryClient::new(
            Url::parse("https://registry.example.net/?a=1").unwrap(),
            false
        )
        .is_err(),
        "base URL with query string must be rejected"
    );
    assert!(
        RegistryClient::new(
            Url::parse("https://user:pass@registry.example.net").unwrap(),
            false
        )
        .is_err(),
        "base URL with credentials must be rejected"
    );
}

#[test]
fn normalized_url_authority_matches_registry_rules() {
    assert_eq!(
        normalized_url_authority(&Url::parse("https://Registry.Example.Net:443").unwrap()).unwrap(),
        "registry.example.net"
    );
    assert_eq!(
        normalized_url_authority(&Url::parse("https://Registry.Example.Net:8443").unwrap())
            .unwrap(),
        "registry.example.net:8443"
    );
    assert_eq!(
        normalized_url_authority(&Url::parse("http://127.0.0.1:80").unwrap()).unwrap(),
        "127.0.0.1"
    );
    assert_eq!(
        normalized_url_authority(&Url::parse("http://127.0.0.1:18080").unwrap()).unwrap(),
        "127.0.0.1:18080"
    );
    assert_eq!(
        normalized_url_authority(&Url::parse("http://[::1]:8080").unwrap()).unwrap(),
        "[::1]:8080"
    );
    assert_eq!(
        normalized_url_authority(&Url::parse("https://[::1]:443").unwrap()).unwrap(),
        "[::1]"
    );
}

#[test]
fn canonical_auth_message_matches_7_line_registry_v2_transcript() {
    let body = br#"{"hello":"world"}"#;
    let expected_hash = hex::encode(blake3::hash(body).as_bytes());
    let msg = canonical_request_auth_message(
        "registry.example.net",
        "POST",
        "/v2/pens/abc/entries?since_seq=0&limit=200",
        1_750_000_000,
        "00112233445566778899aabbccddeeff",
        body,
    );
    let text = String::from_utf8(msg).expect("UTF-8");
    let expected = format!(
        "hogman-registry-auth-v2\nregistry.example.net\nPOST\n/v2/pens/abc/entries?since_seq=0&limit=200\n1750000000\n00112233445566778899aabbccddeeff\n{expected_hash}\n"
    );
    assert_eq!(text, expected);
    assert_eq!(text.lines().count(), 7);
}

#[test]
fn ensure_success_status_sanitizes_control_chars_and_oversized_error_bodies() {
    // 2xx always succeeds.
    assert!(ensure_success_status(StatusCode::OK, b"\x1b[31mignored").is_ok());

    // Safe printable ASCII JSON error <= 1024 bytes is preserved verbatim.
    let ok_json = br#"{"error":"invite has expired"}"#;
    let err = ensure_success_status(StatusCode::GONE, ok_json).unwrap_err();
    match err {
        RegistryClientError::HttpStatus {
            status, message, ..
        } => {
            assert_eq!(status, 410);
            assert_eq!(message, "invite has expired");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Control chars / terminal escape sequences / CR / LF / NUL / BiDi Unicode in JSON
    // MUST fall back to canonical reason phrase only (ZERO untrusted bytes echoed!).
    for malicious in [
        r#"{"error":"bad \u001b[31mANSI\u001b[0m"}"#.as_bytes().to_vec(),
        r#"{"error":"line1\nforged log line"}"#.as_bytes().to_vec(),
        r#"{"error":"line1\rforged"}"#.as_bytes().to_vec(),
        r#"{"error":"tab\there"}"#.as_bytes().to_vec(),
        r#"{"error":"nul\u0000byte"}"#.as_bytes().to_vec(),
        "{\"error\":\"bidi \u{202e}spoof\"}".as_bytes().to_vec(),
        br#"{"error":""}"#.to_vec(),
    ] {
        let err = ensure_success_status(StatusCode::BAD_REQUEST, &malicious).unwrap_err();
        match err {
            RegistryClientError::HttpStatus {
                status, message, ..
            } => {
                assert_eq!(status, 400);
                assert_eq!(
                    message, "Bad Request",
                    "malicious JSON body must not leak into error message: {message:?}"
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    // Oversized JSON error (> 1024 bytes) MUST NOT be truncated; falls back to canonical reason.
    let long_msg = "A".repeat(MAX_ERROR_BODY_BYTES + 64);
    let oversized_json = format!(r#"{{"error":"{long_msg}"}}"#);
    assert!(oversized_json.len() > MAX_ERROR_BODY_BYTES);
    let err =
        ensure_success_status(StatusCode::BAD_GATEWAY, oversized_json.as_bytes()).unwrap_err();
    match err {
        RegistryClientError::HttpStatus {
            status, message, ..
        } => {
            assert_eq!(status, 502);
            assert_eq!(message, "Bad Gateway");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Raw non-JSON error body (HTML / plaintext / ANSI escapes) MUST NOT be echoed or truncated.
    let raw_body = b"\x1b]0;pwned-title\x07<html><body>secret raw proxy dump</body></html>";
    let err = ensure_success_status(StatusCode::INTERNAL_SERVER_ERROR, raw_body).unwrap_err();
    match err {
        RegistryClientError::HttpStatus {
            status, message, ..
        } => {
            assert_eq!(status, 500);
            assert_eq!(message, "Internal Server Error");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn fetch_entries_paginated_enforces_cumulative_byte_and_entry_caps() {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use axum::Router;
    use axum::extract::{Query, State};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use hogman_dag::{
        AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
        LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    assert_eq!(MAX_TOTAL_SYNC_BYTES, 32 * 1024 * 1024);
    assert_eq!(MAX_TOTAL_SYNC_ENTRIES, 100_000);

    // Build 6 valid signed entries (Genesis + 5 IssueCertGrant) for paginated mock serving.
    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let dev_kem = HybridKemKeyPair::generate().unwrap();
    let dev_ek = dev_kem.public_key().unwrap();
    let gmk = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery.clone(),
            enc_dk_recovery: rec_bundle.enc_dk_recovery.clone(),
            initial_device_pubkey: dev_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: dev_ek.clone(),
            initial_device_pop: sign_device_pop(&dev_sk, &group_id, &dev_ek).unwrap(),
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &dev_ek, &group_id, 1, 1, &dev_sk.public_key())
                .unwrap(),
            recovery_wrap: wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &sk_owner.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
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
    .sign(&sk_owner)
    .unwrap();

    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let mut wire_entries = vec![serde_json::json!({
        "seq": 1,
        "owner_epoch": 1,
        "entry_hash": genesis.entry_hash().unwrap().to_hex(),
        "is_spine": true,
        "entry_cbor_hex": hex::encode(genesis.to_canonical_cbor().unwrap()),
    })];
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    for idx in 2..=6u64 {
        let grant_id = GrantId::generate().unwrap();
        let expires_at_unix = now_unix + 30 * 86_400;
        let ns1_grant_sig = sign_acme_root_grant(
            &sk_owner,
            &group_id,
            1,
            &grant_id,
            &dev_sk.public_key(),
            expires_at_unix,
        );
        let entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: idx,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id,
                host_pubkey: dev_sk.public_key(),
                expires_at_unix,
                ns1_grant_sig,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        let hash = state.apply_entry(entry.clone(), None).unwrap();
        wire_entries.push(serde_json::json!({
            "seq": idx,
            "owner_epoch": 1,
            "entry_hash": hash.to_hex(),
            "is_spine": false,
            "entry_cbor_hex": hex::encode(entry.to_canonical_cbor().unwrap()),
        }));
    }

    #[derive(Clone)]
    struct MockState {
        group_id_hex: String,
        head_seq: u64,
        head_hash_hex: String,
        entries: Arc<Vec<serde_json::Value>>,
        pad_page_bytes: usize,
    }

    let serve_pages = |State(st): State<MockState>,
                       Query(params): Query<HashMap<String, String>>| async move {
        let since_seq: u64 = params
            .get("since_seq")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let limit: usize = params
            .get("limit")
            .and_then(|v| v.parse().ok())
            .unwrap_or(2);
        let start = since_seq as usize;
        let end = (start + limit).min(st.entries.len());
        let slice = if start < st.entries.len() {
            st.entries[start..end].to_vec()
        } else {
            Vec::new()
        };
        let has_more = end < st.entries.len();
        let next_since_seq = end as u64;
        let body_val = serde_json::json!({
            "group_id": st.group_id_hex,
            "head_seq": st.head_seq,
            "head_hash": st.head_hash_hex,
            "owner_epoch": 1,
            "recovery_epoch": 1,
            "gmk_epoch": 1,
            "frozen": false,
            "plan_tier": "free",
            "pinned_relay_url": "https://relay.example.net",
            "allowed_relay_urls": ["https://relay.example.net"],
            "entries": slice,
            "has_more": has_more,
            "next_since_seq": next_since_seq,
        });
        let mut body = serde_json::to_vec(&body_val).unwrap();
        if st.pad_page_bytes > body.len() {
            body.resize(st.pad_page_bytes, b' ');
        }
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response()
    };

    // 1. Entry count cap: 6 entries across pages of 2 -> cap 3 MUST fail closed; cap 6 succeeds.
    let entry_cap_state = MockState {
        group_id_hex: group_id.to_hex(),
        head_seq: state.head_seq(),
        head_hash_hex: state.head_hash().to_hex(),
        entries: Arc::new(wire_entries.clone()),
        pad_page_bytes: 0,
    };
    let app1 = Router::new()
        .route("/v2/pens/{group_id}/entries", get(serve_pages))
        .with_state(entry_cap_state);
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    let cancel1 = CancellationToken::new();
    let c1 = cancel1.clone();
    let t1 = tokio::spawn(async move {
        let _ = axum::serve(l1, app1)
            .with_graceful_shutdown(async move { c1.cancelled().await })
            .await;
    });

    let client1 =
        RegistryClient::new(Url::parse(&format!("http://{addr1}")).unwrap(), true).unwrap();
    let entry_err = client1
        .fetch_entries_paginated_with_bounds(&sk_owner, &group_id, 0, 2, MAX_TOTAL_SYNC_BYTES, 3)
        .await
        .expect_err("exceeding cumulative entry limit across pages MUST fail closed");
    assert!(
        entry_err.to_string().contains("cumulative entry limit"),
        "expected cumulative entry limit error, got: {entry_err}"
    );
    let (ok_entries, _) = client1
        .fetch_entries_paginated_with_bounds(&sk_owner, &group_id, 0, 2, MAX_TOTAL_SYNC_BYTES, 6)
        .await
        .expect("sync within cumulative entry limit must succeed");
    assert_eq!(ok_entries.len(), 6);
    cancel1.cancel();
    let _ = t1.await;

    // 2. Real 32 MiB MAX_TOTAL_SYNC_BYTES cap: 6 pages x 7 MiB = 42 MiB (> 32 MiB),
    //    each page individually < 8 MiB MAX_RESPONSE_BYTES -> MUST fail closed on page 5!
    let byte_cap_state = MockState {
        group_id_hex: group_id.to_hex(),
        head_seq: state.head_seq(),
        head_hash_hex: state.head_hash().to_hex(),
        entries: Arc::new(wire_entries),
        pad_page_bytes: 7 * 1024 * 1024,
    };
    let app2 = Router::new()
        .route("/v2/pens/{group_id}/entries", get(serve_pages))
        .with_state(byte_cap_state);
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    let cancel2 = CancellationToken::new();
    let c2 = cancel2.clone();
    let t2 = tokio::spawn(async move {
        let _ = axum::serve(l2, app2)
            .with_graceful_shutdown(async move { c2.cancelled().await })
            .await;
    });

    let client2 =
        RegistryClient::new(Url::parse(&format!("http://{addr2}")).unwrap(), true).unwrap();
    let byte_err = client2
        .fetch_entries_paginated_with_limit(&sk_owner, &group_id, 0, 1)
        .await
        .expect_err("exceeding 32 MiB MAX_TOTAL_SYNC_BYTES across pages MUST fail closed");
    assert!(
        byte_err.to_string().contains("cumulative byte limit"),
        "expected cumulative byte limit error, got: {byte_err}"
    );
    cancel2.cancel();
    let _ = t2.await;
}

#[tokio::test]
async fn put_and_get_host_shares_roundtrip_against_mock_registry() {
    use hogman_dag::{
        DirectorySnapshot, Ed25519SecretKey, EntryHash, GameProtocol, GeneratedRecoveryBundle,
        GenesisOp, Gmk, HostShareEntry, HostShareKind, HostSharesPayload, HybridKemKeyPair, LogOp,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_and_sign_host_shares, encrypt_directory, sign_device_pop,
        verify_and_decrypt_host_shares, wrap_gmk,
    };

    let registry = crate::mock_registry::MockRegistry::start().await;
    let client = RegistryClient::new(registry.public_url().clone(), true).unwrap();

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
        &sk_owner.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_kem = HybridKemKeyPair::generate().unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(&host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
    let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_sk.public_key()).unwrap();
    let rec_wrap = wrap_gmk(
        &gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        1,
        1,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let enc_dir = encrypt_directory(
        &gmk,
        &group_id,
        1,
        1,
        1,
        &sk_owner.public_key(),
        &DirectorySnapshot {
            pen_name: "Shares Pen".to_owned(),
            pen_slug: "sharespen".to_owned(),
            ..Default::default()
        },
    )
    .unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: sk_owner.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: sk_owner.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec_bundle.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec_bundle.ek_recovery,
            enc_dk_recovery: rec_bundle.enc_dk_recovery,
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek,
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: host_wrap,
            recovery_wrap: rec_wrap,
            key_commit,
            directory: enc_dir,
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
    .sign(&sk_owner)
    .unwrap();

    client
        .create_pen(&sk_owner, &genesis, &[], None)
        .await
        .unwrap();

    let payload = HostSharesPayload {
        group_id,
        host_pubkey: host_sk.public_key(),
        gmk_epoch: 1,
        shares_seq: 1,
        shares: vec![HostShareEntry {
            slug: "valheim".to_owned(),
            kind: HostShareKind::Game,
            display_name: Some("Valheim".to_owned()),
            game_proto: Some(GameProtocol::TcpUdp),
            default_port: Some(2456),
            stream_http_identity: false,
            stream_allow_relay: false,
        }],
    };
    let signed = encrypt_and_sign_host_shares(&gmk, &host_sk, &payload).unwrap();
    let put_resp = client
        .put_host_shares(&host_sk, &group_id, &signed)
        .await
        .expect("put_host_shares should succeed");
    assert!(put_resp.ok);
    assert_eq!(put_resp.shares_seq, 1);

    // Non-monotonic replay must fail with 409 Conflict.
    let replay_err = client
        .put_host_shares(&host_sk, &group_id, &signed)
        .await
        .unwrap_err();
    assert_eq!(replay_err.http_status(), Some(409));

    let list_resp = client
        .get_host_shares(&host_sk, &group_id)
        .await
        .expect("get_host_shares should succeed");
    assert_eq!(list_resp.group_id, group_id);
    assert_eq!(list_resp.hosts.len(), 1);
    let dec = verify_and_decrypt_host_shares(
        &gmk,
        &group_id,
        &host_sk.public_key(),
        &list_resp.hosts[0].signed,
    )
    .unwrap();
    assert_eq!(dec, payload);

    registry.shutdown().await;
}

fn assert_clean_transport_error(msg: &str, group_id_hex: &str) {
    assert!(
        !msg.contains("/v2/pens/"),
        "transport error must not leak URL path: {msg}"
    );
    assert!(
        !msg.contains(group_id_hex),
        "transport error must not leak 64-hex pen ID: {msg}"
    );
    assert!(
        !msg.contains("since_seq="),
        "transport error must not leak query string: {msg}"
    );
    assert!(
        !msg.contains("error sending request for url ("),
        "transport error must not leak raw reqwest boilerplate: {msg}"
    );
    assert!(
        !msg.contains("registry HTTP transport error"),
        "transport error must not add redundant wrapper prefix: {msg}"
    );
}

#[tokio::test]
async fn format_http_transport_error_dead_loopback_port_reports_connection_refused() {
    use std::net::Ipv4Addr;

    use hogman_dag::{Ed25519SecretKey, GroupId};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let sk = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::generate().unwrap();
    let gid_hex = gid.to_hex();
    let client = RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();

    let err = client
        .probe_pen_exists(&sk, &gid)
        .await
        .expect_err("dead loopback port must fail");
    let msg = err.to_string();
    assert_eq!(msg, format!("{addr}: connection refused"));
    assert_clean_transport_error(&msg, &gid_hex);

    // Unauthenticated PO Box routes must also format cleanly.
    let door_err = client
        .pobox_get_door_payload(&[0xab; 16])
        .await
        .expect_err("dead loopback door fetch must fail");
    assert_eq!(door_err.to_string(), format!("{addr}: connection refused"));
    assert!(!door_err.to_string().contains("/v2/pobox/"));
}

#[tokio::test]
async fn format_http_transport_error_hanging_server_reports_timed_out() {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use hogman_dag::GroupId;
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            srv_cancel.cancelled().await;
        }
    });

    let gid_hex = GroupId::generate().unwrap().to_hex();
    let url = format!("http://{addr}/v2/pens/{gid_hex}/entries?since_seq=0&limit=200");
    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(150))
        .build()
        .unwrap();
    let err = http
        .get(&url)
        .send()
        .await
        .expect_err("hanging server must time out");

    let msg = format_http_transport_error(&err, None);
    assert_eq!(msg, format!("{addr}: timed out"));
    assert_clean_transport_error(&msg, &gid_hex);

    cancel.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn format_http_transport_error_invalid_host_reports_dns_lookup_failed() {
    use hogman_dag::{Ed25519SecretKey, GroupId};

    let sk = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::generate().unwrap();
    let gid_hex = gid.to_hex();
    let client = RegistryClient::new(
        Url::parse("https://nonexistent-hogman-test-host.invalid").unwrap(),
        false,
    )
    .unwrap();

    let err = client
        .probe_pen_exists(&sk, &gid)
        .await
        .expect_err("invalid .invalid hostname must fail DNS lookup");
    let msg = err.to_string();
    assert_eq!(
        msg,
        "nonexistent-hogman-test-host.invalid: DNS lookup failed"
    );
    assert_clean_transport_error(&msg, &gid_hex);
}

#[tokio::test]
async fn format_http_transport_error_abrupt_mid_body_close_reports_clean_cause() {
    use std::net::Ipv4Addr;

    use hogman_dag::{Ed25519SecretKey, GroupId};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npartial-body")
                .await;
            let _ = stream.flush().await;
            drop(stream);
        }
    });

    let sk = Ed25519SecretKey::generate().unwrap();
    let gid = GroupId::generate().unwrap();
    let gid_hex = gid.to_hex();
    let client = RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();

    let err = client
        .probe_pen_exists(&sk, &gid)
        .await
        .expect_err("truncated response body must fail");
    let msg = err.to_string();
    assert!(
        msg == format!("{addr}: connection closed unexpectedly")
            || msg == format!("{addr}: connection reset"),
        "expected clean mid-body close message, got: {msg}"
    );
    assert_clean_transport_error(&msg, &gid_hex);
    assert!(
        !msg.contains("failed reading response body"),
        "must not leak old read_bounded_response prefix: {msg}"
    );

    let _ = srv.await;
}

#[tokio::test]
async fn format_http_transport_error_preserves_custom_redirect_and_tls_cert_causes() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use hogman_dag::GroupId;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. Custom redirect policy error message is preserved verbatim (without raw URL boilerplate).
    let redir_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/bin\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        }
    });
    let gid_hex = GroupId::generate().unwrap().to_hex();
    let redir_http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            attempt.error("refusing redirect to untrusted host 'evil.example'")
        }))
        .build()
        .unwrap();
    let redir_err = redir_http
        .get(format!(
            "http://{redir_addr}/v2/pens/{gid_hex}/entries?since_seq=0"
        ))
        .send()
        .await
        .expect_err("custom redirect rejection must fail");
    let redir_msg = format_http_transport_error(&redir_err, None);
    assert_eq!(
        redir_msg,
        format!("{redir_addr}: refusing redirect to untrusted host 'evil.example'")
    );
    assert_clean_transport_error(&redir_msg, &gid_hex);
    let _ = redir_srv.await;

    // 2. Untrusted self-signed TLS server -> "TLS certificate error" via io::Error -> rustls::Error.
    hogman_net::ensure_crypto_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
    let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = tls_listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    let tls_http = reqwest::Client::builder().build().unwrap();
    let tls_err = tls_http
        .get(format!(
            "https://{tls_addr}/v2/pens/{gid_hex}/entries?since_seq=0"
        ))
        .send()
        .await
        .expect_err("self-signed TLS cert must fail verification");
    let tls_msg = format_http_transport_error(&tls_err, None);
    assert_eq!(tls_msg, format!("{tls_addr}: TLS certificate error"));
    assert_clean_transport_error(&tls_msg, &gid_hex);
    let _ = tls_srv.await;
}

#[test]
fn rx12_and_rx13_claim_code_redaction_proxy_classifier_and_active_subscription_matching() {
    use super::wire::{is_proxy_transport_error_message, redact_invite_tokens};

    // RX-12: Case-insensitive claim-code redaction preserves PIG-XXXX-XXXX placeholder only.
    assert_eq!(
        redact_invite_tokens("code=pig-abcd-2345 mixed=Pig-12aB-34Cd upper=PIG-9Z8Y-7X6W"),
        "code=[REDACTED_CLAIM_CODE] mixed=[REDACTED_CLAIM_CODE] upper=[REDACTED_CLAIM_CODE]"
    );
    assert_eq!(
        redact_invite_tokens("example PIG-XXXX-XXXX and pig-xxxx-xxxx stay"),
        "example PIG-XXXX-XXXX and pig-xxxx-xxxx stay"
    );

    // RX-12: Bare "407" (e.g., port 4070) or hostname "proxy.example.com" must NOT be classified
    // as a proxy transport failure; genuine 407/proxy-connect errors MUST match.
    assert!(!is_proxy_transport_error_message(
        "tcp connect error: connection refused to 127.0.0.1:4070"
    ));
    assert!(!is_proxy_transport_error_message(
        "failed to lookup address for proxy.example.com"
    ));
    assert!(is_proxy_transport_error_message(
        "http status 407 proxy authentication required"
    ));
    assert!(is_proxy_transport_error_message(
        "proxy connect error: connection refused"
    ));
    assert!(is_proxy_transport_error_message(
        "unsuccessful tunnel response"
    ));

    // RX-13: Active subscription 409 check requires exact `active_subscription` or structured `code`.
    let exact_err =
        ensure_success_status(StatusCode::CONFLICT, br#"{"error":"active_subscription"}"#)
            .unwrap_err();
    assert!(exact_err.is_active_subscription_block());

    let coded_err = ensure_success_status(
        StatusCode::CONFLICT,
        br#"{"code":"active_subscription","error":"cancel Stripe subscription first"}"#,
    )
    .unwrap_err();
    assert!(coded_err.is_active_subscription_block());

    let wrong_code_err = ensure_success_status(
        StatusCode::CONFLICT,
        br#"{"code":"other_conflict","error":"active_subscription"}"#,
    )
    .unwrap_err();
    assert!(!wrong_code_err.is_active_subscription_block());

    let prose_only_err = ensure_success_status(
        StatusCode::CONFLICT,
        br#"{"error":"cannot modify: not an active_subscription conflict"}"#,
    )
    .unwrap_err();
    assert!(!prose_only_err.is_active_subscription_block());
}
