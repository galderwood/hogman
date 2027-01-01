use http::StatusCode;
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
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use hogman_dag::{
        AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
        LogOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

    fn spawn_paginated_entries_server(
        listener: TcpListener,
        st: MockState,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut chunk = [0u8; 2048];
                    while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&chunk[..n]);
                        if req_buf.len() > 16 * 1024 {
                            return;
                        }
                    }
                    let req_head = String::from_utf8_lossy(&req_buf);
                    let path_and_query = req_head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("");
                    let mut since_seq: u64 = 0;
                    let mut limit: usize = 2;
                    if let Some((_, query)) = path_and_query.split_once('?') {
                        for pair in query.split('&') {
                            if let Some((k, v)) = pair.split_once('=') {
                                if k == "since_seq" {
                                    since_seq = v.parse().unwrap_or(0);
                                } else if k == "limit" {
                                    limit = v.parse().unwrap_or(2);
                                }
                            }
                        }
                    }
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
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        })
    }

    // 1. Entry count cap: 6 entries across pages of 2 -> cap 3 MUST fail closed; cap 6 succeeds.
    let entry_cap_state = MockState {
        group_id_hex: group_id.to_hex(),
        head_seq: state.head_seq(),
        head_hash_hex: state.head_hash().to_hex(),
        entries: Arc::new(wire_entries.clone()),
        pad_page_bytes: 0,
    };
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr1 = l1.local_addr().unwrap();
    let t1 = spawn_paginated_entries_server(l1, entry_cap_state);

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
    t1.abort();

    // 2. Real 32 MiB MAX_TOTAL_SYNC_BYTES cap: 6 pages x 7 MiB = 42 MiB (> 32 MiB),
    //    each page individually < 8 MiB MAX_RESPONSE_BYTES -> MUST fail closed on page 5!
    let byte_cap_state = MockState {
        group_id_hex: group_id.to_hex(),
        head_seq: state.head_seq(),
        head_hash_hex: state.head_hash().to_hex(),
        entries: Arc::new(wire_entries),
        pad_page_bytes: 7 * 1024 * 1024,
    };
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr2 = l2.local_addr().unwrap();
    let t2 = spawn_paginated_entries_server(l2, byte_cap_state);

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
    t2.abort();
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

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            let _ = cancel_rx.await;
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

    let _ = cancel_tx.send(());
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

#[tokio::test]
async fn recovery_challenge_and_lookup_wire_contract_is_slug_blind_and_fail_closed() {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use hogman_dag::{CanonicalCbor, Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, wrap_gmk};

    let gid = GroupId([0x3A; 32]);
    let sk_rec = Ed25519SecretKey::generate().unwrap();
    let rec_kem = HybridKemKeyPair::generate().unwrap();
    let gmk = Gmk::generate().unwrap();
    let wrapped = wrap_gmk(
        &gmk,
        &rec_kem.public_key().unwrap(),
        &gid,
        1,
        2,
        &sk_rec.public_key(),
    )
    .unwrap();
    let wrap_hex = hex::encode(wrapped.to_canonical_cbor().unwrap());

    let captured_requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_requests);
    let responses: Arc<Mutex<Vec<(u16, String)>>> = Arc::new(Mutex::new(vec![
        (
            200,
            serde_json::json!({
                "challenge_hex": "00112233445566778899aabbccddeeff",
                "expires_at_unix": 1_900_000_060i64,
            })
            .to_string(),
        ),
        (
            200,
            serde_json::json!({
                "group_id": gid.to_hex(),
                "pinned_relay_url": "https://relay1.example",
                "allowed_relay_urls": ["https://relay1.example"],
                "recovery_wrap_owner_epoch": 1,
                "recovery_wrap_gmk_epoch": 2,
                "recovery_wrap_cbor_hex": wrap_hex,
            })
            .to_string(),
        ),
        (
            200,
            serde_json::json!({
                "group_id": gid.to_hex(),
                "pinned_relay_url": "https://relay1.example",
                "allowed_relay_urls": ["https://relay1.example"],
                "recovery_wrap_owner_epoch": null,
                "recovery_wrap_gmk_epoch": null,
                "recovery_wrap_cbor_hex": null,
            })
            .to_string(),
        ),
        (
            404,
            serde_json::json!({"error": "pen not found or recovery key mismatch"}).to_string(),
        ),
        (
            200,
            serde_json::json!({
                "group_id": gid.to_hex(),
                "pinned_relay_url": "https://relay1.example",
                "allowed_relay_urls": ["https://relay1.example"],
                "recovery_wrap_owner_epoch": 1,
                "recovery_wrap_gmk_epoch": null,
                "recovery_wrap_cbor_hex": null,
            })
            .to_string(),
        ),
    ]));
    let responses_srv = Arc::clone(&responses);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for _ in 0..5 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let hdrs = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let cl: usize = hdrs
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while buf.len() < header_end + cl {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let first_line = hdrs.lines().next().unwrap_or("").to_owned();
            let body_str = String::from_utf8_lossy(&buf[header_end..header_end + cl]).into_owned();
            captured_srv.lock().unwrap().push((first_line, body_str));

            let (code, resp_body) = responses_srv.lock().unwrap().remove(0);
            let reason = if code == 200 { "OK" } else { "Not Found" };
            let raw = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(raw.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        }
    });

    let client = RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();

    // 1. Challenge request sends empty `{}` body.
    let ch = client.request_recovery_challenge().await.unwrap();
    assert_eq!(ch.challenge_hex, "00112233445566778899aabbccddeeff");
    assert_eq!(ch.expires_at_unix, 1_900_000_060);

    // 2. Lookup with backfilled recovery_wrap succeeds.
    let found = client
        .lookup_recovery_pen(&sk_rec, &ch.challenge_hex)
        .await
        .unwrap()
        .expect("unique match must return Some");
    assert_eq!(found.group_id, gid);
    let wrap_meta = found.recovery_wrap.expect("wrap metadata present");
    assert_eq!(wrap_meta.owner_epoch, 1);
    assert_eq!(wrap_meta.gmk_epoch, 2);

    // 3. Lookup with None wrap (pre-upgrade pen) succeeds with recovery_wrap == None.
    let pre_upgrade = client
        .lookup_recovery_pen(&sk_rec, &ch.challenge_hex)
        .await
        .unwrap()
        .expect("pre-upgrade pen must return Some");
    assert!(pre_upgrade.recovery_wrap.is_none());

    // 4. Uniform 404 returns Ok(None).
    assert!(
        client
            .lookup_recovery_pen(&sk_rec, &ch.challenge_hex)
            .await
            .unwrap()
            .is_none()
    );

    // 5. Partial recovery_wrap fields fail closed with Protocol error.
    let partial_err = client
        .lookup_recovery_pen(&sk_rec, &ch.challenge_hex)
        .await
        .expect_err("partial recovery_wrap metadata must fail closed");
    assert!(matches!(partial_err, RegistryClientError::Protocol(_)));

    srv.await.unwrap();
    let reqs = captured_requests.lock().unwrap();
    assert_eq!(reqs[0].0, "POST /v2/recovery/challenge HTTP/1.1");
    assert_eq!(reqs[0].1, "{}");
    assert_eq!(reqs[1].0, "POST /v2/recovery/lookup HTTP/1.1");
    assert_eq!(
        reqs[1].1,
        r#"{"challenge_hex":"00112233445566778899aabbccddeeff"}"#
    );
    assert!(
        !reqs[0].1.contains("pen_slug") && !reqs[1].1.contains("pen_slug"),
        "recovery challenge and lookup must never send pen_slug on the wire"
    );
}
