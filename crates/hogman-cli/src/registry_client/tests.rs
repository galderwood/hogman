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
        RegistryClientError::HttpStatus { status, message } => {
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
            RegistryClientError::HttpStatus { status, message } => {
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
        RegistryClientError::HttpStatus { status, message } => {
            assert_eq!(status, 502);
            assert_eq!(message, "Bad Gateway");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Raw non-JSON error body (HTML / plaintext / ANSI escapes) MUST NOT be echoed or truncated.
    let raw_body = b"\x1b]0;pwned-title\x07<html><body>secret raw proxy dump</body></html>";
    let err = ensure_success_status(StatusCode::INTERNAL_SERVER_ERROR, raw_body).unwrap_err();
    match err {
        RegistryClientError::HttpStatus { status, message } => {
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
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantSubPenAdminOp, HybridKemKeyPair, LogOp,
        PROTOCOL_VERSION, ScopeSalt, SigAlg, SubPenId, UnsignedLogEntry, WrapAlg,
        compute_dns_scope_commit, compute_key_commit, encrypt_directory,
        sign_acme_subpen_delegation, sign_device_pop, wrap_gmk,
    };
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    assert_eq!(MAX_TOTAL_SYNC_BYTES, 32 * 1024 * 1024);
    assert_eq!(MAX_TOTAL_SYNC_ENTRIES, 100_000);

    // Build 6 valid signed entries (Genesis + 5 GrantSubPenAdmin) for paginated mock serving.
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
            initial_device_is_host: false,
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
    for idx in 2..=6u64 {
        let sp_id = SubPenId::generate().unwrap();
        let salt = ScopeSalt::generate().unwrap();
        let commit = compute_dns_scope_commit(&group_id, &format!("sp{idx}"), &salt).unwrap();
        let sig = sign_acme_subpen_delegation(
            &sk_owner,
            &group_id,
            1,
            &sp_id,
            &dev_sk.public_key(),
            &commit,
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
            op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id: sp_id,
                device_pubkey: dev_sk.public_key(),
                dns_scope_commit: commit,
                ns1_delegation_sig: sig,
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
async fn invite_token_redaction_and_409_conflict_and_fetch_bundle_bounds() {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use hogman_dag::{GroupId, INVITE_BUNDLE_MAX_BYTES, InviteSecret};
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    let secret = InviteSecret::generate().unwrap();
    let tok = secret.to_token_string();
    let raw = format!("request failed for token {tok} and prefix hoginv_ bare");
    let sanitized = redact_invite_tokens(&raw);
    assert!(!sanitized.contains(&tok), "token leaked: {sanitized}");
    assert!(sanitized.contains("[REDACTED_INVITE_TOKEN]"));
    assert!(
        sanitized.contains("prefix hoginv_ bare"),
        "bare hoginv_ prefix in error hints must remain readable: {sanitized}"
    );

    // Mock server returning 409 on /submit and oversized/secret-echoing responses on /bundle.
    let leaked_tok = tok.clone();
    let app = Router::new()
        .route(
            "/v2/pens/{group_id}/invites/{invite_id}/submit",
            post(move || {
                let leak = leaked_tok.clone();
                async move { (StatusCode::CONFLICT, format!("duplicate for {leak}")) }
            }),
        )
        .route(
            "/v2/invites/{invite_id}/bundle",
            post(|| async move {
                let huge = hex::encode(vec![0xAAu8; INVITE_BUNDLE_MAX_BYTES + 32]);
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    format!(r#"{{"enc_bundle_cbor_hex":"{huge}"}}"#),
                )
            }),
        );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { c.cancelled().await })
            .await;
    });

    let client = RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();
    let gid = GroupId::generate().unwrap();
    let iid = secret.invite_id();

    let conflict_err = client
        .submit_invite(&gid, &iid, &secret.submit_token(), b"cbor")
        .await
        .expect_err("409 conflict must fail closed");
    let conflict_msg = conflict_err.to_string();
    assert!(
        conflict_msg
            .contains("invite key was already used (single-use invite token may have leaked)"),
        "unexpected 409 message: {conflict_msg}"
    );
    assert!(
        !conflict_msg.contains(&tok),
        "409 error MUST redact leaked hoginv_ token: {conflict_msg}"
    );

    let oversized_err = client
        .fetch_invite_bundle(&iid, &secret.fetch_token())
        .await
        .expect_err("oversized >4096B CBOR bundle must fail closed");
    assert!(
        oversized_err.to_string().contains("4096"),
        "unexpected oversized bundle error: {oversized_err}"
    );

    cancel.cancel();
    let _ = srv.await;
}

#[test]
fn client_fetch_invite_bundle_request_debug_redacts_fetch_token() {
    let secret_hex = "deadbeef0123456789abcdef01234567deadbeef0123456789abcdef01234567";
    let req = super::types::FetchInviteBundleRequest {
        fetch_token_hex: secret_hex.to_owned(),
    };
    let dbg = format!("{req:?}");
    assert!(dbg.contains("<redacted>"), "expected <redacted> in {dbg}");
    assert!(
        !dbg.contains(secret_hex),
        "Debug output MUST NOT leak fetch_token_hex: {dbg}"
    );
}

#[tokio::test]
async fn mock_registry_enforces_uniform_404_bundle_single_use_409_submit_and_directory_sync() {
    use hogman_dag::{
        AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519SecretKey, EntryHash, FetchToken,
        GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair, InviteBundle, InviteId,
        InviteSecret, InviteSubmission, InviteSubmissionMeta, LogOp, PROTOCOL_VERSION, SigAlg,
        SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg, compute_key_commit,
        compute_submit_token_hash, decrypt_invite_bundle, encrypt_directory, encrypt_invite_bundle,
        hash_fetch_token, sign_device_pop, wrap_gmk,
    };

    let registry = crate::mock_registry::MockRegistry::start().await;
    let client = RegistryClient::new(registry.public_url().clone(), true).unwrap();

    // 1. Create pen on mock registry.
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
    let state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let created = client
        .create_pen(&sk_owner, &genesis, &[], None)
        .await
        .unwrap();
    assert_eq!(created.seq, 1);

    // 2. Register 1-key invite with encrypted bundle.
    let secret = InviteSecret::generate().unwrap();
    let invite_id = secret.invite_id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let bundle = InviteBundle {
        group_id,
        genesis_hash: state.genesis_hash(),
        pk_owner: sk_owner.public_key(),
        pen_slug: "testpen".to_owned(),
        pen_apex: "p.hogpen.network".to_owned(),
        registry_url: None,
        relay_urls: vec!["https://relay1.hogman.example".to_owned()],
        pinned_handle: None,
        expires_at_unix: now + 3600,
        owner_sig: None,
        owner_epoch: 1,
        owner_dir_seq: 0,
        active_pk_owner: None,
        is_device_add: false,
        requester_device_pubkey: None,
        requester_sig: None,
    };
    let enc_bundle = encrypt_invite_bundle(&secret, &invite_id, &bundle, now).unwrap();
    let fth = hash_fetch_token(&secret.fetch_token());
    let sth = compute_submit_token_hash(&secret.submit_token());
    client
        .register_invite(
            &sk_owner,
            &group_id,
            &invite_id,
            &sth,
            3600,
            Some((&fth, &enc_bundle)),
        )
        .await
        .unwrap();

    // Wrong fetch_token AND unknown invite_id MUST return identical uniform 404.
    let wrong_tok_err = client
        .fetch_invite_bundle(&invite_id, &FetchToken::from_bytes([0x55; 32]))
        .await
        .unwrap_err();
    let unknown_id_err = client
        .fetch_invite_bundle(&InviteId([0x99; 16]), &secret.fetch_token())
        .await
        .unwrap_err();
    assert_eq!(wrong_tok_err.http_status(), Some(404));
    assert_eq!(unknown_id_err.http_status(), Some(404));
    assert_eq!(wrong_tok_err.to_string(), unknown_id_err.to_string());

    // Valid fetch_token succeeds repeatedly (strictly read-only).
    for _ in 0..2 {
        let fetched = client
            .fetch_invite_bundle(&invite_id, &secret.fetch_token())
            .await
            .unwrap();
        let dec = decrypt_invite_bundle(&secret, &invite_id, &fetched, now).unwrap();
        assert_eq!(dec.pen_slug, "testpen");
    }

    // 3. Submit Step-2 once -> succeeds; second submit -> 409 Conflict.
    let joiner_sk = Ed25519SecretKey::generate().unwrap();
    let joiner_kem = HybridKemKeyPair::generate().unwrap();
    let meta = InviteSubmissionMeta::new("bob", "bob-box", false).unwrap();
    let sub = InviteSubmission::create(
        &secret,
        group_id,
        state.genesis_hash(),
        sk_owner.public_key(),
        invite_id,
        &joiner_sk,
        SigAlg::Ed25519,
        joiner_kem.public_key().unwrap(),
        &meta,
    )
    .unwrap();
    let sub_cbor = sub.to_canonical_cbor().unwrap();
    client
        .submit_invite(&group_id, &invite_id, &secret.submit_token(), &sub_cbor)
        .await
        .unwrap();
    let dup_err = client
        .submit_invite(&group_id, &invite_id, &secret.submit_token(), &sub_cbor)
        .await
        .unwrap_err();
    assert_eq!(dup_err.http_status(), Some(409));

    let fetched_sub = client
        .get_invite_submission(&sk_owner, &group_id, &invite_id)
        .await
        .unwrap();
    assert_eq!(fetched_sub.device_pubkey, joiner_sk.public_key());

    // 4. Signed directory PUT/GET roundtrip + monotonic dir_seq enforcement.
    let dir_cbor = SignedDirectorySnapshot::sign(
        &sk_owner,
        group_id,
        1,
        1,
        1,
        &gmk,
        &DirectorySnapshot::default(),
    )
    .unwrap()
    .to_canonical_cbor()
    .unwrap();
    let put_ok = client
        .put_directory(&group_id, &sk_owner, &dir_cbor)
        .await
        .unwrap();
    assert_eq!(put_ok.dir_seq, 1);
    let got_dir = client
        .get_directory(&group_id, &dev_sk)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got_dir, dir_cbor);
    let replay_dir_err = client
        .put_directory(&group_id, &sk_owner, &dir_cbor)
        .await
        .unwrap_err();
    assert_eq!(replay_dir_err.http_status(), Some(409));

    registry.shutdown().await;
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
            subpen_slug: None,
            kind: HostShareKind::Game,
            display_name: Some("Valheim".to_owned()),
            game_proto: Some(GameProtocol::TcpUdp),
            default_port: Some(2456),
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

#[tokio::test]
async fn low_list_pending_device_add_invites_skips_malformed_item_and_returns_valid() {
    use std::net::Ipv4Addr;

    use axum::routing::get;
    use axum::{Json, Router};
    use hogman_dag::{
        CanonicalCbor, DeviceAddOwnerSecrets, Ed25519SecretKey, GroupId, HybridKemKeyPair,
        InviteSecret, compute_owner_ek_hash, seal_device_add_envelope,
    };
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    let sk_owner = Ed25519SecretKey::generate().unwrap();
    let requester_sk = Ed25519SecretKey::generate().unwrap();
    let owner_kem = HybridKemKeyPair::generate().unwrap();
    let owner_ek = owner_kem.public_key().unwrap();
    let owner_ek_hash = compute_owner_ek_hash(&owner_ek).unwrap();
    let group_id = GroupId([0x77; 32]);
    let secret = InviteSecret::generate().unwrap();
    let valid_invite_id = secret.invite_id();
    let secrets = DeviceAddOwnerSecrets {
        bind_key: *secret.bind_key().as_bytes(),
        invite_meta_key: secret.meta_key(),
    };

    let sealed = seal_device_add_envelope(
        &secrets,
        &owner_ek,
        &owner_ek_hash,
        group_id,
        1,
        valid_invite_id,
        &requester_sk,
        1_900_000_000,
    )
    .unwrap();
    let valid_env_hex = hex::encode(sealed.to_canonical_cbor().unwrap());
    let group_id_hex = group_id.to_hex();
    let valid_id_hex = hex::encode(valid_invite_id.0);
    let requester_pk_hex = requester_sk.public_key().to_hex();

    let payload = serde_json::json!({
        "group_id": group_id_hex,
        "invites": [
            {
                "invite_id": "deadbeef", // malformed (not 16 bytes)
                "requester_device_pubkey": "not-valid-hex",
                "sealed_device_add_envelope_cbor_hex": "ff",
                "submission_cbor_hex": null,
                "expires_at": 1_900_000_000i64
            },
            {
                "invite_id": "11111111111111111111111111111111",
                "requester_device_pubkey": requester_pk_hex,
                "sealed_device_add_envelope_cbor_hex": "00ff", // malformed CBOR
                "submission_cbor_hex": null,
                "expires_at": 1_900_000_000i64
            },
            {
                "invite_id": valid_id_hex,
                "requester_device_pubkey": requester_pk_hex,
                "sealed_device_add_envelope_cbor_hex": valid_env_hex,
                "submission_cbor_hex": null,
                "expires_at": 1_900_000_000i64
            }
        ]
    });

    let app = Router::new().route(
        "/v2/pens/{group_id}/invites",
        get(move || {
            let body = payload.clone();
            async move { Json(body) }
        }),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_srv.cancelled().await })
            .await;
    });

    let client = RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();
    let items = client
        .list_pending_device_add_invites(&sk_owner, &group_id)
        .await
        .expect("single malformed item must be skipped instead of aborting list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].invite_id, valid_invite_id);
    assert_eq!(items[0].requester_device_pubkey, requester_sk.public_key());

    cancel.cancel();
    let _ = srv.await;
}
