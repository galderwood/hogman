use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519SecretKey, EntryHash, GroupId, LogOp, SignedLogEntry,
};
use tokio_util::sync::CancellationToken;

use super::persistence::PERSIST_TMP_NONCE;
use super::*;
use crate::config::RegistryWatchConfig;

#[test]
fn sse_parser_rejects_oversized_frame_fail_closed_without_dropping_bytes() {
    let mut parser = SseStreamParser::new(64);
    let oversized = format!("data: {}\n\n", "a".repeat(80));
    let err = parser
        .push_bytes(oversized.as_bytes())
        .expect_err("line exceeding max_frame_bytes MUST fail closed");
    assert!(
        err.to_string().contains("exceeded maximum"),
        "unexpected error: {err}"
    );

    // Also test multi-line event whose combined data exceeds max_frame_bytes.
    let mut multi_parser = SseStreamParser::new(32);
    let part1 = format!("data: {}\n", "b".repeat(20));
    let part2 = format!("data: {}\n\n", "c".repeat(20));
    assert!(multi_parser.push_bytes(part1.as_bytes()).unwrap().is_empty());
    assert!(
        multi_parser.push_bytes(part2.as_bytes()).is_err(),
        "multi-line event exceeding max_frame_bytes MUST fail closed"
    );
}

#[test]
fn sse_parser_parses_event_resync_and_log_entry_frames() {
    let mut parser = SseStreamParser::default();
    let raw = b"event: resync\ndata: {\"reason\":\"lagged\"}\n\nevent: log_entry\ndata: {\"entry_cbor_hex\":\"aa\"}\n\n";
    let msgs = parser.push_bytes(raw).expect("valid SSE frames");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].event.as_deref(), Some("resync"));
    assert_eq!(msgs[0].data, "{\"reason\":\"lagged\"}");
    assert_eq!(msgs[1].event.as_deref(), Some("log_entry"));
    assert_eq!(msgs[1].data, "{\"entry_cbor_hex\":\"aa\"}");

    // Also test event: resync with empty data line.
    let msgs2 = parser.push_bytes(b"event: resync\n\n").expect("resync without data");
    assert_eq!(msgs2.len(), 1);
    assert_eq!(msgs2[0].event.as_deref(), Some("resync"));
    assert!(msgs2[0].data.is_empty());
}

#[test]
fn canonical_auth_message_matches_exact_7_line_contract() {
    let authority =
        normalized_url_authority(&url::Url::parse("https://Registry.Example:443/v2").unwrap())
            .unwrap();
    assert_eq!(authority, "registry.example");

    let authority_port =
        normalized_url_authority(&url::Url::parse("http://127.0.0.1:8080/v2").unwrap()).unwrap();
    assert_eq!(authority_port, "127.0.0.1:8080");

    let msg = canonical_request_auth_message(
        "127.0.0.1:8080",
        "GET",
        "/v2/pens/abcd/entries?since_seq=5",
        1_750_000_000,
        "00112233",
        b"",
    );
    let body_hash = hex::encode(blake3::hash(b"").as_bytes());
    assert_eq!(
        msg,
        format!(
            "hogman-registry-auth-v2\n127.0.0.1:8080\nGET\n/v2/pens/abcd/entries?since_seq=5\n1750000000\n00112233\n{body_hash}\n"
        )
    );
}

fn make_unit_test_genesis(
    owner_sk: &Ed25519SecretKey,
    host_sk: &Ed25519SecretKey,
) -> (
    GroupId,
    hogman_dag::GeneratedRecoveryBundle,
    hogman_dag::Gmk,
    SignedLogEntry,
) {
    use hogman_dag::{
        DirectorySnapshot, GeneratedRecoveryBundle, GenesisOp, Gmk, HybridKemKeyPair,
        PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_device_pop, wrap_gmk,
    };
    let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let host_pk = host_sk.public_key();
    let host_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let host_ek = host_kem.public_key().unwrap();
    let host_pop = sign_device_pop(host_sk, &group_id, &host_ek).unwrap();
    let gmk = Gmk::generate().unwrap();
    let genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::Ed25519,
            pk_recovery: rec.pk_recovery,
            recovery_key_alg: SigAlg::Ed25519,
            ek_recovery: rec.ek_recovery.clone(),
            enc_dk_recovery: rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_pk,
            initial_device_key_alg: SigAlg::Ed25519,
            initial_device_ek: host_ek.clone(),
            initial_device_pop: host_pop,
            initial_device_is_host: true,
            initial_device_wrap: wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &host_pk).unwrap(),
            recovery_wrap: wrap_gmk(&gmk, &rec.ek_recovery, &group_id, 1, 1, &rec.pk_recovery)
                .unwrap(),
            key_commit: compute_key_commit(&group_id, 1, 1, &gmk),
            directory: encrypt_directory(
                &gmk,
                &group_id,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
        })),
    }
    .sign(owner_sk)
    .unwrap();
    (group_id, rec, gmk, genesis)
}

fn make_unit_test_add_device(
    state: &AuthorityState,
    owner_sk: &Ed25519SecretKey,
    gmk: &hogman_dag::Gmk,
    dev_sk: &Ed25519SecretKey,
) -> SignedLogEntry {
    use hogman_dag::{
        AddDeviceOp, HybridKemKeyPair, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry, WrapAlg,
        sign_device_pop, wrap_gmk,
    };
    let group_id = state.group_id();
    let kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let ek = kem.public_key().unwrap();
    let pop = sign_device_pop(dev_sk, &group_id, &ek).unwrap();
    let wrap = wrap_gmk(
        gmk,
        &ek,
        &group_id,
        state.owner_epoch(),
        state.gmk_epoch(),
        &dev_sk.public_key(),
    )
    .unwrap();
    UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::AddDevice(Box::new(AddDeviceOp {
            device_pubkey: dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            device_ek: ek,
            device_pop: pop,
            is_host: false,
            device_wrap: wrap,
        })),
    }
    .sign(owner_sk)
    .unwrap()
}

#[tokio::test]
async fn paginated_entries_catchup_fetches_all_pages_and_guards_stalled_cursor() {
    use bytes::Bytes;
    use hogman_dag::Ed25519Signature;
    use http::{Method, Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let initial_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let mut full_state = initial_state.clone();
    let mut extra_entries = Vec::new();
    for _ in 0..5 {
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let entry = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &dev_sk);
        full_state.apply_entry(entry.clone(), None).unwrap();
        extra_entries.push(entry);
    }
    assert_eq!(full_state.head_seq(), 6);

    let acl = AclController::new(initial_state, host_pk, Some(host_sk.clone())).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_host = addr.to_string();
    let pages_served = Arc::new(AtomicUsize::new(0));
    let pages_served_srv = Arc::clone(&pages_served);
    let extra_arc = Arc::new(extra_entries);
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();

    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = cancel_srv.cancelled() => break,
                r = listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            let extra = Arc::clone(&extra_arc);
            let expected_host = expected_host.clone();
            let pages = Arc::clone(&pages_served_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let extra = Arc::clone(&extra);
                    let expected_host = expected_host.clone();
                    let pages = Arc::clone(&pages);
                    async move {
                        if req.method() == Method::GET && req.uri().path().ends_with("/entries") {
                            // Verify exact 7-line request-proof signature over authority + path_and_query!
                            let host_hdr = req
                                .headers()
                                .get(header::HOST)
                                .unwrap()
                                .to_str()
                                .unwrap();
                            assert_eq!(host_hdr, expected_host);
                            let ts: i64 = req
                                .headers()
                                .get("x-hogman-timestamp")
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .parse()
                                .unwrap();
                            let nonce = req
                                .headers()
                                .get("x-hogman-nonce")
                                .unwrap()
                                .to_str()
                                .unwrap();
                            let sig_hex = req
                                .headers()
                                .get("x-hogman-signature")
                                .unwrap()
                                .to_str()
                                .unwrap();
                            let sig_bytes: [u8; 64] =
                                hex::decode(sig_hex).unwrap().try_into().unwrap();
                            let pq = req.uri().path_and_query().unwrap().as_str();
                            let msg = canonical_request_auth_message(
                                host_hdr, "GET", pq, ts, nonce, &[],
                            );
                            host_pk
                                .verify_strict(msg.as_bytes(), &Ed25519Signature(sig_bytes))
                                .expect("every paginated /entries page must carry valid 7-line sig");

                            let query = req.uri().query().unwrap_or("");
                            let mut since_seq = 0u64;
                            let mut limit = 2usize;
                            for kv in query.split('&') {
                                if let Some(v) = kv.strip_prefix("since_seq=") {
                                    since_seq = v.parse().unwrap();
                                } else if let Some(v) = kv.strip_prefix("limit=") {
                                    limit = v.parse().unwrap();
                                }
                            }

                            let remaining: Vec<&SignedLogEntry> = extra
                                .iter()
                                .filter(|e| e.body.seq > since_seq)
                                .collect();
                            let take_n = remaining.len().min(limit);
                            let has_more = remaining.len() > take_n;
                            let slice = &remaining[..take_n];
                            let next_since_seq =
                                slice.last().map(|e| e.body.seq).unwrap_or(since_seq);
                            let json_entries: Vec<_> = slice
                                .iter()
                                .map(|e| {
                                    serde_json::json!({
                                        "seq": e.body.seq,
                                        "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                                    })
                                })
                                .collect();
                            pages.fetch_add(1, Ordering::SeqCst);
                            let body = serde_json::json!({
                                "entries": json_entries,
                                "has_more": has_more,
                                "next_since_seq": next_since_seq,
                            })
                            .to_string();
                            return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            );
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let watch_cfg = RegistryWatchConfig {
        registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
        allow_insecure_http: true,
    };
    let group_hex = group_id.to_hex();
    let authority = normalized_url_authority(&watch_cfg.registry_url).unwrap();
    let applied = refetch_entries_from_registry_with_limit(
        &acl,
        &watch_cfg,
        &reqwest::Client::new(),
        &group_hex,
        &authority,
        1,
        2,
    )
    .await
    .expect("paginated catch-up must fetch all 3 pages cleanly");

    assert_eq!(applied, 5, "all 5 entries across 3 pages must be applied");
    assert_eq!(acl.head_seq().await, 6);
    assert_eq!(pages_served.load(Ordering::SeqCst), 3);

    cancel.cancel();

    // Also test infinite-loop guard when server returns has_more=true with empty page!
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_cancel = CancellationToken::new();
    let stall_c = stall_cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = stall_c.cancelled() => break,
                r = stall_listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    let body = serde_json::json!({
                        "entries": [],
                        "has_more": true,
                        "next_since_seq": 6,
                    })
                    .to_string();
                    Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    let stall_cfg = RegistryWatchConfig {
        registry_url: url::Url::parse(&format!("http://{stall_addr}")).unwrap(),
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
        allow_insecure_http: true,
    };
    let stall_auth = normalized_url_authority(&stall_cfg.registry_url).unwrap();
    assert!(
        refetch_entries_from_registry_with_limit(
            &acl,
            &stall_cfg,
            &reqwest::Client::new(),
            &group_hex,
            &stall_auth,
            6,
            2,
        )
        .await
        .is_err(),
        "empty page with has_more=true MUST fail closed instead of looping"
    );
    stall_cancel.cancel();
}

#[tokio::test]
async fn monotonic_min_owner_epoch_persists_and_rejects_downgrade() {
    use hogman_dag::{
        DirectorySnapshot, Gmk, PROTOCOL_VERSION, RotateOwnerOp, SigAlg, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_acme_owner_rotate, wrap_gmk,
    };

    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, rec, _gmk1, genesis) = make_unit_test_genesis(&owner1_sk, &host_sk);
    let state_epoch1 = AuthorityState::from_genesis(genesis).unwrap();
    let genesis_hash = state_epoch1.genesis_hash();
    let genesis_pk_owner = state_epoch1.genesis_pk_owner();

    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let log_path = std::env::temp_dir().join(format!(
        "hogman-hostd-epoch-pin-{}-{nonce}.json",
        std::process::id()
    ));

    // Start controller at epoch 1 with durable persistence.
    let acl = AclController::with_pin_and_persistence(
        state_epoch1.clone(),
        host_pk,
        Some(host_sk.clone()),
        genesis_hash,
        genesis_pk_owner,
        1,
        Some(log_path.clone()),
    )
    .unwrap();
    assert_eq!(acl.min_owner_epoch(), 1);

    // Apply RotateOwner advancing owner_epoch 1 -> 2.
    let rec_secrets = rec.phrase.derive_secrets();
    let rec_sk = rec_secrets.sk_recovery();
    let gmk2 = Gmk::generate().unwrap();
    let ns1_rotate_sig = sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2_sk.public_key());
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state_epoch1.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            rollback_to_seq: 1,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 2, 2, &rec.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                2,
                2,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig,
        })),
    }
    .sign(rec_sk)
    .unwrap();

    acl.apply_log_entry(rotate_entry, None).await.unwrap();
    assert_eq!(
        acl.min_owner_epoch(),
        2,
        "min_owner_epoch must advance monotonically to 2"
    );

    // Reloading persisted log returns observed min_owner_epoch = 2.
    let (reloaded, _, observed_min) = load_authority_log_from_file_with_pin(
        &log_path,
        &genesis_hash,
        &genesis_pk_owner,
        1,
    )
    .unwrap();
    assert_eq!(reloaded.owner_epoch(), 2);
    assert_eq!(observed_min, 2);

    // Attempting to initialize AclController with older epoch-1 state against persisted epoch-2 log MUST fail closed!
    assert!(
        AclController::with_pin_and_persistence(
            state_epoch1.clone(),
            host_pk,
            Some(host_sk.clone()),
            genesis_hash,
            genesis_pk_owner,
            1,
            Some(log_path.clone()),
        )
        .is_err(),
        "starting with older owner_epoch=1 against persisted min_owner_epoch=2 MUST fail closed"
    );

    // Explicitly requiring min_owner_epoch=2 against epoch-1 persisted file MUST fail closed!
    let old_log_path = std::env::temp_dir().join(format!(
        "hogman-hostd-epoch-old-{}-{nonce}.json",
        std::process::id()
    ));
    save_authority_state_to_file(&old_log_path, &state_epoch1).unwrap();
    assert!(
        load_authority_log_from_file_with_pin(
            &old_log_path,
            &genesis_hash,
            &genesis_pk_owner,
            2,
        )
        .is_err(),
        "reloading epoch-1 log with min_owner_epoch=2 MUST fail closed"
    );

    let _ = std::fs::remove_file(&log_path);
    let _ = std::fs::remove_file(&old_log_path);
}
