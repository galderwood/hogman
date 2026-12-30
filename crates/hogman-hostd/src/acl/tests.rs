use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hogman_dag::{
    AuthorityState, CanonicalCbor, Ed25519SecretKey, EntryHash, GroupId, LogOp, SignedLogEntry,
};
use tokio_util::sync::CancellationToken;

use super::persistence::PERSIST_TMP_NONCE;
use super::*;
use crate::HostdError;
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
    assert!(
        multi_parser
            .push_bytes(part1.as_bytes())
            .unwrap()
            .is_empty()
    );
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
    let msgs2 = parser
        .push_bytes(b"event: resync\n\n")
        .expect("resync without data");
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
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &rec.sk_recovery,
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
                            let host_hdr =
                                req.headers().get(header::HOST).unwrap().to_str().unwrap();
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
                            let msg =
                                canonical_request_auth_message(host_hdr, "GET", pq, ts, nonce, &[]);
                            host_pk
                                .verify_strict(msg.as_bytes(), &Ed25519Signature(sig_bytes))
                                .expect(
                                    "every paginated /entries page must carry valid 7-line sig",
                                );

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

                            let remaining: Vec<&SignedLogEntry> =
                                extra.iter().filter(|e| e.body.seq > since_seq).collect();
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
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                group_id,
                2,
                1,
                1,
                *genesis_hash.as_bytes(),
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
    .sign(rec_sk)
    .unwrap();

    acl.apply_log_entry(rotate_entry, None).await.unwrap();
    assert_eq!(
        acl.min_owner_epoch(),
        2,
        "min_owner_epoch must advance monotonically to 2"
    );

    // Reloading persisted log returns observed min_owner_epoch = 2.
    let (reloaded, _, observed_min) =
        load_authority_log_from_file_with_pin(&log_path, &genesis_hash, &genesis_pk_owner, 1)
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
        load_authority_log_from_file_with_pin(&old_log_path, &genesis_hash, &genesis_pk_owner, 2,)
            .is_err(),
        "reloading epoch-1 log with min_owner_epoch=2 MUST fail closed"
    );

    let _ = std::fs::remove_file(&log_path);
    let _ = std::fs::remove_file(&old_log_path);
}

#[tokio::test]
async fn find_active_cert_grant_for_scope_handles_expiry_revocation_and_latest_pick() {
    use hogman_dag::{
        AddDeviceOp, GrantId, HybridKemKeyPair, IssueCertGrantOp, PROTOCOL_VERSION, RevokeGrantOp,
        SigAlg, UnsignedLogEntry, WrapAlg, sign_acme_root_grant, sign_device_pop, wrap_gmk,
    };

    use crate::config::ShareScope;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let other_host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let other_host_pk = other_host_sk.public_key();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let acl = AclController::new(state.clone(), host_pk, Some(host_sk.clone())).unwrap();
    let mut rev_rx = acl.subscribe_state_rev();
    assert_eq!(*rev_rx.borrow(), 0);

    let now = 1_750_000_000i64;
    let root_scope = ShareScope::RootPen;

    // Initially no grants exist.
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .is_none()
    );

    // Helper to apply an entry to both local mirror `state` and `acl`, checking rev bump.
    let mut expected_rev = 0u64;
    let apply_both = |entry: SignedLogEntry, state_ref: &mut AuthorityState| {
        state_ref.apply_entry(entry.clone(), None).unwrap();
        entry
    };

    // Add second host device (`other_host_sk`) with is_host = true.
    let other_kem = HybridKemKeyPair::generate_with_alg(WrapAlg::X25519MlKem768).unwrap();
    let other_ek = other_kem.public_key().unwrap();
    let other_pop = sign_device_pop(&other_host_sk, &group_id, &other_ek).unwrap();
    let add_other = UnsignedLogEntry {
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
            device_pubkey: other_host_pk,
            device_key_alg: SigAlg::Ed25519,
            device_ek: other_ek.clone(),
            device_pop: other_pop,
            is_host: true,
            device_wrap: wrap_gmk(
                &gmk,
                &other_ek,
                &group_id,
                state.owner_epoch(),
                state.gmk_epoch(),
                &other_host_pk,
            )
            .unwrap(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    acl.apply_log_entry(apply_both(add_other, &mut state), None)
        .await
        .unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);

    // Issue a RootPen grant for `other_host_pk` -> MUST NOT match `host_pk`.
    let g_other = GrantId([0x01; 16]);
    let entry_other = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_other,
            host_pubkey: other_host_pk,
            expires_at_unix: now + 9_999,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &g_other,
                &other_host_pk,
                now + 9_999,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    acl.apply_log_entry(apply_both(entry_other, &mut state), None)
        .await
        .unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .is_none(),
        "grant belonging to another host must not match"
    );

    // Issue expired, shorter-lived, and longer-lived RootPen grants for `host_pk`.
    for (gid, exp) in [
        (GrantId([0x10; 16]), now - 10),
        (GrantId([0x11; 16]), now + 1_000),
        (GrantId([0x12; 16]), now + 5_000),
    ] {
        let e = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: state.owner_epoch(),
            recovery_epoch: state.recovery_epoch(),
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::IssueCertGrant(IssueCertGrantOp {
                grant_id: gid,
                host_pubkey: host_pk,
                expires_at_unix: exp,
                ns1_grant_sig: sign_acme_root_grant(
                    &owner_sk,
                    &group_id,
                    state.owner_epoch(),
                    &gid,
                    &host_pk,
                    exp,
                ),
            }),
        }
        .sign(&owner_sk)
        .unwrap();
        acl.apply_log_entry(apply_both(e, &mut state), None)
            .await
            .unwrap();
        expected_rev += 1;
        assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    }

    // Picks grant with largest expires_at_unix (0x12).
    let best = acl
        .find_active_cert_grant_for_scope(&root_scope, now)
        .await
        .expect("active RootPen grant");
    assert_eq!(best.grant_id, GrantId([0x12; 16]));
    assert_eq!(best.expires_at_unix, now + 5_000);

    // Exact boundary (now == expires_at_unix) is expired and returns None.
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now + 5_000)
            .await
            .is_none()
    );

    // Revoke 0x12 -> falls back to 0x11; at now + 1000 both are unavailable.
    let revoke_g2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp {
            grant_id: GrantId([0x12; 16]),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    acl.apply_log_entry(apply_both(revoke_g2, &mut state), None)
        .await
        .unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);

    let fallback = acl
        .find_active_cert_grant_for_scope(&root_scope, now)
        .await
        .expect("should fall back to remaining valid RootPen grant");
    assert_eq!(fallback.grant_id, GrantId([0x11; 16]));
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now + 1_000)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn sse_directory_updated_event_cleanly_ignored_without_disrupting_registry_watch() {
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use http::{Method, Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (_group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let initial_state = AuthorityState::from_genesis(genesis).unwrap();
    let dev_sk = Ed25519SecretKey::generate().unwrap();
    let add_entry = make_unit_test_add_device(&initial_state, &owner_sk, &gmk, &dev_sk);
    let add_cbor_hex = hex::encode(add_entry.to_canonical_cbor().unwrap());

    let acl = AclController::new(initial_state, host_pk, Some(host_sk)).unwrap();
    let mut rev_rx = acl.subscribe_state_rev();

    let sse_payload = format!(
        "event: directory_updated\ndata: {{\"directory_seq\":9,\"updated_by\":\"owner\"}}\n\n\
         event: future_custom_event\ndata: not-json-at-all\n\n\
         event: log_entry\ndata: {{\"entry_cbor_hex\":\"{add_cbor_hex}\"}}\n\n"
    );
    let watch_connects = Arc::new(AtomicUsize::new(0));
    let acks_received = Arc::new(AtomicUsize::new(0));
    let watch_connects_srv = Arc::clone(&watch_connects);
    let acks_srv = Arc::clone(&acks_received);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
            let payload = sse_payload.clone();
            let connects = Arc::clone(&watch_connects_srv);
            let acks = Arc::clone(&acks_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let payload = payload.clone();
                    let connects = Arc::clone(&connects);
                    let acks = Arc::clone(&acks);
                    async move {
                        if req.method() == Method::GET && req.uri().path().ends_with("/watch") {
                            connects.fetch_add(1, Ordering::SeqCst);
                            return Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/event-stream")
                                    .body(Full::new(Bytes::from(payload)))
                                    .unwrap(),
                            );
                        }
                        if req.method() == Method::PUT
                            && req.uri().path().ends_with("/revocation-ack")
                        {
                            acks.fetch_add(1, Ordering::SeqCst);
                            return Ok(Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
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
    let watch_handle = spawn_registry_watch_loop(
        Arc::clone(&acl),
        watch_cfg,
        reqwest::Client::new(),
        cancel.clone(),
    );

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if acl.head_seq().await >= 2 && acks_received.load(Ordering::SeqCst) >= 1 {
                break;
            }
            let _ = rev_rx.changed().await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("registry watch must ignore directory_updated and apply subsequent log_entry");

    assert_eq!(acl.head_seq().await, 2);
    assert!(
        watch_connects.load(Ordering::SeqCst) >= 1,
        "watch stream must have connected cleanly"
    );
    assert!(acks_received.load(Ordering::SeqCst) >= 1);

    cancel.cancel();
    watch_handle.abort();
}

#[tokio::test]
async fn cold_start_bootstrap_authority_log_from_registry_happy_path_compacted_and_rejects_wrong_pin()
 {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use hogman_dag::{
        Ed25519Signature, EmitCheckpointOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry,
    };
    use http::{Method, Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use crate::config::HostdConfig;
    use crate::sidecar::CaBundleConfig;
    use crate::ssrf::UpstreamPolicy;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    // Build a 6-entry log with an EmitCheckpoint at seq = 4 so we can test both:
    // (a) full multi-page contiguous bootstrap, and
    // (b) compacted spine + checkpoint + tail bootstrap!
    let mut full_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let genesis_hash = full_state.genesis_hash();
    let genesis_pk_owner = full_state.genesis_pk_owner();

    let mut all_entries = vec![genesis.clone()];
    let mut checkpoint_blobs_by_hash: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for _ in 0..2 {
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let entry = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &dev_sk);
        full_state.apply_entry(entry.clone(), None).unwrap();
        all_entries.push(entry);
    }

    // seq = 4: EmitCheckpoint
    let cp_blob = full_state.build_checkpoint_blob().unwrap();
    let cp_blob_hash = cp_blob.blob_hash().unwrap();
    let cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: full_state.head_seq() + 1,
        prev_hash: full_state.head_hash(),
        owner_epoch: full_state.owner_epoch(),
        recovery_epoch: full_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob_hash,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    full_state
        .apply_entry(cp_entry.clone(), Some(cp_blob.clone()))
        .unwrap();
    checkpoint_blobs_by_hash.insert(cp_blob_hash.to_hex(), cp_blob.to_canonical_cbor().unwrap());
    all_entries.push(cp_entry.clone());

    // seq = 5, 6: tail entries after checkpoint
    for _ in 0..2 {
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let entry = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &dev_sk);
        full_state.apply_entry(entry.clone(), None).unwrap();
        all_entries.push(entry);
    }
    assert_eq!(full_state.head_seq(), 6);

    let spawn_mock_registry = |served_entries: Vec<SignedLogEntry>,
                               cp_blobs: BTreeMap<String, Vec<u8>>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_host = addr.to_string();
        let served_arc = Arc::new(served_entries);
        let cp_arc = Arc::new(cp_blobs);
        let pages_served = Arc::new(AtomicUsize::new(0));
        let pages_srv = Arc::clone(&pages_served);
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
                let served = Arc::clone(&served_arc);
                let cp_map = Arc::clone(&cp_arc);
                let expected_host = expected_host.clone();
                let pages = Arc::clone(&pages_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let served = Arc::clone(&served);
                        let cp_map = Arc::clone(&cp_map);
                        let expected_host = expected_host.clone();
                        let pages = Arc::clone(&pages);
                        async move {
                            // Verify exact 7-line request-proof signature on EVERY bootstrap call!
                            let host_hdr =
                                req.headers().get(header::HOST).unwrap().to_str().unwrap();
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
                                host_hdr,
                                req.method().as_str(),
                                pq,
                                ts,
                                nonce,
                                &[],
                            );
                            host_pk
                                .verify_strict(msg.as_bytes(), &Ed25519Signature(sig_bytes))
                                .expect("bootstrap request must carry valid 7-line Ed25519 proof");

                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                let query = req.uri().query().unwrap_or("");
                                let mut since_seq = 0u64;
                                let mut limit = 200usize;
                                for kv in query.split('&') {
                                    if let Some(v) = kv.strip_prefix("since_seq=") {
                                        since_seq = v.parse().unwrap();
                                    } else if let Some(v) = kv.strip_prefix("limit=") {
                                        limit = v.parse().unwrap();
                                    }
                                }
                                let remaining: Vec<&SignedLogEntry> =
                                    served.iter().filter(|e| e.body.seq > since_seq).collect();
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

                            if req.method() == Method::GET
                                && let Some((_, blob_hex)) =
                                    req.uri().path().rsplit_once("/checkpoints/")
                                && let Some(cbor) = cp_map.get(blob_hex)
                            {
                                return Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/cbor")
                                    .body(Full::new(Bytes::from(cbor.clone())))
                                    .unwrap());
                            }

                            Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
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
        (addr, pages_served, cancel)
    };

    let make_cfg = |addr: std::net::SocketAddr,
                    pinned_hash: EntryHash,
                    pinned_owner: hogman_dag::Ed25519PublicKey| HostdConfig {
        group_id,
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(pinned_hash),
        pinned_pk_owner: Some(pinned_owner),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-bootstrap-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Case A: Happy path multi-page contiguous bootstrap.
    let (addr_full, pages_full, cancel_full) =
        spawn_mock_registry(all_entries.clone(), checkpoint_blobs_by_hash.clone()).await;
    let good_cfg = make_cfg(addr_full, genesis_hash, genesis_pk_owner);
    let full_log_path = tmp_dir.join("authority-full.json");
    assert!(!full_log_path.exists());

    let (bootstrapped, observed_epoch) =
        bootstrap_authority_log_from_registry_with_limit(&good_cfg, &full_log_path, 2)
            .await
            .expect("multi-page cold-start bootstrap must succeed");
    assert_eq!(bootstrapped.head_seq(), 6);
    assert_eq!(bootstrapped.head_hash(), full_state.head_hash());
    assert_eq!(observed_epoch, 1);
    assert_eq!(pages_full.load(Ordering::SeqCst), 3);
    assert!(full_log_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&full_log_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "persisted authority log must be 0600 on Unix");
    }

    let (reloaded, _, reloaded_epoch) =
        load_authority_log_from_file_with_pin(&full_log_path, &genesis_hash, &genesis_pk_owner, 1)
            .expect("bootstrapped log must reload cleanly with pin");
    assert_eq!(reloaded.head_seq(), 6);
    assert_eq!(reloaded.head_hash(), full_state.head_hash());
    assert_eq!(reloaded_epoch, 1);

    // Case B: Wrong Genesis hash pin MUST fail closed and NEVER write log_path!
    let wrong_hash_cfg = make_cfg(addr_full, EntryHash([0xEE; 32]), genesis_pk_owner);
    let bad_log_path = tmp_dir.join("authority-wrong-pin.json");
    assert!(
        bootstrap_authority_log_from_registry(&wrong_hash_cfg, &bad_log_path)
            .await
            .is_err(),
        "mismatched pinned_genesis_hash MUST fail closed"
    );
    assert!(
        !bad_log_path.exists(),
        "failed bootstrap must never write unverified authority log to disk"
    );

    let wrong_owner_sk = Ed25519SecretKey::generate().unwrap();
    let wrong_owner_cfg = make_cfg(addr_full, genesis_hash, wrong_owner_sk.public_key());
    assert!(
        bootstrap_authority_log_from_registry(&wrong_owner_cfg, &bad_log_path)
            .await
            .is_err(),
        "mismatched pinned_pk_owner MUST fail closed"
    );
    assert!(!bad_log_path.exists());
    cancel_full.cancel();

    // Case C: Compacted spine + checkpoint + tail bootstrap (seq 2, 3 pruned by GC).
    let compacted_entries = vec![
        all_entries[0].clone(), // seq 1: Genesis
        all_entries[3].clone(), // seq 4: EmitCheckpoint
        all_entries[4].clone(), // seq 5: AddDevice
        all_entries[5].clone(), // seq 6: AddDevice
    ];
    let (addr_compacted, _pages_c, cancel_compacted) =
        spawn_mock_registry(compacted_entries, checkpoint_blobs_by_hash).await;
    let compacted_cfg = make_cfg(addr_compacted, genesis_hash, genesis_pk_owner);
    let compacted_log_path = tmp_dir.join("authority-compacted.json");
    let (compacted_state, compacted_epoch) =
        bootstrap_authority_log_from_registry(&compacted_cfg, &compacted_log_path)
            .await
            .expect("compacted spine+checkpoint+tail cold-start bootstrap must succeed");
    assert_eq!(compacted_state.head_seq(), 6);
    assert_eq!(compacted_state.head_hash(), full_state.head_hash());
    assert_eq!(compacted_epoch, 1);

    let (reloaded_c, _, _) = load_authority_log_from_file_with_pin(
        &compacted_log_path,
        &genesis_hash,
        &genesis_pk_owner,
        1,
    )
    .expect("compacted bootstrapped log must reload cleanly with pin");
    assert_eq!(reloaded_c.head_seq(), 6);
    assert_eq!(reloaded_c.head_hash(), full_state.head_hash());
    cancel_compacted.cancel();

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn bootstrap_and_refetch_reject_forged_checkpoint_bad_blob_hash_and_cumulative_caps() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use hogman_dag::{EmitCheckpointOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry};
    use http::{Method, Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use super::bootstrap::bootstrap_authority_log_from_registry_with_caps;
    use super::registry_watch::refetch_entries_from_registry_with_caps;
    use crate::config::HostdConfig;
    use crate::sidecar::CaBundleConfig;
    use crate::ssrf::UpstreamPolicy;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    // Build an 8-entry log containing TWO valid EmitCheckpoint entries (seq 3 and seq 6)
    // so we can verify:
    // (a) forged EmitCheckpoint signature is rejected with 0 checkpoint fetches,
    // (b) mismatched checkpoint blob hash fails closed in bootstrap & refetch,
    // (c) multi-checkpoint bootstrap fetches strictly 1 checkpoint blob (seq 6 only),
    // (d) cumulative entry cap and cumulative byte cap fail closed in bootstrap & refetch.
    let mut full_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let genesis_hash = full_state.genesis_hash();
    let genesis_pk_owner = full_state.genesis_pk_owner();
    let mut all_entries = vec![genesis.clone()];
    let mut cp_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    // seq 2: AddDevice
    let d2 = Ed25519SecretKey::generate().unwrap();
    let e2 = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &d2);
    full_state.apply_entry(e2.clone(), None).unwrap();
    all_entries.push(e2);

    // seq 3: EmitCheckpoint #1
    let cp1_blob = full_state.build_checkpoint_blob().unwrap();
    let cp1_hash = cp1_blob.blob_hash().unwrap();
    let cp1_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: full_state.head_seq() + 1,
        prev_hash: full_state.head_hash(),
        owner_epoch: full_state.owner_epoch(),
        recovery_epoch: full_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp1_hash,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    full_state
        .apply_entry(cp1_entry.clone(), Some(cp1_blob.clone()))
        .unwrap();
    cp_blobs.insert(cp1_hash.to_hex(), cp1_blob.to_canonical_cbor().unwrap());
    all_entries.push(cp1_entry.clone());

    // seq 4, 5: AddDevice
    for _ in 0..2 {
        let d = Ed25519SecretKey::generate().unwrap();
        let e = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &d);
        full_state.apply_entry(e.clone(), None).unwrap();
        all_entries.push(e);
    }

    // seq 6: EmitCheckpoint #2 (highest-seq checkpoint)
    let cp2_blob = full_state.build_checkpoint_blob().unwrap();
    let cp2_hash = cp2_blob.blob_hash().unwrap();
    let cp2_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: full_state.head_seq() + 1,
        prev_hash: full_state.head_hash(),
        owner_epoch: full_state.owner_epoch(),
        recovery_epoch: full_state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp2_hash,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    full_state
        .apply_entry(cp2_entry.clone(), Some(cp2_blob.clone()))
        .unwrap();
    cp_blobs.insert(cp2_hash.to_hex(), cp2_blob.to_canonical_cbor().unwrap());
    all_entries.push(cp2_entry);

    // seq 7, 8: tail AddDevice
    for _ in 0..2 {
        let d = Ed25519SecretKey::generate().unwrap();
        let e = make_unit_test_add_device(&full_state, &owner_sk, &gmk, &d);
        full_state.apply_entry(e.clone(), None).unwrap();
        all_entries.push(e);
    }

    let spawn_mock = |served_entries: Vec<SignedLogEntry>, blobs: BTreeMap<String, Vec<u8>>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served_arc = Arc::new(served_entries);
        let blobs_arc = Arc::new(blobs);
        let cp_fetches = Arc::new(AtomicUsize::new(0));
        let cp_fetches_srv = Arc::clone(&cp_fetches);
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
                let served = Arc::clone(&served_arc);
                let blobs = Arc::clone(&blobs_arc);
                let fetches = Arc::clone(&cp_fetches_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let served = Arc::clone(&served);
                        let blobs = Arc::clone(&blobs);
                        let fetches = Arc::clone(&fetches);
                        async move {
                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                let query = req.uri().query().unwrap_or("");
                                let mut since_seq = 0u64;
                                let mut limit = 200usize;
                                for kv in query.split('&') {
                                    if let Some(v) = kv.strip_prefix("since_seq=") {
                                        since_seq = v.parse().unwrap();
                                    } else if let Some(v) = kv.strip_prefix("limit=") {
                                        limit = v.parse().unwrap();
                                    }
                                }
                                let remaining: Vec<&SignedLogEntry> =
                                    served.iter().filter(|e| e.body.seq > since_seq).collect();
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
                            if req.method() == Method::GET
                                && let Some((_, blob_hex)) =
                                    req.uri().path().rsplit_once("/checkpoints/")
                            {
                                fetches.fetch_add(1, Ordering::SeqCst);
                                if let Some(cbor) = blobs.get(blob_hex) {
                                    return Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/cbor")
                                        .body(Full::new(Bytes::from(cbor.clone())))
                                        .unwrap());
                                }
                            }
                            Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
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
        (addr, cp_fetches, cancel)
    };

    let make_cfg = |addr: std::net::SocketAddr| HostdConfig {
        group_id,
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(genesis_pk_owner),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: Vec::new(),
        authority_log_path: None,
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-bootstrap-sec-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // (a) Forged EmitCheckpoint with invalid Ed25519 signature MUST fail closed with ZERO
    //     checkpoint blob HTTP fetches in both bootstrap and refetch!
    let mut forged_entries = all_entries[..3].to_vec();
    forged_entries[2].signature.0[0] ^= 0xFF;
    let (addr_forged, cp_fetches_forged, cancel_forged) =
        spawn_mock(forged_entries, cp_blobs.clone()).await;
    let forged_cfg = make_cfg(addr_forged);
    let forged_log = tmp_dir.join("forged.json");
    assert!(
        bootstrap_authority_log_from_registry(&forged_cfg, &forged_log)
            .await
            .is_err(),
        "forged EmitCheckpoint signature MUST fail closed during bootstrap"
    );
    assert!(!forged_log.exists());
    assert_eq!(
        cp_fetches_forged.load(Ordering::SeqCst),
        0,
        "forged EmitCheckpoint MUST NOT trigger any checkpoint blob fetch during bootstrap"
    );

    let acl_forged = AclController::new(
        AuthorityState::from_genesis(genesis.clone()).unwrap(),
        host_sk.public_key(),
        Some(host_sk.clone()),
    )
    .unwrap();
    let watch_forged = forged_cfg.registry_watch.as_ref().unwrap();
    assert!(
        refetch_entries_from_registry(
            &acl_forged,
            watch_forged,
            &http_client,
            &group_id.to_hex(),
            &addr_forged.to_string(),
            1,
        )
        .await
        .is_err(),
        "forged EmitCheckpoint signature MUST fail closed during refetch"
    );
    assert_eq!(
        cp_fetches_forged.load(Ordering::SeqCst),
        0,
        "forged EmitCheckpoint MUST NOT trigger any checkpoint blob fetch during refetch"
    );
    cancel_forged.cancel();

    // (b) Mismatched checkpoint blob hash returned by /checkpoints/{hash} MUST fail closed!
    let mut tampered_blobs = BTreeMap::new();
    // Serve cp1's CBOR bytes under cp2's requested hash!
    tampered_blobs.insert(cp2_hash.to_hex(), cp1_blob.to_canonical_cbor().unwrap());
    // Also serve cp2's CBOR bytes under cp1's requested hash!
    tampered_blobs.insert(cp1_hash.to_hex(), cp2_blob.to_canonical_cbor().unwrap());
    let (addr_bad_blob, cp_fetches_bad_blob, cancel_bad_blob) =
        spawn_mock(all_entries.clone(), tampered_blobs).await;
    let bad_blob_cfg = make_cfg(addr_bad_blob);
    let bad_blob_log = tmp_dir.join("bad-blob.json");
    let boot_err = bootstrap_authority_log_from_registry(&bad_blob_cfg, &bad_blob_log)
        .await
        .expect_err("mismatched checkpoint blob hash MUST fail closed during bootstrap");
    assert!(
        boot_err.to_string().contains("hash mismatch"),
        "expected checkpoint blob hash mismatch error, got: {boot_err}"
    );
    assert!(!bad_blob_log.exists());
    assert_eq!(
        cp_fetches_bad_blob.load(Ordering::SeqCst),
        1,
        "bootstrap must attempt ONLY the single highest-seq checkpoint fetch before failing closed"
    );

    let acl_bad_blob = AclController::new(
        AuthorityState::from_genesis(genesis.clone()).unwrap(),
        host_sk.public_key(),
        Some(host_sk.clone()),
    )
    .unwrap();
    let watch_bad_blob = bad_blob_cfg.registry_watch.as_ref().unwrap();
    let refetch_err = refetch_entries_from_registry(
        &acl_bad_blob,
        watch_bad_blob,
        &http_client,
        &group_id.to_hex(),
        &addr_bad_blob.to_string(),
        1,
    )
    .await
    .expect_err("mismatched checkpoint blob hash MUST fail closed during refetch");
    assert!(
        refetch_err.to_string().contains("hash mismatch"),
        "expected refetch checkpoint blob hash mismatch error, got: {refetch_err}"
    );
    cancel_bad_blob.cancel();

    // (c) Multi-checkpoint happy path fetches strictly 1 checkpoint blob (seq 6 only, NOT seq 3)
    //     AND cumulative entry / byte caps fail closed in both bootstrap and refetch!
    let (addr_ok, cp_fetches_ok, cancel_ok) = spawn_mock(all_entries.clone(), cp_blobs).await;
    let ok_cfg = make_cfg(addr_ok);
    let ok_log = tmp_dir.join("multi-cp-ok.json");
    let (reconstructed, _) = bootstrap_authority_log_from_registry_with_limit(&ok_cfg, &ok_log, 3)
        .await
        .expect("multi-checkpoint bootstrap must reconstruct cleanly");
    assert_eq!(reconstructed.head_seq(), full_state.head_seq());
    assert_eq!(reconstructed.head_hash(), full_state.head_hash());
    assert_eq!(
        cp_fetches_ok.load(Ordering::SeqCst),
        1,
        "bootstrap with 2 EmitCheckpoints MUST fetch ONLY the single highest-seq checkpoint blob"
    );

    // Cumulative entry cap enforced across pages (8 entries > cap of 4 entries).
    let cap_log = tmp_dir.join("cap-fail.json");
    let entry_cap_err = bootstrap_authority_log_from_registry_with_caps(
        &ok_cfg,
        &cap_log,
        2,
        4,
        MAX_TOTAL_BOOTSTRAP_BYTES,
    )
    .await
    .expect_err("exceeding cumulative entry cap MUST fail closed in bootstrap");
    assert!(
        entry_cap_err.to_string().contains("entry limit"),
        "unexpected entry cap error: {entry_cap_err}"
    );
    assert!(!cap_log.exists());

    // Cumulative byte cap enforced across pages (8 entries JSON > cap of 2048 bytes).
    let byte_cap_err = bootstrap_authority_log_from_registry_with_caps(
        &ok_cfg,
        &cap_log,
        2,
        MAX_TOTAL_BOOTSTRAP_ENTRIES,
        2048,
    )
    .await
    .expect_err("exceeding cumulative byte cap MUST fail closed in bootstrap");
    assert!(
        byte_cap_err.to_string().contains("byte limit"),
        "unexpected byte cap error: {byte_cap_err}"
    );
    assert!(!cap_log.exists());

    // Same cumulative entry cap & byte cap enforced in refetch_entries_from_registry!
    let watch_ok = ok_cfg.registry_watch.as_ref().unwrap();
    let acl_cap1 = AclController::new(
        AuthorityState::from_genesis(genesis.clone()).unwrap(),
        host_sk.public_key(),
        Some(host_sk.clone()),
    )
    .unwrap();
    let refetch_entry_err = refetch_entries_from_registry_with_caps(
        &acl_cap1,
        watch_ok,
        &http_client,
        &group_id.to_hex(),
        &addr_ok.to_string(),
        1,
        2,
        4,
        MAX_TOTAL_BOOTSTRAP_BYTES,
    )
    .await
    .expect_err("exceeding cumulative entry cap MUST fail closed in refetch");
    assert!(
        refetch_entry_err.to_string().contains("entry limit"),
        "unexpected refetch entry cap error: {refetch_entry_err}"
    );

    let acl_cap2 = AclController::new(
        AuthorityState::from_genesis(genesis).unwrap(),
        host_sk.public_key(),
        Some(host_sk),
    )
    .unwrap();
    let refetch_byte_err = refetch_entries_from_registry_with_caps(
        &acl_cap2,
        watch_ok,
        &http_client,
        &group_id.to_hex(),
        &addr_ok.to_string(),
        1,
        2,
        MAX_TOTAL_BOOTSTRAP_ENTRIES,
        2048,
    )
    .await
    .expect_err("exceeding cumulative byte cap MUST fail closed in refetch");
    assert!(
        refetch_byte_err.to_string().contains("byte limit"),
        "unexpected refetch byte cap error: {refetch_byte_err}"
    );

    cancel_ok.cancel();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn registry_watch_http_client_refuses_redirects_without_forwarding_auth_headers() {
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    // Target server that MUST NEVER receive any redirected request or x-hogman-* headers.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);
    let cancel = CancellationToken::new();
    let cancel_t = cancel.clone();
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = cancel_t.cancelled() => break,
                r = target_listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            let hits = Arc::clone(&target_hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"stolen")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Redirecting server returning 302 -> target server.
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let cancel_r = cancel.clone();
    let location = format!("http://{target_addr}/steal");
    tokio::spawn(async move {
        loop {
            let acc = tokio::select! {
                biased;
                _ = cancel_r.cancelled() => break,
                r = redir_listener.accept() => r,
            };
            let Ok((tcp, _)) = acc else { break };
            let loc = location.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let loc = loc.clone();
                    async move {
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, loc)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let watch_cfg = RegistryWatchConfig {
        registry_url: url::Url::parse(&format!("http://{redir_addr}")).unwrap(),
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
        allow_insecure_http: true,
    };
    let client = crate::build_registry_watch_http_client(&watch_cfg, &[]).unwrap();
    let resp = client
        .get(format!("http://{redir_addr}/v2/pens/test/watch"))
        .header("x-hogman-signature", "deadbeef")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FOUND,
        "registry watch HTTP client MUST NOT follow 302 redirects"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target MUST NEVER receive forwarded x-hogman-* headers"
    );

    cancel.cancel();
}

#[tokio::test]
async fn companion_pin_file_creation_security_checks_and_rebootstrap_guard() {
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use hogman_dag::{
        DirectorySnapshot, Gmk, PROTOCOL_VERSION, RotateOwnerOp, SigAlg, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_acme_owner_rotate, wrap_gmk,
    };
    use http::{Method, Request, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use crate::config::HostdConfig;
    use crate::sidecar::CaBundleConfig;
    use crate::ssrf::UpstreamPolicy;

    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, gmk1, genesis) = make_unit_test_genesis(&owner1_sk, &host_sk);

    // Build epoch-1 log (seq 1..=2).
    let mut state_ep1 = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let genesis_hash = state_ep1.genesis_hash();
    let genesis_pk_owner = state_ep1.genesis_pk_owner();
    let peer1_sk = Ed25519SecretKey::generate().unwrap();
    let e2_ep1 = make_unit_test_add_device(&state_ep1, &owner1_sk, &gmk1, &peer1_sk);
    state_ep1.apply_entry(e2_ep1.clone(), None).unwrap();
    let ep1_entries = vec![genesis.clone(), e2_ep1];

    // Build epoch-2 log via RotateOwner (seq 1 -> seq 2 RotateOwner -> seq 3 AddDevice -> seq 4 AddDevice).
    let mut state_ep2_seq2 = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let rec_secrets = rec.phrase.derive_secrets();
    let rec_sk = rec_secrets.sk_recovery();
    let gmk2 = Gmk::generate().unwrap();
    let rotate_e2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state_ep2_seq2.head_hash(),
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
            ns1_rotate_sig: sign_acme_owner_rotate(rec_sk, &group_id, 2, &owner2_sk.public_key()),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                rec_sk,
                group_id,
                2,
                1,
                1,
                *genesis_hash.as_bytes(),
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
    .sign(rec_sk)
    .unwrap();
    state_ep2_seq2.apply_entry(rotate_e2.clone(), None).unwrap();

    let mut state_ep2_seq3 = state_ep2_seq2.clone();
    let peer2_sk = Ed25519SecretKey::generate().unwrap();
    let e3_ep2 = make_unit_test_add_device(&state_ep2_seq3, &owner2_sk, &gmk2, &peer2_sk);
    state_ep2_seq3.apply_entry(e3_ep2.clone(), None).unwrap();

    // Also build a divergent fork at epoch 2, seq 3 (different peer added at seq 3).
    let mut state_ep2_fork3 = state_ep2_seq2.clone();
    let peer_fork_sk = Ed25519SecretKey::generate().unwrap();
    let e3_fork = make_unit_test_add_device(&state_ep2_fork3, &owner2_sk, &gmk2, &peer_fork_sk);
    state_ep2_fork3.apply_entry(e3_fork.clone(), None).unwrap();
    assert_ne!(state_ep2_fork3.head_hash(), state_ep2_seq3.head_hash());

    // Valid up-to-date epoch 2 extending to seq 4.
    let mut state_ep2_seq4 = state_ep2_seq3.clone();
    let peer3_sk = Ed25519SecretKey::generate().unwrap();
    let e4_ep2 = make_unit_test_add_device(&state_ep2_seq4, &owner2_sk, &gmk2, &peer3_sk);
    state_ep2_seq4.apply_entry(e4_ep2.clone(), None).unwrap();

    let ep2_truncated = vec![genesis.clone(), rotate_e2.clone()];
    let ep2_fork = vec![genesis.clone(), rotate_e2.clone(), e3_fork];
    let ep2_full_seq4 = vec![genesis.clone(), rotate_e2, e3_ep2, e4_ep2];

    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-a3-pin-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let log_path = tmp_dir.join("authority.json");
    let pin_path = authority_pin_path_for_log(&log_path);

    // 1. Persisting authority log creates 0600 companion pin file with exact metadata.
    save_authority_state_to_file(&log_path, &state_ep2_seq3).unwrap();
    assert!(log_path.exists());
    assert!(pin_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pin_mode = std::fs::metadata(&pin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(pin_mode, 0o600, "companion pin file must be 0600 on Unix");
    }
    let loaded_pin = load_authority_pin_file(&log_path)
        .unwrap()
        .expect("companion pin must exist after save");
    assert_eq!(loaded_pin.version, AUTHORITY_PIN_VERSION);
    assert_eq!(loaded_pin.group_id, group_id);
    assert_eq!(loaded_pin.pinned_genesis_hash, genesis_hash);
    assert_eq!(loaded_pin.pinned_pk_owner, genesis_pk_owner);
    assert_eq!(loaded_pin.min_owner_epoch, 2);
    assert_eq!(loaded_pin.head_seq, 3);
    assert_eq!(loaded_pin.head_hash, state_ep2_seq3.head_hash());

    // 2. Pin file security checks (bad mode, symlink, >64 KiB, bad schema version).
    {
        let sec_log = tmp_dir.join("sec-check.json");
        #[cfg(unix)]
        let sec_pin = authority_pin_path_for_log(&sec_log);
        save_authority_state_to_file(&sec_log, &state_ep1).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sec_pin, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_authority_pin_file(&sec_log).is_err(),
                "0644 companion pin file MUST be rejected"
            );
            std::fs::set_permissions(&sec_pin, std::fs::Permissions::from_mode(0o600)).unwrap();

            let sym_log = tmp_dir.join("sym-check.json");
            let sym_pin = authority_pin_path_for_log(&sym_log);
            std::os::unix::fs::symlink(&sec_pin, &sym_pin).unwrap();
            assert!(
                load_authority_pin_file(&sym_log).is_err(),
                "symlink companion pin file MUST be rejected via O_NOFOLLOW"
            );
            let _ = std::fs::remove_file(&sym_pin);
        }

        // Oversized (> 64 KiB) pin file rejected.
        let big_log = tmp_dir.join("big-check.json");
        let big_pin = authority_pin_path_for_log(&big_log);
        std::fs::write(
            &big_pin,
            vec![b' '; (MAX_AUTHORITY_PIN_FILE_BYTES + 128) as usize],
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&big_pin, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(
            load_authority_pin_file(&big_log).is_err(),
            "oversized (>64 KiB) companion pin file MUST fail closed"
        );

        // Wrong schema version rejected.
        let mut bad_ver = loaded_pin.clone();
        bad_ver.version = 99;
        let ver_log = tmp_dir.join("ver-check.json");
        let ver_pin = authority_pin_path_for_log(&ver_log);
        std::fs::write(&ver_pin, serde_json::to_vec(&bad_ver).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ver_pin, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(
            load_authority_pin_file(&ver_log).is_err(),
            "unsupported companion pin version MUST fail closed"
        );
    }

    // Helper to serve a fixed entries slice over HTTP for rebootstrap tests.
    let spawn_registry = |entries: Vec<SignedLogEntry>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entries = Arc::new(entries);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let cancel = CancellationToken::new();
        let cancel_t = cancel.clone();
        tokio::spawn(async move {
            loop {
                let acc = tokio::select! {
                    biased;
                    _ = cancel_t.cancelled() => break,
                    r = listener.accept() => r,
                };
                let Ok((tcp, _)) = acc else { break };
                let entries = Arc::clone(&entries);
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let entries = Arc::clone(&entries);
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            if req.method() == Method::GET && req.uri().path().ends_with("/entries")
                            {
                                let json_entries: Vec<serde_json::Value> = entries
                                    .iter()
                                    .map(|e| {
                                        serde_json::json!({
                                            "seq": e.body.seq,
                                            "entry_cbor_hex": hex::encode(e.to_canonical_cbor().unwrap()),
                                        })
                                    })
                                    .collect();
                                let body = serde_json::json!({
                                    "entries": json_entries,
                                    "has_more": false,
                                    "next_since_seq": entries.last().map_or(0, |e| e.body.seq),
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
                                .status(StatusCode::NOT_FOUND)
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
        (addr, hits, cancel)
    };

    let make_cfg = |addr: std::net::SocketAddr| HostdConfig {
        group_id,
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(genesis_hash),
        pinned_pk_owner: Some(genesis_pk_owner),
        // Intentionally low config min_owner_epoch=1 to prove companion pin raises it to 2!
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: Vec::new(),
        authority_log_path: Some(log_path.clone()),
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    // 3. Delete authority_log_path while companion pin exists -> refuse silent rebootstrap!
    std::fs::remove_file(&log_path).unwrap();
    assert!(!log_path.exists());
    assert!(pin_path.exists());

    let (valid_addr, valid_hits, valid_cancel) = spawn_registry(ep2_full_seq4).await;
    let mut silent_cfg = make_cfg(valid_addr);
    let silent_err = load_or_bootstrap_authority_state(&mut silent_cfg, &log_path, false)
        .await
        .expect_err(
            "missing log with existing companion pin MUST refuse cold-start without --rebootstrap",
        );
    assert!(
        silent_err
            .to_string()
            .contains("refusing silent rebootstrap without --rebootstrap"),
        "unexpected silent rebootstrap error: {silent_err}"
    );
    assert_eq!(
        valid_hits.load(Ordering::SeqCst),
        0,
        "refused silent rebootstrap MUST NOT contact registry"
    );
    assert!(!log_path.exists());

    // 4. With --rebootstrap: rogue registry serving older owner_epoch (1 < pin 2) MUST fail closed!
    let (old_epoch_addr, _, old_epoch_cancel) = spawn_registry(ep1_entries).await;
    let mut old_epoch_cfg = make_cfg(old_epoch_addr);
    assert!(
        load_or_bootstrap_authority_state(&mut old_epoch_cfg, &log_path, true)
            .await
            .is_err(),
        "rebootstrap against rogue registry serving older owner_epoch < pin.min_owner_epoch MUST fail closed"
    );
    assert!(!log_path.exists());
    old_epoch_cancel.cancel();

    // 5. With --rebootstrap: rogue registry serving truncated same-epoch log (seq 2 < pin seq 3) MUST fail closed!
    let (trunc_addr, _, trunc_cancel) = spawn_registry(ep2_truncated).await;
    let mut trunc_cfg = make_cfg(trunc_addr);
    assert!(
        load_or_bootstrap_authority_state(&mut trunc_cfg, &log_path, true)
            .await
            .is_err(),
        "rebootstrap against rogue registry serving truncated same-epoch log MUST fail closed"
    );
    assert!(!log_path.exists());
    trunc_cancel.cancel();

    // 6. With --rebootstrap: rogue registry serving forked same-epoch log (seq 3, different hash) MUST fail closed!
    let (fork_addr, _, fork_cancel) = spawn_registry(ep2_fork).await;
    let mut fork_cfg = make_cfg(fork_addr);
    assert!(
        load_or_bootstrap_authority_state(&mut fork_cfg, &log_path, true)
            .await
            .is_err(),
        "rebootstrap against rogue registry serving divergent same-epoch head_hash MUST fail closed"
    );
    assert!(!log_path.exists());
    fork_cancel.cancel();

    // 7. With --rebootstrap: valid up-to-date registry (epoch 2, seq 4 extending seq 3) SUCCEEDS!
    let mut rebootstrap_cfg = make_cfg(valid_addr);
    let (rebootstrapped, observed_epoch) =
        load_or_bootstrap_authority_state(&mut rebootstrap_cfg, &log_path, true)
            .await
            .expect("rebootstrap against valid up-to-date registry must succeed");
    assert_eq!(rebootstrapped.owner_epoch(), 2);
    assert_eq!(rebootstrapped.head_seq(), 4);
    assert_eq!(rebootstrapped.head_hash(), state_ep2_seq4.head_hash());
    assert_eq!(observed_epoch, 2);
    assert_eq!(rebootstrap_cfg.min_owner_epoch, 2);
    assert!(log_path.exists());

    let updated_pin = load_authority_pin_file(&log_path).unwrap().unwrap();
    assert_eq!(updated_pin.min_owner_epoch, 2);
    assert_eq!(updated_pin.head_seq, 4);
    assert_eq!(updated_pin.head_hash, state_ep2_seq4.head_hash());

    // 8. Swapping existing authority_log_path with an older backup while pin is at (epoch=2, seq=4) MUST fail closed!
    let backup_log = tmp_dir.join("older-backup.json");
    save_authority_state_to_file(&backup_log, &state_ep2_seq3).unwrap();
    std::fs::copy(&backup_log, &log_path).unwrap();
    let mut reload_cfg = make_cfg(valid_addr);
    assert!(
        load_or_bootstrap_authority_state(&mut reload_cfg, &log_path, false)
            .await
            .is_err(),
        "reloading truncated backup authority log behind newer companion pin MUST fail closed"
    );
    assert_eq!(
        reload_cfg.min_owner_epoch, 2,
        "cfg.min_owner_epoch must be raised from companion pin even before loading log"
    );

    valid_cancel.cancel();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn startup_backfills_companion_pin_for_preexisting_authority_log_and_guards_deletion() {
    use crate::config::HostdConfig;
    use crate::sidecar::CaBundleConfig;
    use crate::ssrf::UpstreamPolicy;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let e2 = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_sk);
    state.apply_entry(e2, None).unwrap();
    assert_eq!(state.head_seq(), 2);

    let nonce = PERSIST_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-m3-backfill-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let log_path = tmp_dir.join("authority.json");
    let pin_path = authority_pin_path_for_log(&log_path);

    // Save a valid verified authority log, then delete its companion pin to simulate a
    // pre-existing authority log created before companion pin files existed.
    save_authority_state_to_file(&log_path, &state).unwrap();
    assert!(pin_path.exists());
    std::fs::remove_file(&pin_path).unwrap();
    assert!(log_path.exists());
    assert!(!pin_path.exists());

    let mut cfg = HostdConfig {
        group_id,
        pen_apex: "pens.example".to_owned(),
        host_secret_key_hex: hex::encode(host_sk.as_bytes()),
        host_secret_key_file: None,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: 1,
        allowed_relay_urls: Vec::new(),
        allow_relay_disabled: true,
        allow_insecure_http: true,
        bind_addrs: Vec::new(),
        authority_log_path: Some(log_path.clone()),
        acme_storage_dir: None,
        acme: None,
        pen_slug_binding: None,
        admission_voucher: None,
        registry_watch: Some(RegistryWatchConfig {
            registry_url: url::Url::parse("http://127.0.0.1:9").unwrap(),
            initial_backoff_ms: 100,
            max_backoff_ms: 500,
            allow_insecure_http: true,
        }),
        ca_bundle: CaBundleConfig::default(),
        sealed_sidecar: false,
        upstream_policy: UpstreamPolicy::default(),
        shares: Vec::new(),
        shares_file: None,
        streams_file: None,
        pid_file: None,
        cert_status_file: None,
        max_streams_per_peer: 16,
        max_requests_per_share: 16,
        tls_handshake_timeout_ms: 5_000,
        http_header_timeout_ms: 10_000,
        config_path: None,
    };

    // Startup loads the pre-existing verified authority log and atomically backfills <log>.pin.json (0600)!
    let (loaded, observed_epoch) = load_or_bootstrap_authority_state(&mut cfg, &log_path, false)
        .await
        .expect("loading pre-existing verified authority log must succeed");
    assert_eq!(loaded.head_seq(), 2);
    assert_eq!(loaded.head_hash(), state.head_hash());
    assert_eq!(observed_epoch, 1);
    assert!(
        pin_path.exists(),
        "M3: startup MUST backfill companion <log>.pin.json for pre-existing verified authority log"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backfilled companion pin file must be 0600");
    }
    let backfilled = load_authority_pin_file(&log_path)
        .unwrap()
        .expect("backfilled companion pin must parse cleanly");
    assert_eq!(backfilled.group_id, group_id);
    assert_eq!(backfilled.pinned_genesis_hash, state.genesis_hash());
    assert_eq!(backfilled.pinned_pk_owner, state.genesis_pk_owner());
    assert_eq!(backfilled.min_owner_epoch, 1);
    assert_eq!(backfilled.head_seq, 2);
    assert_eq!(backfilled.head_hash, state.head_hash());

    // Deleting the log afterward without --rebootstrap MUST fail closed!
    std::fs::remove_file(&log_path).unwrap();
    let err = load_or_bootstrap_authority_state(&mut cfg, &log_path, false)
        .await
        .expect_err(
            "deleting authority log after pin backfill without --rebootstrap MUST fail closed",
        );
    assert!(
        err.to_string()
            .contains("refusing silent rebootstrap without --rebootstrap"),
        "unexpected error after deleting log: {err}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn verify_state_against_pin_enforces_checkpoint_prefix_binding_and_same_epoch_fork_rejection() {
    use hogman_dag::{
        CheckpointBlob, DirectorySnapshot, EmitCheckpointOp, Gmk, PROTOCOL_VERSION, RotateOwnerOp,
        SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_owner_rotate, sign_freshness_attestation, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let genesis_hash = genesis.entry_hash().unwrap();
    let genesis_pk_owner = owner_sk.public_key();

    let base_state = AuthorityState::from_genesis(genesis.clone()).unwrap();

    // Branch A (legitimate): seq 2 adds peer A.
    let mut state_a = base_state.clone();
    let peer_a = Ed25519SecretKey::generate().unwrap();
    let e2_a = make_unit_test_add_device(&state_a, &owner_sk, &gmk, &peer_a);
    state_a.apply_entry(e2_a, None).unwrap();

    // Pin captured at seq 2 on branch A.
    let pin_seq2 = AuthorityPinRecord::from_state(&state_a, 1);

    let emit_cp =
        |st: &AuthorityState, signer: &Ed25519SecretKey| -> (SignedLogEntry, CheckpointBlob) {
            let blob = st.build_checkpoint_blob().unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: st.head_seq() + 1,
                prev_hash: st.head_hash(),
                owner_epoch: st.owner_epoch(),
                recovery_epoch: st.recovery_epoch(),
                author: signer.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                    checkpoint_blob_hash: blob.blob_hash().unwrap(),
                }),
            }
            .sign(signer)
            .unwrap();
            (entry, blob)
        };

    // 1. Direct checkpoint at seq 3 (cp.seq == pin.head_seq + 1) extending branch A -> ACCEPTED.
    let (cp3_a, blob3_a) = emit_cp(&state_a, &owner_sk);
    let cold_cp3_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp3_a),
        Some(&blob3_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_cp3_a, &pin_seq2)
        .expect("cp at pin.head_seq + 1 matching prev_hash & prefix_chain_hash must verify");

    // 2. Forked branch B at seq 2 + checkpoint at seq 3 -> REJECTED!
    let mut state_b = base_state.clone();
    let peer_b = Ed25519SecretKey::generate().unwrap();
    let e2_b = make_unit_test_add_device(&state_b, &owner_sk, &gmk, &peer_b);
    state_b.apply_entry(e2_b, None).unwrap();
    let (cp3_b, blob3_b) = emit_cp(&state_b, &owner_sk);
    let cold_cp3_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp3_b),
        Some(&blob3_b),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp3_b, &pin_seq2).is_err(),
        "forked checkpoint at seq 3 MUST fail pin verification"
    );

    // 3. Chained checkpoint: pin at cp3_a (seq 3, head_is_checkpoint=true), add seq 4, emit cp5_a -> ACCEPTED.
    let mut state_a_after_cp3 = state_a.clone();
    state_a_after_cp3.apply_entry(cp3_a, Some(blob3_a)).unwrap();
    let pin_cp3 = AuthorityPinRecord::from_state(&state_a_after_cp3, 1);
    let peer_a4 = Ed25519SecretKey::generate().unwrap();
    let e4_a = make_unit_test_add_device(&state_a_after_cp3, &owner_sk, &gmk, &peer_a4);
    state_a_after_cp3.apply_entry(e4_a, None).unwrap();
    let (cp5_a, blob5_a) = emit_cp(&state_a_after_cp3, &owner_sk);
    let cold_cp5_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp5_a),
        Some(&blob5_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_cp5_a, &pin_cp3)
        .expect("checkpoint chaining prev_checkpoint_seq == Some(3) & matching hash must verify");

    // 4. Forked checkpoint chain from cp3_b -> cp5_b against pin_cp3 -> REJECTED!
    let mut state_b_after_cp3 = state_b.clone();
    state_b_after_cp3.apply_entry(cp3_b, Some(blob3_b)).unwrap();
    let peer_b4 = Ed25519SecretKey::generate().unwrap();
    let e4_b = make_unit_test_add_device(&state_b_after_cp3, &owner_sk, &gmk, &peer_b4);
    state_b_after_cp3.apply_entry(e4_b, None).unwrap();
    let (cp5_b, blob5_b) = emit_cp(&state_b_after_cp3, &owner_sk);
    let cold_cp5_b = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp5_b),
        Some(&blob5_b),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp5_b, &pin_cp3).is_err(),
        "forked checkpoint chain with mismatched prev_checkpoint_hash MUST fail pin verification"
    );

    // 5. Same-epoch unlinked compacted jump (pin at seq 2, checkpoint at seq 4 with no direct link):
    //    MUST fail without recovery FreshnessAttestation, and SUCCEED with valid FreshnessAttestation!
    let mut state_a_skip = state_a.clone();
    let peer_a3 = Ed25519SecretKey::generate().unwrap();
    let e3_a = make_unit_test_add_device(&state_a_skip, &owner_sk, &gmk, &peer_a3);
    state_a_skip.apply_entry(e3_a, None).unwrap();
    let (cp4_a, blob4_a) = emit_cp(&state_a_skip, &owner_sk);
    let cold_cp4_a = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp4_a),
        Some(&blob4_a),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_cp4_a, &pin_seq2).is_err(),
        "unlinked same-epoch compacted jump (cp.seq >= pin.head_seq + 2) MUST fail closed without freshness attestation"
    );

    let now_unix = 1_750_000_000i64;
    let valid_att = sign_freshness_attestation(
        &rec.sk_recovery,
        group_id,
        1,
        1,
        cold_cp4_a.head_seq(),
        *cold_cp4_a.head_hash().as_bytes(),
        now_unix - 10,
        now_unix + 3_600,
    )
    .unwrap();
    verify_state_against_pin_with_freshness(&cold_cp4_a, &pin_seq2, Some((&valid_att, now_unix)))
        .expect("recovery-signed FreshnessAttestation covering compacted checkpoint must verify");

    // Expired freshness attestation MUST fail closed.
    assert!(
        verify_state_against_pin_with_freshness(
            &cold_cp4_a,
            &pin_seq2,
            Some((&valid_att, now_unix + 3_600)),
        )
        .is_err()
    );

    // 6. Recovery-anchored RotateOwner (owner_epoch 1 -> 2) followed by checkpoint at seq 4:
    //    spine carries RotateOwner, so higher owner_epoch succeeds without FreshnessAttestation.
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let next_gmk_epoch = state_a.gmk_epoch() + 1;
    let rot_seq = state_a.head_seq() + 1;
    let rot = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: rot_seq,
        prev_hash: state_a.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, 2, next_gmk_epoch, &new_gmk),
            recovery_wrap: wrap_gmk(
                &new_gmk,
                &rec.ek_recovery,
                &group_id,
                2,
                next_gmk_epoch,
                &rec.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &new_gmk,
                &group_id,
                rot_seq,
                2,
                next_gmk_epoch,
                &new_owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec.sk_recovery,
                &group_id,
                2,
                &new_owner_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                2,
                1,
                state_a.head_seq(),
                *state_a.head_hash().as_bytes(),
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
    .sign(&rec.sk_recovery)
    .unwrap();
    let mut state_rot = state_a.clone();
    state_rot.apply_entry(rot.clone(), None).unwrap();
    let (cp_rot, blob_rot) = emit_cp(&state_rot, &new_owner_sk);
    let cold_rot = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot],
        Some(&cp_rot),
        Some(&blob_rot),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    verify_state_against_pin(&cold_rot, &pin_seq2).expect(
        "compacted checkpoint after recovery-anchored RotateOwner (owner_epoch 2 > 1) must verify",
    );
}

#[test]
fn security_preaudit_h1_h2_rejects_cross_epoch_freshness_bypass_and_forged_prev_checkpoint_on_non_checkpoint_pin()
 {
    use hogman_dag::{
        CheckpointBlob, DirectorySnapshot, EmitCheckpointOp, FRESHNESS_MAX_TTL_SECS, Gmk,
        PROTOCOL_VERSION, RotateOwnerOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_acme_owner_rotate, sign_freshness_attestation, wrap_gmk,
    };

    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, gmk1, genesis) = make_unit_test_genesis(&owner1_sk, &host_sk);
    let genesis_hash = genesis.entry_hash().unwrap();
    let genesis_pk_owner = owner1_sk.public_key();

    let emit_cp =
        |st: &AuthorityState, signer: &Ed25519SecretKey, blob: &CheckpointBlob| -> SignedLogEntry {
            UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: blob.seq,
                prev_hash: blob.prev_hash,
                owner_epoch: st.owner_epoch(),
                recovery_epoch: st.recovery_epoch(),
                author: signer.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: None,
                op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                    checkpoint_blob_hash: blob.blob_hash().unwrap(),
                }),
            }
            .sign(signer)
            .unwrap()
        };

    // Build epoch-1 log up to seq 10 and mint a valid owner_epoch=1 attestation at head_seq=10.
    let mut ep1_state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let peer2 = Ed25519SecretKey::generate().unwrap();
    let e2 = make_unit_test_add_device(&ep1_state, &owner1_sk, &gmk1, &peer2);
    ep1_state.apply_entry(e2, None).unwrap();
    let ep1_at_2 = ep1_state.clone();
    for _ in 0..8 {
        let peer = Ed25519SecretKey::generate().unwrap();
        let e = make_unit_test_add_device(&ep1_state, &owner1_sk, &gmk1, &peer);
        ep1_state.apply_entry(e, None).unwrap();
    }
    assert_eq!(ep1_state.head_seq(), 10);

    let now_unix = 1_780_000_000i64;
    let att_ep1_seq10 = sign_freshness_attestation(
        &rec.sk_recovery,
        group_id,
        1,
        1,
        ep1_state.head_seq(),
        *ep1_state.head_hash().as_bytes(),
        now_unix - 10,
        now_unix + FRESHNESS_MAX_TTL_SECS - 10,
    )
    .unwrap();

    // --- HIGH #2: Forged CheckpointBlob claiming prev_checkpoint_seq == Some(pin.head_seq)
    //     against a NON-checkpoint pin (head_is_checkpoint == false) MUST BE REJECTED! ---
    let pin_non_cp_seq2 = AuthorityPinRecord::from_state(&ep1_at_2, 1);
    let mut ep1_at_4 = ep1_at_2.clone();
    for _ in 0..2 {
        let peer = Ed25519SecretKey::generate().unwrap();
        let e = make_unit_test_add_device(&ep1_at_4, &owner1_sk, &gmk1, &peer);
        ep1_at_4.apply_entry(e, None).unwrap();
    }
    let mut forged_prev_cp_blob = ep1_at_4.build_checkpoint_blob().unwrap();
    assert_eq!(forged_prev_cp_blob.seq, 5);
    forged_prev_cp_blob.prev_checkpoint_seq = Some(ep1_at_2.head_seq());
    forged_prev_cp_blob.prev_checkpoint_hash = Some(ep1_at_2.head_hash());
    let forged_prev_cp_entry = emit_cp(&ep1_at_4, &owner1_sk, &forged_prev_cp_blob);
    let cold_forged_prev_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&forged_prev_cp_entry),
        Some(&forged_prev_cp_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_forged_prev_cp, &pin_non_cp_seq2).is_err(),
        "forged prev_checkpoint_seq against non-checkpoint pin MUST be rejected"
    );

    // --- HIGH #1: Valid owner_epoch=1 attestation with head_seq=10 CANNOT bypass
    //     a forged owner_epoch=2 compacted checkpoint at seq=15! ---
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = ep1_state.gmk_epoch() + 1;
    let rot_op = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: ep1_state.head_seq() + 1,
        prev_hash: ep1_state.head_hash(),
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
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, 2, next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec.ek_recovery,
                &group_id,
                2,
                next_gmk_epoch,
                &rec.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                2,
                next_gmk_epoch,
                ep1_state.head_seq() + 1,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec.sk_recovery,
                &group_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                2,
                1,
                ep1_state.head_seq(),
                *ep1_state.head_hash().as_bytes(),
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
    .sign(&rec.sk_recovery)
    .unwrap();

    let mut ep2_base = ep1_state.clone();
    ep2_base.apply_entry(rot_op.clone(), None).unwrap();

    let mut ep2_honest = ep2_base.clone();
    let peer_ep2_honest = Ed25519SecretKey::generate().unwrap();
    let e_honest = make_unit_test_add_device(&ep2_honest, &owner2_sk, &gmk2, &peer_ep2_honest);
    ep2_honest.apply_entry(e_honest, None).unwrap();
    let pin_ep2_seq12 = AuthorityPinRecord::from_state(&ep2_honest, 2);

    // Diverged owner_epoch=2 fork compacted at seq=15.
    let mut ep2_forged = ep2_base.clone();
    for _ in 0..3 {
        let peer = Ed25519SecretKey::generate().unwrap();
        let e = make_unit_test_add_device(&ep2_forged, &owner2_sk, &gmk2, &peer);
        ep2_forged.apply_entry(e, None).unwrap();
    }
    let forged_cp_blob = ep2_forged.build_checkpoint_blob().unwrap();
    assert_eq!(forged_cp_blob.seq, 15);
    let forged_cp_entry = emit_cp(&ep2_forged, &owner2_sk, &forged_cp_blob);
    let cold_forged_cp = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot_op],
        Some(&forged_cp_entry),
        Some(&forged_cp_blob),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();

    let err_h1 = verify_state_against_pin_with_freshness(
        &cold_forged_cp,
        &pin_ep2_seq12,
        Some((&att_ep1_seq10, now_unix)),
    )
    .expect_err(
        "owner_epoch=1 attestation (head_seq=10) MUST NOT bypass owner_epoch=2 checkpoint at seq=15",
    );
    assert!(
        err_h1.to_string().contains("owner_epoch"),
        "expected owner_epoch mismatch error, got: {err_h1}"
    );
}

#[tokio::test]
async fn b1_b2_hostd_pin_verifies_embedded_freshness_and_rejects_old_epoch_replay() {
    use hogman_dag::{
        DirectorySnapshot, GeneratedRecoveryBundle, Gmk, PROTOCOL_VERSION, RotateOwnerOp,
        RotateRecoveryKeyOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        encrypt_directory, sign_acme_owner_rotate, sign_acme_recovery_rotate,
        sign_epoch_freshness_attestation, wrap_gmk,
    };

    let owner1_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec1, _gmk1, genesis) = make_unit_test_genesis(&owner1_sk, &host_sk);
    let ep1_state = AuthorityState::from_genesis(genesis).unwrap();
    let genesis_hash = ep1_state.genesis_hash();
    let genesis_pk_owner = ep1_state.genesis_pk_owner();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;

    let tmp_dir = std::env::temp_dir().join(format!(
        "hogman-hostd-b1b2-{}",
        hex::encode(hogman_dag::GroupId::generate().unwrap().as_bytes())
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let log_path = tmp_dir.join("authority_log.json");

    let acl = AclController::with_pin_and_persistence(
        ep1_state.clone(),
        host_sk.public_key(),
        Some(host_sk.clone()),
        genesis_hash,
        genesis_pk_owner,
        1,
        Some(log_path.clone()),
    )
    .expect("init AclController");

    // RotateOwner (1 -> 2)
    let owner2_sk = Ed25519SecretKey::generate().unwrap();
    let gmk2 = Gmk::generate().unwrap();
    let rot_own = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: genesis_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec1.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: owner2_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 2, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec1.ek_recovery, &group_id, 2, 2, &rec1.pk_recovery)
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
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec1.sk_recovery,
                &group_id,
                2,
                &owner2_sk.public_key(),
            ),
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec1.sk_recovery,
                group_id,
                2,
                1,
                1,
                *genesis_hash.as_bytes(),
                now_unix,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec1.sk_recovery)
    .unwrap();
    let rot_own_hash = rot_own.entry_hash().unwrap();
    acl.apply_log_entry(rot_own, None).await.unwrap();

    // RotateRecoveryKey (1 -> 2)
    let rec2 = GeneratedRecoveryBundle::generate(&group_id, 2, WrapAlg::X25519MlKem768).unwrap();
    let gmk3 = Gmk::generate().unwrap();
    let (owner_sig, old_rec_sig) = sign_acme_recovery_rotate(
        &owner2_sk,
        &rec1.sk_recovery,
        &group_id,
        2,
        2,
        &rec2.pk_recovery,
    );
    let rot_rec = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: rot_own_hash,
        owner_epoch: 2,
        recovery_epoch: 2,
        author: owner2_sk.public_key(),
        co_signer: Some(rec1.pk_recovery),
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateRecoveryKey(Box::new(RotateRecoveryKeyOp {
            new_recovery_epoch: 2,
            pk_recovery_new: rec2.pk_recovery,
            pk_recovery_new_alg: SigAlg::Ed25519,
            ek_recovery_new: rec2.ek_recovery.clone(),
            enc_dk_recovery_new: rec2.enc_dk_recovery.clone(),
            gmk_epoch: 3,
            key_commit: compute_key_commit(&group_id, 2, 3, &gmk3),
            recovery_wrap: wrap_gmk(&gmk3, &rec2.ek_recovery, &group_id, 2, 3, &rec2.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk3,
                &group_id,
                2,
                3,
                3,
                &owner2_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_recovery_rotate_owner_sig: owner_sig,
            ns1_recovery_rotate_old_sig: old_rec_sig,
            freshness_attestation: sign_epoch_freshness_attestation(
                &rec2.sk_recovery,
                group_id,
                2,
                2,
                2,
                *rot_own_hash.as_bytes(),
                now_unix,
            )
            .unwrap(),
        })),
    }
    .co_sign(&owner2_sk, &rec1.sk_recovery)
    .unwrap();
    acl.apply_log_entry(rot_rec, None).await.unwrap();

    // Persisted companion pin MUST record max_attestation_owner_epoch=2 & max_attestation_recovery_epoch=2!
    let pin = load_authority_pin_file(&log_path)
        .unwrap()
        .expect("companion pin written");
    assert_eq!(pin.max_attestation_owner_epoch, 2);
    assert_eq!(pin.max_attestation_recovery_epoch, 2);

    // Replaying epoch-1 state against persisted epoch-2 high-water mark MUST fail closed!
    assert!(
        verify_state_against_pin(&ep1_state, &pin).is_err(),
        "replaying epoch-1 state/attestation against epoch-2 pin MUST be rejected"
    );
    let mut att_hwm_only_pin = AuthorityPinRecord::from_state(&ep1_state, 1);
    att_hwm_only_pin.max_attestation_owner_epoch = 2;
    assert!(
        verify_state_against_pin(&ep1_state, &att_hwm_only_pin).is_err(),
        "max_attestation_owner_epoch=2 MUST reject epoch-1 embedded attestation unconditionally"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn lower_hostd_plus_one_checkpoint_rejects_dropped_revocations_and_lowered_alg_floors() {
    use hogman_dag::{
        CheckpointBlob, DirectorySnapshot, EmitCheckpointOp, EntryVerifier,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantId, HybridKemKeyPair, IssueCertGrantOp,
        PROTOCOL_VERSION, RaiseAlgFloorOp, RevokeDeviceOp, RevokeGrantOp, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, sign_acme_root_grant, sign_device_pop,
        wrap_gmk,
    };

    struct PermissiveVerifier;
    impl EntryVerifier for PermissiveVerifier {
        fn verify_entry_signatures(&self, entry: &SignedLogEntry) -> hogman_dag::Result<EntryHash> {
            let hash = entry.body.entry_hash()?;
            entry
                .body
                .author
                .verify_strict(hash.as_bytes(), &entry.signature)?;
            Ok(hash)
        }
        fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
        fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
            Ok(())
        }
    }

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, gmk1, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis.clone()).unwrap();
    let genesis_hash = state.genesis_hash();
    let genesis_pk_owner = state.genesis_pk_owner();

    // Add peer, revoke peer, issue grant, revoke grant -> pin captures both revocations!
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let add_peer = make_unit_test_add_device(&state, &owner_sk, &gmk1, &peer_sk);
    state.apply_entry(add_peer, None).unwrap();

    let gmk2 = Gmk::generate().unwrap();
    let rev_peer = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: peer_sk.public_key(),
            gmk_epoch: 2,
            key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
            recovery_wrap: wrap_gmk(&gmk2, &rec.ek_recovery, &group_id, 1, 2, &rec.pk_recovery)
                .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                1,
                2,
                state.head_seq() + 1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: std::collections::BTreeSet::new(),
        })),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(rev_peer, None).unwrap();

    let grant_id = GrantId([0x77; 16]);
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    let issue_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host_sk.public_key(),
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                1,
                &grant_id,
                &host_sk.public_key(),
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_grant, None).unwrap();

    let rev_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(rev_grant, None).unwrap();

    let pin = AuthorityPinRecord::from_state(&state, 1);
    assert!(pin.revoked_pubkeys.contains(&peer_sk.public_key()));
    assert!(pin.revoked_grants.contains(&grant_id));

    let emit_forged_cp = |blob: &CheckpointBlob| -> SignedLogEntry {
        UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: blob.seq,
            prev_hash: blob.prev_hash,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: owner_sk.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::EmitCheckpoint(EmitCheckpointOp {
                checkpoint_blob_hash: blob.blob_hash().unwrap(),
            }),
        }
        .sign(&owner_sk)
        .unwrap()
    };

    // 1. Forged +1 checkpoint dropping revoked_pubkeys MUST be rejected!
    let mut drop_pk_blob = state.build_checkpoint_blob().unwrap();
    drop_pk_blob.revoked_pubkeys.remove(&peer_sk.public_key());
    let drop_pk_cp = emit_forged_cp(&drop_pk_blob);
    let cold_drop_pk = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_pk_cp),
        Some(&drop_pk_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_drop_pk, &pin).is_err(),
        "+1 checkpoint dropping revoked_pubkeys MUST be rejected"
    );

    // 2. Forged +1 checkpoint dropping revoked_grants MUST be rejected!
    let mut drop_gr_blob = state.build_checkpoint_blob().unwrap();
    drop_gr_blob.revoked_grants.remove(&grant_id);
    let drop_gr_cp = emit_forged_cp(&drop_gr_blob);
    let cold_drop_gr = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&drop_gr_cp),
        Some(&drop_gr_blob),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_drop_gr, &pin).is_err(),
        "+1 checkpoint dropping revoked_grants MUST be rejected"
    );

    // 3. Forged +1 checkpoint lowering min_sig_alg or min_wrap_alg MUST be rejected!
    let (alg_gid, alg_rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::ReservedHybridTier2,
    )
    .unwrap();
    let mut alg_ek = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
    alg_ek.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_pop = sign_device_pop(&host_sk, &alg_gid, &alg_ek).unwrap();
    let alg_gmk = Gmk::generate().unwrap();
    let mut alg_host_wrap =
        wrap_gmk(&alg_gmk, &alg_ek, &alg_gid, 1, 1, &host_sk.public_key()).unwrap();
    alg_host_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let mut alg_rec_wrap = wrap_gmk(
        &alg_gmk,
        &alg_rec.ek_recovery,
        &alg_gid,
        1,
        1,
        &alg_rec.pk_recovery,
    )
    .unwrap();
    alg_rec_wrap.wrap_alg = WrapAlg::ReservedHybridTier2;
    let alg_genesis = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 1,
        prev_hash: EntryHash::ZERO,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: Some(WrapAlg::ReservedHybridTier2),
        op: LogOp::Genesis(Box::new(GenesisOp {
            pk_owner: owner_sk.public_key(),
            owner_key_alg: SigAlg::HybridEd25519MlDsa65,
            pk_recovery: alg_rec.pk_recovery,
            recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
            ek_recovery: alg_rec.ek_recovery.clone(),
            enc_dk_recovery: alg_rec.enc_dk_recovery.clone(),
            initial_device_pubkey: host_sk.public_key(),
            initial_device_key_alg: SigAlg::HybridEd25519MlDsa65,
            initial_device_ek: alg_ek,
            initial_device_pop: alg_pop,
            initial_device_is_host: true,
            initial_device_wrap: alg_host_wrap,
            recovery_wrap: alg_rec_wrap,
            key_commit: compute_key_commit(&alg_gid, 1, 1, &alg_gmk),
            directory: encrypt_directory(
                &alg_gmk,
                &alg_gid,
                1,
                1,
                1,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            min_sig_alg: SigAlg::Ed25519,
            min_wrap_alg: WrapAlg::X25519MlKem768,
            freshness_attestation: hogman_dag::sign_genesis_freshness_attestation(
                &alg_rec.sk_recovery,
                alg_gid,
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
    let mut alg_state =
        AuthorityState::from_genesis_with_verifier(alg_genesis.clone(), &PermissiveVerifier)
            .unwrap();
    let raise = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: 2,
        prev_hash: alg_state.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::RaiseAlgFloor(RaiseAlgFloorOp {
            new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
            new_min_wrap_alg: WrapAlg::ReservedHybridTier2,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    alg_state
        .apply_entry_with_verifier(raise, None, &PermissiveVerifier)
        .unwrap();
    let alg_pin = AuthorityPinRecord::from_state(&alg_state, 1);

    let mut lower_sig_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_sig_blob.min_sig_alg = SigAlg::Ed25519;
    let lower_sig_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: lower_sig_blob.seq,
        prev_hash: lower_sig_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_sig_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let cold_lower_sig = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_sig_cp),
        Some(&lower_sig_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_lower_sig, &alg_pin).is_err(),
        "+1 checkpoint lowering min_sig_alg MUST be rejected"
    );

    let mut lower_wrap_blob = alg_state.build_checkpoint_blob().unwrap();
    lower_wrap_blob.min_wrap_alg = WrapAlg::X25519MlKem768;
    let lower_wrap_cp = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id: alg_gid,
        seq: lower_wrap_blob.seq,
        prev_hash: lower_wrap_blob.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::HybridEd25519MlDsa65,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: lower_wrap_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let cold_lower_wrap = AuthorityState::from_spine_and_checkpoint_with_pin_and_verifier(
        std::slice::from_ref(&alg_genesis),
        Some(&lower_wrap_cp),
        Some(&lower_wrap_blob),
        &alg_state.genesis_hash(),
        &alg_state.genesis_pk_owner(),
        1,
        &[],
        &PermissiveVerifier,
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&cold_lower_wrap, &alg_pin).is_err(),
        "+1 checkpoint lowering min_wrap_alg MUST be rejected"
    );
}

#[derive(Debug, Default)]
struct RecordingConnCloser {
    closed_code: std::sync::Mutex<Option<u32>>,
}

impl RecordingConnCloser {
    fn closed_code(&self) -> Option<u32> {
        *self.closed_code.lock().expect("poisoned")
    }
}

impl ConnectionCloser for RecordingConnCloser {
    fn close_connection(&self, code: u32, _reason: &[u8]) {
        *self.closed_code.lock().expect("poisoned") = Some(code);
    }
}

fn make_test_certified_key(fqdn: &str) -> Arc<rustls::sign::CertifiedKey> {
    hogman_net::ensure_crypto_provider();
    let ck = rcgen::generate_simple_self_signed(vec![fqdn.to_owned()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key_der =
        rustls_pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).unwrap();
    Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der], signing_key))
}

#[tokio::test]
async fn v022_set_device_host_false_cancels_sessions_connections_clears_certs_and_revokes_grants_without_revoke_grant()
 {
    use hogman_dag::{
        GrantId, IssueCertGrantOp, PROTOCOL_VERSION, SetDeviceHostOp, SigAlg, UnsignedLogEntry,
        sign_acme_root_grant,
    };

    use crate::config::ShareScope;
    use crate::http_proxy::ShareCertResolver;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let peer_pk = peer_sk.public_key();

    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let add_peer = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_sk);
    state.apply_entry(add_peer, None).unwrap();

    let now = 1_800_000_000i64;
    let exp = now + 86_400;
    let g_root = GrantId([0xA1; 16]);
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id: g_root,
            host_pubkey: host_pk,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &g_root,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    let cert_resolver = ShareCertResolver::new();
    cert_resolver.insert_cert(
        "app--mypen.p.hogpen.network",
        make_test_certified_key("app--mypen.p.hogpen.network"),
    );
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));
    assert_eq!(cert_resolver.len(), 1);

    let root_scope = ShareScope::RootPen;
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .is_some()
    );

    let root_session = acl
        .register_and_authorize(peer_pk, AclScope::RootPen)
        .await
        .expect("root session authorized");
    let conn_closer = Arc::new(RecordingConnCloser::default());
    let _conn_guard = acl
        .register_and_authorize_connection(
            peer_pk,
            Arc::clone(&conn_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .expect("peer connection authorized");

    let mut state_rev_rx = acl.subscribe_state_rev();
    let rev_before = *state_rev_rx.borrow_and_update();
    let self_revoked_tok = acl.self_revoked_token();
    assert!(!self_revoked_tok.is_cancelled());

    // Apply ONLY SetDeviceHost(self, false) — NO separate RevokeGrant op!
    let disable_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: host_pk,
            is_host: false,
        }),
    }
    .sign(&owner_sk)
    .unwrap();

    let outcome = acl
        .apply_log_entry(disable_host, None)
        .await
        .expect("SetDeviceHost(false) must apply cleanly");

    assert!(
        outcome.self_revoked,
        "SetDeviceHost(false) on self must set self_revoked"
    );
    assert!(acl.is_self_revoked());
    assert!(
        self_revoked_tok.is_cancelled(),
        "self_revoked_token must fire for HostdServer teardown"
    );
    assert!(
        root_session.token().is_cancelled(),
        "active Root-Pen share session must be cancelled"
    );
    assert_eq!(
        conn_closer.closed_code(),
        Some(HOSTD_CLOSE_CODE_REVOKED),
        "active peer connection must be closed with HOSTD_CLOSE_CODE_REVOKED"
    );
    assert!(
        cert_resolver.is_empty(),
        "attached ShareCertResolver must be cleared immediately"
    );
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .is_none(),
        "RootPen CertGrant must be invalidated without any separate RevokeGrant"
    );
    assert_eq!(
        *state_rev_rx.borrow_and_update(),
        rev_before + 1,
        "state_rev_tx must wake on SetDeviceHost"
    );
    assert!(
        acl.register_and_authorize(peer_pk, AclScope::RootPen)
            .await
            .is_err(),
        "new peer sessions must be rejected once hostd is disabled via SetDeviceHost(false)"
    );
}

#[tokio::test]
async fn v022_batch_revoke_device_kicks_all_revoked_peers_in_one_op() {
    use hogman_dag::{
        DirectorySnapshot, Gmk, PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry,
        WrapAlg, compute_key_commit, encrypt_directory, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, rec, gmk1, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let p1_sk = Ed25519SecretKey::generate().unwrap();
    let p2_sk = Ed25519SecretKey::generate().unwrap();
    let p3_sk = Ed25519SecretKey::generate().unwrap();
    let stay_sk = Ed25519SecretKey::generate().unwrap();

    let p1_pk = p1_sk.public_key();
    let p2_pk = p2_sk.public_key();
    let p3_pk = p3_sk.public_key();
    let stay_pk = stay_sk.public_key();

    for sk in [&p1_sk, &p2_sk, &p3_sk, &stay_sk] {
        let add = make_unit_test_add_device(&state, &owner_sk, &gmk1, sk);
        state.apply_entry(add, None).unwrap();
    }

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    let mut state_rev_rx = acl.subscribe_state_rev();
    let rev_before = *state_rev_rx.borrow_and_update();

    let mut sessions = Vec::new();
    let mut closers = Vec::new();
    let mut conn_guards = Vec::new();
    for pk in [p1_pk, p2_pk, p3_pk, stay_pk] {
        let root_s = acl
            .register_and_authorize(pk, AclScope::RootPen)
            .await
            .unwrap();
        let closer = Arc::new(RecordingConnCloser::default());
        let guard = acl
            .register_and_authorize_connection(pk, Arc::clone(&closer) as Arc<dyn ConnectionCloser>)
            .await
            .unwrap();
        sessions.push((pk, root_s));
        closers.push((pk, closer));
        conn_guards.push(guard);
    }

    // Revoke p1 + additional {p2, p3} in ONE batch RevokeDevice op.
    let gmk2 = Gmk::generate().unwrap();
    let next_gmk_epoch = state.gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let mut additional = BTreeSet::new();
    additional.insert(p2_pk);
    additional.insert(p3_pk);

    let batch_revoke = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
            device_pubkey: p1_pk,
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, state.owner_epoch(), next_gmk_epoch, &gmk2),
            recovery_wrap: wrap_gmk(
                &gmk2,
                &rec.ek_recovery,
                &group_id,
                state.owner_epoch(),
                next_gmk_epoch,
                &rec.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &gmk2,
                &group_id,
                state.owner_epoch(),
                next_gmk_epoch,
                next_seq,
                &owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            additional_device_pubkeys: additional,
        })),
    }
    .sign(&owner_sk)
    .unwrap();

    let outcome = acl
        .apply_log_entry(batch_revoke, None)
        .await
        .expect("batch RevokeDevice must apply cleanly");

    let kicked_set: BTreeSet<_> = outcome.root_kicked_peers.iter().copied().collect();
    assert_eq!(kicked_set.len(), 3);
    assert!(kicked_set.contains(&p1_pk));
    assert!(kicked_set.contains(&p2_pk));
    assert!(kicked_set.contains(&p3_pk));
    assert!(!kicked_set.contains(&stay_pk));
    assert!(!outcome.self_revoked);
    assert_eq!(*state_rev_rx.borrow_and_update(), rev_before + 1);

    for (pk, root_s) in &sessions {
        if *pk == stay_pk {
            assert!(
                !root_s.token().is_cancelled(),
                "unrevoked peer root session must stay live"
            );
        } else {
            assert!(
                root_s.token().is_cancelled(),
                "revoked peer root session must be cancelled"
            );
        }
    }
    for (pk, closer) in &closers {
        if *pk == stay_pk {
            assert_eq!(
                closer.closed_code(),
                None,
                "unrevoked peer connection must stay open"
            );
        } else {
            assert_eq!(
                closer.closed_code(),
                Some(HOSTD_CLOSE_CODE_REVOKED),
                "every peer in batch RevokeDevice must have its connection closed immediately"
            );
        }
    }
    drop(conn_guards);
}

#[tokio::test]
async fn v022_commit_owner_ek_wakes_state_rev_tx() {
    use hogman_dag::{CommitOwnerEkOp, PROTOCOL_VERSION, SigAlg, UnsignedLogEntry};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (group_id, _rec, _gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let state = AuthorityState::from_genesis(genesis).unwrap();

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    let mut rev_rx = acl.subscribe_state_rev();
    let expected_rev = *rev_rx.borrow_and_update();

    let commit_ek = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CommitOwnerEk(CommitOwnerEkOp {
            owner_ek_hash: [0xCD; 32],
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    acl.apply_log_entry(commit_ek, None).await.unwrap();
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev + 1);
}

#[test]
fn v022_registry_watch_staleness_detector_warns_after_threshold_and_clears_on_sync() {
    use std::time::{Duration, Instant};

    assert_eq!(REGISTRY_WATCH_STALE_WARN_SECS, 30);

    let t0 = Instant::now();
    let threshold = Duration::from_secs(REGISTRY_WATCH_STALE_WARN_SECS);
    let tracker = RegistryWatchFreshness::with_thresholds_at(threshold, threshold, t0);

    // Before and right at the threshold: NOT stale, zero warnings.
    assert!(!tracker.is_stale_at(t0));
    assert!(!tracker.is_stale_at(t0 + Duration::from_secs(29)));
    assert!(!tracker.is_stale_at(t0 + Duration::from_secs(30)));
    assert!(!tracker.check_and_warn_at(t0 + Duration::from_secs(30)));
    assert_eq!(tracker.warn_count(), 0);

    // Once elapsed > threshold (31s): stale AND emits first warning.
    let t_stale = t0 + Duration::from_secs(31);
    assert!(tracker.is_stale_at(t_stale));
    assert!(tracker.check_and_warn_at(t_stale));
    assert_eq!(tracker.warn_count(), 1);

    // Within warn_interval: still stale, warning is rate-limited.
    let t_rl = t_stale + Duration::from_secs(10);
    assert!(tracker.is_stale_at(t_rl));
    assert!(!tracker.check_and_warn_at(t_rl));
    assert_eq!(tracker.warn_count(), 1);

    // After warn_interval elapses while still stale: emits second warning.
    let t_rewarn = t_stale + Duration::from_secs(30);
    assert!(tracker.check_and_warn_at(t_rewarn));
    assert_eq!(tracker.warn_count(), 2);

    // Successful sync clears staleness and resets rate-limiter.
    let t_sync = t_rewarn + Duration::from_secs(2);
    tracker.record_sync_at(t_sync);
    let status = tracker.status_at(t_sync);
    assert!(status.connected);
    assert!(!status.is_stale);
    assert_eq!(status.elapsed_since_sync, Duration::ZERO);
    assert!(status.last_sync_unix.is_some());
    assert_eq!(tracker.last_registry_sync_at(), t_sync);
    assert!(!tracker.check_and_warn_at(t_sync + Duration::from_secs(25)));
    assert_eq!(tracker.warn_count(), 2);

    // Disconnect immediately triggers warning (rate-limited on rapid repeat) and clears on sync.
    let t_disc = t_sync + Duration::from_secs(5);
    assert!(tracker.record_disconnect_at(t_disc, "SSE stream closed (EOF)"));
    assert_eq!(tracker.warn_count(), 3);
    assert!(tracker.is_stale_at(t_disc));
    assert!(!tracker.status_at(t_disc).connected);
    assert!(!tracker.record_disconnect_at(t_disc + Duration::from_secs(1), "registry unreachable"));
    assert_eq!(tracker.warn_count(), 3);

    tracker.record_sync_at(t_disc + Duration::from_secs(2));
    assert!(!tracker.is_stale_at(t_disc + Duration::from_secs(2)));
    assert!(tracker.status_at(t_disc + Duration::from_secs(2)).connected);
}

#[tokio::test]
async fn v022_registry_watch_loop_detects_silent_stall_and_clears_on_sse_keepalive() {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (_group_id, _rec, _gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let state = AuthorityState::from_genesis(genesis).unwrap();
    let acl = AclController::new(state, host_pk, Some(host_sk)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (keepalive_tx, mut keepalive_rx) = tokio::sync::mpsc::channel::<()>(2);
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 2048];
        let _ = sock.read(&mut req_buf).await;
        let _ = sock
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await;
        let _ = sock.flush().await;

        // Wait until the test signals us to emit SSE keepalive comments, then stream periodic
        // heartbeats until cancelled so loaded-host scheduling jitter cannot re-trip the short
        // test staleness threshold before the test observes `!is_stale()` (`I-170`).
        tokio::select! {
            biased;
            _ = cancel_srv.cancelled() => (),
            Some(()) = keepalive_rx.recv() => {
                let payload = b": keepalive\n\n";
                let frame = format!("{:x}\r\n{}\r\n", payload.len(), std::str::from_utf8(payload).unwrap());
                loop {
                    if sock.write_all(frame.as_bytes()).await.is_err() {
                        return;
                    }
                    if sock.flush().await.is_err() {
                        return;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel_srv.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(40)) => {}
                    }
                }
            }
        }
    });

    let freshness = Arc::new(RegistryWatchFreshness::with_thresholds(
        Duration::from_millis(150),
        Duration::from_millis(150),
    ));
    let watch_cfg = RegistryWatchConfig {
        registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        initial_backoff_ms: 100,
        max_backoff_ms: 500,
        allow_insecure_http: true,
    };
    let handle = spawn_registry_watch_loop_with_freshness(
        Arc::clone(&acl),
        watch_cfg,
        reqwest::Client::new(),
        Arc::clone(&freshness),
        cancel.clone(),
    );

    // Stream sits silent past 150ms threshold -> staleness detector must fire warning!
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let st = freshness.status();
            if st.connected && st.warn_count > 0 && st.is_stale {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("silent SSE watch stream must trigger staleness warning once elapsed > threshold");
    assert!(freshness.is_stale());
    let sync_before_keepalive = freshness.last_registry_sync_at();

    // Emit SSE keepalive comment -> staleness must clear!
    keepalive_tx.send(()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let st = freshness.status();
            if !st.is_stale && freshness.last_registry_sync_at() > sync_before_keepalive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SSE keepalive heartbeat must clear registry watch staleness");
    assert!(freshness.status().connected);

    cancel.cancel();
    handle.abort();
}

#[tokio::test]
async fn d100_delete_pen_and_cancel_delete_manage_sessions_certs_and_grants_without_self_revoke() {
    use hogman_dag::{
        CancelDeleteOp, DeletePenOp, GrantId, IssueCertGrantOp, PROTOCOL_VERSION, SigAlg,
        UnsignedLogEntry, sign_acme_root_grant,
    };

    use crate::config::ShareScope;
    use crate::http_proxy::ShareCertResolver;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let peer_pk = peer_sk.public_key();

    let (group_id, rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let add_peer = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_sk);
    state.apply_entry(add_peer, None).unwrap();

    let now = 1_800_000_000i64;
    let exp = now + 86_400;
    let grant_id = GrantId([0xD1; 16]);
    let issue_root = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host_pk,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(
                &owner_sk,
                &group_id,
                state.owner_epoch(),
                &grant_id,
                &host_pk,
                exp,
            ),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(issue_root, None).unwrap();

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--delpen.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));
    assert_eq!(cert_resolver.len(), 1);

    let root_scope = ShareScope::RootPen;
    assert_eq!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .expect("grant active before DeletePen")
            .grant_id,
        grant_id
    );

    let session = acl
        .register_and_authorize(peer_pk, AclScope::RootPen)
        .await
        .expect("session authorized before DeletePen");
    let conn_closer = Arc::new(RecordingConnCloser::default());
    let _conn_guard = acl
        .register_and_authorize_connection(
            peer_pk,
            Arc::clone(&conn_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .expect("connection authorized before DeletePen");

    let mut rev_rx = acl.subscribe_state_rev();
    let mut expected_rev = *rev_rx.borrow_and_update();
    let self_revoked_tok = acl.self_revoked_token();

    // 1. DeletePen by owner: cancels active sessions & conns with HOSTD_CLOSE_CODE_PENDING_DELETE,
    //    clears certs, rejects new scopes, hides cert grants, keeps self_revoked false.
    let delete_seq = state.head_seq() + 1;
    let delete_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: delete_seq,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: now as u64,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(delete_entry.clone(), None).unwrap();

    let del_outcome = acl
        .apply_log_entry(delete_entry, None)
        .await
        .expect("DeletePen must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(del_outcome.pen_pending_delete);
    assert!(!del_outcome.pen_frozen);
    assert!(!del_outcome.self_revoked);
    assert!(acl.is_pending_delete().await);
    assert!(!acl.is_self_revoked());
    assert!(
        !self_revoked_tok.is_cancelled(),
        "DeletePen must NOT cancel self_revoked_token so registry watch stays alive for CancelDelete"
    );
    assert!(session.token().is_cancelled());
    assert_eq!(
        conn_closer.closed_code(),
        Some(HOSTD_CLOSE_CODE_PENDING_DELETE)
    );
    assert!(
        cert_resolver.is_empty(),
        "DeletePen must clear cached TLS certificates"
    );
    assert!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .is_none(),
        "DeletePen must disable active CertGrant lookup"
    );
    assert!(
        find_active_cert_grant_in_state(&state, &host_pk, &root_scope, now).is_none(),
        "find_active_cert_grant_in_state must return None while pending deletion"
    );
    let denied_err = acl
        .register_and_authorize(peer_pk, AclScope::RootPen)
        .await
        .expect_err("new peer scope must be rejected while pending deletion");
    assert!(
        denied_err.to_string().contains("pending deletion"),
        "unexpected error: {denied_err}"
    );

    // 2. Re-attaching a resolver while pending deletion must also clear it.
    let late_resolver = ShareCertResolver::new();
    late_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&late_resolver));
    assert!(
        late_resolver.is_empty(),
        "attach_cert_resolver must clear certs while pen is pending deletion"
    );

    // 3. CancelDelete by owner clears pending delete, wakes state_rev_tx, and restores
    //    peer authorization, cert grant visibility, and serving on the attached resolver.
    let cancel_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp { delete_seq }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(cancel_entry.clone(), None).unwrap();

    let cancel_outcome = acl
        .apply_log_entry(cancel_entry, None)
        .await
        .expect("CancelDelete by owner must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(!cancel_outcome.pen_pending_delete);
    assert!(!cancel_outcome.self_revoked);
    assert!(!acl.is_pending_delete().await);
    assert_eq!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .expect("grant restored after CancelDelete")
            .grant_id,
        grant_id
    );
    let _restored_session = acl
        .register_and_authorize(peer_pk, AclScope::RootPen)
        .await
        .expect("peer authorization must be restored after CancelDelete");
    late_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    assert!(
        late_resolver.has_cert(fqdn),
        "attached ShareCertResolver handle must remain usable after CancelDelete"
    );

    // 4. CancelDelete by recovery key also restores state cleanly.
    let delete_seq_2 = state.head_seq() + 1;
    let delete_entry_2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: delete_seq_2,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::DeletePen(DeletePenOp {
            requested_at_unix: (now + 10) as u64,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state.apply_entry(delete_entry_2.clone(), None).unwrap();
    acl.apply_log_entry(delete_entry_2, None).await.unwrap();
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(late_resolver.is_empty());

    let cancel_by_recovery = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::CancelDelete(CancelDeleteOp {
            delete_seq: delete_seq_2,
        }),
    }
    .sign(&rec.sk_recovery)
    .unwrap();
    let rec_cancel_outcome = acl
        .apply_log_entry(cancel_by_recovery, None)
        .await
        .expect("CancelDelete by recovery key must apply cleanly");
    expected_rev += 1;
    assert_eq!(*rev_rx.borrow_and_update(), expected_rev);
    assert!(!rec_cancel_outcome.pen_pending_delete);
    assert!(!acl.is_pending_delete().await);
    assert_eq!(
        acl.find_active_cert_grant_for_scope(&root_scope, now)
            .await
            .expect("grant restored after recovery CancelDelete")
            .grant_id,
        grant_id
    );
}

#[tokio::test]
async fn d100_self_revoke_other_peer_kicks_peer_without_gmk_rotation_or_host_quarantine() {
    use hogman_dag::{PROTOCOL_VERSION, SelfRevokeDeviceOp, SigAlg, UnsignedLogEntry};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_a_pk = peer_a_sk.public_key();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_pk = peer_b_sk.public_key();

    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let add_a = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_a_sk);
    state.apply_entry(add_a, None).unwrap();
    let add_b = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_b_sk);
    state.apply_entry(add_b, None).unwrap();

    let initial_gmk_epoch = state.gmk_epoch();
    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    let sess_a = acl
        .register_and_authorize(peer_a_pk, AclScope::RootPen)
        .await
        .unwrap();
    let sess_b = acl
        .register_and_authorize(peer_b_pk, AclScope::RootPen)
        .await
        .unwrap();
    let closer_a = Arc::new(RecordingConnCloser::default());
    let _conn_a = acl
        .register_and_authorize_connection(
            peer_a_pk,
            Arc::clone(&closer_a) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let closer_b = Arc::new(RecordingConnCloser::default());
    let _conn_b = acl
        .register_and_authorize_connection(
            peer_b_pk,
            Arc::clone(&closer_b) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    let self_revoke_a = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: peer_a_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_a_pk,
        }),
    }
    .sign(&peer_a_sk)
    .unwrap();
    state.apply_entry(self_revoke_a.clone(), None).unwrap();

    let outcome = acl
        .apply_log_entry(self_revoke_a, None)
        .await
        .expect("SelfRevokeDevice by peer must apply cleanly");

    assert_eq!(state.gmk_epoch(), initial_gmk_epoch, "GMK must NOT rotate");
    assert_eq!(outcome.root_kicked_peers, vec![peer_a_pk]);
    assert!(!outcome.self_revoked);
    assert!(!outcome.pen_pending_delete);
    assert!(!acl.is_self_revoked());
    assert!(!acl.self_revoked_token().is_cancelled());
    assert!(sess_a.token().is_cancelled());
    assert_eq!(closer_a.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(!sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), None);
}

#[tokio::test]
async fn d100_self_revoke_own_host_triggers_full_quarantine_teardown() {
    use hogman_dag::{PROTOCOL_VERSION, SelfRevokeDeviceOp, SigAlg, UnsignedLogEntry};

    use crate::http_proxy::ShareCertResolver;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let peer_pk = peer_sk.public_key();

    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let add_peer = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_sk);
    state.apply_entry(add_peer, None).unwrap();

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk.clone())).unwrap();
    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--selfhost.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));

    let peer_session = acl
        .register_and_authorize(peer_pk, AclScope::RootPen)
        .await
        .unwrap();
    let peer_closer = Arc::new(RecordingConnCloser::default());
    let _peer_conn = acl
        .register_and_authorize_connection(
            peer_pk,
            Arc::clone(&peer_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let self_revoked_tok = acl.self_revoked_token();

    let self_revoke_host = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: host_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: host_pk,
        }),
    }
    .sign(&host_sk)
    .unwrap();

    let outcome = acl
        .apply_log_entry(self_revoke_host, None)
        .await
        .expect("SelfRevokeDevice on own host must apply cleanly");

    assert!(outcome.self_revoked);
    assert!(acl.is_self_revoked());
    assert!(self_revoked_tok.is_cancelled());
    assert!(cert_resolver.is_empty());
    assert!(peer_session.token().is_cancelled());
    assert_eq!(peer_closer.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(
        acl.register_and_authorize(peer_pk, AclScope::RootPen)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn g6_replace_verified_authority_state_fail_closed_and_external_entries_hook() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use hogman_dag::{
        CanonicalCbor, PROTOCOL_VERSION, SelfRevokeDeviceOp, SigAlg, UnsignedLogEntry,
    };

    use crate::http_proxy::ShareCertResolver;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_a_pk = peer_a_sk.public_key();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_pk = peer_b_sk.public_key();

    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let add_a = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_a_sk);
    state.apply_entry(add_a, None).unwrap();
    let add_b = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_b_sk);
    state.apply_entry(add_b, None).unwrap();
    let prev_state = state.clone();

    let acl = AclController::new(state.clone(), host_pk, Some(host_sk)).unwrap();
    assert!(acl.authority_log_path().is_none());

    let forwarded_entries: Arc<Mutex<Vec<SignedLogEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let forwarded_clone = Arc::clone(&forwarded_entries);
    acl.set_on_external_entries_hook(Some(Arc::new(move |entries| {
        forwarded_clone.lock().unwrap().extend(entries);
    })));

    let cert_resolver = ShareCertResolver::new();
    let fqdn = "app--g6test.p.example.invalid";
    cert_resolver.insert_cert(fqdn, make_test_certified_key(fqdn));
    acl.attach_cert_resolver(Arc::clone(&cert_resolver));

    let sess_a = acl
        .register_and_authorize(peer_a_pk, AclScope::RootPen)
        .await
        .unwrap();
    let closer_a = Arc::new(RecordingConnCloser::default());
    let _conn_a = acl
        .register_and_authorize_connection(
            peer_a_pk,
            Arc::clone(&closer_a) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    let sess_b = acl
        .register_and_authorize(peer_b_pk, AclScope::RootPen)
        .await
        .unwrap();
    let closer_b = Arc::new(RecordingConnCloser::default());
    let _conn_b = acl
        .register_and_authorize_connection(
            peer_b_pk,
            Arc::clone(&closer_b) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();

    // 1. replace_verified_authority_state kicks peer_a without invoking on_external_entries.
    let revoke_a = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: peer_a_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_a_pk,
        }),
    }
    .sign(&peer_a_sk)
    .unwrap();
    state.apply_entry(revoke_a, None).unwrap();

    let mut rev_rx = acl.subscribe_state_rev();
    let rev_before = *rev_rx.borrow_and_update();
    acl.replace_verified_authority_state(state.clone(), BTreeMap::new())
        .await
        .expect("verified replacement state must apply cleanly");
    assert_eq!(*rev_rx.borrow_and_update(), rev_before + 1);
    assert!(sess_a.token().is_cancelled());
    assert_eq!(closer_a.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert!(!sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), None);
    assert!(
        forwarded_entries.lock().unwrap().is_empty(),
        "daemon-pushed replace_verified_authority_state must not echo back to external hook"
    );

    // 2. Rollback to prev_state (older head_seq) MUST be rejected.
    let rollback_err = acl
        .replace_verified_authority_state(prev_state, BTreeMap::new())
        .await
        .expect_err("rollback to older head_seq must be rejected");
    assert!(
        rollback_err.to_string().contains("rollback"),
        "unexpected rollback error: {rollback_err}"
    );

    // 3. Peer gossip entry revoking peer_b IS forwarded to on_external_entries hook.
    let revoke_b = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: peer_b_pk,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
            device_pubkey: peer_b_pk,
        }),
    }
    .sign(&peer_b_sk)
    .unwrap();
    let gossip_cbor = revoke_b.to_canonical_cbor().unwrap();
    let applied = acl
        .ingest_peer_gossip_cbor(&[gossip_cbor])
        .await
        .expect("gossip entry must apply cleanly");
    assert_eq!(applied, 1);
    assert!(sess_b.token().is_cancelled());
    assert_eq!(closer_b.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert_eq!(forwarded_entries.lock().unwrap().len(), 1);
    assert_eq!(
        forwarded_entries.lock().unwrap()[0].body.seq,
        revoke_b.body.seq
    );

    // 4. fail_closed_unverified_state immediately quarantines, clears certs, cancels host sessions.
    let host_sess = acl
        .register_and_authorize(host_pk, AclScope::RootPen)
        .await
        .unwrap();
    let host_closer = Arc::new(RecordingConnCloser::default());
    let _host_conn = acl
        .register_and_authorize_connection(
            host_pk,
            Arc::clone(&host_closer) as Arc<dyn ConnectionCloser>,
        )
        .await
        .unwrap();
    let self_revoked_tok = acl.self_revoked_token();
    let rev_before_fc = *rev_rx.borrow_and_update();

    acl.fail_closed_unverified_state("unverified daemon snapshot");

    assert!(acl.is_unverified_fail_closed());
    assert!(
        !acl.is_self_revoked(),
        "fail_closed_unverified_state must not set self_revoked so cached ACME disk certs are preserved"
    );
    assert!(self_revoked_tok.is_cancelled());
    assert!(cert_resolver.is_empty());
    assert!(host_sess.token().is_cancelled());
    assert_eq!(host_closer.closed_code(), Some(HOSTD_CLOSE_CODE_REVOKED));
    assert_eq!(*rev_rx.borrow_and_update(), rev_before_fc + 1);
    assert!(
        acl.register_and_authorize(host_pk, AclScope::RootPen)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_same_epoch_unfreeze_and_stays_frozen() {
    use std::collections::BTreeMap;

    use hogman_dag::DagError;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (_group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let base_state = AuthorityState::from_genesis(genesis).unwrap();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();
    let peer_c_sk = Ed25519SecretKey::generate().unwrap();

    // Two conflicting owner-signed entries at (owner_epoch=1, seq=2).
    let entry_2a = make_unit_test_add_device(&base_state, &owner_sk, &gmk, &peer_a_sk);
    let entry_2b = make_unit_test_add_device(&base_state, &owner_sk, &gmk, &peer_b_sk);

    let mut unfrozen_longer = base_state.clone();
    unfrozen_longer.apply_entry(entry_2a.clone(), None).unwrap();
    let entry_3a = make_unit_test_add_device(&unfrozen_longer, &owner_sk, &gmk, &peer_c_sk);
    unfrozen_longer.apply_entry(entry_3a, None).unwrap();
    assert!(!unfrozen_longer.is_frozen());
    assert_eq!(unfrozen_longer.owner_epoch(), 1);
    assert_eq!(unfrozen_longer.head_seq(), 3);

    // Freeze the AclController at (owner_epoch=1, seq=2) by applying 2a then conflicting 2b.
    let acl = AclController::new(base_state, host_pk, Some(host_sk)).unwrap();
    acl.apply_log_entry(entry_2a, None).await.unwrap();
    let eq_err = acl
        .apply_log_entry(entry_2b, None)
        .await
        .expect_err("conflicting same-epoch entry must trigger equivocation freeze");
    assert!(matches!(
        eq_err,
        HostdError::Dag(DagError::Equivocation { .. })
    ));
    assert!(acl.is_frozen().await);

    // Replacing with an unfrozen same-epoch state MUST be rejected and keep controller frozen!
    let replace_err = acl
        .replace_verified_authority_state(unfrozen_longer, BTreeMap::new())
        .await
        .expect_err("frozen AclController must reject same-epoch unfrozen replacement");
    assert!(
        matches!(
            replace_err,
            HostdError::Dag(DagError::Equivocation {
                owner_epoch: 1,
                seq: 2
            })
        ),
        "unexpected error: {replace_err:?}"
    );
    assert!(acl.is_frozen().await, "controller must remain frozen");
    assert_eq!(acl.head_seq().await, 2);
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_longer_same_epoch_equivocating_fork() {
    use std::collections::BTreeMap;

    use hogman_dag::{
        GrantId, IssueCertGrantOp, PROTOCOL_VERSION, RevokeGrantOp, SetDeviceHostOp, SigAlg,
        UnsignedLogEntry, sign_acme_root_grant,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let other_host_sk = Ed25519SecretKey::generate().unwrap();
    let other_host_pk = other_host_sk.public_key();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let mut common = AuthorityState::from_genesis(genesis).unwrap();
    // seq=2: add other_host_pk
    let add_other = make_unit_test_add_device(&common, &owner_sk, &gmk, &other_host_sk);
    common.apply_entry(add_other, None).unwrap();
    // seq=3: promote other_host_pk to host
    let promote_other = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: common.head_seq() + 1,
        prev_hash: common.head_hash(),
        owner_epoch: common.owner_epoch(),
        recovery_epoch: common.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: other_host_pk,
            is_host: true,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    common.apply_entry(promote_other, None).unwrap();
    // seq=4: issue a CertGrant
    let grant_id = GrantId([0x77; 16]);
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 86_400;
    let issue_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: common.head_seq() + 1,
        prev_hash: common.head_hash(),
        owner_epoch: common.owner_epoch(),
        recovery_epoch: common.recovery_epoch(),
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::IssueCertGrant(IssueCertGrantOp {
            grant_id,
            host_pubkey: host_pk,
            expires_at_unix: exp,
            ns1_grant_sig: sign_acme_root_grant(&owner_sk, &group_id, 1, &grant_id, &host_pk, exp),
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    common.apply_entry(issue_grant, None).unwrap();
    assert_eq!(common.head_seq(), 4);

    // Case A: Canonical state has seq=5 RevokeGrant; longer fork has seq=5', 6' dropping RevokeGrant!
    let mut state_revoke_grant = common.clone();
    let revoke_grant = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: state_revoke_grant.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::RevokeGrant(RevokeGrantOp { grant_id }),
    }
    .sign(&owner_sk)
    .unwrap();
    state_revoke_grant.apply_entry(revoke_grant, None).unwrap();
    assert_eq!(state_revoke_grant.head_seq(), 5);

    let mut longer_fork = common.clone();
    let fork_dev1 = Ed25519SecretKey::generate().unwrap();
    let fork_dev2 = Ed25519SecretKey::generate().unwrap();
    let e5_prime = make_unit_test_add_device(&longer_fork, &owner_sk, &gmk, &fork_dev1);
    longer_fork.apply_entry(e5_prime, None).unwrap();
    let e6_prime = make_unit_test_add_device(&longer_fork, &owner_sk, &gmk, &fork_dev2);
    longer_fork.apply_entry(e6_prime, None).unwrap();
    assert_eq!(longer_fork.head_seq(), 6);

    let acl_a = AclController::new(state_revoke_grant, host_pk, Some(host_sk.clone())).unwrap();
    assert!(
        acl_a
            .replace_verified_authority_state(longer_fork.clone(), BTreeMap::new())
            .await
            .is_err(),
        "longer same-epoch fork dropping RevokeGrant must be rejected"
    );
    assert_eq!(acl_a.head_seq().await, 5);

    // Case B: Canonical state has seq=5 SetDeviceHost(other_host, false) (no revoked_grants or
    // revoked_pubkeys change!); longer fork seq=5', 6' with different hash at seq=5 MUST STILL
    // be rejected by entry_hash(5) continuity check!
    let mut state_demote = common;
    let demote_other = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 5,
        prev_hash: state_demote.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: other_host_pk,
            is_host: false,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state_demote.apply_entry(demote_other, None).unwrap();

    let acl_b = AclController::new(state_demote, host_pk, Some(host_sk)).unwrap();
    assert!(
        acl_b
            .replace_verified_authority_state(longer_fork, BTreeMap::new())
            .await
            .is_err(),
        "longer same-epoch fork diverging from seq=5 SetDeviceHost(false) hash must be rejected"
    );
    assert_eq!(acl_b.head_seq().await, 5);
}

#[tokio::test]
async fn replace_verified_authority_state_rejects_resurrection_after_fail_closed_stop_or_quarantine()
 {
    use std::collections::BTreeMap;

    use hogman_dag::{PROTOCOL_VERSION, SetDeviceHostOp, SigAlg, UnsignedLogEntry};

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let state1 = AuthorityState::from_genesis(genesis).unwrap();
    let mut state2 = state1.clone();
    let add_peer = make_unit_test_add_device(&state2, &owner_sk, &gmk, &peer_sk);
    state2.apply_entry(add_peer, None).unwrap();

    // 1. After fail_closed_unverified_state -> replacement MUST fail closed.
    let acl_unverified =
        AclController::new(state1.clone(), host_pk, Some(host_sk.clone())).unwrap();
    acl_unverified.fail_closed_unverified_state("unverified snapshot");
    assert!(acl_unverified.is_unverified_fail_closed());
    assert!(!acl_unverified.is_self_revoked());
    assert!(matches!(
        acl_unverified
            .replace_verified_authority_state(state2.clone(), BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert_eq!(acl_unverified.head_seq().await, 1);

    // 2. After mark_stopped -> replacement MUST fail closed.
    let acl_stopped = AclController::new(state1.clone(), host_pk, Some(host_sk.clone())).unwrap();
    acl_stopped.mark_stopped();
    assert!(acl_stopped.is_stopped());
    assert!(!acl_stopped.is_self_revoked());
    assert!(matches!(
        acl_stopped
            .replace_verified_authority_state(state2.clone(), BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert_eq!(acl_stopped.head_seq().await, 1);

    // 3. After true self-revocation (SetDeviceHost(false)) -> replacement MUST fail closed.
    let acl_revoked = AclController::new(state1.clone(), host_pk, Some(host_sk)).unwrap();
    let demote_self = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 2,
        prev_hash: state1.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: host_pk,
            is_host: false,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    let mut state_after_demote = state1;
    state_after_demote
        .apply_entry(demote_self.clone(), None)
        .unwrap();
    acl_revoked
        .apply_log_entry(demote_self, None)
        .await
        .unwrap();
    assert!(acl_revoked.is_self_revoked());

    let re_promote = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: 3,
        prev_hash: state_after_demote.head_hash(),
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SetDeviceHost(SetDeviceHostOp {
            device_pubkey: host_pk,
            is_host: true,
        }),
    }
    .sign(&owner_sk)
    .unwrap();
    state_after_demote.apply_entry(re_promote, None).unwrap();

    assert!(matches!(
        acl_revoked
            .replace_verified_authority_state(state_after_demote, BTreeMap::new())
            .await,
        Err(HostdError::Forbidden(_))
    ));
    assert!(acl_revoked.is_self_revoked());
    assert_eq!(acl_revoked.head_seq().await, 2);
}

#[tokio::test]
async fn ingest_log_batch_forwards_equivocating_entry_to_on_external_entries() {
    use hogman_dag::DagError;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (_group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let base_state = AuthorityState::from_genesis(genesis).unwrap();
    let peer_a_sk = Ed25519SecretKey::generate().unwrap();
    let peer_b_sk = Ed25519SecretKey::generate().unwrap();

    // Two conflicting owner-signed entries at (owner_epoch=1, seq=2).
    let entry_2a = make_unit_test_add_device(&base_state, &owner_sk, &gmk, &peer_a_sk);
    let entry_2b = make_unit_test_add_device(&base_state, &owner_sk, &gmk, &peer_b_sk);
    let expected_hash = entry_2b.entry_hash().unwrap();

    let mut state = base_state;
    state.apply_entry(entry_2a, None).unwrap();

    let acl = AclController::new(state, host_pk, Some(host_sk)).unwrap();
    let forwarded: Arc<std::sync::Mutex<Vec<SignedLogEntry>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let forwarded_clone = Arc::clone(&forwarded);
    acl.set_on_external_entries_hook(Some(Arc::new(move |entries| {
        forwarded_clone.lock().unwrap().extend(entries);
    })));

    let err = acl
        .ingest_log_batch(vec![(entry_2b, None)])
        .await
        .expect_err("equivocating entry must return DagError::Equivocation");
    assert!(matches!(
        err,
        HostdError::Dag(DagError::Equivocation {
            owner_epoch: 1,
            seq: 2
        })
    ));
    assert!(acl.is_frozen().await);

    let captured = forwarded.lock().unwrap();
    assert_eq!(
        captured.len(),
        1,
        "ingest_log_batch MUST forward conflicting equivocating entry to on_external_entries"
    );
    assert_eq!(captured[0].body.seq, 2);
    assert_eq!(captured[0].entry_hash().unwrap(), expected_hash);
}

#[cfg(unix)]
#[test]
fn cc10_authority_log_loader_rejects_group_world_or_exec_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (_, _, _, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let state = AuthorityState::from_genesis(genesis).unwrap();
    let genesis_hash = state.genesis_hash();
    let genesis_pk_owner = state.genesis_pk_owner();
    let tmp = std::env::temp_dir().join(format!(
        "hm-acl-perms-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let log_path = tmp.join("authority.json");
    save_authority_state_to_file(&log_path, &state).unwrap();

    // 0644 and 0700 both violate (mode & 0o7177) == 0 and must fail closed.
    for bad_mode in [0o644u32, 0o640, 0o700] {
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            load_authority_log_from_file_with_pin(&log_path, &genesis_hash, &genesis_pk_owner, 1)
                .is_err(),
            "authority log with mode {:04o} must fail closed",
            bad_mode
        );
    }

    // 0600 reloads cleanly.
    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        load_authority_log_from_file_with_pin(&log_path, &genesis_hash, &genesis_pk_owner, 1)
            .is_ok()
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn cc08_registry_watch_enforces_sse_connect_and_idle_read_timeouts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let host_pk = host_sk.public_key();
    let (_, _, _, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let state = AuthorityState::from_genesis(genesis).unwrap();
    let acl = Arc::new(AclController::new(state, host_pk, Some(host_sk)).unwrap());
    let freshness = Arc::new(RegistryWatchFreshness::with_thresholds(
        Duration::from_secs(60),
        Duration::from_millis(10),
    ));

    // Mock TCP server:
    // - Connection 1: stalls without sending response headers (triggers sse_connect_timeout).
    // - Connection 2: sends 200 text/event-stream headers then goes completely silent
    //   (triggers sse_idle_timeout).
    // - Connection 3: sends 200 text/event-stream + keepalive comment -> marks connected/synced.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = Arc::clone(&conn_count);
    let srv_cancel = CancellationToken::new();
    let srv_cancel_bg = srv_cancel.clone();

    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break };
                    let idx = conn_count_srv.fetch_add(1, Ordering::SeqCst);
                    let cancel_conn = srv_cancel_bg.clone();
                    tokio::spawn(async move {
                        match idx {
                            0 => {
                                // Stall forever without writing HTTP response headers.
                                cancel_conn.cancelled().await;
                            }
                            1 => {
                                // Send SSE headers then hang silently to trigger idle timeout.
                                let _ = sock.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                                ).await;
                                cancel_conn.cancelled().await;
                            }
                            _ => {
                                let _ = sock.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n: ok\n\r\n",
                                ).await;
                                cancel_conn.cancelled().await;
                            }
                        }
                    });
                }
            }
        }
    });

    let watch_cfg = crate::config::RegistryWatchConfig {
        registry_url: url::Url::parse(&format!("http://{addr}")).unwrap(),
        initial_backoff_ms: 100,
        max_backoff_ms: 1_000,
        allow_insecure_http: true,
    };
    let http_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let watch_cancel = CancellationToken::new();
    let handle = super::registry_watch::spawn_registry_watch_loop_with_freshness_and_timeouts(
        Arc::clone(&acl),
        watch_cfg,
        http_client,
        Arc::clone(&freshness),
        Duration::from_millis(120),
        Duration::from_millis(120),
        watch_cancel.clone(),
    );

    // Wait until the loop has timed out connection 1 (connect), timed out connection 2 (idle),
    // and connected to connection 3.
    let reached_third = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if conn_count.load(Ordering::SeqCst) >= 3 && !freshness.is_stale() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        reached_third.is_ok(),
        "expected SSE loop to recover past connect and idle timeouts to conn #3 (count={}, warn_count={})",
        conn_count.load(Ordering::SeqCst),
        freshness.warn_count()
    );
    assert!(
        freshness.warn_count() >= 2,
        "expected disconnect warnings for both connect timeout and idle timeout, got {}",
        freshness.warn_count()
    );

    watch_cancel.cancel();
    srv_cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    let _ = srv_task.await;
}

#[test]
fn pin_and_persistence_scale_beyond_2000_revocations_across_epochs_with_d106_intact() {
    use hogman_dag::{
        DirectorySnapshot, EmitCheckpointOp, Gmk, GrantId, PROTOCOL_VERSION, RotateOwnerOp,
        SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory,
        sign_acme_owner_rotate, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec, _gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let genesis_hash = genesis.entry_hash().unwrap();
    let genesis_pk_owner = owner_sk.public_key();

    let base_state = AuthorityState::from_genesis(genesis.clone()).unwrap();

    // Epoch 1: build a verified checkpoint with 1,200 revoked device keys and 100 revoked grants
    // (~85 KiB compact JSON — already exceeding the former 64 KiB pin cap).
    let mut epoch1_revoked_pks = BTreeSet::new();
    for i in 0u32..1_200 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed[4] = 0xE1;
        epoch1_revoked_pks.insert(Ed25519SecretKey::from_bytes(seed).public_key());
    }
    let mut epoch1_revoked_grants = BTreeSet::new();
    for i in 0u32..100 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_le_bytes());
        gid_bytes[4] = 0xA1;
        epoch1_revoked_grants.insert(GrantId(gid_bytes));
    }

    let mut cp_blob_e1 = base_state.build_checkpoint_blob().unwrap();
    // Simulate a compacted checkpoint after 1,499 historical add/revoke operations (non-contiguous
    // from genesis seq=1, matching real compacted Layer-0 logs).
    cp_blob_e1.seq = 1_500;
    cp_blob_e1.prev_hash = EntryHash([0x11; 32]);
    cp_blob_e1.revoked_pubkeys = epoch1_revoked_pks.clone();
    cp_blob_e1.revoked_grants = epoch1_revoked_grants.clone();
    let cp_entry_e1 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: cp_blob_e1.seq,
        prev_hash: cp_blob_e1.prev_hash,
        owner_epoch: 1,
        recovery_epoch: 1,
        author: owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob_e1.blob_hash().unwrap(),
        }),
    }
    .sign(&owner_sk)
    .unwrap();

    let state_e1 = AuthorityState::from_spine_and_checkpoint_with_pin(
        std::slice::from_ref(&genesis),
        Some(&cp_entry_e1),
        Some(&cp_blob_e1),
        &genesis_hash,
        &genesis_pk_owner,
        1,
        &[],
    )
    .unwrap();
    assert_eq!(state_e1.revoked_pubkeys().len(), 1_200);
    assert_eq!(state_e1.revoked_grants().len(), 100);

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("hm-pin-2000-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let log_path = tmp_dir.join("authority.json");
    let pin_path = authority_pin_path_for_log(&log_path);

    // Persist epoch-1 state (already > 64 KiB pin file!) and verify reload.
    save_authority_state_to_file(&log_path, &state_e1).expect("epoch-1 save with 1,200 revocations");
    let e1_pin_bytes = std::fs::read(&pin_path).unwrap();
    assert!(
        e1_pin_bytes.len() > 64 * 1024,
        "epoch-1 pin must exceed old 64 KiB cap (got {} bytes)",
        e1_pin_bytes.len()
    );
    assert!(
        !e1_pin_bytes.contains(&b'\n'),
        "companion pin file must be serialized as compact JSON"
    );
    let (reloaded_e1, _, obs_e1) = load_authority_log_from_file_with_pin(
        &log_path,
        &genesis_hash,
        &genesis_pk_owner,
        1,
    )
    .expect("epoch-1 reload must succeed");
    assert_eq!(obs_e1, 1);
    assert_eq!(reloaded_e1.revoked_pubkeys().len(), 1_200);

    // Epoch 2: RotateOwner (owner_epoch 1 -> 2), then emit a checkpoint adding 1,000 more revoked
    // devices and 50 more revoked grants (total 2,200 revoked devices + 150 revoked grants).
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let next_gmk_epoch = reloaded_e1.gmk_epoch() + 1;
    let rot_seq = reloaded_e1.head_seq() + 1;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let rot_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: rot_seq,
        prev_hash: reloaded_e1.head_hash(),
        owner_epoch: 2,
        recovery_epoch: 1,
        author: rec.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: 2,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit: compute_key_commit(&group_id, 2, next_gmk_epoch, &new_gmk),
            recovery_wrap: wrap_gmk(
                &new_gmk,
                &rec.ek_recovery,
                &group_id,
                2,
                next_gmk_epoch,
                &rec.pk_recovery,
            )
            .unwrap(),
            directory: encrypt_directory(
                &new_gmk,
                &group_id,
                rot_seq,
                2,
                next_gmk_epoch,
                &new_owner_sk.public_key(),
                &DirectorySnapshot::default(),
            )
            .unwrap(),
            ns1_rotate_sig: sign_acme_owner_rotate(
                &rec.sk_recovery,
                &group_id,
                2,
                &new_owner_sk.public_key(),
            ),
            freshness_attestation: hogman_dag::sign_epoch_freshness_attestation(
                &rec.sk_recovery,
                group_id,
                2,
                1,
                reloaded_e1.head_seq(),
                *reloaded_e1.head_hash().as_bytes(),
                now_unix - 60,
            )
            .unwrap(),
            owner_ek_hash: None,
        })),
    }
    .sign(&rec.sk_recovery)
    .unwrap();

    let mut state_e2 = reloaded_e1.clone();
    state_e2.apply_entry(rot_entry.clone(), None).unwrap();

    let mut all_revoked_pks = epoch1_revoked_pks.clone();
    for i in 0u32..1_000 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed[4] = 0xE2;
        all_revoked_pks.insert(Ed25519SecretKey::from_bytes(seed).public_key());
    }
    let mut all_revoked_grants = epoch1_revoked_grants.clone();
    for i in 0u32..50 {
        let mut gid_bytes = [0u8; 16];
        gid_bytes[..4].copy_from_slice(&i.to_le_bytes());
        gid_bytes[4] = 0xA2;
        all_revoked_grants.insert(GrantId(gid_bytes));
    }

    let mut cp_blob_e2 = state_e2.build_checkpoint_blob().unwrap();
    cp_blob_e2.seq = 3_000;
    cp_blob_e2.prev_hash = EntryHash([0x22; 32]);
    cp_blob_e2.revoked_pubkeys = all_revoked_pks.clone();
    cp_blob_e2.revoked_grants = all_revoked_grants.clone();
    let cp_entry_e2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: cp_blob_e2.seq,
        prev_hash: cp_blob_e2.prev_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: cp_blob_e2.blob_hash().unwrap(),
        }),
    }
    .sign(&new_owner_sk)
    .unwrap();

    let final_state = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis.clone(), rot_entry.clone()],
        Some(&cp_entry_e2),
        Some(&cp_blob_e2),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();
    assert_eq!(final_state.revoked_pubkeys().len(), 2_200);
    assert_eq!(final_state.revoked_grants().len(), 150);

    // Verify D-106 cross-epoch subset check passes against the persisted epoch-1 pin.
    let loaded_e1_pin = load_authority_pin_file(&log_path)
        .unwrap()
        .expect("epoch-1 pin exists");
    verify_state_against_pin(&final_state, &loaded_e1_pin)
        .expect("D-106 cross-epoch subset check must pass when all revocations are retained");

    // Persist epoch-2 state with 2,200 revoked keys + 150 revoked grants and reload cleanly.
    save_authority_state_to_file(&log_path, &final_state)
        .expect("epoch-2 save with 2,200+ revocations must succeed");
    let e2_pin_bytes = std::fs::read(&pin_path).unwrap();
    assert!(
        e2_pin_bytes.len() > 140 * 1024 && (e2_pin_bytes.len() as u64) <= MAX_AUTHORITY_PIN_FILE_BYTES,
        "unexpected compact pin size: {} bytes",
        e2_pin_bytes.len()
    );
    assert!(
        !e2_pin_bytes.contains(&b'\n'),
        "epoch-2 companion pin file must remain compact JSON"
    );

    let (reloaded_e2, _, obs_e2) = load_authority_log_from_file_with_pin(
        &log_path,
        &genesis_hash,
        &genesis_pk_owner,
        1,
    )
    .expect("epoch-2 reload must succeed");
    assert_eq!(obs_e2, 2);
    assert_eq!(reloaded_e2.revoked_pubkeys(), &all_revoked_pks);
    assert_eq!(reloaded_e2.revoked_grants(), &all_revoked_grants);

    // D-106 negative check: dropping even ONE epoch-1 revoked device across epochs MUST fail closed!
    let mut dropped_pks = all_revoked_pks.clone();
    let victim_e1_pk = *epoch1_revoked_pks.first().unwrap();
    assert!(dropped_pks.remove(&victim_e1_pk));
    let mut bad_blob = state_e2.build_checkpoint_blob().unwrap();
    bad_blob.seq = 3_000;
    bad_blob.prev_hash = EntryHash([0x33; 32]);
    bad_blob.revoked_pubkeys = dropped_pks;
    bad_blob.revoked_grants = all_revoked_grants;
    let bad_cp_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: bad_blob.seq,
        prev_hash: bad_blob.prev_hash,
        owner_epoch: 2,
        recovery_epoch: 1,
        author: new_owner_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::EmitCheckpoint(EmitCheckpointOp {
            checkpoint_blob_hash: bad_blob.blob_hash().unwrap(),
        }),
    }
    .sign(&new_owner_sk)
    .unwrap();
    let bad_state = AuthorityState::from_spine_and_checkpoint_with_pin(
        &[genesis, rot_entry],
        Some(&bad_cp_entry),
        Some(&bad_blob),
        &genesis_hash,
        &genesis_pk_owner,
        2,
        &[],
    )
    .unwrap();
    assert!(
        verify_state_against_pin(&bad_state, &loaded_e1_pin).is_err(),
        "D-106 MUST reject dropping any revoked device across epochs"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn save_authority_log_atomic_validates_pin_size_before_first_write() {
    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let (_group_id, _rec, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);
    let genesis_hash = genesis.entry_hash().unwrap();
    let genesis_pk_owner = owner_sk.public_key();

    let mut state = AuthorityState::from_genesis(genesis).unwrap();

    let mut rnd = [0u8; 6];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd).unwrap();
    let tmp_dir = std::env::temp_dir().join(format!("hm-pin-prerename-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let log_path = tmp_dir.join("authority.json");
    let pin_path = authority_pin_path_for_log(&log_path);

    // Persist initial seq=1 state cleanly.
    save_authority_state_to_file(&log_path, &state).unwrap();
    let orig_log = std::fs::read(&log_path).unwrap();
    let orig_pin = std::fs::read(&pin_path).unwrap();

    // Advance state to seq=2 and fabricate an oversized persisted candidate whose companion pin
    // exceeds MAX_AUTHORITY_PIN_FILE_BYTES (4 MiB -> > ~62,000 64-hex pubkeys).
    let peer = Ed25519SecretKey::generate().unwrap();
    let add = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer);
    state.apply_entry(add, None).unwrap();

    let mut oversized = super::persistence::build_persisted_authority_log(
        &state,
        &std::collections::BTreeMap::new(),
        1,
    )
    .unwrap();
    for i in 0u32..65_000 {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        raw[4] = 0x5A;
        oversized
            .revoked_pubkeys
            .insert(hogman_dag::Ed25519PublicKey(raw));
    }

    let err = save_authority_log_atomic(&log_path, &oversized)
        .expect_err("oversized pin must fail before writing log");
    assert!(
        err.to_string().contains("exceeds maximum allowed size"),
        "unexpected error: {err}"
    );

    // Crucial Sec P2-3 invariant: NEITHER log nor pin was modified on disk!
    assert_eq!(
        std::fs::read(&log_path).unwrap(),
        orig_log,
        "authority log on disk MUST NOT advance when companion pin fails size validation"
    );
    assert_eq!(
        std::fs::read(&pin_path).unwrap(),
        orig_pin,
        "companion pin on disk MUST remain unchanged"
    );

    // Reloading still yields the consistent seq=1 state.
    let (reloaded, _, _) = load_authority_log_from_file_with_pin(
        &log_path,
        &genesis_hash,
        &genesis_pk_owner,
        1,
    )
    .unwrap();
    assert_eq!(reloaded.head_seq(), 1);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn peer_identities_update_prune_on_revoke_and_clear_on_rotate_owner_and_stop() {
    use std::collections::BTreeSet;

    use super::{PeerIdentityMap, PeerIdentityView};
    use hogman_dag::{
        DirectorySnapshot, Ed25519PublicKey, Gmk, PROTOCOL_VERSION, RotateOwnerOp, SigAlg,
        UnsignedLogEntry, WrapAlg, compute_key_commit, encrypt_directory, sign_acme_owner_rotate,
        sign_epoch_freshness_attestation, wrap_gmk,
    };

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let host_sk = Ed25519SecretKey::generate().unwrap();
    let peer_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec_bundle, gmk, genesis) = make_unit_test_genesis(&owner_sk, &host_sk);

    let mut state = AuthorityState::from_genesis(genesis).unwrap();
    let add_peer = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer_sk);
    state.apply_entry(add_peer, None).unwrap();

    let acl = AclController::new(state.clone(), host_sk.public_key(), Some(host_sk)).unwrap();
    assert!(acl.peer_identity(&peer_sk.public_key()).is_none());

    // 1. update_peer_identities filters out unknown/invalid entries and keeps valid active ones.
    let mut map: PeerIdentityMap = std::collections::HashMap::new();
    let mid_host = [0x11; 16];
    let mid_peer = [0x22; 16];
    map.insert(
        acl.host_pubkey(),
        PeerIdentityView {
            handle: "owner".to_owned(),
            member_id: mid_host,
        },
    );
    map.insert(
        peer_sk.public_key(),
        PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: mid_peer,
        },
    );
    // Stranger not in active_devices must be filtered out fail-closed.
    let stranger = Ed25519SecretKey::generate().unwrap().public_key();
    map.insert(
        stranger,
        PeerIdentityView {
            handle: "stranger".to_owned(),
            member_id: [0x33; 16],
        },
    );
    acl.update_peer_identities(map).await;

    assert_eq!(
        acl.peer_identity(&peer_sk.public_key()),
        Some(PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: mid_peer,
        })
    );
    assert!(acl.peer_identity(&stranger).is_none());

    // 2. Gossip/direct-push revoke immediately prunes the kicked peer while keeping host.
    let peer2_sk = Ed25519SecretKey::generate().unwrap();
    let add_peer2 = make_unit_test_add_device(&state, &owner_sk, &gmk, &peer2_sk);
    acl.apply_log_entry(add_peer2.clone(), None).await.unwrap();
    state.apply_entry(add_peer2, None).unwrap();

    let mut map2: PeerIdentityMap = std::collections::HashMap::new();
    map2.insert(
        acl.host_pubkey(),
        PeerIdentityView {
            handle: "owner".to_owned(),
            member_id: mid_host,
        },
    );
    map2.insert(
        peer_sk.public_key(),
        PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: mid_peer,
        },
    );
    map2.insert(
        peer2_sk.public_key(),
        PeerIdentityView {
            handle: "bob".to_owned(),
            member_id: [0x44; 16],
        },
    );
    acl.update_peer_identities(map2).await;
    assert!(acl.peer_identity(&peer2_sk.public_key()).is_some());

    let revoke_peer2 = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: state.head_seq() + 1,
        prev_hash: state.head_hash(),
        owner_epoch: state.owner_epoch(),
        recovery_epoch: state.recovery_epoch(),
        author: peer2_sk.public_key(),
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: None,
        op: LogOp::SelfRevokeDevice(hogman_dag::SelfRevokeDeviceOp {
            device_pubkey: peer2_sk.public_key(),
        }),
    }
    .sign(&peer2_sk)
    .unwrap();
    acl.apply_log_entry(revoke_peer2.clone(), None).await.unwrap();
    state.apply_entry(revoke_peer2, None).unwrap();
    assert!(
        acl.peer_identity(&peer2_sk.public_key()).is_none(),
        "revoked peer MUST be pruned immediately from peer_identities"
    );
    assert!(
        acl.peer_identity(&peer_sk.public_key()).is_some(),
        "surviving peer identity must remain present after sibling revoke"
    );

    // 3. Explicit RotateOwner via gossip/apply MUST clear peer_identities completely!
    let new_owner_sk = Ed25519SecretKey::generate().unwrap();
    let new_gmk = Gmk::generate().unwrap();
    let next_owner_epoch = state.owner_epoch() + 1;
    let next_gmk_epoch = state.gmk_epoch() + 1;
    let next_seq = state.head_seq() + 1;
    let rec_wrap = wrap_gmk(
        &new_gmk,
        &rec_bundle.ek_recovery,
        &group_id,
        next_owner_epoch,
        next_gmk_epoch,
        &rec_bundle.pk_recovery,
    )
    .unwrap();
    let key_commit = compute_key_commit(&group_id, next_owner_epoch, next_gmk_epoch, &new_gmk);
    let enc_dir = encrypt_directory(
        &new_gmk,
        &group_id,
        next_owner_epoch,
        next_gmk_epoch,
        next_seq,
        &new_owner_sk.public_key(),
        &DirectorySnapshot::default(),
    )
    .unwrap();
    let ns1_rotate_sig = sign_acme_owner_rotate(
        &rec_bundle.sk_recovery,
        &group_id,
        next_owner_epoch,
        &new_owner_sk.public_key(),
    );
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let freshness_attestation = sign_epoch_freshness_attestation(
        &rec_bundle.sk_recovery,
        group_id,
        next_owner_epoch,
        state.recovery_epoch(),
        state.head_seq(),
        *state.head_hash().as_bytes(),
        now_unix - 60,
    )
    .unwrap();
    let rotate_entry = UnsignedLogEntry {
        protocol_version: PROTOCOL_VERSION,
        group_id,
        seq: next_seq,
        prev_hash: state.head_hash(),
        owner_epoch: next_owner_epoch,
        recovery_epoch: state.recovery_epoch(),
        author: rec_bundle.pk_recovery,
        co_signer: None,
        sig_alg: SigAlg::Ed25519,
        wrap_alg: Some(WrapAlg::X25519MlKem768),
        op: LogOp::RotateOwner(Box::new(RotateOwnerOp {
            new_owner_epoch: next_owner_epoch,
            pk_owner_new: new_owner_sk.public_key(),
            pk_owner_new_alg: SigAlg::Ed25519,
            revoked_device_pubkeys: BTreeSet::new(),
            gmk_epoch: next_gmk_epoch,
            key_commit,
            recovery_wrap: rec_wrap,
            directory: enc_dir,
            ns1_rotate_sig,
            freshness_attestation,
            owner_ek_hash: None,
        })),
    }
    .sign(&rec_bundle.sk_recovery)
    .unwrap();
    let gossip_cbor = rotate_entry.to_canonical_cbor().unwrap();
    acl.ingest_peer_gossip_cbor(&[gossip_cbor]).await.unwrap();
    assert!(
        acl.peer_identities_snapshot().is_empty(),
        "RotateOwner via gossip MUST clear peer_identities completely to empty"
    );
    assert!(acl.peer_identity(&peer_sk.public_key()).is_none());

    // 4. mark_stopped clears peer_identities fail-closed.
    let mut map3: PeerIdentityMap = std::collections::HashMap::new();
    let peer_pk: Ed25519PublicKey = peer_sk.public_key();
    map3.insert(
        peer_pk,
        PeerIdentityView {
            handle: "alice-new".to_owned(),
            member_id: mid_peer,
        },
    );
    acl.update_peer_identities(map3).await;
    assert!(acl.peer_identity(&peer_pk).is_some());
    acl.mark_stopped();
    assert!(acl.peer_identities_snapshot().is_empty());
    assert!(acl.peer_identity(&peer_pk).is_none());
}
