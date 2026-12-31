//! Surface-Area Lockfile for `hogman-daemon` (Playbook Step 3, `AGENTS.md` Rule 2).
//!
//! Pins:
//! 1. Compiler-enforced exhaustive `match` (NEVER `_ =>`) + wire `"op"` round-trip inventory over
//!    every [`DaemonIpcRequest`] variant.
//! 2. Exact-set (`==`) inventory of every daemon inbound listener bind site across
//!    `crates/hogman-daemon/src/**`, classifying loopback TCP/UDP, owner-only UDS/named-pipe, and
//!    the single per-pen wildcard QUIC endpoint entry point (`endpoint_mgr.activate_pen`), and
//!    failing closed on any addition, removal, or forbidden wildcard bind.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hogman_dag::StreamProto;
use hogman_dag::test_support::source_audit::{
    collect_prod_rs_files, prod_source_without_comments, workspace_root_if_available,
};

use crate::daemon::{DaemonIpcRequest, EventsConsumer};

/// Exhaustive compile-time lock on [`DaemonIpcRequest`] (NEVER add `_ =>`).
fn daemon_ipc_request_op(req: &DaemonIpcRequest) -> &'static str {
    match req {
        DaemonIpcRequest::StreamListen { .. } => "stream_listen",
        DaemonIpcRequest::StreamDial { .. } => "stream_dial",
        DaemonIpcRequest::StreamList { .. } => "stream_list",
        DaemonIpcRequest::ListConnects { .. } => "list_connects",
        DaemonIpcRequest::ReloadStreams { .. } => "reload_streams",
        DaemonIpcRequest::ReloadConnects { .. } => "reload_connects",
        DaemonIpcRequest::ValidatePenConfig { .. } => "validate_pen_config",
        DaemonIpcRequest::ReloadPenConfig { .. } => "reload_pen_config",
        DaemonIpcRequest::Events { .. } => "events",
        DaemonIpcRequest::EphemeralStreamListen { .. } => "ephemeral_stream_listen",
        DaemonIpcRequest::EphemeralStreamAccept { .. } => "ephemeral_stream_accept",
        DaemonIpcRequest::EphemeralStreamDial { .. } => "ephemeral_stream_dial",
        DaemonIpcRequest::AppMsgSend { .. } => "app_msg_send",
    }
}

#[test]
fn surface_area_lockfile_daemon_ipc_request_exhaustive() {
    let gid_hex = "00".repeat(32);
    let peer_hex = "11".repeat(32);
    let samples = vec![
        DaemonIpcRequest::StreamListen {
            group_id_hex: gid_hex.clone(),
            service: "svc".to_owned(),
            target_addr: None,
            target_unix: None,
            proto: StreamProto::Tcp,
            allow_all: false,
            allowed_peer_ids_hex: Vec::new(),
            direct_only: true,
            http_identity: false,
        },
        DaemonIpcRequest::StreamDial {
            group_id_hex: gid_hex.clone(),
            service: "svc".to_owned(),
            target_peer_hex: peer_hex.clone(),
            proto: StreamProto::Tcp,
            bind_tcp: None,
            bind_unix: None,
            advisory_default_port: None,
            http_mode: false,
            allow_relay: false,
            auto_reconnect: false,
        },
        DaemonIpcRequest::StreamList { group_id_hex: None },
        DaemonIpcRequest::ListConnects { group_id_hex: None },
        DaemonIpcRequest::ReloadStreams {
            group_id_hex: gid_hex.clone(),
        },
        DaemonIpcRequest::ReloadConnects {
            group_id_hex: gid_hex.clone(),
        },
        DaemonIpcRequest::ValidatePenConfig {
            group_id_hex: gid_hex.clone(),
            shares: Vec::new(),
            streams: Vec::new(),
            connects: Vec::new(),
        },
        DaemonIpcRequest::ReloadPenConfig {
            group_id_hex: gid_hex.clone(),
        },
        DaemonIpcRequest::Events {
            group_id_hex: None,
            pen_slug: None,
            consumer: EventsConsumer::EventsCli,
        },
        DaemonIpcRequest::EphemeralStreamListen {
            group_id_hex: gid_hex.clone(),
            allowed_peer_ids_hex: vec![peer_hex.clone()],
            direct_only: true,
            ttl_secs: None,
            max_connections: None,
        },
        DaemonIpcRequest::EphemeralStreamAccept {
            group_id_hex: gid_hex.clone(),
            listener_id: "lst-1".to_owned(),
            conn_id: "conn-1".to_owned(),
            accept_secret_hex: "22".repeat(32),
        },
        DaemonIpcRequest::EphemeralStreamDial {
            group_id_hex: gid_hex.clone(),
            target_peer_hex: peer_hex.clone(),
            token_hex: "33".repeat(16),
            allow_relay: false,
            timeout_secs: None,
        },
        DaemonIpcRequest::AppMsgSend {
            group_id_hex: gid_hex,
            recipient_peer_id_hex: peer_hex,
            app: "hogman.chat".to_owned(),
            payload_b64: "aGk=".to_owned(),
        },
    ];

    let mut actual_ops: BTreeSet<String> = BTreeSet::new();
    for req in &samples {
        let expected_op = daemon_ipc_request_op(req);
        let json = serde_json::to_value(req).expect("serialize DaemonIpcRequest");
        assert_eq!(
            json.get("op").and_then(|v| v.as_str()),
            Some(expected_op),
            "wire op tag mismatch for {req:?}"
        );
        let roundtrip: DaemonIpcRequest =
            serde_json::from_value(json).expect("deserialize DaemonIpcRequest");
        assert_eq!(&roundtrip, req);
        assert!(
            actual_ops.insert(expected_op.to_owned()),
            "duplicate DaemonIpcRequest sample op {expected_op}"
        );
    }

    let expected_ops: BTreeSet<String> = [
        "app_msg_send",
        "ephemeral_stream_accept",
        "ephemeral_stream_dial",
        "ephemeral_stream_listen",
        "events",
        "list_connects",
        "reload_connects",
        "reload_pen_config",
        "reload_streams",
        "stream_dial",
        "stream_list",
        "stream_listen",
        "validate_pen_config",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    assert_eq!(
        actual_ops, expected_ops,
        "DaemonIpcRequest surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerExposure {
    /// Strict loopback (`127.0.0.1` / `::1`) TCP listener.
    LoopbackTcp,
    /// Strict loopback (`127.0.0.1`) UDP socket.
    LoopbackUdp,
    /// Owner-only `0600` Unix domain socket (Unix-only).
    OwnerOnlyUds,
    /// Owner-only local Windows named pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
    OwnerOnlyNamedPipe,
    /// Owner-only `0600` Unix domain socket (Unix) or owner-only local Windows named pipe (Windows).
    OwnerOnlyUdsOrNamedPipe,
    /// Per-pen wildcard UDP/QUIC `iroh` P2P endpoint (inbound ALPNs dynamically gated).
    WildcardQuicEndpoint,
}

/// Counts non-overlapping occurrences of `needle` in `haystack` where `needle` is not immediately
/// preceded by an identifier character (`[A-Za-z0-9_]`), avoiding substring collisions like
/// `bind_exclusive_loopback_udp(` matching `bind_exclusive_loopback(`.
fn count_call_token(haystack: &str, needle: &str) -> usize {
    let bytes = haystack.as_bytes();
    let mut count = 0usize;
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(needle) {
        let pos = offset + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if prev_ok {
            count += 1;
        }
        offset = pos + needle.len();
    }
    count
}

#[test]
fn surface_area_lockfile_daemon_inbound_listeners_exact_set() {
    // Relocated-binary guard (`#6634`): fail closed under CI / HOGMAN_REQUIRE_SOURCE_AUDIT;
    // skip cleanly on local non-CI standalone `.exe` runs outside a checkout.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if workspace_root_if_available(manifest_dir).is_none() {
        eprintln!(
            "skipping daemon inbound listener source audit: relocated test binary without checkout"
        );
        return;
    }

    const TRACKED_LISTENER_TOKENS: &[&str] = &[
        "TcpListener::bind(",
        "UdpSocket::bind(",
        "UnixListener::bind(",
        "bind_exclusive_loopback(",
        "bind_exclusive_loopback_udp(",
        "bind_hardened_unix_listener(",
        "WindowsNamedPipeListener::bind(",
        "WindowsNamedPipeListener::bind_server_write_only(",
        "DaemonSnapshotServer::bind(",
        "BoundIpcListener::bind(",
        "BoundApiSocket::bind(",
        "BoundApiDialSocket::bind(",
        "BoundApiListenSocket::bind(",
        "BlindConnectProxy::start(",
        "BlindConnectProxy::start_with_on_bound(",
        "endpoint_mgr.activate_pen(",
        "ManagedPenEndpoint::bind(",
        "Endpoint::builder(",
        "Endpoint::bind(",
        "Socket::new(",
        "axum::serve(",
        "ServerOptions::new(",
    ];

    const FORBIDDEN_WILDCARD_LITERALS: &[&str] = &[
        "0.0.0.0",
        "Ipv4Addr::UNSPECIFIED",
        "Ipv6Addr::UNSPECIFIED",
    ];

    let src_dir = manifest_dir.join("src");
    let mut actual: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut stream_forward_mod_code = String::new();

    for path in collect_prod_rs_files(&src_dir) {
        let rel = path
            .strip_prefix(&src_dir)
            .expect("path inside src_dir")
            .to_string_lossy()
            .replace('\\', "/");
        let code = prod_source_without_comments(&path);

        for forbidden in FORBIDDEN_WILDCARD_LITERALS {
            assert!(
                !code.contains(forbidden),
                "daemon production file '{rel}' contains forbidden wildcard bind literal `{forbidden}`"
            );
        }

        if rel == "stream_forward/mod.rs" {
            stream_forward_mod_code = code.clone();
        }

        for &token in TRACKED_LISTENER_TOKENS {
            // Skip the helper signature definition line (`fn bind_hardened_unix_listener(`) in
            // `native_host/transport.rs`, counting only call sites.
            let n = if token == "bind_hardened_unix_listener(" && rel == "native_host/transport.rs"
            {
                count_call_token(&code, token).saturating_sub(1)
            } else {
                count_call_token(&code, token)
            };
            if n > 0 {
                actual.insert((rel.clone(), token.to_owned()), n);
            }
        }
    }

    // Exact pinned inventory of every daemon inbound listener site + exposure classification.
    let expected_inventory: &[(&str, &str, usize, ListenerExposure)] = &[
        // Per-pen blind PQ CONNECT SNI-pinning proxy (strict 127.0.0.1:0 TCP).
        (
            "blind_proxy/mod.rs",
            "bind_exclusive_loopback(",
            1,
            ListenerExposure::LoopbackTcp,
        ),
        // Host control IPC listener (`ipc.sock` 0600 UDS on Unix; local named pipe on Windows).
        (
            "daemon/ipc.rs",
            "bind_hardened_unix_listener(",
            1,
            ListenerExposure::OwnerOnlyUds,
        ),
        (
            "daemon/ipc.rs",
            "WindowsNamedPipeListener::bind(",
            1,
            ListenerExposure::OwnerOnlyNamedPipe,
        ),
        // Per-pen wildcard UDP/QUIC `iroh` P2P endpoint + blind CONNECT proxy startup.
        (
            "daemon/reconcile.rs",
            "endpoint_mgr.activate_pen(",
            1,
            ListenerExposure::WildcardQuicEndpoint,
        ),
        (
            "daemon/reconcile.rs",
            "BlindConnectProxy::start_with_on_bound(",
            1,
            ListenerExposure::LoopbackTcp,
        ),
        // Top-level daemon runtime local sockets (read-only snapshot, control IPC, opt-in dev API).
        (
            "daemon/runtime.rs",
            "DaemonSnapshotServer::bind(",
            1,
            ListenerExposure::OwnerOnlyUdsOrNamedPipe,
        ),
        (
            "daemon/runtime.rs",
            "BoundIpcListener::bind(",
            1,
            ListenerExposure::OwnerOnlyUdsOrNamedPipe,
        ),
        (
            "daemon/runtime.rs",
            "BoundApiDialSocket::bind(",
            1,
            ListenerExposure::OwnerOnlyUds,
        ),
        (
            "daemon/runtime.rs",
            "BoundApiListenSocket::bind(",
            1,
            ListenerExposure::OwnerOnlyUds,
        ),
        (
            "daemon/runtime.rs",
            "BoundApiSocket::bind(",
            1,
            ListenerExposure::OwnerOnlyUds,
        ),
        // Read-only snapshot server transport (`daemon.sock` 0600 UDS / server-write-only pipe).
        (
            "native_host/transport.rs",
            "bind_hardened_unix_listener(",
            2,
            ListenerExposure::OwnerOnlyUds,
        ),
        (
            "native_host/transport.rs",
            "WindowsNamedPipeListener::bind_server_write_only(",
            1,
            ListenerExposure::OwnerOnlyNamedPipe,
        ),
        // Stream forwarder local loopback TCP (`::1` branch + `127.0.0.1` helper) and 0600 UDS.
        (
            "stream_forward/mod.rs",
            "TcpListener::bind(",
            4,
            ListenerExposure::LoopbackTcp,
        ),
        (
            "stream_forward/mod.rs",
            "UnixListener::bind(",
            1,
            ListenerExposure::OwnerOnlyUds,
        ),
        // Direct-only UDP / TCP+UDP local loopback tunnel sockets (strict 127.0.0.1).
        (
            "stream_forward/udp.rs",
            "bind_exclusive_loopback(",
            3,
            ListenerExposure::LoopbackTcp,
        ),
        (
            "stream_forward/udp.rs",
            "bind_exclusive_loopback_udp(",
            3,
            ListenerExposure::LoopbackUdp,
        ),
    ];

    // Confirm exactly ONE wildcard QUIC endpoint entry point in `hogman-daemon`; all other
    // listeners are strictly loopback TCP/UDP or owner-only UDS/named-pipe.
    let wildcard_count = expected_inventory
        .iter()
        .filter(|(_, _, _, exp)| matches!(exp, ListenerExposure::WildcardQuicEndpoint))
        .count();
    assert_eq!(wildcard_count, 1);

    // Verify `stream_forward/mod.rs` enforces `!canonical_ip.is_loopback()` before `TcpListener::bind(`.
    let loopback_guard_pos = stream_forward_mod_code
        .find("!canonical_ip.is_loopback()")
        .expect("stream_forward/mod.rs must enforce !canonical_ip.is_loopback() before TcpListener::bind");
    let first_tcp_bind_pos = stream_forward_mod_code
        .find("TcpListener::bind(")
        .expect("stream_forward/mod.rs must contain TcpListener::bind(");
    assert!(
        loopback_guard_pos < first_tcp_bind_pos,
        "stream_forward/mod.rs must validate canonical_ip.is_loopback() strictly before TcpListener::bind("
    );

    let expected: BTreeMap<(String, String), usize> = expected_inventory
        .iter()
        .map(|&(file, tok, count, _)| ((file.to_owned(), tok.to_owned()), count))
        .collect();

    assert_eq!(
        actual, expected,
        "hogman-daemon inbound listener surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
}

#[test]
fn surface_area_lockfile_daemon_no_sk_owner_loading() {
    // Relocated-binary guard (`#6634`): fails closed under CI / HOGMAN_REQUIRE_SOURCE_AUDIT;
    // skips cleanly on local non-CI standalone `.exe` runs outside a checkout.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if workspace_root_if_available(manifest_dir).is_none() {
        eprintln!(
            "skipping daemon sk_owner-free source audit: relocated test binary without checkout"
        );
        return;
    }

    const FORBIDDEN_OWNER_SECRET_TOKENS: &[&str] = &[
        "try_load_unattended",
        "load_owner_secret",
        "open_owner_vault(",
        "open_owner_vault_with_cache",
        "store_owner_secret_key",
        "unlock_owner_vault",
        "load_pending_owner_secret_key",
        "load_pending_owner_kem_keypair",
        "load_owner_kem_keypair",
        "store_owner_kem_keypair",
    ];

    let src_dir = manifest_dir.join("src");
    let prod_files = collect_prod_rs_files(&src_dir);
    assert!(
        !prod_files.is_empty(),
        "expected production Rust sources under {}",
        src_dir.display()
    );

    for path in prod_files {
        let rel = path
            .strip_prefix(&src_dir)
            .expect("path inside src_dir")
            .to_string_lossy()
            .replace('\\', "/");
        let code = prod_source_without_comments(&path);

        for &forbidden in FORBIDDEN_OWNER_SECRET_TOKENS {
            assert!(
                !code.contains(forbidden),
                "hogman-daemon production file '{rel}' MUST NOT reference forbidden cold owner-key token `{forbidden}` (`I-137`)"
            );
        }

        // Only `daemon/snapshots.rs` may call `open_owner_vault_readonly` (strictly for
        // non-decrypting `inspect_owner_state` metadata inspection).
        if code.contains("open_owner_vault_readonly") {
            assert_eq!(
                rel, "daemon/snapshots.rs",
                "only daemon/snapshots.rs may call open_owner_vault_readonly for non-decrypting inspect_owner_state metadata inspection (found in '{rel}')"
            );
            assert!(
                code.contains("inspect_owner_state"),
                "daemon/snapshots.rs open_owner_vault_readonly usage must be paired with non-decrypting inspect_owner_state"
            );
        }
    }
}
