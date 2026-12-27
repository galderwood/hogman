use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};

use super::*;
use crate::UDP_FRAME_MAX_PAYLOAD;

#[test]
fn framer_1300b_roundtrip() {
    let mut frag = UdpFragmenter::new();
    let mut reasm = UdpReassembler::new();
    let payload = vec![0xAB; 1300];
    let frames = frag.fragment(&payload, 1200).expect("fragment 1300B");
    assert_eq!(frames.len(), 2);
    // Header check: chunk_cap = min(1200 - 6, 1140) = 1140
    assert_eq!(frames[0].len(), 6 + 1140);
    assert_eq!(frames[1].len(), 6 + 160);
    assert_eq!(frames[0][4], 0);
    assert_eq!(frames[0][5], 2);
    assert_eq!(frames[1][4], 1);
    assert_eq!(frames[1][5], 2);

    let now = Instant::now();
    // Out-of-order reassembly
    assert_eq!(reasm.push(frames[1].clone(), now).unwrap(), None);
    assert_eq!(reasm.active_slots(), 1);
    let out = reasm.push(frames[0].clone(), now).unwrap().unwrap();
    assert_eq!(out.as_ref(), payload.as_slice());
    assert_eq!(reasm.active_slots(), 0);
    assert_eq!(reasm.buffered_bytes(), 0);
}

#[test]
fn framer_max_18kib_payload_and_over_16_rejected() {
    let mut frag = UdpFragmenter::new();
    let mut reasm = UdpReassembler::new();
    let max_payload: Vec<u8> = (0..UDP_FRAME_MAX_PAYLOAD)
        .map(|i| (i % 251) as u8)
        .collect();
    assert!(max_payload.len() <= 18 * 1024);

    let frames = frag.fragment(&max_payload, 1500).expect("fragment max");
    assert_eq!(frames.len(), 16);

    let now = Instant::now();
    for (i, frame) in frames.iter().enumerate() {
        let res = reasm.push(frame.clone(), now).unwrap();
        if i + 1 < frames.len() {
            assert!(res.is_none());
        } else {
            assert_eq!(res.unwrap().as_ref(), max_payload.as_slice());
        }
    }

    // > 16 fragments (1 byte over max payload) must be rejected.
    let too_big = vec![0u8; UDP_FRAME_MAX_PAYLOAD + 1];
    assert!(frag.fragment(&too_big, 1500).is_err());

    // Also reject when smaller mds forces > 16 fragments (e.g. chunk_cap=100, payload=1601).
    let too_many_frags = vec![0u8; 1601];
    assert!(frag.fragment(&too_many_frags, 106).is_err());
}

#[test]
fn reassembler_250ms_expiry() {
    let mut reasm = UdpReassembler::new();
    let t0 = Instant::now();
    let frames = fragment_datagram(7, &[42u8; 1500], 1200).unwrap();
    assert_eq!(frames.len(), 2);

    assert_eq!(reasm.push(frames[0].clone(), t0).unwrap(), None);
    assert_eq!(reasm.active_slots(), 1);
    assert_eq!(reasm.buffered_bytes(), 1140);

    // After 250ms, the first fragment expires so pushing the second fragment
    // starts a fresh partial slot instead of completing the stale message.
    let t1 = t0 + Duration::from_millis(250);
    assert_eq!(reasm.push(frames[1].clone(), t1).unwrap(), None);
    assert_eq!(reasm.active_slots(), 1);
    assert_eq!(reasm.buffered_bytes(), 360);
}

#[test]
fn reassembler_64_slot_and_256kib_cap() {
    let mut reasm = UdpReassembler::new();
    let t0 = Instant::now();

    // Push 100 distinct incomplete messages: active slots must stay <= 64.
    for msg_id in 0u32..100 {
        let frames = fragment_datagram(msg_id, &[1u8; 2000], 1200).unwrap();
        assert_eq!(
            reasm
                .push(frames[0].clone(), t0 + Duration::from_micros(msg_id as u64))
                .unwrap(),
            None
        );
        assert!(reasm.active_slots() <= REASSEMBLER_MAX_SLOTS);
        assert!(reasm.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
    }
    assert_eq!(reasm.active_slots(), REASSEMBLER_MAX_SLOTS);

    // Now push heavy 15-fragment incomplete messages to verify 256 KiB byte cap.
    let mut reasm_bytes = UdpReassembler::new();
    for msg_id in 0u32..40 {
        let frames = fragment_datagram(msg_id, &[2u8; 16 * 1140], 1500).unwrap();
        for frame in frames.iter().take(15) {
            let res = reasm_bytes
                .push(frame.clone(), t0 + Duration::from_micros(msg_id as u64))
                .unwrap();
            assert!(res.is_none());
            assert!(reasm_bytes.buffered_bytes() <= REASSEMBLER_MAX_BYTES);
            assert!(reasm_bytes.active_slots() <= REASSEMBLER_MAX_SLOTS);
        }
    }
}

#[test]
fn reassembler_rejects_corrupt_and_duplicate_fragments() {
    let mut reasm = UdpReassembler::new();
    let now = Instant::now();

    // Truncated header (< 6 bytes)
    assert!(reasm.push(Bytes::from_static(&[0, 1, 2, 3, 4]), now).is_err());

    // total == 0
    assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 0]), now).is_err());

    // total > 16
    assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 0, 17]), now).is_err());

    // idx >= total
    assert!(reasm.push(Bytes::from_static(&[0, 0, 0, 1, 2, 2]), now).is_err());

    // Chunk > 1140 bytes
    let mut oversized = BytesMut::with_capacity(6 + 1141);
    oversized.put_u32(99);
    oversized.put_u8(0);
    oversized.put_u8(2);
    oversized.put_bytes(0x55, 1141);
    assert!(reasm.push(oversized.freeze(), now).is_err());

    // Duplicate idx
    let frames = fragment_datagram(55, &[7u8; 1500], 1200).unwrap();
    assert_eq!(reasm.push(frames[0].clone(), now).unwrap(), None);
    assert!(reasm.push(frames[0].clone(), now).is_err());

    // Inconsistent total for same msg_id
    let mut bad_total = BytesMut::with_capacity(16);
    bad_total.put_u32(55);
    bad_total.put_u8(1);
    bad_total.put_u8(3); // slot expects total=2
    bad_total.put_slice(b"abc");
    assert!(reasm.push(bad_total.freeze(), now).is_err());
}

#[test]
fn game_transport_bounds_match_v2_contract() {
    let bounds = GameTransportBounds::default();
    assert_eq!(bounds.path_max_idle_timeout, Duration::from_secs(5));
    assert_eq!(bounds.path_keep_alive_interval, Duration::from_secs(1));
    assert_eq!(bounds.send_window_bytes, 256 * 1024);
    assert_eq!(bounds.stream_receive_window_bytes, 256 * 1024);
    assert_eq!(bounds.receive_window_bytes, 256 * 1024);
    assert_eq!(bounds.datagram_send_buffer_bytes, 32 * 1024);

    // Building QuicTransportConfig & ConnectOptions must succeed cleanly.
    let _cfg = game_transport_config();
    let _opts = game_connect_options();
}

#[test]
fn watch_direct_only_multi_interface_ip_prune_guard() {
    // Secondary IP path pruned while another direct IP path remains selected -> keep open!
    assert!(!should_close_on_ip_path_closed(true, true));
    // Relay path closed -> ignore
    assert!(!should_close_on_ip_path_closed(false, true));
    assert!(!should_close_on_ip_path_closed(false, false));
    // Direct IP path closed leaving NO direct IP path selected -> close immediately!
    assert!(should_close_on_ip_path_closed(true, false));

    // A-L3 fail-closed allowlist: ONLY direct IP paths are allowed on PathEvent::Selected!
    assert!(!should_close_on_selected_path(true));
    assert!(should_close_on_selected_path(false));

    // Multi-IP handoff classification (iroh `record_abandoned` clears `selected = None`
    // immediately before `select_path` selects the remaining open direct IP path).
    // Handoff grace is ONLY allowed when ZERO non-IP/relay paths are open on the connection
    // (not even `PathStatus::Backup`), so `noq` can never schedule app bytes onto a relay.
    use super::direct::{IpPathClosedAction, classify_ip_path_closed};
    // Another direct IP path already selected -> ignore (even if a backup relay path exists).
    assert_eq!(
        classify_ip_path_closed(true, true, false, true),
        IpPathClosedAction::Ignore
    );
    assert_eq!(
        classify_ip_path_closed(true, true, true, true),
        IpPathClosedAction::Ignore
    );
    // Non-IP path closed -> ignore.
    assert_eq!(
        classify_ip_path_closed(false, false, false, false),
        IpPathClosedAction::Ignore
    );
    // Selected IP path closed while another direct IP path is open & ZERO non-IP paths exist -> await handoff.
    assert_eq!(
        classify_ip_path_closed(true, false, false, true),
        IpPathClosedAction::AwaitDirectHandoff
    );
    // Selected IP path closed with NO other open direct IP path -> close immediately (0 delay).
    assert_eq!(
        classify_ip_path_closed(true, false, false, false),
        IpPathClosedAction::CloseImmediately
    );
    // Selected IP path closed while ANY non-IP/relay path is open (including `PathStatus::Backup`,
    // even when unselected and another IP path is open) -> close immediately (0 delay, zero relay bytes).
    assert_eq!(
        classify_ip_path_closed(true, false, true, true),
        IpPathClosedAction::CloseImmediately
    );
    assert_eq!(
        classify_ip_path_closed(true, false, true, false),
        IpPathClosedAction::CloseImmediately
    );
}

#[tokio::test]
async fn real_loopback_alpn_game_direct_barrier_and_udp_framer() {
    use crate::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
    use crate::ensure_crypto_provider;

    ensure_crypto_provider();
    let pen_id = [0x42; 32];

    let mut server_cfg = PenEndpointConfig::new(pen_id, [1u8; 32], Vec::new());
    server_cfg.allow_relay_disabled = true;
    server_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    server_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let mut client_cfg = PenEndpointConfig::new(pen_id, [2u8; 32], Vec::new());
    client_cfg.allow_relay_disabled = true;
    client_cfg.ca_mode = CaRootMode::Embedded {
        extra_roots: Vec::new(),
    };
    client_cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];

    let server_ep = ManagedPenEndpoint::bind(server_cfg).await.unwrap();
    let client_ep = ManagedPenEndpoint::bind(client_cfg).await.unwrap();

    let server_addr = server_ep.endpoint().addr();
    let server_ep_clone = server_ep.clone();
    let server_task = tokio::spawn(async move {
        let incoming = server_ep_clone.endpoint().accept().await.unwrap();
        let conn = incoming.await.unwrap();
        enforce_server_direct_only(&conn).await.unwrap();
        let _guard = watch_direct_only(conn.clone());
        let mut reasm = UdpReassembler::new();
        loop {
            let dgram = conn.read_datagram().await.unwrap();
            if let Some(full) = reasm.push_now(dgram).unwrap() {
                return full;
            }
        }
    });

    let client_conn = connect_game_direct_only(client_ep.endpoint(), server_addr)
        .await
        .expect("direct loopback ALPN_GAME connect");
    assert!(is_direct_selected(&client_conn));
    let guard = watch_direct_only(client_conn.clone());

    let mds = client_conn.max_datagram_size().expect("datagrams enabled");
    let payload = vec![0xCD; 1300];
    let mut frag = UdpFragmenter::new();
    for frame in frag.fragment(&payload, mds).unwrap() {
        client_conn.send_datagram(frame).unwrap();
    }

    let received = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server recv timeout")
        .expect("server task join");
    assert_eq!(received.as_ref(), payload.as_slice());

    guard.abort();
    client_conn.close(0u32.into(), b"done");
    client_ep.shutdown().await;
    server_ep.shutdown().await;
}
