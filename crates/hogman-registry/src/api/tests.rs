use std::io;
use std::net::IpAddr;
use std::time::Duration;

use axum::http::StatusCode;
use http_body_util::BodyExt;

use super::handlers::error_response;
use super::rate_limit::GenesisRateLimiter;
use super::server::IdleTimeoutStream;
use super::{normalize_authority, normalize_rate_limit_ip};
use crate::RegistryError;

#[test]
fn normalize_authority_and_rate_limit_ip_rules() {
    assert_eq!(
        normalize_authority("Registry.Hogman.Network:443").unwrap(),
        "registry.hogman.network"
    );
    assert_eq!(
        normalize_authority("registry.hogman.network:80").unwrap(),
        "registry.hogman.network"
    );
    assert_eq!(
        normalize_authority("  127.0.0.1:8080  ").unwrap(),
        "127.0.0.1:8080"
    );
    assert_eq!(normalize_authority("[::1]:443").unwrap(), "[::1]");
    assert_eq!(normalize_authority("[::1]:8443").unwrap(), "[::1]:8443");

    for bad in [
        "",
        "   ",
        "registry.example/path",
        "registry.example?q=1",
        "registry.example#frag",
        "user@registry.example",
        "registry.example\nEvil: 1",
        "registry.example\r\nEvil: 1",
        "registry.example:0",
        "registry.example:abc",
        "registry.example:99999",
        "bad host",
    ] {
        assert!(
            normalize_authority(bad).is_err(),
            "expected authority {bad:?} to be rejected"
        );
    }

    // IPv6 /64 bucketing and IPv4-mapped IPv6 normalization (#4322 #10).
    let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:abcd:1234:dead:beef:cafe:9999".parse().unwrap();
    let v6_other_net: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
    assert_eq!(normalize_rate_limit_ip(v6_a), normalize_rate_limit_ip(v6_b));
    assert_ne!(
        normalize_rate_limit_ip(v6_a),
        normalize_rate_limit_ip(v6_other_net)
    );
    let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    let v4: IpAddr = "203.0.113.7".parse().unwrap();
    assert_eq!(normalize_rate_limit_ip(mapped), v4);

    // GenesisRateLimiter must bucket IPv6 host addresses within the same /64 together
    // while isolating distinct /64 prefixes, and fold IPv4-mapped IPv6 into IPv4.
    let limiter = GenesisRateLimiter::new(600, 1, 100);
    let now = 1_700_000_000;
    assert!(limiter.check_and_record(v6_a, now).is_ok());
    assert!(
        matches!(
            limiter.check_and_record(v6_b, now),
            Err(RegistryError::TooManyRequests(_))
        ),
        "second IPv6 host in same /64 must share rate-limit bucket"
    );
    assert!(
        limiter.check_and_record(v6_other_net, now).is_ok(),
        "different IPv6 /64 prefix must have independent bucket"
    );
    assert!(limiter.check_and_record(v4, now).is_ok());
    assert!(
        matches!(
            limiter.check_and_record(mapped, now),
            Err(RegistryError::TooManyRequests(_))
        ),
        "IPv4-mapped IPv6 must share bucket with IPv4 /32"
    );
}

#[tokio::test]
async fn internal_500_responses_never_leak_db_or_io_error_details() {
    let db_err = RegistryError::Database(rusqlite::Error::InvalidPath(
        "/secret/internal/sqlite/path.db".into(),
    ));
    let resp = error_response(db_err);
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(text, r#"{"error":"internal server error"}"#);
    assert!(!text.contains("sqlite"));
    assert!(!text.contains("secret"));

    let io_err = RegistryError::Io(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "/var/lib/hogman-registry/private.sqlite permission denied",
    ));
    let resp2 = error_response(io_err);
    assert_eq!(resp2.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8(body2.to_vec()).unwrap(),
        r#"{"error":"internal server error"}"#
    );
}

#[tokio::test]
async fn idle_timeout_stream_resets_on_writes_and_times_out_when_stalled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (client, server) = tokio::io::duplex(256);
    let mut wrapped = IdleTimeoutStream::new(server, Duration::from_millis(90));
    let mut peer = client;

    // Periodic keep-alive writes every 35ms MUST keep a 90ms idle-timeout stream alive for 210ms!
    for i in 0u8..6 {
        tokio::time::sleep(Duration::from_millis(35)).await;
        wrapped.write_all(&[b'k', i]).await.unwrap();
        let mut got = [0u8; 2];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, [b'k', i]);
    }

    // Once both sides go completely silent, reading MUST fail with TimedOut after ~90ms!
    let mut buf = [0u8; 16];
    let err = wrapped
        .read(&mut buf)
        .await
        .expect_err("stalled IdleTimeoutStream must fail with TimedOut");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}
