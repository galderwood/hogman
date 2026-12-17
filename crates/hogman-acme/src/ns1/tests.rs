use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::{AcmeError, Result};

#[test]
fn ed25519_from_seed_matches_rfc8032_test_vector_1() {
    // RFC 8032 Section 7.1 Test Vector 1 (empty message)
    let seed: [u8; 32] = hex::decode(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let expected_pub: [u8; 32] = hex::decode(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let expected_sig: [u8; 64] = hex::decode(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .unwrap()
    .try_into()
    .unwrap();

    let signer = Ed25519HostSigner::from_seed(&seed).unwrap();
    assert_eq!(signer.public_key_bytes(), expected_pub);
    let sig = signer.sign(b"").unwrap();
    assert_eq!(sig, expected_sig);
    verify_ed25519_signature(&expected_pub, b"", &sig).unwrap();
}

#[test]
fn go_challenge_dns_put_txt_pop_golden_vector() {
    let seed: [u8; 32] = hex::decode(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let signer = Ed25519HostSigner::from_seed(&seed).unwrap();
    let expected_pubkey_hex =
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    assert_eq!(hex::encode(signer.public_key_bytes()), expected_pubkey_hex);

    let group_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let signer_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let grant_id = "0123456789abcdef0123456789abcdef";
    let scope_salt = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
    let fqdn = "_acme-challenge.app--eng--acme.hogmanpens.net";
    let value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let ts = 1_700_000_000i64;
    let nonce = "fedcba9876543210fedcba9876543210";

    let expected_payload = concat!(
        "hogman-v2-ns1-pop\n",
        "put_txt\n",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664\n",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "0123456789abcdef0123456789abcdef\n",
        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\n",
        "_acme-challenge.app--eng--acme.hogmanpens.net\n",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        "1700000000\n",
        "fedcba9876543210fedcba9876543210\n",
    );

    let canonical = canonical_host_pop_message(
        Ns1Action::PutTxt,
        fqdn,
        value,
        group_id,
        expected_pubkey_hex,
        signer_pubkey,
        grant_id,
        Some(scope_salt),
        ts,
        nonce,
    )
    .unwrap();
    assert_eq!(canonical, expected_payload.as_bytes());

    let pop = sign_host_pop_with_nonce(
        &signer,
        Ns1Action::PutTxt,
        fqdn,
        value,
        group_id,
        signer_pubkey,
        grant_id,
        Some(scope_salt),
        ts,
        nonce,
    )
    .unwrap();
    assert_eq!(
        pop.signature,
        "8d7093a056b048186791d5c1462eb781338f2517dc7544fd18af37f5dd9bb414\
         9e9aac11eff4993f84a55a5e7770c828a8315635403104d33693358d83ce180b"
    );

    let verified_pub = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, ts).unwrap();
    assert_eq!(verified_pub, signer.public_key_bytes());

    // Verify exact wire JSON structure expected by Go `challenge-dns` `api.go`.
    let req_json = serde_json::to_value(TxtRecordRequest {
        fqdn: fqdn.to_owned(),
        value: value.to_owned(),
        auth: pop,
    })
    .unwrap();
    assert_eq!(req_json["fqdn"], fqdn);
    assert_eq!(req_json["value"], value);
    assert_eq!(req_json["auth"]["group_id"], group_id);
    assert_eq!(req_json["auth"]["host_pubkey"], expected_pubkey_hex);
    assert_eq!(req_json["auth"]["signer_pubkey"], signer_pubkey);
    assert_eq!(req_json["auth"]["grant_id"], grant_id);
    assert_eq!(req_json["auth"]["scope_salt"], scope_salt);
    assert_eq!(req_json["auth"]["ts"], ts);
    assert_eq!(req_json["auth"]["nonce"], nonce);
}

#[test]
fn pop_proof_binds_action_fqdn_value_nonce_ts_grant_and_scope_salt() {
    let signer = Ed25519HostSigner::generate().unwrap();
    let group_id = "11".repeat(32);
    let signer_pubkey = "22".repeat(32);
    let grant_id = "33".repeat(16);
    let scope_salt = "44".repeat(32);
    let fqdn = "_acme-challenge.app--sub--pen.hogmanpens.example";
    let value = "abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE";
    let now = 1_750_000_000;

    let pop = sign_host_pop(
        &signer,
        Ns1Action::PutTxt,
        fqdn,
        value,
        &group_id,
        &signer_pubkey,
        &grant_id,
        Some(&scope_salt),
        now,
    )
    .unwrap();

    // Valid verification within ±60s
    let pubkey = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 60).unwrap();
    assert_eq!(pubkey, signer.public_key_bytes());

    // Action mismatch rejected
    assert!(verify_host_pop(&pop, Ns1Action::DeleteTxt, fqdn, value, now).is_err());

    // Value mismatch rejected
    assert!(
        verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, "different-value-1234", now).is_err()
    );

    // Clock skew > 60s rejected
    assert!(verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 61).is_err());

    // Tampered grant_id or scope_salt rejected
    let mut tampered = pop.clone();
    tampered.grant_id = "99".repeat(16);
    assert!(verify_host_pop(&tampered, Ns1Action::PutTxt, fqdn, value, now).is_err());

    let mut tampered_salt = pop.clone();
    tampered_salt.scope_salt = None;
    assert!(verify_host_pop(&tampered_salt, Ns1Action::PutTxt, fqdn, value, now).is_err());
}

#[test]
fn contact_mailto_validation() {
    assert_eq!(
        validate_contact_mailto("mailto:ops@example.com").unwrap(),
        "mailto:ops@example.com"
    );
    assert!(validate_contact_mailto("ops@example.com").is_err());
    assert!(validate_contact_mailto("mailto:not-an-email").is_err());
    assert!(validate_contact_mailto("mailto:bad <ops@example.com>").is_err());
}

#[tokio::test]
async fn txt_record_guard_drop_triggers_immediate_delete() {
    use std::sync::Mutex;
    use tokio::sync::Notify;

    struct RecordingDns {
        events: Mutex<Vec<(String, String, String)>>,
        deleted: Notify,
    }

    impl Dns01Client for RecordingDns {
        fn present_txt<'a>(
            &'a self,
            challenge_fqdn: &'a str,
            txt_value: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            self.events.lock().unwrap().push((
                "present".into(),
                challenge_fqdn.to_owned(),
                txt_value.to_owned(),
            ));
            Box::pin(async { Ok(()) })
        }

        fn delete_txt<'a>(
            &'a self,
            challenge_fqdn: &'a str,
            txt_value: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            self.events.lock().unwrap().push((
                "delete".into(),
                challenge_fqdn.to_owned(),
                txt_value.to_owned(),
            ));
            self.deleted.notify_one();
            Box::pin(async { Ok(()) })
        }

        fn request_gts_eab<'a>(
            &'a self,
            _challenge_fqdn: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<GtsEabCredentials>> + Send + 'a>> {
            Box::pin(async { Err(AcmeError::DnsChallenge("unused".into())) })
        }
    }

    let dns = Arc::new(RecordingDns {
        events: Mutex::new(Vec::new()),
        deleted: Notify::new(),
    });

    let guard = TxtRecordGuard::present(
        Arc::clone(&dns) as Arc<dyn Dns01Client>,
        "_acme-challenge.app--pen.hogmanpens.example".into(),
        "0123456789abcdef0123456789abcdef".into(),
    )
    .await
    .unwrap();

    // Simulate future cancellation / early drop without calling cleanup().
    drop(guard);
    tokio::time::timeout(Duration::from_secs(2), dns.deleted.notified())
        .await
        .expect("Drop must trigger async delete_txt");

    let events = dns.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, "present");
    assert_eq!(events[1].0, "delete");
    assert_eq!(events[0].1, events[1].1);
    assert_eq!(events[0].2, events[1].2);
}

#[test]
fn ns1_client_rejects_plaintext_http_by_default_and_allows_explicit_opt_in() {
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let mk_cfg = |url: &str| Ns1ClientConfig {
        base_url: url.to_owned(),
        pen_apex: "hogmanpens.example".to_owned(),
        group_id: "11".repeat(32),
        signer_pubkey: "22".repeat(32),
        grant_id: "33".repeat(16),
        scope_salt: None,
        host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
        custom_root_pem: None,
        request_timeout: Duration::from_secs(5),
        clock: None,
    };

    // Default constructor strictly refuses plaintext http://.
    assert!(matches!(
        Ns1HttpClient::new(mk_cfg("http://127.0.0.1:8080")),
        Err(AcmeError::DnsChallenge(_))
    ));
    assert!(matches!(
        Ns1HttpClient::new_with_insecure_http(mk_cfg("http://127.0.0.1:8080"), false),
        Err(AcmeError::DnsChallenge(_))
    ));

    // Explicit opt-in permits plaintext http:// for test/dev harnesses...
    assert!(Ns1HttpClient::new_with_insecure_http(mk_cfg("http://127.0.0.1:8080"), true).is_ok());
    // ...while still rejecting embedded credentials and non-HTTP(S) schemes.
    assert!(matches!(
        Ns1HttpClient::new_with_insecure_http(mk_cfg("http://user:pass@127.0.0.1:8080"), true),
        Err(AcmeError::DnsChallenge(_))
    ));
    assert!(matches!(
        Ns1HttpClient::new_with_insecure_http(mk_cfg("ftp://127.0.0.1:8080"), true),
        Err(AcmeError::DnsChallenge(_))
    ));
    // Standard https:// succeeds by default.
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example")).is_ok());
}

#[tokio::test]
async fn ns1_429_json_retry_after_unix_is_clamped_to_30_days() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let now_unix = 1_750_000_000i64;

    async fn run_429_server(body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
        (format!("http://{addr}"), handle)
    }

    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let mk_client = |base_url: String| {
        Ns1HttpClient::new_with_insecure_http(
            Ns1ClientConfig {
                base_url,
                pen_apex: "hogmanpens.example".to_owned(),
                group_id: "11".repeat(32),
                signer_pubkey: "22".repeat(32),
                grant_id: "33".repeat(16),
                scope_salt: None,
                host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
                custom_root_pem: None,
                request_timeout: Duration::from_secs(5),
                clock: Some(Arc::new(move || now_unix)),
            },
            true,
        )
        .unwrap()
    };

    // 1. i64::MAX must be clamped to now_unix + MAX_HTTP_RETRY_AFTER_SECS (30 days).
    let (url_max, h1) = run_429_server(format!(
        "{{\"scope\":\"pen\",\"retry_after_unix\":{}}}",
        i64::MAX
    ))
    .await;
    let err1 = mk_client(url_max)
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .expect_err("HTTP 429 must return RateLimited");
    h1.await.unwrap();
    match err1 {
        AcmeError::RateLimited {
            retry_after_unix,
            scope,
            ..
        } => {
            assert_eq!(scope, "pen");
            assert_eq!(
                retry_after_unix,
                Some(now_unix + crate::ari::MAX_HTTP_RETRY_AFTER_SECS),
                "retry_after_unix=i64::MAX MUST clamp to now_unix + 30 days"
            );
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // 2. Normal in-range retry_after_unix passes through unchanged.
    let (url_ok, h2) = run_429_server(format!(
        "{{\"scope\":\"host\",\"retry_after_unix\":{}}}",
        now_unix + 300
    ))
    .await;
    let err2 = mk_client(url_ok)
        .check_txt("_acme-challenge.app--pen.hogmanpens.example")
        .await
        .expect_err("HTTP 429 must return RateLimited");
    h2.await.unwrap();
    match err2 {
        AcmeError::RateLimited {
            retry_after_unix,
            scope,
            ..
        } => {
            assert_eq!(scope, "host");
            assert_eq!(retry_after_unix, Some(now_unix + 300));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
}
