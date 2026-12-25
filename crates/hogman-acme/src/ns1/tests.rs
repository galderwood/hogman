use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::{AcmeError, Result};

#[test]
fn ed25519_from_seed_matches_rfc8032_test_vector_1() {
    // RFC 8032 Section 7.1 Test Vector 1 (empty message)
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let expected_pub: [u8; 32] =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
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
    let seed: [u8; 32] =
        hex::decode("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
            .unwrap()
            .try_into()
            .unwrap();
    let signer = Ed25519HostSigner::from_seed(&seed).unwrap();
    let expected_pubkey_hex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    assert_eq!(hex::encode(signer.public_key_bytes()), expected_pubkey_hex);

    let group_id = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let signer_pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let grant_id = "0123456789abcdef0123456789abcdef";
    let fqdn = "_acme-challenge.app--acme.hogmanpens.net";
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
        "\n",
        "_acme-challenge.app--acme.hogmanpens.net\n",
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
        ts,
        nonce,
    )
    .unwrap();

    let verified_pub = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, ts).unwrap();
    assert_eq!(verified_pub, signer.public_key_bytes());

    // Verify exact wire JSON structure expected by Go `challenge-dns` `api.go`.
    let req_json = serde_json::to_value(TxtRecordRequest {
        fqdn: fqdn.to_owned(),
        value: value.to_owned(),
        auth: pop,
        admission_voucher: None,
        pen_slug_binding: None,
    })
    .unwrap();
    assert_eq!(req_json["fqdn"], fqdn);
    assert_eq!(req_json["value"], value);
    assert_eq!(req_json["auth"]["group_id"], group_id);
    assert_eq!(req_json["auth"]["host_pubkey"], expected_pubkey_hex);
    assert_eq!(req_json["auth"]["signer_pubkey"], signer_pubkey);
    assert_eq!(req_json["auth"]["grant_id"], grant_id);
    assert_eq!(req_json["auth"]["ts"], ts);
    assert_eq!(req_json["auth"]["nonce"], nonce);
}

#[test]
fn pop_proof_binds_action_fqdn_value_nonce_ts_and_grant() {
    let signer = Ed25519HostSigner::generate().unwrap();
    let group_id = "11".repeat(32);
    let signer_pubkey = "22".repeat(32);
    let grant_id = "33".repeat(16);
    let fqdn = "_acme-challenge.app--pen.hogmanpens.example";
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
        now,
    )
    .unwrap();

    // Valid verification within ±60s
    let pubkey = verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 60).unwrap();
    assert_eq!(pubkey, signer.public_key_bytes());

    // Action mismatch rejected
    assert!(verify_host_pop(&pop, Ns1Action::DeleteTxt, fqdn, value, now).is_err());

    // Value mismatch rejected
    assert!(verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, "different-value-1234", now).is_err());

    // Clock skew > 60s rejected
    assert!(verify_host_pop(&pop, Ns1Action::PutTxt, fqdn, value, now + 61).is_err());

    // Tampered grant_id rejected
    let mut tampered = pop.clone();
    tampered.grant_id = "99".repeat(16);
    assert!(verify_host_pop(&tampered, Ns1Action::PutTxt, fqdn, value, now).is_err());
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
        pen_slug_binding: None,
        admission_voucher: None,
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
                pen_slug_binding: None,
                admission_voucher: None,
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

#[tokio::test]
async fn pen_slug_binding_wire_json_validation_and_ns1_forwarding() {
    use hogman_dag::{
        Ed25519SecretKey, FreshnessAttestation, GeneratedRecoveryBundle, GroupId, PenSlugBinding,
        SigAlg, WrapAlg, sign_freshness_attestation, sign_pen_slug_binding,
        verify_freshness_attestation, verify_pen_slug_binding,
    };
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let (group_id, rec) = GeneratedRecoveryBundle::generate_for_genesis(
        &owner_sk.public_key(),
        WrapAlg::X25519MlKem768,
    )
    .unwrap();
    let binding = sign_pen_slug_binding(&owner_sk, group_id, 1, "myfarm").unwrap();

    // 1. Verify PenSlugBinding & FreshnessAttestation JSON wire format (Go challenge-dns contract).
    let b_json = serde_json::to_value(&binding).unwrap();
    assert_eq!(b_json["group_id"], group_id.to_hex());
    assert_eq!(b_json["owner_epoch"], 1);
    assert_eq!(b_json["pen_slug"], "myfarm");
    assert_eq!(b_json["signature"], hex::encode(&binding.signature));
    let decoded_binding: PenSlugBinding = serde_json::from_value(b_json).unwrap();
    assert_eq!(decoded_binding, binding);
    verify_pen_slug_binding(
        &owner_sk.public_key(),
        &rec.pk_recovery,
        &[],
        &decoded_binding,
    )
    .expect("round-tripped PenSlugBinding verifies");

    let head_hash = [0xABu8; 32];
    let att = sign_freshness_attestation(
        &rec.sk_recovery,
        group_id,
        1,
        1,
        15,
        head_hash,
        1_750_000_000,
        1_750_086_400,
    )
    .unwrap();
    let att_json = serde_json::to_value(&att).unwrap();
    assert_eq!(att_json["group_id"], group_id.to_hex());
    assert_eq!(att_json["head_hash"], hex::encode(head_hash));
    assert_eq!(att_json["signature"], hex::encode(&att.signature));
    let decoded_att: FreshnessAttestation = serde_json::from_value(att_json).unwrap();
    assert_eq!(decoded_att, att);
    verify_freshness_attestation(
        &owner_sk.public_key(),
        &rec.pk_recovery,
        &[],
        &decoded_att,
        1_750_000_010,
    )
    .expect("round-tripped FreshnessAttestation verifies");

    // 2. Verify TxtRecordRequest / CheckTxtRequest omit pen_slug_binding when None and include when Some.
    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let pop = sign_host_pop(
        signer.as_ref(),
        Ns1Action::PutTxt,
        "_acme-challenge.app--myfarm.hogmanpens.example",
        "0123456789abcdef0123456789abcdef",
        &group_id.to_hex(),
        &hex::encode(owner_sk.public_key().as_bytes()),
        &"33".repeat(16),
        1_750_000_000,
    )
    .unwrap();
    let req_without = serde_json::to_value(TxtRecordRequest {
        fqdn: "_acme-challenge.app--myfarm.hogmanpens.example".to_owned(),
        value: "0123456789abcdef0123456789abcdef".to_owned(),
        auth: pop.clone(),
        admission_voucher: None,
        pen_slug_binding: None,
    })
    .unwrap();
    assert!(req_without.get("pen_slug_binding").is_none());
    assert!(req_without.get("voucher").is_none());

    let req_with = serde_json::to_value(TxtRecordRequest {
        fqdn: "_acme-challenge.app--myfarm.hogmanpens.example".to_owned(),
        value: "0123456789abcdef0123456789abcdef".to_owned(),
        auth: pop,
        admission_voucher: None,
        pen_slug_binding: Some(binding.clone()),
    })
    .unwrap();
    assert_eq!(req_with["pen_slug_binding"]["pen_slug"], "myfarm");

    // 3. Verify Ns1HttpClient constructor rejects malformed or wrong-group_id bindings.
    let mk_cfg = |base_url: String, b: Option<PenSlugBinding>| Ns1ClientConfig {
        base_url,
        pen_apex: "hogmanpens.example".to_owned(),
        group_id: group_id.to_hex(),
        signer_pubkey: hex::encode(owner_sk.public_key().as_bytes()),
        grant_id: "33".repeat(16),
        pen_slug_binding: b,
        admission_voucher: None,
        host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
        custom_root_pem: None,
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(|| 1_750_000_000)),
    };

    let mut wrong_gid = binding.clone();
    wrong_gid.group_id = GroupId([0x99; 32]);
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(wrong_gid))).is_err());

    let mut zero_epoch = binding.clone();
    zero_epoch.owner_epoch = 0;
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(zero_epoch))).is_err());

    let mut bad_slug = binding.clone();
    bad_slug.pen_slug = "bad\nslug".to_owned();
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(bad_slug))).is_err());

    let mut short_sig = binding.clone();
    short_sig.sig_alg = SigAlg::Ed25519;
    short_sig.signature.truncate(32);
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(short_sig))).is_err());

    // 4. Local mock ns1 HTTP server capturing POST /v1/txt, POST /v1/check, DELETE /v1/txt.
    let captured: Arc<Mutex<Vec<(String, String, serde_json::Value)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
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
            let header_str = std::str::from_utf8(&buf[..header_end]).unwrap();
            let first_line = header_str.lines().next().unwrap();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap().to_owned();
            let path = parts.next().unwrap().to_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_len);
            let json_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            captured_srv
                .lock()
                .unwrap()
                .push((method.clone(), path.clone(), json_body));

            let (status, resp_body) = if path == "/v1/check" {
                ("200 OK", r#"{"ok":true}"#)
            } else if method == "DELETE" {
                ("204 No Content", "")
            } else {
                ("201 Created", r#"{"ok":true}"#)
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        }
    });

    let client = Ns1HttpClient::new_with_insecure_http(
        mk_cfg(format!("http://{addr}"), Some(binding.clone())),
        true,
    )
    .unwrap();

    // Mismatched pen slug in FQDN MUST fail closed before hitting the network!
    assert!(
        client
            .present_txt(
                "_acme-challenge.app--otherfarm.hogmanpens.example",
                "0123456789abcdef0123456789abcdef"
            )
            .await
            .is_err()
    );
    assert!(
        client
            .check_txt("_acme-challenge.app--otherfarm.hogmanpens.example")
            .await
            .is_err()
    );
    assert!(captured.lock().unwrap().is_empty());

    // Matching pen slug sends binding on POST /v1/txt and POST /v1/check, omits it on DELETE /v1/txt.
    client
        .present_txt(
            "_acme-challenge.app--myfarm.hogmanpens.example",
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .unwrap();
    client
        .check_txt("_acme-challenge.app--myfarm.hogmanpens.example")
        .await
        .unwrap();
    client
        .delete_txt(
            "_acme-challenge.app--myfarm.hogmanpens.example",
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .unwrap();
    server.await.unwrap();

    let recorded = captured.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].0, "POST");
    assert_eq!(recorded[0].1, "/v1/txt");
    assert_eq!(
        serde_json::from_value::<PenSlugBinding>(recorded[0].2["pen_slug_binding"].clone())
            .unwrap(),
        binding
    );
    assert_eq!(recorded[1].0, "POST");
    assert_eq!(recorded[1].1, "/v1/check");
    assert_eq!(
        serde_json::from_value::<PenSlugBinding>(recorded[1].2["pen_slug_binding"].clone())
            .unwrap(),
        binding
    );
    assert_eq!(recorded[2].0, "DELETE");
    assert_eq!(recorded[2].1, "/v1/txt");
    assert!(recorded[2].2.get("pen_slug_binding").is_none());
}

#[tokio::test]
async fn eab_request_forwards_pen_slug_binding_only_when_fqdn_is_present() {
    use std::sync::Mutex;

    use hogman_dag::{Ed25519SecretKey, GroupId, PenSlugBinding, sign_pen_slug_binding};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId([0x44; 32]);
    let binding = sign_pen_slug_binding(&owner_sk, group_id, 2, "myfarm").unwrap();
    let signer = Arc::new(Ed25519HostSigner::from_seed(&[0x55; 32]).unwrap());

    let captured: Arc<Mutex<Vec<(String, String, serde_json::Value)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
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
            let header_str = std::str::from_utf8(&buf[..header_end]).unwrap();
            let first_line = header_str.lines().next().unwrap();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap().to_owned();
            let path = parts.next().unwrap().to_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_len);
            let json_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            captured_srv.lock().unwrap().push((method, path, json_body));

            let resp_body = r#"{"kid":"gts-kid-1","hmac_b64url":"AQIDBAUGBwg","contact":"mailto:ops@hogman.example"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        }
    });

    let client = Ns1HttpClient::new_with_insecure_http(
        Ns1ClientConfig {
            base_url: format!("http://{addr}"),
            pen_apex: "hogmanpens.example".to_owned(),
            group_id: group_id.to_hex(),
            signer_pubkey: hex::encode(owner_sk.public_key().as_bytes()),
            grant_id: "33".repeat(16),
            pen_slug_binding: Some(binding.clone()),
            admission_voucher: None,
            host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: None,
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(|| 1_750_000_000)),
        },
        true,
    )
    .unwrap();

    // Mismatched pen slug in FQDN must fail closed locally before hitting ns1.
    assert!(
        client
            .request_gts_eab_for(Some("_acme-challenge.app--otherfarm.hogmanpens.example"))
            .await
            .is_err()
    );
    assert!(captured.lock().unwrap().is_empty());

    // 1. With FQDN present -> forwards pen_slug_binding.
    let creds_with = client
        .request_gts_eab_for(Some("_acme-challenge.app--myfarm.hogmanpens.example"))
        .await
        .expect("EAB with fqdn must succeed");
    assert_eq!(creds_with.key_id, "gts-kid-1");

    // 2. Without FQDN -> omits pen_slug_binding (matches challenge-dns/store.go).
    let creds_without = client
        .request_gts_eab_for(None)
        .await
        .expect("EAB without fqdn must succeed");
    assert_eq!(creds_without.key_id, "gts-kid-1");

    server.await.unwrap();

    let recorded = captured.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].0, "POST");
    assert_eq!(recorded[0].1, "/v1/eab");
    assert_eq!(
        recorded[0].2["fqdn"],
        "_acme-challenge.app--myfarm.hogmanpens.example"
    );
    assert_eq!(
        serde_json::from_value::<PenSlugBinding>(recorded[0].2["pen_slug_binding"].clone())
            .unwrap(),
        binding
    );
    assert_eq!(recorded[1].0, "POST");
    assert_eq!(recorded[1].1, "/v1/eab");
    assert!(recorded[1].2.get("fqdn").is_none());
    assert!(
        recorded[1].2.get("pen_slug_binding").is_none(),
        "pen_slug_binding must be omitted when fqdn is absent"
    );
}

#[tokio::test]
async fn admission_voucher_wire_json_parity_and_ns1_forwarding() {
    use std::sync::Mutex;

    use hogman_dag::{Ed25519SecretKey, GroupId, SignupAdmissionVoucher, sign_pen_slug_binding};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let owner_sk = Ed25519SecretKey::generate().unwrap();
    let group_id = GroupId([0x77; 32]);
    let pen_slug = "myfarm-k7m2";
    let binding = sign_pen_slug_binding(&owner_sk, group_id, 1, pen_slug).unwrap();
    let voucher = SignupAdmissionVoucher {
        version: "v1".to_owned(),
        group_id: group_id.to_hex(),
        pen_slug: pen_slug.to_owned(),
        tier: "free".to_owned(),
        issued_at: 1_750_000_000,
        expires_at: 1_750_000_900,
        nonce: "0123456789abcdef0123456789abcdef".to_owned(),
        signature_hex: "ab".repeat(64),
    };
    let signer = Arc::new(Ed25519HostSigner::from_seed(&[0x66; 32]).unwrap());

    // 1. Verify exact Go challenge-dns/api.go wire JSON key `"voucher"` (NOT `"admission_voucher"`).
    let pop = sign_host_pop(
        signer.as_ref(),
        Ns1Action::PutTxt,
        "_acme-challenge.app--myfarm-k7m2.hogmanpens.example",
        "0123456789abcdef0123456789abcdef",
        &group_id.to_hex(),
        &hex::encode(owner_sk.public_key().as_bytes()),
        &"33".repeat(16),
        1_750_000_000,
    )
    .unwrap();
    let txt_json = serde_json::to_value(TxtRecordRequest {
        fqdn: "_acme-challenge.app--myfarm-k7m2.hogmanpens.example".to_owned(),
        value: "0123456789abcdef0123456789abcdef".to_owned(),
        auth: pop.clone(),
        admission_voucher: Some(voucher.clone()),
        pen_slug_binding: Some(binding.clone()),
    })
    .unwrap();
    assert!(txt_json.get("admission_voucher").is_none());
    assert_eq!(txt_json["voucher"]["version"], "v1");
    assert_eq!(txt_json["voucher"]["group_id"], group_id.to_hex());
    assert_eq!(txt_json["voucher"]["pen_slug"], pen_slug);
    assert_eq!(txt_json["voucher"]["tier"], "free");
    assert_eq!(txt_json["voucher"]["issued_at"], 1_750_000_000);
    assert_eq!(txt_json["voucher"]["expires_at"], 1_750_000_900);
    assert_eq!(txt_json["voucher"]["nonce"], voucher.nonce);
    assert_eq!(txt_json["voucher"]["signature_hex"], voucher.signature_hex);

    // 2. Constructor rejects invalid voucher, wrong group_id, and pen_slug mismatch vs binding.
    let mk_cfg = |base_url: String, v: Option<SignupAdmissionVoucher>| Ns1ClientConfig {
        base_url,
        pen_apex: "hogmanpens.example".to_owned(),
        group_id: group_id.to_hex(),
        signer_pubkey: hex::encode(owner_sk.public_key().as_bytes()),
        grant_id: "33".repeat(16),
        pen_slug_binding: Some(binding.clone()),
        admission_voucher: v,
        host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
        custom_root_pem: None,
        request_timeout: Duration::from_secs(5),
        clock: Some(Arc::new(|| 1_750_000_000)),
    };
    let mut bad_gid = voucher.clone();
    bad_gid.group_id = "99".repeat(32);
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(bad_gid))).is_err());
    let mut bad_slug = voucher.clone();
    bad_slug.pen_slug = "other-k7m2".to_owned();
    assert!(Ns1HttpClient::new(mk_cfg("https://ns1.example".into(), Some(bad_slug))).is_err());

    // 3. Live mock ns1 capturing POST /v1/txt, POST /v1/check, DELETE /v1/txt,
    //    POST /v1/eab (with fqdn), and POST /v1/eab (without fqdn).
    let captured: Arc<Mutex<Vec<(String, String, serde_json::Value)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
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
            let header_str = std::str::from_utf8(&buf[..header_end]).unwrap();
            let first_line = header_str.lines().next().unwrap();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap().to_owned();
            let path = parts.next().unwrap().to_owned();
            let content_len = header_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_len);
            let json_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            captured_srv
                .lock()
                .unwrap()
                .push((method.clone(), path.clone(), json_body));

            let (status, resp_body) = if path == "/v1/eab" {
                (
                    "201 Created",
                    r#"{"kid":"gts-kid-1","hmac_b64url":"AQIDBAUGBwg","contact":"mailto:ops@hogman.example"}"#,
                )
            } else if path == "/v1/check" {
                ("200 OK", r#"{"ok":true}"#)
            } else if method == "DELETE" {
                ("204 No Content", "")
            } else {
                ("201 Created", r#"{"ok":true}"#)
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        }
    });

    let client = Ns1HttpClient::new_with_insecure_http(
        mk_cfg(format!("http://{addr}"), Some(voucher.clone())),
        true,
    )
    .unwrap();

    client
        .present_txt(
            "_acme-challenge.app--myfarm-k7m2.hogmanpens.example",
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .unwrap();
    client
        .check_txt("_acme-challenge.app--myfarm-k7m2.hogmanpens.example")
        .await
        .unwrap();
    client
        .delete_txt(
            "_acme-challenge.app--myfarm-k7m2.hogmanpens.example",
            "0123456789abcdef0123456789abcdef",
        )
        .await
        .unwrap();
    let _ = client
        .request_gts_eab_for(Some("_acme-challenge.app--myfarm-k7m2.hogmanpens.example"))
        .await
        .unwrap();
    let _ = client.request_gts_eab_for(None).await.unwrap();
    server.await.unwrap();

    let recorded = captured.lock().unwrap();
    assert_eq!(recorded.len(), 5);
    // POST /v1/txt -> carries "voucher"
    assert_eq!(recorded[0].0, "POST");
    assert_eq!(recorded[0].1, "/v1/txt");
    assert_eq!(
        serde_json::from_value::<SignupAdmissionVoucher>(recorded[0].2["voucher"].clone()).unwrap(),
        voucher
    );
    // POST /v1/check -> carries "voucher"
    assert_eq!(recorded[1].0, "POST");
    assert_eq!(recorded[1].1, "/v1/check");
    assert_eq!(
        serde_json::from_value::<SignupAdmissionVoucher>(recorded[1].2["voucher"].clone()).unwrap(),
        voucher
    );
    // DELETE /v1/txt -> omits "voucher"
    assert_eq!(recorded[2].0, "DELETE");
    assert_eq!(recorded[2].1, "/v1/txt");
    assert!(recorded[2].2.get("voucher").is_none());
    // POST /v1/eab (with fqdn) -> carries "voucher"
    assert_eq!(recorded[3].0, "POST");
    assert_eq!(recorded[3].1, "/v1/eab");
    assert_eq!(
        serde_json::from_value::<SignupAdmissionVoucher>(recorded[3].2["voucher"].clone()).unwrap(),
        voucher
    );
    // POST /v1/eab (without fqdn) -> omits "voucher"
    assert_eq!(recorded[4].0, "POST");
    assert_eq!(recorded[4].1, "/v1/eab");
    assert!(recorded[4].2.get("voucher").is_none());
}

#[tokio::test]
async fn eab_response_zeroize_on_drop_redacted_debug_and_redacted_json_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<EabResponse>();
    assert_zeroize_on_drop::<GtsEabCredentials>();

    let secret_hmac = "SUPER_SECRET_EAB_HMAC_B64URL_9876";
    let resp = EabResponse {
        kid: "gts-kid-42".into(),
        hmac_b64url: secret_hmac.into(),
        contact: "mailto:ops@example.com".into(),
    };
    let dbg = format!("{resp:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("gts-kid-42"));
    assert!(
        !dbg.contains(secret_hmac),
        "EabResponse Debug must redact hmac_b64url"
    );

    // Malformed EAB JSON from ns1 must NOT leak raw hmac_b64url bytes in error messages.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let secret_body =
        format!("{{\"kid\":\"k1\",\"hmac_b64url\":\"{secret_hmac}\",\"contact\":12345}}");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            secret_body.len(),
            secret_body
        );
        let _ = sock.write_all(http_resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let signer = Arc::new(Ed25519HostSigner::generate().unwrap());
    let client = Ns1HttpClient::new_with_insecure_http(
        Ns1ClientConfig {
            base_url: format!("http://{addr}"),
            pen_apex: "hogmanpens.example".to_owned(),
            group_id: "11".repeat(32),
            signer_pubkey: "22".repeat(32),
            grant_id: "33".repeat(16),
            pen_slug_binding: None,
            admission_voucher: None,
            host_signer: Arc::clone(&signer) as Arc<dyn HostKeySigner>,
            custom_root_pem: None,
            request_timeout: Duration::from_secs(5),
            clock: Some(Arc::new(|| 1_750_000_000)),
        },
        true,
    )
    .unwrap();

    let err = client
        .request_gts_eab_for(None)
        .await
        .expect_err("malformed EAB JSON must fail")
        .to_string();
    server.await.unwrap();
    assert!(err.contains("line") && err.contains("column"));
    assert!(
        !err.contains(secret_hmac),
        "request_gts_eab_for JSON error must redact secret payload: {err}"
    );
}
