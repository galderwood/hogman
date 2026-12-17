use std::sync::Arc;

use instant_acme::Problem;

use super::*;
use crate::Result;

fn mk_problem(status: Option<u16>, ty: Option<&str>, detail: Option<&str>) -> Problem {
    Problem {
        r#type: ty.map(str::to_owned),
        detail: detail.map(str::to_owned),
        status,
        subproblems: vec![],
    }
}

#[test]
fn failover_policy_only_allows_429_5xx_and_outages() {
    // 429 rate limit -> YES failover
    let rl = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many certificates for registered domain"),
    ));
    assert!(should_failover_to_fallback(&rl));

    // 503 server error -> YES failover
    let s503 = classify_acme_problem(mk_problem(
        Some(503),
        Some("urn:ietf:params:acme:error:serverInternal"),
        Some("service temporarily overloaded"),
    ));
    assert!(should_failover_to_fallback(&s503));

    // Transport outage -> YES failover
    assert!(should_failover_to_fallback(&AcmeError::CaUnavailable {
        status: None,
        message: "connection refused".into(),
    }));

    // Duplicate-cert 429 -> NO failover
    let dup = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many certificates already issued for exact set of identifiers"),
    ));
    assert!(!should_failover_to_fallback(&dup));

    // Too many failed authorizations 429 -> NO failover
    let failed_auth = classify_acme_problem(mk_problem(
        Some(429),
        Some("urn:ietf:params:acme:error:rateLimited"),
        Some("too many failed authorizations recently"),
    ));
    assert!(!should_failover_to_fallback(&failed_auth));

    // Malformed / R-LDH / rejectedIdentifier / DNS / unauthorized -> NEVER failover
    for (status, ty, detail) in [
        (
            Some(400),
            "urn:ietf:params:acme:error:malformed",
            "malformed order",
        ),
        (
            Some(400),
            "urn:ietf:params:acme:error:rejectedIdentifier",
            "policy forbids issuing for name",
        ),
        (
            Some(400),
            "urn:ietf:params:acme:error:dns",
            "DNS problem: NXDOMAIN looking up TXT",
        ),
        (
            Some(403),
            "urn:ietf:params:acme:error:unauthorized",
            "incorrect TXT record",
        ),
    ] {
        let err = classify_acme_problem(mk_problem(status, Some(ty), Some(detail)));
        assert!(
            !should_failover_to_fallback(&err),
            "must NOT fail over on {ty}"
        );
    }

    // DNS client error -> NEVER failover
    assert!(!should_failover_to_fallback(&AcmeError::DnsChallenge(
        "ns1 returned HTTP 429".into()
    )));
}

struct DummyDnsClient;

impl crate::ns1::Dns01Client for DummyDnsClient {
    fn present_txt<'a>(
        &'a self,
        _challenge_fqdn: &'a str,
        _value: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_txt<'a>(
        &'a self,
        _challenge_fqdn: &'a str,
        _value: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn request_gts_eab<'a>(
        &'a self,
        _challenge_fqdn: Option<&'a str>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<crate::ns1::GtsEabCredentials>> + Send + 'a>,
    > {
        Box::pin(async { Err(AcmeError::Protocol("unused".into())) })
    }
}

#[tokio::test]
async fn check_ari_renewal_acquires_fqdn_lock_before_reading_or_updating_meta() {
    let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-ari-lock-{nonce}"));
    let mut cfg = AcmeConfig::new("hogmanpens.example", &dir);
    cfg.primary_ca_url = "https://acme.example/directory".into();
    cfg.fallback_ca_url = None;

    let mgr = CertManager::new(cfg, Arc::new(DummyDnsClient)).unwrap();
    let fqdn = "app--pen.hogmanpens.example";

    // Hold the per-FQDN lock externally; check_ari_renewal must fail closed with
    // Storage error instead of locklessly reading/overwriting meta.json.
    let held_lock = mgr.storage().try_lock(fqdn).unwrap();
    let err = mgr.check_ari_renewal(fqdn).await.unwrap_err();
    assert!(
        matches!(err, AcmeError::Storage(_)),
        "expected Storage lock contention error, got {err:?}"
    );
    drop(held_lock);

    // Once the lock is released, check_ari_renewal succeeds cleanly.
    let decision = mgr.check_ari_renewal(fqdn).await.unwrap();
    assert!(matches!(decision, RenewalDecision::RenewNow { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cert_manager_rejects_plaintext_http_urls_by_default_and_allows_explicit_opt_in() {
    let nonce = hex::encode(crate::ns1::random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-http-gate-{nonce}"));

    // 1. Default AcmeConfig has allow_insecure_http == false and refuses http:// primary CA.
    let mut primary_http = AcmeConfig::new("hogmanpens.example", &dir);
    assert!(!primary_http.allow_insecure_http);
    primary_http.primary_ca_url = "http://127.0.0.1:14000/dir".into();
    primary_http.fallback_ca_url = None;
    assert!(matches!(
        CertManager::new(primary_http, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    // 2. Default also refuses http:// fallback CA even when primary is https://.
    let mut fallback_http = AcmeConfig::new("hogmanpens.example", &dir);
    fallback_http.primary_ca_url = "https://acme.example/directory".into();
    fallback_http.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
    assert!(matches!(
        CertManager::new(fallback_http, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    // 3. Explicit allow_insecure_http = true permits http:// for test/dev harnesses...
    let mut opt_in = AcmeConfig::new("hogmanpens.example", &dir);
    opt_in.primary_ca_url = "http://127.0.0.1:14000/dir".into();
    opt_in.fallback_ca_url = Some("http://127.0.0.1:14001/dir".into());
    opt_in.allow_insecure_http = true;
    assert!(CertManager::new(opt_in, Arc::new(DummyDnsClient)).is_ok());

    // 4. ...while still rejecting embedded credentials and non-HTTP(S) schemes.
    let mut creds_url = AcmeConfig::new("hogmanpens.example", &dir);
    creds_url.primary_ca_url = "http://user:pass@127.0.0.1:14000/dir".into();
    creds_url.fallback_ca_url = None;
    creds_url.allow_insecure_http = true;
    assert!(matches!(
        CertManager::new(creds_url, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    let mut ftp_url = AcmeConfig::new("hogmanpens.example", &dir);
    ftp_url.primary_ca_url = "ftp://127.0.0.1:14000/dir".into();
    ftp_url.fallback_ca_url = None;
    ftp_url.allow_insecure_http = true;
    assert!(matches!(
        CertManager::new(ftp_url, Arc::new(DummyDnsClient)),
        Err(AcmeError::Protocol(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
