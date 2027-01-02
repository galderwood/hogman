//! Hardened V2 signup admission voucher file loading, no-argv claim-code loading,
//! and CLI re-exports of [`hogman_client_ops::ops::admission`] (`#4501`).

use std::io::{IsTerminal, Read as _};
use std::path::Path;

use anyhow::{Context, bail};
use zeroize::Zeroizing;

use hogman_dag::SignupAdmissionVoucher;

use super::terminal::{emit_secret_received_ok, read_structured_secret_line_masked};

pub use hogman_client_ops::ops::admission::{
    CanceledSubscription, DEFAULT_SIGNUP_URL, MAX_ADMISSION_VOUCHER_FILE_BYTES,
    MAX_CLAIM_CODE_FILE_BYTES, OWNER_CANCEL_SUB_DOMAIN, PenRequiredForPaidTier,
    admit_pen_via_signup, admit_pen_via_signup_with_proxy,
    cancel_subscription_via_signup_with_proxy, owner_cancel_sub_payload, validate_claim_code_text,
    validate_pig_claim_code, validate_signup_email, validate_signup_url,
};

pub(super) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let raw = crate::state::read_regular_file_nofollow_bounded_zeroizing(path, max_usize)
        .map_err(|err| anyhow::anyhow!("failed reading {label} '{}': {err}", path.display()))?;
    if raw.is_empty() {
        bail!(
            "{label} '{}' has invalid size 0 bytes (must be 1..={max_bytes} bytes)",
            path.display()
        );
    }
    Ok(raw)
}

pub(super) fn read_stdin_bounded(
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(max_bytes + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading {label} from stdin"))?;
    if raw.is_empty() {
        bail!("no {label} provided on stdin");
    }
    if (raw.len() as u64) > max_bytes {
        bail!("{label} on stdin exceeds {max_bytes}-byte limit");
    }
    Ok(raw)
}

/// Loads, parses, and structurally validates a [`SignupAdmissionVoucher`] from `path`
/// (`O_NOFOLLOW | O_NONBLOCK`, regular file, `<= 16 KiB`) or from stdin when `path == "-"`.
///
/// Never accepts voucher JSON directly on argv (`#4501`).
pub fn read_admission_voucher_file(path: &Path) -> anyhow::Result<SignupAdmissionVoucher> {
    let raw = if path == Path::new("-") {
        read_stdin_bounded(MAX_ADMISSION_VOUCHER_FILE_BYTES, "admission voucher")?
    } else {
        read_regular_file_bounded(
            path,
            MAX_ADMISSION_VOUCHER_FILE_BYTES,
            "admission voucher file",
        )?
    };
    let voucher: SignupAdmissionVoucher = serde_json::from_slice(&raw)
        .context("failed parsing SignupAdmissionVoucher JSON (unknown or malformed fields)")?;
    voucher
        .validate()
        .context("admission voucher failed structural validation")?;
    Ok(voucher)
}

/// Reads a single-use signup claim code from a regular file (`O_NOFOLLOW | O_NONBLOCK`, `<= 256 B`).
///
/// Never accepts a live claim code directly on argv (`#4501`).
pub fn read_claim_code_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let raw = read_regular_file_bounded(path, MAX_CLAIM_CODE_FILE_BYTES, "claim code file")?;
    validate_claim_code_text(&raw)
}

/// Reads a single-use signup claim code from stdin (piped `<= 256 B`, zero echo) or prompts with
/// masked (`*`) terminal feedback and post-Enter format confirmation when attached to an
/// interactive TTY (`#4501`, `#6125`).
pub async fn read_claim_code_stdin_or_prompt() -> anyhow::Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        let entered = read_structured_secret_line_masked(
            "Enter sign-up code (PIG-XXXX-XXXX): ",
            "pass the sign-up code via --claim-code-stdin instead",
        )
        .await?;
        let code = validate_claim_code_text(entered.as_bytes())?;
        emit_secret_received_ok("Claim code received");
        Ok(code)
    } else {
        let raw = read_stdin_bounded(MAX_CLAIM_CODE_FILE_BYTES, "claim code")?;
        validate_claim_code_text(&raw)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::{Json, Router};
    use hogman_client_ops::ops::admission::{AdmittedPen, validate_adopted_pen_slug};
    use hogman_dag::{Ed25519SecretKey, GroupId};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;
    use url::Url;

    use super::*;

    fn sample_voucher(gid: &GroupId, pen_slug: &str, tier: &str) -> SignupAdmissionVoucher {
        SignupAdmissionVoucher {
            version: "v1".to_owned(),
            group_id: gid.to_hex(),
            pen_slug: pen_slug.to_owned(),
            tier: tier.to_owned(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            nonce: "0123456789abcdef0123456789abcdef".to_owned(),
            signature_hex: "ab".repeat(64),
        }
    }

    async fn spawn_mock_signup<F, Fut>(
        handler: F,
    ) -> (Url, CancellationToken, tokio::task::JoinHandle<()>)
    where
        F: Fn(serde_json::Value) -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = (StatusCode, String)> + Send + 'static,
    {
        let app = Router::new().route(
            "/api/v2/admit-pen",
            post(move |Json(req): Json<serde_json::Value>| {
                let h = handler.clone();
                async move { h(req).await }
            }),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let srv_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { srv_cancel.cancelled().await })
                .await;
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), cancel, task)
    }

    #[test]
    fn admitted_pen_debug_redacts_voucher_secrets() {
        let gid = GroupId::generate().unwrap();
        let voucher = sample_voucher(&gid, "myhome-k7m2", "free");
        let admitted = AdmittedPen {
            pen: "myhome-k7m2".to_owned(),
            tier: "free".to_owned(),
            voucher: voucher.clone(),
        };
        let dbg = format!("{admitted:?}");
        assert!(dbg.contains("myhome-k7m2"));
        assert!(dbg.contains("free"));
        assert!(dbg.contains("<redacted>"));
        assert!(
            !dbg.contains(&voucher.nonce),
            "AdmittedPen Debug MUST NOT leak nonce: {dbg}"
        );
        assert!(
            !dbg.contains(&voucher.signature_hex),
            "AdmittedPen Debug MUST NOT leak signature_hex: {dbg}"
        );
    }

    #[test]
    fn v1_validate_adopted_pen_slug_enforces_tier_bindings() {
        // Paid & Work: exact match required (including 16..=20 char slugs).
        for tier in ["paid", "work"] {
            validate_adopted_pen_slug("myhome", "myhome", tier).expect("exact paid/work match");
            validate_adopted_pen_slug("sixteencharsslug", "sixteencharsslug", tier)
                .expect("16-char paid/work slug allowed");
            validate_adopted_pen_slug("twentycharacterpen01", "twentycharacterpen01", tier)
                .expect("20-char paid/work slug allowed");
            assert!(
                validate_adopted_pen_slug("myhome", "attacker-slug", tier).is_err(),
                "{tier} must reject attacker slug"
            );
            assert!(
                validate_adopted_pen_slug("myhome", "myhome-k7m2", tier).is_err(),
                "{tier} must reject suffixed slug when exact slug requested"
            );
        }

        // Free: strict 8-char random base32 OR legacy `<pen>-<4char>` and `pen.len() + 5 <= MAX_PEN_LEN`.
        validate_adopted_pen_slug("myhome", "myhome-k7m2", "free")
            .expect("valid free suffix accepted");
        validate_adopted_pen_slug("fifteenchars123", "fifteenchars123-a9z2", "free")
            .expect("15-char base + 5 == 20 base32 accepted");
        validate_adopted_pen_slug("fifteenchars123", "fifteenchars123-a9f0", "free")
            .expect("15-char base + 5 == 20 legacy hex accepted");

        for bad_assigned in [
            "evil-k7m2",    // attacker base slug
            "myhome-K7M2",  // uppercase suffix
            "myhome-k7m29", // 5-char suffix
            "myhome-k7m",   // 3-char suffix
            "myhome-k7-2",  // hyphen inside suffix
            "myhome",       // bare slug without suffix
        ] {
            assert!(
                validate_adopted_pen_slug("myhome", bad_assigned, "free").is_err(),
                "free tier must reject {bad_assigned:?}"
            );
        }

        // 16-char base exceeds free-tier base length (16 + 5 > 20).
        assert!(
            validate_adopted_pen_slug("sixteencharsslug", "sixteencharsslug-a1b2", "free").is_err(),
            "free tier must reject base slug > 15 bytes"
        );
    }

    #[tokio::test]
    async fn v1_admit_pen_via_signup_rejects_mismatched_paid_work_and_free_slugs_over_http() {
        let gid = GroupId::generate().unwrap();

        // 1. Phished paid signup returning attacker slug MUST fail closed.
        let gid_c = gid;
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, "evilpen", "paid");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "evilpen",
                        "tier": "paid",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("paid tier must reject attacker slug");
        assert!(
            err.to_string().contains("mismatched paid pen slug"),
            "err: {err}"
        );
        cancel.cancel();
        let _ = task.await;

        // 2. Phished work signup returning attacker slug MUST fail closed.
        let gid_c = gid;
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, "evilwork", "work");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "evilwork",
                        "tier": "work",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "mywork",
            Some("alice@example.com"),
        )
        .await
        .expect_err("work tier must reject attacker slug");
        assert!(
            err.to_string().contains("mismatched work pen slug"),
            "err: {err}"
        );
        cancel.cancel();
        let _ = task.await;

        // 3. Paid 18-char slug succeeds (not prematurely rejected before signup).
        let gid_c = gid;
        let long_paid = "mycustompaidpen001";
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let v = sample_voucher(&gid_c, long_paid, "paid");
            async move {
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": long_paid,
                        "tier": "paid",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;
        let admitted = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            long_paid,
            Some("alice@example.com"),
        )
        .await
        .expect("18-char paid slug must succeed");
        assert_eq!(admitted.pen, long_paid);
        assert_eq!(admitted.tier, "paid");
        cancel.cancel();
        let _ = task.await;

        // 4. Free tier accepts `<pen>-[a-z0-9]{4}` and rejects evil/bare/bad-suffix responses.
        for (assigned, should_ok) in [
            ("myhome-k7m2", true),
            ("evil-k7m2", false),
            ("myhome-k7m29", false),
            ("myhome", false),
        ] {
            let gid_c = gid;
            let assigned_owned = assigned.to_owned();
            let (url, cancel, task) = spawn_mock_signup(move |_req| {
                let v = sample_voucher(&gid_c, &assigned_owned, "free");
                let pen = assigned_owned.clone();
                async move {
                    (
                        StatusCode::CREATED,
                        serde_json::json!({
                            "ok": true,
                            "group_id": gid_c.to_hex(),
                            "pen": pen,
                            "tier": "free",
                            "voucher": v,
                        })
                        .to_string(),
                    )
                }
            })
            .await;
            let res = admit_pen_via_signup(
                &url,
                "PIG-AAAA-BBBB",
                &gid,
                "myhome",
                Some("alice@example.com"),
            )
            .await;
            assert_eq!(
                res.is_ok(),
                should_ok,
                "assigned={assigned:?} expected ok={should_ok}, got {res:?}"
            );
            cancel.cancel();
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn v4_non_json_error_body_reports_status_and_exact_byte_length_without_echoing_or_truncating()
     {
        let gid = GroupId::generate().unwrap();
        let secret_html = format!(
            "<html><body>502 INTERNAL-SECRET-SENTINEL-{}</body></html>",
            "X".repeat(400)
        );
        let expected_len = secret_html.len();
        let body_c = secret_html.clone();
        let (url, cancel, task) = spawn_mock_signup(move |_req| {
            let b = body_c.clone();
            async move { (StatusCode::BAD_GATEWAY, b) }
        })
        .await;

        let err = admit_pen_via_signup(
            &url,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("502 HTML body must fail");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 502"), "expected HTTP 502, got: {msg}");
        assert!(
            msg.contains(&format!(
                "Bad Gateway (non-JSON response body, {expected_len} bytes)"
            )),
            "expected status reason + exact byte length, got: {msg}"
        );
        assert!(
            !msg.contains("INTERNAL-SECRET-SENTINEL") && !msg.contains("<html>"),
            "non-JSON error body MUST NOT echo or truncate raw HTML content: {msg}"
        );

        cancel.cancel();
        let _ = task.await;

        // Valid JSON `{"error": "..."}` sanitizes control/BiDi chars without truncating.
        let long_err_tail = "TAIL_MARKER_UNTRUNCATED";
        let json_err_msg = format!(
            "bad\x1b[31m\u{202E}code-{}-{long_err_tail}",
            "z".repeat(300)
        );
        let json_body = serde_json::json!({ "error": json_err_msg }).to_string();
        let (url2, cancel2, task2) = spawn_mock_signup(move |_req| {
            let b = json_body.clone();
            async move { (StatusCode::FORBIDDEN, b) }
        })
        .await;
        let err2 = admit_pen_via_signup(
            &url2,
            "PIG-AAAA-BBBB",
            &gid,
            "myhome",
            Some("alice@example.com"),
        )
        .await
        .expect_err("403 JSON error must fail");
        let msg2 = err2.to_string();
        assert!(msg2.contains("HTTP 403"), "got: {msg2}");
        assert!(
            msg2.contains(long_err_tail),
            "JSON error message must not be truncated at 256 chars: {msg2}"
        );
        assert!(
            !msg2.contains('\x1b') && !msg2.contains('\u{202E}'),
            "JSON error message must escape control/BiDi chars: {msg2}"
        );
        cancel2.cancel();
        let _ = task2.await;
    }

    #[tokio::test]
    async fn phase2b_claim_code_format_and_optional_email_admission() {
        assert_eq!(
            validate_pig_claim_code("PIG-AB12-CD34").unwrap().as_str(),
            "PIG-AB12-CD34"
        );
        for bad in [
            "",
            "pig-ab12-cd34",
            "PIG-AB1-CD34",
            "PIG-AB12-CD345",
            "HOG-AB12-CD34",
            "PIG-AB_2-CD34",
            "PIG-AB 2-CD34",
        ] {
            assert!(
                validate_pig_claim_code(bad).is_err(),
                "invalid claim code {bad:?} must fail closed"
            );
        }

        let gid = GroupId::generate().unwrap();
        let gid_c = gid;
        let seen_email_present = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let seen_bg = std::sync::Arc::clone(&seen_email_present);
        let (url, cancel, task) = spawn_mock_signup(move |req| {
            let v = sample_voucher(&gid_c, "myhome-a1b2", "free");
            let flag = std::sync::Arc::clone(&seen_bg);
            async move {
                flag.store(
                    req.get("email").is_some_and(|val| !val.is_null()),
                    std::sync::atomic::Ordering::SeqCst,
                );
                (
                    StatusCode::CREATED,
                    serde_json::json!({
                        "ok": true,
                        "group_id": gid_c.to_hex(),
                        "pen": "myhome-a1b2",
                        "tier": "free",
                        "voucher": v,
                    })
                    .to_string(),
                )
            }
        })
        .await;

        let admitted = admit_pen_via_signup(&url, "PIG-AB12-CD34", &gid, "myhome", None)
            .await
            .expect("claim code redemption must succeed without email");
        assert_eq!(admitted.pen, "myhome-a1b2");
        assert!(
            !seen_email_present.load(std::sync::atomic::Ordering::SeqCst),
            "omitted email must not send a non-null email field"
        );

        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn cancel_subscription_404_only_skips_no_active_subscription_json() {
        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();

        async fn spawn_cancel_server<F, Fut>(
            handler: F,
        ) -> (Url, CancellationToken, tokio::task::JoinHandle<()>)
        where
            F: Fn() -> Fut + Clone + Send + Sync + 'static,
            Fut: std::future::Future<Output = (StatusCode, String)> + Send + 'static,
        {
            let app = Router::new().route(
                "/api/v2/cancel-subscription",
                post(move || {
                    let h = handler.clone();
                    async move { h().await }
                }),
            );
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();
            let srv_cancel = cancel.clone();
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { srv_cancel.cancelled().await })
                    .await;
            });
            (Url::parse(&format!("http://{addr}")).unwrap(), cancel, task)
        }

        // Exact hogman-signup 404 JSON -> Ok(None) (pre-upgrade broker without `code`).
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "no active Stripe subscription found for this pen" })
                    .to_string(),
            )
        })
        .await;
        let res = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect("exact no-active-subscription 404 must return Ok(None)");
        assert!(res.is_none());
        cancel.cancel();
        let _ = task.await;

        // RX-13: Structured `code: "no_active_subscription"` -> Ok(None) regardless of error prose.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "no_active_subscription",
                    "error": "nothing to cancel"
                })
                .to_string(),
            )
        })
        .await;
        let res = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect("structured no_active_subscription 404 must return Ok(None)");
        assert!(res.is_none());
        cancel.cancel();
        let _ = task.await;

        // RX-13: Structured non-matching `code` fails closed even if prose mentions subscription.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "pen_not_found",
                    "error": "no active Stripe subscription found for this pen"
                })
                .to_string(),
            )
        })
        .await;
        cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("non-matching structured code must fail closed");
        cancel.cancel();
        let _ = task.await;

        // Generic plain-text/HTML 404 (e.g. wrong --signup-url) -> fails closed.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                "<html>404 Not Found</html>".to_owned(),
            )
        })
        .await;
        let err = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("HTML 404 must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("HTTP 404"), "expected HTTP 404, got: {msg}");
        assert!(
            msg.contains("non-JSON response body"),
            "expected non-JSON detail without echoing HTML, got: {msg}"
        );
        assert!(!msg.contains("<html>"), "must not echo raw HTML: {msg}");
        cancel.cancel();
        let _ = task.await;

        // Unrelated JSON 404 (e.g. unknown pen) -> fails closed.
        let (url, cancel, task) = spawn_cancel_server(|| async {
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "unknown pen" }).to_string(),
            )
        })
        .await;
        let err = cancel_subscription_via_signup_with_proxy(&url, &sk_owner, &gid, 1, None)
            .await
            .expect_err("unknown pen 404 must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("HTTP 404") && msg.contains("unknown pen"),
            "expected HTTP 404 unknown pen, got: {msg}"
        );
        cancel.cancel();
        let _ = task.await;
    }

    #[tokio::test]
    async fn signup_and_cancel_transport_errors_format_cleanly_without_url_duplication() {
        let gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let dead_url = Url::parse(&format!("http://{addr}")).unwrap();

        let admit_err = admit_pen_via_signup(&dead_url, "PIG-AB12-CD34", &gid, "myhome", None)
            .await
            .expect_err("dead loopback signup endpoint must fail");
        let admit_msg = format!("{admit_err:#}");
        assert_eq!(
            admit_msg,
            format!("signup admission failed: {addr}: connection refused")
        );
        assert!(!admit_msg.contains("/api/v2/admit-pen"));
        assert!(!admit_msg.contains("error sending request for url ("));

        let cancel_err =
            cancel_subscription_via_signup_with_proxy(&dead_url, &sk_owner, &gid, 1, None)
                .await
                .expect_err("dead loopback cancel endpoint must fail");
        let cancel_msg = format!("{cancel_err:#}");
        assert_eq!(
            cancel_msg,
            format!("subscription cancellation failed: {addr}: connection refused")
        );
        assert!(!cancel_msg.contains("/api/v2/cancel-subscription"));
        assert!(!cancel_msg.contains("error sending request for url ("));
    }
}
