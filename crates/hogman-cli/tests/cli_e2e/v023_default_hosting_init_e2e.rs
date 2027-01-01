//! Subprocess E2E guards that require inspecting real process stdout/stderr or ambient OS
//! environment variables (`B3` recovery-phrase emission on HTTP 500 registry failures, `N7`
//! ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` bypass, and `S10` `--json` argv claim-code
//! warning).

use crate::common;

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use common::CliHarness;
use common::mock_registry::MockRegistry;
use hogman_cli::state::ClientStore;
use hogman_dag::RecoveryPhrase;
use hogman_dag::test_support::TempStateDir;

const PHRASE_HEADER: &str = "Write down your 24-word offline recovery phrase (shown ONCE):";

fn default_state_harness(home: &Path) -> CliHarness {
    let xdg = home.join("xdg");
    std::fs::create_dir_all(&xdg).expect("create xdg dir");
    CliHarness::new(home)
        .without_env("HOGMAN_STATE_DIR")
        .with_env("HOME", home)
        .with_env("XDG_STATE_HOME", &xdg)
        .with_env("NO_COLOR", "1")
        .with_env("HOGMAN_NO_SERVICE", "1")
}

fn assert_single_recovery_phrase(primary: &str, other: &str, primary_label: &str) {
    assert_eq!(
        primary.matches(PHRASE_HEADER).count(),
        1,
        "expected recovery phrase header strictly once on {primary_label}:\nprimary:\n{primary}\nother:\n{other}"
    );
    assert_eq!(
        other.matches(PHRASE_HEADER).count(),
        0,
        "recovery phrase header must not appear on opposite stream:\nother:\n{other}"
    );
    let after_header = primary.split_once(PHRASE_HEADER).expect("header present").1;
    let phrase_line = after_header
        .lines()
        .find(|line| !line.trim().is_empty())
        .expect("expected phrase line after header")
        .trim();
    assert_eq!(
        phrase_line.split_whitespace().count(),
        24,
        "expected 24 recovery words in {phrase_line:?}"
    );
    RecoveryPhrase::parse(phrase_line).expect("recovery phrase must be valid BIP-39");
    assert_eq!(
        primary.matches(phrase_line).count() + other.matches(phrase_line).count(),
        1,
        "recovery phrase must be printed strictly once across stdout/stderr"
    );
}

#[derive(Clone)]
struct FailEntriesProxyState {
    upstream: String,
    client: reqwest::Client,
}

async fn proxy_fail_entries(
    State(st): State<FailEntriesProxyState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path();
    if method == Method::POST && path.starts_with("/v2/pens/") && path.ends_with("/entries") {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "simulated seq=2 append failure",
        )
            .into_response();
    }
    let target = format!(
        "{}{}",
        st.upstream.trim_end_matches('/'),
        uri.path_and_query().map_or("/", |pq| pq.as_str())
    );
    let mut req = st.client.request(method, &target).body(body);
    for (k, v) in &headers {
        req = req.header(k, v);
    }
    let Ok(resp) = req.send().await else {
        return (StatusCode::BAD_GATEWAY, "proxy error").into_response();
    };
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_bytes = resp.bytes().await.unwrap_or_default();
    let mut out = Response::builder()
        .status(status)
        .body(Body::from(resp_bytes))
        .expect("build proxy response");
    for (k, v) in &resp_headers {
        if k == axum::http::header::CONTENT_LENGTH || k == axum::http::header::TRANSFER_ENCODING {
            continue;
        }
        out.headers_mut().insert(k, v.clone());
    }
    out
}

#[tokio::test]
async fn b3_init_still_prints_recovery_phrase_when_seq2_append_returns_500() {
    let registry = MockRegistry::start().await;
    let proxy_state = FailEntriesProxyState {
        upstream: registry.url_str(),
        client: reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("reqwest client"),
    };
    let app = Router::new()
        .fallback(any(proxy_fail_entries))
        .with_state(proxy_state);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind proxy");
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_bg.cancelled().await })
            .await;
    });

    let home = TempStateDir::new("b3-500");
    let state_dir = home
        .child("xdg")
        .join(hogman_cli::dev_guard::CLI_BINARY_NAME);
    let out = default_state_harness(home.path())
        .run(&[
            "--allow-insecure-http",
            "init",
            "--registry",
            &proxy_url,
            "--pen",
            "b3farm",
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--no-service",
            "--no-browser-setup",
        ])
        .await;
    assert!(
        out.success(),
        "hogman init must remain non-fatal when seq=2 append returns 500:\nstdout:\n{}\nstderr:\n{}",
        out.stdout,
        out.stderr
    );

    assert_single_recovery_phrase(&out.stdout, &out.stderr, "stdout");
    assert!(
        out.stdout.contains(&format!(
            "✓ Created pen 'b3farm' (b3farm.{})",
            hogman_cli::cli::DEFAULT_PEN_APEX
        )),
        "expected concise created checkmark on stdout:\n{}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("✓ Hosting enabled"),
        "must not claim hosting enabled when seq=2 grant failed:\n{}",
        out.stdout
    );
    assert!(
        out.stderr.contains("hogman status --sync")
            && !out.stderr.contains("hogman server enable"),
        "expected stderr warning instructing user to run `hogman status --sync` (without removed server enable):\n{}",
        out.stderr
    );

    let store = ClientStore::open_readonly(state_dir).expect("open store");
    let rec = store.find_by_slug("b3farm").expect("pen b3farm stored");
    let state = registry
        .authority_state(rec.group_id)
        .expect("pen present in mock registry");
    assert_eq!(state.head_seq(), 1, "only Genesis (seq=1) should be committed");

    cancel.cancel();
    let _ = proxy_task.await;
}

async fn always_500_create_pen(method: Method, uri: Uri) -> Response {
    if method == Method::POST && uri.path() == "/v2/pens" {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "simulated create_pen failure",
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "not found").into_response()
}

#[tokio::test]
async fn b3_init_prints_recovery_phrase_once_when_create_pen_returns_500() {
    let app = Router::new().fallback(any(always_500_create_pen));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock 500 registry");
    let reg_url = format!("http://{}", listener.local_addr().unwrap());
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_bg.cancelled().await })
            .await;
    });

    // 1. Non-JSON mode: exits non-zero and prints the 24-word recovery phrase strictly once on stdout.
    let home = TempStateDir::new("b3-create-500");
    let out = default_state_harness(home.path())
        .run(&[
            "--allow-insecure-http",
            "init",
            "--registry",
            &reg_url,
            "--pen",
            "failpen",
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--no-service",
            "--no-browser-setup",
        ])
        .await;
    assert!(
        !out.success(),
        "hogman init must exit non-zero when POST /v2/pens returns 500:\nstdout:\n{}\nstderr:\n{}",
        out.stdout,
        out.stderr
    );
    assert_single_recovery_phrase(&out.stdout, &out.stderr, "stdout");
    assert!(
        !out.stdout.contains("✓ Created pen") && !out.stdout.contains("Ready! Next steps:"),
        "failed create_pen must not claim creation or Ready!:\n{}",
        out.stdout
    );
    assert!(
        out.stderr.contains("hogman pen register failpen"),
        "expected retry hint on stderr:\n{}",
        out.stderr
    );

    // 2. `--json` mode: exits non-zero and prints the 24-word recovery phrase strictly once on stderr.
    let home_json = TempStateDir::new("b3-create-500-json");
    let out_j = default_state_harness(home_json.path())
        .run(&[
            "--allow-insecure-http",
            "--json",
            "init",
            "--registry",
            &reg_url,
            "--pen",
            "failpenjson",
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--no-service",
            "--no-browser-setup",
        ])
        .await;
    assert!(
        !out_j.success(),
        "hogman init --json must exit non-zero when POST /v2/pens returns 500:\nstdout:\n{}\nstderr:\n{}",
        out_j.stdout,
        out_j.stderr
    );
    assert_single_recovery_phrase(&out_j.stderr, &out_j.stdout, "stderr");

    cancel.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn n7_and_s10_subprocess_ignores_ambient_proxy_env_doctor_warns_and_json_warns_argv_code() {
    let tmp = TempStateDir::new("n7-proxy-env");
    let owner_dir = tmp.child("owner");
    std::fs::create_dir_all(&owner_dir).unwrap();

    // 1. Bind a local trap TCP listener simulating an ambient proxy that MUST NEVER be dialed!
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_bg = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = trap_listener.accept().await {
            trap_hits_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    // 2. Bind a loopback relay `/ping` responder + live `MockRegistry`.
    let ping_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ping_addr = ping_listener.local_addr().unwrap();
    let ping_task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((mut sock, _)) = ping_listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    let registry = MockRegistry::start().await;

    let base = CliHarness::new(&owner_dir).with_env("HOGMAN_NO_SERVICE", "1");
    let _ = base
        .run_json(&[
            "--allow-insecure-http",
            "--json",
            "init",
            "--pen",
            "proxypen",
            "--handle",
            "alice",
            "--device-name",
            "alice-mac",
            "--registry",
            registry.public_url().as_str(),
            "--no-service",
            "--no-browser-setup",
        ])
        .await;

    let trap_proxy_url = format!("http://trapuser:SECRET_TRAP_PASS@{trap_addr}");
    let with_trap_env = base
        .clone()
        .with_env("HTTP_PROXY", &trap_proxy_url)
        .with_env("HTTPS_PROXY", &trap_proxy_url)
        .with_env("ALL_PROXY", &trap_proxy_url)
        .with_env("http_proxy", &trap_proxy_url)
        .with_env("https_proxy", &trap_proxy_url)
        .with_env("all_proxy", &trap_proxy_url);

    // 3. `hogman status --sync` with ambient proxy env vars MUST make ZERO connections to trap!
    let sync_out = with_trap_env
        .run(&[
            "--allow-insecure-http",
            "--json",
            "status",
            "--sync",
            "--pen",
            "proxypen",
        ])
        .await;
    assert!(
        sync_out.success(),
        "hogman status --sync must bypass ambient proxy env vars; stderr:\n{}",
        sync_out.stderr
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "N7: hogman status --sync subprocess MUST make ZERO connections to ambient proxy trap"
    );

    // 4. `hogman doctor --json` with ambient proxy env vars MUST bypass trap, emit
    //    `env_proxy_ignored`, and never leak raw proxy credentials!
    let doc_out = with_trap_env
        .run(&[
            "--allow-insecure-http",
            "--json",
            "doctor",
            "--relay",
            &format!("http://{ping_addr}"),
        ])
        .await;
    assert!(
        doc_out.success(),
        "hogman doctor must succeed:\nstdout:\n{}\nstderr:\n{}",
        doc_out.stdout,
        doc_out.stderr
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "N7: hogman doctor subprocess MUST make ZERO connections to ambient proxy trap"
    );
    let doc_json: Value = serde_json::from_str(&doc_out.stdout).expect("valid doctor JSON");
    let env_check = doc_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == "env_proxy_ignored")
        .expect("N7: doctor must emit env_proxy_ignored warning when proxy env vars are set");
    assert_eq!(env_check["status"], "warn");
    let detail = env_check["detail"].as_str().unwrap_or("");
    assert!(
        detail.contains("HTTPS_PROXY")
            && detail.contains("HTTP_PROXY")
            && detail.contains("~/.hogman/config.json")
            && detail.contains("\"proxy\""),
        "unexpected env_proxy_ignored detail: {detail}"
    );
    assert!(
        !doc_out.stdout.contains("SECRET_TRAP_PASS")
            && !doc_out.stderr.contains("SECRET_TRAP_PASS")
            && !doc_out.stdout.contains("trapuser"),
        "N7: doctor must NEVER echo raw proxy env credentials"
    );

    // 5. S10: Positional argv claim-code warning MUST be emitted to stderr EVEN under `--json`!
    let s10_dir = tmp.child("s10-json-code");
    std::fs::create_dir_all(&s10_dir).unwrap();
    let s10_out = CliHarness::new(&s10_dir)
        .with_env("HOGMAN_NO_SERVICE", "1")
        .run(&[
            "--json",
            "init",
            "PIG-ABCD-EFGH",
            "--offline",
            "--pen",
            "s10pen",
            "--handle",
            "alice",
            "--device-name",
            "alice-box",
            "--no-service",
            "--no-browser-setup",
        ])
        .await;
    assert!(
        !s10_out.success(),
        "offline init with claim code must fail before redemption"
    );
    assert!(
        s10_out
            .stderr
            .contains(hogman_cli::cli::POSITIONAL_CLAIM_CODE_ARGV_WARNING),
        "S10: positional argv claim-code warning MUST be emitted to stderr even under --json:\n{}",
        s10_out.stderr
    );

    trap_task.abort();
    ping_task.abort();
    registry.shutdown().await;
}
