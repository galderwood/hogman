//! Live mock-registry E2E tests for `v0.2.3` default-hosting `hogman init` (`#4805`, `B3`, `S9`):
//! - Happy path (no `--client-only`): verifies `head_seq == 2`, 90-day Root-Pen `IssueCertGrant`,
//!   `hostd.json` + `hostd.key` (mode `0600` on Unix, holding `sk_transport`), and the 24-word
//!   recovery phrase printed strictly once.
//! - B3 regression: mock registry returns HTTP 500 on seq=2 `POST /v2/pens/{gid}/entries` and
//!   verifies the 24-word recovery phrase is STILL printed cleanly with a `hogman server enable`
//!   warning instead of being lost on post-Genesis failure.
//! - B3 regression: mock registry returns HTTP 500 on `POST /v2/pens` (`create_pen`) and verifies
//!   `hogman init` exits non-zero AND still prints the 24-word recovery phrase strictly once (both
//!   in plain text and `--json` mode via stderr).

mod common;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use common::mock_registry::MockRegistry;
use hogman_cli::ops::load_or_init_master_seed;
use hogman_cli::state::{ClientStore, LocalFileKeychain};
use hogman_dag::{CertGrantScope, LogOp, RecoveryPhrase, derive_pen_transport_key};

const PHRASE_HEADER: &str = "Write down your 24-word offline recovery phrase (shown ONCE):";

fn hogman_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hogman")
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut rnd = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-v023-init-{label}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn extract_single_recovery_phrase(stdout: &str, stderr: &str) -> String {
    assert_eq!(
        stdout.matches(PHRASE_HEADER).count(),
        1,
        "expected recovery phrase header strictly once on stdout:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches(PHRASE_HEADER).count(),
        0,
        "recovery phrase header must not appear on stderr:\nstderr:\n{stderr}"
    );
    let after_header = stdout.split_once(PHRASE_HEADER).expect("header present").1;
    let phrase_line = after_header
        .lines()
        .find(|line| !line.trim().is_empty())
        .expect("expected phrase line after header")
        .trim();
    let words: Vec<&str> = phrase_line.split_whitespace().collect();
    assert_eq!(
        words.len(),
        24,
        "expected 24 recovery words, got {} in {phrase_line:?}",
        words.len()
    );
    RecoveryPhrase::parse(phrase_line).expect("recovery phrase must be valid BIP-39");
    let combined_count = stdout.matches(phrase_line).count() + stderr.matches(phrase_line).count();
    assert_eq!(
        combined_count, 1,
        "recovery phrase must be printed strictly once across stdout/stderr (count={combined_count})"
    );
    phrase_line.to_owned()
}

async fn run_default_state_dir_hogman(home: &Path, args: &[&str]) -> (bool, String, String) {
    let xdg = home.join("xdg");
    std::fs::create_dir_all(&xdg).expect("create xdg dir");
    let output = Command::new(hogman_bin())
        .env("HOME", home)
        .env("XDG_STATE_HOME", &xdg)
        .env("NO_COLOR", "1")
        .env("HOGMAN_NO_SERVICE", "1")
        .env_remove("HOGMAN_STATE_DIR")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run hogman");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test]
async fn default_hosting_init_creates_seq2_grant_hostd_files_and_prints_phrase_once() {
    let registry = MockRegistry::start().await;
    let home = TempDirGuard::new("happy");
    let state_dir = home.path().join("xdg").join("hogman");

    let reg_url = registry.url_str();
    let (ok, stdout, stderr) = run_default_state_dir_hogman(
        home.path(),
        &[
            "--allow-insecure-http",
            "init",
            "--registry",
            &reg_url,
            "--pen",
            "myfarm",
            "--handle",
            "alice",
            "--device-name",
            "hostbox",
            "--no-service",
            "--no-browser-setup",
        ],
    )
    .await;
    assert!(
        ok,
        "hogman init failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let _phrase = extract_single_recovery_phrase(&stdout, &stderr);
    assert!(
        stdout.contains("✓ Created pen 'myfarm' (myfarm.p.hogpen.network)"),
        "expected concise created checkmark on stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("✓ Hosting enabled (HTTPS certificates ready)"),
        "expected concise hosting checkmark on stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("Ready! Next steps:")
            && stdout.contains("hogman vt100")
            && stdout.contains("hogman share <name> <target>")
            && stdout.contains("hogman open"),
        "expected Ready! next-steps footer on stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("exact-byte POST")
            && !stdout.contains("seq=1")
            && !stdout.contains("seq=2"),
        "default human output must omit plumbing details:\n{stdout}"
    );

    let store = ClientStore::open_readonly(state_dir.clone()).expect("open store");
    let rec = store.find_by_slug("myfarm").expect("pen myfarm stored");
    assert!(
        rec.is_host,
        "default init must mark founding device is_host=true"
    );

    let state = registry
        .authority_state(rec.group_id)
        .expect("pen present in mock registry");
    assert_eq!(
        state.head_seq(),
        2,
        "expected Genesis (1) + IssueCertGrant (2)"
    );

    let entry2 = state.entry(2).expect("seq=2 entry present");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    match &entry2.body.op {
        LogOp::IssueCertGrant(grant) => {
            assert_eq!(grant.scope, CertGrantScope::RootPen);
            assert_eq!(grant.host_pubkey, rec.device_pubkey);
            let remaining = grant.expires_at_unix - now;
            assert!(
                (89 * 86_400..=91 * 86_400).contains(&remaining),
                "expected ~90-day RootPen grant, got {remaining}s remaining"
            );
        }
        other => panic!("expected seq=2 IssueCertGrant, got {other:?}"),
    }

    let hostd_json = state_dir.join("hostd.json");
    let hostd_key = state_dir.join("hostd.key");
    assert!(hostd_json.is_file(), "expected hostd.json to be created");
    assert!(hostd_key.is_file(), "expected hostd.key to be created");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&hostd_json, &hostd_key] {
            let mode = std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", p.display());
        }
    }

    let keychain = LocalFileKeychain::open(state_dir.join("keys")).expect("open keychain");
    let master_seed = load_or_init_master_seed(&keychain).expect("load master seed");
    let sk_transport = derive_pen_transport_key(&master_seed, &rec.group_id);
    let key_hex = std::fs::read_to_string(&hostd_key).expect("read hostd.key");
    assert_eq!(
        key_hex.trim(),
        hex::encode(sk_transport.as_bytes()),
        "hostd.key must hold hex-encoded sk_transport"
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
        // Preserve the original `Host` header because request-proof signatures bind the request authority.
        req = req.header(k, v);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            return (StatusCode::BAD_GATEWAY, format!("proxy error: {err}")).into_response();
        }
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
    let proxy_addr = listener.local_addr().expect("proxy addr");
    let proxy_url = format!("http://{proxy_addr}");
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let proxy_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_bg.cancelled().await })
            .await;
    });

    let home = TempDirGuard::new("b3-500");
    let state_dir = home.path().join("xdg").join("hogman");

    let (ok, stdout, stderr) = run_default_state_dir_hogman(
        home.path(),
        &[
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
        ],
    )
    .await;
    assert!(
        ok,
        "hogman init must remain non-fatal when seq=2 append returns 500:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let _phrase = extract_single_recovery_phrase(&stdout, &stderr);
    assert!(
        stdout.contains("✓ Created pen 'b3farm' (b3farm.p.hogpen.network)"),
        "expected concise created checkmark on stdout:\n{stdout}"
    );
    assert!(
        !stdout.contains("✓ Hosting enabled"),
        "must not claim hosting enabled when seq=2 grant failed:\n{stdout}"
    );
    assert!(
        stderr.contains("hogman server enable"),
        "expected stderr warning instructing user to run `hogman server enable`:\n{stderr}"
    );

    let store = ClientStore::open_readonly(state_dir).expect("open store");
    let rec = store.find_by_slug("b3farm").expect("pen b3farm stored");
    let state = registry
        .authority_state(rec.group_id)
        .expect("pen present in mock registry");
    assert_eq!(
        state.head_seq(),
        1,
        "only Genesis (seq=1) should be committed"
    );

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
    let addr = listener.local_addr().expect("mock addr");
    let reg_url = format!("http://{addr}");
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move { cancel_bg.cancelled().await })
            .await;
    });

    // 1. Non-JSON mode: exits non-zero and prints the 24-word recovery phrase strictly once on stdout.
    let home = TempDirGuard::new("b3-create-500");
    let (ok, stdout, stderr) = run_default_state_dir_hogman(
        home.path(),
        &[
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
        ],
    )
    .await;
    assert!(
        !ok,
        "hogman init must exit non-zero when POST /v2/pens returns 500:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let _phrase = extract_single_recovery_phrase(&stdout, &stderr);
    assert!(
        !stdout.contains("✓ Created pen") && !stdout.contains("Ready! Next steps:"),
        "failed create_pen must not claim creation or Ready!:\n{stdout}"
    );
    assert!(
        stderr.contains("hogman pen register failpen"),
        "expected stderr error instructing retry via `hogman pen register failpen`:\n{stderr}"
    );

    // 2. `--json` mode: exits non-zero and still prints the 24-word recovery phrase strictly once on stderr.
    let home_json = TempDirGuard::new("b3-create-500-json");
    let (ok_j, stdout_j, stderr_j) = run_default_state_dir_hogman(
        home_json.path(),
        &[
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
        ],
    )
    .await;
    assert!(
        !ok_j,
        "hogman init --json must exit non-zero when POST /v2/pens returns 500:\nstdout:\n{stdout_j}\nstderr:\n{stderr_j}"
    );
    assert_eq!(
        stderr_j.matches(PHRASE_HEADER).count(),
        1,
        "expected recovery phrase header strictly once on stderr for --json failure:\nstdout:\n{stdout_j}\nstderr:\n{stderr_j}"
    );
    assert_eq!(
        stdout_j.matches(PHRASE_HEADER).count(),
        0,
        "recovery phrase header must not appear on stdout for failed --json init:\nstdout:\n{stdout_j}"
    );
    let after_header = stderr_j
        .split_once(PHRASE_HEADER)
        .expect("header on stderr")
        .1;
    let phrase_line = after_header
        .lines()
        .find(|line| !line.trim().is_empty())
        .expect("expected phrase line after header")
        .trim();
    assert_eq!(phrase_line.split_whitespace().count(), 24);
    RecoveryPhrase::parse(phrase_line).expect("valid BIP-39 phrase on stderr");
    assert_eq!(
        stdout_j.matches(phrase_line).count() + stderr_j.matches(phrase_line).count(),
        1,
        "recovery phrase must appear strictly once across stdout/stderr"
    );

    cancel.cancel();
    let _ = srv_task.await;
}
