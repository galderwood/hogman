//! Read-only `hogman proxy-url [--pen <slug>] [--all] [--json]` discovery command (`§5.1`).
//!
//! Security & operational invariants:
//! - Opens local state strictly via [`ClientStore::open_readonly`] (NEVER creates `<state_dir>`,
//!   subdirectories, or `.state.lock`).
//! - Queries live proxy ports exclusively from read-only `daemon.sock` via
//!   [`fetch_live_daemon_proxy_ports`].
//! - Resolves single/default pen via [`resolve_effective_pen_arg`] (fail-closed if ambiguous).
//! - Exits non-zero with a clear error when `hogman daemon` is down or the pen's proxy is not up.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::bail;
use serde::Serialize;

use crate::config::{HogmanConfig, resolve_effective_pen_arg};
use crate::native_host::{DaemonSnapshotSource, daemon_snapshot_source};
use crate::ops::resolve_pen;
use crate::state::{ClientStore, PenLifecycleStatus};

use super::CliContext;
use super::runtime::fetch_live_daemon_proxy_ports;
use super::terminal::sanitize_cli_display;

/// Machine-readable entry for one active pen's live local loopback HTTP CONNECT proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyUrlEntry {
    pub pen_slug: String,
    pub group_id: String,
    pub port: u16,
    pub proxy_url: String,
}

/// Resolves and formats `hogman proxy-url` output strictly read-only against `state_dir` and
/// `source` (never mutating disk or creating `.state.lock`).
pub(crate) async fn resolve_proxy_url_output(
    state_dir: &Path,
    config: &HogmanConfig,
    source: &dyn DaemonSnapshotSource,
    pen: Option<&str>,
    all: bool,
    json: bool,
) -> anyhow::Result<String> {
    let store = ClientStore::open_readonly(state_dir.to_path_buf())?;

    if all {
        let ports = fetch_live_daemon_proxy_ports(&store, source)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "hogman daemon is not running or unreachable ({err}); start it with `hogman daemon` or `hogman service start`"
                )
            })?;

        let mut entries: Vec<ProxyUrlEntry> = store
            .list_pens()
            .into_iter()
            .filter(|rec| matches!(rec.status, PenLifecycleStatus::Active))
            .filter_map(|rec| {
                let &port = ports.get(&rec.group_id)?;
                Some(ProxyUrlEntry {
                    pen_slug: rec.pen_slug.clone(),
                    group_id: rec.group_id.to_hex(),
                    port,
                    proxy_url: format!("http://127.0.0.1:{port}"),
                })
            })
            .collect();
        entries.sort_by(|a, b| {
            a.pen_slug
                .cmp(&b.pen_slug)
                .then_with(|| a.group_id.cmp(&b.group_id))
        });

        if json {
            let mut slug_counts: HashMap<&str, usize> = HashMap::new();
            for entry in &entries {
                *slug_counts.entry(entry.pen_slug.as_str()).or_insert(0) += 1;
            }
            let mut by_slug: BTreeMap<String, String> = BTreeMap::new();
            let mut by_group_id: BTreeMap<String, String> = BTreeMap::new();
            for entry in &entries {
                if slug_counts.get(entry.pen_slug.as_str()).copied() == Some(1) {
                    by_slug.insert(entry.pen_slug.clone(), entry.proxy_url.clone());
                }
                by_group_id.insert(entry.group_id.clone(), entry.proxy_url.clone());
            }
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "pens": entries,
                "by_slug": by_slug,
                "by_group_id": by_group_id,
            }))?;
            return Ok(format!("{body}\n"));
        }

        if entries.is_empty() {
            bail!("no active pen proxies are currently running in hogman daemon");
        }
        let mut out = String::new();
        for entry in &entries {
            out.push_str(&format!(
                "{}\t{}\n",
                sanitize_cli_display(&entry.pen_slug),
                entry.proxy_url
            ));
        }
        return Ok(out);
    }

    let resolved = resolve_effective_pen_arg(&store, config, pen, true)?;
    let rec = resolve_pen(&store, &resolved.pen)?;
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "pen '{}' is not active; proxy URL is unavailable",
            sanitize_cli_display(&rec.pen_slug)
        );
    }

    let ports = fetch_live_daemon_proxy_ports(&store, source)
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "hogman daemon is not running or unreachable ({err}); start it with `hogman daemon` or `hogman service start`"
            )
        })?;
    let Some(&port) = ports.get(&rec.group_id) else {
        bail!(
            "no active proxy is running in hogman daemon for pen '{}' ({}); verify the daemon is running and synced",
            sanitize_cli_display(&rec.pen_slug),
            rec.group_id.to_hex()
        );
    };

    let proxy_url = format!("http://127.0.0.1:{port}");
    if json {
        let entry = ProxyUrlEntry {
            pen_slug: rec.pen_slug.clone(),
            group_id: rec.group_id.to_hex(),
            port,
            proxy_url,
        };
        Ok(format!("{}\n", serde_json::to_string_pretty(&entry)?))
    } else {
        Ok(format!("{proxy_url}\n"))
    }
}

/// CLI entrypoint for `hogman proxy-url [--pen <slug>] [--all] [--json]`.
pub(super) async fn run_proxy_url(
    ctx: &CliContext,
    default_sock: &Path,
    pen: Option<String>,
    all: bool,
) -> anyhow::Result<()> {
    let source = daemon_snapshot_source(default_sock.to_path_buf());
    let out = resolve_proxy_url_output(
        &ctx.state_dir,
        &ctx.config,
        source.as_ref(),
        pen.as_deref(),
        all,
        ctx.json,
    )
    .await?;
    print!("{out}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};
    use url::Url;

    use crate::native_host::{
        DaemonSnapshotSource, NativeHostError, NativeHostSnapshot, NativePenEntry, SnapshotFuture,
    };
    use crate::state::PenClientRecord;

    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hm-proxy-url-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[derive(Debug)]
    struct MockSource(Result<NativeHostSnapshot, String>);

    impl DaemonSnapshotSource for MockSource {
        fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
            let res = self.0.clone();
            Box::pin(async move {
                res.map_err(|msg| {
                    NativeHostError::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        msg,
                    ))
                })
            })
        }
    }

    fn seed_active_pen(store: &mut ClientStore, slug: &str) -> GroupId {
        let gid = GroupId::generate().unwrap();
        let sk_dev = Ed25519SecretKey::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let sk_rec = Ed25519SecretKey::generate().unwrap();
        let gh = EntryHash::from_bytes([0x42; 32]);
        let rec = PenClientRecord::new_active(
            gid,
            gh,
            slug.to_owned(),
            "p.hogpen.network".to_owned(),
            sk_dev.public_key(),
            sk_owner.public_key(),
            sk_rec.public_key(),
            1,
            1,
            1,
            1,
            gh,
            Url::parse("https://registry.hogman.network").unwrap(),
            vec![],
            None,
        );
        store.upsert_pen(rec).unwrap();
        gid
    }

    #[tokio::test]
    async fn proxy_url_is_strictly_readonly_and_never_creates_state_lock() {
        let missing_dir = temp_dir("readonly-missing").join("never-created");
        let src = MockSource(Ok(NativeHostSnapshot::v2(vec![])));

        let err = resolve_proxy_url_output(
            &missing_dir,
            &HogmanConfig::default(),
            &src,
            None,
            false,
            false,
        )
        .await
        .expect_err("empty state must fail closed");
        assert!(err.to_string().contains("no active pens"));
        assert!(
            !missing_dir.exists(),
            "proxy-url MUST NOT create state_dir or .state.lock"
        );

        // Even on an existing state dir with client_state.json and NO .state.lock, proxy-url
        // must NOT create .state.lock!
        let state_dir = temp_dir("readonly-no-lock");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let _gid = seed_active_pen(&mut store, "dev-lab");
        drop(store);
        let lock_path = state_dir.join(".state.lock");
        if lock_path.exists() {
            fs::remove_file(&lock_path).unwrap();
        }
        assert!(!lock_path.exists());

        let live = MockSource(Ok(NativeHostSnapshot::v2(vec![
            NativePenEntry::new("dev-lab", "p.hogpen.network", 51234, true).unwrap(),
        ])));
        let out = resolve_proxy_url_output(
            &state_dir,
            &HogmanConfig::default(),
            &live,
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(out, "http://127.0.0.1:51234\n");
        assert!(
            !lock_path.exists(),
            "proxy-url MUST NOT create .state.lock on readonly inspection"
        );

        let _ = fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn proxy_url_single_multi_pen_all_json_and_daemon_down() {
        let state_dir = temp_dir("multi-pen");
        let mut store = ClientStore::open(state_dir.clone()).unwrap();
        let gid_alpha = seed_active_pen(&mut store, "alpha");
        let gid_beta = seed_active_pen(&mut store, "beta");
        drop(store);

        let live = MockSource(Ok(NativeHostSnapshot::v2(vec![
            NativePenEntry::new("alpha", "p.hogpen.network", 52001, true).unwrap(),
            NativePenEntry::new("beta", "p.hogpen.network", 52002, true).unwrap(),
        ])));

        // 1. Multiple active pens with no --pen and no default_pen -> fail closed (ambiguous).
        let ambig = resolve_proxy_url_output(
            &state_dir,
            &HogmanConfig::default(),
            &live,
            None,
            false,
            false,
        )
        .await
        .expect_err("multi-pen without default_pen must fail closed");
        assert!(ambig.to_string().contains("multiple active pens"));

        // 2. Configured default_pen resolves cleanly.
        let cfg_with_default = HogmanConfig {
            default_pen: Some("beta".to_owned()),
            ..Default::default()
        };
        let out_default =
            resolve_proxy_url_output(&state_dir, &cfg_with_default, &live, None, false, false)
                .await
                .unwrap();
        assert_eq!(out_default, "http://127.0.0.1:52002\n");

        // 3. Explicit --pen <slug> and --json single output.
        let out_single_json = resolve_proxy_url_output(
            &state_dir,
            &HogmanConfig::default(),
            &live,
            Some("alpha"),
            false,
            true,
        )
        .await
        .unwrap();
        let single_val: serde_json::Value = serde_json::from_str(&out_single_json).unwrap();
        assert_eq!(single_val["pen_slug"], "alpha");
        assert_eq!(single_val["group_id"], gid_alpha.to_hex());
        assert_eq!(single_val["port"], 52001);
        assert_eq!(single_val["proxy_url"], "http://127.0.0.1:52001");

        // 4. --all --json returns sorted pens + by_slug + by_group_id maps.
        let out_all_json = resolve_proxy_url_output(
            &state_dir,
            &HogmanConfig::default(),
            &live,
            None,
            true,
            true,
        )
        .await
        .unwrap();
        let all_val: serde_json::Value = serde_json::from_str(&out_all_json).unwrap();
        assert_eq!(all_val["pens"].as_array().unwrap().len(), 2);
        assert_eq!(all_val["by_slug"]["alpha"], "http://127.0.0.1:52001");
        assert_eq!(all_val["by_slug"]["beta"], "http://127.0.0.1:52002");
        assert_eq!(
            all_val["by_group_id"][gid_alpha.to_hex()],
            "http://127.0.0.1:52001"
        );
        assert_eq!(
            all_val["by_group_id"][gid_beta.to_hex()],
            "http://127.0.0.1:52002"
        );

        // 5. Daemon down -> exits non-zero (Err) in both single and --all modes.
        let down = MockSource(Err("daemon socket not running".to_owned()));
        assert!(
            resolve_proxy_url_output(
                &state_dir,
                &HogmanConfig::default(),
                &down,
                Some("alpha"),
                false,
                false,
            )
            .await
            .is_err()
        );
        assert!(
            resolve_proxy_url_output(
                &state_dir,
                &HogmanConfig::default(),
                &down,
                None,
                true,
                true,
            )
            .await
            .is_err()
        );

        // 6. Daemon up, but target pen proxy is down (up=false) -> exits non-zero.
        let partial = MockSource(Ok(NativeHostSnapshot::v2(vec![
            NativePenEntry::new("alpha", "p.hogpen.network", 52001, false).unwrap(),
        ])));
        let pen_down = resolve_proxy_url_output(
            &state_dir,
            &HogmanConfig::default(),
            &partial,
            Some("alpha"),
            false,
            false,
        )
        .await
        .expect_err("down pen proxy must fail closed");
        assert!(pen_down.to_string().contains("no active proxy"));

        let _ = fs::remove_dir_all(&state_dir);
    }
}
