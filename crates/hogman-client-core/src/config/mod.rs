//! User-level `<state_dir>/config.json` persistence, validation, proxy scoping,
//! and shared default-pen resolution (`#4649`, `#4651`).
//!
//! Security invariants enforced fail-closed (`#4651`):
//! 1. State dir MUST be `0700` owned by current UID (never silently `chmod`); `config.json`
//!    MUST be opened with `O_NOFOLLOW | O_NONBLOCK`, owned by current UID, regular file,
//!    mode `0600`/`0400` (`mode & 0o7177 == 0`, never silently `chmod`). Owner-only DACL on Windows.
//! 2. Atomic writes (`0600` temp file in same dir + `sync_all()` + `rename()` + dir sync).
//! 3. Strict 64 KiB cap (`MAX_CONFIG_BYTES = 65_536`) — read at most `MAX_CONFIG_BYTES + 1`
//!    bytes and reject without truncating.
//! 4. `#[serde(deny_unknown_fields)]` — JSON parse errors report only category and line/column
//!    without echoing raw file contents (no credential/secret leaks).
//! 5. Exact same HTTPS-only validators as CLI flags for all URL overrides (`registry_url`,
//!    `signup_url`, `relays`).
//! 6. Non-default overrides (`registry_url`, `signup_url`, `apex`, `socket`, `relays`, redacted
//!    `proxy`) produce a concise 1-line notice on stderr (including under `--json`) and in `doctor`.
//! 7. `proxy` accepts only `http://` and `https://`; requires `https://` when userinfo
//!    credentials are present on a non-loopback host; applied strictly to upstream HTTPS clients
//!    (never loopback/sidecar/daemon socket/admin UI, and `.no_proxy()` when unset so ambient
//!    proxy env vars are never silently used); redacted as `scheme://***@host:port` in logs,
//!    stderr, doctor, and JSON.
//! 8. Precedence: explicit CLI flag > env var > `config.json` > built-in default.
//! 9. Never exposes `allow_insecure_http`, trust anchors, or pinned keys as config keys.

mod io;
mod proxy;
mod resolve;
mod types;

#[cfg(test)]
mod tests;

pub use io::{
    clear_default_pen_if_matches, load_config, load_configured_proxy, mutate_config_atomic,
    save_config,
};
pub use proxy::{apply_proxy_for_upstream, redact_proxy_str, redact_proxy_url, validate_proxy_url};
pub use resolve::{ResolvedPenArg, resolve_effective_pen_arg};
pub use types::{
    CONFIG_FILENAME, HogmanConfig, MAX_CONFIG_BYTES, config_path, default_daemon_socket_path,
    resolve_daemon_socket_path_from_config,
};
