//! Workspace-level Surface-Area Lockfile tests (Playbook Step 3, `AGENTS.md` Rule 2).
//!
//! Plain `cargo test` (~1 ms), zero `syn` fragility, fail-closed on BOTH additions and removals,
//! and cleanly guarded for relocated test binaries without a source checkout (`#6634`).
//!
//! Locks:
//! 1. Top-level `hogman.toml` schema fields (`HogmanManifest`, `ServiceManifestEntry`,
//!    `PenManifest`, `ShareManifestEntry`, `ListenerManifestEntry`, `ConnectManifestEntry`,
//!    `AllowManifestValue`). Note: `[services.<name>]` runs arbitrary local code as your OS user
//!    at every login (no shell-denylist security claim).
//! 2. Workspace-wide `ALPN_*` constant declarations across all crates (`ALPN_WEB`, `ALPN_STREAM`,
//!    `ALPN_REVOCATION_PUSH`).
//! 3. Persistent state filenames under `<state_dir>`, `pens/<gid>/`, `pobox/<gid>/`, `acme/`,
//!    plus secret-bearing files, `HGO1` vault filenames, and compiler-enforced exhaustive
//!    `HotKeySlot` / `OwnerKeySlot` / `OwnerCustodyKind` inventories.
//! 4. Exact-set (`==`) inventory of all production outbound `reqwest::Client` builders across
//!    `crates/*/src/**` and their redirect/proxy discipline (`Policy::none()` or allowlisted custom
//!    update policy + `no_proxy()` / `apply_proxy_for_upstream`).
//! 5. Exact-set (`==`) inventory of per-crate `test-support` and `dev-client` feature declarations
//!    across all workspace `crates/*/Cargo.toml` manifests.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use hogman_cli::config::{CONFIG_FILENAME, default_daemon_socket_path};
use hogman_cli::daemon::{
    API_DIAL_SOCKET_FILE_NAME, API_LISTEN_SOCKET_FILE_NAME, API_SOCKET_DIR_NAME,
    API_SOCKET_FILE_NAME, DAEMON_LOCK_FILE_NAME, DAEMON_LOG_FILE_NAME,
    DEVELOPER_API_CONFIG_FILENAME, IPC_SOCKET_FILE_NAME, default_connects_file_path,
    default_ipc_socket_path,
};
use hogman_cli::manifest::{
    AllowManifestValue, ConnectManifestEntry, HogmanManifest, ListenerManifestEntry,
    MANIFEST_VERSION, PenManifest, ServiceManifestEntry, ShareManifestEntry,
};
use hogman_cli::service::{SERVICES_LEDGER_FILENAME, services_ledger_path};
use hogman_cli::state::{HotKeySlot, OwnerCustodyKind, OwnerKeySlot, OwnerKeyVault};
use hogman_cli::update::UPDATE_SERIAL_FILENAME;
use hogman_client_core::share_query::default_shares_file_path;
use hogman_dag::GroupId;
use hogman_dag::test_support::source_audit::{
    collect_prod_rs_files, extract_alpn_symbol_names, prod_source_without_comments,
    skip_rust_comment_or_literal, workspace_root_if_available,
};
use hogman_hostd::config::default_streams_file_path;
use hogman_net::cert_status::default_cert_status_path;
use hogman_send::{
    SEND_ACTIVE_DIR_NAME, SEND_STAGING_INDEX_FILENAME, SEND_STAGING_LOCK_FILENAME,
    STAGING_META_FILENAME,
};
use hogman_tui::VT100_CONFIG_FILENAME;

// ---------------------------------------------------------------------------
// Shared pure-std scanning helpers
// ---------------------------------------------------------------------------

fn workspace_crate_dirs(workspace_root: &Path) -> Vec<(String, std::path::PathBuf)> {
    let crates_dir = workspace_root.join("crates");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&crates_dir)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", crates_dir.display()))
        .flatten()
    {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !path.is_dir() || name == "patches" {
            continue;
        }
        if path.join("Cargo.toml").is_file() {
            out.push((name.to_owned(), path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("path inside workspace root")
        .to_string_lossy()
        .replace('\\', "/")
}

/// Cached list of `(repo_relative_posix_path, comment_and_cfg_test_stripped_prod_source)` across
/// all non-test-support workspace crates so the multiple lockfile tests share a single pass.
fn workspace_prod_sources(ws_root: &Path) -> &'static [(String, String)] {
    static CACHE: OnceLock<Vec<(String, String)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut files = Vec::new();
        for (crate_name, crate_dir) in workspace_crate_dirs(ws_root) {
            if crate_name == "hogman-test-support" {
                continue;
            }
            let src_dir = crate_dir.join("src");
            if !src_dir.is_dir() {
                continue;
            }
            for path in collect_prod_rs_files(&src_dir) {
                let rel = rel_posix(ws_root, &path);
                let code = prod_source_without_comments(&path);
                files.push((rel, code));
            }
        }
        files
    })
}

/// Extracts identifiers declared as `pub struct <Name>` or `pub enum <Name>` from comment-free
/// Rust source, skipping string/char literals.
fn extract_pub_type_names(code: &str, keyword: &str) -> BTreeSet<String> {
    let bytes = code.as_bytes();
    let kw_bytes = keyword.as_bytes();
    let n = bytes.len();
    let mut out = BTreeSet::new();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(b"pub") {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_pub = i + 3;
            if prev_ok && after_pub < n && bytes[after_pub].is_ascii_whitespace() {
                let mut j = after_pub;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes[j..].starts_with(kw_bytes) {
                    let after_kw = j + kw_bytes.len();
                    if after_kw < n && bytes[after_kw].is_ascii_whitespace() {
                        let mut k = after_kw;
                        while k < n && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        let start = k;
                        while k < n && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
                            k += 1;
                        }
                        if k > start {
                            out.insert(code[start..k].to_owned());
                            i = k;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// Extracts string literals from `const <NAME>: &str = "<VALUE>";` declarations whose `<NAME>`
/// ends with any of `suffixes`.
fn extract_str_file_constants(code: &str, suffixes: &[&str]) -> Vec<(String, String)> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(b"const") {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_kw = i + 5;
            if prev_ok && after_kw < n && bytes[after_kw].is_ascii_whitespace() {
                let mut j = after_kw;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let name_start = j;
                while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let name = &code[name_start..j];
                if !name.is_empty() && suffixes.iter().any(|s| name.ends_with(s)) {
                    let stmt_end = bytes[j..]
                        .iter()
                        .position(|&b| b == b';')
                        .map(|off| j + off)
                        .unwrap_or(n);
                    let stmt = &code[j..stmt_end];
                    if stmt.contains("&str")
                        && let Some(eq_idx) = stmt.find('=')
                    {
                        let rhs = stmt[eq_idx + 1..].trim();
                        if let Some(rest) = rhs.strip_prefix('"')
                            && let Some(end_q) = rest.find('"')
                        {
                            out.push((name.to_owned(), rest[..end_q].to_owned()));
                        }
                    }
                    i = stmt_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Extracts all `.join("<literal>")` string literals matching `exts` (or exact filename list)
/// from comment-free production Rust source.
fn extract_dot_join_file_literals(code: &str, exts: &[&str]) -> Vec<String> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(b".join(") {
            let mut j = i + b".join(".len();
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let start = j + 1;
                let mut k = start;
                while k < n && bytes[k] != b'"' {
                    if bytes[k] == b'\\' {
                        k = (k + 2).min(n);
                    } else {
                        k += 1;
                    }
                }
                if k < n && bytes[k] == b'"' {
                    let lit = &code[start..k];
                    if exts.iter().any(|ext| lit.ends_with(ext)) {
                        out.push(lit.to_owned());
                    }
                    i = k + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

/// Returns `true` iff `ident` appears as a standalone identifier token (bounded on both left and
/// right by non-identifier characters) outside string/char literals.
fn contains_ident(code: &str, ident: &str) -> bool {
    let bytes = code.as_bytes();
    let ident_bytes = ident.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(ident_bytes) {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let end = i + ident_bytes.len();
            let next_ok =
                end == n || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Fails closed on any production `use` statement that imports `reqwest::Client` or
/// `reqwest::ClientBuilder` (with or without `as` aliases or brace groups), glob-imports
/// `reqwest::*`, or aliases the `reqwest` crate (`use reqwest as ...;`).
///
/// Legitimate non-client imports such as `use reqwest::Certificate;` or `use reqwest::StatusCode;`
/// remain allowed.
fn assert_no_forbidden_reqwest_imports(rel: &str, code: &str) {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(b"use") {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_use = i + 3;
            let next_ok = after_use < n && bytes[after_use].is_ascii_whitespace();
            if prev_ok && next_ok {
                let mut j = after_use;
                while j < n {
                    if skip_rust_comment_or_literal(bytes, &mut j) {
                        continue;
                    }
                    if bytes[j] == b';' {
                        break;
                    }
                    j += 1;
                }
                let stmt = &code[i..j.min(n)];
                if contains_ident(stmt, "reqwest") {
                    let has_glob = stmt.contains('*');
                    let has_crate_alias = {
                        let compact: String = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
                        compact.contains("reqwest as ")
                    };
                    let names_client =
                        contains_ident(stmt, "Client") || contains_ident(stmt, "ClientBuilder");
                    if has_glob || has_crate_alias || names_client {
                        panic!(
                            "production file '{rel}' must qualify `reqwest::Client` explicitly instead of `{}`",
                            stmt.trim()
                        );
                    }
                }
                i = (j + 1).min(n);
                continue;
            }
        }
        i += 1;
    }
}

/// Finds all byte offsets in comment-free code where `needle` occurs outside string/char literals,
/// enforcing a left identifier boundary whenever `needle` starts with an identifier character.
fn find_code_occurrences(code: &str, needle: &str) -> Vec<usize> {
    let bytes = code.as_bytes();
    let needle_bytes = needle.as_bytes();
    let needs_ident_boundary = needle_bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let n = bytes.len();
    let mut hits = Vec::new();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        if bytes[i..].starts_with(needle_bytes) {
            let prev_ok = !needs_ident_boundary
                || i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                hits.push(i);
                i += needle_bytes.len();
                continue;
            }
        }
        i += 1;
    }
    hits
}

// ---------------------------------------------------------------------------
// 1. `hogman.toml` schema exact-set lockfile
// ---------------------------------------------------------------------------

#[test]
fn surface_area_lockfile_hogman_toml_schema_exact_fields() {
    assert_eq!(MANIFEST_VERSION, 1);

    let share = ShareManifestEntry {
        target: Some("http://127.0.0.1:8080".to_owned()),
        path: Some("/srv/media/drops".to_owned()),
        direct_only: Some(true),
        tls_pin: Some(format!("sha256:{}", "00".repeat(32))),
    };
    let listener = ListenerManifestEntry {
        target: "127.0.0.1:9000".to_owned(),
        allow: AllowManifestValue::All,
        proto: Some("tcp".to_owned()),
        direct_only: true,
        http_identity: true,
        peer_identity_key: Some("{home}/.example-addon/run/peer_identity.key".to_owned()),
    };
    let connect = ConnectManifestEntry {
        service: "api".to_owned(),
        bind: "127.0.0.1:9001".to_owned(),
        peer: Some("@alice/laptop".to_owned()),
        browser_exit: true,
    };
    let service = ServiceManifestEntry {
        exec: vec!["/usr/local/bin/example-addon".to_owned(), "--serve".to_owned()],
        cwd: Some("/srv/example-addon".to_owned()),
    };

    let mut services = BTreeMap::new();
    services.insert("example-addon".to_owned(), service.clone());
    let mut shares = BTreeMap::new();
    shares.insert("web".to_owned(), share.clone());
    let mut listeners = BTreeMap::new();
    listeners.insert("svc".to_owned(), listener.clone());
    let mut connects = BTreeMap::new();
    connects.insert("conn".to_owned(), connect.clone());

    let pen = PenManifest {
        shares,
        listeners,
        connects,
    };
    let mut pens = BTreeMap::new();
    pens.insert("demo".to_owned(), pen.clone());
    let manifest = HogmanManifest {
        version: MANIFEST_VERSION,
        services: Some(services),
        pens,
    };

    // Compiler-enforced exhaustive struct destructuring (NEVER add `..`):
    // adding OR removing any field on any manifest schema struct fails to compile.
    let HogmanManifest {
        version: _,
        services: _,
        pens: _,
    } = &manifest;
    let ServiceManifestEntry { exec: _, cwd: _ } = &service;
    let PenManifest {
        shares: _,
        listeners: _,
        connects: _,
    } = &pen;
    let ShareManifestEntry {
        target: _,
        path: _,
        direct_only: _,
        tls_pin: _,
    } = &share;
    let ListenerManifestEntry {
        target: _,
        allow: _,
        proto: _,
        direct_only: _,
        http_identity: _,
        peer_identity_key: _,
    } = &listener;
    let ConnectManifestEntry {
        service: _,
        bind: _,
        peer: _,
        browser_exit: _,
    } = &connect;

    // Compiler-enforced exhaustive enum lock on `AllowManifestValue` (NEVER add `_ =>`).
    let allow_kind = |v: &AllowManifestValue| -> &'static str {
        match v {
            AllowManifestValue::All => "all",
            AllowManifestValue::Explicit(_) => "explicit",
        }
    };
    assert_eq!(allow_kind(&AllowManifestValue::All), "all");
    assert_eq!(
        allow_kind(&AllowManifestValue::Explicit(vec!["@alice/laptop".to_owned()])),
        "explicit"
    );

    // Exact-set TOML key verification catches `#[serde(rename)]` or `#[serde(flatten)]` drift.
    let rendered = manifest
        .to_canonical_toml()
        .expect("serialize HogmanManifest");
    let root: toml::Value = toml::from_str(&rendered).expect("parse serialized TOML");
    let root_tbl = root.as_table().expect("root TOML table");
    let keys_of = |tbl: &toml::map::Map<String, toml::Value>| -> BTreeSet<String> {
        tbl.keys().cloned().collect()
    };
    let set_of = |items: &[&str]| -> BTreeSet<String> {
        items.iter().map(|&s| s.to_owned()).collect()
    };

    assert_eq!(keys_of(root_tbl), set_of(&["version", "services", "pens"]));
    let service_tbl = root_tbl["services"]["example-addon"]
        .as_table()
        .expect("service TOML table");
    assert_eq!(keys_of(service_tbl), set_of(&["exec", "cwd"]));
    let pen_tbl = root_tbl["pens"]["demo"]
        .as_table()
        .expect("pen TOML table");
    assert_eq!(
        keys_of(pen_tbl),
        set_of(&["shares", "listeners", "connects"])
    );
    let share_tbl = pen_tbl["shares"]["web"]
        .as_table()
        .expect("share TOML table");
    assert_eq!(
        keys_of(share_tbl),
        set_of(&["target", "path", "direct_only", "tls_pin"])
    );
    let listener_tbl = pen_tbl["listeners"]["svc"]
        .as_table()
        .expect("listener TOML table");
    assert_eq!(
        keys_of(listener_tbl),
        set_of(&[
            "target",
            "allow",
            "proto",
            "direct_only",
            "http_identity",
            "peer_identity_key",
        ])
    );
    let connect_tbl = pen_tbl["connects"]["conn"]
        .as_table()
        .expect("connect TOML table");
    assert_eq!(
        keys_of(connect_tbl),
        set_of(&["service", "bind", "peer", "browser_exit"])
    );

    // Relocated-binary guard (`#6634`): verify exact public type inventory in `manifest/schema.rs`.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(ws_root) = workspace_root_if_available(manifest_dir) {
        let schema_path = ws_root.join("crates/hogman-cli/src/manifest/schema.rs");
        let code = prod_source_without_comments(&schema_path);
        assert_eq!(
            extract_pub_type_names(&code, "struct"),
            set_of(&[
                "HogmanManifest",
                "ServiceManifestEntry",
                "PenManifest",
                "ShareManifestEntry",
                "ListenerManifestEntry",
                "ConnectManifestEntry",
            ]),
            "hogman.toml schema struct set drifted — update requires Rule 2 Pre-Code Surface-Delta Review"
        );
        assert_eq!(
            extract_pub_type_names(&code, "enum"),
            set_of(&["AllowManifestValue"]),
            "hogman.toml schema enum set drifted — update requires Rule 2 Pre-Code Surface-Delta Review"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Workspace-wide `ALPN_*` exact-set lockfile
// ---------------------------------------------------------------------------

#[test]
fn surface_area_lockfile_workspace_alpns_exact_set() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(ws_root) = workspace_root_if_available(manifest_dir) else {
        eprintln!("skipping workspace ALPN source audit: relocated test binary without checkout");
        return;
    };

    let mut actual: BTreeSet<(String, String)> = BTreeSet::new();
    for (rel, code) in workspace_prod_sources(&ws_root) {
        for name in extract_alpn_symbol_names(code) {
            actual.insert((rel.clone(), name));
        }
    }

    let expected: BTreeSet<(String, String)> = [
        (
            "crates/hogman-dag/src/lib.rs".to_owned(),
            "ALPN_STREAM".to_owned(),
        ),
        (
            "crates/hogman-dag/src/lib.rs".to_owned(),
            "ALPN_WEB".to_owned(),
        ),
        (
            "crates/hogman-hostd/src/acl/push.rs".to_owned(),
            "ALPN_REVOCATION_PUSH".to_owned(),
        ),
    ]
    .into_iter()
    .collect();

    assert_eq!(
        actual, expected,
        "workspace ALPN surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
}

// ---------------------------------------------------------------------------
// 3. Persistent state files, secret-bearing files & keychain slot lockfile
// ---------------------------------------------------------------------------

/// Exhaustive compile-time lock on [`HotKeySlot`] (NEVER add `_ =>`).
fn hot_key_slot_prefix(slot: &HotKeySlot) -> &'static str {
    match slot {
        HotKeySlot::DeviceTransportMasterSeed => "transport-master-seed",
        HotKeySlot::DeviceHybridKem(_) => "device-hybrid-kem-",
        HotKeySlot::PenGmk(_) => "pen-gmk-",
        HotKeySlot::DoorHybridKem(_) => "door-hybrid-kem-",
    }
}

/// Exhaustive compile-time lock on [`OwnerKeySlot`] (NEVER add `_ =>`).
fn owner_key_slot_prefix(slot: &OwnerKeySlot) -> &'static str {
    match slot {
        OwnerKeySlot::OwnerSigningKey(_) => "owner-sk-",
        OwnerKeySlot::PendingOwnerSigningKey(_) => "pending-owner-sk-",
        OwnerKeySlot::OwnerHybridKem(_) => "owner-hybrid-kem-",
        OwnerKeySlot::PendingOwnerHybridKem(_) => "pending-owner-hybrid-kem-",
    }
}

/// Exhaustive compile-time lock on [`OwnerCustodyKind`] (NEVER add `_ =>`).
fn owner_custody_label(kind: OwnerCustodyKind) -> &'static str {
    match kind {
        OwnerCustodyKind::Absent => "absent",
        OwnerCustodyKind::PlaintextFile => "plaintext-file",
        OwnerCustodyKind::PasswordSealed => "password-sealed",
    }
}

#[test]
fn surface_area_lockfile_keychain_slots_and_persistent_state_files() {
    let gid = GroupId([0xAB; 32]);
    let gid_hex = gid.to_hex();
    let door_id = [0xCD; 16];
    let door_hex = hex::encode(door_id);

    // 3a. Exhaustive `HotKeySlot` (4 secret-bearing slots under `<state_dir>/keys/<slot_id>.key`).
    let hot_slots = [
        HotKeySlot::DeviceTransportMasterSeed,
        HotKeySlot::DeviceHybridKem(gid),
        HotKeySlot::PenGmk(gid),
        HotKeySlot::DoorHybridKem(door_id),
    ];
    let mut actual_hot_ids: BTreeSet<String> = BTreeSet::new();
    for slot in &hot_slots {
        let prefix = hot_key_slot_prefix(slot);
        let id = slot.slot_id();
        assert!(
            id.starts_with(prefix),
            "HotKeySlot {slot:?} slot_id {id:?} must start with {prefix:?}"
        );
        actual_hot_ids.insert(id);
    }
    let expected_hot_ids: BTreeSet<String> = [
        "transport-master-seed".to_owned(),
        format!("device-hybrid-kem-{gid_hex}"),
        format!("pen-gmk-{gid_hex}"),
        format!("door-hybrid-kem-{door_hex}"),
    ]
    .into_iter()
    .collect();
    assert_eq!(actual_hot_ids, expected_hot_ids);

    // 3b. Exhaustive `OwnerKeySlot` (4 cold owner slots) + `HGO1` sealed vault filenames.
    let owner_slots = [
        OwnerKeySlot::OwnerSigningKey(gid),
        OwnerKeySlot::PendingOwnerSigningKey(gid),
        OwnerKeySlot::OwnerHybridKem(gid),
        OwnerKeySlot::PendingOwnerHybridKem(gid),
    ];
    let mut actual_owner_ids: BTreeSet<String> = BTreeSet::new();
    for slot in &owner_slots {
        let prefix = owner_key_slot_prefix(slot);
        let id = slot.slot_id();
        assert!(
            id.starts_with(prefix),
            "OwnerKeySlot {slot:?} slot_id {id:?} must start with {prefix:?}"
        );
        actual_owner_ids.insert(id);
    }
    let expected_owner_ids: BTreeSet<String> = [
        format!("owner-sk-{gid_hex}"),
        format!("pending-owner-sk-{gid_hex}"),
        format!("owner-hybrid-kem-{gid_hex}"),
        format!("pending-owner-hybrid-kem-{gid_hex}"),
    ]
    .into_iter()
    .collect();
    assert_eq!(actual_owner_ids, expected_owner_ids);

    let dummy_state = Path::new("/tmp/hogman-lockfile-dummy-state");
    let vault = OwnerKeyVault::open_readonly(dummy_state);
    assert_eq!(
        vault.active_vault_path(gid),
        dummy_state
            .join("keys")
            .join(format!("owner-vault-{gid_hex}.key"))
    );
    assert_eq!(
        vault.pending_vault_path(gid),
        dummy_state
            .join("keys")
            .join(format!("pending-owner-vault-{gid_hex}.key"))
    );

    let custody_labels: BTreeSet<&str> = [
        OwnerCustodyKind::Absent,
        OwnerCustodyKind::PlaintextFile,
        OwnerCustodyKind::PasswordSealed,
    ]
    .into_iter()
    .map(|k| {
        assert_eq!(k.as_str(), owner_custody_label(k));
        k.as_str()
    })
    .collect();
    assert_eq!(
        custody_labels,
        BTreeSet::from(["absent", "password-sealed", "plaintext-file"])
    );

    // 3c. Runtime pin of canonical state filenames and path-helper outputs.
    assert_eq!(CONFIG_FILENAME, "config.json");
    assert_eq!(DEVELOPER_API_CONFIG_FILENAME, "developer_api.json");
    assert_eq!(DAEMON_LOCK_FILE_NAME, "daemon.lock");
    assert_eq!(DAEMON_LOG_FILE_NAME, "daemon.log");
    assert_eq!(IPC_SOCKET_FILE_NAME, "ipc.sock");
    assert_eq!(API_SOCKET_DIR_NAME, "api");
    assert_eq!(API_SOCKET_FILE_NAME, "api.sock");
    assert_eq!(API_DIAL_SOCKET_FILE_NAME, "dial.sock");
    assert_eq!(API_LISTEN_SOCKET_FILE_NAME, "listen.sock");
    assert_eq!(VT100_CONFIG_FILENAME, "vt100.json");
    assert_eq!(UPDATE_SERIAL_FILENAME, "update_serial");
    assert_eq!(SEND_STAGING_INDEX_FILENAME, "send_staging.json");
    assert_eq!(SEND_STAGING_LOCK_FILENAME, "send_staging.lock");
    assert_eq!(SEND_ACTIVE_DIR_NAME, "send_active");
    assert_eq!(STAGING_META_FILENAME, ".meta.json");
    assert_eq!(SERVICES_LEDGER_FILENAME, "services.json");
    assert_eq!(
        services_ledger_path(dummy_state),
        dummy_state.join("services.json")
    );

    let shares_path = default_shares_file_path(dummy_state, &gid);
    assert_eq!(
        shares_path,
        dummy_state.join("pens").join(&gid_hex).join("shares.json")
    );
    assert_eq!(
        default_cert_status_path(&shares_path),
        dummy_state
            .join("pens")
            .join(&gid_hex)
            .join("cert_status.json")
    );
    assert_eq!(
        default_streams_file_path(dummy_state, &gid),
        dummy_state.join("pens").join(&gid_hex).join("streams.json")
    );
    assert_eq!(
        default_connects_file_path(dummy_state, &gid),
        dummy_state
            .join("pens")
            .join(&gid_hex)
            .join("connects.json")
    );
    #[cfg(unix)]
    {
        assert_eq!(
            default_daemon_socket_path(dummy_state),
            dummy_state.join("daemon.sock")
        );
        assert_eq!(
            default_ipc_socket_path(dummy_state),
            dummy_state.join("ipc.sock")
        );
    }
    #[cfg(windows)]
    {
        assert!(
            default_daemon_socket_path(dummy_state)
                .to_string_lossy()
                .starts_with(r"\\.\pipe\hogman-")
        );
        assert!(
            default_ipc_socket_path(dummy_state)
                .to_string_lossy()
                .starts_with(r"\\.\pipe\hogman-")
        );
    }

    // 3d. Relocated-binary guard (`#6634`): workspace-wide exact-set audit of persistent state
    // filename constants and `.join("*.<ext>")` literals across production `crates/*/src/**`.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(ws_root) = workspace_root_if_available(manifest_dir) else {
        eprintln!(
            "skipping workspace persistent-state source audit: relocated test binary without checkout"
        );
        return;
    };

    const FILE_CONST_SUFFIXES: &[&str] =
        &["FILENAME", "FILE_NAME", "DIR_NAME", "DIRNAME", "_FILE"];
    const STATE_FILE_EXTS: &[&str] = &[
        ".json", ".lock", ".log", ".sock", ".key", ".bin", ".cbor", ".pem", ".toml", ".db",
        ".sqlite", ".bytes",
    ];

    let mut actual_consts: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut actual_joins: BTreeSet<(String, String)> = BTreeSet::new();

    for (rel, code) in workspace_prod_sources(&ws_root) {
        for (const_name, val) in extract_str_file_constants(code, FILE_CONST_SUFFIXES) {
            actual_consts.insert((rel.clone(), const_name, val));
        }
        for lit in extract_dot_join_file_literals(code, STATE_FILE_EXTS) {
            actual_joins.insert((rel.clone(), lit));
        }
    }

    let expected_consts: BTreeSet<(String, String, String)> = [
        (
            "crates/hogman-api-server/src/api_dial.rs",
            "API_DIAL_SOCKET_FILE_NAME",
            "dial.sock",
        ),
        (
            "crates/hogman-api-server/src/api_listen.rs",
            "API_LISTEN_SOCKET_FILE_NAME",
            "listen.sock",
        ),
        (
            "crates/hogman-api-server/src/api_server.rs",
            "API_SOCKET_DIR_NAME",
            "api",
        ),
        (
            "crates/hogman-api-server/src/api_server.rs",
            "API_SOCKET_FILE_NAME",
            "api.sock",
        ),
        (
            "crates/hogman-api-server/src/developer_api_config.rs",
            "DEVELOPER_API_CONFIG_FILENAME",
            "developer_api.json",
        ),
        (
            "crates/hogman-cli/src/update/mod.rs",
            "UPDATE_SERIAL_FILENAME",
            "update_serial",
        ),
        (
            "crates/hogman-client-core/src/config/types.rs",
            "CONFIG_FILENAME",
            "config.json",
        ),
        (
            "crates/hogman-client-core/src/state/fs_security.rs",
            "RETIRED_AGENT_RESULTS_DIRNAME",
            "agent_results",
        ),
        (
            "crates/hogman-client-core/src/state/fs_security.rs",
            "RETIRED_SEALED_SECRETS_DIRNAME",
            "sealed_secrets",
        ),
        (
            "crates/hogman-client-core/src/state/fs_security.rs",
            "RETIRED_WAKES_FILENAME",
            "wakes.json",
        ),
        (
            "crates/hogman-client-core/src/state/pobox.rs",
            "POBOX_DOORS_INDEX_FILE",
            "pobox_doors.json",
        ),
        (
            "crates/hogman-daemon/src/daemon/ipc.rs",
            "IPC_SOCKET_FILE_NAME",
            "ipc.sock",
        ),
        (
            "crates/hogman-daemon/src/native_host/origin.rs",
            "NATIVE_HOST_MANIFEST_FILENAME",
            "network.hogman.browser.json",
        ),
        (
            "crates/hogman-desktop-platform/src/ipc_transport.rs",
            "IPC_SOCKET_FILE_NAME",
            "ipc.sock",
        ),
        (
            "crates/hogman-desktop-platform/src/lock_log.rs",
            "DAEMON_LOCK_FILE_NAME",
            "daemon.lock",
        ),
        (
            "crates/hogman-desktop-platform/src/lock_log.rs",
            "DAEMON_LOG_FILE_NAME",
            "daemon.log",
        ),
        (
            "crates/hogman-desktop-platform/src/service/addon.rs",
            "SERVICES_LEDGER_FILENAME",
            "services.json",
        ),
        (
            "crates/hogman-send/src/lib.rs",
            "SEND_STAGING_INDEX_FILENAME",
            "send_staging.json",
        ),
        (
            "crates/hogman-send/src/lib.rs",
            "STAGING_META_FILENAME",
            ".meta.json",
        ),
        (
            "crates/hogman-send/src/lockfile.rs",
            "SEND_ACTIVE_DIR_NAME",
            "send_active",
        ),
        (
            "crates/hogman-send/src/lockfile.rs",
            "SEND_STAGING_LOCK_FILENAME",
            "send_staging.lock",
        ),
        (
            "crates/hogman-tui/src/config.rs",
            "VT100_CONFIG_FILENAME",
            "vt100.json",
        ),
    ]
    .into_iter()
    .map(|(f, k, v)| (f.to_owned(), k.to_owned(), v.to_owned()))
    .collect();

    assert_eq!(
        actual_consts, expected_consts,
        "workspace persistent filename/dir constants drifted — update requires Rule 2 Pre-Code Surface-Delta Review"
    );

    let expected_joins: BTreeSet<(String, String)> = [
        // ACME per-pen storage under `<state_dir>/pens/<gid>/acme/` (account + cert keys are secret-bearing;
        // cert.pem / key.pem / meta.json are legacy cleanup-only unlinks during migration to bundle.json).
        ("crates/hogman-acme/src/storage/mod.rs", "account-gts.json"),
        ("crates/hogman-acme/src/storage/mod.rs", "account-le.json"),
        ("crates/hogman-acme/src/storage/mod.rs", "bundle.json"),
        ("crates/hogman-acme/src/storage/mod.rs", "cert.pem"),
        ("crates/hogman-acme/src/storage/mod.rs", "key.pem"),
        ("crates/hogman-acme/src/storage/mod.rs", "meta.json"),
        ("crates/hogman-acme/src/storage/mod.rs", "retry.json"),
        // Top-level `<state_dir>/` files.
        ("crates/hogman-cli/src/cli/status.rs", "pobox_doors.json"),
        ("crates/hogman-cli/src/doctor/state.rs", "client_state.json"),
        ("crates/hogman-client-core/src/config/types.rs", "daemon.sock"),
        ("crates/hogman-client-core/src/state/fs_security.rs", ".state.lock"),
        ("crates/hogman-client-core/src/state/pobox.rs", "client_state.json"),
        ("crates/hogman-client-core/src/state/storage.rs", "client_state.json"),
        // Per-pen `<state_dir>/pens/<gid>/` files.
        ("crates/hogman-client-core/src/share_query.rs", "shares.json"),
        ("crates/hogman-daemon/src/daemon/connects.rs", "connects.json"),
        ("crates/hogman-hostd/src/acme_worker.rs", "cert_status.json"),
        ("crates/hogman-hostd/src/config/hostd.rs", "cert_status.json"),
        ("crates/hogman-hostd/src/config/streams_file.rs", "streams.json"),
        ("crates/hogman-net/src/cert_status.rs", "cert_status.json"),
        // Per-pen `<state_dir>/pobox/<gid>/` files (envelopes & sent echo are confidential;
        // inbox.json / sent_dms.json are legacy v0.2.14 read+zero-wipe migration inputs into
        // envelopes/ and sent_envelopes.json — zero new persistent state schemas).
        ("crates/hogman-client-core/src/state/pobox.rs", "inbox.json"),
        ("crates/hogman-client-core/src/state/pobox.rs", "index.json"),
        ("crates/hogman-client-core/src/state/pobox.rs", "replay.json"),
        ("crates/hogman-client-core/src/state/pobox.rs", "sent_dms.json"),
        ("crates/hogman-client-core/src/state/pobox.rs", "sent_envelopes.json"),
    ]
    .into_iter()
    .map(|(f, lit)| (f.to_owned(), lit.to_owned()))
    .collect();

    assert_eq!(
        actual_joins, expected_joins,
        "workspace persistent state `.join(...)` filename set drifted — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
}

// ---------------------------------------------------------------------------
// 4. Outbound HTTP client builders (`reqwest::Client`) exact-set + discipline
// ---------------------------------------------------------------------------

#[test]
fn surface_area_lockfile_outbound_http_client_builders_and_discipline() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(ws_root) = workspace_root_if_available(manifest_dir) else {
        eprintln!(
            "skipping outbound HTTP client builder source audit: relocated test binary without checkout"
        );
        return;
    };

    let mut actual_builders: BTreeMap<String, usize> = BTreeMap::new();
    let mut builder_windows: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (rel, code) in workspace_prod_sources(&ws_root) {
        // Forbid unconfigured default clients, trait-qualified Default bypasses, and direct
        // convenience helpers anywhere in production code.
        for forbidden in [
            "reqwest::Client::new(",
            "reqwest::Client::default(",
            "reqwest::ClientBuilder::new(",
            "reqwest::ClientBuilder::default(",
            "Client::default(",
            "ClientBuilder::default(",
            "reqwest::Client as",
            "reqwest::ClientBuilder as",
            "reqwest::get(",
            "reqwest::blocking",
        ] {
            assert!(
                find_code_occurrences(code, forbidden).is_empty(),
                "production file '{rel}' uses forbidden outbound HTTP shortcut `{forbidden}`"
            );
        }
        // Reject any `use reqwest::...` importing `Client`/`ClientBuilder` (including `as` aliases
        // and multi-line brace groups), glob `reqwest::*`, or `use reqwest as ...;`.
        assert_no_forbidden_reqwest_imports(rel, code);

        let hits = find_code_occurrences(code, "reqwest::Client::builder(");
        if !hits.is_empty() {
            actual_builders.insert(rel.clone(), hits.len());
            let mut windows = Vec::with_capacity(hits.len());
            for pos in hits {
                let end = (pos + 900).min(code.len());
                let slice = &code[pos..code.floor_char_boundary(end)];
                let build_end = slice
                    .find(".build()")
                    .map(|off| off + ".build()".len())
                    .unwrap_or(slice.len());
                windows.push(slice[..build_end].to_owned());
            }
            builder_windows.insert(rel.clone(), windows);
        }
    }

    let expected_builders: BTreeMap<String, usize> = [
        ("crates/hogman-acme/src/client/mod.rs", 1),
        ("crates/hogman-acme/src/ns1/client.rs", 1),
        ("crates/hogman-cli/src/update/download.rs", 1),
        ("crates/hogman-client-core/src/registry_client/client.rs", 1),
        ("crates/hogman-client-core/src/signup_client.rs", 2),
        ("crates/hogman-daemon/src/daemon/sync_loop.rs", 1),
    ]
    .into_iter()
    .map(|(f, count)| (f.to_owned(), count))
    .collect();

    assert_eq!(
        actual_builders, expected_builders,
        "outbound reqwest::Client builder surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );

    // Assert redirect + proxy discipline on EVERY pinned production HTTP client builder.
    for (rel, windows) in &builder_windows {
        for (idx, window) in windows.iter().enumerate() {
            if rel == "crates/hogman-cli/src/update/download.rs" {
                assert!(
                    window.contains(".redirect(policy)"),
                    "{rel}[{idx}] must bind custom host-allowlisted redirect policy"
                );
                assert!(
                    window.contains("apply_proxy_for_upstream("),
                    "{rel}[{idx}] must route proxy config through apply_proxy_for_upstream"
                );
                let full_code = prod_source_without_comments(&ws_root.join(rel));
                assert!(
                    full_code.contains("reqwest::redirect::Policy::custom(")
                        && full_code.contains("validate_redirect_target(")
                        && full_code.contains("GITHUB_ALLOWED_REDIRECT_HOSTS"),
                    "{rel} must enforce GITHUB_ALLOWED_REDIRECT_HOSTS via Policy::custom"
                );
            } else {
                assert!(
                    window.contains(".redirect(reqwest::redirect::Policy::none())"),
                    "{rel}[{idx}] MUST disable HTTP redirects via `.redirect(reqwest::redirect::Policy::none())`"
                );
                if rel.starts_with("crates/hogman-acme/") {
                    assert!(
                        window.contains(".no_proxy()"),
                        "{rel}[{idx}] MUST disable ambient env proxies via `.no_proxy()`"
                    );
                } else {
                    assert!(
                        window.contains("apply_proxy_for_upstream("),
                        "{rel}[{idx}] MUST enforce proxy discipline via `apply_proxy_for_upstream(...)`"
                    );
                }
            }
        }
    }

    // Confirm the shared proxy helper disables ambient env proxies on all paths.
    let proxy_code = prod_source_without_comments(
        &ws_root.join("crates/hogman-client-core/src/config/proxy.rs"),
    );
    assert_eq!(
        find_code_occurrences(&proxy_code, ".no_proxy()").len(),
        3,
        "apply_proxy_for_upstream must enforce `.no_proxy()` on all 3 paths (loopback, None, explicit proxy)"
    );
}

// ---------------------------------------------------------------------------
// 5. Workspace `test-support` and `dev-client` Cargo feature lockfile
// ---------------------------------------------------------------------------

#[test]
fn surface_area_lockfile_workspace_test_support_and_dev_client_features() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(ws_root) = workspace_root_if_available(manifest_dir) else {
        eprintln!(
            "skipping workspace Cargo.toml feature audit: relocated test binary without checkout"
        );
        return;
    };

    // Confirm every `crates/<dir>/Cargo.toml` (outside `crates/patches`) is a workspace member.
    let root_toml_src =
        std::fs::read_to_string(ws_root.join("Cargo.toml")).expect("read root Cargo.toml");
    let root_toml: toml::Value = toml::from_str(&root_toml_src).expect("parse root Cargo.toml");
    let ws_members: BTreeSet<String> = root_toml["workspace"]["members"]
        .as_array()
        .expect("workspace.members array")
        .iter()
        .map(|v| v.as_str().expect("member string").to_owned())
        .collect();

    let crate_dirs = workspace_crate_dirs(&ws_root);
    let discovered_members: BTreeSet<String> = crate_dirs
        .iter()
        .map(|(name, _)| format!("crates/{name}"))
        .collect();
    assert_eq!(
        discovered_members, ws_members,
        "crates/* directories drifted from [workspace].members"
    );

    let mut actual_test_support: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut actual_dev_client: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (_dir_name, crate_dir) in crate_dirs {
        let cargo_path = crate_dir.join("Cargo.toml");
        let raw = std::fs::read_to_string(&cargo_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", cargo_path.display()));
        let parsed: toml::Value = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {}: {e}", cargo_path.display()));
        let pkg_name = parsed["package"]["name"]
            .as_str()
            .expect("package.name")
            .to_owned();

        if let Some(features) = parsed.get("features").and_then(toml::Value::as_table) {
            if let Some(ts) = features.get("test-support") {
                let deps: Vec<String> = ts
                    .as_array()
                    .expect("test-support feature array")
                    .iter()
                    .map(|v| v.as_str().expect("feature dep string").to_owned())
                    .collect();
                actual_test_support.insert(pkg_name.clone(), deps);
            }
            if let Some(dc) = features.get("dev-client") {
                let deps: Vec<String> = dc
                    .as_array()
                    .expect("dev-client feature array")
                    .iter()
                    .map(|v| v.as_str().expect("feature dep string").to_owned())
                    .collect();
                actual_dev_client.insert(pkg_name, deps);
            }
        }
    }

    let expected_test_support: BTreeMap<String, Vec<String>> = [
        ("hogman-acme".to_owned(), Vec::new()),
        ("hogman-cli".to_owned(), Vec::new()),
        ("hogman-dag".to_owned(), Vec::new()),
    ]
    .into_iter()
    .collect();

    let expected_dev_client: BTreeMap<String, Vec<String>> = [
        (
            "hogman-cli".to_owned(),
            vec!["hogman-client-core/dev-client".to_owned()],
        ),
        ("hogman-client-core".to_owned(), Vec::new()),
    ]
    .into_iter()
    .collect();

    assert_eq!(
        actual_test_support, expected_test_support,
        "workspace `test-support` feature surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
    assert_eq!(
        actual_dev_client, expected_dev_client,
        "workspace `dev-client` feature surface drift detected — update requires Rule 2 Pre-Code Surface-Delta Review"
    );
}
