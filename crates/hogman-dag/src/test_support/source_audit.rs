//! Pure-`std` Rust source-audit helpers for surface-area lockfile and boundary tests.
//!
//! Lexer-aware stripping of `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` items and
//! comments (preserving string literals, raw strings, char literals, and line numbers)
//! without pulling in `syn` or proc-macro dependencies.

use std::path::{Path, PathBuf};

use super::lock_boundary::LockGraph;

fn source_audit_required_by_env() -> bool {
    std::env::var_os("CI").is_some()
        || std::env::var_os("HOGMAN_REQUIRE_SOURCE_AUDIT")
            .is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
}

/// Inner testable helper for [`workspace_root_if_available`]: when `require_checkout` is `true`
/// (e.g. `CI` or `HOGMAN_REQUIRE_SOURCE_AUDIT=1`), panics fail-closed if `<workspace_root>/Cargo.lock`
/// or `<workspace_root>/crates/` cannot be located.
pub fn workspace_root_if_available_with_policy(
    manifest_dir: impl AsRef<Path>,
    require_checkout: bool,
) -> Option<PathBuf> {
    let manifest_dir = manifest_dir.as_ref();
    let found = LockGraph::from_manifest_dir(manifest_dir)
        .and_then(|_| manifest_dir.parent().and_then(Path::parent))
        .filter(|root| root.join("crates").is_dir())
        .map(Path::to_path_buf);

    if found.is_none() && require_checkout {
        panic!(
            "source audit requires a workspace checkout when CI or HOGMAN_REQUIRE_SOURCE_AUDIT is set, \
             but Cargo.lock / crates/ were not found starting from {}",
            manifest_dir.display()
        );
    }
    found
}

/// Returns `<workspace_root>` iff `<workspace_root>/Cargo.lock` and `<workspace_root>/crates/`
/// are present (using [`LockGraph::from_manifest_dir`]).
///
/// - When `CI` or `HOGMAN_REQUIRE_SOURCE_AUDIT=1` is set in the environment, **fails closed
///   (panics)** if the workspace checkout is missing so CI can never pass source audits vacuously.
/// - On local non-CI relocated test binaries (e.g. standalone Windows `.exe`), returns `None`.
pub fn workspace_root_if_available(manifest_dir: impl AsRef<Path>) -> Option<PathBuf> {
    workspace_root_if_available_with_policy(manifest_dir, source_audit_required_by_env())
}

/// Advances `*i` past a Rust line comment, nested block comment, string / byte-string /
/// C-string literal, raw string literal, or char / byte-char literal starting at `bytes[*i]`.
///
/// Returns `true` iff a comment or literal was consumed.
pub fn skip_rust_comment_or_literal(bytes: &[u8], i: &mut usize) -> bool {
    let n = bytes.len();
    if *i >= n {
        return false;
    }

    // Line comment `// ... \n`
    if *i + 1 < n && bytes[*i] == b'/' && bytes[*i + 1] == b'/' {
        *i += 2;
        while *i < n && bytes[*i] != b'\n' {
            *i += 1;
        }
        return true;
    }

    // Nested block comment `/* ... */`
    if *i + 1 < n && bytes[*i] == b'/' && bytes[*i + 1] == b'*' {
        *i += 2;
        let mut depth = 1usize;
        while *i < n && depth > 0 {
            if *i + 1 < n && bytes[*i] == b'/' && bytes[*i + 1] == b'*' {
                depth += 1;
                *i += 2;
            } else if *i + 1 < n && bytes[*i] == b'*' && bytes[*i + 1] == b'/' {
                depth -= 1;
                *i += 2;
            } else {
                *i += 1;
            }
        }
        return true;
    }

    // Raw string literal: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`
    let raw_start = if bytes[*i] == b'r' {
        Some(*i + 1)
    } else if *i + 1 < n
        && (bytes[*i] == b'b' || bytes[*i] == b'c')
        && bytes[*i + 1] == b'r'
    {
        Some(*i + 2)
    } else {
        None
    };
    if let Some(mut j) = raw_start {
        let mut hashes = 0usize;
        while j < n && bytes[j] == b'#' {
            hashes += 1;
            j += 1;
        }
        if j < n && bytes[j] == b'"' {
            j += 1;
            while j < n {
                if bytes[j] == b'"' {
                    let mut k = j + 1;
                    let mut matched = 0usize;
                    while matched < hashes && k < n && bytes[k] == b'#' {
                        matched += 1;
                        k += 1;
                    }
                    if matched == hashes {
                        *i = k;
                        return true;
                    }
                }
                j += 1;
            }
            *i = n;
            return true;
        }
    }

    // Byte / C string literal (`b"..."`, `c"..."`) or normal string literal (`"..."`)
    let str_quote = if bytes[*i] == b'"' {
        Some(*i)
    } else if *i + 1 < n && (bytes[*i] == b'b' || bytes[*i] == b'c') && bytes[*i + 1] == b'"' {
        Some(*i + 1)
    } else {
        None
    };
    if let Some(q) = str_quote {
        let mut j = q + 1;
        while j < n {
            if bytes[j] == b'\\' {
                j = (j + 2).min(n);
            } else if bytes[j] == b'"' {
                *i = j + 1;
                return true;
            } else {
                j += 1;
            }
        }
        *i = n;
        return true;
    }

    // Byte-char literal (`b'x'`, `b'\''`) or UTF-8 char literal (`'x'`, `'…'`, `'\n'`, `'\u{2026}'`),
    // without mistaking lifetimes like `'a` or `'static` for char literals.
    let is_byte_char = *i + 1 < n && bytes[*i] == b'b' && bytes[*i + 1] == b'\'';
    let char_quote = if bytes[*i] == b'\'' {
        Some(*i)
    } else if is_byte_char {
        Some(*i + 1)
    } else {
        None
    };
    if let Some(q) = char_quote {
        if q + 2 < n && bytes[q + 1] == b'\\' {
            let mut j = q + 3;
            while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
                j += 1;
            }
            if j < n && bytes[j] == b'\'' {
                *i = j + 1;
                return true;
            }
        } else if q + 1 < n && bytes[q + 1] != b'\'' && bytes[q + 1] != b'\n' {
            if is_byte_char {
                if q + 2 < n && bytes[q + 2] == b'\'' {
                    *i = q + 3;
                    return true;
                }
            } else if let Ok(rest) = std::str::from_utf8(&bytes[q + 1..])
                && let Some(ch) = rest.chars().next()
            {
                let close = q + 1 + ch.len_utf8();
                if close < n && bytes[close] == b'\'' {
                    *i = close + 1;
                    return true;
                }
            }
        }
    }

    false
}

/// Checks if `bytes[pos..]` starts a `#[cfg(test)]` or `#[cfg(all(..., test, ...))]` outer
/// attribute (never matching `#[cfg(any(test, debug_assertions))]`), returning the index
/// immediately after its closing `]`.
fn match_cfg_test_attr(bytes: &[u8], pos: usize) -> Option<usize> {
    let n = bytes.len();
    if pos + 2 > n || bytes[pos] != b'#' || bytes[pos + 1] != b'[' {
        return None;
    }
    let mut i = pos + 2;
    let mut depth = 1usize;
    let start = i;
    while i < n && depth > 0 {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    let inner = std::str::from_utf8(&bytes[start..i - 1]).ok()?;
    let compact: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "cfg(test)" {
        return Some(i);
    }
    if let Some(args) = compact
        .strip_prefix("cfg(all(")
        .and_then(|rest| rest.strip_suffix("))"))
        && args.split(',').any(|tok| tok == "test")
    {
        return Some(i);
    }
    None
}

/// Strips `#[cfg(test)]` and `#[cfg(all(..., test, ...))]`-annotated items/blocks from Rust
/// source while preserving all following production code and original line numbering.
pub fn strip_cfg_test_items(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        let start_i = i;
        if skip_rust_comment_or_literal(bytes, &mut i) {
            out.push_str(&src[start_i..i]);
            continue;
        }
        if let Some(after_attr) = match_cfg_test_attr(bytes, i) {
            let mut j = after_attr;
            loop {
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let before = j;
                if skip_rust_comment_or_literal(bytes, &mut j) {
                    continue;
                }
                if j + 1 < n && bytes[j] == b'#' && bytes[j + 1] == b'[' {
                    j += 2;
                    let mut adepth = 1usize;
                    while j < n && adepth > 0 {
                        if skip_rust_comment_or_literal(bytes, &mut j) {
                            continue;
                        }
                        match bytes[j] {
                            b'[' => adepth += 1,
                            b']' => adepth -= 1,
                            _ => {}
                        }
                        j += 1;
                    }
                    continue;
                }
                if j == before {
                    break;
                }
            }

            let mut brace_depth = 0usize;
            let mut paren_depth = 0usize;
            let mut bracket_depth = 0usize;
            while j < n {
                if skip_rust_comment_or_literal(bytes, &mut j) {
                    continue;
                }
                match bytes[j] {
                    b'(' => {
                        paren_depth += 1;
                        j += 1;
                    }
                    b')' => {
                        paren_depth = paren_depth.saturating_sub(1);
                        j += 1;
                    }
                    b'[' => {
                        bracket_depth += 1;
                        j += 1;
                    }
                    b']' => {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        j += 1;
                    }
                    b'{' => {
                        brace_depth += 1;
                        j += 1;
                    }
                    b'}' => {
                        j += 1;
                        if brace_depth > 0 {
                            brace_depth -= 1;
                            if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                                break;
                            }
                        }
                    }
                    b';' if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                        j += 1;
                        break;
                    }
                    _ => j += 1,
                }
            }
            for &b in &bytes[start_i..j] {
                if b == b'\n' {
                    out.push('\n');
                }
            }
            i = j;
            continue;
        }

        let ch = src[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strips `//` line comments and nested `/* ... */` block comments from Rust source while
/// preserving string literals, raw string literals, char literals, and line numbering.
pub fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        // Line comment `// ...`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment `/* ... */`
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let mut emitted_newline = false;
            for &b in &bytes[start..i] {
                if b == b'\n' {
                    out.push('\n');
                    emitted_newline = true;
                }
            }
            if !emitted_newline {
                out.push(' ');
            }
            continue;
        }

        // Preserve string / raw-string / char literals verbatim so `//` or `/*` inside strings
        // (such as `"https://example.invalid"`) is never stripped.
        let start = i;
        if skip_rust_comment_or_literal(bytes, &mut i) {
            out.push_str(&src[start..i]);
            continue;
        }

        let ch = src[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Recursively collects production `.rs` files under `dir`, skipping `test_support/`
/// directories and test-only files (`tests.rs`, `*_tests.rs`), in deterministic sorted order.
pub fn collect_prod_rs_files(dir: &Path) -> Vec<PathBuf> {
    fn visit(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if path.is_dir() {
                if name == "test_support" {
                    continue;
                }
                visit(&path, out);
            } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }

    let mut out = Vec::new();
    visit(dir, &mut out);
    out.sort();
    out
}

/// Asserts that comment-free, `#[cfg(test)]`-stripped production Rust source does NOT contain
/// any un-gated `mod tests;` / `mod *_tests;` declaration or `#[path = "...tests.rs"]` attribute.
///
/// This guarantees that every `tests.rs` / `*_tests.rs` file skipped by [`collect_prod_rs_files`]
/// is genuinely gated behind `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` and cannot smuggle
/// production code past the source audits.
pub fn assert_no_ungated_test_module_decls(file_label: &str, code: &str) {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }

        // Check `#[path = "..."]` pointing to `tests.rs` or `*_tests.rs`.
        if bytes[i..].starts_with(b"#[") {
            let mut j = i + 2;
            let mut depth = 1usize;
            let attr_start = j;
            while j < n && depth > 0 {
                if skip_rust_comment_or_literal(bytes, &mut j) {
                    continue;
                }
                match bytes[j] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth == 0 {
                let attr_body = &code[attr_start..j - 1];
                let trimmed = attr_body.trim_start();
                if let Some(after_path) = trimmed.strip_prefix("path")
                    && after_path.trim_start().starts_with('=')
                    && let Some(eq) = after_path.find('=')
                {
                    let rhs = after_path[eq + 1..].trim();
                    if let Some(rest) = rhs.strip_prefix('"')
                        && let Some(end_q) = rest.find('"')
                    {
                        let target = &rest[..end_q];
                        let basename = target.rsplit(['/', '\\']).next().unwrap_or(target);
                        assert!(
                            basename != "tests.rs" && !basename.ends_with("_tests.rs"),
                            "production file '{file_label}' declares un-gated #[path = {target:?}] pointing at a skipped test filename"
                        );
                    }
                }
                i = j;
                continue;
            }
        }

        // Check un-gated `mod tests` or `mod <ident>_tests`.
        if bytes[i..].starts_with(b"mod") {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'#');
            let after_kw = i + 3;
            let next_ok = after_kw < n && bytes[after_kw].is_ascii_whitespace();
            if prev_ok && next_ok {
                let mut j = after_kw;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let ident_start = j;
                while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let ident = &code[ident_start..j];
                if ident == "tests" || ident.ends_with("_tests") {
                    let mut k = j;
                    while k < n && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < n && (bytes[k] == b';' || bytes[k] == b'{') {
                        panic!(
                            "production file '{file_label}' declares un-gated `mod {ident}` (skipped `tests.rs` / `*_tests.rs` modules MUST be behind `#[cfg(test)]`)"
                        );
                    }
                }
                i = j;
                continue;
            }
        }

        i += 1;
    }
}

/// Reads a Rust source file, strips `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` items and
/// comments, and verifies no un-gated `mod tests` / `mod *_tests` declaration survived.
pub fn prod_source_without_comments(path: &Path) -> String {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    let prod = strip_cfg_test_items(&raw);
    let clean = strip_rust_comments(&prod);
    assert_no_ungated_test_module_decls(&path.display().to_string(), &clean);
    clean
}

/// Extracts every `const ALPN_<IDENT>`, `static ALPN_<IDENT>`, and `static mut ALPN_<IDENT>`
/// declaration name (whether `pub`, `pub(crate)`, or private) from comment-free production Rust
/// source.
pub fn extract_alpn_symbol_names(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut found = Vec::new();
    let mut i = 0usize;

    while i < n {
        // Skip string/char literals so `"const ALPN_FAKE"` or `"static ALPN_FAKE"` inside a string
        // is never matched.
        if skip_rust_comment_or_literal(bytes, &mut i) {
            continue;
        }
        let kw_len = if bytes[i..].starts_with(b"const") {
            Some(5usize)
        } else if bytes[i..].starts_with(b"static") {
            Some(6usize)
        } else {
            None
        };
        if let Some(len) = kw_len {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after_kw = i + len;
            let next_ok = after_kw < n && bytes[after_kw].is_ascii_whitespace();
            if prev_ok && next_ok {
                let mut j = after_kw;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                // Handle `static mut ALPN_*` as well as `static ALPN_*` and `const ALPN_*`.
                if len == 6
                    && bytes[j..].starts_with(b"mut")
                    && j + 3 < n
                    && bytes[j + 3].is_ascii_whitespace()
                {
                    j += 3;
                    while j < n && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                }
                if bytes[j..].starts_with(b"ALPN_") {
                    let ident_start = j;
                    while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                        j += 1;
                    }
                    found.push(code[ident_start..j].to_owned());
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }

    found
}
