//! Raw Unix-socket HMAC-SHA256 peer-identity preamble (`HGPI\x01`, `T-47`).
//!
//! Security invariants:
//! - Valid strictly on Unix-socket TCP listeners (`http_identity == false`).
//! - At config-load / startup time (`validate_peer_identity_key_path_config`): validates path
//!   syntax (absolute, no `..`, never `unix://`), non-state-dir `DialGuard` exclusion, safe
//!   ancestors, and `0700` non-symlink owner-only parent directory WITHOUT requiring the key
//!   file itself to exist yet (boot-order safe).
//! - At dial time (`load_peer_identity_hmac_key_nofollow`): zero caching (supports live atomic
//!   key rotation without daemon restart), opens parent with `O_DIRECTORY | O_NOFOLLOW` ->
//!   `fstat` (`uid == effective_uid`, exact mode `0o700`) -> `cap_std::fs::Dir::from_std_file` ->
//!   `open_with(file_name, O_NOFOLLOW | O_NONBLOCK)` -> `fstat` (regular file, `uid == effective_uid`,
//!   exact mode `0o600`), reads exact 32 raw bytes, wipes the raw buffer on drop, and fails closed
//!   on ANY violation so bytes are never forwarded without a valid preamble.
//! - Wire format (`HGPI\x01`):
//!   `b"HGPI\x01" || uint16_be(L) || utf8_json(L bytes, 1..=4096) || HMAC-SHA256(key, prefix)`
//!   where `prefix = b"HGPI\x01" || uint16_be(L) || utf8_json`.
//!   When `PeerIdentityView` is absent (Phase-A pen or post-`RotateOwner`), `member_id`, `handle`,
//!   and `device` serialize as literal JSON `null` (never omitted).

#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use hogman_dag::{Ed25519PublicKey, GroupId, validate_pen_slug};
use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::acl::PeerIdentityView;
use crate::ssrf::DialGuard;
use crate::{HostdError, Result};

/// Fixed 5-byte magic + version prefix for the Unix-socket peer-identity preamble (`HGPI\x01`).
pub const PEER_IDENTITY_PREAMBLE_HEADER: &[u8; 5] = b"HGPI\x01";

/// Wire schema version inside the `HGPI\x01` JSON payload.
pub const PEER_IDENTITY_PREAMBLE_VERSION: u8 = 1;

/// Exact required raw key length in bytes (256-bit HMAC-SHA256 key; no dual hex/raw format).
pub const PEER_IDENTITY_KEY_LEN: usize = 32;

/// HMAC-SHA256 tag length in bytes appended immediately after the JSON payload.
pub const PEER_IDENTITY_TAG_LEN: usize = 32;

/// Maximum UTF-8 JSON payload length in bytes (`1 <= L <= 4096`).
pub const MAX_PEER_IDENTITY_PREAMBLE_PAYLOAD_LEN: usize = 4096;

/// Bounded write + flush timeout when sending the `HGPI\x01` preamble to the Unix socket.
pub const PEER_IDENTITY_PREAMBLE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Exact JSON payload structure serialized in the `HGPI\x01` preamble.
///
/// Never skips `None` fields: `member_id`, `handle`, and `device` MUST serialize as literal
/// JSON `null` when absent (Phase-A pen or post-`RotateOwner` before directory sync).
#[derive(Debug, Serialize)]
#[cfg_attr(not(unix), allow(dead_code))]
struct PeerIdentityPreamblePayload<'a> {
    v: u8,
    group_id: String,
    pen: &'a str,
    service: &'a str,
    peer_id: String,
    member_id: Option<String>,
    handle: Option<&'a str>,
    device: Option<&'a str>,
    ts: i64,
    nonce: String,
}

/// Safe-Rust zero-on-drop buffer for reading the 32-byte raw HMAC key (+1 sentinel byte to
/// detect oversized files without allocating).
#[cfg(unix)]
struct ScrubbedKeyReadBuf([u8; PEER_IDENTITY_KEY_LEN + 1]);

#[cfg(unix)]
impl ScrubbedKeyReadBuf {
    fn new() -> Self {
        Self([0u8; PEER_IDENTITY_KEY_LEN + 1])
    }
}

#[cfg(unix)]
impl Drop for ScrubbedKeyReadBuf {
    fn drop(&mut self) {
        self.0.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        let _ = std::hint::black_box(&self.0);
    }
}

/// Validates syntactic safety of a `peer_identity_key` path: raw absolute path, valid UTF-8,
/// no NUL bytes, never `unix://` or `@abstract`, no `..` traversal, non-empty filename, and
/// non-root parent directory.
#[cfg(unix)]
fn validate_peer_identity_key_path_syntax(path: &Path) -> Result<PathBuf> {
    let raw = path.to_str().ok_or_else(|| {
        HostdError::Config("peer_identity_key path must be valid UTF-8".to_owned())
    })?;
    if raw.is_empty() || raw != raw.trim() || raw.contains('\0') {
        return Err(HostdError::Config(format!(
            "invalid peer_identity_key path {raw:?}"
        )));
    }
    if raw.starts_with("unix://") {
        return Err(HostdError::Config(
            "peer_identity_key must be a raw absolute filesystem path, not a unix:// URL"
                .to_owned(),
        ));
    }
    if raw.starts_with('@') {
        return Err(HostdError::Config(format!(
            "peer_identity_key path {raw:?} must be an absolute filesystem path"
        )));
    }
    if !raw.starts_with('/') {
        return Err(HostdError::Config(format!(
            "peer_identity_key path {raw:?} must be an absolute path"
        )));
    }
    if raw.ends_with('/') {
        return Err(HostdError::Config(format!(
            "peer_identity_key path {raw:?} must name a key file, not a directory"
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(HostdError::Config(format!(
                "peer_identity_key path {raw:?} must not contain '..' traversal components"
            )));
        }
    }
    let parent = path.parent().ok_or_else(|| {
        HostdError::Config(format!(
            "peer_identity_key path {raw:?} must have a parent directory"
        ))
    })?;
    if parent == Path::new("/") {
        return Err(HostdError::Config(format!(
            "peer_identity_key path {raw:?} must reside inside a private 0700 directory, not '/'"
        )));
    }
    let file_name = path.file_name().ok_or_else(|| {
        HostdError::Config(format!(
            "peer_identity_key path {raw:?} must have a non-empty filename"
        ))
    })?;
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(HostdError::Config(format!(
            "peer_identity_key path {raw:?} has invalid filename"
        )));
    }
    Ok(path.to_path_buf())
}

/// Opens `parent` strictly with `O_DIRECTORY | O_NOFOLLOW` after verifying safe ancestors and
/// `symlink_metadata`, and asserts exact owner UID + exact mode `0o700` on BOTH `lstat` and
/// `fstat` (eliminating TOCTOU directory swap) before wrapping in a confined `cap_std::fs::Dir`.
#[cfg(unix)]
fn open_verified_key_parent_dir(parent: &Path, expected_uid: u32) -> Result<cap_std::fs::Dir> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    crate::unix_sock::verify_safe_ancestor_dirs(parent)?;

    let lmeta = std::fs::symlink_metadata(parent).map_err(|err| {
        HostdError::Config(format!(
            "peer_identity_key parent directory {} could not be inspected: {err}",
            parent.display()
        ))
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} must not be a symlink",
            parent.display()
        )));
    }
    if !lmeta.is_dir() {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent {} is not a directory",
            parent.display()
        )));
    }
    if lmeta.uid() != expected_uid {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} is owned by UID {}, expected UID {expected_uid}",
            parent.display(),
            lmeta.uid()
        )));
    }
    let lmode = lmeta.permissions().mode() & 0o7777;
    if lmode != 0o700 {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} must have exact mode 0700 (got {:04o})",
            parent.display(),
            lmode
        )));
    }

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_directory())
        .open(parent)
        .map_err(|err| {
            HostdError::Config(format!(
                "refusing peer_identity_key parent {} (O_DIRECTORY|O_NOFOLLOW open failed): {err}",
                parent.display()
            ))
        })?;

    let fmeta = dir_file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat peer_identity_key parent {}: {err}",
            parent.display()
        ))
    })?;
    if !fmeta.is_dir() {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent {} is not a directory",
            parent.display()
        )));
    }
    if fmeta.uid() != expected_uid {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} is owned by UID {}, expected UID {expected_uid}",
            parent.display(),
            fmeta.uid()
        )));
    }
    let fmode = fmeta.permissions().mode() & 0o7777;
    if fmode != 0o700 {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} must have exact mode 0700 (got {:04o})",
            parent.display(),
            fmode
        )));
    }
    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(HostdError::Config(format!(
            "peer_identity_key parent directory {} changed during verification (TOCTOU rejected)",
            parent.display()
        )));
    }

    Ok(cap_std::fs::Dir::from_std_file(dir_file))
}

/// Config-load / daemon-startup validation for `peer_identity_key`:
/// - On Unix: validates absolute path syntax, `DialGuard` exclusion (outside `HOGMAN_STATE_DIR`
///   and forbidden system prefixes), safe ancestors, and existing non-symlink `0700` owner-only
///   parent directory. Does NOT require the key file itself to exist yet (boot-order safety).
/// - On non-Unix (Windows): fails closed unconditionally.
#[cfg(unix)]
pub(crate) fn validate_peer_identity_key_path_config(
    path: &Path,
    dial_guard: &DialGuard,
) -> Result<PathBuf> {
    let validated = validate_peer_identity_key_path_syntax(path)?;
    dial_guard.check_unix_socket_path(&validated)?;
    let parent = validated.parent().ok_or_else(|| {
        HostdError::Config(format!(
            "peer_identity_key {} has no parent directory",
            validated.display()
        ))
    })?;
    let expected_uid = crate::config::current_effective_uid()?;
    let _dir = open_verified_key_parent_dir(parent, expected_uid)?;
    Ok(validated)
}

#[cfg(not(unix))]
pub(crate) fn validate_peer_identity_key_path_config(
    _path: &Path,
    _dial_guard: &DialGuard,
) -> Result<PathBuf> {
    Err(HostdError::Config(
        "Unix-socket peer_identity_key is not supported on Windows".to_owned(),
    ))
}

/// Per-dial fail-closed key read (NO caching, NO stale inode/mtime cache):
/// - Re-validates path syntax and `DialGuard`.
/// - Verifies parent directory (`symlink_metadata` + `O_DIRECTORY | O_NOFOLLOW` + `fstat`:
///   real directory, current UID, exact mode `0o700`, matching `(dev, ino)`).
/// - Opens leaf via confined `cap_std::fs::Dir::open_with(file_name, O_NOFOLLOW | O_NONBLOCK)`.
/// - Verifies opened fd (`fstat`): regular file (`is_file()`), current UID, exact mode `0o600`.
/// - Reads up to 33 bytes in a loop and requires exact `32` raw bytes, wiping the read buffer
///   on drop.
#[cfg(unix)]
pub(crate) fn load_peer_identity_hmac_key_nofollow(
    path: &Path,
    dial_guard: &DialGuard,
) -> Result<hmac::Key> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use cap_std::fs::{OpenOptions, OpenOptionsExt as _};

    let validated = validate_peer_identity_key_path_syntax(path)?;
    dial_guard.check_unix_socket_path(&validated)?;

    let parent = validated.parent().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "peer_identity_key {} has no parent directory",
            validated.display()
        ))
    })?;
    let file_name = validated.file_name().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "peer_identity_key {} has no filename",
            validated.display()
        ))
    })?;

    let expected_uid = crate::config::current_effective_uid()?;
    let parent_dir = open_verified_key_parent_dir(parent, expected_uid)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.custom_flags(crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock());

    let cap_file = parent_dir.open_with(file_name, &opts).map_err(|err| {
        HostdError::Sidecar(format!(
            "failed opening peer_identity_key {} with O_NOFOLLOW: {err}",
            validated.display()
        ))
    })?;
    let mut file = cap_file.into_std();

    let meta = file.metadata().map_err(|err| {
        HostdError::Sidecar(format!(
            "failed fstat on peer_identity_key {}: {err}",
            validated.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Sidecar(format!(
            "refusing peer_identity_key {}: must be a regular file",
            validated.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(HostdError::Sidecar(format!(
            "refusing peer_identity_key {}: owned by UID {}, expected UID {expected_uid}",
            validated.display(),
            meta.uid()
        )));
    }
    let file_mode = meta.permissions().mode() & 0o7777;
    if file_mode != 0o600 {
        return Err(HostdError::Sidecar(format!(
            "refusing peer_identity_key {}: must have exact mode 0600 (got {:04o})",
            validated.display(),
            file_mode
        )));
    }

    let mut buf = ScrubbedKeyReadBuf::new();
    let mut total = 0usize;
    while total < buf.0.len() {
        match file.read(&mut buf.0[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(HostdError::Sidecar(format!(
                    "failed reading peer_identity_key {}: {err}",
                    validated.display()
                )));
            }
        }
    }
    if total != PEER_IDENTITY_KEY_LEN {
        return Err(HostdError::Sidecar(format!(
            "refusing peer_identity_key {}: expected exact {PEER_IDENTITY_KEY_LEN} raw bytes (read {total})",
            validated.display()
        )));
    }

    Ok(hmac::Key::new(
        hmac::HMAC_SHA256,
        &buf.0[..PEER_IDENTITY_KEY_LEN],
    ))
}

/// Returns the current Unix timestamp in seconds (`> 0`), failing closed if the system clock
/// is before the Unix epoch.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn current_unix_timestamp_secs() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| HostdError::Protocol("system clock is before Unix epoch".to_owned()))?;
    let secs = i64::try_from(dur.as_secs())
        .map_err(|_| HostdError::Protocol("system clock timestamp overflow".to_owned()))?;
    if secs <= 0 {
        return Err(HostdError::Protocol(
            "system clock timestamp must be > 0".to_owned(),
        ));
    }
    Ok(secs)
}

/// Builds and HMAC-SHA256-signs a complete `HGPI\x01` preamble frame:
/// `b"HGPI\x01" || uint16_be(L) || utf8_json(L) || HMAC-SHA256(key, prefix)`.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn build_peer_identity_preamble(
    hmac_key: &hmac::Key,
    group_id: &GroupId,
    pen_slug: &str,
    service: &str,
    peer: &Ed25519PublicKey,
    peer_identity: Option<&PeerIdentityView>,
    ts: i64,
) -> Result<Vec<u8>> {
    validate_pen_slug(pen_slug).map_err(|err| {
        HostdError::Config(format!(
            "cannot build peer-identity preamble with invalid pen_slug {pen_slug:?}: {err}"
        ))
    })?;
    if service.is_empty() {
        return Err(HostdError::Config(
            "cannot build peer-identity preamble with empty service slug".to_owned(),
        ));
    }
    if ts <= 0 {
        return Err(HostdError::Protocol(format!(
            "peer-identity preamble timestamp must be > 0, got {ts}"
        )));
    }

    let mut nonce_bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| HostdError::Protocol("CSPRNG failed generating preamble nonce".to_owned()))?;

    let valid_ident = peer_identity.filter(|v| v.is_valid());
    let payload_struct = PeerIdentityPreamblePayload {
        v: PEER_IDENTITY_PREAMBLE_VERSION,
        group_id: group_id.to_hex(),
        pen: pen_slug,
        service,
        peer_id: peer.to_hex(),
        member_id: valid_ident.map(PeerIdentityView::member_id_hex),
        handle: valid_ident.map(|v| v.handle.as_str()),
        device: valid_ident.map(|v| v.device_name.as_str()),
        ts,
        nonce: hex::encode(nonce_bytes),
    };

    let payload = serde_json::to_vec(&payload_struct).map_err(|err| {
        HostdError::Protocol(format!(
            "failed serializing peer-identity preamble payload: {err}"
        ))
    })?;
    if payload.is_empty() || payload.len() > MAX_PEER_IDENTITY_PREAMBLE_PAYLOAD_LEN {
        return Err(HostdError::Protocol(format!(
            "peer-identity preamble JSON payload length {} out of bounds (1..={MAX_PEER_IDENTITY_PREAMBLE_PAYLOAD_LEN})",
            payload.len()
        )));
    }
    let len_u16 = u16::try_from(payload.len())
        .map_err(|_| HostdError::Protocol("peer-identity preamble payload exceeds u16".to_owned()))?;

    let mut wire = Vec::with_capacity(
        PEER_IDENTITY_PREAMBLE_HEADER.len() + 2 + payload.len() + PEER_IDENTITY_TAG_LEN,
    );
    wire.extend_from_slice(PEER_IDENTITY_PREAMBLE_HEADER);
    wire.extend_from_slice(&len_u16.to_be_bytes());
    wire.extend_from_slice(&payload);

    let tag = hmac::sign(hmac_key, &wire);
    debug_assert_eq!(tag.as_ref().len(), PEER_IDENTITY_TAG_LEN);
    wire.extend_from_slice(tag.as_ref());

    Ok(wire)
}

/// Writes and flushes a complete `HGPI\x01` preamble to `writer` under `timeout` raced against
/// `cancel`. Fails closed on timeout, cancellation, or any write/flush I/O error.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn write_peer_identity_preamble<W: AsyncWrite + Unpin>(
    writer: &mut W,
    preamble: &[u8],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            Err(HostdError::Forbidden(
                "peer-identity preamble write cancelled".to_owned(),
            ))
        }
        res = tokio::time::timeout(timeout, async {
            writer.write_all(preamble).await?;
            writer.flush().await
        }) => {
            match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(HostdError::Upstream(format!(
                    "peer-identity preamble write failed: {err}"
                ))),
                Err(_) => Err(HostdError::Upstream(
                    "peer-identity preamble write timed out".to_owned(),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_hgpi_v1_wire_format_and_verifies_hmac() {
        let raw_key = [0x5Au8; 32];
        let key = hmac::Key::new(hmac::HMAC_SHA256, &raw_key);
        let group_id = GroupId([0x12; 32]);
        let peer = Ed25519PublicKey([0xAB; 32]);
        let ident = PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "laptop-01".to_owned(),
            member_id: [0xCD; 16],
        };

        let wire = build_peer_identity_preamble(
            &key,
            &group_id,
            "my-pen",
            "home-server",
            &peer,
            Some(&ident),
            1_798_740_000,
        )
        .expect("build preamble");

        assert_eq!(&wire[..5], b"HGPI\x01");
        let len = u16::from_be_bytes([wire[5], wire[6]]) as usize;
        assert!((1..=MAX_PEER_IDENTITY_PREAMBLE_PAYLOAD_LEN).contains(&len));
        assert_eq!(wire.len(), 5 + 2 + len + 32);

        let signed_prefix = &wire[..7 + len];
        let tag = &wire[7 + len..];
        assert!(hmac::verify(&key, signed_prefix, tag).is_ok());

        // Flipping any byte in header, length, payload, or tag breaks verification.
        let mut tampered = wire.clone();
        tampered[4] ^= 0x01;
        assert!(hmac::verify(&key, &tampered[..7 + len], &tampered[7 + len..]).is_err());

        let json: serde_json::Value =
            serde_json::from_slice(&wire[7..7 + len]).expect("valid JSON");
        let obj = json.as_object().expect("JSON object");
        assert_eq!(obj.len(), 10);
        assert_eq!(obj["v"], serde_json::json!(1));
        assert_eq!(obj["group_id"], serde_json::json!(group_id.to_hex()));
        assert_eq!(obj["pen"], serde_json::json!("my-pen"));
        assert_eq!(obj["service"], serde_json::json!("home-server"));
        assert_eq!(obj["peer_id"], serde_json::json!(peer.to_hex()));
        assert_eq!(obj["member_id"], serde_json::json!(hex::encode([0xCD; 16])));
        assert_eq!(obj["handle"], serde_json::json!("alice"));
        assert_eq!(obj["device"], serde_json::json!("laptop-01"));
        assert_eq!(obj["ts"], serde_json::json!(1_798_740_000i64));
        let nonce = obj["nonce"].as_str().expect("nonce string");
        assert_eq!(nonce.len(), 32);
        assert!(
            nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );

        // Second preamble produces a distinct CSPRNG nonce.
        let wire2 = build_peer_identity_preamble(
            &key,
            &group_id,
            "my-pen",
            "home-server",
            &peer,
            Some(&ident),
            1_798_740_000,
        )
        .unwrap();
        let len2 = u16::from_be_bytes([wire2[5], wire2[6]]) as usize;
        let json2: serde_json::Value = serde_json::from_slice(&wire2[7..7 + len2]).unwrap();
        assert_ne!(json["nonce"], json2["nonce"]);
    }

    #[test]
    fn phase_a_or_missing_identity_serializes_explicit_json_nulls() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &[0x33u8; 32]);
        let group_id = GroupId([0x44; 32]);
        let peer = Ed25519PublicKey([0x55; 32]);

        let wire = build_peer_identity_preamble(
            &key,
            &group_id,
            "phase-a-pen",
            "srv-a",
            &peer,
            None,
            1_798_740_123,
        )
        .expect("build null-identity preamble");

        let len = u16::from_be_bytes([wire[5], wire[6]]) as usize;
        let payload_str = std::str::from_utf8(&wire[7..7 + len]).expect("utf-8 json");
        assert!(payload_str.contains("\"member_id\":null"), "payload={payload_str}");
        assert!(payload_str.contains("\"handle\":null"), "payload={payload_str}");
        assert!(payload_str.contains("\"device\":null"), "payload={payload_str}");

        let json: serde_json::Value = serde_json::from_str(payload_str).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 10);
        assert!(obj["member_id"].is_null());
        assert!(obj["handle"].is_null());
        assert!(obj["device"].is_null());

        // Invalid PeerIdentityView (e.g. bad device_name) also fails closed to explicit nulls.
        let invalid = PeerIdentityView {
            handle: "alice".to_owned(),
            device_name: "bad\u{202E}name".to_owned(),
            member_id: [0x99; 16],
        };
        let wire_inv = build_peer_identity_preamble(
            &key,
            &group_id,
            "phase-a-pen",
            "srv-a",
            &peer,
            Some(&invalid),
            1_798_740_123,
        )
        .unwrap();
        let len_inv = u16::from_be_bytes([wire_inv[5], wire_inv[6]]) as usize;
        let json_inv: serde_json::Value =
            serde_json::from_slice(&wire_inv[7..7 + len_inv]).unwrap();
        assert!(json_inv["member_id"].is_null());
        assert!(json_inv["handle"].is_null());
        assert!(json_inv["device"].is_null());
    }

    #[tokio::test]
    async fn slowloris_write_times_out_and_cancels_promptly() {
        let payload = vec![0x42u8; 256];

        // 1. Stalled reader on small duplex buffer -> times out cleanly.
        let (mut writer, _stalled_reader) = tokio::io::duplex(16);
        let cancel = CancellationToken::new();
        let start = tokio::time::Instant::now();
        let err = write_peer_identity_preamble(
            &mut writer,
            &payload,
            Duration::from_millis(80),
            &cancel,
        )
        .await
        .expect_err("stalled peer must time out");
        assert!(err.to_string().contains("timed out"), "err={err}");
        assert!(start.elapsed() >= Duration::from_millis(60));

        // 2. Cancellation token interrupts stalled preamble write immediately.
        let (mut writer2, _stalled_reader2) = tokio::io::duplex(16);
        let cancel2 = CancellationToken::new();
        let trigger = cancel2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            trigger.cancel();
        });
        let start2 = tokio::time::Instant::now();
        let err2 = write_peer_identity_preamble(
            &mut writer2,
            &payload,
            Duration::from_secs(5),
            &cancel2,
        )
        .await
        .expect_err("cancelled write must abort");
        assert!(err2.to_string().contains("cancelled"), "err={err2}");
        assert!(start2.elapsed() < Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[test]
    fn key_loader_enforces_exact_0700_parent_0600_regular_file_32_bytes_and_nofollow() {
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 6];
        SystemRandom::new().fill(&mut rnd).unwrap();
        let base = PathBuf::from("/tmp").join(format!("hm-pi-key-{}", hex::encode(rnd)));
        let run_dir = base.join("run");
        let state_dir = base.join("state");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let dial_guard = DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]);
        let key_path = run_dir.join("peer_identity.key");

        // 1. Config-load succeeds even when key file does NOT exist yet (boot-order safety).
        assert!(validate_peer_identity_key_path_config(&key_path, &dial_guard).is_ok());

        // 2. Per-dial load fails closed when key file is missing.
        assert!(load_peer_identity_hmac_key_nofollow(&key_path, &dial_guard).is_err());

        // 3. Key inside forbidden HOGMAN_STATE_DIR fails closed.
        let in_state = state_dir.join("peer_identity.key");
        assert!(validate_peer_identity_key_path_config(&in_state, &dial_guard).is_err());

        // 4. Write valid 32-byte 0600 key -> succeeds.
        std::fs::write(&key_path, [0x77u8; 32]).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_peer_identity_hmac_key_nofollow(&key_path, &dial_guard).is_ok());

        // 5. Bad file modes (0640, 0644, 0700, 0400) -> rejected fail-closed.
        for bad_mode in [0o640, 0o644, 0o700, 0o400] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                load_peer_identity_hmac_key_nofollow(&key_path, &dial_guard).is_err(),
                "must reject file mode {:04o}",
                bad_mode
            );
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 6. Wrong file lengths (0, 31, 33, 64 ASCII hex bytes) -> rejected fail-closed.
        for bad_bytes in [
            vec![],
            vec![0x11u8; 31],
            vec![0x11u8; 33],
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
        ] {
            std::fs::write(&key_path, &bad_bytes).unwrap();
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                load_peer_identity_hmac_key_nofollow(&key_path, &dial_guard).is_err(),
                "must reject key length {}",
                bad_bytes.len()
            );
        }
        std::fs::write(&key_path, [0x77u8; 32]).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 7. Symlinked key file (even inside the same 0700 parent dir!) -> rejected fail-closed.
        let link_key = run_dir.join("link.key");
        std::os::unix::fs::symlink(&key_path, &link_key).unwrap();
        assert!(load_peer_identity_hmac_key_nofollow(&link_key, &dial_guard).is_err());

        // 8. Non-0700 parent dir (0750, 0755, 0770) -> rejected by BOTH config-load and per-dial.
        for bad_parent_mode in [0o750, 0o755, 0o770] {
            std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(bad_parent_mode))
                .unwrap();
            assert!(validate_peer_identity_key_path_config(&key_path, &dial_guard).is_err());
            assert!(load_peer_identity_hmac_key_nofollow(&key_path, &dial_guard).is_err());
        }
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 9. Symlinked parent dir -> rejected by BOTH config-load and per-dial.
        let link_dir = base.join("run-link");
        std::os::unix::fs::symlink(&run_dir, &link_dir).unwrap();
        let via_link_dir = link_dir.join("peer_identity.key");
        assert!(validate_peer_identity_key_path_config(&via_link_dir, &dial_guard).is_err());
        assert!(load_peer_identity_hmac_key_nofollow(&via_link_dir, &dial_guard).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_rejects_peer_identity_key_fail_closed() {
        let dial_guard = DialGuard::new();
        let err = validate_peer_identity_key_path_config(
            Path::new(r"C:\Temp\peer_identity.key"),
            &dial_guard,
        )
        .expect_err("non-Unix platforms must reject peer_identity_key");
        assert!(err.to_string().contains("not supported on Windows"), "err={err}");
    }
}
