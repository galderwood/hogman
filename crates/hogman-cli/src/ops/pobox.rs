//! Unified PO Box member messaging operations (`msg`, `shout`, `inbox`, daemon pickup).
//!
//! Security contracts (Draft v5):
//! - Never truncate oversize `TextMessage` (`> 16 KiB`), `SecretDrop` (`> 44 KiB`), or
//!   `AgentResult` (`> 44 KiB`).
//! - Never log message bodies, secret payloads, or raw `AgentResult` bytes.
//! - Persist verified direct messages BEFORE committing replay state and BEFORE calling `/ack`.
//! - Store `SecretDrop` strictly as sealed `DirectEnvelope` canonical CBOR (`0600`) with a
//!   7-day local TTL; verify and write to `--out` before zero-wiping and deleting in
//!   `consume_secret_drop_to_file`.
//! - Reject `DeviceAddRequest` on the direct lane, reject `SecretDrop`/`AgentResult` on shouts,
//!   require `sender_pubkey == state.pk_owner()` for pinned shouts, and never trial-decrypt
//!   shouts across `gmk_epoch`.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, bail};
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::pobox::{
    DirectEnvelope, MAX_AGENT_RESULT_BYTES, MAX_SECRET_DROP_BYTES, MAX_TEXT_MESSAGE_BYTES,
    MAX_WAKE_CONFIG_BYTES, MailBody, MailScope, POBOX_ID_LEN, POBOX_TTL_SECS, POBOX_VERSION,
    ShoutEnvelope, SignedMailPayload, SignedWakeConfig, open_direct_mail, open_shout_mail,
    seal_direct_mail, seal_shout_mail,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519SecretKey,
    Ed25519Signature, Gmk, HybridKemKeyPair, HybridKemPublicKey, normalize_member_handle,
};

use crate::registry_client::{PoboxDirectRejection, RegistryClient};
use crate::state::{
    AgentResultEnvelope, AgentResultMeta, ClientStore, HotKeychainStore, InboxEntry, InboxKind,
    PendingInboxMessage, PoboxReplayCache, SealedSecretIndexEntry, WakeBindingState,
    WakeIngestResult, delete_sealed_secret, get_shout_cursor, ingest_signed_wake_config_atomic,
    list_agent_results_filtered, list_inbox_entries_in_dir, list_sealed_secrets_in_dir,
    load_agent_result_bytes_in_dir, project_agent_result, read_sealed_secret,
    record_and_append_inbox_batch_atomic, record_and_store_agent_result_atomic,
    record_and_store_sealed_secret_atomic, record_last_direct_poll_unix_atomic,
    sealed_secret_size_bytes_metadata_only, sweep_expired_agent_results,
    sweep_expired_sealed_secrets,
};

/// Hydrates and verifies the latest encrypted directory snapshot for PO Box commands.
pub(crate) async fn load_or_hydrate_directory(
    store: &ClientStore,
    keychain: &dyn HotKeychainStore,
    state: &AuthorityState,
    client_opt: Option<&RegistryClient>,
    signer_sk: &Ed25519SecretKey,
) -> anyhow::Result<DirectorySnapshot> {
    Ok(
        super::directory::load_or_hydrate_directory(store, keychain, state, client_opt, signer_sk)
            .await?
            .snapshot,
    )
}

#[cfg(test)]
thread_local! {
    static ZEROIZING_DIRECT_PAYLOAD_DROPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII wrapper around a decrypted direct-mail [`SignedMailPayload`] that guarantees `MailBody`
/// secret/text/agent buffers are zeroized on every exit path (normal scope exit, `continue`, or
/// `?` error) and allows eager zeroization before persisting sealed `SecretDrop` CBOR (`G5`).
struct ZeroizingDirectPayload(SignedMailPayload);

impl ZeroizingDirectPayload {
    fn new(payload: SignedMailPayload) -> Self {
        Self(payload)
    }

    fn zeroize_body(&mut self) {
        match &mut self.0.body {
            MailBody::SecretDrop(bytes)
            | MailBody::AgentResult(bytes)
            | MailBody::WakeConfig(bytes)
            | MailBody::SendOffer(bytes)
            | MailBody::SendDecision(bytes) => bytes.zeroize(),
            MailBody::TextMessage(text) => text.zeroize(),
            MailBody::DeviceAddRequest(_) => {}
        }
    }
}

impl std::ops::Deref for ZeroizingDirectPayload {
    type Target = SignedMailPayload;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingDirectPayload {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingDirectPayload {
    fn drop(&mut self) {
        self.zeroize_body();
        #[cfg(test)]
        {
            debug_assert!(match &self.0.body {
                MailBody::SecretDrop(b)
                | MailBody::AgentResult(b)
                | MailBody::WakeConfig(b)
                | MailBody::SendOffer(b)
                | MailBody::SendDecision(b) => b.is_empty(),
                MailBody::TextMessage(s) => s.is_empty(),
                MailBody::DeviceAddRequest(_) => true,
            });
            ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.set(c.get().saturating_add(1)));
        }
    }
}

/// Maximum number of sealed direct envelopes sent per `POST /v2/pens/{group_id}/pobox/direct`.
pub const MAX_DIRECT_SEND_BATCH: usize = 32;

/// Maximum number of message IDs acknowledged per `POST /v2/pens/{group_id}/pobox/direct/ack`.
pub const MAX_DIRECT_ACK_BATCH: usize = 256;

fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut out)
        .map_err(|_| anyhow::anyhow!("OS CSPRNG failed generating random bytes"))?;
    Ok(out)
}

/// Recipient selector for [`send_direct_message`]: either member-handle fan-out to all
/// active non-revoked devices of `@handle` (text / secret drops only), or mandatory single-device
/// targeting by verified [`Ed25519PublicKey`] (required for `MailBody::AgentResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientTarget {
    Handle(String),
    Device(Ed25519PublicKey),
}

impl From<&str> for RecipientTarget {
    fn from(handle: &str) -> Self {
        Self::Handle(handle.to_owned())
    }
}

impl From<&String> for RecipientTarget {
    fn from(handle: &String) -> Self {
        Self::Handle(handle.clone())
    }
}

impl From<String> for RecipientTarget {
    fn from(handle: String) -> Self {
        Self::Handle(handle)
    }
}

impl From<Ed25519PublicKey> for RecipientTarget {
    fn from(device: Ed25519PublicKey) -> Self {
        Self::Device(device)
    }
}

/// Resolves a single exact device public key against live `state.active_devices()`, failing
/// closed if the device is unknown, inactive, or in `state.revoked_pubkeys()`.
pub fn resolve_recipient_device(
    state: &AuthorityState,
    device_pk: &Ed25519PublicKey,
) -> anyhow::Result<(Ed25519PublicKey, HybridKemPublicKey)> {
    if state.revoked_pubkeys().contains(device_pk) {
        bail!("recipient device {} has been revoked", device_pk.to_hex());
    }
    let Some(rec) = state.active_devices().get(device_pk) else {
        bail!(
            "recipient device {} is not an active device in this pen",
            device_pk.to_hex()
        );
    };
    Ok((*device_pk, rec.ek.clone()))
}

/// Outcome of sending a direct PO Box message to a member handle's active devices or one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendDirectOutcome {
    pub target_devices: Vec<Ed25519PublicKey>,
    pub accepted_msg_ids: Vec<[u8; POBOX_ID_LEN]>,
    /// Deduplicated verified recipient devices whose sent `msg_id` was accepted by the registry
    /// and NOT present in `rejected` (fail-closed; unknown/forged `msg_id`s are ignored).
    pub accepted_devices: Vec<Ed25519PublicKey>,
    pub rejected: Vec<PoboxDirectRejection>,
}

/// Outcome of posting a `GMK`-encrypted `#pen` shout (regular or owner-pinned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendShoutOutcome {
    pub msg_id: [u8; POBOX_ID_LEN],
    pub gmk_epoch: u64,
    pub pinned: bool,
    pub seq: u64,
}

/// Metadata kind of a newly committed direct PO Box message (never carries bodies).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedDirectKind {
    Dm,
    SecretDrop,
    AgentResult,
}

impl CommittedDirectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::SecretDrop => "secret_drop",
            Self::AgentResult => "agent_result",
        }
    }
}

/// Metadata-only record of a newly committed direct PO Box message for daemon event fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedDirectMessage {
    pub kind: CommittedDirectKind,
    pub msg_id_hex: String,
    pub sender_peer_id: String,
    pub app: Option<String>,
    pub received_at_unix: i64,
}

/// Metadata-only record of a newly committed `#pen` shout for daemon event fan-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedShoutMessage {
    pub msg_id_hex: String,
    pub sender_peer_id: String,
    pub received_at_unix: i64,
}

/// Secret-free metadata record of a newly applied `SignedWakeConfig` from [`sync_direct_inbox`].
///
/// Kept strictly separate from [`SyncDirectOutcome::committed`] so `api.sock` `/v1/events`
/// never observes wake configuration updates (`#5608`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedWakeConfigUpdate {
    pub msg_id_hex: String,
    pub bot_peer_id: String,
    pub config_seq: u64,
    pub previous_state: Option<WakeBindingState>,
    pub new_state: WakeBindingState,
    pub url_host: Option<String>,
    pub path_fp: Option<String>,
    pub path_changed: bool,
    pub is_clear: bool,
    pub received_at_unix: i64,
}

/// Summary counters returned by [`sync_direct_inbox`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncDirectOutcome {
    pub fetched: usize,
    pub accepted_text: usize,
    pub accepted_secrets: usize,
    pub accepted_agent_results: usize,
    pub accepted_wake_configs: usize,
    /// Authenticated `v0.2.16+` async send envelopes (`SendOffer` / `SendDecision`) received on
    /// `v0.2.15`, recorded in replay cache, and ACKed without modifying inbox or events.
    pub ignored_future_send_envelopes: usize,
    pub duplicates_acked: usize,
    pub rejected: usize,
    pub acked: u64,
    pub swept_secrets: usize,
    /// Metadata-only records for every newly committed direct message (never duplicates,
    /// NEVER `WakeConfig` updates, and NEVER ignored `v0.2.16+` async send envelopes).
    pub committed: Vec<CommittedDirectMessage>,
    /// Secret-free metadata records for every newly applied `WakeConfig` update.
    pub wake_updates: Vec<CommittedWakeConfigUpdate>,
}

/// Summary counters returned by [`sync_shouts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncShoutsOutcome {
    pub fetched: usize,
    pub accepted: usize,
    pub skipped_epoch: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub shout_cursor: u64,
    pub needs_layer0_resync: bool,
    /// Sequences observed with `env.gmk_epoch > expected_epoch` on this pass so a post-resync
    /// retry only skips previously seen future-epoch rows (never an unseen rotation that lands
    /// between the resync and the retry fetch).
    pub future_epoch_seqs: BTreeSet<u64>,
    /// Metadata-only records for every newly committed `#pen` shout (never duplicates).
    pub committed: Vec<CommittedShoutMessage>,
}

/// Parses a 32-char lowercase/uppercase hex string into a 16-byte PO Box `msg_id`.
pub fn parse_msg_id_hex(raw: &str) -> anyhow::Result<[u8; POBOX_ID_LEN]> {
    let trimmed = raw.trim();
    if trimmed.len() != POBOX_ID_LEN * 2 {
        bail!(
            "invalid msg_id '{trimmed}': expected {} hex characters",
            POBOX_ID_LEN * 2
        );
    }
    let decoded = hex::decode(trimmed).context("invalid hex msg_id")?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("msg_id must decode to {POBOX_ID_LEN} bytes"))
}

/// Resolves a member handle (with optional leading `@`) against verified
/// [`DirectorySnapshot::members`] intersected with live `state.active_devices()`,
/// explicitly excluding `state.revoked_pubkeys()`.
pub fn resolve_recipient_devices(
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    raw_handle: &str,
) -> anyhow::Result<Vec<(Ed25519PublicKey, HybridKemPublicKey)>> {
    let stripped = raw_handle.trim();
    let stripped = stripped.strip_prefix('@').unwrap_or(stripped);
    let norm = normalize_member_handle(stripped)?;

    let mut targets: Vec<(Ed25519PublicKey, HybridKemPublicKey)> = dir
        .members
        .iter()
        .filter(|(pk, profile)| {
            normalize_member_handle(&profile.handle).ok().as_deref() == Some(norm.as_str())
                && !state.revoked_pubkeys().contains(*pk)
        })
        .filter_map(|(pk, _)| {
            let rec = state.active_devices().get(pk)?;
            Some((*pk, rec.ek.clone()))
        })
        .collect();
    targets.sort_by_key(|(pk, _)| *pk);

    if targets.is_empty() {
        bail!("no active non-revoked devices found for handle '@{norm}'");
    }
    Ok(targets)
}

#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(windows)]
fn verify_windows_not_reparse_point(path: &Path, meta: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::windows::fs::MetadataExt;
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        bail!(
            "refusing symlink or Windows reparse point '{}'",
            path.display()
        );
    }
    Ok(())
}

/// Rejects an existing `path` if it is a symlink, Windows reparse point, or non-regular file.
fn reject_symlink_or_non_regular_if_exists(path: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink secret output path '{}'", path.display());
            }
            #[cfg(windows)]
            verify_windows_not_reparse_point(path, &meta)?;
            if !meta.file_type().is_file() {
                bail!(
                    "refusing non-regular secret output path '{}'",
                    path.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("failed inspecting secret path '{}'", path.display()))
        }
    }
}

/// Reads a `SecretDrop` source file with `O_NOFOLLOW | O_NONBLOCK` (on Unix) and symlink/reparse
/// point rejection (on Windows) directly into a [`Zeroizing`] buffer, rejecting files exceeding
/// [`MAX_SECRET_DROP_BYTES`] without truncating.
pub fn read_secret_drop_file(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    #[cfg(windows)]
    {
        let sym = std::fs::symlink_metadata(path)
            .with_context(|| format!("failed stating secret file '{}'", path.display()))?;
        verify_windows_not_reparse_point(path, &sym)?;
        if !sym.file_type().is_file() {
            bail!("refusing non-regular secret file '{}'", path.display());
        }
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let sym = std::fs::symlink_metadata(path)
            .with_context(|| format!("failed stating secret file '{}'", path.display()))?;
        if sym.file_type().is_symlink() || !sym.file_type().is_file() {
            bail!(
                "refusing symlink or non-regular secret file '{}'",
                path.display()
            );
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed opening secret file '{}'", path.display()))?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        bail!("refusing non-regular secret file '{}'", path.display());
    }
    #[cfg(windows)]
    verify_windows_not_reparse_point(path, &meta)?;
    if meta.len() > MAX_SECRET_DROP_BYTES as u64 {
        bail!(
            "secret file '{}' ({} bytes) exceeds maximum {MAX_SECRET_DROP_BYTES} bytes (never truncated)",
            path.display(),
            meta.len()
        );
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_DROP_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("failed reading secret file '{}'", path.display()))?;
    if buf.len() > MAX_SECRET_DROP_BYTES {
        bail!(
            "secret file '{}' exceeds maximum {MAX_SECRET_DROP_BYTES} bytes (never truncated)",
            path.display()
        );
    }
    Ok(buf)
}

/// Atomically writes `secret` to `out_path` with `0600` permissions on Unix (`create_new` sibling
/// temp file + `fsync` + `rename`) and a protected Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
/// applied before writing decrypted bytes on Windows, rejecting symlink/reparse-point targets
/// without mutating parent permissions.
fn write_secret_file_atomic_private(out_path: &Path, secret: &[u8]) -> anyhow::Result<()> {
    reject_symlink_or_non_regular_if_exists(out_path)?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating parent directory '{}'", parent.display()))?;
    }
    let suffix: [u8; 8] = random_bytes()?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        out_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hogman-secret"),
        hex::encode(suffix)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            // Create empty temp file and enforce protected Windows DACL ({current user SID,
            // NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}) BEFORE
            // writing any decrypted secret bytes so plaintext never hits disk under inherited ACLs.
            let created = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| {
                    format!(
                        "failed creating temporary output file '{}'",
                        tmp_path.display()
                    )
                })?;
            drop(created);
            crate::service::windows_acl::apply_windows_owner_only_dacl(&tmp_path)?;
            crate::service::windows_acl::verify_windows_owner_only_dacl(&tmp_path)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .with_context(|| {
                    format!(
                        "failed reopening temporary output file '{}'",
                        tmp_path.display()
                    )
                })?;
            let meta = file.metadata()?;
            verify_windows_not_reparse_point(&tmp_path, &meta)?;
            if !meta.file_type().is_file() {
                bail!(
                    "refusing non-regular temporary secret file '{}'",
                    tmp_path.display()
                );
            }
            file.write_all(secret)?;
            file.sync_all()?;
            drop(file);
            reject_symlink_or_non_regular_if_exists(out_path)?;
            std::fs::rename(&tmp_path, out_path).with_context(|| {
                format!(
                    "failed moving secret file into place at '{}'",
                    out_path.display()
                )
            })?;
        }
        #[cfg(not(windows))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(&tmp_path).with_context(|| {
                format!(
                    "failed creating temporary output file '{}'",
                    tmp_path.display()
                )
            })?;
            file.write_all(secret)?;
            file.sync_all()?;
            drop(file);
            reject_symlink_or_non_regular_if_exists(out_path)?;
            std::fs::rename(&tmp_path, out_path).with_context(|| {
                format!(
                    "failed moving secret file into place at '{}'",
                    out_path.display()
                )
            })?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Atomically writes `secret` to a brand-new `out_path` with `0600` permissions on Unix and a
/// protected Windows DACL granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
/// applied before writing bytes on Windows, failing closed if `out_path` already exists
/// (including symlinks or reparse points; no race or silent overwrite).
fn write_secret_file_exclusive_private(out_path: &Path, secret: &[u8]) -> anyhow::Result<()> {
    match out_path.symlink_metadata() {
        Ok(_) => bail!(
            "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
            out_path.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed inspecting output path '{}'", out_path.display())
            });
        }
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating parent directory '{}'", parent.display()))?;
    }
    #[cfg(unix)]
    {
        let suffix: [u8; 8] = random_bytes()?;
        let tmp_name = format!(
            ".{}.tmp-{}",
            out_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("hogman-secret"),
            hex::encode(suffix)
        );
        let tmp_path = parent.join(tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let link_res = (|| -> anyhow::Result<()> {
            let mut file = opts.open(&tmp_path).with_context(|| {
                format!(
                    "failed creating temporary output file '{}'",
                    tmp_path.display()
                )
            })?;
            file.write_all(secret)?;
            file.sync_all()?;
            drop(file);
            std::fs::hard_link(&tmp_path, out_path).with_context(|| {
                format!(
                    "failed linking secret file into place at '{}' (pass --force to overwrite if it already exists)",
                    out_path.display()
                )
            })?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&tmp_path);
        link_res
    }
    #[cfg(windows)]
    {
        // Create brand-new empty file exclusively, apply and verify protected Windows DACL
        // ({current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators
        // (S-1-5-32-544)}), confirm not a symlink/reparse point, and only then write decrypted
        // secret bytes.
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out_path)
            .with_context(|| {
                format!(
                    "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
                    out_path.display()
                )
            })?;
        drop(created);
        let res = (|| -> anyhow::Result<()> {
            crate::service::windows_acl::apply_windows_owner_only_dacl(out_path)?;
            crate::service::windows_acl::verify_windows_owner_only_dacl(out_path)?;
            let sym = std::fs::symlink_metadata(out_path).with_context(|| {
                format!("failed inspecting output path '{}'", out_path.display())
            })?;
            verify_windows_not_reparse_point(out_path, &sym)?;
            if !sym.file_type().is_file() {
                bail!(
                    "refusing non-regular secret output path '{}'",
                    out_path.display()
                );
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(out_path)
                .with_context(|| {
                    format!("failed reopening output file '{}'", out_path.display())
                })?;
            let meta = file.metadata()?;
            verify_windows_not_reparse_point(out_path, &meta)?;
            if !meta.file_type().is_file() {
                bail!(
                    "refusing non-regular secret output path '{}'",
                    out_path.display()
                );
            }
            file.write_all(secret)?;
            file.sync_all()?;
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(out_path);
        }
        res
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts.open(out_path).with_context(|| {
            format!(
                "refusing to overwrite existing output file '{}' (pass --force to overwrite)",
                out_path.display()
            )
        })?;
        let res = (|| -> anyhow::Result<()> {
            file.write_all(secret)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if res.is_err() {
            let _ = std::fs::remove_file(out_path);
        }
        res
    }
}

fn validate_direct_body(body: &MailBody) -> anyhow::Result<()> {
    match body {
        MailBody::TextMessage(s) => {
            if s.len() > MAX_TEXT_MESSAGE_BYTES {
                bail!(
                    "TextMessage length ({} bytes) exceeds maximum {MAX_TEXT_MESSAGE_BYTES} bytes (never truncated)",
                    s.len()
                );
            }
            Ok(())
        }
        MailBody::SecretDrop(b) => {
            if b.len() > MAX_SECRET_DROP_BYTES {
                bail!(
                    "SecretDrop length ({} bytes) exceeds maximum {MAX_SECRET_DROP_BYTES} bytes (never truncated)",
                    b.len()
                );
            }
            Ok(())
        }
        MailBody::AgentResult(b) => {
            if b.len() > MAX_AGENT_RESULT_BYTES {
                bail!(
                    "AgentResult length ({} bytes) exceeds maximum {MAX_AGENT_RESULT_BYTES} bytes (never truncated)",
                    b.len()
                );
            }
            Ok(())
        }
        MailBody::DeviceAddRequest(_) => {
            bail!("DeviceAddRequest is forbidden on the direct mail lane")
        }
        MailBody::WakeConfig(b) => {
            if b.is_empty() || b.len() > MAX_WAKE_CONFIG_BYTES {
                bail!(
                    "WakeConfig length ({} bytes) must be in 1..={MAX_WAKE_CONFIG_BYTES} bytes (never truncated)",
                    b.len()
                );
            }
            Ok(())
        }
        MailBody::SendOffer(_) | MailBody::SendDecision(_) => {
            bail!(
                "MailBody::SendOffer and MailBody::SendDecision emission is disabled in v0.2.15 (reader-only prep for v0.2.16)"
            )
        }
    }
}

fn is_active_non_revoked_device(state: &AuthorityState, pk: &Ed25519PublicKey) -> bool {
    state.active_devices().contains_key(pk) && !state.revoked_pubkeys().contains(pk)
}

async fn send_direct_to_targets(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    targets: Vec<(Ed25519PublicKey, HybridKemPublicKey)>,
    body: MailBody,
    now_unix: i64,
) -> anyhow::Result<SendDirectOutcome> {
    validate_direct_body(&body)?;
    let group_id = state.group_id();
    let sender_pubkey = sk_sender.public_key();

    let mut target_devices = Vec::with_capacity(targets.len());
    let mut envelopes = Vec::with_capacity(targets.len());
    let mut msg_id_to_device: HashMap<[u8; POBOX_ID_LEN], Ed25519PublicKey> =
        HashMap::with_capacity(targets.len());

    for (recipient_pk, recipient_ek) in targets {
        let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
        let mut payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id,
            sent_at_unix: now_unix,
            sender_pubkey,
            scope: MailScope::Direct {
                recipient_device_pubkey: recipient_pk,
            },
            body: body.clone(),
            sig: Ed25519Signature([0u8; 64]),
        };
        payload.sign(sk_sender)?;
        let env = seal_direct_mail(&recipient_ek, &payload)?;
        envelopes.push(env.to_canonical_cbor()?);
        msg_id_to_device.insert(msg_id, recipient_pk);
        target_devices.push(recipient_pk);
    }
    drop(body);

    let mut accepted_msg_ids = Vec::new();
    let mut rejected = Vec::new();
    for chunk in envelopes.chunks(MAX_DIRECT_SEND_BATCH) {
        let resp = client
            .pobox_send_direct_batch(sk_sender, &group_id, chunk)
            .await?;
        accepted_msg_ids.extend(resp.accepted);
        rejected.extend(resp.rejected);
    }

    let rejected_devices: BTreeSet<Ed25519PublicKey> =
        rejected.iter().map(|r| r.recipient_device_pubkey).collect();
    let rejected_msg_ids: BTreeSet<[u8; POBOX_ID_LEN]> = rejected.iter().map(|r| r.msg_id).collect();
    let mut seen_accepted_devices = BTreeSet::new();
    let mut accepted_devices = Vec::new();
    for msg_id in &accepted_msg_ids {
        if rejected_msg_ids.contains(msg_id) {
            continue;
        }
        let Some(&device_pk) = msg_id_to_device.get(msg_id) else {
            continue;
        };
        if rejected_devices.contains(&device_pk) {
            continue;
        }
        if seen_accepted_devices.insert(device_pk) {
            accepted_devices.push(device_pk);
        }
    }

    Ok(SendDirectOutcome {
        target_devices,
        accepted_msg_ids,
        accepted_devices,
        rejected,
    })
}

/// Seals and sends a direct PO Box message (`TextMessage`, `SecretDrop`, or `AgentResult`)
/// to either every active non-revoked device of a member handle (`RecipientTarget::Handle`)
/// or a single verified active device (`RecipientTarget::Device`), in batches of `<= 32`.
///
/// `MailBody::AgentResult` and `MailBody::WakeConfig` strictly require `RecipientTarget::Device`
/// (zero `@handle` fan-out).
/// Partial success is returned explicitly in [`SendDirectOutcome`]. Never truncates oversize
/// payloads and never logs message bodies or secrets.
pub async fn send_direct_message(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    dir: &DirectorySnapshot,
    recipient: impl Into<RecipientTarget>,
    body: MailBody,
    now_unix: i64,
) -> anyhow::Result<SendDirectOutcome> {
    validate_direct_body(&body)?;
    let target = recipient.into();
    if matches!(body, MailBody::AgentResult(_) | MailBody::WakeConfig(_))
        && matches!(target, RecipientTarget::Handle(_))
    {
        bail!(
            "MailBody::AgentResult and MailBody::WakeConfig require single-device targeting (RecipientTarget::Device); @handle fan-out is forbidden"
        );
    }
    let targets = match target {
        RecipientTarget::Handle(raw_handle) => resolve_recipient_devices(state, dir, &raw_handle)?,
        RecipientTarget::Device(device_pk) => vec![resolve_recipient_device(state, &device_pk)?],
    };
    send_direct_to_targets(client, sk_sender, state, targets, body, now_unix).await
}

/// Validates, canonical-CBOR encodes, and sends a typed [`AgentResultEnvelope`] directly to one
/// verified active non-revoked peer device (`Ed25519PublicKey`; mandatory single-device
/// targeting, zero `@handle` fan-out).
///
/// Fails closed on invalid `app` namespace, invalid MIME `content_type`, invalid JSON or JSON
/// nesting depth `> 32` when `content_type == "application/json"`, invalid UTF-8 for `text/*`,
/// encoded CBOR `> 44 KiB`, or inactive/revoked recipient device.
#[allow(clippy::too_many_arguments)]
pub async fn send_agent_result(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    recipient_device: Ed25519PublicKey,
    app: &str,
    content_type: &str,
    body: &[u8],
    now_unix: i64,
) -> anyhow::Result<SendDirectOutcome> {
    let envelope = AgentResultEnvelope::new(app, content_type, body.to_vec())?;
    envelope.validate_for_send()?;
    let encoded_cbor = envelope.to_canonical_cbor()?;
    let target = resolve_recipient_device(state, &recipient_device)?;
    send_direct_to_targets(
        client,
        sk_sender,
        state,
        vec![target],
        MailBody::AgentResult(encoded_cbor),
        now_unix,
    )
    .await
}

/// Seals and posts a `GMK`-encrypted `#pen` shout (`TextMessage` only) for `state.gmk_epoch()`.
///
/// When `pinned == true`, `sk_sender` must match `state.pk_owner()`. Otherwise `sk_sender`
/// must belong to an active non-revoked device in `state`.
pub async fn send_shout(
    client: &RegistryClient,
    sk_sender: &Ed25519SecretKey,
    state: &AuthorityState,
    gmk: &Gmk,
    text: &str,
    pinned: bool,
    now_unix: i64,
) -> anyhow::Result<SendShoutOutcome> {
    if text.len() > MAX_TEXT_MESSAGE_BYTES {
        bail!(
            "TextMessage length ({} bytes) exceeds maximum {MAX_TEXT_MESSAGE_BYTES} bytes (never truncated)",
            text.len()
        );
    }
    let sender_pubkey = sk_sender.public_key();
    if pinned {
        if sender_pubkey != state.pk_owner() {
            bail!("pinned shouts are an owner-only action; run this command on your owner device");
        }
    } else if !is_active_non_revoked_device(state, &sender_pubkey) {
        bail!("sender device is not active or has been revoked in this pen");
    }

    let gmk_epoch = state.gmk_epoch();
    if gmk_epoch == 0 {
        bail!("cannot send shout: pen gmk_epoch must be >= 1");
    }
    let group_id = state.group_id();
    let msg_id: [u8; POBOX_ID_LEN] = random_bytes()?;
    let mut payload = SignedMailPayload {
        version: POBOX_VERSION,
        group_id,
        msg_id,
        sent_at_unix: now_unix,
        sender_pubkey,
        scope: MailScope::Shout { gmk_epoch, pinned },
        body: MailBody::TextMessage(text.to_owned()),
        sig: Ed25519Signature([0u8; 64]),
    };
    payload.sign(sk_sender)?;
    let env = seal_shout_mail(gmk, &payload)?;
    let seq = client.pobox_send_shout(sk_sender, &group_id, &env).await?;

    Ok(SendShoutOutcome {
        msg_id,
        gmk_epoch,
        pinned,
        seq,
    })
}

/// Executes the full Draft v5 direct-mail receive checklist, safe to call from both
/// `hogman inbox` and the daemon SSE wakeup path (holds no locks across network `.await`):
///
/// 1. Decode `DirectEnvelope::from_canonical_cbor`.
/// 2. Open and verify via `open_direct_mail` (CT unpad, strict sig, group/msg_id/sender/scope/freshness).
/// 3. Enforce receiver lane-vs-body policy (`S3`): `TextMessage`, `SecretDrop`, `AgentResult` only.
/// 4. Require sender in live `state.active_devices()` and NOT in `state.revoked_pubkeys()`.
/// 5. Check persisted [`PoboxReplayCache`] (duplicates already persisted also ack to drain cleanly).
/// 6. Persist BEFORE replay-cache commit and BEFORE `/ack`:
///    - `TextMessage` -> `append_inbox_entries` (`InboxKind::DirectText`)
///    - `SecretDrop` -> `store_sealed_secret` (sealed `DirectEnvelope` CBOR only, never plaintext)
///    - `AgentResult` -> `store_agent_result` (isolated `0600` file, never rendered raw)
/// 7. Acknowledge `msg_id`s in chunks of `<= 256` and sweep expired local sealed secrets.
pub async fn sync_direct_inbox(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    sk_device: &Ed25519SecretKey,
    device_kp: &HybridKemKeyPair,
    now_unix: i64,
) -> anyhow::Result<SyncDirectOutcome> {
    let group_id = state.group_id();
    let my_device_pk = sk_device.public_key();
    let raw_envelopes = client.pobox_list_direct(sk_device, &group_id).await?;

    let mut outcome = SyncDirectOutcome {
        fetched: raw_envelopes.len(),
        ..Default::default()
    };
    let mut ack_ids: Vec<[u8; POBOX_ID_LEN]> = Vec::new();
    let mut pending_texts: Vec<PendingInboxMessage> = Vec::new();

    for raw_cbor in raw_envelopes {
        let env = match DirectEnvelope::from_canonical_cbor(&raw_cbor) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(%err, "rejecting malformed direct PO Box envelope");
                outcome.rejected += 1;
                continue;
            }
        };

        let mut payload =
            match open_direct_mail(device_kp, &group_id, &my_device_pk, &env, now_unix) {
                Ok(p) => ZeroizingDirectPayload::new(p),
                Err(err) => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        %err,
                        "rejecting invalid direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                    continue;
                }
            };

        // Receiver lane-vs-body policy (S3): reject DeviceAddRequest on direct lane.
        if matches!(payload.body, MailBody::DeviceAddRequest(_)) {
            tracing::warn!(
                msg_id = %hex::encode(env.msg_id),
                "rejecting DeviceAddRequest delivered on direct PO Box lane"
            );
            outcome.rejected += 1;
            continue;
        }

        if !is_active_non_revoked_device(state, &payload.sender_pubkey) {
            tracing::warn!(
                msg_id = %hex::encode(env.msg_id),
                sender = %payload.sender_pubkey.to_hex(),
                "rejecting direct PO Box message from inactive or revoked sender"
            );
            outcome.rejected += 1;
            continue;
        }

        let sender_pk_bytes = *payload.sender_pubkey.as_bytes();
        let sender_pubkey_hex = payload.sender_pubkey.to_hex();
        let sent_at_unix = payload.sent_at_unix;

        if matches!(
            payload.body,
            MailBody::SendOffer(_) | MailBody::SendDecision(_)
        ) {
            let kind_label = match payload.body {
                MailBody::SendOffer(_) => "SendOffer",
                MailBody::SendDecision(_) => "SendDecision",
                _ => unreachable!(),
            };
            // Zeroize opaque async send payload immediately before replay-cache I/O, logging,
            // or acking.
            drop(payload);
            let is_new = PoboxReplayCache::with_locked(store, &group_id, |cache| {
                cache.check_and_record(sender_pk_bytes, env.msg_id, sent_at_unix, now_unix)
            })?;
            if is_new {
                tracing::info!(
                    group_id = %group_id.to_hex(),
                    msg_id = %hex::encode(env.msg_id),
                    envelope_kind = kind_label,
                    "received v0.2.16+ async send envelope on v0.2.15 client — upgrade required (run: hogman update)"
                );
                outcome.ignored_future_send_envelopes += 1;
            } else {
                outcome.duplicates_acked += 1;
            }
            ack_ids.push(env.msg_id);
            continue;
        }

        if matches!(payload.body, MailBody::WakeConfig(_)) {
            let parsed_cfg =
                SignedWakeConfig::open_from_direct_mail(&payload, &my_device_pk, now_unix);
            // Immediately drop `payload` to zeroize `MailBody::WakeConfig(bytes)` before disk I/O.
            drop(payload);
            let cfg = match parsed_cfg {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        reason = %err,
                        "rejecting invalid WakeConfig direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                    continue;
                }
            };
            match ingest_signed_wake_config_atomic(
                store.root_dir(),
                &group_id,
                sender_pk_bytes,
                env.msg_id,
                sent_at_unix,
                now_unix,
                &cfg,
            )? {
                WakeIngestResult::Applied(applied) => {
                    outcome.accepted_wake_configs += 1;
                    outcome.wake_updates.push(CommittedWakeConfigUpdate {
                        msg_id_hex: hex::encode(env.msg_id),
                        bot_peer_id: applied.bot_device_pubkey_hex,
                        config_seq: applied.config_seq,
                        previous_state: applied.previous_state,
                        new_state: applied.new_state,
                        url_host: applied.url_host,
                        path_fp: applied.path_fp,
                        path_changed: applied.path_changed,
                        is_clear: applied.is_clear,
                        received_at_unix: now_unix,
                    });
                    // CRITICAL (#5608): NEVER push WakeConfig updates into `outcome.committed`.
                    ack_ids.push(env.msg_id);
                }
                WakeIngestResult::Duplicate => {
                    outcome.duplicates_acked += 1;
                    ack_ids.push(env.msg_id);
                }
                WakeIngestResult::RejectedStaleSeq => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        reason = "stale_config_seq",
                        "rejecting WakeConfig direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                }
                WakeIngestResult::RejectedLocalManualConflict => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        reason = "local_manual_conflict",
                        "rejecting WakeConfig direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                }
                WakeIngestResult::RejectedInvalid(reason) => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        %reason,
                        "rejecting WakeConfig direct PO Box envelope"
                    );
                    outcome.rejected += 1;
                }
            }
            continue;
        }

        match &mut payload.body {
            MailBody::TextMessage(text) => {
                let entry = InboxEntry {
                    kind: InboxKind::DirectText,
                    sender_pubkey_hex,
                    msg_id_hex: hex::encode(env.msg_id),
                    sent_at_unix,
                    received_at_unix: now_unix,
                    shout_seq: None,
                    body_text: std::mem::take(text),
                };
                pending_texts.push(PendingInboxMessage {
                    sender_pk: sender_pk_bytes,
                    msg_id: env.msg_id,
                    sent_at_unix,
                    entry,
                });
            }
            MailBody::SecretDrop(secret_bytes) => {
                // Zeroize decrypted secret plaintext immediately before persisting sealed CBOR;
                // `ZeroizingDirectPayload::drop` also guarantees zeroization on all early exits.
                secret_bytes.zeroize();
                drop(payload);
                let expires_at_unix = sent_at_unix.saturating_add(POBOX_TTL_SECS);
                let is_new = record_and_store_sealed_secret_atomic(
                    store,
                    &group_id,
                    sender_pk_bytes,
                    &sender_pubkey_hex,
                    &env.msg_id,
                    sent_at_unix,
                    now_unix,
                    &raw_cbor,
                    expires_at_unix,
                )?;
                if is_new {
                    outcome.accepted_secrets += 1;
                    outcome.committed.push(CommittedDirectMessage {
                        kind: CommittedDirectKind::SecretDrop,
                        msg_id_hex: hex::encode(env.msg_id),
                        sender_peer_id: sender_pubkey_hex,
                        app: None,
                        received_at_unix: now_unix,
                    });
                } else {
                    outcome.duplicates_acked += 1;
                }
                ack_ids.push(env.msg_id);
            }
            MailBody::AgentResult(bytes) => {
                let parsed_app = AgentResultEnvelope::from_canonical_cbor(bytes)
                    .ok()
                    .map(|e| e.app);
                let is_new = record_and_store_agent_result_atomic(
                    store,
                    &group_id,
                    sender_pk_bytes,
                    &sender_pubkey_hex,
                    &env.msg_id,
                    sent_at_unix,
                    now_unix,
                    bytes,
                )?;
                bytes.zeroize();
                drop(payload);
                if is_new {
                    outcome.accepted_agent_results += 1;
                    outcome.committed.push(CommittedDirectMessage {
                        kind: CommittedDirectKind::AgentResult,
                        msg_id_hex: hex::encode(env.msg_id),
                        sender_peer_id: sender_pubkey_hex,
                        app: parsed_app,
                        received_at_unix: now_unix,
                    });
                } else {
                    outcome.duplicates_acked += 1;
                }
                ack_ids.push(env.msg_id);
            }
            MailBody::DeviceAddRequest(_) => unreachable!("rejected above"),
            MailBody::WakeConfig(_) => unreachable!("handled above"),
            MailBody::SendOffer(_) | MailBody::SendDecision(_) => unreachable!("handled above"),
        }
    }

    if !pending_texts.is_empty() {
        let batch =
            record_and_append_inbox_batch_atomic(store, &group_id, &pending_texts, now_unix, None)?;
        outcome.accepted_text += batch.accepted_count;
        outcome.duplicates_acked += batch.duplicate_count;
        for (sender_peer_id, msg_id_hex, received_at_unix) in batch.accepted_entries {
            outcome.committed.push(CommittedDirectMessage {
                kind: CommittedDirectKind::Dm,
                msg_id_hex,
                sender_peer_id,
                app: None,
                received_at_unix,
            });
        }
        for msg in pending_texts {
            ack_ids.push(msg.msg_id);
        }
    }

    for chunk in ack_ids.chunks(MAX_DIRECT_ACK_BATCH) {
        outcome.acked += client.pobox_ack_direct(sk_device, &group_id, chunk).await?;
    }

    outcome.swept_secrets = sweep_expired_sealed_secrets(store, &group_id, now_unix)?;
    let _ = sweep_expired_agent_results(store.root_dir(), &group_id, now_unix.max(0) as u64)?;
    record_last_direct_poll_unix_atomic(store.root_dir(), &group_id, now_unix)?;
    Ok(outcome)
}

/// Executes the full Draft v5 `#pen` shout receive checklist:
///
/// 1. Fetch rows strictly after persisted `shout_cursor`.
/// 2. Decode `ShoutEnvelope::from_canonical_cbor`.
/// 3. Require `env.gmk_epoch == state.gmk_epoch()` (NO trial decryption across epochs).
/// 4. Open via `open_shout_mail`.
/// 5. Enforce receiver lane-vs-body policy (`S3`/`S5`): `TextMessage` ONLY.
/// 6. If `pinned`, require `sender_pubkey == state.pk_owner()`; else active & non-revoked device.
/// 7. Check persisted [`PoboxReplayCache`] (shadow-check -> persist -> commit).
/// 8. Persist via `append_inbox_entries` and advance `shout_cursor` monotonically.
pub async fn sync_shouts(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    gmk: &Gmk,
    sk_device: &Ed25519SecretKey,
    now_unix: i64,
) -> anyhow::Result<SyncShoutsOutcome> {
    sync_shouts_with_options(
        client,
        store,
        state,
        gmk,
        sk_device,
        now_unix,
        &BTreeSet::new(),
    )
    .await
}

/// Same as [`sync_shouts`], with `skip_future_seqs` listing the specific shout sequence numbers
/// already observed with `env.gmk_epoch > state.gmk_epoch()` prior to a successful Layer-0 resync.
/// Only those sequences are skipped so a bogus future-epoch row cannot permanently wedge the shout
/// lane while any newly arriving unseen future-epoch row still triggers a halt/resync.
pub async fn sync_shouts_with_options(
    client: &RegistryClient,
    store: &ClientStore,
    state: &AuthorityState,
    gmk: &Gmk,
    sk_device: &Ed25519SecretKey,
    now_unix: i64,
    skip_future_seqs: &BTreeSet<u64>,
) -> anyhow::Result<SyncShoutsOutcome> {
    let group_id = state.group_id();
    let expected_epoch = state.gmk_epoch();
    let start_cursor = get_shout_cursor(store, &group_id)?;
    let rows = client
        .pobox_list_shouts(sk_device, &group_id, start_cursor)
        .await?;

    let mut outcome = SyncShoutsOutcome {
        fetched: rows.len(),
        shout_cursor: start_cursor,
        ..Default::default()
    };
    let mut pending_shouts: Vec<PendingInboxMessage> = Vec::new();
    let mut max_seq = start_cursor;

    for (seq, raw_cbor) in rows {
        let env = match ShoutEnvelope::from_canonical_cbor(&raw_cbor) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(seq, %err, "rejecting malformed PO Box shout envelope");
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        };

        // Strictly no trial decryption across epochs.
        // Past epochs are stale and skipped; future epochs stop without advancing
        // shout_cursor so the caller can re-sync Layer-0 and decrypt after catching up.
        if env.gmk_epoch < expected_epoch {
            outcome.skipped_epoch += 1;
            max_seq = max_seq.max(seq);
            continue;
        }
        if env.gmk_epoch > expected_epoch {
            outcome.skipped_epoch += 1;
            if skip_future_seqs.contains(&seq) {
                tracing::warn!(
                    seq,
                    env_gmk_epoch = env.gmk_epoch,
                    expected_epoch,
                    "skipping shout with future gmk_epoch after Layer-0 resync"
                );
                max_seq = max_seq.max(seq);
                continue;
            }
            outcome.future_epoch_seqs.insert(seq);
            outcome.needs_layer0_resync = true;
            break;
        }

        let mut payload = match open_shout_mail(gmk, &group_id, expected_epoch, &env, now_unix) {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(
                    seq,
                    msg_id = %hex::encode(env.msg_id),
                    %err,
                    "rejecting invalid PO Box shout envelope"
                );
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        };

        // Receiver lane-vs-body policy (S3/S5): TextMessage ONLY in shouts.
        if !matches!(payload.body, MailBody::TextMessage(_)) {
            tracing::warn!(
                seq,
                msg_id = %hex::encode(env.msg_id),
                "rejecting non-TextMessage body delivered on shout lane"
            );
            outcome.rejected += 1;
            max_seq = max_seq.max(seq);
            continue;
        }

        if env.pinned {
            if payload.sender_pubkey != state.pk_owner() {
                tracing::warn!(
                    seq,
                    msg_id = %hex::encode(env.msg_id),
                    "rejecting pinned shout not signed by pk_owner"
                );
                outcome.rejected += 1;
                max_seq = max_seq.max(seq);
                continue;
            }
        } else if !is_active_non_revoked_device(state, &payload.sender_pubkey) {
            tracing::warn!(
                seq,
                msg_id = %hex::encode(env.msg_id),
                sender = %payload.sender_pubkey.to_hex(),
                "rejecting shout from inactive or revoked sender"
            );
            outcome.rejected += 1;
            max_seq = max_seq.max(seq);
            continue;
        }

        let sender_pk_bytes = *payload.sender_pubkey.as_bytes();
        let sender_pubkey_hex = payload.sender_pubkey.to_hex();
        let sent_at_unix = payload.sent_at_unix;
        let body_text = match &mut payload.body {
            MailBody::TextMessage(text) => std::mem::take(text),
            _ => unreachable!("checked above"),
        };
        drop(payload);

        let entry = InboxEntry {
            kind: if env.pinned {
                InboxKind::PinnedShout
            } else {
                InboxKind::Shout
            },
            sender_pubkey_hex,
            msg_id_hex: hex::encode(env.msg_id),
            sent_at_unix,
            received_at_unix: now_unix,
            shout_seq: Some(seq),
            body_text,
        };
        pending_shouts.push(PendingInboxMessage {
            sender_pk: sender_pk_bytes,
            msg_id: env.msg_id,
            sent_at_unix,
            entry,
        });
        max_seq = max_seq.max(seq);
    }

    let batch = record_and_append_inbox_batch_atomic(
        store,
        &group_id,
        &pending_shouts,
        now_unix,
        Some(max_seq),
    )?;
    outcome.accepted = batch.accepted_count;
    outcome.duplicates = batch.duplicate_count;
    outcome.shout_cursor = batch.shout_cursor;
    for (sender_peer_id, msg_id_hex, received_at_unix) in batch.accepted_entries {
        outcome.committed.push(CommittedShoutMessage {
            msg_id_hex,
            sender_peer_id,
            received_at_unix,
        });
    }
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Unified fault-isolated JSON message & shout projection (`api.sock` & CLI)
// ---------------------------------------------------------------------------

/// Unified JSON view shared across `api.sock` (`GET /v1/pens/{pen}/messages`,
/// `GET /v1/pens/{pen}/shouts`) and `hogman inbox --watch --json` / `--shouts --json`.
///
/// Security invariants:
/// - `SecretDrop` entries NEVER populate `body` or `body_b64` (metadata only: `byte_len` via
///   `lstat`, `expires_at_unix`, `msg_id`, `sender_peer_id`).
/// - `AgentResult` projection is strictly fault-isolated per item (`envelope_valid: false` +
///   `body_b64` on malformed CBOR, invalid JSON, or JSON nesting depth `> 32`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UnifiedMessageView {
    /// `"dm" | "shout" | "secret_drop" | "agent_result"`
    pub kind: &'static str,
    pub pen: String,
    pub msg_id: String,
    pub sender_peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at_unix: Option<i64>,
    pub received_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shout_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    pub cursor: String,
}

fn resolve_sender_profile(
    dir: Option<&DirectorySnapshot>,
    sender_peer_id: &str,
) -> (Option<String>, Option<String>) {
    if let Some(d) = dir
        && let Ok(pk) = Ed25519PublicKey::from_hex(sender_peer_id)
        && let Some(profile) = d.members.get(&pk)
    {
        return (Some(profile.handle.clone()), Some(profile.device_name.clone()));
    }
    (None, None)
}

fn composite_cursor(received_at_unix: i64, sender_peer_id: &str, msg_id: &str) -> String {
    format!("{received_at_unix}:{sender_peer_id}:{msg_id}")
}

/// Projects one local `InboxEntry` (`DirectText` -> `"dm"`, `Shout`/`PinnedShout` -> `"shout"`).
pub fn project_inbox_entry(
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    entry: &InboxEntry,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &entry.sender_pubkey_hex);
    let (kind, pinned, cursor) = match entry.kind {
        InboxKind::DirectText => (
            "dm",
            None,
            composite_cursor(
                entry.received_at_unix,
                &entry.sender_pubkey_hex,
                &entry.msg_id_hex,
            ),
        ),
        InboxKind::Shout => (
            "shout",
            Some(false),
            entry
                .shout_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    composite_cursor(
                        entry.received_at_unix,
                        &entry.sender_pubkey_hex,
                        &entry.msg_id_hex,
                    )
                }),
        ),
        InboxKind::PinnedShout => (
            "shout",
            Some(true),
            entry
                .shout_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    composite_cursor(
                        entry.received_at_unix,
                        &entry.sender_pubkey_hex,
                        &entry.msg_id_hex,
                    )
                }),
        ),
    };
    UnifiedMessageView {
        kind,
        pen: pen_slug.to_owned(),
        msg_id: entry.msg_id_hex.clone(),
        sender_peer_id: entry.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: Some(entry.sent_at_unix),
        received_at_unix: entry.received_at_unix,
        shout_seq: entry.shout_seq,
        pinned,
        app: None,
        content_type: None,
        body: Some(serde_json::Value::String(entry.body_text.clone())),
        body_b64: None,
        envelope_valid: None,
        byte_len: Some(entry.body_text.len() as u64),
        expires_at_unix: None,
        cursor,
    }
}

/// Projects one local sealed `SecretDrop` entry strictly as metadata (ZERO plaintext or ciphertext).
pub fn project_sealed_secret_metadata(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    entry: &SealedSecretIndexEntry,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &entry.sender_pubkey_hex);
    let received_at_unix = entry.expires_at_unix.saturating_sub(POBOX_TTL_SECS);
    let byte_len = sealed_secret_size_bytes_metadata_only(
        state_dir,
        group_id,
        &entry.sender_pubkey_hex,
        &entry.msg_id_hex,
    );
    UnifiedMessageView {
        kind: "secret_drop",
        pen: pen_slug.to_owned(),
        msg_id: entry.msg_id_hex.clone(),
        sender_peer_id: entry.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: None,
        received_at_unix,
        shout_seq: None,
        pinned: None,
        app: None,
        content_type: None,
        body: None,
        body_b64: None,
        envelope_valid: None,
        byte_len,
        expires_at_unix: Some(entry.expires_at_unix),
        cursor: composite_cursor(
            received_at_unix,
            &entry.sender_pubkey_hex,
            &entry.msg_id_hex,
        ),
    }
}

/// Fault-isolated projection of one stored `AgentResult` blob into a [`UnifiedMessageView`].
/// Never returns an error on malformed CBOR, invalid JSON, deep nesting, or unreadable `.bin`
/// files — isolates that single item with `envelope_valid: Some(false)`.
pub fn project_agent_result_meta(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    meta: &AgentResultMeta,
) -> UnifiedMessageView {
    let (sender_handle, sender_device_name) = resolve_sender_profile(dir, &meta.sender_pubkey_hex);
    let projected = parse_msg_id_hex(&meta.msg_id_hex)
        .ok()
        .and_then(|msg_id| {
            load_agent_result_bytes_in_dir(state_dir, group_id, &meta.sender_pubkey_hex, &msg_id)
                .ok()
                .flatten()
        })
        .map(|raw| project_agent_result(&raw));

    let (app, content_type, body, body_b64, envelope_valid) = match projected {
        Some(p) => (
            p.app.or_else(|| meta.app.clone()),
            p.content_type.or_else(|| meta.content_type.clone()),
            p.body,
            p.body_b64,
            p.envelope_valid,
        ),
        None => (meta.app.clone(), meta.content_type.clone(), None, None, false),
    };

    UnifiedMessageView {
        kind: "agent_result",
        pen: pen_slug.to_owned(),
        msg_id: meta.msg_id_hex.clone(),
        sender_peer_id: meta.sender_pubkey_hex.clone(),
        sender_handle,
        sender_device_name,
        sent_at_unix: Some(meta.sent_at_unix),
        received_at_unix: meta.received_at_unix,
        shout_seq: None,
        pinned: None,
        app,
        content_type,
        body,
        body_b64,
        envelope_valid: Some(envelope_valid),
        byte_len: Some(meta.byte_len as u64),
        expires_at_unix: None,
        cursor: meta.cursor(),
    }
}

enum ParsedMessageCursor {
    Composite {
        received_at_unix: i64,
        sender_peer_id: String,
        msg_id: String,
    },
    SenderMsg {
        sender_peer_id: String,
        msg_id: String,
    },
    MsgId(String),
}

fn is_lower_hex_len(raw: &str, len: usize) -> bool {
    raw.len() == len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_message_cursor(raw: &str) -> anyhow::Result<ParsedMessageCursor> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("since cursor must not be empty");
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [ts, sender, msg] => {
            let received_at_unix = ts
                .parse::<i64>()
                .map_err(|_| anyhow::anyhow!("invalid since cursor timestamp"))?;
            if !is_lower_hex_len(sender, 64) {
                bail!("invalid since cursor sender_peer_id: expected 64 lowercase hex chars");
            }
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!("invalid since cursor msg_id: expected 32 lowercase hex chars");
            }
            Ok(ParsedMessageCursor::Composite {
                received_at_unix,
                sender_peer_id: (*sender).to_owned(),
                msg_id: (*msg).to_owned(),
            })
        }
        [sender, msg] => {
            if !is_lower_hex_len(sender, 64) {
                bail!("invalid since cursor sender_peer_id: expected 64 lowercase hex chars");
            }
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!("invalid since cursor msg_id: expected 32 lowercase hex chars");
            }
            Ok(ParsedMessageCursor::SenderMsg {
                sender_peer_id: (*sender).to_owned(),
                msg_id: (*msg).to_owned(),
            })
        }
        [msg] => {
            if !is_lower_hex_len(msg, POBOX_ID_LEN * 2) {
                bail!(
                    "invalid since cursor: expected 32-hex msg_id, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
                );
            }
            Ok(ParsedMessageCursor::MsgId((*msg).to_owned()))
        }
        _ => bail!(
            "invalid since cursor syntax: expected <msg_id>, <sender>:<msg_id>, or <ts>:<sender>:<msg_id>"
        ),
    }
}

/// Queries local decrypted DMs, fault-isolated `AgentResult`s, and metadata-only `SecretDrop`s
/// (and optionally `#pen` shouts when `include_shouts == true` and `app_filter.is_none()`).
///
/// When `app_filter` is `Some(app)`, strictly queries the indexed `agent_results/index.json`
/// via [`list_agent_results_filtered`] and NEVER reads non-matching `.bin` files from disk!
#[allow(clippy::too_many_arguments)]
pub fn query_local_messages(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    app_filter: Option<&str>,
    since: Option<&str>,
    limit: Option<usize>,
    include_shouts: bool,
) -> anyhow::Result<Vec<UnifiedMessageView>> {
    if let Some(app) = app_filter {
        let metas = list_agent_results_filtered(state_dir, group_id, Some(app), since, limit)?;
        return Ok(metas
            .iter()
            .map(|m| project_agent_result_meta(state_dir, group_id, pen_slug, dir, m))
            .collect());
    }

    let parsed_cursor = since.map(parse_message_cursor).transpose()?;
    let mut items: Vec<UnifiedMessageView> = Vec::new();

    for entry in list_inbox_entries_in_dir(state_dir, group_id)? {
        if include_shouts || entry.kind == InboxKind::DirectText {
            items.push(project_inbox_entry(pen_slug, dir, &entry));
        }
    }
    for sec in list_sealed_secrets_in_dir(state_dir, group_id)? {
        items.push(project_sealed_secret_metadata(
            state_dir, group_id, pen_slug, dir, &sec,
        ));
    }
    let ar_metas = list_agent_results_filtered(state_dir, group_id, None, None, None)?;
    for meta in &ar_metas {
        items.push(project_agent_result_meta(
            state_dir, group_id, pen_slug, dir, meta,
        ));
    }

    items.sort_by(|a, b| {
        a.received_at_unix
            .cmp(&b.received_at_unix)
            .then_with(|| a.sender_peer_id.cmp(&b.sender_peer_id))
            .then_with(|| a.msg_id.cmp(&b.msg_id))
    });

    let mut filtered = match parsed_cursor {
        None => items,
        Some(ParsedMessageCursor::Composite {
            received_at_unix,
            sender_peer_id,
            msg_id,
        }) => items
            .into_iter()
            .filter(|item| {
                (
                    item.received_at_unix,
                    item.sender_peer_id.as_str(),
                    item.msg_id.as_str(),
                ) > (received_at_unix, sender_peer_id.as_str(), msg_id.as_str())
            })
            .collect(),
        Some(ParsedMessageCursor::SenderMsg {
            sender_peer_id,
            msg_id,
        }) => {
            if let Some(pos) = items
                .iter()
                .position(|i| i.sender_peer_id == sender_peer_id && i.msg_id == msg_id)
            {
                items.into_iter().skip(pos + 1).collect()
            } else {
                bail!("since cursor '{sender_peer_id}:{msg_id}' not found in local messages");
            }
        }
        Some(ParsedMessageCursor::MsgId(msg_id)) => {
            if let Some(pos) = items.iter().rposition(|i| i.msg_id == msg_id) {
                items.into_iter().skip(pos + 1).collect()
            } else {
                bail!("since cursor '{msg_id}' not found in local messages");
            }
        }
    };

    if let Some(max_items) = limit {
        filtered.truncate(max_items);
    }
    Ok(filtered)
}

/// Queries local `#pen` shouts sorted ascending by `(shout_seq, received_at_unix, sender, msg_id)`.
///
/// Accepts `since` as either a numeric `shout_seq` (`"5"`), a 32-hex `msg_id`,
/// `<sender>:<msg_id>`, or `<ts>:<sender>:<msg_id>`.
pub fn query_local_shouts(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    since: Option<&str>,
    limit: Option<usize>,
) -> anyhow::Result<Vec<UnifiedMessageView>> {
    let mut items: Vec<UnifiedMessageView> = list_inbox_entries_in_dir(state_dir, group_id)?
        .into_iter()
        .filter(|e| matches!(e.kind, InboxKind::Shout | InboxKind::PinnedShout))
        .map(|e| project_inbox_entry(pen_slug, dir, &e))
        .collect();

    items.sort_by(|a, b| {
        a.shout_seq
            .cmp(&b.shout_seq)
            .then_with(|| a.received_at_unix.cmp(&b.received_at_unix))
            .then_with(|| a.sender_peer_id.cmp(&b.sender_peer_id))
            .then_with(|| a.msg_id.cmp(&b.msg_id))
    });

    let mut filtered = if let Some(raw_since) = since {
        let trimmed = raw_since.trim();
        if trimmed.is_empty() {
            bail!("since cursor must not be empty");
        }
        if let Ok(seq) = trimmed.parse::<u64>() {
            items
                .into_iter()
                .filter(|i| i.shout_seq.unwrap_or(0) > seq)
                .collect()
        } else {
            match parse_message_cursor(trimmed)? {
                ParsedMessageCursor::Composite {
                    received_at_unix,
                    sender_peer_id,
                    msg_id,
                } => items
                    .into_iter()
                    .filter(|item| {
                        (
                            item.received_at_unix,
                            item.sender_peer_id.as_str(),
                            item.msg_id.as_str(),
                        ) > (received_at_unix, sender_peer_id.as_str(), msg_id.as_str())
                    })
                    .collect(),
                ParsedMessageCursor::SenderMsg {
                    sender_peer_id,
                    msg_id,
                } => {
                    if let Some(pos) = items
                        .iter()
                        .position(|i| i.sender_peer_id == sender_peer_id && i.msg_id == msg_id)
                    {
                        items.into_iter().skip(pos + 1).collect()
                    } else {
                        bail!("since cursor '{sender_peer_id}:{msg_id}' not found in local shouts");
                    }
                }
                ParsedMessageCursor::MsgId(msg_id) => {
                    if let Some(pos) = items.iter().rposition(|i| i.msg_id == msg_id) {
                        items.into_iter().skip(pos + 1).collect()
                    } else {
                        bail!("since cursor '{msg_id}' not found in local shouts");
                    }
                }
            }
        }
    } else {
        items
    };

    if let Some(max_items) = limit {
        filtered.truncate(max_items);
    }
    Ok(filtered)
}

/// Looks up and projects a single committed local message by `(kind, sender_peer_id, msg_id)`.
pub fn lookup_local_message(
    state_dir: &Path,
    group_id: &hogman_dag::GroupId,
    pen_slug: &str,
    dir: Option<&DirectorySnapshot>,
    kind: &str,
    sender_peer_id: &str,
    msg_id_hex: &str,
) -> anyhow::Result<Option<UnifiedMessageView>> {
    match kind {
        "dm" => {
            let found = list_inbox_entries_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| {
                    e.kind == InboxKind::DirectText
                        && e.sender_pubkey_hex == sender_peer_id
                        && e.msg_id_hex == msg_id_hex
                });
            Ok(found.map(|e| project_inbox_entry(pen_slug, dir, &e)))
        }
        "shout" => {
            let found = list_inbox_entries_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| {
                    matches!(e.kind, InboxKind::Shout | InboxKind::PinnedShout)
                        && e.sender_pubkey_hex == sender_peer_id
                        && e.msg_id_hex == msg_id_hex
                });
            Ok(found.map(|e| project_inbox_entry(pen_slug, dir, &e)))
        }
        "secret_drop" => {
            let found = list_sealed_secrets_in_dir(state_dir, group_id)?
                .into_iter()
                .find(|e| e.sender_pubkey_hex == sender_peer_id && e.msg_id_hex == msg_id_hex);
            Ok(found.map(|e| project_sealed_secret_metadata(state_dir, group_id, pen_slug, dir, &e)))
        }
        "agent_result" => {
            let metas = list_agent_results_filtered(state_dir, group_id, None, None, None)?;
            let found = metas
                .into_iter()
                .find(|m| m.sender_pubkey_hex == sender_peer_id && m.msg_id_hex == msg_id_hex);
            Ok(found.map(|m| project_agent_result_meta(state_dir, group_id, pen_slug, dir, &m)))
        }
        _ => Ok(None),
    }
}

/// Reads, verifies, and writes a sealed-at-rest `SecretDrop` envelope to `out_path` (`0600`)
/// inside [`Zeroizing`] memory, and zero-wipes/deletes the sealed copy ONLY after verification
/// and write + sync succeed.
///
/// When `force` is `false`, refuses to overwrite an existing `out_path` and preserves the sealed
/// copy. Returns the written byte length and NEVER echoes plaintext to logs or stdout/stderr.
#[allow(clippy::too_many_arguments)]
pub fn consume_secret_drop_to_file(
    store: &ClientStore,
    state: &AuthorityState,
    device_pk: &Ed25519PublicKey,
    device_kp: &HybridKemKeyPair,
    msg_id: &[u8; POBOX_ID_LEN],
    out_path: &Path,
    now_unix: i64,
    force: bool,
) -> anyhow::Result<usize> {
    let group_id = state.group_id();
    let Some((meta, sealed_cbor)) = read_sealed_secret(store, &group_id, msg_id)? else {
        bail!(
            "sealed secret {} not found (already consumed, expired, or never received)",
            hex::encode(msg_id)
        );
    };

    let env = DirectEnvelope::from_canonical_cbor(&sealed_cbor)?;
    if env.msg_id != *msg_id {
        bail!("sealed secret envelope msg_id mismatch");
    }
    let mut payload = ZeroizingDirectPayload::new(open_direct_mail(
        device_kp, &group_id, device_pk, &env, now_unix,
    )?);
    if !is_active_non_revoked_device(state, &payload.sender_pubkey) {
        bail!("refusing sealed secret from inactive or revoked sender");
    }
    if payload.sender_pubkey.to_hex() != meta.sender_pubkey_hex {
        bail!("sealed secret sender pubkey does not match index metadata");
    }

    let secret_bytes: Zeroizing<Vec<u8>> = match &mut payload.body {
        MailBody::SecretDrop(bytes) => Zeroizing::new(std::mem::take(bytes)),
        _ => bail!("sealed secret envelope did not contain a MailBody::SecretDrop"),
    };
    drop(payload);
    let len = secret_bytes.len();
    if force {
        write_secret_file_atomic_private(out_path, &secret_bytes)?;
    } else {
        write_secret_file_exclusive_private(out_path, &secret_bytes)?;
    }
    delete_sealed_secret(store, &group_id, &meta.sender_pubkey_hex, msg_id)?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query};
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use ciborium::Value;
    use hogman_dag::cbor::{
        CborMapBuilder, CborMapReader, cbor_bytes, cbor_u64, decode_canonical_value_int_keys,
        encode_canonical_value_int_keys, expect_array, expect_bytes, expect_fixed_bytes,
    };
    use hogman_dag::pobox::{DoorKind, DoorOpenPayload, KnockPayload, POBOX_DEFAULT_MAX_DROPS};
    use hogman_dag::{
        AddDeviceOp, EntryHash, GeneratedRecoveryBundle, GenesisOp, LogOp, MemberProfile,
        PROTOCOL_VERSION, RevokeDeviceOp, SigAlg, UnsignedLogEntry, WrapAlg, compute_key_commit,
        derive_pen_transport_key, encrypt_directory, sign_device_pop,
        sign_genesis_freshness_attestation, wrap_gmk,
    };
    use serde::Deserialize;
    use tokio::net::TcpListener;
    use url::Url;

    use super::*;
    use crate::ops::{load_or_init_master_seed, store_device_hybrid_kem, store_pen_gmk};
    use crate::state::{
        InMemoryKeychain, PenClientRecord, list_agent_results, list_inbox_entries,
        list_sealed_secrets, load_agent_result_bytes,
    };

    const CONTENT_TYPE_CBOR: &str = "application/cbor";

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            hogman_net::ensure_crypto_provider();
            let rnd: [u8; 6] = random_bytes().unwrap();
            let dir = std::env::temp_dir().join(format!("hm-pobox-ops-{tag}-{}", hex::encode(rnd)));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type DirectQueueEntry = ([u8; POBOX_ID_LEN], Vec<u8>);

    #[derive(Default)]
    struct MockPoboxState {
        direct_queues: std::collections::BTreeMap<String, Vec<DirectQueueEntry>>,
        shouts: Vec<(u64, Vec<u8>)>,
        next_shout_seq: u64,
        last_acked: Vec<[u8; POBOX_ID_LEN]>,
        direct_batches_seen: Vec<usize>,
    }

    fn cbor_resp(status: StatusCode, body: Vec<u8>) -> Response {
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_CBOR),
            )],
            body,
        )
            .into_response()
    }

    async fn spawn_mock_pobox_server(
        shared: Arc<Mutex<MockPoboxState>>,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        #[derive(Deserialize)]
        struct ShoutsQuery {
            after_seq: Option<u64>,
        }

        let st1 = Arc::clone(&shared);
        let st2 = Arc::clone(&shared);
        let st3 = Arc::clone(&shared);
        let st4 = Arc::clone(&shared);
        let st5 = Arc::clone(&shared);

        let app = Router::new()
            .route(
                "/v2/pens/{gid}/pobox/direct",
                post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st1);
                    async move {
                        let val = decode_canonical_value_int_keys(&body).unwrap();
                        let mut r = CborMapReader::new(&val).unwrap();
                        let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                        r.finish().unwrap();

                        let mut guard = st.lock().unwrap();
                        guard.direct_batches_seen.push(arr.len());
                        let mut accepted = Vec::new();
                        for item in arr {
                            let raw = expect_bytes(item).unwrap().to_vec();
                            let env = DirectEnvelope::from_canonical_cbor(&raw).unwrap();
                            guard
                                .direct_queues
                                .entry(env.recipient_device_pubkey.to_hex())
                                .or_default()
                                .push((env.msg_id, raw));
                            accepted.push(cbor_bytes(env.msg_id.as_slice()));
                        }
                        let mut resp_map = CborMapBuilder::new();
                        resp_map
                            .insert(1, Value::Array(accepted))
                            .insert(2, Value::Array(Vec::new()));
                        cbor_resp(
                            StatusCode::OK,
                            encode_canonical_value_int_keys(&resp_map.build()).unwrap(),
                        )
                    }
                })
                .get(
                    move |AxumPath(_gid): AxumPath<String>, headers: axum::http::HeaderMap| {
                        let st = Arc::clone(&st2);
                        async move {
                            let pk_hex = headers
                                .get(crate::registry_client::HEADER_PUBKEY)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_owned();
                            let guard = st.lock().unwrap();
                            let items: Vec<Value> = guard
                                .direct_queues
                                .get(&pk_hex)
                                .map(|q| {
                                    q.iter().map(|(_, raw)| Value::Bytes(raw.clone())).collect()
                                })
                                .unwrap_or_default();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(items));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/pobox/direct/ack",
                post(
                    move |AxumPath(_gid): AxumPath<String>,
                          headers: axum::http::HeaderMap,
                          body: Bytes| {
                        let st = Arc::clone(&st3);
                        async move {
                            let pk_hex = headers
                                .get(crate::registry_client::HEADER_PUBKEY)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_owned();
                            let val = decode_canonical_value_int_keys(&body).unwrap();
                            let mut r = CborMapReader::new(&val).unwrap();
                            let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                            r.finish().unwrap();

                            let mut ids = Vec::new();
                            for item in arr {
                                ids.push(expect_fixed_bytes::<POBOX_ID_LEN>(item).unwrap());
                            }
                            let mut guard = st.lock().unwrap();
                            let mut acked = 0u64;
                            if let Some(q) = guard.direct_queues.get_mut(&pk_hex) {
                                let before = q.len();
                                q.retain(|(id, _)| !ids.contains(id));
                                acked = (before - q.len()) as u64;
                            }
                            guard.last_acked.extend(ids);
                            let mut map = CborMapBuilder::new();
                            map.insert(1, cbor_u64(acked));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v2/pens/{gid}/pobox/shouts",
                post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                    let st = Arc::clone(&st4);
                    async move {
                        let mut guard = st.lock().unwrap();
                        guard.next_shout_seq += 1;
                        let seq = guard.next_shout_seq;
                        guard.shouts.push((seq, body.to_vec()));
                        let mut map = CborMapBuilder::new();
                        map.insert(1, cbor_u64(seq));
                        cbor_resp(
                            StatusCode::CREATED,
                            encode_canonical_value_int_keys(&map.build()).unwrap(),
                        )
                    }
                })
                .get(
                    move |AxumPath(_gid): AxumPath<String>, Query(q): Query<ShoutsQuery>| {
                        let st = Arc::clone(&st5);
                        async move {
                            let after = q.after_seq.unwrap_or(0);
                            let guard = st.lock().unwrap();
                            let rows: Vec<Value> = guard
                                .shouts
                                .iter()
                                .filter(|(seq, _)| *seq > after)
                                .map(|(seq, raw)| {
                                    Value::Array(vec![cbor_u64(*seq), Value::Bytes(raw.clone())])
                                })
                                .collect();
                            let mut map = CborMapBuilder::new();
                            map.insert(1, Value::Array(rows));
                            cbor_resp(
                                StatusCode::OK,
                                encode_canonical_value_int_keys(&map.build()).unwrap(),
                            )
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), handle)
    }

    struct TestMember {
        sk: Ed25519SecretKey,
        kp: HybridKemKeyPair,
        store: ClientStore,
        _dir: TempDirGuard,
    }

    struct TestPen {
        state: AuthorityState,
        dir: DirectorySnapshot,
        sk_owner: Ed25519SecretKey,
        gmk: Gmk,
        alice: TestMember,
        bob: TestMember,
        _bob_laptop: TestMember,
        charlie_revoked_sk: Ed25519SecretKey,
    }

    fn build_test_pen(registry_url: Url, now_unix: i64) -> TestPen {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();

        let mk_member = |tag: &str| {
            let dir = TempDirGuard::new(tag);
            let store = ClientStore::open(dir.path().to_path_buf()).unwrap();
            let kc = InMemoryKeychain::new();
            let seed = load_or_init_master_seed(&kc).unwrap();
            let sk = derive_pen_transport_key(&seed, &group_id);
            let kp = HybridKemKeyPair::generate().unwrap();
            store_device_hybrid_kem(&kc, group_id, &kp).unwrap();
            (sk, kp, store, dir)
        };

        let (alice_sk, alice_kp, mut alice_store, alice_dir) = mk_member("alice");
        let (bob_sk, bob_kp, mut bob_store, bob_dir) = mk_member("bob");
        let (bob2_sk, bob2_kp, mut bob2_store, bob2_dir) = mk_member("bob2");
        let charlie_sk = Ed25519SecretKey::generate().unwrap();
        let charlie_kp = HybridKemKeyPair::generate().unwrap();

        let gmk1 = Gmk::generate().unwrap();
        let gmk2 = Gmk::generate().unwrap();
        let mut dir = DirectorySnapshot {
            pen_name: "Test Pen".to_owned(),
            pen_slug: "testpen".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            alice_sk.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "alice-box".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob_sk.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-phone".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            bob2_sk.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "bob-laptop".to_owned(),
                member_id: None,
            },
        );
        dir.members.insert(
            charlie_sk.public_key(),
            MemberProfile {
                handle: "charlie".to_owned(),
                device_name: "charlie-old".to_owned(),
                member_id: None,
            },
        );

        let alice_ek = alice_kp.public_key().unwrap();
        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::Ed25519,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::Ed25519,
                ek_recovery: rec_bundle.ek_recovery.clone(),
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: alice_sk.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: alice_ek.clone(),
                initial_device_pop: sign_device_pop(&alice_sk, &group_id, &alice_ek).unwrap(),
                initial_device_is_host: true,
                initial_device_wrap: wrap_gmk(
                    &gmk1,
                    &alice_ek,
                    &group_id,
                    1,
                    1,
                    &alice_sk.public_key(),
                )
                .unwrap(),
                recovery_wrap: wrap_gmk(
                    &gmk1,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    1,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                key_commit: compute_key_commit(&group_id, 1, 1, &gmk1),
                directory: encrypt_directory(
                    &gmk1,
                    &group_id,
                    1,
                    1,
                    1,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    now_unix - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        for (seq, sk, kp) in [
            (2u64, &bob_sk, &bob_kp),
            (3u64, &bob2_sk, &bob2_kp),
            (4u64, &charlie_sk, &charlie_kp),
        ] {
            let ek = kp.public_key().unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq,
                prev_hash: state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek.clone(),
                    device_pop: sign_device_pop(sk, &group_id, &ek).unwrap(),
                    is_host: false,
                    device_wrap: wrap_gmk(&gmk1, &ek, &group_id, 1, 1, &sk.public_key()).unwrap(),
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        // Revoke charlie so gmk_epoch advances to 2 and charlie is in revoked_pubkeys().
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 5,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: charlie_sk.public_key(),
                gmk_epoch: 2,
                key_commit: compute_key_commit(&group_id, 1, 2, &gmk2),
                recovery_wrap: wrap_gmk(
                    &gmk2,
                    &rec_bundle.ek_recovery,
                    &group_id,
                    1,
                    2,
                    &rec_bundle.pk_recovery,
                )
                .unwrap(),
                directory: encrypt_directory(
                    &gmk2,
                    &group_id,
                    1,
                    2,
                    2,
                    &sk_owner.public_key(),
                    &dir,
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(revoke, None).unwrap();

        for (st, sk) in [
            (&mut alice_store, &alice_sk),
            (&mut bob_store, &bob_sk),
            (&mut bob2_store, &bob2_sk),
        ] {
            let rec = PenClientRecord::new_active(
                group_id,
                state.genesis_hash(),
                "testpen".to_owned(),
                "p.hogpen.network".to_owned(),
                sk.public_key(),
                sk_owner.public_key(),
                rec_bundle.pk_recovery,
                state.owner_epoch(),
                state.recovery_epoch(),
                state.gmk_epoch(),
                state.head_seq(),
                state.head_hash(),
                registry_url.clone(),
                vec![],
                Some(dir.clone()),
            );
            st.upsert_pen(rec).unwrap();
            let kc = InMemoryKeychain::new();
            store_pen_gmk(&kc, group_id, &gmk2).unwrap();
        }

        TestPen {
            state,
            dir,
            sk_owner,
            gmk: gmk2,
            alice: TestMember {
                sk: alice_sk,
                kp: alice_kp,
                store: alice_store,
                _dir: alice_dir,
            },
            bob: TestMember {
                sk: bob_sk,
                kp: bob_kp,
                store: bob_store,
                _dir: bob_dir,
            },
            _bob_laptop: TestMember {
                sk: bob2_sk,
                kp: bob2_kp,
                store: bob2_store,
                _dir: bob2_dir,
            },
            charlie_revoked_sk: charlie_sk,
        }
    }

    #[tokio::test]
    async fn direct_flow_text_sealed_secret_agent_result_replay_and_revoked() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        // 1. Send TextMessage to "@bob" -> fans out to BOTH bob devices.
        let text_out = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            "@BOB",
            MailBody::TextMessage("hello bob".to_owned()),
            now,
        )
        .await
        .unwrap();
        assert_eq!(text_out.target_devices.len(), 2);
        assert_eq!(text_out.accepted_msg_ids.len(), 2);
        assert!(text_out.rejected.is_empty());

        // 2. Send SecretDrop to "bob" -> stored strictly sealed-at-rest!
        let secret_plaintext = b"super-secret-api-token-value-12345";
        let secret_out = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            "bob",
            MailBody::SecretDrop(secret_plaintext.to_vec()),
            now,
        )
        .await
        .unwrap();
        assert_eq!(secret_out.accepted_msg_ids.len(), 2);

        // 3. Send AgentResult to Bob's exact device (handle fan-out is rejected fail-closed).
        let agent_payload = b"\x00\x01\xffraw-agent-output".to_vec();
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "bob",
                MailBody::AgentResult(agent_payload.clone()),
                now,
            )
            .await
            .is_err(),
            "AgentResult MUST reject @handle fan-out fail-closed"
        );
        let agent_out = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(pen.bob.sk.public_key()),
            MailBody::AgentResult(agent_payload.clone()),
            now,
        )
        .await
        .unwrap();
        assert_eq!(agent_out.target_devices, vec![pen.bob.sk.public_key()]);
        assert_eq!(agent_out.accepted_msg_ids.len(), 1);

        // Capture a copy of bob's queue before sync to test replay rejection + clean drain later.
        let replay_snapshot: Vec<([u8; POBOX_ID_LEN], Vec<u8>)> = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&pen.bob.sk.public_key().to_hex())
            .unwrap()
            .clone();

        // Inject a message from revoked charlie directly into bob's queue.
        let bob_ek = pen.bob.kp.public_key().unwrap();
        let revoked_msg_id = [0x99; POBOX_ID_LEN];
        let mut revoked_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: revoked_msg_id,
            sent_at_unix: now,
            sender_pubkey: pen.charlie_revoked_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: pen.bob.sk.public_key(),
            },
            body: MailBody::TextMessage("spoof from revoked".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        revoked_payload.sign(&pen.charlie_revoked_sk).unwrap();
        let revoked_env = seal_direct_mail(&bob_ek, &revoked_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .entry(pen.bob.sk.public_key().to_hex())
            .or_default()
            .push((revoked_msg_id, revoked_env));

        // Bob syncs direct inbox.
        let sync_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(sync_out.fetched, 4);
        assert_eq!(sync_out.accepted_text, 1);
        assert_eq!(sync_out.accepted_secrets, 1);
        assert_eq!(sync_out.accepted_agent_results, 1);
        assert_eq!(sync_out.rejected, 1); // charlie revoked
        assert_eq!(sync_out.acked, 3);

        // Verify text inbox only has alice's text message (never revoked, never secret, never agent).
        let inbox = list_inbox_entries(&pen.bob.store, &gid).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].body_text, "hello bob");
        assert_eq!(inbox[0].kind, InboxKind::DirectText);

        // Verify SecretDrop is stored strictly sealed-at-rest (NO plaintext on disk!).
        let secrets = list_sealed_secrets(&pen.bob.store, &gid).unwrap();
        assert_eq!(secrets.len(), 1);
        let secret_msg_id = parse_msg_id_hex(&secrets[0].msg_id_hex).unwrap();
        let sealed_path = pen
            .bob
            .store
            .root_dir()
            .join("pobox")
            .join(gid.to_hex())
            .join("sealed_secrets")
            .join(format!(
                "{}_{}.cbor",
                secrets[0].sender_pubkey_hex, secrets[0].msg_id_hex
            ));
        let disk_bytes = fs::read(&sealed_path).unwrap();
        assert!(
            !disk_bytes
                .windows(secret_plaintext.len())
                .any(|w| w == secret_plaintext),
            "SecretDrop plaintext must NEVER appear on disk"
        );

        // Verify AgentResult stored separately.
        let agents = list_agent_results(&pen.bob.store, &gid).unwrap();
        assert_eq!(agents.len(), 1);
        let agent_msg_id = parse_msg_id_hex(&agents[0].msg_id_hex).unwrap();
        assert_eq!(
            load_agent_result_bytes(
                &pen.bob.store,
                &gid,
                &agents[0].sender_pubkey_hex,
                &agent_msg_id
            )
            .unwrap()
            .unwrap()
            .as_slice(),
            agent_payload.as_slice()
        );

        // Unwritable --out (directory path) fails AND preserves the sealed copy.
        let out_dir = TempDirGuard::new("secret-out");
        assert!(
            consume_secret_drop_to_file(
                &pen.bob.store,
                &pen.state,
                &pen.bob.sk.public_key(),
                &pen.bob.kp,
                &secret_msg_id,
                out_dir.path(),
                now,
                false,
            )
            .is_err()
        );
        assert!(sealed_path.exists());
        assert_eq!(list_sealed_secrets(&pen.bob.store, &gid).unwrap().len(), 1);

        // Existing --out without --force fails AND preserves both existing file and sealed copy.
        let out_path = out_dir.path().join("token.txt");
        fs::write(&out_path, b"pre-existing-content").unwrap();
        assert!(
            consume_secret_drop_to_file(
                &pen.bob.store,
                &pen.state,
                &pen.bob.sk.public_key(),
                &pen.bob.kp,
                &secret_msg_id,
                &out_path,
                now,
                false,
            )
            .is_err()
        );
        assert_eq!(fs::read(&out_path).unwrap(), b"pre-existing-content");
        assert!(sealed_path.exists());

        // Existing --out WITH --force succeeds, overwrites with 0600, and wipes sealed copy.
        let written = consume_secret_drop_to_file(
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk.public_key(),
            &pen.bob.kp,
            &secret_msg_id,
            &out_path,
            now,
            true,
        )
        .unwrap();
        assert_eq!(written, secret_plaintext.len());
        assert_eq!(fs::read(&out_path).unwrap(), secret_plaintext);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&out_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!sealed_path.exists());
        assert!(
            list_sealed_secrets(&pen.bob.store, &gid)
                .unwrap()
                .is_empty()
        );

        // Re-consuming fails closed.
        assert!(
            consume_secret_drop_to_file(
                &pen.bob.store,
                &pen.state,
                &pen.bob.sk.public_key(),
                &pen.bob.kp,
                &secret_msg_id,
                &out_path,
                now,
                false,
            )
            .is_err()
        );

        // Re-deliver duplicates -> rejected from re-persisting AND acked cleanly to drain queue.
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .insert(pen.bob.sk.public_key().to_hex(), replay_snapshot);
        let replay_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(replay_out.duplicates_acked, 3);
        assert_eq!(replay_out.accepted_text, 0);
        assert_eq!(replay_out.accepted_secrets, 0);
        assert_eq!(replay_out.accepted_agent_results, 0);
        assert_eq!(replay_out.acked, 3);
        assert_eq!(list_inbox_entries(&pen.bob.store, &gid).unwrap().len(), 1);
        assert!(
            mock_state
                .lock()
                .unwrap()
                .direct_queues
                .get(&pen.bob.sk.public_key().to_hex())
                .unwrap()
                .is_empty()
        );

        // Sending to revoked-only handle fails closed.
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "@charlie",
                MailBody::TextMessage("nope".to_owned()),
                now,
            )
            .await
            .is_err()
        );

        // DeviceAddRequest rejected on send AND on receive (if ever injected).
        let door_kp = HybridKemKeyPair::generate().unwrap();
        let mut door = DoorOpenPayload {
            version: POBOX_VERSION,
            door_id: [0x11; POBOX_ID_LEN],
            group_id: gid,
            genesis_hash: pen.state.genesis_hash(),
            owner_epoch: 1,
            pk_owner: pen.sk_owner.public_key(),
            genesis_pk_owner: None,
            owner_ek_hash: None,
            pen_slug: "testpen".to_owned(),
            pen_apex: "p.hogpen.network".to_owned(),
            relay_urls: vec![],
            door_kind: DoorKind::AddOwnDevice,
            opener_pubkey: pen.alice.sk.public_key(),
            door_ek: door_kp.public_key().unwrap(),
            opened_at_unix: now - 10,
            expires_at_unix: now + 3600,
            max_drops: POBOX_DEFAULT_MAX_DROPS,
            sig: Ed25519Signature([0u8; 64]),
        };
        door.sign(&pen.alice.sk).unwrap();
        let dev_sk = Ed25519SecretKey::generate().unwrap();
        let dev_kp = HybridKemKeyPair::generate().unwrap();
        let dev_ek = dev_kp.public_key().unwrap();
        let mut knock = KnockPayload {
            version: POBOX_VERSION,
            door_id: door.door_id,
            group_id: gid,
            opener_pubkey: pen.alice.sk.public_key(),
            pk_device: dev_sk.public_key(),
            device_key_alg: SigAlg::Ed25519,
            ek_device: dev_ek.clone(),
            device_pop: sign_device_pop(&dev_sk, &gid, &dev_ek).unwrap(),
            handle: "alice".to_owned(),
            device_name: "new-dev".to_owned(),
            wants_host: false,
            sent_at_unix: now,
            sig: Ed25519Signature([0u8; 64]),
        };
        knock.sign(&dev_sk).unwrap();
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "bob",
                MailBody::DeviceAddRequest(Box::new(hogman_dag::pobox::DeviceAddBody {
                    knock_payload: knock,
                })),
                now,
            )
            .await
            .is_err()
        );

        server.abort();
    }

    #[tokio::test]
    async fn shout_flow_epoch_skip_pinned_owner_and_non_text_rejection() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        // 1. Regular shout by alice.
        let s1 = send_shout(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            "dinner at 6",
            false,
            now,
        )
        .await
        .unwrap();
        assert_eq!(s1.seq, 1);
        assert!(!s1.pinned);

        // 2. Non-owner attempting pinned shout fails closed.
        assert!(
            send_shout(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.gmk,
                "fake pin",
                true,
                now,
            )
            .await
            .is_err()
        );

        // 3. Owner pinned shout succeeds.
        let s2 = send_shout(
            &client,
            &pen.sk_owner,
            &pen.state,
            &pen.gmk,
            "maintenance tonight",
            true,
            now,
        )
        .await
        .unwrap();
        assert_eq!(s2.seq, 2);
        assert!(s2.pinned);

        // 4. Inject forged pinned shout signed by alice (NOT pk_owner).
        let mut forged_pin = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x55; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch(),
                pinned: true,
            },
            body: MailBody::TextMessage("forged pin".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        forged_pin.sign(&pen.alice.sk).unwrap();
        let forged_env = seal_shout_mail(&pen.gmk, &forged_pin)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((3, forged_env));

        // 5. Inject wrong-epoch shout (epoch 1, different GMK) -> must be skipped without trial decrypt.
        let old_gmk = Gmk::generate().unwrap();
        let mut old_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x66; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: 1,
                pinned: false,
            },
            body: MailBody::TextMessage("stale epoch".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        old_payload.sign(&pen.alice.sk).unwrap();
        let old_env = seal_shout_mail(&old_gmk, &old_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((4, old_env));

        // 6. Verify AgentResult in shout is rejected at wire/crypto validation layer too.
        let mut bad_body_shout = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x77; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch(),
                pinned: false,
            },
            body: MailBody::AgentResult(vec![1, 2, 3]),
            sig: Ed25519Signature([0u8; 64]),
        };
        assert!(bad_body_shout.sign(&pen.alice.sk).is_err());

        // Inject raw malformed CBOR row at seq=5 to verify rejected counter + cursor advance.
        mock_state
            .lock()
            .unwrap()
            .shouts
            .push((5, vec![0xa1, 0x01, 0x02]));

        let sync_out = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(sync_out.fetched, 5);
        assert_eq!(sync_out.accepted, 2);
        assert_eq!(sync_out.skipped_epoch, 1);
        assert_eq!(sync_out.rejected, 2); // forged pin + malformed cbor
        assert_eq!(sync_out.shout_cursor, 5);

        let inbox = list_inbox_entries(&pen.bob.store, &gid).unwrap();
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox[0].kind, InboxKind::Shout);
        assert_eq!(inbox[0].body_text, "dinner at 6");
        assert_eq!(inbox[1].kind, InboxKind::PinnedShout);
        assert_eq!(inbox[1].body_text, "maintenance tonight");

        server.abort();
    }

    #[tokio::test]
    async fn oversize_text_and_secret_drop_are_rejected_without_truncation() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);

        let big_text = "x".repeat(MAX_TEXT_MESSAGE_BYTES + 1);
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "bob",
                MailBody::TextMessage(big_text.clone()),
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_shout(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.gmk,
                &big_text,
                false,
                now,
            )
            .await
            .is_err()
        );

        let big_secret = vec![0x42u8; MAX_SECRET_DROP_BYTES + 1];
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "bob",
                MailBody::SecretDrop(big_secret.clone()),
                now,
            )
            .await
            .is_err()
        );

        let dir = TempDirGuard::new("oversize-secret");
        let path = dir.path().join("big.bin");
        fs::write(&path, &big_secret).unwrap();
        assert!(read_secret_drop_file(&path).is_err());

        // Nothing was ever sent.
        assert!(mock_state.lock().unwrap().direct_batches_seen.is_empty());
        assert!(mock_state.lock().unwrap().shouts.is_empty());

        server.abort();
    }

    #[tokio::test]
    async fn shout_future_epoch_stops_cursor_and_decrypts_after_state_catches_up() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        // Seq 1: current epoch shout (epoch 2).
        send_shout(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.gmk,
            "current epoch shout",
            false,
            now,
        )
        .await
        .unwrap();

        // Seq 2: future epoch shout (epoch 3) using a new GMK that bob hasn't synced yet.
        let future_gmk = Gmk::generate().unwrap();
        let mut future_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x88; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 1,
                pinned: false,
            },
            body: MailBody::TextMessage("future epoch shout".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        future_payload.sign(&pen.alice.sk).unwrap();
        let future_env = seal_shout_mail(&future_gmk, &future_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((2, future_env));

        // First sync decrypts seq 1, hits future epoch at seq 2, sets needs_layer0_resync,
        // and does NOT advance shout_cursor past seq 1.
        let out1 = sync_shouts(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted, 1);
        assert_eq!(out1.skipped_epoch, 1);
        assert!(out1.needs_layer0_resync);
        assert_eq!(out1.shout_cursor, 1);

        // Advance pen state to gmk_epoch 3 by revoking bob_laptop.
        let mut state_v3 = pen.state.clone();
        let revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: gid,
            seq: state_v3.head_seq() + 1,
            prev_hash: state_v3.head_hash(),
            owner_epoch: state_v3.owner_epoch(),
            recovery_epoch: state_v3.recovery_epoch(),
            author: pen.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                device_pubkey: pen._bob_laptop.sk.public_key(),
                gmk_epoch: 3,
                key_commit: compute_key_commit(&gid, state_v3.owner_epoch(), 3, &future_gmk),
                recovery_wrap: wrap_gmk(
                    &future_gmk,
                    state_v3.ek_recovery(),
                    &gid,
                    state_v3.owner_epoch(),
                    3,
                    &state_v3.pk_recovery(),
                )
                .unwrap(),
                directory: encrypt_directory(
                    &future_gmk,
                    &gid,
                    state_v3.owner_epoch(),
                    3,
                    3,
                    &pen.sk_owner.public_key(),
                    &pen.dir,
                )
                .unwrap(),
                additional_device_pubkeys: std::collections::BTreeSet::new(),
            })),
        }
        .sign(&pen.sk_owner)
        .unwrap();
        state_v3.apply_entry(revoke, None).unwrap();

        // Retry sync after state catches up -> decrypts seq 2 and advances cursor to 2.
        let out2 = sync_shouts(
            &client,
            &pen.bob.store,
            &state_v3,
            &future_gmk,
            &pen.bob.sk,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted, 1);
        assert_eq!(out2.skipped_epoch, 0);
        assert!(!out2.needs_layer0_resync);
        assert_eq!(out2.shout_cursor, 2);

        let inbox = list_inbox_entries(&pen.bob.store, &gid).unwrap();
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox[0].body_text, "current epoch shout");
        assert_eq!(inbox[1].body_text, "future epoch shout");

        server.abort();
    }

    #[tokio::test]
    async fn bogus_future_epoch_shout_blocks_initially_and_skips_on_retry() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        // Seq 1: bogus future-epoch shout (epoch + 99) that will never exist on Layer-0.
        let bogus_gmk = Gmk::generate().unwrap();
        let mut bogus_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x91; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 99,
                pinned: false,
            },
            body: MailBody::TextMessage("bogus future shout".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        bogus_payload.sign(&pen.alice.sk).unwrap();
        let bogus_env = seal_shout_mail(&bogus_gmk, &bogus_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((1, bogus_env));

        // Seq 2: valid current-epoch shout behind the bogus row.
        let mut valid_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x92; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch(),
                pinned: false,
            },
            body: MailBody::TextMessage("valid after bogus".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        valid_payload.sign(&pen.alice.sk).unwrap();
        let valid_env = seal_shout_mail(&pen.gmk, &valid_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((2, valid_env));

        // Initial pass (empty skip set): stops at seq 1, cursor unchanged, records seq 1.
        let empty = BTreeSet::new();
        let out1 = sync_shouts_with_options(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
            &empty,
        )
        .await
        .unwrap();
        assert!(out1.needs_layer0_resync);
        assert_eq!(out1.skipped_epoch, 1);
        assert_eq!(out1.accepted, 0);
        assert_eq!(out1.shout_cursor, 0);
        assert_eq!(out1.future_epoch_seqs, BTreeSet::from([1]));

        // Append seq 3 (unseen future-epoch row arriving between resync and retry fetch).
        let mut unseen_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: [0x93; POBOX_ID_LEN],
            sent_at_unix: now,
            sender_pubkey: pen.alice.sk.public_key(),
            scope: MailScope::Shout {
                gmk_epoch: pen.state.gmk_epoch() + 1,
                pinned: false,
            },
            body: MailBody::TextMessage("unseen future rotation".to_owned()),
            sig: Ed25519Signature([0u8; 64]),
        };
        unseen_payload.sign(&pen.alice.sk).unwrap();
        let unseen_gmk = Gmk::from_bytes([0x55; 32]);
        let unseen_env = seal_shout_mail(&unseen_gmk, &unseen_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();
        mock_state.lock().unwrap().shouts.push((3, unseen_env));

        // Retry pass scoped to out1.future_epoch_seqs: skips seq 1, delivers seq 2,
        // and halts at unseen seq 3 instead of skipping it.
        let out2 = sync_shouts_with_options(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.gmk,
            &pen.bob.sk,
            now,
            &out1.future_epoch_seqs,
        )
        .await
        .unwrap();
        assert!(out2.needs_layer0_resync);
        assert_eq!(out2.skipped_epoch, 2);
        assert_eq!(out2.accepted, 1);
        assert_eq!(out2.shout_cursor, 2);
        assert_eq!(out2.future_epoch_seqs, BTreeSet::from([3]));

        let inbox = list_inbox_entries(&pen.bob.store, &gid).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].body_text, "valid after bogus");

        server.abort();
    }

    #[test]
    fn g5_zeroizing_direct_payload_zeroizes_secret_drop_on_drop() {
        let sender_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let recipient_pk = Ed25519SecretKey::generate().unwrap().public_key();
        let group_id = hogman_dag::GroupId::generate().unwrap();
        let mk_payload = |body: MailBody| SignedMailPayload {
            version: POBOX_VERSION,
            group_id,
            msg_id: [0x42; POBOX_ID_LEN],
            sent_at_unix: 1_700_000_000,
            sender_pubkey: sender_pk,
            scope: MailScope::Direct {
                recipient_device_pubkey: recipient_pk,
            },
            body,
            sig: Ed25519Signature([0u8; 64]),
        };

        // 1. Explicit zeroize_body() wipes SecretDrop, TextMessage, and AgentResult buffers.
        let mut secret_wrapped = ZeroizingDirectPayload::new(mk_payload(MailBody::SecretDrop(
            b"TOP-SECRET-TOKEN-MATERIAL".to_vec(),
        )));
        assert!(matches!(&secret_wrapped.body, MailBody::SecretDrop(b) if !b.is_empty()));
        secret_wrapped.zeroize_body();
        assert!(
            matches!(&secret_wrapped.body, MailBody::SecretDrop(b) if b.is_empty()),
            "zeroize_body must clear and zeroize SecretDrop buffer"
        );
        drop(secret_wrapped);

        let mut text_wrapped = ZeroizingDirectPayload::new(mk_payload(MailBody::TextMessage(
            "sensitive direct message".to_owned(),
        )));
        text_wrapped.zeroize_body();
        assert!(matches!(&text_wrapped.body, MailBody::TextMessage(s) if s.is_empty()));
        drop(text_wrapped);

        let mut agent_wrapped = ZeroizingDirectPayload::new(mk_payload(MailBody::AgentResult(
            b"raw-agent-output-bytes".to_vec(),
        )));
        agent_wrapped.zeroize_body();
        assert!(matches!(&agent_wrapped.body, MailBody::AgentResult(b) if b.is_empty()));
        drop(agent_wrapped);

        let mut wake_wrapped = ZeroizingDirectPayload::new(mk_payload(MailBody::WakeConfig(
            b"wake-config-secret-bytes".to_vec(),
        )));
        wake_wrapped.zeroize_body();
        assert!(matches!(&wake_wrapped.body, MailBody::WakeConfig(b) if b.is_empty()));
        drop(wake_wrapped);

        // 2. Drop runs automatically on normal scope exit AND on early `?` error exit,
        //    asserting inside Drop that the SecretDrop buffer is zeroized before deallocation.
        ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.set(0));
        {
            let _on_scope_exit = ZeroizingDirectPayload::new(mk_payload(MailBody::SecretDrop(
                b"SCOPE-EXIT-SECRET".to_vec(),
            )));
        }
        assert_eq!(ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.get()), 1);

        let early_err = (|| -> anyhow::Result<()> {
            let _on_early_return = ZeroizingDirectPayload::new(mk_payload(MailBody::SecretDrop(
                b"EARLY-RETURN-SECRET".to_vec(),
            )));
            bail!("simulated validation failure");
        })();
        assert!(early_err.is_err());
        assert_eq!(ZEROIZING_DIRECT_PAYLOAD_DROPS.with(|c| c.get()), 2);
    }

    #[test]
    fn secret_drop_file_helpers_reject_symlinks_and_directories() {
        let dir = TempDirGuard::new("secret-symlink");
        let decoy = dir.path().join("decoy.bin");
        fs::write(&decoy, b"untouched-decoy").unwrap();

        let sub_dir = dir.path().join("subdir");
        fs::create_dir_all(&sub_dir).unwrap();
        assert!(
            read_secret_drop_file(&sub_dir).is_err(),
            "reading directory as secret drop must fail"
        );
        assert!(
            write_secret_file_atomic_private(&sub_dir, b"secret").is_err(),
            "atomic write over directory must fail"
        );
        assert!(
            write_secret_file_exclusive_private(&sub_dir, b"secret").is_err(),
            "exclusive write over directory must fail"
        );

        // Normal atomic + exclusive writes succeed on regular targets.
        let excl = dir.path().join("exclusive.bin");
        write_secret_file_exclusive_private(&excl, b"first-secret").unwrap();
        assert_eq!(fs::read(&excl).unwrap(), b"first-secret");
        assert!(
            write_secret_file_exclusive_private(&excl, b"second-secret").is_err(),
            "exclusive write must refuse existing file"
        );
        write_secret_file_atomic_private(&excl, b"updated-secret").unwrap();
        assert_eq!(fs::read(&excl).unwrap(), b"updated-secret");

        #[cfg(unix)]
        {
            let link = dir.path().join("secret-link.bin");
            std::os::unix::fs::symlink(&decoy, &link).unwrap();

            assert!(
                read_secret_drop_file(&link).is_err(),
                "read_secret_drop_file must refuse symlink"
            );
            assert!(
                write_secret_file_atomic_private(&link, b"overwrite").is_err(),
                "write_secret_file_atomic_private must refuse symlink target"
            );
            assert!(
                write_secret_file_exclusive_private(&link, b"overwrite").is_err(),
                "write_secret_file_exclusive_private must refuse symlink target"
            );
            assert_eq!(
                fs::read(&decoy).unwrap(),
                b"untouched-decoy",
                "symlink decoy must remain untouched"
            );
        }
    }

    #[tokio::test]
    async fn cc03_concurrent_secret_drop_consume_vs_sync_cannot_resurrect_wiped_secret() {
        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();

        let secret_plaintext = b"one-shot-db-root-password-cc03";
        send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            "bob",
            MailBody::SecretDrop(secret_plaintext.to_vec()),
            now,
        )
        .await
        .unwrap();

        // Capture the unacked direct queue before first sync to simulate a concurrent second
        // process that fetched the same envelope prior to `/ack`.
        let unacked_snapshot = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&pen.bob.sk.public_key().to_hex())
            .unwrap()
            .clone();
        assert_eq!(unacked_snapshot.len(), 1);
        let (msg_id, raw_env) = unacked_snapshot[0].clone();

        // Process 1 syncs and receives the SecretDrop.
        let out1 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted_secrets, 1);

        // User consumes and zero-wipes the sealed SecretDrop.
        let out_dir = TempDirGuard::new("cc03-consume");
        let secret_out = out_dir.path().join("consumed.secret");
        let written = consume_secret_drop_to_file(
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk.public_key(),
            &pen.bob.kp,
            &msg_id,
            &secret_out,
            now,
            false,
        )
        .unwrap();
        assert_eq!(written, secret_plaintext.len());
        assert_eq!(fs::read(&secret_out).unwrap(), secret_plaintext);
        assert!(
            list_sealed_secrets(&pen.bob.store, &gid)
                .unwrap()
                .is_empty()
        );

        // Process 2 (which already held the unacked envelope) syncs concurrently / immediately
        // after consume: MUST NOT resurrect the zero-wiped sealed secret on disk!
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .insert(pen.bob.sk.public_key().to_hex(), unacked_snapshot);
        let out2 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted_secrets, 0);
        assert_eq!(out2.duplicates_acked, 1);
        assert!(
            list_sealed_secrets(&pen.bob.store, &gid)
                .unwrap()
                .is_empty(),
            "zero-wiped SecretDrop MUST NEVER be resurrected in sealed_secrets/index.json"
        );
        let sealed_path = pen
            .bob
            .store
            .root_dir()
            .join("pobox")
            .join(gid.to_hex())
            .join("sealed_secrets")
            .join(format!(
                "{}_{}.cbor",
                pen.alice.sk.public_key().to_hex(),
                hex::encode(msg_id)
            ));
        assert!(
            !sealed_path.exists(),
            "zero-wiped SecretDrop .cbor file MUST NEVER be resurrected on disk"
        );

        // Also hammer record_and_store_sealed_secret_atomic across 8 concurrent threads with the
        // same envelope to confirm single-lock replay enforcement accepts zero duplicates.
        let root_dir = pen.bob.store.root_dir().to_path_buf();
        let sender_pk = *pen.alice.sk.public_key().as_bytes();
        let sender_hex = pen.alice.sk.public_key().to_hex();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let rd = root_dir.clone();
            let sh = sender_hex.clone();
            let raw = raw_env.clone();
            handles.push(std::thread::spawn(move || {
                let st = ClientStore::open(rd).unwrap();
                record_and_store_sealed_secret_atomic(
                    &st,
                    &gid,
                    sender_pk,
                    &sh,
                    &msg_id,
                    now,
                    now,
                    &raw,
                    now + POBOX_TTL_SECS,
                )
                .unwrap()
            }));
        }
        for h in handles {
            assert!(
                !h.join().unwrap(),
                "concurrent post-consume replay attempts must all return false"
            );
        }
        assert!(!sealed_path.exists());
        assert!(
            list_sealed_secrets(&pen.bob.store, &gid)
                .unwrap()
                .is_empty()
        );

        server.abort();
    }

    #[tokio::test]
    async fn send_agent_result_enforces_single_device_targeting_codec_and_delete_tombstone() {
        use crate::state::{
            MAX_AGENT_RESULT_JSON_DEPTH, delete_agent_result, list_agent_results_filtered,
            project_agent_result,
        };

        let now = 1_750_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let bob_pk = pen.bob.sk.public_key();
        let bob_laptop_pk = pen._bob_laptop.sk.public_key();

        // 1. Valid JSON AgentResult targeted to Bob's primary device ONLY (Bob's laptop gets 0!).
        let out = send_agent_result(
            &client,
            &pen.alice.sk,
            &pen.state,
            bob_pk,
            "ci-bot/v1",
            "application/json",
            br#"{"status":"ok","build":42}"#,
            now,
        )
        .await
        .unwrap();
        assert_eq!(out.target_devices, vec![bob_pk]);
        assert_eq!(out.accepted_msg_ids.len(), 1);
        let msg_id = out.accepted_msg_ids[0];
        assert!(
            mock_state
                .lock()
                .unwrap()
                .direct_queues
                .get(&bob_laptop_pk.to_hex())
                .is_none_or(Vec::is_empty),
            "single-device send_agent_result must NOT fan out to bob's second device"
        );

        // 2. Reject invalid app, invalid MIME, invalid JSON, deep JSON (>32), revoked/unknown device.
        assert!(
            send_agent_result(
                &client,
                &pen.alice.sk,
                &pen.state,
                bob_pk,
                "BAD APP!",
                "application/json",
                b"{}",
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_agent_result(
                &client,
                &pen.alice.sk,
                &pen.state,
                bob_pk,
                "ci-bot/v1",
                "application/json\r\nEvil: 1",
                b"{}",
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_agent_result(
                &client,
                &pen.alice.sk,
                &pen.state,
                bob_pk,
                "ci-bot/v1",
                "application/json",
                b"{broken",
                now,
            )
            .await
            .is_err()
        );
        let mut too_deep = vec![b'['; MAX_AGENT_RESULT_JSON_DEPTH + 1];
        too_deep.push(b'0');
        too_deep.extend(std::iter::repeat_n(b']', MAX_AGENT_RESULT_JSON_DEPTH + 1));
        assert!(
            send_agent_result(
                &client,
                &pen.alice.sk,
                &pen.state,
                bob_pk,
                "ci-bot/v1",
                "application/json",
                &too_deep,
                now,
            )
            .await
            .is_err()
        );
        assert!(
            send_agent_result(
                &client,
                &pen.alice.sk,
                &pen.state,
                pen.charlie_revoked_sk.public_key(),
                "ci-bot/v1",
                "application/json",
                b"{}",
                now,
            )
            .await
            .is_err()
        );

        // 3. Bob syncs -> indexed app + content_type + valid JSON projection.
        let unacked_copy = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .clone();
        let sync_out = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .await
        .unwrap();
        assert_eq!(sync_out.accepted_agent_results, 1);

        let filtered = list_agent_results_filtered(
            pen.bob.store.root_dir(),
            &gid,
            Some("ci-bot/v1"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].msg_id_hex, hex::encode(msg_id));
        let raw = load_agent_result_bytes(
            &pen.bob.store,
            &gid,
            &pen.alice.sk.public_key().to_hex(),
            &msg_id,
        )
        .unwrap()
        .unwrap();
        let projected = project_agent_result(&raw);
        assert!(projected.envelope_valid);
        assert_eq!(projected.app.as_deref(), Some("ci-bot/v1"));
        assert_eq!(
            projected.body,
            Some(serde_json::json!({"status": "ok", "build": 42}))
        );

        // 4. Delete AgentResult, then re-inject unacked copy -> MUST NOT resurrect!
        assert!(
            delete_agent_result(
                pen.bob.store.root_dir(),
                &gid,
                &pen.alice.sk.public_key(),
                &msg_id,
            )
            .unwrap()
        );
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .insert(bob_pk.to_hex(), unacked_copy);
        let resync = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 5,
        )
        .await
        .unwrap();
        assert_eq!(resync.accepted_agent_results, 0);
        assert_eq!(resync.duplicates_acked, 1);
        assert!(list_agent_results(&pen.bob.store, &gid).unwrap().is_empty());

        server.abort();
    }

    /// Seals an arbitrary raw canonical CBOR payload (such as a future/unknown `MailBody`
    /// tag `99`) into a genuine hybrid-KEM `DirectEnvelope` matching `seal_direct_mail`'s
    /// exact AAD, KDF transcript, bucket padding, and AEAD construction so `open_direct_mail`
    /// decrypts it and hits `SignedMailPayload::from_canonical_cbor`.
    fn seal_raw_direct_envelope_for_test(
        recipient_ek: &HybridKemPublicKey,
        group_id: &hogman_dag::GroupId,
        msg_id: [u8; POBOX_ID_LEN],
        sender_device_pubkey: Ed25519PublicKey,
        recipient_device_pubkey: Ed25519PublicKey,
        raw_payload_cbor: &[u8],
    ) -> DirectEnvelope {
        use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
        use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
        use aws_lc_rs::rand::SystemRandom;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        use hogman_dag::pobox::{POBOX_DIRECT_AAD_DOMAIN, POBOX_PAD_BUCKETS};
        use hogman_dag::{
            HYBRID_SEAL_AAD_HASH_DOMAIN, HYBRID_SEAL_KDF_CONTEXT, HybridSealedBox,
            ML_KEM_768_CT_LEN, X25519PublicKey, XCHACHA20_NONCE_LEN, pad_to_buckets,
        };

        let padded = pad_to_buckets(raw_payload_cbor, POBOX_PAD_BUCKETS).unwrap();
        let mut aad = Vec::new();
        aad.extend_from_slice(POBOX_DIRECT_AAD_DOMAIN);
        aad.extend_from_slice(group_id.as_bytes());
        aad.extend_from_slice(&recipient_ek.wrap_alg.as_u16().to_be_bytes());
        aad.extend_from_slice(&msg_id);
        aad.extend_from_slice(sender_device_pubkey.as_bytes());
        aad.extend_from_slice(recipient_device_pubkey.as_bytes());

        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, recipient_ek.ek_mlkem.as_bytes()).unwrap();
        let (ct_raw, ss_mlkem_raw) = mlkem_ek.encapsulate().unwrap();
        let ct_mlkem: [u8; ML_KEM_768_CT_LEN] = ct_raw.as_ref().try_into().unwrap();
        let ss_mlkem: [u8; 32] = ss_mlkem_raw.as_ref().try_into().unwrap();

        let rng = SystemRandom::new();
        let eph_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let eph_pub_raw = eph_priv.compute_public_key().unwrap();
        let eph_x25519_pk = X25519PublicKey::from_slice(eph_pub_raw.as_ref()).unwrap();
        let ss_x25519: [u8; 32] = agreement::agree_ephemeral(
            eph_priv,
            UnparsedPublicKey::new(&X25519, recipient_ek.ek_x25519.as_bytes()),
            (),
            |secret| Ok(secret.try_into().unwrap()),
        )
        .unwrap();

        let mut aad_hasher = blake3::Hasher::new();
        aad_hasher.update(HYBRID_SEAL_AAD_HASH_DOMAIN);
        aad_hasher.update(&aad);
        let aad_hash = *aad_hasher.finalize().as_bytes();

        let mut kdf_input = Vec::new();
        kdf_input.extend_from_slice(&ss_mlkem);
        kdf_input.extend_from_slice(&ss_x25519);
        kdf_input.extend_from_slice(&ct_mlkem);
        kdf_input.extend_from_slice(recipient_ek.ek_mlkem.as_bytes());
        kdf_input.extend_from_slice(eph_x25519_pk.as_bytes());
        kdf_input.extend_from_slice(recipient_ek.ek_x25519.as_bytes());
        kdf_input.extend_from_slice(group_id.as_bytes());
        kdf_input.extend_from_slice(&recipient_ek.wrap_alg.as_u16().to_be_bytes());
        kdf_input.extend_from_slice(&aad_hash);
        let key = blake3::derive_key(HYBRID_SEAL_KDF_CONTEXT, &kdf_input);

        let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes().unwrap();
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .unwrap();

        let env = DirectEnvelope {
            group_id: *group_id,
            msg_id,
            sender_device_pubkey,
            recipient_device_pubkey,
            sealed: HybridSealedBox {
                wrap_alg: recipient_ek.wrap_alg,
                ct_mlkem,
                eph_x25519_pk,
                nonce,
                ciphertext,
            },
        };
        env.validate().unwrap();
        env
    }

    fn collect_all_files_recursive(root: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    collect_all_files_recursive(&path, out);
                } else if path.is_file() {
                    out.push(path);
                }
            }
        }
    }

    #[tokio::test]
    async fn pr1_wake_config_and_unknown_tag99_fail_closed_zero_leak_and_non_stalling() {
        use std::io;
        use hogman_dag::cbor::{cbor_i64, cbor_u16};
        use hogman_dag::pobox::{
            POBOX_MAIL_DOMAIN, SignedWakeConfig, WAKE_CONFIG_VERSION, WAKE_DEFAULT_MAX_PER_DAY,
            WAKE_DEFAULT_MIN_INTERVAL_SECS, WakeAction, WakeUpsertConfig,
        };
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        let now = 1_760_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let alice_pk = pen.alice.sk.public_key();
        let bob_pk = pen.bob.sk.public_key();
        let bob_ek = pen.bob.kp.public_key().unwrap();

        let wake_url_canary =
            "https://hooks.wake-canary.example/v1/trigger/wake-path-canary-91?tok=wake-q-92";
        let wake_auth_canary = "Bearer wake-test-canary-token-01";
        let wake_accept_canary = "application/vnd.wake-accept-canary+json";
        let wake_body_canary = r#"{"event":"wake-body-canary-93"}"#;
        let tag99_canary = "https://hooks.tag99-canary.example/secret-tag99-token-94";

        let mut wake_cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: gid,
            bot_device_pubkey: alice_pk,
            waker_device_pubkey: bob_pk,
            config_seq: 1,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: wake_url_canary.to_owned(),
                authorization: Some(wake_auth_canary.to_owned()),
                accept: Some(wake_accept_canary.to_owned()),
                static_body: wake_body_canary.as_bytes().to_vec(),
                min_interval_secs: WAKE_DEFAULT_MIN_INTERVAL_SECS,
                max_per_day: WAKE_DEFAULT_MAX_PER_DAY,
                expires_at_unix: Some(now + 86_400),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        wake_cfg.sign(&pen.alice.sk).unwrap();
        let wake_cbor = Zeroizing::new(wake_cfg.to_canonical_cbor().unwrap());

        // 1. send_direct_message MUST reject MailBody::WakeConfig with RecipientTarget::Handle.
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                RecipientTarget::Handle("bob".to_owned()),
                MailBody::WakeConfig(wake_cbor.to_vec()),
                now,
            )
            .await
            .is_err(),
            "MailBody::WakeConfig MUST forbid @handle fan-out fail-closed"
        );
        assert!(
            send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                "@bob",
                MailBody::WakeConfig(wake_cbor.to_vec()),
                now,
            )
            .await
            .is_err(),
            "MailBody::WakeConfig MUST forbid @handle string fan-out fail-closed"
        );

        // 2. Enqueue tag-5 WakeConfig via single-device RecipientTarget::Device (first in queue).
        let wake_send = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::WakeConfig(wake_cbor.to_vec()),
            now,
        )
        .await
        .unwrap();
        assert_eq!(wake_send.target_devices, vec![bob_pk]);
        assert_eq!(wake_send.accepted_msg_ids.len(), 1);
        let wake_msg_id = wake_send.accepted_msg_ids[0];

        // 3. Enqueue genuine AEAD-authenticated unknown MailBody tag-99 envelope (second in queue).
        let tag99_msg_id = [0x99u8; POBOX_ID_LEN];
        let mut scope_map = CborMapBuilder::new();
        scope_map
            .insert(0, cbor_u16(1))
            .insert(1, cbor_bytes(bob_pk.as_bytes().as_slice()));
        let mut body99_map = CborMapBuilder::new();
        body99_map
            .insert(0, cbor_u16(99))
            .insert(1, cbor_bytes(tag99_canary.as_bytes()));
        let mut unsigned_map = CborMapBuilder::new();
        unsigned_map
            .insert(1, cbor_u16(POBOX_VERSION))
            .insert(2, cbor_bytes(gid.as_bytes().as_slice()))
            .insert(3, cbor_bytes(tag99_msg_id.as_slice()))
            .insert(4, cbor_i64(now))
            .insert(5, cbor_bytes(alice_pk.as_bytes().as_slice()))
            .insert(6, scope_map.build())
            .insert(7, body99_map.build());
        let unsigned_val = unsigned_map.build();
        let unsigned_cbor = encode_canonical_value_int_keys(&unsigned_val).unwrap();
        let mut sig_msg = Vec::with_capacity(POBOX_MAIL_DOMAIN.len() + unsigned_cbor.len());
        sig_msg.extend_from_slice(POBOX_MAIL_DOMAIN);
        sig_msg.extend_from_slice(&unsigned_cbor);
        let sig99 = pen.alice.sk.sign(&sig_msg);
        let Value::Map(mut entries) = unsigned_val else {
            unreachable!();
        };
        entries.push((cbor_u64(8), cbor_bytes(sig99.as_bytes().as_slice())));
        let tag99_payload_cbor = encode_canonical_value_int_keys(&Value::Map(entries)).unwrap();
        let tag99_env = seal_raw_direct_envelope_for_test(
            &bob_ek,
            &gid,
            tag99_msg_id,
            alice_pk,
            bob_pk,
            &tag99_payload_cbor,
        );
        // Sanity check: open_direct_mail genuinely decrypts tag99_env and hits unknown tag 99.
        let tag99_open_err = open_direct_mail(&pen.bob.kp, &gid, &bob_pk, &tag99_env, now)
            .unwrap_err()
            .to_string();
        assert!(
            tag99_open_err.contains("invalid PO Box MailBody tag 99"),
            "expected tag 99 decode error, got: {tag99_open_err}"
        );
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .entry(bob_pk.to_hex())
            .or_default()
            .push((tag99_msg_id, tag99_env.to_canonical_cbor().unwrap()));

        // 4. Enqueue valid TextMessage, SecretDrop, and AgentResult AFTER the two rejected envelopes.
        send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::TextMessage("hello after wake and tag99".to_owned()),
            now,
        )
        .await
        .unwrap();
        send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::SecretDrop(b"valid-secret-drop-value".to_vec()),
            now,
        )
        .await
        .unwrap();
        send_agent_result(
            &client,
            &pen.alice.sk,
            &pen.state,
            bob_pk,
            "wake-test-app/v1",
            "application/json",
            br#"{"status":"ok"}"#,
            now,
        )
        .await
        .unwrap();

        // 5. Run sync_direct_inbox with async-safe WithSubscriber log capture.
        let log_buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let outcome = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now,
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();

        assert_eq!(outcome.fetched, 5);
        assert_eq!(outcome.accepted_wake_configs, 1);
        assert_eq!(outcome.wake_updates.len(), 1);
        assert_eq!(outcome.wake_updates[0].msg_id_hex, hex::encode(wake_msg_id));
        assert_eq!(outcome.wake_updates[0].bot_peer_id, alice_pk.to_hex());
        assert_eq!(outcome.wake_updates[0].config_seq, 1);
        assert_eq!(outcome.wake_updates[0].new_state, WakeBindingState::PendingConsent);
        assert_eq!(
            outcome.wake_updates[0].url_host.as_deref(),
            Some("hooks.wake-canary.example")
        );
        assert!(!outcome.wake_updates[0].path_changed);
        assert!(!outcome.wake_updates[0].is_clear);
        assert_eq!(outcome.rejected, 1);
        assert_eq!(outcome.accepted_text, 1);
        assert_eq!(outcome.accepted_secrets, 1);
        assert_eq!(outcome.accepted_agent_results, 1);
        assert_eq!(outcome.acked, 4);
        // CRITICAL (#5608): WakeConfig MUST NEVER enter outcome.committed (api.sock /v1/events).
        assert_eq!(outcome.committed.len(), 3);

        // Only unknown tag-99 remains un-acked in Bob's queue; WakeConfig + all 3 valid messages
        // were ingested and drained without stalling.
        let remaining_ids: Vec<[u8; POBOX_ID_LEN]> = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(remaining_ids, vec![tag99_msg_id]);

        // Verify 0600 wakes.json was written with PendingConsent and bounded expiry.
        let wakes_path = crate::state::pen_wakes_file_path(pen.bob.store.root_dir(), &gid);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&wakes_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777;
            assert_eq!(mode, 0o600);
        }
        let wakes_file = crate::state::load_pen_wakes_readonly(pen.bob.store.root_dir(), &gid)
            .unwrap();
        let stored_binding = &wakes_file.bindings[&alice_pk.to_hex()];
        assert_eq!(stored_binding.state, WakeBindingState::PendingConsent);
        assert_eq!(stored_binding.last_seen_config_seq, 1);
        assert_eq!(stored_binding.expires_at_unix, Some(now + 86_400));

        // Captured logs must show the tag-99 rejection warning and ZERO canary substrings.
        let captured_logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
        assert!(
            captured_logs.contains("invalid PO Box MailBody tag 99"),
            "expected tag-99 warning in logs: {captured_logs}"
        );

        let wake_canaries = [
            wake_url_canary,
            "wake-canary.example",
            "wake-path-canary-91",
            "wake-q-92",
            wake_auth_canary,
            "wake-test-canary-token-01",
            wake_accept_canary,
            "wake-accept-canary",
            wake_body_canary,
            "wake-body-canary-93",
        ];
        let tag99_canaries = [tag99_canary, "tag99-canary.example", "secret-tag99-token-94"];
        for canary in wake_canaries.iter().chain(tag99_canaries.iter()) {
            assert!(
                !captured_logs.contains(canary),
                "captured tracing logs leaked canary {canary:?}: {captured_logs}"
            );
        }

        // Every non-wakes.json file (inbox.json, sealed_secrets/, agent_results/, replay.json,
        // client_state.json) must contain ZERO wake or tag-99 canaries, and wakes.json must
        // contain ZERO tag-99 canaries.
        let mut state_files = Vec::new();
        collect_all_files_recursive(pen.bob.store.root_dir(), &mut state_files);
        assert!(
            state_files.iter().any(|p| p == &wakes_path),
            "expected wakes.json under Bob's state_dir"
        );
        for file_path in state_files {
            let bytes = fs::read(&file_path).unwrap();
            for canary in tag99_canaries {
                assert!(
                    !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                    "file {} leaked tag-99 canary {canary:?}",
                    file_path.display()
                );
            }
            if file_path != wakes_path {
                for canary in wake_canaries {
                    assert!(
                        !bytes.windows(canary.len()).any(|w| w == canary.as_bytes()),
                        "non-wake file {} leaked wake canary {canary:?}",
                        file_path.display()
                    );
                }
            }
        }

        // 6. Re-delivering the exact same WakeConfig msg_id acks cleanly as Duplicate,
        //    stale seq with a new msg_id stays rejected & un-acked, and Clear wipes secrets.
        let dup_env = {
            let mut p = SignedMailPayload {
                version: POBOX_VERSION,
                group_id: gid,
                msg_id: wake_msg_id,
                sent_at_unix: now,
                sender_pubkey: alice_pk,
                scope: MailScope::Direct {
                    recipient_device_pubkey: bob_pk,
                },
                body: MailBody::WakeConfig(wake_cbor.to_vec()),
                sig: Ed25519Signature([0u8; 64]),
            };
            p.sign(&pen.alice.sk).unwrap();
            seal_direct_mail(&bob_ek, &p).unwrap()
        };
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get_mut(&bob_pk.to_hex())
            .unwrap()
            .clear();
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get_mut(&bob_pk.to_hex())
            .unwrap()
            .push((wake_msg_id, dup_env.to_canonical_cbor().unwrap()));
        // Stale seq=1 with fresh msg_id -> rejected & un-acked.
        let stale_send = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::WakeConfig(wake_cbor.to_vec()),
            now + 5,
        )
        .await
        .unwrap();
        let stale_msg_id = stale_send.accepted_msg_ids[0];
        // Wrong waker binding -> rejected & un-acked.
        let mut wrong_waker_cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: gid,
            bot_device_pubkey: alice_pk,
            waker_device_pubkey: pen._bob_laptop.sk.public_key(),
            config_seq: 2,
            action: WakeAction::Clear,
            sig: Ed25519Signature([0u8; 64]),
        };
        wrong_waker_cfg.sign(&pen.alice.sk).unwrap();
        let wrong_waker_send = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::WakeConfig(wrong_waker_cfg.to_canonical_cbor().unwrap()),
            now + 6,
        )
        .await
        .unwrap();
        let wrong_waker_msg_id = wrong_waker_send.accepted_msg_ids[0];
        // Valid Clear with seq=2 -> applied, wipes secrets, acked.
        let mut clear_cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: gid,
            bot_device_pubkey: alice_pk,
            waker_device_pubkey: bob_pk,
            config_seq: 2,
            action: WakeAction::Clear,
            sig: Ed25519Signature([0u8; 64]),
        };
        clear_cfg.sign(&pen.alice.sk).unwrap();
        send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::WakeConfig(clear_cfg.to_canonical_cbor().unwrap()),
            now + 7,
        )
        .await
        .unwrap();

        let out2 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 10,
        )
        .await
        .unwrap();
        assert_eq!(out2.fetched, 4);
        assert_eq!(out2.duplicates_acked, 1);
        assert_eq!(out2.rejected, 2);
        assert_eq!(out2.accepted_wake_configs, 1);
        assert_eq!(out2.acked, 2);
        assert!(out2.committed.is_empty());
        assert_eq!(out2.wake_updates.len(), 1);
        assert!(out2.wake_updates[0].is_clear);
        assert_eq!(out2.wake_updates[0].new_state, WakeBindingState::Cleared);

        let rem2: Vec<[u8; POBOX_ID_LEN]> = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(rem2, vec![stale_msg_id, wrong_waker_msg_id]);

        let wakes_after =
            crate::state::load_pen_wakes_readonly(pen.bob.store.root_dir(), &gid).unwrap();
        assert_eq!(
            wakes_after.bindings[&alice_pk.to_hex()].state,
            WakeBindingState::Cleared
        );
        assert!(wakes_after.bindings[&alice_pk.to_hex()].secrets.is_none());
        assert_eq!(
            wakes_after.bindings[&alice_pk.to_hex()].last_seen_config_seq,
            2
        );

        // 7. A LocalManual binding for alice blocks incoming peer-published WakeConfig
        //    (rejected, un-acked, and LocalManual binding untouched).
        crate::state::set_local_manual_wake_atomic(
            pen.bob.store.root_dir(),
            &gid,
            &alice_pk,
            crate::state::LocalManualWakeInput {
                secrets: crate::state::WakeHookSecrets {
                    target_url: "https://hooks.local-manual.example/v1/pin".to_owned(),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 25,
                expires_at_unix: None,
            },
            now + 20,
        )
        .unwrap();
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get_mut(&bob_pk.to_hex())
            .unwrap()
            .clear();
        let mut peer_conflict_cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: gid,
            bot_device_pubkey: alice_pk,
            waker_device_pubkey: bob_pk,
            config_seq: 3,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: "https://hooks.conflict.example/v1/secret-conflict-path".to_owned(),
                authorization: Some("Bearer wake-test-canary-token-09".to_owned()),
                accept: None,
                static_body: br#"{"c":1}"#.to_vec(),
                min_interval_secs: 60,
                max_per_day: 100,
                expires_at_unix: Some(now + 86_400),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        peer_conflict_cfg.sign(&pen.alice.sk).unwrap();
        let conflict_send = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::WakeConfig(peer_conflict_cfg.to_canonical_cbor().unwrap()),
            now + 21,
        )
        .await
        .unwrap();
        let conflict_msg_id = conflict_send.accepted_msg_ids[0];
        let out3 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 22,
        )
        .await
        .unwrap();
        assert_eq!(out3.fetched, 1);
        assert_eq!(out3.rejected, 1);
        assert_eq!(out3.accepted_wake_configs, 0);
        assert_eq!(out3.acked, 0);
        assert!(out3.committed.is_empty());
        assert_eq!(
            mock_state
                .lock()
                .unwrap()
                .direct_queues
                .get(&bob_pk.to_hex())
                .unwrap()
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            vec![conflict_msg_id]
        );
        let wakes_final =
            crate::state::load_pen_wakes_readonly(pen.bob.store.root_dir(), &gid).unwrap();
        assert_eq!(
            wakes_final.bindings[&alice_pk.to_hex()].source,
            crate::state::WakeBindingSource::LocalManual
        );
        assert_eq!(
            wakes_final.bindings[&alice_pk.to_hex()]
                .pinned_url_host
                .as_deref(),
            Some("hooks.local-manual.example")
        );

        server.abort();
    }

    #[tokio::test]
    async fn send_direct_outcome_accepted_devices_filters_partial_forged_and_dual_listed_ids() {
        use axum::Router;
        use axum::body::Bytes;
        use axum::extract::Path as AxumPath;
        use axum::http::StatusCode;
        use axum::routing::post;
        use ciborium::Value;
        use hogman_dag::cbor::{
            CborMapBuilder, CborMapReader, cbor_bytes, decode_canonical_value_int_keys,
            encode_canonical_value_int_keys, expect_array, expect_bytes,
        };
        use std::sync::atomic::{AtomicU8, Ordering};

        let now = 1_760_000_000i64;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reg_url = Url::parse(&format!("http://{addr}")).unwrap();
        let pen = build_test_pen(reg_url.clone(), now);
        let bob_desktop_pk = pen.bob.sk.public_key();
        let bob_laptop_pk = pen._bob_laptop.sk.public_key();
        let mode = Arc::new(AtomicU8::new(0));
        let mode_srv = Arc::clone(&mode);

        let app = Router::new().route(
            "/v2/pens/{gid}/pobox/direct",
            post(move |AxumPath(_gid): AxumPath<String>, body: Bytes| {
                let mode = Arc::clone(&mode_srv);
                async move {
                    let val = decode_canonical_value_int_keys(&body).unwrap();
                    let mut r = CborMapReader::new(&val).unwrap();
                    let arr = expect_array(r.take_required(1).unwrap()).unwrap();
                    r.finish().unwrap();

                    let mut envs = Vec::new();
                    for item in arr {
                        let raw = expect_bytes(item).unwrap();
                        envs.push(DirectEnvelope::from_canonical_cbor(raw).unwrap());
                    }

                    let make_rej = |pk: Ed25519PublicKey, msg_id: [u8; POBOX_ID_LEN], reason: &str| {
                        let mut m = CborMapBuilder::new();
                        m.insert(1, cbor_bytes(pk.as_bytes()))
                            .insert(2, cbor_bytes(msg_id))
                            .insert(3, Value::Text(reason.to_owned()));
                        m.build()
                    };

                    let mut accepted = Vec::new();
                    let mut rejected = Vec::new();
                    match mode.load(Ordering::SeqCst) {
                        // Mode 0: Partial acceptance (bob_desktop accepted, bob_laptop rejected).
                        0 => {
                            for env in &envs {
                                if env.recipient_device_pubkey == bob_desktop_pk {
                                    accepted.push(cbor_bytes(env.msg_id));
                                } else {
                                    rejected.push(make_rej(
                                        env.recipient_device_pubkey,
                                        env.msg_id,
                                        "quota_full",
                                    ));
                                }
                            }
                        }
                        // Mode 1: Registry returns forged/unknown msg_id + duplicate accepted ID.
                        1 => {
                            let forged = [0xfe; POBOX_ID_LEN];
                            accepted.push(cbor_bytes(forged));
                            if let Some(first) = envs
                                .iter()
                                .find(|e| e.recipient_device_pubkey == bob_desktop_pk)
                            {
                                accepted.push(cbor_bytes(first.msg_id));
                                accepted.push(cbor_bytes(first.msg_id));
                            }
                        }
                        // Mode 2: Same device appears in BOTH accepted and rejected (fail-closed exclude!).
                        2 => {
                            for env in &envs {
                                accepted.push(cbor_bytes(env.msg_id));
                                if env.recipient_device_pubkey == bob_desktop_pk {
                                    rejected.push(make_rej(
                                        env.recipient_device_pubkey,
                                        env.msg_id,
                                        "contradictory_reject",
                                    ));
                                }
                            }
                        }
                        // Mode 3: All rejected.
                        _ => {
                            for env in &envs {
                                rejected.push(make_rej(
                                    env.recipient_device_pubkey,
                                    env.msg_id,
                                    "all_rejected",
                                ));
                            }
                        }
                    }

                    let mut resp_map = CborMapBuilder::new();
                    resp_map
                        .insert(1, Value::Array(accepted))
                        .insert(2, Value::Array(rejected));
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
                        encode_canonical_value_int_keys(&resp_map.build()).unwrap(),
                    )
                }
            }),
        );

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = RegistryClient::new(reg_url, true).unwrap();

        // Mode 0: partial acceptance -> ONLY bob_desktop in accepted_devices.
        mode.store(0, Ordering::SeqCst);
        let out0 = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Handle("bob".to_owned()),
            MailBody::TextMessage("partial".to_owned()),
            now,
        )
        .await
        .unwrap();
        assert_eq!(out0.target_devices.len(), 2);
        assert_eq!(out0.accepted_devices, vec![bob_desktop_pk]);
        assert_eq!(out0.rejected.len(), 1);
        assert_eq!(out0.rejected[0].recipient_device_pubkey, bob_laptop_pk);

        // Mode 1: forged unknown msg_id ignored and duplicate accepted msg_id deduplicated.
        mode.store(1, Ordering::SeqCst);
        let out1 = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Handle("bob".to_owned()),
            MailBody::TextMessage("forged".to_owned()),
            now + 1,
        )
        .await
        .unwrap();
        assert_eq!(out1.accepted_devices, vec![bob_desktop_pk]);

        // Mode 2: device appearing in BOTH accepted and rejected is excluded fail-closed.
        mode.store(2, Ordering::SeqCst);
        let out2 = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Handle("bob".to_owned()),
            MailBody::TextMessage("both".to_owned()),
            now + 2,
        )
        .await
        .unwrap();
        assert_eq!(out2.accepted_devices, vec![bob_laptop_pk]);

        // Mode 3: all rejected -> accepted_devices empty.
        mode.store(3, Ordering::SeqCst);
        let out3 = send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Handle("bob".to_owned()),
            MailBody::TextMessage("none".to_owned()),
            now + 3,
        )
        .await
        .unwrap();
        assert!(out3.accepted_devices.is_empty());

        server.abort();
    }

    #[tokio::test]
    async fn v0215_send_offer_and_send_decision_writer_guard_ack_after_verify_and_replay() {
        use std::io;
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                BufWriter(Arc::clone(&self.0))
            }
        }

        let now = 1_760_000_000i64;
        let mock_state = Arc::new(Mutex::new(MockPoboxState::default()));
        let (url, server) = spawn_mock_pobox_server(Arc::clone(&mock_state)).await;
        let client = RegistryClient::new(url.clone(), true).unwrap();
        let pen = build_test_pen(url, now);
        let gid = pen.state.group_id();
        let alice_pk = pen.alice.sk.public_key();
        let bob_pk = pen.bob.sk.public_key();
        let bob_ek = pen.bob.kp.public_key().unwrap();

        let offer_canary = b"offer-payload-canary-filename-77";
        let decision_canary = b"decision-payload-canary-token-88";

        // 1. Fail-closed v0.2.15 writer guard: send_direct_message MUST reject SendOffer and
        //    SendDecision for both Handle and Device targets without hitting the registry.
        for body in [
            MailBody::SendOffer(offer_canary.to_vec()),
            MailBody::SendDecision(decision_canary.to_vec()),
        ] {
            let err_handle = send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                RecipientTarget::Handle("bob".to_owned()),
                body.clone(),
                now,
            )
            .await
            .expect_err("v0.2.15 writer guard must reject Handle send for SendOffer/SendDecision");
            assert!(
                err_handle.to_string().contains("v0.2.15"),
                "unexpected writer guard error: {err_handle}"
            );

            let err_dev = send_direct_message(
                &client,
                &pen.alice.sk,
                &pen.state,
                &pen.dir,
                RecipientTarget::Device(bob_pk),
                body,
                now,
            )
            .await
            .expect_err("v0.2.15 writer guard must reject Device send for SendOffer/SendDecision");
            assert!(
                err_dev.to_string().contains("v0.2.15"),
                "unexpected writer guard error: {err_dev}"
            );
        }
        assert!(
            mock_state.lock().unwrap().direct_queues.is_empty(),
            "rejected SendOffer/SendDecision writes must not deliver anything to registry"
        );

        // 2. Inject validly signed SendOffer (tag 6) and SendDecision (tag 7) from active Alice,
        //    plus a SendOffer from revoked Charlie, followed by a valid TextMessage & AgentResult.
        let offer_msg_id = [0x61; POBOX_ID_LEN];
        let mut offer_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: offer_msg_id,
            sent_at_unix: now,
            sender_pubkey: alice_pk,
            scope: MailScope::Direct {
                recipient_device_pubkey: bob_pk,
            },
            body: MailBody::SendOffer(offer_canary.to_vec()),
            sig: Ed25519Signature([0u8; 64]),
        };
        offer_payload.sign(&pen.alice.sk).unwrap();
        let offer_cbor = seal_direct_mail(&bob_ek, &offer_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        let decision_msg_id = [0x71; POBOX_ID_LEN];
        let mut decision_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: decision_msg_id,
            sent_at_unix: now + 1,
            sender_pubkey: alice_pk,
            scope: MailScope::Direct {
                recipient_device_pubkey: bob_pk,
            },
            body: MailBody::SendDecision(decision_canary.to_vec()),
            sig: Ed25519Signature([0u8; 64]),
        };
        decision_payload.sign(&pen.alice.sk).unwrap();
        let decision_cbor = seal_direct_mail(&bob_ek, &decision_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        let revoked_offer_msg_id = [0x62; POBOX_ID_LEN];
        let mut revoked_offer_payload = SignedMailPayload {
            version: POBOX_VERSION,
            group_id: gid,
            msg_id: revoked_offer_msg_id,
            sent_at_unix: now + 2,
            sender_pubkey: pen.charlie_revoked_sk.public_key(),
            scope: MailScope::Direct {
                recipient_device_pubkey: bob_pk,
            },
            body: MailBody::SendOffer(b"revoked-sender-offer".to_vec()),
            sig: Ed25519Signature([0u8; 64]),
        };
        revoked_offer_payload.sign(&pen.charlie_revoked_sk).unwrap();
        let revoked_offer_cbor = seal_direct_mail(&bob_ek, &revoked_offer_payload)
            .unwrap()
            .to_canonical_cbor()
            .unwrap();

        {
            let mut guard = mock_state.lock().unwrap();
            let q = guard.direct_queues.entry(bob_pk.to_hex()).or_default();
            q.push((offer_msg_id, offer_cbor.clone()));
            q.push((decision_msg_id, decision_cbor.clone()));
            q.push((revoked_offer_msg_id, revoked_offer_cbor));
        }

        // Enqueue valid TextMessage and AgentResult AFTER the tag 6/7 envelopes.
        send_direct_message(
            &client,
            &pen.alice.sk,
            &pen.state,
            &pen.dir,
            RecipientTarget::Device(bob_pk),
            MailBody::TextMessage("hello alongside async send".to_owned()),
            now + 3,
        )
        .await
        .unwrap();
        send_agent_result(
            &client,
            &pen.alice.sk,
            &pen.state,
            bob_pk,
            "async-send-compat/v1",
            "application/json",
            br#"{"ok":true}"#,
            now + 4,
        )
        .await
        .unwrap();

        let log_buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&log_buf)))
            .finish();

        let out1 = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 5,
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();

        assert_eq!(out1.fetched, 5);
        assert_eq!(out1.ignored_future_send_envelopes, 2);
        assert_eq!(out1.accepted_text, 1);
        assert_eq!(out1.accepted_agent_results, 1);
        assert_eq!(out1.accepted_secrets, 0);
        assert_eq!(out1.accepted_wake_configs, 0);
        assert_eq!(out1.duplicates_acked, 0);
        assert_eq!(out1.rejected, 1); // revoked Charlie's SendOffer
        assert_eq!(out1.acked, 4); // Alice SendOffer + SendDecision + TextMessage + AgentResult
        assert_eq!(out1.committed.len(), 2); // ONLY TextMessage and AgentResult
        assert!(out1.wake_updates.is_empty());

        // inbox.json contains ONLY the TextMessage.
        let inbox = list_inbox_entries(&pen.bob.store, &gid).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].body_text, "hello alongside async send");
        assert_eq!(inbox[0].kind, InboxKind::DirectText);

        // Only revoked Charlie's SendOffer remains unacked in the mock queue.
        let remaining_ids: Vec<[u8; POBOX_ID_LEN]> = mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get(&bob_pk.to_hex())
            .unwrap()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(remaining_ids, vec![revoked_offer_msg_id]);

        // Logs note the upgrade hint for both envelopes and NEVER leak payload canary bytes.
        let captured_logs = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
        assert!(
            captured_logs.contains("v0.2.16+ async send envelope")
                && captured_logs.contains("SendOffer")
                && captured_logs.contains("SendDecision"),
            "expected sanitized upgrade info logs, got: {captured_logs}"
        );
        for canary in [
            std::str::from_utf8(offer_canary).unwrap(),
            std::str::from_utf8(decision_canary).unwrap(),
            "revoked-sender-offer",
        ] {
            assert!(
                !captured_logs.contains(canary),
                "logs leaked async send canary {canary:?}: {captured_logs}"
            );
        }

        // Zero state files under Bob's state_dir may contain SendOffer/SendDecision canaries.
        let mut state_files = Vec::new();
        collect_all_files_recursive(pen.bob.store.root_dir(), &mut state_files);
        for file_path in state_files {
            let bytes = fs::read(&file_path).unwrap();
            for canary in [offer_canary.as_slice(), decision_canary.as_slice()] {
                assert!(
                    !bytes.windows(canary.len()).any(|w| w == canary),
                    "state file {} leaked async send canary bytes",
                    file_path.display()
                );
            }
        }

        // Clear Charlie's rejected message; next sync fetches 0 (ACKed tag 6/7 do not re-fetch).
        mock_state
            .lock()
            .unwrap()
            .direct_queues
            .get_mut(&bob_pk.to_hex())
            .unwrap()
            .clear();
        let out_empty = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 6,
        )
        .await
        .unwrap();
        assert_eq!(out_empty.fetched, 0);
        assert_eq!(out_empty.ignored_future_send_envelopes, 0);
        assert_eq!(out_empty.acked, 0);

        // 3. Replaying already-ACKed SendOffer and SendDecision is caught cleanly by replay cache.
        {
            let mut guard = mock_state.lock().unwrap();
            let q = guard.direct_queues.entry(bob_pk.to_hex()).or_default();
            q.push((offer_msg_id, offer_cbor));
            q.push((decision_msg_id, decision_cbor));
        }
        let replay_logs = Arc::new(Mutex::new(Vec::new()));
        let replay_subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(SharedBuf(Arc::clone(&replay_logs)))
            .finish();
        let out_replay = sync_direct_inbox(
            &client,
            &pen.bob.store,
            &pen.state,
            &pen.bob.sk,
            &pen.bob.kp,
            now + 7,
        )
        .with_subscriber(replay_subscriber)
        .await
        .unwrap();
        assert_eq!(out_replay.fetched, 2);
        assert_eq!(out_replay.ignored_future_send_envelopes, 0);
        assert_eq!(out_replay.duplicates_acked, 2);
        assert_eq!(out_replay.rejected, 0);
        assert_eq!(out_replay.acked, 2);
        assert!(out_replay.committed.is_empty());
        assert!(
            mock_state
                .lock()
                .unwrap()
                .direct_queues
                .get(&bob_pk.to_hex())
                .unwrap()
                .is_empty()
        );
        assert_eq!(list_inbox_entries(&pen.bob.store, &gid).unwrap().len(), 1);
        let replay_log_text = String::from_utf8(replay_logs.lock().unwrap().clone()).unwrap();
        assert!(
            !replay_log_text.contains("v0.2.16+ async send envelope"),
            "replayed SendOffer/SendDecision should not re-emit first-seen info log: {replay_log_text}"
        );

        server.abort();
    }
}
