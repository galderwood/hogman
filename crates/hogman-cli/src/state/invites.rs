//! Local `0600` pending invite persistence (`PendingInviteRecord`).
//!
//! Stores ONLY `{ bind_key_hex, invite_meta_key_hex, pinned_handle, expires_at_unix }`
//! for Owner-issued invites — NEVER storing `invite_secret`, `fetch_token`, or `submit_token`.
//! Enforces TOCTOU-free `O_NOFOLLOW | O_NONBLOCK` opens, regular-file `fstat` verification,
//! strict `0600` mode (`mode & 0o077 == 0`), bounded reads, and zero-wipe deletion on approval.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use hogman_dag::{BindKey, GroupId, InviteId, normalize_member_handle};

use crate::{CliError, Result};

use super::fs_security::{
    atomic_write_private, ensure_private_dir, wipe_and_remove_private_file,
};
#[cfg(unix)]
use super::fs_security::{unix_o_nofollow, unix_o_nonblock};
use super::storage::ClientStore;

/// Hard upper bound on a single persisted pending invite record JSON file (4 KiB).
const MAX_PENDING_INVITE_FILE_BYTES: usize = 4096;

/// File extension for persisted pending invite records under `<state_dir>/invites/`.
const PENDING_INVITE_SUFFIX: &str = ".invite.json";

/// Registry-blind Owner state persisted `0600` locally for one pending invite until approved.
///
/// Strictly omits `invite_secret`, `fetch_token`, and `submit_token`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PendingInviteRecord {
    pub bind_key: BindKey,
    pub invite_meta_key: [u8; 32],
    pub pinned_handle: Option<String>,
    pub expires_at_unix: i64,
}

impl fmt::Debug for PendingInviteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingInviteRecord")
            .field("bind_key", &"<redacted>")
            .field("invite_meta_key", &"<redacted>")
            .field("pinned_handle", &self.pinned_handle)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl PendingInviteRecord {
    /// Constructs and validates a new [`PendingInviteRecord`].
    pub fn new(
        bind_key: BindKey,
        invite_meta_key: [u8; 32],
        pinned_handle: Option<String>,
        expires_at_unix: i64,
    ) -> Result<Self> {
        let pinned_handle = match pinned_handle {
            Some(raw) => Some(normalize_member_handle(&raw)?),
            None => None,
        };
        if expires_at_unix <= 0 {
            return Err(CliError::Config(
                "PendingInviteRecord expires_at_unix must be positive".to_owned(),
            ));
        }
        Ok(Self {
            bind_key,
            invite_meta_key,
            pinned_handle,
            expires_at_unix,
        })
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PersistedPendingInvite {
    bind_key_hex: String,
    invite_meta_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pinned_handle: Option<String>,
    expires_at_unix: i64,
}

fn decode_fixed_lower_hex_32(raw: &str, field: &str) -> Result<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CliError::Config(format!(
            "corrupt pending invite {field} (expected 64 lowercase hex chars)"
        )));
    }
    let decoded = Zeroizing::new(hex::decode(raw).map_err(|err| {
        CliError::Config(format!("corrupt pending invite {field} hex: {err}"))
    })?);
    let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        CliError::Config(format!(
            "corrupt pending invite {field} length (expected 32 bytes)"
        ))
    })?;
    Ok(arr)
}

pub(super) fn pending_invite_path(
    state_dir: &Path,
    group_id: &GroupId,
    invite_id: &InviteId,
) -> PathBuf {
    state_dir.join("invites").join(format!(
        "{}-{}{PENDING_INVITE_SUFFIX}",
        group_id.to_hex(),
        invite_id.to_hex(),
    ))
}

/// Loads a persisted pending invite record from `path` using TOCTOU-free
/// `O_NOFOLLOW | O_NONBLOCK`, `fstat` regular-file + `0600` mode checks, and bounded read.
fn load_pending_invite_from_path(path: &Path) -> Result<Option<PendingInviteRecord>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CliError::Config(format!(
                "failed opening pending invite {} (O_NOFOLLOW|O_NONBLOCK): {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::Config(format!(
            "refusing non-regular pending invite file {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CliError::Config(format!(
                "refusing pending invite {} with overly permissive mode {:04o} (must have no group/other bits)",
                path.display(),
                mode
            )));
        }
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    file.take((MAX_PENDING_INVITE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PENDING_INVITE_FILE_BYTES {
        return Err(CliError::Config(format!(
            "pending invite file {} exceeds maximum {MAX_PENDING_INVITE_FILE_BYTES} bytes",
            path.display()
        )));
    }

    let mut persisted: PersistedPendingInvite = serde_json::from_slice(&bytes).map_err(|err| {
        CliError::Config(format!(
            "corrupt pending invite JSON {}: {err}",
            path.display()
        ))
    })?;
    let bind_arr = decode_fixed_lower_hex_32(&persisted.bind_key_hex, "bind_key_hex")?;
    let meta_arr =
        decode_fixed_lower_hex_32(&persisted.invite_meta_key_hex, "invite_meta_key_hex")?;

    if let Some(ref pinned) = persisted.pinned_handle {
        let norm = normalize_member_handle(pinned)?;
        if norm != *pinned {
            return Err(CliError::Config(format!(
                "pending invite pinned_handle {pinned:?} is not canonical form {norm:?}"
            )));
        }
    }
    if persisted.expires_at_unix <= 0 {
        return Err(CliError::Config(
            "pending invite expires_at_unix must be positive".to_owned(),
        ));
    }

    Ok(Some(PendingInviteRecord {
        bind_key: BindKey::from_bytes(bind_arr),
        invite_meta_key: meta_arr,
        pinned_handle: persisted.pinned_handle.take(),
        expires_at_unix: persisted.expires_at_unix,
    }))
}

/// Lists all locally persisted `0600` [`PendingInviteRecord`]s for `group_id` inside `state_dir`,
/// sorted deterministically by `(expires_at_unix, invite_id)`.
pub fn list_pending_invites(
    state_dir: &Path,
    group_id: &GroupId,
) -> Result<Vec<(InviteId, PendingInviteRecord)>> {
    let invites_dir = state_dir.join("invites");
    let entries = match std::fs::read_dir(&invites_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CliError::Io(err)),
    };
    let prefix = format!("{}-", group_id.to_hex());
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let Some(rest) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        let Some(inv_hex) = rest.strip_suffix(PENDING_INVITE_SUFFIX) else {
            continue;
        };
        if inv_hex.len() != 32
            || !inv_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            continue;
        }
        let Ok(raw_id) = hex::decode(inv_hex) else {
            continue;
        };
        let Ok(id_arr) = <[u8; 16]>::try_from(raw_id.as_slice()) else {
            continue;
        };
        let invite_id = InviteId::from_bytes(id_arr);
        if let Some(rec) = load_pending_invite_from_path(&entry.path())? {
            out.push((invite_id, rec));
        }
    }
    out.sort_by_key(|(id, rec)| (rec.expires_at_unix, *id));
    Ok(out)
}

impl ClientStore {
    /// Persists a `0600` [`PendingInviteRecord`] for an Owner-created invite so `hogman approve`
    /// can authenticate the invitee's Step-2 submission and decrypt `InviteSubmissionMeta`.
    pub fn save_pending_invite(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
        record: &PendingInviteRecord,
    ) -> Result<()> {
        if record.expires_at_unix <= 0 {
            return Err(CliError::Config(
                "PendingInviteRecord expires_at_unix must be positive".to_owned(),
            ));
        }
        let pinned_handle = match &record.pinned_handle {
            Some(h) => Some(normalize_member_handle(h)?),
            None => None,
        };
        ensure_private_dir(&self.root_dir.join("invites"))?;
        let persisted = PersistedPendingInvite {
            bind_key_hex: hex::encode(record.bind_key.as_bytes()),
            invite_meta_key_hex: hex::encode(record.invite_meta_key),
            pinned_handle,
            expires_at_unix: record.expires_at_unix,
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&persisted).map_err(|err| {
            CliError::Config(format!("failed serializing pending invite record: {err}"))
        })?);
        drop(persisted);
        atomic_write_private(
            &pending_invite_path(&self.root_dir, group_id, invite_id),
            &encoded,
        )
    }

    /// Loads a persisted `0600` [`PendingInviteRecord`] using TOCTOU-free `O_NOFOLLOW | O_NONBLOCK`,
    /// regular-file `fstat`, and `0600` mode enforcement.
    pub fn load_pending_invite(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<Option<PendingInviteRecord>> {
        load_pending_invite_from_path(&pending_invite_path(&self.root_dir, group_id, invite_id))
    }

    /// Zero-wipes and deletes a persisted [`PendingInviteRecord`] immediately after approval.
    pub fn delete_pending_invite(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<()> {
        wipe_and_remove_private_file(&pending_invite_path(&self.root_dir, group_id, invite_id))
    }

    /// Lists all locally persisted `0600` [`PendingInviteRecord`]s for `group_id`.
    pub fn list_pending_invites(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(InviteId, PendingInviteRecord)>> {
        list_pending_invites(&self.root_dir, group_id)
    }

    #[cfg(test)]
    pub(super) fn pending_invite_record_path(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> PathBuf {
        pending_invite_path(&self.root_dir, group_id, invite_id)
    }
}
