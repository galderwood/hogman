use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use hogman_dag::{
    AuthorityState, CanonicalCbor, CheckpointBlob, Ed25519PublicKey, EntryHash, GrantId, LogOp,
    SigAlg, SignedLogEntry, WrapAlg,
};
use serde::{Deserialize, Serialize};

use super::pin::{
    AUTHORITY_PIN_VERSION, AuthorityPinRecord, atomic_write_private_file,
    authority_pin_path_for_log, load_authority_pin_file, merge_pin_record, serialize_authority_pin,
    verify_state_against_pin,
};
use crate::{HostdError, Result};

/// Monotonic nonce for atomic temporary persistence files.
pub(super) static PERSIST_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Hard upper bound on persisted authority log files read from disk (`32 MiB`).
pub const MAX_AUTHORITY_LOG_FILE_BYTES: u64 = 32 * 1024 * 1024;

const fn default_persisted_min_owner_epoch() -> u64 {
    1
}

/// Persisted Layer-0 authority log snapshot stored at `config.authority_log_path`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedAuthorityLog {
    pub entries_cbor_hex: Vec<String>,
    #[serde(default)]
    pub checkpoints_cbor_hex: BTreeMap<u64, String>,
    /// Pinned Genesis entry hash (`#4322 #1`, `#4324 #2b`) verified fail-closed on reload.
    #[serde(default)]
    pub pinned_genesis_hash: Option<EntryHash>,
    /// Pinned Genesis `pk_owner` (`#4322 #1`, `#4324 #2b`) verified fail-closed on reload.
    #[serde(default)]
    pub pinned_pk_owner: Option<Ed25519PublicKey>,
    /// Monotonic high-water `owner_epoch` floor (`>= 1`, never lowered, `#4324 #3`).
    #[serde(default = "default_persisted_min_owner_epoch")]
    pub min_owner_epoch: u64,
    /// Cumulative rolling BLAKE3 prefix commitment at the persisted head entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_chain_hash: Option<EntryHash>,
    /// Monotonic high-water `owner_epoch` observed on a verified `FreshnessAttestation` (`M1`).
    #[serde(default)]
    pub max_attestation_owner_epoch: u64,
    /// Monotonic high-water `recovery_epoch` observed on a verified `FreshnessAttestation` (`M1`).
    #[serde(default)]
    pub max_attestation_recovery_epoch: u64,
    /// Monotonic minimum signature algorithm floor observed across this pen's history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sig_alg: Option<SigAlg>,
    /// Monotonic minimum wrap algorithm floor observed across this pen's history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_wrap_alg: Option<WrapAlg>,
    /// Revoked device public keys observed at head_seq within min_owner_epoch.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_pubkeys: BTreeSet<Ed25519PublicKey>,
    /// Revoked CertGrant IDs observed at head_seq within min_owner_epoch.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_grants: BTreeSet<GrantId>,
}

/// Loads a verified [`AuthorityState`], retained checkpoint blobs, and the effective
/// monotonic `min_owner_epoch` floor from disk, ALWAYS enforcing
/// `verify_genesis_and_epoch_pin(expected_genesis_hash, expected_genesis_pk_owner, effective_min_owner_epoch)`
/// and `from_spine_and_checkpoint_with_pin` fail-closed against fake-pen Genesis swaps
/// and retired-owner epoch downgrades (`#4324 #2b, #3`).
pub fn load_authority_log_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<(AuthorityState, BTreeMap<u64, CheckpointBlob>, u64)> {
    if min_owner_epoch < 1 {
        return Err(HostdError::Config(
            "min_owner_epoch must be >= 1".to_owned(),
        ));
    }
    if *expected_genesis_hash == EntryHash::ZERO {
        return Err(HostdError::Config(
            "expected_genesis_hash pin must be non-zero".to_owned(),
        ));
    }
    expected_genesis_pk_owner
        .validate()
        .map_err(|err| HostdError::Config(format!("invalid expected_genesis_pk_owner: {err}")))?;

    let existing_pin = load_authority_pin_file(path)?;
    if let Some(ref pin) = existing_pin
        && (pin.pinned_genesis_hash != *expected_genesis_hash
            || pin.pinned_pk_owner != *expected_genesis_pk_owner)
    {
        return Err(HostdError::Forbidden(format!(
            "companion authority pin for {} does not match configured Genesis pin",
            path.display()
        )));
    }

    let raw = read_regular_authority_log_file(path)?;
    let persisted: PersistedAuthorityLog = serde_json::from_str(&raw).map_err(|err| {
        HostdError::Config(format!(
            "failed to parse authority log {}: {err}",
            path.display()
        ))
    })?;

    if persisted.entries_cbor_hex.is_empty() {
        return Err(HostdError::Config(format!(
            "authority log {} is empty (missing Genesis entry)",
            path.display()
        )));
    }
    if persisted.min_owner_epoch < 1 {
        return Err(HostdError::Config(format!(
            "authority log {} has invalid min_owner_epoch 0",
            path.display()
        )));
    }
    match (persisted.pinned_genesis_hash, persisted.pinned_pk_owner) {
        (Some(hash), Some(pk)) => {
            if hash != *expected_genesis_hash || pk != *expected_genesis_pk_owner {
                return Err(HostdError::Forbidden(format!(
                    "authority log {} persisted Genesis pin does not match configured pin",
                    path.display()
                )));
            }
        }
        _ => {
            return Err(HostdError::Config(format!(
                "authority log {} is missing mandatory Genesis pin metadata",
                path.display()
            )));
        }
    }

    let pin_min_epoch = existing_pin.as_ref().map_or(1, |p| p.min_owner_epoch);
    let effective_min_owner_epoch = min_owner_epoch
        .max(persisted.min_owner_epoch)
        .max(pin_min_epoch);

    let mut decoded_entries = Vec::with_capacity(persisted.entries_cbor_hex.len());
    for entry_hex in &persisted.entries_cbor_hex {
        let entry_bytes = hex::decode(entry_hex)
            .map_err(|err| HostdError::Config(format!("invalid authority log entry hex: {err}")))?;
        decoded_entries.push(SignedLogEntry::from_canonical_cbor(&entry_bytes)?);
    }

    let mut checkpoints = BTreeMap::new();
    for (&seq, bhex) in &persisted.checkpoints_cbor_hex {
        let bbytes = hex::decode(bhex).map_err(|err| {
            HostdError::Config(format!("invalid checkpoint blob hex at seq {seq}: {err}"))
        })?;
        checkpoints.insert(seq, CheckpointBlob::from_canonical_cbor(&bbytes)?);
    }

    let state = reconstruct_authority_state_with_pin(
        decoded_entries,
        &checkpoints,
        expected_genesis_hash,
        expected_genesis_pk_owner,
        effective_min_owner_epoch,
        &path.display().to_string(),
    )?;
    if let Some(ref pin) = existing_pin {
        verify_state_against_pin(&state, pin)?;
    }

    let observed_min_owner_epoch = effective_min_owner_epoch.max(state.owner_epoch());
    Ok((state, checkpoints, observed_min_owner_epoch))
}

fn read_regular_authority_log_file(path: &Path) -> Result<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        HostdError::Config(format!(
            "failed to read authority log {}: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat authority log {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "authority log path {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(HostdError::Config(format!(
                "authority log {} has unsafe permissions {:04o}; require owner-only regular file (0600 or 0400)",
                path.display(),
                mode
            )));
        }
        let expected_uid = crate::config::current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(HostdError::Config(format!(
                "authority log {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
    }
    let limit = MAX_AUTHORITY_LOG_FILE_BYTES.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Config(format!(
            "failed to read authority log {}: {err}",
            path.display()
        ))
    })?;
    if (bytes.len() as u64) > MAX_AUTHORITY_LOG_FILE_BYTES {
        return Err(HostdError::Config(format!(
            "authority log {} exceeds maximum allowed size of {MAX_AUTHORITY_LOG_FILE_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes).map_err(|err| {
        HostdError::Config(format!(
            "authority log {} is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Reconstructs and verifies an [`AuthorityState`] from either a contiguous Layer-0 log
/// (`seq = 1..=N`) or a compacted spine + checkpoint + tail sequence, enforcing the
/// mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin
/// fail-closed.
pub(super) fn reconstruct_authority_state_with_pin(
    decoded_entries: Vec<SignedLogEntry>,
    checkpoints: &BTreeMap<u64, CheckpointBlob>,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
    source_label: &str,
) -> Result<AuthorityState> {
    if decoded_entries.is_empty() {
        return Err(HostdError::Config(format!(
            "authority log {source_label} is empty (missing Genesis entry)"
        )));
    }
    if min_owner_epoch < 1 {
        return Err(HostdError::Config(
            "min_owner_epoch must be >= 1".to_owned(),
        ));
    }

    let is_contiguous = decoded_entries
        .iter()
        .enumerate()
        .all(|(idx, e)| e.body.seq == (idx as u64) + 1);
    let has_all_contiguous_checkpoints = is_contiguous
        && decoded_entries
            .iter()
            .filter(|e| matches!(e.body.op, LogOp::EmitCheckpoint(_)))
            .all(|e| checkpoints.contains_key(&e.body.seq));

    if has_all_contiguous_checkpoints {
        let mut iter = decoded_entries.into_iter();
        let genesis = iter.next().expect("checked non-empty");
        let mut state = AuthorityState::from_genesis(genesis)?;
        state.verify_genesis_and_epoch_pin(expected_genesis_hash, expected_genesis_pk_owner, 1)?;
        for entry in iter {
            let blob = checkpoints.get(&entry.body.seq).cloned();
            state.apply_entry(entry, blob)?;
        }
        state.verify_genesis_and_epoch_pin(
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch,
        )?;
        Ok(state)
    } else {
        // Compacted spine + checkpoint + tail layout: enforce Genesis pin and min_owner_epoch
        // directly inside `AuthorityState::from_spine_and_checkpoint_with_pin` (#4324 #3).
        let cp_idx = decoded_entries
            .iter()
            .enumerate()
            .skip(1)
            .rfind(|(_, e)| {
                matches!(e.body.op, LogOp::EmitCheckpoint(_))
                    && checkpoints.contains_key(&e.body.seq)
            })
            .map(|(idx, _)| idx)
            .ok_or_else(|| {
                HostdError::Config(format!(
                    "compacted authority log {source_label} missing checkpoint entry/blob"
                ))
            })?;
        let spine_entries: Vec<SignedLogEntry> = decoded_entries[..cp_idx]
            .iter()
            .filter(|e| {
                e.body.seq == 1
                    || matches!(
                        e.body.op,
                        LogOp::RotateOwner(_) | LogOp::RotateRecoveryKey(_)
                    )
            })
            .cloned()
            .collect();
        let cp_entry = &decoded_entries[cp_idx];
        let cp_blob = checkpoints.get(&cp_entry.body.seq).ok_or_else(|| {
            HostdError::Config(format!(
                "missing checkpoint blob for seq {}",
                cp_entry.body.seq
            ))
        })?;
        let tail_entries: Vec<(SignedLogEntry, Option<CheckpointBlob>)> = decoded_entries
            [cp_idx + 1..]
            .iter()
            .cloned()
            .map(|e| {
                let b = checkpoints.get(&e.body.seq).cloned();
                (e, b)
            })
            .collect();
        Ok(AuthorityState::from_spine_and_checkpoint_with_pin(
            &spine_entries,
            Some(cp_entry),
            Some(cp_blob),
            expected_genesis_hash,
            expected_genesis_pk_owner,
            min_owner_epoch,
            &tail_entries,
        )?)
    }
}

/// Loads a verified [`AuthorityState`] and effective monotonic `min_owner_epoch` from `path`
/// under a mandatory `(expected_genesis_hash, expected_genesis_pk_owner, min_owner_epoch)` pin.
pub fn load_authority_state_from_file_with_pin(
    path: &Path,
    expected_genesis_hash: &EntryHash,
    expected_genesis_pk_owner: &Ed25519PublicKey,
    min_owner_epoch: u64,
) -> Result<(AuthorityState, u64)> {
    load_authority_log_from_file_with_pin(
        path,
        expected_genesis_hash,
        expected_genesis_pk_owner,
        min_owner_epoch,
    )
    .map(|(state, _, observed_min_owner_epoch)| (state, observed_min_owner_epoch))
}

/// Builds a serializable [`PersistedAuthorityLog`] snapshot from `state`, any retained
/// checkpoint blobs, and the monotonic `min_owner_epoch` high-water floor.
pub(super) fn build_persisted_authority_log(
    state: &AuthorityState,
    extra_checkpoints: &BTreeMap<u64, CheckpointBlob>,
    min_owner_epoch: u64,
) -> Result<PersistedAuthorityLog> {
    let mut entries_cbor_hex = Vec::new();
    let mut checkpoints_cbor_hex = BTreeMap::new();
    let latest_cp = state.checkpoint();

    for seq in 1..=state.head_seq() {
        let Some(entry) = state.entry(seq) else {
            continue;
        };
        entries_cbor_hex.push(hex::encode(entry.to_canonical_cbor()?));
        if matches!(entry.body.op, LogOp::EmitCheckpoint(_)) {
            let blob_opt = latest_cp
                .filter(|cp| cp.blob.seq == seq)
                .map(|cp| &cp.blob)
                .or_else(|| extra_checkpoints.get(&seq));
            if let Some(blob) = blob_opt {
                checkpoints_cbor_hex.insert(seq, hex::encode(blob.to_canonical_cbor()?));
            }
        }
    }

    let att = state.latest_freshness_attestation();
    Ok(PersistedAuthorityLog {
        entries_cbor_hex,
        checkpoints_cbor_hex,
        pinned_genesis_hash: Some(state.genesis_hash()),
        pinned_pk_owner: Some(state.genesis_pk_owner()),
        min_owner_epoch: min_owner_epoch.max(state.owner_epoch()).max(1),
        prefix_chain_hash: Some(state.prefix_chain_hash()),
        max_attestation_owner_epoch: att.owner_epoch.max(state.owner_epoch()),
        max_attestation_recovery_epoch: att.recovery_epoch.max(state.recovery_epoch()),
        min_sig_alg: Some(state.min_sig_alg()),
        min_wrap_alg: Some(state.min_wrap_alg()),
        revoked_pubkeys: state.revoked_pubkeys().clone(),
        revoked_grants: state.revoked_grants().clone(),
    })
}

fn extract_pin_record(persisted: &PersistedAuthorityLog) -> Result<AuthorityPinRecord> {
    let (Some(pinned_genesis_hash), Some(pinned_pk_owner)) =
        (persisted.pinned_genesis_hash, persisted.pinned_pk_owner)
    else {
        return Err(HostdError::Config(
            "persisted authority log is missing mandatory Genesis pin metadata".to_owned(),
        ));
    };
    let last_hex = persisted.entries_cbor_hex.last().ok_or_else(|| {
        HostdError::Config("persisted authority log is empty (missing Genesis entry)".to_owned())
    })?;
    let last_bytes = hex::decode(last_hex).map_err(|err| {
        HostdError::Config(format!("invalid head authority log entry hex: {err}"))
    })?;
    let head_entry = SignedLogEntry::from_canonical_cbor(&last_bytes)?;
    let head_hash = head_entry.entry_hash()?;
    let min_owner_epoch = persisted
        .min_owner_epoch
        .max(head_entry.body.owner_epoch)
        .max(1);
    let candidate = AuthorityPinRecord {
        version: AUTHORITY_PIN_VERSION,
        group_id: head_entry.body.group_id,
        pinned_genesis_hash,
        pinned_pk_owner,
        min_owner_epoch,
        head_seq: head_entry.body.seq,
        head_hash,
        head_is_checkpoint: matches!(head_entry.body.op, LogOp::EmitCheckpoint(_)),
        prefix_chain_hash: persisted.prefix_chain_hash,
        max_attestation_owner_epoch: persisted.max_attestation_owner_epoch.max(min_owner_epoch),
        max_attestation_recovery_epoch: persisted
            .max_attestation_recovery_epoch
            .max(head_entry.body.recovery_epoch)
            .max(1),
        min_sig_alg: persisted.min_sig_alg,
        min_wrap_alg: persisted.min_wrap_alg,
        revoked_pubkeys: persisted.revoked_pubkeys.clone(),
        revoked_grants: persisted.revoked_grants.clone(),
    };
    candidate.validate()?;
    Ok(candidate)
}

/// Atomically persists a [`PersistedAuthorityLog`] via `write-temp + fsync + rename`
/// with strict `0600` file permissions on Unix AND atomically updates the sibling
/// companion pin file (`<filename>.pin.json`) with monotonic `min_owner_epoch` and
/// latest `(head_seq, head_hash)`.
pub fn save_authority_log_atomic(path: &Path, persisted: &PersistedAuthorityLog) -> Result<()> {
    let candidate_pin = extract_pin_record(persisted)?;
    let existing_pin = load_authority_pin_file(path)?;
    let merged_pin = merge_pin_record(existing_pin.as_ref(), candidate_pin)?;

    let mut persisted_to_write = persisted.clone();
    persisted_to_write.min_owner_epoch = merged_pin.min_owner_epoch;

    let log_bytes = serde_json::to_vec_pretty(&persisted_to_write).map_err(|err| {
        HostdError::Protocol(format!(
            "failed to serialize persisted authority log: {err}"
        ))
    })?;
    if (log_bytes.len() as u64) > MAX_AUTHORITY_LOG_FILE_BYTES {
        return Err(HostdError::Config(format!(
            "serialized authority log ({} bytes) exceeds maximum allowed size of {MAX_AUTHORITY_LOG_FILE_BYTES} bytes",
            log_bytes.len()
        )));
    }
    // Validate and serialize BOTH the authority log and the companion pin BEFORE performing
    // the first atomic rename so disk state can never advance the log while failing to write
    // the companion pin (`Sec P2-3`).
    let pin_bytes = serialize_authority_pin(&merged_pin)?;
    let pin_path = authority_pin_path_for_log(path);

    // Crash-consistency order: persist the log first, then advance the companion pin.
    // If the process crashes between the two renames, the new log still extends the
    // previous pin cleanly (same-epoch higher seq or higher owner_epoch).
    atomic_write_private_file(path, &log_bytes)?;
    atomic_write_private_file(&pin_path, &pin_bytes)?;
    Ok(())
}

/// Atomically writes `state` to `path` (`write-temp + fsync + rename`, `0600` on Unix).
pub fn save_authority_state_to_file(path: &Path, state: &AuthorityState) -> Result<()> {
    save_authority_state_with_min_epoch(path, state, state.owner_epoch().max(1))
}

/// Atomically writes `state` to `path` preserving an explicit monotonic `min_owner_epoch`
/// floor (`>= state.owner_epoch()`, `>= 1`).
pub fn save_authority_state_with_min_epoch(
    path: &Path,
    state: &AuthorityState,
    min_owner_epoch: u64,
) -> Result<()> {
    let persisted = build_persisted_authority_log(state, &BTreeMap::new(), min_owner_epoch)?;
    save_authority_log_atomic(path, &persisted)
}
