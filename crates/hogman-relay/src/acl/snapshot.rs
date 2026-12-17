//! Ed25519-signed on-disk ACL snapshot persistence (`save_signed_snapshot` / `load_verified_snapshot`).

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{AclEntry, AclTable, AclUpdate};
use crate::{PlanTier, RelayError, Result};

/// Domain separation prefix for Ed25519-signed on-disk ACL snapshots.
const ACL_SNAPSHOT_DOMAIN: &[u8] = b"hogman-relay-acl-snapshot-v1";

#[derive(Debug, Serialize, Deserialize)]
struct SignedSnapshotFile {
    version: u8,
    seq: u64,
    entries: Vec<AclEntry>,
    signature_hex: String,
}

fn snapshot_signing_digest(seq: u64, entries: &[AclEntry]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ACL_SNAPSHOT_DOMAIN);
    hasher.update(&seq.to_be_bytes());
    hasher.update(&(entries.len() as u64).to_be_bytes());
    for entry in entries {
        hasher.update(entry.peer_id_hex.as_bytes());
        hasher.update(b":");
        hasher.update(entry.group_id_hex.as_bytes());
        hasher.update(b":");
        hasher.update(match entry.tier {
            PlanTier::Free => b"free",
            PlanTier::Paid => b"paid",
        });
        hasher.update(if entry.active { b":1\n" } else { b":0\n" });
    }
    *hasher.finalize().as_bytes()
}

/// Atomically persists an Ed25519-signed ACL snapshot to `path`.
pub fn save_signed_snapshot(path: &Path, table: &AclTable, signing_key: &SigningKey) -> Result<()> {
    let mut entries: Vec<AclEntry> = table
        .peers
        .iter()
        .map(|(peer_id, acl)| AclEntry::from_raw(*peer_id, acl.group_id, acl.tier, acl.active))
        .collect();
    // Canonical deterministic ordering by peer_id_hex for stable signing digest.
    entries.sort_by(|a, b| a.peer_id_hex.cmp(&b.peer_id_hex));

    let digest = snapshot_signing_digest(table.seq, &entries);
    let sig: Signature = signing_key.sign(&digest);

    let file_obj = SignedSnapshotFile {
        version: 1,
        seq: table.seq,
        entries,
        signature_hex: hex::encode(sig.to_bytes()),
    };

    let json = serde_json::to_vec(&file_obj)
        .map_err(|err| RelayError::Acl(format!("serialize snapshot failed: {err}")))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(&json)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Loads and strictly verifies (`verify_strict`) an Ed25519-signed ACL snapshot from `path`.
pub fn load_verified_snapshot(path: &Path, verifying_key: &VerifyingKey) -> Result<AclUpdate> {
    let bytes = std::fs::read(path)?;
    let parsed: SignedSnapshotFile = serde_json::from_slice(&bytes)
        .map_err(|err| RelayError::Acl(format!("parse signed snapshot failed: {err}")))?;
    if parsed.version != 1 {
        return Err(RelayError::Acl(format!(
            "unsupported ACL snapshot version {}",
            parsed.version
        )));
    }
    let sig_bytes = hex::decode(&parsed.signature_hex)
        .map_err(|err| RelayError::Acl(format!("invalid snapshot signature hex: {err}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| RelayError::Acl("snapshot signature must be 64 bytes".to_string()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let digest = snapshot_signing_digest(parsed.seq, &parsed.entries);
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|err| RelayError::Acl(format!("ACL snapshot signature verification failed: {err}")))?;

    Ok(AclUpdate::Snapshot {
        seq: parsed.seq,
        entries: parsed.entries,
    })
}
