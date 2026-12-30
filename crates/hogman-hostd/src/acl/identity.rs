//! GMK-free read-only peer identity projection (`PeerIdentityView`, `PeerIdentityMap`)
//! pushed by the unified `hogman daemon` into embedded `HostdServer`.
//!
//! Security invariants:
//! - `hogman-hostd` NEVER decrypts `DirectorySnapshot` or touches `GMK`.
//! - Every `PeerIdentityView` is re-validated fail-closed inside `hogman-hostd`:
//!   `handle` MUST match `^[a-z0-9][a-z0-9_-]{0,31}$` and `member_id` MUST be non-zero
//!   (`!= [0u8; 16]`).
//! - Entries are strictly filtered against live Layer-0 `AuthorityState::active_devices()`
//!   (respecting `min_sig_alg` and `revoked_pubkeys`) and cleared to empty on freeze,
//!   pending delete, host revocation, stop, fail-closed, or `RotateOwner`.

use std::collections::HashMap;

use hogman_dag::{AuthorityState, Ed25519PublicKey};

/// Maximum byte length of a verified `X-Hogman-Handle` value (`^[a-z0-9][a-z0-9_-]{0,31}$`).
pub const PEER_HANDLE_MAX_LEN: usize = 32;

/// Returns `true` iff `handle` strictly matches `^[a-z0-9][a-z0-9_-]{0,31}$`.
pub fn is_valid_peer_handle(handle: &str) -> bool {
    let bytes = handle.as_bytes();
    if bytes.is_empty() || bytes.len() > PEER_HANDLE_MAX_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Read-only peer identity projection pushed by unified `hogman daemon`.
///
/// Populated ONLY when the pen's verified `DirectorySnapshot` has Phase-B format active
/// (`is_phase_b_identity_active() == true`). Never constructed from untrusted network inputs
/// or inside standalone/sealed `hogman-hostd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentityView {
    /// Canonical lowercase handle (`^[a-z0-9][a-z0-9_-]{0,31}$`).
    pub handle: String,
    /// Non-zero 128-bit stable pen-scoped person identifier (`!= [0u8; 16]`).
    pub member_id: [u8; 16],
}

impl PeerIdentityView {
    /// Returns `true` iff both `handle` and `member_id` satisfy fail-closed validation rules.
    pub fn is_valid(&self) -> bool {
        is_valid_peer_handle(&self.handle) && self.member_id != [0u8; 16]
    }

    /// Formats `member_id` as a 32-character lowercase hex string.
    pub fn member_id_hex(&self) -> String {
        hex::encode(self.member_id)
    }
}

/// Read-only map from active Layer-0 device `Ed25519PublicKey` to verified [`PeerIdentityView`].
pub type PeerIdentityMap = HashMap<Ed25519PublicKey, PeerIdentityView>;

/// Filters `raw` strictly against live verified Layer-0 `state` and re-validates every entry
/// fail-closed. Returns an empty map if the pen is frozen or pending deletion.
pub(crate) fn filter_peer_identities_for_state(
    state: &AuthorityState,
    raw: PeerIdentityMap,
) -> PeerIdentityMap {
    if state.is_frozen() || state.is_pending_delete() {
        return HashMap::new();
    }
    let min_sig_alg = state.min_sig_alg();
    let active = state.active_devices();
    let revoked = state.revoked_pubkeys();
    raw.into_iter()
        .filter(|(pk, view)| {
            !revoked.contains(pk)
                && active
                    .get(pk)
                    .is_some_and(|dev| dev.key_alg >= min_sig_alg)
                && view.is_valid()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_peer_handle_strictly() {
        assert!(is_valid_peer_handle("a"));
        assert!(is_valid_peer_handle("alice"));
        assert!(is_valid_peer_handle("alice_01-dev"));
        assert!(is_valid_peer_handle(&"a".repeat(32)));

        assert!(!is_valid_peer_handle(""));
        assert!(!is_valid_peer_handle(&"a".repeat(33)));
        assert!(!is_valid_peer_handle("Alice"));
        assert!(!is_valid_peer_handle("-alice"));
        assert!(!is_valid_peer_handle("_alice"));
        assert!(!is_valid_peer_handle("alice.bob"));
        assert!(!is_valid_peer_handle("alice\r\nbob"));
        assert!(!is_valid_peer_handle("@alice"));
    }

    #[test]
    fn peer_identity_view_rejects_zero_member_id_and_bad_handle() {
        let valid = PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: [0x11; 16],
        };
        assert!(valid.is_valid());
        assert_eq!(valid.member_id_hex(), "11".repeat(16));

        let zero_mid = PeerIdentityView {
            handle: "alice".to_owned(),
            member_id: [0u8; 16],
        };
        assert!(!zero_mid.is_valid());

        let bad_handle = PeerIdentityView {
            handle: "Alice!".to_owned(),
            member_id: [0x22; 16],
        };
        assert!(!bad_handle.is_valid());
    }
}
