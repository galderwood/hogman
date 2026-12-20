//! Layer-0 identity binding, MLS signer wrapper, fail-closed pen membership
//! verification, and target/sender formatting for Hogman `COMMS`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    AuthorityState, ED25519_PK_LEN, Ed25519PublicKey, Ed25519SecretKey, GROUP_ID_LEN, GroupId,
    SubPenId, normalize_member_handle,
};
use openmls::prelude::{
    BasicCredential, Credential, CredentialType, CredentialWithKey, SignaturePublicKey,
};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use subtle::ConstantTimeEq;

use crate::{COMMS_CREDENTIAL_LEN, COMMS_CREDENTIAL_VERSION, CommsError, Result};

/// Maximum ASCII byte length of a validated `COMMS` room name.
const MAX_ROOM_NAME_LEN: usize = 32;

/// Canonical Layer-0 MLS credential payload binding `(group_id, device_pubkey)`.
///
/// Binary layout (fixed 65 bytes):
/// `[COMMS_CREDENTIAL_VERSION(1) || group_id(32) || device_pubkey(32)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommsCredential {
    pub group_id: GroupId,
    pub device_pubkey: Ed25519PublicKey,
}

impl CommsCredential {
    /// Encodes this credential into its canonical 65-byte representation.
    pub fn encode(&self) -> [u8; COMMS_CREDENTIAL_LEN] {
        let mut out = [0u8; COMMS_CREDENTIAL_LEN];
        out[0] = COMMS_CREDENTIAL_VERSION;
        out[1..1 + GROUP_ID_LEN].copy_from_slice(self.group_id.as_bytes());
        out[1 + GROUP_ID_LEN..COMMS_CREDENTIAL_LEN].copy_from_slice(self.device_pubkey.as_bytes());
        out
    }

    /// Strictly decodes a 65-byte canonical credential, rejecting bad lengths,
    /// unknown version bytes, and invalid or weak Ed25519 public keys.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COMMS_CREDENTIAL_LEN {
            return Err(CommsError::InvalidCredential(format!(
                "expected {COMMS_CREDENTIAL_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes[0] != COMMS_CREDENTIAL_VERSION {
            return Err(CommsError::InvalidCredential(format!(
                "unsupported credential version {}; expected {COMMS_CREDENTIAL_VERSION}",
                bytes[0]
            )));
        }
        let group_id_bytes: [u8; GROUP_ID_LEN] = bytes[1..1 + GROUP_ID_LEN]
            .try_into()
            .expect("slice length verified above");
        let pk_bytes: [u8; ED25519_PK_LEN] = bytes[1 + GROUP_ID_LEN..COMMS_CREDENTIAL_LEN]
            .try_into()
            .expect("slice length verified above");
        let device_pubkey = Ed25519PublicKey::from_bytes(pk_bytes);
        device_pubkey.validate()?;
        Ok(Self {
            group_id: GroupId::from_bytes(group_id_bytes),
            device_pubkey,
        })
    }

    /// Wraps this canonical credential in an OpenMLS [`BasicCredential`].
    pub fn to_openmls_credential(&self) -> BasicCredential {
        BasicCredential::new(self.encode().to_vec())
    }

    /// Decodes an OpenMLS [`Credential`], failing closed on any non-`Basic`
    /// credential type or malformed payload.
    pub fn from_openmls_credential(cred: &Credential) -> Result<Self> {
        if cred.credential_type() != CredentialType::Basic {
            return Err(CommsError::InvalidCredential(format!(
                "unsupported OpenMLS credential type: {:?}",
                cred.credential_type()
            )));
        }
        Self::decode(cred.serialized_content())
    }
}

/// OpenMLS [`Signer`] backed directly by a device's Layer-0 Ed25519 transport
/// signing key and bound to its [`CommsCredential`].
///
/// Reusing the device's transport Ed25519 key as the MLS signing key avoids
/// cross-protocol signature collisions because RFC 9420 `SignContent` prefixes
/// every MLS signature with `"MLS 1.0 ..."` domain separation. A future
/// DAG-certified MLS subkey could replace direct key reuse if desired.
pub struct Layer0DeviceSigner {
    group_id: GroupId,
    sk_transport: Ed25519SecretKey,
    credential: CommsCredential,
}

impl fmt::Debug for Layer0DeviceSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Layer0DeviceSigner")
            .field("group_id", &self.group_id)
            .field("credential", &self.credential)
            .field("sk_transport", &"[REDACTED]")
            .finish()
    }
}

impl Layer0DeviceSigner {
    /// Creates a new signer binding `sk_transport` to `group_id`.
    pub fn new(group_id: GroupId, sk_transport: Ed25519SecretKey) -> Self {
        let device_pubkey = sk_transport.public_key();
        let credential = CommsCredential {
            group_id,
            device_pubkey,
        };
        Self {
            group_id,
            sk_transport,
            credential,
        }
    }

    /// Returns the pen `GroupId` bound to this signer.
    #[inline]
    pub fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Returns the Ed25519 device public key for this signer.
    #[inline]
    pub fn device_pubkey(&self) -> Ed25519PublicKey {
        self.credential.device_pubkey
    }

    /// Returns the canonical [`CommsCredential`] for this signer.
    #[inline]
    pub fn credential(&self) -> CommsCredential {
        self.credential
    }

    /// Returns a reference to the underlying Layer-0 transport secret key.
    #[inline]
    pub fn sk_transport(&self) -> &Ed25519SecretKey {
        &self.sk_transport
    }

    /// Returns an OpenMLS [`CredentialWithKey`] binding the encoded
    /// [`CommsCredential`] to this signer's Ed25519 public key.
    pub fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: self.credential.to_openmls_credential().into(),
            signature_key: SignaturePublicKey::from(self.device_pubkey().as_bytes().to_vec()),
        }
    }
}

impl Signer for Layer0DeviceSigner {
    fn sign(&self, payload: &[u8]) -> std::result::Result<Vec<u8>, SignerError> {
        Ok(self.sk_transport.sign(payload).as_bytes().to_vec())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Canonicalized pair of distinct, strictly validated member handles for a
/// direct-message room scope (`member_a < member_b`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirectMessageScope {
    member_a: String,
    member_b: String,
}

impl DirectMessageScope {
    pub fn member_a(&self) -> &str {
        &self.member_a
    }

    pub fn member_b(&self) -> &str {
        &self.member_b
    }
}

/// Authorization scope of a `COMMS` MLS room.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RoomScope {
    PenWide,
    SubPen(SubPenId),
    DirectMessage(DirectMessageScope),
}

impl RoomScope {
    /// Constructs a canonicalized `DirectMessage` scope binding two distinct,
    /// strictly validated, normalized member handles in sorted order.
    pub fn direct_message(handle_a: &str, handle_b: &str) -> Result<Self> {
        let a = validate_strict_handle(handle_a)?;
        let b = validate_strict_handle(handle_b)?;
        if a == b {
            return Err(CommsError::InvalidTarget(
                "direct message participants must be distinct handles".to_owned(),
            ));
        }
        let (member_a, member_b) = if a < b { (a, b) } else { (b, a) };
        Ok(Self::DirectMessage(DirectMessageScope {
            member_a,
            member_b,
        }))
    }
}

/// Encodes a [`RoomScope`] canonically with domain tags for key derivation and
/// persistence binding.
pub fn encode_room_scope(scope: &RoomScope) -> Result<Vec<u8>> {
    match scope {
        RoomScope::PenWide => Ok(vec![0x01]),
        RoomScope::SubPen(sp_id) => {
            let mut out = Vec::with_capacity(1 + sp_id.as_bytes().len());
            out.push(0x02);
            out.extend_from_slice(sp_id.as_bytes());
            Ok(out)
        }
        RoomScope::DirectMessage(dm) => {
            let member_a = dm.member_a();
            let member_b = dm.member_b();
            let a_len = u16::try_from(member_a.len()).map_err(|_| {
                CommsError::InvalidTarget("direct message handle exceeds maximum length".to_owned())
            })?;
            let b_len = u16::try_from(member_b.len()).map_err(|_| {
                CommsError::InvalidTarget("direct message handle exceeds maximum length".to_owned())
            })?;
            let mut out = Vec::with_capacity(1 + 2 + member_a.len() + 2 + member_b.len());
            out.push(0x03);
            out.extend_from_slice(&a_len.to_be_bytes());
            out.extend_from_slice(member_a.as_bytes());
            out.extend_from_slice(&b_len.to_be_bytes());
            out.extend_from_slice(member_b.as_bytes());
            Ok(out)
        }
    }
}

/// Owner-signed, decrypted Layer-1 directory verified against a Layer-0
/// [`AuthorityState`] and minimum `dir_seq` freshness bound.
///
/// Multi-device users share the same normalized handle across their devices
/// with distinct `device_name`s (enforced by `pk_owner` during approval);
/// duplicate `(handle, device_name)` pairs across active devices are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDirectory {
    group_id: GroupId,
    owner_epoch: u64,
    gmk_epoch: u64,
    dir_seq: u64,
    members: BTreeMap<Ed25519PublicKey, String>,
}

impl VerifiedDirectory {
    /// Returns the pen `GroupId` this directory snapshot is bound to.
    pub const fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Returns the verified monotonic directory sequence number.
    pub const fn dir_seq(&self) -> u64 {
        self.dir_seq
    }

    /// Returns the normalized handle bound to `device`, if present and active.
    pub fn handle_for(&self, device: &Ed25519PublicKey) -> Option<&str> {
        self.members.get(device).map(String::as_str)
    }

    /// Verifies an owner-signed Layer-1 directory snapshot against `state` and
    /// `min_dir_seq`, decrypts it under `gmk`, and validates all active member
    /// handles and `(handle, device_name)` uniqueness.
    pub fn verify_and_decrypt(
        signed: &hogman_dag::SignedDirectorySnapshot,
        state: &AuthorityState,
        gmk: &hogman_dag::Gmk,
        min_dir_seq: u64,
    ) -> Result<Self> {
        if state.is_frozen() || state.is_pending_delete() {
            return Err(CommsError::PenNotActive);
        }
        if signed.body.dir_seq == 0 || signed.body.dir_seq < min_dir_seq {
            return Err(CommsError::Unauthorized(
                "directory snapshot dir_seq is stale or zero".to_owned(),
            ));
        }
        let snapshot = signed.verify_and_decrypt(
            &state.group_id(),
            &state.pk_owner(),
            state.owner_epoch(),
            state.gmk_epoch(),
            gmk,
        )?;

        let mut members = BTreeMap::new();
        let mut seen_handle_devices = BTreeSet::new();
        for (dev_pk, profile) in &snapshot.members {
            if !state.active_devices().contains_key(dev_pk)
                || state.revoked_pubkeys().contains(dev_pk)
            {
                continue;
            }
            let normalized_handle = validate_strict_handle(&profile.handle).map_err(|_| {
                CommsError::Unauthorized("invalid member handle in verified directory".to_owned())
            })?;
            let normalized_device_name = validate_directory_device_name(&profile.device_name)?;
            if !seen_handle_devices.insert((normalized_handle.clone(), normalized_device_name)) {
                return Err(CommsError::Unauthorized(
                    "duplicate handle and device_name in directory".to_owned(),
                ));
            }
            members.insert(*dev_pk, normalized_handle);
        }

        Ok(Self {
            group_id: state.group_id(),
            owner_epoch: state.owner_epoch(),
            gmk_epoch: state.gmk_epoch(),
            dir_seq: signed.body.dir_seq,
            members,
        })
    }
}

/// Fail-closed authority verifier checked when admitting or validating MLS peers.
pub trait CommsAuthority {
    /// Verifies that `cred` and its MLS `signature_key_bytes` are currently
    /// authorized for `scope`.
    fn verify_peer_authorized(
        &self,
        cred: &CommsCredential,
        signature_key_bytes: &[u8],
        scope: &RoomScope,
    ) -> Result<()>;

    /// Returns whether `actor` holds administrative authority for `scope`.
    /// Defaults to fail-closed (`false`).
    fn is_scope_admin(&self, actor: &CommsCredential, scope: &RoomScope) -> bool {
        let _ = (actor, scope);
        false
    }
}

/// [`CommsAuthority`] implementation backed by a reduced Layer-0 [`AuthorityState`]
/// and an optional [`VerifiedDirectory`] for direct-message handle binding.
#[derive(Debug, Clone, Copy)]
pub struct PenAuthorityVerifier<'a> {
    state: &'a AuthorityState,
    directory: Option<&'a VerifiedDirectory>,
}

impl<'a> PenAuthorityVerifier<'a> {
    /// Creates a verifier without a verified directory. `DirectMessage` checks
    /// fail closed with [`CommsError::Unauthorized`].
    pub const fn new(state: &'a AuthorityState) -> Self {
        Self {
            state,
            directory: None,
        }
    }

    /// Creates a verifier with a verified directory for handle-bound
    /// `DirectMessage` authorization.
    pub const fn with_directory(
        state: &'a AuthorityState,
        directory: &'a VerifiedDirectory,
    ) -> Self {
        Self {
            state,
            directory: Some(directory),
        }
    }
}

impl CommsAuthority for PenAuthorityVerifier<'_> {
    fn verify_peer_authorized(
        &self,
        cred: &CommsCredential,
        signature_key_bytes: &[u8],
        scope: &RoomScope,
    ) -> Result<()> {
        if self.state.is_frozen() || self.state.is_pending_delete() {
            return Err(CommsError::PenNotActive);
        }
        if cred.group_id != self.state.group_id() {
            return Err(CommsError::Unauthorized(
                "credential group_id does not match pen authority state".to_owned(),
            ));
        }
        if signature_key_bytes.len() != ED25519_PK_LEN
            || !bool::from(signature_key_bytes.ct_eq(cred.device_pubkey.as_bytes()))
        {
            return Err(CommsError::Unauthorized(
                "MLS signature_key does not match credential device_pubkey".to_owned(),
            ));
        }
        let Some(rec) = self.state.active_devices().get(&cred.device_pubkey) else {
            return Err(CommsError::Unauthorized(
                "device_pubkey is not an active non-revoked member of the pen".to_owned(),
            ));
        };
        if self.state.revoked_pubkeys().contains(&cred.device_pubkey) {
            return Err(CommsError::Unauthorized(
                "device_pubkey is not an active non-revoked member of the pen".to_owned(),
            ));
        }
        if rec.key_alg < self.state.min_sig_alg() {
            return Err(CommsError::Unauthorized(
                "device key algorithm is below pen min_sig_alg floor".to_owned(),
            ));
        }
        match scope {
            RoomScope::PenWide => {}
            RoomScope::SubPen(sp_id) => {
                let committed = self.state.subpen_commits().contains_key(sp_id);
                let is_member = self
                    .state
                    .subpen_members()
                    .get(sp_id)
                    .is_some_and(|members| members.contains(&cred.device_pubkey));
                if !committed || !is_member {
                    return Err(CommsError::Unauthorized(
                        "device_pubkey is not an active member of the requested Sub-Pen".to_owned(),
                    ));
                }
            }
            RoomScope::DirectMessage(dm) => {
                let Some(dir) = self.directory else {
                    return Err(CommsError::Unauthorized(
                        "verified directory required for DirectMessage authorization".to_owned(),
                    ));
                };
                if dir.group_id != self.state.group_id()
                    || dir.owner_epoch != self.state.owner_epoch()
                    || dir.gmk_epoch != self.state.gmk_epoch()
                {
                    return Err(CommsError::Unauthorized(
                        "verified directory does not match pen authority state".to_owned(),
                    ));
                }
                let Some(norm) = dir.handle_for(&cred.device_pubkey) else {
                    return Err(CommsError::Unauthorized(
                        "device_pubkey has no active profile in the verified directory".to_owned(),
                    ));
                };
                if norm != dm.member_a() && norm != dm.member_b() {
                    return Err(CommsError::Unauthorized(
                        "device member handle is not a participant in this DirectMessage"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn is_scope_admin(&self, actor: &CommsCredential, scope: &RoomScope) -> bool {
        if self.state.is_frozen()
            || self.state.is_pending_delete()
            || actor.group_id != self.state.group_id()
        {
            return false;
        }
        let Some(rec) = self.state.active_devices().get(&actor.device_pubkey) else {
            return false;
        };
        if self.state.revoked_pubkeys().contains(&actor.device_pubkey) {
            return false;
        }
        if rec.key_alg < self.state.min_sig_alg() {
            return false;
        }
        match scope {
            RoomScope::SubPen(sp_id) => self
                .state
                .is_subpen_admin_active(&actor.device_pubkey, sp_id),
            // Ordinary member devices return false; the owner revokes via Layer-0.
            RoomScope::PenWide | RoomScope::DirectMessage(_) => {
                actor.device_pubkey == self.state.pk_owner()
            }
        }
    }
}

/// Parsed addressing target for a `COMMS` direct message or room.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CommsTarget {
    DirectUser {
        handle: String,
        remote_pen: Option<String>,
    },
    Room {
        name: String,
        remote_pen: Option<String>,
    },
}

/// Parses and validates a `COMMS` target (`@handle`, `@handle@pen_slug`,
/// `#room`, or `#room@pen_slug`).
pub fn parse_comms_target(raw: &str) -> Result<CommsTarget> {
    if raw.is_empty() {
        return Err(CommsError::InvalidTarget(
            "target must not be empty".to_owned(),
        ));
    }
    if raw
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CommsError::InvalidTarget(
            "target must be printable ASCII without whitespace or control characters".to_owned(),
        ));
    }

    if let Some(rest) = raw.strip_prefix('@') {
        let (handle_raw, remote_pen) = split_optional_remote_pen(rest)?;
        let handle = validate_strict_handle(handle_raw)?;
        Ok(CommsTarget::DirectUser { handle, remote_pen })
    } else if let Some(rest) = raw.strip_prefix('#') {
        let (room_raw, remote_pen) = split_optional_remote_pen(rest)?;
        validate_room_name(room_raw)?;
        Ok(CommsTarget::Room {
            name: room_raw.to_owned(),
            remote_pen,
        })
    } else {
        Err(CommsError::InvalidTarget(
            "target must start with '@' (direct user) or '#' (room)".to_owned(),
        ))
    }
}

fn split_optional_remote_pen(rest: &str) -> Result<(&str, Option<String>)> {
    match rest.split_once('@') {
        None => Ok((rest, None)),
        Some((local, pen_raw)) => {
            if pen_raw.contains('@') {
                return Err(CommsError::InvalidTarget(
                    "target must not contain extra '@' separators".to_owned(),
                ));
            }
            let pen = validate_strict_pen_slug(pen_raw)?;
            Ok((local, Some(pen.to_owned())))
        }
    }
}

fn validate_room_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_ROOM_NAME_LEN {
        return Err(CommsError::InvalidTarget(format!(
            "room name must be 1..={MAX_ROOM_NAME_LEN} ASCII bytes"
        )));
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(CommsError::InvalidTarget(
            "room name must not start or end with '-'".to_owned(),
        ));
    }
    if name.contains("--") {
        return Err(CommsError::InvalidTarget(
            "room name must not contain consecutive hyphens".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CommsError::InvalidTarget(
            "room name may contain only lowercase ASCII [a-z0-9-]".to_owned(),
        ));
    }
    Ok(())
}

fn validate_strict_handle(raw: &str) -> Result<String> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CommsError::InvalidTarget(
            "invalid user handle: must be non-empty printable ASCII without whitespace or control characters"
                .to_owned(),
        ));
    }
    normalize_member_handle(raw)
        .map_err(|_| CommsError::InvalidTarget("invalid user handle".to_owned()))
}

fn validate_directory_device_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() || raw.bytes().any(|b| !b.is_ascii() || b.is_ascii_control()) {
        return Err(CommsError::Unauthorized(
            "invalid device_name in verified directory".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_strict_pen_slug(raw: &str) -> Result<&str> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CommsError::InvalidTarget(
            "invalid remote pen slug: must be non-empty printable ASCII without whitespace or control characters"
                .to_owned(),
        ));
    }
    validate_pen_slug(raw)
        .map_err(|_| CommsError::InvalidTarget("invalid remote pen slug".to_owned()))?;
    Ok(raw)
}

/// Strictly validates and formats a single-line sender display string
/// (`handle` or `handle@pen_slug`).
///
/// Rejects empty, non-ASCII, control, whitespace, or otherwise invalid inputs
/// with [`CommsError::InvalidTarget`] rather than stripping characters.
pub fn format_sender_display(handle: &str, remote_pen: Option<&str>) -> Result<String> {
    let clean_handle = validate_strict_handle(handle)?;
    match remote_pen {
        Some(pen) => {
            let clean_pen = validate_strict_pen_slug(pen)?;
            Ok(format!("{clean_handle}@{clean_pen}"))
        }
        None => Ok(clean_handle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, DeletePenOp, DirectorySnapshot, Ed25519Signature, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantSubPenAdminOp, HybridKemKeyPair, LogOp,
        MemberProfile, PROTOCOL_VERSION, ScopeSalt, SelfRevokeDeviceOp, SigAlg,
        SignedDirectorySnapshot, SubPenAddMemberOp, UnsignedLogEntry, WrapAlg,
        compute_dns_scope_commit, compute_key_commit, encrypt_directory,
        sign_acme_subpen_delegation, sign_device_pop, sign_genesis_freshness_attestation, wrap_gmk,
    };

    struct TestPenFixture {
        state: AuthorityState,
        group_id: GroupId,
        sk_owner: Ed25519SecretKey,
        gmk: Gmk,
        sk_host: Ed25519SecretKey,
        sk_alice: Ed25519SecretKey,
        sk_bob: Ed25519SecretKey,
        subpen_id: SubPenId,
    }

    fn build_pen_fixture() -> TestPenFixture {
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();

        let sk_host = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();

        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &sk_host.public_key()).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = DirectorySnapshot {
            pen_name: "Comms Test".to_owned(),
            pen_slug: "commstest".to_owned(),
            ..Default::default()
        };
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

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
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: sk_host.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();
        let mut state = AuthorityState::from_genesis(genesis).unwrap();

        let sk_alice = Ed25519SecretKey::generate().unwrap();
        let sk_bob = Ed25519SecretKey::generate().unwrap();
        for sk_dev in [&sk_alice, &sk_bob] {
            let kem = HybridKemKeyPair::generate().unwrap();
            let ek = kem.public_key().unwrap();
            let pop = sign_device_pop(sk_dev, &group_id, &ek).unwrap();
            let wrap = wrap_gmk(&gmk, &ek, &group_id, 1, 1, &sk_dev.public_key()).unwrap();
            let entry = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: state.head_seq() + 1,
                prev_hash: state.head_hash(),
                owner_epoch: state.owner_epoch(),
                recovery_epoch: state.recovery_epoch(),
                author: sk_owner.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::AddDevice(Box::new(AddDeviceOp {
                    device_pubkey: sk_dev.public_key(),
                    device_key_alg: SigAlg::Ed25519,
                    device_ek: ek,
                    device_pop: pop,
                    is_host: false,
                    device_wrap: wrap,
                })),
            }
            .sign(&sk_owner)
            .unwrap();
            state.apply_entry(entry, None).unwrap();
        }

        let subpen_id = SubPenId::generate().unwrap();
        let salt = ScopeSalt::generate().unwrap();
        let commit = compute_dns_scope_commit(&group_id, "team", &salt).unwrap();
        let del_sig = sign_acme_subpen_delegation(
            &sk_owner,
            &group_id,
            1,
            &subpen_id,
            &sk_alice.public_key(),
            &commit,
        );
        let grant = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::GrantSubPenAdmin(GrantSubPenAdminOp {
                subpen_id,
                device_pubkey: sk_alice.public_key(),
                dns_scope_commit: commit,
                ns1_delegation_sig: del_sig,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state.apply_entry(grant, None).unwrap();

        let add_member = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_alice.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SubPenAddMember(SubPenAddMemberOp {
                subpen_id,
                device_pubkey: sk_host.public_key(),
            }),
        }
        .sign(&sk_alice)
        .unwrap();
        state.apply_entry(add_member, None).unwrap();

        TestPenFixture {
            state,
            group_id,
            sk_owner,
            gmk,
            sk_host,
            sk_alice,
            sk_bob,
            subpen_id,
        }
    }

    #[test]
    fn credential_roundtrip_and_rejections() {
        let group_id = GroupId::generate().unwrap();
        let sk = Ed25519SecretKey::generate().unwrap();
        let cred = CommsCredential {
            group_id,
            device_pubkey: sk.public_key(),
        };

        let encoded = cred.encode();
        assert_eq!(encoded.len(), COMMS_CREDENTIAL_LEN);
        assert_eq!(encoded[0], COMMS_CREDENTIAL_VERSION);
        assert_eq!(CommsCredential::decode(&encoded).unwrap(), cred);

        let mls_cred: Credential = cred.to_openmls_credential().into();
        assert_eq!(
            CommsCredential::from_openmls_credential(&mls_cred).unwrap(),
            cred
        );

        // Wrong length
        assert!(matches!(
            CommsCredential::decode(&encoded[..64]),
            Err(CommsError::InvalidCredential(_))
        ));
        let mut too_long = encoded.to_vec();
        too_long.push(0);
        assert!(matches!(
            CommsCredential::decode(&too_long),
            Err(CommsError::InvalidCredential(_))
        ));

        // Wrong version
        let mut bad_ver = encoded;
        bad_ver[0] = COMMS_CREDENTIAL_VERSION + 1;
        assert!(matches!(
            CommsCredential::decode(&bad_ver),
            Err(CommsError::InvalidCredential(_))
        ));

        // Weak / identity Ed25519 public key
        let mut weak = encoded;
        weak[1 + GROUP_ID_LEN..].fill(0);
        weak[1 + GROUP_ID_LEN] = 0x01;
        assert!(matches!(
            CommsCredential::decode(&weak),
            Err(CommsError::Dag(_))
        ));

        // Non-Basic OpenMLS credential rejected fail-closed
        let x509 = Credential::new(CredentialType::X509, encoded.to_vec());
        assert!(matches!(
            CommsCredential::from_openmls_credential(&x509),
            Err(CommsError::InvalidCredential(_))
        ));
    }

    #[test]
    fn layer0_device_signer_signs_verifies_and_redacts_debug() {
        let group_id = GroupId::generate().unwrap();
        let sk = Ed25519SecretKey::generate().unwrap();
        let pk = sk.public_key();
        let secret_hex = hex::encode(sk.as_bytes());
        let signer = Layer0DeviceSigner::new(group_id, sk);

        assert_eq!(signer.group_id(), group_id);
        assert_eq!(signer.device_pubkey(), pk);
        assert_eq!(signer.signature_scheme(), SignatureScheme::ED25519);

        let cwk = signer.credential_with_key();
        assert_eq!(cwk.signature_key.as_slice(), pk.as_bytes());
        assert_eq!(
            CommsCredential::from_openmls_credential(&cwk.credential).unwrap(),
            signer.credential()
        );

        let payload = b"hogman-comms-signer-test";
        let sig_bytes = signer.sign(payload).unwrap();
        let sig = Ed25519Signature::from_slice(&sig_bytes).unwrap();
        pk.verify_strict(payload, &sig).unwrap();
        assert!(pk.verify_strict(b"tampered", &sig).is_err());

        let dbg = format!("{signer:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&secret_hex));
    }

    #[test]
    fn pen_authority_verifier_enforces_all_checks() {
        let fx = build_pen_fixture();
        let alice_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_alice.public_key(),
        };
        let bob_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_bob.public_key(),
        };
        let host_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_host.public_key(),
        };

        let verifier = PenAuthorityVerifier::new(&fx.state);

        // Active devices authorized for PenWide
        verifier
            .verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            )
            .unwrap();
        let dm_scope = RoomScope::direct_message("alice", "bob").unwrap();
        assert!(matches!(
            verifier.verify_peer_authorized(
                &bob_cred,
                bob_cred.device_pubkey.as_bytes(),
                &dm_scope,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Sub-Pen member vs non-member vs unknown Sub-Pen
        verifier
            .verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::SubPen(fx.subpen_id),
            )
            .unwrap();
        verifier
            .verify_peer_authorized(
                &host_cred,
                host_cred.device_pubkey.as_bytes(),
                &RoomScope::SubPen(fx.subpen_id),
            )
            .unwrap();
        assert!(matches!(
            verifier.verify_peer_authorized(
                &bob_cred,
                bob_cred.device_pubkey.as_bytes(),
                &RoomScope::SubPen(fx.subpen_id),
            ),
            Err(CommsError::Unauthorized(_))
        ));
        let unknown_sp = SubPenId::generate().unwrap();
        assert!(matches!(
            verifier.verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::SubPen(unknown_sp),
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Spoofed signature_key mismatch (both wrong bytes and wrong length)
        assert!(matches!(
            verifier.verify_peer_authorized(
                &alice_cred,
                bob_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));
        assert!(matches!(
            verifier.verify_peer_authorized(
                &alice_cred,
                &alice_cred.device_pubkey.as_bytes()[..16],
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Wrong GroupId
        let wrong_group = CommsCredential {
            group_id: GroupId::generate().unwrap(),
            device_pubkey: fx.sk_alice.public_key(),
        };
        assert!(matches!(
            verifier.verify_peer_authorized(
                &wrong_group,
                wrong_group.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Unknown device
        let outsider_sk = Ed25519SecretKey::generate().unwrap();
        let outsider_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: outsider_sk.public_key(),
        };
        assert!(matches!(
            verifier.verify_peer_authorized(
                &outsider_cred,
                outsider_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Revoked device (via SelfRevokeDevice)
        let mut revoked_state = fx.state.clone();
        let self_revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: revoked_state.head_seq() + 1,
            prev_hash: revoked_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_bob.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: fx.sk_bob.public_key(),
            }),
        }
        .sign(&fx.sk_bob)
        .unwrap();
        revoked_state.apply_entry(self_revoke, None).unwrap();
        assert!(matches!(
            PenAuthorityVerifier::new(&revoked_state).verify_peer_authorized(
                &bob_cred,
                bob_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        // Pending-delete pen rejected with PenNotActive
        let mut deleting_state = fx.state.clone();
        let delete_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: deleting_state.head_seq() + 1,
            prev_hash: deleting_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_700_000_000,
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        deleting_state.apply_entry(delete_entry, None).unwrap();
        assert!(matches!(
            PenAuthorityVerifier::new(&deleting_state).verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::PenNotActive)
        ));

        // Frozen pen (via active-epoch owner equivocation) rejected with PenNotActive
        let mut frozen_state = fx.state.clone();
        let seq = frozen_state.head_seq() + 1;
        let prev_hash = frozen_state.head_hash();
        let sk_c = Ed25519SecretKey::generate().unwrap();
        let ek_c = HybridKemKeyPair::generate().unwrap().public_key().unwrap();
        let pop_c = sign_device_pop(&sk_c, &fx.group_id, &ek_c).unwrap();
        let wrap_c = wrap_gmk(&fx.gmk, &ek_c, &fx.group_id, 1, 1, &sk_c.public_key()).unwrap();
        let entry_a = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq,
            prev_hash,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_c.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek_c,
                device_pop: pop_c,
                is_host: false,
                device_wrap: wrap_c,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        let entry_b = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq,
            prev_hash,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_700_000_000,
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        frozen_state.apply_entry(entry_a, None).unwrap();
        frozen_state.observe_conflicting_entry(&entry_b).unwrap();
        assert!(frozen_state.is_frozen());
        assert!(matches!(
            PenAuthorityVerifier::new(&frozen_state).verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::PenNotActive)
        ));
    }

    #[test]
    fn direct_message_scope_binds_handles_via_directory() {
        let mut fx = build_pen_fixture();

        // Enroll a second device for alice to verify multi-device DM access.
        let sk_alice_2 = Ed25519SecretKey::generate().unwrap();
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(&sk_alice_2, &fx.group_id, &ek).unwrap();
        let wrap = wrap_gmk(&fx.gmk, &ek, &fx.group_id, 1, 1, &sk_alice_2.public_key()).unwrap();
        let add_alice_2 = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: sk_alice_2.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(add_alice_2, None).unwrap();

        let dm_ab = RoomScope::direct_message("alice", "bob").unwrap();
        let dm_ba = RoomScope::direct_message("Bob", "Alice").unwrap();
        assert_eq!(dm_ab, dm_ba);
        match &dm_ab {
            RoomScope::DirectMessage(dm) => {
                assert_eq!(dm.member_a(), "alice");
                assert_eq!(dm.member_b(), "bob");
            }
            other => panic!("expected DirectMessage, got {other:?}"),
        }
        assert!(matches!(
            RoomScope::direct_message("alice", "alice"),
            Err(CommsError::InvalidTarget(_))
        ));
        assert!(matches!(
            RoomScope::direct_message("Alice", "alice"),
            Err(CommsError::InvalidTarget(_))
        ));
        assert!(matches!(
            RoomScope::direct_message(" alice", "bob"),
            Err(CommsError::InvalidTarget(_))
        ));
        assert!(matches!(
            RoomScope::direct_message("alice", "\x1b[0mbob"),
            Err(CommsError::InvalidTarget(_))
        ));

        let alice_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_alice.public_key(),
        };
        let alice_2_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: sk_alice_2.public_key(),
        };
        let bob_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_bob.public_key(),
        };
        let host_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_host.public_key(),
        };

        // Missing directory fails closed.
        assert!(matches!(
            PenAuthorityVerifier::new(&fx.state).verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &dm_ab,
            ),
            Err(CommsError::Unauthorized(_))
        ));

        let mut dir = DirectorySnapshot {
            pen_name: "Comms Test".to_owned(),
            pen_slug: "commstest".to_owned(),
            ..Default::default()
        };
        dir.members.insert(
            fx.sk_alice.public_key(),
            MemberProfile {
                handle: "Alice".to_owned(),
                device_name: "laptop".to_owned(),
            },
        );
        dir.members.insert(
            sk_alice_2.public_key(),
            MemberProfile {
                handle: "alice".to_owned(),
                device_name: "phone".to_owned(),
            },
        );
        dir.members.insert(
            fx.sk_bob.public_key(),
            MemberProfile {
                handle: "bob".to_owned(),
                device_name: "desktop".to_owned(),
            },
        );

        let signed_dir = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            1,
            &fx.gmk,
            &dir,
        )
        .unwrap();
        let verified_dir =
            VerifiedDirectory::verify_and_decrypt(&signed_dir, &fx.state, &fx.gmk, 1).unwrap();
        assert_eq!(verified_dir.group_id(), fx.group_id);
        assert_eq!(verified_dir.dir_seq(), 1);
        assert_eq!(
            verified_dir.handle_for(&fx.sk_alice.public_key()),
            Some("alice")
        );
        assert_eq!(
            verified_dir.handle_for(&sk_alice_2.public_key()),
            Some("alice")
        );
        assert_eq!(
            verified_dir.handle_for(&fx.sk_bob.public_key()),
            Some("bob")
        );
        assert_eq!(verified_dir.handle_for(&fx.sk_host.public_key()), None);

        let verifier = PenAuthorityVerifier::with_directory(&fx.state, &verified_dir);

        // Both alice devices and bob are authorized.
        verifier
            .verify_peer_authorized(&alice_cred, alice_cred.device_pubkey.as_bytes(), &dm_ab)
            .unwrap();
        verifier
            .verify_peer_authorized(&alice_2_cred, alice_2_cred.device_pubkey.as_bytes(), &dm_ba)
            .unwrap();
        verifier
            .verify_peer_authorized(&bob_cred, bob_cred.device_pubkey.as_bytes(), &dm_ab)
            .unwrap();

        // Device absent from directory fails closed.
        assert!(matches!(
            verifier.verify_peer_authorized(&host_cred, host_cred.device_pubkey.as_bytes(), &dm_ab),
            Err(CommsError::Unauthorized(_))
        ));

        // Forged directory signed by non-owner device fails closed.
        let forged_dir = SignedDirectorySnapshot::sign(
            &fx.sk_alice,
            fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            2,
            &fx.gmk,
            &dir,
        )
        .unwrap();
        assert!(VerifiedDirectory::verify_and_decrypt(&forged_dir, &fx.state, &fx.gmk, 1).is_err());

        // Stale dir_seq < min_dir_seq fails closed.
        assert!(matches!(
            VerifiedDirectory::verify_and_decrypt(&signed_dir, &fx.state, &fx.gmk, 2),
            Err(CommsError::Unauthorized(_))
        ));

        // Duplicate (handle, device_name) across active devices fails closed.
        let mut dup_dir = dir.clone();
        dup_dir.members.insert(
            sk_alice_2.public_key(),
            MemberProfile {
                handle: "ALICE".to_owned(),
                device_name: " Laptop ".to_owned(),
            },
        );
        let signed_dup = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            2,
            &fx.gmk,
            &dup_dir,
        )
        .unwrap();
        assert!(matches!(
            VerifiedDirectory::verify_and_decrypt(&signed_dup, &fx.state, &fx.gmk, 1),
            Err(CommsError::Unauthorized(_))
        ));

        // Different handle fails closed.
        dir.members.insert(
            fx.sk_host.public_key(),
            MemberProfile {
                handle: "carol".to_owned(),
                device_name: "server".to_owned(),
            },
        );
        let signed_carol = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            2,
            &fx.gmk,
            &dir,
        )
        .unwrap();
        let verified_carol =
            VerifiedDirectory::verify_and_decrypt(&signed_carol, &fx.state, &fx.gmk, 2).unwrap();
        let verifier = PenAuthorityVerifier::with_directory(&fx.state, &verified_carol);
        assert!(matches!(
            verifier.verify_peer_authorized(&host_cred, host_cred.device_pubkey.as_bytes(), &dm_ab),
            Err(CommsError::Unauthorized(_))
        ));

        // Non-strict handle in directory fails closed even if trimming would match.
        dir.members.insert(
            fx.sk_alice.public_key(),
            MemberProfile {
                handle: " alice".to_owned(),
                device_name: "laptop".to_owned(),
            },
        );
        let signed_bad_handle = SignedDirectorySnapshot::sign(
            &fx.sk_owner,
            fx.group_id,
            fx.state.owner_epoch(),
            fx.state.gmk_epoch(),
            3,
            &fx.gmk,
            &dir,
        )
        .unwrap();
        assert!(matches!(
            VerifiedDirectory::verify_and_decrypt(&signed_bad_handle, &fx.state, &fx.gmk, 3),
            Err(CommsError::Unauthorized(_))
        ));
    }

    #[test]
    fn encode_room_scope_is_distinct_across_variants() {
        let pen = encode_room_scope(&RoomScope::PenWide).unwrap();
        let sp_id = SubPenId::generate().unwrap();
        let subpen = encode_room_scope(&RoomScope::SubPen(sp_id)).unwrap();
        let dm_ab = encode_room_scope(&RoomScope::direct_message("alice", "bob").unwrap()).unwrap();
        let dm_ba = encode_room_scope(&RoomScope::direct_message("Bob", "Alice").unwrap()).unwrap();
        let dm_ac =
            encode_room_scope(&RoomScope::direct_message("alice", "carol").unwrap()).unwrap();

        assert_eq!(pen, vec![0x01]);
        assert_eq!(subpen[0], 0x02);
        assert_eq!(&subpen[1..], sp_id.as_bytes());
        assert_eq!(dm_ab[0], 0x03);
        assert_eq!(dm_ab, dm_ba);
        assert_ne!(pen, subpen);
        assert_ne!(pen, dm_ab);
        assert_ne!(subpen, dm_ab);
        assert_ne!(dm_ab, dm_ac);
    }

    #[test]
    fn validation_errors_do_not_echo_attacker_input() {
        let err = validate_strict_handle("evil\x1b[31m")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("evil"), "error leaked input: {err}");
        assert!(!err.contains('\x1b'), "error leaked escape byte: {err}");

        let err = parse_comms_target("@evil\x1b[31m").unwrap_err().to_string();
        assert!(!err.contains("evil"), "error leaked input: {err}");

        let err = validate_room_name("-evil--room").unwrap_err().to_string();
        assert!(!err.contains("evil"), "error leaked input: {err}");

        let err = validate_strict_pen_slug("evil\x1bpen")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("evil"), "error leaked input: {err}");
    }

    #[test]
    fn pen_authority_verifier_is_scope_admin_checks() {
        let mut fx = build_pen_fixture();
        let dm_scope = RoomScope::direct_message("alice", "bob").unwrap();
        let sp_scope = RoomScope::SubPen(fx.subpen_id);
        let unknown_sp_scope = RoomScope::SubPen(SubPenId::generate().unwrap());

        let alice_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_alice.public_key(),
        };
        let host_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_host.public_key(),
        };
        let bob_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_bob.public_key(),
        };
        let owner_cred = CommsCredential {
            group_id: fx.group_id,
            device_pubkey: fx.sk_owner.public_key(),
        };

        let verifier = PenAuthorityVerifier::new(&fx.state);

        // Sub-Pen admin is admin only for its granted Sub-Pen.
        assert!(verifier.is_scope_admin(&alice_cred, &sp_scope));
        assert!(!verifier.is_scope_admin(&alice_cred, &unknown_sp_scope));
        assert!(!verifier.is_scope_admin(&alice_cred, &RoomScope::PenWide));
        assert!(!verifier.is_scope_admin(&alice_cred, &dm_scope));

        // Non-admin member and non-member are never scope admins.
        assert!(!verifier.is_scope_admin(&host_cred, &sp_scope));
        assert!(!verifier.is_scope_admin(&host_cred, &RoomScope::PenWide));
        assert!(!verifier.is_scope_admin(&bob_cred, &sp_scope));
        assert!(!verifier.is_scope_admin(&bob_cred, &RoomScope::PenWide));
        assert!(!verifier.is_scope_admin(&bob_cred, &dm_scope));

        // Owner key not enrolled in active_devices is not an active scope admin.
        assert!(!verifier.is_scope_admin(&owner_cred, &RoomScope::PenWide));
        assert!(!verifier.is_scope_admin(&owner_cred, &dm_scope));

        // Wrong group_id fails closed.
        let wrong_group_alice = CommsCredential {
            group_id: GroupId::generate().unwrap(),
            device_pubkey: fx.sk_alice.public_key(),
        };
        assert!(!verifier.is_scope_admin(&wrong_group_alice, &sp_scope));

        // Revoked Sub-Pen admin returns false.
        let mut revoked_state = fx.state.clone();
        let self_revoke = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: revoked_state.head_seq() + 1,
            prev_hash: revoked_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_alice.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::SelfRevokeDevice(SelfRevokeDeviceOp {
                device_pubkey: fx.sk_alice.public_key(),
            }),
        }
        .sign(&fx.sk_alice)
        .unwrap();
        revoked_state.apply_entry(self_revoke, None).unwrap();
        assert!(!PenAuthorityVerifier::new(&revoked_state).is_scope_admin(&alice_cred, &sp_scope));

        // Pending-delete pen returns false for all admins.
        let mut deleting_state = fx.state.clone();
        let delete_entry = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: deleting_state.head_seq() + 1,
            prev_hash: deleting_state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: None,
            op: LogOp::DeletePen(DeletePenOp {
                requested_at_unix: 1_700_000_000,
            }),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        deleting_state.apply_entry(delete_entry, None).unwrap();
        assert!(!PenAuthorityVerifier::new(&deleting_state).is_scope_admin(&alice_cred, &sp_scope));

        // Enrolled owner device is scope admin for PenWide and DirectMessage, not SubPen without grant.
        let kem = HybridKemKeyPair::generate().unwrap();
        let ek = kem.public_key().unwrap();
        let pop = sign_device_pop(&fx.sk_owner, &fx.group_id, &ek).unwrap();
        let wrap = wrap_gmk(&fx.gmk, &ek, &fx.group_id, 1, 1, &fx.sk_owner.public_key()).unwrap();
        let add_owner_dev = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id: fx.group_id,
            seq: fx.state.head_seq() + 1,
            prev_hash: fx.state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: fx.sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::Ed25519,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::AddDevice(Box::new(AddDeviceOp {
                device_pubkey: fx.sk_owner.public_key(),
                device_key_alg: SigAlg::Ed25519,
                device_ek: ek,
                device_pop: pop,
                is_host: false,
                device_wrap: wrap,
            })),
        }
        .sign(&fx.sk_owner)
        .unwrap();
        fx.state.apply_entry(add_owner_dev, None).unwrap();
        let verifier = PenAuthorityVerifier::new(&fx.state);
        assert!(verifier.is_scope_admin(&owner_cred, &RoomScope::PenWide));
        assert!(verifier.is_scope_admin(&owner_cred, &dm_scope));
        assert!(!verifier.is_scope_admin(&owner_cred, &sp_scope));
    }

    #[test]
    fn parse_comms_target_valid_and_invalid() {
        assert_eq!(
            parse_comms_target("@alice").unwrap(),
            CommsTarget::DirectUser {
                handle: "alice".to_owned(),
                remote_pen: None,
            }
        );
        assert_eq!(
            parse_comms_target("@Alice_1@acme-pen").unwrap(),
            CommsTarget::DirectUser {
                handle: "alice_1".to_owned(),
                remote_pen: Some("acme-pen".to_owned()),
            }
        );
        assert_eq!(
            parse_comms_target("#general").unwrap(),
            CommsTarget::Room {
                name: "general".to_owned(),
                remote_pen: None,
            }
        );
        assert_eq!(
            parse_comms_target("#ops-2@acme-pen").unwrap(),
            CommsTarget::Room {
                name: "ops-2".to_owned(),
                remote_pen: Some("acme-pen".to_owned()),
            }
        );
        assert_eq!(
            parse_comms_target("#a").unwrap(),
            CommsTarget::Room {
                name: "a".to_owned(),
                remote_pen: None,
            }
        );

        let long_room = format!("#{}", "a".repeat(MAX_ROOM_NAME_LEN + 1));
        for bad in [
            "",
            "alice",
            "@",
            "#",
            "@alice@",
            "#general@",
            "@alice@pen@extra",
            "#general@pen@extra",
            "@alice@ab",
            "@alice@bad--pen",
            "@alice@UPPER",
            "#General",
            "#-leading",
            "#trailing-",
            "#double--dash",
            "#has_underscore",
            " @alice",
            "@alice ",
            "@ali ce",
            "@alice\n",
            "#gen\x07eral",
            "@alice\u{202E}",
            long_room.as_str(),
        ] {
            assert!(
                matches!(parse_comms_target(bad), Err(CommsError::InvalidTarget(_))),
                "expected InvalidTarget for {bad:?}"
            );
        }
    }

    #[test]
    fn format_sender_display_validates_strictly() {
        assert_eq!(format_sender_display("alice", None).unwrap(), "alice");
        assert_eq!(
            format_sender_display("Alice", Some("remote-pen")).unwrap(),
            "alice@remote-pen"
        );

        for bad_handle in [
            "admin@trusted-pen",
            "ali ce",
            "ali\tce",
            "ali\r\nce",
            " alice",
            "\x1b[0malice",
            "\u{0430}lice",
            "",
        ] {
            assert!(
                matches!(
                    format_sender_display(bad_handle, None),
                    Err(CommsError::InvalidTarget(_))
                ),
                "expected InvalidTarget for handle {bad_handle:?}"
            );
        }

        for bad_pen in ["pen one", "\x1b]0;title\x07pen", ""] {
            assert!(
                matches!(
                    format_sender_display("alice", Some(bad_pen)),
                    Err(CommsError::InvalidTarget(_))
                ),
                "expected InvalidTarget for pen {bad_pen:?}"
            );
        }
    }

    #[test]
    fn pen_authority_verifier_rejects_device_below_min_sig_alg() {
        struct AllowHybridSigVerifier;

        impl hogman_dag::EntryVerifier for AllowHybridSigVerifier {
            fn verify_entry_signatures(
                &self,
                entry: &hogman_dag::SignedLogEntry,
            ) -> hogman_dag::Result<EntryHash> {
                let hash = entry.body.entry_hash()?;
                entry
                    .body
                    .author
                    .verify_strict(hash.as_bytes(), &entry.signature)?;
                Ok(hash)
            }

            fn check_sig_alg_supported(&self, _sig_alg: SigAlg) -> hogman_dag::Result<()> {
                Ok(())
            }

            fn check_wrap_alg_supported(&self, _wrap_alg: WrapAlg) -> hogman_dag::Result<()> {
                Ok(())
            }
        }

        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
            &sk_owner.public_key(),
            WrapAlg::X25519MlKem768,
        )
        .unwrap();
        let sk_host = Ed25519SecretKey::generate().unwrap();
        let host_kem = HybridKemKeyPair::generate().unwrap();
        let host_ek = host_kem.public_key().unwrap();
        let host_pop = sign_device_pop(&sk_host, &group_id, &host_ek).unwrap();
        let gmk = Gmk::generate().unwrap();
        let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
        let host_wrap = wrap_gmk(&gmk, &host_ek, &group_id, 1, 1, &sk_host.public_key()).unwrap();
        let rec_wrap = wrap_gmk(
            &gmk,
            &rec_bundle.ek_recovery,
            &group_id,
            1,
            1,
            &rec_bundle.pk_recovery,
        )
        .unwrap();
        let dir = DirectorySnapshot {
            pen_name: "Alg Floor Test".to_owned(),
            pen_slug: "algfloor".to_owned(),
            ..Default::default()
        };
        let enc_dir =
            encrypt_directory(&gmk, &group_id, 1, 1, 1, &sk_owner.public_key(), &dir).unwrap();

        let genesis = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: 1,
            prev_hash: EntryHash::ZERO,
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::HybridEd25519MlDsa65,
            wrap_alg: Some(WrapAlg::X25519MlKem768),
            op: LogOp::Genesis(Box::new(GenesisOp {
                pk_owner: sk_owner.public_key(),
                owner_key_alg: SigAlg::HybridEd25519MlDsa65,
                pk_recovery: rec_bundle.pk_recovery,
                recovery_key_alg: SigAlg::HybridEd25519MlDsa65,
                ek_recovery: rec_bundle.ek_recovery,
                enc_dk_recovery: rec_bundle.enc_dk_recovery,
                initial_device_pubkey: sk_host.public_key(),
                initial_device_key_alg: SigAlg::Ed25519,
                initial_device_ek: host_ek,
                initial_device_pop: host_pop,
                initial_device_is_host: true,
                initial_device_wrap: host_wrap,
                recovery_wrap: rec_wrap,
                key_commit,
                directory: enc_dir,
                min_sig_alg: SigAlg::Ed25519,
                min_wrap_alg: WrapAlg::X25519MlKem768,
                freshness_attestation: sign_genesis_freshness_attestation(
                    &rec_bundle.sk_recovery,
                    group_id,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64
                        - 60,
                )
                .unwrap(),
                owner_ek_hash: None,
            })),
        }
        .sign(&sk_owner)
        .unwrap();

        let verifier = AllowHybridSigVerifier;
        let mut state = AuthorityState::from_genesis_with_verifier(genesis, &verifier).unwrap();
        let host_cred = CommsCredential {
            group_id,
            device_pubkey: sk_host.public_key(),
        };

        PenAuthorityVerifier::new(&state)
            .verify_peer_authorized(
                &host_cred,
                host_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            )
            .unwrap();

        let raise = UnsignedLogEntry {
            protocol_version: PROTOCOL_VERSION,
            group_id,
            seq: state.head_seq() + 1,
            prev_hash: state.head_hash(),
            owner_epoch: 1,
            recovery_epoch: 1,
            author: sk_owner.public_key(),
            co_signer: None,
            sig_alg: SigAlg::HybridEd25519MlDsa65,
            wrap_alg: None,
            op: LogOp::RaiseAlgFloor(hogman_dag::RaiseAlgFloorOp {
                new_min_sig_alg: SigAlg::HybridEd25519MlDsa65,
                new_min_wrap_alg: WrapAlg::X25519MlKem768,
            }),
        }
        .sign(&sk_owner)
        .unwrap();
        state
            .apply_entry_with_verifier(raise, None, &verifier)
            .unwrap();

        assert!(matches!(
            PenAuthorityVerifier::new(&state).verify_peer_authorized(
                &host_cred,
                host_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));
    }
}
