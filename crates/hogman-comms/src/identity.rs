//! Layer-0 identity binding, MLS signer wrapper, fail-closed pen membership
//! verification, and target/sender formatting for Hogman `COMMS`.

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

/// Authorization scope of a `COMMS` MLS room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoomScope {
    PenWide,
    SubPen(SubPenId),
    DirectMessage,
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
}

/// [`CommsAuthority`] implementation backed by a reduced Layer-0 [`AuthorityState`].
#[derive(Debug, Clone, Copy)]
pub struct PenAuthorityVerifier<'a>(pub &'a AuthorityState);

impl CommsAuthority for PenAuthorityVerifier<'_> {
    fn verify_peer_authorized(
        &self,
        cred: &CommsCredential,
        signature_key_bytes: &[u8],
        scope: &RoomScope,
    ) -> Result<()> {
        if self.0.is_frozen() || self.0.is_pending_delete() {
            return Err(CommsError::PenNotActive);
        }
        if cred.group_id != self.0.group_id() {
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
        let Some(rec) = self.0.active_devices().get(&cred.device_pubkey) else {
            return Err(CommsError::Unauthorized(
                "device_pubkey is not an active non-revoked member of the pen".to_owned(),
            ));
        };
        if self.0.revoked_pubkeys().contains(&cred.device_pubkey) {
            return Err(CommsError::Unauthorized(
                "device_pubkey is not an active non-revoked member of the pen".to_owned(),
            ));
        }
        if rec.key_alg < self.0.min_sig_alg() {
            return Err(CommsError::Unauthorized(
                "device key algorithm is below pen min_sig_alg floor".to_owned(),
            ));
        }
        if let RoomScope::SubPen(sp_id) = scope {
            let committed = self.0.subpen_commits().contains_key(sp_id);
            let is_member = self
                .0
                .subpen_members()
                .get(sp_id)
                .is_some_and(|members| members.contains(&cred.device_pubkey));
            if !committed || !is_member {
                return Err(CommsError::Unauthorized(
                    "device_pubkey is not an active member of the requested Sub-Pen".to_owned(),
                ));
            }
        }
        Ok(())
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
        let handle = normalize_member_handle(handle_raw).map_err(|e| {
            CommsError::InvalidTarget(format!("invalid user handle {handle_raw:?}: {e}"))
        })?;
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
            validate_pen_slug(pen_raw).map_err(|e| {
                CommsError::InvalidTarget(format!("invalid remote pen slug {pen_raw:?}: {e}"))
            })?;
            Ok((local, Some(pen_raw.to_owned())))
        }
    }
}

fn validate_room_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_ROOM_NAME_LEN {
        return Err(CommsError::InvalidTarget(format!(
            "room name must be 1..={MAX_ROOM_NAME_LEN} ASCII bytes, got {}",
            name.len()
        )));
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return Err(CommsError::InvalidTarget(format!(
            "room name {name:?} must not start or end with '-'"
        )));
    }
    if name.contains("--") {
        return Err(CommsError::InvalidTarget(format!(
            "room name {name:?} must not contain consecutive hyphens"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CommsError::InvalidTarget(format!(
            "room name {name:?} may contain only lowercase ASCII [a-z0-9-]"
        )));
    }
    Ok(())
}

/// Formats a single-line sender display string (`handle` or `handle@pen_slug`),
/// stripping ANSI escapes, whitespace, `'@'`, control/BiDi characters, and
/// non-ASCII homoglyphs with zero truncation.
///
/// Returns an empty string if the sanitized handle is empty so `"@pen"` is
/// never emitted.
pub fn format_sender_display(handle: &str, remote_pen: Option<&str>) -> String {
    let clean_handle = sanitize_single_line(handle);
    if clean_handle.is_empty() {
        return String::new();
    }
    match remote_pen {
        Some(pen) => {
            let clean_pen = sanitize_single_line(pen);
            if clean_pen.is_empty() {
                clean_handle
            } else {
                format!("{clean_handle}@{clean_pen}")
            }
        }
        None => clean_handle,
    }
}

/// Strips ANSI CSI, OSC, DCS, APC, PM, SOS, and 2-byte ESC sequences and retains
/// only safe single-line ASCII identifier characters (`[A-Za-z0-9._-]`) with
/// zero truncation.
fn sanitize_single_line(raw: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        Escape,
        EscIntermediate,
        Csi,
        Osc,
        OscEsc,
        StringSeq,
        StringSeqEsc,
    }

    let mut out = String::with_capacity(raw.len());
    let mut state = State::Normal;

    for ch in raw.chars() {
        let mut reprocess = true;
        while reprocess {
            reprocess = false;
            match state {
                State::Normal => match ch {
                    '\x1b' => state = State::Escape,
                    '\u{009B}' => state = State::Csi,
                    '\u{009D}' => state = State::Osc,
                    '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => state = State::StringSeq,
                    c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') => out.push(c),
                    _ => {}
                },
                State::Escape => match ch {
                    '[' => state = State::Csi,
                    ']' => state = State::Osc,
                    'P' | 'X' | '^' | '_' => state = State::StringSeq,
                    '\x1b' => state = State::Escape,
                    c if (0x20..=0x2F).contains(&(c as u32)) => state = State::EscIntermediate,
                    c if (0x30..=0x7E).contains(&(c as u32)) => state = State::Normal,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::EscIntermediate => match ch {
                    c if (0x20..=0x2F).contains(&(c as u32)) => {}
                    c if (0x30..=0x7E).contains(&(c as u32)) => state = State::Normal,
                    '\x1b' => state = State::Escape,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::Csi => match ch as u32 {
                    0x20..=0x3F => {}
                    0x40..=0x7E => state = State::Normal,
                    _ => {
                        state = State::Normal;
                        reprocess = true;
                    }
                },
                State::Osc => match ch {
                    '\x07' | '\u{009C}' => state = State::Normal,
                    '\x1b' => state = State::OscEsc,
                    _ => {}
                },
                State::OscEsc => match ch {
                    '\\' => state = State::Normal,
                    '\x1b' => state = State::OscEsc,
                    _ => state = State::Osc,
                },
                State::StringSeq => match ch {
                    '\u{009C}' => state = State::Normal,
                    '\x1b' => state = State::StringSeqEsc,
                    _ => {}
                },
                State::StringSeqEsc => match ch {
                    '\\' => state = State::Normal,
                    '\x1b' => state = State::StringSeqEsc,
                    _ => state = State::StringSeq,
                },
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hogman_dag::{
        AddDeviceOp, DeletePenOp, DirectorySnapshot, Ed25519Signature, EntryHash,
        GeneratedRecoveryBundle, GenesisOp, Gmk, GrantSubPenAdminOp, HybridKemKeyPair, LogOp,
        PROTOCOL_VERSION, ScopeSalt, SelfRevokeDeviceOp, SigAlg, SubPenAddMemberOp,
        UnsignedLogEntry, WrapAlg, compute_dns_scope_commit, compute_key_commit, encrypt_directory,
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

        let verifier = PenAuthorityVerifier(&fx.state);

        // Active devices authorized for PenWide and DirectMessage
        verifier
            .verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            )
            .unwrap();
        verifier
            .verify_peer_authorized(
                &bob_cred,
                bob_cred.device_pubkey.as_bytes(),
                &RoomScope::DirectMessage,
            )
            .unwrap();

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
            PenAuthorityVerifier(&revoked_state).verify_peer_authorized(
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
            PenAuthorityVerifier(&deleting_state).verify_peer_authorized(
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
            PenAuthorityVerifier(&frozen_state).verify_peer_authorized(
                &alice_cred,
                alice_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::PenNotActive)
        ));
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
    fn format_sender_display_strips_ansi_and_controls_without_truncation() {
        assert_eq!(format_sender_display("alice", None), "alice");
        assert_eq!(
            format_sender_display("alice", Some("remote-pen")),
            "alice@remote-pen"
        );

        let long_handle = "a".repeat(120);
        let formatted = format_sender_display(
            &format!("\x1b[31m{long_handle}\n\x1b[0m\u{202E}"),
            Some("\x1b]0;title\x07pen\r\t-one"),
        );
        assert_eq!(formatted, format!("{long_handle}@pen-one"));
        assert_eq!(format_sender_display("alice", Some("\x1b[31m\n")), "alice");

        // '@' spoofing, spaces/tabs, Cyrillic homoglyph, and empty handle
        assert_eq!(
            format_sender_display("admin@trusted-pen", Some("evil")),
            "admintrusted-pen@evil"
        );
        assert_eq!(
            format_sender_display("ali ce\t\r\n", Some("pen \t one")),
            "alice@penone"
        );
        assert_eq!(format_sender_display("\u{0430}lice", None), "lice");
        assert_eq!(format_sender_display("", Some("pen")), "");
        assert_eq!(
            format_sender_display("\x1b[31m\u{202E} @\t", Some("pen")),
            ""
        );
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

        PenAuthorityVerifier(&state)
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
            PenAuthorityVerifier(&state).verify_peer_authorized(
                &host_cred,
                host_cred.device_pubkey.as_bytes(),
                &RoomScope::PenWide,
            ),
            Err(CommsError::Unauthorized(_))
        ));
    }
}
