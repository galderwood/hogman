//! `HGO1` canonical CBOR password-sealed owner vault format (`I-137` Phase 1).
//!
//! Security contracts enforced fail-closed BEFORE running Argon2id:
//! - Magic `b"HGO1"` (4 bytes) || RFC 8949 canonical integer-keyed CBOR envelope
//!   (`decode_canonical_value_int_keys`, rejecting unknown/duplicate keys, tags, floats,
//!   indefinite lengths, and trailing bytes).
//! - Pinned `Algorithm::Argon2id` and `Version::V0x13` (never header-controlled).
//! - Hard pre-KDF bounds (`64 MiB <= mem_kib <= 512 MiB`, `3 <= time_cost <= 16`,
//!   `1 <= lanes <= 4`, `mem_kib >= 8 * lanes`, `salt == 32 B`, `nonce == 24 B`,
//!   `16 <= ciphertext <= 16_384 B`) checked before allocating Argon2id memory.
//! - Typed canonical CBOR AAD binding domain, build channel (`"prod"` / `"dev"`), bundle kind,
//!   pen `GroupId`, and the authenticated header (including `public_meta`).
//! - Immediate RAII `ZeroizingCborValue` scrub on decoded plaintext CBOR `Value`s and strict
//!   post-decrypt cryptographic verification (`sk_owner.public_key() == public_meta.pk_owner`,
//!   `owner_ek_hash` match, `target_epoch` match).

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use hogman_dag::cbor::{
    CborField, CborMapBuilder, CborMapReader, CborValue, ZeroizingCborValue, cbor_bytes, cbor_text,
    cbor_u64, decode_canonical_value_int_keys, encode_canonical_value_int_keys_owned, expect_bytes,
    expect_fixed_bytes, expect_u64,
};
use hogman_dag::{
    CanonicalCbor, DagError, Ed25519PublicKey, Ed25519SecretKey, GroupId, HybridKemKeyPair,
    compute_owner_ek_hash,
};

use hogman_client_core::state::{decode_hybrid_kem_keypair, encode_hybrid_kem_keypair};
use hogman_client_core::{CliError, Result};

use crate::owner_vault::{HGO1_VAULT_MAGIC, UnlockedOwnerKeys};

/// `HGO1` envelope schema version.
pub const HGO1_VERSION: u8 = 1;

/// `HGO1` AAD domain tag.
const HGO1_AAD_DOMAIN: &[u8] = b"hogman-owner-vault-v1";

/// Minimum permitted owner password length in Unicode scalar values for new locks/rotations.
pub const MIN_OWNER_PASSWORD_CHARS: usize = 12;

/// Maximum permitted owner password length in UTF-8 bytes (reject without truncating).
pub const MAX_OWNER_PASSWORD_BYTES: usize = 1024;

/// Default Argon2id memory cost (`64 MiB`).
pub const DEFAULT_ARGON2_MEM_KIB: u32 = 65_536;
/// Minimum permitted Argon2id memory cost (`64 MiB`, pre-KDF downgrade floor).
pub const MIN_ARGON2_MEM_KIB: u32 = 65_536;
/// Maximum permitted Argon2id memory cost (`512 MiB`, pre-KDF OOM ceiling).
pub const MAX_ARGON2_MEM_KIB: u32 = 524_288;

/// Default Argon2id iterations (`time_cost = 3`).
pub const DEFAULT_ARGON2_TIME_COST: u32 = 3;
/// Minimum permitted Argon2id iterations (pre-KDF downgrade floor).
pub const MIN_ARGON2_TIME_COST: u32 = 3;
/// Maximum permitted Argon2id iterations (pre-KDF CPU DoS ceiling).
pub const MAX_ARGON2_TIME_COST: u32 = 16;

/// Default Argon2id parallelism (`lanes = 1`).
pub const DEFAULT_ARGON2_LANES: u32 = 1;
/// Minimum permitted Argon2id lanes.
pub const MIN_ARGON2_LANES: u32 = 1;
/// Maximum permitted Argon2id lanes.
pub const MAX_ARGON2_LANES: u32 = 4;

/// Maximum permitted AEAD ciphertext length (`16 KiB`, comfortably above `sk_owner + owner_kem`).
pub const MAX_HGO1_CIPHERTEXT_BYTES: usize = 16 * 1024;
/// Minimum AEAD ciphertext length (16-byte Poly1305 tag).
pub const MIN_HGO1_CIPHERTEXT_BYTES: usize = 16;

/// Build-channel environment tag bound into `HGO1` AAD so prod and `dev-client` vaults are
/// cryptographically domain-separated. Sourced directly from
/// [`hogman_client_core::dev_guard::BUILD_CHANNEL_TAG`] so `hogman-owner-keys` defines zero
/// `dev-client` feature flag of its own (`RT-2` / `RT-12`).
pub const fn current_hgo1_env_tag() -> &'static str {
    hogman_client_core::dev_guard::BUILD_CHANNEL_TAG
}

/// Logical bundle type encoded in `HGO1` key `1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Hgo1BundleKind {
    Active = 1,
    Pending = 2,
}

impl CborField for Hgo1BundleKind {
    fn to_cbor_field(&self) -> hogman_dag::Result<CborValue> {
        Ok(cbor_u64(u64::from(*self as u8)))
    }

    fn from_cbor_field(value: &CborValue) -> hogman_dag::Result<Self> {
        match expect_u64(value)? {
            1 => Ok(Self::Active),
            2 => Ok(Self::Pending),
            other => Err(DagError::CanonicalCbor(format!(
                "unknown HGO1 bundle_kind {other}"
            ))),
        }
    }
}

/// Vault key-derivation / unwrapping provider encoded in `HGO1` key `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Hgo1Provider {
    Argon2idPassword = 1,
}

impl CborField for Hgo1Provider {
    fn to_cbor_field(&self) -> hogman_dag::Result<CborValue> {
        Ok(cbor_u64(u64::from(*self as u8)))
    }

    fn from_cbor_field(value: &CborValue) -> hogman_dag::Result<Self> {
        match expect_u64(value)? {
            1 => Ok(Self::Argon2idPassword),
            other => Err(DagError::CanonicalCbor(format!(
                "unsupported HGO1 vault provider {other} (upgrade hogman to open this vault)"
            ))),
        }
    }
}

/// Pinned Argon2id v0x13 parameters stored in `HGO1` key `3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hgo1KdfParams {
    pub salt: [u8; 32],
    pub mem_kib: u32,
    pub time_cost: u32,
    pub lanes: u32,
}

impl Hgo1KdfParams {
    /// Generates fresh default KDF parameters (`64 MiB`, `t=3`, `p=1`, 32-byte CSPRNG salt).
    pub fn generate_default() -> Result<Self> {
        let mut salt = [0u8; 32];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| CliError::Config("OS CSPRNG failed generating HGO1 salt".to_owned()))?;
        Ok(Self {
            salt,
            mem_kib: DEFAULT_ARGON2_MEM_KIB,
            time_cost: DEFAULT_ARGON2_TIME_COST,
            lanes: DEFAULT_ARGON2_LANES,
        })
    }

    fn validate_cbor(&self) -> hogman_dag::Result<()> {
        if !(MIN_ARGON2_MEM_KIB..=MAX_ARGON2_MEM_KIB).contains(&self.mem_kib) {
            return Err(DagError::CanonicalCbor(format!(
                "HGO1 Argon2id mem_kib {} outside permitted bounds ({MIN_ARGON2_MEM_KIB}..={MAX_ARGON2_MEM_KIB})",
                self.mem_kib
            )));
        }
        if !(MIN_ARGON2_TIME_COST..=MAX_ARGON2_TIME_COST).contains(&self.time_cost) {
            return Err(DagError::CanonicalCbor(format!(
                "HGO1 Argon2id time_cost {} outside permitted bounds ({MIN_ARGON2_TIME_COST}..={MAX_ARGON2_TIME_COST})",
                self.time_cost
            )));
        }
        if !(MIN_ARGON2_LANES..=MAX_ARGON2_LANES).contains(&self.lanes) {
            return Err(DagError::CanonicalCbor(format!(
                "HGO1 Argon2id lanes {} outside permitted bounds ({MIN_ARGON2_LANES}..={MAX_ARGON2_LANES})",
                self.lanes
            )));
        }
        if self.mem_kib < 8 * self.lanes {
            return Err(DagError::CanonicalCbor(format!(
                "HGO1 Argon2id mem_kib {} must be >= 8 * lanes ({})",
                self.mem_kib,
                8 * self.lanes
            )));
        }
        Ok(())
    }

    /// Enforces hard pre-KDF floor and ceiling bounds before allocating Argon2id memory.
    pub fn validate(&self) -> Result<()> {
        self.validate_cbor()
            .map_err(|err| CliError::Config(err.to_string()))
    }
}

hogman_dag::cbor_map!(Hgo1KdfParams, validate = Self::validate_cbor {
    0 => salt,
    1 => mem_kib,
    2 => time_cost,
    3 => lanes,
});

/// Authenticated cleartext metadata stored in `HGO1` key `4` so `hogman daemon`, `status`,
/// `doctor`, `leave`, and `autorenew` inspect ownership and staged epochs without decrypting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hgo1PublicMeta {
    pub staged_epoch: Option<u64>,
    pub pk_owner: Option<Ed25519PublicKey>,
    pub owner_ek_hash: Option<[u8; 32]>,
}

impl Hgo1PublicMeta {
    fn validate_cbor(&self) -> hogman_dag::Result<()> {
        if let Some(pk) = self.pk_owner {
            pk.validate()?;
        }
        Ok(())
    }

    fn validate_for_kind(&self, bundle_kind: Hgo1BundleKind) -> hogman_dag::Result<()> {
        match bundle_kind {
            Hgo1BundleKind::Active => {
                if self.staged_epoch.is_some() {
                    return Err(DagError::CanonicalCbor(
                        "HGO1 Active bundle must not carry staged_epoch".to_owned(),
                    ));
                }
                if self.pk_owner.is_none() {
                    return Err(DagError::CanonicalCbor(
                        "HGO1 Active bundle missing pk_owner in public_meta".to_owned(),
                    ));
                }
            }
            Hgo1BundleKind::Pending => {
                if self.staged_epoch.is_none() {
                    return Err(DagError::CanonicalCbor(
                        "HGO1 Pending bundle missing staged_epoch in public_meta".to_owned(),
                    ));
                }
                if self.pk_owner.is_none() && self.owner_ek_hash.is_none() {
                    return Err(DagError::CanonicalCbor(
                        "HGO1 Pending bundle must carry pk_owner and/or owner_ek_hash".to_owned(),
                    ));
                }
            }
        }
        self.validate_cbor()
    }
}

hogman_dag::cbor_map!(Hgo1PublicMeta, validate = Self::validate_cbor {
    0 => opt staged_epoch,
    1 => opt pk_owner,
    2 => opt owner_ek_hash,
});

/// Parsed cleartext header of an `HGO1` vault bundle (inspectable with zero KDF/decryption).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hgo1Header {
    pub version: u8,
    pub bundle_kind: Hgo1BundleKind,
    pub provider: Hgo1Provider,
    pub kdf_params: Option<Hgo1KdfParams>,
    pub public_meta: Hgo1PublicMeta,
    pub nonce: [u8; 24],
}

impl Hgo1Header {
    fn validate_cbor(&self) -> hogman_dag::Result<()> {
        if self.version != HGO1_VERSION {
            return Err(DagError::CanonicalCbor(format!(
                "unsupported HGO1 vault version {} (expected {HGO1_VERSION})",
                self.version
            )));
        }
        match (self.provider, self.kdf_params.as_ref()) {
            (Hgo1Provider::Argon2idPassword, Some(kdf)) => kdf.validate_cbor()?,
            (Hgo1Provider::Argon2idPassword, None) => {
                return Err(DagError::CanonicalCbor(
                    "HGO1 Argon2id vault missing kdf_params".to_owned(),
                ));
            }
        }
        self.public_meta.validate_for_kind(self.bundle_kind)
    }
}

hogman_dag::cbor_map!(Hgo1Header, validate = Self::validate_cbor {
    0 => version,
    1 => bundle_kind,
    2 => provider,
    3 => opt kdf_params,
    4 => public_meta,
    5 => nonce,
});

struct Hgo1Envelope {
    version: u8,
    bundle_kind: Hgo1BundleKind,
    provider: Hgo1Provider,
    kdf_params: Option<Hgo1KdfParams>,
    public_meta: Hgo1PublicMeta,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl Hgo1Envelope {
    fn validate_cbor(&self) -> hogman_dag::Result<()> {
        if self.version != HGO1_VERSION {
            return Err(DagError::CanonicalCbor(format!(
                "unsupported HGO1 vault version {} (expected {HGO1_VERSION})",
                self.version
            )));
        }
        match (self.provider, self.kdf_params.as_ref()) {
            (Hgo1Provider::Argon2idPassword, Some(kdf)) => kdf.validate_cbor()?,
            (Hgo1Provider::Argon2idPassword, None) => {
                return Err(DagError::CanonicalCbor(
                    "HGO1 Argon2id vault missing kdf_params".to_owned(),
                ));
            }
        }
        self.public_meta.validate_for_kind(self.bundle_kind)?;
        if !(MIN_HGO1_CIPHERTEXT_BYTES..=MAX_HGO1_CIPHERTEXT_BYTES).contains(&self.ciphertext.len())
        {
            return Err(DagError::CanonicalCbor(format!(
                "HGO1 ciphertext length {} outside permitted bounds ({MIN_HGO1_CIPHERTEXT_BYTES}..={MAX_HGO1_CIPHERTEXT_BYTES})",
                self.ciphertext.len()
            )));
        }
        Ok(())
    }

    fn into_parts(self) -> (Hgo1Header, Vec<u8>) {
        (
            Hgo1Header {
                version: self.version,
                bundle_kind: self.bundle_kind,
                provider: self.provider,
                kdf_params: self.kdf_params,
                public_meta: self.public_meta,
                nonce: self.nonce,
            },
            self.ciphertext,
        )
    }
}

hogman_dag::cbor_map!(Hgo1Envelope, validate = Self::validate_cbor {
    0 => version,
    1 => bundle_kind,
    2 => provider,
    3 => opt kdf_params,
    4 => public_meta,
    5 => nonce,
    6 => ciphertext,
});

/// Decrypted staged pending owner key bundle (`pending-owner-vault-<gid>.key`).
pub struct UnlockedPendingOwnerKeys {
    pub target_epoch: u64,
    pub pending_sk_owner: Option<Ed25519SecretKey>,
    pub pending_owner_kem: Option<HybridKemKeyPair>,
}

impl std::fmt::Debug for UnlockedPendingOwnerKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedPendingOwnerKeys")
            .field("target_epoch", &self.target_epoch)
            .field(
                "pending_pk_owner",
                &self
                    .pending_sk_owner
                    .as_ref()
                    .map(|sk| sk.public_key().to_hex()),
            )
            .field("pending_sk_owner", &"[REDACTED]")
            .field("has_pending_owner_kem", &self.pending_owner_kem.is_some())
            .finish()
    }
}

/// Validates a newly chosen owner password (used on `hogman key lock`, `hogman key passwd`,
/// `hogman init --lock`, and `hogman recover --lock`).
///
/// Never trims leading or trailing spaces so interactive input and `--password-file` match
/// byte-for-byte.
pub fn validate_new_owner_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(CliError::Config(
            "owner password must not be empty".to_owned(),
        ));
    }
    if password.len() > MAX_OWNER_PASSWORD_BYTES {
        return Err(CliError::Config(format!(
            "owner password exceeds maximum length of {MAX_OWNER_PASSWORD_BYTES} bytes"
        )));
    }
    if password.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CliError::Config(
            "owner password must not contain NUL or ASCII control characters".to_owned(),
        ));
    }
    if password.chars().count() < MIN_OWNER_PASSWORD_CHARS {
        return Err(CliError::Config(format!(
            "owner password must be at least {MIN_OWNER_PASSWORD_CHARS} characters long"
        )));
    }
    Ok(())
}

/// Validates an unlock password (forward-compatible: accepts any non-empty password within byte
/// bounds with zero embedded NULs).
pub fn validate_unlock_owner_password(password: &str) -> Result<()> {
    if password.is_empty() {
        return Err(CliError::Config(
            "owner password must not be empty".to_owned(),
        ));
    }
    if password.len() > MAX_OWNER_PASSWORD_BYTES {
        return Err(CliError::Config(format!(
            "owner password exceeds maximum length of {MAX_OWNER_PASSWORD_BYTES} bytes"
        )));
    }
    if password.as_bytes().contains(&0) {
        return Err(CliError::Config(
            "owner password must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Strips strictly a single trailing `\r\n` or `\n` line ending from password bytes/text
/// without touching leading or trailing spaces.
pub fn strip_single_trailing_newline(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

fn build_hgo1_aad(env_tag: &str, group_id: GroupId, header: &Hgo1Header) -> Result<Vec<u8>> {
    let aad_val = CborValue::Array(vec![
        cbor_bytes(HGO1_AAD_DOMAIN),
        cbor_text(env_tag),
        cbor_u64(u64::from(header.bundle_kind as u8)),
        cbor_bytes(group_id.as_bytes()),
        header.to_cbor_value()?,
    ]);
    Ok(encode_canonical_value_int_keys_owned(aad_val)?)
}

fn derive_kek_argon2id(password: &str, kdf: &Hgo1KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    kdf.validate()?;
    let params = Params::new(kdf.mem_kib, kdf.time_cost, kdf.lanes, Some(32))
        .map_err(|err| CliError::Config(format!("invalid HGO1 Argon2id parameters: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), &kdf.salt, kek.as_mut())
        .map_err(|err| CliError::Config(format!("HGO1 Argon2id key derivation failed: {err}")))?;
    Ok(kek)
}

fn parse_hgo1_envelope(bytes: &[u8]) -> Result<(Hgo1Header, Vec<u8>)> {
    if bytes.len() < HGO1_VAULT_MAGIC.len() || &bytes[..4] != HGO1_VAULT_MAGIC {
        return Err(CliError::Config(
            "missing HGO1 vault header magic".to_owned(),
        ));
    }
    Ok(Hgo1Envelope::from_canonical_cbor(&bytes[4..])?.into_parts())
}

/// Parses and validates ONLY the cleartext `HGO1` header (including `public_meta` and KDF
/// bounds) without running Argon2id or decrypting secret keys.
pub fn parse_hgo1_header(bytes: &[u8]) -> Result<Hgo1Header> {
    Ok(parse_hgo1_envelope(bytes)?.0)
}

fn compute_opt_ek_hash(owner_kem: Option<&HybridKemKeyPair>) -> Result<Option<[u8; 32]>> {
    match owner_kem {
        Some(kem) => Ok(Some(compute_owner_ek_hash(&kem.public_key()?)?)),
        None => Ok(None),
    }
}

fn verify_decrypted_owner_meta(
    kind_label: &str,
    public_meta: &Hgo1PublicMeta,
    sk_owner: Option<&Ed25519SecretKey>,
    owner_kem: Option<&HybridKemKeyPair>,
) -> Result<()> {
    let actual_pk = sk_owner.map(Ed25519SecretKey::public_key);
    if public_meta.pk_owner != actual_pk {
        return Err(CliError::Config(format!(
            "HGO1 {kind_label} vault decrypted sk_owner does not match authenticated public_meta.pk_owner"
        )));
    }
    let actual_ek_hash = compute_opt_ek_hash(owner_kem)?;
    if public_meta.owner_ek_hash != actual_ek_hash {
        return Err(CliError::Config(format!(
            "HGO1 {kind_label} vault decrypted owner_kem does not match authenticated public_meta.owner_ek_hash"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seal_hgo1_bundle_inner(
    env_tag: &str,
    group_id: GroupId,
    bundle_kind: Hgo1BundleKind,
    staged_epoch: Option<u64>,
    sk_owner: Option<&Ed25519SecretKey>,
    owner_kem: Option<&HybridKemKeyPair>,
    password: &str,
    kdf: Hgo1KdfParams,
) -> Result<Zeroizing<Vec<u8>>> {
    let public_meta = Hgo1PublicMeta {
        staged_epoch,
        pk_owner: sk_owner.map(Ed25519SecretKey::public_key),
        owner_ek_hash: compute_opt_ek_hash(owner_kem)?,
    };
    public_meta.validate_for_kind(bundle_kind)?;
    kdf.validate()?;

    let mut b = CborMapBuilder::new();
    match bundle_kind {
        Hgo1BundleKind::Active => {
            let sk = sk_owner.ok_or_else(|| {
                CliError::Config("HGO1 Active bundle requires sk_owner".to_owned())
            })?;
            b.insert(0, cbor_bytes(sk.as_bytes()));
            if let Some(kem) = owner_kem {
                let encoded = encode_hybrid_kem_keypair(kem)?;
                b.insert(1, cbor_bytes(encoded.as_slice()));
            }
        }
        Hgo1BundleKind::Pending => {
            let target_epoch = staged_epoch.ok_or_else(|| {
                CliError::Config("HGO1 Pending bundle requires staged_epoch".to_owned())
            })?;
            b.insert(0, cbor_u64(target_epoch));
            if let Some(sk) = sk_owner {
                b.insert(1, cbor_bytes(sk.as_bytes()));
            }
            if let Some(kem) = owner_kem {
                let encoded = encode_hybrid_kem_keypair(kem)?;
                b.insert(2, cbor_bytes(encoded.as_slice()));
            }
        }
    }
    let plaintext_cbor = Zeroizing::new(encode_canonical_value_int_keys_owned(b.build())?);

    let mut nonce = [0u8; 24];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| CliError::Config("OS CSPRNG failed generating HGO1 nonce".to_owned()))?;

    let header = Hgo1Header {
        version: HGO1_VERSION,
        bundle_kind,
        provider: Hgo1Provider::Argon2idPassword,
        kdf_params: Some(kdf.clone()),
        public_meta,
        nonce,
    };

    let aad = build_hgo1_aad(env_tag, group_id, &header)?;
    let kek = derive_kek_argon2id(password, &kdf)?;
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let xnonce: XNonce = nonce.into();
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext_cbor.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| CliError::Config("HGO1 AEAD encryption failed".to_owned()))?;

    let envelope = Hgo1Envelope {
        version: header.version,
        bundle_kind: header.bundle_kind,
        provider: header.provider,
        kdf_params: header.kdf_params,
        public_meta: header.public_meta,
        nonce: header.nonce,
        ciphertext,
    };
    let cbor = envelope.to_canonical_cbor()?;
    let mut out = Zeroizing::new(Vec::with_capacity(HGO1_VAULT_MAGIC.len() + cbor.len()));
    out.extend_from_slice(HGO1_VAULT_MAGIC);
    out.extend_from_slice(&cbor);
    Ok(out)
}

fn unseal_hgo1_plaintext(
    env_tag: &str,
    group_id: GroupId,
    expected_kind: Hgo1BundleKind,
    bytes: &[u8],
    password: &str,
) -> Result<(Hgo1Header, ZeroizingCborValue)> {
    validate_unlock_owner_password(password)?;
    let (header, ciphertext) = parse_hgo1_envelope(bytes)?;
    if header.bundle_kind != expected_kind {
        return Err(CliError::Config(format!(
            "HGO1 vault bundle_kind mismatch: expected {:?}, got {:?}",
            expected_kind, header.bundle_kind
        )));
    }
    let kdf = header
        .kdf_params
        .as_ref()
        .ok_or_else(|| CliError::Config("HGO1 vault missing Argon2id kdf_params".to_owned()))?;
    let aad = build_hgo1_aad(env_tag, group_id, &header)?;
    let kek = derive_kek_argon2id(password, kdf)?;
    let cipher = XChaCha20Poly1305::new((&*kek).into());
    let xnonce: XNonce = header.nonce.into();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| CliError::WrongOwnerPassword)?,
    );
    let val = ZeroizingCborValue::new(decode_canonical_value_int_keys(&plaintext)?);
    Ok((header, val))
}

/// Seals an active pen-owner bundle (`sk_owner` + optional `owner_kem`) into an atomic `HGO1`
/// canonical CBOR blob using default Argon2id parameters (`64 MiB`, `t=3`, `p=1`).
pub fn seal_active_hgo1_bundle(
    group_id: GroupId,
    sk_owner: &Ed25519SecretKey,
    owner_kem: Option<&HybridKemKeyPair>,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    seal_hgo1_bundle_inner(
        current_hgo1_env_tag(),
        group_id,
        Hgo1BundleKind::Active,
        None,
        Some(sk_owner),
        owner_kem,
        password,
        Hgo1KdfParams::generate_default()?,
    )
}

/// Decrypts and verifies an active `HGO1` vault bundle (`owner-vault-<gid>.key`), immediately
/// zeroizing the decoded CBOR value and verifying `pk_owner` / `owner_ek_hash` against
/// `public_meta`.
pub fn unseal_active_hgo1_bundle(
    group_id: GroupId,
    bytes: &[u8],
    password: &str,
) -> Result<UnlockedOwnerKeys> {
    unseal_active_hgo1_bundle_with_env(current_hgo1_env_tag(), group_id, bytes, password)
}

pub(crate) fn unseal_active_hgo1_bundle_with_env(
    env_tag: &str,
    group_id: GroupId,
    bytes: &[u8],
    password: &str,
) -> Result<UnlockedOwnerKeys> {
    let (header, val) =
        unseal_hgo1_plaintext(env_tag, group_id, Hgo1BundleKind::Active, bytes, password)?;
    let mut r = CborMapReader::new(&val)?;
    let sk_bytes = Zeroizing::new(expect_fixed_bytes::<32>(r.take_required(0)?)?);
    let owner_kem = match r.take_optional(1) {
        Some(kv) => Some(decode_hybrid_kem_keypair(expect_bytes(kv)?)?),
        None => None,
    };
    r.finish()?;
    let sk_owner = Ed25519SecretKey::from_bytes(*sk_bytes);
    verify_decrypted_owner_meta("Active", &header.public_meta, Some(&sk_owner), owner_kem.as_ref())?;
    Ok(UnlockedOwnerKeys {
        sk_owner,
        owner_kem,
    })
}

/// Seals a staged pending owner bundle (`pending-owner-vault-<gid>.key`) prior to `RotateOwner`
/// or `CommitOwnerEk`.
pub fn seal_pending_hgo1_bundle(
    group_id: GroupId,
    target_epoch: u64,
    pending_sk_owner: Option<&Ed25519SecretKey>,
    pending_owner_kem: Option<&HybridKemKeyPair>,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if pending_sk_owner.is_none() && pending_owner_kem.is_none() {
        return Err(CliError::Config(
            "HGO1 Pending bundle requires pending_sk_owner and/or pending_owner_kem".to_owned(),
        ));
    }
    seal_hgo1_bundle_inner(
        current_hgo1_env_tag(),
        group_id,
        Hgo1BundleKind::Pending,
        Some(target_epoch),
        pending_sk_owner,
        pending_owner_kem,
        password,
        Hgo1KdfParams::generate_default()?,
    )
}

/// Decrypts and verifies a staged pending `HGO1` vault bundle (`pending-owner-vault-<gid>.key`).
pub fn unseal_pending_hgo1_bundle(
    group_id: GroupId,
    bytes: &[u8],
    password: &str,
) -> Result<UnlockedPendingOwnerKeys> {
    let (header, val) = unseal_hgo1_plaintext(
        current_hgo1_env_tag(),
        group_id,
        Hgo1BundleKind::Pending,
        bytes,
        password,
    )?;
    let mut r = CborMapReader::new(&val)?;
    let target_epoch = expect_u64(r.take_required(0)?)?;
    let pending_sk_owner = match r.take_optional(1) {
        Some(sv) => {
            let sk_bytes = Zeroizing::new(expect_fixed_bytes::<32>(sv)?);
            Some(Ed25519SecretKey::from_bytes(*sk_bytes))
        }
        None => None,
    };
    let pending_owner_kem = match r.take_optional(2) {
        Some(kv) => Some(decode_hybrid_kem_keypair(expect_bytes(kv)?)?),
        None => None,
    };
    r.finish()?;

    if header.public_meta.staged_epoch != Some(target_epoch) {
        return Err(CliError::Config(
            "HGO1 Pending vault target_epoch mismatch against authenticated public_meta".to_owned(),
        ));
    }
    verify_decrypted_owner_meta(
        "Pending",
        &header.public_meta,
        pending_sk_owner.as_ref(),
        pending_owner_kem.as_ref(),
    )?;
    Ok(UnlockedPendingOwnerKeys {
        target_epoch,
        pending_sk_owner,
        pending_owner_kem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hgo1_active_and_pending_roundtrip_aad_binding_and_header_inspect() {
        let gid = GroupId::generate().unwrap();
        let other_gid = GroupId::generate().unwrap();
        let sk_owner = Ed25519SecretKey::generate().unwrap();
        let owner_kem = HybridKemKeyPair::generate().unwrap();
        let expected_ek_hash = compute_owner_ek_hash(&owner_kem.public_key().unwrap()).unwrap();
        // Spaces preserved without trimming!
        let pw = "  correct horse battery staple  ";
        validate_new_owner_password(pw).unwrap();

        let sealed = seal_active_hgo1_bundle(gid, &sk_owner, Some(&owner_kem), pw).unwrap();
        let hdr = parse_hgo1_header(&sealed).unwrap();
        assert_eq!(hdr.version, HGO1_VERSION);
        assert_eq!(hdr.bundle_kind, Hgo1BundleKind::Active);
        assert_eq!(hdr.provider, Hgo1Provider::Argon2idPassword);
        assert_eq!(hdr.public_meta.pk_owner, Some(sk_owner.public_key()));
        assert_eq!(hdr.public_meta.owner_ek_hash, Some(expected_ek_hash));
        assert_eq!(hdr.public_meta.staged_epoch, None);

        // Correct password unlocks and matches exact keys.
        let unlocked = unseal_active_hgo1_bundle(gid, &sealed, pw).unwrap();
        assert_eq!(unlocked.sk_owner.as_bytes(), sk_owner.as_bytes());
        assert_eq!(
            compute_owner_ek_hash(&unlocked.owner_kem.unwrap().public_key().unwrap()).unwrap(),
            expected_ek_hash
        );

        // Trimmed password MUST NOT match (proves spaces are preserved).
        assert!(matches!(
            unseal_active_hgo1_bundle(gid, &sealed, pw.trim()),
            Err(CliError::WrongOwnerPassword)
        ));

        // Wrong password fails cleanly with WrongOwnerPassword.
        assert!(matches!(
            unseal_active_hgo1_bundle(gid, &sealed, "wrong-password-123"),
            Err(CliError::WrongOwnerPassword)
        ));

        // Cross-pen replay fails AAD verification.
        assert!(matches!(
            unseal_active_hgo1_bundle(other_gid, &sealed, pw),
            Err(CliError::WrongOwnerPassword)
        ));

        // Cross-channel (prod vs dev) replay fails AAD verification.
        let other_env = if current_hgo1_env_tag() == "prod" {
            "dev"
        } else {
            "prod"
        };
        assert!(matches!(
            unseal_active_hgo1_bundle_with_env(other_env, gid, &sealed, pw),
            Err(CliError::WrongOwnerPassword)
        ));

        // Cross-bundle-kind misuse (Active opened as Pending) fails closed BEFORE Argon2id.
        assert!(matches!(
            unseal_pending_hgo1_bundle(gid, &sealed, pw),
            Err(CliError::Config(_))
        ));

        // Pending bundle round-trip.
        let sealed_pending =
            seal_pending_hgo1_bundle(gid, 4, Some(&sk_owner), Some(&owner_kem), pw).unwrap();
        let phdr = parse_hgo1_header(&sealed_pending).unwrap();
        assert_eq!(phdr.bundle_kind, Hgo1BundleKind::Pending);
        assert_eq!(phdr.public_meta.staged_epoch, Some(4));
        assert_eq!(phdr.public_meta.pk_owner, Some(sk_owner.public_key()));
        let punlocked = unseal_pending_hgo1_bundle(gid, &sealed_pending, pw).unwrap();
        assert_eq!(punlocked.target_epoch, 4);
        assert_eq!(
            punlocked.pending_sk_owner.as_ref().unwrap().as_bytes(),
            sk_owner.as_bytes()
        );
        assert!(punlocked.pending_owner_kem.is_some());
        assert!(format!("{punlocked:?}").contains("[REDACTED]"));
    }

    #[test]
    fn hgo1_rejects_pre_kdf_oom_downgrade_trailing_bytes_and_bad_passwords() {
        let sk_owner = Ed25519SecretKey::generate().unwrap();

        let make_tampered = |mem_kib: u64, time_cost: u64, lanes: u64| -> Vec<u8> {
            let mut kdf_b = CborMapBuilder::new();
            kdf_b
                .insert(0, cbor_bytes([0x11u8; 32]))
                .insert(1, cbor_u64(mem_kib))
                .insert(2, cbor_u64(time_cost))
                .insert(3, cbor_u64(lanes));
            let kdf = kdf_b.build();

            let mut pm_b = CborMapBuilder::new();
            pm_b.insert(1, cbor_bytes(sk_owner.public_key().as_bytes()));
            let pm = pm_b.build();

            let mut env_b = CborMapBuilder::new();
            env_b
                .insert(0, cbor_u64(1))
                .insert(1, cbor_u64(1))
                .insert(2, cbor_u64(1))
                .insert(3, kdf)
                .insert(4, pm)
                .insert(5, cbor_bytes([0x22u8; 24]))
                .insert(6, cbor_bytes([0x33u8; 32]));
            let env = env_b.build();
            let mut out = Vec::from(HGO1_VAULT_MAGIC.as_slice());
            out.extend_from_slice(&encode_canonical_value_int_keys_owned(env).unwrap());
            out
        };

        // OOM ceiling (> 512 MiB) rejected BEFORE Argon2id.
        assert!(parse_hgo1_header(&make_tampered(1_048_576, 3, 1)).is_err());
        // KDF downgrade floor (< 64 MiB) rejected BEFORE Argon2id.
        assert!(parse_hgo1_header(&make_tampered(16_384, 3, 1)).is_err());
        // time_cost downgrade (< 3) and CPU DoS (> 16) rejected.
        assert!(parse_hgo1_header(&make_tampered(65_536, 2, 1)).is_err());
        assert!(parse_hgo1_header(&make_tampered(65_536, 17, 1)).is_err());
        // lanes out of bounds (0 or 5) rejected.
        assert!(parse_hgo1_header(&make_tampered(65_536, 3, 0)).is_err());
        assert!(parse_hgo1_header(&make_tampered(65_536, 3, 5)).is_err());

        // Trailing bytes rejected.
        let mut valid_hdr_blob = make_tampered(65_536, 3, 1);
        assert!(parse_hgo1_header(&valid_hdr_blob).is_ok());
        valid_hdr_blob.push(0x00);
        assert!(parse_hgo1_header(&valid_hdr_blob).is_err());

        // Password policy checks.
        assert!(validate_new_owner_password("").is_err());
        assert!(validate_new_owner_password("short-11-ch").is_err());
        assert!(validate_new_owner_password("twelve-chars").is_ok());
        assert!(validate_new_owner_password("has\nnewline-1234").is_err());
        assert!(validate_new_owner_password("has\0nul-byte1234").is_err());
        assert!(validate_new_owner_password(&"a".repeat(MAX_OWNER_PASSWORD_BYTES + 1)).is_err());
        assert_eq!(strip_single_trailing_newline("  keep me  \r\n"), "  keep me  ");
        assert_eq!(strip_single_trailing_newline("  keep me  \n\n"), "  keep me  \n");
    }
}
