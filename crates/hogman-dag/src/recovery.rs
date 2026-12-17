//! Standard BIP-39 24-word offline recovery phrase derivation and hybrid
//! `dk_recovery` AEAD sealing/recovery.
//!
//! A standard 24-word English BIP-39 phrase (zero vendor tie) deterministically derives:
//! - `sk_recovery = Ed25519(BLAKE3("hogman-v2-recovery-sig" || seed))`
//! - `KEK_recovery = BLAKE3("hogman-v2-recovery-kek" || seed)`
//!
//! `KEK_recovery` AEAD-encrypts `(dk_mlkem_recovery, ek_mlkem_recovery, sk_x25519_recovery, ek_x25519_recovery)`
//! into `EncryptedRecoveryDk` (`enc_dk_recovery`) stored in `Genesis` and `RotateRecoveryKey`
//! (both spine entries that compaction NEVER prunes).

use std::fmt;

use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::cbor::{
    CanonicalCbor, CborMapBuilder, CborMapReader, cbor_bytes, expect_bytes, expect_fixed_bytes,
};
use crate::crypto::{
    Ed25519PublicKey, Ed25519SecretKey, Gmk, GroupId, HybridKemKeyPair, HybridKemPublicKey,
    WrapAlg, random_bytes, unwrap_gmk,
};
use crate::log::{LogOp, SignedLogEntry};
use crate::{
    DagError, ED25519_PK_LEN, GROUP_ID_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
    RECOVERY_DK_AAD_DOMAIN, RECOVERY_KEK_DOMAIN, RECOVERY_SIG_DOMAIN, Result, X25519_KEY_LEN,
    XCHACHA20_NONCE_LEN,
};

/// Exact plaintext byte length of `(dk_mlkem || ek_mlkem || sk_x25519 || ek_x25519)`.
pub const RECOVERY_DK_PLAINTEXT_LEN: usize =
    ML_KEM_768_DK_LEN + ML_KEM_768_EK_LEN + X25519_KEY_LEN + X25519_KEY_LEN;

/// Exact ciphertext byte length of `enc_dk_recovery` (plaintext + 16-byte Poly1305 tag).
pub const RECOVERY_DK_CIPHERTEXT_LEN: usize = RECOVERY_DK_PLAINTEXT_LEN + 16;

/// Expected BIP-39 word count for Hogman V2 offline recovery phrases.
pub const RECOVERY_WORD_COUNT: usize = 24;

/// Zeroizing wrapper around a 24-word BIP-39 English recovery phrase.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryPhrase {
    mnemonic: Mnemonic,
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryPhrase")
            .field("word_count", &RECOVERY_WORD_COUNT)
            .finish_non_exhaustive()
    }
}

impl RecoveryPhrase {
    /// Generates a fresh 24-word English BIP-39 recovery phrase from 256 bits of OS CSPRNG entropy.
    pub fn generate() -> Result<Self> {
        let mut entropy: [u8; 32] = random_bytes()?;
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy).map_err(|e| {
            entropy.zeroize();
            DagError::InvalidRecovery(format!("failed generating 24-word mnemonic: {e}"))
        })?;
        entropy.zeroize();
        Ok(Self { mnemonic })
    }

    /// Parses and checksum-verifies an English 24-word BIP-39 phrase.
    pub fn parse(phrase: &str) -> Result<Self> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase).map_err(|e| {
            DagError::InvalidRecovery(format!("invalid BIP-39 recovery phrase: {e}"))
        })?;
        if mnemonic.word_count() != RECOVERY_WORD_COUNT {
            return Err(DagError::InvalidRecovery(format!(
                "recovery phrase must be exactly {RECOVERY_WORD_COUNT} words, got {}",
                mnemonic.word_count()
            )));
        }
        Ok(Self { mnemonic })
    }

    /// Returns the space-separated 24-word phrase inside a `Zeroizing<String>`.
    pub fn to_phrase_string(&self) -> Zeroizing<String> {
        let words: Vec<&'static str> = self.mnemonic.words().collect();
        Zeroizing::new(words.join(" "))
    }

    /// Derives `sk_recovery` and `KEK_recovery` from this 24-word phrase using
    /// the standard empty BIP-39 passphrase.
    pub fn derive_secrets(&self) -> RecoveryDerivedSecrets {
        self.derive_secrets_with_passphrase("")
    }

    /// Derives `sk_recovery` and `KEK_recovery` using an optional BIP-39 passphrase.
    pub fn derive_secrets_with_passphrase(&self, passphrase: &str) -> RecoveryDerivedSecrets {
        let seed = Zeroizing::new(self.mnemonic.to_seed(passphrase));

        let mut sig_hasher = blake3::Hasher::new();
        sig_hasher.update(RECOVERY_SIG_DOMAIN);
        sig_hasher.update(seed.as_ref());
        let mut sk_bytes = [0u8; 32];
        sk_bytes.copy_from_slice(sig_hasher.finalize().as_bytes());
        let sk_recovery = Ed25519SecretKey::from_bytes(sk_bytes);
        sk_bytes.zeroize();

        let mut kek_hasher = blake3::Hasher::new();
        kek_hasher.update(RECOVERY_KEK_DOMAIN);
        kek_hasher.update(seed.as_ref());
        let mut kek_recovery = [0u8; 32];
        kek_recovery.copy_from_slice(kek_hasher.finalize().as_bytes());

        RecoveryDerivedSecrets {
            sk_recovery,
            kek_recovery,
        }
    }
}

/// Secrets deterministically derived from a 24-word [`RecoveryPhrase`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryDerivedSecrets {
    sk_recovery: Ed25519SecretKey,
    kek_recovery: [u8; 32],
}

impl fmt::Debug for RecoveryDerivedSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryDerivedSecrets")
            .field("pk_recovery", &self.sk_recovery.public_key())
            .finish_non_exhaustive()
    }
}

impl RecoveryDerivedSecrets {
    /// Returns the derived Ed25519 recovery signing key.
    #[inline]
    pub const fn sk_recovery(&self) -> &Ed25519SecretKey {
        &self.sk_recovery
    }

    /// Returns the derived Ed25519 recovery public key.
    pub fn pk_recovery(&self) -> Ed25519PublicKey {
        self.sk_recovery.public_key()
    }

    /// Returns the 32-byte `KEK_recovery` key used to encrypt/decrypt `enc_dk_recovery`.
    #[inline]
    pub const fn kek_recovery(&self) -> &[u8; 32] {
        &self.kek_recovery
    }
}

/// AEAD-encrypted hybrid recovery decapsulation bundle stored in `Genesis` and `RotateRecoveryKey`.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedRecoveryDk {
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for EncryptedRecoveryDk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedRecoveryDk")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl Serialize for EncryptedRecoveryDk {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(with = "nonce_serde")]
            nonce: &'a [u8; XCHACHA20_NONCE_LEN],
            #[serde(with = "serde_bytes")]
            ciphertext: &'a [u8],
        }
        Wire {
            nonce: &self.nonce,
            ciphertext: &self.ciphertext,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EncryptedRecoveryDk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(with = "nonce_serde_owned")]
            nonce: [u8; XCHACHA20_NONCE_LEN],
            #[serde(with = "serde_bytes")]
            ciphertext: Vec<u8>,
        }
        let w = Wire::deserialize(deserializer)?;
        Ok(Self {
            nonce: w.nonce,
            ciphertext: w.ciphertext,
        })
    }
}

mod nonce_serde {
    use serde::Serializer;

    pub fn serialize<S: Serializer>(
        bytes: &[u8; 24],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serde_bytes::serialize(bytes.as_slice(), serializer)
        }
    }
}

mod nonce_serde_owned {
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 24], D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let raw = hex::decode(&s).map_err(serde::de::Error::custom)?;
            raw.try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"24"))
        } else {
            let raw: serde_bytes::ByteBuf = Deserialize::deserialize(deserializer)?;
            raw.into_vec()
                .try_into()
                .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"24"))
        }
    }
}

impl CanonicalCbor for EncryptedRecoveryDk {
    fn to_cbor_value(&self) -> Result<Value> {
        if self.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
            return Err(DagError::InvalidRecovery(format!(
                "enc_dk_recovery ciphertext must be {RECOVERY_DK_CIPHERTEXT_LEN} bytes, got {}",
                self.ciphertext.len()
            )));
        }
        let mut map = CborMapBuilder::new();
        map.insert(0, cbor_bytes(self.nonce.as_slice()))
            .insert(1, cbor_bytes(self.ciphertext.as_slice()));
        Ok(map.build())
    }

    fn from_cbor_value(value: &Value) -> Result<Self> {
        let mut r = CborMapReader::new(value)?;
        let nonce = expect_fixed_bytes::<XCHACHA20_NONCE_LEN>(r.take_required(0)?)?;
        let ciphertext = expect_bytes(r.take_required(1)?)?.to_vec();
        r.finish()?;
        if ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
            return Err(DagError::InvalidRecovery(format!(
                "enc_dk_recovery ciphertext must be {RECOVERY_DK_CIPHERTEXT_LEN} bytes, got {}",
                ciphertext.len()
            )));
        }
        Ok(Self { nonce, ciphertext })
    }
}

fn recovery_dk_aad(
    group_id: &GroupId,
    recovery_epoch: u64,
    pk_recovery: &Ed25519PublicKey,
    ek_recovery: &HybridKemPublicKey,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        RECOVERY_DK_AAD_DOMAIN.len()
            + GROUP_ID_LEN
            + 8
            + ED25519_PK_LEN
            + X25519_KEY_LEN
            + ML_KEM_768_EK_LEN
            + 2,
    );
    aad.extend_from_slice(RECOVERY_DK_AAD_DOMAIN);
    aad.extend_from_slice(group_id.as_bytes());
    aad.extend_from_slice(&recovery_epoch.to_be_bytes());
    aad.extend_from_slice(pk_recovery.as_bytes());
    aad.extend_from_slice(ek_recovery.ek_x25519.as_bytes());
    aad.extend_from_slice(ek_recovery.ek_mlkem.as_bytes());
    aad.extend_from_slice(&ek_recovery.wrap_alg.as_u16().to_be_bytes());
    aad
}

/// AEAD-encrypts `(dk_mlkem_recovery, ek_mlkem_recovery, sk_x25519_recovery, ek_x25519_recovery)`
/// under `kek_recovery` with full AAD binding `(group_id, recovery_epoch, pk_recovery, ek_recovery)`.
pub fn encrypt_recovery_dk(
    kek_recovery: &[u8; 32],
    group_id: &GroupId,
    recovery_epoch: u64,
    pk_recovery: &Ed25519PublicKey,
    dk_recovery: &HybridKemKeyPair,
) -> Result<EncryptedRecoveryDk> {
    let ek_recovery = dk_recovery.public_key()?;
    ek_recovery.validate()?;

    let mut plaintext = Zeroizing::new(Vec::with_capacity(RECOVERY_DK_PLAINTEXT_LEN));
    plaintext.extend_from_slice(dk_recovery.mlkem().dk_bytes());
    plaintext.extend_from_slice(dk_recovery.mlkem().ek().as_bytes());
    plaintext.extend_from_slice(dk_recovery.x25519_secret().as_bytes());
    plaintext.extend_from_slice(ek_recovery.ek_x25519.as_bytes());
    debug_assert_eq!(plaintext.len(), RECOVERY_DK_PLAINTEXT_LEN);

    let nonce: [u8; XCHACHA20_NONCE_LEN] = random_bytes()?;
    let aad = recovery_dk_aad(group_id, recovery_epoch, pk_recovery, &ek_recovery);
    let cipher = XChaCha20Poly1305::new_from_slice(kek_recovery)
        .map_err(|_| DagError::InvalidRecovery("KEK_recovery init failed".to_owned()))?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DagError::InvalidRecovery("enc_dk_recovery encryption failed".to_owned()))?;

    Ok(EncryptedRecoveryDk { nonce, ciphertext })
}

/// Decrypts `enc_dk_recovery` using `kek_recovery`, validates all decrypted keys,
/// and verifies they match `expected_ek_recovery` exactly.
pub fn decrypt_recovery_dk(
    kek_recovery: &[u8; 32],
    group_id: &GroupId,
    recovery_epoch: u64,
    pk_recovery: &Ed25519PublicKey,
    expected_ek_recovery: &HybridKemPublicKey,
    enc_dk: &EncryptedRecoveryDk,
) -> Result<HybridKemKeyPair> {
    expected_ek_recovery.validate()?;
    if enc_dk.ciphertext.len() != RECOVERY_DK_CIPHERTEXT_LEN {
        return Err(DagError::InvalidRecovery(format!(
            "enc_dk_recovery ciphertext length mismatch: expected {RECOVERY_DK_CIPHERTEXT_LEN}, got {}",
            enc_dk.ciphertext.len()
        )));
    }

    let aad = recovery_dk_aad(group_id, recovery_epoch, pk_recovery, expected_ek_recovery);
    let cipher = XChaCha20Poly1305::new_from_slice(kek_recovery)
        .map_err(|_| DagError::InvalidRecovery("KEK_recovery init failed".to_owned()))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(enc_dk.nonce),
                Payload {
                    msg: &enc_dk.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                DagError::InvalidRecovery(
                    "failed decrypting enc_dk_recovery (wrong phrase or tampered AAD/ciphertext)"
                        .to_owned(),
                )
            })?,
    );

    if pt.len() != RECOVERY_DK_PLAINTEXT_LEN {
        return Err(DagError::InvalidRecovery(
            "decrypted recovery key bundle has unexpected length".to_owned(),
        ));
    }

    let mut offset = 0;
    let mut dk_mlkem = Zeroizing::new([0u8; ML_KEM_768_DK_LEN]);
    dk_mlkem.copy_from_slice(&pt[offset..offset + ML_KEM_768_DK_LEN]);
    offset += ML_KEM_768_DK_LEN;

    let mut ek_mlkem = [0u8; ML_KEM_768_EK_LEN];
    ek_mlkem.copy_from_slice(&pt[offset..offset + ML_KEM_768_EK_LEN]);
    offset += ML_KEM_768_EK_LEN;

    let mut sk_x25519 = Zeroizing::new([0u8; X25519_KEY_LEN]);
    sk_x25519.copy_from_slice(&pt[offset..offset + X25519_KEY_LEN]);
    offset += X25519_KEY_LEN;

    let mut ek_x25519 = [0u8; X25519_KEY_LEN];
    ek_x25519.copy_from_slice(&pt[offset..offset + X25519_KEY_LEN]);

    if ek_mlkem != *expected_ek_recovery.ek_mlkem.as_bytes()
        || ek_x25519 != *expected_ek_recovery.ek_x25519.as_bytes()
    {
        return Err(DagError::InvalidRecovery(
            "decrypted recovery public key bytes do not match Layer-0 ek_recovery".to_owned(),
        ));
    }

    HybridKemKeyPair::from_raw_parts(
        expected_ek_recovery.wrap_alg,
        *dk_mlkem,
        ek_mlkem,
        *sk_x25519,
        ek_x25519,
    )
}

/// Complete generated offline recovery bundle ready to embed into `Genesis` or `RotateRecoveryKey`.
pub struct GeneratedRecoveryBundle {
    pub phrase: RecoveryPhrase,
    pub sk_recovery: Ed25519SecretKey,
    pub pk_recovery: Ed25519PublicKey,
    pub dk_recovery: HybridKemKeyPair,
    pub ek_recovery: HybridKemPublicKey,
    pub enc_dk_recovery: EncryptedRecoveryDk,
}

impl fmt::Debug for GeneratedRecoveryBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedRecoveryBundle")
            .field("pk_recovery", &self.pk_recovery)
            .field("ek_recovery", &self.ek_recovery)
            .finish_non_exhaustive()
    }
}

impl GeneratedRecoveryBundle {
    /// Generates a fresh 24-word recovery phrase, derives `(sk_recovery, KEK_recovery)`,
    /// generates a fresh hybrid `X25519 + ML-KEM-768` recovery KEM keypair, and seals
    /// `enc_dk_recovery` for `(group_id, recovery_epoch)`.
    pub fn generate(
        group_id: &GroupId,
        recovery_epoch: u64,
        wrap_alg: WrapAlg,
    ) -> Result<Self> {
        let phrase = RecoveryPhrase::generate()?;
        let derived = phrase.derive_secrets();
        let pk_recovery = derived.pk_recovery();
        let dk_recovery = HybridKemKeyPair::generate_with_alg(wrap_alg)?;
        let ek_recovery = dk_recovery.public_key()?;
        let enc_dk_recovery = encrypt_recovery_dk(
            derived.kek_recovery(),
            group_id,
            recovery_epoch,
            &pk_recovery,
            &dk_recovery,
        )?;
        Ok(Self {
            phrase,
            sk_recovery: derived.sk_recovery().clone(),
            pk_recovery,
            dk_recovery,
            ek_recovery,
            enc_dk_recovery,
        })
    }

    /// Generates a fresh 24-word recovery bundle together with the deterministic
    /// Genesis [`GroupId`] derived from `(pk_owner, pk_recovery)` (`#4322 #1`),
    /// sealing `enc_dk_recovery` for `(group_id, recovery_epoch = 1)`.
    pub fn generate_for_genesis(
        pk_owner: &Ed25519PublicKey,
        wrap_alg: WrapAlg,
    ) -> Result<(GroupId, Self)> {
        let phrase = RecoveryPhrase::generate()?;
        let derived = phrase.derive_secrets();
        let pk_recovery = derived.pk_recovery();
        let group_id = crate::log::GenesisOp::deterministic_group_id(pk_owner, &pk_recovery);
        let dk_recovery = HybridKemKeyPair::generate_with_alg(wrap_alg)?;
        let ek_recovery = dk_recovery.public_key()?;
        let enc_dk_recovery = encrypt_recovery_dk(
            derived.kek_recovery(),
            &group_id,
            1,
            &pk_recovery,
            &dk_recovery,
        )?;
        Ok((
            group_id,
            Self {
                phrase,
                sk_recovery: derived.sk_recovery().clone(),
                pk_recovery,
                dk_recovery,
                ek_recovery,
                enc_dk_recovery,
            },
        ))
    }
}

/// Authority keys recovered strictly from a 24-word offline phrase plus a `Genesis`
/// or `RotateRecoveryKey` log entry.
pub struct RecoveredAuthority {
    pub sk_recovery: Ed25519SecretKey,
    pub dk_recovery: HybridKemKeyPair,
}

impl fmt::Debug for RecoveredAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredAuthority")
            .field("pk_recovery", &self.sk_recovery.public_key())
            .field("dk_recovery", &self.dk_recovery)
            .finish()
    }
}

/// Recovers `(sk_recovery, dk_recovery)` strictly from the 24-word offline phrase
/// and a `Genesis` or `RotateRecoveryKey` Layer-0 entry.
pub fn recover_from_entry(
    phrase: &RecoveryPhrase,
    anchor_entry: &SignedLogEntry,
) -> Result<RecoveredAuthority> {
    let derived = phrase.derive_secrets();
    let (recovery_epoch, pk_recovery, ek_recovery, enc_dk) = match &anchor_entry.body.op {
        LogOp::Genesis(g) => (
            anchor_entry.body.recovery_epoch,
            &g.pk_recovery,
            &g.ek_recovery,
            &g.enc_dk_recovery,
        ),
        LogOp::RotateRecoveryKey(r) => (
            r.new_recovery_epoch,
            &r.pk_recovery_new,
            &r.ek_recovery_new,
            &r.enc_dk_recovery_new,
        ),
        _ => {
            return Err(DagError::InvalidRecovery(
                "recovery anchor entry must be Genesis or RotateRecoveryKey".to_owned(),
            ));
        }
    };

    if derived.pk_recovery() != *pk_recovery {
        return Err(DagError::InvalidRecovery(
            "24-word phrase does not derive the entry's pk_recovery".to_owned(),
        ));
    }

    let dk_recovery = decrypt_recovery_dk(
        derived.kek_recovery(),
        &anchor_entry.body.group_id,
        recovery_epoch,
        pk_recovery,
        ek_recovery,
        enc_dk,
    )?;

    Ok(RecoveredAuthority {
        sk_recovery: derived.sk_recovery().clone(),
        dk_recovery,
    })
}

/// Recovers `(sk_recovery, dk_recovery)` from `anchor_entry` (`Genesis` or
/// `RotateRecoveryKey`), unwraps `GMK` from the mandatory `recovery_wrap` in
/// `gmk_entry`, and verifies `key_commit`.
pub fn recover_gmk_from_entries(
    phrase: &RecoveryPhrase,
    anchor_entry: &SignedLogEntry,
    gmk_entry: &SignedLogEntry,
) -> Result<(RecoveredAuthority, Gmk)> {
    let authority = recover_from_entry(phrase, anchor_entry)?;
    if anchor_entry.body.group_id != gmk_entry.body.group_id {
        return Err(DagError::InvalidRecovery(
            "anchor entry and GMK entry belong to different pens".to_owned(),
        ));
    }

    let (gmk_epoch, key_commit, recovery_wrap) = gmk_entry
        .body
        .op
        .recovery_wrap_info()
        .ok_or_else(|| {
            DagError::InvalidRecovery(
                "GMK entry does not carry a mandatory recovery_wrap".to_owned(),
            )
        })?;

    let pk_recovery = authority.sk_recovery.public_key();
    let gmk = unwrap_gmk(
        recovery_wrap,
        &authority.dk_recovery,
        &gmk_entry.body.group_id,
        gmk_entry.body.owner_epoch,
        gmk_epoch,
        &pk_recovery,
        key_commit,
    )?;

    Ok((authority, gmk))
}
