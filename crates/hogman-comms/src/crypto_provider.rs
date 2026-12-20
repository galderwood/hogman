//! OpenMLS cryptographic provider backed strictly by `aws-lc-rs` and
//! `hogman-dag` Ed25519 primitives.
//!
//! Only [`COMMS_CIPHERSUITE`]
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) is supported; all
//! other ciphersuites, hash algorithms, AEAD algorithms, HPKE configs, and
//! signature schemes fail closed.

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement, digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use hogman_dag::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};
use openmls_traits::{
    OpenMlsProvider,
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    types::{
        AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext,
        HpkeConfig, HpkeKdfType, HpkeKemType, HpkeKeyPair, HpkePrivateKey, KemOutput,
        SignatureScheme,
    },
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tls_codec::SecretVLBytes;
use zeroize::Zeroizing;

use crate::{COMMS_CIPHERSUITE, storage::ZeroizingStorage};

const SHA256_LEN: usize = 32;
const MAX_HKDF_SHA256_OKM_LEN: usize = 255 * SHA256_LEN;
const AEAD_KEY_LEN: usize = 32;
const AEAD_NONCE_LEN: usize = 12;
const X25519_KEY_LEN: usize = 32;
// `hogman_dag::Ed25519SecretKey` wraps a 32-byte seed (matching `ED25519_PK_LEN`).
const ED25519_SK_LEN: usize = 32;
const _: () = assert!(ED25519_SK_LEN == hogman_dag::ED25519_PK_LEN);
const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const HPKE_VERSION: &[u8] = b"HPKE-v1";
const HPKE_MODE_BASE: u8 = 0x00;

/// Error returned when OS CSPRNG access fails via `aws-lc-rs`.
#[derive(Debug, Error)]
#[error("aws-lc-rs random number generation failed")]
pub struct AwsLcRandError;

/// `OpenMlsCrypto` and `OpenMlsRand` implementation backed strictly by
/// `aws-lc-rs` and `hogman-dag` Ed25519.
///
/// Some ephemeral secret copies cannot be avoided at the `openmls_traits`
/// boundary: [`OpenMlsCrypto::sign`] passes a 32-byte seed by value to
/// `Ed25519SecretKey::from_bytes`, [`OpenMlsCrypto::signature_key_gen`]
/// returns `(Vec<u8>, Vec<u8>)`, and [`OpenMlsRand::random_array`] /
/// [`OpenMlsRand::random_vec`] return plain unzeroized buffers.
#[derive(Debug, Default)]
pub struct AwsLcCrypto;

/// `OpenMlsProvider` combining [`AwsLcCrypto`] with [`ZeroizingStorage`].
#[derive(Debug, Default)]
pub struct AwsLcOpenMlsProvider {
    crypto: AwsLcCrypto,
    storage: ZeroizingStorage,
}

impl AwsLcOpenMlsProvider {
    /// Creates a provider wrapping an existing [`ZeroizingStorage`] instance.
    pub fn with_storage(storage: ZeroizingStorage) -> Self {
        Self {
            crypto: AwsLcCrypto,
            storage,
        }
    }
}

impl OpenMlsProvider for AwsLcOpenMlsProvider {
    type CryptoProvider = AwsLcCrypto;
    type RandProvider = AwsLcCrypto;
    type StorageProvider = ZeroizingStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl OpenMlsRand for AwsLcCrypto {
    type Error = AwsLcRandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let mut out = [0u8; N];
        SystemRandom::new()
            .fill(&mut out)
            .map_err(|_| AwsLcRandError)?;
        Ok(out)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        let mut out = vec![0u8; len];
        SystemRandom::new()
            .fill(&mut out)
            .map_err(|_| AwsLcRandError)?;
        Ok(out)
    }
}

struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct KeySchedule {
    aead_key: Option<Zeroizing<[u8; AEAD_KEY_LEN]>>,
    base_nonce: Option<Zeroizing<[u8; AEAD_NONCE_LEN]>>,
    exporter_secret: Zeroizing<Vec<u8>>,
}

#[inline]
fn hpke_suite_id(aead_id: u16) -> [u8; 10] {
    let aead_bytes = aead_id.to_be_bytes();
    [
        b'H',
        b'P',
        b'K',
        b'E',
        0x00,
        0x20,
        0x00,
        0x01,
        aead_bytes[0],
        aead_bytes[1],
    ]
}

fn validate_hpke_config(config: &HpkeConfig) -> Result<(), CryptoError> {
    if config.0 != HpkeKemType::DhKem25519 {
        return Err(CryptoError::UnsupportedCiphersuite);
    }
    if config.1 != HpkeKdfType::HkdfSha256 {
        return Err(CryptoError::UnsupportedKdf);
    }
    if config.2 != HpkeAeadType::ChaCha20Poly1305 {
        return Err(CryptoError::UnsupportedAeadAlgorithm);
    }
    Ok(())
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut out = Zeroizing::new(vec![0u8; SHA256_LEN]);
    let tag_len = hmac::sign_to_buffer(&signing_key, message, &mut out)
        .map_err(|_| CryptoError::CryptoLibraryError)?
        .len();
    if tag_len != SHA256_LEN {
        return Err(CryptoError::CryptoLibraryError);
    }
    Ok(out)
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    const ZERO_SALT: [u8; SHA256_LEN] = [0u8; SHA256_LEN];
    let effective_salt = if salt.is_empty() { &ZERO_SALT } else { salt };
    hmac_sha256(effective_salt, ikm)
}

fn hkdf_expand_sha256(
    prk: &[u8],
    info: &[u8],
    okm_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    // RFC 5869 §2.3 requires PRK length >= HashLen; also bound by aws-lc-rs digest max.
    if prk.len() < SHA256_LEN || prk.len() > digest::MAX_OUTPUT_LEN {
        return Err(CryptoError::InvalidLength);
    }
    if okm_len > MAX_HKDF_SHA256_OKM_LEN {
        return Err(CryptoError::HkdfOutputLengthInvalid);
    }
    if okm_len == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, OkmLen(okm_len))
        .map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
    let mut out = Zeroizing::new(vec![0u8; okm_len]);
    okm.fill(&mut out)
        .map_err(|_| CryptoError::CryptoLibraryError)?;
    Ok(out)
}

fn labeled_extract(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION.len() + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    hkdf_extract_sha256(salt, &labeled_ikm)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let len_u16 = u16::try_from(len).map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
    let mut labeled_info =
        Vec::with_capacity(2 + HPKE_VERSION.len() + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    hkdf_expand_sha256(prk, &labeled_info, len)
}

type DerivedX25519Keypair = (Zeroizing<Vec<u8>>, agreement::PrivateKey, Vec<u8>);

fn derive_x25519_keypair(ikm: &[u8]) -> Result<DerivedX25519Keypair, CryptoError> {
    let dkp_prk = labeled_extract(&KEM_SUITE_ID, b"", b"dkp_prk", ikm)?;
    let sk = labeled_expand(&KEM_SUITE_ID, &dkp_prk, b"sk", b"", X25519_KEY_LEN)?;
    let priv_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &sk)
        .map_err(|_| CryptoError::CryptoLibraryError)?;
    let pk = priv_key
        .compute_public_key()
        .map_err(|_| CryptoError::CryptoLibraryError)?;
    Ok((sk, priv_key, pk.as_ref().to_vec()))
}

fn extract_and_expand_dh(
    dh: &[u8],
    enc: &[u8],
    pk_r: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut kem_context = [0u8; X25519_KEY_LEN * 2];
    kem_context[..X25519_KEY_LEN].copy_from_slice(enc);
    kem_context[X25519_KEY_LEN..].copy_from_slice(pk_r);
    let eae_prk = labeled_extract(&KEM_SUITE_ID, b"", b"eae_prk", dh)?;
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        SHA256_LEN,
    )
}

fn dhkem_encap_with_ikm(
    pk_r: &[u8],
    ikm_e: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    if pk_r.len() != X25519_KEY_LEN {
        return Err(CryptoError::InvalidPublicKey);
    }
    let (_sk_e, priv_e, enc) = derive_x25519_keypair(ikm_e)?;
    let dh = agreement::agree(
        &priv_e,
        agreement::UnparsedPublicKey::new(&agreement::X25519, pk_r),
        CryptoError::InvalidPublicKey,
        |secret| {
            if secret.len() != X25519_KEY_LEN {
                return Err(CryptoError::CryptoLibraryError);
            }
            if bool::from(secret.ct_eq(&[0u8; X25519_KEY_LEN])) {
                return Err(CryptoError::InvalidPublicKey);
            }
            let mut out = Zeroizing::new([0u8; X25519_KEY_LEN]);
            out.copy_from_slice(secret);
            Ok(out)
        },
    )?;
    let shared_secret = extract_and_expand_dh(dh.as_slice(), &enc, pk_r)?;
    Ok((enc, shared_secret))
}

fn dhkem_decap(enc: &[u8], sk_r: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if enc.len() != X25519_KEY_LEN || sk_r.len() != X25519_KEY_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let priv_r = agreement::PrivateKey::from_private_key(&agreement::X25519, sk_r)
        .map_err(|_| CryptoError::ReceiverSetupError)?;
    let pk_r = priv_r
        .compute_public_key()
        .map_err(|_| CryptoError::ReceiverSetupError)?;
    let dh = agreement::agree(
        &priv_r,
        agreement::UnparsedPublicKey::new(&agreement::X25519, enc),
        CryptoError::InvalidPublicKey,
        |secret| {
            if secret.len() != X25519_KEY_LEN {
                return Err(CryptoError::CryptoLibraryError);
            }
            if bool::from(secret.ct_eq(&[0u8; X25519_KEY_LEN])) {
                return Err(CryptoError::InvalidPublicKey);
            }
            let mut out = Zeroizing::new([0u8; X25519_KEY_LEN]);
            out.copy_from_slice(secret);
            Ok(out)
        },
    )?;
    extract_and_expand_dh(dh.as_slice(), enc, pk_r.as_ref())
}

fn key_schedule_base(
    aead_id: u16,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<KeySchedule, CryptoError> {
    let suite_id = hpke_suite_id(aead_id);
    let psk_id_hash = labeled_extract(&suite_id, b"", b"psk_id_hash", b"")?;
    let info_hash = labeled_extract(&suite_id, b"", b"info_hash", info)?;

    let mut ks_ctx = [0u8; 1 + SHA256_LEN + SHA256_LEN];
    ks_ctx[0] = HPKE_MODE_BASE;
    ks_ctx[1..1 + SHA256_LEN].copy_from_slice(&psk_id_hash);
    ks_ctx[1 + SHA256_LEN..].copy_from_slice(&info_hash);

    let secret = labeled_extract(&suite_id, shared_secret, b"secret", b"")?;

    let (aead_key, base_nonce) = if aead_id == HpkeAeadType::ChaCha20Poly1305 as u16 {
        let key_vec = labeled_expand(&suite_id, &secret, b"key", &ks_ctx, AEAD_KEY_LEN)?;
        if key_vec.len() != AEAD_KEY_LEN {
            return Err(CryptoError::CryptoLibraryError);
        }
        let mut key_arr = Zeroizing::new([0u8; AEAD_KEY_LEN]);
        key_arr.copy_from_slice(&key_vec);

        let nonce_vec = labeled_expand(&suite_id, &secret, b"base_nonce", &ks_ctx, AEAD_NONCE_LEN)?;
        if nonce_vec.len() != AEAD_NONCE_LEN {
            return Err(CryptoError::CryptoLibraryError);
        }
        let mut nonce_arr = Zeroizing::new([0u8; AEAD_NONCE_LEN]);
        nonce_arr.copy_from_slice(&nonce_vec);

        (Some(key_arr), Some(nonce_arr))
    } else {
        (None, None)
    };

    let exporter_secret = labeled_expand(&suite_id, &secret, b"exp", &ks_ctx, SHA256_LEN)?;
    Ok(KeySchedule {
        aead_key,
        base_nonce,
        exporter_secret,
    })
}

fn chacha20poly1305_encrypt(
    key: &[u8],
    data: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.len() != AEAD_KEY_LEN || nonce.len() != AEAD_NONCE_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let unbound =
        UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| CryptoError::InvalidLength)?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidLength)?;
    let mut in_out = Vec::with_capacity(data.len() + aead::CHACHA20_POLY1305.tag_len());
    in_out.extend_from_slice(data);
    less_safe
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| CryptoError::CryptoLibraryError)?;
    Ok(in_out)
}

fn chacha20poly1305_decrypt(
    key: &[u8],
    ct_tag: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if key.len() != AEAD_KEY_LEN || nonce.len() != AEAD_NONCE_LEN {
        return Err(CryptoError::InvalidLength);
    }
    if ct_tag.len() < aead::CHACHA20_POLY1305.tag_len() {
        return Err(CryptoError::AeadDecryptionError);
    }
    let unbound =
        UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| CryptoError::InvalidLength)?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidLength)?;
    let mut in_out = Zeroizing::new(ct_tag.to_vec());
    let plaintext_len = less_safe
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| CryptoError::AeadDecryptionError)?
        .len();
    in_out.truncate(plaintext_len);
    Ok(std::mem::take(&mut *in_out))
}

impl OpenMlsCrypto for AwsLcCrypto {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if ciphersuite == COMMS_CIPHERSUITE {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        vec![COMMS_CIPHERSUITE]
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        match hash_type {
            HashType::Sha2_256 => {
                let mut prk = hkdf_extract_sha256(salt, ikm)?;
                Ok(SecretVLBytes::from(std::mem::take(&mut *prk)))
            }
            _ => Err(CryptoError::UnsupportedHashAlgorithm),
        }
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        match hash_type {
            HashType::Sha2_256 => {
                let mut mac = hmac_sha256(key, message)?;
                Ok(SecretVLBytes::from(std::mem::take(&mut *mac)))
            }
            _ => Err(CryptoError::UnsupportedHashAlgorithm),
        }
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        match hash_type {
            HashType::Sha2_256 => {
                let mut okm = hkdf_expand_sha256(prk, info, okm_len)?;
                Ok(SecretVLBytes::from(std::mem::take(&mut *okm)))
            }
            _ => Err(CryptoError::UnsupportedHashAlgorithm),
        }
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match hash_type {
            HashType::Sha2_256 => Ok(digest::digest(&digest::SHA256, data).as_ref().to_vec()),
            _ => Err(CryptoError::UnsupportedHashAlgorithm),
        }
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match alg {
            AeadType::ChaCha20Poly1305 => chacha20poly1305_encrypt(key, data, nonce, aad),
            _ => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match alg {
            AeadType::ChaCha20Poly1305 => chacha20poly1305_decrypt(key, ct_tag, nonce, aad),
            _ => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        match alg {
            SignatureScheme::ED25519 => {
                let sk = Ed25519SecretKey::generate()
                    .map_err(|_| CryptoError::InsufficientRandomness)?;
                let pk = sk.public_key();
                Ok((sk.as_bytes().to_vec(), pk.as_bytes().to_vec()))
            }
            _ => Err(CryptoError::UnsupportedSignatureScheme),
        }
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        match alg {
            SignatureScheme::ED25519 => {
                let pk =
                    Ed25519PublicKey::from_slice(pk).map_err(|_| CryptoError::InvalidPublicKey)?;
                pk.validate().map_err(|_| CryptoError::InvalidPublicKey)?;
                let sig = Ed25519Signature::from_slice(signature)
                    .map_err(|_| CryptoError::InvalidLength)?;
                pk.verify_strict(data, &sig)
                    .map_err(|_| CryptoError::InvalidSignature)
            }
            _ => Err(CryptoError::UnsupportedSignatureScheme),
        }
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match alg {
            SignatureScheme::ED25519 => {
                if key.len() != ED25519_SK_LEN {
                    return Err(CryptoError::InvalidLength);
                }
                let mut seed = Zeroizing::new([0u8; ED25519_SK_LEN]);
                seed.copy_from_slice(key);
                let sk = Ed25519SecretKey::from_bytes(*seed);
                Ok(sk.sign(data).as_bytes().to_vec())
            }
            _ => Err(CryptoError::UnsupportedSignatureScheme),
        }
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        validate_hpke_config(&config)?;
        let mut ikm_e = Zeroizing::new([0u8; X25519_KEY_LEN]);
        SystemRandom::new()
            .fill(&mut *ikm_e)
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let (enc, shared_secret) = dhkem_encap_with_ikm(pk_r, ikm_e.as_slice())?;
        let ks = key_schedule_base(HpkeAeadType::ChaCha20Poly1305 as u16, &shared_secret, info)?;
        let key = ks.aead_key.ok_or(CryptoError::HpkeEncryptionError)?;
        let base_nonce = ks.base_nonce.ok_or(CryptoError::HpkeEncryptionError)?;
        let ciphertext = chacha20poly1305_encrypt(key.as_slice(), ptxt, base_nonce.as_slice(), aad)
            .map_err(|_| CryptoError::HpkeEncryptionError)?;
        Ok(HpkeCiphertext {
            kem_output: enc.into(),
            ciphertext: ciphertext.into(),
        })
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        validate_hpke_config(&config)?;
        let shared_secret = dhkem_decap(input.kem_output.as_slice(), sk_r)?;
        let ks = key_schedule_base(HpkeAeadType::ChaCha20Poly1305 as u16, &shared_secret, info)?;
        let key = ks.aead_key.ok_or(CryptoError::HpkeDecryptionError)?;
        let base_nonce = ks.base_nonce.ok_or(CryptoError::HpkeDecryptionError)?;
        chacha20poly1305_decrypt(
            key.as_slice(),
            input.ciphertext.as_slice(),
            base_nonce.as_slice(),
            aad,
        )
        .map_err(|_| CryptoError::HpkeDecryptionError)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        validate_hpke_config(&config)?;
        let aead_id = config.2 as u16;
        let mut ikm_e = Zeroizing::new([0u8; X25519_KEY_LEN]);
        SystemRandom::new()
            .fill(&mut *ikm_e)
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let (enc, shared_secret) = dhkem_encap_with_ikm(pk_r, ikm_e.as_slice())?;
        let ks = key_schedule_base(aead_id, &shared_secret, info)?;
        let suite_id = hpke_suite_id(aead_id);
        let mut exported = labeled_expand(
            &suite_id,
            &ks.exporter_secret,
            b"sec",
            exporter_context,
            exporter_length,
        )
        .map_err(|_| CryptoError::ExporterError)?;
        Ok((enc, ExporterSecret::from(std::mem::take(&mut *exported))))
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        validate_hpke_config(&config)?;
        let aead_id = config.2 as u16;
        let shared_secret = dhkem_decap(enc, sk_r)?;
        let ks = key_schedule_base(aead_id, &shared_secret, info)?;
        let suite_id = hpke_suite_id(aead_id);
        let mut exported = labeled_expand(
            &suite_id,
            &ks.exporter_secret,
            b"sec",
            exporter_context,
            exporter_length,
        )
        .map_err(|_| CryptoError::ExporterError)?;
        Ok(ExporterSecret::from(std::mem::take(&mut *exported)))
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        validate_hpke_config(&config)?;
        if ikm.len() < X25519_KEY_LEN {
            return Err(CryptoError::InvalidLength);
        }
        let (mut sk, _priv_key, public) = derive_x25519_keypair(ikm)?;
        Ok(HpkeKeyPair {
            private: HpkePrivateKey::from(std::mem::take(&mut *sk)),
            public,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hpke_chacha_config() -> HpkeConfig {
        HpkeConfig(
            HpkeKemType::DhKem25519,
            HpkeKdfType::HkdfSha256,
            HpkeAeadType::ChaCha20Poly1305,
        )
    }

    fn hpke_export_config() -> HpkeConfig {
        HpkeConfig(
            HpkeKemType::DhKem25519,
            HpkeKdfType::HkdfSha256,
            HpkeAeadType::Export,
        )
    }

    #[test]
    fn rfc9180_appendix_a2_1_dhkem_x25519_vector() {
        let crypto = AwsLcCrypto;
        let ikm_e = hex::decode("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b")
            .unwrap();
        let expected_pk_e =
            hex::decode("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
                .unwrap();
        let expected_sk_e =
            hex::decode("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600")
                .unwrap();

        let ikm_r = hex::decode("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df")
            .unwrap();
        let expected_pk_r =
            hex::decode("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
                .unwrap();
        let expected_sk_r =
            hex::decode("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
                .unwrap();

        let expected_shared_secret =
            hex::decode("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7")
                .unwrap();

        let kp_e = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &ikm_e)
            .unwrap();
        assert_eq!(&*kp_e.private, expected_sk_e.as_slice());
        assert_eq!(kp_e.public, expected_pk_e);

        let kp_r = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &ikm_r)
            .unwrap();
        assert_eq!(&*kp_r.private, expected_sk_r.as_slice());
        assert_eq!(kp_r.public, expected_pk_r);

        let (enc, sender_ss) = dhkem_encap_with_ikm(&kp_r.public, &ikm_e).unwrap();
        assert_eq!(enc, expected_pk_e);
        assert_eq!(sender_ss.as_slice(), expected_shared_secret.as_slice());

        let receiver_ss = dhkem_decap(&enc, &kp_r.private).unwrap();
        assert_eq!(receiver_ss.as_slice(), expected_shared_secret.as_slice());

        // RFC 9180 Appendix A.2.1 full key schedule, seq=0 seal, and exporters.
        let info = hex::decode("4f6465206f6e2061204772656369616e2055726e").unwrap();
        let expected_key =
            hex::decode("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91")
                .unwrap();
        let expected_base_nonce = hex::decode("5c4d98150661b848853b547f").unwrap();
        let expected_exporter_secret =
            hex::decode("a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922")
                .unwrap();

        let ks = key_schedule_base(
            HpkeAeadType::ChaCha20Poly1305 as u16,
            sender_ss.as_slice(),
            &info,
        )
        .unwrap();
        assert_eq!(
            ks.aead_key.as_ref().unwrap().as_slice(),
            expected_key.as_slice()
        );
        assert_eq!(
            ks.base_nonce.as_ref().unwrap().as_slice(),
            expected_base_nonce.as_slice()
        );
        assert_eq!(
            ks.exporter_secret.as_slice(),
            expected_exporter_secret.as_slice()
        );

        // Appendix A.2.1.1 seq=0 encryption.
        let pt = hex::decode("4265617574792069732074727574682c20747275746820626561757479").unwrap();
        let aad = hex::decode("436f756e742d30").unwrap();
        let expected_ct = hex::decode(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        )
        .unwrap();
        let ct = chacha20poly1305_encrypt(
            ks.aead_key.as_ref().unwrap().as_slice(),
            &pt,
            ks.base_nonce.as_ref().unwrap().as_slice(),
            &aad,
        )
        .unwrap();
        assert_eq!(ct, expected_ct);
        let opened = chacha20poly1305_decrypt(
            ks.aead_key.as_ref().unwrap().as_slice(),
            &ct,
            ks.base_nonce.as_ref().unwrap().as_slice(),
            &aad,
        )
        .unwrap();
        assert_eq!(opened, pt);

        let ct_struct = HpkeCiphertext {
            kem_output: expected_pk_e.clone().into(),
            ciphertext: expected_ct.clone().into(),
        };
        let opened_via_trait = crypto
            .hpke_open(hpke_chacha_config(), &ct_struct, &kp_r.private, &info, &aad)
            .unwrap();
        assert_eq!(opened_via_trait, pt);

        // Appendix A.2.1.2 exported values.
        let suite_id = hpke_suite_id(HpkeAeadType::ChaCha20Poly1305 as u16);
        for (ctx_hex, expected_hex) in [
            (
                "",
                "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
            ),
            (
                "00",
                "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
            ),
            (
                "54657374436f6e74657874",
                "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53",
            ),
        ] {
            let ctx = hex::decode(ctx_hex).unwrap();
            let expected = hex::decode(expected_hex).unwrap();
            let exported =
                labeled_expand(&suite_id, &ks.exporter_secret, b"sec", &ctx, 32).unwrap();
            assert_eq!(exported.as_slice(), expected.as_slice());

            let exported_via_trait = crypto
                .hpke_setup_receiver_and_export(
                    hpke_chacha_config(),
                    &expected_pk_e,
                    &kp_r.private,
                    &info,
                    &ctx,
                    32,
                )
                .unwrap();
            assert_eq!(&*exported_via_trait, expected.as_slice());
        }
    }

    #[test]
    fn fips_180_4_sha256_kats() {
        let crypto = AwsLcCrypto;
        assert_eq!(
            crypto.hash(HashType::Sha2_256, b"").unwrap(),
            hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap()
        );
        assert_eq!(
            crypto.hash(HashType::Sha2_256, b"abc").unwrap(),
            hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .unwrap()
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_kats() {
        let crypto = AwsLcCrypto;
        // Test Case 1.
        let key1 = [0x0bu8; 20];
        let data1 = hex::decode("4869205468657265").unwrap();
        let expected1 =
            hex::decode("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap();
        assert_eq!(
            crypto
                .hmac(HashType::Sha2_256, &key1, &data1)
                .unwrap()
                .as_slice(),
            expected1.as_slice()
        );

        // Test Case 2.
        let key2 = hex::decode("4a656665").unwrap();
        let data2 = b"what do ya want for nothing?";
        let expected2 =
            hex::decode("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
                .unwrap();
        assert_eq!(
            crypto
                .hmac(HashType::Sha2_256, &key2, data2)
                .unwrap()
                .as_slice(),
            expected2.as_slice()
        );
    }

    #[test]
    fn rfc5869_appendix_a1_hkdf_sha256_kat() {
        let crypto = AwsLcCrypto;
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let expected_prk =
            hex::decode("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
                .unwrap();
        let expected_okm = hex::decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )
        .unwrap();

        let prk = crypto
            .hkdf_extract(HashType::Sha2_256, &salt, &ikm)
            .unwrap();
        assert_eq!(prk.as_slice(), expected_prk.as_slice());

        let okm = crypto
            .hkdf_expand(HashType::Sha2_256, prk.as_slice(), &info, 42)
            .unwrap();
        assert_eq!(okm.as_slice(), expected_okm.as_slice());
    }

    #[test]
    fn rfc8439_section_2_8_2_chacha20poly1305_kat() {
        let crypto = AwsLcCrypto;
        let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap();
        let nonce = hex::decode("070000004041424344454647").unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();

        let mut expected_ct_tag = expected_ct;
        expected_ct_tag.extend_from_slice(&expected_tag);

        let ct_tag = crypto
            .aead_encrypt(AeadType::ChaCha20Poly1305, &key, pt, &nonce, &aad)
            .unwrap();
        assert_eq!(ct_tag, expected_ct_tag);

        let opened = crypto
            .aead_decrypt(AeadType::ChaCha20Poly1305, &key, &ct_tag, &nonce, &aad)
            .unwrap();
        assert_eq!(opened, pt);
    }

    #[test]
    fn rfc8032_section_7_1_ed25519_kats() {
        let crypto = AwsLcCrypto;
        for (sk_hex, pk_hex, msg_hex, sig_hex) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        ] {
            let sk = hex::decode(sk_hex).unwrap();
            let pk = hex::decode(pk_hex).unwrap();
            let msg = hex::decode(msg_hex).unwrap();
            let expected_sig = hex::decode(sig_hex).unwrap();

            let sig = crypto.sign(SignatureScheme::ED25519, &msg, &sk).unwrap();
            assert_eq!(sig, expected_sig);
            assert!(
                crypto
                    .verify_signature(SignatureScheme::ED25519, &msg, &pk, &sig)
                    .is_ok()
            );
        }
    }

    #[test]
    fn hpke_seal_open_round_trip_and_tamper_rejection() {
        let crypto = AwsLcCrypto;
        let ikm_r = crypto.random_array::<32>().unwrap();
        let kp_r = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &ikm_r)
            .unwrap();
        let other_ikm = crypto.random_array::<32>().unwrap();
        let kp_other = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &other_ikm)
            .unwrap();

        let info = b"hogman-comms-hpke-info";
        let aad = b"hogman-comms-hpke-aad";
        let ptxt = b"secret MLS welcome payload";

        let ct = crypto
            .hpke_seal(hpke_chacha_config(), &kp_r.public, info, aad, ptxt)
            .unwrap();
        let opened = crypto
            .hpke_open(hpke_chacha_config(), &ct, &kp_r.private, info, aad)
            .unwrap();
        assert_eq!(opened, ptxt);

        let mut tampered_bytes = ct.ciphertext.as_slice().to_vec();
        tampered_bytes[0] ^= 0x01;
        let tampered = HpkeCiphertext {
            kem_output: ct.kem_output.clone(),
            ciphertext: tampered_bytes.into(),
        };
        assert_eq!(
            crypto.hpke_open(hpke_chacha_config(), &tampered, &kp_r.private, info, aad),
            Err(CryptoError::HpkeDecryptionError)
        );

        assert_eq!(
            crypto.hpke_open(hpke_chacha_config(), &ct, &kp_r.private, info, b"wrong-aad"),
            Err(CryptoError::HpkeDecryptionError)
        );
        assert_eq!(
            crypto.hpke_open(hpke_chacha_config(), &ct, &kp_r.private, b"wrong-info", aad),
            Err(CryptoError::HpkeDecryptionError)
        );
        assert_eq!(
            crypto.hpke_open(hpke_chacha_config(), &ct, &kp_other.private, info, aad),
            Err(CryptoError::HpkeDecryptionError)
        );

        assert_eq!(
            crypto.hpke_seal(hpke_export_config(), &kp_r.public, info, aad, ptxt),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto.hpke_open(hpke_export_config(), &ct, &kp_r.private, info, aad),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
    }

    #[test]
    fn hpke_setup_and_export_chacha_only_rejects_export_mode() {
        let crypto = AwsLcCrypto;
        let ikm_r = crypto.random_array::<32>().unwrap();
        let kp_r = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &ikm_r)
            .unwrap();

        let (enc, sender_exp) = crypto
            .hpke_setup_sender_and_export(
                hpke_chacha_config(),
                &kp_r.public,
                b"mls-info",
                b"export-ctx",
                32,
            )
            .unwrap();
        let receiver_exp = crypto
            .hpke_setup_receiver_and_export(
                hpke_chacha_config(),
                &enc,
                &kp_r.private,
                b"mls-info",
                b"export-ctx",
                32,
            )
            .unwrap();
        assert_eq!(&*sender_exp, &*receiver_exp);

        let different_ctx = crypto
            .hpke_setup_receiver_and_export(
                hpke_chacha_config(),
                &enc,
                &kp_r.private,
                b"mls-info",
                b"other-ctx",
                32,
            )
            .unwrap();
        assert_ne!(&*sender_exp, &*different_ctx);

        let ct = crypto
            .hpke_seal(
                hpke_chacha_config(),
                &kp_r.public,
                b"mls-info",
                b"aad",
                b"pt",
            )
            .unwrap();
        assert_eq!(
            crypto.hpke_seal(
                hpke_export_config(),
                &kp_r.public,
                b"mls-info",
                b"aad",
                b"pt"
            ),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto.hpke_open(
                hpke_export_config(),
                &ct,
                &kp_r.private,
                b"mls-info",
                b"aad"
            ),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto
                .hpke_setup_sender_and_export(
                    hpke_export_config(),
                    &kp_r.public,
                    b"mls-info",
                    b"export-ctx",
                    32,
                )
                .err(),
            Some(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto
                .hpke_setup_receiver_and_export(
                    hpke_export_config(),
                    &enc,
                    &kp_r.private,
                    b"mls-info",
                    b"export-ctx",
                    32,
                )
                .err(),
            Some(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto
                .derive_hpke_keypair(hpke_export_config(), &[0u8; 32])
                .err(),
            Some(CryptoError::UnsupportedAeadAlgorithm)
        );
    }

    #[test]
    fn derive_hpke_keypair_rejects_short_ikm() {
        let crypto = AwsLcCrypto;
        for short_len in [0, 1, 31] {
            let ikm = vec![0x42u8; short_len];
            assert_eq!(
                crypto.derive_hpke_keypair(hpke_chacha_config(), &ikm).err(),
                Some(CryptoError::InvalidLength),
                "expected InvalidLength for ikm length {short_len}"
            );
        }
    }

    #[test]
    fn low_order_x25519_points_rejected() {
        let crypto = AwsLcCrypto;
        let ikm_r = crypto.random_array::<32>().unwrap();
        let kp_r = crypto
            .derive_hpke_keypair(hpke_chacha_config(), &ikm_r)
            .unwrap();
        let ikm_e = crypto.random_array::<32>().unwrap();

        // All 7 classic Curve25519 low-order / non-canonical points (RFC 7748 §6.1).
        let bad_points = [
            // 0 (order 1)
            "0000000000000000000000000000000000000000000000000000000000000000",
            // 1 (order 2)
            "0100000000000000000000000000000000000000000000000000000000000000",
            // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            // p - 1
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            // p (non-canonical encoding of 0)
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            // p + 1 (non-canonical encoding of 1)
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];

        for hex_point in bad_points {
            let point = hex::decode(hex_point).unwrap();
            assert_eq!(
                dhkem_encap_with_ikm(&point, &ikm_e).err(),
                Some(CryptoError::InvalidPublicKey),
                "encap accepted low-order/non-canonical point {hex_point}"
            );
            assert_eq!(
                dhkem_decap(&point, &kp_r.private).err(),
                Some(CryptoError::InvalidPublicKey),
                "decap accepted low-order/non-canonical point {hex_point}"
            );
        }
    }

    #[test]
    fn hkdf_extract_and_expand_edge_cases() {
        let crypto = AwsLcCrypto;
        let prk_empty_salt = crypto
            .hkdf_extract(HashType::Sha2_256, b"", b"input-key-material")
            .unwrap();
        let prk_zero_salt = crypto
            .hkdf_extract(HashType::Sha2_256, &[0u8; 32], b"input-key-material")
            .unwrap();
        assert_eq!(prk_empty_salt.as_slice(), prk_zero_salt.as_slice());

        let empty_okm = crypto
            .hkdf_expand(HashType::Sha2_256, prk_empty_salt.as_slice(), b"info", 0)
            .unwrap();
        assert!(empty_okm.as_slice().is_empty());

        let max_okm = crypto
            .hkdf_expand(
                HashType::Sha2_256,
                prk_empty_salt.as_slice(),
                b"info",
                MAX_HKDF_SHA256_OKM_LEN,
            )
            .unwrap();
        assert_eq!(max_okm.as_slice().len(), MAX_HKDF_SHA256_OKM_LEN);

        assert_eq!(
            crypto.hkdf_expand(
                HashType::Sha2_256,
                prk_empty_salt.as_slice(),
                b"info",
                MAX_HKDF_SHA256_OKM_LEN + 1,
            ),
            Err(CryptoError::HkdfOutputLengthInvalid)
        );
        // RFC 5869 §2.3: PRK shorter than HashLen must be rejected even when okm_len == 0.
        for short_prk in [&[][..], &[0xaa][..], &[0xaa; SHA256_LEN - 1][..]] {
            assert_eq!(
                crypto.hkdf_expand(HashType::Sha2_256, short_prk, b"info", 32),
                Err(CryptoError::InvalidLength)
            );
            assert_eq!(
                crypto.hkdf_expand(HashType::Sha2_256, short_prk, b"info", 0),
                Err(CryptoError::InvalidLength)
            );
        }
        assert_eq!(
            crypto.hkdf_expand(HashType::Sha2_256, &[0u8; 65], b"info", 32),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            crypto.hkdf_expand(HashType::Sha2_256, &[0u8; 65], b"info", 0),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            crypto.hkdf_extract(HashType::Sha2_384, b"", b"ikm"),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
        assert_eq!(
            crypto.hkdf_expand(HashType::Sha2_512, prk_empty_salt.as_slice(), b"", 32),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
    }

    #[test]
    fn aead_encrypt_decrypt_and_rejections() {
        let crypto = AwsLcCrypto;
        let key = crypto.random_array::<AEAD_KEY_LEN>().unwrap();
        let nonce = crypto.random_array::<AEAD_NONCE_LEN>().unwrap();
        let aad = b"associated-data";
        let ptxt = b"hello mls";

        let ct = crypto
            .aead_encrypt(AeadType::ChaCha20Poly1305, &key, ptxt, &nonce, aad)
            .unwrap();
        let pt = crypto
            .aead_decrypt(AeadType::ChaCha20Poly1305, &key, &ct, &nonce, aad)
            .unwrap();
        assert_eq!(pt, ptxt);

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xff;
        assert_eq!(
            crypto.aead_decrypt(AeadType::ChaCha20Poly1305, &key, &bad_ct, &nonce, aad),
            Err(CryptoError::AeadDecryptionError)
        );
        assert_eq!(
            crypto.aead_decrypt(AeadType::ChaCha20Poly1305, &key, &ct, &nonce, b"bad"),
            Err(CryptoError::AeadDecryptionError)
        );
        assert_eq!(
            crypto.aead_encrypt(AeadType::ChaCha20Poly1305, &[0u8; 16], ptxt, &nonce, aad),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            crypto.aead_encrypt(AeadType::ChaCha20Poly1305, &key, ptxt, &[0u8; 8], aad),
            Err(CryptoError::InvalidLength)
        );
        assert_eq!(
            crypto.aead_encrypt(AeadType::Aes128Gcm, &key[..16], ptxt, &nonce, aad),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto.aead_decrypt(AeadType::Aes256Gcm, &key, &ct, &nonce, aad),
            Err(CryptoError::UnsupportedAeadAlgorithm)
        );
    }

    #[test]
    fn ed25519_sign_verify_and_scheme_rejections() {
        let crypto = AwsLcCrypto;
        let (sk, pk) = crypto.signature_key_gen(SignatureScheme::ED25519).unwrap();
        let msg = b"commit-transcript";

        let sig = crypto.sign(SignatureScheme::ED25519, msg, &sk).unwrap();
        assert!(
            crypto
                .verify_signature(SignatureScheme::ED25519, msg, &pk, &sig)
                .is_ok()
        );
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, b"tampered", &pk, &sig),
            Err(CryptoError::InvalidSignature)
        );
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, msg, &pk, &bad_sig),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, msg, &[0u8; 32], &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        // Ed25519 small-order identity point (y = 1, sign = 0).
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, msg, &identity_pk, &sig),
            Err(CryptoError::InvalidPublicKey)
        );
        // Malleable signature with S' = S + L (S' >= L, S' ≡ S mod L).
        const ED25519_ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable_sig = sig.clone();
        let mut carry = 0u16;
        for (dst, &l_byte) in malleable_sig[32..64].iter_mut().zip(ED25519_ORDER_L.iter()) {
            let sum = u16::from(*dst) + u16::from(l_byte) + carry;
            *dst = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, msg, &pk, &malleable_sig),
            Err(CryptoError::InvalidSignature)
        );
        // Non-canonical signature with high bit of S set.
        let mut high_bit_sig = sig.clone();
        high_bit_sig[63] |= 0x80;
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ED25519, msg, &pk, &high_bit_sig),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            crypto.signature_key_gen(SignatureScheme::ECDSA_SECP256R1_SHA256),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            crypto.sign(SignatureScheme::ECDSA_SECP256R1_SHA256, msg, &sk),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            crypto.verify_signature(SignatureScheme::ECDSA_SECP256R1_SHA256, msg, &pk, &sig),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
    }

    #[test]
    fn strict_ciphersuite_and_hpke_config_policy() {
        let crypto = AwsLcCrypto;
        assert_eq!(crypto.supported_ciphersuites(), vec![COMMS_CIPHERSUITE]);
        assert!(crypto.supports(COMMS_CIPHERSUITE).is_ok());

        for unsupported in [
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448,
            Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
            Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448,
            Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        ] {
            assert_eq!(
                crypto.supports(unsupported),
                Err(CryptoError::UnsupportedCiphersuite)
            );
        }

        assert_eq!(
            crypto
                .derive_hpke_keypair(
                    HpkeConfig(
                        HpkeKemType::DhKemP256,
                        HpkeKdfType::HkdfSha256,
                        HpkeAeadType::ChaCha20Poly1305,
                    ),
                    &[0u8; 32],
                )
                .err(),
            Some(CryptoError::UnsupportedCiphersuite)
        );
        assert_eq!(
            crypto
                .derive_hpke_keypair(
                    HpkeConfig(
                        HpkeKemType::DhKem25519,
                        HpkeKdfType::HkdfSha384,
                        HpkeAeadType::ChaCha20Poly1305,
                    ),
                    &[0u8; 32],
                )
                .err(),
            Some(CryptoError::UnsupportedKdf)
        );
        assert_eq!(
            crypto
                .derive_hpke_keypair(
                    HpkeConfig(
                        HpkeKemType::DhKem25519,
                        HpkeKdfType::HkdfSha256,
                        HpkeAeadType::AesGcm128,
                    ),
                    &[0u8; 32],
                )
                .err(),
            Some(CryptoError::UnsupportedAeadAlgorithm)
        );
        assert_eq!(
            crypto.hash(HashType::Sha2_384, b"x"),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
        assert_eq!(
            crypto.hmac(HashType::Sha2_512, b"k", b"x"),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
    }

    #[test]
    fn provider_exposes_crypto_rand_and_storage() {
        let provider = AwsLcOpenMlsProvider::default();
        assert!(provider.crypto().supports(COMMS_CIPHERSUITE).is_ok());
        assert_eq!(provider.rand().random_vec(32).unwrap().len(), 32);
        let _storage: &ZeroizingStorage = provider.storage();

        let with_store = AwsLcOpenMlsProvider::with_storage(ZeroizingStorage::default());
        assert_eq!(with_store.rand().random_array::<16>().unwrap().len(), 16);
    }
}
