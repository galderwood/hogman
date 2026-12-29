use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use aws_lc_rs::digest;
use hogman_acme::IssuedCertificate;
use hogman_net::ensure_crypto_provider;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::{
    MAX_ACME_CUSTOM_ROOT_PEM_BYTES, parse_spki_sha256_pin, read_validated_pem_file,
};
use crate::{HostdError, Result};

/// Single-SAN TLS certificate store and SNI resolver for `hogman-hostd`.
#[derive(Default)]
pub struct ShareCertResolver {
    certs: ArcSwap<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for ShareCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareCertResolver")
            .field("cert_count", &self.certs.load().len())
            .finish()
    }
}

impl ShareCertResolver {
    /// Creates an empty single-SAN certificate resolver.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers or replaces the single-SAN certificate for `fqdn`.
    pub fn insert_cert(&self, fqdn: &str, key: Arc<CertifiedKey>) {
        let normalized = fqdn.trim().to_ascii_lowercase();
        self.certs.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(normalized.clone(), Arc::clone(&key));
            next
        });
    }

    /// Installs a verified [`IssuedCertificate`] from `hogman-acme`.
    pub fn insert_issued(&self, issued: &IssuedCertificate) -> Result<()> {
        let key = issued.to_certified_key()?;
        self.insert_cert(&issued.fqdn, key);
        Ok(())
    }

    /// Removes the certificate for a deleted or ungranted share.
    pub fn remove_cert(&self, fqdn: &str) {
        let normalized = fqdn.trim().to_ascii_lowercase();
        self.certs.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(&normalized);
            next
        });
    }

    /// Retains only certificates whose normalized FQDN satisfies `keep`.
    pub fn retain_certs<F>(&self, mut keep: F)
    where
        F: FnMut(&str) -> bool,
    {
        self.certs.rcu(|current| {
            let mut next = (**current).clone();
            next.retain(|fqdn, _| keep(fqdn));
            next
        });
    }

    /// Atomically drops all loaded single-SAN certificates (e.g. on host revocation or demotion).
    pub fn clear(&self) {
        self.certs.store(Arc::new(HashMap::new()));
    }

    /// Returns `true` if a certificate is loaded for `fqdn`.
    pub fn has_cert(&self, fqdn: &str) -> bool {
        self.certs
            .load()
            .contains_key(&fqdn.trim().to_ascii_lowercase())
    }

    /// Returns the number of currently loaded single-SAN certificates.
    pub fn len(&self) -> usize {
        self.certs.load().len()
    }

    /// Returns `true` when zero single-SAN certificates are loaded.
    pub fn is_empty(&self) -> bool {
        self.certs.load().is_empty()
    }
}

impl ResolvesServerCert for ShareCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        let normalized = sni.trim().to_ascii_lowercase();
        self.certs.load().get(&normalized).cloned()
    }
}

/// Builds a `tokio_rustls::TlsAcceptor` using `aws-lc-rs` (with PQ `X25519MLKEM768`
/// enabled via workspace `rustls` features) advertising `h2` and `http/1.1`.
pub fn build_tls_acceptor(resolver: Arc<ShareCertResolver>) -> Result<TlsAcceptor> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HostdError::Tls(format!("TLS protocol version config failed: {err}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub(super) fn build_upstream_tls_connector(
    upstream_ca_pem: Option<&Path>,
    upstream_cert_sha256: Option<&str>,
    default_roots: &Arc<RootCertStore>,
) -> Result<(TlsConnector, Option<[u8; 32]>)> {
    ensure_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base_builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HostdError::Tls(format!("upstream TLS config failed: {err}")))?;

    let (cfg, ca_pem_hash) = if let Some(pin_hex) = upstream_cert_sha256 {
        let pin = parse_spki_sha256_pin(pin_hex)?;
        let verifier = Arc::new(SpkiPinServerVerifier::new(pin));
        (
            base_builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
            None,
        )
    } else if let Some(ca_path) = upstream_ca_pem {
        let pem_bytes = read_validated_pem_file(ca_path, MAX_ACME_CUSTOM_ROOT_PEM_BYTES)?;
        let pem_hash = *blake3::hash(&pem_bytes).as_bytes();
        let mut reader = io::Cursor::new(&pem_bytes);
        let mut store = RootCertStore::empty();
        for item in rustls_pemfile::certs(&mut reader) {
            let cert = item.map_err(|err| {
                HostdError::Config(format!(
                    "failed to parse PEM cert in {}: {err}",
                    ca_path.display()
                ))
            })?;
            store.add(cert).map_err(|err| {
                HostdError::Config(format!(
                    "invalid CA certificate in {}: {err}",
                    ca_path.display()
                ))
            })?;
        }
        if store.is_empty() {
            return Err(HostdError::Config(format!(
                "upstream_ca_pem {} contains zero valid CA certificates",
                ca_path.display()
            )));
        }
        (
            base_builder
                .with_root_certificates(store)
                .with_no_client_auth(),
            Some(pem_hash),
        )
    } else {
        (
            base_builder
                .with_root_certificates(Arc::clone(default_roots))
                .with_no_client_auth(),
            None,
        )
    };

    Ok((TlsConnector::from(Arc::new(cfg)), ca_pem_hash))
}

/// Leaf SPKI SHA-256 certificate verifier for LAN HTTPS upstreams with self-signed certs.
#[derive(Debug)]
struct SpkiPinServerVerifier {
    expected_spki_sha256: [u8; 32],
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl SpkiPinServerVerifier {
    fn new(expected_spki_sha256: [u8; 32]) -> Self {
        Self {
            expected_spki_sha256,
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for SpkiPinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let spki = extract_x509_spki_der(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let got = digest::digest(&digest::SHA256, spki);
        if got.as_ref() == self.expected_spki_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` TLV slice from an X.509 certificate.
fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, cert_body, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs_body.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs_body)?;
        tbs_body = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs_body)?;
        tbs_body = rest;
    }
    // Next element is SubjectPublicKeyInfo (SEQUENCE, tag 0x30); return full TLV slice!
    let (spki_tag, _, rest_after_spki) = read_der_tlv(tbs_body)?;
    if spki_tag != 0x30 {
        return None;
    }
    let spki_len = tbs_body.len() - rest_after_spki.len();
    Some(&tbs_body[..spki_len])
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (val_len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + num_bytes)?;
        let mut val = 0usize;
        for &b in len_slice {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_bytes)
    };
    let end = header_len.checked_add(val_len)?;
    let body = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, body, rest))
}

/// Computes the exact SPKI SHA-256 hex pin of a DER-encoded X.509 certificate (useful for tests/CLI).
pub fn spki_sha256_hex(cert_der: &[u8]) -> Option<String> {
    let spki = extract_x509_spki_der(cert_der)?;
    let digest = digest::digest(&digest::SHA256, spki);
    Some(hex::encode(digest.as_ref()))
}
