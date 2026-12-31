//! Ephemeral local ECDSA P-256 test CA and loopback TLS PKI ([`TestPki`]).

use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

static PKI_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Self-signed ephemeral test CA + `127.0.0.1` server TLS config and temp directory cleaned up on
/// [`Drop`].
pub struct TestPki {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub ca_pem_path: PathBuf,
    ca_issuer: Issuer<'static, KeyPair>,
    pub server_tls_config: Arc<ServerConfig>,
    pub temp_dir: PathBuf,
}

impl fmt::Debug for TestPki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestPki")
            .field("ca_pem_path", &self.ca_pem_path)
            .field("temp_dir", &self.temp_dir)
            .finish_non_exhaustive()
    }
}

impl TestPki {
    /// Generates a fresh root CA, writes `test-root-ca.pem` into a private temporary directory,
    /// and signs a `127.0.0.1` loopback HTTPS server certificate.
    pub fn new(name: &str) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let temp_dir = unique_temp_dir(name);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate ca key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test ca");
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone();

        let ca_pem_path = temp_dir.join("test-root-ca.pem");
        fs::write(&ca_pem_path, &ca_pem).expect("write test-root-ca.pem");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 test pki temp dir");
            fs::set_permissions(&ca_pem_path, fs::Permissions::from_mode(0o644))
                .expect("chmod 0644 test-root-ca.pem");
        }

        let mut issuer_params = CertificateParams::default();
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuer_params.key_identifier_method =
            KeyIdMethod::PreSpecified(vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let ca_issuer = Issuer::new(issuer_params, ca_key);

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate server key");
        let mut srv_params =
            CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("server cert params");
        srv_params.distinguished_name = DistinguishedName::new();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params
            .signed_by(&srv_key, &ca_issuer)
            .expect("sign loopback server cert");

        let cert_chain = vec![
            CertificateDer::from(srv_cert.der().to_vec()),
            CertificateDer::from(ca_der.to_vec()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(srv_key.serialize_der().into());
        let server_tls_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .expect("build server TLS config"),
        );

        Self {
            ca_pem,
            ca_der,
            ca_pem_path,
            ca_issuer,
            server_tls_config,
            temp_dir,
        }
    }

    /// Issues a leaf certificate + CA chain PEM for explicit `sans` and `serial_num`.
    pub fn issue_leaf_pem(&self, sans: Vec<String>, serial_num: u64) -> String {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
        let mut params = CertificateParams::new(sans).expect("leaf cert params");
        params.distinguished_name = DistinguishedName::new();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.serial_number = Some(SerialNumber::from(serial_num));
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(&leaf_key, &self.ca_issuer)
            .expect("sign leaf cert");
        format!("{}\n{}", leaf.pem(), self.ca_pem)
    }

    /// Signs a leaf certificate + CA chain PEM directly from a DER-encoded PKCS#10 CSR.
    pub fn issue_leaf_from_csr_pem(&self, csr_der: &[u8], serial_num: u64) -> String {
        struct RawP256PubKey(Vec<u8>);
        impl rcgen::PublicKeyData for RawP256PubKey {
            fn der_bytes(&self) -> &[u8] {
                &self.0
            }
            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }

        let csr_info = crate::x509::parse_csr_sans(csr_der).expect("parse CSR SANs");
        let mut params = CertificateParams::new(csr_info.dns_sans).expect("csr cert params");
        params.distinguished_name = DistinguishedName::new();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.serial_number = Some(SerialNumber::from(serial_num));
        params.use_authority_key_identifier_extension = true;
        let pub_key = RawP256PubKey(csr_info.subject_public_key_bytes);
        let cert = params
            .signed_by(&pub_key, &self.ca_issuer)
            .expect("sign leaf from CSR");
        format!("{}\n{}", cert.pem(), self.ca_pem)
    }

    /// Builds a `rustls::ClientConfig` trusting strictly this test CA (with `http/1.1` ALPN).
    pub fn client_tls_config(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).expect("add test root CA");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    /// Builds a `reqwest::Client` trusting strictly this test CA with redirects disabled.
    pub fn reqwest_client(&self) -> reqwest::Client {
        let certs = reqwest::Certificate::from_pem_bundle(self.ca_pem.as_bytes())
            .expect("parse test CA PEM");
        reqwest::Client::builder()
            .use_rustls_tls()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(certs)
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build test CA reqwest client")
    }
}

impl Drop for TestPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn unique_temp_dir(name: &str) -> PathBuf {
    let mut rand_buf = [0u8; 6];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut rand_buf)
        .expect("fill random bytes");
    let seq = PKI_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!(
        "hogman-acme-test-{name}-{pid}-{seq}-{}",
        hex::encode(rand_buf)
    ));
    fs::create_dir_all(&dir).expect("create TestPki temp dir");
    dir
}
