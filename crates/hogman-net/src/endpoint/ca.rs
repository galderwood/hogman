use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use iroh_relay::tls::CaTlsConfig;
use rustls_pki_types::CertificateDer;

use crate::{NetError, Result};

/// How CA trust roots are sourced for external TLS connections (relay HTTPS/WSS & QAD).
#[derive(Debug, Clone)]
pub enum CaRootMode {
    /// OS certificate store (`rustls-platform-verifier`) plus extra PEM/DER roots.
    /// When `load_ssl_cert_file` is `true` on desktop/server, also loads `SSL_CERT_FILE`.
    System {
        extra_roots: Vec<CertificateDer<'static>>,
        load_ssl_cert_file: bool,
    },
    /// Compiled-in Mozilla roots (`webpki-roots`) plus extra roots.
    Embedded {
        extra_roots: Vec<CertificateDer<'static>>,
    },
    /// Trust ONLY the explicitly supplied root certificates (strict pinning / tests).
    CustomRootsOnly(Vec<CertificateDer<'static>>),
}

impl Default for CaRootMode {
    fn default() -> Self {
        Self::System {
            extra_roots: Vec::new(),
            load_ssl_cert_file: true,
        }
    }
}

/// Loads all PEM-encoded X.509 certificates from a file path.
pub fn load_pem_certs_from_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|err| {
        NetError::Tls(format!(
            "failed to open CA bundle '{}': {err}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|err| {
            NetError::Tls(format!(
                "failed to parse PEM certificate in '{}': {err}",
                path.display()
            ))
        })?;
        certs.push(cert);
    }
    Ok(certs)
}

/// Loads extra CA root certificates from `SSL_CERT_FILE` on desktop/server platforms.
///
/// On iOS and Android, returns an empty list so platform OS stores remain authoritative
/// and mobile cross-compiles stay clean.
pub fn load_ssl_cert_file_roots() -> Result<Vec<CertificateDer<'static>>> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let Some(path) = std::env::var_os("SSL_CERT_FILE") else {
            return Ok(Vec::new());
        };
        if path.is_empty() {
            return Ok(Vec::new());
        }
        load_pem_certs_from_file(Path::new(&path))
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Ok(Vec::new())
    }
}

/// Builds an `iroh_relay::tls::CaTlsConfig` honoring [`CaRootMode`] and `SSL_CERT_FILE`.
pub fn build_ca_tls_config(mode: &CaRootMode) -> Result<CaTlsConfig> {
    match mode {
        CaRootMode::System {
            extra_roots,
            load_ssl_cert_file,
        } => {
            let mut roots = extra_roots.clone();
            if *load_ssl_cert_file {
                roots.extend(load_ssl_cert_file_roots()?);
            }
            Ok(CaTlsConfig::system().with_extra_roots(roots))
        }
        CaRootMode::Embedded { extra_roots } => {
            Ok(CaTlsConfig::embedded().with_extra_roots(extra_roots.clone()))
        }
        CaRootMode::CustomRootsOnly(roots) => Ok(CaTlsConfig::custom_roots(roots.clone())),
    }
}
