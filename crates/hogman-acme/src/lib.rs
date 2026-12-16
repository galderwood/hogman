//! Pure-Rust ACME DNS-01 client (`instant-acme` + `rustls` + `aws-lc-rs`):
//! single-SAN certificates, Let's Encrypt primary with lazy Google Trust
//! Services EAB failover, directory-checked ARI `replaces`, and atomic
//! certificate storage with NFS/SMB lockfile fallback.

#![forbid(unsafe_code)]

pub mod ari;
pub mod client;
pub mod fqdn;
pub mod ns1;
pub mod storage;
pub mod x509;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::ari::{AcmeDirectoryInfo, AriRenewalInfo, AriSuggestedWindow};
pub use crate::client::{
    AcmeConfig, CertManager, DEFAULT_GTS_DIRECTORY_URL, IssuedCertificate, RenewalDecision,
    build_certified_key, should_failover_to_fallback,
};
pub use crate::fqdn::{
    DEFAULT_PEN_APEX, FqdnError, ShareFqdn, validate_pen_apex, validate_single_san,
};
pub use crate::ns1::{
    CheckTxtRequest, Dns01Client, EabRequest, EabResponse, Ed25519HostSigner, GtsEabCredentials,
    HostKeySigner, HostPoP, IssuedCertRequest, NS1_POP_DOMAIN, NS1_POP_MAX_SKEW_SECS, Ns1Action,
    Ns1ClientConfig, Ns1HttpClient, TxtRecordGuard, TxtRecordRequest, canonical_host_pop_message,
    compute_chain_pem_digest, sign_host_pop, sign_host_pop_with_nonce, verify_host_pop,
};
pub use crate::storage::{
    AcmeStorage, CertMetadata, LockMode, RetryEntry, RetryStateFile, STALE_LOCK_TIMEOUT,
    StorageLockGuard, StoragePersistenceStatus, StoredAccount, StoredCertificate,
};

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Supported ACME certificate authorities in failover order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeProvider {
    LetsEncrypt,
    GoogleTrustServices,
}

/// Top-level error type for `hogman-acme`.
#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("invalid share FQDN: {0}")]
    InvalidFqdn(String),

    #[error("single-SAN policy violation: {0}")]
    SingleSanViolation(String),

    #[error("ACME CA unavailable or rate-limited (status={status:?}): {message}")]
    CaUnavailable {
        status: Option<u16>,
        message: String,
    },

    #[error("ACME CA rejected request (status={status:?}, type={problem_type:?}): {detail}")]
    AcmeProblem {
        status: Option<u16>,
        problem_type: Option<String>,
        detail: String,
    },

    #[error("ACME protocol error: {0}")]
    Protocol(String),

    #[error("DNS-01 challenge error: {0}")]
    DnsChallenge(String),

    #[error("certificate retry backoff active for {fqdn} until unix timestamp {retry_after_unix}")]
    BackoffActive {
        fqdn: String,
        retry_after_unix: i64,
    },

    #[error("certificate storage error: {0}")]
    Storage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AcmeError>;
