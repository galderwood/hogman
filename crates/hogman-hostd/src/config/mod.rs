//! Strictly local-only configuration for `hogman-hostd` and sealed sidecars.
//!
//! Security invariant (V2 Blueprint Section 4.3.3):
//! - All upstream targets (`http://`, `https://`, `unix://`, static folder path,
//!   and `tcp:`/`udp:`/`tcp+udp:` game ports) live exclusively in local `hostd`
//!   configuration and are NEVER read from or mutated by remote Layer-0/1 logs.
//! - Every share FQDN is validated against the V2 flattened single-label grammar
//!   (`<share>--<pen>.<pen-apex>`) and bound strictly to `ShareScope::RootPen`.

pub mod cert_status;
mod hostd;
mod secret_io;
mod share;
pub mod shares_file;
pub mod streams_file;
pub mod target_validation;

#[cfg(test)]
mod tests;

pub use cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES, ShareCertStatus,
    classify_acme_error_for_cert_status, load_cert_status_file, load_cert_status_file_optional,
    sanitize_cert_status_error, sanitize_rate_limit_scope, save_cert_status_file,
};

pub(crate) use hostd::enforce_inline_share_policy;
pub use hostd::{
    AcmeHostdConfig, DEFAULT_ACME_PROPAGATION_DELAY_MS, DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS,
    DEFAULT_HTTP_HEADER_TIMEOUT, DEFAULT_MAX_REQUESTS_PER_SHARE, DEFAULT_MAX_STREAMS_PER_PEER,
    DEFAULT_TLS_HANDSHAKE_TIMEOUT, HostdConfig, MAX_ACME_PROPAGATION_DELAY_MS,
    MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS, MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS,
    RegistryWatchConfig,
};
#[cfg(unix)]
pub use secret_io::current_effective_uid;
pub use secret_io::{
    MAX_ACME_CUSTOM_ROOT_PEM_BYTES, MAX_HOSTD_CONFIG_FILE_BYTES, MAX_HOSTD_KEY_FILE_BYTES,
    is_loopback_control_plane_host, read_private_secret_file, read_validated_pem_file,
    validate_control_plane_url,
};
pub use crate::acl::AllowedPeers;
pub use share::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, GameProtocol, ShareConfig, ShareScope, UpstreamTarget,
    is_denied_game_port, parse_spki_sha256_pin, validate_upstream_target,
};
pub use shares_file::{
    HOSTD_RUNTIME_MODE_FILE_VERSION, HostdRuntimeModeFile, LOCAL_SHARES_FILE_VERSION,
    LocalShareKind, LocalShareSpec, LocalSharesFile, MAX_HOSTD_PID_FILE_BYTES,
    MAX_HOSTD_RUNTIME_MODE_FILE_BYTES, MAX_LOCAL_SHARES_FILE_BYTES, PidFileGuard, pid_lock_path,
    pid_mode_path, read_pid_file, read_strict_owner_file, read_strict_owner_file_optional,
    write_pid_file, write_pid_file_with_mode, write_strict_owner_file,
};
pub use streams_file::{
    LOCAL_STREAMS_FILE_VERSION, LocalAllowedPeers, LocalStreamSpec, LocalStreamsFile,
    MAX_LOCAL_STREAMS_FILE_BYTES, MAX_PERSISTENT_STREAMS_PER_PEN, MAX_STREAM_ALLOWED_PEERS,
    default_streams_file_path,
};
pub(crate) use target_validation::{FolderRootIdentity, open_validated_folder_dir_with_identity};
pub use target_validation::{
    TargetValidationPolicy, check_forbidden_self_target, open_validated_folder_dir,
    parse_game_protocol, validate_folder_target, validate_game_backend_addr, validate_game_target,
    validate_target_ip, validate_web_target,
};
