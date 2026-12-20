#[cfg(unix)]
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::{debug, info, warn};

#[cfg(unix)]
use super::peercred::verify_unix_socket_parent_nofollow;
use super::peercred::{
    UnixPeerCredPolicy, UnixSocketAccessMode, validate_loopback_tcp_target,
    validate_unix_socket_path,
};
#[cfg(unix)]
use crate::HostdError;
use crate::Result;

/// Default concurrent stream limit for `hogman-hostd bridge`.
pub const DEFAULT_BRIDGE_MAX_CONNS: usize = 256;

/// Configuration for running `hogman-hostd` in zero-internet `bridge` mode.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Filesystem path to bind the Unix domain socket (e.g. `/run/hogman-in/app.sock`).
    pub listen_unix: PathBuf,
    /// Loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub forward_tcp: SocketAddr,
    /// Directory/socket permission mode (`0700`/`0600` private or `0750`/`0660` shared-GID).
    pub access_mode: UnixSocketAccessMode,
    /// Required `SO_PEERCRED` credentials of connecting sidecar clients.
    pub peer_cred_policy: UnixPeerCredPolicy,
    /// Hard ceiling on simultaneous bridged connections.
    pub max_conns: usize,
}

impl BridgeConfig {
    /// Constructs and validates a [`BridgeConfig`].
    pub fn new(
        listen_unix: &str,
        forward_tcp: &str,
        access_mode: UnixSocketAccessMode,
        peer_cred_policy: UnixPeerCredPolicy,
        max_conns: usize,
    ) -> Result<Self> {
        let listen_unix = validate_unix_socket_path(listen_unix)?;
        let forward_tcp = validate_loopback_tcp_target(forward_tcp)?;
        peer_cred_policy.validate()?;
        let max_conns = if max_conns == 0 {
            DEFAULT_BRIDGE_MAX_CONNS
        } else {
            max_conns
        };
        Ok(Self {
            listen_unix,
            forward_tcp,
            access_mode,
            peer_cred_policy,
            max_conns,
        })
    }
}

/// Runs the zero-internet Unix-socket <-> loopback-TCP bridge until `cancel` is triggered.
///
/// Atomically stages the socket in a private temporary directory, enforces `0600` (or `0660`
/// in `SharedGid` mode), renames it into place (refusing to overwrite non-sockets or symlinks),
/// and verifies `SO_PEERCRED` on every accepted connection before dialing `forward_tcp`.
#[cfg(unix)]
pub async fn run_bridge(
    config: BridgeConfig,
    cancel: CancellationToken,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let parent = config.listen_unix.parent().ok_or_else(|| {
        HostdError::Sidecar("bridge listen_unix missing parent directory".to_owned())
    })?;

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| {
            HostdError::Sidecar(format!(
                "cannot create socket parent directory {}: {err}",
                parent.display()
            ))
        })?;
        fs::set_permissions(parent, fs::Permissions::from_mode(config.access_mode.dir_mode()))
            .map_err(|err| {
                HostdError::Sidecar(format!(
                    "cannot chmod socket parent directory {}: {err}",
                    parent.display()
                ))
            })?;
    }

    verify_unix_socket_parent_nofollow(parent, config.access_mode)?;

    // Refuse to overwrite an existing symlink or non-socket file.
    if let Ok(existing) = fs::symlink_metadata(&config.listen_unix)
        && (existing.file_type().is_symlink() || !existing.file_type().is_socket())
    {
        return Err(HostdError::Sidecar(format!(
            "refusing to overwrite non-socket or symlink at {}",
            config.listen_unix.display()
        )));
    }

    // Create compact private staging dir inside `parent` so the socket is chmod'd BEFORE
    // exposure while staying well inside Unix's 104/108-byte sun_path limit.
    let nonce = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ std::process::id())
        & 0xffff;
    let stage_dir = parent.join(format!(".b{nonce:04x}"));
    fs::create_dir(&stage_dir).map_err(|err| {
        HostdError::Sidecar(format!(
            "cannot create private socket staging dir {}: {err}",
            stage_dir.display()
        ))
    })?;
    if let Err(err) = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot chmod staging dir {}: {err}",
            stage_dir.display()
        )));
    }

    let tmp_sock = stage_dir.join("s");
    let listener = match tokio::net::UnixListener::bind(&tmp_sock) {
        Ok(ln) => ln,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(HostdError::Sidecar(format!(
                "cannot bind Unix socket {}: {err}",
                config.listen_unix.display()
            )));
        }
    };

    if let Err(err) = fs::set_permissions(
        &tmp_sock,
        fs::Permissions::from_mode(config.access_mode.socket_mode()),
    ) {
        drop(listener);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot chmod Unix socket {}: {err}",
            config.listen_unix.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_sock, &config.listen_unix) {
        drop(listener);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot install Unix socket {}: {err}",
            config.listen_unix.display()
        )));
    }
    let _ = fs::remove_dir(&stage_dir);

    info!(
        listen_unix = %config.listen_unix.display(),
        forward_tcp = %config.forward_tcp,
        mode = format_args!("{:04o}", config.access_mode.socket_mode()),
        "hogman-bridge listening"
    );

    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let sem = Arc::new(Semaphore::new(config.max_conns));
    let forward_tcp = config.forward_tcp;
    let cred_policy = config.peer_cred_policy;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            accepted = listener.accept() => {
                let (mut unix_stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "bridge accept error");
                        continue;
                    }
                };

                let cred = match unix_stream.peer_cred() {
                    Ok(c) => c,
                    Err(err) => {
                        warn!(%err, "bridge rejected connection: SO_PEERCRED unavailable");
                        continue;
                    }
                };
                if let Err(err) = cred_policy.check(cred.uid(), cred.gid()) {
                    warn!(%err, "bridge rejected unauthorized Unix peer");
                    continue;
                }

                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    warn!("bridge max_conns reached; dropping excess connection");
                    continue;
                };

                let conn_cancel = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let dial = tokio::time::timeout(
                        Duration::from_secs(10),
                        TcpStream::connect(forward_tcp),
                    )
                    .await;
                    let mut tcp_stream = match dial {
                        Ok(Ok(s)) => {
                            let _ = s.set_nodelay(true);
                            s
                        }
                        Ok(Err(err)) => {
                            debug!(%err, target = %forward_tcp, "bridge loopback dial failed");
                            return;
                        }
                        Err(_) => {
                            debug!(target = %forward_tcp, "bridge loopback dial timed out");
                            return;
                        }
                    };

                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut unix_stream, &mut tcp_stream) => {}
                    }
                });
            }
        }
    }

    // Best-effort cleanup of our socket path on clean shutdown.
    if let Ok(meta) = fs::symlink_metadata(&config.listen_unix)
        && meta.file_type().is_socket()
    {
        let _ = fs::remove_file(&config.listen_unix);
    }
    Ok(())
}
