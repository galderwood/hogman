#[cfg(unix)]
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
#[cfg(unix)]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::{debug, info, warn};

use super::peercred::{
    UnixPeerCredPolicy, UnixSocketAccessMode, validate_loopback_tcp_addr,
    validate_loopback_tcp_target, validate_unix_socket_path,
};
#[cfg(unix)]
use super::peercred::{
    connect_verified_unix_socket, unix_o_directory, unix_o_nofollow, verify_safe_ancestor_dirs,
    verify_unix_socket_parent_nofollow,
};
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
    use std::os::unix::fs::{
        DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
    };

    let parent = config.listen_unix.parent().ok_or_else(|| {
        HostdError::Sidecar("bridge listen_unix missing parent directory".to_owned())
    })?;
    let expected_uid = crate::config::current_effective_uid()?;

    // Verify existing ancestors first, create missing parent with strict mode, and verify the
    // open O_DIRECTORY | O_NOFOLLOW fd BEFORE any chmod.
    match fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Check every existing ancestor above `parent` before creating missing directories.
            // Pass the first missing child so `verify_safe_ancestor_dirs` validates `anc` itself
            // as well as every ancestor above `anc`.
            let mut first_missing = parent;
            while let Some(anc) = first_missing.parent() {
                if fs::symlink_metadata(anc).is_ok() {
                    verify_safe_ancestor_dirs(first_missing)?;
                    break;
                }
                first_missing = anc;
            }
            fs::DirBuilder::new()
                .recursive(true)
                .mode(config.access_mode.dir_mode())
                .create(parent)
                .map_err(|err| {
                    HostdError::Sidecar(format!(
                        "cannot create socket parent directory {}: {err}",
                        parent.display()
                    ))
                })?;
            let dir_file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(unix_o_nofollow() | unix_o_directory())
                .open(parent)
                .map_err(|err| {
                    HostdError::Sidecar(format!(
                        "cannot verify newly created socket parent directory {} with O_DIRECTORY|O_NOFOLLOW: {err}",
                        parent.display()
                    ))
                })?;
            let meta = dir_file.metadata().map_err(|err| {
                HostdError::Sidecar(format!(
                    "cannot fstat socket parent directory {}: {err}",
                    parent.display()
                ))
            })?;
            if meta.uid() != expected_uid {
                return Err(HostdError::Sidecar(format!(
                    "newly created socket parent directory {} owned by UID {}, expected UID {expected_uid}",
                    parent.display(),
                    meta.uid()
                )));
            }
            dir_file
                .set_permissions(fs::Permissions::from_mode(config.access_mode.dir_mode()))
                .map_err(|err| {
                    HostdError::Sidecar(format!(
                        "cannot chmod socket parent directory {}: {err}",
                        parent.display()
                    ))
                })?;
        }
        Err(err) => {
            return Err(HostdError::Sidecar(format!(
                "cannot stat socket parent directory {}: {err}",
                parent.display()
            )));
        }
    }

    verify_unix_socket_parent_nofollow(parent, config.access_mode)?;

    let verify_replaceable_socket = || -> Result<()> {
        match fs::symlink_metadata(&config.listen_unix) {
            Ok(existing) => {
                if existing.file_type().is_symlink() || !existing.file_type().is_socket() {
                    return Err(HostdError::Sidecar(format!(
                        "refusing to overwrite non-socket or symlink at {}",
                        config.listen_unix.display()
                    )));
                }
                if existing.uid() != expected_uid {
                    return Err(HostdError::Sidecar(format!(
                        "refusing to replace Unix socket {} owned by UID {}, expected UID {expected_uid}",
                        config.listen_unix.display(),
                        existing.uid()
                    )));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(HostdError::Sidecar(format!(
                "cannot stat existing Unix socket {}: {err}",
                config.listen_unix.display()
            ))),
        }
    };
    verify_replaceable_socket()?;

    // Create compact private staging dir inside `parent` atomically with mode 0700 and a
    // CSPRNG suffix so the socket is chmod'd BEFORE exposure while staying well inside
    // Unix's 104/108-byte sun_path limit.
    let mut rand_suffix = [0u8; 4];
    SystemRandom::new().fill(&mut rand_suffix).map_err(|_| {
        HostdError::Sidecar(
            "OS CSPRNG failed generating private socket staging dir suffix".to_owned(),
        )
    })?;
    let stage_dir = parent.join(format!(".b{}", hex::encode(rand_suffix)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_dir)
        .map_err(|err| {
            HostdError::Sidecar(format!(
                "cannot create private socket staging dir {}: {err}",
                stage_dir.display()
            ))
        })?;
    let stage_dir_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow() | unix_o_directory())
        .open(&stage_dir)
        .map_err(|err| {
            let _ = fs::remove_dir_all(&stage_dir);
            HostdError::Sidecar(format!(
                "cannot verify private socket staging dir {}: {err}",
                stage_dir.display()
            ))
        })?;
    if let Err(err) = stage_dir_fd.set_permissions(fs::Permissions::from_mode(0o700)) {
        drop(stage_dir_fd);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot chmod staging dir {}: {err}",
            stage_dir.display()
        )));
    }
    drop(stage_dir_fd);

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

    if let Err(err) = verify_replaceable_socket() {
        drop(listener);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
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
                        _ = tokio::io::copy_bidirectional_with_sizes(&mut unix_stream, &mut tcp_stream, 64 * 1024, 64 * 1024) => {}
                    }
                });
            }
        }
    }

    // Best-effort cleanup of our socket path on clean shutdown.
    if let Ok(meta) = fs::symlink_metadata(&config.listen_unix)
        && meta.file_type().is_socket()
        && meta.uid() == expected_uid
    {
        let _ = fs::remove_file(&config.listen_unix);
    }
    Ok(())
}

/// Validates `--peer-uid` for reverse `hogman-bridge` mode, failing closed on root (`0`),
/// unmapped/nobody (`65534`), and invalid sentinel (`u32::MAX`) UIDs (`Sec P1-5`).
pub fn validate_reverse_bridge_peer_uid(peer_uid: u32) -> Result<u32> {
    if matches!(peer_uid, 0 | 65534 | u32::MAX) {
        return Err(HostdError::Forbidden(format!(
            "reverse bridge --peer-uid {peer_uid} is forbidden (root=0, nobody=65534, and u32::MAX are rejected fail-closed)"
        )));
    }
    Ok(peer_uid)
}

/// Configuration for running `hogman-hostd bridge` in reverse (sealed-agent egress) mode:
/// listens on a loopback TCP address inside the agent's `network_mode: none` namespace and
/// forwards each accepted connection to a verified owner-only Unix domain socket (mounted `:ro`
/// on Linux) with `O_PATH | O_NOFOLLOW` + `fstat` + `SO_PEERCRED` verification on EVERY connect.
#[derive(Debug, Clone)]
pub struct ReverseBridgeConfig {
    /// Loopback TCP bind address (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub listen_tcp: SocketAddr,
    /// Absolute filesystem Unix socket path to forward connections to.
    pub forward_unix: PathBuf,
    /// Required exact `SO_PEERCRED` UID of the host Unix socket listener (never `0`/`65534`/`u32::MAX`).
    pub peer_uid: u32,
    /// Hard ceiling on simultaneous bridged connections.
    pub max_conns: usize,
}

impl ReverseBridgeConfig {
    /// Constructs and validates a [`ReverseBridgeConfig`] fail-closed.
    pub fn new(
        listen_tcp: &str,
        forward_unix: &str,
        peer_uid: u32,
        max_conns: usize,
    ) -> Result<Self> {
        let listen_tcp = validate_loopback_tcp_addr("--listen-tcp", listen_tcp)?;
        let forward_unix = validate_unix_socket_path(forward_unix)?;
        let peer_uid = validate_reverse_bridge_peer_uid(peer_uid)?;
        let max_conns = if max_conns == 0 {
            DEFAULT_BRIDGE_MAX_CONNS
        } else {
            max_conns
        };
        Ok(Self {
            listen_tcp,
            forward_unix,
            peer_uid,
            max_conns,
        })
    }
}

/// Runs the zero-internet loopback-TCP -> verified-Unix-socket reverse bridge until `cancel` fires.
///
/// On every accepted loopback TCP connection, dials `config.forward_unix` via
/// [`connect_verified_unix_socket`] (Linux `O_PATH | O_NOFOLLOW` -> `fstat` -> `/proc/self/fd/<fd>`
/// and exact `SO_PEERCRED` UID verification on every `connect()`) and splices full-duplex with
/// `64 KiB` buffers.
#[cfg(unix)]
pub async fn run_reverse_bridge(
    config: ReverseBridgeConfig,
    cancel: CancellationToken,
    ready_tx: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen_tcp)
        .await
        .map_err(|err| {
            HostdError::Sidecar(format!(
                "cannot bind reverse bridge loopback TCP {}: {err}",
                config.listen_tcp
            ))
        })?;
    let bound_addr = listener.local_addr().map_err(|err| {
        HostdError::Sidecar(format!(
            "cannot query reverse bridge bound TCP address: {err}"
        ))
    })?;

    info!(
        listen_tcp = %bound_addr,
        forward_unix = %config.forward_unix.display(),
        peer_uid = config.peer_uid,
        max_conns = config.max_conns,
        "hogman-bridge reverse mode listening"
    );

    if let Some(tx) = ready_tx {
        let _ = tx.send(bound_addr);
    }

    let sem = Arc::new(Semaphore::new(config.max_conns));
    let forward_unix = config.forward_unix;
    let cred_policy = UnixPeerCredPolicy::exact_uid(config.peer_uid);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            accepted = listener.accept() => {
                let (mut tcp_stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "reverse bridge accept error");
                        continue;
                    }
                };
                let _ = tcp_stream.set_nodelay(true);

                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    warn!("reverse bridge max_conns reached; dropping excess connection");
                    continue;
                };

                let conn_cancel = cancel.child_token();
                let target_unix = forward_unix.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let dial = tokio::time::timeout(
                        Duration::from_secs(10),
                        connect_verified_unix_socket(
                            &target_unix,
                            UnixSocketAccessMode::PrivateOwnerOnly,
                            &cred_policy,
                        ),
                    )
                    .await;
                    let mut unix_stream = match dial {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            debug!(
                                %err,
                                target = %target_unix.display(),
                                "reverse bridge verified Unix socket dial failed"
                            );
                            return;
                        }
                        Err(_) => {
                            debug!(
                                target = %target_unix.display(),
                                "reverse bridge verified Unix socket dial timed out"
                            );
                            return;
                        }
                    };

                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {}
                        _ = tokio::io::copy_bidirectional_with_sizes(&mut tcp_stream, &mut unix_stream, 64 * 1024, 64 * 1024) => {}
                    }
                });
            }
        }
    }

    Ok(())
}
