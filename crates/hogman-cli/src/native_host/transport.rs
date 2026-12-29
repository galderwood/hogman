//! Owner-verified local daemon IPC transports (Unix `0600` domain socket server/client
//! and Windows local named-pipe client).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
#[cfg(unix)]
use tokio::io::AsyncWriteExt;
#[cfg(unix)]
use tokio::sync::{Semaphore, watch};
#[cfg(unix)]
use tokio::task::JoinHandle;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tracing::debug;

use super::{DaemonSnapshotSource, NativeHostError, NativeHostSnapshot, SnapshotFuture};

/// Maximum JSON snapshot payload accepted over the local daemon IPC socket (256 KiB).
pub const MAX_DAEMON_IPC_BYTES: usize = 256 * 1024;

/// Maximum concurrent client connections served by [`UnixDaemonSnapshotServer`].
#[cfg(unix)]
pub const MAX_DAEMON_SNAPSHOT_CONNS: usize = 32;

/// Required local pipe namespace prefix on Windows (`\\.\pipe\`).
const WINDOWS_LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Timeout for fetching a snapshot over the local daemon Unix socket / named pipe.
const DAEMON_IPC_TIMEOUT: Duration = Duration::from_secs(2);

/// Decodes and validates a daemon IPC JSON snapshot payload while enforcing the hard
/// [`MAX_DAEMON_IPC_BYTES`] upper bound on all platforms (Unix sockets and Windows named pipes).
pub(super) fn decode_daemon_snapshot_bytes(
    buf: &[u8],
) -> Result<NativeHostSnapshot, NativeHostError> {
    if buf.len() > MAX_DAEMON_IPC_BYTES {
        return Err(NativeHostError::FrameTooLarge {
            len: buf.len(),
            max: MAX_DAEMON_IPC_BYTES,
        });
    }
    let snap: NativeHostSnapshot = serde_json::from_slice(buf)?;
    snap.validate()?;
    Ok(snap)
}

/// Validates that a Windows named pipe path strictly targets the local pipe namespace
/// (`\\.\pipe\<single-segment>`) with no remote UNC redirection or path traversal.
pub fn validate_windows_pipe_name(pipe_name: &str) -> Result<(), NativeHostError> {
    let Some(tail) = pipe_name.strip_prefix(WINDOWS_LOCAL_PIPE_PREFIX) else {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "Windows daemon pipe '{pipe_name}' must start with '{WINDOWS_LOCAL_PIPE_PREFIX}'"
        )));
    };
    if tail.is_empty()
        || tail.contains('\\')
        || tail.contains('/')
        || tail.contains("..")
        || tail.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "invalid Windows daemon pipe name '{pipe_name}'"
        )));
    }
    Ok(())
}

/// Returns the current process effective UID safely without `unsafe` and without requiring
/// an active Tokio runtime (`T6-10`).
#[cfg(unix)]
pub fn current_effective_uid() -> io::Result<u32> {
    crate::peer_uid::current_uid().map_err(io::Error::other)
}

/// Verifies that `socket_path` is an authentic owner-only (`0600`) local Unix domain
/// socket belonging to the current effective UID (never a symlink or group/world-accessible).
#[cfg(unix)]
pub fn verify_unix_socket_ownership(socket_path: &Path) -> Result<u32, NativeHostError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
        NativeHostError::InsecureDaemonSocket(format!(
            "cannot stat daemon socket '{}': {err}",
            socket_path.display()
        ))
    })?;

    if meta.file_type().is_symlink() {
        return Err(NativeHostError::InsecureDaemonSocket(
            "refusing symlink daemon socket".to_string(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(NativeHostError::InsecureDaemonSocket(
            "path is not a Unix domain socket".to_string(),
        ));
    }

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "daemon socket has insecure permissions 0o{mode:03o} (expected 0o600)"
        )));
    }

    let my_uid = current_effective_uid()?;
    if meta.uid() != my_uid {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "daemon socket owned by uid {}, expected uid {my_uid}",
            meta.uid()
        )));
    }

    Ok(my_uid)
}

/// Checks whether the local daemon IPC socket/pipe exists and passes owner-only security
/// verification. Returns `(ready, error_detail)` where a missing socket is `(false, None)`
/// and an insecure/foreign-owned/symlink socket returns `(false, Some(detail))`.
pub fn check_daemon_socket_status(socket_path: &Path) -> (bool, Option<String>) {
    #[cfg(unix)]
    {
        match verify_unix_socket_ownership(socket_path) {
            Ok(_) => (true, None),
            Err(err) => match std::fs::symlink_metadata(socket_path) {
                Err(io_err) if io_err.kind() == io::ErrorKind::NotFound => (false, None),
                _ => (false, Some(err.to_string())),
            },
        }
    }
    #[cfg(not(unix))]
    {
        (socket_path.exists(), None)
    }
}

/// Constructs the platform-appropriate read-only daemon IPC snapshot client for `sock_path`.
pub fn daemon_snapshot_source(sock_path: PathBuf) -> Arc<dyn DaemonSnapshotSource> {
    #[cfg(unix)]
    {
        Arc::new(UnixSocketSnapshotSource::new(sock_path))
    }
    #[cfg(windows)]
    {
        Arc::new(NamedPipeSnapshotSource::new(
            sock_path.to_string_lossy().into_owned(),
        ))
    }
}

/// Read-only daemon snapshot client that verifies `0600` ownership + `peer_cred()` UID
/// over a local Unix socket before reading active pen ports.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UnixSocketSnapshotSource {
    socket_path: PathBuf,
}

#[cfg(unix)]
impl UnixSocketSnapshotSource {
    /// Creates a snapshot client targeting `socket_path`.
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Returns the configured daemon socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

#[cfg(unix)]
impl DaemonSnapshotSource for UnixSocketSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        Box::pin(async move {
            let expected_uid = verify_unix_socket_ownership(&self.socket_path)?;
            let stream = tokio::time::timeout(
                DAEMON_IPC_TIMEOUT,
                tokio::net::UnixStream::connect(&self.socket_path),
            )
            .await
            .map_err(|_| {
                NativeHostError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to daemon socket",
                ))
            })??;

            let peer = stream.peer_cred()?;
            if peer.uid() != expected_uid {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "daemon peer uid {} does not match current uid {expected_uid}",
                    peer.uid()
                )));
            }

            let mut limited = stream.take((MAX_DAEMON_IPC_BYTES + 1) as u64);
            let mut buf = Vec::with_capacity(1024);
            tokio::time::timeout(DAEMON_IPC_TIMEOUT, limited.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    NativeHostError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out reading daemon snapshot",
                    ))
                })??;

            decode_daemon_snapshot_bytes(&buf)
        })
    }
}

#[cfg(unix)]
pub(crate) fn ensure_secure_socket_parent(
    parent: &Path,
    expected_uid: u32,
) -> Result<(), NativeHostError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing symlink parent directory '{}'",
                    parent.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "parent path '{}' is not a directory",
                    parent.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
                    parent.display(),
                    meta.uid()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(err) => return Err(NativeHostError::Io(err)),
    }

    // Open with O_NOFOLLOW and verify directory + owner UID on the open fd BEFORE fchmod(0o700).
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow())
        .open(parent)
        .map_err(|err| {
            NativeHostError::InsecureDaemonSocket(format!(
                "refusing parent directory '{}' (symlinks are not allowed): {err}",
                parent.display()
            ))
        })?;
    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent path '{}' is not a real directory",
            parent.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
            parent.display(),
            meta.uid()
        )));
    }

    // Propagate fchmod(fd, 0o700) errors instead of ignoring them.
    dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;

    let post_meta = dir_file.metadata()?;
    if !post_meta.file_type().is_dir() {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent path '{}' is not a real directory",
            parent.display()
        )));
    }
    if post_meta.uid() != expected_uid {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
            parent.display(),
            post_meta.uid()
        )));
    }
    let mode = post_meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "parent directory '{}' has insecure mode 0o{mode:03o} (expected 0o700)",
            parent.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn ensure_replaceable_socket_target(
    socket_path: &Path,
    expected_uid: u32,
) -> Result<(), NativeHostError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NativeHostError::InsecureDaemonSocket(
                    "refusing to unlink or replace symlink at daemon socket path".to_string(),
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing to unlink or replace non-socket path '{}'",
                    socket_path.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(NativeHostError::InsecureDaemonSocket(format!(
                    "refusing to replace socket owned by uid {}, expected uid {expected_uid}",
                    meta.uid()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(NativeHostError::Io(err)),
    }
}

/// Binds a `0600` Unix domain socket at `socket_path` inside a verified `0700` owner-only
/// parent directory by staging inside a `0700` temp subdir → `bind` → `chmod 0o600` →
/// atomic `fs::rename` onto `socket_path`, returning `(listener, expected_uid)`.
#[cfg(unix)]
pub(crate) fn bind_hardened_unix_listener(
    socket_path: &Path,
) -> Result<(tokio::net::UnixListener, u32), NativeHostError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            NativeHostError::InsecureDaemonSocket(format!(
                "daemon socket path '{}' has no parent directory",
                socket_path.display()
            ))
        })?;
    if socket_path.file_name().is_none() {
        return Err(NativeHostError::InsecureDaemonSocket(format!(
            "daemon socket path '{}' has no file name",
            socket_path.display()
        )));
    }

    let expected_uid = current_effective_uid()?;
    ensure_secure_socket_parent(parent, expected_uid)?;
    ensure_replaceable_socket_target(socket_path, expected_uid)?;

    let mut rand_suffix = [0u8; 4];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| {
            NativeHostError::Io(io::Error::other(
                "OS CSPRNG failed generating socket staging directory name",
            ))
        })?;
    let stage_dir = parent.join(format!(".s-{}", hex::encode(rand_suffix)));
    std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
    if let Err(err) = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)) {
        let _ = std::fs::remove_dir(&stage_dir);
        return Err(NativeHostError::Io(err));
    }

    let staged_sock = stage_dir.join("s");
    let listener = match (|| -> Result<tokio::net::UnixListener, NativeHostError> {
        let listener = tokio::net::UnixListener::bind(&staged_sock)?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
        ensure_replaceable_socket_target(socket_path, expected_uid)?;
        std::fs::rename(&staged_sock, socket_path)?;
        Ok(listener)
    })() {
        Ok(listener) => {
            let _ = std::fs::remove_dir(&stage_dir);
            listener
        }
        Err(err) => {
            let _ = std::fs::remove_file(&staged_sock);
            let _ = std::fs::remove_dir(&stage_dir);
            return Err(err);
        }
    };

    Ok((listener, expected_uid))
}

/// Daemon-side read-only snapshot server bound to a `0600` local Unix socket.
///
/// Verifies connecting peer UID via `peer_cred()` and immediately streams the current
/// read-only JSON snapshot (accepting zero inbound commands).
#[cfg(unix)]
pub struct UnixDaemonSnapshotServer {
    socket_path: PathBuf,
    tx: watch::Sender<NativeHostSnapshot>,
    serialized_tx: watch::Sender<Arc<[u8]>>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl fmt::Debug for UnixDaemonSnapshotServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixDaemonSnapshotServer")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[cfg(unix)]
impl UnixDaemonSnapshotServer {
    /// Binds a `0600` Unix domain socket at `socket_path` (inside a verified `0700`
    /// owner-only parent dir) by staging inside a `0700` temp subdir → `chmod 0o600` →
    /// atomic `fs::rename` onto `socket_path`.
    pub fn bind(
        socket_path: PathBuf,
        initial: NativeHostSnapshot,
    ) -> Result<Self, NativeHostError> {
        initial.validate()?;
        let initial_bytes: Arc<[u8]> = serde_json::to_vec(&initial)?.into();
        let (listener, expected_uid) = bind_hardened_unix_listener(&socket_path)?;

        let (tx, _rx) = watch::channel(initial);
        let (serialized_tx, serialized_rx) = watch::channel(initial_bytes);
        let sem = Arc::new(Semaphore::new(MAX_DAEMON_SNAPSHOT_CONNS));
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => break,
                    accepted = listener.accept() => {
                        let (mut stream, _addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(%err, "daemon snapshot socket accept error");
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            debug!("daemon snapshot server saturated; closing excess connection");
                            drop(stream);
                            continue;
                        };
                        let peer_ok = stream
                            .peer_cred()
                            .is_ok_and(|cred| cred.uid() == expected_uid);
                        if !peer_ok {
                            debug!("rejected daemon snapshot peer with mismatched UID");
                            drop(stream);
                            drop(permit);
                            continue;
                        }
                        let payload = Arc::clone(&*serialized_rx.borrow());
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout(
                                DAEMON_IPC_TIMEOUT,
                                async {
                                    let _ = stream.write_all(&payload).await;
                                    let _ = stream.shutdown().await;
                                    // Keep the peer socket alive briefly after half-closing the
                                    // write side so macOS clients calling `peer_cred()` do not
                                    // race immediate server close (`ENOTCONN`).
                                    let mut drain = [0u8; 1];
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        stream.read(&mut drain),
                                    )
                                    .await;
                                },
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            tx,
            serialized_tx,
            cancel,
            task: Some(task),
        })
    }

    /// Returns the bound `0600` Unix socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Atomically updates the read-only snapshot served to Native Messaging clients.
    pub fn publish(&self, snapshot: NativeHostSnapshot) -> Result<(), NativeHostError> {
        snapshot.validate()?;
        let bytes: Arc<[u8]> = serde_json::to_vec(&snapshot)?.into();
        let _ = self.serialized_tx.send(bytes);
        let _ = self.tx.send(snapshot);
        Ok(())
    }

    /// Returns a watch receiver for live in-process subscribers.
    pub fn subscribe(&self) -> watch::Receiver<NativeHostSnapshot> {
        self.tx.subscribe()
    }

    /// Gracefully stops the daemon snapshot server and removes its socket file.
    pub async fn shutdown(mut self) {
        use std::os::unix::fs::FileTypeExt;

        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(unix)]
impl Drop for UnixDaemonSnapshotServer {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;

        self.cancel.cancel();
        if std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// Win32 `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` flag preventing a rogue named-pipe
/// server from impersonating the connecting Native Messaging host process.
#[cfg(windows)]
const WINDOWS_SECURITY_SQOS_ANONYMOUS: u32 = 0x0010_0000;

#[cfg(windows)]
fn reject_unverified_windows_pipe_owner(
    _client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<(), NativeHostError> {
    Err(NativeHostError::InsecureDaemonSocket(
        "Windows named-pipe server owner SID verification requires Win32 GetSecurityInfo/EqualSid \
         in a dedicated safe FFI wrapper (crate enforces #![forbid(unsafe_code)]); refusing unverified pipe"
            .to_string(),
    ))
}

/// Windows named-pipe snapshot client (`\\.\pipe\` local-only check, `SECURITY_ANONYMOUS`,
/// owner SID verification gate, and hard `MAX_DAEMON_IPC_BYTES` framing cap).
#[cfg(windows)]
#[derive(Clone)]
pub struct NamedPipeSnapshotSource {
    pipe_name: String,
    owner_verifier:
        fn(&tokio::net::windows::named_pipe::NamedPipeClient) -> Result<(), NativeHostError>,
}

#[cfg(windows)]
impl fmt::Debug for NamedPipeSnapshotSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedPipeSnapshotSource")
            .field("pipe_name", &self.pipe_name)
            .finish()
    }
}

#[cfg(windows)]
impl NamedPipeSnapshotSource {
    /// Creates a snapshot source for a Windows local named pipe (e.g. `\\.\pipe\hogman-v2-daemon`).
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            owner_verifier: reject_unverified_windows_pipe_owner,
        }
    }
}

#[cfg(windows)]
impl DaemonSnapshotSource for NamedPipeSnapshotSource {
    fn fetch_snapshot(&self) -> SnapshotFuture<'_> {
        Box::pin(async move {
            validate_windows_pipe_name(&self.pipe_name)?;
            let client = tokio::net::windows::named_pipe::ClientOptions::new()
                .read(true)
                .write(false)
                .security_qos_flags(WINDOWS_SECURITY_SQOS_ANONYMOUS)
                .open(&self.pipe_name)?;
            (self.owner_verifier)(&client)?;
            let mut limited = client.take((MAX_DAEMON_IPC_BYTES + 1) as u64);
            let mut buf = Vec::with_capacity(1024);
            tokio::time::timeout(DAEMON_IPC_TIMEOUT, limited.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    NativeHostError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out reading Windows named-pipe snapshot",
                    ))
                })??;
            decode_daemon_snapshot_bytes(&buf)
        })
    }
}

#[cfg(all(test, unix))]
mod wave4_transport_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn verify_unix_socket_ownership_works_outside_tokio_runtime() {
        // Must succeed in a plain synchronous test with zero Tokio runtime active (`T6-10`).
        let uid = current_effective_uid().expect("current_effective_uid outside Tokio runtime");
        let dir = std::env::temp_dir().join(format!(
            "hm-nh-sync-uid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = dir.join("daemon.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let verified_uid =
            verify_unix_socket_ownership(&sock_path).expect("verify_unix_socket_ownership ok");
        assert_eq!(verified_uid, uid);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unix_daemon_snapshot_server_publishes_shared_bytes_and_gates_connections() {
        let dir = std::env::temp_dir().join(format!(
            "hm-nh-sem-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = dir.join("daemon.sock");

        let snap1 = NativeHostSnapshot::v2(vec![]);
        let srv = UnixDaemonSnapshotServer::bind(sock_path.clone(), snap1.clone()).unwrap();
        let client = UnixSocketSnapshotSource::new(sock_path.clone());
        let got1 = client.fetch_snapshot().await.unwrap();
        assert_eq!(got1, snap1);

        let mut snap2 = NativeHostSnapshot::v2(vec![]);
        snap2.psl_listed = true;
        srv.publish(snap2.clone()).unwrap();
        let got2 = client.fetch_snapshot().await.unwrap();
        assert_eq!(got2, snap2);

        srv.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
