//! RAII temporary state directory ([`TempStateDir`]) with `0700` Unix permissions and automatic
//! recursive cleanup on `Drop`.

use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Temporary directory created under `std::env::temp_dir()` with a unique atomic/PID/time suffix,
/// `0700` permissions on Unix, and automatic recursive removal on [`Drop`].
#[derive(Debug)]
pub struct TempStateDir {
    path: PathBuf,
}

impl TempStateDir {
    /// Creates a new unique temporary directory tagged with `label`.
    pub fn new(label: &str) -> Self {
        let sanitized: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(10)
            .collect();
        let tag = if sanitized.is_empty() {
            "tmp"
        } else {
            sanitized.as_str()
        };
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let salt = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            & 0xffff) as u16;
        // Keep the directory name compact so nested Unix domain sockets stay well under macOS's
        // 104-byte `SUN_LEN` limit even beneath `/var/folders/.../T/`.
        let path = std::env::temp_dir().join(format!("hm-{tag}-{pid:x}-{seq:x}-{salt:04x}"));
        fs::create_dir_all(&path)
            .unwrap_or_else(|e| panic!("failed creating TempStateDir {}: {e}", path.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("failed chmod 0700 {}: {e}", path.display()));
        }
        Self { path }
    }

    /// Returns the root path of this temporary directory.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Joins `rel` onto this temporary directory's root path.
    #[inline]
    pub fn child(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }
}

impl AsRef<Path> for TempStateDir {
    #[inline]
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Deref for TempStateDir {
    type Target = Path;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempStateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
