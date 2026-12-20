use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::AcmeProvider;
use crate::ns1::{ClockFn, random_bytes};

fn temp_dir(name: &str) -> PathBuf {
    let nonce = hex::encode(random_bytes(6).unwrap());
    let dir = std::env::temp_dir().join(format!("hogman-acme-test-{name}-{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn atomic_write_sets_0600_and_persists_certs_and_retry() {
    let dir = temp_dir("atomic");
    let storage = AcmeStorage::open(&dir).unwrap();

    let stored = StoredCertificate {
        cert_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".into(),
        key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n".into(),
        meta: CertMetadata {
            fqdn: "app--pen.hogmanpens.example".into(),
            provider: AcmeProvider::LetsEncrypt,
            ca_directory_url: "https://acme.example/directory".into(),
            account_id: "https://acme.example/acct/1".into(),
            ari_cert_id: Some("wP_u.AMr-".into()),
            not_before_unix: 1000,
            not_after_unix: 9000,
            issued_at_unix: 1000,
            ari_next_check_unix: None,
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: None,
            ari_explanation_url: None,
        },
    };

    storage.save_cert(&stored).unwrap();
    let loaded = storage.load_cert("app--pen.hogmanpens.example").unwrap().unwrap();
    assert_eq!(loaded, stored);

    #[cfg(unix)]
    {
        for rel in ["cert.pem", "key.pem", "meta.json"] {
            let p = storage
                .cert_dir("app--pen.hogmanpens.example")
                .unwrap()
                .join(rel);
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {rel}");
        }
    }

    // Test exponential retry backoff persistence across reload
    let e1 = storage
        .record_failure("app--pen.hogmanpens.example", "temporary error", None)
        .unwrap();
    assert_eq!(e1.failures, 1);
    let e2 = storage
        .record_failure("app--pen.hogmanpens.example", "temporary error 2", None)
        .unwrap();
    assert_eq!(e2.failures, 2);

    let reopened = AcmeStorage::open(&dir).unwrap();
    let retry_file = reopened.load_retry_state().unwrap();
    assert_eq!(
        retry_file.entries["app--pen.hogmanpens.example"].failures,
        2
    );
    reopened.clear_retry("app--pen.hogmanpens.example").unwrap();
    assert!(reopened.load_retry_state().unwrap().entries.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn flock_and_nfs_exclusive_fallback_with_five_minute_stale_takeover() {
    let dir = temp_dir("locks");
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let now_clone = Arc::clone(&now);
    let clock: ClockFn = Arc::new(move || now_clone.load(Ordering::SeqCst));

    // 1. Standard Rust safe File::try_lock() prevents concurrent lock acquisition
    let storage_flock = AcmeStorage::open_with_options(
        &dir,
        LockMode::Auto,
        STALE_LOCK_TIMEOUT,
        Arc::clone(&clock),
        None,
    )
    .unwrap();
    let guard = storage_flock.try_lock("app--pen.hogmanpens.example").unwrap();
    assert!(!guard.is_exclusive_file_fallback());
    assert!(storage_flock.try_lock("app--pen.hogmanpens.example").is_err());
    drop(guard);
    let guard2 = storage_flock.try_lock("app--pen.hogmanpens.example").unwrap();
    drop(guard2);

    // 2. Simulated NFS/SMB ENOLCK/EOPNOTSUPP -> O_CREAT|O_EXCL fallback + 5-min stale takeover
    let storage_nfs = AcmeStorage::open_with_options(
        &dir,
        LockMode::ForceExclusiveFallback,
        STALE_LOCK_TIMEOUT,
        Arc::clone(&clock),
        None,
    )
    .unwrap();
    let g1 = storage_nfs.try_lock("share-lock").unwrap();
    assert!(g1.is_exclusive_file_fallback());

    // Still fresh at +299s -> must NOT take over!
    now.fetch_add(299, Ordering::SeqCst);
    assert!(storage_nfs.try_lock("share-lock").is_err());

    // At +300s (5 minutes) -> stale lock takeover succeeds!
    now.fetch_add(1, Ordering::SeqCst);
    let g2 = storage_nfs.try_lock("share-lock").unwrap();
    assert!(g2.is_exclusive_file_fallback());

    // Dropping the old timed-out guard g1 must NOT unlink g2's live lockfile!
    drop(g1);
    assert!(
        storage_nfs.try_lock("share-lock").is_err(),
        "old guard drop must not delete new owner's lockfile"
    );

    // Dropping g2 releases the lock cleanly
    drop(g2);
    let g3 = storage_nfs.try_lock("share-lock").unwrap();
    drop(g3);

    // Verify ENOLCK / EOPNOTSUPP classifier
    assert!(is_lock_unsupported(&io::Error::from(io::ErrorKind::Unsupported)));
    #[cfg(target_os = "macos")]
    {
        assert!(is_lock_unsupported(&io::Error::from_raw_os_error(77))); // ENOLCK
        assert!(is_lock_unsupported(&io::Error::from_raw_os_error(45))); // EOPNOTSUPP
    }
    #[cfg(target_os = "linux")]
    {
        assert!(is_lock_unsupported(&io::Error::from_raw_os_error(37))); // ENOLCK
        assert!(is_lock_unsupported(&io::Error::from_raw_os_error(95))); // EOPNOTSUPP
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ephemeral_tmpfs_detection_parses_mountinfo_and_proc_mounts() {
    let mountinfo = "\
22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw
48 22 0:41 / /var/lib/hogman rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k
";
    let status = detect_ephemeral_from_mountinfo(Path::new("/var/lib/hogman/acme"), mountinfo);
    assert!(status.is_ephemeral);
    assert_eq!(status.fs_type.as_deref(), Some("tmpfs"));
    assert_eq!(status.mount_point.as_deref(), Some(Path::new("/var/lib/hogman")));

    let persistent = detect_ephemeral_from_mountinfo(Path::new("/srv/hogman/acme"), mountinfo);
    assert!(!persistent.is_ephemeral);
    assert_eq!(persistent.fs_type.as_deref(), Some("ext4"));

    let proc_mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
tmpfs /var/lib/hogman tmpfs rw,nosuid 0 0
";
    let status2 = detect_ephemeral_from_proc_mounts(Path::new("/var/lib/hogman/acme"), proc_mounts);
    assert!(status2.is_ephemeral);
    assert_eq!(status2.fs_type.as_deref(), Some("tmpfs"));
}

#[test]
fn gc_deleted_shares_removes_stale_certs_and_retries_but_keeps_accounts() {
    let dir = temp_dir("gc");
    let storage = AcmeStorage::open(&dir).unwrap();

    for fqdn in [
        "keep--pen.hogmanpens.example",
        "gone1--pen.hogmanpens.example",
        "gone2--pen.hogmanpens.example",
    ] {
        storage
            .save_cert(&StoredCertificate {
                cert_pem: "CERT".into(),
                key_pem: "KEY".into(),
                meta: CertMetadata {
                    fqdn: fqdn.into(),
                    provider: AcmeProvider::LetsEncrypt,
                    ca_directory_url: "https://acme.example/directory".into(),
                    account_id: "https://acme.example/acct/1".into(),
                    ari_cert_id: None,
                    not_before_unix: 100,
                    not_after_unix: 200,
                    issued_at_unix: 100,
                    ari_next_check_unix: None,
                    ari_window_start_unix: None,
                    ari_window_end_unix: None,
                    ari_selected_renew_unix: None,
                    ari_explanation_url: None,
                },
            })
            .unwrap();
        storage.record_failure(fqdn, "err", None).unwrap();
    }

    // Write a dummy account file to ensure GC never touches shared accounts.
    atomic_write_file(&storage.account_path(AcmeProvider::LetsEncrypt), b"{}").unwrap();

    let active: HashSet<String> = ["keep--pen.hogmanpens.example".to_owned()].into();
    let removed = storage.gc_deleted_shares(&active).unwrap();
    assert_eq!(
        removed,
        vec![
            "gone1--pen.hogmanpens.example".to_owned(),
            "gone2--pen.hogmanpens.example".to_owned(),
        ]
    );
    assert!(storage.load_cert("keep--pen.hogmanpens.example").unwrap().is_some());
    assert!(storage.load_cert("gone1--pen.hogmanpens.example").unwrap().is_none());
    assert!(storage.load_cert("gone2--pen.hogmanpens.example").unwrap().is_none());
    assert!(storage.account_path(AcmeProvider::LetsEncrypt).exists());

    let retries = storage.load_retry_state().unwrap();
    assert_eq!(retries.entries.len(), 1);
    assert!(retries.entries.contains_key("keep--pen.hogmanpens.example"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_stale_exclusive_lockfile_reclaim_never_allows_two_holders() {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;

    let dir = temp_dir("stale-race");
    let now = Arc::new(AtomicI64::new(1_750_000_000));
    let now_clone = Arc::clone(&now);
    let clock: ClockFn = Arc::new(move || now_clone.load(Ordering::SeqCst));

    let storage = AcmeStorage::open_with_options(
        &dir,
        LockMode::ForceExclusiveFallback,
        STALE_LOCK_TIMEOUT,
        clock,
        None,
    )
    .unwrap();

    const CONTENDERS: usize = 8;
    const ROUNDS: usize = 20;

    for _round in 0..ROUNDS {
        // Seed a lockfile and simulate a crashed holder by forgetting its guard
        // and advancing the clock past STALE_LOCK_TIMEOUT.
        let abandoned = storage.try_lock("contended-share").unwrap();
        std::mem::forget(abandoned);
        now.fetch_add(STALE_LOCK_TIMEOUT.as_secs() as i64 + 1, Ordering::SeqCst);

        let start_barrier = Arc::new(Barrier::new(CONTENDERS));
        let done_barrier = Arc::new(Barrier::new(CONTENDERS));
        let active_in_cs = Arc::new(AtomicUsize::new(0));
        let winners = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|s| {
            for _ in 0..CONTENDERS {
                let st = storage.clone();
                let sb = Arc::clone(&start_barrier);
                let db = Arc::clone(&done_barrier);
                let active = Arc::clone(&active_in_cs);
                let wins = Arc::clone(&winners);
                s.spawn(move || {
                    sb.wait();
                    let acquired = st.try_lock("contended-share");
                    if let Ok(_guard) = acquired {
                        let prev = active.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(prev, 0, "two contending reclaimers entered critical section!");
                        wins.fetch_add(1, Ordering::SeqCst);
                        // Keep holding the lock while every other contender finishes trying.
                        std::thread::sleep(Duration::from_millis(2));
                        db.wait();
                        assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                        // `_guard` drops here, cleanly releasing the lockfile.
                    } else {
                        db.wait();
                    }
                });
            }
        });

        assert_eq!(
            winners.load(Ordering::SeqCst),
            1,
            "exactly one contender must win each stale takeover round"
        );
        assert_eq!(active_in_cs.load(Ordering::SeqCst), 0);

        // Confirm no leaked lockfiles or reclaim artifacts remain in `locks/`.
        let stray: Vec<_> = fs::read_dir(dir.join("locks"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            stray.is_empty(),
            "expected clean locks/ dir after guard drop, found {stray:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
