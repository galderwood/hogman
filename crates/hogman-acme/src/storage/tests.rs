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
    let loaded = storage
        .load_cert("app--pen.hogmanpens.example")
        .unwrap()
        .unwrap();
    assert_eq!(loaded, stored);

    let cert_dir = storage.cert_dir("app--pen.hogmanpens.example").unwrap();
    let bundle_path = cert_dir.join("bundle.json");
    assert!(bundle_path.exists(), "expected atomic bundle.json");
    for legacy in ["cert.pem", "key.pem", "meta.json"] {
        assert!(
            !cert_dir.join(legacy).exists(),
            "legacy file {legacy} must not be created by atomic bundle storage"
        );
    }

    #[cfg(unix)]
    {
        let mode = fs::metadata(&bundle_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on bundle.json");
    }

    // save_cert_metadata atomically rewrites bundle.json without tearing cert_pem/key_pem.
    let mut updated_meta = stored.meta.clone();
    updated_meta.ari_next_check_unix = Some(4321);
    storage.save_cert_metadata(&updated_meta).unwrap();
    let reloaded = storage
        .load_cert("app--pen.hogmanpens.example")
        .unwrap()
        .unwrap();
    assert_eq!(reloaded.cert_pem, stored.cert_pem);
    assert_eq!(reloaded.key_pem, stored.key_pem);
    assert_eq!(reloaded.meta.ari_next_check_unix, Some(4321));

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
    let guard = storage_flock
        .try_lock("app--pen.hogmanpens.example")
        .unwrap();
    assert!(!guard.is_exclusive_file_fallback());
    assert!(
        storage_flock
            .try_lock("app--pen.hogmanpens.example")
            .is_err()
    );
    drop(guard);
    let guard2 = storage_flock
        .try_lock("app--pen.hogmanpens.example")
        .unwrap();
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
    assert!(is_lock_unsupported(&io::Error::from(
        io::ErrorKind::Unsupported
    )));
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
    assert_eq!(
        status.mount_point.as_deref(),
        Some(Path::new("/var/lib/hogman"))
    );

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
    assert!(
        storage
            .load_cert("keep--pen.hogmanpens.example")
            .unwrap()
            .is_some()
    );
    assert!(
        storage
            .load_cert("gone1--pen.hogmanpens.example")
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .load_cert("gone2--pen.hogmanpens.example")
            .unwrap()
            .is_none()
    );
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
                        assert_eq!(
                            prev, 0,
                            "two contending reclaimers entered critical section!"
                        );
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

fn sample_meta(fqdn: &str) -> CertMetadata {
    CertMetadata {
        fqdn: fqdn.to_owned(),
        provider: AcmeProvider::LetsEncrypt,
        ca_directory_url: "https://acme.example/directory".into(),
        account_id: "https://acme.example/acct/1".into(),
        ari_cert_id: None,
        not_before_unix: 1000,
        not_after_unix: 9000,
        issued_at_unix: 1000,
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_explanation_url: None,
    }
}

#[test]
fn atomic_write_file_wipes_and_removes_tmp_on_rename_failure() {
    let dir = temp_dir("atomic-fail");
    #[cfg(unix)]
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Place a directory at the target path so fs::rename fails with EISDIR.
    let target_dir = dir.join("bundle.json");
    fs::create_dir(&target_dir).unwrap();

    let res = atomic_write_file(&target_dir, b"SECRET_PRIVATE_KEY_MATERIAL");
    assert!(res.is_err(), "rename over directory must fail");

    let leftover_tmps: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "failed atomic_write_file must leave zero .tmp files, found {leftover_tmps:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gc_deleted_shares_skips_actively_locked_fqdn_and_preserves_retry() {
    let dir = temp_dir("gc-locked");
    let storage = AcmeStorage::open(&dir).unwrap();

    let locked_fqdn = "locked--pen.hogmanpens.example";
    let stale_fqdn = "stale--pen.hogmanpens.example";
    for fqdn in [locked_fqdn, stale_fqdn] {
        storage
            .save_cert(&StoredCertificate {
                cert_pem: "CERT".into(),
                key_pem: "KEY_SECRET".into(),
                meta: sample_meta(fqdn),
            })
            .unwrap();
        storage.record_failure(fqdn, "transient", None).unwrap();
    }

    // Hold per-FQDN lock simulating in-flight issuance.
    let guard = storage.try_lock(locked_fqdn).unwrap();
    let removed = storage.gc_deleted_shares(&HashSet::new()).unwrap();
    assert_eq!(removed, vec![stale_fqdn.to_owned()]);
    assert!(
        storage.load_cert(locked_fqdn).unwrap().is_some(),
        "actively locked FQDN must NOT be deleted by GC"
    );
    assert!(
        storage
            .load_retry_state()
            .unwrap()
            .entries
            .contains_key(locked_fqdn),
        "retry entry for locked FQDN must be preserved"
    );
    assert!(storage.load_cert(stale_fqdn).unwrap().is_none());

    // Once the lock is released, GC cleans up the remaining stale FQDN.
    drop(guard);
    let removed2 = storage.gc_deleted_shares(&HashSet::new()).unwrap();
    assert_eq!(removed2, vec![locked_fqdn.to_owned()]);
    assert!(storage.load_cert(locked_fqdn).unwrap().is_none());
    assert!(storage.load_retry_state().unwrap().entries.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_retry_state_updates_serialize_without_would_block_drops() {
    use std::sync::Barrier;

    for mode in [LockMode::Auto, LockMode::ForceExclusiveFallback] {
        let dir = temp_dir(&format!("retry-contend-{mode:?}"));
        let storage = AcmeStorage::open_with_options(
            &dir,
            mode,
            STALE_LOCK_TIMEOUT,
            Arc::new(|| 1_750_000_000),
            None,
        )
        .unwrap();

        const WORKERS: usize = 6;
        const UPDATES_PER_WORKER: u32 = 5;
        let barrier = Arc::new(Barrier::new(WORKERS));

        std::thread::scope(|s| {
            for worker_id in 0..WORKERS {
                let st = storage.clone();
                let b = Arc::clone(&barrier);
                s.spawn(move || {
                    let fqdn = format!("share{worker_id}--pen.hogmanpens.example");
                    b.wait();
                    for _ in 0..UPDATES_PER_WORKER {
                        st.record_failure_with_scope(&fqdn, "rate-limited", Some(120), Some("pen"))
                            .expect(
                                "bounded retry-state lock must not drop updates with WouldBlock",
                            );
                    }
                });
            }
        });

        let state = storage.load_retry_state().unwrap();
        assert_eq!(state.entries.len(), WORKERS);
        for worker_id in 0..WORKERS {
            let fqdn = format!("share{worker_id}--pen.hogmanpens.example");
            let entry = &state.entries[&fqdn];
            assert_eq!(entry.failures, UPDATES_PER_WORKER);
            assert!(entry.explicit_retry_after);
            assert_eq!(entry.rate_limit_scope.as_deref(), Some("pen"));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[test]
fn strict_private_file_and_dir_hardening_rejects_symlinks_and_bad_modes() {
    let dir = temp_dir("fs-hardening");
    let storage = AcmeStorage::open(&dir).unwrap();
    let fqdn = "hardened--pen.hogmanpens.example";

    storage
        .save_cert(&StoredCertificate {
            cert_pem: "CERT".into(),
            key_pem: "KEY".into(),
            meta: sample_meta(fqdn),
        })
        .unwrap();
    let bundle_path = storage.cert_bundle_path(fqdn).unwrap();

    // 1. World/group-readable or executable bundle.json MUST fail closed.
    for bad_mode in [0o644, 0o640, 0o700] {
        fs::set_permissions(&bundle_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            storage.load_cert(fqdn).is_err(),
            "load_cert must reject mode {:04o}",
            bad_mode
        );
    }
    fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(storage.load_cert(fqdn).unwrap().is_some());

    // 2. Symlink at bundle.json MUST fail closed via O_NOFOLLOW.
    let target = dir.join("decoy-bundle.json");
    atomic_write_file(&target, b"{}").unwrap();
    fs::remove_file(&bundle_path).unwrap();
    std::os::unix::fs::symlink(&target, &bundle_path).unwrap();
    assert!(
        storage.load_cert(fqdn).is_err(),
        "load_cert must reject symlinked bundle.json"
    );
    fs::remove_file(&bundle_path).unwrap();

    // 3. Symlink and bad mode on account-le.json MUST fail closed.
    let acct_path = storage.account_path(AcmeProvider::LetsEncrypt);
    atomic_write_file(&acct_path, b"{}").unwrap();
    fs::set_permissions(&acct_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(storage.load_account(AcmeProvider::LetsEncrypt).is_err());
    fs::remove_file(&acct_path).unwrap();
    std::os::unix::fs::symlink(&target, &acct_path).unwrap();
    assert!(storage.load_account(AcmeProvider::LetsEncrypt).is_err());
    fs::remove_file(&acct_path).unwrap();

    // 4. Symlink and bad mode on retry.json MUST fail closed.
    let retry_path = storage.retry_path();
    atomic_write_file(&retry_path, b"{}").unwrap();
    fs::set_permissions(&retry_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(storage.load_retry_state().is_err());
    fs::remove_file(&retry_path).unwrap();
    std::os::unix::fs::symlink(&target, &retry_path).unwrap();
    assert!(storage.load_retry_state().is_err());
    fs::remove_file(&retry_path).unwrap();

    // 5. ensure_dir_0700 MUST refuse symlinks BEFORE chmod 0700 (target keeps 0755).
    let victim_dir = dir.join("victim-dir");
    fs::create_dir(&victim_dir).unwrap();
    fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let symlink_dir = dir.join("symlink-dir");
    std::os::unix::fs::symlink(&victim_dir, &symlink_dir).unwrap();
    assert!(
        ensure_dir_0700(&symlink_dir).is_err(),
        "ensure_dir_0700 must refuse symlink directory"
    );
    let victim_mode = fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        victim_mode, 0o755,
        "ensure_dir_0700 must NOT chmod symlink target"
    );

    // 6. open_lock_file_0600 / try_lock MUST reject symlinks and 0644 lock files.
    let locks_dir = dir.join("locks");
    let bad_lock = locks_dir.join("badmode.lock");
    fs::write(&bad_lock, b"").unwrap();
    fs::set_permissions(&bad_lock, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        storage.try_lock("badmode").is_err(),
        "try_lock must reject 0644 lockfile"
    );
    let link_lock = locks_dir.join("linklock.lock");
    std::os::unix::fs::symlink(&target, &link_lock).unwrap();
    assert!(
        storage.try_lock("linklock").is_err(),
        "try_lock must reject symlinked lockfile"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn secret_hygiene_zeroize_on_drop_redacted_debug_and_redacted_json_errors() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<StoredCertificate>();

    let dir = temp_dir("secret-hygiene");
    let storage = AcmeStorage::open(&dir).unwrap();
    let secret_key = "SUPER_SECRET_PRIVATE_KEY_9999";
    let stored = StoredCertificate {
        cert_pem: "CERT".into(),
        key_pem: secret_key.into(),
        meta: sample_meta("app--pen.hogmanpens.example"),
    };
    let dbg = format!("{stored:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(
        !dbg.contains(secret_key),
        "StoredCertificate Debug must never include key_pem"
    );

    // Corrupt account JSON error must NOT leak secret credential substrings.
    let secret_acct = "SECRET_ACCOUNT_PKCS8_TOKEN_XYZ";
    atomic_write_file(
        &storage.account_path(AcmeProvider::LetsEncrypt),
        format!("{{\"credentials\":\"{secret_acct}\",\"bad\":").as_bytes(),
    )
    .unwrap();
    let acct_err = storage
        .load_account(AcmeProvider::LetsEncrypt)
        .unwrap_err()
        .to_string();
    assert!(acct_err.contains("line") && acct_err.contains("column"));
    assert!(
        !acct_err.contains(secret_acct),
        "load_account JSON error must redact secret payload: {acct_err}"
    );

    // Corrupt bundle.json error must NOT leak secret key_pem substrings.
    let fqdn = "corrupt--pen.hogmanpens.example";
    atomic_write_file(
        &storage.cert_bundle_path(fqdn).unwrap(),
        format!("{{\"key_pem\":\"{secret_key}\",\"meta\":123}}").as_bytes(),
    )
    .unwrap();
    let cert_err = storage.load_cert(fqdn).unwrap_err().to_string();
    assert!(cert_err.contains("line") && cert_err.contains("column"));
    assert!(
        !cert_err.contains(secret_key),
        "load_cert JSON error must redact secret payload: {cert_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_write_file_create_and_overwrite_succeeds_cross_platform() {
    let dir = temp_dir("atomic-create-overwrite");
    let target = dir.join("account-le.json");

    // Initial create via temp file + sync_all + rename + dir sync (must not fail with
    // Windows `ERROR_ACCESS_DENIED` / `os error 5`, WIN-BUG-002).
    atomic_write_file(&target, b"{\"version\":1}").expect("initial atomic_write_file must succeed");
    assert_eq!(fs::read(&target).unwrap(), b"{\"version\":1}");

    // Atomic overwrite of existing target file.
    atomic_write_file(&target, b"{\"version\":2,\"updated\":true}")
        .expect("overwrite atomic_write_file must succeed");
    assert_eq!(fs::read(&target).unwrap(), b"{\"version\":2,\"updated\":true}");

    // Ensure no leftover `.tmp-*` files remain in parent directory.
    let entries: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["account-le.json".to_owned()]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_three_file_cache_fails_closed_and_wipes_legacy_key_pem_on_save_and_gc() {
    let dir = temp_dir("legacy-key-wipe");
    let storage = AcmeStorage::open(&dir).unwrap();

    // 1. Legacy 3-file cache without bundle.json must fail closed (Ok(None)).
    let fqdn = "legacy--pen.hogmanpens.example";
    let cert_dir = storage.cert_dir(fqdn).unwrap();
    let meta = sample_meta(fqdn);
    atomic_write_file(&cert_dir.join("cert.pem"), b"LEGACY_CERT").unwrap();
    atomic_write_file(&cert_dir.join("key.pem"), b"LEGACY_PRIVATE_KEY_SECRET").unwrap();
    atomic_write_file(
        &cert_dir.join("meta.json"),
        &serde_json::to_vec_pretty(&meta).unwrap(),
    )
    .unwrap();
    assert!(
        storage.load_cert(fqdn).unwrap().is_none(),
        "legacy 3-file cache must fail closed without bundle.json"
    );

    // 2. Saving a new bundle.json must wipe & remove stale legacy key.pem/cert.pem/meta.json.
    storage
        .save_cert(&StoredCertificate {
            cert_pem: "FRESH_CERT".into(),
            key_pem: "FRESH_KEY".into(),
            meta,
        })
        .unwrap();
    assert!(cert_dir.join("bundle.json").exists());
    for legacy in ["key.pem", "cert.pem", "meta.json"] {
        assert!(
            !cert_dir.join(legacy).exists(),
            "stale legacy {legacy} must be wiped/removed after bundle.json is durable"
        );
    }

    // 3. zero_wipe_private_files_in_dir must wipe leftover legacy key.pem and .key.pem.tmp-*
    //    files (e.g. during gc_deleted_shares).
    let gc_fqdn = "gc-legacy--pen.hogmanpens.example";
    let gc_dir = storage.cert_dir(gc_fqdn).unwrap();
    atomic_write_file(&gc_dir.join("key.pem"), b"OLD_PRIVATE_KEY_MATERIAL").unwrap();
    atomic_write_file(&gc_dir.join(".key.pem.tmp-1234-abcd"), b"OLD_TMP_KEY").unwrap();
    atomic_write_file(&gc_dir.join("cert.pem"), b"PUBLIC_CERT").unwrap();

    zero_wipe_private_files_in_dir(&gc_dir);
    assert!(!gc_dir.join("key.pem").exists());
    assert!(!gc_dir.join(".key.pem.tmp-1234-abcd").exists());
    assert!(
        gc_dir.join("cert.pem").exists(),
        "non-private cert.pem should be left to remove_dir_all"
    );

    let removed = storage.gc_deleted_shares(&HashSet::new()).unwrap();
    assert!(removed.contains(&gc_fqdn.to_owned()));
    assert!(!gc_dir.exists());

    let _ = fs::remove_dir_all(&dir);
}
