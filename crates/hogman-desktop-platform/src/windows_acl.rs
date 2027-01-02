//! Pure-Rust, zero-`unsafe` Windows SDDL owner/DACL verifier and verbatim path normalizer
//! (`#4401`, `C2`), delegating SDDL parsing/verification to `hogman_win_proc::sddl`.
//!
//! Compiled on ALL platforms so SDDL parsing and security invariants are exercised by unit tests
//! on macOS, Linux, and Windows alike.

use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

pub use hogman_win_proc::sddl::{
    WINDOWS_FORBIDDEN_WRITE_MASK, WINDOWS_TRUSTED_INSTALLER_SID, strip_windows_verbatim_prefix,
    strip_windows_verbatim_prefix_str, windows_owner_only_icacls_hint,
};

/// Strictly validates a numeric Windows SID string (`^S-1-[0-9]+(-[0-9]+)*$`).
pub fn validate_windows_sid(sid: &str) -> anyhow::Result<()> {
    hogman_win_proc::validate_sid_string(sid).map_err(anyhow::Error::from)
}

/// On Windows, returns the current process's cached numeric user SID string (`S-1-...`).
#[cfg(windows)]
pub fn current_windows_user_sid() -> anyhow::Result<String> {
    hogman_win_proc::current_user_sid_string()
        .map(ToOwned::to_owned)
        .map_err(anyhow::Error::from)
}

/// Verifies a Windows Security Descriptor Definition Language (SDDL) string against `#4401`
/// executable/directory ownership and non-writable DACL security invariants.
pub fn verify_windows_sddl_security(
    sddl: &str,
    current_user_sid: &str,
    allow_missing_owner: bool,
) -> anyhow::Result<()> {
    hogman_win_proc::sddl::verify_windows_sddl_security(
        sddl,
        current_user_sid,
        allow_missing_owner,
    )
    .map_err(anyhow::Error::from)
}

/// Verifies a Windows SDDL string for private confidentiality/integrity matching OpenSSH
/// for Windows' key permission check (`#4651` #1, `N6`).
pub fn verify_windows_owner_only_sddl(sddl: &str, current_user_sid: &str) -> anyhow::Result<()> {
    hogman_win_proc::sddl::verify_windows_owner_only_sddl(sddl, current_user_sid)
        .map_err(anyhow::Error::from)
}

#[cfg(windows)]
pub use hogman_client_core::state::{
    apply_windows_owner_only_dacl, apply_windows_owner_only_dacl_file,
    verify_windows_owner_only_dacl, verify_windows_private_owner,
};

/// Verifies ONLY the owner SID (`O:`) of a Windows SDDL string is trusted for private local
/// files (`current_user_sid`, `NT AUTHORITY\SYSTEM`, or `BUILTIN\Administrators`).
pub fn verify_windows_private_owner_sddl(sddl: &str, current_user_sid: &str) -> anyhow::Result<()> {
    hogman_win_proc::sddl::verify_windows_private_owner_sddl(sddl, current_user_sid)
        .map_err(anyhow::Error::from)
}

/// On Windows, resolves the current user SID once and reads handle-based SDDL for `target`
/// and every non-root ancestor directory via `hogman-win-proc`, enforcing
/// [`verify_windows_sddl_security`] on every one.
#[cfg(windows)]
pub fn verify_windows_path_and_ancestors_acl(
    target: &Path,
    is_file_target: bool,
) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean_target = strip_windows_verbatim_prefix(target);
    let mut paths_to_check: Vec<PathBuf> = Vec::new();
    paths_to_check.push(clean_target.clone());

    let mut is_immediate_parent = is_file_target;
    let mut cur = clean_target.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        // Drive roots (e.g. `C:\`, where `dir.parent().is_none()`) cannot be replaced/renamed and
        // carry Windows's default Authenticated Users create-folder ACE; still reject a binary
        // placed directly at `C:\hogman.exe` (`is_immediate_parent == true`).
        if !is_immediate_parent && dir.parent().is_none() {
            break;
        }
        paths_to_check.push(dir.to_path_buf());
        is_immediate_parent = false;
        cur = dir.parent();
    }

    let current_sid = hogman_win_proc::current_user_sid_string().with_context(|| {
        format!(
            "failed resolving current Windows user SID while verifying '{}'",
            clean_target.display()
        )
    })?;

    for (idx, check_path) in paths_to_check.iter().enumerate() {
        let reject_reparse_point = idx == 0;
        let sddl =
            hogman_win_proc::read_path_sddl(check_path, reject_reparse_point).with_context(
                || {
                    format!(
                        "Windows ACL verification failed for '{}'",
                        check_path.display()
                    )
                },
            )?;
        verify_windows_sddl_security(&sddl, current_sid, false).with_context(|| {
            format!(
                "Windows owner/DACL security check failed for '{}'",
                check_path.display()
            )
        })?;
    }

    Ok(())
}

/// Verifies staging directory owner SID and DACL on Windows before creating temporary update files
/// (`C2`); no-op on Unix where `verify_executable_binary` + `O_NOFOLLOW` already enforce directory modes.
pub fn verify_windows_staging_dir_acl(dir: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        verify_windows_path_and_ancestors_acl(dir, false)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{verify_windows_owner_only_sddl, verify_windows_private_owner_sddl};

    const OWNER_SID: &str = "S-1-5-21-1000-2000-3000-1001";

    #[test]
    fn verify_windows_private_owner_sddl_enforces_owner_sid() {
        verify_windows_private_owner_sddl(
            &format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})"),
            OWNER_SID,
        )
        .expect("owner-owned SDDL must pass");
        assert!(
            verify_windows_private_owner_sddl(
                "O:S-1-5-21-999-888-777-1002D:P(A;;FA;;;S-1-5-21-999-888-777-1002)",
                OWNER_SID,
            )
            .is_err(),
            "foreign owner SID must be refused"
        );
    }

    #[test]
    fn s11_verify_windows_owner_only_sddl_enforces_owner_system_admin_dacl() {
        // Valid owner-only protected DACLs: current user, SYSTEM (SY/S-1-5-18),
        // BUILTIN\Administrators (BA/S-1-5-32-544), OI/CI flags, OW alias, and CO+IO.
        verify_windows_owner_only_sddl(
            &format!("O:{OWNER_SID}G:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})"),
            OWNER_SID,
        )
        .expect("exact owner SID FA must pass");
        verify_windows_owner_only_sddl(
            &format!("O:{OWNER_SID}D:PAI(A;OICI;FA;;;{OWNER_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            OWNER_SID,
        )
        .expect("N6: user + SY + BA with OICI inheritance flags must pass");
        verify_windows_owner_only_sddl(
            &format!(
                "O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)"
            ),
            OWNER_SID,
        )
        .expect("N6: user + numeric SY/BA SIDs must pass");
        verify_windows_owner_only_sddl(
            &format!("O:BAD:PAI(A;OICI;FA;;;{OWNER_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            OWNER_SID,
        )
        .expect("N6: elevated BUILTIN\\Administrators (BA) owner with user+SY+BA must pass");
        verify_windows_owner_only_sddl(
            &format!("O:SYD:P(A;;FA;;;{OWNER_SID})(A;;FA;;;SY)(A;;FA;;;BA)"),
            OWNER_SID,
        )
        .expect("N6: SYSTEM (SY) owner with user+SY+BA must pass");
        verify_windows_owner_only_sddl(&format!("O:{OWNER_SID}D:P(A;;FRFW;;;OW)"), OWNER_SID)
            .expect("OW alias must pass");
        verify_windows_owner_only_sddl(
            &format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;IO;FA;;;CO)"),
            OWNER_SID,
        )
        .expect("Creator Owner with IO inherit-only flag must pass");

        // Built-in local Administrator (RID -500) is abbreviated as `LA` in Windows SDDL
        // (MS-DTYP §2.5.1.3). Must pass ONLY when current_user_sid ends with `-500`, and fail
        // closed for ordinary non-500 user accounts.
        const LOCAL_ADMIN_SID: &str = "S-1-5-21-1326781838-1725453237-3268527573-500";
        verify_windows_owner_only_sddl(
            "O:LAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            LOCAL_ADMIN_SID,
        )
        .expect("Windows SDDL `LA` alias must pass when current user is built-in -500 admin");
        verify_windows_owner_only_sddl(
            "O:BAD:PAI(A;OICI;FA;;;LA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            LOCAL_ADMIN_SID,
        )
        .expect("BA owner + LA ACE must pass when current user is built-in -500 admin");
        assert!(
            verify_windows_owner_only_sddl(
                &format!("O:{OWNER_SID}D:PAI(A;OICI;FA;;;{OWNER_SID})(A;OICI;FA;;;LA)"),
                OWNER_SID,
            )
            .is_err(),
            "LA alias must be rejected when current user is not a -500 local admin"
        );

        // Must reject ANY untrusted Allow ACE (WD/AU/BU/TI/other-user, read OR write) and
        // missing/empty/NO_DACL/wrong-owner DACLs, including an actionable `icacls` hint!
        let bad_cases_with_icacls_hint = [
            // Everyone / World (WD) read-only and write
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FR;;;WD)"),
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FA;;;WD)"),
            // Authenticated Users (AU) read-only and write
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FR;;;AU)"),
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FW;;;AU)"),
            // Built-in Users (BU)
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;GR;;;BU)"),
            // TrustedInstaller (TI) — not allowed on private user state/config
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FA;;;TI)"),
            // Foreign user SID (read-only and FullControl)
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FR;;;S-1-5-21-999-888-777-1002)"),
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FA;;;S-1-5-21-999-888-777-1002)"),
            // Creator Owner WITHOUT IO flag
            format!("O:{OWNER_SID}D:P(A;;FA;;;{OWNER_SID})(A;;FA;;;CO)"),
            // Wrong owner SID
            format!("O:S-1-5-21-999-888-777-1002D:P(A;;FA;;;{OWNER_SID})"),
            // Missing DACL
            format!("O:{OWNER_SID}G:{OWNER_SID}"),
            // NO_DACL (grants Everyone full control)
            format!("O:{OWNER_SID}D:NO_DACL"),
            // Empty DACL (no Allow ACE)
            format!("O:{OWNER_SID}D:P"),
        ];

        for bad in &bad_cases_with_icacls_hint {
            let err = verify_windows_owner_only_sddl(bad, OWNER_SID)
                .expect_err(&format!("N6/S11: must reject: {bad}"));
            let msg = err.to_string();
            assert!(
                msg.contains("icacls")
                    && msg.contains("/inheritance:r")
                    && msg.contains(&format!("\"*{OWNER_SID}:(OI)(CI)F\""))
                    && msg.contains("\"*S-1-5-18:(OI)(CI)F\"")
                    && msg.contains("\"*S-1-5-32-544:(OI)(CI)F\""),
                "N6: rejection error for `{bad}` must include actionable icacls hint, got: {msg}"
            );
        }

        assert!(
            verify_windows_owner_only_sddl("", OWNER_SID).is_err(),
            "malformed empty SDDL must fail closed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_path_and_ancestors_acl_roundtrip() {
        use std::fs;
        use std::io::Write;

        use super::{apply_windows_owner_only_dacl, verify_windows_path_and_ancestors_acl};

        let mut nonce = [0u8; 8];
        rand::fill(&mut nonce);
        let root = std::env::temp_dir().join(format!(
            "hogman-win-anc-test-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir_all(&root).expect("create temp test dir");
        let file_path = root.join("secret.lock");
        {
            let mut f = fs::File::create(&file_path).expect("create test file");
            f.write_all(b"lock-contents").expect("write test file");
        }
        apply_windows_owner_only_dacl(&root).expect("apply owner-only DACL on dir");
        apply_windows_owner_only_dacl(&file_path).expect("apply owner-only DACL on file");
        verify_windows_path_and_ancestors_acl(&file_path, true)
            .expect("ancestor ACL check must succeed");
        let _ = fs::remove_dir_all(&root);
    }
}
