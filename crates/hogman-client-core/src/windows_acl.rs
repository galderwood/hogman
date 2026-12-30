//! Pure-Rust, zero-`unsafe` Windows SDDL owner/DACL verifier and verbatim path normalizer
//! (`#4401`, `C2`).
//!
//! Compiled on ALL platforms so SDDL parsing and security invariants are exercised by unit tests
//! on macOS, Linux, and Windows alike.

use std::path::{Path, PathBuf};

use anyhow::bail;

/// Well-known Windows TrustedInstaller SID (`NT SERVICE\TrustedInstaller`).
pub const WINDOWS_TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Hex access mask bits granting write, append/create, modify, delete, DACL, or owner mutation.
pub const WINDOWS_FORBIDDEN_WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Strips a Windows verbatim device prefix (`\\?\C:\...` -> `C:\...`, `\\?\UNC\server\share` ->
/// `\\server\share`) from a string path without altering ordinary Unix or non-verbatim paths.
pub fn strip_windows_verbatim_prefix_str(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if let Some(unc) = rest
            .strip_prefix(r"UNC\")
            .or_else(|| rest.strip_prefix(r"unc\"))
        {
            return format!(r"\\{unc}");
        }
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return rest.to_owned();
        }
    }
    raw.to_owned()
}

/// Strips a Windows verbatim device prefix (`\\?\`) from a [`Path`] when representable as UTF-8.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(strip_windows_verbatim_prefix_str(s)),
        None => path.to_path_buf(),
    }
}

fn is_trusted_windows_owner(owner: &str, current_user_sid: &str) -> bool {
    if !current_user_sid.is_empty()
        && (owner.eq_ignore_ascii_case(current_user_sid)
            || (owner.eq_ignore_ascii_case("LA") && current_user_sid.ends_with("-500")))
    {
        return true;
    }
    owner.eq_ignore_ascii_case("SY")
        || owner.eq_ignore_ascii_case("S-1-5-18")
        || owner.eq_ignore_ascii_case("BA")
        || owner.eq_ignore_ascii_case("S-1-5-32-544")
        || owner.eq_ignore_ascii_case("TI")
        || owner.eq_ignore_ascii_case(WINDOWS_TRUSTED_INSTALLER_SID)
}

fn ace_flags_contains_flag(ace_flags: &str, want: &str) -> bool {
    if ace_flags.is_empty()
        || !ace_flags.len().is_multiple_of(2)
        || !ace_flags.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    let upper = ace_flags.to_ascii_uppercase();
    upper
        .as_bytes()
        .chunks_exact(2)
        .any(|chunk| chunk == want.as_bytes())
}

fn is_trusted_write_trustee(trustee: &str, current_user_sid: &str, ace_flags: &str) -> bool {
    if is_trusted_windows_owner(trustee, current_user_sid) {
        return true;
    }
    // `OW` (Owner Rights) applies exclusively to the already-verified owner.
    if trustee.eq_ignore_ascii_case("OW") || trustee.eq_ignore_ascii_case("S-1-3-4") {
        return true;
    }
    // `CO` (Creator Owner) with exact `IO` (Inherit-Only) flag is standard on
    // `C:\Program Files` and applies only to newly created child objects, never to
    // existing binaries/directories.
    if (trustee.eq_ignore_ascii_case("CO") || trustee.eq_ignore_ascii_case("S-1-3-0"))
        && ace_flags_contains_flag(ace_flags, "IO")
    {
        return true;
    }
    false
}

/// Maps standard MS-DTYP §2.5.1.1 2-character SDDL rights codes to their exact Windows
/// file/directory/generic/standard access-mask bits.
///
/// Crucially, `LC` (`0x0000_0004` = `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`) and
/// `RP` (`0x0000_0010` = `FILE_WRITE_EA`) map directly to forbidden write bits in
/// [`WINDOWS_FORBIDDEN_WRITE_MASK`] and are rejected. Non-file write codes (`CC`, `SW`, `WP`,
/// registry codes, or unrecognized codes) return `None` and fail closed.
fn sddl_right_code_to_mask(code: &str) -> Option<u32> {
    match code {
        // Generic rights
        "GA" => Some(0x1000_0000), // GENERIC_ALL
        "GR" => Some(0x8000_0000), // GENERIC_READ
        "GW" => Some(0x4000_0000), // GENERIC_WRITE
        "GX" => Some(0x2000_0000), // GENERIC_EXECUTE
        // Standard rights
        "SD" => Some(0x0001_0000), // DELETE
        "RC" => Some(0x0002_0000), // READ_CONTROL
        "WD" => Some(0x0004_0000), // WRITE_DAC
        "WO" => Some(0x0008_0000), // WRITE_OWNER
        // File access rights
        "FA" => Some(0x001F_01FF), // FILE_ALL_ACCESS
        "FR" => Some(0x0012_0089), // FILE_GENERIC_READ
        "FW" => Some(0x0012_0116), // FILE_GENERIC_WRITE
        "FX" => Some(0x0012_00A0), // FILE_GENERIC_EXECUTE
        // Specific file/directory bit-level SDDL codes (bits 0..=8)
        "DC" => Some(0x0000_0002), // FILE_WRITE_DATA / FILE_ADD_FILE
        "LC" => Some(0x0000_0004), // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY (forbidden!)
        "RP" => Some(0x0000_0010), // FILE_WRITE_EA (forbidden!)
        "DT" => Some(0x0000_0040), // FILE_DELETE_CHILD (forbidden!)
        "LO" => Some(0x0000_0080), // FILE_READ_ATTRIBUTES (read-only)
        "CR" => Some(0x0000_0100), // FILE_WRITE_ATTRIBUTES (forbidden!)
        _ => None,
    }
}

fn verify_read_only_rights(rights: &str, trustee: &str) -> anyhow::Result<()> {
    let trimmed = rights.trim();
    if trimmed.is_empty() {
        bail!("refusing Windows Allow ACE with empty rights field for trustee '{trustee}'");
    }
    let mask = if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_part, 16).map_err(|_| {
            anyhow::anyhow!(
                "refusing Windows Allow ACE with malformed hex rights '{trimmed}' for trustee '{trustee}'"
            )
        })?
    } else {
        if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
            bail!(
                "refusing Windows Allow ACE with unrecognized rights token '{trimmed}' for trustee '{trustee}'"
            );
        }
        let upper = trimmed.to_ascii_uppercase();
        let mut combined_mask = 0u32;
        for chunk in upper.as_bytes().chunks_exact(2) {
            let code = std::str::from_utf8(chunk).expect("ASCII letters");
            let Some(bits) = sddl_right_code_to_mask(code) else {
                bail!(
                    "refusing Windows Allow ACE with disallowed or unrecognized right '{code}' ({trimmed}) for trustee '{trustee}'"
                );
            };
            combined_mask |= bits;
        }
        combined_mask
    };

    if (mask & WINDOWS_FORBIDDEN_WRITE_MASK) != 0 {
        bail!(
            "refusing Windows Allow ACE granting write/append/modify/DACL/owner rights ({trimmed}, mask=0x{mask:08x}) to '{trustee}'"
        );
    }
    Ok(())
}

struct ParsedSddl<'a> {
    owner: Option<&'a str>,
    dacl: Option<&'a str>,
}

fn parse_sddl_sections(sddl: &str) -> anyhow::Result<ParsedSddl<'_>> {
    if sddl.is_empty() || sddl.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("Windows SDDL must be non-empty without control characters");
    }
    let bytes = sddl.as_bytes();
    let mut sections: Vec<(u8, usize, usize)> = Vec::new();
    let mut depth: usize = 0;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    bail!("malformed Windows SDDL: unmatched ')'");
                }
                depth -= 1;
                i += 1;
            }
            tag @ (b'O' | b'G' | b'D' | b'S')
                if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' =>
            {
                if let Some(last) = sections.last_mut() {
                    last.2 = i;
                } else if i != 0 {
                    bail!("malformed Windows SDDL: unexpected prefix before section header");
                }
                sections.push((tag, i + 2, bytes.len()));
                i += 2;
            }
            _ => {
                if sections.is_empty() {
                    bail!("malformed Windows SDDL: expected section header (O:/G:/D:/S:)");
                }
                i += 1;
            }
        }
    }
    if depth != 0 {
        bail!("malformed Windows SDDL: unclosed '('");
    }

    let mut owner: Option<&str> = None;
    let mut group_seen = false;
    let mut dacl: Option<&str> = None;
    let mut sacl_seen = false;

    for (tag, start, end) in sections {
        let val = &sddl[start..end];
        match tag {
            b'O' => {
                if owner.replace(val).is_some() {
                    bail!("malformed Windows SDDL: duplicate O: section");
                }
            }
            b'G' => {
                if group_seen {
                    bail!("malformed Windows SDDL: duplicate G: section");
                }
                group_seen = true;
            }
            b'D' => {
                if dacl.replace(val).is_some() {
                    bail!("malformed Windows SDDL: duplicate D: section");
                }
            }
            b'S' => {
                if sacl_seen {
                    bail!("malformed Windows SDDL: duplicate S: section");
                }
                sacl_seen = true;
            }
            _ => unreachable!(),
        }
    }

    Ok(ParsedSddl { owner, dacl })
}

fn parse_dacl_flags_and_aces(dacl: &str) -> anyhow::Result<(&str, Vec<&str>)> {
    let bytes = dacl.as_bytes();
    let first_paren = bytes.iter().position(|&b| b == b'(');
    let (flags, rest) = match first_paren {
        Some(pos) => (&dacl[..pos], &dacl[pos..]),
        None => (dacl, ""),
    };

    let mut aces = Vec::new();
    let rbytes = rest.as_bytes();
    let mut i = 0usize;
    while i < rbytes.len() {
        if rbytes[i] != b'(' {
            bail!("malformed Windows DACL: unexpected character outside ACE parentheses");
        }
        let mut depth = 0usize;
        let start = i + 1;
        let mut end = None;
        while i < rbytes.len() {
            match rbytes[i] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let Some(end_idx) = end else {
            bail!("malformed Windows DACL: unclosed ACE");
        };
        aces.push(&rest[start..end_idx]);
    }
    Ok((flags, aces))
}

/// Verifies a Windows Security Descriptor Definition Language (SDDL) string against `#4401`
/// executable/directory ownership and non-writable DACL security invariants:
/// - Owner (`O:`) must be `current_user_sid`, LocalSystem (`SY` / `S-1-5-18`), Builtin
///   Administrators (`BA` / `S-1-5-32-544`), or TrustedInstaller (`TI` /
///   `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`), unless
///   `allow_missing_owner` is `true` and `O:` is absent.
/// - DACL (`D:`) must be present, must not declare `NO_DACL`, and must contain at least one ACE
///   (null/empty DACLs allow Everyone full control).
/// - Every Allow ACE (`A`, `OA`, `XA`, `ZA`) whose trustee is Everyone (`WD`/`S-1-1-0`),
///   Authenticated Users (`AU`/`S-1-5-11`), Users (`BU`/`S-1-5-32-545`), or any other untrusted SID
///   must NOT grant any write, append, create-child, delete, WRITE_DAC, WRITE_OWNER, or generic-write bit.
pub fn verify_windows_sddl_security(
    sddl: &str,
    current_user_sid: &str,
    allow_missing_owner: bool,
) -> anyhow::Result<()> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("invalid current_user_sid containing control characters");
    }
    let parsed = parse_sddl_sections(sddl.trim())?;

    match parsed.owner.map(str::trim).filter(|s| !s.is_empty()) {
        Some(owner) => {
            if !is_trusted_windows_owner(owner, trimmed_sid) {
                bail!(
                    "refusing Windows object owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, Administrators, or TrustedInstaller)"
                );
            }
        }
        None if !allow_missing_owner => {
            bail!("refusing Windows object with missing owner SID (O:) in SDDL");
        }
        None => {}
    }

    let Some(dacl) = parsed.dacl else {
        bail!(
            "refusing Windows object with missing DACL (D:) in SDDL (null DACL grants Everyone full access)"
        );
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)?;
    if flags.to_ascii_uppercase().contains("NO_DACL") || aces.is_empty() {
        bail!("refusing Windows object with empty or NO_DACL DACL (grants Everyone full access)");
    }

    for ace in aces {
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() < 6 {
            bail!("malformed Windows ACE '{ace}' (expected at least 6 ';'-delimited fields)");
        }
        let ace_type = fields[0].trim().to_ascii_uppercase();
        let ace_flags = fields[1].trim();
        let rights = fields[2].trim();
        let trustee = fields[5].trim();
        if trustee.is_empty() {
            bail!("malformed Windows ACE '{ace}' with empty trustee SID");
        }
        let is_allow = match ace_type.as_str() {
            "A" | "OA" | "XA" | "ZA" => true,
            "D" | "OD" | "XD" | "AU" | "AL" | "OU" | "OL" | "ML" | "RA" | "SP" | "XU" | "TL"
            | "FL" => false,
            other => bail!("malformed Windows ACE with unrecognized type '{other}'"),
        };
        if is_allow && !is_trusted_write_trustee(trustee, trimmed_sid, ace_flags) {
            verify_read_only_rights(rights, trustee)?;
        }
    }

    Ok(())
}

fn is_private_windows_owner(sid: &str, current_user_sid: &str) -> bool {
    (!current_user_sid.is_empty()
        && (sid.eq_ignore_ascii_case(current_user_sid)
            || (sid.eq_ignore_ascii_case("LA") && current_user_sid.ends_with("-500"))))
        || sid.eq_ignore_ascii_case("SY")
        || sid.eq_ignore_ascii_case("S-1-5-18")
        || sid.eq_ignore_ascii_case("BA")
        || sid.eq_ignore_ascii_case("S-1-5-32-544")
}

/// Actionable `icacls` remediation command for fixing overly permissive Windows private
/// state-directory / config-file DACLs (`N6`).
pub fn windows_owner_only_icacls_hint(path_display: &str, current_user_sid: &str) -> String {
    let sid = current_user_sid.trim();
    format!(
        r#"icacls "{path_display}" /inheritance:r /grant:r "*{sid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#
    )
}

/// Verifies a Windows SDDL string for private confidentiality/integrity matching OpenSSH
/// for Windows' key permission check (`#4651` #1, `N6`):
/// - Owner (`O:`) MUST be `current_user_sid`, `NT AUTHORITY\SYSTEM` (`SY` / `S-1-5-18`), or
///   `BUILTIN\Administrators` (`BA` / `S-1-5-32-544`, e.g. elevated admin sessions).
/// - DACL (`D:`) MUST be present, MUST NOT contain `NO_DACL`, and MUST contain at least one ACE.
/// - Every Allow ACE (`A`, `OA`, `XA`, `ZA`) MUST have trustee strictly in
///   `{current_user_sid, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
///   (or `OW`/`S-1-3-4` Owner Rights, or inherit-only `CO`/`S-1-3-0` with `IO`).
///   ANY other Allow ACE (`WD` Everyone, `AU` Authenticated Users, `BU` Users, `TI`, or any
///   foreign SID — whether read, write, or full control) fails closed with an `icacls` hint!
pub fn verify_windows_owner_only_sddl(sddl: &str, current_user_sid: &str) -> anyhow::Result<()> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.is_empty() || trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("invalid current_user_sid for owner-only Windows DACL check");
    }
    let hint = windows_owner_only_icacls_hint("<path>", trimmed_sid);
    let parsed = parse_sddl_sections(sddl.trim())?;

    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        bail!(
            "refusing Windows private object with missing owner SID (O:) in SDDL; fix permissions with: {hint}"
        );
    };
    if !is_private_windows_owner(owner, trimmed_sid) {
        bail!(
            "refusing Windows private object owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, or Administrators); fix permissions with: {hint}"
        );
    }

    let Some(dacl) = parsed.dacl else {
        bail!(
            "refusing Windows private object with missing DACL (D:) in SDDL; fix permissions with: {hint}"
        );
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)?;
    if flags.to_ascii_uppercase().contains("NO_DACL") || aces.is_empty() {
        bail!(
            "refusing Windows private object with empty or NO_DACL DACL; fix permissions with: {hint}"
        );
    }

    for ace in aces {
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() < 6 {
            bail!("malformed Windows ACE '{ace}' (expected at least 6 ';'-delimited fields)");
        }
        let ace_type = fields[0].trim().to_ascii_uppercase();
        let ace_flags = fields[1].trim();
        let trustee = fields[5].trim();
        if trustee.is_empty() {
            bail!("malformed Windows ACE '{ace}' with empty trustee SID");
        }
        let is_allow = match ace_type.as_str() {
            "A" | "OA" | "XA" | "ZA" => true,
            "D" | "OD" | "XD" | "AU" | "AL" | "OU" | "OL" | "ML" | "RA" | "SP" | "XU" | "TL"
            | "FL" => false,
            other => bail!("malformed Windows ACE with unrecognized type '{other}'"),
        };
        if is_allow {
            let is_allowed_trustee = is_private_windows_owner(trustee, trimmed_sid)
                || trustee.eq_ignore_ascii_case("OW")
                || trustee.eq_ignore_ascii_case("S-1-3-4")
                || ((trustee.eq_ignore_ascii_case("CO")
                    || trustee.eq_ignore_ascii_case("S-1-3-0"))
                    && ace_flags_contains_flag(ace_flags, "IO"));
            if !is_allowed_trustee {
                bail!(
                    "refusing Windows private object with untrusted Allow ACE for trustee '{trustee}' (only current user '{trimmed_sid}', SYSTEM, and Administrators are permitted); fix permissions with: {hint}"
                );
            }
        }
    }

    Ok(())
}

/// On Windows, applies a protected private DACL on `path` granting Full Control strictly to
/// `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}`
/// (with `(OI)(CI)` inheritance flags on directories and none on files) via handle-based Win32
/// Security APIs in `hogman-win-proc`, preserving `#![forbid(unsafe_code)]` in `hogman-cli`
/// (`#4651` #1, `N6`, `PERF-WIN-001`).
#[cfg(windows)]
pub fn apply_windows_owner_only_dacl(path: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean = strip_windows_verbatim_prefix(path);
    hogman_win_proc::apply_owner_only_dacl(&clean).with_context(|| {
        format!(
            "failed applying owner-only Windows DACL to '{}'",
            clean.display()
        )
    })
}

/// On Windows, applies a protected private DACL directly onto an already-open [`std::fs::File`]
/// handle (opened with [`hogman_win_proc::PRIVATE_NEW_FILE_ACCESS_MODE`]), granting Full Control
/// strictly to `{current user SID, NT AUTHORITY\SYSTEM (S-1-5-18), BUILTIN\Administrators
/// (S-1-5-32-544)}` with zero path re-open, zero TOCTOU, and zero `MAX_PATH` sensitivity
/// (`#6088`).
#[cfg(windows)]
pub fn apply_windows_owner_only_dacl_file(file: &std::fs::File) -> anyhow::Result<()> {
    use anyhow::Context;

    hogman_win_proc::apply_owner_only_dacl_on_file(file)
        .context("failed applying owner-only Windows DACL on open file handle")
}

/// Verifies ONLY the owner SID (`O:`) of a Windows SDDL string is trusted for private local
/// files (`current_user_sid`, `NT AUTHORITY\SYSTEM`, or `BUILTIN\Administrators`). Used when
/// securely zero-wiping retired private files so we refuse foreign-owned files without refusing
/// to erase an owner-owned file whose DACL drifted.
pub fn verify_windows_private_owner_sddl(sddl: &str, current_user_sid: &str) -> anyhow::Result<()> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.is_empty() || trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("invalid current_user_sid for Windows private owner check");
    }
    let parsed = parse_sddl_sections(sddl.trim())?;
    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        bail!("refusing Windows private file with missing owner SID (O:) in SDDL");
    };
    if !is_private_windows_owner(owner, trimmed_sid) {
        bail!(
            "refusing Windows private file owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, or Administrators)"
        );
    }
    Ok(())
}

/// On Windows, reads the cached current user SID and handle-based SDDL for `target` via
/// `hogman-win-proc` (rejecting reparse points) and enforces [`verify_windows_private_owner_sddl`].
#[cfg(windows)]
pub fn verify_windows_private_owner(target: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean_target = strip_windows_verbatim_prefix(target);
    let current_sid = hogman_win_proc::current_user_sid_string().with_context(|| {
        format!(
            "failed resolving current Windows user SID while verifying owner of '{}'",
            clean_target.display()
        )
    })?;
    let sddl = hogman_win_proc::read_path_sddl(&clean_target, true).with_context(|| {
        format!(
            "Windows private owner verification failed for '{}'",
            clean_target.display()
        )
    })?;
    verify_windows_private_owner_sddl(&sddl, current_sid).with_context(|| {
        format!(
            "Windows private owner check failed for '{}'",
            clean_target.display()
        )
    })
}

/// On Windows, reads the cached current user SID and handle-based SDDL for `target` via
/// `hogman-win-proc` (rejecting reparse points) and enforces [`verify_windows_owner_only_sddl`].
#[cfg(windows)]
pub fn verify_windows_owner_only_dacl(target: &Path) -> anyhow::Result<()> {
    use anyhow::Context;

    let clean_target = strip_windows_verbatim_prefix(target);
    let current_sid = hogman_win_proc::current_user_sid_string().with_context(|| {
        format!(
            "failed resolving current Windows user SID while verifying '{}'",
            clean_target.display()
        )
    })?;
    let sddl = hogman_win_proc::read_path_sddl(&clean_target, true).with_context(|| {
        format!(
            "Windows owner-only DACL verification failed for '{}'",
            clean_target.display()
        )
    })?;
    verify_windows_owner_only_sddl(&sddl, current_sid).with_context(|| {
        format!(
            "Windows owner-only DACL check failed for '{}'. Fix permissions with: {}",
            clean_target.display(),
            windows_owner_only_icacls_hint(&clean_target.display().to_string(), current_sid)
        )
    })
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
    use super::verify_windows_owner_only_sddl;

    const OWNER_SID: &str = "S-1-5-21-1000-2000-3000-1001";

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
    fn live_windows_owner_only_dacl_roundtrip_icacls_and_open_handle_coexistence() {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::process::Command;

        use super::{
            apply_windows_owner_only_dacl, verify_windows_owner_only_dacl,
            verify_windows_path_and_ancestors_acl,
        };

        let mut nonce = [0u8; 8];
        rand::fill(&mut nonce);
        let root = std::env::temp_dir().join(format!(
            "hogman-win-acl-test-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ));
        fs::create_dir_all(&root).expect("create temp test dir");

        let file_path = root.join("secret.lock");
        {
            let mut f = fs::File::create(&file_path).expect("create test file");
            f.write_all(b"lock-contents").expect("write test file");
        }

        // 1. Directory round-trip: apply -> read back SDDL -> verify -> check `icacls`.
        apply_windows_owner_only_dacl(&root).expect("apply owner-only DACL on dir");
        let dir_sddl =
            hogman_win_proc::read_path_sddl(&root, true).expect("read dir SDDL via Win32");
        assert!(
            dir_sddl.contains("D:P"),
            "dir SDDL must contain protected D:P flag, got: {dir_sddl}"
        );
        assert!(
            dir_sddl.contains(";OICI;FA;;;"),
            "dir SDDL must set OICI inheritance flags, got: {dir_sddl}"
        );
        verify_windows_owner_only_dacl(&root).expect("verify owner-only DACL on dir");

        let icacls_dir = Command::new("icacls")
            .arg(&root)
            .output()
            .expect("run icacls on dir");
        assert!(
            icacls_dir.status.success(),
            "icacls dir failed: {}",
            String::from_utf8_lossy(&icacls_dir.stderr)
        );
        let dir_out = String::from_utf8_lossy(&icacls_dir.stdout);
        assert!(
            dir_out.contains("(OI)(CI)(F)"),
            "expected (OI)(CI)(F) in icacls dir output, got:\n{dir_out}"
        );
        assert!(
            !dir_out.contains("(I)"),
            "protected dir DACL must not contain inherited (I) ACEs, got:\n{dir_out}"
        );
        assert!(
            !dir_out.contains("Everyone"),
            "owner-only dir DACL must not grant Everyone, got:\n{dir_out}"
        );

        // 2. File round-trip: apply -> read back SDDL -> verify -> check `icacls` (no OI/CI).
        apply_windows_owner_only_dacl(&file_path).expect("apply owner-only DACL on file");
        let file_sddl =
            hogman_win_proc::read_path_sddl(&file_path, true).expect("read file SDDL via Win32");
        assert!(
            file_sddl.contains("D:P"),
            "file SDDL must contain protected D:P flag, got: {file_sddl}"
        );
        assert!(
            !file_sddl.contains("OICI"),
            "file SDDL must NOT carry OICI inheritance flags, got: {file_sddl}"
        );
        verify_windows_owner_only_dacl(&file_path).expect("verify owner-only DACL on file");

        let icacls_file = Command::new("icacls")
            .arg(&file_path)
            .output()
            .expect("run icacls on file");
        assert!(icacls_file.status.success());
        let file_out = String::from_utf8_lossy(&icacls_file.stdout);
        assert!(
            !file_out.contains("(OI)") && !file_out.contains("(CI)") && !file_out.contains("(I)"),
            "file DACL must have no (OI), (CI), or inherited (I) ACEs, got:\n{file_out}"
        );

        // 3. Ancestor walk check succeeds on locked-down file & parent dir.
        verify_windows_path_and_ancestors_acl(&file_path, true)
            .expect("ancestor ACL check must succeed");

        // 4. Open-handle coexistence: while a read/write File handle is open (as with
        //    `.state.lock` / `daemon.lock`), apply + verify must succeed without sharing violations.
        let open_handle = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file_path)
            .expect("open concurrent handle on file");
        apply_windows_owner_only_dacl(&file_path)
            .expect("apply_windows_owner_only_dacl must coexist with open File handle");
        verify_windows_owner_only_dacl(&file_path)
            .expect("verify_windows_owner_only_dacl must coexist with open File handle");
        drop(open_handle);

        // 5. Negative test: grant Everyone:(R) via numeric SID *S-1-1-0 -> verify fails closed
        //    -> re-apply strips Everyone -> verify passes again.
        let grant_everyone = Command::new("icacls")
            .arg(&file_path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()
            .expect("run icacls /grant *S-1-1-0:(R)");
        assert!(
            grant_everyone.status.success(),
            "icacls /grant failed: {}",
            String::from_utf8_lossy(&grant_everyone.stderr)
        );
        assert!(
            verify_windows_owner_only_dacl(&file_path).is_err(),
            "owner-only DACL verification MUST fail closed when Everyone:(R) is present"
        );

        apply_windows_owner_only_dacl(&file_path)
            .expect("re-applying owner-only DACL must strip Everyone");
        let after_sddl = hogman_win_proc::read_path_sddl(&file_path, true)
            .expect("read SDDL after re-apply");
        assert!(
            !after_sddl.contains(";;;WD)") && !after_sddl.contains(";;;S-1-1-0)"),
            "Everyone ACE must be stripped after re-apply, got: {after_sddl}"
        );
        verify_windows_owner_only_dacl(&file_path)
            .expect("verification must pass again after stripping Everyone");

        let _ = fs::remove_dir_all(&root);
    }
}
