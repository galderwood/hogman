//! Pure-Rust, zero-`unsafe` Windows SDDL parser, verbatim path prefix stripper, and owner/DACL
//! verifiers shared across `hogman-win-proc` (named pipes) and `hogman-client-core`
//! (executable/directory/private-file ACL verification, `#4401`, `#4651`, `C2`, `N6`, `I-156`).
//!
//! Compiled on ALL platforms so SDDL parsing and security invariants are exercised by unit tests
//! on macOS, Linux, and Windows alike.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::{BUILTIN_ADMINS_SID, SYSTEM_SID, WinProcError, validate_sid_string};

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

/// Fail-closed error returned by pure-Rust SDDL parsing and verification helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SddlError(String);

impl SddlError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for SddlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for SddlError {}

/// Parsed top-level SDDL sections (`O:` owner and `D:` DACL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedSddl<'a> {
    pub owner: Option<&'a str>,
    pub dacl: Option<&'a str>,
}

/// Parsed fields of a single MS-DTYP §2.5.1.1 SDDL Access Control Entry (ACE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAce<'a> {
    pub is_allow: bool,
    pub ace_flags: &'a str,
    pub rights: &'a str,
    pub trustee: &'a str,
}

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

fn is_private_windows_owner(sid: &str, current_user_sid: &str) -> bool {
    (!current_user_sid.is_empty()
        && (sid.eq_ignore_ascii_case(current_user_sid)
            || (sid.eq_ignore_ascii_case("LA") && current_user_sid.ends_with("-500"))))
        || sid.eq_ignore_ascii_case("SY")
        || sid.eq_ignore_ascii_case(SYSTEM_SID)
        || sid.eq_ignore_ascii_case("BA")
        || sid.eq_ignore_ascii_case(BUILTIN_ADMINS_SID)
}

fn is_trusted_windows_owner(owner: &str, current_user_sid: &str) -> bool {
    is_private_windows_owner(owner, current_user_sid)
        || owner.eq_ignore_ascii_case("TI")
        || owner.eq_ignore_ascii_case(WINDOWS_TRUSTED_INSTALLER_SID)
}

/// Returns `true` iff `ace_flags` consists strictly of 2-letter ASCII SDDL ACE flags and
/// contains the exact 2-letter flag `want` (case-insensitive).
pub fn ace_flags_contains_flag(ace_flags: &str, want: &str) -> bool {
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

fn is_owner_rights_or_inherit_only_creator(trustee: &str, ace_flags: &str) -> bool {
    // `OW` (Owner Rights) applies exclusively to the already-verified owner.
    if trustee.eq_ignore_ascii_case("OW") || trustee.eq_ignore_ascii_case("S-1-3-4") {
        return true;
    }
    // `CO` (Creator Owner) with exact `IO` (Inherit-Only) flag is standard on
    // `C:\Program Files` and applies only to newly created child objects, never to
    // existing binaries/directories.
    (trustee.eq_ignore_ascii_case("CO") || trustee.eq_ignore_ascii_case("S-1-3-0"))
        && ace_flags_contains_flag(ace_flags, "IO")
}

/// Maps standard MS-DTYP §2.5.1.1 2-character SDDL rights codes to their exact Windows
/// file/directory/generic/standard access-mask bits.
///
/// Crucially, `LC` (`0x0000_0004` = `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`) and
/// `RP` (`0x0000_0010` = `FILE_WRITE_EA`) map directly to forbidden write bits in
/// [`WINDOWS_FORBIDDEN_WRITE_MASK`] and are rejected. Non-file write codes (`CC`, `SW`, `WP`,
/// registry codes, or unrecognized codes) return `None` and fail closed.
pub fn sddl_right_code_to_mask(code: &str) -> Option<u32> {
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

/// Verifies that an Allow ACE's `rights` field grants strictly read/execute rights and zero
/// bits in [`WINDOWS_FORBIDDEN_WRITE_MASK`].
pub fn verify_read_only_rights(rights: &str, trustee: &str) -> Result<(), SddlError> {
    let trimmed = rights.trim();
    if trimmed.is_empty() {
        return Err(SddlError::new(format!(
            "refusing Windows Allow ACE with empty rights field for trustee '{trustee}'"
        )));
    }
    let mask = if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_part, 16).map_err(|_| {
            SddlError::new(format!(
                "refusing Windows Allow ACE with malformed hex rights '{trimmed}' for trustee '{trustee}'"
            ))
        })?
    } else {
        if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(SddlError::new(format!(
                "refusing Windows Allow ACE with unrecognized rights token '{trimmed}' for trustee '{trustee}'"
            )));
        }
        let upper = trimmed.to_ascii_uppercase();
        let mut combined_mask = 0u32;
        for chunk in upper.as_bytes().chunks_exact(2) {
            let code = std::str::from_utf8(chunk).expect("ASCII letters");
            let Some(bits) = sddl_right_code_to_mask(code) else {
                return Err(SddlError::new(format!(
                    "refusing Windows Allow ACE with disallowed or unrecognized right '{code}' ({trimmed}) for trustee '{trustee}'"
                )));
            };
            combined_mask |= bits;
        }
        combined_mask
    };

    if (mask & WINDOWS_FORBIDDEN_WRITE_MASK) != 0 {
        return Err(SddlError::new(format!(
            "refusing Windows Allow ACE granting write/append/modify/DACL/owner rights ({trimmed}, mask=0x{mask:08x}) to '{trustee}'"
        )));
    }
    Ok(())
}

/// Parses top-level MS-DTYP §2.5.1 SDDL sections (`O:`, `G:`, `D:`, `S:`), rejecting control
/// characters, unbalanced parentheses, duplicate sections, or stray prefixes.
pub fn parse_sddl_sections(sddl: &str) -> Result<ParsedSddl<'_>, SddlError> {
    if sddl.is_empty() || sddl.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(SddlError::new(
            "Windows SDDL must be non-empty without control characters",
        ));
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
                    return Err(SddlError::new("malformed Windows SDDL: unmatched ')'"));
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
                    return Err(SddlError::new(
                        "malformed Windows SDDL: unexpected prefix before section header",
                    ));
                }
                sections.push((tag, i + 2, bytes.len()));
                i += 2;
            }
            _ => {
                if sections.is_empty() {
                    return Err(SddlError::new(
                        "malformed Windows SDDL: expected section header (O:/G:/D:/S:)",
                    ));
                }
                i += 1;
            }
        }
    }
    if depth != 0 {
        return Err(SddlError::new("malformed Windows SDDL: unclosed '('"));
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
                    return Err(SddlError::new("malformed Windows SDDL: duplicate O: section"));
                }
            }
            b'G' => {
                if group_seen {
                    return Err(SddlError::new("malformed Windows SDDL: duplicate G: section"));
                }
                group_seen = true;
            }
            b'D' => {
                if dacl.replace(val).is_some() {
                    return Err(SddlError::new("malformed Windows SDDL: duplicate D: section"));
                }
            }
            b'S' => {
                if sacl_seen {
                    return Err(SddlError::new("malformed Windows SDDL: duplicate S: section"));
                }
                sacl_seen = true;
            }
            _ => unreachable!(),
        }
    }

    Ok(ParsedSddl { owner, dacl })
}

/// Splits a `D:` DACL body into its leading control flags and parenthesized ACE entries.
pub fn parse_dacl_flags_and_aces(dacl: &str) -> Result<(&str, Vec<&str>), SddlError> {
    let first_paren = dacl.as_bytes().iter().position(|&b| b == b'(');
    let (flags, rest) = match first_paren {
        Some(pos) => (&dacl[..pos], &dacl[pos..]),
        None => (dacl, ""),
    };

    let mut aces = Vec::new();
    let rbytes = rest.as_bytes();
    let mut i = 0usize;
    while i < rbytes.len() {
        if rbytes[i] != b'(' {
            return Err(SddlError::new(
                "malformed Windows DACL: unexpected character outside ACE parentheses",
            ));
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
            return Err(SddlError::new("malformed Windows DACL: unclosed ACE"));
        };
        aces.push(&rest[start..end_idx]);
    }
    Ok((flags, aces))
}

/// Parses a single `;`-delimited SDDL ACE body (without surrounding parentheses), classifying
/// Allow ACE types (`A`, `OA`, `XA`, `ZA`) vs non-Allow ACE types and failing closed on
/// malformed entries, empty trustees, or unrecognized ACE type codes.
pub fn parse_ace(ace: &str) -> Result<ParsedAce<'_>, SddlError> {
    let fields: Vec<&str> = ace.split(';').collect();
    if fields.len() < 6 {
        return Err(SddlError::new(format!(
            "malformed Windows ACE '{ace}' (expected at least 6 ';'-delimited fields)"
        )));
    }
    let ace_type = fields[0].trim().to_ascii_uppercase();
    let ace_flags = fields[1].trim();
    let rights = fields[2].trim();
    let trustee = fields[5].trim();
    if trustee.is_empty() {
        return Err(SddlError::new(format!(
            "malformed Windows ACE '{ace}' with empty trustee SID"
        )));
    }
    let is_allow = match ace_type.as_str() {
        "A" | "OA" | "XA" | "ZA" => true,
        "D" | "OD" | "XD" | "AU" | "AL" | "OU" | "OL" | "ML" | "RA" | "SP" | "XU" | "TL" | "FL" => {
            false
        }
        other => {
            return Err(SddlError::new(format!(
                "malformed Windows ACE with unrecognized type '{other}'"
            )));
        }
    };
    Ok(ParsedAce {
        is_allow,
        ace_flags,
        rights,
        trustee,
    })
}

/// Parses MS-DTYP §2.5.1 DACL control flags (`P`, `AR`, `AI`) and verifies the DACL is protected
/// (`SE_DACL_PROTECTED`, `P` flag present) and does not carry `NO_DACL` / `NO_ACCESS_CONTROL` or
/// unrecognized tokens.
pub fn dacl_flags_are_protected(flags: &str) -> Result<(), WinProcError> {
    let upper = flags.trim().to_ascii_uppercase();
    if upper.contains("NO_DACL") || upper.contains("NO_ACCESS_CONTROL") {
        return Err(WinProcError::NullDacl);
    }
    let mut rest = upper.as_str();
    let mut has_protected = false;
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix("AI") {
            rest = next;
        } else if let Some(next) = rest.strip_prefix("AR") {
            rest = next;
        } else if let Some(next) = rest.strip_prefix('P') {
            has_protected = true;
            rest = next;
        } else {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "refusing Windows pipe DACL with unrecognized control flags '{flags}'"
            )));
        }
    }
    if !has_protected {
        return Err(WinProcError::InsecurePipeSecurity(format!(
            "refusing unprotected Windows pipe DACL (missing D:P flag, got '{flags}')"
        )));
    }
    Ok(())
}

/// Actionable `icacls` remediation command for fixing overly permissive Windows private
/// state-directory / config-file DACLs (`N6`).
pub fn windows_owner_only_icacls_hint(path_display: &str, current_user_sid: &str) -> String {
    let sid = current_user_sid.trim();
    format!(
        r#"icacls "{path_display}" /inheritance:r /grant:r "*{sid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F""#
    )
}

/// Strictly verifies a Windows named-pipe SDDL string (obtained from `GetSecurityInfo` with
/// `OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION`):
/// - Owner (`O:`) MUST be present and strictly in `{current_user_sid (or LA if -500),
///   NT AUTHORITY\SYSTEM (SY / S-1-5-18), BUILTIN\Administrators (BA / S-1-5-32-544)}`.
/// - DACL (`D:`) MUST be present, protected (`P` flag), not `NO_DACL`, and contain at least one
///   ACE.
/// - Every Allow ACE (`A`, `OA`, `XA`, `ZA`) MUST have trustee strictly in
///   `{current_user_sid (or LA if -500), SY / S-1-5-18, BA / S-1-5-32-544}` — rejecting `WD`,
///   `AU`, `BU`, `AN`, `AC`, `S-1-15-2-1` (AppContainer), `TI`, `CO`, or any foreign SID even for
///   read-only rights.
pub fn verify_private_pipe_sddl(sddl: &str, current_user_sid: &str) -> Result<(), WinProcError> {
    validate_sid_string(current_user_sid)?;
    let parsed = parse_sddl_sections(sddl.trim())
        .map_err(|e| WinProcError::InsecurePipeSecurity(e.to_string()))?;

    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(WinProcError::InsecurePipeSecurity(
            "refusing Windows pipe with missing owner SID (O:)".to_owned(),
        ));
    };
    if !is_private_windows_owner(owner, current_user_sid) {
        return Err(WinProcError::InsecurePipeSecurity(format!(
            "refusing Windows pipe owned by untrusted SID '{owner}'"
        )));
    }

    let Some(dacl) = parsed.dacl else {
        return Err(WinProcError::NullDacl);
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)
        .map_err(|e| WinProcError::InsecurePipeSecurity(e.to_string()))?;
    dacl_flags_are_protected(flags)?;
    if aces.is_empty() {
        return Err(WinProcError::NullDacl);
    }

    for raw_ace in aces {
        let ace =
            parse_ace(raw_ace).map_err(|e| WinProcError::InsecurePipeSecurity(e.to_string()))?;
        if ace.is_allow && !is_private_windows_owner(ace.trustee, current_user_sid) {
            return Err(WinProcError::InsecurePipeSecurity(format!(
                "refusing Windows pipe Allow ACE granting access to untrusted trustee '{}'",
                ace.trustee
            )));
        }
    }

    Ok(())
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
) -> Result<(), SddlError> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(SddlError::new(
            "invalid current_user_sid containing control characters",
        ));
    }
    let parsed = parse_sddl_sections(sddl.trim())?;

    match parsed.owner.map(str::trim).filter(|s| !s.is_empty()) {
        Some(owner) => {
            if !is_trusted_windows_owner(owner, trimmed_sid) {
                return Err(SddlError::new(format!(
                    "refusing Windows object owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, Administrators, or TrustedInstaller)"
                )));
            }
        }
        None if !allow_missing_owner => {
            return Err(SddlError::new(
                "refusing Windows object with missing owner SID (O:) in SDDL",
            ));
        }
        None => {}
    }

    let Some(dacl) = parsed.dacl else {
        return Err(SddlError::new(
            "refusing Windows object with missing DACL (D:) in SDDL (null DACL grants Everyone full access)",
        ));
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)?;
    let flags_upper = flags.to_ascii_uppercase();
    if flags_upper.contains("NO_DACL")
        || flags_upper.contains("NO_ACCESS_CONTROL")
        || aces.is_empty()
    {
        return Err(SddlError::new(
            "refusing Windows object with empty or NO_DACL DACL (grants Everyone full access)",
        ));
    }

    for raw_ace in aces {
        let ace = parse_ace(raw_ace)?;
        let trusted_writer = is_trusted_windows_owner(ace.trustee, trimmed_sid)
            || is_owner_rights_or_inherit_only_creator(ace.trustee, ace.ace_flags);
        if ace.is_allow && !trusted_writer {
            verify_read_only_rights(ace.rights, ace.trustee)?;
        }
    }

    Ok(())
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
pub fn verify_windows_owner_only_sddl(sddl: &str, current_user_sid: &str) -> Result<(), SddlError> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.is_empty() || trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(SddlError::new(
            "invalid current_user_sid for owner-only Windows DACL check",
        ));
    }
    let hint = windows_owner_only_icacls_hint("<path>", trimmed_sid);
    let parsed = parse_sddl_sections(sddl.trim())?;

    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(SddlError::new(format!(
            "refusing Windows private object with missing owner SID (O:) in SDDL; fix permissions with: {hint}"
        )));
    };
    if !is_private_windows_owner(owner, trimmed_sid) {
        return Err(SddlError::new(format!(
            "refusing Windows private object owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, or Administrators); fix permissions with: {hint}"
        )));
    }

    let Some(dacl) = parsed.dacl else {
        return Err(SddlError::new(format!(
            "refusing Windows private object with missing DACL (D:) in SDDL; fix permissions with: {hint}"
        )));
    };
    let (flags, aces) = parse_dacl_flags_and_aces(dacl)?;
    let flags_upper = flags.to_ascii_uppercase();
    if flags_upper.contains("NO_DACL")
        || flags_upper.contains("NO_ACCESS_CONTROL")
        || aces.is_empty()
    {
        return Err(SddlError::new(format!(
            "refusing Windows private object with empty or NO_DACL DACL; fix permissions with: {hint}"
        )));
    }

    for raw_ace in aces {
        let ace = parse_ace(raw_ace)?;
        if ace.is_allow {
            let is_allowed_trustee = is_private_windows_owner(ace.trustee, trimmed_sid)
                || is_owner_rights_or_inherit_only_creator(ace.trustee, ace.ace_flags);
            if !is_allowed_trustee {
                return Err(SddlError::new(format!(
                    "refusing Windows private object with untrusted Allow ACE for trustee '{}' (only current user '{trimmed_sid}', SYSTEM, and Administrators are permitted); fix permissions with: {hint}",
                    ace.trustee
                )));
            }
        }
    }

    Ok(())
}

/// Verifies ONLY the owner SID (`O:`) of a Windows SDDL string is trusted for private local
/// files (`current_user_sid`, `NT AUTHORITY\SYSTEM`, or `BUILTIN\Administrators`). Used when
/// securely zero-wiping retired private files so we refuse foreign-owned files without refusing
/// to erase an owner-owned file whose DACL drifted.
pub fn verify_windows_private_owner_sddl(
    sddl: &str,
    current_user_sid: &str,
) -> Result<(), SddlError> {
    let trimmed_sid = current_user_sid.trim();
    if trimmed_sid.is_empty() || trimmed_sid.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(SddlError::new(
            "invalid current_user_sid for Windows private owner check",
        ));
    }
    let parsed = parse_sddl_sections(sddl.trim())?;
    let Some(owner) = parsed.owner.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(SddlError::new(
            "refusing Windows private file with missing owner SID (O:) in SDDL",
        ));
    };
    if !is_private_windows_owner(owner, trimmed_sid) {
        return Err(SddlError::new(format!(
            "refusing Windows private file owned by untrusted SID '{owner}' (expected current user '{trimmed_sid}', SYSTEM, or Administrators)"
        )));
    }
    Ok(())
}
