//! Recovery phrase callout formatting, guarded emission, phrase file reading, and `recover`.

use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{Ed25519PublicKey, RecoveryPhrase};

use crate::cli::CliContext;
use crate::cli::admission::{read_regular_file_bounded, read_stdin_bounded};
use crate::cli::terminal::{
    MAX_SECRET_LINE_BYTES, read_bounded_secret_line, read_secret_line_no_echo_with_fallback,
    sanitize_cli_display,
};
use crate::ops::{
    RecoverRotateOwnerOutcome, RecoveryDeviceSummary, RecoveryRevocationPolicy,
    recover_rotate_owner,
};
use crate::state::{ClientStore, LocalFileKeychain};

const MAX_RECOVERY_PHRASE_FILE_BYTES: u64 = 1024;

pub(super) fn emit_recovery_phrase_callout(
    out: &mut dyn Write,
    words: &Zeroizing<String>,
    use_color: bool,
    leading_blank_line: bool,
) -> std::io::Result<()> {
    let mut callout = format_recovery_phrase_callout(words, use_color);
    let res = (|| {
        if leading_blank_line {
            writeln!(out, "\n{}", &*callout)?;
        } else {
            writeln!(out, "{}", &*callout)?;
        }
        out.flush()
    })();
    callout.zeroize();
    res
}

pub(super) fn run_with_recovery_phrase_guard<T, F>(
    json_mode: bool,
    use_color: bool,
    words: &Zeroizing<String>,
    phrase_printed: &mut bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    op: F,
) -> anyhow::Result<T>
where
    F: FnOnce() -> anyhow::Result<T>,
{
    if !json_mode && !*phrase_printed {
        if let Err(stdout_err) = emit_recovery_phrase_callout(stdout, words, use_color, true) {
            emit_recovery_phrase_callout(stderr, words, false, false).map_err(|stderr_err| {
                anyhow::anyhow!(
                    "failed writing recovery phrase to stdout ({stdout_err}) and stderr ({stderr_err}); aborting before persisting pen state"
                )
            })?;
        }
        *phrase_printed = true;
    }
    match op() {
        Ok(val) => Ok(val),
        Err(err) => {
            if json_mode && !*phrase_printed {
                match emit_recovery_phrase_callout(stderr, words, false, false) {
                    Ok(()) => *phrase_printed = true,
                    Err(stderr_err) => {
                        return Err(err.context(format!(
                            "failed writing recovery phrase to stderr ({stderr_err})"
                        )));
                    }
                }
            }
            Err(err)
        }
    }
}

/// Formats the 24-word offline recovery phrase callout shown once during `hogman init`.
///
/// When `use_color` is `true` (interactive TTY with `NO_COLOR` unset/empty), renders a
/// high-contrast ANSI box with bold bright-yellow border/header and bold bright-white wrapped words.
/// When `use_color` is `false` (piped output or `NO_COLOR` set), emits clean plain text with
/// zero ANSI escape sequences.
pub(crate) fn format_recovery_phrase_callout(phrase: &str, use_color: bool) -> Zeroizing<String> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if !use_color {
        const PLAIN_PREFIX: &str =
            "Write down your 24-word offline recovery phrase (shown ONCE):\n  ";
        let joined = Zeroizing::new(words.join(" "));
        let mut out = Zeroizing::new(String::with_capacity(PLAIN_PREFIX.len() + joined.len()));
        out.push_str(PLAIN_PREFIX);
        out.push_str(&joined);
        return out;
    }

    const HEADER: &str =
        "IMPORTANT — WRITE DOWN YOUR 24-WORD OFFLINE RECOVERY PHRASE (SHOWN ONCE):";
    const ANSI_GOLD: &str = "\x1b[1;93m";
    const ANSI_WHITE: &str = "\x1b[1;97m";
    const ANSI_RESET: &str = "\x1b[0m";

    let mut wrapped_lines: Vec<Zeroizing<String>> = Vec::new();
    for chunk in words.chunks(6) {
        wrapped_lines.push(Zeroizing::new(chunk.join(" ")));
    }
    if wrapped_lines.is_empty() {
        wrapped_lines.push(Zeroizing::new(String::new()));
    }

    let inner_width = wrapped_lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
        .max(HEADER.chars().count());
    let horiz = "═".repeat(inner_width + 2);
    let est_cap = (wrapped_lines.len() + 4) * (inner_width + 64);
    let mut out = Zeroizing::new(String::with_capacity(est_cap));
    out.push_str(&format!("{ANSI_GOLD}╔{horiz}╗{ANSI_RESET}\n"));
    let header_pad = " ".repeat(inner_width.saturating_sub(HEADER.chars().count()));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {HEADER}{header_pad} ║{ANSI_RESET}\n"
    ));
    out.push_str(&format!(
        "{ANSI_GOLD}║ {} ║{ANSI_RESET}\n",
        " ".repeat(inner_width)
    ));
    for line in &wrapped_lines {
        let pad = " ".repeat(inner_width.saturating_sub(line.chars().count()));
        out.push_str(ANSI_GOLD);
        out.push_str("║ ");
        out.push_str(ANSI_WHITE);
        out.push_str(line);
        out.push_str(&pad);
        out.push_str(ANSI_GOLD);
        out.push_str(" ║");
        out.push_str(ANSI_RESET);
        out.push('\n');
    }
    out.push_str(&format!("{ANSI_GOLD}╚{horiz}╝{ANSI_RESET}"));
    out
}

fn format_recovery_device_line(dev: &RecoveryDeviceSummary) -> String {
    let label = match (&dev.handle, &dev.device_name) {
        (Some(h), Some(n)) => format!(
            " ({} / {})",
            sanitize_cli_display(h),
            sanitize_cli_display(n)
        ),
        (Some(h), None) => format!(" ({})", sanitize_cli_display(h)),
        (None, Some(n)) => format!(" ({})", sanitize_cli_display(n)),
        (None, None) => String::new(),
    };
    let local_tag = if dev.is_local_device {
        " [this device]"
    } else {
        ""
    };
    format!("  - {}{}{}", dev.device_pubkey.to_hex(), label, local_tag)
}

pub(crate) fn format_recovery_audit_summary(out: &RecoverRotateOwnerOutcome) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Rotated ownership for pen '{}' (owner_epoch={} -> {}, seq={}, gmk_epoch={}, dir_seq={}, {}).",
        sanitize_cli_display(&out.pen_slug),
        out.previous_owner_epoch,
        out.new_owner_epoch,
        out.entry_seq,
        out.gmk_epoch,
        out.directory_seq,
        if out.registry_synced {
            "synced to registry"
        } else {
            "offline"
        }
    ));

    lines.push(format!(
        "Active devices revoked ({}):",
        out.revoked_device_summaries.len()
    ));
    if out.revoked_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.revoked_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(format!(
        "Active devices kept ({}):",
        out.kept_device_summaries.len()
    ));
    if out.kept_device_summaries.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for dev in &out.kept_device_summaries {
            lines.push(format_recovery_device_line(dev));
        }
    }

    lines.push(format!(
        "Active ACME CertGrants revoked: {}",
        out.revoked_grants_count
    ));
    if out.stripped_directory_members > 0
        || out.stripped_directory_shares > 0
        || out.stripped_relay_overrides
    {
        lines.push(format!(
            "Directory rebuilt cleanly (stripped {} non-surviving member(s), {} share(s){}).",
            out.stripped_directory_members,
            out.stripped_directory_shares,
            if out.stripped_relay_overrides {
                ", and relay overrides"
            } else {
                ""
            }
        ));
    }

    if !out.already_revoked_devices.is_empty() {
        lines.push(format!(
            "Already-revoked devices ({}, remain permanently revoked):",
            out.already_revoked_devices.len()
        ));
        for pk in &out.already_revoked_devices {
            lines.push(format!("  - {}", pk.to_hex()));
        }
    }
    lines.push(
        "Note: Any already-revoked devices (including any legitimate device revoked before recovery) remain permanently revoked and must re-enroll with a fresh keypair via `hogman open` -> `hogman knock` -> `hogman approve`."
            .to_owned(),
    );

    lines.join("\n")
}

pub(in crate::cli) async fn run_recover(
    ctx: &CliContext,
    pen: String,
    keep_devices: Vec<String>,
    revoke: Vec<String>,
    keep_all_others: bool,
    authority_log: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let Some(_rec) = store.find_by_slug(&pen) else {
        bail!("pen '{pen}' not found");
    };
    let mut parsed_keep = BTreeSet::new();
    for raw_pk in keep_devices {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        parsed_keep.insert(pk);
    }
    let mut parsed_revoke = BTreeSet::new();
    for raw_pk in revoke {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        parsed_revoke.insert(pk);
    }
    let policy = if keep_all_others {
        RecoveryRevocationPolicy::KeepAllOthers {
            revoked_devices: parsed_revoke,
        }
    } else {
        RecoveryRevocationPolicy::RevokeAllOthers {
            keep_devices: parsed_keep,
            extra_revokes: parsed_revoke,
        }
    };

    let phrase = read_recovery_phrase_from_stdin().await?;

    let out = recover_rotate_owner(
        &mut store,
        &keychain,
        &pen,
        &phrase,
        policy,
        authority_log.as_deref(),
        offline,
        ctx.allow_insecure_http,
    )
    .await?;

    if ctx.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "pen_slug": out.pen_slug,
                "group_id": out.group_id.to_hex(),
                "owner_epoch": out.previous_owner_epoch,
                "next_owner_epoch": out.new_owner_epoch,
                "pk_owner_new": out.pk_owner_new.to_hex(),
                "owner_ek_hash": out.owner_ek_hash_hex,
                "entry_seq": out.entry_seq,
                "gmk_epoch": out.gmk_epoch,
                "directory_seq": out.directory_seq,
                "revoked_devices": out.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "kept_devices": out.kept_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "already_revoked_devices": out.already_revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "revoked_grants_count": out.revoked_grants_count,
                "stripped_directory_members": out.stripped_directory_members,
                "stripped_directory_shares": out.stripped_directory_shares,
                "stripped_relay_overrides": out.stripped_relay_overrides,
                "registry_synced": out.registry_synced,
            }))?
        );
    } else {
        println!("{}", format_recovery_audit_summary(&out));
    }
    Ok(())
}

pub(super) fn read_recovery_phrase_from_file(path: &Path) -> anyhow::Result<RecoveryPhrase> {
    let raw = if path == Path::new("-") {
        read_stdin_bounded(MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase")?
    } else {
        read_regular_file_bounded(path, MAX_RECOVERY_PHRASE_FILE_BYTES, "recovery phrase file")?
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("recovery phrase is not valid UTF-8"))?;
    let phrase = RecoveryPhrase::parse(text.trim())?;
    Ok(phrase)
}

/// Parses a 24-word BIP-39 recovery phrase from `line`, zeroizing the `Zeroizing<String>`
/// buffer immediately on both success and parse error.
fn parse_recovery_phrase_zeroizing(line: &mut Zeroizing<String>) -> anyhow::Result<RecoveryPhrase> {
    let parsed = RecoveryPhrase::parse(line.trim());
    line.zeroize();
    Ok(parsed?)
}

/// Reads and parses a 24-word BIP-39 recovery phrase from a bounded `BufRead` stream
/// (`<= MAX_SECRET_LINE_BYTES`), rejecting oversized inputs without truncating and zeroizing
/// the raw buffer unconditionally on both success and parse error.
pub(crate) fn read_recovery_phrase_from_reader<R: BufRead>(
    reader: R,
) -> anyhow::Result<RecoveryPhrase> {
    let mut line = read_bounded_secret_line(reader, MAX_SECRET_LINE_BYTES)?;
    parse_recovery_phrase_zeroizing(&mut line)
}

async fn read_recovery_phrase_from_stdin() -> anyhow::Result<RecoveryPhrase> {
    if std::io::stdin().is_terminal() {
        let mut line = read_secret_line_no_echo_with_fallback(
            "Enter 24-word BIP-39 recovery phrase: ",
            "pipe the recovery phrase via stdin instead",
        )
        .await?;
        parse_recovery_phrase_zeroizing(&mut line)
    } else {
        read_recovery_phrase_from_reader(std::io::stdin().lock())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn read_recovery_phrase_from_reader_accepts_valid_phrase() {
        let generated = RecoveryPhrase::generate().expect("generate valid 24-word phrase");
        let expected = generated.to_phrase_string();
        let input = format!("  {}  \r\nignored-second-line\n", &*expected);
        let parsed = read_recovery_phrase_from_reader(Cursor::new(input.as_bytes()))
            .expect("valid recovery phrase must parse");
        assert_eq!(*parsed.to_phrase_string(), *expected);
    }

    #[test]
    fn read_recovery_phrase_from_reader_rejects_oversized_without_truncating() {
        let oversized_nl = format!("{}\n", "a".repeat(MAX_SECRET_LINE_BYTES as usize));
        let err = read_recovery_phrase_from_reader(Cursor::new(oversized_nl.as_bytes()))
            .expect_err("newline-terminated input exceeding MAX_SECRET_LINE_BYTES must fail");
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected error: {err}"
        );

        let oversized_raw = "b".repeat(MAX_SECRET_LINE_BYTES as usize + 128);
        let err2 = read_recovery_phrase_from_reader(Cursor::new(oversized_raw.as_bytes()))
            .expect_err("unterminated input exceeding MAX_SECRET_LINE_BYTES must fail");
        assert!(
            err2.to_string().contains("exceeds"),
            "unexpected error: {err2}"
        );
    }

    #[test]
    fn parse_recovery_phrase_zeroizes_buffer_on_parse_error_and_success() {
        let mut bad = Zeroizing::new("not a valid bip39 recovery phrase".to_owned());
        assert!(
            parse_recovery_phrase_zeroizing(&mut bad).is_err(),
            "invalid recovery phrase must fail closed"
        );
        assert!(
            bad.is_empty(),
            "Zeroizing buffer must be cleared/zeroized even when RecoveryPhrase::parse errors"
        );

        let valid = RecoveryPhrase::generate().expect("generate phrase");
        let expected = valid.to_phrase_string();
        let mut good = Zeroizing::new((*expected).clone());
        let parsed = parse_recovery_phrase_zeroizing(&mut good).expect("valid phrase must parse");
        assert_eq!(*parsed.to_phrase_string(), *expected);
        assert!(
            good.is_empty(),
            "Zeroizing buffer must be cleared/zeroized after successful parse"
        );
    }
}
