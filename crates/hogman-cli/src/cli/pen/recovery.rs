//! Recovery phrase callout formatting, guarded emission, phrase file reading, and `recover`.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::{Ed25519PublicKey, RecoveryPhrase};

use crate::cli::CliContext;
use crate::cli::admission::{read_regular_file_bounded, read_stdin_bounded};
use crate::cli::terminal::sanitize_cli_display;
use crate::ops::recover_rotate_owner;
use crate::state::{ClientStore, LocalFileKeychain, format_reactivated_devices_warning};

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

pub(in crate::cli) async fn run_recover(
    ctx: &CliContext,
    pen: String,
    rollback_to_seq: u64,
    revoke: Vec<String>,
    authority_log: Option<PathBuf>,
    offline: bool,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = LocalFileKeychain::open(ctx.state_dir.join("keys"))?;
    let Some(_rec) = store.find_by_slug(&pen) else {
        bail!("pen '{pen}' not found");
    };
    let mut revoked_devices = BTreeSet::new();
    for raw_pk in revoke {
        let pk = Ed25519PublicKey::from_hex(raw_pk.trim())?;
        pk.validate()?;
        revoked_devices.insert(pk);
    }

    eprintln!("Enter 24-word BIP-39 recovery phrase on stdin:");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let phrase = RecoveryPhrase::parse(line.trim())?;
    line.zeroize();

    let out = recover_rotate_owner(
        &mut store,
        &keychain,
        &pen,
        &phrase,
        rollback_to_seq,
        revoked_devices,
        authority_log.as_deref(),
        offline,
        ctx.allow_insecure_http,
    )
    .await?;
    let warning = format_reactivated_devices_warning(&out.reactivated_devices, rollback_to_seq);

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
                "rollback_to_seq": out.rollback_to_seq,
                "entry_seq": out.entry_seq,
                "gmk_epoch": out.gmk_epoch,
                "directory_seq": out.directory_seq,
                "revoked_devices": out.revoked_devices.iter().map(Ed25519PublicKey::to_hex).collect::<Vec<_>>(),
                "reactivated_devices": out.reactivated_devices,
                "registry_synced": out.registry_synced,
                "warning": warning,
            }))?
        );
    } else {
        println!(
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
        );
        if let Some(msg) = warning {
            println!("\n{msg}");
        }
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
