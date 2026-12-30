//! Safe post-flush OSC 52 clipboard emission and macOS `pbcopy` fallback for `hogman vt100`.
//!
//! Security and design invariants:
//! - Zero `\x1b` bytes are ever written into Ratatui `Buffer` cells; OSC 52 sequences are written
//!   directly to the terminal output writer post-flush (matching [`super::osc8`]).
//! - Payloads are strictly validated before encoding or spawning `pbcopy`: empty payloads,
//!   payloads exceeding [`MAX_CLIPBOARD_BYTES`], and any character where `ch.is_control()` or
//!   [`hogman_dag::is_forbidden_display_char`] holds (preventing `\r`/`\n` shell paste-jacking,
//!   raw ESC injection, BiDi overrides, and zero-width characters) are rejected rather than
//!   silently stripped.
//! - On local macOS `Apple_Terminal` (which does not support OSC 52), `/usr/bin/pbcopy` is
//!   invoked directly via an absolute path with zero shell, piped stdin written from a
//!   [`zeroize::Zeroizing`] buffer, `kill_on_drop(true)`, and a hard [`PBCOPY_TIMEOUT`] cap.
//! - Over SSH from `Apple_Terminal`, remote `pbcopy` is **never** invoked (it would target the
//!   remote host's pasteboard rather than the operator's local clipboard); the strategy fails
//!   closed with [`ClipboardStrategy::UnsupportedAppleTerminalSsh`].

use std::io::{self, Write};
use std::time::Duration;

use thiserror::Error;
use zeroize::Zeroizing;

use super::config::Vt100ClipboardMode;

/// Maximum permitted byte length of a clipboard payload.
pub const MAX_CLIPBOARD_BYTES: usize = 4096;

/// Hard timeout for local macOS `/usr/bin/pbcopy` invocation.
pub const PBCOPY_TIMEOUT: Duration = Duration::from_secs(2);

/// Errors returned by clipboard validation and copy operations.
#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("clipboard payload is empty")]
    EmptyPayload,

    #[error("clipboard payload exceeds maximum length ({len} > {max} bytes)")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("clipboard payload contains forbidden character U+{codepoint:04X}")]
    ForbiddenChar { codepoint: u32 },

    #[error(
        "clipboard copy is unavailable in Apple Terminal over SSH (OSC 52 is unsupported and remote pbcopy is disabled)"
    )]
    UnsupportedAppleTerminalSsh,

    #[error("local macOS pbcopy is unavailable on this platform")]
    PbcopyUnsupported,

    #[error("local pbcopy timed out after {}s", PBCOPY_TIMEOUT.as_secs())]
    PbcopyTimeout,

    #[error("local pbcopy failed with exit status {0}")]
    PbcopyFailed(std::process::ExitStatus),

    #[error("clipboard copy is disabled in vt100.json")]
    Disabled,

    #[error("clipboard I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Strategy used to copy validated payloads to the operator's clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardStrategy {
    /// Emit an OSC 52 sequence directly to the terminal writer (wrapped in tmux DCS passthrough
    /// when `in_tmux` is `true`).
    Osc52 { in_tmux: bool },
    /// Pipe directly to local macOS `/usr/bin/pbcopy` when running locally in `Apple_Terminal`.
    LocalMacOsPbcopy,
    /// Fail closed when running in `Apple_Terminal` over SSH (neither OSC 52 nor remote `pbcopy`
    /// can safely reach the operator's local clipboard).
    UnsupportedAppleTerminalSsh,
    /// Clipboard copy explicitly disabled via `vt100.json` (`"clipboard": "off"`).
    Disabled,
}

/// Validates a clipboard payload against length and control/display-character invariants.
///
/// Rejects (never strips) payloads that:
/// - are empty,
/// - exceed [`MAX_CLIPBOARD_BYTES`] UTF-8 bytes, or
/// - contain any character matching `ch.is_control() || hogman_dag::is_forbidden_display_char(ch)`
///   (including `\r`, `\n`, `\t`, `\x1b`, C0/C1 controls, BiDi overrides, and zero-width chars).
pub fn validate_clipboard_payload(raw: &str) -> Result<&str, ClipboardError> {
    if raw.is_empty() {
        return Err(ClipboardError::EmptyPayload);
    }
    if raw.len() > MAX_CLIPBOARD_BYTES {
        return Err(ClipboardError::PayloadTooLarge {
            len: raw.len(),
            max: MAX_CLIPBOARD_BYTES,
        });
    }
    for ch in raw.chars() {
        if ch.is_control() || hogman_dag::is_forbidden_display_char(ch) {
            return Err(ClipboardError::ForbiddenChar {
                codepoint: ch as u32,
            });
        }
    }
    Ok(raw)
}

/// Validates `raw` and encodes it as an OSC 52 terminal escape sequence.
///
/// Uses ST (`\x1b\\`) termination: `\x1b]52;c;{base64}\x1b\\`.
/// When `in_tmux` is `true`, wraps the sequence in tmux DCS passthrough with every inner `\x1b`
/// double-escaped: `\x1bPtmux;\x1b\x1b]52;c;{base64}\x1b\x1b\\\x1b\\`.
pub fn encode_osc52_sequence(raw: &str, in_tmux: bool) -> Result<String, ClipboardError> {
    let payload = validate_clipboard_payload(raw)?;
    let b64 = Zeroizing::new(data_encoding::BASE64.encode(payload.as_bytes()));
    let osc52 = format!("\x1b]52;c;{}\x1b\\", b64.as_str());
    if in_tmux {
        let osc52 = Zeroizing::new(osc52);
        let escaped = Zeroizing::new(osc52.replace('\x1b', "\x1b\x1b"));
        Ok(format!("\x1bPtmux;{}\x1b\\", escaped.as_str()))
    } else {
        Ok(osc52)
    }
}

/// Selects the clipboard strategy from explicit environment flags.
pub fn detect_clipboard_strategy_from_env(
    is_macos: bool,
    term_program: Option<&str>,
    in_ssh: bool,
    in_tmux: bool,
) -> ClipboardStrategy {
    if is_macos && term_program == Some("Apple_Terminal") {
        if in_ssh {
            ClipboardStrategy::UnsupportedAppleTerminalSsh
        } else {
            ClipboardStrategy::LocalMacOsPbcopy
        }
    } else {
        ClipboardStrategy::Osc52 { in_tmux }
    }
}

fn env_var_non_empty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// Selects the clipboard strategy from explicit environment flags and configured mode.
pub fn detect_clipboard_strategy_from_env_with_mode(
    mode: Vt100ClipboardMode,
    is_macos: bool,
    term_program: Option<&str>,
    in_ssh: bool,
    in_tmux: bool,
) -> ClipboardStrategy {
    match mode {
        Vt100ClipboardMode::Off => ClipboardStrategy::Disabled,
        Vt100ClipboardMode::Osc52 => ClipboardStrategy::Osc52 { in_tmux },
        Vt100ClipboardMode::Auto => {
            detect_clipboard_strategy_from_env(is_macos, term_program, in_ssh, in_tmux)
        }
    }
}

/// Detects the active clipboard strategy from compile-time target OS, process environment, and
/// `vt100.json` clipboard preference.
pub fn detect_clipboard_strategy_for_mode(mode: Vt100ClipboardMode) -> ClipboardStrategy {
    let term_program = std::env::var("TERM_PROGRAM").ok();
    let in_ssh = env_var_non_empty("SSH_CONNECTION")
        || env_var_non_empty("SSH_TTY")
        || env_var_non_empty("SSH_CLIENT");
    let in_tmux = env_var_non_empty("TMUX");
    detect_clipboard_strategy_from_env_with_mode(
        mode,
        cfg!(target_os = "macos"),
        term_program.as_deref(),
        in_ssh,
        in_tmux,
    )
}

/// Detects the active clipboard strategy from compile-time target OS and process environment.
pub fn detect_clipboard_strategy() -> ClipboardStrategy {
    detect_clipboard_strategy_for_mode(Vt100ClipboardMode::Auto)
}

/// Writes an encoded OSC 52 sequence directly to `writer` and flushes it.
pub fn write_osc52<W: Write>(
    writer: &mut W,
    raw: &str,
    in_tmux: bool,
) -> Result<(), ClipboardError> {
    let seq = Zeroizing::new(encode_osc52_sequence(raw, in_tmux)?);
    writer.write_all(seq.as_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Copies a validated payload via local macOS `/usr/bin/pbcopy` with zero shell and a hard timeout.
#[cfg(target_os = "macos")]
pub async fn copy_via_local_pbcopy(raw: &str) -> Result<(), ClipboardError> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let payload = validate_clipboard_payload(raw)?;
    let buf = Zeroizing::new(payload.as_bytes().to_vec());

    let mut child = tokio::process::Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;

    let status = tokio::time::timeout(PBCOPY_TIMEOUT, async move {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("pbcopy stdin pipe unavailable"))?;
        stdin.write_all(&buf).await?;
        stdin.shutdown().await?;
        drop(stdin);
        drop(buf);
        child.wait().await
    })
    .await
    .map_err(|_| ClipboardError::PbcopyTimeout)??;

    if !status.success() {
        return Err(ClipboardError::PbcopyFailed(status));
    }
    Ok(())
}

/// Non-macOS stub: local `pbcopy` is unavailable outside macOS.
#[cfg(not(target_os = "macos"))]
pub async fn copy_via_local_pbcopy(raw: &str) -> Result<(), ClipboardError> {
    let _ = validate_clipboard_payload(raw)?;
    Err(ClipboardError::PbcopyUnsupported)
}

/// Copies `raw` to the operator's clipboard using [`detect_clipboard_strategy`].
pub async fn copy_to_clipboard<W: Write>(
    writer: &mut W,
    raw: &str,
) -> Result<ClipboardStrategy, ClipboardError> {
    copy_to_clipboard_with_mode(writer, raw, Vt100ClipboardMode::Auto).await
}

/// Copies `raw` to the operator's clipboard honoring `mode` from `vt100.json`.
pub async fn copy_to_clipboard_with_mode<W: Write>(
    writer: &mut W,
    raw: &str,
    mode: Vt100ClipboardMode,
) -> Result<ClipboardStrategy, ClipboardError> {
    let strategy = detect_clipboard_strategy_for_mode(mode);
    copy_to_clipboard_with_strategy(writer, raw, strategy).await
}

async fn copy_to_clipboard_with_strategy<W: Write>(
    writer: &mut W,
    raw: &str,
    strategy: ClipboardStrategy,
) -> Result<ClipboardStrategy, ClipboardError> {
    if matches!(strategy, ClipboardStrategy::Disabled) {
        return Err(ClipboardError::Disabled);
    }
    validate_clipboard_payload(raw)?;
    match strategy {
        ClipboardStrategy::Osc52 { in_tmux } => {
            write_osc52(writer, raw, in_tmux)?;
            Ok(strategy)
        }
        ClipboardStrategy::LocalMacOsPbcopy => {
            copy_via_local_pbcopy(raw).await?;
            Ok(strategy)
        }
        ClipboardStrategy::UnsupportedAppleTerminalSsh => {
            Err(ClipboardError::UnsupportedAppleTerminalSsh)
        }
        ClipboardStrategy::Disabled => Err(ClipboardError::Disabled),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FlushTrackingWriter {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl Write for FlushTrackingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn encode_osc52_plain_and_tmux_passthrough() {
        let payload = "https://photos--homepen.p.example.net";
        let expected_b64 = data_encoding::BASE64.encode(payload.as_bytes());

        let plain = encode_osc52_sequence(payload, false).expect("valid plain osc52");
        assert_eq!(plain, format!("\x1b]52;c;{expected_b64}\x1b\\"));

        let tmux = encode_osc52_sequence(payload, true).expect("valid tmux osc52");
        assert_eq!(
            tmux,
            format!("\x1bPtmux;\x1b\x1b]52;c;{expected_b64}\x1b\x1b\\\x1b\\")
        );

        // Verify every ESC inside the tmux DCS inner body is double-escaped.
        let inner = tmux
            .strip_prefix("\x1bPtmux;")
            .and_then(|s| s.strip_suffix("\x1b\\"))
            .expect("tmux DCS envelope");
        let bytes = inner.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                assert_eq!(
                    bytes.get(i + 1),
                    Some(&0x1b),
                    "unescaped ESC at inner offset {i}"
                );
                i += 2;
            } else {
                i += 1;
            }
        }
    }

    #[test]
    fn encode_osc52_accepts_utf8_and_exact_max_length() {
        let utf8 = "Högman share — ready";
        let seq = encode_osc52_sequence(utf8, false).expect("valid utf8 payload");
        let b64 = seq
            .strip_prefix("\x1b]52;c;")
            .and_then(|s| s.strip_suffix("\x1b\\"))
            .expect("osc52 envelope");
        let decoded = data_encoding::BASE64.decode(b64.as_bytes()).expect("b64");
        assert_eq!(decoded, utf8.as_bytes());

        let exact_max = "a".repeat(MAX_CLIPBOARD_BYTES);
        assert!(validate_clipboard_payload(&exact_max).is_ok());
        assert!(encode_osc52_sequence(&exact_max, false).is_ok());
    }

    #[test]
    fn validate_rejects_empty_oversized_controls_bidi_and_zwsp() {
        assert!(matches!(
            validate_clipboard_payload(""),
            Err(ClipboardError::EmptyPayload)
        ));

        let oversized = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert!(matches!(
            validate_clipboard_payload(&oversized),
            Err(ClipboardError::PayloadTooLarge {
                len,
                max: MAX_CLIPBOARD_BYTES
            }) if len == MAX_CLIPBOARD_BYTES + 1
        ));

        let forbidden_cases = [
            ("line1\nline2", '\n' as u32),
            ("cmd\r", '\r' as u32),
            ("raw\x1b[31m", '\x1b' as u32),
            ("tab\there", '\t' as u32),
            ("nul\0byte", 0x00),
            ("bell\x07", 0x07),
            ("del\x7f", 0x7F),
            ("c1\u{009B}31m", 0x009B),
            ("bidi\u{202E}spoof", 0x202E),
            ("isolate\u{2066}spoof", 0x2066),
            ("zwsp\u{200B}hidden", 0x200B),
            ("bom\u{FEFF}hidden", 0xFEFF),
        ];
        for (input, expected_cp) in forbidden_cases {
            let err = validate_clipboard_payload(input).expect_err("must reject forbidden payload");
            assert!(
                matches!(err, ClipboardError::ForbiddenChar { codepoint } if codepoint == expected_cp),
                "input={input:?} produced unexpected error: {err:?}"
            );
            assert!(encode_osc52_sequence(input, false).is_err());
            assert!(encode_osc52_sequence(input, true).is_err());
        }
    }

    #[test]
    fn strategy_matrix_covers_apple_terminal_ssh_modern_terminals_and_tmux() {
        // Apple_Terminal local -> LocalMacOsPbcopy (with or without tmux)
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("Apple_Terminal"), false, false),
            ClipboardStrategy::LocalMacOsPbcopy
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("Apple_Terminal"), false, true),
            ClipboardStrategy::LocalMacOsPbcopy
        );

        // Apple_Terminal over SSH -> NEVER remote pbcopy
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("Apple_Terminal"), true, false),
            ClipboardStrategy::UnsupportedAppleTerminalSsh
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("Apple_Terminal"), true, true),
            ClipboardStrategy::UnsupportedAppleTerminalSsh
        );

        // Modern macOS terminals (iTerm2 / Ghostty) local or SSH -> Osc52
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("iTerm.app"), false, false),
            ClipboardStrategy::Osc52 { in_tmux: false }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("iTerm.app"), true, false),
            ClipboardStrategy::Osc52 { in_tmux: false }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("ghostty"), false, false),
            ClipboardStrategy::Osc52 { in_tmux: false }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(true, Some("ghostty"), true, true),
            ClipboardStrategy::Osc52 { in_tmux: true }
        );

        // Linux local or SSH -> Osc52; $TMUX toggles passthrough
        assert_eq!(
            detect_clipboard_strategy_from_env(false, None, false, false),
            ClipboardStrategy::Osc52 { in_tmux: false }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(false, None, true, false),
            ClipboardStrategy::Osc52 { in_tmux: false }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(false, None, false, true),
            ClipboardStrategy::Osc52 { in_tmux: true }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env(false, None, true, true),
            ClipboardStrategy::Osc52 { in_tmux: true }
        );
    }

    #[test]
    fn write_osc52_flushes_and_refuses_invalid_payloads_without_writing() {
        let mut writer = FlushTrackingWriter::default();
        write_osc52(&mut writer, "abc", false).expect("write plain osc52");
        assert_eq!(writer.bytes, b"\x1b]52;c;YWJj\x1b\\");
        assert_eq!(writer.flushes, 1);

        let mut bad_writer = FlushTrackingWriter::default();
        assert!(write_osc52(&mut bad_writer, "bad\nline", false).is_err());
        assert!(bad_writer.bytes.is_empty());
        assert_eq!(bad_writer.flushes, 0);
    }

    #[tokio::test]
    async fn dispatch_handles_osc52_and_fails_closed_for_apple_terminal_ssh() {
        let mut writer = FlushTrackingWriter::default();
        let used = copy_to_clipboard_with_strategy(
            &mut writer,
            "https://wiki--homepen.p.example.net",
            ClipboardStrategy::Osc52 { in_tmux: true },
        )
        .await
        .expect("osc52 tmux dispatch");
        assert_eq!(used, ClipboardStrategy::Osc52 { in_tmux: true });
        assert!(writer.bytes.starts_with(b"\x1bPtmux;\x1b\x1b]52;c;"));
        assert_eq!(writer.flushes, 1);

        let mut ssh_writer = FlushTrackingWriter::default();
        let err = copy_to_clipboard_with_strategy(
            &mut ssh_writer,
            "https://wiki--homepen.p.example.net",
            ClipboardStrategy::UnsupportedAppleTerminalSsh,
        )
        .await
        .expect_err("apple terminal ssh must fail closed");
        assert!(matches!(err, ClipboardError::UnsupportedAppleTerminalSsh));
        assert!(ssh_writer.bytes.is_empty());
        assert_eq!(ssh_writer.flushes, 0);

        // Local pbcopy also rejects invalid payloads before spawning any subprocess.
        assert!(matches!(
            copy_via_local_pbcopy("paste\njack").await,
            Err(ClipboardError::ForbiddenChar { codepoint: 0x0A })
        ));

        // Configured `clipboard: "off"` fails closed without writing any bytes.
        let mut off_writer = FlushTrackingWriter::default();
        let off_err = copy_to_clipboard_with_mode(
            &mut off_writer,
            "https://wiki--homepen.p.example.net",
            Vt100ClipboardMode::Off,
        )
        .await
        .expect_err("clipboard=off must refuse copy");
        assert!(matches!(off_err, ClipboardError::Disabled));
        assert!(off_writer.bytes.is_empty());
        assert_eq!(off_writer.flushes, 0);

        // Configured `clipboard: "osc52"` forces OSC 52 even on Apple_Terminal + SSH.
        assert_eq!(
            detect_clipboard_strategy_from_env_with_mode(
                Vt100ClipboardMode::Osc52,
                true,
                Some("Apple_Terminal"),
                true,
                true
            ),
            ClipboardStrategy::Osc52 { in_tmux: true }
        );
        assert_eq!(
            detect_clipboard_strategy_from_env_with_mode(
                Vt100ClipboardMode::Off,
                false,
                None,
                false,
                false
            ),
            ClipboardStrategy::Disabled
        );
    }
}
