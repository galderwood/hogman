use std::fmt;
use std::future::Future;
use std::pin::Pin;
#[cfg(target_os = "macos")]
use std::time::Duration;

/// Maximum stdout bytes read from a macOS Private Relay probe subprocess (`256 KiB`).
#[cfg(target_os = "macos")]
const MAX_PROBE_OUTPUT_BYTES: u64 = 256 * 1024;

/// Bounded subprocess capture outcome distinguishing complete output, output exceeding
/// `MAX_PROBE_OUTPUT_BYTES`, and subprocess/exit failures (`TR-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutput {
    Complete(String),
    Truncated,
    Failed,
}

/// Observation returned by [`PrivateRelayProbe`] for macOS Safari iCloud Private Relay detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateRelayObservation {
    NotApplicable,
    Inactive,
    Active { detail: String },
    Indeterminate { detail: String },
}

/// Pluggable probe detecting Safari / iCloud Private Relay conflicts on macOS.
pub trait PrivateRelayProbe: fmt::Debug + Send + Sync + 'static {
    fn probe(&self) -> Pin<Box<dyn Future<Output = PrivateRelayObservation> + Send + '_>>;
}

/// Default OS probe checking macOS `scutil --proxy` and `com.apple.networkserviceproxy`
/// for active iCloud Private Relay / Safari privacy proxy indicators.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemPrivateRelayProbe;

impl PrivateRelayProbe for SystemPrivateRelayProbe {
    fn probe(&self) -> Pin<Box<dyn Future<Output = PrivateRelayObservation> + Send + '_>> {
        Box::pin(async move {
            #[cfg(not(target_os = "macos"))]
            {
                PrivateRelayObservation::NotApplicable
            }

            #[cfg(target_os = "macos")]
            {
                probe_macos_icloud_private_relay().await
            }
        })
    }
}

/// Inspects a parsed JSON `com.apple.networkserviceproxy` plist value for explicit Private Relay
/// enabled flags, ignoring cached disabled dictionaries or endpoint strings (`RX-14`).
fn json_value_has_enabled_private_relay(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower_k = k.to_ascii_lowercase();
                if matches!(
                    lower_k.as_str(),
                    "privacyproxyenabled" | "icloudprivaterelay" | "userenabled"
                ) {
                    let enabled = match v {
                        serde_json::Value::Bool(b) => *b,
                        serde_json::Value::Number(n) => n.as_i64() == Some(1),
                        serde_json::Value::String(s) => {
                            let t = s.trim();
                            t == "1" || t.eq_ignore_ascii_case("true")
                        }
                        _ => false,
                    };
                    if enabled {
                        return true;
                    }
                }
                if json_value_has_enabled_private_relay(v) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(items) => items.iter().any(json_value_has_enabled_private_relay),
        _ => false,
    }
}

/// Inspects `com.apple.networkserviceproxy` output (either JSON from `plutil -convert json` or
/// OpenStep ASCII plist text from `defaults read`) for explicit enabled flags (`RX-14`).
///
/// Intentionally does NOT match raw `mask.icloud.com` substrings inside cached plist dictionaries
/// because macOS retains cached endpoint dictionaries even when iCloud Private Relay is disabled.
fn is_nsp_private_relay_enabled(nsp_out: &str) -> bool {
    let trimmed = nsp_out.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{')
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        return json_value_has_enabled_private_relay(&json);
    }

    for line in trimmed.lines() {
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "privacyproxyenabled" | "icloudprivaterelay" | "userenabled"
        ) {
            let val = rhs
                .trim()
                .trim_end_matches(';')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if val == "1" || val.eq_ignore_ascii_case("true") {
                return true;
            }
        }
    }
    false
}

fn is_scutil_privacy_proxy_active(scutil_out: &str) -> bool {
    let lower_scutil = scutil_out.to_ascii_lowercase();
    lower_scutil.contains("mask.icloud.com")
        || lower_scutil.contains("mask-h2.icloud.com")
        || lower_scutil.contains("privacyproxyenabled : 1")
}

/// Combines bounded [`ProbeOutput`] results from `com.apple.networkserviceproxy` and
/// `scutil --proxy` into a fail-closed [`PrivateRelayObservation`] (`RX-14`, `TR-06`).
///
/// If either probe positively detects Private Relay, returns [`PrivateRelayObservation::Active`].
/// Otherwise, if the `defaults` probe was [`ProbeOutput::Truncated`] or [`ProbeOutput::Failed`]
/// (or `scutil` was [`ProbeOutput::Truncated`]), returns [`PrivateRelayObservation::Indeterminate`]
/// rather than falsely reporting [`PrivateRelayObservation::Inactive`].
pub fn parse_macos_private_relay_probe_outputs(
    nsp: &ProbeOutput,
    scutil: &ProbeOutput,
) -> PrivateRelayObservation {
    let nsp_enabled = match nsp {
        ProbeOutput::Complete(text) => is_nsp_private_relay_enabled(text),
        ProbeOutput::Truncated | ProbeOutput::Failed => false,
    };
    let scutil_active = match scutil {
        ProbeOutput::Complete(text) => is_scutil_privacy_proxy_active(text),
        ProbeOutput::Truncated | ProbeOutput::Failed => false,
    };

    if nsp_enabled || scutil_active {
        return PrivateRelayObservation::Active {
            detail: "macOS iCloud Private Relay / Safari privacy proxy is enabled".to_string(),
        };
    }

    if matches!(nsp, ProbeOutput::Truncated) || matches!(scutil, ProbeOutput::Truncated) {
        return PrivateRelayObservation::Indeterminate {
            detail: "macOS networkserviceproxy or scutil --proxy output exceeded probe size cap (truncated)".to_string(),
        };
    }

    if matches!(nsp, ProbeOutput::Failed) {
        return PrivateRelayObservation::Indeterminate {
            detail: "could not inspect macOS com.apple.networkserviceproxy preferences".to_string(),
        };
    }

    match (nsp, scutil) {
        (ProbeOutput::Complete(n), ProbeOutput::Complete(s))
            if n.trim().is_empty() && s.trim().is_empty() =>
        {
            PrivateRelayObservation::Indeterminate {
                detail: "could not inspect macOS networkserviceproxy or scutil --proxy".to_string(),
            }
        }
        (ProbeOutput::Complete(_), ProbeOutput::Complete(_) | ProbeOutput::Failed) => {
            PrivateRelayObservation::Inactive
        }
        _ => PrivateRelayObservation::Indeterminate {
            detail: "could not inspect macOS networkserviceproxy or scutil --proxy".to_string(),
        },
    }
}

/// Parses raw macOS `defaults` / `scutil --proxy` text for iCloud Private Relay markers.
pub fn parse_macos_private_relay_output(
    nsp_defaults_out: &str,
    scutil_proxy_out: &str,
) -> PrivateRelayObservation {
    let nsp = if nsp_defaults_out.is_empty() {
        ProbeOutput::Failed
    } else {
        ProbeOutput::Complete(nsp_defaults_out.to_owned())
    };
    let scutil = if scutil_proxy_out.is_empty() {
        ProbeOutput::Failed
    } else {
        ProbeOutput::Complete(scutil_proxy_out.to_owned())
    };
    parse_macos_private_relay_probe_outputs(&nsp, &scutil)
}

#[cfg(target_os = "macos")]
async fn probe_macos_icloud_private_relay() -> PrivateRelayObservation {
    let nsp_out = probe_macos_nsp_json().await;
    let scutil_out = run_short_command("scutil", &["--proxy"]).await;
    parse_macos_private_relay_probe_outputs(&nsp_out, &scutil_out)
}

#[cfg(target_os = "macos")]
enum RawProbeBytes {
    Complete(Vec<u8>),
    Truncated,
    Failed,
}

#[cfg(target_os = "macos")]
async fn run_short_command_bytes(
    program: &str,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> RawProbeBytes {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fut = async {
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(args)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let Ok(mut child) = cmd.spawn() else {
            return RawProbeBytes::Failed;
        };
        if let Some(input) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            if stdin.write_all(input).await.is_err() {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return RawProbeBytes::Failed;
            }
            drop(stdin);
        }
        let Some(stdout) = child.stdout.take() else {
            return RawProbeBytes::Failed;
        };
        let mut limited = stdout.take(MAX_PROBE_OUTPUT_BYTES + 1);
        let mut buf = Vec::new();
        let read_res = limited.read_to_end(&mut buf).await;
        // Close our read end before awaiting child exit so an oversized writer cannot block.
        drop(limited);
        if buf.len() as u64 > MAX_PROBE_OUTPUT_BYTES {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return RawProbeBytes::Truncated;
        }
        let Ok(status) = child.wait().await else {
            return RawProbeBytes::Failed;
        };
        if read_res.is_ok() && status.success() {
            RawProbeBytes::Complete(buf)
        } else {
            RawProbeBytes::Failed
        }
    };
    match tokio::time::timeout(Duration::from_secs(2), fut).await {
        Ok(res) => res,
        Err(_) => RawProbeBytes::Failed,
    }
}

#[cfg(target_os = "macos")]
async fn run_short_command(program: &str, args: &[&str]) -> ProbeOutput {
    match run_short_command_bytes(program, args, None).await {
        RawProbeBytes::Complete(buf) => {
            ProbeOutput::Complete(String::from_utf8_lossy(&buf).into_owned())
        }
        RawProbeBytes::Truncated => ProbeOutput::Truncated,
        RawProbeBytes::Failed => ProbeOutput::Failed,
    }
}

#[cfg(target_os = "macos")]
async fn probe_macos_nsp_json() -> ProbeOutput {
    let exported = match run_short_command_bytes(
        "defaults",
        &["export", "com.apple.networkserviceproxy", "-"],
        None,
    )
    .await
    {
        RawProbeBytes::Complete(buf) => buf,
        RawProbeBytes::Truncated => return ProbeOutput::Truncated,
        RawProbeBytes::Failed => return ProbeOutput::Failed,
    };
    match run_short_command_bytes(
        "plutil",
        &["-convert", "json", "-o", "-", "-"],
        Some(&exported),
    )
    .await
    {
        RawProbeBytes::Complete(buf) => {
            ProbeOutput::Complete(String::from_utf8_lossy(&buf).into_owned())
        }
        RawProbeBytes::Truncated => ProbeOutput::Truncated,
        RawProbeBytes::Failed => ProbeOutput::Failed,
    }
}
