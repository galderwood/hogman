use std::fmt;
use std::future::Future;
use std::pin::Pin;
#[cfg(target_os = "macos")]
use std::time::Duration;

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

/// Parses raw macOS `defaults` / `scutil --proxy` text for iCloud Private Relay markers.
pub fn parse_macos_private_relay_output(
    nsp_defaults_out: &str,
    scutil_proxy_out: &str,
) -> PrivateRelayObservation {
    let lower_nsp = nsp_defaults_out.to_ascii_lowercase();
    let lower_scutil = scutil_proxy_out.to_ascii_lowercase();

    let nsp_enabled = lower_nsp.contains("privacyproxyenabled = 1")
        || lower_nsp.contains("icloudprivaterelay = 1")
        || lower_nsp.contains("userenabled = 1")
        || lower_nsp.contains("mask.icloud.com");
    let scutil_privacy_proxy = lower_scutil.contains("mask.icloud.com")
        || lower_scutil.contains("mask-h2.icloud.com")
        || lower_scutil.contains("privacyproxyenabled : 1");

    if nsp_enabled || scutil_privacy_proxy {
        PrivateRelayObservation::Active {
            detail: "macOS iCloud Private Relay / Safari privacy proxy is enabled".to_string(),
        }
    } else if !nsp_defaults_out.is_empty() || !scutil_proxy_out.is_empty() {
        PrivateRelayObservation::Inactive
    } else {
        PrivateRelayObservation::Indeterminate {
            detail: "could not inspect macOS networkserviceproxy or scutil --proxy".to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
async fn probe_macos_icloud_private_relay() -> PrivateRelayObservation {
    let nsp_out = run_short_command("defaults", &["read", "com.apple.networkserviceproxy"]).await;
    let scutil_out = run_short_command("scutil", &["--proxy"]).await;
    parse_macos_private_relay_output(&nsp_out, &scutil_out)
}

#[cfg(target_os = "macos")]
async fn run_short_command(program: &str, args: &[&str]) -> String {
    let fut = tokio::process::Command::new(program).args(args).output();
    match tokio::time::timeout(Duration::from_secs(2), fut).await {
        Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    }
}
