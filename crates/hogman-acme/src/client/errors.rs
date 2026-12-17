use instant_acme::Problem;

use crate::AcmeError;

/// Returns `true` **strictly** when a primary CA error justifies failing over from
/// Let's Encrypt to Google Trust Services:
/// - HTTP `429` CA rate limits (excluding duplicate-cert & too-many-failed-auth limits)
/// - HTTP `5xx` CA server errors
/// - CA transport/timeout/outage errors
///
/// Returns `false` for ALL DNS errors, invalid FQDNs / R-LDH, malformed/rejected
/// identifiers, CAA, unauthorized/client auth errors, single-SAN violations, and storage errors.
pub fn should_failover_to_fallback(err: &AcmeError) -> bool {
    matches!(err, AcmeError::CaUnavailable { .. })
}

/// Classifies an RFC 7807 ACME `Problem` into either `CaUnavailable` (failover-eligible)
/// or `AcmeProblem` (never fail over).
pub fn classify_acme_problem(problem: Problem) -> AcmeError {
    if is_duplicate_cert_rate_limit(&problem) || is_too_many_failed_auth(&problem) {
        return AcmeError::AcmeProblem {
            status: problem.status,
            problem_type: problem.r#type.clone(),
            detail: problem.to_string(),
        };
    }

    if is_non_failover_problem(&problem) {
        return AcmeError::AcmeProblem {
            status: problem.status,
            problem_type: problem.r#type.clone(),
            detail: problem.to_string(),
        };
    }

    let is_rate_limited = problem.status == Some(429)
        || problem
            .r#type
            .as_deref()
            .is_some_and(|t| t.ends_with(":rateLimited"))
        || problem
            .subproblems
            .iter()
            .any(|s| s.r#type.as_deref().is_some_and(|t| t.ends_with(":rateLimited")));

    let is_server_error = problem.status.is_some_and(|s| s >= 500)
        || problem
            .r#type
            .as_deref()
            .is_some_and(|t| t.ends_with(":serverInternal"));

    if is_rate_limited || is_server_error {
        return AcmeError::CaUnavailable {
            status: problem.status,
            retry_after_unix: None,
            message: problem.to_string(),
        };
    }

    AcmeError::AcmeProblem {
        status: problem.status,
        problem_type: problem.r#type.clone(),
        detail: problem.to_string(),
    }
}

pub(super) fn classify_instant_acme_error(err: instant_acme::Error) -> AcmeError {
    match err {
        instant_acme::Error::Api(problem) => classify_acme_problem(problem),
        instant_acme::Error::Timeout(_) => AcmeError::CaUnavailable {
            status: None,
            retry_after_unix: None,
            message: "timed out waiting for ACME CA response".into(),
        },
        instant_acme::Error::Hyper(e) => AcmeError::CaUnavailable {
            status: None,
            retry_after_unix: None,
            message: format!("ACME transport error: {e}"),
        },
        instant_acme::Error::Str("error response from newNonce resource") => {
            AcmeError::CaUnavailable {
                status: None,
                retry_after_unix: None,
                message: "ACME CA newNonce resource unavailable".into(),
            }
        }
        instant_acme::Error::Other(e) => {
            let msg = e.to_string();
            if msg.contains("replaces field mismatch") {
                AcmeError::Protocol(msg)
            } else {
                AcmeError::CaUnavailable {
                    status: None,
                    retry_after_unix: None,
                    message: format!("ACME CA transport/outage error: {msg}"),
                }
            }
        }
        other => AcmeError::Protocol(other.to_string()),
    }
}

fn is_duplicate_cert_rate_limit(problem: &Problem) -> bool {
    let check = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("exact set of identifiers") || low.contains("exact set of domains")
    };
    problem.detail.as_deref().is_some_and(check)
        || problem
            .subproblems
            .iter()
            .any(|s| s.detail.as_deref().is_some_and(check))
}

fn is_too_many_failed_auth(problem: &Problem) -> bool {
    let check = |s: &str| s.to_ascii_lowercase().contains("too many failed authorizations");
    problem.detail.as_deref().is_some_and(check)
        || problem
            .subproblems
            .iter()
            .any(|s| s.detail.as_deref().is_some_and(check))
}

fn is_non_failover_problem(problem: &Problem) -> bool {
    const NON_FAILOVER_TYPES: &[&str] = &[
        ":dns",
        ":caa",
        ":malformed",
        ":rejectedIdentifier",
        ":unauthorized",
        ":incorrectResponse",
        ":badCSR",
        ":accountDoesNotExist",
        ":badPublicKey",
        ":invalidContact",
        ":unsupportedContact",
        ":unsupportedIdentifier",
        ":externalAccountRequired",
        ":userActionRequired",
        ":alreadyReplaced",
        ":alreadyRevoked",
        ":badSignatureAlgorithm",
        ":badRevocationReason",
        ":orderNotReady",
    ];
    let matches_type = |t: &str| NON_FAILOVER_TYPES.iter().any(|suffix| t.ends_with(suffix));
    problem.r#type.as_deref().is_some_and(matches_type)
        || problem
            .subproblems
            .iter()
            .any(|s| s.r#type.as_deref().is_some_and(matches_type))
}
