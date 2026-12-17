use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hogman_dag::{AuthorityState, CanonicalCbor, CheckpointBlob, EntryHash, LogOp, SignedLogEntry};
use serde::Deserialize;

use super::persistence::{
    build_persisted_authority_log, load_authority_log_from_file_with_pin,
    reconstruct_authority_state_with_pin, save_authority_log_atomic,
};
use super::pin::{
    AUTHORITY_PIN_VERSION, AuthorityPinRecord, load_authority_pin_file, save_authority_pin_atomic,
    verify_pin_matches_genesis, verify_state_against_pin,
};
use super::registry_watch::{DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT, fetch_checkpoint_blob_with_sk};
use super::sse::{attach_registry_auth_headers, normalized_url_authority};
use crate::config::HostdConfig;
use crate::sidecar::load_ca_bundle;
use crate::{HostdError, Result};

/// Maximum response body size accepted from a single `GET /v2/pens/{group_id}/entries` page
/// (8 MiB, matching `hogman-registry` `MAX_ENTRY_BODY_BYTES`). Oversized responses fail closed.
pub(super) const MAX_REGISTRY_ENTRIES_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of paginated `/entries` pages fetched in a single sync (infinite-loop guard).
pub(super) const MAX_REGISTRY_ENTRIES_PAGES: usize = 10_000;

/// Cumulative HTTP payload byte cap across all pages during a single bootstrap or catch-up refetch
/// (`32 MiB`). Prevents unbounded memory accumulation across paginated responses.
pub const MAX_TOTAL_BOOTSTRAP_BYTES: usize = 32 * 1024 * 1024;

/// Cumulative entry count cap across all pages during a single bootstrap or catch-up refetch.
pub const MAX_TOTAL_BOOTSTRAP_ENTRIES: usize = 100_000;

#[derive(Debug, Deserialize)]
pub(super) struct RegistryEntriesResponse {
    pub(super) entries: Vec<RegistryFetchedEntry>,
    #[serde(default)]
    pub(super) has_more: bool,
    #[serde(default)]
    pub(super) next_since_seq: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct RegistryFetchedEntry {
    pub(super) seq: u64,
    pub(super) entry_cbor_hex: String,
    #[serde(default)]
    pub(super) checkpoint_blob_cbor_hex: Option<String>,
}

pub(super) async fn read_bounded_http_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        HostdError::Upstream(format!("failed reading registry response chunk: {err}"))
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HostdError::Protocol(format!(
                "registry HTTP response exceeded maximum {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(super) struct SyncBudget {
    pub(super) max_entries: usize,
    pub(super) max_bytes: usize,
    pub(super) total_entries: usize,
    pub(super) total_bytes: usize,
    pub(super) label: &'static str,
}

impl SyncBudget {
    pub(super) const fn new(max_entries: usize, max_bytes: usize, label: &'static str) -> Self {
        Self {
            max_entries,
            max_bytes,
            total_entries: 0,
            total_bytes: 0,
            label,
        }
    }

    pub(super) const fn remaining_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.total_bytes)
    }

    pub(super) fn record_bytes(&mut self, added: usize) -> Result<()> {
        self.total_bytes = self.total_bytes.checked_add(added).ok_or_else(|| {
            HostdError::Protocol(format!(
                "{} exceeded cumulative {} byte limit",
                self.label, self.max_bytes
            ))
        })?;
        if self.total_bytes > self.max_bytes {
            return Err(HostdError::Protocol(format!(
                "{} exceeded cumulative {} byte limit",
                self.label, self.max_bytes
            )));
        }
        Ok(())
    }

    pub(super) fn record_entries(&mut self, added: usize) -> Result<()> {
        self.total_entries = self.total_entries.checked_add(added).ok_or_else(|| {
            HostdError::Protocol(format!(
                "{} exceeded cumulative {} entry limit",
                self.label, self.max_entries
            ))
        })?;
        if self.total_entries > self.max_entries {
            return Err(HostdError::Protocol(format!(
                "{} exceeded cumulative {} entry limit",
                self.label, self.max_entries
            )));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch_entries_page_bounded(
    host_sk: Option<&hogman_dag::Ed25519SecretKey>,
    registry_url: &url::Url,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    cursor: u64,
    limit: usize,
    budget: &mut SyncBudget,
) -> Result<RegistryEntriesResponse> {
    let path_and_query = format!("/v2/pens/{group_hex}/entries?since_seq={cursor}&limit={limit}");
    let url = format!(
        "{}{path_and_query}",
        registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client.get(&url),
        host_sk,
        authority,
        "GET",
        &path_and_query,
        &[],
    );
    let resp = req
        .send()
        .await
        .map_err(|err| HostdError::Upstream(format!("{} /entries fetch failed: {err}", budget.label)))?;
    if !resp.status().is_success() {
        return Err(HostdError::Upstream(format!(
            "{} /entries returned HTTP {}",
            budget.label,
            resp.status()
        )));
    }
    let remaining_bytes = budget.remaining_bytes();
    let page_cap = MAX_REGISTRY_ENTRIES_RESPONSE_BYTES.min(remaining_bytes);
    let body = read_bounded_http_body(resp, page_cap)
        .await
        .map_err(|err| match err {
            HostdError::Protocol(_) if remaining_bytes < MAX_REGISTRY_ENTRIES_RESPONSE_BYTES => {
                HostdError::Protocol(format!(
                    "{} exceeded cumulative {} byte limit",
                    budget.label, budget.max_bytes
                ))
            }
            other => other,
        })?;
    budget.record_bytes(body.len())?;

    let mut parsed: RegistryEntriesResponse = serde_json::from_slice(&body).map_err(|err| {
        HostdError::Protocol(format!("invalid registry /entries JSON response: {err}"))
    })?;
    parsed.entries.sort_by_key(|e| e.seq);
    budget.record_entries(parsed.entries.len())?;
    Ok(parsed)
}

pub(super) fn advance_pagination_cursor(
    label: &str,
    cursor: u64,
    page_idx: usize,
    max_page_seq: Option<u64>,
    next_since_seq: u64,
) -> Result<u64> {
    let Some(page_max) = max_page_seq else {
        return Err(HostdError::Protocol(format!(
            "{label} /entries returned empty page with has_more=true at cursor {cursor}"
        )));
    };
    let next_cursor = if next_since_seq > cursor {
        next_since_seq
    } else if page_max > cursor {
        page_max
    } else {
        return Err(HostdError::Protocol(format!(
            "{label} /entries pagination cursor stalled at {cursor} with has_more=true"
        )));
    };
    if page_idx + 1 >= MAX_REGISTRY_ENTRIES_PAGES {
        return Err(HostdError::Protocol(format!(
            "{label} /entries pagination exceeded maximum {MAX_REGISTRY_ENTRIES_PAGES} pages"
        )));
    }
    Ok(next_cursor)
}

pub(super) fn decode_verified_inline_checkpoint_blob(
    seq: u64,
    expected_hash: &EntryHash,
    bhex: &str,
) -> Result<CheckpointBlob> {
    let raw_blob = hex::decode(bhex).map_err(|err| {
        HostdError::Protocol(format!("invalid checkpoint_blob_cbor_hex at seq {seq}: {err}"))
    })?;
    let blob = CheckpointBlob::from_canonical_cbor(&raw_blob)?;
    let actual_hash = blob.blob_hash()?;
    if actual_hash != *expected_hash {
        return Err(HostdError::Protocol(format!(
            "inline checkpoint blob hash mismatch at seq {seq}: expected {}, got {}",
            expected_hash.to_hex(),
            actual_hash.to_hex()
        )));
    }
    Ok(blob)
}

/// Cold-start pinned Layer-0 authority log bootstrap from `hogman-registry`.
///
/// Uses `host_sk` from [`HostdConfig::load_host_secret_key`], signs 7-line Ed25519
/// request-proof headers, fetches paginated `GET /v2/pens/{group_id}/entries?since_seq=0`,
/// enforces cumulative byte and entry caps across pages, verifies each entry's Ed25519
/// signature strictly before queueing or fetching checkpoints, fetches only the single
/// highest-seq verified checkpoint blob (verifying its hash fail-closed), reconstructs
/// state fail-closed against `(pinned_genesis_hash, pinned_pk_owner, cfg.min_owner_epoch)`,
/// and atomically writes the `0600` persisted authority log to `log_path`.
pub async fn bootstrap_authority_log_from_registry(
    cfg: &HostdConfig,
    log_path: &Path,
) -> Result<(AuthorityState, u64)> {
    bootstrap_authority_log_from_registry_with_limit(
        cfg,
        log_path,
        DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT,
    )
    .await
}

/// Same as [`bootstrap_authority_log_from_registry`] with an explicit per-page `limit` (`1..=500`).
pub async fn bootstrap_authority_log_from_registry_with_limit(
    cfg: &HostdConfig,
    log_path: &Path,
    page_limit: usize,
) -> Result<(AuthorityState, u64)> {
    bootstrap_authority_log_from_registry_with_caps(
        cfg,
        log_path,
        page_limit,
        MAX_TOTAL_BOOTSTRAP_ENTRIES,
        MAX_TOTAL_BOOTSTRAP_BYTES,
    )
    .await
}

pub(super) async fn bootstrap_authority_log_from_registry_with_caps(
    cfg: &HostdConfig,
    log_path: &Path,
    page_limit: usize,
    max_total_entries: usize,
    max_total_bytes: usize,
) -> Result<(AuthorityState, u64)> {
    let (expected_genesis_hash, expected_pk_owner) = cfg.pinned_genesis()?;
    if cfg.min_owner_epoch < 1 {
        return Err(HostdError::Config(
            "min_owner_epoch must be >= 1".to_owned(),
        ));
    }

    let existing_pin = load_authority_pin_file(log_path)?;
    if let Some(ref pin) = existing_pin {
        verify_pin_matches_genesis(pin, cfg.group_id, &expected_genesis_hash, &expected_pk_owner)?;
    }
    let effective_min_owner_epoch = existing_pin
        .as_ref()
        .map_or(cfg.min_owner_epoch, |pin| {
            cfg.min_owner_epoch.max(pin.min_owner_epoch)
        });

    let Some(mut watch_cfg) = cfg.registry_watch.clone() else {
        return Err(HostdError::Config(
            "registry_watch must be configured for cold-start authority log bootstrap".to_owned(),
        ));
    };
    if cfg.allow_insecure_http {
        watch_cfg.allow_insecure_http = true;
    }
    watch_cfg.validate(cfg.allow_insecure_http)?;

    let host_sk = cfg.load_host_secret_key()?;
    let authority = normalized_url_authority(&watch_cfg.registry_url)?;
    let group_hex = cfg.group_id.to_hex();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ca_report = load_ca_bundle(&cfg.ca_bundle, None, now_unix)?;

    let mut client_builder = reqwest::Client::builder()
        .https_only(!watch_cfg.allow_insecure_http)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    for cert in &ca_report.loaded_pem_certs {
        let req_cert = reqwest::Certificate::from_der(cert.as_ref()).map_err(|err| {
            HostdError::Tls(format!(
                "failed to parse CA bundle certificate DER for registry bootstrap client: {err}"
            ))
        })?;
        client_builder = client_builder.add_root_certificate(req_cert);
    }
    let http_client = client_builder.build().map_err(|err| {
        HostdError::Tls(format!(
            "failed to build registry bootstrap HTTP client: {err}"
        ))
    })?;

    let limit = page_limit.clamp(1, 500);
    let mut cursor = 0u64;
    let mut budget = SyncBudget::new(max_total_entries, max_total_bytes, "registry bootstrap");
    let mut entries_by_seq: BTreeMap<u64, SignedLogEntry> = BTreeMap::new();
    let mut latest_checkpoint: Option<(u64, EntryHash, Option<CheckpointBlob>)> = None;

    for page_idx in 0..MAX_REGISTRY_ENTRIES_PAGES {
        let parsed = fetch_entries_page_bounded(
            Some(&host_sk),
            &watch_cfg.registry_url,
            &http_client,
            &group_hex,
            &authority,
            cursor,
            limit,
            &mut budget,
        )
        .await?;

        let max_page_seq = parsed.entries.last().map(|e| e.seq);
        for item in parsed.entries {
            let raw_entry = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                HostdError::Protocol(format!(
                    "invalid entry_cbor_hex at seq {}: {err}",
                    item.seq
                ))
            })?;
            let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
            entry.verify_signatures_strict()?;
            if entry.body.seq != item.seq {
                return Err(HostdError::Protocol(format!(
                    "registry bootstrap seq mismatch: envelope {} != entry {}",
                    item.seq, entry.body.seq
                )));
            }
            if entry.body.group_id != cfg.group_id {
                return Err(HostdError::Forbidden(
                    "bootstrapped Layer-0 entry group_id does not match hostd config".to_owned(),
                ));
            }
            if entry.body.seq == 1 {
                let candidate = AuthorityState::from_genesis(entry.clone())?;
                if candidate.group_id() != cfg.group_id {
                    return Err(HostdError::Forbidden(
                        "bootstrapped Genesis group_id does not match hostd config".to_owned(),
                    ));
                }
                candidate.verify_genesis_and_epoch_pin(
                    &expected_genesis_hash,
                    &expected_pk_owner,
                    1,
                )?;
            }

            if let Some(existing) = entries_by_seq.get(&entry.body.seq) {
                if existing != &entry {
                    return Err(HostdError::Protocol(format!(
                        "conflicting duplicate entry at seq {} during registry bootstrap",
                        entry.body.seq
                    )));
                }
                continue;
            }

            if let LogOp::EmitCheckpoint(ref cp_op) = entry.body.op {
                let inline_blob = match item.checkpoint_blob_cbor_hex.as_deref() {
                    Some(bhex) => Some(decode_verified_inline_checkpoint_blob(
                        entry.body.seq,
                        &cp_op.checkpoint_blob_hash,
                        bhex,
                    )?),
                    None => None,
                };
                if latest_checkpoint
                    .as_ref()
                    .is_none_or(|(best_seq, _, _)| entry.body.seq >= *best_seq)
                {
                    latest_checkpoint =
                        Some((entry.body.seq, cp_op.checkpoint_blob_hash, inline_blob));
                }
            }

            entries_by_seq.insert(entry.body.seq, entry);
        }

        if !parsed.has_more {
            break;
        }
        cursor = advance_pagination_cursor(
            budget.label,
            cursor,
            page_idx,
            max_page_seq,
            parsed.next_since_seq,
        )?;
    }

    if !entries_by_seq.contains_key(&1) {
        return Err(HostdError::Protocol(
            "registry bootstrap returned no Genesis entry (seq = 1)".to_owned(),
        ));
    }

    let mut checkpoints: BTreeMap<u64, CheckpointBlob> = BTreeMap::new();
    if let Some((cp_seq, cp_hash, inline_blob)) = latest_checkpoint {
        let blob = match inline_blob {
            Some(b) => b,
            None => {
                let remaining_bytes = budget.remaining_bytes();
                if remaining_bytes == 0 {
                    return Err(HostdError::Protocol(format!(
                        "registry bootstrap exceeded cumulative {max_total_bytes} byte limit"
                    )));
                }
                let (blob, blob_len) = fetch_checkpoint_blob_with_sk(
                    Some(&host_sk),
                    &watch_cfg,
                    &http_client,
                    &group_hex,
                    &authority,
                    &cp_hash,
                    remaining_bytes,
                )
                .await?;
                budget.record_bytes(blob_len)?;
                blob
            }
        };
        checkpoints.insert(cp_seq, blob);
    }

    let decoded_entries: Vec<SignedLogEntry> = entries_by_seq.into_values().collect();
    let state = reconstruct_authority_state_with_pin(
        decoded_entries,
        &checkpoints,
        &expected_genesis_hash,
        &expected_pk_owner,
        effective_min_owner_epoch,
        "registry bootstrap",
    )?;
    if state.group_id() != cfg.group_id {
        return Err(HostdError::Forbidden(
            "bootstrapped authority state group_id does not match hostd config".to_owned(),
        ));
    }
    if let Some(ref pin) = existing_pin {
        verify_state_against_pin(&state, pin)?;
    }

    let observed_min_owner_epoch = effective_min_owner_epoch.max(state.owner_epoch());
    let persisted = build_persisted_authority_log(&state, &checkpoints, observed_min_owner_epoch)?;
    let target_path = log_path.to_path_buf();
    tokio::task::spawn_blocking(move || save_authority_log_atomic(&target_path, &persisted))
        .await
        .map_err(|err| HostdError::Io(std::io::Error::other(err)))??;

    Ok((state, observed_min_owner_epoch))
}

/// Loads the persisted Layer-0 authority log or performs a guarded cold-start bootstrap from
/// `hogman-registry`, strictly enforcing the sibling companion pin file (`<log>.pin.json`)
/// and requiring explicit `rebootstrap = true` (`--rebootstrap`) if the log file was deleted
/// while a companion pin exists (`#4388`).
pub async fn load_or_bootstrap_authority_state(
    cfg: &mut HostdConfig,
    log_path: &Path,
    rebootstrap: bool,
) -> Result<(AuthorityState, u64)> {
    let (expected_genesis_hash, expected_pk_owner) = cfg.pinned_genesis()?;
    let existing_pin = load_authority_pin_file(log_path)?;
    if let Some(ref pin) = existing_pin {
        verify_pin_matches_genesis(pin, cfg.group_id, &expected_genesis_hash, &expected_pk_owner)?;
        cfg.min_owner_epoch = cfg.min_owner_epoch.max(pin.min_owner_epoch);
    }

    let log_exists = match std::fs::symlink_metadata(log_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HostdError::Config(format!(
                    "authority log path {} must not be a symlink",
                    log_path.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(HostdError::Io(err)),
    };

    let (authority_state, observed_min_owner_epoch) = if log_exists {
        let (state, _, min_epoch) = load_authority_log_from_file_with_pin(
            log_path,
            &expected_genesis_hash,
            &expected_pk_owner,
            cfg.min_owner_epoch,
        )?;
        if state.group_id() != cfg.group_id {
            return Err(HostdError::Forbidden(
                "loaded authority log group_id does not match hostd config".to_owned(),
            ));
        }
        if let Some(ref pin) = existing_pin {
            verify_state_against_pin(&state, pin)?;
        } else {
            let backfill_pin = AuthorityPinRecord {
                version: AUTHORITY_PIN_VERSION,
                group_id: state.group_id(),
                pinned_genesis_hash: state.genesis_hash(),
                pinned_pk_owner: state.genesis_pk_owner(),
                min_owner_epoch: min_epoch.max(state.owner_epoch()).max(1),
                head_seq: state.head_seq(),
                head_hash: state.head_hash(),
                head_is_checkpoint: state.last_checkpoint_seq() == Some(state.head_seq()),
                prefix_chain_hash: Some(state.prefix_chain_hash()),
            };
            let target_path = log_path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                save_authority_pin_atomic(&target_path, &backfill_pin)
            })
            .await
            .map_err(|err| HostdError::Io(std::io::Error::other(err)))??;
        }
        (state, min_epoch)
    } else if let Some(ref pin) = existing_pin
        && !rebootstrap
    {
        return Err(HostdError::Forbidden(format!(
            "authority log {} is missing while companion pin exists (min_owner_epoch={}, head_seq={}); refusing silent rebootstrap without --rebootstrap",
            log_path.display(),
            pin.min_owner_epoch,
            pin.head_seq
        )));
    } else if cfg.registry_watch.is_some() {
        tracing::info!(
            path = %log_path.display(),
            rebootstrap,
            "authority log not found on disk; bootstrapping pinned Layer-0 authority log from registry"
        );
        bootstrap_authority_log_from_registry(cfg, log_path).await?
    } else {
        return Err(HostdError::Config(format!(
            "authority log {} does not exist and registry_watch is not configured for cold-start bootstrap",
            log_path.display()
        )));
    };

    cfg.min_owner_epoch = cfg.min_owner_epoch.max(observed_min_owner_epoch);
    Ok((authority_state, observed_min_owner_epoch))
}
