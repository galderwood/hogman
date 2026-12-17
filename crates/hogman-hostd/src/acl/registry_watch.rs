use std::sync::Arc;
use std::time::Duration;

use hogman_dag::{
    CanonicalCbor, CheckpointBlob, DagError, Ed25519SecretKey, EntryHash, LogOp, RevocationAck,
    SignedLogEntry,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub use super::bootstrap::{
    MAX_TOTAL_BOOTSTRAP_BYTES, MAX_TOTAL_BOOTSTRAP_ENTRIES, bootstrap_authority_log_from_registry,
    bootstrap_authority_log_from_registry_with_limit,
};
use super::bootstrap::{
    MAX_REGISTRY_ENTRIES_PAGES, SyncBudget, advance_pagination_cursor,
    decode_verified_inline_checkpoint_blob, fetch_entries_page_bounded, read_bounded_http_body,
};
use super::controller::AclController;
use super::push::{LogPushItem, MAX_LOG_PUSH_FRAME_BYTES};
use super::sse::{
    SseMessage, SseStreamParser, attach_registry_auth_headers, normalized_url_authority,
};
use crate::config::RegistryWatchConfig;
use crate::{HostdError, Result};

/// Default page size requested from `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=<n>`.
pub const DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT: usize = 200;

async fn send_revocation_ack_to_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    ack: &RevocationAck,
) {
    let Ok(ack_cbor) = ack.to_canonical_cbor() else {
        return;
    };
    let ack_path = format!("/v2/pens/{group_hex}/revocation-ack");
    let ack_url = format!(
        "{}{ack_path}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client
            .put(&ack_url)
            .header(http::header::CONTENT_TYPE, "application/cbor"),
        acl.host_sk.as_ref(),
        authority,
        "PUT",
        &ack_path,
        &ack_cbor,
    );
    let _ = req.body(ack_cbor).send().await;
}

pub(super) async fn fetch_checkpoint_blob_with_sk(
    host_sk: Option<&Ed25519SecretKey>,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    blob_hash: &EntryHash,
    max_bytes: usize,
) -> Result<(CheckpointBlob, usize)> {
    let path_and_query = format!("/v2/pens/{group_hex}/checkpoints/{}", blob_hash.to_hex());
    let url = format!(
        "{}{path_and_query}",
        config.registry_url.as_str().trim_end_matches('/')
    );
    let req = attach_registry_auth_headers(
        http_client.get(&url),
        host_sk,
        authority,
        "GET",
        &path_and_query,
        &[],
    );
    let resp = req.send().await.map_err(|err| {
        HostdError::Upstream(format!("failed fetching checkpoint blob from registry: {err}"))
    })?;
    if !resp.status().is_success() {
        return Err(HostdError::Upstream(format!(
            "registry checkpoint fetch returned HTTP {}",
            resp.status()
        )));
    }
    let bytes = read_bounded_http_body(resp, max_bytes.min(MAX_LOG_PUSH_FRAME_BYTES)).await?;
    let blob = CheckpointBlob::from_canonical_cbor(&bytes)?;
    let actual_hash = blob.blob_hash()?;
    if actual_hash != *blob_hash {
        return Err(HostdError::Protocol(format!(
            "registry checkpoint blob hash mismatch: expected {}, got {}",
            blob_hash.to_hex(),
            actual_hash.to_hex()
        )));
    }
    Ok((blob, bytes.len()))
}

async fn fetch_checkpoint_blob_from_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    blob_hash: &EntryHash,
    max_bytes: usize,
) -> Result<(CheckpointBlob, usize)> {
    fetch_checkpoint_blob_with_sk(
        acl.host_sk.as_ref(),
        config,
        http_client,
        group_hex,
        authority,
        blob_hash,
        max_bytes,
    )
    .await
}

/// Performs a paginated catch-up refetch via
/// `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=200` and applies every
/// fetched page in strict sequence order (`#4322 #4`, `#4324`).
///
/// Signs each page's exact `authority` + `path_and_query`, enforces cumulative byte and entry
/// caps across pages, strictly verifies entry signatures before fetching any checkpoint blob,
/// verifies Genesis pin and monotonic `min_owner_epoch` fail-closed, guards against pagination
/// stalls/infinite loops, and posts the resulting signed [`RevocationAck`].
pub async fn refetch_entries_from_registry(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
) -> Result<usize> {
    refetch_entries_from_registry_with_limit(
        acl,
        config,
        http_client,
        group_hex,
        authority,
        since_seq,
        DEFAULT_REGISTRY_ENTRIES_PAGE_LIMIT,
    )
    .await
}

/// Same as [`refetch_entries_from_registry`] with an explicit per-page `limit` (`1..=500`).
pub async fn refetch_entries_from_registry_with_limit(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
    page_limit: usize,
) -> Result<usize> {
    refetch_entries_from_registry_with_caps(
        acl,
        config,
        http_client,
        group_hex,
        authority,
        since_seq,
        page_limit,
        MAX_TOTAL_BOOTSTRAP_ENTRIES,
        MAX_TOTAL_BOOTSTRAP_BYTES,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn refetch_entries_from_registry_with_caps(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    since_seq: u64,
    page_limit: usize,
    max_total_entries: usize,
    max_total_bytes: usize,
) -> Result<usize> {
    let limit = page_limit.clamp(1, 500);
    let mut cursor = since_seq;
    let mut budget = SyncBudget::new(max_total_entries, max_total_bytes, "registry resync");
    let mut total_applied = 0usize;
    let mut last_ack: Option<RevocationAck> = None;
    let mut saw_any_entry = false;
    let mut max_fetched_owner_epoch = 0u64;

    for page_idx in 0..MAX_REGISTRY_ENTRIES_PAGES {
        let parsed = fetch_entries_page_bounded(
            acl.host_sk.as_ref(),
            &config.registry_url,
            http_client,
            group_hex,
            authority,
            cursor,
            limit,
            &mut budget,
        )
        .await?;

        let max_page_seq = parsed.entries.last().map(|e| e.seq);
        let current_head_seq = acl.head_seq().await;
        let mut saw_rotate_owner = false;
        let mut batch: Vec<(SignedLogEntry, Option<CheckpointBlob>)> =
            Vec::with_capacity(parsed.entries.len());
        for item in parsed.entries {
            let raw_entry = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                HostdError::Protocol(format!("invalid entry_cbor_hex at seq {}: {err}", item.seq))
            })?;
            let entry = SignedLogEntry::from_canonical_cbor(&raw_entry)?;
            entry.verify_signatures_strict()?;
            if entry.body.seq != item.seq {
                return Err(HostdError::Protocol(format!(
                    "registry resync seq mismatch: envelope {} != entry {}",
                    item.seq, entry.body.seq
                )));
            }
            if entry.body.group_id != acl.group_id() {
                return Err(HostdError::Forbidden(
                    "refetched Layer-0 entry group_id does not match hosted pen".to_owned(),
                ));
            }
            if entry.body.seq == 1 {
                acl.verify_genesis_entry_matches_pin(&entry)?;
            }
            if matches!(entry.body.op, LogOp::RotateOwner(_)) {
                saw_rotate_owner = true;
            }
            saw_any_entry = true;
            max_fetched_owner_epoch = max_fetched_owner_epoch.max(entry.body.owner_epoch);
            let blob = if let LogOp::EmitCheckpoint(ref cp_op) = entry.body.op {
                if let Some(ref bhex) = item.checkpoint_blob_cbor_hex {
                    Some(decode_verified_inline_checkpoint_blob(
                        entry.body.seq,
                        &cp_op.checkpoint_blob_hash,
                        bhex,
                    )?)
                } else if entry.body.seq > current_head_seq || saw_rotate_owner {
                    let rem = budget.remaining_bytes();
                    if rem == 0 {
                        return Err(HostdError::Protocol(format!(
                            "registry resync exceeded cumulative {max_total_bytes} byte limit"
                        )));
                    }
                    let (cp_blob, blob_len) = fetch_checkpoint_blob_from_registry(
                        acl,
                        config,
                        http_client,
                        group_hex,
                        authority,
                        &cp_op.checkpoint_blob_hash,
                        rem,
                    )
                    .await?;
                    budget.record_bytes(blob_len)?;
                    Some(cp_blob)
                } else {
                    None
                }
            } else {
                None
            };
            batch.push((entry, blob));
        }

        if !batch.is_empty() {
            let (outcomes, ack) = acl.ingest_log_batch(batch).await?;
            total_applied = total_applied.saturating_add(outcomes.len());
            if !outcomes.is_empty() && ack.is_some() {
                last_ack = ack;
            }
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

    // If a full since_seq=0 sync completed with entries whose highest owner_epoch is below
    // our monotonic floor, reject the retired-owner fork fail-closed!
    if since_seq == 0 && saw_any_entry && max_fetched_owner_epoch < acl.min_owner_epoch() {
        return Err(HostdError::Dag(DagError::RollbackRejected(format!(
            "registry full sync max owner_epoch {max_fetched_owner_epoch} is below pinned min_owner_epoch {}",
            acl.min_owner_epoch()
        ))));
    }

    acl.verify_pinned_state().await?;

    if total_applied > 0
        && let Some(ref ack) = last_ack
    {
        send_revocation_ack_to_registry(acl, config, http_client, group_hex, authority, ack).await;
    }
    Ok(total_applied)
}

async fn trigger_catchup_resync(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    reason: &str,
) {
    let head_seq = acl.head_seq().await;
    warn!(
        head_seq,
        reason,
        "triggering catch-up refetch via GET /v2/pens/.../entries?since_seq"
    );
    match refetch_entries_from_registry(acl, config, http_client, group_hex, authority, head_seq)
        .await
    {
        Ok(applied) if applied > 0 => {
            debug!(applied, "registry resync catch-up applied missed entries");
        }
        Ok(_) if head_seq > 0 => {
            // Possible RotateOwner rollback to seq <= old head_seq; retry full since_seq=0 fetch.
            if let Err(err) =
                refetch_entries_from_registry(acl, config, http_client, group_hex, authority, 0)
                    .await
            {
                warn!(%err, "full since_seq=0 resync fallback failed");
            }
        }
        Ok(_) => {}
        Err(err) => {
            warn!(%err, head_seq, "catch-up resync failed; attempting since_seq=0 fallback");
            if head_seq > 0
                && let Err(fallback_err) = refetch_entries_from_registry(
                    acl,
                    config,
                    http_client,
                    group_hex,
                    authority,
                    0,
                )
                .await
            {
                warn!(%fallback_err, "full since_seq=0 resync fallback failed");
            }
        }
    }
}

/// Persistent `hogman-registry` SSE watch loop (local-first: zero cloud kill-switch).
///
/// Connects to `{registry_url}/v2/pens/{group_id_hex}/watch?since_seq={head_seq}` with
/// 7-line Ed25519 request-proof headers signed by `host_sk` and matching `Host` header,
/// consumes SSE `event:` / `data:` frames (failing closed if any frame exceeds 4 MiB),
/// automatically catches up via `GET /v2/pens/{group_id_hex}/entries?since_seq={head_seq}`
/// on `event: resync` or any seq/`prev_hash` gap, applies entries through [`AclController`],
/// and sends signed [`RevocationAck`] CBOR receipts back via
/// `PUT {registry_url}/v2/pens/{group_id_hex}/revocation-ack`.
///
/// If the registry is unreachable, logs a warning and retries with bounded exponential
/// backoff while `hostd` continues serving local peers uninterrupted.
pub fn spawn_registry_watch_loop(
    acl: Arc<AclController>,
    config: RegistryWatchConfig,
    http_client: reqwest::Client,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = config.validate(false) {
            warn!(%err, "refusing to start registry watch loop with invalid registry_url");
            return;
        }
        let authority = match normalized_url_authority(&config.registry_url) {
            Ok(a) => a,
            Err(err) => {
                warn!(%err, "refusing to start registry watch loop: missing URL authority");
                return;
            }
        };

        let group_hex = hex::encode(acl.group_id().as_bytes());
        let min_backoff = Duration::from_millis(config.initial_backoff_ms.max(100));
        let max_backoff = Duration::from_millis(config.max_backoff_ms.max(1_000));
        let mut backoff = min_backoff;

        loop {
            if cancel.is_cancelled() || acl.is_self_revoked() {
                break;
            }

            let since_seq = acl.head_seq().await;
            let watch_path_and_query = format!("/v2/pens/{group_hex}/watch?since_seq={since_seq}");
            let watch_url = format!(
                "{}{watch_path_and_query}",
                config.registry_url.as_str().trim_end_matches('/')
            );

            debug!(url = %watch_url, since_seq, "connecting to hogman-registry SSE watch stream");

            let req = attach_registry_auth_headers(
                http_client
                    .get(&watch_url)
                    .header(http::header::ACCEPT, "text/event-stream"),
                acl.host_sk.as_ref(),
                &authority,
                "GET",
                &watch_path_and_query,
                &[],
            );
            let resp_fut = req.send();
            let resp = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = resp_fut => r,
            };

            match resp {
                Ok(mut r) if r.status().is_success() => {
                    backoff = min_backoff;
                    let mut parser = SseStreamParser::new(MAX_LOG_PUSH_FRAME_BYTES);

                    loop {
                        let next_chunk = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            c = r.chunk() => c,
                        };
                        match next_chunk {
                            Ok(Some(bytes)) => match parser.push_bytes(&bytes) {
                                Ok(messages) => {
                                    for msg in messages {
                                        handle_sse_message(
                                            &acl,
                                            &config,
                                            &http_client,
                                            &group_hex,
                                            &authority,
                                            msg,
                                        )
                                        .await;
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        %err,
                                        "registry watch SSE frame failed validation (e.g. > 4 MiB); closing stream fail-closed and reconnecting"
                                    );
                                    break;
                                }
                            },
                            Ok(None) => {
                                match parser.finish() {
                                    Ok(messages) => {
                                        for msg in messages {
                                            handle_sse_message(
                                                &acl,
                                                &config,
                                                &http_client,
                                                &group_hex,
                                                &authority,
                                                msg,
                                            )
                                            .await;
                                        }
                                    }
                                    Err(err) => {
                                        warn!(%err, "registry watch trailing SSE frame failed validation");
                                    }
                                }
                                break;
                            }
                            Err(err) => {
                                warn!(%err, "registry watch stream read error; will reconnect");
                                break;
                            }
                        }
                    }
                }
                Ok(r) => {
                    warn!(
                        status = %r.status(),
                        "registry watch stream returned non-2xx; continuing local-first service"
                    );
                }
                Err(err) => {
                    warn!(
                        %err,
                        "registry watch stream unreachable; continuing local-first service (zero cloud kill-switch)"
                    );
                }
            }

            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(max_backoff);
        }
    })
}

async fn handle_sse_message(
    acl: &AclController,
    config: &RegistryWatchConfig,
    http_client: &reqwest::Client,
    group_hex: &str,
    authority: &str,
    msg: SseMessage,
) {
    match msg.event.as_deref() {
        Some("resync") => {
            trigger_catchup_resync(
                acl,
                config,
                http_client,
                group_hex,
                authority,
                "SSE event: resync",
            )
            .await;
            return;
        }
        None | Some("log_entry") => {}
        Some(other) => {
            debug!(
                event = other,
                "ignoring unknown non-log_entry SSE event from registry watch"
            );
            return;
        }
    }

    let json_payload = msg.data.trim();
    if json_payload.is_empty() {
        return;
    }
    let item: LogPushItem = match serde_json::from_str(json_payload) {
        Ok(i) => i,
        Err(err) => {
            warn!(%err, "ignoring malformed registry watch frame");
            return;
        }
    };
    let (entry, blob) = match item.decode() {
        Ok(pair) => pair,
        Err(err) => {
            warn!(%err, "ignoring invalid CBOR entry from registry watch");
            return;
        }
    };

    if entry.body.seq == 1
        && let Err(err) = acl.verify_genesis_entry_matches_pin(&entry)
    {
        warn!(%err, "rejecting forged Genesis entry from registry watch");
        return;
    }

    let (head_seq, head_hash) = acl.head_seq_and_hash().await;
    let expected_next_seq = head_seq.saturating_add(1);
    let is_rotate_owner = matches!(entry.body.op, LogOp::RotateOwner(_));

    let has_seq_gap = entry.body.seq > expected_next_seq;
    let has_prev_hash_mismatch =
        entry.body.seq > head_seq && !is_rotate_owner && entry.body.prev_hash != head_hash;

    if has_seq_gap || has_prev_hash_mismatch {
        let reason = if has_seq_gap {
            "SSE entry seq gap detected"
        } else {
            "SSE entry prev_hash mismatch detected"
        };
        trigger_catchup_resync(acl, config, http_client, group_hex, authority, reason).await;

        // If the refetch did not already advance past this entry, apply it now if contiguous.
        let post_head = acl.head_seq().await;
        if entry.body.seq > post_head || is_rotate_owner {
            match acl.ingest_log_batch(vec![(entry, blob)]).await {
                Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
                    send_revocation_ack_to_registry(
                        acl,
                        config,
                        http_client,
                        group_hex,
                        authority,
                        &ack,
                    )
                    .await;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(%err, "failed applying SSE entry after catch-up resync");
                }
            }
        }
        return;
    }

    match acl.ingest_log_batch(vec![(entry, blob)]).await {
        Ok((outcomes, Some(ack))) if !outcomes.is_empty() => {
            send_revocation_ack_to_registry(acl, config, http_client, group_hex, authority, &ack)
                .await;
        }
        Ok(_) => {}
        Err(HostdError::Dag(DagError::InvalidLog(msg))) => {
            warn!(%msg, "SSE entry failed log linkage; triggering catch-up resync");
            trigger_catchup_resync(
                acl,
                config,
                http_client,
                group_hex,
                authority,
                "SSE entry InvalidLog linkage failure",
            )
            .await;
        }
        Err(err) => {
            warn!(%err, "failed to apply Layer-0 entry from registry watch");
        }
    }
}
