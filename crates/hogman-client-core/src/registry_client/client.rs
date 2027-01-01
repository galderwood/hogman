//! Hardened HTTPS client implementation, request-proof signing, pagination,
//! and fail-closed response sanitization for `hogman-registry`.

use hogman_dag::{
    CanonicalCbor, CheckpointBlob, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GroupId,
    HOST_SHARES_MAX_BYTES, SignedHostShares, SignedLogEntry, SignupAdmissionVoucher, WrappedGmk,
};
use http::{Method, StatusCode, header};
use url::Url;

use crate::state::validate_control_plane_url;

use super::types::{
    AppendEntryRequest, CreatePenRequest, PutHostSharesRequest, RecoveryLookupRequest,
    WireEntriesPage, WireHostSharesListResponse, WireRecoveryLookupResponse,
};
#[cfg(test)]
pub(super) use super::wire::MAX_ERROR_BODY_BYTES;
pub(super) use super::wire::ensure_success_status;
use super::wire::{
    canonical_request_auth_message, format_http_transport_error, generate_nonce_hex,
    normalized_url_authority, read_bounded_response, unix_now_secs,
};
use super::{
    AppendEntryResponse, CreatePenResponse, DEFAULT_ENTRIES_PAGE_LIMIT, DEFAULT_REQUEST_TIMEOUT,
    DirectoryPutResponse, EntriesMeta, HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, ListHostSharesResponse, MAX_DIRECTORY_BODY_BYTES, MAX_RESPONSE_BYTES,
    MAX_SMALL_BODY_BYTES, MAX_TOTAL_SYNC_BYTES, MAX_TOTAL_SYNC_ENTRIES, PutHostSharesResponse,
    RecoveryChallengeResponse, RecoveryLookupResponse, RecoveryLookupWrap, RegistryClientError,
    Result, StoredEntry, StoredHostSharesItem, WrapUpload,
};

/// Maximum number of pages fetched during a single paginated entries sync (infinite-loop guard).
const MAX_ENTRIES_PAGES: usize = 10_000;

/// Hardened HTTPS client for `hogman-registry`.
#[derive(Debug, Clone)]
pub struct RegistryClient {
    base_url: Url,
    base_path_prefix: String,
    pub(super) authority: String,
    pub(super) http: reqwest::Client,
}

impl RegistryClient {
    /// Constructs a new [`RegistryClient`] enforcing HTTPS-by-default (plaintext `http://`
    /// allowed ONLY when `allow_insecure_http == true` AND host is strictly loopback),
    /// zero redirects, and a 30-second request timeout.
    pub fn new(base_url: Url, allow_insecure_http: bool) -> Result<Self> {
        Self::new_with_proxy(base_url, allow_insecure_http, None)
    }

    /// Constructs a new [`RegistryClient`] applying any validated `proxy` from
    /// `<state_dir>/config.json` strictly to non-loopback upstream requests (`#4651` #7).
    pub fn for_state_dir(
        state_dir: &std::path::Path,
        base_url: Url,
        allow_insecure_http: bool,
    ) -> Result<Self> {
        let proxy = crate::config::load_configured_proxy(state_dir, allow_insecure_http)
            .map_err(|err| RegistryClientError::Config(err.to_string()))?;
        Self::new_with_proxy(base_url, allow_insecure_http, proxy.as_ref())
    }

    /// Constructs a new [`RegistryClient`] with an optional explicit upstream `proxy`
    /// (applied strictly to non-loopback targets; never to loopback/local sidecars).
    pub fn new_with_proxy(
        base_url: Url,
        allow_insecure_http: bool,
        proxy: Option<&Url>,
    ) -> Result<Self> {
        hogman_net::ensure_crypto_provider();
        validate_control_plane_url("registry", &base_url, allow_insecure_http)
            .map_err(|err| RegistryClientError::Config(err.to_string()))?;
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(RegistryClientError::Config(
                "registry base URL must not include query string or fragment".to_owned(),
            ));
        }

        let authority = normalized_url_authority(&base_url)?;
        let base_path_prefix = base_url.path().trim_end_matches('/').to_owned();

        let builder = reqwest::Client::builder()
            .https_only(!allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DEFAULT_REQUEST_TIMEOUT);
        let builder = crate::config::apply_proxy_for_upstream(builder, &base_url, proxy)
            .map_err(|err| RegistryClientError::Config(err.to_string()))?;
        let http = builder.build().map_err(|err| {
            RegistryClientError::Config(format!("failed constructing registry HTTP client: {err}"))
        })?;

        Ok(Self {
            base_url,
            base_path_prefix,
            authority,
            http,
        })
    }

    /// Returns the validated registry base URL.
    #[inline]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Returns the normalized `host[:port]` authority bound into request-proof signatures.
    #[inline]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub(super) fn build_path_and_url(&self, rel_path_and_query: &str) -> (String, String) {
        let full_path_and_query = format!("{}{rel_path_and_query}", self.base_path_prefix);
        let full_url = format!(
            "{}{rel_path_and_query}",
            self.base_url.as_str().trim_end_matches('/')
        );
        (full_path_and_query, full_url)
    }

    pub(super) async fn send_signed(
        &self,
        sk: &Ed25519SecretKey,
        method: Method,
        rel_path_and_query: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
    ) -> Result<(StatusCode, Vec<u8>)> {
        self.send_signed_bounded(
            sk,
            method,
            rel_path_and_query,
            body,
            content_type,
            MAX_RESPONSE_BYTES,
        )
        .await
    }

    pub(super) async fn send_signed_bounded(
        &self,
        sk: &Ed25519SecretKey,
        method: Method,
        rel_path_and_query: &str,
        body: Vec<u8>,
        content_type: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let (path_and_query, url) = self.build_path_and_url(rel_path_and_query);
        let ts = unix_now_secs();
        let nonce_hex = generate_nonce_hex()?;
        let msg = canonical_request_auth_message(
            &self.authority,
            method.as_str(),
            &path_and_query,
            ts,
            &nonce_hex,
            &body,
        );
        let sig = sk.sign(&msg);

        let mut req = self
            .http
            .request(method, &url)
            .header(header::HOST, &self.authority)
            .header(HEADER_PUBKEY, sk.public_key().to_hex())
            .header(HEADER_TIMESTAMP, ts.to_string())
            .header(HEADER_NONCE, nonce_hex)
            .header(HEADER_SIGNATURE, hex::encode(sig.as_bytes()));
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }

        let resp = req.body(body).send().await.map_err(|err| {
            RegistryClientError::Transport(format_http_transport_error(&err, Some(&self.authority)))
        })?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, max_response_bytes, &self.authority).await?;
        Ok((status, bytes))
    }

    /// Creates a new pen on `hogman-registry` (`POST /v2/pens`).
    pub async fn create_pen(
        &self,
        sk_owner: &Ed25519SecretKey,
        genesis_entry: &SignedLogEntry,
        genesis_wraps: &[WrapUpload],
        admission_voucher: Option<&SignupAdmissionVoucher>,
    ) -> Result<CreatePenResponse> {
        let entry_cbor = genesis_entry.to_canonical_cbor()?;
        let payload = CreatePenRequest {
            entry_cbor_hex: hex::encode(&entry_cbor),
            wraps: genesis_wraps,
            admission_voucher,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing CreatePenRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed(
                sk_owner,
                Method::POST,
                "/v2/pens",
                body,
                Some("application/json"),
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let resp: CreatePenResponse = serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid CreatePenResponse JSON: {err}"))
        })?;
        crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
            &resp.pinned_relay_url,
            &resp.allowed_relay_urls,
        )
        .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;
        Ok(resp)
    }

    /// Performs a single-request read-only probe (`GET /v2/pens/{group_id}/entries?since_seq=0&limit=1`)
    /// to check whether `group_id` already exists on `hogman-registry`.
    ///
    /// - Returns `Ok(Some(meta))` when the pen already exists (`200 OK`), verifying the returned
    ///   `group_id`, `head_hash`, and any returned entry signature(s).
    /// - Returns `Ok(None)` strictly on `404 Not Found`.
    /// - Returns `Err(_)` on any transport failure, `401`/`403`/`5xx` HTTP status, or invalid
    ///   response so callers fail closed before redeeming single-use signup claim codes.
    pub async fn probe_pen_exists(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
    ) -> Result<Option<EntriesMeta>> {
        let rel_path_and_query =
            format!("/v2/pens/{}/entries?since_seq=0&limit=1", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed(
                sk_member,
                Method::GET,
                &rel_path_and_query,
                Vec::new(),
                None,
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &resp_bytes)?;
        let page: WireEntriesPage = serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid /entries JSON response: {err}"))
        })?;
        crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
            &page.pinned_relay_url,
            &page.allowed_relay_urls,
        )
        .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;
        let resp_gid = GroupId::from_hex(&page.group_id)?;
        if resp_gid != *group_id {
            return Err(RegistryClientError::Protocol(format!(
                "registry /entries returned mismatched group_id {}",
                page.group_id
            )));
        }
        let head_hash = EntryHash::from_hex(&page.head_hash)?;
        for item in page.entries {
            let raw_cbor = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                RegistryClientError::Protocol(format!(
                    "invalid entry_cbor_hex at seq {}: {err}",
                    item.seq
                ))
            })?;
            let entry = SignedLogEntry::from_canonical_cbor(&raw_cbor)?;
            let verified_hash = entry.verify_signatures_strict()?;
            if entry.body.group_id != *group_id
                || entry.body.seq != item.seq
                || entry.body.owner_epoch != item.owner_epoch
            {
                return Err(RegistryClientError::Protocol(format!(
                    "entry at seq {} has mismatched group_id, seq, or owner_epoch",
                    item.seq
                )));
            }
            let expected_hash = EntryHash::from_hex(&item.entry_hash)?;
            if verified_hash != expected_hash {
                return Err(RegistryClientError::Protocol(format!(
                    "entry at seq {} hash mismatch between CBOR and wire metadata",
                    item.seq
                )));
            }
        }
        Ok(Some(EntriesMeta {
            group_id: resp_gid,
            head_seq: page.head_seq,
            head_hash,
            owner_epoch: page.owner_epoch,
            recovery_epoch: page.recovery_epoch,
            gmk_epoch: page.gmk_epoch,
            frozen: page.frozen,
            delete_at_unix: page.delete_at_unix,
            plan_tier: page.plan_tier,
            pinned_relay_url: page.pinned_relay_url,
            allowed_relay_urls: page.allowed_relay_urls,
        }))
    }

    /// Appends a signed Layer-0 entry (`POST /v2/pens/{group_id}/entries`) with optional
    /// out-of-line `CheckpointBlob` and per-device `WrappedGmk` uploads.
    pub async fn append_entry(
        &self,
        sk_signer: &Ed25519SecretKey,
        group_id: &GroupId,
        signed_entry: &SignedLogEntry,
        checkpoint_blob: Option<&CheckpointBlob>,
        wraps: &[WrapUpload],
    ) -> Result<AppendEntryResponse> {
        let rel_path = format!("/v2/pens/{}/entries", group_id.to_hex());
        let entry_cbor = signed_entry.to_canonical_cbor()?;
        let checkpoint_blob_cbor_hex = match checkpoint_blob {
            Some(blob) => Some(hex::encode(blob.to_canonical_cbor()?)),
            None => None,
        };
        let payload = AppendEntryRequest {
            entry_cbor_hex: hex::encode(&entry_cbor),
            checkpoint_blob_cbor_hex,
            wraps,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing AppendEntryRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed(
                sk_signer,
                Method::POST,
                &rel_path,
                body,
                Some("application/json"),
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let resp: AppendEntryResponse = serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid AppendEntryResponse JSON: {err}"))
        })?;
        crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
            &resp.pinned_relay_url,
            &resp.allowed_relay_urls,
        )
        .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;
        Ok(resp)
    }

    /// Paginates `GET /v2/pens/{group_id}/entries?since_seq=<cursor>&limit=200` until `!has_more`,
    /// decoding and cryptographically verifying every returned entry's canonical CBOR, strict
    /// Ed25519 signature(s), `group_id`, `seq`, `owner_epoch`, and `entry_hash`.
    pub async fn fetch_entries_paginated(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
        since_seq: u64,
    ) -> Result<(Vec<StoredEntry>, EntriesMeta)> {
        self.fetch_entries_paginated_with_limit(
            sk_member,
            group_id,
            since_seq,
            DEFAULT_ENTRIES_PAGE_LIMIT,
        )
        .await
    }

    /// Same as [`Self::fetch_entries_paginated`] with an explicit page `limit` (`1..=500`).
    pub async fn fetch_entries_paginated_with_limit(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
        since_seq: u64,
        page_limit: usize,
    ) -> Result<(Vec<StoredEntry>, EntriesMeta)> {
        self.fetch_entries_paginated_with_bounds(
            sk_member,
            group_id,
            since_seq,
            page_limit,
            MAX_TOTAL_SYNC_BYTES,
            MAX_TOTAL_SYNC_ENTRIES,
        )
        .await
    }

    pub(super) async fn fetch_entries_paginated_with_bounds(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
        since_seq: u64,
        page_limit: usize,
        max_total_bytes: usize,
        max_total_entries: usize,
    ) -> Result<(Vec<StoredEntry>, EntriesMeta)> {
        let limit = page_limit.clamp(1, 500);
        let group_hex = group_id.to_hex();
        let mut cursor = since_seq;
        let mut all_entries = Vec::new();
        let mut latest_meta: Option<EntriesMeta> = None;
        let mut total_bytes: usize = 0;

        for page_idx in 0..MAX_ENTRIES_PAGES {
            if total_bytes >= max_total_bytes {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries sync exceeded maximum cumulative byte limit ({max_total_bytes} bytes)"
                )));
            }
            let remaining_bytes = max_total_bytes - total_bytes;
            let per_page_cap = MAX_RESPONSE_BYTES.min(remaining_bytes);
            let rel_path_and_query =
                format!("/v2/pens/{group_hex}/entries?since_seq={cursor}&limit={limit}");
            let (status, resp_bytes) = self
                .send_signed_bounded(
                    sk_member,
                    Method::GET,
                    &rel_path_and_query,
                    Vec::new(),
                    None,
                    per_page_cap,
                )
                .await
                .map_err(|err| {
                    if remaining_bytes < MAX_RESPONSE_BYTES
                        && matches!(&err, RegistryClientError::Protocol(msg) if msg.contains("byte limit"))
                    {
                        RegistryClientError::Protocol(format!(
                            "registry /entries sync exceeded maximum cumulative byte limit ({max_total_bytes} bytes)"
                        ))
                    } else {
                        err
                    }
                })?;
            total_bytes = total_bytes.saturating_add(resp_bytes.len());
            if total_bytes > max_total_bytes {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries sync exceeded maximum cumulative byte limit ({max_total_bytes} bytes)"
                )));
            }
            ensure_success_status(status, &resp_bytes)?;

            let page: WireEntriesPage = serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(format!("invalid /entries JSON response: {err}"))
            })?;
            crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
                &page.pinned_relay_url,
                &page.allowed_relay_urls,
            )
            .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;

            if all_entries.len().saturating_add(page.entries.len()) > max_total_entries {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries sync exceeded maximum cumulative entry limit ({max_total_entries} entries)"
                )));
            }

            let resp_gid = GroupId::from_hex(&page.group_id)?;
            if resp_gid != *group_id {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries returned mismatched group_id {}",
                    page.group_id
                )));
            }
            let head_hash = EntryHash::from_hex(&page.head_hash)?;
            latest_meta = Some(EntriesMeta {
                group_id: resp_gid,
                head_seq: page.head_seq,
                head_hash,
                owner_epoch: page.owner_epoch,
                recovery_epoch: page.recovery_epoch,
                gmk_epoch: page.gmk_epoch,
                frozen: page.frozen,
                delete_at_unix: page.delete_at_unix,
                plan_tier: page.plan_tier,
                pinned_relay_url: page.pinned_relay_url,
                allowed_relay_urls: page.allowed_relay_urls,
            });

            let mut page_max_seq: Option<u64> = None;
            for item in page.entries {
                let raw_cbor = hex::decode(&item.entry_cbor_hex).map_err(|err| {
                    RegistryClientError::Protocol(format!(
                        "invalid entry_cbor_hex at seq {}: {err}",
                        item.seq
                    ))
                })?;
                let entry = SignedLogEntry::from_canonical_cbor(&raw_cbor)?;
                let verified_hash = entry.verify_signatures_strict()?;
                if entry.body.group_id != *group_id {
                    return Err(RegistryClientError::Protocol(format!(
                        "entry at seq {} has mismatched group_id",
                        item.seq
                    )));
                }
                if entry.body.seq != item.seq {
                    return Err(RegistryClientError::Protocol(format!(
                        "entry CBOR seq {} does not match wire seq {}",
                        entry.body.seq, item.seq
                    )));
                }
                if entry.body.owner_epoch != item.owner_epoch {
                    return Err(RegistryClientError::Protocol(format!(
                        "entry CBOR owner_epoch {} does not match wire owner_epoch {}",
                        entry.body.owner_epoch, item.owner_epoch
                    )));
                }
                let expected_hash = EntryHash::from_hex(&item.entry_hash)?;
                if verified_hash != expected_hash {
                    return Err(RegistryClientError::Protocol(format!(
                        "entry at seq {} hash mismatch between CBOR and wire metadata",
                        item.seq
                    )));
                }
                page_max_seq = Some(page_max_seq.map_or(item.seq, |m| m.max(item.seq)));
                all_entries.push(StoredEntry {
                    seq: item.seq,
                    owner_epoch: item.owner_epoch,
                    entry_hash: verified_hash,
                    is_spine: item.is_spine,
                    entry_cbor_hex: item.entry_cbor_hex,
                    entry,
                });
            }

            if !page.has_more {
                break;
            }
            let Some(page_max) = page_max_seq else {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries returned empty page with has_more=true at cursor {cursor}"
                )));
            };
            let next_cursor = if page.next_since_seq > cursor {
                page.next_since_seq
            } else if page_max > cursor {
                page_max
            } else {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries pagination cursor stalled at {cursor} with has_more=true"
                )));
            };
            if page_idx + 1 >= MAX_ENTRIES_PAGES {
                return Err(RegistryClientError::Protocol(format!(
                    "registry /entries pagination exceeded maximum {MAX_ENTRIES_PAGES} pages"
                )));
            }
            cursor = next_cursor;
        }

        all_entries.sort_by_key(|e| e.seq);
        let meta = latest_meta.ok_or_else(|| {
            RegistryClientError::Protocol("registry /entries returned no response pages".to_owned())
        })?;
        Ok((all_entries, meta))
    }

    /// Fetches and verifies an out-of-line `CheckpointBlob`
    /// (`GET /v2/pens/{group_id}/checkpoints/{blob_hash}`).
    pub async fn fetch_checkpoint_blob(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
        blob_hash: &EntryHash,
    ) -> Result<CheckpointBlob> {
        let rel_path = format!(
            "/v2/pens/{}/checkpoints/{}",
            group_id.to_hex(),
            blob_hash.to_hex(),
        );
        let (status, resp_bytes) = self
            .send_signed(sk_member, Method::GET, &rel_path, Vec::new(), None)
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let blob = CheckpointBlob::from_canonical_cbor(&resp_bytes)?;
        if blob.blob_hash()? != *blob_hash {
            return Err(RegistryClientError::Protocol(
                "fetched CheckpointBlob hash does not match requested blob_hash".to_owned(),
            ));
        }
        Ok(blob)
    }

    /// Fetches this device's own `~1.15 KB` hybrid PQ [`WrappedGmk`] blob
    /// (`GET /v2/pens/{group_id}/wraps/{owner_epoch}/{gmk_epoch}/{device_pubkey}`).
    ///
    /// Returns `Ok(None)` on `404 Not Found`; returns `Err(HttpStatus { status: 403, .. })`
    /// when unauthorized or revoked.
    pub async fn fetch_device_wrap(
        &self,
        sk_member: &Ed25519SecretKey,
        group_id: &GroupId,
        owner_epoch: u64,
        gmk_epoch: u64,
        device_pubkey: &Ed25519PublicKey,
    ) -> Result<Option<WrappedGmk>> {
        let rel_path = format!(
            "/v2/pens/{}/wraps/{owner_epoch}/{gmk_epoch}/{}",
            group_id.to_hex(),
            device_pubkey.to_hex(),
        );
        let (status, resp_bytes) = self
            .send_signed(sk_member, Method::GET, &rel_path, Vec::new(), None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &resp_bytes)?;
        let wrapped = WrappedGmk::from_canonical_cbor(&resp_bytes)?;
        Ok(Some(wrapped))
    }

    /// Publishes an owner-signed canonical CBOR [`hogman_dag::SignedDirectorySnapshot`]
    /// (`PUT /v2/pens/{group_id}/directory`).
    pub async fn put_directory(
        &self,
        group_id: &GroupId,
        sk: &Ed25519SecretKey,
        cbor_bytes: &[u8],
    ) -> Result<DirectoryPutResponse> {
        if cbor_bytes.len() > MAX_DIRECTORY_BODY_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "directory snapshot ({} bytes) exceeds maximum {MAX_DIRECTORY_BODY_BYTES} byte limit",
                cbor_bytes.len()
            )));
        }
        let rel_path = format!("/v2/pens/{}/directory", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed(
                sk,
                Method::PUT,
                &rel_path,
                cbor_bytes.to_vec(),
                Some("application/cbor"),
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid DirectoryPutResponse JSON: {err}"))
        })
    }

    /// Fetches the latest owner-signed canonical CBOR [`hogman_dag::SignedDirectorySnapshot`]
    /// (`GET /v2/pens/{group_id}/directory`), strictly capped at [`MAX_DIRECTORY_BODY_BYTES`].
    ///
    /// Returns `Ok(None)` on `404 Not Found`.
    pub async fn get_directory(
        &self,
        group_id: &GroupId,
        sk: &Ed25519SecretKey,
    ) -> Result<Option<Vec<u8>>> {
        let rel_path = format!("/v2/pens/{}/directory", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk,
                Method::GET,
                &rel_path,
                Vec::new(),
                None,
                MAX_DIRECTORY_BODY_BYTES,
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &resp_bytes)?;
        Ok(Some(resp_bytes))
    }

    /// Uploads a host-signed, GMK-encrypted [`SignedHostShares`] blob (`<= 32 KiB`) to
    /// `PUT /v2/pens/{group_id}/hosts/{host_pubkey}/shares`.
    pub async fn put_host_shares(
        &self,
        sk_host: &Ed25519SecretKey,
        group_id: &GroupId,
        signed: &SignedHostShares,
    ) -> Result<PutHostSharesResponse> {
        let host_pk = sk_host.public_key();
        if signed.group_id != *group_id {
            return Err(RegistryClientError::Protocol(
                "SignedHostShares group_id does not match target pen".to_owned(),
            ));
        }
        if signed.host_pubkey != host_pk {
            return Err(RegistryClientError::Protocol(
                "SignedHostShares host_pubkey does not match signing host key".to_owned(),
            ));
        }
        signed.verify_signature_only()?;
        let cbor = signed.to_canonical_cbor()?;
        if cbor.len() > HOST_SHARES_MAX_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "SignedHostShares ({} bytes) exceeds maximum {HOST_SHARES_MAX_BYTES} byte limit",
                cbor.len()
            )));
        }

        let payload = PutHostSharesRequest {
            signed_host_shares_cbor_hex: hex::encode(&cbor),
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing PutHostSharesRequest: {err}"))
        })?;
        let rel_path = format!(
            "/v2/pens/{}/hosts/{}/shares",
            group_id.to_hex(),
            host_pk.to_hex()
        );
        let (status, resp_bytes) = self
            .send_signed(
                sk_host,
                Method::PUT,
                &rel_path,
                body,
                Some("application/json"),
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid PutHostSharesResponse JSON: {err}"))
        })
    }

    /// Fetches all encrypted per-host [`SignedHostShares`] blobs for `group_id` from
    /// `GET /v2/pens/{group_id}/hosts/shares`, verifying each blob's canonical CBOR bounds,
    /// envelope headers, and strict Ed25519 host signature fail-closed.
    pub async fn get_host_shares(
        &self,
        sk_device: &Ed25519SecretKey,
        group_id: &GroupId,
    ) -> Result<ListHostSharesResponse> {
        let rel_path = format!("/v2/pens/{}/hosts/shares", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed(sk_device, Method::GET, &rel_path, Vec::new(), None)
            .await?;
        ensure_success_status(status, &resp_bytes)?;

        let wire: WireHostSharesListResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(format!("invalid /hosts/shares JSON response: {err}"))
            })?;
        let resp_gid = GroupId::from_hex(&wire.group_id)?;
        if resp_gid != *group_id {
            return Err(RegistryClientError::Protocol(format!(
                "registry /hosts/shares returned mismatched group_id {}",
                wire.group_id
            )));
        }

        let mut hosts = Vec::with_capacity(wire.hosts.len());
        for item in wire.hosts {
            let host_pubkey = Ed25519PublicKey::from_hex(&item.host_pubkey)?;
            if item.signed_host_shares_cbor_hex.len() > HOST_SHARES_MAX_BYTES * 2 {
                return Err(RegistryClientError::Protocol(format!(
                    "SignedHostShares hex for host {} exceeds {HOST_SHARES_MAX_BYTES} byte limit",
                    item.host_pubkey
                )));
            }
            let cbor_bytes = hex::decode(&item.signed_host_shares_cbor_hex).map_err(|err| {
                RegistryClientError::Protocol(format!(
                    "invalid signed_host_shares_cbor_hex for host {}: {err}",
                    item.host_pubkey
                ))
            })?;
            let signed = SignedHostShares::from_canonical_cbor(&cbor_bytes)?;
            signed.verify_signature_only()?;
            if signed.group_id != *group_id
                || signed.host_pubkey != host_pubkey
                || signed.gmk_epoch != item.gmk_epoch
                || signed.shares_seq != item.shares_seq
            {
                return Err(RegistryClientError::Protocol(format!(
                    "SignedHostShares envelope headers mismatch wire metadata for host {}",
                    item.host_pubkey
                )));
            }
            hosts.push(StoredHostSharesItem {
                host_pubkey,
                gmk_epoch: item.gmk_epoch,
                shares_seq: item.shares_seq,
                signed,
            });
        }

        Ok(ListHostSharesResponse {
            group_id: resp_gid,
            gmk_epoch: wire.gmk_epoch,
            hosts,
        })
    }

    /// Requests an unauthenticated, stateless HMAC-SHA256 blank-machine recovery lookup
    /// challenge (`POST /v2/recovery/challenge` with empty `{}` body, zero `pen_slug`).
    pub async fn request_recovery_challenge(&self) -> Result<RecoveryChallengeResponse> {
        let (_path_and_query, url) = self.build_path_and_url("/v2/recovery/challenge");
        let resp = self
            .http
            .request(Method::POST, &url)
            .header(header::HOST, &self.authority)
            .header(header::CONTENT_TYPE, "application/json")
            .body(b"{}".to_vec())
            .send()
            .await
            .map_err(|err| {
                RegistryClientError::Transport(format_http_transport_error(
                    &err,
                    Some(&self.authority),
                ))
            })?;
        let status = resp.status();
        let resp_bytes =
            read_bounded_response(resp, MAX_SMALL_BODY_BYTES, &self.authority).await?;
        ensure_success_status(status, &resp_bytes)?;
        let parsed: RecoveryChallengeResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(format!(
                    "invalid /v2/recovery/challenge JSON response: {err}"
                ))
            })?;
        if parsed.challenge_hex.is_empty()
            || parsed.challenge_hex.len() > 512
            || !parsed.challenge_hex.len().is_multiple_of(2)
            || !parsed
                .challenge_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RegistryClientError::Protocol(
                "registry /v2/recovery/challenge returned invalid challenge_hex".to_owned(),
            ));
        }
        if parsed.expires_at_unix <= 0 {
            return Err(RegistryClientError::Protocol(
                "registry /v2/recovery/challenge returned non-positive expires_at_unix".to_owned(),
            ));
        }
        Ok(parsed)
    }

    /// Performs a slug-blind authenticated blank-machine recovery pen lookup
    /// (`POST /v2/recovery/lookup`, signed by `sk_recovery`, body `{ "challenge_hex": ... }`
    /// with ZERO `pen_slug` on the wire).
    ///
    /// - Returns `Ok(None)` strictly on uniform `404 Not Found` (zero matches OR `>1` pens
    ///   sharing `pk_recovery`).
    /// - Returns `Ok(Some(resp))` on unique `200 OK` match after validating `group_id`,
    ///   `dev_guard` relay metadata, and optional `recovery_wrap_cbor_hex` canonical CBOR.
    pub async fn lookup_recovery_pen(
        &self,
        sk_recovery: &Ed25519SecretKey,
        challenge_hex: &str,
    ) -> Result<Option<RecoveryLookupResponse>> {
        if challenge_hex.is_empty()
            || challenge_hex.len() > 512
            || !challenge_hex.len().is_multiple_of(2)
            || !challenge_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RegistryClientError::Config(
                "invalid recovery challenge_hex".to_owned(),
            ));
        }
        let body = serde_json::to_vec(&RecoveryLookupRequest { challenge_hex }).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing RecoveryLookupRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_recovery,
                Method::POST,
                "/v2/recovery/lookup",
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &resp_bytes)?;
        let wire: WireRecoveryLookupResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(format!(
                    "invalid /v2/recovery/lookup JSON response: {err}"
                ))
            })?;
        crate::dev_guard::reject_prod_registry_metadata_in_dev_client(
            &wire.pinned_relay_url,
            &wire.allowed_relay_urls,
        )
        .map_err(|err| RegistryClientError::Protocol(err.to_string()))?;
        let group_id = GroupId::from_hex(&wire.group_id)?;
        let recovery_wrap = match (
            wire.recovery_wrap_owner_epoch,
            wire.recovery_wrap_gmk_epoch,
            wire.recovery_wrap_cbor_hex,
        ) {
            (None, None, None) => None,
            (Some(owner_epoch), Some(gmk_epoch), Some(cbor_hex)) => {
                if owner_epoch < 1 || gmk_epoch < 1 {
                    return Err(RegistryClientError::Protocol(
                        "recovery lookup returned invalid zero recovery_wrap epoch".to_owned(),
                    ));
                }
                let raw_cbor = hex::decode(&cbor_hex).map_err(|err| {
                    RegistryClientError::Protocol(format!(
                        "invalid recovery_wrap_cbor_hex in /v2/recovery/lookup response: {err}"
                    ))
                })?;
                let wrapped_gmk = WrappedGmk::from_canonical_cbor(&raw_cbor)?;
                Some(RecoveryLookupWrap {
                    owner_epoch,
                    gmk_epoch,
                    wrapped_gmk,
                })
            }
            _ => {
                return Err(RegistryClientError::Protocol(
                    "registry /v2/recovery/lookup returned partial recovery_wrap metadata"
                        .to_owned(),
                ));
            }
        };
        Ok(Some(RecoveryLookupResponse {
            group_id,
            pinned_relay_url: wire.pinned_relay_url,
            allowed_relay_urls: wire.allowed_relay_urls,
            recovery_wrap,
        }))
    }
}
