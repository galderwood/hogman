//! Hardened HTTPS client implementation, request-proof signing, pagination,
//! and fail-closed response sanitization for `hogman-registry`.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use hogman_dag::{
    CanonicalCbor, CheckpointBlob, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GroupId,
    InviteId, InviteSubmission, SignedLogEntry, SubmitToken, SubmitTokenHash, WrappedGmk,
};
use http::{Method, StatusCode, header};
use url::Url;

use crate::state::validate_control_plane_url;

use super::types::{
    AppendEntryRequest, CreatePenRequest, PendingInviteView, RegisterInviteRequest,
    WireEntriesPage, WireErrorBody,
};
use super::{
    AppendEntryResponse, CreatePenResponse, DEFAULT_ENTRIES_PAGE_LIMIT, DEFAULT_REQUEST_TIMEOUT,
    EntriesMeta, HEADER_NONCE, HEADER_PUBKEY, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    MAX_RESPONSE_BYTES, MAX_TOTAL_SYNC_BYTES, MAX_TOTAL_SYNC_ENTRIES, REQUEST_AUTH_DOMAIN,
    RegisterInviteResponse, RegistryClientError, Result, StoredEntry, WrapUpload,
};

/// Hard upper bound on JSON error response bodies inspected for safe ASCII diagnostics.
pub(super) const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Maximum number of pages fetched during a single paginated entries sync (infinite-loop guard).
const MAX_ENTRIES_PAGES: usize = 10_000;

/// Normalizes a registry `url::Url` into its canonical lowercase ASCII `host[:port]` authority,
/// omitting default ports (`:443` for `https` and `:80` for `http`), matching `hogman-registry`'s
/// `normalize_authority` byte-for-byte.
pub fn normalized_url_authority(url: &Url) -> Result<String> {
    let host = url
        .host_str()
        .ok_or_else(|| RegistryClientError::Config("registry URL missing host".to_owned()))?
        .to_ascii_lowercase();
    if host.is_empty()
        || host.bytes().any(|b| {
            !b.is_ascii()
                || b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        })
    {
        return Err(RegistryClientError::Config(
            "registry URL host contains invalid authority characters".to_owned(),
        ));
    }
    match url.port() {
        Some(443) | Some(80) | None => Ok(host),
        Some(port) => Ok(format!("{host}:{port}")),
    }
}

/// Builds the canonical 7-line `\n`-terminated `hogman-registry-auth-v2` signing transcript
/// matching `hogman-registry/src/api.rs` byte-for-byte:
///
/// `hogman-registry-auth-v2\n{authority}\n{method}\n{path_and_query}\n{ts}\n{nonce_hex}\n{body_blake3_hex}\n`
pub fn canonical_request_auth_message(
    authority: &str,
    method: &str,
    path_and_query: &str,
    timestamp_unix: i64,
    nonce_hex: &str,
    body: &[u8],
) -> Vec<u8> {
    let body_blake3_hex = hex::encode(blake3::hash(body).as_bytes());
    format!(
        "{REQUEST_AUTH_DOMAIN}\n{authority}\n{method}\n{path_and_query}\n{timestamp_unix}\n{nonce_hex}\n{body_blake3_hex}\n"
    )
    .into_bytes()
}

fn generate_nonce_hex() -> Result<String> {
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| RegistryClientError::Protocol("OS CSPRNG failed generating nonce".to_owned()))?;
    Ok(hex::encode(nonce))
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Hardened HTTPS client for `hogman-registry`.
#[derive(Debug, Clone)]
pub struct RegistryClient {
    base_url: Url,
    base_path_prefix: String,
    authority: String,
    http: reqwest::Client,
}

impl RegistryClient {
    /// Constructs a new [`RegistryClient`] enforcing HTTPS-by-default (plaintext `http://`
    /// allowed ONLY when `allow_insecure_http == true` AND host is strictly loopback),
    /// zero redirects, and a 30-second request timeout.
    pub fn new(base_url: Url, allow_insecure_http: bool) -> Result<Self> {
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

        let http = reqwest::Client::builder()
            .https_only(!allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| {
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

    fn build_path_and_url(&self, rel_path_and_query: &str) -> (String, String) {
        let full_path_and_query = format!("{}{rel_path_and_query}", self.base_path_prefix);
        let full_url = format!(
            "{}{rel_path_and_query}",
            self.base_url.as_str().trim_end_matches('/')
        );
        (full_path_and_query, full_url)
    }

    async fn send_signed(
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

    async fn send_signed_bounded(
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

        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(format!("{url}: {err}")))?;
        let status = resp.status();
        let bytes = read_bounded_response(resp, max_response_bytes).await?;
        Ok((status, bytes))
    }

    /// Creates a new pen on `hogman-registry` (`POST /v2/pens`).
    pub async fn create_pen(
        &self,
        sk_owner: &Ed25519SecretKey,
        genesis_entry: &SignedLogEntry,
        genesis_wraps: &[WrapUpload],
    ) -> Result<CreatePenResponse> {
        let entry_cbor = genesis_entry.to_canonical_cbor()?;
        let payload = CreatePenRequest {
            entry_cbor_hex: hex::encode(&entry_cbor),
            wraps: genesis_wraps,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing CreatePenRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed(sk_owner, Method::POST, "/v2/pens", body, Some("application/json"))
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid CreatePenResponse JSON: {err}"))
        })
    }

    /// Registers Step 1 of a 2-step invite (`POST /v2/pens/{group_id}/invites`).
    /// Registry only receives `BLAKE3(submit_token)` and NEVER sees `bind_key`.
    pub async fn register_invite(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
        submit_token_hash: &SubmitTokenHash,
        ttl_secs: u64,
    ) -> Result<RegisterInviteResponse> {
        let rel_path = format!("/v2/pens/{}/invites", group_id.to_hex());
        let payload = RegisterInviteRequest {
            invite_id: hex::encode(invite_id.as_bytes()),
            submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
            ttl_secs,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(format!("failed serializing RegisterInviteRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed(sk_owner, Method::POST, &rel_path, body, Some("application/json"))
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid RegisterInviteResponse JSON: {err}"))
        })
    }

    /// Submits Step 2 of a 2-step invite (`POST /v2/pens/{group_id}/invites/{invite_id}/submit`)
    /// authenticated strictly by `Authorization: Bearer <submit_token>`.
    pub async fn submit_invite(
        &self,
        group_id: &GroupId,
        invite_id: &InviteId,
        submit_token: &SubmitToken,
        submission_cbor: &[u8],
    ) -> Result<()> {
        let rel_path = format!(
            "/v2/pens/{}/invites/{}/submit",
            group_id.to_hex(),
            hex::encode(invite_id.as_bytes()),
        );
        let (_, url) = self.build_path_and_url(&rel_path);
        let bearer = format!("Bearer {}", hex::encode(submit_token.as_bytes()));
        let resp = self
            .http
            .post(&url)
            .header(header::HOST, &self.authority)
            .header(header::AUTHORIZATION, bearer)
            .header(header::CONTENT_TYPE, "application/cbor")
            .body(submission_cbor.to_vec())
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(format!("{url}: {err}")))?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_RESPONSE_BYTES).await?;
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }

    /// Owner fetches a submitted Step-2 [`InviteSubmission`] (`GET /v2/pens/{group_id}/invites/{invite_id}`).
    pub async fn get_invite_submission(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<InviteSubmission> {
        let rel_path = format!(
            "/v2/pens/{}/invites/{}",
            group_id.to_hex(),
            hex::encode(invite_id.as_bytes()),
        );
        let (status, resp_bytes) = self
            .send_signed(sk_owner, Method::GET, &rel_path, Vec::new(), None)
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let view: PendingInviteView = serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid PendingInviteView JSON: {err}"))
        })?;
        if !view.submitted {
            return Err(RegistryClientError::Protocol(
                "invite has not been submitted by the invitee yet".to_owned(),
            ));
        }
        let hex_cbor = view.submission_cbor_hex.ok_or_else(|| {
            RegistryClientError::Protocol(
                "registry returned submitted=true without submission_cbor_hex".to_owned(),
            )
        })?;
        let raw_cbor = hex::decode(&hex_cbor).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid submission_cbor_hex: {err}"))
        })?;
        Ok(InviteSubmission::from_canonical_cbor(&raw_cbor)?)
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
            .send_signed(sk_signer, Method::POST, &rel_path, body, Some("application/json"))
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid AppendEntryResponse JSON: {err}"))
        })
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
}

fn is_safe_printable_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

pub(super) fn ensure_success_status(status: StatusCode, body: &[u8]) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let canonical = status
        .canonical_reason()
        .unwrap_or("unexpected HTTP status")
        .to_owned();
    let message = if body.len() <= MAX_ERROR_BODY_BYTES
        && let Ok(parsed) = serde_json::from_slice::<WireErrorBody>(body)
        && is_safe_printable_ascii(&parsed.error)
    {
        parsed.error
    } else {
        canonical
    };
    Err(RegistryClientError::HttpStatus {
        status: status.as_u16(),
        message,
    })
}

async fn read_bounded_response(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(RegistryClientError::Protocol(format!(
            "registry HTTP response Content-Length {cl} exceeds maximum {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| RegistryClientError::Transport(format!("failed reading response body: {err}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RegistryClientError::Protocol(format!(
                "registry HTTP response body exceeded maximum {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
