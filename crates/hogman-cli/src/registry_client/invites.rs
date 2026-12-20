//! 1-key 2-step invite HTTP endpoints on [`RegistryClient`]:
//! - `POST /v2/pens/{group_id}/invites` (Step-1 owner registration + optional encrypted bundle)
//! - `POST /v2/invites/{invite_id}/bundle` (read-only encrypted bundle fetch via `fetch_token`)
//! - `POST /v2/pens/{group_id}/invites/{invite_id}/submit` (single-use Step-2 submission)
//! - `GET /v2/pens/{group_id}/invites/{invite_id}` (owner submission polling)

use bytes::Bytes;
use hogman_dag::{
    CanonicalCbor, Ed25519PublicKey, Ed25519SecretKey, EncryptedInviteBundle, FetchToken,
    FetchTokenHash, GroupId, INVITE_BUNDLE_MAX_BYTES, InviteId, InviteSubmission,
    SealedDeviceAddEnvelope, SubmitToken, SubmitTokenHash,
};
use http::{Method, StatusCode, header};
use zeroize::Zeroizing;

use super::client::RegistryClient;
use super::types::{
    FetchInviteBundleRequest, FetchInviteBundleResponse, PendingInviteView, RegisterInviteRequest,
    WireListPendingDeviceAddInvitesResponse,
};
use super::wire::{ensure_success_status, read_bounded_response, redact_invite_tokens};
use super::{
    MAX_DEVICE_ADD_ENVELOPE_BYTES, MAX_DIRECTORY_BODY_BYTES, MAX_SMALL_BODY_BYTES,
    PendingDeviceAddInviteItem, RegisterInviteResponse, RegistryClientError, Result,
};

impl RegistryClient {
    /// Registers Step 1 of a 2-step invite (`POST /v2/pens/{group_id}/invites`).
    ///
    /// Optionally attaches `(fetch_token_hash, enc_bundle)` for 1-key `hoginv_` joins.
    /// Registry NEVER receives `invite_secret`, `bind_key`, or `invite_meta_key`.
    pub async fn register_invite(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
        submit_token_hash: &SubmitTokenHash,
        ttl_secs: u64,
        bundle_upload: Option<(&FetchTokenHash, &EncryptedInviteBundle)>,
    ) -> Result<RegisterInviteResponse> {
        let (fetch_token_hash_hex, enc_bundle_cbor_hex) = match bundle_upload {
            Some((fth, enc_bundle)) => {
                let raw = enc_bundle.to_canonical_cbor()?;
                if raw.len() > INVITE_BUNDLE_MAX_BYTES {
                    return Err(RegistryClientError::Protocol(format!(
                        "EncryptedInviteBundle ({} bytes) exceeds maximum {INVITE_BUNDLE_MAX_BYTES} bytes",
                        raw.len()
                    )));
                }
                (Some(hex::encode(fth.as_bytes())), Some(hex::encode(raw)))
            }
            None => (None, None),
        };

        let rel_path = format!("/v2/pens/{}/invites", group_id.to_hex());
        let payload = RegisterInviteRequest {
            invite_id: hex::encode(invite_id.as_bytes()),
            submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
            ttl_secs,
            fetch_token_hash_hex,
            enc_bundle_cbor_hex,
            sealed_device_add_envelope_cbor_hex: None,
            submitted_device_pubkey_hex: None,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "failed serializing RegisterInviteRequest: {err}"
            )))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_owner,
                Method::POST,
                &rel_path,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "invalid RegisterInviteResponse JSON: {err}"
            )))
        })
    }

    /// Registers a member-initiated personal `device add` invite (`POST /v2/pens/{group_id}/invites`),
    /// authenticated with the active member device's `sk_requester` and attaching the signed
    /// [`SealedDeviceAddEnvelope`] sealing ONLY `(bind_key, invite_meta_key)` to `owner_ek`.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_device_add_invite(
        &self,
        sk_requester: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
        submit_token_hash: &SubmitTokenHash,
        ttl_secs: u64,
        fetch_token_hash: &FetchTokenHash,
        enc_bundle: &EncryptedInviteBundle,
        sealed_envelope: &SealedDeviceAddEnvelope,
    ) -> Result<RegisterInviteResponse> {
        let bundle_cbor = enc_bundle.to_canonical_cbor()?;
        if bundle_cbor.len() > INVITE_BUNDLE_MAX_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "EncryptedInviteBundle ({} bytes) exceeds maximum {INVITE_BUNDLE_MAX_BYTES} bytes",
                bundle_cbor.len()
            )));
        }
        let env_cbor = sealed_envelope.to_canonical_cbor()?;
        if env_cbor.len() > MAX_DEVICE_ADD_ENVELOPE_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "SealedDeviceAddEnvelope ({} bytes) exceeds maximum {MAX_DEVICE_ADD_ENVELOPE_BYTES} bytes",
                env_cbor.len()
            )));
        }

        let rel_path = format!("/v2/pens/{}/invites", group_id.to_hex());
        let payload = RegisterInviteRequest {
            invite_id: hex::encode(invite_id.as_bytes()),
            submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
            ttl_secs,
            fetch_token_hash_hex: Some(hex::encode(fetch_token_hash.as_bytes())),
            enc_bundle_cbor_hex: Some(hex::encode(bundle_cbor)),
            sealed_device_add_envelope_cbor_hex: Some(hex::encode(env_cbor)),
            submitted_device_pubkey_hex: None,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "failed serializing device-add RegisterInviteRequest: {err}"
            )))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_requester,
                Method::POST,
                &rel_path,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "invalid RegisterInviteResponse JSON: {err}"
            )))
        })
    }

    /// Registers a member-opened Timed Door v2 `SealedDeviceAddEnvelope` (`POST /v2/pens/{group_id}/invites`),
    /// reusing the exact `device add` endpoint, caps (`3/device`, `20/pen`), and owner `approve` queue.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_door_device_add_invite(
        &self,
        sk_requester: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
        submit_token_hash: &SubmitTokenHash,
        ttl_secs: u64,
        submitted_device_pubkey: &Ed25519PublicKey,
        sealed_envelope: &SealedDeviceAddEnvelope,
    ) -> Result<RegisterInviteResponse> {
        let env_cbor = sealed_envelope.to_canonical_cbor()?;
        if env_cbor.len() > MAX_DEVICE_ADD_ENVELOPE_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "SealedDeviceAddEnvelope ({} bytes) exceeds maximum {MAX_DEVICE_ADD_ENVELOPE_BYTES} bytes",
                env_cbor.len()
            )));
        }
        let rel_path = format!("/v2/pens/{}/invites", group_id.to_hex());
        let payload = RegisterInviteRequest {
            invite_id: hex::encode(invite_id.as_bytes()),
            submit_token_hash: hex::encode(submit_token_hash.as_bytes()),
            ttl_secs,
            fetch_token_hash_hex: None,
            enc_bundle_cbor_hex: None,
            sealed_device_add_envelope_cbor_hex: Some(hex::encode(env_cbor)),
            submitted_device_pubkey_hex: Some(submitted_device_pubkey.to_hex()),
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "failed serializing door device-add RegisterInviteRequest: {err}"
            )))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_requester,
                Method::POST,
                &rel_path,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "invalid RegisterInviteResponse JSON: {err}"
            )))
        })
    }

    /// Owner lists pending member-initiated `device add` invites (`GET /v2/pens/{group_id}/invites`).
    ///
    /// Returns `Ok(Vec::new())` cleanly on HTTP `404` or `405` when communicating with an older
    /// pre-v0.2.2 registry that does not implement listing pending device-add invites.
    pub async fn list_pending_device_add_invites(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
    ) -> Result<Vec<PendingDeviceAddInviteItem>> {
        let rel_path = format!("/v2/pens/{}/invites", group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_owner,
                Method::GET,
                &rel_path,
                Vec::new(),
                None,
                MAX_DIRECTORY_BODY_BYTES,
            )
            .await?;
        if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
            return Ok(Vec::new());
        }
        ensure_success_status(status, &resp_bytes)?;
        let parsed: WireListPendingDeviceAddInvitesResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|err| {
            RegistryClientError::Protocol(format!(
                "invalid pending device-add invites list JSON: {err}"
            ))
        })?;
        let resp_gid = GroupId::from_hex(&parsed.group_id)?;
        if resp_gid != *group_id {
            return Err(RegistryClientError::Protocol(format!(
                "registry /invites returned mismatched group_id {}",
                parsed.group_id
            )));
        }
        let mut out = Vec::with_capacity(parsed.invites.len());
        for item in parsed.invites {
            let parsed_item: Result<PendingDeviceAddInviteItem> = (|| {
                let raw_id = hex::decode(&item.invite_id).map_err(|err| {
                    RegistryClientError::Protocol(format!("invalid invite_id hex: {err}"))
                })?;
                let id_arr: [u8; 16] = raw_id.try_into().map_err(|_| {
                    RegistryClientError::Protocol("invite_id must be 16 bytes".to_owned())
                })?;
                let invite_id = InviteId(id_arr);

                let requester_device_pubkey =
                    Ed25519PublicKey::from_hex(&item.requester_device_pubkey)?;
                requester_device_pubkey.validate()?;

                if item.sealed_device_add_envelope_cbor_hex.len()
                    > MAX_DEVICE_ADD_ENVELOPE_BYTES * 2
                {
                    return Err(RegistryClientError::Protocol(format!(
                        "sealed_device_add_envelope_cbor_hex exceeds maximum {MAX_DEVICE_ADD_ENVELOPE_BYTES} byte limit"
                    )));
                }
                let env_cbor =
                    hex::decode(&item.sealed_device_add_envelope_cbor_hex).map_err(|err| {
                        RegistryClientError::Protocol(format!(
                            "invalid sealed_device_add_envelope_cbor_hex: {err}"
                        ))
                    })?;
                if env_cbor.len() > MAX_DEVICE_ADD_ENVELOPE_BYTES {
                    return Err(RegistryClientError::Protocol(format!(
                        "SealedDeviceAddEnvelope ({} bytes) exceeds maximum {MAX_DEVICE_ADD_ENVELOPE_BYTES} bytes",
                        env_cbor.len()
                    )));
                }
                // Validate envelope CBOR shape early.
                let _ = SealedDeviceAddEnvelope::from_canonical_cbor(&env_cbor)?;

                let step2_submission_cbor = match item.submission_cbor_hex {
                    Some(sub_hex) => {
                        if sub_hex.len() > MAX_SMALL_BODY_BYTES * 2 {
                            return Err(RegistryClientError::Protocol(
                                "submission_cbor_hex exceeds maximum allowed size".to_owned(),
                            ));
                        }
                        let raw = hex::decode(&sub_hex).map_err(|err| {
                            RegistryClientError::Protocol(format!(
                                "invalid submission_cbor_hex: {err}"
                            ))
                        })?;
                        Some(raw)
                    }
                    None => None,
                };

                Ok(PendingDeviceAddInviteItem {
                    invite_id,
                    requester_device_pubkey,
                    sealed_device_add_envelope_cbor: env_cbor,
                    step2_submission_cbor,
                    expires_at_unix: item.expires_at,
                })
            })();
            match parsed_item {
                Ok(valid) => out.push(valid),
                Err(err) => {
                    tracing::warn!(
                        group_id = %group_id.to_hex(),
                        %err,
                        "skipping malformed pending device-add invite item from registry"
                    );
                }
            }
        }
        Ok(out)
    }

    /// Fetches the owner-encrypted [`EncryptedInviteBundle`] read-only using `fetch_token`
    /// (`POST /v2/invites/{invite_id}/bundle`), capping response bytes at [`MAX_SMALL_BODY_BYTES`],
    /// validating canonical CBOR `<= 4096` bytes, and redacting any `hoginv_` token from errors.
    pub async fn fetch_invite_bundle(
        &self,
        invite_id: &InviteId,
        fetch_token: &FetchToken,
    ) -> Result<EncryptedInviteBundle> {
        let rel_path = format!("/v2/invites/{}/bundle", invite_id.to_hex());
        let (_, url) = self.build_path_and_url(&rel_path);
        let payload = FetchInviteBundleRequest {
            fetch_token_hex: hex::encode(fetch_token.as_bytes()),
        };
        let body = Zeroizing::new(serde_json::to_vec(&payload).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "failed serializing FetchInviteBundleRequest: {err}"
            )))
        })?);
        // Immediately drop (and ZeroizeOnDrop) `payload.fetch_token_hex` before network I/O.
        drop(payload);
        // Transfer ownership of the Zeroizing buffer into `Bytes::from_owner` so reqwest
        // sends zero extra copies and automatically zeroizes the request body bytes on drop.
        let owned_body = Bytes::from_owner(body);

        let resp = self
            .http
            .post(&url)
            .header(header::HOST, &self.authority)
            .header(header::CONTENT_TYPE, "application/json")
            .body(owned_body)
            .send()
            .await
            .map_err(|err| {
                RegistryClientError::Transport(redact_invite_tokens(&format!("{url}: {err}")))
            })?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES)
            .await
            .map_err(redact_registry_err)?;
        ensure_success_status(status, &resp_bytes)?;

        let parsed: FetchInviteBundleResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(redact_invite_tokens(&format!(
                    "invalid FetchInviteBundleResponse JSON: {err}"
                )))
            })?;
        if parsed.enc_bundle_cbor_hex.len() > INVITE_BUNDLE_MAX_BYTES * 2 {
            return Err(RegistryClientError::Protocol(format!(
                "enc_bundle_cbor_hex exceeds maximum {INVITE_BUNDLE_MAX_BYTES} byte limit"
            )));
        }
        let raw_cbor = hex::decode(&parsed.enc_bundle_cbor_hex).map_err(|err| {
            RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "invalid enc_bundle_cbor_hex: {err}"
            )))
        })?;
        if raw_cbor.len() > INVITE_BUNDLE_MAX_BYTES {
            return Err(RegistryClientError::Protocol(format!(
                "EncryptedInviteBundle ({} bytes) exceeds maximum {INVITE_BUNDLE_MAX_BYTES} byte limit",
                raw_cbor.len()
            )));
        }
        EncryptedInviteBundle::from_canonical_cbor(&raw_cbor).map_err(|err| match err {
            hogman_dag::DagError::CanonicalCbor(msg) => RegistryClientError::Dag(
                hogman_dag::DagError::CanonicalCbor(redact_invite_tokens(&msg)),
            ),
            other => RegistryClientError::Protocol(redact_invite_tokens(&format!(
                "invalid EncryptedInviteBundle CBOR: {other}"
            ))),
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
        let bearer = Zeroizing::new(format!("Bearer {}", hex::encode(submit_token.as_bytes())));
        let resp = self
            .http
            .post(&url)
            .header(header::HOST, &self.authority)
            .header(header::AUTHORIZATION, bearer.as_str())
            .header(header::CONTENT_TYPE, "application/cbor")
            .body(submission_cbor.to_vec())
            .send()
            .await
            .map_err(|err| {
                RegistryClientError::Transport(redact_invite_tokens(&format!("{url}: {err}")))
            })?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES)
            .await
            .map_err(redact_registry_err)?;
        if status == StatusCode::CONFLICT {
            return Err(RegistryClientError::HttpStatus {
                status: StatusCode::CONFLICT.as_u16(),
                message: "invite key was already used (single-use invite token may have leaked)"
                    .to_owned(),
            });
        }
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }

    /// Owner polls a registered invite (`GET /v2/pens/{group_id}/invites/{invite_id}`),
    /// returning `Ok(None)` when the invitee has not submitted Step 2 yet.
    pub async fn get_invite_submission_opt(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<Option<InviteSubmission>> {
        let rel_path = format!(
            "/v2/pens/{}/invites/{}",
            group_id.to_hex(),
            hex::encode(invite_id.as_bytes()),
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_owner,
                Method::GET,
                &rel_path,
                Vec::new(),
                None,
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let view: PendingInviteView = serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid PendingInviteView JSON: {err}"))
        })?;
        if !view.submitted {
            return Ok(None);
        }
        let hex_cbor = view.submission_cbor_hex.ok_or_else(|| {
            RegistryClientError::Protocol(
                "registry returned submitted=true without submission_cbor_hex".to_owned(),
            )
        })?;
        let raw_cbor = hex::decode(&hex_cbor).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid submission_cbor_hex: {err}"))
        })?;
        Ok(Some(InviteSubmission::from_canonical_cbor(&raw_cbor)?))
    }

    /// Owner fetches a submitted Step-2 [`InviteSubmission`] (`GET /v2/pens/{group_id}/invites/{invite_id}`).
    pub async fn get_invite_submission(
        &self,
        sk_owner: &Ed25519SecretKey,
        group_id: &GroupId,
        invite_id: &InviteId,
    ) -> Result<InviteSubmission> {
        self.get_invite_submission_opt(sk_owner, group_id, invite_id)
            .await?
            .ok_or_else(|| {
                RegistryClientError::Protocol(
                    "invite has not been submitted by the invitee yet".to_owned(),
                )
            })
    }
}

fn redact_registry_err(err: RegistryClientError) -> RegistryClientError {
    match err {
        RegistryClientError::Config(m) => RegistryClientError::Config(redact_invite_tokens(&m)),
        RegistryClientError::Transport(m) => {
            RegistryClientError::Transport(redact_invite_tokens(&m))
        }
        RegistryClientError::HttpStatus { status, message } => RegistryClientError::HttpStatus {
            status,
            message: redact_invite_tokens(&message),
        },
        RegistryClientError::Protocol(m) => RegistryClientError::Protocol(redact_invite_tokens(&m)),
        RegistryClientError::Dag(e) => RegistryClientError::Dag(e),
    }
}
