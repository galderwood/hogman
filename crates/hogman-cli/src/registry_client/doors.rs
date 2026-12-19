//! Timed Door (`hogman open` -> `hogman join <code>`) HTTP client methods on [`RegistryClient`].

use bytes::Bytes;
use hogman_dag::{
    CanonicalCbor, CloseDoorPayload, DoorHeartbeatPayload, Ed25519SecretKey, GroupId,
    OpenDoorPayload, SealedDoorKnockMeta, is_valid_door_code, sign_close_door, sign_door_heartbeat,
    sign_open_door,
};
use http::{Method, StatusCode, header};
use serde::{Deserialize, Serialize};

use super::client::RegistryClient;
use super::wire::{ensure_success_status, read_bounded_response};
use super::{MAX_SMALL_BODY_BYTES, RegistryClientError, Result};

/// Hard upper bound on `GET /v2/pens/{group_id}/doors/{window_id}/knocks` response bodies (256 KiB).
/// Accommodates up to `DOOR_MAX_LIFETIME_KNOCKS` full revealed knock entries without truncation.
pub(crate) const MAX_DOOR_KNOCKS_BODY_BYTES: usize = 256 * 1024;

/// Returns `true` iff `knock_id_hex` is exact 32 lowercase ASCII hex chars (`[0-9a-f]{32}`).
fn is_valid_knock_id_hex(knock_id_hex: &str) -> bool {
    knock_id_hex.len() == 32
        && knock_id_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ensure_valid_knock_id(knock_id_hex: &str) -> Result<()> {
    if !is_valid_knock_id_hex(knock_id_hex) {
        return Err(RegistryClientError::Protocol(
            "invalid knock_id_hex: expected exactly 32 lowercase hex chars".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_valid_door_code(door_code: &str) -> Result<()> {
    if !is_valid_door_code(door_code) {
        return Err(RegistryClientError::Protocol(
            "invalid door_code format".to_owned(),
        ));
    }
    Ok(())
}

/// Wire request body for `POST /v2/pens/{group_id}/doors`.
#[derive(Debug, Serialize)]
struct OpenDoorRequest {
    open_payload_cbor_hex: String,
    opener_sig_hex: String,
}

/// Wire response body for `POST /v2/pens/{group_id}/doors`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OpenDoorResponse {
    pub window_id_hex: String,
    pub door_code: String,
    pub opened_at_unix: i64,
    pub lease_expires_at_unix: i64,
    #[serde(default)]
    pub hard_expires_at_unix: Option<i64>,
    pub max_knocks: u32,
}

/// Wire request body for `POST /v2/pens/{group_id}/doors/{window_id}/heartbeat`.
#[derive(Debug, Serialize)]
struct DoorHeartbeatRequest {
    heartbeat_cbor_hex: String,
    opener_sig_hex: String,
}

/// Wire response body for `POST /v2/pens/{group_id}/doors/{window_id}/heartbeat`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DoorHeartbeatResponse {
    pub ok: bool,
    pub lease_expires_at_unix: i64,
    pub closed: bool,
}

/// Wire request body for `POST /v2/pens/{group_id}/doors/{window_id}/close`.
#[derive(Debug, Serialize)]
struct CloseDoorRequest {
    close_cbor_hex: String,
    opener_sig_hex: String,
}

/// Wire knock entry returned to the opener by `GET /v2/pens/{group_id}/doors/{window_id}/knocks`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DoorKnockView {
    pub knock_id_hex: String,
    pub commitment_hex: String,
    pub sealed_meta_cbor_hex: String,
    pub state: String,
    #[serde(default)]
    pub n_opener_hex: Option<String>,
    #[serde(default)]
    pub pk_joiner_hex: Option<String>,
    #[serde(default)]
    pub joiner_kem_pub_cbor_hex: Option<String>,
    #[serde(default)]
    pub n_j_hex: Option<String>,
    #[serde(default)]
    pub pop_sig_hex: Option<String>,
    #[serde(default)]
    pub device_pop_sig_hex: Option<String>,
    #[serde(default)]
    pub expires_at_unix: i64,
}

#[derive(Debug, Deserialize)]
struct ListDoorKnocksResponse {
    knocks: Vec<DoorKnockView>,
}

/// Wire request body for `POST /v2/pens/{group_id}/doors/{window_id}/knocks/{knock_id}/challenge`.
#[derive(Debug, Serialize)]
struct ChallengeDoorKnockRequest {
    n_opener_hex: String,
}

/// Wire request body for `POST /v2/pens/{group_id}/doors/{window_id}/knocks/{knock_id}/resolve`.
#[derive(Debug, Serialize)]
struct ResolveDoorKnockRequest {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pen_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pen_apex: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    relay_urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite_id_hex: Option<String>,
}

/// Public door descriptor returned by `GET /v2/doors/{code}` (uniform 404 when unavailable).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PublicDoorInfo {
    pub group_id_hex: String,
    pub window_id_hex: String,
    pub open_payload_cbor_hex: String,
    pub opener_sig_hex: String,
    #[serde(default)]
    pub hard_expires_at_unix: Option<i64>,
}

/// Wire request body for `POST /v2/doors/{code}/knocks`.
#[derive(Debug, Serialize)]
struct SubmitDoorKnockCommitRequest {
    knock_id_hex: String,
    commitment_hex: String,
    sealed_meta_cbor_hex: String,
}

/// Wire response body for `POST /v2/doors/{code}/knocks`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SubmitDoorKnockCommitResponse {
    pub knock_id_hex: String,
    pub knock_token_hex: String,
    pub expires_at_unix: i64,
}

/// Wire response body for `GET /v2/doors/{code}/knocks/{knock_id}`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JoinerKnockStatus {
    pub state: String,
    #[serde(default)]
    pub n_opener_hex: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub pen_slug: Option<String>,
    #[serde(default)]
    pub pen_apex: Option<String>,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default)]
    pub invite_id_hex: Option<String>,
}

/// Wire request body for `POST /v2/doors/{code}/knocks/{knock_id}/reveal`.
#[derive(Debug, Serialize)]
struct SubmitDoorKnockRevealRequest {
    pk_joiner_hex: String,
    joiner_kem_pub_cbor_hex: String,
    n_j_hex: String,
    pop_sig_hex: String,
    device_pop_sig_hex: String,
}

impl RegistryClient {
    /// Opens a foreground Timed Door (`POST /v2/pens/{group_id}/doors`).
    pub async fn open_door(
        &self,
        sk_auth: &Ed25519SecretKey,
        payload: &OpenDoorPayload,
    ) -> Result<OpenDoorResponse> {
        let sig = sign_open_door(payload, sk_auth)?;
        let cbor = payload.to_canonical_cbor()?;
        let body = serde_json::to_vec(&OpenDoorRequest {
            open_payload_cbor_hex: hex::encode(&cbor),
            opener_sig_hex: hex::encode(sig.as_bytes()),
        })
        .map_err(|err| {
            RegistryClientError::Protocol(format!("serialize OpenDoorRequest: {err}"))
        })?;
        let rel = format!("/v2/pens/{}/doors", payload.group_id.to_hex());
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::POST,
                &rel,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid OpenDoorResponse JSON: {err}"))
        })
    }

    /// Sends a signed monotonic heartbeat extending the door's rolling lease (`<= 60s`).
    pub async fn door_heartbeat(
        &self,
        sk_auth: &Ed25519SecretKey,
        payload: &DoorHeartbeatPayload,
    ) -> Result<DoorHeartbeatResponse> {
        let sig = sign_door_heartbeat(payload, sk_auth)?;
        let cbor = payload.to_canonical_cbor()?;
        let body = serde_json::to_vec(&DoorHeartbeatRequest {
            heartbeat_cbor_hex: hex::encode(&cbor),
            opener_sig_hex: hex::encode(sig.as_bytes()),
        })
        .map_err(|err| {
            RegistryClientError::Protocol(format!("serialize DoorHeartbeatRequest: {err}"))
        })?;
        let rel = format!(
            "/v2/pens/{}/doors/{}/heartbeat",
            payload.group_id.to_hex(),
            hex::encode(payload.window_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::POST,
                &rel,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid DoorHeartbeatResponse JSON: {err}"))
        })
    }

    /// Lists active knocks for a live door window.
    pub async fn list_door_knocks(
        &self,
        sk_auth: &Ed25519SecretKey,
        group_id: &GroupId,
        window_id: &[u8; 16],
    ) -> Result<Vec<DoorKnockView>> {
        let rel = format!(
            "/v2/pens/{}/doors/{}/knocks",
            group_id.to_hex(),
            hex::encode(window_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::GET,
                &rel,
                Vec::new(),
                None,
                MAX_DOOR_KNOCKS_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        let parsed: ListDoorKnocksResponse =
            serde_json::from_slice(&resp_bytes).map_err(|err| {
                RegistryClientError::Protocol(format!("invalid ListDoorKnocksResponse JSON: {err}"))
            })?;
        Ok(parsed.knocks)
    }

    /// Releases the opener's fresh 256-bit `n_opener` challenge after receiving joiner commitment `C`.
    pub async fn challenge_door_knock(
        &self,
        sk_auth: &Ed25519SecretKey,
        group_id: &GroupId,
        window_id: &[u8; 16],
        knock_id_hex: &str,
        n_opener: &[u8; 32],
    ) -> Result<()> {
        ensure_valid_knock_id(knock_id_hex)?;
        let rel = format!(
            "/v2/pens/{}/doors/{}/knocks/{}/challenge",
            group_id.to_hex(),
            hex::encode(window_id),
            knock_id_hex
        );
        let body = serde_json::to_vec(&ChallengeDoorKnockRequest {
            n_opener_hex: hex::encode(n_opener),
        })
        .map_err(|err| {
            RegistryClientError::Protocol(format!("serialize ChallengeDoorKnockRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::POST,
                &rel,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }

    /// Records the opener's decision (`approved`, `pending_owner_approval`, or `rejected`) for a knock.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_door_knock(
        &self,
        sk_auth: &Ed25519SecretKey,
        group_id: &GroupId,
        window_id: &[u8; 16],
        knock_id_hex: &str,
        decision: &str,
        message: Option<&str>,
        pen_slug: Option<&str>,
        pen_apex: Option<&str>,
        relay_urls: &[String],
        invite_id_hex: Option<&str>,
    ) -> Result<()> {
        ensure_valid_knock_id(knock_id_hex)?;
        let rel = format!(
            "/v2/pens/{}/doors/{}/knocks/{}/resolve",
            group_id.to_hex(),
            hex::encode(window_id),
            knock_id_hex
        );
        let body = serde_json::to_vec(&ResolveDoorKnockRequest {
            status: decision.to_owned(),
            message: message.map(str::to_owned),
            pen_slug: pen_slug.map(str::to_owned),
            pen_apex: pen_apex.map(str::to_owned),
            relay_urls: relay_urls.to_vec(),
            invite_id_hex: invite_id_hex.map(str::to_owned),
        })
        .map_err(|err| {
            RegistryClientError::Protocol(format!("serialize ResolveDoorKnockRequest: {err}"))
        })?;
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::POST,
                &rel,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }

    /// Sends an explicit signed close for the foreground door.
    pub async fn close_door(
        &self,
        sk_auth: &Ed25519SecretKey,
        payload: &CloseDoorPayload,
    ) -> Result<()> {
        let sig = sign_close_door(payload, sk_auth)?;
        let cbor = payload.to_canonical_cbor()?;
        let body = serde_json::to_vec(&CloseDoorRequest {
            close_cbor_hex: hex::encode(&cbor),
            opener_sig_hex: hex::encode(sig.as_bytes()),
        })
        .map_err(|err| {
            RegistryClientError::Protocol(format!("serialize CloseDoorRequest: {err}"))
        })?;
        let rel = format!(
            "/v2/pens/{}/doors/{}/close",
            payload.group_id.to_hex(),
            hex::encode(payload.window_id)
        );
        let (status, resp_bytes) = self
            .send_signed_bounded(
                sk_auth,
                Method::POST,
                &rel,
                body,
                Some("application/json"),
                MAX_SMALL_BODY_BYTES,
            )
            .await?;
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }

    /// Public joiner: fetches signed metadata for an open door code (`GET /v2/doors/{code}`).
    pub async fn fetch_door_info(&self, door_code: &str) -> Result<Option<PublicDoorInfo>> {
        ensure_valid_door_code(door_code)?;
        let rel = format!("/v2/doors/{door_code}");
        let url = self.build_path_and_url(&rel).1;
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(err.to_string()))?;
        let status = resp.status();
        let body = read_bounded_response(resp, MAX_SMALL_BODY_BYTES).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success_status(status, &body)?;
        let info: PublicDoorInfo = serde_json::from_slice(&body).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid PublicDoorInfo JSON: {err}"))
        })?;
        Ok(Some(info))
    }

    /// Public joiner: uploads commitment `C` + sealed `{handle, device_name}` (`POST /v2/doors/{code}/knocks`).
    pub async fn submit_door_knock_commit(
        &self,
        door_code: &str,
        knock_id: &[u8; 16],
        commitment: &[u8; 32],
        sealed_meta: &SealedDoorKnockMeta,
    ) -> Result<SubmitDoorKnockCommitResponse> {
        ensure_valid_door_code(door_code)?;
        let rel = format!("/v2/doors/{door_code}/knocks");
        let url = self.build_path_and_url(&rel).1;
        let meta_cbor = sealed_meta.to_canonical_cbor()?;
        let body = serde_json::to_vec(&SubmitDoorKnockCommitRequest {
            knock_id_hex: hex::encode(knock_id),
            commitment_hex: hex::encode(commitment),
            sealed_meta_cbor_hex: hex::encode(&meta_cbor),
        })
        .map_err(|err| RegistryClientError::Protocol(format!("serialize knock commit: {err}")))?;
        let resp = self
            .http
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Bytes::from(body))
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(err.to_string()))?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES).await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes).map_err(|err| {
            RegistryClientError::Protocol(format!("invalid knock commit response JSON: {err}"))
        })
    }

    /// Public joiner: polls knock status with `Authorization: Bearer <knock_token>`.
    pub async fn poll_door_knock(
        &self,
        door_code: &str,
        knock_id_hex: &str,
        knock_token_hex: &str,
    ) -> Result<JoinerKnockStatus> {
        ensure_valid_door_code(door_code)?;
        ensure_valid_knock_id(knock_id_hex)?;
        let rel = format!("/v2/doors/{door_code}/knocks/{knock_id_hex}");
        let url = self.build_path_and_url(&rel).1;
        let resp = self
            .http
            .get(url)
            .header(header::AUTHORIZATION, format!("Bearer {knock_token_hex}"))
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(err.to_string()))?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES).await?;
        ensure_success_status(status, &resp_bytes)?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|err| RegistryClientError::Protocol(format!("invalid knock poll JSON: {err}")))
    }

    /// Public joiner: reveals `(pk_joiner, joiner_kem_pub, n_j, pop_sig)` after receiving `n_opener`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_door_knock_reveal(
        &self,
        door_code: &str,
        knock_id_hex: &str,
        knock_token_hex: &str,
        pk_joiner_hex: &str,
        joiner_kem_pub_cbor_hex: &str,
        n_j: &[u8; 32],
        pop_sig_hex: &str,
        device_pop_sig_hex: &str,
    ) -> Result<()> {
        ensure_valid_door_code(door_code)?;
        ensure_valid_knock_id(knock_id_hex)?;
        let rel = format!("/v2/doors/{door_code}/knocks/{knock_id_hex}/reveal");
        let url = self.build_path_and_url(&rel).1;
        let body = serde_json::to_vec(&SubmitDoorKnockRevealRequest {
            pk_joiner_hex: pk_joiner_hex.to_owned(),
            joiner_kem_pub_cbor_hex: joiner_kem_pub_cbor_hex.to_owned(),
            n_j_hex: hex::encode(n_j),
            pop_sig_hex: pop_sig_hex.to_owned(),
            device_pop_sig_hex: device_pop_sig_hex.to_owned(),
        })
        .map_err(|err| RegistryClientError::Protocol(format!("serialize knock reveal: {err}")))?;
        let resp = self
            .http
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {knock_token_hex}"))
            .body(Bytes::from(body))
            .send()
            .await
            .map_err(|err| RegistryClientError::Transport(err.to_string()))?;
        let status = resp.status();
        let resp_bytes = read_bounded_response(resp, MAX_SMALL_BODY_BYTES).await?;
        ensure_success_status(status, &resp_bytes)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use url::Url;

    #[test]
    fn knock_id_and_door_code_validators() {
        assert!(is_valid_knock_id_hex("0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_knock_id_hex("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_valid_knock_id_hex("0123456789abcdef"));
        assert!(!is_valid_knock_id_hex("0123456789abcdef0123456789abcdef00"));
        assert!(!is_valid_knock_id_hex("../../admin/000000000000000000000"));
        assert!(ensure_valid_knock_id("0123456789abcdef0123456789abcdef").is_ok());
        assert!(ensure_valid_knock_id("BAD").is_err());
        assert!(ensure_valid_door_code("abcd2345").is_ok());
        assert!(ensure_valid_door_code("ABCD2345").is_err());
        assert!(ensure_valid_door_code("bad/path").is_err());
    }

    #[tokio::test]
    async fn list_door_knocks_accepts_bodies_over_64kib_up_to_256kib() {
        // Build a valid JSON payload > 64 KiB (e.g. ~120 KiB) using repeated large hex fields.
        let big_hex = "ab".repeat(6000); // 12 KiB per knock * 10 = ~120 KiB
        let knocks: Vec<serde_json::Value> = (0..10)
            .map(|i| {
                serde_json::json!({
                    "knock_id_hex": format!("{i:032x}"),
                    "commitment_hex": "00".repeat(32),
                    "sealed_meta_cbor_hex": big_hex,
                    "state": "committed",
                    "expires_at_unix": 9_999_999_999i64,
                })
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({ "knocks": knocks })).unwrap();
        assert!(body.len() > MAX_SMALL_BODY_BYTES);
        assert!(body.len() < MAX_DOOR_KNOCKS_BODY_BYTES);

        let body_clone = body.clone();
        let app = Router::new().route(
            "/v2/pens/{gid}/doors/{wid}/knocks",
            get(move || {
                let bytes = body_clone.clone();
                async move {
                    (
                        StatusCode::OK,
                        [("content-type", "application/json")],
                        bytes,
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            RegistryClient::new(Url::parse(&format!("http://{addr}")).unwrap(), true).unwrap();
        let sk = Ed25519SecretKey::generate().unwrap();
        let gid = GroupId::generate().unwrap();
        let res = client
            .list_door_knocks(&sk, &gid, &[0x11; 16])
            .await
            .unwrap();
        assert_eq!(res.len(), 10);
        srv.abort();
    }
}
