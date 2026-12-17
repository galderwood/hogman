//! Authenticated Local Admin UI action executor trait and wire DTOs.
//!
//! All mutating actions routed through `POST /api/actions/*` and
//! `POST /api/owner/mutate` delegate to an optional [`AdminActionExecutor`]
//! supplied by `hogman daemon --admin` or `hogman admin`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use http::StatusCode;
use serde::{Deserialize, Serialize};

use super::OwnerMutationRequest;

/// Boxed `Send` future alias for [`AdminActionExecutor`] methods.
pub type ActionFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, AdminActionError>> + Send + 'a>>;

/// Structured error returned by [`AdminActionExecutor`] implementations,
/// mapped cleanly to HTTP status codes by the Admin UI router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminActionError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Unavailable(String),
    Internal(String),
}

impl AdminActionError {
    /// Returns the HTTP status code corresponding to this action error.
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Returns the human-readable error message.
    pub fn message(&self) -> &str {
        match self {
            Self::BadRequest(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Unavailable(m)
            | Self::Internal(m) => m,
        }
    }
}

impl fmt::Display for AdminActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for AdminActionError {}

/// Request payload for `POST /api/actions/invite`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateInviteActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Response payload for `POST /api/actions/invite`.
///
/// Strictly omits `submit_token` and `bind_key` — the browser only receives the
/// out-of-band join bundle needed for the invitee to run `hogman join`.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreateInviteActionResponse {
    pub group_id: String,
    pub genesis_hash: String,
    pub pk_owner: String,
    pub invite_id: String,
    pub invite_secret_oob: String,
    pub registry_synced: bool,
}

impl fmt::Debug for CreateInviteActionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInviteActionResponse")
            .field("group_id", &self.group_id)
            .field("genesis_hash", &self.genesis_hash)
            .field("pk_owner", &self.pk_owner)
            .field("invite_id", &self.invite_id)
            .field("invite_secret_oob", &"<redacted>")
            .field("registry_synced", &self.registry_synced)
            .finish()
    }
}

/// Request payload for `POST /api/actions/approve`.
#[derive(Debug, Clone, Deserialize)]
pub struct ApproveInviteActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    pub invite_id: String,
    #[serde(default)]
    pub is_host: Option<bool>,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
}

/// Request payload for `POST /api/actions/subpen/create`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateSubpenActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    #[serde(alias = "subpen_slug")]
    pub subpen: String,
    #[serde(default)]
    pub admin_device: Option<String>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Request payload for `POST /api/actions/share/add`.
#[derive(Debug, Clone, Deserialize)]
pub struct AddShareActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    #[serde(alias = "share_slug")]
    pub share: String,
    pub host_pubkey: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, alias = "subpen_slug")]
    pub subpen: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Request payload for `POST /api/actions/share/remove`.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoveShareActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    #[serde(alias = "share_slug")]
    pub share: String,
    #[serde(default, alias = "subpen_slug")]
    pub subpen: Option<String>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Request payload for `POST /api/actions/grant/issue`.
#[derive(Debug, Clone, Deserialize)]
pub struct IssueCertGrantActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    pub host_pubkey: String,
    #[serde(default, alias = "subpen_slug")]
    pub subpen: Option<String>,
    #[serde(default)]
    pub scope_salt: Option<String>,
    #[serde(default)]
    pub ttl_days: Option<u64>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Request payload for `POST /api/actions/sync`.
#[derive(Debug, Clone, Deserialize)]
pub struct SyncPenActionRequest {
    #[serde(alias = "pen_slug", alias = "group_id")]
    pub pen: String,
}

/// Backend executor invoked by authenticated Local Admin UI HTTP routes.
pub trait AdminActionExecutor: fmt::Debug + Send + Sync + 'static {
    fn create_invite(
        &self,
        req: CreateInviteActionRequest,
    ) -> ActionFuture<'_, CreateInviteActionResponse>;

    fn approve_invite(
        &self,
        req: ApproveInviteActionRequest,
    ) -> ActionFuture<'_, serde_json::Value>;

    fn create_subpen(
        &self,
        req: CreateSubpenActionRequest,
    ) -> ActionFuture<'_, serde_json::Value>;

    fn add_share(&self, req: AddShareActionRequest) -> ActionFuture<'_, serde_json::Value>;

    fn remove_share(&self, req: RemoveShareActionRequest) -> ActionFuture<'_, serde_json::Value>;

    fn issue_cert_grant(
        &self,
        req: IssueCertGrantActionRequest,
    ) -> ActionFuture<'_, serde_json::Value>;

    fn sync_pen(&self, req: SyncPenActionRequest) -> ActionFuture<'_, serde_json::Value>;

    fn execute_owner_mutation<'a>(
        &'a self,
        mutation: &'a OwnerMutationRequest,
    ) -> ActionFuture<'a, serde_json::Value>;
}
