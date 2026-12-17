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

use super::{OwnerMutationKind, OwnerMutationRequest};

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
    #[serde(default, alias = "for")]
    pub for_handle: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub offline: Option<bool>,
}

/// Response payload for `POST /api/actions/invite`.
///
/// Strictly omits `submit_token`, `bind_key`, `fetch_token`, and `invite_meta_key` —
/// the browser only receives the single out-of-band `hoginv_` invite key and public metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreateInviteActionResponse {
    pub group_id: String,
    pub genesis_hash: String,
    pub pk_owner: String,
    pub invite_id: String,
    pub expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_handle: Option<String>,
    pub invite_token_oob: String,
    pub registry_synced: bool,
}

impl fmt::Debug for CreateInviteActionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInviteActionResponse")
            .field("group_id", &self.group_id)
            .field("genesis_hash", &self.genesis_hash)
            .field("pk_owner", &self.pk_owner)
            .field("invite_id", &self.invite_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("pinned_handle", &self.pinned_handle)
            .field("invite_token_oob", &"<redacted>")
            .field("registry_synced", &self.registry_synced)
            .finish()
    }
}

/// Request payload for `POST /api/actions/approve`.
///
/// Security contract (`#4388`, `#4395`):
/// - Browser cannot supply `is_host` or upgrade a `PERSONAL DEVICE` request into a `SERVER`.
/// - `downgrade_to_personal` can ONLY downgrade `SERVER` -> `PERSONAL DEVICE`
///   (`approved_is_host = verified_meta.requested_server && !downgrade_to_personal`).
/// - `override_handle` may resolve a new-member handle collision; for `--for` pinned invites,
///   the pinned handle is always enforced server-side.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveInviteActionRequest {
    #[serde(alias = "pen_slug")]
    pub pen: String,
    pub invite_id: String,
    #[serde(default)]
    pub downgrade_to_personal: bool,
    #[serde(default)]
    pub override_handle: Option<String>,
    /// Server-pinned verified submitter device public key (64-hex) populated strictly
    /// by `prepare_action_prompt` before operator confirmation; never accepted from JSON.
    #[serde(skip)]
    pub pinned_device_pubkey_hex: Option<String>,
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

/// Tagged action payload passed to [`AdminActionExecutor::prepare_action_prompt`]
/// prior to displaying an [`super::OwnerConfirmGate`] prompt.
#[derive(Debug, Clone)]
pub enum AdminActionPromptInput<'a> {
    CreateInvite(&'a CreateInviteActionRequest),
    ApproveInvite(&'a ApproveInviteActionRequest),
    CreateSubpen(&'a CreateSubpenActionRequest),
    AddShare(&'a AddShareActionRequest),
    RemoveShare(&'a RemoveShareActionRequest),
    IssueCertGrant(&'a IssueCertGrantActionRequest),
    OwnerMutation(&'a OwnerMutationRequest),
}

/// Server-constructed confirmation prompt plus optional pinned execution target.
#[derive(Debug, Clone)]
pub struct PreparedAdminPrompt {
    /// Server-built prompt rendered to the operator by [`super::OwnerConfirmGate`].
    pub prompt: OwnerMutationRequest,
    /// Optional server-pinned target (e.g. verified 64-hex `device_pubkey` for
    /// `ApproveDevice`/`RevokeDevice`, or `<subpen>:<device_pubkey_hex>` for
    /// `GrantSubPenAdmin`) passed into post-confirmation execution.
    pub pinned_target: Option<String>,
}

/// Builds a server-constructed fallback confirmation prompt when no live store-backed
/// executor is attached (e.g. mock/unit tests). Always ignores any browser-supplied
/// `summary` and `reactivated_devices`.
pub fn build_fallback_action_prompt(input: AdminActionPromptInput<'_>) -> PreparedAdminPrompt {
    match input {
        AdminActionPromptInput::CreateInvite(req) => {
            let ttl = req.ttl_secs.unwrap_or(86_400);
            let for_desc = match req.for_handle.as_deref().filter(|s| !s.is_empty()) {
                Some(h) => format!(" for={h}"),
                None => String::new(),
            };
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::CreateInvite,
                    pen_slug: req.pen.clone(),
                    target: format!("ttl={ttl}s{for_desc}"),
                    summary: format!(
                        "Create 1-key invite (ttl={ttl}s{for_desc}) in pen {}",
                        req.pen
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::ApproveInvite(req) => {
            let downgrade_note = if req.downgrade_to_personal {
                " (downgrade to PERSONAL DEVICE)"
            } else {
                ""
            };
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::ApproveDevice,
                    pen_slug: req.pen.clone(),
                    target: req.invite_id.clone(),
                    summary: format!(
                        "Approve pending invite {}{downgrade_note} in pen {}",
                        req.invite_id, req.pen
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::CreateSubpen(req) => {
            let admin_target = req
                .admin_device
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("owner-device");
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::GrantSubPenAdmin,
                    pen_slug: req.pen.clone(),
                    target: format!("{}:{admin_target}", req.subpen),
                    summary: format!(
                        "Create Sub-Pen '{}' and grant SubPenAdmin + ACME delegation to {admin_target}",
                        req.subpen
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::AddShare(req) => {
            let share_desc = match req.subpen.as_deref().filter(|s| !s.is_empty()) {
                Some(sp) => format!("{}--{}--{}", req.share, sp, req.pen),
                None => format!("{}--{}", req.share, req.pen),
            };
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::AddShare,
                    pen_slug: req.pen.clone(),
                    target: share_desc.clone(),
                    summary: format!(
                        "Publish share {share_desc} hosted by {} in pen {}",
                        req.host_pubkey, req.pen
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::RemoveShare(req) => {
            let share_desc = match req.subpen.as_deref().filter(|s| !s.is_empty()) {
                Some(sp) => format!("{}--{}--{}", req.share, sp, req.pen),
                None => format!("{}--{}", req.share, req.pen),
            };
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::RemoveShare,
                    pen_slug: req.pen.clone(),
                    target: share_desc.clone(),
                    summary: format!("Remove share {share_desc} from pen {}", req.pen),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::IssueCertGrant(req) => {
            let ttl_days = req.ttl_days.unwrap_or(30);
            let scope = match req.subpen.as_deref().filter(|s| !s.is_empty()) {
                Some(sp) => format!("SubPen {sp}"),
                None => "RootPen".to_owned(),
            };
            PreparedAdminPrompt {
                prompt: OwnerMutationRequest {
                    kind: OwnerMutationKind::IssueCertGrant,
                    pen_slug: req.pen.clone(),
                    target: req.host_pubkey.clone(),
                    summary: format!(
                        "Issue {scope} ACME CertGrant ({ttl_days}d) for host {} in pen {}",
                        req.host_pubkey, req.pen
                    ),
                    reactivated_devices: Vec::new(),
                    requires_server_confirm: false,
                    expected_verify_code: None,
                },
                pinned_target: None,
            }
        }
        AdminActionPromptInput::OwnerMutation(req) => PreparedAdminPrompt {
            prompt: OwnerMutationRequest {
                kind: req.kind,
                pen_slug: req.pen_slug.clone(),
                target: req.target.clone(),
                summary: format!(
                    "Execute {:?} on target {} in pen {}",
                    req.kind, req.target, req.pen_slug
                ),
                reactivated_devices: Vec::new(),
                requires_server_confirm: false,
                expected_verify_code: None,
            },
            pinned_target: Some(req.target.clone()),
        },
    }
}

/// Backend executor invoked by authenticated Local Admin UI HTTP routes.
pub trait AdminActionExecutor: fmt::Debug + Send + Sync + 'static {
    /// Resolves and constructs a server-verified confirmation prompt from local
    /// `AuthorityState`, decrypted `DirectorySnapshot`, or verified Step-2 `InviteSubmission`.
    fn prepare_action_prompt<'a>(
        &'a self,
        input: AdminActionPromptInput<'a>,
    ) -> ActionFuture<'a, PreparedAdminPrompt>;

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
