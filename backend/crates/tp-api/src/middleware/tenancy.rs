//! The workspace scope extractor.
//!
//! This is the **only** place a request-supplied workspace uuid may become a
//! `tp_db::WorkspaceScope`. It resolves the workspace from the path or from
//! `X-Workspace-Id`, verifies membership and role, and only then calls
//! `WorkspaceScope::authorized` — the constructor is named that way so this
//! call site reads as the assertion it is making (design-backend.md §6.5).
//!
//! A workspace the caller cannot see returns `404 not_found`, never `403`: a
//! `403` confirms the resource exists.
//!
//! # Why it is an extractor and not a layer
//!
//! Because then a handler that needs tenant data **cannot compile** without
//! one. A `tower` layer would have to stash the scope in request extensions,
//! and a handler that forgot to read it would get no scope and — since a
//! connection with no `app.workspace_id` sees no tenant rows — an empty result
//! set rather than an error. Empty is the worst failure mode available here: it
//! looks like "this workspace has no campaigns" and it is really "authorization
//! was skipped".
//!
//! # Precedence
//!
//! 1. A `{workspace_id}` path segment, when the route has one.
//! 2. `X-Workspace-Id`.
//! 3. For a workspace-bound key: the key's own workspace.
//! 4. For a session: `active_workspace_id`, then the user's
//!    `last_active_workspace_id`.
//!
//! A group-bound key with none of these is `400 workspace_required` — an agency
//! key that silently acts on whichever client it saw last is not a feature.

use std::collections::HashMap;
use std::str::FromStr as _;

use axum::extract::{FromRequestParts, Path};
use http::request::Parts;
use tp_app::services::billing::BillingService;
use tp_app::services::identity::Principal;
use tp_app::services::workspace::{Tenant, WorkspaceService};
use tp_domain::ids::WorkspaceId;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::auth::{Authenticated, Guarded};

/// The header that selects a workspace for session auth and group-scoped keys.
pub const WORKSPACE_HEADER: &str = "x-workspace-id";

/// An authenticated request that has been scoped to one workspace.
///
/// Holding one of these is proof the check happened. Pass [`Self::tenant`] to
/// every service call the handler makes.
#[derive(Debug, Clone)]
pub struct Scoped {
    /// The authenticated caller.
    pub auth: Authenticated,
    /// The workspace, the effective role, and the scope to open transactions
    /// with.
    pub tenant: Tenant,
}

impl Scoped {
    /// The caller.
    #[must_use]
    pub fn principal(&self) -> &Principal {
        &self.auth.principal
    }

    /// The audit metadata for this request.
    #[must_use]
    pub fn meta(&self) -> tp_app::services::audit::RequestMeta {
        self.auth.client.meta()
    }
}

impl FromRequestParts<AppState> for Scoped {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = Authenticated::from_request_parts(parts, state).await?;
        resolve(parts, state, auth).await
    }
}

/// [`Scoped`], with the CSRF check applied first.
///
/// The extractor every state-changing tenant handler should take.
#[derive(Debug, Clone)]
pub struct ScopedGuarded(pub Scoped);

impl std::ops::Deref for ScopedGuarded {
    type Target = Scoped;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRequestParts<AppState> for ScopedGuarded {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let guarded = Guarded::from_request_parts(parts, state).await?;
        let scoped = resolve(parts, state, guarded.0).await?;
        if !open_without_a_plan(&parts.method, parts.uri.path()) {
            BillingService::new(state.ctx.clone())
                .require_plan(&scoped.tenant.scope, scoped.tenant.workspace_id)
                .await?;
        }
        Ok(Self(scoped))
    }
}

/// The groups of routes that work without a plan: paying, the account, and the data of the customer
/// with the right to export it and to have it erased. Blocking an address is one of them, because a
/// person who wants no mail must be heard in any case. Presence only says who has a page open.
/// Invitations are not one of them: each sends a mail to an address that the customer names.
const OPEN_GROUPS: &[&str] = &[
    "auth",
    "billing",
    "exports",
    "gdpr",
    "jobs",
    "members",
    "presence",
    "suppressions",
    "users",
    "workspaces",
];

/// The last part of the routes that stop something or only read.
const OPEN_ACTIONS: &[&str] = &[
    "acknowledge",
    "cancel",
    "count",
    "disable",
    "kill_switch",
    "lookup",
    "pause",
    "read",
    "resolve",
    "retire",
    "search",
    "stop",
];

/// Whether a change is allowed in a workspace that has no active plan.
///
/// An instance without billing never asks: its plan is always active.
fn open_without_a_plan(method: &http::Method, path: &str) -> bool {
    if matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::DELETE
    ) {
        return true;
    }
    let path = path.strip_prefix("/api/v1").unwrap_or(path);
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    let first = parts.next().unwrap_or_default();
    let last = parts.next_back().unwrap_or(first);
    OPEN_GROUPS.contains(&first) || OPEN_ACTIONS.contains(&last)
}

/// The shared body: find the requested workspace, then authorise it.
async fn resolve(
    parts: &mut Parts,
    state: &AppState,
    auth: Authenticated,
) -> Result<Scoped, ApiError> {
    let requested = requested_workspace(parts).await?;
    let tenant = WorkspaceService::new(state.ctx.clone())
        .resolve(&auth.principal, requested)
        .await?;
    Ok(Scoped { auth, tenant })
}

/// The workspace this request asked for, if it named one.
///
/// A malformed uuid is `404`, not `400`: a caller who can tell "that is not a
/// uuid" from "no such workspace" learns nothing useful, and a caller who could
/// tell "no such workspace" from "not yours" learns a great deal.
async fn requested_workspace(parts: &mut Parts) -> Result<Option<WorkspaceId>, ApiError> {
    if let Ok(Path(params)) = Path::<HashMap<String, String>>::from_request_parts(parts, &()).await
        && let Some(raw) = params.get("workspace_id")
    {
        return WorkspaceId::from_str(raw)
            .map(Some)
            .map_err(|_| ApiError::new(ErrorCode::NotFound));
    }

    let Some(header) = parts.headers.get(WORKSPACE_HEADER) else {
        return Ok(None);
    };
    let text = header
        .to_str()
        .map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    WorkspaceId::from_str(text.trim())
        .map(Some)
        .map_err(|_| ApiError::new(ErrorCode::NotFound))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    async fn requested(
        uri: &str,
        headers: &[(&str, &str)],
    ) -> Result<Option<WorkspaceId>, ApiError> {
        let mut builder = Request::builder().uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (mut parts, ()) = builder.body(()).expect("valid request").into_parts();
        requested_workspace(&mut parts).await
    }

    #[test]
    fn without_a_plan_a_customer_can_pay_stop_export_and_delete_but_not_send() {
        use http::Method;
        for (method, path) in [
            (Method::GET, "/api/v1/threads"),
            (Method::DELETE, "/api/v1/leads/1"),
            (Method::DELETE, "/api/v1/invites/1"),
            (Method::POST, "/api/v1/auth/invites/accept"),
            (Method::POST, "/api/v1/billing/checkout_sessions"),
            (Method::POST, "/billing/checkout_sessions"),
            (Method::POST, "/api/v1/campaigns/1/pause"),
            (Method::POST, "/api/v1/exports"),
            (Method::POST, "/api/v1/suppressions"),
            (Method::POST, "/api/v1/leads/search"),
            (Method::PATCH, "/api/v1/workspaces/1"),
        ] {
            assert!(open_without_a_plan(&method, path), "{method} {path}");
        }
        for (method, path) in [
            (Method::POST, "/api/v1/campaigns"),
            (Method::POST, "/api/v1/campaigns/1/activate"),
            (Method::POST, "/api/v1/mailboxes/imap"),
            (Method::POST, "/api/v1/threads/1/reply"),
            (Method::POST, "/api/v1/invites"),
            (Method::POST, "/api/v1/invites/1/resend"),
            (Method::POST, "/api/v1/leads/import"),
            (Method::PUT, "/api/v1/segments/1"),
            (Method::POST, "/api/v1/mailboxes/1/warmup/enable"),
        ] {
            assert!(!open_without_a_plan(&method, path), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_request_that_names_no_workspace_leaves_the_choice_to_the_service() {
        assert_eq!(requested("/api/v1/campaigns", &[]).await.expect("ok"), None);
    }

    #[tokio::test]
    async fn the_header_selects_a_workspace() {
        let id = WorkspaceId::new();
        assert_eq!(
            requested(
                "/api/v1/campaigns",
                &[(WORKSPACE_HEADER, &id.as_uuid().to_string())]
            )
            .await
            .expect("ok"),
            Some(id)
        );
        // Surrounding whitespace is a copy-paste artefact, not an attack.
        assert_eq!(
            requested(
                "/api/v1/campaigns",
                &[(WORKSPACE_HEADER, &format!("  {}  ", id.as_uuid()))]
            )
            .await
            .expect("ok"),
            Some(id)
        );
    }

    #[tokio::test]
    async fn a_malformed_workspace_id_is_a_404_and_not_a_400() {
        // A caller who could tell "that is not a uuid" from "no such workspace"
        // learns nothing useful; one who could tell "no such workspace" from
        // "not yours" learns a great deal. One answer for all three.
        for bad in ["not-a-uuid", "", "0190", "../../etc/passwd"] {
            let rejected = requested("/api/v1/campaigns", &[(WORKSPACE_HEADER, bad)])
                .await
                .expect_err("must be refused");
            assert_eq!(rejected.code(), ErrorCode::NotFound, "{bad}");
        }
    }
}
