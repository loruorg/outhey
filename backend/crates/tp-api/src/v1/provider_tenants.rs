//! `provider_tenants` — one Google Workspace or Microsoft 365 tenant, N per
//! workspace.
//!
//! # Why this is a first-class object
//!
//! A nine-domain cold estate is very often several tenants bought in batches.
//! Every OAuth-at-scale claim this product makes is **per tenant**, never per
//! estate, so the honest statement is "one setup per tenant" — and connecting
//! the second tenant is the same flow as the first. Modelling one tenant per
//! workspace would make the second batch unrepresentable, which is exactly the
//! assumption the parity research found in the competitor.
//!
//! # The blast radius is a column, not a screen
//!
//! Domain-wide delegation lets a service account impersonate **any** user in the
//! tenant. Application permissions let an app registration read and send mail
//! for **every** mailbox in it. `provider_tenant_privileged_needs_ack` refuses
//! to let either reach `connected` without `blast_radius_ack_at`, so
//! "the operator was shown what this credential can do, and said yes" survives
//! a redesigned settings page. `GET /provider_tenants/{id}/blast_radius`
//! returns the sentence that must be shown, verbatim, and the acknowledgement is
//! its own `POST`.
//!
//! # Credentials go in and never come out
//!
//! An OAuth client secret, a service-account private key, an admin refresh
//! token and a certificate private key are all sealed with XChaCha20-Poly1305
//! under a per-row key bound to
//! `workspace_id || 'provider_tenant_credential' || 'secret' || id`. The `PUT`
//! returns a **fingerprint** — the SHA-256 of the plaintext, hex — so an
//! operator can confirm which key is installed without the key ever being
//! readable through this API. Nothing here ever returns a secret.
//!
//! # What is not here
//!
//! The OAuth consent round trip itself (`/settings/oauth/google`,
//! `/settings/oauth/microsoft`), the directory enumeration and the generated
//! access-policy one-liner belong to the mailbox-connection flows in
//! `v1/mailboxes.rs` and are not duplicated here. This module owns the tenant
//! record and its credentials.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::verification::{VerificationError, VerificationService};
use tp_db::repo::provider::{NewProviderTenant, ProviderTenantRow, TenantMechanism};
use tp_db::repo::provider_batch::TenantPageRow;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{ProviderTenantId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Order, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::verification::map_error;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tenants, create_tenant))
        .routes(routes!(get_tenant, delete_tenant))
        .routes(routes!(get_blast_radius, acknowledge_blast_radius))
        .routes(routes!(put_credential))
}

/// The only sort this listing accepts.
const SORT: &str = "created_at";

/// The tenant kinds the schema admits.
pub const KINDS: &[&str] = &["google_workspace", "microsoft_365"];

/// The credential purposes `provider_tenant_credential` admits.
pub const PURPOSES: &[&str] = &[
    "oauth_client_secret",
    "service_account_private_key",
    "admin_refresh_token",
    "certificate_private_key",
];

/// The `provider_tenant` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TenantView {
    /// Always `"provider_tenant"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ProviderTenantId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `google_workspace` | `microsoft_365`.
    pub kind: String,
    /// Operator-chosen name, unique per workspace.
    pub display_name: String,
    /// The tenant's primary domain.
    pub primary_domain: Option<String>,
    /// Azure tenant GUID or Google customer id.
    pub external_tenant_id: Option<String>,
    /// `per_user_oauth` | `domain_wide_delegation` | `application_permissions`.
    pub mechanism: String,
    /// `unconfigured` | `awaiting_admin` | `verifying` | `connected` | `error` |
    /// `revoked`.
    pub connect_state: String,
    /// Why it is in that state.
    pub connect_state_reason: Option<String>,
    /// What was asked for.
    pub requested_scopes: Vec<String>,
    /// What was actually granted. **The difference is the whole diagnostic**: a
    /// consent screen that silently dropped `offline_access` produces mailboxes
    /// that authenticate today and die in an hour with no refresh token.
    pub granted_scopes: Vec<String>,
    /// Scopes asked for and not granted, computed so a screen does not have to.
    pub missing_scopes: Vec<String>,
    /// How many users the directory reported.
    pub user_count: Option<i32>,
    /// When the directory was last enumerated.
    pub last_directory_sync_at: Option<DateTime<Utc>>,
    /// Which access-policy mechanism this tenant supports. Detected, never
    /// assumed: `New-ApplicationAccessPolicy` is being superseded by Exchange
    /// Online RBAC for Applications, and pinning the generated one-liner to the
    /// deprecating cmdlet fails silently on new tenants.
    pub access_policy_mechanism: Option<String>,
    /// The mail-enabled security group the policy scopes to.
    pub access_policy_group: Option<String>,
    /// Named tenant traps, recorded rather than collapsed into "auth failed".
    pub detected_traps: Vec<String>,
    /// Whether SMTP client submission is switched on.
    pub smtp_client_auth_state: Option<String>,
    /// Whether this mechanism needs the blast radius acknowledged before it can
    /// connect at all.
    pub requires_blast_radius_ack: bool,
    /// When a human acknowledged it.
    pub blast_radius_ack_at: Option<DateTime<Utc>>,
    /// When the connection was last proved.
    pub last_verified_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Scopes asked for and not granted.
fn missing_scopes(requested: &[String], granted: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter(|scope| !granted.contains(scope))
        .cloned()
        .collect()
}

impl TenantView {
    fn from_page(row: &TenantPageRow) -> Self {
        let mechanism = TenantMechanism::parse(&row.mechanism);
        Self {
            object: "provider_tenant",
            id: row.id,
            workspace_id: row.workspace_id,
            kind: row.kind.clone(),
            display_name: row.display_name.clone(),
            primary_domain: row.primary_domain.clone(),
            external_tenant_id: row.external_tenant_id.clone(),
            mechanism: row.mechanism.clone(),
            connect_state: row.connect_state.clone(),
            connect_state_reason: row.connect_state_reason.clone(),
            missing_scopes: missing_scopes(&row.requested_scopes, &row.granted_scopes),
            requested_scopes: row.requested_scopes.clone(),
            granted_scopes: row.granted_scopes.clone(),
            user_count: row.user_count,
            last_directory_sync_at: row.last_directory_sync_at,
            access_policy_mechanism: row.access_policy_mechanism.clone(),
            access_policy_group: row.access_policy_group.clone(),
            detected_traps: row.detected_traps.clone(),
            smtp_client_auth_state: row.smtp_client_auth_state.clone(),
            requires_blast_radius_ack: mechanism
                .is_some_and(TenantMechanism::requires_blast_radius_ack),
            blast_radius_ack_at: row.blast_radius_ack_at,
            last_verified_at: row.last_verified_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }

    fn from_row(row: &ProviderTenantRow) -> Self {
        let mechanism = TenantMechanism::parse(&row.mechanism);
        Self {
            object: "provider_tenant",
            id: row.id,
            workspace_id: row.workspace_id,
            kind: row.kind.clone(),
            display_name: row.display_name.clone(),
            primary_domain: row.primary_domain.clone(),
            external_tenant_id: row.external_tenant_id.clone(),
            mechanism: row.mechanism.clone(),
            connect_state: row.connect_state.clone(),
            connect_state_reason: row.connect_state_reason.clone(),
            missing_scopes: missing_scopes(&row.requested_scopes, &row.granted_scopes),
            requested_scopes: row.requested_scopes.clone(),
            granted_scopes: row.granted_scopes.clone(),
            user_count: row.user_count,
            last_directory_sync_at: row.last_directory_sync_at,
            access_policy_mechanism: row.access_policy_mechanism.clone(),
            access_policy_group: row.access_policy_group.clone(),
            detected_traps: row.detected_traps.clone(),
            smtp_client_auth_state: row.smtp_client_auth_state.clone(),
            requires_blast_radius_ack: mechanism
                .is_some_and(TenantMechanism::requires_blast_radius_ack),
            blast_radius_ack_at: row.blast_radius_ack_at,
            last_verified_at: row.last_verified_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// Query parameters for `GET /provider_tenants`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListTenantsQuery {
    /// Narrow to one connect state.
    pub connect_state: Option<String>,
}

/// The provider tenants in this workspace.
#[utoipa::path(
    get,
    path = "/provider_tenants",
    tag = "provider_tenants",
    params(ListTenantsQuery),
    responses(
        (status = 200, description = "A page of tenants"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_tenants(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListTenantsQuery>,
) -> Result<Json<ListResponse<TenantView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[(
        "connect_state",
        query.connect_state.as_deref().unwrap_or(""),
    )]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|parsed| {
                (
                    parsed.with_timezone(&Utc),
                    ProviderTenantId::from_uuid(cursor.id),
                )
            })
    });

    let rows = VerificationService::new(state.ctx.clone())
        .list_tenants(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.connect_state.as_deref(),
            after,
            pagination.order == Order::Asc,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<TenantView> = rows.iter().map(TenantView::from_page).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// `POST /provider_tenants`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateTenantRequest {
    /// `google_workspace` | `microsoft_365`.
    pub kind: String,
    /// What to call it. Unique per workspace, so "Client A — Google" and
    /// "Client B — Google" are distinguishable in the estate filter.
    pub display_name: String,
    /// The tenant's primary domain.
    pub primary_domain: Option<String>,
    /// How mailboxes will be authorised. Defaults to `per_user_oauth`, the only
    /// mechanism with no blast radius beyond the mailbox that consented.
    pub mechanism: Option<String>,
    /// The scopes the connect flow will ask for.
    pub requested_scopes: Option<Vec<String>>,
}

impl Validate for CreateTenantRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if !KINDS.contains(&self.kind.as_str()) {
            errors.field(
                "/kind",
                "invalid_enum_value",
                "one of `google_workspace`, `microsoft_365`",
            );
        }
        let name = self.display_name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            errors.field("/display_name", "invalid_length", "1–120 characters");
        }
        if let Some(domain) = self.primary_domain.as_deref()
            && (domain != domain.to_lowercase()
                || domain.trim().is_empty()
                || !domain.contains('.'))
        {
            errors.field(
                "/primary_domain",
                "invalid_format",
                "a lowercase hostname, e.g. `client-a.com`",
            );
        }
        if let Some(mechanism) = self.mechanism.as_deref()
            && TenantMechanism::parse(mechanism).is_none()
        {
            errors.field(
                "/mechanism",
                "invalid_enum_value",
                "one of `per_user_oauth`, `domain_wide_delegation`, `application_permissions`",
            );
        }
        if let Some(scopes) = self.requested_scopes.as_ref()
            && scopes.len() > 64
        {
            errors.field("/requested_scopes", "max_items", "at most 64 scopes");
        }
        errors.into_result()
    }
}

/// Register a provider tenant.
///
/// `Idem: yes` (design-api.md §1.8: the header applies to every `POST`). A
/// retried registration must not leave two tenant records pointing at the same
/// Workspace or Microsoft 365 estate — the second one is invisible in the UI
/// until someone attaches credentials to the wrong half of it.
///
/// [`Plan::run_optional`] rather than a hand-written `match`: the service opens
/// its own transaction, so the claimed path needs `run_scoped`, and the
/// unclaimed path must still succeed rather than answering `422` to a client
/// that followed the specification.
#[utoipa::path(
    post,
    path = "/provider_tenants",
    tag = "provider_tenants",
    request_body = CreateTenantRequest,
    responses(
        (status = 201, description = "The tenant", body = TenantView),
        (status = 409, description = "That name is already taken in this workspace, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A malformed kind, name, domain or mechanism"),
    ),
)]
async fn create_tenant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateTenantRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)?;
    let mechanism = body
        .mechanism
        .as_deref()
        .and_then(TenantMechanism::parse)
        .unwrap_or(TenantMechanism::PerUserOauth);

    let new = NewProviderTenant {
        id: ProviderTenantId::new(),
        workspace_id: scoped.tenant.workspace_id,
        kind: body.kind.clone(),
        display_name: body.display_name.trim().to_owned(),
        primary_domain: body.primary_domain.clone(),
        mechanism,
        requested_scopes: body.requested_scopes.clone().unwrap_or_default(),
        created_by: scoped.principal().user_id(),
    };
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let row = VerificationService::new(ctx)
                .create_tenant(&scope, &new)
                .await
                .map_err(map_error)?;
            serde_json::to_value(TenantView::from_row(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// One tenant.
#[utoipa::path(
    get,
    path = "/provider_tenants/{id}",
    tag = "provider_tenants",
    params(("id" = String, Path, description = "The tenant id")),
    responses(
        (status = 200, description = "The tenant", body = TenantView),
        (status = 404, description = "No such tenant here"),
    ),
)]
async fn get_tenant(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ProviderTenantId>,
) -> Result<Json<TenantView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let row = VerificationService::new(state.ctx.clone())
        .find_tenant(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(TenantView::from_row(&row)))
}

/// Retire a tenant.
#[utoipa::path(
    delete,
    path = "/provider_tenants/{id}",
    tag = "provider_tenants",
    params(("id" = String, Path, description = "The tenant id")),
    responses(
        (status = 204, description = "Retired"),
        (status = 404, description = "No such tenant here"),
        (status = 409, description = "Mailboxes still authenticate through it"),
    ),
)]
async fn delete_tenant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ProviderTenantId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)?;
    VerificationService::new(state.ctx.clone())
        .delete_tenant(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// What a tenant credential can reach.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BlastRadiusResponse {
    /// Always `"blast_radius"`.
    pub object: &'static str,
    /// The tenant.
    #[schema(value_type = String, format = Uuid)]
    pub provider_tenant_id: ProviderTenantId,
    /// The mechanism this is about.
    pub mechanism: String,
    /// Whether connecting is refused until this is acknowledged.
    pub acknowledgement_required: bool,
    /// When it was acknowledged, if it has been.
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// **Render this verbatim.** A vague warning is not an acknowledgement, and
    /// paraphrasing it is how "can impersonate any user in the tenant" becomes
    /// "requires admin approval".
    pub statement: &'static str,
}

/// What this tenant's credential can reach, in words.
#[utoipa::path(
    get,
    path = "/provider_tenants/{id}/blast_radius",
    tag = "provider_tenants",
    params(("id" = String, Path, description = "The tenant id")),
    responses(
        (status = 200, description = "The statement to show", body = BlastRadiusResponse),
        (status = 404, description = "No such tenant here"),
    ),
)]
async fn get_blast_radius(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ProviderTenantId>,
) -> Result<Json<BlastRadiusResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let row = VerificationService::new(state.ctx.clone())
        .find_tenant(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    let mechanism = TenantMechanism::parse(&row.mechanism).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::InternalError,
            "this tenant's mechanism is not one this build understands",
        )
    })?;
    Ok(Json(BlastRadiusResponse {
        object: "blast_radius",
        provider_tenant_id: id,
        mechanism: row.mechanism.clone(),
        acknowledgement_required: mechanism.requires_blast_radius_ack(),
        acknowledged_at: row.blast_radius_ack_at,
        statement: mechanism.blast_radius(),
    }))
}

/// `POST /provider_tenants/{id}/blast_radius_acknowledgement`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AcknowledgeRequest {
    /// The operator must send `true`. A default-true field would let a client
    /// acknowledge by accident, which is the one thing this record exists to
    /// prevent.
    pub acknowledged: bool,
}

impl Validate for AcknowledgeRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if self.acknowledged {
            return Ok(());
        }
        Err(DomainError::field(
            "/acknowledged",
            "required",
            "send `true` only after the blast-radius statement has been shown to a human",
        ))
    }
}

/// Record that a human acknowledged the blast radius.
#[utoipa::path(
    post,
    path = "/provider_tenants/{id}/blast_radius_acknowledgement",
    tag = "provider_tenants",
    params(("id" = String, Path, description = "The tenant id")),
    request_body = AcknowledgeRequest,
    responses(
        (status = 200, description = "The tenant", body = TenantView),
        (status = 401, description = "An API key cannot acknowledge on a human's behalf"),
        (status = 409, description = "The `Idempotency-Key` was reused for a different request"),
        (status = 404, description = "No such tenant here"),
    ),
)]
async fn acknowledge_blast_radius(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ProviderTenantId>,
    MaybeIdempotent { body: _, plan }: MaybeIdempotent<AcknowledgeRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)?;
    let actor = require_person(scoped.principal())?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let row = VerificationService::new(ctx)
                .acknowledge_blast_radius(&scope, workspace, id, actor)
                .await
                .map_err(map_error)?;
            serde_json::to_value(TenantView::from_row(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// The acting **person**, or a refusal.
///
/// `blast_radius_ack_by` records who read the statement and accepted it. That
/// is a claim about a human being present, and `provider_tenant_ack_pair`
/// requires the pair, so an unattributed row is not an option.
///
/// This matches on [`Principal::Session`] and **must not** use
/// `Principal::user_id()`, which for an API key returns the key's
/// `created_by_user_id` — the person who minted it, who may have minted it
/// months ago and is not in the room. Routing the check through `user_id()`
/// would let any key pass "is this a person" and would stamp its creator's id
/// into `blast_radius_ack_by` for an acknowledgement they never made: a
/// fabricated record of consent to hand a credential that can read every
/// mailbox in the tenant. `user_id()` is still the right answer for
/// `created_by` attribution elsewhere in this module; the two questions are
/// different and only one of them is about presence.
fn require_person(principal: &Principal) -> Result<UserId, ApiError> {
    match principal {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            ErrorCode::Unauthenticated,
            "acknowledging a credential's blast radius is attributed to a person, so it \
             cannot be done with an API key",
        )),
    }
}

/// `PUT /provider_tenants/{id}/credentials/{purpose}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PutCredentialRequest {
    /// The secret, in the clear on the wire and sealed the moment it lands.
    /// **It is never returned by any endpoint.**
    pub secret: String,
    /// When the vendor says it expires, when they say.
    pub expires_at: Option<DateTime<Utc>>,
}

impl Validate for PutCredentialRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        let length = self.secret.len();
        if self.secret.trim().is_empty() {
            errors.field("/secret", "required", "a secret is required");
        } else if length > 200_000 {
            // `provider_tenant_credential` caps the ciphertext at 256 KiB; a
            // service-account private key is a few kilobytes, so anything near
            // this is a mistake worth naming rather than a constraint violation.
            errors.field(
                "/secret",
                "max_length",
                "at most 200000 bytes; a service-account key is a few kilobytes",
            );
        }
        errors.into_result()
    }
}

/// What was stored — a fingerprint, and nothing else.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PutCredentialResponse {
    /// Always `"provider_tenant_credential"`.
    pub object: &'static str,
    /// The tenant.
    #[schema(value_type = String, format = Uuid)]
    pub provider_tenant_id: ProviderTenantId,
    /// Which secret this is.
    pub purpose: String,
    /// SHA-256 of the plaintext, hex. Compare it against the value you hold to
    /// confirm which key is installed; it reveals nothing about the key.
    pub fingerprint_sha256: String,
    /// Stated on every response so nobody goes looking for a read endpoint.
    pub readback_note: &'static str,
}

/// Store a tenant credential.
///
/// Supersedes the live credential for that purpose. The previous row is kept as
/// `superseded` rather than deleted, so a rotation that turns out to be wrong
/// leaves an audit trail of what changed and when.
#[utoipa::path(
    put,
    path = "/provider_tenants/{id}/credentials/{purpose}",
    tag = "provider_tenants",
    params(
        ("id" = String, Path, description = "The tenant id"),
        ("purpose" = String, Path, description = "One of oauth_client_secret, service_account_private_key, admin_refresh_token, certificate_private_key"),
    ),
    request_body = PutCredentialRequest,
    responses(
        (status = 200, description = "The fingerprint of what was stored", body = PutCredentialResponse),
        (status = 404, description = "No such tenant here"),
        (status = 409, description = "The `Idempotency-Key` was reused with a different secret"),
        (status = 422, description = "An unknown purpose or an empty secret"),
        (status = 501, description = "This instance has no encryption keyring, so no secret can be stored"),
    ),
)]
async fn put_credential(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, purpose)): Path<(ProviderTenantId, String)>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<PutCredentialRequest>,
) -> Result<axum::response::Response, ApiError> {
    // Admin-grade on purpose: these credentials can reach every mailbox in the
    // tenant, which is a strictly larger power than connecting one mailbox.
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationWrite)?;
    if !PURPOSES.contains(&purpose.as_str()) {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{purpose}` is not a tenant credential purpose. Accepted: {}",
                PURPOSES.join(", ")
            ),
        ));
    }

    // `Idem: yes`, even though `PUT` reads as naturally idempotent. It is not,
    // here: each call supersedes the live row and writes a new one, so a retried
    // rotation leaves two supersessions in the audit trail for one operator
    // action, and an operator reading that trail cannot tell a retry from a
    // second rotation somebody else performed.
    //
    // Plain `run_scoped`, not `run_scoped_sensitive`: the response carries the
    // *fingerprint* of what was stored, never the secret, so there is nothing
    // in the stored body that the product promised to show only once.
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let purpose_for_work = purpose.clone();
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let fingerprint = VerificationService::new(ctx)
                .store_tenant_credential(
                    &scope,
                    workspace,
                    id,
                    &purpose_for_work,
                    &body.secret,
                    body.expires_at,
                )
                .await
                .map_err(map_error)?;
            serde_json::to_value(credential_response(id, purpose_for_work, fingerprint))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Build the stored-credential acknowledgement.
///
/// Split out so the handler body stays one shape and the `readback_note` has a
/// single definition — it is the only place the API states that no read path
/// exists, and two copies could disagree.
fn credential_response(
    id: ProviderTenantId,
    purpose: String,
    fingerprint: String,
) -> PutCredentialResponse {
    PutCredentialResponse {
        object: "provider_tenant_credential",
        provider_tenant_id: id,
        purpose,
        fingerprint_sha256: fingerprint,
        readback_note: "The secret is sealed and there is no endpoint that returns it. If you lose it, \
             issue a new one at the provider and store that instead.",
    }
}

/// Names the one error this module raises that the shared mapper does not.
///
/// Present so a reviewer can see the whole error surface of this file in one
/// place; every other refusal here is a [`VerificationError`] mapped by
/// [`crate::v1::verification::map_error`].
const _: fn(VerificationError) -> ApiError = map_error;

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> CreateTenantRequest {
        CreateTenantRequest {
            kind: "google_workspace".to_owned(),
            display_name: "Client A".to_owned(),
            primary_domain: Some("client-a.com".to_owned()),
            mechanism: None,
            requested_scopes: None,
        }
    }

    #[test]
    fn a_tenant_needs_a_kind_the_schema_admits() {
        assert!(request().validate().is_ok());
        let bad = CreateTenantRequest {
            kind: "zoho".to_owned(),
            ..request()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn an_uppercase_domain_is_refused_rather_than_silently_lowercased() {
        // `provider_tenant.primary_domain` has `= lower(primary_domain)` as a
        // check. Refusing here names the field; lowercasing silently would mean
        // the value stored is not the value sent.
        let shouty = CreateTenantRequest {
            primary_domain: Some("Client-A.com".to_owned()),
            ..request()
        };
        assert!(shouty.validate().is_err());
    }

    #[test]
    fn the_default_mechanism_is_the_one_with_no_blast_radius() {
        let parsed = request()
            .mechanism
            .as_deref()
            .and_then(TenantMechanism::parse)
            .unwrap_or(TenantMechanism::PerUserOauth);
        assert_eq!(parsed, TenantMechanism::PerUserOauth);
        assert!(!parsed.requires_blast_radius_ack());
    }

    #[test]
    fn an_acknowledgement_must_be_explicit() {
        assert!(AcknowledgeRequest { acknowledged: true }.validate().is_ok());
        assert!(
            AcknowledgeRequest {
                acknowledged: false
            }
            .validate()
            .is_err(),
            "a default-shaped acknowledgement is not an acknowledgement"
        );
    }

    #[test]
    fn the_privileged_statements_name_what_the_credential_reaches() {
        for mechanism in [
            TenantMechanism::DomainWideDelegation,
            TenantMechanism::ApplicationPermissions,
        ] {
            assert!(mechanism.requires_blast_radius_ack());
            let statement = mechanism.blast_radius();
            assert!(
                statement.contains("ANY user") || statement.contains("EVERY mailbox"),
                "a vague warning is not an acknowledgement: {statement}"
            );
        }
    }

    #[test]
    fn a_credential_response_carries_a_fingerprint_and_no_secret() {
        let rendered = serde_json::to_value(PutCredentialResponse {
            object: "provider_tenant_credential",
            provider_tenant_id: ProviderTenantId::new(),
            purpose: "oauth_client_secret".to_owned(),
            fingerprint_sha256: "0".repeat(64),
            readback_note: "note",
        })
        .expect("the view serializes");
        let object = rendered.as_object().expect("an object");
        for forbidden in ["secret", "ciphertext", "nonce", "key", "plaintext"] {
            assert!(
                !object.contains_key(forbidden),
                "`{forbidden}` must never appear on a credential response"
            );
        }
        assert_eq!(
            object["fingerprint_sha256"].as_str().map(str::len),
            Some(64)
        );
    }

    #[test]
    fn only_the_schemas_purposes_are_accepted() {
        assert_eq!(PURPOSES.len(), 4);
        for purpose in PURPOSES {
            assert!(purpose.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
        assert!(!PURPOSES.contains(&"password"));
    }

    #[test]
    fn missing_scopes_are_the_difference_that_explains_a_dead_refresh_token() {
        let requested = vec![
            "https://mail.google.com/".to_owned(),
            "offline_access".to_owned(),
        ];
        let granted = vec!["https://mail.google.com/".to_owned()];
        assert_eq!(missing_scopes(&requested, &granted), vec!["offline_access"]);
        assert!(missing_scopes(&requested, &requested).is_empty());
    }

    // ── The acknowledgement is a claim about a human ────────────────────────

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn an_api_key_cannot_acknowledge_a_blast_radius_it_was_never_shown() {
        // The exploit this pins: `require_person` once resolved the actor with
        // `Principal::user_id()`, which for an API key returns the person who
        // minted it. A key whose creator had walked away months earlier would
        // therefore pass the "a human read this" gate, and
        // `blast_radius_ack_by` would name that person as having consented to
        // domain-wide delegation — a credential that can read and send as
        // EVERY mailbox in the tenant. The record would be a fabrication, and
        // `provider_tenant_privileged_needs_ack` would then let the tenant
        // reach `connected` on the strength of it.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));

        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution still resolves to the minter, and is right to — that is what \
             `created_by` on a tenant wants. It is simply not a presence check."
        );
        let error = require_person(&key).expect_err(
            "a key that inherits its minter's personhood is the whole bug; if this returns \
             Ok, an unattended process can consent on a human's behalf",
        );
        assert_eq!(error.code(), ErrorCode::Unauthenticated);

        // A key with no creator at all must fail the same way, not differently.
        assert!(require_person(&api_key_principal(None)).is_err());

        // And the legitimate path still works, or the fix broke the feature.
        let human = UserId::new();
        assert_eq!(
            require_person(&session_principal(human)).expect("a session is a person"),
            human,
        );
    }
}
