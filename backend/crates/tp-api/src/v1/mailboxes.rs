//! `mailboxes` endpoints: the estate, connection, bulk edit, and capacity.
//!
//! # Five rules this surface enforces
//!
//! 1. **Secrets are never returned.** No response here renders a password, an
//!    app password, an access token or a refresh token. `PATCH` accepts them
//!    write-only, `POST /mailboxes/imap` accepts them write-only, and a read
//!    answers `has_credential: true` and nothing more.
//! 2. **Blank means unchanged on a bulk edit.** `null` is the only way to clear
//!    a field. The parity target resets blanks to defaults and silently wipes
//!    signatures across a whole estate; [`BulkPatchRequest`] makes that
//!    unrepresentable rather than merely discouraged.
//! 3. **A mailbox that has sent mail cannot be deleted.** Retire is offered
//!    instead, because the replies to that mail have to land somewhere.
//! 4. **A discovered setting is a candidate until a probe says otherwise.**
//!    [`discover_mailbox_settings`] labels every row with the method that
//!    produced it and states `verified: false` in the body. A guess rendered as
//!    a fact is how two hundred rows fail at once.
//! 5. **The failure evidence is the product.** A failed connection comes back
//!    as the eight probe stages with the server's verbatim response, the stable
//!    error code, the RFC 3463 enhanced status with its registered meaning when
//!    one is present, and the stage's own one-sentence explanation. A stage
//!    that did not run is reported as not-run — never as passing.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use chrono::{DateTime, Utc};
use tp_app::jobs::mailbox_probe::ProbeRunner;
use tp_app::services::identity::Principal;
use tp_app::services::mailbox::{ConnectRequest, MailboxService, bulk, capacity, discovery};
use tp_db::WorkspaceScope;
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::queue::enqueue::{Enqueue, enqueue as enqueue_job};
use tp_db::repo::domain::SealedSecret;
use tp_db::repo::mailbox as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, FieldError, Validate, ValidationErrors};
use tp_domain::ids::{DomainId, MailboxId, TrackingDomainId, UserId, WorkspaceId};
use tp_domain::smtp::status::EnhancedStatus;
use tp_domain::validate::email_addr::EmailAddress;
use tp_mail::dns::resolver::MultiResolver;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::extract::{Json as ReqJson, ValidJson};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_mailboxes))
        .routes(routes!(get_mailbox, patch_mailbox, delete_mailbox))
        .routes(routes!(patch_mailboxes_bulk))
        .routes(routes!(pause_mailbox))
        .routes(routes!(resume_mailbox))
        .routes(routes!(retire_mailbox))
        .routes(routes!(get_mailbox_health))
        .routes(routes!(get_mailbox_readiness))
        .routes(routes!(get_mailbox_timeline))
        .routes(routes!(get_mailbox_aliases, create_mailbox_alias))
        .routes(routes!(get_capacity_plan))
        // ── the door that was never cut ─────────────────────────────────────
        .routes(routes!(connect_imap_mailbox))
        .routes(routes!(discover_mailbox_settings))
        .routes(routes!(test_mailbox_connection))
        .routes(routes!(bulk_connect_mailboxes))
        .routes(routes!(bulk_connect_template))
}

/// The `mailbox` object. **Carries no secret of any kind.**
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MailboxView {
    /// Always `"mailbox"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: MailboxId,
    /// The address.
    pub email: String,
    /// How it connects.
    pub provider: String,
    /// The state machine.
    pub status: String,
    /// The machine reason behind a non-`active` status.
    pub status_reason: Option<String>,
    /// The provider's verbatim message, plus structured context.
    pub status_detail: serde_json::Value,
    /// Every structural reason this mailbox may not send right now. Empty when
    /// nothing is holding it. **This is the answer to "why is this mailbox not
    /// sending", and it is complete rather than first-reason-only.**
    pub sending_blockers: Vec<String>,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// Reply-To.
    pub reply_to: Option<String>,
    /// Campaign ceiling. Warmup is reserved off the top and never counts here.
    pub daily_campaign_limit: i32,
    /// Minimum spacing between campaign sends.
    pub min_gap_across_campaigns_minutes: i32,
    /// Warmup's own state.
    pub warmup_state: String,
    /// Labels.
    pub tags: Vec<String>,
    /// The sending domain, when it is one we manage.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub domain_id: Option<DomainId>,
    /// The tracking host.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// The ESP behind the MX.
    pub esp: Option<String>,
    /// Whether IDLE is advertised. `null` until probed. When `false`, reply
    /// detection polls instead of streaming, and the client should say so.
    pub imap_idle_supported: Option<bool>,
    /// Whether a variable envelope return path survives — `false` on OAuth-sent
    /// Gmail and Microsoft mail, which decides how well threading will work.
    pub supports_verp: Option<bool>,
    /// Soft exclusion from rotation, orthogonal to `status`.
    pub enabled_for_campaigns: bool,
    /// Retired: stops sending, keeps receiving, keeps history.
    pub retired_at: Option<DateTime<Utc>>,
    /// The last successful anything.
    pub last_success_at: Option<DateTime<Utc>>,
    /// When it first connected.
    pub connected_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

impl MailboxView {
    /// Render a row.
    fn new(row: &repo::MailboxRow, now: DateTime<Utc>) -> Self {
        Self {
            object: "mailbox",
            id: row.id,
            email: row.email.clone(),
            provider: row.provider.clone(),
            status: row.status.as_str().to_owned(),
            status_reason: row.status_reason.clone(),
            status_detail: row.status_detail.clone(),
            sending_blockers: row
                .sending_blockers(now)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            sender_first_name: row.sender_first_name.clone(),
            sender_last_name: row.sender_last_name.clone(),
            reply_to: row.reply_to.clone(),
            daily_campaign_limit: row.daily_campaign_limit,
            min_gap_across_campaigns_minutes: row.min_gap_across_campaigns_minutes,
            warmup_state: row.warmup_state.as_str().to_owned(),
            tags: row.tags.clone(),
            domain_id: row.domain_id,
            tracking_domain_id: row.tracking_domain_id,
            esp: row.esp.clone(),
            imap_idle_supported: row.imap_idle_supported,
            supports_verp: row.supports_verp,
            enabled_for_campaigns: row.enabled_for_campaigns,
            retired_at: row.retired_at,
            last_success_at: row.last_success_at,
            connected_at: row.connected_at,
            created_at: row.created_at,
        }
    }
}

/// A list of mailboxes.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MailboxListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<MailboxView>,
}

/// Filters for `GET /mailboxes`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct MailboxQuery {
    /// One status.
    pub status: Option<String>,
    /// One connection type.
    pub provider: Option<String>,
    /// Only mailboxes on this domain.
    pub domain_id: Option<String>,
    /// Only mailboxes with, or without, a recorded error.
    pub has_error: Option<bool>,
    /// Free text over address, sender name and tags.
    pub q: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
    /// Keyset cursor: rows after this id.
    pub after: Option<String>,
}

/// The estate.
#[utoipa::path(
    get,
    path = "/mailboxes",
    tag = "mailboxes",
    params(MailboxQuery),
    responses((status = 200, description = "Mailboxes", body = MailboxListResponse)),
)]
async fn list_mailboxes(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<MailboxQuery>,
) -> Result<Json<MailboxListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let mut statuses = Vec::new();
    if let Some(value) = query.status.as_deref() {
        statuses.push(repo::MailboxStatus::parse(value).ok_or_else(|| {
            ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown mailbox status")
        })?);
    }
    // Parsed explicitly rather than deserialised into the newtype: a malformed
    // uuid in a query string is a `400` with a pointer, not an empty result set
    // that reads as "this workspace has no mailboxes".
    let domain_id = match query.domain_id.as_deref() {
        None => None,
        Some(raw) => Some(DomainId::parse(raw).map_err(|_| {
            ApiError::with_detail(ErrorCode::InvalidEnumValue, "domain_id is not a uuid")
        })?),
    };
    let after =
        match query.after.as_deref() {
            None => None,
            Some(raw) => Some(MailboxId::parse(raw).map_err(|_| {
                ApiError::with_detail(ErrorCode::CursorInvalid, "after is not a uuid")
            })?),
        };
    let filter = repo::MailboxFilter {
        statuses,
        providers: query.provider.into_iter().collect(),
        domain_id,
        has_error: query.has_error,
        query: query.q,
        limit: query.limit.unwrap_or(50),
        after,
        ..repo::MailboxFilter::default()
    };
    let now = state.ctx.now();
    let rows = MailboxService::new(state.ctx.clone())
        .list(&scoped.tenant.scope, scoped.tenant.workspace_id, &filter)
        .await?;
    Ok(Json(MailboxListResponse {
        object: "list",
        data: rows.iter().map(|row| MailboxView::new(row, now)).collect(),
    }))
}

/// One mailbox.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "The mailbox", body = MailboxView),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn get_mailbox(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<MailboxView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let now = state.ctx.now();
    let row = MailboxService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(MailboxView::new(&row, now)))
}

/// The editable fields.
///
/// **`Option<Option<T>>` is deliberate.** An absent key leaves the field
/// unchanged; an explicit `null` clears it. Anything less expressive turns a
/// bulk edit into a silent data-loss bug.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
#[allow(
    clippy::option_option,
    reason = "the wire contract needs all three states: key absent = leave unchanged, \
              explicit null = clear, value = set. Collapsing to Option<T> makes an \
              omitted field indistinguishable from an explicit null, which is exactly \
              the silent bulk-edit data loss this endpoint is specified to avoid"
)]
pub struct MailboxPatchRequest {
    /// From-name, first half.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub sender_first_name: Option<Option<String>>,
    /// From-name, second half.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub sender_last_name: Option<Option<String>>,
    /// Reply-To.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub reply_to: Option<Option<String>>,
    /// Signature HTML. Sanitised server-side before it is stored.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub signature_html: Option<Option<String>>,
    /// Campaign ceiling, 0–2000. `0` means do not use for campaigns.
    #[serde(default)]
    pub daily_campaign_limit: Option<i32>,
    /// Minimum spacing between campaign sends, in minutes.
    #[serde(default)]
    pub min_gap_across_campaigns_minutes: Option<i32>,
    /// Labels, replaced wholesale when present.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Soft exclusion from rotation without pausing warmup.
    #[serde(default)]
    pub enabled_for_campaigns: Option<bool>,
}

impl MailboxPatchRequest {
    /// Convert to the repository patch, validating what can be validated here.
    fn into_patch(self) -> Result<repo::MailboxPatch, ApiError> {
        if let Some(limit) = self.daily_campaign_limit
            && !(0..=2_000).contains(&limit)
        {
            return Err(ApiError::with_detail(
                ErrorCode::ValidationFailed,
                "daily_campaign_limit must be between 0 and 2000.",
            ));
        }
        Ok(repo::MailboxPatch {
            sender_first_name: self.sender_first_name,
            sender_last_name: self.sender_last_name,
            reply_to: self.reply_to,
            signature_html: self.signature_html,
            daily_campaign_limit: self.daily_campaign_limit,
            min_gap_across_campaigns_minutes: self.min_gap_across_campaigns_minutes,
            tracking_domain_id: None,
            tags: self.tags,
            enabled_for_campaigns: self.enabled_for_campaigns,
            send_window_timezone: None,
        })
    }
}

/// Edit one mailbox.
#[utoipa::path(
    patch,
    path = "/mailboxes/{id}",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = MailboxPatchRequest,
    responses(
        (status = 200, description = "The mailbox", body = MailboxView),
        (status = 404, description = "No such mailbox here"),
        (status = 422, description = "A field is out of range"),
    ),
)]
async fn patch_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    ReqJson(body): ReqJson<MailboxPatchRequest>,
) -> Result<Json<MailboxView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let now = state.ctx.now();
    let row = MailboxService::new(state.ctx.clone())
        .patch(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &body.into_patch()?,
        )
        .await?;
    Ok(Json(MailboxView::new(&row, now)))
}

/// `PATCH /mailboxes/bulk`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkPatchRequest {
    /// The mailboxes to change.
    #[schema(value_type = Vec<String>)]
    pub ids: Vec<MailboxId>,
    /// The changes. **An absent field is left unchanged; `null` clears it.**
    pub changes: MailboxPatchRequest,
}

/// The result of a bulk edit.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkResultResponse {
    /// Always `"bulk_result"`.
    pub object: &'static str,
    /// How many rows changed.
    pub updated: usize,
    /// How many ids named a mailbox that is not in this workspace.
    pub not_found: usize,
}

/// Edit many mailboxes at once.
///
/// Setting a from-name on two hundred rows one at a time is precisely the
/// hundredth-row failure this product exists to avoid — and resetting blanks to
/// defaults while doing it is the data-loss bug the parity target ships.
#[utoipa::path(
    patch,
    path = "/mailboxes/bulk",
    tag = "mailboxes",
    request_body = BulkPatchRequest,
    responses(
        (status = 200, description = "What changed", body = BulkResultResponse),
        (status = 422, description = "A field is out of range"),
    ),
)]
async fn patch_mailboxes_bulk(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<BulkPatchRequest>,
) -> Result<Json<BulkResultResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let requested = body.ids.len();
    let updated = MailboxService::new(state.ctx.clone())
        .patch_bulk(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &body.ids,
            &body.changes.into_patch()?,
        )
        .await?;
    Ok(Json(BulkResultResponse {
        object: "bulk_result",
        updated: updated.len(),
        not_found: requested.saturating_sub(updated.len()),
    }))
}

/// `POST /mailboxes/{id}/pause`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PauseRequest {
    /// Why, for the timeline.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Pause a mailbox.
///
/// Sending stops; **rotation routes around it and the campaign does not
/// pause**.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/pause",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = PauseRequest,
    responses(
        (status = 200, description = "The mailbox", body = MailboxView),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn pause_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    ReqJson(body): ReqJson<PauseRequest>,
) -> Result<Json<MailboxView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let now = state.ctx.now();
    let row = MailboxService::new(state.ctx.clone())
        .pause(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.reason.as_deref(),
            acting_person(scoped.principal()),
        )
        .await?;
    Ok(Json(MailboxView::new(&row, now)))
}

/// Resume a paused mailbox.
///
/// Refused unless it is actually paused: resuming one that is in `needs_reauth`
/// would put it back into rotation with a dead credential.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/resume",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "The mailbox", body = MailboxView),
        (status = 409, description = "It is not paused; fix the underlying problem"),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn resume_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
) -> Result<Json<MailboxView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let now = state.ctx.now();
    let row = MailboxService::new(state.ctx.clone())
        .resume(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            acting_person(scoped.principal()),
        )
        .await?;
    Ok(Json(MailboxView::new(&row, now)))
}

/// `POST /mailboxes/{id}/retire`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RetireRequest {
    /// Why. Required: a retirement with no reason is unreadable a month later.
    pub reason: String,
}

/// Retire a mailbox: stop sending, keep receiving, keep history.
///
/// The category's answer to a flagged mailbox is to buy a replacement. Retiring
/// keeps IMAP connected so replies to already-sent mail still land in the
/// unified inbox.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/retire",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = RetireRequest,
    responses(
        (status = 200, description = "The mailbox", body = MailboxView),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn retire_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    ReqJson(body): ReqJson<RetireRequest>,
) -> Result<Json<MailboxView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let now = state.ctx.now();
    let row = MailboxService::new(state.ctx.clone())
        .retire(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &body.reason,
            acting_person(scoped.principal()),
        )
        .await?;
    Ok(Json(MailboxView::new(&row, now)))
}

/// Query for `DELETE /mailboxes/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeleteQuery {
    /// Delete even though it has sent mail. Deliberately awkward.
    pub force: Option<bool>,
}

/// Delete a mailbox.
///
/// Refused when it has sent mail: the replies to that mail have to land
/// somewhere. Retire is offered instead, with the reason.
#[utoipa::path(
    delete,
    path = "/mailboxes/{id}",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id"), DeleteQuery),
    responses(
        (status = 204, description = "Deleted"),
        (status = 409, description = "It has sent mail; retire it instead"),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn delete_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    MailboxService::new(state.ctx.clone())
        .delete(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.force.unwrap_or(false),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// One health signal, with its `no_data` state intact.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SignalView {
    /// The signal's key.
    pub key: String,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// Why there is no number, when there is not. **An unmeasured signal is
    /// never rendered as `0.0` or `100%`.**
    pub no_data_reason: Option<String>,
    /// The number, absent unless `state` is `measured`.
    pub value: Option<f64>,
    /// The numerator behind it.
    pub numerator: Option<i64>,
    /// The denominator.
    pub denominator: Option<i64>,
    /// Share of the window's volume this measurement actually covers.
    pub coverage_rate: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// How many rows the evidence query returns. Must equal what the client
    /// renders behind the evidence link.
    pub evidence_count: Option<i64>,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
}

/// The health panel. **No composite score.**
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MailboxHealthResponse {
    /// Always `"mailbox_health"`.
    pub object: &'static str,
    /// Every signal, individually thresholded.
    pub signals: Vec<SignalView>,
    /// The single worst signal, ranked by severity class — **not an average and
    /// not a blend**, so it can never read healthy while one signal is on fire.
    pub attention: Option<String>,
    /// The stated limit, printed on the panel rather than in a footnote.
    pub stated_limit: &'static str,
}

/// A mailbox's health signals, with every input.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/health",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Signals and their evidence", body = MailboxHealthResponse),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn get_mailbox_health(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<MailboxHealthResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let rows = MailboxService::new(state.ctx.clone())
        .signals(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let attention = rows
        .iter()
        .filter(|row| row.state == "measured")
        .filter(|row| matches!(row.severity.as_str(), "gate" | "critical" | "warn"))
        .min_by_key(|row| match row.severity.as_str() {
            "gate" => 0_u8,
            "critical" => 1,
            _ => 2,
        })
        .map(|row| row.signal_key.clone());
    Ok(Json(MailboxHealthResponse {
        object: "mailbox_health",
        signals: rows
            .iter()
            .map(|row| SignalView {
                key: row.signal_key.clone(),
                state: row.state.clone(),
                no_data_reason: row.no_data_reason.clone(),
                value: row.value,
                numerator: row.numerator,
                denominator: row.denominator,
                coverage_rate: row.coverage_rate,
                severity: row.severity.clone(),
                evidence_count: row.evidence_count,
                computed_at: row.computed_at,
            })
            .collect(),
        attention,
        stated_limit: tp_app::services::mailbox::rotation::Ladder::stated_limit(),
    }))
}

/// One readiness gate.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GateView {
    /// The gate's key.
    pub key: String,
    /// `pass` | `fail` | `unverified` | `no_data` | `not_applicable`.
    pub outcome: String,
    /// `hard` | `conditional` | `advisory` | `informational`.
    pub hardness: String,
    /// Whether this gate is holding the mailbox back right now.
    pub blocking: bool,
    /// The measured value.
    pub value: serde_json::Value,
    /// What it was compared against.
    pub threshold: serde_json::Value,
    /// One line of explanation, including the reason for an absent measurement.
    pub detail: Option<String>,
    /// Days until this is expected to pass, when that is computable.
    pub eta_days: Option<i32>,
}

/// The readiness panel.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReadinessResponse {
    /// Always `"mailbox_readiness"`.
    pub object: &'static str,
    /// Ready means **no gate is blocking**, not that every gate passed.
    pub ready: bool,
    /// Every gate, individually, so the operator sees which one is holding.
    pub gates: Vec<GateView>,
}

/// A mailbox's readiness gates.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/readiness",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Gates and their evidence", body = ReadinessResponse),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn get_mailbox_readiness(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<ReadinessResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let rows = MailboxService::new(state.ctx.clone())
        .readiness(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(ReadinessResponse {
        object: "mailbox_readiness",
        ready: !rows.iter().any(|row| row.blocking),
        gates: rows
            .iter()
            .map(|row| GateView {
                key: row.gate_key.clone(),
                outcome: row.outcome.clone(),
                hardness: row.hardness.clone(),
                blocking: row.blocking,
                value: row.value.clone(),
                threshold: row.threshold.clone(),
                detail: row.detail.clone(),
                eta_days: row.eta_days,
            })
            .collect(),
    }))
}

/// One timeline entry.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TimelineEntryView {
    /// Which axis changed.
    pub dimension: String,
    /// Where it came from.
    pub from_value: Option<String>,
    /// Where it went.
    pub to_value: String,
    /// The stable reason code.
    pub reason_code: String,
    /// Free text.
    pub reason_detail: Option<String>,
    /// The snapshot behind the decision.
    pub evidence: serde_json::Value,
    /// Who did it.
    pub actor_kind: String,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// A timeline.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TimelineResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Entries, newest first.
    pub data: Vec<TimelineEntryView>,
}

/// A mailbox's timeline.
///
/// Every transition carries its reason code, so "why is this mailbox not
/// sending" is one click rather than an investigation.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/timeline",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Transitions, newest first", body = TimelineResponse),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn get_mailbox_timeline(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<TimelineResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let rows = MailboxService::new(state.ctx.clone())
        .timeline(&scoped.tenant.scope, scoped.tenant.workspace_id, id, 100)
        .await?;
    Ok(Json(TimelineResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| TimelineEntryView {
                dimension: row.dimension.clone(),
                from_value: row.from_value.clone(),
                to_value: row.to_value.clone(),
                reason_code: row.reason_code.clone(),
                reason_detail: row.reason_detail.clone(),
                evidence: row.evidence.clone(),
                actor_kind: row.actor_kind.clone(),
                occurred_at: row.occurred_at,
            })
            .collect(),
    }))
}

/// One send-as identity.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AliasView {
    /// Always `"mailbox_alias"`.
    pub object: &'static str,
    /// The address.
    pub email: String,
    /// From-name, first half.
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    pub sender_last_name: Option<String>,
    /// Whether the provider confirmed we may send as this.
    pub verified: bool,
    /// How it was confirmed.
    pub verification_method: Option<String>,
}

/// A list of aliases.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AliasListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The aliases.
    pub data: Vec<AliasView>,
}

/// A mailbox's aliases.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/aliases",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Aliases", body = AliasListResponse),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn get_mailbox_aliases(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<AliasListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let rows = MailboxService::new(state.ctx.clone())
        .aliases(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(AliasListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| AliasView {
                object: "mailbox_alias",
                email: row.email.clone(),
                sender_first_name: row.sender_first_name.clone(),
                sender_last_name: row.sender_last_name.clone(),
                verified: row.verified,
                verification_method: row.verification_method.clone(),
            })
            .collect(),
    }))
}

/// `POST /mailboxes/{id}/aliases`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateAliasRequest {
    /// The address to send as.
    pub email: String,
    /// From-name, first half.
    #[serde(default)]
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    #[serde(default)]
    pub sender_last_name: Option<String>,
}

/// Add a send-as identity.
///
/// One address is one identity per workspace, whether it is a mailbox or an
/// alias, so two mailboxes cannot both claim it.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/aliases",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = CreateAliasRequest,
    responses(
        (status = 201, description = "The alias", body = AliasView),
        (status = 409, description = "That address is already an identity here"),
        (status = 404, description = "No such mailbox here"),
    ),
)]
async fn create_mailbox_alias(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    ReqJson(body): ReqJson<CreateAliasRequest>,
) -> Result<(StatusCode, Json<AliasView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let row = MailboxService::new(state.ctx.clone())
        .add_alias(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &body.email,
            body.sender_first_name.as_deref(),
            body.sender_last_name.as_deref(),
            acting_person(scoped.principal()),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(AliasView {
            object: "mailbox_alias",
            email: row.email.clone(),
            sender_first_name: row.sender_first_name.clone(),
            sender_last_name: row.sender_last_name.clone(),
            verified: row.verified,
            verification_method: row.verification_method.clone(),
        }),
    ))
}

/// Inputs for `GET /mailboxes/capacity`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct CapacityQuery {
    /// Emails per day the operator wants to send.
    pub target_daily_sends: Option<u32>,
    /// The per-mailbox ceiling they are willing to run at.
    pub per_mailbox_ceiling: Option<u32>,
    /// How many mailboxes per domain.
    pub mailboxes_per_domain: Option<u32>,
}

/// One warning, with the sentence that goes next to the input.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CapacityWarningView {
    /// A stable code.
    pub code: String,
    /// The sentence, rendered verbatim.
    pub detail: String,
}

/// The capacity plan.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CapacityPlanResponse {
    /// Always `"capacity_plan"`.
    pub object: &'static str,
    /// Emails per day requested.
    pub target_daily_sends: u32,
    /// Mailboxes needed at the stated ceiling.
    pub mailboxes_required: u32,
    /// Domains needed at the stated density.
    pub domains_required: u32,
    /// Mailboxes to add.
    pub mailboxes_to_add: u32,
    /// Domains to add.
    pub domains_to_add: u32,
    /// What the current estate can send per day at the stated ceiling.
    pub current_daily_capacity: u32,
    /// Warnings, raised at the moment an input makes them true.
    pub warnings: Vec<CapacityWarningView>,
    /// The defaults in force, stated as conventions rather than measurements.
    pub assumptions: CapacityAssumptions,
}

/// The numbers the plan assumed.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CapacityAssumptions {
    /// The per-mailbox ceiling used.
    pub per_mailbox_ceiling: u32,
    /// The mailboxes-per-domain density used.
    pub mailboxes_per_domain: u32,
    /// Why these numbers and not others.
    pub note: &'static str,
}

/// The estate a target daily volume requires.
///
/// The operator states a target and the mailbox and domain counts follow. The
/// walkthrough shows the incumbent making the operator do this arithmetic by
/// hand across three screens; the same ceiling is then enforced at send time by
/// the ramp, so the plan and the enforcement cannot drift apart.
#[utoipa::path(
    get,
    path = "/mailboxes/capacity",
    tag = "mailboxes",
    params(CapacityQuery),
    responses((status = 200, description = "The plan", body = CapacityPlanResponse)),
)]
async fn get_capacity_plan(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<CapacityQuery>,
) -> Result<Json<CapacityPlanResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let per_mailbox_ceiling = query
        .per_mailbox_ceiling
        .unwrap_or(capacity::DEFAULT_PER_MAILBOX_CEILING);
    let mailboxes_per_domain = query
        .mailboxes_per_domain
        .unwrap_or(capacity::DEFAULT_MAILBOXES_PER_DOMAIN);
    let plan = MailboxService::new(state.ctx.clone())
        .capacity_plan(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.target_daily_sends.unwrap_or(0),
            Some(per_mailbox_ceiling),
            Some(mailboxes_per_domain),
        )
        .await?;
    Ok(Json(CapacityPlanResponse {
        object: "capacity_plan",
        target_daily_sends: plan.target_daily_sends,
        mailboxes_required: plan.mailboxes_required,
        domains_required: plan.domains_required,
        mailboxes_to_add: plan.mailboxes_to_add,
        domains_to_add: plan.domains_to_add,
        current_daily_capacity: plan.current_daily_capacity,
        warnings: plan
            .warnings
            .iter()
            .map(|warning| CapacityWarningView {
                code: serde_json::to_value(warning)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "warning".to_owned()),
                detail: warning.detail().to_owned(),
            })
            .collect(),
        assumptions: CapacityAssumptions {
            per_mailbox_ceiling,
            mailboxes_per_domain,
            note: "Both defaults are conventions, not measurements. We default to three \
                   mailboxes per domain; Some teams use five. Set the number you \
                   can justify.",
        },
    }))
}

// ── connecting a mailbox ────────────────────────────────────────────────────
//
// Everything below is the door. `services::mailbox::connect_imap` already
// validates, checks the plan ceiling, refuses a duplicate address and lands the
// row in `setup_pending`; `jobs::mailbox_probe::ProbeRunner` already runs the
// eight-stage probe and records every stage with the server's own words. These
// handlers call them. They do not re-implement either, and they do not repeat
// the service's validation — a second copy of a rule is a second place for it to
// drift.

/// Where a credential is sealed before it is stored.
///
/// One place, so "is a mailbox password ever written in the clear" has a single
/// answer and it is no. The AAD binds the ciphertext to the tenant, the table,
/// the logical column and the credential row's own id, so a row moved between
/// mailboxes or between workspaces will not open.
async fn seal_and_store_credentials(
    ctx: &tp_app::AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    imap_password: &str,
    smtp_password: &str,
    created_by: Option<UserId>,
) -> Result<(), CredentialFailure> {
    let keyring = ctx.keyring().ok_or_else(|| CredentialFailure {
        status: ErrorCode::ServiceUnavailable,
        code: "no_master_key",
        detail: "this instance has no master key loaded, so a mailbox password cannot be \
                 encrypted at rest. Storing it in the clear is not an option this build \
                 offers. Set TP_MASTER_KEY and try again."
            .to_owned(),
    })?;

    let mut tx = scope
        .begin(ctx.pool())
        .await
        .map_err(CredentialFailure::storage)?;
    for (purpose, secret) in [
        (repo::CredentialPurpose::ImapPassword, imap_password),
        (repo::CredentialPurpose::SmtpPassword, smtp_password),
    ] {
        let id = repo::MailboxCredentialId::new();
        let aad = Aad::for_row(
            workspace.as_uuid(),
            "mailbox_credential",
            "secret",
            id.as_uuid(),
        );
        // The crypto error's text names key versions and lengths. The caller
        // gets the fact; the cause stays here.
        let envelope = Envelope::seal(keyring, dek::MAILBOX_CREDENTIAL, &aad, secret.as_bytes())
            .map_err(|_| CredentialFailure {
                status: ErrorCode::InternalError,
                code: "credential_encryption_failed",
                detail: "the credential could not be encrypted, so it was not stored".to_owned(),
            })?;
        let sealed = SealedSecret {
            ciphertext: envelope.ciphertext,
            nonce: envelope.nonce.to_vec(),
            key_id: envelope.key_id,
            alg: envelope.alg.to_owned(),
        };
        repo::store_credential(
            &mut tx, id, workspace, mailbox, purpose, &sealed, None, created_by,
        )
        .await
        .map_err(CredentialFailure::storage)?;
    }
    tx.commit()
        .await
        .map_err(|error| CredentialFailure::storage(tp_db::DbError::from(error)))?;
    Ok(())
}

/// Why a credential could not be sealed and stored.
///
/// A distinct type rather than a bare [`ApiError`] because the bulk path needs
/// the reason **as text, per row**: "17 of 200 failed" without saying which and
/// why is the failure this product exists to replace.
#[derive(Debug, Clone)]
struct CredentialFailure {
    /// The HTTP shape this failure takes on the single-mailbox path.
    status: ErrorCode,
    /// A stable code, so failures group by cause.
    code: &'static str,
    /// One line, safe to show. **Never contains the credential.**
    detail: String,
}

impl CredentialFailure {
    /// A persistence failure, with the database's text kept out of the body.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "used directly as a `map_err` combinator, which hands the error over by value"
    )]
    fn storage(_error: tp_db::DbError) -> Self {
        Self {
            status: ErrorCode::InternalError,
            code: "credential_not_stored",
            detail: "the credential could not be stored, so the mailbox was not kept".to_owned(),
        }
    }
}

impl From<CredentialFailure> for ApiError {
    fn from(failure: CredentialFailure) -> Self {
        Self::with_detail(failure.status, failure.detail)
    }
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** `Principal::user_id()` answers with the key's
/// *creator*, which would attribute the act to somebody who was not at the
/// keyboard — a key minted in March pausing a mailbox in August would record the
/// person who minted it as having paused it, and they may have left the company.
///
/// Every attribution this module writes goes through here: `created_by` on a
/// mailbox row and on an alias, and the `actor` on a status transition (pause,
/// resume, retire), which is what the mailbox timeline renders as "who did
/// this". `None` is the honest answer for a key — the audit log, which records
/// the *credential* and its owner, is where an API key's act is attributable,
/// and it is written separately.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

/// Turn the mailbox service's refusals into the codes design-api.md §4.6 names.
///
/// Without this every one of them renders as a generic `422 validation_failed`,
/// and a client cannot tell "that address is already connected" from "that port
/// is out of range".
fn map_connect_error(error: DomainError) -> ApiError {
    let code = error
        .field_errors()
        .first()
        .map(|field| field.code)
        .unwrap_or_default();
    let detail = error.to_string();
    match code {
        "mailbox_exists" => ApiError::with_detail(ErrorCode::MailboxExists, detail),
        "quota_exceeded" => ApiError::with_detail(ErrorCode::QuotaExceeded, detail),
        "imap_required" => ApiError::with_detail(ErrorCode::ImapRequired, detail),
        "insecure_transport_refused" => {
            ApiError::with_detail(ErrorCode::InsecureTransportRefused, detail)
        }
        "not_found" => ApiError::new(ErrorCode::NotFound),
        "credential_decryption_unavailable" => {
            ApiError::with_detail(ErrorCode::FeatureDisabled, detail)
        }
        _ => ApiError::from(error),
    }
}

/// One protocol's endpoint, as the operator supplied it.
///
/// `Debug` is written by hand and prints no password, not even its length.
#[derive(Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct EndpointRequest {
    /// FQDN or IP.
    pub host: String,
    /// 1–65535. Typically 993/143 for IMAP, 465/587 for SMTP.
    pub port: i32,
    /// `tls` | `starttls` | `none`. `none` needs `allow_insecure` **and** a
    /// private-range host.
    pub security: String,
    /// Defaults to the address when omitted.
    #[serde(default)]
    pub username: Option<String>,
    /// Write-only. Never returned by any endpoint, in any shape.
    #[serde(default)]
    pub password: Option<String>,
}

impl std::fmt::Debug for EndpointRequest {
    /// Never prints the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointRequest")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("has_password", &self.password.is_some())
            .finish_non_exhaustive()
    }
}

/// `POST /mailboxes/imap` — connect one generic IMAP/SMTP mailbox.
#[derive(Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct ConnectImapRequest {
    /// The address. Unique per workspace.
    pub email: String,
    /// From-name, first half.
    #[serde(default)]
    pub sender_first_name: Option<String>,
    /// From-name, second half.
    #[serde(default)]
    pub sender_last_name: Option<String>,
    /// The sending domain, when it is one this workspace manages.
    #[serde(default)]
    pub domain_id: Option<String>,
    /// **Mandatory.** Reply detection, bounce capture and warmup all read the
    /// mailbox; an SMTP-only submission is `422 imap_required`.
    pub imap: EndpointRequest,
    /// The submission endpoint.
    pub smtp: EndpointRequest,
    /// `true` uses the IMAP password for SMTP too — the shape provisioning
    /// output actually arrives in.
    #[serde(default)]
    pub use_same_password: bool,
    /// The explicit opt-in that `security: "none"` requires.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Campaign ceiling. Defaults to 50.
    #[serde(default)]
    pub daily_campaign_limit: Option<i32>,
    /// Labels.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Save without probing. **For air-gapped bring-up only** — the mailbox
    /// stays in `setup_pending` and nothing promotes it until a probe runs.
    #[serde(default)]
    pub skip_test: bool,
}

impl std::fmt::Debug for ConnectImapRequest {
    /// Never prints either password, directly or through a nested `Debug`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectImapRequest")
            .field("email", &self.email)
            .field("imap", &self.imap)
            .field("smtp", &self.smtp)
            .finish_non_exhaustive()
    }
}

impl ConnectImapRequest {
    /// The two passwords, after `use_same_password` has been applied.
    ///
    /// Returns a field error rather than an empty string: a blank password sent
    /// to a server produces a real authentication failure and blames the
    /// operator's credentials for our own missing field.
    fn passwords(&self) -> Result<(String, String), ApiError> {
        let imap = self
            .imap
            .password
            .as_deref()
            .filter(|value| !value.is_empty());
        let smtp = self
            .smtp
            .password
            .as_deref()
            .filter(|value| !value.is_empty());
        let Some(imap) = imap else {
            return Err(ApiError::validation(vec![FieldError::new(
                "/imap/password",
                "required",
                "An IMAP password is required.",
            )]));
        };
        let smtp = match (smtp, self.use_same_password) {
            (Some(value), _) => value.to_owned(),
            (None, true) => imap.to_owned(),
            (None, false) => {
                return Err(ApiError::validation(vec![FieldError::new(
                    "/smtp/password",
                    "required",
                    "An SMTP password is required, or set `use_same_password: true` to \
                     reuse the IMAP one.",
                )]));
            }
        };
        Ok((imap.to_owned(), smtp))
    }
}

impl Validate for ConnectImapRequest {
    /// Only what the service does **not** already check.
    ///
    /// `ConnectRequest::validate` owns ports, transport security, the IMAP
    /// requirement and the IMAP password. Repeating any of it here would be a
    /// second copy of a rule that has to stay in step with the first.
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if let Err(error) = EmailAddress::parse(&self.email) {
            errors.push(FieldError::new(
                "/email",
                "invalid_email",
                format!("That is not a usable address: {error}"),
            ));
        }
        if self.smtp.host.trim().is_empty() {
            errors.push(FieldError::new(
                "/smtp/host",
                "required",
                "An SMTP host is required: without one the mailbox can receive but not send.",
            ));
        }
        errors.into_result()
    }
}

/// A connected mailbox, with the evidence from its connection test.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ConnectedMailboxView {
    /// Always `"mailbox_connection"`.
    pub object: &'static str,
    /// The row. **No secret appears in it.**
    pub mailbox: MailboxView,
    /// Whether a credential is stored. The credential itself is never readable
    /// through any endpoint; this boolean is the whole of what a read gets.
    pub has_credential: bool,
    /// The probe's findings, or `null` when no probe ran.
    pub connection_test: Option<ConnectionTestView>,
    /// Why no probe ran, when none did. Present exactly when
    /// `connection_test` is `null`.
    pub connection_test_skipped: Option<String>,
}

/// One stage of the eight-stage probe, with the server's own words.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProbeStageView {
    /// `dns_resolve` … `sent_reread`.
    pub stage: String,
    /// 1–8, so a client can order them without knowing the names.
    pub number: i16,
    /// **Whether this stage ran at all.** A stage that did not run is never
    /// reported as passing.
    pub ran: bool,
    /// Whether it passed. Always `false` for a stage that did not run.
    pub ok: bool,
    /// Round trip, when there was one.
    pub latency_ms: Option<i32>,
    /// The server's exact response line, credentials already redacted by the
    /// recorder. This is the sentence an operator actually needs.
    pub server_response: Option<String>,
    /// A stable code, so two hundred failures group by cause rather than by row.
    pub error_code: Option<String>,
    /// The RFC 3463 enhanced status found in the server's response, when there
    /// is one.
    pub enhanced_status: Option<String>,
    /// That code's registered meaning, when the registry carries one. Absent
    /// rather than guessed for a code we have never seen.
    pub enhanced_status_meaning: Option<&'static str>,
    /// What a failure at this stage means, in one sentence, verbatim from the
    /// stage registry. Present only on a stage that ran and failed.
    pub failure_meaning: Option<&'static str>,
    /// Structured context: addresses resolved, the port dialled, the reason a
    /// stage was skipped.
    pub detail: serde_json::Value,
}

impl ProbeStageView {
    /// Render one persisted stage row.
    fn new(row: &repo::ProbeStageRow) -> Self {
        let ran = row.detail.get("ran").and_then(serde_json::Value::as_bool) != Some(false);
        let stage = repo::ProbeStage::ALL
            .iter()
            .find(|candidate| candidate.as_str() == row.stage_key)
            .copied();
        let enhanced = row
            .server_response
            .as_deref()
            .and_then(EnhancedStatus::find_in);
        Self {
            stage: row.stage_key.clone(),
            number: row.stage_no,
            ran,
            ok: row.ok,
            latency_ms: row.latency_ms,
            server_response: row.server_response.clone(),
            error_code: row.error_code.clone(),
            enhanced_status: enhanced.map(|status| status.to_string()),
            enhanced_status_meaning: enhanced.and_then(EnhancedStatus::meaning),
            failure_meaning: if ran && !row.ok {
                stage.map(repo::ProbeStage::failure_meaning)
            } else {
                None
            },
            detail: row.detail.clone(),
        }
    }
}

/// What one protocol's reachability looked like.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProtocolReachabilityView {
    /// Whether the port answered.
    pub reachable: bool,
    /// Round trip, when it was measured.
    pub latency_ms: Option<i32>,
}

/// The `connection_test` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ConnectionTestView {
    /// Always `"connection_test"`.
    pub object: &'static str,
    /// `ok` | `partial` | `failed`.
    pub outcome: String,
    /// The lowest-numbered stage that did not pass.
    pub failing_stage: Option<String>,
    /// IMAP reachability, from the probe's own sockets.
    pub imap: ProtocolReachabilityView,
    /// SMTP reachability. A host that blocks outbound 587 or 465 shows up here
    /// and nowhere else, and that is a VPS problem rather than a credential one.
    pub smtp: ProtocolReachabilityView,
    /// Every stage, in order, with its evidence.
    pub stages: Vec<ProbeStageView>,
    /// The stages that did not run, by name, with the reason each did not.
    pub not_run: Vec<NotRunView>,
    /// Non-fatal observations — "IDLE not advertised", "submission port did not
    /// answer" — rendered verbatim.
    pub warnings: Vec<String>,
    /// The verbatim `Authentication-Results` header, when a live self-test
    /// produced one.
    pub authentication_results: Option<String>,
    /// When the probe started.
    pub started_at: Option<DateTime<Utc>>,
    /// When it finished.
    pub finished_at: Option<DateTime<Utc>>,
    /// What this probe can and cannot conclude, stated on the response rather
    /// than in a footnote.
    pub stated_limit: &'static str,
}

/// A stage that did not run, and why.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct NotRunView {
    /// The stage's name.
    pub stage: String,
    /// The reason, as a stable code.
    pub reason: Option<String>,
}

/// The sentence every connection test carries.
const CONNECTION_TEST_STATED_LIMIT: &str = "A stage recorded as not-run proves nothing about that stage. Reachability and \
     TLS are measured here; an authenticating stage that did not run is reported as \
     not-run and never as passing, and no mailbox reaches `active` on a stage that \
     did not run.";

impl ConnectionTestView {
    /// Assemble the view from the persisted probe and its stages.
    fn new(
        probe: Option<&repo::ProbeRow>,
        stages: &[repo::ProbeStageRow],
        vitals: Option<&repo::VitalsRow>,
    ) -> Self {
        let stage_ok = |key: &str| {
            stages
                .iter()
                .find(|row| row.stage_key == key)
                .is_some_and(|row| row.ok)
        };
        let imap_latency = stages
            .iter()
            .find(|row| row.stage_key == repo::ProbeStage::TcpConnect.as_str())
            .and_then(|row| row.latency_ms);
        Self {
            object: "connection_test",
            outcome: probe.map_or_else(|| "failed".to_owned(), |row| row.outcome.clone()),
            failing_stage: probe.and_then(|row| row.failing_stage.clone()),
            imap: ProtocolReachabilityView {
                reachable: vitals.map_or_else(
                    || stage_ok(repo::ProbeStage::TcpConnect.as_str()),
                    |row| row.imap_ok,
                ),
                latency_ms: vitals.and_then(|row| row.imap_latency_ms).or(imap_latency),
            },
            smtp: ProtocolReachabilityView {
                // Read from the vitals row the probe wrote, because SMTP
                // reachability is measured outside the eight stages: the AUTH
                // stage needs a credential and the port check does not.
                reachable: vitals.is_some_and(|row| row.smtp_ok),
                latency_ms: vitals.and_then(|row| row.smtp_latency_ms),
            },
            stages: stages.iter().map(ProbeStageView::new).collect(),
            not_run: stages
                .iter()
                .filter(|row| {
                    row.detail.get("ran").and_then(serde_json::Value::as_bool) == Some(false)
                })
                .map(|row| NotRunView {
                    stage: row.stage_key.clone(),
                    reason: row.error_code.clone(),
                })
                .collect(),
            warnings: probe.map(|row| row.warnings.clone()).unwrap_or_default(),
            authentication_results: probe.and_then(|row| row.authentication_results.clone()),
            started_at: probe.map(|row| row.started_at),
            finished_at: probe.and_then(|row| row.finished_at),
            stated_limit: CONNECTION_TEST_STATED_LIMIT,
        }
    }
}

/// Run the probe and read back what it wrote.
///
/// The runner persists the stages; this reads them so the response carries the
/// same rows the timeline will show. Two sources of truth for one probe is how a
/// support conversation ends up arguing about which screen is right.
async fn run_connection_test(
    ctx: &tp_app::AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    kind: &str,
    probe_send: bool,
) -> Result<ConnectionTestView, ApiError> {
    ProbeRunner::new(ctx.clone())
        .run(workspace, mailbox, kind, probe_send)
        .await
        .map_err(map_connect_error)?;

    let mut conn = scope.acquire(ctx.pool()).await.map_err(ApiError::from)?;
    let probe = repo::probes(&mut conn, workspace, mailbox, 1)
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .next();
    let stages = match probe.as_ref() {
        Some(row) => repo::probe_stages(&mut conn, workspace, row.id)
            .await
            .map_err(ApiError::from)?,
        None => Vec::new(),
    };
    let vitals = repo::latest_vitals(&mut conn, workspace, mailbox)
        .await
        .map_err(ApiError::from)?;
    drop(conn);
    Ok(ConnectionTestView::new(
        probe.as_ref(),
        &stages,
        vitals.as_ref(),
    ))
}

/// Why a probe did not run, when the instance forbids one.
fn probe_refusal(ctx: &tp_app::AppCtx) -> Option<&'static str> {
    if ctx.config().egress.offline_mode {
        return Some(
            "TP_OFFLINE_MODE is on, so no outbound connection was made and no stage ran. \
             The mailbox is stored in `setup_pending` and nothing will promote it until a \
             probe succeeds.",
        );
    }
    if ctx.keyring().is_none() {
        return Some(
            "This instance has no master key loaded, so the authenticating stages of the \
             probe cannot open a stored credential.",
        );
    }
    None
}

/// Connect one IMAP/SMTP mailbox.
///
/// The service owns the rules — IMAP is mandatory, plaintext needs a private
/// host and an explicit opt-in, the address is unique per workspace, the plan's
/// ceiling is read in the inserting transaction. This handler seals the two
/// passwords, stores them, and runs the probe.
///
/// **The credential does not come back.** Not here, not in a list, not in an
/// error, not in a log line. A read answers `has_credential: true`.
///
/// If sealing or storing the credential fails after the row landed, the row is
/// removed again: a mailbox with no credential is a row that can never be
/// probed and will sit in `setup_pending` forever, blaming the operator for our
/// half-finished write.
#[utoipa::path(
    post,
    path = "/mailboxes/imap",
    tag = "mailboxes",
    request_body = ConnectImapRequest,
    responses(
        (status = 201, description = "Connected, with the probe's evidence", body = ConnectedMailboxView),
        (status = 402, description = "The plan's mailbox ceiling is reached"),
        (status = 403, description = "Your role or key may not connect a mailbox"),
        (status = 409, description = "That address is already connected here"),
        (status = 422, description = "IMAP missing, a port out of range, or plaintext refused"),
        (status = 503, description = "No master key is loaded, so no credential can be stored"),
    ),
)]
async fn connect_imap_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<ConnectImapRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;
    let created_by = acting_person(scoped.principal());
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
            let view = connect_one(&ctx, &scope, workspace, &body, created_by).await?;
            serde_json::to_value(view)
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// The body of `POST /mailboxes/imap`, separated so bulk connect reuses it.
async fn connect_one(
    ctx: &tp_app::AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    body: &ConnectImapRequest,
    created_by: Option<UserId>,
) -> Result<ConnectedMailboxView, ApiError> {
    let (imap_password, smtp_password) = body.passwords()?;
    // Refuse before the row lands rather than after: a mailbox that exists with
    // no credential is worse than a mailbox that was never created.
    if ctx.keyring().is_none() {
        return Err(ApiError::with_detail(
            ErrorCode::ServiceUnavailable,
            "this instance has no master key loaded, so a mailbox password cannot be \
             encrypted at rest. Nothing was created. Set TP_MASTER_KEY and try again.",
        ));
    }
    let domain_id = match body.domain_id.as_deref() {
        None => None,
        Some(raw) => Some(DomainId::parse(raw).map_err(|_| {
            ApiError::with_detail(ErrorCode::InvalidEnumValue, "domain_id is not a uuid")
        })?),
    };

    let request = ConnectRequest {
        email: body.email.clone(),
        domain_id,
        sender_first_name: body.sender_first_name.clone(),
        sender_last_name: body.sender_last_name.clone(),
        imap_host: body.imap.host.trim().to_lowercase(),
        imap_port: body.imap.port,
        imap_security: body.imap.security.clone(),
        imap_username: body.imap.username.clone(),
        imap_password,
        smtp_host: body.smtp.host.trim().to_lowercase(),
        smtp_port: body.smtp.port,
        smtp_security: body.smtp.security.clone(),
        smtp_username: body.smtp.username.clone(),
        smtp_password: smtp_password.clone(),
        allow_insecure: body.allow_insecure,
        daily_campaign_limit: body.daily_campaign_limit,
        tags: body.tags.clone(),
        discovery_method: Some(discovery::Method::Operator),
    };

    let service = MailboxService::new(ctx.clone());
    let row = service
        .connect_imap(scope, workspace, &request, created_by)
        .await
        .map_err(map_connect_error)?;

    if let Err(failure) = seal_and_store_credentials(
        ctx,
        scope,
        workspace,
        row.id,
        &request.imap_password,
        &smtp_password,
        created_by,
    )
    .await
    {
        // Compensate. `force` is safe here: the row was created moments ago and
        // has not sent anything.
        let _ = service.delete(scope, workspace, row.id, true).await;
        return Err(ApiError::from(failure));
    }

    let now = ctx.now();
    let (connection_test, skipped) = if body.skip_test {
        (
            None,
            Some(
                "`skip_test` was set, so no connection was attempted. The mailbox is in \
                 `setup_pending` and nothing will promote it until a probe succeeds."
                    .to_owned(),
            ),
        )
    } else if let Some(reason) = probe_refusal(ctx) {
        (None, Some(reason.to_owned()))
    } else {
        // A probe that could not run does not undo a connection that did. The
        // mailbox is real, it is in `setup_pending`, and it can be re-tested;
        // failing the request here would leave the operator believing nothing
        // was created while a row sits in the estate.
        match run_connection_test(ctx, scope, workspace, row.id, "connect", false).await {
            Ok(test) => (Some(test), None),
            Err(_) => (
                None,
                Some(
                    "The mailbox was stored, but the connection test could not run. \
                     It is in `setup_pending`; run POST /mailboxes/{id}/test_connection \
                     to see why."
                        .to_owned(),
                ),
            ),
        }
    };

    // Re-read: the probe writes capabilities, vitals and possibly a status.
    let row = service
        .get(scope, workspace, row.id)
        .await
        .map_err(map_connect_error)?;

    Ok(ConnectedMailboxView {
        object: "mailbox_connection",
        mailbox: MailboxView::new(&row, now),
        has_credential: true,
        connection_test,
        connection_test_skipped: skipped,
    })
}

// ── autodiscovery ───────────────────────────────────────────────────────────

/// `POST /mailboxes/imap/discover`.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct DiscoverRequest {
    /// The address to work the endpoints out for.
    pub email: String,
}

impl Validate for DiscoverRequest {
    fn validate(&self) -> Result<(), DomainError> {
        EmailAddress::parse(&self.email)
            .map(|_| ())
            .map_err(|error| {
                DomainError::field(
                    "/email",
                    "invalid_email",
                    format!("That is not a usable address: {error}"),
                )
            })
    }
}

/// One endpoint in a candidate pair.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EndpointCandidateView {
    /// The hostname to try.
    pub host: String,
    /// The port to try.
    pub port: i32,
    /// The transport this port implies.
    pub security: &'static str,
}

/// One candidate pair of endpoints, with the method that produced it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SettingsCandidateView {
    /// `operator` | `mx_table` | `srv` | `autoconfig` | `autodiscover` | `probe`.
    /// The client should render a `probe` row in a lighter weight than an
    /// `mx_table` one.
    pub source: &'static str,
    /// The ESP the MX identified, when it identified one.
    pub esp: Option<&'static str>,
    /// Where mail is read from.
    pub imap: EndpointCandidateView,
    /// Where mail is submitted.
    pub smtp: EndpointCandidateView,
}

/// The autodiscovery answer.
///
/// **Every row is a candidate.** `verified` is `false` on this response and
/// there is no code path that sets it to anything else: only a probe can say a
/// setting works, and this endpoint does not probe.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DiscoverResponse {
    /// Always `"mailbox_settings_candidates"`.
    pub object: &'static str,
    /// The address asked about, normalised.
    pub email: String,
    /// Its domain.
    pub domain: String,
    /// The MX hosts observed, in preference order. Empty when the lookup found
    /// none or could not run.
    pub mx: Vec<String>,
    /// Why the MX list is empty, when it is.
    pub mx_lookup_error: Option<String>,
    /// The settings that would be tried, best first.
    pub candidates: Vec<SettingsCandidateView>,
    /// The hostnames a last-resort probe would dial, in order.
    pub probe_hosts: Vec<String>,
    /// Always `false`. Nothing here has been connected to.
    pub verified: bool,
    /// The sentence that goes next to the list.
    pub stated_limit: &'static str,
}

/// Add one inferred pair, unless the same hosts are already on the list.
///
/// Deduplication is by host pair rather than by method: two methods agreeing is
/// not two candidates to try, and rendering it as two makes the weakest method
/// look corroborated.
fn push_candidate(into: &mut Vec<SettingsCandidateView>, endpoints: discovery::Endpoints) {
    if into
        .iter()
        .any(|row| row.imap.host == endpoints.imap_host && row.smtp.host == endpoints.smtp_host)
    {
        return;
    }
    into.push(SettingsCandidateView {
        source: endpoints.method.as_str(),
        esp: endpoints.esp,
        imap: EndpointCandidateView {
            host: endpoints.imap_host,
            port: endpoints.imap_port,
            security: discovery::security_for_port(endpoints.imap_port),
        },
        smtp: EndpointCandidateView {
            host: endpoints.smtp_host,
            port: endpoints.smtp_port,
            security: discovery::security_for_port(endpoints.smtp_port),
        },
    });
}

/// Work out the IMAP and SMTP endpoints for an address.
///
/// So an operator does not hand-type ports. The MX is consulted first because it
/// says who actually handles the domain's mail rather than who the domain name
/// suggests; a domain with no recognised MX falls back to the conventional
/// `mail.<domain>` pair, **labelled as the guess it is**.
#[utoipa::path(
    post,
    path = "/mailboxes/imap/discover",
    tag = "mailboxes",
    request_body = DiscoverRequest,
    responses(
        (status = 200, description = "Candidate settings, none of them verified", body = DiscoverResponse),
        (status = 403, description = "Your role or key may not connect a mailbox"),
        (status = 422, description = "That is not a usable address"),
    ),
)]
async fn discover_mailbox_settings(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<DiscoverRequest>,
) -> Result<Json<DiscoverResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;
    let address = EmailAddress::parse(&body.email).map_err(|error| {
        ApiError::validation(vec![FieldError::new(
            "/email",
            "invalid_email",
            format!("That is not a usable address: {error}"),
        )])
    })?;
    let domain = address.domain().to_owned();

    // DNS only. No connection is made to a user-supplied host here; the probe
    // is what dials, and it goes through the egress guard.
    let (mx, mx_error) = if state.ctx.config().egress.offline_mode {
        (
            Vec::new(),
            Some("TP_OFFLINE_MODE is on, so no MX lookup was made.".to_owned()),
        )
    } else {
        match MultiResolver::build(
            &state.ctx.config().egress.dns_resolvers,
            state.ctx.config().egress.dns_timeout,
        ) {
            Err(error) => (Vec::new(), Some(error.to_string())),
            // The primary resolver only, and deliberately: this is the operator's
            // own view of DNS, which is the one their mail server will also use.
            Ok(resolver) => match resolver.primary() {
                None => (
                    Vec::new(),
                    Some("no DNS resolver is configured on this instance".to_owned()),
                ),
                Some(primary) => match primary.mx(&domain).await {
                    Ok(records) => (
                        records
                            .into_iter()
                            .map(|(_, host)| host.trim_end_matches('.').to_owned())
                            .collect::<Vec<String>>(),
                        None,
                    ),
                    Err(error) => (Vec::new(), Some(error.to_string())),
                },
            },
        }
    };

    let mut candidates: Vec<SettingsCandidateView> = Vec::new();
    for host in &mx {
        if let Some(endpoints) = discovery::from_mx(host.as_str()) {
            push_candidate(&mut candidates, endpoints);
        }
    }
    // The address domain itself is worth matching against the table: a domain
    // whose MX we could not read may still be one we recognise by name.
    if candidates.is_empty()
        && let Some(endpoints) = discovery::from_mx(&domain)
    {
        push_candidate(&mut candidates, endpoints);
    }
    push_candidate(&mut candidates, discovery::conventional(&domain));

    Ok(Json(DiscoverResponse {
        object: "mailbox_settings_candidates",
        email: address.as_str().to_owned(),
        domain: domain.clone(),
        mx,
        mx_lookup_error: mx_error,
        candidates,
        probe_hosts: discovery::probe_candidates(&domain)
            .into_iter()
            .map(|(host, _)| host)
            .collect(),
        verified: false,
        stated_limit: "These are candidates, not verified settings. Nothing here has been \
                       connected to; a row is only known to work once a probe has said so.",
    }))
}

// ── test connection ─────────────────────────────────────────────────────────

/// `POST /mailboxes/{id}/test_connection`.
#[derive(Debug, Default, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct TestConnectionRequest {
    /// Attempt the live authentication self-test at stage 7.
    #[serde(default)]
    pub probe_send: bool,
}

impl Validate for TestConnectionRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Test a mailbox's connection without changing anything.
///
/// Separate from connecting on purpose: an operator debugging a blocked
/// submission port should not have to create and delete a row to find out. This
/// writes a probe and its stages — which is the point, they are the evidence —
/// and changes no setting.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/test_connection",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = TestConnectionRequest,
    responses(
        (status = 200, description = "Every stage, with the server's own words", body = ConnectionTestView),
        (status = 404, description = "No such mailbox here"),
        (status = 501, description = "This instance is in offline mode"),
    ),
)]
async fn test_mailbox_connection(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<TestConnectionRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)
        .map_err(map_auth_error)?;
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    if ctx.config().egress.offline_mode {
        return Err(ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "TP_OFFLINE_MODE is on; this instance makes no outbound connections, so a \
             connection test cannot run. Reporting one as passing would be a lie.",
        ));
    }

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            // 404 before the probe: a probe against a mailbox in another
            // workspace must not even resolve a hostname.
            MailboxService::new(ctx.clone())
                .get(&scope, workspace, id)
                .await
                .map_err(map_connect_error)?;
            let view = run_connection_test(
                &ctx,
                &scope,
                workspace,
                id,
                "reconnect_probe",
                body.probe_send,
            )
            .await?;
            serde_json::to_value(view)
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

// ── bulk connect ────────────────────────────────────────────────────────────

/// Values applied to a row that did not supply its own.
#[derive(Clone, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkConnectDefaults {
    /// IMAP host for rows with no `imap_host` column.
    #[serde(default)]
    pub imap_host: Option<String>,
    /// IMAP port.
    #[serde(default)]
    pub imap_port: Option<i32>,
    /// SMTP host.
    #[serde(default)]
    pub smtp_host: Option<String>,
    /// SMTP port.
    #[serde(default)]
    pub smtp_port: Option<i32>,
    /// Labels applied to every row.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The plaintext opt-in, for a private-range relay on a closed network.
    #[serde(default)]
    pub allow_insecure: bool,
}

impl std::fmt::Debug for BulkConnectDefaults {
    /// There is no secret here, but the type sits next to ones that carry them;
    /// the explicit impl keeps a future field from leaking by derive.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkConnectDefaults")
            .field("imap_host", &self.imap_host)
            .field("smtp_host", &self.smtp_host)
            .finish_non_exhaustive()
    }
}

/// `POST /mailboxes/bulk_connect`.
///
/// One of `csv` or `paste`, never both. `Debug` prints neither, because both
/// contain passwords.
#[derive(Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkConnectRequest {
    /// A CSV with a header row. Column order does not matter; `email` is the
    /// only required column and `password` covers both protocols.
    #[serde(default)]
    pub csv: Option<String>,
    /// The paste box: `email:password`, `email,password` or `email password`,
    /// one per line. That is the shape provisioning output arrives in.
    #[serde(default)]
    pub paste: Option<String>,
    /// Applied to any row that did not supply its own value.
    #[serde(default)]
    pub defaults: BulkConnectDefaults,
    /// Validate and return the per-row plan without connecting anything.
    #[serde(default)]
    pub dry_run: bool,
}

impl std::fmt::Debug for BulkConnectRequest {
    /// **Never prints the input.** Every line of it contains a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkConnectRequest")
            .field("has_csv", &self.csv.is_some())
            .field("has_paste", &self.paste.is_some())
            .field("dry_run", &self.dry_run)
            .finish_non_exhaustive()
    }
}

impl Validate for BulkConnectRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let csv = self
            .csv
            .as_deref()
            .is_some_and(|text| !text.trim().is_empty());
        let paste = self
            .paste
            .as_deref()
            .is_some_and(|text| !text.trim().is_empty());
        match (csv, paste) {
            (false, false) => Err(DomainError::whole_request(
                "required",
                "Send either `csv` or `paste`.",
            )),
            (true, true) => Err(DomainError::whole_request(
                "conflicting_parameters",
                "Send either `csv` or `paste`, not both: two sources would make the line \
                 numbers in the per-row report ambiguous.",
            )),
            _ => Ok(()),
        }
    }
}

/// What happened to one row.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkRowOutcomeView {
    /// The 1-based line in the input, so a spreadsheet round trip fixes only
    /// the rows that need fixing.
    pub line: usize,
    /// The address. **Never the password.**
    pub email: String,
    /// `planned` | `connected` | `failed`.
    pub status: &'static str,
    /// The mailbox that was created, when one was.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// A stable failure code, so two hundred failures group by cause.
    pub error_code: Option<String>,
    /// Why this row failed, **by name**, in the words the service or the server
    /// used. A bulk import that says "17 of 200 failed" without saying which is
    /// the failure this product exists to replace.
    pub error_detail: Option<String>,
    /// The IMAP endpoint used or planned.
    pub imap: EndpointCandidateView,
    /// The SMTP endpoint used or planned.
    pub smtp: EndpointCandidateView,
    /// How the endpoints were arrived at: `operator` when the row or the
    /// defaults supplied them, `probe` when they were guessed conventionally.
    pub endpoint_source: &'static str,
    /// The probe queued for this mailbox, when one was.
    pub probe_job_id: Option<String>,
}

/// A row the parser refused before any connection was attempted.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkRejectedView {
    /// The 1-based line.
    pub line: usize,
    /// A stable code.
    pub code: &'static str,
    /// One line of explanation. **Never contains the row's text**, because the
    /// row's text contains a password.
    pub detail: String,
}

/// The per-row report.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkConnectResponse {
    /// Always `"bulk_connect_result"`.
    pub object: &'static str,
    /// Whether anything was written.
    pub dry_run: bool,
    /// Rows the parser accepted.
    pub parsed: usize,
    /// Rows that now have a mailbox.
    pub connected: usize,
    /// Rows the parser accepted but that could not be connected.
    pub failed: usize,
    /// Rows the parser refused.
    pub rejected_count: usize,
    /// Every accepted row's outcome, in input order.
    pub rows: Vec<BulkRowOutcomeView>,
    /// Every refused row, in input order.
    pub rejected: Vec<BulkRejectedView>,
    /// Probes queued. Each connected mailbox gets one; nothing reaches `active`
    /// until its probe has said so.
    pub probes_queued: usize,
    /// The ceiling applied to `daily_limit` on bulk entry.
    pub daily_limit_cap: i32,
    /// What this response does and does not claim.
    pub stated_limit: &'static str,
}

/// Resolve one parsed row's endpoints against the defaults and the fallback.
///
/// Returns the pair and the method that produced it, so a guessed row is
/// rendered as a guess rather than as a fact.
fn endpoints_for_row(
    row: &bulk::Row,
    defaults: &BulkConnectDefaults,
    domain: &str,
) -> (EndpointCandidateView, EndpointCandidateView, &'static str) {
    let fallback = discovery::conventional(domain);
    let imap_host = row
        .imap_host
        .clone()
        .or_else(|| defaults.imap_host.clone())
        .unwrap_or_else(|| fallback.imap_host.clone());
    let smtp_host = row
        .smtp_host
        .clone()
        .or_else(|| defaults.smtp_host.clone())
        .unwrap_or_else(|| fallback.smtp_host.clone());
    let supplied = row.imap_host.is_some()
        || row.smtp_host.is_some()
        || defaults.imap_host.is_some()
        || defaults.smtp_host.is_some();
    let imap_port = row
        .imap_port
        .or(defaults.imap_port)
        .unwrap_or(fallback.imap_port);
    let smtp_port = row
        .smtp_port
        .or(defaults.smtp_port)
        .unwrap_or(fallback.smtp_port);
    (
        EndpointCandidateView {
            host: imap_host.trim().to_lowercase(),
            port: imap_port,
            security: discovery::security_for_port(imap_port),
        },
        EndpointCandidateView {
            host: smtp_host.trim().to_lowercase(),
            port: smtp_port,
            security: discovery::security_for_port(smtp_port),
        },
        if supplied {
            discovery::Method::Operator.as_str()
        } else {
            discovery::Method::Probe.as_str()
        },
    )
}

/// The sentence every bulk report carries.
const BULK_STATED_LIMIT: &str = "Every connected mailbox is in `setup_pending` with a probe queued. Connected here \
     means the row was stored and its credential sealed — not that the server accepted \
     the password. Read each mailbox's connection test for that.";

/// Connect many mailboxes from a paste or a CSV.
///
/// **Per-row outcomes, never a single count.** Which rows connected, which
/// failed, and why each one failed, by name — that is the whole point of the
/// endpoint, and the reason the response is a list rather than a number.
///
/// Connecting is synchronous because it is a database write per row and the
/// operator needs to know immediately which rows landed. Probing is not: each
/// connected mailbox gets a queued `mailbox.probe`, bounded per process, so a
/// two-hundred-row import does not open two hundred sockets at once and get the
/// operator's egress address throttled.
#[utoipa::path(
    post,
    path = "/mailboxes/bulk_connect",
    tag = "mailboxes",
    request_body = BulkConnectRequest,
    responses(
        (status = 200, description = "The dry-run plan, per row", body = BulkConnectResponse),
        (status = 202, description = "Rows connected, probes queued", body = BulkConnectResponse),
        (status = 403, description = "Your role or key may not connect a mailbox"),
        (status = 422, description = "Neither `csv` nor `paste`, or both"),
        (status = 503, description = "No master key is loaded, so no credential can be stored"),
    ),
)]
async fn bulk_connect_mailboxes(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<BulkConnectRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;
    let created_by = acting_person(scoped.principal());
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let response = bulk_connect(&ctx, &scope, workspace, &body, created_by).await?;
        let status = if response.dry_run {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        };
        let body = serde_json::to_value(response)
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
        Ok((status, body))
    })
    .await
}

/// The body of `POST /mailboxes/bulk_connect`.
#[allow(
    clippy::too_many_lines,
    reason = "one linear pass over the rows with the per-row outcome recorded at each \
              exit; splitting it would scatter the outcome list this function exists to \
              produce and make it possible for an exit to forget to record one"
)]
async fn bulk_connect(
    ctx: &tp_app::AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    body: &BulkConnectRequest,
    created_by: Option<UserId>,
) -> Result<BulkConnectResponse, ApiError> {
    if !body.dry_run && ctx.keyring().is_none() {
        return Err(ApiError::with_detail(
            ErrorCode::ServiceUnavailable,
            "this instance has no master key loaded, so mailbox passwords cannot be \
             encrypted at rest. Nothing was created. Set TP_MASTER_KEY and try again.",
        ));
    }

    let parsed = match (body.csv.as_deref(), body.paste.as_deref()) {
        (Some(text), _) if !text.trim().is_empty() => bulk::parse_csv(text),
        (_, Some(text)) => bulk::parse_pasted(text),
        _ => bulk::Parsed::default(),
    };

    let mut rows = Vec::with_capacity(parsed.rows.len());
    let mut connected = 0_usize;
    let mut failed = 0_usize;
    let mut probes = 0_usize;
    let service = MailboxService::new(ctx.clone());
    let now = ctx.now();

    for row in &parsed.rows {
        let domain = row
            .email
            .split_once('@')
            .map_or_else(String::new, |(_, domain)| domain.to_owned());
        let (imap, smtp, source) = endpoints_for_row(row, &body.defaults, &domain);

        if body.dry_run {
            rows.push(BulkRowOutcomeView {
                line: row.line,
                email: row.email.clone(),
                status: "planned",
                mailbox_id: None,
                error_code: None,
                error_detail: None,
                imap,
                smtp,
                endpoint_source: source,
                probe_job_id: None,
            });
            continue;
        }

        // The parser guarantees an IMAP password on every accepted row, and
        // falls the SMTP one back to it. The `else` is not dead defensiveness:
        // it is the only place that could turn a parser change into a mailbox
        // stored with an empty password, which would authenticate nowhere and
        // blame the operator's credentials for our bug.
        let Some(imap_password) = row.imap_password.clone() else {
            failed = failed.saturating_add(1);
            rows.push(BulkRowOutcomeView {
                line: row.line,
                email: row.email.clone(),
                status: "failed",
                mailbox_id: None,
                error_code: Some("missing_password".to_owned()),
                error_detail: Some(
                    "No IMAP password on this row, and no shared `password` column.".to_owned(),
                ),
                imap,
                smtp,
                endpoint_source: source,
                probe_job_id: None,
            });
            continue;
        };
        let smtp_password = row
            .smtp_password
            .clone()
            .unwrap_or_else(|| imap_password.clone());

        let mut tags = body.defaults.tags.clone();
        tags.extend(row.tags.iter().cloned());
        let connect = ConnectRequest {
            email: row.email.clone(),
            domain_id: None,
            sender_first_name: row.first_name.clone(),
            sender_last_name: row.last_name.clone(),
            imap_host: imap.host.clone(),
            imap_port: imap.port,
            imap_security: imap.security.to_owned(),
            imap_username: None,
            imap_password: imap_password.clone(),
            smtp_host: smtp.host.clone(),
            smtp_port: smtp.port,
            smtp_security: smtp.security.to_owned(),
            smtp_username: None,
            smtp_password: smtp_password.clone(),
            allow_insecure: body.defaults.allow_insecure,
            daily_campaign_limit: row
                .daily_limit
                .map(|limit| limit.min(bulk::BULK_DAILY_LIMIT_CAP)),
            tags,
            discovery_method: Some(if source == discovery::Method::Operator.as_str() {
                discovery::Method::Operator
            } else {
                discovery::Method::Probe
            }),
        };

        let created = match service
            .connect_imap(scope, workspace, &connect, created_by)
            .await
        {
            Ok(created) => created,
            Err(error) => {
                failed = failed.saturating_add(1);
                rows.push(BulkRowOutcomeView {
                    line: row.line,
                    email: row.email.clone(),
                    status: "failed",
                    mailbox_id: None,
                    error_code: Some(
                        error
                            .field_errors()
                            .first()
                            .map_or("validation_failed", |field| field.code)
                            .to_owned(),
                    ),
                    error_detail: Some(error.to_string()),
                    imap,
                    smtp,
                    endpoint_source: source,
                    probe_job_id: None,
                });
                continue;
            }
        };

        if let Err(failure) = seal_and_store_credentials(
            ctx,
            scope,
            workspace,
            created.id,
            &imap_password,
            &smtp_password,
            created_by,
        )
        .await
        {
            let _ = service.delete(scope, workspace, created.id, true).await;
            failed = failed.saturating_add(1);
            rows.push(BulkRowOutcomeView {
                line: row.line,
                email: row.email.clone(),
                status: "failed",
                mailbox_id: None,
                error_code: Some(failure.code.to_owned()),
                error_detail: Some(failure.detail),
                imap,
                smtp,
                endpoint_source: source,
                probe_job_id: None,
            });
            continue;
        }

        let probe_job = queue_probe(ctx, scope, workspace, created.id, created_by, now).await;
        if probe_job.is_some() {
            probes = probes.saturating_add(1);
        }
        connected = connected.saturating_add(1);
        rows.push(BulkRowOutcomeView {
            line: row.line,
            email: row.email.clone(),
            status: "connected",
            mailbox_id: Some(created.id),
            error_code: None,
            error_detail: None,
            imap,
            smtp,
            endpoint_source: source,
            probe_job_id: probe_job,
        });
    }

    Ok(BulkConnectResponse {
        object: "bulk_connect_result",
        dry_run: body.dry_run,
        parsed: parsed.rows.len(),
        connected,
        failed,
        rejected_count: parsed.rejected.len(),
        rows,
        rejected: parsed
            .rejected
            .iter()
            .map(|rejected| BulkRejectedView {
                line: rejected.line,
                code: rejected.code,
                detail: rejected.detail.clone(),
            })
            .collect(),
        probes_queued: probes,
        daily_limit_cap: bulk::BULK_DAILY_LIMIT_CAP,
        stated_limit: BULK_STATED_LIMIT,
    })
}

/// Queue one mailbox's connection probe, returning the job id when it landed.
///
/// A failure to queue is reported as no job rather than as a connection
/// failure: the row is real and the operator can re-probe it from the mailbox
/// itself.
async fn queue_probe(
    ctx: &tp_app::AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    requested_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Option<String> {
    if ctx.config().egress.offline_mode {
        return None;
    }
    let mut job = Enqueue::new("mailbox.probe", now)
        .for_workspace(workspace)
        .locked_on(format!("mailbox:{mailbox}"))
        .deduped_on(format!("mailbox.probe:{mailbox}:bulk_import"))
        .with_payload(serde_json::json!({
            "mailbox_id": mailbox,
            "kind": "bulk_import",
            "probe_send": false,
        }));
    if let Some(user) = requested_by {
        job = job.by_user(user);
    }
    let mut conn = scope.acquire(ctx.pool()).await.ok()?;
    let enqueued = enqueue_job(&mut *conn, &job).await.ok()?;
    let _ =
        tp_db::queue::notify::wake(&mut *conn, "mailbox.probe", enqueued.inserted, now, now).await;
    Some(enqueued.id.to_string())
}

/// The CSV an operator fills in.
///
/// Header plus one illustrative row, because a bare header leaves the operator
/// guessing at the tag separator and the security spelling.
const BULK_TEMPLATE: &str = concat!(
    "email,password,imap_host,imap_port,imap_password,smtp_host,smtp_port,smtp_password,",
    "first_name,last_name,daily_limit,tags\n",
    "ana@example.com,REPLACE_WITH_PASSWORD,imap.example.com,993,,smtp.example.com,587,,",
    "Ana,Rocha,50,client-acme|gsuite\n",
);

/// Download the bulk-connect CSV template.
///
/// `imap_host` and the ports may be left blank: a blank is filled from the
/// discovery table when the domain is recognised, and from the conventional
/// `mail.<domain>` pair when it is not — reported per row as a guess.
#[utoipa::path(
    get,
    path = "/mailboxes/bulk_connect/template",
    tag = "mailboxes",
    responses((status = 200, description = "The template", content_type = "text/csv")),
)]
async fn bulk_connect_template(scoped: Scoped) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    Ok((
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8".to_owned(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"outhey-mailboxes.csv\"".to_owned(),
            ),
        ],
        BULK_TEMPLATE,
    )
        .into_response())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod connect_tests {
    use super::*;
    use tp_app::services::identity::{ApiKeyPrincipal, SessionPrincipal};

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(SessionPrincipal {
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
        Principal::ApiKey(Box::new(ApiKeyPrincipal {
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
    fn a_key_attributes_no_person_to_a_pause_a_retire_or_an_alias() {
        // The two accessors answer different questions and this pins the
        // difference. `Principal::user_id()` names the key's *minter* — right
        // for the audit log, which records the credential and who owns it —
        // while `acting_person` answers "was a human at the keyboard", which is
        // what `mailbox_status_transition.actor_user_id` and
        // `mailbox_alias.created_by` claim. Routing pause/resume/retire/alias
        // through `user_id()` recorded the minter as having paused a mailbox
        // months after they may have left.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right to be"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so the person column stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually acted"
        );
    }

    #[test]
    fn a_key_with_no_minter_is_no_more_a_person_than_one_with_a_minter() {
        // An instance-provisioned key has `created_by_user_id: None`, so
        // `user_id()` already returns `None` for it. The bug only shows on keys
        // that *do* name a minter, which is why the case above carries one.
        assert_eq!(acting_person(&api_key_principal(None)), None);
    }

    fn parsed_row(email: &str) -> bulk::Row {
        bulk::Row {
            email: email.to_owned(),
            imap_password: Some("secret".to_owned()),
            smtp_password: None,
            imap_host: None,
            imap_port: None,
            smtp_host: None,
            smtp_port: None,
            first_name: None,
            last_name: None,
            daily_limit: None,
            tags: Vec::new(),
            line: 2,
        }
    }

    #[test]
    fn a_guessed_endpoint_is_labelled_as_a_guess() {
        let row = parsed_row("ana@acme.example");
        let (imap, smtp, source) =
            endpoints_for_row(&row, &BulkConnectDefaults::default(), "acme.example");
        assert_eq!(imap.host, "mail.acme.example");
        assert_eq!(smtp.host, "mail.acme.example");
        assert_eq!(
            source,
            discovery::Method::Probe.as_str(),
            "a conventional fallback must never be reported as operator-supplied"
        );
    }

    #[test]
    fn an_operator_supplied_endpoint_is_labelled_as_one() {
        let mut row = parsed_row("ana@acme.example");
        row.imap_host = Some("imap.acme.example".to_owned());
        row.imap_port = Some(143);
        let (imap, _, source) =
            endpoints_for_row(&row, &BulkConnectDefaults::default(), "acme.example");
        assert_eq!(imap.host, "imap.acme.example");
        assert_eq!(imap.security, "starttls", "143 is the STARTTLS port");
        assert_eq!(source, discovery::Method::Operator.as_str());
    }

    #[test]
    fn defaults_fill_a_blank_column_and_count_as_operator_supplied() {
        let row = parsed_row("ana@acme.example");
        let defaults = BulkConnectDefaults {
            imap_host: Some("imap.provider.example".to_owned()),
            smtp_host: Some("smtp.provider.example".to_owned()),
            ..BulkConnectDefaults::default()
        };
        let (imap, smtp, source) = endpoints_for_row(&row, &defaults, "acme.example");
        assert_eq!(imap.host, "imap.provider.example");
        assert_eq!(smtp.host, "smtp.provider.example");
        assert_eq!(source, discovery::Method::Operator.as_str());
    }

    #[test]
    fn two_methods_agreeing_is_one_candidate_not_two() {
        let mut candidates = Vec::new();
        push_candidate(&mut candidates, discovery::conventional("acme.example"));
        push_candidate(&mut candidates, discovery::conventional("acme.example"));
        assert_eq!(
            candidates.len(),
            1,
            "corroboration is not a second thing to try"
        );
    }

    #[test]
    fn a_recognised_mx_outranks_the_conventional_guess() {
        let mut candidates = Vec::new();
        let google = discovery::from_mx("aspmx.l.google.com").expect("the table knows Google");
        push_candidate(&mut candidates, google);
        push_candidate(&mut candidates, discovery::conventional("acme.example"));
        assert_eq!(candidates[0].source, discovery::Method::MxTable.as_str());
        assert_eq!(candidates[0].esp, Some("google"));
        assert_eq!(candidates[1].source, discovery::Method::Probe.as_str());
    }

    #[test]
    fn a_stage_that_did_not_run_is_never_reported_as_passing() {
        let row = repo::ProbeStageRow {
            id: repo::MailboxProbeStageId::new(),
            probe_id: repo::MailboxProbeId::new(),
            stage_no: 4,
            stage_key: "imap_auth".to_owned(),
            ok: false,
            latency_ms: None,
            server_response: None,
            error_code: Some("credential_decryption_unavailable".to_owned()),
            detail: serde_json::json!({ "ran": false, "reason": "credential_decryption_unavailable" }),
        };
        let view = ProbeStageView::new(&row);
        assert!(!view.ran);
        assert!(!view.ok);
        assert_eq!(
            view.failure_meaning, None,
            "a stage that did not run has no failure to explain"
        );
    }

    #[test]
    fn a_failed_stage_carries_the_registry_meaning_and_the_enhanced_code() {
        let row = repo::ProbeStageRow {
            id: repo::MailboxProbeStageId::new(),
            probe_id: repo::MailboxProbeId::new(),
            stage_no: 6,
            stage_key: "smtp_auth".to_owned(),
            ok: false,
            latency_ms: Some(41),
            server_response: Some(
                "535 5.7.8 Username and Password not accepted. Learn more at ...".to_owned(),
            ),
            error_code: Some("smtp_auth_failed".to_owned()),
            detail: serde_json::json!({}),
        };
        let view = ProbeStageView::new(&row);
        assert!(view.ran);
        assert_eq!(view.enhanced_status.as_deref(), Some("5.7.8"));
        assert_eq!(
            view.enhanced_status_meaning, None,
            "5.7.8 is not in the registry; an unregistered code gets no invented gloss"
        );
        assert_eq!(
            view.failure_meaning,
            Some(repo::ProbeStage::SmtpAuth.failure_meaning())
        );
        assert!(
            view.server_response
                .as_deref()
                .is_some_and(|line| line.contains("535")),
            "the server's own words are the point"
        );
    }

    #[test]
    fn a_registered_enhanced_code_travels_with_its_meaning() {
        let row = repo::ProbeStageRow {
            id: repo::MailboxProbeStageId::new(),
            probe_id: repo::MailboxProbeId::new(),
            stage_no: 6,
            stage_key: "smtp_auth".to_owned(),
            ok: false,
            latency_ms: None,
            server_response: Some("550 5.7.1 delivery not authorized".to_owned()),
            error_code: Some("smtp_auth_failed".to_owned()),
            detail: serde_json::json!({}),
        };
        let view = ProbeStageView::new(&row);
        assert_eq!(view.enhanced_status.as_deref(), Some("5.7.1"));
        assert_eq!(
            view.enhanced_status_meaning,
            Some("delivery not authorized, message refused"),
            "a registered code's meaning is what turns a number into a fix"
        );
    }

    #[test]
    fn the_serialised_views_never_carry_a_password_field() {
        let test = ConnectionTestView::new(None, &[], None);
        let json = serde_json::to_string(&test).expect("serialises");
        for forbidden in ["password", "secret", "ciphertext", "token"] {
            assert!(
                !json.contains(forbidden),
                "`{forbidden}` must not appear in a connection test"
            );
        }
    }

    #[test]
    fn a_connect_request_debug_prints_no_password() {
        let request = ConnectImapRequest {
            email: "ana@acme.example".to_owned(),
            sender_first_name: None,
            sender_last_name: None,
            domain_id: None,
            imap: EndpointRequest {
                host: "imap.acme.example".to_owned(),
                port: 993,
                security: "tls".to_owned(),
                username: None,
                password: Some("hunter2-do-not-print".to_owned()),
            },
            smtp: EndpointRequest {
                host: "smtp.acme.example".to_owned(),
                port: 587,
                security: "starttls".to_owned(),
                username: None,
                password: Some("hunter2-do-not-print".to_owned()),
            },
            use_same_password: false,
            allow_insecure: false,
            daily_campaign_limit: None,
            tags: Vec::new(),
            skip_test: false,
        };
        let printed = format!("{request:?}");
        assert!(
            !printed.contains("hunter2"),
            "a Debug that prints a credential is a credential in every log line"
        );
    }

    #[test]
    fn use_same_password_is_the_only_way_to_omit_the_smtp_password() {
        let mut request = ConnectImapRequest {
            email: "ana@acme.example".to_owned(),
            sender_first_name: None,
            sender_last_name: None,
            domain_id: None,
            imap: EndpointRequest {
                host: "imap.acme.example".to_owned(),
                port: 993,
                security: "tls".to_owned(),
                username: None,
                password: Some("pw".to_owned()),
            },
            smtp: EndpointRequest {
                host: "smtp.acme.example".to_owned(),
                port: 587,
                security: "starttls".to_owned(),
                username: None,
                password: None,
            },
            use_same_password: false,
            allow_insecure: false,
            daily_campaign_limit: None,
            tags: Vec::new(),
            skip_test: false,
        };
        assert!(
            request.passwords().is_err(),
            "a blank SMTP password must be refused, not sent to a server as an empty string"
        );
        request.use_same_password = true;
        let (imap, smtp) = request.passwords().expect("the IMAP password is reused");
        assert_eq!(imap, "pw");
        assert_eq!(smtp, "pw");
    }

    #[test]
    fn bulk_connect_refuses_two_sources_and_no_source() {
        let empty = BulkConnectRequest {
            csv: None,
            paste: None,
            defaults: BulkConnectDefaults::default(),
            dry_run: false,
        };
        assert!(empty.validate().is_err());
        let both = BulkConnectRequest {
            csv: Some("email,password\na@b.example,pw\n".to_owned()),
            paste: Some("a@b.example:pw".to_owned()),
            defaults: BulkConnectDefaults::default(),
            dry_run: false,
        };
        assert!(
            both.validate().is_err(),
            "two sources make the per-row line numbers ambiguous"
        );
    }

    #[test]
    fn the_bulk_template_matches_the_columns_the_parser_reads() {
        let header = BULK_TEMPLATE.lines().next().expect("a header row");
        for column in [
            "email",
            "password",
            "imap_host",
            "imap_port",
            "smtp_host",
            "smtp_port",
            "first_name",
            "last_name",
            "daily_limit",
            "tags",
        ] {
            assert!(
                header.split(',').any(|cell| cell == column),
                "the template is missing the `{column}` column the parser reads"
            );
        }
    }

    #[test]
    fn map_connect_error_gives_a_duplicate_address_its_own_status() {
        let error = DomainError::whole_request("mailbox_exists", "already connected");
        assert_eq!(map_connect_error(error).code(), ErrorCode::MailboxExists);
        let error = DomainError::whole_request("quota_exceeded", "no room");
        assert_eq!(map_connect_error(error).code(), ErrorCode::QuotaExceeded);
    }
}
