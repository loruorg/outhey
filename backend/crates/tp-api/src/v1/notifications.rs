//! `notifications` endpoints: the in-app feed, per-user routing policy,
//! workspace channels, and the delivery log.
//!
//! # Nothing here fabricates a delivery
//!
//! Every row this surface returns is one the notification path actually wrote,
//! with the status it actually reached. `suppressed_quiet_hours` means "held,
//! and the digest tick owes it to you"; `failed` carries the transport's own
//! error. There is no synthesised "delivered" and no row that appears because a
//! notification *should* have gone out.
//!
//! # A channel URL is attacker-supplied
//!
//! `POST` and `PATCH` run a webhook channel's URL through the egress guard
//! before storing it, and every delivery runs it through the guard again. The
//! write-time check is a courtesy that turns a silent never-fires into a `422`;
//! the enforcement is at delivery.
//!
//! # The signing secret is write-only
//!
//! A channel credential goes in on create or patch and never comes back out.
//! Reads answer `has_credential: true`. There is no endpoint that decrypts it
//! on request — one would make the database a place secrets can be read from.
//!
//! # What is not here, and why
//!
//! `design-api.md` §4.26 lists `POST /notifications/{id}/read` and
//! `/notifications/read_all`. **They are not implemented**:
//! `notification_delivery` has no read-state column, and there is no honest way
//! to store "this person has seen it" in the columns the table has. Marking
//! `delivered_at` would overload a field that means something else and would
//! corrupt the digest's own bookkeeping. The endpoints wait for a migration
//! rather than shipping a `204` that changes nothing.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, NaiveTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::notification::{
    DELIVERABLE_KINDS, EffectivePolicy, NotificationError, NotificationService, Severity,
};
use tp_db::repo::notification as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::{IncidentId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The only sort these lists offer. Both are newest-first logs.
const SORT_CREATED: &str = "created_at";

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_notifications))
        .routes(routes!(get_policy, patch_policy))
        .routes(routes!(list_channels, create_channel))
        .routes(routes!(get_channel, patch_channel, delete_channel))
        .routes(routes!(test_channel))
        .routes(routes!(list_deliveries))
        .routes(routes!(get_delivery))
}

/// Map a service error onto the problem catalogue.
pub fn map_error(error: NotificationError) -> ApiError {
    match error {
        NotificationError::NotFound => ApiError::new(ErrorCode::NotFound),
        NotificationError::Domain(error) => ApiError::from(error),
        NotificationError::Db(error) => ApiError::from(error),
        NotificationError::Blocked(denial) => {
            ApiError::validation(vec![tp_domain::error::FieldError::new(
                "/config/url",
                "egress_blocked",
                denial.to_string(),
            )])
        }
        NotificationError::UnimplementedKind { kind } => ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            format!(
                "`{kind}` notification channels have no transport in this build. Deliverable \
                 kinds: {}.",
                DELIVERABLE_KINDS.join(", ")
            ),
        ),
        NotificationError::NoMailTransport => ApiError::with_detail(
            ErrorCode::ProviderNotConfigured,
            "this instance has no transactional SMTP configured, so notification email cannot be \
             sent. Set TP_SMTP_HOST and TP_MAIL_FROM.",
        ),
        NotificationError::Conflict(detail) => {
            ApiError::with_detail(ErrorCode::InvalidStateTransition, detail)
        }
    }
}

// ── Views ───────────────────────────────────────────────────────────────────

/// One row of the delivery log, as the API renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeliveryView {
    /// Always `"notification_delivery"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The channel that carried it, when a configured channel did.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub channel_id: Option<Uuid>,
    /// The person it was addressed to.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub user_id: Option<Uuid>,
    /// The incident behind it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub incident_id: Option<Uuid>,
    /// `in_app`, `email`, `webhook` or `digest`.
    pub kind: String,
    /// The one-line summary.
    pub subject: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// What actually happened: `sent`, `failed`, `queued`,
    /// `suppressed_quiet_hours`, `suppressed_digest` or
    /// `suppressed_duplicate`.
    pub status: String,
    /// Whether a digest still owes this one to its recipient.
    ///
    /// True exactly when the row was held and nothing has carried it yet. It is
    /// derived from `(status, delivered_at)` rather than stored, so it cannot
    /// disagree with them.
    pub awaiting_digest: bool,
    /// When the decision was taken.
    pub attempted_at: DateTime<Utc>,
    /// When it reached the recipient. On a held row, when a digest carried it.
    pub delivered_at: Option<DateTime<Utc>>,
    /// The failure, structured. `null` on success.
    #[schema(value_type = Option<Object>)]
    pub error: Option<serde_json::Value>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

impl From<repo::NotificationDeliveryRow> for DeliveryView {
    fn from(row: repo::NotificationDeliveryRow) -> Self {
        let held = matches!(
            row.status.as_str(),
            "suppressed_quiet_hours" | "suppressed_digest"
        );
        Self {
            object: "notification_delivery",
            id: row.id,
            channel_id: row.channel_id,
            user_id: row.user_id,
            incident_id: row.incident_id,
            kind: row.kind,
            subject: row.subject,
            severity: row.severity,
            awaiting_digest: held && row.delivered_at.is_none(),
            status: row.status,
            attempted_at: row.attempted_at,
            delivered_at: row.delivered_at,
            error: row.error,
            created_at: row.created_at,
        }
    }
}

/// The `notification_channel` object. Never a credential.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ChannelView {
    /// Always `"notification_channel"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// `null` for an instance-level channel the operator configured. Those are
    /// visible here and are **not** editable through a workspace.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub workspace_id: Option<Uuid>,
    /// `email` or `webhook`.
    pub kind: String,
    /// Operator-facing name.
    pub name: String,
    /// Whether deliveries are attempted.
    pub enabled: bool,
    /// The weakest severity this channel accepts.
    pub min_severity: String,
    /// Non-secret configuration — **`null` for an instance-level channel**.
    ///
    /// "Non-secret" holds only inside a workspace. An instance-level channel is
    /// the operator's, and its `config` is the operator's too: a Slack or Teams
    /// incoming-webhook URL *is* a bearer credential, and an `email` channel's
    /// `to` list is the operator's own address book. Both were readable by any
    /// member holding `workspace_read` — which every role including **viewer**
    /// holds — so the instance's ops webhook could be lifted out of a tenant's
    /// own settings screen and posted to for as long as it lived.
    ///
    /// The row is still listed, because "this instance routes criticals
    /// somewhere you cannot edit" is a fact a tenant should know. What it
    /// routes *to* is not theirs to read.
    #[schema(value_type = Option<Object>)]
    pub config: Option<serde_json::Value>,
    /// Whether a signing secret is stored. The secret itself is never returned.
    pub has_credential: bool,
    /// Last successful delivery.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Last failure.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Consecutive failures. Any success resets it.
    pub consecutive_failures: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last edited.
    pub updated_at: DateTime<Utc>,
}

impl From<repo::NotificationChannelRow> for ChannelView {
    fn from(row: repo::NotificationChannelRow) -> Self {
        Self {
            object: "notification_channel",
            id: row.id,
            workspace_id: row.workspace_id,
            kind: row.kind,
            name: row.name,
            enabled: row.enabled,
            min_severity: row.min_severity,
            // Withheld on the instance-level rows rather than filtered at the
            // query, so there is one place the decision is made and a new list
            // endpoint cannot forget it.
            config: row.workspace_id.map(|_| row.config),
            has_credential: row.has_credential,
            last_success_at: row.last_success_at,
            last_failure_at: row.last_failure_at,
            consecutive_failures: row.consecutive_failures,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// One person's resolved routing for this workspace.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyView {
    /// Always `"notification_policy"`.
    pub object: &'static str,
    /// Whose.
    #[schema(value_type = String, format = Uuid)]
    pub user_id: UserId,
    /// The weakest severity that reaches this person.
    pub min_severity: String,
    /// Start of the nightly hold, `HH:MM:SS` in `quiet_hours_tz`.
    pub quiet_hours_start: Option<NaiveTime>,
    /// End of it.
    pub quiet_hours_end: Option<NaiveTime>,
    /// The IANA zone the window is read in.
    pub quiet_hours_tz: String,
    /// `off`, `hourly` or `daily`.
    pub digest_cadence: String,
    /// When a daily digest goes out, in `quiet_hours_tz`.
    pub digest_send_at: NaiveTime,
    /// Which channel kinds this person accepts.
    pub channels_enabled: Vec<String>,
    /// Which stored setting answered: `workspace_policy`,
    /// `account_preference` or `default`.
    ///
    /// Quiet hours live in two tables. `notification_policy` is the home and
    /// `user_notification_preference` defers to it; this field says which one
    /// produced the values above, so a settings screen never shows an inherited
    /// value as if it were set here.
    pub source: String,
    /// Whether `critical` ignores the window. Always `true`, and returned
    /// rather than assumed: it is a policy decision a reader should not have to
    /// discover from a migration comment.
    pub critical_ignores_quiet_hours: bool,
}

impl From<EffectivePolicy> for PolicyView {
    fn from(policy: EffectivePolicy) -> Self {
        let (start, end) = policy
            .quiet_hours
            .map_or((None, None), |(start, end)| (Some(start), Some(end)));
        Self {
            object: "notification_policy",
            user_id: policy.user_id,
            min_severity: policy.min_severity.as_str().to_owned(),
            quiet_hours_start: start,
            quiet_hours_end: end,
            quiet_hours_tz: policy.timezone.name().to_owned(),
            digest_cadence: policy.cadence.as_str().to_owned(),
            digest_send_at: policy.digest_send_at,
            channels_enabled: policy.channels,
            source: policy.source.as_str().to_owned(),
            critical_ignores_quiet_hours: true,
        }
    }
}

// ── The in-app feed ─────────────────────────────────────────────────────────

/// Filters for `GET /notifications`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct FeedQuery {
    /// Only the ones a digest still owes. `unread` is **not** supported — see
    /// the module documentation for why.
    pub awaiting_digest: Option<bool>,
}

/// The caller's own in-app notifications, newest first.
///
/// Scoped to the authenticated user: `GET /notifications` is "what was I told",
/// not "what was anybody told". The workspace-wide view is
/// `GET /notification_deliveries`, which needs `workspace_read`.
#[utoipa::path(
    get,
    path = "/notifications",
    tag = "notifications",
    params(FeedQuery),
    responses(
        (status = 200, description = "A page of in-app notifications"),
    ),
)]
async fn list_notifications(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<FeedQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<DeliveryView>>, ApiError> {
    // The feed belongs to a person, exactly as the policy does — so it goes
    // through the same guard. `404` rather than `403`: there is nothing here for
    // this credential, not a permission it lacks.
    //
    // This used to ask `Principal::user_id()`, which returns an API key's
    // *creator*. The `else` arm therefore fired only for instance-provisioned
    // keys, and every key a user had minted was served that user's own feed.
    // The comment here already said "an API key is not a person and has no
    // feed"; only the check disagreed with it.
    let user = require_person(scoped.principal())?;
    let awaiting = query.awaiting_digest.unwrap_or(false);
    let fingerprint = filter_fingerprint(&[
        ("user_id", user.to_string().as_str()),
        ("awaiting_digest", if awaiting { "1" } else { "0" }),
    ]);
    let sort = pagination.sort_key(&[SORT_CREATED], SORT_CREATED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let rows = NotificationService::new(state.ctx.clone())
        .deliveries(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &repo::DeliveryFilter {
                kind: Some("in_app".to_owned()),
                user_id: Some(user),
                ..repo::DeliveryFilter::default()
            },
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<DeliveryView> = rows
        .into_iter()
        .map(DeliveryView::from)
        .filter(|view| !awaiting || view.awaiting_digest)
        .collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_CREATED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id),
    )?))
}

// ── Policy ──────────────────────────────────────────────────────────────────

/// Read the caller's routing for this workspace.
#[utoipa::path(
    get,
    path = "/notification_policy",
    tag = "notifications",
    responses(
        (status = 200, description = "The resolved policy", body = PolicyView),
        (status = 404, description = "The caller is not a member, or is not a person"),
    ),
)]
async fn get_policy(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<PolicyView>, ApiError> {
    let user = require_person(scoped.principal())?;
    let policy = NotificationService::new(state.ctx.clone())
        .policy(&scoped.tenant.scope, scoped.tenant.workspace_id, user)
        .await
        .map_err(map_error)?;
    Ok(Json(policy.into()))
}

/// `PATCH /notification_policy`.
///
/// Every field is optional. A patch that names nothing is a no-op rather than a
/// reset to defaults — the opposite convention silently un-configures a
/// workspace whenever a client sends an empty body.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchPolicyRequest {
    /// `info`, `warning` or `critical`.
    pub min_severity: Option<String>,
    /// Start of the nightly hold. Both ends move together.
    pub quiet_hours_start: Option<NaiveTime>,
    /// End of it.
    pub quiet_hours_end: Option<NaiveTime>,
    /// Send `true` to clear the window. Distinct from omitting the two times,
    /// which leaves them alone.
    pub clear_quiet_hours: Option<bool>,
    /// An IANA zone. Checked here, because `text` in the schema will take
    /// anything and a zone nobody can parse means quiet hours silently stop
    /// applying.
    pub quiet_hours_tz: Option<String>,
    /// `off`, `hourly` or `daily`.
    pub digest_cadence: Option<String>,
    /// When a daily digest goes out.
    pub digest_send_at: Option<NaiveTime>,
    /// Which channel kinds to use.
    pub channels_enabled: Option<Vec<String>>,
}

impl Validate for PatchPolicyRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        let named = self.quiet_hours_start.is_some() || self.quiet_hours_end.is_some();
        if named && self.quiet_hours_start.is_none() {
            errors.field(
                "/quiet_hours_start",
                "required",
                "both ends of a quiet-hours window must be set together",
            );
        }
        if named && self.quiet_hours_end.is_none() {
            errors.field(
                "/quiet_hours_end",
                "required",
                "both ends of a quiet-hours window must be set together",
            );
        }
        if named && self.clear_quiet_hours == Some(true) {
            errors.field(
                "/clear_quiet_hours",
                "conflicting",
                "set a window or clear it, not both",
            );
        }
        errors.into_result()
    }
}

/// Update the caller's routing for this workspace.
///
/// This is the **home** for quiet hours.
/// `PATCH /users/me/notification_preferences` writes the instance-wide
/// fallback, which is read only when this workspace has no policy row.
#[utoipa::path(
    patch,
    path = "/notification_policy",
    tag = "notifications",
    request_body = PatchPolicyRequest,
    responses(
        (status = 200, description = "The resolved policy", body = PolicyView),
        (status = 422, description = "A bad timezone, cadence, severity or channel kind"),
    ),
)]
async fn patch_policy(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<PatchPolicyRequest>,
) -> Result<Json<PolicyView>, ApiError> {
    let user = require_person(scoped.principal())?;
    let quiet_hours = match (
        body.clear_quiet_hours,
        body.quiet_hours_start,
        body.quiet_hours_end,
    ) {
        (Some(true), _, _) => Some(None),
        (_, Some(start), Some(end)) => Some(Some((start, end))),
        _ => None,
    };
    let policy = NotificationService::new(state.ctx.clone())
        .set_policy(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            user,
            repo::PolicyPatch {
                min_severity: body.min_severity,
                quiet_hours,
                quiet_hours_tz: body.quiet_hours_tz,
                digest_cadence: body.digest_cadence,
                digest_send_at: body.digest_send_at,
                channels_enabled: body.channels_enabled,
            },
        )
        .await
        .map_err(map_error)?;
    Ok(Json(policy.into()))
}

// ── Channels ────────────────────────────────────────────────────────────────

/// A page of the workspace's channels, plus the instance-level ones.
#[utoipa::path(
    get,
    path = "/notification_channels",
    tag = "notifications",
    responses(
        (status = 200, description = "A page of channels"),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_channels(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
) -> Result<Json<ListResponse<ChannelView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)
        .map_err(map_auth_error)?;
    let fingerprint = filter_fingerprint(&[]);
    let sort = pagination.sort_key(&[SORT_CREATED], SORT_CREATED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let rows = NotificationService::new(state.ctx.clone())
        .list_channels(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;
    let views: Vec<ChannelView> = rows.into_iter().map(ChannelView::from).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_CREATED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id),
    )?))
}

/// `POST /notification_channels`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateChannelRequest {
    /// `email` or `webhook`. The schema allows four more kinds this build has
    /// no transport for; asking for one of those is a `501` naming it, not a
    /// row that stores fine and never fires.
    pub kind: String,
    /// 1–120 characters.
    pub name: String,
    /// Default `true`.
    pub enabled: Option<bool>,
    /// `info`, `warning` or `critical`. Default `warning`.
    pub min_severity: Option<String>,
    /// For `webhook`: `{"url": "https://…"}`. For `email`:
    /// `{"to": ["ops@example.com"]}`.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub config: serde_json::Value,
    /// An optional signing secret for a webhook channel. Stored encrypted and
    /// **never returned**.
    pub signing_secret: Option<String>,
}

impl Validate for CreateChannelRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        let length = self.name.trim().chars().count();
        if !(1..=120).contains(&length) {
            errors.field(
                "/name",
                "invalid_length",
                "a channel name is 1–120 characters",
            );
        }
        if let Some(severity) = self.min_severity.as_deref()
            && Severity::parse(severity).is_none()
        {
            errors.field(
                "/min_severity",
                "invalid_enum_value",
                "must be `info`, `warning` or `critical`",
            );
        }
        if self
            .signing_secret
            .as_ref()
            .is_some_and(|secret| secret.chars().count() < 16)
        {
            errors.field(
                "/signing_secret",
                "invalid_length",
                "a signing secret is at least 16 characters",
            );
        }
        errors.into_result()
    }
}

/// Create a channel.
#[utoipa::path(
    post,
    path = "/notification_channels",
    tag = "notifications",
    request_body = CreateChannelRequest,
    responses(
        (status = 201, description = "Created", body = ChannelView),
        (status = 409, description = "The `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A refused URL, a bad address list, or a bad field"),
        (status = 501, description = "A channel kind this build cannot deliver to"),
    ),
)]
async fn create_channel(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateChannelRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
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
            let row = NotificationService::new(ctx)
                .create_channel(
                    &scope,
                    workspace,
                    repo::NewChannel {
                        id: Uuid::now_v7(),
                        kind: body.kind,
                        name: body.name.trim().to_owned(),
                        enabled: body.enabled.unwrap_or(true),
                        min_severity: body
                            .min_severity
                            .unwrap_or_else(|| Severity::Warning.as_str().to_owned()),
                        config: body.config,
                        credential: body.signing_secret,
                    },
                )
                .await
                .map_err(map_error)?;
            serde_json::to_value(ChannelView::from(row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Read one channel. Never its credential.
#[utoipa::path(
    get,
    path = "/notification_channels/{id}",
    tag = "notifications",
    params(("id" = String, Path, description = "The channel id")),
    responses(
        (status = 200, description = "The channel", body = ChannelView),
        (status = 404, description = "No such channel here"),
    ),
)]
async fn get_channel(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<Uuid>,
) -> Result<Json<ChannelView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)
        .map_err(map_auth_error)?;
    let row = NotificationService::new(state.ctx.clone())
        .channel(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(row.into()))
}

/// `PATCH /notification_channels/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchChannelRequest {
    /// A new name.
    pub name: Option<String>,
    /// Arm or disarm.
    pub enabled: Option<bool>,
    /// A new severity floor.
    pub min_severity: Option<String>,
    /// A replacement configuration document. Re-validated against the egress
    /// guard for a webhook channel.
    #[schema(value_type = Option<Object>)]
    pub config: Option<serde_json::Value>,
    /// A replacement signing secret.
    pub signing_secret: Option<String>,
    /// Send `true` to remove the stored secret. Distinct from omitting
    /// `signing_secret`, which leaves it alone.
    pub clear_signing_secret: Option<bool>,
}

impl Validate for PatchChannelRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        if let Some(name) = self.name.as_deref() {
            let length = name.trim().chars().count();
            if !(1..=120).contains(&length) {
                errors.field(
                    "/name",
                    "invalid_length",
                    "a channel name is 1–120 characters",
                );
            }
        }
        if let Some(severity) = self.min_severity.as_deref()
            && Severity::parse(severity).is_none()
        {
            errors.field(
                "/min_severity",
                "invalid_enum_value",
                "must be `info`, `warning` or `critical`",
            );
        }
        if self.signing_secret.is_some() && self.clear_signing_secret == Some(true) {
            errors.field(
                "/clear_signing_secret",
                "conflicting",
                "set a secret or clear it, not both",
            );
        }
        errors.into_result()
    }
}

/// Update a channel's mutable half.
#[utoipa::path(
    patch,
    path = "/notification_channels/{id}",
    tag = "notifications",
    params(("id" = String, Path, description = "The channel id")),
    request_body = PatchChannelRequest,
    responses(
        (status = 200, description = "Updated", body = ChannelView),
        (status = 404, description = "No such channel here, or it is instance-level"),
        (status = 422, description = "A refused URL or a bad field"),
    ),
)]
async fn patch_channel(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    ValidJson(body): ValidJson<PatchChannelRequest>,
) -> Result<Json<ChannelView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let credential = match (body.signing_secret, body.clear_signing_secret) {
        (Some(secret), _) => Some(Some(secret)),
        (None, Some(true)) => Some(None),
        (None, _) => None,
    };
    let row = NotificationService::new(state.ctx.clone())
        .update_channel(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            repo::ChannelPatch {
                name: body.name.map(|name| name.trim().to_owned()),
                enabled: body.enabled,
                min_severity: body.min_severity,
                config: body.config,
                credential,
            },
        )
        .await
        .map_err(map_error)?;
    Ok(Json(row.into()))
}

/// Delete a channel.
#[utoipa::path(
    delete,
    path = "/notification_channels/{id}",
    tag = "notifications",
    params(("id" = String, Path, description = "The channel id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such channel here, or it is instance-level"),
    ),
)]
async fn delete_channel(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    NotificationService::new(state.ctx.clone())
        .delete_channel(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /notification_channels/{id}/test`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct TestChannelRequest {}

impl Validate for TestChannelRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Send a sample through the channel and report exactly what came back.
///
/// Recorded in the delivery log alongside real attempts, so there is one place
/// to look for "did my channel answer" rather than two that can disagree.
#[utoipa::path(
    post,
    path = "/notification_channels/{id}/test",
    tag = "notifications",
    params(("id" = String, Path, description = "The channel id")),
    request_body = TestChannelRequest,
    responses(
        (status = 200, description = "The attempt, whatever it did", body = DeliveryView),
        (status = 404, description = "No such channel here, or it is instance-level: a tenant may see the operator's channels, not fire them"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn test_channel(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    Idempotent { body: _, plan }: Idempotent<TestChannelRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let row = NotificationService::new(ctx)
            .test_channel(&scope, workspace, id)
            .await
            .map_err(map_error)?;
        let body = serde_json::to_value(DeliveryView::from(row))
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
        Ok((StatusCode::OK, body))
    })
    .await
}

// ── The delivery log ────────────────────────────────────────────────────────

/// Filters for `GET /notification_deliveries`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeliveryQuery {
    /// One status.
    pub status: Option<String>,
    /// One channel kind.
    pub kind: Option<String>,
    /// Only deliveries about one incident.
    #[param(value_type = Option<String>, format = Uuid)]
    pub incident_id: Option<IncidentId>,
}

/// The workspace's whole delivery log, newest first.
///
/// This is the answer to "was anybody told, and did it arrive". Every held,
/// failed and suppressed attempt is here with its reason.
#[utoipa::path(
    get,
    path = "/notification_deliveries",
    tag = "notifications",
    params(DeliveryQuery),
    responses(
        (status = 200, description = "A page of the delivery log"),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_deliveries(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<DeliveryQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<DeliveryView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)
        .map_err(map_auth_error)?;
    let incident = query
        .incident_id
        .map(|id| id.to_string())
        .unwrap_or_default();
    let fingerprint = filter_fingerprint(&[
        ("status", query.status.as_deref().unwrap_or_default()),
        ("kind", query.kind.as_deref().unwrap_or_default()),
        ("incident_id", incident.as_str()),
    ]);
    let sort = pagination.sort_key(&[SORT_CREATED], SORT_CREATED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let rows = NotificationService::new(state.ctx.clone())
        .deliveries(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &repo::DeliveryFilter {
                status: query.status,
                kind: query.kind,
                incident_id: query.incident_id,
                user_id: None,
            },
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;
    let views: Vec<DeliveryView> = rows.into_iter().map(DeliveryView::from).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_CREATED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id),
    )?))
}

/// One delivery, with the transport's own error when it failed.
#[utoipa::path(
    get,
    path = "/notification_deliveries/{id}",
    tag = "notifications",
    params(("id" = String, Path, description = "The delivery id")),
    responses(
        (status = 200, description = "The delivery", body = DeliveryView),
        (status = 404, description = "No such delivery here"),
    ),
)]
async fn get_delivery(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<Uuid>,
) -> Result<Json<DeliveryView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)
        .map_err(map_auth_error)?;
    let row = NotificationService::new(state.ctx.clone())
        .delivery(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(row.into()))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// The `(created_at, id)` anchor a cursor carries, if it carries one.
fn keyset(cursor: Option<crate::extract::Cursor>) -> Option<(DateTime<Utc>, Uuid)> {
    let cursor = cursor?;
    let at = cursor
        .keys
        .first()
        .and_then(|value| value.as_str())
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|at| at.with_timezone(&Utc))?;
    Some((at, cursor.id))
}

/// The caller as a person, or a `404`.
///
/// A policy belongs to a human being. An API key has no quiet hours and no
/// inbox, and inventing one for it would create a settings row nobody can see.
///
/// This matches on the credential rather than asking
/// [`Principal::user_id`]. That accessor answers "who is this request
/// attributable to", and for an API key it returns **the person who minted the
/// key** — correct for the audit log, wrong here: it would hand the key's
/// bearer the creator's own notification policy, quiet hours and delivery
/// history to read and to overwrite. A key is not its creator.
fn require_person(principal: &Principal) -> Result<UserId, ApiError> {
    match principal {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            ErrorCode::NotFound,
            "a notification policy belongs to a person; an API key has none",
        )),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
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
    fn an_api_key_does_not_inherit_its_creators_feed_or_notification_policy() {
        // Three routes resolve a person from the credential and all three go
        // through `require_person`: `GET`/`PATCH /notification_policy` and
        // `GET /notifications`.
        //
        // The feed is named here deliberately. It shipped asking
        // `Principal::user_id()` instead, which returns the *minter* for an API
        // key — so the `404` arm fired only for instance-provisioned keys and
        // every user-minted key was served its creator's own feed. This test
        // was already green at the time, because its name and body only spoke
        // about the policy. A guard that covers a route nobody named is a guard
        // that stops covering it the moment someone writes a new handler.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(key.user_id(), Some(minter), "attribution is unchanged");
        let error = require_person(&key).expect_err("a key has no policy of its own");
        assert_eq!(error.status(), StatusCode::NOT_FOUND);

        assert!(require_person(&api_key_principal(None)).is_err());

        let user = UserId::new();
        assert_eq!(
            require_person(&session_principal(user)).expect("a session is a person"),
            user
        );
    }

    fn channel_row(workspace_id: Option<Uuid>) -> repo::NotificationChannelRow {
        let at = DateTime::parse_from_rfc3339("2026-08-06T23:30:00Z")
            .expect("a literal timestamp")
            .with_timezone(&Utc);
        repo::NotificationChannelRow {
            id: Uuid::now_v7(),
            workspace_id,
            kind: "webhook".to_owned(),
            name: "Ops".to_owned(),
            enabled: true,
            min_severity: "critical".to_owned(),
            config: serde_json::json!({ "url": "https://hooks.example.com/T000/B000/secret" }),
            has_credential: true,
            last_success_at: None,
            last_failure_at: None,
            consecutive_failures: 0,
            created_at: at,
            updated_at: at,
        }
    }

    #[test]
    fn an_instance_level_channels_configuration_is_not_a_tenants_to_read() {
        use tp_domain::auth::{Role, allows};

        // `repo::channel` and `repo::list_channels` deliberately admit the rows
        // with `workspace_id is null` so a tenant can see that this instance
        // routes criticals somewhere they cannot edit. "Non-secret config" is
        // only true inside a workspace: an incoming-webhook URL *is* a bearer
        // credential, and these lists are gated on `workspace_read`, which
        // every role down to **viewer** holds. The URL was therefore readable
        // out of any tenant's own settings screen.
        assert!(allows(Role::Viewer, Permission::WorkspaceRead));

        let instance = ChannelView::from(channel_row(None));
        assert_eq!(
            instance.config, None,
            "an instance-level channel's config must not cross into a tenant"
        );
        assert!(
            instance.has_credential,
            "the row is still listed, and still says whether it is signed"
        );

        let workspace = Uuid::now_v7();
        let own = ChannelView::from(channel_row(Some(workspace)));
        assert_eq!(
            own.config
                .as_ref()
                .and_then(|config| config.get("url"))
                .and_then(serde_json::Value::as_str),
            Some("https://hooks.example.com/T000/B000/secret"),
            "a workspace's own channel is unchanged; hiding it would break the editor"
        );
    }

    #[test]
    fn testing_a_channel_is_refused_for_the_rows_a_tenant_may_only_look_at() {
        // `test_channel` resolved the channel through `repo::channel`, which
        // admits instance-level rows, so a workspace admin could make this
        // instance POST to the operator's own ops webhook — or mail the
        // operator's own address list — and the write that followed then
        // aborted on `notification_channel_tenant`'s WITH CHECK, *after* the
        // request had gone out. The refusal has to happen before either.
        let source = include_str!("../../../tp-app/src/services/notification.rs");
        let body = source
            .split("pub async fn test_channel")
            .nth(1)
            .expect("the service method is present");
        let head = &body[..body.len().min(2000)];
        let refusal = head
            .find("channel.workspace_id != Some(workspace.as_uuid())")
            .expect("test_channel must refuse a channel this workspace does not own");
        let delivery = head
            .find("deliver_to_channel")
            .expect("test_channel delivers");
        assert!(
            refusal < delivery,
            "the ownership check must come before the outbound request, not after it"
        );
    }

    fn row(status: &str, delivered: bool) -> repo::NotificationDeliveryRow {
        let at = DateTime::parse_from_rfc3339("2026-08-06T23:30:00Z")
            .expect("a literal timestamp")
            .with_timezone(&Utc);
        repo::NotificationDeliveryRow {
            id: Uuid::now_v7(),
            workspace_id: Some(Uuid::now_v7()),
            channel_id: None,
            user_id: Some(Uuid::now_v7()),
            incident_id: None,
            kind: "email".to_owned(),
            subject: "BOUNCE-CAMPAIGN fired".to_owned(),
            severity: "critical".to_owned(),
            status: status.to_owned(),
            attempted_at: at,
            delivered_at: delivered.then_some(at),
            error: None,
            created_at: at,
        }
    }

    #[test]
    fn a_held_row_that_nothing_carried_is_still_owed() {
        let view = DeliveryView::from(row("suppressed_quiet_hours", false));
        assert!(view.awaiting_digest);
        assert_eq!(view.status, "suppressed_quiet_hours");
    }

    #[test]
    fn a_held_row_a_digest_carried_is_no_longer_owed_and_keeps_its_status() {
        // The status stays `suppressed_quiet_hours` on purpose: it is the true
        // account of what happened to that notification. Rewriting it to `sent`
        // would destroy the only evidence that quiet hours ever applied.
        let view = DeliveryView::from(row("suppressed_quiet_hours", true));
        assert!(!view.awaiting_digest);
        assert_eq!(view.status, "suppressed_quiet_hours");
        assert!(view.delivered_at.is_some());
    }

    #[test]
    fn a_sent_row_is_never_awaiting_a_digest() {
        assert!(!DeliveryView::from(row("sent", true)).awaiting_digest);
        assert!(!DeliveryView::from(row("failed", false)).awaiting_digest);
        assert!(!DeliveryView::from(row("suppressed_duplicate", false)).awaiting_digest);
    }

    #[test]
    fn a_channel_view_never_carries_the_credential() {
        // The struct has no field for it. This test is the guard against
        // somebody adding one: `has_credential` is the whole disclosure.
        let json = serde_json::to_value(ChannelView {
            object: "notification_channel",
            id: Uuid::now_v7(),
            workspace_id: Some(Uuid::now_v7()),
            kind: "webhook".to_owned(),
            name: "Ops".to_owned(),
            enabled: true,
            min_severity: "warning".to_owned(),
            config: Some(serde_json::json!({ "url": "https://example.com/hook" })),
            has_credential: true,
            last_success_at: None,
            last_failure_at: None,
            consecutive_failures: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .expect("serialises");
        let rendered = json.to_string();
        assert!(!rendered.contains("credential_ciphertext"));
        assert!(!rendered.contains("signing_secret"));
        assert_eq!(json["has_credential"], true);
    }

    #[test]
    fn a_quiet_hours_patch_needs_both_ends() {
        let one_ended = PatchPolicyRequest {
            quiet_hours_start: Some(NaiveTime::from_hms_opt(22, 0, 0).expect("literal")),
            ..PatchPolicyRequest::default()
        };
        assert!(one_ended.validate().is_err());

        let both = PatchPolicyRequest {
            quiet_hours_start: Some(NaiveTime::from_hms_opt(22, 0, 0).expect("literal")),
            quiet_hours_end: Some(NaiveTime::from_hms_opt(7, 0, 0).expect("literal")),
            ..PatchPolicyRequest::default()
        };
        both.validate().expect("both ends together");
    }

    #[test]
    fn setting_and_clearing_quiet_hours_in_one_request_is_refused() {
        let both = PatchPolicyRequest {
            quiet_hours_start: Some(NaiveTime::from_hms_opt(22, 0, 0).expect("literal")),
            quiet_hours_end: Some(NaiveTime::from_hms_opt(7, 0, 0).expect("literal")),
            clear_quiet_hours: Some(true),
            ..PatchPolicyRequest::default()
        };
        assert!(both.validate().is_err());
    }

    #[test]
    fn an_empty_policy_patch_is_valid_and_means_nothing_changes() {
        PatchPolicyRequest::default()
            .validate()
            .expect("naming nothing is a no-op, not a reset");
    }

    #[test]
    fn a_channel_name_has_bounds_and_a_short_secret_is_refused() {
        let bad = CreateChannelRequest {
            kind: "webhook".to_owned(),
            name: "   ".to_owned(),
            enabled: None,
            min_severity: None,
            config: serde_json::json!({}),
            signing_secret: Some("short".to_owned()),
        };
        let error = bad.validate().expect_err("two failures");
        assert_eq!(error.field_errors().len(), 2);
    }

    #[test]
    fn an_unknown_severity_on_a_channel_is_a_field_error() {
        let bad = CreateChannelRequest {
            kind: "webhook".to_owned(),
            name: "Ops".to_owned(),
            enabled: None,
            min_severity: Some("catastrophic".to_owned()),
            config: serde_json::json!({ "url": "https://example.com" }),
            signing_secret: None,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn setting_and_clearing_a_signing_secret_in_one_request_is_refused() {
        let both = PatchChannelRequest {
            signing_secret: Some("a-long-enough-secret".to_owned()),
            clear_signing_secret: Some(true),
            ..PatchChannelRequest::default()
        };
        assert!(both.validate().is_err());
    }

    #[test]
    fn an_unimplemented_channel_kind_answers_501_and_names_what_works() {
        // Not a 422: the request was well-formed and the schema allows the
        // value. The instance cannot do it, which is what 501 means.
        let error = map_error(NotificationError::UnimplementedKind {
            kind: "slack".to_owned(),
        });
        assert_eq!(error.code(), ErrorCode::FeatureDisabled);
        // The name says 501; assert it. The status is the half a client acts
        // on, and it is also what keeps the detail below: `to_problem_json`
        // suppresses `detail` on 500 and 503 and preserves it on 501, so the
        // three `contains` checks that follow are only meaningful once the
        // status is pinned.
        assert_eq!(error.status(), StatusCode::NOT_IMPLEMENTED);
        let problem = error.to_problem_json().to_string();
        assert!(problem.contains("slack"));
        assert!(
            problem.contains("email"),
            "the refusal names what does work"
        );
        assert!(problem.contains("webhook"));
    }

    #[test]
    fn a_missing_smtp_relay_is_reported_as_unconfigured_not_as_an_internal_error() {
        let error = map_error(NotificationError::NoMailTransport);
        assert_eq!(error.code(), ErrorCode::ProviderNotConfigured);
        assert_eq!(
            error.status(),
            StatusCode::NOT_IMPLEMENTED,
            "`not as an internal error` is the claim in the name: a 500 here would \
             also drop the detail asserted below"
        );
        assert!(error.to_problem_json().to_string().contains("TP_SMTP_HOST"));
    }

    #[test]
    fn acknowledging_a_resolved_thing_is_a_409_not_a_404() {
        let error = map_error(NotificationError::Conflict("already resolved".to_owned()));
        assert_eq!(error.code(), ErrorCode::InvalidStateTransition);
    }

    #[test]
    fn every_route_this_module_registers_is_reachable() {
        // The guard against a handler written, annotated and never registered —
        // which is what the whole `v1` stub tree looked like before this
        // package. `routes()` panicking or silently dropping one shows up here.
        let router = routes();
        let (_, api) = router.split_for_parts();
        let paths: Vec<&str> = api.paths.paths.keys().map(String::as_str).collect();
        for expected in [
            "/notifications",
            "/notification_policy",
            "/notification_channels",
            "/notification_channels/{id}",
            "/notification_channels/{id}/test",
            "/notification_deliveries",
            "/notification_deliveries/{id}",
        ] {
            assert!(
                paths.contains(&expected),
                "`{expected}` is not in the OpenAPI document; registered: {paths:?}"
            );
        }
    }
}
