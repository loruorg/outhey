//! `webhooks` endpoints: endpoint management, the event catalogue, delivery
//! history, test deliveries, secret rotation and the dead-letter queue.
//!
//! # The secret is returned twice, at most
//!
//! Once in the `POST /webhooks` response and once per
//! `POST /webhooks/{id}/rotate_secret`. Every read returns `secret: null` and
//! the four-character hints instead. There is no endpoint that reveals a secret
//! again — the stored form is a ciphertext, and an endpoint that could decrypt
//! it on request would make the database a place secrets can be read from.
//!
//! # A rotation overlaps on purpose
//!
//! `rotate_secret` keeps the old secret signing for `grace_seconds`. Both
//! signatures appear in `Outhey-Signature`, comma-separated, so a receiver can
//! be redeployed at any point inside the window rather than at one instant.
//! The exact verification a receiver must implement is documented in
//! `tp_app::services::webhook`.
//!
//! # Test before you rely on it
//!
//! `POST /webhooks/{id}/test` sends a signed sample synchronously and returns
//! the status code, the response snippet and the latency. It is recorded in the
//! delivery log alongside real attempts, with `livemode: false` in the body —
//! an operator who has to look in two places for "did my receiver answer" will
//! eventually look in the wrong one.
//!
//! # SSRF
//!
//! A webhook URL is attacker-supplied by definition. `POST` and `PATCH` run it
//! through the egress guard before storing it, and every delivery runs it
//! through the guard again — the check at write time is a courtesy that gives
//! the operator a 422 instead of a silent failure, not the enforcement.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::webhook::{
    self, ALL_EVENTS, CreateEndpoint, EndpointView, WebhookError, WebhookService,
};
use tp_db::repo::webhook::{DeliveryFilter, DeliveryStatus, WebhookPatch};
use tp_domain::auth::Permission;
use tp_domain::ids::{CampaignId, EventId, UserId, WebhookDeliveryId, WebhookId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::Idempotent;
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Default page size.
const DEFAULT_LIMIT: i64 = 50;
/// Hard ceiling on a page.
const MAX_LIMIT: i64 = 200;
/// Default rotation grace, in seconds.
const DEFAULT_GRACE_SECONDS: i64 = 24 * 60 * 60;
/// Longest rotation grace we will accept: a week.
const MAX_GRACE_SECONDS: i64 = 7 * 24 * 60 * 60;
/// How much of a test delivery's response body comes back in the response.
const SNIPPET_CHARS: usize = 512;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_event_types))
        .routes(routes!(list_webhooks, create_webhook))
        .routes(routes!(get_webhook, patch_webhook, delete_webhook))
        .routes(routes!(test_webhook))
        .routes(routes!(rotate_secret))
        .routes(routes!(list_deliveries))
        .routes(routes!(get_delivery))
        .routes(routes!(redeliver))
        .routes(routes!(list_dead_letters))
        .routes(routes!(purge_dead_letters))
}

// ── Views ───────────────────────────────────────────────────────────────────

/// One secret, by hint. Never the secret itself.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SecretHintView {
    /// The last four characters of the secret.
    pub hint: String,
    /// When this secret stops being accepted. `null` for the current one.
    pub valid_until: Option<DateTime<Utc>>,
}

/// The `webhook` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WebhookView {
    /// Always `"webhook"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: WebhookId,
    /// Destination origin. Paths and queries stay private.
    pub url: String,
    /// Operator-visible note.
    pub description: Option<String>,
    /// Scoped to one campaign, when set.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// The kinds this endpoint receives, or the single value `all_events`.
    pub event_types: Vec<String>,
    /// Whether deliveries are attempted.
    pub enabled: bool,
    /// Retries after the first attempt.
    pub max_retries: i16,
    /// Deliveries in flight for different resources.
    pub concurrency: i16,
    /// Response timeout.
    pub timeout_ms: i32,
    /// Connect timeout.
    pub connect_timeout_ms: i32,
    /// Non-secret custom headers.
    pub headers: serde_json::Value,
    /// Consecutive failures. Reset by any success.
    pub consecutive_failures: i32,
    /// When it was disabled, if it is.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Why it was disabled. Never null when `disabled_at` is set.
    pub disabled_reason: Option<String>,
    /// Last 2xx.
    pub last_success_at: Option<DateTime<Utc>>,
    /// Last failure of any kind.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// Every currently valid secret, by hint.
    pub secret_hints: Vec<SecretHintView>,
    /// The full signing secret. Present **only** in the creating response.
    pub secret: Option<String>,
    /// Whether `secret` is populated on this response.
    pub secret_shown_once: bool,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last edited.
    pub updated_at: DateTime<Utc>,
}

impl From<EndpointView> for WebhookView {
    fn from(view: EndpointView) -> Self {
        let row = view.webhook;
        let event_types = if row.subscribe_all {
            vec![ALL_EVENTS.to_owned()]
        } else {
            view.event_types
        };
        Self {
            object: "webhook",
            id: row.id,
            url: url::Url::parse(&row.url)
                .map(|target| target.origin().ascii_serialization())
                .unwrap_or_default(),
            description: row.description,
            campaign_id: row.campaign_id,
            event_types,
            enabled: row.enabled,
            max_retries: row.max_retries,
            concurrency: row.concurrency,
            timeout_ms: row.timeout_ms,
            connect_timeout_ms: row.connect_timeout_ms,
            headers: row.custom_headers,
            consecutive_failures: row.consecutive_failures,
            disabled_at: row.disabled_at,
            disabled_reason: row.disabled_reason,
            last_success_at: row.last_success_at,
            last_failure_at: row.last_failure_at,
            secret_hints: view
                .secret_hints
                .into_iter()
                .map(|(hint, valid_until)| SecretHintView { hint, valid_until })
                .collect(),
            secret_shown_once: view.secret.is_some(),
            secret: view.secret,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of endpoints.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WebhookListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, never with a secret.
    pub data: Vec<WebhookView>,
    /// The cursor for the next page, or `null` at the end.
    pub next_cursor: Option<String>,
}

/// Filters for `GET /webhooks`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct WebhookQuery {
    /// Only enabled or only disabled endpoints.
    pub enabled: Option<bool>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
    /// An opaque cursor from a previous page.
    pub cursor: Option<String>,
}

// ── Endpoint management ─────────────────────────────────────────────────────

/// The workspace's endpoints. Never a secret.
#[utoipa::path(
    get,
    path = "/webhooks",
    tag = "webhooks",
    params(WebhookQuery),
    responses(
        (status = 200, description = "Endpoints", body = WebhookListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_webhooks(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<WebhookQuery>,
) -> Result<Json<WebhookListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = parse_cursor::<WebhookId>(query.cursor.as_deref())?;

    let views = WebhookService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.enabled,
            cursor,
            limit,
        )
        .await
        .map_err(map_error)?;

    let next_cursor = (i64::try_from(views.len()).unwrap_or(0) == limit)
        .then(|| {
            views
                .last()
                .map(|view| encode_cursor(view.webhook.created_at, view.webhook.id))
        })
        .flatten();

    Ok(Json(WebhookListResponse {
        object: "list",
        data: views.into_iter().map(WebhookView::from).collect(),
        next_cursor,
    }))
}

/// `POST /webhooks`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateWebhookRequest {
    /// Only for contact sync with the `HubSpot` API.
    #[schema(value_type = Option<String>, write_only = true)]
    pub hubspot_token: Option<secrecy::SecretString>,
    /// `https://` required. Refused if the egress guard would not connect to it.
    pub url: String,
    /// At least one catalogue name, or the single value `all_events`.
    pub event_types: Vec<String>,
    /// Scope the subscription to one campaign.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// Up to 200 characters.
    pub description: Option<String>,
    /// Up to ten non-secret custom headers.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub headers: serde_json::Map<String, serde_json::Value>,
    /// Default `true`.
    pub enabled: Option<bool>,
    /// 0–10, default 8.
    pub max_retries: Option<i16>,
}

/// Create an endpoint. The signing secret is in this response and nowhere else.
#[utoipa::path(
    post,
    path = "/webhooks",
    tag = "webhooks",
    request_body = CreateWebhookRequest,
    responses(
        (status = 201, description = "Created, with the secret", body = WebhookView),
        (status = 403, description = "Your role does not permit this"),
        (status = 422, description = "An unknown event type, a refused URL, or a bad header"),
        (status = 501, description = "This instance has no encryption keyring"),
    ),
)]
async fn create_webhook(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<WebhookView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;

    if body.hubspot_token.is_some() {
        scoped
            .tenant
            .require(scoped.principal(), Permission::LeadRead)
            .map_err(map_auth_error)?;
        scoped
            .tenant
            .require(scoped.principal(), Permission::IntegrationWrite)
            .map_err(map_auth_error)?;
    }

    let mut errors = tp_domain::error::ValidationErrors::default();
    if body.event_types.is_empty() {
        errors.push(tp_domain::error::FieldError::new(
            "/event_types",
            "required",
            "subscribe to at least one event type, or to `all_events`",
        ));
    }
    if body
        .description
        .as_ref()
        .is_some_and(|text| text.chars().count() > 200)
    {
        errors.push(tp_domain::error::FieldError::new(
            "/description",
            "invalid_length",
            "a description is at most 200 characters",
        ));
    }
    errors.into_result().map_err(ApiError::from)?;

    let view = WebhookService::new(state.ctx.clone())
        .create(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            CreateEndpoint {
                hubspot_token: body.hubspot_token,
                url: body.url,
                description: body.description,
                campaign_id: body.campaign_id,
                event_types: body.event_types,
                enabled: body.enabled.unwrap_or(true),
                max_retries: body.max_retries.unwrap_or(8),
                headers: body.headers,
                created_by: acting_person(scoped.principal()),
            },
        )
        .await
        .map_err(map_error)?;

    Ok((StatusCode::CREATED, Json(view.into())))
}

/// Read one endpoint. Never the secret.
#[utoipa::path(
    get,
    path = "/webhooks/{id}",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    responses(
        (status = 200, description = "The endpoint", body = WebhookView),
        (status = 404, description = "No such endpoint here"),
    ),
)]
async fn get_webhook(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<WebhookId>,
) -> Result<Json<WebhookView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;
    let view = WebhookService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(view.into()))
}

/// `PATCH /webhooks/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchWebhookRequest {
    /// Only for contact sync with the `HubSpot` API.
    #[schema(value_type = Option<String>, write_only = true)]
    pub hubspot_token: Option<secrecy::SecretString>,
    /// A new target URL. Re-validated against the egress guard.
    pub url: Option<String>,
    /// A new note.
    pub description: Option<String>,
    /// Enable or disable. Enabling also clears the auto-disable state, so an
    /// endpoint that was turned off at twenty failures starts from zero.
    pub enabled: Option<bool>,
    /// A new retry ceiling.
    pub max_retries: Option<i16>,
    /// A replacement header map.
    #[schema(value_type = Option<Object>)]
    pub headers: Option<serde_json::Map<String, serde_json::Value>>,
    /// A replacement subscription list, or `["all_events"]`.
    pub event_types: Option<Vec<String>>,
}

/// Update an endpoint's mutable fields.
#[utoipa::path(
    patch,
    path = "/webhooks/{id}",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    request_body = PatchWebhookRequest,
    responses(
        (status = 200, description = "Updated", body = WebhookView),
        (status = 404, description = "No such endpoint here"),
        (status = 422, description = "An unknown event type or a refused URL"),
    ),
)]
async fn patch_webhook(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WebhookId>,
    ReqJson(body): ReqJson<PatchWebhookRequest>,
) -> Result<Json<WebhookView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;

    if body.hubspot_token.is_some() {
        scoped
            .tenant
            .require(scoped.principal(), Permission::LeadRead)
            .map_err(map_auth_error)?;
        scoped
            .tenant
            .require(scoped.principal(), Permission::IntegrationWrite)
            .map_err(map_auth_error)?;
    }

    let view = WebhookService::new(state.ctx.clone())
        .update(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.hubspot_token,
            WebhookPatch {
                authorization: None,
                url: body.url,
                description: body.description,
                enabled: body.enabled,
                max_retries: body.max_retries,
                custom_headers: body.headers.map(serde_json::Value::Object),
                event_types: body.event_types,
                subscribe_all: None,
            },
        )
        .await
        .map_err(map_error)?;
    Ok(Json(view.into()))
}

/// Delete an endpoint. Its subscriptions, secrets and dead letters go with it;
/// its delivery history ages out on the normal retention schedule.
#[utoipa::path(
    delete,
    path = "/webhooks/{id}",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such endpoint here"),
    ),
)]
async fn delete_webhook(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WebhookId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;
    WebhookService::new(state.ctx.clone())
        .delete(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Test delivery ───────────────────────────────────────────────────────────

/// `POST /webhooks/{id}/test`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct TestWebhookRequest {
    /// Which catalogue kind to sample. Defaults to `reply_received`.
    pub event_type: Option<String>,
}

/// What a test delivery did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TestDeliveryResponse {
    /// The recorded attempt, findable in `GET /webhooks/{id}/deliveries`.
    #[schema(value_type = String, format = Uuid)]
    pub delivery_id: WebhookDeliveryId,
    /// The receiver's HTTP status, when one arrived.
    pub status_code: Option<i32>,
    /// The first 512 characters of the response body.
    pub response_body_snippet: Option<String>,
    /// Round-trip time.
    pub latency_ms: i32,
    /// The recorded outcome: `succeeded`, `failed_status`, `timeout`,
    /// `connect_error`, `blocked_ssrf` or `skipped_disabled`.
    pub status: String,
    /// Whether the receiver accepted it.
    pub ok: bool,
    /// The failure, when there was one and it carried no HTTP status.
    pub error: Option<serde_json::Value>,
}

/// Send a signed sample to the endpoint and report exactly what came back.
///
/// Synchronous, `livemode: false`, and recorded as a real attempt. This is what
/// an operator uses to verify their receiver's signature check **before**
/// relying on the endpoint.
#[utoipa::path(
    post,
    path = "/webhooks/{id}/test",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    request_body = TestWebhookRequest,
    responses(
        (status = 200, description = "The attempt, whatever it did", body = TestDeliveryResponse),
        (status = 404, description = "No such endpoint here"),
        (status = 422, description = "An unknown event type, or no signing secret"),
    ),
)]
async fn test_webhook(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WebhookId>,
    ReqJson(body): ReqJson<TestWebhookRequest>,
) -> Result<Json<TestDeliveryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;

    let event_type = body
        .event_type
        .unwrap_or_else(|| "reply_received".to_owned());
    if !webhook::is_builtin_event(&event_type) {
        return Err(ApiError::with_detail(
            ErrorCode::UnknownEventType,
            format!("`{event_type}` is not a webhook event type on this instance"),
        ));
    }

    let attempt = WebhookService::new(state.ctx.clone())
        .test_delivery(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &event_type,
        )
        .await
        .map_err(map_error)?;

    Ok(Json(TestDeliveryResponse {
        delivery_id: attempt.id,
        status_code: attempt.response_status,
        response_body_snippet: attempt
            .response_body
            .as_deref()
            .map(|body| body.chars().take(SNIPPET_CHARS).collect()),
        latency_ms: attempt.latency_ms,
        status: attempt.status.as_str().to_owned(),
        ok: attempt.succeeded(),
        error: attempt.error,
    }))
}

// ── Secret rotation ─────────────────────────────────────────────────────────

/// `POST /webhooks/{id}/rotate_secret`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RotateSecretRequest {
    /// How long the old secret keeps signing alongside the new one. 0 to
    /// 604800, default 86400. Both appear in `Outhey-Signature` for the whole
    /// window, so a receiver can be redeployed at any point inside it.
    pub grace_seconds: Option<i64>,
}

impl tp_domain::error::Validate for RotateSecretRequest {
    /// `grace_seconds` is clamped to 0–604800 by the handler rather than
    /// refused, so there is no rule here the shape does not already carry. The
    /// impl exists because [`Idempotent`] deserializes through `ValidJson`.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        tp_domain::error::ValidationErrors::default().into_result()
    }
}

/// A rotation's result.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RotateSecretResponse {
    /// The new secret. Shown here and nowhere else, ever.
    pub secret: String,
    /// When the previous secret stops being accepted. `null` when there was no
    /// previous secret to keep alive.
    pub old_secret_valid_until: Option<DateTime<Utc>>,
}

/// Mint a new signing secret, keeping the old one valid for a grace window.
///
/// `Idem: req` (design-api.md §1.8). Rotating twice is how a receiver ends up
/// verifying against a secret nobody holds: the first rotation's secret went
/// into a response the client never read, and the second rotation retired it.
/// Replaying the first response is the only way a retry recovers.
///
/// **The consequence, stated rather than buried:** the stored response carries
/// the new signing secret, so for the 24-hour retention window it lives in
/// `idempotency_key.response_body` — workspace-scoped under forced RLS, and
/// deleted when the record expires. The alternative is a replay that answers
/// `200` with no secret in it, which is a lie, or no idempotency at all, which
/// is the double rotation above.
#[utoipa::path(
    post,
    path = "/webhooks/{id}/rotate_secret",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    request_body = RotateSecretRequest,
    responses(
        (status = 200, description = "Rotated, with the new secret", body = RotateSecretResponse),
        (status = 404, description = "No such endpoint here"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
        (status = 501, description = "This instance has no encryption keyring"),
    ),
)]
async fn rotate_secret(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WebhookId>,
    Idempotent { body, plan }: Idempotent<RotateSecretRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;

    let seconds = body
        .grace_seconds
        .unwrap_or(DEFAULT_GRACE_SECONDS)
        .clamp(0, MAX_GRACE_SECONDS);
    let grace = std::time::Duration::from_secs(u64::try_from(seconds).unwrap_or(0));

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace_id = scoped.tenant.workspace_id;
    // `run_scoped_sensitive`: this returns the plaintext signing secret, shown
    // once. A replay must not be able to hand it out again.
    plan.run_scoped_sensitive(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let (secret, old_secret_valid_until) = WebhookService::new(ctx)
                .rotate_secret(&scope, workspace_id, id, grace)
                .await
                .map_err(map_error)?;
            let payload = serde_json::to_value(RotateSecretResponse {
                secret,
                old_secret_valid_until,
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

// ── Deliveries ──────────────────────────────────────────────────────────────

/// One recorded attempt.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeliveryView {
    /// Always `"webhook_delivery"`.
    pub object: &'static str,
    /// Per-attempt id, sent as `Outhey-Delivery-Id`.
    #[schema(value_type = String, format = Uuid)]
    pub id: WebhookDeliveryId,
    /// The event. Stable across retries.
    #[schema(value_type = String, format = Uuid)]
    pub event_id: EventId,
    /// The catalogue kind.
    pub event_type: String,
    /// 1-based.
    pub attempt: i16,
    /// The outcome.
    pub status: String,
    /// The headers sent, `Authorization` redacted.
    pub request_headers: serde_json::Value,
    /// The body size before truncation.
    pub request_body_bytes: i32,
    /// The body sent, truncated to 8 KiB.
    pub request_body: Option<String>,
    /// The receiver's status.
    pub response_status: Option<i32>,
    /// The receiver's headers.
    pub response_headers: Option<serde_json::Value>,
    /// The receiver's body, truncated to 8 KiB.
    pub response_body: Option<String>,
    /// Round-trip time.
    pub latency_ms: Option<i32>,
    /// The failure, when there was one.
    pub error: Option<serde_json::Value>,
    /// Which secrets signed it, by hint.
    pub signed_with_hints: Vec<String>,
    /// When the attempt ran.
    pub created_at: DateTime<Utc>,
}

impl From<tp_db::repo::webhook::DeliveryRow> for DeliveryView {
    fn from(row: tp_db::repo::webhook::DeliveryRow) -> Self {
        Self {
            object: "webhook_delivery",
            id: row.id,
            event_id: row.event_id,
            event_type: row.event_type,
            attempt: row.attempt,
            status: row.status,
            request_headers: row.request_headers,
            request_body_bytes: row.request_body_bytes,
            request_body: row.request_body,
            response_status: row.response_status,
            response_headers: row.response_headers,
            response_body: row.response_body,
            latency_ms: row.latency_ms,
            error: row.error,
            signed_with_hints: row.signed_with_hints,
            created_at: row.created_at,
        }
    }
}

/// A page of attempts.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeliveryListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<DeliveryView>,
    /// The cursor for the next page.
    pub next_cursor: Option<String>,
}

/// Filters for `GET /webhooks/{id}/deliveries`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeliveryQuery {
    /// One recorded status.
    pub status: Option<String>,
    /// One catalogue kind.
    pub event_type: Option<String>,
    /// Attempts at or after this instant.
    pub from: Option<DateTime<Utc>>,
    /// Attempts strictly before this instant.
    pub to: Option<DateTime<Utc>>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
    /// An opaque cursor from a previous page.
    pub cursor: Option<String>,
}

/// Every attempt at this endpoint, newest first.
///
/// Retained for 30 days. This is the evidence an operator needs to answer "why
/// did my receiver not get it" — the status, the response body and the latency
/// of every attempt, not a boolean.
#[utoipa::path(
    get,
    path = "/webhooks/{id}/deliveries",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id"), DeliveryQuery),
    responses(
        (status = 200, description = "Attempts", body = DeliveryListResponse),
        (status = 404, description = "No such endpoint here"),
    ),
)]
async fn list_deliveries(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<WebhookId>,
    Query(query): Query<DeliveryQuery>,
) -> Result<Json<DeliveryListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;
    let limit = clamp_limit(query.limit)?;
    let cursor = parse_cursor::<WebhookDeliveryId>(query.cursor.as_deref())?;

    if let Some(status) = query.status.as_deref()
        && DeliveryStatus::parse(status).is_none()
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!("`{status}` is not a delivery status"),
        ));
    }

    let rows = WebhookService::new(state.ctx.clone())
        .list_deliveries(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            DeliveryFilter {
                status: query.status,
                event_type: query.event_type,
                from: query.from,
                to: query.to,
            },
            cursor,
            limit,
        )
        .await
        .map_err(map_error)?;

    let next_cursor = (i64::try_from(rows.len()).unwrap_or(0) == limit)
        .then(|| rows.last().map(|row| encode_cursor(row.created_at, row.id)))
        .flatten();

    Ok(Json(DeliveryListResponse {
        object: "list",
        data: rows.into_iter().map(DeliveryView::from).collect(),
        next_cursor,
    }))
}

/// One attempt in full, headers included.
#[utoipa::path(
    get,
    path = "/webhooks/{id}/deliveries/{did}",
    tag = "webhooks",
    params(
        ("id" = String, Path, description = "The endpoint id"),
        ("did" = String, Path, description = "The delivery id"),
    ),
    responses(
        (status = 200, description = "The attempt", body = DeliveryView),
        (status = 404, description = "No such attempt here"),
    ),
)]
async fn get_delivery(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((id, did)): Path<(WebhookId, WebhookDeliveryId)>,
) -> Result<Json<DeliveryView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;
    let row = WebhookService::new(state.ctx.clone())
        .get_delivery(&scoped.tenant.scope, scoped.tenant.workspace_id, id, did)
        .await
        .map_err(map_error)?;
    Ok(Json(row.into()))
}

/// What a redelivery queued.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RedeliverResponse {
    /// The event that will be delivered again. Its `Outhey-Event-Id` is
    /// unchanged, so a receiver deduplicating on it sees the same event.
    #[schema(value_type = String, format = Uuid)]
    pub event_id: EventId,
}

/// Queue another attempt at one recorded delivery.
#[utoipa::path(
    post,
    path = "/webhooks/{id}/deliveries/{did}/redeliver",
    tag = "webhooks",
    params(
        ("id" = String, Path, description = "The endpoint id"),
        ("did" = String, Path, description = "The delivery id"),
    ),
    responses(
        (status = 202, description = "Queued", body = RedeliverResponse),
        (status = 404, description = "No such attempt here"),
    ),
)]
async fn redeliver(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, did)): Path<(WebhookId, WebhookDeliveryId)>,
) -> Result<(StatusCode, Json<RedeliverResponse>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;
    let event_id = WebhookService::new(state.ctx.clone())
        .redeliver(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            did,
            acting_person(scoped.principal()),
        )
        .await
        .map_err(map_error)?;
    Ok((StatusCode::ACCEPTED, Json(RedeliverResponse { event_id })))
}

// ── Dead letters ────────────────────────────────────────────────────────────

/// A delivery that exhausted its retries.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeadLetterView {
    /// Always `"webhook_dead_letter"`.
    pub object: &'static str,
    /// The event.
    #[schema(value_type = String, format = Uuid)]
    pub event_id: EventId,
    /// The catalogue kind.
    pub event_type: String,
    /// How many attempts were made.
    pub attempts: i16,
    /// First failure.
    pub first_failed_at: DateTime<Utc>,
    /// Last failure.
    pub last_failed_at: DateTime<Utc>,
    /// The last error.
    pub last_error: serde_json::Value,
    /// The exact envelope that would be re-delivered.
    pub payload: serde_json::Value,
    /// Set when an operator replayed it.
    pub replayed_at: Option<DateTime<Utc>>,
    /// When it landed here.
    pub created_at: DateTime<Utc>,
}

/// A page of dead letters.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeadLetterListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<DeadLetterView>,
}

/// Filters for `GET /webhooks/{id}/dead_letters`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeadLetterQuery {
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// Deliveries that failed on every attempt.
#[utoipa::path(
    get,
    path = "/webhooks/{id}/dead_letters",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id"), DeadLetterQuery),
    responses(
        (status = 200, description = "Dead letters", body = DeadLetterListResponse),
        (status = 404, description = "No such endpoint here"),
    ),
)]
async fn list_dead_letters(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<WebhookId>,
    Query(query): Query<DeadLetterQuery>,
) -> Result<Json<DeadLetterListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;
    let limit = clamp_limit(query.limit)?;
    let rows = WebhookService::new(state.ctx.clone())
        .list_dead_letters(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            None,
            limit,
        )
        .await
        .map_err(map_error)?;

    Ok(Json(DeadLetterListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| DeadLetterView {
                object: "webhook_dead_letter",
                event_id: row.event_id,
                event_type: row.event_type,
                attempts: row.attempts,
                first_failed_at: row.first_failed_at,
                last_failed_at: row.last_failed_at,
                last_error: row.last_error,
                payload: row.payload,
                replayed_at: row.replayed_at,
                created_at: row.created_at,
            })
            .collect(),
    }))
}

/// `POST /webhooks/{id}/dead_letters/purge`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PurgeDeadLettersRequest {
    /// Delete dead letters created before this instant.
    pub before: DateTime<Utc>,
}

/// How many went.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PurgeDeadLettersResponse {
    /// Rows deleted.
    pub purged: i64,
}

/// Delete dead letters older than an instant.
#[utoipa::path(
    post,
    path = "/webhooks/{id}/dead_letters/purge",
    tag = "webhooks",
    params(("id" = String, Path, description = "The endpoint id")),
    request_body = PurgeDeadLettersRequest,
    responses(
        (status = 200, description = "Purged", body = PurgeDeadLettersResponse),
        (status = 404, description = "No such endpoint here"),
    ),
)]
async fn purge_dead_letters(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WebhookId>,
    ReqJson(body): ReqJson<PurgeDeadLettersRequest>,
) -> Result<Json<PurgeDeadLettersResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookWrite)
        .map_err(map_auth_error)?;
    let purged = WebhookService::new(state.ctx.clone())
        .purge_dead_letters(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.before,
        )
        .await
        .map_err(map_error)?;
    Ok(Json(PurgeDeadLettersResponse {
        purged: i64::try_from(purged).unwrap_or(i64::MAX),
    }))
}

// ── The catalogue ───────────────────────────────────────────────────────────

/// One subscribable event kind.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EventTypeView {
    /// Stable name. Added but never renamed.
    pub name: String,
    /// Grouping.
    pub category: String,
    /// One sentence.
    pub description: String,
    /// A `$ref` into `/api/v1/openapi.json`.
    pub payload_schema_ref: String,
    /// The API version that introduced it.
    pub since_version: String,
    /// True for this workspace's own custom labels.
    pub is_custom_label: bool,
    /// Set when the kind is on its way out. Still deliverable.
    pub deprecated_at: Option<DateTime<Utc>>,
}

/// The catalogue.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EventTypeListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Every built-in kind plus this workspace's custom labels.
    pub data: Vec<EventTypeView>,
}

/// Every event type this workspace can subscribe to.
///
/// Read from the database rather than from the in-process table, because the
/// database is what `event.type`'s foreign key checks against — it is what can
/// *actually* fire. A drift between the two is a deployment bug worth seeing.
#[utoipa::path(
    get,
    path = "/webhooks/event_types",
    tag = "webhooks",
    responses((status = 200, description = "The catalogue", body = EventTypeListResponse)),
)]
async fn list_event_types(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<EventTypeListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WebhookRead)
        .map_err(map_auth_error)?;

    let workspace = scoped.tenant.workspace_id;
    let rows = tp_db::scoped_transaction(state.ctx.pool(), &scoped.tenant.scope, move |conn| {
        Box::pin(async move { tp_db::repo::webhook::list_event_types(conn, workspace).await })
    })
    .await?;

    Ok(Json(EventTypeListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| EventTypeView {
                name: row.name,
                category: row.category,
                description: row.description,
                payload_schema_ref: row.payload_schema_ref,
                since_version: row.since_version,
                is_custom_label: row.is_custom_label,
                deprecated_at: row.deprecated_at,
            })
            .collect(),
    }))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Map a service error onto a problem document.
///
/// An SSRF refusal is a `422` on `/url` carrying the guard's reason, not a
/// generic 400: an operator who allow-listed the wrong CIDR needs to be told
/// *which* range refused them, and `EgressDenial`'s `Display` names it.
fn map_error(error: WebhookError) -> ApiError {
    match error {
        WebhookError::NotFound => ApiError::new(ErrorCode::NotFound),
        WebhookError::Db(error) => ApiError::from(error),
        WebhookError::Domain(error) => ApiError::from(error),
        WebhookError::Blocked(denial) => {
            ApiError::validation(vec![tp_domain::error::FieldError::new(
                "/url",
                "egress_blocked",
                denial.reason.to_string(),
            )])
        }
        WebhookError::NoKeyring => ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "this instance has no encryption keyring, so webhook signing secrets \
             cannot be stored. Set the encryption key and restart.",
        ),
        WebhookError::NoSecret => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "this endpoint has no valid signing secret. Rotate it to mint one.",
        ),
        WebhookError::Serialize(detail) => {
            ApiError::with_detail(ErrorCode::ValidationFailed, detail)
        }
    }
}

/// Clamp and validate a page size.
fn clamp_limit(limit: Option<i64>) -> Result<i64, ApiError> {
    match limit {
        None => Ok(DEFAULT_LIMIT),
        Some(value) if (1..=MAX_LIMIT).contains(&value) => Ok(value),
        Some(_) => Err(ApiError::new(ErrorCode::LimitOutOfRange)),
    }
}

/// Encode a `(timestamp, id)` keyset cursor.
fn encode_cursor<T: std::fmt::Display>(at: DateTime<Utc>, id: T) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{}|{id}", at.to_rfc3339()))
}

/// Decode one. A cursor that is not ours is a `400 cursor_invalid`, never a
/// silently wrong page.
fn parse_cursor<T>(token: Option<&str>) -> Result<Option<(DateTime<Utc>, T)>, ApiError>
where
    T: std::str::FromStr,
{
    use base64::Engine as _;
    let Some(token) = token else {
        return Ok(None);
    };
    let invalid = || ApiError::new(ErrorCode::CursorInvalid);
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| invalid())?;
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    let (at, id) = text.split_once('|').ok_or_else(invalid)?;
    let at = DateTime::parse_from_rfc3339(at)
        .map_err(|_| invalid())?
        .with_timezone(&Utc);
    let id = id.parse::<T>().map_err(|_| invalid())?;
    Ok(Some((at, id)))
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *creator*, and both destinations here are person columns:
///
/// - `webhook.created_by`, `references app_user(id)`
///   (`migrations/0152_webhook.sql:25`) — "who set this endpoint up";
/// - `job.enqueued_by` on a manual redelivery, documented in
///   `migrations/0060_queue_job.sql:32` as "user.id when operator-triggered,
///   else NULL" — "who pressed redeliver".
///
/// A key creating an endpoint or replaying a delivery is exactly what a key is
/// for; recording it as its minter having done so is a fabricated record, and
/// after the fact it is indistinguishable from the minter having done it.
/// Neither table has an `actor_kind` column, so `None` here is the whole of the
/// honest answer, and the credential that acted stays attributable through the
/// audit log, which records the credential and its owner.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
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
    fn a_key_creates_an_endpoint_and_redelivers_as_nobody() {
        // The two accessors answer different questions and this pins the
        // difference: `user_id()` still names the minter, which is what the
        // audit log wants, while `acting_person` answers "was a human at the
        // keyboard" — which is what `webhook.created_by` and `job.enqueued_by`
        // claim.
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
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn a_cursor_round_trips() {
        let at = DateTime::parse_from_rfc3339("2026-08-05T14:32:11.482Z")
            .expect("a literal timestamp")
            .with_timezone(&Utc);
        let id = WebhookId::new();
        let token = encode_cursor(at, id);
        let (back_at, back_id): (DateTime<Utc>, WebhookId) = parse_cursor(Some(&token))
            .expect("decodes")
            .expect("present");
        assert_eq!(back_at, at);
        assert_eq!(back_id, id);
    }

    #[test]
    fn a_forged_cursor_is_refused_rather_than_producing_a_wrong_page() {
        for token in ["not-base64!!", "aGVsbG8", "MjAyNi0wOC0wNQ"] {
            let decoded: Result<Option<(DateTime<Utc>, WebhookId)>, _> = parse_cursor(Some(token));
            assert!(decoded.is_err(), "`{token}` must not decode");
        }
        let absent: Option<(DateTime<Utc>, WebhookId)> =
            parse_cursor(None).expect("no cursor is fine");
        assert!(absent.is_none());
    }

    #[test]
    fn a_limit_outside_the_range_is_an_error_and_not_a_clamp() {
        // Silently clamping means a client asking for 10 000 gets 200 and never
        // learns the rest of the page exists.
        assert_eq!(clamp_limit(None).expect("default"), DEFAULT_LIMIT);
        assert_eq!(clamp_limit(Some(1)).expect("min"), 1);
        assert_eq!(clamp_limit(Some(MAX_LIMIT)).expect("max"), MAX_LIMIT);
        assert!(clamp_limit(Some(0)).is_err());
        assert!(clamp_limit(Some(-1)).is_err());
        assert!(clamp_limit(Some(MAX_LIMIT + 1)).is_err());
    }

    #[test]
    fn an_ssrf_refusal_is_a_field_error_that_names_the_range() {
        let denial = tp_mail::egress::EgressDenial {
            purpose: tp_mail::egress::Purpose::Webhook,
            host: "169.254.169.254".to_owned(),
            addr: None,
            reason: tp_mail::egress::DenialReason::Reserved("link-local (cloud metadata)"),
        };
        let error = map_error(WebhookError::Blocked(denial));
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        let rendered = format!("{error:?}");
        assert!(
            rendered.contains("link-local"),
            "the operator must be told which range refused them: {rendered}"
        );
    }

    #[test]
    fn a_missing_endpoint_is_a_404_and_never_a_403() {
        // A 403 confirms the resource exists, which is a cross-workspace
        // information leak.
        assert_eq!(
            map_error(WebhookError::NotFound).code(),
            ErrorCode::NotFound
        );
    }

    #[test]
    fn a_missing_keyring_is_reported_as_a_disabled_feature_not_an_internal_error() {
        assert_eq!(
            map_error(WebhookError::NoKeyring).code(),
            ErrorCode::FeatureDisabled
        );
    }
}
