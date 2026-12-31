//! `analytics` endpoints.
//!
//! Every response here is designed to be readable **with every AI feature
//! turned off**. A tile is not a number; it is a number, its numerator and
//! denominator in words and counts, what can distort it, what good looks like,
//! whether this one is good, and what to do — all computed server-side by
//! `tp_app::services::analytics`, all deterministic, none of it model output.
//!
//! Three rules are enforced here rather than left to the client:
//!
//! 1. **Open rate is never first.** The service sorts headline-eligible metrics
//!    ahead of the rest and open rate is the only metric with
//!    `headline_allowed = false`, so it lands last in every response ordering.
//! 2. **A rate always carries its denominator.** `formatted` is
//!    `3.40% · 142 of 4,180`, and `value` is `null` — not `0` — when the
//!    denominator is zero.
//! 3. **Evidence is reachable from the number.** `/analytics/messages/{id}`
//!    returns the whole life of one transmission including the verbatim SMTP
//!    transcript, the DSN and the enhanced status code. No hosted vendor offers
//!    that; self-hosting is what makes it possible.

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::NaiveDate;
use tp_app::services::analytics::{AnalyticsError, AnalyticsService, Window};
use tp_db::repo::analytics as repo;
use tp_domain::ids::{CampaignId, IncidentId, MailboxId, ScheduledSendId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::Scoped;

/// The largest incident page this endpoint serves.
const MAX_INCIDENTS: i64 = 200;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(analytics_overview))
        .routes(routes!(analytics_daily))
        .routes(routes!(analytics_movers))
        .routes(routes!(campaign_analytics))
        .routes(routes!(mailbox_analytics))
        .routes(routes!(mailbox_health))
        .routes(routes!(message_timeline))
        .routes(routes!(message_transcript))
        .routes(routes!(list_incidents))
        .routes(routes!(get_incident))
}

/// Map a service error onto the problem catalogue.
///
/// A bad range and an unknown timezone are `422`, not `400`: the request was
/// well-formed and we could not act on it, which is exactly what 422 means.
pub fn map_service_error(error: AnalyticsError) -> ApiError {
    match error {
        AnalyticsError::Db(error) => ApiError::from(error),
        AnalyticsError::Auth(error) => map_auth_error(error),
        AnalyticsError::Range(detail) => ApiError::with_detail(ErrorCode::ValidationFailed, detail),
        AnalyticsError::Timezone(zone) => ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!("`{zone}` is not an IANA timezone"),
        ),
        AnalyticsError::NotFound(_) => ApiError::new(ErrorCode::NotFound),
    }
}

/// The window every endpoint here accepts.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct RangeParams {
    /// First day, inclusive. Defaults to 27 days before `to`.
    pub from: Option<NaiveDate>,
    /// Last day, inclusive. Defaults to today in `timezone`.
    pub to: Option<NaiveDate>,
    /// IANA zone the local day is resolved in. Defaults to `UTC`.
    pub timezone: Option<String>,
}

impl RangeParams {
    /// Resolve into a window, defaulting to 28 days ending today.
    ///
    /// 28 and not 30, because 28 contains exactly four of every weekday and
    /// cold-email volume is weekday-shaped. 30 is available by naming `from`.
    fn window(&self, today: NaiveDate) -> Result<Window, ApiError> {
        window_from(self, today)
    }
}

/// Resolve a range into a window.
///
/// Free function as well as a method so `reports.rs` can reuse the one
/// definition of "what the default window is" rather than growing a second.
pub fn window_from(params: &RangeParams, today: NaiveDate) -> Result<Window, ApiError> {
    let timezone = params.timezone.as_deref().unwrap_or("UTC");
    let to = params.to.unwrap_or(today);
    match params.from {
        Some(from) => Window::new(from, to, timezone),
        None => Window::default_ending(to, timezone),
    }
    .map_err(map_service_error)
}

/// A metric-carrying response.
///
/// The metric objects are deep and fully documented by the service; rendering
/// them as `Object` in the OpenAPI document keeps one definition of their shape
/// rather than two that can disagree.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct OverviewResponse {
    /// Always `"analytics_overview"`.
    pub object: &'static str,
    /// The overview, including its metric tiles and their explanations.
    pub data: serde_json::Value,
}

/// A daily series.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SeriesResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// One entry per day with data, ascending. Days with no activity are
    /// absent rather than zero-filled: the client knows the range it asked for
    /// and a zero it did not measure is a claim we are not making.
    pub data: serde_json::Value,
}

/// A generic single-object response.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ObjectResponse {
    /// The object's discriminator.
    pub object: &'static str,
    /// The payload.
    pub data: serde_json::Value,
}

/// A generic list response.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: serde_json::Value,
}

/// Serialise a service value, or fail loudly rather than returning half a page.
fn body<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
}

/// The workspace roll-up, with every metric explaining itself.
#[utoipa::path(
    get,
    path = "/analytics/overview",
    tag = "analytics",
    params(RangeParams),
    responses(
        (status = 200, description = "Metric tiles, each with its numerator, denominator, \
             badges, baseline, delta and the five explanation slots", body = OverviewResponse),
        (status = 422, description = "The range is backwards, too long, or names an unknown zone"),
    ),
)]
async fn analytics_overview(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<RangeParams>,
) -> Result<Json<OverviewResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let window = params.window(today)?;
    let overview = AnalyticsService::new(state.ctx.clone())
        .overview(&scoped.tenant, scoped.principal(), window)
        .await
        .map_err(map_service_error)?;
    Ok(Json(OverviewResponse {
        object: "analytics_overview",
        data: body(&overview)?,
    }))
}

/// Filters for the daily series.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct SeriesParams {
    /// First day, inclusive.
    pub from: Option<NaiveDate>,
    /// Last day, inclusive.
    pub to: Option<NaiveDate>,
    /// IANA zone.
    pub timezone: Option<String>,
    /// Narrow to one campaign.
    #[param(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// Narrow to one mailbox. Ignored when `campaign_id` is present, because a
    /// grain that is neither of the two rolled-up grains would have to be
    /// computed from raw events on the request path.
    #[param(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
}

/// The daily series behind the trend chart.
#[utoipa::path(
    get,
    path = "/analytics/daily",
    tag = "analytics",
    params(SeriesParams),
    responses(
        (status = 200, description = "One row per day with activity, ascending", body = SeriesResponse),
        (status = 422, description = "The range is backwards, too long, or names an unknown zone"),
    ),
)]
async fn analytics_daily(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<SeriesParams>,
) -> Result<Json<SeriesResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let range = RangeParams {
        from: params.from,
        to: params.to,
        timezone: params.timezone.clone(),
    };
    let window = range.window(today)?;
    let series = AnalyticsService::new(state.ctx.clone())
        .series(
            &scoped.tenant,
            scoped.principal(),
            params.campaign_id,
            params.mailbox_id,
            window,
        )
        .await
        .map_err(map_service_error)?;
    Ok(Json(SeriesResponse {
        object: "list",
        data: body(&series)?,
    }))
}

/// Which decomposition to compute.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct MoversParams {
    /// The metric to explain. Must be a rate.
    pub metric: String,
    /// `campaign` (default), `mailbox` or `step_variant`. One at a time: the
    /// rate/mix identity only balances within a single partition of the volume.
    pub dimension: Option<String>,
    /// Narrow the `step_variant` dimension to one campaign.
    #[param(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// First day, inclusive.
    pub from: Option<NaiveDate>,
    /// Last day, inclusive.
    pub to: Option<NaiveDate>,
    /// IANA zone.
    pub timezone: Option<String>,
}

/// "What moved it" — the rate/mix decomposition, with a reconciliation line.
///
/// Fetched on drawer open rather than embedded in every tile: an overview with
/// ten tiles would otherwise pay for ten decompositions nobody opened.
#[utoipa::path(
    get,
    path = "/analytics/movers",
    tag = "analytics",
    params(MoversParams),
    responses(
        (status = 200, description = "Top movers by absolute contribution, plus \
             `everything else`, and a reconciliation line that balances", body = ObjectResponse),
        (status = 422, description = "Unknown metric, unknown dimension, or a count metric"),
    ),
)]
async fn analytics_movers(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<MoversParams>,
) -> Result<Json<ObjectResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let range = RangeParams {
        from: params.from,
        to: params.to,
        timezone: params.timezone.clone(),
    };
    let window = range.window(today)?;
    let dimension_name = params.dimension.as_deref().unwrap_or("campaign");
    let dimension = repo::Dimension::parse(dimension_name).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{dimension_name}` is not a decomposition dimension; use campaign, mailbox or \
                 step_variant"
            ),
        )
    })?;

    let mut decomposition = AnalyticsService::new(state.ctx.clone())
        .decomposition(
            &scoped.tenant,
            scoped.principal(),
            &params.metric,
            dimension,
            params.campaign_id,
            window,
        )
        .await
        .map_err(map_service_error)?;
    decomposition.dimension = dimension.as_str();

    Ok(Json(ObjectResponse {
        object: "decomposition",
        data: body(&decomposition)?,
    }))
}

/// One campaign's metrics.
#[utoipa::path(
    get,
    path = "/analytics/campaigns/{campaign_id}",
    tag = "analytics",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        RangeParams,
    ),
    responses(
        (status = 200, description = "The same metric set, scoped to one campaign", body = OverviewResponse),
    ),
)]
async fn campaign_analytics(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<CampaignId>,
    Query(params): Query<RangeParams>,
) -> Result<Json<OverviewResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let window = params.window(today)?;
    let overview = AnalyticsService::new(state.ctx.clone())
        .campaign_overview(&scoped.tenant, scoped.principal(), campaign_id, window)
        .await
        .map_err(map_service_error)?;
    Ok(Json(OverviewResponse {
        object: "analytics_overview",
        data: body(&overview)?,
    }))
}

/// One mailbox's metrics.
#[utoipa::path(
    get,
    path = "/analytics/mailboxes/{mailbox_id}",
    tag = "analytics",
    params(
        ("mailbox_id" = String, Path, description = "The mailbox"),
        RangeParams,
    ),
    responses(
        (status = 200, description = "The same metric set, scoped to one mailbox", body = OverviewResponse),
    ),
)]
async fn mailbox_analytics(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(mailbox_id): Path<MailboxId>,
    Query(params): Query<RangeParams>,
) -> Result<Json<OverviewResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let window = params.window(today)?;
    let overview = AnalyticsService::new(state.ctx.clone())
        .mailbox_overview(&scoped.tenant, scoped.principal(), mailbox_id, window)
        .await
        .map_err(map_service_error)?;
    Ok(Json(OverviewResponse {
        object: "analytics_overview",
        data: body(&overview)?,
    }))
}

/// A mailbox's health, with every input, weight and contribution.
///
/// There is deliberately no composite score. Clicking a mailbox's standing
/// returns the named signals, whether each was measured at all, the rotation
/// ladder, and how much each rung reduced the weight — because a blended number
/// can only fail in the direction that matters.
#[utoipa::path(
    get,
    path = "/analytics/mailboxes/{mailbox_id}/health",
    tag = "analytics",
    params(("mailbox_id" = String, Path, description = "The mailbox")),
    responses(
        (status = 200, description = "Signals, ladder rungs, contributions and evidence \
             queries", body = ObjectResponse),
    ),
)]
async fn mailbox_health(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(mailbox_id): Path<MailboxId>,
) -> Result<Json<ObjectResponse>, ApiError> {
    let health = AnalyticsService::new(state.ctx.clone())
        .mailbox_health(&scoped.tenant, scoped.principal(), mailbox_id)
        .await
        .map_err(map_service_error)?;
    Ok(Json(ObjectResponse {
        object: "mailbox_health",
        data: body(&health)?,
    }))
}

/// The whole life of one message: queued → delivered → bounced or replied.
///
/// Attempts carry the SMTP code, the RFC 3463 enhanced status code and the
/// receiver's verbatim response. Bounces carry the DSN's diagnostic text, the
/// classifier arm that fired and how the DSN was correlated back to the send.
#[utoipa::path(
    get,
    path = "/analytics/messages/{scheduled_send_id}",
    tag = "analytics",
    params(("scheduled_send_id" = String, Path, description = "The outbox row")),
    responses(
        (status = 200, description = "Attempts, events and bounces, oldest first", body = ObjectResponse),
        (status = 404, description = "No such message in this workspace"),
    ),
)]
async fn message_timeline(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(scheduled_send_id): Path<ScheduledSendId>,
) -> Result<Json<ObjectResponse>, ApiError> {
    let timeline = AnalyticsService::new(state.ctx.clone())
        .message_timeline(&scoped.tenant, scoped.principal(), scheduled_send_id)
        .await
        .map_err(map_service_error)?;
    Ok(Json(ObjectResponse {
        object: "message_timeline",
        data: body(&timeline)?,
    }))
}

/// The verbatim SMTP conversation for one attempt.
///
/// `AUTH` arguments were redacted at capture, never at display: direct SQL
/// access to your own instance is a feature of this product, so a redaction that
/// only existed in the renderer would be theatre.
///
/// `410` when the transcript existed and the retention pass dropped it — which
/// is a different fact from "there was never one", and the two must not render
/// the same way.
#[utoipa::path(
    get,
    path = "/analytics/attempts/{attempt_id}/transcript",
    tag = "analytics",
    params(("attempt_id" = String, Path, description = "The send attempt")),
    responses(
        (status = 200, description = "The exchange list, TLS parameters, ESMTP \
             capabilities and the final response lines", body = ObjectResponse),
        (status = 410, description = "The transcript is no longer retained"),
    ),
)]
async fn message_transcript(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(attempt_id): Path<uuid::Uuid>,
) -> Result<Json<ObjectResponse>, ApiError> {
    let transcript = AnalyticsService::new(state.ctx.clone())
        .transcript(&scoped.tenant, scoped.principal(), attempt_id)
        .await
        .map_err(map_service_error)?
        .ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::TranscriptExpired,
                "no transcript is retained for this attempt. Successful sends are captured as a \
                 bounded sample; every failure and deferral is captured in full and kept.",
            )
        })?;
    Ok(Json(ObjectResponse {
        object: "smtp_transcript",
        data: body(&transcript)?,
    }))
}

/// Filters for the incident feed.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct IncidentParams {
    /// Only live incidents. Default `true`.
    pub open: Option<bool>,
    /// Page size, 1–200. Default 50.
    pub limit: Option<i64>,
}

/// The alert feed: what fired, what it did, and the evidence it did it on.
#[utoipa::path(
    get,
    path = "/analytics/incidents",
    tag = "analytics",
    params(IncidentParams),
    responses(
        (status = 200, description = "Incidents, newest first", body = ListResponse),
    ),
)]
async fn list_incidents(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<IncidentParams>,
) -> Result<Json<ListResponse>, ApiError> {
    let limit = params.limit.unwrap_or(50).clamp(1, MAX_INCIDENTS);
    let rows = AnalyticsService::new(state.ctx.clone())
        .incidents(
            &scoped.tenant,
            scoped.principal(),
            params.open.unwrap_or(true),
            limit,
        )
        .await
        .map_err(map_service_error)?;
    Ok(Json(ListResponse {
        object: "list",
        data: body(&rows)?,
    }))
}

/// One incident, as a permanent record.
///
/// The rule as it read at fire time, the value and window that fired it, the
/// frozen evidence snapshot, the automated action and its time — one JSON
/// document an agency can hand a client as the complete account of what
/// happened.
#[utoipa::path(
    get,
    path = "/analytics/incidents/{incident_id}",
    tag = "analytics",
    params(("incident_id" = String, Path, description = "The incident")),
    responses(
        (status = 200, description = "The incident and its frozen evidence", body = ObjectResponse),
        (status = 404, description = "No such incident in this workspace"),
    ),
)]
async fn get_incident(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(incident_id): Path<IncidentId>,
) -> Result<Json<ObjectResponse>, ApiError> {
    let row = AnalyticsService::new(state.ctx.clone())
        .incident(&scoped.tenant, scoped.principal(), incident_id)
        .await
        .map_err(map_service_error)?;
    Ok(Json(ObjectResponse {
        object: "incident",
        data: body(&row)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 8, 6).expect("valid date")
    }

    #[test]
    fn the_default_window_is_twenty_eight_days_ending_today() {
        let window = RangeParams::default().window(today()).expect("valid");
        assert_eq!(window.days(), 28);
        assert_eq!(window.to, today());
        assert_eq!(
            window.from,
            NaiveDate::from_ymd_opt(2026, 7, 10).expect("valid")
        );
    }

    #[test]
    fn a_named_range_is_honoured_and_a_backwards_one_is_refused() {
        let params = RangeParams {
            from: Some(NaiveDate::from_ymd_opt(2026, 7, 1).expect("valid")),
            to: Some(NaiveDate::from_ymd_opt(2026, 7, 30).expect("valid")),
            timezone: Some("Europe/Berlin".to_owned()),
        };
        let window = params.window(today()).expect("valid");
        assert_eq!(window.days(), 30);

        let backwards = RangeParams {
            from: Some(NaiveDate::from_ymd_opt(2026, 7, 30).expect("valid")),
            to: Some(NaiveDate::from_ymd_opt(2026, 7, 1).expect("valid")),
            timezone: None,
        };
        assert_eq!(
            backwards
                .window(today())
                .expect_err("must be refused")
                .code(),
            ErrorCode::ValidationFailed
        );
    }

    #[test]
    fn an_unknown_timezone_is_named_rather_than_silently_defaulted() {
        let params = RangeParams {
            from: None,
            to: None,
            timezone: Some("Mars/Olympus".to_owned()),
        };
        assert_eq!(
            params.window(today()).expect_err("must be refused").code(),
            ErrorCode::InvalidEnumValue
        );
    }

    #[test]
    fn a_range_longer_than_the_ceiling_is_refused() {
        let params = RangeParams {
            from: Some(NaiveDate::from_ymd_opt(2024, 1, 1).expect("valid")),
            to: Some(NaiveDate::from_ymd_opt(2026, 1, 1).expect("valid")),
            timezone: None,
        };
        assert_eq!(
            params.window(today()).expect_err("must be refused").code(),
            ErrorCode::ValidationFailed
        );
    }

    #[tokio::test]
    async fn every_analytics_route_appears_in_the_openapi_document() {
        let app = crate::router::router(crate::test_support::ctx(), None);
        let response = tower::ServiceExt::oneshot(
            app,
            http::Request::builder()
                .uri("/api/v1/openapi.json")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        let paths = document["paths"].as_object().expect("paths");
        for path in [
            "/analytics/overview",
            "/analytics/daily",
            "/analytics/movers",
            "/analytics/campaigns/{campaign_id}",
            "/analytics/mailboxes/{mailbox_id}",
            "/analytics/mailboxes/{mailbox_id}/health",
            "/analytics/messages/{scheduled_send_id}",
            "/analytics/attempts/{attempt_id}/transcript",
            "/analytics/incidents",
            "/analytics/incidents/{incident_id}",
        ] {
            assert!(paths.contains_key(path), "{path} is missing");
        }
    }
}
