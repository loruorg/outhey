//! `reports` endpoints: the definitions page, and the deliverability report.
//!
//! # Why definitions are an endpoint and not a help article
//!
//! Every export embeds a metric's `definition_hash`. Two operators comparing
//! screens, or a client comparing this month's report to last month's, can
//! legitimately disagree about the same metric if a definition moved underneath
//! them — and without a hash they would argue about it instead of noticing it.
//! `GET /reports/definitions` is the artefact that makes the hash meaningful:
//! the numerator, the denominator, the window rule, the sample floor, the
//! caveat, and the hash over the first four plus the unit.
//!
//! # Why the deliverability report names what it cannot measure
//!
//! Omitting an unmeasurable metric is what lets an agency quietly hide that
//! complaint rate was never measurable for most of a period — a client cannot
//! ask about a metric they cannot see. So every failure class this product knows
//! about appears in the response, and the ones with no measurement carry a
//! `measurable: false` and a sentence saying why.

use axum::Json;
use axum::extract::{Query, State};
use tp_app::services::analytics::{AnalyticsService, thousands};
use tp_app::services::identity::Principal;
use tp_db::repo::report_schedule as schedule;
use tp_domain::auth::Permission;
use tp_domain::ids::UserId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::ApiError;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::analytics::RangeParams;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(metric_definitions))
        .routes(routes!(deliverability_report))
        .routes(routes!(get_schedule, set_schedule))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ScheduleInput {
    cadence: String,
    enabled: bool,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ScheduleView {
    cadence: String,
    enabled: bool,
    next_run_at: Option<chrono::DateTime<chrono::Utc>>,
    last_run_at: Option<chrono::DateTime<chrono::Utc>>,
    reports: Vec<String>,
}

fn recipient(scoped: &Scoped) -> Result<UserId, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)?;
    match scoped.principal() {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            crate::ErrorCode::NotFound,
            "Sign in to manage your personal reports.",
        )),
    }
}

#[utoipa::path(get, path = "/reports/schedule", tag = "reports",
    responses((status = 200, description = "Personal report schedule and latest summaries", body = ScheduleView)))]
async fn get_schedule(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<ScheduleView>, ApiError> {
    let user = recipient(&scoped)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = schedule::get(&mut conn, workspace, user).await?;
    let reports = schedule::history(&mut conn, workspace, user).await?;
    Ok(Json(ScheduleView {
        enabled: row.as_ref().is_some_and(|r| r.enabled),
        next_run_at: row.as_ref().filter(|r| r.enabled).map(|r| r.next_run_at),
        last_run_at: row.as_ref().and_then(|r| r.last_run_at),
        cadence: row.map_or_else(|| "weekly".to_owned(), |r| r.cadence),
        reports,
    }))
}

#[utoipa::path(put, path = "/reports/schedule", tag = "reports", request_body = ScheduleInput,
    responses((status = 204, description = "Updated personal report schedule"),
              (status = 422, description = "Unknown cadence")))]
async fn set_schedule(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    crate::extract::Json(body): crate::extract::Json<ScheduleInput>,
) -> Result<axum::http::StatusCode, ApiError> {
    let user = recipient(&scoped)?;
    let next = tp_app::jobs::report_schedule::next_run(&body.cadence, state.ctx.now()).ok_or_else(
        || {
            ApiError::field(
                "/cadence",
                "invalid_cadence",
                "Choose daily, weekly or monthly.",
            )
        },
    )?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    schedule::save(
        &mut conn,
        scoped.tenant.workspace_id,
        user,
        &body.cadence,
        body.enabled,
        next,
    )
    .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// One published definition, as the definitions page renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DefinitionView {
    /// Always `"metric_definition"`.
    pub object: &'static str,
    /// Stable key. The anchor an explain drawer links to.
    pub key: String,
    /// Human title.
    pub title: String,
    /// `count`, `rate`, `currency_cents` or `seconds`.
    pub unit: String,
    /// What the numerator counts, in words.
    pub numerator: String,
    /// What the denominator counts. `null` for a count metric.
    pub denominator: Option<String>,
    /// How the window is applied, in words.
    pub window_rule: String,
    /// Below this denominator the value is reported as not yet readable.
    pub sample_floor: i32,
    /// Rendered inline wherever the metric appears.
    pub caveat: Option<String>,
    /// `high`, `medium` or `low`.
    pub reliability: String,
    /// Whether this metric may lead a response ordering.
    pub headline_allowed: bool,
    /// Bumped when the definition changes in a way that breaks comparability.
    pub registry_version: i32,
    /// sha256 over `(key, numerator, denominator, window_rule, unit,
    /// sample_floor)`, hex-encoded. Embedded in every export.
    pub definition_hash: String,
}

/// The definitions page.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DefinitionsResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The published registry, ordered by key.
    pub data: Vec<DefinitionView>,
    /// Rendered at the top of the page and at the top of every export.
    pub preamble: &'static str,
}

/// The sentence the definitions page and every export lead with.
const PREAMBLE: &str = "These are the exact definitions every number in this workspace is computed \
                        from. Each carries a hash over its numerator, denominator, window rule, \
                        unit and sample floor; every export embeds that hash, so two reports that \
                        disagree can be shown to be measuring different things rather than argued \
                        about.";

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

/// The published metric registry.
#[utoipa::path(
    get,
    path = "/reports/definitions",
    tag = "reports",
    responses(
        (status = 200, description = "Every published metric, with its definition hash",
             body = DefinitionsResponse),
    ),
)]
async fn metric_definitions(
    State(state): State<AppState>,
    _scoped: Scoped,
) -> Result<Json<DefinitionsResponse>, ApiError> {
    let rows = AnalyticsService::new(state.ctx.clone())
        .definitions()
        .await
        .map_err(crate::v1::analytics::map_service_error)?;

    Ok(Json(DefinitionsResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| DefinitionView {
                object: "metric_definition",
                key: row.key,
                title: row.title,
                unit: row.unit,
                numerator: row.numerator,
                denominator: row.denominator,
                window_rule: row.window_rule,
                sample_floor: row.sample_floor,
                caveat: row.caveat,
                reliability: row.reliability,
                headline_allowed: row.headline_allowed,
                registry_version: row.registry_version,
                definition_hash: hex(&row.definition_hash),
            })
            .collect(),
        preamble: PREAMBLE,
    }))
}

/// One row of the failure taxonomy.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TaxonomyRow {
    /// `hard`, `soft`, `policy_reputation_content`, `rate_limit`, `tls`.
    pub class: &'static str,
    /// What this class means, and what the system does about it.
    pub meaning: &'static str,
    /// The count in the window.
    pub count: i64,
    /// The count over attempts, or `null` when nothing was attempted.
    pub rate: Option<f64>,
    /// The count and denominator together, so a percentage is never alone.
    pub formatted: String,
    /// Whether this class suppresses the lead. A policy block never does.
    pub suppresses_lead: bool,
}

/// A metric we cannot measure, named rather than omitted.
#[derive(Debug, Clone, Copy, serde::Serialize, utoipa::ToSchema)]
pub struct NamedAbsence {
    /// The metric key.
    pub key: &'static str,
    /// Always `false`. Present so a client cannot mistake the row for a value.
    pub measurable: bool,
    /// Why, in a sentence a client can read.
    pub reason: &'static str,
    /// What would make it measurable.
    pub remedy: &'static str,
}

/// The deliverability report.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DeliverabilityResponse {
    /// Always `"deliverability_report"`.
    pub object: &'static str,
    /// First day, inclusive.
    pub from: chrono::NaiveDate,
    /// Last day, inclusive.
    pub to: chrono::NaiveDate,
    /// Transmissions attempted in the window.
    pub attempted: i64,
    /// Transmissions accepted.
    pub accepted: i64,
    /// The failure taxonomy, every class present even at zero.
    pub taxonomy: Vec<TaxonomyRow>,
    /// The reputation metrics, each explaining itself.
    pub metrics: serde_json::Value,
    /// What is not measurable here, and why.
    pub named_absences: Vec<NamedAbsence>,
    /// How far behind the rollup was when this was computed.
    pub rollup_lag_seconds: i64,
}

/// The metrics this report surfaces from the overview, in order.
const REPORTED_METRICS: &[&str] = &[
    "delivery_rate",
    "bounce_rate",
    "complaint_rate",
    "unsubscribe_rate",
];

/// The absences this product refuses to hide.
const ABSENCES: &[NamedAbsence] = &[
    NamedAbsence {
        key: "inbox_placement",
        measurable: false,
        reason: "No sender-side signal can tell you where a message landed at a stranger's \
                 provider. Acceptance at the SMTP conversation is not placement, and anything \
                 presented as an inbox-placement percentage for cold traffic is inferred, not \
                 measured.",
        remedy: "Run a placement test against seed mailboxes you control, and read it as a sample \
                 of those mailboxes rather than of your whole audience.",
    },
    NamedAbsence {
        key: "gmail_complaint_rate",
        measurable: false,
        reason: "Gmail publishes no per-message feedback loop, so Gmail recipients do not appear \
                 in the complaint numerator at all. Volume delivered to Gmail is unmeasured for \
                 complaints — not clean.",
        remedy: "Connect Google Postmaster Tools.",
    },
    NamedAbsence {
        key: "dmarc_pass_rate",
        measurable: false,
        reason: "Authentication pass rate is computed from DMARC aggregate reports. With no \
                 reports arriving, this reports nothing rather than 100%.",
        remedy: "Publish a DMARC record with a `rua` address pointed at this instance.",
    },
];

/// Bounce classes, complaint rate, deferrals and what we cannot see.
#[utoipa::path(
    get,
    path = "/reports/deliverability",
    tag = "reports",
    params(RangeParams),
    responses(
        (status = 200, description = "The failure taxonomy with a distinct system response per \
             class, the reputation metrics, and the named absences",
             body = DeliverabilityResponse),
    ),
)]
async fn deliverability_report(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<RangeParams>,
) -> Result<Json<DeliverabilityResponse>, ApiError> {
    let today = state.ctx.now().date_naive();
    let window = crate::v1::analytics::window_from(&params, today)?;
    let overview = AnalyticsService::new(state.ctx.clone())
        .overview(&scoped.tenant, scoped.principal(), window)
        .await
        .map_err(crate::v1::analytics::map_service_error)?;

    let m = overview.measures;
    let taxonomy = vec![
        row(
            "hard",
            "The address does not exist. The lead is suppressed permanently, because sending \
             again is what turns a list problem into a domain problem.",
            m.hard_bounce,
            m.attempted,
            true,
        ),
        row(
            "soft",
            "A transient failure. The lead is not suppressed on the first occurrence; a streak \
             escalates. Soft bounces are excluded from bounce rate.",
            m.soft_bounce,
            m.attempted,
            false,
        ),
        row(
            "policy_reputation_content",
            "The receiver refused this mail because of who sent it or what it said, not because \
             of who it was for. The lead is never suppressed for a sender-side block.",
            m.block,
            m.attempted,
            false,
        ),
        row(
            "rate_limit",
            "The receiver asked for less, not for none. A capacity signal, not a bounce, and it \
             never counts against bounce rate.",
            m.throttle,
            m.attempted,
            false,
        ),
        row(
            "tls",
            "The connection could not be secured. Whether this blocks the send depends on the \
             workspace's never-send-in-the-clear setting.",
            m.tls_fail,
            m.attempted,
            false,
        ),
        row(
            "deferred",
            "A 4.x.x soft failure at the conversation. Deferrals precede blocks, which is why \
             they are reported rather than folded into a success.",
            m.deferred,
            m.attempted,
            false,
        ),
    ];

    let metrics: Vec<_> = overview
        .metrics
        .iter()
        .filter(|metric| REPORTED_METRICS.contains(&metric.key))
        .collect();

    Ok(Json(DeliverabilityResponse {
        object: "deliverability_report",
        from: overview.from,
        to: overview.to,
        attempted: m.attempted,
        accepted: m.accepted,
        taxonomy,
        metrics: serde_json::to_value(metrics).map_err(|error| {
            ApiError::new(crate::error::ErrorCode::InternalError).with_source(error)
        })?,
        named_absences: ABSENCES.to_vec(),
        rollup_lag_seconds: overview.rollup_lag_seconds,
    }))
}

/// Build one taxonomy row, with its rate rendered beside its denominator.
fn row(
    class: &'static str,
    meaning: &'static str,
    count: i64,
    attempted: i64,
    suppresses_lead: bool,
) -> TaxonomyRow {
    let rate = tp_app::services::analytics::rate(count, attempted);
    TaxonomyRow {
        class,
        meaning,
        count,
        rate,
        formatted: match rate {
            Some(value) => format!(
                "{:.2}% · {} of {}",
                value * 100.0,
                thousands(count),
                thousands(attempted)
            ),
            None => "no data · 0 of 0".to_owned(),
        },
        suppresses_lead,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_is_lowercase_and_fixed_width() {
        assert_eq!(hex(&[0x00, 0x0a, 0xff]), "000aff");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn a_taxonomy_row_always_carries_its_denominator() {
        let r = row("hard", "meaning", 12, 4_000, true);
        assert_eq!(r.formatted, "0.30% · 12 of 4,000");
        assert!(r.suppresses_lead);

        let empty = row("hard", "meaning", 0, 0, true);
        assert_eq!(empty.rate, None);
        assert!(empty.formatted.starts_with("no data"));
    }

    #[test]
    fn a_policy_block_never_suppresses_the_lead() {
        // Suppressing a valid lead because a receiver refused *us* is one of the
        // two errors that burn domains; the other is hammering a domain that
        // policy-blocked us. A binary bounced/not-bounced makes them
        // indistinguishable, which is why the taxonomy carries this flag.
        let blocked = row("policy_reputation_content", "m", 5, 100, false);
        assert!(!blocked.suppresses_lead);
        let limited = row("rate_limit", "m", 5, 100, false);
        assert!(!limited.suppresses_lead);
    }

    #[test]
    fn every_named_absence_says_why_and_what_would_fix_it() {
        assert!(!ABSENCES.is_empty());
        for absence in ABSENCES {
            assert!(!absence.measurable);
            assert!(!absence.reason.is_empty(), "{}", absence.key);
            assert!(!absence.remedy.is_empty(), "{}", absence.key);
        }
    }

    #[test]
    fn the_preamble_explains_the_hash_rather_than_decorating_the_page() {
        assert!(PREAMBLE.contains("hash"));
        assert!(PREAMBLE.contains("export"));
    }

    #[tokio::test]
    async fn the_report_routes_appear_in_the_openapi_document() {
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
        assert!(paths.contains_key("/reports/definitions"));
        assert!(paths.contains_key("/reports/deliverability"));
        for method in ["get", "put"] {
            assert!(paths["/reports/schedule"][method].is_object());
        }
    }
}
