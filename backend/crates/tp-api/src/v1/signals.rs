//! `health_signals` endpoints: the evidence behind "this mailbox is not ready".
//!
//! # What this surface is
//!
//! `0086_health_signals.sql` seeds nine named conditions and computes one row
//! per `(mailbox, signal)`. `GET /mailboxes/{id}/health` has always read one
//! mailbox's worth. What had no HTTP surface at all is the fleet: the
//! catalogue as this workspace has configured it, every observation across
//! every mailbox, the per-signal breakdown, and the daily history behind a
//! series. An operator with two hundred mailboxes could not ask "which ones are
//! held back, by which condition, and by how much" without opening two hundred
//! pages.
//!
//! # No composite score, here or anywhere
//!
//! design-ux-flows.md C1 settles this against `flow-analytics` §7: a blended
//! 0–100 health number does not ship, because the only way it can fail is the
//! way the category's loudest complaint describes — it reads healthy while mail
//! is landing in spam. So nothing in this module returns a score. Every row
//! carries the four things that make a claim arguable:
//!
//! * **which signal**, with the sentence saying where the number comes from;
//! * **its threshold**, read from the observation row rather than the
//!   catalogue, because thresholds are snapshotted at evaluation time and
//!   history must not rewrite itself when somebody edits the policy;
//! * **the observed value**, or an explicit `no_data(reason)`;
//! * **the sample** — numerator, denominator, and the share of the window's
//!   volume the measurement actually covers.
//!
//! [`ObservationView::distance_from_action`] is the "by how much": the signed
//! amount by which an observation is *worse* than the threshold that acts, in
//! the signal's own unit and in the direction the signal is scored. It is
//! computed from the two numbers in the same row, so it can never disagree with
//! them.
//!
//! # `no_data` is a result, not a gap
//!
//! Two of the nine cannot be measured for the dominant provider: Gmail
//! publishes no per-message complaint feed, and auth pass rate needs DMARC
//! aggregate ingestion. Rendered as `0.0%` or `100%` they would reproduce
//! exactly the failure this design exists to kill, so `value` is `null`,
//! `no_data_reason` names the cause, and `unmeasurable_note` carries the
//! catalogue's own sentence about it. `?attention=true` excludes them, matching
//! the rule that an unmeasured signal never enters the attention ranking.
//!
//! # What is *not* here
//!
//! Intent signals — design-api.md §4.22's `POST /signals/ingest` and
//! `GET /signals` — are a different feature about leads, and no table backs
//! them yet. They are not built, and this module deliberately does not squat on
//! their paths.

use axum::Json;
use axum::extract::{Query, State};
use chrono::{DateTime, NaiveDate, Utc};
use tp_db::repo::health_signal as repo;
use tp_db::repo::mailbox as mailbox_repo;
use tp_domain::auth::Permission;
use tp_domain::ids::MailboxId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::Scoped;

/// The only sort the observation list offers. Freshest evaluation first.
const SORT_COMPUTED: &str = "computed_at";

/// The largest history window the samples table can honestly serve.
///
/// `0086_health_signals.sql` keeps ninety days. Asking for more would return a
/// shorter series than requested without saying so.
pub const MAX_HISTORY_DAYS: i32 = 90;

/// The default history window.
pub const DEFAULT_HISTORY_DAYS: i32 = 30;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_signals))
        .routes(routes!(list_observations))
        .routes(routes!(signal_tally))
        .routes(routes!(signal_history))
}

// ── The catalogue ───────────────────────────────────────────────────────────

/// One named condition, as this workspace has it configured.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SignalDefinitionView {
    /// Always `"health_signal"`.
    pub object: &'static str,
    /// The stable key an observation refers to.
    pub key: String,
    /// Operator-facing label.
    pub label: String,
    /// Where the number comes from. Rendered verbatim in the audit panel; this
    /// is the sentence that makes the signal checkable rather than trusted.
    pub source_description: String,
    /// `trailing_sends` | `trailing_hours` | `trailing_days` | `live`.
    pub window_kind: String,
    /// The window's size in that unit.
    pub window_value: i32,
    /// `lower_is_better` | `higher_is_better` | `binary_clear`.
    pub direction: String,
    /// Where it warns, **after any workspace override**.
    pub threshold_warn: Option<f64>,
    /// Where it acts, after any workspace override.
    pub threshold_action: Option<f64>,
    /// What happens there: `throttle_then_pause`, `pause`, `trend` or
    /// `defect`.
    pub action_at_threshold: String,
    /// Whether it can move the rotation multiplier at all. Warmup reply rate
    /// cannot, deliberately: it can demote a mailbox because the copy is bad.
    pub affects_rotation: bool,
    /// Whether it is a gate — zeroes the weight — rather than a multiplier.
    pub is_gate: bool,
    /// Below this many events the signal reports `no_data` rather than a ratio
    /// computed from four events.
    pub min_sample: i32,
    /// The honest limit, printed on the signal rather than in a footnote.
    pub stated_limit: Option<String>,
    /// What cannot be measured here, and why.
    pub unmeasurable_note: Option<String>,
    /// Whether this workspace has it switched on.
    pub enabled: bool,
    /// The multiplier applied when it is over threshold, when the workspace set
    /// one. `0` means "this signal is a gate for this workspace".
    pub penalty_multiplier: Option<f64>,
}

impl From<&mailbox_repo::SignalDefinitionRow> for SignalDefinitionView {
    fn from(row: &mailbox_repo::SignalDefinitionRow) -> Self {
        Self {
            object: "health_signal",
            key: row.key.clone(),
            label: row.label.clone(),
            source_description: row.source_description.clone(),
            window_kind: row.window_kind.clone(),
            window_value: row.window_value,
            direction: row.direction.clone(),
            threshold_warn: row.threshold_warn,
            threshold_action: row.threshold_action,
            action_at_threshold: row.action_at_threshold.clone(),
            affects_rotation: row.affects_rotation,
            is_gate: row.is_gate,
            min_sample: row.min_sample,
            stated_limit: row.stated_limit.clone(),
            unmeasurable_note: row.unmeasurable_note.clone(),
            enabled: row.enabled,
            penalty_multiplier: row.penalty_multiplier,
        }
    }
}

/// The list envelope for the catalogue, named so the schema is discoverable.
///
/// The handlers return `ListResponse<T>`, which is generic and therefore has no
/// name in the OpenAPI document. A client that cannot see `SignalDefinitionView`
/// or `ObservationView` under `components/schemas` cannot generate a type for
/// the thing this surface exists to return, so each list declares a concrete
/// envelope carrying exactly the fields `ListResponse` serialises. Two structs
/// rather than one generic, because a generic would be the unnamed shape again.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SignalDefinitionListResponse {
    /// Always `"list"`.
    pub object: String,
    /// The rows.
    pub data: Vec<SignalDefinitionView>,
    /// Authoritative "keep paging".
    pub has_more: bool,
    /// The cursor for the next page.
    pub next_cursor: Option<String>,
    /// Reserved for endpoints that support backward paging.
    pub prev_cursor: Option<String>,
    /// **An estimate**, never a fact; `null` when counting is too expensive.
    pub total_estimate: Option<i64>,
}

/// The list envelope for observations. See [`SignalDefinitionListResponse`].
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ObservationListResponse {
    /// Always `"list"`.
    pub object: String,
    /// The rows.
    pub data: Vec<ObservationView>,
    /// Authoritative "keep paging".
    pub has_more: bool,
    /// The cursor for the next page.
    pub next_cursor: Option<String>,
    /// Reserved for endpoints that support backward paging.
    pub prev_cursor: Option<String>,
    /// **An estimate**, never a fact; `null` when counting is too expensive.
    pub total_estimate: Option<i64>,
}

/// The named conditions and the thresholds this workspace is judged against.
///
/// **Not keyset-paginated, and that is deliberate.** `health_signal` is a
/// seeded instance catalogue of nine rows registered in `rls_exempt_table`; it
/// is not a table that grows with use, and its primary key is a text key rather
/// than the uuid the signed-cursor helpers anchor on. Returning it whole is the
/// honest shape. Every list that *does* grow — observations — is keyset
/// paginated.
#[utoipa::path(
    get,
    path = "/health_signals",
    tag = "health_signals",
    responses(
        (status = 200,
         description = "The nine named conditions, with this workspace's thresholds",
         body = SignalDefinitionListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_signals(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<ListResponse<SignalDefinitionView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = mailbox_repo::signal_definitions(&mut conn, scoped.tenant.workspace_id).await?;
    drop(conn);

    let data: Vec<SignalDefinitionView> = rows.iter().map(SignalDefinitionView::from).collect();
    let total = i64::try_from(data.len()).ok();
    Ok(Json(ListResponse {
        object: "list",
        data,
        has_more: false,
        next_cursor: None,
        prev_cursor: None,
        total_estimate: total,
    }))
}

// ── Observations ────────────────────────────────────────────────────────────

/// One signal, measured on one mailbox, with everything behind the number.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ObservationView {
    /// Always `"health_signal_observation"`.
    pub object: &'static str,
    /// Primary key of this observation.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: MailboxId,
    /// Its address.
    pub mailbox_email: String,
    /// Which condition.
    pub signal_key: String,
    /// Its label.
    pub label: String,
    /// Where the number comes from.
    pub source_description: String,
    /// `trailing_sends` | `trailing_hours` | `trailing_days` | `live`.
    pub window_kind: String,
    /// The window's size in that unit.
    pub window_value: i32,
    /// `lower_is_better` | `higher_is_better` | `binary_clear`.
    pub direction: String,
    /// `ratio` | `count` | `boolean` | `seconds`.
    pub unit: String,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// Why there is no number. **An unmeasured signal is never rendered as
    /// `0.0` or `100%`.**
    pub no_data_reason: Option<String>,
    /// The observed value, absent unless `state` is `measured`.
    pub value: Option<f64>,
    /// The numerator behind it.
    pub numerator: Option<i64>,
    /// The denominator — the sample size the value was computed over.
    pub denominator: Option<i64>,
    /// The catalogue's sample floor. Below it the signal reports `no_data`
    /// rather than a ratio computed from four events.
    pub min_sample: i32,
    /// Share of the window's volume this measurement actually covers. `0.61`
    /// means "61% of this window's volume", and is why a number can be true and
    /// still partial.
    pub coverage_rate: Option<f64>,
    /// Window start.
    pub window_start: Option<DateTime<Utc>>,
    /// Window end.
    pub window_end: Option<DateTime<Utc>>,
    /// The warn threshold **as it stood when this was evaluated**, not as it
    /// stands now. Editing the policy must not rewrite what was measured.
    pub threshold_warn: Option<f64>,
    /// The act threshold as it stood when this was evaluated.
    pub threshold_action: Option<f64>,
    /// **By how much.** The signed distance past `threshold_action`, in the
    /// signal's own unit and in the direction it is scored: positive means
    /// worse than the threshold, negative means inside it. `null` when either
    /// number is absent, never `0`.
    pub distance_from_action: Option<f64>,
    /// The same, against the warn threshold.
    pub distance_from_warn: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// What happens at the act threshold.
    pub action_at_threshold: String,
    /// Whether this signal zeroes the rotation weight rather than reducing it.
    pub is_gate: bool,
    /// Whether it moves the rotation multiplier at all.
    pub affects_rotation: bool,
    /// What the evidence is: `bounce`, `smtp_transcript`, `dmarc_report_row`, …
    pub evidence_kind: Option<String>,
    /// How many rows the evidence query returns. A client rendering "see N
    /// bounces" must show exactly this many.
    pub evidence_count: Option<i64>,
    /// The evidence query, as structured parameters.
    #[schema(value_type = Object)]
    pub evidence_query: serde_json::Value,
    /// Free text from the evaluator.
    pub detail: Option<String>,
    /// The honest limit for this signal.
    pub stated_limit: Option<String>,
    /// What cannot be measured here, and why.
    pub unmeasurable_note: Option<String>,
    /// Which model computed it.
    pub model_version: String,
    /// When.
    pub computed_at: DateTime<Utc>,
}

/// How far past a threshold an observation sits, in the direction it is scored.
///
/// Positive is worse. For `lower_is_better` that is `value - threshold`; for
/// `higher_is_better` it is `threshold - value`; `binary_clear` counts up from
/// zero and is scored the same way as `lower_is_better`.
///
/// `None` whenever either number is missing. Returning `0.0` for "we do not
/// know" would be a fabricated measurement, which is the one thing this surface
/// must never do.
fn distance(direction: &str, value: Option<f64>, threshold: Option<f64>) -> Option<f64> {
    let value = value?;
    let threshold = threshold?;
    match direction {
        "higher_is_better" => Some(threshold - value),
        // `lower_is_better` and `binary_clear` both count upwards into trouble.
        _ => Some(value - threshold),
    }
}

impl From<&repo::SignalObservationRow> for ObservationView {
    fn from(row: &repo::SignalObservationRow) -> Self {
        Self {
            object: "health_signal_observation",
            id: row.id,
            mailbox_id: row.mailbox_id,
            mailbox_email: row.mailbox_email.clone(),
            signal_key: row.signal_key.clone(),
            label: row.label.clone(),
            source_description: row.source_description.clone(),
            window_kind: row.window_kind.clone(),
            window_value: row.window_value,
            direction: row.direction.clone(),
            unit: row.unit.clone(),
            state: row.state.clone(),
            no_data_reason: row.no_data_reason.clone(),
            value: row.value,
            numerator: row.numerator,
            denominator: row.denominator,
            min_sample: row.min_sample,
            coverage_rate: row.coverage_rate,
            window_start: row.window_start,
            window_end: row.window_end,
            threshold_warn: row.threshold_warn,
            threshold_action: row.threshold_action,
            distance_from_action: distance(&row.direction, row.value, row.threshold_action),
            distance_from_warn: distance(&row.direction, row.value, row.threshold_warn),
            severity: row.severity.clone(),
            action_at_threshold: row.action_at_threshold.clone(),
            is_gate: row.is_gate,
            affects_rotation: row.affects_rotation,
            evidence_kind: row.evidence_kind.clone(),
            evidence_count: row.evidence_count,
            evidence_query: row.evidence_query.clone(),
            detail: row.detail.clone(),
            stated_limit: row.stated_limit.clone(),
            unmeasurable_note: row.unmeasurable_note.clone(),
            model_version: row.model_version.clone(),
            computed_at: row.computed_at,
        }
    }
}

/// Filters for `GET /health_signals/observations`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ObservationQuery {
    /// One signal key, e.g. `hard_bounce_rate`.
    pub signal: Option<String>,
    /// One severity class: `ok`, `warn`, `critical`, `gate` or `unmeasured`.
    pub severity: Option<String>,
    /// One measurement state: `measured`, `no_data` or `not_applicable`.
    pub state: Option<String>,
    /// One mailbox.
    #[param(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// Only measured observations over their threshold. `no_data` rows are
    /// excluded by construction — an unmeasured signal never ranks.
    pub attention: Option<bool>,
}

/// Every computed signal across the workspace's mailboxes.
///
/// Keyset-paginated on `(computed_at, id)`. This is the fleet view: with
/// `?attention=true` it is exactly the list of conditions currently holding
/// mailboxes back, each with its threshold, its value and its sample.
#[utoipa::path(
    get,
    path = "/health_signals/observations",
    tag = "health_signals",
    params(ObservationQuery),
    responses(
        (status = 200,
         description = "A page of observations, freshest first",
         body = ObservationListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_observations(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ObservationQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<ObservationView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;

    let attention = query.attention.unwrap_or(false);
    let mailbox = query.mailbox_id.map(|id| id.as_uuid().to_string());
    let fingerprint = filter_fingerprint(&[
        ("signal", query.signal.as_deref().unwrap_or_default()),
        ("severity", query.severity.as_deref().unwrap_or_default()),
        ("state", query.state.as_deref().unwrap_or_default()),
        ("mailbox_id", mailbox.as_deref().unwrap_or_default()),
        ("attention", if attention { "1" } else { "0" }),
    ]);
    let sort = pagination.sort_key(&[SORT_COMPUTED], SORT_COMPUTED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let filter = repo::ObservationFilter {
        signal_key: query.signal,
        severity: query.severity,
        state: query.state,
        mailbox_id: query.mailbox_id,
        attention_only: attention,
    };
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = repo::list_observations(
        &mut conn,
        scoped.tenant.workspace_id,
        &filter,
        after,
        pagination.fetch_limit(),
    )
    .await?;
    drop(conn);

    let views: Vec<ObservationView> = rows.iter().map(ObservationView::from).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_COMPUTED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.computed_at)], view.id),
    )?))
}

// ── The breakdown ───────────────────────────────────────────────────────────

/// How many mailboxes sit in one severity class for one signal.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TallyView {
    /// The signal.
    pub signal_key: String,
    /// The severity class.
    pub severity: String,
    /// How many mailboxes are in it.
    pub mailbox_count: i64,
}

/// The per-signal, per-severity mailbox tally.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TallyResponse {
    /// Always `"health_signal_tally"`.
    pub object: &'static str,
    /// One row per `(signal, severity)` that has at least one mailbox in it.
    pub data: Vec<TallyView>,
    /// The stated limit, carried onto every surface that shows these numbers
    /// rather than left in a footnote.
    pub stated_limit: &'static str,
}

/// The fleet breakdown: which conditions are biting, and on how many mailboxes.
///
/// **A breakdown, not a headline.** There is no "fleet health 87%" here,
/// because that number can only be produced by blending conditions that mean
/// different things and act differently.
#[utoipa::path(
    get,
    path = "/health_signals/tally",
    tag = "health_signals",
    responses(
        (status = 200, description = "Mailbox counts per signal and severity", body = TallyResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn signal_tally(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<TallyResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = repo::tally(&mut conn, scoped.tenant.workspace_id).await?;
    drop(conn);

    Ok(Json(TallyResponse {
        object: "health_signal_tally",
        data: rows
            .into_iter()
            .map(|row| TallyView {
                signal_key: row.signal_key,
                severity: row.severity,
                mailbox_count: row.mailbox_count,
            })
            .collect(),
        stated_limit: tp_app::services::mailbox::rotation::Ladder::stated_limit(),
    }))
}

// ── History ─────────────────────────────────────────────────────────────────

/// Query for `GET /health_signals/history`.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct HistoryQuery {
    /// The mailbox. Required: a series is about one mailbox.
    #[param(value_type = String, format = Uuid)]
    pub mailbox_id: MailboxId,
    /// The signal key. Required: a series is about one condition.
    pub signal: String,
    /// How many days back, 1–90. Defaults to 30.
    pub days: Option<i32>,
}

/// One day of one signal.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SampleView {
    /// The day.
    pub observed_on: NaiveDate,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// The value that day, absent unless `state` is `measured`.
    pub value: Option<f64>,
    /// The numerator.
    pub numerator: Option<i64>,
    /// The denominator — that day's sample size.
    pub denominator: Option<i64>,
    /// Coverage share that day.
    pub coverage_rate: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// Which model computed it. A step in the series with a change here is a
    /// change in the model, not in the mailbox — which is why the marker is
    /// returned rather than smoothed away.
    pub model_version: String,
    /// `quarantine`, `release`, `limit change`, `ramp reset`.
    pub annotation: Option<String>,
}

/// The daily series behind one signal on one mailbox.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct HistoryResponse {
    /// Always `"health_signal_history"`.
    pub object: &'static str,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: MailboxId,
    /// The signal.
    pub signal_key: String,
    /// How many days were asked for.
    pub window_days: i32,
    /// Oldest first. **Days with no sample are absent rather than zero-filled**
    /// — a gap in measurement is not a measurement of zero.
    pub data: Vec<SampleView>,
}

/// The ninety-day sample history behind one signal, bounded by `days`.
#[utoipa::path(
    get,
    path = "/health_signals/history",
    tag = "health_signals",
    params(HistoryQuery),
    responses(
        (status = 200, description = "The daily series, oldest first", body = HistoryResponse),
        (status = 400, description = "`days` is outside 1–90"),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn signal_history(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<HistoryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)
        .map_err(map_auth_error)?;

    let days = query.days.unwrap_or(DEFAULT_HISTORY_DAYS);
    if !(1..=MAX_HISTORY_DAYS).contains(&days) {
        return Err(ApiError::with_detail(
            ErrorCode::LimitOutOfRange,
            format!(
                "`days` must be between 1 and {MAX_HISTORY_DAYS}; the samples table keeps \
                 {MAX_HISTORY_DAYS} days and a longer window would return a shorter series \
                 than asked for without saying so"
            ),
        )
        .with_field_error(tp_domain::FieldError::new(
            "/days",
            "out_of_range",
            "must be 1–90",
        )));
    }

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = repo::history(
        &mut conn,
        scoped.tenant.workspace_id,
        query.mailbox_id,
        &query.signal,
        days,
    )
    .await?;
    drop(conn);

    Ok(Json(HistoryResponse {
        object: "health_signal_history",
        mailbox_id: query.mailbox_id,
        signal_key: query.signal,
        window_days: days,
        data: rows
            .into_iter()
            .map(|row| SampleView {
                observed_on: row.observed_on,
                state: row.state,
                value: row.value,
                numerator: row.numerator,
                denominator: row.denominator,
                coverage_rate: row.coverage_rate,
                severity: row.severity,
                model_version: row.model_version,
                annotation: row.annotation,
            })
            .collect(),
    }))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// The `(computed_at, id)` anchor a cursor carries, if it carries one.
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

    #[test]
    fn distance_is_positive_when_a_signal_is_worse_than_its_threshold() {
        // A bounce rate of 2.4% against a 2.0% act threshold is 0.4 points
        // over, and "over" is the direction that matters for a signal scored
        // lower-is-better.
        let over = distance("lower_is_better", Some(0.024), Some(0.020)).expect("both numbers");
        assert!(over > 0.0, "2.4% over a 2.0% ceiling reads as over");

        // Inbox placement of 78% against an 80% floor is two points *short*,
        // and must also read as positive: the sign means "worse", not "larger".
        let short = distance("higher_is_better", Some(0.78), Some(0.80)).expect("both numbers");
        assert!(short > 0.0, "78% under an 80% floor reads as over");

        let inside = distance("lower_is_better", Some(0.004), Some(0.020)).expect("both numbers");
        assert!(inside < 0.0, "0.4% under a 2.0% ceiling reads as inside");
    }

    #[test]
    fn an_unmeasured_signal_has_no_distance_rather_than_a_distance_of_zero() {
        // This is the whole `no_data` rule in one assertion. A signal nobody
        // measured must not surface as "exactly at threshold": that reads as a
        // measurement, and it is the failure mode the design exists to kill.
        assert!(distance("lower_is_better", None, Some(0.02)).is_none());
        assert!(distance("lower_is_better", Some(0.02), None).is_none());
        assert!(distance("binary_clear", None, None).is_none());
    }

    #[test]
    fn every_route_this_module_registers_is_reachable() {
        let (_, api) = routes().split_for_parts();
        let paths: Vec<&str> = api.paths.paths.keys().map(String::as_str).collect();
        for expected in [
            "/health_signals",
            "/health_signals/observations",
            "/health_signals/tally",
            "/health_signals/history",
        ] {
            assert!(
                paths.contains(&expected),
                "`{expected}` is not in the OpenAPI document; registered: {paths:?}"
            );
        }
    }

    #[test]
    fn the_history_window_matches_what_the_samples_table_actually_keeps() {
        // `0086_health_signals.sql` keeps ninety days. Accepting a longer
        // window would return a shorter series than the caller asked for
        // without saying so, which is a fabricated answer by omission.
        assert_eq!(MAX_HISTORY_DAYS, 90);
        assert_eq!(
            DEFAULT_HISTORY_DAYS.min(MAX_HISTORY_DAYS),
            DEFAULT_HISTORY_DAYS,
            "the default window must be servable, or the endpoint's own default would be \
             refused by its own bounds check"
        );
    }
}
