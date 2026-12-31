//! `verification` — the lead-verification surface.
//!
//! DNS can determine whether a domain has a mail route. If the mailbox remains
//! unconfirmed, the result is `unknown`. A provider-only operation without a
//! configured provider returns `422 provider_unconfigured`.
//!
//! # Every status has a documented default at send time
//!
//! `GET /verification/policy` serves it, and it is the same function the sender
//! calls, so the screen and the behaviour cannot drift apart. The shipped
//! defaults are `valid` → send, `invalid` → excluded, `catch_all` → the
//! catch-all contract, `risky` → excluded, `unknown` → excluded when a provider
//! is configured and sendable-with-a-warning when none is. **"Risky" silently
//! meaning "send anyway" is how a sending domain gets burned**, so it is
//! excluded by default and the reason is rendered next to the control.
//!
//! **Excluded never means deleted.** The lead stays in the workspace,
//! filterable, exportable, and one click from re-verification.
//!
//! # Money
//!
//! `GET /verification/pricing` reports, per configured provider: the operator's
//! own unit price with the date they set it, whether this build can actually
//! call that provider, and what the spend ledger says has already been paid in
//! the last thirty days. The three are never merged and a provider with no rate
//! card reports no number at all — `price_source: "none"` — because guessing
//! somebody else's vendor price is the same offence as inventing a result.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::verification::{
    BatchScope, StatusPolicy, SubmitBatch, VerificationError, VerificationService,
};
use tp_db::repo::provider_batch::{
    MAX_UNITS_PER_REQUEST, ProviderBatchId, ProviderBatchRow, ProviderBatchUnitId,
    ProviderBatchUnitRow,
};
use tp_db::repo::verification::{ResultFilter, VerificationResultId, VerificationResultRow};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{LeadId, LeadListId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, IdempotentAction, MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_policy))
        .routes(routes!(get_pricing))
        .routes(routes!(get_stats))
        .routes(routes!(check_address))
        .routes(routes!(list_results))
        .routes(routes!(get_result))
        .routes(routes!(get_raw))
        .routes(routes!(list_jobs, create_job))
        .routes(routes!(get_job))
        .routes(routes!(list_job_units))
        .routes(routes!(cancel_job))
}

/// The sort key every listing here accepts.
const SORT_CHECKED_AT: &str = "checked_at";
/// The sort key the batch listing accepts.
const SORT_CREATED_AT: &str = "created_at";
/// The sort key the unit drill-down accepts.
const SORT_ID: &str = "id";

/// The address a provider test dials when the operator does not name one.
///
/// A documented, obviously-synthetic address at an RFC 2606 reserved domain, so
/// a test never touches a real mailbox and never appears in somebody's logs as a
/// probe of their staff.
pub const DEFAULT_PROBE_ADDRESS: &str = "verification-probe@example.com";

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// The `verification_result` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VerificationResultView {
    /// Always `"verification_result"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: VerificationResultId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The lead this was about, when it was about one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// The address, normalised.
    pub email: String,
    /// `valid` | `invalid` | `risky` | `catch_all` | `unknown` |
    /// `verification_failed`.
    pub status: String,
    /// Why a `risky` is risky.
    pub sub_status: Option<String>,
    /// The provider's own code, verbatim. Kept beside our normalised status so
    /// a vendor changing its taxonomy is debuggable rather than a silent
    /// reclassification.
    pub provider_raw_code: Option<String>,
    /// `local` or `provider`.
    pub tier: String,
    /// Which provider answered.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub provider_id: Option<uuid::Uuid>,
    /// Whether the domain published an MX.
    pub mx_found: Option<bool>,
    /// `not_attempted` | `accepted` | `rejected` | `inconclusive`. Always
    /// `not_attempted` from the local tier: **SMTP probing ships off**, because
    /// probes come from the operator's own IP, many recipients treat them as
    /// abuse, and catch-all domains defeat them anyway.
    pub smtp_check: Option<String>,
    /// A shared mailbox.
    pub role_address: Option<bool>,
    /// A throwaway domain.
    pub disposable: Option<bool>,
    /// A consumer mailbox provider.
    pub free_provider: Option<bool>,
    /// The Secure Email Gateway on the recipient domain, when one was named.
    /// This is *why* `catch_all` came back instead of a verdict.
    pub seg_detected: Option<String>,
    /// The provider's confidence, 0–1.
    pub confidence: Option<f32>,
    /// What this check cost, as a decimal string. Zero on a cache hit and on
    /// every failure — a failed attempt is never billed.
    pub cost_amount: String,
    /// Its currency, lowercase ISO 4217.
    pub cost_currency: Option<String>,
    /// `provider_reported` | `operator_rate_card` | `none`. Always beside the
    /// number, so a client cannot render an estimate as a fact.
    pub cost_source: String,
    /// Whether the answer had already been paid for.
    pub cache_hit: bool,
    /// How long the check took.
    pub latency_ms: Option<i32>,
    /// When a hard bounce contradicted this assertion.
    pub falsified_at: Option<DateTime<Utc>>,
    /// Whole days between the assertion and that bounce. A February assertion
    /// that bounces in August is list decay, not provider error, and this is
    /// how the two are told apart.
    pub days_to_falsification: Option<i32>,
    /// When the check ran.
    pub checked_at: DateTime<Utc>,
    /// Whether `GET /verification/raw/{id}` has anything to return.
    pub raw_response_available: bool,
    /// When the verbatim payload stops being kept.
    pub raw_retained_until: Option<DateTime<Utc>>,
}

impl VerificationResultView {
    fn new(row: &VerificationResultRow) -> Self {
        Self {
            object: "verification_result",
            id: row.id,
            workspace_id: row.workspace_id,
            lead_id: row.lead_id,
            email: row.email_normalized.clone(),
            status: row.status.clone(),
            sub_status: row.sub_status.clone(),
            provider_raw_code: row.provider_raw_code.clone(),
            tier: row.tier.clone(),
            provider_id: row.provider_id,
            mx_found: row.mx_found,
            smtp_check: row.smtp_check.clone(),
            role_address: row.role_address,
            disposable: row.disposable,
            free_provider: row.free_provider,
            seg_detected: row.seg_detected.clone(),
            confidence: row.confidence,
            cost_amount: row.cost_amount.to_string(),
            cost_currency: row.cost_currency.clone(),
            cost_source: row.cost_source.clone(),
            cache_hit: row.cache_hit,
            latency_ms: row.latency_ms,
            falsified_at: row.falsified_at,
            days_to_falsification: row.days_to_falsification,
            checked_at: row.checked_at,
            raw_response_available: row.has_raw_response,
            raw_retained_until: row.raw_retained_until,
        }
    }
}

/// One status and what it does at send time.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StatusPolicyView {
    /// The stored status.
    pub status: String,
    /// The refinement this row is about.
    pub sub_status: Option<String>,
    /// `sendable` | `sendable_with_warning` | `catch_all_contract` |
    /// `excluded` | `held_pending_verification`.
    pub policy: String,
    /// Whether a lead in this state may be enqueued for a send.
    pub sends: bool,
    /// The `drop_reason` code a held or excluded lead is reported as, so an
    /// admission decision is as nameable as an import drop.
    pub drop_reason_code: Option<String>,
    /// Why, in the words the operator reads.
    pub reason: String,
}

impl From<StatusPolicy> for StatusPolicyView {
    fn from(policy: StatusPolicy) -> Self {
        Self {
            status: policy.status.to_owned(),
            sub_status: policy.sub_status.map(str::to_owned),
            policy: policy.policy.to_owned(),
            sends: policy.sends,
            drop_reason_code: policy.drop_reason_code.map(str::to_owned),
            reason: policy.reason,
        }
    }
}

/// The send-time policy document.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyResponse {
    /// Always `"verification_policy"`.
    pub object: &'static str,
    /// Whether this instance has a verification provider it can actually call.
    /// It changes what `unknown` and `unverified` mean, and the reasons below
    /// say so rather than leaving the difference to be discovered.
    pub verification_configured: bool,
    /// Which adapter slugs this build can call. Empty is the shipping default.
    pub available_adapters: Vec<String>,
    /// One row per status.
    pub statuses: Vec<StatusPolicyView>,
    /// Stated once, because it is the thing operators most often assume wrong.
    pub excluded_means: &'static str,
}

/// The `verification_job` object — one submitted run.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VerificationJobView {
    /// Always `"verification_job"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ProviderBatchId,
    /// `queued` | `running` | `paused` | `completed` | `failed` | `cancelled`.
    pub state: String,
    /// How the lead set was chosen.
    pub scope_mode: String,
    /// The list it runs over, when it runs over one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_list_id: Option<LeadListId>,
    /// The plan that was approved, retained verbatim.
    #[schema(value_type = Object)]
    pub plan: serde_json::Value,
    /// How many leads are pinned into the run.
    pub units_total: i64,
    /// Per-status counts, from the unit rows.
    #[schema(value_type = Object)]
    pub counts: serde_json::Value,
    /// The projected call count, lower bound.
    pub projected_calls_min: Option<i64>,
    /// The projected call count, upper bound.
    pub projected_calls_max: Option<i64>,
    /// The projected spend floor as a decimal string. Zero, because the local
    /// tier and the cache are free.
    pub projected_cost_min: Option<String>,
    /// The projected spend ceiling as a decimal string, assuming every lead
    /// reaches a paid call.
    pub projected_cost_max: Option<String>,
    /// `operator_rate_card` or `none`. **Never** a price this product invented.
    pub projected_cost_source: String,
    /// What the run has actually spent, measured from the stored evidence.
    pub actual_cost_amount: String,
    /// Its currency.
    pub actual_cost_currency: Option<String>,
    /// The operator's ceiling for this run.
    pub budget_cap_amount: Option<String>,
    /// Its currency.
    pub budget_cap_currency: Option<String>,
    /// `warn` | `pause` | `stop`.
    pub on_budget_cap: String,
    /// True when the measured spend has reached the ceiling. With
    /// `on_budget_cap: "warn"` the run continues and this is the whole warning.
    pub budget_cap_reached: bool,
    /// Why it paused or stopped.
    pub pause_reason: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// When execution began.
    pub started_at: Option<DateTime<Utc>>,
    /// When it ended.
    pub finished_at: Option<DateTime<Utc>>,
    /// When the per-lead rows stop being kept. The counts above are kept
    /// forever.
    pub units_retained_until: Option<DateTime<Utc>>,
}

impl VerificationJobView {
    fn new(row: &ProviderBatchRow, counts: &[(String, i64)]) -> Self {
        let counts_object = counts
            .iter()
            .map(|(state, count)| (state.clone(), serde_json::json!(count)))
            .collect::<serde_json::Map<String, serde_json::Value>>();
        let budget_cap_reached = row
            .budget_cap_amount
            .is_some_and(|cap| row.actual_cost_amount >= cap);
        Self {
            object: "verification_job",
            id: row.id,
            state: row.state.clone(),
            scope_mode: row.scope_mode.clone(),
            lead_list_id: row.lead_list_id,
            plan: row.plan.clone(),
            units_total: row.units_total,
            counts: serde_json::Value::Object(counts_object),
            projected_calls_min: row.projected_calls_min,
            projected_calls_max: row.projected_calls_max,
            projected_cost_min: row.projected_cost_min.map(|value| value.to_string()),
            projected_cost_max: row.projected_cost_max.map(|value| value.to_string()),
            projected_cost_source: row.projected_cost_source.clone(),
            actual_cost_amount: row.actual_cost_amount.to_string(),
            actual_cost_currency: row.actual_cost_currency.clone(),
            budget_cap_amount: row.budget_cap_amount.map(|value| value.to_string()),
            budget_cap_currency: row.budget_cap_currency.clone(),
            on_budget_cap: row.on_budget_cap.clone(),
            budget_cap_reached,
            pause_reason: row.pause_reason.clone(),
            created_at: row.created_at,
            started_at: row.started_at,
            finished_at: row.finished_at,
            units_retained_until: row.units_retained_until,
        }
    }
}

/// One lead inside one run.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VerificationUnitView {
    /// Always `"verification_unit"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ProviderBatchUnitId,
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// `queued` | `claimed` | `running` | `ok` | `not_found` | `failed` |
    /// `skipped` | `deferred` | `cancelled`.
    pub state: String,
    /// How many attempts it has taken.
    pub attempts: i16,
    /// Which provider actually answered.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub answered_by_provider_id: Option<uuid::Uuid>,
    /// The named reason it ended where it did.
    pub outcome_reason_code: Option<String>,
    /// What it cost, as a decimal string.
    pub cost_amount: String,
    /// Whether the answer was already paid for.
    pub cache_hit: bool,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl VerificationUnitView {
    fn new(row: &ProviderBatchUnitRow) -> Self {
        Self {
            object: "verification_unit",
            id: row.id,
            lead_id: row.lead_id,
            state: row.state.clone(),
            attempts: row.attempts,
            answered_by_provider_id: row.answered_by_provider_id,
            outcome_reason_code: row.outcome_reason_code.clone(),
            cost_amount: row.cost_amount.to_string(),
            cache_hit: row.cache_hit,
            updated_at: row.updated_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /verification/policy
// ─────────────────────────────────────────────────────────────────────────────

/// The default behaviour of every verification status at send time.
#[utoipa::path(
    get,
    path = "/verification/policy",
    tag = "verification",
    responses((status = 200, description = "The send-time defaults", body = PolicyResponse)),
)]
async fn get_policy(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<PolicyResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let service = VerificationService::new(state.ctx.clone());
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let configured = service
        .has_usable_provider(&mut conn, scoped.tenant.workspace_id)
        .await
        .map_err(map_error)?;
    drop(conn);

    Ok(Json(PolicyResponse {
        object: "verification_policy",
        verification_configured: configured,
        available_adapters: service
            .adapter_slugs()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        statuses: tp_app::services::verification::status_policies(configured)
            .into_iter()
            .map(StatusPolicyView::from)
            .collect(),
        excluded_means: "Excluded never means deleted. The lead stays in this workspace, keeps its history, \
             and is one re-verification away from being sendable again.",
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /verification/pricing
// ─────────────────────────────────────────────────────────────────────────────

/// What a `verify.email` call costs, per configured provider.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProviderPriceView {
    /// The provider.
    #[schema(value_type = String, format = Uuid)]
    pub provider_id: uuid::Uuid,
    /// Its adapter slug.
    pub slug: String,
    /// What the operator called it.
    pub display_name: String,
    /// Whether it takes part in the waterfall.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// Whether a key is configured.
    pub has_key: bool,
    /// Whether this build can actually call it. `false` with `has_key: true`
    /// means the key is stored and unusable, which is a configuration problem
    /// worth surfacing rather than a silent skip.
    pub adapter_available: bool,
    /// The operator's own price for one call, as a decimal string. Absent when
    /// they have not set one.
    pub unit_price: Option<String>,
    /// Its currency.
    pub currency: Option<String>,
    /// `operator_rate_card` when a price is set, `none` when it is not. There
    /// is no third value: this product never supplies a price of its own.
    pub price_source: String,
    /// When the rate card was last set — render this beside the estimate as a
    /// staleness marker.
    pub rate_card_set_at: Option<DateTime<Utc>>,
    /// What this provider has actually been billed for in the window. Measured
    /// from the spend ledger, not projected.
    pub observed_spend: Vec<ObservedSpendView>,
}

/// Measured spend for one provider in one currency.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ObservedSpendView {
    /// The currency, or absent when those calls recorded unit counts only.
    pub currency: Option<String>,
    /// The summed amount, as a decimal string.
    pub amount: String,
    /// How many calls.
    pub calls: i64,
    /// How many were free because the answer was cached.
    pub cached_calls: i64,
}

/// The pricing document.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PricingResponse {
    /// Always `"verification_pricing"`.
    pub object: &'static str,
    /// How many days of spend `observed_spend` covers.
    pub observed_window_days: i64,
    /// One row per configured verification provider.
    pub providers: Vec<ProviderPriceView>,
    /// Stated on every response, because it is the claim that matters.
    pub billing_note: &'static str,
}

/// What a verification run will spend, per provider.
#[utoipa::path(
    get,
    path = "/verification/pricing",
    tag = "verification",
    responses((status = 200, description = "Per-provider cost visibility", body = PricingResponse)),
)]
async fn get_pricing(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<PricingResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::EnrichmentInvoke)?;
    let prices = VerificationService::new(state.ctx.clone())
        .pricing(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await
        .map_err(map_error)?;

    Ok(Json(PricingResponse {
        object: "verification_pricing",
        observed_window_days: tp_app::services::verification::OBSERVED_SPEND_WINDOW_DAYS,
        providers: prices
            .into_iter()
            .map(|price| ProviderPriceView {
                provider_id: price.provider_id,
                slug: price.slug,
                display_name: price.display_name,
                enabled: price.enabled,
                priority: price.priority,
                has_key: price.has_secret,
                adapter_available: price.adapter_available,
                unit_price: price.unit_price.map(|value| value.to_string()),
                currency: price.currency,
                price_source: price.price_source.to_owned(),
                rate_card_set_at: price.rate_card_set_at,
                observed_spend: price
                    .observed
                    .into_iter()
                    .map(|entry| ObservedSpendView {
                        currency: entry.currency,
                        amount: entry.amount.to_string(),
                        calls: entry.calls,
                        cached_calls: entry.cached_calls,
                    })
                    .collect(),
            })
            .collect(),
        billing_note: "You pay your provider directly. This instance takes no margin, resells no credits \
             and cannot see your vendor invoice; every figure here is either a price you typed \
             or a total measured from calls this instance made.",
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /verification/stats
// ─────────────────────────────────────────────────────────────────────────────

/// Query parameters for `GET /verification/stats`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct StatsQuery {
    /// How many days back to measure. Defaults to 30, capped at ten years.
    pub window_days: Option<i64>,
}

/// One provider's measured accuracy on this instance.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AccuracyView {
    /// The provider.
    #[schema(value_type = String, format = Uuid)]
    pub provider_id: uuid::Uuid,
    /// How many `valid` verdicts it gave in the window.
    pub asserted_valid: i64,
    /// How many of those a hard bounce later contradicted.
    pub falsified: i64,
    /// The soonest a contradiction arrived, in whole days.
    pub soonest_falsification_days: Option<i32>,
    /// `false` when the sample is too small to mean anything. A client that
    /// renders a percentage anyway is inventing a measurement.
    pub above_sample_floor: bool,
    /// How many assertions are needed before the figure is reportable.
    pub sample_floor: i64,
}

/// The stats document.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StatsResponse {
    /// Always `"verification_stats"`.
    pub object: &'static str,
    /// The window measured.
    pub window_days: i64,
    /// Exact counts per status. Not an estimate: one `count(*)` over an index.
    #[schema(value_type = Object)]
    pub counts_by_status: serde_json::Value,
    /// Spend in the window, split by currency because summing two currencies
    /// would be a fabricated number.
    pub spend: Vec<ObservedSpendView>,
    /// Instance-measured provider accuracy. **Never a vendor's published
    /// number.**
    pub provider_accuracy: Vec<AccuracyView>,
}

/// Verification counts, spend and measured provider accuracy.
#[utoipa::path(
    get,
    path = "/verification/stats",
    tag = "verification",
    params(StatsQuery),
    responses((status = 200, description = "Measured verification statistics", body = StatsResponse)),
)]
async fn get_stats(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<StatsQuery>,
) -> Result<Json<StatsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let window = query.window_days.unwrap_or(30).clamp(1, 3_650);
    let since = state.ctx.now() - chrono::Duration::days(window);
    let service = VerificationService::new(state.ctx.clone());

    let counts = service
        .counts_by_status(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            Some(since),
        )
        .await
        .map_err(map_error)?;
    let spend = service
        .spend(&scoped.tenant.scope, scoped.tenant.workspace_id, window)
        .await
        .map_err(map_error)?;
    let accuracy = service
        .accuracy(&scoped.tenant.scope, scoped.tenant.workspace_id, window)
        .await
        .map_err(map_error)?;

    let counts_object = counts
        .into_iter()
        .map(|(status, count)| (status, serde_json::json!(count)))
        .collect::<serde_json::Map<String, serde_json::Value>>();

    Ok(Json(StatsResponse {
        object: "verification_stats",
        window_days: window,
        counts_by_status: serde_json::Value::Object(counts_object),
        spend: spend
            .into_iter()
            .map(|row| ObservedSpendView {
                currency: row.cost_currency,
                amount: row.amount.to_string(),
                calls: row.results,
                cached_calls: 0,
            })
            .collect(),
        provider_accuracy: accuracy
            .into_iter()
            .map(|row| AccuracyView {
                provider_id: row.provider_id,
                asserted_valid: row.asserted_valid,
                falsified: row.falsified,
                soonest_falsification_days: row.soonest_falsification_days,
                above_sample_floor: row.above_sample_floor,
                sample_floor: tp_app::services::verification::ACCURACY_SAMPLE_FLOOR,
            })
            .collect(),
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /verification/check
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /verification/check`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CheckRequest {
    /// The address to verify.
    pub email: String,
    /// File the result against this lead as well, when the caller has one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
}

impl Validate for CheckRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        let trimmed = self.email.trim();
        if trimmed.is_empty() {
            errors.field("/email", "required", "an address is required");
        } else if trimmed.chars().count() > 320 {
            errors.field(
                "/email",
                "max_length",
                "an address is at most 320 characters",
            );
        } else if !trimmed.contains('@') {
            errors.field(
                "/email",
                "invalid_format",
                "an address contains an `@`. Nothing was checked and nothing was charged.",
            );
        }
        errors.into_result()
    }
}

/// One synchronous check, with its cost and its send-time consequence.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CheckResponse {
    /// Always `"verification_check"`.
    pub object: &'static str,
    /// The stored evidence.
    pub result: VerificationResultView,
    /// What this call cost, as a decimal string.
    pub cost_amount: String,
    /// Where that number came from.
    pub cost_source: String,
    /// Whether the answer was already paid for and therefore free.
    pub cache_hit: bool,
    /// What this status does at send time on this instance.
    pub send_policy: StatusPolicyView,
}

/// Verify one address now.
#[utoipa::path(
    post,
    path = "/verification/check",
    tag = "verification",
    request_body = CheckRequest,
    responses(
        (status = 200, description = "The verdict", body = CheckResponse),
        (status = 409, description = "The `Idempotency-Key` was reused for a different address"),
        (status = 422, description = "The address is malformed"),
    ),
)]
async fn check_address(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CheckRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::EnrichmentInvoke)?;
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        StatusCode::OK,
        move || async move {
            let outcome = VerificationService::new(ctx)
                .check(
                    &tenant.scope,
                    tenant.workspace_id,
                    body.lead_id,
                    body.email.trim(),
                )
                .await
                .map_err(map_error)?;
            let view = CheckResponse {
                object: "verification_check",
                result: VerificationResultView::new(&outcome.result),
                cost_amount: outcome.cost.to_string(),
                cost_source: outcome.cost_source.to_owned(),
                cache_hit: outcome.cache_hit,
                send_policy: StatusPolicyView::from(outcome.policy),
            };
            serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /verification/results
// ─────────────────────────────────────────────────────────────────────────────

/// Query parameters for `GET /verification/results`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ResultsQuery {
    /// One of the six stored statuses.
    pub status: Option<String>,
    /// `local` or `provider`.
    pub tier: Option<String>,
    /// Only results this provider produced.
    pub provider_id: Option<uuid::Uuid>,
    /// Only results about this lead.
    #[param(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// Substring of the normalised address.
    pub email: Option<String>,
    /// Only assertions a later bounce contradicted.
    pub falsified_only: Option<bool>,
}

/// The stored verification evidence.
#[utoipa::path(
    get,
    path = "/verification/results",
    tag = "verification",
    params(ResultsQuery),
    responses(
        (status = 200, description = "A page of results"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_results(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ResultsQuery>,
) -> Result<Json<ListResponse<VerificationResultView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let sort = pagination.sort_key(&[SORT_CHECKED_AT], SORT_CHECKED_AT)?;
    let falsified_only = query.falsified_only.unwrap_or(false);
    let fingerprint = filter_fingerprint(&[
        ("status", query.status.as_deref().unwrap_or("")),
        ("tier", query.tier.as_deref().unwrap_or("")),
        (
            "provider_id",
            &query
                .provider_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
        ),
        (
            "lead_id",
            &query.lead_id.map(|id| id.to_string()).unwrap_or_default(),
        ),
        ("email", query.email.as_deref().unwrap_or("")),
        (
            "falsified_only",
            if falsified_only { "true" } else { "false" },
        ),
    ]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        decode_time_anchor(&cursor).map(|(at, id)| (at, VerificationResultId::from_uuid(id)))
    });

    let filter = ResultFilter {
        status: query.status.clone(),
        tier: query.tier.clone(),
        provider_id: query.provider_id,
        lead_id: query.lead_id,
        email: query.email.clone(),
        falsified_only,
        since: None,
    };
    let rows = VerificationService::new(state.ctx.clone())
        .list_results(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &filter,
            after,
            pagination.order == crate::extract::Order::Asc,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<VerificationResultView> = rows.iter().map(VerificationResultView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.checked_at)], view.id.as_uuid()),
    )?))
}

/// One stored result.
#[utoipa::path(
    get,
    path = "/verification/results/{id}",
    tag = "verification",
    params(("id" = String, Path, description = "The result id")),
    responses(
        (status = 200, description = "The result", body = VerificationResultView),
        (status = 404, description = "No such result here"),
    ),
)]
async fn get_result(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<VerificationResultId>,
) -> Result<Json<VerificationResultView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = VerificationService::new(state.ctx.clone())
        .find_result(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(VerificationResultView::new(&row)))
}

/// The verbatim provider payload behind one result.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RawResponse {
    /// Always `"verification_raw_response"`.
    pub object: &'static str,
    /// The result this belongs to.
    #[schema(value_type = String, format = Uuid)]
    pub verification_result_id: VerificationResultId,
    /// The payload, exactly as the provider sent it.
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
}

/// The evidence behind one verdict.
///
/// `410 transcript_expired` when the workspace's retention has already dropped
/// it, with the instant it was kept until in `detail`. `422` when the verdict
/// came from the local tier and never spoke to a provider at all — those are
/// different answers and collapsing them would hide which.
#[utoipa::path(
    get,
    path = "/verification/raw/{id}",
    tag = "verification",
    params(("id" = String, Path, description = "The result id")),
    responses(
        (status = 200, description = "The verbatim payload", body = RawResponse),
        (status = 404, description = "No such result here"),
        (status = 410, description = "Retention has already dropped the payload"),
        (status = 422, description = "This verdict came from the local tier and has no payload"),
    ),
)]
async fn get_raw(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<VerificationResultId>,
) -> Result<Json<RawResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::EnrichmentInvoke)?;
    let payload = VerificationService::new(state.ctx.clone())
        .raw_payload(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(RawResponse {
        object: "verification_raw_response",
        verification_result_id: id,
        payload,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Jobs
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /verification/jobs`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateJobRequest {
    /// Verify these leads.
    #[schema(value_type = Option<Vec<String>>)]
    pub lead_ids: Option<Vec<LeadId>>,
    /// Verify every live lead on this list.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_list_id: Option<LeadListId>,
    /// Verify the leads holding these addresses. An address with no lead here
    /// is reported back in `unmatched_emails` and **is not turned into a
    /// lead** — importing a contact is a separate, explicit act.
    pub emails: Option<Vec<String>>,
    /// Stop or pause the run when measured spend reaches this, as a decimal
    /// string.
    pub budget_cap_amount: Option<String>,
    /// Its currency, lowercase ISO 4217.
    pub budget_cap_currency: Option<String>,
    /// `warn` | `pause` | `stop`. Defaults to `pause`.
    pub on_budget_cap: Option<String>,
}

/// The three ways of naming a lead set, and the one-of rule between them.
const SCOPE_FIELDS: &str = "supply exactly one of `lead_ids`, `lead_list_id` or `emails`";

impl Validate for CreateJobRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        let named = usize::from(self.lead_ids.is_some())
            + usize::from(self.lead_list_id.is_some())
            + usize::from(self.emails.is_some());
        if named != 1 {
            errors.field("/lead_ids", "conflicting_parameters", SCOPE_FIELDS);
        }
        if let Some(ids) = self.lead_ids.as_ref() {
            if ids.is_empty() {
                errors.field("/lead_ids", "required", "at least one lead id");
            } else if ids.len() > MAX_UNITS_PER_REQUEST {
                errors.field(
                    "/lead_ids",
                    "max_items",
                    "too many leads for one submission; use a list",
                );
            }
        }
        if let Some(emails) = self.emails.as_ref() {
            if emails.is_empty() {
                errors.field("/emails", "required", "at least one address");
            } else if emails.len() > MAX_UNITS_PER_REQUEST {
                errors.field(
                    "/emails",
                    "max_items",
                    "too many addresses for one submission",
                );
            }
        }
        if let Some(amount) = self.budget_cap_amount.as_deref() {
            if amount.parse::<rust_decimal::Decimal>().is_err() {
                errors.field(
                    "/budget_cap_amount",
                    "invalid_format",
                    "a decimal amount, as a string, e.g. \"12.50\"",
                );
            }
            if self.budget_cap_currency.is_none() {
                errors.field(
                    "/budget_cap_currency",
                    "required",
                    "an amount without a currency is not a budget",
                );
            }
        }
        if let Some(currency) = self.budget_cap_currency.as_deref()
            && (currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_lowercase()))
        {
            errors.field(
                "/budget_cap_currency",
                "invalid_format",
                "three lowercase letters, e.g. `usd`",
            );
        }
        if let Some(on_cap) = self.on_budget_cap.as_deref()
            && !["warn", "pause", "stop"].contains(&on_cap)
        {
            errors.field(
                "/on_budget_cap",
                "invalid_enum_value",
                "one of `warn`, `pause`, `stop`",
            );
        }
        errors.into_result()
    }
}

/// What a submission produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CreateJobResponse {
    /// Always `"verification_job_submission"`.
    pub object: &'static str,
    /// The run.
    pub job: VerificationJobView,
    /// How many leads were pinned into it.
    pub units: u64,
    /// How many verifications were enqueued. Lower than `units` when a lead has
    /// no address to check, or when one was already queued.
    pub enqueued: usize,
    /// Addresses that matched no lead in this workspace. Reported rather than
    /// silently dropped.
    pub unmatched_emails: Vec<String>,
    /// Whether anything is configured to answer the calls this run will make.
    /// `false` means the local tier runs and everything it cannot decide comes
    /// back `unknown`; the run is still real and still free.
    pub provider_configured: bool,
}

/// Submit a verification run.
#[utoipa::path(
    post,
    path = "/verification/jobs",
    tag = "verification",
    request_body = CreateJobRequest,
    responses(
        (status = 202, description = "The run was submitted", body = CreateJobResponse),
        (status = 422, description = "Nothing matched, the request named more than one scope, or no Idempotency-Key"),
    ),
)]
async fn create_job(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<CreateJobRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::EnrichmentInvoke)?;

    let scope = if let Some(ids) = body.lead_ids.clone() {
        BatchScope::Leads(ids)
    } else if let Some(list_id) = body.lead_list_id {
        BatchScope::List(list_id)
    } else if let Some(emails) = body.emails.clone() {
        BatchScope::Emails(emails)
    } else {
        // `Validate` already refused this shape; the arm exists so the mapping
        // is total rather than resting on a check made somewhere else.
        return Err(ApiError::field(
            "/lead_ids",
            "conflicting_parameters",
            SCOPE_FIELDS,
        ));
    };

    let request = SubmitBatch {
        scope,
        budget_cap_amount: body
            .budget_cap_amount
            .as_deref()
            .and_then(|amount| amount.parse::<rust_decimal::Decimal>().ok()),
        budget_cap_currency: body.budget_cap_currency.clone(),
        on_budget_cap: body
            .on_budget_cap
            .clone()
            .unwrap_or_else(|| "pause".to_owned()),
        actor: acting_person(scoped.principal()),
    };

    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let submission = VerificationService::new(ctx)
                .submit_batch(&tenant.scope, tenant.workspace_id, request)
                .await
                .map_err(map_error)?;
            let view = CreateJobResponse {
                object: "verification_job_submission",
                job: VerificationJobView::new(&submission.batch, &[]),
                units: submission.units,
                enqueued: submission.enqueued,
                unmatched_emails: submission.unmatched_emails,
                provider_configured: submission.provider_configured,
            };
            let body =
                serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::ACCEPTED, body))
        },
    )
    .await
}

/// Query parameters for `GET /verification/jobs`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct JobsQuery {
    /// One of the batch states.
    pub state: Option<String>,
}

/// The verification runs in this workspace.
#[utoipa::path(
    get,
    path = "/verification/jobs",
    tag = "verification",
    params(JobsQuery),
    responses((status = 200, description = "A page of runs")),
)]
async fn list_jobs(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<JobsQuery>,
) -> Result<Json<ListResponse<VerificationJobView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let sort = pagination.sort_key(&[SORT_CREATED_AT], SORT_CREATED_AT)?;
    let fingerprint = filter_fingerprint(&[("state", query.state.as_deref().unwrap_or(""))]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        decode_time_anchor(&cursor).map(|(at, id)| (at, ProviderBatchId::from_uuid(id)))
    });

    let rows = VerificationService::new(state.ctx.clone())
        .list_batches(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.state.as_deref(),
            after,
            pagination.order == crate::extract::Order::Asc,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<VerificationJobView> = rows
        .iter()
        .map(|row| VerificationJobView::new(row, &[]))
        .collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// One run, brought up to date from the stored evidence.
#[utoipa::path(
    get,
    path = "/verification/jobs/{id}",
    tag = "verification",
    params(("id" = String, Path, description = "The run id")),
    responses(
        (status = 200, description = "The run with per-status counts", body = VerificationJobView),
        (status = 404, description = "No such run here"),
    ),
)]
async fn get_job(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ProviderBatchId>,
) -> Result<Json<VerificationJobView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let (row, counts) = VerificationService::new(state.ctx.clone())
        .batch(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(VerificationJobView::new(&row, &counts)))
}

/// Query parameters for the unit drill-down.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct UnitsQuery {
    /// One of the unit states — this is the "show me the 158 that failed" path.
    pub state: Option<String>,
}

/// The leads inside one run.
#[utoipa::path(
    get,
    path = "/verification/jobs/{id}/units",
    tag = "verification",
    params(("id" = String, Path, description = "The run id"), UnitsQuery),
    responses((status = 200, description = "A page of units")),
)]
async fn list_job_units(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Path(id): Path<ProviderBatchId>,
    Query(query): Query<UnitsQuery>,
) -> Result<Json<ListResponse<VerificationUnitView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let sort = pagination.sort_key(&[SORT_ID], SORT_ID)?;
    let fingerprint = filter_fingerprint(&[
        ("job", &id.as_uuid().to_string()),
        ("state", query.state.as_deref().unwrap_or("")),
    ]);
    let after = pagination
        .cursor(sort, &fingerprint)?
        .map(|cursor| ProviderBatchUnitId::from_uuid(cursor.id));

    let rows = VerificationService::new(state.ctx.clone())
        .list_units(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.state.as_deref(),
            after,
            pagination.order == crate::extract::Order::Asc,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<VerificationUnitView> = rows.iter().map(VerificationUnitView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (Vec::new(), view.id.as_uuid()),
    )?))
}

/// Cancel a run.
///
/// Units that already answered keep their outcome **and their cost**: the money
/// was spent, and a cancelled run reporting zero spend would be a lie.
#[utoipa::path(
    post,
    path = "/verification/jobs/{id}/cancel",
    tag = "verification",
    params(("id" = String, Path, description = "The run id")),
    responses(
        (status = 200, description = "The cancelled run", body = VerificationJobView),
        (status = 404, description = "No such run here"),
        (status = 409, description = "That run has already finished"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn cancel_job(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ProviderBatchId>,
    action: IdempotentAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::EnrichmentInvoke)?;
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    action
        .plan
        .run_scoped(
            state.ctx.pool(),
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            move || async move {
                let row = VerificationService::new(ctx)
                    .cancel_batch(&tenant.scope, tenant.workspace_id, id)
                    .await
                    .map_err(map_error)?;
                let body = serde_json::to_value(VerificationJobView::new(&row, &[]))
                    .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
                Ok((StatusCode::OK, body))
            },
        )
        .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared
// ─────────────────────────────────────────────────────────────────────────────

/// Read a `(timestamp, id)` anchor out of a decoded cursor.
///
/// A cursor whose payload does not carry a timestamp is treated as no anchor at
/// all rather than as an anchor at the epoch: the second would silently return
/// the whole table.
fn decode_time_anchor(cursor: &crate::extract::Cursor) -> Option<(DateTime<Utc>, uuid::Uuid)> {
    let at = cursor
        .keys
        .first()
        .and_then(serde_json::Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|parsed| parsed.with_timezone(&Utc))?;
    Some((at, cursor.id))
}

/// Map a service error onto its problem document.
pub(crate) fn map_error(error: VerificationError) -> ApiError {
    match error {
        VerificationError::Db(inner) => ApiError::from(inner),
        VerificationError::NotFound => ApiError::new(ErrorCode::NotFound),
        VerificationError::Unconfigured | VerificationError::NoAdapter { .. } => {
            ApiError::with_detail(ErrorCode::ProviderUnconfigured, error.to_string())
        }
        VerificationError::NoKeyring => {
            ApiError::with_detail(ErrorCode::FeatureDisabled, error.to_string())
        }
        VerificationError::Crypto => ApiError::with_detail(
            ErrorCode::InternalError,
            "the provider key could not be sealed, so it was not stored. Nothing was written \
             in the clear.",
        ),
        VerificationError::RawExpired { retained_until } => ApiError::with_detail(
            ErrorCode::TranscriptExpired,
            format!(
                "the verbatim provider response was retained until {retained_until} and has been \
                 deleted on this workspace's retention schedule. The verdict, its cost and its \
                 provenance are still here."
            ),
        ),
        VerificationError::RawNeverStored => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "this verdict came from the local tier, which calls no provider, so there is no \
             verbatim payload. That is not a retention loss.",
        ),
        VerificationError::InvalidEmail(_) => ApiError::field(
            "/email",
            "invalid_format",
            "that is not a syntactically valid address. Nothing was charged.",
        ),
        VerificationError::NothingToVerify | VerificationError::TooManyLeads { .. } => {
            ApiError::with_detail(ErrorCode::ValidationFailed, error.to_string())
        }
        VerificationError::InvalidState { .. } => {
            ApiError::with_detail(ErrorCode::InvalidStateTransition, error.to_string())
        }
        VerificationError::TenantInUse { .. } => {
            ApiError::with_detail(ErrorCode::ResourceInUse, error.to_string())
        }
        VerificationError::BlastRadiusUnacknowledged => ApiError::with_detail(
            ErrorCode::RiskAcknowledgementRequired,
            "this mechanism can reach every mailbox in the tenant. Acknowledge the blast \
             radius first: POST /provider_tenants/{id}/blast_radius_acknowledgement.",
        ),
    }
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *creator*, and `SubmitBatch::actor` lands in
/// `provider_batch.created_by_user_id`, `references app_user (id)`
/// (`migrations/0097_provider_batch.sql:49`) — a claim that a named human
/// submitted this verification run and chose its budget cap. Spending money is
/// the kind of act a record of the wrong person doing it is worst for.
///
/// Submitting a batch from a key is exactly what a key is for, so the fix is
/// not to refuse it: it is to stop naming somebody who was not there.
/// `provider_batch` has no `actor_kind` column, so the credential that acted
/// stays attributable through the audit log rather than through this row.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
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
    fn a_key_submits_a_batch_as_nobody_rather_than_as_its_minter() {
        // `user_id()` still names the minter — right for the audit log, which
        // records the credential and its owner — while `acting_person` answers
        // "was a human at the keyboard", which is what
        // `provider_batch.created_by_user_id` claims.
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
            "an API key is not a person, so `created_by_user_id` stays null"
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

    fn request(email: &str) -> CheckRequest {
        CheckRequest {
            email: email.to_owned(),
            lead_id: None,
        }
    }

    #[test]
    fn a_check_needs_something_that_could_be_an_address() {
        assert!(request("jo@target.com").validate().is_ok());
        assert!(request("   ").validate().is_err());
        assert!(
            request("not-an-address").validate().is_err(),
            "refusing locally is free; sending it to a paid provider is not"
        );
        assert!(request(&"x".repeat(400)).validate().is_err());
    }

    fn submission() -> CreateJobRequest {
        CreateJobRequest {
            lead_ids: None,
            lead_list_id: None,
            emails: None,
            budget_cap_amount: None,
            budget_cap_currency: None,
            on_budget_cap: None,
        }
    }

    #[test]
    fn a_submission_names_exactly_one_scope() {
        assert!(submission().validate().is_err(), "no scope is not a scope");

        let leads = CreateJobRequest {
            lead_ids: Some(vec![LeadId::new()]),
            ..submission()
        };
        assert!(leads.validate().is_ok());

        let both = CreateJobRequest {
            lead_ids: Some(vec![LeadId::new()]),
            lead_list_id: Some(LeadListId::new()),
            ..submission()
        };
        assert!(
            both.validate().is_err(),
            "two scopes would make the pinned set ambiguous, and the pinned set is what is billed"
        );
    }

    #[test]
    fn a_budget_amount_without_a_currency_is_refused() {
        let bare = CreateJobRequest {
            lead_ids: Some(vec![LeadId::new()]),
            budget_cap_amount: Some("10.00".to_owned()),
            ..submission()
        };
        assert!(bare.validate().is_err());

        let complete = CreateJobRequest {
            lead_ids: Some(vec![LeadId::new()]),
            budget_cap_amount: Some("10.00".to_owned()),
            budget_cap_currency: Some("usd".to_owned()),
            ..submission()
        };
        assert!(complete.validate().is_ok());
    }

    #[test]
    fn an_unknown_budget_action_is_refused_rather_than_defaulted() {
        let request = CreateJobRequest {
            lead_ids: Some(vec![LeadId::new()]),
            on_budget_cap: Some("ignore".to_owned()),
            ..submission()
        };
        assert!(
            request.validate().is_err(),
            "silently defaulting `ignore` to `pause` would surprise an operator with a paused run"
        );
    }

    #[test]
    fn the_probe_address_is_obviously_synthetic() {
        // RFC 2606 reserves `example.com`. A test must never dial a real
        // mailbox, and must never show up in somebody's logs as a probe.
        assert!(DEFAULT_PROBE_ADDRESS.ends_with("@example.com"));
    }

    #[test]
    fn a_cursor_with_no_timestamp_anchors_nothing() {
        let cursor = crate::extract::Cursor::new(
            SORT_CHECKED_AT,
            crate::extract::Order::Desc,
            Vec::new(),
            uuid::Uuid::now_v7(),
            "abcd1234",
        );
        assert!(
            decode_time_anchor(&cursor).is_none(),
            "an anchor at the epoch would silently return the whole table"
        );
    }
}
