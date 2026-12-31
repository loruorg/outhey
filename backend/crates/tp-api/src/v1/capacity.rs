//! `capacity` endpoints — the planner.
//!
//! # What this surface is for
//!
//! The category's own onboarding makes the operator do the arithmetic in their
//! head: *"five mailboxes per domain, thirty a day each, so five domains is 750
//! a day."* Three endpoints do it instead, from the workspace's real rows:
//!
//! - `GET /capacity/plan` — **plan from a target**. State the daily volume you
//!   want; get the mailboxes and domains it takes, the ramp curve, and the date
//!   it becomes reachable.
//! - `GET /capacity/estate` — **plan from the estate you already own**. No
//!   target is asserted. Get the safe daily ceiling those mailboxes support
//!   today, where it plateaus and when, and — with `add_mailboxes` — what
//!   adding that many more would buy.
//! - `GET /capacity/policy` — every input the planner uses, each labelled with
//!   where it came from.
//!
//! All three are `GET`: the planner writes nothing, so it takes no idempotency
//! key, and a client may recompute on every keystroke without consequence.
//!
//! # The honesty rules this surface is bound by
//!
//! Every response carries `inputs[]`, and every entry carries a `source` of
//! `observed`, `operator` or `policy_default`. A client cannot render a number
//! from here without also having the sentence that says whether it was read
//! from a row, chosen by the operator, or assumed by us.
//!
//! **Nothing here is a deliverability finding.** The `30`/day ceiling, the `3`
//! mailboxes per domain and the `5`-start-stepping-by-`3` ramp are conventions
//! this project chose because they are cautious. `docs/spec/design-ux-flows.md`
//! §2.2.2 says so explicitly, and the sentence it says it in travels with the
//! number as `notes` on the `mailboxes_per_domain` input. A planner that quoted
//! an invented deliverability figure would be worse than no planner.
//!
//! Two refusals are written into the response rather than left to the client:
//! the planner **will not solve a shortfall by raising a per-mailbox daily
//! limit**, and the forecast **assumes every sending day is used in full**, so
//! a completion date is a ceiling rather than a prediction.
//!
//! # Tenancy
//!
//! Every route takes [`Scoped`], so the workspace is resolved and membership
//! verified before the handler body runs, and every read goes through the
//! workspace scope.

use axum::Json;
use axum::extract::{Query, State};
use chrono::NaiveDate;
use tp_app::services::capacity::{
    CapacityError, CapacityService, PlanOutcome, PolicyInput, PolicyOverrides, parse_days,
};
use tp_domain::auth::Permission;
use tp_domain::capacity::{
    CostEstimate, Curve, CurvePoint, MAILBOXES_PER_DOMAIN_COPY, MAX_HORIZON_DAYS,
    MAX_PLANNED_MAILBOXES, OperatorPrices, OwnedEstate, Placement, PlannerWarning, Requirement,
    WhatIf,
};
use tp_domain::schedule::window::DaySet;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::tenancy::Scoped;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(capacity_policy))
        .routes(routes!(capacity_plan))
        .routes(routes!(capacity_estate))
}

// ═════════════════════════════════════════════════════════════════════════════
// Error mapping
// ═════════════════════════════════════════════════════════════════════════════

impl From<CapacityError> for ApiError {
    fn from(error: CapacityError) -> Self {
        match error {
            CapacityError::Db(inner) => Self::from(inner),
            CapacityError::Domain(inner) => Self::from(inner),
            // `CapacityError` is `#[non_exhaustive]`. A variant added later must
            // not become a 500 with a leaked message.
            ref other => Self::with_detail(ErrorCode::ValidationFailed, other.to_string()),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Query
// ═════════════════════════════════════════════════════════════════════════════

/// The inputs shared by every planner endpoint.
///
/// Everything is optional. Anything left unset falls back to a value observed
/// from the workspace's own rows where one exists, and to a labelled policy
/// default where none does — and the response says which happened.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct PlannerQuery {
    /// The daily volume you want. Required on `/capacity/plan`, optional on
    /// `/capacity/estate`.
    pub target_daily_sends: Option<u32>,
    /// On `/capacity/estate`: what would adding this many mailboxes buy?
    pub add_mailboxes: Option<u32>,
    /// Daily sends assumed for a mailbox that does not exist yet. **Policy.**
    /// Connected mailboxes always use their own configured limit instead.
    pub per_mailbox_daily_ceiling: Option<u32>,
    /// Mailboxes placed on one sending domain. **Policy** — a convention, not a
    /// measurement. See the `notes` on this input in the response.
    pub mailboxes_per_domain: Option<u32>,
    /// A planned mailbox's first-day sends. **Policy.**
    pub ramp_start: Option<u32>,
    /// Sends added per accrued ramp day. **Policy.**
    pub ramp_step: Option<u32>,
    /// A ceiling on one sending domain's daily total. Defaults to the tightest
    /// `per_domain_daily_limit` any campaign here sets, when any does.
    pub per_domain_daily_ceiling: Option<u32>,
    /// Which weekdays send, e.g. `mon,tue,wed,thu,fri`.
    pub sending_days: Option<String>,
    /// How far forward to project, in calendar days. 1–730.
    pub horizon_days: Option<u32>,
    /// Calendar days between adding a mailbox and its first send.
    pub new_mailbox_lead_time_days: Option<u32>,
    /// A cap on how many mailboxes you are willing to run. A target beyond what
    /// the capped estate reaches is reported as unreachable, not planned around.
    pub max_mailboxes: Option<u32>,
    /// Your own per-seat monthly price, in minor units. We resell no seats and
    /// have no price of our own.
    pub seat_minor_per_month: Option<u64>,
    /// Your own per-domain annual price, in minor units.
    pub domain_minor_per_year: Option<u64>,
    /// Include the day-by-day curve. Default `true`.
    pub include_curve: Option<bool>,
}

/// The largest daily target the planner will accept.
const MAX_TARGET_DAILY_SENDS: u32 = 5_000_000;

/// The largest price, in minor units, the planner will accept.
const MAX_PRICE_MINOR: u64 = 100_000_000;

impl PlannerQuery {
    /// Validate and convert into the service's overrides and prices.
    fn resolve(&self) -> Result<(PolicyOverrides, OperatorPrices), ApiError> {
        range(
            "/target_daily_sends",
            self.target_daily_sends,
            0,
            MAX_TARGET_DAILY_SENDS,
        )?;
        range(
            "/add_mailboxes",
            self.add_mailboxes,
            0,
            MAX_PLANNED_MAILBOXES,
        )?;
        range(
            "/per_mailbox_daily_ceiling",
            self.per_mailbox_daily_ceiling,
            1,
            100_000,
        )?;
        range("/mailboxes_per_domain", self.mailboxes_per_domain, 1, 100)?;
        range("/ramp_start", self.ramp_start, 1, 100_000)?;
        range("/ramp_step", self.ramp_step, 0, 100_000)?;
        range(
            "/per_domain_daily_ceiling",
            self.per_domain_daily_ceiling,
            1,
            100_000,
        )?;
        range("/horizon_days", self.horizon_days, 1, MAX_HORIZON_DAYS)?;
        range(
            "/new_mailbox_lead_time_days",
            self.new_mailbox_lead_time_days,
            0,
            365,
        )?;
        range(
            "/max_mailboxes",
            self.max_mailboxes,
            0,
            MAX_PLANNED_MAILBOXES,
        )?;
        range_u64(
            "/seat_minor_per_month",
            self.seat_minor_per_month,
            0,
            MAX_PRICE_MINOR,
        )?;
        range_u64(
            "/domain_minor_per_year",
            self.domain_minor_per_year,
            0,
            MAX_PRICE_MINOR,
        )?;

        // An unknown day name is refused rather than dropped: silently ignoring
        // `tues` would plan a four-day week and date the plan accordingly.
        let sending_days: Option<DaySet> = match self.sending_days.as_deref() {
            None => None,
            Some(text) => Some(parse_days(text).map_err(|detail| {
                ApiError::field(
                    "/sending_days",
                    "invalid",
                    format!(
                        "{detail}. sending_days is a comma-separated list of mon, tue, wed, thu, \
                         fri, sat, sun."
                    ),
                )
            })?),
        };

        Ok((
            PolicyOverrides {
                per_mailbox_daily_ceiling: self.per_mailbox_daily_ceiling,
                mailboxes_per_domain: self.mailboxes_per_domain,
                ramp_start: self.ramp_start,
                ramp_step: self.ramp_step,
                per_domain_daily_ceiling: self.per_domain_daily_ceiling,
                sending_days,
                horizon_days: self.horizon_days,
                new_mailbox_lead_time_days: self.new_mailbox_lead_time_days,
                max_mailboxes: self.max_mailboxes,
            },
            OperatorPrices {
                seat_minor_per_month: self.seat_minor_per_month,
                domain_minor_per_year: self.domain_minor_per_year,
            },
        ))
    }
}

/// Refuse an out-of-range `u32`, naming the field.
fn range(pointer: &'static str, value: Option<u32>, low: u32, high: u32) -> Result<(), ApiError> {
    match value {
        Some(value) if !(low..=high).contains(&value) => Err(ApiError::field(
            pointer,
            "out_of_range",
            format!("must be between {low} and {high}"),
        )),
        _ => Ok(()),
    }
}

/// Refuse an out-of-range `u64`, naming the field.
fn range_u64(
    pointer: &'static str,
    value: Option<u64>,
    low: u64,
    high: u64,
) -> Result<(), ApiError> {
    match value {
        Some(value) if !(low..=high).contains(&value) => Err(ApiError::field(
            pointer,
            "out_of_range",
            format!("must be between {low} and {high}"),
        )),
        _ => Ok(()),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Views
// ═════════════════════════════════════════════════════════════════════════════

/// One planner input, and where it came from.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyInputView {
    /// Stable machine key.
    pub key: &'static str,
    /// The value in force.
    pub value: String,
    /// `observed` — read from your rows · `operator` — supplied on this
    /// request · `policy_default` — our unmeasured, editable default.
    pub source: &'static str,
    /// One line to render beside it. Never a rate and never a benchmark.
    pub note: String,
}

impl From<&PolicyInput> for PolicyInputView {
    fn from(input: &PolicyInput) -> Self {
        Self {
            key: input.key,
            value: input.value.clone(),
            source: input.source.as_str(),
            note: input.note.clone(),
        }
    }
}

/// The estate the plan was computed against. Every field is a count of rows.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EstateView {
    /// Live mailboxes.
    pub total_mailboxes: u32,
    /// Mailboxes whose state permits campaign sending today.
    pub sendable_mailboxes: u32,
    /// Mailboxes in a fault state you must act on.
    pub mailboxes_needing_attention: u32,
    /// Distinct sending domains under the sendable mailboxes.
    pub sending_domains: u32,
    /// Sendable mailboxes with no sending domain on file.
    pub mailboxes_without_domain: u32,
    /// Sendable mailboxes still climbing a ramp.
    pub mailboxes_ramping: u32,
    /// What this estate can send today, after every ceiling.
    pub daily_ceiling_today: u32,
    /// What it can send on its next sending day.
    pub daily_ceiling_next_sending_day: u32,
    /// The date of that day.
    pub next_sending_day: Option<NaiveDate>,
    /// The ceiling it eventually holds at, once every ramp is done.
    pub daily_ceiling_at_plateau: u32,
    /// When it gets there. `null` means not inside the horizon.
    pub plateau_date: Option<NaiveDate>,
}

/// What a target costs, in mailboxes and domains.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RequirementView {
    /// The target you asked for.
    pub target_daily_sends: u32,
    /// What your estate already reaches at its plateau.
    pub estate_plateau_daily: u32,
    /// Target minus that, floored at zero.
    pub shortfall_daily: u32,
    /// Mailboxes to add: `ceil(shortfall ÷ per_mailbox_daily_ceiling)`.
    pub mailboxes_to_add: u32,
    /// Sendable mailboxes you already have.
    pub mailboxes_owned: u32,
    /// Owned plus added.
    pub mailboxes_total: u32,
    /// New sending domains the placement needs.
    pub domains_to_add: u32,
    /// Sending domains you already have.
    pub domains_owned: u32,
    /// Owned plus added.
    pub domains_total: u32,
    /// The per-mailbox figure used for mailboxes that do not exist yet.
    /// **Policy**, not a measurement.
    pub assumed_per_mailbox_daily_ceiling: u32,
    /// Whether your own `max_mailboxes` stopped the plan short.
    pub capped_by_max_mailboxes: bool,
}

impl From<&Requirement> for RequirementView {
    fn from(value: &Requirement) -> Self {
        Self {
            target_daily_sends: value.target_daily_sends,
            estate_plateau_daily: value.estate_plateau_daily,
            shortfall_daily: value.shortfall_daily,
            mailboxes_to_add: value.mailboxes_to_add,
            mailboxes_owned: value.mailboxes_owned,
            mailboxes_total: value.mailboxes_total,
            domains_to_add: value.domains_to_add,
            domains_owned: value.domains_owned,
            domains_total: value.domains_total,
            assumed_per_mailbox_daily_ceiling: value.assumed_per_mailbox_daily_ceiling,
            capped_by_max_mailboxes: value.capped_by_max_mailboxes,
        }
    }
}

/// One day of the projection.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CurvePointView {
    /// The date.
    pub date: NaiveDate,
    /// Whether the schedule sends on it.
    pub sending_day: bool,
    /// Deliverable sends that day, after every ceiling.
    pub daily_capacity: u32,
    /// Mailboxes contributing a non-zero number.
    pub mailboxes_contributing: u32,
    /// Sends the per-domain ceiling withheld. Zero when none is configured.
    pub withheld_by_domain_ceiling: u32,
}

impl From<&CurvePoint> for CurvePointView {
    fn from(point: &CurvePoint) -> Self {
        Self {
            date: point.date,
            sending_day: point.sending_day,
            daily_capacity: point.daily_capacity,
            mailboxes_contributing: point.mailboxes_contributing,
            withheld_by_domain_ceiling: point.withheld_by_domain_ceiling,
        }
    }
}

/// The curve, and the dates read off it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CurveView {
    /// Capacity on the first day. Zero when today does not send.
    pub today_daily_capacity: u32,
    /// Capacity on the next day the schedule sends.
    pub next_sending_day_capacity: u32,
    /// The date of that day.
    pub next_sending_day: Option<NaiveDate>,
    /// The highest capacity inside the horizon.
    pub plateau_daily_capacity: u32,
    /// The first date that capacity is reached.
    pub plateau_date: Option<NaiveDate>,
    /// The target the curve was measured against, if any.
    pub target_daily_sends: Option<u32>,
    /// The first date capacity reaches the target. `null` means **not inside
    /// this horizon** — an honest absence, never a fabricated date.
    pub target_reached_on: Option<NaiveDate>,
    /// How far the projection ran.
    pub horizon_days: u32,
    /// The last date of the projection.
    pub horizon_date: Option<NaiveDate>,
    /// One entry per calendar day, when `include_curve` was not `false`.
    pub points: Option<Vec<CurvePointView>>,
}

/// Where the proposed mailboxes go.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlacementView {
    /// How many mailboxes the plan proposes.
    pub mailboxes_to_add: u32,
    /// How many new sending domains they need.
    pub new_domains: u32,
    /// Placeholder names for those domains. We register nothing and resell
    /// nothing; these are labels for the plan, not registrations.
    pub new_domain_labels: Vec<String>,
    /// How many of the new mailboxes fit onto domains you already own.
    pub placed_on_existing_domains: u32,
}

impl From<&Placement> for PlacementView {
    fn from(value: &Placement) -> Self {
        Self {
            mailboxes_to_add: u32::try_from(value.mailboxes.len()).unwrap_or(u32::MAX),
            new_domains: value.new_domains,
            new_domain_labels: value.new_domain_labels.clone(),
            placed_on_existing_domains: value.placed_on_existing_domains,
        }
    }
}

/// What adding mailboxes would buy.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WhatIfView {
    /// How many were added.
    pub add_mailboxes: u32,
    /// New sending domains they need.
    pub new_domains: u32,
    /// The plateau the enlarged estate reaches.
    pub plateau_daily_capacity: u32,
    /// The increase over the estate as it stands.
    pub plateau_daily_gain: u32,
    /// When the enlarged estate gets there.
    pub plateau_date: Option<NaiveDate>,
    /// When it would reach the target, if one was given.
    pub target_reached_on: Option<NaiveDate>,
}

impl From<&WhatIf> for WhatIfView {
    fn from(value: &WhatIf) -> Self {
        Self {
            add_mailboxes: value.add_mailboxes,
            new_domains: value.new_domains,
            plateau_daily_capacity: value.plateau_daily_capacity,
            plateau_daily_gain: value.plateau_daily_gain,
            plateau_date: value.plateau_date,
            target_reached_on: value.target_reached_on,
        }
    }
}

/// The cost line, in the operator's own prices and nobody else's.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CostView {
    /// Seats × your seat price, in minor units.
    pub seats_minor_per_month: Option<u64>,
    /// Domains × your domain price, amortised to a month, in minor units.
    pub domains_minor_per_month: Option<u64>,
    /// The two added.
    pub total_minor_per_month: Option<u64>,
    /// Present when you entered no prices, and it says why there is no figure.
    pub unavailable_reason: Option<&'static str>,
}

/// One thing true about this plan that you should read.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarningView {
    /// Stable machine code. Key off this, never off the message.
    pub code: &'static str,
    /// A sentence naming what was observed.
    pub message: String,
}

impl From<&PlannerWarning> for WarningView {
    fn from(warning: &PlannerWarning) -> Self {
        Self {
            code: warning.code(),
            message: warning.message(),
        }
    }
}

/// What these numbers are, and what this planner refuses to do.
///
/// Part of the response body rather than the documentation, because a client
/// that renders the numbers has these sentences in hand and cannot claim it did
/// not.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct HonestyView {
    /// What the numbers are.
    pub basis: &'static str,
    /// The refusals, verbatim.
    pub refusals: Vec<&'static str>,
    /// The mailboxes-per-domain sentence, quoted from the specification.
    pub mailboxes_per_domain_note: &'static str,
}

impl Default for HonestyView {
    fn default() -> Self {
        Self {
            basis: "Every figure here is derived from your own rows — your mailboxes' configured \
                    daily limits, the ramps written down for them, the days those ramps actually \
                    accrued, and their sending domains. The inputs that could not be read are \
                    listed in inputs[] with source = policy_default. Those are conventions this \
                    project chose because they are cautious; they are unmeasured, they are \
                    editable, and none of them is a deliverability finding.",
            refusals: vec![
                "This planner will not close a shortfall by raising a per-mailbox daily limit. \
                 Add mailboxes, add domains, or lower the target.",
                "The curve assumes every sending day is used in full and that nothing throttles. \
                 A date on it is a ceiling, not a prediction.",
                "We state no open rate, reply rate, inbox-placement rate or deliverability \
                 benchmark, here or anywhere, because we have not measured one.",
                "We register no domains, resell no seats, and state no price we did not receive \
                 from you.",
            ],
            mailboxes_per_domain_note: MAILBOXES_PER_DOMAIN_COPY,
        }
    }
}

/// A finished plan.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanResponse {
    /// Always `"capacity_plan"`.
    pub object: &'static str,
    /// `target` — you stated a volume · `estate` — the plan is a statement
    /// about the mailboxes you already own, and asserts no target.
    pub mode: &'static str,
    /// The workspace's own day, in its own zone.
    pub today: NaiveDate,
    /// The zone that day was computed in.
    pub timezone: String,
    /// The estate, from real rows.
    pub estate: EstateView,
    /// What the target costs. `null` in `estate` mode.
    pub requirement: Option<RequirementView>,
    /// The projection.
    pub curve: CurveView,
    /// Where the proposed mailboxes go. `null` in `estate` mode.
    pub placement: Option<PlacementView>,
    /// What adding mailboxes would buy, when `add_mailboxes` was given.
    pub what_if: Option<WhatIfView>,
    /// The cost, in your own prices.
    pub cost: CostView,
    /// Everything true about this plan you should read.
    pub warnings: Vec<WarningView>,
    /// Every input, with its provenance.
    pub inputs: Vec<PolicyInputView>,
    /// What these numbers are, and what this planner refuses to do.
    pub honesty: HonestyView,
}

/// The planner's inputs on their own, for a settings screen.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyResponse {
    /// Always `"capacity_policy"`.
    pub object: &'static str,
    /// The workspace's own day.
    pub today: NaiveDate,
    /// The zone.
    pub timezone: String,
    /// Every input, with its provenance.
    pub inputs: Vec<PolicyInputView>,
    /// What these numbers are, and what this planner refuses to do.
    pub honesty: HonestyView,
}

// ═════════════════════════════════════════════════════════════════════════════
// Handlers
// ═════════════════════════════════════════════════════════════════════════════

/// The planner's inputs, each labelled with where it came from.
///
/// Everything the planner uses, resolved against this workspace's rows and
/// nothing else. Use it to build the settings screen without asking for a plan.
#[utoipa::path(
    get,
    path = "/capacity/policy",
    tag = "capacity",
    params(PlannerQuery),
    responses(
        (status = 200, description = "The planner's inputs", body = PolicyResponse),
        (status = 422, description = "An input was out of range"),
    ),
)]
async fn capacity_policy(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<PlannerQuery>,
) -> Result<Json<PolicyResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let (overrides, prices) = query.resolve()?;
    // Planning from the estate with no target and nothing added is the cheapest
    // way to resolve every input against the real rows.
    let outcome = CapacityService::new(state.ctx.clone())
        .plan_from_estate(&scoped.tenant, None, None, &overrides, &prices)
        .await?;
    Ok(Json(PolicyResponse {
        object: "capacity_policy",
        today: outcome.snapshot.today,
        timezone: outcome.snapshot.timezone.clone(),
        inputs: outcome.inputs.iter().map(PolicyInputView::from).collect(),
        honesty: HonestyView::default(),
    }))
}

/// Plan from a target daily volume.
///
/// State the volume you want. The response says how many mailboxes and domains
/// it takes, draws the ramp curve to get there, and names the date the target
/// becomes reachable — or says plainly that it is not reachable inside the
/// horizon, which is an absence rather than a guess.
///
/// The mailboxes you already own are projected on **their own** configured
/// limits and their **own** written-down ramps. Only the mailboxes that do not
/// exist yet use a policy figure, and `inputs[]` says which figure and that it
/// is policy.
#[utoipa::path(
    get,
    path = "/capacity/plan",
    tag = "capacity",
    params(PlannerQuery),
    responses(
        (status = 200, description = "The plan", body = PlanResponse),
        (status = 422, description = "An input was out of range or missing"),
    ),
)]
async fn capacity_plan(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<PlannerQuery>,
) -> Result<Json<PlanResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let (overrides, prices) = query.resolve()?;
    let Some(target) = query.target_daily_sends else {
        return Err(ApiError::field(
            "/target_daily_sends",
            "required",
            "State the daily volume you want, or use /capacity/estate to plan from the mailboxes \
             you already own.",
        ));
    };
    let outcome = CapacityService::new(state.ctx.clone())
        .plan_from_target(&scoped.tenant, target, &overrides, &prices)
        .await?;
    Ok(Json(render(&outcome, "target", query.include_curve)))
}

/// Plan from the estate you already own.
///
/// No target is asserted. The response is the safe daily ceiling your mailboxes
/// support today, where that ceiling plateaus and when, and — with
/// `add_mailboxes` — what adding that many more would buy. Pass
/// `target_daily_sends` as well to measure the estate against a number without
/// the planner proposing anything.
#[utoipa::path(
    get,
    path = "/capacity/estate",
    tag = "capacity",
    params(PlannerQuery),
    responses(
        (status = 200, description = "The estate's capacity", body = PlanResponse),
        (status = 422, description = "An input was out of range"),
    ),
)]
async fn capacity_estate(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<PlannerQuery>,
) -> Result<Json<PlanResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    let (overrides, prices) = query.resolve()?;
    let outcome = CapacityService::new(state.ctx.clone())
        .plan_from_estate(
            &scoped.tenant,
            query.add_mailboxes,
            query.target_daily_sends,
            &overrides,
            &prices,
        )
        .await?;
    Ok(Json(render(&outcome, "estate", query.include_curve)))
}

// ═════════════════════════════════════════════════════════════════════════════
// Rendering
// ═════════════════════════════════════════════════════════════════════════════

/// Turn a plan into its response body.
fn render(outcome: &PlanOutcome, mode: &'static str, include_curve: Option<bool>) -> PlanResponse {
    let plan = &outcome.plan;
    let (cost, unavailable_reason) = outcome.cost_or_reason();
    PlanResponse {
        object: "capacity_plan",
        mode,
        today: plan.today,
        timezone: outcome.snapshot.timezone.clone(),
        estate: estate_view(&plan.estate, plan, &plan.curve),
        requirement: plan.requirement.as_ref().map(RequirementView::from),
        curve: curve_view(&plan.curve, include_curve.unwrap_or(true)),
        placement: plan.placement.as_ref().map(PlacementView::from),
        what_if: plan.what_if.as_ref().map(WhatIfView::from),
        cost: cost_view(&cost, unavailable_reason),
        warnings: plan.warnings.iter().map(WarningView::from).collect(),
        inputs: outcome.inputs.iter().map(PolicyInputView::from).collect(),
        honesty: HonestyView::default(),
    }
}

/// The estate block. The ceilings are the estate's own, never the plan's:
/// "you can send N/day today" must be a fact about what exists.
fn estate_view(
    estate: &OwnedEstate,
    plan: &tp_domain::capacity::Plan,
    curve: &Curve,
) -> EstateView {
    EstateView {
        total_mailboxes: estate.total_mailboxes,
        sendable_mailboxes: estate.sendable_mailboxes,
        mailboxes_needing_attention: estate.mailboxes_needing_attention,
        sending_domains: estate.domains,
        mailboxes_without_domain: estate.mailboxes_without_domain,
        mailboxes_ramping: estate.mailboxes_ramping,
        daily_ceiling_today: plan.estate_today_daily_capacity,
        daily_ceiling_next_sending_day: curve.next_sending_day_capacity,
        next_sending_day: curve.next_sending_day,
        daily_ceiling_at_plateau: plan.estate_plateau_daily_capacity,
        plateau_date: plan.estate_plateau_date,
    }
}

/// The curve block.
fn curve_view(curve: &Curve, include_points: bool) -> CurveView {
    CurveView {
        today_daily_capacity: curve.today_daily_capacity,
        next_sending_day_capacity: curve.next_sending_day_capacity,
        next_sending_day: curve.next_sending_day,
        plateau_daily_capacity: curve.plateau_daily_capacity,
        plateau_date: curve.plateau_date,
        target_daily_sends: curve.target_daily_sends,
        target_reached_on: curve.target_reached_on,
        horizon_days: curve.horizon_days,
        horizon_date: curve.horizon_date,
        points: include_points.then(|| curve.points.iter().map(CurvePointView::from).collect()),
    }
}

/// The cost block, with the reason when there is no figure.
fn cost_view(cost: &CostEstimate, unavailable_reason: Option<&'static str>) -> CostView {
    CostView {
        seats_minor_per_month: cost.seats_minor_per_month,
        domains_minor_per_month: cost.domains_minor_per_month,
        total_minor_per_month: cost.total_minor_per_month,
        unavailable_reason,
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn an_out_of_range_input_names_its_field() {
        let query = PlannerQuery {
            mailboxes_per_domain: Some(0),
            ..PlannerQuery::default()
        };
        let error = query.resolve().expect_err("zero is refused");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        assert_eq!(
            error
                .field_errors()
                .first()
                .expect("one field error")
                .pointer
                .as_deref(),
            Some("/mailboxes_per_domain")
        );
    }

    #[test]
    fn an_unknown_sending_day_is_refused_not_dropped() {
        let query = PlannerQuery {
            sending_days: Some("mon,tues".to_owned()),
            ..PlannerQuery::default()
        };
        let error = query.resolve().expect_err("an unknown day is refused");
        assert_eq!(
            error
                .field_errors()
                .first()
                .expect("one field error")
                .pointer
                .as_deref(),
            Some("/sending_days")
        );
    }

    #[test]
    fn an_empty_query_resolves_to_no_overrides_and_no_prices() {
        let (overrides, prices) = PlannerQuery::default().resolve().expect("valid");
        assert_eq!(overrides, PolicyOverrides::default());
        assert!(prices.is_empty());
    }

    #[test]
    fn sending_days_parse_into_a_day_set() {
        let query = PlannerQuery {
            sending_days: Some("mon,tue,wed,thu,fri,sat,sun".to_owned()),
            ..PlannerQuery::default()
        };
        let (overrides, _) = query.resolve().expect("valid");
        assert_eq!(overrides.sending_days, Some(DaySet::all()));
    }

    #[test]
    fn the_honesty_block_states_both_refusals_and_quotes_the_convention() {
        let honesty = HonestyView::default();
        assert!(
            honesty
                .refusals
                .iter()
                .any(|line| line.contains("will not close a shortfall by raising a per-mailbox"))
        );
        assert!(
            honesty
                .refusals
                .iter()
                .any(|line| line.contains("a ceiling, not a prediction"))
        );
        assert_eq!(honesty.mailboxes_per_domain_note, MAILBOXES_PER_DOMAIN_COPY);
        assert!(honesty.basis.contains("policy_default"));
    }

    #[test]
    fn a_price_beyond_the_bound_is_refused() {
        let query = PlannerQuery {
            seat_minor_per_month: Some(MAX_PRICE_MINOR.saturating_add(1)),
            ..PlannerQuery::default()
        };
        assert!(query.resolve().is_err());
    }
}
