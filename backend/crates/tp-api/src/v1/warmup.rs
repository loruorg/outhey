//! `warmup` endpoints: settings, pools, enrolment, the ramp, and readiness.
//!
//! # Why this file exists at all
//!
//! Everything below it was already built and tested — a 67 KB
//! [`tp_app::services::warmup`], a 47 KB [`tp_db::repo::warmup`], twenty-two
//! tables, a send job, a pairing tick, and a shipped `/app/warmup` screen. What
//! was missing was the front door: this module registered no routes, so the
//! screen called `/api/v1/warmup` and got a `404`. Nothing here reimplements a
//! rule. Every handler resolves a request, calls the service that already knows
//! the answer, and renders it.
//!
//! # The two sentences the responses have to keep true
//!
//! 1. **Warmup volume is never campaign volume.** A mailbox mid-ramp has a
//!    ceiling, and it is reserved *off the top* of the mailbox's allowance
//!    rather than deducted from it. So [`RampView`] does not return a bare
//!    number: it returns today's ceiling, the curve's ceiling before the pool
//!    and the calendar were considered, and **`capped_by`** — the named rule
//!    that produced the difference. A client that renders only the number is
//!    still rendering something true; a client that renders `capped_by` too can
//!    say *why*.
//!
//! 2. **A failing mailbox fails a named condition, not a score.** SPEC.md §3
//!    defines `readiness_gate` as "one named, individually-thresholded
//!    condition", so [`WarmupReadinessView`] returns every gate with its own
//!    outcome, threshold, evidence line and ETA, plus `blocked_by` — the keys
//!    of the gates actually holding. There is deliberately no aggregate. A
//!    single "health: 82" is exactly the number that reads fine while mail is
//!    in spam, and `no_data` collapsing into it is how an unmeasured gate comes
//!    to look like a passing one. `ready` here means *no gate is blocking*,
//!    which is not the same as *every gate passed*.
//!
//! # What this module does not own
//!
//! `GET /mailboxes/{id}/warmup/analytics` and `GET /mailboxes/{id}/warmup/messages`
//! — the two rows design-api.md §4.9 rate-limits as `analytics` rather than
//! `read`/`write` — live in [`crate::v1::warmup_messages`]. The per-message
//! placement trail and the `warmup_rescue_action` history are message-shaped
//! reads and belong beside the messages they describe.
//!
//! `PATCH /warmup/pools/{id}` is specified and is **not built here**: renaming
//! or re-scoping a pool needs an update in `tp_db::repo::warmup`, which this
//! change does not own. The honest word is "not built" — it is listed in
//! design-api.md and it is absent from `openapi.json`, and a test in
//! `tests/warmup_api_surface.rs` pins that absence so it is a known gap rather
//! than a forgotten one.
//!
//! # Authorisation
//!
//! Reads take `Permission::WarmupRead`, writes take `Permission::WarmupWrite`
//! — both viewer-level, matching §4.9's `S:viewer`, because tuning a mailbox is
//! the VA's job. `POST /warmup/pools` is `S:admin`, and since `WarmupWrite`
//! alone does not express that, the role is checked explicitly.
//!
//! One route here records *who did it* into a column, and it is
//! `POST /warmup/pools`: `warmup_pool.created_by` is
//! `references app_user (id)` (`migrations/0088_warmup.sql:25`), so it goes
//! through [`acting_person`], the `Principal::Session` narrowing that
//! `v1/incidents.rs` and `v1/mailboxes.rs` document. Enrolment and tag rotation
//! stamp an actor into `warmup_pool_member.opt_in_by` and
//! `warmup_filter_tag.regenerated_by`, which are attribution columns — "which
//! account is this request answerable to" — and that is exactly the question
//! [`Principal::user_id`] answers correctly for a key, by naming its creator.
//! The two questions look identical in the source and are not; the distinction
//! is per column, and is written out at each site.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::mailbox::MailboxService;
use tp_app::services::warmup::{WarmupService, curve, readiness};
use tp_db::repo::warmup as repo;
use tp_domain::auth::{Permission, Role};
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{MailboxId, UserId, WarmupPoolId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::ValidJson;
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{Order, Pagination, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The only sort a pool-member page offers, and the order the repository read
/// already returns rows in.
const SORT_MAILBOX: &str = "mailbox_id";

/// How many days of ramp the schedule preview projects forward.
///
/// A preview, not a promise: a ramp day accrues only on a day the mailbox
/// completed a successful outbound, so calendar days and ramp days are not the
/// same thing and the field naming says so.
const RAMP_PREVIEW_DAYS: u32 = 30;

/// Below this many days since connection, skipping the ramp is worth warning
/// about. §4.9.1: it warns, it does not block.
const YOUNG_MAILBOX_DAYS: i64 = 30;

/// The largest bulk edit accepted in one request.
///
/// Each id opens its own transaction, so an unbounded list is an unbounded
/// request. Refusing at the door with a `422` naming the limit is kinder than
/// a request that runs for four minutes.
const MAX_BULK_IDS: usize = 200;

/// The sentence every ceiling is rendered with.
const VOLUME_NOTE: &str = "Warmup volume is reserved off the top of this mailbox's capacity and \
                           never counts against its campaign allowance. Campaigns cannot starve \
                           warmup, and warmup does not spend campaign sends.";

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_warmup_settings, patch_warmup_settings))
        .routes(routes!(enable_warmup))
        .routes(routes!(disable_warmup))
        .routes(routes!(reactivate_warmup))
        .routes(routes!(regenerate_filter_tag))
        .routes(routes!(get_warmup_readiness))
        .routes(routes!(patch_warmup_bulk))
        .routes(routes!(list_warmup_pools, create_warmup_pool))
        .routes(routes!(list_warmup_pool_members))
        .routes(routes!(list_filter_recipes))
}

// ── Views ───────────────────────────────────────────────────────────────────

/// Where a mailbox sits on the ramp today, and what is holding the ceiling
/// down.
///
/// The `capped_by` field is the point of this view. "24 emails" answers nothing
/// on its own; "24, capped by `pool_size`, because six mailboxes cannot produce
/// twenty distinct pairings" is an operator's next action.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RampView {
    /// Always `"warmup_ramp"`.
    pub object: &'static str,
    /// The day this was computed for.
    pub on_date: NaiveDate,
    /// **Accrued ramp days, not calendar days.** A day counts only when the
    /// mailbox completed a successful outbound; idle days do not accrue,
    /// because a mailbox does not become more trustworthy by waiting.
    pub ramp_day: i64,
    /// Today's warmup ceiling, in emails, after every cap below.
    pub ceiling_emails: u32,
    /// What the curve alone asked for, before the calendar and the pool.
    pub curve_emails: u32,
    /// The configured plateau — `daily_limit` in §4.9.1.
    pub daily_limit: i32,
    /// The named rule that lowered today's ceiling: `ramp`, `pool_size`,
    /// `weekend`, `holiday`, `receive_caps` or `operator`. `null` when the
    /// mailbox is at its configured limit and nothing is holding it.
    pub capped_by: Option<&'static str>,
    /// One line naming what `capped_by` means here.
    pub capped_detail: Option<String>,
    /// How many distinct partners the pool could offer today, when the pool is
    /// known. `null` when warmup is not enrolled in one.
    pub pool_capacity_emails: Option<u32>,
    /// Whether the pool is smaller than `min_participants_for_full_volume`, the
    /// `pool_undersized` condition of §4.9.1. Volume is reduced, never faked.
    pub pool_undersized: bool,
    /// The ceiling for the next [`RAMP_PREVIEW_DAYS`] accrued days.
    pub schedule: Vec<RampDayView>,
    /// [`VOLUME_NOTE`], part of the contract rather than the documentation.
    pub note: &'static str,
}

/// One point on the ramp.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RampDayView {
    /// The accrued ramp day this applies to.
    pub ramp_day: u32,
    /// The curve's ceiling on that day, before pool and calendar caps.
    pub ceiling_emails: u32,
}

/// A mailbox's warmup settings, every field of §4.9.1, plus where it is.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a one-to-one rendering of the `warmup_setting` columns, which are independent \
              operator toggles rather than a state machine; collapsing them into enums here \
              would put the published schema out of step with §4.9.1's table"
)]
pub struct WarmupSettingsView {
    /// Always `"warmup_settings"`.
    pub object: &'static str,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: Uuid,
    /// The pool it warms against. `null` when warmup has never been enabled.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub pool_id: Option<Uuid>,
    /// Whether warmup is on.
    pub enabled: bool,
    /// Where the ramp starts.
    pub ramp_start: i32,
    /// Multiplicative growth per accrued ramp day.
    pub ramp_growth: f64,
    /// Additive growth per accrued ramp day. `0` disables the ramp.
    pub increase_by_day: i32,
    /// The ceiling, 1–200.
    pub daily_limit: i32,
    /// The accrued day the curve flattens regardless of the ceiling.
    pub plateau_from_day: i32,
    /// Skip the ramp entirely.
    pub disable_slow_warmup: bool,
    /// Share of warmup mail that receives a pool reply, 0–45.
    pub reply_rate_pct: i16,
    /// 0–100.
    pub open_rate_pct: i16,
    /// Share of pool mail found in spam that is rescued and marked not-spam,
    /// 0–100. **This is an instruction to intervene, not a measurement**: what
    /// was actually done, and when, is recorded per message in
    /// `warmup_rescue_action`.
    pub spam_protection_pct: i16,
    /// 0–100.
    pub mark_important_pct: i16,
    /// Simulate dwell before marking read.
    pub read_emulation: bool,
    /// Send Mon–Fri only; still receives at weekends.
    pub weekdays_only: bool,
    /// Reduce weekend volume rather than the binary switch above. Zero weekend
    /// traffic is itself a machine signature.
    pub weekend_damping_pct: i16,
    /// The same, for a configured holiday calendar.
    pub holiday_damping_pct: i16,
    /// IANA region whose holidays damp volume, or `null`.
    pub holiday_calendar: Option<String>,
    /// Days before the same partner may be paired with again.
    pub pair_cooldown_days: i16,
    /// Receive cap as a multiple of `daily_limit`.
    pub receive_cap_multiplier: f64,
    /// Include the mailbox's tracking domain in warmup mail.
    pub warm_tracking_domain: bool,
    /// The maintenance floor once warm.
    pub steady_state_floor: i32,
    /// The share of campaign volume tracked once warm.
    pub steady_state_share: f64,
    /// The maintenance ceiling once warm.
    pub steady_state_ceiling: i32,
    /// When the engine disabled this itself, if it did.
    pub auto_disabled_at: Option<DateTime<Utc>>,
    /// **Why it did.** Retained after a reactivation clears the disable.
    pub auto_disabled_reason: Option<String>,
    /// When warmup first started.
    pub started_at: Option<DateTime<Utc>>,
    /// The tag embedded in warmup mail so a mailbox rule can file it away.
    /// `null` until warmup is first enabled.
    pub filter_tag: Option<String>,
    /// When the current tag became current.
    pub filter_tag_effective_from: Option<DateTime<Utc>>,
    /// Where this mailbox sits on the ramp, and what caps it today.
    pub ramp: RampView,
    /// Advisory notes raised by the settings as they stand. Never blocking.
    pub warnings: Vec<String>,
}

/// One readiness gate, rendered individually.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupGateView {
    /// The gate's stable key — the name to report when it is the one holding.
    pub key: String,
    /// `pass`, `fail`, `unverified`, `no_data` or `not_applicable`.
    /// **`no_data` is not a pass.**
    pub outcome: &'static str,
    /// `hard`, `conditional`, `advisory` or `informational`.
    pub hardness: &'static str,
    /// Whether this gate is holding the mailbox back right now.
    pub blocking: bool,
    /// What was measured. `null` when nothing was — never defaulted to zero.
    #[schema(value_type = Object)]
    pub value: serde_json::Value,
    /// What it was compared against.
    #[schema(value_type = Object)]
    pub threshold: serde_json::Value,
    /// One line naming the evidence, or naming its absence.
    pub detail: String,
    /// Days until this is expected to pass, when that is computable.
    pub eta_days: Option<i32>,
}

impl From<&readiness::GateResult> for WarmupGateView {
    fn from(gate: &readiness::GateResult) -> Self {
        Self {
            key: gate.key.clone(),
            outcome: gate.outcome.as_str(),
            hardness: gate.hardness.as_str(),
            blocking: gate.blocking,
            value: gate.value.clone(),
            threshold: gate.threshold.clone(),
            detail: gate.detail.clone(),
            eta_days: gate.eta_days,
        }
    }
}

/// Whether a mailbox is warm enough to take campaign volume, and which named
/// condition says otherwise.
///
/// There is no aggregate figure in this struct and there must not be one. The
/// question "is this mailbox ready" has an answer per condition; a single
/// number is the shape that hides an unmeasured gate behind a measured one.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupReadinessView {
    /// Always `"warmup_readiness"`.
    pub object: &'static str,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: Uuid,
    /// **No gate is blocking.** Not "every gate passed": an advisory failure
    /// and an unverified conditional gate are both visible and neither stops
    /// sending.
    pub ready: bool,
    /// Every gate, individually.
    pub checks: Vec<WarmupGateView>,
    /// The keys of the gates actually holding, in evaluation order. Empty when
    /// `ready`. This is the field to render when a mailbox is refused campaign
    /// volume — the failing condition **by name**.
    pub blocked_by: Vec<String>,
    /// Days until every blocking gate is expected to clear. `null` when any of
    /// them has no estimate: a made-up date is worse than no date.
    pub eta_days: Option<i32>,
    /// The ceiling this mailbox may send today regardless of readiness, and
    /// why. Ready or not, warmup volume is not campaign volume.
    pub ramp: RampView,
}

/// A warmup pool and what it is actually made of.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupPoolView {
    /// Always `"warmup_pool"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The name the operator gave it.
    pub name: String,
    /// `workspace` (own mailboxes only, the default, always free) or
    /// `instance`.
    pub visibility: String,
    /// Free text.
    pub description: Option<String>,
    /// Whether this is the workspace's private pool.
    pub is_default: bool,
    /// Below this many participants the engine reduces volume and reports
    /// `pool_undersized`. It never fabricates traffic to fill the gap.
    pub min_participants_for_full_volume: i32,
    /// **Active participants in this operator's own pool.** There is no
    /// network-size figure anywhere in this API because there is no network.
    pub participant_count: i64,
    /// Distinct ESPs among them.
    pub provider_count: i64,
    /// Distinct sending domains among them.
    pub domain_count: i64,
    /// Whether the pool is concentrated enough that a placement figure measured
    /// in it generalises poorly — one provider, or fewer than two domains.
    pub concentrated: bool,
    /// When it was created.
    pub created_at: DateTime<Utc>,
}

/// One mailbox's membership of a pool.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupPoolMemberView {
    /// Always `"warmup_pool_member"`.
    pub object: &'static str,
    /// Membership row id.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: Uuid,
    /// `active`, `paused` or `left`.
    pub state: String,
    /// How much this mailbox will accept per day.
    pub receive_cap_per_day: i32,
    /// How much it has taken today.
    pub received_today: i32,
    /// What remains of the cap.
    pub receive_headroom: i32,
    /// Whether this member belongs to the calling workspace.
    ///
    /// An instance-scoped pool spans workspaces by construction, so a pool read
    /// can legitimately return rows the caller does not own. It gets the
    /// membership facts pairing needs and **not** the address or the sending
    /// domain of somebody else's mailbox.
    pub same_workspace: bool,
    /// The address — only for members of the calling workspace.
    pub email: Option<String>,
    /// The provider — safe to show, and it is what pool concentration means.
    pub esp: Option<String>,
    /// The sending domain — only for members of the calling workspace.
    pub sending_domain: Option<String>,
}

/// The page envelope `GET /warmup/pools/{id}/members` returns.
///
/// [`crate::extract::ListResponse`] is generic and therefore cannot describe
/// itself in the schema document, so a member row would otherwise never be
/// published and no client could see that `email` is nullable or what
/// `same_workspace` means. This mirrors it field for field; a unit test below
/// compares the two serialisations so they cannot drift.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupPoolMemberPageView {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<WarmupPoolMemberView>,
    /// Authoritative "keep paging".
    pub has_more: bool,
    /// The cursor for the next page.
    pub next_cursor: Option<String>,
    /// Reserved for endpoints that support backward paging.
    pub prev_cursor: Option<String>,
    /// **An estimate**, never a fact. `null` when counting is too expensive.
    pub total_estimate: Option<i64>,
}

/// A provider's step-by-step filter recipe, with the mailbox's tag substituted.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FilterRecipeView {
    /// Always `"warmup_filter_recipe"`.
    pub object: &'static str,
    /// `gmail`, `outlook`, and whatever else this instance seeds.
    pub provider: String,
    /// The recipe's headline.
    pub title: String,
    /// Ordered steps, each `{n, text, note?}`.
    #[schema(value_type = Object)]
    pub steps: serde_json::Value,
    /// The rule text. `{tag}` is substituted when `mailbox_id` was supplied and
    /// the mailbox has a current tag; otherwise the placeholder is left intact
    /// rather than filled with a tag that is not this mailbox's.
    pub filter_query: String,
    /// The folder the rule should file into.
    pub target_folder: String,
    /// The recipe's own caveat, e.g. "leave spam filtering alone".
    pub caveat: Option<String>,
}

/// This workspace's pools.
///
/// §4.9 gives `GET /warmup/pools` and `GET /warmup/filter_recipes` no `limit`
/// or `cursor`, because both are bounded by construction: pools are per
/// workspace and unique by name, and recipes are a seeded instance catalogue of
/// one row per provider. `GET /warmup/pools/{id}/members` *is* specified with
/// `limit` and `cursor`, and is keyset-paginated accordingly.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupPoolListView {
    /// Always `"list"`.
    pub object: &'static str,
    /// The pools.
    pub data: Vec<WarmupPoolView>,
}

/// The filter recipes this instance ships.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FilterRecipeListView {
    /// Always `"list"`.
    pub object: &'static str,
    /// The recipes.
    pub data: Vec<FilterRecipeView>,
}

/// The result of a bulk warmup edit.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkResultView {
    /// Always `"bulk_result"`.
    pub object: &'static str,
    /// How many mailboxes changed.
    pub updated: usize,
    /// How many ids named a mailbox that is not in this workspace.
    pub not_found: usize,
    /// The ids that were not found, so the caller can reconcile.
    #[schema(value_type = Vec<String>)]
    pub not_found_ids: Vec<Uuid>,
}

/// What `POST /mailboxes/{id}/warmup/regenerate_tag` returns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FilterTagView {
    /// Always `"warmup_filter_tag"`.
    pub object: &'static str,
    /// The new tag.
    pub filter_tag: String,
    /// When it became current. The previous tag's window closes at the same
    /// instant rather than being overwritten, so mail already in flight under
    /// it stays findable by the rescue poller.
    pub effective_from: DateTime<Utc>,
}

/// What `POST /mailboxes/{id}/warmup/reactivate` returns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReactivationView {
    /// The settings after the auto-disable was cleared.
    #[serde(flatten)]
    pub settings: WarmupSettingsView,
    /// **The reason that was cleared**, echoed back so it is not lost with the
    /// column. The mailbox timeline holds the durable record.
    pub cleared_reason: Option<String>,
    /// When the engine had disabled it.
    pub cleared_at: Option<DateTime<Utc>>,
}

// ── Requests ────────────────────────────────────────────────────────────────

/// `PATCH /mailboxes/{id}/warmup`, and the `changes` of the bulk edit.
///
/// Absent means unchanged, exactly as `repo::SettingPatch` reads it.
#[derive(Debug, Default, Clone, serde::Deserialize, utoipa::ToSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the patchable subset of §4.9.1, which is a table of independent toggles"
)]
#[allow(
    clippy::option_option,
    reason = "`holiday_calendar` is the one §4.9.1 field whose cleared state differs from \
              absent, and `repo::SettingPatch` reads the same two layers: an absent key \
              leaves it alone, an explicit null clears it. Collapsing them is the silent \
              bulk-edit data loss this endpoint exists to avoid"
)]
pub struct WarmupSettingsPatchRequest {
    /// Move the mailbox to another pool.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub pool_id: Option<WarmupPoolId>,
    /// Where the ramp starts.
    pub ramp_start: Option<i32>,
    /// 0–10. `0` disables the ramp.
    pub increase_by_day: Option<i32>,
    /// 1–200.
    pub daily_limit: Option<i32>,
    /// Skips the ramp. Warns on a young mailbox; never blocks.
    pub disable_slow_warmup: Option<bool>,
    /// 0–45.
    pub reply_rate_pct: Option<i16>,
    /// 0–100.
    pub open_rate_pct: Option<i16>,
    /// 0–100.
    pub spam_protection_pct: Option<i16>,
    /// 0–100.
    pub mark_important_pct: Option<i16>,
    /// Simulate dwell before marking read.
    pub read_emulation: Option<bool>,
    /// Send Mon–Fri only.
    pub weekdays_only: Option<bool>,
    /// 0–100.
    pub weekend_damping_pct: Option<i16>,
    /// IANA region, or `null` to clear. **`Option<Option<T>>` is deliberate:**
    /// an absent key leaves it alone, an explicit `null` clears it.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub holiday_calendar: Option<Option<String>>,
    /// Include the mailbox's tracking domain in warmup mail. Requires an
    /// `active` tracking domain; the send path enforces that, not this.
    pub warm_tracking_domain: Option<bool>,
}

/// Check a percentage field.
fn percent(errors: &mut ValidationErrors, pointer: &'static str, value: Option<i16>) {
    if value.is_some_and(|value| !(0..=100).contains(&value)) {
        errors.field(pointer, "out_of_range", "must be between 0 and 100");
    }
}

impl Validate for WarmupSettingsPatchRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self
            .increase_by_day
            .is_some_and(|value| !(0..=10).contains(&value))
        {
            errors.field(
                "/increase_by_day",
                "out_of_range",
                "must be between 0 and 10; 0 disables the ramp",
            );
        }
        if self
            .daily_limit
            .is_some_and(|value| !(1..=200).contains(&value))
        {
            errors.field("/daily_limit", "out_of_range", "must be between 1 and 200");
        }
        if self
            .ramp_start
            .is_some_and(|value| !(0..=200).contains(&value))
        {
            errors.field("/ramp_start", "out_of_range", "must be between 0 and 200");
        }
        if self
            .reply_rate_pct
            .is_some_and(|value| !(0..=45).contains(&value))
        {
            errors.field(
                "/reply_rate_pct",
                "out_of_range",
                "must be between 0 and 45",
            );
        }
        percent(&mut errors, "/open_rate_pct", self.open_rate_pct);
        percent(
            &mut errors,
            "/spam_protection_pct",
            self.spam_protection_pct,
        );
        percent(&mut errors, "/mark_important_pct", self.mark_important_pct);
        percent(
            &mut errors,
            "/weekend_damping_pct",
            self.weekend_damping_pct,
        );
        errors.into_result()
    }
}

impl WarmupSettingsPatchRequest {
    /// Into the repository's patch.
    fn into_patch(self) -> repo::SettingPatch {
        repo::SettingPatch {
            pool_id: self.pool_id,
            ramp_start: self.ramp_start,
            increase_by_day: self.increase_by_day,
            daily_limit: self.daily_limit,
            disable_slow_warmup: self.disable_slow_warmup,
            reply_rate_pct: self.reply_rate_pct,
            open_rate_pct: self.open_rate_pct,
            spam_protection_pct: self.spam_protection_pct,
            mark_important_pct: self.mark_important_pct,
            read_emulation: self.read_emulation,
            weekdays_only: self.weekdays_only,
            weekend_damping_pct: self.weekend_damping_pct,
            holiday_calendar: self.holiday_calendar,
            warm_tracking_domain: self.warm_tracking_domain,
        }
    }
}

/// `POST /mailboxes/{id}/warmup/enable`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct EnableWarmupRequest {
    /// The pool to enrol in. Omitted, the workspace's private pool is used and
    /// created on first use — enabling warmup never requires the operator to
    /// first understand what a pool is.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub pool_id: Option<WarmupPoolId>,
}

impl Validate for EnableWarmupRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// `POST /mailboxes/{id}/warmup/disable`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct DisableWarmupRequest {
    /// Why, kept on the settings row so the next reader sees it.
    #[serde(default)]
    pub reason: Option<String>,
}

impl Validate for DisableWarmupRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self
            .reason
            .as_deref()
            .is_some_and(|text| text.chars().count() > 200)
        {
            errors.field("/reason", "max_length", "at most 200 characters");
        }
        errors.into_result()
    }
}

/// `PATCH /mailboxes/warmup/bulk`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkWarmupPatchRequest {
    /// The mailboxes to change.
    #[schema(value_type = Vec<String>)]
    pub ids: Vec<MailboxId>,
    /// The changes. An absent field is left unchanged.
    pub changes: WarmupSettingsPatchRequest,
}

impl Validate for BulkWarmupPatchRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.ids.is_empty() {
            errors.field("/ids", "required", "name at least one mailbox");
        }
        if self.ids.len() > MAX_BULK_IDS {
            errors.field(
                "/ids",
                "max_items",
                format!("at most {MAX_BULK_IDS} mailboxes in one request"),
            );
        }
        if let Err(error) = self.changes.validate() {
            for field in error.field_errors() {
                errors.field(
                    format!("/changes{}", field.pointer.as_deref().unwrap_or("")),
                    field.code,
                    field.detail.clone(),
                );
            }
        }
        errors.into_result()
    }
}

/// `POST /warmup/pools`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreatePoolRequest {
    /// 1–80 characters, unique within the workspace.
    pub name: String,
    /// `workspace` (the default) or `instance`.
    #[serde(default)]
    pub visibility: Option<String>,
}

impl Validate for CreatePoolRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        let length = self.name.trim().chars().count();
        if !(1..=80).contains(&length) {
            errors.field("/name", "out_of_range", "1 to 80 characters");
        }
        if self
            .visibility
            .as_deref()
            .is_some_and(|value| !matches!(value, "workspace" | "instance"))
        {
            errors.field(
                "/visibility",
                "invalid_enum_value",
                "must be `workspace` or `instance`",
            );
        }
        errors.into_result()
    }
}

/// Query for `GET /warmup/filter_recipes`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct FilterRecipeQuery {
    /// One provider, e.g. `gmail` or `outlook`. Omitted, every recipe.
    pub provider: Option<String>,
    /// Substitute this mailbox's current filter tag into `filter_query`.
    /// Omitted, the `{tag}` placeholder is left in place.
    #[param(value_type = Option<String>)]
    pub mailbox_id: Option<MailboxId>,
}

// ── Settings ────────────────────────────────────────────────────────────────

/// A mailbox's warmup settings, its filter tag, and where it is on the ramp.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/warmup",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Settings, tag and ramp position", body = WarmupSettingsView),
        (status = 404, description = "No such mailbox in this workspace"),
    ),
)]
async fn get_warmup_settings(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<WarmupSettingsView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;
    let id = mailbox_of(&state, &scoped, id).await?;
    let settings = WarmupService::new(state.ctx.clone())
        .settings(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(
        settings_view(&state, &scoped, &settings, Vec::new()).await?,
    ))
}

/// Change a mailbox's warmup settings.
///
/// Everything in §4.9.1 that is settable is settable here and in the bulk edit.
/// Out-of-range values are refused field by field with a JSON Pointer rather
/// than clamped: silently clamping is how an operator ends up believing a limit
/// they did not set.
#[utoipa::path(
    patch,
    path = "/mailboxes/{id}/warmup",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = WarmupSettingsPatchRequest,
    responses(
        (status = 200, description = "The settings as they now stand", body = WarmupSettingsView),
        (status = 404, description = "No such mailbox in this workspace"),
        (status = 422, description = "A field is out of range"),
    ),
)]
async fn patch_warmup_settings(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    ValidJson(body): ValidJson<WarmupSettingsPatchRequest>,
) -> Result<Json<WarmupSettingsView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    let mailbox = MailboxService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;

    let mut warnings = Vec::new();
    if body.disable_slow_warmup == Some(true) {
        warnings.push(young_mailbox_warning(mailbox.connected_at, state.ctx.now()));
    }

    let settings = WarmupService::new(state.ctx.clone())
        .patch_settings(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &body.into_patch(),
        )
        .await?;
    Ok(Json(
        settings_view(&state, &scoped, &settings, warnings).await?,
    ))
}

/// Edit many mailboxes' warmup settings at once.
#[utoipa::path(
    patch,
    path = "/mailboxes/warmup/bulk",
    tag = "warmup",
    request_body = BulkWarmupPatchRequest,
    responses(
        (status = 200, description = "What changed", body = BulkResultView),
        (status = 422, description = "A field is out of range, or too many ids"),
    ),
)]
async fn patch_warmup_bulk(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<BulkWarmupPatchRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let patch = body.changes.into_patch();
            let mailboxes = MailboxService::new(ctx.clone());
            let warmup = WarmupService::new(ctx);
            let mut updated = 0_usize;
            let mut missing = Vec::new();
            for id in body.ids {
                // The mailbox is resolved first on purpose: `settings` creates
                // the defaults row on read, so patching an id that is not this
                // workspace's mailbox would mint a settings row for it.
                if mailboxes.get(&scope, workspace, id).await.is_err() {
                    missing.push(id.as_uuid());
                    continue;
                }
                warmup.patch_settings(&scope, workspace, id, &patch).await?;
                updated = updated.saturating_add(1);
            }
            serde_json::to_value(BulkResultView {
                object: "bulk_result",
                updated,
                not_found: missing.len(),
                not_found_ids: missing,
            })
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

// ── Enrolment ───────────────────────────────────────────────────────────────

/// Enrol a mailbox in a pool and start warming it.
///
/// Joining the pool, minting the filter tag and setting `started_at` happen in
/// one transaction inside the service, so a mailbox is never "warming against
/// nothing" — the schema's `warmup_setting_enabled_needs_pool` constraint makes
/// that state unrepresentable.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/warmup/enable",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = EnableWarmupRequest,
    responses(
        (status = 200, description = "Warming", body = WarmupSettingsView),
        (status = 404, description = "No such mailbox in this workspace"),
        (status = 409, description = "That idempotency key was used for a different request"),
        (status = 422, description = "No such pool"),
    ),
)]
async fn enable_warmup(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<EnableWarmupRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    // The key's *creator* is the right answer for `opt_in_by`: it records which
    // account the enrolment is answerable to, not which human was at a keyboard.
    let actor = scoped.principal().user_id();
    let scoped_for_view = scoped.0.clone();
    let state_for_view = state.clone();
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::OK,
        move || async move {
            MailboxService::new(ctx.clone())
                .get(&scope, workspace, id)
                .await?;
            let settings = WarmupService::new(ctx)
                .enable(&scope, workspace, id, body.pool_id, actor)
                .await?;
            let view =
                settings_view(&state_for_view, &scoped_for_view, &settings, Vec::new()).await?;
            serde_json::to_value(view)
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Withdraw a mailbox from warmup.
///
/// The pool membership and the filter tag are left in place: rejoining is then
/// an enable rather than a re-onboarding, and mail already in flight under the
/// tag stays findable by the rescue poller.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/warmup/disable",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    request_body = DisableWarmupRequest,
    responses(
        (status = 200, description = "Stopped", body = WarmupSettingsView),
        (status = 404, description = "No such mailbox in this workspace"),
        (status = 409, description = "That idempotency key was used for a different request"),
    ),
)]
async fn disable_warmup(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<DisableWarmupRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    let scoped_for_view = scoped.0.clone();
    let state_for_view = state.clone();
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::OK,
        move || async move {
            MailboxService::new(ctx.clone())
                .get(&scope, workspace, id)
                .await?;
            let reason = body
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty());
            let settings = WarmupService::new(ctx)
                .disable(&scope, workspace, id, reason)
                .await?;
            let view =
                settings_view(&state_for_view, &scoped_for_view, &settings, Vec::new()).await?;
            serde_json::to_value(view)
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Clear an automatic disable and resume warming.
///
/// `409` when nothing auto-disabled this mailbox: an operator who turned warmup
/// off themselves wants `enable`, and answering `200` to a reactivation that
/// reactivated nothing would say an intervention happened when it did not.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/warmup/reactivate",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Resumed; the cleared reason is echoed back", body = ReactivationView),
        (status = 404, description = "No such mailbox in this workspace"),
        (status = 409, description = "It was not auto-disabled"),
    ),
)]
async fn reactivate_warmup(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    action: OptionalAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    let actor = scoped.principal().user_id();
    let scoped_for_view = scoped.0.clone();
    let state_for_view = state.clone();
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        action.plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::OK,
        move || async move {
            MailboxService::new(ctx.clone())
                .get(&scope, workspace, id)
                .await?;
            let warmup = WarmupService::new(ctx);
            let before = warmup.settings(&scope, workspace, id).await?;
            if before.auto_disabled_at.is_none() {
                return Err(ApiError::with_detail(
                    ErrorCode::InvalidStateTransition,
                    "this mailbox was not disabled automatically, so there is nothing to \
                     reactivate; use `enable` to turn warmup back on",
                ));
            }
            let settings = warmup
                .enable(&scope, workspace, id, before.pool_id, actor)
                .await?;
            let view =
                settings_view(&state_for_view, &scoped_for_view, &settings, Vec::new()).await?;
            serde_json::to_value(ReactivationView {
                settings: view,
                cleared_reason: before.auto_disabled_reason.clone(),
                cleared_at: before.auto_disabled_at,
            })
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Mint a fresh filter tag for a mailbox.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/warmup/regenerate_tag",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "The new tag and when it took effect", body = FilterTagView),
        (status = 404, description = "No such mailbox in this workspace"),
    ),
)]
async fn regenerate_filter_tag(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    action: OptionalAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    let actor = scoped.principal().user_id();
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        action.plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::OK,
        move || async move {
            MailboxService::new(ctx.clone())
                .get(&scope, workspace, id)
                .await?;
            let (tag, effective_from) = WarmupService::new(ctx)
                .regenerate_filter_tag(&scope, workspace, id, actor)
                .await?;
            serde_json::to_value(FilterTagView {
                object: "warmup_filter_tag",
                filter_tag: tag,
                effective_from,
            })
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

// ── Readiness ───────────────────────────────────────────────────────────────

/// Is this mailbox warm enough to take campaign volume, and if not, which named
/// condition says so?
///
/// The gates are recomputed and re-persisted on read so the answer and the
/// stored `mailbox_readiness_state` cannot disagree. Every gate carries its own
/// threshold and evidence line; `blocked_by` names the ones holding.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/warmup/readiness",
    tag = "warmup",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "Every gate, and which are holding", body = WarmupReadinessView),
        (status = 404, description = "No such mailbox in this workspace"),
    ),
)]
async fn get_warmup_readiness(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MailboxId>,
) -> Result<Json<WarmupReadinessView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;
    let id = mailbox_of(&state, &scoped, id).await?;
    let service = WarmupService::new(state.ctx.clone());
    let gates = service
        .readiness(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let settings = service
        .settings(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let ramp = ramp_view(&state, &scoped, &settings).await?;

    Ok(Json(WarmupReadinessView {
        object: "warmup_readiness",
        mailbox_id: id.as_uuid(),
        ready: readiness::is_ready(&gates),
        blocked_by: readiness::blocking(&gates)
            .iter()
            .map(|gate| gate.key.clone())
            .collect(),
        eta_days: readiness::eta_days(&gates),
        checks: gates.iter().map(WarmupGateView::from).collect(),
        ramp,
    }))
}

// ── Pools ───────────────────────────────────────────────────────────────────

/// The workspace's warmup pools, with what each is actually made of.
#[utoipa::path(
    get,
    path = "/warmup/pools",
    tag = "warmup",
    responses(
        (status = 200, description = "This workspace's pools", body = WarmupPoolListView),
    ),
)]
async fn list_warmup_pools(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<WarmupPoolListView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;
    let service = WarmupService::new(state.ctx.clone());
    let pools = service
        .pools(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;

    // One composition read per pool. A workspace has one pool by default and a
    // handful at most, and `warmup_pool_name_uk` keeps it that way, so this is
    // a bounded fan-out rather than an N+1 over a growing table.
    let mut data = Vec::with_capacity(pools.len());
    for pool in &pools {
        let composition = service
            .pool_composition(&scoped.tenant.scope, scoped.tenant.workspace_id, pool.id)
            .await?;
        data.push(WarmupPoolView {
            object: "warmup_pool",
            id: pool.id.as_uuid(),
            name: pool.name.clone(),
            visibility: pool.scope.clone(),
            description: pool.description.clone(),
            is_default: pool.is_default,
            min_participants_for_full_volume: pool.min_participants_for_full_volume,
            participant_count: composition.participants,
            provider_count: composition.providers,
            domain_count: composition.domains,
            concentrated: composition.is_concentrated(),
            created_at: pool.created_at,
        });
    }
    Ok(Json(WarmupPoolListView {
        object: "list",
        data,
    }))
}

/// Create a warmup pool.
#[utoipa::path(
    post,
    path = "/warmup/pools",
    tag = "warmup",
    request_body = CreatePoolRequest,
    responses(
        (status = 201, description = "The pool", body = WarmupPoolView),
        (status = 403, description = "Creating a pool is an admin action"),
        (status = 409, description = "That name is taken, or the key was reused"),
        (status = 422, description = "A malformed name or visibility"),
    ),
)]
async fn create_warmup_pool(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreatePoolRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupWrite)
        .map_err(map_auth_error)?;
    // §4.9 marks this row `S:admin` while `warmup:write` is viewer-level,
    // because tuning your own mailbox and creating shared infrastructure are
    // different acts. `require` cannot express that, so the role is checked here.
    if !matches!(scoped.tenant.role, Role::Owner | Role::Admin) {
        return Err(ApiError::with_detail(
            ErrorCode::InsufficientRole,
            "creating a warmup pool is an admin action",
        ));
    }
    // Not `user_id()`, unlike `opt_in_by` above: `warmup_pool.created_by` is a
    // foreign key into `app_user` and reads as "this person built this pool".
    let created_by = acting_person(scoped.principal());
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let visibility = body.visibility.as_deref().unwrap_or("workspace").to_owned();
            let mut conn = scope.acquire(ctx.pool()).await?;
            let pool = repo::insert_pool(
                &mut conn,
                WarmupPoolId::new(),
                workspace,
                body.name.trim(),
                &visibility,
                false,
                created_by,
            )
            .await?;
            let composition = repo::pool_composition(&mut conn, workspace, pool.id).await?;
            serde_json::to_value(WarmupPoolView {
                object: "warmup_pool",
                id: pool.id.as_uuid(),
                name: pool.name.clone(),
                visibility: pool.scope.clone(),
                description: pool.description.clone(),
                is_default: pool.is_default,
                min_participants_for_full_volume: pool.min_participants_for_full_volume,
                participant_count: composition.participants,
                provider_count: composition.providers,
                domain_count: composition.domains,
                concentrated: composition.is_concentrated(),
                created_at: pool.created_at,
            })
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// Who is in a pool.
///
/// Keyset-paginated on `mailbox_id`, which is the order
/// `repo::pool_members` already returns and the order the membership index
/// supports. The page is cut in this handler rather than in SQL because the
/// repository read is pool-wide by design — an instance-scoped pool spans
/// workspaces, and its counterparties are the reason to be in one.
///
/// **The redaction is not here.** `repo::pool_members` passes the caller's
/// workspace to migration `0208`'s `tp_warmup_pool_roster`, which decides what
/// that workspace may see before the rows are sent: another tenant's member
/// arrives with `email` and `sending_domain` already absent and
/// `same_workspace = false`. This handler renders what it is given. Until task
/// #69 it did the hiding itself, after fetching everything — which worked only
/// for as long as row-level security was inert on the connection.
#[utoipa::path(
    get,
    path = "/warmup/pools/{id}/members",
    tag = "warmup",
    // The handler takes `Pagination`, so these are read — but `PageQuery` does
    // not derive `IntoParams`, so they reach the document only where a module
    // redeclares them. Undeclared, this route advertised no query parameters at
    // all while accepting them, which is how a client learns the wrong contract
    // from the generated reference.
    params(
        ("id" = String, Path, description = "The pool id"),
        ("limit" = Option<u32>, Query, description = "1–200. Never silently clamped."),
        ("cursor" = Option<String>, Query, description = "Opaque, copied verbatim from `next_cursor`."),
        ("starting_after" = Option<String>, Query, description = "Alias for `cursor`."),
        ("order" = Option<String>, Query, description = "`asc` or `desc`."),
        ("sort" = Option<String>, Query, description = "The sort key; `mailbox_id` here."),
    ),
    responses(
        (status = 200, description = "A page of members, keyset-paginated on mailbox_id", body = WarmupPoolMemberPageView),
        (status = 404, description = "No such pool in this workspace"),
    ),
)]
async fn list_warmup_pool_members(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<WarmupPoolId>,
    pagination: Pagination,
) -> Result<Json<crate::extract::ListResponse<WarmupPoolMemberView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;
    let service = WarmupService::new(state.ctx.clone());

    // Resolve the pool through the workspace's own list, so a pool id belonging
    // to somebody else is a `404` before any membership row is read.
    let pools = service
        .pools(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    if !pools.iter().any(|pool| pool.id == id) {
        return Err(ApiError::new(ErrorCode::NotFound));
    }

    let sort = pagination.sort_key(&[SORT_MAILBOX], SORT_MAILBOX)?;
    let pool_key = id.as_uuid().to_string();
    let fingerprint = filter_fingerprint(&[("pool", pool_key.as_str())]);
    let after = pagination
        .cursor(sort, &fingerprint)?
        .map(|cursor| cursor.id);

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let mut rows = repo::pool_members(&mut conn, scoped.tenant.workspace_id, id).await?;
    drop(conn);
    if pagination.order == Order::Desc {
        rows.reverse();
    }
    let page: Vec<WarmupPoolMemberView> = rows
        .iter()
        .filter(|row| match after {
            None => true,
            Some(anchor) => match pagination.order {
                Order::Asc => row.mailbox_id.as_uuid() > anchor,
                Order::Desc => row.mailbox_id.as_uuid() < anchor,
            },
        })
        .take(usize::try_from(pagination.fetch_limit()).unwrap_or(usize::MAX))
        .map(|row| {
            // No redaction here any more, and that is the point of task #69's
            // last blocker. `repo::pool_members` returns what `0208`'s definer
            // function decided this workspace may see: a foreign member arrives
            // with `email` and `sending_domain` already absent, so a future
            // edit to this view cannot un-hide them and a new field cannot
            // forget to. The response is byte-for-byte what it was.
            WarmupPoolMemberView {
                object: "warmup_pool_member",
                id: row.id.as_uuid(),
                mailbox_id: row.mailbox_id.as_uuid(),
                state: row.state.clone(),
                receive_cap_per_day: row.receive_cap_per_day,
                received_today: row.received_today,
                receive_headroom: row
                    .receive_cap_per_day
                    .saturating_sub(row.received_today)
                    .max(0),
                same_workspace: row.same_workspace,
                email: row.email.clone(),
                esp: row.esp.clone(),
                sending_domain: row.sending_domain.clone(),
            }
        })
        .collect();

    Ok(Json(pagination.into_page(
        page,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.mailbox_id)], view.mailbox_id),
    )?))
}

// ── Filter recipes ──────────────────────────────────────────────────────────

/// The provider filter recipes this instance ships.
///
/// A warmup filter tag is only useful once a rule in the mailbox files mail
/// carrying it, so the instructions ship with the tag rather than beside it.
#[utoipa::path(
    get,
    path = "/warmup/filter_recipes",
    tag = "warmup",
    params(FilterRecipeQuery),
    responses(
        (status = 200, description = "Recipes, with the tag substituted when a mailbox was named", body = FilterRecipeListView),
        (status = 404, description = "No such mailbox in this workspace"),
    ),
)]
async fn list_filter_recipes(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<FilterRecipeQuery>,
) -> Result<Json<FilterRecipeListView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;
    if let Some(provider) = query.provider.as_deref()
        && !provider
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || char == '_' || char == '-')
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            "`provider` is a short provider slug such as `gmail` or `outlook`",
        ));
    }

    let rows = if let Some(mailbox) = query.mailbox_id {
        let mailbox = mailbox_of(&state, &scoped, mailbox).await?;
        WarmupService::new(state.ctx.clone())
            .filter_recipes(
                &scoped.tenant.scope,
                scoped.tenant.workspace_id,
                mailbox,
                query.provider.as_deref(),
            )
            .await?
    } else {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        repo::filter_recipes(&mut conn, query.provider.as_deref()).await?
    };

    Ok(Json(FilterRecipeListView {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| FilterRecipeView {
                object: "warmup_filter_recipe",
                provider: row.provider,
                title: row.title,
                steps: row.steps,
                filter_query: row.filter_query,
                target_folder: row.target_folder,
                caveat: row.caveat,
            })
            .collect(),
    }))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// A bodyless `Idem: yes` action.
///
/// [`MaybeIdempotent`] is the `Idem: yes` shape but reads a JSON body, and
/// `reactivate` and `regenerate_tag` have none. Four lines, kept local, as in
/// `v1/tracking_domains.rs` and `v1/jobs.rs`.
#[derive(Debug, Clone)]
struct OptionalAction {
    plan: Option<Plan>,
}

impl axum::extract::FromRequestParts<AppState> for OptionalAction {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            plan: Plan::optional(&parts.method, &parts.uri, &parts.headers, b"")?,
        })
    }
}

/// Prove the mailbox is this workspace's before any warmup row is touched.
///
/// `repo::settings` creates the defaults row on read, so a route that took the
/// path id on trust would mint a `warmup_setting` for whatever uuid was in the
/// URL. Resolving through the mailbox read makes a foreign or unknown id a
/// `404` instead.
async fn mailbox_of(
    state: &AppState,
    scoped: &Scoped,
    id: MailboxId,
) -> Result<MailboxId, ApiError> {
    MailboxService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(id)
}

/// The warning §4.9.1 requires when the ramp is skipped on a young mailbox.
///
/// When the connection date is unknown the warning says so rather than assuming
/// the mailbox is old enough. An assumed age is a fabricated fact.
fn young_mailbox_warning(connected_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    match connected_at {
        Some(connected)
            if now.signed_duration_since(connected) < Duration::days(YOUNG_MAILBOX_DAYS) =>
        {
            format!(
                "`disable_slow_warmup` skips the ramp on a mailbox connected less than \
                 {YOUNG_MAILBOX_DAYS} days ago. Sending at the full limit from a new mailbox is \
                 the pattern providers filter hardest. This is a warning, not a refusal."
            )
        }
        Some(_) => format!(
            "`disable_slow_warmup` skips the ramp entirely. This mailbox has been connected for \
             more than {YOUNG_MAILBOX_DAYS} days, so the risk is lower, but the ceiling is now \
             `daily_limit` from the first day."
        ),
        None => "`disable_slow_warmup` skips the ramp entirely, and this mailbox has no recorded \
             connection date, so its age could not be checked. The ceiling is now `daily_limit` \
             from the first day."
            .to_owned(),
    }
}

/// Build the settings view, reading the current tag and the ramp position.
async fn settings_view(
    state: &AppState,
    scoped: &Scoped,
    settings: &repo::SettingRow,
    warnings: Vec<String>,
) -> Result<WarmupSettingsView, ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = repo::current_filter_tag(&mut conn, scoped.tenant.workspace_id, settings.mailbox_id)
        .await?;
    drop(conn);
    let ramp = ramp_view(state, scoped, settings).await?;

    Ok(WarmupSettingsView {
        object: "warmup_settings",
        mailbox_id: settings.mailbox_id.as_uuid(),
        pool_id: settings.pool_id.map(|pool| pool.as_uuid()),
        enabled: settings.enabled,
        ramp_start: settings.ramp_start,
        ramp_growth: settings.ramp_growth,
        increase_by_day: settings.increase_by_day,
        daily_limit: settings.daily_limit,
        plateau_from_day: settings.plateau_from_day,
        disable_slow_warmup: settings.disable_slow_warmup,
        reply_rate_pct: settings.reply_rate_pct,
        open_rate_pct: settings.open_rate_pct,
        spam_protection_pct: settings.spam_protection_pct,
        mark_important_pct: settings.mark_important_pct,
        read_emulation: settings.read_emulation,
        weekdays_only: settings.weekdays_only,
        weekend_damping_pct: settings.weekend_damping_pct,
        holiday_damping_pct: settings.holiday_damping_pct,
        holiday_calendar: settings.holiday_calendar.clone(),
        pair_cooldown_days: settings.pair_cooldown_days,
        receive_cap_multiplier: settings.receive_cap_multiplier,
        warm_tracking_domain: settings.warm_tracking_domain,
        steady_state_floor: settings.steady_state_floor,
        steady_state_share: settings.steady_state_share,
        steady_state_ceiling: settings.steady_state_ceiling,
        auto_disabled_at: settings.auto_disabled_at,
        auto_disabled_reason: settings.auto_disabled_reason.clone(),
        started_at: settings.started_at,
        filter_tag: tag.as_ref().map(|(tag, _)| tag.clone()),
        filter_tag_effective_from: tag.map(|(_, from)| from),
        ramp,
        warnings,
    })
}

/// Where this mailbox sits on the ramp today, and what is capping it.
///
/// Every cap is applied in the order the send planner applies it — curve, then
/// calendar, then pool — and the **last** rule to lower the ceiling is the one
/// reported, because that is the one an operator has to change to move the
/// number. Nothing here writes: this is the same arithmetic
/// `WarmupService::plan_day` performs, evaluated for display, so a read of the
/// ramp cannot insert a day's pairings as a side effect.
#[allow(
    clippy::too_many_lines,
    reason = "the caps are applied in the order the send planner applies them — curve, then \
              calendar, then pool — and each one records the name and the sentence it is \
              reported under. Splitting the chain would separate a cap from its explanation, \
              which is the whole reason this view exists rather than a bare number"
)]
async fn ramp_view(
    state: &AppState,
    scoped: &Scoped,
    settings: &repo::SettingRow,
) -> Result<RampView, ApiError> {
    let today = state.ctx.now().date_naive();
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let prior = tp_db::repo::mailbox::accrued_ramp_days_before(
        &mut conn,
        scoped.tenant.workspace_id,
        settings.mailbox_id,
        today,
    )
    .await?;
    let accrued = prior.saturating_add(1);
    let composition = match settings.pool_id {
        Some(pool) => {
            Some(repo::pool_composition(&mut conn, scoped.tenant.workspace_id, pool).await?)
        }
        None => None,
    };
    // `min_participants_for_full_volume` lives on the pool, not on the settings
    // row, and it is per-pool configuration rather than a constant. Read it
    // rather than assuming the schema default, so an operator who raised it
    // sees `pool_undersized` at the threshold they set.
    let min_participants = match settings.pool_id {
        Some(pool) => repo::pools(&mut conn, scoped.tenant.workspace_id)
            .await?
            .iter()
            .find(|row| row.id == pool)
            .map(|row| row.min_participants_for_full_volume),
        None => None,
    };
    let pool_capacity = tp_app::services::warmup::capacity_for_day(
        &mut conn,
        scoped.tenant.workspace_id,
        settings,
        today,
    )
    .await?;
    drop(conn);

    let shape = tp_app::services::warmup::shape_for(settings);
    let ramp_day = u32::try_from(accrued).unwrap_or(u32::MAX).max(1);
    let curve_emails = curve::target(&shape, ramp_day);

    let pool_undersized = match (composition, min_participants) {
        (Some(composition), Some(minimum)) => composition.participants < i64::from(minimum),
        // No pool, or a pool whose row could not be read: the honest answer is
        // "not undersized as far as anything measured here", not a guess.
        _ => false,
    };

    let mut ceiling;
    let mut capped: Option<curve::CappedBy> = None;
    let mut detail: Option<String> = None;

    if settings.enabled {
        if curve_emails < shape.daily_limit {
            capped = Some(curve::CappedBy::Ramp);
            detail = Some(format!(
                "The limit reaches {} emails by day {}.",
                settings.daily_limit, settings.plateau_from_day
            ));
        }
        ceiling = tp_app::services::warmup::daily_cap(settings, prior, today);
        if ceiling < curve_emails {
            capped = Some(curve::CappedBy::Weekend);
            detail = Some(if settings.weekdays_only {
                "This mailbox sends on weekdays only.".to_owned()
            } else {
                format!("Weekend volume falls by {}%.", settings.weekend_damping_pct)
            });
        }
        if let Some(capacity) = pool_capacity
            && capacity < ceiling
        {
            ceiling = capacity;
            capped = Some(curve::CappedBy::PoolSize);
            detail = Some(format!("You have {capacity} eligible partners today."));
        }
    } else {
        ceiling = 0;
        capped = Some(curve::CappedBy::Operator);
        detail = Some("Warmup is switched off for this mailbox.".to_owned());
    }

    let schedule = (1..=RAMP_PREVIEW_DAYS)
        .map(|day| RampDayView {
            ramp_day: day,
            ceiling_emails: curve::target(&shape, day),
        })
        .collect();

    Ok(RampView {
        object: "warmup_ramp",
        on_date: today,
        ramp_day: accrued,
        ceiling_emails: ceiling,
        curve_emails,
        daily_limit: settings.daily_limit,
        capped_by: capped.map(curve::CappedBy::as_str),
        capped_detail: detail,
        pool_capacity_emails: pool_capacity,
        pool_undersized,
        schedule,
        note: VOLUME_NOTE,
    })
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *creator*, and `warmup_pool.created_by` is
/// `references app_user (id) on delete set null`
/// (`migrations/0088_warmup.sql:25`): a claim that a named human built this
/// pool. A key minted in March creating a pool in August would record the
/// minter as its author, and nothing afterwards can tell that apart from their
/// having created it.
///
/// This is the one attribution in this module that is a person claim. The
/// enrolment sites nearby deliberately keep `user_id()` — `opt_in_by` records
/// which account the enrolment is answerable to, which is the credential
/// owner's question — and the difference is why the choice is made per column
/// rather than per module.
///
/// `warmup_pool` has no `actor_kind` column, so `None` is the whole of the
/// honest answer here; the credential that acted remains attributable through
/// the audit log.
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
    fn a_key_builds_a_pool_as_nobody_while_enrolment_still_names_the_account() {
        // Both halves matter. `user_id()` naming the minter is *correct* for
        // `opt_in_by`, and this module keeps it there; `acting_person` is what
        // `warmup_pool.created_by` needs, because that column is read as "who
        // built this".
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and `opt_in_by` still wants it"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so `warmup_pool.created_by` stays null"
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

    fn patch() -> WarmupSettingsPatchRequest {
        WarmupSettingsPatchRequest::default()
    }

    #[test]
    fn the_ranges_in_the_specification_are_the_ranges_enforced() {
        assert!(
            WarmupSettingsPatchRequest {
                daily_limit: Some(0),
                ..patch()
            }
            .validate()
            .is_err(),
            "a daily limit of zero was accepted; §4.9.1 says 1-200"
        );
        assert!(
            WarmupSettingsPatchRequest {
                daily_limit: Some(201),
                ..patch()
            }
            .validate()
            .is_err()
        );
        assert!(
            WarmupSettingsPatchRequest {
                daily_limit: Some(200),
                increase_by_day: Some(0),
                ..patch()
            }
            .validate()
            .is_ok(),
            "increase_by_day 0 is the documented way to disable the ramp"
        );
        assert!(
            WarmupSettingsPatchRequest {
                increase_by_day: Some(11),
                ..patch()
            }
            .validate()
            .is_err()
        );
        for value in [-1_i16, 46, 101] {
            assert!(
                WarmupSettingsPatchRequest {
                    reply_rate_pct: Some(value),
                    ..patch()
                }
                .validate()
                .is_err(),
                "{value} accepted as a percentage"
            );
        }
    }

    #[test]
    fn a_bulk_edit_reports_the_field_that_failed_under_changes() {
        let request = BulkWarmupPatchRequest {
            ids: vec![MailboxId::new()],
            changes: WarmupSettingsPatchRequest {
                daily_limit: Some(9_000),
                ..patch()
            },
        };
        let error = request.validate().expect_err("9000 is not 1-200");
        assert_eq!(
            error.field_errors()[0].pointer.as_deref(),
            Some("/changes/daily_limit"),
            "a bulk edit must point at the field inside `changes`, not at the top level"
        );
    }

    #[test]
    fn an_empty_or_oversized_bulk_edit_is_refused_at_the_door() {
        assert!(
            BulkWarmupPatchRequest {
                ids: Vec::new(),
                changes: patch(),
            }
            .validate()
            .is_err()
        );
        assert!(
            BulkWarmupPatchRequest {
                ids: (0..=MAX_BULK_IDS).map(|_| MailboxId::new()).collect(),
                changes: patch(),
            }
            .validate()
            .is_err(),
            "an unbounded id list is an unbounded request"
        );
    }

    #[test]
    fn a_pool_needs_a_name_and_a_known_visibility() {
        assert!(
            CreatePoolRequest {
                name: "   ".to_owned(),
                visibility: None,
            }
            .validate()
            .is_err()
        );
        assert!(
            CreatePoolRequest {
                name: "Private pool".to_owned(),
                visibility: Some("everybody".to_owned()),
            }
            .validate()
            .is_err(),
            "an unknown visibility would fail the table's check constraint as a 500"
        );
        assert!(
            CreatePoolRequest {
                name: "Seed pool".to_owned(),
                visibility: Some("instance".to_owned()),
            }
            .validate()
            .is_ok()
        );
    }

    /// The young-mailbox warning must never assume an age it does not know.
    #[test]
    fn an_unknown_connection_date_warns_that_it_is_unknown() {
        let now = DateTime::parse_from_rfc3339("2026-08-07T09:00:00Z")
            .expect("a literal timestamp parses")
            .with_timezone(&Utc);
        let text = young_mailbox_warning(None, now);
        assert!(
            text.contains("no recorded connection date"),
            "an unknown age was reported as if it had been checked: {text}"
        );

        let young = young_mailbox_warning(Some(now - Duration::days(3)), now);
        assert!(young.contains("less than 30 days"), "{young}");
        assert!(
            young.contains("warning, not a refusal"),
            "§4.9.1 says this warns and does not block: {young}"
        );

        let old = young_mailbox_warning(Some(now - Duration::days(400)), now);
        assert!(old.contains("more than 30 days"), "{old}");
    }

    /// The gate view is the whole answer; there is no score to collapse it into.
    #[test]
    fn a_gate_renders_its_name_threshold_and_evidence() {
        let gate = readiness::at_least(
            "days_warming",
            readiness::Hardness::Hard,
            4,
            14,
            "Ramp days accrue only on days with a successful outbound.",
        );
        let view = WarmupGateView::from(&gate);
        assert_eq!(view.key, "days_warming");
        assert_eq!(view.outcome, "fail");
        assert!(view.blocking, "a failed hard gate must block");
        assert_eq!(view.threshold, serde_json::json!(14));
        assert_eq!(view.eta_days, Some(10));
        assert!(
            !view.detail.is_empty(),
            "a gate without evidence is a score"
        );
    }

    /// The published envelope and the one actually returned carry the same keys.
    ///
    /// `WarmupPoolMemberPageView` exists only so the member row reaches
    /// `openapi.json`; if `ListResponse` ever gains or loses a member, the two
    /// documents disagree and every client reading the schema is wrong.
    #[test]
    fn the_published_page_envelope_matches_the_one_returned() {
        let published = serde_json::to_value(WarmupPoolMemberPageView {
            object: "list",
            data: Vec::new(),
            has_more: false,
            next_cursor: None,
            prev_cursor: None,
            total_estimate: None,
        })
        .expect("serialises");
        let returned =
            serde_json::to_value(crate::extract::ListResponse::<WarmupPoolMemberView>::empty())
                .expect("serialises");
        let keys = |value: &serde_json::Value| -> Vec<String> {
            let mut keys: Vec<String> = value
                .as_object()
                .map(|map| map.keys().cloned().collect())
                .unwrap_or_default();
            keys.sort();
            keys
        };
        assert_eq!(
            keys(&published),
            keys(&returned),
            "the documented page envelope drifted from the one the handler returns"
        );
    }

    /// An unmeasured gate is not a passing gate, and its value is not zero.
    #[test]
    fn an_unmeasured_ratio_is_no_data_and_not_a_zero() {
        let gate = readiness::ratio_at_least(
            "pool_placement_ratio",
            readiness::Hardness::Conditional,
            None,
            0.90,
            0,
            30,
            "No warmup placement has resolved yet.",
        );
        let view = WarmupGateView::from(&gate);
        assert_eq!(view.outcome, "no_data");
        assert!(
            view.value.is_null(),
            "an unmeasured ratio was rendered as a number"
        );
        assert!(
            !view.blocking,
            "an unmeasured conditional gate warns; only a measured failure blocks"
        );
    }
}
