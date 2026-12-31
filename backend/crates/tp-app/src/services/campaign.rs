//! Campaign lifecycle, sequences, schedules and pre-flight clearance.
//!
//! Four things live here, and they live together because each one is the
//! others' input:
//!
//! - [`window`] — send-window arithmetic over IANA zones, including the two DST
//!   anomalies. Pure; no I/O; the part with the most tests.
//! - [`defaults`] — the deliverability-critical policy defaults, each carrying
//!   the one-line reason the UI renders next to the switch.
//! - [`variants`] — reproducible, auditable A/Z assignment.
//! - [`CampaignService`] — draft → scheduled → running → paused → throttled →
//!   completed, duplication, publishing, and the clearance run that turns a
//!   launch into a verified takeoff.
//!
//! # What "pause stops in-flight work safely" means here
//!
//! A pause does three things in one transaction: it takes the campaign row's
//! lock, sets the status (which the planner reads before placing anything), and
//! cancels every `scheduled_send` in `planned` or `deferred`. It deliberately
//! does **not** touch `claimed` or `sending` rows — a `sending` row may already
//! have bytes on the wire, and marking it cancelled would produce a message the
//! product says never happened and the recipient says arrived. Those rows
//! finish, and [`CampaignService::winding_down`] reports whether any are left.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
// Re-exported: a caller that builds a `SendWindow` needs to name its zone, and
// making them add `chrono-tz` to do it would put the zone table's version in
// two places.
pub use chrono_tz::Tz;
use sha2::{Digest as _, Sha256};
use tp_db::DbError;
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::lead as lead_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::repo::segment as segment_repo;
use tp_db::repo::sequence as sequence_repo;
use tp_domain::ids::{
    CampaignId, ClearanceId, LeadId, LeadListId, MailboxId, SegmentId, SequenceStepId,
    SequenceVariantId, SequenceVersionId, TrackId, UserId, VariantAssignmentId, WorkspaceId,
};
use tp_domain::sequence::mergetag;

use crate::AppCtx;
use crate::services::suppression::{Subject, SuppressionError, SuppressionService};
use crate::services::workspace::Tenant;

// ═════════════════════════════════════════════════════════════════════════════
// Errors
// ═════════════════════════════════════════════════════════════════════════════

/// What the campaign surface can refuse.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CampaignError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),

    /// No such campaign in this workspace. Never distinguished from "exists in
    /// another workspace": that distinction is a cross-tenant existence oracle.
    #[error("not found")]
    NotFound,

    /// The name is taken by a live campaign in this workspace.
    #[error("that campaign name is taken")]
    NameTaken,

    /// The lifecycle has no such edge.
    #[error("a {from} campaign cannot be {verb}")]
    InvalidTransition {
        /// The status it is in.
        from: &'static str,
        /// What was asked for.
        verb: &'static str,
    },

    /// Launch was refused: the clearance run has blocking findings.
    #[error("this campaign is not cleared for launch")]
    NotCleared {
        /// The run that refused it.
        clearance_run_id: ClearanceId,
        /// The blocking check codes.
        blockers: Vec<String>,
    },

    /// The presented clearance hash is not the current one — something changed
    /// between reading the pre-flight and pressing launch.
    #[error("the clearance is stale; re-run pre-flight")]
    ClearanceStale,

    /// A field failed validation.
    #[error("{field}: {message}")]
    Invalid {
        /// JSON pointer-ish field name.
        field: &'static str,
        /// What is wrong.
        message: String,
    },

    /// The IANA zone is not one this build knows.
    #[error("`{0}` is not a known time zone")]
    UnknownTimezone(String),
}

impl CampaignError {
    /// Shorthand for a field rejection.
    fn invalid(field: &'static str, message: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            message: message.into(),
        }
    }
}

/// The result type every function in this module returns.
pub type Result<T, E = CampaignError> = core::result::Result<T, E>;

// ═════════════════════════════════════════════════════════════════════════════
// Tunables
// ═════════════════════════════════════════════════════════════════════════════

/// Policy numbers that are **defaults, not measurements**.
///
/// design-ux-flows.md supplies these as starting points. None of them is a
/// benchmark, a guarantee or an observation about deliverability; they are the
/// values a fresh campaign starts with and an operator changes. They are
/// constants here so that changing one is a single, reviewable edit rather than
/// a literal buried in a query.
pub mod tunables {
    /// How long a clearance stays valid before the nightly sweep re-runs it.
    pub const CLEARANCE_TTL_HOURS: i64 = 24;
    /// How far ahead the window walker will look for the next open minute
    /// before giving up. A campaign whose windows and holidays leave no open
    /// minute inside this horizon has a schedule bug, not a wait.
    pub const WINDOW_HORIZON_DAYS: u32 = 62;
    /// How far a skipped local time is walked forward before the resolver gives
    /// up. No real IANA transition has ever exceeded two hours; three is the
    /// margin.
    pub const DST_GAP_WALK_MINUTES: i64 = 180;
    /// Coverage below which `variable_coverage` warns rather than passes.
    pub const VARIABLE_COVERAGE_WARN_RATE: f64 = 0.95;
    /// Coverage below which `variable_coverage` blocks, when the variable has
    /// no resolution at all.
    pub const VARIABLE_COVERAGE_BLOCK_RATE: f64 = 1.0;
    /// Suppression overlap above which the audience check warns.
    pub const SUPPRESSION_OVERLAP_WARN_RATE: f64 = 0.05;
    /// How many days of runway the capacity check considers reasonable before
    /// it warns that the list will take a long time.
    pub const CAPACITY_RUNWAY_WARN_DAYS: i64 = 90;
    /// The default per-mailbox daily ceiling used when a mailbox has none.
    pub const FALLBACK_MAILBOX_DAILY_LIMIT: i32 = 50;
    /// How many leads the per-lead `render_check` renders before it stops.
    ///
    /// A ceiling and not a target. The check reads **whole** `lead` rows,
    /// because it renders through the send path's own context builder and that
    /// takes a whole row; a `lead` carries fifty-odd columns and a `custom`
    /// document, so two thousand of them is a few megabytes and five hundred
    /// thousand is an out-of-memory kill of the thing that was supposed to
    /// protect the launch. `POST /campaigns/{id}/clearance` runs this
    /// synchronously, which is the other reason the number is small.
    ///
    /// Above the ceiling the finding says which slice it saw rather than
    /// implying it saw the audience.
    pub const RENDER_CHECK_SAMPLE_LEADS: i64 = 2_000;
    /// How many failing leads `render_check` names in its message.
    ///
    /// The *count* is exact over everything rendered; this only bounds the list
    /// of examples, because "48,231 leads would produce an empty variable" is
    /// the number that stops a launch and 48,231 identical lines is not.
    pub const RENDER_CHECK_EXAMPLES: usize = 3;
}

// ═════════════════════════════════════════════════════════════════════════════
// window — send-window arithmetic
// ═════════════════════════════════════════════════════════════════════════════

/// Send-window arithmetic over IANA zones.
///
/// # The two DST anomalies, and what this module does about them
///
/// A local wall-clock time is not a function. Twice a year it is either
/// missing or doubled, and a scheduler that assumes otherwise sends at the
/// wrong hour or not at all:
///
/// **Spring forward — the gap.** On the transition day the clock jumps, and
/// local times inside the jump never occur. A window starting at 02:00 in a
/// zone that goes 01:59:59 → 03:00:00 has *no* start instant. `chrono` reports
/// `LocalResult::None`, and code that unwraps it panics or, worse, silently
/// falls back to UTC and sends at 02:00 UTC — the middle of the night for the
/// recipient. The `shift_forward_once` policy the schema fixes
/// (`campaign_schedule.dst_policy`) is implemented in [`resolve_start`]: the
/// window opens at the first local minute that actually exists at or after the
/// nominal one, which is the transition instant itself.
///
/// **Fall back — the fold.** The clock repeats an hour, so 01:30 happens
/// twice. `chrono` reports `LocalResult::Ambiguous`. [`resolve_start`] takes
/// the **earliest** occurrence and [`resolve_end`] takes the **latest**, which
/// makes the window a superset rather than a subset of the operator's
/// intention: a 09:00–17:00 window on the fold day is nine hours long, not
/// seven. Losing an hour of a sending day is a worse answer than gaining one,
/// and the alternative — picking one arbitrarily at both ends — can produce an
/// end before the start.
pub mod window {
    use chrono::{Datelike as _, TimeZone as _};

    use super::{BTreeSet, DateTime, Duration, NaiveDate, NaiveTime, Tz, Utc, tunables};

    /// How a window start that falls inside a DST gap is resolved.
    ///
    /// One variant, matching `campaign_schedule_dst_policy_valid`. It is an
    /// enum rather than a bool so that adding `skip_day` later is a compile
    /// error at every call site instead of a silent behaviour change.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum DstPolicy {
        /// Open at the first local minute that exists at or after the nominal
        /// start.
        #[default]
        ShiftForwardOnce,
    }

    impl DstPolicy {
        /// Parse the stored value.
        #[must_use]
        pub fn parse(value: &str) -> Option<Self> {
            match value {
                "shift_forward_once" => Some(Self::ShiftForwardOnce),
                _ => None,
            }
        }

        /// The stored value.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::ShiftForwardOnce => "shift_forward_once",
            }
        }
    }

    /// Resolve a local date-time that is meant to **start** something.
    ///
    /// - unambiguous: that instant;
    /// - ambiguous (the fold): the **earliest** of the two;
    /// - missing (the gap): the first existing local minute at or after it,
    ///   found by walking forward a minute at a time up to
    ///   [`tunables::DST_GAP_WALK_MINUTES`].
    ///
    /// `None` only if the walk exhausts its budget, which no real zone does.
    #[must_use]
    pub fn resolve_start(tz: Tz, date: NaiveDate, time: NaiveTime) -> Option<DateTime<Utc>> {
        resolve_walking(tz, date.and_time(time), Pick::Earliest)
    }

    /// Resolve a local date-time that is meant to **end** something.
    ///
    /// The mirror of [`resolve_start`]: the fold takes the **latest**
    /// occurrence, so a window does not close an hour early on the day the
    /// clocks go back.
    #[must_use]
    pub fn resolve_end(tz: Tz, date: NaiveDate, time: NaiveTime) -> Option<DateTime<Utc>> {
        resolve_walking(tz, date.and_time(time), Pick::Latest)
    }

    /// Which side of an ambiguous local time to take.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Pick {
        Earliest,
        Latest,
    }

    fn resolve_walking(tz: Tz, naive: chrono::NaiveDateTime, pick: Pick) -> Option<DateTime<Utc>> {
        let mut candidate = naive;
        let mut walked = 0_i64;
        loop {
            match tz.from_local_datetime(&candidate) {
                chrono::LocalResult::Single(local) => return Some(local.with_timezone(&Utc)),
                chrono::LocalResult::Ambiguous(earliest, latest) => {
                    let chosen = match pick {
                        Pick::Earliest => earliest,
                        Pick::Latest => latest,
                    };
                    return Some(chosen.with_timezone(&Utc));
                }
                chrono::LocalResult::None => {
                    // The gap. Walk forward until the wall clock exists again.
                    if walked >= tunables::DST_GAP_WALK_MINUTES {
                        return None;
                    }
                    walked = walked.saturating_add(1);
                    candidate = candidate.checked_add_signed(Duration::minutes(1))?;
                }
            }
        }
    }

    /// One sending window: a set of ISO weekdays, a local time range, and the
    /// zone the range is expressed in.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SendWindow {
        /// ISO-8601 weekdays, Monday = 1 … Sunday = 7.
        pub days: BTreeSet<u8>,
        /// Local open time.
        pub from_time: NaiveTime,
        /// Local close time. Strictly after `from_time`; a window over midnight
        /// is expressed as two windows.
        pub to_time: NaiveTime,
        /// The zone.
        pub tz: Tz,
        /// What to do about a start inside a DST gap.
        pub dst_policy: DstPolicy,
    }

    impl SendWindow {
        /// A weekday-business-hours window, the shape most campaigns want.
        #[must_use]
        pub fn weekdays(tz: Tz, from_time: NaiveTime, to_time: NaiveTime) -> Self {
            Self {
                days: (1..=5).collect(),
                from_time,
                to_time,
                tz,
                dst_policy: DstPolicy::ShiftForwardOnce,
            }
        }

        /// Does this window apply on `date`'s weekday?
        #[must_use]
        pub fn covers_weekday(&self, date: NaiveDate) -> bool {
            let iso = u8::try_from(date.weekday().number_from_monday()).unwrap_or(0);
            self.days.contains(&iso)
        }

        /// The concrete UTC interval this window occupies on one **local** date.
        ///
        /// `None` when the weekday does not apply, when a DST gap swallowed the
        /// whole window, or when the resolved end is not after the resolved
        /// start — which the fold can produce if a future policy ever picks the
        /// other side. Returning `None` rather than an inverted interval is why
        /// the caller can treat the result as a half-open range without
        /// re-checking.
        #[must_use]
        pub fn interval_on(&self, date: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
            if !self.covers_weekday(date) {
                return None;
            }
            let start = resolve_start(self.tz, date, self.from_time)?;
            let end = resolve_end(self.tz, date, self.to_time)?;
            (end > start).then_some((start, end))
        }

        /// Is `instant` inside this window?
        ///
        /// Compared in local wall-clock terms, which is what makes both halves
        /// of a folded hour count: 01:30 happens twice and the operator meant
        /// both.
        #[must_use]
        pub fn contains(&self, instant: DateTime<Utc>) -> bool {
            let local = instant.with_timezone(&self.tz);
            let date = local.date_naive();
            if !self.covers_weekday(date) {
                return false;
            }
            let time = local.time();
            time >= self.from_time && time < self.to_time
        }
    }

    /// A campaign's whole schedule: its windows and the dates it must not send
    /// on.
    #[derive(Debug, Clone, Default)]
    pub struct Schedule {
        /// The windows, in no particular order. Overlaps are unioned.
        pub windows: Vec<SendWindow>,
        /// Local dates excluded entirely.
        pub holidays: BTreeSet<NaiveDate>,
    }

    impl Schedule {
        /// Build one.
        #[must_use]
        pub fn new(windows: Vec<SendWindow>, holidays: BTreeSet<NaiveDate>) -> Self {
            Self { windows, holidays }
        }

        /// A schedule with no windows sends nothing.
        ///
        /// Deliberately not "sends always": an empty window set is a campaign
        /// whose schedule was never configured, and the safe reading of that is
        /// silence.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.windows.is_empty()
        }

        /// Is this local date a holiday for this campaign?
        ///
        /// A window's own zone decides which local date an instant falls on, so
        /// a holiday is compared per window rather than globally.
        #[must_use]
        pub fn is_holiday(&self, date: NaiveDate) -> bool {
            self.holidays.contains(&date)
        }

        /// May the campaign send at exactly this instant?
        #[must_use]
        pub fn is_open_at(&self, instant: DateTime<Utc>) -> bool {
            self.windows.iter().any(|window| {
                let local_date = instant.with_timezone(&window.tz).date_naive();
                !self.is_holiday(local_date) && window.contains(instant)
            })
        }

        /// The first instant at or after `from` that the campaign may send at.
        ///
        /// Walks local dates rather than clock-minutes, so a campaign that is
        /// closed for eleven days costs eleven iterations and not fifteen
        /// thousand.
        #[must_use]
        pub fn next_open(&self, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
            self.next_open_within(from, tunables::WINDOW_HORIZON_DAYS)
        }

        /// [`Self::next_open`] with an explicit horizon.
        #[must_use]
        pub fn next_open_within(
            &self,
            from: DateTime<Utc>,
            horizon_days: u32,
        ) -> Option<DateTime<Utc>> {
            if self.windows.is_empty() {
                return None;
            }
            if self.is_open_at(from) {
                return Some(from);
            }
            let mut best: Option<DateTime<Utc>> = None;
            for window in &self.windows {
                // Start one local day early: `from` may be late enough in UTC
                // that the window's own local date is still yesterday.
                let mut date = window
                    .tz
                    .from_utc_datetime(&from.naive_utc())
                    .date_naive()
                    .pred_opt()?;
                for _ in 0..=horizon_days.saturating_add(1) {
                    if !self.is_holiday(date)
                        && let Some((open, close)) = window.interval_on(date)
                    {
                        let candidate = if from <= open { open } else { from };
                        if candidate >= open && candidate < close && candidate >= from {
                            best = Some(best.map_or(candidate, |b| b.min(candidate)));
                            break;
                        }
                    }
                    date = date.succ_opt()?;
                }
            }
            best
        }

        /// Is any part of this local date a sending day?
        #[must_use]
        pub fn is_sending_day(&self, date: NaiveDate) -> bool {
            !self.is_holiday(date)
                && self
                    .windows
                    .iter()
                    .any(|window| window.interval_on(date).is_some())
        }

        /// Advance by `days` **sending days** from `from`.
        ///
        /// This is what `delay_day_basis = 'sending_days'` means, and it is the
        /// honest unit: "wait 3 days" on a weekdays-only campaign started on a
        /// Thursday means the following Tuesday, not Sunday. Returns the first
        /// open instant on the target day.
        ///
        /// `days = 0` is "the next open instant", which is how a step with no
        /// delay behaves.
        #[must_use]
        pub fn advance_sending_days(
            &self,
            from: DateTime<Utc>,
            days: u32,
        ) -> Option<DateTime<Utc>> {
            if self.windows.is_empty() {
                return None;
            }
            let reference = self.reference_tz();
            let mut cursor = from;
            let mut remaining = days;
            let mut guard = 0_u32;
            while remaining > 0 {
                guard = guard.saturating_add(1);
                if guard > tunables::WINDOW_HORIZON_DAYS.saturating_mul(2) {
                    return None;
                }
                let date = cursor.with_timezone(&reference).date_naive().succ_opt()?;
                // Midday local, so a DST shift at either end of the day cannot
                // roll the cursor onto the wrong date.
                let midday = NaiveTime::from_hms_opt(12, 0, 0)?;
                cursor = resolve_start(reference, date, midday)?;
                if self.is_sending_day(date) {
                    remaining = remaining.saturating_sub(1);
                }
            }
            // Rewind to the start of the target local day, then find the first
            // open minute at or after it.
            let date = cursor.with_timezone(&reference).date_naive();
            let midnight = NaiveTime::from_hms_opt(0, 0, 0)?;
            let day_start = resolve_start(reference, date, midnight)?;
            let search_from = if days == 0 { from } else { day_start.max(from) };
            self.next_open(search_from)
        }

        /// How many sending days fall in `[from, to]`, counted in the
        /// schedule's reference zone.
        #[must_use]
        pub fn sending_days_between(&self, from: NaiveDate, to: NaiveDate) -> u32 {
            let mut count = 0_u32;
            let mut date = from;
            while date <= to {
                if self.is_sending_day(date) {
                    count = count.saturating_add(1);
                }
                let Some(next) = date.succ_opt() else { break };
                date = next;
            }
            count
        }

        /// The zone the schedule's day boundaries are reckoned in.
        ///
        /// The first window's zone. Multi-zone schedules exist — a campaign may
        /// have a New York window and a Berlin window — and there is no single
        /// right answer for "which day is it"; picking the first window's zone
        /// deterministically is better than picking UTC, which is nobody's day.
        #[must_use]
        pub fn reference_tz(&self) -> Tz {
            self.windows.first().map_or(Tz::UTC, |window| window.tz)
        }
    }
}

pub use window::{DstPolicy, Schedule, SendWindow};

// ═════════════════════════════════════════════════════════════════════════════
// defaults — the deliverability-critical settings, each with its reason
// ═════════════════════════════════════════════════════════════════════════════

/// The policy a new campaign starts with, and why.
///
/// The competitor ships open tracking **on** and provider matching **off**, and
/// leaves the operator to discover both. Every setting here that differs is a
/// deliberate reversal, and each carries a one-line reason the UI renders next
/// to the switch — so an operator who changes it knows what they are trading.
pub mod defaults {
    use tp_db::repo::campaign::PolicyValues;

    /// One default, with the sentence that explains it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    pub struct PolicyDefault {
        /// The `campaign_policy` column and the JSON field, which are the same
        /// name.
        pub field: &'static str,
        /// The value a new campaign gets, rendered.
        pub value: &'static str,
        /// One line. Rendered verbatim; never a claim about a rate or a
        /// benchmark.
        pub reason: &'static str,
    }

    /// The settings whose default is a deliverability decision.
    ///
    /// Every entry is a statement about mechanism, not about outcome. None of
    /// them promises a placement rate, and none of them should ever be edited
    /// into one.
    pub const DELIVERABILITY_DEFAULTS: &[PolicyDefault] = &[
        PolicyDefault {
            field: "provider_matching",
            value: "on",
            reason: "Sends Google-hosted recipients from Google-hosted mailboxes where possible, \
                     so the first hop is one the receiving provider already trusts.",
        },
        PolicyDefault {
            field: "open_tracking",
            value: "off",
            reason: "An open pixel adds a remote image and a redirect host to every message, \
                     which is a spam signal; opens are also unreliable since image proxying \
                     became the default. Turn it on only if you will act on the number.",
        },
        PolicyDefault {
            field: "link_tracking",
            value: "off",
            reason: "Link rewriting replaces your domain with a redirector in every URL. \
                     Turn it on only with a tracking domain that is a subdomain of the \
                     sending domain.",
        },
        PolicyDefault {
            field: "insert_unsubscribe_header",
            value: "on",
            reason: "List-Unsubscribe and List-Unsubscribe-Post give the recipient a one-click \
                     exit their mail client honours, which is what bulk-sender guidance requires \
                     and what keeps an unsubscribe from becoming a spam complaint.",
        },
        PolicyDefault {
            field: "insert_unsubscribe_link",
            value: "on",
            reason: "A visible opt-out in the body, for clients that do not surface the header.",
        },
        PolicyDefault {
            field: "sender_identification_block",
            value: "on",
            reason: "A physical postal address identifying the sender, which commercial email \
                     law in most jurisdictions requires.",
        },
        PolicyDefault {
            field: "delivery_optimization",
            value: "text_only_first",
            reason: "The first message in a thread goes as plain text. A cold first contact \
                     with no HTML, no images and no links looks like mail a person wrote.",
        },
        PolicyDefault {
            field: "bounce_shield",
            value: "on",
            reason: "Holds further sends to a domain that has just hard-bounced, so one bad \
                     import does not become a reputation event.",
        },
        PolicyDefault {
            field: "sticky_mailbox",
            value: "on",
            reason: "A prospect hears from one person for the whole sequence. A follow-up from \
                     a different address reads as a mailing list.",
        },
        PolicyDefault {
            field: "same_thread_followups",
            value: "on",
            reason: "Follow-ups thread under the first message, so the recipient sees one \
                     conversation instead of four unrelated emails.",
        },
        PolicyDefault {
            field: "stop_on_reply",
            value: "on",
            reason: "A reply ends the sequence for that person. Continuing to send after someone \
                     answers is the single most common way to lose a warm lead.",
        },
        PolicyDefault {
            field: "stop_on_auto_reply",
            value: "off",
            reason: "An out-of-office is not a decision. The lead is deferred by the \
                     out-of-office window instead of being dropped from the campaign.",
        },
        PolicyDefault {
            field: "slow_ramp_enabled",
            value: "on",
            reason: "Volume from a new mailbox climbs gradually rather than starting at the \
                     ceiling, because a step change in sending rate is itself a signal.",
        },
        PolicyDefault {
            field: "allow_risky_emails",
            value: "off",
            reason: "Addresses verification could not confirm are held rather than sent to. \
                     They are the largest single source of hard bounces.",
        },
    ];

    /// Look one up, for the UI's tooltip.
    #[must_use]
    pub fn reason_for(field: &str) -> Option<&'static str> {
        DELIVERABILITY_DEFAULTS
            .iter()
            .find(|entry| entry.field == field)
            .map(|entry| entry.reason)
    }

    /// The policy a new campaign is created with.
    ///
    /// The salt is supplied by the caller because it must be minted once, from
    /// a cryptographic source, and never regenerated.
    #[must_use]
    pub fn new_campaign_policy(variant_assignment_salt: String) -> PolicyValues {
        PolicyValues {
            // Volume — unset means "no campaign-level ceiling"; the per-mailbox
            // ceilings still apply and are the ones that protect reputation.
            daily_limit: None,
            max_new_leads_per_day: None,
            per_domain_daily_limit: None,
            limit_per_company_per_day: Some(1),
            prioritize_new_leads: false,
            slow_ramp_enabled: true,
            slow_ramp_start: 2,
            slow_ramp_step: 2,

            // Pacing.
            time_gap_minutes: 9,
            random_extra_minutes_max: 5,
            mailbox_min_gap_seconds: 60,
            mailbox_max_gap_seconds: 360,

            // Stopping.
            stop_on_reply: true,
            stop_on_auto_reply: false,
            stop_on_click: false,
            stop_on_open: false,
            stop_company_on_reply: false,
            stop_on_goal_reached: true,
            ooo_defer_days: 1,

            // Tracking — off, and therefore no tracking domain is required.
            open_tracking: false,
            link_tracking: false,
            tracking_domain_id: None,

            // Delivery.
            delivery_optimization: "text_only_first".to_owned(),
            same_thread_followups: true,
            provider_matching: true,
            provider_matching_wait_minutes: 240,
            allow_risky_emails: false,
            bounce_shield: true,
            sticky_mailbox: true,

            // Compliance.
            insert_unsubscribe_header: true,
            insert_unsubscribe_link: true,
            sender_identification_block: true,

            // Routing.
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to_override: None,

            // Timezone.
            per_lead_timezone: false,
            timezone_mode: "campaign".to_owned(),
            fallback_tz: "UTC".to_owned(),

            // Variant testing.
            auto_optimize_variants: false,
            auto_optimize_metric: "reply_rate".to_owned(),
            auto_optimize_min_sends_per_variant: 200,
            auto_optimize_min_events: 25,
            auto_optimize_min_p_best: 0.95,
            auto_optimize_min_days: 7,
            auto_optimize_holdout_rate: 0.10,
            variant_assignment_mode: "consistent_letter".to_owned(),
            variant_daily_balancing: true,
            variant_assignment_salt,

            protection_enabled: true,
        }
    }
}

pub use defaults::{DELIVERABILITY_DEFAULTS, PolicyDefault};

// ═════════════════════════════════════════════════════════════════════════════
// variants — reproducible, auditable A/Z assignment
// ═════════════════════════════════════════════════════════════════════════════

/// Deterministic A/Z variant assignment.
///
/// # Why a hash and not a counter
///
/// A round-robin counter gives an even split and nothing else: it is not
/// reproducible, it cannot be recomputed after the fact, and a worker restart
/// re-seeds it. Hashing `(salt, campaign, step, lead)` gives a draw that is
/// even, stable across restarts, independent per campaign because of the salt,
/// **and replayable** — `variant_assignment` stores the salt, the digest and
/// the bucket, so "why did this person get B" is answerable from the row alone
/// a year later.
///
/// The salt is per campaign and never rotated. Rotating it would silently
/// re-draw every lead and make the experiment meaningless.
pub mod variants {
    use sha2::{Digest as _, Sha256};

    use super::{LeadId, SequenceStepId, SequenceVariantId};

    /// The bucket space. One million, so a 0.1% weight is expressible.
    pub const BUCKET_SPACE: u64 = 1_000_000;

    /// A drawn variant, with everything needed to replay the draw.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Draw {
        /// The variant.
        pub variant_id: SequenceVariantId,
        /// Its letter.
        pub label: String,
        /// How it was decided, matching `variant_assignment_method_valid`.
        pub method: &'static str,
        /// The digest, stored verbatim.
        pub digest: Vec<u8>,
        /// The bucket the digest produced, 0..`BUCKET_SPACE`.
        pub bucket: u32,
    }

    /// A candidate in the split.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Candidate {
        /// The variant.
        pub id: SequenceVariantId,
        /// Its letter.
        pub label: String,
        /// Its relative share, 0–100.
        pub weight: u32,
    }

    /// How the assignment mode was configured.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum Mode {
        /// A lead keeps its letter across every step of the campaign, so
        /// "variant B" names one population rather than a different one per
        /// step.
        #[default]
        ConsistentLetter,
        /// Each step draws independently.
        IndependentPerStep,
    }

    impl Mode {
        /// Parse the stored value.
        #[must_use]
        pub fn parse(value: &str) -> Option<Self> {
            match value {
                "consistent_letter" => Some(Self::ConsistentLetter),
                "independent_per_step" => Some(Self::IndependentPerStep),
                _ => None,
            }
        }
    }

    /// The digest behind one draw.
    ///
    /// In `ConsistentLetter` mode the step is deliberately **not** hashed, so
    /// the same lead lands in the same bucket at every step of the campaign.
    #[must_use]
    pub fn digest(
        salt: &str,
        campaign: uuid::Uuid,
        step: SequenceStepId,
        lead: LeadId,
        mode: Mode,
    ) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(b"outhey/variant/v1\0");
        hasher.update(salt.as_bytes());
        hasher.update(b"\0");
        hasher.update(campaign.as_bytes());
        if mode == Mode::IndependentPerStep {
            hasher.update(step.as_uuid().as_bytes());
        }
        hasher.update(lead.as_uuid().as_bytes());
        hasher.finalize().to_vec()
    }

    /// Map a digest into the bucket space.
    ///
    /// The first eight bytes, big-endian, modulo the space. `rem_euclid` is not
    /// needed on an unsigned value, but `checked_rem` is, because the workspace
    /// denies bare integer division and a zero space would otherwise be a
    /// panic.
    #[must_use]
    pub fn bucket_of(digest: &[u8]) -> u32 {
        let mut head = [0_u8; 8];
        for (slot, byte) in head.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
        let value = u64::from_be_bytes(head);
        let bucket = value.checked_rem(BUCKET_SPACE).unwrap_or(0);
        u32::try_from(bucket).unwrap_or(0)
    }

    /// Draw a variant for one lead at one step.
    ///
    /// `sticky_label` is the letter this lead already holds elsewhere in the
    /// campaign, read from `variant_assignment`. In `ConsistentLetter` mode it
    /// wins whenever a live variant still carries that letter — a lead does not
    /// change arm because a new variant was added mid-flight.
    ///
    /// Returns `None` only when no candidate is drawable, which is a campaign
    /// whose every variant is paused: a real state, and one the caller must
    /// treat as "cannot send this step" rather than as a default to invent.
    #[must_use]
    pub fn draw(
        candidates: &[Candidate],
        salt: &str,
        campaign: uuid::Uuid,
        step: SequenceStepId,
        lead: LeadId,
        mode: Mode,
        sticky_label: Option<&str>,
    ) -> Option<Draw> {
        let drawable: Vec<&Candidate> = candidates.iter().filter(|c| c.weight > 0).collect();
        let first = *drawable.first()?;

        let digest = digest(salt, campaign, step, lead, mode);
        let bucket = bucket_of(&digest);

        if mode == Mode::ConsistentLetter
            && let Some(label) = sticky_label
            && let Some(held) = drawable.iter().find(|c| c.label == label)
        {
            return Some(Draw {
                variant_id: held.id,
                label: held.label.clone(),
                method: "sticky_letter",
                digest,
                bucket,
            });
        }

        let total: u64 = drawable.iter().map(|c| u64::from(c.weight)).sum();
        if total == 0 {
            return Some(Draw {
                variant_id: first.id,
                label: first.label.clone(),
                method: "deterministic_hash",
                digest,
                bucket,
            });
        }

        // Scale the bucket into the weight space rather than the other way
        // round, so the draw does not depend on the weights summing to 100.
        let scaled = u64::from(bucket)
            .saturating_mul(total)
            .checked_div(BUCKET_SPACE)
            .unwrap_or(0);
        let mut cumulative = 0_u64;
        for candidate in &drawable {
            cumulative = cumulative.saturating_add(u64::from(candidate.weight));
            if scaled < cumulative {
                return Some(Draw {
                    variant_id: candidate.id,
                    label: candidate.label.clone(),
                    method: "deterministic_hash",
                    digest,
                    bucket,
                });
            }
        }
        // Only reachable through integer truncation at the very top of the
        // space; the last drawable candidate is the right answer there.
        let last = *drawable.last()?;
        Some(Draw {
            variant_id: last.id,
            label: last.label.clone(),
            method: "deterministic_hash",
            digest,
            bucket,
        })
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Hashing the four bound facts
// ═════════════════════════════════════════════════════════════════════════════

/// sha256 over a domain-separated list of byte strings.
///
/// Domain separation matters: without the length prefix, `["ab","c"]` and
/// `["a","bc"]` hash identically, and two different mailbox sets would produce
/// one clearance hash.
fn digest_parts(domain: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    for part in parts {
        hasher.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

/// The digest of a mailbox set, order-independent.
#[must_use]
pub fn mailbox_set_hash(mailboxes: &[MailboxId]) -> Vec<u8> {
    let mut sorted: Vec<uuid::Uuid> = mailboxes.iter().map(MailboxId::as_uuid).collect();
    sorted.sort_unstable();
    let parts: Vec<&[u8]> = sorted
        .iter()
        .map(uuid::Uuid::as_bytes)
        .map(|b| &b[..])
        .collect();
    digest_parts("outhey/mailbox-set/v1", &parts)
}

/// The digest of the sending identity: the domains and hosts a message will
/// name.
#[must_use]
pub fn identity_hash(domains: &[String], tracking_host: Option<&str>) -> Vec<u8> {
    let mut sorted: Vec<String> = domains.iter().map(|d| d.to_lowercase()).collect();
    sorted.sort_unstable();
    sorted.dedup();
    if let Some(host) = tracking_host {
        sorted.push(host.to_lowercase());
    }
    let parts: Vec<&[u8]> = sorted.iter().map(String::as_bytes).collect();
    digest_parts("outhey/identity/v1", &parts)
}

/// The clearance hash: sha256 over the four bound facts.
///
/// This is the value `POST /campaigns/{id}/activate` must present. Anything
/// that changes the sequence, the policy, the mailbox set or the sending
/// identity changes it, and the launch is refused with a `409` rather than
/// proceeding against a state nobody checked.
#[must_use]
pub fn clearance_hash(
    sequence_content_hash: &[u8],
    policy_revision: i32,
    mailbox_set: &[u8],
    identity: &[u8],
) -> Vec<u8> {
    digest_parts(
        "outhey/clearance/v1",
        &[
            sequence_content_hash,
            &policy_revision.to_be_bytes(),
            mailbox_set,
            identity,
        ],
    )
}

/// The digest of a sequence version's content.
///
/// Built from the ordered steps and variants, so re-ordering two steps changes
/// it and re-saving an unchanged draft does not.
#[must_use]
pub fn sequence_content_hash(
    steps: &[sequence_repo::SequenceStepRow],
    variants: &[sequence_repo::SequenceVariantRow],
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"outhey/sequence/v1\0");
    for step in steps {
        hasher.update(step.id.as_uuid().as_bytes());
        hasher.update(step.kind.as_bytes());
        hasher.update(step.position.to_be_bytes());
        hasher.update(step.delay_minutes_total().to_be_bytes());
        hasher.update(step.delay_day_basis.as_bytes());
        hasher.update([u8::from(step.enabled)]);
    }
    for variant in variants {
        hasher.update(variant.id.as_uuid().as_bytes());
        hasher.update(variant.label.as_bytes());
        hasher.update(variant.subject.as_deref().unwrap_or_default().as_bytes());
        hasher.update(variant.body_html.as_deref().unwrap_or_default().as_bytes());
        hasher.update(variant.body_text.as_deref().unwrap_or_default().as_bytes());
        hasher.update(variant.weight.to_be_bytes());
        hasher.update([u8::from(variant.enabled)]);
    }
    hasher.finalize().to_vec()
}

// ═════════════════════════════════════════════════════════════════════════════
// Clearance — the pre-flight
// ═════════════════════════════════════════════════════════════════════════════

/// Everything one pre-flight check produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// The code, from the closed catalogue in `0107_clearance.sql`.
    pub code: &'static str,
    /// Its group.
    pub group: &'static str,
    /// `blocking` | `warning` | `info`.
    pub severity: &'static str,
    /// `pass` | `fail` | `degraded` | `skipped`.
    pub outcome: &'static str,
    /// What it was about.
    pub subject_kind: Option<&'static str>,
    /// Its id.
    pub subject_id: Option<uuid::Uuid>,
    /// Its label.
    pub subject_label: Option<String>,
    /// What was measured.
    pub observed: Option<i64>,
    /// What was required.
    pub expected: Option<i64>,
    /// One sentence, rendered verbatim.
    pub message: String,
    /// Where the Fix button goes: the control, not the tab.
    pub fix_target: Option<String>,
}

impl From<&CheckResult> for campaign_repo::NewClearanceCheck {
    fn from(check: &CheckResult) -> Self {
        Self {
            code: check.code.to_owned(),
            check_group: check.group.to_owned(),
            severity: check.severity.to_owned(),
            outcome: check.outcome.to_owned(),
            subject_kind: check.subject_kind.map(str::to_owned),
            subject_id: check.subject_id,
            subject_label: check.subject_label.clone(),
            observed: check.observed,
            expected: check.expected,
            message: Some(check.message.clone()),
            fix_target: check.fix_target.clone(),
            evidence: serde_json::json!({}),
        }
    }
}

impl CheckResult {
    /// A passing check.
    fn pass(code: &'static str, group: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            group,
            severity: "info",
            outcome: "pass",
            subject_kind: None,
            subject_id: None,
            subject_label: None,
            observed: None,
            expected: None,
            message: message.into(),
            fix_target: None,
        }
    }

    /// A check that blocks launch.
    fn blocking(code: &'static str, group: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: "blocking",
            outcome: "fail",
            ..Self::pass(code, group, message)
        }
    }

    /// A check that warns but does not block.
    fn warning(code: &'static str, group: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: "warning",
            outcome: "fail",
            ..Self::pass(code, group, message)
        }
    }

    /// A check that could not be evaluated.
    ///
    /// Never counted as a pass. A degraded blocking check keeps launch disabled
    /// but never halts an already-running campaign.
    fn degraded(code: &'static str, group: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: "blocking",
            outcome: "degraded",
            ..Self::pass(code, group, message)
        }
    }

    /// Attach measured-versus-required figures.
    #[must_use]
    fn with_numbers(mut self, observed: i64, expected: i64) -> Self {
        self.observed = Some(observed);
        self.expected = Some(expected);
        self
    }

    /// Attach a deep link.
    #[must_use]
    fn with_fix(mut self, target: impl Into<String>) -> Self {
        self.fix_target = Some(target.into());
        self
    }

    /// Attach the thing it is about.
    #[must_use]
    fn about(mut self, kind: &'static str, id: uuid::Uuid, label: impl Into<String>) -> Self {
        self.subject_kind = Some(kind);
        self.subject_id = Some(id);
        self.subject_label = Some(label.into());
        self
    }

    /// Does this finding stop a launch?
    #[must_use]
    pub fn blocks(&self) -> bool {
        self.severity == "blocking" && matches!(self.outcome, "fail" | "degraded")
    }
}

/// The inputs a pre-flight evaluates. Gathered once, in one read transaction,
/// so that no two checks see different worlds.
#[derive(Debug, Clone)]
pub struct ClearanceInputs {
    /// The campaign.
    pub campaign: campaign_repo::CampaignRow,
    /// Its policy.
    pub policy: campaign_repo::CampaignPolicyRow,
    /// The selected tracking host or the instance can serve one-click unsubscribe over HTTPS.
    pub one_click_https: bool,
    /// The version being cleared.
    pub version: sequence_repo::SequenceVersionRow,
    /// Its steps.
    pub steps: Vec<sequence_repo::SequenceStepRow>,
    /// Its variants.
    pub variants: Vec<sequence_repo::SequenceVariantRow>,
    /// Its merge tags.
    pub variables: Vec<sequence_repo::SequenceVariableRow>,
    /// Coverage of each merge tag across the audience.
    pub coverage: Vec<campaign_repo::VariableCoverageRow>,
    /// The leads the per-lead render check renders. See [`AudienceSample`].
    pub audience_sample: AudienceSample,
    /// The mailboxes attached to the campaign, and their authentication state.
    pub mailboxes: Vec<MailboxReadiness>,
    /// The schedule.
    pub schedule: Schedule,
    /// How many leads are enrolled and still to be contacted.
    pub audience_size: i64,
    /// How many of those overlap the suppression list.
    pub suppression_overlap: i64,
    /// How many are duplicates of a person already in another live campaign.
    pub cross_campaign_overlap: i64,
    /// Whether a workspace suppression list exists at all.
    pub has_suppression_list: bool,
}

/// The slice of the audience the `render_check` finding renders.
///
/// # Why this is not the same question as `variable_coverage`
///
/// `SequenceService::coverage` counts, in SQL, **one variable at a time**: how
/// many leads have a non-blank `company_name`. It is the right tool for "which
/// column is thin", it runs over the whole audience, and it cannot answer the
/// question a chained fallback asks. `{{first_name|company_name|there}}` renders
/// for every lead that has *either* name, and per-variable coverage sees two
/// separate deficits where the renderer sees none. Run the other way, a lead
/// missing three different variables is three findings there and one broken
/// message here.
///
/// So the two coexist deliberately. Coverage says "5,160 of 40,019 rows have no
/// company"; this says "412 leads cannot be rendered at all, here are three of
/// them, and here is the tag that stopped each one". Only the second is the
/// number an operator needs before pressing launch, and only the first is
/// exact over an audience too large to render.
///
/// # Why it is a sample
///
/// It is bounded by [`tunables::RENDER_CHECK_SAMPLE_LEADS`] because the check
/// runs inside a job with a two-minute budget. A sample that finds a failure has
/// *proved* one; a clean sample has not proved the absence of one, and the
/// finding's message says which of those it is rather than implying the
/// stronger claim.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AudienceSample {
    /// One entry per lead read, in `lead.id` order.
    pub leads: Vec<SampleLead>,
    /// Whether the read stopped at the ceiling with leads still unexamined.
    pub truncated: bool,
    /// Whether the audience was read at all.
    ///
    /// `false` is the [`Default`], and it is the honest one: a snapshot
    /// assembled without this field set has not looked at any lead, and the
    /// finding degrades — blocking launch while saying it could not check —
    /// rather than passing on a sample that does not exist.
    pub gathered: bool,
}

/// One lead as the render check sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleLead {
    /// How the operator knows this lead: its address, or its id when it has
    /// none. It is what a failure names, so it may not be an opaque handle
    /// when a human-readable one exists.
    pub label: String,
    /// Exactly the variables the send path would have. Built by
    /// `crate::jobs::send_email::send::render_context`, so the check and the
    /// executor cannot drift into rendering different things.
    pub variables: BTreeMap<String, String>,
}

/// DMARC publication and enforcement are separate questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcReadiness {
    /// No current measurement.
    Unchecked,
    /// No usable record.
    Invalid,
    /// A valid record explicitly requests monitoring only.
    Monitoring,
    /// The policy is valid, with a separate DNS warning.
    Advisory,
    /// The DNS check passed.
    Verified,
}

impl DmarcReadiness {
    pub(crate) fn from_dns(result: Option<&tp_db::repo::domain::DnsVerdict>) -> Self {
        let Some(result) = result else {
            return Self::Unchecked;
        };
        match (result.status.as_str(), result.policy.as_deref()) {
            ("pass" | "warn", Some("none")) => Self::Monitoring,
            ("warn", Some("quarantine" | "reject")) => Self::Advisory,
            ("pass", Some("quarantine" | "reject")) => Self::Verified,
            ("fail" | "warn" | "pass", _) => Self::Invalid,
            _ => Self::Unchecked,
        }
    }

    fn check(self, email: &str) -> CheckResult {
        const CODE: &str = "dmarc_present";
        const GROUP: &str = "sending_identity";
        const FIX: &str = "domain.dns.dmarc";
        match self {
            Self::Verified => {
                CheckResult::pass(CODE, GROUP, format!("DMARC is published for {email}."))
            },
            Self::Monitoring => CheckResult::warning(CODE, GROUP,
                "DMARC is published with p=none. The policy does not request quarantine or rejection."
            ).with_fix(FIX),
            Self::Advisory => CheckResult::warning(CODE, GROUP,
                "DMARC is published. Review the DNS warnings in Domains."
            ).with_fix(FIX),
            Self::Invalid => CheckResult::warning(CODE, GROUP,
                format!("No valid DMARC record for {email}. Check the policy in Domains.")
            ).with_fix(FIX),
            Self::Unchecked => CheckResult::degraded(CODE, GROUP,
                format!("Run a DNS check to confirm DMARC for {email}.")
            ).with_fix(FIX),
        }
    }
}

/// One mailbox as the pre-flight sees it.
///
/// Assembled by the caller from WP-06's tables; this module never reaches into
/// them, so the two packages stay independently testable.
///
/// # Why the authentication signals are `Option<bool>`
///
/// Three answers, not two. `Some(true)` is verified, `Some(false)` is a
/// measured failure, and `None` is **"we could not check"** — a DNS check that
/// has never run, a readiness gate with no data yet. Collapsing `None` into
/// `false` would block every brand-new campaign with a finding that reads like
/// a broken domain; collapsing it into `true` would wave an unauthenticated
/// domain through. It becomes a `degraded` finding instead: launch stays
/// disabled, and the message says the check could not run rather than that it
/// failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxReadiness {
    /// The mailbox.
    pub id: MailboxId,
    /// Its address, for the finding's label.
    pub email: String,
    /// Its sending domain.
    pub domain: Option<String>,
    /// The ESP, for the provider-mix check.
    pub esp: Option<String>,
    /// Connected, authenticating and enabled for campaigns.
    pub connected: bool,
    /// SPF passes for this domain. `None` when no check has run.
    pub spf_passing: Option<bool>,
    /// A DKIM key is published and verified. `None` when no check has run.
    pub dkim_verified: Option<bool>,
    /// The published DMARC policy and any DNS warnings.
    pub dmarc: DmarcReadiness,
    /// Reply ingestion is working, so stop-on-reply can actually fire. `None`
    /// when the readiness gate has no measurement yet.
    pub reply_ingestion_working: Option<bool>,
    /// How many days of warmup it has behind it.
    pub warmup_days: i32,
    /// Its daily campaign ceiling.
    pub daily_limit: i32,
}

impl MailboxReadiness {
    fn exclusion(&self) -> Option<&'static str> {
        if !self.connected {
            Some("not_connected")
        } else if self.spf_passing != Some(true) {
            Some("spf_failing")
        } else if self.dkim_verified != Some(true) {
            Some("dkim_failing")
        } else if self.reply_ingestion_working != Some(true) {
            Some("reply_ingestion_failing")
        } else {
            None
        }
    }
}

/// Use the delivery renderer so preview and delivery resolve the same lead fields.
pub fn preview_email(
    lead: &lead_repo::LeadRow,
    subject: &str,
    body: &str,
) -> Result<(String, String)> {
    let context = crate::jobs::send_email::send::render_context(
        lead,
        lead.email.as_deref().unwrap_or_default(),
    );
    let seed = u64::from(lead.id.as_uuid().as_fields().0);
    let subject = mergetag::render_subject(subject, &context, seed)
        .map_err(|error| CampaignError::invalid("subject", error.to_string()))?;
    let body = mergetag::render_body(body, &context, seed)
        .map_err(|error| CampaignError::invalid("body_text", error.to_string()))?;
    Ok((subject, body))
}

/// What a pre-flight concluded.
#[derive(Debug, Clone)]
pub struct ClearanceOutcome {
    /// Every finding, blockers first.
    pub checks: Vec<CheckResult>,
    /// The tallies written to `clearance_run`.
    pub tally: campaign_repo::ClearanceTally,
    /// `cleared` | `blocked` | `degraded`.
    pub status: &'static str,
    /// The forecast.
    pub forecast: CapacityForecast,
}

impl ClearanceOutcome {
    /// The codes that are stopping a launch.
    #[must_use]
    pub fn blockers(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|check| check.blocks())
            .map(|check| check.code.to_owned())
            .collect()
    }
}

/// The answer to "when will this list be finished".
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CapacityForecast {
    /// Leads still to be contacted.
    pub audience_size: i64,
    /// Sends per sending day, after every ceiling.
    pub daily_capacity: i64,
    /// How many sending days the list needs.
    pub sending_days_required: i64,
    /// The calendar date the last lead is contacted, walking the real schedule
    /// including weekends and holidays. `None` when capacity is zero — an
    /// honest "never" rather than a fabricated date.
    pub completion_date: Option<NaiveDate>,
}

/// Compute the daily capacity a campaign actually has.
///
/// The **minimum** of the terms, not their sum: capacity is bounded by
/// whichever ceiling binds first, and reporting the sum is how a campaign gets
/// a completion date it cannot meet.
#[must_use]
pub fn daily_capacity(mailboxes: &[MailboxReadiness], policy_daily_limit: Option<i32>) -> i64 {
    let mailbox_total: i64 = mailboxes
        .iter()
        .filter(|mailbox| mailbox.connected)
        .map(|mailbox| i64::from(mailbox.daily_limit.max(0)))
        .sum();
    match policy_daily_limit {
        Some(limit) => mailbox_total.min(i64::from(limit.max(0))),
        None => mailbox_total,
    }
}

/// Forecast the completion date by walking the real schedule.
#[must_use]
pub fn forecast(
    audience_size: i64,
    daily_capacity: i64,
    schedule: &Schedule,
    from: DateTime<Utc>,
) -> CapacityForecast {
    if daily_capacity <= 0 || audience_size <= 0 {
        return CapacityForecast {
            audience_size,
            daily_capacity,
            sending_days_required: if audience_size <= 0 { 0 } else { i64::MAX },
            completion_date: (audience_size <= 0).then(|| from.date_naive()),
        };
    }
    // Ceiling division without `/`: the workspace denies bare integer division.
    let days = audience_size
        .saturating_add(daily_capacity.saturating_sub(1))
        .checked_div(daily_capacity)
        .unwrap_or(i64::MAX);

    let tz = schedule.reference_tz();
    let mut date = from.with_timezone(&tz).date_naive();
    let mut remaining = days;
    let mut walked = 0_i64;
    let horizon = i64::from(tunables::WINDOW_HORIZON_DAYS).saturating_mul(24);
    while remaining > 0 && walked < horizon {
        if schedule.is_sending_day(date) {
            remaining = remaining.saturating_sub(1);
            if remaining == 0 {
                break;
            }
        }
        let Some(next) = date.succ_opt() else { break };
        date = next;
        walked = walked.saturating_add(1);
    }
    CapacityForecast {
        audience_size,
        daily_capacity,
        sending_days_required: days,
        completion_date: (remaining == 0).then_some(date),
    }
}

async fn hold_pending_sends(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
) -> std::result::Result<u64, DbError> {
    // Keep the job's due time. At that time a worker defers the job again
    // if the campaign is still paused. Existing holds keep their later date.
    let held = sqlx::query(
        "update scheduled_send set status = 'deferred',
                defer_reason = coalesce(defer_reason, 'send_window'),
                deferred_until = coalesce(deferred_until, scheduled_for)
          where workspace_id = $1 and campaign_id = $2
            and kind = 'campaign_step' and status in ('planned','deferred')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .execute(conn)
    .await?;
    Ok(held.rows_affected())
}

/// An active tracking domain overrides the instance origin in the sender.
pub(crate) async fn one_click_https(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    policy: &campaign_repo::CampaignPolicyRow,
    public_https: bool,
) -> std::result::Result<bool, DbError> {
    if public_https || !policy.insert_unsubscribe_header {
        return Ok(true);
    }
    let Some(domain) = policy.tracking_domain_id else {
        return Ok(false);
    };
    Ok(tp_db::repo::tracking_domain::find(conn, workspace, domain)
        .await?
        .is_some_and(|row| row.state == "active"))
}

async fn verify_launch(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    campaign: &campaign_repo::CampaignRow,
    now: DateTime<Utc>,
    public_https: bool,
) -> std::result::Result<campaign_repo::ClearanceRunRow, DbError> {
    let id = campaign.id;
    let run = campaign_repo::latest_clearance_run(conn, workspace, id)
        .await?
        .ok_or(DbError::NotFound {
            entity: "clearance_run",
        })?;
    if campaign.live_sequence_version_id != Some(run.sequence_version_id)
        || campaign.draft_sequence_version_id.is_some()
        || run.expires_at.is_some_and(|expiry| expiry <= now)
        || campaign.ends_at.is_some_and(|end| end <= now)
    {
        return Err(DbError::Conflict {
            constraint: "clearance_inputs_changed".to_owned(),
        });
    }
    if !run.is_cleared() {
        return Err(DbError::Check {
            constraint: "clearance_run_cleared_has_no_blockers".to_owned(),
        });
    }
    // A tracking certificate can lose its active state after the last check.
    if !public_https {
        let policy = campaign_repo::require_policy(conn, workspace, id).await?;
        if !one_click_https(conn, workspace, &policy, public_https).await? {
            return Err(DbError::Conflict {
                constraint: "clearance_inputs_changed".to_owned(),
            });
        }
    }
    Ok(run)
}

fn clearance_binding(inputs: &ClearanceInputs) -> campaign_repo::ClearanceBinding {
    let sequence_hash = inputs
        .version
        .content_hash
        .clone()
        .unwrap_or_else(|| sequence_content_hash(&inputs.steps, &inputs.variants));
    let mailbox_ids: Vec<MailboxId> = inputs.mailboxes.iter().map(|m| m.id).collect();
    let mailbox_set = mailbox_set_hash(&mailbox_ids);
    let domains: Vec<String> = inputs
        .mailboxes
        .iter()
        .filter_map(|m| m.domain.clone())
        .collect();
    let identity = identity_hash(&domains, None);
    campaign_repo::ClearanceBinding {
        sequence_version_id: inputs.version.id,
        policy_revision: inputs.policy.revision,
        mailbox_set_hash: mailbox_set.clone(),
        identity_hash: identity.clone(),
        clearance_hash: clearance_hash(
            &sequence_hash,
            inputs.policy.revision,
            &mailbox_set,
            &identity,
        ),
    }
}

/// Run every pre-flight check against a gathered set of inputs.
///
/// Pure: no I/O, no clock beyond the `now` handed in. That is what makes the
/// twenty-odd findings testable without a database, and it is why the gather
/// step is a separate function.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "the check list is the deliverable; splitting one check per function would scatter the thing a reader needs to see whole"
)]
pub fn evaluate_clearance(inputs: &ClearanceInputs, now: DateTime<Utc>) -> ClearanceOutcome {
    let mut checks: Vec<CheckResult> = Vec::new();

    // ── sending identity ────────────────────────────────────────────────────
    let usable: Vec<&MailboxReadiness> = inputs
        .mailboxes
        .iter()
        .filter(|mailbox| mailbox.connected)
        .collect();

    if usable.is_empty() {
        checks.push(
            CheckResult::blocking(
                "eligible_mailbox_present",
                "sending_identity",
                "No connected mailbox is attached to this campaign, so it has nothing to send \
                 from.",
            )
            .with_fix("campaign.mailboxes"),
        );
    } else {
        checks.push(
            CheckResult::pass(
                "eligible_mailbox_present",
                "sending_identity",
                format!("{} mailbox(es) are connected and ready.", usable.len()),
            )
            .with_numbers(i64::try_from(usable.len()).unwrap_or(i64::MAX), 1),
        );
    }

    for mailbox in &usable {
        let subject = |check: CheckResult| -> CheckResult {
            check.about("mailbox", mailbox.id.as_uuid(), mailbox.email.clone())
        };
        checks.push(subject(tri_state(
            mailbox.spf_passing,
            "spf_passing",
            "sending_identity",
            true,
            format!("SPF authorises {} to send.", mailbox.email),
            format!(
                "SPF does not authorise {}. Mail from it will be treated as unauthenticated.",
                mailbox.email
            ),
            format!("SPF has not been checked for {} yet.", mailbox.email),
            "domain.dns.spf",
        )));
        checks.push(subject(tri_state(
            mailbox.dkim_verified,
            "dkim_verified",
            "sending_identity",
            true,
            format!("DKIM is published and verified for {}.", mailbox.email),
            format!("DKIM is not verified for {}.", mailbox.email),
            format!("DKIM has not been checked for {} yet.", mailbox.email),
            "domain.dns.dkim",
        )));
        checks.push(subject(mailbox.dmarc.check(&mailbox.email)));
        checks.push(subject(tri_state(
            mailbox.reply_ingestion_working,
            "reply_ingestion_working",
            "sending_identity",
            true,
            format!("Replies to {} are being read.", mailbox.email),
            format!(
                "Replies to {} are not being read, so stop-on-reply cannot fire and this \
                 campaign would keep emailing people who answered.",
                mailbox.email
            ),
            format!(
                "Reply ingestion for {} has not been measured yet.",
                mailbox.email
            ),
            "mailbox.connection.imap",
        )));
        checks.push(if mailbox.warmup_days > 0 {
            subject(
                CheckResult::pass(
                    "mailbox_warmth",
                    "sending_identity",
                    format!(
                        "{} has {} days of warmup.",
                        mailbox.email, mailbox.warmup_days
                    ),
                )
                .with_numbers(i64::from(mailbox.warmup_days), 1),
            )
        } else {
            subject(
                CheckResult::warning(
                    "mailbox_warmth",
                    "sending_identity",
                    format!(
                        "{} has no warmup history. Sending cold volume from an unwarmed mailbox \
                         is the fastest way to lose it.",
                        mailbox.email
                    ),
                )
                .with_fix("mailbox.warmup"),
            )
        });
    }

    if inputs.policy.provider_matching {
        let esps: BTreeSet<&str> = usable
            .iter()
            .filter_map(|mailbox| mailbox.esp.as_deref())
            .collect();
        checks.push(if esps.len() > 1 {
            CheckResult::pass(
                "provider_mix",
                "sending_identity",
                format!(
                    "{} providers are represented, so provider matching has somewhere to route.",
                    esps.len()
                ),
            )
        } else {
            CheckResult::warning(
                "provider_mix",
                "sending_identity",
                "Provider matching is on but every mailbox is on one provider, so it cannot \
                 match anything. Either add a mailbox on another provider or turn matching off.",
            )
            .with_fix("campaign.policy.provider_matching")
        });
    }

    // ── content ─────────────────────────────────────────────────────────────
    let email_steps: Vec<&sequence_repo::SequenceStepRow> = inputs
        .steps
        .iter()
        .filter(|step| step.is_email() && step.enabled)
        .collect();

    if email_steps.is_empty() {
        checks.push(
            CheckResult::blocking(
                "step_bodies_present",
                "content",
                "This sequence has no enabled email step.",
            )
            .with_fix("campaign.sequence"),
        );
    } else {
        let empty: Vec<&sequence_repo::SequenceVariantRow> = inputs
            .variants
            .iter()
            .filter(|variant| {
                variant.enabled
                    && variant
                        .body_html
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
                    && variant
                        .body_text
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
            })
            .collect();
        checks.push(if empty.is_empty() {
            CheckResult::pass(
                "step_bodies_present",
                "content",
                format!(
                    "All {} enabled email step(s) have a body.",
                    email_steps.len()
                ),
            )
        } else {
            CheckResult::blocking(
                "step_bodies_present",
                "content",
                format!("{} enabled variant(s) have an empty body.", empty.len()),
            )
            .with_fix("campaign.sequence")
        });
    }

    let first_step_missing_subject = email_steps.first().is_some_and(|first| {
        inputs
            .variants
            .iter()
            .filter(|variant| variant.sequence_step_id == first.id && variant.enabled)
            .any(|variant| {
                variant
                    .subject
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
            })
    });
    checks.push(if first_step_missing_subject {
        CheckResult::blocking(
            "step_one_subject_present",
            "content",
            "The first email has a variant with no subject. A follow-up may inherit the thread's \
             subject; the first message cannot.",
        )
        .with_fix("campaign.sequence.step.1")
    } else {
        CheckResult::pass(
            "step_one_subject_present",
            "content",
            "The first email has a subject on every variant.",
        )
    });

    // Variable coverage — the check the competitor does not have, and the one
    // that answers "what happens to a lead missing {{company}}".
    let resolutions: BTreeMap<&str, &sequence_repo::SequenceVariableRow> = inputs
        .variables
        .iter()
        .map(|variable| (variable.variable_key.as_str(), variable))
        .collect();
    if inputs.coverage.is_empty() {
        checks.push(CheckResult::degraded(
            "variable_coverage",
            "content",
            "Merge-tag coverage has not been computed for this audience yet.",
        ));
    } else {
        for row in &inputs.coverage {
            let resolved = resolutions
                .get(row.variable_key.as_str())
                .is_some_and(|variable| variable.has_resolution());
            let holds = resolutions
                .get(row.variable_key.as_str())
                .is_some_and(|variable| variable.holds_lead());
            let check = if row.coverage_rate >= tunables::VARIABLE_COVERAGE_BLOCK_RATE {
                CheckResult::pass(
                    "variable_coverage",
                    "content",
                    format!("Every lead has a value for {{{{{}}}}}.", row.variable_key),
                )
            } else if !resolved {
                CheckResult::blocking(
                    "variable_coverage",
                    "content",
                    format!(
                        "{} of {} leads have no value for {{{{{}}}}} and the tag has no fallback. \
                         Those messages would go out with a gap in them.",
                        row.leads_missing, row.leads_total, row.variable_key
                    ),
                )
                .with_fix("campaign.sequence.variables")
            } else if holds {
                CheckResult::warning(
                    "variable_coverage",
                    "content",
                    format!(
                        "{} of {} leads have no value for {{{{{}}}}} and will be held out of the \
                         campaign rather than emailed.",
                        row.leads_missing, row.leads_total, row.variable_key
                    ),
                )
                .with_fix("campaign.audience.held")
            } else if row.coverage_rate < tunables::VARIABLE_COVERAGE_WARN_RATE {
                CheckResult::warning(
                    "variable_coverage",
                    "content",
                    format!(
                        "{} of {} leads will use the fallback for {{{{{}}}}}.",
                        row.leads_missing, row.leads_total, row.variable_key
                    ),
                )
                .with_fix("campaign.sequence.variables")
            } else {
                CheckResult::pass(
                    "variable_coverage",
                    "content",
                    format!(
                        "{} of {} leads use the fallback for {{{{{}}}}}.",
                        row.leads_missing, row.leads_total, row.variable_key
                    ),
                )
            };
            checks.push(
                check
                    .with_numbers(row.leads_covered, row.leads_total)
                    .about("variable", uuid::Uuid::nil(), row.variable_key.clone()),
            );
        }
    }

    // Per-lead render check — the question the per-variable count above cannot
    // answer. One finding per enabled variant, subject to the audience sample.
    checks.extend(render_checks(inputs));

    // Unsubscribe mechanism.
    let has_unsubscribe =
        inputs.policy.insert_unsubscribe_header || inputs.policy.insert_unsubscribe_link;
    checks.push(if has_unsubscribe {
        CheckResult::pass(
            "unsubscribe_mechanism",
            "content",
            "Every message carries an unsubscribe mechanism.",
        )
    } else {
        CheckResult::blocking(
            "unsubscribe_mechanism",
            "content",
            "No unsubscribe mechanism is enabled. A recipient with no way out reports the \
             message as spam instead.",
        )
        .with_fix("campaign.policy.insert_unsubscribe_header")
    });
    checks.push(if inputs.policy.insert_unsubscribe_header && !inputs.one_click_https && !email_steps.is_empty() {
        CheckResult::blocking(
            "unsubscribe_header_required",
            "content",
            "One-click unsubscribe requires HTTPS. Set TP_PUBLIC_URL to an HTTPS address or select an active tracking domain.",
        )
        .with_fix("campaign.policy.tracking_domain_id")
    } else if inputs.policy.insert_unsubscribe_header {
        CheckResult::pass(
            "unsubscribe_header_required",
            "content",
            "List-Unsubscribe and List-Unsubscribe-Post are set.",
        )
    } else {
        CheckResult::warning(
            "unsubscribe_header_required",
            "content",
            "The List-Unsubscribe header is off. Bulk-sender guidance at the major receivers \
             asks for one-click unsubscribe.",
        )
        .with_fix("campaign.policy.insert_unsubscribe_header")
    });

    // Spam-signal scan over the authored content.
    let signals = spam_signals(&inputs.variants);
    checks.push(if signals.is_empty() {
        CheckResult::pass(
            "spam_signal_scan",
            "content",
            "No obvious spam signals in the authored content.",
        )
    } else {
        CheckResult::warning(
            "spam_signal_scan",
            "content",
            format!(
                "Content signals worth a second look: {}.",
                signals.join("; ")
            ),
        )
        .with_fix("campaign.sequence")
    });

    // Tracking, when it is on at all.
    if inputs.policy.open_tracking || inputs.policy.link_tracking {
        checks.push(if inputs.policy.tracking_domain_id.is_some() {
            CheckResult::pass(
                "tracking_domain_ready",
                "content",
                "Tracking runs on a dedicated tracking domain.",
            )
        } else {
            CheckResult::blocking(
                "tracking_domain_ready",
                "content",
                "Tracking is on with no tracking domain, so every message would carry a \
                 third-party host.",
            )
            .with_fix("campaign.policy.tracking_domain_id")
        });
    }

    checks.push(if inputs.policy.sender_identification_block {
        CheckResult::pass(
            "sender_identification_present",
            "content",
            "A sender identification block is appended to every message.",
        )
    } else {
        CheckResult::warning(
            "sender_identification_present",
            "content",
            "No sender identification block. Commercial email law in most jurisdictions requires \
             a physical address.",
        )
        .with_fix("campaign.policy.sender_identification_block")
    });

    // ── audience ────────────────────────────────────────────────────────────
    checks.push(if inputs.audience_size > 0 {
        CheckResult::pass(
            "audience_non_empty",
            "audience",
            format!(
                "{} lead(s) are enrolled and uncontacted.",
                inputs.audience_size
            ),
        )
        .with_numbers(inputs.audience_size, 1)
    } else {
        CheckResult::blocking(
            "audience_non_empty",
            "audience",
            "No leads are enrolled, so this campaign would launch and do nothing.",
        )
        .with_fix("campaign.audience")
    });

    checks.push(if inputs.has_suppression_list {
        CheckResult::pass(
            "suppression_import_present",
            "audience",
            "A workspace suppression list exists and was checked against.",
        )
    } else {
        CheckResult::warning(
            "suppression_import_present",
            "audience",
            "This workspace has no suppression list. Anyone who ever asked not to be contacted \
             will be contacted again.",
        )
        .with_fix("workspace.suppression")
    });

    let overlap_rate = rate(inputs.suppression_overlap, inputs.audience_size);
    checks.push(if inputs.suppression_overlap == 0 {
        CheckResult::pass(
            "suppression_overlap",
            "audience",
            "No enrolled lead is on the suppression list.",
        )
    } else if overlap_rate > tunables::SUPPRESSION_OVERLAP_WARN_RATE {
        CheckResult::warning(
            "suppression_overlap",
            "audience",
            format!(
                "{} of {} enrolled leads are suppressed and will be skipped. That is a large \
                 share of the list — check where it came from.",
                inputs.suppression_overlap, inputs.audience_size
            ),
        )
        .with_numbers(inputs.suppression_overlap, inputs.audience_size)
        .with_fix("campaign.audience.excluded")
    } else {
        CheckResult::pass(
            "suppression_overlap",
            "audience",
            format!(
                "{} enrolled lead(s) are suppressed and will be skipped.",
                inputs.suppression_overlap
            ),
        )
        .with_numbers(inputs.suppression_overlap, inputs.audience_size)
    });

    checks.push(if inputs.cross_campaign_overlap == 0 {
        CheckResult::pass(
            "cross_campaign_overlap",
            "audience",
            "No enrolled lead is live in another campaign.",
        )
    } else {
        CheckResult::warning(
            "cross_campaign_overlap",
            "audience",
            format!(
                "{} enrolled lead(s) are already being emailed by another campaign.",
                inputs.cross_campaign_overlap
            ),
        )
        .with_numbers(inputs.cross_campaign_overlap, inputs.audience_size)
        .with_fix("campaign.audience")
    });

    // ── capacity ────────────────────────────────────────────────────────────
    let capacity = daily_capacity(&inputs.mailboxes, inputs.policy.daily_limit);
    let start = inputs.campaign.starts_at.unwrap_or(now).max(now);
    let plan = forecast(inputs.audience_size, capacity, &inputs.schedule, start);
    let next = inputs.schedule.next_open(start);

    checks.push(if inputs.schedule.is_empty() {
        CheckResult::blocking(
            "schedule_can_place_allocation",
            "capacity",
            "This campaign has no sending window, so there is no minute at which it may send.",
        )
        .with_fix("campaign.schedule")
    } else if inputs.campaign.ends_at.is_some_and(|end| next.is_none_or(|open| open >= end)) {
        CheckResult::blocking(
            "schedule_can_place_allocation",
            "capacity",
            "The campaign ends before the next sending window. Extend the end time or change the window.",
        ).with_fix("campaign.schedule")
    } else if next.is_some() {
        CheckResult::pass(
            "schedule_can_place_allocation",
            "capacity",
            "The schedule has an open window within the planning horizon.",
        )
    } else {
        CheckResult::blocking(
            "schedule_can_place_allocation",
            "capacity",
            "The windows and holidays leave no open minute in the next two months.",
        )
        .with_fix("campaign.schedule")
    });

    // Three distinct answers, and conflating them is a real bug: "no capacity"
    // blocks, "a very long runway" warns with the date, and "so long the walker
    // gave up" warns *without* one. Reporting a missing date as zero capacity
    // would tell an operator with sixty mailboxes that they have none.
    checks.push(if capacity <= 0 {
        CheckResult::blocking(
            "capacity_vs_list_size",
            "capacity",
            "Daily capacity is zero, so this list would never finish.",
        )
        .with_numbers(inputs.audience_size, 0)
        .with_fix("campaign.mailboxes")
    } else if plan.sending_days_required > tunables::CAPACITY_RUNWAY_WARN_DAYS {
        let horizon = plan.completion_date.map_or_else(
            || "beyond the two-month planning horizon".to_owned(),
            |date| format!("on {date}"),
        );
        CheckResult::warning(
            "capacity_vs_list_size",
            "capacity",
            format!(
                "At {capacity} sends per sending day this list takes {} sending days and finishes \
                 {horizon}. Add mailboxes or shorten the list if that is too far out.",
                plan.sending_days_required
            ),
        )
        .with_numbers(inputs.audience_size, capacity)
        .with_fix("campaign.mailboxes")
    } else {
        let horizon = plan.completion_date.map_or_else(
            || "within the planning horizon".to_owned(),
            |date| format!("on {date}"),
        );
        CheckResult::pass(
            "capacity_vs_list_size",
            "capacity",
            format!(
                "At {capacity} sends per sending day this list finishes {horizon}, in {} sending \
                 days.",
                plan.sending_days_required
            ),
        )
        .with_numbers(inputs.audience_size, capacity)
    });

    // Follow-up capacity: every enrolled lead eventually needs one send per
    // email step, not one send total.
    let follow_up_multiplier = i64::try_from(email_steps.len().max(1)).unwrap_or(1);
    let total_sends = inputs.audience_size.saturating_mul(follow_up_multiplier);
    checks.push(
        CheckResult::pass(
            "followup_capacity",
            "capacity",
            format!(
                "The full sequence is {total_sends} send(s) across {} email step(s).",
                email_steps.len()
            ),
        )
        .with_numbers(total_sends, capacity),
    );

    checks.sort_by_key(|check| {
        (
            match check.severity {
                "blocking" => 0_u8,
                "warning" => 1,
                _ => 2,
            },
            match check.outcome {
                "fail" => 0_u8,
                "degraded" => 1,
                _ => 2,
            },
        )
    });

    let tally = campaign_repo::ClearanceTally {
        total: count(checks.len()),
        passed: count(checks.iter().filter(|c| c.outcome == "pass").count()),
        blocking: count(checks.iter().filter(|c| c.blocks()).count()),
        warning: count(
            checks
                .iter()
                .filter(|c| c.severity == "warning" && c.outcome != "pass")
                .count(),
        ),
        degraded: count(checks.iter().filter(|c| c.outcome == "degraded").count()),
        info: count(
            checks
                .iter()
                .filter(|c| c.severity == "info" && c.outcome == "pass")
                .count(),
        ),
    };

    // A check that could not run is not a check that failed. Both keep launch
    // disabled — `blocks()` counts either, and `blockers()` names either — but
    // the headline has to tell the operator which one it is. "blocked" on an
    // unmeasured DNS check sends somebody hunting for a broken domain that is
    // merely unchecked; "degraded" says the check has not run yet.
    let failed_blocking = checks
        .iter()
        .filter(|check| check.severity == "blocking" && check.outcome == "fail")
        .count();

    let status = if failed_blocking > 0 {
        "blocked"
    } else if tally.degraded > 0 {
        "degraded"
    } else {
        "cleared"
    };

    ClearanceOutcome {
        checks,
        tally,
        status,
        forecast: plan,
    }
}

/// Turn a three-valued signal into a finding.
///
/// `Some(true)` passes. `Some(false)` is a measured failure — blocking or
/// warning, as the caller says. `None` is **degraded**: the check could not
/// run, launch stays disabled, and the message says so instead of accusing the
/// operator of a broken domain.
#[allow(
    clippy::too_many_arguments,
    reason = "one message per outcome is the point; a single message would have to be vague enough to fit all three"
)]
fn tri_state(
    signal: Option<bool>,
    code: &'static str,
    group: &'static str,
    blocking_on_failure: bool,
    pass_message: String,
    fail_message: String,
    unknown_message: String,
    fix_target: &'static str,
) -> CheckResult {
    match signal {
        Some(true) => CheckResult::pass(code, group, pass_message),
        Some(false) if blocking_on_failure => {
            CheckResult::blocking(code, group, fail_message).with_fix(fix_target)
        }
        Some(false) => CheckResult::warning(code, group, fail_message).with_fix(fix_target),
        None => CheckResult::degraded(code, group, unknown_message).with_fix(fix_target),
    }
}

/// The content signals worth naming before a launch.
///
/// Deliberately a short, honest list of mechanical properties — an all-caps
/// subject, a wall of links, a tracking-free bare shortener. It is **not** a
/// spam score: nobody can compute one of those from outside the receiver, and a
/// number invented here would be a number an operator trusted.
fn spam_signals(variants: &[sequence_repo::SequenceVariantRow]) -> Vec<String> {
    let mut signals = Vec::new();
    for variant in variants.iter().filter(|variant| variant.enabled) {
        let subject = variant.subject.as_deref().unwrap_or_default();
        let letters = subject.chars().filter(|c| c.is_alphabetic()).count();
        let shouted = subject.chars().filter(|c| c.is_uppercase()).count();
        if letters >= 8 && shouted.saturating_mul(2) > letters {
            signals.push(format!(
                "variant {} has a mostly upper-case subject",
                variant.label
            ));
        }
        if subject.matches('!').count() > 1 {
            signals.push(format!(
                "variant {} has more than one exclamation mark in the subject",
                variant.label
            ));
        }
        let body = variant
            .body_html
            .as_deref()
            .or(variant.body_text.as_deref())
            .unwrap_or_default();
        let links = body.matches("http").count();
        if links > 3 {
            signals.push(format!(
                "variant {} has {links} links in the body; a cold first contact with several \
                 links reads as bulk mail",
                variant.label
            ));
        }
        for shortener in ["bit.ly", "tinyurl.com", "t.co/", "goo.gl"] {
            if body.contains(shortener) {
                signals.push(format!(
                    "variant {} uses the link shortener {shortener}, which hides the destination \
                     from both the recipient and the filter",
                    variant.label
                ));
            }
        }
    }
    signals.sort_unstable();
    signals.dedup();
    signals
}

/// The per-lead render check, one finding per enabled variant.
///
/// This is the only caller of `mergetag::audience_report` and the reason it
/// exists: it renders the campaign's actual copy against the actual variables of
/// actual leads and reports how many of them would come out with a hole in them.
/// [`AudienceSample`] carries the argument for why this is not the same question
/// `variable_coverage` answers.
///
/// # Why the slots are joined into one template
///
/// A variant's subject, preheader and two bodies are four templates, and a lead
/// broken in three of them is still **one** broken message. Counting each slot
/// separately would report that lead three times and turn "412 leads" into a
/// number no operator could act on. Joining the slot texts with a newline gives
/// one `mergetag::Template` whose render fails exactly when some slot's would,
/// and the error still names the tag and the variable that stopped it. The
/// joined text is never sent anywhere; only the verdict is read.
/// [`variant_template`] does the joining and the per-slot parse that keeps its
/// errors honest; a slot that does not parse is reported as *degraded*, because
/// `capture_variables` refuses to save one, so its presence here means
/// something other than the copy is wrong.
///
/// # Spintax is not expanded first, on purpose
///
/// `render_body` expands spintax and *then* merge tags, so one send sees one
/// spin branch. This parses the authored text, which contains every branch, so
/// a merge tag that only appears in the branch a seed did not pick is still
/// checked. `capture_variables` parses the same authored text at save time for
/// the same reason, and a template it refused cannot be here.
///
/// # Why a failure blocks
///
/// Because those sends will fail anyway. `SendExecutor::assemble` refuses a
/// missing variable at send time (SPEC.md §17: "there is no path to sending an
/// empty merge"), so a launch cleared over these leads is a launch that has
/// already decided to hold N messages. Saying so while the campaign is still
/// editable costs a fallback keystroke; saying nothing costs the operator the
/// discovery, one failed row at a time, after launch.
fn render_checks(inputs: &ClearanceInputs) -> Vec<CheckResult> {
    let sample = &inputs.audience_sample;
    let enabled: Vec<&sequence_repo::SequenceVariantRow> = inputs
        .variants
        .iter()
        .filter(|variant| variant.enabled)
        .collect();
    if enabled.is_empty() {
        // `step_bodies_present` already owns "this sequence has nothing to
        // send". A second finding saying it differently is noise.
        return Vec::new();
    }
    if !sample.gathered {
        return vec![
            CheckResult::degraded(
                "render_check",
                "content",
                "The audience could not be read, so no lead was rendered against this copy.",
            )
            .with_fix("campaign.audience"),
        ];
    }

    // One borrow of the sample, reused for every variant: building the contexts
    // is the expensive half and it does not depend on the copy.
    let contexts: Vec<mergetag::RenderContext<'_>> = sample
        .leads
        .iter()
        .map(|lead| mergetag::RenderContext {
            lead: lead.label.as_str(),
            variables: lead.variables.clone(),
        })
        .collect();
    // Two phrasings of the same slice, because "1 of all 2 leads" is not a
    // sentence and a finding an operator has to re-read is a finding they skim.
    let (scope_all, scope_of) = if sample.truncated {
        (
            format!("the first {} leads", contexts.len()),
            format!("the first {} leads checked", contexts.len()),
        )
    } else {
        (
            format!("all {} leads", contexts.len()),
            format!("{} leads checked", contexts.len()),
        )
    };

    enabled
        .into_iter()
        .map(|variant| {
            variant_render_finding(variant, &contexts, sample.truncated, &scope_all, &scope_of)
                .about(
                    "sequence_variant",
                    variant.id.as_uuid(),
                    format!("variant {}", variant.label),
                )
        })
        .collect()
}

/// One variant's `render_check` finding, before its subject is attached.
fn variant_render_finding(
    variant: &sequence_repo::SequenceVariantRow,
    contexts: &[mergetag::RenderContext<'_>],
    truncated: bool,
    scope_all: &str,
    scope_of: &str,
) -> CheckResult {
    let template = match variant_template(variant) {
        Ok(template) => template,
        Err(reason) => {
            return CheckResult::degraded(
                "render_check",
                "content",
                format!(
                    "This copy could not be parsed, so no lead was rendered against it — {reason}."
                ),
            )
            .with_fix("campaign.sequence");
        }
    };

    let report =
        mergetag::audience_report(&template, contexts.iter(), tunables::RENDER_CHECK_EXAMPLES);
    let checked = i64::try_from(report.checked).unwrap_or(i64::MAX);
    let failed = i64::try_from(report.failed).unwrap_or(i64::MAX);
    if report.is_clean() {
        let caveat = if truncated {
            " The audience is larger than this check renders; the rest are covered by the \
             per-variable coverage figures and by the send-time block."
        } else {
            ""
        };
        return CheckResult::pass(
            "render_check",
            "content",
            format!(
                "{scope_all} render variant {} with every merge tag filled.{caveat}",
                variant.label
            ),
        )
        .with_numbers(checked, checked);
    }
    let examples = report
        .failures
        .iter()
        .map(|failure| failure.error.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    CheckResult::blocking(
        "render_check",
        "content",
        format!(
            "{failed} of {scope_of} would be sent with a gap in variant {}. Those messages are \
             held at send time rather than mailed with a hole in them. Give the tag a fallback \
             — {examples}",
            variant.label
        ),
    )
    .with_numbers(checked.saturating_sub(failed), checked)
    .with_fix("campaign.sequence.variables")
}

/// One variant's four authored slots as a single template to render.
///
/// Every slot is parsed on its own first, so the error names the slot rather
/// than an offset into a string the author never wrote, and so a join can never
/// be blamed for a parse failure one slot already had. The joined parse after it
/// is unreachable while that holds — reported rather than swallowed, because
/// "unreachable" is a claim and this is the evidence if it is ever wrong.
///
/// `Err` is a sentence for an operator, not a type: every caller puts it
/// straight into a degraded finding.
fn variant_template(
    variant: &sequence_repo::SequenceVariantRow,
) -> std::result::Result<mergetag::Template, String> {
    let slots = [
        ("subject", variant.subject.as_deref()),
        ("preheader", variant.preheader.as_deref()),
        ("body_text", variant.body_text.as_deref()),
        ("body_html", variant.body_html.as_deref()),
    ];
    let mut joined = String::new();
    for (slot, text) in slots {
        let Some(text) = text.map(str::trim).filter(|text| !text.is_empty()) else {
            continue;
        };
        mergetag::Template::parse(text)
            .map_err(|error| format!("variant {}'s {slot}: {error}", variant.label))?;
        joined.push_str(text);
        joined.push('\n');
    }
    mergetag::Template::parse(&joined).map_err(|error| {
        format!(
            "variant {}'s slots parse on their own but not together, which is a bug in this \
             check rather than in the copy: {error}",
            variant.label
        )
    })
}

/// `part / whole`, with an empty whole reported as zero rather than as a
/// division by zero.
fn rate(part: i64, whole: i64) -> f64 {
    if whole <= 0 {
        return 0.0;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a display ratio; the imprecision above 2^53 rows is not something this value decides on"
    )]
    let value = part as f64 / whole as f64;
    value.clamp(0.0, 1.0)
}

/// `usize` → `i32`, saturating. Tallies are counts of checks and never
/// approach the ceiling; saturating keeps the conversion total.
fn count(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

// ═════════════════════════════════════════════════════════════════════════════
// CampaignService
// ═════════════════════════════════════════════════════════════════════════════

/// What [`CampaignService::create`] needs.
#[derive(Debug, Clone)]
pub struct NewCampaignRequest {
    /// Display name.
    pub name: String,
    /// Owner. Defaults to the creator.
    pub owner_user_id: Option<UserId>,
    /// `manual` | `at_time` | `on_clearance`.
    pub start_mode: String,
    /// Required for `at_time`.
    pub starts_at: Option<DateTime<Utc>>,
    /// The campaign's own zone, used when `timezone_mode = 'campaign'`.
    pub schedule_tz: String,
    /// The mailboxes to attach.
    pub mailbox_ids: Vec<MailboxId>,
}

/// Campaign lifecycle, sequences, schedules and clearance.
#[derive(Debug, Clone)]
pub struct CampaignService {
    ctx: AppCtx,
}

impl CampaignService {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock this service reads. Never `Utc::now()`.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── reads ───────────────────────────────────────────────────────────────

    /// Read one campaign.
    pub async fn get(&self, tenant: &Tenant, id: CampaignId) -> Result<campaign_repo::CampaignRow> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        campaign_repo::find(&mut conn, tenant.workspace_id, id)
            .await?
            .ok_or(CampaignError::NotFound)
    }

    /// The campaigns index.
    pub async fn list(
        &self,
        tenant: &Tenant,
        filter: &campaign_repo::CampaignFilter,
    ) -> Result<Vec<campaign_repo::CampaignRow>> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(campaign_repo::list(&mut conn, tenant.workspace_id, filter).await?)
    }

    /// A campaign's policy.
    pub async fn policy(
        &self,
        tenant: &Tenant,
        id: CampaignId,
    ) -> Result<campaign_repo::CampaignPolicyRow> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(campaign_repo::require_policy(&mut conn, tenant.workspace_id, id).await?)
    }

    /// A campaign's timeline.
    pub async fn timeline(
        &self,
        tenant: &Tenant,
        id: CampaignId,
        limit: i64,
    ) -> Result<Vec<campaign_repo::CampaignEventRow>> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(campaign_repo::list_events(&mut conn, tenant.workspace_id, id, limit).await?)
    }

    /// A campaign's schedule, resolved into window arithmetic.
    pub async fn schedule(&self, tenant: &Tenant, id: CampaignId) -> Result<Schedule> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let rows = campaign_repo::list_schedules(&mut conn, tenant.workspace_id, id).await?;
        let now = self.now();
        let horizon = now
            .date_naive()
            .checked_add_signed(Duration::days(i64::from(tunables::WINDOW_HORIZON_DAYS)))
            .unwrap_or(now.date_naive());
        let holidays = campaign_repo::holiday_dates(
            &mut conn,
            tenant.workspace_id,
            id,
            now.date_naive(),
            horizon,
        )
        .await?;
        build_schedule(&rows, holidays)
    }

    /// Are any sends of this campaign still in flight?
    ///
    /// A stop that lets in-flight work finish is complete exactly when this is
    /// false.
    pub async fn winding_down(&self, tenant: &Tenant, id: CampaignId) -> Result<bool> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(send_repo::has_in_flight(&mut conn, tenant.workspace_id, id).await?)
    }

    // ── writes ──────────────────────────────────────────────────────────────

    /// Refuse unless every named mailbox belongs to this workspace.
    ///
    /// `campaign_mailbox` is guarded by `workspace_id = tp_current_workspace()`,
    /// and that is *all* it guards: the row we write carries our own workspace,
    /// while `mailbox_id` is a foreign key, and PostgreSQL performs referential
    /// integrity checks as the system rather than under row-level security. So
    /// a `mailbox_id` naming another tenant's mailbox satisfies both the policy
    /// and the constraint, and the row lands. The application layer is the only
    /// one that can refuse it, which is why this runs here.
    ///
    /// [`CampaignError::NotFound`], never a message naming which id was
    /// foreign: "that mailbox is not yours" and "there is no such mailbox" must
    /// be the same answer, or `POST /campaigns` becomes an instance-wide
    /// mailbox existence oracle.
    async fn require_own_mailboxes(&self, tenant: &Tenant, ids: &[MailboxId]) -> Result<()> {
        let wanted: BTreeSet<MailboxId> = ids.iter().copied().collect();
        if wanted.is_empty() {
            return Ok(());
        }
        let uuids: Vec<uuid::Uuid> = wanted.iter().map(MailboxId::as_uuid).collect();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let owned: i64 = sqlx::query_scalar(
            "select count(*) from mailbox where workspace_id = $1 and id = any($2)",
        )
        .bind(tenant.workspace_id.as_uuid())
        .bind(&uuids)
        .fetch_one(&mut *conn)
        .await
        .map_err(DbError::from)?;

        if owned == i64::try_from(uuids.len()).unwrap_or(i64::MAX) {
            Ok(())
        } else {
            Err(CampaignError::NotFound)
        }
    }

    /// Create a campaign, its policy, its first draft version and its main
    /// track — in one transaction, so a half-built campaign is not a state that
    /// exists.
    pub async fn create(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        request: &NewCampaignRequest,
    ) -> Result<campaign_repo::CampaignRow> {
        validate_name(&request.name)?;
        let tz = parse_tz(&request.schedule_tz)?;
        if request.start_mode == "at_time" && request.starts_at.is_none() {
            return Err(CampaignError::invalid(
                "starts_at",
                "a campaign that starts at a time must say which time",
            ));
        }

        let campaign_id = CampaignId::new();
        let salt = mint_salt();
        let now = self.now();
        let new = campaign_repo::NewCampaign {
            id: campaign_id,
            name: request.name.trim().to_owned(),
            owner_user_id: request.owner_user_id.or(actor),
            created_by_user_id: actor,
            start_mode: request.start_mode.clone(),
            starts_at: request.starts_at,
            end_mode: "none".to_owned(),
            ends_at: None,
            end_after_sends: None,
            selection_mode: "explicit".to_owned(),
            mailbox_tag_filter: Vec::new(),
        };

        let workspace = tenant.workspace_id;
        let mailboxes = request.mailbox_ids.clone();
        self.require_own_mailboxes(tenant, &mailboxes).await?;
        let policy = defaults::new_campaign_policy(salt);
        let tz_name = tz.name().to_owned();

        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let new = new.clone();
            let mailboxes = mailboxes.clone();
            let policy = policy.clone();
            let tz_name = tz_name.clone();
            Box::pin(async move {
                let row = campaign_repo::insert(conn, workspace, &new).await?;
                campaign_repo::upsert_policy(conn, workspace, row.id, &policy, None, actor).await?;
                for mailbox in &mailboxes {
                    campaign_repo::attach_mailbox(
                        conn, workspace, row.id, *mailbox, "explicit", 100,
                    )
                    .await?;
                }
                let version =
                    sequence_repo::open_draft(conn, workspace, row.id, None, actor).await?;
                let track = sequence_repo::SequenceTrackRow {
                    id: TrackId::new(),
                    sequence_version_id: version.id,
                    kind: "main".to_owned(),
                    name: "Main".to_owned(),
                    parent_track_id: None,
                    depth: 0,
                    position: 1,
                    on_complete: "terminate".to_owned(),
                    subsequence_id: None,
                };
                sequence_repo::insert_track(conn, workspace, &track).await?;
                campaign_repo::set_sequence_versions(
                    conn,
                    workspace,
                    row.id,
                    Some(Some(version.id)),
                    None,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    row.id,
                    "created",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign created"),
                    &serde_json::json!({ "schedule_tz": tz_name }),
                )
                .await?;
                campaign_repo::require(conn, workspace, row.id).await
            })
        })
        .await
        .map_err(map_name_conflict)?;

        self.publish_notice(workspace, "campaign.created", row.id, now);
        Ok(row)
    }

    /// Rename, re-own, or change the start/end conditions.
    ///
    /// Any change that a clearance bound to invalidates it, in the same
    /// transaction — so there is no instant at which the campaign is launchable
    /// against a state nobody checked.
    pub async fn patch(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        expected_row_version: Option<i32>,
        change: &campaign_repo::CampaignPatch,
    ) -> Result<campaign_repo::CampaignRow> {
        if let Some(name) = change.name.as_deref() {
            validate_name(name)?;
        }
        let workspace = tenant.workspace_id;
        let now = self.now();
        let change = change.clone();
        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let change = change.clone();
            Box::pin(async move {
                let row = campaign_repo::patch(conn, workspace, id, expected_row_version, &change)
                    .await?;
                campaign_repo::invalidate_clearances(conn, workspace, id, "policy_changed", now)
                    .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "option_changed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign settings changed"),
                    &serde_json::json!({}),
                )
                .await?;
                Ok(row)
            })
        })
        .await
        .map_err(map_name_conflict)?;
        Ok(row)
    }

    /// Replace a campaign's sending policy.
    pub async fn set_policy(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        values: &tp_db::repo::campaign::PolicyValues,
    ) -> Result<campaign_repo::CampaignPolicyRow> {
        if values.mailbox_min_gap_seconds > values.mailbox_max_gap_seconds {
            return Err(CampaignError::invalid(
                "mailbox_min_gap_seconds",
                "the minimum gap cannot exceed the maximum",
            ));
        }
        if (values.open_tracking || values.link_tracking) && values.tracking_domain_id.is_none() {
            return Err(CampaignError::invalid(
                "tracking_domain_id",
                "tracking needs a tracking domain that is a subdomain of the sending domain",
            ));
        }
        parse_tz(&values.fallback_tz)?;

        let workspace = tenant.workspace_id;
        let now = self.now();
        let values = values.clone();
        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let values = values.clone();
                Box::pin(async move {
                    let hash = policy_hash(&values);
                    let row = campaign_repo::upsert_policy(
                        conn,
                        workspace,
                        id,
                        &values,
                        Some(&hash),
                        actor,
                    )
                    .await?;
                    campaign_repo::invalidate_clearances(
                        conn,
                        workspace,
                        id,
                        "policy_changed",
                        now,
                    )
                    .await?;
                    campaign_repo::record_event(
                        conn,
                        workspace,
                        id,
                        "option_changed",
                        actor.map_or("system", |_| "user"),
                        actor,
                        Some("Sending policy changed"),
                        &serde_json::json!({ "revision": row.revision }),
                    )
                    .await?;
                    Ok(row)
                })
            })
            .await?,
        )
    }

    /// Replace the campaign's sending windows.
    pub async fn set_schedule(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        windows: &[campaign_repo::CampaignScheduleRow],
    ) -> Result<()> {
        for window in windows {
            parse_tz(&window.schedule_tz)?;
            if window.from_time >= window.to_time {
                return Err(CampaignError::invalid(
                    "to_time",
                    "a window may not cross midnight; express it as two windows",
                ));
            }
            if window.days.is_empty() {
                return Err(CampaignError::invalid(
                    "days",
                    "a window must apply on at least one weekday",
                ));
            }
            if DstPolicy::parse(&window.dst_policy).is_none() {
                return Err(CampaignError::invalid(
                    "dst_policy",
                    "unknown daylight-saving policy",
                ));
            }
        }
        let workspace = tenant.workspace_id;
        let now = self.now();
        let windows = windows.to_vec();
        tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let windows = windows.clone();
            Box::pin(async move {
                campaign_repo::replace_schedules(conn, workspace, id, &windows).await?;
                campaign_repo::invalidate_clearances(conn, workspace, id, "policy_changed", now)
                    .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "schedule_changed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Sending schedule changed"),
                    &serde_json::json!({ "windows": windows.len() }),
                )
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Publish the open draft, making it the version enrolled leads walk.
    pub async fn publish_sequence(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
    ) -> Result<sequence_repo::SequenceVersionRow> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                Box::pin(async move {
                    campaign_repo::lock(conn, workspace, id).await?;
                    let draft = sequence_repo::find_draft(conn, workspace, id)
                        .await?
                        .ok_or(DbError::NotFound {
                            entity: "sequence_version",
                        })?;
                    let steps = sequence_repo::list_steps(conn, workspace, draft.id).await?;
                    let variants =
                        sequence_repo::list_version_variants(conn, workspace, draft.id).await?;
                    let hash = sequence_content_hash(&steps, &variants);
                    let published =
                        sequence_repo::publish_version(conn, workspace, id, draft.id, &hash, now)
                            .await?;
                    campaign_repo::set_sequence_versions(
                        conn,
                        workspace,
                        id,
                        Some(None),
                        Some(published.id),
                    )
                    .await?;
                    campaign_repo::invalidate_clearances(
                        conn,
                        workspace,
                        id,
                        "sequence_changed",
                        now,
                    )
                    .await?;
                    campaign_repo::record_event(
                        conn,
                        workspace,
                        id,
                        "sequence_published",
                        actor.map_or("system", |_| "user"),
                        actor,
                        Some("Sequence published"),
                        &serde_json::json!({ "version_no": published.version_no }),
                    )
                    .await?;
                    Ok(published)
                })
            })
            .await?,
        )
    }

    /// Edit the pool only while planning is stopped. Prior selections stay in the audit history.
    pub async fn replace_mailboxes(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        campaign: CampaignId,
        ids: &[MailboxId],
    ) -> Result<()> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let ids = ids.to_vec();
        let unique = ids.iter().copied().collect::<BTreeSet<_>>();
        if unique.len() != ids.len() || ids.len() > 1000 {
            return Err(CampaignError::invalid(
                "mailbox_ids",
                "Select up to 1,000 different mailboxes.",
            ));
        }
        tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let ids = ids.clone();
            Box::pin(async move {
                let row = campaign_repo::lock(conn, workspace, campaign).await?;
                if !matches!(row.status.as_str(), "draft" | "paused" | "blocked") {
                    return Err(DbError::Check {
                        constraint: "campaign_pool_needs_pause".to_owned(),
                    });
                }
                let mailboxes = tp_db::repo::mailbox::find_many(conn, workspace, &ids).await?;
                if mailboxes.len() != ids.len() {
                    return Err(DbError::NotFound { entity: "mailbox" });
                }
                let attached = campaign_repo::list_mailboxes(conn, workspace, campaign).await?;
                for old in attached
                    .iter()
                    .filter(|old| old.enabled && !ids.contains(&old.mailbox_id))
                {
                    campaign_repo::exclude_mailbox(
                        conn,
                        workspace,
                        campaign,
                        old.mailbox_id,
                        "removed_by_operator",
                        now,
                    )
                    .await?;
                }
                for id in &ids {
                    if !attached
                        .iter()
                        .any(|old| old.enabled && old.mailbox_id == *id)
                    {
                        campaign_repo::attach_mailbox(
                            conn, workspace, campaign, *id, "explicit", 100,
                        )
                        .await?;
                        campaign_repo::set_mailbox_eligibility(
                            conn, workspace, campaign, *id, false, None, now,
                        )
                        .await?;
                    }
                }
                campaign_repo::invalidate_clearances(
                    conn,
                    workspace,
                    campaign,
                    "mailbox_set_changed",
                    now,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    campaign,
                    "mailbox_set_changed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Sender selection changed"),
                    &serde_json::json!({ "mailbox_ids": ids }),
                )
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(|error| match error {
            DbError::Check { constraint } if constraint == "campaign_pool_needs_pause" => {
                CampaignError::invalid(
                    "mailbox_ids",
                    "Pause the campaign before you change its mailboxes.",
                )
            }
            other => CampaignError::Db(other),
        })
    }

    /// Run a pre-flight and record it.
    ///
    /// Gathering and evaluating are separate: the gather is one read
    /// transaction so no two checks see different worlds, and the evaluation is
    /// pure so every finding is testable without a database.
    pub async fn run_clearance(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        trigger: &str,
        inputs: &ClearanceInputs,
    ) -> Result<(campaign_repo::ClearanceRunRow, ClearanceOutcome)> {
        let now = self.now();
        let outcome = evaluate_clearance(inputs, now);

        let binding = clearance_binding(inputs);
        let workspace = tenant.workspace_id;
        let pool: Vec<_> = inputs
            .mailboxes
            .iter()
            .map(|m| (m.id, m.exclusion()))
            .collect();
        let revision = inputs.campaign.row_version;
        let audience_revision = inputs.campaign.audience_revision;
        let trigger = trigger.to_owned();
        let checks = outcome.checks.clone();
        let tally = outcome.tally;
        let status = outcome.status;
        let expires = now.checked_add_signed(Duration::hours(tunables::CLEARANCE_TTL_HOURS));

        let run = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let binding = binding.clone();
            let trigger = trigger.clone();
            let checks = checks.clone();
            let pool = pool.clone();
            Box::pin(async move {
                let current = campaign_repo::lock(conn, workspace, id).await?;
                let attached = campaign_repo::list_mailboxes(conn, workspace, id).await?;
                let senders: Vec<_> = attached
                    .iter()
                    .filter(|m| m.enabled)
                    .map(|m| m.mailbox_id)
                    .collect();
                let policy = campaign_repo::require_policy(conn, workspace, id).await?;
                if current.row_version != revision
                    || current.audience_revision != audience_revision
                    || current
                        .live_sequence_version_id
                        .or(current.draft_sequence_version_id)
                        != Some(binding.sequence_version_id)
                    || policy.revision != binding.policy_revision
                    || mailbox_set_hash(&senders) != binding.mailbox_set_hash
                {
                    return Err(DbError::Conflict {
                        constraint: "clearance_inputs_changed".to_owned(),
                    });
                }
                // The planner reads this verdict from the same transaction as the clearance.
                for (mailbox, reason) in pool {
                    campaign_repo::set_mailbox_eligibility(
                        conn,
                        workspace,
                        id,
                        mailbox,
                        reason.is_none(),
                        reason,
                        now,
                    )
                    .await?;
                }
                campaign_repo::invalidate_clearances(conn, workspace, id, "superseded", now)
                    .await?;
                let run_id = campaign_repo::open_clearance_run(
                    conn, workspace, id, &trigger, &binding, actor,
                )
                .await?;
                for check in &checks {
                    let record = campaign_repo::NewClearanceCheck::from(check);
                    campaign_repo::record_clearance_check(conn, workspace, run_id, &record).await?;
                }
                let run = campaign_repo::finish_clearance_run(
                    conn, workspace, run_id, status, tally, now, expires,
                )
                .await?;
                campaign_repo::set_active_clearance(conn, workspace, id, Some(run_id)).await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "cleared",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Pre-flight completed"),
                    &serde_json::json!({
                        "status": status,
                        "blocking": tally.blocking,
                        "warning": tally.warning,
                    }),
                )
                .await?;
                Ok(run)
            })
        })
        .await
        .map_err(map_activation_error)?;

        Ok((run, outcome))
    }

    /// Launch. The verified takeoff.
    ///
    /// Refuses unless a live clearance exists, has no blockers, and its hash is
    /// the one the caller read. A mismatched hash is not a race to paper over:
    /// something changed between the pre-flight the operator looked at and the
    /// button they pressed, and launching anyway would send against a state
    /// nobody checked.
    pub async fn activate(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        presented_hash: Option<&[u8]>,
    ) -> Result<campaign_repo::CampaignRow> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let presented = presented_hash.map(<[u8]>::to_vec);
        let public_https = self.ctx.config().public_url.scheme() == "https";

        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let presented = presented.clone();
            Box::pin(async move {
                let campaign = campaign_repo::lock(conn, workspace, id).await?;
                let status = campaign
                    .status()
                    .unwrap_or(campaign_repo::CampaignStatus::Draft);
                if status.is_terminal() {
                    return Err(DbError::Check {
                        constraint: "campaign_completed_is_terminal".to_owned(),
                    });
                }
                let run = verify_launch(conn, workspace, &campaign, now, public_https).await?;
                if let Some(expected) = presented
                    && expected != run.clearance_hash
                {
                    return Err(DbError::Conflict {
                        constraint: "clearance_run_live_idx".to_owned(),
                    });
                }
                let row = campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Active,
                    None,
                    now,
                )
                .await?;
                let state = if row.starts_at.is_some_and(|at| at > now) {
                    campaign_repo::ActivityState::Scheduled
                } else {
                    campaign_repo::ActivityState::Sending
                };
                campaign_repo::set_activity_state(conn, workspace, id, state, now).await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "launched",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign launched"),
                    &serde_json::json!({ "clearance_run_id": run.id.to_string() }),
                )
                .await?;
                campaign_repo::require(conn, workspace, id).await
            })
        })
        .await
        .map_err(map_activation_error)?;

        self.publish_notice(workspace, "campaign.launched", id, now);
        Ok(row)
    }

    /// Pause. In-flight work finishes; nothing new is placed.
    ///
    /// `mode = "new_leads_only"` keeps already-enrolled leads walking their
    /// sequence and only stops new entrants — which is what an operator who
    /// wants to stop a runaway refill actually means.
    pub async fn pause(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        mode: &str,
        reason: Option<&str>,
    ) -> Result<PauseReport> {
        if !matches!(mode, "all" | "new_leads_only") {
            return Err(CampaignError::invalid("pause_mode", "unknown pause mode"));
        }
        let workspace = tenant.workspace_id;
        let now = self.now();
        let mode = mode.to_owned();
        let reason = reason.map(str::to_owned);

        let report = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let mode = mode.clone();
            let reason = reason.clone();
            Box::pin(async move {
                let campaign = campaign_repo::lock(conn, workspace, id).await?;
                let status = campaign
                    .status()
                    .unwrap_or(campaign_repo::CampaignStatus::Draft);
                if !matches!(status, campaign_repo::CampaignStatus::Active) {
                    return Err(DbError::Check {
                        constraint: "campaign_pause_requires_active".to_owned(),
                    });
                }
                campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Paused,
                    None,
                    now,
                )
                .await?;
                campaign_repo::set_pause_details(conn, workspace, id, &mode, reason.as_deref())
                    .await?;

                // Planning already advanced each lead's step. A canceled row
                // would lose that step on resume because its key is unique.
                let withdrawn = if mode == "all" {
                    hold_pending_sends(conn, workspace, id).await?
                } else {
                    0
                };
                let in_flight = send_repo::has_in_flight(conn, workspace, id).await?;
                campaign_repo::set_activity_state(
                    conn,
                    workspace,
                    id,
                    if in_flight {
                        campaign_repo::ActivityState::WindingDown
                    } else {
                        campaign_repo::ActivityState::Stopped
                    },
                    now,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "paused",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign paused"),
                    &serde_json::json!({
                        "mode": mode,
                        "withdrawn": withdrawn,
                        "in_flight": in_flight,
                    }),
                )
                .await?;
                Ok(PauseReport {
                    withdrawn_sends: withdrawn,
                    in_flight_remaining: in_flight,
                })
            })
        })
        .await
        .map_err(map_transition_error("active", "paused"))?;

        self.publish_notice(workspace, "campaign.paused", id, now);
        Ok(report)
    }

    /// Resume a paused campaign.
    pub async fn resume(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
    ) -> Result<campaign_repo::CampaignRow> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let public_https = self.ctx.config().public_url.scheme() == "https";
        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                let campaign = campaign_repo::lock(conn, workspace, id).await?;
                let status = campaign
                    .status()
                    .unwrap_or(campaign_repo::CampaignStatus::Draft);
                if !matches!(status, campaign_repo::CampaignStatus::Paused) {
                    return Err(DbError::Check {
                        constraint: "campaign_resume_requires_paused".to_owned(),
                    });
                }
                verify_launch(conn, workspace, &campaign, now, public_https).await?;
                let row = campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Active,
                    None,
                    now,
                )
                .await?;
                let state = if row.starts_at.is_some_and(|at| at > now) {
                    campaign_repo::ActivityState::Scheduled
                } else {
                    campaign_repo::ActivityState::Sending
                };
                campaign_repo::set_activity_state(conn, workspace, id, state, now).await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "resumed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign resumed"),
                    &serde_json::json!({ "resume_policy": campaign.resume_policy }),
                )
                .await?;
                campaign_repo::require(conn, workspace, id).await
            })
        })
        .await
        .map_err(|error| match &error {
            DbError::Check { constraint } if constraint.starts_with("campaign_") => {
                CampaignError::InvalidTransition {
                    from: "paused",
                    verb: "resumed",
                }
            }
            _ => map_activation_error(error),
        })?;
        self.publish_notice(workspace, "campaign.resumed", id, now);
        Ok(row)
    }

    /// Throttle: the campaign wants to send and a limit is holding it.
    ///
    /// A display state, not a status. The campaign stays `active` — a throttled
    /// campaign is one that will send again as soon as its ceiling refreshes,
    /// and demoting it to `paused` would require an operator to press resume
    /// for something the system did on its own.
    pub async fn mark_throttled(
        &self,
        tenant: &Tenant,
        id: CampaignId,
        throttled: bool,
    ) -> Result<()> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        campaign_repo::set_activity_state(
            &mut conn,
            tenant.workspace_id,
            id,
            if throttled {
                campaign_repo::ActivityState::Throttled
            } else {
                campaign_repo::ActivityState::Sending
            },
            self.now(),
        )
        .await?;
        Ok(())
    }

    /// Stop. Optionally hard: `finish_in_flight = false` also withdraws
    /// everything that has not yet been claimed and does not wait.
    pub async fn stop(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        finish_in_flight: bool,
    ) -> Result<PauseReport> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let report = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                campaign_repo::lock(conn, workspace, id).await?;
                campaign_repo::request_stop(conn, workspace, id, finish_in_flight, now).await?;
                campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Paused,
                    None,
                    now,
                )
                .await?;
                let withdrawn =
                    send_repo::cancel_pending_for_campaign(conn, workspace, id, now, actor).await?;
                let in_flight = send_repo::has_in_flight(conn, workspace, id).await?;
                campaign_repo::set_activity_state(
                    conn,
                    workspace,
                    id,
                    if in_flight {
                        campaign_repo::ActivityState::WindingDown
                    } else {
                        campaign_repo::ActivityState::Stopped
                    },
                    now,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "stopped",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign stopped"),
                    &serde_json::json!({
                        "finish_in_flight": finish_in_flight,
                        "withdrawn": withdrawn,
                    }),
                )
                .await?;
                Ok(PauseReport {
                    withdrawn_sends: withdrawn,
                    in_flight_remaining: in_flight,
                })
            })
        })
        .await?;
        self.publish_notice(workspace, "campaign.stopped", id, now);
        Ok(report)
    }

    /// Mark a campaign completed. Terminal.
    pub async fn complete(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
    ) -> Result<campaign_repo::CampaignRow> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                campaign_repo::lock(conn, workspace, id).await?;
                let row = campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Completed,
                    None,
                    now,
                )
                .await?;
                campaign_repo::set_activity_state(
                    conn,
                    workspace,
                    id,
                    campaign_repo::ActivityState::Finished,
                    now,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "completed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Campaign completed"),
                    &serde_json::json!({}),
                )
                .await?;
                Ok(row)
            })
        })
        .await?;
        self.publish_notice(workspace, "campaign.completed", id, now);
        Ok(row)
    }

    /// Block a campaign. The system's own stop, and the only status that
    /// requires a reason.
    pub async fn block(
        &self,
        tenant: &Tenant,
        id: CampaignId,
        reason: &str,
    ) -> Result<campaign_repo::CampaignRow> {
        if reason.trim().is_empty() {
            return Err(CampaignError::invalid(
                "status_reason",
                "a blocked campaign must name why",
            ));
        }
        let workspace = tenant.workspace_id;
        let now = self.now();
        let reason = reason.to_owned();
        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let reason = reason.clone();
            Box::pin(async move {
                campaign_repo::lock(conn, workspace, id).await?;
                let row = campaign_repo::set_status(
                    conn,
                    workspace,
                    id,
                    campaign_repo::CampaignStatus::Blocked,
                    Some(&reason),
                    now,
                )
                .await?;
                send_repo::cancel_pending_for_campaign(conn, workspace, id, now, None).await?;
                campaign_repo::set_activity_state(
                    conn,
                    workspace,
                    id,
                    campaign_repo::ActivityState::Stopped,
                    now,
                )
                .await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "blocked",
                    "system",
                    None,
                    Some("Campaign blocked by the system"),
                    &serde_json::json!({ "reason": reason }),
                )
                .await?;
                Ok(row)
            })
        })
        .await?;
        self.publish_notice(workspace, "campaign.blocked", id, now);
        Ok(row)
    }

    /// Duplicate a campaign: its policy, its schedule, its ESP rules, its
    /// mailbox set and its live sequence, as a fresh draft.
    ///
    /// The audience is **not** copied. A duplicate that silently inherited
    /// forty thousand leads is one launch button away from mailing all of them
    /// twice.
    #[allow(
        clippy::too_many_lines,
        reason = "a duplicate is one transaction that copies eight related tables; splitting it would let a half-copied campaign exist"
    )]
    pub async fn duplicate(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        source: CampaignId,
        new_name: &str,
    ) -> Result<campaign_repo::CampaignRow> {
        validate_name(new_name)?;
        let workspace = tenant.workspace_id;
        let now = self.now();
        let new_id = CampaignId::new();
        let name = new_name.trim().to_owned();
        let salt = mint_salt();

        let row = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let name = name.clone();
            let salt = salt.clone();
            Box::pin(async move {
                let original = campaign_repo::require(conn, workspace, source).await?;
                let original_policy =
                    campaign_repo::require_policy(conn, workspace, source).await?;

                let copy = campaign_repo::insert(
                    conn,
                    workspace,
                    &campaign_repo::NewCampaign {
                        id: new_id,
                        name: name.clone(),
                        owner_user_id: original.owner_user_id.or(actor),
                        created_by_user_id: actor,
                        // A duplicate never inherits a start time. Copying
                        // `at_time` would schedule a launch the operator did
                        // not ask for.
                        start_mode: "manual".to_owned(),
                        starts_at: None,
                        end_mode: original.end_mode.clone(),
                        ends_at: original.ends_at,
                        end_after_sends: original.end_after_sends,
                        selection_mode: original.selection_mode.clone(),
                        mailbox_tag_filter: original.mailbox_tag_filter.clone(),
                    },
                )
                .await?;

                let mut values = tp_db::repo::campaign::PolicyValues::from(&original_policy);
                values.variant_assignment_salt = salt.clone();
                campaign_repo::upsert_policy(conn, workspace, copy.id, &values, None, actor)
                    .await?;

                for mailbox in campaign_repo::list_mailboxes(conn, workspace, source).await? {
                    if mailbox.enabled {
                        campaign_repo::attach_mailbox(
                            conn,
                            workspace,
                            copy.id,
                            mailbox.mailbox_id,
                            &mailbox.added_by,
                            mailbox.weight,
                        )
                        .await?;
                    }
                }

                let mut windows = campaign_repo::list_schedules(conn, workspace, source).await?;
                for window in &mut windows {
                    window.id = tp_domain::ids::CampaignScheduleId::new();
                    window.campaign_id = copy.id;
                }
                campaign_repo::replace_schedules(conn, workspace, copy.id, &windows).await?;

                let rules = campaign_repo::list_esp_rules(conn, workspace, source).await?;
                campaign_repo::replace_esp_rules(conn, workspace, copy.id, &rules).await?;

                // The sequence: copy the live version if there is one, else the
                // draft, into a fresh draft on the copy.
                let source_version = original
                    .live_sequence_version_id
                    .or(original.draft_sequence_version_id);
                let draft =
                    sequence_repo::open_draft(conn, workspace, copy.id, None, actor).await?;
                let main = TrackId::new();
                sequence_repo::insert_track(
                    conn,
                    workspace,
                    &sequence_repo::SequenceTrackRow {
                        id: main,
                        sequence_version_id: draft.id,
                        kind: "main".to_owned(),
                        name: "Main".to_owned(),
                        parent_track_id: None,
                        depth: 0,
                        position: 1,
                        on_complete: "terminate".to_owned(),
                        subsequence_id: None,
                    },
                )
                .await?;
                if let Some(version) = source_version {
                    copy_main_track(conn, workspace, version, draft.id, main, actor).await?;
                }
                campaign_repo::set_sequence_versions(
                    conn,
                    workspace,
                    copy.id,
                    Some(Some(draft.id)),
                    None,
                )
                .await?;

                campaign_repo::record_event(
                    conn,
                    workspace,
                    copy.id,
                    "duplicated",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Duplicated from another campaign"),
                    &serde_json::json!({ "source_campaign_id": source.to_string() }),
                )
                .await?;
                Ok(copy)
            })
        })
        .await
        .map_err(map_name_conflict)?;

        self.publish_notice(workspace, "campaign.created", row.id, now);
        Ok(row)
    }

    /// Archive or unarchive.
    pub async fn set_archived(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        archived: bool,
    ) -> Result<()> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                campaign_repo::set_archived(conn, workspace, id, archived, now).await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    if archived { "archived" } else { "unarchived" },
                    actor.map_or("system", |_| "user"),
                    actor,
                    None,
                    &serde_json::json!({}),
                )
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Soft-delete a campaign and withdraw everything it has not yet sent.
    pub async fn delete(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
    ) -> Result<()> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            Box::pin(async move {
                campaign_repo::lock(conn, workspace, id).await?;
                send_repo::cancel_pending_for_campaign(conn, workspace, id, now, actor).await?;
                campaign_repo::soft_delete(conn, workspace, id, now).await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    // ── audience ────────────────────────────────────────────────────────────

    /// The published sequence a newly enrolled lead starts on.
    ///
    /// A campaign with no published version falls back to its open draft: an
    /// operator building an audience before pressing publish is normal, and
    /// `publish_version` promotes the draft row in place, so the id a lead
    /// entered on stays the id it walks. What is refused is a campaign with no
    /// sequence at all, because `campaign_lead.entered_sequence_version_id` and
    /// `current_track_id` are what the tick reads to find the next step.
    pub async fn entry_point(
        &self,
        tenant: &Tenant,
        campaign: &campaign_repo::CampaignRow,
    ) -> Result<EntryPoint> {
        let version = campaign
            .live_sequence_version_id
            .or(campaign.draft_sequence_version_id)
            .ok_or_else(|| {
                CampaignError::invalid("sequence", "this campaign has no sequence to enrol into")
            })?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let track = sequence_repo::main_track(&mut conn, tenant.workspace_id, version)
            .await?
            .ok_or_else(|| {
                CampaignError::invalid("sequence", "this campaign's sequence has no main track")
            })?;
        let first_step = sequence_repo::list_track_steps(&mut conn, tenant.workspace_id, track.id)
            .await?
            .into_iter()
            .find(|step| step.enabled && step.is_email())
            .map(|step| step.id);
        Ok(EntryPoint {
            version,
            track: track.id,
            first_step,
        })
    }

    /// **The pre-flight gate on enrolment.** Never bypassed.
    ///
    /// Launch already presents a clearance hash, but a clearance is not a
    /// one-off: `invalidate_clearances` fires on a policy change, a sequence
    /// publish and a mailbox-set change, and `expires_at` retires it after
    /// [`tunables::CLEARANCE_TTL_HOURS`]. So a campaign that was cleared on
    /// Monday and had its last verified mailbox removed on Tuesday is *running*
    /// and *not cleared*, and adding forty thousand leads to it on Wednesday is
    /// exactly the thing this refuses.
    ///
    /// A `draft` or `paused` campaign is allowed through: enrolling there is
    /// building an audience, not enrolling into sending. Nothing plans for a
    /// campaign whose status does not
    /// [`admits_new_sends`](campaign_repo::CampaignStatus::admits_new_sends),
    /// so those leads sit at `pending` until a launch that *does* run the
    /// pre-flight.
    async fn require_clearance_to_enrol(
        &self,
        tenant: &Tenant,
        campaign: &campaign_repo::CampaignRow,
    ) -> Result<()> {
        let status = campaign
            .status()
            .unwrap_or(campaign_repo::CampaignStatus::Draft);
        match status {
            campaign_repo::CampaignStatus::Completed | campaign_repo::CampaignStatus::Blocked => {
                return Err(CampaignError::InvalidTransition {
                    from: status.as_str(),
                    verb: "given new leads",
                });
            }
            campaign_repo::CampaignStatus::Draft | campaign_repo::CampaignStatus::Paused => {
                return Ok(());
            }
            campaign_repo::CampaignStatus::Active => {}
        }

        let now = self.now();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let Some(run) =
            campaign_repo::latest_clearance_run(&mut conn, tenant.workspace_id, campaign.id)
                .await?
        else {
            return Err(CampaignError::NotCleared {
                clearance_run_id: ClearanceId::from_uuid(uuid::Uuid::nil()),
                blockers: vec!["clearance_missing".to_owned()],
            });
        };
        if !run.is_cleared() {
            let blockers =
                campaign_repo::list_clearance_checks(&mut conn, tenant.workspace_id, run.id)
                    .await?
                    .into_iter()
                    .filter(|check| check.severity == "blocking" && check.outcome != "pass")
                    .map(|check| check.code)
                    .collect();
            return Err(CampaignError::NotCleared {
                clearance_run_id: run.id,
                blockers,
            });
        }
        if run.expires_at.is_some_and(|at| at <= now) {
            return Err(CampaignError::ClearanceStale);
        }
        Ok(())
    }

    /// Turn a selection into the set of lead ids it names.
    ///
    /// The union is a `BTreeSet`, so a lead named by id *and* matched by a
    /// segment is one lead. Bounded by [`MAX_ENROLMENT_BATCH`]; the caller is
    /// told when the bound bit rather than being given a quiet partial result.
    async fn resolve_selection(
        &self,
        tenant: &Tenant,
        selection: &AudienceSelection,
    ) -> Result<(Vec<LeadId>, bool)> {
        let workspace = tenant.workspace_id;
        let mut wanted: BTreeSet<LeadId> = selection.lead_ids.iter().copied().collect();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;

        for list in &selection.list_ids {
            let query = lead_repo::LeadQuery {
                list_id: Some(*list),
                suppressed: Some(false),
                limit: MAX_ENROLMENT_BATCH,
                ..lead_repo::LeadQuery::default()
            };
            for id in
                lead_repo::ids_for_action(&mut conn, workspace, &query, None, MAX_ENROLMENT_BATCH)
                    .await?
            {
                wanted.insert(id);
            }
        }

        if let Some(segment) = selection.segment_id {
            let row = segment_repo::find(&mut conn, workspace, segment)
                .await?
                .ok_or(CampaignError::NotFound)?;
            let node: segment_repo::FilterNode = serde_json::from_value(row.filter)
                .map_err(|_| CampaignError::invalid("segment_id", "that segment does not parse"))?;
            let compiled = segment_repo::compile(&node).map_err(|error| {
                CampaignError::invalid(
                    "segment_id",
                    format!("that segment does not compile: {error}"),
                )
            })?;
            let query = lead_repo::LeadQuery {
                filter: Some(compiled),
                suppressed: Some(false),
                limit: MAX_ENROLMENT_BATCH,
                ..lead_repo::LeadQuery::default()
            };
            for id in
                lead_repo::ids_for_action(&mut conn, workspace, &query, None, MAX_ENROLMENT_BATCH)
                    .await?
            {
                wanted.insert(id);
            }
        }

        let ceiling = usize::try_from(MAX_ENROLMENT_BATCH).unwrap_or(usize::MAX);
        let truncated = wanted.len() > ceiling;
        Ok((wanted.into_iter().take(ceiling).collect(), truncated))
    }

    /// **Enrol leads into a campaign.** The step that makes a lead reachable.
    ///
    /// Four gates, in this order, and none of them is optional:
    ///
    /// 1. the campaign exists and is not terminal;
    /// 2. [`require_clearance_to_enrol`](Self::require_clearance_to_enrol) —
    ///    a *running* campaign whose pre-flight has been invalidated takes no
    ///    new leads;
    /// 3. suppression, over the whole resolved set in one round trip. The tick
    ///    checks again before it plans and the send handler checks again before
    ///    the socket, because a person who unsubscribes between two of those
    ///    points must not receive the message (design-backend F-238);
    /// 4. `campaign_lead_key`, the unique index on `(campaign_id, lead_id)`.
    ///    That is where "enrolling twice must not double-schedule" is actually
    ///    enforced — [`send_repo::enrol_lead`] answers `Ok(None)` for a lead
    ///    that is already in, so a retried request, a double-clicked button and
    ///    two workers racing all produce one enrolment. The count comes back as
    ///    `already_enrolled` rather than as an error, because a caller asking
    ///    for a state that already holds has got what it asked for.
    #[allow(
        clippy::too_many_lines,
        reason = "the four gates are one ordered list and the order is the specification; a lead that skipped one because a helper ran them in a different order is the defect this shape prevents"
    )]
    pub async fn enrol_audience(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        added_via: &str,
        id: CampaignId,
        selection: &AudienceSelection,
    ) -> Result<EnrolReport> {
        if !ADDED_VIA.contains(&added_via) {
            return Err(CampaignError::invalid(
                "added_via",
                "that is not a way a lead can enter a campaign",
            ));
        }
        let campaign = self.get(tenant, id).await?;
        self.require_clearance_to_enrol(tenant, &campaign).await?;
        let entry = self.entry_point(tenant, &campaign).await?;

        let (wanted, truncated) = self.resolve_selection(tenant, selection).await?;
        let mut report = EnrolReport {
            matched: wanted.len(),
            truncated,
            ..EnrolReport::default()
        };
        if wanted.is_empty() {
            // Nothing matched, so nothing changed. Bumping `audience_revision`
            // here would invalidate every cached audience read for a call that
            // wrote no row.
            report.audience_revision = campaign.audience_revision;
            return Ok(report);
        }

        // Only leads that still exist here and still have an address.
        let workspace = tenant.workspace_id;
        let uuids: Vec<uuid::Uuid> = wanted.iter().map(LeadId::as_uuid).collect();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let rows = sqlx::query_as::<_, (LeadId, Option<String>, Option<String>)>(
            "select id, email, company_domain from lead \
              where workspace_id = $1 and id = any($2) \
                and deleted_at is null and merged_into_lead_id is null",
        )
        .bind(workspace.as_uuid())
        .bind(&uuids)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?;
        drop(conn);

        report.unknown = wanted.len().saturating_sub(rows.len());

        let mut subjects: Vec<Subject> = Vec::with_capacity(rows.len());
        let mut addressable: Vec<LeadId> = Vec::with_capacity(rows.len());
        for (lead, email, company) in &rows {
            match email.as_deref().filter(|value| !value.trim().is_empty()) {
                Some(address) => {
                    subjects.push(Subject::lead(*lead, address, company.clone()));
                    addressable.push(*lead);
                }
                // No address is not a suppression and not a missing lead; it is
                // a lead nothing can be sent to, and saying so is the whole
                // difference between this and a silent drop.
                None => report.excluded = report.excluded.saturating_add(1),
            }
        }

        let hits = SuppressionService::new(self.ctx.clone())
            .guard(&tenant.scope, workspace, &subjects, Some(id))
            .await
            .map_err(map_suppression_error)?;
        let blocked: BTreeSet<String> = hits.iter().map(|hit| hit.key.clone()).collect();

        let mut admit: Vec<LeadId> = Vec::with_capacity(addressable.len());
        let mut refuse: Vec<LeadId> = Vec::new();
        for lead in addressable {
            if blocked.contains(&lead.as_uuid().to_string()) {
                refuse.push(lead);
            } else {
                admit.push(lead);
            }
        }
        report.suppressed = refuse.len();

        // When the first send would be. `next_send_at` is a hint the tick reads,
        // not an authority: the tick re-derives the window before it plans, so a
        // schedule edited between enrolment and the tick is honoured.
        let schedule = self.schedule(tenant, id).await?;
        let now = self.now();
        let base = campaign.starts_at.map_or(now, |at| at.max(now));
        let first_due = schedule.next_open(base).unwrap_or(base);

        let added_via = added_via.to_owned();
        let version = entry.version;
        let track = entry.track;
        let first_step = entry.first_step;
        let admit_ids = admit.clone();
        let refuse_ids = refuse.clone();

        let (enrolled, already, revision) =
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let added_via = added_via.clone();
                let admit_ids = admit_ids.clone();
                let refuse_ids = refuse_ids.clone();
                Box::pin(async move {
                    let mut enrolled = 0_usize;
                    let mut already = 0_usize;
                    for lead in &admit_ids {
                        let row = send_repo::enrol_lead(
                            conn,
                            workspace,
                            id,
                            *lead,
                            version,
                            track,
                            &added_via,
                            actor,
                            Some(first_due),
                        )
                        .await?;
                        if row.is_some() {
                            enrolled = enrolled.saturating_add(1);
                        } else {
                            already = already.saturating_add(1);
                        }
                    }
                    // The refusal is recorded against the first email step so it
                    // lands in the same `excluded` bucket `GET /audience` reads.
                    if let Some(step) = first_step {
                        for lead in &refuse_ids {
                            campaign_repo::record_admission(
                                conn,
                                workspace,
                                id,
                                &campaign_repo::NewAdmission {
                                    lead_id: *lead,
                                    sequence_step_id: step,
                                    sequence_version_id: version,
                                    clearance_run_id: None,
                                    decision: "excluded".to_owned(),
                                    reason: "suppressed".to_owned(),
                                    missing_variables: Vec::new(),
                                    detail: serde_json::json!({ "gate": "enrolment" }),
                                },
                                now,
                            )
                            .await?;
                        }
                    }
                    let revision =
                        campaign_repo::bump_audience_revision(conn, workspace, id).await?;
                    campaign_repo::record_event(
                        conn,
                        workspace,
                        id,
                        "audience_changed",
                        actor.map_or("system", |_| "user"),
                        actor,
                        Some("Leads added to the audience"),
                        &serde_json::json!({
                            "enrolled": enrolled,
                            "already_enrolled": already,
                            "suppressed": refuse_ids.len(),
                        }),
                    )
                    .await?;
                    Ok((enrolled, already, revision))
                })
            })
            .await?;

        report.enrolled = enrolled;
        report.already_enrolled = already;
        report.audience_revision = revision;
        Ok(report)
    }

    /// **Remove leads from a campaign's audience.**
    ///
    /// Two writes per lead, and the order is the safety argument. The enrolment
    /// row is moved to `stopped` first, so no tick can plan a further step for
    /// it; then [`send_repo::cancel_pending_for_lead`] withdraws everything that
    /// has not entered execution. What it deliberately does **not** touch is a
    /// `claimed` or `sending` row: those may already have bytes on the wire, and
    /// marking them withdrawn would report a message as never sent that the
    /// recipient is about to read. `in_flight_remaining` says when that is still
    /// true.
    pub async fn remove_from_audience(
        &self,
        tenant: &Tenant,
        actor: Option<UserId>,
        id: CampaignId,
        leads: &[LeadId],
    ) -> Result<RemovalReport> {
        let campaign = self.get(tenant, id).await?;
        let workspace = tenant.workspace_id;
        let now = self.now();
        let leads: Vec<LeadId> = leads
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if leads.is_empty() {
            return Ok(RemovalReport {
                audience_revision: campaign.audience_revision,
                ..RemovalReport::default()
            });
        }

        let report = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let leads = leads.clone();
            Box::pin(async move {
                let mut removed = 0_usize;
                let mut absent = 0_usize;
                let mut cancelled = 0_u64;
                for lead in &leads {
                    let stopped = send_repo::terminate_lead(
                        conn,
                        workspace,
                        id,
                        *lead,
                        "stopped",
                        Some(REMOVED_DROP_REASON),
                        now,
                    )
                    .await?;
                    if stopped {
                        removed = removed.saturating_add(1);
                    } else {
                        absent = absent.saturating_add(1);
                    }
                    cancelled = cancelled.saturating_add(
                        send_repo::cancel_pending_for_lead(
                            conn,
                            workspace,
                            id,
                            *lead,
                            REMOVED_SKIP_REASON,
                        )
                        .await?,
                    );
                }
                let revision = campaign_repo::bump_audience_revision(conn, workspace, id).await?;
                campaign_repo::record_event(
                    conn,
                    workspace,
                    id,
                    "audience_changed",
                    actor.map_or("system", |_| "user"),
                    actor,
                    Some("Leads removed from the audience"),
                    &serde_json::json!({ "removed": removed, "cancelled_sends": cancelled }),
                )
                .await?;
                let in_flight = send_repo::has_in_flight(conn, workspace, id).await?;
                Ok(RemovalReport {
                    removed,
                    not_enrolled: absent,
                    cancelled_sends: cancelled,
                    in_flight_remaining: in_flight,
                    audience_revision: revision,
                })
            })
        })
        .await?;

        Ok(report)
    }

    /// Tell every subscriber something happened. Never carries content.
    fn publish_notice(
        &self,
        workspace: WorkspaceId,
        kind: &str,
        subject: CampaignId,
        _at: DateTime<Utc>,
    ) {
        self.ctx.bus().publish(crate::events::EventNotice::new(
            workspace.as_uuid(),
            kind,
            subject.as_uuid(),
        ));
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Audience types
// ═════════════════════════════════════════════════════════════════════════════

/// The ways `campaign_lead.added_via` permits a lead to arrive, verbatim from
/// `0113_campaign_lead_task.sql`.
pub const ADDED_VIA: &[&str] = &[
    "manual",
    "import",
    "segment_subscription",
    "evergreen_refill",
    "api",
    "automation",
    "subsequence",
];

/// The hard ceiling on one enrolment call.
///
/// Not a paging window: a request naming more than this is answered with what
/// was enrolled *and* `truncated = true`, so a client that meant to add sixty
/// thousand leads learns it added five thousand rather than discovering the
/// other fifty-five in a month's reporting.
pub const MAX_ENROLMENT_BATCH: i64 = 5_000;

/// The `drop_reason` an operator-removed lead is stopped with.
///
/// `0090_lead_extensions_lookup.sql` seeds the catalogue and `campaign_lead`'s
/// `stop_reason_code` is a foreign key into it, so this is one of the seeded
/// codes and not a string this module invented.
pub const REMOVED_DROP_REASON: &str = "CANCELLED";

/// The `skip_reason` written onto a removed lead's pending sends.
///
/// `scheduled_send.skip_reason`'s check constraint has no `removed_from_campaign`
/// member, and adding one is a migration this module does not own. `lead_deleted`
/// is the closest true statement in the closed catalogue — this person is no
/// longer a recipient of this campaign — and picking a code that exists beats
/// writing one the database would refuse.
pub const REMOVED_SKIP_REASON: send_repo::SkipReason = send_repo::SkipReason::LeadDeleted;

/// Who to enrol.
///
/// The three selectors compose and the union is de-duplicated, so a lead named
/// by id *and* matched by the segment is enrolled once.
#[derive(Debug, Clone, Default)]
pub struct AudienceSelection {
    /// Explicit lead ids.
    pub lead_ids: Vec<LeadId>,
    /// Every unsuppressed live lead on these lists.
    pub list_ids: Vec<LeadListId>,
    /// Every unsuppressed live lead matching a saved segment.
    pub segment_id: Option<SegmentId>,
}

impl AudienceSelection {
    /// Does this select anything at all?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lead_ids.is_empty() && self.list_ids.is_empty() && self.segment_id.is_none()
    }
}

/// Where a newly enrolled lead starts walking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryPoint {
    /// The sequence version the lead enters on and keeps.
    pub version: SequenceVersionId,
    /// The main spine.
    pub track: TrackId,
    /// The first enabled email step, when the sequence has one.
    pub first_step: Option<SequenceStepId>,
}

/// What one enrolment call did. Every lead named is accounted for in exactly
/// one of these counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct EnrolReport {
    /// Distinct leads the selection resolved to.
    pub matched: usize,
    /// New `campaign_lead` rows.
    pub enrolled: usize,
    /// Leads `campaign_lead_key` says were already in. Not an error.
    pub already_enrolled: usize,
    /// Leads the suppression gate refused.
    pub suppressed: usize,
    /// Leads with no address to send to.
    pub excluded: usize,
    /// Ids that name no live lead in this workspace.
    pub unknown: usize,
    /// Whether [`MAX_ENROLMENT_BATCH`] bit.
    pub truncated: bool,
    /// `campaign.audience_revision` after the change.
    pub audience_revision: i64,
}

/// What one removal call did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RemovalReport {
    /// Enrolments moved to `stopped`.
    pub removed: usize,
    /// Ids that were not enrolled, or were already terminal.
    pub not_enrolled: usize,
    /// Pending sends withdrawn.
    pub cancelled_sends: u64,
    /// Whether anything for this campaign is still on the wire. While this is
    /// true those messages **will** arrive, removal or not.
    pub in_flight_remaining: bool,
    /// `campaign.audience_revision` after the change.
    pub audience_revision: i64,
}

/// A suppression failure, in this module's vocabulary.
pub(crate) fn map_suppression_error(error: SuppressionError) -> CampaignError {
    match error {
        SuppressionError::Db(inner) => CampaignError::Db(inner),
        other => CampaignError::invalid("suppression", other.to_string()),
    }
}

/// What a pause or a stop actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PauseReport {
    /// Sends withdrawn because they had not entered execution.
    pub withdrawn_sends: u64,
    /// Whether anything is still on the wire. While this is true the campaign
    /// is winding down, not stopped.
    pub in_flight_remaining: bool,
}

// ═════════════════════════════════════════════════════════════════════════════
// Helpers
// ═════════════════════════════════════════════════════════════════════════════

/// Copy the main track's steps and variants from one version into another.
async fn copy_main_track(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    from_version: SequenceVersionId,
    to_version: SequenceVersionId,
    to_track: TrackId,
    actor: Option<UserId>,
) -> core::result::Result<(), DbError> {
    let Some(source_main) = sequence_repo::main_track(conn, workspace, from_version).await? else {
        return Ok(());
    };
    let steps = sequence_repo::list_track_steps(conn, workspace, source_main.id).await?;
    for step in &steps {
        let new_step = SequenceStepId::new();
        let mut copy = step.clone();
        copy.id = new_step;
        copy.sequence_version_id = to_version;
        copy.track_id = to_track;
        // A branch target points into the source version's track graph, which
        // the copy does not have. Copying the pointer would produce a step that
        // sends leads into another campaign's branch.
        copy.branch_true_track_id = None;
        copy.thread_under_step_id = None;
        sequence_repo::insert_step(conn, workspace, &copy).await?;

        for variant in sequence_repo::list_variants(conn, workspace, step.id).await? {
            let mut variant_copy = variant.clone();
            variant_copy.id = SequenceVariantId::new();
            variant_copy.sequence_step_id = new_step;
            // A fresh cohort marker: results from the original campaign are not
            // this campaign's results.
            variant_copy.content_hash = None;
            variant_copy.paused_at = None;
            variant_copy.paused_by_promotion = false;
            sequence_repo::insert_variant(conn, workspace, &variant_copy, actor).await?;
        }
    }
    Ok(())
}

/// Turn stored schedule rows into window arithmetic.
pub fn build_schedule(
    rows: &[campaign_repo::CampaignScheduleRow],
    holidays: Vec<NaiveDate>,
) -> Result<Schedule> {
    let mut windows = Vec::with_capacity(rows.len());
    for row in rows.iter().filter(|row| row.enabled) {
        let tz = parse_tz(&row.schedule_tz)?;
        let policy = DstPolicy::parse(&row.dst_policy).unwrap_or_default();
        let days: BTreeSet<u8> = row
            .days
            .iter()
            .filter_map(|day| u8::try_from(*day).ok())
            .filter(|day| (1..=7).contains(day))
            .collect();
        if days.is_empty() {
            continue;
        }
        windows.push(SendWindow {
            days,
            from_time: row.from_time,
            to_time: row.to_time,
            tz,
            dst_policy: policy,
        });
    }
    Ok(Schedule::new(windows, holidays.into_iter().collect()))
}

/// Parse an IANA zone, refusing anything this build does not know.
///
/// A zone this binary cannot resolve is a rejection, never a silent fallback to
/// UTC: sending at 09:00 UTC for an operator who wrote `Europe/Lisbon` is the
/// bug the whole module exists to prevent.
pub fn parse_tz(name: &str) -> Result<Tz> {
    name.parse::<Tz>()
        .map_err(|_| CampaignError::UnknownTimezone(name.to_owned()))
}

/// A fresh 32-character variant-assignment salt.
///
/// Inside `campaign_policy_salt_len`'s 16–128 window, from the OS random
/// source, minted exactly once per campaign.
fn mint_salt() -> String {
    use rand::Rng as _;
    let mut bytes = [0_u8; 16];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// The digest a clearance binds a policy revision to.
fn policy_hash(values: &tp_db::repo::campaign::PolicyValues) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"outhey/policy/v1\0");
    for flag in [
        values.stop_on_reply,
        values.stop_on_auto_reply,
        values.stop_company_on_reply,
        values.open_tracking,
        values.link_tracking,
        values.provider_matching,
        values.insert_unsubscribe_header,
        values.insert_unsubscribe_link,
        values.sender_identification_block,
        values.sticky_mailbox,
        values.bounce_shield,
        values.allow_risky_emails,
        values.same_thread_followups,
    ] {
        hasher.update([u8::from(flag)]);
    }
    for number in [
        values.daily_limit.unwrap_or(-1),
        values.per_domain_daily_limit.unwrap_or(-1),
        values.limit_per_company_per_day.unwrap_or(-1),
        values.time_gap_minutes,
        values.random_extra_minutes_max,
        values.mailbox_min_gap_seconds,
        values.mailbox_max_gap_seconds,
        values.ooo_defer_days,
    ] {
        hasher.update(number.to_be_bytes());
    }
    hasher.update(values.delivery_optimization.as_bytes());
    hasher.update(values.timezone_mode.as_bytes());
    hasher.update(values.fallback_tz.as_bytes());
    hasher.finalize().to_vec()
}

/// Names are 1–120 characters after trimming; the database enforces the same
/// bound, and rejecting here gives a field error instead of a check violation.
fn validate_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CampaignError::invalid("name", "a campaign needs a name"));
    }
    if trimmed.chars().count() > 120 {
        return Err(CampaignError::invalid(
            "name",
            "a campaign name is at most 120 characters",
        ));
    }
    Ok(())
}

/// The unique index on `(workspace_id, name_normalised)` is the one conflict
/// this surface has a specific error for.
fn map_name_conflict(error: DbError) -> CampaignError {
    match &error {
        DbError::Conflict { constraint } if constraint.contains("campaign_name") => {
            CampaignError::NameTaken
        }
        _ => CampaignError::Db(error),
    }
}

/// Turn the sentinel a lifecycle guard raises into a typed transition error.
fn map_transition_error(
    from: &'static str,
    verb: &'static str,
) -> impl Fn(DbError) -> CampaignError {
    move |error| match &error {
        DbError::Check { constraint } if constraint.starts_with("campaign_") => {
            CampaignError::InvalidTransition { from, verb }
        }
        _ => CampaignError::Db(error),
    }
}

/// Map the guards `activate` raises into the errors the API renders.
fn map_activation_error(error: DbError) -> CampaignError {
    match &error {
        DbError::NotFound { entity } if *entity == "clearance_run" => CampaignError::NotCleared {
            clearance_run_id: ClearanceId::from_uuid(uuid::Uuid::nil()),
            blockers: vec!["clearance_missing".to_owned()],
        },
        DbError::Check { constraint } if constraint.starts_with("clearance_") => {
            CampaignError::NotCleared {
                clearance_run_id: ClearanceId::from_uuid(uuid::Uuid::nil()),
                blockers: Vec::new(),
            }
        }
        DbError::Conflict { constraint } if constraint.starts_with("clearance_") => {
            CampaignError::ClearanceStale
        }
        DbError::Check { constraint } if constraint.starts_with("campaign_") => {
            CampaignError::InvalidTransition {
                from: "completed",
                verb: "launched",
            }
        }
        _ => CampaignError::Db(error),
    }
}

/// The variant draw as the sending path performs it, with the row it writes.
///
/// Lives here rather than in `sending` because the salt, the mode and the
/// candidate set are all campaign configuration; `sending` calls it.
#[must_use]
pub fn assignment_row(
    draw: &variants::Draw,
    step: SequenceStepId,
    lead: LeadId,
    salt: &str,
    assigned_at: DateTime<Utc>,
) -> sequence_repo::VariantAssignmentRow {
    sequence_repo::VariantAssignmentRow {
        id: VariantAssignmentId::new(),
        sequence_step_id: step,
        sequence_variant_id: draw.variant_id,
        lead_id: lead,
        variant_label: draw.label.clone(),
        method: draw.method.to_owned(),
        assignment_salt: salt.to_owned(),
        assignment_hash: draw.digest.clone(),
        bucket: i32::try_from(draw.bucket).unwrap_or(0),
        assigned_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono_tz::Tz;

    fn time(hour: u32, minute: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(hour, minute, 0).expect("valid time")
    }

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).expect("valid date")
    }

    fn instant(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    // ── DST: the gap ────────────────────────────────────────────────────────

    #[test]
    fn a_window_starting_inside_a_skipped_hour_opens_at_the_transition() {
        // America/New_York, 2026-03-08: 02:00 local never happens; the clock
        // goes 01:59:59 EST → 03:00:00 EDT. A window that nominally starts at
        // 02:00 has no start instant at all, and this is the case that breaks
        // schedulers.
        let tz: Tz = "America/New_York".parse().expect("known zone");
        let start = window::resolve_start(tz, date(2026, 3, 8), time(2, 0))
            .expect("the gap must resolve, not vanish");
        assert_eq!(
            start.to_rfc3339(),
            "2026-03-08T07:00:00+00:00",
            "03:00 EDT is 07:00 UTC — the first local minute that exists"
        );
    }

    #[test]
    fn a_window_wholly_inside_the_gap_still_produces_a_usable_interval() {
        let tz: Tz = "America/New_York".parse().expect("known zone");
        let window = SendWindow {
            days: (1..=7).collect(),
            from_time: time(2, 0),
            to_time: time(2, 30),
            tz,
            dst_policy: DstPolicy::ShiftForwardOnce,
        };
        // Both ends land after the jump, and the end resolves to 03:00 too, so
        // the interval collapses — which `interval_on` reports as `None`
        // rather than as an inverted range.
        assert_eq!(window.interval_on(date(2026, 3, 8)), None);
    }

    #[test]
    fn an_ordinary_day_is_unaffected_by_the_gap_handling() {
        let tz: Tz = "America/New_York".parse().expect("known zone");
        let start = window::resolve_start(tz, date(2026, 3, 10), time(2, 0)).expect("resolves");
        assert_eq!(start.to_rfc3339(), "2026-03-10T06:00:00+00:00");
    }

    #[test]
    fn the_gap_is_handled_in_a_southern_hemisphere_zone_too() {
        // Australia/Sydney springs forward on 2026-10-04 at 02:00 local.
        let tz: Tz = "Australia/Sydney".parse().expect("known zone");
        let start = window::resolve_start(tz, date(2026, 10, 4), time(2, 30)).expect("resolves");
        // 03:00 AEDT = 16:00 UTC the previous day.
        assert_eq!(start.to_rfc3339(), "2026-10-03T16:00:00+00:00");
    }

    // ── DST: the fold ───────────────────────────────────────────────────────

    #[test]
    fn a_folded_hour_opens_at_the_first_occurrence_and_closes_at_the_second() {
        // America/New_York, 2026-11-01: 01:00–02:00 local happens twice.
        let tz: Tz = "America/New_York".parse().expect("known zone");
        let start = window::resolve_start(tz, date(2026, 11, 1), time(1, 30)).expect("resolves");
        let end = window::resolve_end(tz, date(2026, 11, 1), time(1, 30)).expect("resolves");
        assert_eq!(
            start.to_rfc3339(),
            "2026-11-01T05:30:00+00:00",
            "EDT, first"
        );
        assert_eq!(end.to_rfc3339(), "2026-11-01T06:30:00+00:00", "EST, second");
        assert!(end > start, "the fold must never invert an interval");
    }

    #[test]
    fn a_business_hours_window_is_an_hour_longer_on_the_fold_day() {
        let tz: Tz = "America/New_York".parse().expect("known zone");
        let window = SendWindow::weekdays(tz, time(0, 30), time(9, 0));
        // 2026-11-01 is a Sunday, so use the day-of-week-agnostic form.
        let all_days = SendWindow {
            days: (1..=7).collect(),
            ..window
        };
        let (open, close) = all_days
            .interval_on(date(2026, 11, 1))
            .expect("the fold day is a sending day");
        assert_eq!(
            (close - open).num_hours(),
            9,
            "the folded hour is gained, not lost: losing an hour of sending is the worse answer"
        );
    }

    // ── Windows, weekdays, holidays ─────────────────────────────────────────

    #[test]
    fn a_window_only_applies_on_the_weekdays_it_names() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let window = SendWindow::weekdays(tz, time(9, 0), time(17, 0));
        assert!(window.covers_weekday(date(2026, 1, 5)), "Monday");
        assert!(window.covers_weekday(date(2026, 1, 9)), "Friday");
        assert!(!window.covers_weekday(date(2026, 1, 10)), "Saturday");
        assert!(!window.covers_weekday(date(2026, 1, 11)), "Sunday");
    }

    #[test]
    fn the_next_open_instant_skips_the_weekend() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        // Friday 2026-01-09 at 18:00 Lisbon is after the window closed.
        let friday_evening = instant("2026-01-09T18:00:00Z");
        let next = schedule.next_open(friday_evening).expect("a Monday exists");
        assert_eq!(next.to_rfc3339(), "2026-01-12T09:00:00+00:00");
    }

    #[test]
    fn the_next_open_instant_skips_a_holiday() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let mut holidays = BTreeSet::new();
        holidays.insert(date(2026, 1, 12));
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            holidays,
        );
        let next = schedule
            .next_open(instant("2026-01-09T18:00:00Z"))
            .expect("Tuesday exists");
        assert_eq!(
            next.to_rfc3339(),
            "2026-01-13T09:00:00+00:00",
            "Monday is a holiday, so the campaign resumes Tuesday"
        );
    }

    #[test]
    fn an_instant_already_inside_a_window_is_its_own_next_open() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        let inside = instant("2026-01-05T10:00:00Z");
        assert_eq!(schedule.next_open(inside), Some(inside));
    }

    #[test]
    fn a_schedule_with_no_windows_never_opens() {
        let schedule = Schedule::default();
        assert!(schedule.is_empty());
        assert_eq!(schedule.next_open(instant("2026-01-05T10:00:00Z")), None);
        assert!(
            !schedule.is_open_at(instant("2026-01-05T10:00:00Z")),
            "an unconfigured schedule must be silence, not permission"
        );
    }

    #[test]
    fn two_windows_in_different_zones_are_unioned() {
        let ny: Tz = "America/New_York".parse().expect("known zone");
        let berlin: Tz = "Europe/Berlin".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![
                SendWindow::weekdays(berlin, time(9, 0), time(11, 0)),
                SendWindow::weekdays(ny, time(9, 0), time(11, 0)),
            ],
            BTreeSet::new(),
        );
        // 08:30 UTC on a Monday is 09:30 Berlin and 03:30 New York.
        assert!(schedule.is_open_at(instant("2026-01-05T08:30:00Z")));
        // 14:30 UTC is 15:30 Berlin (closed) and 09:30 New York (open).
        assert!(schedule.is_open_at(instant("2026-01-05T14:30:00Z")));
        // 12:30 UTC is 13:30 Berlin and 07:30 New York — both closed.
        assert!(!schedule.is_open_at(instant("2026-01-05T12:30:00Z")));
    }

    // ── Sending days ────────────────────────────────────────────────────────

    #[test]
    fn three_sending_days_from_thursday_is_the_following_tuesday() {
        // The reason `sending_days` is the default basis: an operator who says
        // "follow up in 3 days" does not mean Sunday.
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        let thursday = instant("2026-01-08T10:00:00Z");
        let then = schedule
            .advance_sending_days(thursday, 3)
            .expect("a Tuesday exists");
        assert_eq!(then.date_naive(), date(2026, 1, 13));
    }

    #[test]
    fn zero_sending_days_is_the_next_open_instant() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        let saturday = instant("2026-01-10T10:00:00Z");
        let then = schedule
            .advance_sending_days(saturday, 0)
            .expect("Monday exists");
        assert_eq!(then.to_rfc3339(), "2026-01-12T09:00:00+00:00");
    }

    #[test]
    fn holidays_extend_a_sending_day_delay() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let mut holidays = BTreeSet::new();
        holidays.insert(date(2026, 1, 13));
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            holidays,
        );
        let thursday = instant("2026-01-08T10:00:00Z");
        let then = schedule
            .advance_sending_days(thursday, 3)
            .expect("resolves");
        assert_eq!(
            then.date_naive(),
            date(2026, 1, 14),
            "Tuesday is a holiday, so the third sending day is Wednesday"
        );
    }

    #[test]
    fn sending_days_between_counts_only_open_days() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        // 2026-01-05 (Mon) to 2026-01-18 (Sun): two full working weeks.
        assert_eq!(
            schedule.sending_days_between(date(2026, 1, 5), date(2026, 1, 18)),
            10
        );
    }

    // ── Variant assignment ──────────────────────────────────────────────────

    fn candidates(weights: &[(&str, u32)]) -> Vec<variants::Candidate> {
        weights
            .iter()
            .map(|(label, weight)| variants::Candidate {
                id: SequenceVariantId::new(),
                label: (*label).to_owned(),
                weight: *weight,
            })
            .collect()
    }

    #[test]
    fn the_same_lead_always_draws_the_same_variant() {
        let pool = candidates(&[("A", 50), ("B", 50)]);
        let campaign = uuid::Uuid::now_v7();
        let step = SequenceStepId::new();
        let lead = LeadId::new();
        let first = variants::draw(
            &pool,
            "salt",
            campaign,
            step,
            lead,
            variants::Mode::ConsistentLetter,
            None,
        )
        .expect("a variant is drawable");
        for _ in 0..20 {
            let again = variants::draw(
                &pool,
                "salt",
                campaign,
                step,
                lead,
                variants::Mode::ConsistentLetter,
                None,
            )
            .expect("still drawable");
            assert_eq!(first, again, "the draw must not depend on when it is run");
        }
    }

    #[test]
    fn a_different_salt_gives_a_different_population_the_same_letters() {
        let pool = candidates(&[("A", 50), ("B", 50)]);
        let campaign = uuid::Uuid::now_v7();
        let step = SequenceStepId::new();
        let leads: Vec<LeadId> = (0..200).map(|_| LeadId::new()).collect();
        let with_salt = |salt: &str| -> Vec<String> {
            leads
                .iter()
                .filter_map(|lead| {
                    variants::draw(
                        &pool,
                        salt,
                        campaign,
                        step,
                        *lead,
                        variants::Mode::ConsistentLetter,
                        None,
                    )
                    .map(|draw| draw.label)
                })
                .collect()
        };
        assert_ne!(
            with_salt("salt-one"),
            with_salt("salt-two"),
            "two campaigns must not split the same people the same way"
        );
    }

    #[test]
    fn the_split_is_close_to_the_declared_weights() {
        let pool = candidates(&[("A", 80), ("B", 20)]);
        let campaign = uuid::Uuid::now_v7();
        let step = SequenceStepId::new();
        let mut a = 0_u32;
        let mut b = 0_u32;
        for _ in 0..4_000 {
            let draw = variants::draw(
                &pool,
                "salt",
                campaign,
                step,
                LeadId::new(),
                variants::Mode::ConsistentLetter,
                None,
            )
            .expect("drawable");
            if draw.label == "A" {
                a = a.saturating_add(1);
            } else {
                b = b.saturating_add(1);
            }
        }
        let total = f64::from(a.saturating_add(b));
        let share_a = f64::from(a) / total;
        assert!(
            (share_a - 0.8).abs() < 0.05,
            "expected roughly 80/20, got {a}/{b}"
        );
    }

    #[test]
    fn consistent_letter_mode_keeps_a_lead_on_its_letter_across_steps() {
        let pool = candidates(&[("A", 50), ("B", 50)]);
        let campaign = uuid::Uuid::now_v7();
        let lead = LeadId::new();
        let first = variants::draw(
            &pool,
            "salt",
            campaign,
            SequenceStepId::new(),
            lead,
            variants::Mode::ConsistentLetter,
            None,
        )
        .expect("drawable");
        let second = variants::draw(
            &pool,
            "salt",
            campaign,
            SequenceStepId::new(),
            lead,
            variants::Mode::ConsistentLetter,
            Some(&first.label),
        )
        .expect("drawable");
        assert_eq!(first.label, second.label);
        assert_eq!(second.method, "sticky_letter");
    }

    #[test]
    fn independent_mode_lets_the_same_lead_draw_differently_per_step() {
        let pool = candidates(&[("A", 50), ("B", 50)]);
        let campaign = uuid::Uuid::now_v7();
        let lead = LeadId::new();
        let labels: BTreeSet<String> = (0..40)
            .filter_map(|_| {
                variants::draw(
                    &pool,
                    "salt",
                    campaign,
                    SequenceStepId::new(),
                    lead,
                    variants::Mode::IndependentPerStep,
                    None,
                )
                .map(|draw| draw.label)
            })
            .collect();
        assert!(
            labels.len() > 1,
            "independent draws over 40 steps must not all land on one letter"
        );
    }

    #[test]
    fn a_campaign_with_every_variant_paused_draws_nothing() {
        // "Cannot send this step" is a real state. Inventing a default here
        // would send a message nobody enabled.
        assert_eq!(
            variants::draw(
                &[],
                "salt",
                uuid::Uuid::now_v7(),
                SequenceStepId::new(),
                LeadId::new(),
                variants::Mode::ConsistentLetter,
                None,
            ),
            None
        );
    }

    #[test]
    fn a_zero_weight_variant_is_never_drawn() {
        let pool = candidates(&[("A", 100), ("B", 0)]);
        for _ in 0..200 {
            let draw = variants::draw(
                &pool,
                "salt",
                uuid::Uuid::now_v7(),
                SequenceStepId::new(),
                LeadId::new(),
                variants::Mode::ConsistentLetter,
                None,
            )
            .expect("drawable");
            assert_eq!(draw.label, "A");
        }
    }

    #[test]
    fn the_bucket_is_inside_the_declared_space() {
        for _ in 0..500 {
            let digest = variants::digest(
                "salt",
                uuid::Uuid::now_v7(),
                SequenceStepId::new(),
                LeadId::new(),
                variants::Mode::ConsistentLetter,
            );
            let bucket = variants::bucket_of(&digest);
            assert!(u64::from(bucket) < variants::BUCKET_SPACE);
        }
    }

    // ── Hashes ──────────────────────────────────────────────────────────────

    #[test]
    fn a_mailbox_set_hash_does_not_depend_on_order() {
        let a = MailboxId::new();
        let b = MailboxId::new();
        assert_eq!(mailbox_set_hash(&[a, b]), mailbox_set_hash(&[b, a]));
        assert_ne!(mailbox_set_hash(&[a]), mailbox_set_hash(&[a, b]));
    }

    #[test]
    fn the_identity_hash_is_case_insensitive_and_deduplicated() {
        assert_eq!(
            identity_hash(&["Example.com".to_owned()], None),
            identity_hash(&["example.com".to_owned(), "EXAMPLE.COM".to_owned()], None)
        );
    }

    #[test]
    fn domain_separation_stops_two_different_sets_hashing_alike() {
        // Without the length prefix, ["ab","c"] and ["a","bc"] would collide,
        // and two different mailbox sets would share one clearance hash.
        let first = digest_parts("t", &[b"ab", b"c"]);
        let second = digest_parts("t", &[b"a", b"bc"]);
        assert_ne!(first, second);
    }

    #[test]
    fn a_clearance_hash_changes_when_any_of_the_four_facts_changes() {
        let base = clearance_hash(b"seq", 1, b"mbx", b"idy");
        assert_ne!(base, clearance_hash(b"seq2", 1, b"mbx", b"idy"));
        assert_ne!(base, clearance_hash(b"seq", 2, b"mbx", b"idy"));
        assert_ne!(base, clearance_hash(b"seq", 1, b"mbx2", b"idy"));
        assert_ne!(base, clearance_hash(b"seq", 1, b"mbx", b"idy2"));
        assert_eq!(base, clearance_hash(b"seq", 1, b"mbx", b"idy"));
        assert_eq!(base.len(), 32, "the column is `check (octet_length = 32)`");
    }

    // ── Deliverability defaults ─────────────────────────────────────────────

    #[test]
    fn every_deliverability_critical_default_is_already_correct() {
        let policy = defaults::new_campaign_policy("0123456789abcdef".to_owned());
        assert!(
            policy.provider_matching,
            "provider matching must be on out of the box"
        );
        assert!(
            !policy.open_tracking,
            "open tracking must be off out of the box"
        );
        assert!(!policy.link_tracking);
        assert!(policy.insert_unsubscribe_header);
        assert!(policy.insert_unsubscribe_link);
        assert!(policy.sender_identification_block);
        assert!(policy.stop_on_reply);
        assert!(policy.bounce_shield);
        assert!(policy.sticky_mailbox);
        assert!(!policy.allow_risky_emails);
        assert_eq!(policy.delivery_optimization, "text_only_first");
    }

    #[test]
    fn tracking_off_by_default_means_no_tracking_domain_is_required() {
        // `campaign_policy_tracking_needs_domain` would refuse the insert
        // otherwise, which would make creating a campaign impossible until a
        // tracking domain existed.
        let policy = defaults::new_campaign_policy("0123456789abcdef".to_owned());
        assert!(!policy.open_tracking && !policy.link_tracking);
        assert!(policy.tracking_domain_id.is_none());
    }

    #[test]
    fn every_default_carries_a_reason_the_ui_can_render() {
        for entry in DELIVERABILITY_DEFAULTS {
            assert!(
                !entry.reason.trim().is_empty(),
                "{} has no reason",
                entry.field
            );
            assert!(
                entry.reason.len() > 40,
                "{}'s reason is too short to be useful",
                entry.field
            );
            // Never a claim about a rate. Numbers in this text would be read as
            // measurements, and none of them is one.
            assert!(
                !entry.reason.contains('%'),
                "{} states a percentage; these defaults are unmeasured",
                entry.field
            );
        }
        assert!(defaults::reason_for("provider_matching").is_some());
        assert!(defaults::reason_for("open_tracking").is_some());
        assert!(defaults::reason_for("nonexistent_setting").is_none());
    }

    #[test]
    fn a_minted_salt_fits_the_columns_length_check() {
        for _ in 0..20 {
            let salt = mint_salt();
            assert!((16..=128).contains(&salt.chars().count()));
            assert_ne!(salt, mint_salt(), "salts must not repeat");
        }
    }

    // ── Capacity forecast ───────────────────────────────────────────────────

    #[test]
    fn a_monitoring_policy_is_present_with_a_nonblocking_warning() {
        use tp_db::repo::domain::DnsVerdict;
        let fixture = |status: &str, policy: Option<&str>| {
            DmarcReadiness::from_dns(Some(&DnsVerdict {
                status: status.to_owned(),
                policy: policy.map(str::to_owned),
            }))
        };
        let check = fixture("warn", Some("none")).check("test@example.org");
        assert_eq!(check.code, "dmarc_present");
        assert_eq!(check.severity, "warning");
        assert!(check.message.contains("published with p=none"));
        assert!(!check.blocks());
        assert_eq!(
            fixture("warn", Some("quarantine")),
            DmarcReadiness::Advisory
        );
        assert_eq!(fixture("pass", Some("reject")), DmarcReadiness::Verified);
        assert_eq!(fixture("fail", None), DmarcReadiness::Invalid);
        assert_eq!(fixture("warn", Some("typo")), DmarcReadiness::Invalid);
        assert_eq!(fixture("unknown", None), DmarcReadiness::Unchecked);
        assert_eq!(DmarcReadiness::from_dns(None), DmarcReadiness::Unchecked);
    }

    fn mailbox(daily_limit: i32, connected: bool) -> MailboxReadiness {
        MailboxReadiness {
            id: MailboxId::new(),
            email: "a@example.com".to_owned(),
            domain: Some("example.com".to_owned()),
            esp: Some("google".to_owned()),
            connected,
            spf_passing: Some(true),
            dkim_verified: Some(true),
            dmarc: DmarcReadiness::Verified,
            reply_ingestion_working: Some(true),
            warmup_days: 14,
            daily_limit,
        }
    }

    #[test]
    fn planning_requires_a_connected_sender_and_measured_readiness() {
        let mut sender = mailbox(20, true);
        assert_eq!(sender.exclusion(), None);
        sender.reply_ingestion_working = None;
        assert_eq!(sender.exclusion(), Some("reply_ingestion_failing"));
        sender.dkim_verified = Some(false);
        assert_eq!(sender.exclusion(), Some("dkim_failing"));
        sender.spf_passing = None;
        assert_eq!(sender.exclusion(), Some("spf_failing"));
        sender.connected = false;
        assert_eq!(sender.exclusion(), Some("not_connected"));
    }

    #[test]
    fn capacity_is_the_minimum_of_the_terms_never_their_sum() {
        let boxes = vec![mailbox(50, true), mailbox(50, true)];
        assert_eq!(daily_capacity(&boxes, None), 100);
        assert_eq!(
            daily_capacity(&boxes, Some(30)),
            30,
            "a campaign ceiling below the mailbox total must bind"
        );
    }

    #[test]
    fn a_disconnected_mailbox_contributes_no_capacity() {
        let boxes = vec![mailbox(50, true), mailbox(50, false)];
        assert_eq!(daily_capacity(&boxes, None), 50);
    }

    #[test]
    fn the_completion_forecast_walks_real_sending_days() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        // 500 leads at 100/day = 5 sending days, starting Monday 2026-01-05.
        let plan = forecast(500, 100, &schedule, instant("2026-01-05T09:00:00Z"));
        assert_eq!(plan.sending_days_required, 5);
        assert_eq!(
            plan.completion_date,
            Some(date(2026, 1, 9)),
            "five working days from Monday is Friday, not the following Wednesday"
        );
    }

    #[test]
    fn a_forecast_over_a_weekend_lands_on_a_working_day() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        let plan = forecast(700, 100, &schedule, instant("2026-01-05T09:00:00Z"));
        assert_eq!(plan.sending_days_required, 7);
        assert_eq!(plan.completion_date, Some(date(2026, 1, 13)));
    }

    #[test]
    fn zero_capacity_forecasts_no_date_rather_than_a_fabricated_one() {
        let schedule = Schedule::default();
        let plan = forecast(1_000, 0, &schedule, instant("2026-01-05T09:00:00Z"));
        assert_eq!(plan.completion_date, None);
    }

    #[test]
    fn a_partial_day_still_counts_as_a_whole_sending_day() {
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
            BTreeSet::new(),
        );
        // 101 leads at 100/day needs two days, not one.
        let plan = forecast(101, 100, &schedule, instant("2026-01-05T09:00:00Z"));
        assert_eq!(plan.sending_days_required, 2);
    }

    // ── Clearance ───────────────────────────────────────────────────────────

    fn variant(label: &str, subject: &str, body: &str) -> sequence_repo::SequenceVariantRow {
        sequence_repo::SequenceVariantRow {
            id: SequenceVariantId::new(),
            sequence_step_id: SequenceStepId::new(),
            label: label.to_owned(),
            subject: Some(subject.to_owned()),
            body_html: None,
            body_text: Some(body.to_owned()),
            preheader: None,
            enabled: true,
            weight: 100,
            content_hash: None,
            entered_at: DateTime::UNIX_EPOCH,
            paused_at: None,
            paused_by_promotion: false,
        }
    }

    #[test]
    fn the_spam_scan_names_mechanisms_and_never_invents_a_score() {
        let shouty = variant("A", "URGENT ACT NOW PLEASE", "hello");
        let signals = spam_signals(&[shouty]);
        assert!(!signals.is_empty());
        assert!(
            signals.iter().all(|signal| !signal.contains('%')),
            "a spam scan that reports a percentage is reporting a number nobody measured"
        );
    }

    #[test]
    fn the_spam_scan_flags_a_link_shortener() {
        let sneaky = variant("A", "Hello there", "Take a look: https://bit.ly/abc");
        let signals = spam_signals(&[sneaky]);
        assert!(signals.iter().any(|signal| signal.contains("bit.ly")));
    }

    #[test]
    fn the_spam_scan_is_quiet_about_ordinary_content() {
        let normal = variant(
            "A",
            "Quick question about your onboarding",
            "Hi Dana, saw you are hiring. Worth a chat? https://example.com/case-study",
        );
        assert!(spam_signals(&[normal]).is_empty());
    }

    #[test]
    fn a_degraded_check_is_never_counted_as_a_pass() {
        let degraded = CheckResult::degraded("variable_coverage", "content", "not computed");
        assert!(degraded.blocks());
        assert_ne!(degraded.outcome, "pass");
    }

    #[test]
    fn a_warning_does_not_block_a_launch() {
        let warning = CheckResult::warning("dmarc_present", "sending_identity", "no dmarc");
        assert!(!warning.blocks());
    }

    #[test]
    fn a_ratio_of_nothing_is_zero_and_not_a_division_by_zero() {
        assert!((rate(0, 0) - 0.0).abs() < f64::EPSILON);
        assert!((rate(1, 4) - 0.25).abs() < f64::EPSILON);
        assert!((rate(9, 4) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn an_unknown_timezone_is_refused_rather_than_silently_becoming_utc() {
        assert!(parse_tz("Europe/Lisbon").is_ok());
        assert!(matches!(
            parse_tz("Middle/Earth"),
            Err(CampaignError::UnknownTimezone(_))
        ));
    }

    #[test]
    fn a_nameless_campaign_is_refused_before_it_reaches_the_check_constraint() {
        assert!(validate_name("   ").is_err());
        assert!(validate_name("Q1 outbound").is_ok());
        assert!(validate_name(&"x".repeat(121)).is_err());
        assert!(validate_name(&"x".repeat(120)).is_ok());
    }

    #[test]
    fn a_pause_report_distinguishes_withdrawn_from_still_flying() {
        let report = PauseReport {
            withdrawn_sends: 12,
            in_flight_remaining: true,
        };
        assert_eq!(report.withdrawn_sends, 12);
        assert!(
            report.in_flight_remaining,
            "a campaign with sends on the wire is winding down, not stopped"
        );
    }
}
