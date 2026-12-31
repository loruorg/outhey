//! The metric registry, and the machinery that makes a number legible.
//!
//! # The thing this module refuses to do
//!
//! The competitor's own tutorial tells the operator that the way to interpret
//! its analytics screen is to paste the question into a chatbot. That is a
//! reporting surface admitting it failed. So every metric this module returns
//! carries, computed **server-side and deterministically**, the five things a
//! person actually needs:
//!
//! 1. **What it counts** — the numerator and denominator in words *and* in
//!    counts, plus the one-line formula. A rate is never rendered alone; it is
//!    rendered as `3.4% · 142 of 4,180`.
//! 2. **What good looks like** — a cited range where one genuinely exists, and
//!    the operator's own trailing window where one does not. Never a made-up
//!    industry benchmark.
//! 3. **Whether this one is good** — a [`Verdict`], with the reason it reached
//!    that verdict in words.
//! 4. **What moved it** — a rate/mix decomposition that reconciles exactly,
//!    within one dimension at a time.
//! 5. **What to do** — deterministic action rows bound to the metric key and
//!    its badges. A static table, never model output. Zero rows is a valid
//!    state and says so.
//!
//! With every AI feature turned off, all five are still there. That is the
//! whole design.
//!
//! # Benchmarks: two kinds, never three
//!
//! [`Baseline`] has exactly two shapes. `Cited` carries a real published
//! requirement and names its publisher; `OwnTrailing` carries the operator's own
//! prior window and says *"your baseline, not an industry benchmark"* in the
//! response text. There is no third shape, because a third shape is where an
//! invented number would live. The only two `Cited` baselines that ship are the
//! provider spam-rate ceiling and the authentication requirement, and both come
//! from the same numbers `0110_protection_incident.sql` already seeds into
//! `protection_rule`.
//!
//! # Open rate
//!
//! Returned, never headlined. `headline_allowed` is `false`, `reliability` is
//! `low`, and the [`Badge::ProxyInflated`] badge is unconditional, because Apple
//! Mail Privacy Protection and Gmail's image proxy fetch images that no human
//! looked at. A product that prints an open rate without saying so is lying
//! quietly. The machine/unclassified/human split is returned alongside so the
//! operator can see how much of the number is machinery.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_db::repo::analytics as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, WorkspaceScope as Scope};
use tp_domain::auth::Permission;
use tp_domain::ids::{CampaignId, IncidentId, MailboxId, ScheduledSendId, WorkspaceId};

use crate::AppCtx;
use crate::services::identity::{AuthError, Principal};
use crate::services::workspace::Tenant;

// ── policy constants ────────────────────────────────────────────────────────
//
// Every number below is a *default*, not a claim. None is a measurement of this
// product's performance and none is presented as one.

/// The default reporting window. 28 days, not 30: 28 contains exactly four of
/// every weekday, and cold-email volume is weekday-shaped, so a 30-day window
/// silently double-counts two weekdays.
pub const DEFAULT_WINDOW_DAYS: i64 = 28;

/// The longest range any endpoint will serve.
pub const MAX_RANGE_DAYS: i64 = 400;

/// Two-sided normal critical value at p &lt; 0.05.
///
/// Used for the period-over-period delta only. Variant verdicts are computed
/// once by the campaign package (SPEC.md §7 conflict C2) and are not
/// recomputed here.
pub const Z_CRITICAL_95: f64 = 1.96;

/// Segments below this share of the window's volume stay in "everything else"
/// rather than entering the movers ranking, so noise cannot top the list.
pub const MOVER_MIN_VOLUME_SHARE: f64 = 0.01;

/// How many movers are ranked before "everything else".
pub const MOVER_ROWS: usize = 6;

/// Rollup lag past which a response is badged [`Badge::Stale`].
pub const STALE_LAG_SECONDS: i64 = 300;

/// The provider spam-rate ceiling, as a fraction.
///
/// This is not our measurement and not an industry average: it is the
/// never-exceed figure the large mailbox providers publish for bulk senders, and
/// it is the same 0.003 that `protection_rule` seeds for `COMPLAINT`.
pub const COMPLAINT_CEILING: f64 = 0.003;

/// The provider spam-rate figure below which to stay, as a fraction. Same
/// source, same seed (`warn_threshold` on `COMPLAINT`).
pub const COMPLAINT_TARGET: f64 = 0.001;

// ── the vocabulary ──────────────────────────────────────────────────────────

/// A closed set of reasons a number may not mean what it appears to.
///
/// Closed on purpose: each badge has one fixed explanation and one fixed fix
/// path, so a badge is actionable rather than decorative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Badge {
    /// The denominator is under the metric's sample floor.
    LowN,
    /// The range includes a day that is still accumulating.
    PartialWindow,
    /// The metric depends on tracking that is switched off.
    TrackingOff,
    /// Proxies and privacy relays fetch images no human looked at.
    ProxyInflated,
    /// The value depends on a classifier's judgement, not a header.
    ClassifierDerived,
    /// A provider in the mix publishes no feedback for this signal.
    ProviderGap,
    /// The value depends on which attribution model is selected.
    AttributionModel,
    /// A late event restated a day inside the range.
    Backfilled,
    /// The rollup is behind.
    Stale,
}

impl Badge {
    /// The fixed explanation. Rendered verbatim; never generated.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::LowN => {
                "The denominator is below this metric's sample floor. The number is arithmetic, \
                 not evidence: it will move a lot on very little new data."
            }
            Self::PartialWindow => {
                "The range ends on a day that is still accumulating, so its counts are lower than \
                 they will be tomorrow."
            }
            Self::TrackingOff => {
                "The tracking this metric depends on is switched off for some or all of the \
                 volume in this range, so the numerator can only ever be an undercount."
            }
            Self::ProxyInflated => {
                "Apple Mail Privacy Protection and Gmail's image proxy fetch tracking images \
                 whether or not a person opened the message. Opens are inflated by an amount \
                 nobody can measure, which is why this is never a headline number and never an \
                 input to rotation, ranking or alerting."
            }
            Self::ClassifierDerived => {
                "This value depends on a classifier's judgement of intent, not on a header. It \
                 has an error rate."
            }
            Self::ProviderGap => {
                "At least one receiving provider in this range publishes no feedback for this \
                 signal, so part of the volume is unmeasured rather than clean."
            }
            Self::AttributionModel => {
                "This value depends on which attribution model is selected. Changing the model \
                 changes the number without anything having happened."
            }
            Self::Backfilled => {
                "A late event — a DSN or a provider callback — restated a day inside this range \
                 after it was first reported."
            }
            Self::Stale => {
                "The rollup is behind, so the most recent events are not in this number yet."
            }
        }
    }

    /// What to do about it. Empty string means "nothing to do; it is a caveat".
    #[must_use]
    pub const fn fix_path(self) -> &'static str {
        match self {
            Self::LowN => "Widen the range, or wait for volume.",
            Self::PartialWindow => "Compare complete days, or wait for the day to close.",
            Self::TrackingOff => "Settings · Tracking.",
            Self::ClassifierDerived => "Reply classification settings.",
            Self::ProviderGap => "Connect the provider's postmaster feed where one exists.",
            Self::AttributionModel => "Change the attribution model.",
            Self::Stale => "System · Jobs — check the analytics rollup tick.",
            // Nothing to click. Proxy inflation cannot be switched off and a
            // backfill has already happened; both are caveats, not tasks, and
            // offering a fake fix path for them would teach operators that
            // badges are noise.
            Self::ProxyInflated | Self::Backfilled => "",
        }
    }
}

/// Whether a bigger number is better or worse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Reply rate, delivery rate.
    HigherIsBetter,
    /// Bounce rate, complaint rate.
    LowerIsBetter,
    /// A count, with no inherent direction.
    Neutral,
}

/// What the number is being compared against.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Baseline {
    /// A published requirement from a named source.
    Cited {
        /// The value to stay under (or over, per [`Direction`]).
        target: f64,
        /// The value never to cross.
        ceiling: Option<f64>,
        /// Who published it. Never blank — a registry test asserts it.
        source: &'static str,
        /// The statement, in words.
        statement: &'static str,
    },
    /// The operator's own prior behaviour.
    OwnTrailing {
        /// The prior window's value, when the prior window had enough volume.
        value: Option<f64>,
        /// The prior window's denominator.
        denominator: i64,
        /// Said every time, verbatim.
        note: &'static str,
    },
    /// Nothing to compare against yet.
    None {
        /// Why.
        reason: &'static str,
    },
}

/// The period-over-period change, and whether it is a change at all.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Delta {
    /// This window's rate minus the prior window's.
    pub absolute: f64,
    /// The relative change, when the prior value was non-zero.
    pub relative: Option<f64>,
    /// The two-proportion z statistic.
    pub z: f64,
    /// Whether the sample gate was met **and** |z| exceeded the critical value.
    pub significant: bool,
    /// The verdict, spelled out. Rendered verbatim.
    pub verdict: String,
}

/// Whether this particular number is good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Within the cited range, or within normal variation of the operator's own
    /// baseline.
    Healthy,
    /// Moving the wrong way, or past the warn threshold.
    Watch,
    /// Past the ceiling, or significantly worse than the operator's baseline.
    Acting,
    /// The denominator is too small, or the inputs are unmeasured.
    NotReadable,
}

impl Verdict {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Watch => "watch",
            Self::Acting => "acting",
            Self::NotReadable => "not_readable",
        }
    }
}

/// One deterministic thing an operator can do about a metric.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct ActionRow {
    /// Stable id, so the UI can bind a route to it.
    pub key: &'static str,
    /// What to do.
    pub label: &'static str,
    /// Why this helps.
    pub rationale: &'static str,
    /// Whether the action changes sending behaviour and must confirm its blast
    /// radius first. Reputation remedies do; performance suggestions never do.
    pub is_remedy: bool,
}

// ── the registry ────────────────────────────────────────────────────────────

/// How a metric is computed from a [`repo::Measures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Formula {
    /// A ratio of two measures.
    Rate,
    /// A single count.
    Count,
    /// Minor currency units.
    Currency,
}

/// One published metric.
///
/// The catalogue below is the single source of truth: it seeds the `metric`
/// table, it drives the explain drawer, and its `definition_hash` is what a
/// saved view, a scheduled report and an export all embed.
#[derive(Debug, Clone, Copy)]
pub struct MetricSpec {
    /// Stable key.
    pub key: &'static str,
    /// Human title.
    pub title: &'static str,
    /// Shape.
    pub formula: Formula,
    /// What the numerator counts, in words.
    pub numerator_label: &'static str,
    /// What the denominator counts, in words. Empty for a count.
    pub denominator_label: &'static str,
    /// The one-line formula, as an operator would write it.
    pub expression: &'static str,
    /// How the window is applied.
    pub window_rule: &'static str,
    /// Below this denominator the value is reported but flagged unreadable.
    pub sample_floor: i32,
    /// `high`, `medium` or `low`.
    pub reliability: &'static str,
    /// Whether this may be a headline number.
    pub headline_allowed: bool,
    /// Which way is better.
    pub direction: Direction,
    /// Badges that are always present for this metric, whatever the data.
    pub always_badges: &'static [Badge],
    /// Rendered inline wherever the metric appears.
    pub caveat: Option<&'static str>,
    /// The cited range, where one genuinely exists.
    pub cited: Option<CitedRange>,
    /// What to do when the verdict is not `Healthy`.
    pub actions: &'static [ActionRow],
    /// Bumped when the definition changes in a way that breaks comparability.
    pub registry_version: i32,
}

/// A published requirement, with its publisher named.
#[derive(Debug, Clone, Copy)]
pub struct CitedRange {
    /// Stay under (lower-is-better) or over (higher-is-better) this.
    pub target: f64,
    /// Never cross this.
    pub ceiling: Option<f64>,
    /// Who published it.
    pub source: &'static str,
    /// The requirement, in words.
    pub statement: &'static str,
}

/// The actions bound to reputation metrics.
const BOUNCE_ACTIONS: &[ActionRow] = &[
    ActionRow {
        key: "verify_list",
        label: "Verify the remaining leads in this campaign",
        rationale: "Hard bounces are addresses that do not exist. Verification removes them \
                    before the next step sends to them again.",
        is_remedy: false,
    },
    ActionRow {
        key: "pause_campaign",
        label: "Pause this campaign",
        rationale: "Continuing to send into a list that is bouncing is what turns a list problem \
                    into a domain problem.",
        is_remedy: true,
    },
    ActionRow {
        key: "inspect_failures",
        label: "Open the failure-first message log",
        rationale: "Every bounce carries its DSN, its enhanced status code and the verbatim SMTP \
                    transcript. The taxonomy class tells you whether this is your list or your \
                    reputation.",
        is_remedy: false,
    },
];

/// The actions bound to complaint rate.
const COMPLAINT_ACTIONS: &[ActionRow] = &[
    ActionRow {
        key: "review_copy",
        label: "Review the opening line and the unsubscribe affordance",
        rationale: "Complaints are a content and consent signal before they are a delivery one.",
        is_remedy: false,
    },
    ActionRow {
        key: "reduce_volume",
        label: "Reduce daily volume on the affected domain",
        rationale: "Complaint rate is measured per receiving provider. Sending less while it \
                    recovers is the only lever that acts quickly.",
        is_remedy: true,
    },
    ActionRow {
        key: "connect_postmaster",
        label: "Connect Google Postmaster Tools",
        rationale: "Gmail publishes no per-message feedback loop. Without Postmaster connected, \
                    Gmail recipients are unmeasured for this metric rather than clean.",
        is_remedy: false,
    },
];

/// The actions bound to performance metrics. None of them is a remedy: an
/// automatic action never fires on performance, only on reputation.
const REPLY_ACTIONS: &[ActionRow] = &[
    ActionRow {
        key: "compare_variants",
        label: "Compare step and variant performance",
        rationale: "A workspace-level reply rate is a mix of steps and variants that each behave \
                    differently. The decomposition names which one moved.",
        is_remedy: false,
    },
    ActionRow {
        key: "check_audience",
        label: "Check the audience the campaign is drawing from",
        rationale: "A reply-rate change with no copy change is usually an audience change.",
        is_remedy: false,
    },
];

/// The actions bound to open rate. Deliberately short: the honest answer to a
/// moved open rate is to stop looking at it.
const OPEN_ACTIONS: &[ActionRow] = &[ActionRow {
    key: "use_reply_rate",
    label: "Judge this campaign on reply rate instead",
    rationale: "Open rate moves when a mailbox provider changes its image handling, which is not \
                a fact about your campaign. Reply rate does not have that failure mode.",
    is_remedy: false,
}];

/// The published catalogue.
///
/// Every honest metric named in the brief is here: reply rate, positive reply
/// rate, bounce rate, complaint rate and opportunity rate — plus delivery rate,
/// unsubscribe rate and the counts they are built from. Open rate is here too,
/// with the flags that stop it being read as a result.
pub const METRICS: &[MetricSpec] = &[
    MetricSpec {
        key: "reply_rate",
        title: "Reply rate",
        formula: Formula::Rate,
        numerator_label: "leads whose first reply landed in the range",
        denominator_label: "leads first contacted in the range",
        expression: "leads_replied ÷ leads_contacted",
        window_rule: "Both sides counted by event date inside the range, in the workspace's \
                      timezone. Each lead counts once, on the day of its first reply.",
        sample_floor: 100,
        reliability: "high",
        headline_allowed: true,
        direction: Direction::HigherIsBetter,
        always_badges: &[],
        caveat: None,
        cited: None,
        actions: REPLY_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "positive_reply_rate",
        title: "Positive reply rate",
        formula: Formula::Rate,
        numerator_label: "leads whose first positive reply landed in the range",
        denominator_label: "leads first contacted in the range",
        expression: "leads_positive ÷ leads_contacted",
        window_rule: "As reply rate, restricted to replies a classifier labelled positive.",
        sample_floor: 100,
        reliability: "medium",
        headline_allowed: true,
        direction: Direction::HigherIsBetter,
        // Intent is a judgement. The human/auto split is header-deterministic
        // and is NOT badged; polarity is not, and is.
        always_badges: &[Badge::ClassifierDerived],
        caveat: Some(
            "Polarity is a classifier's judgement of intent. The reply itself is a fact; the \
             label on it is not.",
        ),
        cited: None,
        actions: REPLY_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "bounce_rate",
        title: "Bounce rate",
        formula: Formula::Rate,
        numerator_label: "hard bounces and policy, reputation or content blocks",
        denominator_label: "transmissions attempted",
        expression: "(hard_bounce + block) ÷ attempted",
        window_rule: "Soft bounces are excluded and reported separately: a soft bounce that later \
                      delivers is not a failure, and counting it as one makes the number \
                      permanently wrong.",
        sample_floor: 100,
        reliability: "high",
        headline_allowed: true,
        direction: Direction::LowerIsBetter,
        always_badges: &[],
        caveat: None,
        cited: None,
        actions: BOUNCE_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "complaint_rate",
        title: "Complaint rate",
        formula: Formula::Rate,
        numerator_label: "spam complaints received through a feedback loop or one-click \
                          unsubscribe",
        denominator_label: "transmissions a receiver accepted",
        expression: "complaint ÷ accepted",
        window_rule: "Counted where a feedback loop exists. Volume delivered to providers that \
                      publish no feedback is unmeasured for this metric — not clean.",
        sample_floor: 1000,
        reliability: "medium",
        headline_allowed: true,
        direction: Direction::LowerIsBetter,
        always_badges: &[Badge::ProviderGap],
        caveat: Some(
            "Gmail publishes no per-message feedback loop. Without Google Postmaster Tools \
             connected, Gmail recipients do not appear in this numerator at all.",
        ),
        cited: Some(CitedRange {
            target: COMPLAINT_TARGET,
            ceiling: Some(COMPLAINT_CEILING),
            source: "The large mailbox providers' published bulk-sender requirements, as seeded \
                     into the COMPLAINT protection rule",
            statement: "Stay below 0.1%. Never reach 0.3%. This product acts below the published \
                        ceiling, never at it.",
        }),
        actions: COMPLAINT_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "opportunity_rate",
        title: "Opportunity rate",
        formula: Formula::Rate,
        numerator_label: "deals created from a reply in the range",
        denominator_label: "leads first contacted in the range",
        expression: "opportunities ÷ leads_contacted",
        window_rule: "A deal is attributed to the campaign named by the workspace's attribution \
                      model. Changing the model changes this number without anything having \
                      happened.",
        sample_floor: 100,
        reliability: "medium",
        headline_allowed: true,
        direction: Direction::HigherIsBetter,
        always_badges: &[Badge::AttributionModel],
        caveat: None,
        cited: None,
        actions: REPLY_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "delivery_rate",
        title: "Delivery rate",
        formula: Formula::Rate,
        numerator_label: "transmissions a receiver accepted",
        denominator_label: "transmissions attempted",
        expression: "accepted ÷ attempted",
        window_rule: "Acceptance at the SMTP conversation, not placement. A message can be \
                      accepted and still land in spam; nothing in this product claims otherwise.",
        sample_floor: 100,
        reliability: "high",
        headline_allowed: true,
        direction: Direction::HigherIsBetter,
        always_badges: &[],
        caveat: Some(
            "Accepted is not the same as delivered to the inbox. No sender-side signal can tell \
             you where a message landed at a stranger's provider.",
        ),
        cited: None,
        actions: BOUNCE_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "unsubscribe_rate",
        title: "Unsubscribe rate",
        formula: Formula::Rate,
        numerator_label: "unsubscribes",
        denominator_label: "transmissions a receiver accepted",
        expression: "unsub ÷ accepted",
        window_rule: "Every opt-out method counts, including late ones. A late opt-out is honoured \
                      and flagged, because refusing it is worse than accepting it late.",
        sample_floor: 500,
        reliability: "high",
        headline_allowed: true,
        direction: Direction::LowerIsBetter,
        always_badges: &[],
        caveat: None,
        cited: None,
        actions: REPLY_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "open_rate",
        title: "Open rate (unreliable)",
        formula: Formula::Rate,
        numerator_label: "opens, of every classification",
        denominator_label: "transmissions a receiver accepted",
        expression: "(opens_human + opens_unclassified + opens_proxy) ÷ accepted",
        window_rule: "Counted from tracking-pixel fetches. Machine and proxy fetches are stored \
                      and reported separately rather than deleted, because deleting them removes \
                      the ability to explain the number later.",
        sample_floor: 100,
        reliability: "low",
        headline_allowed: false,
        direction: Direction::Neutral,
        always_badges: &[Badge::ProxyInflated],
        caveat: Some(
            "This number is inflated by an unmeasurable amount. Apple Mail Privacy Protection and \
             Gmail's image proxy fetch tracking images whether or not a person opened the \
             message. It is never a headline, never an input to rotation, ranking, variant \
             verdicts, alerting or client reports, and it should not be used to judge a campaign.",
        ),
        cited: None,
        actions: OPEN_ACTIONS,
        registry_version: 1,
    },
    MetricSpec {
        key: "sent",
        title: "Sent",
        formula: Formula::Count,
        numerator_label: "transmissions attempted",
        denominator_label: "",
        expression: "attempted",
        window_rule: "Counted by event date inside the range. Warmup traffic is excluded from \
                      every campaign statistic in this product.",
        sample_floor: 0,
        reliability: "high",
        headline_allowed: true,
        direction: Direction::Neutral,
        always_badges: &[],
        caveat: None,
        cited: None,
        actions: &[],
        registry_version: 1,
    },
    MetricSpec {
        key: "opportunity_value",
        title: "Opportunity value",
        formula: Formula::Currency,
        numerator_label: "value of deals created in the range, in minor units",
        denominator_label: "",
        expression: "opportunity_value_cents",
        window_rule: "As opportunity rate, and subject to the same attribution model.",
        sample_floor: 0,
        reliability: "medium",
        headline_allowed: true,
        direction: Direction::Neutral,
        always_badges: &[Badge::AttributionModel],
        caveat: None,
        cited: None,
        actions: &[],
        registry_version: 1,
    },
];

/// Find a spec by key.
#[must_use]
pub fn spec(key: &str) -> Option<&'static MetricSpec> {
    METRICS.iter().find(|metric| metric.key == key)
}

impl MetricSpec {
    /// The row this publishes into the `metric` table.
    #[must_use]
    pub const fn definition(&self) -> repo::MetricDefinition<'static> {
        repo::MetricDefinition {
            key: self.key,
            title: self.title,
            unit: match self.formula {
                Formula::Rate => "rate",
                Formula::Count => "count",
                Formula::Currency => "currency_cents",
            },
            numerator: self.numerator_label,
            denominator: match self.formula {
                Formula::Rate => Some(self.denominator_label),
                _ => None,
            },
            window_rule: self.window_rule,
            sample_floor: self.sample_floor,
            caveat: self.caveat,
            reliability: self.reliability,
            headline_allowed: self.headline_allowed,
            registry_version: self.registry_version,
        }
    }

    /// Pull this metric's numerator and denominator out of a measure bundle.
    #[must_use]
    pub const fn extract(&self, m: &repo::Measures) -> (i64, i64) {
        match self.key.as_bytes() {
            b"reply_rate" => (m.leads_replied, m.leads_contacted),
            b"positive_reply_rate" => (m.leads_positive, m.leads_contacted),
            b"bounce_rate" => (m.bounces_counted(), m.attempted),
            b"complaint_rate" => (m.complaint, m.accepted),
            b"opportunity_rate" => (m.opportunities, m.leads_contacted),
            b"delivery_rate" => (m.accepted, m.attempted),
            b"unsubscribe_rate" => (m.unsub, m.accepted),
            b"open_rate" => (m.opens_total(), m.accepted),
            b"sent" => (m.attempted, 0),
            b"opportunity_value" => (m.opportunity_value_cents, 0),
            _ => (0, 0),
        }
    }
}

// ── the computed metric ─────────────────────────────────────────────────────

/// The five slots, computed server-side.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Explanation {
    /// Slot 1, in words.
    pub what_this_counts: String,
    /// Slot 1's formula.
    pub formula: &'static str,
    /// Slot 1's anchor into the definitions page.
    pub definition_anchor: String,
    /// Slot 2. Non-collapsible in the UI when non-empty.
    pub what_can_distort_it: Vec<BadgeNote>,
    /// Slot 3, in words.
    pub compared_to_what: String,
    /// Slot 4 is fetched on drawer open, not embedded: ten tiles would
    /// otherwise pay for ten decompositions nobody opened.
    pub what_moved_it_available: bool,
    /// Slot 5. Zero rows is a valid state.
    pub what_to_do: Vec<ActionRow>,
    /// The sentence rendered when slot 5 is empty.
    pub nothing_to_do: Option<&'static str>,
}

/// A badge with its fixed text, so the client never has to know the set.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct BadgeNote {
    /// Which badge.
    pub badge: Badge,
    /// Its fixed explanation.
    pub explanation: &'static str,
    /// Its fixed fix path, or empty.
    pub fix_path: &'static str,
}

/// One number, and everything needed to read it without asking a chatbot.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricValue {
    /// Always `"metric"`.
    pub object: &'static str,
    /// The registry key.
    pub key: &'static str,
    /// Human title.
    pub title: &'static str,
    /// `rate`, `count` or `currency_cents`.
    pub unit: &'static str,
    /// The value. `None` when the denominator is zero — the client renders the
    /// no-data state, never `0%`.
    pub value: Option<f64>,
    /// The numerator's count.
    pub numerator: i64,
    /// Its label.
    pub numerator_label: &'static str,
    /// The denominator's count. Zero for a count metric.
    pub denominator: i64,
    /// Its label.
    pub denominator_label: &'static str,
    /// The rate rendered with its denominator: `3.4% · 142 of 4,180`. Never the
    /// percentage alone.
    pub formatted: String,
    /// `high`, `medium` or `low`.
    pub reliability: &'static str,
    /// Whether this may lead a response ordering. Open rate may not.
    pub headline_allowed: bool,
    /// Which way is better.
    pub direction: Direction,
    /// What can distort it.
    pub badges: Vec<Badge>,
    /// What good looks like.
    pub baseline: Baseline,
    /// The period-over-period change.
    pub delta: Option<Delta>,
    /// Whether this one is good.
    pub verdict: Verdict,
    /// Why it reached that verdict, in words.
    pub verdict_reason: String,
    /// The definition hash, hex-encoded, so two screens can prove they agree.
    pub definition_hash: String,
    /// The end of the window this was computed over.
    pub as_of: DateTime<Utc>,
    /// How far behind the rollup was.
    pub rollup_lag_seconds: i64,
    /// The five slots.
    pub explanation: Explanation,
}

/// A rate and its inputs, or nothing when the denominator is zero.
///
/// `None` rather than `0.0` on purpose: a rate with no denominator is not zero,
/// and rendering it as zero is the single most common lie in a dashboard.
#[must_use]
pub fn rate(numerator: i64, denominator: i64) -> Option<f64> {
    if denominator <= 0 {
        return None;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "counts here are message volumes; f64 is exact to 2^53 and no workspace will send nine quadrillion messages"
    )]
    Some(numerator as f64 / denominator as f64)
}

/// The two-proportion z statistic for `a` versus `b`.
///
/// Returns `None` when either sample is empty or the pooled variance is zero,
/// which is the honest answer rather than an infinity.
#[must_use]
pub fn two_proportion_z(
    numerator_a: i64,
    denominator_a: i64,
    numerator_b: i64,
    denominator_b: i64,
) -> Option<f64> {
    if denominator_a <= 0 || denominator_b <= 0 {
        return None;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "message volumes are far below f64's exact-integer limit"
    )]
    let (na, da, nb, db) = (
        numerator_a as f64,
        denominator_a as f64,
        numerator_b as f64,
        denominator_b as f64,
    );
    let pooled = (na + nb) / (da + db);
    let variance = pooled * (1.0 - pooled) * (1.0 / da + 1.0 / db);
    if variance <= f64::EPSILON {
        return None;
    }
    Some((na / da - nb / db) / variance.sqrt())
}

/// Format a count with thousands separators, without pulling in a locale crate.
#[must_use]
pub fn thousands(value: i64) -> String {
    let negative = value < 0;
    let digits = value.unsigned_abs().to_string();
    // `checked_div`, not `/`: the workspace denies bare integer division, and
    // the denial is worth keeping even where the divisor is the literal 3.
    let groups = digits.len().checked_div(3).unwrap_or(0);
    let mut out = String::with_capacity(digits.len().saturating_add(groups).saturating_add(1));
    let leading = digits.len() % 3;
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && index % 3 == leading {
            out.push(',');
        }
        out.push(ch);
    }
    if negative { format!("-{out}") } else { out }
}

// ── the service ─────────────────────────────────────────────────────────────

/// What can go wrong reading analytics.
#[derive(Debug, thiserror::Error)]
pub enum AnalyticsError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The caller's role or key does not permit this.
    #[error("{0}")]
    Auth(#[from] AuthError),
    /// The requested range is backwards or longer than [`MAX_RANGE_DAYS`].
    #[error("{0}")]
    Range(String),
    /// The requested timezone is not an IANA zone.
    #[error("unknown timezone `{0}`")]
    Timezone(String),
    /// Nothing matched.
    #[error("{0} not found")]
    NotFound(&'static str),
}

/// A resolved reporting window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// First day, inclusive.
    pub from: NaiveDate,
    /// Last day, inclusive.
    pub to: NaiveDate,
    /// The zone the days were resolved in.
    pub timezone: chrono_tz::Tz,
}

impl Window {
    /// Build a window, refusing anything backwards or absurd.
    pub fn new(from: NaiveDate, to: NaiveDate, timezone: &str) -> Result<Self, AnalyticsError> {
        let tz: chrono_tz::Tz = timezone
            .parse()
            .map_err(|_| AnalyticsError::Timezone(timezone.to_owned()))?;
        if to < from {
            return Err(AnalyticsError::Range(
                "the range ends before it starts".to_owned(),
            ));
        }
        let span = (to - from).num_days().saturating_add(1);
        if span > MAX_RANGE_DAYS {
            return Err(AnalyticsError::Range(format!(
                "the range is {span} days; the maximum is {MAX_RANGE_DAYS}"
            )));
        }
        Ok(Self {
            from,
            to,
            timezone: tz,
        })
    }

    /// The default window ending today in the given zone.
    pub fn default_ending(today: NaiveDate, timezone: &str) -> Result<Self, AnalyticsError> {
        let from = today
            .checked_sub_signed(Duration::days(DEFAULT_WINDOW_DAYS.saturating_sub(1)))
            .unwrap_or(today);
        Self::new(from, today, timezone)
    }

    /// How many days the window spans.
    #[must_use]
    pub fn days(&self) -> i64 {
        (self.to - self.from).num_days().saturating_add(1)
    }

    /// The immediately prior window of equal length.
    ///
    /// Weekday-aligned by construction: shifting by a whole number of days of
    /// the same length preserves weekday composition whenever the length is a
    /// multiple of seven, which is why the default is 28 and not 30.
    #[must_use]
    pub fn prior(&self) -> Self {
        let span = Duration::days(self.days());
        Self {
            from: self.from.checked_sub_signed(span).unwrap_or(self.from),
            to: self.to.checked_sub_signed(span).unwrap_or(self.to),
            timezone: self.timezone,
        }
    }

    /// Whether the window's last day is still accumulating.
    #[must_use]
    pub fn is_partial(&self, today: NaiveDate) -> bool {
        self.to >= today
    }
}

/// Reads over the rollup, and the explanations that make them legible.
#[derive(Debug, Clone)]
pub struct AnalyticsService {
    ctx: AppCtx,
}

/// A workspace overview: the tiles, the series, and the honesty metadata.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Overview {
    /// Always `"analytics_overview"`.
    pub object: &'static str,
    /// The window, echoed so a screenshot is self-describing.
    pub from: NaiveDate,
    /// Last day, inclusive.
    pub to: NaiveDate,
    /// The zone the days were bucketed in.
    pub timezone: String,
    /// The raw counters, for a client that wants to compute its own thing.
    pub measures: repo::Measures,
    /// The tiles, headline-eligible ones first, open rate always last.
    pub metrics: Vec<MetricValue>,
    /// How far behind the rollup is.
    pub rollup_lag_seconds: i64,
    /// The instant the numbers are current as of.
    pub as_of: DateTime<Utc>,
}

/// A daily series point.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SeriesPoint {
    /// The local day.
    pub day: NaiveDate,
    /// Its counters.
    pub measures: repo::Measures,
}

/// One row of the movers table.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Mover {
    /// The segment's id, or `null` for the "everything else" row.
    pub segment_id: Option<uuid::Uuid>,
    /// The step index, for the step/variant dimension.
    pub segment_index: Option<i16>,
    /// A stable label the client can resolve to a name.
    pub label: String,
    /// Its rate this window.
    pub rate_now: Option<f64>,
    /// Its rate the prior window.
    pub rate_before: Option<f64>,
    /// Its share of volume this window.
    pub weight_now: f64,
    /// Its share of volume the prior window.
    pub weight_before: f64,
    /// The part of the total change this segment's own rate caused.
    pub rate_effect: f64,
    /// The part caused by this segment's share of volume changing.
    pub mix_effect: f64,
    /// Their sum. The ranking key, by absolute value.
    pub contribution: f64,
}

/// "What moved it", for one metric over one dimension.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Decomposition {
    /// Always `"decomposition"`.
    pub object: &'static str,
    /// Which metric.
    pub metric_key: &'static str,
    /// Which dimension. One at a time, never mixed.
    pub dimension: &'static str,
    /// The overall change being explained.
    pub total_delta: f64,
    /// The rows, biggest absolute contribution first, plus "everything else".
    pub movers: Vec<Mover>,
    /// The sum of every contribution. Must equal `total_delta` to within
    /// [`RECONCILIATION_TOLERANCE`].
    pub reconciled_total: f64,
    /// Whether it balanced. A `false` here is a bug in this function, and it is
    /// reported rather than hidden.
    pub reconciles: bool,
    /// The sentence the UI prints under the table.
    pub reconciliation_note: String,
}

/// How far the decomposition may drift from the headline delta before it is
/// declared broken. Floating-point summation over a few hundred segments, not a
/// tolerance for being wrong.
pub const RECONCILIATION_TOLERANCE: f64 = 1e-9;

impl AnalyticsService {
    /// Bind the service to a context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Publish the metric catalogue into the `metric` table.
    ///
    /// Called from the head of every `analytics_rollup` tick
    /// (`jobs::analytics_rollup::AnalyticsRollupTick::run`). It is an upsert of
    /// a constant, so running it on every node every thirty seconds is free and
    /// idempotent, and it is the only writer `metric` has: no migration seeds
    /// the table, so [`Self::definitions`] — and `GET /reports/definitions`
    /// above it, whose preamble promises "these are the exact definitions every
    /// number in this workspace is computed from" — answers with an empty list
    /// on any instance where this has never run.
    ///
    /// Deliberately **not** hung off process start. `outhey serve` and
    /// `outhey worker` are separate processes and only the worker runs ticks;
    /// a boot-time publish would make the registry's presence depend on which
    /// binary an operator happened to start first.
    pub async fn publish_registry(&self) -> Result<usize, AnalyticsError> {
        let scope = Scope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let now = self.ctx.now();
        for metric in METRICS {
            repo::upsert_metric(&mut conn, &metric.definition(), now).await?;
        }
        Ok(METRICS.len())
    }

    /// The workspace overview.
    pub async fn overview(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        window: Window,
    ) -> Result<Overview, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;

        let current = repo::workspace_totals(&mut conn, workspace, window.from, window.to).await?;
        let prior_window = window.prior();
        let prior =
            repo::workspace_totals(&mut conn, workspace, prior_window.from, prior_window.to)
                .await?;
        let watermark = repo::watermark(&mut conn, workspace).await?;
        let lag = i64::from(watermark.last_lag_seconds.unwrap_or(0));

        let now = self.ctx.now();
        let today = now.date_naive();
        let metrics = Self::tiles(&current, &prior, window, today, lag, now);

        Ok(Overview {
            object: "analytics_overview",
            from: window.from,
            to: window.to,
            timezone: window.timezone.to_string(),
            measures: current,
            metrics,
            rollup_lag_seconds: lag,
            as_of: now,
        })
    }

    /// One campaign's overview.
    pub async fn campaign_overview(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        campaign: CampaignId,
        window: Window,
    ) -> Result<Overview, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;

        let current =
            repo::campaign_totals(&mut conn, workspace, campaign, window.from, window.to).await?;
        let prior_window = window.prior();
        let prior = repo::campaign_totals(
            &mut conn,
            workspace,
            campaign,
            prior_window.from,
            prior_window.to,
        )
        .await?;
        let watermark = repo::watermark(&mut conn, workspace).await?;
        let lag = i64::from(watermark.last_lag_seconds.unwrap_or(0));

        let now = self.ctx.now();
        let today = now.date_naive();
        let metrics = Self::tiles(&current, &prior, window, today, lag, now);

        Ok(Overview {
            object: "analytics_overview",
            from: window.from,
            to: window.to,
            timezone: window.timezone.to_string(),
            measures: current,
            metrics,
            rollup_lag_seconds: lag,
            as_of: now,
        })
    }

    /// One mailbox's overview.
    pub async fn mailbox_overview(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        mailbox: MailboxId,
        window: Window,
    ) -> Result<Overview, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;

        let current =
            repo::mailbox_totals(&mut conn, workspace, mailbox, window.from, window.to).await?;
        let prior_window = window.prior();
        let prior = repo::mailbox_totals(
            &mut conn,
            workspace,
            mailbox,
            prior_window.from,
            prior_window.to,
        )
        .await?;
        let watermark = repo::watermark(&mut conn, workspace).await?;
        let lag = i64::from(watermark.last_lag_seconds.unwrap_or(0));

        let now = self.ctx.now();
        let today = now.date_naive();
        let metrics = Self::tiles(&current, &prior, window, today, lag, now);

        Ok(Overview {
            object: "analytics_overview",
            from: window.from,
            to: window.to,
            timezone: window.timezone.to_string(),
            measures: current,
            metrics,
            rollup_lag_seconds: lag,
            as_of: now,
        })
    }

    /// A daily series for the workspace, or for one campaign or mailbox.
    pub async fn series(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        campaign: Option<CampaignId>,
        mailbox: Option<MailboxId>,
        window: Window,
    ) -> Result<Vec<SeriesPoint>, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;

        let rows = match (campaign, mailbox) {
            (Some(id), _) => {
                repo::campaign_daily(&mut conn, workspace, id, window.from, window.to).await?
            }
            (None, Some(id)) => {
                repo::mailbox_daily(&mut conn, workspace, id, window.from, window.to).await?
            }
            (None, None) => {
                repo::workspace_daily(&mut conn, workspace, window.from, window.to).await?
            }
        };

        Ok(rows
            .into_iter()
            .map(|row| SeriesPoint {
                day: row.day,
                measures: row.measures,
            })
            .collect())
    }

    /// "What moved it" for one metric over one dimension.
    ///
    /// The identity is
    /// `ΔR = Σᵢ wᵢᴮ(rᵢᴮ − rᵢᴬ) + Σᵢ (rᵢᴬ − Rᴬ)(wᵢᴮ − wᵢᴬ)`, and it only holds
    /// **within one partition of the volume**. Ranking a campaign row and a
    /// mailbox row together under one reconciliation line double-counts and
    /// cannot balance, which is why the dimension is a parameter and not a
    /// union.
    pub async fn decomposition(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        metric_key: &str,
        dimension: repo::Dimension,
        campaign: Option<CampaignId>,
        window: Window,
    ) -> Result<Decomposition, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let metric = spec(metric_key).ok_or(AnalyticsError::NotFound("metric"))?;
        if metric.formula != Formula::Rate {
            return Err(AnalyticsError::Range(
                "a decomposition explains a rate; a count has nothing to decompose".to_owned(),
            ));
        }

        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;
        let prior_window = window.prior();

        let now_rows = repo::segment_totals(
            &mut conn,
            workspace,
            dimension,
            campaign,
            window.from,
            window.to,
        )
        .await?;
        let before_rows = repo::segment_totals(
            &mut conn,
            workspace,
            dimension,
            campaign,
            prior_window.from,
            prior_window.to,
        )
        .await?;

        Ok(decompose(metric, &now_rows, &before_rows))
    }

    /// One message's full life, with its verbatim evidence.
    ///
    /// `include_addresses` is decided by the caller from the principal's
    /// permissions: counts, codes, taxonomy classes and timelines are available
    /// to anyone who may read analytics, but the recipient's address is lead
    /// data and needs [`Permission::LeadRead`].
    pub async fn message_timeline(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        send: ScheduledSendId,
    ) -> Result<repo::MessageTimeline, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let timeline = repo::message_timeline(&mut conn, tenant.workspace_id, send).await?;
        Ok(timeline)
    }

    /// The verbatim SMTP transcript for one attempt.
    ///
    /// `Ok(None)` means it was never captured or has been purged. The caller
    /// must say which; an empty tab is the failure this whole surface exists to
    /// prevent.
    pub async fn transcript(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        attempt: uuid::Uuid,
    ) -> Result<Option<repo::TranscriptRow>, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let row = repo::transcript_for_attempt(&mut conn, tenant.workspace_id, attempt).await?;
        Ok(row)
    }

    /// A mailbox's health, with every input, weight and contribution.
    pub async fn mailbox_health(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        mailbox: MailboxId,
    ) -> Result<MailboxHealth, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let workspace = tenant.workspace_id;

        let signals = repo::mailbox_health_signals(&mut conn, workspace, mailbox).await?;
        let ladder = repo::rotation_ladder(&mut conn, workspace, mailbox).await?;
        Ok(MailboxHealth::assemble(mailbox, signals, ladder))
    }

    /// The alert feed.
    pub async fn incidents(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        open_only: bool,
        limit: i64,
    ) -> Result<Vec<repo::IncidentRow>, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let rows = repo::list_incidents(
            &mut conn,
            tenant.workspace_id,
            open_only,
            limit.clamp(1, 500),
        )
        .await?;
        Ok(rows)
    }

    /// One incident, as a permanent record.
    pub async fn incident(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: IncidentId,
    ) -> Result<repo::IncidentRow, AnalyticsError> {
        tenant.require(principal, Permission::AnalyticsRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let row = repo::incident(&mut conn, tenant.workspace_id, id).await?;
        Ok(row)
    }

    /// The published definitions, so a dashboard cannot silently disagree.
    pub async fn definitions(&self) -> Result<Vec<repo::MetricRow>, AnalyticsError> {
        let scope = Scope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = repo::list_metrics(&mut conn).await?;
        Ok(rows)
    }

    /// Build every tile for one measure bundle. See [`metric_tiles`].
    fn tiles(
        current: &repo::Measures,
        prior: &repo::Measures,
        window: Window,
        today: NaiveDate,
        lag: i64,
        now: DateTime<Utc>,
    ) -> Vec<MetricValue> {
        metric_tiles(current, prior, window, today, lag, now)
    }
}

/// Build every tile for one measure bundle.
///
/// Ordered headline-eligible first, and open rate is forced last whatever its
/// value: `open_rate` is never the headline metric in any response ordering
/// (design-api.md §4.20), and enforcing that here rather than in the client is
/// what makes it true for the API too.
///
/// Free function, and public, because the authenticated overview is no longer
/// the only caller: `services::share` renders the same tiles for a public share
/// link and must not get its own copy of the ordering rule. A second copy would
/// be free to disagree, and the disagreement would be "open rate is the first
/// thing an agency's client sees" — the one placement the product promises
/// never to make.
#[allow(
    clippy::too_many_arguments,
    reason = "the same six inputs `build_metric` takes, forwarded once per metric"
)]
#[must_use]
pub fn metric_tiles(
    current: &repo::Measures,
    prior: &repo::Measures,
    window: Window,
    today: NaiveDate,
    lag: i64,
    now: DateTime<Utc>,
) -> Vec<MetricValue> {
    let mut values: Vec<MetricValue> = METRICS
        .iter()
        .map(|metric| build_metric(metric, current, prior, window, today, lag, now))
        .collect();
    values.sort_by_key(|value| u8::from(!value.headline_allowed));
    values
}

/// Build one [`MetricValue`] from its spec and two windows of counters.
///
/// Free function rather than a method so the whole computation is testable with
/// no context, no pool and no database — which is how the honesty rules below
/// stay tested rather than asserted in a comment.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent input to the computation; bundling them would only rename the same seven values"
)]
#[allow(
    clippy::too_many_lines,
    reason = "the five explanation slots are computed in one place on purpose; splitting them into five helpers would hide that a metric which fills only four of them is a bug"
)]
#[must_use]
pub fn build_metric(
    metric: &'static MetricSpec,
    current: &repo::Measures,
    prior: &repo::Measures,
    window: Window,
    today: NaiveDate,
    lag: i64,
    now: DateTime<Utc>,
) -> MetricValue {
    let (numerator, denominator) = metric.extract(current);
    let (prior_numerator, prior_denominator) = metric.extract(prior);

    let value = match metric.formula {
        Formula::Rate => rate(numerator, denominator),
        #[allow(
            clippy::cast_precision_loss,
            reason = "a count rendered as f64 for a uniform wire shape; exact below 2^53"
        )]
        Formula::Count | Formula::Currency => Some(numerator as f64),
    };

    // ── badges ──────────────────────────────────────────────────────────────
    let mut badges: Vec<Badge> = metric.always_badges.to_vec();
    if metric.formula == Formula::Rate && denominator < i64::from(metric.sample_floor) {
        badges.push(Badge::LowN);
    }
    if window.is_partial(today) {
        badges.push(Badge::PartialWindow);
    }
    if lag > STALE_LAG_SECONDS {
        badges.push(Badge::Stale);
    }
    if (metric.key == "open_rate" || metric.key == "click_rate")
        && current.opens_total() == 0
        && current.accepted > 0
    {
        // Nothing was recorded across real volume: the only honest reading is
        // that tracking is off, not that nobody opened anything.
        badges.push(Badge::TrackingOff);
    }
    badges.sort_unstable();
    badges.dedup();

    // ── baseline ────────────────────────────────────────────────────────────
    let baseline = metric.cited.map_or_else(
        || {
            if prior_denominator > 0 {
                Baseline::OwnTrailing {
                    value: rate(prior_numerator, prior_denominator),
                    denominator: prior_denominator,
                    note: "Your baseline, not an industry benchmark.",
                }
            } else {
                Baseline::None {
                    reason: "The prior window has no volume to compare against, so there is no \
                             baseline yet. This is your first data, not a bad result.",
                }
            }
        },
        |cited| Baseline::Cited {
            target: cited.target,
            ceiling: cited.ceiling,
            source: cited.source,
            statement: cited.statement,
        },
    );

    // ── delta ───────────────────────────────────────────────────────────────
    let delta = if metric.formula == Formula::Rate {
        build_delta(
            metric,
            numerator,
            denominator,
            prior_numerator,
            prior_denominator,
        )
    } else {
        None
    };

    // ── verdict ─────────────────────────────────────────────────────────────
    let (verdict, verdict_reason) = judge(metric, value, denominator, delta.as_ref());

    // ── formatting ──────────────────────────────────────────────────────────
    let formatted = match (metric.formula, value) {
        (Formula::Rate, Some(v)) => format!(
            "{:.2}% · {} of {}",
            v * 100.0,
            thousands(numerator),
            thousands(denominator)
        ),
        (Formula::Rate, None) => "no data · 0 of 0".to_owned(),
        (Formula::Count, _) => thousands(numerator),
        (Formula::Currency, _) => format!("{} (minor units)", thousands(numerator)),
    };

    // ── the five slots ──────────────────────────────────────────────────────
    let what_this_counts = match metric.formula {
        Formula::Rate => format!(
            "{} ({}) divided by {} ({}).",
            metric.numerator_label,
            thousands(numerator),
            metric.denominator_label,
            thousands(denominator)
        ),
        Formula::Count | Formula::Currency => {
            format!("{} ({}).", metric.numerator_label, thousands(numerator))
        }
    };

    let compared_to_what = describe_baseline(&baseline, delta.as_ref(), metric);

    let actions: Vec<ActionRow> = if verdict == Verdict::Healthy {
        Vec::new()
    } else {
        metric.actions.to_vec()
    };
    let nothing_to_do = actions.is_empty().then_some(
        "Nothing to change. This metric is within your normal range. You can watch it and be told \
         if that stops being true.",
    );

    MetricValue {
        object: "metric",
        key: metric.key,
        title: metric.title,
        unit: match metric.formula {
            Formula::Rate => "rate",
            Formula::Count => "count",
            Formula::Currency => "currency_cents",
        },
        value,
        numerator,
        numerator_label: metric.numerator_label,
        denominator,
        denominator_label: metric.denominator_label,
        formatted,
        reliability: metric.reliability,
        headline_allowed: metric.headline_allowed,
        direction: metric.direction,
        explanation: Explanation {
            what_this_counts,
            formula: metric.expression,
            definition_anchor: format!("/measure/definitions#{}", metric.key),
            what_can_distort_it: badges
                .iter()
                .map(|badge| BadgeNote {
                    badge: *badge,
                    explanation: badge.explanation(),
                    fix_path: badge.fix_path(),
                })
                .collect(),
            compared_to_what,
            what_moved_it_available: metric.formula == Formula::Rate,
            what_to_do: actions,
            nothing_to_do,
        },
        badges,
        baseline,
        delta,
        verdict,
        verdict_reason,
        definition_hash: hex_encode(&metric.definition().hash()),
        as_of: now,
        rollup_lag_seconds: lag,
    }
}

/// The period-over-period delta, with the significance verdict in words.
fn build_delta(
    metric: &MetricSpec,
    numerator: i64,
    denominator: i64,
    prior_numerator: i64,
    prior_denominator: i64,
) -> Option<Delta> {
    let now_value = rate(numerator, denominator)?;
    let before_value = rate(prior_numerator, prior_denominator)?;
    let absolute = now_value - before_value;
    let relative = (before_value > f64::EPSILON).then(|| absolute / before_value);

    let z =
        two_proportion_z(numerator, denominator, prior_numerator, prior_denominator).unwrap_or(0.0);
    let floor = i64::from(metric.sample_floor);
    let sample_gate_met = denominator >= floor && prior_denominator >= floor;
    let significant = sample_gate_met && z.abs() > Z_CRITICAL_95;

    let verdict = if !sample_gate_met {
        format!(
            "Not enough data to call this a change. This metric needs {} in each window before a \
             move means anything; this window has {} and the one before it had {}.",
            thousands(floor),
            thousands(denominator),
            thousands(prior_denominator)
        )
    } else if significant {
        let better = match metric.direction {
            Direction::HigherIsBetter => absolute > 0.0,
            Direction::LowerIsBetter => absolute < 0.0,
            Direction::Neutral => true,
        };
        format!(
            "A real change: {:+.2} percentage points against the prior window of equal length \
             (z = {z:.2}, p < 0.05). This is {}.",
            absolute * 100.0,
            if matches!(metric.direction, Direction::Neutral) {
                "a movement, with no better or worse direction"
            } else if better {
                "the direction you want"
            } else {
                "the wrong direction"
            }
        )
    } else {
        format!(
            "Within normal variation: {:+.2} percentage points, which this much data cannot \
             distinguish from noise (z = {z:.2}).",
            absolute * 100.0
        )
    };

    Some(Delta {
        absolute,
        relative,
        z,
        significant,
        verdict,
    })
}

/// Decide whether this particular number is good, and say why.
#[allow(
    clippy::too_many_lines,
    reason = "one function per verdict path would scatter the four ways a number can be judged across four places, and the whole point is that they are exhaustive"
)]
fn judge(
    metric: &MetricSpec,
    value: Option<f64>,
    denominator: i64,
    delta: Option<&Delta>,
) -> (Verdict, String) {
    let Some(value) = value else {
        return (
            Verdict::NotReadable,
            "There is nothing in the denominator, so there is no rate. This is an absence of \
             data, not a zero."
                .to_owned(),
        );
    };

    if metric.formula != Formula::Rate {
        return (
            Verdict::Healthy,
            "A count has no good or bad; it is the input to the rates below it.".to_owned(),
        );
    }

    if denominator < i64::from(metric.sample_floor) {
        return (
            Verdict::NotReadable,
            format!(
                "Too early to read. This metric needs {} in the denominator before it is \
                 evidence; it has {}.",
                thousands(i64::from(metric.sample_floor)),
                thousands(denominator)
            ),
        );
    }

    if let Some(cited) = metric.cited {
        let over_ceiling = cited.ceiling.is_some_and(|ceiling| match metric.direction {
            Direction::LowerIsBetter => value >= ceiling,
            Direction::HigherIsBetter => value <= ceiling,
            Direction::Neutral => false,
        });
        let over_target = match metric.direction {
            Direction::LowerIsBetter => value > cited.target,
            Direction::HigherIsBetter => value < cited.target,
            Direction::Neutral => false,
        };
        return if over_ceiling {
            (
                Verdict::Acting,
                format!(
                    "Past the published ceiling. {} Yours is {:.3}%.",
                    cited.statement,
                    value * 100.0
                ),
            )
        } else if over_target {
            (
                Verdict::Watch,
                format!(
                    "Past the figure to stay under, but below the ceiling. {} Yours is {:.3}%.",
                    cited.statement,
                    value * 100.0
                ),
            )
        } else {
            (
                Verdict::Healthy,
                format!(
                    "Within the published requirement. {} Yours is {:.3}%.",
                    cited.statement,
                    value * 100.0
                ),
            )
        };
    }

    // No cited range: the operator's own trend is the only honest baseline.
    match delta {
        Some(d) if d.significant => {
            let worse = match metric.direction {
                Direction::HigherIsBetter => d.absolute < 0.0,
                Direction::LowerIsBetter => d.absolute > 0.0,
                Direction::Neutral => false,
            };
            if worse {
                (
                    Verdict::Watch,
                    format!(
                        "Significantly worse than your own prior window ({:+.2} percentage \
                         points). There is no industry benchmark for this metric, so your own \
                         trend is the baseline.",
                        d.absolute * 100.0
                    ),
                )
            } else {
                (
                    Verdict::Healthy,
                    format!(
                        "Significantly better than your own prior window ({:+.2} percentage \
                         points). There is no industry benchmark for this metric, so your own \
                         trend is the baseline.",
                        d.absolute * 100.0
                    ),
                )
            }
        }
        _ => (
            Verdict::Healthy,
            "In line with your own prior window. There is no industry benchmark for this metric \
             that we are willing to publish, so your own trend is the baseline."
                .to_owned(),
        ),
    }
}

/// Slot 3, in words.
fn describe_baseline(baseline: &Baseline, delta: Option<&Delta>, metric: &MetricSpec) -> String {
    let head = match baseline {
        Baseline::Cited {
            source, statement, ..
        } => format!("{statement} Source: {source}."),
        Baseline::OwnTrailing {
            value, denominator, ..
        } => match value {
            Some(v) => format!(
                "Your baseline, not an industry benchmark: {:.2}% over the immediately prior \
                 window of equal length, on {} in the denominator.",
                v * 100.0,
                thousands(*denominator)
            ),
            None => "Your baseline, not an industry benchmark: the prior window had no rate to \
                     compare against."
                .to_owned(),
        },
        Baseline::None { reason } => (*reason).to_owned(),
    };
    match delta {
        Some(d) => format!("{head} {}", d.verdict),
        None => match metric.formula {
            Formula::Rate => format!("{head} There is no prior window to compare against."),
            Formula::Count | Formula::Currency => head,
        },
    }
}

/// The rate/mix decomposition, reconciled.
#[allow(
    clippy::too_many_lines,
    reason = "the identity only balances if every segment is handled in one pass; a helper per term would make the reconciliation assertion untestable"
)]
#[must_use]
pub fn decompose(
    metric: &'static MetricSpec,
    now_rows: &[repo::SegmentMeasures],
    before_rows: &[repo::SegmentMeasures],
) -> Decomposition {
    // Index the prior window by the same key the current window uses.
    let before: BTreeMap<(uuid::Uuid, i16), &repo::SegmentMeasures> = before_rows
        .iter()
        .map(|row| ((row.segment_id, row.segment_index), row))
        .collect();
    let now: BTreeMap<(uuid::Uuid, i16), &repo::SegmentMeasures> = now_rows
        .iter()
        .map(|row| ((row.segment_id, row.segment_index), row))
        .collect();

    let total_now: i64 = now_rows
        .iter()
        .map(|row| metric.extract(&row.measures).1)
        .sum();
    let total_before: i64 = before_rows
        .iter()
        .map(|row| metric.extract(&row.measures).1)
        .sum();

    let overall_now = {
        let numerator: i64 = now_rows
            .iter()
            .map(|row| metric.extract(&row.measures).0)
            .sum();
        rate(numerator, total_now)
    };
    let overall_before = {
        let numerator: i64 = before_rows
            .iter()
            .map(|row| metric.extract(&row.measures).0)
            .sum();
        rate(numerator, total_before)
    };
    let total_delta = match (overall_now, overall_before) {
        (Some(a), Some(b)) => a - b,
        _ => 0.0,
    };

    #[allow(
        clippy::cast_precision_loss,
        reason = "volumes are message counts, exact in f64 below 2^53"
    )]
    let (total_now_f, total_before_f) = (total_now as f64, total_before as f64);

    let base_rate = overall_before.unwrap_or(0.0);
    let keys: std::collections::BTreeSet<(uuid::Uuid, i16)> =
        now.keys().chain(before.keys()).copied().collect();

    let mut movers = Vec::with_capacity(keys.len());
    let mut everything_else = Mover {
        segment_id: None,
        segment_index: None,
        label: "everything else".to_owned(),
        rate_now: None,
        rate_before: None,
        weight_now: 0.0,
        weight_before: 0.0,
        rate_effect: 0.0,
        mix_effect: 0.0,
        contribution: 0.0,
    };

    for key in keys {
        let (numerator_now, denominator_now) = now
            .get(&key)
            .map_or((0, 0), |row| metric.extract(&row.measures));
        let (numerator_before, denominator_before) = before
            .get(&key)
            .map_or((0, 0), |row| metric.extract(&row.measures));

        #[allow(
            clippy::cast_precision_loss,
            reason = "volumes are message counts, exact in f64 below 2^53"
        )]
        let (dn, db) = (denominator_now as f64, denominator_before as f64);
        let weight_now = if total_now_f > 0.0 {
            dn / total_now_f
        } else {
            0.0
        };
        let weight_before = if total_before_f > 0.0 {
            db / total_before_f
        } else {
            0.0
        };

        let rate_now = rate(numerator_now, denominator_now);
        let rate_before = rate(numerator_before, denominator_before);

        // A segment absent from one window contributes its other window's rate
        // against the overall base rate; using 0.0 would attribute a fictional
        // collapse to a campaign that simply had not started yet.
        let r_now = rate_now.unwrap_or(base_rate);
        let r_before = rate_before.unwrap_or(base_rate);

        let rate_effect = weight_now * (r_now - r_before);
        let mix_effect = (r_before - base_rate) * (weight_now - weight_before);
        let contribution = rate_effect + mix_effect;

        let mover = Mover {
            segment_id: Some(key.0),
            segment_index: (key.1 >= 0).then_some(key.1),
            label: key.0.to_string(),
            rate_now,
            rate_before,
            weight_now,
            weight_before,
            rate_effect,
            mix_effect,
            contribution,
        };

        // Low-volume segments stay in "everything else" so noise cannot top the
        // ranking. They are still counted, which is what keeps the sum honest.
        if weight_now < MOVER_MIN_VOLUME_SHARE && weight_before < MOVER_MIN_VOLUME_SHARE {
            everything_else.rate_effect += rate_effect;
            everything_else.mix_effect += mix_effect;
            everything_else.contribution += contribution;
            everything_else.weight_now += weight_now;
            everything_else.weight_before += weight_before;
        } else {
            movers.push(mover);
        }
    }

    movers.sort_by(|a, b| {
        b.contribution
            .abs()
            .partial_cmp(&a.contribution.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Anything past the top rows joins "everything else" rather than vanishing.
    for extra in movers.split_off(movers.len().min(MOVER_ROWS)) {
        everything_else.rate_effect += extra.rate_effect;
        everything_else.mix_effect += extra.mix_effect;
        everything_else.contribution += extra.contribution;
        everything_else.weight_now += extra.weight_now;
        everything_else.weight_before += extra.weight_before;
    }
    if everything_else.contribution.abs() > 0.0
        || everything_else.weight_now > 0.0
        || everything_else.weight_before > 0.0
    {
        movers.push(everything_else);
    }

    let reconciled_total: f64 = movers.iter().map(|mover| mover.contribution).sum();
    let reconciles = (reconciled_total - total_delta).abs() <= RECONCILIATION_TOLERANCE;

    Decomposition {
        object: "decomposition",
        metric_key: metric.key,
        dimension: "",
        total_delta,
        movers,
        reconciled_total,
        reconciles,
        reconciliation_note: if reconciles {
            format!(
                "These contributions add to {:+.4} percentage points, which is the whole change. \
                 Nothing is unaccounted for.",
                total_delta * 100.0
            )
        } else {
            format!(
                "These contributions add to {:+.4} percentage points against a headline change of \
                 {:+.4}. They should be equal; the difference is reported rather than hidden.",
                reconciled_total * 100.0,
                total_delta * 100.0
            )
        },
    }
}

// ── mailbox health, auditable ───────────────────────────────────────────────

/// One rung with its arithmetic made visible.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LadderRung {
    /// Position.
    pub rung_index: i16,
    /// Which signal.
    pub signal_key: String,
    /// The multiplier, or `None` for UNMEASURED. Rendered as an em dash, never
    /// as 1.00: treating an unmeasured signal as neutral is the optimism the
    /// whole design refuses.
    pub multiplier: Option<f64>,
    /// The running weight after this rung.
    pub running_weight: Option<f64>,
    /// How much this rung took off the weight, in absolute terms.
    pub contribution: Option<f64>,
    /// Whether this rung gated (zeroed) the weight.
    pub is_gate: bool,
    /// Why.
    pub gate_reason: Option<String>,
    /// `measured`, `no_data` or `not_applicable`.
    pub signal_state: String,
    /// The value that produced the multiplier.
    pub signal_value: Option<f64>,
    /// The threshold it was compared against.
    pub threshold_applied: Option<f64>,
    /// Rows the evidence query returns. Must equal the evidence link's count.
    pub evidence_count: Option<i64>,
    /// The evidence query itself, so the operator can run it.
    pub evidence_query: serde_json::Value,
    /// Free-text note.
    pub note: Option<String>,
}

/// A mailbox's health: the named signals, and the ladder that turned them into
/// a rotation weight.
///
/// There is deliberately **no composite score**. A blended number can only fail
/// in the direction that matters — reading healthy while mail lands in spam —
/// so what is returned instead is every input, its weight, and its contribution
/// (SPEC.md §7 conflict C1).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MailboxHealth {
    /// Always `"mailbox_health"`.
    pub object: &'static str,
    /// Which mailbox.
    pub mailbox_id: MailboxId,
    /// The named signals, in catalogue order.
    pub signals: Vec<repo::HealthSignalRow>,
    /// The worst measured signal, which is what the attention column ranks on.
    pub attention: Option<String>,
    /// The ladder's final weight, when rotation has been computed.
    pub rotation_weight: Option<f64>,
    /// Whether too few signals were measured to trust the product.
    pub coverage_floor_applied: bool,
    /// How many signals were measured, out of how many.
    pub measured_of_total: Option<(i16, i16)>,
    /// The rungs, with their contributions.
    pub rungs: Vec<LadderRung>,
    /// The sentence that explains the absence of a score. Rendered verbatim.
    pub no_composite_note: &'static str,
}

impl MailboxHealth {
    /// Assemble the audit from its rows, computing each rung's contribution.
    #[must_use]
    pub fn assemble(
        mailbox: MailboxId,
        signals: Vec<repo::HealthSignalRow>,
        ladder: Option<(repo::RotationWeightRow, Vec<repo::RotationRungRow>)>,
    ) -> Self {
        // The attention column ranks the single worst *measured* signal by
        // severity class. Not an average, not a blend.
        let attention = ["gate", "critical", "warn"]
            .into_iter()
            .find_map(|severity| {
                signals
                    .iter()
                    .find(|signal| signal.state == "measured" && signal.severity == severity)
                    .map(|signal| signal.signal_key.clone())
            });

        let (weight, coverage_floor_applied, measured_of_total, rungs) = match ladder {
            None => (None, false, None, Vec::new()),
            Some((header, rung_rows)) => {
                let mut running = 1.0_f64;
                let mut rungs = Vec::with_capacity(rung_rows.len());
                for row in rung_rows {
                    let multiplier = row.multiplier.and_then(decimal_to_f64);
                    let (running_after, contribution) = match multiplier {
                        Some(m) => {
                            let after = running * m;
                            let delta = after - running;
                            running = after;
                            (Some(after), Some(delta))
                        }
                        // Unmeasured: the running weight is untouched and the
                        // contribution is unknown, not zero.
                        None => (None, None),
                    };
                    rungs.push(LadderRung {
                        rung_index: row.rung_index,
                        signal_key: row.signal_key,
                        multiplier,
                        running_weight: running_after,
                        contribution,
                        is_gate: row.is_gate,
                        gate_reason: row.gate_reason,
                        signal_state: row.signal_state,
                        signal_value: row.signal_value.and_then(decimal_to_f64),
                        threshold_applied: row.threshold_applied.and_then(decimal_to_f64),
                        evidence_count: row.evidence_count,
                        evidence_query: row.evidence_query,
                        note: row.note,
                    });
                }
                (
                    decimal_to_f64(header.weight),
                    header.coverage_floor_applied,
                    Some((header.measured_signal_count, header.total_signal_count)),
                    rungs,
                )
            }
        };

        Self {
            object: "mailbox_health",
            mailbox_id: mailbox,
            signals,
            attention,
            rotation_weight: weight,
            coverage_floor_applied,
            measured_of_total,
            rungs,
            no_composite_note: "There is no single health score, on purpose. A blended number can \
                                only fail in one direction — reading healthy while mail lands in \
                                spam — so what you get instead is every signal by name, whether it \
                                was measured at all, and exactly how much each one reduced this \
                                mailbox's share of sending.",
        }
    }
}

/// Convert a fixed-point column to a float for the wire.
fn decimal_to_f64(value: rust_decimal::Decimal) -> Option<f64> {
    use rust_decimal::prelude::ToPrimitive as _;
    value.to_f64()
}

/// Lowercase hex, without pulling `hex` into this crate.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

/// Re-exported so callers do not have to name `tp_db` to build a scope.
pub use tp_db::tx::Actor;

/// The scope background analytics work runs under.
#[must_use]
pub fn system_scope(workspace: WorkspaceId) -> WorkspaceScope {
    WorkspaceScope::system_for(workspace)
}

/// Shared handle type, for callers that keep the service in an `Arc`.
pub type SharedAnalytics = Arc<AnalyticsService>;

#[cfg(test)]
mod tests {
    use super::*;

    fn window() -> Window {
        Window::new(
            NaiveDate::from_ymd_opt(2026, 7, 1).expect("valid date"),
            NaiveDate::from_ymd_opt(2026, 7, 28).expect("valid date"),
            "UTC",
        )
        .expect("valid window")
    }

    fn at(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        NaiveDate::from_ymd_opt(y, m, d)
            .expect("valid date")
            .and_hms_opt(12, 0, 0)
            .expect("valid time")
            .and_utc()
    }

    #[test]
    fn every_metric_in_the_catalogue_has_a_unique_key_and_a_hash() {
        let mut seen = std::collections::BTreeSet::new();
        for metric in METRICS {
            assert!(seen.insert(metric.key), "duplicate key {}", metric.key);
            assert_eq!(metric.definition().hash().len(), 32);
            assert!(!metric.numerator_label.is_empty(), "{}", metric.key);
            assert!(!metric.window_rule.is_empty(), "{}", metric.key);
            if metric.formula == Formula::Rate {
                assert!(!metric.denominator_label.is_empty(), "{}", metric.key);
            }
        }
    }

    #[test]
    fn a_cited_baseline_always_names_its_source() {
        // The registry test design-ux-flows §2.10.1 asks for: `baseline.kind:
        // "cited"` requires a non-null source. A cited range with a blank source
        // is an invented benchmark wearing a citation's clothes.
        for metric in METRICS {
            if let Some(cited) = metric.cited {
                assert!(!cited.source.is_empty(), "{} cites nobody", metric.key);
                assert!(!cited.statement.is_empty(), "{}", metric.key);
            }
        }
    }

    #[test]
    fn most_metrics_have_no_cited_benchmark_because_none_honestly_exists() {
        let cited: Vec<_> = METRICS
            .iter()
            .filter(|m| m.cited.is_some())
            .map(|m| m.key)
            .collect();
        // If this list ever grows, someone has invented a benchmark.
        assert_eq!(cited, vec!["complaint_rate"]);
    }

    #[test]
    fn open_rate_can_never_be_a_headline_and_always_says_why() {
        let open = spec("open_rate").expect("open rate is published");
        assert!(!open.headline_allowed);
        assert_eq!(open.reliability, "low");
        assert!(open.always_badges.contains(&Badge::ProxyInflated));
        assert!(open.caveat.is_some());
    }

    #[test]
    fn open_rate_sorts_last_whatever_its_value() {
        let service_order: Vec<&str> = {
            let mut values: Vec<&MetricSpec> = METRICS.iter().collect();
            values.sort_by_key(|metric| u8::from(!metric.headline_allowed));
            values.into_iter().map(|metric| metric.key).collect()
        };
        assert_eq!(
            service_order.last().copied(),
            Some("open_rate"),
            "open rate must never lead a response ordering"
        );
    }

    #[test]
    fn a_rate_with_no_denominator_is_absent_not_zero() {
        assert_eq!(rate(0, 0), None);
        assert_eq!(rate(5, 0), None);
        assert_eq!(rate(1, 4), Some(0.25));
    }

    #[test]
    fn a_zero_denominator_metric_reports_not_readable_rather_than_a_zero_percent() {
        let metric = spec("reply_rate").expect("published");
        let empty = repo::Measures::default();
        let value = build_metric(
            metric,
            &empty,
            &empty,
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        assert_eq!(value.value, None);
        assert_eq!(value.verdict, Verdict::NotReadable);
        assert!(value.formatted.starts_with("no data"));
    }

    #[test]
    fn a_rate_is_always_rendered_with_its_denominator() {
        let metric = spec("reply_rate").expect("published");
        let current = repo::Measures {
            leads_contacted: 4180,
            leads_replied: 142,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &repo::Measures::default(),
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        assert_eq!(value.formatted, "3.40% · 142 of 4,180");
    }

    #[test]
    fn a_small_sample_is_badged_and_declared_unreadable() {
        let metric = spec("bounce_rate").expect("published");
        let current = repo::Measures {
            attempted: 12,
            hard_bounce: 3,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &repo::Measures::default(),
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        assert!(value.badges.contains(&Badge::LowN));
        assert_eq!(value.verdict, Verdict::NotReadable);
        assert!(value.verdict_reason.contains("Too early to read"));
    }

    #[test]
    fn the_complaint_ceiling_is_cited_and_acted_on_below_it() {
        let metric = spec("complaint_rate").expect("published");
        let under = repo::Measures {
            accepted: 100_000,
            complaint: 50, // 0.05%
            ..repo::Measures::default()
        };
        let watching = repo::Measures {
            accepted: 100_000,
            complaint: 200, // 0.20% — past the target, below the ceiling
            ..repo::Measures::default()
        };
        let over = repo::Measures {
            accepted: 100_000,
            complaint: 400, // 0.40% — past the ceiling
            ..repo::Measures::default()
        };
        let today = NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid");
        let empty = repo::Measures::default();
        assert_eq!(
            build_metric(metric, &under, &empty, window(), today, 0, at(2026, 8, 1)).verdict,
            Verdict::Healthy
        );
        assert_eq!(
            build_metric(
                metric,
                &watching,
                &empty,
                window(),
                today,
                0,
                at(2026, 8, 1)
            )
            .verdict,
            Verdict::Watch
        );
        assert_eq!(
            build_metric(metric, &over, &empty, window(), today, 0, at(2026, 8, 1)).verdict,
            Verdict::Acting
        );
    }

    #[test]
    fn an_uncited_metric_says_your_baseline_not_an_industry_benchmark() {
        let metric = spec("reply_rate").expect("published");
        let current = repo::Measures {
            leads_contacted: 5000,
            leads_replied: 200,
            ..repo::Measures::default()
        };
        let prior = repo::Measures {
            leads_contacted: 5000,
            leads_replied: 250,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &prior,
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        assert!(matches!(value.baseline, Baseline::OwnTrailing { .. }));
        assert!(
            value
                .explanation
                .compared_to_what
                .contains("not an industry benchmark")
        );
    }

    #[test]
    fn a_delta_below_the_sample_gate_is_never_called_significant() {
        let metric = spec("reply_rate").expect("published");
        let current = repo::Measures {
            leads_contacted: 10,
            leads_replied: 5,
            ..repo::Measures::default()
        };
        let prior = repo::Measures {
            leads_contacted: 10,
            leads_replied: 1,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &prior,
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        let delta = value.delta.expect("both windows have a rate");
        assert!(!delta.significant);
        assert!(delta.verdict.contains("Not enough data"));
    }

    #[test]
    fn a_large_real_move_is_called_significant() {
        let z = two_proportion_z(600, 5000, 300, 5000).expect("both samples are non-empty");
        assert!(z.abs() > Z_CRITICAL_95, "z was {z}");
        assert!(two_proportion_z(1, 0, 1, 1).is_none());
    }

    #[test]
    fn a_healthy_metric_offers_no_actions_and_says_so() {
        let metric = spec("reply_rate").expect("published");
        let current = repo::Measures {
            leads_contacted: 5000,
            leads_replied: 250,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &current,
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            0,
            at(2026, 8, 1),
        );
        assert_eq!(value.verdict, Verdict::Healthy);
        assert!(value.explanation.what_to_do.is_empty());
        assert!(value.explanation.nothing_to_do.is_some());
    }

    #[test]
    fn only_reputation_metrics_carry_remedies() {
        for metric in METRICS {
            let remedies: Vec<&str> = metric
                .actions
                .iter()
                .filter(|action| action.is_remedy)
                .map(|action| action.key)
                .collect();
            if !remedies.is_empty() {
                assert!(
                    matches!(
                        metric.key,
                        "bounce_rate" | "complaint_rate" | "delivery_rate"
                    ),
                    "{} offers a remedy but is not a reputation metric: {remedies:?}",
                    metric.key
                );
            }
        }
    }

    #[test]
    fn a_stale_rollup_badges_every_tile() {
        let metric = spec("reply_rate").expect("published");
        let current = repo::Measures {
            leads_contacted: 5000,
            leads_replied: 250,
            ..repo::Measures::default()
        };
        let value = build_metric(
            metric,
            &current,
            &current,
            window(),
            NaiveDate::from_ymd_opt(2026, 8, 1).expect("valid"),
            STALE_LAG_SECONDS + 1,
            at(2026, 8, 1),
        );
        assert!(value.badges.contains(&Badge::Stale));
    }

    #[test]
    fn a_window_that_ends_today_is_badged_partial() {
        let today = NaiveDate::from_ymd_opt(2026, 7, 28).expect("valid");
        assert!(window().is_partial(today));
        assert!(!window().is_partial(NaiveDate::from_ymd_opt(2026, 7, 29).expect("valid")));
    }

    #[test]
    fn the_prior_window_is_the_same_length_and_weekday_aligned() {
        let w = window();
        let prior = w.prior();
        assert_eq!(prior.days(), w.days());
        assert_eq!(w.days(), 28);
        assert_eq!(
            prior.from.format("%a").to_string(),
            w.from.format("%a").to_string()
        );
    }

    #[test]
    fn a_backwards_or_absurd_range_is_refused() {
        let from = NaiveDate::from_ymd_opt(2026, 7, 10).expect("valid");
        let to = NaiveDate::from_ymd_opt(2026, 7, 1).expect("valid");
        assert!(matches!(
            Window::new(from, to, "UTC"),
            Err(AnalyticsError::Range(_))
        ));
        let far = NaiveDate::from_ymd_opt(2030, 1, 1).expect("valid");
        assert!(matches!(
            Window::new(to, far, "UTC"),
            Err(AnalyticsError::Range(_))
        ));
        assert!(matches!(
            Window::new(to, from, "Mars/Olympus"),
            Err(AnalyticsError::Timezone(_))
        ));
    }

    fn segment(id: u128, numerator: i64, denominator: i64) -> repo::SegmentMeasures {
        repo::SegmentMeasures {
            segment_id: uuid::Uuid::from_u128(id),
            segment_index: -1,
            measures: repo::Measures {
                leads_replied: numerator,
                leads_contacted: denominator,
                ..repo::Measures::default()
            },
        }
    }

    #[test]
    fn a_decomposition_reconciles_exactly_to_the_headline_change() {
        let metric = spec("reply_rate").expect("published");
        let now = vec![
            segment(1, 120, 3000),
            segment(2, 40, 2000),
            segment(3, 10, 1000),
        ];
        let before = vec![
            segment(1, 150, 3000),
            segment(2, 60, 2000),
            segment(3, 5, 500),
        ];
        let result = decompose(metric, &now, &before);
        assert!(
            result.reconciles,
            "delta {} vs reconciled {}",
            result.total_delta, result.reconciled_total
        );
        assert!(
            result
                .reconciliation_note
                .contains("Nothing is unaccounted")
        );
    }

    #[test]
    fn a_segment_that_only_exists_in_one_window_still_reconciles() {
        let metric = spec("reply_rate").expect("published");
        let now = vec![segment(1, 100, 2000), segment(2, 50, 2000)];
        let before = vec![segment(1, 120, 2000)];
        let result = decompose(metric, &now, &before);
        assert!(result.reconciles);
    }

    #[test]
    fn movers_are_ranked_by_absolute_contribution() {
        let metric = spec("reply_rate").expect("published");
        let now = vec![segment(1, 10, 2000), segment(2, 190, 2000)];
        let before = vec![segment(1, 100, 2000), segment(2, 100, 2000)];
        let result = decompose(metric, &now, &before);
        let named: Vec<_> = result
            .movers
            .iter()
            .filter(|mover| mover.segment_id.is_some())
            .collect();
        assert!(named.len() >= 2);
        assert!(
            named[0].contribution.abs() >= named[1].contribution.abs(),
            "movers must be sorted by |contribution|"
        );
    }

    #[test]
    fn thousands_groups_from_the_right() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(7), "7");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(4180), "4,180");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(thousands(-4180), "-4,180");
    }

    #[test]
    fn hex_encoding_is_lowercase_and_fixed_width() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff]), "000fff");
    }

    #[test]
    fn every_badge_has_a_non_empty_explanation() {
        for badge in [
            Badge::LowN,
            Badge::PartialWindow,
            Badge::TrackingOff,
            Badge::ProxyInflated,
            Badge::ClassifierDerived,
            Badge::ProviderGap,
            Badge::AttributionModel,
            Badge::Backfilled,
            Badge::Stale,
        ] {
            assert!(!badge.explanation().is_empty(), "{badge:?}");
        }
    }

    #[test]
    fn an_unmeasured_rung_is_never_treated_as_neutral() {
        let mailbox = MailboxId::new();
        let header = repo::RotationWeightRow {
            id: uuid::Uuid::now_v7(),
            weight: rust_decimal::Decimal::new(5000, 4),
            measured_signal_count: 2,
            total_signal_count: 9,
            coverage_floor_applied: true,
            fallback_allowance: Some(20),
            gate_applied: false,
            gate_signal_key: None,
            gate_reason: None,
            model_version: "1".to_owned(),
            computed_at: at(2026, 8, 1),
        };
        let rungs = vec![
            repo::RotationRungRow {
                rung_index: 0,
                signal_key: "hard_bounce_rate".to_owned(),
                multiplier: Some(rust_decimal::Decimal::new(500, 3)),
                is_gate: false,
                gate_reason: None,
                signal_state: "measured".to_owned(),
                signal_value: None,
                threshold_applied: None,
                evidence_count: Some(4),
                evidence_query: serde_json::json!({}),
                note: None,
            },
            repo::RotationRungRow {
                rung_index: 1,
                signal_key: "complaint_rate".to_owned(),
                multiplier: None,
                is_gate: false,
                gate_reason: None,
                signal_state: "no_data".to_owned(),
                signal_value: None,
                threshold_applied: None,
                evidence_count: None,
                evidence_query: serde_json::json!({}),
                note: None,
            },
        ];
        let health = MailboxHealth::assemble(mailbox, Vec::new(), Some((header, rungs)));
        assert_eq!(health.rungs.len(), 2);
        assert_eq!(health.rungs[0].multiplier, Some(0.5));
        assert_eq!(health.rungs[1].multiplier, None);
        assert_eq!(
            health.rungs[1].running_weight, None,
            "an unmeasured rung must not silently multiply by 1.0"
        );
        assert!(health.coverage_floor_applied);
        assert!(health.no_composite_note.contains("no single health score"));
    }
}
