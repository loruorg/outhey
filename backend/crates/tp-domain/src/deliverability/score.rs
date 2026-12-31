//! Explainable mailbox health: named signals, never a composite number.
//!
//! # The rule this module exists to enforce
//!
//! SPEC.md §7.4: **no composite health score ships.** A blended
//! "mailbox health: 82" can only fail in the direction of whichever complaint
//! is loudest — a mailbox with perfect warmup placement and a dead credential
//! averages to "mostly fine", and the operator learns nothing until sending
//! stops. So there is no `score` field in this module, and there is no function
//! that returns one.
//!
//! What there is instead:
//!
//! * [`SignalKey`] — nine named signals, each with its own window, its own
//!   threshold and its own action. They mirror the `health_signal` catalogue
//!   seeded by `backend/migrations/0086_health_signals.sql`, which is ground
//!   truth; [`tests::catalogue_matches_the_migration`] asserts they agree.
//! * [`SignalEvaluation`] — one signal's current value **with its inputs**:
//!   numerator, denominator, sample coverage, the thresholds in force, and the
//!   severity that follows. Clicking a number in the UI shows this struct.
//! * [`RotationLadder`] — the published multiplier ladder. Rotation weight is a
//!   *product of named factors*, each attributable to one signal, not an opaque
//!   blend. [`MailboxHealth::rotation_factors`] lists them.
//!
//! # Unmeasured is a state, not a zero
//!
//! Every signal has an explicit [`SignalState::NoData`] with a reason. Rendering
//! an unmeasured signal as 0% or 100% reproduces exactly the "reads healthy
//! while the mail is in spam" failure the whole design exists to prevent — so a
//! signal below its sample floor reports `insufficient_sample`, and a signal
//! whose feed is not configured says which feed.

use core::fmt;

/// How a signal's window is expressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// The last N delivery attempts.
    TrailingSends(u32),
    /// The last N hours.
    TrailingHours(u32),
    /// The last N days.
    TrailingDays(u32),
    /// Right now — a state, not a rate.
    Live,
}

impl Window {
    /// The schema's `window_kind`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::TrailingSends(_) => "trailing_sends",
            Self::TrailingHours(_) => "trailing_hours",
            Self::TrailingDays(_) => "trailing_days",
            Self::Live => "live",
        }
    }

    /// The schema's `window_value`.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::TrailingSends(value) | Self::TrailingHours(value) | Self::TrailingDays(value) => {
                value
            }
            Self::Live => 0,
        }
    }
}

/// Which way is good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// A bounce rate: smaller is better.
    LowerIsBetter,
    /// A placement rate: larger is better.
    HigherIsBetter,
    /// A count or a flag that must be clear.
    BinaryClear,
}

impl Direction {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LowerIsBetter => "lower_is_better",
            Self::HigherIsBetter => "higher_is_better",
            Self::BinaryClear => "binary_clear",
        }
    }
}

/// What the value means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// A fraction from 0 to 1.
    Ratio,
    /// A count.
    Count,
    /// 1 or 0.
    Boolean,
    /// Seconds.
    Seconds,
}

impl Unit {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ratio => "ratio",
            Self::Count => "count",
            Self::Boolean => "boolean",
            Self::Seconds => "seconds",
        }
    }
}

/// What happens when a signal crosses its action threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdAction {
    /// Throttle first, pause if it continues. The two-stage response.
    ThrottleThenPause,
    /// Stop sending now.
    Pause,
    /// Report it; do not act on it automatically.
    Trend,
    /// Any value below perfect is a defect to fix, not a rate to tolerate.
    Defect,
}

impl ThresholdAction {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ThrottleThenPause => "throttle_then_pause",
            Self::Pause => "pause",
            Self::Trend => "trend",
            Self::Defect => "defect",
        }
    }
}

/// One signal's definition. Generated from a single table so the key, window,
/// threshold and prose cannot drift apart.
macro_rules! signal_catalogue {
    (
        $(
            $variant:ident => {
                key: $key:literal,
                label: $label:literal,
                source: $source:literal,
                window: $window:expr,
                direction: $direction:expr,
                unit: $unit:expr,
                warn: $warn:expr,
                action: $action:expr,
                at_threshold: $at:expr,
                affects_rotation: $rot:literal,
                is_gate: $gate:literal,
                min_sample: $sample:literal,
                stated_limit: $limit:expr,
                unmeasurable_note: $note:expr,
                what_would_change_it: $change:literal,
            }
        ),* $(,)?
    ) => {
        /// The nine named signals. There is no tenth, and there is no blend.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum SignalKey {
            $(
                #[doc = $label]
                #[doc = ""]
                #[doc = $source]
                $variant,
            )*
        }

        impl SignalKey {
            /// Every signal, in display order.
            pub const ALL: &'static [SignalKey] = &[ $( SignalKey::$variant ),* ];

            /// The stable machine key, matching `health_signal.key`.
            #[must_use]
            pub const fn key(self) -> &'static str {
                match self { $( Self::$variant => $key, )* }
            }

            /// The human label.
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self { $( Self::$variant => $label, )* }
            }

            /// Exactly what this is computed from. Rendered verbatim in the
            /// audit panel, because "where did this number come from" must be
            /// answerable without reading the source.
            #[must_use]
            pub const fn source_description(self) -> &'static str {
                match self { $( Self::$variant => $source, )* }
            }

            /// The measurement window.
            #[must_use]
            pub const fn window(self) -> Window {
                match self { $( Self::$variant => $window, )* }
            }

            /// Which direction is healthy.
            #[must_use]
            pub const fn direction(self) -> Direction {
                match self { $( Self::$variant => $direction, )* }
            }

            /// What the value means.
            #[must_use]
            pub const fn unit(self) -> Unit {
                match self { $( Self::$variant => $unit, )* }
            }

            /// The default warn threshold, before any workspace override.
            #[must_use]
            pub const fn default_warn_threshold(self) -> Option<f64> {
                match self { $( Self::$variant => $warn, )* }
            }

            /// The default action threshold.
            ///
            /// `Option` even though every shipped signal sets one: a workspace
            /// may clear a threshold to turn a signal into pure reporting, and
            /// the type says that is possible.
            #[must_use]
            #[allow(
                clippy::unnecessary_wraps,
                reason = "the catalogue happens to set every action threshold today; the shape is the contract, not the current data"
            )]
            pub const fn default_action_threshold(self) -> Option<f64> {
                match self { $( Self::$variant => $action, )* }
            }

            /// What crossing the action threshold does.
            #[must_use]
            pub const fn action_at_threshold(self) -> ThresholdAction {
                match self { $( Self::$variant => $at, )* }
            }

            /// Whether this signal may reduce the mailbox's rotation weight.
            #[must_use]
            pub const fn affects_rotation(self) -> bool {
                match self { $( Self::$variant => $rot, )* }
            }

            /// Whether this signal can zero the rotation weight outright.
            #[must_use]
            pub const fn is_gate(self) -> bool {
                match self { $( Self::$variant => $gate, )* }
            }

            /// The sample floor below which the signal reports `no_data`
            /// rather than a number computed from four events.
            #[must_use]
            pub const fn min_sample(self) -> u64 {
                match self { $( Self::$variant => $sample, )* }
            }

            /// The honest limit of the measurement, printed on the signal
            /// itself rather than in a footnote.
            #[must_use]
            pub const fn stated_limit(self) -> Option<&'static str> {
                match self { $( Self::$variant => $limit, )* }
            }

            /// What this signal cannot see, and why.
            #[must_use]
            pub const fn unmeasurable_note(self) -> Option<&'static str> {
                match self { $( Self::$variant => $note, )* }
            }

            /// The one sentence the UI shows under "what would change it".
            #[must_use]
            pub const fn what_would_change_it(self) -> &'static str {
                match self { $( Self::$variant => $change, )* }
            }

            /// Look up by machine key.
            #[must_use]
            pub fn parse(key: &str) -> Option<Self> {
                match key {
                    $( $key => Some(Self::$variant), )*
                    _ => None,
                }
            }
        }
    };
}

signal_catalogue! {
    HardBounceRate => {
        key: "hard_bounce_rate",
        label: "Hard bounce rate",
        source: "DSNs classified hard, divided by delivery attempts.",
        window: Window::TrailingSends(500),
        direction: Direction::LowerIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.02),
        action: Some(0.05),
        at_threshold: ThresholdAction::ThrottleThenPause,
        affects_rotation: true,
        is_gate: false,
        min_sample: 50,
        stated_limit: None,
        unmeasurable_note: None,
        what_would_change_it: "Verify the audience before import; every invalid address you never send to is a bounce that never happens.",
    },
    PolicyRejectionRate => {
        key: "policy_rejection_rate",
        label: "Policy / reputation rejection rate",
        source: "5.7.x replies and provider block strings, divided by delivery attempts.",
        window: Window::TrailingHours(24),
        direction: Direction::LowerIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.005),
        action: Some(0.02),
        at_threshold: ThresholdAction::Pause,
        affects_rotation: true,
        is_gate: false,
        min_sample: 20,
        stated_limit: Some("The loudest available signal: a receiver telling us directly that it is refusing this mail."),
        unmeasurable_note: None,
        what_would_change_it: "Fix what the rejection text names — authentication, content or reputation — then resume. Rejections do not age out on their own.",
    },
    ComplaintRate => {
        key: "complaint_rate",
        label: "Complaint rate",
        source: "ARF/FBL where enrolled, Google Postmaster where the operator connected it, and One-Click unsubscribes.",
        window: Window::TrailingDays(30),
        direction: Direction::LowerIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.001),
        action: Some(0.002),
        at_threshold: ThresholdAction::Pause,
        affects_rotation: true,
        is_gate: false,
        min_sample: 100,
        stated_limit: Some("Acts below the provider's published never-exceed ceiling, never at it."),
        unmeasurable_note: Some("Gmail publishes no per-message ARF feedback loop. Without Google Postmaster Tools connected, Gmail recipients are unmeasured for this signal."),
        what_would_change_it: "Narrow the audience and make the opt-out obvious. A complaint is a recipient telling you the targeting was wrong.",
    },
    AuthPassRate => {
        key: "auth_pass_rate",
        label: "Authentication pass rate",
        source: "DMARC aggregate report rows plus Authentication-Results on warmup mail we received back.",
        window: Window::TrailingDays(7),
        direction: Direction::HigherIsBetter,
        unit: Unit::Ratio,
        warn: Some(1.0),
        action: Some(1.0),
        at_threshold: ThresholdAction::Defect,
        affects_rotation: true,
        is_gate: true,
        min_sample: 1,
        stated_limit: Some("Any value below 100% is a defect to fix, not a rate to tolerate."),
        unmeasurable_note: Some("Requires DMARC aggregate report ingestion. With no reports arriving this reports no_data rather than 100%."),
        what_would_change_it: "Fix the failing path in the domain check: an aligned DKIM signature, or a return-path domain that aligns with the From: header.",
    },
    WarmupInboxPlacementRate => {
        key: "warmup_inbox_placement_rate",
        label: "Warmup inbox placement",
        source: "Where our own warmup mail landed in the mailboxes of our own pool: inbox, spam or missing.",
        window: Window::TrailingDays(7),
        direction: Direction::HigherIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.90),
        action: Some(0.80),
        at_threshold: ThresholdAction::Trend,
        affects_rotation: true,
        is_gate: false,
        min_sample: 30,
        stated_limit: Some("Measured only in mailboxes inside your own warmup pool. It is not a measurement of where your cold email lands at strangers. For that, use a placement test with your own seed mailboxes."),
        unmeasurable_note: None,
        what_would_change_it: "Fix authentication first; placement inside your own pool follows it. Then give the ramp more days at a lower volume.",
    },
    WarmupReplyRate => {
        key: "warmup_reply_rate",
        label: "Warmup reply rate",
        source: "Replies received from pool partners, divided by warmup messages sent.",
        window: Window::TrailingDays(7),
        direction: Direction::HigherIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.15),
        action: Some(0.05),
        at_threshold: ThresholdAction::Trend,
        affects_rotation: false,
        is_gate: false,
        min_sample: 30,
        stated_limit: Some("Reported, never an input to rotation."),
        unmeasurable_note: None,
        what_would_change_it: "Add mailboxes to the pool so more partners are available to reply, or raise the configured pool reply rate.",
    },
    DeferralRate => {
        key: "deferral_rate",
        label: "Deferral rate",
        source: "4.x.x soft failures and retry depth. Deferrals precede blocks.",
        window: Window::TrailingHours(24),
        direction: Direction::LowerIsBetter,
        unit: Unit::Ratio,
        warn: Some(0.05),
        action: Some(0.15),
        at_threshold: ThresholdAction::Trend,
        affects_rotation: true,
        is_gate: false,
        min_sample: 20,
        stated_limit: None,
        unmeasurable_note: None,
        what_would_change_it: "Lower the daily cap and lengthen the minimum gap. A rising deferral rate is a receiver asking for less, before it starts refusing.",
    },
    BlocklistListings => {
        key: "blocklist_listings",
        label: "Blocklist listings",
        source: "DNSBL queries for the egress IP and the sending domain against the sources this workspace enabled.",
        window: Window::TrailingHours(6),
        direction: Direction::BinaryClear,
        unit: Unit::Count,
        warn: Some(0.0),
        action: Some(1.0),
        at_threshold: ThresholdAction::Pause,
        affects_rotation: true,
        is_gate: true,
        min_sample: 0,
        stated_limit: None,
        unmeasurable_note: Some("Reports no_data when the operator has enabled no blocklist source, because several sources prohibit automated queries from shared resolvers."),
        what_would_change_it: "Follow the delisting process the listing names, then re-check. Delisting while still sending usually re-lists.",
    },
    CredentialValidity => {
        key: "credential_validity",
        label: "Credential validity",
        source: "Last successful IMAP and SMTP authentication.",
        window: Window::Live,
        direction: Direction::BinaryClear,
        unit: Unit::Boolean,
        warn: None,
        action: Some(1.0),
        at_threshold: ThresholdAction::Pause,
        affects_rotation: true,
        is_gate: true,
        min_sample: 0,
        stated_limit: None,
        unmeasurable_note: None,
        what_would_change_it: "Re-authorise the mailbox. Nothing else about this mailbox can be measured until it can log in.",
    },
}

impl fmt::Display for SignalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

/// Why a signal has no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoDataReason {
    /// Fewer events than the signal's sample floor.
    InsufficientSample,
    /// No feedback loop is enrolled for this provider.
    NoFeedbackLoop,
    /// No DMARC aggregate reports have been ingested.
    NoDmarcReports,
    /// The workspace has enabled no blocklist source.
    NoBlocklistSourceEnabled,
    /// The mailbox has not sent yet.
    NotYetSent,
    /// The feed exists but has not been configured.
    IngestionNotConfigured,
    /// The provider does not publish this.
    ProviderDoesNotPublish,
}

impl NoDataReason {
    /// The schema's spelling, matching the `no_data_reason` check constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientSample => "insufficient_sample",
            Self::NoFeedbackLoop => "no_feedback_loop",
            Self::NoDmarcReports => "no_dmarc_reports",
            Self::NoBlocklistSourceEnabled => "no_blocklist_source_enabled",
            Self::NotYetSent => "not_yet_sent",
            Self::IngestionNotConfigured => "ingestion_not_configured",
            Self::ProviderDoesNotPublish => "provider_does_not_publish",
        }
    }

    /// One sentence for the UI.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::InsufficientSample => {
                "Not enough events in the window to compute a number worth acting on."
            }
            Self::NoFeedbackLoop => "No feedback loop is enrolled for this provider.",
            Self::NoDmarcReports => "No DMARC aggregate reports have arrived yet.",
            Self::NoBlocklistSourceEnabled => "No blocklist source is enabled for this workspace.",
            Self::NotYetSent => "This mailbox has not sent anything yet.",
            Self::IngestionNotConfigured => "The feed this signal reads has not been configured.",
            Self::ProviderDoesNotPublish => "This provider does not publish the data.",
        }
    }
}

/// A signal's state. `Measured` is the only state that carries a value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SignalState {
    /// A value was computed.
    Measured(f64),
    /// No value, and here is why.
    NoData(NoDataReason),
    /// The signal does not apply to this mailbox — PTR on an OAuth mailbox, for
    /// instance. Distinct from `NoData`: nothing is missing.
    NotApplicable,
}

impl SignalState {
    /// The schema's `state` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Measured(_) => "measured",
            Self::NoData(_) => "no_data",
            Self::NotApplicable => "not_applicable",
        }
    }

    /// The value, when there is one.
    #[must_use]
    pub const fn value(self) -> Option<f64> {
        match self {
            Self::Measured(value) => Some(value),
            Self::NoData(_) | Self::NotApplicable => None,
        }
    }
}

/// How bad a signal currently is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignalSeverity {
    /// Inside its thresholds.
    Ok,
    /// Past the warn threshold.
    Warn,
    /// Past the action threshold.
    Critical,
    /// Past the action threshold on a gating signal: sending stops.
    Gate,
    /// No value.
    Unmeasured,
}

impl SignalSeverity {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Critical => "critical",
            Self::Gate => "gate",
            Self::Unmeasured => "unmeasured",
        }
    }
}

// ── The rotation multiplier ladder ──────────────────────────────────────────

/// Rotation weight retained by a mailbox whose signal is past **warn**.
/// `[PRODUCT]` — a published rung of the ladder, not a tuned constant.
pub const MULTIPLIER_AT_WARN: f64 = 0.75;

/// Rotation weight retained past **action** on a non-gating signal. `[PRODUCT]`
pub const MULTIPLIER_AT_CRITICAL: f64 = 0.40;

/// Rotation weight when a **gate** signal is past its action threshold.
/// Zero: the mailbox does not send. `[PRODUCT]`
pub const MULTIPLIER_AT_GATE: f64 = 0.0;

/// The published ladder, as data.
///
/// `research-deliverability.md` and SPEC §7.4 both require the ladder to be
/// *published* — the operator can read it, and the same numbers drive the
/// selection. This constant is that publication.
pub const ROTATION_LADDER: &[(SignalSeverity, f64)] = &[
    (SignalSeverity::Ok, 1.0),
    (SignalSeverity::Warn, MULTIPLIER_AT_WARN),
    (SignalSeverity::Critical, MULTIPLIER_AT_CRITICAL),
    (SignalSeverity::Gate, MULTIPLIER_AT_GATE),
    (SignalSeverity::Unmeasured, 1.0),
];

/// The multiplier one severity contributes.
#[must_use]
pub fn ladder_multiplier(severity: SignalSeverity) -> f64 {
    ROTATION_LADDER
        .iter()
        .find(|(rung, _)| *rung == severity)
        .map_or(1.0, |(_, multiplier)| *multiplier)
}

/// The thresholds in force for one signal, after any workspace override.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    /// The warn threshold, or `None` if the signal has none.
    pub warn: Option<f64>,
    /// The action threshold.
    pub action: Option<f64>,
    /// The workspace's penalty multiplier override, when set. `0.0` makes the
    /// signal a gate for that workspace.
    pub penalty_multiplier: Option<f64>,
    /// Whether the workspace has this signal enabled at all.
    pub enabled: bool,
}

impl Thresholds {
    /// The shipped defaults for a signal.
    #[must_use]
    pub fn defaults_for(signal: SignalKey) -> Self {
        Self {
            warn: signal.default_warn_threshold(),
            action: signal.default_action_threshold(),
            penalty_multiplier: None,
            enabled: true,
        }
    }
}

/// The raw counts a signal was computed from.
///
/// Kept on the evaluation rather than thrown away, because "2 bounces in 40
/// sends" and "50 in 1000" are the same ratio and completely different facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Sample {
    /// Events that matched: bounces, rejections, inbox placements.
    pub numerator: u64,
    /// Events observed in the window.
    pub denominator: u64,
}

impl Sample {
    /// Build one.
    #[must_use]
    pub const fn new(numerator: u64, denominator: u64) -> Self {
        Self {
            numerator,
            denominator,
        }
    }

    /// The ratio, or `None` when the denominator is zero.
    #[must_use]
    pub fn ratio(self) -> Option<f64> {
        if self.denominator == 0 {
            return None;
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "counts here are event tallies; f64 is exact to 2^53 and a mailbox will not send that many"
        )]
        Some(self.numerator as f64 / self.denominator as f64)
    }
}

/// What the caller measured for one signal.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measurement {
    /// Which signal.
    pub signal: SignalKey,
    /// The counts, when the signal is a rate.
    pub sample: Option<Sample>,
    /// A directly observed value for signals that are not rates — a listing
    /// count, or 1/0 for credential validity.
    pub direct_value: Option<f64>,
    /// The share of the window's volume this measurement actually covers.
    /// `0.61` means "61% of this window's volume", and is rendered next to the
    /// number rather than hidden.
    pub coverage_rate: Option<f64>,
    /// Set when a feed is missing, overriding sample-floor logic.
    pub unavailable: Option<NoDataReason>,
    /// Set when the signal does not apply to this mailbox at all.
    pub not_applicable: bool,
}

impl Measurement {
    /// A rate measurement.
    #[must_use]
    pub const fn rate(signal: SignalKey, numerator: u64, denominator: u64) -> Self {
        Self {
            signal,
            sample: Some(Sample::new(numerator, denominator)),
            direct_value: None,
            coverage_rate: None,
            unavailable: None,
            not_applicable: false,
        }
    }

    /// A directly observed value.
    #[must_use]
    pub const fn direct(signal: SignalKey, value: f64) -> Self {
        Self {
            signal,
            sample: None,
            direct_value: Some(value),
            coverage_rate: None,
            unavailable: None,
            not_applicable: false,
        }
    }

    /// A signal whose feed is not available.
    #[must_use]
    pub const fn unavailable(signal: SignalKey, reason: NoDataReason) -> Self {
        Self {
            signal,
            sample: None,
            direct_value: None,
            coverage_rate: None,
            unavailable: Some(reason),
            not_applicable: false,
        }
    }

    /// Record how much of the window this measurement covers.
    #[must_use]
    pub const fn with_coverage(mut self, coverage: f64) -> Self {
        self.coverage_rate = Some(coverage);
        self
    }
}

/// One signal, evaluated, with everything that produced it.
///
/// This struct is the answer to "click the number and see why". Nothing about
/// the verdict is derived anywhere else.
#[derive(Debug, Clone, PartialEq)]
pub struct SignalEvaluation {
    /// Which signal.
    pub signal: SignalKey,
    /// Its state and value.
    pub state: SignalState,
    /// The counts behind the value.
    pub sample: Option<Sample>,
    /// Window coverage, when known.
    pub coverage_rate: Option<f64>,
    /// The thresholds in force, snapshotted so a later policy edit does not
    /// rewrite history.
    pub thresholds: Thresholds,
    /// The verdict.
    pub severity: SignalSeverity,
    /// The rotation multiplier this signal contributes: `1.0` when it is fine
    /// or does not affect rotation.
    pub rotation_multiplier: f64,
    /// One sentence saying what the number is and how it compares.
    pub explanation: String,
}

impl SignalEvaluation {
    /// Does this signal, by itself, stop the mailbox sending?
    #[must_use]
    pub fn is_blocking(&self) -> bool {
        self.severity == SignalSeverity::Gate
    }

    /// What the operator can do about it.
    #[must_use]
    pub fn what_would_change_it(&self) -> &'static str {
        self.signal.what_would_change_it()
    }
}

/// Evaluate one measurement.
#[must_use]
pub fn evaluate_signal(measurement: &Measurement, thresholds: Thresholds) -> SignalEvaluation {
    let signal = measurement.signal;

    let state = if measurement.not_applicable {
        SignalState::NotApplicable
    } else if let Some(reason) = measurement.unavailable {
        SignalState::NoData(reason)
    } else if let Some(value) = measurement.direct_value {
        SignalState::Measured(value)
    } else {
        match measurement.sample {
            None => SignalState::NoData(NoDataReason::IngestionNotConfigured),
            Some(sample) if sample.denominator == 0 => {
                SignalState::NoData(NoDataReason::NotYetSent)
            }
            Some(sample) if sample.denominator < signal.min_sample() => {
                SignalState::NoData(NoDataReason::InsufficientSample)
            }
            Some(sample) => match sample.ratio() {
                Some(ratio) => SignalState::Measured(ratio),
                None => SignalState::NoData(NoDataReason::NotYetSent),
            },
        }
    };

    let severity = severity_for(signal, state, thresholds);
    let rotation_multiplier = multiplier_for(signal, severity, thresholds);

    SignalEvaluation {
        signal,
        state,
        sample: measurement.sample,
        coverage_rate: measurement.coverage_rate,
        thresholds,
        severity,
        rotation_multiplier,
        explanation: explain(signal, state, severity, measurement.sample, thresholds),
    }
}

fn severity_for(signal: SignalKey, state: SignalState, thresholds: Thresholds) -> SignalSeverity {
    if !thresholds.enabled {
        return SignalSeverity::Unmeasured;
    }
    let Some(value) = state.value() else {
        return SignalSeverity::Unmeasured;
    };

    let past = |threshold: Option<f64>| -> bool {
        let Some(threshold) = threshold else {
            return false;
        };
        match signal.direction() {
            // A ceiling you must stay below: reaching it is already the
            // condition. Gmail's own rule is "0.30% **or higher**".
            Direction::LowerIsBetter => value >= threshold,
            // A floor you must stay at or above: being exactly at it is fine.
            Direction::HigherIsBetter => value < threshold,
            // A count or a flag: at or above the threshold is a hit. Note the
            // inversion for `credential_validity`, where 1 means "valid".
            Direction::BinaryClear => match signal.unit() {
                Unit::Boolean => value < threshold,
                _ => value >= threshold,
            },
        }
    };

    if past(thresholds.action) {
        if signal.is_gate() || thresholds.penalty_multiplier == Some(0.0) {
            SignalSeverity::Gate
        } else {
            SignalSeverity::Critical
        }
    } else if past(thresholds.warn) {
        SignalSeverity::Warn
    } else {
        SignalSeverity::Ok
    }
}

fn multiplier_for(signal: SignalKey, severity: SignalSeverity, thresholds: Thresholds) -> f64 {
    if !signal.affects_rotation() || !thresholds.enabled {
        return 1.0;
    }
    match severity {
        SignalSeverity::Ok | SignalSeverity::Unmeasured => 1.0,
        SignalSeverity::Gate => MULTIPLIER_AT_GATE,
        SignalSeverity::Warn | SignalSeverity::Critical => thresholds
            .penalty_multiplier
            .unwrap_or_else(|| ladder_multiplier(severity)),
    }
}

fn explain(
    signal: SignalKey,
    state: SignalState,
    severity: SignalSeverity,
    sample: Option<Sample>,
    thresholds: Thresholds,
) -> String {
    match state {
        SignalState::NotApplicable => {
            format!("{} does not apply to this mailbox.", signal.label())
        }
        SignalState::NoData(reason) => {
            format!("{} is unmeasured: {}", signal.label(), reason.explanation())
        }
        SignalState::Measured(value) => {
            let counts = sample.map_or_else(String::new, |sample| {
                format!(" ({} of {})", sample.numerator, sample.denominator)
            });
            let rendered = match signal.unit() {
                Unit::Ratio => format!("{:.2}%", value * 100.0),
                Unit::Count | Unit::Boolean => format!("{value:.0}"),
                Unit::Seconds => format!("{value:.0}s"),
            };
            let comparison = match (severity, thresholds.warn, thresholds.action) {
                (SignalSeverity::Ok, Some(warn), _) => {
                    format!(", inside the {} threshold of {warn}", "warn")
                }
                (SignalSeverity::Warn, Some(warn), _) => {
                    format!(", past the warn threshold {warn}")
                }
                (SignalSeverity::Critical | SignalSeverity::Gate, _, Some(action)) => {
                    format!(", past the action threshold {action}")
                }
                _ => String::new(),
            };
            format!(
                "{} is {rendered}{counts}{comparison}, over {}.",
                signal.label(),
                window_phrase(signal.window())
            )
        }
    }
}

fn window_phrase(window: Window) -> String {
    match window {
        Window::TrailingSends(n) => format!("the last {n} delivery attempts"),
        Window::TrailingHours(n) => format!("the last {n} hours"),
        Window::TrailingDays(n) => format!("the last {n} days"),
        Window::Live => "right now".to_owned(),
    }
}

/// One named factor of the rotation weight.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RotationFactor {
    /// Which signal produced it.
    pub signal: SignalKey,
    /// Its severity.
    pub severity: SignalSeverity,
    /// The multiplier it contributes.
    pub multiplier: f64,
}

/// The published multiplier ladder, as an ordered list of rungs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationLadder;

impl RotationLadder {
    /// The rungs, for rendering.
    #[must_use]
    pub const fn rungs() -> &'static [(SignalSeverity, f64)] {
        ROTATION_LADDER
    }
}

/// A mailbox's health: the signals, and the rotation weight they produce.
///
/// **There is no overall number on this struct and there never will be.** The
/// closest thing is [`Self::rotation_weight`], which is not a health score: it
/// is the sending-rotation multiplier, it is the product of named factors, and
/// [`Self::rotation_factors`] says exactly which signal contributed what.
#[derive(Debug, Clone, PartialEq)]
pub struct MailboxHealth {
    /// Every signal, in catalogue order.
    pub signals: Vec<SignalEvaluation>,
}

impl MailboxHealth {
    /// Evaluate a set of measurements. Signals with no measurement are reported
    /// as `NoData`, never omitted — a missing row in the UI reads as "fine".
    #[must_use]
    pub fn evaluate(
        measurements: &[Measurement],
        thresholds_for: impl Fn(SignalKey) -> Thresholds,
    ) -> Self {
        let signals = SignalKey::ALL
            .iter()
            .map(|signal| {
                let thresholds = thresholds_for(*signal);
                let measurement = measurements
                    .iter()
                    .find(|measurement| measurement.signal == *signal)
                    .copied()
                    .unwrap_or_else(|| {
                        Measurement::unavailable(*signal, NoDataReason::IngestionNotConfigured)
                    });
                evaluate_signal(&measurement, thresholds)
            })
            .collect();
        Self { signals }
    }

    /// Evaluate with the shipped defaults.
    #[must_use]
    pub fn evaluate_with_defaults(measurements: &[Measurement]) -> Self {
        Self::evaluate(measurements, Thresholds::defaults_for)
    }

    /// One signal's evaluation.
    #[must_use]
    pub fn signal(&self, key: SignalKey) -> Option<&SignalEvaluation> {
        self.signals
            .iter()
            .find(|evaluation| evaluation.signal == key)
    }

    /// The named factors of the rotation weight, worst first.
    #[must_use]
    pub fn rotation_factors(&self) -> Vec<RotationFactor> {
        let mut factors: Vec<RotationFactor> = self
            .signals
            .iter()
            .map(|evaluation| RotationFactor {
                signal: evaluation.signal,
                severity: evaluation.severity,
                multiplier: evaluation.rotation_multiplier,
            })
            .collect();
        factors.sort_by(|a, b| {
            a.multiplier
                .partial_cmp(&b.multiplier)
                .unwrap_or(core::cmp::Ordering::Equal)
                .then_with(|| a.signal.cmp(&b.signal))
        });
        factors
    }

    /// The rotation weight: the product of the named factors.
    ///
    /// Not a health score. It answers exactly one question — "how much of this
    /// mailbox's share of today's sending should it get" — and every input to
    /// it is listed by [`Self::rotation_factors`].
    #[must_use]
    pub fn rotation_weight(&self) -> f64 {
        self.signals
            .iter()
            .fold(1.0, |weight, evaluation| {
                weight * evaluation.rotation_multiplier
            })
            .clamp(0.0, 1.0)
    }

    /// The signals currently stopping this mailbox from sending.
    #[must_use]
    pub fn blocking_signals(&self) -> Vec<&SignalEvaluation> {
        self.signals
            .iter()
            .filter(|evaluation| evaluation.is_blocking())
            .collect()
    }

    /// May this mailbox carry campaign sending right now?
    #[must_use]
    pub fn may_send(&self) -> bool {
        self.blocking_signals().is_empty()
    }

    /// The actions the protection registry should take, worst first.
    #[must_use]
    pub fn actions(&self) -> Vec<(SignalKey, ThresholdAction)> {
        self.signals
            .iter()
            .filter(|evaluation| {
                matches!(
                    evaluation.severity,
                    SignalSeverity::Critical | SignalSeverity::Gate
                )
            })
            .map(|evaluation| (evaluation.signal, evaluation.signal.action_at_threshold()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults(signal: SignalKey) -> Thresholds {
        Thresholds::defaults_for(signal)
    }

    #[test]
    fn keys_are_unique_and_well_formed() {
        let mut seen: Vec<&str> = Vec::new();
        for signal in SignalKey::ALL {
            assert!(!seen.contains(&signal.key()), "duplicate {}", signal.key());
            seen.push(signal.key());
            assert!(
                signal
                    .key()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{} is not snake_case",
                signal.key()
            );
            assert_eq!(SignalKey::parse(signal.key()), Some(*signal));
        }
        assert_eq!(
            SignalKey::ALL.len(),
            9,
            "SPEC §7.4 fixes nine named signals"
        );
    }

    #[test]
    fn every_signal_says_what_would_change_it() {
        for signal in SignalKey::ALL {
            assert!(
                signal.what_would_change_it().len() > 20,
                "{} has no actionable advice",
                signal.key()
            );
            assert!(!signal.source_description().is_empty());
        }
    }

    #[test]
    fn a_small_sample_reports_no_data_rather_than_a_number() {
        // 2 bounces in 40 sends is 5%, which would trip the action threshold —
        // and 40 is below the 50-send floor, so it is not a number yet.
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 2, 40),
            defaults(SignalKey::HardBounceRate),
        );
        assert_eq!(
            evaluation.state,
            SignalState::NoData(NoDataReason::InsufficientSample)
        );
        assert_eq!(evaluation.severity, SignalSeverity::Unmeasured);
        assert!(
            (evaluation.rotation_multiplier - 1.0).abs() < f64::EPSILON,
            "an unmeasured signal must not penalise rotation"
        );

        // 50 in 1000 is the same ratio with a sample that counts.
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 50, 1000),
            defaults(SignalKey::HardBounceRate),
        );
        assert_eq!(evaluation.severity, SignalSeverity::Critical);
    }

    #[test]
    fn thresholds_are_applied_in_the_right_direction() {
        // lower_is_better
        let ok = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 5, 1000),
            defaults(SignalKey::HardBounceRate),
        );
        assert_eq!(ok.severity, SignalSeverity::Ok);
        let warn = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 30, 1000),
            defaults(SignalKey::HardBounceRate),
        );
        assert_eq!(warn.severity, SignalSeverity::Warn);

        // higher_is_better
        let placement_ok = evaluate_signal(
            &Measurement::rate(SignalKey::WarmupInboxPlacementRate, 95, 100),
            defaults(SignalKey::WarmupInboxPlacementRate),
        );
        assert_eq!(placement_ok.severity, SignalSeverity::Ok);
        let placement_bad = evaluate_signal(
            &Measurement::rate(SignalKey::WarmupInboxPlacementRate, 70, 100),
            defaults(SignalKey::WarmupInboxPlacementRate),
        );
        assert_eq!(placement_bad.severity, SignalSeverity::Critical);
    }

    #[test]
    fn gates_zero_the_rotation_weight_and_stop_sending() {
        let listed = evaluate_signal(
            &Measurement::direct(SignalKey::BlocklistListings, 1.0),
            defaults(SignalKey::BlocklistListings),
        );
        assert_eq!(listed.severity, SignalSeverity::Gate);
        assert!(listed.is_blocking());
        assert!(listed.rotation_multiplier.abs() < f64::EPSILON);

        let health = MailboxHealth::evaluate_with_defaults(&[Measurement::direct(
            SignalKey::BlocklistListings,
            1.0,
        )]);
        assert!(!health.may_send());
        assert!(health.rotation_weight().abs() < f64::EPSILON);
        assert_eq!(health.blocking_signals().len(), 1);
    }

    #[test]
    fn credential_validity_is_inverted_and_gates() {
        let broken = evaluate_signal(
            &Measurement::direct(SignalKey::CredentialValidity, 0.0),
            defaults(SignalKey::CredentialValidity),
        );
        assert_eq!(broken.severity, SignalSeverity::Gate);

        let fine = evaluate_signal(
            &Measurement::direct(SignalKey::CredentialValidity, 1.0),
            defaults(SignalKey::CredentialValidity),
        );
        assert_eq!(fine.severity, SignalSeverity::Ok);
    }

    #[test]
    fn a_missing_measurement_is_reported_not_omitted() {
        let health = MailboxHealth::evaluate_with_defaults(&[]);
        assert_eq!(health.signals.len(), SignalKey::ALL.len());
        assert!(
            health
                .signals
                .iter()
                .all(|evaluation| evaluation.severity == SignalSeverity::Unmeasured),
            "a signal with no data must render as unmeasured, never as healthy"
        );
        assert!(
            health.may_send(),
            "an unmeasured gate must not block a mailbox that has simply not sent yet"
        );
    }

    #[test]
    fn the_rotation_weight_is_the_product_of_named_factors() {
        let health = MailboxHealth::evaluate_with_defaults(&[
            // warn: 3% bounces, threshold 2%
            Measurement::rate(SignalKey::HardBounceRate, 30, 1000),
            // warn: 6% deferrals, threshold 5%
            Measurement::rate(SignalKey::DeferralRate, 60, 1000),
        ]);

        let factors = health.rotation_factors();
        let product: f64 = factors.iter().map(|factor| factor.multiplier).product();
        assert!(
            (health.rotation_weight() - product).abs() < 1e-12,
            "the weight must be exactly the product of the published factors"
        );
        assert!((health.rotation_weight() - MULTIPLIER_AT_WARN * MULTIPLIER_AT_WARN).abs() < 1e-12);

        // Every factor below 1.0 names the signal that caused it.
        let penalising: Vec<SignalKey> = factors
            .iter()
            .filter(|factor| factor.multiplier < 1.0)
            .map(|factor| factor.signal)
            .collect();
        assert_eq!(
            penalising,
            vec![SignalKey::HardBounceRate, SignalKey::DeferralRate]
        );
    }

    #[test]
    fn a_reported_only_signal_never_touches_rotation() {
        assert!(!SignalKey::WarmupReplyRate.affects_rotation());
        let health = MailboxHealth::evaluate_with_defaults(&[Measurement::rate(
            SignalKey::WarmupReplyRate,
            1,
            100,
        )]);
        let evaluation = health
            .signal(SignalKey::WarmupReplyRate)
            .expect("the signal is always present");
        assert_eq!(evaluation.severity, SignalSeverity::Critical);
        assert!((evaluation.rotation_multiplier - 1.0).abs() < f64::EPSILON);
        assert!((health.rotation_weight() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_workspace_override_changes_thresholds_and_penalty() {
        let strict = Thresholds {
            warn: Some(0.001),
            action: Some(0.01),
            penalty_multiplier: Some(0.5),
            enabled: true,
        };
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 5, 1000),
            strict,
        );
        assert_eq!(evaluation.severity, SignalSeverity::Warn);
        assert!((evaluation.rotation_multiplier - 0.5).abs() < f64::EPSILON);

        // A zero penalty multiplier makes the signal a gate for that workspace.
        let gating = Thresholds {
            penalty_multiplier: Some(0.0),
            ..Thresholds::defaults_for(SignalKey::HardBounceRate)
        };
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 100, 1000),
            gating,
        );
        assert_eq!(evaluation.severity, SignalSeverity::Gate);
    }

    #[test]
    fn a_disabled_signal_is_unmeasured_and_neutral() {
        let disabled = Thresholds {
            enabled: false,
            ..Thresholds::defaults_for(SignalKey::ComplaintRate)
        };
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::ComplaintRate, 50, 1000),
            disabled,
        );
        assert_eq!(evaluation.severity, SignalSeverity::Unmeasured);
        assert!((evaluation.rotation_multiplier - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn explanations_carry_the_inputs() {
        let evaluation = evaluate_signal(
            &Measurement::rate(SignalKey::HardBounceRate, 30, 1000).with_coverage(0.61),
            defaults(SignalKey::HardBounceRate),
        );
        assert!(evaluation.explanation.contains("30 of 1000"));
        assert!(evaluation.explanation.contains("3.00%"));
        assert!(evaluation.explanation.contains("500 delivery attempts"));
        assert_eq!(evaluation.coverage_rate, Some(0.61));
        assert!(!evaluation.what_would_change_it().is_empty());
    }

    #[test]
    fn no_data_explains_which_feed_is_missing() {
        let evaluation = evaluate_signal(
            &Measurement::unavailable(SignalKey::AuthPassRate, NoDataReason::NoDmarcReports),
            defaults(SignalKey::AuthPassRate),
        );
        assert!(evaluation.explanation.contains("DMARC aggregate reports"));
        assert_eq!(evaluation.severity, SignalSeverity::Unmeasured);
        assert!(
            SignalKey::AuthPassRate.unmeasurable_note().is_some(),
            "the honest limit must be printed on the signal"
        );
    }

    #[test]
    fn the_actions_list_names_the_signal_and_the_response() {
        let health = MailboxHealth::evaluate_with_defaults(&[
            Measurement::rate(SignalKey::HardBounceRate, 100, 1000),
            Measurement::rate(SignalKey::ComplaintRate, 5, 1000),
        ]);
        let actions = health.actions();
        assert!(actions.contains(&(
            SignalKey::HardBounceRate,
            ThresholdAction::ThrottleThenPause
        )));
        assert!(actions.contains(&(SignalKey::ComplaintRate, ThresholdAction::Pause)));
    }

    /// `0086_health_signals.sql` seeds the catalogue this enum mirrors. Drift
    /// between them means the API returns signals the database has no row for.
    #[test]
    fn catalogue_matches_the_migration() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../migrations/0086_health_signals.sql"
        );
        let Ok(sql) = std::fs::read_to_string(path) else {
            // Vendored without the migrations: nothing to compare against.
            return;
        };

        for signal in SignalKey::ALL {
            let needle = format!("('{}',", signal.key());
            assert!(
                sql.contains(&needle),
                "{} is not seeded by 0086_health_signals.sql",
                signal.key()
            );
        }

        // And nothing is seeded that this enum does not know about. Only the
        // rows of the `health_signal` insert count; the file seeds other
        // tables too.
        let mut in_seed = false;
        let mut seeded: Vec<String> = Vec::new();
        for line in sql.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("insert into health_signal") {
                in_seed = true;
                continue;
            }
            if in_seed && (trimmed.starts_with("create ") || trimmed.starts_with("insert into ")) {
                in_seed = false;
            }
            if !in_seed {
                continue;
            }
            if let Some(key) = trimmed
                .strip_prefix("('")
                .and_then(|rest| rest.split_once('\''))
                .map(|(key, _)| key.to_owned())
            {
                seeded.push(key);
            }
        }
        assert_eq!(
            seeded.len(),
            SignalKey::ALL.len(),
            "parsed {seeded:?} from the migration"
        );
        for key in &seeded {
            assert!(
                SignalKey::parse(key).is_some(),
                "the migration seeds `{key}`, which SignalKey does not know about"
            );
        }
    }
}
