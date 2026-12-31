//! Readiness gates: the named conditions a mailbox meets before it may carry
//! campaign mail.
//!
//! Sixteen gates, each with its own threshold, its own evidence and its own
//! hardness. Mirrors the `readiness_gate` catalogue seeded by
//! `backend/migrations/0087_readiness_and_allowance.sql`, which is ground truth;
//! [`tests::catalogue_matches_the_migration`] asserts the two agree.
//!
//! # `conditional` is the interesting hardness
//!
//! A `hard` gate blocks on failure. A `conditional` gate blocks on a **measured**
//! failure and only warns when the measurement is absent. That distinction is
//! the whole reason [`GateOutcome`] separates `Fail` from `NoData`: "the
//! external authentication verdict says you are unauthenticated" must stop
//! sending, and "no seed mailbox is configured so nobody has checked" must not,
//! because the second is a setup gap and blocking on it would make the product
//! unusable on day one.
//!
//! The blocking rule is expressed once, in [`GateEvaluation::is_blocking`], and
//! the database enforces the identical rule as a check constraint. Two
//! implementations of one rule is normally a smell; here it is deliberate,
//! because a bug in this rule either sends mail that should not go out or holds
//! a mailbox hostage, and the constraint makes the second copy unfalsifiable.

use crate::deliverability::score::{MailboxHealth, SignalKey};

/// Generates the gate catalogue from one table.
macro_rules! gate_catalogue {
    (
        $(
            $variant:ident => {
                key: $key:literal,
                family: $family:expr,
                label: $label:literal,
                evidence: $evidence:literal,
                hardness: $hardness:expr,
                fix: $fix:literal,
            }
        ),* $(,)?
    ) => {
        /// One named readiness condition.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum GateKey {
            $(
                #[doc = $label]
                #[doc = ""]
                #[doc = $evidence]
                $variant,
            )*
        }

        impl GateKey {
            /// Every gate, in display order.
            pub const ALL: &'static [GateKey] = &[ $( GateKey::$variant ),* ];

            /// The stable machine key.
            #[must_use]
            pub const fn key(self) -> &'static str {
                match self { $( Self::$variant => $key, )* }
            }

            /// Which family the gate belongs to.
            #[must_use]
            pub const fn family(self) -> GateFamily {
                match self { $( Self::$variant => $family, )* }
            }

            /// The human label.
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self { $( Self::$variant => $label, )* }
            }

            /// What the panel shows as proof.
            #[must_use]
            pub const fn evidence_label(self) -> &'static str {
                match self { $( Self::$variant => $evidence, )* }
            }

            /// The shipped hardness, before any workspace override.
            #[must_use]
            pub const fn default_hardness(self) -> Hardness {
                match self { $( Self::$variant => $hardness, )* }
            }

            /// What to do about a failure.
            #[must_use]
            pub const fn fix_hint(self) -> &'static str {
                match self { $( Self::$variant => $fix, )* }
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

/// Which part of the setup a gate belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateFamily {
    /// Can we log in and send at all?
    Connection,
    /// Is the mail authenticated?
    Authentication,
    /// Has the mailbox been warmed?
    Warmup,
    /// Legal and policy obligations.
    Compliance,
    /// Reputation signals.
    Reputation,
}

impl GateFamily {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Authentication => "authentication",
            Self::Warmup => "warmup",
            Self::Compliance => "compliance",
            Self::Reputation => "reputation",
        }
    }
}

/// How much a gate's failure matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hardness {
    /// A failure blocks campaign sending.
    Hard,
    /// A **measured** failure blocks; an absent measurement only warns.
    Conditional,
    /// Reported, never blocking.
    Advisory,
    /// Shown for context.
    Informational,
}

impl Hardness {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Conditional => "conditional",
            Self::Advisory => "advisory",
            Self::Informational => "informational",
        }
    }
}

gate_catalogue! {
    ImapSmtpAuthenticate => {
        key: "imap_smtp_authenticate",
        family: GateFamily::Connection,
        label: "IMAP and SMTP authenticate",
        evidence: "Last probe, with the server's verbatim response",
        hardness: Hardness::Hard,
        fix: "Re-enter credentials or re-authorise the mailbox.",
    },
    ExternalAuthVerdict => {
        key: "external_auth_verdict",
        family: GateFamily::Authentication,
        label: "External authentication verdict",
        evidence: "A cross-provider seed delivery's Authentication-Results, or DMARC aggregate rows covering this egress IP",
        hardness: Hardness::Conditional,
        fix: "Add a seed mailbox at another provider, or configure DMARC aggregate report ingestion.",
    },
    DomainPublishesDmarc => {
        key: "domain_publishes_dmarc",
        family: GateFamily::Authentication,
        label: "Domain publishes DMARC",
        evidence: "The DMARC record as found",
        hardness: Hardness::Hard,
        fix: "Publish a _dmarc TXT record for the sending domain.",
    },
    ListUnsubscribeConfigured => {
        key: "list_unsubscribe_configured",
        family: GateFamily::Compliance,
        label: "List-Unsubscribe and One-Click configured",
        evidence: "Tracking host and unsubscribe endpoint",
        hardness: Hardness::Hard,
        fix: "Set an active tracking domain for this mailbox.",
    },
    SenderIdentitySet => {
        key: "sender_identity_set",
        family: GateFamily::Compliance,
        label: "From-name set and signature carries no links",
        evidence: "The stored signature",
        hardness: Hardness::Advisory,
        fix: "Set a sender name; remove links from the signature.",
    },
    ReverseDnsMatchesHelo => {
        key: "reverse_dns_matches_helo",
        family: GateFamily::Reputation,
        label: "Egress IP has reverse DNS matching HELO",
        evidence: "The probe's Received chain",
        hardness: Hardness::Advisory,
        fix: "Informational on Google and Microsoft egress; actionable on your own MTA.",
    },
    NotBlocklisted => {
        key: "not_blocklisted",
        family: GateFamily::Reputation,
        label: "Egress IP and domain not on enabled blocklists",
        evidence: "The list, listing reason and delisting URL",
        hardness: Hardness::Advisory,
        fix: "Follow the delisting process for the named list.",
    },
    RampDayStarted => {
        key: "ramp_day_started",
        family: GateFamily::Warmup,
        label: "Ramp day at least 1",
        evidence: "First successful outbound of any class",
        hardness: Hardness::Informational,
        fix: "Enable warmup, or send a verified test message, to start the ramp.",
    },
    DaysWarming => {
        key: "days_warming",
        family: GateFamily::Warmup,
        label: "Days in warmup",
        evidence: "Warmup start date and accrued ramp days",
        hardness: Hardness::Hard,
        fix: "Keep warmup running. Idle days do not accrue.",
    },
    CurrentDailyVolume => {
        key: "current_daily_volume",
        family: GateFamily::Warmup,
        label: "Warmup daily volume reached",
        evidence: "Today's effective allowance",
        hardness: Hardness::Hard,
        fix: "Let the ramp continue, or raise the ramp ceiling.",
    },
    CumulativePoolSends => {
        key: "cumulative_pool_sends",
        family: GateFamily::Warmup,
        label: "Cumulative pool sends",
        evidence: "Count of warmup messages sent",
        hardness: Hardness::Hard,
        fix: "Keep warmup running, or add mailboxes to the pool so more pairings are available.",
    },
    PoolPlacementRatio => {
        key: "pool_placement_ratio",
        family: GateFamily::Warmup,
        label: "Pool inbox placement ratio",
        evidence: "Warmup messages by placement over 7 days",
        hardness: Hardness::Hard,
        fix: "Fix authentication first; placement in your own pool follows it.",
    },
    SpamPlacementTrend => {
        key: "spam_placement_trend",
        family: GateFamily::Warmup,
        label: "Spam placement trend not rising",
        evidence: "Daily spam placement, last 7 days",
        hardness: Hardness::Hard,
        fix: "Investigate content and authentication before raising volume.",
    },
    DistinctPartnerDomains => {
        key: "distinct_partner_domains",
        family: GateFamily::Warmup,
        label: "Distinct partner domains engaged",
        evidence: "Pairings in the last 7 days",
        hardness: Hardness::Hard,
        fix: "Add mailboxes on more domains to the pool, or accept the smaller pool's cap.",
    },
    NoRecentAuthErrors => {
        key: "no_recent_auth_errors",
        family: GateFamily::Connection,
        label: "No recent authentication errors",
        evidence: "Probe history, last 7 days",
        hardness: Hardness::Hard,
        fix: "Resolve the credential or token failure.",
    },
    PoolSufficientlySized => {
        key: "pool_sufficiently_sized",
        family: GateFamily::Warmup,
        label: "Pool large enough for the configured volume",
        evidence: "Pool participant count versus daily limit",
        hardness: Hardness::Advisory,
        fix: "Add mailboxes or seed mailboxes to the pool. Volume is capped rather than faked.",
    },
}

// ── Default thresholds ──────────────────────────────────────────────────────
// These mirror `readiness_gate.default_threshold` in the migration and are all
// `[PRODUCT]`: cautious choices, not measurements. Every one is overridable per
// workspace.

/// Days a mailbox must have been warming. `[PRODUCT]`
pub const REQUIRED_DAYS_WARMING: u32 = 14;

/// Warmup daily volume the ramp must have reached. `[PRODUCT]`
pub const REQUIRED_DAILY_VOLUME: u32 = 20;

/// Cumulative warmup messages sent. `[PRODUCT]`
pub const REQUIRED_CUMULATIVE_POOL_SENDS: u32 = 150;

/// Inbox placement ratio inside the pool over 7 days. `[PRODUCT]`
pub const REQUIRED_POOL_PLACEMENT_RATIO: f64 = 0.90;

/// Distinct partner domains engaged in the last 7 days. `[PRODUCT]`
pub const REQUIRED_DISTINCT_PARTNER_DOMAINS: u32 = 8;

/// Consecutive days the conditions must hold again before a cooling mailbox
/// resumes. `[PRODUCT]`
pub const RECOVERY_DAYS: u32 = 3;

/// What a gate evaluated to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    /// The condition holds.
    Pass,
    /// It does not.
    Fail,
    /// It has not been checked yet.
    Unverified,
    /// It cannot be measured — no feed, no sample.
    NoData,
    /// It does not apply to this mailbox.
    NotApplicable,
}

impl GateOutcome {
    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unverified => "unverified",
            Self::NoData => "no_data",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// One gate's evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct GateEvaluation {
    /// Which gate.
    pub gate: GateKey,
    /// The outcome.
    pub outcome: GateOutcome,
    /// The hardness in force, snapshotted so a later policy edit does not
    /// retroactively change why a mailbox was blocked.
    pub hardness: Hardness,
    /// The observed value, rendered for display: `"11 days"`, `"0.82"`.
    pub value: Option<String>,
    /// The threshold it was compared against.
    pub threshold: Option<String>,
    /// Estimated days until this gate could pass, when that is computable.
    /// The single most useful thing the readiness screen can show.
    pub eta_days: Option<u32>,
}

impl GateEvaluation {
    /// Does this gate stop campaign sending?
    ///
    /// The rule, and the same one the database enforces: a `hard` or
    /// `conditional` gate blocks on `Fail` and on nothing else. An unverified
    /// or unmeasurable condition is a setup gap, not a failure.
    #[must_use]
    pub const fn is_blocking(&self) -> bool {
        matches!(self.hardness, Hardness::Hard | Hardness::Conditional)
            && matches!(self.outcome, GateOutcome::Fail)
    }
}

/// Everything the gates need to know about a mailbox.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadinessInputs {
    /// Do IMAP and SMTP authenticate right now?
    pub credentials_valid: Option<bool>,
    /// Authentication errors in the last 7 days.
    pub recent_auth_errors: Option<u32>,
    /// Did a cross-provider seed message authenticate? `None` when no seed is
    /// configured — the conditional case.
    pub external_auth_pass: Option<bool>,
    /// Does the sending domain publish DMARC?
    pub dmarc_published: Option<bool>,
    /// Is one-click unsubscribe wired up?
    pub list_unsubscribe_ready: Option<bool>,
    /// Is a sender name set and the signature link-free?
    pub sender_identity_ready: Option<bool>,
    /// Does reverse DNS forward-confirm? `None` on provider egress, where it is
    /// correct by construction and not ours to fix.
    pub reverse_dns_ok: Option<bool>,
    /// Open blocklist listings. `None` when no source is enabled.
    pub blocklist_listings: Option<u32>,
    /// Accrued warmup days. Idle days do not count.
    pub days_warming: u32,
    /// Today's warmup allowance.
    pub current_daily_volume: u32,
    /// Warmup messages sent, ever.
    pub cumulative_pool_sends: u32,
    /// Inbox placement ratio in the pool over 7 days.
    pub pool_placement_ratio: Option<f64>,
    /// Slope of daily spam placement over 7 days; positive is rising.
    pub spam_placement_slope: Option<f64>,
    /// Distinct partner domains engaged in 7 days.
    pub distinct_partner_domains: u32,
    /// Is the pool big enough for the configured volume?
    pub pool_sufficient: Option<bool>,
}

impl Default for ReadinessInputs {
    /// A brand-new mailbox: nothing measured, nothing warmed.
    fn default() -> Self {
        Self {
            credentials_valid: None,
            recent_auth_errors: None,
            external_auth_pass: None,
            dmarc_published: None,
            list_unsubscribe_ready: None,
            sender_identity_ready: None,
            reverse_dns_ok: None,
            blocklist_listings: None,
            days_warming: 0,
            current_daily_volume: 0,
            cumulative_pool_sends: 0,
            pool_placement_ratio: None,
            spam_placement_slope: None,
            distinct_partner_domains: 0,
            pool_sufficient: None,
        }
    }
}

/// The thresholds in force. Defaults are the constants above.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReadinessThresholds {
    /// Days warming.
    pub days_warming: u32,
    /// Daily volume.
    pub daily_volume: u32,
    /// Cumulative sends.
    pub cumulative_sends: u32,
    /// Placement ratio.
    pub placement_ratio: f64,
    /// Partner domains.
    pub partner_domains: u32,
}

impl Default for ReadinessThresholds {
    fn default() -> Self {
        Self {
            days_warming: REQUIRED_DAYS_WARMING,
            daily_volume: REQUIRED_DAILY_VOLUME,
            cumulative_sends: REQUIRED_CUMULATIVE_POOL_SENDS,
            placement_ratio: REQUIRED_POOL_PLACEMENT_RATIO,
            partner_domains: REQUIRED_DISTINCT_PARTNER_DOMAINS,
        }
    }
}

/// The full readiness picture for one mailbox.
#[derive(Debug, Clone, PartialEq)]
pub struct Readiness {
    /// Every gate, in catalogue order. Never filtered: a gate missing from the
    /// list reads as passing.
    pub gates: Vec<GateEvaluation>,
}

impl Readiness {
    /// May this mailbox carry campaign mail?
    #[must_use]
    pub fn may_send(&self) -> bool {
        self.blocking().is_empty()
    }

    /// The gates currently blocking.
    #[must_use]
    pub fn blocking(&self) -> Vec<&GateEvaluation> {
        self.gates
            .iter()
            .filter(|gate| gate.is_blocking())
            .collect()
    }

    /// One gate.
    #[must_use]
    pub fn gate(&self, key: GateKey) -> Option<&GateEvaluation> {
        self.gates.iter().find(|gate| gate.gate == key)
    }

    /// Days until the mailbox could be ready, if every blocking gate has an
    /// estimate. `None` when at least one blocker cannot be forecast — an
    /// unpublished DMARC record has no ETA, it has an operator.
    #[must_use]
    pub fn eta_days(&self) -> Option<u32> {
        let blocking = self.blocking();
        if blocking.is_empty() {
            return Some(0);
        }
        blocking
            .iter()
            .map(|gate| gate.eta_days)
            .try_fold(0_u32, |worst, eta| eta.map(|eta| worst.max(eta)))
    }
}

/// Evaluate every gate.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one arm per gate, in catalogue order; splitting sixteen three-line arms across helpers hides the very list this function exists to be"
)]
pub fn evaluate(inputs: &ReadinessInputs, thresholds: &ReadinessThresholds) -> Readiness {
    let boolean = |gate: GateKey, value: Option<bool>| GateEvaluation {
        gate,
        outcome: match value {
            Some(true) => GateOutcome::Pass,
            Some(false) => GateOutcome::Fail,
            None => GateOutcome::Unverified,
        },
        hardness: gate.default_hardness(),
        value: value.map(|value| value.to_string()),
        threshold: Some("true".to_owned()),
        eta_days: None,
    };

    let counted = |gate: GateKey, value: u32, required: u32, per_day: Option<u32>| GateEvaluation {
        gate,
        outcome: if value >= required {
            GateOutcome::Pass
        } else {
            GateOutcome::Fail
        },
        hardness: gate.default_hardness(),
        value: Some(value.to_string()),
        threshold: Some(required.to_string()),
        eta_days: if value >= required {
            Some(0)
        } else {
            per_day.and_then(|per_day| {
                let remaining = required.saturating_sub(value);
                if per_day == 0 {
                    None
                } else {
                    remaining
                        .checked_add(per_day.saturating_sub(1))
                        .and_then(|rounded| rounded.checked_div(per_day))
                }
            })
        },
    };

    let mut gates = vec![
        boolean(GateKey::ImapSmtpAuthenticate, inputs.credentials_valid),
        GateEvaluation {
            gate: GateKey::ExternalAuthVerdict,
            outcome: match inputs.external_auth_pass {
                Some(true) => GateOutcome::Pass,
                Some(false) => GateOutcome::Fail,
                // The conditional case: nobody has checked, so this warns
                // rather than blocks.
                None => GateOutcome::NoData,
            },
            hardness: GateKey::ExternalAuthVerdict.default_hardness(),
            value: inputs.external_auth_pass.map(|value| value.to_string()),
            threshold: Some("pass".to_owned()),
            eta_days: None,
        },
        boolean(GateKey::DomainPublishesDmarc, inputs.dmarc_published),
        boolean(
            GateKey::ListUnsubscribeConfigured,
            inputs.list_unsubscribe_ready,
        ),
        boolean(GateKey::SenderIdentitySet, inputs.sender_identity_ready),
        GateEvaluation {
            gate: GateKey::ReverseDnsMatchesHelo,
            outcome: match inputs.reverse_dns_ok {
                Some(true) => GateOutcome::Pass,
                Some(false) => GateOutcome::Fail,
                // Provider egress: correct by construction, and a scary red
                // cross here for an OAuth mailbox is a support ticket.
                None => GateOutcome::NotApplicable,
            },
            hardness: GateKey::ReverseDnsMatchesHelo.default_hardness(),
            value: inputs.reverse_dns_ok.map(|value| value.to_string()),
            threshold: Some("forward-confirmed".to_owned()),
            eta_days: None,
        },
        GateEvaluation {
            gate: GateKey::NotBlocklisted,
            outcome: match inputs.blocklist_listings {
                Some(0) => GateOutcome::Pass,
                Some(_) => GateOutcome::Fail,
                None => GateOutcome::NoData,
            },
            hardness: GateKey::NotBlocklisted.default_hardness(),
            value: inputs.blocklist_listings.map(|count| count.to_string()),
            threshold: Some("0".to_owned()),
            eta_days: None,
        },
        counted(GateKey::RampDayStarted, inputs.days_warming, 1, Some(1)),
        counted(
            GateKey::DaysWarming,
            inputs.days_warming,
            thresholds.days_warming,
            Some(1),
        ),
        counted(
            GateKey::CurrentDailyVolume,
            inputs.current_daily_volume,
            thresholds.daily_volume,
            None,
        ),
        counted(
            GateKey::CumulativePoolSends,
            inputs.cumulative_pool_sends,
            thresholds.cumulative_sends,
            inputs.current_daily_volume.into(),
        ),
        GateEvaluation {
            gate: GateKey::PoolPlacementRatio,
            outcome: match inputs.pool_placement_ratio {
                Some(ratio) if ratio >= thresholds.placement_ratio => GateOutcome::Pass,
                Some(_) => GateOutcome::Fail,
                None => GateOutcome::NoData,
            },
            hardness: GateKey::PoolPlacementRatio.default_hardness(),
            value: inputs
                .pool_placement_ratio
                .map(|ratio| format!("{ratio:.2}")),
            threshold: Some(format!("{:.2}", thresholds.placement_ratio)),
            eta_days: None,
        },
        GateEvaluation {
            gate: GateKey::SpamPlacementTrend,
            outcome: match inputs.spam_placement_slope {
                Some(slope) if slope > 0.0 => GateOutcome::Fail,
                Some(_) => GateOutcome::Pass,
                None => GateOutcome::NoData,
            },
            hardness: GateKey::SpamPlacementTrend.default_hardness(),
            value: inputs
                .spam_placement_slope
                .map(|slope| format!("{slope:+.3}")),
            threshold: Some("<= 0".to_owned()),
            eta_days: None,
        },
        counted(
            GateKey::DistinctPartnerDomains,
            inputs.distinct_partner_domains,
            thresholds.partner_domains,
            None,
        ),
        GateEvaluation {
            gate: GateKey::NoRecentAuthErrors,
            outcome: match inputs.recent_auth_errors {
                Some(0) => GateOutcome::Pass,
                Some(_) => GateOutcome::Fail,
                None => GateOutcome::Unverified,
            },
            hardness: GateKey::NoRecentAuthErrors.default_hardness(),
            value: inputs.recent_auth_errors.map(|count| count.to_string()),
            threshold: Some("0".to_owned()),
            eta_days: None,
        },
        boolean(GateKey::PoolSufficientlySized, inputs.pool_sufficient),
    ];

    // The catalogue order is the display order; keep them aligned so the UI
    // does not have to re-sort.
    gates.sort_by_key(|evaluation| {
        GateKey::ALL
            .iter()
            .position(|key| *key == evaluation.gate)
            .unwrap_or(usize::MAX)
    });

    Readiness { gates }
}

/// Combine readiness with health: a mailbox sends only if **both** agree.
///
/// Kept as a separate function rather than folded into either side, because the
/// two answer different questions — "has this been set up and warmed" and "is
/// it behaving right now" — and an operator debugging a silent mailbox needs to
/// know which of the two is talking.
#[must_use]
pub fn may_send(readiness: &Readiness, health: &MailboxHealth) -> SendVerdict {
    let blocking_gates: Vec<GateKey> = readiness.blocking().iter().map(|gate| gate.gate).collect();
    let blocking_signals: Vec<SignalKey> = health
        .blocking_signals()
        .iter()
        .map(|signal| signal.signal)
        .collect();

    SendVerdict {
        allowed: blocking_gates.is_empty() && blocking_signals.is_empty(),
        blocking_gates,
        blocking_signals,
        rotation_weight: health.rotation_weight(),
    }
}

/// Why a mailbox may or may not send, in one object.
#[derive(Debug, Clone, PartialEq)]
pub struct SendVerdict {
    /// May it send?
    pub allowed: bool,
    /// Readiness gates holding it.
    pub blocking_gates: Vec<GateKey>,
    /// Health signals holding it.
    pub blocking_signals: Vec<SignalKey>,
    /// Its rotation weight, if it may send.
    pub rotation_weight: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deliverability::score::Measurement;

    fn warmed() -> ReadinessInputs {
        ReadinessInputs {
            credentials_valid: Some(true),
            recent_auth_errors: Some(0),
            external_auth_pass: Some(true),
            dmarc_published: Some(true),
            list_unsubscribe_ready: Some(true),
            sender_identity_ready: Some(true),
            reverse_dns_ok: None,
            blocklist_listings: Some(0),
            days_warming: 21,
            current_daily_volume: 40,
            cumulative_pool_sends: 400,
            pool_placement_ratio: Some(0.96),
            spam_placement_slope: Some(-0.01),
            distinct_partner_domains: 9,
            pool_sufficient: Some(true),
        }
    }

    #[test]
    fn keys_are_unique_and_parse() {
        let mut seen: Vec<&str> = Vec::new();
        for gate in GateKey::ALL {
            assert!(!seen.contains(&gate.key()), "duplicate {}", gate.key());
            seen.push(gate.key());
            assert_eq!(GateKey::parse(gate.key()), Some(*gate));
            assert!(!gate.fix_hint().is_empty());
            assert!(!gate.evidence_label().is_empty());
        }
    }

    #[test]
    fn a_fully_warmed_mailbox_passes_every_gate() {
        let readiness = evaluate(&warmed(), &ReadinessThresholds::default());
        assert!(
            readiness.may_send(),
            "blocked by {:?}",
            readiness.blocking()
        );
        assert_eq!(readiness.eta_days(), Some(0));
    }

    #[test]
    fn a_brand_new_mailbox_is_blocked_by_the_warmup_gates() {
        let readiness = evaluate(&ReadinessInputs::default(), &ReadinessThresholds::default());
        assert!(!readiness.may_send());
        let blocked: Vec<GateKey> = readiness.blocking().iter().map(|gate| gate.gate).collect();
        assert!(blocked.contains(&GateKey::DaysWarming));
        assert!(blocked.contains(&GateKey::CumulativePoolSends));
        assert!(blocked.contains(&GateKey::DistinctPartnerDomains));
    }

    /// The `conditional` rule, which is the one that is easy to get wrong.
    #[test]
    fn an_unmeasured_conditional_gate_warns_and_a_measured_failure_blocks() {
        let mut inputs = warmed();
        inputs.external_auth_pass = None;
        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        let gate = readiness
            .gate(GateKey::ExternalAuthVerdict)
            .expect("the gate is always present");
        assert_eq!(gate.outcome, GateOutcome::NoData);
        assert!(
            !gate.is_blocking(),
            "an unmeasured conditional must not block"
        );
        assert!(readiness.may_send());

        inputs.external_auth_pass = Some(false);
        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        assert!(
            readiness
                .gate(GateKey::ExternalAuthVerdict)
                .is_some_and(GateEvaluation::is_blocking),
            "a measured conditional failure must block"
        );
        assert!(!readiness.may_send());
    }

    #[test]
    fn advisory_gates_never_block() {
        let mut inputs = warmed();
        inputs.sender_identity_ready = Some(false);
        inputs.reverse_dns_ok = Some(false);
        inputs.blocklist_listings = Some(3);
        inputs.pool_sufficient = Some(false);

        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        for key in [
            GateKey::SenderIdentitySet,
            GateKey::ReverseDnsMatchesHelo,
            GateKey::NotBlocklisted,
            GateKey::PoolSufficientlySized,
        ] {
            let gate = readiness.gate(key).expect("present");
            assert_eq!(gate.outcome, GateOutcome::Fail);
            assert!(!gate.is_blocking(), "{} must not block", key.key());
        }
        assert!(readiness.may_send());
    }

    #[test]
    fn reverse_dns_is_not_applicable_on_provider_egress() {
        let readiness = evaluate(&warmed(), &ReadinessThresholds::default());
        assert_eq!(
            readiness
                .gate(GateKey::ReverseDnsMatchesHelo)
                .map(|g| g.outcome),
            Some(GateOutcome::NotApplicable)
        );
    }

    #[test]
    fn a_rising_spam_trend_blocks() {
        let mut inputs = warmed();
        inputs.spam_placement_slope = Some(0.04);
        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        assert!(!readiness.may_send());
        assert!(
            readiness
                .blocking()
                .iter()
                .any(|gate| gate.gate == GateKey::SpamPlacementTrend)
        );
    }

    #[test]
    fn placement_below_the_threshold_blocks_and_no_data_does_not() {
        let mut inputs = warmed();
        inputs.pool_placement_ratio = Some(0.71);
        assert!(!evaluate(&inputs, &ReadinessThresholds::default()).may_send());

        inputs.pool_placement_ratio = None;
        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        assert_eq!(
            readiness
                .gate(GateKey::PoolPlacementRatio)
                .map(|g| g.outcome),
            Some(GateOutcome::NoData)
        );
        assert!(readiness.may_send());
    }

    #[test]
    fn the_eta_is_the_worst_blocking_gate() {
        let inputs = ReadinessInputs {
            days_warming: 4, // 10 days short
            current_daily_volume: 30,
            cumulative_pool_sends: 60, // 90 short at 30/day = 3 days
            distinct_partner_domains: 9,
            credentials_valid: Some(true),
            recent_auth_errors: Some(0),
            dmarc_published: Some(true),
            list_unsubscribe_ready: Some(true),
            ..ReadinessInputs::default()
        };

        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        assert_eq!(readiness.eta_days(), Some(10));
    }

    #[test]
    fn an_eta_is_absent_when_a_blocker_cannot_be_forecast() {
        let mut inputs = warmed();
        inputs.dmarc_published = Some(false);
        let readiness = evaluate(&inputs, &ReadinessThresholds::default());
        assert!(!readiness.may_send());
        assert_eq!(
            readiness.eta_days(),
            None,
            "publishing a DNS record has no ETA, it has an operator"
        );
    }

    #[test]
    fn custom_thresholds_are_honoured() {
        let inputs = ReadinessInputs {
            credentials_valid: Some(true),
            recent_auth_errors: Some(0),
            dmarc_published: Some(true),
            list_unsubscribe_ready: Some(true),
            days_warming: 3,
            current_daily_volume: 5,
            cumulative_pool_sends: 10,
            distinct_partner_domains: 2,
            ..ReadinessInputs::default()
        };

        let lenient = ReadinessThresholds {
            days_warming: 3,
            daily_volume: 5,
            cumulative_sends: 10,
            placement_ratio: 0.5,
            partner_domains: 2,
        };
        assert!(evaluate(&inputs, &lenient).may_send());
        assert!(!evaluate(&inputs, &ReadinessThresholds::default()).may_send());
    }

    #[test]
    fn readiness_and_health_must_both_agree_before_sending() {
        let readiness = evaluate(&warmed(), &ReadinessThresholds::default());

        let healthy = MailboxHealth::evaluate_with_defaults(&[]);
        let verdict = may_send(&readiness, &healthy);
        assert!(verdict.allowed);
        assert!((verdict.rotation_weight - 1.0).abs() < f64::EPSILON);

        let listed = MailboxHealth::evaluate_with_defaults(&[Measurement::direct(
            SignalKey::BlocklistListings,
            2.0,
        )]);
        let verdict = may_send(&readiness, &listed);
        assert!(!verdict.allowed);
        assert!(verdict.blocking_gates.is_empty(), "readiness is fine");
        assert_eq!(verdict.blocking_signals, vec![SignalKey::BlocklistListings]);
    }

    /// `0087_readiness_and_allowance.sql` is ground truth for the catalogue.
    #[test]
    fn catalogue_matches_the_migration() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../migrations/0087_readiness_and_allowance.sql"
        );
        let Ok(sql) = std::fs::read_to_string(path) else {
            // Vendored without the migrations: nothing to compare against.
            return;
        };

        let mut in_seed = false;
        let mut seeded: Vec<(String, String, String)> = Vec::new();
        for line in sql.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("insert into readiness_gate") {
                in_seed = true;
                continue;
            }
            if in_seed && (trimmed.starts_with("create ") || trimmed.starts_with("insert into ")) {
                in_seed = false;
            }
            if !in_seed || !trimmed.starts_with("('") {
                continue;
            }
            let fields: Vec<&str> = trimmed.trim_start_matches('(').split("','").collect();
            let (Some(key), Some(family)) = (fields.first(), fields.get(1)) else {
                continue;
            };
            // hardness is the 5th field: key, family, label, evidence, hardness
            let hardness = fields.get(4).copied().unwrap_or_default();
            seeded.push((
                key.trim_start_matches('\'').to_owned(),
                (*family).to_owned(),
                hardness.to_owned(),
            ));
        }

        assert_eq!(
            seeded.len(),
            GateKey::ALL.len(),
            "the migration seeds {} gates and the enum has {}",
            seeded.len(),
            GateKey::ALL.len()
        );
        for (key, family, hardness) in &seeded {
            let gate = GateKey::parse(key)
                .unwrap_or_else(|| panic!("the migration seeds `{key}`, which GateKey lacks"));
            assert_eq!(gate.family().as_str(), family, "{key} family");
            assert_eq!(gate.default_hardness().as_str(), hardness, "{key} hardness");
        }
    }
}
