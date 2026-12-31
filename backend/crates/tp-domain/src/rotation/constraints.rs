//! Hard constraints a rotation choice may never violate.
//!
//! research-deliverability.md §4.1's C1–C11, as one enumerated type and one
//! function. Two reasons for the shape:
//!
//! 1. **Every rejection is nameable.** "Why did this campaign not send?" is the
//!    single most-asked support question in this product category, and the
//!    answer must be a specific constraint, not "no eligible mailbox".
//!    [`Rejection`] carries the constraint id, so the UI can say
//!    *"C3: the sending domain hit its daily cap at 11:42"*.
//!
//! 2. **The list is checked in one place.** A constraint checked at enqueue but
//!    not at dispatch is a constraint that does not exist — §6.8 makes exactly
//!    that point about suppression. [`admissible`] is the whole list, so a
//!    caller cannot check nine of eleven.

use core::fmt;

/// The §4.1 constraint identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Constraint {
    /// C1 — `m.sent_today < m.daily_cap`.
    MailboxDailyCap,
    /// C2 — `m.sent_in_last_hour < m.hourly_cap`.
    MailboxHourlyCap,
    /// C3 — `domain(m).sent_today < domain.daily_cap`.
    DomainDailyCap,
    /// C4 — `now ∈ send_window(l.timezone, campaign.schedule)`.
    SendWindow,
    /// C5 — `now - m.last_send_at ≥ m.min_gap`.
    MinimumGap,
    /// C6 — the mailbox is in `SENDING` and its domain checks pass.
    MailboxNotSending,
    /// C7 — the lead is suppressed at workspace or campaign scope.
    Suppressed,
    /// C8 — `campaign.sent_today < campaign.daily_cap`.
    CampaignDailyCap,
    /// C9 — thread continuity: a lead with prior sends in this campaign must
    /// keep the same mailbox.
    ThreadContinuity,
    /// C10 — per-recipient-domain concurrency.
    RecipientDomainConcurrency,
    /// C11 — the provider circuit breaker is open.
    CircuitBreakerOpen,
}

impl Constraint {
    /// The `C`-number from the §4.1 table, for logs and UI copy.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::MailboxDailyCap => "C1",
            Self::MailboxHourlyCap => "C2",
            Self::DomainDailyCap => "C3",
            Self::SendWindow => "C4",
            Self::MinimumGap => "C5",
            Self::MailboxNotSending => "C6",
            Self::Suppressed => "C7",
            Self::CampaignDailyCap => "C8",
            Self::ThreadContinuity => "C9",
            Self::RecipientDomainConcurrency => "C10",
            Self::CircuitBreakerOpen => "C11",
        }
    }

    /// A sentence an operator can act on.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::MailboxDailyCap => "this mailbox has reached its daily cap",
            Self::MailboxHourlyCap => "this mailbox has reached its hourly cap",
            Self::DomainDailyCap => "the sending domain has reached its daily cap",
            Self::SendWindow => "the lead's local time is outside the campaign's send window",
            Self::MinimumGap => "not enough time has passed since this mailbox's last send",
            Self::MailboxNotSending => {
                "the mailbox is not in the sending state, or its domain checks are failing"
            }
            Self::Suppressed => "the lead is suppressed",
            Self::CampaignDailyCap => "the campaign has reached its daily cap",
            Self::ThreadContinuity => {
                "the mailbox that started this thread is unavailable, and grafting a \
                 different mailbox onto an existing thread is never done"
            }
            Self::RecipientDomainConcurrency => {
                "too many sends to this recipient domain are already in flight"
            }
            Self::CircuitBreakerOpen => "the provider circuit breaker for this mailbox is open",
        }
    }

    /// Whether a rejection on this constraint is about the **lead** rather than
    /// the mailbox.
    ///
    /// A lead-scoped rejection means trying a different mailbox will not help,
    /// so the scheduler should stop searching rather than walking the pool.
    #[must_use]
    pub const fn is_lead_scoped(self) -> bool {
        matches!(
            self,
            Self::SendWindow
                | Self::Suppressed
                | Self::CampaignDailyCap
                | Self::RecipientDomainConcurrency
        )
    }
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.id(), self.explanation())
    }
}

/// Why a candidate send was not admissible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// Which constraint failed.
    pub constraint: Constraint,
    /// Extra context for the operator — a number, a time, a mailbox name.
    /// Never lead data.
    pub detail: Option<String>,
}

impl Rejection {
    /// A rejection with no extra context.
    #[must_use]
    pub const fn new(constraint: Constraint) -> Self {
        Self {
            constraint,
            detail: None,
        }
    }

    /// A rejection with context.
    #[must_use]
    pub fn with_detail(constraint: Constraint, detail: impl Into<String>) -> Self {
        Self {
            constraint,
            detail: Some(detail.into()),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) => write!(f, "{} ({detail})", self.constraint),
            None => write!(f, "{}", self.constraint),
        }
    }
}

/// The mailbox lifecycle state from §3.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MailboxState {
    /// Created, nothing attempted.
    New,
    /// Credentials being verified.
    Connecting,
    /// Credentials rejected.
    AuthFailed,
    /// Reachable, not yet warming.
    Connected,
    /// In the warmup pool, not carrying campaign volume.
    Warming,
    /// Meets the §3.7 conditions, not yet assigned to a campaign.
    Warmed,
    /// Carrying campaign volume. **The only state that may send.**
    Sending,
    /// A protection rule fired. Campaign sending stops; warmup continues at
    /// reduced volume.
    Cooling,
    /// Operator-paused.
    Paused,
    /// Token or credential failure.
    Disconnected,
}

impl MailboxState {
    /// Whether campaign mail may leave this mailbox.
    #[must_use]
    pub const fn may_send_campaign(self) -> bool {
        matches!(self, Self::Sending)
    }

    /// Whether warmup mail may leave this mailbox.
    ///
    /// `Cooling` still warms — that is the point of the state: §3.7 says
    /// *"campaign sending stops, warmup continues at reduced volume"*.
    #[must_use]
    pub const fn may_send_warmup(self) -> bool {
        matches!(
            self,
            Self::Warming | Self::Warmed | Self::Sending | Self::Cooling
        )
    }

    /// Whether this state can recover on its own, or needs a human.
    #[must_use]
    pub const fn needs_operator(self) -> bool {
        matches!(self, Self::AuthFailed | Self::Paused | Self::Disconnected)
    }

    /// A stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Connecting => "connecting",
            Self::AuthFailed => "auth_failed",
            Self::Connected => "connected",
            Self::Warming => "warming",
            Self::Warmed => "warmed",
            Self::Sending => "sending",
            Self::Cooling => "cooling",
            Self::Paused => "paused",
            Self::Disconnected => "disconnected",
        }
    }
}

/// Everything §4.1 needs to know about a candidate `(mailbox, lead, step)`.
///
/// Assembled by the scheduler from database state; kept as a plain value so the
/// admissibility rule itself is pure and exhaustively testable.
// The bools are not a state machine waiting to be discovered: each one is a
// separate, independently-sourced constraint from §4.1 (C4, C6, C7, C11), and
// they are deliberately named after the constraint they answer so `admissible`
// reads as the document does. Collapsing them into enums would make the rule
// harder to check against the spec, not easier.
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per independent §4.1 constraint; the spec is the shape"
)]
#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    /// C1/C2/C3 — the mailbox's caps and counters.
    pub load: super::credit::MailboxLoad,
    /// C4 — whether `now` is inside the lead's send window.
    pub in_send_window: bool,
    /// C5 — seconds since this mailbox last sent. `None` means never.
    pub secs_since_last_send: Option<u32>,
    /// C6 — the mailbox's state.
    pub state: MailboxState,
    /// C6 — whether the sending domain's authentication checks pass.
    pub domain_checks_pass: bool,
    /// C7 — whether the lead is suppressed at any scope.
    pub lead_suppressed: bool,
    /// C8 — the campaign's daily cap.
    pub campaign_daily_cap: u32,
    /// C8 — the campaign's sends today.
    pub campaign_sent_today: u32,
    /// C9 — the mailbox already assigned to this lead's thread, if any.
    /// `Some(false)` means a thread exists and this is the *wrong* mailbox.
    pub thread_mailbox_matches: Option<bool>,
    /// C10 — sends in flight to this recipient's domain.
    pub recipient_domain_inflight: u32,
    /// C11 — whether the provider circuit breaker is open.
    pub breaker_open: bool,
}

/// `[PRODUCT]` default for C10, §4.1.
pub const RECIPIENT_DOMAIN_CONCURRENCY: u32 = 3;

/// Check every constraint in §4.1 order.
///
/// Returns `Ok(())` when the send may proceed, or the **first** constraint that
/// failed. First rather than all: the checks are ordered cheapest-and-most-
/// decisive first, and an operator reading "C7: the lead is suppressed" does
/// not also need to know the mailbox was near its hourly cap.
pub fn admissible(
    candidate: &Candidate,
    recipient_domain_concurrency: u32,
) -> Result<(), Rejection> {
    // C7 first among the lead-scoped checks: a suppressed lead must never be
    // mailed, and finding that out before touching mailbox state is both
    // cheaper and safer.
    if candidate.lead_suppressed {
        return Err(Rejection::new(Constraint::Suppressed));
    }

    if !candidate.in_send_window {
        return Err(Rejection::new(Constraint::SendWindow));
    }

    if candidate.campaign_sent_today >= candidate.campaign_daily_cap {
        return Err(Rejection::with_detail(
            Constraint::CampaignDailyCap,
            format!(
                "{} of {} sent today",
                candidate.campaign_sent_today, candidate.campaign_daily_cap
            ),
        ));
    }

    if candidate.recipient_domain_inflight >= recipient_domain_concurrency {
        return Err(Rejection::with_detail(
            Constraint::RecipientDomainConcurrency,
            format!(
                "{} in flight, limit {recipient_domain_concurrency}",
                candidate.recipient_domain_inflight
            ),
        ));
    }

    // C9 — thread continuity. Checked before the caps so that a lead whose
    // thread belongs to a capped-out mailbox is *deferred*, not reassigned.
    if candidate.thread_mailbox_matches == Some(false) {
        return Err(Rejection::new(Constraint::ThreadContinuity));
    }

    // C6.
    if !candidate.state.may_send_campaign() {
        return Err(Rejection::with_detail(
            Constraint::MailboxNotSending,
            format!("state is `{}`", candidate.state.as_str()),
        ));
    }
    if !candidate.domain_checks_pass {
        return Err(Rejection::with_detail(
            Constraint::MailboxNotSending,
            "the sending domain's SPF/DKIM/DMARC checks are not passing",
        ));
    }

    // C11.
    if candidate.breaker_open {
        return Err(Rejection::new(Constraint::CircuitBreakerOpen));
    }

    // C1, C2, C3 — reported individually so the operator learns which cap bit.
    let load = candidate.load;
    if load.sent_today >= load.daily_cap {
        return Err(Rejection::with_detail(
            Constraint::MailboxDailyCap,
            format!("{} of {} sent today", load.sent_today, load.daily_cap),
        ));
    }
    if load.sent_in_last_hour >= load.hourly_cap {
        return Err(Rejection::with_detail(
            Constraint::MailboxHourlyCap,
            format!(
                "{} of {} sent this hour",
                load.sent_in_last_hour, load.hourly_cap
            ),
        ));
    }
    if load.domain_sent_today >= load.domain_daily_cap {
        return Err(Rejection::with_detail(
            Constraint::DomainDailyCap,
            format!(
                "{} of {} sent today across the domain",
                load.domain_sent_today, load.domain_daily_cap
            ),
        ));
    }

    // C5.
    if let Some(elapsed) = candidate.secs_since_last_send
        && elapsed < load.min_gap_secs
    {
        return Err(Rejection::with_detail(
            Constraint::MinimumGap,
            format!(
                "{elapsed}s since the last send, minimum {}s",
                load.min_gap_secs
            ),
        ));
    }

    Ok(())
}

/// How long a thread will wait for its assigned mailbox to recover before the
/// sequence gives up. `[PRODUCT]` §4.5 `max_thread_defer` — 72 hours.
pub const MAX_THREAD_DEFER_HOURS: i64 = 72;

/// What to do when a lead's thread mailbox is unavailable.
///
/// research-deliverability.md §4.5 is unambiguous:
///
/// > *"do NOT silently reassign an in-flight thread"*
/// >
/// > *"If `max_defer` elapses: either stop the sequence for that lead (default)
/// > or start a **fresh thread** from a new mailbox with a new `Message-ID` and
/// > no `In-Reply-To` — never graft a new mailbox onto an old thread."*
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThreadDecision {
    /// Send from the mailbox that owns the thread.
    UseAssigned,
    /// Wait for it to recover.
    Defer,
    /// The defer window elapsed and the campaign is configured to restart:
    /// pick a new mailbox, mint a new `Message-ID`, send **no** `In-Reply-To`
    /// or `References`.
    StartFreshThread,
    /// The defer window elapsed and the campaign stops for this lead. Default.
    StopSequence,
}

/// Decide what to do about an existing thread assignment.
///
/// `hours_deferred` is how long the thread has already been waiting.
/// `restart_on_timeout` is the campaign's opt-in to the fresh-thread branch;
/// §4.5 makes stopping the default.
#[must_use]
pub fn thread_decision(
    assigned_state: MailboxState,
    assigned_admissible: bool,
    hours_deferred: i64,
    restart_on_timeout: bool,
    max_defer_hours: i64,
) -> ThreadDecision {
    if assigned_state.may_send_campaign() && assigned_admissible {
        return ThreadDecision::UseAssigned;
    }
    if hours_deferred < max_defer_hours {
        return ThreadDecision::Defer;
    }
    if restart_on_timeout {
        ThreadDecision::StartFreshThread
    } else {
        ThreadDecision::StopSequence
    }
}

/// Sequence-scheduling priority, §4.6.
///
/// > *"Priority order: `1 = due follow-ups, 2 = retries, 3 = new leads,
/// > 4 = warmup`."*
///
/// Follow-ups first because a follow-up has a scheduled date and missing it
/// damages the sequence; new step-1 leads are elastic. Warmup is last but
/// **reserved** — §4.6 requires the warmup allocation to be taken off a
/// mailbox's cap before campaign scheduling sees it, so campaigns cannot
/// starve warmup by being higher priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// A follow-up step whose scheduled date has arrived.
    DueFollowUp = 1,
    /// A previously failed send being retried.
    Retry = 2,
    /// A lead entering the sequence at step 1.
    NewLead = 3,
    /// Warmup traffic.
    Warmup = 4,
}

impl Priority {
    /// The numeric rank — lower is more urgent.
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation::credit::MailboxLoad;

    fn healthy_load() -> MailboxLoad {
        MailboxLoad {
            daily_cap: 50,
            sent_today: 10,
            hourly_cap: 10,
            sent_in_last_hour: 2,
            domain_daily_cap: 200,
            domain_sent_today: 30,
            min_gap_secs: 90,
        }
    }

    fn healthy() -> Candidate {
        Candidate {
            load: healthy_load(),
            in_send_window: true,
            secs_since_last_send: Some(200),
            state: MailboxState::Sending,
            domain_checks_pass: true,
            lead_suppressed: false,
            campaign_daily_cap: 400,
            campaign_sent_today: 100,
            thread_mailbox_matches: None,
            recipient_domain_inflight: 0,
            breaker_open: false,
        }
    }

    fn reject(c: Candidate) -> Constraint {
        admissible(&c, RECIPIENT_DOMAIN_CONCURRENCY)
            .expect_err("should have been rejected")
            .constraint
    }

    #[test]
    fn a_healthy_candidate_is_admissible() {
        assert!(admissible(&healthy(), RECIPIENT_DOMAIN_CONCURRENCY).is_ok());
    }

    #[test]
    fn a_suppressed_lead_is_refused_before_anything_else() {
        // Even with every other constraint also failing, the suppression is
        // what is reported: it is the one that must never be overridden.
        let c = Candidate {
            lead_suppressed: true,
            in_send_window: false,
            state: MailboxState::Paused,
            breaker_open: true,
            ..healthy()
        };
        assert_eq!(reject(c), Constraint::Suppressed);
    }

    #[test]
    fn each_constraint_is_reachable_and_named() {
        let cases: [(Candidate, Constraint); 10] = [
            (
                Candidate {
                    in_send_window: false,
                    ..healthy()
                },
                Constraint::SendWindow,
            ),
            (
                Candidate {
                    campaign_sent_today: 400,
                    ..healthy()
                },
                Constraint::CampaignDailyCap,
            ),
            (
                Candidate {
                    recipient_domain_inflight: 3,
                    ..healthy()
                },
                Constraint::RecipientDomainConcurrency,
            ),
            (
                Candidate {
                    thread_mailbox_matches: Some(false),
                    ..healthy()
                },
                Constraint::ThreadContinuity,
            ),
            (
                Candidate {
                    state: MailboxState::Cooling,
                    ..healthy()
                },
                Constraint::MailboxNotSending,
            ),
            (
                Candidate {
                    domain_checks_pass: false,
                    ..healthy()
                },
                Constraint::MailboxNotSending,
            ),
            (
                Candidate {
                    breaker_open: true,
                    ..healthy()
                },
                Constraint::CircuitBreakerOpen,
            ),
            (
                Candidate {
                    load: MailboxLoad {
                        sent_today: 50,
                        ..healthy_load()
                    },
                    ..healthy()
                },
                Constraint::MailboxDailyCap,
            ),
            (
                Candidate {
                    load: MailboxLoad {
                        sent_in_last_hour: 10,
                        ..healthy_load()
                    },
                    ..healthy()
                },
                Constraint::MailboxHourlyCap,
            ),
            (
                Candidate {
                    secs_since_last_send: Some(30),
                    ..healthy()
                },
                Constraint::MinimumGap,
            ),
        ];
        for (candidate, expected) in cases {
            assert_eq!(reject(candidate), expected, "{expected:?}");
        }
    }

    #[test]
    fn the_domain_cap_is_reported_separately_from_the_mailbox_cap() {
        let c = Candidate {
            load: MailboxLoad {
                domain_sent_today: 200,
                ..healthy_load()
            },
            ..healthy()
        };
        assert_eq!(reject(c), Constraint::DomainDailyCap);
    }

    #[test]
    fn a_never_sent_mailbox_passes_the_minimum_gap() {
        let c = Candidate {
            secs_since_last_send: None,
            ..healthy()
        };
        assert!(admissible(&c, RECIPIENT_DOMAIN_CONCURRENCY).is_ok());
    }

    #[test]
    fn a_thread_whose_mailbox_matches_is_fine() {
        let c = Candidate {
            thread_mailbox_matches: Some(true),
            ..healthy()
        };
        assert!(admissible(&c, RECIPIENT_DOMAIN_CONCURRENCY).is_ok());
    }

    #[test]
    fn every_rejection_carries_an_explanation_an_operator_can_read() {
        let c = Candidate {
            load: MailboxLoad {
                sent_today: 50,
                ..healthy_load()
            },
            ..healthy()
        };
        let rejection = admissible(&c, RECIPIENT_DOMAIN_CONCURRENCY).expect_err("rejected");
        let rendered = rejection.to_string();
        assert!(rendered.starts_with("C1:"));
        assert!(rendered.contains("daily cap"));
        assert!(rendered.contains("50 of 50"));
    }

    #[test]
    fn lead_scoped_rejections_are_marked_so_the_scheduler_stops_searching() {
        assert!(Constraint::Suppressed.is_lead_scoped());
        assert!(Constraint::SendWindow.is_lead_scoped());
        assert!(Constraint::CampaignDailyCap.is_lead_scoped());
        assert!(Constraint::RecipientDomainConcurrency.is_lead_scoped());
        // Trying another mailbox helps for these.
        assert!(!Constraint::MailboxDailyCap.is_lead_scoped());
        assert!(!Constraint::MinimumGap.is_lead_scoped());
        assert!(!Constraint::CircuitBreakerOpen.is_lead_scoped());
    }

    #[test]
    fn constraint_ids_are_the_spec_numbers_and_are_unique() {
        let all = [
            Constraint::MailboxDailyCap,
            Constraint::MailboxHourlyCap,
            Constraint::DomainDailyCap,
            Constraint::SendWindow,
            Constraint::MinimumGap,
            Constraint::MailboxNotSending,
            Constraint::Suppressed,
            Constraint::CampaignDailyCap,
            Constraint::ThreadContinuity,
            Constraint::RecipientDomainConcurrency,
            Constraint::CircuitBreakerOpen,
        ];
        assert_eq!(all.len(), 11, "the §4.1 table has eleven rows");
        let mut ids: Vec<&str> = all.iter().map(|c| c.id()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len());
        assert!(all.iter().all(|c| !c.explanation().is_empty()));
    }

    // ── mailbox state ───────────────────────────────────────────────────────

    #[test]
    fn only_sending_may_carry_campaign_mail() {
        let all = [
            MailboxState::New,
            MailboxState::Connecting,
            MailboxState::AuthFailed,
            MailboxState::Connected,
            MailboxState::Warming,
            MailboxState::Warmed,
            MailboxState::Sending,
            MailboxState::Cooling,
            MailboxState::Paused,
            MailboxState::Disconnected,
        ];
        for state in all {
            assert_eq!(
                state.may_send_campaign(),
                state == MailboxState::Sending,
                "{state:?}"
            );
        }
    }

    /// The point of `Cooling`: campaign mail stops, warmup does not.
    #[test]
    fn cooling_still_warms() {
        assert!(!MailboxState::Cooling.may_send_campaign());
        assert!(MailboxState::Cooling.may_send_warmup());
    }

    #[test]
    fn a_disconnected_mailbox_warms_nothing_and_needs_a_human() {
        assert!(!MailboxState::Disconnected.may_send_warmup());
        assert!(MailboxState::Disconnected.needs_operator());
        assert!(MailboxState::AuthFailed.needs_operator());
        assert!(MailboxState::Paused.needs_operator());
        assert!(!MailboxState::Cooling.needs_operator());
    }

    // ── thread continuity ───────────────────────────────────────────────────

    #[test]
    fn a_healthy_thread_mailbox_is_used() {
        assert_eq!(
            thread_decision(
                MailboxState::Sending,
                true,
                0,
                false,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::UseAssigned
        );
    }

    #[test]
    fn an_unavailable_thread_mailbox_defers_rather_than_reassigning() {
        for state in [
            MailboxState::Cooling,
            MailboxState::Paused,
            MailboxState::Disconnected,
        ] {
            assert_eq!(
                thread_decision(state, false, 1, false, MAX_THREAD_DEFER_HOURS),
                ThreadDecision::Defer,
                "{state:?} must defer, never silently reassign"
            );
        }
    }

    #[test]
    fn a_capped_out_but_healthy_thread_mailbox_still_defers() {
        // The mailbox is `Sending` but not admissible right now — it hit its
        // daily cap. Deferring keeps the thread intact.
        assert_eq!(
            thread_decision(
                MailboxState::Sending,
                false,
                2,
                false,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::Defer
        );
    }

    #[test]
    fn the_default_after_the_defer_window_is_to_stop_the_sequence() {
        assert_eq!(
            thread_decision(
                MailboxState::Paused,
                false,
                72,
                false,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::StopSequence
        );
        assert_eq!(
            thread_decision(
                MailboxState::Paused,
                false,
                100,
                false,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::StopSequence
        );
    }

    #[test]
    fn the_opt_in_after_the_defer_window_starts_a_fresh_thread() {
        assert_eq!(
            thread_decision(
                MailboxState::Paused,
                false,
                72,
                true,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::StartFreshThread
        );
    }

    #[test]
    fn the_defer_window_is_the_documented_seventy_two_hours() {
        assert_eq!(MAX_THREAD_DEFER_HOURS, 72);
        assert_eq!(
            thread_decision(
                MailboxState::Paused,
                false,
                71,
                false,
                MAX_THREAD_DEFER_HOURS
            ),
            ThreadDecision::Defer
        );
    }

    // ── priority ────────────────────────────────────────────────────────────

    #[test]
    fn follow_ups_outrank_new_leads_and_warmup_is_last() {
        assert!(Priority::DueFollowUp < Priority::Retry);
        assert!(Priority::Retry < Priority::NewLead);
        assert!(Priority::NewLead < Priority::Warmup);
        assert_eq!(Priority::DueFollowUp.rank(), 1);
        assert_eq!(Priority::Warmup.rank(), 4);
    }
}
