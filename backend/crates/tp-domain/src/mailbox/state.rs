//! The mailbox state machine, and the reason attached to every transition.
//!
//! Two independent enumerations, fixed by SPEC.md §3.3 and by the
//! `mailbox_status` / `mailbox_warmup_state` Postgres enums:
//!
//! * [`MailboxStatus`] — can this mailbox send at all?
//! * [`WarmupState`] — is it warming, and how is that going?
//!
//! They are independent on purpose. A paused mailbox may keep warming; a
//! mailbox whose warmup has degraded may still be `active` for a campaign that
//! is nearly finished. Collapsing them into one status is how "why is this
//! mailbox not sending" stops being answerable.
//!
//! # Every transition carries a reason
//!
//! [`transition`] refuses moves that are not in the machine, and every
//! successful move carries a [`TransitionReason`]. SPEC.md §3.7 requires "why is
//! this mailbox not sending" to be answerable in one click, and that is only
//! true if the reason was recorded at the moment of the change rather than
//! inferred afterwards from a timestamp.

use crate::error::DomainError;

/// Can this mailbox send? Mirrors the `mailbox_status` Postgres enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MailboxStatus {
    /// Connected but not finished: DNS, warmup or verification outstanding.
    SetupPending,
    /// Sending.
    Active,
    /// Stopped by the operator.
    Paused,
    /// The OAuth grant or password no longer works; the operator must re-auth.
    NeedsReauth,
    /// IMAP or SMTP is failing for a reason that is not authentication.
    ConnectionError,
    /// The sending domain's checks are failing.
    DnsError,
    /// Removed from service, deliberately or by the provider.
    Disconnected,
}

impl MailboxStatus {
    /// Every status.
    pub const ALL: &'static [Self] = &[
        Self::SetupPending,
        Self::Active,
        Self::Paused,
        Self::NeedsReauth,
        Self::ConnectionError,
        Self::DnsError,
        Self::Disconnected,
    ];

    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SetupPending => "setup_pending",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::NeedsReauth => "needs_reauth",
            Self::ConnectionError => "connection_error",
            Self::DnsError => "dns_error",
            Self::Disconnected => "disconnected",
        }
    }

    /// Parse from the schema's spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|status| status.as_str() == value)
            .copied()
    }

    /// May campaign mail leave this mailbox?
    ///
    /// Exactly one status says yes. Readiness gates and health signals then
    /// have their own say — see `warmup::readiness::may_send` — so this is
    /// necessary and not sufficient.
    #[must_use]
    pub const fn may_send(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Is the operator expected to do something?
    #[must_use]
    pub const fn needs_operator(self) -> bool {
        matches!(
            self,
            Self::NeedsReauth | Self::ConnectionError | Self::DnsError
        )
    }

    /// Is this a fault the system may clear by itself once the cause goes away?
    #[must_use]
    pub const fn self_clearing(self) -> bool {
        matches!(self, Self::ConnectionError | Self::DnsError)
    }
}

/// How warmup is going. Mirrors the `mailbox_warmup_state` Postgres enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum WarmupState {
    /// Not participating.
    Disabled,
    /// Participating, temporarily stopped.
    Paused,
    /// Climbing the ramp.
    Ramping,
    /// At the plateau and healthy.
    Active,
    /// Participating, but placement or bounces have deteriorated.
    Degraded,
}

impl WarmupState {
    /// Every state.
    pub const ALL: &'static [Self] = &[
        Self::Disabled,
        Self::Paused,
        Self::Ramping,
        Self::Active,
        Self::Degraded,
    ];

    /// The schema's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Paused => "paused",
            Self::Ramping => "ramping",
            Self::Active => "active",
            Self::Degraded => "degraded",
        }
    }

    /// Parse from the schema's spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|state| state.as_str() == value)
            .copied()
    }

    /// Is warmup mail flowing?
    #[must_use]
    pub const fn is_sending(self) -> bool {
        matches!(self, Self::Ramping | Self::Active | Self::Degraded)
    }
}

/// Why a transition happened. Stored with every change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransitionReason {
    /// A person did it.
    Operator,
    /// A successful connection probe.
    ProbeSucceeded,
    /// A failed connection probe.
    ProbeFailed,
    /// OAuth refused a refresh, or a password stopped working.
    CredentialRejected,
    /// The sending domain's checks are failing.
    DomainCheckFailed,
    /// The sending domain's checks recovered.
    DomainCheckRecovered,
    /// A readiness gate opened.
    ReadinessReached,
    /// A protection rule fired.
    ProtectionRule,
    /// A health signal crossed its action threshold.
    HealthSignal,
    /// Warmup finished ramping.
    RampComplete,
    /// Warmup metrics deteriorated.
    WarmupDegraded,
    /// Warmup metrics recovered and held.
    WarmupRecovered,
    /// The provider revoked access.
    ProviderRevoked,
}

impl TransitionReason {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::ProbeSucceeded => "probe_succeeded",
            Self::ProbeFailed => "probe_failed",
            Self::CredentialRejected => "credential_rejected",
            Self::DomainCheckFailed => "domain_check_failed",
            Self::DomainCheckRecovered => "domain_check_recovered",
            Self::ReadinessReached => "readiness_reached",
            Self::ProtectionRule => "protection_rule",
            Self::HealthSignal => "health_signal",
            Self::RampComplete => "ramp_complete",
            Self::WarmupDegraded => "warmup_degraded",
            Self::WarmupRecovered => "warmup_recovered",
            Self::ProviderRevoked => "provider_revoked",
        }
    }

    /// Was this the operator's own doing?
    ///
    /// An operator-initiated pause must not be undone by an automatic recovery;
    /// that is the difference between a tool and a fight.
    #[must_use]
    pub const fn is_operator(self) -> bool {
        matches!(self, Self::Operator)
    }
}

/// One recorded change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusTransition {
    /// Where it was.
    pub from: MailboxStatus,
    /// Where it went.
    pub to: MailboxStatus,
    /// Why.
    pub reason: TransitionReason,
}

/// Is this status change in the machine?
#[must_use]
pub fn is_permitted(from: MailboxStatus, to: MailboxStatus, reason: TransitionReason) -> bool {
    use MailboxStatus as S;

    if from == to {
        return false;
    }
    // Disconnection is always available: a provider can revoke at any moment,
    // and an operator can always remove a mailbox.
    if to == S::Disconnected {
        return true;
    }
    // A disconnected mailbox comes back only by the operator reconnecting it.
    if from == S::Disconnected {
        return to == S::SetupPending && reason.is_operator();
    }
    // An operator pause is only undone by an operator.
    if from == S::Paused && !reason.is_operator() {
        return false;
    }

    match (from, to) {
        // Setup completes, or fails in one of the ways setup fails.
        (S::SetupPending, S::Active) => {
            matches!(
                reason,
                TransitionReason::ReadinessReached
                    | TransitionReason::ProbeSucceeded
                    | TransitionReason::Operator
            )
        }
        // Setup fails into any fault; and pausing is always available from any
        // state that is not already paused or disconnected.
        (S::SetupPending, S::NeedsReauth | S::ConnectionError | S::DnsError)
        | (
            S::SetupPending | S::Active | S::NeedsReauth | S::ConnectionError | S::DnsError,
            S::Paused,
        ) => true,
        (S::Active, S::NeedsReauth) => matches!(
            reason,
            TransitionReason::CredentialRejected | TransitionReason::ProviderRevoked
        ),
        (S::Active, S::ConnectionError) => reason == TransitionReason::ProbeFailed,
        (S::Active, S::DnsError) => reason == TransitionReason::DomainCheckFailed,

        // Faults clear back to active, or are superseded by another fault.
        (S::ConnectionError, S::Active) => matches!(
            reason,
            TransitionReason::ProbeSucceeded | TransitionReason::Operator
        ),
        (S::DnsError, S::Active) => matches!(
            reason,
            TransitionReason::DomainCheckRecovered | TransitionReason::Operator
        ),
        (S::NeedsReauth, S::Active) => matches!(
            reason,
            TransitionReason::Operator | TransitionReason::ProbeSucceeded
        ),
        (S::ConnectionError, S::NeedsReauth) => matches!(
            reason,
            TransitionReason::CredentialRejected | TransitionReason::ProviderRevoked
        ),
        (S::DnsError | S::NeedsReauth, S::ConnectionError) => {
            reason == TransitionReason::ProbeFailed
        }
        (S::ConnectionError | S::NeedsReauth, S::DnsError) => {
            reason == TransitionReason::DomainCheckFailed
        }

        // Resuming from a pause.
        (S::Paused, S::Active | S::SetupPending) => reason.is_operator(),

        _ => false,
    }
}

/// Apply a status change, or explain why it is not in the machine.
pub fn transition(
    from: MailboxStatus,
    to: MailboxStatus,
    reason: TransitionReason,
) -> Result<StatusTransition, DomainError> {
    if is_permitted(from, to, reason) {
        Ok(StatusTransition { from, to, reason })
    } else {
        Err(DomainError::InvalidTransition {
            subject: "mailbox",
            from: from.as_str().to_owned(),
            to: format!("{} (reason: {})", to.as_str(), reason.as_str()),
        })
    }
}

/// Is this warmup state change in the machine?
#[must_use]
pub fn warmup_transition_permitted(from: WarmupState, to: WarmupState) -> bool {
    use WarmupState as W;

    if from == to {
        return false;
    }
    match (from, to) {
        // Warmup always begins by ramping: a mailbox that has never warmed does
        // not start at the plateau. Once running, every other state is
        // reachable from every other.
        (W::Disabled, W::Ramping)
        | (W::Ramping, W::Active | W::Paused | W::Degraded | W::Disabled)
        | (W::Active, W::Degraded | W::Paused | W::Disabled | W::Ramping)
        | (W::Degraded, W::Ramping | W::Active | W::Paused | W::Disabled)
        | (W::Paused, W::Ramping | W::Active | W::Degraded | W::Disabled) => true,
        _ => false,
    }
}

/// Apply a warmup state change.
pub fn transition_warmup(
    from: WarmupState,
    to: WarmupState,
    reason: TransitionReason,
) -> Result<WarmupState, DomainError> {
    if warmup_transition_permitted(from, to) {
        Ok(to)
    } else {
        Err(DomainError::InvalidTransition {
            subject: "mailbox warmup",
            from: from.as_str().to_owned(),
            to: format!("{} (reason: {})", to.as_str(), reason.as_str()),
        })
    }
}

/// The one-line answer to "why is this mailbox not sending".
///
/// Ordered by what the operator should deal with first. Returns `None` when the
/// mailbox is sending, which the caller renders as the positive case rather
/// than as an empty string.
#[must_use]
pub fn why_not_sending(status: MailboxStatus, warmup: WarmupState) -> Option<&'static str> {
    match status {
        MailboxStatus::Active => None,
        MailboxStatus::Disconnected => Some("This mailbox has been disconnected."),
        MailboxStatus::NeedsReauth => {
            Some("The connection needs re-authorising. Nothing sends until it does.")
        }
        MailboxStatus::ConnectionError => {
            Some("IMAP or SMTP is failing. The last probe response is on the mailbox page.")
        }
        MailboxStatus::DnsError => {
            Some("The sending domain's DNS checks are failing. Fix the domain first.")
        }
        MailboxStatus::Paused => Some("Paused by an operator."),
        MailboxStatus::SetupPending => match warmup {
            WarmupState::Disabled => {
                Some("Setup is not finished, and warmup has not been enabled.")
            }
            WarmupState::Paused => Some("Setup is not finished, and warmup is paused."),
            WarmupState::Degraded => Some("Warmup is running but its placement has deteriorated."),
            WarmupState::Ramping | WarmupState::Active => {
                Some("Still warming. The readiness panel shows which gates remain.")
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_enums_match_the_schema() {
        let statuses = [
            "setup_pending",
            "active",
            "paused",
            "needs_reauth",
            "connection_error",
            "dns_error",
            "disconnected",
        ];
        assert_eq!(MailboxStatus::ALL.len(), statuses.len());
        for value in statuses {
            assert!(MailboxStatus::parse(value).is_some(), "{value}");
        }

        let warmup = ["disabled", "paused", "ramping", "active", "degraded"];
        assert_eq!(WarmupState::ALL.len(), warmup.len());
        for value in warmup {
            assert!(WarmupState::parse(value).is_some(), "{value}");
        }
    }

    #[test]
    fn only_active_may_send() {
        for status in MailboxStatus::ALL {
            assert_eq!(status.may_send(), *status == MailboxStatus::Active);
        }
    }

    #[test]
    fn the_happy_path_walks_setup_to_active() {
        let step = transition(
            MailboxStatus::SetupPending,
            MailboxStatus::Active,
            TransitionReason::ReadinessReached,
        )
        .expect("setup completes");
        assert_eq!(step.to, MailboxStatus::Active);
        assert!(step.to.may_send());
    }

    #[test]
    fn a_credential_failure_moves_to_needs_reauth_and_back() {
        let step = transition(
            MailboxStatus::Active,
            MailboxStatus::NeedsReauth,
            TransitionReason::CredentialRejected,
        )
        .expect("a rejected credential");
        assert!(step.to.needs_operator());

        transition(
            MailboxStatus::NeedsReauth,
            MailboxStatus::Active,
            TransitionReason::Operator,
        )
        .expect("the operator re-authorises");
    }

    #[test]
    fn a_probe_failure_may_not_masquerade_as_a_credential_problem() {
        assert!(
            transition(
                MailboxStatus::Active,
                MailboxStatus::NeedsReauth,
                TransitionReason::ProbeFailed,
            )
            .is_err(),
            "a probe failure is a connection error, and telling the operator to re-authorise \
             sends them to the wrong screen"
        );
        transition(
            MailboxStatus::Active,
            MailboxStatus::ConnectionError,
            TransitionReason::ProbeFailed,
        )
        .expect("a probe failure");
    }

    #[test]
    fn an_operator_pause_is_not_undone_by_the_system() {
        assert!(
            transition(
                MailboxStatus::Paused,
                MailboxStatus::Active,
                TransitionReason::ProbeSucceeded,
            )
            .is_err(),
            "a successful probe must not resume a mailbox a person paused"
        );
        transition(
            MailboxStatus::Paused,
            MailboxStatus::Active,
            TransitionReason::Operator,
        )
        .expect("the operator resumes it");
    }

    #[test]
    fn a_disconnected_mailbox_only_returns_through_setup() {
        assert!(
            transition(
                MailboxStatus::Disconnected,
                MailboxStatus::Active,
                TransitionReason::ProbeSucceeded,
            )
            .is_err()
        );
        transition(
            MailboxStatus::Disconnected,
            MailboxStatus::SetupPending,
            TransitionReason::Operator,
        )
        .expect("reconnecting starts setup again");
    }

    #[test]
    fn a_provider_may_revoke_from_any_state() {
        for status in MailboxStatus::ALL {
            if *status == MailboxStatus::Disconnected {
                continue;
            }
            transition(
                *status,
                MailboxStatus::Disconnected,
                TransitionReason::ProviderRevoked,
            )
            .unwrap_or_else(|_| panic!("revocation must be possible from {}", status.as_str()));
        }
    }

    #[test]
    fn a_transition_to_the_same_state_is_refused() {
        for status in MailboxStatus::ALL {
            assert!(
                transition(*status, *status, TransitionReason::Operator).is_err(),
                "{} to itself",
                status.as_str()
            );
        }
    }

    #[test]
    fn the_error_names_both_states_and_the_reason() {
        let error = transition(
            MailboxStatus::Paused,
            MailboxStatus::Active,
            TransitionReason::HealthSignal,
        )
        .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("paused"));
        assert!(text.contains("active"));
        assert!(text.contains("health_signal"));
    }

    #[test]
    fn warmup_starts_at_ramping_and_never_at_the_plateau() {
        assert!(warmup_transition_permitted(
            WarmupState::Disabled,
            WarmupState::Ramping
        ));
        assert!(
            !warmup_transition_permitted(WarmupState::Disabled, WarmupState::Active),
            "a mailbox that has never warmed does not begin at the plateau"
        );
        transition_warmup(
            WarmupState::Ramping,
            WarmupState::Active,
            TransitionReason::RampComplete,
        )
        .expect("the ramp completes");
    }

    #[test]
    fn a_degraded_mailbox_returns_through_ramping_or_directly() {
        transition_warmup(
            WarmupState::Active,
            WarmupState::Degraded,
            TransitionReason::WarmupDegraded,
        )
        .expect("degradation");
        transition_warmup(
            WarmupState::Degraded,
            WarmupState::Ramping,
            TransitionReason::WarmupRecovered,
        )
        .expect("recovery via a re-ramp");
    }

    #[test]
    fn warmup_state_is_independent_of_status() {
        // A paused mailbox may keep warming: the two enums do not gate each
        // other, and collapsing them is how "why is it not sending" stops
        // being answerable.
        assert!(WarmupState::Ramping.is_sending());
        assert!(!MailboxStatus::Paused.may_send());
    }

    #[test]
    fn why_not_sending_answers_in_one_sentence() {
        assert_eq!(
            why_not_sending(MailboxStatus::Active, WarmupState::Active),
            None
        );
        for status in MailboxStatus::ALL {
            if *status == MailboxStatus::Active {
                continue;
            }
            let answer = why_not_sending(*status, WarmupState::Ramping)
                .unwrap_or_else(|| panic!("{} has no explanation", status.as_str()));
            assert!(
                answer.len() > 15,
                "{} is not an explanation",
                status.as_str()
            );
        }
    }
}
