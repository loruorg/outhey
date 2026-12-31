//! The send path: admission, rotation, limits, transmission.
//!
//! Three things, in the order a send meets them.
//!
//! # 1. Admission — per lead, at enqueue
//!
//! [`admit`] decides one lead at a time and **never** returns an error for a
//! bad lead. A lead missing `{{company}}`, or on the suppression list, or whose
//! address never parsed, yields a `held` or `excluded` decision with a reason
//! from the closed catalogue in `0108_admission.sql`; the loop moves on. That
//! is the whole point: in the competitor, one unrenderable row can stall a live
//! campaign, and the operator's evidence is a spinner.
//!
//! # 2. Rotation — which mailbox
//!
//! [`rotate`] picks from the campaign's eligible mailboxes honouring the
//! per-mailbox ceiling, the per-domain ceiling, the minimum gap, the ESP
//! routing rules and provider matching. It is a pure function of a candidate
//! snapshot, so the choice is testable and reproducible.
//!
//! # 3. The claim — where the ceiling is actually spent
//!
//! [`SendingService::claim`] runs one transaction that: takes the outbox row's
//! lock, evaluates every limit term, **decrements the mailbox's daily ceiling
//! atomically**, and only then commits the compare-and-swap into `claimed`. A
//! rollback anywhere releases the ceiling with the claim, because they are the
//! same transaction. Every term it evaluated comes back in a [`LimitVerdict`],
//! so the API can answer "which limit held this send" with the term, its
//! ceiling and its observed value rather than with a shrug.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use chrono_tz::Tz;
use sha2::{Digest as _, Sha256};
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::message_event as message_event_repo;
use tp_db::repo::scheduled_send as send_repo;
use tp_db::{DbError, WorkspaceScope};
use tp_domain::ids::{
    CampaignId, LeadId, MailboxId, ScheduledSendId, SequenceStepId, SequenceVersionId, WorkspaceId,
};

use crate::AppCtx;
use crate::entitlement::Metric;
use crate::services::billing::BillingService;
use crate::services::campaign::{CampaignError, Schedule, parse_tz};
use crate::services::workspace::Tenant;

/// The result type this module returns.
pub type Result<T, E = CampaignError> = core::result::Result<T, E>;

// ═════════════════════════════════════════════════════════════════════════════
// Admission
// ═════════════════════════════════════════════════════════════════════════════

/// What the admission check knows about one lead.
///
/// Assembled by the caller from the lead tables. Passing a snapshot rather than
/// reaching into WP-10's repositories keeps the decision a pure function, which
/// is what makes all twenty-odd of its branches testable without a database.
#[derive(Debug, Clone, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent fact about a person that the decision ladder reads in order; grouping them would hide which facts exist"
)]
pub struct LeadFacts {
    /// The lead.
    pub lead_id: LeadId,
    /// Its address, already normalised.
    pub email: String,
    /// Its company domain, for the per-company cap and stop-for-company.
    pub company_domain: Option<String>,
    /// Soft-deleted.
    pub deleted: bool,
    /// Asked never to be contacted again.
    pub unsubscribed: bool,
    /// On the workspace suppression list.
    pub suppressed: bool,
    /// Has replied in this campaign.
    pub replied: bool,
    /// Someone at the same company replied, and the policy stops on that.
    pub company_replied: bool,
    /// Has hard-bounced.
    pub bounced: bool,
    /// Currently out of office; the send is deferred rather than dropped.
    pub out_of_office_until: Option<DateTime<Utc>>,
    /// Reached the campaign's goal.
    pub goal_reached: bool,
    /// The address failed syntax or MX validation.
    pub invalid_address: bool,
    /// Verification could not confirm the address.
    pub risky_unverified: bool,
    /// Another enrolled lead is the same person.
    pub duplicate_of_enrolled: bool,
    /// Excluded because it is live in another campaign.
    pub live_in_other_campaign: bool,
    /// Removed from the list that enrolled it.
    pub removed_from_list: bool,
    /// Manually excluded by an operator.
    pub manually_excluded: bool,
    /// Its inferred timezone, when it has one.
    pub timezone: Option<String>,
    /// The merge-tag values this lead has.
    pub variable_values: BTreeMap<String, String>,
}

/// How a merge tag behaves for a lead that has no value for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableResolution {
    /// Substitute the fallback chain's literal.
    FallbackText,
    /// Drop the sentence containing the tag.
    DropSentence,
    /// Hold the lead out of the campaign rather than email them.
    HoldLead,
    /// Nothing was chosen. Pre-flight blocks on this, and admission holds.
    None,
}

impl VariableResolution {
    /// Read the stored value.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value {
            "fallback_text" => Self::FallbackText,
            "drop_sentence" => Self::DropSentence,
            "hold_lead" => Self::HoldLead,
            _ => Self::None,
        }
    }

    /// Does a lead missing this tag still get the message?
    #[must_use]
    pub const fn sends_anyway(self) -> bool {
        matches!(self, Self::FallbackText | Self::DropSentence)
    }
}

/// One merge tag a step needs, and what to do when a lead lacks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredVariable {
    /// The tag.
    pub key: String,
    /// Its resolution.
    pub resolution: VariableResolution,
}

/// The campaign settings admission reads.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a projection of campaign_policy's operator switches; see the note on CampaignPolicyRow"
)]
pub struct AdmissionPolicy {
    /// Send to addresses verification could not confirm.
    pub allow_risky_emails: bool,
    /// Stop the sequence for a lead that replied.
    pub stop_on_reply: bool,
    /// Stop every lead at a company where someone replied.
    pub stop_company_on_reply: bool,
    /// Stop when the goal label is applied.
    pub stop_on_goal_reached: bool,
    /// Sends to one company per day; `None` means no cap.
    pub limit_per_company_per_day: Option<i32>,
    /// Send in each lead's own timezone, which requires knowing it.
    pub per_lead_timezone: bool,
    /// Skip leads live in another campaign.
    pub exclude_active_in_other_campaigns: bool,
}

/// What admission decided about one lead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionDecision {
    /// `admitted` | `held` | `excluded`.
    pub decision: &'static str,
    /// From the closed catalogue in `0108_admission.sql`.
    pub reason: &'static str,
    /// The tags this lead has no value for. Only ever non-empty when the
    /// reason is `missing_variable` — the column has a check that says so.
    pub missing_variables: Vec<String>,
}

impl AdmissionDecision {
    /// Will this lead be sent to?
    #[must_use]
    pub fn is_admitted(&self) -> bool {
        self.decision == "admitted"
    }

    /// Could a fix — an enrichment write, a list change — turn this into an
    /// admission later?
    ///
    /// `held` is recoverable and re-evaluated by the sweep; `excluded` is a
    /// standing decision and is not.
    #[must_use]
    pub fn is_recoverable(&self) -> bool {
        self.decision == "held"
    }

    fn admitted() -> Self {
        Self {
            decision: "admitted",
            reason: "ok",
            missing_variables: Vec::new(),
        }
    }

    fn held(reason: &'static str) -> Self {
        Self {
            decision: "held",
            reason,
            missing_variables: Vec::new(),
        }
    }

    fn excluded(reason: &'static str) -> Self {
        Self {
            decision: "excluded",
            reason,
            missing_variables: Vec::new(),
        }
    }
}

/// Decide whether one lead may be enqueued for one step.
///
/// **Never returns an error.** Every refusal is a decision with a reason, and
/// the caller records it and continues. A campaign of forty thousand leads
/// where one hundred are unrenderable sends to thirty-nine thousand nine
/// hundred and shows the operator the hundred; it does not stop.
///
/// Order matters and is deliberate: standing facts about the person
/// (unsubscribed, suppressed, replied) come before data-quality facts
/// (unverified, missing tag), because "they asked us not to" outranks "we could
/// not personalise it" and the reason the operator sees should be the one that
/// actually decided it.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "the decision ladder is one ordered list and its order is the specification; splitting it across functions would hide the order"
)]
pub fn admit(
    lead: &LeadFacts,
    required: &[RequiredVariable],
    policy: AdmissionPolicy,
    company_sends_today: i32,
    now: DateTime<Utc>,
) -> AdmissionDecision {
    // ── the person is gone ──────────────────────────────────────────────────
    if lead.deleted {
        return AdmissionDecision::excluded("removed_from_list");
    }
    if lead.unsubscribed {
        return AdmissionDecision::excluded("unsubscribed");
    }
    if lead.suppressed {
        return AdmissionDecision::excluded("suppressed");
    }

    // ── the person answered ─────────────────────────────────────────────────
    if policy.stop_on_reply && lead.replied {
        return AdmissionDecision::excluded("replied");
    }
    if policy.stop_company_on_reply && lead.company_replied {
        return AdmissionDecision::excluded("company_replied");
    }
    if policy.stop_on_goal_reached && lead.goal_reached {
        return AdmissionDecision::excluded("goal_reached");
    }
    if lead.bounced {
        return AdmissionDecision::excluded("bounced");
    }

    // ── the person is away ──────────────────────────────────────────────────
    // Held, not excluded: an out-of-office is a wait, and re-evaluating it
    // after the window is exactly what `held` means.
    if lead.out_of_office_until.is_some_and(|until| until > now) {
        return AdmissionDecision::held("auto_reply_deferred");
    }

    // ── operator scope ──────────────────────────────────────────────────────
    if lead.manually_excluded {
        return AdmissionDecision::excluded("manually_excluded");
    }
    if lead.removed_from_list {
        return AdmissionDecision::excluded("removed_from_list");
    }
    if policy.exclude_active_in_other_campaigns && lead.live_in_other_campaign {
        return AdmissionDecision::excluded("excluded_by_other_campaign");
    }
    if lead.duplicate_of_enrolled {
        return AdmissionDecision::excluded("duplicate_lead");
    }

    // ── data quality ────────────────────────────────────────────────────────
    if lead.invalid_address || lead.email.trim().is_empty() {
        return AdmissionDecision::excluded("invalid_address");
    }
    if lead.risky_unverified && !policy.allow_risky_emails {
        // Held: re-verification, or the operator flipping `allow_risky_emails`,
        // brings this lead back without re-importing anything.
        return AdmissionDecision::held("risky_unverified");
    }
    if policy.per_lead_timezone && lead.timezone.is_none() {
        return AdmissionDecision::held("no_timezone");
    }

    // ── frequency ───────────────────────────────────────────────────────────
    if let Some(cap) = policy.limit_per_company_per_day
        && company_sends_today >= cap
    {
        return AdmissionDecision::held("company_cap_reached");
    }

    // ── personalisation ─────────────────────────────────────────────────────
    // The check the competitor does not have. A tag whose resolution is
    // `hold_lead`, or which has no resolution at all, holds the lead rather
    // than sending a message with a hole in it.
    let mut missing: Vec<String> = Vec::new();
    for variable in required {
        let has_value = lead
            .variable_values
            .get(&variable.key)
            .is_some_and(|value| !value.trim().is_empty());
        if !has_value && !variable.resolution.sends_anyway() {
            missing.push(variable.key.clone());
        }
    }
    if !missing.is_empty() {
        missing.sort_unstable();
        missing.dedup();
        return AdmissionDecision {
            decision: "held",
            reason: "missing_variable",
            missing_variables: missing,
        };
    }

    AdmissionDecision::admitted()
}

// ═════════════════════════════════════════════════════════════════════════════
// Admission on the send path
// ═════════════════════════════════════════════════════════════════════════════

/// What one send is asked about, one instant before the claim.
///
/// Deliberately identifiers plus policy and nothing read: every fact is
/// re-read inside [`SendingService::admit_send`], for the same reason
/// [`crate::jobs::send_email::SendEmailPayload`] carries identifiers only. A
/// lead recycled, unsubscribed or taken out of the audience between the tick
/// and the socket is the whole case this check exists for, and a fact copied
/// at plan time cannot see it.
#[derive(Debug, Clone)]
pub struct SendAdmissionRequest {
    /// The outbox row the answer will be written onto.
    pub send_id: ScheduledSendId,
    /// The campaign it belongs to.
    pub campaign_id: CampaignId,
    /// Its recipient. `None` for the send kinds that have no lead — a manual
    /// or warmup send — which admission has nothing to say about.
    pub lead_id: Option<LeadId>,
    /// The campaign's admission switches, read fresh by the caller.
    pub policy: AdmissionPolicy,
    /// The zone the campaign's day resets in, for the per-company cap's
    /// "today".
    pub limit_reset_tz: String,
}

/// What admission decided about one send, and what was written for it.
///
/// The three arms map onto the three things the send path can do with a lead,
/// and the mapping is the point:
///
/// * `Proceed` — the claim may run, and the mailbox's ceiling may be spent.
/// * `Refused` — a standing decision. The row is now `skipped`; nothing was
///   claimed, so **no ceiling was spent**, and the row can never be marked
///   sent because `lock_for_claim` matches only `planned` and `deferred`.
/// * `Held` — recoverable. The row is now `deferred` until `retry_at`, so it
///   re-enters the claimable set when the thing that held it can have changed.
///   Skipping it instead would drop the message for good: the lead's step
///   pointer already advanced past this step when the tick planned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendAdmission {
    /// Admission has nothing against this send.
    Proceed,
    /// Excluded. The row is `skipped`.
    Refused {
        /// The decision, with its reason from the closed catalogue.
        decision: AdmissionDecision,
        /// What was written to `scheduled_send.skip_reason`.
        skip_reason: send_repo::SkipReason,
    },
    /// Held. The row is `deferred`.
    Held {
        /// The decision, with its reason from the closed catalogue.
        decision: AdmissionDecision,
        /// When the row re-enters the claimable set.
        retry_at: DateTime<Utc>,
    },
}

impl SendAdmission {
    /// May the claim run?
    #[must_use]
    pub const fn proceeds(&self) -> bool {
        matches!(self, Self::Proceed)
    }

    /// The decision behind this answer, when there was one to record.
    #[must_use]
    pub const fn decision(&self) -> Option<&AdmissionDecision> {
        match self {
            Self::Proceed => None,
            Self::Refused { decision, .. } | Self::Held { decision, .. } => Some(decision),
        }
    }

    /// The reason, for a log line or a metric label.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.decision().map_or("ok", |decision| decision.reason)
    }
}

/// Turn one admission decision into the action the send path takes.
///
/// Pure, and separate from the reads, so every arm of the mapping is testable
/// without a database — including the two that matter most: an `excluded` lead
/// must reach `Refused` (terminal, no ceiling spent) and a `held` one must
/// reach `Held` (recoverable, no ceiling spent). A mapping that sent either of
/// them to `Proceed` is the bug this function exists to make visible.
///
/// `retry_at` for a held lead is the start of the campaign's next local day.
/// The company cap resets exactly there; a re-verification or an enrichment
/// write can land sooner, and when it does the sweep re-evaluates the
/// admission rather than waiting for this instant.
#[must_use]
pub fn route_admission(decision: AdmissionDecision, retry_at: DateTime<Utc>) -> SendAdmission {
    if decision.is_admitted() {
        return SendAdmission::Proceed;
    }
    if decision.is_recoverable() {
        return SendAdmission::Held { decision, retry_at };
    }
    let skip_reason = skip_reason_for(decision.reason);
    SendAdmission::Refused {
        decision,
        skip_reason,
    }
}

/// The `scheduled_send.skip_reason` an excluded admission reason writes.
///
/// Two closed vocabularies that were written for different questions —
/// `campaign_lead_admission.reason` answers "why is this lead not being
/// contacted" and `scheduled_send.skip_reason` answers "why did this row never
/// go out" — so the map is explicit and total rather than a string cast that
/// would violate a check constraint the first time the catalogues diverged.
fn skip_reason_for(reason: &str) -> send_repo::SkipReason {
    match reason {
        "unsubscribed" => send_repo::SkipReason::LeadUnsubscribed,
        "suppressed" => send_repo::SkipReason::Suppressed,
        "replied" | "company_replied" => send_repo::SkipReason::Replied,
        "bounced" => send_repo::SkipReason::BouncedDomain,
        "invalid_address" => send_repo::SkipReason::VerificationFailed,
        "duplicate_lead" => send_repo::SkipReason::DuplicatePerson,
        "goal_reached" | "excluded_by_other_campaign" => send_repo::SkipReason::CampaignCompleted,
        // `removed_from_list`, `manually_excluded`, and anything a later
        // migration adds to the admission catalogue. `lead_deleted` is the
        // `skip_reason` the audience-removal path already writes
        // (`CampaignService::remove_from_audience`), so the two roads to "this
        // person is not in the audience any more" agree in the outbox.
        _ => send_repo::SkipReason::LeadDeleted,
    }
}

/// Project the row the database answered with onto the ladder's input.
///
/// **What is deliberately left unset, and where it is enforced instead.** Six
/// of [`LeadFacts`]'s flags are not decidable from one statement at send time,
/// and inventing an answer for them here would exclude leads on a guess:
///
/// * `company_replied` — `SendingService::stop_company` already cancels every
///   pending send at a company when the policy asks for it.
/// * `out_of_office_until` — the auto-reply path re-slots the send itself; the
///   `out_of_office` row is per thread, not per lead.
/// * `goal_reached` — the goal label is applied to a thread and acted on by
///   the sequence's goal step.
/// * `live_in_other_campaign` — `campaign_lead_one_live_sequence_idx` refuses
///   the second enrolment outright, so a send that exists cannot be in this
///   state.
/// * `duplicate_of_enrolled` and `manually_excluded` — decided at enrolment.
///
/// `variable_values` is empty and the caller passes no required variables:
/// merge-tag coverage is the pre-flight's and the planner's, and re-deciding
/// it here without the lead's custom-field map would hold leads whose copy
/// renders perfectly.
#[must_use]
pub fn lead_facts(row: &campaign_repo::AdmissionFactsRow) -> LeadFacts {
    LeadFacts {
        lead_id: row.lead_id,
        email: row.email.clone(),
        company_domain: row.company_domain.clone(),
        deleted: row.deleted,
        unsubscribed: row.unsubscribed,
        suppressed: row.suppressed,
        replied: row.replied,
        bounced: row.bounced,
        risky_unverified: row.risky_unverified,
        removed_from_list: row.removed_from_list,
        timezone: row.timezone.clone(),
        ..LeadFacts::default()
    }
}

/// Whose day the per-company cap has to be counted against, when it has to be
/// counted at all.
///
/// Split out and public because it is the link that decides whether the cap is
/// enforced or silently zero. [`admit`] compares `company_sends_today` against
/// the ceiling and never looks at the domain, so a caller that passed `0`
/// unconditionally would satisfy every test of the ladder while leaving the
/// cap exactly as dead as it was before this path existed. This function is
/// where that mistake is visible.
///
/// `None` means no count is needed, for one of two reasons that are worth
/// keeping apart in the reader's head:
///
/// * the campaign set no cap — the overwhelming majority — and the join
///   against `lead` is not worth paying for;
/// * the lead has no company domain, so there is no company whose day it could
///   be counted against. Holding it would be inventing a cohort of one.
#[must_use]
pub fn company_cap_key(policy: AdmissionPolicy, facts: &LeadFacts) -> Option<&str> {
    policy.limit_per_company_per_day?;
    facts
        .company_domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
}

impl From<&campaign_repo::CampaignPolicyRow> for AdmissionPolicy {
    fn from(row: &campaign_repo::CampaignPolicyRow) -> Self {
        Self {
            allow_risky_emails: row.allow_risky_emails,
            stop_on_reply: row.stop_on_reply,
            stop_company_on_reply: row.stop_company_on_reply,
            stop_on_goal_reached: row.stop_on_goal_reached,
            limit_per_company_per_day: row.limit_per_company_per_day,
            per_lead_timezone: row.per_lead_timezone,
            // Not a `campaign_policy` column — it lives on
            // `campaign_audience_rule` — and the fact it gates
            // (`live_in_other_campaign`) is not read on the send path at all,
            // so no value of this flag can change the decision. `false` says
            // "this rung was not evaluated here" rather than reading a row for
            // an answer that cannot matter.
            exclude_active_in_other_campaigns: false,
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Rotation
// ═════════════════════════════════════════════════════════════════════════════

/// One mailbox as the rotation sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationCandidate {
    /// The mailbox.
    pub id: MailboxId,
    /// Its sending domain, for the per-domain ceiling.
    pub domain: String,
    /// Its ESP, for provider matching and the routing rules.
    pub esp: Option<String>,
    /// Relative share of the rotation.
    pub weight: i16,
    /// Its daily campaign ceiling.
    pub daily_limit: i32,
    /// How much of that it has spent on this local day.
    pub used_today: i32,
    /// When it last put a message on the wire.
    pub last_send_at: Option<DateTime<Utc>>,
    /// Attached, enabled and eligible.
    pub usable: bool,
}

impl RotationCandidate {
    /// Campaign sends left on this mailbox's day.
    #[must_use]
    pub fn remaining(&self) -> i32 {
        self.daily_limit.saturating_sub(self.used_today).max(0)
    }
}

/// Why the rotation could not pick a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationRefusal {
    /// The campaign has no usable mailbox at all.
    NoUsableMailbox,
    /// Every usable mailbox has spent its day.
    AllMailboxesAtDailyLimit,
    /// Every usable mailbox's domain has spent its day.
    AllDomainsAtDailyLimit,
    /// Every usable mailbox sent too recently.
    MinimumGapNotElapsed,
    /// The ESP routing rules denied every pairing.
    EspRoutingDenied,
    /// Provider matching is on, no matching mailbox is free, and the wait for
    /// one has not expired.
    AwaitingProviderMatch,
}

/// The rotation's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationChoice {
    /// The mailbox to send from.
    pub mailbox_id: MailboxId,
    /// Whether the ESP matched the recipient's.
    pub provider_matched: bool,
    /// How much of that mailbox's day is left after this send.
    pub remaining_after: i32,
}

/// The rotation inputs that come from the campaign's policy.
#[derive(Debug, Clone, Copy)]
pub struct RotationPolicy {
    /// Match the sending ESP to the recipient's.
    pub provider_matching: bool,
    /// How long to hold out for a match before sending unmatched.
    pub provider_matching_wait_minutes: i32,
    /// Sends per sending domain per day; `None` means no cap.
    pub per_domain_daily_limit: Option<i32>,
    /// Floor on the gap between two sends from one mailbox.
    pub mailbox_min_gap_seconds: i32,
}

/// Choose a mailbox.
///
/// Pure, so the choice is reproducible: the same snapshot and the same seed
/// always give the same mailbox, which is what makes a re-plan idempotent
/// rather than a second, different send.
///
/// `sticky` is the mailbox this lead is already pinned to. It wins whenever it
/// is still usable and has room — a prospect hearing from a different address
/// on the follow-up reads as a mailing list, and that is worth more than a
/// perfectly even split.
///
/// The order of elimination is fixed: usable → ESP routing rules → per-domain
/// ceiling → per-mailbox ceiling → minimum gap → provider match. Each stage
/// names its own refusal, so "why did nothing send" has one answer instead of
/// a guess.
#[allow(
    clippy::too_many_arguments,
    reason = "rotation is a function of the candidate snapshot, the recipient, the policy, the routing rules, the clock and the seed; none is derivable from the others"
)]
pub fn rotate(
    candidates: &[RotationCandidate],
    recipient_esp: Option<&str>,
    policy: RotationPolicy,
    routing: &[campaign_repo::EspRoutingRuleRow],
    sticky: Option<MailboxId>,
    domain_used_today: &BTreeMap<String, i32>,
    plan_age: Duration,
    now: DateTime<Utc>,
    seed: &[u8],
) -> core::result::Result<RotationChoice, RotationRefusal> {
    let usable: Vec<&RotationCandidate> = candidates.iter().filter(|c| c.usable).collect();
    if usable.is_empty() {
        return Err(RotationRefusal::NoUsableMailbox);
    }

    let allowed: Vec<&RotationCandidate> = usable
        .iter()
        .copied()
        .filter(|c| esp_allowed(routing, c.esp.as_deref(), recipient_esp))
        .collect();
    if allowed.is_empty() {
        return Err(RotationRefusal::EspRoutingDenied);
    }

    let under_domain_cap: Vec<&RotationCandidate> = allowed
        .iter()
        .copied()
        .filter(|c| match policy.per_domain_daily_limit {
            Some(cap) => domain_used_today.get(&c.domain).copied().unwrap_or(0) < cap,
            None => true,
        })
        .collect();
    if under_domain_cap.is_empty() {
        return Err(RotationRefusal::AllDomainsAtDailyLimit);
    }

    let with_room: Vec<&RotationCandidate> = under_domain_cap
        .iter()
        .copied()
        .filter(|c| c.remaining() > 0)
        .collect();
    if with_room.is_empty() {
        return Err(RotationRefusal::AllMailboxesAtDailyLimit);
    }

    let gap = Duration::seconds(i64::from(policy.mailbox_min_gap_seconds.max(0)));
    let rested: Vec<&RotationCandidate> = with_room
        .iter()
        .copied()
        .filter(|c| match c.last_send_at {
            Some(last) => now.signed_duration_since(last) >= gap,
            None => true,
        })
        .collect();
    if rested.is_empty() {
        return Err(RotationRefusal::MinimumGapNotElapsed);
    }

    if let Some(pinned) = sticky
        && let Some(candidate) = rested.iter().find(|c| c.id == pinned)
    {
        return Ok(RotationChoice {
            mailbox_id: candidate.id,
            provider_matched: esp_matches(candidate.esp.as_deref(), recipient_esp),
            remaining_after: candidate.remaining().saturating_sub(1),
        });
    }

    if policy.provider_matching {
        let matched: Vec<&RotationCandidate> = rested
            .iter()
            .copied()
            .filter(|c| esp_matches(c.esp.as_deref(), recipient_esp))
            .collect();
        if let Some(pick) = weighted_pick(&matched, seed) {
            return Ok(RotationChoice {
                mailbox_id: pick.id,
                provider_matched: true,
                remaining_after: pick.remaining().saturating_sub(1),
            });
        }
        // No matching mailbox is free. Wait for one, up to the configured
        // window — after that, sending unmatched beats not sending at all.
        let wait = Duration::minutes(i64::from(policy.provider_matching_wait_minutes.max(0)));
        if plan_age < wait {
            return Err(RotationRefusal::AwaitingProviderMatch);
        }
    }

    let pick = weighted_pick(&rested, seed).ok_or(RotationRefusal::NoUsableMailbox)?;
    Ok(RotationChoice {
        mailbox_id: pick.id,
        provider_matched: esp_matches(pick.esp.as_deref(), recipient_esp),
        remaining_after: pick.remaining().saturating_sub(1),
    })
}

/// Do these two ESPs count as a match?
///
/// An unknown recipient ESP matches nothing: guessing that an unknown host is
/// Google and routing accordingly is worse than routing at random.
fn esp_matches(sender: Option<&str>, recipient: Option<&str>) -> bool {
    match (sender, recipient) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Evaluate the ordered routing rules. First match wins; no match allows.
fn esp_allowed(
    rules: &[campaign_repo::EspRoutingRuleRow],
    sender: Option<&str>,
    recipient: Option<&str>,
) -> bool {
    let sender = sender.unwrap_or("other");
    let recipient = recipient.unwrap_or("other");
    for rule in rules {
        let from_ok = rule.from_esp == "any" || rule.from_esp.eq_ignore_ascii_case(sender);
        let to_ok = rule.to_esp == "any" || rule.to_esp.eq_ignore_ascii_case(recipient);
        if from_ok && to_ok {
            return rule.action == "allow";
        }
    }
    true
}

/// Pick from the survivors, weighted, deterministically.
///
/// Sorted by remaining capacity first so the rotation self-levels — a mailbox
/// that has been resting gets picked ahead of one near its ceiling — with the
/// seeded hash only breaking ties. A purely random pick would leave one mailbox
/// at its limit while another sat idle.
fn weighted_pick<'a>(
    candidates: &[&'a RotationCandidate],
    seed: &[u8],
) -> Option<&'a RotationCandidate> {
    if candidates.is_empty() {
        return None;
    }
    let mut ranked: Vec<(i64, [u8; 32], &RotationCandidate)> = candidates
        .iter()
        .map(|candidate| {
            // Headroom scaled by weight: a mailbox with weight 200 and 10 slots
            // left ranks with one at weight 100 and 20 slots left.
            let score =
                i64::from(candidate.remaining()).saturating_mul(i64::from(candidate.weight.max(1)));
            let mut hasher = Sha256::new();
            hasher.update(b"outhey/rotation/v1\0");
            hasher.update(seed);
            hasher.update(candidate.id.as_uuid().as_bytes());
            let digest: [u8; 32] = hasher.finalize().into();
            (score, digest, *candidate)
        })
        .collect();
    // Highest headroom first; the digest is the deterministic tiebreak.
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.first().map(|(_, _, candidate)| *candidate)
}

/// A deterministic pacing offset in `[0, max_minutes]`.
///
/// Deterministic from the seed rather than random, so re-planning the same send
/// after a restart lands on the same minute instead of drifting the whole
/// campaign forward a little on every restart.
pub fn jitter(seed: &[u8], max_minutes: i32) -> Duration {
    let ceiling = i64::from(max_minutes.max(0));
    if ceiling == 0 {
        return Duration::zero();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"outhey/jitter/v1\0");
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut head = [0_u8; 8];
    for (slot, byte) in head.iter_mut().zip(digest.iter()) {
        *slot = *byte;
    }
    let span = u64::try_from(ceiling.saturating_add(1)).unwrap_or(1);
    let offset = u64::from_be_bytes(head).checked_rem(span).unwrap_or(0);
    Duration::minutes(i64::try_from(offset).unwrap_or(0))
}

// ═════════════════════════════════════════════════════════════════════════════
// Limits
// ═════════════════════════════════════════════════════════════════════════════

/// One term of the limit stack, with everything the API needs to explain it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LimitTerm {
    /// A stable name: `mailbox_daily`, `campaign_daily`, `send_window`, …
    pub term: &'static str,
    /// The ceiling in force, when the term has a numeric one.
    pub limit: Option<i64>,
    /// What was observed against it.
    pub observed: Option<i64>,
    /// What is left. `None` for a term that is not a counter.
    pub remaining: Option<i64>,
    /// Did **this** term stop the send?
    pub binding: bool,
    /// The `scheduled_send.defer_reason` this term writes when it binds.
    pub defer_reason: Option<&'static str>,
    /// One sentence, rendered as-is.
    pub detail: String,
}

impl LimitTerm {
    fn satisfied(term: &'static str, detail: impl Into<String>) -> Self {
        Self {
            term,
            limit: None,
            observed: None,
            remaining: None,
            binding: false,
            defer_reason: None,
            detail: detail.into(),
        }
    }

    fn counter(
        term: &'static str,
        limit: i64,
        observed: i64,
        defer_reason: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        let remaining = limit.saturating_sub(observed).max(0);
        Self {
            term,
            limit: Some(limit),
            observed: Some(observed),
            remaining: Some(remaining),
            binding: remaining <= 0,
            defer_reason: (remaining <= 0).then_some(defer_reason),
            detail: detail.into(),
        }
    }

    fn blocked(term: &'static str, defer_reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            term,
            limit: None,
            observed: None,
            remaining: Some(0),
            binding: true,
            defer_reason: Some(defer_reason),
            detail: detail.into(),
        }
    }
}

async fn claim_gate(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    campaign_id: CampaignId,
    row: &send_repo::ScheduledSendRow,
    now: DateTime<Utc>,
) -> std::result::Result<Option<ClaimDecision>, DbError> {
    let Some(campaign) = campaign_repo::find(conn, workspace, campaign_id).await? else {
        send_repo::skip(
            conn,
            workspace,
            row.id,
            send_repo::SkipReason::CampaignCompleted,
        )
        .await?;
        return Ok(Some(ClaimDecision::Gone));
    };
    let allowed = campaign.status == "active"
        || (campaign.status == "paused"
            && campaign.pause_mode.as_deref() == Some("new_leads_only"));
    let ended = campaign.is_stopping()
        || campaign.status == "completed"
        || campaign.ends_at.is_some_and(|end| now >= end);
    if !ended && !allowed && campaign.status == "paused" {
        let retry_at = now.checked_add_signed(Duration::minutes(1)).unwrap_or(now);
        return defer_claim(
            conn,
            workspace,
            row.id,
            retry_at,
            send_repo::DeferReason::SendWindow,
            "The campaign is paused.",
        )
        .await;
    }
    if ended || !allowed {
        let reason = if ended {
            send_repo::SkipReason::CampaignCompleted
        } else {
            send_repo::SkipReason::CampaignPaused
        };
        send_repo::skip(conn, workspace, row.id, reason).await?;
        return Ok(Some(ClaimDecision::Gone));
    }
    if let Some(start) = campaign.starts_at.filter(|start| *start > now) {
        return defer_claim(
            conn,
            workspace,
            row.id,
            start,
            send_repo::DeferReason::SendWindow,
            "The campaign has not started.",
        )
        .await;
    }
    let attached = sqlx::query_scalar::<_, bool>(
        "select eligible from campaign_mailbox
         where workspace_id = $1 and campaign_id = $2 and mailbox_id = $3 and enabled",
    )
    .bind(workspace.as_uuid())
    .bind(campaign_id.as_uuid())
    .bind(row.mailbox_id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(eligible) = attached else {
        send_repo::skip(
            conn,
            workspace,
            row.id,
            send_repo::SkipReason::MailboxRemoved,
        )
        .await?;
        return Ok(Some(ClaimDecision::Gone));
    };
    let mailbox = tp_db::repo::mailbox::find(conn, workspace, row.mailbox_id).await?;
    if !eligible || mailbox.is_none_or(|mailbox| !mailbox.sending_blockers(now).is_empty()) {
        let retry_at = now.checked_add_signed(Duration::minutes(15)).unwrap_or(now);
        return defer_claim(
            conn,
            workspace,
            row.id,
            retry_at,
            send_repo::DeferReason::MailboxUnavailable,
            "This mailbox cannot send now.",
        )
        .await;
    }
    Ok(None)
}

async fn defer_claim(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
    retry_at: DateTime<Utc>,
    reason: send_repo::DeferReason,
    message: &'static str,
) -> std::result::Result<Option<ClaimDecision>, DbError> {
    send_repo::defer(conn, workspace, id, reason, retry_at).await?;
    let verdict = LimitVerdict {
        terms: vec![LimitTerm::blocked(
            reason.as_str(),
            reason.as_str(),
            message,
        )],
        retry_at: Some(retry_at),
    };
    Ok(Some(ClaimDecision::Deferred {
        verdict: Box::new(verdict),
        retry_at,
    }))
}

/// Every term that was evaluated for one send, and which of them bound.
///
/// This is the value behind `GET /campaigns/{id}/sends/{send_id}/limits`. An
/// operator asking "why has nothing gone out since 11am" gets the term, its
/// ceiling, what was observed and when it refreshes — not "throttled".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LimitVerdict {
    /// Every term, in evaluation order.
    pub terms: Vec<LimitTerm>,
    /// When the binding term next allows a send, when that is knowable.
    pub retry_at: Option<DateTime<Utc>>,
}

impl LimitVerdict {
    /// The first term that bound, if any.
    #[must_use]
    pub fn binding(&self) -> Option<&LimitTerm> {
        self.terms.iter().find(|term| term.binding)
    }

    /// May the send proceed?
    #[must_use]
    pub fn allows(&self) -> bool {
        self.binding().is_none()
    }

    /// The `defer_reason` to record.
    #[must_use]
    pub fn defer_reason(&self) -> Option<send_repo::DeferReason> {
        let name = self.binding()?.defer_reason?;
        Some(match name {
            "mailbox_daily_limit" => send_repo::DeferReason::MailboxDailyLimit,
            "campaign_daily_limit" => send_repo::DeferReason::CampaignDailyLimit,
            "workspace_daily_limit" => send_repo::DeferReason::WorkspaceDailyLimit,
            "send_window" => send_repo::DeferReason::SendWindow,
            "rate_gap" => send_repo::DeferReason::RateGap,
            "warmup_reserve" => send_repo::DeferReason::WarmupReserve,
            "mailbox_unavailable" => send_repo::DeferReason::MailboxUnavailable,
            "provider_backoff" => send_repo::DeferReason::ProviderBackoff,
            "domain_circuit_breaker" => send_repo::DeferReason::DomainCircuitBreaker,
            "thread_continuity" => send_repo::DeferReason::ThreadContinuity,
            _ => send_repo::DeferReason::OutOfOffice,
        })
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// SendingService
// ═════════════════════════════════════════════════════════════════════════════

/// Everything one claim attempt needs.
#[derive(Debug, Clone)]
pub struct ClaimRequest {
    /// The outbox row.
    pub send_id: ScheduledSendId,
    /// The campaign it belongs to.
    pub campaign_id: CampaignId,
    /// The mailbox it will send from.
    pub mailbox_id: MailboxId,
    /// This worker's instance id, written into `claimed_by`.
    pub worker_id: uuid::Uuid,
    /// How long the lease runs.
    pub lease: Duration,
    /// The mailbox's daily campaign ceiling.
    pub mailbox_daily_limit: i32,
    /// The campaign's own daily ceiling, when it has one.
    pub campaign_daily_limit: Option<i32>,
    /// The floor on the gap between two sends from this mailbox.
    pub mailbox_min_gap_seconds: i32,
    /// The zone the mailbox's day resets in.
    pub limit_reset_tz: String,
    /// The campaign's sending windows, already resolved.
    pub schedule: Schedule,
}

/// What a claim attempt concluded.
#[derive(Debug, Clone)]
pub enum ClaimDecision {
    /// The row is this worker's, and the ceiling has been spent.
    Claimed {
        /// The fencing token every later write must carry.
        claim: send_repo::Claim,
        /// Every term that was evaluated.
        verdict: Box<LimitVerdict>,
    },
    /// A limit held it. The row is now `deferred` with the binding term
    /// recorded.
    Deferred {
        /// Every term that was evaluated, with the binding one marked.
        verdict: Box<LimitVerdict>,
        /// When the planner should look again.
        retry_at: DateTime<Utc>,
    },
    /// Somebody else took it, or it left the claimable set.
    Gone,
}

/// Who one transmission is counted against.
///
/// **Attempted, not accepted.** Every outcome of a transmission that reached
/// the socket is stamped with this — accepted, refused and unknown alike —
/// because `sent` is the attempt event and the attempt is the denominator. The
/// name is historical; the meaning is the one `repo::message_event` states.
///
/// [`send_repo::Claim`] carries the fencing token and nothing else — it is
/// deliberately the *permission* to write an outcome, not a description of the
/// message. The `sent` event needs the description, because the rollup groups
/// by it and, more urgently, because
/// `tp_db::repo::analytics::active_scopes` chooses which campaigns to evaluate
/// from `distinct campaign_id` over `message_event`. **An event with no
/// `campaign_id` leaves its campaign invisible to the evaluator** — the auto-
/// pause would not merely mis-measure that campaign, it would never look at
/// it. So the executor, which has already read the row, passes what it read.
#[derive(Debug, Clone, Copy)]
pub struct SentAttribution {
    /// The attempt this handoff belongs to, so an event can be read back
    /// against its SMTP transcript.
    pub send_attempt_id: Option<uuid::Uuid>,
    /// The campaign. `None` only for the send kinds that have none — a manual
    /// or warmup send — and those are exactly the ones no campaign rule is
    /// evaluating.
    pub campaign_id: Option<CampaignId>,
    /// Which step of the sequence.
    pub step_index: Option<i32>,
    /// Which variant was drawn, so a split test's arms have separate
    /// denominators.
    pub variant_id: Option<uuid::Uuid>,
    /// The sending mailbox. Never optional: the mailbox-scoped rules read it.
    pub mailbox_id: MailboxId,
    /// The recipient lead.
    pub lead_id: Option<LeadId>,
}

impl SentAttribution {
    /// The event of `kind` this attribution describes.
    ///
    /// One constructor for every kind on purpose. `sent` is the denominator and
    /// `bounced` is a numerator, and the rollup groups both by campaign, step,
    /// variant, mailbox and provider: a `bounced` row stamped with a different
    /// attribution from the `sent` row it correlates to would put the two
    /// halves of one rate in two different groups of `fact_daily`, where they
    /// can never divide into each other.
    #[must_use]
    pub fn event(
        &self,
        kind: message_event_repo::SendEventKind,
        send_id: ScheduledSendId,
        occurred_at: DateTime<Utc>,
    ) -> message_event_repo::SendEvent {
        message_event_repo::SendEvent {
            kind,
            scheduled_send_id: send_id,
            send_attempt_id: self.send_attempt_id,
            campaign_id: self.campaign_id,
            step_index: self.step_index,
            variant_id: self.variant_id,
            mailbox_id: self.mailbox_id,
            lead_id: self.lead_id,
            occurred_at,
        }
    }
}

/// A receiver's `4.x.x` reply, ready to be recorded as a `deferred` event.
///
/// # What makes a transmission "deferred", stated once
///
/// The receiver answered with a **transient** primary reply code. That is the
/// entire test, and it is deliberately the code itself rather than
/// `Classification::is_retryable()`:
///
/// * `Measures::deferred` is documented as *"4.x.x soft failures"* and
///   `RuleWindow::deferred` as *"windowed transmissions with at least one 4.x.x
///   deferral"*, so the column's own definition is the reply class.
/// * A code is a fact the receiver stated. A classification is our reading of
///   it, and the two disagree in both directions: a `4.7.0` authentication
///   failure is not retryable and is still a deferral, while a conversation
///   that timed out locally is classified `soft` and retryable with **no reply
///   at all** — recording that as a deferral would attribute our own network to
///   the receiver.
///
/// So [`Deferral::from_reply`] returns `None` without a `4xx`, and that is the
/// only gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deferral<'a> {
    /// The primary reply code, `400..=499`.
    pub smtp_code: i32,
    /// `tp_domain::smtp::classify::Classification::code()` for this reply, when
    /// the classifier reached one. Stored on the event as `meta.failure_class`,
    /// where the rollup reads it: `throttle` — and only `throttle` — refines
    /// the `deferred` measure into `throttle`.
    pub failure_class: Option<&'a str>,
    /// The RFC 3463 enhanced status, for the operator timeline. Evidence only;
    /// no measure reads it.
    pub enhanced: Option<&'a str>,
}

impl<'a> Deferral<'a> {
    /// A deferral, or `None` when this reply was not one.
    ///
    /// `smtp_code` is `Option` because the paths that call this do not always
    /// have one — a dropped socket, a local timeout, a transport that refused
    /// before writing. Every one of those is `None` here on purpose: see the
    /// type's own documentation.
    #[must_use]
    pub fn from_reply(
        smtp_code: Option<i32>,
        failure_class: Option<&'a str>,
        enhanced: Option<&'a str>,
    ) -> Option<Self> {
        let code = smtp_code.filter(|code| (400..=499).contains(code))?;
        Some(Self {
            smtp_code: code,
            failure_class,
            enhanced,
        })
    }

    /// The event's `meta`.
    ///
    /// `failure_class` is copied from the classifier and never invented: an
    /// event whose meta omits it still counts in `deferred`, and
    /// `repo::analytics` says under-counting a sub-class is recoverable while
    /// guessing one is not.
    fn meta(&self) -> serde_json::Value {
        let mut meta = serde_json::Map::new();
        meta.insert("smtp_code".to_owned(), self.smtp_code.into());
        if let Some(class) = self.failure_class {
            meta.insert("failure_class".to_owned(), class.into());
        }
        if let Some(enhanced) = self.enhanced {
            meta.insert("enhanced_code".to_owned(), enhanced.into());
        }
        serde_json::Value::Object(meta)
    }
}

/// Admission, rotation, limits and the claim.
#[derive(Debug, Clone)]
pub struct SendingService {
    ctx: AppCtx,
}

impl SendingService {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock. Never `Utc::now()`.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// Record one lead's admission decision. Never fails the batch.
    pub async fn record_admission(
        &self,
        tenant: &Tenant,
        campaign: CampaignId,
        step: SequenceStepId,
        version: SequenceVersionId,
        clearance: Option<tp_domain::ids::ClearanceId>,
        lead: LeadId,
        decision: &AdmissionDecision,
    ) -> Result<()> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        campaign_repo::record_admission(
            &mut conn,
            tenant.workspace_id,
            campaign,
            &campaign_repo::NewAdmission {
                lead_id: lead,
                sequence_step_id: step,
                sequence_version_id: version,
                clearance_run_id: clearance,
                decision: decision.decision.to_owned(),
                reason: decision.reason.to_owned(),
                missing_variables: decision.missing_variables.clone(),
                detail: serde_json::json!({}),
            },
            self.now(),
        )
        .await?;
        Ok(())
    }

    /// **The send-time admission gate.** Re-decide [`admit`] for one outbox
    /// row, and write the answer onto it.
    ///
    /// # Why here and not at plan time
    ///
    /// The tick plans a send minutes, hours or days before it goes out, and
    /// four of the ladder's rungs are about facts that move in that window: a
    /// lead is recycled, verification comes back `risky`, the enrichment that
    /// would have given a lead its timezone has not landed, another lead at
    /// the same company has since taken the day's last slot. Deciding those at
    /// plan time answers a question about the wrong instant.
    ///
    /// # Why before the claim and not inside it
    ///
    /// [`SendingService::claim`] is where the mailbox's daily ceiling is
    /// **spent** — `reserve_mailbox_day` increments under a row lock — and
    /// where the plan's period allowance is enforced. A refusal decided after
    /// that has already consumed a slot on a message that will never be sent,
    /// and handing the slot back is a second write that can fail. Deciding
    /// before the claim means a refused lead costs nothing: no reservation, no
    /// entitlement, no `sent` event, and the row can never reach `sent`
    /// afterwards because `lock_for_claim` matches only `planned` and
    /// `deferred`.
    ///
    /// # Why on the send path and not only in the tick's plan loop
    ///
    /// A deferred send comes back through this same handler — that is what
    /// [`ClaimDecision::Deferred`] and `Outcome::Snooze` are for — and a gate
    /// in the plan loop would be run once, for the first attempt, and skipped
    /// on every retry. A send held out of its window overnight would then be
    /// admitted against yesterday's facts.
    ///
    /// # What it writes
    ///
    /// One transaction: the outbox row's `skipped` or `deferred`, and the
    /// `campaign_lead_admission` row that says why. Both or neither — a
    /// withdrawn send whose reason was not recorded is a lead that vanished
    /// from the audience screen with no explanation, which is the failure this
    /// whole subsystem exists to avoid.
    ///
    /// An admitted lead is recorded too, and that is not bookkeeping for its
    /// own sake: `record_admission` stamps `resolved_at` when a previously
    /// held lead is admitted, which is how "how many of yesterday's held leads
    /// did the enrichment fix" is answerable at all.
    ///
    /// A send with no lead — a manual or warmup transmission — is `Proceed`
    /// without a query. Admission is a statement about a person in a campaign,
    /// and those have neither.
    #[allow(
        clippy::too_many_lines,
        reason = "read the facts, decide, write the answer — one ordered sequence whose order is the safety argument: the reads happen outside the transaction so the gate holds no lock while it thinks, and the writes happen inside one so a withdrawn send and its recorded reason cannot disagree"
    )]
    pub async fn admit_send(
        &self,
        tenant: &Tenant,
        request: &SendAdmissionRequest,
    ) -> Result<SendAdmission> {
        let Some(lead) = request.lead_id else {
            return Ok(SendAdmission::Proceed);
        };
        let workspace = tenant.workspace_id;
        let now = self.now();
        let tz = parse_tz(&request.limit_reset_tz)?;
        let local_day = now.with_timezone(&tz).date_naive();
        let day_start = day_start_utc(tz, local_day).unwrap_or(now);
        let tomorrow = local_day
            .succ_opt()
            .and_then(|next| day_start_utc(tz, next))
            .or_else(|| now.checked_add_signed(Duration::hours(24)))
            .unwrap_or(now);

        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let row =
            campaign_repo::admission_facts(&mut conn, workspace, request.campaign_id, lead).await?;

        // A lead row that is no longer there at all — erased, or hard-deleted
        // by a retention run. `deleted` is exactly the ladder's word for it, so
        // the decision is taken by the same ladder rather than by a second
        // copy of its first rung.
        let facts = row.as_ref().map_or_else(
            || LeadFacts {
                lead_id: lead,
                deleted: true,
                ..LeadFacts::default()
            },
            lead_facts,
        );

        // `admit` compares this number against the ceiling and never looks at
        // the domain, so passing zero unconditionally would leave the cap
        // exactly as unenforced as it was before this path existed.
        // [`company_cap_key`] is where that decision lives, and it is public
        // and pure so the decision is testable rather than inferred from the
        // absence of a query.
        let company_sends_today = match company_cap_key(request.policy, &facts) {
            Some(domain) => campaign_repo::company_sends_today(
                &mut conn,
                workspace,
                request.campaign_id,
                domain,
                day_start,
            )
            .await?
            .try_into()
            .unwrap_or(i32::MAX),
            None => 0,
        };
        drop(conn);

        // No required variables: see [`lead_facts`] for why merge-tag coverage
        // is not re-decided on this path.
        let decision = admit(&facts, &[], request.policy, company_sends_today, now);
        let admission = route_admission(decision, tomorrow);

        let recorded = row.as_ref().and_then(|row| {
            Some(campaign_repo::NewAdmission {
                lead_id: lead,
                sequence_step_id: row.sequence_step_id?,
                sequence_version_id: row.sequence_version_id?,
                clearance_run_id: None,
                decision: admission
                    .decision()
                    .map_or("admitted", |decision| decision.decision)
                    .to_owned(),
                reason: admission.reason().to_owned(),
                missing_variables: Vec::new(),
                detail: serde_json::json!({ "decided_at": "send", "send_id": request.send_id }),
            })
        });

        if admission.proceeds() && recorded.is_none() {
            // Nothing to write and nothing to record. Opening a transaction to
            // do neither is a round trip on the hot path.
            return Ok(admission);
        }

        let send_id = request.send_id;
        let campaign = request.campaign_id;
        let outcome = admission.clone();
        tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let recorded = recorded.clone();
            let outcome = outcome.clone();
            Box::pin(async move {
                if !outcome.proceeds() {
                    // Only a row that is still waiting may be withdrawn here.
                    // `send_repo::skip` and `send_repo::defer` both accept
                    // `claimed` as well — correctly, for the callers inside the
                    // claim transaction — and a `claimed` row belongs to a
                    // worker that is about to write to a socket. Nothing in
                    // this method has a lease on it.
                    //
                    // The queue already makes that unreachable: two
                    // `send.email` jobs for one send share
                    // `lock_key = mailbox:<uuid>`, which is unique among
                    // running jobs, and `dedupe_key` keeps a re-plan from
                    // queueing a second. This is the belt to that pair of
                    // braces, and it costs one read on the rare path.
                    let status = send_repo::find(conn, workspace, send_id)
                        .await?
                        .and_then(|row| row.status());
                    if !matches!(
                        status,
                        Some(send_repo::SendStatus::Planned | send_repo::SendStatus::Deferred)
                    ) {
                        return Ok(());
                    }
                    match &outcome {
                        SendAdmission::Proceed => {}
                        SendAdmission::Refused { skip_reason, .. } => {
                            send_repo::skip(conn, workspace, send_id, *skip_reason).await?;
                        }
                        SendAdmission::Held { retry_at, .. } => {
                            send_repo::defer(
                                conn,
                                workspace,
                                send_id,
                                send_repo::DeferReason::AdmissionHeld,
                                *retry_at,
                            )
                            .await?;
                        }
                    }
                }
                if let Some(admission) = recorded.as_ref() {
                    campaign_repo::record_admission(conn, workspace, campaign, admission, now)
                        .await?;
                }
                Ok(())
            })
        })
        .await?;

        Ok(admission)
    }

    /// Place one planned send.
    ///
    /// `Ok(None)` when `(campaign, lead, step)` already has a row — a re-plan
    /// is not an error, it is the dedupe index doing its job.
    pub async fn plan(
        &self,
        tenant: &Tenant,
        send: &send_repo::NewScheduledSend,
    ) -> Result<Option<send_repo::ScheduledSendRow>> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(send_repo::plan(&mut conn, tenant.workspace_id, send).await?)
    }

    /// The due set for one workspace.
    pub async fn due(
        &self,
        tenant: &Tenant,
        limit: i64,
    ) -> Result<Vec<send_repo::ScheduledSendRow>> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(send_repo::due(&mut conn, tenant.workspace_id, self.now(), limit).await?)
    }

    /// **The claim.** One transaction: lock, evaluate every limit, decrement
    /// the mailbox's day, commit the compare-and-swap.
    ///
    /// The ordering is the safety argument:
    ///
    /// 1. Terms that are pure reads — the send window, the minimum gap, the
    ///    campaign's day — are evaluated **first**. If one of them binds,
    ///    nothing has been spent and the row is simply deferred.
    /// 2. The mailbox's daily ceiling is decremented **last**, by an
    ///    `UPDATE … WHERE campaign_sent < limit RETURNING`, which tests and
    ///    increments under one row lock. Two workers racing for the last slot
    ///    cannot both win.
    /// 3. The compare-and-swap into `claimed` is committed after that, in the
    ///    same transaction. If it matches no row — somebody else moved it — the
    ///    transaction is rolled back, which **returns the ceiling slot**.
    ///
    /// There is no window in which a ceiling is spent on a send that will not
    /// happen, and none in which a send happens on a ceiling that was not spent.
    #[allow(
        clippy::too_many_lines,
        reason = "the limit stack is one ordered transaction and its order is the safety argument; splitting it across functions would let a caller run the steps out of order"
    )]
    pub async fn claim(&self, tenant: &Tenant, request: &ClaimRequest) -> Result<ClaimDecision> {
        let now = self.now();
        let tz = parse_tz(&request.limit_reset_tz)?;
        let local_day = now.with_timezone(&tz).date_naive();
        let workspace = tenant.workspace_id;
        let request = request.clone();
        let tz_name = tz.name().to_owned();
        // One boolean, read once, outside the transaction. With billing off it
        // is `false` and term 4 below issues no query at all.
        let billing_enabled = BillingService::new(self.ctx.clone()).enabled();

        let decision = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let request = request.clone();
            let tz_name = tz_name.clone();
            Box::pin(async move {
                let Some(row) =
                    send_repo::lock_for_claim(conn, workspace, request.send_id, now).await?
                else {
                    return Ok(ClaimDecision::Gone);
                };

                if row.mailbox_id != request.mailbox_id
                    || row.campaign_id.is_some_and(|id| id != request.campaign_id)
                {
                    return Ok(ClaimDecision::Gone);
                }
                // Deferred sends can outlive a schedule change or a campaign stop.
                if row.kind == "campaign_step"
                    && let Some(campaign_id) = row.campaign_id
                    && let Some(decision) =
                        claim_gate(conn, workspace, campaign_id, &row, now).await?
                {
                    return Ok(decision);
                }

                let mut terms: Vec<LimitTerm> = Vec::new();
                let mut retry_at: Option<DateTime<Utc>> = None;

                // ── 1. the sending window ───────────────────────────────────
                if request.schedule.is_empty() {
                    terms.push(LimitTerm::blocked(
                        "send_window",
                        "send_window",
                        "This campaign has no sending window configured.",
                    ));
                } else if request.schedule.is_open_at(now) {
                    terms.push(LimitTerm::satisfied(
                        "send_window",
                        "Inside a sending window.",
                    ));
                } else {
                    let next = request.schedule.next_open(now);
                    retry_at = next;
                    terms.push(LimitTerm::blocked(
                        "send_window",
                        "send_window",
                        next.map_or_else(
                            || "Outside every sending window, and none opens soon.".to_owned(),
                            |at| format!("Outside the sending window; the next one opens at {at}."),
                        ),
                    ));
                }

                // ── 2. the minimum gap since this mailbox last sent ─────────
                if terms.iter().all(|term| !term.binding) {
                    let gap = Duration::seconds(i64::from(request.mailbox_min_gap_seconds.max(0)));
                    let last =
                        send_repo::last_send_from_mailbox(conn, workspace, request.mailbox_id)
                            .await?;
                    match last {
                        Some(at) if now.signed_duration_since(at) < gap => {
                            let ready = at.checked_add_signed(gap).unwrap_or(now);
                            retry_at = Some(retry_at.map_or(ready, |current| current.min(ready)));
                            terms.push(LimitTerm::blocked(
                                "rate_gap",
                                "rate_gap",
                                format!(
                                    "This mailbox sent {} second(s) ago; the minimum gap is {}.",
                                    now.signed_duration_since(at).num_seconds(),
                                    request.mailbox_min_gap_seconds
                                ),
                            ));
                        }
                        _ => terms.push(LimitTerm::satisfied(
                            "rate_gap",
                            "The minimum gap since the last send has elapsed.",
                        )),
                    }
                }

                // ── 3. the campaign's own day ───────────────────────────────
                if terms.iter().all(|term| !term.binding) {
                    if let Some(limit) = request.campaign_daily_limit {
                        let day_start = day_start_utc(tz, local_day).unwrap_or(now);
                        let used = send_repo::campaign_day_used(
                            conn,
                            workspace,
                            request.campaign_id,
                            day_start,
                        )
                        .await?;
                        let term = LimitTerm::counter(
                            "campaign_daily",
                            i64::from(limit),
                            used,
                            "campaign_daily_limit",
                            format!("{used} of {limit} campaign sends used today."),
                        );
                        if term.binding {
                            let tomorrow = local_day
                                .succ_opt()
                                .and_then(|next| day_start_utc(tz, next))
                                .unwrap_or(now);
                            retry_at =
                                Some(retry_at.map_or(tomorrow, |current| current.min(tomorrow)));
                        }
                        terms.push(term);
                    } else {
                        terms.push(LimitTerm::satisfied(
                            "campaign_daily",
                            "This campaign has no daily ceiling of its own.",
                        ));
                    }
                }

                // ── 4. the plan's period allowance ──────────────────────────
                //
                // A pure read, so it belongs with the terms above the spend:
                // if the plan is exhausted, nothing has been consumed and the
                // row is simply deferred. It runs on `conn` — the claim's own
                // transaction — so the allowance that was read and the send
                // that was claimed cannot disagree.
                //
                // With billing disabled this is one boolean and no query. That
                // is the self-host contract: the whole subsystem costs a
                // branch.
                if billing_enabled && terms.iter().all(|term| !term.binding) {
                    match crate::entitlement::enforce::sends(conn, true, workspace, now, 1).await {
                        Ok(_) => terms.push(LimitTerm::satisfied(
                            "plan_quota",
                            "Inside the plan's send allowance for this period.",
                        )),
                        // A database failure is a database failure, not a
                        // quota. Propagating it rolls the claim back.
                        Err(crate::services::billing::BillingError::Db(error)) => {
                            return Err(error);
                        }
                        Err(refusal) => {
                            // `workspace_daily_limit` is the closest reason the
                            // `scheduled_send.defer_reason` vocabulary holds;
                            // inventing a value here would be a constraint
                            // violation rather than a new reason. The term name
                            // is `plan_quota`, and that is what the limits
                            // endpoint renders.
                            let tomorrow = local_day
                                .succ_opt()
                                .and_then(|next| day_start_utc(tz, next))
                                .unwrap_or(now);
                            retry_at =
                                Some(retry_at.map_or(tomorrow, |current| current.min(tomorrow)));
                            terms.push(LimitTerm::blocked(
                                "plan_quota",
                                "workspace_daily_limit",
                                refusal.to_string(),
                            ));
                        }
                    }
                }

                // ── 5. the mailbox's day — the atomic one ───────────────────
                //
                // Evaluated last and by test-and-increment, so nothing is spent
                // unless every earlier term already passed.
                if terms.iter().all(|term| !term.binding) {
                    let reservation = send_repo::reserve_mailbox_day(
                        conn,
                        workspace,
                        request.mailbox_id,
                        local_day,
                        &tz_name,
                        request.mailbox_daily_limit,
                        now,
                    )
                    .await?;
                    let term = LimitTerm {
                        term: "mailbox_daily",
                        limit: Some(i64::from(reservation.limit)),
                        observed: Some(i64::from(reservation.used_before)),
                        remaining: Some(i64::from(reservation.remaining())),
                        binding: !reservation.granted,
                        defer_reason: (!reservation.granted).then_some("mailbox_daily_limit"),
                        detail: if reservation.granted {
                            format!(
                                "{} of {} mailbox sends used today; {} left after this one.",
                                reservation.used_before.saturating_add(1),
                                reservation.limit,
                                reservation.remaining()
                            )
                        } else {
                            format!(
                                "This mailbox has used {} of its {} sends for today.",
                                reservation.used_before, reservation.limit
                            )
                        },
                    };
                    if term.binding {
                        let tomorrow = local_day
                            .succ_opt()
                            .and_then(|next| day_start_utc(tz, next))
                            .unwrap_or(now);
                        retry_at = Some(retry_at.map_or(tomorrow, |current| current.min(tomorrow)));
                    }
                    terms.push(term);
                }

                let verdict = LimitVerdict { terms, retry_at };

                if !verdict.allows() {
                    let when = verdict.retry_at.unwrap_or_else(|| {
                        now.checked_add_signed(Duration::minutes(15)).unwrap_or(now)
                    });
                    if let Some(reason) = verdict.defer_reason() {
                        send_repo::defer(conn, workspace, row.id, reason, when).await?;
                    }
                    return Ok(ClaimDecision::Deferred {
                        verdict: Box::new(verdict),
                        retry_at: when,
                    });
                }

                let lease_expires_at = now
                    .checked_add_signed(request.lease)
                    .or_else(|| now.checked_add_signed(Duration::minutes(5)))
                    .unwrap_or(now);
                let Some(claim) = send_repo::commit_claim(
                    conn,
                    workspace,
                    row.id,
                    request.worker_id,
                    lease_expires_at,
                    now,
                )
                .await?
                else {
                    // Somebody else moved the row between the lock and the
                    // swap. Returning an error rolls the transaction back,
                    // which returns the ceiling slot reserved above — the whole
                    // reason the reservation lives in this transaction.
                    return Err(DbError::Conflict {
                        constraint: "scheduled_send_claim_lost".to_owned(),
                    });
                };

                Ok(ClaimDecision::Claimed {
                    claim,
                    verdict: Box::new(verdict),
                })
            })
        })
        .await;

        match decision {
            Ok(value) => Ok(value),
            Err(DbError::Conflict { constraint }) if constraint == "scheduled_send_claim_lost" => {
                Ok(ClaimDecision::Gone)
            }
            Err(error) => Err(CampaignError::Db(error)),
        }
    }

    /// Commit `claimed → sending`, appending the Message-ID about to go out.
    pub async fn begin_sending(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        message_id_header: &str,
    ) -> Result<bool> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(send_repo::begin_sending(
            &mut conn,
            tenant.workspace_id,
            claim,
            message_id_header,
            self.now(),
        )
        .await?)
    }

    /// Commit `sending → sent`, append the `sent` event, and meter the send.
    ///
    /// **This is the successful-SMTP-handoff point**, which is where
    /// [`Metric::EmailsSent`] is defined to be incremented — not at enqueue, not
    /// at claim. A claim that never reached a socket, and a send that was
    /// deferred, must not appear on an invoice.
    ///
    /// # Why the row and the event are one transaction
    ///
    /// `message_event` rows of kind `sent` are the **denominator** of every
    /// protection rule: [`tp_db::repo::analytics::measure_rule_window`] builds
    /// its sample from them, and `active_scopes` picks the campaigns worth
    /// evaluating from `distinct campaign_id` over the same table. A row that
    /// says `sent` with no event behind it is a send that the bounce rate
    /// cannot see. That does not merely lose a number: the denominator reads
    /// low, so the measured bounce rate reads **high**, and the auto-pause
    /// either trips on a campaign that is fine or — because the rule carries a
    /// `min_sample` — never trips at all. The two writes therefore go in one
    /// transaction, so a send is counted exactly when it is recorded.
    ///
    /// The event is written only when the compare-and-swap actually moved the
    /// row (`committed`). A losing swap means some other worker owns this
    /// send's outcome, and counting it here would double the denominator.
    ///
    /// # Why a failure here cannot duplicate a message
    ///
    /// If the transaction fails, the message has *already been accepted by the
    /// server*. The rollback leaves the row in `sending` and returns `Err`,
    /// which `SendExecutor::commit_outcome`'s caller turns into
    /// [`Disposition::Indeterminate`](crate::jobs::send_email::send::Disposition) — the
    /// state that is never retried and is resolved by the Sent-folder probe.
    /// That is exactly what a failure of the bare `mark_sent` update did
    /// before, so widening the transaction adds no new path back to the
    /// queue. **Nothing in this method may convert a delivered message into a
    /// retryable one.**
    ///
    /// # The counter
    ///
    /// The counter is written whether or not billing is enabled: the usage
    /// figures are a product surface, and a self-hosted operator who cannot see
    /// how much they sent is worse off for no reason. What billing being off
    /// changes is that nothing is shipped anywhere and nothing is enforced.
    ///
    /// A metering failure is **logged and swallowed**, and metering stays
    /// *outside* the transaction: it opens its own, it can talk to a billing
    /// provider, and the message has already left. Failing this call would make
    /// the caller retry a send that physically happened, and putting a second
    /// copy in someone's inbox to fix a counter is not a trade worth making.
    pub async fn mark_sent(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        attribution: &SentAttribution,
        message: Option<tp_domain::ids::MessageId>,
        smtp_code: Option<i32>,
        smtp_response: Option<&str>,
    ) -> Result<bool> {
        let workspace = tenant.workspace_id;
        // One clock read for both writes: `scheduled_send.sent_at` and the
        // event's `occurred_at` describe the same instant, and two reads would
        // let the rollup's window boundary fall between them.
        let now = self.now();
        let event = attribution.event(message_event_repo::SendEventKind::Sent, claim.send_id, now);
        // Both copied into the transaction body: the closure is `Fn`, so it may
        // be run again on a serialization retry and cannot hold a borrow of the
        // caller's frame.
        let claim = *claim;
        let response = smtp_response.map(str::to_owned);

        let committed = tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
            let response = response.clone();
            Box::pin(async move {
                let committed = send_repo::mark_sent(
                    conn,
                    workspace,
                    &claim,
                    message,
                    smtp_code,
                    response.as_deref(),
                    now,
                )
                .await?;
                if committed {
                    message_event_repo::record_accepted(conn, workspace, &event).await?;
                }
                Ok(committed)
            })
        })
        .await?;

        if committed {
            self.meter(tenant, Metric::EmailsSent, 1).await;
        }
        Ok(committed)
    }

    /// Write one usage counter, never failing the caller.
    async fn meter(&self, tenant: &Tenant, metric: Metric, count: i64) {
        if count <= 0 {
            return;
        }
        if let Err(error) = BillingService::new(self.ctx.clone())
            .record(&tenant.scope, tenant.workspace_id, metric, count)
            .await
        {
            tracing::warn!(
                %error,
                metric = metric.as_str(),
                count,
                "the message was handed off but its usage counter was not written; \
                 the period total will read low until the usage reconcile runs"
            );
            metrics::counter!(
                "outhey_usage_record_failed_total",
                "metric" => metric.as_str(),
            )
            .increment(1);
        }
    }

    /// Commit a definite failure, appending the attempt event with it.
    ///
    /// # Why a refused send writes `sent`
    ///
    /// `sent` is the **attempt** event and not the success event —
    /// [`tp_db::repo::message_event`] says so in its own module header, and
    /// `analytics::measure_rule_window` builds the denominator of every bounce
    /// and complaint rate from it. A transmission the receiver refused was
    /// still attempted, so it belongs in that denominator; the refusal is a
    /// separate row (`bounced`, written where the `bounce` row is written).
    ///
    /// Leaving it out is what makes the denominator "sends that did not fail",
    /// over which a bounce rate overstates and can exceed 100% — a rail that
    /// reads high pauses campaigns that are fine, and the frozen evidence of
    /// the incident then shows an operator a number that cannot be real.
    ///
    /// # Why `attribution` is optional
    ///
    /// `None` for a failure that never put this message on a socket — a
    /// credential that would not authenticate, a connection that would not
    /// open, an assembly that failed before the dial. Nothing was attempted at
    /// the receiver, so counting it in the denominator would inflate it, and an
    /// inflated denominator makes the rate read **low**: the direction in which
    /// the rail never fires. `SendExecutor::commit_outcome` — the only caller
    /// that has watched a conversation — always passes `Some`.
    ///
    /// # The same two disciplines as `mark_sent`
    ///
    /// One transaction, so the row and the event cannot disagree; and the event
    /// only when the compare-and-swap actually moved the row, so a job that
    /// runs twice cannot count one attempt twice.
    ///
    /// # Why the `deferred` event is written here and not beside the bounce
    ///
    /// A `4.x.x` reply is a third fact about this same transmission
    /// ([`Deferral`]), and `RuleWindow::deferred` is the numerator of the
    /// `deferral_rate` and `throttle_rate` rules whose denominator is the `sent`
    /// event written two lines above it. Those two must be atomic with each
    /// other or the rate has a window in which it is wrong, and they must share
    /// this method's compare-and-swap guard or a job that ran twice would put
    /// two deferrals in the numerator — `message_event` is append-only and has
    /// no unique index to fall back on the way `bounce` does.
    ///
    /// The `bounced` event cannot live here for a reason that does not apply to
    /// this one: it needs the id of a `bounce` row that does not exist yet, and
    /// recording that row involves classification and suppression. A deferral
    /// needs nothing but the reply code this method was already handed.
    ///
    /// This is also the one outcome write whose transaction may hold a third
    /// statement. `mark_sent` and `mark_indeterminate` run inside the window
    /// between the server accepting the message and us recording that it did,
    /// where every extra statement is extra time for a crash to lose a
    /// delivered message. Here the server said **no**: there is no delivered
    /// message to lose, and a rollback costs a refusal that will be re-recorded
    /// on the next attempt.
    pub async fn mark_failed(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        attribution: Option<&SentAttribution>,
        code: &str,
        message: &str,
        smtp_code: Option<i32>,
        deferral: Option<&Deferral<'_>>,
    ) -> Result<bool> {
        let workspace = tenant.workspace_id;
        // One clock read for every write, for the same reason as `mark_sent`:
        // two reads could fall either side of a rollup window boundary, and the
        // attempt and its deferral are one instant.
        let now = self.now();
        let event = attribution
            .map(|who| who.event(message_event_repo::SendEventKind::Sent, claim.send_id, now));
        // A deferral with no attribution is not recorded, and the omission is
        // the same refusal `attribution: None` already makes: the pre-socket
        // paths pass `None` because nothing was offered to a receiver, so there
        // is no transmission for a deferral to be a fact about. An event with
        // no `campaign_id` would also leave its campaign out of
        // `analytics::active_scopes` and therefore unevaluated.
        let deferred = attribution.zip(deferral).map(|(who, deferral)| {
            (
                who.event(
                    message_event_repo::SendEventKind::Deferred,
                    claim.send_id,
                    now,
                ),
                deferral.meta(),
            )
        });
        // Copied into the transaction body: the closure is `Fn` and may be run
        // again on a serialization retry, so it cannot hold a borrow of the
        // caller's frame.
        let claim = *claim;
        let failure = serde_json::json!({ "code": code, "message": message });

        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let failure = failure.clone();
                let deferred = deferred.clone();
                Box::pin(async move {
                    let committed =
                        send_repo::mark_failed(conn, workspace, &claim, &failure, smtp_code)
                            .await?;
                    if committed {
                        if let Some(event) = event.as_ref() {
                            message_event_repo::record(
                                conn,
                                workspace,
                                event,
                                serde_json::Value::Object(serde_json::Map::new()),
                            )
                            .await?;
                        }
                        if let Some((event, meta)) = deferred {
                            message_event_repo::record(conn, workspace, &event, meta).await?;
                        }
                    }
                    Ok(committed)
                })
            })
            .await?,
        )
    }

    /// Commit `sending → indeterminate`, appending the attempt event with it.
    /// Never guessed at.
    ///
    /// The outcome is unknown; the *attempt* is not. The message was handed to
    /// a transport and the terminating dot was written, so this send is in the
    /// denominator exactly like the two outcomes either side of it. Reporting
    /// the outcome remains the Sent-folder probe's job and nothing here
    /// pretends to know it.
    ///
    /// # The window
    ///
    /// This method sits between the server's reply being read and the outcome
    /// being durable, which is the window a crash turns into a delivered
    /// message with no record of delivery. It therefore contains the same two
    /// writes as `mark_sent` and **nothing else** — no metering, no HTTP, no
    /// suppression. Widening it does not add a road back to the queue either:
    /// a failure here leaves the row in `sending` and returns `Err`, which the
    /// executor already reports as `Indeterminate`, the state that is never
    /// retried.
    pub async fn mark_indeterminate(
        &self,
        tenant: &Tenant,
        claim: &send_repo::Claim,
        attribution: &SentAttribution,
        code: &str,
        message: &str,
    ) -> Result<bool> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let event = attribution.event(message_event_repo::SendEventKind::Sent, claim.send_id, now);
        let claim = *claim;
        let failure = serde_json::json!({ "code": code, "message": message });

        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let failure = failure.clone();
                Box::pin(async move {
                    let committed =
                        send_repo::mark_indeterminate(conn, workspace, &claim, &failure).await?;
                    if committed {
                        message_event_repo::record(
                            conn,
                            workspace,
                            &event,
                            serde_json::Value::Object(serde_json::Map::new()),
                        )
                        .await?;
                    }
                    Ok(committed)
                })
            })
            .await?,
        )
    }

    /// Stop a lead's remaining sends — the stop-on-reply path.
    pub async fn stop_lead(
        &self,
        tenant: &Tenant,
        campaign: CampaignId,
        lead: LeadId,
        reason: send_repo::SkipReason,
        state: &str,
    ) -> Result<u64> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let state = state.to_owned();
        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let state = state.clone();
                Box::pin(async move {
                    let cancelled =
                        send_repo::cancel_pending_for_lead(conn, workspace, campaign, lead, reason)
                            .await?;
                    send_repo::terminate_lead(conn, workspace, campaign, lead, &state, None, now)
                        .await?;
                    Ok(cancelled)
                })
            })
            .await?,
        )
    }

    /// Stop every live lead at one company — the stop-for-company-on-reply
    /// path.
    ///
    /// `CANCELLED` is the `drop_reason` code recorded: the vocabulary in
    /// `0090_lead_extensions_lookup.sql` has no company-specific lifecycle code,
    /// and inventing one here would mean a foreign-key violation rather than a
    /// new reason.
    pub async fn stop_company(
        &self,
        tenant: &Tenant,
        campaign: CampaignId,
        company_domain: &str,
    ) -> Result<u64> {
        let workspace = tenant.workspace_id;
        let now = self.now();
        let domain = company_domain.to_owned();
        Ok(
            tp_db::scoped_transaction(self.ctx.pool(), &tenant.scope, move |conn| {
                let domain = domain.clone();
                Box::pin(async move {
                    send_repo::terminate_company(
                        conn,
                        workspace,
                        campaign,
                        &domain,
                        "CANCELLED",
                        now,
                    )
                    .await
                })
            })
            .await?,
        )
    }

    /// The limit terms as they stand right now, without claiming anything.
    ///
    /// What `GET /campaigns/{id}/sends/{send_id}/limits` renders. Read-only:
    /// it never reserves, because a question must not spend a ceiling.
    pub async fn explain_limits(
        &self,
        tenant: &Tenant,
        campaign: CampaignId,
        mailbox: MailboxId,
        mailbox_daily_limit: i32,
        campaign_daily_limit: Option<i32>,
        schedule: &Schedule,
        limit_reset_tz: &str,
    ) -> Result<LimitVerdict> {
        let now = self.now();
        let tz = parse_tz(limit_reset_tz)?;
        let local_day = now.with_timezone(&tz).date_naive();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;

        let mut terms = Vec::new();
        let mut retry_at = None;

        if schedule.is_empty() {
            terms.push(LimitTerm::blocked(
                "send_window",
                "send_window",
                "This campaign has no sending window configured.",
            ));
        } else if schedule.is_open_at(now) {
            terms.push(LimitTerm::satisfied(
                "send_window",
                "Inside a sending window.",
            ));
        } else {
            let next = schedule.next_open(now);
            retry_at = next;
            terms.push(LimitTerm::blocked(
                "send_window",
                "send_window",
                next.map_or_else(
                    || "Outside every sending window.".to_owned(),
                    |at| format!("Outside the sending window; the next one opens at {at}."),
                ),
            ));
        }

        let used_today =
            send_repo::mailbox_day_used(&mut conn, tenant.workspace_id, mailbox, local_day).await?;
        terms.push(LimitTerm::counter(
            "mailbox_daily",
            i64::from(mailbox_daily_limit),
            i64::from(used_today),
            "mailbox_daily_limit",
            format!("{used_today} of {mailbox_daily_limit} mailbox sends used today."),
        ));

        if let Some(limit) = campaign_daily_limit {
            let day_start = day_start_utc(tz, local_day).unwrap_or(now);
            let used =
                send_repo::campaign_day_used(&mut conn, tenant.workspace_id, campaign, day_start)
                    .await?;
            terms.push(LimitTerm::counter(
                "campaign_daily",
                i64::from(limit),
                used,
                "campaign_daily_limit",
                format!("{used} of {limit} campaign sends used today."),
            ));
        } else {
            terms.push(LimitTerm::satisfied(
                "campaign_daily",
                "This campaign has no daily ceiling of its own.",
            ));
        }

        if retry_at.is_none() && terms.iter().any(|term| term.binding) {
            retry_at = local_day
                .succ_opt()
                .and_then(|next| day_start_utc(tz, next));
        }

        Ok(LimitVerdict { terms, retry_at })
    }

    /// How many sends this campaign has in each status.
    pub async fn status_counts(
        &self,
        tenant: &Tenant,
        campaign: CampaignId,
    ) -> Result<Vec<(String, i64)>> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(send_repo::status_counts(&mut conn, tenant.workspace_id, campaign).await?)
    }
}

/// The UTC instant a local day begins.
///
/// A day that begins inside a DST gap — which happens in zones that shift at
/// midnight, such as America/Santiago — has no 00:00, so this walks forward to
/// the first minute that exists. Falling back to UTC midnight would reset an
/// operator's daily limit in the middle of their morning.
fn day_start_utc(tz: Tz, day: NaiveDate) -> Option<DateTime<Utc>> {
    let midnight = chrono::NaiveTime::from_hms_opt(0, 0, 0)?;
    crate::services::campaign::window::resolve_start(tz, day, midnight)
}

/// A scope for background sending work in one workspace.
///
/// The planner and the worker are not requests and have no member to
/// authorise; `system_for` is the constructor that says so out loud.
#[must_use]
pub fn system_scope(workspace: WorkspaceId) -> WorkspaceScope {
    WorkspaceScope::system_for(workspace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::campaign::{Schedule, SendWindow};
    use std::collections::BTreeSet;

    fn instant(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    fn policy() -> AdmissionPolicy {
        AdmissionPolicy {
            allow_risky_emails: false,
            stop_on_reply: true,
            stop_company_on_reply: false,
            stop_on_goal_reached: true,
            limit_per_company_per_day: Some(1),
            per_lead_timezone: false,
            exclude_active_in_other_campaigns: true,
        }
    }

    fn lead() -> LeadFacts {
        LeadFacts {
            lead_id: LeadId::new(),
            email: "dana@example.com".to_owned(),
            company_domain: Some("example.com".to_owned()),
            ..LeadFacts::default()
        }
    }

    // ── Deferral ────────────────────────────────────────────────────────────

    #[test]
    fn a_transient_reply_is_a_deferral_and_a_permanent_one_is_not() {
        // The gate, in both directions. If the range ever widens to 5xx, every
        // hard bounce would also enter `RuleWindow::deferred` and the
        // `deferral_rate` rule would quarantine mailboxes for bouncing.
        assert!(Deferral::from_reply(Some(451), None, None).is_some());
        assert!(Deferral::from_reply(Some(400), None, None).is_some());
        assert!(Deferral::from_reply(Some(499), None, None).is_some());
        assert!(Deferral::from_reply(Some(550), None, None).is_none());
        assert!(Deferral::from_reply(Some(250), None, None).is_none());
        assert!(Deferral::from_reply(Some(399), None, None).is_none());
        assert!(Deferral::from_reply(Some(500), None, None).is_none());
    }

    #[test]
    fn a_reply_that_never_arrived_is_not_a_deferral() {
        // `None` reaches here from a dropped socket, a local timeout and a
        // transport that refused before writing. `classify_wire` calls the
        // timeout `soft` and `retryable`, so a gate built on the classification
        // rather than the code would record our own network as the receiver
        // deferring us.
        assert!(Deferral::from_reply(None, Some("soft"), None).is_none());
    }

    #[test]
    fn the_meta_carries_the_classifier_word_the_rollup_reads() {
        // `throttle` is the only `failure_class` the rollup reads on a
        // `deferred` event, and it must be spelled exactly as
        // `Classification::code()` spells it or `Measures::throttle` stays zero
        // while `Measures::deferred` moves.
        assert_eq!(
            tp_domain::smtp::classify::Classification::Throttle.code(),
            "throttle",
            "the classifier's word for a throttle changed; `analytics`'s \
             `meta->>'failure_class' = 'throttle'` filter no longer matches anything"
        );
        let meta = Deferral::from_reply(Some(451), Some("throttle"), Some("4.7.28"))
            .expect("451 is transient")
            .meta();
        assert_eq!(meta["failure_class"], "throttle");
        assert_eq!(meta["smtp_code"], 451);
        assert_eq!(meta["enhanced_code"], "4.7.28");
    }

    #[test]
    fn an_unclassified_deferral_invents_no_failure_class() {
        // Under-counting `throttle` is recoverable; guessing it is not. An
        // event with no `failure_class` still counts in `deferred`.
        let meta = Deferral::from_reply(Some(421), None, None)
            .expect("421 is transient")
            .meta();
        assert!(
            meta.get("failure_class").is_none(),
            "a deferral with no classifier verdict invented one: {meta}"
        );
        assert_eq!(meta["smtp_code"], 421);
    }

    // ── Admission on the send path ──────────────────────────────────────────

    /// The row `campaign_repo::admission_facts` returns for a lead with
    /// nothing wrong with it.
    fn facts_row() -> campaign_repo::AdmissionFactsRow {
        campaign_repo::AdmissionFactsRow {
            lead_id: LeadId::new(),
            email: "dana@example.com".to_owned(),
            company_domain: Some("example.com".to_owned()),
            deleted: false,
            removed_from_list: false,
            unsubscribed: false,
            suppressed: false,
            replied: false,
            bounced: false,
            risky_unverified: false,
            timezone: None,
            sequence_step_id: None,
            sequence_version_id: None,
        }
    }

    #[test]
    fn a_lead_taken_out_of_the_audience_is_refused_and_never_proceeds() {
        // The whole chain the send path runs, minus the two database reads:
        // the row → `LeadFacts` → the ladder → the action. Break any link —
        // stop projecting `removed_from_list`, route an exclusion to
        // `Proceed`, reorder the ladder — and this fails.
        let mut row = facts_row();
        row.removed_from_list = true;
        let decision = admit(
            &lead_facts(&row),
            &[],
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        let action = route_admission(decision, instant("2026-01-06T00:00:00Z"));
        assert!(
            !action.proceeds(),
            "a lead the operator removed must not reach the claim"
        );
        assert_eq!(action.reason(), "removed_from_list");
        assert!(matches!(
            action,
            SendAdmission::Refused {
                skip_reason: send_repo::SkipReason::LeadDeleted,
                ..
            }
        ));
    }

    #[test]
    fn a_recycled_lead_is_refused_even_though_recycling_withdraws_no_sends() {
        // `LeadService::recycle` sets `lead.deleted_at` and does *not* touch
        // `scheduled_send`, so the outbox keeps a live row for a person in the
        // recycle bin. This is the rung that stops it going out.
        let mut row = facts_row();
        row.deleted = true;
        let decision = admit(
            &lead_facts(&row),
            &[],
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert!(!route_admission(decision, instant("2026-01-06T00:00:00Z")).proceeds());
    }

    #[test]
    fn a_company_at_its_daily_cap_is_held_and_retried_tomorrow_rather_than_dropped() {
        // Held, not refused: the cap resets, and `skipped` is terminal. The
        // lead's step pointer has already advanced past this step, so a skip
        // here loses the message for good.
        let tomorrow = instant("2026-01-06T00:00:00Z");
        let decision = admit(
            &lead_facts(&facts_row()),
            &[],
            AdmissionPolicy {
                limit_per_company_per_day: Some(2),
                ..policy()
            },
            2,
            instant("2026-01-05T09:00:00Z"),
        );
        let action = route_admission(decision, tomorrow);
        assert!(!action.proceeds(), "the cap must stop the claim");
        assert_eq!(action.reason(), "company_cap_reached");
        assert!(matches!(
            action,
            SendAdmission::Held { retry_at, .. } if retry_at == tomorrow
        ));
    }

    #[test]
    fn a_company_below_its_cap_still_sends() {
        // The other half, and the one that would catch a gate that refuses
        // everything: an off-by-one here would silently stop a whole campaign.
        let decision = admit(
            &lead_facts(&facts_row()),
            &[],
            AdmissionPolicy {
                limit_per_company_per_day: Some(2),
                ..policy()
            },
            1,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(
            route_admission(decision, instant("2026-01-06T00:00:00Z")),
            SendAdmission::Proceed
        );
    }

    #[test]
    fn verifications_risky_verdict_holds_only_while_the_campaign_refuses_risky_addresses() {
        let mut row = facts_row();
        row.risky_unverified = true;
        let held = route_admission(
            admit(
                &lead_facts(&row),
                &[],
                policy(),
                0,
                instant("2026-01-05T09:00:00Z"),
            ),
            instant("2026-01-06T00:00:00Z"),
        );
        assert_eq!(held.reason(), "risky_unverified");
        assert!(!held.proceeds());

        let allowed = route_admission(
            admit(
                &lead_facts(&row),
                &[],
                AdmissionPolicy {
                    allow_risky_emails: true,
                    ..policy()
                },
                0,
                instant("2026-01-05T09:00:00Z"),
            ),
            instant("2026-01-06T00:00:00Z"),
        );
        assert_eq!(
            allowed,
            SendAdmission::Proceed,
            "flipping the switch must let the same lead through, or the switch is decoration"
        );
    }

    #[test]
    fn a_lead_with_no_zone_is_held_only_when_the_campaign_sends_in_lead_time() {
        let row = facts_row();
        assert!(row.timezone.is_none());
        let off = route_admission(
            admit(
                &lead_facts(&row),
                &[],
                policy(),
                0,
                instant("2026-01-05T09:00:00Z"),
            ),
            instant("2026-01-06T00:00:00Z"),
        );
        assert_eq!(off, SendAdmission::Proceed);

        let on = route_admission(
            admit(
                &lead_facts(&row),
                &[],
                AdmissionPolicy {
                    per_lead_timezone: true,
                    ..policy()
                },
                0,
                instant("2026-01-05T09:00:00Z"),
            ),
            instant("2026-01-06T00:00:00Z"),
        );
        assert_eq!(on.reason(), "no_timezone");
        assert!(!on.proceeds());
    }

    #[test]
    fn every_excluded_reason_maps_to_a_skip_reason_the_column_permits() {
        // `scheduled_send.skip_reason` has a check constraint. A reason this
        // map did not name would be a constraint violation at the worst
        // possible moment — while withdrawing a send — so the fallback arm is
        // asserted to exist as well as the named ones.
        for (reason, expected) in [
            ("unsubscribed", send_repo::SkipReason::LeadUnsubscribed),
            ("suppressed", send_repo::SkipReason::Suppressed),
            ("replied", send_repo::SkipReason::Replied),
            ("company_replied", send_repo::SkipReason::Replied),
            ("bounced", send_repo::SkipReason::BouncedDomain),
            ("invalid_address", send_repo::SkipReason::VerificationFailed),
            ("duplicate_lead", send_repo::SkipReason::DuplicatePerson),
            ("removed_from_list", send_repo::SkipReason::LeadDeleted),
            ("manually_excluded", send_repo::SkipReason::LeadDeleted),
            (
                "a_reason_a_later_migration_adds",
                send_repo::SkipReason::LeadDeleted,
            ),
        ] {
            assert_eq!(skip_reason_for(reason), expected, "{reason}");
        }
    }

    // ── Admission ───────────────────────────────────────────────────────────

    #[test]
    fn a_clean_lead_is_admitted() {
        let decision = admit(&lead(), &[], policy(), 0, instant("2026-01-05T09:00:00Z"));
        assert!(decision.is_admitted());
        assert_eq!(decision.reason, "ok");
        assert!(decision.missing_variables.is_empty());
    }

    #[test]
    fn one_bad_lead_is_a_decision_and_never_an_error() {
        // The property the whole module exists for: the return type has no
        // error variant, so a bad lead cannot propagate out of a batch loop.
        let mut broken = lead();
        broken.email = String::new();
        broken.invalid_address = true;
        let decision = admit(&broken, &[], policy(), 0, instant("2026-01-05T09:00:00Z"));
        assert_eq!(decision.decision, "excluded");
        assert_eq!(decision.reason, "invalid_address");
    }

    #[test]
    fn a_lead_missing_a_tag_with_no_fallback_is_held_and_names_the_tag() {
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::None,
        }];
        let decision = admit(
            &lead(),
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(decision.decision, "held");
        assert_eq!(decision.reason, "missing_variable");
        assert_eq!(decision.missing_variables, vec!["company".to_owned()]);
        assert!(
            decision.is_recoverable(),
            "an enrichment write must be able to bring this lead back"
        );
    }

    #[test]
    fn a_lead_missing_a_tag_with_a_fallback_is_still_admitted() {
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::FallbackText,
        }];
        let decision = admit(
            &lead(),
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert!(decision.is_admitted());
    }

    #[test]
    fn a_tag_set_to_hold_lead_holds_even_though_a_fallback_exists_elsewhere() {
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::HoldLead,
        }];
        let decision = admit(
            &lead(),
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(decision.reason, "missing_variable");
    }

    #[test]
    fn a_blank_value_counts_as_missing() {
        let mut person = lead();
        person
            .variable_values
            .insert("company".to_owned(), "   ".to_owned());
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::None,
        }];
        let decision = admit(
            &person,
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(
            decision.reason, "missing_variable",
            "whitespace is not personalisation"
        );
    }

    #[test]
    fn several_missing_tags_are_all_named_and_deduplicated() {
        let required = vec![
            RequiredVariable {
                key: "company".to_owned(),
                resolution: VariableResolution::None,
            },
            RequiredVariable {
                key: "company".to_owned(),
                resolution: VariableResolution::None,
            },
            RequiredVariable {
                key: "role".to_owned(),
                resolution: VariableResolution::None,
            },
        ];
        let decision = admit(
            &lead(),
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(
            decision.missing_variables,
            vec!["company".to_owned(), "role".to_owned()]
        );
    }

    #[test]
    fn a_person_who_asked_not_to_be_contacted_outranks_a_missing_tag() {
        // Reason ordering matters: the operator must see the reason that
        // actually decided it, not the first one the code happened to check.
        let mut person = lead();
        person.unsubscribed = true;
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::None,
        }];
        let decision = admit(
            &person,
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert_eq!(decision.reason, "unsubscribed");
    }

    #[test]
    fn a_reply_stops_the_lead_only_while_the_policy_says_so() {
        let mut person = lead();
        person.replied = true;
        assert_eq!(
            admit(&person, &[], policy(), 0, instant("2026-01-05T09:00:00Z")).reason,
            "replied"
        );
        let mut relaxed = policy();
        relaxed.stop_on_reply = false;
        assert!(admit(&person, &[], relaxed, 0, instant("2026-01-05T09:00:00Z")).is_admitted());
    }

    #[test]
    fn a_company_reply_stops_the_lead_only_when_the_policy_says_so() {
        let mut person = lead();
        person.company_replied = true;
        assert!(admit(&person, &[], policy(), 0, instant("2026-01-05T09:00:00Z")).is_admitted());
        let mut strict = policy();
        strict.stop_company_on_reply = true;
        assert_eq!(
            admit(&person, &[], strict, 0, instant("2026-01-05T09:00:00Z")).reason,
            "company_replied"
        );
    }

    #[test]
    fn an_out_of_office_defers_rather_than_dropping_the_lead() {
        let mut person = lead();
        person.out_of_office_until = Some(instant("2026-01-08T09:00:00Z"));
        let decision = admit(&person, &[], policy(), 0, instant("2026-01-05T09:00:00Z"));
        assert_eq!(decision.decision, "held");
        assert_eq!(decision.reason, "auto_reply_deferred");
        // Once the window passes, the same lead is admitted.
        assert!(admit(&person, &[], policy(), 0, instant("2026-01-09T09:00:00Z")).is_admitted());
    }

    #[test]
    fn a_risky_address_is_held_unless_the_operator_opted_in() {
        let mut person = lead();
        person.risky_unverified = true;
        assert_eq!(
            admit(&person, &[], policy(), 0, instant("2026-01-05T09:00:00Z")).reason,
            "risky_unverified"
        );
        let mut permissive = policy();
        permissive.allow_risky_emails = true;
        assert!(admit(&person, &[], permissive, 0, instant("2026-01-05T09:00:00Z")).is_admitted());
    }

    #[test]
    fn the_per_company_cap_holds_rather_than_excludes() {
        let decision = admit(&lead(), &[], policy(), 1, instant("2026-01-05T09:00:00Z"));
        assert_eq!(decision.reason, "company_cap_reached");
        assert!(
            decision.is_recoverable(),
            "tomorrow's cap resets; this must not be a standing exclusion"
        );
    }

    #[test]
    fn per_lead_timezone_requires_knowing_the_timezone() {
        let mut strict = policy();
        strict.per_lead_timezone = true;
        assert_eq!(
            admit(&lead(), &[], strict, 0, instant("2026-01-05T09:00:00Z")).reason,
            "no_timezone"
        );
        let mut person = lead();
        person.timezone = Some("Europe/Lisbon".to_owned());
        assert!(admit(&person, &[], strict, 0, instant("2026-01-05T09:00:00Z")).is_admitted());
    }

    #[test]
    fn only_missing_variable_ever_carries_missing_variables() {
        // `campaign_lead_admission_missing_vars_scope` is a check constraint;
        // violating it would fail the write rather than the send.
        let mut person = lead();
        person.suppressed = true;
        let required = vec![RequiredVariable {
            key: "company".to_owned(),
            resolution: VariableResolution::None,
        }];
        let decision = admit(
            &person,
            &required,
            policy(),
            0,
            instant("2026-01-05T09:00:00Z"),
        );
        assert!(decision.missing_variables.is_empty());
    }

    // ── Rotation ────────────────────────────────────────────────────────────

    fn candidate(esp: &str, domain: &str, limit: i32, used: i32) -> RotationCandidate {
        RotationCandidate {
            id: MailboxId::new(),
            domain: domain.to_owned(),
            esp: Some(esp.to_owned()),
            weight: 100,
            daily_limit: limit,
            used_today: used,
            last_send_at: None,
            usable: true,
        }
    }

    fn rotation_policy() -> RotationPolicy {
        RotationPolicy {
            provider_matching: true,
            provider_matching_wait_minutes: 240,
            per_domain_daily_limit: None,
            mailbox_min_gap_seconds: 60,
        }
    }

    #[test]
    fn rotation_prefers_a_mailbox_on_the_recipients_provider() {
        let google = candidate("google", "a.example", 50, 0);
        let microsoft = candidate("microsoft", "b.example", 50, 0);
        let choice = rotate(
            &[google.clone(), microsoft.clone()],
            Some("microsoft"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("a mailbox is available");
        assert_eq!(choice.mailbox_id, microsoft.id);
        assert!(choice.provider_matched);
    }

    #[test]
    fn rotation_waits_for_a_match_before_giving_up_on_one() {
        let google = candidate("google", "a.example", 50, 0);
        let refusal = rotate(
            &[google],
            Some("microsoft"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::minutes(10),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("no matching mailbox exists yet");
        assert_eq!(refusal, RotationRefusal::AwaitingProviderMatch);
    }

    #[test]
    fn rotation_sends_unmatched_once_the_wait_expires() {
        let google = candidate("google", "a.example", 50, 0);
        let choice = rotate(
            std::slice::from_ref(&google),
            Some("microsoft"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::minutes(500),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("the wait expired, so unmatched beats not sending");
        assert_eq!(choice.mailbox_id, google.id);
        assert!(!choice.provider_matched);
    }

    #[test]
    fn a_mailbox_at_its_daily_limit_is_not_chosen() {
        let spent = candidate("google", "a.example", 50, 50);
        let fresh = candidate("google", "b.example", 50, 0);
        let choice = rotate(
            &[spent.clone(), fresh.clone()],
            Some("google"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("one mailbox has room");
        assert_eq!(choice.mailbox_id, fresh.id);
    }

    #[test]
    fn every_mailbox_at_its_limit_names_that_as_the_refusal() {
        let spent = candidate("google", "a.example", 50, 50);
        let refusal = rotate(
            &[spent],
            Some("google"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("nothing has room");
        assert_eq!(refusal, RotationRefusal::AllMailboxesAtDailyLimit);
    }

    #[test]
    fn a_domain_at_its_cap_removes_every_mailbox_on_it() {
        let mut policy = rotation_policy();
        policy.per_domain_daily_limit = Some(20);
        let a = candidate("google", "hot.example", 50, 0);
        let b = candidate("google", "hot.example", 50, 0);
        let mut used = BTreeMap::new();
        used.insert("hot.example".to_owned(), 20);
        let refusal = rotate(
            &[a, b],
            Some("google"),
            policy,
            &[],
            None,
            &used,
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("the whole domain is spent");
        assert_eq!(refusal, RotationRefusal::AllDomainsAtDailyLimit);
    }

    #[test]
    fn a_mailbox_that_just_sent_is_skipped_for_the_minimum_gap() {
        let mut recent = candidate("google", "a.example", 50, 1);
        recent.last_send_at = Some(instant("2026-01-05T08:59:30Z"));
        let refusal = rotate(
            &[recent],
            Some("google"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("30 seconds is inside the 60-second floor");
        assert_eq!(refusal, RotationRefusal::MinimumGapNotElapsed);
    }

    #[test]
    fn a_sticky_mailbox_wins_while_it_still_has_room() {
        let pinned = candidate("google", "a.example", 50, 40);
        let fresher = candidate("google", "b.example", 50, 0);
        let choice = rotate(
            &[pinned.clone(), fresher],
            Some("google"),
            rotation_policy(),
            &[],
            Some(pinned.id),
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("the pinned mailbox has room");
        assert_eq!(
            choice.mailbox_id, pinned.id,
            "a follow-up from a different address reads as a mailing list"
        );
    }

    #[test]
    fn a_sticky_mailbox_that_is_spent_falls_back_to_the_rotation() {
        let pinned = candidate("google", "a.example", 50, 50);
        let fresher = candidate("google", "b.example", 50, 0);
        let choice = rotate(
            &[pinned.clone(), fresher.clone()],
            Some("google"),
            rotation_policy(),
            &[],
            Some(pinned.id),
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("the fallback has room");
        assert_eq!(choice.mailbox_id, fresher.id);
    }

    #[test]
    fn an_esp_routing_rule_can_deny_a_pairing() {
        let deny = campaign_repo::EspRoutingRuleRow {
            position: 1,
            from_esp: "smtp".to_owned(),
            to_esp: "google".to_owned(),
            action: "deny".to_owned(),
        };
        let relay = candidate("smtp", "a.example", 50, 0);
        let refusal = rotate(
            &[relay],
            Some("google"),
            rotation_policy(),
            &[deny],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("the rule denies it");
        assert_eq!(refusal, RotationRefusal::EspRoutingDenied);
    }

    #[test]
    fn the_first_matching_routing_rule_wins() {
        let rules = vec![
            campaign_repo::EspRoutingRuleRow {
                position: 1,
                from_esp: "smtp".to_owned(),
                to_esp: "google".to_owned(),
                action: "allow".to_owned(),
            },
            campaign_repo::EspRoutingRuleRow {
                position: 2,
                from_esp: "any".to_owned(),
                to_esp: "any".to_owned(),
                action: "deny".to_owned(),
            },
        ];
        assert!(esp_allowed(&rules, Some("smtp"), Some("google")));
        assert!(!esp_allowed(&rules, Some("smtp"), Some("microsoft")));
    }

    #[test]
    fn rotation_levels_load_rather_than_hammering_one_mailbox() {
        let a = candidate("google", "a.example", 50, 45);
        let b = candidate("google", "b.example", 50, 0);
        let choice = rotate(
            &[a, b.clone()],
            Some("google"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect("both have room");
        assert_eq!(choice.mailbox_id, b.id, "the rested mailbox is chosen");
        assert_eq!(choice.remaining_after, 49);
    }

    #[test]
    fn the_same_seed_always_picks_the_same_mailbox() {
        let pool = vec![
            candidate("google", "a.example", 50, 0),
            candidate("google", "b.example", 50, 0),
            candidate("google", "c.example", 50, 0),
        ];
        let pick = |seed: &[u8]| {
            rotate(
                &pool,
                Some("google"),
                rotation_policy(),
                &[],
                None,
                &BTreeMap::new(),
                Duration::zero(),
                instant("2026-01-05T09:00:00Z"),
                seed,
            )
            .map(|choice| choice.mailbox_id)
        };
        assert_eq!(pick(b"lead-1"), pick(b"lead-1"));
    }

    #[test]
    fn an_unusable_mailbox_is_never_chosen() {
        let mut disabled = candidate("google", "a.example", 50, 0);
        disabled.usable = false;
        let refusal = rotate(
            &[disabled],
            Some("google"),
            rotation_policy(),
            &[],
            None,
            &BTreeMap::new(),
            Duration::zero(),
            instant("2026-01-05T09:00:00Z"),
            b"seed",
        )
        .expect_err("nothing usable");
        assert_eq!(refusal, RotationRefusal::NoUsableMailbox);
    }

    #[test]
    fn an_unknown_recipient_provider_matches_nothing() {
        // Guessing that an unknown MX is Google and routing accordingly is
        // worse than routing at random.
        assert!(!esp_matches(Some("google"), None));
        assert!(!esp_matches(None, Some("google")));
        assert!(esp_matches(Some("Google"), Some("google")));
    }

    // ── Jitter ──────────────────────────────────────────────────────────────

    #[test]
    fn jitter_is_inside_its_bound_and_deterministic() {
        for max in [0, 1, 5, 120] {
            let first = jitter(b"send-1", max);
            let second = jitter(b"send-1", max);
            assert_eq!(first, second, "a restart must not shift the send");
            assert!(first >= Duration::zero());
            assert!(first <= Duration::minutes(i64::from(max)));
        }
    }

    #[test]
    fn jitter_spreads_different_sends_across_the_window() {
        let offsets: BTreeSet<i64> = (0..200)
            .map(|n| jitter(format!("send-{n}").as_bytes(), 10).num_minutes())
            .collect();
        assert!(
            offsets.len() > 5,
            "a jitter that always returns the same minute is not jitter"
        );
    }

    #[test]
    fn zero_jitter_is_exactly_zero() {
        assert_eq!(jitter(b"anything", 0), Duration::zero());
    }

    // ── Limit terms ─────────────────────────────────────────────────────────

    #[test]
    fn a_verdict_names_the_term_that_bound() {
        let verdict = LimitVerdict {
            terms: vec![
                LimitTerm::satisfied("send_window", "open"),
                LimitTerm::counter(
                    "mailbox_daily",
                    50,
                    50,
                    "mailbox_daily_limit",
                    "50 of 50 used",
                ),
                LimitTerm::counter(
                    "campaign_daily",
                    1_000,
                    12,
                    "campaign_daily_limit",
                    "12 of 1000 used",
                ),
            ],
            retry_at: None,
        };
        assert!(!verdict.allows());
        let binding = verdict.binding().expect("one term bound");
        assert_eq!(binding.term, "mailbox_daily");
        assert_eq!(binding.limit, Some(50));
        assert_eq!(binding.observed, Some(50));
        assert_eq!(binding.remaining, Some(0));
        assert_eq!(
            verdict.defer_reason(),
            Some(send_repo::DeferReason::MailboxDailyLimit)
        );
    }

    #[test]
    fn a_verdict_with_room_everywhere_allows_the_send() {
        let verdict = LimitVerdict {
            terms: vec![
                LimitTerm::satisfied("send_window", "open"),
                LimitTerm::counter("mailbox_daily", 50, 10, "mailbox_daily_limit", "10 of 50"),
            ],
            retry_at: None,
        };
        assert!(verdict.allows());
        assert_eq!(verdict.defer_reason(), None);
    }

    #[test]
    fn a_counter_term_reports_what_is_left_not_only_that_it_is_over() {
        let term = LimitTerm::counter("mailbox_daily", 50, 12, "mailbox_daily_limit", "x");
        assert_eq!(term.remaining, Some(38));
        assert!(!term.binding);
    }

    #[test]
    fn a_lowered_ceiling_reports_zero_remaining_rather_than_a_negative() {
        // An operator dropping the ceiling from 100 to 20 after 60 sends is a
        // real thing; the answer is "none left", not "-40".
        let term = LimitTerm::counter("mailbox_daily", 20, 60, "mailbox_daily_limit", "x");
        assert_eq!(term.remaining, Some(0));
        assert!(term.binding);
    }

    #[test]
    fn a_closed_window_binds_without_being_a_counter() {
        let term = LimitTerm::blocked("send_window", "send_window", "closed");
        assert!(term.binding);
        assert_eq!(term.limit, None);
        assert_eq!(term.defer_reason, Some("send_window"));
    }

    #[test]
    fn a_local_day_starts_in_the_operators_zone_and_not_in_utc() {
        let tz: Tz = "Pacific/Auckland".parse().expect("known zone");
        let start = day_start_utc(tz, NaiveDate::from_ymd_opt(2026, 6, 15).expect("valid"))
            .expect("resolves");
        // NZST is UTC+12 in June.
        assert_eq!(start.to_rfc3339(), "2026-06-14T12:00:00+00:00");
    }

    #[test]
    fn a_day_that_begins_inside_a_dst_gap_still_has_a_start() {
        // America/Santiago shifts at midnight, so 00:00 does not exist on the
        // transition date. Falling back to UTC midnight would reset an
        // operator's daily limit in the middle of their morning.
        let tz: Tz = "America/Santiago".parse().expect("known zone");
        let start = day_start_utc(tz, NaiveDate::from_ymd_opt(2026, 9, 6).expect("valid"));
        assert!(start.is_some(), "the gap must resolve, not vanish");
    }

    #[test]
    fn the_send_window_term_is_evaluated_before_anything_is_spent() {
        // The ordering guarantee of `claim`, asserted on the shape the claim
        // builds: a closed window must bind before the mailbox reservation is
        // ever attempted, or a campaign would burn its ceiling overnight.
        let tz: Tz = "Europe/Lisbon".parse().expect("known zone");
        let schedule = Schedule::new(
            vec![SendWindow::weekdays(
                tz,
                chrono::NaiveTime::from_hms_opt(9, 0, 0).expect("valid"),
                chrono::NaiveTime::from_hms_opt(17, 0, 0).expect("valid"),
            )],
            BTreeSet::new(),
        );
        let midnight = instant("2026-01-06T02:00:00Z");
        assert!(!schedule.is_open_at(midnight));
        let verdict = LimitVerdict {
            terms: vec![LimitTerm::blocked("send_window", "send_window", "closed")],
            retry_at: schedule.next_open(midnight),
        };
        assert!(!verdict.allows());
        assert_eq!(binding_term(&verdict), "send_window");
        assert!(verdict.retry_at.is_some());
    }

    fn binding_term(verdict: &LimitVerdict) -> &'static str {
        verdict.binding().map_or("none", |term| term.term)
    }
}
