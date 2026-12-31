//! Plan gating. Unlimited and inert when billing is disabled.
//!
//! # Two halves, and which one a self-hoster runs
//!
//! The **inert** half — [`Entitlements`], [`Allowance`] — is what a self-hosted
//! install executes: one boolean check that short-circuits to
//! [`Entitlements::unlimited`] before any table is read. The **billed** half —
//! [`Tier`], [`Status`], [`Resolved`] — is the resolution of a real
//! subscription into numbers, and it is reached only when
//! `TP_BILLING_ENABLED=true`.
//!
//! Everything in the top level of this module is pure. No I/O, no clock of its
//! own, no Stripe. The resolution takes the row and the instant as arguments so
//! that every rule in research-pricing.md §4.8 is testable without a database,
//! and so that the rules and the queries cannot drift apart in the way a
//! `WHERE` clause full of business logic always eventually does.
//!
//! # The one exception, and why it is here
//!
//! [`enforce`] is the *only* part of this file that reads a table. It exists
//! because [`crate::services::billing::BillingService`]'s guards each open a
//! transaction of their own, and a guard that runs in a different transaction
//! from the write it guards is a check-then-act race: the two can disagree, and
//! under a worker pool a second `acquire` inside an open transaction is also a
//! way to deadlock the pool. `enforce` takes the **caller's own connection**, so
//! a guard and the statement it guards commit or roll back together.
//!
//! Its first branch is the same one every entry point in `billing.rs` has: with
//! billing disabled it returns [`Resolved::self_hosted`] before touching
//! anything.
//!
//! # The rule this module exists to make mechanical
//!
//! From design-backend.md §5.6 and SPEC.md §7.27: **no capability is ever
//! gated.** Tiers differ only by capacity. There is no `can_use_ai` here and
//! there must not be one — a limit is a number, and a number that is `None` is
//! unlimited. The `features` list carries *services* (support tier, SLA,
//! placement testing we operate, retention window) and nothing that the
//! open-source build can do on its own.

use chrono::{DateTime, Utc};

/// The resolved capacity limits for one workspace.
///
/// `None` means unlimited. That is the default in every field, so a build that
/// forgets to consult the plan catalogue fails *open* rather than locking an
/// operator out of their own instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct Entitlements {
    /// Emails that may be sent per calendar month.
    pub monthly_sends: Option<u64>,
    /// Leads that may be stored.
    pub stored_leads: Option<u64>,
    /// Mailboxes that may be connected.
    pub mailboxes: Option<u32>,
    /// Members that may belong to the workspace.
    pub members: Option<u32>,
    /// Sub-workspaces, for an agency group.
    pub sub_workspaces: Option<u32>,
    /// Provider calls — verification, enrichment, AI — per month.
    pub monthly_provider_calls: Option<u64>,
}

/// Whether an action fits inside an entitlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowance {
    /// Go ahead.
    Allowed,
    /// The ceiling is reached. Carries the numbers so the `402` body can say
    /// what the limit is and what is in use, rather than "upgrade".
    Exceeded {
        /// What is in use now.
        current: u64,
        /// The ceiling.
        limit: u64,
    },
}

impl Allowance {
    /// Is the action permitted?
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

impl Entitlements {
    /// Everything unlimited.
    ///
    /// Returned for **every** workspace when `TP_BILLING_ENABLED=false`, which
    /// is the default and the only state a pure self-host is ever in. No Stripe
    /// client is constructed, no plan is looked up, and no limit is enforced.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            monthly_sends: None,
            stored_leads: None,
            mailboxes: None,
            members: None,
            sub_workspaces: None,
            monthly_provider_calls: None,
        }
    }

    /// Is every field unlimited?
    #[must_use]
    pub const fn is_unlimited(&self) -> bool {
        self.monthly_sends.is_none()
            && self.stored_leads.is_none()
            && self.mailboxes.is_none()
            && self.members.is_none()
            && self.sub_workspaces.is_none()
            && self.monthly_provider_calls.is_none()
    }

    /// Would adding `adding` to `current` stay inside `limit`?
    ///
    /// A free function shape rather than one method per field, so a new
    /// dimension is a field and a call site, not a reimplementation of the
    /// comparison.
    #[must_use]
    pub fn check(limit: Option<u64>, current: u64, adding: u64) -> Allowance {
        match limit {
            None => Allowance::Allowed,
            Some(limit) if current.saturating_add(adding) <= limit => Allowance::Allowed,
            Some(limit) => Allowance::Exceeded { current, limit },
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Metrics
// ═══════════════════════════════════════════════════════════════════════════

/// A metering counter, matching a row of the `usage_metric` catalogue.
///
/// The enum exists so a call site cannot invent a metric key: `usage_bucket.metric`
/// has a foreign key onto `usage_metric(key)`, and a typo would be a runtime
/// integrity error on the send path rather than a compile error here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Metric {
    /// Incremented on **successful SMTP handoff**, not on enqueue. Warmup is
    /// excluded and counted separately.
    EmailsSent,
    /// Warmup traffic. Tracked to prove the exclusion; **never billed**.
    EmailsWarmup,
    /// Stored contacts. A level, billed on period peak.
    ContactsStored,
    /// Connected mailboxes. A level; the ceiling catches credential-stuffing
    /// patterns and nothing else.
    MailboxesConnected,
    /// Verification credits spent. Real vendor money.
    VerificationCredits,
    /// Enrichment credits spent. Real vendor money.
    EnrichmentCredits,
    /// AI credits spent. Real inference money.
    AiCredits,
    /// Inbox-placement tests run. Real seed-inbox cost.
    PlacementTests,
    /// Active sub-workspaces. A level.
    WorkspacesActive,
    /// Active seats. Tracked for the account overview; **deliberately
    /// unbilled**.
    SeatsActive,
    /// API requests. Not a billing axis; rate limited only.
    ApiRequests,
}

impl Metric {
    /// Every metric, in catalogue order.
    pub const ALL: &'static [Self] = &[
        Self::EmailsSent,
        Self::EmailsWarmup,
        Self::ContactsStored,
        Self::MailboxesConnected,
        Self::VerificationCredits,
        Self::EnrichmentCredits,
        Self::AiCredits,
        Self::PlacementTests,
        Self::WorkspacesActive,
        Self::SeatsActive,
        Self::ApiRequests,
    ];

    /// The `usage_metric.key` this metric is stored under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailsSent => "emails_sent",
            Self::EmailsWarmup => "emails_warmup",
            Self::ContactsStored => "contacts_stored",
            Self::MailboxesConnected => "mailboxes_connected",
            Self::VerificationCredits => "verification_credits",
            Self::EnrichmentCredits => "enrichment_credits",
            Self::AiCredits => "ai_credits",
            Self::PlacementTests => "placement_tests",
            Self::WorkspacesActive => "workspaces_active",
            Self::SeatsActive => "seats_active",
            Self::ApiRequests => "api_requests",
        }
    }

    /// Parse a stored key.
    #[must_use]
    pub fn parse(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| m.as_str() == key)
    }

    /// Is this a level (a current value) rather than an event stream?
    ///
    /// Levels are sampled daily and billed on the period peak; events are
    /// summed. Metering a level would bill a customer who imported and deleted
    /// 100,000 contacts in one afternoon (research-pricing.md §4.1).
    #[must_use]
    pub const fn is_level(self) -> bool {
        matches!(
            self,
            Self::ContactsStored
                | Self::MailboxesConnected
                | Self::WorkspacesActive
                | Self::SeatsActive
        )
    }

    /// Does this metric reach a Stripe meter?
    ///
    /// `emails_warmup` is deliberately false: charging for warmup would
    /// penalise exactly the cautious sending behaviour the product requires.
    /// `seats_active` and `api_requests` are false because seats are a
    /// differentiator and API access is not a billing axis.
    #[must_use]
    pub const fn is_metered(self) -> bool {
        matches!(
            self,
            Self::EmailsSent
                | Self::VerificationCredits
                | Self::EnrichmentCredits
                | Self::AiCredits
                | Self::PlacementTests
        )
    }
}

impl std::fmt::Display for Metric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Subscription status
// ═══════════════════════════════════════════════════════════════════════════

/// The subscription states `workspace_subscription.status` allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Status {
    /// Inside a trial. Capacity is **capped below the paid tier** and the hard
    /// stop applies, because a trial must not be usable as a disposable send.
    Trialing,
    /// Paid and current.
    Active,
    /// A payment failed. Inside grace this changes nothing but the banner.
    PastDue,
    /// Dunning is exhausted.
    Unpaid,
    /// Ended.
    Canceled,
    /// Suspended by the operator, or by a dispute.
    Paused,
    /// Billing is switched off. The only status a self-hosted install has.
    SelfHosted,
}

impl Status {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trialing => "trialing",
            Self::Active => "active",
            Self::PastDue => "past_due",
            Self::Unpaid => "unpaid",
            Self::Canceled => "canceled",
            Self::Paused => "paused",
            Self::SelfHosted => "self_hosted",
        }
    }

    /// Parse a stored value. Anything unrecognised is `None`; the caller must
    /// decide, and the decision is always the *safe* one for the customer.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "trialing" => Some(Self::Trialing),
            "active" => Some(Self::Active),
            "past_due" => Some(Self::PastDue),
            "unpaid" => Some(Self::Unpaid),
            "canceled" => Some(Self::Canceled),
            "paused" => Some(Self::Paused),
            "self_hosted" => Some(Self::SelfHosted),
            _ => None,
        }
    }

    /// Map a Stripe subscription status onto ours.
    ///
    /// `incomplete` and `incomplete_expired` become `unpaid`: the subscription
    /// exists but has never been paid for, and treating it as active would hand
    /// out capacity on credit.
    #[must_use]
    pub fn from_stripe(value: &str) -> Self {
        match value {
            "trialing" => Self::Trialing,
            "active" => Self::Active,
            "past_due" => Self::PastDue,
            "paused" => Self::Paused,
            "canceled" => Self::Canceled,
            _ => Self::Unpaid,
        }
    }
}

/// The banner an operator sees in-app. Advisory only: a banner never changes
/// what the server permits, which is decided by [`Resolved`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Banner {
    /// A charge failed and grace is running.
    PaymentFailed,
    /// The trial ends within three days.
    TrialEnding,
    /// Usage is past the included allowance and overage is accruing.
    OverLimit,
    /// Grace has expired; writes that affect sending are refused.
    ReadOnly,
    /// A card dispute suspended sending, pending a human.
    DisputeSuspended,
}

impl Banner {
    /// The stored value, matching `entitlement.banner`'s check constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PaymentFailed => "payment_failed",
            Self::TrialEnding => "trial_ending",
            Self::OverLimit => "over_limit",
            Self::ReadOnly => "read_only",
            Self::DisputeSuspended => "dispute_suspended",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "payment_failed" => Some(Self::PaymentFailed),
            "trial_ending" => Some(Self::TrialEnding),
            "over_limit" => Some(Self::OverLimit),
            "read_only" => Some(Self::ReadOnly),
            "dispute_suspended" => Some(Self::DisputeSuspended),
            _ => None,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// The shipped tier table
// ═══════════════════════════════════════════════════════════════════════════

/// The hard stop, as a percentage of the included email allowance.
///
/// 120%, and it applies **only** to `trialing` and Free (research-pricing.md
/// §4.8). A paying customer's campaign must not die at midnight because they
/// were successful; overage is what a paid tier gets instead.
pub const HARD_STOP_PERCENT: u64 = 120;

/// The per-account monthly email ceiling that applies even to a paid tier.
///
/// This is an **anti-fraud** number, not a plan limit, and it is deliberately
/// far above what any honest Scale customer sends. A compromised account that
/// starts emitting millions of messages is a deliverability emergency for every
/// other tenant on the instance.
pub const FRAUD_CEILING_EMAILS: u64 = 5_000_000;

/// The capacity a trial gets, regardless of which tier is being trialled.
///
/// Capped far below the paid tier so a trial cannot be used as a disposable
/// send (research-pricing.md §4.3).
pub const TRIAL_EMAILS: u64 = 5_000;

/// The stored-contact cap during a trial.
pub const TRIAL_CONTACTS: u64 = 1_000;

/// One tier of the shipped cloud catalogue.
///
/// This table is the *default*; the `plan` table is authoritative at runtime and
/// an operator may edit it. It lives in Rust as well so that a fresh instance
/// has something honest to seed the catalogue with, and so the pricing page and
/// the enforcement path cannot disagree about what Growth includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tier {
    /// The `plan.key`.
    pub key: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Upgrade/downgrade direction.
    pub rank: i16,
    /// Monthly price in cents.
    pub monthly_cents: i32,
    /// Annual price in cents **per month** — 20% off the monthly rate.
    pub annual_monthly_cents: i32,
    /// Emails per month. `None` is unlimited.
    pub emails: Option<u64>,
    /// Stored contacts. `None` is unlimited.
    pub contacts: Option<u64>,
    /// Mailboxes. `None` is unlimited, which every paid tier is.
    pub mailboxes: Option<u32>,
    /// Seats. `None` is unlimited on every tier but Free — seats are a
    /// deliberate differentiator and are never billed.
    pub seats: Option<u32>,
    /// Sub-workspaces for an agency.
    pub workspaces: Option<u32>,
    /// Verification credits granted each period.
    pub verification_credits: i64,
    /// Enrichment credits granted each period.
    pub enrichment_credits: i64,
    /// AI credits granted each period.
    pub ai_credits: i64,
    /// Inbox-placement tests granted each period.
    pub placement_tests: i64,
    /// Email overage in cents per thousand. `None` means no overage is sold,
    /// which for Free means the hard stop is the only outcome.
    pub overage_email_per_k_cents: Option<i32>,
    /// Trial length in days. Zero means no trial: Scale hands a stranger too
    /// much capacity, and Enterprise is quote-driven.
    pub trial_days: i32,
    /// Service features, by entitlement `lookup_key`. **Never a software
    /// capability.**
    pub features: &'static [&'static str],
}

impl Tier {
    /// The self-hosted pseudo-tier: unlimited everything, invisible in the
    /// catalogue, and the only row a self-hosted install ever resolves to.
    pub const SELF_HOSTED: Self = Self {
        key: "self_hosted",
        name: "Self-hosted",
        rank: 0,
        monthly_cents: 0,
        annual_monthly_cents: 0,
        emails: None,
        contacts: None,
        mailboxes: None,
        seats: None,
        workspaces: None,
        verification_credits: 0,
        enrichment_credits: 0,
        ai_credits: 0,
        placement_tests: 0,
        overage_email_per_k_cents: None,
        trial_days: 0,
        features: &["retention_unlimited"],
    };

    /// Free.
    pub const FREE: Self = Self {
        key: "free",
        name: "Free",
        rank: 1,
        monthly_cents: 0,
        annual_monthly_cents: 0,
        emails: Some(1_000),
        contacts: Some(500),
        mailboxes: Some(2),
        seats: Some(1),
        workspaces: Some(1),
        verification_credits: 100,
        enrichment_credits: 0,
        ai_credits: 100,
        placement_tests: 0,
        // No overage is sold on Free. That is why it hard-stops.
        overage_email_per_k_cents: None,
        trial_days: 0,
        features: &[],
    };

    /// Starter — $29/mo, $23/mo billed annually.
    pub const STARTER: Self = Self {
        key: "starter",
        name: "Starter",
        rank: 2,
        monthly_cents: 2_900,
        annual_monthly_cents: 2_300,
        emails: Some(25_000),
        contacts: Some(5_000),
        mailboxes: None,
        seats: None,
        workspaces: Some(1),
        verification_credits: 1_000,
        enrichment_credits: 250,
        ai_credits: 2_000,
        placement_tests: 2,
        overage_email_per_k_cents: Some(20),
        trial_days: 14,
        features: &["support_standard", "retention_12m"],
    };

    /// Growth — $79/mo, $63/mo billed annually.
    pub const GROWTH: Self = Self {
        key: "growth",
        name: "Growth",
        rank: 3,
        monthly_cents: 7_900,
        annual_monthly_cents: 6_300,
        emails: Some(250_000),
        contacts: Some(50_000),
        mailboxes: None,
        seats: None,
        workspaces: Some(5),
        verification_credits: 10_000,
        enrichment_credits: 2_500,
        ai_credits: 20_000,
        placement_tests: 10,
        overage_email_per_k_cents: Some(16),
        trial_days: 14,
        features: &["support_standard", "inbox_placement", "retention_24m"],
    };

    /// Scale — $199/mo, $159/mo billed annually. No trial: too much capacity to
    /// hand a stranger.
    pub const SCALE: Self = Self {
        key: "scale",
        name: "Scale",
        rank: 4,
        monthly_cents: 19_900,
        annual_monthly_cents: 15_900,
        emails: Some(1_000_000),
        contacts: Some(250_000),
        mailboxes: None,
        seats: None,
        workspaces: Some(50),
        verification_credits: 50_000,
        enrichment_credits: 10_000,
        ai_credits: 100_000,
        placement_tests: 50,
        overage_email_per_k_cents: Some(12),
        trial_days: 0,
        features: &["support_priority", "inbox_placement", "retention_unlimited"],
    };

    /// Enterprise — quote-driven, never sold through Checkout. Every capacity
    /// is `None` because the contract, not this table, sets it.
    pub const ENTERPRISE: Self = Self {
        key: "enterprise",
        name: "Enterprise",
        rank: 5,
        monthly_cents: 99_900,
        annual_monthly_cents: 99_900,
        emails: None,
        contacts: None,
        mailboxes: None,
        seats: None,
        workspaces: None,
        verification_credits: 0,
        enrichment_credits: 0,
        ai_credits: 0,
        placement_tests: 0,
        overage_email_per_k_cents: None,
        trial_days: 0,
        features: &[
            "support_priority",
            "sla_contractual",
            "dedicated_csm",
            "inbox_placement",
            "retention_unlimited",
        ],
    };

    /// The tiers a cloud instance sells, cheapest first.
    pub const CLOUD: &'static [Self] = &[
        Self::FREE,
        Self::STARTER,
        Self::GROWTH,
        Self::SCALE,
        Self::ENTERPRISE,
    ];

    /// Look a tier up by key. `None` for a key an operator invented, which the
    /// caller must treat as "read the `plan` table" rather than as an error.
    #[must_use]
    pub fn by_key(key: &str) -> Option<Self> {
        if key == Self::SELF_HOSTED.key {
            return Some(Self::SELF_HOSTED);
        }
        Self::CLOUD.iter().copied().find(|tier| tier.key == key)
    }

    /// This tier's capacity as [`Entitlements`].
    #[must_use]
    pub const fn entitlements(&self) -> Entitlements {
        Entitlements {
            monthly_sends: self.emails,
            stored_leads: self.contacts,
            mailboxes: self.mailboxes,
            members: self.seats,
            sub_workspaces: self.workspaces,
            // Provider calls are enforced by credit balance, not by a monthly
            // ceiling: real money leaves on each call, so zero balance is the
            // stop and a second number here would only be able to disagree.
            monthly_provider_calls: None,
        }
    }

    /// Whether this tier hard-stops at [`HARD_STOP_PERCENT`] of its allowance.
    ///
    /// True only for Free, which buys no overage. Every paid tier accrues
    /// overage instead and stops only at [`FRAUD_CEILING_EMAILS`].
    #[must_use]
    pub const fn hard_stops(&self) -> bool {
        self.overage_email_per_k_cents.is_none() && self.emails.is_some()
    }

    /// The credits this tier grants at the start of each period.
    #[must_use]
    pub const fn credit_grants(&self) -> [(&'static str, i64); 4] {
        [
            ("verification", self.verification_credits),
            ("enrichment", self.enrichment_credits),
            ("ai", self.ai_credits),
            ("placement", self.placement_tests),
        ]
    }

    /// The annual price for a full year, in cents.
    #[must_use]
    pub const fn annual_total_cents(&self) -> i32 {
        self.annual_monthly_cents.saturating_mul(12)
    }
}

/// The ceiling at which sending stops outright, for a tier that hard-stops.
///
/// [`HARD_STOP_PERCENT`] of the allowance. Saturating rather than wrapping,
/// because a wrapped ceiling is a quota that silently becomes zero.
#[must_use]
pub fn hard_stop_at(limit: u64) -> u64 {
    limit
        .saturating_mul(HARD_STOP_PERCENT)
        .checked_div(100)
        .unwrap_or(limit)
}

// ═══════════════════════════════════════════════════════════════════════════
// Resolution
// ═══════════════════════════════════════════════════════════════════════════

/// Everything the server needs to decide, for one workspace, without I/O.
///
/// Built once per request from a single indexed row (or, on a self-hosted
/// install, from nothing at all) and then consulted by every guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The plan key this came from.
    pub plan_key: String,
    /// The subscription status.
    pub status: Status,
    /// The capacity limits.
    pub limits: Entitlements,
    /// Service features, by entitlement `lookup_key`.
    pub features: Vec<String>,
    /// Whether the email allowance is a wall rather than a threshold.
    pub hard_stop: bool,
    /// Whether writes that affect sending are refused.
    pub read_only: bool,
    /// What to show in-app.
    pub banner: Option<Banner>,
    /// Old capacity honoured until this instant, through a mid-cycle downgrade.
    pub effective_until: Option<DateTime<Utc>>,
    /// When dunning grace ends.
    pub grace_until: Option<DateTime<Utc>>,
    /// Whether billing is switched off entirely on this instance.
    pub billing_enabled: bool,
}

impl Default for Resolved {
    /// The self-hosted answer. A `Default` that fails open is deliberate: a
    /// code path that forgot to resolve must not lock an operator out of their
    /// own instance.
    fn default() -> Self {
        Self::self_hosted()
    }
}

impl Resolved {
    /// The self-hosted answer: unlimited, no banner, nothing to enforce.
    ///
    /// **This is the first branch of resolution and the only one a self-hosted
    /// install ever reaches.** No table is read, no Stripe client exists, and
    /// nothing phones home.
    #[must_use]
    pub fn self_hosted() -> Self {
        Self {
            plan_key: Tier::SELF_HOSTED.key.to_owned(),
            status: Status::SelfHosted,
            limits: Entitlements::unlimited(),
            features: vec!["all".to_owned()],
            hard_stop: false,
            read_only: false,
            banner: None,
            effective_until: None,
            grace_until: None,
            billing_enabled: false,
        }
    }

    /// Resolve a tier and a status into a decision, at an instant.
    ///
    /// The order is research-pricing.md §4.8 verbatim:
    ///
    /// 1. `active` / `trialing` → apply the limits. A trial additionally caps
    ///    below the paid tier.
    /// 2. `past_due` **inside** grace → the limits are unchanged and only a
    ///    banner appears. A live campaign is never interrupted for an expired
    ///    card; that costs the customer meetings and costs us the renewal.
    /// 3. `past_due` past grace, or `unpaid` / `canceled` / `paused` →
    ///    read-only. Campaigns pause, the inbox stays readable, exports stay
    ///    available, **nothing is deleted**.
    #[must_use]
    pub fn from_tier(
        tier: Tier,
        status: Status,
        now: DateTime<Utc>,
        grace_until: Option<DateTime<Utc>>,
        trial_end: Option<DateTime<Utc>>,
    ) -> Self {
        let mut limits = tier.entitlements();
        let mut hard_stop = tier.hard_stops();
        let mut read_only = false;
        let mut banner = None;

        match status {
            Status::SelfHosted => return Self::self_hosted(),
            Status::Trialing => {
                // A trial is capped below the tier being trialled, on purpose.
                limits.monthly_sends = Some(
                    limits
                        .monthly_sends
                        .map_or(TRIAL_EMAILS, |sends| sends.min(TRIAL_EMAILS)),
                );
                limits.stored_leads = Some(
                    limits
                        .stored_leads
                        .map_or(TRIAL_CONTACTS, |leads| leads.min(TRIAL_CONTACTS)),
                );
                hard_stop = true;
                if let Some(end) = trial_end
                    && end.signed_duration_since(now).num_days() <= 3
                {
                    banner = Some(Banner::TrialEnding);
                }
            }
            Status::Active => {}
            Status::PastDue => {
                if grace_until.is_some_and(|until| now < until) {
                    banner = Some(Banner::PaymentFailed);
                } else {
                    read_only = true;
                    banner = Some(Banner::ReadOnly);
                }
            }
            Status::Paused => {
                read_only = true;
                banner = Some(Banner::DisputeSuspended);
            }
            Status::Unpaid | Status::Canceled => {
                read_only = true;
                banner = Some(Banner::ReadOnly);
            }
        }

        Self {
            plan_key: tier.key.to_owned(),
            status,
            limits,
            features: tier.features.iter().map(|f| (*f).to_owned()).collect(),
            hard_stop,
            read_only,
            banner,
            effective_until: None,
            grace_until,
            billing_enabled: true,
        }
    }

    /// Does the workspace hold a service feature?
    #[must_use]
    pub fn has_feature(&self, lookup_key: &str) -> bool {
        // "all" is what a self-hosted install carries, and it is not a wildcard
        // by accident: nothing is withheld from a self-hoster, ever.
        self.features.iter().any(|f| f == "all" || f == lookup_key)
    }

    /// Would sending `adding` more emails be permitted, given `used` so far?
    ///
    /// The threshold differs by tier and this is the only place that difference
    /// is expressed:
    ///
    /// - A tier that hard-stops (Free, and any trial) stops at
    ///   [`hard_stop_at`] the allowance.
    /// - A paid tier does not stop at its allowance at all — overage accrues —
    ///   and stops only at [`FRAUD_CEILING_EMAILS`].
    #[must_use]
    pub fn check_sends(&self, used: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        if self.read_only {
            return Allowance::Exceeded {
                current: used,
                limit: 0,
            };
        }
        let Some(allowance) = self.limits.monthly_sends else {
            // Unlimited by plan still respects the fraud ceiling: an account
            // emitting five million messages a month is an incident.
            return Entitlements::check(Some(FRAUD_CEILING_EMAILS), used, adding);
        };
        let ceiling = if self.hard_stop {
            hard_stop_at(allowance)
        } else {
            FRAUD_CEILING_EMAILS.max(allowance)
        };
        Entitlements::check(Some(ceiling), used, adding)
    }

    /// Is `used` past the included allowance, so overage is accruing?
    ///
    /// Distinct from [`Self::check_sends`]: on a paid tier this is true long
    /// before sending stops, and it is what the banner and the usage endpoint
    /// report.
    #[must_use]
    pub fn is_over_allowance(&self, used: u64) -> bool {
        self.limits
            .monthly_sends
            .is_some_and(|allowance| used > allowance)
    }

    /// Would storing `adding` more contacts be permitted?
    ///
    /// A **level**, checked at the point of change — an import — and never
    /// applied retroactively: existing contacts are not deleted or hidden for
    /// exceeding a limit.
    #[must_use]
    pub fn check_contacts(&self, stored: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        Entitlements::check(self.limits.stored_leads, stored, adding)
    }

    /// Would connecting `adding` more mailboxes be permitted?
    #[must_use]
    pub fn check_mailboxes(&self, connected: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        Entitlements::check(self.limits.mailboxes.map(u64::from), connected, adding)
    }

    /// Would adding `adding` more members be permitted?
    ///
    /// Seats are unlimited on every paid tier and are never billed; this exists
    /// for Free, which is one seat.
    #[must_use]
    pub fn check_members(&self, members: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        Entitlements::check(self.limits.members.map(u64::from), members, adding)
    }

    /// Would creating `adding` more sub-workspaces be permitted?
    #[must_use]
    pub fn check_workspaces(&self, existing: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        Entitlements::check(self.limits.sub_workspaces.map(u64::from), existing, adding)
    }

    /// May the workspace perform a write that affects sending?
    ///
    /// `false` only in the read-only state, and even then reads, the unified
    /// inbox and **every export** keep working: export access is the AGPL
    /// promise made good, and withholding it on non-payment would be hostage
    /// taking.
    #[must_use]
    pub const fn may_write(&self) -> bool {
        !self.billing_enabled || !self.read_only
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Enforcement at the point of use
// ═══════════════════════════════════════════════════════════════════════════

/// The guards, taking the caller's connection so they run **inside the
/// transaction that performs the action they guard**.
///
/// # Why these exist next to the pure rules rather than on the service
///
/// [`crate::services::billing::BillingService`] exposes the same five checks,
/// and those are the right shape for a request handler that has not opened a
/// transaction yet: one indexed read, then the write. They are the wrong shape
/// for a call site that is already inside `BEGIN`, because each of them calls
/// `scoped_transaction`, which acquires a *second* connection. That is two
/// problems at once — the guard reads a snapshot the write cannot see, so the
/// two can disagree; and a worker holding every pool connection in an open
/// transaction while each of them waits for one more is a deadlock.
///
/// So each function here takes `&mut PgConnection` and issues its reads on it.
/// The decision logic is not duplicated: resolution goes through
/// [`crate::services::billing::BillingService::resolve_row`] and every ceiling
/// comparison through the `check_*` methods on [`Resolved`], which are the same
/// functions the service half calls.
///
/// # Billing disabled
///
/// Every function's **first branch** is `if !enabled`, returning
/// [`Resolved::self_hosted`] without a query. A self-hosted install pays one
/// boolean per guarded write and reaches no Stripe code, no plan table and no
/// entitlement row. `enabled` is always
/// [`crate::services::billing::BillingService::enabled`], which is the runtime
/// flag *and* the compile-time feature.
pub mod enforce {
    use chrono::{DateTime, Utc};
    use sqlx::PgConnection;
    use tp_db::repo::billing as repo;
    use tp_domain::ids::WorkspaceId;

    use super::{Metric, Resolved, Status, Tier};
    use crate::services::billing::{BillingError, BillingService};

    /// Resolve a workspace's entitlements on an existing connection.
    ///
    /// Billing off → [`Resolved::self_hosted`], no read. Billing on with no row
    /// → Free, never unlimited and never nothing.
    pub async fn resolve(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let Some(row) = repo::get_entitlement(conn, workspace).await? else {
            return Ok(Resolved::from_tier(
                Tier::FREE,
                Status::Active,
                now,
                None,
                None,
            ));
        };
        Ok(BillingService::resolve_row(&row, now))
    }

    /// The read-only gate, shared by the guards that affect sending.
    ///
    /// Reads, the unified inbox and every export deliberately do not call this.
    fn writable(resolved: Resolved) -> Result<Resolved, BillingError> {
        if resolved.may_write() {
            Ok(resolved)
        } else {
            Err(BillingError::ReadOnly)
        }
    }

    /// Refuse unless `adding` more emails fit in the period allowance.
    ///
    /// Two indexed reads when billing is on — the entitlement row and the
    /// period total — and none at all when it is off. That is deliberately paid
    /// per claimed send rather than per batch: the claim transaction is the only
    /// place where the ceiling and the state change are atomic, and a batch-level
    /// check would let a plan that ran out mid-batch keep sending.
    pub async fn sends(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
        adding: u64,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let resolved = writable(resolve(conn, true, workspace, now).await?)?;
        let subscription = repo::get_subscription(conn, workspace).await?;
        let (period_start, _) = BillingService::period_for(subscription.as_ref(), now);
        let used =
            repo::usage_total(conn, workspace, Metric::EmailsSent.as_str(), period_start).await?;
        let used = u64::try_from(used.max(0)).unwrap_or(0);
        if let Some(error) =
            BillingError::from_allowance(Metric::EmailsSent, resolved.check_sends(used, adding))
        {
            return Err(error);
        }
        Ok(resolved)
    }

    /// Refuse unless `adding` more stored contacts fit.
    ///
    /// A level, enforced at the point of change and never applied
    /// retroactively: nothing already stored is deleted or hidden for exceeding
    /// a limit.
    pub async fn contacts(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
        stored: u64,
        adding: u64,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let resolved = writable(resolve(conn, true, workspace, now).await?)?;
        if let Some(error) = BillingError::from_allowance(
            Metric::ContactsStored,
            resolved.check_contacts(stored, adding),
        ) {
            return Err(error);
        }
        Ok(resolved)
    }

    /// Refuse unless `adding` more mailboxes fit.
    ///
    /// No read-only gate: a workspace behind on an invoice may still repair a
    /// broken connection, and refusing that would strand a mailbox the operator
    /// needs to reconnect before they can be billed for anything.
    pub async fn mailboxes(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
        connected: u64,
        adding: u64,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let resolved = resolve(conn, true, workspace, now).await?;
        if let Some(error) = BillingError::from_allowance(
            Metric::MailboxesConnected,
            resolved.check_mailboxes(connected, adding),
        ) {
            return Err(error);
        }
        Ok(resolved)
    }

    /// Refuse unless `adding` more seats fit. Seats are never billed; this
    /// bites only on Free, which is one seat.
    pub async fn members(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
        members: u64,
        adding: u64,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let resolved = resolve(conn, true, workspace, now).await?;
        if let Some(error) = BillingError::from_allowance(
            Metric::SeatsActive,
            resolved.check_members(members, adding),
        ) {
            return Err(error);
        }
        Ok(resolved)
    }

    /// Refuse unless `adding` more workspaces fit under the payer's plan.
    pub async fn workspaces(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
        existing: u64,
        adding: u64,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        let resolved = writable(resolve(conn, true, workspace, now).await?)?;
        if let Some(error) = BillingError::from_allowance(
            Metric::WorkspacesActive,
            resolved.check_workspaces(existing, adding),
        ) {
            return Err(error);
        }
        Ok(resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(unix: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(unix, 0).unwrap_or_default()
    }

    #[test]
    fn a_self_hosted_instance_gets_unlimited_everything() {
        let entitlements = Entitlements::unlimited();
        assert!(entitlements.is_unlimited());
        assert_eq!(
            Entitlements::check(entitlements.monthly_sends, u64::MAX - 1, 1),
            Allowance::Allowed
        );
    }

    #[test]
    fn the_default_is_unlimited_so_a_missing_lookup_fails_open() {
        assert!(Entitlements::default().is_unlimited());
        assert!(Resolved::default().limits.is_unlimited());
        assert!(Resolved::default().may_write());
    }

    #[test]
    fn a_limit_permits_exactly_up_to_itself() {
        assert_eq!(Entitlements::check(Some(100), 99, 1), Allowance::Allowed);
        assert_eq!(
            Entitlements::check(Some(100), 100, 1),
            Allowance::Exceeded {
                current: 100,
                limit: 100
            }
        );
    }

    #[test]
    fn an_exceeded_allowance_carries_both_numbers_for_the_402_body() {
        match Entitlements::check(Some(5_000), 4_990, 20) {
            Allowance::Exceeded { current, limit } => {
                assert_eq!(current, 4_990);
                assert_eq!(limit, 5_000);
            }
            Allowance::Allowed => panic!("20 more than 4,990 exceeds 5,000"),
        }
    }

    #[test]
    fn a_bulk_addition_that_would_overflow_is_refused_not_wrapped() {
        assert_eq!(
            Entitlements::check(Some(10), 5, u64::MAX),
            Allowance::Exceeded {
                current: 5,
                limit: 10
            }
        );
    }

    #[test]
    fn the_self_hosted_resolution_never_enforces_anything() {
        let resolved = Resolved::self_hosted();
        assert!(!resolved.billing_enabled);
        assert!(resolved.limits.is_unlimited());
        assert!(resolved.check_sends(u64::MAX - 1, 1).is_allowed());
        assert!(resolved.check_contacts(u64::MAX - 1, 1).is_allowed());
        assert!(resolved.check_mailboxes(u64::MAX - 1, 1).is_allowed());
        assert!(resolved.may_write());
        assert!(
            resolved.has_feature("inbox_placement"),
            "nothing is withheld from a self-hoster"
        );
    }

    #[test]
    fn free_hard_stops_at_120_percent_and_a_paid_tier_does_not() {
        let now = at(1_770_000_000);
        let free = Resolved::from_tier(Tier::FREE, Status::Active, now, None, None);
        assert!(free.hard_stop);
        assert!(free.check_sends(1_199, 1).is_allowed());
        assert!(
            !free.check_sends(1_200, 1).is_allowed(),
            "1,000 included × 120% is a wall on a tier that sells no overage"
        );

        let growth = Resolved::from_tier(Tier::GROWTH, Status::Active, now, None, None);
        assert!(!growth.hard_stop);
        assert!(
            growth.check_sends(300_000, 1).is_allowed(),
            "a paying customer's campaign must not die at midnight for being successful"
        );
        assert!(growth.is_over_allowance(300_000), "overage is accruing");
    }

    #[test]
    fn even_an_unlimited_paid_tier_stops_at_the_fraud_ceiling() {
        let now = at(1_770_000_000);
        let enterprise = Resolved::from_tier(Tier::ENTERPRISE, Status::Active, now, None, None);
        assert!(enterprise.limits.monthly_sends.is_none());
        assert!(
            !enterprise.check_sends(FRAUD_CEILING_EMAILS, 1).is_allowed(),
            "five million messages a month from one account is an incident, not a customer"
        );
    }

    #[test]
    fn past_due_inside_grace_changes_nothing_but_the_banner() {
        let now = at(1_770_000_000);
        let grace = at(1_770_600_000);
        let resolved = Resolved::from_tier(Tier::GROWTH, Status::PastDue, now, Some(grace), None);
        assert!(resolved.may_write());
        assert!(!resolved.read_only);
        assert_eq!(resolved.banner, Some(Banner::PaymentFailed));
        assert_eq!(
            resolved.limits,
            Tier::GROWTH.entitlements(),
            "an expired card must not shrink a running campaign's capacity"
        );
    }

    #[test]
    fn past_due_after_grace_is_read_only_and_not_deletion() {
        let now = at(1_770_600_001);
        let grace = at(1_770_600_000);
        let resolved = Resolved::from_tier(Tier::GROWTH, Status::PastDue, now, Some(grace), None);
        assert!(resolved.read_only);
        assert!(!resolved.may_write());
        assert_eq!(resolved.banner, Some(Banner::ReadOnly));
    }

    #[test]
    fn canceled_and_unpaid_are_read_only_too() {
        let now = at(1_770_000_000);
        for status in [Status::Canceled, Status::Unpaid, Status::Paused] {
            let resolved = Resolved::from_tier(Tier::SCALE, status, now, None, None);
            assert!(!resolved.may_write(), "{status:?} must not permit sending");
        }
    }

    #[test]
    fn a_trial_is_capped_far_below_the_tier_it_trials() {
        let now = at(1_770_000_000);
        let resolved = Resolved::from_tier(Tier::SCALE, Status::Trialing, now, None, None);
        assert_eq!(resolved.limits.monthly_sends, Some(TRIAL_EMAILS));
        assert_eq!(resolved.limits.stored_leads, Some(TRIAL_CONTACTS));
        assert!(
            resolved.hard_stop,
            "a trial that could overage would be a disposable send"
        );
    }

    #[test]
    fn a_trial_ending_within_three_days_raises_its_banner() {
        let now = at(1_770_000_000);
        let soon = at(1_770_000_000 + 2 * 86_400);
        let far = at(1_770_000_000 + 9 * 86_400);
        assert_eq!(
            Resolved::from_tier(Tier::STARTER, Status::Trialing, now, None, Some(soon)).banner,
            Some(Banner::TrialEnding)
        );
        assert_eq!(
            Resolved::from_tier(Tier::STARTER, Status::Trialing, now, None, Some(far)).banner,
            None
        );
    }

    #[test]
    fn contacts_are_a_level_checked_at_the_point_of_import() {
        let now = at(1_770_000_000);
        let starter = Resolved::from_tier(Tier::STARTER, Status::Active, now, None, None);
        assert!(starter.check_contacts(4_000, 1_000).is_allowed());
        assert_eq!(
            starter.check_contacts(5_000, 1),
            Allowance::Exceeded {
                current: 5_000,
                limit: 5_000
            },
            "the 402 body has to name both numbers, not say `upgrade`"
        );
    }

    #[test]
    fn mailboxes_and_seats_are_unlimited_on_every_paid_tier() {
        let now = at(1_770_000_000);
        for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE, Tier::ENTERPRISE] {
            let resolved = Resolved::from_tier(tier, Status::Active, now, None, None);
            assert!(
                resolved.check_mailboxes(10_000, 1).is_allowed(),
                "{} bills mailboxes, which the category does not",
                tier.key
            );
            assert!(
                resolved.check_members(10_000, 1).is_allowed(),
                "{} bills seats, which is the differentiator we chose not to give up",
                tier.key
            );
        }
    }

    #[test]
    fn the_tier_table_matches_the_published_prices() {
        // These four numbers are on the pricing page. A silent divergence
        // between the page and the enforcement path is the kind of defect a
        // customer discovers on their first invoice.
        assert_eq!(Tier::STARTER.monthly_cents, 2_900);
        assert_eq!(Tier::GROWTH.monthly_cents, 7_900);
        assert_eq!(Tier::SCALE.monthly_cents, 19_900);
        assert_eq!(Tier::FREE.monthly_cents, 0);
    }

    #[test]
    fn annual_billing_is_twenty_percent_off_rounded_to_a_whole_dollar() {
        // 20% off exactly would put Starter at $23.20, which reads as a price
        // nobody chose. The published figures are $23 / $63 / $159 — 20% off and
        // then rounded **down** to the dollar, so the discount is never smaller
        // than advertised.
        for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE] {
            let exact = tier
                .monthly_cents
                .saturating_mul(80)
                .checked_div(100)
                .unwrap_or_default();
            assert!(
                tier.annual_monthly_cents <= exact,
                "{} annual rate is a smaller discount than the advertised 20%",
                tier.key
            );
            assert!(
                exact - tier.annual_monthly_cents < 100,
                "{} annual rate is more than a dollar off the 20% figure, which \
                 is rounding turning into a different price",
                tier.key
            );
            assert_eq!(
                tier.annual_monthly_cents.checked_rem(100),
                Some(0),
                "{} annual rate is not a whole number of dollars",
                tier.key
            );
        }
    }

    #[test]
    fn overage_never_costs_more_than_the_next_tier_up() {
        // research-pricing.md §2.3: the overage rate is set at or just under
        // the next tier's marginal rate, so a spike is never an arbitrage in
        // either direction.
        let starter_to_growth = marginal_cents_per_thousand(Tier::STARTER, Tier::GROWTH);
        assert!(
            i64::from(Tier::STARTER.overage_email_per_k_cents.unwrap_or_default())
                <= starter_to_growth,
            "Starter overage ({:?}) exceeds the cost of simply upgrading ({starter_to_growth})",
            Tier::STARTER.overage_email_per_k_cents
        );
        let growth_to_scale = marginal_cents_per_thousand(Tier::GROWTH, Tier::SCALE);
        assert!(
            i64::from(Tier::GROWTH.overage_email_per_k_cents.unwrap_or_default())
                <= growth_to_scale,
            "Growth overage exceeds the cost of upgrading ({growth_to_scale})"
        );
    }

    /// Cents per extra thousand emails bought by moving up a tier.
    fn marginal_cents_per_thousand(lower: Tier, upper: Tier) -> i64 {
        let extra_cents = i64::from(upper.monthly_cents - lower.monthly_cents);
        let extra_emails = upper
            .emails
            .unwrap_or(0)
            .saturating_sub(lower.emails.unwrap_or(0));
        let thousands = i64::try_from(extra_emails).unwrap_or(i64::MAX).max(1);
        extra_cents
            .saturating_mul(1_000)
            .checked_div(thousands)
            .unwrap_or(i64::MAX)
    }

    #[test]
    fn no_tier_gates_a_software_capability() {
        // The features list is services only. If a key here ever reads like a
        // product feature, §3.2 of the pricing spec has been violated and the
        // open-core boundary has moved.
        let services = [
            "support_standard",
            "support_priority",
            "sla_contractual",
            "inbox_placement",
            "warmup_network",
            "dedicated_csm",
            "retention_12m",
            "retention_24m",
            "retention_unlimited",
        ];
        for tier in Tier::CLOUD
            .iter()
            .chain(std::iter::once(&Tier::SELF_HOSTED))
        {
            for feature in tier.features {
                assert!(
                    services.contains(feature),
                    "`{feature}` on `{}` is not a service; tiers differ only by capacity \
                     and by things we operate",
                    tier.key
                );
            }
        }
    }

    #[test]
    fn every_metric_key_round_trips() {
        for metric in Metric::ALL {
            assert_eq!(Metric::parse(metric.as_str()), Some(*metric));
        }
    }

    #[test]
    fn warmup_traffic_is_tracked_and_never_billed() {
        assert!(!Metric::EmailsWarmup.is_metered());
        assert!(Metric::EmailsSent.is_metered());
        assert!(!Metric::SeatsActive.is_metered());
        assert!(!Metric::ApiRequests.is_metered());
    }

    #[test]
    fn levels_and_events_are_distinguished() {
        assert!(Metric::ContactsStored.is_level());
        assert!(Metric::MailboxesConnected.is_level());
        assert!(!Metric::EmailsSent.is_level());
        assert!(!Metric::AiCredits.is_level());
    }

    #[test]
    fn stripe_statuses_map_conservatively() {
        assert_eq!(Status::from_stripe("active"), Status::Active);
        assert_eq!(Status::from_stripe("trialing"), Status::Trialing);
        assert_eq!(
            Status::from_stripe("incomplete"),
            Status::Unpaid,
            "an unpaid subscription must not hand out capacity on credit"
        );
        assert_eq!(Status::from_stripe("something_new"), Status::Unpaid);
    }

    #[test]
    fn every_status_and_banner_round_trips_through_its_stored_value() {
        for status in [
            Status::Trialing,
            Status::Active,
            Status::PastDue,
            Status::Unpaid,
            Status::Canceled,
            Status::Paused,
            Status::SelfHosted,
        ] {
            assert_eq!(Status::parse(status.as_str()), Some(status));
        }
        for banner in [
            Banner::PaymentFailed,
            Banner::TrialEnding,
            Banner::OverLimit,
            Banner::ReadOnly,
            Banner::DisputeSuspended,
        ] {
            assert_eq!(Banner::parse(banner.as_str()), Some(banner));
        }
    }

    #[test]
    fn the_hard_stop_is_120_percent_and_saturates() {
        assert_eq!(hard_stop_at(1_000), 1_200);
        assert_eq!(hard_stop_at(0), 0);
        assert_eq!(
            hard_stop_at(u64::MAX),
            u64::MAX.checked_div(100).unwrap_or_default(),
            "a wrapped ceiling would be a quota that silently became zero"
        );
    }

    #[test]
    fn tiers_are_ranked_so_upgrade_direction_is_decidable() {
        let mut previous = -1_i16;
        for tier in Tier::CLOUD {
            assert!(
                tier.rank > previous,
                "`{}` does not outrank the tier below it",
                tier.key
            );
            previous = tier.rank;
        }
    }
}
