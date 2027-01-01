//! Plans and their limits. Unlimited and inert when billing is disabled.
//!
//! A self-hosted install runs one boolean check that returns [`Resolved::self_hosted`] before any
//! table is read. The rest of this module is reached only with `TP_BILLING_ENABLED=true`.
//!
//! Everything at the top level is pure: the row and the instant are arguments, so each rule can be
//! tested without a database. [`enforce`] is the one part that reads a table. It takes the caller's
//! connection, so a guard and the write it guards commit or roll back together.
//!
//! No plan withholds a function of the product. Plans differ by numbers only.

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
}

impl std::fmt::Display for Metric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Subscription status
// ═══════════════════════════════════════════════════════════════════════════

/// The state of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Status {
    /// A trial that an operator gave in Stripe. It has the limits of the plan.
    Trialing,
    /// Paid and current.
    Active,
    /// A payment failed. Inside the grace period only the banner changes.
    PastDue,
    /// Stripe gave up on the payment.
    Unpaid,
    /// Ended.
    Canceled,
    /// Stopped by a card dispute.
    Paused,
    /// Billing is switched off, or the operator lifted the limits of this workspace.
    SelfHosted,
    /// The workspace never had a plan. This state is never stored.
    None,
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
            Self::None => "none",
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
}

/// What the app shows about the plan. It never changes what the server permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Banner {
    /// A charge failed and the grace period runs.
    PaymentFailed,
    /// The plan ended, so the workspace can be read and exported but not changed.
    ReadOnly,
    /// A card dispute stopped the workspace.
    DisputeSuspended,
}

impl Banner {
    /// The stored value, matching `entitlement.banner`'s check constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PaymentFailed => "payment_failed",
            Self::ReadOnly => "read_only",
            Self::DisputeSuspended => "dispute_suspended",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "payment_failed" => Some(Self::PaymentFailed),
            "read_only" => Some(Self::ReadOnly),
            "dispute_suspended" => Some(Self::DisputeSuspended),
            _ => None,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// The plans
// ═══════════════════════════════════════════════════════════════════════════

/// One plan that a hosted instance sells.
///
/// The pricing page shows the same numbers from `web/src/data/plans.json`, and a test keeps the two
/// equal. Mailboxes, members and warmup have no limit on any plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tier {
    /// The `plan.key`.
    pub key: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Higher is larger.
    pub rank: i16,
    /// Price of one month, in US cents.
    pub monthly_cents: i32,
    /// Emails a month, for all the workspaces of the plan together.
    pub emails: Option<u64>,
    /// Stored contacts, in each workspace.
    pub contacts: Option<u64>,
    /// Workspaces that the plan covers.
    pub workspaces: Option<u32>,
}

impl Tier {
    /// What an instance without billing runs on, and a workspace that the operator exempts.
    pub const SELF_HOSTED: Self = Self {
        key: "self_hosted",
        name: "Self-hosted",
        rank: 0,
        monthly_cents: 0,
        emails: None,
        contacts: None,
        workspaces: None,
    };

    /// For one person or one team.
    pub const STARTER: Self = Self {
        key: "starter",
        name: "Starter",
        rank: 1,
        monthly_cents: 4_500,
        emails: Some(10_000),
        contacts: Some(3_000),
        workspaces: Some(1),
    };

    /// For a team that sends each day.
    pub const GROWTH: Self = Self {
        key: "growth",
        name: "Growth",
        rank: 2,
        monthly_cents: 9_900,
        emails: Some(100_000),
        contacts: Some(30_000),
        workspaces: Some(5),
    };

    /// For an agency.
    pub const SCALE: Self = Self {
        key: "scale",
        name: "Scale",
        rank: 3,
        monthly_cents: 32_900,
        emails: Some(500_000),
        contacts: Some(100_000),
        workspaces: Some(50),
    };

    /// The plans on sale, smallest first.
    pub const CLOUD: &'static [Self] = &[Self::STARTER, Self::GROWTH, Self::SCALE];

    /// A plan by key, or `None` for a key that this build does not know.
    #[must_use]
    pub fn by_key(key: &str) -> Option<Self> {
        if key == Self::SELF_HOSTED.key {
            return Some(Self::SELF_HOSTED);
        }
        Self::for_sale(key)
    }

    /// A plan that a customer can buy.
    #[must_use]
    pub fn for_sale(key: &str) -> Option<Self> {
        Self::CLOUD.iter().copied().find(|tier| tier.key == key)
    }

    /// The Stripe `lookup_key` of its monthly price.
    #[must_use]
    pub fn lookup_key(&self) -> String {
        format!("{}_monthly_usd", self.key)
    }

    /// Its numbers as [`Entitlements`].
    #[must_use]
    pub const fn entitlements(&self) -> Entitlements {
        Entitlements {
            monthly_sends: self.emails,
            stored_leads: self.contacts,
            mailboxes: None,
            members: None,
            sub_workspaces: self.workspaces,
            monthly_provider_calls: None,
        }
    }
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
    /// Whether writes that affect sending are refused.
    pub read_only: bool,
    /// What to show in-app.
    pub banner: Option<Banner>,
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
            read_only: false,
            banner: None,
            grace_until: None,
            billing_enabled: false,
        }
    }

    /// A workspace that has no plan yet: everything can be read and nothing can be sent.
    #[must_use]
    pub fn without_plan() -> Self {
        Self {
            plan_key: Status::None.as_str().to_owned(),
            status: Status::None,
            limits: Entitlements {
                monthly_sends: Some(0),
                stored_leads: Some(0),
                sub_workspaces: Some(0),
                ..Entitlements::unlimited()
            },
            features: Vec::new(),
            read_only: true,
            banner: None,
            grace_until: None,
            billing_enabled: true,
        }
    }

    /// Resolve a plan and its state into a decision, at an instant.
    ///
    /// A failed payment changes nothing but the banner until the grace period ends. After that, and
    /// for a plan that ended, the workspace is read-only: campaigns wait, the inbox and the exports
    /// keep working, and nothing is deleted.
    #[must_use]
    pub fn from_tier(
        tier: Tier,
        status: Status,
        now: DateTime<Utc>,
        grace_until: Option<DateTime<Utc>>,
    ) -> Self {
        let (read_only, banner) = match status {
            Status::SelfHosted => return Self::self_hosted(),
            Status::None => return Self::without_plan(),
            Status::Active | Status::Trialing => (false, None),
            Status::PastDue if grace_until.is_some_and(|until| now < until) => {
                (false, Some(Banner::PaymentFailed))
            }
            Status::Paused => (true, Some(Banner::DisputeSuspended)),
            Status::PastDue | Status::Unpaid | Status::Canceled => (true, Some(Banner::ReadOnly)),
        };

        Self {
            plan_key: tier.key.to_owned(),
            status,
            limits: tier.entitlements(),
            features: Vec::new(),
            read_only,
            banner,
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
    #[must_use]
    pub fn check_sends(&self, used: u64, adding: u64) -> Allowance {
        if !self.billing_enabled {
            return Allowance::Allowed;
        }
        let limit = if self.read_only {
            Some(0)
        } else {
            self.limits.monthly_sends
        };
        Entitlements::check(limit, used, adding)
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
    /// No plan limits seats. An operator can, in the `entitlement` row of a workspace.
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

/// The guards. They take the connection of the caller, so that a guard and the write it guards see
/// the same data and commit together.
///
/// The first branch of each one is `if !enabled`. A self-hosted install pays one comparison for a
/// guarded write and reads nothing.
pub mod enforce {
    use chrono::{DateTime, Utc};
    use sqlx::PgConnection;
    use tp_db::repo::billing as repo;
    use tp_domain::ids::WorkspaceId;

    use super::{Metric, Resolved};
    use crate::services::billing::{BillingError, BillingService};

    /// The limits that cover a workspace. One without a plan can send nothing.
    pub async fn resolve(
        conn: &mut PgConnection,
        enabled: bool,
        workspace: WorkspaceId,
        now: DateTime<Utc>,
    ) -> Result<Resolved, BillingError> {
        if !enabled {
            return Ok(Resolved::self_hosted());
        }
        Ok(repo::get_entitlement(conn, workspace)
            .await?
            .map_or_else(Resolved::without_plan, |row| {
                BillingService::resolve_row(&row, now)
            }))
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

    /// Refuse unless `adding` more emails fit in the period.
    ///
    /// The reads happen for each claimed send and not for a batch, because a plan can run out in
    /// the middle of one.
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
        let payer = repo::plan_workspace(conn, workspace).await?;
        let subscription = repo::get_subscription(conn, payer).await?;
        let (period_start, _) = BillingService::period_for(subscription.as_ref(), now);
        let used = repo::plan_emails(conn, payer, period_start).await?;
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

    /// Refuse unless `adding` more seats fit, where an operator set a limit.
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
    fn every_metric_key_round_trips() {
        for metric in Metric::ALL {
            assert_eq!(Metric::parse(metric.as_str()), Some(*metric));
        }
    }

    #[test]
    fn levels_and_events_are_distinguished() {
        assert!(Metric::ContactsStored.is_level());
        assert!(Metric::MailboxesConnected.is_level());
        assert!(!Metric::EmailsSent.is_level());
        assert!(!Metric::AiCredits.is_level());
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
            Banner::ReadOnly,
            Banner::DisputeSuspended,
        ] {
            assert_eq!(Banner::parse(banner.as_str()), Some(banner));
        }
    }

    #[test]
    fn the_pricing_page_shows_the_plans_that_the_server_sells() {
        let page: serde_json::Value =
            serde_json::from_str(include_str!("../../../../web/src/data/plans.json"))
                .unwrap_or_default();
        let sold: Vec<serde_json::Value> = Tier::CLOUD
            .iter()
            .map(|plan| {
                serde_json::json!({
                    "key": plan.key, "name": plan.name, "monthlyCents": plan.monthly_cents,
                    "emails": plan.emails, "contacts": plan.contacts,
                    "workspaces": plan.workspaces,
                })
            })
            .collect();
        assert_eq!(page, serde_json::Value::Array(sold));
    }

    #[test]
    fn a_larger_plan_costs_more_gives_more_and_costs_less_for_each_email() {
        for pair in Tier::CLOUD.windows(2) {
            let [small, large] = pair else { continue };
            assert!(large.rank > small.rank && large.monthly_cents > small.monthly_cents);
            assert!(large.emails > small.emails && large.contacts > small.contacts);
            assert!(large.workspaces > small.workspaces);
            let per_email = |plan: &Tier| {
                f64::from(plan.monthly_cents)
                    / f64::from(u32::try_from(plan.emails.unwrap_or(1)).unwrap_or(1))
            };
            assert!(per_email(large) < per_email(small));
        }
    }

    #[test]
    fn sending_stops_at_the_limit_of_the_plan() {
        let now = at(1_800_000_000);
        let growth = Resolved::from_tier(Tier::GROWTH, Status::Active, now, None);
        assert!(growth.check_sends(99_999, 1).is_allowed());
        assert!(!growth.check_sends(100_000, 1).is_allowed());
        assert!(growth.check_contacts(29_999, 1).is_allowed());
        assert!(!growth.check_contacts(30_000, 1).is_allowed());
        assert!(growth.check_mailboxes(5_000, 1).is_allowed());
        assert!(growth.check_members(5_000, 1).is_allowed());
    }

    #[test]
    fn a_workspace_without_a_plan_can_send_and_store_nothing() {
        let none = Resolved::without_plan();
        assert!(none.billing_enabled && !none.may_write());
        assert!(!none.check_sends(0, 1).is_allowed());
        assert!(!none.check_contacts(0, 1).is_allowed());
        assert!(!none.check_workspaces(1, 1).is_allowed());
    }

    #[test]
    fn a_failed_payment_stops_changes_only_after_the_grace_period() {
        let end = at(1_800_000_000);
        let during =
            Resolved::from_tier(Tier::GROWTH, Status::PastDue, at(1_799_999_999), Some(end));
        assert!(during.may_write());
        assert_eq!(during.banner, Some(Banner::PaymentFailed));
        assert_eq!(during.limits, Tier::GROWTH.entitlements());
        let after = Resolved::from_tier(Tier::GROWTH, Status::PastDue, end, Some(end));
        assert!(!after.may_write());
        for ended in [Status::Canceled, Status::Unpaid, Status::Paused] {
            assert!(!Resolved::from_tier(Tier::SCALE, ended, end, None).may_write());
        }
    }
}
