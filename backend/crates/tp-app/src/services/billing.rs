//! Plans, limits and usage of a hosted instance.
//!
//! # A self-hosted install runs none of this
//!
//! `TP_BILLING_ENABLED=false` is the default. No HTTP client is made, no table is read, and every
//! limit is absent. Each public function returns on [`BillingService::enabled`] first. The `billing`
//! cargo feature is the second switch: without it no Stripe code is in the binary.
//!
//! # Who pays
//!
//! One workspace holds the subscription and covers the workspaces that its owner adds
//! (`workspace.plan_workspace_id`). The limits of the payer apply in each of them, and their emails
//! count together.
//!
//! # Stripe is asked, not believed
//!
//! A webhook only says that something changed. [`BillingService::sync`] then reads the subscription
//! from Stripe and stores what it finds, so events that come twice, late or in the wrong order end
//! in the same state. The return from a checkout and a daily tick call the same function.

use std::sync::OnceLock;

use chrono::{DateTime, Datelike as _, Months, NaiveDate, TimeZone as _, Utc};
use tp_db::repo::billing as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;
use crate::entitlement::{Allowance, Banner, Entitlements, Metric, Resolved, Status, enforce};

#[cfg(feature = "billing")]
mod cards;
#[cfg(not(feature = "billing"))]
#[path = "billing/no_cards.rs"]
mod cards;
#[cfg(feature = "billing")]
pub mod prepaid;
#[cfg(feature = "billing")]
pub mod signature;
#[cfg(feature = "billing")]
pub mod stripe;
#[cfg(feature = "billing")]
pub mod turmite;

/// Why a billing request was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BillingError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),

    /// Billing is switched off on this instance.
    #[error("billing is not enabled on this instance (TP_BILLING_ENABLED=false)")]
    Disabled,

    /// Billing is on and a part of its setup is missing.
    #[error("{setting} is not configured")]
    Unconfigured {
        /// What is missing.
        setting: &'static str,
    },

    /// The plan has no room left. Both numbers are in the text, so that a customer can decide.
    #[error("{}", quota_text(*.metric, *.current, *.limit))]
    QuotaExceeded {
        /// Which counter.
        metric: Metric,
        /// What is in use.
        current: u64,
        /// The limit.
        limit: u64,
    },

    /// The workspace has no plan, or its plan ended.
    #[error(
        "This workspace needs an active plan. Choose one under Billing. You can still read and export everything."
    )]
    ReadOnly,

    /// The plan cannot change like this now.
    #[error("{0}")]
    NotPossible(&'static str),

    /// A plan key that is not on sale.
    #[error("`{0}` is not a plan")]
    UnknownPlan(String),

    /// Stripe has no price that sells this plan for its published amount.
    #[error("the Stripe price `{lookup_key}` cannot be sold: {detail}")]
    PriceUnresolvable {
        /// The key that was looked up.
        lookup_key: String,
        /// What is wrong with it.
        detail: String,
    },

    /// The signature of a webhook is missing, old or wrong.
    #[error("the signature did not verify: {0}")]
    SignatureInvalid(&'static str),

    /// An answer or a webhook has a shape that this build does not know.
    #[error("the payment service sent something unusable: {0}")]
    PayloadInvalid(&'static str),

    /// Stripe answered, and said no.
    #[error("Stripe returned {status}: {message}")]
    Stripe {
        /// The HTTP status.
        status: u16,
        /// Stripe's own words. For the log, never for a customer.
        message: String,
    },

    /// The crypto payment server answered, and said no.
    #[error("the crypto payment server returned {status}: {message}")]
    Turmite {
        /// The HTTP status.
        status: u16,
        /// Its own words. They can name its settings: for the log, never for a customer.
        message: String,
    },

    /// A payment service could not be reached.
    #[error("could not reach the payment service: {0}")]
    Transport(String),
}

fn quota_text(metric: Metric, current: u64, limit: u64) -> String {
    let what = match metric {
        Metric::EmailsSent => "emails for this billing period",
        Metric::ContactsStored => "contacts in this workspace",
        Metric::WorkspacesActive => "workspaces",
        Metric::MailboxesConnected => "mailboxes",
        Metric::SeatsActive => "members",
        _ => "units",
    };
    format!(
        "The plan allows {limit} {what}, and {current} are in use. Choose a larger plan under Billing."
    )
}

impl BillingError {
    /// Build a quota refusal from an [`Allowance`].
    #[must_use]
    pub fn from_allowance(metric: Metric, allowance: Allowance) -> Option<Self> {
        match allowance {
            Allowance::Allowed => None,
            Allowance::Exceeded { current, limit } => Some(Self::QuotaExceeded {
                metric,
                current,
                limit,
            }),
        }
    }
}

/// Who starts a checkout. Stripe sends the receipts to this address.
#[derive(Debug, Clone, Default)]
pub struct Buyer {
    /// The address of the signed-in person. An API key has none.
    pub email: Option<String>,
}

/// The plan of a workspace, for the billing page.
#[derive(Debug, Clone)]
pub struct PlanState {
    /// The limits and the state.
    pub resolved: Resolved,
    /// The subscription behind them.
    pub subscription: Option<repo::SubscriptionRow>,
    /// Whether another workspace pays.
    pub covered: bool,
}

/// How much of one limit is in use. A `limit` of `None` is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meter {
    /// In use.
    pub used: u64,
    /// The limit.
    pub limit: Option<u64>,
}

/// What the plan has used in its current period.
#[derive(Debug, Clone)]
pub struct Usage {
    /// Start of the period.
    pub period_start: DateTime<Utc>,
    /// End of the period, when the emails start again at zero.
    pub period_end: DateTime<Utc>,
    /// Emails, over all the workspaces of the plan.
    pub emails: Meter,
    /// Contacts stored in this workspace.
    pub contacts: Meter,
    /// Workspaces that the plan covers.
    pub workspaces: Meter,
}

/// How many `usage_bucket` shards this process writes to: one, chosen once.
///
/// The shards keep the workers of an instance off one row. A process that used all of them would
/// write sixteen rows in place of one.
fn process_shard() -> i16 {
    static SHARD: OnceLock<i16> = OnceLock::new();
    *SHARD.get_or_init(|| {
        use rand::Rng as _;
        rand::rng().random_range(0..repo::USAGE_SHARDS)
    })
}

/// Plans, limits and usage of one instance.
#[derive(Debug, Clone)]
pub struct BillingService {
    ctx: AppCtx,
}

impl BillingService {
    /// Bind the service to a context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Is billing switched on **and** compiled in?
    #[must_use]
    pub fn enabled(&self) -> bool {
        cfg!(feature = "billing") && self.ctx.billing_enabled()
    }

    /// Whether this instance takes crypto as well as cards.
    #[must_use]
    pub fn takes_crypto(&self) -> bool {
        self.enabled() && self.ctx.config().billing.turmite.is_some()
    }

    /// The limits that cover a workspace.
    pub async fn entitlements(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Resolved, BillingError> {
        if !self.enabled() {
            return Ok(Resolved::self_hosted());
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        enforce::resolve(&mut conn, true, workspace, self.ctx.now()).await
    }

    /// Refuse a change in a workspace whose plan is missing or ended.
    pub async fn require_plan(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<(), BillingError> {
        if self.entitlements(scope, workspace).await?.may_write() {
            Ok(())
        } else {
            Err(BillingError::ReadOnly)
        }
    }

    /// Turn a stored row into a decision, at an instant.
    ///
    /// The clock is read here and not when the row was written. A grace period and a plan that was
    /// paid in advance both end without a message from anyone.
    #[must_use]
    pub fn resolve_row(row: &repo::EntitlementRow, now: DateTime<Utc>) -> Resolved {
        let status = Status::parse(&row.status).unwrap_or(Status::Active);
        let count = |value: Option<i64>| value.and_then(|v| u64::try_from(v).ok());
        let small = |value: Option<i32>| value.and_then(|v| u32::try_from(v).ok());
        let mut resolved = Resolved {
            plan_key: row.plan_key.clone(),
            status,
            limits: Entitlements {
                monthly_sends: count(row.emails_limit),
                stored_leads: count(row.contacts_limit),
                mailboxes: small(row.mailboxes_limit),
                members: small(row.seats_limit),
                sub_workspaces: small(row.workspaces_limit),
                monthly_provider_calls: None,
            },
            features: row.features.clone(),
            read_only: row.read_only,
            banner: row.banner.as_deref().and_then(Banner::parse),
            grace_until: row.grace_until,
            billing_enabled: true,
        };

        if matches!(status, Status::PastDue) {
            let in_grace = row.grace_until.is_some_and(|until| now < until);
            resolved.read_only = !in_grace;
            resolved.banner = Some(if in_grace {
                Banner::PaymentFailed
            } else {
                Banner::ReadOnly
            });
        }
        if row.ends_at.is_some_and(|end| now >= end) {
            resolved.status = Status::Canceled;
            resolved.read_only = true;
            resolved.banner = Some(Banner::ReadOnly);
        }
        resolved
    }

    /// The limits that a subscription gives.
    #[cfg(feature = "billing")]
    fn entitlement_of(
        subscription: &repo::SubscriptionRow,
        now: DateTime<Utc>,
    ) -> repo::EntitlementRow {
        // An unknown plan key cannot be stored: the column refers to `plan`. Should a later build
        // sell a plan that this one does not know, its customers must not lose their workspace.
        let tier = crate::entitlement::Tier::by_key(&subscription.plan_key)
            .unwrap_or(crate::entitlement::Tier::SELF_HOSTED);
        let status = if subscription.suspended_at.is_some() {
            Status::Paused
        } else {
            Status::parse(&subscription.status).unwrap_or(Status::Active)
        };
        let resolved = Resolved::from_tier(tier, status, now, subscription.grace_until);
        let wide = |value: Option<u64>| value.and_then(|v| i64::try_from(v).ok());
        repo::EntitlementRow {
            workspace_id: subscription.workspace_id,
            plan_key: subscription.plan_key.clone(),
            status: resolved.status.as_str().to_owned(),
            emails_limit: wide(resolved.limits.monthly_sends),
            contacts_limit: wide(resolved.limits.stored_leads),
            workspaces_limit: resolved
                .limits
                .sub_workspaces
                .and_then(|v| i32::try_from(v).ok()),
            mailboxes_limit: None,
            seats_limit: None,
            features: resolved.features,
            read_only: resolved.read_only,
            banner: resolved.banner.map(|banner| banner.as_str().to_owned()),
            ends_at: subscription
                .current_period_end
                .filter(|_| subscription.provider == "prepaid"),
            grace_until: subscription.grace_until,
            source: "stripe".to_owned(),
            override_note: None,
            resolved_at: now,
        }
    }

    /// The plan of a workspace and the subscription behind it.
    pub async fn state(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<PlanState, BillingError> {
        if !self.enabled() {
            return Ok(PlanState {
                resolved: Resolved::self_hosted(),
                subscription: None,
                covered: false,
            });
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(PlanState {
            resolved: enforce::resolve(&mut conn, true, workspace, self.ctx.now()).await?,
            subscription: repo::covering_subscription(&mut conn, workspace).await?,
            covered: repo::plan_workspace(&mut conn, workspace).await? != workspace,
        })
    }

    // ───────────────────────────────────────────────────────────────────────
    // Usage
    // ───────────────────────────────────────────────────────────────────────

    /// The period in which the emails of a plan are counted.
    ///
    /// It is the period of the subscription, or a month of the time that was bought in advance. When
    /// a period has ended and the news of the next one is late, the next month has started all the
    /// same. Without a subscription it is the calendar month.
    #[must_use]
    pub fn period_for(
        subscription: Option<&repo::SubscriptionRow>,
        now: DateTime<Utc>,
    ) -> (DateTime<Utc>, DateTime<Utc>) {
        let Some((sub, (start, end))) = subscription
            .and_then(|sub| Some((sub, sub.current_period_start.zip(sub.current_period_end)?)))
            .filter(|(_, (start, end))| end > start)
        else {
            return calendar_month(now);
        };
        if sub.provider == "prepaid" {
            return month_from(start, now);
        }
        if now < end {
            return (start, end);
        }
        month_from(end, now)
    }

    /// Record `count` events against a metric.
    ///
    /// The counters are a function of the product, so they are written with billing off too. With
    /// billing on, a sent email also counts against the plan.
    pub async fn record(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        metric: Metric,
        count: i64,
    ) -> Result<(), BillingError> {
        if count <= 0 {
            return Ok(());
        }
        let now = self.ctx.now();
        let (month, month_end) = calendar_month(now);
        let on_plan = self.enabled() && matches!(metric, Metric::EmailsSent);
        let shard = process_shard();

        scoped_transaction(self.ctx.pool(), scope, |conn| {
            Box::pin(async move {
                repo::record_usage(
                    conn,
                    workspace,
                    metric.as_str(),
                    now,
                    shard,
                    count,
                    month,
                    month_end,
                )
                .await?;
                if on_plan {
                    let payer = repo::plan_workspace(conn, workspace).await?;
                    let subscription = repo::get_subscription(conn, payer).await?;
                    let (period, _) = Self::period_for(subscription.as_ref(), now);
                    repo::add_plan_emails(conn, payer, period, count).await?;
                }
                Ok(())
            })
        })
        .await?;

        metrics::counter!("outhey_usage_recorded_total", "metric" => metric.as_str())
            .increment(count.try_into().unwrap_or(u64::MAX));
        Ok(())
    }

    /// Sample a level, such as the stored contacts. The day keeps its highest value.
    pub async fn record_level(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        metric: Metric,
        value: i64,
    ) -> Result<(), BillingError> {
        let now = self.ctx.now();
        let day = now.date_naive();
        scoped_transaction(self.ctx.pool(), scope, |conn| {
            Box::pin(async move {
                repo::sample_level(conn, workspace, metric.as_str(), day, value, now).await
            })
        })
        .await?;
        Ok(())
    }

    /// What the plan used in its current period, and what it allows.
    pub async fn usage(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Usage, BillingError> {
        let now = self.ctx.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let contacts = tp_db::repo::lead::count_live(&mut conn, workspace).await?;
        let meter = |used: i64, limit| Meter {
            used: u64::try_from(used).unwrap_or(0),
            limit,
        };

        if !self.enabled() {
            let (period_start, period_end) = calendar_month(now);
            let emails = repo::usage_total(
                &mut conn,
                workspace,
                Metric::EmailsSent.as_str(),
                period_start,
            )
            .await?;
            return Ok(Usage {
                period_start,
                period_end,
                emails: meter(emails, None),
                contacts: meter(contacts, None),
                workspaces: meter(1, None),
            });
        }

        let limits = enforce::resolve(&mut conn, true, workspace, now)
            .await?
            .limits;
        let payer = repo::plan_workspace(&mut conn, workspace).await?;
        let subscription = repo::get_subscription(&mut conn, payer).await?;
        let (period_start, period_end) = Self::period_for(subscription.as_ref(), now);
        let emails = repo::plan_emails(&mut conn, payer, period_start).await?;
        drop(conn);

        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        let workspaces = repo::covered_workspaces(&mut conn, payer).await?;
        Ok(Usage {
            period_start,
            period_end,
            emails: meter(emails, limits.monthly_sends),
            contacts: meter(contacts, limits.stored_leads),
            workspaces: meter(workspaces, limits.sub_workspaces.map(u64::from)),
        })
    }

    // ───────────────────────────────────────────────────────────────────────
    // Payments
    // ───────────────────────────────────────────────────────────────────────

    /// The payments of a workspace, newest first. They come from the local copy.
    pub async fn invoices(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        limit: i64,
    ) -> Result<Vec<repo::InvoiceSnapshotRow>, BillingError> {
        if !self.enabled() {
            return Ok(Vec::new());
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::list_invoices(&mut conn, workspace, limit.clamp(1, 200)).await?)
    }

    /// The subscription of one workspace, read as the system.
    #[cfg(feature = "billing")]
    async fn subscription_for(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Option<repo::SubscriptionRow>, BillingError> {
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::get_subscription(&mut conn, workspace).await?)
    }
}

/// The calendar month that contains `now`, as `[start, end)`.
#[must_use]
pub fn calendar_month(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = NaiveDate::from_ymd_opt(now.year(), now.month(), 1)
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .and_then(|naive| Utc.from_local_datetime(&naive).single())
        .unwrap_or(now);
    (start, later(start, 1))
}

/// The month that contains `now`, when months start at `anchor`.
fn month_from(anchor: DateTime<Utc>, now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let years = now.year().saturating_sub(anchor.year());
    let months = i64::from(years)
        .saturating_mul(12)
        .saturating_add(i64::from(now.month()))
        .saturating_sub(i64::from(anchor.month()));
    let mut whole = u32::try_from(months).unwrap_or(0);
    if later(anchor, whole) > now {
        whole = whole.saturating_sub(1);
    }
    (later(anchor, whole), later(anchor, whole.saturating_add(1)))
}

/// `months` after an instant. The last day of a short month stands in for a day it does not have.
fn later(from: DateTime<Utc>, months: u32) -> DateTime<Utc> {
    from.checked_add_months(Months::new(months)).unwrap_or(from)
}

/// The job that applies a stored Stripe event.
pub const STRIPE_EVENT_JOB: &str = "billing.stripe_event";

/// The start of each dedupe key of [`STRIPE_EVENT_JOB`]. The webhook and the sweep that revives a
/// lost job must use the same one.
pub const STRIPE_EVENT_DEDUPE_PREFIX: &str = "stripe_event:";

/// The dedupe key of one event's job.
#[must_use]
pub fn stripe_event_dedupe_key(event_id: &str) -> String {
    format!("{STRIPE_EVENT_DEDUPE_PREFIX}{event_id}")
}

/// What taking in a webhook did. Both are a `200`: another answer earns more repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    /// The first delivery. A job will apply it.
    Accepted,
    /// A repeat.
    Duplicate,
}

#[cfg(all(test, feature = "billing"))]
#[expect(
    clippy::expect_used,
    reason = "a unit test that cannot panic cannot fail"
)]
mod tests {
    use super::*;
    use crate::entitlement::Tier;

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().expect("an instant")
    }

    fn subscription(start: &str, end: &str) -> repo::SubscriptionRow {
        repo::SubscriptionRow {
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::nil()),
            provider: "stripe".to_owned(),
            plan_key: "growth".to_owned(),
            status: "active".to_owned(),
            stripe_customer_id: None,
            stripe_subscription_id: None,
            currency: None,
            current_period_start: Some(at(start)),
            current_period_end: Some(at(end)),
            cancel_at_period_end: false,
            grace_until: None,
            next_plan_key: None,
            suspended_at: None,
            synced_at: None,
            created_at: at(start),
            updated_at: at(start),
        }
    }

    #[test]
    fn a_calendar_month_wraps_the_year() {
        assert_eq!(
            calendar_month(at("2026-12-31T23:59:59Z")),
            (at("2026-12-01T00:00:00Z"), at("2027-01-01T00:00:00Z"))
        );
    }

    #[test]
    fn the_period_is_the_one_of_the_subscription() {
        let sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        assert_eq!(
            BillingService::period_for(Some(&sub), at("2027-01-31T00:00:00Z")),
            (at("2027-01-10T08:00:00Z"), at("2027-02-10T08:00:00Z"))
        );
        assert_eq!(
            BillingService::period_for(None, at("2027-01-31T00:00:00Z")).0,
            at("2027-01-01T00:00:00Z")
        );
    }

    #[test]
    fn a_late_renewal_does_not_stop_the_next_period() {
        let sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        assert_eq!(
            BillingService::period_for(Some(&sub), at("2027-02-10T08:00:00Z")),
            (at("2027-02-10T08:00:00Z"), at("2027-03-10T08:00:00Z"))
        );
        assert_eq!(
            BillingService::period_for(Some(&sub), at("2027-04-09T00:00:00Z")),
            (at("2027-03-10T08:00:00Z"), at("2027-04-10T08:00:00Z"))
        );
    }

    #[test]
    fn a_year_paid_in_advance_still_counts_emails_by_the_month() {
        let mut sub = subscription("2027-01-10T08:00:00Z", "2028-01-10T08:00:00Z");
        "prepaid".clone_into(&mut sub.provider);
        assert_eq!(
            BillingService::period_for(Some(&sub), at("2027-03-15T00:00:00Z")),
            (at("2027-03-10T08:00:00Z"), at("2027-04-10T08:00:00Z"))
        );
    }

    #[test]
    fn months_from_the_last_day_do_not_drift() {
        let anchor = at("2027-01-31T00:00:00Z");
        assert_eq!(
            month_from(anchor, at("2027-03-15T00:00:00Z")),
            (at("2027-02-28T00:00:00Z"), at("2027-03-31T00:00:00Z"))
        );
    }

    #[test]
    fn a_subscription_gives_the_numbers_of_its_plan() {
        let now = at("2027-01-15T00:00:00Z");
        let sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        let row = BillingService::entitlement_of(&sub, now);
        let resolved = BillingService::resolve_row(&row, now);
        assert_eq!(resolved.limits, Tier::GROWTH.entitlements());
        assert!(resolved.may_write());
    }

    #[test]
    fn a_dispute_stops_an_active_plan() {
        let now = at("2027-01-15T00:00:00Z");
        let mut sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        sub.suspended_at = Some(now);
        let resolved = BillingService::resolve_row(&BillingService::entitlement_of(&sub, now), now);
        assert!(!resolved.may_write());
        assert_eq!(resolved.banner, Some(Banner::DisputeSuspended));
    }

    #[test]
    fn a_grace_period_ends_without_a_message() {
        let now = at("2027-01-15T00:00:00Z");
        let mut sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        "past_due".clone_into(&mut sub.status);
        sub.grace_until = Some(at("2027-01-20T00:00:00Z"));
        let row = BillingService::entitlement_of(&sub, now);
        let during = BillingService::resolve_row(&row, now);
        assert!(during.may_write());
        assert_eq!(during.banner, Some(Banner::PaymentFailed));
        let after = BillingService::resolve_row(&row, at("2027-01-20T00:00:00Z"));
        assert!(!after.may_write());
        assert_eq!(after.banner, Some(Banner::ReadOnly));
    }

    #[test]
    fn a_plan_paid_in_advance_ends_at_its_moment() {
        let now = at("2027-01-15T00:00:00Z");
        let mut sub = subscription("2027-01-10T08:00:00Z", "2027-02-10T08:00:00Z");
        "prepaid".clone_into(&mut sub.provider);
        let row = BillingService::entitlement_of(&sub, now);
        assert!(BillingService::resolve_row(&row, now).may_write());
        let after = BillingService::resolve_row(&row, at("2027-02-10T08:00:00Z"));
        assert!(!after.may_write());
        assert_eq!(after.status, Status::Canceled);
    }

    #[test]
    fn a_refusal_names_both_numbers() {
        let text = BillingError::QuotaExceeded {
            metric: Metric::ContactsStored,
            current: 2_990,
            limit: 3_000,
        }
        .to_string();
        assert!(text.contains("2990") && text.contains("3000"), "{text}");
    }
}
