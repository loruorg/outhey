//! Subscriptions, entitlements, metering and credits.
//!
//! # The binding constraint, stated first because everything else bends to it
//!
//! **A self-hosted install must be fully functional with billing disabled.**
//! `TP_BILLING_ENABLED=false` is the default and it means *no Stripe code runs
//! at all*: no HTTP client is constructed, no plan is looked up, no entitlement
//! table is read, and nothing phones home. Every public entry point on
//! [`BillingService`] begins with the same branch —
//!
//! ```ignore
//! if !self.enabled() { return Ok(Resolved::self_hosted()); }
//! ```
//!
//! — and that branch is first, not somewhere in the middle, so the cost of this
//! entire subsystem to a self-hoster is one boolean check. There is no licence
//! key, no phone-home, no degraded mode, and no entitlement check that fails
//! closed. [`crate::entitlement::Entitlements::unlimited`] is the answer.
//!
//! # Two axes, kept apart
//!
//! `TP_BILLING_ENABLED` is *runtime* and the `billing` cargo feature is
//! *compile time*. Both must be on before a byte reaches Stripe. Without the
//! feature the [`stripe`] module does not exist and no Stripe URL is linked into
//! the binary; with the feature but the flag off, the client is never
//! constructed. [`stripe_clients_constructed`] exists so a test can *prove* the
//! second half rather than assert it in prose.
//!
//! # Resolution, verbatim from research-pricing.md §4.8
//!
//! 1. Billing off → unlimited. **First branch.**
//! 2. No subscription row → Free limits.
//! 3. `active` / `trialing` → apply the limits.
//! 4. `past_due` inside grace → the limits are unchanged; only a banner
//!    appears. A live campaign is never interrupted for an expired card.
//! 5. `past_due` past grace, or `unpaid` / `canceled` → read-only. Campaigns
//!    pause, the inbox stays readable, **exports keep working**, nothing is
//!    deleted.
//! 6. `synced_at` older than 24 hours → enqueue a reconcile; never block.
//!
//! Enforcement reads **one indexed single-row read** and nothing else. No
//! request path calls Stripe, and no send waits on a network round trip.
//!
//! # Metering
//!
//! Counters are aggregated in memory by the caller and written once per batch
//! through [`BillingService::record`], which issues the single statement in
//! `tp_db::repo::billing::record_usage`. Levels are sampled daily and billed on
//! the period peak. Nothing scans a raw event table on the read path.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Datelike as _, Duration, NaiveDate, TimeZone as _, Utc};
use tp_db::repo::billing as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;
use crate::entitlement::{Allowance, Banner, Metric, Resolved, Status, Tier};
use crate::services::billing_prices as prices;

/// What billing can refuse, and why.
///
/// Each variant maps onto exactly one RFC 9457 code at the edge. They are
/// distinct because the remedies are distinct: a quota is fixed by upgrading, a
/// read-only state by paying, an exhausted credit balance by buying a pack, and
/// a disabled instance by nothing at all — it is not a failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BillingError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),

    /// Billing is switched off on this instance. **Not an error condition** for
    /// a read — reads answer with unlimited — but the honest answer to a
    /// mutating billing request, which becomes `501 billing_disabled`.
    #[error("billing is not enabled on this instance (TP_BILLING_ENABLED=false)")]
    Disabled,

    /// The instance is billing-enabled but Stripe is not configured.
    #[error("{setting} is not configured")]
    Unconfigured {
        /// The environment variable that is missing.
        setting: &'static str,
    },

    /// Plan capacity is exhausted. Carries both numbers so the `402` body can
    /// say what the limit is and what is in use, rather than "upgrade".
    #[error("{metric} limit reached: {current} of {limit}")]
    QuotaExceeded {
        /// Which counter.
        metric: Metric,
        /// What is in use.
        current: u64,
        /// The ceiling.
        limit: u64,
    },

    /// The subscription is not in a state that permits writes affecting
    /// sending. Reads, the inbox and every export keep working.
    #[error("the subscription is not active; the workspace is read-only")]
    ReadOnly,

    /// No credits remain. A hard stop, because real money leaves on each call.
    #[error("no {kind} credits remain: {available} available, {requested} needed")]
    CreditsExhausted {
        /// `verification` | `enrichment` | `ai` | `placement`.
        kind: String,
        /// What could be spent.
        available: i64,
        /// What was asked for.
        requested: i64,
    },

    /// A plan key that is not in the catalogue.
    #[error("`{0}` is not a plan")]
    UnknownPlan(String),

    /// The catalogue row is there and the Stripe Price it names is not — or
    /// more than one answers to it.
    ///
    /// Distinct from [`Self::UnknownPlan`] because the remedies are opposite
    /// ends of the system: `unknown_plan` means the buyer asked for something
    /// this instance does not sell, and this means the instance is selling
    /// something the Stripe account has not been given a price for. Reporting
    /// it as `unknown_plan` sent the operator looking at the plan catalogue,
    /// which is correct, while the fault is in Stripe.
    #[error("no single active Stripe price answers to `{lookup_key}`: {detail}")]
    PriceUnresolvable {
        /// The `plan_price.lookup_key` that was looked up.
        lookup_key: String,
        /// What Stripe actually returned, concretely.
        detail: String,
    },

    /// The `Stripe-Signature` header was missing, malformed, outside the replay
    /// window, or did not verify.
    #[error("the Stripe signature did not verify: {0}")]
    SignatureInvalid(&'static str),

    /// The event body was not a Stripe event.
    #[error("the webhook payload is not a Stripe event: {0}")]
    PayloadInvalid(&'static str),

    /// Stripe answered, and the answer could not be read as a Price.
    ///
    /// Distinct from [`Self::PayloadInvalid`] because that one is `&'static`
    /// and describes an inbound webhook; this one carries the parser's own
    /// words about a price the audit fetched. It is never treated as "the price
    /// is fine": the audit reports it as *not compared*.
    #[error("the Stripe price could not be read: {0}")]
    PriceUnreadable(String),

    /// Stripe answered, and said no.
    #[error("Stripe returned {status}: {message}")]
    Stripe {
        /// The HTTP status.
        status: u16,
        /// Stripe's own message. Never a secret; safe to log.
        message: String,
    },

    /// Stripe could not be reached.
    #[error("could not reach Stripe: {0}")]
    Transport(String),
}

impl BillingError {
    /// Build a quota failure from an [`Allowance`].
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

/// How many `usage_bucket` shards this process writes to.
///
/// One, chosen once per process. Sharding exists to stop every worker
/// contending on a single `(workspace, metric, hour)` row; a process that
/// round-robined its own shard would write sixteen rows where one would do and
/// gain nothing.
fn process_shard() -> i16 {
    static SHARD: OnceLock<i16> = OnceLock::new();
    *SHARD.get_or_init(|| {
        use rand::Rng as _;
        rand::rng().random_range(0..repo::USAGE_SHARDS)
    })
}

/// How long a credit reservation is held before the sweeper releases it.
///
/// Fifteen minutes, from research-pricing.md §5.4. Long enough for any honest
/// vendor call, short enough that a crashed worker does not strand a balance
/// for a working day.
pub const RESERVATION_TTL_MINUTES: i64 = 15;

/// How stale a subscription may be before a reconcile is enqueued.
pub const SYNC_STALE_HOURS: i64 = 24;

/// Subscriptions, entitlements, metering and credits for one instance.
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
    ///
    /// Both halves, deliberately. A build without the `billing` feature links no
    /// Stripe code, so a configuration that switches billing on in such a build
    /// must still behave as a self-host rather than half-enable a subsystem that
    /// is not there.
    #[must_use]
    pub fn enabled(&self) -> bool {
        cfg!(feature = "billing") && self.ctx.billing_enabled()
    }

    // ───────────────────────────────────────────────────────────────────────
    // Resolution
    // ───────────────────────────────────────────────────────────────────────

    /// The workspace's entitlements. **One indexed single-row read.**
    ///
    /// The first branch is the self-host branch and it touches nothing.
    pub async fn entitlements(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Resolved, BillingError> {
        if !self.enabled() {
            return Ok(Resolved::self_hosted());
        }

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = repo::get_entitlement(&mut conn, workspace).await?;
        drop(conn);

        let now = self.ctx.now();
        let Some(row) = row else {
            // No row yet: a billing-enabled instance defaults a workspace to
            // Free, never to unlimited and never to nothing.
            return Ok(Resolved::from_tier(
                Tier::FREE,
                Status::Active,
                now,
                None,
                None,
            ));
        };

        Ok(Self::resolve_row(&row, now))
    }

    /// Turn a stored entitlement row into a decision, at an instant.
    ///
    /// Split out and pure so every rule is testable without a database.
    ///
    /// The **mid-cycle downgrade** rule lives here: when `effective_until` is
    /// still in the future the row's `plan_key` already reads lower, because
    /// Stripe's portal applied the change immediately, but the capacity the
    /// customer paid for is honoured to the end of the period. Reading the new,
    /// smaller numbers would put a workspace's stored contacts above its ceiling
    /// with no clean remedy (research-pricing.md §4.6).
    #[must_use]
    pub fn resolve_row(row: &repo::EntitlementRow, now: DateTime<Utc>) -> Resolved {
        let status = Status::parse(&row.status).unwrap_or(Status::Active);

        // Start from the stored numbers — the operator may have overridden them
        // — and only fall back to the shipped tier table for shape.
        let mut resolved = Resolved {
            plan_key: row.plan_key.clone(),
            status,
            limits: crate::entitlement::Entitlements {
                monthly_sends: row.emails_limit.and_then(|v| u64::try_from(v).ok()),
                stored_leads: row.contacts_limit.and_then(|v| u64::try_from(v).ok()),
                mailboxes: row.mailboxes_limit.and_then(|v| u32::try_from(v).ok()),
                members: row.seats_limit.and_then(|v| u32::try_from(v).ok()),
                sub_workspaces: row.workspaces_limit.and_then(|v| u32::try_from(v).ok()),
                monthly_provider_calls: None,
            },
            features: row.features.clone(),
            hard_stop: row.hard_stop,
            read_only: row.read_only,
            banner: row.banner.as_deref().and_then(Banner::parse),
            effective_until: row.effective_until,
            grace_until: row.grace_until,
            billing_enabled: true,
        };

        // Grace is re-evaluated against *now*, not against whenever the row was
        // written. A row resolved during grace must not keep granting full
        // capacity a week after grace expired just because no webhook arrived.
        if matches!(status, Status::PastDue) {
            let in_grace = row.grace_until.is_some_and(|until| now < until);
            resolved.read_only = !in_grace;
            resolved.banner = Some(if in_grace {
                Banner::PaymentFailed
            } else {
                Banner::ReadOnly
            });
        }

        // The mid-cycle downgrade: restore the previous tier's capacity while
        // the paid-for period runs.
        if let Some(until) = row.effective_until
            && now < until
            && let Some(previous) = Tier::by_key(&row.plan_key)
        {
            let previous_limits = previous.entitlements();
            resolved.limits.monthly_sends =
                larger(resolved.limits.monthly_sends, previous_limits.monthly_sends);
            resolved.limits.stored_leads =
                larger(resolved.limits.stored_leads, previous_limits.stored_leads);
        }

        resolved
    }

    /// Resolve a subscription into an entitlement row and store it.
    ///
    /// Called from the webhook path and the nightly reconcile — **never** from a
    /// request. That separation is what keeps enforcement to a single read.
    pub async fn refresh_entitlements(
        &self,
        workspace: WorkspaceId,
        subscription: &repo::SubscriptionRow,
    ) -> Result<repo::EntitlementRow, BillingError> {
        let now = self.ctx.now();
        let tier = Tier::by_key(&subscription.plan_key).unwrap_or(Tier::FREE);
        let status = Status::parse(&subscription.status).unwrap_or(Status::Active);
        let resolved = Resolved::from_tier(
            tier,
            status,
            now,
            subscription.grace_until,
            subscription.trial_end,
        );

        let row = repo::EntitlementRow {
            workspace_id: workspace,
            plan_key: resolved.plan_key.clone(),
            status: resolved.status.as_str().to_owned(),
            emails_limit: resolved
                .limits
                .monthly_sends
                .and_then(|v| i64::try_from(v).ok()),
            contacts_limit: resolved
                .limits
                .stored_leads
                .and_then(|v| i64::try_from(v).ok()),
            workspaces_limit: resolved
                .limits
                .sub_workspaces
                .and_then(|v| i32::try_from(v).ok()),
            mailboxes_limit: resolved
                .limits
                .mailboxes
                .and_then(|v| i32::try_from(v).ok()),
            seats_limit: resolved.limits.members.and_then(|v| i32::try_from(v).ok()),
            features: resolved.features.clone(),
            hard_stop: resolved.hard_stop,
            read_only: resolved.read_only,
            banner: resolved.banner.map(|b| b.as_str().to_owned()),
            effective_until: subscription.effective_entitlements_until,
            grace_until: subscription.grace_until,
            source: "stripe".to_owned(),
            override_note: None,
            resolved_at: now,
        };

        let scope = WorkspaceScope::system_for(workspace);
        let stored = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let row = row.clone();
            Box::pin(async move { repo::upsert_entitlement(conn, &row).await })
        })
        .await?;
        Ok(stored)
    }

    // ───────────────────────────────────────────────────────────────────────
    // Enforcement lives in `crate::entitlement::enforce`, not here
    // ───────────────────────────────────────────────────────────────────────
    //
    // This type used to carry a second copy of the five ceiling checks —
    // `guard_write`, `guard_sends`, `guard_contacts`, `guard_mailboxes`,
    // `guard_members`, `guard_workspaces` — shaped for a request handler that
    // has not opened a transaction yet: resolve on a fresh connection, then let
    // the caller write on another. Every one of them had zero production
    // callers. Their only references were `backend/tests/`, and inside this file
    // each other: `guard_write`'s three "callers" were `guard_sends`,
    // `guard_contacts` and `guard_workspaces`, which nothing called either.
    //
    // They were deleted rather than wired, because wiring them would have been
    // the wrong repair twice over:
    //
    //   * every real call site is already guarded, by
    //     [`crate::entitlement::enforce`] — `sends` in
    //     `services::sending::claim`, `contacts` in `LeadService::create` and
    //     `jobs::lead_import::apply_chunk`, `mailboxes` in
    //     `MailboxService::connect_imap` and both OAuth connect paths, `members`
    //     in `create_invite` and `accept_invite`, `workspaces` in
    //     `WorkspaceService::create`. Adding these on top would have bought a
    //     second entitlement read per guarded write and nothing else.
    //   * the shape is actively wrong at three of those sites. `enforce` exists
    //     precisely because a check on one connection and a write on another is
    //     a check-then-act race, and because `scoped_transaction` inside an open
    //     transaction acquires a *second* pool connection — which is how a
    //     worker holding every connection deadlocks. See that module's header.
    //
    // Two copies of the same rule, one of them unreachable, is how an audit
    // concludes that nothing is enforced. `entitlement::enforce` is the one
    // place; keep it that way.

    // ───────────────────────────────────────────────────────────────────────
    // Metering
    // ───────────────────────────────────────────────────────────────────────

    /// The billing period a workspace's usage is counted against.
    ///
    /// The subscription's own period when there is one, so the invoice and the
    /// in-app number describe the same window; otherwise the calendar month,
    /// which is what a Free or self-hosted workspace's usage page shows.
    #[must_use]
    pub fn period_for(
        subscription: Option<&repo::SubscriptionRow>,
        now: DateTime<Utc>,
    ) -> (DateTime<Utc>, DateTime<Utc>) {
        if let Some(sub) = subscription
            && let (Some(start), Some(end)) = (sub.current_period_start, sub.current_period_end)
            && end > start
        {
            return (start, end);
        }
        calendar_month(now)
    }

    /// Record `count` events against a metric.
    ///
    /// **Records even when billing is disabled.** The counters are a product
    /// feature — the analytics surface reads the same hourly buckets — and a
    /// self-hosted operator who cannot see how much they sent is worse off for
    /// no reason. What billing being off changes is that nothing is ever
    /// *shipped* and nothing is ever *enforced*.
    ///
    /// Callers aggregate a batch in memory and call this once for the whole
    /// batch: a 200-email batch is one write, not two hundred.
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
        let subscription = if self.enabled() {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            let row = repo::get_subscription(&mut conn, workspace).await?;
            drop(conn);
            row
        } else {
            None
        };
        let (period_start, period_end) = Self::period_for(subscription.as_ref(), now);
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
                    period_start,
                    period_end,
                )
                .await
            })
        })
        .await?;

        metrics::counter!("outhey_usage_recorded_total", "metric" => metric.as_str())
            .increment(count.try_into().unwrap_or(u64::MAX));
        Ok(())
    }

    /// Sample a level metric — stored contacts, connected mailboxes.
    ///
    /// Keeps the day's maximum, because a level is billed on the period peak
    /// from a daily max: end-of-period would let a customer delete on the 30th,
    /// and every-instant would bill an import that was undone an hour later.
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

    /// The period-to-date total for one metric.
    pub async fn usage(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        metric: Metric,
    ) -> Result<i64, BillingError> {
        let now = self.ctx.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let subscription = repo::get_subscription(&mut conn, workspace).await?;
        let (period_start, _) = Self::period_for(subscription.as_ref(), now);
        let total = repo::usage_total(&mut conn, workspace, metric.as_str(), period_start).await?;
        Ok(total)
    }

    /// Everything `GET /billing/usage` reports.
    pub async fn usage_snapshot(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<UsageSnapshot, BillingError> {
        let now = self.ctx.now();
        let resolved = self.entitlements(scope, workspace).await?;

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let subscription = if self.enabled() {
            repo::get_subscription(&mut conn, workspace).await?
        } else {
            None
        };
        let (period_start, period_end) = Self::period_for(subscription.as_ref(), now);
        let rows = repo::usage_for_period(&mut conn, workspace, period_start).await?;
        let balances = repo::credit_balances(&mut conn, workspace).await?;
        drop(conn);

        let tier = Tier::by_key(&resolved.plan_key).unwrap_or(Tier::SELF_HOSTED);
        let mut metrics_out = Vec::with_capacity(rows.len());
        for row in &rows {
            let Some(metric) = Metric::parse(&row.metric) else {
                continue;
            };
            let used = u64::try_from(row.total).unwrap_or(0);
            let included = match metric {
                Metric::EmailsSent => resolved.limits.monthly_sends,
                Metric::ContactsStored => resolved.limits.stored_leads,
                _ => None,
            };
            let overage = included.map_or(0, |included| used.saturating_sub(included));
            metrics_out.push(MetricUsage {
                metric,
                used,
                peak: u64::try_from(row.peak).unwrap_or(0),
                included,
                overage,
                billable: metric.is_metered(),
                overage_unit_price_cents: if matches!(metric, Metric::EmailsSent) {
                    tier.overage_email_per_k_cents
                } else {
                    None
                },
            });
        }

        Ok(UsageSnapshot {
            period_start,
            period_end,
            plan_key: resolved.plan_key.clone(),
            status: resolved.status,
            billing_enabled: self.enabled(),
            metrics: metrics_out,
            credits: balances
                .into_iter()
                .map(|row| CreditBalance {
                    kind: row.kind.clone(),
                    balance: row.balance,
                    reserved: row.reserved,
                    available: row.available(),
                })
                .collect(),
            projected_cents: None,
        })
    }

    // ───────────────────────────────────────────────────────────────────────
    // Credits — reserve → call → commit-or-release
    // ───────────────────────────────────────────────────────────────────────

    /// Hold `amount` credits against an idempotency reference.
    ///
    /// **Commit this transaction before making the vendor call.** The whole
    /// point of a reservation is that the credits are spoken for while a third
    /// party is thinking, so a crash between the call and the commit cannot
    /// spend the same balance twice.
    ///
    /// On a billing-disabled instance this is a no-op that always succeeds: an
    /// operator paying their own vendor directly has no balance to draw down.
    pub async fn reserve_credits(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        amount: i64,
        reference: &str,
    ) -> Result<(), BillingError> {
        if !self.enabled() {
            return Ok(());
        }
        let now = self.ctx.now();
        let expires_at = now + Duration::minutes(RESERVATION_TTL_MINUTES);
        let kind = kind.to_owned();
        let reference = reference.to_owned();

        let outcome = scoped_transaction(self.ctx.pool(), scope, |conn| {
            let kind = kind.clone();
            let reference = reference.clone();
            Box::pin(async move {
                repo::reserve_credits(conn, workspace, &kind, amount, &reference, expires_at, now)
                    .await
            })
        })
        .await?;

        match outcome {
            repo::Reservation::Held | repo::Reservation::AlreadyHeld => Ok(()),
            repo::Reservation::Insufficient {
                available,
                requested,
            } => Err(BillingError::CreditsExhausted {
                kind,
                available,
                requested,
            }),
        }
    }

    /// The vendor call succeeded: spend the credits.
    ///
    /// Idempotent on `reference`. `metadata` carries whatever lets the
    /// conversion be re-derived later — for AI, the model and the token counts,
    /// so a credit-to-token rate can be recomputed when model prices move.
    pub async fn commit_credits(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        amount: i64,
        reference: &str,
        reason: &str,
        metadata: serde_json::Value,
    ) -> Result<(), BillingError> {
        if !self.enabled() {
            return Ok(());
        }
        let now = self.ctx.now();
        let kind = kind.to_owned();
        let reference = reference.to_owned();
        let reason = reason.to_owned();

        scoped_transaction(self.ctx.pool(), scope, |conn| {
            let kind = kind.clone();
            let reference = reference.clone();
            let reason = reason.clone();
            let metadata = metadata.clone();
            Box::pin(async move {
                repo::commit_credits(
                    conn, workspace, &kind, amount, &reference, &reason, &metadata, now,
                )
                .await
                .map(|_| ())
            })
        })
        .await?;

        // The credit spend is also a metered counter, so the invoice line and
        // the in-app number come from the same write.
        if let Some(metric) = credit_metric(&kind) {
            self.record(scope, workspace, metric, amount).await?;
        }
        Ok(())
    }

    /// The vendor call failed: give the credits back.
    pub async fn release_credits(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        kind: &str,
        reference: &str,
    ) -> Result<(), BillingError> {
        if !self.enabled() {
            return Ok(());
        }
        let now = self.ctx.now();
        let kind = kind.to_owned();
        let reference = reference.to_owned();
        scoped_transaction(self.ctx.pool(), scope, |conn| {
            let kind = kind.clone();
            let reference = reference.clone();
            Box::pin(
                async move { repo::release_credits(conn, workspace, &kind, &reference, now).await },
            )
        })
        .await?;
        Ok(())
    }

    /// Grant a period's included credits, idempotently.
    ///
    /// Keyed on `grant:{plan}:{period_start}` so a webhook Stripe delivers three
    /// times grants once, and so a reconcile that re-runs the same period is
    /// free.
    pub async fn grant_period_credits(
        &self,
        workspace: WorkspaceId,
        tier: Tier,
        period_start: DateTime<Utc>,
    ) -> Result<(), BillingError> {
        if !self.enabled() {
            return Ok(());
        }
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        for (kind, amount) in tier.credit_grants() {
            if amount <= 0 {
                continue;
            }
            let reference = format!("grant:{}:{}", tier.key, period_start.timestamp());
            let kind = kind.to_owned();
            scoped_transaction(self.ctx.pool(), &scope, |conn| {
                let kind = kind.clone();
                let reference = reference.clone();
                Box::pin(async move {
                    repo::grant_credits(
                        conn,
                        workspace,
                        &kind,
                        amount,
                        &reference,
                        "plan allowance",
                        now,
                    )
                    .await
                    .map(|_| ())
                })
            })
            .await?;
        }
        Ok(())
    }

    // ───────────────────────────────────────────────────────────────────────
    // The plan catalogue
    // ───────────────────────────────────────────────────────────────────────

    /// Seed the `plan` and `plan_price` tables from the shipped tier table.
    ///
    /// Returns how many `plan` rows were written. Zero, and no I/O of any kind,
    /// when billing is off: a self-hosted install keeps exactly the one
    /// `self_hosted` row the migration created, whose every limit is `NULL`.
    ///
    /// # Why this runs at boot rather than in a migration or a CLI command
    ///
    /// Nothing else writes `plan_price`, and until `outhey run`'s boot
    /// sequence called this, nothing called it either — so
    /// `create_checkout_session` answered `unknown_plan` for every tier on
    /// every real instance and the product could not be bought. The three
    /// candidate homes were weighed:
    ///
    /// * **A migration.** It would have to write the amounts as SQL literals,
    ///   which is a *second* place the prices are recorded. The moment
    ///   [`crate::entitlement::Tier`] changes, the seeded row and the compiled
    ///   catalogue disagree and the row wins, because checkout resolves through
    ///   it. That is precisely the drift
    ///   [`prices::judge_catalogue_row`] exists to catch, so seeding it in by
    ///   hand would be manufacturing the fault the audit reports.
    /// * **`outhey billing seed`.** Safe, and it leaves the product
    ///   unbuyable until a human remembers — on the first deploy, and again on
    ///   every upgrade that changes a price.
    /// * **An idempotent upsert at boot, derived from
    ///   [`prices::expected_prices`].** Self-healing, in step with the
    ///   catalogue by construction, and impossible to forget. Its one real cost
    ///   is that it is a write at boot and several nodes of a rolling deploy
    ///   will run it at once, which is what the lock below is for.
    ///
    /// # Concurrency
    ///
    /// **One transaction for the whole catalogue, opened with
    /// `pg_advisory_xact_lock`** (`repo::lock_catalogue_seed`), and every write
    /// inside it an `on conflict … do update`. Both halves are load-bearing and
    /// neither is sufficient alone:
    ///
    /// * The upserts make each write idempotent, so the second, third and
    ///   fourth node's seed is a no-op rather than a duplicate-key error.
    /// * The lock plus the single transaction make the *set* atomic. Without
    ///   it, interleaved nodes leave the catalogue observably half-written, and
    ///   the reader most likely to look is the boot price audit spawned a few
    ///   lines later — which would log `PRICE MISMATCH` for prices that were
    ///   about to exist.
    ///
    /// The critical section is a dozen single-row upserts, and the wait for the
    /// lock is bounded by the pool's `statement_timeout`, so a node that queues
    /// behind another waits milliseconds.
    ///
    /// `plan` and `plan_price` are registered RLS-exempt in
    /// `0162_plans_subscription.sql` — they are the published catalogue and are
    /// identical for every tenant — so [`WorkspaceScope::system`] here is about
    /// the connection's role and GUCs, not about a policy arm.
    pub async fn seed_catalogue(&self) -> Result<usize, BillingError> {
        if !self.enabled() {
            return Ok(0);
        }
        let now = self.ctx.now();
        let scope = WorkspaceScope::system();
        let catalogue: Vec<(repo::PlanUpsert, Vec<repo::PlanPriceRow>)> = Tier::CLOUD
            .iter()
            .map(|tier| (plan_upsert(*tier), price_rows(*tier)))
            .collect();

        let written = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let catalogue = catalogue.clone();
            Box::pin(async move {
                repo::lock_catalogue_seed(conn).await?;
                let mut plans = 0_usize;
                let mut prices = 0_usize;
                for (plan, rows) in &catalogue {
                    repo::upsert_plan(conn, plan, now).await?;
                    plans = plans.saturating_add(1);
                    for price in rows {
                        repo::upsert_price(conn, price).await?;
                        prices = prices.saturating_add(1);
                    }
                }
                Ok((plans, prices))
            })
        })
        .await?;

        let (plans, prices) = written;
        tracing::info!(
            plans,
            prices,
            "the plan catalogue is in step with the shipped tier table"
        );
        Ok(plans)
    }

    /// The published catalogue.
    pub async fn plans(&self) -> Result<Vec<repo::PlanRow>, BillingError> {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let plans = repo::list_plans(&mut conn).await?;
        Ok(plans.into_iter().filter(|plan| plan.visible).collect())
    }

    /// The workspace's subscription row, if it has one.
    pub async fn subscription(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Option<repo::SubscriptionRow>, BillingError> {
        if !self.enabled() {
            return Ok(None);
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::get_subscription(&mut conn, workspace).await?)
    }

    /// The workspace's invoice history, snapshotted locally at
    /// `invoice.finalized`. Never a call to Stripe.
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

    /// One invoice.
    pub async fn invoice(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        invoice_id: &str,
    ) -> Result<Option<repo::InvoiceSnapshotRow>, BillingError> {
        if !self.enabled() {
            return Ok(None);
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::get_invoice(&mut conn, workspace, invoice_id).await?)
    }

    /// The credit balances.
    pub async fn credits(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
    ) -> Result<Vec<repo::CreditBalanceRow>, BillingError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::credit_balances(&mut conn, workspace).await?)
    }

    /// Which direction a plan change goes.
    ///
    /// Decided by `plan_rank` rather than by a hardcoded ordering, so an
    /// operator who adds a tier does not have to edit a `match`.
    #[must_use]
    pub fn transition(from: &str, to: &str) -> Transition {
        let from_rank = Tier::by_key(from).map_or(0, |tier| tier.rank);
        let to_rank = Tier::by_key(to).map_or(0, |tier| tier.rank);
        match to_rank.cmp(&from_rank) {
            std::cmp::Ordering::Greater => Transition::Upgrade,
            std::cmp::Ordering::Less => Transition::Downgrade,
            std::cmp::Ordering::Equal => Transition::Same,
        }
    }
}

/// The larger of two limits, where `None` is unlimited and therefore largest.
fn larger(current: Option<u64>, previous: Option<u64>) -> Option<u64> {
    match (current, previous) {
        (None, _) | (_, None) => None,
        (Some(a), Some(b)) => Some(a.max(b)),
    }
}

/// The metric a credit spend also counts against.
fn credit_metric(kind: &str) -> Option<Metric> {
    match kind {
        "verification" => Some(Metric::VerificationCredits),
        "enrichment" => Some(Metric::EnrichmentCredits),
        "ai" => Some(Metric::AiCredits),
        "placement" => Some(Metric::PlacementTests),
        _ => None,
    }
}

/// The calendar month containing `now`, as a half-open `[start, end)`.
#[must_use]
pub fn calendar_month(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let year = now.year();
    let month = now.month();
    let start = month_start(year, month);
    let (next_year, next_month) = if month == 12 {
        (year.saturating_add(1), 1)
    } else {
        (year, month.saturating_add(1))
    };
    (start, month_start(next_year, next_month))
}

fn month_start(year: i32, month: u32) -> DateTime<Utc> {
    NaiveDate::from_ymd_opt(year, month, 1)
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .and_then(|naive| Utc.from_local_datetime(&naive).single())
        .unwrap_or_default()
}

/// Which way a plan change goes, and therefore how Stripe should prorate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Higher rank. **Immediate**, with prorations invoiced at once and
    /// `error_if_incomplete`, so a failed card blocks the upgrade instead of
    /// granting capacity on credit.
    Upgrade,
    /// Lower rank. **Scheduled to period end**, with no proration: it prevents
    /// refund-cycling, and more importantly a mid-cycle downgrade could put
    /// stored contacts above the new ceiling with no clean remedy.
    Downgrade,
    /// Same rank — a term change, or a no-op.
    Same,
}

impl Transition {
    /// The Stripe `proration_behavior` for this transition.
    #[must_use]
    pub const fn proration_behavior(self) -> &'static str {
        match self {
            Self::Upgrade | Self::Same => "create_prorations",
            Self::Downgrade => "none",
        }
    }

    /// Whether the change takes effect now or at period end.
    #[must_use]
    pub const fn is_immediate(self) -> bool {
        matches!(self, Self::Upgrade | Self::Same)
    }
}

/// One metric's usage, for `GET /billing/usage`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricUsage {
    /// Which counter.
    pub metric: Metric,
    /// Period-to-date total.
    pub used: u64,
    /// Period peak, for level metrics.
    pub peak: u64,
    /// The plan's included allowance. `None` is unlimited.
    pub included: Option<u64>,
    /// How far past the allowance.
    pub overage: u64,
    /// Whether this reaches an invoice at all. `emails_warmup` is `false` and
    /// says so on the usage page: charging for warmup would penalise exactly
    /// the cautious behaviour the product requires.
    pub billable: bool,
    /// Overage price in cents per thousand, where one is sold.
    pub overage_unit_price_cents: Option<i32>,
}

/// One credit balance.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CreditBalance {
    /// `verification` | `enrichment` | `ai` | `placement`.
    pub kind: String,
    /// Credits held.
    pub balance: i64,
    /// Credits committed to in-flight calls.
    pub reserved: i64,
    /// What may still be spent.
    pub available: i64,
}

/// Everything the usage endpoint reports.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UsageSnapshot {
    /// Period start.
    pub period_start: DateTime<Utc>,
    /// Period end.
    pub period_end: DateTime<Utc>,
    /// The plan.
    pub plan_key: String,
    /// The status.
    pub status: Status,
    /// Whether any of this is billed.
    pub billing_enabled: bool,
    /// Per metric.
    pub metrics: Vec<MetricUsage>,
    /// Credit balances.
    pub credits: Vec<CreditBalance>,
    /// The projected invoice, when it can be computed honestly. `None` rather
    /// than a guess: a projected number that turns out wrong is worse than no
    /// number at all.
    pub projected_cents: Option<i64>,
}

fn plan_upsert(tier: Tier) -> repo::PlanUpsert {
    repo::PlanUpsert {
        key: tier.key.to_owned(),
        name: tier.name.to_owned(),
        rank: tier.rank,
        visible: true,
        trial_days: tier.trial_days,
        emails_included: tier.emails.and_then(|v| i64::try_from(v).ok()),
        contacts_included: tier.contacts.and_then(|v| i64::try_from(v).ok()),
        workspaces_included: tier.workspaces.and_then(|v| i32::try_from(v).ok()),
        mailboxes_included: tier.mailboxes.and_then(|v| i32::try_from(v).ok()),
        seats_included: tier.seats.and_then(|v| i32::try_from(v).ok()),
        verification_included: Some(tier.verification_credits),
        enrichment_included: Some(tier.enrichment_credits),
        ai_included: Some(tier.ai_credits),
        placement_included: i32::try_from(tier.placement_tests).ok(),
        overage_email_per_k_cents: tier.overage_email_per_k_cents,
        features: tier.features.iter().map(|f| (*f).to_owned()).collect(),
        source: "file".to_owned(),
        stripe_product_id: None,
    }
}

/// The two prices every sellable tier has, by `lookup_key`.
///
/// `lookup_key` and not `price_…`: the application must never hardcode a Stripe
/// price id, so a price can be replaced in the dashboard without a deploy
/// (research-pricing.md §4.1).
///
/// **Derived from [`prices::expected_prices`], not written out again.** The
/// price audit compares Stripe against that same function, so the row this
/// seeds and the amount that audit expects cannot drift apart — there is one
/// place the annual arithmetic happens and both callers read it.
fn price_rows(tier: Tier) -> Vec<repo::PlanPriceRow> {
    prices::expected_prices(tier)
        .into_iter()
        .map(|expected| repo::PlanPriceRow {
            plan_key: expected.plan_key,
            term: expected.term.as_str().to_owned(),
            currency: expected.currency,
            unit_amount_cents: expected.unit_amount_cents,
            lookup_key: expected.lookup_key,
            stripe_price_id: None,
            active: true,
        })
        .collect()
}

// ═══════════════════════════════════════════════════════════════════════════
// Webhook ingest
// ═══════════════════════════════════════════════════════════════════════════

/// The maximum age of a `Stripe-Signature` timestamp, in seconds.
///
/// Five minutes, Stripe's own documented default. **This is the replay window**:
/// a captured body replayed later than this is refused before it reaches the
/// database, so the idempotency table never has to absorb an attacker's volume.
pub const SIGNATURE_TOLERANCE_SECONDS: i64 = 300;

/// What ingesting a delivery did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    /// First time we have seen this `evt_…`. A job was enqueued.
    Accepted,
    /// Stripe has delivered this event before. Acknowledged, nothing done.
    ///
    /// Not an error: Stripe retries by design, and telling it so with anything
    /// other than a `2xx` would earn more retries.
    Duplicate,
}

impl BillingService {
    /// Verify a `Stripe-Signature` header against the raw body.
    ///
    /// Three failures, all refusals: a header that does not parse, a timestamp
    /// outside [`SIGNATURE_TOLERANCE_SECONDS`], and a digest that does not
    /// match. The comparison is constant time (`Mac::verify_slice`), because a
    /// timing oracle on a signature check is a signature check with extra steps.
    ///
    /// The signed payload is `"{t}.{raw_body}"` — **the raw bytes**, not a
    /// re-serialisation. Re-encoding the JSON changes key order and whitespace
    /// and the digest with it.
    #[cfg(feature = "billing")]
    pub fn verify_signature(
        &self,
        raw_body: &[u8],
        signature_header: &str,
        now: DateTime<Utc>,
    ) -> Result<(), BillingError> {
        use secrecy::ExposeSecret as _;

        let secret = self
            .ctx
            .config()
            .billing
            .stripe_webhook_secret
            .as_ref()
            .ok_or(BillingError::Unconfigured {
                setting: "STRIPE_WEBHOOK_SECRET",
            })?;

        let (timestamp, signatures) = parse_signature_header(signature_header)?;
        let age = now.timestamp().saturating_sub(timestamp);
        if age.abs() > SIGNATURE_TOLERANCE_SECONDS {
            return Err(BillingError::SignatureInvalid(
                "the signature timestamp is outside the replay window",
            ));
        }

        for candidate in signatures {
            let Ok(bytes) = hex::decode(candidate) else {
                continue;
            };
            if signature_matches(
                secret.expose_secret().as_bytes(),
                timestamp,
                raw_body,
                &bytes,
            ) {
                return Ok(());
            }
        }
        Err(BillingError::SignatureInvalid("no v1 signature matched"))
    }

    /// Accept a signed webhook delivery.
    ///
    /// The order matters and is not negotiable:
    ///
    /// 1. **Verify the signature** — before any database access, so an
    ///    unsigned body costs one HMAC and no query.
    /// 2. **Insert on conflict do nothing** — the `evt_…` primary key is the
    ///    exactly-once boundary. A duplicate returns [`Ingest::Duplicate`] and
    ///    the caller answers `200`.
    /// 3. **Enqueue** the handler and return. Stripe gets its `2xx` before any
    ///    slow work happens; a webhook endpoint that does its work inline is a
    ///    webhook endpoint that times out and gets retried.
    #[cfg(feature = "billing")]
    pub async fn ingest_webhook(
        &self,
        raw_body: &[u8],
        signature_header: &str,
    ) -> Result<Ingest, BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let now = self.ctx.now();
        self.verify_signature(raw_body, signature_header, now)?;

        let payload: serde_json::Value = serde_json::from_slice(raw_body)
            .map_err(|_| BillingError::PayloadInvalid("the body is not JSON"))?;
        let id = payload
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or(BillingError::PayloadInvalid("no `id`"))?
            .to_owned();
        let event_type = payload
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or(BillingError::PayloadInvalid("no `type`"))?
            .to_owned();
        let api_version = payload
            .get("api_version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let livemode = payload
            .get("livemode")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let scope = WorkspaceScope::system();
        let inserted = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let id = id.clone();
            let event_type = event_type.clone();
            let api_version = api_version.clone();
            let payload = payload.clone();
            Box::pin(async move {
                let first = repo::insert_event(
                    conn,
                    &id,
                    &event_type,
                    api_version.as_deref(),
                    livemode,
                    &payload,
                    now,
                )
                .await?;
                if first {
                    // In the same transaction as the row, so an event that is
                    // recorded is always an event that will be processed.
                    let job = tp_db::queue::enqueue::Enqueue::new(STRIPE_EVENT_JOB, now)
                        .deduped_on(stripe_event_dedupe_key(&id))
                        .with_payload(serde_json::json!({ "event_id": id }));
                    tp_db::queue::enqueue::enqueue(&mut *conn, &job).await?;
                }
                Ok(first)
            })
        })
        .await?;

        metrics::counter!(
            "outhey_stripe_webhook_total",
            "type" => event_type,
            "result" => if inserted { "accepted" } else { "duplicate" },
        )
        .increment(1);

        Ok(if inserted {
            Ingest::Accepted
        } else {
            Ingest::Duplicate
        })
    }

    /// Apply one stored event, exactly once.
    ///
    /// The compare-and-swap in `claim_event` is what makes this exactly-once
    /// even when the queue hands the same job to two workers: only one claim
    /// moves the row out of `received`, and the loser does nothing.
    pub async fn process_event(&self, event_id: &str) -> Result<(), BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let now = self.ctx.now();
        let scope = WorkspaceScope::system();

        let claimed = {
            let id = event_id.to_owned();
            scoped_transaction(self.ctx.pool(), &scope, move |conn| {
                let id = id.clone();
                Box::pin(async move { repo::claim_event(conn, &id).await })
            })
            .await?
        };
        let Some(event) = claimed else {
            // Already processed, or being processed. Both are success.
            return Ok(());
        };

        let outcome = self.apply_event(&event, now).await;

        let (status, workspace, error) = match &outcome {
            Ok(Applied::Processed(workspace)) => ("processed", *workspace, None),
            Ok(Applied::Ignored) => ("ignored", None, None),
            Err(error) => (
                "failed",
                None,
                Some(serde_json::json!({ "message": error.to_string() })),
            ),
        };

        let id = event.id.clone();
        let status = status.to_owned();
        scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let id = id.clone();
            let status = status.clone();
            let error = error.clone();
            Box::pin(async move {
                repo::finish_event(conn, &id, &status, workspace, error.as_ref(), now).await
            })
        })
        .await?;

        outcome.map(|_| ())
    }

    /// Dispatch one event to its handler.
    ///
    /// Every branch is idempotent on its own, not merely because the claim
    /// protects it: a manual replay from the dashboard must be safe too.
    async fn apply_event(
        &self,
        event: &repo::StripeEventRow,
        now: DateTime<Utc>,
    ) -> Result<Applied, BillingError> {
        let object = event
            .payload
            .0
            .get("data")
            .and_then(|data| data.get("object"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);

        match event.r#type.as_str() {
            "checkout.session.completed" => self.on_checkout_completed(&object, now).await,
            "customer.subscription.created"
            | "customer.subscription.updated"
            | "customer.subscription.deleted"
            | "customer.subscription.paused"
            | "customer.subscription.resumed" => {
                self.on_subscription(&event.r#type, &object, now).await
            }
            "invoice.finalized" | "invoice.paid" | "invoice.payment_failed" => {
                self.on_invoice(&event.r#type, &object, now).await
            }
            "charge.dispute.created" => self.on_dispute(&object, now).await,
            // Everything else is recorded and acknowledged. An event we do not
            // act on is not an error — Stripe sends many — and marking it
            // `ignored` keeps "which events does this build handle" answerable
            // from the table rather than from the source.
            _ => Ok(Applied::Ignored),
        }
    }

    /// `checkout.session.completed` — **the only place a workspace↔customer
    /// binding is created.**
    async fn on_checkout_completed(
        &self,
        object: &serde_json::Value,
        now: DateTime<Utc>,
    ) -> Result<Applied, BillingError> {
        let Some(customer) = string_field(object, "customer") else {
            return Ok(Applied::Ignored);
        };
        // The workspace travels in metadata we set when creating the session.
        // Trusting the client's `client_reference_id` alone would let anyone
        // bind their card to somebody else's workspace.
        let Some(workspace) = object
            .get("metadata")
            .and_then(|m| m.get("workspace_id"))
            .and_then(serde_json::Value::as_str)
            .and_then(|raw| WorkspaceId::parse(raw).ok())
        else {
            return Ok(Applied::Ignored);
        };
        let plan_key = object
            .get("metadata")
            .and_then(|m| m.get("plan_key"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(Tier::FREE.key)
            .to_owned();
        let livemode = object
            .get("livemode")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        let scope = WorkspaceScope::system_for(workspace);
        let subscription_id = string_field(object, "subscription");
        let upsert = repo::SubscriptionUpsert {
            workspace_id: workspace,
            plan_key,
            status: Status::Active.as_str().to_owned(),
            stripe_customer_id: Some(customer.clone()),
            stripe_subscription_id: subscription_id.clone(),
            term: None,
            currency: string_field(object, "currency"),
            current_period_start: None,
            current_period_end: None,
            trial_end: None,
            cancel_at_period_end: false,
            grace_until: None,
            effective_entitlements_until: None,
            previous_plan_key: None,
        };

        let stored = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let upsert = upsert.clone();
            let customer = customer.clone();
            Box::pin(async move {
                repo::map_stripe_object(
                    conn,
                    "customer",
                    &customer,
                    Some(workspace),
                    None,
                    livemode,
                    &serde_json::json!({}),
                    now,
                )
                .await?;
                repo::upsert_subscription(conn, &upsert, now).await
            })
        })
        .await?;

        self.refresh_entitlements(workspace, &stored).await?;
        Ok(Applied::Processed(Some(workspace)))
    }

    /// The `customer.subscription.*` family.
    ///
    /// `deleted` revokes to Free capacity and sets read-only; it does **not**
    /// delete data. The retention clock starts, and exports keep working.
    async fn on_subscription(
        &self,
        event_type: &str,
        object: &serde_json::Value,
        now: DateTime<Utc>,
    ) -> Result<Applied, BillingError> {
        let Some(customer) = string_field(object, "customer") else {
            return Ok(Applied::Ignored);
        };
        let Some(workspace) = self.workspace_for_customer(&customer).await? else {
            // A customer we have never bound. Recorded, not acted on: guessing
            // which workspace to charge is the one mistake with no clean undo.
            return Ok(Applied::Ignored);
        };

        let stripe_status = string_field(object, "status").unwrap_or_else(|| "active".to_owned());
        let status = match event_type {
            "customer.subscription.deleted" => Status::Canceled,
            "customer.subscription.paused" => Status::Paused,
            _ => Status::from_stripe(&stripe_status),
        };

        let previous = self.subscription_for(workspace).await?;
        let plan_key = self
            .plan_key_for(object)
            .await?
            .or_else(|| previous.as_ref().map(|p| p.plan_key.clone()))
            .unwrap_or_else(|| Tier::FREE.key.to_owned());
        let plan_key = if matches!(status, Status::Canceled) {
            Tier::FREE.key.to_owned()
        } else {
            plan_key
        };

        let period_start = timestamp_field(object, "current_period_start");
        let period_end = timestamp_field(object, "current_period_end");
        let trial_end = timestamp_field(object, "trial_end");

        // The mid-cycle downgrade rule. Stripe's portal applies a downgrade at
        // once; we honour the *old* capacity to the end of the paid period, so
        // a customer who downgrades on day 3 does not immediately find their
        // stored contacts over the new ceiling.
        let (effective_until, previous_plan) = match previous.as_ref() {
            Some(prev)
                if matches!(
                    BillingService::transition(&prev.plan_key, &plan_key),
                    Transition::Downgrade
                ) =>
            {
                (
                    prev.current_period_end.or(period_end),
                    Some(prev.plan_key.clone()),
                )
            }
            _ => (None, None),
        };

        let grace_until = if matches!(status, Status::PastDue) {
            Some(
                now + Duration::from_std(self.ctx.config().billing.grace_period)
                    .unwrap_or_else(|_| Duration::days(7)),
            )
        } else {
            None
        };

        let upsert = repo::SubscriptionUpsert {
            workspace_id: workspace,
            plan_key: plan_key.clone(),
            status: status.as_str().to_owned(),
            stripe_customer_id: Some(customer),
            stripe_subscription_id: string_field(object, "id"),
            term: None,
            currency: string_field(object, "currency"),
            current_period_start: period_start,
            current_period_end: period_end,
            trial_end,
            cancel_at_period_end: object
                .get("cancel_at_period_end")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            grace_until,
            effective_entitlements_until: effective_until,
            previous_plan_key: previous_plan,
        };

        let scope = WorkspaceScope::system_for(workspace);
        let stored = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let upsert = upsert.clone();
            Box::pin(async move { repo::upsert_subscription(conn, &upsert, now).await })
        })
        .await?;

        self.refresh_entitlements(workspace, &stored).await?;

        // A new period grants its included credits, idempotently on the period.
        if let (Some(start), Some(tier)) = (period_start, Tier::by_key(&plan_key))
            && matches!(status, Status::Active | Status::Trialing)
        {
            self.grant_period_credits(workspace, tier, start).await?;
        }

        Ok(Applied::Processed(Some(workspace)))
    }

    /// `invoice.finalized` / `.paid` / `.payment_failed`.
    async fn on_invoice(
        &self,
        event_type: &str,
        object: &serde_json::Value,
        now: DateTime<Utc>,
    ) -> Result<Applied, BillingError> {
        let Some(customer) = string_field(object, "customer") else {
            return Ok(Applied::Ignored);
        };
        let Some(workspace) = self.workspace_for_customer(&customer).await? else {
            return Ok(Applied::Ignored);
        };
        let Some(invoice_id) = string_field(object, "id") else {
            return Ok(Applied::Ignored);
        };

        let amounts = repo::InvoiceAmounts {
            subtotal_cents: int_field(object, "subtotal"),
            tax_cents: int_field(object, "tax"),
            total_cents: int_field(object, "total"),
            amount_paid_cents: int_field(object, "amount_paid"),
        };
        let scope = WorkspaceScope::system_for(workspace);
        let status = string_field(object, "status").unwrap_or_else(|| "open".to_owned());
        let currency = string_field(object, "currency").unwrap_or_else(|| "usd".to_owned());
        let number = string_field(object, "number");
        let hosted = string_field(object, "hosted_invoice_url");
        let pdf = string_field(object, "invoice_pdf");
        let period = (
            timestamp_field(object, "period_start"),
            timestamp_field(object, "period_end"),
        );
        let finalized = timestamp_field(object, "status_transitions.finalized_at").or(Some(now));
        let payload = object.clone();

        scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let invoice_id = invoice_id.clone();
            let status = status.clone();
            let currency = currency.clone();
            let number = number.clone();
            let hosted = hosted.clone();
            let pdf = pdf.clone();
            let payload = payload.clone();
            Box::pin(async move {
                repo::upsert_invoice(
                    conn,
                    workspace,
                    &invoice_id,
                    number.as_deref(),
                    &status,
                    &currency,
                    amounts,
                    period,
                    (hosted.as_deref(), pdf.as_deref()),
                    finalized,
                    &payload,
                    now,
                )
                .await
            })
        })
        .await?;

        // A failed payment starts dunning; a paid one clears it. Neither
        // changes what the customer may do until grace expires.
        if let Some(mut subscription) = self.subscription_for(workspace).await? {
            match event_type {
                "invoice.payment_failed" => {
                    Status::PastDue
                        .as_str()
                        .clone_into(&mut subscription.status);
                    subscription.grace_until = Some(
                        now + Duration::from_std(self.ctx.config().billing.grace_period)
                            .unwrap_or_else(|_| Duration::days(7)),
                    );
                }
                "invoice.paid" => {
                    Status::Active.as_str().clone_into(&mut subscription.status);
                    subscription.grace_until = None;
                }
                _ => return Ok(Applied::Processed(Some(workspace))),
            }
            let upsert = subscription_to_upsert(&subscription);
            let stored = scoped_transaction(self.ctx.pool(), &scope, |conn| {
                let upsert = upsert.clone();
                Box::pin(async move { repo::upsert_subscription(conn, &upsert, now).await })
            })
            .await?;
            self.refresh_entitlements(workspace, &stored).await?;
        }

        Ok(Applied::Processed(Some(workspace)))
    }

    /// `charge.dispute.created` — **suspend sending immediately.**
    ///
    /// In this category a dispute usually means a compromised account or a
    /// spammer, and the cost of being wrong for a few hours is far below the
    /// cost of a compromised account sending through our IP reputation.
    async fn on_dispute(
        &self,
        object: &serde_json::Value,
        now: DateTime<Utc>,
    ) -> Result<Applied, BillingError> {
        let Some(customer) = string_field(object, "customer") else {
            return Ok(Applied::Ignored);
        };
        let Some(workspace) = self.workspace_for_customer(&customer).await? else {
            return Ok(Applied::Ignored);
        };
        let Some(mut subscription) = self.subscription_for(workspace).await? else {
            return Ok(Applied::Ignored);
        };

        Status::Paused.as_str().clone_into(&mut subscription.status);
        let upsert = subscription_to_upsert(&subscription);
        let scope = WorkspaceScope::system_for(workspace);
        let stored = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let upsert = upsert.clone();
            Box::pin(async move { repo::upsert_subscription(conn, &upsert, now).await })
        })
        .await?;
        self.refresh_entitlements(workspace, &stored).await?;

        tracing::warn!(
            workspace = %workspace.as_uuid(),
            "a card dispute suspended sending for this workspace; a human must review it"
        );
        Ok(Applied::Processed(Some(workspace)))
    }

    /// Which workspace a Stripe customer belongs to.
    ///
    /// Two answers, in order of cost:
    ///
    /// 1. `stripe_object_map`, one indexed read. That table carries a
    ///    `tp_is_system()` policy arm, so the bare system scope reads it, and
    ///    `on_checkout_completed` writes the binding for every subscription this
    ///    build creates. On a current instance the resolution stops here.
    /// 2. The subscription itself, for a binding an **older build** made or an
    ///    operator repaired by hand — the case an upgrade meets, and the whole
    ///    reason this fallback exists.
    ///
    /// # Why (2) is a descent and not one statement (task #78)
    ///
    /// It was one statement, `select workspace_id from workspace_subscription
    /// where stripe_customer_id = $1`, under the bare scope opened above.
    /// `workspace_subscription` has no `tp_is_system()` arm, so as `outhey_app`
    /// it returned nothing and the caller read that as "a customer we have never
    /// bound" — `Applied::Ignored`, `200 OK` to Stripe, and a cancelled or
    /// disputed subscription silently never applied. Measured: owner 1 row,
    /// `outhey_app` 0, `outhey_app` under `system_for(workspace)` 1.
    ///
    /// So the estate is walked and the question asked inside each workspace's
    /// own scope, where the ordinary tenant policy admits the row. Giving
    /// `workspace_subscription` a system arm instead would let every
    /// system-scoped connection in the process read every tenant's billing.
    ///
    /// # This walk is complete, and deliberately has no cursor
    ///
    /// `repo::sweep::next_page` is the right tool for a *sweep*, where a page
    /// per tick and a rotation is the whole point. It would be the wrong tool
    /// here: a resolution that only looked at 5 000 workspaces would answer
    /// `None` — "no such customer" — for every workspace past the page, which
    /// is the same silent-zero defect in a new place. This pages through
    /// `workspace_ids_after` with a keyset cursor until it finds the customer or
    /// runs out of estate, and stops at the first match.
    ///
    /// # The walk does not memoise, and this used to say it did
    ///
    /// The cost is proportional to the estate on the fallback path. It used to
    /// say "and only until `stripe_object_map` learns the binding", which reads
    /// as a promise that the walk is paid once. **Nothing in this tree makes
    /// that true.** Measured 2026-08-11: `repo::map_stripe_object` is the only
    /// writer of `stripe_object_map`, and it has exactly one caller —
    /// [`Self::on_checkout_completed`]. Resolving a customer *here* writes no
    /// map row, so on the older-build instance this fallback exists for, every
    /// inbound event for that customer walks the estate again until a new
    /// checkout completes for it.
    ///
    /// That is a cost and not a correctness defect: `process_event` runs from
    /// the queue (`jobs::usage_rollup`), not inside Stripe's request, so a slow
    /// resolution delays an event rather than losing it — which is the failure
    /// this descent exists to stop. Memoising the binding here would remove the
    /// repeat cost and is the obvious follow-up; it is deliberately not done in
    /// the same change as the row-level-security repair.
    ///
    /// The per-event timings previously recorded here — 1.6 s for a full miss
    /// over a loopback socket on 5,301 workspaces — were **not** re-measured.
    /// `tests/rls_webhook_billing_descent.rs` proves the resolution reaches a
    /// workspace past the page; it does not time it.
    async fn workspace_for_customer(
        &self,
        customer: &str,
    ) -> Result<Option<WorkspaceId>, BillingError> {
        let system = WorkspaceScope::system();
        let mut conn = system.acquire(self.ctx.pool()).await?;
        if let Some(workspace) =
            repo::workspace_for_stripe_object(&mut conn, "customer", customer).await?
        {
            return Ok(Some(workspace));
        }

        let mut after: Option<WorkspaceId> = None;
        loop {
            // Back to the bare scope for the estate read: `workspace` is the one
            // table it may see, and the probe below leaves `app.workspace_id`
            // pointing at whichever workspace it last asked about.
            system.apply(&mut conn, false).await?;
            let page = tp_db::repo::analytics::workspace_ids_after(
                &mut conn,
                after,
                tp_db::repo::sweep::WORKSPACES_PER_SWEEP,
            )
            .await?;
            let Some(&last) = page.last() else {
                return Ok(None);
            };

            for workspace in &page {
                WorkspaceScope::system_for(*workspace)
                    .apply(&mut conn, false)
                    .await?;
                if repo::workspace_owns_stripe_customer(&mut conn, *workspace, customer).await? {
                    tracing::debug!(
                        workspace = %workspace.as_uuid(),
                        "resolved a Stripe customer from workspace_subscription; \
                         stripe_object_map has no binding for it"
                    );
                    return Ok(Some(*workspace));
                }
            }

            // A short page is the end of the estate, read the same way
            // `repo::sweep::next_page` reads it.
            let filled = i64::try_from(page.len()).unwrap_or(i64::MAX)
                >= tp_db::repo::sweep::WORKSPACES_PER_SWEEP;
            if !filled {
                return Ok(None);
            }
            after = Some(last);
        }
    }

    /// The stored subscription, under the system scope.
    async fn subscription_for(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Option<repo::SubscriptionRow>, BillingError> {
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(repo::get_subscription(&mut conn, workspace).await?)
    }

    /// Work out which plan a Stripe subscription object is for.
    ///
    /// In order: our own `metadata.plan_key`, then the price's `lookup_key`
    /// resolved against `plan_price`, then the price id. **Never a hardcoded
    /// `price_…`.**
    async fn plan_key_for(
        &self,
        object: &serde_json::Value,
    ) -> Result<Option<String>, BillingError> {
        if let Some(key) = object
            .get("metadata")
            .and_then(|m| m.get("plan_key"))
            .and_then(serde_json::Value::as_str)
        {
            return Ok(Some(key.to_owned()));
        }

        let price = object
            .get("items")
            .and_then(|items| items.get("data"))
            .and_then(serde_json::Value::as_array)
            .and_then(|data| data.first())
            .and_then(|item| item.get("price"));
        let Some(price) = price else {
            return Ok(None);
        };

        let lookup_key = price.get("lookup_key").and_then(serde_json::Value::as_str);
        let price_id = price.get("id").and_then(serde_json::Value::as_str);

        // The catalogue is authoritative, because an operator may have edited
        // it. Only if the catalogue has never seen this price do we fall back to
        // the `{tier}_{term}_{currency}` naming convention, and only for a
        // prefix that is a tier we actually ship.
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if let Some(key) = repo::plan_key_for_price(&mut conn, lookup_key, price_id).await? {
            return Ok(Some(key));
        }
        drop(conn);

        // No guess. Returning Free here would silently downgrade a paying
        // customer on a price we simply failed to recognise; `None` makes the
        // caller keep whatever plan it already had.
        Ok(lookup_key
            .and_then(|key| key.split('_').next())
            .filter(|prefix| Tier::by_key(prefix).is_some())
            .map(str::to_owned))
    }
}

/// The job kind that applies a stored Stripe event.
pub const STRIPE_EVENT_JOB: &str = "billing.stripe_event";

/// The prefix of every `billing.stripe_event` dedupe key.
///
/// Named once and used by both producers — the webhook ingest that enqueues the
/// first job, and the sweeper that re-enqueues a lost one. The sweeper asks the
/// queue "is a job already carrying this event" by this key, so a drift between
/// the two would not fail: it would silently answer "no" every time and enqueue
/// a duplicate on every tick, forever.
pub const STRIPE_EVENT_DEDUPE_PREFIX: &str = "stripe_event:";

/// The dedupe key for one event's job.
#[must_use]
pub fn stripe_event_dedupe_key(event_id: &str) -> String {
    format!("{STRIPE_EVENT_DEDUPE_PREFIX}{event_id}")
}

/// What applying an event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// Handled, for this workspace.
    Processed(Option<WorkspaceId>),
    /// Recorded and acknowledged; this build does not act on it.
    Ignored,
}

fn subscription_to_upsert(row: &repo::SubscriptionRow) -> repo::SubscriptionUpsert {
    repo::SubscriptionUpsert {
        workspace_id: row.workspace_id,
        plan_key: row.plan_key.clone(),
        status: row.status.clone(),
        stripe_customer_id: row.stripe_customer_id.clone(),
        stripe_subscription_id: row.stripe_subscription_id.clone(),
        term: row.term.clone(),
        currency: row.currency.clone(),
        current_period_start: row.current_period_start,
        current_period_end: row.current_period_end,
        trial_end: row.trial_end,
        cancel_at_period_end: row.cancel_at_period_end,
        grace_until: row.grace_until,
        effective_entitlements_until: row.effective_entitlements_until,
        previous_plan_key: row.previous_plan_key.clone(),
    }
}

fn string_field(object: &serde_json::Value, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

fn int_field(object: &serde_json::Value, field: &str) -> i64 {
    object
        .get(field)
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0)
}

/// Read a Unix-second field, following one level of dotted path.
fn timestamp_field(object: &serde_json::Value, field: &str) -> Option<DateTime<Utc>> {
    let value = match field.split_once('.') {
        Some((outer, inner)) => object.get(outer).and_then(|nested| nested.get(inner)),
        None => object.get(field),
    }?;
    value
        .as_i64()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
}

/// Does one candidate digest match `HMAC-SHA256(secret, "{t}.{body}")`?
///
/// The comparison is `Mac::verify_slice`, which is constant time. A byte-wise
/// `==` here would leak how far a forged signature matched, and a signature
/// check with a timing oracle is a signature check with extra steps.
#[cfg(feature = "billing")]
fn signature_matches(secret: &[u8], timestamp: i64, raw_body: &[u8], candidate: &[u8]) -> bool {
    use hmac::{Hmac, KeyInit as _, Mac as _};

    // `new_from_slice` on HMAC accepts any key length and cannot fail; the
    // `Result` exists for fixed-key MACs.
    let Ok(mut mac) = Hmac::<sha2::Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    mac.verify_slice(candidate).is_ok()
}

/// The signature Stripe would send for this body, as lowercase hex.
///
/// Exists so a test can build a genuine `Stripe-Signature` header rather than
/// asserting against a recorded string that no longer proves anything once the
/// signing code changes.
#[cfg(feature = "billing")]
#[must_use]
pub fn sign_payload(secret: &[u8], timestamp: i64, raw_body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit as _, Mac as _};

    let Ok(mut mac) = Hmac::<sha2::Sha256>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    hex::encode(mac.finalize().into_bytes())
}

/// Split a `Stripe-Signature` header into its timestamp and its `v1` digests.
///
/// The header is `t=…,v1=…[,v1=…]`. Several `v1` values appear during a secret
/// rotation, and refusing the second one would make rotation an outage.
#[cfg(feature = "billing")]
fn parse_signature_header(header: &str) -> Result<(i64, Vec<&str>), BillingError> {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", value)) => timestamp = value.parse::<i64>().ok(),
            Some(("v1", value)) => signatures.push(value),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or(BillingError::SignatureInvalid(
        "the header carries no timestamp",
    ))?;
    if signatures.is_empty() {
        return Err(BillingError::SignatureInvalid(
            "the header carries no v1 signature",
        ));
    }
    Ok((timestamp, signatures))
}

// ═══════════════════════════════════════════════════════════════════════════
// The Stripe REST client
// ═══════════════════════════════════════════════════════════════════════════

/// How many Stripe HTTP clients this process has constructed.
///
/// Zero on a self-hosted install, always. Exported so a test can *prove* the
/// self-host promise — "no outbound HTTP client is constructed" — instead of
/// asserting it in a comment that nothing enforces.
#[must_use]
pub fn stripe_clients_constructed() -> u64 {
    STRIPE_CLIENTS.load(Ordering::Relaxed)
}

static STRIPE_CLIENTS: AtomicU64 = AtomicU64::new(0);

/// The Stripe REST API, over `reqwest` and nothing else.
///
/// No SDK crate. The surface we need is six form-encoded `POST`s and two `GET`s;
/// an SDK would add a dependency tree, a release cadence and an API-version
/// coupling in exchange for types we would still have to map onto our own rows.
#[cfg(feature = "billing")]
pub mod stripe {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use secrecy::{ExposeSecret as _, SecretString};

    use super::{BillingError, STRIPE_CLIENTS};

    /// The live API root.
    pub const API_BASE: &str = "https://api.stripe.com";

    /// The API version this code is written against. Sent on every request, so
    /// a Stripe-side default upgrade cannot silently change a payload shape
    /// under a running deployment.
    pub const API_VERSION: &str = "2025-08-27.basil";

    /// `application/x-www-form-urlencoded`, which is the only body shape the
    /// Stripe REST API accepts.
    ///
    /// Written here rather than taken from `reqwest`'s `form()` helper because
    /// that helper lives behind a cargo feature this workspace does not enable,
    /// and one twenty-line encoder is a smaller thing to own than an extra
    /// feature on a dependency every crate shares. `serde_urlencoded`'s rules,
    /// which is what Stripe expects: unreserved characters pass through, space
    /// becomes `+`, everything else is percent-encoded uppercase.
    #[must_use]
    pub fn encode_form(pairs: &[(String, String)]) -> String {
        let mut out = String::new();
        for (key, value) in pairs {
            if !out.is_empty() {
                out.push('&');
            }
            encode_component(&mut out, key);
            out.push('=');
            encode_component(&mut out, value);
        }
        out
    }

    /// Percent-encode one path segment, e.g. the `{id}` in `/v1/prices/{id}`.
    ///
    /// **Not [`encode_form`].** That encoder writes a space as `+`, which is
    /// right in a query string and wrong in a path, where `+` is a literal
    /// plus. A Stripe id is `[A-Za-z0-9_]` in practice, but this value reaches
    /// us out of `plan_price.stripe_price_id`, which an operator writes by
    /// hand — an unencoded `../` or `?` there would rewrite the request path.
    #[must_use]
    pub fn encode_path_segment(value: &str) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(value.len());
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(char::from(byte));
                }
                other => {
                    // Infallible into a String; the result is discarded rather
                    // than unwrapped because the workspace denies `unwrap`.
                    let _ = write!(out, "%{other:02X}");
                }
            }
        }
        out
    }

    fn encode_component(out: &mut String, value: &str) {
        use std::fmt::Write as _;
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(char::from(byte));
                }
                b' ' => out.push('+'),
                other => {
                    // `write!` to a String is infallible; the result is
                    // discarded rather than unwrapped because the workspace
                    // denies `unwrap`.
                    let _ = write!(out, "%{other:02X}");
                }
            }
        }
    }

    /// A configured Stripe client.
    ///
    /// **Constructing one is the act this whole module is gated on.** It happens
    /// only inside [`Client::new`], which increments the counter
    /// [`super::stripe_clients_constructed`] reads.
    #[derive(Debug, Clone)]
    pub struct Client {
        http: Arc<reqwest::Client>,
        secret: SecretString,
        base: String,
    }

    impl Client {
        /// Build a client. Fails only if `reqwest` cannot build a client at all.
        pub fn new(secret: SecretString) -> Result<Self, BillingError> {
            Self::with_base(secret, API_BASE.to_owned())
        }

        /// Build a client against a different root — a mock server in tests, or
        /// an operator's outbound proxy.
        pub fn with_base(secret: SecretString, base: String) -> Result<Self, BillingError> {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent(concat!("outhey/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|error| BillingError::Transport(error.to_string()))?;
            STRIPE_CLIENTS.fetch_add(1, Ordering::Relaxed);
            Ok(Self {
                http: Arc::new(http),
                secret,
                base,
            })
        }

        /// `POST` a form-encoded body and parse the JSON answer.
        ///
        /// `idempotency_key` is sent on every mutating call. Stripe holds one
        /// for 24 hours, which is what makes a retried checkout a no-op rather
        /// than a second subscription.
        pub async fn post(
            &self,
            path: &str,
            form: &[(String, String)],
            idempotency_key: Option<&str>,
        ) -> Result<serde_json::Value, BillingError> {
            let mut request = self
                .http
                .post(format!("{}{path}", self.base))
                .bearer_auth(self.secret.expose_secret())
                .header("Stripe-Version", API_VERSION)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(encode_form(form));
            if let Some(key) = idempotency_key {
                request = request.header("Idempotency-Key", key);
            }
            let response = request
                .send()
                .await
                .map_err(|error| BillingError::Transport(error.to_string()))?;
            Self::parse(response).await
        }

        /// `GET` and parse.
        pub async fn get(&self, path: &str) -> Result<serde_json::Value, BillingError> {
            let response = self
                .http
                .get(format!("{}{path}", self.base))
                .bearer_auth(self.secret.expose_secret())
                .header("Stripe-Version", API_VERSION)
                .send()
                .await
                .map_err(|error| BillingError::Transport(error.to_string()))?;
            Self::parse(response).await
        }

        async fn parse(response: reqwest::Response) -> Result<serde_json::Value, BillingError> {
            let status = response.status();
            let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
            if status.is_success() {
                return Ok(body);
            }
            let message = body
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("no message")
                .to_owned();
            Err(BillingError::Stripe {
                status: status.as_u16(),
                message,
            })
        }
    }
}

#[cfg(feature = "billing")]
impl BillingService {
    /// The configured Stripe client, or a clear refusal.
    ///
    /// **Never called when billing is off**, which is what keeps
    /// [`stripe_clients_constructed`] at zero on a self-hosted install.
    pub fn stripe(&self) -> Result<stripe::Client, BillingError> {
        if !self.enabled() {
            return Err(BillingError::Disabled);
        }
        let secret = self.ctx.config().billing.stripe_secret_key.clone().ok_or(
            BillingError::Unconfigured {
                setting: "STRIPE_SECRET_KEY",
            },
        )?;
        stripe::Client::new(secret)
    }

    /// Create a Checkout Session for a plan.
    ///
    /// Stripe Tax on, address and tax id collected — Stripe Tax cannot compute
    /// without an address, and an agency buyer needs to supply a VAT number to
    /// get reverse charge. The trial, when the tier has one, requires a payment
    /// method up front: that is an anti-abuse decision, because cold-email
    /// tooling attracts throwaway signups and a card is the cheapest friction
    /// available.
    ///
    /// The workspace travels in `metadata`, which is the only binding the
    /// webhook trusts.
    ///
    /// # The price reaches Stripe as a `price_…` and never as anything else
    ///
    /// Stripe's Checkout `line_items[n]` names a price two ways and only two:
    /// `price`, which is a `price_…` id, and `price_data`, which *creates* a
    /// new inline Price from `currency`, `unit_amount`, `recurring` and
    /// `product`/`product_data`. **There is no `lookup_key` on either.** This
    /// code used to send `line_items[0][price_data][lookup_key]` whenever the
    /// row carried no id — which is every row a seeded instance has — and
    /// Stripe rejects the parameter, so the one path a real instance takes was
    /// the one that could not work.
    ///
    /// The fix is to resolve the lookup key into a real price id first
    /// ([`Self::resolve_checkout_price`]), which is Stripe's own documented
    /// pattern for lookup keys and the only reading of research-pricing.md
    /// §4.1's "resolve by `lookup_key`, never by `price_…`" that Checkout
    /// actually accepts. Building a valid `price_data` instead was rejected:
    /// `product_data` creates a *new Stripe Product per session*, so a month of
    /// sales leaves hundreds of duplicate "Growth" products, revenue reporting
    /// by product stops meaning anything, and the price audit's Stripe leg —
    /// which looks up `growth_monthly_usd` — would correctly report that
    /// nothing answers to the catalogue's lookup keys.
    ///
    /// # It adds a Stripe round trip and no new failure mode
    ///
    /// `src/cli/run.rs` rejects putting the *price audit* in front of
    /// checkout, on the grounds that it would refuse a sale
    /// Stripe would have accepted whenever Stripe was merely slow. This is not
    /// that. The session cannot be created without a price id, so if the `GET`
    /// fails the `POST` after it would have failed too: the round trip is on
    /// the critical path because the data is, not because a check was added.
    pub async fn create_checkout_session(
        &self,
        workspace: WorkspaceId,
        request: &CheckoutRequest,
    ) -> Result<CheckoutSession, BillingError> {
        let tier = Tier::by_key(&request.plan_key)
            .ok_or_else(|| BillingError::UnknownPlan(request.plan_key.clone()))?;
        if tier.key == Tier::ENTERPRISE.key {
            // Quote-driven, and never in Checkout.
            return Err(BillingError::UnknownPlan(request.plan_key.clone()));
        }

        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let price = repo::find_price(&mut conn, &request.plan_key, &request.term, "usd")
            .await?
            .ok_or_else(|| BillingError::UnknownPlan(request.plan_key.clone()))?;
        drop(conn);

        let existing = self.subscription_for(workspace).await?;
        let customer = existing
            .as_ref()
            .and_then(|s| s.stripe_customer_id.as_deref());

        Self::checkout_against(&self.stripe()?, workspace, tier, &price, customer, request).await
    }

    /// The Stripe half of [`Self::create_checkout_session`], with every row it
    /// needs already read.
    ///
    /// Split out so it can be driven end to end against a mock Stripe: the
    /// database read above needs Postgres and this does not, and the branch
    /// this whole work package is about — a row whose `stripe_price_id` is
    /// `None` — is reachable here with nothing but a `PlanPriceRow` literal.
    async fn checkout_against(
        client: &stripe::Client,
        workspace: WorkspaceId,
        tier: Tier,
        price: &repo::PlanPriceRow,
        customer: Option<&str>,
        request: &CheckoutRequest,
    ) -> Result<CheckoutSession, BillingError> {
        let price_id = Self::resolve_checkout_price(client, price).await?;
        let form = Self::checkout_form(workspace, tier, &price_id, customer, request);

        let idempotency = format!(
            "checkout:{}:{}:{}",
            workspace.as_uuid(),
            tier.key,
            request.term
        );
        let body = client
            .post("/v1/checkout/sessions", &form, Some(&idempotency))
            .await?;

        let url = body
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or(BillingError::PayloadInvalid("the session carries no url"))?
            .to_owned();
        let id = body
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        Ok(CheckoutSession { id, url })
    }

    /// The `price_…` this line item must carry.
    ///
    /// A pinned `stripe_price_id` wins — an operator who wrote one meant it.
    /// Otherwise the row's `lookup_key` is resolved through the same
    /// `GET /v1/prices?lookup_keys[]=…&active=true` the audit uses, so checkout
    /// and the audit can never be looking at different prices.
    async fn resolve_checkout_price(
        client: &stripe::Client,
        price: &repo::PlanPriceRow,
    ) -> Result<String, BillingError> {
        if let Some(id) = price.stripe_price_id.as_deref() {
            return Ok(id.to_owned());
        }
        let found = Self::fetch_prices(client, price).await?;
        Self::judge_checkout_price(price, &found)
    }

    /// Pick the one active price that answered, or refuse and say why.
    ///
    /// Pure, and separate from the fetch, because no test anywhere can put a
    /// real `api.stripe.com` behind that call — the judgement must still be
    /// exercised, exactly as `billing_prices.rs` splits fetch from verdict.
    /// Two refusals, both deliberate:
    ///
    /// * **None.** The operator has not created the Stripe Price. Selling
    ///   anyway is impossible, so this is the honest error rather than a
    ///   `500` from Stripe.
    /// * **More than one.** Which price Checkout would resolve is undefined,
    ///   and one of them is almost certainly the stale one. Picking the first
    ///   would be picking an amount at random — this is exactly what
    ///   [`prices::PriceOutcome::Ambiguous`] reports and it must not be silently
    ///   resolved here when the audit refuses to resolve it there.
    fn judge_checkout_price(
        price: &repo::PlanPriceRow,
        found: &[prices::StripePrice],
    ) -> Result<String, BillingError> {
        match found {
            [] => Err(BillingError::PriceUnresolvable {
                lookup_key: price.lookup_key.clone(),
                detail: "Stripe holds no active price under that lookup key".to_owned(),
            }),
            [only] => Ok(only.id.clone()),
            many => Err(BillingError::PriceUnresolvable {
                lookup_key: price.lookup_key.clone(),
                detail: format!(
                    "{} active Stripe prices answer to that lookup key ({}); which one Checkout \
                     would charge is not defined",
                    many.len(),
                    many.iter()
                        .map(|found| found.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            }),
        }
    }

    /// The form body `POST /v1/checkout/sessions` receives.
    ///
    /// Pure and separate so a test can read every parameter that would reach
    /// Stripe without a network, which is the only way the absence of a
    /// parameter — `price_data`, here — can be asserted at all.
    fn checkout_form(
        workspace: WorkspaceId,
        tier: Tier,
        price_id: &str,
        customer: Option<&str>,
        request: &CheckoutRequest,
    ) -> Vec<(String, String)> {
        let mut form: Vec<(String, String)> = vec![
            ("mode".to_owned(), "subscription".to_owned()),
            ("success_url".to_owned(), request.success_url.clone()),
            ("cancel_url".to_owned(), request.cancel_url.clone()),
            // The resolved `price_…`. Never `price_data`: see
            // `create_checkout_session`.
            ("line_items[0][price]".to_owned(), price_id.to_owned()),
            ("line_items[0][quantity]".to_owned(), "1".to_owned()),
            ("automatic_tax[enabled]".to_owned(), "true".to_owned()),
            (
                "billing_address_collection".to_owned(),
                "required".to_owned(),
            ),
            ("tax_id_collection[enabled]".to_owned(), "true".to_owned()),
            ("customer_update[address]".to_owned(), "auto".to_owned()),
            ("customer_update[name]".to_owned(), "auto".to_owned()),
            (
                "metadata[workspace_id]".to_owned(),
                workspace.as_uuid().to_string(),
            ),
            ("metadata[plan_key]".to_owned(), tier.key.to_owned()),
            (
                "subscription_data[metadata][workspace_id]".to_owned(),
                workspace.as_uuid().to_string(),
            ),
            (
                "subscription_data[metadata][plan_key]".to_owned(),
                tier.key.to_owned(),
            ),
        ];

        if let Some(customer) = customer {
            form.push(("customer".to_owned(), customer.to_owned()));
        }
        if tier.trial_days > 0 {
            form.push((
                "subscription_data[trial_period_days]".to_owned(),
                tier.trial_days.to_string(),
            ));
            form.push((
                "subscription_data[trial_settings][end_behavior][missing_payment_method]"
                    .to_owned(),
                "cancel".to_owned(),
            ));
            form.push(("payment_method_collection".to_owned(), "always".to_owned()));
        }
        if let Some(code) = request.promotion_code.as_deref() {
            form.push(("discounts[0][promotion_code]".to_owned(), code.to_owned()));
        }
        form
    }

    /// Deep-link into the Stripe customer portal.
    ///
    /// The portal configuration itself is created idempotently at deploy and is
    /// **never exposed to the client** — the browser gets a session URL and
    /// nothing else.
    pub async fn create_portal_session(
        &self,
        workspace: WorkspaceId,
        return_url: &str,
    ) -> Result<String, BillingError> {
        if !self.ctx.config().billing.portal_enabled {
            return Err(BillingError::Unconfigured {
                setting: "TP_BILLING_PORTAL_ENABLED",
            });
        }
        let customer = self
            .subscription_for(workspace)
            .await?
            .and_then(|s| s.stripe_customer_id)
            .ok_or(BillingError::Unconfigured {
                setting: "the workspace has no Stripe customer yet",
            })?;

        let form = vec![
            ("customer".to_owned(), customer),
            ("return_url".to_owned(), return_url.to_owned()),
        ];
        let body = self
            .stripe()?
            .post("/v1/billing_portal/sessions", &form, None)
            .await?;
        body.get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or(BillingError::PayloadInvalid("the session carries no url"))
    }

    /// Ship one hour of one metric to a Stripe meter.
    ///
    /// `identifier` is the deduplication guarantee: Stripe keys on it, so a
    /// retried or double-run shipper cannot double-bill. **Included allowances
    /// are not subtracted before shipping** — the true total goes up and the
    /// graduated `$0` first tier absorbs the allowance, because doing the
    /// subtraction in application code is the classic way to end up with an
    /// invoice that disagrees with the usage page.
    pub async fn ship_meter_event(&self, row: &repo::MeterOutboxRow) -> Result<(), BillingError> {
        let form = vec![
            ("event_name".to_owned(), row.metric.clone()),
            ("identifier".to_owned(), row.identifier.clone()),
            (
                "timestamp".to_owned(),
                row.bucket_hour.timestamp().to_string(),
            ),
            (
                "payload[stripe_customer_id]".to_owned(),
                row.stripe_customer_id.clone(),
            ),
            ("payload[value]".to_owned(), row.value.to_string()),
        ];
        self.stripe()?
            .post("/v1/billing/meter_events", &form, Some(&row.identifier))
            .await?;
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// The price audit — the only leg of pricing that touches money
// ═══════════════════════════════════════════════════════════════════════════

/// How long the whole audit may spend talking to Stripe.
///
/// A budget for the *audit*, not a per-request timeout: the client already has
/// one of those, and eight prices at thirty seconds each would let a degraded
/// Stripe hold an operator's terminal — or a boot-time background task — for
/// four minutes. When the budget runs out the remaining prices are reported as
/// *not compared*, with that as the reason. Never as passing.
pub const PRICE_AUDIT_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

impl BillingService {
    /// Compare the shipped catalogue against `plan_price` and against Stripe.
    ///
    /// # Why this is the check that matters
    ///
    /// `entitlement.rs` is what the app believes, `pricing.astro` is what the
    /// visitor was shown, and a Stripe Price object is what the card is
    /// debited. Only the last one moves money, and only the last one has legal
    /// effect: a customer shown $79 and debited $99 is a chargeback, and in the
    /// EU the displayed price is the offer. This is the only code in the
    /// repository that looks at the third column.
    ///
    /// # It always answers, and it never lies about what it did
    ///
    /// Two comparisons, reported separately
    /// ([`prices::PriceLeg`]):
    ///
    /// * **Catalogue.** The `plan_price` rows against the compiled tier table.
    ///   Needs the database and nothing else, and it is the leg that decides
    ///   what [`Self::create_checkout_session`] actually sells — checkout
    ///   resolves the price through that row, so a row an operator edited to
    ///   $99 sells at $99 however right the Rust table is.
    /// * **Stripe.** The Stripe Price behind each row against the same tier
    ///   table. Needs a live secret key and a network.
    ///
    /// Whatever cannot be reached is reported as *not compared*, carrying the
    /// reason, and never as clean. A self-hosted instance gets one
    /// [`prices::PriceOutcome::NotAudited`] per catalogue price and no I/O of
    /// any kind: [`Self::enabled`] is the first branch, so no Stripe client is
    /// constructed and `stripe_clients_constructed()` stays at zero.
    #[cfg_attr(
        not(feature = "billing"),
        allow(
            clippy::unused_async,
            reason = "the signature is the same in both builds; a build without the feature has \
                      nothing to await, and a caller that had to know which build it was in would \
                      be a second place the feature gate could be got wrong"
        )
    )]
    pub async fn audit_prices(&self) -> Result<prices::PriceAudit, BillingError> {
        if !self.enabled() {
            return Ok(Self::price_audit_skipped(
                "billing is disabled on this instance (TP_BILLING_ENABLED=false), so nothing is \
                 sold and there is no Stripe price to compare",
            ));
        }

        #[cfg(feature = "billing")]
        {
            self.audit_prices_enabled().await
        }
        // Unreachable in practice — `enabled()` is `cfg!(feature = "billing")
        // && …`, so the branch above already returned. Written out rather than
        // `unreachable!()` because the workspace denies panics, and a build
        // without the feature must still compile this function.
        #[cfg(not(feature = "billing"))]
        {
            Ok(Self::price_audit_skipped(
                "this binary was built without the `billing` cargo feature, so no Stripe code is \
                 linked into it",
            ))
        }
    }

    /// One *not compared* finding per catalogue price, for both legs.
    ///
    /// The shape matters: an empty audit would render as "nothing wrong", and
    /// "there was nothing to check" and "I did not check" are different
    /// sentences.
    fn price_audit_skipped(why: &str) -> prices::PriceAudit {
        let mut findings = Vec::new();
        for expected in prices::catalogue_expectations() {
            for leg in [prices::PriceLeg::Catalogue, prices::PriceLeg::Stripe] {
                findings.push(prices::finding(
                    leg,
                    &expected,
                    prices::PriceOutcome::NotAudited {
                        why: why.to_owned(),
                    },
                ));
            }
        }
        prices::PriceAudit { findings }
    }
}

#[cfg(feature = "billing")]
impl BillingService {
    /// [`Self::audit_prices`] once billing is known to be on.
    async fn audit_prices_enabled(&self) -> Result<prices::PriceAudit, BillingError> {
        let expectations = prices::catalogue_expectations();

        // ── leg one: the rows checkout resolves through ─────────────────────
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let mut rows: Vec<repo::PlanPriceRow> = Vec::new();
        for tier in Tier::CLOUD {
            rows.extend(repo::prices_for_plan(&mut conn, tier.key).await?);
        }
        drop(conn);

        let mut findings = Vec::with_capacity(expectations.len().saturating_mul(2));
        for expected in &expectations {
            let row = Self::matching_row(&rows, expected);
            findings.push(prices::judge_catalogue_row(
                expected,
                row.map(|row| row.unit_amount_cents),
            ));
        }

        // ── leg two: what the card is debited ───────────────────────────────
        let client = match self.stripe() {
            Ok(client) => client,
            Err(BillingError::Unconfigured { setting }) => {
                for expected in &expectations {
                    findings.push(prices::finding(
                        prices::PriceLeg::Stripe,
                        expected,
                        prices::PriceOutcome::NotAudited {
                            why: format!(
                                "{setting} is not set, so the price Stripe would charge cannot be \
                                 read"
                            ),
                        },
                    ));
                }
                return Ok(prices::PriceAudit { findings });
            }
            Err(error) => return Err(error),
        };

        let deadline = tokio::time::Instant::now() + PRICE_AUDIT_BUDGET;
        for expected in &expectations {
            findings.push(
                self.audit_one_price(&client, expected, &rows, deadline)
                    .await,
            );
        }

        Ok(prices::PriceAudit { findings })
    }

    /// The Stripe leg for one catalogue price.
    async fn audit_one_price(
        &self,
        client: &stripe::Client,
        expected: &prices::ExpectedPrice,
        rows: &[repo::PlanPriceRow],
        deadline: tokio::time::Instant,
    ) -> prices::PriceFinding {
        let stripe_leg = prices::PriceLeg::Stripe;

        if !expected.sold_through_checkout {
            // research-pricing.md §4.1: Enterprise prices are created per deal
            // as `enterprise_<account>_<term>`, and `create_checkout_session`
            // refuses the tier outright. Looking for `enterprise_monthly_usd`
            // would fail every correctly configured cloud instance.
            return prices::finding(
                stripe_leg,
                expected,
                prices::PriceOutcome::NotAudited {
                    why: "Enterprise is quoted per deal and never sold through Checkout, so no \
                          catalogue-named Stripe price exists for it"
                        .to_owned(),
                },
            );
        }

        let Some(row) = Self::matching_row(rows, expected) else {
            // The catalogue leg already reported this as a failure; saying it
            // twice would double-count one fault.
            return prices::finding(
                stripe_leg,
                expected,
                prices::PriceOutcome::NotAudited {
                    why: "there is no active `plan_price` row naming a Stripe price to read"
                        .to_owned(),
                },
            );
        };

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return prices::finding(
                stripe_leg,
                expected,
                prices::PriceOutcome::Unreachable {
                    detail: format!(
                        "the {}s audit budget elapsed before this price was read",
                        PRICE_AUDIT_BUDGET.as_secs()
                    ),
                },
            );
        }

        let identity = Self::price_identity(row);
        match tokio::time::timeout(remaining, Self::fetch_prices(client, row)).await {
            Ok(Ok(found)) => prices::judge_stripe(expected, &identity, &found),
            Ok(Err(error)) => prices::finding(
                stripe_leg,
                expected,
                prices::PriceOutcome::Unreachable {
                    detail: error.to_string(),
                },
            ),
            Err(_elapsed) => prices::finding(
                stripe_leg,
                expected,
                prices::PriceOutcome::Unreachable {
                    detail: format!(
                        "the {}s audit budget elapsed while reading {identity}",
                        PRICE_AUDIT_BUDGET.as_secs()
                    ),
                },
            ),
        }
    }

    /// Read the Stripe price (or prices) one `plan_price` row names.
    ///
    /// **`lookup_key` first**, because that is how checkout resolves and
    /// therefore what has to be right: `create_checkout_session` only sends a
    /// `price_…` when the row carries one, and falls back to the lookup key
    /// otherwise. Auditing the id when checkout would use the key would audit
    /// something nobody buys.
    ///
    /// Returns every **active** price that answered, so more than one is
    /// reported as ambiguous rather than silently resolved to the first.
    ///
    /// The lookup-key query filters on `active`, exactly as checkout's
    /// `find_price` does, because Stripe moves a `lookup_key` off the old price
    /// when it is transferred — an archived price cannot still hold one. That
    /// makes [`prices::PriceFault::Inactive`] reachable only through a pinned
    /// `stripe_price_id`, which is the one case where an archived price can
    /// still be named.
    async fn fetch_prices(
        client: &stripe::Client,
        row: &repo::PlanPriceRow,
    ) -> Result<Vec<prices::StripePrice>, BillingError> {
        if let Some(id) = row.stripe_price_id.as_deref() {
            // A pinned id is fetched directly; `GET /v1/prices/{id}` answers
            // with the object, not a list, and a 404 becomes `Stripe { 404 }`.
            let path = format!("/v1/prices/{}", stripe::encode_path_segment(id));
            return match client.get(&path).await {
                Ok(body) => prices::parse_price(&body)
                    .map(|price| vec![price])
                    .map_err(|error| BillingError::PriceUnreadable(error.to_string())),
                Err(BillingError::Stripe { status: 404, .. }) => Ok(Vec::new()),
                Err(error) => Err(error),
            };
        }

        let query = stripe::encode_form(&[
            ("lookup_keys[]".to_owned(), row.lookup_key.clone()),
            ("active".to_owned(), "true".to_owned()),
            // Two is enough to detect ambiguity and cheaper than ten.
            ("limit".to_owned(), "2".to_owned()),
        ]);
        let body = client.get(&format!("/v1/prices?{query}")).await?;
        prices::parse_price_list(&body)
            .map_err(|error| BillingError::PriceUnreadable(error.to_string()))
    }

    /// How the audit will name the identity it looked up, in a report.
    fn price_identity(row: &repo::PlanPriceRow) -> String {
        row.stripe_price_id.as_deref().map_or_else(
            || format!("lookup_key `{}`", row.lookup_key),
            |id| format!("price id `{id}`"),
        )
    }

    /// The active `plan_price` row for one expectation, if there is one.
    fn matching_row<'rows>(
        rows: &'rows [repo::PlanPriceRow],
        expected: &prices::ExpectedPrice,
    ) -> Option<&'rows repo::PlanPriceRow> {
        rows.iter().find(|row| {
            row.active
                && row.plan_key == expected.plan_key
                && row.term == expected.term.as_str()
                && row.currency.eq_ignore_ascii_case(&expected.currency)
        })
    }
}

/// What `POST /billing/checkout_sessions` asks for.
#[derive(Debug, Clone)]
pub struct CheckoutRequest {
    /// The plan to buy.
    pub plan_key: String,
    /// `monthly` or `annual`.
    pub term: String,
    /// Where Stripe sends the browser on success.
    pub success_url: String,
    /// Where Stripe sends the browser on abandonment.
    pub cancel_url: String,
    /// An optional promotion code.
    pub promotion_code: Option<String>,
}

/// What it returns.
#[derive(Debug, Clone)]
pub struct CheckoutSession {
    /// Stripe's `cs_…` id.
    pub id: String,
    /// The hosted page.
    pub url: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(unix: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(unix, 0).unwrap_or_default()
    }

    fn entitlement_row(status: &str) -> repo::EntitlementRow {
        repo::EntitlementRow {
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::nil()),
            plan_key: "growth".to_owned(),
            status: status.to_owned(),
            emails_limit: Some(250_000),
            contacts_limit: Some(50_000),
            workspaces_limit: Some(5),
            mailboxes_limit: None,
            seats_limit: None,
            features: vec!["support_standard".to_owned()],
            hard_stop: false,
            read_only: false,
            banner: None,
            effective_until: None,
            grace_until: None,
            source: "stripe".to_owned(),
            override_note: None,
            resolved_at: at(1_770_000_000),
        }
    }

    #[test]
    fn a_calendar_month_is_half_open_and_wraps_the_year() {
        let (start, end) = calendar_month(at(1_767_312_000)); // 2026-01-02
        assert_eq!(start.month(), 1);
        assert_eq!(end.month(), 2);
        assert!(end > start);

        // December must roll into next January, not into month 13.
        let december = Utc
            .with_ymd_and_hms(2026, 12, 15, 12, 0, 0)
            .single()
            .unwrap_or_default();
        let (start, end) = calendar_month(december);
        assert_eq!(start.month(), 12);
        assert_eq!(end.year(), 2027);
        assert_eq!(end.month(), 1);
    }

    #[test]
    fn grace_is_re_evaluated_against_now_not_against_the_stored_row() {
        let mut row = entitlement_row("past_due");
        row.grace_until = Some(at(1_770_600_000));
        row.read_only = false;

        let inside = BillingService::resolve_row(&row, at(1_770_000_000));
        assert!(
            inside.may_write(),
            "inside grace nothing changes but a banner"
        );
        assert_eq!(inside.banner, Some(Banner::PaymentFailed));

        let outside = BillingService::resolve_row(&row, at(1_770_600_001));
        assert!(
            !outside.may_write(),
            "a row written during grace must not keep granting capacity a week later"
        );
        assert_eq!(outside.banner, Some(Banner::ReadOnly));
    }

    #[test]
    fn a_mid_cycle_downgrade_honours_the_old_capacity_until_the_period_ends() {
        // Stripe's portal applied a downgrade to Starter immediately; the
        // customer paid for Growth through the end of the period.
        let mut row = entitlement_row("active");
        row.plan_key = "growth".to_owned();
        row.emails_limit = Some(25_000);
        row.contacts_limit = Some(5_000);
        row.effective_until = Some(at(1_770_600_000));

        let during = BillingService::resolve_row(&row, at(1_770_000_000));
        assert_eq!(
            during.limits.monthly_sends,
            Some(250_000),
            "dropping to the lower ceiling mid-cycle can put stored contacts \
             over the limit with no clean remedy"
        );

        let after = BillingService::resolve_row(&row, at(1_770_600_001));
        assert_eq!(after.limits.monthly_sends, Some(25_000));
    }

    #[test]
    fn transitions_are_decided_by_rank_not_by_a_hardcoded_order() {
        assert_eq!(
            BillingService::transition("starter", "growth"),
            Transition::Upgrade
        );
        assert_eq!(
            BillingService::transition("scale", "starter"),
            Transition::Downgrade
        );
        assert_eq!(
            BillingService::transition("growth", "growth"),
            Transition::Same
        );
    }

    #[test]
    fn an_upgrade_prorates_immediately_and_a_downgrade_does_not() {
        assert_eq!(
            Transition::Upgrade.proration_behavior(),
            "create_prorations"
        );
        assert!(Transition::Upgrade.is_immediate());
        assert_eq!(
            Transition::Downgrade.proration_behavior(),
            "none",
            "prorating a downgrade invites refund-cycling"
        );
        assert!(!Transition::Downgrade.is_immediate());
    }

    #[test]
    fn unlimited_beats_any_number_when_two_limits_are_merged() {
        assert_eq!(larger(Some(10), Some(20)), Some(20));
        assert_eq!(larger(None, Some(20)), None);
        assert_eq!(larger(Some(10), None), None);
    }

    #[test]
    fn every_credit_kind_maps_to_a_metric() {
        for kind in repo::CREDIT_KINDS {
            assert!(
                credit_metric(kind).is_some(),
                "`{kind}` spends real money but reaches no meter"
            );
        }
        assert!(credit_metric("not_a_kind").is_none());
    }

    #[test]
    fn the_period_falls_back_to_the_calendar_month_without_a_subscription() {
        let now = at(1_770_000_000);
        let (start, end) = BillingService::period_for(None, now);
        assert_eq!((start, end), calendar_month(now));
    }

    #[cfg(feature = "billing")]
    #[test]
    fn a_signature_header_is_parsed_into_its_timestamp_and_digests() {
        let (timestamp, signatures) =
            parse_signature_header("t=1770000000,v1=abc,v0=ignored,v1=def")
                .expect("a well-formed header parses");
        assert_eq!(timestamp, 1_770_000_000);
        assert_eq!(
            signatures,
            vec!["abc", "def"],
            "several v1 values appear during a secret rotation; refusing the \
             second would make rotation an outage"
        );
    }

    #[cfg(feature = "billing")]
    #[test]
    fn a_header_with_no_timestamp_or_no_signature_is_refused() {
        assert!(parse_signature_header("v1=abc").is_err());
        assert!(parse_signature_header("t=1770000000").is_err());
        assert!(parse_signature_header("").is_err());
    }

    #[test]
    fn a_dotted_timestamp_path_reads_one_level_down() {
        let object = serde_json::json!({
            "status_transitions": { "finalized_at": 1_770_000_000_i64 },
            "period_start": 1_769_000_000_i64,
        });
        assert_eq!(
            timestamp_field(&object, "status_transitions.finalized_at"),
            Some(at(1_770_000_000))
        );
        assert_eq!(
            timestamp_field(&object, "period_start"),
            Some(at(1_769_000_000))
        );
        assert_eq!(timestamp_field(&object, "absent"), None);
    }

    #[test]
    fn the_catalogue_seed_prices_every_sellable_tier_by_lookup_key() {
        let starter = price_rows(Tier::STARTER);
        assert_eq!(starter.len(), 2);
        assert!(
            starter.iter().all(|p| p.stripe_price_id.is_none()),
            "a hardcoded price id would mean a price change needs a deploy"
        );
        assert_eq!(
            starter.first().map(|p| p.lookup_key.as_str()),
            Some("starter_monthly_usd")
        );
        assert!(
            price_rows(Tier::FREE).is_empty(),
            "Free has nothing to charge for"
        );
    }

    #[test]
    fn the_seeded_plan_carries_the_tier_numbers_unchanged() {
        let plan = plan_upsert(Tier::GROWTH);
        assert_eq!(plan.emails_included, Some(250_000));
        assert_eq!(plan.contacts_included, Some(50_000));
        assert_eq!(
            plan.mailboxes_included, None,
            "NULL is unlimited; a very large number is not the same thing"
        );
        assert_eq!(plan.overage_email_per_k_cents, Some(16));
    }

    // ── checkout, on the row a seeded instance actually has ─────────────────
    //
    // Every test below drives `stripe_price_id: None`, which is what
    // `price_rows` writes and therefore the only shape a seeded instance ever
    // holds. The `Some(id)` branch was the only one that worked, and it is the
    // one nothing in production takes.

    #[cfg(feature = "billing")]
    #[expect(
        clippy::expect_used,
        reason = "a unit test that cannot panic cannot fail"
    )]
    mod checkout {
        use super::super::{
            BillingError, BillingService, CheckoutRequest, Tier, WorkspaceId, price_rows, prices,
            repo, stripe,
        };

        /// The row `seed_catalogue` writes for Growth monthly: a lookup key and
        /// **no** `stripe_price_id`.
        fn seeded_row() -> repo::PlanPriceRow {
            let row = price_rows(Tier::GROWTH)
                .into_iter()
                .find(|row| row.term == "monthly")
                .expect("the seeder writes a monthly row for Growth");
            assert_eq!(
                row.stripe_price_id, None,
                "the whole defect lives on this branch; a fixture that pins an \
                 id would test the path that already worked"
            );
            row
        }

        fn request() -> CheckoutRequest {
            CheckoutRequest {
                plan_key: Tier::GROWTH.key.to_owned(),
                term: "monthly".to_owned(),
                success_url: "https://app.example.com/billing?ok=1".to_owned(),
                cancel_url: "https://app.example.com/billing".to_owned(),
                promotion_code: None,
            }
        }

        fn stripe_price(id: &str) -> prices::StripePrice {
            prices::StripePrice {
                id: id.to_owned(),
                lookup_key: Some("growth_monthly_usd".to_owned()),
                active: Some(true),
                currency: "usd".to_owned(),
                unit_amount: Some(7_900),
                billing_scheme: Some("per_unit".to_owned()),
                currency_options: Vec::new(),
                recurring_interval: Some("month".to_owned()),
                recurring_interval_count: Some(1),
                usage_type: Some("licensed".to_owned()),
            }
        }

        #[test]
        fn a_seeded_row_resolves_to_the_one_active_price_stripe_returned() {
            let row = seeded_row();
            let resolved =
                BillingService::judge_checkout_price(&row, &[stripe_price("price_1QGrowth")]);
            assert_eq!(resolved.ok(), Some("price_1QGrowth".to_owned()));
        }

        #[test]
        fn no_stripe_price_is_refused_and_names_the_lookup_key_to_search_for() {
            // Catches: falling back to `price_data`, to a hardcoded id, or to
            // an opaque 500. The operator's only handle on this is the lookup
            // key, so the error has to carry it.
            let row = seeded_row();
            let error = BillingService::judge_checkout_price(&row, &[])
                .expect_err("no price means no session");
            let text = error.to_string();
            assert!(text.contains("growth_monthly_usd"), "{text}");
            assert!(
                matches!(error, BillingError::PriceUnresolvable { .. }),
                "{error:?}"
            );
        }

        #[test]
        fn two_active_prices_are_refused_rather_than_one_being_picked_at_random() {
            // Catches: `found.first()`. One of two prices under a lookup key is
            // almost always the stale one, and picking silently is choosing an
            // amount to charge by list order.
            let row = seeded_row();
            let error = BillingService::judge_checkout_price(
                &row,
                &[stripe_price("price_current"), stripe_price("price_stale")],
            )
            .expect_err("ambiguity must not resolve itself");
            let text = error.to_string();
            assert!(
                text.contains("price_current") && text.contains("price_stale"),
                "{text}"
            );
        }

        #[test]
        fn the_form_names_a_price_id_and_carries_no_price_data_at_all() {
            // **The defect.** `line_items[0][price_data][lookup_key]` is not a
            // parameter Stripe's Checkout API has: `price_data` takes currency,
            // unit_amount, recurring and product/product_data, and nothing in
            // it is a lookup key. Sending it is a 400 from Stripe on the only
            // path a seeded instance takes.
            let workspace = WorkspaceId::new();
            let form = BillingService::checkout_form(
                workspace,
                Tier::GROWTH,
                "price_1QGrowth",
                None,
                &request(),
            );

            assert!(
                form.iter()
                    .any(|(key, value)| key == "line_items[0][price]" && value == "price_1QGrowth"),
                "the line item must name a resolved price id: {form:?}"
            );
            assert!(
                !form.iter().any(|(key, _)| key.contains("price_data")),
                "`price_data` is how the old code smuggled a lookup key into a \
                 parameter Stripe does not accept: {form:?}"
            );
            assert!(
                !form.iter().any(|(key, value)| key.contains("lookup_key")
                    || value == "growth_monthly_usd"),
                "a lookup key must never reach Stripe's Checkout API in any \
                 field; it is resolved before the POST: {form:?}"
            );

            // …and the rest of the session is unchanged, so the assertions
            // above are about the price and not about a rewritten form.
            for expected in [
                ("mode", "subscription"),
                ("line_items[0][quantity]", "1"),
                ("automatic_tax[enabled]", "true"),
                ("tax_id_collection[enabled]", "true"),
                ("metadata[plan_key]", "growth"),
                ("subscription_data[metadata][plan_key]", "growth"),
                // Growth has a 14-day trial, and it demands a card up front.
                ("subscription_data[trial_period_days]", "14"),
                ("payment_method_collection", "always"),
            ] {
                assert!(
                    form.iter()
                        .any(|(key, value)| key == expected.0 && value == expected.1),
                    "{expected:?} is missing from {form:?}"
                );
            }
            assert!(
                form.iter().any(
                    |(key, value)| key == "subscription_data[metadata][workspace_id]"
                        && value == &workspace.as_uuid().to_string()
                ),
                "the webhook trusts nothing but this binding: {form:?}"
            );
        }

        #[test]
        fn a_tier_with_no_trial_asks_for_no_trial() {
            // Catches a form builder that hardcodes the trial block: Scale
            // hands a stranger a million sends a month and deliberately has
            // none.
            let form = BillingService::checkout_form(
                WorkspaceId::new(),
                Tier::SCALE,
                "price_scale",
                Some("cus_existing"),
                &request(),
            );
            assert!(
                !form.iter().any(|(key, _)| key.contains("trial")),
                "{form:?}"
            );
            assert!(
                form.iter()
                    .any(|(key, value)| key == "customer" && value == "cus_existing"),
                "an existing customer must be reused, or the buyer gets a \
                 second Stripe customer: {form:?}"
            );
        }

        /// Install the rustls provider `reqwest` needs.
        ///
        /// The binary does this as the first statement of `main` because
        /// `reqwest` is built with `rustls-no-provider` and panics on
        /// `Client::build()` otherwise. A test has no `main`, and two tests in
        /// one process race, so this is idempotent by design:
        /// `install_default` returns `Err` when one is already installed and
        /// that is the success case here.
        fn install_crypto_provider() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }

        /// The whole Stripe conversation a seeded instance has, against a mock
        /// Stripe.
        ///
        /// This is as close to the real thing as this environment allows: a
        /// real `reqwest` client, real form encoding, a real HTTP server, and
        /// the exact `PlanPriceRow` the seeder writes. The only thing it does
        /// not prove is that api.stripe.com agrees — see the note at the foot
        /// of `tests/billing_checkout_seeded.rs`.
        #[tokio::test]
        async fn a_seeded_row_produces_a_session_and_stripe_is_sent_a_price_id() {
            use secrecy::SecretString;
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, MockServer, ResponseTemplate};

            install_crypto_provider();
            let server = MockServer::start().await;

            // `GET /v1/prices?lookup_keys[]=growth_monthly_usd&active=true`
            Mock::given(method("GET"))
                .and(path("/v1/prices"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "object": "list",
                    "data": [{
                        "id": "price_1QGrowthMonthly",
                        "object": "price",
                        "active": true,
                        "billing_scheme": "per_unit",
                        "currency": "usd",
                        "lookup_key": "growth_monthly_usd",
                        "recurring": {
                            "interval": "month", "interval_count": 1, "usage_type": "licensed"
                        },
                        "unit_amount": 7900
                    }]
                })))
                .mount(&server)
                .await;

            Mock::given(method("POST"))
                .and(path("/v1/checkout/sessions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "id": "cs_test_123",
                    "object": "checkout.session",
                    "url": "https://checkout.stripe.com/c/pay/cs_test_123"
                })))
                .mount(&server)
                .await;

            let client =
                stripe::Client::with_base(SecretString::from("sk_test_notasecret"), server.uri())
                    .expect("a client against the mock");

            let workspace = WorkspaceId::new();
            let session = BillingService::checkout_against(
                &client,
                workspace,
                Tier::GROWTH,
                &seeded_row(),
                None,
                &request(),
            )
            .await
            .expect(
                "a seeded row must produce a session; before this fix it sent \
                 `line_items[0][price_data][lookup_key]`, which Stripe rejects",
            );
            assert_eq!(session.id, "cs_test_123");
            assert!(session.url.starts_with("https://checkout.stripe.com/"));

            let requests = server
                .received_requests()
                .await
                .expect("the mock records requests");
            assert_eq!(requests.len(), 2, "one lookup, one session");

            let lookup = requests.first().expect("the lookup");
            let query = lookup.url.query().unwrap_or_default();
            assert!(
                query.contains("lookup_keys") && query.contains("growth_monthly_usd"),
                "the lookup key must be what is resolved, not a hardcoded id: {query}"
            );

            let post = requests.get(1).expect("the session");
            let body = String::from_utf8_lossy(&post.body).into_owned();
            assert!(
                body.contains("line_items%5B0%5D%5Bprice%5D=price_1QGrowthMonthly"),
                "Stripe must be sent the resolved price id: {body}"
            );
            assert!(
                !body.contains("price_data"),
                "`price_data` reached Stripe; that is the parameter it rejects: {body}"
            );
            assert!(
                !body.contains("lookup_key"),
                "a lookup key reached Stripe's Checkout API: {body}"
            );
            assert!(
                post.headers
                    .get("Idempotency-Key")
                    .is_some_and(|value| value.as_bytes().starts_with(b"checkout:")),
                "a retried checkout must not create a second subscription"
            );
        }

        #[tokio::test]
        async fn a_stripe_account_with_no_price_refuses_the_sale_instead_of_500ing() {
            use secrecy::SecretString;
            use wiremock::matchers::{method, path};
            use wiremock::{Mock, MockServer, ResponseTemplate};

            install_crypto_provider();
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/v1/prices"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "object": "list", "data": [] })),
                )
                .mount(&server)
                .await;

            let client =
                stripe::Client::with_base(SecretString::from("sk_test_notasecret"), server.uri())
                    .expect("a client against the mock");

            let error = BillingService::checkout_against(
                &client,
                WorkspaceId::new(),
                Tier::GROWTH,
                &seeded_row(),
                None,
                &request(),
            )
            .await
            .expect_err("no Stripe price means no session");
            assert!(error.to_string().contains("growth_monthly_usd"), "{error}");

            // And no session was attempted: creating one with no price would be
            // a 400 from Stripe with a worse message.
            let requests = server
                .received_requests()
                .await
                .expect("the mock records requests");
            assert_eq!(requests.len(), 1, "{requests:#?}");
        }
    }
}
