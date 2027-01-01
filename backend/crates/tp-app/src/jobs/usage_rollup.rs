//! Credit sweeping, billing reconciliation and webhook rescue.
//!
//! | Tick | Interval | Flag | What it does |
//! |---|---|---|---|
//! | `credit_reservation_sweep` | 5 min | | Releases holds that a crashed worker left behind. |
//! | `billing_reconcile` | daily | `TP_BILLING_ENABLED` | Reads each plan again from the payment service, reminds owners of prepaid plans that end, refreshes level peaks, and logs usage totals that drifted. |
//! | `stripe_event_sweep` | 15 min | `TP_BILLING_ENABLED` | Queues webhooks again whose job was lost, under a retry ceiling. |
//!
//! The last two have `requires_flag = 'TP_BILLING_ENABLED'` in the schema. On a self-hosted install
//! the scheduler postpones them and no handler is called.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_db::repo::billing as repo;
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;
use crate::entitlement::Metric;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::billing::{
    BillingService, STRIPE_EVENT_DEDUPE_PREFIX, STRIPE_EVENT_JOB, calendar_month,
    stripe_event_dedupe_key,
};

/// Reservations released per sweep.
pub const SWEEP_BATCH: i64 = 500;

// ═══════════════════════════════════════════════════════════════════════════
// credit_reservation_sweep
// ═══════════════════════════════════════════════════════════════════════════

/// Releases credit holds a crashed worker never settled.
///
/// Runs on every instance, billing or not: a reservation is bookkeeping on a
/// counter, and leaving one held forever is a bug whether or not money is
/// involved.
#[derive(Debug, Default, Clone, Copy)]
pub struct CreditReservationSweepTick;

#[async_trait]
impl TickHandler for CreditReservationSweepTick {
    fn name(&self) -> &'static str {
        "credit_reservation_sweep"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let now = ctx.now();
        // `credit_reservation` and `credit_balance` both carry the plain
        // `workspace_id = tp_current_workspace()` policy, so the old
        // instance-wide sweep under a bare system scope matched nothing as
        // `outhey_app` and every expired hold leaked. `workspace` is the one
        // table that scope can read: enumerate there, release per workspace.
        //
        // `SWEEP_BATCH` is 500 reservations *per workspace* rather than 500 for
        // the instance, so a tick can release more than it used to.
        //
        // The second bound is the one task #76 was about, and the judgement
        // recorded here was wrong. `workspace_page` took the first 200
        // workspaces by id with no cursor; this comment called that "a smaller
        // problem than the one being fixed" and left it alone. It is not a
        // smaller problem — it is the *same* problem one layer up. The descent
        // was correct and the door it came through was 200 rows wide, so on any
        // instance past its two-hundredth workspace this sweep still released
        // nothing for every workspace after it, exactly as the pre-descent code
        // released nothing for all of them. Widening the door to the shared
        // 5 000 moved that boundary and kept its shape. The cursor in
        // `workspace_page` is what removes it: this tick now resumes where the
        // last one stopped, so a hold in the ten-thousandth workspace is
        // released one tick later rather than never.
        let mut released: u64 = 0;
        let page = workspace_page(ctx, self.name()).await?;
        let mut last_completed = None;
        for &workspace in page.workspaces() {
            let scope = WorkspaceScope::system_for(workspace);
            let freed = scoped_transaction(ctx.pool(), &scope, move |conn| {
                Box::pin(async move {
                    repo::sweep_expired_reservations(conn, workspace, now, SWEEP_BATCH).await
                })
            })
            .await?;
            released = released.saturating_add(freed);
            last_completed = Some(workspace);
        }
        commit_page(ctx, page, last_completed).await?;

        if released > 0 {
            tracing::info!(
                released,
                "released credit reservations that outlived their vendor call"
            );
        }
        Ok(Some(serde_json::json!({ "released": released })))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// stripe_event_sweep
// ═══════════════════════════════════════════════════════════════════════════

/// What one webhook sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct EventSweepReport {
    /// Rows returned to `failed` from an abandoned `processing` claim.
    pub released: usize,
    /// Events eligible for re-enqueue this pass.
    pub pending: usize,
    /// Jobs the queue actually accepted; the rest were deduplicated.
    pub requeued: usize,
    /// Events past the retry ceiling. **Never swept again** — an operator has
    /// to look at them, and this is the number that says so.
    pub exhausted: i64,
}

/// How long an event may sit unprocessed before the sweeper adopts it.
///
/// Thirty minutes, and the number is derived rather than chosen.
/// `billing.stripe_event` is not named in `RetryPolicy::for_kind`, so it takes
/// the default curve: five attempts at a 30 s base, which lands the last retry
/// around fifteen minutes after the first. Sweeping earlier than that would put
/// the sweeper in a race with the queue's own retries — it would re-enqueue an
/// event the queue is still working, and the *only* thing standing between that
/// and a double-apply would be `claim_event`. A backstop that leans on the
/// primary guard is not a backstop.
pub const EVENT_SWEEP_AFTER_MINUTES: i64 = 30;

/// The retry ceiling: claims after which an event is left alone.
///
/// `claim_event` increments `stripe_event.attempts` on every claim, so this
/// counts real processing attempts, not sweeps — one revival costs up to
/// `DEFAULT_MAX_ATTEMPTS` of them, because the queue retries a failing job on
/// its own curve before giving up again. Twenty is therefore the first delivery
/// plus roughly three revivals: enough to ride out a Stripe outage of about an
/// hour, and far short of the fifty attempts that only prove the event is
/// poison.
///
/// Past the ceiling the row keeps its `failed` status and its `error`, stays
/// visible in the table, and is counted in `EventSweepReport::exhausted`. What
/// it does not do is call Stripe again every fifteen minutes until someone
/// notices the bill.
pub const EVENT_SWEEP_MAX_ATTEMPTS: i16 = 20;

/// Events adopted per pass, so one backlog cannot monopolise the scheduler.
pub const EVENT_SWEEP_LIMIT: i64 = 200;

// Compile-time, not a test. The ceiling must exceed the queue's own attempt
// budget: at or below it, a single exhaustion of the normal retry curve would
// retire the event before the sweeper ever got to revive it once, and the
// sweeper would be dead code that looks alive.
const _: () = assert!(
    EVENT_SWEEP_MAX_ATTEMPTS as i32 > tp_db::queue::backoff::DEFAULT_MAX_ATTEMPTS,
    "the retry ceiling must leave room for at least one sweeper revival"
);
// And the ceiling must stay well under the point where retrying is theatre.
const _: () = assert!(
    EVENT_SWEEP_MAX_ATTEMPTS < 50,
    "an event that has failed fifty times will not succeed on the fifty-first"
);
// The age gate must be wider than that curve, or the sweeper races it.
const _: () = assert!(EVENT_SWEEP_AFTER_MINUTES >= 30);
const _: () = assert!(EVENT_SWEEP_LIMIT > 0);

/// Re-enqueues Stripe webhooks whose processing job was lost.
///
/// # The failure this exists for
///
/// The ingest writes the `stripe_event` row and enqueues `billing.stripe_event`
/// in one transaction, so "recorded" and "will be processed" are the same fact.
/// They stop being the same fact the moment the job row leaves the queue without
/// the event being applied — a worker killed mid-flight, a deploy at the wrong
/// second, a job that exhausted its retries during a Stripe outage. The row then
/// sits in `received`, `failed`, or `processing` forever, and **the payment or
/// cancellation it represents never takes effect**. Nothing alarms: the webhook
/// endpoint answered `200`, the queue is empty, and every dashboard is green.
///
/// `billing_reconcile` does not cover this and its name is why the gap survived
/// review — it reconciles usage-metric drift, pages workspaces, and never reads
/// `stripe_event` at all.
///
/// # Why re-enqueueing is safe
///
/// `claim_event` is a compare-and-swap on `status in ('received','failed')`, so
/// a redelivery of an event that has already been applied claims nothing and
/// returns success without touching Stripe or the subscription. That guarantee
/// is what makes a sweeper legitimate rather than a double-charge waiting for a
/// coincidence; it is asserted directly in
/// `backend/tests/billing_event_sweep.rs`.
///
/// **Never registered on a self-hosted build.** Like the other two Stripe ticks
/// it carries `requires_flag = 'TP_BILLING_ENABLED'` in `scheduler_tick` and
/// also refuses on its own.
#[derive(Debug, Default, Clone, Copy)]
pub struct StripeEventSweepTick;

#[async_trait]
impl TickHandler for StripeEventSweepTick {
    fn name(&self) -> &'static str {
        "stripe_event_sweep"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let billing = BillingService::new(ctx.clone());
        if !billing.enabled() {
            return Ok(None);
        }
        let report = sweep_stripe_events(ctx).await?;
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// One sweeping pass, factored out so a test can call it without a scheduler.
async fn sweep_stripe_events(ctx: &AppCtx) -> Result<EventSweepReport, TickError> {
    let now = ctx.now();
    let Some(cutoff) = now.checked_sub_signed(Duration::minutes(EVENT_SWEEP_AFTER_MINUTES)) else {
        return Err(TickError::new(
            "clock_out_of_range",
            "now minus the sweep window is not representable",
        ));
    };

    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await?;

    // Orphans first, so a row a dead worker left in `processing` is eligible on
    // this pass rather than the next one.
    let released = repo::release_orphaned_events(
        &mut conn,
        cutoff,
        STRIPE_EVENT_JOB,
        STRIPE_EVENT_DEDUPE_PREFIX,
        EVENT_SWEEP_LIMIT,
    )
    .await?;
    if !released.is_empty() {
        // At warn: every row here is an event a worker died holding, which is
        // the one fact in this tick that says something outside it went wrong.
        tracing::warn!(
            released = released.len(),
            "returned Stripe events abandoned mid-processing to the retry pool"
        );
    }

    let pending = repo::pending_events(
        &mut conn,
        cutoff,
        EVENT_SWEEP_MAX_ATTEMPTS,
        STRIPE_EVENT_JOB,
        STRIPE_EVENT_DEDUPE_PREFIX,
        EVENT_SWEEP_LIMIT,
    )
    .await?;

    let exhausted =
        repo::exhausted_event_count(&mut conn, cutoff, EVENT_SWEEP_MAX_ATTEMPTS).await?;
    if exhausted > 0 {
        // The ceiling is deliberate, but a silent ceiling is a lost payment
        // nobody is looking for.
        tracing::warn!(
            exhausted,
            ceiling = EVENT_SWEEP_MAX_ATTEMPTS,
            "Stripe events past the retry ceiling need a human"
        );
    }

    let mut report = EventSweepReport {
        released: released.len(),
        pending: pending.len(),
        requeued: 0,
        exhausted,
    };
    if pending.is_empty() {
        return Ok(report);
    }

    let jobs: Vec<Enqueue> = pending
        .iter()
        .map(|id| {
            Enqueue::new(STRIPE_EVENT_JOB, now)
                .deduped_on(stripe_event_dedupe_key(id))
                .with_payload(serde_json::json!({ "event_id": id }))
        })
        .collect();

    let queued = enqueue_many(&mut *conn, &jobs).await?;
    report.requeued = queued.iter().filter(|row| row.inserted).count();
    if report.requeued > 0 {
        tracing::info!(
            requeued = report.requeued,
            "re-enqueued Stripe webhooks whose processing job was lost"
        );
        let _ = tp_db::queue::notify::wake(&mut *conn, STRIPE_EVENT_JOB, true, now, now).await;
    }
    Ok(report)
}

// ═══════════════════════════════════════════════════════════════════════════
// billing_reconcile
// ═══════════════════════════════════════════════════════════════════════════

/// What one reconciliation pass found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct ReconcileReport {
    /// Workspaces examined.
    pub workspaces: u32,
    /// Workspaces whose stored totals disagreed with their raw buckets.
    pub drifted: u32,
    /// Level metrics whose period peak was refreshed.
    pub peaks_refreshed: u32,
    /// Whether the estate is larger than one page, so the next tick continues
    /// from where this one stopped.
    ///
    /// "The tail is next", not the old `truncated` warning's "the tail is not
    /// being swept".
    pub more_to_come: bool,
}

/// Recomputes totals and peaks nightly, and **logs drift rather than fixing
/// it**.
///
/// Silently correcting a total destroys the only evidence of what went wrong
/// upstream. Drift between an invoice and an in-app usage number is the single
/// most expensive support category in a usage-billed product, and detecting it
/// nightly is much cheaper than explaining it monthly.
#[derive(Debug, Default, Clone, Copy)]
pub struct BillingReconcileTick;

#[async_trait]
impl TickHandler for BillingReconcileTick {
    fn name(&self) -> &'static str {
        "billing_reconcile"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let billing = BillingService::new(ctx.clone());
        if !billing.enabled() {
            return Ok(None);
        }
        let now = ctx.now();
        let mut report = ReconcileReport::default();

        let page = workspace_page(ctx, self.name()).await?;
        report.more_to_come = page.more_to_come();
        let mut last_completed = None;
        for &workspace in page.workspaces() {
            report.workspaces = report.workspaces.saturating_add(1);
            let scope = WorkspaceScope::system_for(workspace);
            // The plan can change while no webhook arrives. One that cannot be read stays as it is.
            if let Err(error) = billing.sync(workspace).await {
                tracing::warn!(%error, workspace = %workspace.as_uuid(), "a plan was not read again");
            }
            if let Err(error) = billing.remind_of_end(workspace).await {
                tracing::warn!(%error, workspace = %workspace.as_uuid(), "a reminder was not sent");
            }

            let (period_start, period_end) = calendar_month(now);
            let mut drift = serde_json::Map::new();

            for metric in Metric::ALL {
                if metric.is_level() {
                    let peak = scoped_transaction(ctx.pool(), &scope, move |conn| {
                        Box::pin(async move {
                            repo::refresh_period_peak(
                                conn,
                                workspace,
                                metric.as_str(),
                                period_start,
                                period_end,
                                now,
                            )
                            .await
                        })
                    })
                    .await?;
                    if peak > 0 {
                        report.peaks_refreshed = report.peaks_refreshed.saturating_add(1);
                    }
                    continue;
                }

                let mut conn = scope.acquire(ctx.pool()).await?;
                let found = repo::recompute_period_total(
                    &mut conn,
                    workspace,
                    metric.as_str(),
                    period_start,
                    period_end,
                )
                .await?;
                drop(conn);

                if found.delta() != 0 {
                    drift.insert(
                        metric.as_str().to_owned(),
                        serde_json::json!({
                            "recomputed": found.recomputed,
                            "stored": found.stored,
                            "delta": found.delta(),
                        }),
                    );
                }
            }

            let status = if drift.is_empty() { "clean" } else { "drift" };
            if !drift.is_empty() {
                report.drifted = report.drifted.saturating_add(1);
                tracing::warn!(
                    workspace = %workspace.as_uuid(),
                    drift = %serde_json::Value::Object(drift.clone()),
                    "recomputed usage disagrees with the stored period total; \
                     recorded, not corrected"
                );
            }

            let document = serde_json::Value::Object(drift);
            scoped_transaction(ctx.pool(), &scope, move |conn| {
                let document = document.clone();
                Box::pin(async move {
                    repo::record_reconciliation(
                        conn,
                        Some(workspace),
                        now,
                        period_start,
                        status,
                        &document,
                        &serde_json::json!({}),
                    )
                    .await
                })
            })
            .await?;
            last_completed = Some(workspace);
        }
        commit_page(ctx, page, last_completed).await?;

        Ok(Some(serde_json::to_value(report).unwrap_or_default()))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// The webhook handler
// ═══════════════════════════════════════════════════════════════════════════

/// Applies one stored Stripe event.
///
/// The webhook endpoint answers `200` the moment the row is written and
/// enqueues this; doing the work inline is how a webhook endpoint times out and
/// earns itself a retry storm.
///
/// **Idempotent by construction, not by convention.** The compare-and-swap in
/// `claim_event` means only one worker ever moves an event out of `received`,
/// so at-least-once delivery from the queue still yields exactly-once handling.
#[derive(Debug, Default, Clone, Copy)]
pub struct StripeEventHandler;

#[async_trait]
impl JobHandler for StripeEventHandler {
    fn kind(&self) -> &'static str {
        STRIPE_EVENT_JOB
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let event_id = job
            .payload
            .get("event_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                JobError::permanent("missing_event_id", "the job carries no `event_id`")
            })?;

        BillingService::new(ctx.clone())
            .process_event(event_id)
            .await
            .map_err(|error| match error {
                // A build or an instance with billing off has nothing to apply.
                // Permanent, because retrying will not switch a flag on.
                crate::services::billing::BillingError::Disabled => {
                    JobError::permanent("billing_disabled", error.to_string())
                }
                crate::services::billing::BillingError::PayloadInvalid(_)
                | crate::services::billing::BillingError::UnknownPlan(_) => {
                    JobError::permanent("stripe_event_unprocessable", error.to_string())
                }
                other => JobError::retryable("stripe_event_failed", other.to_string()),
            })
    }
}

/// The handler, boxed for registration.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(StripeEventHandler)
}

/// The next page of workspaces for a sweep, resuming where this tick stopped.
///
/// Identifiers only, under the system scope; every read that follows happens
/// inside `WorkspaceScope::system_for(..)` for one workspace, so RLS applies to
/// the data exactly as it would on a request.
///
/// # It was a prefix, and saying so out loud was not enough
///
/// This used to be `order by id limit WORKSPACES_PER_TICK` with no cursor, so an
/// instance larger than one page swept the same oldest workspaces on every tick
/// and never reached the tail. The version before this one carried a comment
/// admitting exactly that, and a `tracing::warn!` when the page came back full —
/// which made the truncation loud and left it in place. An operator reading
/// *"this instance has more workspaces than one tick can visit and the tail is
/// not being swept"* every minute has been told about a defect, not spared one.
///
/// # The number, because task #76 was decided on it
///
/// `WORKSPACES_PER_TICK` here was `200` while the other sweeps used `5_000`, so
/// every workspace created after the first two hundred had its hours never
/// closed, its expired credit holds never released, its meter events never
/// shipped and its subscription never reconciled. That is the whole of #76's
/// disagreement: `tests/rls_sweep_descent.rs` passed on a database with one
/// workspace and failed on the *identical* tree the moment 250 workspaces sorted
/// ahead of the seeded one — two true measurements of two differently populated
/// databases. Deriving the number from the shared ceiling moved the cliff from
/// 200 to 5 000; it did not remove it, because the defect was the missing cursor
/// and not the size of the page. There is no per-tick constant here any more:
/// the page size is [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`] for every sweep
/// on the instance.
///
/// `tick` is the cursor key, so the four ticks that share this enumerator
/// rotate independently: `credit_reservation_sweep` is 300 s and
/// `billing_reconcile` is a day, and a shared cursor would let the fast one drag
/// the slow one's rotation past workspaces it never visited.
async fn workspace_page(
    ctx: &AppCtx,
    tick: &'static str,
) -> Result<tp_db::repo::sweep::WorkspacePage, DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await?;
    tp_db::repo::sweep::next_page(&mut conn, tick).await
}

/// Store where the sweep got to, so the next tick starts after it.
///
/// `last_completed` is the last workspace the caller actually finished — not the
/// last one in the page. A tick that stopped early leaves the rest of its page
/// for the next run instead of stepping over it.
async fn commit_page(
    ctx: &AppCtx,
    page: tp_db::repo::sweep::WorkspacePage,
    last_completed: Option<WorkspaceId>,
) -> Result<(), DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await?;
    page.commit_through(&mut conn, last_completed).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tick_name_exists_in_the_schema() {
        // `0061_queue_scheduler_tick.sql` seeds one row per named tick and the
        // scheduler will never call a handler whose name has no row. A rename
        // here without a migration is a tick that silently stops running.
        let declared = [
            "credit_reservation_sweep",
            "billing_reconcile",
            // 0203_stripe_event_sweep_tick.sql, objid 17, every 900 s.
            "stripe_event_sweep",
        ];
        assert!(declared.contains(&CreditReservationSweepTick.name()));
        assert!(declared.contains(&BillingReconcileTick.name()));
        assert!(declared.contains(&StripeEventSweepTick.name()));
    }

    #[test]
    fn the_sweep_ceiling_leaves_room_for_a_revival() {
        // The compile-time assertion above is the real guard; this states the
        // arithmetic in a form a reader can check. `claim_event` increments
        // `attempts` once per claim, and the queue burns up to
        // `DEFAULT_MAX_ATTEMPTS` claims per revival, so a ceiling at or below
        // that would retire an event before the sweeper ever revived it once.
        let per_revival =
            i16::try_from(tp_db::queue::backoff::DEFAULT_MAX_ATTEMPTS).unwrap_or(i16::MAX);
        assert!(EVENT_SWEEP_MAX_ATTEMPTS > per_revival);
    }

    #[test]
    fn the_sweep_and_the_ingest_agree_on_the_dedupe_key() {
        // The sweeper asks the queue "is a job already carrying this event" by
        // this exact key. A drift between producer and sweeper would not fail:
        // it would answer "no" every time and enqueue a duplicate per tick,
        // forever.
        assert_eq!(stripe_event_dedupe_key("evt_1"), "stripe_event:evt_1");
        assert!(stripe_event_dedupe_key("evt_1").starts_with(STRIPE_EVENT_DEDUPE_PREFIX));
    }

    #[test]
    fn a_sweep_that_found_nothing_reports_zeroes_rather_than_silence() {
        let json = serde_json::to_value(EventSweepReport::default()).unwrap_or_default();
        assert_eq!(json["requeued"], 0);
        assert_eq!(json["released"], 0);
        assert_eq!(json["exhausted"], 0);
    }

    #[test]
    fn the_job_kind_matches_the_schema_regex() {
        // `job.kind` is checked against `^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`.
        let kind = StripeEventHandler.kind();
        let (left, right) = kind.split_once('.').unwrap_or_default();
        assert!(!left.is_empty() && !right.is_empty());
        assert!(
            kind.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
        );
    }
}
