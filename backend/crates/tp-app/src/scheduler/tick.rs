//! The lock-guarded periodic tick.
//!
//! `scheduler_tick` holds one row per named tick: its interval, its advisory
//! lock objid, when it is next due, and how the last run went. The loop below
//! walks those rows, takes each tick's lock, re-checks that it is still due *on
//! the connection holding the lock*, runs it, and records the result.
//!
//! # Why the due-ness is checked twice
//!
//! Two processes can both read "due" before either has taken the lock. The
//! second check happens **after** the lock is held and on the same session, so
//! the loser sees the winner's committed `next_run_at` and skips. Without it,
//! `pg_try_advisory_lock` would prevent two *simultaneous* runs but not two
//! consecutive ones, and the campaign planner would run twice a minute on a
//! two-container deployment.
//!
//! # Why the lock is not folded into the due-ness query
//!
//! `design-schema.md` §8.3 shows the check and `pg_try_advisory_lock` in one
//! `WHERE` clause. That is compact and it is a trap: qualifier evaluation order
//! is not guaranteed, so PostgreSQL is free to call the lock function for a row
//! that then fails the `next_run_at <= now` test — taking a **session** lock that
//! nothing will ever release. The two-step form here is deterministic.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;
use tp_db::DbError;

use crate::AppCtx;
use crate::scheduler::lock::SessionLock;

/// How often the loop looks for a due tick.
///
/// The shortest configured interval is 15 s (`queue_reaper`), so a one-second
/// scan is comfortably faster than anything it drives and costs one indexed read
/// per second.
const SCAN_INTERVAL: Duration = Duration::from_secs(1);

/// Why a tick failed.
///
/// Structured for the same reason `job.last_error` is: `scheduler_tick.last_error`
/// is `jsonb`, and "which tick has been failing since Tuesday" has to be a query.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct TickError {
    /// A stable `snake_case` code.
    pub code: &'static str,
    /// Human-readable detail.
    pub message: String,
}

impl TickError {
    /// A failure with a stable code.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// As the `jsonb` written to `scheduler_tick.last_error`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "code": self.code, "message": self.message })
    }
}

impl From<DbError> for TickError {
    fn from(error: DbError) -> Self {
        Self::new("database_error", error.to_string())
    }
}

/// Something that runs on a schedule.
#[async_trait]
pub trait TickHandler: Send + Sync + fmt::Debug + 'static {
    /// The `scheduler_tick.name` this handler serves. The row must already
    /// exist — ticks are declared in the schema, not invented at runtime, so an
    /// operator can see every tick the instance has whether or not this build
    /// implements it.
    fn name(&self) -> &'static str;

    /// Do the work. The returned value goes to the log and the metric; a tick's
    /// real output is rows.
    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError>;
}

/// Registering two handlers for one tick name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("two handlers are registered for scheduler tick `{name}`")]
pub struct DuplicateTick {
    /// The name registered twice.
    pub name: &'static str,
}

/// Every registered tick handler, keyed by name.
#[derive(Debug, Clone, Default)]
pub struct TickRegistry {
    handlers: BTreeMap<&'static str, Arc<dyn TickHandler>>,
}

impl TickRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The ticks WP-03 owns: the queue's own maintenance.
    ///
    /// Everything else in `scheduler_tick` — campaign planning, analytics
    /// roll-ups, retention — is registered by the package that owns it. A tick
    /// row with no registered handler is skipped and postponed, never an error:
    /// that is what a build with a feature switched off looks like.
    #[must_use]
    pub fn with_queue_maintenance() -> Self {
        let mut registry = Self::new();
        // These three cannot collide: the registry starts empty and each name
        // appears once.
        let _ = registry.register(Arc::new(QueueReaperTick));
        let _ = registry.register(Arc::new(QueueArchiveTick));
        let _ = registry.register(Arc::new(PartitionMaintenanceTick));
        registry
    }

    /// Add a handler.
    pub fn register(&mut self, handler: Arc<dyn TickHandler>) -> Result<(), DuplicateTick> {
        let name = handler.name();
        if self.handlers.contains_key(name) {
            return Err(DuplicateTick { name });
        }
        self.handlers.insert(name, handler);
        Ok(())
    }

    /// Builder form.
    pub fn with(mut self, handler: Arc<dyn TickHandler>) -> Result<Self, DuplicateTick> {
        self.register(handler)?;
        Ok(self)
    }

    /// Every registered name, sorted.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.handlers.keys().copied().collect()
    }

    /// How many handlers are registered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    /// No handlers registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}

/// One row of `scheduler_tick`, as the loop reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
struct TickRow {
    name: String,
    advisory_lock_objid: i32,
    requires_flag: Option<String>,
}

/// The scheduler loop.
#[derive(Debug)]
pub struct Scheduler {
    ctx: AppCtx,
    registry: TickRegistry,
    shutdown: CancellationToken,
}

impl Scheduler {
    /// Build a scheduler over a tick registry.
    #[must_use]
    pub const fn new(ctx: AppCtx, registry: TickRegistry, shutdown: CancellationToken) -> Self {
        Self {
            ctx,
            registry,
            shutdown,
        }
    }

    /// The registered tick names, for the boot banner.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.registry.names()
    }

    /// Run until the shutdown token fires.
    pub async fn run(&self) {
        if !self.ctx.config().worker.scheduler_enabled {
            tracing::info!("the scheduler is disabled by TP_SCHEDULER_ENABLED");
            return;
        }
        tracing::info!(ticks = ?self.registry.names(), "scheduler started");

        loop {
            tokio::select! {
                // Biased so a busy tick table cannot starve cancellation.
                biased;
                () = self.shutdown.cancelled() => break,
                () = tokio::time::sleep(SCAN_INTERVAL) => {}
            }

            let due = match self.due_ticks(self.ctx.now()).await {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(%error, "could not read the scheduler tick table");
                    continue;
                }
            };

            for row in due {
                if self.shutdown.is_cancelled() {
                    break;
                }
                self.run_one(&row).await;
            }
        }
        tracing::info!("scheduler stopped");
    }

    /// Every tick that is enabled and due.
    async fn due_ticks(&self, now: DateTime<Utc>) -> Result<Vec<TickRow>, DbError> {
        let scope = tp_db::WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = sqlx::query_as::<_, TickRow>(
            r"
select name, advisory_lock_objid, requires_flag
  from scheduler_tick
 where enabled and next_run_at <= $1
 order by next_run_at
",
        )
        .bind(now)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows)
    }

    /// Is this tick's feature flag on?
    ///
    /// A tick whose flag is off keeps its row so an operator can see that it
    /// exists and why it is idle, rather than wondering where it went.
    fn flag_is_on(&self, flag: &str) -> bool {
        match flag {
            "TP_BILLING_ENABLED" => self.ctx.billing_enabled(),
            "TP_TRACKING_ENABLED" => self.ctx.config().features.tracking_enabled,
            "TP_ACME_ENABLED" => self.ctx.config().features.acme_enabled,
            unknown => {
                tracing::debug!(
                    flag = unknown,
                    "a scheduler tick requires a flag this build does not know; treating it as off"
                );
                false
            }
        }
    }

    /// Take the lock, re-check, run, record.
    async fn run_one(&self, row: &TickRow) {
        if let Some(flag) = row.requires_flag.as_deref()
            && !self.flag_is_on(flag)
        {
            // Push it past its interval, so a switched-off tick is not re-read
            // every second for the life of the process.
            let _ = self.postpone(&row.name, self.ctx.now()).await;
            return;
        }

        let Some(handler) = self.registry.handlers.get(row.name.as_str()).cloned() else {
            // A tick declared in the schema that this build does not implement.
            // Expected — the schema declares every tick the product has — so it
            // is postponed quietly rather than reported as a failure.
            let _ = self.postpone(&row.name, self.ctx.now()).await;
            return;
        };

        let mut lock = match SessionLock::try_acquire(self.ctx.pool(), row.advisory_lock_objid)
            .await
        {
            Ok(Some(lock)) => lock,
            // Somebody else is running it. That is the system working.
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(tick = %row.name, %error, "could not take the tick's advisory lock");
                return;
            }
        };

        // Re-check on the locked session. Both processes may have read "due"
        // before either took the lock; the loser must see the winner's write.
        let started = self.ctx.now();
        let still_due = match claim_tick(&mut lock, &row.name, started).await {
            Ok(due) => due,
            Err(error) => {
                tracing::warn!(tick = %row.name, %error, "could not confirm the tick was due");
                let _ = lock.release().await;
                return;
            }
        };
        if !still_due {
            let _ = lock.release().await;
            return;
        }

        let began = std::time::Instant::now();
        let result = handler.run(&self.ctx).await;
        let duration = began.elapsed();
        let finished = self.ctx.now();

        match &result {
            Ok(summary) => {
                metrics::counter!(
                    "outhey_scheduler_tick_total",
                    "tick" => row.name.clone(),
                    "result" => "ok",
                )
                .increment(1);
                tracing::debug!(
                    tick = %row.name,
                    duration_ms = duration.as_millis(),
                    summary = ?summary,
                    "tick finished"
                );
            }
            Err(error) => {
                metrics::counter!(
                    "outhey_scheduler_tick_total",
                    "tick" => row.name.clone(),
                    "result" => "error",
                )
                .increment(1);
                tracing::error!(tick = %row.name, %error, "tick failed");
            }
        }
        metrics::histogram!("outhey_scheduler_tick_duration_seconds", "tick" => row.name.clone())
            .record(duration.as_secs_f64());

        if let Err(error) = self
            .finish(
                &row.name,
                started,
                finished,
                duration,
                result.as_ref().err(),
            )
            .await
        {
            tracing::warn!(tick = %row.name, %error, "could not record the tick's result");
        }
        if let Err(error) = lock.release().await {
            tracing::warn!(tick = %row.name, %error, "could not release the tick's advisory lock");
        }
    }

    /// Move a tick's next run forward without running it.
    async fn postpone(&self, name: &str, now: DateTime<Utc>) -> Result<(), DbError> {
        let scope = tp_db::WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        sqlx::query(
            r"
update scheduler_tick
   set next_run_at = $2 + make_interval(secs => interval_seconds), updated_at = $2
 where name = $1
",
        )
        .bind(name)
        .bind(now)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Record how a run went and when the next one is due.
    async fn finish(
        &self,
        name: &str,
        started: DateTime<Utc>,
        finished: DateTime<Utc>,
        duration: Duration,
        error: Option<&TickError>,
    ) -> Result<(), DbError> {
        let scope = tp_db::WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        sqlx::query(
            r"
update scheduler_tick
   set last_started_at      = $2,
       last_success_at      = case when $3 then $4 else last_success_at end,
       last_duration_ms     = $5,
       consecutive_failures = case when $3 then 0 else consecutive_failures + 1 end,
       last_error           = case when $3 then null else $6 end,
       next_run_at          = $4 + make_interval(secs => interval_seconds),
       updated_at           = $4
 where name = $1
",
        )
        .bind(name)
        .bind(started)
        .bind(error.is_none())
        .bind(finished)
        .bind(i32::try_from(duration.as_millis()).unwrap_or(i32::MAX))
        .bind(error.map(TickError::to_json))
        .execute(&mut *conn)
        .await?;
        Ok(())
    }
}

/// Confirm, on the locked session, that the tick is still due.
async fn claim_tick(
    lock: &mut SessionLock,
    name: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let connection = lock.connection()?;
    let due = sqlx::query_scalar::<_, i32>(
        "select 1 from scheduler_tick where name = $1 and enabled and next_run_at <= $2",
    )
    .bind(name)
    .bind(now)
    .fetch_optional(connection)
    .await
    .map_err(DbError::from)?;
    Ok(due.is_some())
}

// ── The ticks WP-03 owns ────────────────────────────────────────────────────

/// `queue_reaper`, every 15 s: reclaim the leases of workers that died.
#[derive(Debug)]
pub struct QueueReaperTick;

#[async_trait]
impl TickHandler for QueueReaperTick {
    fn name(&self) -> &'static str {
        "queue_reaper"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        if ctx.jobs().is_empty() {
            // With no registered handlers the reaper cannot tell a requeue-safe
            // kind from a quarantine one, and `kind <> all('{}')` matches
            // everything — so it would quarantine the entire queue. Skipping is
            // the only safe answer, and it says so out loud.
            tracing::warn!(
                "the reaper is skipping: this build registers no job handlers, so it cannot \
                 tell a requeue-safe kind from one that may already have sent a message"
            );
            return Ok(Some(serde_json::json!({ "skipped": "no_handlers" })));
        }

        let requeue_kinds = ctx.jobs().requeue_kinds();
        let report = tp_db::queue::reap(ctx.pool(), ctx.now(), &requeue_kinds).await?;
        Ok(Some(serde_json::json!({
            "requeued": report.requeued.len(),
            "superseded": report.superseded.len(),
            "quarantined": report.quarantined.len(),
            "locks_released": report.locks_released,
            "workers_forgotten": report.workers_forgotten,
        })))
    }
}

/// `queue_archive`, every 60 s: move terminal rows out of the hot table.
#[derive(Debug)]
pub struct QueueArchiveTick;

#[async_trait]
impl TickHandler for QueueArchiveTick {
    fn name(&self) -> &'static str {
        "queue_archive"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let mut total = 0_u64;
        // Bounded catch-up: a backlog from an outage drains over several passes
        // instead of in one transaction that stalls every worker.
        for _ in 0..5 {
            let report = tp_db::queue::archive_finished(
                ctx.pool(),
                ctx.now(),
                tp_db::queue::archive::DEFAULT_GRACE,
                tp_db::queue::archive::DEFAULT_BATCH,
            )
            .await?;
            total = total.saturating_add(report.moved);
            if !report.more_remaining {
                break;
            }
        }
        Ok(Some(serde_json::json!({ "archived": total })))
    }
}

/// `partition_maintenance`, hourly: create the partitions tomorrow needs.
///
/// `send_counter` and `rate_bucket` are range-partitioned by day. Without
/// tomorrow's partition their writes land in `_default`, which works and then
/// makes the proper partition impossible to attach without a detach/re-insert.
/// `create_ahead = 7` means a week of failed maintenance still cannot stop
/// sending — but this tick failing is the warning that the week has started.
#[derive(Debug)]
pub struct PartitionMaintenanceTick;

#[async_trait]
impl TickHandler for PartitionMaintenanceTick {
    fn name(&self) -> &'static str {
        "partition_maintenance"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let actions = tp_db::queue::maintain_partitions(ctx.pool(), ctx.now()).await?;
        let created = actions
            .iter()
            .filter(|action| action.action == "created")
            .count();
        let dropped = actions
            .iter()
            .filter(|action| action.action == "dropped")
            .count();
        Ok(Some(
            serde_json::json!({ "created": created, "dropped": dropped }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Nothing(&'static str);

    #[async_trait]
    impl TickHandler for Nothing {
        fn name(&self) -> &'static str {
            self.0
        }
        async fn run(&self, _ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
            Ok(None)
        }
    }

    #[test]
    fn the_queues_own_maintenance_is_registered_by_default() {
        let registry = TickRegistry::with_queue_maintenance();
        assert_eq!(
            registry.names(),
            vec!["partition_maintenance", "queue_archive", "queue_reaper"]
        );
        assert_eq!(registry.len(), 3);
        assert!(!registry.is_empty());
    }

    #[test]
    fn every_registered_name_exists_in_the_schemas_tick_table() {
        // `0061_queue_scheduler_tick.sql` seeds one row per tick. A handler whose
        // name is not in that table would never be due and nothing would say so.
        const SEEDED: &[&str] = &[
            "campaign_plan",
            "queue_reaper",
            "queue_archive",
            "partition_maintenance",
            "analytics_rollup",
            "usage_close_hour",
            "stripe_meter_ship",
            "retention_prune",
            "webhook_sweep",
            "report_schedule",
            "credit_reservation_sweep",
            "billing_reconcile",
            "protection_evaluate",
            "warmup_pair",
            "notification_digest",
        ];
        for name in TickRegistry::with_queue_maintenance().names() {
            assert!(
                SEEDED.contains(&name),
                "`{name}` has no row in scheduler_tick, so it would never be due"
            );
        }
    }

    #[test]
    fn a_duplicate_tick_is_refused_rather_than_silently_replacing() {
        let mut registry = TickRegistry::new();
        registry
            .register(Arc::new(Nothing("queue_reaper")))
            .expect("first registration");
        let error = registry
            .register(Arc::new(Nothing("queue_reaper")))
            .expect_err("the second must be refused");
        assert_eq!(error.name, "queue_reaper");
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn a_tick_error_serialises_to_the_structured_shape_the_column_holds() {
        let error = TickError::new("database_error", "connection refused");
        let json = error.to_json();
        assert_eq!(json["code"], "database_error");
        assert_eq!(json["message"], "connection refused");
    }

    #[test]
    fn the_lock_is_never_folded_into_the_due_ness_predicate() {
        // The property the two-step form exists for. Folding
        // `pg_try_advisory_lock` into a WHERE clause can take a session lock for
        // a row that then fails another qualifier, and nothing would ever
        // release it.
        // Both needles are assembled with `concat!` rather than written as one
        // literal. A source scan whose pattern appears verbatim in its own
        // assertion is self-defeating: the positive one would pass on nothing
        // but itself, and the negative one could never pass at all.
        let source = include_str!("tick.rs");
        let recheck_on_the_locked_conn = concat!("claim_tick(&mut ", "lock");
        let lock_folded_into_the_where = concat!("and ", "pg_try_advisory_lock(");
        assert!(
            source.contains(recheck_on_the_locked_conn),
            "the recheck must run on the connection holding the lock"
        );
        assert!(
            !source.contains(lock_folded_into_the_where),
            "the lock must be taken by its own statement"
        );
    }

    #[tokio::test]
    async fn a_disabled_scheduler_returns_immediately_rather_than_spinning() {
        let mut config = crate::AppConfig::for_tests();
        config.worker.scheduler_enabled = false;
        let ctx = crate::AppCtx::build(crate::CtxParts::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                .expect("a lazy pool needs no server"),
            config,
            CancellationToken::new(),
        ));
        let scheduler = Scheduler::new(
            ctx,
            TickRegistry::with_queue_maintenance(),
            CancellationToken::new(),
        );
        // No timeout needed: a disabled scheduler must not even start its loop,
        // and this would hang forever if it did.
        scheduler.run().await;
    }
}
