//! The analytics rollup: raw events → additive fine facts → three coarse tiers.
//!
//! # Shape
//!
//! One scheduler tick (`analytics_rollup`, every 30s per
//! `0061_queue_scheduler_tick.sql`) sweeps workspaces in keyset order. For each
//! one it opens a transaction under `WorkspaceScope::system_for(workspace)`,
//! takes a per-workspace transaction-scoped advisory lock, and:
//!
//! 1. reads the composite `(occurred_at, id)` watermark;
//! 2. consumes at most [`BATCH_SIZE`] `message_event` rows past it, in order,
//!    aggregating them into all four fact grains with additive upserts;
//! 3. enqueues every local day it touched in `rollup_dirty_day`;
//! 4. restates the once-only lead measures for a bounded number of dirty days.
//!
//! Steps 1–3 are **one statement**. Five separate upserts would be five chances
//! for half a batch to commit, and a fact table that is half a batch ahead of
//! its watermark cannot be repaired without recomputing from zero.
//!
//! # Why a lock and not a queue
//!
//! The fine pass is additive, so two nodes rolling overlapping ranges forward at
//! once would double-count. `pg_try_advisory_xact_lock` makes that impossible
//! without adding a leased-job protocol on top of one that already exists: a
//! worker that dies releases the lock at `ROLLBACK`, and every other node simply
//! sees `false` and moves to the next workspace. Contention is the normal
//! outcome on a multi-node install and is counted, not logged as a fault.
//!
//! # Why a tick, and not a job per workspace
//!
//! A job row per workspace per 30 seconds is a queue that exists to describe its
//! own schedule. The tick already has an advisory lock, a `next_run_at` and a
//! failure record. The one thing a job *is* right for is an operator-triggered
//! backfill of a specific range, which is [`AnalyticsBackfillJob`].
//!
//! # Registration
//!
//! Nothing central needs editing. The binary does:
//!
//! ```ignore
//! let ticks = TickRegistry::with_queue_maintenance()
//!     .with(Arc::new(AnalyticsRollupTick::default()))?
//!     .with(Arc::new(alert_evaluate::ProtectionEvaluateTick::default()))?;
//! let jobs = JobRegistry::new().with(Arc::new(AnalyticsBackfillJob))?;
//! ```

// The alert evaluator is attached from here rather than from `jobs/mod.rs`,
// which WP-01 owns and which no later package may edit (SPEC.md §5.0 rule 2).
//
// That constraint is over: `alert_evaluate` is now declared in `jobs/mod.rs` as
// a sibling, alongside `handler` and `worker`, which were attached by the same
// `#[path]` trick from `jobs/registry.rs`. All three are ordinary modules now,
// and the indirection that hid them from the binary is gone.

use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use tp_db::WorkspaceScope;
use tp_db::repo::analytics as repo;
use tp_db::repo::sweep;
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::scheduler::tick::{TickError, TickHandler};

/// Events consumed per statement.
///
/// Large enough that a busy workspace catches up in a handful of statements;
/// small enough that one statement never holds the workspace's rollup lock long
/// enough to make the next tick's contention visible.
pub const BATCH_SIZE: i64 = 5_000;

/// Statements per workspace per tick, so one enormous backlog cannot starve
/// every other tenant on the instance.
pub const MAX_BATCHES_PER_WORKSPACE: usize = 8;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep.
///
/// # This sweep produced wrong numbers rather than none
///
/// `WORKSPACES_PER_TICK` here was `200` and the scan was passed no cursor, so
/// on an instance with more than two hundred workspaces the rollup advanced the
/// watermark of the oldest two hundred and no others. The rest kept their last
/// watermark for ever while `message_event` grew behind it, and every dashboard,
/// report and export for those workspaces served facts that were correct as of
/// some moment in the past with nothing on the surface to say so — the worse
/// failure for a metrics surface, because a missing number is visible and a
/// stale one is not.
///
/// `ROLLUP-LAG` could not catch it either: `alert_evaluate` reads the same
/// watermark under the same fixed prefix, so past the two-hundredth workspace
/// nothing was measuring the lag either.
pub const SWEEP: tp_db::repo::sweep::SweepName = "analytics_rollup";

/// Dirty days restated per workspace per tick.
pub const DIRTY_DAYS_PER_TICK: i64 = 8;

/// The zone local days are bucketed into.
///
/// UTC, and stated rather than assumed: a rollup that silently picked the
/// server's zone would produce day boundaries no operator could reproduce.
pub const DEFAULT_TIMEZONE: &str = "UTC";

/// What one sweep did. Recorded on the tick row, so "is the rollup keeping up"
/// is a query rather than a guess.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SweepReport {
    /// Workspaces visited.
    pub workspaces: u32,
    /// Workspaces that had something to do.
    pub workspaces_advanced: u32,
    /// Workspaces another node was already rolling up.
    pub workspaces_locked_out: u32,
    /// Events consumed.
    pub events: i64,
    /// Days restated by the lead-measure pass.
    pub days_restated: u64,
    /// The largest lag seen, in seconds.
    pub max_lag_seconds: i64,
    /// Metric definitions upserted into the published registry this tick.
    ///
    /// A constant on a healthy instance. It is in the report because a `0`
    /// here is the difference between "the registry is published" and "`GET
    /// /reports/definitions` has been empty since install", and that question
    /// should be answerable from `scheduler_tick.last_result` rather than by
    /// reading the table.
    pub metrics_published: usize,
    /// Whether the estate is larger than one page, so the next tick continues
    /// from where this one stopped.
    ///
    /// Not a warning, and not the `truncated` flag it replaces: that one meant
    /// "the tail is not being swept", which was true and unactionable. This
    /// means "the tail is next".
    pub more_to_come: bool,
}

/// The `analytics_rollup` scheduler tick.
#[derive(Debug, Clone)]
pub struct AnalyticsRollupTick {
    /// The zone local days are bucketed into.
    timezone: String,
    /// Events per statement.
    batch_size: i64,
}

impl Default for AnalyticsRollupTick {
    fn default() -> Self {
        Self {
            timezone: DEFAULT_TIMEZONE.to_owned(),
            batch_size: BATCH_SIZE,
        }
    }
}

/// What one workspace's pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkspaceReport {
    /// Whether anything moved.
    pub advanced: bool,
    /// Whether another node held the lock.
    pub locked_out: bool,
    /// Events consumed.
    pub events: i64,
    /// Days restated.
    pub days_restated: u64,
    /// The worst lag seen.
    pub max_lag_seconds: i64,
}

impl AnalyticsRollupTick {
    /// A tick that buckets days in a specific zone.
    #[must_use]
    pub fn in_timezone(timezone: impl Into<String>) -> Self {
        Self {
            timezone: timezone.into(),
            batch_size: BATCH_SIZE,
        }
    }

    /// A different batch size, for tests and very small instances.
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: i64) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Roll one workspace forward, up to [`MAX_BATCHES_PER_WORKSPACE`] batches.
    ///
    /// Public because it is also what an operator-triggered backfill and an
    /// integration test need, and because a deployment whose role cannot perform
    /// the cross-tenant sweep can drive this one workspace at a time.
    pub async fn roll_up_workspace(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
    ) -> Result<WorkspaceReport, TickError> {
        let scope = WorkspaceScope::system_for(workspace);
        let mut report = WorkspaceReport::default();

        for _ in 0..MAX_BATCHES_PER_WORKSPACE {
            let now = ctx.now();
            let mut tx = scope.begin(ctx.pool()).await?;

            if !repo::try_rollup_lock(&mut tx, workspace).await? {
                report.locked_out = true;
                tx.rollback().await.map_err(tp_db::DbError::from)?;
                return Ok(report);
            }

            let watermark = repo::watermark(&mut tx, workspace).await?;
            if !repo::has_pending_events(&mut tx, workspace, &watermark).await? {
                tx.rollback().await.map_err(tp_db::DbError::from)?;
                break;
            }

            let batch = repo::rollup_batch(
                &mut tx,
                workspace,
                &watermark,
                &self.timezone,
                self.batch_size,
                now,
            )
            .await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;

            report.events = report.events.saturating_add(batch.rows);
            report.max_lag_seconds = report.max_lag_seconds.max(batch.lag_seconds.unwrap_or(0));
            if batch.is_empty() {
                break;
            }
            report.advanced = true;
            // A short batch means the workspace is caught up; another statement
            // would only pay for the lock and the watermark read.
            if batch.rows < self.batch_size {
                break;
            }
        }

        report.days_restated = self.restate_dirty_days(ctx, workspace).await?;
        Ok(report)
    }

    /// Restate the once-only lead measures for this workspace's dirty days.
    ///
    /// Separate from the additive pass and idempotent: `leads_contacted`,
    /// `leads_replied`, `leads_positive` and `opportunities` are `SET` from
    /// `campaign_lead` and `deal`, not `+=`, so a day can be restated any number
    /// of times without drifting. Late DSNs and provider callbacks are exactly
    /// why that matters.
    async fn restate_dirty_days(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
    ) -> Result<u64, TickError> {
        let scope = WorkspaceScope::system_for(workspace);
        let days = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            repo::pending_dirty_days(&mut conn, workspace, DIRTY_DAYS_PER_TICK).await?
        };

        let mut restated = 0_u64;
        for day in days {
            let now = ctx.now();
            let mut tx = scope.begin(ctx.pool()).await?;
            repo::recompute_day_lead_measures(&mut tx, workspace, day, &self.timezone, now).await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            restated = restated.saturating_add(1);
        }
        Ok(restated)
    }
}

#[async_trait]
impl TickHandler for AnalyticsRollupTick {
    fn name(&self) -> &'static str {
        "analytics_rollup"
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        // The published metric registry, before any number is rolled up.
        //
        // No migration seeds `metric`, and this is its only writer, so without
        // this line `GET /reports/definitions` serves an empty list for ever
        // while its own preamble tells the reader those are the definitions
        // every number is computed from. Publishing here rather than at boot
        // keeps it on the process that owns the numbers: an upsert of a
        // compile-time constant, idempotent, and cheap enough to repeat.
        let published = crate::services::analytics::AnalyticsService::new(ctx.clone())
            .publish_registry()
            .await
            .map_err(|error| TickError::new("metric_registry_publish_failed", error.to_string()))?;

        let scope = WorkspaceScope::system();
        let page = {
            let mut conn = scope.acquire(ctx.pool()).await?;
            sweep::next_page(&mut conn, SWEEP).await?
        };

        let mut report = SweepReport {
            metrics_published: published,
            more_to_come: page.more_to_come(),
            ..SweepReport::default()
        };
        // The last workspace this pass finished. A tick cancelled at shutdown
        // hands the rest of the page to the next tick rather than skipping it.
        let mut last_completed = None;
        for &workspace in page.workspaces() {
            if ctx.shutdown().is_cancelled() {
                break;
            }
            report.workspaces = report.workspaces.saturating_add(1);
            let one = self.roll_up_workspace(ctx, workspace).await?;
            last_completed = Some(workspace);
            if one.locked_out {
                report.workspaces_locked_out = report.workspaces_locked_out.saturating_add(1);
            }
            if one.advanced {
                report.workspaces_advanced = report.workspaces_advanced.saturating_add(1);
            }
            report.events = report.events.saturating_add(one.events);
            report.days_restated = report.days_restated.saturating_add(one.days_restated);
            report.max_lag_seconds = report.max_lag_seconds.max(one.max_lag_seconds);
        }
        {
            let mut conn = scope.acquire(ctx.pool()).await?;
            page.commit_through(&mut conn, last_completed).await?;
        }

        Ok(Some(serde_json::to_value(report).unwrap_or_default()))
    }
}

// ── the backfill job ────────────────────────────────────────────────────────

/// Arguments for [`AnalyticsBackfillJob`].
#[derive(Debug, Clone, serde::Deserialize)]
pub struct BackfillArgs {
    /// First day to restate, inclusive.
    pub from: NaiveDate,
    /// Last day to restate, inclusive.
    pub to: NaiveDate,
    /// The zone the days are interpreted in.
    #[serde(default = "default_timezone")]
    pub timezone: String,
    /// Why. Recorded on `rollup_dirty_day.reason`.
    #[serde(default = "default_reason")]
    pub reason: String,
}

fn default_timezone() -> String {
    DEFAULT_TIMEZONE.to_owned()
}

fn default_reason() -> String {
    "backfill".to_owned()
}

/// The longest range one backfill job will mark, so a fat-fingered request
/// cannot enqueue a decade of recomputation.
pub const MAX_BACKFILL_DAYS: i64 = 400;

/// Mark a range of days for recomputation.
///
/// It recomputes nothing itself: it writes `rollup_dirty_day` rows and lets the
/// tick do the work under the lock that already exists. One writer, one
/// protocol.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnalyticsBackfillJob;

#[async_trait]
impl JobHandler for AnalyticsBackfillJob {
    fn kind(&self) -> &'static str {
        "analytics.backfill"
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let Some(workspace) = job.workspace_id else {
            return Err(JobError::permanent(
                "workspace_required",
                "a backfill names one workspace's days; there is no instance-wide backfill",
            ));
        };
        let args: BackfillArgs = serde_json::from_value(job.payload.clone()).map_err(|error| {
            JobError::permanent("invalid_payload", format!("backfill arguments: {error}"))
        })?;
        if args.to < args.from {
            return Err(JobError::permanent(
                "invalid_range",
                "the range ends before it starts",
            ));
        }
        let span = (args.to - args.from).num_days().saturating_add(1);
        if span > MAX_BACKFILL_DAYS {
            return Err(JobError::permanent(
                "range_too_large",
                format!("{span} days requested; the maximum is {MAX_BACKFILL_DAYS}"),
            ));
        }

        let scope = WorkspaceScope::system_for(workspace);
        let now = ctx.now();
        let mut tx = scope
            .begin(ctx.pool())
            .await
            .map_err(|error| JobError::retryable("database", error.to_string()))?;

        for offset in 0..span {
            let Some(day) = args.from.checked_add_signed(Duration::days(offset)) else {
                break;
            };
            repo::mark_dirty_day(&mut tx, workspace, day, &args.reason, now)
                .await
                .map_err(|error| JobError::retryable("database", error.to_string()))?;
        }

        // `DbError::from`, not `error.to_string()`.
        //
        // The two `map_err`s above are handed a `tp_db::DbError`, whose `Display`
        // is guaranteed to carry no server-written text. **`commit()` is not** —
        // it returns a raw `sqlx::Error`, and `sqlx::Error::Database`'s `Display`
        // is `"error returned from database: {0}"` over the `PgDatabaseError`,
        // which renders `db.message()` verbatim. So the identical-looking third
        // line was the one that put PostgreSQL's own words — the constraint it
        // refused, the table it could not see — into `JobError::retryable`'s
        // detail, which becomes `job.last_error`, which `v1/jobs.rs:191`
        // serialises into `JobView.error` for any principal holding
        // `Permission::JobRead`.
        //
        // That is the same disclosure the `42501` arm in `tp-db/src/error.rs`
        // was fixed for, arriving at the same sink by a route that never becomes
        // a `DbError` and that no audit built around the `DbError` type could
        // see. `From<sqlx::Error> for DbError` is the conversion that applies the
        // invariant, and it is what the other sixty-odd `commit()` sites in this
        // workspace already do.
        //
        // The gate is `every_commit_routes_its_raw_sqlx_error_through_db_error_from`
        // in `backend/tests/db_error_sink_map.rs`, and it is the ONLY test that
        // fails if this line reverts — measured, twice. The unit test below is
        // about the conversion, not about this line; its name says so.
        tx.commit().await.map_err(|error| {
            JobError::retryable("database", tp_db::DbError::from(error).to_string())
        })?;
        Ok(())
    }
}

/// Whether a rollup lag is past the point where a response must say so.
#[must_use]
pub const fn lag_is_stale(lag_seconds: i64, threshold_seconds: i64) -> bool {
    lag_seconds > threshold_seconds
}

/// The instant a lag corresponds to, for a human-readable "current as of".
#[must_use]
pub fn current_as_of(now: DateTime<Utc>, lag_seconds: i64) -> DateTime<Utc> {
    now.checked_sub_signed(Duration::seconds(lag_seconds.max(0)))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `DbError::from` does to a commit failure — the **conversion**, in
    /// isolation. This test does not reach [`AnalyticsBackfillJob::run`], and
    /// its name says so on purpose.
    ///
    /// # It was called something it could not deliver
    ///
    /// Until 2026-08-13 this was
    /// `a_commit_failure_does_not_put_the_drivers_words_in_job_last_error`, and
    /// the handoff describing it called it "pinning that a commit failure cannot
    /// put driver text in `job.last_error`". A verifier then reintroduced the
    /// exact original leak —
    ///
    /// ```ignore
    /// tx.commit()
    ///     .await
    ///     .map_err(|error| JobError::retryable("database", error.to_string()))?;
    /// ```
    ///
    /// — and watched this test **pass**. It builds its own `JobError` from a
    /// string it converted itself and never calls the handler, so no mutation at
    /// the call site has a path to travel down to it. A name that promises path
    /// coverage over a test that cannot see the path is worse than no test at
    /// all: it is how the next author deletes the gate that *does* cover the
    /// path, believing this one covers them.
    ///
    /// # What covers the path
    ///
    /// `every_commit_routes_its_raw_sqlx_error_through_db_error_from` in
    /// `backend/tests/db_error_sink_map.rs`. It is a **source** gate because no
    /// type can catch this: `commit()` returns a raw [`sqlx::Error`],
    /// `impl Into<String>` and `impl Fn(E) -> _ where E: Display` both accept one
    /// happily, and the leaking line is character-for-character the shape of the
    /// two safe `map_err`s above it. That gate does go red on the mutation, and
    /// prints why.
    ///
    /// # What is still worth pinning here, beside the call site
    ///
    /// The premise that gate rests on, in two halves:
    ///
    /// 1. routing through `DbError::from` **is** what strips the driver's and
    ///    the server's own words — so "names `DbError::from`" is a real safety
    ///    property and not a spelling convention;
    /// 2. `JobError::retryable` then carries the converted text onward
    ///    **unchanged**, into `job.last_error`, which `v1/jobs.rs` serialises
    ///    into `JobView.error` for any principal holding `Permission::JobRead`.
    ///
    /// If either half stopped being true, the source gate would keep passing
    /// while sanctioning nothing.
    #[test]
    fn converting_a_commit_failure_through_db_error_first_leaves_no_driver_text() {
        let raw = sqlx::Error::WorkerCrashed.to_string();
        let converted = tp_db::DbError::from(sqlx::Error::WorkerCrashed).to_string();
        assert!(
            raw.contains("crashed background worker") && !converted.contains(&raw),
            "premise: `From<sqlx::Error> for DbError` is what strips the driver's and \
             the server's own text. raw={raw} converted={converted}"
        );

        let error = JobError::retryable("database", converted.clone());
        let JobError::Retryable { code, message } = &error else {
            panic!("a commit failure is retryable; got {error:?}");
        };
        assert_eq!(*code, "database");
        assert!(
            !message.contains(&raw),
            "`JobError::retryable` re-derived driver text that the conversion had already \
             stripped. This is half two of the premise: whatever `DbError::from` produces \
             is what reaches `job.last_error` verbatim, so the carrier must add nothing. \
             Got {message}"
        );
        assert_eq!(
            message, &converted,
            "and the SQLSTATE-bearing text must survive the carrier too, or an operator \
             loses the only thing that tells two rollup failures apart.\n\n\
             Note what this does NOT assert: that the call site in \
             `AnalyticsBackfillJob::run` actually performs the conversion. Nothing here \
             calls the handler. `every_commit_routes_its_raw_sqlx_error_through_db_error_from` \
             in `backend/tests/db_error_sink_map.rs` is what asserts that"
        );
    }

    #[test]
    fn the_tick_claims_the_name_the_schema_seeded() {
        // `0061_queue_scheduler_tick.sql` seeds `analytics_rollup` at 30s. A
        // handler whose name does not match a seeded row never runs at all, and
        // the failure mode is silence.
        assert_eq!(AnalyticsRollupTick::default().name(), "analytics_rollup");
    }

    #[test]
    fn the_job_kind_matches_the_schemas_pattern() {
        // `job.kind` is checked against `^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`.
        let kind = AnalyticsBackfillJob.kind();
        let (left, right) = kind.split_once('.').expect("kind has a dot");
        assert!(!left.is_empty() && !right.is_empty());
        assert!(
            kind.chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.')
        );
        assert!(kind.len() <= 64);
    }

    #[test]
    fn a_backfill_payload_round_trips_with_its_defaults() {
        let args: BackfillArgs =
            serde_json::from_value(serde_json::json!({"from": "2026-07-01", "to": "2026-07-28"}))
                .expect("valid payload");
        assert_eq!(args.timezone, "UTC");
        assert_eq!(args.reason, "backfill");
        assert_eq!(
            (args.to - args.from).num_days(),
            27,
            "28 days inclusive is 27 days apart"
        );
    }

    #[test]
    fn staleness_is_a_threshold_not_a_guess() {
        assert!(!lag_is_stale(10, 300));
        assert!(!lag_is_stale(300, 300));
        assert!(lag_is_stale(301, 300));
    }

    #[test]
    fn the_as_of_instant_walks_back_by_the_lag_and_never_forward() {
        let now = DateTime::parse_from_rfc3339("2026-08-06T09:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        assert_eq!(
            current_as_of(now, 60),
            DateTime::parse_from_rfc3339("2026-08-06T08:59:00Z")
                .expect("valid instant")
                .with_timezone(&Utc)
        );
        // A negative lag is a clock problem, not a licence to report the future.
        assert_eq!(current_as_of(now, -60), now);
    }

    #[test]
    fn one_workspace_cannot_monopolise_a_thirty_second_tick() {
        const { assert!(BATCH_SIZE > 0) };
        const { assert!(MAX_BATCHES_PER_WORKSPACE > 0) };
        let ceiling =
            BATCH_SIZE.saturating_mul(i64::try_from(MAX_BATCHES_PER_WORKSPACE).unwrap_or(i64::MAX));
        assert!(
            ceiling <= 100_000,
            "{ceiling} events per workspace per tick"
        );
    }

    #[test]
    fn a_configured_batch_size_and_zone_are_honoured() {
        let tick = AnalyticsRollupTick::in_timezone("Europe/Paris").with_batch_size(10);
        assert_eq!(tick.batch_size, 10);
        assert_eq!(tick.timezone, "Europe/Paris");
    }

    #[test]
    fn a_sweep_report_serialises_to_the_shape_the_tick_row_holds() {
        let report = SweepReport {
            workspaces: 3,
            workspaces_advanced: 2,
            workspaces_locked_out: 1,
            events: 4_000,
            days_restated: 5,
            max_lag_seconds: 12,
            metrics_published: 9,
            more_to_come: false,
        };
        let json = serde_json::to_value(report).expect("serialises");
        assert_eq!(json["workspaces_locked_out"], 1);
        assert_eq!(json["events"], 4_000);
        assert_eq!(
            json["metrics_published"], 9,
            "the count has to reach `scheduler_tick.last_result`, or \"has the metric \
             registry ever published\" is only answerable by querying the table"
        );
    }
}
