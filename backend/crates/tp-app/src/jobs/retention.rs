//! Nightly pruning under the retention policy.
//!
//! Two entry points, because retention is two different shapes of work and
//! pretending otherwise is what produces the outage:
//!
//! * [`RetentionPruneTick`] — the hourly `retention_prune` tick. Instance-wide.
//!   Resolves the instance floor for every `partition_drop` class and drops the
//!   partitions that nobody is entitled to any more. This is O(1) per partition
//!   and it is how ~95 % of the bytes leave.
//! * [`RetentionPruneHandler`] — job kind `retention.prune`, one workspace at a
//!   time. Bounded, batched work for the classes a shared partition cannot
//!   serve: `row_delete` on the small unpartitioned tables, and `bytes_only`
//!   where the payload goes but the counting row stays.
//!
//! # Why the tick does not enqueue a job per workspace per class
//!
//! Because a page of workspaces × 14 classes is that many queue rows an hour
//! that exist only to describe a schedule the tick already has. The tick sweeps
//! workspaces itself, in keyset order, resuming at [`SWEEP`]'s cursor and
//! wrapping at the end of the estate; the *job* exists for the case a job is
//! right for — an operator pressing "apply my new retention setting now" and
//! wanting to watch it finish.
//!
//! # The safety property
//!
//! Nothing here can make an expired lead re-contactable. `suppression_entry`,
//! `instance_suppression_entry` and `lead_tombstone` are on
//! [`crate::services::retention::PROTECTED_TABLES`], which is checked before a
//! statement is built rather than trusted to the catalogue. A retention pass
//! removes the *evidence of contact*; it never removes the *record of consent
//! withdrawn*.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use serde::{Deserialize, Serialize};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::scheduler::tick::{TickError, TickHandler};
use crate::services::retention::{
    ClassReport, EstateBasis, MAX_FLOOR_WORKSPACES, RetentionClass, RetentionError,
    RetentionService, SweepReport,
};

/// The `scheduler_tick.name` this tick serves (seeded in
/// `0061_queue_scheduler_tick.sql`, objid 8, hourly).
pub const TICK_NAME: &str = "retention_prune";

/// The `job.kind` the per-workspace handler claims.
pub const JOB_KIND: &str = "retention.prune";

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep. The partition pass is instance-wide and unbounded by
/// workspace count; the cursor bounds only the row-level work.
///
/// # It rotates now, and the comment here said so before it was true
///
/// `WORKSPACES_PER_TICK` was `200`, and this comment first claimed the bound
/// made a 5 000-workspace instance "take several hours to come round rather than
/// one hour that never finishes". Nothing came round: `live_workspaces`
/// ordered by `created_at` and carried no cursor between ticks — there was no
/// cursor to carry, in this module or in `scheduler_tick` — so every hour
/// visited the same oldest two hundred live workspaces and the 201st was never
/// pruned. For a compliance control that is a retention promise the instance did
/// not keep past its 200th tenant, while `retention_run` recorded a clean sweep
/// every hour. The second version of the comment said all of that and left the
/// defect in place; this is the fix.
///
/// `0205_workspace_sweep_cursor.sql` holds the cursor, so the pass now resumes
/// where the last tick stopped and wraps at the end of the estate. The original
/// sentence is finally true: an instance of any size comes round, in
/// `ceil(N / 5000)` hourly ticks.
pub const SWEEP: tp_db::repo::sweep::SweepName = "retention_prune";

/// The `retention_prune` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct RetentionPruneTick;

#[async_trait]
impl TickHandler for RetentionPruneTick {
    fn name(&self) -> &'static str {
        TICK_NAME
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = sweep(ctx).await.map_err(|error| to_tick_error(&error))?;
        for (class, why) in report.skipped() {
            // A skipped class is not a failure and is not silence either. The
            // reason `message_raw` was never pruned before is that a catalogue
            // row pointed at a table that does not exist and nothing said so.
            tracing::info!(class, reason = why, "retention class skipped");
        }
        tracing::info!(
            partitions = report.partitions_dropped(),
            rows = report.rows_deleted(),
            "retention sweep finished"
        );
        serde_json::to_value(&report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// One whole sweep: partitions first, then the bounded per-workspace passes.
///
/// # Errors
///
/// Any database failure, and a catalogue row that names a table retention may
/// never touch — that one is a hard error rather than a skip, because it means
/// somebody edited the catalogue into a shape that could delete a suppression
/// list.
///
/// # Which failures write a `retention_run` row, and which deliberately do not
///
/// This boundary is drawn on purpose and it is not "everything that fails".
/// Read it before concluding the recording is incomplete.
///
/// **Recorded.** A failure that happened *to a class*: `drop_expired_partitions`
/// blowing up, the protected-table refusal, and `purge_workspace` failing in
/// [`prune_workspace`]. Those three reach `record_failure`, which writes
/// `status = 'failed'` against that class and then lets the error propagate.
///
/// **Not recorded.** Every other `?` in this function, all of which are
/// instance-level: `classes()` and `estate()` (the catalogue and the estate
/// read), `record_run` itself, the two `scope.acquire` calls, `next_page` and
/// `commit_through` on the sweep cursor, and `effective()` at the top of
/// [`prune_workspace`]. Each returns `Err` having written nothing, and a 1 ms
/// pool budget on `classes()` has been measured doing exactly that: `sweep`
/// returns `Db(Sql(57014))` and the `retention_run` row count does not move.
///
/// **Why that is the right line rather than a hole.** `retention_run.class` is
/// a NOT-NULL foreign key into `retention_class`. A failure reading the
/// catalogue has, by construction, no class to attribute itself to — there is
/// no honest value for that column. The obvious escape, a sentinel class like
/// `'(sweep)'`, would need a real `retention_class` row to satisfy the key, and
/// `retention_class` is a **published tenant surface**: `GET /gdpr/retention`
/// iterates every row in it and returns them as things this instance retains.
/// Fabricating one would put a non-existent data class into a compliance
/// disclosure to fix a bookkeeping gap. That trade is not worth making.
///
/// **And they are not silent.** `to_tick_error` and `retention_job_error` carry
/// the same code and the same `operator_message()` — which now names the
/// SQLSTATE — into `scheduler_tick.last_error` and `job.last_error`. So the two
/// sinks answer two different questions, and that is the boundary:
/// `retention_run` answers *"what happened to class X"*, and
/// `scheduler_tick.last_error` answers *"did the sweep run at all"*. A failure
/// that cannot name a class belongs to the second question, and is recorded
/// there.
pub async fn sweep(ctx: &AppCtx) -> Result<SweepReport, RetentionError> {
    let service = RetentionService::new(ctx.clone());
    let started_at = ctx.now();
    let classes = service.classes().await?;
    let mut report = SweepReport::default();

    // ── 1. Partition drops. Instance-wide, O(1) per partition. ──────────────
    //
    // The estate is read **once** for the whole pass. It used to be read twice
    // per class — once by `drop_expired_partitions` and once again by a
    // `cutoff_for` helper that recomputed the same floor purely to write it
    // into `retention_run` — which is sixteen full-estate reads an hour on a
    // fourteen-class catalogue, and two chances per class for the two numbers
    // to disagree.
    let partitioned: Vec<&RetentionClass> = classes
        .iter()
        .filter(|c| c.method == "partition_drop")
        .collect();
    if !partitioned.is_empty() {
        let estate = service.estate().await?;
        if estate.basis() == EstateBasis::TooLarge {
            // Not a skip and not a failure: the pass still drops partitions,
            // at the catalogue's own retention instead of the estate maximum.
            // Said out loud because it is the one state in which this instance
            // keeps more than it strictly has to, and an operator watching disk
            // is owed the reason.
            tracing::warn!(
                ceiling = MAX_FLOOR_WORKSPACES,
                "the retention floor is the catalogue's, not the estate's: more live \
                 workspaces than the floor descent will read"
            );
        }
        for class in partitioned {
            let floor = estate.floor_for(class);
            // The cutoff recorded in `retention_run` is the one this pass acted
            // on, taken from the same floor rather than resolved a second time.
            // Resolved *before* the pass rather than after it, because the
            // failed path records a row too and a `retention_run` row must
            // carry the cutoff whether or not the pass got that far.
            let cutoff = floor.days.map_or(started_at, |days| {
                started_at - Duration::days(i64::from(days))
            });
            let attempted = if class.targets_protected_table() {
                Err(RetentionError::ProtectedTable {
                    class: class.key.clone(),
                    table: class.target_table.clone(),
                })
            } else {
                service.drop_expired_partitions(class, floor).await
            };
            let outcome = match attempted {
                Ok(outcome) => outcome,
                Err(error) => {
                    // Record, then propagate — in that order, and both. An
                    // operator reading `retention_run` the next morning must see
                    // *which* class blew up and *why*; the caller must still get
                    // the error, because `40001`/`40P01` reaching the retry loop
                    // is what 0210 exists for and a swallowed one is a sweep that
                    // silently did not happen. `record_failure` opens its own
                    // transaction on a fresh connection, which is what makes this
                    // safe after an abort.
                    service
                        .record_failure(None, &class.key, &error, cutoff, started_at)
                        .await;
                    return Err(error);
                }
            };
            // A failure of `record_run` itself is deliberately *not* fed to
            // `record_failure`: the recorder is the thing that just failed, and
            // a second write through it is not evidence of anything.
            service
                .record_run(None, &outcome, cutoff, started_at)
                .await?;
            report.classes.push(outcome);
        }
    }

    // ── 2. Row-level work, per workspace, bounded and rotating. ─────────────
    //
    // The cursor is committed after the loop rather than when the page is read,
    // so a process killed mid-page repeats that page next hour instead of
    // skipping it. For a deletion promise, repeating is free — every class's
    // pass is idempotent — and skipping is a workspace whose expired data
    // survives another whole rotation.
    let scope = WorkspaceScope::system();
    let page = {
        let mut conn = scope.acquire(ctx.pool()).await?;
        tp_db::repo::sweep::next_page(&mut conn, SWEEP).await?
    };
    let mut last_completed = None;
    for &workspace in page.workspaces() {
        let per_workspace = prune_workspace(ctx, workspace, &classes).await?;
        report.classes.extend(per_workspace);
        last_completed = Some(workspace);
    }
    {
        let mut conn = scope.acquire(ctx.pool()).await?;
        page.commit_through(&mut conn, last_completed).await?;
    }

    Ok(report)
}

/// Every class's bounded pass for one workspace.
///
/// # Errors
///
/// Any database failure.
pub async fn prune_workspace(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    classes: &[RetentionClass],
) -> Result<Vec<ClassReport>, RetentionError> {
    let service = RetentionService::new(ctx.clone());
    let started_at = ctx.now();
    let effective = service.effective(workspace).await?;
    let mut reports = Vec::new();

    for class in classes
        .iter()
        .filter(|c| c.method == "row_delete" || c.method == "bytes_only")
    {
        let Some((_, resolved)) = effective.iter().find(|(c, _)| c.key == class.key) else {
            continue;
        };
        let cutoff = resolved.days.map_or(started_at, |days| {
            started_at - Duration::days(i64::from(days))
        });
        let outcome = match service.purge_workspace(workspace, class, *resolved).await {
            Ok(outcome) => outcome,
            Err(error) => {
                // The same hole the partition pass had, in the path an operator
                // reaches by pressing "apply my new retention now": the `?` here
                // used to return before anything was written, so a workspace
                // whose purge failed looked identical to one that had nothing to
                // do. Recorded against the workspace, so it is visible to the
                // tenant's own `retention_run` reads and not only to the estate.
                service
                    .record_failure(Some(workspace), &class.key, &error, cutoff, started_at)
                    .await;
                return Err(error);
            }
        };
        // Only record a run that did something, or that was refused for a
        // reason worth reading. Fourteen "nothing to do" rows per workspace per
        // hour would bury the ones that matter.
        if outcome.rows_deleted > 0 || outcome.rows_blanked > 0 || outcome.skipped.is_some() {
            service
                .record_run(Some(workspace), &outcome, cutoff, started_at)
                .await?;
        }
        reports.push(outcome);
    }
    Ok(reports)
}

// `cutoff_for` used to be here: it called `instance_floor` a second time per
// class, purely to turn the same floor into the timestamp written to
// `retention_run.cutoff`. It is gone rather than fixed. The floor is now read
// once for the whole pass and the cutoff is derived from the value the pass
// actually pruned at, so the recorded cutoff cannot describe a different
// reading of the estate from the one that dropped the partitions.

// `live_workspaces` used to be here: `select id from workspace where deleted_at
// is null order by created_at limit $1`, its own statement, its own ordering and
// its own copy of the ceiling. It is gone rather than fixed. A second
// enumeration of the estate is a second thing to give a cursor, and the whole
// finding was that eight of them had drifted into three different answers to one
// question; `repo::sweep::next_page` is now the only way in, and the ordering
// went from `created_at` to `id` with it — which is what a keyset cursor needs
// and is the same order every other sweep already used.

/// What `retention.prune` is asked to do.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrunePayload {
    /// Restrict to one class. `None` means every class this workspace has.
    #[serde(default)]
    pub class: Option<String>,
}

/// The `retention.prune` job: one workspace, on demand.
///
/// The tick already sweeps every workspace hourly. This exists for the operator
/// who has just shortened their retention and wants it applied now, with a job
/// row to watch — which is exactly the case a job is for and a tick is not.
#[derive(Debug, Clone, Copy, Default)]
pub struct RetentionPruneHandler;

#[async_trait]
impl JobHandler for RetentionPruneHandler {
    fn kind(&self) -> &'static str {
        JOB_KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let Some(workspace) = job.workspace_id else {
            return Err(JobError::permanent(
                "workspace_required",
                "retention.prune acts on one workspace; the instance-wide pass is the \
                 retention_prune tick",
            ));
        };
        let payload: PrunePayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;

        let service = RetentionService::new(ctx.clone());
        let mut classes = service
            .classes()
            .await
            .map_err(|error| retention_job_error(&error))?;
        if let Some(wanted) = payload.class.as_deref() {
            classes.retain(|class| class.key == wanted);
            if classes.is_empty() {
                return Err(JobError::permanent(
                    "unknown_class",
                    format!("`{wanted}` is not a retention class"),
                ));
            }
        }
        let reports = prune_workspace(ctx, workspace, &classes)
            .await
            .map_err(|error| retention_job_error(&error))?;
        let deleted: i64 = reports.iter().map(|r| r.rows_deleted).sum();
        let blanked: i64 = reports.iter().map(|r| r.rows_blanked).sum();
        tracing::info!(%workspace, deleted, blanked, "retention.prune finished");
        Ok(())
    }

    fn max_runtime(&self) -> Option<std::time::Duration> {
        // Fourteen classes × twenty bounded statements each. Comfortably inside
        // ten minutes on any instance, and a lease that expires mid-pass simply
        // re-runs work that is idempotent by construction.
        Some(std::time::Duration::from_mins(10))
    }
}

/// A retention failure that the queue can reason about.
///
/// A protected-table violation is **permanent**: retrying it would retry the
/// attempt to delete a suppression list, and the fix is a catalogue edit, not
/// another attempt.
// Both mappers take `&RetentionError` rather than consuming one: since the
// code and the message come from the error's own accessors, neither needs to
// own it, and `record_failure` on the paths above wants to read the same error
// before it is mapped.
fn retention_job_error(error: &RetentionError) -> JobError {
    // The code and the text are the same ones `retention_run.error` gets, so an
    // operator comparing `job.last_error` with the run row is comparing like
    // with like. Only the retryability is decided here, and it is still an
    // exhaustive match so a new variant cannot default to "retry the attempt to
    // delete a suppression list".
    let (code, message) = (error.code(), error.operator_message());
    match error {
        RetentionError::Db(_) => JobError::retryable(code, message),
        RetentionError::ProtectedTable { .. }
        | RetentionError::MissingObject { .. }
        | RetentionError::UnknownClass(_) => JobError::permanent(code, message),
    }
}

fn to_tick_error(error: &RetentionError) -> TickError {
    TickError::new(error.code(), error.operator_message())
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(RetentionPruneHandler)
}

/// The tick, ready to register.
#[must_use]
pub fn tick() -> Arc<dyn TickHandler> {
    Arc::new(RetentionPruneTick)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::retention::PROTECTED_TABLES;

    #[test]
    fn the_tick_name_matches_the_seeded_scheduler_row() {
        // `0061_queue_scheduler_tick.sql` seeds `retention_prune` at objid 8.
        // A tick whose name does not match a seeded row is never due and never
        // says so — it just quietly does nothing forever.
        assert_eq!(RetentionPruneTick.name(), "retention_prune");
    }

    #[test]
    fn the_job_kind_matches_the_schema_regex() {
        // `job.kind` is CHECKed against '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'.
        let kind = RetentionPruneHandler.kind();
        let (left, right) = kind.split_once('.').expect("kind has exactly one dot");
        assert!(!left.is_empty() && !right.is_empty());
        assert!(!right.contains('.'));
        assert!(
            kind.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
        );
    }

    #[test]
    fn a_protected_table_is_a_permanent_failure_not_a_retry() {
        let error = retention_job_error(&RetentionError::ProtectedTable {
            class: "suppression".to_owned(),
            table: "suppression_entry".to_owned(),
        });
        assert!(
            !error.is_retryable(),
            "retrying an attempt to delete the suppression list is not a recovery strategy"
        );
        assert_eq!(error.code(), "retention_refused");
    }

    #[test]
    fn the_deny_list_reaches_this_module() {
        assert!(PROTECTED_TABLES.contains(&"suppression_entry"));
    }

    #[tokio::test]
    async fn a_prune_job_with_no_workspace_is_refused_before_any_query() {
        // The pool points at a port nothing listens on, so reaching a query
        // would hang rather than return — this passing proves the refusal is
        // structural.
        let ctx = crate::AppCtx::build(crate::CtxParts::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                .expect("a lazy pool needs no server"),
            crate::AppConfig::for_tests(),
            tokio_util::sync::CancellationToken::new(),
        ));
        let job = JobEnvelope {
            id: tp_domain::ids::JobId::new(),
            kind: JOB_KIND.to_owned(),
            workspace_id: None,
            payload: serde_json::json!({}),
            attempt: 1,
        };
        let error = RetentionPruneHandler
            .run(&ctx, &job)
            .await
            .expect_err("an instance-wide prune is the tick's job, not this one's");
        assert_eq!(error.code(), "workspace_required");
        assert!(!error.is_retryable());
    }
}
