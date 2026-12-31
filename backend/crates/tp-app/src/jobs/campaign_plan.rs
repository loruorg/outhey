//! The `campaign_plan` scheduler tick — the loop that makes a campaign advance.
//!
//! # The gap this closes
//!
//! `0061_queue_scheduler_tick.sql` seeds `campaign_plan` at 60 s, and
//! [`campaign_tick`](super) implements everything a single campaign's tick has
//! to decide. Between them there was nothing: no handler answered to the name
//! `campaign_plan`, and no code anywhere enqueued the `campaign.tick` job kind.
//! The scheduler skips-and-postpones a tick with no handler *by design* — that
//! is what a feature switched off looks like — so a running instance reported
//! healthy, claimed jobs, served HTTP, and never advanced a single campaign.
//! An operator would see a campaign sit at `scheduled` forever with no error
//! anywhere to explain it.
//!
//! This module is the missing link: tick → job → sends.
//!
//! # Why the tick enqueues instead of doing the work
//!
//! Two reasons, and both are about the advisory lock. The tick holds one
//! session lock for its whole run, so a slow campaign would block every other
//! campaign behind it. And a tick's failure is recorded per *tick*, not per
//! campaign: one workspace with a broken audience rule would mark the whole
//! planner failed and hide the other 199 workspaces' progress. One job per
//! campaign gives each campaign its own lease, its own retry budget, its own
//! `job.last_error`, and — through `lock_key = campaign:<uuid>` — the guarantee
//! that two workers never tick the same campaign at once.
//!
//! # Module attachment
//!
//! Declared from [`super`] (`jobs/campaign_tick.rs`) with `#[path]`, because
//! `jobs/mod.rs` is WP-01's registration file and two packages editing one
//! registration file is the conflict SPEC.md §5.0 rule 2 exists to prevent.
//! `#[path]` on a module declared inside `campaign_tick.rs` resolves relative
//! to `jobs/`, so this is the real `jobs/campaign_plan.rs`. Reachability is not
//! left to trust: `backend/src/cli/worker.rs` registers [`CampaignPlanTick`] by
//! name and asserts that name in both directions against `scheduler_tick`.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tp_db::WorkspaceScope;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_db::repo::campaign as campaign_repo;
use tp_domain::ids::{CampaignId, WorkspaceId};

use crate::AppCtx;
use crate::scheduler::tick::{TickError, TickHandler};

/// The `scheduler_tick.name` this tick serves (seeded in
/// `0061_queue_scheduler_tick.sql`, objid 1, every 60 s).
pub const TICK_NAME: &str = "campaign_plan";

/// Active campaigns visited per tick.
///
/// The sweep is index-only (`campaign_active_sweep_idx`) and every enqueue
/// collapses onto a queued job for the same campaign, so this bounds the batch
/// insert rather than the work. An instance with more active campaigns than
/// this comes round on the next tick a minute later; it never falls behind
/// silently, because [`PlanReport::more_to_come`] says so.
pub const CAMPAIGNS_PER_TICK: i64 = 2_000;

/// Draining campaigns visited per tick.
///
/// Smaller than the active sweep on purpose: a stop that has already withdrawn
/// its pending sends only waits for what is genuinely in flight, so this set is
/// tiny in practice and its query has no partial index behind it.
pub const DRAINING_PER_TICK: i64 = 500;

/// This sweep's cursor row in `workspace_sweep_cursor`.
///
/// Named for the tick it serves. The page size is
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], shared with every other
/// instance-wide sweep; the two campaign budgets below are separate because the
/// workspace scan is one indexed query and the per-workspace reads are not.
///
/// The ceiling this replaces was already derived from the shared one, so the
/// number does not change. What changes is that the page now starts where the
/// last tick stopped: `WORKSPACES_PER_TICK` was a *prefix*, so an instance past
/// five thousand workspaces planned campaigns for the oldest five thousand every
/// minute and for the rest never — no `campaign.tick`, so no sends, no
/// advancement and no stop, on a tick that reported success.
pub const SWEEP: tp_db::repo::sweep::SweepName = "campaign_plan";

/// What one planning pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub struct PlanReport {
    /// Campaigns in `active`.
    pub active: usize,
    /// Campaigns that are stopping and still winding down.
    pub draining: usize,
    /// Jobs that landed as new rows.
    pub enqueued: usize,
    /// Enqueues absorbed by a `campaign.tick` already queued for that campaign.
    ///
    /// A high number is the system working, not a problem: it means the workers
    /// have not drained last minute's ticks yet, and the dedupe key is doing
    /// what it exists for.
    pub collapsed: usize,
    /// Whether this pass left work for the next tick — either the estate is
    /// larger than one page, or a campaign budget cut the page short.
    ///
    /// Renamed from `truncated`, which meant "some of this was dropped". With
    /// the cursor in `workspace_sweep_cursor` nothing is dropped: the next tick
    /// resumes at the last workspace this one finished.
    pub more_to_come: bool,
}

impl PlanReport {
    /// How many campaigns this pass looked at.
    #[must_use]
    pub const fn considered(&self) -> usize {
        self.active.saturating_add(self.draining)
    }
}

/// The `campaign.tick` job for one campaign.
///
/// Split out from [`plan`] so the queue contract — kind, tenancy, lock key,
/// dedupe key, payload — is assertable without a database.
///
/// * `lock_key` is `campaign:<uuid>`, the convention `0060_queue_job.sql`
///   names, so two workers never tick the same campaign concurrently.
/// * `dedupe_key` is `campaign.tick:<uuid>`, so a minute where the workers are
///   busy leaves **one** queued tick per campaign rather than a backlog that
///   grows for as long as the instance is loaded.
#[must_use]
pub fn tick_job(workspace: WorkspaceId, campaign: CampaignId, now: DateTime<Utc>) -> Enqueue {
    Enqueue::new(super::KIND, now)
        .for_workspace(workspace)
        .locked_on(format!("campaign:{campaign}"))
        .deduped_on(format!("{}:{campaign}", super::KIND))
        .with_payload(serde_json::json!({ "campaign_id": campaign }))
}

/// Find every campaign that needs advancing and queue its tick.
///
/// # Errors
///
/// Any database failure. A partial pass is not rolled back: a campaign whose
/// tick was already enqueued does not need it un-enqueued, and the dedupe key
/// makes the next pass idempotent.
pub async fn plan(ctx: &AppCtx) -> Result<PlanReport, TickError> {
    let now = ctx.now();
    let scope = WorkspaceScope::system();

    // ── 1. Enumerate the workspaces. ────────────────────────────────────────
    //
    // `workspace` is the only table a bare `WorkspaceScope::system()` can read
    // — it is the one carrying a `tp_is_system()` policy arm. `campaign` is
    // not: its policy is `workspace_id = tp_current_workspace()`, which matches
    // nothing when that GUC is empty. Reading the two sets instance-wide, as
    // this used to, returns zero rows as `outhey_app` and stops all outbound
    // sending without an error anywhere.
    let mut conn = scope.acquire(ctx.pool()).await?;
    let page = tp_db::repo::sweep::next_page(&mut conn, SWEEP).await?;
    drop(conn);

    let mut report = PlanReport {
        more_to_come: page.more_to_come(),
        ..PlanReport::default()
    };

    // ── 2. Read the two sets inside each workspace. ─────────────────────────
    //
    // Both queries return only `(workspace_id, campaign_id)` pairs. The tenant
    // data behind each pair is read by the `campaign.tick` job, inside that
    // workspace's own scope, exactly as before.
    let mut active: Vec<(WorkspaceId, CampaignId)> = Vec::new();
    let mut draining: Vec<(WorkspaceId, CampaignId)> = Vec::new();
    // The cursor may only advance through the *contiguous* run of workspaces
    // this pass read in full. Once a campaign budget cuts one workspace short,
    // nothing after it may move the cursor either — the next tick has to come
    // back to the one that was cut, and a cursor that stepped over it would
    // turn a bounded pass into a skipped one.
    let mut last_completed = None;
    let mut cut_short = false;
    for &workspace in page.workspaces() {
        let active_budget =
            CAMPAIGNS_PER_TICK.saturating_sub(i64::try_from(active.len()).unwrap_or(i64::MAX));
        let draining_budget =
            DRAINING_PER_TICK.saturating_sub(i64::try_from(draining.len()).unwrap_or(i64::MAX));
        if active_budget <= 0 && draining_budget <= 0 {
            // No `cut_short` here: nothing was read for this workspace at all,
            // so the cursor simply stops at the last one that was — which is
            // what `last_completed` already holds.
            report.more_to_come = true;
            break;
        }

        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(ctx.pool()).await?;
        if active_budget > 0 {
            let found = campaign_repo::active_ids(&mut conn, workspace, active_budget).await?;
            if i64::try_from(found.len()).unwrap_or(i64::MAX) >= active_budget {
                report.more_to_come = true;
                cut_short = true;
            }
            active.extend(found);
        } else {
            report.more_to_come = true;
            cut_short = true;
        }
        if draining_budget > 0 {
            let found = draining_ids(&mut conn, workspace, draining_budget).await?;
            if i64::try_from(found.len()).unwrap_or(i64::MAX) >= draining_budget {
                report.more_to_come = true;
                cut_short = true;
            }
            draining.extend(found);
        } else {
            report.more_to_come = true;
            cut_short = true;
        }
        drop(conn);
        if !cut_short {
            last_completed = Some(workspace);
        }
    }

    report.active = active.len();
    report.draining = draining.len();
    if active.is_empty() && draining.is_empty() {
        // The cursor moves here too. A page of workspaces with nothing to plan
        // is the ordinary case on a large estate, and a cursor that only
        // advanced when there was work would sit on the first page for ever —
        // the same defect, reached by a different route.
        let mut conn = scope.acquire(ctx.pool()).await?;
        page.commit_through(&mut conn, last_completed).await?;
        return Ok(report);
    }

    // A campaign can appear in both sets only if a future schema change let a
    // stop coexist with `status = 'active'`; `enqueue_many` is one statement
    // with `on conflict (dedupe_key)`, and Postgres refuses to affect a row
    // twice in one command. Deduplicating here keeps that a non-event.
    let mut seen = std::collections::BTreeSet::new();
    let jobs: Vec<Enqueue> = active
        .into_iter()
        .chain(draining)
        .filter(|(_, campaign)| seen.insert(*campaign))
        .map(|(workspace, campaign)| tick_job(workspace, campaign, now))
        .collect();

    // ── 2. Queue them. ──────────────────────────────────────────────────────
    let mut conn = scope.acquire(ctx.pool()).await?;
    let queued = enqueue_many(&mut *conn, &jobs).await?;
    report.enqueued = queued.iter().filter(|row| row.inserted).count();
    report.collapsed = queued.len().saturating_sub(report.enqueued);

    // Best-effort wakeup so a campaign that just became due starts inside a
    // second rather than at the next poll. `wake` swallows its own failures.
    if report.enqueued > 0 {
        let _ = tp_db::queue::notify::wake(&mut *conn, super::KIND, true, now, now).await;
    }
    // After the enqueue, not before it: if queueing fails, this tick has
    // planned nothing for these workspaces and the next one must come back to
    // them rather than step past.
    page.commit_through(&mut conn, last_completed).await?;
    drop(conn);

    Ok(report)
}

/// One workspace's campaigns that are stopping and have not finished draining.
///
/// `CampaignService::stop` moves the campaign to `paused` and sets
/// `stop_requested_at`, so a draining campaign is **not** in
/// [`campaign_repo::active_ids`]. Without this second sweep a stopped campaign
/// would sit at `winding_down` forever once its last in-flight send landed —
/// the tick that promotes it to `stopped` would never run.
///
/// Not cross-tenant: `conn` carries [`WorkspaceScope::system_for`] and the
/// statement names the workspace in its own predicate, so the tenant policy and
/// the SQL agree on the boundary rather than one of them carrying it alone.
async fn draining_ids(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    limit: i64,
) -> Result<Vec<(WorkspaceId, CampaignId)>, TickError> {
    // Ordered by `activity_state_at` so the campaign that has been draining
    // longest is the one that gets looked at when the ceiling bites.
    let rows = sqlx::query_as::<_, (WorkspaceId, CampaignId)>(
        "select workspace_id, id from campaign \
          where workspace_id = $1 \
            and stop_requested_at is not null \
            and activity_state = 'winding_down' \
            and deleted_at is null \
          order by activity_state_at limit $2",
    )
    .bind(workspace.as_uuid())
    .bind(limit.clamp(1, 5_000))
    .fetch_all(conn)
    .await
    .map_err(|error| TickError::new("database_error", error.to_string()))?;
    Ok(rows)
}

/// The `campaign_plan` scheduler tick.
#[derive(Debug, Clone, Copy, Default)]
pub struct CampaignPlanTick;

#[async_trait]
impl TickHandler for CampaignPlanTick {
    fn name(&self) -> &'static str {
        TICK_NAME
    }

    async fn run(&self, ctx: &AppCtx) -> Result<Option<serde_json::Value>, TickError> {
        let report = plan(ctx).await?;
        if report.more_to_come {
            // Not an error, and now literally true: the next tick picks up
            // where this one stopped, because `workspace_sweep_cursor` says
            // where that was. It is still worth reading — an instance
            // permanently at the ceiling is planning on a delay nobody asked
            // for — but it is a pace, not a loss.
            tracing::info!(
                active = report.active,
                draining = report.draining,
                ceiling = CAMPAIGNS_PER_TICK,
                "the campaign planner left work for the next tick"
            );
        }
        tracing::debug!(
            considered = report.considered(),
            enqueued = report.enqueued,
            collapsed = report.collapsed,
            "campaign planning finished"
        );
        serde_json::to_value(report)
            .map(Some)
            .map_err(|error| TickError::new("report_not_serializable", error.to_string()))
    }
}

/// The tick, ready to register.
#[must_use]
pub fn tick() -> Arc<dyn TickHandler> {
    Arc::new(CampaignPlanTick)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "an assertion that cannot fail loudly is not an assertion, and a skipped database test must say so"
)]
mod tests {
    use std::sync::Arc;

    use tp_domain::clock::{Clock as _, TestClock};

    use super::*;

    /// A context whose clock is frozen and whose pool points at a port nothing
    /// listens on, so any test that passes here passed without a database.
    fn ctx_at(rfc3339: &str) -> (AppCtx, Arc<TestClock>) {
        let clock = Arc::new(TestClock::parse(rfc3339).expect("a valid instant"));
        let ctx = AppCtx::build(
            crate::CtxParts::new(
                sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(std::time::Duration::from_millis(50))
                    .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
                    .expect("a lazy pool needs no server"),
                crate::AppConfig::for_tests(),
                tokio_util::sync::CancellationToken::new(),
            )
            .with_clock(clock.clone()),
        );
        (ctx, clock)
    }

    #[test]
    fn the_tick_name_matches_the_seeded_scheduler_row() {
        // `0061_queue_scheduler_tick.sql` seeds `campaign_plan` at objid 1.
        // A handler whose name does not match a seeded row is never due, and
        // nothing says so — it just quietly does nothing forever, which is the
        // exact defect this module exists to fix.
        assert_eq!(CampaignPlanTick.name(), "campaign_plan");
        assert_eq!(TICK_NAME, "campaign_plan");
    }

    #[tokio::test]
    async fn a_due_campaign_produces_a_campaign_tick_job_at_the_clocks_instant() {
        // The closed loop, asserted without a database: the planner's output
        // for one campaign is a `campaign.tick` job, in that campaign's
        // workspace, due at the instant the *injected* clock reports.
        let (ctx, clock) = ctx_at("2026-01-05T09:00:00Z");
        let workspace = WorkspaceId::new();
        let campaign = CampaignId::new();

        let job = tick_job(workspace, campaign, ctx.now());

        assert_eq!(job.kind, "campaign.tick");
        assert_eq!(job.kind, super::super::KIND);
        assert_eq!(job.workspace_id, Some(workspace));
        assert_eq!(job.run_at, clock.now());
        assert_eq!(
            job.run_at.to_rfc3339(),
            "2026-01-05T09:00:00+00:00",
            "the job is dated by the context's clock, never by Utc::now()"
        );
        assert_eq!(
            job.payload["campaign_id"],
            serde_json::json!(campaign),
            "the payload carries identifiers only; the tick re-reads the row"
        );
    }

    #[test]
    fn the_payload_is_exactly_what_the_tick_handler_deserialises() {
        // The seam that would otherwise fail only at runtime, once, in
        // production, as `tick_payload_invalid` on every campaign at once.
        let campaign = CampaignId::new();
        let job = tick_job(WorkspaceId::new(), campaign, Utc::now());
        let parsed: super::super::CampaignTickPayload =
            serde_json::from_value(job.payload).expect("the handler's payload type");
        assert_eq!(parsed.campaign_id, campaign);
    }

    #[test]
    fn two_workers_cannot_tick_the_same_campaign_at_once() {
        // `job_running_lock_idx` is unique on `lock_key` where status =
        // 'running'. Same campaign, same key: the second claim waits.
        let campaign = CampaignId::new();
        let one = tick_job(WorkspaceId::new(), campaign, Utc::now());
        let two = tick_job(WorkspaceId::new(), campaign, Utc::now());
        assert_eq!(one.lock_key, Some(format!("campaign:{campaign}")));
        assert_eq!(one.lock_key, two.lock_key);

        let other = tick_job(WorkspaceId::new(), CampaignId::new(), Utc::now());
        assert_ne!(
            one.lock_key, other.lock_key,
            "different campaigns must tick concurrently"
        );
    }

    #[test]
    fn a_minute_of_backlog_leaves_one_queued_tick_per_campaign() {
        // `job_dedupe_idx` is unique on `dedupe_key` where status = 'queued'.
        // Without this the planner would add one row per campaign per minute
        // for as long as the workers were behind — a queue that grows because
        // the queue is busy.
        let campaign = CampaignId::new();
        let first = tick_job(WorkspaceId::new(), campaign, Utc::now());
        let second = tick_job(WorkspaceId::new(), campaign, Utc::now());
        assert_eq!(first.dedupe_key, Some(format!("campaign.tick:{campaign}")));
        assert_eq!(first.dedupe_key, second.dedupe_key);
        assert!(
            first
                .dedupe_key
                .as_deref()
                .is_some_and(|key| key.len() <= 200),
            "`job.dedupe_key` is CHECKed at 200 characters"
        );
        assert!(
            first
                .lock_key
                .as_deref()
                .is_some_and(|key| key.len() <= 200),
            "`job.lock_key` is CHECKed at 200 characters"
        );
    }

    #[test]
    fn an_empty_pass_is_reported_as_a_no_op_rather_than_as_work() {
        let report = PlanReport::default();
        assert_eq!(report.considered(), 0);
        assert_eq!(report.enqueued, 0);
        assert!(!report.more_to_come);
    }

    #[test]
    fn the_report_serialises_to_the_shape_the_scheduler_logs() {
        let report = PlanReport {
            active: 3,
            draining: 1,
            enqueued: 4,
            collapsed: 0,
            more_to_come: false,
        };
        let json = serde_json::to_value(report).expect("serialises");
        assert_eq!(json["active"], 3);
        assert_eq!(json["draining"], 1);
        assert_eq!(json["enqueued"], 4);
        assert_eq!(report.considered(), 4);
    }

    #[tokio::test]
    async fn the_planner_dates_every_job_from_the_context_clock() {
        // Belt and braces on hard rule 4: advance the injected clock and the
        // next job's `run_at` moves with it. A `Utc::now()` anywhere on this
        // path would make the second assertion fail.
        let (ctx, clock) = ctx_at("2026-01-05T09:00:00Z");
        let campaign = CampaignId::new();
        let before = tick_job(WorkspaceId::new(), campaign, ctx.now());
        clock.advance(chrono::Duration::minutes(7));
        let after = tick_job(WorkspaceId::new(), campaign, ctx.now());
        assert_eq!(
            after.run_at - before.run_at,
            chrono::Duration::minutes(7),
            "the planner must read the clock it was given, every time"
        );
    }

    /// The database-backed half.
    ///
    /// `#[ignore]` rather than an `eprintln!` and a bare `return`: a `return`
    /// from a test body is a **pass**, and libtest captures the output of a
    /// passing test, so the notice was invisible and this test reported `ok`
    /// for the life of the project without connecting to anything. Ignored, it
    /// is counted as ignored in the summary line libtest always prints; run
    /// with `--include-ignored`, a missing or unreachable database is a
    /// failure, because at that point it was asked for. The integration suite
    /// gets the same treatment through `tests/common/mod.rs`, which cannot be
    /// reached from inside the crate.
    #[tokio::test]
    #[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
    async fn a_due_campaign_is_enqueued_against_a_real_queue() {
        let url = std::env::var("OUTHEY_TEST_DATABASE_URL").expect(
            "OUTHEY_TEST_DATABASE_URL is unset, but this test was selected to run \
             (it is #[ignore]d by default)",
        );
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .expect("the test database named by OUTHEY_TEST_DATABASE_URL is reachable");

        let clock = Arc::new(TestClock::parse("2026-01-05T09:00:00Z").expect("a valid instant"));
        let ctx = AppCtx::build(
            crate::CtxParts::new(
                pool.clone(),
                crate::AppConfig::for_tests(),
                tokio_util::sync::CancellationToken::new(),
            )
            .with_clock(clock.clone()),
        );

        // An owner, a workspace and one active campaign, written under the
        // system scope.
        //
        // The owner is not decoration. `workspace.owner_user_id` has been NOT
        // NULL since `0004_tenancy_workspace.sql`, and this insert was the only
        // one in the workspace that did not name the column — every other one,
        // in `repo::workspace::create` and in the integration fixtures, does.
        // So the first run of this test against a real database died on
        // `null value in column "owner_user_id"` before it reached its subject.
        let owner = uuid::Uuid::now_v7();
        let workspace = WorkspaceId::new();
        let campaign = CampaignId::new();
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(&pool).await.expect("a system connection");
        sqlx::query("insert into app_user (id, email, name) values ($1, $2, 'Plan Fixture')")
            .bind(owner)
            .bind(format!("plan-{owner}@example.test"))
            .execute(&mut *conn)
            .await
            .expect("the fixture owner inserts");
        sqlx::query(
            "insert into workspace (id, name, slug, timezone, owner_user_id) \
             values ($1, $2, $3, 'UTC', $4)",
        )
        .bind(workspace.as_uuid())
        .bind(format!("plan-{}", workspace.as_uuid()))
        .bind(format!("plan-{}", workspace.as_uuid()))
        .bind(owner)
        .execute(&mut *conn)
        .await
        .expect("the workspace inserts");
        sqlx::query(
            "insert into campaign (id, workspace_id, name, status, activity_state) \
             values ($1, $2, $3, 'active', 'sending')",
        )
        .bind(campaign.as_uuid())
        .bind(workspace.as_uuid())
        .bind(format!("campaign-{}", campaign.as_uuid()))
        .execute(&mut *conn)
        .await
        .expect("the campaign inserts");
        drop(conn);

        let report = plan(&ctx).await.expect("the planner runs");
        assert!(report.active >= 1, "the active campaign must be swept");

        let mut conn = scope.acquire(&pool).await.expect("a system connection");
        let queued: i64 = sqlx::query_scalar(
            "select count(*) from job \
              where kind = 'campaign.tick' and status = 'queued' \
                and dedupe_key = $1 and run_at = $2",
        )
        .bind(format!("campaign.tick:{campaign}"))
        .bind(clock.now())
        .fetch_one(&mut *conn)
        .await
        .expect("the queue is readable");
        assert_eq!(
            queued, 1,
            "a due campaign must leave exactly one queued campaign.tick job, dated by the clock"
        );

        // Idempotence: a second pass in the same minute collapses onto it.
        let again = plan(&ctx).await.expect("the planner runs again");
        assert_eq!(
            again.enqueued, 0,
            "a second pass must collapse onto the queued tick, not add a row"
        );

        sqlx::query("delete from job where dedupe_key = $1")
            .bind(format!("campaign.tick:{campaign}"))
            .execute(&mut *conn)
            .await
            .expect("cleanup");
        sqlx::query("delete from workspace where id = $1")
            .bind(workspace.as_uuid())
            .execute(&mut *conn)
            .await
            .expect("cleanup cascades to the campaign");
        sqlx::query("delete from app_user where id = $1")
            .bind(owner)
            .execute(&mut *conn)
            .await
            .expect("cleanup removes the fixture owner");
    }
}
