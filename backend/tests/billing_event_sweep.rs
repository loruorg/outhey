//! The webhook backstop: a Stripe event whose processing job was lost.
//!
//! # The defect this file exists for
//!
//! `BillingService::ingest_webhook` writes the `stripe_event` row and enqueues
//! `billing.stripe_event` **in one transaction**, so "recorded" and "will be
//! processed" are the same fact — right up until the job leaves the queue
//! without the event having been applied. A worker killed mid-flight, a deploy
//! at the wrong second, or a job that exhausted its five default attempts during
//! a Stripe outage all produce the same end state: a row sitting in `received`,
//! `failed` or `processing` for ever, and a payment, upgrade or cancellation
//! that never takes effect.
//!
//! Nothing alarmed. The webhook endpoint answered `200`, the queue was empty,
//! and `repo::billing::pending_events` — written for exactly this, and
//! documented as "the sweeper's input" — had **zero production callers**.
//!
//! `billing_reconcile` was not the backstop despite the name, which is why the
//! gap survived review: it pages workspaces and compares per-metric usage peaks,
//! and never reads `stripe_event` at all.
//!
//! # What is asserted here, and why through the scheduler
//!
//! A test that calls `pending_events` directly proves nothing — that function
//! already worked. The failure was that *nothing called it*. So the tests below
//! drive the real [`tp_app::scheduler::tick::Scheduler`]: it reads the
//! `scheduler_tick` row that `0203_stripe_event_sweep_tick.sql` seeds, checks
//! `requires_flag`, takes the advisory lock, and dispatches by name to whatever
//! handler is registered. Every link that was missing is therefore in the path:
//! a missing seed row, a name that does not match, a flag that does not line up,
//! or a handler nobody registered each fail here rather than looking healthy.
//!
//! The job the sweep produces is then run through the very handler
//! `backend/src/jobs.rs` registers, so "the job appears" and "the event is
//! marked" are one continuous path rather than two adjacent assertions.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

#[cfg(feature = "billing")]
use std::sync::Arc;
#[cfg(feature = "billing")]
use std::time::Duration;

#[cfg(feature = "billing")]
use chrono::Utc;
#[cfg(feature = "billing")]
use tokio_util::sync::CancellationToken;
#[cfg(feature = "billing")]
use tp_app::AppCtx;
#[cfg(feature = "billing")]
use tp_app::jobs::registry::JobEnvelope;
#[cfg(feature = "billing")]
use tp_app::jobs::usage_rollup::{
    EVENT_SWEEP_AFTER_MINUTES, EVENT_SWEEP_MAX_ATTEMPTS, StripeEventSweepTick,
};
#[cfg(feature = "billing")]
use tp_app::scheduler::tick::{Scheduler, TickHandler as _, TickRegistry};
#[cfg(feature = "billing")]
use tp_app::services::billing::{STRIPE_EVENT_JOB, stripe_event_dedupe_key};
#[cfg(feature = "billing")]
use tp_db::repo::billing as repo;
#[cfg(feature = "billing")]
use tp_db::tx::WorkspaceScope;
#[cfg(feature = "billing")]
use tp_domain::ids::JobId;

// ─────────────────────────────────────────────────────────────────────────────
// Scaffolding
// ─────────────────────────────────────────────────────────────────────────────

/// A context on a real database with billing switched on.
///
/// `billing.enabled` is what both guards read: the scheduler's `requires_flag`
/// check and the handler's own refusal. With it off this tick is correctly inert
/// and every assertion below would pass vacuously.
///
/// **The system clock, not the harness's frozen one.** `scheduler_tick.next_run_at`
/// defaults to the database's `now()` at migration time, and the scheduler asks
/// "is `next_run_at <= ctx.now()`". The shared harness freezes at
/// 2026-01-05T09:00:00Z, which is behind any real migration, so under the frozen
/// clock this tick is never due and every scheduler-driven assertion below would
/// fail for a reason that has nothing to do with the sweep. Both sides of the
/// age comparison inside the tick come from the same `ctx.now()`, so running on
/// the real clock costs nothing in determinism — `persist_orphan_event`
/// back-dates relative to it.
#[cfg(feature = "billing")]
fn ctx() -> AppCtx {
    common::TestCtx::on(common::require_database_url())
        .with_config(|config| config.billing.enabled = true)
        .with_system_clock()
        .build()
}

/// Serialises the tests in this file against each other.
///
/// **Why a lock and not better fixtures.** The subject is an *instance-wide*
/// sweep: `pending_events` and `release_orphaned_events` scan the whole
/// `stripe_event` table, and `run_scheduler_until_job` runs a live
/// [`Scheduler`] that re-issues that scan once a second for up to twenty
/// seconds. Meanwhile every fixture here stages its row in two statements —
/// `persist_orphan_event` inserts it back-dated (so immediately sweepable) and
/// `force_state` then moves it to the state under test. Another test's live
/// scheduler landing in that window adopts a row that was never meant for it,
/// and both halves of the damage are silent:
///
/// * the ceiling test's event gets a job enqueued while its `attempts` are
///   still 0, so `an_event_past_the_retry_ceiling_is_left_alone` sees a job and
///   reports the ceiling broken;
/// * that stray `queued` job then trips `release_orphaned_events`' own
///   `not exists` liveness guard, so `an_event_abandoned_mid_processing_is_
///   returned_to_the_retry_pool` finds its row still `processing` and reports
///   the release broken.
///
/// Measured on a clean 100-migration database, 2026-08-10: both of those failed
/// in the full `--workspace --include-ignored` run and both pass here
/// single-threaded, on a quiet box in parallel, and under this lock. Neither
/// panic was about the product — the `not exists` guard is keyed per event
/// (`j.dedupe_key = $3 || e.id`), so a real deployment has no such interference.
///
/// Widening the fixtures instead would mean staging each row in one statement
/// *and* still leaving the live-scheduler tests free to enqueue jobs for rows
/// another test is asserting about. The invariant is simply that an
/// instance-wide sweep has no tenant to be scoped by, so its tests cannot
/// overlap. `tokio::sync::Mutex` does not poison, so one failing test still
/// leaves the rest runnable rather than cascading.
#[cfg(feature = "billing")]
static SWEEP_IS_INSTANCE_WIDE: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Take the file's serialisation lock for the rest of the test.
#[cfg(feature = "billing")]
async fn exclusive() -> tokio::sync::MutexGuard<'static, ()> {
    SWEEP_IS_INSTANCE_WIDE.lock().await
}

/// An event id no other test, binary or run will produce.
#[cfg(feature = "billing")]
fn event_id(label: &str) -> String {
    format!("evt_{label}_{}", uuid::Uuid::new_v4().simple())
}

/// Insert an event as the ingest would — and **without its job**, which is the
/// whole failure being reproduced.
///
/// `age_minutes` back-dates `received_at`, because the sweeper's age gate is the
/// thing that keeps it out of a race with the queue's own retry curve.
#[cfg(feature = "billing")]
async fn persist_orphan_event(ctx: &AppCtx, id: &str, event_type: &str, age_minutes: i64) {
    let received = ctx.now() - chrono::Duration::minutes(age_minutes);
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
    let inserted = repo::insert_event(
        &mut conn,
        id,
        event_type,
        Some("2025-01-01"),
        false,
        &serde_json::json!({ "id": id, "type": event_type, "data": { "object": {} } }),
        received,
    )
    .await
    .expect("the event row is written");
    assert!(inserted, "the fixture must own a fresh event id");
}

/// The queued `billing.stripe_event` jobs carrying this event, by status.
#[cfg(feature = "billing")]
async fn jobs_for(ctx: &AppCtx, id: &str) -> Vec<(uuid::Uuid, String, serde_json::Value)> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
    // `job.status` is the `job_status` enum, not text; the cast is what lets a
    // plain `String` decode it.
    sqlx::query_as::<_, (uuid::Uuid, String, serde_json::Value)>(
        "select id, status::text, payload from job where kind = $1 and dedupe_key = $2",
    )
    .bind(STRIPE_EVENT_JOB)
    .bind(stripe_event_dedupe_key(id))
    .fetch_all(&mut *conn)
    .await
    .expect("the job table is readable")
}

/// The event row, or `None`.
#[cfg(feature = "billing")]
async fn event_row(ctx: &AppCtx, id: &str) -> Option<repo::StripeEventRow> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
    repo::get_event(&mut conn, id)
        .await
        .expect("a readable row")
}

/// Force an event's `status` and `attempts`, to stage a state the happy path
/// cannot reach quickly.
#[cfg(feature = "billing")]
async fn force_state(ctx: &AppCtx, id: &str, status: &str, attempts: i16) {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
    sqlx::query("update stripe_event set status = $2, attempts = $3 where id = $1")
        .bind(id)
        .bind(status)
        .bind(attempts)
        .execute(&mut *conn)
        .await
        .expect("the fixture updates the event");
}

/// Run **the real scheduler** until `id` has a job, or give up.
///
/// This is the assertion that matters and the reason it is not a direct call:
/// the scheduler resolves the tick by reading `scheduler_tick`, so this only
/// returns if the migration seeded the row, the row's `requires_flag` agrees
/// with the context, the handler's `name()` matches that row, and something
/// registered the handler at all. Each of those was a way the sweep could have
/// been written and still never run.
#[cfg(feature = "billing")]
async fn run_scheduler_until_job(ctx: &AppCtx, id: &str) -> bool {
    // Make the tick due. Its real interval is 900 s, so without this the second
    // scheduler-driven test in a run would wait fifteen minutes for a row the
    // first one just postponed. Due-ness bookkeeping is the scheduler's own and
    // is tested with the scheduler; what this helper exists to prove is that the
    // *name* resolves — seeded row, matching `name()`, agreeing flag, and a
    // handler somebody registered.
    {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
        let updated = sqlx::query(
            "update scheduler_tick set next_run_at = now() - interval '1 day' where name = $1",
        )
        .bind("stripe_event_sweep")
        .execute(&mut *conn)
        .await
        .expect("the tick row is updatable");
        assert_eq!(
            updated.rows_affected(),
            1,
            "no `stripe_event_sweep` row in scheduler_tick: 0203 was not applied, or the \
             handler's name does not match the row it is supposed to answer to. Either way \
             the scheduler would postpone this tick unread for ever and say nothing"
        );
    }

    let mut registry = TickRegistry::new();
    registry
        .register(Arc::new(StripeEventSweepTick))
        .expect("the sweep tick registers");

    let shutdown = CancellationToken::new();
    let scheduler = Scheduler::new(ctx.clone(), registry, shutdown.clone());
    let handle = tokio::spawn(async move { scheduler.run().await });

    // The scheduler scans once a second; twenty seconds is twenty chances.
    let mut found = false;
    for _ in 0..200_u32 {
        if !jobs_for(ctx, id).await.is_empty() {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
    found
}

/// Run the job the sweep produced through the handler `src/jobs.rs` registers.
#[cfg(feature = "billing")]
async fn run_the_handler(ctx: &AppCtx, id: &str) -> Result<(), tp_app::jobs::registry::JobError> {
    let handler = tp_app::jobs::usage_rollup::handler();
    assert_eq!(
        handler.kind(),
        STRIPE_EVENT_JOB,
        "the sweep enqueues a kind no registered handler answers to"
    );
    let envelope = JobEnvelope {
        id: JobId::new(),
        kind: STRIPE_EVENT_JOB.to_owned(),
        workspace_id: None,
        payload: serde_json::json!({ "event_id": id }),
        attempt: 1,
    };
    handler.run(ctx, &envelope).await
}

// ─────────────────────────────────────────────────────────────────────────────
// The path that was missing
// ─────────────────────────────────────────────────────────────────────────────

/// The headline: a persisted event with no job is rescued, and then applied.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn a_webhook_that_lost_its_job_is_re_enqueued_and_then_marked() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    // `customer.tax_id.created` is a type `apply_event` does not act on, so the
    // outcome is `ignored` — recorded and acknowledged — and this test needs no
    // Stripe API and no workspace. What is under test is the rescue, not the
    // dispatch, and every branch of the dispatch is covered elsewhere.
    let id = event_id("lost");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;

    // Precondition, stated rather than assumed: nothing carries this event.
    assert!(
        jobs_for(&ctx, &id).await.is_empty(),
        "the fixture is meant to reproduce a *lost* job"
    );
    let before = event_row(&ctx, &id).await.expect("the event exists");
    assert_eq!(before.status, "received");
    assert!(before.processed_at.is_none());

    assert!(
        run_scheduler_until_job(&ctx, &id).await,
        "the scheduler never produced a `billing.stripe_event` job for an event stranded for \
         90 minutes; before this tick existed that was the permanent state, and the payment or \
         cancellation the event carried never took effect"
    );

    let jobs = jobs_for(&ctx, &id).await;
    assert_eq!(jobs.len(), 1, "one rescue job, not a duplicate per tick");
    assert_eq!(jobs[0].1, "queued");
    assert_eq!(
        jobs[0]
            .2
            .get("event_id")
            .and_then(serde_json::Value::as_str),
        Some(id.as_str()),
        "the rescued job must carry the event id the handler reads"
    );

    // And the rescue is worth something only if the job then applies the event.
    run_the_handler(&ctx, &id).await.expect("the event applies");
    let after = event_row(&ctx, &id).await.expect("the event still exists");
    assert_eq!(
        after.status, "ignored",
        "the event was re-enqueued but never marked; the sweep would then re-enqueue it for ever"
    );
    assert!(
        after.processed_at.is_some(),
        "`stripe_event_processed_shape` makes status and timestamp agree; a terminal status \
         without one is a row the schema should have refused"
    );
    assert!(after.attempts >= 1, "the claim increments attempts");
}

/// A redelivery of an already-applied event is a no-op, not a double-charge.
///
/// This is the property the whole sweeper rests on: re-enqueueing is only safe
/// because `claim_event`'s compare-and-swap refuses an event that is no longer
/// `received` or `failed`. Asserted through the handler, on the delivery id,
/// rather than trusted from the doc comment.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn re_running_the_handler_on_a_processed_event_changes_nothing() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    let id = event_id("replay");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;

    run_the_handler(&ctx, &id).await.expect("the first pass");
    let first = event_row(&ctx, &id).await.expect("the event exists");
    assert_eq!(first.status, "ignored");

    // The redelivery. It must succeed — a failure here would make the queue
    // retry a completed event for ever — and it must not touch the row.
    run_the_handler(&ctx, &id).await.expect("the redelivery");
    let second = event_row(&ctx, &id).await.expect("the event exists");
    assert_eq!(second.status, first.status);
    assert_eq!(
        second.processed_at, first.processed_at,
        "a redelivery re-applied the event; every downstream effect would happen twice"
    );
    assert_eq!(
        second.attempts, first.attempts,
        "the second claim was refused, so it must not have incremented the counter"
    );
}

/// An event a dead worker left in `processing` is recovered.
///
/// `claim_event` moves a row to `processing` and only `finish_event` moves it
/// out, so a worker killed between the two strands the row somewhere neither
/// `claim_event` nor `pending_events` will ever look. The queue's reaper revives
/// the *job*, whose handler then claims nothing and reports success — the event
/// is lost with every component reporting health.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn an_event_abandoned_mid_processing_is_returned_to_the_retry_pool() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    let id = event_id("orphan");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;
    force_state(&ctx, &id, "processing", 1).await;

    // The state that used to be permanent: `claim_event` refuses it…
    {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
        assert!(
            repo::claim_event(&mut conn, &id)
                .await
                .expect("the claim runs")
                .is_none(),
            "`processing` is deliberately outside the claim's compare-and-swap; if that ever \
             changes, exactly-once handling is gone and this test is the wrong guard"
        );
    }
    // …and the sweeper's own input never sees it.
    {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
        let pending = repo::pending_events(
            &mut conn,
            Utc::now(),
            EVENT_SWEEP_MAX_ATTEMPTS,
            STRIPE_EVENT_JOB,
            "stripe_event:",
            500,
        )
        .await
        .expect("the query runs");
        assert!(!pending.contains(&id));
    }

    assert!(
        run_scheduler_until_job(&ctx, &id).await,
        "an event abandoned mid-processing was never recovered; it would have sat in \
         `processing` for ever with nothing reporting it"
    );

    let released = event_row(&ctx, &id).await.expect("the event exists");
    assert_eq!(released.status, "failed");
    assert_eq!(
        released
            .error
            .as_ref()
            .and_then(|error| error.0.get("code"))
            .and_then(serde_json::Value::as_str),
        Some("orphaned_in_processing"),
        "the release must say why, or an operator cannot tell it from a real failure"
    );

    run_the_handler(&ctx, &id).await.expect("the event applies");
    assert_eq!(
        event_row(&ctx, &id).await.expect("the event exists").status,
        "ignored"
    );
}

/// The retry ceiling: a poison event stops being swept.
///
/// Without it one event that can never succeed becomes a permanent hot loop
/// against Stripe's API — every tick, for ever, with the failure buried in a
/// counter nobody reads.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn an_event_past_the_retry_ceiling_is_left_alone() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    let id = event_id("poison");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;
    force_state(&ctx, &id, "failed", EVENT_SWEEP_MAX_ATTEMPTS).await;

    let report = StripeEventSweepTick
        .run(&ctx)
        .await
        .expect("the tick runs")
        .expect("billing is on, so the tick reports rather than declining");

    assert!(
        jobs_for(&ctx, &id).await.is_empty(),
        "an event at the ceiling was re-enqueued; one poison event is now a permanent loop \
         against Stripe's API"
    );
    assert!(
        report
            .get("exhausted")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or_default()
            >= 1,
        "the ceiling has to be visible: a silent ceiling is a lost payment nobody is looking \
         for. Report was {report}"
    );

    // One below the ceiling is still swept, which is what proves the assertion
    // above is about the ceiling and not about the fixture being unsweepable.
    force_state(
        &ctx,
        &id,
        "failed",
        EVENT_SWEEP_MAX_ATTEMPTS.saturating_sub(1),
    )
    .await;
    StripeEventSweepTick.run(&ctx).await.expect("the tick runs");
    assert_eq!(
        jobs_for(&ctx, &id).await.len(),
        1,
        "an event one attempt below the ceiling must still be rescued"
    );
}

/// An event a live job already carries is not given a second one.
///
/// The queue deduplicates only while a job is `queued`, so a `running` job — the
/// worker is mid-`apply_event` right now — would otherwise collect a twin on
/// every tick. `claim_event` makes the twin harmless, but harmless work done
/// for ever is still a defect.
///
/// **This is also the `job`-table visibility check.** The guard is a `not
/// exists` over `job`, which has `force row level security` — and forced RLS
/// applies to the owner too, which is what made `api_scope` unwritable by
/// anybody in 0199. If the system scope could not see `job` rows, the subquery
/// would find nothing, the guard would silently pass for everything, and the
/// only symptom would be duplicate jobs nobody counted. Asserted, not reasoned
/// about.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn an_event_a_running_job_already_carries_is_not_duplicated() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    let id = event_id("inflight");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;

    // A job that a worker has claimed and is running right now.
    {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(ctx.pool()).await.expect("a connection");
        let job = tp_db::queue::enqueue::Enqueue::new(STRIPE_EVENT_JOB, ctx.now())
            .deduped_on(stripe_event_dedupe_key(&id))
            .with_payload(serde_json::json!({ "event_id": &id }));
        tp_db::queue::enqueue::enqueue(&mut *conn, &job)
            .await
            .expect("the in-flight job is enqueued");
        // `job_lease_shape` makes `status = 'running'` and "has a lease and a
        // holder" the same fact, so a fixture that sets only the status is
        // refused. That is the schema doing its job: a running row without a
        // lease is one the reaper could never reclaim.
        let moved = sqlx::query(
            "update job \
                set status = 'running', \
                    locked_by = $2, \
                    lease_expires_at = now() + interval '2 minutes', \
                    started_at = now() \
              where dedupe_key = $1",
        )
        .bind(stripe_event_dedupe_key(&id))
        .bind(uuid::Uuid::new_v4())
        .execute(&mut *conn)
        .await
        .expect("the fixture claims the job");
        assert_eq!(
            moved.rows_affected(),
            1,
            "the fixture could not see its own job row; if that is RLS, the sweep's `not \
             exists` guard cannot see it either and is inert"
        );
    }

    StripeEventSweepTick.run(&ctx).await.expect("the tick runs");
    assert_eq!(
        jobs_for(&ctx, &id).await.len(),
        1,
        "the sweep enqueued a twin for an event a worker is processing right now; on a real \
         instance that is one extra job per tick, for ever"
    );
}

/// A fresh event is left to the queue's own retries.
///
/// The age gate is what keeps the sweeper out of a race with the retry curve it
/// is the backstop for. A sweeper that adopts an event the queue is still
/// working leans on `claim_event` as its only protection — and a backstop that
/// leans on the primary guard is not a backstop.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn a_freshly_received_event_is_not_adopted_yet() {
    let _sweep = exclusive().await;
    let ctx = ctx();
    let id = event_id("fresh");
    // Inside the window by a minute, so this asserts the boundary rather than
    // merely that "zero minutes old" is excluded.
    persist_orphan_event(
        &ctx,
        &id,
        "customer.tax_id.created",
        EVENT_SWEEP_AFTER_MINUTES - 1,
    )
    .await;

    StripeEventSweepTick.run(&ctx).await.expect("the tick runs");
    assert!(
        jobs_for(&ctx, &id).await.is_empty(),
        "the sweep adopted an event younger than its own window and is now racing the queue"
    );
    assert_eq!(
        event_row(&ctx, &id).await.expect("the event exists").status,
        "received"
    );
}

/// With billing off the tick does nothing at all.
///
/// A self-hosted instance has no Stripe keys and must make zero outbound calls.
/// The `requires_flag` row is one guard and this refusal is the other; the point
/// is that the one that matters is whichever a future refactor does not remove.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; run with --include-ignored"]
async fn the_tick_declines_on_a_self_hosted_instance() {
    let _sweep = exclusive().await;
    let ctx = common::TestCtx::on(common::require_database_url())
        .with_config(|config| config.billing.enabled = false)
        .build();
    let id = event_id("selfhost");
    persist_orphan_event(&ctx, &id, "customer.tax_id.created", 90).await;

    let report = StripeEventSweepTick.run(&ctx).await.expect("the tick runs");
    assert!(
        report.is_none(),
        "a declining tick must report nothing, so an operator can tell 'off' from 'found none'"
    );
    assert!(jobs_for(&ctx, &id).await.is_empty());
}
