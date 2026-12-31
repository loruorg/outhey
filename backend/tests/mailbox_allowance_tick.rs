//! The warmup ramp actually moves, and it moves for the right reason.
//!
//! # What was broken
//!
//! `mailbox_allowance` had exactly one writer — `repo::mailbox::upsert_allowance`
//! — reachable through exactly one caller, `MailboxService::recompute_allowance`,
//! and **nothing called that**. The table was empty on every instance that has
//! ever run. `accrued_ramp_days` counts rows `where accrued`, so it returned 0
//! for every mailbox for ever; `ramp_day` is that count floored at 1; so every
//! mailbox sat on ramp day 1 permanently, the `days_warming` readiness gate read
//! `0 of 14` and could never clear, and the capacity planner found no ramp shape
//! for anybody.
//!
//! # Why this test drives the tick and not the service
//!
//! A test that called `recompute_allowance` directly would have passed on the
//! broken build. It would have proved the arithmetic and nothing about whether
//! anything runs it — which is exactly how `tests/entitlement_enforcement.rs`
//! stayed green while nothing enforced entitlements. So every assertion below
//! goes through [`tp_app::scheduler::mailbox_allowance::tick`], the same
//! `Arc<dyn TickHandler>` that `backend/src/cli/worker.rs` registers, and the
//! sends are recorded through `repo::scheduled_send::reserve_mailbox_day`, the
//! same function the send path spends a mailbox's day with. Nothing here writes
//! `mailbox_allowance` by hand; if the tick does not write it, these fail.
//!
//! # The three properties, and why each one is separate
//!
//! 1. **A day the mailbox sent accrues.** The row appears and `ramp_day` is 1.
//! 2. **Running twice on one day does not advance anything.** The tick is hourly
//!    and the row's key is `(mailbox_id, on_date)`; a `ramp_day` derived from an
//!    unfiltered count of accrued rows would have read 1 before today's row was
//!    written and 2 after, so the second pass of an hourly tick would have
//!    inflated every ramp by a day per hour. That is the bug
//!    `accrued_ramp_days_before` exists to prevent and it is invisible unless a
//!    test runs the tick twice.
//! 3. **An idle day does not accrue.** design-ux-flows §2.5.2: *an idle mailbox
//!    does not become more trustworthy by waiting.* The row is still written —
//!    it is the audit record that the day was examined — but `accrued` is false
//!    and the ramp stays where it was. A ramp that advanced on elapsed days
//!    rather than on sends would pass 1 and 2 and fail this one.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;

use chrono::{Duration, NaiveDate};
use sqlx::PgPool;
use tp_app::AppCtx;
use tp_app::scheduler::mailbox_allowance;
use tp_db::tx::{Actor, WorkspaceScope};
use tp_domain::clock::{Clock, TestClock};
use tp_domain::ids::{MailboxId, WorkspaceId};

/// One `mailbox_allowance` row, as this test reads it back.
#[derive(Debug, Clone, sqlx::FromRow)]
struct StoredAllowance {
    on_date: NaiveDate,
    ramp_day: i32,
    accrued: bool,
    accrual_reason: Option<String>,
    base_allowance: i32,
    campaign_allowance: i32,
}

/// Every allowance row for one mailbox, oldest first.
async fn stored(pool: &PgPool, workspace: WorkspaceId, mailbox: MailboxId) -> Vec<StoredAllowance> {
    sqlx::query_as::<_, StoredAllowance>(
        "select on_date, ramp_day, accrued, accrual_reason, base_allowance, campaign_allowance \
           from mailbox_allowance where workspace_id = $1 and mailbox_id = $2 order by on_date",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(pool)
    .await
    .expect("the allowance rows read back")
}

/// The ramp day the product publishes, straight from the repository the warmup
/// API and the readiness gate both call.
async fn accrued_days(pool: &PgPool, workspace: WorkspaceId, mailbox: MailboxId) -> i64 {
    let scope = WorkspaceScope::authorized(workspace, Actor::System);
    let mut conn = scope.acquire(pool).await.expect("a scoped connection");
    tp_db::repo::mailbox::accrued_ramp_days(&mut conn, workspace, mailbox)
        .await
        .expect("accrued_ramp_days resolves")
}

/// An active mailbox that may send 50 a day.
///
/// Written with SQL rather than through `repo::mailbox::insert` because that
/// constructor always lands in `setup_pending` — deliberately, so a mailbox is
/// probed before it is trusted — and the sweep only visits `active` rows. The
/// column list is the one `tests/entitlement_enforcement.rs` already uses, so
/// the two fixtures cannot drift apart in what "a usable mailbox" means.
async fn active_mailbox(pool: &PgPool, workspace: WorkspaceId) -> MailboxId {
    let mailbox = MailboxId::new();
    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, daily_campaign_limit, \
                              imap_host, imap_port, imap_security, imap_username, \
                              smtp_host, smtp_port, smtp_security, smtp_username) \
         values ($1, $2, $3, 'imap_smtp', 'active', 50, \
                 'imap.example.test', 993, 'tls', $3, \
                 'smtp.example.test', 587, 'starttls', $3)",
    )
    .bind(mailbox.as_uuid())
    .bind(workspace.as_uuid())
    .bind(common::unique_email("ramp"))
    .execute(pool)
    .await
    .expect("a mailbox");
    mailbox
}

/// Spend one of the mailbox's sends for `day`, the way the sender does.
///
/// `reserve_mailbox_day` is the send path's own test-and-increment against
/// `mailbox_daily.campaign_sent` — the counter the accrual decision reads. Using
/// it rather than an `insert` is what makes this test evidence that the ramp
/// follows real sending: if the sender ever stopped maintaining that counter,
/// this stops accruing and says so.
async fn record_a_send(pool: &PgPool, workspace: WorkspaceId, mailbox: MailboxId, day: NaiveDate) {
    let scope = WorkspaceScope::authorized(workspace, Actor::System);
    let mut conn = scope.acquire(pool).await.expect("a scoped connection");
    let reservation = tp_db::repo::scheduled_send::reserve_mailbox_day(
        &mut conn,
        workspace,
        mailbox,
        day,
        "UTC",
        50,
        chrono::Utc::now(),
    )
    .await
    .expect("the day reservation resolves");
    assert!(
        reservation.granted,
        "the fixture could not spend a send on {day}; the mailbox's day is already full, so \
         the accrual this test is about would be measuring the wrong thing"
    );
}

/// Run the tick exactly as the worker would, returning the report it publishes.
///
/// The `serde_json::Value` rather than the struct on purpose: this is the value
/// the scheduler writes to the log and the tick metric, so asserting on it
/// checks the thing an operator can actually see. A field renamed out of the
/// JSON would be a silent observability regression against the struct and a
/// failure here.
async fn run_tick(ctx: &AppCtx, pool: &PgPool, workspace: WorkspaceId) -> serde_json::Value {
    // Every time, not once: a tick commits its cursor, so the *next* one would
    // start after this workspace and the day-two and day-three passes below
    // would sweep five thousand strangers instead.
    start_the_sweep_at(pool, workspace).await;
    let handler = mailbox_allowance::tick();
    assert_eq!(
        handler.name(),
        mailbox_allowance::TICK_NAME,
        "the registered handler answers to a different name than the seeded row"
    );
    handler
        .run(ctx)
        .await
        .expect("the allowance tick completes")
        .expect("the tick reports what it did")
}

/// One counter out of the tick's published report.
fn counter(report: &serde_json::Value, field: &str) -> u64 {
    report
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("the tick's report has no `{field}` counter: {report}"))
}

/// Put the allowance sweep's cursor one workspace behind `workspace`.
///
/// The sweep takes a page of `repo::sweep::WORKSPACES_PER_SWEEP` workspaces in
/// `id` order, resuming from `workspace_sweep_cursor`. This test's workspace is
/// registered now and workspace ids are UUIDv7, so it is the **newest** row in
/// the estate: on a shared database that has grown past one page it is simply
/// not in the tick's next page, and the tick reports a clean sweep of five
/// thousand other tenants.
///
/// That is not a defect, it is the rotation working — the next tick would reach
/// it — but this test drives the tick by hand and cannot wait an hour. Parking
/// the cursor on the newest workspace *older* than this one makes this
/// workspace the first row of the next page, whatever the estate's size.
///
/// Measured, not hypothetical: before this existed, a full-suite run on a
/// database holding 5,277 live workspaces failed here with
/// `{"workspaces":5000,"mailboxes":0,"accrued":0,"more_to_come":true}` — the
/// page was full and this workspace was number 5,277.
async fn start_the_sweep_at(pool: &PgPool, workspace: WorkspaceId) {
    let previous: Option<uuid::Uuid> = sqlx::query_scalar(
        "select id from workspace where deleted_at is null and suspended_at is null            and id < $1 order by id desc limit 1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(pool)
    .await
    .expect("the estate is readable");

    sqlx::query(
        "insert into workspace_sweep_cursor (sweep, after_workspace_id) values ($1, $2)          on conflict (sweep) do update set after_workspace_id = excluded.after_workspace_id",
    )
    .bind(mailbox_allowance::SWEEP)
    .bind(previous)
    .execute(pool)
    .await
    .expect("the sweep cursor is writable");
}

/// The whole life of a ramp: it starts empty, advances on days that sent, and
/// stands still on days that did not.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[allow(
    clippy::too_many_lines,
    reason = "the subject is a four-day sequence and the ordering is the assertion: splitting \
              it into four tests would either rebuild three days of state per test or, worse, \
              let them run in an order where a same-day rerun is never followed by a next-day \
              run — which is precisely the case that catches the double-count"
)]
async fn the_ramp_advances_on_days_that_sent_and_stands_still_on_days_that_did_not() {
    let url = common::require_database_url();
    let clock = Arc::new(TestClock::frozen());
    let ctx = common::TestCtx::on(url)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .build();
    let pool = ctx.pool().clone();

    let owner = common::register_owner(&ctx, "ramp-tick").await;
    let workspace = owner.workspace_id;
    let mailbox = active_mailbox(&pool, workspace).await;

    // ── the state the defect left every instance in ─────────────────────────
    //
    // Asserted rather than assumed: if some other path had started writing this
    // table, every assertion below would be measuring that path instead.
    assert!(
        stored(&pool, workspace, mailbox).await.is_empty(),
        "a freshly connected mailbox already has an allowance row; this test can no longer \
         attribute what it finds to the tick"
    );
    assert_eq!(
        accrued_days(&pool, workspace, mailbox).await,
        0,
        "a mailbox that has never sent has already accrued a ramp day"
    );

    let day_one = clock.now().date_naive();

    // ── 1. a day that sent accrues ──────────────────────────────────────────
    record_a_send(&pool, workspace, mailbox, day_one).await;
    let report = run_tick(&ctx, &pool, workspace).await;
    // The sweep is instance-wide and this database is shared with every other
    // test in the suite, so the report's counters are lower bounds rather than
    // equalities — an earlier test's workspace is swept too, and asserting `== 1`
    // here made this test pass only against a database nobody else had touched.
    // Everything exact is asserted against *this mailbox's* rows below.
    assert!(
        counter(&report, "accrued") >= 1,
        "the tick visited the estate but reported no accrual at all: {report}"
    );
    assert_eq!(
        counter(&report, "failed"),
        0,
        "the sweep could not recompute some mailbox: {report}"
    );

    let rows = stored(&pool, workspace, mailbox).await;
    assert_eq!(rows.len(), 1, "expected one row for day one, got {rows:?}");
    assert_eq!(rows[0].on_date, day_one);
    assert_eq!(rows[0].ramp_day, 1, "day one is ramp day 1");
    assert!(rows[0].accrued, "a day with a send must accrue");
    assert_eq!(
        rows[0].accrual_reason.as_deref(),
        Some("campaign_send"),
        "a campaign send is what carried this day"
    );
    // start = DEFAULT_RAMP_START = 5, step = 3, so day 1 is 5 + 3×0.
    assert_eq!(rows[0].base_allowance, 5, "ramp day 1 is the ramp's start");
    assert_eq!(
        accrued_days(&pool, workspace, mailbox).await,
        1,
        "`accrued_ramp_days` — what the warmup API and the readiness gate read — did not move"
    );

    // ── 2. a second pass on the same day changes nothing ────────────────────
    //
    // The tick is hourly. If `ramp_day` were derived from an unfiltered count of
    // accrued rows it would read 2 here, and a mailbox's ramp would gain a day
    // every hour.
    let report = run_tick(&ctx, &pool, workspace).await;
    assert!(
        counter(&report, "mailboxes") >= 1,
        "the second pass visited nothing at all: {report}"
    );
    let rows = stored(&pool, workspace, mailbox).await;
    assert_eq!(
        rows.len(),
        1,
        "the second pass duplicated the day's row instead of rewriting it: {rows:?}"
    );
    assert_eq!(
        rows[0].ramp_day, 1,
        "running the tick twice in one day advanced the ramp; an hourly tick would add 24 \
         ramp days a day"
    );
    assert_eq!(
        accrued_days(&pool, workspace, mailbox).await,
        1,
        "the second pass inflated the accrued-day count"
    );

    // ── 3. the next day, having sent, advances the ramp ──────────────────────
    clock.advance(Duration::days(1));
    let day_two = clock.now().date_naive();
    assert_ne!(day_one, day_two, "the clock did not move a day");
    record_a_send(&pool, workspace, mailbox, day_two).await;
    run_tick(&ctx, &pool, workspace).await;

    let rows = stored(&pool, workspace, mailbox).await;
    assert_eq!(rows.len(), 2, "expected a second day's row, got {rows:?}");
    assert_eq!(rows[1].on_date, day_two);
    assert_eq!(
        rows[1].ramp_day, 2,
        "the second day that sent is ramp day 2; a ramp frozen at 1 is the defect this \
         test exists for"
    );
    assert!(rows[1].accrued);
    assert_eq!(
        rows[1].base_allowance, 8,
        "ramp day 2 is start + step = 5 + 3; an unchanged allowance means the accrued day \
         was counted but never reached the arithmetic"
    );
    assert_eq!(accrued_days(&pool, workspace, mailbox).await, 2);

    // ── 4. an idle day is recorded and does not accrue ──────────────────────
    clock.advance(Duration::days(1));
    let day_three = clock.now().date_naive();
    run_tick(&ctx, &pool, workspace).await;

    let rows = stored(&pool, workspace, mailbox).await;
    assert_eq!(
        rows.len(),
        3,
        "the idle day was not recorded at all: {rows:?}"
    );
    assert_eq!(rows[2].on_date, day_three);
    assert!(
        !rows[2].accrued,
        "an idle day accrued a ramp day; a mailbox does not become more trustworthy by waiting"
    );
    assert_eq!(
        rows[2].accrual_reason.as_deref(),
        Some("idle"),
        "an examined-and-empty day must be recorded as `idle`, not left null — null means no \
         tick ever looked"
    );
    assert_eq!(
        rows[2].ramp_day, 2,
        "the idle day moved the ramp; only days that sent may"
    );
    assert_eq!(
        accrued_days(&pool, workspace, mailbox).await,
        2,
        "an idle day was counted as an accrued ramp day"
    );
    assert_eq!(
        rows[2].base_allowance, 8,
        "the idle day's allowance should be the ramp day 2 allowance it is still on"
    );
    assert_eq!(
        rows[2].campaign_allowance, 8,
        "with warmup disabled nothing is reserved off the top, so the whole effective \
         allowance is a campaign allowance"
    );
}

/// The handler answers to a name the schema actually has.
///
/// The scheduler finds due work by joining `scheduler_tick` against the
/// registry. A handler whose `name()` has no row is never due and **the
/// scheduler never says so, because it never sees it at all** — that is exactly
/// how `campaign_plan` stayed invisible. `worker.rs` asserts the name against
/// the migration text; this asserts it against a migrated database.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_tick_has_a_seeded_row_that_can_make_it_due() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);

    let row = sqlx::query_as::<_, (String, i32, i32)>(
        "select name, advisory_lock_objid, interval_seconds from scheduler_tick where name = $1",
    )
    .bind(mailbox_allowance::TICK_NAME)
    .fetch_optional(ctx.pool())
    .await
    .expect("scheduler_tick is readable")
    .expect("the allowance tick has a seeded row; without one it can never become due");

    assert_eq!(row.0, mailbox_allowance::TICK_NAME);
    assert_eq!(row.2, 3600, "the seeded interval is hourly");

    // The objid is what serialises two schedulers against each other. Sharing
    // one with another tick would make each skip whenever the other is running.
    let sharers = sqlx::query_scalar::<_, i64>(
        "select count(*) from scheduler_tick where advisory_lock_objid = $1",
    )
    .bind(row.1)
    .fetch_one(ctx.pool())
    .await
    .expect("the objid count resolves");
    assert_eq!(
        sharers, 1,
        "advisory_lock_objid {} is shared with another tick",
        row.1
    );
}

/// Every query the sweep issues resolves against the real schema.
///
/// The same shape as `tests/capacity_sql.rs`: run each statement for a workspace
/// that does not exist, so Postgres resolves every column, cast and join without
/// a row being read. A renamed column in one of these would otherwise only
/// surface on a running instance, once an hour, in a log line.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_read_the_sweep_issues_runs_against_the_real_schema() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace = WorkspaceId::new();

    // Two binds: the page size and the keyset cursor. The cursor is the whole
    // of task #77 — without `$2` this statement is a fixed prefix of the estate,
    // and a one-bind version of this test would resolve happily against it.
    sqlx::query(mailbox_allowance::SQL_WORKSPACES)
        .bind(1_i64)
        .bind(Option::<uuid::Uuid>::None)
        .fetch_all(ctx.pool())
        .await
        .expect("the workspace scan resolves with a null cursor");

    sqlx::query(mailbox_allowance::SQL_WORKSPACES)
        .bind(1_i64)
        .bind(Some(workspace.as_uuid()))
        .fetch_all(ctx.pool())
        .await
        .expect("the workspace scan resolves with a cursor");

    sqlx::query(mailbox_allowance::SQL_MAILBOXES)
        .bind(workspace.as_uuid())
        .bind(1_i64)
        .bind(Option::<uuid::Uuid>::None)
        .fetch_all(ctx.pool())
        .await
        .expect("the mailbox scan resolves");

    // Positive control: the constant list must actually be the two statements
    // above, or this test would pass by checking nothing.
    assert_eq!(mailbox_allowance::SQL_ALL.len(), 2);
    assert!(mailbox_allowance::SQL_ALL.contains(&mailbox_allowance::SQL_WORKSPACES));
    assert!(mailbox_allowance::SQL_ALL.contains(&mailbox_allowance::SQL_MAILBOXES));
}

#[test]
fn a_full_mailbox_batch_only_pauses_when_another_mailbox_exists() {
    use tp_db::repo::sweep::MailboxPosition;
    let workspace = WorkspaceId::new();
    let mut rows = vec![MailboxId::new(), MailboxId::new()];
    assert!(MailboxPosition::trim(workspace, &mut rows, 2, |id| *id).is_none());
    rows.push(MailboxId::new());
    let partial = MailboxPosition::trim(workspace, &mut rows, 2, |id| *id).expect("unfinished");
    assert_eq!(rows.len(), 2);
    assert_eq!(partial.after(workspace), rows.last().copied());
    assert_eq!(partial.after(WorkspaceId::new()), None);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn both_mailbox_sweeps_resume_inside_an_unfinished_workspace()
-> Result<(), Box<dyn std::error::Error>> {
    use tp_db::repo::{sweep, warmup};
    use tp_domain::ids::WarmupPoolId;
    const SWEEP: &str = "test_partial_mailbox_sweep";
    let ctx = common::ctx_with_database(common::require_database_url());
    let owner = common::register_owner(&ctx, "mailpage").await;
    let workspace = owner.workspace_id;
    let first = active_mailbox(ctx.pool(), workspace).await;
    let second = active_mailbox(ctx.pool(), workspace).await;
    let mut tx = WorkspaceScope::system_for(workspace)
        .begin(ctx.pool())
        .await?;
    let pool = WarmupPoolId::new();
    warmup::insert_pool(&mut tx, pool, workspace, "Pairing", "workspace", true, None).await?;
    for mailbox in [first, second] {
        warmup::enable(&mut tx, workspace, mailbox, pool, ctx.now()).await?;
    }
    let mut page = warmup::enabled_mailboxes(&mut tx, workspace, None, 2).await?;
    let position = sweep::MailboxPosition::trim(workspace, &mut page, 1, |row| row.1)
        .expect("one more mailbox");
    position.save(&mut tx, SWEEP, None).await?;
    let after = sweep::MailboxPosition::load(&mut tx, SWEEP)
        .await?
        .and_then(|saved| saved.after(workspace));
    assert_eq!(after, Some(first.min(second)));
    let remaining = warmup::enabled_mailboxes(&mut tx, workspace, after, 2).await?;
    assert_eq!(remaining, [(workspace, first.max(second), pool)]);
    let allowance = sqlx::query_scalar::<_, MailboxId>(mailbox_allowance::SQL_MAILBOXES)
        .bind(workspace)
        .bind(2_i64)
        .bind(after)
        .fetch_all(&mut *tx)
        .await?;
    assert_eq!(allowance, [first.max(second)]);
    sweep::advance(&mut tx, SWEEP, Some(workspace)).await?;
    assert!(
        sweep::MailboxPosition::load(&mut tx, SWEEP)
            .await?
            .is_none()
    );
    tx.rollback().await?;
    Ok(())
}
