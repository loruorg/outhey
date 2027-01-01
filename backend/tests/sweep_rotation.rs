//! The estate-scale gate: every instance-wide sweep reaches past its first page.
//!
//! # Why a test on a clean database could not have found this
//!
//! Eight sweeps enumerated the estate with `order by id limit N` and no cursor.
//! Workspace ids are UUIDv7, so that is the same N workspaces on every tick for
//! the life of the instance. On a database with fewer than N live workspaces the
//! behaviour is *identical* to a correct rotation — every workspace is in the
//! first page — so every existing test passed, and passed for a reason that
//! evaporates at scale. `tests/rls_sweep_descent.rs` says so in its own header,
//! and task #76 was two engineers disagreeing about that file on one tree: one
//! measured green at 1 workspace, one measured red at 251, and both were right.
//!
//! So this file seeds **past the bound**. It builds an estate larger than
//! [`WORKSPACES_PER_SWEEP`], puts a marker workspace at the newest end where the
//! old code could never reach it, and then measures three things:
//!
//! 1. **The positive control.** `workspace_ids_after(conn, None, page)` — the
//!    exact read every sweep used to do — does *not* contain the marker. Without
//!    this the rest of the file could pass on an estate too small to exercise
//!    anything, which is the failure mode it exists to rule out.
//! 2. **The rotation.** Driving `mailbox_sync::plan` repeatedly reaches the
//!    marker workspace and produces a real effect there: a folder overdue by an
//!    hour is claimed, its `next_sync_at` moves, and a `mailbox.sync` job
//!    appears. That workspace is past the old prefix, so before the cursor
//!    nothing here could ever have happened.
//! 3. **Every sweep commits.** Each named sweep's `workspace_sweep_cursor` row
//!    exists and has moved after one tick. A sweep that reads a page and forgets
//!    to commit it behaves exactly like the defect, silently, and this is what
//!    catches that.
//!
//! # The cost, stated because it is the reason this file is one test
//!
//! Seeding 5 000+ workspaces takes a single multi-row insert and about a second.
//! The rows are deleted at the end — not out of tidiness, but because this test
//! shares its database with ~130 other binaries and an estate permanently larger
//! than one page would change what *they* measure.
//!
//! # What this file does NOT prove
//!
//! It does not prove the rotation completes within any particular wall-clock
//! time on a production-shaped instance: the seeded workspaces are empty, so a
//! tick over them is a page of cheap probes. The tick durations it prints are
//! therefore a floor, not a forecast. They are printed rather than asserted for
//! that reason.
//!
//! What one run printed, on PostgreSQL 17.10 at 5 260 live workspaces, is the
//! source of the table in `repo::sweep::WORKSPACES_PER_SWEEP`'s documentation:
//!
//! ```text
//! estate is 5260 live workspaces; the marker is number 5260; the page is 5000
//! mailbox_sync reached the marker on tick 2
//! analytics_rollup over 5260 workspaces took 3081 ms
//! protection_evaluate over 5260 workspaces took 13529 ms
//! retention_prune over 5260 workspaces took 34340 ms
//! the other five sweeps over 5260 workspaces took 4447 ms together
//! ```
//!
//! "Reached the marker on tick 2" is the whole finding in one line: before the
//! cursor there was no tick 2 — every tick was tick 1, over the same oldest five
//! thousand workspaces.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
#![allow(
    clippy::print_stderr,
    reason = "this file's subject is a scale property, and the tick durations and estate \
              counts it measures are worth reading on a green run as well as a red one; \
              the numbers in `repo::sweep::WORKSPACES_PER_SWEEP`'s doc comment came from \
              here, and a claim about cost that nobody can re-measure is a belief"
)]

mod common;

use std::time::Instant;

use sqlx::{PgPool, Row as _};
use tp_app::scheduler::tick::TickHandler as _;
use tp_db::repo::sweep::WORKSPACES_PER_SWEEP;
use tp_domain::ids::WorkspaceId;

/// How far past the page the seeded estate reaches.
///
/// 253 rather than 1: a margin large enough that a handful of workspaces left
/// behind by other test binaries cannot put the marker back inside the first
/// page, and the same shape as the counts task #76 was decided on (251 broke the
/// 200 tier, 5 253 breaks the 5 000 one).
const OVERSHOOT: i64 = 253;

/// The slug prefix every filler workspace carries, so [`cleanup`] can find them
/// all — including any a previous crashed run left behind.
const FILLER_SLUG: &str = "sweepfill-";

/// Every sweep that owns a `workspace_sweep_cursor` row, with the module that
/// declares it.
///
/// Hard-coded on purpose, and asserted against the constants themselves below:
/// a list that read the names out of the same constants it is checking would
/// agree with anything, including a name nobody sweeps under.
const SWEEP_NAMES: [&str; 8] = [
    "analytics_rollup",
    "protection_evaluate",
    "retention_prune",
    "campaign_plan",
    "warmup_pair",
    "mailbox_sync",
    "mailbox_allowance",
    "credit_reservation_sweep",
];

#[test]
fn the_sweep_names_are_the_ones_the_modules_declare() {
    // Cheap, database-free, and the anchor for the list above. If a module's
    // `SWEEP` is renamed, its cursor starts a fresh rotation at the head of the
    // estate — which is survivable once and a defect if nobody notices.
    assert_eq!(tp_app::jobs::analytics_rollup::SWEEP, SWEEP_NAMES[0]);
    assert_eq!(tp_app::jobs::alert_evaluate::SWEEP, SWEEP_NAMES[1]);
    assert_eq!(tp_app::jobs::retention::SWEEP, SWEEP_NAMES[2]);
    assert_eq!(
        tp_app::jobs::send_email::campaign_tick::campaign_plan::SWEEP,
        SWEEP_NAMES[3]
    );
    assert_eq!(tp_app::jobs::warmup_send::SWEEP, SWEEP_NAMES[4]);
    assert_eq!(tp_app::scheduler::mailbox_sync::SWEEP, SWEEP_NAMES[5]);
    assert_eq!(tp_app::scheduler::mailbox_allowance::SWEEP, SWEEP_NAMES[6]);
    // The billing ticks key their cursor on the tick's own name, so
    // `credit_reservation_sweep` stands for that family here.
    assert_eq!(
        tp_app::jobs::usage_rollup::CreditReservationSweepTick.name(),
        SWEEP_NAMES[7]
    );

    let mut sorted = SWEEP_NAMES;
    sorted.sort_unstable();
    let mut unique = sorted.to_vec();
    unique.dedup();
    assert_eq!(
        unique.len(),
        SWEEP_NAMES.len(),
        "two sweeps share a cursor row, so each would drag the other's rotation \
         past workspaces it never visited"
    );
}

/// The whole point of the file: an estate larger than one page, swept whole.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_sweep_reaches_a_workspace_beyond_its_first_page() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url).with_system_clock().build();

    // ── 1. Build an estate larger than one page. ────────────────────────────
    //
    // The filler rows go in first so every one of them sorts *before* the
    // marker: UUIDv7 is time-ordered, which is exactly the property that made
    // the un-cursored read a fixed prefix in the first place.
    // Before measuring anything: take out whatever a previous run of this file
    // left behind, so `live_before` is the estate and not this file's litter.
    cleanup(&pool).await;
    let base = common::register_owner(&ctx, "sweepbase").await;
    let live_before = live_workspaces(&pool).await;
    let needed = (WORKSPACES_PER_SWEEP + OVERSHOOT - live_before).max(0);
    let filler = seed_filler(&pool, needed, base.user.id).await;
    // Registered *after* the filler, so its UUIDv7 sorts behind every one of
    // them — the newest end of the estate, where the un-cursored read could
    // never arrive.
    let owner = common::register_owner(&ctx, "sweeprot").await;
    let marker = owner.workspace_id;
    let seeded = seed_marker_folder(&pool, marker).await;

    let (rank, live) = rank_of(&pool, marker).await;
    eprintln!(
        "sweep_rotation: estate is {live} live workspaces ({needed} seeded here); the marker \
         is number {rank}; the page is {WORKSPACES_PER_SWEEP}"
    );
    assert!(
        rank > WORKSPACES_PER_SWEEP,
        "the marker workspace is number {rank} of {live}, which is inside the first page of \
         {WORKSPACES_PER_SWEEP}. This test would then pass on the un-cursored code too and \
         prove nothing — it is the estate that is too small, not the sweep that is right."
    );

    // ── 2. The positive control: the old read cannot see the marker. ────────
    assert_the_old_read_cannot_reach(&ctx, marker).await;

    // ── 3. Rotate until the marker is swept, and prove it by its effect. ────
    //
    // `mailbox_sync::plan` is the cheapest sweep with a visible per-workspace
    // effect: it claims a due folder, moves `next_sync_at` forward and enqueues
    // `mailbox.sync`. The folder seeded above is overdue by an hour, so the
    // only question this loop asks is whether the sweep ever *arrives*.
    reset_cursor(&pool, tp_app::scheduler::mailbox_sync::SWEEP).await;
    let before = folder_cursor(&pool, seeded).await;

    // `div_euclid` rather than `/`: this crate denies `clippy::integer_division`,
    // and the lint is right to — a rounded-down page count is exactly how a
    // rotation bound ends up one tick short of the truth.
    let ticks_for_a_rotation = live.div_euclid(WORKSPACES_PER_SWEEP) + 2;
    let mut ticks_taken = 0_i64;
    let mut reached = false;
    for tick in 1..=ticks_for_a_rotation {
        tp_app::scheduler::mailbox_sync::plan(&ctx)
            .await
            .expect("the inbound sweep runs");
        ticks_taken = tick;
        if folder_cursor(&pool, seeded).await > before {
            reached = true;
            break;
        }
    }
    eprintln!("sweep_rotation: mailbox_sync reached the marker on tick {ticks_taken}");
    assert!(
        reached,
        "`mailbox_sync::plan` never reached the marker workspace in {ticks_for_a_rotation} \
         ticks. It is number {rank} of {live} live workspaces and the page is \
         {WORKSPACES_PER_SWEEP}, so before task #77 this could not happen at all: the sweep \
         read `order by id limit {WORKSPACES_PER_SWEEP}` with no cursor and never left the \
         oldest page. If this is red, the cursor in `workspace_sweep_cursor` is not being \
         committed — check that every early return in `plan` commits the page."
    );
    assert!(
        ticks_taken > 1,
        "the marker was claimed on the first tick, which cannot be true for a workspace at \
         rank {rank} with a page of {WORKSPACES_PER_SWEEP} unless the seeding above did not \
         do what it says"
    );
    assert!(
        job_exists(&pool, &format!("mailbox.sync:{seeded}")).await,
        "the marker's folder was claimed but no `mailbox.sync` job was enqueued for it"
    );

    // ── 4. Every sweep advances its own cursor. ─────────────────────────────
    //
    // The rotation above proves one sweep. This proves the other seven commit
    // at all — the failure mode where a page is read, the work is done, and the
    // cursor is left where it was, which is indistinguishable from the original
    // defect from outside.
    for sweep in SWEEP_NAMES {
        reset_cursor(&pool, sweep).await;
    }
    run_every_sweep_once(&ctx, live).await;

    let mut stuck = Vec::new();
    for sweep in SWEEP_NAMES {
        match cursor_of(&pool, sweep).await {
            None => stuck.push(format!("{sweep}: no cursor row at all")),
            Some(None) => stuck.push(format!(
                "{sweep}: cursor row exists but is still null after a tick"
            )),
            Some(Some(_)) => {}
        }
    }
    assert!(
        stuck.is_empty(),
        "these sweeps ran a tick over {live} workspaces and left their cursor at the start of \
         the estate, so their next tick will re-read the same page — the defect, unchanged:\n  \
         {}\n\
         A sweep must call `WorkspacePage::commit`/`commit_through` on every path out of its \
         loop, including the early returns for an empty page.",
        stuck.join("\n  ")
    );

    // ── 5. Put the estate back. ─────────────────────────────────────────────
    restore_the_estate(&pool, filler.len(), needed).await;
}

/// Undo everything this file did to the shared database, and prove it.
///
/// Separate from the test body so the body stays readable, and because the
/// proof is the interesting half: see [`filler_litter`] for why the assertion
/// is about this file's own rows and not about the size of the estate.
async fn restore_the_estate(pool: &PgPool, inserted: usize, needed: i64) {
    assert_eq!(
        inserted,
        usize::try_from(needed).unwrap_or(0),
        "the seeding did not insert what it was asked for, so the estate this test \
         measured is not the estate it built"
    );
    cleanup(pool).await;
    assert_eq!(
        filler_litter(pool).await,
        0,
        "this file's filler workspaces are still there after cleanup; every other test \
         binary sharing this database now runs against an estate inflated by rows only \
         this file created, which is exactly the condition it exists to create \
         *temporarily*"
    );
    for sweep in SWEEP_NAMES {
        reset_cursor(pool, sweep).await;
    }
}

/// The read every sweep used to do, asserted not to reach the marker.
///
/// Without this the file could go green on a database too small to exercise
/// anything — the estate would fit in one page, the marker would be in it, and
/// "the sweep reached the marker" would be true of the broken code as well. It
/// is the difference between a test of the fix and a test of nothing.
async fn assert_the_old_read_cannot_reach(ctx: &tp_app::AppCtx, marker: WorkspaceId) {
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let prefix = tp_db::repo::analytics::workspace_ids_after(&mut conn, None, WORKSPACES_PER_SWEEP)
        .await
        .expect("the estate is readable");
    assert!(
        !prefix.contains(&marker),
        "`workspace_ids_after(None, {WORKSPACES_PER_SWEEP})` — the exact read all eight \
         sweeps used to do — returned the marker workspace, so this database cannot \
         demonstrate the defect and every assertion after it would be vacuous"
    );
}

/// One tick of every instance-wide sweep, timing the three that had no work
/// budget of their own.
///
/// Those three — the rollup, the protection evaluator and retention — are the
/// ones whose per-tick cost was previously bounded *only* by their `200`
/// workspace page, so raising the page to the shared 5 000 is a real change in
/// what one tick does. The durations are printed rather than asserted: these
/// workspaces are empty, so the numbers are a floor for a production instance
/// and an assertion on them would be a threshold nobody could defend.
async fn run_every_sweep_once(ctx: &tp_app::AppCtx, live: i64) {
    let started = Instant::now();
    tp_app::jobs::analytics_rollup::AnalyticsRollupTick::default()
        .run(ctx)
        .await
        .expect("the rollup tick runs");
    eprintln!(
        "sweep_rotation: analytics_rollup over {live} workspaces took {} ms",
        started.elapsed().as_millis()
    );

    let started = Instant::now();
    tp_app::jobs::alert_evaluate::ProtectionEvaluateTick
        .run(ctx)
        .await
        .expect("the protection tick runs");
    eprintln!(
        "sweep_rotation: protection_evaluate over {live} workspaces took {} ms",
        started.elapsed().as_millis()
    );

    let started = Instant::now();
    tp_app::jobs::retention::sweep(ctx)
        .await
        .expect("the retention sweep runs");
    eprintln!(
        "sweep_rotation: retention_prune over {live} workspaces took {} ms",
        started.elapsed().as_millis()
    );

    let started = Instant::now();
    tp_app::jobs::send_email::campaign_tick::campaign_plan::plan(ctx)
        .await
        .expect("the campaign planner runs");
    tp_app::jobs::warmup_send::pair(ctx)
        .await
        .expect("the warmup sweep runs");
    tp_app::scheduler::mailbox_sync::plan(ctx)
        .await
        .expect("the inbound sweep runs");
    tp_app::scheduler::mailbox_allowance::plan(ctx)
        .await
        .expect("the allowance sweep runs");
    tp_app::jobs::usage_rollup::CreditReservationSweepTick
        .run(ctx)
        .await
        .expect("the reservation sweep runs");
    eprintln!(
        "sweep_rotation: the other five sweeps over {live} workspaces took {} ms together",
        started.elapsed().as_millis()
    );
}

// ───────────────────────────────────────────────────────────────────────────
// Fixtures. Raw SQL: the repo layer is what is under test.
// ───────────────────────────────────────────────────────────────────────────

/// Insert `count` live workspaces in one statement, and return their ids.
///
/// They share one owner — the first `app_user` on the instance — because the
/// column is `not null` and this test is about the sweep, not about identity.
/// If the instance has no user yet, one is registered by the caller before this
/// runs.
async fn seed_filler(pool: &PgPool, count: i64, owner: tp_domain::ids::UserId) -> Vec<uuid::Uuid> {
    if count <= 0 {
        return Vec::new();
    }
    // `uuidv7()` is PostgreSQL 18; this schema targets 17, so the ids are
    // generated here. Time-ordered by construction, which is what makes them
    // sort ahead of the marker registered afterwards.
    let ids: Vec<uuid::Uuid> = (0..count).map(|_| uuid::Uuid::now_v7()).collect();
    let slugs: Vec<String> = ids.iter().map(|id| format!("{FILLER_SLUG}{id}")).collect();
    let names: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(index, _)| format!("sweeprot {index}"))
        .collect();
    sqlx::query(
        "insert into workspace (id, name, slug, owner_user_id) \
         select t.id, t.name, t.slug, $4::uuid \
           from unnest($1::uuid[], $2::text[], $3::text[]) as t(id, name, slug)",
    )
    .bind(&ids)
    .bind(&names)
    .bind(&slugs)
    .bind(owner.as_uuid())
    .execute(pool)
    .await
    .expect("the filler workspaces seed");
    ids
}

/// A mailbox and an overdue folder in the marker workspace.
async fn seed_marker_folder(pool: &PgPool, workspace: WorkspaceId) -> uuid::Uuid {
    let mailbox = uuid::Uuid::now_v7();
    let folder = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, imap_host, smtp_host) \
         values ($1, $2, $3, 'imap_smtp', 'active', 'imap.example.test', 'smtp.example.test')",
    )
    .bind(mailbox)
    .bind(workspace.as_uuid())
    .bind(format!("sweeprot-{mailbox}@example.test"))
    .execute(pool)
    .await
    .expect("the marker mailbox seeds");

    sqlx::query(
        "insert into mailbox_folder \
           (id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, \
            uid_validity, sync_state, next_sync_at) \
         values ($1, $2, $3, 'INBOX', 'INBOX', 'inbox', 1, 'never_synced', \
                 now() - interval '1 hour')",
    )
    .bind(folder)
    .bind(workspace.as_uuid())
    .bind(mailbox)
    .execute(pool)
    .await
    .expect("the marker folder seeds");
    folder
}

/// Remove every filler workspace this file has ever seeded, not only this run's.
///
/// By slug prefix rather than by the id list, and called at both ends of the
/// test. A run that panics half way through leaves five thousand workspaces
/// behind, and this database is shared with ~130 other test binaries: the next
/// run of *this* file is the only thing that knows those rows are disposable, so
/// it has to clean up after its predecessor as well as itself. That is not
/// hypothetical — it is what the first run of this file did, and the estate
/// stayed at 5,260 until the delete was written this way.
///
/// [`FILLER_SLUG`] is deliberately not the marker workspace's prefix. The marker
/// comes from `register_owner("sweeprot")`, whose slug is `sweeprot-<token>`;
/// deleting that would take a workspace that owns a mailbox and a folder with
/// it.
async fn cleanup(pool: &PgPool) {
    sqlx::query("delete from workspace where slug like $1")
        .bind(format!("{FILLER_SLUG}%"))
        .execute(pool)
        .await
        .expect("the filler workspaces are removable");
}

/// How many of *this file's* filler workspaces are still in the database.
///
/// The cleanup assertion is about this number and not about
/// `live_workspaces(pool) < WORKSPACES_PER_SWEEP`, which is what it used to be.
/// "The estate as a whole is back inside one page" is only the same question as
/// "did this file clean up after itself" when this file is the *sole* reason the
/// estate is larger than a page — and it is not. `needed` is `max(0)`, so on a
/// database that already holds more than `WORKSPACES_PER_SWEEP + OVERSHOOT`
/// workspaces this file seeds nothing, deletes nothing, and the old assertion
/// fired anyway.
///
/// Measured rather than reasoned: on a purpose-built PostgreSQL 17.10 pre-seeded
/// to 5 300 workspaces, this test proved the rotation exactly as intended
/// (`mailbox_sync reached the marker on tick 2`, marker at rank 5 398) and then
/// failed on that line having done nothing wrong, with zero `sweepfill-` rows
/// left behind.
///
/// That is the same mistake this whole file exists to rule out, one level up: an
/// assertion that holds only because the shared database happens to be small. A
/// test written to prove the estate-size assumption is gone must not carry one
/// itself.
async fn filler_litter(pool: &PgPool) -> i64 {
    sqlx::query_scalar("select count(*) from workspace where slug like $1")
        .bind(format!("{FILLER_SLUG}%"))
        .fetch_one(pool)
        .await
        .expect("the filler census is readable")
}

async fn live_workspaces(pool: &PgPool) -> i64 {
    sqlx::query_scalar("select count(*) from workspace where deleted_at is null")
        .fetch_one(pool)
        .await
        .expect("the estate is countable")
}

/// Where this workspace sits in the order every sweep enumerates in.
async fn rank_of(pool: &PgPool, workspace: WorkspaceId) -> (i64, i64) {
    let row = sqlx::query(
        "select (select count(*) from workspace where deleted_at is null and id <= $1) as rank, \
                (select count(*) from workspace where deleted_at is null) as live",
    )
    .bind(workspace.as_uuid())
    .fetch_one(pool)
    .await
    .expect("the workspace census is readable");
    (row.get("rank"), row.get("live"))
}

/// Put a sweep back at the start of its rotation.
async fn reset_cursor(pool: &PgPool, sweep: &str) {
    sqlx::query(
        "insert into workspace_sweep_cursor (sweep, after_workspace_id) values ($1, null) \
         on conflict (sweep) do update set after_workspace_id = null",
    )
    .bind(sweep)
    .execute(pool)
    .await
    .expect("the sweep cursor is writable");
}

/// `None` when the sweep has no row; `Some(None)` when it has one that is still
/// at the start of the estate.
async fn cursor_of(pool: &PgPool, sweep: &str) -> Option<Option<uuid::Uuid>> {
    sqlx::query_scalar::<_, Option<uuid::Uuid>>(
        "select after_workspace_id from workspace_sweep_cursor where sweep = $1",
    )
    .bind(sweep)
    .fetch_optional(pool)
    .await
    .expect("the sweep cursor is readable")
}

async fn folder_cursor(pool: &PgPool, folder: uuid::Uuid) -> chrono::DateTime<chrono::Utc> {
    sqlx::query_scalar("select next_sync_at from mailbox_folder where id = $1")
        .bind(folder)
        .fetch_one(pool)
        .await
        .expect("the seeded folder is still there")
}

async fn job_exists(pool: &PgPool, dedupe_key: &str) -> bool {
    sqlx::query_scalar::<_, i64>("select count(*) from job where dedupe_key = $1")
        .bind(dedupe_key)
        .fetch_one(pool)
        .await
        .expect("the queue is readable")
        > 0
}
