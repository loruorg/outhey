//! The four repaired sweeps, run as the role the deployment is supposed to use.
//!
//! # What this proves that nothing else does
//!
//! `tests/rls_system_scope.rs` reads `pg_policy` and measures *predicates*. It
//! is bookkeeping over the schema, and its one end-to-end measurement seeds a
//! row and re-runs a **paraphrase** of the sweep's SQL. A paraphrase that
//! drifted from the shipping statement would pass while the real sweep failed,
//! which is the failure mode the whole task #71 defect had in the first place.
//!
//! This file runs the shipping code. It builds an [`AppCtx`] whose pool
//! authenticates as a real **non-superuser member of `outhey_app`**, seeds one
//! row per sweep as the database owner, calls the production entry points —
//! `mailbox_sync::plan`, `campaign_plan::plan`, `warmup_send::pair`,
//! `CreditReservationSweepTick::run` — and then asserts, as the owner, that each
//! sweep's **effect on that row** actually happened.
//!
//! `tests/inbound_producer_tick.rs` says in its own header: "The end-to-end
//! claim has no coverage anywhere. That the sweep really selects a due folder,
//! really moves `next_sync_at`, and really produces a `job` row needs
//! PostgreSQL, and no test in this repository does it." This does it, and does
//! it under the harder role.
//!
//! # Why the effect and not the report
//!
//! Every one of these sweeps is instance-wide, and the test database is shared
//! with every other test in the suite. A report counter is therefore a lower
//! bound polluted by other workspaces — `tests/mailbox_allowance_tick.rs` learnt
//! the same lesson and says so. So nothing here asserts a count. Each assertion
//! is about the one row this test seeded: its cursor moved, its job exists, its
//! reservation was released.
//!
//! # What this file's result used to depend on besides the code — and no longer does
//!
//! Every sweep here enumerates workspaces with
//! `select id from workspace where deleted_at is null order by id limit N`, and
//! until task #77 every one of them passed **no cursor**, so it visited a fixed
//! prefix of the estate. This test's workspace is registered at the start of the
//! run and workspace ids are UUIDv7, so it always sorts **last**. Whether a
//! sweep reached it was therefore a function of how many workspaces the shared
//! database already held, and a green here was only evidence for the descent
//! when the count was under the smallest `N` in play.
//!
//! That is not hypothetical. Task #76 was two engineers disagreeing about this
//! file: one measured 1 passed / 1 failed and one measured it green, on the same
//! tree. Both were right. `usage_rollup::WORKSPACES_PER_TICK` was `200` while
//! the other three sweeps used the shared 5,000 ceiling, and a full suite run
//! leaves ~245 workspaces behind — so the reservation sweep alone fell off the
//! end, and only on a database that had already been run against once.
//!
//! The constant was fixed then; the *shape* was not, and this file's own note
//! said it would start lying again past 5,000 workspaces. It no longer can.
//! [`start_every_sweep_at`] puts each sweep's `workspace_sweep_cursor` row on
//! the workspace immediately before this test's, so the next page **begins**
//! here whatever the estate's size. That makes this file a test of the descent
//! and of nothing else — which is what it was always trying to be. The rank and
//! the page are still printed on failure, because a wrong cursor and a missing
//! descent look identical from the assertion.
//!
//! # Before the fix, every one of these assertions failed
//!
//! Not "would have failed" — the four sweeps read their tables instance-wide
//! under a bare `WorkspaceScope::system()`, which matches no row when
//! `app.workspace_id` is empty and the connecting role cannot bypass RLS. They
//! returned zero, enqueued nothing, and reported success.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

// The login role the sweeps authenticate as, its password and the one statement
// that creates it — all from `common`, shared with `tests/rls_system_scope.rs`
// and `tests/rls_signed_download.rs`. Four test binaries racing to create one
// cluster-wide role is expected and is handled there;
// `common::restricted_probe_dsn` carries the measurement.
use common::{CREATE_PROBE_ROLE_SQL, RESTRICTED_PASSWORD, RESTRICTED_ROLE};

use sqlx::{PgPool, Row as _};
use tp_app::scheduler::tick::TickHandler as _;
use tp_domain::ids::WorkspaceId;

#[test]
fn the_probe_role_literals_match_the_constants() {
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_ROLE));
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_PASSWORD));
    assert!(
        CREATE_PROBE_ROLE_SQL.contains("in role outhey_app"),
        "the probe must inherit the application role's grants, or every sweep below \
         would fail on `permission denied` and look like an RLS result"
    );
}

/// The whole point of the file, in one pass.
///
/// One workspace, one row per sweep, four production entry points, four
/// assertions about that workspace's rows. Written as a single test rather than
/// four because the expensive parts — creating the role, registering an owner,
/// building two pools — are shared, and because a partial fix should read as
/// one failure with a named sweep rather than as three greens and a red.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_repaired_sweep_reaches_its_row_as_the_application_role() {
    let owner_dsn = common::require_database_url();
    let owner_pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&owner_pool, &owner_dsn).await else {
        // Not a skip. Running these sweeps as the owner would pass on the
        // broken code too, so a fallback would be worse than a failure.
        panic!(
            "could not create a non-superuser login role, so this file would only be \
             able to run the sweeps as the database owner — which passes whether or not \
             the defect is fixed. Point OUTHEY_TEST_DATABASE_URL at a role that can \
             CREATE ROLE, or pre-create `{RESTRICTED_ROLE}` as a member of \
             `outhey_app` with password `{RESTRICTED_PASSWORD}`."
        );
    };

    let owner_ctx = common::ctx_with_database(owner_dsn.clone());
    let owner = common::register_owner(&owner_ctx, "rlssweep").await;
    let workspace = owner.workspace_id;
    let seeded = seed(&owner_pool, workspace).await;
    start_every_sweep_at(&owner_pool, workspace).await;

    // The context under test. Everything from here on runs as `outhey_app`.
    //
    // The **system** clock, not `TestCtx`'s default frozen one. Every sweep
    // below compares an injected `ctx.now()` against a column this test seeded
    // with the *server's* `now()` — a due folder, an expired hold — so the two
    // clocks have to be the same clock. With the frozen default the folder is
    // not yet due and the hold has not yet expired, and all four assertions
    // fail for a reason that has nothing to do with row-level security. That is
    // not hypothetical: it is what this test did on its first run.
    let app_ctx = common::TestCtx::on(app_dsn).with_system_clock().build();
    assert_role_cannot_bypass_rls(app_ctx.pool()).await;

    // ── 1. mailbox_sync: inbound mail ───────────────────────────────────────
    let before = folder_cursor(&owner_pool, seeded.folder).await;
    tp_app::scheduler::mailbox_sync::plan(&app_ctx)
        .await
        .expect("the inbound sweep runs");
    let after = folder_cursor(&owner_pool, seeded.folder).await;
    assert!(
        after > before,
        "`mailbox_sync::plan` did not claim a folder that was overdue by an hour. As \
         `outhey_app` the sweep read zero rows, queued no `mailbox.sync`, and returned \
         Ok — which is exactly how inbound mail stopped without an error anywhere. \
         next_sync_at {before} -> {after}"
    );
    assert!(
        job_exists(&owner_pool, &format!("mailbox.sync:{}", seeded.folder)).await,
        "the folder was claimed but no `mailbox.sync` job was enqueued for it"
    );

    // ── 2. campaign_plan: outbound sending ──────────────────────────────────
    tp_app::jobs::send_email::campaign_tick::campaign_plan::plan(&app_ctx)
        .await
        .expect("the campaign planner runs");
    assert!(
        job_exists(&owner_pool, &format!("campaign.tick:{}", seeded.campaign)).await,
        "`campaign_plan::plan` queued no tick for an active, undeleted campaign. As \
         `outhey_app` the planner found zero active campaigns and reported success — \
         no campaign ever advances or stops."
    );

    // ── 3. warmup_pair: the ramp ────────────────────────────────────────────
    tp_app::jobs::warmup_send::pair(&app_ctx)
        .await
        .expect("the warmup pairing sweep runs");
    let day = app_ctx.now().date_naive();
    assert!(
        job_exists(
            &owner_pool,
            &format!("warmup.plan:{}:{day}", seeded.mailbox)
        )
        .await,
        "`warmup_send::pair` planned nothing for a mailbox with warmup enabled and a \
         pool. As `outhey_app` it found nobody enrolled, so every enrolled mailbox \
         stays on ramp day one and the readiness gate never clears."
    );

    // ── 4. credit_reservation_sweep: the leak ───────────────────────────────
    tp_app::jobs::usage_rollup::CreditReservationSweepTick
        .run(&app_ctx)
        .await
        .expect("the reservation sweep runs");
    let state = reservation_state(&owner_pool, seeded.reservation).await;
    let (rank, live) = workspace_rank(&owner_pool, workspace).await;
    assert_eq!(
        state,
        "released",
        "`sweep_expired_reservations` left a hold that expired an hour ago in state \
         `{state}`. As `outhey_app` the statement matched nothing and the tick logged \
         a clean zero, so credit leaks out of the balance permanently.\n\
         \n\
         Read the next line before forming a hypothesis about RLS. This workspace is \
         number {rank} of {live} live workspaces in `order by id`, the page is {page}, \
         and this test set `workspace_sweep_cursor` so that the next page starts here. \
         If that positioning is broken — a renamed sweep, an uncommitted cursor — the \
         sweep was never invoked for this workspace at all and \"matched nothing\" is \
         truthful rather than an RLS result. That is exactly what task #76 turned out \
         to be, before the cursor existed: the same tree passed at 1 workspace and \
         failed at 251.",
        page = tp_db::repo::sweep::WORKSPACES_PER_SWEEP,
    );
    let reserved = reserved_credit(&owner_pool, workspace).await;
    assert_eq!(
        reserved, 90,
        "the reservation was released but the 10 it held was not returned to \
         `credit_balance.reserved` (seeded at 100). The second leg of the statement is \
         scoped separately and has to be scoped correctly too."
    );
}

/// The row ids this test seeded, so every assertion names its own.
struct Seeded {
    mailbox: uuid::Uuid,
    folder: uuid::Uuid,
    campaign: uuid::Uuid,
    reservation: uuid::Uuid,
}

/// One row per sweep, inserted as the owner.
///
/// Raw statements rather than the repo layer: the repo layer is what is under
/// test, and a fixture built on it could fail for the same reason a sweep does
/// and be mistaken for a pass.
async fn seed(pool: &PgPool, workspace: WorkspaceId) -> Seeded {
    let seeded = Seeded {
        mailbox: uuid::Uuid::now_v7(),
        folder: uuid::Uuid::now_v7(),
        campaign: uuid::Uuid::now_v7(),
        reservation: uuid::Uuid::now_v7(),
    };
    let ws = workspace.as_uuid();
    let warmup_pool = uuid::Uuid::now_v7();

    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, imap_host, smtp_host) \
         values ($1, $2, $3, 'imap_smtp', 'active', 'imap.example.test', 'smtp.example.test')",
    )
    .bind(seeded.mailbox)
    .bind(ws)
    .bind(format!("rlssweep-{}@example.test", seeded.mailbox))
    .execute(pool)
    .await
    .expect("the mailbox seeds as the owner");

    // Overdue by an hour, so the claim's `next_sync_at <= $1` is satisfied for
    // any plausible clock skew between this process and the server.
    sqlx::query(
        "insert into mailbox_folder \
           (id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, \
            uid_validity, sync_state, next_sync_at) \
         values ($1, $2, $3, 'INBOX', 'INBOX', 'inbox', 1, 'never_synced', \
                 now() - interval '1 hour')",
    )
    .bind(seeded.folder)
    .bind(ws)
    .bind(seeded.mailbox)
    .execute(pool)
    .await
    .expect("the folder seeds as the owner");

    // `name_normalised` is a generated column; supplying it is an error.
    sqlx::query("insert into campaign (id, workspace_id, name, status) values ($1,$2,$3,'active')")
        .bind(seeded.campaign)
        .bind(ws)
        .bind(format!("rlssweep {}", seeded.campaign))
        .execute(pool)
        .await
        .expect("the campaign seeds as the owner");

    sqlx::query("insert into warmup_pool (id, workspace_id, name) values ($1,$2,'rlssweep pool')")
        .bind(warmup_pool)
        .bind(ws)
        .execute(pool)
        .await
        .expect("the warmup pool seeds as the owner");

    sqlx::query(
        "insert into warmup_setting (mailbox_id, workspace_id, pool_id, enabled) \
         values ($1,$2,$3,true)",
    )
    .bind(seeded.mailbox)
    .bind(ws)
    .bind(warmup_pool)
    .execute(pool)
    .await
    .expect("the warmup setting seeds as the owner");

    // `credit_balance_reserved_le_balance` refuses a hold larger than the
    // balance, so the balance is seeded above the reservation. `reserved` is
    // 100 and the hold is 10, which is what makes the post-sweep 90 exact.
    sqlx::query(
        "insert into credit_balance (workspace_id, kind, balance, reserved) \
         values ($1,'verification',1000,100)",
    )
    .bind(ws)
    .execute(pool)
    .await
    .expect("the credit balance seeds as the owner");

    sqlx::query(
        "insert into credit_reservation \
           (id, workspace_id, kind, amount, ref, state, created_at, expires_at) \
         values ($1,$2,'verification',10,'rlssweep','held', \
                 now() - interval '2 hours', now() - interval '1 hour')",
    )
    .bind(seeded.reservation)
    .bind(ws)
    .execute(pool)
    .await
    .expect("the credit reservation seeds as the owner");

    seeded
}

/// The guard that stops this file passing for the wrong reason.
///
/// If the pool under test could bypass row-level security, every assertion above
/// would hold on the broken code too and the file would be decorative.
async fn assert_role_cannot_bypass_rls(pool: &PgPool) {
    let row = sqlx::query(
        "select current_user::text as who, \
                (select rolsuper from pg_roles where rolname = current_user) as super, \
                (select rolbypassrls from pg_roles where rolname = current_user) as bypass",
    )
    .fetch_one(pool)
    .await
    .expect("the connection reports its own role");

    let who: String = row.get("who");
    assert_eq!(
        who, RESTRICTED_ROLE,
        "the context under test connected as `{who}`, not `{RESTRICTED_ROLE}`"
    );
    assert!(
        !row.get::<bool, _>("super") && !row.get::<bool, _>("bypass"),
        "`{who}` can bypass row-level security, so this file proves nothing"
    );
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

async fn reservation_state(pool: &PgPool, reservation: uuid::Uuid) -> String {
    sqlx::query_scalar("select state from credit_reservation where id = $1")
        .bind(reservation)
        .fetch_one(pool)
        .await
        .expect("the seeded reservation is still there")
}

/// Put every sweep this file drives one workspace behind `workspace`.
///
/// The four sweeps here read a page that begins at their stored cursor. Setting
/// that cursor to the newest workspace *older* than this test's makes this test's
/// workspace the first row of the next page, so the file measures the descent
/// rather than the estate's size. Without it, a shared database that has grown
/// past one page turns a correct tree red — which is task #76 with the sign
/// flipped, and would be just as confusing.
async fn start_every_sweep_at(pool: &PgPool, workspace: WorkspaceId) {
    let previous: Option<uuid::Uuid> = sqlx::query_scalar(
        "select id from workspace where deleted_at is null and id < $1 order by id desc limit 1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(pool)
    .await
    .expect("the estate is readable");

    for sweep in [
        tp_app::scheduler::mailbox_sync::SWEEP,
        tp_app::jobs::send_email::campaign_tick::campaign_plan::SWEEP,
        tp_app::jobs::warmup_send::SWEEP,
        // The reservation sweep keys its cursor on its own tick name.
        "credit_reservation_sweep",
    ] {
        sqlx::query(
            "insert into workspace_sweep_cursor (sweep, after_workspace_id) values ($1, $2) \
             on conflict (sweep) do update set after_workspace_id = excluded.after_workspace_id",
        )
        .bind(sweep)
        .bind(previous)
        .execute(pool)
        .await
        .expect("the sweep cursor is writable");
    }
}

/// Where this workspace sits in the order every descent enumerates in, and how
/// many live workspaces there are.
///
/// Diagnostic, not an assertion. Every sweep in this file reads
/// `select id from workspace where deleted_at is null and id > <cursor>
/// order by id limit N`, and [`start_every_sweep_at`] parks that cursor one row
/// behind this test's workspace — so the rank no longer decides the result. It
/// is still printed on failure because "the sweep never ran here" and "the sweep
/// ran and RLS refused it" produce the same assertion, and the rank plus the
/// cursor row is how a reader tells them apart.
async fn workspace_rank(pool: &PgPool, workspace: WorkspaceId) -> (i64, i64) {
    let row = sqlx::query(
        "select coalesce((select count(*) from workspace \
                           where deleted_at is null and id <= $1), 0) + 0 as rank, \
                (select count(*) from workspace where deleted_at is null) as live",
    )
    .bind(workspace.as_uuid())
    .fetch_one(pool)
    .await
    .expect("the workspace census is readable");
    (row.get("rank"), row.get("live"))
}

async fn reserved_credit(pool: &PgPool, workspace: WorkspaceId) -> i64 {
    sqlx::query_scalar(
        "select reserved from credit_balance where workspace_id = $1 and kind = 'verification'",
    )
    .bind(workspace.as_uuid())
    .fetch_one(pool)
    .await
    .expect("the seeded balance is still there")
}
