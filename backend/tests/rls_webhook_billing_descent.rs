//! Task #78 blockers 2 and 3, run as the role the deployment is supposed to use.
//!
//! # The two defects this file holds down
//!
//! Both were instance-wide statements under a bare `WorkspaceScope::system()`
//! that read a tenant table with no `tp_is_system()` policy arm. As
//! `outhey_app` — `rolsuper = f`, `rolbypassrls = f` — such a statement does
//! not fail; it returns **zero rows**, and every caller in this tree reads zero
//! as "nothing to do".
//!
//! 1. **`jobs::webhook_deliver::sweep`** joined `webhook`, so no stalled
//!    delivery was ever revived. A delivery the queue gave up on therefore never
//!    reached its retry ceiling and never dead-lettered: the operator was told
//!    nothing at all.
//! 2. **`services::billing`'s customer resolution** read `workspace_subscription`
//!    with no tenant predicate. It is the fallback used when `stripe_object_map`
//!    has no row — an older build's binding, or one repaired by hand — so on
//!    exactly the instances an upgrade meets, every inbound Stripe webhook
//!    resolved to no workspace and was recorded `ignored`.
//!
//! # The trap in the first one, which is why the test is shaped this way
//!
//! The same statement's second tenant-table guard is a **`not exists`** over
//! `webhook_dead_letter`. A row nobody can see makes `not exists` **true**: the
//! guard fails OPEN. Measured on a purpose-built database, one job and one
//! dead-letter row, the guard evaluated on its own:
//!
//! | role, scope | `webhook_dead_letter` rows visible | guard admits the job |
//! |---|---|---|
//! | owner (`rolbypassrls = t`) | 1 | no |
//! | `outhey_app`, bare `system()` | **0** | **yes** |
//! | `outhey_app`, `system_for(ws)` | 1 | no |
//!
//! So repairing only the `webhook` join would have produced a *worse* product
//! than the broken one: every already-dead-lettered event re-queued on every
//! 60-second tick, for ever. [`the_webhook_sweep_revives_a_stalled_delivery_and_
//! still_refuses_a_dead_lettered_one`] runs one sweep over two deliveries that
//! differ **only** in whether a dead-letter row exists, so a fix that repaired
//! one half and not the other fails here rather than shipping.
//!
//! # Why the second test seeds five thousand workspaces
//!
//! The customer resolution walks the estate. A walk with a page and no
//! continuation would answer "no such customer" for every workspace past the
//! page — the same silent zero in a new place — and would pass on a small
//! database. So the test puts its own workspace *past*
//! [`WORKSPACES_PER_SWEEP`] and refuses to run if it is not there, following
//! `tests/sweep_rotation.rs`.
//!
//! # What makes any of it evidence
//!
//! Every assertion below runs over a pool authenticated as
//! `outhey_rls_probe`, a real non-superuser member of `outhey_app`, and
//! [`assert_role_cannot_bypass_rls`] refuses to continue otherwise. Every
//! fixture is seeded and read back as the **owner** first, so a zero is a result
//! and not a broken fixture.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
// One `eprintln!`, for the estate census the second test's verdict depends on:
// "the customer resolved" and "the estate was too small for that to mean
// anything" are the same green, and the reader has to be able to tell them
// apart without a debugger.
#![allow(
    clippy::print_stderr,
    reason = "the estate census is the second test's context, not noise"
)]

mod common;

use common::{CREATE_PROBE_ROLE_SQL, RESTRICTED_PASSWORD, RESTRICTED_ROLE};

use sqlx::{PgPool, Row as _};
use tp_db::repo::sweep::WORKSPACES_PER_SWEEP;
use tp_domain::ids::WorkspaceId;

/// The slug prefix of this file's filler workspaces, so [`cleanup`] finds them
/// all — including any a crashed run left behind. Distinct from
/// `tests/sweep_rotation.rs`'s `sweepfill-`: two files deleting each other's
/// estate mid-run is a flake nobody would enjoy diagnosing.
const FILLER_SLUG: &str = "custfill-";

/// How far past the page the seeded estate reaches, matching
/// `tests/sweep_rotation.rs`: enough margin that workspaces left behind by other
/// binaries cannot put the marker back inside the first page.
const OVERSHOOT: i64 = 253;

#[test]
fn the_probe_role_literals_match_the_constants() {
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_ROLE));
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_PASSWORD));
    assert!(
        CREATE_PROBE_ROLE_SQL.contains("in role outhey_app"),
        "the probe must inherit the application role's grants, or everything below \
         would fail on `permission denied` and look like an RLS result"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Blocker 2 — the stalled-delivery sweep, and the guard that used to fail open
// ─────────────────────────────────────────────────────────────────────────────

/// One sweep, two deliveries on the same endpoint, one difference between them.
///
/// * **A** has no `webhook_dead_letter` row and must be revived. Before the fix
///   it was not, because the `join webhook` matched nothing as `outhey_app`.
/// * **B** has one and must not be. Before the fix — and after a fix that
///   repaired only the join — it would have been, because a dead-letter row the
///   role cannot see satisfies `not exists`.
///
/// Same workspace, same endpoint, same tick. A implies the sweep reached this
/// workspace at all, which is what makes B's zero mean "the guard excluded it"
/// rather than "nothing ran".
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_webhook_sweep_revives_a_stalled_delivery_and_still_refuses_a_dead_lettered_one() {
    let owner_dsn = common::require_database_url();
    let owner_pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");
    let app_dsn = require_probe_dsn(&owner_pool, &owner_dsn).await;

    let owner_ctx = common::ctx_with_database(owner_dsn.clone());
    let owner = common::register_owner(&owner_ctx, "rlswhsw").await;
    let workspace = owner.workspace_id;

    let endpoint = uuid::Uuid::now_v7();
    let revivable = Delivery::new();
    let dead_lettered = Delivery::new();

    seed_endpoint(&owner_pool, workspace, endpoint).await;
    revivable.seed_job(&owner_pool, workspace, endpoint).await;
    dead_lettered
        .seed_job(&owner_pool, workspace, endpoint)
        .await;
    dead_lettered
        .seed_dead_letter(&owner_pool, workspace, endpoint)
        .await;

    // ── The owner's positive control, before anything is swept. ─────────────
    //
    // Without it, both assertions below could be satisfied by a fixture that
    // never landed, and "the sweep revived nothing" would be truthful.
    assert_eq!(
        count(
            &owner_pool,
            "select count(*) from webhook where id = $1",
            endpoint
        )
        .await,
        1,
        "POSITIVE CONTROL FAILED: the endpoint this test just inserted is not there \
         as the owner, so nothing below would mean anything"
    );
    assert_eq!(
        count(
            &owner_pool,
            "select count(*) from webhook_dead_letter where event_id = $1",
            dead_lettered.event,
        )
        .await,
        1,
        "POSITIVE CONTROL FAILED: the dead-letter row this test just inserted is not \
         there as the owner"
    );
    for delivery in [&revivable, &dead_lettered] {
        assert_eq!(
            queued_jobs(&owner_pool, &delivery.dedupe_key(endpoint)).await,
            0,
            "a `queued` job already exists for this dedupe key before the sweep ran, \
             so the sweep's own guard would exclude it and the measurement would be \
             about the fixture"
        );
    }

    // ── The measurement, as `outhey_app`. ─────────────────────────────────
    let app_ctx = common::TestCtx::on(app_dsn.clone())
        .with_system_clock()
        .build();
    assert_role_cannot_bypass_rls(app_ctx.pool()).await;

    // The guard's own input, read as the role that is about to run the sweep
    // and under exactly the scope the sweep descends into. This is the number
    // that was **0** before the fix, and the reason B's exclusion below is
    // evidence rather than a coincidence.
    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");
    assert_eq!(
        count_under_system_for(
            &app_pool,
            workspace,
            "select count(*) from webhook_dead_letter where event_id = $1",
            dead_lettered.event,
        )
        .await,
        1,
        "`webhook_dead_letter` is invisible to `{RESTRICTED_ROLE}` even under \
         `system_for(workspace)`. The sweep's `not exists` guard therefore evaluates \
         true for a row that exists, which is the fail-open half of task #78 — and \
         the assertion below would pass for the wrong reason."
    );

    let report = tp_app::jobs::webhook_deliver::sweep(&app_ctx)
        .await
        .expect("the webhook sweep runs as the application role");

    assert_eq!(
        queued_jobs(&owner_pool, &revivable.dedupe_key(endpoint)).await,
        1,
        "`webhook_deliver::sweep` did not revive a `webhook.deliver` job that exhausted \
         its attempts against a live, enabled endpoint. As `outhey_app` the statement's \
         `join webhook` matched nothing, so the sweep found zero and reported success — \
         which is how a lost delivery is never retried, never dead-lettered, and never \
         mentioned to anybody. The tick reported {report:?}."
    );

    assert_eq!(
        queued_jobs(&owner_pool, &dead_lettered.dedupe_key(endpoint)).await,
        0,
        "`webhook_deliver::sweep` re-queued a delivery that is ALREADY in \
         `webhook_dead_letter`. The `not exists` guard fails open when the role cannot \
         see the dead-letter row: this endpoint's event would be re-delivered on every \
         60-second tick for as long as the 24-hour window lasts. Repairing the `webhook` \
         join without also descending for this guard is what produces exactly this. \
         The tick reported {report:?}."
    );

    assert!(
        report.stalled >= 1 && report.requeued >= 1,
        "the sweep left the seeded delivery queued but reported {report:?}. The counters \
         are what an operator sees; they have to agree with what happened."
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Blocker 3 — resolving a Stripe customer from the subscription table
// ─────────────────────────────────────────────────────────────────────────────

/// A Stripe webhook for a customer bound by an older build, in a workspace past
/// the first page of the estate.
///
/// `stripe_object_map` is left empty on purpose: that is the whole definition of
/// this fallback. The event is ingested and processed through the production
/// entry points, and the assertion is on the **effect** — the `stripe_event` row
/// names the workspace and an `invoice_snapshot` landed in it — rather than on a
/// return value, because `Applied::Ignored` is also `Ok`.
#[cfg(feature = "billing")]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_stripe_customer_past_the_first_page_still_resolves_to_its_workspace() {
    use secrecy::SecretString;

    /// A throwaway signing secret. Never written to a file the deployment reads.
    const SECRET: &str = "whsec_rls_descent_probe_not_a_real_secret";

    let owner_dsn = common::require_database_url();
    let owner_pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");
    let app_dsn = require_probe_dsn(&owner_pool, &owner_dsn).await;

    // ── 1. An estate larger than one page, with this test's workspace last. ─
    let workspace = seed_estate_past_the_page(&owner_pool, &owner_dsn).await;

    // ── 2. The binding an older build left: a subscription and no map row. ──
    let customer = format!("cus_rls{}", uuid::Uuid::now_v7().simple());
    let invoice = format!("in_rls{}", uuid::Uuid::now_v7().simple());
    seed_subscription(&owner_pool, workspace, &customer).await;

    assert_eq!(
        count_text(
            &owner_pool,
            "select count(*) from workspace_subscription where stripe_customer_id = $1",
            &customer,
        )
        .await,
        1,
        "POSITIVE CONTROL FAILED: the subscription this test just inserted is not there \
         as the owner"
    );
    assert_eq!(
        count_text(
            &owner_pool,
            "select count(*) from stripe_object_map where object_type = 'customer' \
               and stripe_id = $1",
            &customer,
        )
        .await,
        0,
        "`stripe_object_map` already binds this customer, so the fast path would answer \
         and the fallback under test would never run"
    );

    // ── 3. The production path, as `outhey_app`. ──────────────────────────
    let app_ctx = common::TestCtx::on(app_dsn)
        .with_config(|config| {
            config.billing.enabled = true;
            config.billing.stripe_webhook_secret = Some(SecretString::from(SECRET));
        })
        .with_system_clock()
        .build();
    assert_role_cannot_bypass_rls(app_ctx.pool()).await;

    let event_id = deliver_invoice_finalized(&app_ctx, SECRET, &customer, &invoice).await;

    // ── 4. The effect, read back as the owner. ──────────────────────────────
    let row = sqlx::query("select status, workspace_id, error from stripe_event where id = $1")
        .bind(&event_id)
        .fetch_one(&owner_pool)
        .await
        .expect("the ingested event row is there");
    let status: String = row.get("status");
    let resolved: Option<uuid::Uuid> = row.get("workspace_id");
    let error: Option<serde_json::Value> = row.get("error");

    assert_eq!(
        resolved,
        Some(workspace.as_uuid()),
        "a Stripe webhook for a customer bound only by `workspace_subscription` resolved \
         to {resolved:?} instead of workspace {workspace:?}. As `outhey_app` the \
         fallback read zero rows, `on_invoice` returned `Applied::Ignored`, and the \
         instance answered Stripe 200 having applied nothing — the invoice, the dunning \
         state and the dispute suspension all silently lost. Event status `{status}`, \
         error {error:?}."
    );
    assert_eq!(
        status, "processed",
        "the event resolved to a workspace but finished `{status}`: {error:?}"
    );
    assert_eq!(
        count_text(
            &owner_pool,
            "select count(*) from invoice_snapshot where stripe_invoice_id = $1",
            &invoice,
        )
        .await,
        1,
        "the event was recorded `processed` but left no `invoice_snapshot` row. A status \
         column is a report; this is the effect."
    );

    cleanup(&owner_pool).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures
// ─────────────────────────────────────────────────────────────────────────────

/// One `webhook.deliver` delivery: the event it carries and the keys the sweep
/// re-queues it under.
struct Delivery {
    job: uuid::Uuid,
    event: uuid::Uuid,
}

impl Delivery {
    fn new() -> Self {
        Self {
            job: uuid::Uuid::now_v7(),
            event: uuid::Uuid::now_v7(),
        }
    }

    /// The key the sweep re-queues under, and the key this test counts.
    ///
    /// Its exact spelling does not matter — the sweep copies whatever the failed
    /// row carried — but it must be unique per (endpoint, event) or the sweep's
    /// own `queued or running` guard would make the two deliveries interfere.
    fn dedupe_key(&self, endpoint: uuid::Uuid) -> String {
        format!("webhook.deliver:{endpoint}:{}", self.event)
    }

    /// A `webhook.deliver` job in `failed` with its attempt budget spent.
    ///
    /// `finished_at` is nearly a whole day old so the row sorts to the front of
    /// the sweep's `order by j.finished_at limit SWEEP_LIMIT`: the suite shares
    /// one database, and a fixture that another binary's rows could push out of
    /// the page would be flaky for a reason unrelated to its subject. It is
    /// still inside the 24-hour window, which the sweep also requires.
    async fn seed_job(&self, pool: &PgPool, workspace: WorkspaceId, endpoint: uuid::Uuid) {
        sqlx::query(
            "insert into job (id, kind, workspace_id, lock_key, dedupe_key, run_at, status, \
                              attempts, max_attempts, payload, created_at, finished_at) \
             values ($1, 'webhook.deliver', $2, $3, $4, now() - interval '23 hours', \
                     'failed', 5, 5, $5, now() - interval '23 hours', \
                     now() - interval '23 hours 30 minutes')",
        )
        .bind(self.job)
        .bind(workspace.as_uuid())
        .bind(format!("webhook:{endpoint}:{}", self.event))
        .bind(self.dedupe_key(endpoint))
        .bind(serde_json::json!({
            "webhook_id": endpoint,
            "event_id": self.event,
            "event_occurred_at": chrono::Utc::now(),
            "event_type": "reply_received",
            "livemode": true,
        }))
        .execute(pool)
        .await
        .expect("the stalled delivery job seeds as the owner");
    }

    /// The row that makes this delivery the operator's to replay, not the
    /// sweep's to retry.
    async fn seed_dead_letter(&self, pool: &PgPool, workspace: WorkspaceId, endpoint: uuid::Uuid) {
        sqlx::query(
            "insert into webhook_dead_letter \
               (id, workspace_id, webhook_id, event_id, event_occurred_at, event_type, \
                attempts, first_failed_at, last_failed_at, last_error, payload) \
             values ($1, $2, $3, $4, now() - interval '1 day', 'reply_received', 8, \
                     now() - interval '1 day', now() - interval '23 hours', \
                     '{\"code\":\"http_500\"}'::jsonb, '{}'::jsonb)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(endpoint)
        .bind(self.event)
        .execute(pool)
        .await
        .expect("the dead-letter row seeds as the owner");
    }
}

async fn seed_endpoint(pool: &PgPool, workspace: WorkspaceId, endpoint: uuid::Uuid) {
    sqlx::query(
        "insert into webhook (id, workspace_id, url, subscribe_all, enabled) \
         values ($1, $2, 'https://subscriber.example.test/hook', true, true)",
    )
    .bind(endpoint)
    .bind(workspace.as_uuid())
    .execute(pool)
    .await
    .expect("the endpoint seeds as the owner");
}

/// One signed `invoice.finalized` through the production entry points.
///
/// Both halves matter and neither is a shortcut: `ingest_webhook` is what
/// verifies the signature and stores the event, and `process_event` is what
/// resolves the customer — the resolution under test. Returns the event id so
/// the caller can read the effect back as the owner.
async fn deliver_invoice_finalized(
    app_ctx: &tp_app::AppCtx,
    secret: &str,
    customer: &str,
    invoice: &str,
) -> String {
    let service = tp_app::services::billing::BillingService::new(app_ctx.clone());
    let event_id = format!("evt_rls{}", uuid::Uuid::now_v7().simple());
    let body = serde_json::json!({
        "id": event_id,
        "type": "invoice.finalized",
        "livemode": false,
        "data": { "object": {
            "id": invoice,
            "customer": customer,
            "status": "open",
            "currency": "usd",
        } },
    })
    .to_string();
    let timestamp = chrono::Utc::now().timestamp();
    let signature = format!(
        "t={timestamp},v1={}",
        tp_app::services::billing::sign_payload(secret.as_bytes(), timestamp, body.as_bytes())
    );

    service
        .ingest_webhook(body.as_bytes(), &signature)
        .await
        .expect("a correctly signed event is accepted");
    service
        .process_event(&event_id)
        .await
        .expect("the stored event is applied");
    event_id
}

/// An estate larger than one page, returning a workspace **past** the page.
///
/// Split out of the test only to keep it under the line limit, but the refusal
/// at the end is the load-bearing part: on a database whose estate is already
/// larger than this seeds, or one another binary is shrinking underneath it, the
/// marker workspace can land inside the first page — and then the test would
/// pass on a walk that never continues past one. That is a refusal, not a skip.
async fn seed_estate_past_the_page(owner_pool: &PgPool, owner_dsn: &str) -> WorkspaceId {
    cleanup(owner_pool).await;
    let owner_ctx = common::ctx_with_database(owner_dsn.to_owned());
    let base = common::register_owner(&owner_ctx, "custbase").await;
    let live_before = live_workspaces(owner_pool).await;
    let needed = (WORKSPACES_PER_SWEEP + OVERSHOOT - live_before).max(0);
    seed_filler(owner_pool, needed, base.user.id).await;
    // Registered after the filler, so its UUIDv7 sorts behind every one of
    // them: the newest end of the estate, which a single page never reaches.
    let owner = common::register_owner(&owner_ctx, "custpast").await;
    let workspace = owner.workspace_id;

    let (rank, live) = rank_of(owner_pool, workspace).await;
    eprintln!(
        "rls_webhook_billing_descent: estate is {live} live workspaces ({needed} seeded \
         here); this workspace is number {rank}; the page is {WORKSPACES_PER_SWEEP}"
    );
    assert!(
        rank > WORKSPACES_PER_SWEEP,
        "this test's workspace is number {rank} of {live}, inside the first page of \
         {WORKSPACES_PER_SWEEP}. The resolution would then be reachable by a single \
         un-continued page and this test would pass on code that only ever looks at \
         one — it is the estate that is too small, not the walk that is right."
    );
    workspace
}

/// The binding an older build left behind: a subscription naming the customer,
/// and deliberately no `stripe_object_map` row.
async fn seed_subscription(pool: &PgPool, workspace: WorkspaceId, customer: &str) {
    sqlx::query(
        "insert into workspace_subscription \
           (workspace_id, plan_key, status, stripe_customer_id, stripe_subscription_id) \
         values ($1, 'self_hosted', 'active', $2, $3)",
    )
    .bind(workspace.as_uuid())
    .bind(customer)
    .bind(format!("sub_{}", uuid::Uuid::now_v7().simple()))
    .execute(pool)
    .await
    .expect("the subscription seeds as the owner");
}

/// Insert `count` live workspaces in one statement.
///
/// Time-ordered ids by construction, which is what makes them sort ahead of the
/// workspace registered afterwards. (`uuidv7()` is PostgreSQL 18; this schema
/// targets 17.)
async fn seed_filler(pool: &PgPool, count: i64, owner: tp_domain::ids::UserId) {
    if count <= 0 {
        return;
    }
    let ids: Vec<uuid::Uuid> = (0..count).map(|_| uuid::Uuid::now_v7()).collect();
    let slugs: Vec<String> = ids.iter().map(|id| format!("{FILLER_SLUG}{id}")).collect();
    let names: Vec<String> = ids.iter().map(|id| format!("custfill {id}")).collect();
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
}

/// Remove this file's filler workspaces, and only this file's.
async fn cleanup(pool: &PgPool) {
    sqlx::query("delete from workspace where slug like $1")
        .bind(format!("{FILLER_SLUG}%"))
        .execute(pool)
        .await
        .expect("the filler workspaces are removable");
}

// ─────────────────────────────────────────────────────────────────────────────
// Reads
// ─────────────────────────────────────────────────────────────────────────────

/// The guard that stops this file passing for the wrong reason.
///
/// A pool that could bypass row-level security would satisfy every assertion
/// above on the broken code too.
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

/// The restricted DSN, or a panic that says why a fallback would be worse.
async fn require_probe_dsn(owner_pool: &PgPool, owner_dsn: &str) -> String {
    match common::restricted_probe_dsn(owner_pool, owner_dsn).await {
        Some(dsn) => dsn,
        // Not a skip. Running these paths as the owner passes on the broken code
        // too, so a hollow green would be worse than a refusal.
        None => panic!(
            "could not create a non-superuser login role, so this file could only run \
             as the database owner — which passes whether or not the defect is fixed. \
             Point OUTHEY_TEST_DATABASE_URL at a role that can CREATE ROLE, or \
             pre-create `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        ),
    }
}

/// How many `queued` jobs carry this dedupe key.
///
/// `queued` and not "any job": the failed row the sweep read still carries the
/// same key, so counting every status would answer 1 before the sweep ever ran.
async fn queued_jobs(pool: &PgPool, dedupe_key: &str) -> i64 {
    sqlx::query_scalar("select count(*) from job where dedupe_key = $1 and status = 'queued'")
        .bind(dedupe_key)
        .fetch_one(pool)
        .await
        .expect("the queue is readable")
}

/// `&'static str` and not `&str`, here and in the two below.
///
/// sqlx 0.9 takes a statically known string precisely so that dynamic SQL has
/// to be opted into with `AssertSqlSafe` and a written audit
/// (design-backend.md §6.3), and every caller passes a literal. Widening these
/// to `&str` does not compile, which is the whole point of the signature.
async fn count(pool: &PgPool, sql: &'static str, bind: uuid::Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("the count runs")
}

async fn count_text(pool: &PgPool, sql: &'static str, bind: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("the count runs")
}

/// Run `sql` under `WorkspaceScope::system_for(workspace)`, written the way
/// `WorkspaceScope::apply` writes it.
async fn count_under_system_for(
    pool: &PgPool,
    workspace: WorkspaceId,
    sql: &'static str,
    bind: uuid::Uuid,
) -> i64 {
    let mut conn = pool.acquire().await.expect("a connection");
    sqlx::query(
        "select set_config('app.workspace_id', $1, false), \
                set_config('app.workspace_group_id', '', false), \
                set_config('app.user_id', '', false), \
                set_config('app.actor_kind', 'system', false)",
    )
    .bind(workspace.as_uuid().to_string())
    .execute(&mut *conn)
    .await
    .expect("the scope applies");

    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(&mut *conn)
        .await
        .expect("the count runs")
}

async fn live_workspaces(pool: &PgPool) -> i64 {
    sqlx::query_scalar("select count(*) from workspace where deleted_at is null")
        .fetch_one(pool)
        .await
        .expect("the estate is countable")
}

/// Where this workspace sits in the order every descent enumerates in.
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
