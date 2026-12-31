//! Plan limits, exercised through the code paths that write.
//!
//! # What this file used to be, and why that mattered
//!
//! It was named for the property and it called the guards directly. Every
//! assertion was of the form "`Resolved::check_contacts(500, 1)` is `Exceeded`",
//! which is arithmetic on a struct: true whether or not one line of the product
//! consults it. An auditor asking "is entitlement enforced?" found a green suite
//! with exactly the right name and stopped there. A suite like that cannot fail
//! when enforcement is absent, so it was worth nothing, and it stayed worth
//! nothing while `BillingService`'s five guards sat unreachable next to the live
//! ones and an audit concluded from them that no plan limit was enforced at all.
//!
//! So: **every enforcement test below drives a function a request handler or a
//! job handler calls.** Not `enforce::contacts` — `LeadService::create`,
//! `LeadService::confirm_import`, the import apply pass,
//! `MailboxService::connect_imap`, `WorkspaceService::create_invite`,
//! `WorkspaceService::create` and `SendingService::claim`. Each names its
//! production caller in a comment, with a file and a line, and each states what
//! break it catches. Every one has been made to go red by disabling exactly the
//! guard it names, and green again by restoring it.
//!
//! # Two of these are controls, and they earned their place
//!
//! `an_import_with_room_writes_its_leads` and
//! `an_invitation_with_a_seat_free_is_actually_created` assert that the guarded
//! action *succeeds* when it fits. That sounds redundant next to a refusal test
//! and is not: a ceiling test where nothing is ever written passes just as
//! happily when the write itself is broken. Both were broken. The import apply
//! pass handed `import_batch.source_kind` straight to `lead.source_kind`, two
//! closed vocabularies that disagree on `file`, so every CSV import died on
//! `lead_source_kind_chk`; and the `member_invited` event named a
//! `resource_type` the `event` table forbids, so every invitation rolled back
//! with its audit entry. Neither was visible from a refusal.
//!
//! # The one exception, deliberately
//!
//! `every_guard_takes_its_disabled_branch_before_it_queries` calls the guards
//! directly, because the property it pins is about the *absence* of I/O and
//! nothing above them can observe that. It runs them on a transaction that has
//! already been aborted, where any statement at all fails with `25P02`, so `Ok`
//! is proof that no statement was issued. That is the self-host contract:
//! `TP_BILLING_ENABLED=false` costs one boolean per guarded write.
//!
//! # The database
//!
//! Everything past section 1 needs Postgres, and skips **loudly** without it.
//! An entitlement limit is a count over rows; a version of these tests with the
//! counts stubbed would be the same mistake in a new costume.
//!
//!     # --network host, not -p. On this build machine the docker bridge is not
//!     # routable from the host and a published port resets the connection
//!     # mid-handshake ("unexpected response from SSLRequest: 0x00"), which
//!     # reads exactly like "there is no database here" and has cost hours.
//!     docker run -d --name tp-pg --network host -e POSTGRES_PASSWORD=tp \
//!         -e POSTGRES_USER=tp -e POSTGRES_DB=tp -e PGPORT=5460 postgres:17-alpine
//!     # `psql` is not on the host either; go in through the container.
//!     for f in backend/migrations/*.sql; do
//!         docker exec -i tp-pg psql -v ON_ERROR_STOP=1 -p 5460 -U tp -d tp < "$f"
//!     done
//!     OUTHEY_TEST_DATABASE_URL=postgres://tp:tp@127.0.0.1:5460/tp \
//!         cargo test --test entitlement_enforcement -- --test-threads=1

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod common;

use std::fmt::Write as _;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sqlx::{PgPool, Row as _};
use tokio_util::sync::CancellationToken;
use tp_app::entitlement::enforce;
use tp_app::services::billing::{BillingError, BillingService};
use tp_app::services::lead::{LeadError, LeadService};
use tp_app::services::mailbox::{ConnectRequest, MailboxService};
use tp_app::services::workspace::{Tenant, WorkspaceService};
use tp_app::{AppConfig, AppCtx, CtxParts};
use tp_db::WorkspaceScope;
use tp_db::tx::Actor;
use tp_domain::clock::TestClock;
use tp_domain::ids::{MailboxId, UserId, WorkspaceId};
use uuid::Uuid;

// ─────────────────────────────────────────────────────────────────────────────
// 1. The self-host contract — no database needed
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_default_configuration_still_has_billing_off() {
    // Everything below rests on this. If the default flips, the enabled-path
    // tests would be describing the default install rather than the exception.
    let service = BillingService::new(tp_api::test_support::ctx());
    assert!(
        !service.enabled(),
        "TP_BILLING_ENABLED must default to false; a self-hosted install is the \
         default install"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The harness
// ─────────────────────────────────────────────────────────────────────────────

/// The pool every test below runs on.
///
/// Neither a missing DSN nor an unreachable database is a skip here. The tests
/// that call this carry `#[ignore]`, so a plain `cargo test` never reaches
/// them and counts them as ignored; if one is running, the database was asked
/// for, and not getting it is a failure rather than a silent `return`.
async fn pool() -> PgPool {
    let url = common::require_database_url();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("the database named by OUTHEY_TEST_DATABASE_URL accepts a connection")
}

/// Monday 2026-01-05 09:00 UTC. A weekday inside business hours, so the
/// send-window term above the plan term in `claim` never binds first and the
/// plan term is the one under test.
fn now() -> DateTime<Utc> {
    use chrono::TimeZone as _;
    Utc.with_ymd_and_hms(2026, 1, 5, 9, 0, 0)
        .single()
        .unwrap_or(DateTime::UNIX_EPOCH)
}

/// A context on a real pool with **billing on**, which is what makes the
/// ceilings live: every guard's first branch is `if !enabled`.
fn billing_ctx(pool: PgPool) -> AppCtx {
    let mut config = AppConfig::for_tests();
    config.billing.enabled = true;
    AppCtx::build(
        CtxParts::new(pool, config, CancellationToken::new())
            .with_clock(Arc::new(TestClock::at(now()))),
    )
}

/// The ceilings a seeded `entitlement` row carries. `None` is unlimited, which
/// is what the column means.
#[derive(Clone, Copy, Default)]
struct Limits {
    emails: Option<i64>,
    contacts: Option<i64>,
    mailboxes: Option<i32>,
    seats: Option<i32>,
    workspaces: Option<i32>,
}

/// A user, a workspace and the entitlement row a Stripe webhook would have
/// written for it.
///
/// Written with SQL rather than through the registration flow on purpose: the
/// fixture is not what is under test, and a fixture that went through six
/// services would fail for six reasons that are not this one.
struct Fixture {
    ctx: AppCtx,
    pool: PgPool,
    workspace: WorkspaceId,
    user: UserId,
}

impl Fixture {
    async fn new(pool: &PgPool, limits: Limits) -> Self {
        let workspace = WorkspaceId::new();
        let user = UserId::new();
        let suffix = workspace.as_uuid().simple().to_string();

        // `entitlement.plan_key` is an FK onto `plan`, whose catalogue is
        // seeded at boot from deploy/plans.toml rather than by a migration.
        sqlx::query(
            "insert into plan (key, name, rank) values ('free', 'Free', 1) \
             on conflict (key) do nothing",
        )
        .execute(pool)
        .await
        .expect("the plan catalogue accepts a free tier");

        sqlx::query("insert into app_user (id, email, name) values ($1, $2, 'Fixture')")
            .bind(user.as_uuid())
            .bind(format!("owner-{suffix}@example.test"))
            .execute(pool)
            .await
            .expect("a user");

        sqlx::query(
            "insert into workspace (id, name, slug, timezone, owner_user_id) \
             values ($1, 'Fixture', $2, 'UTC', $3)",
        )
        .bind(workspace.as_uuid())
        // The whole uuid, not a prefix. `WorkspaceId::new` is a v7, whose first
        // twelve hex digits are the *millisecond timestamp*: `&suffix[..12]`
        // made the slug a clock reading, and two fixtures built in the same
        // millisecond — which is what `cargo test`'s default parallelism does —
        // collided on `workspace_slug_key`. Five of the eleven tests in this
        // file failed that way against a real database on 2026-08-09. 34
        // characters is inside the 60 the `slug` CHECK in 0004 permits.
        .bind(format!("w-{suffix}"))
        .bind(user.as_uuid())
        .execute(pool)
        .await
        .expect("a workspace");

        sqlx::query(
            "insert into member (id, workspace_id, user_id, role, status) \
             values ($1, $2, $3, 'owner', 'active')",
        )
        .bind(Uuid::new_v4())
        .bind(workspace.as_uuid())
        .bind(user.as_uuid())
        .execute(pool)
        .await
        .expect("an owner membership");

        seed_entitlement(pool, workspace, limits).await;

        Self {
            ctx: billing_ctx(pool.clone()),
            pool: pool.clone(),
            workspace,
            user,
        }
    }

    fn scope(&self) -> WorkspaceScope {
        WorkspaceScope::authorized(self.workspace, Actor::User(self.user))
    }

    fn tenant(&self) -> Tenant {
        Tenant {
            workspace_id: self.workspace,
            role: tp_domain::auth::role::Role::Owner,
            scope: self.scope(),
            preferences: tp_db::repo::workspace::SecurityPreferences::default(),
        }
    }

    /// A session principal for the fixture's owner — what
    /// `tp_api::middleware::auth` hands a handler after it has resolved a
    /// cookie.
    fn principal(&self) -> tp_app::services::identity::Principal {
        tp_app::services::identity::Principal::Session(Box::new(
            tp_app::services::identity::SessionPrincipal {
                session_id: tp_domain::ids::SessionId::new(),
                user_id: self.user,
                user_name: "Fixture".to_owned(),
                user_email: "owner@example.test".to_owned(),
                is_instance_admin: false,
                active_workspace_id: Some(self.workspace),
                mfa_satisfied_at: Some(now()),
                elevated_until: None,
            },
        ))
    }

    async fn live_leads(&self) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "select count(*) from lead where workspace_id = $1 and deleted_at is null",
        )
        .bind(self.workspace.as_uuid())
        .fetch_one(&self.pool)
        .await
        .expect("a count")
    }
}

async fn seed_entitlement(pool: &PgPool, workspace: WorkspaceId, limits: Limits) {
    sqlx::query(
        "insert into entitlement (workspace_id, plan_key, status, emails_limit, contacts_limit, \
                                  workspaces_limit, mailboxes_limit, seats_limit, hard_stop, \
                                  source, resolved_at) \
         values ($1, 'free', 'active', $2, $3, $4, $5, $6, true, 'stripe', now()) \
         on conflict (workspace_id) do update set \
             emails_limit = excluded.emails_limit, \
             contacts_limit = excluded.contacts_limit, \
             workspaces_limit = excluded.workspaces_limit, \
             mailboxes_limit = excluded.mailboxes_limit, \
             seats_limit = excluded.seats_limit",
    )
    .bind(workspace.as_uuid())
    .bind(limits.emails)
    .bind(limits.contacts)
    .bind(limits.workspaces)
    .bind(limits.mailboxes)
    .bind(limits.seats)
    .execute(pool)
    .await
    .expect("an entitlement row");
}

fn lead_input(email: &str) -> tp_db::repo::lead::LeadInput {
    tp_db::repo::lead::LeadInput {
        email: Some(tp_db::repo::lead::normalize_email(email).expect("the fixture address parses")),
        source_kind: "manual".to_owned(),
        ..tp_db::repo::lead::LeadInput::default()
    }
}

/// The refusal every guard produces, unwrapped so an assertion can name the
/// numbers rather than match a string.
fn quota(error: &BillingError) -> (String, u64, u64) {
    match error {
        BillingError::QuotaExceeded {
            metric,
            current,
            limit,
        } => (metric.as_str().to_owned(), *current, *limit),
        other => panic!("expected a quota refusal, got {other}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Billing off costs one boolean — proven, not asserted
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_guard_takes_its_disabled_branch_before_it_queries() {
    let pool = pool().await;
    let mut tx = pool.begin().await.expect("a transaction");

    // Poison it. After a failed statement PostgreSQL refuses every further
    // statement in the transaction with 25P02 until rollback, so from here on
    // "did not error" and "did not query" are the same sentence.
    let poisoned = sqlx::query("select 1 / 0").execute(&mut *tx).await;
    assert!(poisoned.is_err(), "the poison statement must fail");
    assert!(
        sqlx::query("select 1").execute(&mut *tx).await.is_err(),
        "the transaction must now refuse every statement, or this proves nothing"
    );

    let workspace = WorkspaceId::new();
    let huge = u64::MAX - 1;

    // Each of these is `enabled = false`: the self-hosted call. A guard that
    // read the entitlement row — or logged the workspace's plan, or counted
    // anything "just for the metric" — would come back `Err(25P02)`.
    enforce::resolve(&mut tx, false, workspace, now())
        .await
        .expect("resolution must not query with billing off");
    enforce::sends(&mut tx, false, workspace, now(), huge)
        .await
        .expect("sending must not query with billing off");
    enforce::contacts(&mut tx, false, workspace, now(), huge, huge)
        .await
        .expect("contacts must not query with billing off");
    enforce::mailboxes(&mut tx, false, workspace, now(), huge, huge)
        .await
        .expect("mailboxes must not query with billing off");
    enforce::members(&mut tx, false, workspace, now(), huge, huge)
        .await
        .expect("members must not query with billing off");
    enforce::workspaces(&mut tx, false, workspace, now(), huge, huge)
        .await
        .expect("workspaces must not query with billing off");

    tx.rollback().await.expect("rolls back");
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Contacts — the single-lead write
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn creating_a_lead_past_the_contact_ceiling_is_refused_and_stores_nothing() {
    // Production caller: `POST /v1/leads` —
    // crates/tp-api/src/v1/leads.rs:559 calls `LeadService::create`, whose
    // ceiling check is crates/tp-app/src/services/lead.rs:290.
    //
    // Catches: deleting that check, moving it after the insert, or making it
    // conditional on something other than `billing.enabled()`. Without it the
    // second create succeeds and `live_leads()` is 2.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            contacts: Some(1),
            ..Limits::default()
        },
    )
    .await;
    let leads = LeadService::new(fixture.ctx.clone());
    let scope = fixture.scope();

    leads
        .create(
            &scope,
            fixture.workspace,
            &lead_input("first@example.test"),
            &[],
            None,
        )
        .await
        .expect("the first contact fits in a one-contact plan");

    let refused = leads
        .create(
            &scope,
            fixture.workspace,
            &lead_input("second@example.test"),
            &[],
            None,
        )
        .await;

    let Err(LeadError::Entitlement(error)) = refused else {
        panic!("the second contact must be refused as a quota, got {refused:?}");
    };
    let (metric, current, limit) = quota(&error);
    assert_eq!(metric, "contacts_stored");
    assert_eq!((current, limit), (1, 1));

    assert_eq!(
        fixture.live_leads().await,
        1,
        "a refused create must leave no row behind: the ceiling is read on the \
         connection that does the insert precisely so the two cannot disagree"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Contacts — the import, which is the path that moves the number
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn confirming_an_import_that_does_not_fit_is_refused_before_anything_is_written() {
    // Production caller: `POST /v1/leads/imports/{id}/confirm` —
    // crates/tp-api/src/v1/leads.rs:1322 calls `LeadService::confirm_import`,
    // whose pre-check is crates/tp-app/src/services/lead.rs:812.
    //
    // Catches: removing the pre-check. Without it the operator is told the
    // import succeeded and finds out afterwards that most of it was dropped.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            contacts: Some(2),
            ..Limits::default()
        },
    )
    .await;
    let leads = LeadService::new(fixture.ctx.clone());
    let scope = fixture.scope();

    let batch = start_import(&leads, &fixture, 5).await;
    let refused = leads.confirm_import(&scope, fixture.workspace, batch).await;

    let Err(LeadError::Entitlement(error)) = refused else {
        panic!("confirming five rows into a two-contact plan must be refused, got {refused:?}");
    };
    let (metric, _, limit) = quota(&error);
    assert_eq!(metric, "contacts_stored");
    assert_eq!(limit, 2);
    assert_eq!(
        fixture.live_leads().await,
        0,
        "a refused confirmation must not apply any part of the file"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_apply_pass_stops_at_the_ceiling_even_when_the_projection_said_it_would_fit() {
    // Production caller: `LeadService::confirm_import` runs
    // `jobs::lead_import::run_phase(.., Apply)` inline
    // (crates/tp-app/src/services/lead.rs:826), and the `lead_import` job
    // handler runs the same function
    // (crates/tp-app/src/jobs/lead_import.rs:1494). `apply_chunk` is where the
    // rows are actually written.
    //
    // The scenario is the one the pre-check cannot cover, and it is not
    // hypothetical: the balance sheet is computed by the reconcile pass and
    // read again at confirm time, but the workspace keeps running in between.
    // Here the file is reconciled while the workspace is empty and applied
    // after it has filled up — the same shape as two batches confirmed a second
    // apart, without the flakiness of racing two tasks.
    //
    // The ceiling is set one above what the workspace already holds, so the
    // apply pass must write exactly one row and drop exactly two. A test where
    // *everything* is dropped would pass with `repo::lead::insert` broken — and
    // it was: see `an_import_with_room_writes_its_leads` below.
    //
    // Catches: deleting the ceiling from `apply_chunk`. Without it all three
    // rows are written and the workspace ends at 6 of 4.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            contacts: Some(4),
            ..Limits::default()
        },
    )
    .await;
    let leads = LeadService::new(fixture.ctx.clone());
    let scope = fixture.scope();

    // Reconciled against an empty workspace: three rows, all projected to
    // create, all of which fit.
    let batch = start_import(&leads, &fixture, 3).await;
    assert_eq!(
        projected_creates(&pool, batch).await,
        3,
        "the balance sheet the operator would be looking at"
    );

    // The workspace fills up before the apply runs.
    for index in 0..3 {
        leads
            .create(
                &scope,
                fixture.workspace,
                &lead_input(&format!("filler{index}@example.test")),
                &[],
                None,
            )
            .await
            .expect("three contacts fit in a four-contact plan");
    }
    assert_eq!(fixture.live_leads().await, 3);

    tp_app::jobs::lead_import::run_phase(
        &fixture.ctx,
        fixture.workspace,
        batch,
        tp_app::jobs::lead_import::ImportPhase::Apply,
    )
    .await
    .expect("the apply pass completes rather than wedging the batch");

    assert_eq!(
        fixture.live_leads().await,
        4,
        "the apply pass must fill the last slot and stop: anything above 4 is a \
         write past the plan's contact ceiling, anything below it means the \
         apply pass wrote nothing at all"
    );

    // And the operator can see exactly which rows did not land, with a reason
    // that is in the closed catalogue rather than free text.
    let dropped: i64 = sqlx::query_scalar(
        "select count(*) from import_row where import_batch_id = $1 and reason_code = 'PLAN_LIMIT'",
    )
    .bind(batch.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("a count");
    assert_eq!(
        dropped, 2,
        "every row the ceiling refused must be a named drop, not a silent loss"
    );

    // The batch still balances, which is what lets it reach `applied` at all.
    let state: String = sqlx::query_scalar("select state from import_batch where id = $1")
        .bind(batch.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("the batch");
    assert_eq!(
        state, "applied",
        "dropping rows must finish the batch, not strand it in `applying`"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_import_with_room_writes_its_leads() {
    // The control for the test above, and a regression test in its own right.
    //
    // A ceiling test where every row is refused passes just as happily when the
    // *write* is broken, and the write was broken: `plan_rows` was handed
    // `import_batch.source_kind` and passed it into `lead.source_kind`, two
    // closed vocabularies that agree on six values and disagree on three. A CSV
    // upload is stamped `file` (crates/tp-api/src/v1/leads.rs:1072), `lead`
    // permits `csv_import` and not `file`, and the apply pass died on
    // `lead_source_kind_chk` at the first row — leaving the batch in `applying`
    // with nothing created. Every CSV import on the product's main import path.
    //
    // Catches: reintroducing the pass-through, or adding a batch source kind
    // with no mapping. Without the mapping this fails with
    // `Retryable { code: "import_apply", message: "check constraint
    // lead_source_kind_chk refused the write" }`.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            contacts: Some(10),
            ..Limits::default()
        },
    )
    .await;
    let leads = LeadService::new(fixture.ctx.clone());

    let batch = start_import(&leads, &fixture, 3).await;
    leads
        .confirm_import(&fixture.scope(), fixture.workspace, batch)
        .await
        .expect("three rows into a ten-contact plan");

    assert_eq!(
        fixture.live_leads().await,
        3,
        "a confirmed import that fits must actually write its leads"
    );
    let kinds: Vec<String> =
        sqlx::query_scalar("select distinct source_kind from lead where workspace_id = $1")
            .bind(fixture.workspace.as_uuid())
            .fetch_all(&pool)
            .await
            .expect("the stored provenance");
    assert_eq!(
        kinds,
        vec!["csv_import".to_owned()],
        "a file import must record `csv_import`, the word `lead.source_kind` \
         permits, not `file`, the word `import_batch.source_kind` uses"
    );
}

/// Stage `rows` fresh addresses and leave the batch on a reconciled balance
/// sheet, exactly as `POST /v1/leads/imports` does.
async fn start_import(
    leads: &LeadService,
    fixture: &Fixture,
    rows: usize,
) -> tp_domain::ids::ImportBatchId {
    let tag = Uuid::new_v4().simple().to_string();
    let mut csv = String::from("email\n");
    for index in 0..rows {
        let _ = writeln!(csv, "row{index}-{tag}@example.test");
    }
    let batch = leads
        .start_import(
            &fixture.scope(),
            fixture.workspace,
            &csv,
            &tp_db::repo::import_batch::NewBatch {
                source_kind: "file".to_owned(),
                file_name: Some("fixture.csv".to_owned()),
                created_by_user_id: Some(fixture.user),
                ..tp_db::repo::import_batch::NewBatch::default()
            },
            None,
        )
        .await
        .expect("staging and reconciling a small file");
    batch.id
}

async fn projected_creates(pool: &PgPool, batch: tp_domain::ids::ImportBatchId) -> i64 {
    sqlx::query("select rows_created from import_batch where id = $1")
        .bind(batch.as_uuid())
        .fetch_one(pool)
        .await
        .expect("the batch")
        .get::<i64, _>("rows_created")
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. Mailboxes
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn connecting_a_mailbox_past_the_plan_ceiling_is_refused() {
    // Production caller: `POST /v1/mailboxes/imap` —
    // crates/tp-api/src/v1/mailboxes.rs:1782 calls
    // `MailboxService::connect_imap`, whose ceiling check is
    // crates/tp-app/src/services/mailbox.rs:1376.
    //
    // Catches: deleting that check. Without it the second connect succeeds and
    // the estate holds two mailboxes on a one-mailbox plan.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            mailboxes: Some(1),
            ..Limits::default()
        },
    )
    .await;
    let mailboxes = MailboxService::new(fixture.ctx.clone());
    let scope = fixture.scope();

    mailboxes
        .connect_imap(&scope, fixture.workspace, &connect("first"), None)
        .await
        .expect("the first mailbox fits in a one-mailbox plan");

    let refused = mailboxes
        .connect_imap(&scope, fixture.workspace, &connect("second"), None)
        .await
        .expect_err("the second mailbox must be refused");
    let rendered = format!("{refused:?}");
    assert!(
        rendered.contains("quota_exceeded") && rendered.contains("mailboxes_connected"),
        "the refusal must name the ceiling rather than say `upgrade`: {rendered}"
    );

    let connected: i64 = sqlx::query_scalar("select count(*) from mailbox where workspace_id = $1")
        .bind(fixture.workspace.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("a count");
    assert_eq!(connected, 1, "a refused connect must leave no mailbox row");
}

fn connect(local: &str) -> ConnectRequest {
    ConnectRequest {
        email: format!("{local}-{}@example.test", Uuid::new_v4().simple()),
        domain_id: None,
        sender_first_name: Some("Fix".to_owned()),
        sender_last_name: Some("Ture".to_owned()),
        imap_host: "imap.example.test".to_owned(),
        imap_port: 993,
        imap_security: "tls".to_owned(),
        imap_username: None,
        imap_password: "correct horse battery staple".to_owned(),
        smtp_host: "smtp.example.test".to_owned(),
        smtp_port: 587,
        smtp_security: "starttls".to_owned(),
        smtp_username: None,
        smtp_password: "correct horse battery staple".to_owned(),
        allow_insecure: false,
        daily_campaign_limit: Some(50),
        tags: Vec::new(),
        discovery_method: None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Seats
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn inviting_a_member_past_the_seat_ceiling_is_refused() {
    // Production caller: `POST /v1/members/invites` —
    // crates/tp-api/src/v1/members.rs:410 calls
    // `WorkspaceService::create_invite`, whose ceiling check is
    // crates/tp-app/src/services/workspace.rs:935.
    //
    // The seat is charged to the *invitation*, not the acceptance, and pending
    // invitations count against it — five open invitations on a one-seat plan
    // is five people about to be turned away at the door. The workspace here
    // already holds its one owner, so the first invitation is the one over the
    // line.
    //
    // Catches: deleting that check, or counting members without counting
    // pending invitations. Without it the invitation is minted and the invitee
    // is refused on arrival instead.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            seats: Some(1),
            ..Limits::default()
        },
    )
    .await;
    let workspaces = WorkspaceService::new(fixture.ctx.clone());

    let refused = workspaces
        .create_invite(
            &fixture.tenant(),
            &fixture.principal(),
            "newcomer@example.test",
            tp_domain::auth::Role::Editor,
            None,
            None,
            &tp_app::services::audit::RequestMeta::default(),
        )
        .await
        .expect_err("a one-seat plan holding one owner must refuse an invitation");
    let rendered = format!("{refused:?}");
    assert!(
        rendered.contains("quota_exceeded") && rendered.contains("seats_active"),
        "the refusal must name the ceiling: {rendered}"
    );

    let invites: i64 = sqlx::query_scalar("select count(*) from invite where workspace_id = $1")
        .bind(fixture.workspace.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("a count");
    assert_eq!(
        invites, 0,
        "a refused invitation must not leave a row: the count and the insert run \
         in the same transaction precisely so two admins cannot both take the \
         last seat"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_invitation_with_a_seat_free_is_actually_created() {
    // The control for the test above, and a regression test in its own right.
    //
    // A ceiling test that only ever asserts a refusal passes just as happily
    // when the success path is broken, and it was: the `member_invited`
    // emission named `resource_type: "invite"`, a value `event.resource_type`'s
    // closed vocabulary does not hold, so the CHECK refused it and took the
    // invitation and its audit entry down with it — one transaction, all three
    // writes. On the default self-hosted install billing is off, so there is
    // not even a seat guard upstream to refuse the call first: nobody could
    // invite anybody, on any instance.
    //
    // Catches: any emission from this path naming a resource type the `event`
    // table forbids. Without the fix this fails with
    // `Db(Check { constraint: "event_resource_type_check" })`.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            seats: Some(5),
            ..Limits::default()
        },
    )
    .await;
    let workspaces = WorkspaceService::new(fixture.ctx.clone());

    let (invite, _token) = workspaces
        .create_invite(
            &fixture.tenant(),
            &fixture.principal(),
            "newcomer@example.test",
            tp_domain::auth::Role::Editor,
            None,
            None,
            &tp_app::services::audit::RequestMeta::default(),
        )
        .await
        .expect("a five-seat plan holding one owner has room for an invitation");

    let stored: i64 = sqlx::query_scalar("select count(*) from invite where id = $1")
        .bind(invite.id.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("a count");
    assert_eq!(stored, 1, "the invitation must survive its own transaction");

    let emitted: i64 = sqlx::query_scalar(
        "select count(*) from event where workspace_id = $1 and type = 'member_invited' \
           and resource_type = 'member'",
    )
    .bind(fixture.workspace.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("a count");
    assert_eq!(
        emitted, 1,
        "the invitation and its event commit together; one without the other is \
         a webhook subscriber that never hears about a new member"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. Sub-workspaces
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn creating_a_workspace_past_the_ceiling_is_refused() {
    // Production caller: `POST /v1/workspaces` —
    // crates/tp-api/src/v1/workspaces.rs:184 calls `WorkspaceService::create`,
    // which calls `guard_new_workspace` at
    // crates/tp-app/src/services/workspace.rs:497; the ceiling check is at :461.
    //
    // Catches: deleting the `guard_new_workspace` call or the `enforce` line
    // inside it. Without either, a one-workspace plan mints a second workspace
    // and the subscription pays for one of them.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            workspaces: Some(1),
            ..Limits::default()
        },
    )
    .await;
    let workspaces = WorkspaceService::new(fixture.ctx.clone());

    let refused = workspaces
        .create(
            fixture.user,
            "Fixture",
            "A second workspace",
            Some("UTC"),
            &tp_app::services::audit::RequestMeta::default(),
        )
        .await
        .expect_err("a one-workspace plan must refuse the second");
    let rendered = format!("{refused:?}");
    assert!(
        rendered.contains("quota_exceeded") && rendered.contains("workspaces_active"),
        "the refusal must name the ceiling: {rendered}"
    );

    let owned: i64 = sqlx::query_scalar(
        "select count(*) from workspace where owner_user_id = $1 and deleted_at is null",
    )
    .bind(fixture.user.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("a count");
    assert_eq!(owned, 1, "a refused create must not leave a workspace row");
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. Sends — the period allowance, spent inside the claim
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_send_is_deferred_rather_than_claimed_once_the_period_allowance_is_spent() {
    // Production caller: the `send.email` job —
    // crates/tp-app/src/jobs/send_email.rs:325 calls `SendingService::claim`,
    // whose plan term is crates/tp-app/src/services/sending.rs:1561.
    //
    // The check sits with the other limit *reads*, above the mailbox
    // reservation, which is the whole reason a refusal costs nothing: the
    // ceiling is evaluated before `reserve_mailbox_day` spends a slot, so a
    // send refused for quota has not consumed the mailbox's day. This asserts
    // both halves — the row is deferred, and the mailbox counter is untouched.
    //
    // Catches: deleting the `enforce::sends` term, or moving it below the
    // reservation. Without the term the send is claimed and the workspace sends
    // past its plan; below the reservation, the mailbox loses a slot to a
    // message that never goes.
    let pool = pool().await;
    let fixture = Fixture::new(
        &pool,
        Limits {
            emails: Some(1),
            ..Limits::default()
        },
    )
    .await;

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
    .bind(fixture.workspace.as_uuid())
    .bind(format!("send-{}@example.test", Uuid::new_v4().simple()))
    .execute(&pool)
    .await
    .expect("a mailbox");

    // The period allowance is already spent. `usage_period` is the single
    // indexed row enforcement reads — it is what `BillingService::record`
    // maintains from `mark_sent`.
    let (period_start, period_end) = calendar_month(now());
    sqlx::query(
        "insert into usage_period (workspace_id, metric, period_start, period_end, total) \
         values ($1, 'emails_sent', $2, $3, 1) \
         on conflict (workspace_id, metric, period_start) do update set total = excluded.total",
    )
    .bind(fixture.workspace.as_uuid())
    .bind(period_start)
    .bind(period_end)
    .execute(&pool)
    .await
    .expect("a spent period");

    let send = tp_domain::ids::ScheduledSendId::new();
    sqlx::query(
        "insert into scheduled_send (id, workspace_id, kind, mailbox_id, scheduled_for, status) \
         values ($1, $2, 'manual', $3, $4, 'planned')",
    )
    .bind(send.as_uuid())
    .bind(fixture.workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(now())
    .execute(&pool)
    .await
    .expect("a planned send");

    let sending = tp_app::services::sending::SendingService::new(fixture.ctx.clone());
    let decision = sending
        .claim(
            &fixture.tenant(),
            &tp_app::services::sending::ClaimRequest {
                send_id: send,
                campaign_id: tp_domain::ids::CampaignId::new(),
                mailbox_id: mailbox,
                worker_id: Uuid::new_v4(),
                lease: Duration::minutes(5),
                mailbox_daily_limit: 50,
                campaign_daily_limit: None,
                mailbox_min_gap_seconds: 0,
                limit_reset_tz: "UTC".to_owned(),
                schedule: always_open(),
            },
        )
        .await
        .expect("the claim runs");

    let rendered = format!("{decision:?}");
    assert!(
        rendered.contains("Deferred"),
        "a workspace that has spent its period allowance must not claim another \
         send; got {rendered}"
    );
    assert!(
        rendered.contains("plan_quota"),
        "the binding term must name the plan rather than a mailbox limit: {rendered}"
    );

    let spent: i64 = sqlx::query_scalar(
        "select coalesce(sum(campaign_sent), 0)::bigint from mailbox_daily where mailbox_id = $1",
    )
    .bind(mailbox.as_uuid())
    .fetch_one(&pool)
    .await
    .expect("a count");
    assert_eq!(
        spent, 0,
        "a quota refusal must be decided above the mailbox reservation, so no \
         daily slot is spent on a message that never leaves"
    );
}

/// Weekday business hours in UTC, open at [`now`], so the send-window term
/// above the plan term in `claim` is satisfied and the plan term is the one
/// that binds.
fn always_open() -> tp_app::services::campaign::Schedule {
    use chrono::NaiveTime;
    use tp_app::services::campaign::{Schedule, SendWindow, parse_tz};
    let tz = parse_tz("UTC").expect("UTC is a zone");
    let window = SendWindow::weekdays(
        tz,
        NaiveTime::from_hms_opt(0, 0, 0).unwrap_or_default(),
        NaiveTime::from_hms_opt(23, 59, 0).unwrap_or_default(),
    );
    Schedule::new(vec![window], std::collections::BTreeSet::new())
}

fn calendar_month(at: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    use chrono::{Datelike as _, TimeZone as _};
    let start = Utc
        .with_ymd_and_hms(at.year(), at.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(at);
    let (year, month) = if at.month() == 12 {
        (at.year() + 1, 1)
    } else {
        (at.year(), at.month() + 1)
    };
    let end = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .unwrap_or(at);
    (start, end)
}
