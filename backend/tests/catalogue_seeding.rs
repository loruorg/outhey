//! A migration that creates a vocabulary and leaves it empty must fail CI, not
//! a customer.
//!
//! # Why this file exists
//!
//! Three catalogue tables have shipped empty on every real instance of this
//! product, each one found by a different accident hours apart, each one
//! breaking a headline feature:
//!
//! | Table | Consequence | How it read |
//! |---|---|---|
//! | `plan_price` | `POST /billing/checkout_sessions` answered `unknown_plan` for every tier — nobody could buy the product | LOUD, once you tried to buy |
//! | `api_scope` | a constraint trigger raised `23514 unknown scope …` for **every** documented scope, so `POST /api_keys` could mint nothing and `GET /api_keys/scopes` returned `[]` | LOUD, `23514` |
//! | `lead_label` | a fresh workspace has none of the nine system labels, so the reply classifier is handed an empty candidate set | SILENT |
//!
//! The common shape is not a typo. It is that **"a table exists" and "a table
//! has its contents" are separate facts, and only the first one had a test.**
//! A catalogue is invisible when empty: the schema is right, the code compiles,
//! clippy is clean, and every unit test passes, because the vocabulary only
//! matters at the moment a customer names one of its members.
//!
//! So this file asserts the second fact, on a database built the way a real
//! instance is built: create it empty, apply every embedded migration, run the
//! boot-time seeders, then count.
//!
//! # Why it builds its own database instead of using the one it was handed
//!
//! `OUTHEY_TEST_DATABASE_URL` points at a long-lived database that a hundred
//! other tests have already written to, and that a human may have poked. A
//! catalogue that is non-empty there proves nothing about the catalogue a
//! customer gets, which is the only question worth asking. `CREATE DATABASE`
//! plus [`tp_db::migrate::run`] — the same runner `outhey migrate` calls —
//! reproduces first boot exactly.
//!
//! # The two lists, and why the second one is asserted *empty*
//!
//! [`SEEDED`] is what must be non-empty. [`KNOWN_UNSEEDED`] is what is known to
//! be empty and why, and it is asserted **still empty** rather than skipped.
//! An allowlist that only ever relaxes an assertion rots: someone seeds the
//! table, the entry stays, and the table silently loses its cover the next time
//! a seed regresses. Asserting the current state in both directions means the
//! day a gap is closed, this test says so and names the line to move.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. A fixture that
// cannot reach its database should abort loudly, and `expect` is how it says
// so.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use secrecy::SecretString;
use sqlx::{Connection as _, PgConnection, Row as _};

/// Every instance-wide catalogue that must carry rows on a database which has
/// been migrated and booted, with the reason each one matters.
///
/// "Instance-wide" is the boundary: these tables have no `workspace_id`, so one
/// seeding is the whole product's seeding. Per-workspace vocabularies
/// (`lead_label`, `pipeline_stage`, `schedule_preset`) are seeded — or, today,
/// are not — at workspace bootstrap, which is a different path with a different
/// test; see [`KNOWN_UNSEEDED`].
const SEEDED: &[(&str, &str)] = &[
    (
        "api_scope",
        "0010's `tp_api_key_scopes_are_known` trigger raises 23514 for any scope not \
         present, so an empty table refuses every documented scope on POST /api_keys",
    ),
    (
        "plan",
        "checkout resolves the tier through this table; empty is `unknown_plan`",
    ),
    (
        "plan_price",
        "checkout resolves the price through this table; empty is `unknown_plan` and \
         nothing on the instance can be bought",
    ),
    (
        "drop_reason",
        "FK target from three slices; a send that cannot name why it was dropped is a \
         foreign-key violation on the hot path",
    ),
    (
        "disposable_domain",
        "the local verification tier's throwaway-provider list, seeded by \
         0202_disposable_domain_shipped_seed.sql. jobs/lead_import.rs:894 and \
         jobs/lead_verify.rs:340 both test membership of this set, and an empty set \
         contains nothing — so empty means every throwaway address imports as a good lead \
         and verification never flags one, silently, for every customer. Moved here from \
         KNOWN_UNSEEDED when 0202 shipped the list",
    ),
    (
        "webhook_event_type",
        "FK target from `webhook_subscription` and from `event` itself, so an empty table \
         is a foreign-key violation on every event the product records, not only on \
         webhook delivery",
    ),
    (
        "usage_metric",
        "the published metering catalogue every usage row is keyed against",
    ),
    (
        "retention_class",
        "retention_policy points at it; empty means no workspace can choose a retention",
    ),
    (
        "readiness_gate",
        "the pre-launch gate set; empty means every campaign is trivially ready",
    ),
    (
        "health_signal",
        "the nine named mailbox health signals; empty means health explains nothing",
    ),
    (
        "dns_record_kind",
        "FK target from domain_record_expectation",
    ),
    (
        "dns_finding_code",
        "FK target from dns_check_finding; empty means a DNS check cannot record what it \
         found",
    ),
    ("dns_resolver", "the resolver pool the DNS checker reads"),
    (
        "blocklist_source",
        "FK target from workspace_blocklist_source; empty means no blocklist is checked",
    ),
    (
        "warmup_filter_recipe",
        "per-provider warmup filter recipes; empty means warmup lands in spam and never \
         escapes",
    ),
    (
        "scheduled_send_transition",
        "the scheduled-send state machine's rule set; empty means no transition is legal",
    ),
    (
        "dkim_rotation_transition",
        "the DKIM rotation ladder's rule set; empty means a key can never rotate",
    ),
    ("protection_rule", "the send-time protection rule set"),
];

/// Catalogues that are empty on a fresh instance, with what breaks and why the
/// gap is still open. Asserted **empty**, so closing one fails this test and
/// says so.
const KNOWN_UNSEEDED: &[(&str, &str)] = &[(
    "metric",
    "FILLED AT RUNTIME, and correctly absent here. `AnalyticsService::publish_registry` \
         is the table's only writer and is called from the head of every analytics rollup \
         tick (jobs/analytics_rollup.rs), so the registry fills within thirty seconds of a \
         worker starting. Both halves of the 0195 lesson are closed: the wiring half by \
         that call, and the grant half by 0200_metric_registry_grants.sql, which grants \
         `insert, update` on `metric` to `outhey_app` so the tick also works on a \
         hardened deployment (one whose DATABASE_URL is a member of `outhey_app` rather \
         than the owner) rather than only on the owner-connected bundled compose. \
         It stays in this list, and must **not** move to SEEDED: this test measures a \
         database that has been migrated and never booted, and no migration seeds these \
         rows. Seeding them from SQL was refused on purpose — `metric.definition_hash` is \
         computed in Rust over the `METRICS` constant, and a hand-written SQL copy would \
         be a second source of truth for the one value that exists to prove there is only \
         one.",
)];

/// A database created for one test and dropped after it.
struct Scratch {
    /// A DSN pointing at the server, but at the database the caller was given —
    /// used to `create` and `drop` the scratch one.
    admin_dsn: String,
    /// The scratch database's name.
    name: String,
    /// A DSN pointing at the scratch database.
    dsn: String,
}

impl Scratch {
    /// Split `postgres://…/dbname?params` into `("postgres://…", "?params")`.
    fn split(base: &str) -> (String, String) {
        let (before_query, query) = match base.split_once('?') {
            Some((before, query)) => (before, format!("?{query}")),
            None => (base, String::new()),
        };
        let (prefix, _dbname) = before_query
            .rsplit_once('/')
            .expect("a Postgres DSN carries a database path");
        (prefix.to_owned(), query)
    }

    /// Create an empty database on the same server.
    async fn create(base: &str) -> Self {
        let (prefix, query) = Self::split(base);
        // A UUIDv7 in simple form: 32 characters, `[0-9a-f]` only. The name is
        // therefore an identifier by construction and cannot carry a quote, a
        // backslash or whitespace — see the AUDIT note on the statement below.
        let name = format!("tp_cat_{}", common::unique_token());
        let dsn = format!("{prefix}/{name}{query}");

        let mut admin = PgConnection::connect(base)
            .await
            .expect("the test database accepts a connection");
        // AUDIT (`AssertSqlSafe`): one interpolated fragment, `name`, and
        // `CREATE DATABASE` admits no bind parameter for its target so there is
        // no non-interpolating form of this statement. `name` is
        // `"tp_cat_" + Uuid::now_v7().simple()`, which is a compile-time
        // literal concatenated with 32 hex characters produced by `uuid`; no
        // caller supplies any part of it and no input reaches it. Widen this
        // note if the name ever becomes a parameter.
        sqlx::query(sqlx::AssertSqlSafe(format!(r#"create database "{name}""#)))
            .execute(&mut admin)
            .await
            .expect("the test role may create a database; this test needs CREATEDB");
        admin.close().await.ok();

        Self {
            admin_dsn: base.to_owned(),
            name,
            dsn,
        }
    }

    /// Drop it. Best effort: a leaked scratch database is untidy, a panic here
    /// would mask the assertion that actually failed.
    async fn drop_now(self) {
        let Ok(mut admin) = PgConnection::connect(&self.admin_dsn).await else {
            return;
        };
        // AUDIT (`AssertSqlSafe`): same single fragment, same provenance, as
        // the `create database` above.
        let name = &self.name;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"drop database if exists "{name}" with (force)"#
        )))
        .execute(&mut admin)
        .await;
        admin.close().await.ok();
    }
}

/// `select count(*)`, on a connection of its own.
async fn count(conn: &mut PgConnection, table: &str) -> i64 {
    // AUDIT (`AssertSqlSafe`): one interpolated fragment, `table`, and a table
    // name cannot be a bind parameter. Every value that reaches it is a
    // `&'static str` literal from `SEEDED` or `KNOWN_UNSEEDED` in this file —
    // there is no runtime input. Widen this note if the list ever becomes
    // data-driven.
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("select count(*) from {table}")))
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|error| panic!("counting {table}: {error}"));
    row.get::<i64, _>(0)
}

/// Build a fresh database, migrate it, run the boot seeders, and hand back a
/// connection to it.
///
/// The seeding half is deliberately the *production* one — `seed_catalogue` is
/// the call `src/cli/run.rs` step 3b makes — so that a boot step deleted from
/// `run.rs` shows up here as an empty catalogue rather than as a green test
/// against a seeder nothing runs.
///
/// **Extend this when a boot seeder is added.** Today `seed_catalogue` is the
/// only one; anything `run.rs` grows must be mirrored here, or the catalogue it
/// fills will read as empty and land in [`KNOWN_UNSEEDED`] for the wrong
/// reason. Calling `run.rs`'s own step directly would be better and is not
/// available: `seed_plan_catalogue` is a private `async fn` in a binary crate.
/// Serialises the migration step across the tests in this binary.
///
/// Each test builds its *own* scratch database, so the table-level work cannot
/// collide — but migration `0001_foundation.sql` opens with `create role` /
/// `alter role` / `grant … to outhey_app`, and roles are **cluster-global**.
/// Two tests migrating two different databases in the same cluster therefore
/// write the same `pg_authid` / `pg_auth_members` tuples at the same time, and
/// PostgreSQL answers the loser with `tuple concurrently updated` — which
/// surfaces here as the migration itself appearing to fail on a *fresh* empty
/// database. Observed exactly once in a full `--include-ignored` run:
///
/// ```text
/// every embedded migration applies to an empty database: Migration(Failed {
///   version: 1, detail: "while executing migration 1: error returned from
///   database: tuple concurrently updated at line 4470" })
/// ```
///
/// The same command passed 4/4 under `--test-threads=1`, which is what
/// identifies it as a harness race rather than a defect in the migration or in
/// the seeding it is testing. Held across the `await` on purpose, so this is a
/// `tokio` mutex rather than a `std` one.
static MIGRATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn migrated_and_booted(scratch: &Scratch) -> PgConnection {
    let report = {
        let _serialised = MIGRATE_LOCK.lock().await;
        tp_db::migrate::run(&SecretString::from(scratch.dsn.clone()), None)
            .await
            .expect("every embedded migration applies to an empty database")
    };
    assert!(
        report.applied_now.len() >= tp_db::migrate::embedded_count(),
        "the scratch database was not fully migrated: applied {} of {}",
        report.applied_now.len(),
        tp_db::migrate::embedded_count()
    );

    // Billing is off in the test configuration and `seed_catalogue` returns
    // `Ok(0)` when it is, which would make `plan_price` legitimately empty and
    // this test a tautology. Turn it on: the question is what a *billed*
    // instance boots with.
    let ctx = common::TestCtx::on(scratch.dsn.clone())
        .with_config(|config| config.billing.enabled = true)
        .build();
    let seeded = tp_app::services::billing::BillingService::new(ctx.clone())
        .seed_catalogue()
        .await
        .expect("the plan catalogue seeds");
    assert!(
        seeded > 0,
        "`seed_catalogue` wrote nothing; `plan` and `plan_price` cannot be non-empty below"
    );
    ctx.pool().close().await;

    PgConnection::connect(&scratch.dsn)
        .await
        .expect("the scratch database accepts a connection")
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_catalogue_is_non_empty_on_a_freshly_migrated_and_booted_database() {
    let scratch = Scratch::create(&common::require_database_url()).await;
    let mut conn = migrated_and_booted(&scratch).await;

    let mut empty: Vec<String> = Vec::new();
    for (table, why) in SEEDED {
        if count(&mut conn, table).await == 0 {
            empty.push(format!("  {table}: {why}"));
        }
    }

    let mut filled: Vec<String> = Vec::new();
    for (table, why) in KNOWN_UNSEEDED {
        if count(&mut conn, table).await > 0 {
            filled.push(format!("  {table}: recorded as unseeded because — {why}"));
        }
    }
    conn.close().await.ok();
    scratch.drop_now().await;

    assert!(
        empty.is_empty(),
        "a fresh instance's catalogue is empty. Each of these is a vocabulary the schema \
         creates and nothing fills, which is invisible until a customer names one of its \
         members:\n{}",
        empty.join("\n")
    );
    assert!(
        filled.is_empty(),
        "these tables are recorded in KNOWN_UNSEEDED but now carry rows. That is good news \
         — move them into SEEDED so the seed is protected from here on:\n{}",
        filled.join("\n")
    );
}

/// The self-extending half.
///
/// `rls_exempt_table` already requires a reviewed row for every table with no
/// tenancy at all, and the reasons written there call a catalogue a catalogue.
/// So the registry itself is an enumeration of this class that nobody has to
/// remember to update: a future instance-wide vocabulary gets a row saying
/// "seeded catalogue", and is covered from that moment.
///
/// This is the assertion that closes the class rather than the three instances
/// of it. [`SEEDED`] above is still worth keeping: it says *why* each table
/// matters, which a `like '%catalogue%'` cannot.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_table_the_rls_registry_calls_a_seeded_catalogue_is_seeded() {
    let scratch = Scratch::create(&common::require_database_url()).await;
    let mut conn = migrated_and_booted(&scratch).await;

    let rows = sqlx::query(
        "select table_name from rls_exempt_table \
          where reason ilike '%catalogue%' or reason ilike '%seeded%' \
          order by table_name",
    )
    .fetch_all(&mut conn)
    .await
    .expect("the exemption registry reads");
    let named: Vec<String> = rows.iter().map(|row| row.get::<String, _>(0)).collect();

    // Positive control. A zero here would make the loop below vacuous, and a
    // vacuous assertion is how this whole class of defect survived: the
    // registry could be renamed, the `ilike` could stop matching, and the test
    // would go green having checked nothing.
    assert!(
        named.len() >= 10,
        "the registry named only {} tables as catalogues, which is too few to be right — \
         the query has stopped matching: {named:?}",
        named.len()
    );

    let known: Vec<&str> = KNOWN_UNSEEDED.iter().map(|(table, _)| *table).collect();
    let mut empty: Vec<String> = Vec::new();
    for table in &named {
        if known.contains(&table.as_str()) {
            continue;
        }
        if count(&mut conn, table).await == 0 {
            empty.push(table.clone());
        }
    }
    conn.close().await.ok();
    scratch.drop_now().await;

    assert!(
        empty.is_empty(),
        "`rls_exempt_table` describes these as seeded catalogues and a freshly migrated, \
         freshly booted instance has none of their rows: {empty:?}. Either seed them, or — \
         if the gap is deliberate — add each to KNOWN_UNSEEDED in this file with what \
         breaks while it is empty."
    );
}

/// The other half of seeding a compiled vocabulary into a table: keeping the
/// two in step.
///
/// A migration `INSERT` is the right shape for `api_scope` — the vocabulary is
/// a `const` slice, so it cannot change without a rebuild and a rebuild can
/// carry a migration — but it does duplicate the catalogue into SQL, and a
/// duplicate can drift. The drift is not cosmetic in either direction:
///
/// * a scope added to `CATALOGUE` and not to a migration is a `23514` from
///   `tp_api_key_scopes_are_known` the first time a customer asks for it;
/// * a row in the table that the binary does not know is a scope
///   `GET /api_keys/scopes` advertises and `scope::lookup` then refuses, which
///   is worse, because it is the product documenting a capability it does not
///   have.
///
/// So this compares the whole row, not just the names.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_api_scope_table_matches_the_compiled_catalogue() {
    use tp_domain::auth::scope::CATALOGUE;

    let scratch = Scratch::create(&common::require_database_url()).await;
    let mut conn = migrated_and_booted(&scratch).await;

    let rows = sqlx::query(
        "select name, resource, action, description, implies, is_dangerous \
           from api_scope order by sort_order, name",
    )
    .fetch_all(&mut conn)
    .await
    .expect("api_scope reads");
    conn.close().await.ok();
    scratch.drop_now().await;

    let in_table: Vec<String> = rows.iter().map(|row| row.get::<String, _>(0)).collect();
    let compiled: Vec<String> = CATALOGUE
        .iter()
        .map(|scope| scope.name.to_owned())
        .collect();
    assert_eq!(
        in_table, compiled,
        "`api_scope` and `tp_domain::auth::scope::CATALOGUE` disagree. The table is what \
         the constraint trigger checks and what GET /api_keys/scopes returns; the `const` \
         is what `scope::lookup` enforces. They must be the same list, in the same order."
    );

    for row in &rows {
        let name = row.get::<String, _>(0);
        let scope = tp_domain::auth::scope::lookup(&name)
            .unwrap_or_else(|| panic!("{name} is in api_scope and not in CATALOGUE"));
        assert_eq!(row.get::<String, _>(1), scope.resource, "{name}: resource");
        assert_eq!(row.get::<String, _>(2), scope.action, "{name}: action");
        assert_eq!(
            row.get::<String, _>(3),
            scope.description,
            "{name}: description — this is the text GET /api_keys/scopes shows an operator \
             deciding what to grant"
        );
        let implies: Vec<String> = scope.implies.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            row.get::<Vec<String>, _>(4),
            implies,
            "{name}: implications — the table's copy is decoration, but a disagreement \
             here means one of the two was edited alone"
        );
        assert_eq!(
            row.get::<bool, _>(5),
            scope.is_dangerous,
            "{name}: is_dangerous — the flag the UI uses to ask twice"
        );
    }
}

#[test]
fn no_table_is_in_both_lists() {
    for (table, _) in SEEDED {
        assert!(
            !KNOWN_UNSEEDED.iter().any(|(other, _)| other == table),
            "{table} is required to be seeded and recorded as unseeded"
        );
    }
}
