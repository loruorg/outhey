//! The tenancy floor: every workspace-scoped table enables **and forces**
//! row-level security.
//!
//! # Why this file exists
//!
//! The posture is currently perfect — 309 base relations in `public` carry a
//! `workspace_id`, and every one of them has both `relrowsecurity` and
//! `relforcerowsecurity` set — and until now nothing asserted it. It is held up
//! by discipline and by two schema helpers (`tp_apply_tenant_rls` and
//! `tp_harden_all_partitions` in `0001_foundation.sql`) that a migration has to
//! remember to call. A table added with a plain `create table` and no call, or
//! an `alter table … no force row level security` in a later migration, would
//! be silently correct-looking: the column is there, the policy may even be
//! there, and every tenant's rows are readable by the owning role anyway.
//!
//! `relforcerowsecurity` is the half that gets forgotten, because forgetting it
//! changes nothing that any test notices. Without it the table **owner** — which
//! is who migrations, maintenance scripts and, on a default deployment, the
//! application itself connect as — bypasses every policy on the table. The
//! policy still exists, still reads correctly in `\d`, and never runs.
//!
//! # The exemption list is the one that already exists
//!
//! `rls_exempt_table` is a real table, created in `0001_foundation.sql`, and
//! every entry already carries a written `reason`. Its own comment states the
//! contract — *"Every public table with no `workspace_id` column must appear
//! here"* — and used to claim "the CI check in §1.8" enforces it. **That check
//! never existed**: `.github/workflows/backend.yml` has an "RLS coverage" step,
//! but it looks for workspace-scoped tables with no *policy*, which is a
//! different question from the exemption registry's contract.
//! [`every_relation_without_a_workspace_id_is_registered_as_exempt`] below is
//! the enforcement, and `0207_register_tool_created_tables.sql` rewrote the
//! table's comment to point at it instead of at a check nobody ever wrote.
//!
//! Outside the migrations that set them, `relrowsecurity` and
//! `relforcerowsecurity` appear in exactly three files — this one,
//! `tests/rls_system_scope.rs`, and `tests/billing_metering.rs` — and nowhere
//! in `.github/`, `src/` or `crates/` (re-measured 2026-08-11:
//! `grep -rl relrowsecurity --include=*.rs --include=*.yml . | grep -v target`).
//! Before this file it was `billing_metering.rs` alone, which hard-codes
//! thirteen billing table names — count them at its `for table in [` — and says
//! nothing about the other 296 of the measured 309.
//! So this file drives its exemptions from that table rather than from a second
//! hand-maintained list in Rust that could disagree with it, and asserts the
//! registry's own contract in both directions as well.
//!
//! # What this gate does NOT do — read this before trusting it
//!
//! **A forced policy on a table the connecting role bypasses is still inert.**
//! Task #69 records that the shipped deployment connects as a superuser, and a
//! superuser (or any role with `rolbypassrls`) skips row-level security no
//! matter how thoroughly these flags are set. Everything asserted here is a
//! necessary condition and none of it is sufficient. This gate keeps the schema
//! half of tenancy from rotting; it does not close the hole, and it must not be
//! read as evidence that tenant isolation is enforced at runtime. Until #69
//! lands, the honest summary is "the schema is ready for RLS to matter".
//!
//! # The bound on completeness, which is not the one people assume
//!
//! Task #78 named the structural weakness in its sibling gate: the cross-tenant
//! SQL survey can only audit statements somebody annotated, so it is complete
//! over a set a human maintains. It is worth being precise about which half of
//! *this* gate has that shape, because the two halves differ:
//!
//! * **The table list is not hand-maintained.** Every query here starts from
//!   `pg_class` at test time. Add a table and the gate sees it on the next run
//!   whether or not anyone told it to, which is why there is no list of
//!   relation names in this file to drift.
//! * **The reasons are.** `rls_exempt_table.reason` is prose, and nothing
//!   checks that a reason is *true* — only that a row exists. A wrong reason
//!   passes.
//! * **The `workspace` exception is.** One relation is filtered by name in
//!   [`every_relation_without_a_workspace_id_is_registered_as_exempt`]. That is
//!   deliberate — a second exception has to be argued for in a diff — but it is
//!   a hand-maintained set of one.
//! * **The set of relation *kinds* is.** Every query below says
//!   `relkind in ('r', 'p')`, so a materialized view — which stores its own rows
//!   and to which row-level security does not apply at all — is invisible to the
//!   posture gate and to the registry alike. That is a hand-maintained decision
//!   about what counts as a table, and it is the same shape of blind spot as the
//!   two above. [`no_relation_in_public_is_of_a_kind_neither_gate_classifies`]
//!   converts it from silent to loud: there are no views, materialized views or
//!   foreign tables in `public` today (measured, and no migration contains
//!   `create view` in any spelling), and the first one to appear fails that test
//!   rather than quietly passing both gates.
//!
//! And then the bound that actually bit, which no amount of deriving from
//! `pg_class` fixes:
//!
//! > **A gate over `pg_class` is complete over the database it is pointed at,
//! > and no further.** A table that some *tool* creates on a real instance, and
//! > that a differently-built test database never gets, is invisible here — not
//! > because the query is wrong but because the table is not there to be found.
//!
//! That is the whole of task #80. `_sqlx_migrations` is created by sqlx's
//! `ensure_migrations_table`, called from `tp_db::migrate::run` before the first
//! `.sql` file is applied. It is a real table in `public`, it has no
//! `workspace_id`, it has no RLS, and until `0207_register_tool_created_tables`
//! no migration so much as mentioned it —
//! `grep -l _sqlx_migrations migrations/*.sql` matched none of the 102 files
//! then, and matches only 0207 now, which is the file that registers it. It was
//! registered nowhere. Every database CI and production have ever built has
//! it, so this gate failed on all of them; every database built by piping
//! `migrations/*.sql` through `psql` does not, so the gate passed for whoever
//! built one that way. Two containers, the same 102 pre-0207 migrations,
//! measured 2026-08-11: psql-built has 0 such tables,
//! `tp_db::migrate::run`-built has 1. Re-measured against all 103 migrations on
//! 2026-08-11 with the fix in place: the migrator-built database registers it
//! and the whole file is green, and deleting only that registry row turns
//! [`every_relation_without_a_workspace_id_is_registered_as_exempt`] red again
//! naming `_sqlx_migrations` and nothing else.
//! The gate was right and the measurement environment was wrong, which is the
//! hardest version of this to notice.
//!
//! [`the_database_under_test_was_built_by_the_real_migrator`] is the answer, and
//! it is a cheap one: refuse to run against a database that was not built the
//! way production is built. It cannot enumerate what other tools might create
//! on some future instance — nothing at test time can — but it does convert
//! "this database is not representative" from silent into loud, which is the
//! failure mode that hid #80 for a week.
//!
//! The rest of the category was enumerated and is written down in
//! `0207_register_tool_created_tables.sql` rather than paraphrased here:
//! extensions (`pgcrypto`, `pg_trgm` — zero relations between them, measured
//! through `pg_depend`), runtime partitions from `tp_maintain_partitions`
//! (classified with their parent, which is always a relation this gate checks),
//! the harness's own rolled-back scratch table, and shipping code (which issues
//! no DDL at all).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{Executor, PgPool, Row as _};

/// Every base relation in `public` that carries a `workspace_id` column, with
/// its two RLS flags and whether it is registered in `rls_exempt_table`.
///
/// `relkind in ('r', 'p')` on purpose. A partitioned parent (`p`) and each of
/// its partitions (`r`) carry RLS independently — **RLS is not inherited by a
/// partition** — so a query aimed at the parent is governed by the parent's
/// flags and a query naming a partition directly is governed by that
/// partition's. Checking only one relkind is how a hardened-looking parent ends
/// up with a directly readable child; `0001_foundation.sql` says slice 10 found
/// exactly that defect and slice 60 shipped six more.
const POSTURE_QUERY: &str = "
    select c.relname::text                as name,
           c.relkind::text                as kind,
           c.relispartition               as is_partition,
           c.relrowsecurity               as enabled,
           c.relforcerowsecurity          as forced,
           exists (select 1 from rls_exempt_table e where e.table_name = c.relname) as exempt
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public'
       and c.relkind in ('r', 'p')
       and exists (select 1
                     from pg_attribute a
                    where a.attrelid = c.oid
                      and a.attname  = 'workspace_id'
                      and a.attnum   > 0
                      and not a.attisdropped)
     order by c.relname
";

#[derive(Debug)]
struct Relation {
    name: String,
    enabled: bool,
    forced: bool,
    exempt: bool,
}

impl Relation {
    fn compliant(&self) -> bool {
        self.enabled && self.forced
    }

    /// How this row fails, in words an operator can act on.
    fn complaint(&self) -> String {
        match (self.enabled, self.forced) {
            (false, _) => format!(
                "`{}` has row-level security switched OFF — every tenant's rows are readable \
                 by any role that can read the table",
                self.name
            ),
            (true, false) => format!(
                "`{}` enables but does not FORCE row-level security, so the table owner — which \
                 is who migrations and the application connect as — bypasses the policy entirely",
                self.name
            ),
            (true, true) => unreachable!(),
        }
    }
}

async fn posture<'e, E>(executor: E) -> Vec<Relation>
where
    E: Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(POSTURE_QUERY)
        .fetch_all(executor)
        .await
        .expect("pg_class and rls_exempt_table are readable")
        .into_iter()
        .map(|row| Relation {
            name: row.get("name"),
            enabled: row.get("enabled"),
            forced: row.get("forced"),
            exempt: row.get("exempt"),
        })
        .collect()
}

async fn pool() -> PgPool {
    PgPool::connect(&common::require_database_url())
        .await
        .expect("connects to OUTHEY_TEST_DATABASE_URL")
}

// ───────────────────────────────────────────────────────────────────────────
// The gate's own precondition.
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_database_under_test_was_built_by_the_real_migrator() {
    // Every other test in this file surveys `pg_class`, so each one is exactly
    // as complete as the database it is pointed at — see the header. This is
    // the one that checks the database.
    //
    // `_sqlx_migrations` is the marker because it is not optional: sqlx's
    // `ensure_migrations_table` creates it before the first migration is
    // applied, from `plan`, `assert_compatible` and `apply_locked` alike
    // (`crates/tp-db/src/migrate.rs`). Its absence means the schema was
    // assembled some other way — almost always `psql -f` over
    // `migrations/*.sql`, which is a fine way to read the SQL and a misleading
    // way to test it, because it produces a `public` schema that no deployment
    // has.
    //
    // The row count, not just the table's existence. A database migrated to
    // 0100 by an older binary would otherwise sail through while every survey
    // below silently skipped whatever the last seven migrations added.
    let pool = pool().await;

    let present: bool =
        sqlx::query_scalar("select to_regclass('public._sqlx_migrations') is not null")
            .fetch_one(&pool)
            .await
            .expect("to_regclass is callable");
    assert!(
        present,
        "`_sqlx_migrations` is not in `public`, so OUTHEY_TEST_DATABASE_URL points at a \
         database that was NOT built by `tp_db::migrate::run`.\n\
         Every check in this file surveys `pg_class`, which makes each one complete over \
         this database and no further — so a green run here would say nothing about the \
         schema CI and production actually have. Build it the way they do:\n\
         \x20 cargo run --bin outhey -- migrate\n\
         Piping `migrations/*.sql` through `psql` is what this refuses: it produces a \
         `public` schema missing the migrator's own bookkeeping table, and that difference \
         hid task #80 for a week."
    );

    let applied: i64 = sqlx::query_scalar("select count(*) from _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .expect("_sqlx_migrations is readable");
    let embedded = i64::try_from(tp_db::migrate::embedded_count())
        .expect("the migration count fits in an i64");
    assert_eq!(
        applied, embedded,
        "this database holds {applied} applied migrations and this binary embeds \
         {embedded}. Every survey below reads `pg_class`, so it would report happily on \
         whichever tables happen to exist and say nothing at all about the ones the \
         missing migrations create. Run `cargo run --bin outhey -- migrate`."
    );
}

// ───────────────────────────────────────────────────────────────────────────
// The gate.
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_workspace_scoped_table_enables_and_forces_rls() {
    let relations = posture(&pool().await).await;

    // A zero here would be a broken query reporting a perfect schema, which is
    // the one outcome worse than a red test. The floor is well under the
    // measured 309 so that adding tables never trips it.
    assert!(
        relations.len() > 250,
        "the posture query found only {} workspace-scoped relations; it is broken, not the \
         schema",
        relations.len()
    );
    assert!(
        relations.iter().any(|r| r.name == "lead"),
        "the posture query did not find `lead`, so it is not reading the tenant tables"
    );

    let failures: Vec<String> = relations
        .iter()
        .filter(|r| !r.compliant() && !r.exempt)
        .map(Relation::complaint)
        .collect();

    assert!(
        failures.is_empty(),
        "{} workspace-scoped relation(s) do not force row-level security:\n  {}\n\
         Call `tp_apply_tenant_rls('<table>')` from the migration that creates the table, and \
         `tp_harden_all_partitions()` at the end of any migration that creates a partition \
         inline. If the table genuinely must be exempt, register it in `rls_exempt_table` with \
         a reason — and note that doing so will fail \
         `no_workspace_scoped_table_is_currently_relying_on_an_rls_exemption`, which is \
         deliberate: it makes the exemption a conversation.",
        failures.len(),
        failures.join("\n  ")
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn no_workspace_scoped_table_is_currently_relying_on_an_rls_exemption() {
    // The mirror, and the reason the exemption list is read from the database
    // rather than kept in Rust. Today **no** workspace-scoped table needs an
    // exemption: the excused set is empty, and asserting that it is empty is
    // what makes a no-longer-needed exemption fail.
    //
    // Two ways this goes red, and both are the point:
    //
    //  * someone registers a workspace-scoped table in `rls_exempt_table` to
    //    quiet the test above — the exemption becomes load-bearing and has to
    //    be argued for here rather than merged as a one-line insert;
    //  * a table that once needed the exemption is fixed, and the stale row is
    //    left behind — the same shape as `notification_digest` leaving
    //    `UNIMPLEMENTED_TICKS` when its subsystem landed.
    //
    // Note that `file` and `workspace_group_member_workspace` are registered in
    // `rls_exempt_table` *and* workspace-scoped, and neither shows up here:
    // both carry full forced RLS and pass on their own merits (measured
    // 2026-08-11: `relrowsecurity` and `relforcerowsecurity` are both true for
    // each). Their rows exist for the registry's own contract, not to excuse a
    // missing flag — and the contract is not paraphrased here, it is quoted
    // from the registry: `file`'s reason reads "Avatar rows are instance-global
    // (workspace_id is null) and scoped to their uploader", which `pg_attribute`
    // agrees with (`file.workspace_id` is the one nullable `workspace_id` in the
    // traced set), and `workspace_group_member_workspace`'s reads "Join table;
    // visibility inherited from workspace_group_member, whose own policy applies
    // inside the EXISTS."
    let excused: Vec<String> = posture(&pool().await)
        .await
        .into_iter()
        .filter(|r| r.exempt && !r.compliant())
        .map(|r| r.name)
        .collect();

    assert!(
        excused.is_empty(),
        "these workspace-scoped relations pass only because `rls_exempt_table` excuses them: \
         {excused:?}\n\
         If the exemption is still needed, say why here. If the table has been fixed, delete \
         its row from `rls_exempt_table` in a migration — an exemption nobody has to remove is \
         how a record of a known gap turns into a false claim of safety."
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_rls_exemption_names_a_relation_that_still_exists() {
    // The third way the registry rots: a table is dropped or renamed and its
    // exemption row stays, excusing nothing and misleading the next reader.
    let pool = pool().await;
    let rows = sqlx::query(
        "select e.table_name::text as name
           from rls_exempt_table e
          where not exists (select 1
                              from pg_class c
                              join pg_namespace n on n.oid = c.relnamespace
                             where n.nspname = 'public'
                               and c.relkind in ('r', 'p')
                               and c.relname = e.table_name)
          order by 1",
    )
    .fetch_all(&pool)
    .await
    .expect("rls_exempt_table is readable");

    let orphans: Vec<String> = rows
        .iter()
        .map(|row| row.get::<String, _>("name"))
        .collect();
    assert!(
        orphans.is_empty(),
        "`rls_exempt_table` registers relations that no longer exist: {orphans:?}\n\
         If `_sqlx_migrations` is in that list, the row is not stale — the *database* is \
         wrong. It is registered by `0207_register_tool_created_tables.sql` because \
         `tp_db::migrate::run` always creates it, so a database missing it was not built \
         by the migrator; see \
         `the_database_under_test_was_built_by_the_real_migrator`, which says so more \
         precisely."
    );

    // Positive control: the registry is not empty, so an empty `orphans` means
    // "every row checked out" rather than "there were no rows".
    let count: i64 = sqlx::query_scalar("select count(*) from rls_exempt_table")
        .fetch_one(&pool)
        .await
        .expect("rls_exempt_table is readable");
    assert!(
        count > 40,
        "`rls_exempt_table` holds only {count} rows; the registry is not seeded and the check \
         above proved nothing"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_relation_without_a_workspace_id_is_registered_as_exempt() {
    // The registry's own stated contract, which its comment claimed a CI check
    // enforced and which nothing enforced until this test. This is the
    // direction that catches a new instance-wide table nobody classified:
    // without it, "no `workspace_id`" is indistinguishable from "somebody forgot
    // the column", and the gate above would never look at the table at all.
    //
    // It is also the direction task #80 was red in, on every database CI or
    // production has ever built, because `_sqlx_migrations` is made by a tool
    // rather than by a migration. `0207_register_tool_created_tables.sql`
    // registers it and enumerates the rest of that category.
    //
    // # Why `not c.relispartition` is not a hole
    //
    // A partition is classified with its parent, and the parent is always
    // checked: `relispartition` is only ever true of a relation that has a
    // `pg_inherits` parent, and following that chain up terminates at a
    // relation for which it is false — which is a relation this query does
    // examine. So excluding partitions moves the decision one level up rather
    // than dropping it. That matters because partitions are the *other* thing a
    // tool creates: `tp_maintain_partitions` made 20 of them in a single pass on
    // a fresh database (measured 2026-08-11), none of them named by any
    // migration, and requiring a registry row per calendar month would be a
    // registry nobody could keep exhaustive.
    let rows = sqlx::query(
        "select c.relname::text as name
           from pg_class c
           join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relkind in ('r', 'p')
            and not c.relispartition
            and not exists (select 1
                              from pg_attribute a
                             where a.attrelid = c.oid
                               and a.attname  = 'workspace_id'
                               and a.attnum   > 0
                               and not a.attisdropped)
            and not exists (select 1 from rls_exempt_table e where e.table_name = c.relname)
          order by 1",
    )
    .fetch_all(&pool().await)
    .await
    .expect("pg_class is readable");

    let unclassified: Vec<String> = rows
        .iter()
        .map(|row| row.get::<String, _>("name"))
        // `workspace` is the tenant root itself: its primary key *is* the
        // workspace id, so it cannot carry a `workspace_id` column and cannot
        // be tenant-scoped by one. It is RLS-enabled and forced, with its own
        // membership policy. This is the single documented exception, named
        // rather than pattern-matched so a second one has to be argued for.
        .filter(|name| name != "workspace")
        .collect();

    assert!(
        unclassified.is_empty(),
        "these tables have no `workspace_id` and are not registered in `rls_exempt_table`: \
         {unclassified:?}\n\
         `rls_exempt_table`'s own comment requires every such table to be registered with a \
         reason. Add the row in the migration that creates the table — an unclassified table \
         is one that neither this gate nor a reviewer has ever decided about.\n\
         If nothing in `migrations/` creates it, that is task #80's category and not an \
         excuse: a table a *tool* creates is still a table in `public` with no policy on it. \
         Register it in a migration of its own, the way \
         `0207_register_tool_created_tables.sql` registers `_sqlx_migrations`, and say in \
         the reason which tool makes it. Do not teach this query to skip a class of names — \
         an exemption list is worth exactly its exhaustiveness."
    );

    // Positive control. Every assertion above is "this list is empty", and the
    // query that produces it is three `not exists` clauses deep: invert one and
    // it returns nothing, forever, on every schema. So prove the survey is
    // looking at something — that it sees the instance-wide tables at all, and
    // that it sees the one this file's whole argument rests on.
    let surveyed: Vec<String> = sqlx::query_scalar(
        "select c.relname::text
           from pg_class c
           join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relkind in ('r', 'p')
            and not c.relispartition
            and not exists (select 1
                              from pg_attribute a
                             where a.attrelid = c.oid
                               and a.attname  = 'workspace_id'
                               and a.attnum   > 0
                               and not a.attisdropped)
          order by 1",
    )
    .fetch_all(&pool().await)
    .await
    .expect("pg_class is readable");

    assert!(
        surveyed.len() > 40,
        "the survey found only {} relations in `public` with no `workspace_id`; the query is \
         broken, not the schema, and the emptiness asserted above proves nothing",
        surveyed.len()
    );
    for required in ["rls_exempt_table", "partition_registry", "_sqlx_migrations"] {
        assert!(
            surveyed.iter().any(|name| name == required),
            "the survey did not see `{required}`, which is a base table in `public` with no \
             `workspace_id`. It is not reading what it claims to read."
        );
    }
}

/// Relations in `public` of a kind neither gate in this file classifies, as
/// `(name, relkind)`.
///
/// `'v'` view, `'m'` materialized view, `'f'` foreign table — the three kinds
/// that hold or expose rows and that every other query here filters out with
/// `relkind in ('r', 'p')`. Indexes (`'i'`, `'I'`), sequences (`'S'`), composite
/// types (`'c'`) and TOAST tables (`'t'`) are deliberately not in this list:
/// they carry no independently readable tenant rows, so they are out of scope
/// rather than unclassified.
async fn unclassified_kinds<'e, E>(executor: E) -> Vec<(String, String)>
where
    E: Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "select c.relname::text as name, c.relkind::text as kind
           from pg_class c
           join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relkind in ('v', 'm', 'f')
          order by 1",
    )
    .fetch_all(executor)
    .await
    .expect("pg_class is readable")
    .into_iter()
    .map(|row| (row.get("name"), row.get("kind")))
    .collect()
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn no_relation_in_public_is_of_a_kind_neither_gate_classifies() {
    // The third bound, and the one that is *not* about which database the gate
    // is pointed at. Every other query in this file says `relkind in ('r', 'p')`.
    // That is correct for what they assert and it is silently incomplete for the
    // invariant the registry states — "every table in `public` is either
    // RLS-protected or explicitly exempted" — because three other relkinds hold
    // or expose rows and none of them would be seen:
    //
    //   * **`'m'`, a materialized view.** It stores its own copy of the rows and
    //     **row-level security does not apply to it at all** — no policy, no
    //     `relforcerowsecurity`, nothing to set. `create materialized view … as
    //     select * from lead` is a full-estate tenant leak that both gates above
    //     would report as a clean run, because neither one looks at it.
    //   * **`'v'`, a view.** A view runs with its *owner's* rights unless it is
    //     declared `security_invoker`, so a view over a tenant table, owned by
    //     the migrating role, hands its reader the owner's RLS bypass.
    //   * **`'f'`, a foreign table.** RLS can be enabled on one, so it is a
    //     table this gate ought to have an opinion about, and has none.
    //
    // Measured on a database built by `tp_db::migrate::run` from all 103
    // migrations, 2026-08-11: `public` contains relkinds `r` (358), `p` (18),
    // `i` (1556) and `I` (93) and **no `v`, `m` or `f` at all** — no migration
    // contains `create view` or `create materialized view` in any spelling. So
    // this hole is real and currently empty, which is the cheapest possible
    // moment to nail it shut.
    //
    // What it costs: a migration that legitimately wants a view now fails here
    // and has to extend the gate rather than merely add the view. That is the
    // intended price, and it is the same trade the exemption registry makes —
    // the first relation of an unclassified kind should be a conversation, not a
    // silent widening of what "passes" means. This test deliberately does not
    // offer a registry row as an escape hatch: `rls_exempt_table` records
    // *tables* judged to hold no tenant data, and a matview over a tenant table
    // is not that.
    let pool = pool().await;

    // Positive control first, because the assertion below is another "this list
    // is empty" and this one runs against a schema where the answer has been
    // zero since the first migration. A query with a typo'd relkind would agree
    // with the schema forever. So seed one of each kind that can be created
    // cheaply and prove the survey reports them, then roll back.
    let mut tx = pool.begin().await.expect("opens a transaction");
    tx.execute("create view tp_rls_kind_control_v as select 1 as x")
        .await
        .expect("creates the scratch view");
    tx.execute("create materialized view tp_rls_kind_control_m as select 1 as x")
        .await
        .expect("creates the scratch materialized view");

    let seeded = unclassified_kinds(&mut *tx).await;
    for (name, kind) in [
        ("tp_rls_kind_control_v", "v"),
        ("tp_rls_kind_control_m", "m"),
    ] {
        assert!(
            seeded
                .iter()
                .any(|(seen, seen_kind)| seen == name && seen_kind == kind),
            "the survey did not report `{name}` (relkind {kind}) even though this transaction \
             just created it, so its emptiness against the real schema proves nothing. Seen: \
             {seeded:?}"
        );
    }
    tx.rollback()
        .await
        .expect("rolls back the scratch relations");

    // And the rollback really happened — a leaked matview would be a permanent
    // failure of this gate for every later run.
    let leaked = unclassified_kinds(&pool).await;
    assert!(
        !leaked
            .iter()
            .any(|(name, _)| name.starts_with("tp_rls_kind_control")),
        "a scratch relation survived the rollback: {leaked:?}"
    );

    // The measurement.
    assert!(
        leaked.is_empty(),
        "`public` holds relation(s) of a kind neither gate in this file classifies: {leaked:?}\n\
         A materialized view stores its own rows and cannot carry row-level security at all; a \
         view runs with its owner's rights unless it is `security_invoker`; a foreign table can \
         carry RLS and is not checked here. Every other query in this file filters to \
         `relkind in ('r', 'p')`, so each of these is invisible to the posture gate AND to the \
         exemption registry — it would leak while both report a clean run.\n\
         Decide what the rule is for this kind and teach the gate, in the same diff that adds \
         the relation. Do not widen `relkind in (...)` without deciding what compliance means \
         for the kind you are adding."
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_workspace_scoped_relation_without_its_own_policy_is_a_partition_covered_by_its_parent() {
    // Measured, not assumed, and re-measured on a clean 100-migration database
    // on 2026-08-11: 14 of the 309 workspace-scoped relations have both flags
    // set and **no policy of their own**. All 14 are partitions — 1 of
    // `audit_log_entry`, 13 of `warmup_message` — and both parents carry a
    // tenant policy. The 14 is a snapshot, not an invariant: `warmup_message` is
    // partitioned monthly, so the split moves with the calendar, which is why
    // the assertion below is a property and not this number.
    //
    // That is deliberate and is written down in the migrations that do it, not
    // an oversight this test is tolerating. `tp_harden_partition` is the helper
    // for exactly this shape: it sets the two flags and creates no policy.
    // `0011_audit_log.sql:55` and `0088_warmup.sql:396` both explain the
    // reasoning in the same terms — rows reached through the parent are checked
    // against the parent's policy, while a query naming the partition directly
    // matches no policy and so returns nothing at all, for everybody. Forced
    // RLS with no policy is deny-all, so the failure mode is an empty result
    // rather than a leak.
    //
    // So what this test pins is the safety argument itself: *if* a
    // workspace-scoped relation has no policy, it had better be a partition
    // whose parent has one. A plain table in that state would be unreadable by
    // the application, and a partition whose parent also lacks a policy would
    // be neither reachable nor protected by anything.
    //
    // Written as a property rather than a list of the 14 names on purpose:
    // partition names roll with the calendar, so a name list would need editing
    // every month and would be wrong in between.
    let rows = sqlx::query(
        "select c.relname::text as name, c.relispartition as is_partition,
                coalesce((select bool_or(exists (select 1 from pg_policy p
                                                  where p.polrelid = i.inhparent))
                            from pg_inherits i where i.inhrelid = c.oid), false) as parent_has_policy
           from pg_class c
           join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relkind in ('r', 'p')
            and exists (select 1 from pg_attribute a
                         where a.attrelid = c.oid and a.attname = 'workspace_id'
                           and a.attnum > 0 and not a.attisdropped)
            and not exists (select 1 from pg_policy p where p.polrelid = c.oid)
          order by 1",
    )
    .fetch_all(&pool().await)
    .await
    .expect("pg_class and pg_policy are readable");

    let uncovered: Vec<String> = rows
        .iter()
        .filter(|row| {
            !(row.get::<bool, _>("is_partition") && row.get::<bool, _>("parent_has_policy"))
        })
        .map(|row| row.get::<String, _>("name"))
        .collect();

    assert!(
        uncovered.is_empty(),
        "these workspace-scoped relations have forced RLS and no policy, and are not partitions \
         of a parent that has one: {uncovered:?}\n\
         Forced RLS with no policy denies everything, so this is a table nothing can read or \
         write rather than a table that leaks. Call `tp_apply_tenant_rls` on it."
    );
}

// ───────────────────────────────────────────────────────────────────────────
// Positive control.
//
// Every assertion above is "this list is empty". A query that returned nothing
// would satisfy all of them, and a schema check that cannot go red is worse
// than no check at all because it is quoted as evidence. So the detector is
// made to go red here, on every run, against the exact statement that caused
// the problem in the first place.
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_posture_query_goes_red_when_a_table_stops_forcing_rls() {
    // `alter table … no force row level security` is not a hypothetical: it is
    // the statement `0199_api_scope_catalogue_seed.sql` had to use, so a
    // migration reaching for it is a thing that happens here.
    //
    // Run inside a transaction that is always rolled back, and against a table
    // this test creates rather than a real one: uncommitted DDL is invisible to
    // every other session, so a suite running in parallel cannot see it, and no
    // real table is ever locked or altered.
    let pool = pool().await;
    let mut tx = pool.begin().await.expect("opens a transaction");

    tx.execute(
        "create table tp_rls_positive_control (
             id           uuid primary key,
             workspace_id uuid not null
         )",
    )
    .await
    .expect("creates the scratch table");

    // Step 1: harden it exactly as a migration would, and prove the detector
    // reports it as compliant. Without this half, a detector that flagged
    // everything would also "pass" step 2.
    tx.execute("select tp_apply_tenant_rls('tp_rls_positive_control')")
        .await
        .expect("applies tenant RLS");

    let hardened = posture(&mut *tx).await;
    let row = hardened
        .iter()
        .find(|r| r.name == "tp_rls_positive_control")
        .expect(
            "the posture query must see the scratch table — it is in public and has a workspace_id",
        );
    assert!(
        row.compliant(),
        "the scratch table was hardened by tp_apply_tenant_rls and the detector still calls it \
         non-compliant: enabled={}, forced={}",
        row.enabled,
        row.forced
    );
    assert!(
        !row.exempt,
        "the scratch table must not be registered in rls_exempt_table"
    );

    // Step 2: the regression. Drop the force flag and nothing else — the table
    // keeps its policy, still reads correctly in `\d`, and the policy simply
    // never runs for the owner.
    tx.execute("alter table tp_rls_positive_control no force row level security")
        .await
        .expect("drops the force flag");

    let broken = posture(&mut *tx).await;
    let row = broken
        .iter()
        .find(|r| r.name == "tp_rls_positive_control")
        .expect("the scratch table is still visible to the posture query");
    assert!(row.enabled, "only the force flag should have changed");
    assert!(
        !row.forced,
        "`no force row level security` did not clear relforcerowsecurity, so this control \
         proves nothing"
    );
    assert!(
        !row.compliant(),
        "the posture query does not treat an unforced table as a failure — the gate is blind to \
         the exact defect it exists to catch"
    );

    // Step 3: and the whole-set assertion the real test makes must fail too,
    // not just the single row. This is what proves the *gate* has teeth rather
    // than merely the row helper.
    let failures: Vec<String> = broken
        .iter()
        .filter(|r| !r.compliant() && !r.exempt)
        .map(|r| r.name.clone())
        .collect();
    assert!(
        failures.contains(&"tp_rls_positive_control".to_owned()),
        "the gate's own filter did not surface the unforced table; failures were {failures:?}"
    );

    tx.rollback().await.expect("rolls back the scratch table");

    // And the rollback really did happen — otherwise this test would leave a
    // permanent failure behind for every later run.
    let leaked: Option<String> = sqlx::query_scalar(
        "select relname::text from pg_class where relname = 'tp_rls_positive_control'",
    )
    .fetch_optional(&pool)
    .await
    .expect("pg_class is readable");
    assert!(
        leaked.is_none(),
        "the scratch table survived the rollback and is now a permanent failure of the gate"
    );
}
