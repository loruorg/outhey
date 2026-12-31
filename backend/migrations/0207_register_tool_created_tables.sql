-- Register the tables that a TOOL creates, which no migration file names.
--
-- # The defect
--
-- `rls_exempt_table`'s own comment states the contract: *"Every public table
-- with no workspace_id column must appear here."*
-- `tests/rls_posture.rs::every_relation_without_a_workspace_id_is_registered_as_exempt`
-- enforces it against `pg_class` at test time, so the contract is checked
-- against the database rather than against a list in Rust.
--
-- On any database built by `tp_db::migrate::run` — which is what CI's `migrate`
-- step (`.github/workflows/backend.yml`) and every deployment run — that gate
-- **fails**, and has always failed. `_sqlx_migrations` is a real table in
-- `public`, it has no `workspace_id`, it has no RLS, and before this file it
-- appeared in no migration: `grep -l _sqlx_migrations migrations/*.sql` matched
-- none of the 102 files that preceded this one. (It matches this one, of
-- course — that is what registering it means. Re-run the grep expecting exactly
-- `0207`, not zero.)
--
-- It was invisible for the same reason it exists. `_sqlx_migrations` is created
-- by `sqlx`'s `ensure_migrations_table`, called from `migrate.rs` before the
-- first `.sql` file is applied. A database built by feeding `migrations/*.sql`
-- to `psql` therefore does **not** have it, and that is how the schema was
-- checked all week. Two containers, same 102 migrations, measured
-- 2026-08-11: psql-built has no such table, migrator-built has one.
--
-- # Why this registers the table instead of teaching the gate to skip it
--
-- The invariant worth keeping is "every table in `public` is either
-- RLS-protected or explicitly exempted **with a reason**". An exemption list
-- whose value is that it is exhaustive stops being one the moment the gate
-- learns to ignore a category — "tables whose name starts with an underscore",
-- "tables a tool made" — because the next such table joins the ignored class
-- silently. A row here is a reviewable diff; a skip rule is not.
--
-- # The category, enumerated
--
-- Everything else measured in the same pass, on a database built by
-- `tp_db::migrate::run` and then put through one `tp_maintain_partitions()`
-- cycle:
--
--   * **Extensions.** `pgcrypto` and `pg_trgm` are installed into `public`
--     (`0001_foundation.sql`). Neither owns a single relation there — measured
--     by joining `pg_depend` to `pg_extension` and `pg_class` and filtering to
--     `relkind in ('r','p','v','m','f')`: zero rows. They contribute functions,
--     operators and types only, none of which the gate looks at or needs to.
--   * **Runtime partitions.** `tp_maintain_partitions()` (0001) creates
--     partitions the calendar names, not a migration: one pass on a fresh
--     database created 20 of them. They are not registered here on purpose.
--     They carry `relispartition`, the gate classifies a partition with its
--     parent, and the parent is always a non-partitioned relation the gate does
--     check — so `rate_bucket_p20260811` is covered by `rate_bucket`'s row
--     below it and `event_p202608` by `event`'s forced RLS. The function
--     already hardens what it creates (`tp_apply_tenant_rls` when the parent has
--     a `workspace_id`, `tp_harden_partition` when the parent merely has RLS),
--     and `tests/rls_posture.rs` re-measures that from `pg_class` rather than
--     trusting it.
--   * **The test harness.** `tests/rls_posture.rs` creates
--     `tp_rls_positive_control` inside a transaction it always rolls back, and
--     asserts afterwards that it is gone. The three RLS test files create a
--     login *role*, which is not a relation.
--   * **Shipping code.** Nothing in `src/` or `crates/` issues DDL: no
--     `create table`, `create view` or `create schema` outside `migrations/`
--     and that one rolled-back test.
--
-- So `_sqlx_migrations` is the whole of the category today. It is one row
-- because the search was exhaustive, not because nobody looked further.
--
-- # No grant, and a note for task #69 that is deliberately NOT acted on here
--
-- `rls_exempt_table` is granted `select` to `outhey_app`; this table is not,
-- and this migration does not grant it. What that costs, measured on this same
-- database as `outhey_rls_probe` (a plain, non-superuser member of
-- `outhey_app`), 2026-08-11:
--
--     select count(*) from _sqlx_migrations;
--       ERROR:  permission denied for table _sqlx_migrations
--     create table if not exists _sqlx_migrations (x int);
--       ERROR:  permission denied for schema public
--
-- The second one is worth reading twice: `if not exists` does **not** save it.
-- PostgreSQL checks `CREATE` on the schema before it checks whether the
-- relation is already there, so the statement is refused even though the table
-- exists.
--
-- Both statements are what `tp_db::migrate::assert_compatible` issues, and it
-- issues them on a connection from the **serve** pool
-- (`pool.acquire()` → `ensure_migrations_table` → `applied_versions`), not on
-- the migration DSN. So the startup gate is one more thing that works only
-- because the shipped deployment connects as a superuser. That inference has
-- not been executed end to end — nothing here has booted the app as
-- `outhey_app` — and it is recorded rather than repaired because the fix is
-- #69's to choose: a `select` grant plus a way for the gate to stop calling
-- `CREATE TABLE`, or a gate that runs on the migration DSN. Granting `create on
-- schema public` to `outhey_app` to make the current code work would hand the
-- application role DDL, which is the opposite of the point.
--
-- Unlike the sweeps in #78 this one fails **closed and loudly**, at boot, with
-- `MigrationError::HistoryUnreadable`. It reads no wrong answer and deletes
-- nothing.

insert into rls_exempt_table (table_name, reason) values
    ('_sqlx_migrations',
     'Migration history, created by the sqlx migrator itself (ensure_migrations_table) rather '
     'than by any migration file, so it is present on every database built by '
     'tp_db::migrate::run and absent from one built by piping migrations/*.sql through psql. '
     'Instance-wide bookkeeping — version, checksum, applied-at — with no tenant data and no '
     'workspace_id to scope it by.')
on conflict (table_name) do nothing;

-- `on conflict do nothing` because an operator who hit
-- `every_relation_without_a_workspace_id_is_registered_as_exempt` before this
-- migration existed may well have inserted the row by hand to get a green run;
-- this migration must not fail on their database.

comment on table rls_exempt_table is
    'Every public table with no workspace_id column must appear here, with a reason. Enforced by '
    'tests/rls_posture.rs::every_relation_without_a_workspace_id_is_registered_as_exempt, which '
    'reads pg_class rather than any list in Rust. Two documented exclusions, both narrow: '
    '`workspace` is the tenant root (its primary key IS the workspace id, so it cannot carry a '
    'workspace_id column) and is named by hand in that test; and a partition is classified with '
    'its parent, which the gate always checks because a partition chain terminates at a '
    'non-partitioned relation. Note that the registry is only ever as complete as the database '
    'the gate is pointed at: a table some tool creates on a real instance and never on a test '
    'database is invisible to it. That is not hypothetical — it is exactly how _sqlx_migrations '
    'went unregistered until 0207. Adding a row is a reviewable diff, which is the point.';
