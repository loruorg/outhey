//! The `sent` insert, checked against the schema it cannot be checked against.
//!
//! `query!` is banned in this workspace (SPEC.md §6: there is no Postgres in
//! the build environment), so **nothing in the compiler knows that the twelve
//! identifiers in `repo::message_event::SQL_INSERT_EVENT` are columns of
//! `message_event`**. A rename in `0122_engagement.sql` compiles perfectly and
//! fails at runtime, on the send path, after the message has already been
//! accepted by the receiving server — the single worst place in the product to
//! discover a typo.
//!
//! This file closes that gap the only two ways it can be closed:
//!
//! 1. **Always** — the `create table message_event` block in
//!    `0122_engagement.sql` is parsed and the insert is checked against it:
//!    every column it names exists, every column it *omits* is nullable or
//!    defaulted, the placeholder count matches, and `'sent'` is a value the
//!    `kind` check constraint permits.
//! 2. **When a database is reachable** — the statement is *prepared* against a
//!    live Postgres, which resolves every column and infers every parameter
//!    type without writing a row, and the partition that would hold an event
//!    stamped "now" is confirmed to exist. Gated on
//!    `OUTHEY_TEST_DATABASE_URL`, skipping loudly rather than passing
//!    quietly when it is unset.
//!
//! What this file does **not** prove is stated plainly at the bottom.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. `print_stderr` is
// allowed so a database-gated skip announces itself: a skip nobody can see is
// indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::Executor as _;
use tp_db::repo::message_event::{SQL_INSERT_EVENT, SendEventKind};

/// The migration that creates `message_event`. Read once, here, so the file
/// that must be checked against is named in exactly one place.
const ENGAGEMENT: &str = include_str!("../migrations/0122_engagement.sql");
/// The migration that registers it for monthly partitioning.
const PARTITIONS: &str = include_str!("../migrations/0123_messaging_partitions.sql");

/// The `create table message_event ( … )` body, without the partition clause.
///
/// Sliced rather than grepped for: `campaign_id`, `variant_id` and
/// `workspace_id` are columns of three other tables in the same migration, and
/// a substring search over the whole file would happily "confirm" a column
/// that `message_event` does not have.
fn message_event_block() -> &'static str {
    let start = ENGAGEMENT
        .find("create table message_event (")
        .expect("0122 still creates message_event");
    let rest = &ENGAGEMENT[start..];
    let end = rest
        .find(") partition by range (occurred_at);")
        .expect("message_event is still range-partitioned on occurred_at");
    &rest[..end]
}

/// Every column declaration in the block, as `(name, whole line)`.
///
/// A declaration line is one whose first token is an identifier and whose
/// second token is a type. That is precise enough to skip the `constraint`,
/// `primary key`, `check` and comment lines, and the continuation lines of a
/// multi-line check, without a SQL parser.
fn declared_columns() -> Vec<(String, String)> {
    const TYPES: [&str; 9] = [
        "uuid",
        "text",
        "timestamptz",
        "int",
        "smallint",
        "boolean",
        "bytea",
        "inet",
        "jsonb",
    ];
    let mut columns = Vec::new();
    for line in message_event_block().lines() {
        let line = line.trim();
        if line.starts_with("--") {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let (Some(name), Some(kind)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        // A column with no constraints ends its type in a comma:
        // `scheduled_send_id   uuid,`.
        let kind = kind.trim_end_matches(',');
        let is_identifier = name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if is_identifier && TYPES.contains(&kind) {
            columns.push((name.to_owned(), line.to_owned()));
        }
    }
    assert!(
        columns.len() > 10,
        "the column parser found {} columns in message_event, which means it stopped working \
         rather than that the table shrank",
        columns.len()
    );
    columns
}

/// The column list the insert names, in order.
fn inserted_columns() -> Vec<&'static str> {
    let open = SQL_INSERT_EVENT
        .find('(')
        .expect("the insert names its columns");
    let close = SQL_INSERT_EVENT
        .find(')')
        .expect("the column list is closed");
    SQL_INSERT_EVENT[open + 1..close]
        .split(',')
        .map(str::trim)
        .collect()
}

// ── the always-on half ──────────────────────────────────────────────────────

/// Every column the insert names is a column `message_event` has.
///
/// This is the test that catches the failure mode this whole file exists for:
/// a column renamed in the migration, a plausible-looking name that was never
/// right, or a column that belongs to `message` rather than `message_event`.
#[test]
fn the_insert_names_only_columns_message_event_has() {
    let declared: Vec<String> = declared_columns()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    for column in inserted_columns() {
        assert!(
            declared.contains(&column.to_owned()),
            "the send path inserts message_event.{column}, which 0122 does not create. \
             This would break every send at runtime and nothing earlier would notice."
        );
    }
}

/// The columns the insert leaves out are all ones Postgres can fill.
///
/// The insert deliberately omits eleven columns — a bot classification, a
/// provider bucket, a tracked link — because the send path does not know them
/// at handoff and inventing a value would be worse than leaving it null. That
/// is only safe while every omitted column is nullable or defaulted. A future
/// `not null` with no default would turn every send into a runtime error.
#[test]
fn every_column_the_insert_omits_is_nullable_or_defaulted() {
    let inserted = inserted_columns();
    for (name, line) in declared_columns() {
        if inserted.contains(&name.as_str()) {
            continue;
        }
        let mandatory = line.contains("not null") && !line.contains("default");
        assert!(
            !mandatory,
            "message_event.{name} is `not null` with no default and the send path does not \
             write it, so every `sent` event would be rejected: {line}"
        );
    }
}

/// The twelve columns have twelve placeholders.
///
/// An arity mismatch is a runtime error in Postgres and invisible to rustc,
/// and adding a column without adding its `$n` is the easiest way to make one.
#[test]
fn the_placeholder_count_matches_the_column_count() {
    let columns = inserted_columns().len();
    let placeholders = SQL_INSERT_EVENT.matches('$').count();
    assert_eq!(
        columns, placeholders,
        "the insert names {columns} columns and binds {placeholders} parameters"
    );
    assert!(
        SQL_INSERT_EVENT.contains("$12)"),
        "the placeholders should run $1..$12 in order"
    );
}

/// `sent` is a value the `kind` check constraint accepts.
///
/// The check constraint is the reason `SendEventKind` is an enum rather than a
/// `&str`: a caller who could pass any string could pass one that fails the
/// constraint *after* the message has gone out.
#[test]
fn sent_is_a_kind_the_check_constraint_allows() {
    let block = message_event_block();
    let start = block.find("kind").expect("kind is still a column");
    let constraint = &block[start..];
    assert!(
        constraint.contains("'sent'"),
        "0122's kind check constraint no longer allows 'sent'"
    );
    assert_eq!(
        SendEventKind::Sent.as_str(),
        "sent",
        "the enum and the constraint must agree on the spelling"
    );
}

/// `workspace_id` is written, because the row is fenced by a foreign key and
/// by row-level security.
#[test]
fn the_event_is_tenant_scoped() {
    assert!(inserted_columns().contains(&"workspace_id"));
    assert!(
        message_event_block().contains("message_event_workspace_fk"),
        "message_event no longer references workspace; the event could outlive its tenant"
    );
    assert!(
        include_str!("../migrations/0124_messaging_rls.sql").contains("'message_event'"),
        "message_event is no longer in 0124's RLS list"
    );
}

/// The event carries `campaign_id`, or the campaign is invisible to the
/// evaluator.
///
/// `analytics::active_scopes` chooses which campaigns to evaluate from
/// `select distinct campaign_id from message_event`. An event without one does
/// not merely lose a dimension: its campaign is never *selected*, so a campaign
/// whose entire population hard-bounced would never be looked at. The insert
/// must name the column and the send path must fill it from the row.
#[test]
fn the_event_carries_the_campaign_the_evaluator_selects_on() {
    assert!(
        inserted_columns().contains(&"campaign_id"),
        "the sent event must carry campaign_id"
    );

    let analytics = include_str!("../crates/tp-db/src/repo/analytics.rs");
    assert!(
        analytics.contains("select distinct campaign_id from message_event"),
        "active_scopes no longer selects campaigns from message_event; if it changed, this \
         test's premise did too and both should be re-read"
    );

    let send = include_str!("../crates/tp-app/src/services/send.rs");
    assert!(
        send.contains("campaign_id: assembled.row.campaign_id"),
        "the executor no longer stamps the sent event with the row's campaign"
    );
}

/// The denominator the protection rules divide by is the kind this insert
/// writes.
///
/// `measure_rule_window` builds its sample from `message_event` rows of kind
/// `'sent'`. If it ever reads a different kind, this insert stops being the
/// denominator and the auto-pause goes back to never firing.
#[test]
fn the_rule_window_counts_the_kind_this_insert_writes() {
    let analytics = include_str!("../crates/tp-db/src/repo/analytics.rs");
    assert!(
        analytics.contains("e.kind = 'sent'"),
        "measure_rule_window no longer samples on kind = 'sent'"
    );
    assert!(
        SQL_INSERT_EVENT.contains("kind"),
        "the insert must write the kind column"
    );
}

/// `message_event` is partitioned by month, and has no default partition.
///
/// This is the second way a correct-looking insert fails at runtime: the row's
/// `occurred_at` must fall inside a partition that exists, and there is no
/// catch-all. `0123` registers one month behind and three ahead, which the
/// injected clock's "now" is always inside — but a caller that back-dates an
/// event further than that would be rejected, so the registry's shape is
/// asserted rather than assumed.
#[test]
fn the_event_lands_in_a_partition_that_exists() {
    assert!(
        ENGAGEMENT.contains("partition by range (occurred_at)"),
        "message_event is no longer range-partitioned on occurred_at"
    );
    assert!(
        PARTITIONS.contains("('message_event', 'occurred_at', 'timestamptz', 'month', 1, 3, 14,"),
        "0123 no longer registers message_event as monthly with one month behind and three \
         ahead; the send path's assumption that `now` always has a partition rests on that row"
    );
    assert!(
        !ENGAGEMENT.contains("partition of message_event default"),
        "a default partition would change this analysis: an out-of-range occurred_at would be \
         silently absorbed instead of rejected"
    );
}

// ── the database-gated half ─────────────────────────────────────────────────

/// The insert prepares against the real schema.
///
/// Preparing resolves every column name and infers every parameter type
/// without writing a row, which is the strongest check available that does not
/// need a workspace fixture: a renamed column, a wrong column count or a type
/// that cannot be inferred all fail here.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_sent_insert_prepares_against_the_real_schema() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    conn.prepare(sqlx::SqlStr::from_static(SQL_INSERT_EVENT))
        .await
        .unwrap_or_else(|error| {
            panic!("the sent-event insert does not match the schema: {error}\n{SQL_INSERT_EVENT}")
        });
}

/// The partition that would hold an event stamped "now" exists.
///
/// `tp_maintain_partitions` names each child `<table>_p<YYYYMM>`
/// (`0001_foundation.sql`). If the maintenance job has not run, this is the
/// error the send path would hit — and it would hit it after the message was
/// delivered.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_current_month_has_a_message_event_partition() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let (present,): (bool,) = sqlx::query_as(
        "select to_regclass('message_event_p' || \
                to_char(now() at time zone 'UTC', 'YYYYMM')) is not null",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("the partition catalogue is readable");

    assert!(
        present,
        "there is no message_event partition for the current month, so every `sent` event this \
         month would be rejected at insert time"
    );
}
