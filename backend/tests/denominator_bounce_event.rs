//! Two facts, two rows: an in-band refusal writes a `bounce` **and** a
//! `bounced` event.
//!
//! # Why both
//!
//! One refusal is read by two different consumers, and they read it out of
//! different tables:
//!
//! * `analytics::measure_rule_window` — the auto-pause — counts bounces out of
//!   `bounce`, because that is where the class and `dsn_action` live.
//! * the `fact_daily` rollup counts them out of `message_event` rows of kind
//!   `bounced`, and joins back to `bounce` on `scheduled_send_id` for the
//!   class.
//!
//! So a `bounce` row with no event is a bounce the dashboard's rollup cannot
//! see, and the two numbers an operator is shown for one incident stop
//! matching — the exact failure the product's one-bounce-rate rule exists to
//! prevent. `SendEventKind::Bounced` was declared and then had **zero callers**;
//! this file is what keeps that from happening again.
//!
//! # The class lives in one place
//!
//! The event carries no class of its own. `repo::message_event` says the rollup
//! joins it to the `bounce` row and takes the class from there, so the
//! authoritative classification stays in exactly one table.
//!
//! # Double counting is the dangerous half
//!
//! `bounce` is idempotent by unique index (`bounce_dedupe_uidx`).
//! `message_event` is append-only and has no such guard, so the event must be
//! gated on the bounce row being *new*. A second `bounced` event is a second
//! bounce in the numerator, and a numerator that counts one refusal twice moves
//! a safety rail on evidence that does not exist.
//!
//! Mostly source-shape tests, plus one database-gated test that inserts a real
//! event. The gated one is `#[ignore]`d, so a plain `cargo test` counts it as
//! ignored rather than passing without a database.
//!
//! # What is still not proven
//!
//! Recorded here rather than in a test. This file used to end in a
//! `what_these_tests_do_not_prove_is_stated_out_loud` test whose whole body was
//! an `eprintln!`. It asserted nothing, so it passed unconditionally; libtest
//! captures the output of passing tests, so the notice was never delivered; and
//! it had gone stale without anyone noticing — it still said "Nothing here
//! executes" after the gated test was added. A caveat that cannot fail cannot
//! be kept honest, so it lives here.
//!
//! On a run with no database nothing below is executed at all. Even on a run
//! with one: the `first_time` guard has never been exercised against a DSN a
//! real MTA redelivered, and the `fact_daily` rollup has never been run over an
//! event this code wrote.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::Executor as _;
use tp_db::repo::message_event::{SQL_INSERT_EVENT, SendEventKind};

const SEND: &str = include_str!("../crates/tp-app/src/services/send.rs");
const ANALYTICS: &str = include_str!("../crates/tp-db/src/repo/analytics.rs");
const ENGAGEMENT: &str = include_str!("../migrations/0122_engagement.sql");

/// The body of `SendExecutor::write_bounce`, from its signature to the doc
/// comment of the next item.
fn write_bounce_body() -> &'static str {
    let start = SEND
        .find("async fn write_bounce(")
        .expect("SendExecutor::write_bounce still exists — it is where the two rows are written");
    let rest = &SEND[start..];
    let end = rest
        .find("\n    /// ")
        .expect("another documented item follows write_bounce");
    &rest[..end]
}

fn record_in_band_body() -> &'static str {
    SEND.split_once("async fn record_in_band(")
        .and_then(|(_, body)| body.split_once("\n    /// "))
        .expect("record_in_band precedes another documented method")
        .0
}

/// The `create table message_event ( … )` block of `0122`.
///
/// Sliced rather than grepped for: `campaign_id` and `workspace_id` are columns
/// of other tables in the same migration, and a whole-file search would happily
/// "confirm" a column `message_event` does not have.
fn message_event_block() -> &'static str {
    let start = ENGAGEMENT
        .find("create table message_event (")
        .expect("0122 still creates message_event");
    let rest = &ENGAGEMENT[start..];
    let end = rest
        .find(") partition by range (occurred_at);")
        .expect("message_event is still partitioned by range on occurred_at");
    &rest[..end]
}

// ── the variant has a caller ────────────────────────────────────────────────

/// `SendEventKind::Bounced` is actually written somewhere.
///
/// It was declared with the `Sent` variant and never used. A numerator fed by
/// nothing reads zero, and a bounce rate whose numerator is always zero is a
/// safety rail that cannot fire.
#[test]
fn the_bounced_variant_is_written_by_the_send_path() {
    assert!(
        SEND.contains("SendEventKind::Bounced"),
        "nothing writes `SendEventKind::Bounced`. The `fact_daily` rollup counts bounces from \
         `message_event` rows of that kind, so its bounce columns are fed by nothing"
    );
    assert_eq!(
        SendEventKind::Bounced.as_str(),
        "bounced",
        "the enum and 0122's check constraint must agree on the spelling"
    );
}

/// It is written where the `bounce` row is written, and only there.
#[test]
fn the_event_is_written_beside_the_bounce_it_describes() {
    let body = write_bounce_body();
    assert!(
        body.contains("bounce_repo::record"),
        "write_bounce no longer writes the bounce row"
    );
    assert!(
        body.contains("message_event_repo::record") && body.contains("SendEventKind::Bounced"),
        "write_bounce no longer writes the `bounced` event beside the row"
    );
    assert!(
        SEND.matches("SendEventKind::Bounced").count() == 1,
        "a second site writes `bounced`. There is one refusal and there must be one event: two \
         writers is how a numerator starts double counting"
    );
}

// ── atomicity ───────────────────────────────────────────────────────────────

/// The row and the event are one transaction, or neither happens.
#[test]
fn the_bounce_and_its_event_are_one_transaction() {
    let body = write_bounce_body();
    let begin = body
        .find("scope.begin(")
        .expect("write_bounce opens a transaction of its own");
    let bounce = body
        .find("bounce_repo::record")
        .expect("the bounce row is written");
    let event = body
        .find("message_event_repo::record")
        .expect("the event is written");
    let commit = body
        .find("tx.commit()")
        .expect("the transaction is committed explicitly");
    assert!(
        begin < bounce && bounce < event && event < commit,
        "write_bounce no longer writes both rows between one begin and one commit; a bounce \
         recorded without its event is invisible to the rollup, and an event without its bounce \
         has no class to join to"
    );
    assert!(
        !body.contains("scope.acquire("),
        "write_bounce took a bare pooled connection; two statements on one connection are two \
         independent statements"
    );
}

/// Nothing that can hang or reach the network is inside that transaction.
#[test]
fn the_bounce_transaction_holds_only_its_two_writes() {
    let body = write_bounce_body();
    for forbidden in [
        "Suppression",
        "reqwest",
        "sleep",
        "smtp_pool",
        "defer_soft_bounce",
        "self.meter",
    ] {
        assert!(
            !body.contains(forbidden),
            "`{forbidden}` is inside write_bounce's transaction. Suppression and re-slotting open \
             their own transactions and are applied by the caller, after the commit"
        );
    }
}

// ── not twice ───────────────────────────────────────────────────────────────

/// The event is written only when the bounce row is new.
///
/// `bounce_dedupe_uidx` is `(send_attempt_id, recipient_sha256, source)`, so a
/// job that runs twice re-reads the same row with `first_time = false`.
/// `message_event` has no such guard, so this one is the only thing standing
/// between a retried job and a doubled numerator.
#[test]
fn a_second_run_does_not_write_a_second_event() {
    let body = write_bounce_body();
    let guard = body
        .find("if recorded.first_time")
        .expect("the event is guarded on the bounce row being new");
    let event = body
        .find("message_event_repo::record")
        .expect("the event is written");
    assert!(
        guard < event,
        "the `bounced` event is written outside the `first_time` guard. `bounce` is idempotent by \
         unique index and `message_event` is not: a job that ran twice would put two bounces in \
         the numerator of the rate that pauses campaigns"
    );
}

/// The consequences stay behind the same guard they were always behind.
///
/// Suppressing twice is harmless; re-slotting a send that was already re-slotted
/// hands the recipient a second copy.
#[test]
fn the_consequences_are_still_gated_on_the_row_being_new() {
    let body = record_in_band_body();
    let guard = body
        .find("if !recorded.first_time {")
        .expect("the early continue on a repeat is still there");
    let suppress = body.find("suppress.push((").expect("suppression is queued");
    assert!(
        guard < suppress,
        "the consequences of a repeat bounce are no longer skipped; re-slotting a send twice is \
         how a recipient gets the same message twice"
    );
}

// ── the correlation ─────────────────────────────────────────────────────────

/// The event is correlated to the bounce row it describes, and carries no class.
#[test]
fn the_event_names_its_bounce_and_leaves_the_class_where_it_lives() {
    let body = write_bounce_body();
    assert!(
        body.contains("\"bounce_id\": recorded.id.to_string()"),
        "the `bounced` event no longer names the bounce row it was written for; a number can then \
         only be explained back to a same-second neighbour"
    );
    for invented in ["class", "schema.class", "failure_class"] {
        assert!(
            !body.contains(&format!("\"{invented}\"")),
            "write_bounce puts `{invented}` on the event. The class is the `bounce` row's and the \
             rollup joins for it; a second copy is a second place for it to be wrong"
        );
    }
    assert!(
        ANALYTICS.contains("case when e.kind = 'bounced' then coalesce(("),
        "the rollup no longer resolves a bounced event's class by joining to `bounce`; if that \
         changed, this event's shape must be re-read against it"
    );
    assert!(
        ANALYTICS.contains("and b.scheduled_send_id = e.scheduled_send_id"),
        "the rollup no longer joins the event to its bounce on scheduled_send_id, which is the \
         column this event is correlated by"
    );
}

/// Numerator and denominator are stamped with the same attribution.
///
/// The rollup groups by campaign, step, variant and mailbox. A `bounced` event
/// attributed differently from the `sent` event it correlates to would land in
/// a different group of `fact_daily`, where the two can never divide into each
/// other.
#[test]
fn the_bounce_event_carries_the_attempt_event_attribution() {
    let body = record_in_band_body();
    assert!(
        body.contains("let mut who = *attribution;"),
        "the bounced event is no longer built from the same SentAttribution the attempt event was \
         stamped with"
    );
    assert!(
        body.contains("lead_id: refusal.attributed_lead(assembled.row.lead_id),"),
        "the bounce must exclude the lead ID for a different recipient"
    );
    assert!(
        body.contains("who.lead_id = new.lead_id;")
            && body.contains(".write_bounce(tenant, &new, &who, claim.send_id, occurred_at)"),
        "the event must use the same optional lead ID as the bounce row"
    );
}

// ── the schema this insert cannot be compile-checked against ────────────────

/// `'bounced'` is a value `0122`'s `kind` check constraint permits.
///
/// `query!` is banned, so nothing in the compiler knows this. A kind the
/// constraint rejects would fail at runtime, on the send path, right after a
/// receiver refused a recipient — and the refusal would be lost.
#[test]
fn bounced_is_a_kind_the_check_constraint_allows() {
    let block = message_event_block();
    let kind = block.find("kind").expect("kind is still a column");
    assert!(
        block[kind..].contains("'bounced'"),
        "0122's kind check constraint no longer allows 'bounced'"
    );
}

/// The event reaches the numerator the rollup actually counts.
#[test]
fn the_rollup_counts_the_kind_this_writes() {
    for filter in [
        "count(*) filter (where bounce_class = 'hard')::int as hard_bounce",
        "count(*) filter (where bounce_class = 'soft')::int as soft_bounce",
    ] {
        assert!(
            ANALYTICS.contains(filter),
            "the rollup no longer counts `{filter}` from bounced events"
        );
    }
    assert!(
        SQL_INSERT_EVENT.contains("scheduled_send_id"),
        "the event insert must write scheduled_send_id; it is the column the class is joined by"
    );
}

// ── the database-gated half ─────────────────────────────────────────────────

/// The live check constraint accepts `bounced`.
///
/// The source test above reads the migration file. This one reads the
/// constraint Postgres actually has, which is the one the insert will meet.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_live_constraint_accepts_the_bounced_kind() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    let definitions: Vec<(String,)> = sqlx::query_as(
        "select pg_get_constraintdef(c.oid) from pg_constraint c \
           join pg_class t on t.oid = c.conrelid \
          where t.relname = 'message_event' and c.contype = 'c'",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("the constraint catalogue is readable");

    assert!(
        definitions
            .iter()
            .any(|(def,)| def.contains("kind") && def.contains("'bounced'")),
        "no check constraint on message_event admits kind = 'bounced'; every in-band refusal \
         would fail at insert time, after the receiver had already refused the recipient"
    );

    conn.prepare(sqlx::SqlStr::from_static(SQL_INSERT_EVENT))
        .await
        .unwrap_or_else(|error| {
            panic!("the event insert does not match the live schema: {error}\n{SQL_INSERT_EVENT}")
        });
}
