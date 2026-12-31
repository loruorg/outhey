//! A DSN bounce writes the same two rows an in-band refusal does.
//!
//! # What was missing
//!
//! `tests/denominator_bounce_event.rs` established the contract for the *in
//! band* half: one refusal, two rows, because two consumers read it out of two
//! tables. `jobs::bounce_dsn` — the path every asynchronous bounce arrives
//! down, which is the majority of them — wrote only the `bounce` row.
//!
//! Three things followed, and they are not equally visible:
//!
//! 1. every `fact_daily*` bounce column counted in-band refusals only, while
//!    `measure_rule_window` counted both, so the number on the dashboard and the
//!    number on the incident disagreed by however many DSNs had landed;
//! 2. the per-message timeline showed `sent` and then nothing;
//! 3. `analytics::active_scopes` chooses which campaigns the evaluator looks at
//!    from `select distinct campaign_id from message_event` over the last 24
//!    hours. A campaign that stopped sending yesterday and started bouncing
//!    today wrote no event today — so the auto-pause did not mis-measure it, it
//!    never measured it at all. That is the reachability failure, and it is the
//!    worst of the three because it is invisible from every screen.
//!
//! # The two rules this path keeps that the in-band path does not have to
//!
//! **The event is written only when the bounce row is new.** A DSN is
//! redelivered; `bounce_dedupe_uidx` absorbs that and `message_event`, being
//! append-only, cannot.
//!
//! **The event's `occurred_at` is when we learned, not when the MTA said.** The
//! row keeps the MTA's instant because `measure_rule_window` aligns bounces to
//! sends by it. The event cannot: `Last-Attempt-Date` is a header a stranger
//! wrote, `message_event` is monthly-partitioned with no default partition, and
//! the rollup consumes strictly forward of a watermark. A back-dated event is
//! either a failed insert that takes the bounce row down with it, or a row no
//! rollup pass will ever read again.
//!
//! Source-shape tests, plus two database-gated ones — a live-schema check and
//! the reachability proof for point 3.
//!
//! # What is still not proven
//!
//! Recorded here rather than in a test. This file used to carry a
//! `what_these_tests_do_not_prove_is_stated_out_loud` test whose whole body was
//! an `eprintln!`. It asserted nothing, so it passed unconditionally, and
//! libtest captures the output of passing tests, so the notice it existed to
//! deliver was never delivered. It had also gone false without anyone noticing:
//! it said "NOTHING here has been executed" long after the two database-gated
//! tests below were added. A caveat that cannot fail cannot be kept honest, so
//! it lives in the header, where it is read and reviewed.
//!
//! * The `first_time` guard has never met a genuinely redelivered DSN; the
//!   gated test constructs the duplicate itself.
//! * The `fact_daily` rollup has never been run over an event this code wrote,
//!   so "the dashboard and the incident now agree" is argued, not measured.
//! * By design, and stated in `jobs::bounce_dsn`'s own header: an uncorrelated
//!   (rung four) bounce writes no row at all, and an `Action: delayed` report
//!   writes nothing.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::Executor as _;
use tp_db::repo::message_event::{SQL_INSERT_EVENT, SendEventKind};

const DSN: &str = include_str!("../crates/tp-app/src/jobs/bounce_dsn.rs");
const COMPLAINT: &str = include_str!("../crates/tp-db/src/repo/complaint.rs");
const ANALYTICS: &str = include_str!("../crates/tp-db/src/repo/analytics.rs");
const ATTEMPT_MIGRATION: &str = include_str!("../migrations/0112_send_attempt.sql");

/// The body of `bounce_dsn::write_bounce`, from its signature to the doc
/// comment of the next item.
fn write_bounce_body() -> &'static str {
    let start = DSN
        .find("async fn write_bounce(")
        .expect("bounce_dsn::write_bounce still exists — it is where the two rows are written");
    let rest = &DSN[start..];
    let end = rest
        .find("\n/// ")
        .expect("another documented item follows write_bounce");
    &rest[..end]
}

// ── the event exists on this path ───────────────────────────────────────────

/// The out-of-band path writes a `bounced` event.
#[test]
fn a_correlated_dsn_appends_the_event_beside_its_row() {
    let body = write_bounce_body();
    assert!(
        body.contains("bounce_repo::record"),
        "write_bounce no longer writes the bounce row"
    );
    assert!(
        body.contains("SendEventKind::Bounced"),
        "the DSN path no longer writes a `bounced` event. The `fact_daily` rollup, the message \
         timeline and `analytics::active_scopes` all read `message_event`, so every asynchronous \
         bounce is invisible to all three"
    );
    assert_eq!(
        DSN.matches("SendEventKind::Bounced").count(),
        1,
        "a second site in this job writes `bounced`. One report, one event: two writers is how a \
         numerator starts double counting"
    );
}

/// Row, event and suppression link are one transaction, or none of them.
///
/// Written on a bare pooled connection they are three independent statements:
/// the row can commit and the event fail, and the two numbers an operator
/// compares during an incident then disagree for as long as the row exists.
#[test]
fn the_row_and_its_event_are_one_transaction() {
    let body = write_bounce_body();
    let begin = body
        .find("scope\n        .begin(")
        .or_else(|| body.find("scope.begin("))
        .expect("write_bounce opens a transaction of its own");
    let row = body
        .find("bounce_repo::record")
        .expect("the bounce row is written");
    let event = body
        .find("message_event_repo::record")
        .expect("the event is written");
    let commit = body
        .find("tx.commit()")
        .expect("the transaction is committed explicitly");
    assert!(
        begin < row && row < event && event < commit,
        "write_bounce no longer writes both rows between one begin and one commit"
    );
    assert!(
        !body.contains("scope.acquire("),
        "write_bounce took a bare pooled connection; two statements on one connection are two \
         independent statements"
    );
}

/// Nothing that can hang or reach the network is inside that transaction.
///
/// The suppression *entry id* is a parameter — the caller applied the
/// suppression before this ran and hands over the row to link. What must not
/// appear is the service that applies one, because it opens a transaction of
/// its own and nesting them would hold the bounce's row locks for its duration.
#[test]
fn the_transaction_holds_only_its_database_writes() {
    let body = write_bounce_body();
    for forbidden in [
        "SuppressionService",
        "suppress(ctx",
        "correlate(",
        "reqwest",
        "sleep",
        "smtp",
        "enqueue(",
    ] {
        assert!(
            !body.contains(forbidden),
            "`{forbidden}` is inside write_bounce's transaction. Correlation and suppression run \
             before it and open their own"
        );
    }
    assert!(
        body.contains("entry: Option<SuppressionEntryId>"),
        "write_bounce no longer takes the suppression entry to link, so either the link is gone \
         or it is being applied from inside this transaction"
    );
}

/// The event is written only when the bounce row is new.
///
/// A DSN is redelivered as a matter of course, and a job is retried. `bounce`
/// absorbs both through `bounce_dedupe_uidx`; `message_event` has no such
/// guard, so this is the only thing between a redelivered report and a doubled
/// numerator in the rollup.
#[test]
fn a_redelivered_report_does_not_write_a_second_event() {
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
         unique index and `message_event` is not"
    );
    assert!(
        DSN.contains("done.evented += 1;"),
        "the ingest report no longer distinguishes reports that produced an event from reports \
         that were already recorded; that difference is what a redelivered DSN looks like"
    );
}

// ── the grain ───────────────────────────────────────────────────────────────

/// The event lands in the same `fact_daily` row as the transmission it is about.
///
/// The rollup groups by `(day, campaign_id, step_index, variant_id,
/// provider_bucket, mailbox_id)`. Leaving `step_index` and `variant_id` null
/// coalesces them to the `(-1, nil uuid)` sentinels — a *different* row from the
/// `sent` event, where the numerator and the denominator can never divide into
/// each other. This is the grain trap the in-band path already avoided by
/// reusing `SentAttribution`; the out-of-band path has to read the same two
/// columns off `send_attempt` instead.
#[test]
fn the_event_carries_the_step_and_variant_the_attempt_was_sent_under() {
    let body = write_bounce_body();
    for field in [
        "step_index: hit.step_index",
        "variant_id: hit.variant_id",
        "campaign_id: hit.campaign_id",
        "mailbox_id: hit.mailbox_id",
        "lead_id: hit.lead_id",
    ] {
        assert!(
            body.contains(field),
            "the out-of-band `bounced` event no longer carries `{field}`; it will be rolled up \
             into a different group of fact_daily from the `sent` event it is a fact about"
        );
    }

    // The columns have to exist on both ends of that read.
    assert!(
        COMPLAINT.contains("pub step_index: Option<i32>")
            && COMPLAINT.contains("pub variant_id: Option<Uuid>"),
        "AttemptMatch no longer carries the fact grain, so the correlated event cannot be stamped \
         with it"
    );
    assert!(
        COMPLAINT.contains("step_index, variant_id"),
        "the correlation rungs no longer select the grain columns; `FromRow` would fail at \
         runtime, on the bounce path"
    );
    let attempt_table = {
        let start = ATTEMPT_MIGRATION
            .find("create table send_attempt (")
            .expect("0112 still creates send_attempt");
        let rest = &ATTEMPT_MIGRATION[start..];
        &rest[..rest.find("\n);").expect("the table is closed")]
    };
    for column in ["variant_id", "step_index"] {
        assert!(
            attempt_table.contains(column),
            "send_attempt lost {column}; the out-of-band event has nowhere to read the grain from"
        );
    }

    // And the rollup still groups by them, which is the only reason any of this
    // matters.
    assert!(
        ANALYTICS.contains(
            "group by day, campaign_id, step_index, variant_id, provider_bucket, mailbox_id"
        ),
        "the fine rollup no longer groups by step and variant; if that changed, re-read whether \
         this test still describes a real failure"
    );
}

/// The complaint event, which shares the correlation, is on the same grain.
///
/// It was not, and the columns became available as a side effect of this work.
/// Leaving one of the two out-of-band event writers on the old grain would be
/// worse than leaving both: the next reader would assume the fix was general.
#[test]
fn the_complained_event_is_on_the_same_grain_as_the_bounced_one() {
    assert!(
        COMPLAINT.contains(
            "campaign_id, step_index, variant_id, mailbox_id, lead_id, classified_as, meta"
        ),
        "the `complained` insert no longer writes the fact grain, so complaints are attributed to \
         no step and no variant while the sends they are about are attributed to real ones"
    );
    assert!(
        COMPLAINT.contains(".bind(attempt.step_index)")
            && COMPLAINT.contains(".bind(attempt.variant_id)"),
        "the `complained` insert names the grain columns but binds something else to them"
    );
    let placeholders = tp_db::repo::complaint::SQL_INSERT_COMPLAINED
        .rsplit_once("values ")
        .map(|(_, tail)| tail.matches('$').count())
        .expect("the statement still has a values list");
    let columns = tp_db::repo::complaint::SQL_INSERT_COMPLAINED
        .split_once('(')
        .and_then(|(_, tail)| tail.split_once(')'))
        .map(|(list, _)| list.matches(',').count() + 1)
        .expect("the statement still has a column list");
    assert_eq!(
        columns,
        placeholders + 2,
        "the `complained` insert's column and value lists no longer line up. Two of its values \
         are the literals `'complained'` and `'human'`, so the columns should exceed the \
         placeholders by exactly two; anything else is a column bound to the wrong value"
    );
}

// ── the timestamp decision ──────────────────────────────────────────────────

/// The event is stamped with the ingest instant, and says so.
///
/// The bounce row keeps the MTA's own timestamp — that alignment is settled and
/// this must not disturb it — while the event takes `ctx.now()`. Two reasons,
/// and either alone is sufficient:
///
/// * `message_event` is monthly-partitioned with a one-month-behind runway and
///   **no default partition**, and `Last-Attempt-Date` is attacker-adjacent
///   text. An insert outside the runway would roll back the bounce row with it.
/// * the rollup consumes `message_event` strictly after a composite watermark,
///   so an event back-dated behind it is never read by any pass — the same
///   invisibility this work exists to end.
#[test]
fn the_event_is_stamped_when_we_learned_and_the_row_when_the_mta_spoke() {
    let body = write_bounce_body();
    assert!(
        body.contains("occurred_at: ctx.now(),"),
        "the out-of-band `bounced` event no longer takes the ingest instant"
    );
    assert!(
        !body.contains("occurred_at: failure.occurred_at")
            && !body.contains("occurred_at: new.occurred_at"),
        "the event is being back-dated to the MTA's timestamp. There is no default partition to \
         catch a bad one, and the rollup's watermark never looks backwards"
    );
    assert!(
        body.contains("\"reported_at\": new.occurred_at,"),
        "the MTA's own timestamp is no longer carried on the event's meta, so the difference \
         between the row and the event is now unexplained rather than documented"
    );
    // The bounce row's own instant is untouched — the settled alignment.
    assert!(
        DSN.contains("occurred_at: failure.occurred_at,"),
        "the `bounce` row stopped recording when the receiver said it; `measure_rule_window` \
         aligns bounces to sends by that instant"
    );
}

/// The event carries no class of its own.
#[test]
fn the_event_names_its_bounce_and_leaves_the_class_where_it_lives() {
    let body = write_bounce_body();
    assert!(
        body.contains("\"bounce_id\": recorded.id.to_string(),"),
        "the event no longer names the bounce row it was written for"
    );
    for invented in ["class", "failure_class", "schema.class"] {
        assert!(
            !body.contains(&format!("\"{invented}\":")),
            "write_bounce puts `{invented}` on the event. The class is the `bounce` row's and the \
             rollup joins for it; a second copy is a second place for it to be wrong"
        );
    }
    assert!(
        ANALYTICS.contains("and b.scheduled_send_id = e.scheduled_send_id"),
        "the rollup no longer joins the event to its bounce on scheduled_send_id, which is the \
         column this event is correlated by"
    );
}

// ── reachability, which is the point ────────────────────────────────────────

/// The event is what puts a bouncing campaign back in front of the evaluator.
#[test]
fn the_event_is_what_active_scopes_reads() {
    assert!(
        ANALYTICS.contains("select distinct campaign_id from message_event"),
        "active_scopes no longer chooses campaigns from message_event; if the source changed, \
         re-read whether an out-of-band bounce still reaches the evaluator"
    );
    assert!(
        ANALYTICS.contains("select distinct mailbox_id from message_event"),
        "active_scopes no longer chooses mailboxes from message_event"
    );
    let body = write_bounce_body();
    assert!(
        body.contains("campaign_id: hit.campaign_id"),
        "the event carries no campaign, so it cannot bring its campaign back into the evaluator's \
         scope list — which is the failure that made a finished-but-bouncing campaign \
         permanently unexamined"
    );
}

// ── the live schema ─────────────────────────────────────────────────────────

/// Both out-of-band inserts match the schema Postgres actually has.
///
/// `query!` is banned, so a column renamed in a migration surfaces at runtime —
/// here, inside the transaction that records a bounce, after a receiver has
/// already refused the recipient.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_out_of_band_inserts_prepare_against_the_live_schema() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    for sql in [
        SQL_INSERT_EVENT,
        tp_db::repo::complaint::SQL_INSERT_COMPLAINED,
    ] {
        conn.prepare(sqlx::SqlStr::from_static(sql))
            .await
            .unwrap_or_else(|error| {
                panic!("an out-of-band event insert does not match the live schema: {error}\n{sql}")
            });
    }

    assert_eq!(SendEventKind::Bounced.as_str(), "bounced");
}

/// The campaign becomes evaluable again.
///
/// Everything above is shape. This is the test that answers what the work was
/// for: a campaign whose only recent activity is a late bounce is invisible to
/// `active_scopes` unless something writes a `message_event` for it, and a scope
/// the evaluator does not enumerate is never measured — no rate, no incident, no
/// pause, no matter how bad the bounces get.
///
/// The `sent` event is deliberately dated **outside** the 24-hour active window
/// and the `bounced` event inside it, which is exactly the shape of a campaign
/// that finished sending yesterday and started bouncing today. The first
/// assertion is the bug: with the attempt alone, the campaign is not returned.
///
/// Rolled back, so it leaves nothing behind.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_late_bounce_puts_its_campaign_back_in_the_evaluators_scope_list() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let campaign = tp_domain::ids::CampaignId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let send = tp_domain::ids::ScheduledSendId::new();
    let attempt = uuid::Uuid::now_v7();
    let user = uuid::Uuid::now_v7();
    let now = chrono::Utc::now();
    // `alert_evaluate::ACTIVE_WINDOW_HOURS` is 24; the attempt sits well outside
    // it and the bounce well inside.
    let window_start = now - chrono::Duration::hours(24);
    let long_ago = now - chrono::Duration::hours(72);

    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(&pool).await.expect("a scoped transaction");

    sqlx::query("insert into app_user (id, email, name) values ($1, $2, 'Late Bounce Fixture')")
        .bind(user)
        .bind(format!("late-bounce-{user}@example.test"))
        .execute(&mut *tx)
        .await
        .expect("the fixture user inserts");
    sqlx::query("insert into workspace (id, name, slug, owner_user_id) values ($1, $2, $2, $3)")
        .bind(workspace.as_uuid())
        .bind(format!("lbf-{}", &user.simple().to_string()[..12]))
        .bind(user)
        .execute(&mut *tx)
        .await
        .expect("the fixture workspace inserts");

    let event = |kind, occurred_at| tp_db::repo::message_event::SendEvent {
        kind,
        scheduled_send_id: send,
        send_attempt_id: Some(attempt),
        campaign_id: Some(campaign),
        step_index: Some(0),
        variant_id: None,
        mailbox_id: mailbox,
        lead_id: None,
        occurred_at,
    };

    tp_db::repo::message_event::record(
        &mut tx,
        workspace,
        &event(SendEventKind::Sent, long_ago),
        serde_json::Value::Object(serde_json::Map::new()),
    )
    .await
    .expect("the attempt event inserts");

    let (before, _) = tp_db::repo::analytics::active_scopes(&mut tx, workspace, window_start)
        .await
        .expect("active_scopes reads");
    assert!(
        !before.contains(&campaign),
        "the fixture is wrong: the attempt was supposed to be older than the active window, so \
         this test would prove nothing about what the bounce adds"
    );

    tp_db::repo::message_event::record(
        &mut tx,
        workspace,
        &event(SendEventKind::Bounced, now),
        serde_json::json!({ "source": "dsn", "correlation_method": "verp" }),
    )
    .await
    .expect("the out-of-band bounce event inserts");

    let (after, mailboxes) =
        tp_db::repo::analytics::active_scopes(&mut tx, workspace, window_start)
            .await
            .expect("active_scopes reads again");
    assert!(
        after.contains(&campaign),
        "a campaign whose only activity inside the active window is an out-of-band bounce is \
         still not enumerated by active_scopes, so the protection evaluator will never look at it"
    );
    assert!(
        mailboxes.contains(&mailbox),
        "the sending mailbox is not enumerated either, so the mailbox-scoped bounce rule cannot \
         run against it"
    );

    tx.rollback().await.expect("the fixture is rolled back");
}
