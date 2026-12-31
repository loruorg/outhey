//! `deferred`: the kind three consumers read and nothing wrote.
//!
//! # The hole
//!
//! `message_event.kind` has admitted `'deferred'` since `0122_engagement.sql`,
//! and three things count it:
//!
//! * `Measures::deferred` — a column on all five `fact_daily*` tables, and the
//!   `deferral_rate` health signal (`0086_health_signals.sql`,
//!   `affects_rotation = true`);
//! * `Measures::throttle` — the same rows refined by
//!   `meta->>'failure_class' = 'throttle'`;
//! * `RuleWindow::deferred` — the numerator [`RateKind::Deferral`] reads for the
//!   `deferral_rate` and `throttle_rate` protection rules, and a field frozen
//!   onto the evidence snapshot of **every** incident this product opens.
//!
//! No code in the product wrote a row of that kind. Every one of those numbers
//! was therefore a constant zero, which does not read as "unmeasured" anywhere:
//! it reads as a sender with no deferrals at all, on a dashboard, on an
//! incident's frozen evidence, and to the rule that is supposed to notice a
//! provider throttling us before the throttle becomes a block.
//!
//! # What a deferral is, and what it deliberately is not
//!
//! The receiver answered with a **transient primary reply code**. The gate is
//! the code and not `Classification::is_retryable()`, because the two disagree
//! in both directions and only one of them is a fact the receiver stated — see
//! `sending::Deferral`, which owns the rule and is exercised in this file
//! through its public constructor.
//!
//! # Where it is written
//!
//! Inside `SendingService::mark_failed`'s transaction, beside the `sent` event.
//! That is not a convenience: `RuleWindow::deferred`'s denominator is that very
//! `sent` row, and `mark_failed`'s compare-and-swap is the only guard against a
//! retried job counting one deferral twice — `message_event` is append-only and
//! has no unique index to fall back on the way `bounce` does.
//!
//! Some of this executes and some of it is source shape.
//!
//! # What is still not proven
//!
//! Recorded here rather than in a test. This file used to end in a
//! `what_these_tests_do_not_prove_is_stated_out_loud` test whose whole body was
//! an `eprintln!` — it asserted nothing, so it passed unconditionally, and
//! libtest captures the output of passing tests, so the notice was never
//! delivered on any run that did not pass `--nocapture`.
//!
//! * The deferral *gate* and the classifier feeding it execute here; everything
//!   about **where the row is written** is source shape.
//! * One database-gated test measures the numerator. On a plain `cargo test` it
//!   is reported as ignored, so no `deferred` row is inserted and
//!   `RuleWindow::deferred` is not seen to move.
//! * No test in this file covers either of these: an out-of-band
//!   `Action: delayed` DSN is still recorded as nothing (`jobs::bounce_dsn`'s
//!   header says why — there is no idempotency key for it), and the
//!   `fact_daily` rollup has never been run over an event this code wrote.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::services::sending::Deferral;
use tp_db::repo::message_event::SendEventKind;
use tp_domain::smtp::classify::{Classification, Stage, classify};
use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};

const SENDING: &str = include_str!("../crates/tp-app/src/services/sending.rs");
const SEND: &str = include_str!("../crates/tp-app/src/services/send.rs");
const ANALYTICS: &str = include_str!("../crates/tp-db/src/repo/analytics.rs");
const ALERTS: &str = include_str!("../crates/tp-app/src/jobs/alert_evaluate.rs");
const ENGAGEMENT: &str = include_str!("../migrations/0122_engagement.sql");
const PROTECTION: &str = include_str!("../migrations/0110_protection_incident.sql");

/// The `create table message_event ( … )` block of `0122`, sliced rather than
/// grepped: `kind` is a column name on other tables in the same migration.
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

/// The body of `measure_rule_window`.
fn window_fn() -> &'static str {
    let start = ANALYTICS
        .find("pub async fn measure_rule_window(")
        .expect("measure_rule_window still exists");
    let rest = &ANALYTICS[start..];
    let end = rest
        .find("\n/// ")
        .expect("another documented item follows measure_rule_window");
    &rest[..end]
}

fn verdict_for(code: u16, text: &str) -> tp_domain::smtp::classify::Verdict {
    classify(
        ReplyCode::new(code),
        EnhancedStatus::find_in(text),
        text,
        Stage::RcptTo,
    )
}

// ── the gate, executed ──────────────────────────────────────────────────────

/// Only a transient reply is a deferral.
///
/// The break this catches: widening the range to `5xx`. Every hard bounce would
/// then also become a `deferred` event, `deferral_rate` would carry the bounce
/// rate as well as its own, and a mailbox would be reduced or quarantined for
/// mailing a dead address.
#[test]
fn only_a_four_x_x_reply_becomes_a_deferral() {
    for code in [400, 421, 450, 451, 452, 471, 499] {
        assert!(
            Deferral::from_reply(Some(code), None, None).is_some(),
            "{code} is a transient reply and is not being counted as a deferral"
        );
    }
    for code in [250, 354, 399, 500, 550, 552, 599] {
        assert!(
            Deferral::from_reply(Some(code), None, None).is_none(),
            "{code} is not a transient reply and is being counted as one"
        );
    }
}

/// A conversation that produced no reply produces no deferral.
///
/// The trap: `classify_wire` labels a local conversation timeout `soft` and
/// `retryable` with no code at all. A gate written on the classification rather
/// than on the reply would record our own network as the receiver deferring us
/// — and `throttle_rate` acts on that number.
#[test]
fn a_missing_reply_code_is_never_a_deferral_however_it_was_classified() {
    for class in [None, Some("soft"), Some("throttle"), Some("protocol")] {
        assert!(
            Deferral::from_reply(None, class, None).is_none(),
            "a reply that never arrived was recorded as a deferral because it classified as \
             {class:?}"
        );
    }
    assert!(
        SEND.contains("classification: Some(\"soft\".to_owned())"),
        "the timeout branch of classify_wire no longer classifies itself `soft`; if that changed, \
         re-read whether this test still describes a real trap"
    );
}

// ── the throttle signal, end to end through the real classifier ─────────────

/// A real rate-limit reply reaches `failure_class = "throttle"` — and reaches
/// nothing else.
///
/// This is the whole `THROTTLED` rule in one assertion. `bounce::schema_class`
/// refuses a throttle on purpose ("a throttle is a capacity signal about *us*"),
/// so before this change a rate limit produced **no** row anywhere that any
/// rate could see: not a `bounce`, and not a `message_event`. The provider
/// telling us to slow down was, to every measurement in the product, silence.
#[test]
fn a_rate_limited_reply_becomes_a_throttle_and_not_a_bounce() {
    let verdict = verdict_for(451, "4.7.28 unusual rate of mail originating from your ip");
    assert_eq!(
        verdict.classification,
        Classification::Throttle,
        "the classifier no longer reads 4.7.28 as a throttle"
    );
    assert!(
        tp_db::repo::bounce::schema_class(&verdict).is_none(),
        "a throttle became a bounce; suppressing a lead because we sent too fast is the failure \
         `schema_class` refuses on purpose"
    );

    let deferral = Deferral::from_reply(
        Some(451),
        Some(verdict.classification.code()),
        verdict.enhanced.map(|_| "4.7.28"),
    )
    .expect("451 is a transient reply");
    assert_eq!(
        deferral.failure_class,
        Some("throttle"),
        "the deferral no longer carries the classifier's own word, so `Measures::throttle` — \
         `kind = 'deferred' and meta->>'failure_class' = 'throttle'` — stays zero while the \
         provider throttles us"
    );
}

/// A soft bounce is *both* a deferral and a bounce, and that is not double
/// counting.
///
/// They land in disjoint measures: `deferred`/`throttle` on one side, the bounce
/// taxonomy on the other, and `attempted` under both. No rate has this event on
/// both sides of its division bar.
#[test]
fn a_soft_bounce_is_counted_as_a_deferral_and_as_a_soft_bounce_separately() {
    let verdict = verdict_for(452, "4.2.2 over quota");
    let schema = tp_db::repo::bounce::schema_class(&verdict).expect("4.2.2 is a bounce");
    assert_eq!(schema.class, "soft");
    assert!(Deferral::from_reply(Some(452), Some(verdict.classification.code()), None).is_some());

    // The disjointness, read off the rollup rather than asserted from memory.
    assert!(
        ANALYTICS.contains("count(*) filter (where kind = 'deferred')::int  as deferred"),
        "the rollup's `deferred` measure no longer counts the kind this writes"
    );
    assert!(
        ANALYTICS.contains("count(*) filter (where bounce_class = 'soft')::int as soft_bounce"),
        "the rollup's `soft_bounce` measure no longer comes from the bounce class"
    );
    assert!(
        !ANALYTICS.contains("kind = 'deferred')::int as soft_bounce"),
        "`soft_bounce` is now counting deferred events; one refusal would move two measures that \
         are supposed to be independent"
    );
}

// ── the string, cross-checked against every reader ──────────────────────────

/// The Rust constant and every SQL literal that reads it agree.
///
/// `query!` is banned, so nothing in the compiler connects `SendEventKind` to
/// the four places this string appears. A rename on either side is a numerator
/// that reads zero and a rail that never fires — silently, because zero is what
/// a healthy sender looks like.
#[test]
fn every_reader_of_this_kind_spells_it_the_way_the_writer_does() {
    let kind = SendEventKind::Deferred.as_str();
    assert_eq!(kind, "deferred");

    let quoted = format!("'{kind}'");
    // 1. the check constraint that admits the row at all.
    let block = message_event_block();
    let at = block.find("kind").expect("kind is still a column");
    assert!(
        block[at..].contains(&quoted),
        "0122's kind check constraint no longer admits {quoted}; every deferral would fail at \
         insert time, inside the transaction that records the send's outcome"
    );
    // 2. the failure-first index, which is the default view of the message log.
    assert!(
        ENGAGEMENT.contains("where kind in ('failed','bounced','complained','deferred')"),
        "the failure-first partial index no longer covers deferred events, so the operator's \
         default message-log view will sequential-scan a partitioned table to find them"
    );
    // 3. the fine rollup.
    assert!(
        ANALYTICS.contains(&format!(
            "count(*) filter (where kind = {quoted})::int  as deferred"
        )),
        "the rollup no longer counts {quoted} into `Measures::deferred`"
    );
    assert!(
        ANALYTICS.contains(&format!("count(*) filter (where kind = {quoted}\n")),
        "the rollup's `throttle` filter no longer keys on {quoted}"
    );
    // 4. the rule window the auto-pause divides.
    assert!(
        window_fn().contains(&format!("d.kind = {quoted}")),
        "measure_rule_window's deferral CTE no longer selects {quoted}, so `RuleWindow::deferred` \
         is fed by nothing again"
    );
}

/// The sub-measure key is the classifier's own word, in both places.
#[test]
fn the_throttle_sub_measure_reads_the_key_the_event_writes() {
    assert!(
        ANALYTICS.contains("and failure_class = 'throttle')::int as throttle"),
        "the rollup's throttle filter is gone or renamed"
    );
    assert!(
        ANALYTICS.contains("e.meta->>'failure_class'"),
        "the rollup no longer reads `failure_class` off the event's meta"
    );
    assert!(
        SENDING.contains("meta.insert(\"failure_class\".to_owned(), class.into());"),
        "the deferral no longer writes `failure_class` into its meta under that key"
    );
    assert_eq!(
        Classification::Throttle.code(),
        "throttle",
        "the classifier renamed its throttle; the rollup filter matches a string nothing writes"
    );
}

// ── the production caller ───────────────────────────────────────────────────

/// The wire path builds a deferral and hands it to the outcome write.
///
/// A `SendEventKind` variant with no caller is exactly the defect that left
/// `Bounced` stranded before it. This asserts the path exists from the SMTP
/// verdict to the insert.
#[test]
fn the_refused_branch_of_the_send_path_builds_the_deferral() {
    let start = SEND
        .find("async fn commit_outcome(")
        .expect("commit_outcome still exists");
    let rest = &SEND[start..];
    let end = rest
        .find("\n    // ── the ceiling")
        .expect("the ceiling section still follows commit_outcome");
    let body = &rest[..end];

    let refused = body
        .find("WireKind::Refused")
        .expect("the refused branch exists");
    let unknown = body
        .find("WireKind::Unknown")
        .expect("the unknown branch exists");
    let arm = &body[refused..unknown];
    assert!(
        arm.contains("Deferral::from_reply("),
        "the refused branch no longer builds a deferral from the wire verdict. `deferred` then \
         has no writer, and `RuleWindow::deferred` — the numerator of `deferral_rate` and \
         `throttle_rate` — is a constant zero"
    );
    assert!(
        arm.contains("verdict.smtp_code")
            && arm.contains("verdict.classification.as_deref()")
            && arm.contains("verdict.enhanced.as_deref()"),
        "the deferral is no longer built from what the receiver actually said: {arm}"
    );

    // And the branches that must *not* build one.
    let accepted = &body[..refused];
    assert!(
        !accepted.contains("Deferral"),
        "the accepted branch builds a deferral; a `2xx` is not a deferral by any reading"
    );
    let unknown_arm = &body[unknown..];
    assert!(
        !unknown_arm.contains("Deferral"),
        "the post-dot-silence branch builds a deferral. There is no reply code there by \
         construction — that is what makes it indeterminate — so this could only be a guess"
    );
}

/// The event carries the same attribution as the attempt it is measured against.
///
/// `fact_daily`'s grain is `(day, campaign_id, step_index, variant_id,
/// provider_bucket, mailbox_id)`. A deferral stamped differently from its `sent`
/// row lands in a different fact row, where the two can never divide into each
/// other. `SentAttribution::event` is the one constructor for every kind
/// precisely so this cannot drift.
#[test]
fn the_deferral_is_stamped_with_the_attempts_own_attribution() {
    assert!(
        SENDING.contains("let deferred = attribution.zip(deferral).map(|(who, deferral)| {"),
        "the deferral is no longer built from the same `SentAttribution` the `sent` event was \
         built from"
    );
    assert!(
        SENDING.contains(
            "who.event(\n                    message_event_repo::SendEventKind::Deferred,"
        ),
        "the deferral no longer goes through `SentAttribution::event`, which is the one place \
         that keeps every kind on one grain"
    );
    // `zip` is the load-bearing word: no attribution, no deferral.
    assert!(
        !SENDING.contains("deferral.map(|deferral|"),
        "the deferral can now be written without an attribution. The pre-socket paths pass \
         `attribution: None` because nothing was offered to a receiver; a deferral there would be \
         a numerator with no denominator, and an event with no `campaign_id` also drops its \
         campaign out of `analytics::active_scopes` entirely"
    );
}

/// The rule that reads this numerator exists and is seeded.
#[test]
fn the_rule_this_numerator_feeds_is_a_shipped_one() {
    assert!(
        ALERTS.contains("Self::Deferral => window.deferred,"),
        "no protection rule reads `RuleWindow::deferred` any more; if that is deliberate, the \
         event this file is about needs a different justification"
    );
    assert!(
        ALERTS.contains(
            "\"deferral_rate\" | \"throttle_rate\" => Some(Self::Rate(RateKind::Deferral))"
        ),
        "the deferral signals are no longer parsed, so a workspace rule using them would be \
         reported unmeasurable rather than measured"
    );
    assert!(
        PROTECTION.contains("'throttle_rate', 'duration_seconds'"),
        "the shipped THROTTLED rule is gone from 0110"
    );
    assert!(
        ALERTS.contains("\"deferred\": measurement.window.map(|w| w.deferred),"),
        "the deferral count is no longer frozen onto incident evidence. It appears on the \
         evidence of *every* incident, not just a deferral one, and it read zero on all of them"
    );
}

// ── the database-gated half ─────────────────────────────────────────────────

/// The numerator actually moves.
///
/// Everything above this line is shape. This is the only test in the file that
/// answers the question the work was for: *does writing this row change the
/// number the auto-pause divides?* It seeds one workspace, writes one `sent`
/// event and measures — expecting `sample = 1, deferred = 0` — then writes the
/// `deferred` event for the same attempt and measures again, expecting
/// `deferred = 1` against the same unchanged sample.
///
/// Both halves matter. A deferral that moved the *sample* would be counting
/// itself as a transmission and diluting every other rate on the same window.
///
/// The whole thing runs in a transaction that is rolled back, so it leaves
/// nothing behind and can run against a shared database.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_deferred_event_moves_the_rule_windows_numerator_and_not_its_sample() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let send = tp_domain::ids::ScheduledSendId::new();
    let attempt = uuid::Uuid::now_v7();
    let user = uuid::Uuid::now_v7();
    let now = chrono::Utc::now();

    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut tx = scope.begin(&pool).await.expect("a scoped transaction");

    // ── fixture ─────────────────────────────────────────────────────────────
    sqlx::query("insert into app_user (id, email, name) values ($1, $2, 'Deferral Fixture')")
        .bind(user)
        .bind(format!("deferral-{user}@example.test"))
        .execute(&mut *tx)
        .await
        .expect("the fixture user inserts");
    sqlx::query("insert into workspace (id, name, slug, owner_user_id) values ($1, $2, $2, $3)")
        .bind(workspace.as_uuid())
        .bind(format!("dfr-{}", &user.simple().to_string()[..12]))
        .bind(user)
        .execute(&mut *tx)
        .await
        .expect("the fixture workspace inserts");

    let event = |kind| tp_db::repo::message_event::SendEvent {
        kind,
        scheduled_send_id: send,
        send_attempt_id: Some(attempt),
        campaign_id: None,
        step_index: None,
        variant_id: None,
        mailbox_id: mailbox,
        lead_id: None,
        occurred_at: now,
    };

    // ── the denominator alone ───────────────────────────────────────────────
    tp_db::repo::message_event::record(
        &mut tx,
        workspace,
        &event(SendEventKind::Sent),
        serde_json::Value::Object(serde_json::Map::new()),
    )
    .await
    .expect("the attempt event inserts");

    let before = tp_db::repo::analytics::measure_rule_window(
        &mut tx,
        workspace,
        tp_db::repo::analytics::RuleScope::Mailbox(mailbox),
        200,
    )
    .await
    .expect("the rule window measures");
    assert_eq!(before.sample, 1, "the attempt is the denominator");
    assert_eq!(
        before.deferred, 0,
        "nothing has deferred yet and the numerator already reads non-zero"
    );

    // ── the numerator ───────────────────────────────────────────────────────
    tp_db::repo::message_event::record(
        &mut tx,
        workspace,
        &event(SendEventKind::Deferred),
        serde_json::json!({ "failure_class": "throttle", "smtp_code": 451 }),
    )
    .await
    .expect("the deferral event inserts; if this fails, the kind or the partition runway refused");

    let after = tp_db::repo::analytics::measure_rule_window(
        &mut tx,
        workspace,
        tp_db::repo::analytics::RuleScope::Mailbox(mailbox),
        200,
    )
    .await
    .expect("the rule window measures again");
    assert_eq!(
        after.deferred, 1,
        "the `deferred` event did not reach `RuleWindow::deferred`, which is the numerator the \
         deferral_rate and throttle_rate rules divide"
    );
    assert_eq!(
        after.sample, before.sample,
        "the deferral counted itself as a transmission. It is not one: the sample must stay the \
         attempts, or every other rate measured over this window is diluted"
    );
    assert!(
        after.deferred <= after.sample,
        "the numerator escaped its denominator and the rate can now exceed 1"
    );

    tx.rollback().await.expect("the fixture is rolled back");
}
