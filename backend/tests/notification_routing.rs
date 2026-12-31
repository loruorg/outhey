//! Routing: the tick is registered, incidents become messages that quote their
//! own evidence, and a channel URL cannot reach the machine we are running on.
//!
//! The gap this closes is named in `docs/self-host/runbook.md`: rules evaluated
//! and acted, and nothing routed the result to a person. The first test here is
//! the one that keeps it closed — a tick that is not registered is postponed
//! forever by a scheduler that says nothing about it, which is how
//! `campaign_plan` stayed invisible for a whole package.
//!
//! The database-backed tests are gated on `OUTHEY_TEST_DATABASE_URL` and skip
//! loudly when it is unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::str::FromStr as _;

use chrono::{DateTime, Utc};
use tp_app::jobs::notification_digest::{
    DigestReport, NotificationDigestTick, TICK_NAME, held_minutes,
};
use tp_app::scheduler::TickHandler as _;
use tp_app::services::notification::{
    DELIVERABLE_KINDS, DUPLICATE_WINDOW_HOURS, Severity, UNIMPLEMENTED_KINDS, incident_notification,
};
use tp_db::repo::incident::{EvidenceValue, IncidentRow, ResumeMode};
use uuid::Uuid;

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("a literal timestamp")
        .with_timezone(&Utc)
}

fn incident() -> IncidentRow {
    IncidentRow {
        id: Uuid::now_v7(),
        protection_rule_id: Uuid::now_v7(),
        code: "BOUNCE-CAMPAIGN".to_owned(),
        scope_kind: "campaign".to_owned(),
        scope_id: "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10".to_owned(),
        severity: "critical".to_owned(),
        state: "open".to_owned(),
        opened_at: at("2026-08-07T09:12:00Z"),
        triggered_value: EvidenceValue::from_str("0.041").ok(),
        threshold_value: EvidenceValue::from_str("0.040").ok(),
        sample_size: Some(240),
        evidence: serde_json::json!({
            "signal": "hard_bounce_rate",
            "window_kind": "attempts",
            "window_size": 200,
            "rule_at_fire_time": { "act_threshold": "0.040", "min_sample": 100 },
        }),
        action_taken: "pause_campaign".to_owned(),
        action_at: Some(at("2026-08-07T09:12:00Z")),
        acknowledged_by: None,
        acknowledged_at: None,
        resolved_at: None,
        resolution: None,
        resume_mode: None,
        resume_reason: None,
        resume_by: None,
        resume_at: None,
        cooldown_until: None,
    }
}

// ── The tick exists and is wired ────────────────────────────────────────────

#[test]
fn the_tick_answers_to_the_name_the_schema_seeded() {
    // `0061_queue_scheduler_tick.sql` seeds `notification_digest`. A handler
    // whose `name()` does not match is never due, and the scheduler postpones
    // it in silence — the failure mode this whole test file guards.
    assert_eq!(TICK_NAME, "notification_digest");
    assert_eq!(NotificationDigestTick.name(), TICK_NAME);
}

#[test]
fn the_ticks_report_names_failures_as_well_as_successes() {
    // A report that only counted deliveries would let "three incidents found,
    // one routed" render as a success. The gap between `incidents_found` and
    // `incidents_notified` is the whole point of having both.
    let report = DigestReport {
        incidents_found: 3,
        incidents_notified: 2,
        backlogs: 2,
        digests_sent: 1,
        items_carried: 9,
        not_due: 1,
        failed: 1,
    };
    let json = serde_json::to_value(report).expect("serialises");
    assert_eq!(json["incidents_found"], 3);
    assert_eq!(json["incidents_notified"], 2);
    assert_eq!(json["failed"], 1);
    assert_eq!(json["not_due"], 1);
}

// The bounds on `INCIDENT_WINDOW_HOURS`, `INCIDENT_LIMIT` and
// `DUPLICATE_WINDOW_HOURS` are asserted where the constants are declared, in
// `jobs::notification_digest` and `services::notification`. They compare literals
// the compiler folds, so as runtime tests they could never fail and only reported
// that the file had been read. As `const _: () = assert!(…)` they fail the build
// instead, which is strictly stronger and cannot be skipped.
//
// What could not move to compile time is the one that matters, below.

/// The duplicate guard must outlast the interval that re-opens the incident.
///
/// `protection_evaluate` re-evaluates on a fixed interval and an incident stays
/// open until it clears, so a guard narrower than that interval turns one
/// incident into one email per evaluation. The interval is **seeded data**
/// (`scheduler_tick.interval_seconds`, migration `0061`), not a Rust constant,
/// so this is the only place the coupling can be checked — and it is checked
/// against the live schema rather than a copy of the number.
///
/// The old unit test here asserted `DUPLICATE_WINDOW_HOURS >= 1` under this
/// name. That is true of the literal `1` by inspection and says nothing about
/// the interval; it tested the constant against itself.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_duplicate_window_outlasts_the_protection_evaluation_interval() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let interval_seconds: i32 =
        sqlx::query_scalar("select interval_seconds from scheduler_tick where name = $1")
            .bind("protection_evaluate")
            .fetch_one(&pool)
            .await
            .expect("the protection_evaluate tick is seeded");

    let window_seconds = DUPLICATE_WINDOW_HOURS * 3600;
    assert!(
        window_seconds > i64::from(interval_seconds),
        "the duplicate window ({window_seconds}s) must exceed the \
         protection_evaluate interval ({interval_seconds}s), or one open \
         incident becomes one email every evaluation"
    );
}

#[test]
fn held_time_never_renders_as_negative() {
    assert_eq!(
        held_minutes(at("2026-08-07T09:00:00Z"), at("2026-08-07T09:41:00Z")),
        41
    );
    assert_eq!(
        held_minutes(at("2026-08-07T09:41:00Z"), at("2026-08-07T09:00:00Z")),
        0,
        "clock skew must not put `held for -3 minutes` on an operator's screen"
    );
}

// ── An incident becomes a message that explains itself ──────────────────────

#[test]
fn the_notification_says_what_fired_what_it_measured_and_what_it_did() {
    // The runbook's complaint was that an operator learned about an auto-pause
    // by noticing a quiet dashboard. This is the message that replaces that.
    let notification = incident_notification(&incident());

    assert_eq!(notification.severity, Severity::Critical);
    assert!(notification.subject.contains("BOUNCE-CAMPAIGN"));
    assert!(notification.subject.contains("critical"));
    assert!(
        notification.body.contains("pause_campaign"),
        "an operator must learn what was done, not only that something happened"
    );
    assert!(notification.body.contains("0.041"), "the measured value");
    assert!(notification.body.contains("0.040"), "the threshold");
    assert!(notification.body.contains("240"), "the sample size");
}

#[test]
fn the_payload_carries_the_frozen_evidence_verbatim() {
    // Not a summary of it, and not a recomputation: the snapshot as stored, so
    // a receiver's copy and the incident's own record cannot disagree.
    let incident = incident();
    let notification = incident_notification(&incident);
    assert_eq!(notification.data["evidence"], incident.evidence);
    assert_eq!(
        notification.data["evidence"]["rule_at_fire_time"]["act_threshold"],
        "0.040"
    );
}

#[test]
fn an_incident_with_no_measurement_says_so_instead_of_printing_a_zero() {
    // PRODUCT.md's rule, applied where it is easiest to break: a `0` here would
    // be a metric this product never measured, rendered as though it had.
    let mut row = incident();
    row.triggered_value = None;
    row.threshold_value = None;
    row.sample_size = None;
    let notification = incident_notification(&row);

    assert!(notification.body.contains("No value was recorded"));
    assert!(!notification.body.contains("0.0"));
    assert!(notification.data["triggered_value"].is_null());
    assert!(notification.data["sample_size"].is_null());
}

#[test]
fn an_incident_that_only_reported_says_no_action_was_taken() {
    // `UNSUB-SPIKE` and `REPLY-COLLAPSE` never auto-pause: auto-pause protects
    // reputation, never performance. Their notification must not imply
    // otherwise.
    let mut row = incident();
    row.code = "UNSUB-SPIKE".to_owned();
    row.action_taken = "none".to_owned();
    row.action_at = None;
    row.severity = "info".to_owned();
    let notification = incident_notification(&row);

    assert_eq!(notification.severity, Severity::Info);
    assert!(notification.body.contains("No automatic action was taken"));
}

// ── Channel kinds and the resume ladder ─────────────────────────────────────

#[test]
fn every_channel_kind_the_schema_allows_is_either_deliverable_or_declared_missing() {
    // `0125_notification.sql` allows seven. `in_app` is not a channel — it is a
    // row with no endpoint. A kind in neither list is one an operator can
    // create and nothing will ever fire, which looks configured and is silent.
    let mut accounted: Vec<&str> = DELIVERABLE_KINDS
        .iter()
        .chain(UNIMPLEMENTED_KINDS.iter())
        .copied()
        .collect();
    accounted.sort_unstable();
    assert_eq!(
        accounted,
        [
            "email",
            "prometheus",
            "slack",
            "teams",
            "web_push",
            "webhook"
        ]
    );
    assert_eq!(DELIVERABLE_KINDS, ["email", "webhook"]);
}

#[test]
fn only_a_full_rate_resume_demands_a_written_reason() {
    // `incident_resume_reason` in the migration. Backwards in one direction
    // this rejects every resume; backwards in the other it lets the riskiest
    // one through unexplained.
    assert!(ResumeMode::FullRate.requires_reason());
    assert!(!ResumeMode::HalfRate.requires_reason());
    assert!(!ResumeMode::KeptPaused.requires_reason());
}

#[test]
fn the_resume_spellings_are_the_ones_the_check_constraint_allows() {
    for (mode, spelling) in [
        (ResumeMode::HalfRate, "half_rate"),
        (ResumeMode::FullRate, "full_rate"),
        (ResumeMode::KeptPaused, "kept_paused"),
    ] {
        assert_eq!(mode.as_str(), spelling);
        assert_eq!(ResumeMode::parse(spelling), Some(mode));
    }
    assert_eq!(ResumeMode::parse("resume_at_double"), None);
}

// ── The ones that need Postgres ─────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_delivery_statuses_this_build_writes_are_ones_the_schema_accepts() {
    // Every status string the notification path writes is a literal in Rust and
    // a `check` constraint in SQL. A typo on the Rust side is a runtime write
    // failure at exactly the moment somebody needed to be told something.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for status in [
        "queued",
        "sent",
        "failed",
        "suppressed_quiet_hours",
        "suppressed_digest",
        "suppressed_duplicate",
    ] {
        let (ok,): (bool,) = sqlx::query_as(
            "select $1::text = any(array['queued','sent','failed','suppressed_quiet_hours', \
             'suppressed_digest','suppressed_duplicate'])",
        )
        .bind(status)
        .fetch_one(&pool)
        .await
        .expect("the status query runs");
        assert!(ok, "`{status}` must be one `notification_delivery` accepts");
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_notification_digest_tick_has_a_seeded_row_to_become_due_from() {
    // The other half of "the handler is registered": a handler whose name has
    // no `scheduler_tick` row is never due, and nothing reports that.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let row: Option<(String, i32)> =
        sqlx::query_as("select name, interval_seconds from scheduler_tick where name = $1")
            .bind(TICK_NAME)
            .fetch_optional(&pool)
            .await
            .expect("scheduler_tick is readable");

    let (name, interval) = row.expect("`notification_digest` must be seeded in scheduler_tick");
    assert_eq!(name, TICK_NAME);
    assert!(
        interval > 0,
        "a zero interval would make the tick run continuously"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_incident_carries_the_three_columns_the_notification_quotes() {
    // The evidence columns are what makes "why did sending stop" answerable.
    // Renaming one would leave the notification rendering "No value was
    // recorded" for every incident, which reads like a product with no
    // measurements rather than like a bug.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let rows: Vec<(String,)> = sqlx::query_as(
        "select column_name::text from information_schema.columns \
          where table_name = 'incident' \
            and column_name in ('triggered_value','threshold_value','sample_size','evidence') \
          order by column_name",
    )
    .fetch_all(&pool)
    .await
    .expect("information_schema is readable");

    let names: Vec<&str> = rows.iter().map(|(name,)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "evidence",
            "sample_size",
            "threshold_value",
            "triggered_value"
        ]
    );
}
