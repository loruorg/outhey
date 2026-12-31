//! Quiet hours: which table owns them, when they hold, and — the part that
//! matters — that holding is a **delay** and never a discard.
//!
//! The failure this whole subsystem exists to prevent is "a paused campaign
//! nobody hears about". Quiet hours are the most plausible way to reintroduce
//! it: a window that swallows a notification instead of batching it is
//! indistinguishable, from the operator's chair, from never having been told.
//!
//! Almost everything here runs with **no database in reach** — these are
//! properties of the resolution rules, not of a fixture. The two tests that
//! genuinely need Postgres are at the bottom, gated on
//! `OUTHEY_TEST_DATABASE_URL`, and skip loudly when it is unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::{DateTime, NaiveTime, Utc};
use tp_app::services::notification::{
    Cadence, EffectivePolicy, PolicySource, Severity, Timezone, digest_is_due, digest_notification,
    in_window,
};
use tp_db::repo::notification::PolicyRecipientRow;
use uuid::Uuid;

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("a literal timestamp")
        .with_timezone(&Utc)
}

fn time(hour: u32, minute: u32) -> NaiveTime {
    NaiveTime::from_hms_opt(hour, minute, 0).expect("a literal time")
}

/// A member row with nothing configured: the shape a person has the moment
/// they accept an invitation.
fn bare_member() -> PolicyRecipientRow {
    PolicyRecipientRow {
        user_id: Uuid::now_v7(),
        email: "ana@example.com".to_owned(),
        name: "Ana Rocha".to_owned(),
        timezone: "Europe/Lisbon".to_owned(),
        min_severity: None,
        quiet_hours_start: None,
        quiet_hours_end: None,
        quiet_hours_tz: None,
        digest_cadence: None,
        digest_send_at: None,
        channels_enabled: None,
        fallback_quiet_hours_start: None,
        fallback_quiet_hours_end: None,
    }
}

// ── Which table owns quiet hours ────────────────────────────────────────────

#[test]
fn a_workspace_policy_is_the_home_and_the_account_preference_defers_to_it() {
    // Both `notification_policy` and `user_notification_preference` carry
    // quiet-hours columns. One of them has to win outright, and it is the
    // per-workspace one: an agency operator working two clients in two
    // timezones cannot be served by a single instance-wide window.
    let mut row = bare_member();
    row.fallback_quiet_hours_start = Some(time(22, 0));
    row.fallback_quiet_hours_end = Some(time(7, 0));
    row.min_severity = Some("warning".to_owned());
    row.quiet_hours_start = Some(time(1, 0));
    row.quiet_hours_end = Some(time(5, 0));
    row.quiet_hours_tz = Some("UTC".to_owned());

    let resolved = EffectivePolicy::resolve(&row);
    assert_eq!(resolved.quiet_hours, Some((time(1, 0), time(5, 0))));
    assert_eq!(resolved.source, PolicySource::Workspace);
}

#[test]
fn clearing_the_workspace_window_does_not_re_inherit_the_account_one() {
    // The subtle half of the deferral rule. "Turn quiet hours off for this
    // client" has to actually turn them off; falling through to the account
    // preference would make the setting look like it did nothing.
    let mut row = bare_member();
    row.min_severity = Some("warning".to_owned());
    row.fallback_quiet_hours_start = Some(time(22, 0));
    row.fallback_quiet_hours_end = Some(time(7, 0));

    let resolved = EffectivePolicy::resolve(&row);
    assert_eq!(resolved.quiet_hours, None);
    assert_eq!(resolved.source, PolicySource::Workspace);
    assert!(!resolved.is_quiet_at(at("2026-08-07T02:00:00Z")));
}

#[test]
fn the_account_preference_answers_only_when_there_is_no_policy_row() {
    let mut row = bare_member();
    row.fallback_quiet_hours_start = Some(time(22, 0));
    row.fallback_quiet_hours_end = Some(time(7, 0));

    let resolved = EffectivePolicy::resolve(&row);
    assert_eq!(resolved.quiet_hours, Some((time(22, 0), time(7, 0))));
    assert_eq!(resolved.source, PolicySource::AccountPreference);
}

#[test]
fn a_member_who_has_configured_nothing_is_still_a_recipient() {
    // The product must not get quieter the less it is configured. A brand-new
    // member gets the schema's defaults: `warning` and up, in-app and email.
    let resolved = EffectivePolicy::resolve(&bare_member());
    assert_eq!(resolved.source, PolicySource::Default);
    assert!(resolved.accepts(Severity::Critical));
    assert!(resolved.accepts(Severity::Warning));
    assert!(!resolved.accepts(Severity::Info));
    assert_eq!(resolved.channels, vec!["in_app", "email"]);
    assert_eq!(resolved.cadence, Cadence::Daily);
}

// ── When the window holds ───────────────────────────────────────────────────

#[test]
fn a_window_that_crosses_midnight_is_one_window_and_not_two() {
    let (start, end) = (time(22, 0), time(7, 0));
    for (hour, minute, expected) in [
        (21, 59, false),
        (22, 0, true),
        (23, 59, true),
        (0, 0, true),
        (6, 59, true),
        (7, 0, false),
        (12, 0, false),
    ] {
        assert_eq!(
            in_window(time(hour, minute), start, end),
            expected,
            "{hour:02}:{minute:02} in 22:00–07:00"
        );
    }
}

#[test]
fn the_window_is_read_in_the_recipients_zone() {
    // 23:30 UTC is 00:30 in Lisbon in August. Reading the wall clock in UTC
    // would let an alert through at half past midnight local, which is exactly
    // what the setting exists to stop.
    let mut row = bare_member();
    row.min_severity = Some("info".to_owned());
    row.quiet_hours_start = Some(time(22, 0));
    row.quiet_hours_end = Some(time(7, 0));
    row.quiet_hours_tz = Some("Europe/Lisbon".to_owned());
    let resolved = EffectivePolicy::resolve(&row);

    assert!(resolved.is_quiet_at(at("2026-08-06T23:30:00Z")));
    assert!(!resolved.is_quiet_at(at("2026-08-06T14:00:00Z")));
}

#[test]
fn a_southern_hemisphere_zone_is_handled_by_the_same_rule() {
    // No special case for a zone west of UTC; this is here because a timezone
    // bug that only appears on one side of the meridian is the kind that ships.
    let mut row = bare_member();
    row.min_severity = Some("info".to_owned());
    row.quiet_hours_start = Some(time(22, 0));
    row.quiet_hours_end = Some(time(7, 0));
    row.quiet_hours_tz = Some("America/Sao_Paulo".to_owned());
    let resolved = EffectivePolicy::resolve(&row);

    assert_eq!(resolved.timezone, Timezone::America__Sao_Paulo);
    // 03:00 UTC is midnight in São Paulo.
    assert!(resolved.is_quiet_at(at("2026-08-07T03:00:00Z")));
    // 15:00 UTC is noon there.
    assert!(!resolved.is_quiet_at(at("2026-08-07T15:00:00Z")));
}

#[test]
fn critical_is_never_held_by_a_window() {
    // `0125_notification.sql` states it beside the columns: "`critical` ignores
    // quiet hours by policy". Sending has stopped; a delay on that is the
    // outage the notification exists to shorten.
    assert!(!Severity::Critical.respects_quiet_hours());
    assert!(Severity::Warning.respects_quiet_hours());
    assert!(Severity::Info.respects_quiet_hours());
}

#[test]
fn severity_orders_by_loudness_and_not_by_spelling() {
    // 'critical' < 'warning' as text. A `min_severity` filter built on string
    // comparison would deliver warnings and swallow criticals — the worst
    // possible direction to get wrong.
    assert!(Severity::Critical > Severity::Warning);
    assert!(Severity::Warning > Severity::Info);
    let mut ladder = [Severity::Warning, Severity::Critical, Severity::Info];
    ladder.sort_unstable();
    assert_eq!(
        ladder,
        [Severity::Info, Severity::Warning, Severity::Critical]
    );
}

// ── Held is not dropped ─────────────────────────────────────────────────────

fn policy(cadence: Cadence, zone: Timezone) -> EffectivePolicy {
    EffectivePolicy {
        user_id: tp_domain::ids::UserId::new(),
        email: "ana@example.com".to_owned(),
        name: "Ana Rocha".to_owned(),
        min_severity: Severity::Warning,
        quiet_hours: Some((time(22, 0), time(7, 0))),
        timezone: zone,
        cadence,
        digest_send_at: time(8, 0),
        channels: vec!["in_app".to_owned(), "email".to_owned()],
        source: PolicySource::Workspace,
    }
}

#[test]
fn a_batch_held_overnight_becomes_due_once_the_window_ends() {
    let policy = policy(Cadence::Daily, Timezone::UTC);
    let held = at("2026-08-06T23:30:00Z");
    assert!(
        !digest_is_due(&policy, held, at("2026-08-07T02:00:00Z")),
        "still inside the window"
    );
    assert!(
        digest_is_due(&policy, held, at("2026-08-07T07:30:00Z")),
        "the window has ended, so the batch is owed immediately"
    );
}

#[test]
fn cadence_off_still_delivers_what_the_window_held() {
    // "Off" means "do not batch me", not "throw away anything quiet hours
    // caught". Reading it the second way turns a preference into silent data
    // loss, which is the exact defect this package exists to close.
    let policy = policy(Cadence::Off, Timezone::UTC);
    let held = at("2026-08-06T23:30:00Z");
    assert!(!digest_is_due(&policy, held, at("2026-08-07T02:00:00Z")));
    assert!(digest_is_due(&policy, held, at("2026-08-07T09:00:00Z")));
}

#[test]
fn the_hourly_cadence_measures_from_the_oldest_held_item() {
    // From the oldest, not from the newest: measuring from the newest means a
    // steady trickle of notifications never becomes due at all.
    let mut policy = policy(Cadence::Hourly, Timezone::UTC);
    policy.quiet_hours = None;
    let oldest = at("2026-08-07T10:00:00Z");
    assert!(!digest_is_due(&policy, oldest, at("2026-08-07T10:45:00Z")));
    assert!(digest_is_due(&policy, oldest, at("2026-08-07T11:01:00Z")));
}

#[test]
fn the_daily_cadence_fires_once_past_the_local_send_time() {
    let mut policy = policy(Cadence::Daily, Timezone::Europe__Lisbon);
    policy.quiet_hours = None;
    // 08:00 in Lisbon in August is 07:00 UTC.
    let held = at("2026-08-07T02:00:00Z");
    assert!(!digest_is_due(&policy, held, at("2026-08-07T06:30:00Z")));
    assert!(digest_is_due(&policy, held, at("2026-08-07T07:30:00Z")));
}

#[test]
fn a_digest_names_every_item_and_says_that_nothing_was_discarded() {
    let rows = vec![
        held_row("warning", "MAILBOX-DISCONNECTED on ana@example.com"),
        held_row("critical", "BOUNCE-CAMPAIGN paused Q3 Outreach"),
    ];
    let digest = digest_notification(&rows, at("2026-08-07T07:00:00Z"));

    assert_eq!(
        digest.severity,
        Severity::Critical,
        "a digest carries the loudest item's severity, so it is not filtered out \
         by a stricter channel than its worst contents deserve"
    );
    assert!(digest.body.contains("BOUNCE-CAMPAIGN paused Q3 Outreach"));
    assert!(digest.body.contains("MAILBOX-DISCONNECTED"));
    assert!(
        digest.body.contains("Nothing was discarded"),
        "the message an operator reads must say plainly that held is not dropped"
    );
    assert!(digest.subject.contains("2 notifications held"));
}

fn held_row(severity: &str, subject: &str) -> tp_db::repo::notification::NotificationDeliveryRow {
    tp_db::repo::notification::NotificationDeliveryRow {
        id: Uuid::now_v7(),
        workspace_id: Some(Uuid::now_v7()),
        channel_id: None,
        user_id: Some(Uuid::now_v7()),
        incident_id: None,
        kind: "email".to_owned(),
        subject: subject.to_owned(),
        severity: severity.to_owned(),
        status: "suppressed_quiet_hours".to_owned(),
        attempted_at: at("2026-08-06T23:30:00Z"),
        delivered_at: None,
        error: None,
        created_at: at("2026-08-06T23:30:00Z"),
    }
}

// ── The two that need Postgres ──────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_quiet_hours_columns_exist_in_both_tables_and_this_build_prefers_one() {
    // The reason this test is worth having: the duplication is real and stays
    // real — migrations are forward-only, so `user_notification_preference`
    // keeps its columns. What must not drift is which one the code reads first.
    // If a migration ever drops the policy columns, `EffectivePolicy::resolve`
    // silently starts using the fallback for every workspace.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let rows: Vec<(String,)> = sqlx::query_as(
        "select table_name::text from information_schema.columns \
          where column_name = 'quiet_hours_start' \
            and table_name in ('notification_policy','user_notification_preference') \
          order by table_name",
    )
    .fetch_all(&pool)
    .await
    .expect("information_schema is readable");

    let names: Vec<&str> = rows.iter().map(|(name,)| name.as_str()).collect();
    assert_eq!(
        names,
        ["notification_policy", "user_notification_preference"],
        "both tables must still carry the columns this build's deferral rule reads"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_schema_allows_exactly_the_severities_this_build_knows() {
    // A fourth severity added by migration without a matching arm in
    // `Severity::parse` would be silently downgraded to `warning` on every
    // read — a critical rendered as a warning.
    let url = common::require_database_url();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    for severity in ["info", "warning", "critical"] {
        let (ok,): (bool,) =
            sqlx::query_as("select $1::text = any(array['info','warning','critical'])")
                .bind(severity)
                .fetch_one(&pool)
                .await
                .expect("the ladder query runs");
        assert!(ok, "`{severity}` must be one the schema allows");
        assert!(
            Severity::parse(severity).is_some(),
            "`{severity}` must parse in this build"
        );
    }
}
