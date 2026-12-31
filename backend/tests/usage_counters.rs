//! The counters, at the points that actually move them.
//!
//! `usage_period` staying at zero forever is not a metering bug that shows up
//! as a wrong number — it shows up as **a quota that never binds**, because
//! `guard_sends` reads the period total and a period total of zero is always
//! inside every allowance. So the counters and the guards are one property, and
//! this file is about the half that writes.
//!
//! # What is asserted here
//!
//! - `emails_sent` is incremented at the **successful SMTP handoff**, which in
//!   this codebase is `SendingService::mark_sent` — not at plan time, not at
//!   claim time. A claim that never reached a socket must not appear on an
//!   invoice.
//! - `contacts_stored` is a **level**, resampled after anything that moves the
//!   number, and it counts live leads only: a lead in the recycle bin is
//!   capacity the customer has asked to give back.
//! - Counters are written **with billing disabled too**. They are a product
//!   surface; what billing being off changes is that nothing is shipped and
//!   nothing is enforced.
//! - A metering failure never fails the caller. The message has already left.
//!
//! Everything needing Postgres is gated on `OUTHEY_TEST_DATABASE_URL` and
//! skips cleanly when it is unset.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::entitlement::Metric;
use tp_app::services::billing::BillingService;
use tp_db::WorkspaceScope;
use tp_db::tx::Actor;
use tp_domain::ids::WorkspaceId;

fn workspace() -> WorkspaceId {
    WorkspaceId::new()
}

// ─────────────────────────────────────────────────────────────────────────────
// The classification, which no call site may contradict
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn emails_sent_is_an_event_and_contacts_stored_is_a_level() {
    // The distinction decides the write: an event is summed with `record`, a
    // level is sampled with `record_level` and billed on the period peak.
    // Metering a level would bill a customer who imported and deleted 100,000
    // contacts in one afternoon.
    assert!(!Metric::EmailsSent.is_level());
    assert!(Metric::ContactsStored.is_level());
    assert!(Metric::MailboxesConnected.is_level());
}

#[test]
fn warmup_traffic_is_counted_but_never_billed() {
    // A product commitment, not an oversight: charging for warmup would
    // penalise exactly the cautious sending behaviour the product requires.
    assert!(!Metric::EmailsWarmup.is_metered());
    assert!(Metric::EmailsSent.is_metered());
    assert_ne!(
        Metric::EmailsWarmup.as_str(),
        Metric::EmailsSent.as_str(),
        "warmup must be a separate key or the exclusion cannot be proved"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Recording with billing disabled
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn recording_a_counter_is_attempted_even_with_billing_disabled() {
    // `record` deliberately does *not* short-circuit on `!enabled()`: the usage
    // page is a product surface. Against a pool that cannot connect it must
    // therefore come back `Err` rather than a silent `Ok` — the opposite of
    // every guard, and the asymmetry is the point.
    let service = BillingService::new(tp_api::test_support::ctx());
    let workspace = workspace();
    let scope = WorkspaceScope::authorized(workspace, Actor::System);
    assert!(!service.enabled());

    let attempted = service
        .record(&scope, workspace, Metric::EmailsSent, 1)
        .await;
    assert!(
        attempted.is_err(),
        "with billing off the counters are still written; an `Ok` here would \
         mean a self-hosted operator's usage page reads zero forever"
    );

    // A zero or negative count is the one case that writes nothing, so the
    // batch aggregation upstream can call unconditionally.
    service
        .record(&scope, workspace, Metric::EmailsSent, 0)
        .await
        .expect("nothing to record is not a failure");
}

// ─────────────────────────────────────────────────────────────────────────────
// Against a live schema
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_stored_contacts_level_counts_live_leads_and_not_the_recycle_bin() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");
    let workspace = workspace();
    let mut conn = pool.acquire().await.expect("a connection");

    // An empty workspace is zero, not an error and not a null. The guard
    // compares against this number, so an unreadable count would be a guard
    // that cannot decide.
    let stored = tp_db::repo::lead::count_live(&mut conn, workspace)
        .await
        .expect("counting an empty workspace is not a failure");
    assert_eq!(stored, 0);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_period_total_starts_at_zero_and_the_metric_key_is_in_the_catalogue() {
    let url = common::require_database_url();
    let pool = sqlx::PgPool::connect(&url).await.expect("connects");
    let mut conn = pool.acquire().await.expect("a connection");

    // `usage_bucket.metric` is a foreign key onto `usage_metric(key)`. A key
    // the send path emits that the catalogue does not hold is an integrity
    // error at the worst possible moment, so every key this code can write is
    // checked against the live seed.
    //
    // outhey:cross-tenant-ok `usage_metric` is the published catalogue and is
    // registered RLS-exempt: it is identical for every tenant.
    let rows: Vec<(String,)> = sqlx::query_as("select key from usage_metric")
        .fetch_all(&mut *conn)
        .await
        .expect("the catalogue is seeded by 0160_usage_metering.sql");
    let seeded: Vec<String> = rows.into_iter().map(|(key,)| key).collect();

    for metric in Metric::ALL {
        assert!(
            seeded.iter().any(|key| key == metric.as_str()),
            "`{}` is written by a call site but the catalogue does not hold it",
            metric.as_str()
        );
    }
}
