//! The ramp the warmup API publishes is the ramp the sender uses, and every
//! read behind it resolves against the real schema.
//!
//! Two halves, as in `capacity_sql.rs`:
//!
//! 1. **Always on** — the arithmetic `GET /mailboxes/{id}/warmup` renders is
//!    [`tp_app::services::warmup::curve`] itself, so the ceiling shown to an
//!    operator and the ceiling the send planner enforces cannot disagree. These
//!    assertions pin the properties the *response* depends on: the curve never
//!    exceeds `daily_limit`, `increase_by_day = 0` really does freeze the ramp,
//!    weekend damping reduces rather than zeroes, and an unresolved placement
//!    ratio is `None` and not `0.0`.
//!
//! 2. **When a database is reachable** — every read the warmup surface issues
//!    is executed against a live Postgres for a workspace that does not exist,
//!    which resolves each column and cast without a row being read. That is the
//!    only check that catches a renamed column in a query no unit test binds.
//!    Gated on `OUTHEY_TEST_DATABASE_URL`, skipping loudly rather than
//!    failing when it is unset.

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

use tp_app::services::warmup::{analytics, curve, is_weekend, readiness};

// ── the always-on half ──────────────────────────────────────────────────────

fn shape() -> curve::Shape {
    curve::Shape {
        start: 2,
        growth: 1.0,
        step: 2,
        daily_limit: 24,
        plateau_from_day: 40,
        disable_slow_warmup: false,
    }
}

/// The published ceiling can never exceed the configured one.
///
/// `RampView.ceiling_emails` is rendered from this function. A curve that
/// overshot `daily_limit` would publish a number the sender refuses to send,
/// and the operator would read the gap as a bug in the sender.
#[test]
fn the_curve_never_publishes_more_than_the_configured_limit() {
    let shape = shape();
    for day in 1_u32..=200 {
        let target = curve::target(&shape, day);
        assert!(
            target <= shape.daily_limit,
            "day {day} asked for {target}, above the limit of {}",
            shape.daily_limit
        );
    }
    assert_eq!(
        curve::target(&shape, 1),
        shape.start,
        "day one is the start of the ramp, not the limit"
    );
}

/// `increase_by_day = 0` disables the ramp, exactly as §4.9.1 says.
#[test]
fn a_zero_step_freezes_the_ramp_at_its_start() {
    let flat = curve::Shape {
        step: 0,
        growth: 1.0,
        ..shape()
    };
    for day in 1_u32..=60 {
        assert_eq!(
            curve::target(&flat, day),
            flat.start,
            "day {day} moved on a ramp with no step"
        );
    }
}

/// `disable_slow_warmup` skips the ramp — the setting the API warns about.
#[test]
fn skipping_the_ramp_starts_at_the_ceiling() {
    let skipped = curve::Shape {
        disable_slow_warmup: true,
        ..shape()
    };
    assert_eq!(curve::target(&skipped, 1), skipped.daily_limit);
}

/// Weekend damping reduces volume; it does not zero it.
///
/// `RampView` reports `capped_by = "weekend"` for this case, and the reason it
/// damps rather than stops is in the response text: zero weekend traffic is
/// itself a machine signature.
#[test]
fn weekend_damping_reduces_rather_than_stops() {
    let damped = curve::damp(20, 50);
    assert!(damped > 0 && damped < 20, "50% damping produced {damped}");
    assert_eq!(curve::damp(20, 0), 20, "no damping must change nothing");
    assert_eq!(
        curve::damp(20, 100),
        0,
        "full damping is the operator's own"
    );
}

/// The weekend the ramp view tests for is a real Saturday and Sunday.
#[test]
fn the_weekend_is_saturday_and_sunday() {
    let saturday = chrono::NaiveDate::from_ymd_opt(2026, 8, 8).expect("a real date");
    let sunday = chrono::NaiveDate::from_ymd_opt(2026, 8, 9).expect("a real date");
    let monday = chrono::NaiveDate::from_ymd_opt(2026, 8, 10).expect("a real date");
    assert!(is_weekend(saturday) && is_weekend(sunday));
    assert!(!is_weekend(monday));
}

/// An unresolved placement ratio is absent, never zero.
///
/// The warmup surface renders this into a gate value, and a `0.0` there would
/// read as "nothing reaches the inbox" while nothing at all has been measured.
#[test]
fn an_unresolved_placement_ratio_is_absent_and_not_zero() {
    let nothing = analytics::Totals::default();
    assert_eq!(
        nothing.placement_ratio(),
        None,
        "an unmeasured ratio was rendered as a number"
    );
    let measured = analytics::Totals {
        sent: 100,
        landed_inbox: 90,
        landed_spam: 10,
        rescued_from_spam: 8,
        not_found: 0,
    };
    assert_eq!(measured.placement_ratio(), Some(0.9));
}

/// A pool that cannot generalise says so, and the sentence names the numbers.
#[test]
fn a_concentrated_pool_says_what_it_is_measuring() {
    let concentrated = analytics::Caveat::for_pool(6, 1, 1);
    assert!(concentrated.concentrated);
    assert!(
        concentrated.text.contains('6') && concentrated.text.contains("not a measurement"),
        "the caveat stopped naming the pool it measured: {}",
        concentrated.text
    );
    let diverse = analytics::Caveat::for_pool(40, 4, 12);
    assert!(!diverse.concentrated);
    assert!(
        diverse
            .text
            .contains("not a measurement of inbox placement")
    );
}

/// Ready means no gate blocks, and the blocking gates are addressable by name.
///
/// `WarmupReadinessView.blocked_by` is built from `readiness::blocking`, and
/// this is the property the whole response shape rests on: an advisory failure
/// is visible and does not stop sending; a measured hard failure does, and can
/// be named.
#[test]
fn readiness_names_the_gate_that_is_holding() {
    let gates = vec![
        readiness::at_least(
            "days_warming",
            readiness::Hardness::Hard,
            3,
            14,
            "Ramp days accrue only on days with a successful outbound.",
        ),
        readiness::at_least(
            "cumulative_pool_sends",
            readiness::Hardness::Advisory,
            10,
            150,
            "Warmup messages sent into your pool.",
        ),
    ];
    assert!(!readiness::is_ready(&gates));
    let blocking: Vec<&str> = readiness::blocking(&gates)
        .iter()
        .map(|gate| gate.key.as_str())
        .collect();
    assert_eq!(
        blocking,
        vec!["days_warming"],
        "an advisory failure must not block, and a hard one must be nameable"
    );
    assert_eq!(readiness::eta_days(&gates), Some(11));
}

/// An unmeasured conditional gate warns; it does not silently pass.
#[test]
fn an_unmeasured_conditional_gate_is_not_a_pass() {
    let gate = readiness::ratio_at_least(
        "pool_placement_ratio",
        readiness::Hardness::Conditional,
        None,
        0.90,
        0,
        30,
        "No warmup placement has resolved yet.",
    );
    assert_eq!(gate.outcome, readiness::Outcome::NoData);
    assert!(
        !gate.blocking,
        "an absent measurement warns rather than blocks"
    );
    assert!(
        gate.value.is_null(),
        "an absent measurement is not a number"
    );

    let measured = readiness::ratio_at_least(
        "pool_placement_ratio",
        readiness::Hardness::Conditional,
        Some(0.5),
        0.90,
        100,
        30,
        "unused",
    );
    assert!(
        measured.blocking,
        "a measured conditional failure must block — that is the G2 rule"
    );
}

// ── the live half ───────────────────────────────────────────────────────────

/// Every read the warmup HTTP surface issues runs against the real schema.
///
/// Each is executed for a workspace, mailbox and pool that do not exist, so
/// Postgres resolves every column, cast and join without a row being read. A
/// renamed column in any of these — and several are reached only through the
/// new routes — fails here rather than in production.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_read_behind_the_warmup_surface_runs_against_the_real_schema() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database accepts a connection");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let warmup_pool = tp_domain::ids::WarmupPoolId::new();
    // A repository call always runs under a scope. `Actor::System` is the
    // honest actor for a test that is nobody, and the workspace is a real id
    // that simply has no rows.
    let scope = tp_db::tx::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut conn = scope
        .acquire(&pool)
        .await
        .expect("a scoped connection is available");

    let pools = tp_db::repo::warmup::pools(&mut conn, workspace)
        .await
        .expect("`GET /warmup/pools` resolves");
    assert!(
        pools.iter().all(|pool| pool.scope == "instance"),
        "a private pool leaked into another workspace"
    );

    tp_db::repo::warmup::pool_composition(&mut conn, workspace, warmup_pool)
        .await
        .expect("the pool composition behind `participant_count` resolves");
    tp_db::repo::warmup::pool_members(&mut conn, workspace, warmup_pool)
        .await
        .expect("`GET /warmup/pools/{id}/members` resolves");
    tp_db::repo::warmup::current_filter_tag(&mut conn, workspace, mailbox)
        .await
        .expect("the filter tag rendered into the settings view resolves");
    tp_db::repo::warmup::filter_recipes(&mut conn, Some("gmail"))
        .await
        .expect("`GET /warmup/filter_recipes` resolves");
    tp_db::repo::mailbox::accrued_ramp_days(&mut conn, workspace, mailbox)
        .await
        .expect("the ramp day behind `RampView.ramp_day` resolves");
}
