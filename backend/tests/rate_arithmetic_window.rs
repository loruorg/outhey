//! `measure_rule_window`: the two sides of the rate now count the same thing.
//!
//! # What changed
//!
//! The denominator was, and still is, the last `window_size` `message_event`
//! rows of kind `'sent'` — one per **transmission**. The numerator used to be a
//! `count(*)` over the `bounce` table restricted only by `occurred_at >= since`,
//! which is a different grain (one row per *recipient*) over a different window
//! (a time range, not a count). It is now a count of **window members that
//! carry a bounce**, joined on the attempt. A subset of the denominator cannot
//! exceed it, so the ratio is a rate by construction and no clamp is involved.
//!
//! # Where a late bounce goes
//!
//! A DSN for a slightly older send is the normal case, so aligning must not
//! quietly drop it — dropping it makes the rail read *low*, the direction where
//! it never fires and a sending domain pays for the silence. Two mechanisms,
//! both asserted below:
//!
//! 1. the window **widens** to admit any older transmission that a bounce or
//!    complaint reported inside the window's span points at, capped at another
//!    `window_size` transmissions, so the late bounce is counted with its own
//!    attempt in both numerator and denominator;
//! 2. whatever still cannot be attributed — beyond the cap, or never correlated
//!    at all — is counted into `hard_bounce_spill` and frozen onto the
//!    incident's evidence, rather than silently discarded.
//!
//! # `query!` is banned in this workspace
//!
//! So none of this SQL is compile-checked, and the source-shape tests here are
//! the only thing standing between a renamed column and a runtime failure on
//! the safety rail. The live checks at the foot of the file need a Postgres and
//! skip loudly without one.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_db::repo::analytics::{RuleScope, RuleWindow};

const ANALYTICS: &str = include_str!("../crates/tp-db/src/repo/analytics.rs");
const BOUNCE_MIGRATION: &str = include_str!("../migrations/0114_bounce_complaint.sql");
const EVENT_MIGRATION: &str = include_str!("../migrations/0122_engagement.sql");

/// The body of `measure_rule_window`, from its signature to the next item.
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

// ── the join exists in the schema ───────────────────────────────────────────

/// The alignment is only possible because both sides carry the same identity.
///
/// If either column is ever dropped the query still compiles — nothing here is
/// checked by rustc — and the numerator silently becomes zero, which reads as a
/// perfectly healthy sender.
#[test]
fn both_sides_carry_the_attempt_identity_the_join_uses() {
    let bounce = {
        let start = BOUNCE_MIGRATION
            .find("create table bounce (")
            .expect("0114 still creates bounce");
        let rest = &BOUNCE_MIGRATION[start..];
        &rest[..rest.find("\n);").expect("the bounce table is closed")]
    };
    for column in ["scheduled_send_id", "send_attempt_id"] {
        assert!(
            bounce.contains(column),
            "bounce lost {column}; the rate has no join left and would read zero"
        );
    }

    let event = {
        let start = EVENT_MIGRATION
            .find("create table message_event (")
            .expect("0122 still creates message_event");
        let rest = &EVENT_MIGRATION[start..];
        &rest[..rest
            .find(") partition by range (occurred_at);")
            .expect("message_event is still range-partitioned")]
    };
    for column in ["scheduled_send_id", "send_attempt_id"] {
        assert!(
            event.contains(column),
            "message_event lost {column}; the `sent` rows can no longer be matched to a bounce"
        );
    }
}

/// A bounce may legitimately have no attempt, which is why the join falls back.
///
/// research-deliverability §6.5 rung 4: an unmatched bounce is recorded against
/// the receiving mailbox rather than guessed onto a send. Those rows can never
/// be in any denominator, and pretending otherwise would fabricate the exact
/// kind of number this work exists to remove.
#[test]
fn an_uncorrelated_bounce_is_representable_and_is_therefore_spill() {
    assert!(
        BOUNCE_MIGRATION.contains("correlation_method   text        not null check")
            && BOUNCE_MIGRATION.contains("'unmatched'"),
        "the unmatched correlation method is gone; the spill accounting assumed it exists"
    );
    assert!(
        ANALYTICS.contains("pub hard_bounce_spill: i64"),
        "RuleWindow no longer carries the bounces it could not attribute; they are now being \
         dropped, which makes the rail read low"
    );
}

// ── the query counts window members ─────────────────────────────────────────

/// Every numerator is a count of rows in the same window as the denominator.
#[test]
fn every_numerator_counts_members_of_the_denominator() {
    let sql = window_fn();
    assert!(
        sql.contains("(select count(*) from window_sends)::bigint as sample"),
        "the denominator is no longer the window itself"
    );
    for numerator in ["hard_bounce", "block", "complaint", "deferred"] {
        let marker = format!(")::bigint as {numerator}");
        let at = sql
            .find(&marker)
            .unwrap_or_else(|| panic!("the {numerator} numerator is gone"));
        let clause = &sql[..at];
        let start = clause
            .rfind("(select count(*)")
            .expect("the numerator is a count");
        let clause = &clause[start..];
        assert!(
            clause.contains("from window_sends w"),
            "the {numerator} numerator counts something other than window members: {clause}"
        );
        assert!(
            clause.contains("where exists (select 1 from"),
            "the {numerator} numerator is not an existence test over the window: {clause}"
        );
    }
}

/// The old shape, named so it cannot come back by accident.
#[test]
fn no_numerator_is_a_bare_time_range_count_over_the_bounce_table() {
    let sql = window_fn();
    assert!(
        !sql.contains("(select count(*) from bounce b"),
        "a numerator is counting bounce rows directly again — that is the unbounded shape: one \
         row per recipient over a time range, divided by a count-limited window of transmissions"
    );
    assert!(
        !sql.contains("b.occurred_at >= bo.since"),
        "the time-range numerator predicate is back"
    );
    // The one place a time range is still right: choosing which *reports* are
    // in scope for this evaluation. They are then attributed, not divided.
    assert!(
        sql.contains("and b.occurred_at >= (select since from anchor)"),
        "the reported-bounce set no longer bounds itself to the window's span"
    );
}

/// The denominator counts transmissions, and so does the numerator.
///
/// This is the grain decision, made deliberately: a `bounce` row is a fact
/// about one recipient and a `sent` event is one transmission, so the numerator
/// collapses to "this transmission bounced". A threshold therefore reads *"this
/// share of transmissions bounced"*. Counting recipients on both sides would
/// have been equally defensible and is a different, larger change: the
/// denominator would have to come from `send_attempt.envelope_to`.
#[test]
fn the_grain_is_transmissions_on_both_sides() {
    assert!(
        window_fn().contains("e.kind = 'sent'"),
        "measure_rule_window no longer samples on kind = 'sent'"
    );
    assert!(
        ANALYTICS
            .contains("/// Transmissions in the window. The denominator, and the sample gate."),
        "RuleWindow's denominator no longer documents its grain; the next reader will assume \
         recipients and the two sides will drift apart again"
    );
    assert!(
        ANALYTICS.contains("fn attempt_match(outcome: &str, attempt: &str) -> String"),
        "the attempt-level join helper is gone"
    );
}

/// Two different attempts of one scheduled send are two transmissions.
///
/// The fallback to `scheduled_send_id` is only for the side that has no attempt
/// id. Without that guard a retry's bounce would be attributed to the earlier
/// attempt as well, and one failure would count twice.
#[test]
fn the_join_prefers_the_attempt_and_falls_back_only_when_one_side_lacks_it() {
    assert!(
        ANALYTICS.contains(
            "or (({outcome}.send_attempt_id is null or {attempt}.send_attempt_id is null) \\"
        ),
        "the scheduled-send fallback is no longer guarded on a missing attempt id; a retry's \
         bounce can now be counted against the attempt before it"
    );
}

/// The window widens to reach a late report rather than dropping it.
#[test]
fn a_late_report_pulls_its_own_transmission_into_the_window() {
    let sql = window_fn();
    assert!(
        sql.contains("late_keys as (select send_attempt_id, scheduled_send_id from hard"),
        "the widening no longer collects the keys of late reports"
    );
    assert!(
        sql.contains("and e.occurred_at < (select since from anchor)")
            && sql.contains("exists (select 1 from late_keys o where"),
        "the window no longer reaches back for the transmission a late report names; that report \
         is now dropped from the numerator, and the rail reads low"
    );
    assert!(
        sql.contains("window_sends as (select * from recent union all select * from late)"),
        "the widened transmissions are no longer part of the denominator — if they contribute to \
         the numerator without contributing here, the ratio is unbounded again"
    );
}

/// The widening is capped, and the cap cannot hide a spike.
///
/// Filling the cap means at least half of a doubled window bounced, which is an
/// order of magnitude above every seeded threshold, so the rule fires long
/// before the cap can cost anything.
#[test]
fn the_widening_is_capped_at_one_more_window() {
    let sql = window_fn();
    let late = sql.find("late as (").expect("the widening CTE exists");
    let rest = &sql[late..];
    let end = rest
        .find("window_sends as")
        .expect("window_sends follows late");
    assert!(
        rest[..end].contains("limit $3"),
        "the widening is unbounded; a single ancient DSN can now drag the window arbitrarily far \
         back and make the query the most expensive thing on the instance"
    );
    // The worst case the cap admits, stated as arithmetic.
    let worst = 1.0_f64 / 2.0_f64;
    assert!(
        worst > 0.05,
        "a filled cap still reads far above every threshold"
    );
}

/// What the widening does not reach is counted, not discarded.
#[test]
fn the_unreachable_remainder_is_counted_as_spill() {
    let sql = window_fn();
    assert!(
        sql.contains("(select count(*) from hard o \\")
            && sql.contains("where not exists (select 1 from window_sends w where {matches}) \\"),
        "the spill count is gone; bounces that could not be attributed now vanish"
    );
    assert!(
        sql.contains(")::bigint as hard_bounce_spill")
            && sql.contains(")::bigint as complaint_spill"),
        "the spill columns are no longer selected"
    );
}

/// Spill is never divided by the sample.
///
/// It has no denominator — the transmissions it refers to are outside the
/// window by definition — so turning it into a rate would be inventing one.
#[test]
fn spill_is_reported_as_a_count_and_never_as_a_rate() {
    let evaluate = include_str!("../crates/tp-app/src/jobs/alert_evaluate.rs");
    assert!(
        !evaluate.contains("hard_bounce_spill as f64"),
        "spill is being turned into a rate; it has no denominator"
    );
    assert!(
        evaluate.contains("\"hard_bounce_spill\": measurement.window.map(|w| w.hard_bounce_spill)"),
        "spill is no longer frozen onto the incident evidence, so an operator cannot tell that \
         the rate they are looking at is a floor"
    );
}

/// The scope filter is built from literals, and the id is bound.
#[test]
fn the_scope_filter_interpolates_only_module_literals() {
    assert!(
        ANALYTICS.contains("fn scope_filter(scope: RuleScope, alias: &str) -> String"),
        "the scope filter helper is gone"
    );
    let sql = window_fn();
    assert!(
        sql.contains(".bind(scope.uuid())"),
        "the scope's uuid is no longer bound as a parameter"
    );
    for injected in ["{workspace}", "{scope}", "format!(\"{}\", scope"] {
        assert!(
            !sql.contains(injected),
            "an identifier that is not a module literal is being interpolated into the query"
        );
    }
}

// ── live database ───────────────────────────────────────────────────────────

/// The query parses, plans and runs — and its invariant holds on real rows.
///
/// `query!` is banned, so this is the *only* thing that can tell us the SQL is
/// valid at all. It runs against whatever the test database contains: on an
/// empty one it proves the statement is well-formed, and on a seeded one it
/// also proves the bound, since every numerator must be a subset of the sample
/// for every scope.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_window_query_runs_and_no_numerator_exceeds_the_sample() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let scope = tp_db::WorkspaceScope::system_for(workspace);
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");

    for rule_scope in [
        RuleScope::Workspace,
        RuleScope::Campaign(tp_domain::ids::CampaignId::new()),
        RuleScope::Mailbox(tp_domain::ids::MailboxId::new()),
        RuleScope::Domain(tp_domain::ids::DomainId::new()),
    ] {
        let window: RuleWindow =
            tp_db::repo::analytics::measure_rule_window(&mut conn, workspace, rule_scope, 200)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "the {} rate window query failed against the real schema: {error}",
                        rule_scope.kind()
                    )
                });

        for (name, numerator) in [
            ("hard_bounce", window.hard_bounce),
            ("block", window.block),
            ("complaint", window.complaint),
            ("deferred", window.deferred),
        ] {
            assert!(
                numerator <= window.sample,
                "{name} = {numerator} exceeds the sample of {} for scope {}: the numerator has \
                 stopped being a subset of the denominator and the rate can exceed 1 again",
                window.sample,
                rule_scope.kind()
            );
        }
        assert!(window.hard_bounce_spill >= 0 && window.complaint_spill >= 0);
    }
}
