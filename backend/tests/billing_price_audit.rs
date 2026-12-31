//! The plan catalogue against **what Stripe would actually debit**.
//!
//! # The gap this covers
//!
//! Three places record a price. `entitlement.rs` is what the server believes,
//! `web/src/pages/pricing.astro` is what the visitor was shown, and a Stripe
//! Price object is what the card is charged. Only the third moves money and
//! only the third has legal effect — a customer shown $79, recorded as Growth
//! and debited $99 is a chargeback, and in the EU the displayed price is the
//! offer. Nothing compared the third to the first.
//!
//! # What can be executed here, and what cannot
//!
//! **There is no network to Stripe in this environment and no live key**, so
//! the fetch itself is unexercised — here and in CI, permanently. That is why
//! the check is built as a pure comparison over `(catalogue expectation,
//! fetched price)`: the judgement is exhaustively tested in
//! `crates/tp-app/src/services/billing_prices.rs`, and this file covers the
//! three things that unit tests in that module cannot reach:
//!
//! 1. **The self-host promise survives it.** A billing-disabled instance runs
//!    the audit and still constructs no Stripe client and issues no query.
//! 2. **The audit answers rather than passing.** With billing off, every
//!    catalogue price is reported *not compared*, with a reason — never as
//!    clean, and never as an empty audit that renders as "nothing wrong".
//! 3. **Production reaches it.** `outhey run` spawns it at boot and
//!    `outhey doctor` fails on it. Both are asserted on the source, in the
//!    style of `sending_admission_wiring.rs`, because neither can be executed
//!    without a database.
//!
//! What remains unexecuted anywhere is stated at the foot of this file.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::entitlement::Tier;
use tp_app::services::billing::{BillingService, stripe_clients_constructed};
use tp_app::services::billing_prices::{
    PriceLeg, PriceOutcome, PriceSeverity, StripePrice, Term, catalogue_expectations, compare,
    expected_prices, parse_price,
};

const RUN_RS_RAW: &str = include_str!("../src/cli/run.rs");
const DOCTOR_RS_RAW: &str = include_str!("../src/cli/doctor.rs");

/// A source file with every whole-line comment removed.
///
/// **Load-bearing, and added by the integrator after the fact.** Every wiring
/// assertion below used to search the raw source, and `run_rs().contains("…")`
/// is satisfied by a *commented-out* line: `// spawn_price_audit(&ctx, …);`
/// still contains `spawn_price_audit(&ctx, …);`. The whole point of these
/// assertions is to catch the call being removed, and commenting it out is the
/// most likely way it gets removed — so the check that guarded against the
/// repository's dominant defect class could itself be defeated by two slashes.
/// The same false negative was caught by planting in
/// `tests/billing_checkout_seeded.rs`, and the CI greps in
/// `.github/workflows/backend.yml` strip comments for the same reason.
///
/// Line-granular, not token-granular: a trailing `// …` after real code
/// survives, which is harmless because nothing below matches on one.
fn without_comments(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `src/cli/run.rs`, comments removed.
fn run_rs() -> String {
    without_comments(RUN_RS_RAW)
}

/// `src/cli/doctor.rs`, comments removed.
fn doctor_rs() -> String {
    without_comments(DOCTOR_RS_RAW)
}

#[test]
fn the_comment_filter_actually_removes_a_commented_out_spawn() {
    // The guard on the guard. Without this, a broken filter would make every
    // wiring assertion in this file vacuous and nothing would say so.
    let filtered = without_comments(
        "    // spawn_price_audit(&ctx, &tracker, shutdown.clone());\n    let x = 1;",
    );
    assert!(
        !filtered.contains("spawn_price_audit"),
        "a commented-out call must not satisfy a wiring assertion: {filtered}"
    );
    assert!(filtered.contains("let x = 1;"), "real code must survive");
    // And the real file must still carry the real call once comments are gone,
    // so the filter cannot pass by deleting everything.
    assert!(
        run_rs().contains("fn spawn_price_audit("),
        "the filter removed real code"
    );
}

/// A service on the default configuration, which has billing **off**.
fn service() -> BillingService {
    BillingService::new(tp_api::test_support::ctx())
}

// ── the self-host promise ───────────────────────────────────────────────────

#[tokio::test]
async fn the_audit_costs_a_self_hosted_install_nothing() {
    // The binding constraint of the whole billing subsystem: with billing off,
    // *no Stripe code runs at all*. Adding an audit that phones home at boot
    // would break it, so the audit is exercised here and the counter is
    // asserted after.
    //
    // The context holds a lazy pool pointed at a port nothing listens on, so
    // `Ok` is itself the proof that no query was issued — a database read would
    // come back `Err`.
    let audit = service()
        .audit_prices()
        .await
        .expect("the audit must not query the database with billing off");

    assert_eq!(
        stripe_clients_constructed(),
        0,
        "the price audit constructed a Stripe HTTP client on a self-hosted install"
    );
    assert!(
        !audit.findings.is_empty(),
        "an empty audit renders as `nothing wrong`; a disabled instance must say `not compared`"
    );
    assert_eq!(
        audit.counts(),
        (0, audit.findings.len(), 0),
        "every finding must be `not run` — not one pass and not one failure"
    );
    assert!(!audit.has_failures());
}

#[tokio::test]
async fn a_disabled_instance_says_why_it_did_not_compare_rather_than_saying_nothing() {
    let audit = service().audit_prices().await.expect("answers");
    let stripe_leg: Vec<_> = audit.leg(PriceLeg::Stripe).collect();
    assert!(!stripe_leg.is_empty(), "the Stripe leg must be reported");

    for finding in &stripe_leg {
        assert_eq!(finding.severity(), PriceSeverity::NotRun);
        match &finding.outcome {
            PriceOutcome::NotAudited { why } => assert!(
                why.contains("TP_BILLING_ENABLED"),
                "the reason must name the setting responsible: {why}"
            ),
            other => panic!("expected `not audited`, got {other:?}"),
        }
    }

    // Both legs, both reported. A catalogue leg that quietly passed would let a
    // clean report mean "the price is right".
    assert_eq!(
        audit.counts_for(PriceLeg::Catalogue).0,
        0,
        "nothing may be reported as matching when nothing was read"
    );
}

// ── the catalogue side is reachable and correct across the crate boundary ───

#[test]
fn every_sellable_tier_is_in_the_audited_set() {
    // A tier that silently drops out of the expectation set is a price nobody
    // audits, which is the defect class this work package exists for.
    let all = catalogue_expectations();
    for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE] {
        for term in Term::ALL {
            let found = all
                .iter()
                .find(|price| price.plan_key == tier.key && price.term == term)
                .unwrap_or_else(|| panic!("{} {term} is not audited", tier.key));
            assert!(found.sold_through_checkout);
        }
    }
    assert!(
        all.iter().all(|price| price.plan_key != Tier::FREE.key),
        "Free sells nothing, so it has no Stripe price to compare"
    );
}

#[test]
fn the_annual_expectation_is_the_whole_year_at_the_year_interval() {
    // The two ways to get annual pricing wrong, both one edit away from right:
    // comparing the displayed per-month figure, and expecting a month interval.
    for tier in [Tier::STARTER, Tier::GROWTH, Tier::SCALE] {
        let annual = expected_prices(tier)
            .into_iter()
            .find(|price| price.term == Term::Annual)
            .expect("both terms");
        assert_eq!(
            annual.unit_amount_cents,
            tier.annual_monthly_cents * 12,
            "{} annual charges the year",
            tier.key
        );
        assert_eq!(annual.term.stripe_interval(), "year");
    }
}

#[test]
fn the_seeded_plan_price_amount_and_the_audited_expectation_are_the_same_number() {
    // `seed_catalogue` writes `plan_price` from `expected_prices`, and the audit
    // compares Stripe against `expected_prices`. If those two ever came from
    // separate arithmetic, a mispriced seed would audit clean against itself.
    // Pinned here by the numbers the pricing page publishes.
    let growth = expected_prices(Tier::GROWTH);
    let monthly = growth
        .iter()
        .find(|price| price.term == Term::Monthly)
        .expect("monthly");
    let annual = growth
        .iter()
        .find(|price| price.term == Term::Annual)
        .expect("annual");
    assert_eq!(monthly.unit_amount_cents, 7_900, "$79/mo");
    assert_eq!(annual.unit_amount_cents, 75_600, "$63/mo billed annually");
    assert_eq!(monthly.lookup_key, "growth_monthly_usd");
    assert_eq!(annual.lookup_key, "growth_annual_usd");
}

#[test]
fn the_comparison_is_usable_from_outside_the_crate_and_catches_the_stale_price() {
    // The whole check is worthless if the pure core is not public: `doctor` and
    // the boot task both live in the binary crate. This is the scenario in the
    // work package, driven entirely through the published API.
    let expected = expected_prices(Tier::GROWTH)
        .into_iter()
        .find(|price| price.term == Term::Monthly)
        .expect("monthly");

    let stale = parse_price(&serde_json::json!({
        "id": "price_stale",
        "object": "price",
        "active": true,
        "billing_scheme": "per_unit",
        "currency": "usd",
        "lookup_key": "growth_monthly_usd",
        "recurring": { "interval": "month", "interval_count": 1, "usage_type": "licensed" },
        "unit_amount": 9900
    }))
    .expect("a Stripe price payload parses");

    let faults = compare(&expected, &stale);
    assert_eq!(faults.len(), 1, "{faults:#?}");
    let text = faults[0].to_string();
    assert!(
        text.contains("99.00 USD") && text.contains("79.00 USD"),
        "{text}"
    );

    // …and the same price at the catalogue amount is clean, so the assertion
    // above is about the amount and not about the fixture.
    let correct = StripePrice {
        unit_amount: Some(7_900),
        ..stale
    };
    assert!(compare(&expected, &correct).is_empty());
}

// ── it is reached from production ───────────────────────────────────────────

#[test]
fn the_boot_sequence_spawns_the_price_audit() {
    // The defect class this repository keeps producing: complete, tested code
    // nothing calls. `src/cli/run.rs` is the production entry point for every
    // deployment shape (`run`, `serve`, `worker` share it).
    assert!(
        run_rs().contains("spawn_price_audit(&ctx, &tracker, shutdown.clone());"),
        "`run` no longer spawns the price audit; the check would exist and never run"
    );
    assert!(
        run_rs().contains("fn spawn_price_audit("),
        "the spawn helper is gone"
    );
    assert!(
        run_rs().contains("service.audit_prices()"),
        "the boot task no longer calls the audit"
    );
}

#[test]
fn the_boot_audit_is_a_warning_and_not_a_boot_gate() {
    // Deliberate, and load-bearing: the audit is a round trip to a third party.
    // As a boot gate, a Stripe incident would stop every replica of an
    // application whose sending, inbox and exports have nothing to do with
    // billing. Making it fallible and `?`-ing it in `run` is the change this
    // catches.
    let run_src = run_rs();
    let signature = run_src
        .lines()
        .find(|line| line.contains("fn spawn_price_audit("))
        .expect("the helper is declared");
    assert!(
        !signature.contains("->"),
        "spawn_price_audit must not return a Result; a boot gate on Stripe's availability \
         converts a Stripe incident into a total outage: {signature}"
    );
    assert!(
        run_rs().contains("tracker.spawn("),
        "the audit must run on the task tracker, off the boot path"
    );
    // Loud, though. A mismatch that only shows up in `doctor` helps nobody who
    // does not run `doctor`.
    assert!(
        run_rs().contains("PRICE MISMATCH"),
        "a mismatch must be findable in the log by a fixed string"
    );
    assert!(
        run_rs().contains("outhey_billing_price_mismatches"),
        "the count must be published so an alert can fire on it"
    );
}

#[test]
fn doctor_runs_the_audit_and_can_fail_on_it() {
    // The other half of the decision: loud at boot, fatal where a human or a
    // pipeline is watching. `doctor` exits 2 on any `Level::Fail`.
    assert!(
        doctor_rs()
            .contains("check_billing_prices(&mut report, config, Some(pool.clone())).await;"),
        "`doctor` no longer runs the price audit"
    );
    assert!(
        doctor_rs().contains(".audit_prices()"),
        "`check_billing_prices` no longer calls the audit"
    );
    assert!(
        doctor_rs().contains("\"billing.catalogue_prices\",")
            && doctor_rs().contains("\"billing.stripe_prices\","),
        "both legs must be declared in CHECK_IDS or `Report::push` refuses them"
    );
    assert!(
        doctor_rs().contains("Finding::fail(\n                    GROUP_BILLING,"),
        "a mispriced tier must be a fatal finding, or `doctor` exits 0 on a wrong charge"
    );
}

#[test]
fn the_audit_is_gated_on_billing_being_enabled_before_anything_is_spawned() {
    // The self-host promise, asserted on the shape as well as on the counter:
    // the gate must be *before* the spawn, so a disabled instance creates no
    // task at all rather than a task that returns early.
    let run_src = run_rs();
    let spawn_at = run_src
        .find("fn spawn_price_audit(")
        .expect("the helper is declared");
    let body = run_src.get(spawn_at..).unwrap_or_default();
    let gate = body
        .find("if !service.enabled()")
        .expect("the gate is present");
    let spawn = body.find("tracker.spawn(").expect("the spawn is present");
    assert!(
        gate < spawn,
        "billing must be checked before the task is spawned"
    );
}

// ── what is NOT covered here ────────────────────────────────────────────────
//
// Stated plainly, because an untested path that nobody names reads as a tested
// one:
//
// * **No Stripe request is ever made.** `BillingService::fetch_prices`, the
//   `GET /v1/prices?lookup_keys[]=…` and `GET /v1/prices/{id}` calls, the 404
//   handling and the `PRICE_AUDIT_BUDGET` timeout have never executed against
//   an HTTP server of any kind — not here, not in CI. They need a live secret
//   key and outbound network, which this environment and CI both lack by
//   design. What *is* proven is that whatever those calls return is judged
//   correctly, because the judgement is a pure function over the parsed
//   payload and is tested exhaustively in `billing_prices.rs`, including
//   against payload fixtures shaped like real Stripe Price objects.
// * **The catalogue leg has never read a `plan_price` row.** It needs Postgres,
//   which this environment does not have. `judge_catalogue_row` is unit-tested
//   over the values a row can hold; the SQL that produces those values
//   (`repo::prices_for_plan`) is not exercised by this file.
// * **The boot task has never been spawned.** `spawn_price_audit` needs a
//   database-backed `AppCtx`. Its wiring is asserted on the source above; its
//   body has not run.
