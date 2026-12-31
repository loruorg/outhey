//! **The path a real instance takes to buy the product**, which is the path
//! that did not work.
//!
//! # The two defects, and why they had to land together
//!
//! 1. `BillingService::seed_catalogue` is the only code in the product that
//!    writes `plan_price`, and **nothing called it**. Its references were its
//!    own definition, two calls in `billing_self_host.rs` and one comment. No
//!    migration seeds the table either. So `plan_price` was empty on every real
//!    instance, `create_checkout_session` resolves the price through
//!    `repo::find_price`, and every tier answered `unknown_plan`.
//! 2. When a row *did* exist, `stripe_price_id` on it was `None` — that is what
//!    `price_rows` writes, deliberately, so a price can be replaced in the
//!    dashboard without a deploy — and the `None` branch sent
//!    `line_items[0][price_data][lookup_key]`. Stripe's Checkout `price_data`
//!    object takes `currency`, `product`/`product_data`, `recurring`,
//!    `unit_amount` and `tax_behavior`. It has no `lookup_key`. So the one
//!    branch a seeded instance takes was the one Stripe rejects.
//!
//! Fixing either alone leaves the product unbuyable, in a different way.
//!
//! # What is proven where
//!
//! * **The Stripe conversation** — that a row with `stripe_price_id: None`
//!   resolves its lookup key to a `price_…` and that no `price_data` reaches
//!   the wire — is proven against a mock Stripe in
//!   `crates/tp-app/src/services/billing.rs`'s `tests::checkout` module, which
//!   can see the private form builder and drive `reqwest` end to end.
//! * **That production reaches the seeder** is asserted here on the source of
//!   `src/cli/run.rs`, in the style of `sending_admission_wiring.rs`, because a
//!   boot sequence cannot be executed without a database.
//! * **That the seed actually writes rows checkout can find** needs Postgres
//!   and runs only where there is one. It skips loudly otherwise.
//!
//! What remains unexecuted anywhere is stated at the foot of this file.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic; `print_stderr` is allowed so a skip announces
// itself.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::entitlement::Tier;
use tp_app::services::billing::{BillingService, stripe_clients_constructed};
use tp_app::services::billing_prices::{PriceLeg, Term, catalogue_expectations, expected_prices};

const RUN_RS_RAW: &str = include_str!("../src/cli/run.rs");

/// `src/cli/run.rs` with every comment line removed.
///
/// **Load-bearing, and it was earned.** The first version of the assertions
/// below searched the raw source, and every one of them passed with the
/// production call commented out — because
/// `// seed_plan_catalogue(&ctx).await;` still *contains*
/// `seed_plan_catalogue(&ctx).await;`. A wiring check that a `//` defeats is a
/// wiring check that does not exist, which is the same shape as the defect
/// this whole file is about. The CI greps in `.github/workflows/backend.yml`
/// strip comments for the same reason and say so.
///
/// Line-granular, not token-granular: a trailing `// …` on a line of real code
/// is kept, which is harmless here because nothing below matches on one.
fn run_rs() -> String {
    RUN_RS_RAW
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_comment_filter_actually_removes_a_commented_out_call() {
    // The guard on the guard. If this ever stops holding, every assertion in
    // the next section silently becomes vacuous.
    let filtered = ["    // seed_plan_catalogue(&ctx).await;", "    let x = 1;"]
        .into_iter()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !filtered.contains("seed_plan_catalogue"),
        "a commented-out call must not satisfy a wiring assertion: {filtered}"
    );
    assert!(filtered.contains("let x = 1;"), "real code must survive");
}

// ── production reaches the seeder ───────────────────────────────────────────

#[test]
fn the_boot_sequence_seeds_the_plan_catalogue() {
    let code = run_rs();
    // The whole defect in one assertion. `src/cli/run.rs` is the production
    // entry point for every deployment shape — `run`, `serve` and `worker` all
    // go through `run::execute`. Before this call existed, `seed_catalogue` had
    // zero production callers and `plan_price` was empty everywhere.
    assert!(
        code.contains("seed_plan_catalogue(&ctx).await;"),
        "`run` no longer seeds the plan catalogue; `plan_price` would be empty and every \
         checkout would answer `unknown_plan`"
    );
    assert!(
        code.contains("async fn seed_plan_catalogue("),
        "the seed helper is gone"
    );
    assert!(
        code.contains("service.seed_catalogue().await"),
        "the boot step no longer calls the seeder itself"
    );
}

#[test]
fn the_catalogue_is_seeded_before_the_price_audit_reads_it() {
    let code = run_rs();
    // Ordering, not just presence. The audit spawned a few lines later reads
    // `plan_price`; if the seed raced it, a perfectly configured instance would
    // log `PRICE MISMATCH` for eight prices at every boot — which is how a real
    // alarm gets ignored.
    let seed = code
        .find("seed_plan_catalogue(&ctx).await;")
        .expect("the seed call is present");
    let audit = code
        .find("spawn_price_audit(&ctx, &tracker, shutdown.clone());")
        .expect("the audit spawn is present");
    assert!(
        seed < audit,
        "the price audit must judge a seeded catalogue, not race the seed"
    );
    assert!(
        code[seed..audit].contains(".await"),
        "the seed must be awaited before the audit is spawned"
    );
}

#[test]
fn the_catalogue_is_seeded_before_the_listener_can_accept_a_checkout() {
    let code = run_rs();
    // Once the socket is bound, `POST /billing/checkout_sessions` can arrive.
    // Answering `unknown_plan` for the first few hundred milliseconds of every
    // deploy is a lost sale nobody would ever reproduce.
    let seed = code
        .find("seed_plan_catalogue(&ctx).await;")
        .expect("the seed call is present");
    let bind = code
        .find("tokio::net::TcpListener::bind(ctx.config().bind_addr)")
        .expect("the listener bind is present");
    assert!(
        seed < bind,
        "the catalogue must exist before the port opens"
    );
}

#[test]
fn seeding_is_not_a_boot_gate() {
    let code = run_rs();
    // Deliberate, and the opposite call from the keyring check above it. A
    // keyring that cannot decrypt stored rows orphans them irrecoverably, so
    // that one refuses to start. This writes a price list: if it fails nothing
    // is lost, and refusing to boot would take sending, the inbox, the API and
    // every export down for a billing-only fault. Making it fallible and `?`-ing
    // it is the change this catches.
    let signature = code
        .lines()
        .find(|line| line.contains("async fn seed_plan_catalogue("))
        .expect("the helper is declared");
    assert!(
        !signature.contains("->"),
        "seed_plan_catalogue must not return a Result: billing is never on a critical path, \
         and a failed catalogue write must not stop sending: {signature}"
    );
    // Loud, though. A failure that only shows up in `doctor` helps nobody who
    // does not run `doctor`.
    assert!(
        code.contains("the plan catalogue could not be seeded"),
        "a failed seed must be findable in the log by a fixed string"
    );
    assert!(
        code.contains("unknown_plan"),
        "the error line must name the symptom an operator would otherwise chase from the \
         browser end"
    );
}

#[test]
fn the_seed_is_gated_on_billing_being_enabled_before_anything_is_queried() {
    let code = run_rs();
    // The self-host promise, asserted on the shape as well as on the counter
    // below: a disabled instance must not even reach the transaction.
    let start = code
        .find("async fn seed_plan_catalogue(")
        .expect("the helper is declared");
    let body = &code[start..];
    let gate = body
        .find("if !service.enabled()")
        .expect("the gate is present");
    let call = body
        .find("service.seed_catalogue()")
        .expect("the call is present");
    assert!(
        gate < call,
        "billing must be checked before anything is written"
    );
}

// ── the self-host promise survives it ───────────────────────────────────────

#[tokio::test]
async fn seeding_costs_a_self_hosted_install_nothing() {
    // The context here holds a lazy pool pointed at a port nothing listens on,
    // so `Ok` is itself the proof that no query was issued: a write would come
    // back `Err`. And the counter proves no Stripe client was built.
    let service = BillingService::new(tp_api::test_support::ctx());
    let written = service
        .seed_catalogue()
        .await
        .expect("the seeder must not query the database with billing off");
    assert_eq!(
        written, 0,
        "a self-hosted install keeps the single `self_hosted` row the migration created"
    );
    assert_eq!(
        stripe_clients_constructed(),
        0,
        "the catalogue seed constructed a Stripe HTTP client on a self-hosted install"
    );
}

// ── the seeded rows are the audited numbers ─────────────────────────────────

#[test]
fn every_price_the_audit_expects_is_a_price_the_seeder_writes() {
    // `price_rows` is derived from `expected_prices` so the seeded row and the
    // audited expectation cannot come from separate arithmetic. This is the
    // cross-check that the derivation still covers the whole set: a tier the
    // seeder skipped would be a tier checkout answers `unknown_plan` for while
    // the audit reports it as merely "not configured".
    let mut checked = 0_usize;
    for expected in catalogue_expectations() {
        let tier = Tier::by_key(&expected.plan_key)
            .unwrap_or_else(|| panic!("{} is audited but is not a tier", expected.plan_key));
        let seeded = expected_prices(tier)
            .into_iter()
            .find(|price| price.term == expected.term)
            .unwrap_or_else(|| {
                panic!("{} {} is audited and never seeded", tier.key, expected.term)
            });
        assert_eq!(seeded.unit_amount_cents, expected.unit_amount_cents);
        assert_eq!(seeded.lookup_key, expected.lookup_key);
        checked = checked.saturating_add(1);
    }
    assert_eq!(
        checked, 8,
        "a loop that ran zero times would pass this test while checking nothing"
    );
}

// ── against a real database ─────────────────────────────────────────────────

/// A billing-enabled context on a real pool.
async fn cloud_ctx(url: &str) -> tp_app::AppCtx {
    let pool = sqlx::PgPool::connect(url).await.expect("connects");
    let mut config = tp_api::test_support::config();
    config.billing.enabled = true;
    // No STRIPE_SECRET_KEY: the catalogue leg of the audit runs on the database
    // alone, and the Stripe leg must report itself as not compared rather than
    // reach for a network this environment does not have.
    config.billing.stripe_secret_key = None;
    tp_app::AppCtx::build(tp_app::CtxParts::new(
        pool,
        config,
        tokio_util::sync::CancellationToken::new(),
    ))
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_seed_writes_the_rows_checkout_resolves_through() {
    let url = common::require_database_url();

    let ctx = cloud_ctx(&url).await;
    let pool = ctx.pool().clone();
    let service = BillingService::new(ctx);

    let written = service.seed_catalogue().await.expect("the seed writes");
    assert_eq!(written, 5, "Free, Starter, Growth, Scale and Enterprise");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a connection");

    // The exact read `create_checkout_session` performs, for the exact tier the
    // pricing page sells hardest.
    let row = tp_db::repo::billing::find_price(&mut conn, "growth", "monthly", "usd")
        .await
        .expect("the query runs")
        .expect(
            "before the seeder was wired in, this returned None and checkout answered \
             `unknown_plan` for every tier on every real instance",
        );
    assert_eq!(row.unit_amount_cents, 7_900, "$79/mo");
    assert_eq!(row.lookup_key, "growth_monthly_usd");
    assert!(row.active);
    assert_eq!(
        row.stripe_price_id, None,
        "the seeder must not pin a price id; checkout resolves the lookup key so a price can \
         be replaced in the dashboard without a deploy"
    );

    let annual = tp_db::repo::billing::find_price(&mut conn, "growth", "annual", "usd")
        .await
        .expect("the query runs")
        .expect("both terms are seeded");
    assert_eq!(
        annual.unit_amount_cents, 75_600,
        "the annual row charges the whole year, not the $63 the page displays per month"
    );

    // Every sellable tier and term, so a tier that silently dropped out of the
    // seed is caught rather than only Growth being checked.
    for expected in catalogue_expectations() {
        let found = tp_db::repo::billing::find_price(
            &mut conn,
            &expected.plan_key,
            expected.term.as_str(),
            &expected.currency,
        )
        .await
        .expect("the query runs")
        .unwrap_or_else(|| {
            panic!(
                "{} {} has no `plan_price` row; checkout would answer `unknown_plan`",
                expected.plan_key, expected.term
            )
        });
        assert_eq!(found.unit_amount_cents, expected.unit_amount_cents);
        assert_eq!(found.lookup_key, expected.lookup_key);
    }
    assert_eq!(
        Term::ALL.len(),
        2,
        "both terms must be in the expectation set for the loop above to mean anything"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn seeding_twice_changes_nothing_and_does_not_fail() {
    let url = common::require_database_url();

    let ctx = cloud_ctx(&url).await;
    let pool = ctx.pool().clone();
    let service = BillingService::new(ctx);

    service.seed_catalogue().await.expect("the first seed");
    // Concurrently, as a rolling deploy would. `on conflict do update` plus the
    // advisory lock is what makes this a no-op rather than a duplicate-key
    // error or a deadlock.
    let (first, second, third) = tokio::join!(
        service.seed_catalogue(),
        service.seed_catalogue(),
        service.seed_catalogue()
    );
    first.expect("a concurrent seed");
    second.expect("a concurrent seed");
    third.expect("a concurrent seed");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a connection");
    let rows = tp_db::repo::billing::prices_for_plan(&mut conn, "growth")
        .await
        .expect("the query runs");
    assert_eq!(
        rows.len(),
        2,
        "four seeds must leave two Growth prices, not eight: {rows:#?}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_price_audits_catalogue_leg_goes_green_once_the_catalogue_is_seeded() {
    let url = common::require_database_url();

    let ctx = cloud_ctx(&url).await;
    let service = BillingService::new(ctx);
    service.seed_catalogue().await.expect("the seed writes");

    let audit = service.audit_prices().await.expect("the audit runs");
    let (ok, not_run, failed) = audit.counts_for(PriceLeg::Catalogue);
    assert_eq!(
        (ok, not_run, failed),
        (8, 0, 0),
        "the catalogue leg must be clean on a seeded instance. This is the leg that made \
         `doctor` exit 2 on every real instance, correctly, because `plan_price` was empty: \
         {:#?}",
        audit
            .leg(PriceLeg::Catalogue)
            .map(tp_app::services::billing_prices::PriceFinding::statement)
            .collect::<Vec<_>>()
    );

    // …and the Stripe leg still says it did not run, rather than borrowing the
    // database leg's green tick. Nothing here asked Stripe anything.
    let (stripe_ok, stripe_not_run, _) = audit.counts_for(PriceLeg::Stripe);
    assert_eq!(stripe_ok, 0, "nothing was compared against Stripe");
    assert_eq!(stripe_not_run, 8, "and all eight must say so");
}

// ── what is NOT covered here ────────────────────────────────────────────────
//
// Stated plainly, because an untested path that nobody names reads as a tested
// one:
//
// * **No request ever reached api.stripe.com.** The checkout conversation is
//   exercised against a `wiremock` server in `billing.rs`, which proves the
//   bytes this code puts on the wire and proves nothing about whether Stripe
//   accepts them. That `price_data` has no `lookup_key` field, and that
//   `GET /v1/prices?lookup_keys[]=…` is how a lookup key becomes a `price_…`,
//   are read from Stripe's API reference, not observed.
// * **`outhey doctor` was not run.** Its verdict is derived from
//   `audit_prices`, whose catalogue leg is asserted above where a database
//   exists; the CLI itself needs a database and a built binary.
// * **The boot step has never executed.** `seed_plan_catalogue` needs a
//   database-backed `AppCtx` built by `run::execute`. Its wiring, ordering and
//   failure behaviour are asserted on the source above; its body has not run in
//   this environment.
// * **No rolling deploy was simulated across processes.** The concurrency test
//   above runs three seeds on one pool in one process, which exercises
//   `on conflict do update` and the advisory lock against real Postgres
//   locking, but not two containers starting at once.
