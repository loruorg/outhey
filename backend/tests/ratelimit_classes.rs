//! Rate limiting at the edge: the classes, the headers, the keying, and what
//! happens when the limiter itself cannot answer.
//!
//! Most of this runs with **no database in reach** — the pool is
//! `tp_db::connect_lazy` pointed at a port nothing listens on (SPEC.md §6).
//! That is not a workaround here; it is the subject. "What does the limiter do
//! when Postgres is unreachable" is a question that can only be asked with an
//! unreachable Postgres, and the answer (fail-open or fail-closed, per class) is
//! a security decision that deserves a test rather than a comment.
//!
//! The tests that need real counting — that the upsert does not lose increments
//! under concurrency, that the 429 arrives on the right request — are at the
//! bottom, gated on `OUTHEY_TEST_DATABASE_URL` and skipped cleanly when it is
//! unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed for the same reason: the database-gated tests below
// announce that they skipped, and a skip nobody can see is indistinguishable
// from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderValue};
use sqlx::{Connection as _, Executor as _};
use tp_api::error::ErrorCode;
use tp_api::middleware::rate_limit::{
    ClassLimits, Degrade, Subjects, Unavailable, class_of, client_ip, degrade, enforce,
    policies_for, response_to,
};
use tp_app::AppCtx;
use tp_app::config::TrustedProxy;
use tp_db::DbError;
use tp_db::counters::RateClass;
use tp_db::repo::rate_limit::{self as repo, Dimension};
use tp_domain::clock::Clock as _;

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid address")
}

fn proxies(specs: &[&str]) -> Vec<TrustedProxy> {
    specs
        .iter()
        .map(|spec| TrustedProxy::parse(spec).expect("valid CIDR"))
        .collect()
}

fn forwarded(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(value).expect("valid header"),
    );
    headers
}

// ── Keying, which is the part an attacker attacks ───────────────────────────

#[test]
fn a_client_cannot_evade_the_limit_by_writing_its_own_forwarded_header() {
    // This is the failure that makes the whole limiter decorative: if a request
    // may name its own source address, every request is a new subject key and
    // the counter never passes one.
    let attacker = ip("203.0.113.9");
    let mut seen = Vec::new();
    for claimed in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] {
        let resolved = client_ip(
            Some(attacker),
            &forwarded(claimed),
            &proxies(&["10.0.0.0/8"]),
        );
        seen.push(resolved.expect("the peer is always knowable here"));
    }
    assert!(
        seen.iter().all(|addr| *addr == attacker),
        "three forged headers produced {seen:?}; every one of them must key on the peer"
    );

    // And the subject key follows the resolved address, so three forged
    // requests share one bucket.
    let subjects: Vec<_> = seen.iter().map(|addr| repo::ip_subject(*addr)).collect();
    assert_eq!(subjects[0], subjects[1]);
    assert_eq!(subjects[1], subjects[2]);
}

#[test]
fn only_a_trusted_hop_makes_the_forwarded_header_worth_reading() {
    let trusted = proxies(&["10.0.0.0/8"]);

    // Behind the proxy: the rightmost entry the proxy did not append is the
    // client, and everything to its left is whatever the client claimed.
    assert_eq!(
        client_ip(
            Some(ip("10.0.0.7")),
            &forwarded("198.51.100.1, 203.0.113.5, 10.0.0.7"),
            &trusted
        ),
        Some(ip("203.0.113.5"))
    );

    // Straight to the app from an address that is not a configured proxy: the
    // header is ignored outright.
    assert_eq!(
        client_ip(
            Some(ip("203.0.113.9")),
            &forwarded("198.51.100.1"),
            &trusted
        ),
        Some(ip("203.0.113.9"))
    );
}

#[test]
fn an_unattributable_request_is_not_counted_against_a_shared_bucket() {
    // With no peer and no configured proxies there is nothing honest to key on.
    // Pooling every such request into one bucket would take the instance down
    // rather than limit anybody.
    assert_eq!(client_ip(None, &forwarded("1.2.3.4"), &[]), None);
    let policies = policies_for(
        RateClass::Public,
        &Subjects::from_ip(None),
        &config().http.rate_limits,
    );
    assert!(policies.is_empty());
}

#[test]
fn the_workspace_and_key_dimensions_come_only_from_a_verified_identity() {
    // There is no constructor that takes a workspace from a header, and a
    // request that has proved nothing produces no workspace policy.
    let anonymous = Subjects::from_ip(Some(ip("198.51.100.4")));
    let policies = policies_for(RateClass::Read, &anonymous, &config().http.rate_limits);
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0].dimension, Dimension::Ip);
}

#[test]
fn the_narrowest_dimension_is_evaluated_first() {
    // `evaluate` stops at the first refusal. IP-first means a flood from one
    // address cannot spend the workspace's allowance on its way to being
    // refused.
    let subjects = Subjects::from_ip(Some(ip("198.51.100.4")))
        .for_workspace(tp_domain::ids::WorkspaceId::from_uuid(uuid::Uuid::now_v7()));
    let policies = policies_for(RateClass::Write, &subjects, &config().http.rate_limits);
    assert_eq!(policies[0].dimension, Dimension::Ip);
    assert_eq!(policies[1].dimension, Dimension::Workspace);
}

// ── The classes and their numbers ───────────────────────────────────────────

#[test]
fn every_class_in_the_specification_has_a_limit_and_a_degradation_choice() {
    // design-api.md §3.1 lists ten classes. A class that existed in the
    // taxonomy but not in the table would be a route with no ceiling.
    let classes = [
        RateClass::Auth,
        RateClass::Read,
        RateClass::Write,
        RateClass::Bulk,
        RateClass::Send,
        RateClass::Expensive,
        RateClass::Analytics,
        RateClass::Tracking,
        RateClass::Public,
        RateClass::WebhookIngest,
    ];
    for class in classes {
        let limits = ClassLimits::defaults(class);
        assert!(
            limits.ip > 0 || limits.workspace > 0,
            "{} has no ceiling on any dimension",
            class.as_str()
        );
        assert!(limits.window_seconds > 0);
        // Every class states a choice; `degrade` is exhaustive so this is a
        // reminder rather than a discovery.
        let _ = degrade(class);
    }
}

#[test]
fn auth_is_the_strictest_class_and_the_only_one_with_an_account_dimension() {
    let auth = ClassLimits::defaults(RateClass::Auth);
    assert_eq!(auth.ip, 10);
    assert_eq!(auth.account, 5);
    assert_eq!(auth.window_seconds, 900);

    for class in [RateClass::Read, RateClass::Write, RateClass::Public] {
        assert_eq!(
            ClassLimits::defaults(class).account,
            0,
            "only auth counts per account"
        );
        assert!(ClassLimits::defaults(class).ip > auth.ip);
    }
}

#[test]
fn an_account_is_counted_by_digest_so_the_limiter_is_not_a_user_directory() {
    // `rate_bucket` has no row-level security by design. An address in it would
    // be readable by anything that can read the table.
    let subjects = Subjects::from_ip(Some(ip("198.51.100.4"))).for_account("alice@example.com");
    let policies = policies_for(RateClass::Auth, &subjects, &config().http.rate_limits);
    let account = policies
        .iter()
        .find(|policy| policy.dimension == Dimension::Account)
        .expect("auth counts per account");
    assert!(account.subject_key.starts_with("acct:"));
    assert!(!account.subject_key.contains("alice"));
    assert!(!account.subject_key.contains('@'));
}

#[test]
fn a_route_that_declares_no_class_is_still_limited() {
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("/api/v1/anything")
        .body(axum::body::Body::empty())
        .expect("valid request");
    assert_eq!(class_of(&request), RateClass::Write);
}

// ── Degradation, asked of a database that is genuinely not there ────────────

fn config() -> tp_app::AppConfig {
    tp_api::test_support::config()
}

/// A context whose database is genuinely unreachable, and quickly so.
///
/// The pool points at a port nothing listens on; the short acquire timeout only
/// stops each of these assertions waiting ten seconds to be told what it
/// already knows.
fn ctx_without_a_database() -> tp_app::AppCtx {
    let mut config = tp_api::test_support::config();
    config.database.acquire_timeout = std::time::Duration::from_millis(250);
    tp_api::test_support::ctx_with(config)
}

#[tokio::test]
async fn the_general_api_stays_up_when_the_limiter_cannot_reach_the_database() {
    // Failing closed here would convert "the rate-limit table is slow" into
    // "the whole API is down". The request behind this one still has to reach
    // the same database, so nothing unbounded is being let through.
    let ctx = ctx_without_a_database();
    for class in [RateClass::Read, RateClass::Write, RateClass::Analytics] {
        let headers = enforce(&ctx, class, &Subjects::from_ip(Some(ip("198.51.100.4"))))
            .await
            .unwrap_or_else(|error| {
                panic!("{} must fail open, got {error:?}", class.as_str());
            });
        assert!(
            headers.is_empty(),
            "a limiter that measured nothing must claim nothing"
        );
        assert_eq!(degrade(class), Degrade::Open);
    }
}

#[tokio::test]
async fn login_is_refused_rather_than_run_unmetered_when_the_limiter_is_down() {
    // The other direction of the same trade. An unmetered `auth` class is an
    // open brute-force window, and a window that opens exactly when the
    // instance is unhealthy is the one an attacker waits for.
    let ctx = ctx_without_a_database();
    let error = enforce(
        &ctx,
        RateClass::Auth,
        &Subjects::from_ip(Some(ip("198.51.100.4"))).for_account("alice@example.com"),
    )
    .await
    .expect_err("auth fails closed");

    assert_eq!(error.code(), ErrorCode::ServiceUnavailable);
    assert_eq!(error.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(degrade(RateClass::Auth), Degrade::Closed);

    let problem = error.to_problem_json();
    assert_eq!(problem["status"], 503);
    assert_eq!(problem["code"], "service_unavailable");
    assert!(
        problem.get("detail").is_none(),
        "a 5xx never carries an internal detail on the wire: {problem}"
    );
    // The operator learns which class refused from the log line and this
    // error's own `Display`, which is where an internal cause belongs.
    assert!(
        error.to_string().contains("auth"),
        "the log line must name the class that refused: {error}"
    );
}

#[tokio::test]
async fn the_money_and_reputation_classes_fail_closed_too() {
    let ctx = ctx_without_a_database();
    for class in [RateClass::Send, RateClass::Bulk, RateClass::Expensive] {
        let subjects = Subjects::from_ip(Some(ip("198.51.100.4")))
            .for_workspace(tp_domain::ids::WorkspaceId::from_uuid(uuid::Uuid::now_v7()));
        match enforce(&ctx, class, &subjects).await {
            Ok(_) => panic!("{} must fail closed", class.as_str()),
            Err(error) => assert_eq!(error.code(), ErrorCode::ServiceUnavailable),
        }
    }
}

#[tokio::test]
async fn a_class_switched_off_costs_no_query_at_all() {
    // A self-hosted instance may set any class to `0` (unlimited). That must
    // not mean "one upsert per request to learn it is unlimited" — which is
    // also why this passes with no database.
    let mut config = tp_api::test_support::config();
    config.http.rate_limits.anon_per_minute = 0;
    config.http.rate_limits.api_per_minute = 0;
    config.http.rate_limits.ui_per_minute = 0;
    let ctx = tp_api::test_support::ctx_with(config);

    // `public` has only an IP ceiling, and the operator has removed it.
    let headers = enforce(
        &ctx,
        RateClass::Public,
        &Subjects::from_ip(Some(ip("198.51.100.4"))),
    )
    .await
    .expect("an unlimited class permits everything without asking");
    assert!(headers.is_empty());
}

// ── Real counting, against a real database ──────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_limit_binds_on_the_request_after_the_ceiling() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let subject = format!("ip:test-{}", uuid::Uuid::now_v7());

    let policy = repo::Policy::per_minute(
        "read-ip",
        Dimension::Ip,
        subject.clone(),
        RateClass::Read,
        3,
    );

    for expected_remaining in [2, 1, 0] {
        let decision = repo::count(ctx.pool(), &policy, now, 1)
            .await
            .expect("the upsert runs");
        assert!(decision.allowed);
        assert_eq!(decision.remaining, expected_remaining);
    }

    // The fourth is the first refusal — the ceiling is inclusive.
    let refused = repo::count(ctx.pool(), &policy, now, 1)
        .await
        .expect("the upsert runs");
    assert!(!refused.allowed);
    assert_eq!(refused.remaining, 0);
    assert!(refused.retry_after_seconds >= 1);
}

/// Concurrent writers in the burst below.
const RACERS: usize = 50;

/// How many of the burst must get through for it to have *measured* anything.
///
/// Not a performance assertion — it is the guard against a vacuous pass. A
/// burst in which one writer lands and forty-nine are starved satisfies "the
/// window holds what was acknowledged" trivially (`1 == 1`), and a
/// read-modify-write limiter would satisfy it too. Such a burst is a
/// non-measurement, and the test discards it and fires another rather than
/// accepting it.
///
/// Chosen from measurement, not taste. Probing the burst 24 times — 10 on an
/// idle box and 14 against 20 CPU burners plus a 30-client `pgbench` on the
/// same database — 23 runs landed all 50 and one landed 1. Partial bursts do
/// occur outside that sample (the flake this replaces was typically 43 of 50
/// landing, with 7 refused), so the floor has to sit well below 50 or a
/// perfectly good measurement gets thrown away and the flake comes back as a
/// discard loop. It also has to sit well above 1. Anywhere in the middle works;
/// the midpoint is the least arbitrary place to stand.
const MEASURED_FLOOR: usize = 25;

/// How many bursts may be discarded as non-measurements before the test gives
/// up and says so.
///
/// The one degenerate burst in 24 gives a per-burst rate near 4% under load far
/// worse than CI's, so four independent attempts miss with probability ~3e-6.
/// That is the honest shape: a box too busy to run a concurrent burst at all is
/// a real finding and this fails loudly with that sentence, but it will not
/// happen by accident.
const BURST_ATTEMPTS: usize = 4;

/// How many further passes a writer the burst could not land may take.
///
/// Each pass runs after the burst is over, so it is uncontended and lands
/// first time in practice. Five is a budget, not an expectation: if it is ever
/// exhausted the test fails rather than asserting less.
const CONTENTION_PASSES: usize = 5;

/// Did this writer fail because the machine was saturated, rather than because
/// the limiter is wrong?
///
/// Both arms are provably **"the statement never applied"**, which is what
/// makes counting one as zero honest and retrying it safe:
///
/// * [`DbError::LockTimeout`] is SQLSTATE `55P03` — Postgres cancelled the
///   statement and rolled it back;
/// * [`DbError::PoolTimeout`] means no connection was ever acquired, so nothing
///   was sent at all. This is the *same* convoy seen one layer up: while the
///   pool's connections sit in a contended upsert, the writers behind them run
///   out of `acquire_timeout`.
///
/// [`DbError::Unreachable`] is deliberately **not** here. A database that
/// disappears mid-test is a failure, and folding it in is exactly how this
/// predicate would rot into "any error is fine".
fn is_saturation(error: &DbError) -> bool {
    error.is_lock_timeout() || matches!(error, DbError::PoolTimeout { .. })
}

/// Fire [`RACERS`] increments at one subject at once and report how they went.
///
/// Returns `(acknowledged, contended)`. Panics on any error that is not
/// saturation: classify by the error, never by the count, or a real defect
/// arrives disguised as a shortfall in the total.
async fn burst(ctx: &AppCtx, subject: &str, now: DateTime<Utc>) -> (usize, usize) {
    let mut tasks = Vec::with_capacity(RACERS);
    for _ in 0..RACERS {
        let ctx = ctx.clone();
        let subject = subject.to_owned();
        tasks.push(tokio::spawn(async move {
            let policy =
                repo::Policy::per_minute("read-ip", Dimension::Ip, subject, RateClass::Read, 1_000);
            repo::count(ctx.pool(), &policy, now, 1).await.map(|_| ())
        }));
    }

    let mut acknowledged = 0_usize;
    let mut contended = 0_usize;
    for task in tasks {
        match task.await.expect("the task completes") {
            Ok(()) => acknowledged += 1,
            Err(error) if is_saturation(&error) => contended += 1,
            Err(error) => panic!("an upsert failed for a reason that is not contention: {error}"),
        }
    }
    assert_eq!(
        acknowledged + contended,
        RACERS,
        "every writer must be accounted for"
    );
    (acknowledged, contended)
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn concurrent_requests_do_not_lose_increments() {
    // The hazard PRODUCT.md names. A `select count; update count = $n` limiter
    // under fifty concurrent requests counts to something less than fifty, and
    // the difference is free requests.
    //
    // # Why this does not simply assert `50` after the burst
    //
    // It used to, and it was flaky (#68). The reason is not a lost increment
    // and not the anti-pattern migration 0201 removed from the audit chain —
    // `UPSERT_SQL` is a single statement, `rate_bucket` carries no trigger, and
    // there is no create-if-absent to delete. It is that fifty writers on one
    // row is a convoy, and the pool-wide `lock_timeout` is 5 s of **wall
    // clock**. Waiters queue on the holder's XID as `ShareLock on transaction
    // N`, which is not a fair queue: every waiter is granted the instant the
    // holder commits, so all of them wake together and re-race for the tuple.
    // Measured on a clean database, and written down in
    // `docs/self-host/scaling.md` under "The rate limiter's counter is also one
    // row": the uncontended upsert is 1.2 ms at the median, and the same
    // statement under sustained contention reaches seconds and then trips the
    // 5 s budget outright — with `pgbench` and no Rust in the picture at all.
    // Asserting that fifty of them fit inside one budget is asserting that the
    // machine is idle, which is not a property of this product.
    //
    // So the burst asserts the two things that are true of the *limiter*
    // whatever the machine is doing, and neither of them is weaker than the
    // count it replaces:
    //
    //  1. the window holds **exactly** the increments the database
    //     acknowledged — not one fewer (a lost increment, the original
    //     hazard) and not one more (a `55P03` that counted anyway);
    //  2. contention is the *only* thing a writer is allowed to fail on.
    //
    // Then every increment the burst could not land is retried until the window
    // reaches the full fifty, so the final assertion is still `== RACERS`.
    //
    // # The one way this could have gone vacuous, and what stops it
    //
    // Assertion (1) is trivially true of a burst that degenerated to a single
    // writer: `1 == 1`, which a read-modify-write limiter also satisfies. That
    // is not a hypothetical — probing under load produced exactly one such
    // burst in 24 (`acknowledged=1 contended=49`). A *floor* on the count would
    // have turned that run back into the flake this is fixing, so instead a
    // burst that measured nothing is **discarded and fired again**: see
    // [`MEASURED_FLOOR`] and [`BURST_ATTEMPTS`]. Retrying a measurement that
    // did not happen is not the same as lowering the bar for one that did.
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();

    let mut measured = None;
    for _ in 0..BURST_ATTEMPTS {
        // A fresh subject per attempt, so a discarded burst leaves nothing
        // behind for the next one to count.
        let subject = format!("ip:race-{}", uuid::Uuid::now_v7());
        let (acknowledged, contended) = burst(&ctx, &subject, now).await;

        // (1) The arithmetic, and the part that cannot flake. Checked on
        // *every* burst including the discarded ones — it is free, it is valid
        // whatever the machine did, and a limiter that invents increments under
        // starvation is worth catching on the attempt that starved.
        let after_burst = repo::peek(ctx.pool(), &subject, RateClass::Read, now, 60)
            .await
            .expect("the count reads");
        assert_eq!(
            usize::try_from(after_burst).expect("a count is not negative"),
            acknowledged,
            "{acknowledged} upserts were acknowledged under {RACERS}-way contention and \
             {after_burst} were stored: an increment was lost or invented"
        );

        if acknowledged >= MEASURED_FLOOR {
            measured = Some((subject, contended));
            break;
        }
    }

    let (subject, contended) = measured.unwrap_or_else(|| {
        panic!(
            "no burst got {MEASURED_FLOOR} of {RACERS} writers through in {BURST_ATTEMPTS} \
             attempts: this machine cannot run the concurrency this test measures, which is \
             a finding about the machine and not a reason to assert less"
        )
    });

    // (2) Now land the rest. A saturated writer never applied its statement, so
    // the increment is still owed and charging it now is not double-counting —
    // which assertion (1) has just proved, because a writer that came back
    // `55P03` or pool-starved contributed nothing to `after_burst`.
    let mut owed = contended;
    for _ in 0..CONTENTION_PASSES {
        if owed == 0 {
            break;
        }
        // One attempt per increment still owed, then settle up at the end of
        // the pass. Deciding the pass length up front is what keeps this a
        // bounded number of attempts rather than a spin.
        let attempts = owed;
        let mut landed = 0_usize;
        for _ in 0..attempts {
            let policy = repo::Policy::per_minute(
                "read-ip",
                Dimension::Ip,
                subject.clone(),
                RateClass::Read,
                1_000,
            );
            match repo::count(ctx.pool(), &policy, now, 1).await {
                Ok(_) => landed += 1,
                Err(error) if is_saturation(&error) => {}
                Err(error) => {
                    panic!("a retried upsert failed on something other than contention: {error}")
                }
            }
        }
        owed -= landed;
    }
    assert_eq!(
        owed, 0,
        "{owed} increments never landed in {CONTENTION_PASSES} uncontended passes: \
         this is no longer contention"
    );

    // The whole point, unchanged: fifty requests, fifty counted.
    let counted = repo::peek(ctx.pool(), &subject, RateClass::Read, now, 60)
        .await
        .expect("the count reads");
    assert_eq!(
        usize::try_from(counted).expect("a count is not negative"),
        RACERS,
        "an increment was lost"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_successful_login_forgets_the_account_counter_but_not_the_address() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let identifier = format!("alice-{}@example.com", uuid::Uuid::now_v7());
    let account = repo::account_subject(&identifier);
    let address = format!("ip:auth-{}", uuid::Uuid::now_v7());

    let account_policy = repo::Policy {
        name: "auth-account".to_owned(),
        dimension: Dimension::Account,
        subject_key: account.clone(),
        class: RateClass::Auth,
        limit: 5,
        window_seconds: repo::AUTH_WINDOW_SECONDS,
    };
    let address_policy = repo::Policy {
        name: "auth-ip".to_owned(),
        dimension: Dimension::Ip,
        subject_key: address.clone(),
        class: RateClass::Auth,
        limit: 10,
        window_seconds: repo::AUTH_WINDOW_SECONDS,
    };

    for _ in 0..4 {
        repo::count(ctx.pool(), &account_policy, now, 1)
            .await
            .expect("counted");
        repo::count(ctx.pool(), &address_policy, now, 1)
            .await
            .expect("counted");
    }

    // The password was right on the fifth attempt.
    repo::reset(ctx.pool(), &account, RateClass::Auth)
        .await
        .expect("the account counter clears");

    let account_now = repo::peek(
        ctx.pool(),
        &account,
        RateClass::Auth,
        now,
        repo::AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("reads");
    assert_eq!(account_now, 0, "a success must clear the account counter");

    let address_now = repo::peek(
        ctx.pool(),
        &address,
        RateClass::Auth,
        now,
        repo::AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("reads");
    assert_eq!(
        address_now, 4,
        "one success from an address does not vouch for the next ten guesses from it"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_refusal_stops_the_evaluation_before_the_broader_counter_is_touched() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let narrow = format!("ip:stop-{}", uuid::Uuid::now_v7());
    let broad = format!("ws:stop-{}", uuid::Uuid::now_v7());

    let policies = vec![
        repo::Policy::per_minute("read-ip", Dimension::Ip, narrow.clone(), RateClass::Read, 1),
        repo::Policy::per_minute(
            "read",
            Dimension::Workspace,
            broad.clone(),
            RateClass::Read,
            1_000,
        ),
    ];

    let first = repo::evaluate(ctx.pool(), &policies, now)
        .await
        .expect("evaluates");
    assert!(first.allowed());
    assert_eq!(first.evaluated.len(), 2);

    let second = repo::evaluate(ctx.pool(), &policies, now)
        .await
        .expect("evaluates");
    assert!(!second.allowed());
    assert_eq!(
        second.evaluated.len(),
        1,
        "the workspace policy must not be evaluated once the IP policy refused"
    );

    let workspace_count = repo::peek(ctx.pool(), &broad, RateClass::Read, now, 60)
        .await
        .expect("reads");
    assert_eq!(
        workspace_count, 1,
        "a refused flood must not spend the workspace's allowance"
    );
}

// ── A real `55P03`, not a synthesised one (#72) ─────────────────────────────

/// Hold the counter row the way a competing writer does, and let go.
///
/// A held row lock is what a flood *is* from the point of view of any one
/// request: some other session got to the counter first and has not committed
/// yet. `lock_timeout = 0` on this connection because it is the holder, not a
/// waiter — the same shape `tests/audit_chain_concurrency.rs` uses.
///
/// Returns a handle that must be awaited so the lock is released before the
/// test ends.
fn hold_the_counter_row(
    url: String,
    subject: String,
    window_start: DateTime<Utc>,
    hold: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = sqlx::PgConnection::connect(&url)
            .await
            .expect("a connection of its own");
        conn.execute("set lock_timeout = 0")
            .await
            .expect("clears the timeout");
        let mut tx = conn.begin().await.expect("begins");
        // The same upsert the limiter runs. It creates the row and holds the
        // lock on it until this transaction ends.
        sqlx::query(
            "insert into rate_bucket (subject_key, class, window_start, count) \
             values ($1, 'read', $2, 1) \
             on conflict (subject_key, class, window_start) do update \
                set count = rate_bucket.count + excluded.count",
        )
        .bind(&subject)
        .bind(window_start)
        .execute(&mut *tx)
        .await
        .expect("takes the counter row");

        tokio::time::sleep(hold).await;
        tx.rollback().await.expect("lets go");
    })
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_contended_counter_is_read_as_load_and_shed_rather_than_waved_through() {
    // The defect this test exists for: a flood contends with itself on the
    // counter row, the upsert dies `55P03`, and `read` — which fails *open* —
    // used to answer that by running unmetered for exactly the traffic that
    // caused it.
    //
    // Everything here is a real Postgres lock. The unit tests in
    // `middleware/rate_limit.rs` construct a `DbError::LockTimeout` by hand,
    // which proves the policy but assumes the premise; this proves the premise
    // — that *this* statement, against *this* table, under a genuinely held
    // row lock, produces `LockTimeout` and not some other `DbError` that would
    // classify as an outage and fail open.
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url.clone());
    let now = ctx.clock().now();
    let subject = format!("ip:contend-{}", uuid::Uuid::now_v7());
    let window_start = repo::window_start(now, 60);

    let holder = hold_the_counter_row(
        url.clone(),
        subject.clone(),
        window_start,
        std::time::Duration::from_secs(3),
    );
    // Let the holder actually take the lock before racing it. Without this the
    // waiter can win, and a test that measured no contention is not evidence.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let mut waiter = sqlx::PgConnection::connect(&url)
        .await
        .expect("a second connection");
    // Far below the pool's 5 s so the test does not spend five seconds proving
    // a wait it has already established.
    waiter
        .execute("set lock_timeout = '400ms'")
        .await
        .expect("bounds the wait");

    let policy = repo::Policy::per_minute(
        "read-ip",
        Dimension::Ip,
        subject.clone(),
        RateClass::Read,
        1_000,
    );
    let error = repo::count(&mut waiter, &policy, now, 1)
        .await
        .expect_err("the counter row is held, so this cannot land");

    // Classify by the error, never by the fact that something failed.
    assert!(
        error.is_lock_timeout(),
        "a held counter row must produce 55P03, got {error:?}"
    );
    assert_eq!(
        Unavailable::classify(&error),
        Unavailable::Contention,
        "55P03 on the counter is evidence of load, not of an outage"
    );

    // The whole point: `read` fails open on an outage and must not here.
    assert_eq!(degrade(RateClass::Read), Degrade::Open);
    assert_eq!(
        response_to(RateClass::Read, Unavailable::classify(&error)),
        Degrade::Closed,
        "a flood must not switch the limiter off for itself"
    );

    holder.await.expect("the holder lets go");

    // Positive control: with the lock released the very same call succeeds, so
    // the refusal above was the contention and not a broken policy or a
    // subject the table would never accept.
    let recovered = repo::count(&mut waiter, &policy, now, 1)
        .await
        .expect("the same upsert lands once the row is free");
    assert!(recovered.allowed);
    assert_eq!(
        recovered.remaining, 999,
        "the rolled-back holder left no increment behind"
    );
}
