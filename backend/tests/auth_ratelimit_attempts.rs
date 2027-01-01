//! The `auth` rate-limit class, which counts **failures rather than requests**.
//!
//! This is the class design-api.md §3.1 states as "10 / 15 min per IP, and 5 /
//! 15 min per account (whichever first). Failures counted; successes reset the
//! account counter", and it is the one class deliberately missing from the
//! tower layer that meters the rest of `/api/v1`. A layer runs before the
//! handler knows whether the credential was right, so all it could count is
//! requests — and a user who signs in successfully ten times in a quarter of an
//! hour would be locked out for succeeding. These tests are the record of that
//! sentence being honoured, not merely written down.
//!
//! The half that needs no database asks the questions an unreachable Postgres
//! can answer better than a reachable one: which refusals are charged to the
//! caller at all, and what happens when the limiter itself is down (`auth`
//! fails closed — an unmetered login endpoint is a brute-force window). The
//! half that needs real counting is gated on `OUTHEY_TEST_DATABASE_URL`,
//! because a threshold is not a threshold until something counts to it.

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

use std::net::{IpAddr, Ipv6Addr};

use tp_api::error::ErrorCode;
use tp_api::middleware::rate_limit::AuthAttempt;
use tp_app::services::identity::AuthError;
use tp_db::counters::RateClass;
use tp_db::repo::rate_limit::{self as repo, AUTH_WINDOW_SECONDS, Dimension};
use tp_domain::auth::Role;
use tp_domain::clock::Clock as _;

/// A fresh address per test, so one test's counters are never another's.
///
/// A v6 address built from a uuid rather than a fixed v4: the counter table is
/// keyed by subject string, and two tests that chose `198.51.100.4` would share
/// a bucket and fail in whichever order they happened to run.
fn unique_ip() -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(uuid::Uuid::now_v7().into_bytes()))
}

fn unique_account() -> String {
    format!("ana-{}@acme.example", uuid::Uuid::now_v7())
}

// ── Which refusals are charged to the caller ────────────────────────────────

#[test]
fn a_guess_is_charged_and_a_broken_request_is_not() {
    // The distinction is load-bearing in both directions. Counting a `422` from
    // a malformed body would let a client with a broken retry loop lock out the
    // address it is trying to use; counting a `501` from an instance with
    // registration closed would let anyone lock out an *arbitrary* address by
    // posting rubbish at `/auth/register`. Not counting a wrong password would
    // leave the class doing nothing at all.
    for guess in [
        AuthError::InvalidCredentials,
        AuthError::AccountLocked {
            retry_after_seconds: 60,
        },
        AuthError::InvalidToken,
        AuthError::TokenExpired,
        AuthError::InvalidApiKey,
        AuthError::Unauthenticated,
        // Returned only for an address that exists, so an unmetered one is an
        // account-enumeration oracle.
        AuthError::SsoRequired,
        AuthError::EmailTaken,
    ] {
        assert!(
            guess.is_failed_attempt(),
            "{guess} is a guess and must cost an attempt"
        );
    }

    for innocent in [
        // The instance's configuration, not the caller's guess.
        AuthError::RegistrationDisabled,
        AuthError::SetupComplete,
        // Our fault. Charging a caller for our outage turns a degraded instance
        // into a locked one.
        AuthError::Internal("the disk caught fire"),
        AuthError::Db(tp_db::DbError::from(sqlx::Error::PoolTimedOut)),
        // Answers to a caller who had already proved who they were.
        AuthError::ReauthRequired,
        AuthError::InsufficientRole {
            required: Role::Admin,
        },
        AuthError::InsufficientScope {
            required: "leads:write",
        },
        AuthError::NotFound,
    ] {
        assert!(
            !innocent.is_failed_attempt(),
            "{innocent} is not a guess and must not cost an attempt"
        );
    }
}

// ── The limiter is actually reached, and `auth` fails closed ────────────────

/// A context whose pool points at a port nothing listens on.
fn ctx_without_a_database() -> tp_app::AppCtx {
    tp_api::test_support::ctx()
}

#[tokio::test]
async fn a_charged_failure_really_goes_to_the_limiter() {
    // `auth` fails closed ([`degrade`]), so an unreachable limiter answers
    // `503`. That is the observable proof that `enforce` was called at all: the
    // helper was present and uncalled before, and a helper nobody calls is
    // indistinguishable from one that does not exist.
    let ctx = ctx_without_a_database();
    let attempt = AuthAttempt::new(Some(unique_ip())).for_account(&unique_account());

    let error = attempt.failed(&ctx, AuthError::InvalidCredentials).await;
    assert_eq!(
        error.code(),
        ErrorCode::ServiceUnavailable,
        "an unmetered login endpoint is a brute-force window, so this class does not run unmetered"
    );
    assert_eq!(error.status(), http::StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn an_uncharged_refusal_never_touches_the_limiter() {
    // With the limiter unreachable, a refusal that reached it would come back
    // `503`. `signup_disabled` must come back as itself — otherwise a closed
    // instance would answer every registration attempt with a lie about its
    // own availability.
    let ctx = ctx_without_a_database();
    let attempt = AuthAttempt::new(Some(unique_ip())).for_account(&unique_account());

    let error = attempt.failed(&ctx, AuthError::RegistrationDisabled).await;
    assert_eq!(error.code(), ErrorCode::SignupDisabled);
    assert_eq!(error.status(), http::StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn clearing_a_counter_that_cannot_be_reached_does_not_fail_the_login() {
    // The password was right. Failing the request because a *counter* could not
    // be tidied would be refusing a caller who did everything correctly; the
    // consequence of swallowing it is an allowance left stricter than it should
    // be, which is the safe direction.
    let ctx = ctx_without_a_database();
    AuthAttempt::new(Some(unique_ip()))
        .for_account(&unique_account())
        .succeeded(&ctx)
        .await;
}

#[test]
fn the_account_is_hashed_into_the_subject_and_never_stored() {
    let email = "ana@acme.example";
    let attempt = AuthAttempt::new(Some(unique_ip())).for_account(email);
    let policies = tp_api::middleware::rate_limit::policies_for(
        RateClass::Auth,
        attempt.subjects(),
        &tp_api::test_support::config().http.rate_limits,
    );

    let dimensions: Vec<_> = policies.iter().map(|policy| policy.dimension).collect();
    assert_eq!(
        dimensions,
        vec![Dimension::Ip, Dimension::Account],
        "narrowest first, so a flood from one address never spends the account's allowance"
    );
    assert!(
        policies
            .iter()
            .all(|policy| !policy.subject_key.contains("ana")),
        "the counter table must not become a list of who tried to log in"
    );
    assert!(
        policies
            .iter()
            .all(|policy| policy.window_seconds == AUTH_WINDOW_SECONDS),
        "the class window is fifteen minutes, not the one-minute default"
    );
    assert_eq!(policies[0].limit, 10, "10 / 15 min per IP");
    assert_eq!(policies[1].limit, 5, "5 / 15 min per account");
}

// ── The threshold, against a real database ──────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_sixth_failure_against_one_account_is_refused() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let attempt = AuthAttempt::new(Some(unique_ip())).for_account(&unique_account());

    // Five guesses fit inside the account ceiling, and each comes back as the
    // credential failure it was — identical for an unknown account and a wrong
    // password, which is the enumeration defence.
    for number in 1..=5 {
        let error = attempt.failed(&ctx, AuthError::InvalidCredentials).await;
        assert_eq!(
            error.code(),
            ErrorCode::InvalidCredentials,
            "guess {number} is still within the allowance"
        );
    }

    // The sixth is refused for rate rather than answered for credentials.
    // Repeating `invalid_credentials` an eleventh time invites a twelfth guess.
    let refused = attempt.failed(&ctx, AuthError::InvalidCredentials).await;
    assert_eq!(refused.code(), ErrorCode::RateLimited);
    assert_eq!(refused.status(), http::StatusCode::TOO_MANY_REQUESTS);

    let problem = refused.to_problem_json();
    assert_eq!(
        problem["scope"], "account",
        "the account ceiling of 5 binds before the address ceiling of 10"
    );
    assert_eq!(problem["policy"], "auth-account");
    assert!(
        problem["detail"]
            .as_str()
            .expect("a detail line")
            .contains("(5/900s)"),
        "the detail names the ceiling and the window it applies over"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_eleventh_failure_from_one_address_is_refused_even_across_accounts() {
    // The shape the per-account counter cannot see: one host working through a
    // list of addresses, one guess each. Nothing spends an account's five, and
    // without the address ceiling nothing would ever refuse it.
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let address = unique_ip();

    for number in 1..=10 {
        let error = AuthAttempt::new(Some(address))
            .for_account(&unique_account())
            .failed(&ctx, AuthError::InvalidCredentials)
            .await;
        assert_eq!(
            error.code(),
            ErrorCode::InvalidCredentials,
            "guess {number} is still within the address allowance"
        );
    }

    let refused = AuthAttempt::new(Some(address))
        .for_account(&unique_account())
        .failed(&ctx, AuthError::InvalidCredentials)
        .await;
    assert_eq!(refused.code(), ErrorCode::RateLimited);
    assert_eq!(refused.to_problem_json()["scope"], "ip");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_successful_login_clears_the_account_counter_and_leaves_the_address_alone() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let account = unique_account();
    let address = unique_ip();
    let attempt = AuthAttempt::new(Some(address)).for_account(&account);

    // Four mistyped passwords, then the fifth one is right.
    for _ in 0..4 {
        attempt.failed(&ctx, AuthError::InvalidCredentials).await;
    }
    attempt.succeeded(&ctx).await;

    let account_count = repo::peek(
        ctx.pool(),
        &repo::account_subject(&account),
        RateClass::Auth,
        now,
        AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("the counter reads");
    assert_eq!(
        account_count, 0,
        "a user who mistypes four times and then gets it right must not spend the rest of the \
         window one attempt from a refusal"
    );

    let address_count = repo::peek(
        ctx.pool(),
        &repo::ip_subject(address),
        RateClass::Auth,
        now,
        AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("the counter reads");
    assert_eq!(
        address_count, 4,
        "one person signing in from an address does not vouch for the next ten guesses from it"
    );

    // And the practical consequence: five more mistakes are all still answered
    // for credentials rather than for rate.
    for number in 1..=5 {
        let error = attempt.failed(&ctx, AuthError::InvalidCredentials).await;
        assert_eq!(
            error.code(),
            ErrorCode::InvalidCredentials,
            "the cleared account counter must give guess {number} its full allowance back"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_success_never_costs_an_attempt() {
    // The reason this class is not on the layer. A layer counting every request
    // would refuse the eleventh *successful* login of a quarter hour — a person
    // on a shared office address, moving between browsers, locked out for
    // doing everything right.
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let address = unique_ip();

    for _ in 0..20 {
        AuthAttempt::new(Some(address))
            .for_account(&unique_account())
            .succeeded(&ctx)
            .await;
    }

    let address_count = repo::peek(
        ctx.pool(),
        &repo::ip_subject(address),
        RateClass::Auth,
        now,
        AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("the counter reads");
    assert_eq!(
        address_count, 0,
        "twenty successful logins must not have moved the counter at all"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_uncharged_refusal_leaves_the_counter_where_it_was() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let now = ctx.clock().now();
    let address = unique_ip();
    let attempt = AuthAttempt::new(Some(address)).for_account(&unique_account());

    for _ in 0..30 {
        let error = attempt.failed(&ctx, AuthError::RegistrationDisabled).await;
        assert_eq!(error.code(), ErrorCode::SignupDisabled);
    }

    let address_count = repo::peek(
        ctx.pool(),
        &repo::ip_subject(address),
        RateClass::Auth,
        now,
        AUTH_WINDOW_SECONDS,
    )
    .await
    .expect("the counter reads");
    assert_eq!(
        address_count, 0,
        "thirty requests to a closed instance must not lock the address out of logging in"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_forgot_password_endpoint_counts_requests_because_it_has_no_failures() {
    // It answers `202` for an address with no account in exactly the same shape
    // as for one that has — the enumeration defence — so the handler never
    // learns of a failure. Left unmetered it is an unmetered way to make this
    // instance send mail to an address of the caller's choosing.
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let attempt = AuthAttempt::new(Some(unique_ip())).for_account(&unique_account());

    for number in 1..=5 {
        attempt
            .spend(&ctx)
            .await
            .unwrap_or_else(|error| panic!("request {number} is within the allowance: {error}"));
    }
    let refused = attempt.spend(&ctx).await.expect_err("the sixth is refused");
    assert_eq!(refused.code(), ErrorCode::RateLimited);
    assert_eq!(refused.to_problem_json()["scope"], "account");
}

// ── Mail that a stranger can ask for ────────────────────────────────────────

/// One `POST` through the real router, from `ip`.
async fn post_from(
    ctx: &tp_app::AppCtx,
    ip: IpAddr,
    path: &str,
    cookies: &str,
    body: String,
) -> http::Response<axum::body::Body> {
    use tower::ServiceExt as _;

    let csrf = cookies
        .split("; ")
        .find_map(|cookie| cookie.strip_prefix("tp_csrf="))
        .unwrap_or_default();
    let mut request = http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("cookie", cookies)
        .header("x-csrf-token", csrf)
        .body(axum::body::Body::from(body))
        .expect("valid request");
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            ip, 443,
        )));
    tp_api::router(ctx.clone(), None)
        .oneshot(request)
        .await
        .expect("infallible")
}

fn registration() -> String {
    serde_json::json!({
        "email": unique_account(),
        "password": common::FIXTURE_PASSWORD,
        "name": "Ana Rocha",
        "workspace_name": common::unique_workspace_name("mailbomb"),
    })
    .to_string()
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn sign_ups_from_one_address_are_limited_and_others_go_on() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let busy = unique_ip();
    let path = "/api/v1/auth/register";
    let first = post_from(&ctx, busy, path, "", registration()).await;
    assert_eq!(first.status(), http::StatusCode::CREATED);
    for _ in 1..10 {
        AuthAttempt::new(Some(busy))
            .spend(&ctx)
            .await
            .expect("within the allowance, so an accepted sign-up costs one");
    }
    let refused = post_from(&ctx, busy, path, "", registration()).await;
    assert_eq!(refused.status(), http::StatusCode::TOO_MANY_REQUESTS);
    let other = post_from(&ctx, unique_ip(), path, "", registration()).await;
    assert_eq!(other.status(), http::StatusCode::CREATED);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn one_account_cannot_ask_for_verification_mail_without_end() {
    // The database compares the end of a link with its own clock.
    let ctx = common::TestCtx::on(common::require_database_url())
        .with_system_clock()
        .build();
    let account = post_from(
        &ctx,
        unique_ip(),
        "/api/v1/auth/register",
        "",
        registration(),
    )
    .await;
    let cookies = account
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let mut answers = Vec::new();
    for _ in 0..6 {
        // A new address each time: the limit is on the account.
        let path = "/api/v1/auth/email/verify/send";
        let answer = post_from(&ctx, unique_ip(), path, &cookies, String::new()).await;
        answers.push(answer.status());
    }
    let (last, before) = answers.split_last().expect("six answers");
    assert_eq!(*last, http::StatusCode::TOO_MANY_REQUESTS);
    // This context has no mail server, so each request within the limit ends at the mail.
    assert!(
        before
            .iter()
            .all(|status| *status == http::StatusCode::SERVICE_UNAVAILABLE),
        "{before:?}"
    );
}
