//! The TOTP HTTP surface: registered, reachable, and refusing what it should.
//!
//! The audit that produced this file found the enrolment logic sound and one
//! thing missing: `IdentityService::recovery_codes_remaining` was complete,
//! correct and called from nowhere. A whole-tree grep returned its definition
//! and no caller. That is this repository's signature defect, and it mattered
//! here specifically — "how many recovery codes are left" has no other source,
//! so a settings screen either fabricated the number or stayed silent while a
//! user ran out of codes.
//!
//! `GET /auth/mfa` is the caller. The first test below is the one that keeps it
//! honest: it asks the router, not the source, whether the route answers.
//!
//! The behavioural half needs Postgres. Those tests are `#[ignore]`d and take
//! their DSN from `common::require_database_url`, so a plain `cargo test`
//! counts them as ignored instead of passing without a database, and a run that
//! selected them fails rather than shrugs. See `tests/common/mod.rs`.
//!
//! # What is still not proven
//!
//! **Recovery codes.** That they are hashed at rest — the schema's own check is
//! `code_hash like '$argon2id$%'` — and that spending one twice fails the
//! second time is asserted nowhere.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one: `recovery_codes_are_hashed_and_single_use` was `#[ignore]`d, called
//! `require_database_url`, and then only printed. Being ignored-and-gated made
//! it look migrated, so CI's `database` job — the run that is meant to be the
//! real assurance — *selected* it and reported `ok` for an assertion that did
//! not exist. Closing this needs a fixture user carrying enrolled codes.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed so the database-gated tests can announce a skip.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;

fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

async fn status_of(method: &str, path: &str) -> StatusCode {
    app()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible")
        .status()
}

async fn openapi() -> serde_json::Value {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("the body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

/// Every MFA path the settings screen calls, with the method it uses.
///
/// This list is the contract between `web/src/components/settings/mfa.ts` and
/// this API. A path removed from the backend without the screen changing shows
/// up here rather than as a 404 in a user's browser.
const MFA_ROUTES: &[(&str, &str)] = &[
    ("get", "/auth/mfa"),
    ("post", "/auth/mfa/totp/start"),
    ("post", "/auth/mfa/totp/confirm"),
    ("delete", "/auth/mfa/totp"),
    ("post", "/auth/mfa/recovery_codes"),
];

// ── Wiring ──────────────────────────────────────────────────────────────────

/// The route that makes `recovery_codes_remaining` reachable actually answers.
///
/// Asked of the real router rather than by grepping for the handler, because a
/// handler that is written and never `.routes(…)`-registered is exactly the
/// failure this test exists to catch — and it reads identically in the source.
#[tokio::test]
async fn the_mfa_status_route_is_registered() {
    let status = status_of("GET", "/api/v1/auth/mfa").await;
    assert_ne!(
        status,
        StatusCode::NOT_FOUND,
        "GET /auth/mfa is not registered — `recovery_codes_remaining` would be \
         unreachable again and the security screen would have no honest source \
         for the count"
    );
    // Unauthenticated, so the only correct answer is a refusal to say.
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Every MFA route the UI calls is registered.
#[tokio::test]
async fn every_mfa_route_the_screen_calls_is_served() {
    for (method, path) in MFA_ROUTES {
        let status = status_of(&method.to_uppercase(), &format!("/api/v1{path}")).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{} {path} is not registered, but the security screen calls it",
            method.to_uppercase()
        );
    }
}

/// And they are all documented, so the OpenAPI document a client generates from
/// is not missing the second-factor surface.
#[tokio::test]
async fn the_mfa_routes_are_all_in_the_openapi_document() {
    let doc = openapi().await;
    let paths = doc
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .expect("the document has paths");

    for (method, path) in MFA_ROUTES {
        let entry = paths
            .get(*path)
            .unwrap_or_else(|| panic!("{path} is absent from the OpenAPI document"));
        assert!(
            entry.get(*method).is_some(),
            "{path} is documented but not for {method}"
        );
    }
}

/// Not one of them may be reached without a session.
///
/// Enrolling, confirming, disabling and regenerating are all account-takeover
/// primitives if they answer an anonymous caller.
#[tokio::test]
async fn no_mfa_route_answers_an_anonymous_caller() {
    for (method, path) in MFA_ROUTES {
        let status = status_of(&method.to_uppercase(), &format!("/api/v1{path}")).await;
        assert!(
            matches!(
                status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST
            ),
            "{} {path} answered {status} to an anonymous caller; it must refuse",
            method.to_uppercase()
        );
        assert_ne!(status, StatusCode::OK);
    }
}

/// The status response never carries a secret.
///
/// A structural guard on the shape rather than on one handler: the enrolment
/// secret is returned exactly once, by `totp/start`, and any later endpoint
/// that grew a `secret` field would be handing it out on every page load.
#[tokio::test]
async fn the_mfa_status_schema_exposes_no_secret_material() {
    let doc = openapi().await;
    let schema = doc
        .pointer("/components/schemas/MfaStatusResponse")
        .expect("MfaStatusResponse is in the document");
    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");

    // Sorted, because the document preserves declaration order and this
    // assertion is about the *set* of fields, not the order they are written in.
    let mut names: Vec<&str> = properties.keys().map(String::as_str).collect();
    names.sort_unstable();
    // `workspace_requires_mfa` is the workspace's step-up policy, and it is a
    // *policy* flag rather than anything derived from the factor itself: it
    // says whether `Tenant::require_fresh_mfa` will actually demand a second
    // factor, which the security screen states in words so that enrolling is
    // not mistaken for being protected. It carries no secret material, which is
    // what the forbidden list below continues to enforce.
    assert_eq!(
        names,
        vec![
            "enabled",
            "object",
            "recovery_codes_remaining",
            "workspace_requires_mfa"
        ],
        "the status object must carry the count and the policy flag, and nothing else"
    );
    for forbidden in ["secret", "otpauth_uri", "recovery_codes", "code_hash"] {
        assert!(
            !properties.contains_key(forbidden),
            "MfaStatusResponse exposes `{forbidden}` — a secret must never be \
             readable after enrolment"
        );
    }
}

/// The seed is returned by exactly one endpoint, and it is the enrolment one.
#[tokio::test]
async fn only_the_enrolment_response_carries_the_seed() {
    let doc = openapi().await;
    let schemas = doc
        .pointer("/components/schemas")
        .and_then(serde_json::Value::as_object)
        .expect("the document has schemas");

    let carriers: Vec<&str> = schemas
        .iter()
        .filter(|(_, schema)| {
            schema
                .get("properties")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|properties| properties.contains_key("otpauth_uri"))
        })
        .map(|(name, _)| name.as_str())
        .collect();

    assert_eq!(
        carriers,
        vec!["TotpStartResponse"],
        "the otpauth URI carries the seed; exactly one response may contain it"
    );
}

// ── Behaviour that needs a database ─────────────────────────────────────────

/// The replay floor has to survive the round trip to Postgres.
///
/// `Totp::verify` refusing a spent step is only half the defence; the other
/// half is `record_totp_step`'s compare-and-swap, and a CAS is not a CAS until
/// two writers have raced through it. Nothing without a database can assert
/// that, which is exactly why this is gated rather than mocked.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_replay_floor_is_persisted_and_advances_once() {
    let url = common::require_database_url();

    let ctx = common::ctx_with_database(url);

    // A real account, because the factor needs a user to hang off.
    //
    // This used to mint a fresh `UserId` and probe for it with
    // `repo::user::require`, which cannot succeed — nothing had inserted that
    // row — and then `return` when the probe failed. A bare return from a test
    // body is a pass, so every one of the three assertions below was unreached
    // on every run that ever selected this test, CI's database job included,
    // and the CAS the file exists to pin was never once executed. The shared
    // fixture is what makes the test possible rather than theatre.
    let owner = common::register_owner(&ctx, "totp replay").await;
    let user_id = owner.user.id;

    let pool = ctx.pool();
    // Selected to run and pointed at a DSN, so an unreachable database is an
    // error, not a shrug — the same rule `common::require_database_url` applies
    // to a missing DSN, for the same reason.
    let mut conn = tp_db::WorkspaceScope::system()
        .acquire(pool)
        .await
        .expect("OUTHEY_TEST_DATABASE_URL is set, so the database must be reachable");

    // A factor row, then the same step written twice. The first write advances
    // the floor; the second must not, because its guard no longer holds.
    let factor_id = uuid::Uuid::now_v7();
    let seed = tp_domain::auth::totp::generate_secret().expect("entropy");
    let sealed =
        tp_db::repo::session::seal_totp_secret(b"a-test-master-key", 1, user_id, factor_id, &seed)
            .expect("the seed seals");

    tp_db::repo::session::insert_totp_factor(
        &mut conn,
        factor_id,
        user_id,
        "test",
        &sealed.ciphertext,
        &sealed.nonce,
        &sealed.key_id,
        "SHA1",
        6,
        30,
    )
    .await
    .expect("the factor inserts");

    let step = 56_666_666_i64;
    assert!(
        tp_db::repo::session::record_totp_step(&mut conn, factor_id, step)
            .await
            .expect("the first write runs"),
        "the first acceptance must advance the floor"
    );
    assert!(
        !tp_db::repo::session::record_totp_step(&mut conn, factor_id, step)
            .await
            .expect("the second write runs"),
        "replaying the same step must not advance the floor a second time"
    );
    assert!(
        !tp_db::repo::session::record_totp_step(&mut conn, factor_id, step - 1)
            .await
            .expect("the third write runs"),
        "an older step must never move the floor backwards"
    );
}
