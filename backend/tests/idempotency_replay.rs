//! `Idempotency-Key`: claim, replay, and the conflict that stops a retry from
//! becoming a second campaign launch.
//!
//! The header-shaped half runs with no database in reach. The half that matters
//! most — that two requests carrying one key produce exactly one execution — is
//! gated on `OUTHEY_TEST_DATABASE_URL`, because the claim *is* an
//! `insert … on conflict do nothing` and there is no honest way to test an
//! atomic insert without the thing that makes it atomic.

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

use http::{HeaderMap, HeaderValue};
use tp_api::error::ErrorCode;
use tp_api::extract::idempotency::{
    HEADER, IdempotencyKey, REPLAY_HEADER, RequestFingerprint, replay_response,
};

fn headers_with(key: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER, HeaderValue::from_str(key).expect("valid header"));
    headers
}

// ── The header contract ─────────────────────────────────────────────────────

#[test]
fn a_required_key_is_named_when_it_is_missing_rather_than_silently_skipped() {
    // `Idem: req` covers campaign activation, sending, bulk import commits and
    // every billing mutation — the operations where a duplicate costs money or
    // sends a prospect a second email. Accepting the request without a key
    // would be quietly promising a safety this endpoint cannot then provide.
    let error = IdempotencyKey::require(&HeaderMap::new()).expect_err("required");
    assert_eq!(error.code(), ErrorCode::ValidationFailed);
    assert_eq!(error.status(), http::StatusCode::UNPROCESSABLE_ENTITY);
    assert!(error.to_string().contains("Idempotency-Key"));

    // And a request that brought one is accepted on the same path.
    let accepted = IdempotencyKey::require(&headers_with("0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10"))
        .expect("a well-formed key is accepted");
    assert_eq!(accepted.as_str(), "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10");
}

#[test]
fn a_key_short_enough_to_collide_is_refused() {
    // A one-character key collides across unrelated requests from the same
    // workspace, and the resulting replay hands one caller another's response.
    assert!(IdempotencyKey::parse("abc").is_err());
    assert!(IdempotencyKey::parse("0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10").is_ok());
}

#[test]
fn the_fingerprint_distinguishes_a_retry_from_a_different_request() {
    let launch = RequestFingerprint::compute(
        "POST",
        "/api/v1/campaigns/0190f2a1/activate",
        "",
        br#"{"confirm":true}"#,
    );
    let retry = RequestFingerprint::compute(
        "POST",
        "/api/v1/campaigns/0190f2a1/activate",
        "",
        br#"{"confirm":true}"#,
    );
    let other = RequestFingerprint::compute(
        "POST",
        "/api/v1/campaigns/0190f2a2/activate",
        "",
        br#"{"confirm":true}"#,
    );

    assert_eq!(launch, retry, "a byte-identical retry is the same request");
    assert_ne!(launch, other, "a different campaign is a different request");
    assert_eq!(launch.as_bytes().len(), 32);
}

#[test]
fn a_replay_is_labelled_as_one_and_repeats_the_original_status() {
    let response = replay_response(202, &serde_json::json!({"object": "job", "id": "0190"}));
    assert_eq!(response.status(), http::StatusCode::ACCEPTED);
    assert_eq!(
        response.headers()[REPLAY_HEADER],
        "true",
        "a client must be able to tell a replay from a second execution"
    );
}

// ── The claim, against a real database ──────────────────────────────────────

/// A registered owner and the workspace they own, because `idempotency_key`
/// references `workspace(id)` and is under forced row-level security.
async fn workspace(ctx: &tp_app::AppCtx) -> tp_domain::ids::WorkspaceId {
    let registered = common::register_owner(ctx, "idem-replay").await;
    registered.workspace_id
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_launch_replays_instead_of_launching_twice() {
    use tp_api::extract::idempotency::{Begin, begin};
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = IdempotencyKey::parse(&format!("launch-{}", uuid::Uuid::now_v7())).expect("valid");
    let fingerprint = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", br#"{"a":1}"#);

    // First attempt: the key is fresh, the work runs, the response is stored.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let guard = match begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect("the claim succeeds")
    {
        Begin::Proceed(guard) => guard,
        Begin::Replay(_) => panic!("a fresh key must not replay"),
    };
    guard
        .finish(&mut tx, 201, &serde_json::json!({"id": "camp_1"}))
        .await
        .expect("the response is stored");
    tx.commit().await.expect("commits");

    // The client's connection dropped and it retried with the same key.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let replay = begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect("the replay resolves");
    match replay {
        Begin::Replay(response) => {
            assert_eq!(response.status(), http::StatusCode::CREATED);
            assert_eq!(response.headers()[REPLAY_HEADER], "true");
        }
        Begin::Proceed(_) => panic!("a repeat must not execute a second time"),
    }
    tx.commit().await.expect("commits");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_same_key_on_a_different_body_is_a_conflict_not_a_replay() {
    use tp_api::extract::idempotency::begin;
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = IdempotencyKey::parse(&format!("reuse-{}", uuid::Uuid::now_v7())).expect("valid");
    let first = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", br#"{"name":"Q3"}"#);
    let second = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", br#"{"name":"Q4"}"#);

    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let guard = match begin(
        &mut tx,
        workspace_id,
        &key,
        first,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect("claims")
    {
        tp_api::extract::idempotency::Begin::Proceed(guard) => guard,
        tp_api::extract::idempotency::Begin::Replay(_) => panic!("a fresh key must not replay"),
    };
    guard
        .finish(&mut tx, 201, &serde_json::json!({"id": "camp_q3"}))
        .await
        .expect("stores");
    tx.commit().await.expect("commits");

    // Reusing the key for a genuinely different request. Replaying here would
    // return the Q3 campaign as if it were the Q4 one, with a 201.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let error = begin(
        &mut tx,
        workspace_id,
        &key,
        second,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect_err("a different body is a conflict");
    assert_eq!(error.code(), ErrorCode::IdempotencyKeyReuse);
    assert_eq!(error.status(), http::StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_second_request_while_the_first_is_running_is_told_to_wait() {
    use tp_api::extract::idempotency::begin;
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = IdempotencyKey::parse(&format!("flight-{}", uuid::Uuid::now_v7())).expect("valid");
    let fingerprint = RequestFingerprint::compute("POST", "/api/v1/messages", "", b"{}");

    // The first request claims the key and commits the claim without finishing
    // — the shape of a request that is still running.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/messages",
    )
    .await
    .expect("claims");
    tx.commit().await.expect("commits");

    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let error = begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/messages",
    )
    .await
    .expect_err("the first one is still in flight");
    assert_eq!(error.code(), ErrorCode::IdempotencyKeyInFlight);
    assert_eq!(error.status(), http::StatusCode::CONFLICT);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_server_error_is_not_stored_so_the_retry_really_re_executes() {
    use tp_api::extract::idempotency::{Begin, begin};
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = IdempotencyKey::parse(&format!("fail-{}", uuid::Uuid::now_v7())).expect("valid");
    let fingerprint = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", b"{}");

    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let guard = match begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect("claims")
    {
        Begin::Proceed(guard) => guard,
        Begin::Replay(_) => panic!("a fresh key must not replay"),
    };
    // The handler blew up. The first attempt may have done nothing at all, so
    // storing this would strand the caller behind its own retry for 24 hours.
    guard
        .finish(&mut tx, 500, &serde_json::json!({"code": "internal"}))
        .await
        .expect("releases");
    tx.commit().await.expect("commits");

    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let again = begin(
        &mut tx,
        workspace_id,
        &key,
        fingerprint,
        "POST",
        "/api/v1/campaigns",
    )
    .await
    .expect("the key is free again");
    assert!(
        matches!(again, Begin::Proceed(_)),
        "a retry after a 500 must genuinely re-execute"
    );
    tx.commit().await.expect("commits");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn two_workspaces_may_choose_the_same_key_without_seeing_each_other() {
    use tp_api::extract::idempotency::{Begin, begin};
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let one = workspace(&ctx).await;
    let two = workspace(&ctx).await;
    assert_ne!(one, two);

    // A uuid a client generated. Nothing stops two tenants generating the same
    // string, and if they shared a record one would receive the other's
    // response body.
    let key = IdempotencyKey::parse(&format!("shared-{}", uuid::Uuid::now_v7())).expect("valid");
    let fingerprint = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", b"{}");

    for workspace_id in [one, two] {
        let scope = WorkspaceScope::authorized(workspace_id, Actor::System);
        let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
        let claimed = begin(
            &mut tx,
            workspace_id,
            &key,
            fingerprint,
            "POST",
            "/api/v1/campaigns",
        )
        .await
        .expect("claims");
        assert!(
            matches!(claimed, Begin::Proceed(_)),
            "the key is per workspace, so each tenant claims its own"
        );
        tx.commit().await.expect("commits");
    }
}
