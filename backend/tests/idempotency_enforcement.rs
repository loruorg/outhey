//! `Idempotency-Key` as a handler actually holds it: `Plan::require` on the
//! routes design-api.md §1.8 marks `Idem: req`, and `Plan::run` around the work.
//!
//! `tests/idempotency_replay.rs` covers the claim primitive. This file covers
//! the combinator built on it — the thing a campaign-activation or bulk-import
//! handler calls — and the property that matters most about it: **the work does
//! not run twice**. A replay that returned the right bytes while having launched
//! the campaign a second time would pass every assertion about a response body
//! and would still have sent a prospect two emails, so every test here counts
//! executions rather than trusting the status line.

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

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use tp_api::error::ErrorCode;
use tp_api::extract::idempotency::{HEADER, IdempotencyKey, Plan, REPLAY_HEADER};

fn headers_with(key: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER, HeaderValue::from_str(key).expect("valid header"));
    headers
}

fn uri(path: &str) -> Uri {
    path.parse().expect("valid uri")
}

fn unique_key() -> IdempotencyKey {
    IdempotencyKey::parse(&format!("launch-{}", uuid::Uuid::now_v7())).expect("valid")
}

// ── The plan, before any database is involved ───────────────────────────────

#[test]
fn a_required_key_is_refused_by_name_rather_than_quietly_skipped() {
    // Every route marked `Idem: req` — campaign activation, sending or
    // scheduling a message, a bulk import commit, a credit-consuming call,
    // every billing mutation — is one where a duplicate costs money,
    // reputation, or a second email to a prospect. Accepting the request
    // without a key would be quietly promising a safety the endpoint cannot
    // then provide.
    let error = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &HeaderMap::new(),
        br#"{"ignore_warnings":[]}"#,
    )
    .expect_err("the header is required here");
    assert_eq!(error.code(), ErrorCode::ValidationFailed);
    assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(error.to_string().contains("Idempotency-Key"));
}

#[test]
fn an_optional_key_is_absence_and_not_an_error() {
    let plan = Plan::optional(
        &Method::POST,
        &uri("/api/v1/queue/items/0190f2a1/requeue"),
        &HeaderMap::new(),
        b"{}",
    )
    .expect("`Idem: yes` accepts a request without one");
    assert!(plan.is_none());

    // …but a key nobody can honour is still refused. A client that sent one
    // believes it has retry safety, and silently ignoring the header would be
    // the one failure it cannot detect.
    let error = Plan::optional(
        &Method::POST,
        &uri("/api/v1/queue/items/0190f2a1/requeue"),
        &headers_with("short"),
        b"{}",
    )
    .expect_err("a malformed key is named");
    assert_eq!(error.code(), ErrorCode::ValidationFailed);
}

#[test]
fn the_plan_fingerprints_the_request_it_was_presented_with() {
    let key = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";
    let launch = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(key),
        br#"{"ignore_warnings":[]}"#,
    )
    .expect("valid");
    let retry = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(key),
        br#"{"ignore_warnings":[]}"#,
    )
    .expect("valid");
    let other_campaign = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a2/activate"),
        &headers_with(key),
        br#"{"ignore_warnings":[]}"#,
    )
    .expect("valid");
    let other_body = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(key),
        br#"{"ignore_warnings":["low_volume"]}"#,
    )
    .expect("valid");

    assert_eq!(
        launch.fingerprint(),
        retry.fingerprint(),
        "a byte-identical retry is the same request"
    );
    assert_ne!(launch.fingerprint(), other_campaign.fingerprint());
    assert_ne!(launch.fingerprint(), other_body.fingerprint());
    assert_eq!(launch.key().as_str(), key);
}

#[test]
fn query_order_is_not_a_different_request() {
    let key = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";
    let one = Plan::require(
        &Method::POST,
        &uri("/api/v1/leads/bulk?list_id=1&verify=true"),
        &headers_with(key),
        b"{}",
    )
    .expect("valid");
    let two = Plan::require(
        &Method::POST,
        &uri("/api/v1/leads/bulk?verify=true&list_id=1"),
        &headers_with(key),
        b"{}",
    )
    .expect("valid");
    assert_eq!(
        one.fingerprint(),
        two.fingerprint(),
        "the same request written two ways must not look like a key reuse"
    );
}

// ── The combinator, against a real database ─────────────────────────────────

/// A registered owner and the workspace they own, because `idempotency_key`
/// references `workspace(id)` and is under forced row-level security.
async fn workspace(ctx: &tp_app::AppCtx) -> tp_domain::ids::WorkspaceId {
    let registered = common::register_owner(ctx, "idem").await;
    registered.workspace_id
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_launch_replays_and_the_work_runs_exactly_once() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        br#"{"ignore_warnings":[]}"#,
    )
    .expect("valid");

    let launches = Arc::new(AtomicUsize::new(0));

    // The client posted, the connection dropped before the response arrived,
    // and it posted again with the same key. Twice.
    for attempt in 1..=3 {
        let counter = Arc::clone(&launches);
        let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
        let response = plan
            .run(&mut tx, workspace_id, move |_conn| {
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok((
                        StatusCode::OK,
                        serde_json::json!({"object": "campaign", "status": "active"}),
                    ))
                })
            })
            .await
            .expect("the claim resolves");
        tx.commit().await.expect("commits");

        assert_eq!(response.status(), StatusCode::OK, "attempt {attempt}");
        if attempt == 1 {
            assert!(
                !response.headers().contains_key(REPLAY_HEADER),
                "the first execution is not a replay"
            );
        } else {
            assert_eq!(
                response.headers()[REPLAY_HEADER],
                "true",
                "a client must be able to tell a replay from a second execution"
            );
        }
    }

    assert_eq!(
        launches.load(Ordering::SeqCst),
        1,
        "three posts of one key launched the campaign {} times",
        launches.load(Ordering::SeqCst)
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_same_key_on_a_different_body_is_a_conflict_and_runs_nothing() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = unique_key();
    let path = uri("/api/v1/leads/bulk");
    let first = Plan::require(
        &Method::POST,
        &path,
        &headers_with(key.as_str()),
        br#"{"items":[{"email":"q3@acme.example"}]}"#,
    )
    .expect("valid");
    let second = Plan::require(
        &Method::POST,
        &path,
        &headers_with(key.as_str()),
        br#"{"items":[{"email":"q4@acme.example"}]}"#,
    )
    .expect("valid");

    let imports = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&imports);
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    first
        .run(&mut tx, workspace_id, move |_conn| {
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok((StatusCode::ACCEPTED, serde_json::json!({"object": "job"})))
            })
        })
        .await
        .expect("the first import runs");
    tx.commit().await.expect("commits");

    // Reusing the key for a genuinely different import. Replaying here would
    // return the Q3 job as if it were the Q4 one, with a `202`, and the Q4
    // leads would never be imported at all.
    let counter = Arc::clone(&imports);
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let error = second
        .run(&mut tx, workspace_id, move |_conn| {
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok((StatusCode::ACCEPTED, serde_json::json!({"object": "job"})))
            })
        })
        .await
        .expect_err("a different body under one key is a conflict");
    assert_eq!(error.code(), ErrorCode::IdempotencyKeyReuse);
    assert_eq!(error.status(), StatusCode::CONFLICT);

    assert_eq!(
        imports.load(Ordering::SeqCst),
        1,
        "the conflicting request must be refused before the work begins"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_failed_handler_rolls_its_claim_back_so_the_retry_re_executes() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        b"{}",
    )
    .expect("valid");

    // The handler blew up. The caller never commits, so the claim goes back
    // with the work — the alternative is a caller stranded behind its own
    // unfinished claim for the next 24 hours, which is the one failure of this
    // mechanism a client cannot work around.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let error = plan
        .run(&mut tx, workspace_id, |_conn| {
            Box::pin(async move {
                Err(tp_api::ApiError::with_detail(
                    ErrorCode::InternalError,
                    "the scheduler was unreachable",
                ))
            })
        })
        .await
        .expect_err("the work failed");
    assert_eq!(error.code(), ErrorCode::InternalError);
    drop(tx);

    let ran = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ran);
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    plan.run(&mut tx, workspace_id, move |_conn| {
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok((StatusCode::OK, serde_json::json!({"object": "campaign"})))
        })
    })
    .await
    .expect("the key is free again");
    tx.commit().await.expect("commits");

    assert_eq!(
        ran.load(Ordering::SeqCst),
        1,
        "a retry after a failure that did nothing must genuinely re-execute"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_stored_rejection_is_replayed_rather_than_re_evaluated() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        b"{}",
    )
    .expect("valid");

    // design-api.md §1.8: "The stored status code is replayed with it, including
    // 4xx." A handler that wants its rejection replayed hands it back as an
    // `Ok((status, body))` rather than as an error, and the retry gets the same
    // answer without the preflight running twice.
    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let response = plan
        .run(&mut tx, workspace_id, |_conn| {
            Box::pin(async move {
                Ok((
                    StatusCode::CONFLICT,
                    serde_json::json!({"code": "invalid_state_transition"}),
                ))
            })
        })
        .await
        .expect("the rejection is a response, not an error");
    tx.commit().await.expect("commits");
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
    let replay = plan
        .run(&mut tx, workspace_id, |_conn| {
            Box::pin(async move { panic!("a replay must not reach the handler") })
        })
        .await
        .expect("the stored rejection replays");
    tx.commit().await.expect("commits");
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    assert_eq!(replay.headers()[REPLAY_HEADER], "true");
}

// ── The detached combinator the wired handlers actually use ─────────────────
//
// `POST /campaigns/{id}/activate`, `POST /leads/import` and
// `POST /leads/imports/{id}/confirm` call `Plan::run_scoped`, not `Plan::run`:
// the campaign and lead services open their own transactions, so the claim
// cannot be held on the connection the work runs on without spending two
// connections per in-flight request. These tests assert that the three outcomes
// design-api.md §1.8 fixes are the same either way.

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_launch_replays_when_the_service_owns_its_own_transaction() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        br#"{"clearance_hash":null}"#,
    )
    .expect("valid");

    let launches = Arc::new(AtomicUsize::new(0));

    for attempt in 1..=3 {
        let counter = Arc::clone(&launches);
        let response = plan
            .run_scoped(ctx.pool(), &scope, workspace_id, move || async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok((
                    StatusCode::OK,
                    serde_json::json!({"object": "campaign", "status": "active"}),
                ))
            })
            .await
            .expect("the claim resolves");

        assert_eq!(response.status(), StatusCode::OK, "attempt {attempt}");
        if attempt == 1 {
            assert!(!response.headers().contains_key(REPLAY_HEADER));
        } else {
            assert_eq!(response.headers()[REPLAY_HEADER], "true");
        }
    }

    assert_eq!(
        launches.load(Ordering::SeqCst),
        1,
        "three posts of one key launched the campaign {} times",
        launches.load(Ordering::SeqCst)
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_detached_claim_on_a_different_body_is_a_conflict_and_runs_nothing() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let key = unique_key();
    let path = uri("/api/v1/leads/import");
    let q3 = Plan::require(
        &Method::POST,
        &path,
        &headers_with(key.as_str()),
        br#"{"csv":"email\nq3@acme.example\n"}"#,
    )
    .expect("valid");
    let q4 = Plan::require(
        &Method::POST,
        &path,
        &headers_with(key.as_str()),
        br#"{"csv":"email\nq4@acme.example\n"}"#,
    )
    .expect("valid");

    let staged = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&staged);
    q3.run_scoped(ctx.pool(), &scope, workspace_id, move || async move {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok((
            StatusCode::OK,
            serde_json::json!({"object": "import_batch"}),
        ))
    })
    .await
    .expect("the first import stages");

    // Replaying here would hand back the Q3 balance sheet as if it described
    // the Q4 file, and the Q4 rows would never be staged at all.
    let counter = Arc::clone(&staged);
    let error = q4
        .run_scoped(ctx.pool(), &scope, workspace_id, move || async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok((
                StatusCode::OK,
                serde_json::json!({"object": "import_batch"}),
            ))
        })
        .await
        .expect_err("a different body under one key is a conflict");
    assert_eq!(error.code(), ErrorCode::IdempotencyKeyReuse);
    assert_eq!(error.status(), StatusCode::CONFLICT);

    assert_eq!(
        staged.load(Ordering::SeqCst),
        1,
        "the conflicting request must be refused before the work begins"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_detached_claim_is_released_when_the_work_fails() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/leads/imports/0190f2a1/confirm"),
        &headers_with(unique_key().as_str()),
        b"",
    )
    .expect("valid");

    // The claim commits before the work runs here, so nothing rolls it back —
    // `run_scoped` has to release it explicitly. Without that release the
    // operator's retry would be answered `409 idempotency_key_in_flight` for the
    // next 24 hours for a confirmation that never happened.
    let error = plan
        .run_scoped(ctx.pool(), &scope, workspace_id, || async move {
            Err(tp_api::ApiError::with_detail(
                ErrorCode::InternalError,
                "the apply pass could not be scheduled",
            ))
        })
        .await
        .expect_err("the work failed");
    assert_eq!(error.code(), ErrorCode::InternalError);

    let ran = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ran);
    let response = plan
        .run_scoped(ctx.pool(), &scope, workspace_id, move || async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok((
                StatusCode::OK,
                serde_json::json!({"object": "import_batch"}),
            ))
        })
        .await
        .expect("the key is free again");

    assert!(
        !response.headers().contains_key(REPLAY_HEADER),
        "a retry after a failure that did nothing is a fresh execution, not a replay"
    );
    assert_eq!(
        ran.load(Ordering::SeqCst),
        1,
        "a retry after a failure that did nothing must genuinely re-execute"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_detached_5xx_is_not_stored_so_the_retry_re_executes() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let workspace_id = workspace(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace_id, Actor::System);

    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        b"{}",
    )
    .expect("valid");

    // design-api.md §1.8: "5xx responses are never stored." The first attempt
    // may have done nothing at all, and replaying a 500 forever would strand a
    // campaign that could have launched on the next try.
    let runs = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let counter = Arc::clone(&runs);
        let response = plan
            .run_scoped(ctx.pool(), &scope, workspace_id, move || async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"code": "internal_error"}),
                ))
            })
            .await
            .expect("the claim resolves");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!response.headers().contains_key(REPLAY_HEADER));
    }
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "a server error must not be replayed as though it were an answer"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn two_workspaces_may_choose_the_same_key_without_seeing_each_other() {
    use tp_db::{Actor, WorkspaceScope};

    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let one = workspace(&ctx).await;
    let two = workspace(&ctx).await;
    assert_ne!(one, two);

    // Nothing stops two tenants generating the same string, and if they shared
    // a record one would receive the other's response body.
    let plan = Plan::require(
        &Method::POST,
        &uri("/api/v1/campaigns/0190f2a1/activate"),
        &headers_with(unique_key().as_str()),
        b"{}",
    )
    .expect("valid");

    let runs = Arc::new(AtomicUsize::new(0));
    for workspace_id in [one, two] {
        let counter = Arc::clone(&runs);
        let scope = WorkspaceScope::authorized(workspace_id, Actor::System);
        let mut tx = scope.begin(ctx.pool()).await.expect("a scoped transaction");
        let response = plan
            .run(&mut tx, workspace_id, move |_conn| {
                Box::pin(async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok((StatusCode::OK, serde_json::json!({"object": "campaign"})))
                })
            })
            .await
            .expect("claims");
        tx.commit().await.expect("commits");
        assert!(!response.headers().contains_key(REPLAY_HEADER));
    }
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "the key is per workspace, so each tenant's work runs"
    );
}
