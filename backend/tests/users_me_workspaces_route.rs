//! `GET /users/me/workspaces` — the workspace switcher — executed for real.
//!
//! # Why this file exists
//!
//! This is the read a signed-in client makes before it can render anything
//! workspace-scoped: it runs with no workspace selected, so a 500 here is a
//! 500 in front of everything behind it.
//!
//! One correction to how the ticket framed it, because the difference matters
//! for triage: nothing in this repository calls the endpoint yet.
//! `docs/spec/research-parity.md:567` records the state accurately — "the API
//! half is real … the UI half is absent" — and `grep -r "users/me" web/src`
//! is empty (positive control: `mailboxes` hits three files). So a break here
//! is not currently a visible outage; it is a trap laid for the client that
//! ships next. That is an argument for the test, not against it — the defect
//! would be found by the first person building the switcher, not by CI.
//!
//! Ticket #70 reported exactly such a break — `repo::workspace::list_for_user`
//! joining `workspace_preference` while reading `m.user_id` / `m.removed_at` /
//! `m.last_active_at`, so Postgres answers `column m.user_id does not exist`
//! and the handler answers 500.
//!
//! **That defect does not reproduce in this tree** (re-measured against a clean
//! 100-migration database on 2026-08-10: the statement joins `member`, executes,
//! and returns the seeded row). The finding that survives is the *second* one,
//! and it is the reason for this file:
//!
//! > Before this file, nothing executed this endpoint. The only test that
//! > mentioned the path was
//! > `v1::users::tests::the_user_routes_appear_in_the_openapi_document`, which
//! > asserts `"/users/me/workspaces"` is a key in the OpenAPI document. That
//! > assertion passes whatever the SQL says. It never builds a database, never
//! > calls the handler, and never sends the statement to Postgres — so the
//! > described 500 would have shipped green.
//!
//! A route inventory proves a route is *registered*. It cannot prove the route
//! *works*, and for a query assembled from string fragments — `query!` is
//! banned here, so nothing checks the column names at compile time — executing
//! it is the only thing that does. The gap was never specific to #70: any typo
//! in [`repo::workspace::list_for_user`]'s column list, any join rewritten to
//! the wrong table, any renamed column in a future migration lands as a runtime
//! `42703` that the suite would not have noticed.
//!
//! # What each test buys
//!
//! * [`the_switcher_route_answers_200_and_not_a_500`] is the direct regression
//!   guard: real router, real session, real database, real statement. A broken
//!   join fails it with the Postgres error in the assertion message.
//! * [`the_switcher_lists_every_membership_and_only_the_callers`] stops the
//!   cheapest possible false fix. A `list_for_user` rewritten to
//!   `select … from workspace` with no join at all would answer 200 and satisfy
//!   the first test, while handing every caller every workspace on the
//!   instance. Executing is necessary; executing *correctly* is the assertion.
//!   It is also the live check on the `cross-tenant-ok` reason above that
//!   function, which claims the join restricts the result to the caller's own
//!   memberships — `cross_tenant_sql.rs` checks that the claim is written and
//!   that the predicate is present in the text; this checks it is true of the
//!   rows.
//!
//! Both are `#[ignore]`d behind [`common::require_database_url`], the
//! convention `tests/common/mod.rs` documents: a run without a database reports
//! them as ignored rather than passing them without having executed anything.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
//
// `print_stderr` is deliberately *not* allowed: a skip notice nobody can see is
// what the `#[ignore]` convention replaced, and there is no `eprintln!` here.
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
use tp_db::WorkspaceScope;
use tp_domain::ids::{UserId, WorkspaceId};

/// The path under test, as the router mounts it.
const PATH: &str = "/api/v1/users/me/workspaces";

/// A registered owner and the cookie their browser would send.
struct Caller {
    ctx: tp_app::AppCtx,
    user_id: UserId,
    workspace_id: WorkspaceId,
    session: String,
}

impl Caller {
    async fn register(ctx: tp_app::AppCtx, label: &str) -> Self {
        let registered = common::register_owner(&ctx, label).await;
        Self {
            user_id: registered.user.id,
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            ctx,
        }
    }

    /// `GET /users/me/workspaces` exactly as the switcher sends it.
    ///
    /// No `X-Workspace-Id` header, deliberately: this read runs *before* a
    /// workspace is selected — that is the whole reason `WorkspaceScope::user`
    /// exists — and a test that supplied one would be exercising a request the
    /// switcher never makes.
    async fn switcher(&self) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method("GET")
            .uri(PATH)
            .header("cookie", format!("tp_session={}", self.session))
            .body(Body::empty())
            .expect("valid request");

        let app = tp_api::router(self.ctx.clone(), None);
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Give `user` a live `viewer` membership of this caller's workspace.
    ///
    /// Written straight into `member` rather than through the invite flow: the
    /// subject here is what an existing membership makes the switcher *return*,
    /// not how one is obtained, and the invite flow has an email in the middle.
    /// `member_tenant_or_self` (0004) compares GUCs with no `tp_is_system()`
    /// arm, so this runs on a scope whose current workspace is the one being
    /// written to — the policy's first arm.
    async fn admit(&self, user: UserId) {
        let scope = WorkspaceScope::authorized(self.workspace_id, tp_db::Actor::User(self.user_id));
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into member (id, workspace_id, user_id, role, invited_by_user_id) \
             values ($1, $2, $3, 'viewer', $4)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(self.workspace_id.as_uuid())
        .bind(user.as_uuid())
        .bind(self.user_id.as_uuid())
        .execute(&mut *conn)
        .await
        .expect("the membership inserts");
        drop(conn);
    }
}

/// The workspace ids in a switcher response body.
fn ids(body: &serde_json::Value) -> Vec<&str> {
    body["data"]
        .as_array()
        .expect("`data` is an array")
        .iter()
        .map(|row| row["id"].as_str().expect("each row has an id"))
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────

/// The regression guard for #70: the statement must actually execute.
///
/// A `list_for_user` whose join names the wrong table fails here with the
/// Postgres error carried in the assertion message, rather than shipping.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_switcher_route_answers_200_and_not_a_500() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let caller = Caller::register(ctx, "switcher").await;

    let (status, body) = caller.switcher().await;

    // The body goes into the assertion message, but do not expect the Postgres
    // error in it: measured against the reintroduced #70 mutation, the response
    // is `{"type":"/problems/internal_error","status":500,…,"request_id":…}`
    // and nothing more. That is correct — a client must not be told which
    // column a statement got wrong — so the `42703` itself is in the server
    // log, and `request_id` is the thread back to it. What this assertion
    // gives you is the fact and the correlation id, not the cause.
    assert_eq!(
        status,
        StatusCode::OK,
        "the workspace switcher must not error — the statement in \
         `repo::workspace::list_for_user` has to execute against the live \
         schema, and this is the only test that sends it: {body}"
    );
    assert_eq!(body["object"], "list");

    // A positive control. `data: []` would also be a 200, and a 200 over an
    // empty array is exactly what a switcher that silently matches nothing
    // returns — so the seeded workspace has to be *in* the answer for the
    // absence of an error to mean anything.
    let seen = ids(&body);
    assert!(
        seen.contains(&caller.workspace_id.as_uuid().to_string().as_str()),
        "the owner's own workspace is missing from their switcher: {seen:?}"
    );

    // The columns the switcher renders. `role` and `last_active_at` come from
    // `member::workspaces_of`, a second statement on the same connection that
    // is just as unchecked as the first; naming them here means a break in
    // either one fails this test.
    let row = &body["data"][0];
    assert!(row["name"].as_str().is_some(), "a workspace needs a name");
    assert!(row["slug"].as_str().is_some(), "a workspace needs a slug");
    assert_eq!(row["role"], "owner", "the registrant owns their workspace");
    assert!(
        row.get("last_active_at").is_some(),
        "`last_active_at` must be present, even as null"
    );
}

/// Executing is necessary; executing *correctly* is the assertion.
///
/// Guards the two directions a rewrite can go wrong — dropping a membership the
/// caller has, and returning one they do not.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_switcher_lists_every_membership_and_only_the_callers() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let mine = Caller::register(ctx.clone(), "switcher-mine").await;
    let stranger = Caller::register(ctx, "switcher-stranger").await;

    // A second live membership for the same person, in somebody else's
    // workspace. The switcher must show it: a user with two workspaces is the
    // only case in which a switcher is worth having.
    stranger.admit(mine.user_id).await;

    let (status, body) = mine.switcher().await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let seen = ids(&body);
    let own = mine.workspace_id.as_uuid().to_string();
    let joined = stranger.workspace_id.as_uuid().to_string();
    assert!(
        seen.contains(&own.as_str()) && seen.contains(&joined.as_str()),
        "both live memberships must appear — got {seen:?}, wanted {own} and {joined}"
    );
    assert_eq!(seen.len(), 2, "no third workspace is reachable: {seen:?}");

    // The other direction, and the one that matters for tenancy: the stranger
    // holds no membership of `mine`, so their switcher must not show it. This
    // is what makes the `cross-tenant-ok` reason on `list_for_user` — "the join
    // to `member` restricts the result to the caller's own memberships" — a
    // measured claim rather than a written one. A `select … from workspace`
    // with the join deleted passes the previous test and fails this line.
    //
    // Scope, stated precisely: this measures **the statement's own predicate,
    // not RLS**. The reason above claims two independent restrictions — the
    // join and the policy — and only the first is under test here. A developer
    // database is typically the `POSTGRES_USER` superuser, which is
    // `rolbypassrls` (confirmed on the box this was written against, and the
    // subject of #69), so every policy is inert while this runs. Read a green
    // result as "the query filters correctly", never as "the policy would have
    // caught it if the query did not". The policy half belongs to
    // `tests/rls_posture.rs` and `tests/rls_system_scope.rs`, run as
    // `outhey_app`.
    let (status, body) = stranger.switcher().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = ids(&body);
    assert!(
        !seen.contains(&own.as_str()),
        "a workspace the caller is not a member of leaked into their switcher: \
         {seen:?} must not contain {own}"
    );
}
