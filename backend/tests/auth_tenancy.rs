//! Authentication and tenancy at the HTTP edge, and the cross-tenant refusal.
//!
//! The router is driven as a `tower` service with **no database in reach** — the
//! pool is `tp_db::connect_lazy` pointed at a port nothing listens on
//! (SPEC.md §6). That is not only a constraint of this environment; it is what
//! makes these assertions meaningful. Every refusal below happens *before* a
//! query, so proving them here proves they cost nothing and cannot be bypassed
//! by a database that happens to be slow, empty or lying.
//!
//! The tests that genuinely need rows — "a member of workspace A is refused
//! workspace B's data" against real RLS, and the system-scope boundary — are at
//! the bottom. They are `#[ignore]`d and call `common::require_database_url()`,
//! so a run without a database reports them as ignored rather than passing them
//! without having executed anything; see `tests/common/mod.rs`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
//
// `print_stderr` is deliberately *not* allowed here. It used to be, to let the
// database-gated tests below print a skip notice — but libtest captures the
// output of passing tests, so that notice was never visible, which is the whole
// reason the `#[ignore]` convention replaced it. There is no `eprintln!` left in
// this file and the lint should fire if one comes back.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

mod common;

use axum::body::Body;
use http::{Method, Request, StatusCode};
use tower::ServiceExt as _;
use tp_domain::auth::token::SessionToken;
use tp_domain::ids::WorkspaceId;

/// One request against the real router.
async fn call(request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let response = app.oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body reads");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Body::empty())
        .expect("valid request")
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .expect("valid request")
}

// ── No credential ───────────────────────────────────────────────────────────

#[tokio::test]
async fn a_tenant_read_without_a_credential_is_401_and_never_reaches_the_database() {
    // The pool points at nothing. If the extractor let this through, the test
    // would hang or 503 instead of answering 401.
    for path in [
        "/api/v1/members",
        "/api/v1/invites",
        "/api/v1/api_keys",
        "/api/v1/audit_logs",
        "/api/v1/auth/sessions",
        "/api/v1/users/me",
    ] {
        let (status, body) = call(get(path)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["code"], "unauthenticated", "{path}");
        assert_eq!(body["type"], "/problems/unauthenticated");
        assert!(body["request_id"].as_str().is_some());
    }
}

#[tokio::test]
async fn a_tenant_write_without_a_credential_is_401_before_csrf_is_even_considered() {
    // Authentication first, then CSRF. The other order would answer
    // `403 csrf_failed` to an anonymous request, which tells a caller to fix
    // the wrong thing.
    let (status, body) = call(post("/api/v1/api_keys", r#"{"name":"deploy"}"#)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthenticated");
}

// ── Two credentials ─────────────────────────────────────────────────────────

#[tokio::test]
async fn presenting_a_cookie_and_a_bearer_token_together_is_refused() {
    // Never a legitimate request: a browser does not set `Authorization`, and
    // an integration does not carry our cookie. Silently preferring one would
    // let a stolen cookie ride along on a key-authenticated call.
    let session = SessionToken::generate().expect("entropy");
    let request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/members")
        .header("cookie", format!("tp_session={}", session.expose()))
        .header("authorization", "Bearer tp_live_whatever")
        .body(Body::empty())
        .expect("valid request");

    let (status, body) = call(request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "ambiguous_credentials");
}

#[tokio::test]
async fn an_unsupported_authorization_scheme_is_named_rather_than_treated_as_anonymous() {
    for scheme in ["Basic dXNlcjpwYXNz", "Token abc", "tp_live_abc"] {
        let request = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/members")
            .header("authorization", scheme)
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = call(request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{scheme}");
        assert_eq!(body["code"], "invalid_auth_scheme", "{scheme}");
    }
}

// ── Malformed credentials cost nothing ──────────────────────────────────────

#[tokio::test]
async fn a_malformed_session_cookie_is_401_without_a_query() {
    // Shape is checked in the domain layer, so a flood of junk cookies costs no
    // database round trips. With no database in reach, a version that *did*
    // query would time out rather than answer.
    for junk in ["", "nonsense", "tp_sess_", "tp_sess_tooshort", "../../etc"] {
        let request = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/members")
            .header("cookie", format!("tp_session={junk}"))
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = call(request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{junk}");
        assert_eq!(body["code"], "unauthenticated", "{junk}");
    }
}

#[tokio::test]
async fn a_malformed_api_key_is_one_indistinguishable_refusal() {
    // Unknown, malformed, revoked, disabled and expired all render alike:
    // telling a caller *why* their key is dead tells an attacker their guess
    // named a real key.
    for junk in [
        "tp_live_nope",
        "tp_prod_01J9X0H7K3Q8M2N5P6R7S8T9V0_x",
        "tp_live_01J9X0H7K3Q8M2N5P6R7S8T9V0",
        "not-a-key-at-all",
    ] {
        let request = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/members")
            .header("authorization", format!("Bearer {junk}"))
            .body(Body::empty())
            .expect("valid request");
        let (status, body) = call(request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{junk}");
        assert_eq!(body["code"], "invalid_api_key", "{junk}");
        assert!(
            body["detail"].is_null(),
            "the refusal must not say which check failed"
        );
    }
}

// ── The workspace selector ──────────────────────────────────────────────────

#[tokio::test]
async fn a_malformed_workspace_header_is_not_a_400_that_confirms_the_format() {
    // Resolution happens after authentication, so with no credential this is
    // still `401` — which is itself the property worth having: the workspace
    // selector is never an oracle for an anonymous caller.
    let request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/members")
        .header("x-workspace-id", "not-a-uuid")
        .body(Body::empty())
        .expect("valid request");
    let (status, body) = call(request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthenticated");
}

#[tokio::test]
async fn a_workspace_scoped_path_with_no_credential_is_401_not_404() {
    // The order matters: authenticate, then resolve, then authorise. A `404`
    // here would leak that the path shape is recognised before any credential
    // was checked.
    let workspace = WorkspaceId::new();
    let (status, body) = call(get(&format!("/api/v1/workspaces/{}", workspace.as_uuid()))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthenticated");
}

// ── The public surface stays public ──────────────────────────────────────────

#[tokio::test]
async fn the_unauthenticated_endpoints_are_still_reachable() {
    // A per-route auth extractor must not have crept onto the routes that are
    // meant to answer without a credential.
    for path in ["/healthz", "/api/v1/openapi.json", "/problems/not_found"] {
        let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
        let response = app.oneshot(get(path)).await.expect("infallible");
        assert_ne!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_ne!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn the_invite_lookup_is_reachable_before_login() {
    // Somebody following an invitation link does not have an account yet, so
    // this endpoint must not require one. With no database it cannot succeed —
    // what matters is that it is not refused for want of a credential.
    let (status, body) = call(get("/api/v1/invites/lookup?token=abc")).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(body["code"], "unauthenticated");
}

#[tokio::test]
async fn invitation_tokens_can_be_posted_without_appearing_in_the_url() {
    let (status, body) = call(post("/api/v1/invites/lookup", r#"{"token":"abc"}"#)).await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_ne!(body["code"], "unauthenticated");
}

#[tokio::test]
async fn switching_workspaces_requires_a_browser_session() {
    let path = format!("/api/v1/auth/workspace/{}", WorkspaceId::new());
    let (status, body) = call(post(&path, "{}")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthenticated");
}

#[tokio::test]
async fn invalid_oidc_callbacks_never_echo_provider_data_or_issue_sessions() {
    for (path, target) in [
        ("/api/v1/auth/oidc/start", "/login?sso=unavailable"),
        (
            "/api/v1/auth/oidc/callback?code=example&state=ignored",
            "/login?sso=failed",
        ),
        (
            "/api/v1/auth/oidc/callback?error=access_denied",
            "/login?sso=failed",
        ),
    ] {
        let response = tp_api::router(tp_api::test_support::ready_ctx(), None)
            .oneshot(get(path))
            .await
            .expect("router");
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[http::header::LOCATION], target);
        assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
        assert!(
            response
                .headers()
                .get_all(http::header::SET_COOKIE)
                .iter()
                .all(|value| value.to_str().expect("cookie").starts_with("tp_oidc=;"))
        );
    }
}

// ── Registration is closed by default ───────────────────────────────────────

#[tokio::test]
async fn public_signup_is_closed_on_a_default_instance() {
    // `TP_DISABLE_REGISTRATION` defaults to on. A self-hosted instance
    // reachable from the internet with open signup is a public mail relay
    // waiting to happen.
    let ctx = tp_api::test_support::ready_ctx();
    assert!(
        ctx.config().security.disable_registration,
        "the shipped default must be closed"
    );

    let (status, body) = call(post(
        "/api/v1/auth/register",
        r#"{"email":"ana@acme.example","password":"bicycle harbour lantern","name":"Ana"}"#,
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["code"], "signup_disabled");
}

#[tokio::test]
async fn a_malformed_registration_is_refused_on_shape_before_the_flag_is_consulted() {
    // Validation runs in the extractor, so a body that could never be honoured
    // is answered with pointers rather than with a flag message.
    let (status, body) = call(post(
        "/api/v1/auth/register",
        r#"{"email":"nope","password":"x","name":""}"#,
    ))
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["code"], "validation_failed");
    let pointers: Vec<&str> = body["errors"]
        .as_array()
        .expect("errors")
        .iter()
        .filter_map(|error| error["pointer"].as_str())
        .collect();
    assert!(pointers.contains(&"/email"));
    assert!(pointers.contains(&"/name"));
}

// ── Cross-tenant isolation, against a real database ─────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_member_of_one_workspace_is_refused_another_workspaces_data() {
    use tp_app::services::workspace::WorkspaceService;

    let url = common::require_database_url();

    let ctx = common::ctx_with_database(url);
    let workspaces = WorkspaceService::new(ctx.clone());

    // Two tenants that have nothing to do with each other. Their workspace
    // names come from the harness, so the two slugs differ from each other and
    // from every other test binary's.
    let alice = common::register_owner(&ctx, "alice").await;
    let mallory = common::register_owner(&ctx, "mallory").await;
    assert_ne!(alice.workspace_id, mallory.workspace_id);

    // Mallory names Alice's workspace explicitly. The tenancy boundary refuses
    // it, and refuses it as `404` — a `403` would confirm the workspace exists.
    let refused = workspaces
        .resolve(
            &tp_app::services::identity::Principal::Session(Box::new(
                mallory.session.principal.clone(),
            )),
            Some(alice.workspace_id),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(tp_app::services::identity::AuthError::NotFound)
        ),
        "a cross-tenant resolution must be refused as not-found, got {refused:?}"
    );

    // And her own workspace still resolves, so the refusal is targeted rather
    // than a blanket failure.
    let mine = workspaces
        .resolve(
            &tp_app::services::identity::Principal::Session(Box::new(
                mallory.session.principal.clone(),
            )),
            Some(mallory.workspace_id),
        )
        .await
        .expect("her own workspace resolves");
    assert_eq!(mine.workspace_id, mallory.workspace_id);
    assert_eq!(mine.role, tp_domain::auth::Role::Owner);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_session_is_rotated_rather_than_reused_when_the_password_changes() {
    use tp_app::services::identity::{ClientInfo, IdentityService};

    let url = common::require_database_url();

    let ctx = common::ctx_with_database(url);
    let registered = common::register_owner(&ctx, "rot").await;
    let identity = IdentityService::new(ctx);
    let client = ClientInfo::default();

    let before = registered.session.principal.session_id;
    let after = identity
        .change_password(
            &registered.session.principal,
            "bicycle harbour lantern",
            "trombone kettle marigold",
            &client,
        )
        .await
        .expect("password changes");

    assert_ne!(
        after.principal.session_id, before,
        "a password change must mint a new session row, never reuse the old id"
    );
    assert_ne!(after.token.expose(), registered.session.token.expose());
    // The old token no longer authenticates.
    assert!(
        identity
            .authenticate_session(registered.session.token.expose())
            .await
            .is_err(),
        "the pre-change session must be dead"
    );
    // The new one does.
    assert!(
        identity
            .authenticate_session(after.token.expose())
            .await
            .is_ok()
    );
}

// ── The system-scope boundary ───────────────────────────────────────────────
//
// `workspace` is the one workspace-bearing table whose original policy had no
// `tp_is_system()` arm, so every instance-wide sweep — the boot-time
// encryption-keyring coverage check, the retention tick, the analytics rollup,
// group-scoped API key resolution — read zero rows and reported success.
// Migration 0171 adds a SELECT-only system arm, and
// `repo::workspace::never_system_scoped!` writes the same rule into every
// mutating statement so it survives a connection whose role bypasses RLS.
//
// Both halves are asserted below: the read works, and it did not become a
// write. The test is split into four steps only because the whole thing is
// 250 lines and `clippy::too_many_lines` is denied here as it is everywhere
// else; each step is one paragraph of the same argument and they must run in
// order, since later refusals need state the earlier controls put there.

use tp_app::AppCtx;
use tp_app::services::identity::Registered;
use tp_db::repo::workspace as workspace_repo;
use tp_db::repo::workspace_group as group_repo;
use tp_db::tx::{Actor, WorkspaceScope};
use tp_domain::ids::WorkspaceGroupId;

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_system_scope_can_list_every_workspace_but_cannot_change_one() {
    let url = common::require_database_url();

    let ctx = common::ctx_with_database(url);
    let registered = common::register_owner(&ctx, "sweep").await;

    let original_name = the_sweeps_can_read_every_workspace(&ctx, &registered).await;
    the_direct_writes_are_all_refused(&ctx, &registered, &original_name).await;
    the_group_binding_cannot_be_moved_by_the_system_scope(&ctx, &registered).await;
    the_deletion_schedule_cannot_be_touched_by_the_system_scope(&ctx, &registered).await;
}

/// The read the five instance-wide sweeps depend on. Returns the workspace's
/// name so the "the refused rename left the name alone" assertion downstream
/// reads it rather than hard-coding the fixture's.
async fn the_sweeps_can_read_every_workspace(ctx: &AppCtx, registered: &Registered) -> String {
    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let ids = workspace_repo::all_ids(&mut conn)
        .await
        .expect("the system scope lists workspaces");
    assert!(
        ids.contains(&registered.workspace_id),
        "a system-scope sweep must see every workspace; it saw {} and not this one",
        ids.len()
    );
    let found = workspace_repo::find(&mut conn, registered.workspace_id)
        .await
        .expect("the read succeeds");
    assert!(
        found.is_some(),
        "group-scoped API key resolution reads one workspace this way"
    );
    found.expect("asserted just above").name
}

/// The three statements that write the `workspace` row directly.
///
/// `schedule_deletion` is the one the test's name calls out, and it is not the
/// only one: a boundary that admits one write admits the rest of them. Each
/// refusal is `None`/`NotFound`, which is also what a statement that simply
/// cannot match anything returns, so each is paired with a tenant-scoped
/// control in [`the_deletion_schedule_cannot_be_touched_by_the_system_scope`]
/// and in the group step — without those pairs an `is_none()` assertion passes
/// for a table that is merely empty.
async fn the_direct_writes_are_all_refused(
    ctx: &AppCtx,
    registered: &Registered,
    original_name: &str,
) {
    let owner = registered.session.principal.user_id;

    // `schedule_deletion` is an UPDATE, so it matches no row and reports that
    // rather than erroring.
    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let scheduled = workspace_repo::schedule_deletion(
        &mut conn,
        registered.workspace_id,
        owner,
        30,
        Some("this must not take effect"),
    )
    .await
    .expect("the statement runs");
    assert!(
        scheduled.is_none(),
        "the system scope must not be able to schedule a workspace for deletion"
    );

    // `update`: the PATCH /workspaces/{id} statement.
    let renamed = workspace_repo::update(
        &mut conn,
        registered.workspace_id,
        Some("renamed by the system scope"),
        None,
        None,
        None,
        None,
    )
    .await
    .expect("the statement runs");
    assert!(
        renamed.is_none(),
        "the system scope must not be able to rename a workspace"
    );

    // `insert`: minting a workspace, with an owner of the caller's choosing.
    let minted = workspace_repo::insert(
        &mut conn,
        tp_domain::ids::WorkspaceId::new(),
        "System Minted",
        // Unique, so a `Conflict` on `workspace_slug_key` can never stand in
        // for the refusal this asserts.
        &format!("system-minted-{}", uuid::Uuid::now_v7()),
        "UTC",
        owner,
    )
    .await;
    assert!(
        matches!(minted, Err(tp_db::DbError::NotFound { .. })),
        "the system scope must not be able to mint a workspace; got {minted:?}. \
         `NotFound` specifically, not `Conflict` — a slug collision would be a \
         refusal for the wrong reason and would pass a weaker assertion"
    );
    drop(conn);

    // Proof the row is untouched, read back outside the system scope.
    let mut conn = WorkspaceScope::system_for(registered.workspace_id)
        .acquire(ctx.pool())
        .await
        .expect("a workspace connection");
    let row = workspace_repo::find(&mut conn, registered.workspace_id)
        .await
        .expect("the read succeeds")
        .expect("the workspace is still there");
    assert!(
        row.scheduled_deletion_at.is_none(),
        "the refused update must have left the row alone"
    );
    assert_eq!(
        row.name, original_name,
        "the refused rename must have left the name alone"
    );
}

/// `attach_workspace`/`detach_workspace`, the sharpest pair.
///
/// `group_id` is the third arm of `workspace_member_visible`'s USING clause, so
/// whoever writes it decides who may read the workspace.
async fn the_group_binding_cannot_be_moved_by_the_system_scope(
    ctx: &AppCtx,
    registered: &Registered,
) {
    let owner = registered.session.principal.user_id;
    let tenant = WorkspaceScope::authorized(registered.workspace_id, Actor::User(owner));
    let group_id = WorkspaceGroupId::new();

    let mut conn = tenant
        .acquire(ctx.pool())
        .await
        .expect("a tenant connection");
    group_repo::create(
        &mut conn,
        registered.workspace_id,
        group_id,
        "Sweep Agency",
        owner,
        ctx.now(),
    )
    .await
    .expect("the owner may create a group over their own workspace");
    drop(conn);

    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let attached =
        group_repo::attach_workspace(&mut conn, group_id, registered.workspace_id, ctx.now())
            .await
            .expect("the statement runs");
    assert!(
        !attached,
        "the system scope must not be able to move a workspace into a group; \
         doing so would hand every credential bound to that group a legitimate \
         read of this tenant"
    );
    drop(conn);

    let mut conn = WorkspaceScope::system_for(registered.workspace_id)
        .acquire(ctx.pool())
        .await
        .expect("a workspace connection");
    let row = workspace_repo::find(&mut conn, registered.workspace_id)
        .await
        .expect("the read succeeds")
        .expect("the workspace is still there");
    assert_eq!(
        row.group_id, None,
        "the refused attach must have left `group_id` alone"
    );
    drop(conn);

    // The control: the same statement from the tenant's own scope must work,
    // or the refusal above proves nothing about the *system* scope in
    // particular and the guard has broken the product instead of protecting it.
    let mut conn = tenant
        .acquire(ctx.pool())
        .await
        .expect("a tenant connection");
    let attached =
        group_repo::attach_workspace(&mut conn, group_id, registered.workspace_id, ctx.now())
            .await
            .expect("the statement runs");
    assert!(
        attached,
        "control: the workspace's own owner may move it into their group"
    );
    drop(conn);

    // `detach_workspace`, now that there is something to detach. Taking a
    // workspace back out from under an agency's credentials is as much a change
    // to a tenant as putting it there, and it could not be asserted before the
    // control above ran: `group_id = $1` would have matched nothing anyway.
    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let detached =
        group_repo::detach_workspace(&mut conn, group_id, registered.workspace_id, ctx.now())
            .await
            .expect("the statement runs");
    assert!(
        !detached,
        "the system scope must not be able to move a workspace out of a group"
    );
    drop(conn);

    let mut conn = tenant
        .acquire(ctx.pool())
        .await
        .expect("a tenant connection");
    let row = workspace_repo::find(&mut conn, registered.workspace_id)
        .await
        .expect("the read succeeds")
        .expect("the workspace is still there");
    assert_eq!(
        row.group_id,
        Some(group_id),
        "the refused detach must have left the binding in place"
    );
}

/// The tenant-scope controls for the direct writes, and `cancel_deletion`.
///
/// `cancel_deletion` only matches a row that is already scheduled, so it could
/// not be asserted earlier: a refusal measured against an unschedulable row is
/// a test that cannot fail. The controls therefore come first here.
async fn the_deletion_schedule_cannot_be_touched_by_the_system_scope(
    ctx: &AppCtx,
    registered: &Registered,
) {
    let owner = registered.session.principal.user_id;
    let tenant = WorkspaceScope::authorized(registered.workspace_id, Actor::User(owner));

    let mut conn = tenant
        .acquire(ctx.pool())
        .await
        .expect("a tenant connection");
    let renamed = workspace_repo::update(
        &mut conn,
        registered.workspace_id,
        Some("Sweep Co (renamed by its owner)"),
        None,
        None,
        None,
        None,
    )
    .await
    .expect("the statement runs")
    .expect("control: the tenant's own scope may rename it");
    assert_eq!(renamed.name, "Sweep Co (renamed by its owner)");

    let scheduled = workspace_repo::schedule_deletion(
        &mut conn,
        registered.workspace_id,
        owner,
        30,
        Some("control"),
    )
    .await
    .expect("the statement runs");
    assert!(
        scheduled.is_some(),
        "control: the tenant's own scope may schedule its own deletion — \
         without this the `is_none()` assertion above would hold even if \
         `schedule_deletion` were broken outright"
    );
    drop(conn);

    let mut conn = WorkspaceScope::system()
        .acquire(ctx.pool())
        .await
        .expect("a system connection");
    let cancelled = workspace_repo::cancel_deletion(&mut conn, registered.workspace_id)
        .await
        .expect("the statement runs");
    assert!(
        cancelled.is_none(),
        "the system scope must not be able to call off a scheduled deletion"
    );
    drop(conn);

    let mut conn = tenant
        .acquire(ctx.pool())
        .await
        .expect("a tenant connection");
    let row = workspace_repo::find(&mut conn, registered.workspace_id)
        .await
        .expect("the read succeeds")
        .expect("the workspace is still there");
    assert!(
        row.scheduled_deletion_at.is_some(),
        "the refused cancellation must have left the schedule in place"
    );
    let cancelled = workspace_repo::cancel_deletion(&mut conn, registered.workspace_id)
        .await
        .expect("the statement runs");
    assert!(
        cancelled.is_some(),
        "control: the tenant's own scope may call its own deletion off"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn invitations_allow_only_the_named_person_into_the_invited_workspace_once() {
    use tp_app::services::{
        identity::{AuthError, ClientInfo, IdentityService, Principal, Registration},
        workspace::WorkspaceService,
    };
    use tp_domain::auth::Role;

    let url = common::require_database_url();
    let ctx = common::TestCtx::on(url.clone()).with_system_clock().build();
    let owner = common::register_owner(&ctx, "administrator").await;
    assert!(owner.user.email_verified_at.is_none());
    assert!(owner.verification_token.is_none());
    let workspaces = WorkspaceService::new(ctx.clone());
    let principal = Principal::Session(Box::new(owner.session.principal.clone()));
    let tenant = workspaces
        .resolve(&principal, Some(owner.workspace_id))
        .await
        .expect("owner");
    let client = ClientInfo::default();
    let email = common::unique_email("invited");
    let (_, token) = workspaces
        .create_invite(
            &tenant,
            &principal,
            &email,
            Role::Editor,
            None,
            None,
            &client.meta(),
        )
        .await
        .expect("invite");
    let locked = common::TestCtx::on(url)
        .with_system_clock()
        .with_config(|config| config.security.disable_registration = true)
        .build();
    let identity = IdentityService::new(locked);
    let registration = |email: String| Registration {
        email,
        name: "Jo Reed".to_owned(),
        password: common::FIXTURE_PASSWORD.to_owned(),
        workspace_name: None,
        timezone: None,
    };
    assert!(matches!(
        identity
            .register_invited(
                registration(common::unique_email("other")),
                &client,
                token.expose()
            )
            .await,
        Err(AuthError::InvalidToken)
    ));
    let joined = identity
        .register_invited(registration(email.clone()), &client, token.expose())
        .await
        .expect("join");
    assert_eq!(joined.workspace_id, owner.workspace_id);
    assert_eq!(
        joined.session.principal.active_workspace_id,
        Some(owner.workspace_id)
    );
    assert!(joined.user.email_verified_at.is_some());
    let memberships = workspaces
        .list_for_user(joined.user.id, 10)
        .await
        .expect("memberships");
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0].1, Role::Editor);
    assert!(matches!(
        identity
            .register_invited(registration(email), &client, token.expose())
            .await,
        Err(AuthError::Conflict(_))
    ));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn unverified_sessions_cannot_open_a_workspace_when_proof_is_required() {
    use tp_app::services::identity::{AuthError, IdentityService};

    let ctx = common::TestCtx::on(common::require_database_url())
        .with_system_clock()
        .with_config(|config| config.security.require_email_verification = true)
        .build();
    let account = common::register_owner(&ctx, "pending").await;
    assert!(account.user.email_verified_at.is_none());
    let identity = IdentityService::new(ctx.clone());
    let token = account.session.token.expose();
    assert!(matches!(
        identity.authenticate_session(token).await,
        Err(AuthError::EmailVerificationRequired)
    ));
    let request = |path| {
        Request::builder()
            .uri(path)
            .header("cookie", format!("tp_session={token}"))
            .body(Body::empty())
            .expect("request")
    };
    let app = tp_api::router(ctx, None);
    let pending = app
        .clone()
        .oneshot(request("/api/v1/auth/session"))
        .await
        .expect("session");
    assert_eq!(pending.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(pending.into_body(), 16 * 1024)
        .await
        .expect("response");
    let view = serde_json::from_slice::<serde_json::Value>(&bytes).expect("session result");
    assert_eq!(view["verification_required"], true);
    assert_eq!(view["workspaces"], serde_json::json!([]));
    let denied = app
        .clone()
        .oneshot(request("/api/v1/members"))
        .await
        .expect("workspace");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let link = account.verification_token.expect("verification link");
    identity.verify_email(link.expose()).await.expect("verify");
    assert!(matches!(
        identity.verify_email(link.expose()).await,
        Err(AuthError::InvalidToken)
    ));
    let allowed = app
        .oneshot(request("/api/v1/members"))
        .await
        .expect("workspace");
    assert_eq!(allowed.status(), StatusCode::OK);
}
