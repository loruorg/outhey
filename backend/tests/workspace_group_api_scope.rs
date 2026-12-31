//! The agency boundary: a group-scoped credential must name its workspace, and
//! naming one outside the group is a `404`.
//!
//! This is the assertion the whole `workspace_groups` surface is built around.
//! design-api.md §2.5 fixes three rules for a group-bound key, and each of them
//! is a cross-tenant read if it stops holding:
//!
//! 1. `X-Workspace-Id` is **required** on every request — absent it the answer
//!    is `400 workspace_required`, because an agency key that silently acts on
//!    whichever client it saw last is a data-mixing bug with a UI.
//! 2. The named workspace must be **in the group**. A workspace outside it is
//!    `404`, never `403`: a `403` confirms the workspace exists.
//! 3. Group membership is the *reason* the request is authorised, never the
//!    mechanism. Every repository call still runs on a connection scoped to the
//!    workspace that was named.
//!
//! And the grant side of the same boundary: `repo::workspace_group::covers` is
//! the one predicate any enforcement path may use, so it is tested directly —
//! including the case that a workspace detached from the group afterwards stops
//! being covered by a grant issued while it was attached.
//!
//! Everything here needs a live database and is gated on
//! `OUTHEY_TEST_DATABASE_URL`. It skips loudly when that is unset: this
//! environment has no TCP access to Postgres (SPEC.md §6), and a suite that goes
//! red for a missing dependency teaches people to ignore red suites.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed because a skip nobody can see is indistinguishable
// from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use axum::body::Body;
use http::{Request, StatusCode};
use sha2::Digest as _;
use tower::ServiceExt as _;
use tp_db::WorkspaceScope;
use tp_domain::auth::Role;
use tp_domain::auth::token::{ApiKeyToken, KeyEnvironment};
use tp_domain::ids::{ApiKeyId, UserId, WorkspaceGroupId, WorkspaceId};

/// A registered owner, their control-plane workspace, and the headers a
/// cookie-authenticated mutation needs.
struct Agency {
    ctx: tp_app::AppCtx,
    user_id: UserId,
    admin_workspace: WorkspaceId,
    session: String,
    csrf: String,
}

impl Agency {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "agency").await;
        Self {
            user_id: registered.user.id,
            admin_workspace: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn session_request(
        &self,
        method: &str,
        path: &str,
        workspace: WorkspaceId,
        body: &str,
    ) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                workspace.as_uuid().to_string(),
            )
            .body(Body::from(body.to_owned()))
            .expect("valid request")
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, serde_json::Value) {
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

    /// Give `user` the lowest live role in this agency's admin workspace.
    ///
    /// Written straight into `member` because inviting somebody is a two-step
    /// flow with an email in the middle, and the subject here is what a live
    /// membership *authorises*, not how one is obtained. `member_tenant_or_self`
    /// (0004) is a GUC comparison with no `tp_is_system()` arm, so the insert
    /// runs on a scope whose current workspace is the one being written to —
    /// the policy's first arm — rather than on the system scope, which it would
    /// refuse.
    async fn add_viewer(&self, user: UserId) {
        let scope =
            WorkspaceScope::authorized(self.admin_workspace, tp_db::Actor::User(self.user_id));
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into member (id, workspace_id, user_id, role, invited_by_user_id) \
             values ($1, $2, $3, 'viewer', $4)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(self.admin_workspace.as_uuid())
        .bind(user.as_uuid())
        .bind(self.user_id.as_uuid())
        .execute(&mut *conn)
        .await
        .expect("the membership inserts");
        drop(conn);
    }

    /// Does `user` hold a live membership of this agency's admin workspace?
    async fn is_live_member(&self, user: UserId) -> bool {
        let scope =
            WorkspaceScope::authorized(self.admin_workspace, tp_db::Actor::User(self.user_id));
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        let (count,): (i64,) = sqlx::query_as(
            "select count(*) from member \
              where workspace_id = $1 and user_id = $2 and removed_at is null",
        )
        .bind(self.admin_workspace.as_uuid())
        .bind(user.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .expect("the membership count runs");
        drop(conn);
        count > 0
    }

    /// Create a second workspace owned by the same person.
    ///
    /// `label` is decoration: the name that actually goes over the wire carries
    /// a unique token, because the slug is derived from the name and the slug
    /// is globally unique. Two tests in this file each asked for a workspace
    /// called `Client In`, they run concurrently in one binary, and the second
    /// one got `409 resource_in_use` — measured on 2026-08-09. Note the shape
    /// of that refusal: `POST /api/v1/workspaces` does **not** fall back to
    /// `unique_slug` the way `IdentityService::register` does, so a name a
    /// stranger already took is a hard conflict on this route.
    async fn new_workspace(&self, label: &str) -> WorkspaceId {
        let name = common::unique_workspace_name(label);
        let (status, body) = self
            .call(self.session_request(
                "POST",
                "/api/v1/workspaces",
                self.admin_workspace,
                &format!(r#"{{"name":"{name}"}}"#),
            ))
            .await;
        assert_eq!(status, StatusCode::CREATED, "workspace not created: {body}");
        WorkspaceId::parse(body["id"].as_str().expect("an id")).expect("a workspace id")
    }

    /// Create the group and attach `member` to it.
    async fn build_group(&self, member: WorkspaceId) -> WorkspaceGroupId {
        let (status, body) = self
            .call(self.session_request(
                "POST",
                "/api/v1/workspace_groups",
                self.admin_workspace,
                r#"{"name":"Acme clients"}"#,
            ))
            .await;
        assert_eq!(status, StatusCode::CREATED, "group not created: {body}");
        let group =
            WorkspaceGroupId::parse(body["id"].as_str().expect("an id")).expect("a group id");

        let (status, body) = self
            .call(self.session_request(
                "POST",
                &format!("/api/v1/workspace_groups/{group}/workspaces"),
                self.admin_workspace,
                &format!(r#"{{"workspace_id":"{member}"}}"#),
            ))
            .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "workspace not attached: {body}"
        );
        group
    }

    /// Mint a group-bound API key.
    ///
    /// Written straight into `api_key` because no endpoint mints one yet:
    /// `POST /api/v1/api_keys` binds to a workspace. That gap is real and is
    /// not this test's subject — the subject is what the *resolver* does with a
    /// group binding once one exists, which is the half that decides whether an
    /// agency key can read a tenant it was never given.
    async fn mint_group_key(&self, group: WorkspaceGroupId) -> String {
        self.mint_group_key_with_scopes(group, &["mailboxes:read"])
            .await
    }

    /// [`Self::mint_group_key`] with the scopes named, for the routes that
    /// require something other than `mailboxes:read`.
    async fn mint_group_key_with_scopes(&self, group: WorkspaceGroupId, scopes: &[&str]) -> String {
        let id = ApiKeyId::new();
        let token = ApiKeyToken::generate(id, KeyEnvironment::Live).expect("entropy");
        let digest = sha2::Sha256::digest(token.as_bytes());

        // `api_key_tenant_or_group`'s `with check` admits the insert only when
        // the connection carries the group, so the scope has to say so.
        let scope = WorkspaceScope::system().with_group(group);
        let mut conn = scope.acquire(self.ctx.pool()).await.expect("a connection");
        sqlx::query(
            "insert into api_key \
               (id, workspace_group_id, public_id, environment, secret_prefix, name, \
                secret_sha256, scopes, granted_role, created_by_user_id) \
             values ($1, $2, $3, 'live', $4, $5, $6, $7, $8, $9)",
        )
        .bind(id.as_uuid())
        .bind(group.as_uuid())
        .bind(token.public_id())
        .bind(token.display_prefix())
        .bind(format!("agency-{}", uuid::Uuid::now_v7()))
        .bind(digest.as_slice())
        .bind(
            scopes
                .iter()
                .copied()
                .map(String::from)
                .collect::<Vec<String>>(),
        )
        .bind(Role::Admin)
        .bind(self.user_id.as_uuid())
        .execute(&mut *conn)
        .await
        .expect("the group key inserts");
        drop(conn);

        token.expose().to_owned()
    }

    /// A read through the group key, optionally naming a workspace.
    async fn read_with_key(
        &self,
        key: &str,
        workspace: Option<WorkspaceId>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method("GET")
            .uri("/api/v1/mailboxes")
            .header(http::header::AUTHORIZATION, format!("Bearer {key}"));
        if let Some(workspace) = workspace {
            builder = builder.header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                workspace.as_uuid().to_string(),
            );
        }
        self.call(builder.body(Body::empty()).expect("valid request"))
            .await
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_group_key_cannot_reach_a_workspace_outside_its_group() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let inside = agency.new_workspace("Client In").await;
    let outside = agency.new_workspace("Client Out").await;
    let group = agency.build_group(inside).await;
    let key = agency.mint_group_key(group).await;

    // 1. The workspace in the group is reachable. Without this the other two
    //    assertions would pass for the wrong reason — a key that reaches
    //    nothing is not a key that is correctly scoped.
    let (status, body) = agency.read_with_key(&key, Some(inside)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the group key cannot read a workspace that is in its own group: {body}"
    );

    // 2. **The assertion this file exists for.** The workspace is real, the
    //    same person owns it, and the key is valid — and it is still `404`,
    //    because the workspace is not in the key's group. `404` and not `403`:
    //    a `403` would confirm the workspace exists.
    let (status, body) = agency.read_with_key(&key, Some(outside)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a group-scoped credential reached a workspace outside its group — this is a \
         cross-tenant read: {body}"
    );

    // 3. No header at all is `400 workspace_required`, not "whichever client
    //    this key touched last".
    let (status, body) = agency.read_with_key(&key, None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a group key with no X-Workspace-Id must be refused, not defaulted: {body}"
    );
    assert_eq!(
        body["code"].as_str(),
        Some("workspace_required"),
        "the refusal must name the missing header: {body}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_grant_covers_only_the_workspaces_still_in_the_group() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let inside = agency.new_workspace("Client In").await;
    let outside = agency.new_workspace("Client Out").await;
    let group = agency.build_group(inside).await;

    // An `all_workspaces` grant: the broadest one the product can issue.
    let (status, body) = agency
        .call(agency.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/members"),
            agency.admin_workspace,
            &format!(
                r#"{{"user_id":"{}","role":"editor","all_workspaces":true}}"#,
                agency.user_id
            ),
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "grant not created: {body}");
    assert_eq!(body["role"].as_str(), Some("editor"));
    assert!(
        body["all_workspaces"].as_bool().unwrap_or(false),
        "the coverage rule must be recorded as asked for: {body}"
    );

    let scope =
        WorkspaceScope::authorized(agency.admin_workspace, tp_db::Actor::User(agency.user_id))
            .with_group(group);
    let mut conn = scope
        .acquire(agency.ctx.pool())
        .await
        .expect("a connection");

    // Even the broadest grant reaches only what is in the group.
    let covered = tp_db::repo::workspace_group::covers(&mut conn, group, agency.user_id, inside)
        .await
        .expect("the predicate runs");
    assert_eq!(
        covered,
        Some(Role::Editor),
        "an `all_workspaces` grant must cover a workspace that is in the group"
    );

    let uncovered = tp_db::repo::workspace_group::covers(&mut conn, group, agency.user_id, outside)
        .await
        .expect("the predicate runs");
    assert_eq!(
        uncovered, None,
        "`all_workspaces` means every workspace *in the group*, and nothing else. A grant \
         that reached an unattached tenant would be the cross-tenant read this whole module \
         is arranged to prevent."
    );
    drop(conn);

    // Detaching a workspace ends the grant's reach over it. Without this, a
    // workspace that left an agency last month would still be readable through
    // a grant issued while it was a client.
    let (status, body) = agency
        .call(agency.session_request(
            "DELETE",
            &format!("/api/v1/workspace_groups/{group}/workspaces/{inside}"),
            agency.admin_workspace,
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "not detached: {body}");

    let mut conn = scope
        .acquire(agency.ctx.pool())
        .await
        .expect("a connection");
    let after_detach =
        tp_db::repo::workspace_group::covers(&mut conn, group, agency.user_id, inside)
            .await
            .expect("the predicate runs");
    assert_eq!(
        after_detach, None,
        "a grant kept reaching a workspace after it was detached from the group"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_workspace_cannot_be_in_two_groups_and_survives_the_group_it_leaves() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let client = agency.new_workspace("Client").await;
    let group = agency.build_group(client).await;

    // A second attach of the same workspace to the same group is `204`, not
    // `409`: a retried request has to be able to succeed.
    let (status, body) = agency
        .call(agency.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/workspaces"),
            agency.admin_workspace,
            &format!(r#"{{"workspace_id":"{client}"}}"#),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "re-attaching to the same group must be idempotent: {body}"
    );

    // A workspace already administered elsewhere cannot be silently moved.
    let other = Agency::register(agency.ctx.clone()).await;
    let stray = other.new_workspace("Stray").await;
    let other_group = other.build_group(stray).await;
    assert_ne!(other_group, group);

    let (status, body) = agency
        .call(agency.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/workspaces"),
            agency.admin_workspace,
            &format!(r#"{{"workspace_id":"{stray}"}}"#),
        ))
        .await;
    assert!(
        status == StatusCode::CONFLICT || status == StatusCode::NOT_FOUND,
        "a workspace in somebody else's group was accepted into this one ({status}): {body}"
    );

    // Deleting the group leaves the workspace alive and ungrouped.
    let (status, body) = agency
        .call(agency.session_request(
            "DELETE",
            &format!("/api/v1/workspace_groups/{group}"),
            agency.admin_workspace,
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "group not deleted: {body}");

    let (status, workspace) = agency
        .call(agency.session_request("GET", &format!("/api/v1/workspaces/{client}"), client, ""))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "deleting a group deleted a client workspace: {workspace}"
    );
}

/// Is `workspace` still attached to `group`?
///
/// Read back from the database rather than inferred from a status code: a
/// refusal that returns `404` and detaches anyway is the exact failure this
/// test exists to catch, and only the row can tell the difference.
async fn still_in_group(agency: &Agency, group: WorkspaceGroupId, workspace: WorkspaceId) -> bool {
    let scope =
        WorkspaceScope::authorized(agency.admin_workspace, tp_db::Actor::User(agency.user_id))
            .with_group(group);
    let mut conn = scope
        .acquire(agency.ctx.pool())
        .await
        .expect("a connection");
    let rows = tp_db::repo::workspace_group::workspaces(&mut conn, group)
        .await
        .expect("the membership list runs");
    drop(conn);
    rows.iter().any(|row| row.workspace_id == workspace)
}

/// Detaching is the group's **admin** workspace's decision, and nobody else's.
///
/// The success half of this is what `a_grant_covers_only_the_workspaces_still_in_the_group`
/// asserts; this test exists for the two refusals, because the fix that made the
/// success work moved the tenant back to `X-Workspace-Id` and the whole question
/// is whether that widened who may write.
///
/// It cannot: `open_group` still resolves the group by
/// `admin_workspace_id = <the caller's current workspace>`, so a caller acting as
/// any workspace other than the group's control plane finds no group and is
/// refused — including a workspace that is itself *inside* the group. That last
/// case is the one that would be a cross-tenant write: one client workspace
/// evicting another from an agency's group.
///
/// Both refusals are `404`, not `403`: a `403` would confirm the group exists to
/// a caller who has no business knowing it.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn only_the_groups_admin_workspace_may_detach_a_sub_workspace() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let inside = agency.new_workspace("Detach Guard").await;
    let group = agency.build_group(inside).await;
    assert!(
        still_in_group(&agency, group, inside).await,
        "the fixture did not attach the workspace, so the refusals below would pass \
         for the wrong reason"
    );

    // 1. A different agency entirely: another person, another admin workspace.
    let stranger = Agency::register(agency.ctx.clone()).await;
    let (status, body) = stranger
        .call(stranger.session_request(
            "DELETE",
            &format!("/api/v1/workspace_groups/{group}/workspaces/{inside}"),
            stranger.admin_workspace,
            "",
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a stranger's workspace detached a client from somebody else's group — this is \
         a cross-tenant write: {body}"
    );
    assert!(
        still_in_group(&agency, group, inside).await,
        "the stranger's request was refused with 404 and detached the workspace anyway"
    );

    // 2. The sharper one: the sub-workspace itself, owned by the very person who
    //    owns the group. Being *in* a group is not authority *over* it — only the
    //    admin workspace administers it.
    let (status, body) = agency
        .call(agency.session_request(
            "DELETE",
            &format!("/api/v1/workspace_groups/{group}/workspaces/{inside}"),
            inside,
            "",
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a workspace acting as itself detached itself from a group it does not \
         administer: {body}"
    );
    assert!(
        still_in_group(&agency, group, inside).await,
        "acting as the sub-workspace was refused with 404 and detached it anyway"
    );

    // 3. And the control plane succeeds — otherwise the two refusals above would
    //    be satisfied by an endpoint that simply never works, which is the bug
    //    this test was written alongside.
    let (status, body) = agency
        .call(agency.session_request(
            "DELETE",
            &format!("/api/v1/workspace_groups/{group}/workspaces/{inside}"),
            agency.admin_workspace,
            "",
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the group's own admin workspace could not detach its client: {body}"
    );
    assert!(
        !still_in_group(&agency, group, inside).await,
        "the endpoint answered 204 without detaching anything"
    );
}

/// How many live grants this group holds, read past every policy.
///
/// The subject of the test below is whether a write happened at all, so the
/// count is taken on a scope that carries the group. Asking through the API
/// would answer "what can this caller see", which is a different question and
/// the one that would hide the failure.
async fn live_grant_count(agency: &Agency, group: WorkspaceGroupId) -> i64 {
    let scope =
        WorkspaceScope::authorized(agency.admin_workspace, tp_db::Actor::User(agency.user_id))
            .with_group(group);
    let mut conn = scope
        .acquire(agency.ctx.pool())
        .await
        .expect("a connection");
    let count = tp_db::repo::workspace_group::member_count(&mut conn, group)
        .await
        .expect("the grant count runs");
    drop(conn);
    count
}

/// Being a *member* of the group's admin workspace is not authority over the
/// group from somewhere else.
///
/// This is the refusal that pays for `repo::workspace_group::find`'s scoping
/// disjunction, and it is sharper than the detach guard above because nothing
/// downstream of `open_group` re-checks it. `remove_workspace` happens to ask a
/// second question — "do you own the workspace you named?" — so weakening
/// `find` only downgrades its `404` to a `403`. `add_member` asks no such
/// question: past `open_group` the scope carries the group,
/// `workspace_group_member_visible`'s `with check` is satisfied by exactly that,
/// and the grant is written.
///
/// The attacker is deliberately the cheapest one that exists: somebody the
/// agency gave the *lowest* role to in its own control plane, who also owns a
/// workspace of their own, as anybody who has ever signed up does. They act as
/// that workspace, where they are `owner`, so `require_person_owner` passes;
/// the group id goes in the path; and the only thing between them and `admin`
/// over every client in the agency is `admin_workspace_id = $1`.
///
/// # Why the row-level policy is not the backstop
///
/// `workspace_group_visible` (0008) looks like it would refuse this, and it is
/// tempting to conclude the disjunction is belt-and-braces. It is not.
///
/// The role this suite connects as is `POSTGRES_USER`, the cluster superuser,
/// which is `BYPASSRLS` — verified against this database on 2026-08-10, and
/// `force row level security` does not reach a superuser. `docker-compose.yaml`
/// builds `DATABASE_URL` the same way, and neither it nor `deploy/` ever
/// connects as `outhey_app`. So on the shipped deployment no policy runs at
/// all and this predicate is the only check there is.
///
/// And where a policy *does* run, it is weaker than the handlers rather than
/// equal to them: its person arm asks for live *membership* of the admin
/// workspace, which this attacker has by construction, while the handlers ask
/// for `owner` of the caller's current workspace. Either way the disjunction is
/// load-bearing on its own.
///
/// Measured on this schema, 2026-08-10: with `find`'s disjunction disabled this
/// request answers `201` and the grant is real.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_member_of_the_admin_workspace_cannot_administer_the_group_from_another_workspace() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let client = agency.new_workspace("Grant Guard").await;
    let group = agency.build_group(client).await;
    let before = live_grant_count(&agency, group).await;

    // The staff account: their own workspace (where they are owner, as every
    // registration is), plus the lowest possible role in the agency's control
    // plane.
    let staff = Agency::register(agency.ctx.clone()).await;
    agency.add_viewer(staff.user_id).await;

    // Positive control. The escalation below is only meaningful if this
    // membership is real and live — a fixture that quietly failed to insert it
    // would make the refusal pass for the wrong reason, because a total
    // stranger is refused by `workspace_group_visible` no matter what `find`
    // says.
    assert!(
        agency.is_live_member(staff.user_id).await,
        "the fixture did not make the staff account a live member of the agency's admin \
         workspace, so this test would be asserting the stranger case that already passes"
    );

    let (status, body) = staff
        .call(staff.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/members"),
            // Their own workspace — the one they legitimately own.
            staff.admin_workspace,
            &format!(
                r#"{{"user_id":"{}","role":"admin","all_workspaces":true}}"#,
                staff.user_id
            ),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a viewer of the agency's admin workspace granted themselves group-wide access \
         while acting as their own workspace — this is privilege escalation into every \
         client in the group: {body}"
    );

    assert_eq!(
        live_grant_count(&agency, group).await,
        before,
        "the grant request was refused with 404 and wrote the grant anyway"
    );

    // And the same person, acting as the workspace that actually administers
    // the group, is refused too — for the *other* reason, so the two refusals
    // cannot be confused. `require_person_owner` wants `owner` there and they
    // hold `viewer`.
    let (status, body) = staff
        .call(staff.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/members"),
            agency.admin_workspace,
            &format!(
                r#"{{"user_id":"{}","role":"admin","all_workspaces":true}}"#,
                staff.user_id
            ),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a viewer of the admin workspace was allowed to grant group access from it: {body}"
    );
    assert_eq!(
        live_grant_count(&agency, group).await,
        before,
        "the grant request was refused with 403 and wrote the grant anyway"
    );

    // The positive control for both "and wrote nothing" assertions above. They
    // compare a count against itself, so a `live_grant_count` that could never
    // see a grant — a policy arm that closed, a scope that stopped carrying the
    // group — would satisfy them while measuring nothing at all. The same grant
    // the staff account was refused twice is now made by the person who may
    // make it, and the count has to move.
    let (status, body) = agency
        .call(agency.session_request(
            "POST",
            &format!("/api/v1/workspace_groups/{group}/members"),
            agency.admin_workspace,
            &format!(
                r#"{{"user_id":"{}","role":"admin","all_workspaces":true}}"#,
                staff.user_id
            ),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the group's own owner could not grant access from its admin workspace, so the \
         two refusals above prove nothing: {body}"
    );
    assert_eq!(
        live_grant_count(&agency, group).await,
        before + 1,
        "a grant was created through the API and `live_grant_count` did not see it, so \
         the `wrote the grant anyway` assertions above are vacuous"
    );
}

/// A group-bound key opens the group it is bound to, and only that one.
///
/// `repo::workspace_group::find` is scoped by a two-armed disjunction:
/// `admin_workspace_id = $1` for a session acting as the control plane, or
/// `id = $2` for a credential issued against the group. Every other test in this
/// file drives the first arm — a session — so the second arm is unguarded, and
/// it is the arm an agency's automation depends on entirely: a group key names a
/// *client* workspace in `X-Workspace-Id`, so `admin_workspace_id = $1` is false
/// for it on every request it will ever make.
///
/// The negative half is the same assertion as the whole file's: a second agency
/// exists, its group id is a well-formed uuid the caller can simply type, and
/// the answer is `404`.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_group_bound_key_opens_its_own_group_and_no_other() {
    let url = common::require_database_url();
    let agency = Agency::register(common::ctx_with_database(url)).await;

    let client = agency.new_workspace("Key Arm").await;
    let group = agency.build_group(client).await;
    let key = agency
        .mint_group_key_with_scopes(group, &["members:read"])
        .await;

    // The positive half. `X-Workspace-Id` names the *client*, which is what
    // design-api.md §2.5 requires of a group key — so nothing but the
    // credential arm can be returning this row.
    let (status, body) = agency
        .call(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/workspace_groups/{group}/members"))
                .header(http::header::AUTHORIZATION, format!("Bearer {key}"))
                .header(
                    tp_api::middleware::tenancy::WORKSPACE_HEADER,
                    client.as_uuid().to_string(),
                )
                .body(Body::empty())
                .expect("valid request"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a group-bound key could not read its own group's grants while naming a client \
         workspace, which is the only way such a key is ever used: {body}"
    );

    // The negative half: somebody else's group, named directly.
    let other = Agency::register(agency.ctx.clone()).await;
    let other_client = other.new_workspace("Key Arm Other").await;
    let other_group = other.build_group(other_client).await;
    assert_ne!(other_group, group);

    let (status, body) = agency
        .call(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/workspace_groups/{other_group}/members"))
                .header(http::header::AUTHORIZATION, format!("Bearer {key}"))
                .header(
                    tp_api::middleware::tenancy::WORKSPACE_HEADER,
                    client.as_uuid().to_string(),
                )
                .body(Body::empty())
                .expect("valid request"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a group-bound key read another agency's group by naming its id — the credential \
         arm of `find` is matching on something other than the credential: {body}"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn staff_switcher_and_request_access_follow_the_same_grant() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let owner = Agency::register(ctx.clone()).await;
    let staff = Agency::register(ctx).await;
    let client = owner.new_workspace("Assigned").await;
    let other = owner.new_workspace("Unassigned").await;
    let group = owner.build_group(client).await;
    let base = format!("/api/v1/workspace_groups/{group}");
    let (status, _) = owner
        .call(owner.session_request(
            "POST",
            &format!("{base}/workspaces"),
            owner.admin_workspace,
            &serde_json::json!({"workspace_id":other}).to_string(),
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, grant) = owner
        .call(
            owner.session_request(
                "POST",
                &format!("{base}/members"),
                owner.admin_workspace,
                &serde_json::json!({
                    "user_id":staff.user_id, "role":"editor", "workspace_ids":[client]
                })
                .to_string(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let grant_id = grant["id"].as_str().expect("grant id");
    for active in [true, false] {
        if !active {
            let (status, _) = owner
                .call(owner.session_request(
                    "DELETE",
                    &format!("{base}/members/{grant_id}"),
                    owner.admin_workspace,
                    "",
                ))
                .await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        let (status, list) = staff
            .call(staff.session_request("GET", "/api/v1/workspaces", staff.admin_workspace, ""))
            .await;
        assert_eq!(status, StatusCode::OK);
        let rows = list["data"].as_array().expect("workspace list");
        let role = rows
            .iter()
            .find(|row| row["id"] == client.to_string())
            .and_then(|row| row["role"].as_str());
        assert_eq!(role, active.then_some("editor"));
        assert!(!rows.iter().any(|row| row["id"] == other.to_string()));
        for workspace in [client, other] {
            let (status, _) = staff
                .call(staff.session_request("GET", "/api/v1/mailboxes", workspace, ""))
                .await;
            let expected = if active && workspace == client {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(status, expected);
        }
    }
}
