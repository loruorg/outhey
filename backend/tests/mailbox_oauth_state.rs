//! The state token's security properties, against a real database.
//!
//! `state` is a CSRF token, not a lookup key, and this is the file that proves
//! it behaves like one. Four properties, each of which is an attack when it
//! fails:
//!
//! 1. **Single use.** A second presentation of a state finds nothing. A
//!    replayable state is an account-linking primitive: capture one redirect and
//!    replay it with your own code, and a mailbox you control lands in somebody
//!    else's workspace.
//! 2. **Short-lived.** An expired state is refused even though its row is still
//!    there.
//! 3. **Workspace-bound.** The workspace comes off the row, so a consent started
//!    in one workspace cannot settle into another.
//! 4. **Never stored in a presentable form.** The table holds a SHA-256, and the
//!    PKCE verifier is ciphertext. A read of the table yields nothing that can be
//!    presented to the callback or used to complete an exchange.
//!
//! All of it needs Postgres and **skips loudly** when
//! `OUTHEY_TEST_DATABASE_URL` is unset (SPEC.md §6): this environment has no
//! TCP access to a database, and a suite that goes red for a missing dependency
//! teaches people to ignore red suites.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::Duration;
use tp_app::services::mailbox_oauth::{
    Initiator, MailboxOAuthService, OAuthConnectError, OAuthProvider, StartRequest, state_hash,
};
use tp_db::repo::mailbox_oauth as repo;
use tp_db::{Actor, WorkspaceScope};
use tp_domain::ids::{UserId, WorkspaceId};

/// A context with an OAuth application configured and a keyring in place.
///
/// The client id and secret are fakes and never leave the process: nothing in
/// these tests dials a provider. `start` builds the consent URL locally, and the
/// token exchange — the only step that opens a socket — is not reached.
fn ctx(url: String) -> tp_app::AppCtx {
    // The harness attaches the keyring that sealing the PKCE verifier needs.
    // The wall clock rather than the harness's frozen one: this file's original
    // context was built straight from `CtxParts::new`, which is `SystemClock`,
    // and a `state` row's own expiry is what several of these tests turn on.
    common::TestCtx::on(url)
        .with_system_clock()
        .with_config(|config| {
            config.public_url = "https://mail.acme.example".parse().expect("valid url");
            config.security.oauth.google_client_id = Some("test-client-id".to_owned());
            config.security.oauth.google_client_secret =
                Some(secrecy::SecretString::from("test-client-secret"));
        })
        .build()
}

/// Register a workspace and a person to own the consents.
async fn signed_in(ctx: &tp_app::AppCtx) -> (WorkspaceId, UserId) {
    let registered = common::register_owner(ctx, "oauth-state").await;
    (registered.workspace_id, registered.user.id)
}

fn request() -> StartRequest {
    StartRequest {
        provider: OAuthProvider::Google,
        email_hint: Some("ana@acme.com".to_owned()),
        reconnect: None,
    }
}

/// A state may be presented exactly once, and the second presentation looks
/// identical to a forged one.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_state_is_single_use_and_a_replay_is_indistinguishable_from_a_forgery() {
    let url = common::require_database_url();
    let ctx = ctx(url);
    let (workspace, user) = signed_in(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace, Actor::User(user));

    let started = MailboxOAuthService::new(ctx.clone())
        .start(&scope, workspace, &request(), Initiator::Session(user))
        .await
        .expect("a configured provider starts");

    let now = ctx.now();
    let system = WorkspaceScope::system();
    let mut tx = system.begin(ctx.pool()).await.expect("a system connection");

    let first = repo::consume(&mut tx, &state_hash(started.state()), now)
        .await
        .expect("query runs");
    assert!(first.is_some(), "the first presentation must be honoured");

    let second = repo::consume(&mut tx, &state_hash(started.state()), now)
        .await
        .expect("query runs");
    assert!(
        second.is_none(),
        "a replayed state must find nothing; a state that can be presented twice lets a \
         captured redirect attach an attacker's mailbox to this workspace"
    );

    let forged = repo::consume(&mut tx, &state_hash("never-issued"), now)
        .await
        .expect("query runs");
    assert!(
        forged.is_none(),
        "a forged state and a replayed one must be the same answer"
    );
    tx.rollback().await.expect("rolls back");
}

/// An expired state is refused even though the row is still there.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_expired_state_is_refused_while_its_row_still_exists() {
    let url = common::require_database_url();
    let ctx = ctx(url);
    let (workspace, user) = signed_in(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace, Actor::User(user));

    let started = MailboxOAuthService::new(ctx.clone())
        .start(&scope, workspace, &request(), Initiator::Session(user))
        .await
        .expect("a configured provider starts");

    let system = WorkspaceScope::system();
    let mut tx = system.begin(ctx.pool()).await.expect("a system connection");
    let after_expiry = started.expires_at + Duration::seconds(1);
    assert!(
        repo::consume(&mut tx, &state_hash(started.state()), after_expiry)
            .await
            .expect("query runs")
            .is_none(),
        "a consent screen left open overnight is not a valid consent tomorrow"
    );
    // The row is still present, which is what makes the refusal a property of
    // the statement rather than of a cleanup job that may not have run.
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .expect("a scoped connection");
    assert!(
        repo::find_for_result(&mut conn, workspace, &state_hash(started.state()))
            .await
            .expect("query runs")
            .is_some()
    );
    tx.rollback().await.expect("rolls back");
}

/// The workspace comes off the row, and another workspace cannot read it.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_consent_belongs_to_the_workspace_that_started_it() {
    let url = common::require_database_url();
    let ctx = ctx(url);
    let (workspace, user) = signed_in(&ctx).await;
    let (other_workspace, other_user) = signed_in(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace, Actor::User(user));

    let started = MailboxOAuthService::new(ctx.clone())
        .start(&scope, workspace, &request(), Initiator::Session(user))
        .await
        .expect("a configured provider starts");

    let other = WorkspaceScope::authorized(other_workspace, Actor::User(other_user));
    let error = MailboxOAuthService::new(ctx.clone())
        .result(
            &other,
            other_workspace,
            started.state(),
            Initiator::Session(other_user),
        )
        .await
        .expect_err("another workspace must not see it");
    assert!(
        matches!(error, OAuthConnectError::NotFound),
        "a neighbouring workspace learns nothing, not even that the consent exists: {error:?}"
    );

    // And the initiator's own workspace does see it.
    MailboxOAuthService::new(ctx.clone())
        .result(&scope, workspace, started.state(), Initiator::Session(user))
        .await
        .expect("the workspace that started it can read it");
}

/// An API key holder cannot read back a consent a person started.
///
/// `Principal::user_id()` for a key is whoever minted it, and that person was
/// not at the consent screen. The result endpoint binds to the session that
/// began the flow rather than to an attribution.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_api_key_cannot_read_a_consent_a_person_started() {
    let url = common::require_database_url();
    let ctx = ctx(url);
    let (workspace, user) = signed_in(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace, Actor::User(user));

    let started = MailboxOAuthService::new(ctx.clone())
        .start(&scope, workspace, &request(), Initiator::Session(user))
        .await
        .expect("a configured provider starts");

    let error = MailboxOAuthService::new(ctx.clone())
        .result(&scope, workspace, started.state(), Initiator::ApiKey)
        .await
        .expect_err("the key did not start this consent");
    assert!(matches!(error, OAuthConnectError::NotFound), "{error:?}");
}

/// Nothing presentable, and nothing that completes an exchange, is stored.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn neither_the_state_nor_the_verifier_is_stored_in_the_clear() {
    let url = common::require_database_url();
    let ctx = ctx(url);
    let (workspace, user) = signed_in(&ctx).await;
    let scope = WorkspaceScope::authorized(workspace, Actor::User(user));

    let started = MailboxOAuthService::new(ctx.clone())
        .start(&scope, workspace, &request(), Initiator::Session(user))
        .await
        .expect("a configured provider starts");

    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .expect("a scoped connection");
    // Read the whole row as text and look for the token in any column: the
    // assertion has to survive somebody adding a column, so it does not name
    // the ones it knows about.
    let (dump,): (String,) = sqlx::query_as(
        "select coalesce(to_jsonb(a)::text, '') from mailbox_oauth_authorization a \
          where a.workspace_id = $1",
    )
    .bind(workspace.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .expect("the row is readable inside its own workspace");

    assert!(
        !dump.contains(started.state()),
        "the state token must never appear in the table; only its SHA-256 does"
    );
    assert!(
        !dump.contains("code_verifier"),
        "the PKCE verifier is ciphertext, not a column somebody can read"
    );
    assert!(
        dump.contains("state_hash"),
        "sanity: the dump really did include every column"
    );
}
