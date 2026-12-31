//! The mailbox OAuth connection flow, as a surface.
//!
//! `/mailboxes` was `GET`-only: there was no route that connected a mailbox, so
//! sending, warmup, the inbox and campaigns all sat behind a door nobody had
//! cut. This file is the census that keeps the door open — if a route here stops
//! being mounted, or stops being authenticated, or starts being authenticated
//! when it must not be, one of these goes red.
//!
//! Everything below runs with **no database in reach** (SPEC.md §6): the pool is
//! `tp_db::connect_lazy` against a port nothing listens on, so every property
//! asserted is a property of the code rather than of a fixture. The behavioural
//! half — single use, workspace binding, expiry — needs Postgres and lives in
//! `tests/mailbox_oauth_state.rs`.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. Tests may expect,
// index and panic: an assertion that cannot fail loudly is not an assertion.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;

/// The routes design-api.md §4.7 (:1185–:1187) and §4.6.3 (:1094) specify.
const ROUTES: &[(&str, &str)] = &[
    ("post", "/mailboxes/oauth/start"),
    ("get", "/mailboxes/oauth/callback"),
    ("get", "/mailboxes/oauth/result/{state}"),
    ("post", "/mailboxes/{id}/reauth"),
    ("post", "/mailboxes/{id}/oauth_reconnect"),
];

async fn document() -> serde_json::Value {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

async fn send(request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app.oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body reads");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

/// The router mounts all five without a path conflict.
///
/// `/mailboxes/oauth/start` sits next to `/mailboxes/{id}` and
/// `/mailboxes/{id}/reauth` next to `/mailboxes/oauth/result/{state}`; a
/// conflicting pair panics at router construction, which is a failure every
/// other test in the suite would report as something else entirely.
#[tokio::test]
async fn every_specified_route_is_mounted_and_documented() {
    let document = document().await;
    for (method, path) in ROUTES {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is specified in design-api.md and is not in the document"
        );
    }
}

/// The one thing a fresh install cannot do without: connecting a mailbox needs
/// a credential, and the flow says so before it says anything else.
#[tokio::test]
async fn starting_a_consent_requires_a_credential() {
    let (status, body) = send(
        Request::builder()
            .method("POST")
            .uri("/api/v1/mailboxes/oauth/start")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"provider":"google_oauth"}"#))
            .expect("valid request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// The same for the result endpoint: it names a mailbox and a workspace, so it
/// is not readable by whoever holds the state.
#[tokio::test]
async fn reading_a_result_requires_a_credential() {
    let (status, _) = send(
        Request::builder()
            .uri("/api/v1/mailboxes/oauth/result/anything")
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// **The callback must not be authenticated.**
///
/// It is a browser redirect from Google or Microsoft carrying no session and no
/// key, and a callback that demanded one would break every connect that lands in
/// a fresh tab. This is the assertion that keeps a well-meaning "add auth
/// everywhere" pass from silently breaking the whole flow: an unauthenticated
/// call must get *anything but* `401`.
#[tokio::test]
async fn the_callback_is_public_by_necessity() {
    let (status, body) = send(
        Request::builder()
            .uri("/api/v1/mailboxes/oauth/callback?state=deadbeef&code=abc")
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_ne!(
        status,
        StatusCode::UNAUTHORIZED,
        "the provider's redirect carries no credential of ours and never can: {body}"
    );
}

/// A request with no state is not a provider redirect at all.
#[tokio::test]
async fn a_callback_without_a_state_is_refused_rather_than_guessed() {
    let (status, body) = send(
        Request::builder()
            .uri("/api/v1/mailboxes/oauth/callback")
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

/// A state longer than any this instance mints is refused before it is hashed,
/// stored or echoed into a redirect.
#[tokio::test]
async fn an_absurdly_long_state_is_refused_before_it_is_used() {
    let state = "a".repeat(50_000);
    let (status, _) = send(
        Request::builder()
            .uri(format!(
                "/api/v1/mailboxes/oauth/callback?state={state}&code=abc"
            ))
            .body(Body::empty())
            .expect("valid request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// `501`, not `500`. An instance with no OAuth application is a correctly
/// configured self-hosted instance that has not enabled this path — the product
/// ships no client credentials and cannot, because an OAuth client in an
/// open-source binary is a published secret.
#[tokio::test]
async fn the_document_says_an_unconfigured_provider_is_a_501() {
    let document = document().await;
    let responses = &document["paths"]["/mailboxes/oauth/start"]["post"]["responses"];
    assert!(
        responses["501"].is_object(),
        "a client must be able to tell `no OAuth app configured` from `we broke`: {responses}"
    );
    assert!(
        responses["409"].is_object(),
        "`Idem: yes` means a reused key earns a 409, and that is the one branch a client \
         cannot guess"
    );
}

/// The result endpoint publishes the `410` that separates "expired" from "never
/// existed", which is the difference between "start again" and "check the link".
#[tokio::test]
async fn the_document_distinguishes_an_expired_authorization_from_a_missing_one() {
    let document = document().await;
    let responses = &document["paths"]["/mailboxes/oauth/result/{state}"]["get"]["responses"];
    assert!(responses["404"].is_object(), "{responses}");
    assert!(responses["410"].is_object(), "{responses}");
}

/// `oauth_reconnect` redirects rather than mutating — design-api.md :1094.
#[tokio::test]
async fn reconnect_is_a_redirect_and_not_an_edit() {
    let document = document().await;
    let responses = &document["paths"]["/mailboxes/{id}/oauth_reconnect"]["post"]["responses"];
    assert!(
        responses["303"].is_object(),
        "a reconnection returns a fresh consent URL rather than changing the mailbox: \
         {responses}"
    );
    assert!(
        responses["200"].is_null(),
        "a `200` here would mean something was changed in place, which is exactly what this \
         route must not do: {responses}"
    );
}

// ── the flow's own invariants, without a database ───────────────────────────

/// `redirect_uri` is derived from `TP_PUBLIC_URL` and from nothing else.
///
/// A `Host`-derived redirect URI is an open redirect at the exact moment an
/// authorization code is in flight, which hands the code to whoever set the
/// header. There is no request in this test on purpose: the value is a property
/// of the configuration alone, and if it ever becomes a function of a request
/// this test stops compiling.
#[tokio::test]
async fn the_redirect_uri_comes_from_the_configured_public_url() {
    use tp_app::services::mailbox_oauth::{CALLBACK_PATH, MailboxOAuthService};

    let mut config = tp_api::test_support::config();
    config.public_url = "https://mail.acme.example/".parse().expect("valid url");
    let service = MailboxOAuthService::new(tp_api::test_support::ctx_with(config));

    assert_eq!(
        service.redirect_uri(),
        format!("https://mail.acme.example{CALLBACK_PATH}")
    );
    assert!(
        !service.redirect_uri().contains("//mail.acme.example//"),
        "a trailing slash on TP_PUBLIC_URL must not produce a doubled path, which a provider \
         rejects as a redirect_uri mismatch"
    );
}

/// The place the browser is sent afterwards is also fixed by the configuration.
#[tokio::test]
async fn the_return_url_cannot_be_steered_by_the_callback_query() {
    use tp_app::services::mailbox_oauth::MailboxOAuthService;

    let mut config = tp_api::test_support::config();
    config.public_url = "https://mail.acme.example".parse().expect("valid url");
    let service = MailboxOAuthService::new(tp_api::test_support::ctx_with(config));

    let hostile = service.return_url("https://evil.example/steal#", "ok");
    assert!(
        hostile.starts_with("https://mail.acme.example/"),
        "the return target is built from TP_PUBLIC_URL, never from the request: {hostile}"
    );
    assert!(
        !hostile.contains("evil.example/steal"),
        "a hostile state must be percent-encoded into the query, not spliced into the URL: \
         {hostile}"
    );
}

/// The state is unguessable, single-use by construction, and stored only as a
/// digest.
#[test]
fn a_state_is_never_stored_in_a_presentable_form() {
    use tp_app::services::mailbox_oauth::state_hash;

    let hashed = state_hash("a-state-token");
    assert_eq!(hashed.len(), 32, "SHA-256");
    assert_ne!(hashed, state_hash("a-state-token "));
    assert!(
        !String::from_utf8_lossy(&hashed).contains("a-state-token"),
        "the stored form must not contain the token"
    );
}

/// The providers this flow accepts are exactly the two `mailbox.provider`
/// spellings design-api.md §4.6.1 gives OAuth.
#[test]
fn only_the_two_oauth_providers_are_connectable_this_way() {
    use tp_app::services::mailbox_oauth::OAuthProvider;

    assert!(OAuthProvider::parse("google_oauth").is_some());
    assert!(OAuthProvider::parse("microsoft_oauth").is_some());
    for other in ["imap_smtp", "google_app_password", "smtp_relay_imap", ""] {
        assert!(
            OAuthProvider::parse(other).is_none(),
            "`{other}` does not use OAuth and must not be startable here"
        );
    }
}

/// With no client credentials configured — which is the shipped default — the
/// flow refuses in a way the API renders as `501`, naming what to set.
#[tokio::test]
async fn an_instance_with_no_oauth_application_says_so_rather_than_failing() {
    use tp_app::services::mailbox_oauth::{
        Initiator, MailboxOAuthService, OAuthConnectError, OAuthProvider, StartRequest,
    };
    use tp_db::{Actor, WorkspaceScope};
    use tp_domain::ids::{UserId, WorkspaceId};

    let config = tp_api::test_support::config();
    assert!(
        config.security.oauth.google_client_id.is_none(),
        "the shipped default must carry no client credentials of its own"
    );
    assert!(
        !config.security.oauth.microsoft_configured(),
        "and neither provider may report itself connectable on that default"
    );
    // Asserted against the config predicate `v1/system.rs:137-138` actually
    // serves, not against a service-level restatement of it. There was one —
    // `MailboxOAuthService::configured` — and a third copy of a two-field
    // predicate could only ever agree with the other two or be the bug. What
    // matters is below: with no credentials the flow refuses, and says what to
    // set.
    let service = MailboxOAuthService::new(tp_api::test_support::ctx_with(config));

    let workspace = WorkspaceId::new();
    let user = UserId::new();
    let error = service
        .start(
            &WorkspaceScope::authorized(workspace, Actor::User(user)),
            workspace,
            &StartRequest {
                provider: OAuthProvider::Google,
                email_hint: None,
                reconnect: None,
            },
            Initiator::Session(user),
        )
        .await
        .expect_err("no application is configured");

    match error {
        OAuthConnectError::NotConfigured { detail, .. } => {
            assert!(detail.contains("TP_GOOGLE_CLIENT_ID"), "{detail}");
            assert!(detail.contains("TP_GOOGLE_CLIENT_SECRET"), "{detail}");
            assert!(
                detail.contains("Nothing is broken"),
                "an operator must be told this is a path they have not enabled, not a fault: \
                 {detail}"
            );
        }
        other => panic!("expected NotConfigured, got {other:?}"),
    }
}
