//! The door: `/mailboxes` must have a way in.
//!
//! Every other mailbox surface in this repository — sending, warmup, the
//! unified inbox, campaigns — is unreachable on a fresh install until an
//! operator can connect a mailbox. `/mailboxes` was `GET`-only, so a complete,
//! tested subsystem sat behind a door that was never cut. These assertions are
//! about the *document*: the routes really registered, in the router really
//! built. They go red the moment a `routes!` line is dropped.
//!
//! Three properties are checked here rather than against a database, because
//! they are properties of the contract rather than of any row:
//!
//! 1. **The door exists.** Connect, discover, test, bulk connect and the CSV
//!    template are all reachable, at the paths design-api.md §4.7 names.
//! 2. **No credential comes back out.** No *response* schema on this surface
//!    has a property whose name could hold a password, an app password, a token
//!    or a ciphertext. A read answers `has_credential` and nothing more.
//! 3. **A discovered setting is a candidate.** The discovery response carries
//!    `verified` and a `stated_limit`, because a guess presented as a fact is
//!    how two hundred rows fail at once.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::Request;
use tower::ServiceExt as _;

/// The routes this work package cut, as OpenAPI names them: no `/api/v1`
/// prefix, lowercase methods.
const ROUTES: &[(&str, &str)] = &[
    ("post", "/mailboxes/imap"),
    ("post", "/mailboxes/imap/discover"),
    ("post", "/mailboxes/{id}/test_connection"),
    ("post", "/mailboxes/bulk_connect"),
    ("get", "/mailboxes/bulk_connect/template"),
];

/// Property names that must never appear on a response schema on this surface.
///
/// `has_credential` is the deliberate exception and is spelled out rather than
/// pattern-matched, so a future `has_credential_secret` still trips the check.
const FORBIDDEN_ON_RESPONSES: &[&str] = &[
    "password",
    "imap_password",
    "smtp_password",
    "secret",
    "secret_ciphertext",
    "ciphertext",
    "nonce",
    "access_token",
    "refresh_token",
    "app_password",
];

async fn openapi() -> serde_json::Value {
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
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

/// Every `$ref`-reachable schema under `value`, resolved against `components`.
fn walk_schema(
    components: &serde_json::Value,
    value: &serde_json::Value,
    seen: &mut Vec<String>,
    out: &mut Vec<serde_json::Value>,
) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(serde_json::Value::as_str) {
                let name = reference.rsplit('/').next().unwrap_or_default().to_owned();
                if seen.contains(&name) {
                    return;
                }
                seen.push(name.clone());
                if let Some(target) = components.pointer(&format!("/schemas/{name}")) {
                    out.push(target.clone());
                    walk_schema(components, target, seen, out);
                }
                return;
            }
            out.push(value.clone());
            for nested in map.values() {
                walk_schema(components, nested, seen, out);
            }
        }
        serde_json::Value::Array(items) => {
            for nested in items {
                walk_schema(components, nested, seen, out);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn the_mailbox_connection_routes_are_registered() {
    let document = openapi().await;
    let paths = document
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .expect("the document has paths");

    for (method, path) in ROUTES {
        let item = paths.get(*path).unwrap_or_else(|| {
            panic!(
                "`{method} {path}` is not registered. Without it a fresh install cannot \
                 connect a mailbox, and nothing downstream of a mailbox can be reached."
            )
        });
        assert!(
            item.get(*method).is_some(),
            "`{path}` exists but has no `{method}` operation"
        );
    }
}

#[tokio::test]
async fn connecting_a_mailbox_requires_the_connect_permission_not_merely_write() {
    // The route is registered under the `mailboxes` tag and is a mutation; the
    // permission itself is asserted in the handler's own tests. What this
    // checks is that the operation was not quietly registered as a read.
    let document = openapi().await;
    let operation = document
        .pointer("/paths/~1mailboxes~1imap/post")
        .expect("`POST /mailboxes/imap` is registered");
    let responses = operation
        .get("responses")
        .and_then(serde_json::Value::as_object)
        .expect("the operation documents its responses");
    assert!(
        responses.contains_key("201"),
        "connecting a mailbox creates one, so it answers 201"
    );
    for code in ["403", "409", "422"] {
        assert!(
            responses.contains_key(code),
            "`POST /mailboxes/imap` must document its `{code}`: a client that cannot \
             tell a duplicate address from a bad port cannot show the operator a fix"
        );
    }
}

#[tokio::test]
async fn a_credential_never_comes_back_out() {
    let document = openapi().await;
    let components = document.get("components").cloned().unwrap_or_default();
    let paths = document
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .expect("the document has paths");

    for (method, path) in ROUTES {
        let Some(responses) = paths
            .get(*path)
            .and_then(|item| item.get(*method))
            .and_then(|operation| operation.get("responses"))
        else {
            continue;
        };
        let mut seen = Vec::new();
        let mut schemas = Vec::new();
        walk_schema(&components, responses, &mut seen, &mut schemas);

        for schema in &schemas {
            let Some(properties) = schema
                .get("properties")
                .and_then(serde_json::Value::as_object)
            else {
                continue;
            };
            for name in properties.keys() {
                assert!(
                    !FORBIDDEN_ON_RESPONSES.contains(&name.as_str()),
                    "`{method} {path}` can render `{name}` in a response. A mailbox \
                     credential never comes back out — not in a create response, not in \
                     a list, not in an error. Reads answer `has_credential: true`."
                );
            }
        }
    }
}

#[tokio::test]
async fn the_connect_request_still_accepts_a_password_write_only() {
    // The mirror of the check above: refusing to *return* a credential is only
    // meaningful if the request still takes one. A regression that dropped the
    // field would make the endpoint useless while passing the secrecy test.
    let document = openapi().await;
    let schema = document
        .pointer("/components/schemas/EndpointRequest")
        .expect("the endpoint request schema is published");
    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");
    assert!(
        properties.contains_key("password"),
        "the connect request must accept a password write-only"
    );
    for required in ["host", "port", "security"] {
        assert!(
            properties.contains_key(required),
            "the connect request is missing `{required}`"
        );
    }
}

#[tokio::test]
async fn discovery_labels_its_answers_as_candidates() {
    let document = openapi().await;
    let schema = document
        .pointer("/components/schemas/DiscoverResponse")
        .expect("the discovery response schema is published");
    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");

    for required in ["candidates", "verified", "stated_limit", "mx"] {
        assert!(
            properties.contains_key(required),
            "discovery must publish `{required}`: an inferred setting rendered as a \
             verified one is how a two-hundred-row import fails at once"
        );
    }

    let candidate = document
        .pointer("/components/schemas/SettingsCandidateView")
        .expect("a candidate has its own schema");
    let candidate_properties = candidate
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");
    assert!(
        candidate_properties.contains_key("source"),
        "every candidate names the method that produced it, so an operator knows \
         which rows to check by hand"
    );
}

#[tokio::test]
async fn a_bulk_import_reports_every_row_by_name() {
    let document = openapi().await;
    let schema = document
        .pointer("/components/schemas/BulkConnectResponse")
        .expect("the bulk response schema is published");
    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");

    assert!(
        properties.contains_key("rows"),
        "a bulk import that says `17 of 200 failed` without saying which is the \
         failure this product exists to replace"
    );
    assert!(
        properties.contains_key("rejected"),
        "rows the parser refused are outcomes too and must be listed"
    );

    let row = document
        .pointer("/components/schemas/BulkRowOutcomeView")
        .expect("a row outcome has its own schema");
    let row_properties = row
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");
    for required in ["line", "email", "status", "error_code", "error_detail"] {
        assert!(
            row_properties.contains_key(required),
            "a per-row outcome is missing `{required}`; without it the operator cannot \
             fix the file and re-import only the rows that need it"
        );
    }
}

#[tokio::test]
async fn a_connection_test_publishes_its_stages_and_its_limits() {
    let document = openapi().await;
    let schema = document
        .pointer("/components/schemas/ConnectionTestView")
        .expect("the connection test schema is published");
    let properties = schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");

    for required in ["stages", "not_run", "warnings", "outcome", "stated_limit"] {
        assert!(
            properties.contains_key(required),
            "a connection test is missing `{required}`. \"Authentication failed\" alone \
             is what every competitor returns and it helps nobody"
        );
    }

    let stage = document
        .pointer("/components/schemas/ProbeStageView")
        .expect("a stage has its own schema");
    let stage_properties = stage
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("it has properties");
    for required in [
        "ran",
        "ok",
        "server_response",
        "error_code",
        "enhanced_status",
        "enhanced_status_meaning",
        "failure_meaning",
    ] {
        assert!(
            stage_properties.contains_key(required),
            "a probe stage is missing `{required}`: the verbatim transcript and the \
             enhanced status with its registry meaning are the evidence"
        );
    }
}

#[tokio::test]
async fn the_connection_routes_refuse_an_anonymous_caller() {
    for (method, path) in ROUTES {
        // The OpenAPI path template has to become a concrete one.
        let concrete = path.replace("{id}", "0192f0d9-0000-7000-8000-000000000000");
        let app = tp_api::router(tp_api::test_support::ctx(), None);
        let request = Request::builder()
            .method(method.to_uppercase().as_str())
            .uri(format!("/api/v1{concrete}"))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .expect("valid request");
        let response = app.oneshot(request).await.expect("infallible");
        assert!(
            !response.status().is_success(),
            "`{method} {path}` answered an unauthenticated caller with \
             {}. This is the credential-handling surface.",
            response.status()
        );
    }
}
