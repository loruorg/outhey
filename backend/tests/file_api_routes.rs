//! The file surface: wiring, and the two refusals that matter most.
//!
//! `file` is the table three slices reference and nothing exposed: uploads had
//! no route, downloads had no signed link, and retention had no control. This
//! file checks that the routes exist and are discoverable, and — with no
//! database — that the two security properties the module promises actually
//! hold in the code that ships:
//!
//! 1. **a client-supplied filename never becomes a path**, and
//! 2. **an unauthenticated download refuses identically whatever went wrong**,
//!    so it cannot be used to find out which file ids exist.
//!
//! # What is still not proven
//!
//! Two properties have no coverage. They are recorded here rather than in
//! tests because they used to be recorded in three — each `#[ignore]`d, each
//! calling `require_database_url()`, and each with a body that was nothing but
//! a comment describing what it "would assert". Wearing the convention is what
//! made them harmful: `--include-ignored` **selects** them, so CI's `database`
//! job reported three `ok`s for assertions that did not exist.
//!
//! * Uploading the same bytes twice under the same kind should return the
//!   **same** file id with `deduplicated: true`, writing one blob rather than
//!   two — the difference between a weekly import costing one file and costing
//!   fifty-two.
//! * With `workspace_branding.logo_file_id` pointing at a file,
//!   `DELETE /files/{id}` should be `409` naming `workspace_branding`, and
//!   `204` once the branding row is cleared.
//!
//! The third — "`GET /files/{id}/link` should return a URL that fetches the
//! bytes with no credential … the wiring between the MAC and the row is not
//! covered" — is now covered, by `tests/rls_signed_download.rs`, which mints a
//! link through this route and fetches it on a pool that authenticates as a
//! non-superuser member of `outhey_app`. It was the *uncovered* half: the
//! wiring was broken, and had been for the life of the endpoint, on any
//! deployment whose connection could not bypass row-level security (task #75).
//! What that file does **not** cover is the pair of negatives named in the
//! original note — the same token against a different file id, and the same
//! token past its expiry. Both are asserted on the token itself by the unit
//! tests in `v1/files.rs`, and neither has been driven through the router.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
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

async fn call(request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = app()
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("the body reads");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn request(method: &str, path: &str, body: Option<serde_json::Value>) -> Request<Body> {
    let builder = Request::builder().method(method).uri(path);
    match body {
        Some(json) => builder
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_string()))
            .expect("a valid request"),
        None => builder.body(Body::empty()).expect("a valid request"),
    }
}

const ID: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";

/// Every route `v1::files` registers.
fn wired() -> Vec<(&'static str, String, bool)> {
    vec![
        ("GET", "/api/v1/files".to_owned(), false),
        ("POST", "/api/v1/files".to_owned(), false),
        ("GET", format!("/api/v1/files/{ID}"), false),
        ("PATCH", format!("/api/v1/files/{ID}"), true),
        ("DELETE", format!("/api/v1/files/{ID}"), false),
        ("GET", format!("/api/v1/files/{ID}/metadata"), false),
        ("GET", format!("/api/v1/files/{ID}/link"), false),
        ("GET", format!("/api/v1/files/{ID}/download"), false),
    ]
}

/// The same routes as the OpenAPI document sees them.
const DOCUMENTED: &[(&str, &str)] = &[
    ("get", "/files"),
    ("post", "/files"),
    ("get", "/files/{id}"),
    ("patch", "/files/{id}"),
    ("delete", "/files/{id}"),
    ("get", "/files/{id}/metadata"),
    ("get", "/files/{id}/link"),
    ("get", "/files/{id}/download"),
];

#[tokio::test]
async fn every_file_route_is_reachable_through_the_real_router() {
    for (method, path, has_body) in wired() {
        let body = has_body.then(|| serde_json::json!({}));
        let (status, _) = call(request(method, &path, body)).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} is not registered — the handler exists and nothing can reach it"
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path} is registered under a different method"
        );
    }
}

#[tokio::test]
async fn every_file_route_is_discoverable_in_the_openapi_document() {
    let response = app()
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
        .expect("the body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    for (method, path) in DOCUMENTED {
        assert!(
            document["paths"][path][method].is_object(),
            "{method} {path} is missing from openapi.json, so no generated client will have it"
        );
    }
}

/// The signed download takes **no** credential, and says so by not answering
/// `401`.
///
/// This is the one route in the module that must be reachable without a
/// session: a signed link that needed a cookie would not be a link. The check
/// is that it does not stop at the auth extractor.
#[tokio::test]
async fn the_signed_download_is_reachable_without_a_credential() {
    let (status, _) = call(request(
        "GET",
        &format!("/api/v1/files/{ID}/download?token=nonsense"),
        None,
    ))
    .await;
    assert_ne!(
        status,
        StatusCode::UNAUTHORIZED,
        "the signed download must not require a credential; the token is the authorisation"
    );
    assert_eq!(
        status,
        StatusCode::GONE,
        "a token this instance did not issue must be refused as gone"
    );
}

/// **Every** way of failing produces the same answer.
///
/// A single informative branch is all it takes to turn this route into an
/// enumeration oracle: "410 expired" for a real id and "404" for a made-up one
/// tells an unauthenticated caller which file ids exist.
#[tokio::test]
async fn every_download_refusal_is_indistinguishable_from_every_other() {
    let cases = [
        format!("/api/v1/files/{ID}/download"),
        format!("/api/v1/files/{ID}/download?token="),
        format!("/api/v1/files/{ID}/download?token=notbase64!!"),
        format!("/api/v1/files/{ID}/download?token=bm90LWEtdG9rZW4"),
        "/api/v1/files/00000000-0000-0000-0000-000000000000/download?token=bm90LWEtdG9rZW4"
            .to_owned(),
    ];

    let mut answers = Vec::new();
    for path in &cases {
        let (status, body) = call(request("GET", path, None)).await;
        answers.push((status, body["code"].as_str().unwrap_or_default().to_owned()));
    }

    let first = answers.first().expect("at least one case").clone();
    for (status, code) in &answers {
        assert_eq!(
            (*status, code.clone()),
            first,
            "one refusal differs from the others, which makes this route an oracle for which \
             file ids exist"
        );
    }
    assert_eq!(first.0, StatusCode::GONE);
}

/// The upload route declares multipart, not JSON.
///
/// A client that sends a JSON body to a multipart endpoint should learn that
/// from the document rather than from a parse error.
#[tokio::test]
async fn the_upload_route_documents_a_multipart_body() {
    let response = app()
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
        .expect("the body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    let content = &document["paths"]["/files"]["post"]["requestBody"]["content"];
    assert!(
        content["multipart/form-data"].is_object(),
        "the upload must declare `multipart/form-data`; found {content}"
    );
}

/// The delete route documents its `409`.
///
/// Deleting a file something still references would break a send that is
/// already configured. The refusal is part of the contract, so it is part of
/// the document.
#[tokio::test]
async fn the_delete_route_documents_the_in_use_refusal() {
    let response = app()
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
        .expect("the body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    assert!(
        document["paths"]["/files/{id}"]["delete"]["responses"]["409"].is_object(),
        "a client that cannot tell `deleted` from `still in use` will retry the wrong fix"
    );
}

/// The upload path is built from server-minted components only.
///
/// A source check, and honest about being one: it reads the handler and asserts
/// that the storage directory is assembled from the configured root, a fixed
/// segment and two uuids. The property — a caller's filename never reaches the
/// filesystem — cannot be observed from outside without a database, and the way
/// it would be lost is somebody "improving" the layout to keep the original
/// name.
#[test]
fn the_storage_path_is_built_from_server_minted_components_only() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-api/src/v1/files.rs"),
    )
    .expect("the files module is readable");

    assert!(
        source.contains(".join(\"files\")")
            && source.contains(".join(workspace.as_uuid().to_string())")
            && source.contains("directory.join(id.as_uuid().to_string())"),
        "the storage path must be root/files/<workspace uuid>/<file uuid>; if the layout now \
         includes the uploaded filename, a caller controls part of a path this process opens"
    );
    assert!(
        !source.contains(".join(&filename)") && !source.contains(".join(filename)"),
        "an uploaded filename must never be a path component"
    );
}
