//! The crypto processor's callback is mounted, inert by default, and honest
//! about money.
//!
//! `tp_app::services::billing_crypto` was written finished, audited and tested,
//! and then left with **no route**, because mounting it needed decisions rather
//! than wiring. `tests/billing_crypto_inert.rs` proves the service refuses
//! before doing anything; this file proves the same about the door, plus the
//! four properties that only exist once there *is* a door:
//!
//! 1. **It is reachable.** A `404` here is indistinguishable from a typo in the
//!    operator's callback URL, and this repository's recurring defect is a
//!    finished subsystem nothing can call.
//! 2. **It is inert without a processor**, and the refusal names
//!    `TP_CRYPTO_BILLING_PROVIDER` — so an operator who wanted the feature is
//!    told how to get it instead of shown a broken endpoint.
//! 3. **The status codes are the retry contract.** A processor branches on the
//!    status: `503` means "send it again", `400` means "never send this again",
//!    and nothing may answer `200` unless the delivery was actually ingested.
//!    That mapping is the difference between a payment we eventually see and a
//!    payment we silently drop, so it is asserted directly rather than inferred
//!    from prose.
//! 4. **It is not behind tenancy or the JSON extractor.** Signature
//!    verification needs the unparsed bytes and the delivery names no
//!    workspace, so a route sitting behind either would be a route that can
//!    never verify anything.
//!
//! # What is *not* asserted here, and why
//!
//! A successful ingest. That needs a configured processor, which needs process
//! environment — global, and mutating it would make this suite order-dependent
//! (and `std::env::set_var` is `unsafe` in edition 2024). The live half is
//! `tests/billing_crypto_inert.rs` for the refusals and the service's own
//! coverage for the ingest. What this file can prove without a database or an
//! environment, it proves.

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
use http::{Request, StatusCode};
use tower::ServiceExt as _;
use tp_api::ApiError;
use tp_api::public::billing_crypto::{SIGNATURE_HEADER, WEBHOOK_PATH};
use tp_app::services::billing_crypto::CryptoBillingError;

/// The router the binary serves.
///
/// The context's pool is lazy and points at a port nothing listens on, so a
/// handler that reached for Postgres would stall or come back
/// `database_unavailable`. Any other answer is therefore itself proof that no
/// database access happened.
fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

/// Fail loudly when the developer's environment names a processor.
///
/// `CryptoBillingConfig::from_env` reads the real process environment. A test
/// that quietly passed against a configured instance would be asserting
/// nothing, and a silent skip is a false pass.
///
/// It used to say exactly that and then do the opposite: it printed a `SKIPPED`
/// notice and returned `false`, and all five callers answered that with a bare
/// `return` — which libtest scores as **pass**. The notice was invisible too,
/// because libtest captures the output of passing tests, so with the variable
/// set these five tests reported `ok` without asserting anything. That is the
/// same false-pass shape the harness migration removed everywhere else (see the
/// module header of `tests/common/mod.rs`); this file was the straggler.
///
/// A panic is the honest answer for the same reason `require_database_url`
/// panics: once a test has been *selected* to run, an environment it cannot
/// make its assertions in is an error, not a shrug. CI does not set this
/// variable, so nothing in a normal run reaches the panic.
///
/// # Panics
///
/// When `TP_CRYPTO_BILLING_PROVIDER` is set.
fn require_unconfigured() {
    assert!(
        std::env::var_os("TP_CRYPTO_BILLING_PROVIDER").is_none(),
        "TP_CRYPTO_BILLING_PROVIDER is set in this environment, so the inert-by-default \
         assertions in this file cannot be made.\n\
         \n\
         These tests pin what an instance does when no crypto processor is\n\
         configured, which is something a configured instance cannot demonstrate.\n\
         Unset the variable and run again."
    );
}

fn delivery(signature: Option<&str>, body: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(WEBHOOK_PATH)
        .header("content-type", "application/json");
    if let Some(signature) = signature {
        request = request.header(SIGNATURE_HEADER, signature);
    }
    request
        .body(Body::from(body.to_owned()))
        .expect("a valid request")
}

async fn problem(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

// ─────────────────────────────────────────────────────────────────────────────
// The door exists
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_webhook_route_is_mounted() {
    let response = app()
        .oneshot(delivery(Some("sha256=00"), "{}"))
        .await
        .expect("the router is infallible");
    assert_ne!(
        response.status(),
        StatusCode::NOT_FOUND,
        "{WEBHOOK_PATH} is not routed, so the crypto invoicing service is unreachable and a \
         processor's callbacks fall on the floor"
    );
}

#[tokio::test]
async fn the_webhook_is_a_post_and_only_a_post() {
    for method in ["GET", "PUT", "PATCH", "DELETE"] {
        let response = app()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(WEBHOOK_PATH)
                    .body(Body::empty())
                    .expect("a valid request"),
            )
            .await
            .expect("the router is infallible");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {WEBHOOK_PATH} should not be routed"
        );
    }
}

#[tokio::test]
async fn the_webhook_is_not_under_the_versioned_api() {
    // It cannot be. `/api/v1` carries the tenancy extractor, and a delivery
    // names no workspace, so a copy of this route mounted there would be one
    // that can never authenticate a processor.
    //
    // The assertion is on the *handler*, not on a bare status: `/api/v1` also
    // has `/webhooks/{id}` for the outbound-webhook resource, so this path
    // matches that pattern and comes back `405` rather than `404`. What must
    // be true is that the crypto handler did not run — its inert refusal is
    // `501 provider_not_configured`, and its success is `200`.
    require_unconfigured();
    let response = app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1{WEBHOOK_PATH}"))
                .body(Body::from("{}"))
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible");
    let status = response.status();
    assert_ne!(status, StatusCode::OK);
    assert_ne!(
        status,
        StatusCode::NOT_IMPLEMENTED,
        "the crypto webhook handler answered under /api/v1, where it can never see a raw body \
         free of the tenancy extractor"
    );
    assert_ne!(problem(response).await["code"], "provider_not_configured");
}

#[tokio::test]
async fn the_webhook_needs_no_credential_to_be_answered_on_its_merits() {
    // No `Authorization`, no cookie, no `X-Workspace-Id` — and the answer is
    // not `401`. The signature is the credential, and it is checked by the
    // service rather than by an auth layer that has no shared secret.
    require_unconfigured();
    let response = app()
        .oneshot(delivery(Some("sha256=00"), "{}"))
        .await
        .expect("the router is infallible");
    assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

// ─────────────────────────────────────────────────────────────────────────────
// Inert without a processor, and the refusal names the setting
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unconfigured_instance_refuses_and_names_the_variable() {
    require_unconfigured();
    let response = app()
        .oneshot(delivery(
            Some("sha256=00"),
            r#"{"deliveryId":"d1","storeId":"s1","type":"InvoiceSettled"}"#,
        ))
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);

    let parsed = problem(response).await;
    assert_eq!(parsed["code"], "provider_not_configured");
    assert!(
        parsed["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("TP_CRYPTO_BILLING_PROVIDER")),
        "the refusal must name the setting, or an operator cannot act on it: {parsed}"
    );
}

#[tokio::test]
async fn the_refusal_comes_before_the_signature_header_is_even_read() {
    // No signature header at all, and the answer is still the readiness
    // refusal rather than a signature complaint. That ordering is what keeps a
    // scanner from costing this instance an HMAC.
    require_unconfigured();
    let response = app()
        .oneshot(delivery(None, "{}"))
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(problem(response).await["code"], "provider_not_configured");
}

#[tokio::test]
async fn an_unconfigured_instance_never_answers_200() {
    // The one answer that would be a lie: `200` tells a processor the delivery
    // was ingested, and it will not send it again.
    require_unconfigured();
    for body in ["{}", r#"{"deliveryId":"d1"}"#, "not json at all"] {
        let response = app()
            .oneshot(delivery(Some("sha256=00"), body))
            .await
            .expect("the router is infallible");
        assert_ne!(
            response.status(),
            StatusCode::OK,
            "an inert instance acknowledged a delivery it did not ingest"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The status codes are the retry contract
// ─────────────────────────────────────────────────────────────────────────────

/// `503` on transport, so the processor redelivers.
///
/// This is the property the whole design leans on: the work is done inside the
/// request rather than handed to a queue, so the processor's own redelivery
/// schedule is the *only* retry mechanism there is. A transport failure that
/// answered anything in the 2xx or 4xx range would be a payment we never hear
/// about again.
#[test]
fn an_unreachable_processor_is_503_and_asks_to_be_retried() {
    let error = ApiError::from(CryptoBillingError::Transport(
        "connection refused".to_owned(),
    ));
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.code().as_str(), "service_unavailable");
}

/// `400` on a bad signature, so the processor stops.
///
/// Not `401`, which invites a retry, and not `422`, which is the shape of a
/// form validation failure and carries an `errors[]` this has nothing to put
/// in. The digest will never start matching, so the only useful thing to say
/// is "do not send this again".
#[test]
fn a_bad_signature_is_400_and_final() {
    let error = ApiError::from(CryptoBillingError::SignatureInvalid(
        "the digest did not match",
    ));
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error.code().as_str(), "signature_invalid");
}

#[test]
fn an_unusable_payload_and_a_wrong_store_are_also_400() {
    for error in [
        CryptoBillingError::PayloadInvalid("no `deliveryId`"),
        CryptoBillingError::WrongStore,
    ] {
        let mapped = ApiError::from(error);
        assert_eq!(mapped.status(), StatusCode::BAD_REQUEST);
        assert_eq!(mapped.code().as_str(), "webhook_payload_invalid");
    }
}

#[test]
fn an_absent_processor_is_501_and_a_missing_setting_names_itself() {
    let off = ApiError::from(CryptoBillingError::Off);
    assert_eq!(off.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(off.code().as_str(), "provider_not_configured");

    let incomplete = ApiError::from(CryptoBillingError::Incomplete {
        setting: "TP_CRYPTO_BILLING_WEBHOOK_SECRET",
    });
    assert_eq!(incomplete.status(), StatusCode::NOT_IMPLEMENTED);
}

/// A database failure must be retryable, not swallowed.
///
/// The delivery row is the exactly-once boundary; if we could not write it, we
/// have not ingested anything, and the processor has to come back.
#[test]
fn a_database_failure_asks_the_processor_to_come_back() {
    let error = ApiError::from(CryptoBillingError::Db(tp_db::DbError::Unreachable {
        detail: "no route to host".to_owned(),
    }));
    assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// **No mapping produces a 2xx.** A refusal that answered `200` would tell the
/// processor the payment was recorded when it was not.
#[test]
fn no_refusal_can_be_mistaken_for_an_acknowledgement() {
    let every: Vec<CryptoBillingError> = vec![
        CryptoBillingError::Off,
        CryptoBillingError::Incomplete {
            setting: "TP_CRYPTO_BILLING_URL",
        },
        CryptoBillingError::SignatureInvalid("the digest is not hex"),
        CryptoBillingError::PayloadInvalid("the body is not JSON"),
        CryptoBillingError::WrongStore,
        CryptoBillingError::Processor {
            status: 402,
            message: "declined".to_owned(),
        },
        CryptoBillingError::Transport("timed out".to_owned()),
        CryptoBillingError::NotFound,
        CryptoBillingError::Db(tp_db::DbError::PoolTimeout {
            waited: std::time::Duration::from_secs(30),
        }),
    ];
    for error in every {
        let rendered = format!("{error}");
        let status = ApiError::from(error).status();
        assert!(
            status.is_client_error() || status.is_server_error(),
            "`{rendered}` maps to {status}, which a processor reads as \"we have your payment\""
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The body is bounded
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_oversized_body_is_refused_rather_than_buffered() {
    // The route's own ceiling is 256 KiB — tighter than the global 1 MiB — so
    // an unauthenticated caller who does not hold the signing secret cannot
    // make this instance buffer megabytes before the HMAC refuses them.
    let oversized = "x".repeat(tp_app::services::billing_crypto::MAX_WEBHOOK_BODY_BYTES + 1);
    let response = app()
        .oneshot(delivery(Some("sha256=00"), &oversized))
        .await
        .expect("the router is infallible");
    assert!(
        response.status() == StatusCode::PAYLOAD_TOO_LARGE
            || response.status() == StatusCode::NOT_IMPLEMENTED,
        "a body over the ceiling was neither refused for size nor refused as inert: {}",
        response.status()
    );
    assert_ne!(response.status(), StatusCode::OK);
}
