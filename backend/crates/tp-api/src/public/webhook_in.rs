//! What payment services report: `POST /webhooks/stripe` and `POST /webhooks/turmite`.
//!
//! # The four rules this endpoint obeys, in order
//!
//! 1. **Refuse before working.** With `TP_BILLING_ENABLED=false` the handler
//!    answers `501 billing_disabled` before it reads the body, verifies
//!    anything, or touches the database. A self-hosted instance has no Stripe
//!    account, so a POST here is either a scanner or a misconfiguration and
//!    neither deserves a query.
//! 2. **Verify the signature before any database access.** A forged body costs
//!    one HMAC and returns `400`. That is what keeps this path from being a
//!    database-load amplifier under scanner traffic — the same rule the tracking
//!    endpoints follow, for the same reason.
//! 3. **Deduplicate on Stripe's event id.** `insert … on conflict do nothing`.
//!    Stripe retries by design and *will* deliver the same `evt_…` more than
//!    once; the primary key is the exactly-once boundary and a repeat is
//!    answered `200` with nothing done.
//! 4. **Answer before doing the work.** The row is written, a job is enqueued in
//!    the same transaction, and the response goes out. A webhook endpoint that
//!    does its work inline is a webhook endpoint that times out under load and
//!    earns itself a retry storm.
//!
//! # Why the raw body, and not a parsed one
//!
//! The signature covers `"{timestamp}.{raw bytes}"`. Re-serialising the JSON
//! changes key order and whitespace, and the digest with it. So the handler
//! takes `Bytes` and parses only *after* the signature has verified — which also
//! means a malformed body from an unsigned source is never parsed at all.

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};

/// The header Stripe signs with. Lowercase, because `http` normalises names.
pub const SIGNATURE_HEADER: &str = "stripe-signature";

/// The largest webhook body accepted, in bytes.
///
/// Stripe events are small — a subscription with a long metadata map is a few
/// kilobytes — and a cap here means someone who has *not* got the signing secret
/// cannot make us buffer megabytes before the HMAC refuses them.
pub const MAX_BODY_BYTES: usize = 512 * 1024;

/// Routes for this public surface.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/webhooks/stripe", post(stripe_webhook))
        .route("/webhooks/turmite", post(turmite_webhook))
}

/// `POST /webhooks/turmite`.
///
/// The body is a hint and nothing in it is trusted but the number of a payment. The state of that
/// payment comes from the server itself, so this needs no signature, and a repeat changes nothing.
/// An error makes the server send the hint again.
async fn turmite_webhook(
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    let service = tp_app::services::billing::BillingService::new(state.ctx.clone());
    if !service.takes_crypto() {
        return Err(ApiError::with_detail(
            ErrorCode::BillingDisabled,
            "this instance takes no crypto payments",
        ));
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(ApiError::new(ErrorCode::PayloadTooLarge));
    }
    let payment = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|event| match event.get("payment_id")? {
            serde_json::Value::Number(id) => id.as_u64(),
            serde_json::Value::String(id) => id.parse().ok(),
            _ => None,
        })
        .ok_or_else(|| ApiError::new(ErrorCode::WebhookPayloadInvalid))?;
    service.settle_payment(payment).await?;
    Ok(StatusCode::OK)
}

/// `POST /webhooks/stripe`.
///
/// Returns `200` for both a first delivery and a repeat: telling Stripe anything
/// else about a duplicate would earn more duplicates.
async fn stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    // Rule 1. Before the body is looked at, before the header is read.
    if !tp_app::services::billing::BillingService::new(state.ctx.clone()).enabled() {
        return Err(ApiError::with_detail(
            ErrorCode::BillingDisabled,
            "TP_BILLING_ENABLED is false on this instance; no Stripe webhook is accepted",
        ));
    }

    if body.len() > MAX_BODY_BYTES {
        return Err(ApiError::new(ErrorCode::PayloadTooLarge));
    }

    let signature = headers
        .get(SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            // Deliberately the same shape of refusal as a bad signature: an
            // absent header and a wrong one are the same fact to a caller who is
            // not Stripe.
            ApiError::with_detail(
                ErrorCode::SignatureInvalid,
                "the Stripe-Signature header is missing",
            )
        })?;

    tp_app::services::billing::BillingService::new(state.ctx.clone())
        .ingest_webhook(&body, signature)
        .await?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::Request;
    use tower::ServiceExt as _;

    fn app() -> Router {
        crate::router(crate::test_support::ctx(), None)
    }

    fn post_stripe(signature: Option<&str>, body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/webhooks/stripe")
            .header("content-type", "application/json");
        if let Some(signature) = signature {
            request = request.header(SIGNATURE_HEADER, signature);
        }
        request
            .body(Body::from(body.to_owned()))
            .unwrap_or_else(|_| Request::new(Body::empty()))
    }

    #[tokio::test]
    async fn a_disabled_instance_refuses_before_reading_the_body() {
        // `test_support::ctx()` has billing off, which is the default and the
        // only state a self-host is ever in. The pool in that context points at
        // a port nothing listens on, so a handler that reached the database
        // would stall or 503 — a 501 here is proof it did neither.
        let response = app()
            .oneshot(post_stripe(Some("t=1,v1=deadbeef"), r#"{"id":"evt_1"}"#))
            .await
            .expect("the router is infallible");
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn a_disabled_instance_refuses_an_unsigned_body_the_same_way() {
        let response = app()
            .oneshot(post_stripe(None, r#"{"id":"evt_1"}"#))
            .await
            .expect("the router is infallible");
        assert_eq!(
            response.status(),
            StatusCode::NOT_IMPLEMENTED,
            "the billing check comes first, so a missing header is never even reached"
        );
    }

    #[tokio::test]
    async fn the_route_exists_so_a_misdirected_delivery_is_not_a_404() {
        // A 404 would tell an operator their webhook URL is wrong when it is
        // their configuration that is off. 501 names the flag instead.
        let response = app()
            .oneshot(post_stripe(Some("t=1,v1=x"), "{}"))
            .await
            .expect("the router is infallible");
        assert_ne!(response.status(), StatusCode::NOT_FOUND);
    }
}
