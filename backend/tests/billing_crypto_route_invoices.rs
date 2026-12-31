//! The invoice list decision, held in place.
//!
//! `invoice_snapshot` carries invoices from both rails. `GET /billing/invoices`
//! is gated on `BillingService::enabled()` — the **Stripe** flag — so serving
//! crypto invoices from it would change when that endpoint answers `501`. That
//! is a contract existing clients branch on, and no client asked for it to
//! move.
//!
//! **The decision: `/billing/invoices` is left exactly as it was, and
//! `GET /billing/history` is added as the provider-agnostic reader.** What
//! changes for a client that exists today is nothing.
//!
//! A decision is only worth writing down if something holds it. This file is
//! that something, and it asserts both halves:
//!
//! 1. **The new endpoint exists**, is a read, is documented, and carries
//!    `provider` plus the crypto facts — otherwise the crypto service is once
//!    again finished and unreachable, which is this repository's recurring
//!    defect.
//! 2. **The old endpoint did not move.** Same path, same query parameter, same
//!    `501`, and — the part a widening would have broken quietly —
//!    `InvoiceView` still has exactly the members it shipped with. A `provider`
//!    field appearing there would mean somebody widened the Stripe response
//!    after all.
//!
//! # The gate on `/billing/history` is neither billing flag
//!
//! Not `TP_BILLING_ENABLED`, not `TP_CRYPTO_BILLING_PROVIDER`. Gating it on
//! crypto readiness would let an operator hide already-issued — possibly
//! already-paid — invoices by switching a processor off, so
//! `billing_crypto::list_invoices` is deliberately ungated and the endpoint
//! must not put a gate back. The absence of a `501` response in its published
//! document is what pins that.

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

/// The provider-agnostic reader, as OpenAPI names it — no `/api/v1` prefix.
const HISTORY: &str = "/billing/history";
/// The Stripe-gated reader that must not move.
const INVOICES: &str = "/billing/invoices";

async fn openapi() -> serde_json::Value {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

fn properties(document: &serde_json::Value, schema_name: &str) -> Vec<String> {
    document["components"]["schemas"][schema_name]["properties"]
        .as_object()
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// The new endpoint exists
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_provider_agnostic_list_is_registered_and_published() {
    let document = openapi().await;
    let operation = &document["paths"][HISTORY]["get"];
    assert!(
        operation.is_object(),
        "{HISTORY} is not in the published document, so nothing can list a crypto invoice"
    );
    assert_eq!(operation["tags"][0].as_str(), Some("billing"));
}

#[tokio::test]
async fn the_provider_agnostic_list_is_a_read() {
    let document = openapi().await;
    for verb in ["post", "put", "patch", "delete"] {
        assert!(
            document["paths"][HISTORY][verb].is_null(),
            "{HISTORY} exposes {verb}: billing history is read-only"
        );
    }
}

#[tokio::test]
async fn the_provider_agnostic_list_is_gated_on_neither_billing_flag() {
    // A `501` in the published responses would mean somebody gated it. Gating
    // it on crypto readiness in particular would let an operator hide invoices
    // that were already issued by turning a processor off.
    let document = openapi().await;
    let responses = &document["paths"][HISTORY]["get"]["responses"];
    assert!(
        responses["200"].is_object(),
        "it must answer on any instance"
    );
    assert!(
        responses["501"].is_null(),
        "{HISTORY} publishes a 501, so it is gated on a billing flag it must not be gated on"
    );
}

#[tokio::test]
async fn a_history_row_says_which_processor_issued_it() {
    let document = openapi().await;
    let members = properties(&document, "BillingHistoryView");
    assert!(
        members.iter().any(|name| name == "provider"),
        "a unified invoice list without `provider` cannot tell a Bitcoin invoice from a card \
         one; got {members:?}"
    );
    for required in ["id", "status", "total_cents", "currency", "crypto"] {
        assert!(
            members.iter().any(|name| name == required),
            "BillingHistoryView is missing `{required}`; got {members:?}"
        );
    }
}

#[tokio::test]
async fn the_crypto_block_never_lets_a_client_invent_a_payment() {
    let document = openapi().await;
    let members = properties(&document, "CryptoInvoiceView");

    // `paid` is derived from the stored settlement word alone. Without it a
    // client has to compare `amount_received` against `amount_due` itself, and
    // that comparison silently disagrees with the underpayment tolerance and
    // the confirmation threshold — which is how "pending" becomes "paid".
    assert!(
        members.iter().any(|name| name == "paid"),
        "no `paid`, so every client re-derives settlement and some of them get it wrong: \
         {members:?}"
    );
    for required in [
        "settlement",
        "confirmations",
        "required_confirmations",
        "amount_due",
        "amount_received",
        "shortfall",
        "surplus",
        "rate",
        "rate_quoted_at",
    ] {
        assert!(
            members.iter().any(|name| name == required),
            "CryptoInvoiceView is missing `{required}`; got {members:?}"
        );
    }
}

/// Every crypto amount is a string, never a JSON number.
///
/// A JSON number is an `f64` in most clients, and an `f64` is where a satoshi
/// goes missing. The fiat side stays an integer count of minor units, which is
/// the same rule said differently.
#[tokio::test]
async fn no_crypto_amount_is_published_as_a_float() {
    let document = openapi().await;
    let schema = &document["components"]["schemas"]["CryptoInvoiceView"]["properties"];
    for field in [
        "amount_due",
        "amount_received",
        "rate",
        "shortfall",
        "surplus",
    ] {
        let rendered = serde_json::to_string(&schema[field]).expect("serialisable");
        assert!(
            rendered.contains("string"),
            "`{field}` is not a string in the published schema, so a client will parse a \
             currency as a float: {rendered}"
        );
        assert!(
            !rendered.contains("number"),
            "`{field}` is published as a JSON number: {rendered}"
        );
    }
}

#[tokio::test]
async fn the_provider_agnostic_list_still_requires_a_credential() {
    // Tenancy and `billing_read` are enforced by the handler; an anonymous
    // caller must not reach the table. The pool points at a dead port, so a
    // `401` is also proof no query was attempted.
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1{HISTORY}"))
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ─────────────────────────────────────────────────────────────────────────────
// The old endpoint did not move
// ─────────────────────────────────────────────────────────────────────────────

/// The exact members `InvoiceView` shipped with.
///
/// Hard-coded rather than derived, because the whole point is that this list is
/// frozen. Adding `provider` here — or anything else — is the widening this
/// decision rejected, and it should require editing this constant and reading
/// this comment.
const FROZEN_INVOICE_VIEW: &[&str] = &[
    "object",
    "id",
    "number",
    "status",
    "currency",
    "total_cents",
    "tax_cents",
    "amount_paid_cents",
    "period_start",
    "period_end",
    "finalized_at",
    "hosted_invoice_url",
    "invoice_pdf_url",
];

#[tokio::test]
async fn the_stripe_invoice_response_is_unchanged() {
    let document = openapi().await;
    let mut members = properties(&document, "InvoiceView");
    members.sort();
    let mut expected: Vec<String> = FROZEN_INVOICE_VIEW
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    expected.sort();
    assert_eq!(
        members, expected,
        "`InvoiceView` changed. Widening it is a contract change for every existing \
         `/billing/invoices` client; `/billing/history` is where a new field belongs"
    );
}

#[tokio::test]
async fn the_stripe_invoice_list_still_answers_501_when_billing_is_off() {
    // The status code existing clients branch on. If this ever stops being
    // published, an instance that switched crypto invoicing on has started
    // answering `200` where it answered `501` yesterday.
    let document = openapi().await;
    let responses = &document["paths"][INVOICES]["get"]["responses"];
    assert!(
        responses["501"].is_object(),
        "{INVOICES} no longer documents its 501, so its gate has moved"
    );
    assert!(responses["200"].is_object());
}

#[tokio::test]
async fn the_stripe_invoice_list_keeps_its_path_and_its_parameter() {
    let document = openapi().await;
    let operation = &document["paths"][INVOICES]["get"];
    assert!(operation.is_object(), "{INVOICES} disappeared");
    let names: Vec<String> = operation["parameters"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|p| p["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        names.iter().any(|name| name == "limit"),
        "{INVOICES} lost its `limit` parameter; got {names:?}"
    );
}

#[tokio::test]
async fn both_lists_return_a_list_envelope() {
    // Same envelope, so a client moving from one to the other changes the URL
    // and the row type, not the shape of the page it is rendering.
    let document = openapi().await;
    for (path, schema) in [
        (INVOICES, "InvoiceListResponse"),
        (HISTORY, "BillingHistoryResponse"),
    ] {
        let body = &document["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"];
        assert!(body.is_object(), "{path} publishes no 200 body");
        let members = properties(&document, schema);
        assert!(
            members.iter().any(|name| name == "data") && members.iter().any(|n| n == "object"),
            "{schema} is not a list envelope; got {members:?}"
        );
    }
}
