//! The crypto processor's callback: `POST /webhooks/crypto`.
//!
//! The door onto [`tp_app::services::billing_crypto`], which was written
//! finished and left deliberately unreachable because mounting it is a design
//! decision rather than a wiring job. This module is that decision, written
//! down.
//!
//! # Why it is here and not under `/api/v1`
//!
//! Three properties, none of which survive the `/api/v1` middleware profile:
//!
//! 1. **The raw body.** The signature is an HMAC over the bytes that arrived.
//!    Re-serialising the JSON changes key order and whitespace and the digest
//!    with it, so this handler takes [`Bytes`] and parses **nothing** until the
//!    signature has verified. The `Json` extractor would have already destroyed
//!    the evidence.
//! 2. **No tenancy.** A delivery arrives before any workspace is known. It
//!    carries no `X-Workspace-Id`, no session and no API key, so
//!    [`Scoped`][crate::middleware::tenancy::Scoped] cannot run — and must not:
//!    the workspace is resolved *from our own invoice row*, never from the
//!    attacker-supplied body.
//! 3. **No credential.** The signature is the credential. This is the same
//!    shape `unsubscribe.rs` and `webhook_in.rs` already use: unauthenticated,
//!    IP rate-limited, hostile input assumed.
//!
//! # No bundled processor, and the refusal names the setting
//!
//! This repository ships no payment processor. With
//! `TP_CRYPTO_BILLING_PROVIDER` unset — the default, and the only state a plain
//! self-host is ever in — the route is mounted but **inert**: it refuses with
//! `501 provider_not_configured` whose `detail` names the variable, before it
//! parses anything, before it verifies anything and before it touches the
//! database. A processor that was named but is missing a setting refuses the
//! same way, naming *that* setting, because half-configured is worse than off
//! and a broken button is worse than an absent one.
//!
//! The route exists in both states rather than being conditionally mounted. A
//! `404` here would be indistinguishable from a typo in the operator's callback
//! URL; a `501` naming the variable is a diagnosis.
//!
//! # The order, and none of it is negotiable
//!
//! 1. **Readiness.** Refuse an unconfigured instance first, so a scanner costs
//!    no HMAC and no query.
//! 2. **Size.** [`MAX_WEBHOOK_BODY_BYTES`] (256 KiB), enforced twice: a
//!    [`RequestBodyLimitLayer`] on the route so the bytes are never buffered,
//!    and a length check in the handler so the ceiling holds even if the layer
//!    is ever reordered away. The route's limit is *tighter* than the global
//!    1 MiB in [`crate::router`], and the tighter of two nested limits wins.
//! 3. **Signature, before any database access.** Delegated to
//!    [`CryptoBillingService::ingest_webhook`], which verifies before it reads
//!    or writes anything. A forged body costs one HMAC and no query, so this
//!    endpoint cannot be pointed at Postgres as an amplifier.
//! 4. **Ingest.** One call, and only that call.
//!
//! # Idempotence: the route cannot bypass the dedupe
//!
//! A processor *will* redeliver — that is how it recovers from our downtime.
//! The exactly-once boundary is the `insert … on conflict do nothing` on the
//! delivery id inside [`CryptoBillingService::ingest_webhook`], with a
//! compare-and-swap claim behind it. This handler calls **only**
//! `ingest_webhook`; it never calls `process_delivery`, which is the one entry
//! point that would apply a delivery without first passing through that insert.
//! There is no query parameter, header or body field this route reads that can
//! change that, and both [`Delivery::Accepted`] and [`Delivery::Duplicate`]
//! answer with the identical `200` — telling a processor anything else about a
//! duplicate earns more duplicates.
//!
//! # 503 means "send it again". 200 never lies about money.
//!
//! The processor's redelivery schedule is the only retry mechanism in this
//! design, so a delivery we could not finish must answer `503` and come back.
//! [`CryptoBillingError::Transport`] and any database failure map to `503` with
//! a `Retry-After`; a bad signature or an unusable body map to `400`, because
//! those will never succeed and a retry is pure load. The mapping lives in one
//! place, [`crate::v1::billing`], and is documented there as a table.
//!
//! Nothing in this file can produce a payment state. Settlement is derived by
//! the service from amounts the processor reported, and an unreachable
//! processor leaves an invoice `pending` — "not confirmed" — never `paid`.
//!
//! # A live caveat: migration `0191` must be applied
//!
//! `0191_invoice_snapshot_system_read.sql` gives `invoice_snapshot` a
//! system-scope `SELECT` arm. Without it the service's workspace resolution —
//! which reads *our* invoice row under [`WorkspaceScope::system`] rather than
//! trusting the body — returns nothing for **every** delivery, so every
//! delivery is recorded, acknowledged `200`, and settles nothing.
//!
//! **At the time this route was mounted, 0191 was present in `migrations/` and
//! unapplied.** This module cannot detect that: the policy is invisible to a
//! `select` that simply returns zero rows, and the service reports the same
//! `Ok` either way. So it is stated rather than depended on silently. An
//! operator enabling crypto invoicing must apply migrations first;
//! `tests/billing_crypto_schema.rs` gates the migration's presence in the tree,
//! and nothing here can gate its application.
//!
//! [`Bytes`]: axum::body::Bytes
//! [`WorkspaceScope::system`]: tp_db::WorkspaceScope::system

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use tower_http::limit::RequestBodyLimitLayer;
use tp_app::services::billing_crypto::{
    CryptoBillingError, CryptoBillingService, Delivery, MAX_WEBHOOK_BODY_BYTES, Readiness,
};

use crate::AppState;
use crate::error::{ApiError, ErrorCode};

/// The path the operator configures as their processor's callback URL.
///
/// `crypto`, not `btcpay`: the operator's choice of processor is a setting, and
/// baking one vendor's name into a URL would make swapping it a URL change in
/// somebody else's admin panel.
pub const WEBHOOK_PATH: &str = "/webhooks/crypto";

/// The header `BTCPay Server` signs with. Lowercase, because `http`
/// normalises header names and a mixed-case lookup silently misses.
pub const SIGNATURE_HEADER: &str = "btcpay-sig";

/// Routes for this public surface.
///
/// The body limit is attached here rather than in [`crate::public::routes`] so
/// that it travels with the route: a ceiling declared next to the handler it
/// protects cannot be lost by an edit to a composition file.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(WEBHOOK_PATH, post(crypto_webhook))
        .layer(RequestBodyLimitLayer::new(MAX_WEBHOOK_BODY_BYTES))
}

/// `POST /webhooks/crypto`.
///
/// `200` for a first delivery and for a repeat. Every refusal is a problem
/// document whose status tells the processor whether to try again — see the
/// module header.
async fn crypto_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let service = CryptoBillingService::new(state.ctx.clone());

    // Step 1. Before the signature, before the parse, before the database. The
    // refusal names the variable an operator has to set, so an instance that
    // was never meant to have this feature and one that was misconfigured are
    // told apart by reading the response.
    match service.readiness() {
        Readiness::Off => return Err(CryptoBillingError::Off.into()),
        Readiness::Incomplete { setting } => {
            return Err(CryptoBillingError::Incomplete { setting }.into());
        }
        Readiness::Configured => {}
    }

    // Step 2. The layer on `routes` should already have refused anything this
    // large; this is the check that still holds if the layer is ever moved.
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::new(ErrorCode::PayloadTooLarge));
    }

    // An absent header and a wrong one are deliberately the same refusal: to
    // anyone who is not the processor they are the same fact.
    let signature = headers
        .get(SIGNATURE_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::SignatureInvalid,
                "the BTCPay-Sig header is missing or is not valid ASCII",
            )
        })?;

    // Steps 3 and 4, both inside the service: it verifies the signature before
    // any database access, checks the store id, and makes the delivery-id
    // insert the exactly-once boundary. This is the only call this route makes.
    match service.ingest_webhook(&body, signature).await? {
        Delivery::Accepted | Delivery::Duplicate => Ok(StatusCode::OK),
    }
}
