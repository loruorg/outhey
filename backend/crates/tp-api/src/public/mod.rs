//! Public endpoints: tracking, unsubscribe, inbound webhooks, ACME.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2).
//!
//! These are deliberately separate from `/api/v1`, with their own middleware
//! profile. They are reached by recipients' mail clients and by scanners, so
//! they:
//!
//! - require no credential and set no cookie;
//! - are rate-limited by IP, never by workspace;
//! - carry their **own** response headers rather than the application set —
//!   see below;
//! - take a stricter body limit;
//! - and must tolerate hostile input, because every URL in every message we
//!   send is one of these.
//!
//! Two rules bind every module here (design-api.md §6.1):
//!
//! 1. **Verify the MAC before any database access.** A bad token costs one HMAC
//!    and returns the same response as a good-but-unknown one — no enumeration
//!    oracle, and no database load under scanner traffic.
//! 2. **Never encode an address or a URL in a token.** Addresses leak through
//!    referrers, proxies and screenshots; an encoded URL makes the click
//!    redirector an open redirect.
//!
//! # Response headers
//!
//! These routes do **not** take the application header set. That set carries
//! `X-Api-Version: v1` — advertising the API behind a host that recipients'
//! mail clients and scanners reach, which design-api.md §6 forbids — and
//! `Cross-Origin-Resource-Policy: same-origin`, which tells a browser to refuse
//! the open pixel to the webmail that embedded it. Instead:
//!
//! - [`crate::router`] applies
//!   [`crate::middleware::security_headers::public_floor`] over this whole
//!   subtree with `if_not_present`, so a route that declares nothing is still
//!   sealed, uncacheable and `no-referrer`;
//! - a route that needs more declares it *in its own module*, next to the
//!   handler, with `overriding` — [`track::routes`] for the pixel,
//!   [`unsubscribe::routes`] and [`share::routes`] for the two hosted pages.
//!
//! A single shared set for all of them would be wrong in both directions: the
//! pixel needs `Cross-Origin-Resource-Policy: cross-origin` where the pages
//! need `same-origin`, and the sealed `default-src 'none'` that suits an image
//! and a `302` renders both pages unstyled. The wire-level assertions are in
//! `tests/public_header_profiles.rs`.

use axum::{Extension, Router};
use tp_db::counters::RateClass;

use crate::AppState;
use crate::middleware::rate_limit::Class;

pub mod acme;
pub mod billing_crypto;
pub mod download;
pub mod share;
pub mod track;
pub mod unsubscribe;
pub mod webhook_in;

/// Compose the public routes.
///
/// Mounted at the root by [`crate::router`], because these paths are fixed
/// prefixes recipients' mail clients follow: `/o/` `/c/` `/u/` `/s/` `/d/`
/// `/p/` `/r/` and `/.well-known/` (SPEC.md §7.22).
/// Each group also declares its rate-limit class here, because the classes in
/// design-api.md §3.1 are not interchangeable and the method-derived fallback
/// in [`crate::middleware::rate_limit::class_of`] would call all of them
/// `read`. `tracking` is deliberately the loosest — corporate proxies and
/// scanners share addresses and a dropped open is a lost data point, not a
/// failed request — while `public` is the tightest, because those are the
/// endpoints an anonymous caller can reach that do real work. The layer itself
/// is attached by [`crate::router`], which is where the state lives.
pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(track::routes().layer(Extension(Class(RateClass::Tracking))))
        .merge(unsubscribe::routes().layer(Extension(Class(RateClass::Public))))
        .merge(share::routes().layer(Extension(Class(RateClass::Public))))
        .merge(download::routes().layer(Extension(Class(RateClass::Public))))
        // Signature-verified before any work is done, so this limit is a
        // floodgate rather than an authorization check — and it fails open,
        // because a provider callback we refuse is an event we cannot ask for
        // a second time.
        .merge(webhook_in::routes().layer(Extension(Class(RateClass::WebhookIngest))))
        // The crypto processor's callback. Same class and the same reasoning:
        // signature-verified before any work, and a delivery we refuse is a
        // payment we only hear about again if the processor chooses to retry.
        // The route carries its own, tighter body limit — see the module.
        .merge(billing_crypto::routes().layer(Extension(Class(RateClass::WebhookIngest))))
        // ACME is reached by the CA during issuance. Refusing it is a failed
        // certificate renewal, so it takes the same loose public ceiling.
        .merge(acme::routes().layer(Extension(Class(RateClass::Public))))
}
