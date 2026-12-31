//! Stripe webhook ingest: signature, replay window, and exactly-once handling.
//!
//! Stripe delivers duplicates **by design** and signs every delivery. Three
//! properties have to hold, and each one fails in a different, quiet way if it
//! does not:
//!
//! 1. **Signature.** An unsigned or forged body must be refused before any
//!    database access, or this endpoint is a load amplifier that anyone on the
//!    internet can point at Postgres.
//! 2. **Replay window.** A captured body replayed later must be refused on the
//!    timestamp alone, so an attacker cannot make us absorb their volume even
//!    with a valid old signature.
//! 3. **Idempotence.** Processing keys on the `evt_…` primary key, so a
//!    duplicate is acknowledged and does nothing. Without it a redelivered
//!    `invoice.paid` clears dunning twice, and a redelivered
//!    `customer.subscription.updated` re-grants a period's credits.
//!
//! The signature and window are checkable without a database; the third has a
//! textual half here and a live half in `billing_metering.rs`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[cfg(feature = "billing")]
use chrono::{DateTime, Utc};
#[cfg(feature = "billing")]
use secrecy::SecretString;
#[cfg(feature = "billing")]
use tp_app::AppConfig;
use tp_app::services::billing::BillingService;
#[cfg(feature = "billing")]
use tp_app::services::billing::{SIGNATURE_TOLERANCE_SECONDS, stripe_clients_constructed};

#[cfg(feature = "billing")]
const SECRET: &str = "whsec_test_do_not_use_this_anywhere_real";
#[cfg(feature = "billing")]
const NOW: i64 = 1_770_000_000;

#[cfg(feature = "billing")]
fn at(unix: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(unix, 0).expect("a valid instant")
}

/// A configuration with billing switched on and a webhook secret set.
#[cfg(feature = "billing")]
fn billing_config() -> AppConfig {
    let mut config = tp_api::test_support::config();
    config.billing.enabled = true;
    config.billing.stripe_webhook_secret = Some(SecretString::from(SECRET));
    config
}

#[cfg(feature = "billing")]
fn service() -> BillingService {
    BillingService::new(tp_api::test_support::ctx_with(billing_config()))
}

/// The header Stripe would send for this body at this instant.
#[cfg(feature = "billing")]
fn header(timestamp: i64, body: &[u8]) -> String {
    let digest = tp_app::services::billing::sign_payload(SECRET.as_bytes(), timestamp, body);
    format!("t={timestamp},v1={digest}")
}

#[cfg(feature = "billing")]
const EVENT: &str =
    r#"{"id":"evt_test_1","type":"invoice.paid","livemode":false,"data":{"object":{"id":"in_1"}}}"#;

#[cfg(feature = "billing")]
#[tokio::test]
async fn a_genuine_signature_verifies() {
    let service = service();
    let body = EVENT.as_bytes();
    service
        .verify_signature(body, &header(NOW, body), at(NOW))
        .expect("a signature we generated with the configured secret must verify");
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn a_body_altered_by_one_byte_does_not_verify() {
    // The signature covers the raw bytes. This is the property that makes it
    // worth having: a payload an attacker edited must not survive.
    let service = service();
    let signed = EVENT.as_bytes();
    let header = header(NOW, signed);
    let tampered = EVENT.replace("in_1", "in_2");
    assert!(
        service
            .verify_signature(tampered.as_bytes(), &header, at(NOW))
            .is_err(),
        "a tampered body verified against the original signature"
    );
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn a_signature_made_with_the_wrong_secret_does_not_verify() {
    let service = service();
    let body = EVENT.as_bytes();
    let forged = tp_app::services::billing::sign_payload(b"whsec_not_the_real_secret", NOW, body);
    assert!(
        service
            .verify_signature(body, &format!("t={NOW},v1={forged}"), at(NOW))
            .is_err()
    );
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn a_replayed_delivery_is_refused_on_the_timestamp_alone() {
    // The signature is still valid — it always will be. The window is what stops
    // a captured body being resubmitted a day later, and it does so before the
    // event id is ever looked up, so the idempotency table never has to absorb
    // an attacker's volume.
    let service = service();
    let body = EVENT.as_bytes();
    let signed_at = NOW - SIGNATURE_TOLERANCE_SECONDS - 1;
    let header = header(signed_at, body);

    assert!(
        service
            .verify_signature(body, &header, at(signed_at))
            .is_ok(),
        "the signature itself is genuine"
    );
    assert!(
        service.verify_signature(body, &header, at(NOW)).is_err(),
        "a body replayed outside the window must be refused"
    );
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn the_window_is_five_minutes_and_reaches_both_ways() {
    assert_eq!(
        SIGNATURE_TOLERANCE_SECONDS, 300,
        "five minutes is Stripe's own documented default"
    );
    let service = service();
    let body = EVENT.as_bytes();

    // Just inside, on both sides: a receiver whose clock runs slightly fast must
    // not reject genuine deliveries.
    for skew in [
        -SIGNATURE_TOLERANCE_SECONDS + 1,
        SIGNATURE_TOLERANCE_SECONDS - 1,
    ] {
        let signed_at = NOW + skew;
        assert!(
            service
                .verify_signature(body, &header(signed_at, body), at(NOW))
                .is_ok(),
            "a delivery {skew}s from now was refused"
        );
    }
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn several_v1_signatures_are_accepted_so_a_secret_rotation_is_not_an_outage() {
    // During a rotation Stripe signs with both the old and the new secret and
    // sends both. Taking only the first would make every rotation an incident.
    let service = service();
    let body = EVENT.as_bytes();
    let good = tp_app::services::billing::sign_payload(SECRET.as_bytes(), NOW, body);
    let stale = tp_app::services::billing::sign_payload(b"whsec_previous", NOW, body);

    service
        .verify_signature(body, &format!("t={NOW},v1={stale},v1={good}"), at(NOW))
        .expect("the matching signature is the second one");
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn a_malformed_header_is_refused_rather_than_ignored() {
    let service = service();
    let body = EVENT.as_bytes();
    for header in [
        "",
        "garbage",
        "v1=abcdef",                // no timestamp
        "t=1770000000",             // no signature
        "t=not-a-number,v1=abcdef", // unparseable timestamp
    ] {
        assert!(
            service.verify_signature(body, header, at(NOW)).is_err(),
            "`{header}` was accepted"
        );
    }
}

#[cfg(feature = "billing")]
#[tokio::test]
async fn verification_constructs_no_http_client() {
    // Signature checking is local arithmetic. If a future change made it call
    // Stripe to fetch a key, every webhook would depend on Stripe being up to
    // process a message Stripe already sent us.
    let service = service();
    let body = EVENT.as_bytes();
    let _ = service.verify_signature(body, &header(NOW, body), at(NOW));
    assert_eq!(stripe_clients_constructed(), 0);
}

#[tokio::test]
async fn an_instance_with_billing_off_refuses_ingest_outright() {
    // Not "verifies and then finds nothing to do" — refuses, before the body is
    // parsed and before the database is touched.
    let service = BillingService::new(tp_api::test_support::ctx());
    assert!(!service.enabled());
    let result = service.process_event("evt_test_1").await;
    assert!(
        result.is_err(),
        "a self-hosted install must not process a Stripe event even if one \
         somehow reached its table"
    );
}

#[test]
fn the_replay_guard_is_the_event_table_primary_key() {
    // The property is structural, so it is asserted against the migration text
    // rather than against a mock: `stripe_event.id` must be Stripe's own event
    // id and must be the primary key. Anything else — a surrogate key with a
    // unique index added later, say — would let a duplicate insert succeed.
    const MIGRATION: &str = include_str!("../migrations/0163_stripe.sql");
    assert!(
        MIGRATION.contains("id                 text        primary key"),
        "stripe_event.id is no longer the primary key, so a redelivered event \
         would be processed twice"
    );
    assert!(
        MIGRATION.contains("stripe_event_processed_shape"),
        "the check that keeps `processed` and `processed_at` in agreement is gone"
    );
}

#[test]
fn the_meter_outbox_deduplicates_on_a_stable_identifier() {
    const MIGRATION: &str = include_str!("../migrations/0163_stripe.sql");
    assert!(
        MIGRATION.contains("identifier         text        not null unique"),
        "Stripe deduplicates meter events on this identifier; without the \
         unique constraint a double-run shipper could bill an hour twice"
    );
}
