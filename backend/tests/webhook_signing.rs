//! The webhook signature, from a receiver's point of view.
//!
//! design-api.md §5.4 is the specification. A receiver reimplements this from
//! the documentation, in whatever language they use, so the tests here are
//! written the way that receiver would be:
//!
//! * a **known-answer vector** computed by an independent HMAC implementation,
//!   so a change to how we build the signed string fails here rather than in
//!   somebody's production integration;
//! * the replay window, in both directions;
//! * the rotation grace window, where two `v1=` terms appear and either one
//!   verifies;
//! * tampering, which must not.
//!
//! Nothing here touches the network or the database.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use chrono::{DateTime, TimeZone as _, Utc};
use tp_app::services::webhook::{
    REPLAY_WINDOW, generate_secret, sign, signature_header, signing_payload,
    verify_signature_header,
};
use tp_db::repo::webhook::SigningSecret;

/// The vector, computed with Python's `hmac`/`hashlib` — a completely separate
/// implementation — over exactly the bytes design-api.md §5.4 specifies:
///
/// ```text
/// key = "whsec_0123456789abcdef"
/// msg = "1786033931." + "{\"id\":\"0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10\"}"
/// hex(HMAC-SHA256(key, msg))
/// ```
const KAT_SECRET: &str = "whsec_0123456789abcdef";
const KAT_TIMESTAMP: i64 = 1_786_033_931;
const KAT_BODY: &str = r#"{"id":"0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10"}"#;
const KAT_SIGNATURE: &str = "99d5f7077f2b02e77c91375dbb9c53ca4fa7a406ff0651574181d14cc1862ea7";

fn at(timestamp: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(timestamp, 0)
        .single()
        .expect("a valid unix timestamp")
}

#[test]
fn the_signature_matches_an_independent_implementation() {
    assert_eq!(
        sign(KAT_SECRET, KAT_TIMESTAMP, KAT_BODY),
        KAT_SIGNATURE,
        "the wire format changed; every deployed receiver will now reject every \
         delivery. If this is intentional it is a new signature version, not an \
         edit to v1."
    );
}

#[test]
fn the_signed_string_is_exactly_timestamp_dot_body() {
    assert_eq!(
        signing_payload(KAT_TIMESTAMP, KAT_BODY),
        format!("{KAT_TIMESTAMP}.{KAT_BODY}")
    );
    // No trailing newline, no length prefix, no separator other than the dot.
    let payload = signing_payload(1, "x");
    assert_eq!(payload, "1.x");
    assert_eq!(payload.len(), 3);
}

#[test]
fn a_receiver_following_the_documentation_verifies_a_real_delivery() {
    let secret = generate_secret();
    let now = Utc::now();
    let body = r#"{"id":"0190f2a1","type":"reply_received","attempt":1}"#;
    let header = signature_header(
        &[SigningSecret::new("abcd", &secret)],
        now.timestamp(),
        body,
    );

    assert!(header.starts_with("v1="));
    assert!(verify_signature_header(
        &header,
        now.timestamp(),
        body,
        &[&secret],
        now
    ));
}

#[test]
fn the_replay_window_is_five_minutes_in_both_directions() {
    assert_eq!(REPLAY_WINDOW.as_secs(), 300);

    let signed_at = at(KAT_TIMESTAMP);
    let header = signature_header(
        &[SigningSecret::new("cdef", KAT_SECRET)],
        KAT_TIMESTAMP,
        KAT_BODY,
    );
    let verify = |now: DateTime<Utc>| {
        verify_signature_header(&header, KAT_TIMESTAMP, KAT_BODY, &[KAT_SECRET], now)
    };

    assert!(verify(signed_at), "at the instant it was signed");
    assert!(verify(signed_at + chrono::Duration::seconds(300)));
    assert!(
        !verify(signed_at + chrono::Duration::seconds(301)),
        "a body captured and replayed six minutes later must be refused"
    );
    assert!(
        !verify(signed_at - chrono::Duration::seconds(301)),
        "a timestamp from the future is equally suspicious"
    );
}

#[test]
fn a_rotation_signs_with_both_secrets_and_either_one_verifies() {
    // The whole point of the grace window: a receiver can be redeployed at any
    // point inside it rather than at one exact instant.
    let old = "whsec_old_secret_value";
    let new = "whsec_new_secret_value";
    let now = Utc::now();
    let body = r#"{"id":"x"}"#;

    let header = signature_header(
        &[
            SigningSecret::new("alue", new),
            SigningSecret::new("alue", old),
        ],
        now.timestamp(),
        body,
    );

    assert_eq!(
        header.matches("v1=").count(),
        2,
        "both secrets must appear, comma-separated"
    );
    assert!(header.contains(','));

    // A receiver that has already switched over.
    assert!(verify_signature_header(
        &header,
        now.timestamp(),
        body,
        &[new],
        now
    ));
    // And one that has not yet.
    assert!(verify_signature_header(
        &header,
        now.timestamp(),
        body,
        &[old],
        now
    ));
    // And one holding a secret from a rotation two windows ago.
    assert!(!verify_signature_header(
        &header,
        now.timestamp(),
        body,
        &["whsec_ancient"],
        now
    ));
}

#[test]
fn a_modified_body_never_verifies() {
    let secret = generate_secret();
    let now = Utc::now();
    let original = r#"{"data":{"amount":100}}"#;
    let header = signature_header(
        &[SigningSecret::new("abcd", &secret)],
        now.timestamp(),
        original,
    );

    for tampered in [
        r#"{"data":{"amount":10000}}"#,
        r#"{"data":{"amount":100} }"#,
        r#"{"data": {"amount":100}}"#,
        r#"{"data":{"amount":100}}
"#,
    ] {
        assert!(
            !verify_signature_header(&header, now.timestamp(), tampered, &[&secret], now),
            "`{tampered}` must not verify against the original signature"
        );
    }
}

#[test]
fn a_modified_timestamp_never_verifies() {
    // The timestamp is inside the MAC precisely so that an attacker cannot
    // slide a captured delivery forward into the replay window.
    let secret = generate_secret();
    let now = Utc::now();
    let body = "{}";
    let header = signature_header(
        &[SigningSecret::new("abcd", &secret)],
        now.timestamp(),
        body,
    );

    let slid = now.timestamp() + 200;
    assert!(!verify_signature_header(
        &header,
        slid,
        body,
        &[&secret],
        now + chrono::Duration::seconds(200)
    ));
}

#[test]
fn a_malformed_header_is_refused_rather_than_parsed_generously() {
    let now = Utc::now();
    for header in [
        "",
        "v1",
        "v1=",
        "v2=deadbeef",
        "deadbeef",
        ",,,",
        "V1=deadbeef",
    ] {
        assert!(
            !verify_signature_header(header, now.timestamp(), "{}", &["s"], now),
            "`{header}` must not verify"
        );
    }
}

#[test]
fn a_secret_is_256_bits_and_prefixed_so_a_leaked_one_is_recognisable() {
    // The prefix is what lets a secret scanner spot one in a repository.
    let secret = generate_secret();
    assert!(secret.starts_with("whsec_"));
    let hex = secret
        .strip_prefix("whsec_")
        .expect("the prefix is present");
    assert_eq!(hex.len(), 64);
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));

    let mut seen = std::collections::HashSet::new();
    for _ in 0..256 {
        assert!(seen.insert(generate_secret()), "secrets must not repeat");
    }
}

#[test]
fn the_hint_identifies_a_secret_without_revealing_it() {
    let secret = generate_secret();
    let hint = tp_db::repo::webhook::hint_for(&secret);
    assert_eq!(hint.len(), 4);
    assert!(secret.ends_with(&hint));
    assert!(
        !hint.contains("whsec_"),
        "the hint is the tail, not the prefix; a prefix hint identifies nothing"
    );
}
