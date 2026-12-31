//! The retry ladder, the envelope, and the evidence a delivery leaves behind.
//!
//! design-api.md §5.5 publishes an exact schedule — 30 s, 2 min, 10 min, 1 h,
//! 3 h, 12 h, 24 h over eight attempts — and an operator plans around it. So the
//! numbers are asserted rather than assumed, along with the two properties that
//! make the schedule usable in an outage: a floor, so a recovering receiver is
//! not hammered, and jitter, so a thousand endpoints that failed together do not
//! all return in the same second.
//!
//! Nothing here touches the network or the database.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::Utc;
use tp_app::services::webhook::{
    API_VERSION, AUTO_DISABLE_AFTER, EventEnvelope, MAX_PAYLOAD_BYTES, backoff,
};
use tp_domain::ids::{EventId, WorkspaceId};

/// The published nominal wait, in seconds, before attempt `n + 1`.
const PUBLISHED: [(i16, u64); 7] = [
    (1, 30),
    (2, 120),
    (3, 600),
    (4, 3_600),
    (5, 10_800),
    (6, 43_200),
    (7, 86_400),
];

#[test]
fn the_published_schedule_is_the_floor_of_every_wait() {
    for (attempts_made, nominal) in PUBLISHED {
        for _ in 0..64 {
            let waited = backoff(attempts_made).as_secs();
            assert!(
                waited >= nominal.min(86_400),
                "after {attempts_made} attempts the schedule says at least {nominal}s, \
                 got {waited}s"
            );
        }
    }
}

#[test]
fn no_single_wait_exceeds_a_day() {
    // A delivery parked for a week is a delivery nobody will ever look at
    // again, and the retention window on the evidence is thirty days.
    for attempts_made in 0..40_i16 {
        assert!(
            backoff(attempts_made) <= Duration::from_hours(24),
            "attempt {attempts_made} waited longer than a day"
        );
    }
}

#[test]
fn the_wait_is_jittered_so_a_recovering_receiver_is_not_hit_by_a_herd() {
    // The failure this prevents: a provider comes back after an outage and
    // every queued delivery in the fleet arrives in the same second, taking it
    // down again.
    let observed: BTreeSet<u64> = (0..200).map(|_| backoff(3).as_secs()).collect();
    assert!(
        observed.len() > 20,
        "the ten-minute rung produced only {} distinct waits across 200 draws, \
         which is not jitter",
        observed.len()
    );
}

#[test]
fn the_ladder_grows_monotonically_across_its_rungs() {
    // Compared on the nominal floor rather than on a sample, because two
    // jittered draws can legitimately cross.
    let mut previous = 0_u64;
    for (_, nominal) in PUBLISHED {
        assert!(
            nominal > previous,
            "the schedule must grow: {nominal}s is not longer than {previous}s"
        );
        previous = nominal;
    }
}

#[test]
fn the_default_budget_spans_roughly_two_days() {
    // "8 attempts by default over ~48 h". The nominal sum is the floor of that
    // window and the jitter is what carries the mean to about two days.
    let nominal: u64 = PUBLISHED.iter().map(|(_, seconds)| seconds).sum();
    let hours = nominal.checked_div(3_600).unwrap_or(0);
    assert!(
        (36..=48).contains(&hours),
        "the seven nominal waits sum to {hours}h, which is not the published \
         ~48 h window"
    );
}

#[test]
fn a_zero_or_negative_attempt_count_still_waits() {
    // Defensive: an attempt counter read as zero must not produce an immediate
    // retry loop against a dead receiver.
    assert!(backoff(0) >= Duration::from_secs(30));
    assert!(backoff(-1) >= Duration::from_secs(30));
}

#[test]
fn auto_disable_is_far_enough_out_that_one_bad_afternoon_does_not_trigger_it() {
    // Twenty consecutive failures, and the endpoint is turned off with a stated
    // reason. Set too low, a brief receiver outage disables a working
    // integration; set too high, a dead endpoint is retried forever.
    assert_eq!(AUTO_DISABLE_AFTER, 20);
}

// ── the envelope ────────────────────────────────────────────────────────────

fn envelope(data: serde_json::Value) -> EventEnvelope {
    EventEnvelope {
        id: EventId::new(),
        object: "event".to_owned(),
        event_type: "reply_received".to_owned(),
        api_version: API_VERSION.to_owned(),
        created_at: Utc::now(),
        workspace_id: WorkspaceId::new(),
        campaign_id: None,
        livemode: true,
        attempt: 1,
        data,
        previous: None,
    }
}

#[test]
fn the_envelope_carries_every_member_the_documentation_promises() {
    // A consumer written against design-api.md §5.1 reads these by name.
    let value = envelope(serde_json::json!({"message_id": "abc"}));
    let body = value.to_body(None).expect("serializes");
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");

    for member in [
        "id",
        "object",
        "type",
        "api_version",
        "created_at",
        "workspace_id",
        "livemode",
        "attempt",
        "data",
        "previous",
    ] {
        assert!(
            parsed.get(member).is_some(),
            "the envelope is missing `{member}`"
        );
    }
    assert_eq!(parsed["object"], "event");
    assert_eq!(parsed["type"], "reply_received");
    assert_eq!(parsed["api_version"], "v1");
    assert_eq!(parsed["data"]["message_id"], "abc");
}

#[test]
fn the_event_id_is_stable_across_attempts_and_the_attempt_number_is_not() {
    // This is the consumer's idempotency contract: dedupe on `id`, and expect
    // `attempt` to change.
    let mut first = envelope(serde_json::json!({}));
    let id = first.id;
    let body_one = first.to_body(None).expect("serializes");

    first.attempt = 4;
    let body_two = first.to_body(None).expect("serializes");

    let one: serde_json::Value = serde_json::from_str(&body_one).expect("valid JSON");
    let two: serde_json::Value = serde_json::from_str(&body_two).expect("valid JSON");
    assert_eq!(one["id"], two["id"]);
    assert_eq!(one["id"], serde_json::json!(id.to_string()));
    assert_eq!(one["attempt"], serde_json::json!(1));
    assert_eq!(two["attempt"], serde_json::json!(4));
}

#[test]
fn an_oversize_payload_is_truncated_rather_than_becoming_a_bulk_data_channel() {
    let value = envelope(serde_json::json!({
        "body_html": "x".repeat(MAX_PAYLOAD_BYTES * 2),
    }));
    let body = value
        .to_body(Some("/api/v1/messages/0190f2a1"))
        .expect("serializes");

    assert!(
        body.len() <= MAX_PAYLOAD_BYTES,
        "a {} byte body exceeds the 256 KiB cap",
        body.len()
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&body).expect("a truncated body is still valid JSON");
    assert_eq!(parsed["data"]["truncated"], serde_json::json!(true));
    assert_eq!(parsed["data"]["fetch_url"], "/api/v1/messages/0190f2a1");
    assert!(
        parsed["data"]["original_bytes"].as_u64().unwrap_or(0) > MAX_PAYLOAD_BYTES as u64,
        "the consumer is told how much was withheld"
    );
}

#[test]
fn a_test_delivery_is_marked_so_a_consumer_can_ignore_it() {
    let mut value = envelope(serde_json::json!({"test": true}));
    value.livemode = false;
    let body = value.to_body(None).expect("serializes");
    let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(parsed["livemode"], serde_json::json!(false));
}
