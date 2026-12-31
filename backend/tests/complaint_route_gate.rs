//! The gate that routes an abuse report to the job that was waiting for it.
//!
//! A feedback loop delivers an RFC 5965 report to a registered address, so it
//! arrives down the same IMAP pipe as a reply. Before this route existed the
//! report was stored, correctly kept away from the reply classifier by
//! `stage0`, and then *nothing else happened*: no `complaint.ingest` job, no
//! suppression, and a complaint rate a protection rule reads that stayed at
//! zero however many people pressed "spam".
//!
//! > *A complaint is a recipient telling their provider you are spam, and
//! > sustained complaints are what get a sending domain blocked.*
//!
//! These tests drive whole `.eml` messages through the real MIME parser, the
//! real producer (`mailbox_sync::ingest_payload`) and the real gate, because
//! the defect lived at those two seams and not inside any of the three parts.
//!
//! # What is proven without a database, and what is not
//!
//! No Postgres is reachable in this environment (SPEC.md §6), so the pool is a
//! lazy one against a port nothing listens on. That is enough for the routing
//! and not enough for a row:
//!
//! - **The report survives the producer.** Parse → payload, asserted on the
//!   real fixture.
//! - **An ARF is claimed before storage.** The handler fails at
//!   `enqueue_failed` — the `complaint.ingest` enqueue — and never reaches
//!   `InboxService::ingest`, which fails with a `database*` code instead. The
//!   two codes are what distinguishes the paths here.
//! - **An ordinary reply is untouched.** It still reaches storage.
//!
//! Whether a `complaint` row, a suppression or a queue row is written is a
//! database test and is **not** asserted here. Nothing in this file has
//! executed against Postgres or an IMAP server, and the dedupe key is checked
//! as a value, not as an observed second insert that did nothing.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: a wrong assumption should abort the test loudly rather \
              than be handled, and the fixtures are compile-time constants"
)]

use tp_app::AppCtx;
use tp_app::jobs::complaint_ingest;
use tp_app::jobs::mailbox_sync::ingest_payload;
use tp_app::jobs::registry::JobEnvelope;
use tp_app::jobs::reply_ingest::{IngestHandler, IngestPayload};
use tp_app::jobs::{JobHandler, registry};
use tp_app::services::inbox::{InboxPolicy, Stage0, stage0};
use tp_domain::bounce::arf::{FeedbackType, parse_feedback_report};
use tp_domain::ids::{JobId, MailboxId, WorkspaceId};
use tp_mail::imap::fetch::HeaderSummary;
use tp_mail::mime::{ParsedMessage, Sanitizer};

// ── The corpus ──────────────────────────────────────────────────────────────

/// An ordinary human reply. The contrast that gives every "claimed" assertion
/// below its meaning: if this ever stopped reaching storage, the gate would be
/// eating the inbox.
const HUMAN_REPLY: &str = "\
From: Dana <dana@example.net>\r
To: Amy <amy@acme.com>\r
Subject: Re: quick question\r
Message-ID: <reply-9@example.net>\r
In-Reply-To: <step7-xyz@acme.com>\r
Date: Wed, 15 Nov 2023 09:02:11 +0000\r
Content-Type: text/plain; charset=UTF-8\r
\r
Yes, let's talk. Thursday works.\r
";

/// The real AOL-shaped feedback loop report, from the fixture corpus.
fn arf_report() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mail/complaint_arf.eml");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("reading the fixture: {error}"))
}

/// The same shape, with a `message/feedback-report` part deliberately past
/// [`complaint_ingest::MAX_REPORT_BYTES`]. Not a report: a report is a header
/// block, and this is what an unbounded body handed over by a third party looks
/// like arriving at a worker.
fn oversized_arf() -> String {
    let filler =
        "X-Padding: ".to_owned() + &"p".repeat(complaint_ingest::MAX_REPORT_BYTES + 1_024) + "\r\n";
    format!(
        "From: abuse@aol.example\r
To: fbl@acme.com\r
Subject: FW: Complaint\r
Message-ID: <arf-big@aol.example>\r
Date: Wed, 15 Nov 2023 09:00:00 +0000\r
MIME-Version: 1.0\r
Content-Type: multipart/report; report-type=feedback-report;\r
\tboundary=\"arf-boundary\"\r
\r
--arf-boundary\r
Content-Type: text/plain; charset=\"US-ASCII\"\r
\r
This is an email abuse report.\r
\r
--arf-boundary\r
Content-Type: message/feedback-report\r
\r
Feedback-Type: abuse\r
Version: 1\r
Original-Rcpt-To: annoyed@aol.example\r
{filler}\r
--arf-boundary--\r
"
    )
}

// ── Harness ─────────────────────────────────────────────────────────────────

fn header_block(raw: &str) -> Vec<u8> {
    raw.split_once("\r\n\r\n").map_or_else(
        || raw.as_bytes().to_vec(),
        |(head, _)| format!("{head}\r\n\r\n").into_bytes(),
    )
}

/// The payload the **real producer** builds from a real fetched message.
fn payload(raw: &str, uid: u32) -> IngestPayload {
    let parsed = ParsedMessage::parse(raw.as_bytes(), Sanitizer::safe())
        .unwrap_or_else(|error| panic!("the fixture is not a parseable message: {error}"));
    let summary = HeaderSummary {
        uid,
        headers: header_block(raw),
        size: Some(u32::try_from(raw.len()).expect("the fixtures are small")),
        flags: Vec::new(),
    };
    ingest_payload(
        WorkspaceId::new(),
        MailboxId::new(),
        "INBOX",
        3_141_592,
        &summary,
        parsed.message_id.as_deref(),
        &parsed,
        chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a valid instant"),
    )
}

/// A context whose pool has never connected and cannot. Any path that touches
/// the database fails fast, which is what makes "did not touch the database"
/// and "stopped at the queue" testable.
fn unreachable_ctx() -> AppCtx {
    tp_api::test_support::ctx()
}

fn envelope(payload: &IngestPayload) -> JobEnvelope {
    JobEnvelope {
        id: JobId::new(),
        kind: tp_app::jobs::reply_ingest::KIND.to_owned(),
        workspace_id: Some(payload.workspace_id),
        payload: serde_json::to_value(payload).expect("an IngestPayload serialises"),
        attempt: 1,
    }
}

// ── The report survives from parse to the ingest job ────────────────────────

#[test]
fn the_producer_carries_the_report_part_and_not_just_the_boolean() {
    let raw = arf_report();
    let payload = payload(&raw, 7_001);

    assert!(payload.message.is_arf, "the fixture is an abuse report");
    let report = payload
        .feedback_report
        .as_deref()
        .expect("`is_arf` says a report was present, not what it said; the gate needs the body");

    // And it is the *report*, not a boolean re-derived from one: it parses, and
    // it names the person who complained.
    let parsed = parse_feedback_report(report).expect("a parseable RFC 5965 report");
    assert_eq!(parsed.feedback_type, FeedbackType::Abuse);
    assert!(parsed.feedback_type.suppresses());
    assert_eq!(
        parsed
            .suppression_target()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("annoyed@aol.example"),
    );

    // The `Message-ID` correlation rung rides along on the field the DSN gate
    // already used.
    assert!(
        payload
            .original_headers
            .as_deref()
            .is_some_and(|headers| headers.contains("step1-complained@acme.com")),
        "without the quoted headers the complaint can only ever be `unmatched`",
    );
}

#[test]
fn an_oversized_report_is_refused_by_the_producer_rather_than_truncated() {
    // 64 KiB exists because parsing an unbounded third-party body is how a
    // worker becomes a memory incident, and a queue row is not a mail store.
    // Truncating instead would be worse than dropping: half a report still
    // parses as a report and would correlate on whatever survived the cut.
    let raw = oversized_arf();
    let payload = payload(&raw, 7_002);

    assert!(payload.message.is_arf);
    assert!(
        payload.feedback_report.is_none(),
        "a part over MAX_REPORT_BYTES must not reach the queue",
    );
    assert!(
        serde_json::to_string(&payload).expect("serialises").len()
            < complaint_ingest::MAX_REPORT_BYTES,
        "the payload itself must stay bounded, which is the point of the cap",
    );
}

// ── The gate: claimed before storage, enqueued as `complaint.ingest` ────────

#[tokio::test]
async fn an_abuse_report_is_intercepted_and_queued_for_the_complaint_job() {
    // What a database-less environment can honestly prove: the gate claims the
    // message and then asks the queue for a connection, which means it is wired
    // to `complaint_ingest::enqueue` and not to a hole. It does **not** prove a
    // queue row, a complaint row or a suppression.
    let raw = arf_report();
    let payload = payload(&raw, 7_003);
    let error = IngestHandler
        .execute(&unreachable_ctx(), &envelope(&payload))
        .await
        .expect_err("enqueuing the complaint needs the database");

    assert_eq!(
        error.code(),
        "enqueue_failed",
        "an ARF must stop at the complaint enqueue, not at storage: {error:?}",
    );
    assert!(
        error.is_retryable(),
        "a complaint lost to an unreachable database must be retried, never dropped: a report \
         that is dead-lettered is a suppression a person asked for and did not get",
    );
}

#[tokio::test]
async fn an_ordinary_reply_reaches_storage_and_an_abuse_report_does_not() {
    // The contrast. A reply goes on to the inbox service and fails there. If
    // this ever stopped failing with a database code, the test above would be
    // proving nothing about *where* the ARF stopped.
    let payload = payload(HUMAN_REPLY, 7_004);
    let error = IngestHandler
        .execute(&unreachable_ctx(), &envelope(&payload))
        .await
        .expect_err("a reply must reach storage, which is unreachable here");

    assert!(error.is_retryable());
    assert!(
        error.code().starts_with("database"),
        "a reply failed somewhere other than storage: {error:?}",
    );
}

#[tokio::test]
async fn the_gate_leaves_every_message_that_is_not_a_report_alone() {
    // `intercept` returns before asking for any connection, which a pool that
    // cannot connect proves by *not failing*.
    let payload = payload(HUMAN_REPLY, 7_005);
    let claimed = complaint_ingest::intercept(&unreachable_ctx(), &payload)
        .await
        .expect("declining must not touch the database");
    assert!(claimed.is_none(), "an ordinary reply is not a complaint");
}

#[tokio::test]
async fn a_report_flagged_but_not_carried_falls_through_instead_of_vanishing() {
    // The in-flight queue row: `feedback_report` is `#[serde(default)]`, so a
    // payload written by the producer that predates it deserialises with
    // `None`. There is nothing to enqueue, and deleting the message to record
    // nothing would be the worse of the two failures — so it falls through to
    // ordinary ingestion and says so in the log.
    let raw = arf_report();
    let mut payload = payload(&raw, 7_006);
    payload.feedback_report = None;

    let claimed = complaint_ingest::intercept(&unreachable_ctx(), &payload)
        .await
        .expect("declining must not touch the database");
    assert!(
        claimed.is_none(),
        "with no report body there is nothing to correlate and nothing to suppress",
    );
}

#[tokio::test]
async fn an_oversized_report_is_declined_rather_than_dead_lettered() {
    // Defence in depth behind the producer's refusal: were one to reach here,
    // enqueuing it would only fail later as the handler's permanent
    // `report_too_large`.
    let raw = arf_report();
    let mut payload = payload(&raw, 7_007);
    payload.feedback_report = Some("F".repeat(complaint_ingest::MAX_REPORT_BYTES + 1));

    let claimed = complaint_ingest::intercept(&unreachable_ctx(), &payload)
        .await
        .expect("declining must not touch the database");
    assert!(claimed.is_none());
}

// ── Compatibility with a queue that is already full ─────────────────────────

#[test]
fn an_older_payload_without_the_new_field_still_deserialises() {
    // The whole reason for `#[serde(default)]`. A required field would make
    // every `inbox.ingest` row already on the queue fail as `bad_payload` —
    // permanently, because that error is not retryable. Rolling a change
    // through a live queue is the case this product is supposed to handle well.
    let raw = arf_report();
    let mut value = serde_json::to_value(payload(&raw, 7_008)).expect("serialises");
    let object = value.as_object_mut().expect("a payload is an object");
    object.remove("feedback_report");

    let older: IngestPayload =
        serde_json::from_value(value).expect("older payloads must still parse");
    assert!(older.feedback_report.is_none());
    assert!(
        older.message.is_arf,
        "the message is still recognisably a report; only the body is missing",
    );
}

// ── The two invariants the route must not disturb ───────────────────────────

#[test]
fn a_stored_report_still_never_reaches_the_reply_classifier() {
    // Belt and braces. The gate means an ARF with a report body is not stored
    // at all — but the fall-through cases above *are* stored, and `stage0` is
    // what keeps those away from a model that could label a complaint
    // "Interested".
    let raw = arf_report();
    let payload = payload(&raw, 7_009);
    assert_eq!(
        stage0(&InboxPolicy::default(), &payload.message),
        Stage0::Bounce,
        "an ARF must never be handed to the reply classifier",
    );
}

#[test]
fn re_reading_the_same_message_produces_the_same_dedupe_key() {
    // Idempotency, as far as it can be shown without Postgres. An IMAP resync
    // re-reads the same UID, the producer rebuilds a byte-identical report, and
    // `complaint_ingest::enqueue` deduplicates on its digest — so the second
    // pass cannot produce a second suppression. That the queue and the
    // `complaint` table actually honour the key is a database property and is
    // asserted elsewhere; this asserts only that the key is stable.
    let raw = arf_report();
    let first = payload(&raw, 7_010);
    let second = payload(&raw, 7_010);

    let digest = |payload: &IngestPayload| {
        complaint_ingest::report_digest(payload.feedback_report.as_deref().expect("a report body"))
    };
    assert_eq!(digest(&first), digest(&second));

    // And a different report is a different complaint.
    let other = oversized_arf();
    let mut different = payload(&other, 7_011);
    different.feedback_report = Some("Feedback-Type: abuse\r\nVersion: 1\r\n".to_owned());
    assert_ne!(digest(&first), digest(&different));
}

/// Nothing above needs the registry, but the kind the gate enqueues has to be
/// one a worker will claim: an enqueue against an unregistered kind is a row
/// nothing ever picks up, which is the exact failure this whole route existed
/// to fix at the other end of the pipe.
#[test]
fn the_kind_the_gate_enqueues_is_a_registered_handler() {
    let mut registry = registry::JobRegistry::new();
    complaint_ingest::register(&mut registry).expect("the complaint handler registers");
    assert!(
        registry.get(complaint_ingest::KIND).is_some(),
        "the gate would be enqueuing work nothing claims",
    );
}
