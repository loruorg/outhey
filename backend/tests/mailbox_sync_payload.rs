//! What `mailbox.sync` hands to `inbox.ingest`, checked against the two things
//! downstream of it that fail silently when a field is dropped.
//!
//! The sync is the only producer of `inbox.ingest`. Everything the inbound half
//! of this product does — threading, reply classification, the reply agent, the
//! DSN gate and the complaint path — reads the payload this file builds. A
//! field quietly missing here does not raise an error anywhere; it just makes
//! one downstream behaviour stop working. So the two that matter are asserted
//! against the **real** payload builder and the **real** gate:
//!
//! - **A bounce must still look like a bounce.** `bounce_dsn::detect` reads
//!   `delivery_status`, `content_type`, `return_path`, `from` and the text
//!   body. `is_dsn` is a boolean and a bounce cannot be classified from a
//!   boolean, which is why the report parts are carried verbatim.
//! - **A bounce must still correlate to a send.** `our_addresses` and
//!   `verp_candidates` read `Delivered-To` / `X-Original-To` / `X-Envelope-To`
//!   out of the preserved headers. A DSN whose envelope recipient we dropped is
//!   a bounce that correlates to nothing and blames no campaign.
//!
//! # What is not proven here
//!
//! **No IMAP server and no Postgres were contacted.** Neither is reachable in
//! this environment (SPEC.md §6). The fetch loop, the cursor write and the
//! queue insert are therefore *not* verified by this file; what is verified is
//! the pure mapping from a fetched message to the payload, and the handler's
//! refusals, which need no connection to be decisive.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: a wrong assumption should abort the test loudly rather \
              than be handled, and the fixtures are compile-time constants"
)]

use tp_app::jobs::JobHandler;
use tp_app::jobs::mailbox_sync::{
    self, MAX_BODY_BYTES, MailboxSyncHandler, PRESERVED_HEADERS, cap, ingest_payload,
    preserved_headers,
};
use tp_app::jobs::registry::JobEnvelope;
use tp_app::jobs::reply_ingest::{IngestPayload, bounce_dsn};
use tp_domain::ids::{JobId, MailboxId, WorkspaceId};
use tp_mail::imap::fetch::HeaderSummary;
use tp_mail::mime::{ParsedMessage, Sanitizer};

// ── The corpus ──────────────────────────────────────────────────────────────

/// An asynchronous hard bounce, delivered to the VERP address we minted. The
/// shape that reaches this product down the IMAP pipe rather than at SMTP time.
const ASYNC_BOUNCE: &str = "\
Return-Path: <>\r
Delivered-To: bounces+c7s2@acme.com\r
From: Mail Delivery Subsystem <mailer-daemon@googlemail.com>\r
To: bounces+c7s2@acme.com\r
Subject: Delivery Status Notification (Failure)\r
Message-ID: <dsn-async-1@googlemail.com>\r
Date: Tue, 14 Nov 2023 22:13:25 +0000\r
Auto-Submitted: auto-replied\r
Content-Type: multipart/report; report-type=delivery-status;\r
\tboundary=\"async-boundary\"\r
MIME-Version: 1.0\r
\r
--async-boundary\r
Content-Type: text/plain; charset=UTF-8\r
\r
Your message could not be delivered to gone@example.org.\r
\r
--async-boundary\r
Content-Type: message/delivery-status\r
\r
Reporting-MTA: dns; googlemail.com\r
\r
Final-Recipient: rfc822; gone@example.org\r
Action: failed\r
Status: 5.1.1\r
Diagnostic-Code: smtp; 550 5.1.1 The email account that you tried to reach does not exist.\r
\r
--async-boundary\r
Content-Type: text/rfc822-headers\r
\r
Message-ID: <step7-xyz@acme.com>\r
Subject: quick question\r
\r
--async-boundary--\r
";

/// An ordinary human reply. Must survive the same journey untouched.
const HUMAN_REPLY: &str = "\
Return-Path: <dana@example.net>\r
Delivered-To: sales@acme.com\r
From: Dana Fisher <Dana@Example.NET>\r
To: Sales <Sales@ACME.com>\r
Cc: Ops <ops@ACME.com>\r
Subject: Re: quick question\r
Message-ID: <reply-9@example.net>\r
In-Reply-To: <step7-xyz@acme.com>\r
References: <step1-abc@acme.com> <step7-xyz@acme.com>\r
Date: Wed, 15 Nov 2023 09:02:11 +0000\r
List-Id: <not-really.example.net>\r
Precedence: bulk\r
X-Auto-Response-Suppress: OOF\r
Content-Type: text/plain; charset=UTF-8\r
\r
Yes, let's talk. Thursday works.\r
";

// ── Harness ─────────────────────────────────────────────────────────────────

/// The header block, as `BODY.PEEK[HEADER]` returns it.
fn header_block(raw: &str) -> Vec<u8> {
    raw.split_once("\r\n\r\n").map_or_else(
        || raw.as_bytes().to_vec(),
        |(head, _)| format!("{head}\r\n\r\n").into_bytes(),
    )
}

fn summary(raw: &str, uid: u32) -> HeaderSummary {
    HeaderSummary {
        uid,
        headers: header_block(raw),
        size: Some(u32::try_from(raw.len()).expect("the fixtures are small")),
        flags: Vec::new(),
    }
}

/// The payload the real producer builds from a real fetched message.
fn payload(raw: &str, uid: u32) -> IngestPayload {
    let parsed = ParsedMessage::parse(raw.as_bytes(), Sanitizer::safe())
        .unwrap_or_else(|error| panic!("the fixture is not a parseable message: {error}"));
    let summary = summary(raw, uid);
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

// ── The bounce keeps everything the gate reads ──────────────────────────────

#[test]
fn an_asynchronous_bounce_still_detects_as_a_bounce_after_the_round_trip() {
    // The whole reason the DSN gate exists is that this message arrives down
    // the reply pipe. If the sync dropped the report parts, the gate would see
    // an ordinary message, a thread would open, the reply rate would inflate,
    // and a model could label a dead address "Interested".
    let payload = payload(ASYNC_BOUNCE, 4_242);
    assert!(payload.message.is_dsn);
    assert!(
        payload.delivery_status.is_some(),
        "`is_dsn` says a report was present, not what it said; a bounce cannot be classified \
         from a boolean"
    );
    assert!(
        payload
            .content_type
            .as_deref()
            .is_some_and(|value| value.contains("multipart/report")),
        "the malformed variants are recognised from the top-level Content-Type"
    );
    assert!(
        payload
            .original_headers
            .as_deref()
            .is_some_and(|headers| headers.contains("step7-xyz@acme.com")),
        "the quoted headers are the exact correlation rung back to the send"
    );

    let ours = bounce_dsn::our_addresses(&payload.message);
    let signals = bounce_dsn::Signals {
        delivery_status: payload.delivery_status.as_deref(),
        content_type: payload.content_type.as_deref(),
        return_path: payload.message.return_path.as_deref(),
        from: Some(payload.message.from_email.as_str()),
        text_body: payload.message.text_body.as_deref(),
    };
    assert!(
        bounce_dsn::detect(&signals, &ours).is_some(),
        "the real gate must claim the payload the real producer built"
    );
}

#[test]
fn the_verp_tag_survives_so_the_bounce_correlates_to_a_send() {
    // A DSN comes back to the envelope sender we chose, so our tag is on the
    // *recipient* side of this message — in `Delivered-To`, which is a header
    // `InboundMessage` has no named field for and which must therefore be
    // preserved verbatim.
    let payload = payload(ASYNC_BOUNCE, 4_242);
    assert_eq!(
        payload.message.header("Delivered-To"),
        Some("bounces+c7s2@acme.com")
    );
    assert_eq!(
        bounce_dsn::verp_candidates(&payload.message),
        vec!["c7s2".to_owned()],
        "without the tag the complaint is recorded against no campaign at all"
    );
}

#[test]
fn the_null_return_path_is_carried_verbatim() {
    // `<>` is meaningful: it is the null return path and one of the signals the
    // gate reads. It is also the field a parser is most likely to "helpfully"
    // fill in — `mail_parser::Message::return_address` falls back to
    // `Sender`/`From` when `Return-Path:` is empty, which turns a bounce's
    // strongest marker into an ordinary sender address. The producer takes the
    // raw header instead, and this is the test that holds it there.
    let payload = payload(ASYNC_BOUNCE, 4_242);
    assert_eq!(payload.message.return_path.as_deref(), Some("<>"));
}

#[test]
fn an_ordinary_return_path_is_also_carried_verbatim() {
    let payload = payload(HUMAN_REPLY, 77);
    assert_eq!(
        payload.message.return_path.as_deref(),
        Some("<dana@example.net>")
    );
}

// ── A human reply survives untouched ────────────────────────────────────────

#[test]
fn a_human_reply_keeps_its_threading_identifiers() {
    let payload = payload(HUMAN_REPLY, 77);
    assert_eq!(
        payload.message.message_id.as_deref(),
        Some("reply-9@example.net")
    );
    assert_eq!(
        payload.message.in_reply_to.as_deref(),
        Some("step7-xyz@acme.com"),
        "without In-Reply-To the reply opens a new thread instead of joining one"
    );
    assert_eq!(
        payload.message.references,
        vec![
            "step1-abc@acme.com".to_owned(),
            "step7-xyz@acme.com".to_owned()
        ]
    );
    assert!(!payload.message.is_dsn);
    assert!(!payload.message.is_arf);
}

#[test]
fn addresses_are_lowercased_so_matching_is_not_case_dependent() {
    let payload = payload(HUMAN_REPLY, 77);
    assert_eq!(payload.message.from_email, "dana@example.net");
    assert_eq!(payload.message.to_emails, vec!["sales@acme.com".to_owned()]);
    assert_eq!(payload.message.cc_emails, vec!["ops@acme.com".to_owned()]);
}

#[test]
fn the_auto_reply_headers_reach_the_scorer() {
    // `X-Auto-Response-Suppress` and `Precedence` are the two headers the
    // auto-responder scorer leans on and the two `ParsedMessage` has no field
    // for. Dropping them makes every Exchange out-of-office look like a reply.
    let payload = payload(HUMAN_REPLY, 77);
    assert_eq!(
        payload.message.auto_response_suppress.as_deref(),
        Some("OOF")
    );
    assert_eq!(payload.message.precedence.as_deref(), Some("bulk"));
    assert_eq!(
        payload.message.list_id.as_deref(),
        Some("<not-really.example.net>")
    );
}

#[test]
fn the_imap_coordinates_are_recorded_so_ingestion_can_deduplicate() {
    // A UID means nothing without its epoch, so both travel together. This pair
    // is also what makes re-fetching a message free, which is what lets the
    // watermark rule prefer fetching twice over losing once.
    let payload = payload(HUMAN_REPLY, 77);
    assert_eq!(payload.message.provider_uid, Some(77));
    assert_eq!(payload.message.uid_validity, Some(3_141_592));
    assert_eq!(payload.message.provider_folder.as_deref(), Some("INBOX"));
    assert!(payload.message.mailbox_id.is_some());
}

#[test]
fn the_date_header_is_the_received_time_rather_than_the_moment_of_the_sync() {
    // A reply that arrived on Wednesday did not arrive when the worker happened
    // to poll, and the difference shows up on every timeline in the product.
    let payload = payload(HUMAN_REPLY, 77);
    let received = payload.message.received_at.expect("a Date header parsed");
    assert_eq!(received.to_rfc3339(), "2023-11-15T09:02:11+00:00");
}

#[test]
fn a_payload_round_trips_through_the_queue_column() {
    // It is stored as `jsonb` and read back by a different process.
    let payload = payload(ASYNC_BOUNCE, 4_242);
    let json = serde_json::to_value(&payload).expect("serialises");
    let back: IngestPayload = serde_json::from_value(json).expect("deserialises");
    assert_eq!(back.message.message_id, payload.message.message_id);
    assert_eq!(back.delivery_status, payload.delivery_status);
    assert_eq!(back.content_type, payload.content_type);
}

// ── The header filter ───────────────────────────────────────────────────────

#[test]
fn only_the_named_headers_are_kept() {
    let headers = preserved_headers(&header_block(HUMAN_REPLY));
    for name in headers.keys() {
        assert!(
            PRESERVED_HEADERS
                .iter()
                .any(|wanted| wanted.eq_ignore_ascii_case(name)),
            "`{name}` was kept but is not on the list; the payload is stored and \
             `keep everything` turns a queue row into a mail archive"
        );
    }
    assert!(!headers.contains_key("Subject"));
}

#[test]
fn a_body_over_the_cap_is_truncated_visibly() {
    let long = "x".repeat(MAX_BODY_BYTES + 10_000);
    let capped = cap(&long, MAX_BODY_BYTES);
    assert!(capped.len() < long.len());
    assert!(
        capped.contains("truncated by outhey"),
        "a silently truncated body is a body a reader believes is complete"
    );
}

// ── The handler's refusals, which need no connection ────────────────────────

#[tokio::test]
async fn a_payload_that_is_not_a_sync_payload_is_permanent_rather_than_retried_forever() {
    let ctx = tp_api::test_support::ctx();
    let job = JobEnvelope {
        id: JobId::new(),
        kind: mailbox_sync::KIND.to_owned(),
        workspace_id: Some(WorkspaceId::new()),
        payload: serde_json::json!({ "nothing": "useful" }),
        attempt: 1,
    };
    let error = MailboxSyncHandler
        .execute(&ctx, &job)
        .await
        .expect_err("a payload with no mailbox is not runnable");
    assert!(!error.is_retryable());
    assert_eq!(error.code(), "bad_payload");
}

#[tokio::test]
async fn a_job_with_no_workspace_is_refused_rather_than_run_across_tenants() {
    let ctx = tp_api::test_support::ctx();
    let job = JobEnvelope {
        id: JobId::new(),
        kind: mailbox_sync::KIND.to_owned(),
        workspace_id: None,
        payload: serde_json::json!({
            "mailbox_id": MailboxId::new(),
            "folder_id": uuid::Uuid::now_v7(),
        }),
        attempt: 1,
    };
    let error = MailboxSyncHandler
        .execute(&ctx, &job)
        .await
        .expect_err("a sync acts for exactly one workspace");
    assert!(!error.is_retryable());
    assert_eq!(error.code(), "missing_workspace");
}

#[tokio::test]
async fn an_offline_instance_opens_no_mailbox_and_says_so() {
    let mut config = tp_api::test_support::config();
    config.egress.offline_mode = true;
    let ctx = tp_api::test_support::ctx_with(config);
    let job = JobEnvelope {
        id: JobId::new(),
        kind: mailbox_sync::KIND.to_owned(),
        workspace_id: Some(WorkspaceId::new()),
        payload: serde_json::json!({
            "mailbox_id": MailboxId::new(),
            "folder_id": uuid::Uuid::now_v7(),
        }),
        attempt: 1,
    };
    let error = MailboxSyncHandler
        .execute(&ctx, &job)
        .await
        .expect_err("TP_OFFLINE_MODE means no outbound connection");
    assert!(!error.is_retryable());
    assert_eq!(error.code(), "offline_mode");
}

#[tokio::test]
async fn a_well_formed_job_reaches_the_database_and_fails_there_rather_than_reporting_success() {
    // The only honest evidence available without Postgres: the handler is wired
    // to a real repository read and does not short-circuit to `Ok`. **This does
    // not verify a fetch, a row, or a queued `inbox.ingest`** — no database and
    // no IMAP server is reachable here (SPEC.md §6).
    let ctx = tp_api::test_support::ctx();
    let job = JobEnvelope {
        id: JobId::new(),
        kind: mailbox_sync::KIND.to_owned(),
        workspace_id: Some(WorkspaceId::new()),
        payload: serde_json::json!({
            "mailbox_id": MailboxId::new(),
            "folder_id": uuid::Uuid::now_v7(),
        }),
        attempt: 1,
    };
    let error = MailboxSyncHandler
        .execute(&ctx, &job)
        .await
        .expect_err("the pool points at a port nothing listens on");
    assert!(
        error.is_retryable(),
        "an unreachable database is transient, not a reason to dead-letter a folder: {error:?}"
    );
    assert!(
        error.code().starts_with("database"),
        "the failure must name the database rather than blame the mailbox: {error:?}"
    );
}

#[test]
fn the_handler_states_its_lease_and_its_concurrency() {
    // A run holds one IMAP socket for its whole length, so both of these are
    // load-bearing: too short a lease has the work reclaimed mid-fetch, and no
    // concurrency ceiling opens one socket per queued folder at once.
    let runtime = MailboxSyncHandler
        .max_runtime()
        .expect("a fetch is not default-lease work");
    assert!(runtime >= std::time::Duration::from_mins(1));
    assert!(runtime <= std::time::Duration::from_mins(15));
    assert!(MailboxSyncHandler.max_concurrency() >= 1);
    assert!(MailboxSyncHandler.max_concurrency() < u32::MAX);
}
