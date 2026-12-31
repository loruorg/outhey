//! The gate that keeps a bounce off the reply path.
//!
//! Most bounces are asynchronous: the receiving server accepts the message at
//! SMTP time and rejects it later, sending a delivery status notification back
//! to the envelope sender — a mailbox `inbox.ingest` polls. So a bounce arrives
//! down the *reply* pipe, and without
//! [`tp_app::jobs::reply_ingest::bounce_dsn`] it is stored as a reply, counted
//! as a reply, and handed to the reply classifier.
//!
//! > *An operator seeing "Interested" on a bounce is the failure this gate
//! > exists to prevent.*
//!
//! These tests drive **whole `.eml` messages** through the real MIME parser and
//! into the real gate, because the bug lives at that seam and not inside either
//! half of it. The corpus is inline rather than in `tests/fixtures/mail`: each
//! message is here to demonstrate one shape a real server sends, and reading
//! the shape next to the assertion is the point.
//!
//! # What is proven without a database, and what is not
//!
//! No Postgres is reachable in this environment (SPEC.md §6), so the pool is
//! `tp_db::connect_lazy` against a port nothing listens on with a 50 ms acquire
//! timeout. That is enough to prove the three things that matter here and it is
//! not enough to prove a row:
//!
//! - **A bounce is claimed.** The handler never reaches `InboxService::ingest`.
//! - **A delayed report is claimed and records nothing.** It returns before any
//!   connection is asked for, which a lazy pool proves by *not failing*.
//! - **A real bounce reaches the recorder.** It fails at the database, with the
//!   retryable code, which is the only honest evidence available here that the
//!   gate is wired to `tp_db::repo::bounce::record` rather than to nothing.
//!
//! Whether the `bounce` row is correct is a database test and is not asserted
//! here. Nothing in this file has verified a row.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code: a wrong assumption should abort the test loudly rather \
              than be handled, and the fixtures are compile-time constants"
)]

use tp_app::AppCtx;
use tp_app::jobs::JobHandler;
use tp_app::jobs::registry::{JobEnvelope, Outcome};
use tp_app::jobs::reply_ingest::bounce_dsn::{self, Evidence, Signals};
use tp_app::jobs::reply_ingest::{IngestHandler, IngestPayload};
use tp_app::services::inbox::InboundMessage;
use tp_db::repo::bounce as bounce_repo;
use tp_domain::ids::{JobId, WorkspaceId};
use tp_mail::mime::{ParsedMessage, Sanitizer};

// ── The corpus ──────────────────────────────────────────────────────────────

/// Conformant RFC 3464: `multipart/report; report-type=delivery-status` with a
/// `message/delivery-status` part and the original headers quoted back. The
/// easy case, and the minority.
const CONFORMANT_HARD: &str = "\
Return-Path: <>\r
From: Mail Delivery Subsystem <mailer-daemon@googlemail.com>\r
To: bounces+c1s2@acme.com\r
Subject: Delivery Status Notification (Failure)\r
Message-ID: <dsn-hard-1@googlemail.com>\r
Date: Tue, 14 Nov 2023 22:13:25 +0000\r
Content-Type: multipart/report; report-type=delivery-status;\r
\tboundary=\"hard-boundary\"\r
MIME-Version: 1.0\r
Auto-Submitted: auto-replied\r
\r
--hard-boundary\r
Content-Type: text/plain; charset=\"UTF-8\"\r
\r
** Address not found **\r
\r
Your message wasn't delivered to nobody@example.com because the address\r
couldn't be found.\r
\r
The response was:\r
\r
550 5.1.1 The email account that you tried to reach does not exist.\r
\r
--hard-boundary\r
Content-Type: message/delivery-status\r
\r
Reporting-MTA: dns; googlemail.com\r
Arrival-Date: Tue, 14 Nov 2023 22:13:20 +0000\r
\r
Final-Recipient: rfc822; nobody@example.com\r
Action: failed\r
Status: 5.1.1\r
Diagnostic-Code: smtp; 550 5.1.1 The email account that you tried to reach does not exist.\r
Last-Attempt-Date: Tue, 14 Nov 2023 22:13:24 +0000\r
\r
--hard-boundary\r
Content-Type: message/rfc822\r
\r
From: Amy <amy@acme.com>\r
To: nobody@example.com\r
Subject: Quick question\r
Message-ID: <step1-abc@acme.com>\r
Date: Tue, 14 Nov 2023 22:13:20 +0000\r
\r
Hello there.\r
\r
--hard-boundary--\r
";

/// `Action: delayed`. **Not a bounce.** Delivery is still being attempted, and
/// recording this as a bounce suppresses a lead who was reachable all along —
/// research-deliverability.md §6.5 calls it the common and damaging bug.
const DELAYED: &str = "\
Return-Path: <>\r
From: postmaster@mx.example.com\r
To: bounces+c1s2@acme.com\r
Subject: Warning: message delayed 4 hours\r
Message-ID: <dsn-delay-1@mx.example.com>\r
Date: Wed, 15 Nov 2023 02:13:25 +0000\r
Content-Type: multipart/report; report-type=delivery-status;\r
\tboundary=\"delay-boundary\"\r
MIME-Version: 1.0\r
\r
--delay-boundary\r
Content-Type: text/plain; charset=\"us-ascii\"\r
\r
THIS IS A WARNING ONLY. YOU DO NOT NEED TO RESEND YOUR MESSAGE.\r
\r
--delay-boundary\r
Content-Type: message/delivery-status\r
\r
Reporting-MTA: dns; mx.example.com\r
\r
Final-Recipient: rfc822; slow@example.com\r
Action: delayed\r
Status: 4.4.7\r
Diagnostic-Code: smtp; 451 4.4.7 Temporary server error. Please try again later.\r
Will-Retry-Until: Sat, 18 Nov 2023 02:13:25 +0000\r
\r
--delay-boundary\r
Content-Type: text/rfc822-headers\r
\r
From: Amy <amy@acme.com>\r
To: slow@example.com\r
Message-ID: <step1-delayed@acme.com>\r
\r
--delay-boundary--\r
";

/// A soft failure that *is* a failure: over quota, `Action: failed`, 4.2.2.
/// Recorded, and it must never suppress.
const SOFT_OVER_QUOTA: &str = "\
Return-Path: <>\r
From: MAILER-DAEMON@mx.example.net\r
To: bounces+c9s1@acme.com\r
Subject: Undelivered Mail Returned to Sender\r
Message-ID: <dsn-full-1@mx.example.net>\r
Date: Tue, 14 Nov 2023 23:01:02 +0000\r
Content-Type: multipart/report; report-type=delivery-status;\r
\tboundary=\"full-boundary\"\r
MIME-Version: 1.0\r
\r
--full-boundary\r
Content-Type: text/plain; charset=\"us-ascii\"\r
\r
<full@example.net>: host mx.example.net said: 452 4.2.2 Over quota\r
\r
--full-boundary\r
Content-Type: message/delivery-status\r
\r
Reporting-MTA: dns; mx.example.net\r
\r
Original-Recipient: rfc822; full@example.net\r
Final-Recipient: rfc822; full@example.net\r
Action: failed\r
Status: 4.2.2\r
Diagnostic-Code: smtp; 452 4.2.2 The email account that you tried to reach is over quota.\r
\r
--full-boundary--\r
";

/// Malformed variant one: `multipart/report` with the `report-type` parameter
/// missing entirely. Common, and refusing it would drop a real bounce.
const REPORT_WITHOUT_REPORT_TYPE: &str = "\
Return-Path: <>\r
From: Mail Delivery System <MAILER-DAEMON@mx.example.org>\r
To: bounces+c3s7@acme.com\r
Subject: Mail delivery failed: returning message to sender\r
Message-ID: <dsn-noparam-1@mx.example.org>\r
Date: Thu, 16 Nov 2023 09:00:00 +0000\r
Content-Type: multipart/report; boundary=\"noparam-boundary\"\r
MIME-Version: 1.0\r
\r
--noparam-boundary\r
Content-Type: text/plain; charset=\"us-ascii\"\r
\r
This message was created automatically by mail delivery software.\r
\r
A message that you sent could not be delivered to one or more of its\r
recipients. This is a permanent error.\r
\r
  gone@example.org\r
    host mx.example.org [198.51.100.7]\r
    SMTP error from remote mail server after RCPT TO:<gone@example.org>:\r
    550 5.1.1 <gone@example.org>: Recipient address rejected: User unknown\r
\r
--noparam-boundary--\r
";

/// Malformed variant two: no report container at all. A plain `text/plain`
/// message from a daemon, which is what a great many small MTAs still send.
const PROSE_ONLY_BOUNCE: &str = "\
Return-Path: <>\r
From: MAILER-DAEMON@mx.example.net\r
To: bounces+c4s1@acme.com\r
Subject: Undeliverable: Quick question\r
Message-ID: <prose-bounce-1@mx.example.net>\r
Date: Thu, 16 Nov 2023 10:30:00 +0000\r
Content-Type: text/plain; charset=\"utf-8\"\r
MIME-Version: 1.0\r
\r
This is the mail system at host mx.example.net.\r
\r
I'm sorry to have to inform you that your message could not be delivered\r
to one or more recipients.\r
\r
<dana@example.net>: host mx.example.net said: 550 5.1.1 <dana@example.net>:\r
    Recipient address rejected: User unknown in local recipient table\r
\r
Original message headers follow.\r
\r
Message-ID: <step7-xyz@acme.com>\r
";

/// The message this gate must **not** claim. An out-of-office also carries a
/// null return path, and diverting it would delete a real reply from the
/// operator's inbox.
const OUT_OF_OFFICE: &str = "\
Return-Path: <>\r
From: Dana Prospect <dana@target.example>\r
To: amy@acme.com\r
Subject: Automatic reply: Quick question\r
Message-ID: <ooo-1@target.example>\r
Date: Thu, 16 Nov 2023 11:00:00 +0000\r
Content-Type: text/plain; charset=\"utf-8\"\r
Auto-Submitted: auto-replied\r
MIME-Version: 1.0\r
\r
I am out of the office until Monday 20 November with limited access to\r
email. For anything urgent please contact ops@target.example.\r
\r
Best,\r
Dana\r
";

/// A genuine human reply. The control: nothing about it may be diverted.
const HUMAN_REPLY: &str = "\
Return-Path: <dana@target.example>\r
From: Dana Prospect <dana@target.example>\r
To: amy@acme.com\r
Subject: Re: Quick question\r
Message-ID: <reply-1@target.example>\r
In-Reply-To: <step1-abc@acme.com>\r
Date: Thu, 16 Nov 2023 12:00:00 +0000\r
Content-Type: text/plain; charset=\"utf-8\"\r
MIME-Version: 1.0\r
\r
Sure, happy to talk. Does Tuesday at 10 work? We tried something similar\r
last year and it did not deliver, so I am curious what is different.\r
\r
Dana\r
";

/// A read receipt. `report-type=disposition-notification` is an MDN, not a
/// bounce, and claiming it here would divert a message that is not one.
const READ_RECEIPT: &str = "\
Return-Path: <dana@target.example>\r
From: Dana Prospect <dana@target.example>\r
To: amy@acme.com\r
Subject: Read: Quick question\r
Message-ID: <mdn-1@target.example>\r
Date: Thu, 16 Nov 2023 12:05:00 +0000\r
Content-Type: multipart/report; report-type=disposition-notification;\r
\tboundary=\"mdn-boundary\"\r
MIME-Version: 1.0\r
\r
--mdn-boundary\r
Content-Type: text/plain; charset=\"us-ascii\"\r
\r
Your message was read on 16 November 2023 at 12:05.\r
\r
--mdn-boundary\r
Content-Type: message/disposition-notification\r
\r
Reporting-UA: target.example; Outlook\r
Final-Recipient: rfc822; dana@target.example\r
Disposition: automatic-action/MDN-sent-automatically; displayed\r
\r
--mdn-boundary--\r
";

/// An abuse report. `complaint_ingest` owns it and suppresses on it; claiming
/// it here would take a complaint away from the job that acts on it.
const FEEDBACK_REPORT: &str = "\
Return-Path: <fbl@feedback.example>\r
From: complaints@feedback.example\r
To: fbl@acme.com\r
Subject: FW: complaint about message from 203.0.113.10\r
Message-ID: <arf-1@feedback.example>\r
Date: Thu, 16 Nov 2023 12:10:00 +0000\r
Content-Type: multipart/report; report-type=feedback-report;\r
\tboundary=\"arf-boundary\"\r
MIME-Version: 1.0\r
\r
--arf-boundary\r
Content-Type: text/plain; charset=\"us-ascii\"\r
\r
This is an email abuse report for an email message received on 16 Nov 2023.\r
\r
--arf-boundary\r
Content-Type: message/feedback-report\r
\r
Feedback-Type: abuse\r
User-Agent: SomeGenerator/1.0\r
Version: 1\r
Original-Mail-From: bounces+c1s2@acme.com\r
\r
--arf-boundary\r
Content-Type: message/rfc822\r
\r
From: Amy <amy@acme.com>\r
To: dana@target.example\r
Message-ID: <step1-abc@acme.com>\r
\r
--arf-boundary--\r
";

// ── Harness ─────────────────────────────────────────────────────────────────

fn parse(raw: &str) -> ParsedMessage {
    ParsedMessage::parse(raw.as_bytes(), Sanitizer::safe())
        .unwrap_or_else(|error| panic!("the fixture is not a parseable message: {error}"))
}

/// What the IMAP sync hands the job: the parsed message, plus the three report
/// fields the gate needs and `InboundMessage` has nowhere to put.
fn payload(raw: &str) -> IngestPayload {
    let parsed = parse(raw);
    let message = InboundMessage {
        message_id: parsed.message_id.clone(),
        from_email: parsed
            .from
            .first()
            .map(|address| address.address.clone())
            .unwrap_or_default(),
        to_emails: parsed
            .to
            .iter()
            .map(|address| address.address.clone())
            .collect(),
        return_path: parsed.return_path.clone(),
        auto_submitted: parsed.auto_submitted.clone(),
        text_body: parsed.text_body.clone(),
        is_dsn: parsed.is_dsn(),
        is_arf: parsed.is_arf(),
        ..InboundMessage::default()
    };
    IngestPayload {
        workspace_id: WorkspaceId::new(),
        message,
        delivery_status: parsed.delivery_status.clone(),
        original_headers: parsed.original_headers.clone(),
        content_type: parsed.content_type.clone(),
        // Never set in this file: every fixture here is a bounce or a reply,
        // and the ARF route is `tests/complaint_route_gate.rs`. Left explicit
        // rather than `..Default::default()` so a new report field cannot be
        // silently omitted from the payload these tests reason about.
        feedback_report: None,
    }
}

/// The borrowed view [`bounce_dsn::detect`] reads, straight off a payload.
fn signals(payload: &IngestPayload) -> Signals<'_> {
    Signals {
        delivery_status: payload.delivery_status.as_deref(),
        content_type: payload.content_type.as_deref(),
        return_path: payload.message.return_path.as_deref(),
        from: Some(payload.message.from_email.as_str()),
        text_body: payload.message.text_body.as_deref(),
    }
}

fn evidence(raw: &str) -> Option<Evidence> {
    let payload = payload(raw);
    let ours = bounce_dsn::our_addresses(&payload.message);
    bounce_dsn::detect(&signals(&payload), &ours)
}

/// A context whose pool has never connected and cannot: port 1, 50 ms acquire
/// timeout. Any code path that touches the database fails fast and visibly,
/// which is exactly what makes "did not touch the database" testable.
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

// ── Detection: what is claimed, and what is left alone ──────────────────────

#[test]
fn a_conformant_report_is_read_from_its_delivery_status_part() {
    let Some(Evidence::Report(report)) = evidence(CONFORMANT_HARD) else {
        panic!("a message/delivery-status part is a conformant report");
    };
    let failures: Vec<_> = report.failures().collect();
    assert_eq!(failures.len(), 1);

    let verdict = failures[0]
        .verdict()
        .expect("a failed action has a verdict");
    let schema = bounce_repo::schema_class(&verdict).expect("5.1.1 is a bounce this schema holds");
    assert_eq!(schema.class, "hard");
    assert!(schema.suppresses_recipient);
    assert!(!schema.retryable);
    // Conformant evidence is not hedged. `unconfirmed` is for the heuristic
    // path, and setting it here would understate a fact the remote MTA stated.
    assert!(!schema.unconfirmed);
}

#[test]
fn a_delayed_report_is_claimed_and_is_not_a_bounce() {
    // Both halves matter. Claimed, because a delay warning is not a reply and
    // must not open a thread. Not a bounce, because delivery is still being
    // attempted and suppressing on it burns a reachable lead.
    let Some(Evidence::Report(report)) = evidence(DELAYED) else {
        panic!("a delay warning is still a delivery report and is still claimed");
    };
    assert!(report.is_delay_only());
    assert_eq!(report.failures().count(), 0);
}

#[test]
fn over_quota_is_recorded_soft_and_never_suppresses() {
    let Some(Evidence::Report(report)) = evidence(SOFT_OVER_QUOTA) else {
        panic!("Action: failed with a 4.2.2 is a report");
    };
    let failures: Vec<_> = report.failures().collect();
    assert_eq!(failures.len(), 1);

    let verdict = failures[0]
        .verdict()
        .expect("a failed action has a verdict");
    let schema = bounce_repo::schema_class(&verdict).expect("over quota is a bounce");
    assert_eq!(schema.class, "soft");
    assert!(
        !schema.suppresses_recipient,
        "a full mailbox is emptied; suppressing it forever deletes a real prospect: {schema:?}"
    );
}

#[test]
fn a_report_with_no_report_type_parameter_is_still_recovered() {
    // The malformed majority. `multipart/report` with no parameter, no
    // machine-readable part, and the codes only in prose.
    let Some(Evidence::Recovered(found)) = evidence(REPORT_WITHOUT_REPORT_TYPE) else {
        panic!("a multipart/report with no report-type is a candidate, not a reply");
    };
    assert_eq!(
        found
            .recipient
            .as_ref()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("gone@example.org"),
        "the recipient must come off the rejection line, not off our own return path",
    );
    let schema = bounce_repo::schema_class(&found.verdict()).expect("5.1.1 is a bounce");
    assert_eq!(schema.class, "hard");
}

#[test]
fn a_prose_only_daemon_bounce_is_recovered() {
    let Some(Evidence::Recovered(found)) = evidence(PROSE_ONLY_BOUNCE) else {
        panic!("a mailer-daemon message quoting a 5.1.1 is a bounce");
    };
    assert_eq!(
        found
            .recipient
            .as_ref()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("dana@example.net")
    );
    // The correlation rung this path can still offer: our own id, quoted back
    // in the prose. It must not be the recipient address, which is also
    // spelled `<…>` on the line above.
    assert_eq!(
        found.original_message_id.as_deref(),
        Some("<step7-xyz@acme.com>"),
    );
}

#[test]
fn an_out_of_office_stays_a_reply() {
    // The regression this gate is one bad heuristic away from causing: an
    // auto-reply has `Return-Path: <>` too, and claiming it would silently
    // delete a real reply from the operator's inbox.
    assert!(
        evidence(OUT_OF_OFFICE).is_none(),
        "an out-of-office carries a null return path and is not a bounce",
    );
}

#[test]
fn a_human_reply_is_never_touched() {
    assert!(evidence(HUMAN_REPLY).is_none());
}

#[test]
fn a_read_receipt_is_not_a_delivery_report() {
    assert!(!bounce_dsn::is_delivery_report_type(Some(
        "multipart/report; report-type=disposition-notification; boundary=x"
    )));
    assert!(
        evidence(READ_RECEIPT).is_none(),
        "an MDN is a read receipt; diverting it hides a delivered message",
    );
}

#[test]
fn an_abuse_report_belongs_to_the_complaint_job() {
    assert!(!bounce_dsn::is_delivery_report_type(Some(
        "multipart/report; report-type=feedback-report; boundary=x"
    )));
    assert!(
        evidence(FEEDBACK_REPORT).is_none(),
        "claiming an ARF here would take a complaint away from the job that suppresses on it",
    );
}

#[test]
fn every_bounce_shape_in_the_corpus_is_claimed_and_every_reply_shape_is_not() {
    // The property, stated once over the whole corpus: exactly the delivery
    // reports are diverted. A future change that widens detection until it
    // swallows a reply, or narrows it until it drops a bounce, fails here.
    for raw in [
        CONFORMANT_HARD,
        DELAYED,
        SOFT_OVER_QUOTA,
        REPORT_WITHOUT_REPORT_TYPE,
        PROSE_ONLY_BOUNCE,
    ] {
        assert!(
            evidence(raw).is_some(),
            "a bounce was left on the reply path"
        );
    }
    for raw in [OUT_OF_OFFICE, HUMAN_REPLY, READ_RECEIPT, FEEDBACK_REPORT] {
        assert!(evidence(raw).is_none(), "a reply was diverted as a bounce");
    }
}

// ── The gate, in the handler, ahead of storage ──────────────────────────────

#[tokio::test]
async fn a_delayed_report_ends_the_job_without_a_thread_a_row_or_a_classification() {
    // This is the ordering proof. The pool cannot connect, so *any* database
    // work — storing the message, recording a bounce, enqueuing the classifier
    // — surfaces as a retryable error. A clean `NoOp` therefore means the gate
    // ran first and nothing downstream ran at all.
    let payload = payload(DELAYED);
    let outcome = IngestHandler
        .execute(&unreachable_ctx(), &envelope(&payload))
        .await
        .expect("a delay warning must not fail the job");
    assert_eq!(
        outcome,
        Outcome::NoOp("delayed dsn: delivery is still being attempted"),
    );
}

#[tokio::test]
async fn an_ordinary_reply_reaches_storage_and_a_bounce_does_not() {
    // The contrast that gives the test above its meaning: an ordinary reply
    // does go on to the inbox service, and fails there because there is no
    // database. If this ever stopped failing, the test above would be proving
    // nothing.
    let payload = payload(HUMAN_REPLY);
    let error = IngestHandler
        .execute(&unreachable_ctx(), &envelope(&payload))
        .await
        .expect_err("a reply must reach storage, which is unreachable here");
    assert!(error.is_retryable());
    assert!(
        error.code().starts_with("database"),
        "a reply failed somewhere other than the database: {error:?}",
    );
}

#[tokio::test]
async fn a_hard_bounce_is_claimed_and_carried_to_the_recorder() {
    // What a database-less environment can honestly prove about the recorder:
    // the gate claims the message and then asks for a connection, which means
    // it is wired to `tp_db::repo::bounce::record` and not to a hole. It does
    // **not** prove a row; that needs Postgres and is asserted elsewhere.
    for raw in [CONFORMANT_HARD, PROSE_ONLY_BOUNCE] {
        let payload = payload(raw);
        let error = IngestHandler
            .execute(&unreachable_ctx(), &envelope(&payload))
            .await
            .expect_err("correlating a bounce needs the database");
        assert!(
            error.is_retryable(),
            "a bounce lost to an unreachable database must be retried, not dead-lettered",
        );
        assert!(
            error.code().starts_with("database"),
            "the gate stopped somewhere other than the database: {error:?}",
        );
    }
}

#[tokio::test]
async fn a_malformed_payload_from_an_older_producer_still_deserialises() {
    // The three report fields are `#[serde(default)]` precisely so a producer
    // written before they existed does not dead-letter every inbound message.
    // Without them the gate cannot see a conformant report — so this asserts
    // the compatibility, and asserts what it costs.
    let mut value = serde_json::to_value(payload(CONFORMANT_HARD)).expect("serialises");
    let object = value.as_object_mut().expect("a payload is an object");
    object.remove("delivery_status");
    object.remove("original_headers");
    object.remove("content_type");

    let older: IngestPayload = serde_json::from_value(value).expect("older payloads still parse");
    assert!(older.delivery_status.is_none());

    // And it is still caught, by the heuristic path reading the human-readable
    // part. Detection degrades; it does not disappear.
    let ours = bounce_dsn::our_addresses(&older.message);
    assert!(
        matches!(
            bounce_dsn::detect(&signals(&older), &ours),
            Some(Evidence::Recovered(_))
        ),
        "a producer that sends no report parts must still not leak a bounce into the inbox",
    );
}
