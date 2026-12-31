//! The tick that turns an enrolment into a due send — and into a queued job.
//!
//! # The gap this covers
//!
//! `send.email` was enqueued **nowhere** outside `jobs/registry.rs`'s own
//! tests. `campaign.tick` decided lifecycle transitions and refills and then
//! returned, so a campaign could be `active`, have a published sequence, have
//! enrolled leads, and produce an empty queue for ever. The planning half of
//! the tick is what closes that loop, and the queue contract it produces is
//! what this file pins down:
//!
//! * one `send.email` per `scheduled_send`, dated at the instant the send is
//!   due rather than at the instant it was planned;
//! * `lock_key = mailbox:<uuid>`, so two sends from one mailbox never open two
//!   sockets at once and the minimum-gap term means something;
//! * `dedupe_key = send.email:<scheduled_send_id>`, so a re-plan collapses onto
//!   the queued job rather than adding a second one;
//! * a payload of **identifiers only**, which is the same rule the send handler
//!   states: a payload carrying a rendered body is a snapshot, and a snapshot
//!   goes stale between planning and running.
//!
//! Everything here runs without a database. Nothing in this file opens a
//! socket, and nothing in it demonstrates that a message was delivered.
//!
//! # What is still not proven
//!
//! **The closed loop.** Enrol, tick, then read one row out of `scheduled_send`
//! and one out of `job`: that is the assertion this file most wants, and it
//! exists nowhere. It needs a fixture — workspace, mailbox, published sequence,
//! lead — that the suite does not yet build.
//!
//! This is recorded here rather than in a test because it used to be recorded
//! in one. `enrol_then_tick_leaves_one_outbox_row_and_one_queued_send` was
//! `#[ignore]`d and called `require_database_url`, which made it look like a
//! migrated database test, so CI's `database` job selected it — and its body
//! only printed a note, which libtest captured. It reported `ok` for a loop it
//! never ran.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use chrono::{DateTime, NaiveTime, Utc};
use tp_app::jobs::send_email::SendEmailPayload;
use tp_app::jobs::send_email::campaign_tick::{
    LEADS_PER_TICK, PlanTally, TickReport, due_after, recipient_esp, send_job, sender_esp,
};
use tp_app::services::campaign::{Schedule, SendWindow, Tz};
use tp_db::repo::sequence::SequenceStepRow;
use tp_domain::ids::{
    CampaignId, MailboxId, ScheduledSendId, SequenceStepId, SequenceVersionId, TrackId, WorkspaceId,
};

fn at(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("a valid instant")
        .with_timezone(&Utc)
}

fn time(hour: u32, minute: u32) -> NaiveTime {
    NaiveTime::from_hms_opt(hour, minute, 0).expect("a valid time")
}

/// Weekdays, 09:00–17:00, in one zone. The shape most campaigns want.
fn business_hours(tz: Tz) -> Schedule {
    Schedule::new(
        vec![SendWindow::weekdays(tz, time(9, 0), time(17, 0))],
        BTreeSet::new(),
    )
}

/// An email step with a delay on the edge into it.
fn email_step(position: i16, delay_days: i32, basis: &str) -> SequenceStepRow {
    SequenceStepRow {
        id: SequenceStepId::new(),
        sequence_version_id: SequenceVersionId::new(),
        track_id: TrackId::new(),
        position,
        kind: "email".to_owned(),
        enabled: true,
        delay_days,
        delay_hours: 0,
        delay_minutes: 0,
        delay_day_basis: basis.to_owned(),
        thread_under_step_id: None,
        task_title: None,
        task_instructions: None,
        task_channel: None,
        task_due_in_days: None,
        task_assignee_strategy: None,
        task_timeout_days: 0,
        branch_combinator: None,
        branch_true_track_id: None,
        branch_on_unmatched: "continue".to_owned(),
        goal_lead_label_id: None,
        goal_exits_lead: false,
        exit_reason: None,
        webhook_url: None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The queue contract
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_planned_send_produces_a_send_email_job_due_when_the_send_is_due() {
    // Not "due now". A send planned at 09:00 for 14:30 must sit in the queue
    // until 14:30, or the pacing, the window and the minimum gap are all
    // decoration and the worker discovers them one deferral at a time.
    let scheduled_for = at("2026-01-05T14:30:00Z");
    let job = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        ScheduledSendId::new(),
        MailboxId::new(),
        scheduled_for,
    );
    assert_eq!(job.kind, "send.email");
    assert_eq!(job.run_at, scheduled_for);
}

#[test]
fn the_job_belongs_to_the_campaigns_workspace() {
    let workspace = WorkspaceId::new();
    let job = send_job(
        workspace,
        CampaignId::new(),
        ScheduledSendId::new(),
        MailboxId::new(),
        at("2026-01-05T09:00:00Z"),
    );
    assert_eq!(
        job.workspace_id,
        Some(workspace),
        "a send always belongs to a tenant; the handler refuses one that does not"
    );
}

#[test]
fn two_sends_from_one_mailbox_serialise_and_two_mailboxes_do_not() {
    // `job_running_lock_idx` is unique on `lock_key` where status = 'running'.
    // Sharing the key per mailbox is what makes "one socket per mailbox at a
    // time" true fleet-wide rather than per worker.
    let mailbox = MailboxId::new();
    let first = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        ScheduledSendId::new(),
        mailbox,
        at("2026-01-05T09:00:00Z"),
    );
    let second = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        ScheduledSendId::new(),
        mailbox,
        at("2026-01-05T09:05:00Z"),
    );
    assert_eq!(first.lock_key, Some(format!("mailbox:{mailbox}")));
    assert_eq!(first.lock_key, second.lock_key);

    let elsewhere = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        ScheduledSendId::new(),
        MailboxId::new(),
        at("2026-01-05T09:00:00Z"),
    );
    assert_ne!(
        first.lock_key, elsewhere.lock_key,
        "different mailboxes must send concurrently, or a fleet of forty sends like one"
    );
}

#[test]
fn re_planning_one_send_collapses_onto_the_job_already_queued_for_it() {
    // `job_dedupe_idx` is unique on `dedupe_key` where status = 'queued'. The
    // key is the outbox row, not the lead and not the step: the outbox row is
    // the thing that gets executed exactly once.
    let send = ScheduledSendId::new();
    let first = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        send,
        MailboxId::new(),
        at("2026-01-05T09:00:00Z"),
    );
    let again = send_job(
        WorkspaceId::new(),
        CampaignId::new(),
        send,
        MailboxId::new(),
        at("2026-01-05T09:00:00Z"),
    );
    assert_eq!(first.dedupe_key, Some(format!("send.email:{send}")));
    assert_eq!(first.dedupe_key, again.dedupe_key);
    assert!(
        first
            .dedupe_key
            .as_deref()
            .is_some_and(|key| key.len() <= 200),
        "`job.dedupe_key` is CHECKed at 200 characters"
    );
    assert!(
        first
            .lock_key
            .as_deref()
            .is_some_and(|key| key.len() <= 200),
        "`job.lock_key` is CHECKed at 200 characters"
    );
}

#[test]
fn the_payload_is_exactly_what_the_send_handler_deserialises() {
    // The seam that would otherwise fail only at runtime, once, in production,
    // as `send_payload_invalid` on every queued send at the same moment.
    let send = ScheduledSendId::new();
    let campaign = CampaignId::new();
    let mailbox = MailboxId::new();
    let job = send_job(
        WorkspaceId::new(),
        campaign,
        send,
        mailbox,
        at("2026-01-05T09:00:00Z"),
    );
    let parsed: SendEmailPayload =
        serde_json::from_value(job.payload.clone()).expect("the handler's payload type");
    assert_eq!(parsed.scheduled_send_id, send);
    assert_eq!(parsed.campaign_id, campaign);
    assert_eq!(parsed.mailbox_id, mailbox);

    let object = job.payload.as_object().expect("an object");
    assert_eq!(object.len(), 3, "identifiers only");
    assert!(!object.contains_key("subject"));
    assert!(!object.contains_key("body_html"));
}

// ─────────────────────────────────────────────────────────────────────────────
// When the next step falls due
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_three_day_wait_on_a_weekdays_campaign_means_three_sending_days() {
    // `sending_days` is the default and the honest unit. Counting calendar days
    // here would schedule the follow-up on a Sunday, where it would be deferred
    // by the window and arrive Monday morning with two days of drift nobody
    // asked for.
    let schedule = business_hours(Tz::UTC);
    let thursday = at("2026-01-08T10:00:00Z");
    let step = email_step(2, 3, "sending_days");
    let due = due_after(&schedule, thursday, &step).expect("an open minute exists");
    assert_eq!(
        due.to_rfc3339(),
        "2026-01-13T09:00:00+00:00",
        "Thu + 3 sending days is the following Tuesday, at the window's open"
    );
}

#[test]
fn a_calendar_day_wait_says_what_it_means_and_is_still_snapped_into_the_window() {
    let schedule = business_hours(Tz::UTC);
    let friday = at("2026-01-09T16:00:00Z");
    let step = email_step(2, 2, "calendar_days");
    let due = due_after(&schedule, friday, &step).expect("an open minute exists");
    // Friday + 2 calendar days is Sunday 16:00, which is closed; the next open
    // minute is Monday at 09:00. The delay is honoured *and* the window is.
    assert_eq!(due.to_rfc3339(), "2026-01-12T09:00:00+00:00");
}

#[test]
fn a_step_with_no_delay_is_due_at_the_next_open_minute_rather_than_immediately() {
    let schedule = business_hours(Tz::UTC);
    let saturday = at("2026-01-10T12:00:00Z");
    let step = email_step(2, 0, "sending_days");
    let due = due_after(&schedule, saturday, &step).expect("an open minute exists");
    assert_eq!(due.to_rfc3339(), "2026-01-12T09:00:00+00:00");
}

#[test]
fn a_campaign_with_no_configured_window_has_no_next_due_instant() {
    // `Schedule::is_empty` documents the reading: an empty window set is a
    // schedule that was never configured, and the safe answer is silence. The
    // planner reads the same thing and plans nothing.
    let schedule = Schedule::default();
    let step = email_step(2, 1, "sending_days");
    assert!(due_after(&schedule, at("2026-01-05T09:00:00Z"), &step).is_none());
}

#[test]
fn the_delay_is_reckoned_in_the_campaigns_own_zone() {
    // A Berlin campaign's "next day" is not UTC's. Getting this wrong sends a
    // European operator's follow-up an hour before their window opens, where it
    // is deferred, which looks like the scheduler being broken.
    let schedule = business_hours(Tz::Europe__Berlin);
    let step = email_step(2, 1, "sending_days");
    let due = due_after(&schedule, at("2026-01-05T10:00:00Z"), &step).expect("an open minute");
    assert_eq!(
        due.to_rfc3339(),
        "2026-01-06T08:00:00+00:00",
        "09:00 Berlin in January is 08:00 UTC"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// ESP classification: what it knows, and what it refuses to guess
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_recipient_on_a_host_the_table_names_is_classified() {
    assert_eq!(
        recipient_esp("ada@outlook.com").as_deref(),
        Some("microsoft")
    );
    assert_eq!(recipient_esp("ada@yahoo.com").as_deref(), Some("yahoo"));
}

#[test]
fn a_recipient_we_cannot_classify_matches_nothing_rather_than_being_guessed() {
    // The safe direction. `rotate` treats `None` as unmatchable and the planner
    // drops the matching requirement for that lead, so an unclassified
    // recipient sends unmatched instead of waiting for a match that cannot
    // arrive. Guessing that an unfamiliar host is Google, and routing a whole
    // campaign accordingly, is worse than routing at random.
    assert_eq!(recipient_esp("ada@some-agency.example"), None);
    assert_eq!(recipient_esp("ada@"), None);
    assert_eq!(recipient_esp("not-an-address"), None);
}

#[test]
fn a_security_gateway_is_not_a_match() {
    // The mailbox behind Mimecast could be anything, and the gateway is what
    // decides delivery. Pairing a sender with the gateway is not ESP matching.
    assert_eq!(recipient_esp("ada@mimecast.com"), None);
    assert_eq!(recipient_esp("ada@pphosted.com"), None);
}

#[test]
fn a_mailboxs_esp_comes_from_the_credential_it_connects_with() {
    // A Google Workspace mailbox on a custom domain is on Google, whatever its
    // domain's suffix says. Reading the domain alone would classify it as
    // unknown and switch matching off for a fleet that could match perfectly.
    assert_eq!(
        sender_esp("google_oauth", "acme-agency.example").as_deref(),
        Some("google")
    );
    assert_eq!(
        sender_esp("google_app_password", "acme-agency.example").as_deref(),
        Some("google")
    );
    assert_eq!(
        sender_esp("microsoft_oauth", "acme-agency.example").as_deref(),
        Some("microsoft")
    );
}

#[test]
fn a_plain_smtp_mailbox_is_classified_from_its_host_or_not_at_all() {
    assert_eq!(
        sender_esp("imap_smtp", "outlook.com").as_deref(),
        Some("microsoft")
    );
    assert_eq!(sender_esp("imap_smtp", "acme-agency.example"), None);
    assert_eq!(sender_esp("smtp_relay_imap", ""), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// The report
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_tick_that_planned_a_send_is_not_a_no_op() {
    // Before this, a tick whose only work was placing sends reported
    // `Outcome::NoOp("nothing was due")` — which is exactly the log line an
    // operator would read while the queue filled up.
    let report = TickReport {
        plan: PlanTally {
            considered: 4,
            planned: 4,
            ..PlanTally::default()
        },
        ..TickReport::default()
    };
    assert!(!report.is_noop());
}

#[test]
fn a_tick_that_only_looked_is_a_no_op() {
    let report = TickReport {
        plan: PlanTally {
            considered: 12,
            waiting: 12,
            ..PlanTally::default()
        },
        ..TickReport::default()
    };
    assert!(
        report.is_noop(),
        "twelve leads waiting on sends already queued is the system working, not work"
    );
}

#[test]
fn stopping_a_suppressed_lead_counts_as_work() {
    // It is a write, and it is the one an operator most needs to see: somebody
    // unsubscribed between enrolment and the tick and was taken out before the
    // follow-up went.
    let report = TickReport {
        plan: PlanTally {
            considered: 1,
            suppressed: 1,
            ..PlanTally::default()
        },
        ..TickReport::default()
    };
    assert!(!report.is_noop());
}

#[test]
fn the_per_tick_ceiling_is_a_batch_size_and_not_a_campaign_size() {
    const { assert!(LEADS_PER_TICK > 0) }
    const {
        assert!(
            LEADS_PER_TICK <= 1_000,
            "`due_leads` clamps its limit at 1,000; a larger constant would silently not apply"
        );
    }
}
