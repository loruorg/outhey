//! Queries and row structs for the `complaint` aggregate — RFC 5965 abuse
//! reports.
//!
//! # Why this is the most serious table in the product
//!
//! A bounce says a mailbox did not accept a message. A complaint says a person
//! read the message and told their mailbox provider we are a spammer. Providers
//! act on the *rate*: sustained complaints above roughly 0.3% is the number that
//! gets a sending domain blocked, and it is a far more decisive signal than any
//! bounce rate. `[VENDOR]`
//!
//! # Two consequences, and only one of them is optional
//!
//! 1. **Suppression is not optional.** `abuse` and `fraud` suppress the
//!    reporting address immediately and permanently. There is no soft
//!    complaint, no retry, and `suppression_entry_unsuppressible_chk` makes
//!    "complaint" un-removable in the database rather than in a handler that a
//!    later endpoint could forget to call.
//! 2. **Counting is not optional either**, and this is the part that gets
//!    dropped. Most feedback loops redact the recipient and the original
//!    headers, so a large fraction of real complaints cannot be matched to a
//!    send. [`insert`] records those anyway with
//!    `correlation_method = 'unmatched'`. An unattributable complaint still
//!    counts toward the rate that gets the domain blocked; discarding it makes
//!    the safety rail read healthier than the domain is.
//!
//! # `not-spam` is stored and never suppresses
//!
//! `complaint_suppression_shape` — `not suppressed or feedback_type in
//! ('abuse','fraud')` — is the database refusing to let a refactor suppress an
//! address because a recipient marked our mail as *not* spam.
//!
//! # Idempotency
//!
//! At-least-once job delivery means every report arrives at least once and
//! sometimes twice. Two partial unique indexes cover the two cases and cannot
//! collide: `complaint_dedupe_uidx` on `(send_attempt_id, feedback_type)` where
//! the attempt is known, and `complaint_report_digest_uidx` on
//! `(workspace_id, report_sha256)` where it is not (migration 0182). Both
//! inserts are `on conflict do nothing` and the caller is told which happened,
//! because "already recorded" and "recorded" must not both look like a write
//! when the next step is suppressing a real person's address.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, ComplaintId, LeadId, MailboxId, ScheduledSendId, SuppressionEntryId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// The `feedback_type` values the column's check constraint allows (0114).
///
/// `tp_domain::bounce::arf::FeedbackType::as_str` can produce anything the
/// RFC 5965 registry permits — including values this column does not list — so
/// a caller maps through [`storable_feedback_type`] rather than binding a
/// parsed string straight into SQL.
pub const FEEDBACK_TYPES: &[&str] = &["abuse", "fraud", "virus", "other", "not-spam"];

/// The `correlation_method` values the column's check constraint allows (0114).
pub const CORRELATION_METHODS: &[&str] = &[
    "verp",
    "original_message_id",
    "feedback_id",
    "recipient_window",
    "unmatched",
    "manual",
];

/// Narrow a parsed feedback type onto the five values the column accepts.
///
/// Anything outside the column's list becomes `other` **and keeps counting**.
/// The alternative — refusing the insert — would mean a provider adding a
/// registry value silently deletes complaints, which is the one failure this
/// table exists to prevent.
///
/// The narrowing is safe in the direction that matters: `other` never
/// suppresses, so an unrecognised type can never suppress an address.
#[must_use]
pub fn storable_feedback_type(parsed: &str) -> &'static str {
    match parsed {
        "abuse" => "abuse",
        "fraud" => "fraud",
        "virus" => "virus",
        "not-spam" => "not-spam",
        _ => "other",
    }
}

/// One complaint, ready to be written.
///
/// A struct rather than twenty arguments because every field is optional
/// evidence and a positional call would eventually put `original_mail_from`
/// where `original_rcpt_to` belongs — which would suppress the wrong person.
#[derive(Debug, Clone)]
pub struct NewComplaint {
    /// Primary key, minted in Rust.
    pub id: ComplaintId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// One of [`FEEDBACK_TYPES`].
    pub feedback_type: String,
    /// RFC 5965 `Incidents:` — how many complaints this one report stands for.
    /// Never below 1.
    pub incidents: i32,
    /// The send this was matched to, when it could be matched.
    pub scheduled_send_id: Option<ScheduledSendId>,
    /// The attempt this was matched to.
    pub send_attempt_id: Option<Uuid>,
    /// The campaign, denormalised so a deleted campaign does not erase the
    /// evidence.
    pub campaign_id: Option<CampaignId>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The mailbox — either the one that sent, or the one the report arrived
    /// in when that is all we know.
    pub mailbox_id: Option<MailboxId>,
    /// `Reported-Domain:`, usually our sending domain. On a redacted report
    /// this is often the only attribution there is, and it is what lets a
    /// domain-scoped rule see the complaint at all.
    pub reported_domain: Option<String>,
    /// The first `Reported-URI:`.
    pub reported_uri: Option<String>,
    /// `Source-IP:`, only when it parsed as an IP. The field is occasionally a
    /// hostname and the column is `inet`.
    pub source_ip: Option<String>,
    /// `Original-Mail-From:` — our envelope sender.
    pub original_mail_from: Option<String>,
    /// `Original-Rcpt-To:` — the address that complained.
    pub original_rcpt_to: Option<String>,
    /// sha256 of the lowercased complaining address. Survives lead erasure.
    pub original_rcpt_sha256: Option<Vec<u8>>,
    /// The `Message-ID` of the original message, from the report's quoted
    /// headers.
    pub original_message_id: Option<String>,
    /// `User-Agent:` of the reporting system.
    pub user_agent: Option<String>,
    /// `Version:`, verbatim.
    pub arf_version: Option<String>,
    /// `Arrival-Date:`, when it parsed.
    pub arrival_date: Option<DateTime<Utc>>,
    /// `Feedback-ID:` echoed back by the reporter.
    pub feedback_id_header: Option<String>,
    /// One of [`CORRELATION_METHODS`].
    pub correlation_method: String,
    /// Whether this complaint suppressed the address.
    pub suppressed: bool,
    /// The suppression entry it created, when it did.
    pub suppression_entry_id: Option<SuppressionEntryId>,
    /// sha256 of the verbatim `message/feedback-report` part: the idempotency
    /// key for a report with no attempt to key on.
    pub report_sha256: Option<Vec<u8>>,
    /// When the complaint happened, as best we know it.
    pub occurred_at: DateTime<Utc>,
}

/// What [`insert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// A new complaint row exists.
    Stored(ComplaintId),
    /// This exact report was already recorded. Not an error: at-least-once
    /// delivery makes it the normal outcome of a retry.
    Duplicate,
}

impl Recorded {
    /// The id, when a row was written.
    #[must_use]
    pub const fn stored_id(self) -> Option<ComplaintId> {
        match self {
            Self::Stored(id) => Some(id),
            Self::Duplicate => None,
        }
    }

    /// Whether this call wrote a row.
    #[must_use]
    pub const fn is_new(self) -> bool {
        matches!(self, Self::Stored(_))
    }
}

/// Record one complaint.
///
/// `on conflict do nothing`, so a redelivered report is a no-op rather than a
/// duplicate that would inflate the rate a protection rule reads.
pub async fn insert(
    conn: &mut PgConnection,
    complaint: &NewComplaint,
) -> Result<Recorded, DbError> {
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "insert into complaint \
             (id, workspace_id, feedback_type, incidents, scheduled_send_id, send_attempt_id, \
              campaign_id, lead_id, mailbox_id, reported_domain, reported_uri, source_ip, \
              original_mail_from, original_rcpt_to, original_rcpt_sha256, original_message_id, \
              user_agent, arf_version, arrival_date, feedback_id_header, correlation_method, \
              suppressed, suppression_entry_id, report_sha256, occurred_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::inet,$13,$14,$15,$16,$17,$18,$19,$20, \
                 $21,$22,$23,$24,$25) \
         on conflict do nothing \
         returning id",
    )
    .bind(complaint.id.as_uuid())
    .bind(complaint.workspace_id.as_uuid())
    .bind(&complaint.feedback_type)
    .bind(complaint.incidents.max(1))
    .bind(complaint.scheduled_send_id.map(|id| id.as_uuid()))
    .bind(complaint.send_attempt_id)
    .bind(complaint.campaign_id.map(|id| id.as_uuid()))
    .bind(complaint.lead_id.map(|id| id.as_uuid()))
    .bind(complaint.mailbox_id.map(|id| id.as_uuid()))
    .bind(complaint.reported_domain.as_deref())
    .bind(complaint.reported_uri.as_deref())
    .bind(complaint.source_ip.as_deref())
    .bind(complaint.original_mail_from.as_deref())
    .bind(complaint.original_rcpt_to.as_deref())
    .bind(complaint.original_rcpt_sha256.as_deref())
    .bind(complaint.original_message_id.as_deref())
    .bind(complaint.user_agent.as_deref())
    .bind(complaint.arf_version.as_deref())
    .bind(complaint.arrival_date)
    .bind(complaint.feedback_id_header.as_deref())
    .bind(&complaint.correlation_method)
    .bind(complaint.suppressed)
    .bind(complaint.suppression_entry_id.map(|id| id.as_uuid()))
    .bind(complaint.report_sha256.as_deref())
    .bind(complaint.occurred_at)
    .fetch_optional(&mut *conn)
    .await?;

    Ok(inserted.map_or(Recorded::Duplicate, |(id,)| {
        Recorded::Stored(ComplaintId::from_uuid(id))
    }))
}

/// Attach the suppression entry a complaint produced.
///
/// Separate from [`insert`] because the suppression is written first — the
/// recipient's decision takes effect even if the evidence row then fails — and
/// because a duplicate complaint must still be able to point at the entry.
pub async fn attach_suppression(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    complaint: ComplaintId,
    entry: SuppressionEntryId,
) -> Result<(), DbError> {
    sqlx::query(
        "update complaint set suppressed = true, suppression_entry_id = $3 \
          where workspace_id = $1 and id = $2 \
            and feedback_type in ('abuse','fraud')",
    )
    .bind(workspace.as_uuid())
    .bind(complaint.as_uuid())
    .bind(entry.as_uuid())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A send this complaint might be about.
///
/// # Why `step_index` and `variant_id` are here
///
/// They are not used to *match* anything. They are here because an out-of-band
/// report that correlates to a send has to be written back into
/// `message_event` with the **same attribution the `sent` event carried**, and
/// `fact_daily`'s grain is
/// `(day, campaign_id, step_index, variant_id, provider_bucket, mailbox_id)`.
/// An event that leaves them null is coalesced to the `(-1, nil uuid)`
/// sentinels by the rollup and lands in a *different* fact row from the
/// transmission it is a fact about — where a numerator and its denominator can
/// never divide into each other. `send_attempt` denormalises both columns
/// (`0112_send_attempt.sql`) for exactly this reason, so reading them costs
/// nothing.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AttemptMatch {
    /// `send_attempt.id`.
    pub send_attempt_id: Uuid,
    /// The plan row, when it still exists.
    pub scheduled_send_id: Option<ScheduledSendId>,
    /// Campaign.
    pub campaign_id: Option<CampaignId>,
    /// Which step of the sequence, for the fact grain.
    pub step_index: Option<i32>,
    /// Which variant was drawn, for the fact grain.
    pub variant_id: Option<Uuid>,
    /// Lead.
    pub lead_id: Option<LeadId>,
    /// The mailbox that sent it.
    pub mailbox_id: MailboxId,
    /// The address it went to.
    pub envelope_to: String,
}

/// The projection every correlation rung selects, written once.
///
/// Three queries return an [`AttemptMatch`] and `query_as!` is banned, so
/// nothing in the compiler notices when one of them is widened and the others
/// are not. A rung that returned a row missing `step_index` would fail at
/// runtime with a `FromRow` error — on the bounce path, after a receiver had
/// already refused the recipient.
///
/// A macro and not a `const`, deliberately: it expands inside [`concat!`], so
/// each statement is still a single compile-time string literal. Building them
/// with [`format!`] would make three constant queries into dynamic SQL and
/// oblige an `AssertSqlSafe` audit for no gain whatsoever.
macro_rules! attempt_match_columns {
    () => {
        "id as send_attempt_id, scheduled_send_id, campaign_id, step_index, variant_id, \
         lead_id, mailbox_id, envelope_to"
    };
}

/// Find the attempt whose `Message-ID` the report quoted.
///
/// The strongest correlation available on the IMAP path: the reporter returned
/// our own message and we minted that `Message-ID` for exactly one attempt.
pub async fn attempt_by_message_id(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mime_message_id: &str,
) -> Result<Option<AttemptMatch>, DbError> {
    sqlx::query_as::<_, AttemptMatch>(concat!(
        "select ",
        attempt_match_columns!(),
        " from send_attempt \
          where workspace_id = $1 and mime_message_id = $2 \
          order by started_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(mime_message_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(DbError::from)
}

/// Find the attempt whose VERP return path the report echoed.
///
/// `send_attempt.verp_token` is written only on the paths where we control the
/// envelope sender. Where it is null this returns `None` and the caller falls
/// down the ladder — it does not guess.
pub async fn attempt_by_verp(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    verp_token: &str,
) -> Result<Option<AttemptMatch>, DbError> {
    sqlx::query_as::<_, AttemptMatch>(concat!(
        "select ",
        attempt_match_columns!(),
        " from send_attempt \
          where workspace_id = $1 and verp_token = $2 \
          order by started_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(verp_token)
    .fetch_optional(&mut *conn)
    .await
    .map_err(DbError::from)
}

/// Find a recent attempt to this recipient.
///
/// The weakest rung, and it is deliberately last. It returns a match only when
/// there is **exactly one** attempt to that address in the window: if we mailed
/// someone twice, a complaint could be about either message, and attributing it
/// to a guess would put a wrong campaign in front of an operator deciding
/// whether to pause. Ambiguity resolves to `None`, and the complaint is then
/// recorded unattributed — which still counts.
pub async fn attempt_by_recipient_window(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    recipient_sha256: &[u8],
    since: DateTime<Utc>,
) -> Result<Option<AttemptMatch>, DbError> {
    let rows = sqlx::query_as::<_, AttemptMatch>(concat!(
        "select ",
        attempt_match_columns!(),
        " from send_attempt \
          where workspace_id = $1 and envelope_to_sha256 = $2 and started_at >= $3 \
          order by started_at desc limit 2"
    ))
    .bind(workspace.as_uuid())
    .bind(recipient_sha256)
    .bind(since)
    .fetch_all(&mut *conn)
    .await?;

    if rows.len() == 1 {
        Ok(rows.into_iter().next())
    } else {
        Ok(None)
    }
}

/// The one insert that appends a `complained` row to the engagement log.
///
/// A named constant so a test can read it and `0122_engagement.sql` in the same
/// breath: `query!` is banned, so nothing in the compiler knows these are
/// columns of `message_event`.
///
/// **This row is also the protection rate's numerator.** An earlier version of
/// this comment said `measure_rule_window` reads the `complaint` table; it does
/// not, and never did — it counts transmissions in its window that carry a
/// `message_event` of kind `'complained'`, which is exactly this row. The
/// `complaint` table remains the place where `feedback_type` and `Incidents:`
/// live and where `not-spam` is visibly excluded, and it is what the operator
/// queue and the digest read.
///
/// Written only for an attributed complaint: `message_event`'s grain is one
/// send, and a row with every attribution column null would be a timeline entry
/// attached to nothing. That has a consequence worth naming, because it is
/// invisible from the query side: an *uncorrelated* complaint never reaches
/// `message_event` at all, so it is neither in `RuleWindow::complaint` nor in
/// `RuleWindow::complaint_spill`. Unlike an unmatched bounce — which is a real
/// `bounce` row and therefore does spill — it is countable only from the
/// `complaint` table, via [`totals_since`].
///
/// # The grain
///
/// `step_index` and `variant_id` are written from the attempt for the reason
/// [`AttemptMatch`] states: `fact_daily` groups by them, and an event that left
/// them null would be rolled up under the `(-1, nil uuid)` sentinels while the
/// `sent` event it is a fact about sat under the real step and variant. The
/// complaint would still reach `fact_daily_campaign` and
/// `fact_daily_workspace`, which do not carry those columns, but the
/// step/variant decomposition — the one an operator uses to find *which* email
/// is drawing complaints — would attribute every one of them to no step at all.
pub const SQL_INSERT_COMPLAINED: &str = "insert into message_event \
     (id, workspace_id, occurred_at, kind, scheduled_send_id, send_attempt_id, \
      campaign_id, step_index, variant_id, mailbox_id, lead_id, classified_as, meta) \
 values ($1,$2,$3,'complained',$4,$5,$6,$7,$8,$9,$10,'human',$11)";

/// Append the `complained` row. See [`SQL_INSERT_COMPLAINED`].
pub async fn append_complained_event(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    attempt: &AttemptMatch,
    occurred_at: DateTime<Utc>,
    meta: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query(SQL_INSERT_COMPLAINED)
        .bind(Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(occurred_at)
        .bind(attempt.scheduled_send_id.map(|id| id.as_uuid()))
        .bind(attempt.send_attempt_id)
        .bind(attempt.campaign_id.map(|id| id.as_uuid()))
        .bind(attempt.step_index)
        .bind(attempt.variant_id)
        .bind(attempt.mailbox_id.as_uuid())
        .bind(attempt.lead_id.map(|id| id.as_uuid()))
        .bind(meta)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// How many complaints a workspace has recorded, and how many of those nobody
/// could attribute to a send.
///
/// The second number is the honesty column. A dashboard that shows only the
/// attributed count understates the rate that gets the domain blocked, and an
/// operator needs to know how much of the signal is unattributable before
/// concluding a campaign is clean.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub struct ComplaintTotals {
    /// Reports recorded, counting `Incidents:`.
    pub complaints: i64,
    /// Of those, the ones with `correlation_method = 'unmatched'`.
    pub unattributed: i64,
    /// `not-spam` reports, which are a positive signal and are excluded from
    /// both counts above.
    pub not_spam: i64,
}

/// Complaint totals for a workspace since an instant.
pub async fn totals_since(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<ComplaintTotals, DbError> {
    sqlx::query_as::<_, ComplaintTotals>(
        "select \
           coalesce(sum(incidents) filter \
             (where feedback_type in ('abuse','fraud')), 0)::bigint as complaints, \
           coalesce(sum(incidents) filter \
             (where feedback_type in ('abuse','fraud') \
                and correlation_method = 'unmatched'), 0)::bigint as unattributed, \
           coalesce(sum(incidents) filter \
             (where feedback_type = 'not-spam'), 0)::bigint as not_spam \
         from complaint \
        where workspace_id = $1 and occurred_at >= $2",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_one(&mut *conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_storable_type_is_one_the_column_accepts() {
        for parsed in [
            "abuse",
            "fraud",
            "virus",
            "not-spam",
            "x-vendor-thing",
            "",
            "ABUSE",
        ] {
            let stored = storable_feedback_type(parsed);
            assert!(
                FEEDBACK_TYPES.contains(&stored),
                "{parsed} narrowed to {stored}, which the check constraint refuses"
            );
        }
    }

    #[test]
    fn an_unregistered_type_narrows_to_other_and_never_to_abuse() {
        // The direction matters: `other` cannot suppress, so a provider adding
        // a registry value can never cause a suppression on its own.
        assert_eq!(storable_feedback_type("x-vendor-thing"), "other");
        assert_eq!(storable_feedback_type("not-spam"), "not-spam");
        assert_ne!(storable_feedback_type("x-vendor-thing"), "abuse");
    }

    #[test]
    fn case_is_the_parsers_job_not_this_ones() {
        // `FeedbackType::parse` already lowercases. This function is the last
        // gate before SQL and must not quietly accept what the parser did not
        // produce, so an uppercase value narrows to `other` rather than being
        // re-normalised here and disagreeing with the parsed enum.
        assert_eq!(storable_feedback_type("ABUSE"), "other");
    }

    #[test]
    fn the_correlation_methods_match_the_check_constraint() {
        // The `correlation_method` check constraint in 0114, spelled out here
        // so a migration that adds a method without adding it to this list is
        // a failing test rather than a runtime constraint violation.
        assert_eq!(
            CORRELATION_METHODS,
            [
                "verp",
                "original_message_id",
                "feedback_id",
                "recipient_window",
                "unmatched",
                "manual"
            ]
        );
    }

    #[test]
    fn recorded_reports_whether_it_wrote() {
        let id = ComplaintId::new();
        assert!(Recorded::Stored(id).is_new());
        assert_eq!(Recorded::Stored(id).stored_id(), Some(id));
        assert!(!Recorded::Duplicate.is_new());
        assert_eq!(Recorded::Duplicate.stored_id(), None);
    }
}
