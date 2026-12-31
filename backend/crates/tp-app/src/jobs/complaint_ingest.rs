//! Abuse feedback (RFC 5965) becomes a recorded complaint, a suppression, and
//! a number a protection rule can read.
//!
//! # Why this is a separate job from reply ingestion
//!
//! A feedback loop delivers an ARF report to a registered address, so it
//! arrives down the same IMAP pipe as a reply. It is not a reply. It must not
//! open a thread, must not be classified by a model, must not be drafted
//! against, and — the part that matters — it must suppress the reporting
//! address whether or not any of that machinery is working. Fusing it into
//! `reply_ingest` would mean a model outage or a threading bug delaying a
//! suppression that a person has already asked for.
//!
//! # What a complaint is
//!
//! A recipient pressed "spam". That is a direct report to their mailbox
//! provider, and providers act on the rate: sustained complaints above roughly
//! 0.3% is what gets a sending domain blocked, which is far more decisive than
//! any bounce rate. `[VENDOR]`
//!
//! # The two rules this file exists to keep
//!
//! **A complaint always suppresses, immediately and permanently.** There is no
//! soft complaint and no retry. `abuse` and `fraud` suppress; `not-spam` is a
//! *positive* signal and suppressing on it would be exactly backwards;
//! `virus` and unregistered types are recorded and do not suppress. That
//! division is [`tp_domain::bounce::arf::FeedbackType::suppresses`] and this
//! file does not re-implement it.
//!
//! **An unattributable complaint is recorded anyway, and says so.** Most
//! feedback loops redact the recipient and the original headers. A complaint we
//! cannot tie to a send still counts toward the rate that gets the domain
//! blocked, so it is stored with `correlation_method = 'unmatched'` rather than
//! dropped. Dropping it would make the safety rail read healthier than the
//! domain is — which is the failure mode the whole protection system exists to
//! avoid.
//!
//! # Correlation, best rung first
//!
//! research-deliverability.md §6.5 orders the evidence, and each rung is only
//! taken when it is unambiguous:
//!
//! 1. **VERP** — the reporter echoed our envelope sender and its tag names one
//!    `send_attempt`. Exact. Available only where we control the envelope
//!    sender, and `send_attempt.verp_token` is null everywhere else.
//! 2. **`Message-ID`** — the report quoted our original headers. We minted that
//!    id for exactly one attempt, so this is exact too.
//! 3. **Recipient window** — one attempt to that address in
//!    [`RECIPIENT_WINDOW_DAYS`], and *only* one. Two attempts means the
//!    complaint could be about either, and naming a guess would put the wrong
//!    campaign in front of an operator deciding whether to pause. Ambiguity
//!    falls through.
//! 4. **Unmatched** — recorded, counted, and labelled.
//!
//! There is no fifth rung. Nothing here infers a lead from a domain or a
//! campaign from a date.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use tp_db::queue::Enqueue;
use tp_db::repo::complaint as repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::bounce::arf::{self, ArfReport};
use tp_domain::ids::{ComplaintId, MailboxId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::services::suppression::{NewEntry, SuppressionService};

/// The `job.kind` this handler claims.
pub const KIND: &str = "complaint.ingest";

/// How far back the recipient-window rung will look for a matching attempt.
///
/// Feedback loops report within hours; thirty days is generous and still short
/// enough that a re-engagement campaign months later is never blamed for a
/// complaint about the original one. `[PRODUCT]`
pub const RECIPIENT_WINDOW_DAYS: i64 = 30;

/// The largest `message/feedback-report` part this will parse.
///
/// A feedback report is a header block; anything past this is not one, and
/// parsing an unbounded body handed to us by a third party is how a job worker
/// becomes a memory incident.
pub const MAX_REPORT_BYTES: usize = 64 * 1024;

/// The suppression reason this job writes. `suppression_entry_reason_chk`
/// accepts it and `suppression_entry_unsuppressible_chk` makes it permanent —
/// the recipient's decision is not the operator's to reverse.
pub const SUPPRESSION_REASON: &str = "complaint";

/// What the job carries.
///
/// The parsed report *body*, not the raw message: MIME decomposition belongs to
/// `tp-mail` and doing it twice would be work for nothing. The producer hands
/// over `ParsedMessage::feedback_report` and `ParsedMessage::original_headers`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payload {
    /// The tenant. Also on the queue row; repeated so the handler never has to
    /// trust a `None` on the envelope.
    pub workspace_id: WorkspaceId,
    /// The verbatim `message/feedback-report` part.
    pub feedback_report: String,
    /// The quoted headers of the original message, when the reporter included
    /// them. This is the `Message-ID` rung.
    #[serde(default)]
    pub original_headers: Option<String>,
    /// The mailbox the report arrived in — the feedback-loop address. Not the
    /// mailbox that sent: that is only known once a send is matched.
    #[serde(default)]
    pub receiving_mailbox_id: Option<MailboxId>,
    /// When the report arrived, when the producer knows it.
    #[serde(default)]
    pub received_at: Option<DateTime<Utc>>,
}

/// Enqueue one report for ingestion.
///
/// Deduplicated on the report's own digest, so an IMAP resync that re-reads the
/// same message does not queue it twice. The digest is also the row-level
/// idempotency key (migration 0182), so a duplicate that slips past the queue
/// is still a no-op at the table.
pub async fn enqueue(ctx: &AppCtx, payload: &Payload) -> Result<(), JobError> {
    let digest = hex::encode(report_digest(&payload.feedback_report));
    let job = Enqueue::new(KIND, ctx.now())
        .for_workspace(payload.workspace_id)
        .deduped_on(format!("{KIND}:{digest}"))
        .with_payload(
            serde_json::to_value(payload)
                .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?,
        );
    tp_db::queue::enqueue(ctx.pool(), &job)
        .await
        .map_err(|error| JobError::retryable("enqueue_failed", error.to_string()))?;
    Ok(())
}

/// The gate that keeps an abuse report off the reply path, and gets it here.
///
/// The mirror of [`bounce_dsn::intercept`](crate::jobs::reply_ingest::bounce_dsn::intercept),
/// in the same place and the same shape: it runs inside `inbox.ingest`
/// **before** `InboxService::ingest`, and a `Some` return is an unconditional
/// early return in the handler. Without it the pipe reaches this file and this
/// file is never called — an ARF is stored, kept out of the reply classifier by
/// `stage0`, and nothing else happens: no suppression, and a complaint rate a
/// protection rule reads that stays at zero however many people report us.
///
/// # A claimed report is not stored as a message
///
/// Deliberately, and for the reason the module header gives: a complaint is not
/// a reply. It must not open a thread, must not count toward the reply rate an
/// operator judges a campaign by, and must not be drafted against. Storing it
/// and diverting it afterwards would already have inflated that rate. The
/// evidence is not lost — it becomes a `complaint` row, which is the record
/// that matters and the one the safety rail reads.
///
/// # Idempotency
///
/// [`enqueue`] dedupes on the report digest and the `complaint` row is keyed on
/// the same digest (migration 0182), so an IMAP resync that re-reads the same
/// message re-runs this gate, produces the same digest, and suppresses nobody a
/// second time.
///
/// # When it declines
///
/// A message flagged `is_arf` whose payload carries no report — an in-flight
/// queue row written before `feedback_report` existed, or a part the producer
/// refused as oversized — falls through to the ordinary path rather than being
/// dropped. It is stored, `stage0` still keeps it away from the classifier, and
/// the gap is logged rather than silent. Returning early there would delete a
/// message to record nothing.
pub async fn intercept(
    ctx: &AppCtx,
    payload: &crate::jobs::reply_ingest::IngestPayload,
) -> Result<Option<Outcome>, JobError> {
    if !payload.message.is_arf {
        return Ok(None);
    }
    let Some(report) = payload.feedback_report.as_deref() else {
        tracing::warn!(
            workspace_id = %payload.workspace_id,
            message_id = payload.message.message_id.as_deref().unwrap_or("<none>"),
            "a message parsed as an abuse report but carried no feedback-report part; it is \
             stored as an ordinary message and no complaint is recorded",
        );
        return Ok(None);
    };
    if report.len() > MAX_REPORT_BYTES {
        // Defence in depth: the producer already declines to carry one this
        // large. Enqueuing it anyway would only dead-letter as
        // `report_too_large` once a worker picked it up.
        tracing::warn!(
            workspace_id = %payload.workspace_id,
            bytes = report.len(),
            "an abuse report is over the {MAX_REPORT_BYTES}-byte cap and was not queued",
        );
        return Ok(None);
    }

    let complaint = Payload {
        workspace_id: payload.workspace_id,
        feedback_report: report.to_owned(),
        original_headers: payload.original_headers.clone(),
        // The mailbox it *arrived* in — the feedback-loop address. Not the
        // mailbox that sent, which is only known once a send is matched.
        receiving_mailbox_id: payload.message.mailbox_id,
        received_at: payload.message.received_at,
    };
    enqueue(ctx, &complaint).await?;
    Ok(Some(Outcome::Done))
}

/// Ingest abuse feedback.
#[derive(Debug, Clone, Copy)]
pub struct ComplaintIngestHandler;

#[async_trait]
impl JobHandler for ComplaintIngestHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: Payload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;
        let outcome = ingest(ctx, &payload).await?;
        Ok(match outcome {
            Ingested::Duplicate => Outcome::NoOp("complaint already recorded"),
            Ingested::Recorded { .. } => Outcome::Done,
        })
    }

    /// Every step is idempotent: the suppression is `on conflict do nothing`
    /// against a partial unique index, and so is the complaint row. Re-running
    /// a lost lease cannot double-count a complaint or suppress twice.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }
}

/// What one ingestion did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingested {
    /// A complaint row now exists.
    Recorded {
        /// The row.
        id: ComplaintId,
        /// How it was tied to a send, or `unmatched`.
        correlation: &'static str,
        /// Whether it suppressed an address.
        suppressed: bool,
    },
    /// This exact report was already recorded.
    Duplicate,
}

/// Parse, correlate, suppress and record one abuse report.
///
/// Public so the inbound-mail path can call it directly when a message parses
/// as ARF, without going through the queue. The queue is the normal route; this
/// is the seam that makes the queue optional rather than the only door.
#[allow(
    clippy::too_many_lines,
    reason = "one linear pipeline — size, parse, correlate by four ordered rungs, record, \
              suppress — where each step's guard depends on the one before. Splitting it would \
              thread the same half-built report through four private helpers and hide the rung \
              order, which is the part a reader has to be able to follow"
)]
pub async fn ingest(ctx: &AppCtx, payload: &Payload) -> Result<Ingested, JobError> {
    if payload.feedback_report.len() > MAX_REPORT_BYTES {
        return Err(JobError::permanent(
            "report_too_large",
            format!(
                "feedback report is {} bytes, over the {MAX_REPORT_BYTES}-byte cap",
                payload.feedback_report.len()
            ),
        ));
    }

    // RFC 5965 §3.1 makes `Feedback-Type` mandatory. Without it there is no
    // report, and defaulting to `abuse` would suppress an address on no
    // evidence at all.
    let Some(report) = arf::parse_feedback_report(&payload.feedback_report) else {
        return Err(JobError::permanent(
            "not_a_report",
            "no Feedback-Type field; this is not an RFC 5965 report",
        ));
    };

    let workspace = payload.workspace_id;
    let scope = WorkspaceScope::system_for(workspace);
    let now = ctx.now();
    let occurred_at = report
        .arrival_date
        .as_deref()
        .and_then(parse_arrival_date)
        .or(payload.received_at)
        .unwrap_or(now);

    let original_message_id = payload
        .original_headers
        .as_deref()
        .and_then(message_id_from_headers);

    // ── correlate ───────────────────────────────────────────────────────────
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_unavailable", error.to_string()))?;

    let mut matched: Option<(repo::AttemptMatch, &'static str)> = None;

    if let Some(token) = report.original_mail_from.as_ref().and_then(verp_tag)
        && let Some(hit) = repo::attempt_by_verp(&mut conn, workspace, &token)
            .await
            .map_err(map_db)?
    {
        matched = Some((hit, "verp"));
    }
    if matched.is_none()
        && let Some(message_id) = original_message_id.as_deref()
        && let Some(hit) = repo::attempt_by_message_id(&mut conn, workspace, message_id)
            .await
            .map_err(map_db)?
    {
        matched = Some((hit, "original_message_id"));
    }
    let recipient = report.original_rcpt_to.as_ref().map(|addr| {
        let normalised = addr.as_str().to_ascii_lowercase();
        let digest: [u8; 32] = Sha256::digest(normalised.as_bytes()).into();
        (normalised, digest.to_vec())
    });
    if matched.is_none()
        && let Some((_, digest)) = recipient.as_ref()
    {
        let since = occurred_at
            .checked_sub_signed(Duration::days(RECIPIENT_WINDOW_DAYS))
            .unwrap_or(occurred_at);
        if let Some(hit) = repo::attempt_by_recipient_window(&mut conn, workspace, digest, since)
            .await
            .map_err(map_db)?
        {
            matched = Some((hit, "recipient_window"));
        }
    }
    drop(conn);

    let correlation = matched.as_ref().map_or("unmatched", |(_, how)| *how);
    let attempt = matched.as_ref().map(|(hit, _)| hit);

    // ── suppress, before the evidence row ───────────────────────────────────
    //
    // Deliberately first. If the complaint insert then fails and the job
    // retries, the worst case is that a real person is not contacted while we
    // sort out our bookkeeping. The other order's worst case is that a person
    // who reported us as a spammer keeps receiving our mail.
    let complaint_id = ComplaintId::new();
    let mut suppression_entry = None;
    if let (true, Some((address, _))) = (report.feedback_type.suppresses(), recipient.as_ref()) {
        let mut entry = NewEntry::address(address.clone(), SUPPRESSION_REASON);
        entry.source = Some(format!("arf:{}", report.feedback_type.as_str()));
        entry.evidence_ref = Some(format!("complaint:{complaint_id}"));
        let row = SuppressionService::new(ctx.clone())
            .add(&scope, workspace, &entry, None)
            .await
            .map_err(|error| JobError::retryable("suppression_failed", error.to_string()))?;
        suppression_entry = Some(row.id);
    }

    // ── record ──────────────────────────────────────────────────────────────
    let new = repo::NewComplaint {
        id: complaint_id,
        workspace_id: workspace,
        feedback_type: repo::storable_feedback_type(report.feedback_type.as_str()).to_owned(),
        incidents: i32::try_from(report.incident_count()).unwrap_or(i32::MAX),
        scheduled_send_id: attempt.and_then(|hit| hit.scheduled_send_id),
        send_attempt_id: attempt.map(|hit| hit.send_attempt_id),
        campaign_id: attempt.and_then(|hit| hit.campaign_id),
        lead_id: attempt.and_then(|hit| hit.lead_id),
        // The sending mailbox when we matched a send; otherwise the mailbox the
        // report arrived in, which is the only mailbox we actually know about.
        mailbox_id: attempt.map_or(payload.receiving_mailbox_id, |hit| Some(hit.mailbox_id)),
        reported_domain: report.reported_domain.clone(),
        reported_uri: report.reported_uris.first().cloned(),
        source_ip: report.source_ip.as_deref().and_then(storable_ip),
        original_mail_from: report
            .original_mail_from
            .as_ref()
            .map(|addr| addr.as_str().to_owned()),
        original_rcpt_to: recipient.as_ref().map(|(address, _)| address.clone()),
        original_rcpt_sha256: recipient.as_ref().map(|(_, digest)| digest.clone()),
        original_message_id,
        user_agent: report.user_agent.clone(),
        arf_version: report.version.map(|v| v.to_string()),
        arrival_date: report.arrival_date.as_deref().and_then(parse_arrival_date),
        feedback_id_header: report.feedback_id.clone(),
        correlation_method: correlation.to_owned(),
        suppressed: suppression_entry.is_some(),
        suppression_entry_id: suppression_entry,
        report_sha256: Some(report_digest(&payload.feedback_report)),
        occurred_at,
    };

    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_unavailable", error.to_string()))?;
    let recorded = repo::insert(&mut conn, &new).await.map_err(map_db)?;

    let Some(id) = recorded.stored_id() else {
        return Ok(Ingested::Duplicate);
    };

    // The engagement timeline, only where there is a send to attach it to.
    // This is not the count the protection rules read — that is the `complaint`
    // table, which carries `Incidents:` and visibly excludes `not-spam`.
    if let Some(hit) = attempt
        && report.feedback_type.suppresses()
    {
        let meta = serde_json::json!({
            "complaint_id": id,
            "feedback_type": report.feedback_type.as_str(),
            "correlation_method": correlation,
            "incidents": report.incident_count(),
        });
        repo::append_complained_event(&mut conn, workspace, hit, occurred_at, &meta)
            .await
            .map_err(map_db)?;
    }

    Ok(Ingested::Recorded {
        id,
        correlation,
        suppressed: suppression_entry.is_some(),
    })
}

/// Register this package's handler.
pub fn register(
    registry: &mut crate::jobs::JobRegistry,
) -> Result<(), crate::jobs::registry::DuplicateKind> {
    registry.register(Arc::new(ComplaintIngestHandler))
}

// ── pure helpers, all independently testable ────────────────────────────────

/// sha256 of the verbatim report part.
///
/// Line endings are **not** normalised: two deliveries of one report are
/// byte-identical, and normalising would merge two genuinely distinct reports
/// that differ only in whitespace. The cost of the strict version is an
/// occasional duplicate; the cost of the loose one is a lost complaint.
#[must_use]
pub fn report_digest(body: &str) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(body.as_bytes()).into();
    digest.to_vec()
}

/// The VERP tag out of an envelope sender, if it has one.
///
/// `bounces+<token>@bounce.example.com` yields `<token>`. Returns `None` for an
/// address with no `+` tag, and for an empty tag: a lookup on `""` would match
/// nothing, but returning it would report a `verp` correlation attempt that
/// never had any evidence behind it.
///
/// This does not decide that the tag *is* one of ours. The database does, by
/// finding a `send_attempt` with that `verp_token` or not.
#[must_use]
pub fn verp_tag(address: &tp_domain::validate::email_addr::EmailAddress) -> Option<String> {
    let (local, _) = address.as_str().split_once('@')?;
    let (_, tag) = local.split_once('+')?;
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_owned())
    }
}

/// Pull `Message-ID` out of a quoted header block.
///
/// Unfolds continuations and strips one pair of angle brackets, matching how
/// `send_attempt.mime_message_id` is stored. Returns `None` rather than a
/// partial value when the header is absent or empty — an empty string would
/// match the wrong thing or nothing, and neither is worth guessing.
#[must_use]
pub fn message_id_from_headers(headers: &str) -> Option<String> {
    let mut value: Option<String> = None;
    for line in headers.lines() {
        if let Some(existing) = value.as_mut() {
            if line.starts_with(' ') || line.starts_with('\t') {
                existing.push_str(line.trim());
                continue;
            }
            break;
        }
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("Message-ID") {
            value = Some(rest.trim().to_owned());
        }
    }
    let raw = value?;
    let trimmed = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// `Source-IP:` only when it really is an IP.
///
/// The column is `inet` and RFC 5965 does not stop a reporter putting a
/// hostname there. Binding an unparseable value would fail the whole insert and
/// lose the complaint, so a non-IP is dropped from this one field and the
/// complaint is recorded without it.
#[must_use]
pub fn storable_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    trimmed
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// `Arrival-Date:` as an instant, when it parses.
///
/// RFC 5965 says RFC 5322 date-time. Real reporters occasionally send RFC 3339
/// instead, so both are tried. An unparseable date falls back to the arrival
/// time the caller knows, never to `now()` pretending to be evidence.
#[must_use]
pub fn parse_arrival_date(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    DateTime::parse_from_rfc2822(trimmed)
        .or_else(|_| DateTime::parse_from_rfc3339(trimmed))
        .or_else(|_| DateTime::parse_from_rfc2822(&without_day_of_week(trimmed)))
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Drop a leading `Tue, ` so a **wrong** weekday does not lose the timestamp.
///
/// `chrono` validates the day-of-week against the date and rejects the whole
/// value when they disagree. Real senders get this wrong routinely, and
/// RFC 5322 §3.3 makes the day-of-week optional precisely because it is
/// redundant — a receiver has no business rejecting a date it can read.
///
/// It matters more here than it would elsewhere. This parses the arrival date
/// on a **spam complaint**, and a complaint that fails to parse is a complaint
/// that does not count toward the rate that gets a sending domain blocked. The
/// strict reading loses the evidence and reports nothing wrong.
///
/// Only the prefix is dropped, so an unparseable date is still `None` — the
/// test pins `"sometime last week"` staying rejected.
fn without_day_of_week(value: &str) -> String {
    value
        .split_once(',')
        .map_or_else(|| value.to_owned(), |(_, rest)| rest.trim().to_owned())
}

/// Whether a parsed report will suppress, restated for callers that hold a
/// report and want to know before they act.
///
/// Delegates: the division between "suppresses" and "does not" lives in
/// `tp-domain` and having two copies of it is how `not-spam` eventually
/// suppresses somebody.
#[must_use]
pub fn will_suppress(report: &ArfReport) -> bool {
    report.suppression_target().is_some()
}

/// Turn a database failure into a queue outcome.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used point-free as `.map_err(map_db)` at five call sites; `map_err` hands over the \
              error by value, so taking a reference would force a closure at every one of them"
)]
fn map_db(error: tp_db::DbError) -> JobError {
    if error.is_unavailable() {
        JobError::retryable("database_unavailable", error.to_string())
    } else {
        JobError::retryable("database_error", error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Only the tests name this type; importing it at module level made it an
    // unused import in a non-test build, and `clippy --fix` duly deleted it and
    // broke the test build. It belongs here.
    use tp_domain::bounce::arf::FeedbackType;
    use tp_domain::validate::email_addr::EmailAddress;

    const REFERENCE: &str = "\
Feedback-Type: abuse
User-Agent: SomeGenerator/1.0
Version: 1
Original-Mail-From: <bounces+tok123@bounce.example.com>
Original-Rcpt-To: <Jane@ISP.example>
Arrival-Date: Tue, 05 Aug 2026 09:14:02 -0700
Source-IP: 203.0.113.10
Reported-Domain: example.com
Reported-URI: https://example.com/offer
";

    #[test]
    fn the_kind_is_dotted_and_is_not_the_reply_path() {
        assert!(KIND.contains('.'));
        assert_ne!(KIND, crate::jobs::reply_ingest::KIND);
    }

    #[test]
    fn a_verp_tag_is_read_and_an_untagged_sender_yields_nothing() {
        let tagged = EmailAddress::parse("bounces+tok123@bounce.example.com").expect("valid");
        assert_eq!(verp_tag(&tagged).as_deref(), Some("tok123"));

        let plain = EmailAddress::parse("bounces@bounce.example.com").expect("valid");
        assert_eq!(verp_tag(&plain), None);
    }

    #[test]
    fn an_empty_verp_tag_is_no_tag_rather_than_an_empty_lookup() {
        let empty = EmailAddress::parse("bounces+@bounce.example.com");
        // Whether the validator accepts a trailing `+` is its business; what
        // matters here is that we never produce an empty token.
        if let Ok(address) = empty {
            assert_eq!(verp_tag(&address), None);
        }
    }

    #[test]
    fn the_message_id_comes_out_of_a_quoted_header_block() {
        let headers = "\
Received: from mx.example.com
From: sales@example.com
Message-ID: <abc.123@example.com>
Subject: hello
";
        assert_eq!(
            message_id_from_headers(headers).as_deref(),
            Some("abc.123@example.com")
        );
    }

    #[test]
    fn a_folded_message_id_is_unfolded_before_it_is_matched() {
        let headers = "Message-ID:\n <abc.123@example.com>\nSubject: hello\n";
        assert_eq!(
            message_id_from_headers(headers).as_deref(),
            Some("abc.123@example.com")
        );
    }

    #[test]
    fn header_names_are_matched_case_insensitively() {
        assert_eq!(
            message_id_from_headers("message-id: <x@y>\n").as_deref(),
            Some("x@y")
        );
    }

    #[test]
    fn an_absent_or_empty_message_id_is_none_and_never_an_empty_string() {
        assert_eq!(message_id_from_headers("Subject: hello\n"), None);
        assert_eq!(message_id_from_headers("Message-ID: <>\n"), None);
        assert_eq!(message_id_from_headers("Message-ID:   \n"), None);
        assert_eq!(message_id_from_headers(""), None);
    }

    #[test]
    fn a_source_ip_that_is_a_hostname_is_dropped_rather_than_failing_the_insert() {
        assert_eq!(storable_ip("203.0.113.10").as_deref(), Some("203.0.113.10"));
        assert_eq!(storable_ip(" 2001:db8::1 ").as_deref(), Some("2001:db8::1"));
        assert_eq!(storable_ip("mx.example.com"), None);
        assert_eq!(storable_ip(""), None);
    }

    #[test]
    fn arrival_dates_parse_in_both_shapes_and_fail_closed() {
        // 5 Aug 2026 is a Wednesday. The original fixture said `Tue`, and this
        // test failed — not because the parser was wrong but because `chrono`
        // validates the day-of-week and the fixture was internally
        // inconsistent.
        assert!(parse_arrival_date("Wed, 05 Aug 2026 09:14:02 -0700").is_some());
        assert!(parse_arrival_date("2026-08-05T09:14:02-07:00").is_some());

        // And the case the fixture accidentally described: a sender that got
        // the weekday wrong. Real ones do, routinely, and RFC 5322 §3.3 makes
        // the field optional. Losing the date would lose a complaint, and an
        // uncounted complaint is the one that gets a domain blocked.
        let mismatched = parse_arrival_date("Tue, 05 Aug 2026 09:14:02 -0700");
        assert_eq!(
            mismatched,
            parse_arrival_date("Wed, 05 Aug 2026 09:14:02 -0700"),
            "a wrong weekday must not change the instant, or discard it"
        );

        // Still fails closed: leniency is about a redundant field, not a
        // licence to guess at prose.
        assert_eq!(parse_arrival_date("sometime last week"), None);
        assert_eq!(parse_arrival_date("Tue, not a date at all"), None);
    }

    #[test]
    fn the_reference_report_suppresses_and_names_its_target() {
        let report = arf::parse_feedback_report(REFERENCE).expect("parses");
        assert!(will_suppress(&report));
        assert_eq!(report.feedback_type, FeedbackType::Abuse);
    }

    #[test]
    fn a_not_spam_report_never_suppresses() {
        let body = REFERENCE.replace("Feedback-Type: abuse", "Feedback-Type: not-spam");
        let report = arf::parse_feedback_report(&body).expect("parses");
        assert!(!will_suppress(&report));
        // ...and it is still stored, under its own type.
        assert_eq!(
            repo::storable_feedback_type(report.feedback_type.as_str()),
            "not-spam"
        );
    }

    #[test]
    fn a_virus_report_is_recorded_and_does_not_suppress() {
        let body = REFERENCE.replace("Feedback-Type: abuse", "Feedback-Type: virus");
        let report = arf::parse_feedback_report(&body).expect("parses");
        assert!(!will_suppress(&report));
        assert_eq!(
            repo::storable_feedback_type(report.feedback_type.as_str()),
            "virus"
        );
    }

    #[test]
    fn the_digest_is_stable_and_distinguishes_two_reports() {
        assert_eq!(report_digest(REFERENCE), report_digest(REFERENCE));
        assert_eq!(report_digest(REFERENCE).len(), 32);

        // The fixture recipient is `<Jane@ISP.example>`, capitalised. This
        // replaced lowercase `"jane"`, matched nothing, and compared the
        // reference against an identical copy — so `assert_ne!` could never
        // pass. It is the mirror of the assertion-on-a-constant class: not a
        // test that always passes, but one that always fails, and either way a
        // test whose result is fixed before it runs.
        //
        // The guard below is the point. Without it, any future edit to the
        // fixture silently turns this back into a comparison of a value with
        // itself, and the next reader gets a red suite with a misleading name.
        let other = REFERENCE.replace("Jane", "Bob");
        assert_ne!(
            other, REFERENCE,
            "the substitution must actually change the report, or the digest \
             comparison below proves nothing about the digest"
        );
        assert_ne!(report_digest(REFERENCE), report_digest(&other));
    }

    #[test]
    fn the_payload_round_trips_with_its_optional_fields_absent() {
        let payload = Payload {
            workspace_id: WorkspaceId::new(),
            feedback_report: REFERENCE.to_owned(),
            original_headers: None,
            receiving_mailbox_id: None,
            received_at: None,
        };
        let json = serde_json::to_value(&payload).expect("serialises");
        let back: Payload = serde_json::from_value(json).expect("deserialises");
        assert_eq!(back, payload);

        // And a producer that omits them entirely is accepted, so adding a
        // field here never dead-letters queued work.
        let minimal = serde_json::json!({
            "workspace_id": WorkspaceId::new(),
            "feedback_report": REFERENCE,
        });
        assert!(serde_json::from_value::<Payload>(minimal).is_ok());
    }

    #[test]
    fn incidents_survive_the_narrowing_to_the_columns_width() {
        let body = format!("{REFERENCE}Incidents: 40\n");
        let report = arf::parse_feedback_report(&body).expect("parses");
        assert_eq!(
            i32::try_from(report.incident_count()).unwrap_or(i32::MAX),
            40
        );

        // A reporter claiming 4 billion incidents saturates rather than
        // wrapping to a negative count the check constraint would refuse.
        let absurd = format!("{REFERENCE}Incidents: 4000000000\n");
        let report = arf::parse_feedback_report(&absurd).expect("parses");
        assert_eq!(
            i32::try_from(report.incident_count()).unwrap_or(i32::MAX),
            i32::MAX
        );
    }

    #[test]
    fn the_recipient_window_is_bounded_and_not_unlimited() {
        const { assert!(RECIPIENT_WINDOW_DAYS > 0 && RECIPIENT_WINDOW_DAYS <= 90) };
    }

    #[test]
    fn the_suppression_reason_is_one_the_database_calls_permanent() {
        assert_eq!(SUPPRESSION_REASON, "complaint");
        assert!(crate::services::suppression::REASONS.contains(&SUPPRESSION_REASON));
    }
}
