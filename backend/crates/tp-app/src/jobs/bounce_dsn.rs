//! Delivery status notifications that arrive back as ordinary mail.
//!
//! # Why this sits inside `reply_ingest`
//!
//! Most bounces are asynchronous. The receiving server accepts the message at
//! SMTP time and rejects it minutes or days later, sending a DSN to the
//! envelope sender — which is a mailbox we poll. So the bounce arrives down the
//! *reply* pipe, and without this module it is treated as a reply.
//!
//! That is wrong twice. A bounce notification counted as a reply inflates the
//! reply rate that an operator judges a campaign by, and — worse — it reaches
//! the reply classifier, where a model looking at "Your message wasn't
//! delivered" can label a dead address **Interested**. An operator seeing
//! "Interested" on a bounce is the failure this module exists to prevent.
//!
//! [`intercept`] therefore runs **before** anything is stored. When it returns
//! `Some`, the message never becomes a thread, never becomes a
//! `message` row, and never enqueues a classification. That is the same
//! division `complaint_ingest` makes for ARF reports, for the same reason.
//!
//! # What counts as a DSN
//!
//! Two paths, and the second one is the majority (research-deliverability.md
//! §6.5.1):
//!
//! 1. **Conformant** — `multipart/report; report-type=delivery-status` with a
//!    `message/delivery-status` part. `tp-mail` extracts that part;
//!    [`tp_domain::bounce::dsn::parse_delivery_status`] reads it. Exact, and it
//!    carries an `Action:` field.
//! 2. **Malformed** — the shapes real servers send: `multipart/report` with the
//!    `report-type` parameter missing, a `multipart/mixed` whose
//!    delivery-status part `tp-mail` still found, or no machine-readable part
//!    at all behind a null return path or a `mailer-daemon` sender.
//!    [`tp_domain::bounce::dsn::heuristic_parse`] recovers what it can.
//!
//! The second path only diverts a message when it actually recovered a bounce:
//! an out-of-office reply also has `Return-Path: <>`, and diverting *that*
//! would delete a real reply from the inbox. Ambiguity falls through to the
//! reply path rather than being guessed at, which is the same rule the
//! correlation ladder below follows.
//!
//! `report-type=disposition-notification` is a read receipt and
//! `report-type=feedback-report` is a complaint (`complaint_ingest` owns it).
//! Neither is a bounce and neither is claimed here.
//!
//! # The rules this file keeps
//!
//! **`Action: delayed` is not a bounce.** It is a warning that delivery is
//! still being attempted, and recording it as a bounce suppresses a lead who
//! was reachable all along. [`DsnAction::is_bounce`] and
//! [`Dsn::is_delay_only`] own that judgement; a delay-only report is still
//! diverted off the reply path — it is not a reply — and then recorded as
//! nothing.
//!
//! Recorded as nothing is not the same as recorded correctly, and the gap is
//! named here rather than left to be rediscovered: a `delayed` report *is* a
//! deferral, and `message_event`'s `deferred` kind is where a deferral belongs.
//! It is not written from here, and the obstacle is idempotency, not taste. An
//! MTA re-sends its delay warning as the retry schedule stretches — four hours,
//! then a day — and the two reports describe **one** deferral. `bounce` can
//! absorb that duplication because `bounce_dedupe_uidx` exists; `message_event`
//! is append-only and there is no key here to dedupe on, so writing one event
//! per warning would inflate `Measures::deferred` and make `throttle_rate` read
//! high. High is the direction that pauses healthy senders, and it is still
//! wrong. Giving this path a dedupe key is a schema change with its own
//! decisions to make. Until then the in-band `4.x.x` — see
//! `services::sending::Deferral`, which is where the volume is — is the only
//! source of `deferred`, and out-of-band deferrals are an under-count that this
//! paragraph exists to keep visible.
//!
//! **Nothing here classifies.** The verdict comes from
//! [`DsnRecipient::verdict`] (the §6.3 decision tree over the codes and text
//! the remote MTA actually sent) and the column vocabulary comes from
//! [`tp_db::repo::bounce::schema_class`]. A verdict this schema has no honest
//! class for — a throttle, our own SPF failure, an empty report — records no
//! bounce at all rather than a near-enough guess.
//!
//! **Soft is not hard.** A soft bounce is recorded and never suppresses.
//! Nothing here schedules a resend either: by the time an asynchronous DSN
//! arrives the send has long since been accepted, and deciding to send the
//! message again belongs to the send path, which owns
//! [`tp_domain::bounce::policy::soft_retry_delay_secs`] and the attempt
//! counter. Inventing a resend here would double-send on every redelivered
//! DSN.
//!
//! # Correlation, best rung first
//!
//! The same ladder `complaint_ingest` uses, and for the same reason — each rung
//! is taken only when it is unambiguous, and ambiguity falls through instead of
//! naming a guess:
//!
//! 1. **VERP** — the DSN was delivered to `bounces+<token>@…`, our own tagged
//!    return path, which names one `send_attempt`. Exact.
//! 2. **`Message-ID`** — the report quoted our original headers. We minted that
//!    id for exactly one attempt, and `begin_sending` appends it to
//!    `scheduled_send.message_ids` before the first socket write precisely so
//!    this rung can exist.
//! 3. **Recipient window** — exactly one attempt to that address in
//!    [`RECIPIENT_WINDOW_DAYS`]. Two attempts means the DSN could be about
//!    either, and naming a guess would put the wrong campaign in front of an
//!    operator deciding whether to pause.
//! 4. **Unmatched** — see below.
//!
//! # The gap this module cannot close on its own
//!
//! An uncorrelated bounce still tells us something, and `bounce` was designed
//! to hold it: the migration makes `scheduled_send_id` and `send_attempt_id`
//! nullable exactly so a rung-4 row can be recorded against the receiving
//! mailbox. [`tp_db::repo::bounce::NewBounce`], however, takes both as
//! non-optional, so the only writer available to this layer cannot express that
//! row. An uncorrelated DSN is therefore **suppressed on (which is the
//! consequence that protects the recipient) and logged loudly at `warn`**, and
//! it does not reach the rate. That is a known under-count, recorded here
//! rather than papered over: it is not this file's to fix, because widening
//! `NewBounce` is a change to a repository this package does not own.
//!
//! # Never a naive rate
//!
//! Nothing here computes a bounce rate. Rows land in `bounce`; the Wilson lower
//! bound in [`tp_domain::bounce::wilson`] and the rules in
//! [`tp_domain::bounce::policy`] decide whether a campaign pauses, so two
//! bounces in three attempts cannot pause anything.
//!
//! # Two rows, because two consumers read two tables
//!
//! A correlated bounce writes a `bounce` row **and** a `message_event` of kind
//! `bounced`, in one transaction. `measure_rule_window` reads the first; the
//! `fact_daily` rollup, the per-message timeline and — most consequentially —
//! `analytics::active_scopes` read the second. [`write_bounce`] states what
//! each of those lost while only the first row was being written.

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::bounce as bounce_repo;
use tp_db::repo::complaint::{self as attempt_repo, AttemptMatch};
use tp_db::repo::message_event as message_event_repo;
use tp_db::tx::WorkspaceScope;
use tp_domain::bounce::dsn::{self, Dsn, DsnAction, HeuristicBounce};
use tp_domain::ids::{ScheduledSendId, SuppressionEntryId, WorkspaceId};
use tp_domain::smtp::classify::Verdict;
use tp_domain::validate::email_addr::EmailAddress;

use crate::AppCtx;
use crate::jobs::complaint_ingest::{message_id_from_headers, parse_arrival_date, verp_tag};
use crate::jobs::registry::{JobError, Outcome};
use crate::jobs::reply_ingest::IngestPayload;
use crate::services::inbox::InboundMessage;
use crate::services::suppression::{NewEntry, SuppressionService};

/// `bounce.source` for a conformant RFC 3464 report.
pub const SOURCE_DSN: &str = "dsn";

/// `bounce.source` for a bounce recovered from a non-conformant message.
pub const SOURCE_HEURISTIC: &str = "heuristic";

/// The suppression reason a hard bounce writes. On the
/// `suppression_entry_reason_chk` list.
pub const SUPPRESSION_REASON: &str = "hard_bounce";

/// How far back the recipient-window rung will look.
///
/// RFC 5321 §4.5.4.1 tells an MTA to give up after four or five days, so a
/// final DSN can legitimately arrive that long after the send. Ten days is
/// headroom on that without reaching back far enough to blame an earlier
/// campaign for a later bounce.
pub const RECIPIENT_WINDOW_DAYS: i64 = 10;

/// The largest `message/delivery-status` part this will parse.
///
/// A delivery-status part is a header block. Anything past this is not one, and
/// parsing an unbounded body handed to us by a third party is how a job worker
/// becomes a memory incident.
pub const MAX_DELIVERY_STATUS_BYTES: usize = 64 * 1024;

/// The largest text body the heuristic path will scan.
///
/// Bigger than the DSN cap because this is a whole human-readable message, and
/// the bounce text is often below a quoted copy of the original.
pub const MAX_HEURISTIC_TEXT_BYTES: usize = 256 * 1024;

/// The headers that carry the address a DSN was actually delivered to.
///
/// `To:` is the obvious one and is usually our VERP return path, but a mailbox
/// that receives via an alias only sees the real envelope recipient in one of
/// these.
pub const ENVELOPE_TO_HEADERS: &[&str] = &["Delivered-To", "X-Original-To", "X-Envelope-To"];

/// What a message carries that decides whether it is a bounce.
///
/// A borrowed view rather than the payload itself, so [`detect`] is pure and
/// testable against real `.eml` fixtures without building a job payload.
#[derive(Debug, Clone, Copy, Default)]
pub struct Signals<'a> {
    /// The `message/delivery-status` part, when `tp-mail` found one.
    pub delivery_status: Option<&'a str>,
    /// The top-level `Content-Type`.
    pub content_type: Option<&'a str>,
    /// `Return-Path`. `<>` is the null return path and is meaningful.
    pub return_path: Option<&'a str>,
    /// `From`, for the `mailer-daemon` test.
    pub from: Option<&'a str>,
    /// The plain-text body, for the heuristic path.
    pub text_body: Option<&'a str>,
}

/// What a message turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// A conformant report. Carries an `Action:` per recipient.
    Report(Dsn),
    /// A bounce recovered from a message that was not a conformant report.
    /// Everything in it is lower-confidence, and rows written from it say so.
    Recovered(HeuristicBounce),
}

/// Whether a top-level `Content-Type` claims a delivery report.
///
/// `multipart/report` with no `report-type` parameter is common and is treated
/// as a candidate; the two `report-type` values that mean something *else* —
/// a read receipt and an abuse report — are refused, because claiming them here
/// would take a complaint away from the job that suppresses on it.
#[must_use]
pub fn is_delivery_report_type(content_type: Option<&str>) -> bool {
    let Some(value) = content_type else {
        return false;
    };
    let lower = value.to_ascii_lowercase();
    if !lower.trim_start().starts_with("multipart/report") {
        return false;
    }
    match report_type_param(&lower) {
        Some(kind) => kind == "delivery-status",
        None => true,
    }
}

/// The first `max` bytes, cut back to a character boundary.
///
/// Parsing an unbounded body handed over by a third party is how a job worker
/// becomes a memory incident; losing the report because the cut landed inside a
/// UTF-8 sequence would be a bounce dropped over an off-by-one, so the cut
/// moves rather than failing.
fn cap(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// The `report-type=` parameter value, lowercased and unquoted.
fn report_type_param(lower: &str) -> Option<String> {
    let at = lower.find("report-type")?;
    let rest = lower.get(at + "report-type".len()..)?;
    let value = rest.trim_start().strip_prefix('=')?;
    let value = value
        .trim()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_matches('"')
        .trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

/// Decide whether a message is a bounce notification, and how it was read.
///
/// Returns `None` for anything that should continue down the reply path. The
/// heuristic arm deliberately returns `None` unless it recovered evidence that
/// [`tp_db::repo::bounce::schema_class`] recognises as a bounce: an
/// out-of-office reply also has a null return path, and diverting one would
/// delete a real reply from the operator's inbox.
#[must_use]
pub fn detect(signals: &Signals<'_>, our_addresses: &[EmailAddress]) -> Option<Evidence> {
    if let Some(body) = signals.delivery_status {
        return Some(Evidence::Report(dsn::parse_delivery_status(cap(
            body,
            MAX_DELIVERY_STATUS_BYTES,
        ))));
    }

    let claims_report = is_delivery_report_type(signals.content_type);
    let looks_automated = dsn::looks_like_bounce(signals.return_path, signals.from);
    if !claims_report && !looks_automated {
        return None;
    }

    let text = signals.text_body?;
    let recovered = dsn::heuristic_parse(cap(text, MAX_HEURISTIC_TEXT_BYTES), our_addresses);
    // The gate, and both halves of it are load-bearing. A message with no
    // recipient to act on, and a `multipart/report` whose codes we could not
    // read, fall through to the reply path rather than being recorded as a
    // delivery failure — an out-of-office reaches here too.
    recovered.recipient.as_ref()?;
    bounce_repo::schema_class(&recovered.verdict())?;
    Some(Evidence::Recovered(recovered))
}

/// The addresses that belong to us on this message.
///
/// Handed to [`dsn::heuristic_parse`] so its recipient search does not "find"
/// our own return path, which is the failure mode that makes a naive address
/// regex extract the sender every time.
#[must_use]
pub fn our_addresses(message: &InboundMessage) -> Vec<EmailAddress> {
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        if let Ok(address) =
            EmailAddress::parse(raw.trim().trim_start_matches('<').trim_end_matches('>'))
            && !out
                .iter()
                .any(|held: &EmailAddress| held.comparison_key() == address.comparison_key())
        {
            out.push(address);
        }
    };
    for to in &message.to_emails {
        push(to);
    }
    for header in ENVELOPE_TO_HEADERS {
        if let Some(value) = message.header(header) {
            push(value);
        }
    }
    if let Some(path) = message.return_path.as_deref() {
        push(path);
    }
    out
}

/// The VERP tags on the addresses this DSN was delivered to, in preference
/// order and without duplicates.
///
/// The *delivered-to* address, not the sender: a DSN comes back to the envelope
/// sender we chose, so the tag we minted is on the recipient side of this
/// message.
#[must_use]
pub fn verp_candidates(message: &InboundMessage) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut consider = |raw: &str| {
        let trimmed = raw.trim().trim_start_matches('<').trim_end_matches('>');
        if let Ok(address) = EmailAddress::parse(trimmed)
            && let Some(token) = verp_tag(&address)
            && !tokens.contains(&token)
        {
            tokens.push(token);
        }
    };
    for to in &message.to_emails {
        consider(to);
    }
    for header in ENVELOPE_TO_HEADERS {
        if let Some(value) = message.header(header) {
            consider(value);
        }
    }
    tokens
}

/// The `Message-ID`s of the original message, in preference order.
///
/// The quoted header block first — that is our own id, returned verbatim — then
/// whatever the heuristic parse recovered from the text.
#[must_use]
pub fn message_id_candidates(
    original_headers: Option<&str>,
    recovered: Option<&HeuristicBounce>,
) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    if let Some(id) = original_headers.and_then(message_id_from_headers) {
        ids.push(id);
    }
    if let Some(raw) = recovered.and_then(|found| found.original_message_id.as_deref()) {
        let bare = raw
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .trim();
        if !bare.is_empty() && !ids.iter().any(|held| held == bare) {
            ids.push(bare.to_owned());
        }
    }
    ids
}

/// One recipient's failure, flattened out of either evidence shape.
#[derive(Debug, Clone)]
struct Failure {
    /// The RFC 3464 action, when this came from a conformant report.
    action: Option<DsnAction>,
    /// The §6.3 decision tree's answer.
    verdict: Verdict,
    /// The address to match back to a send and, on a hard bounce, to suppress.
    address: Option<EmailAddress>,
    /// The remote MTA's own words.
    diagnostic: Option<String>,
    /// `Reporting-MTA`.
    reporting_mta: Option<String>,
    /// When the remote MTA said it.
    occurred_at: DateTime<Utc>,
    /// False for the heuristic path, whose every field is lower-confidence.
    conformant: bool,
}

/// What one interception did. Counts rather than ids, because a single DSN can
/// report several recipients and each is its own decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ingested {
    /// Bounce rows written (or already present, on a redelivered report).
    pub recorded: usize,
    /// Of those, the ones that were new and therefore also appended a `bounced`
    /// `message_event`. Counted separately from `recorded` because that is the
    /// number the rollup, the timeline and `active_scopes` will see, and a
    /// redelivered report deliberately moves `recorded` without moving this.
    pub evented: usize,
    /// Addresses suppressed.
    pub suppressed: usize,
    /// Failures no rung could tie to a send.
    pub unmatched: usize,
    /// Failures whose verdict this schema has no honest class for.
    pub unclassifiable: usize,
}

/// Handle a message if — and only if — it is a bounce notification.
///
/// `Ok(None)` means "not a bounce, carry on with reply ingestion". `Ok(Some(_))`
/// means the message has been dealt with here and **must not** be stored as a
/// reply, threaded, or classified.
pub async fn intercept(ctx: &AppCtx, payload: &IngestPayload) -> Result<Option<Outcome>, JobError> {
    let ours = our_addresses(&payload.message);
    let signals = Signals {
        delivery_status: payload.delivery_status.as_deref(),
        content_type: payload.content_type.as_deref(),
        return_path: payload.message.return_path.as_deref(),
        from: Some(payload.message.from_email.as_str()),
        text_body: payload.message.text_body.as_deref(),
    };
    let Some(evidence) = detect(&signals, &ours) else {
        return Ok(None);
    };
    Ok(Some(ingest(ctx, payload, &evidence).await?))
}

/// Record, suppress and count one bounce notification.
///
/// Public so an inbound path that has already decided a message is a DSN can
/// call it directly, the way `complaint_ingest::ingest` can.
pub async fn ingest(
    ctx: &AppCtx,
    payload: &IngestPayload,
    evidence: &Evidence,
) -> Result<Outcome, JobError> {
    if let Evidence::Report(report) = evidence
        && report.is_delay_only()
    {
        // Diverted, and deliberately recorded as nothing. `Action: delayed` is
        // a warning that delivery is *still being attempted*; recording it as a
        // bounce is the single most damaging bug in this area.
        return Ok(Outcome::NoOp(
            "delayed dsn: delivery is still being attempted",
        ));
    }

    let failures = failures(payload, evidence, ctx.now());
    if failures.is_empty() {
        return Ok(Outcome::NoOp("dsn reported no failed recipient"));
    }

    let verp = verp_candidates(&payload.message);
    let recovered = match evidence {
        Evidence::Recovered(found) => Some(found),
        Evidence::Report(_) => None,
    };
    let message_ids = message_id_candidates(payload.original_headers.as_deref(), recovered);

    let mut done = Ingested::default();
    for failure in &failures {
        handle(ctx, payload, failure, &verp, &message_ids, &mut done).await?;
    }

    if done.recorded > 0 || done.suppressed > 0 {
        Ok(Outcome::Done)
    } else if done.unmatched > 0 {
        Ok(Outcome::NoOp("bounce could not be tied to a send"))
    } else {
        Ok(Outcome::NoOp("dsn carried no classifiable failure"))
    }
}

/// One failed recipient: correlate, suppress, record.
async fn handle(
    ctx: &AppCtx,
    payload: &IngestPayload,
    failure: &Failure,
    verp: &[String],
    message_ids: &[String],
    done: &mut Ingested,
) -> Result<(), JobError> {
    let workspace = payload.workspace_id;
    let Some(schema) = bounce_repo::schema_class(&failure.verdict) else {
        // A throttle, our own authentication failure, or nothing usable at all.
        // The classifier already refused to call it a bounce and this module
        // does not overrule it.
        done.unclassifiable += 1;
        tracing::debug!(
            reason = %failure.verdict.reason,
            "a delivery report carried no classifiable bounce",
        );
        return Ok(());
    };

    let (attempt, correlation) = correlate(ctx, workspace, failure, verp, message_ids).await?;

    // The address, preferring what the domain layer chose: `Original-Recipient`
    // is the address as *we* wrote it, before any alias expansion, and it is
    // the one worth suppressing. Only when the report named no usable address
    // at all do we fall back to the envelope of the attempt we matched.
    let address = failure
        .address
        .as_ref()
        .map(|found| found.as_str().to_owned())
        .or_else(|| attempt.as_ref().map(|hit| hit.envelope_to.clone()));

    // Corroboration for the low-confidence path: the recipient a heuristic
    // parse picked out of prose is only trusted to suppress when a rung agreed
    // it is the address we mailed. Otherwise the row is recorded (if it can be)
    // and flagged, and nobody is suppressed on a guess.
    let corroborated = match (failure.address.as_ref(), attempt.as_ref()) {
        (Some(found), Some(hit)) => EmailAddress::parse(&hit.envelope_to)
            .is_ok_and(|sent| sent.comparison_key() == found.comparison_key()),
        _ => false,
    };
    let may_suppress = schema.suppresses_recipient && (failure.conformant || corroborated);

    // Suppress before the row, deliberately. If the insert then fails and the
    // job retries, the worst case is a dead address not contacted while we sort
    // out our bookkeeping. The other order's worst case is another send to a
    // mailbox the receiver has already told us does not exist.
    let mut entry: Option<SuppressionEntryId> = None;
    if let (true, Some(address)) = (may_suppress, address.as_deref()) {
        entry = Some(suppress(ctx, payload, failure, workspace, address).await?);
        done.suppressed += 1;
    }

    let (Some(hit), Some(address)) = (attempt.as_ref(), address.as_deref()) else {
        // Rung four. The migration allows this row — `scheduled_send_id` and
        // `send_attempt_id` are nullable for exactly this case — but
        // `NewBounce` does not, so it cannot be written from here. Logged at
        // `warn` rather than dropped silently: the rate this bounce is missing
        // from is the one that decides whether a campaign pauses.
        done.unmatched += 1;
        let domain = address
            .as_deref()
            .map(bounce_repo::recipient_domain)
            .unwrap_or_default();
        tracing::warn!(
            correlation,
            class = schema.class,
            recipient_domain = %domain,
            suppressed = entry.is_some(),
            "an uncorrelated bounce was not recorded: `NewBounce` cannot express a row with no send",
        );
        return Ok(());
    };
    let Some(scheduled_send_id) = hit.scheduled_send_id else {
        done.unmatched += 1;
        tracing::warn!(
            correlation,
            class = schema.class,
            "a correlated bounce has no surviving plan row and was not recorded",
        );
        return Ok(());
    };

    // The heuristic path's evidence is suggestive, not decisive. `unconfirmed`
    // is on the table for exactly this: the row is stored and acted on, and it
    // says out loud that nothing conformant corroborated it.
    let mut schema = schema;
    if !failure.conformant {
        schema.unconfirmed = true;
    }

    let enhanced = failure.verdict.enhanced.map(|status| status.to_string());
    let new = bounce_repo::NewBounce {
        scheduled_send_id,
        send_attempt_id: hit.send_attempt_id,
        campaign_id: hit.campaign_id,
        lead_id: hit.lead_id,
        mailbox_id: hit.mailbox_id,
        recipient_email: address,
        source: if failure.conformant {
            SOURCE_DSN
        } else {
            SOURCE_HEURISTIC
        },
        dsn_action: failure.action.map(DsnAction::as_str),
        schema,
        smtp_code: failure.verdict.reply_code.map(|code| i32::from(code.get())),
        enhanced_code: enhanced.as_deref(),
        diagnostic_text: failure.diagnostic.as_deref(),
        reporting_mta: failure.reporting_mta.as_deref(),
        correlation_method: correlation,
        occurred_at: failure.occurred_at,
    };

    let recorded = write_bounce(ctx, workspace, &new, hit, scheduled_send_id, entry).await?;
    done.recorded += 1;
    metrics::counter!(
        "outhey_bounce_recorded_total",
        "source" => if failure.conformant { SOURCE_DSN } else { SOURCE_HEURISTIC },
        "class" => schema.class,
    )
    .increment(1);
    if recorded.first_time {
        done.evented += 1;
    }
    Ok(())
}

/// Write the bounce row, the `bounced` event that makes it visible to the
/// rollup, and the suppression link — in one transaction, or none of them.
///
/// # The event this used to leave out
///
/// One out-of-band bounce is read by two different consumers out of two
/// different tables, exactly as an in-band one is
/// (`services::send::write_bounce` states the same contract from the other
/// side):
///
/// * `analytics::measure_rule_window` — the auto-pause — reads `bounce`,
///   because that is where the class and `dsn_action` live.
/// * the `fact_daily` rollup, the message timeline and
///   `analytics::active_scopes` read `message_event`.
///
/// Only the first of those was ever written here. The consequences were not
/// symmetrical, and the third is the worst of them:
///
/// 1. every dashboard bounce column counted in-band refusals only, while the
///    auto-pause counted both, so the two numbers an operator compares during
///    an incident disagreed by however many DSNs had arrived;
/// 2. the per-message timeline showed a `sent` event and then nothing, with the
///    bounce visible only in the evidence panel beneath it;
/// 3. `active_scopes` picks the campaigns worth evaluating from `select
///    distinct campaign_id from message_event` over the last 24 hours. A
///    campaign that finished sending yesterday and started bouncing today wrote
///    **no** event today, so the evaluator never looked at it again — the
///    auto-pause did not mis-measure that campaign, it never measured it.
///
/// # Only when the row is new
///
/// `bounce_dedupe_uidx` makes the row idempotent, so a redelivered DSN or a
/// retried job re-reads it with `first_time = false`. `message_event` is
/// append-only and has no such guard, and a second `bounced` event is a second
/// bounce in the rollup's numerator. The guard is the same one the in-band path
/// uses, for the same reason.
///
/// # Why the event's `occurred_at` is *now* and the row's is the MTA's
///
/// They are two different facts and this is the one place in the product where
/// they legitimately differ. The `bounce` row records **when the receiver said
/// it** (`Last-Attempt-Date`, then `Arrival-Date`, then our receipt), because
/// `measure_rule_window` aligns bounces to the sends they are about by that
/// instant, and that alignment is settled. The event records **when we learned
/// it**, and it must:
///
/// * `message_event` is range-partitioned by month with a one-month-behind
///   runway and **no default partition** (`0123_messaging_partitions.sql`).
///   `Last-Attempt-Date` is a header a stranger's MTA wrote; one reading `2019`
///   has no partition to land in and takes the whole transaction — including
///   the bounce row — down with it.
/// * the rollup consumes `message_event` strictly after a `(occurred_at, id)`
///   watermark. An event back-dated behind the watermark is never read again by
///   any pass, which is the same invisibility this function exists to end,
///   wearing a different hat.
///
/// `meta.reported_at` carries the MTA's own timestamp so the difference is
/// legible rather than lost.
async fn write_bounce(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    new: &bounce_repo::NewBounce<'_>,
    hit: &AttemptMatch,
    scheduled_send_id: ScheduledSendId,
    entry: Option<SuppressionEntryId>,
) -> Result<bounce_repo::Recorded, JobError> {
    let scope = WorkspaceScope::system_for(workspace);
    let mut tx = scope
        .begin(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_unavailable", error.to_string()))?;

    let recorded = bounce_repo::record(&mut tx, workspace, new)
        .await
        .map_err(map_db)?;

    if recorded.first_time {
        // The same attribution the `sent` event carried, so the numerator and
        // the denominator land in one group of `fact_daily`. `step_index` and
        // `variant_id` come off `send_attempt` for that reason and no other —
        // see `tp_db::repo::complaint::AttemptMatch`.
        let event = message_event_repo::SendEvent {
            kind: message_event_repo::SendEventKind::Bounced,
            scheduled_send_id,
            send_attempt_id: Some(hit.send_attempt_id),
            campaign_id: hit.campaign_id,
            step_index: hit.step_index,
            variant_id: hit.variant_id,
            mailbox_id: hit.mailbox_id,
            lead_id: hit.lead_id,
            occurred_at: ctx.now(),
        };
        // No class. The rollup joins the event to its `bounce` row on
        // `scheduled_send_id` and takes the class from there, so the
        // authoritative classification stays in exactly one table.
        message_event_repo::record(
            &mut tx,
            workspace,
            &event,
            serde_json::json!({
                "bounce_id": recorded.id.to_string(),
                "source": new.source,
                "correlation_method": new.correlation_method,
                "reported_at": new.occurred_at,
            }),
        )
        .await
        .map_err(map_db)?;
    }

    if let Some(entry) = entry {
        bounce_repo::mark_suppressed(&mut tx, workspace, recorded.id, entry)
            .await
            .map_err(map_db)?;
    }

    tx.commit()
        .await
        .map_err(tp_db::DbError::from)
        .map_err(map_db)?;
    Ok(recorded)
}

/// Stop mail to the address a hard bounce named.
///
/// Its own function because it is the irreversible half of [`handle`]:
/// everything else there writes a row an operator can reinterpret later, and
/// this one stops a real person being contacted. The `source` records which
/// evidence did it, so a suppression made on a heuristic read is
/// distinguishable from one an MTA stated outright.
async fn suppress(
    ctx: &AppCtx,
    payload: &IngestPayload,
    failure: &Failure,
    workspace: WorkspaceId,
    address: &str,
) -> Result<SuppressionEntryId, JobError> {
    let mut new = NewEntry::address(address.to_owned(), SUPPRESSION_REASON);
    new.source = Some(match failure.action {
        Some(action) => format!("dsn:{}", action.as_str()),
        None => format!("{SOURCE_HEURISTIC}:bounce"),
    });
    new.evidence_ref = payload
        .message
        .message_id
        .as_deref()
        .map(|id| format!("dsn:{id}"));
    let row = SuppressionService::new(ctx.clone())
        .add(
            &WorkspaceScope::system_for(workspace),
            workspace,
            &new,
            None,
        )
        .await
        .map_err(|error| JobError::retryable("suppression_failed", error.to_string()))?;
    Ok(row.id)
}

/// Walk the four rungs. Each is taken only when it is unambiguous.
async fn correlate(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    failure: &Failure,
    verp: &[String],
    message_ids: &[String],
) -> Result<(Option<AttemptMatch>, &'static str), JobError> {
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_unavailable", error.to_string()))?;

    let mut hits: Vec<AttemptMatch> = Vec::new();
    for token in verp {
        if let Some(hit) = attempt_repo::attempt_by_verp(&mut conn, workspace, token)
            .await
            .map_err(map_db)?
        {
            hits.push(hit);
        }
    }
    if let Some(hit) = only_one(hits) {
        return Ok((Some(hit), "verp"));
    }

    let mut hits: Vec<AttemptMatch> = Vec::new();
    for id in message_ids {
        if let Some(hit) = attempt_repo::attempt_by_message_id(&mut conn, workspace, id)
            .await
            .map_err(map_db)?
        {
            hits.push(hit);
        }
    }
    if let Some(hit) = only_one(hits) {
        return Ok((Some(hit), "original_message_id"));
    }

    if let Some(address) = failure.address.as_ref() {
        let normalised = address.as_str().trim().to_lowercase();
        let digest = bounce_repo::recipient_digest(&normalised);
        let since = failure
            .occurred_at
            .checked_sub_signed(Duration::days(RECIPIENT_WINDOW_DAYS))
            .unwrap_or(failure.occurred_at);
        if let Some(hit) =
            attempt_repo::attempt_by_recipient_window(&mut conn, workspace, &digest, since)
                .await
                .map_err(map_db)?
        {
            return Ok((Some(hit), "recipient_window"));
        }
    }

    Ok((None, "unmatched"))
}

/// One attempt, or none — two different attempts is ambiguity, not a match.
fn only_one(hits: Vec<AttemptMatch>) -> Option<AttemptMatch> {
    let first = hits.first()?;
    if hits
        .iter()
        .all(|hit| hit.send_attempt_id == first.send_attempt_id)
    {
        hits.into_iter().next()
    } else {
        None
    }
}

/// Flatten either evidence shape into the failures worth acting on.
fn failures(payload: &IngestPayload, evidence: &Evidence, fallback: DateTime<Utc>) -> Vec<Failure> {
    let received = payload.message.received_at.unwrap_or(fallback);
    match evidence {
        Evidence::Report(report) => {
            let arrival = report.arrival_date.as_deref().and_then(parse_arrival_date);
            report
                .failures()
                .filter_map(|recipient| {
                    // `verdict()` returns `None` for any action but `failed`,
                    // which `failures()` has already filtered on. Belt and
                    // braces: a `None` here records nothing.
                    let verdict = recipient.verdict()?;
                    Some(Failure {
                        action: Some(recipient.action),
                        verdict,
                        address: recipient.match_address().cloned(),
                        diagnostic: recipient.diagnostic.clone(),
                        reporting_mta: report.reporting_mta.clone(),
                        occurred_at: recipient
                            .last_attempt_date
                            .as_deref()
                            .and_then(parse_arrival_date)
                            .or(arrival)
                            .unwrap_or(received),
                        conformant: true,
                    })
                })
                .collect()
        }
        Evidence::Recovered(found) => vec![Failure {
            action: None,
            verdict: found.verdict(),
            address: found.recipient.clone(),
            diagnostic: found.excerpt.clone(),
            reporting_mta: None,
            occurred_at: received,
            conformant: false,
        }],
    }
}

/// Turn a database failure into a queue outcome.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used point-free as `.map_err(map_db)` at eight call sites; `map_err` hands over the \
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

    fn message(from: &str, return_path: Option<&str>, body: &str) -> InboundMessage {
        InboundMessage {
            from_email: from.to_owned(),
            return_path: return_path.map(str::to_owned),
            text_body: Some(body.to_owned()),
            ..InboundMessage::default()
        }
    }

    #[test]
    fn a_read_receipt_is_not_a_delivery_report() {
        assert!(is_delivery_report_type(Some(
            "multipart/report; report-type=delivery-status; boundary=x"
        )));
        // The malformed majority: no `report-type` at all.
        assert!(is_delivery_report_type(Some(
            "multipart/report; boundary=x"
        )));
        assert!(is_delivery_report_type(Some(
            "Multipart/Report; Report-Type=\"delivery-status\""
        )));
        // An MDN is a read receipt, not a bounce.
        assert!(!is_delivery_report_type(Some(
            "multipart/report; report-type=disposition-notification"
        )));
        // And an abuse report belongs to the job that suppresses on it.
        assert!(!is_delivery_report_type(Some(
            "multipart/report; report-type=feedback-report"
        )));
        assert!(!is_delivery_report_type(Some("multipart/mixed")));
        assert!(!is_delivery_report_type(None));
    }

    #[test]
    fn a_conformant_report_is_detected_from_its_delivery_status_part() {
        let body = "\
Reporting-MTA: dns; mx.example.com

Final-Recipient: rfc822; nobody@example.com
Action: failed
Status: 5.1.1
Diagnostic-Code: smtp; 550 5.1.1 user unknown
";
        let signals = Signals {
            delivery_status: Some(body),
            ..Signals::default()
        };
        let Some(Evidence::Report(report)) = detect(&signals, &[]) else {
            panic!("a delivery-status part is a report");
        };
        assert_eq!(report.failures().count(), 1);
    }

    #[test]
    fn an_out_of_office_with_a_null_return_path_stays_a_reply() {
        // The failure this gate exists to prevent: an auto-reply also has
        // `Return-Path: <>`, and diverting it would delete a real reply from
        // the operator's inbox.
        let signals = Signals {
            return_path: Some("<>"),
            from: Some("dana@target.example"),
            text_body: Some("I am out of the office until Monday. Contact ops@target.example."),
            ..Signals::default()
        };
        assert!(detect(&signals, &[]).is_none());
    }

    #[test]
    fn a_malformed_bounce_with_no_delivery_status_part_is_still_recovered() {
        let text = "\
This is the mail system at host mx.example.net.

I'm sorry to have to inform you that your message could not be delivered.

<dana@example.net>: host mx.example.net said: 550 5.1.1 <dana@example.net>:
    Recipient address rejected: User unknown in local recipient table
";
        let signals = Signals {
            return_path: Some("<>"),
            from: Some("MAILER-DAEMON@mx.example.net"),
            text_body: Some(text),
            ..Signals::default()
        };
        let Some(Evidence::Recovered(found)) = detect(&signals, &[]) else {
            panic!("a mailer-daemon message with a 5.1.1 is a bounce");
        };
        assert_eq!(
            found.recipient.as_ref().map(EmailAddress::as_str),
            Some("dana@example.net")
        );
        let schema = bounce_repo::schema_class(&found.verdict()).expect("5.1.1 is a bounce");
        assert_eq!(schema.class, "hard");
    }

    #[test]
    fn a_daemon_message_with_no_codes_falls_through_rather_than_guessing() {
        let signals = Signals {
            return_path: Some("<>"),
            from: Some("postmaster@mx.example.net"),
            text_body: Some("Your message has been queued. No further action is required."),
            ..Signals::default()
        };
        assert!(detect(&signals, &[]).is_none());
    }

    #[test]
    fn verp_tags_come_off_the_delivered_to_address_not_the_sender() {
        let mut msg = message("mailer-daemon@googlemail.com", Some("<>"), "");
        msg.to_emails = vec!["bounces+c1s2@acme.com".to_owned()];
        assert_eq!(verp_candidates(&msg), vec!["c1s2".to_owned()]);

        // An untagged return path yields nothing rather than an empty lookup.
        msg.to_emails = vec!["bounces@acme.com".to_owned()];
        assert!(verp_candidates(&msg).is_empty());
    }

    #[test]
    fn the_delivered_to_header_is_read_when_the_to_header_is_an_alias() {
        let mut msg = message("mailer-daemon@example.net", Some("<>"), "");
        msg.to_emails = vec!["team@acme.com".to_owned()];
        msg.headers.insert(
            "Delivered-To".to_owned(),
            "bounces+c9s1@acme.com".to_owned(),
        );
        assert_eq!(verp_candidates(&msg), vec!["c9s1".to_owned()]);
    }

    #[test]
    fn the_quoted_message_id_outranks_the_one_scraped_out_of_prose() {
        let headers = "From: amy@acme.com\nMessage-ID: <step1-abc@acme.com>\n";
        let recovered = HeuristicBounce {
            original_message_id: Some("<scraped@elsewhere.test>".to_owned()),
            ..HeuristicBounce::default()
        };
        assert_eq!(
            message_id_candidates(Some(headers), Some(&recovered)),
            vec![
                "step1-abc@acme.com".to_owned(),
                "scraped@elsewhere.test".to_owned()
            ]
        );
        assert!(message_id_candidates(None, None).is_empty());
    }

    #[test]
    fn two_different_attempts_are_ambiguity_and_not_a_match() {
        let one = AttemptMatch {
            send_attempt_id: uuid::Uuid::now_v7(),
            scheduled_send_id: None,
            campaign_id: None,
            step_index: None,
            variant_id: None,
            lead_id: None,
            mailbox_id: tp_domain::ids::MailboxId::new(),
            envelope_to: "dana@example.net".to_owned(),
        };
        let mut two = one.clone();
        two.send_attempt_id = uuid::Uuid::now_v7();

        assert!(only_one(vec![]).is_none());
        assert!(only_one(vec![one.clone()]).is_some());
        // The same attempt found twice is still one attempt.
        assert!(only_one(vec![one.clone(), one.clone()]).is_some());
        // Two different ones is a guess we refuse to make.
        assert!(only_one(vec![one, two]).is_none());
    }

    #[test]
    fn the_suppression_reason_is_one_the_database_accepts() {
        assert!(crate::services::suppression::REASONS.contains(&SUPPRESSION_REASON));
    }

    #[test]
    fn the_recipient_window_is_bounded() {
        const { assert!(RECIPIENT_WINDOW_DAYS > 0 && RECIPIENT_WINDOW_DAYS <= 30) };
    }
}
