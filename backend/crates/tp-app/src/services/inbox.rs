//! The unified inbox: ingestion, thread reconstruction, classification, triage.
//!
//! This is where the operator spends hours a day, so the order of priorities in
//! this module is throughput, then correctness of the boring cases, then
//! expressiveness — in that order, and the third one loses every argument.
//!
//! # The four decisions this module owns
//!
//! 1. **Which thread an inbound message belongs to.** A ladder from strongest
//!    evidence to weakest ([`match_ladder`]). Every rung records what it matched
//!    on. When no rung is convincing the message becomes an **unmatched thread
//!    with scored candidates** — visible, resolvable, and never dropped.
//! 2. **Whether it is an auto-responder.** Scored, not decided by one header
//!    ([`score_auto_reply`]). An auto-reply reschedules the lead instead of
//!    burning it, and is never handed to an agent, because replying to an
//!    autoresponder is a mail loop and RFC 3834 says do not.
//! 3. **What it means.** Stage 0 is deterministic and always runs. Stage 1 is a
//!    model and is optional. Both may **abstain**, and neither may assert a
//!    fact about the world — `Meeting booked`, `Won` and `Lost` are tier-2
//!    labels that only a human sets, and the schema enforces it with a trigger.
//! 4. **Whether a human needs to see it.** `needs_you` is a stored column set
//!    at write time, so the landing view is one index probe.
//!
//! # Where the pure logic should eventually live
//!
//! `tp_domain::reply::{match_tier, autoresponder, thread}` is the module WP-05c
//! owns for exactly this logic, and at the time this package was written those
//! files were still stubs. The pure functions here — [`normalise_subject`],
//! [`split_quoted`], [`score_auto_reply`], [`parse_return_date`],
//! [`match_ladder`] — are written with no I/O and no `AppCtx` so that moving
//! them into that crate is a cut and paste plus a re-export. They are called
//! through this module's public surface, so the move does not touch a caller.
//!
//! # Every number in [`InboxPolicy`] is a default, not a finding
//!
//! The thresholds below were chosen conservatively and have not been measured
//! against real traffic. They are settings, they are labelled as our policy
//! wherever the UI shows them, and none of them may be published as a result.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike as _, Duration, NaiveDate, Utc, Weekday};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tp_db::repo::message::{
    self, AddressCandidate, IdentifierKind, MessageDirection, NewMessage, ThreadMatch,
};
use tp_db::repo::thread::{
    self, ClassificationOutcome, ClassificationRuleRow, InboxCounts, InboxView, MatchCandidate,
    MatchConfidence, MatchMethod, MessageEffect, NewClassification, NewOutOfOffice, NewThread,
    ThreadCursor, ThreadFilter, ThreadFolder, ThreadNoteRow, ThreadRow,
};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::ids::{
    CampaignId, ClassificationId, ClassificationRuleId, LeadId, LeadLabelId, MailboxId, MessageId,
    ThreadId, ThreadNoteId, UserId, WorkspaceId,
};

use crate::AppCtx;
use crate::events::EventNotice;

/// Everything this module refuses to hard-code.
///
/// **None of these numbers is measured.** They are conservative defaults,
/// exposed as settings so that revising them costs nothing, and they are never
/// presented as a finding about deliverability or about anybody's inbox.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InboxPolicy {
    /// At or above this model confidence, a label is applied and automation may
    /// fire. Half-open: `>= high`.
    pub confidence_high: f64,
    /// At or above this, a label is applied but the thread stays in `needs you`
    /// and no agent may send. Half-open: `[medium, high)`.
    pub confidence_medium: f64,
    /// How far back the weakest matching rung will look for an outbound message
    /// to the same address.
    pub address_lookback_days: i64,
    /// A scored candidate at or above this attaches automatically.
    pub auto_attach_score: f64,
    /// A scored candidate at or above this puts the unmatched thread in front
    /// of a human instead of leaving it in the unmatched pile.
    pub needs_you_score: f64,
    /// Additive score at which an auto-responder is certain.
    pub auto_reply_certain: i32,
    /// Additive score at which it is likely, and the sequence still must not
    /// advance.
    pub auto_reply_likely: i32,
    /// Auto-replies from one thread in 24 hours before rescheduling stops.
    pub auto_reply_loop_limit: i32,
    /// How long to pause a sequence when an out-of-office carries no date.
    pub ooo_default_defer_days: i64,
    /// How many corrections sharing a phrase propose a rule.
    pub rule_proposal_threshold: i64,
    /// Over what window.
    pub rule_proposal_window_days: i64,
    /// The most threads one bulk action may touch.
    pub bulk_cap: i64,
}

impl Default for InboxPolicy {
    fn default() -> Self {
        Self {
            confidence_high: 0.85,
            confidence_medium: 0.70,
            address_lookback_days: 90,
            auto_attach_score: 0.80,
            needs_you_score: 0.50,
            auto_reply_certain: 100,
            auto_reply_likely: 60,
            auto_reply_loop_limit: 3,
            ooo_default_defer_days: 7,
            rule_proposal_threshold: 5,
            rule_proposal_window_days: 30,
            bulk_cap: 1000,
        }
    }
}

/// Which confidence band a score falls in.
///
/// The bands are **half-open** and do not overlap: a score of exactly 0.85 is
/// `High` and nothing else. An earlier draft had `>= 0.85` and `<= 0.85` both
/// claiming it, which is the kind of boundary bug that produces two different
/// answers on two different code paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfidenceBand {
    /// Label applied, automation may fire.
    High,
    /// Label applied, thread stays in `needs you`, no agent send, no pipeline
    /// entry.
    Medium,
    /// No label. `Needs review`, with the top guesses offered.
    Low,
}

impl ConfidenceBand {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// May an automatic action — a pipeline entry, an agent send — fire on a
    /// classification in this band?
    #[must_use]
    pub const fn permits_automation(self) -> bool {
        matches!(self, Self::High)
    }
}

/// Which band a confidence falls in, under a policy.
#[must_use]
pub fn band_for(policy: &InboxPolicy, confidence: f64) -> ConfidenceBand {
    if confidence >= policy.confidence_high {
        ConfidenceBand::High
    } else if confidence >= policy.confidence_medium {
        ConfidenceBand::Medium
    } else {
        ConfidenceBand::Low
    }
}

// ── Pure text handling ──────────────────────────────────────────────────────

/// Reply and forward prefixes, lowercased, in the languages the shipped subject
/// heuristics cover. Extending this list is additive and safe.
const SUBJECT_PREFIXES: &[&str] = &[
    "re", "aw", "sv", "vs", "ref", "res", "rif", "odp", "ynt", "antw", "fwd", "fw", "wg", "tr",
    "vs", "enc", "rv", "doorst", "vl",
];

/// Strip reply/forward prefixes and fold whitespace.
///
/// `Re: Re[2]: FWD:  quick question ` becomes `quick question`. Used as a weak
/// matching signal and as the thread's display subject, never as a strong one:
/// two unrelated conversations can share a subject and frequently do.
#[must_use]
pub fn normalise_subject(subject: &str) -> String {
    let mut rest = subject.trim();
    while let Some(colon) = rest.find(':') {
        let Some(head) = rest.get(..colon) else { break };
        let head = head.trim().to_ascii_lowercase();
        // `re[2]` and `re(2)` are the same prefix with a counter.
        let base = head
            .split(['[', '('])
            .next()
            .unwrap_or(head.as_str())
            .trim()
            .to_owned();
        if !SUBJECT_PREFIXES.contains(&base.as_str()) {
            break;
        }
        let Some(tail) = rest.get(colon.saturating_add(1)..) else {
            break;
        };
        rest = tail.trim_start();
    }
    rest.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Where a reply stops and the quoted history begins.
const QUOTE_MARKERS: &[&str] = &[
    "-----original message-----",
    "________________________________",
    "--- original message ---",
    "begin forwarded message:",
];

/// Split a plain-text body into `(what they wrote, what they quoted)`.
///
/// The cut is the first line that is either a `>` quote, an `On … wrote:`
/// attribution, or one of the client-specific separators. Anything after it is
/// history. This is deliberately conservative: including a little history in
/// the reply text costs a slightly longer snippet, whereas cutting too early
/// loses the sentence the classifier needed.
#[must_use]
pub fn split_quoted(body: &str) -> (String, String) {
    let mut reply: Vec<&str> = Vec::new();
    let mut quoted: Vec<&str> = Vec::new();
    let mut in_quote = false;
    for line in body.lines() {
        if !in_quote {
            let trimmed = line.trim();
            let lowered = trimmed.to_ascii_lowercase();
            let is_attribution = (lowered.starts_with("on ") && lowered.ends_with("wrote:"))
                || QUOTE_MARKERS
                    .iter()
                    .any(|marker| lowered.starts_with(marker));
            if trimmed.starts_with('>') || is_attribution {
                in_quote = true;
            }
        }
        if in_quote {
            quoted.push(line);
        } else {
            reply.push(line);
        }
    }
    (reply.join("\n").trim().to_owned(), quoted.join("\n"))
}

/// Hash the quoted region for reconstruction rung 4.
///
/// Normalised first — quote markers, whitespace and case removed — because
/// every client re-wraps and re-prefixes the history it quotes, and a hash over
/// the raw bytes would match nothing.
#[must_use]
pub fn quoted_sha256(quoted: &str) -> Option<Vec<u8>> {
    let normalised: String = quoted
        .lines()
        .map(|line| line.trim_start_matches(['>', ' ', '\t']).trim_end())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();
    // Below this there is not enough text for a hash to mean anything, and a
    // collision would attach a stranger's reply to somebody's campaign.
    if normalised.len() < 64 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(normalised.as_bytes());
    Some(hasher.finalize().to_vec())
}

/// A snippet for the list view: the reply text, quoted history removed.
#[must_use]
pub fn snippet_of(reply_text: &str, limit: usize) -> String {
    let folded = reply_text.split_whitespace().collect::<Vec<_>>().join(" ");
    if folded.chars().count() <= limit {
        return folded;
    }
    folded.chars().take(limit).collect()
}

/// Whitespace-normalised substring check.
///
/// The cheapest available hallucination check: a model that claims a label must
/// return the verbatim span it read that from, and if the span is not in the
/// message the answer is discarded. One `contains()`.
#[must_use]
pub fn evidence_verified(body: &str, span: &str) -> bool {
    if span.trim().is_empty() {
        return false;
    }
    let fold = |text: &str| {
        text.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    fold(body).contains(&fold(span))
}

// ── Auto-responder detection ────────────────────────────────────────────────

/// One inbound message, as ingestion sees it.
///
/// Deliberately its own type rather than `tp_mail::mime::ParsedMessage`: the
/// two headers that decide an auto-reply most reliably —
/// `X-Auto-Response-Suppress` and `Precedence` — are not on the parsed message
/// yet, and a struct with named fields for them makes the gap visible instead
/// of silently absent. [`InboundMessage::header`] reads the rest.
///
/// It is serializable because the IMAP sync may either call
/// [`InboxService::ingest`] directly (the fast path, in process) or hand this
/// to the `inbox.ingest` job when it would rather not hold a connection open.
/// Bodies are capped by the sync before they become a payload.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct InboundMessage {
    /// The mailbox it arrived in.
    pub mailbox_id: Option<MailboxId>,
    /// When it arrived.
    pub received_at: Option<DateTime<Utc>>,
    /// `Message-ID`.
    pub message_id: Option<String>,
    /// `In-Reply-To`.
    pub in_reply_to: Option<String>,
    /// `References`, oldest first.
    pub references: Vec<String>,
    /// The provider's own message id.
    pub provider_message_id: Option<String>,
    /// The provider's own conversation id.
    pub provider_thread_id: Option<String>,
    /// IMAP UID.
    pub provider_uid: Option<i64>,
    /// IMAP folder.
    pub provider_folder: Option<String>,
    /// IMAP `UIDVALIDITY`.
    pub uid_validity: Option<i64>,
    /// `Subject`.
    pub subject: Option<String>,
    /// Sender address, lowercased.
    pub from_email: String,
    /// Sender display name.
    pub from_name: Option<String>,
    /// First Reply-To address when the sender provided one.
    pub reply_to_email: Option<String>,
    /// `To`, lowercased.
    pub to_emails: Vec<String>,
    /// `Cc`, lowercased.
    pub cc_emails: Vec<String>,
    /// `Return-Path`, verbatim. `<>` is the null return path and is meaningful.
    pub return_path: Option<String>,
    /// `Auto-Submitted` (RFC 3834).
    pub auto_submitted: Option<String>,
    /// `X-Auto-Response-Suppress`, which Exchange sets on its own auto-replies.
    pub auto_response_suppress: Option<String>,
    /// `Precedence`. A **weak** signal that never decides alone: plenty of
    /// ordinary corporate senders set `bulk`.
    pub precedence: Option<String>,
    /// `List-Id`.
    pub list_id: Option<String>,
    /// Plain-text body.
    pub text_body: Option<String>,
    /// Sanitised HTML body.
    pub html_body: Option<String>,
    /// Attachments present.
    pub has_attachments: bool,
    /// A DSN.
    pub is_dsn: bool,
    /// An ARF report.
    pub is_arf: bool,
    /// Every other header worth keeping, verbatim.
    pub headers: BTreeMap<String, String>,
}

impl InboundMessage {
    /// One header, case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The text the classifier and the guardrails read: the reply, without the
    /// quoted history.
    #[must_use]
    pub fn reply_text(&self) -> String {
        let body = self.text_body.clone().unwrap_or_default();
        split_quoted(&body).0
    }

    /// Rebuild the classifier's view of a message from the stored row.
    ///
    /// Classification runs as its own job, minutes or hours after ingestion and
    /// again whenever an operator asks for a re-run, so it has to be able to
    /// work from the database rather than from whatever the IMAP session
    /// happened to be holding.
    #[must_use]
    pub fn from_row(row: &tp_db::repo::message::MessageRow) -> Self {
        let mut headers = BTreeMap::new();
        if let Some(map) = row.headers.as_object() {
            for (name, value) in map {
                if let Some(text) = value.as_str() {
                    headers.insert(name.clone(), text.to_owned());
                }
            }
        }
        let read = |name: &str| headers.get(name).cloned();
        Self {
            mailbox_id: row.mailbox_id,
            received_at: row.received_at,
            message_id: row.mime_message_id.clone(),
            in_reply_to: row.in_reply_to.clone(),
            references: row.reference_ids.clone(),
            provider_message_id: row.provider_message_id.clone(),
            provider_thread_id: row.provider_thread_id.clone(),
            provider_uid: row.provider_uid,
            provider_folder: row.provider_folder.clone(),
            uid_validity: None,
            subject: row.subject.clone(),
            from_email: row.from_email.clone(),
            from_name: row.from_name.clone(),
            reply_to_email: row.reply_to_email.clone(),
            to_emails: row.to_emails.clone(),
            cc_emails: row.cc_emails.clone(),
            return_path: None,
            auto_submitted: read("Auto-Submitted"),
            auto_response_suppress: read("X-Auto-Response-Suppress"),
            precedence: read("Precedence"),
            list_id: read("List-Id"),
            text_body: row.body_text.clone(),
            html_body: row.body_html.clone(),
            has_attachments: row.has_attachments,
            is_dsn: row.is_dsn,
            is_arf: row.is_arf,
            headers,
        }
    }
}

/// How certain the auto-responder scoring is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoReplyTier {
    /// Certain. The sequence pauses and the lead is not marked replied.
    Certain,
    /// Likely. The sequence still must not advance, and a human sees it.
    Likely,
}

/// The result of scoring one message for auto-responder signals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoReplyVerdict {
    /// The additive score.
    pub score: i32,
    /// `None` below the likely threshold.
    pub tier: Option<AutoReplyTier>,
    /// Which signals fired, for the system card and for debugging a wrong call.
    pub signals: serde_json::Value,
}

impl AutoReplyVerdict {
    /// Is this an auto-responder at either tier?
    #[must_use]
    pub const fn is_auto_reply(&self) -> bool {
        self.tier.is_some()
    }
}

/// Subject fragments that suggest an absence message, across the languages the
/// shipped heuristics cover. **A weak signal**: it contributes, it never
/// decides on its own.
const OOO_SUBJECT_FRAGMENTS: &[&str] = &[
    "out of office",
    "out of the office",
    "automatic reply",
    "auto-reply",
    "autoreply",
    "away from my desk",
    "on leave",
    "on annual leave",
    "on holiday",
    "abwesenheit",
    "abwesend",
    "automatische antwort",
    "réponse automatique",
    "absence du bureau",
    "fuori sede",
    "risposta automatica",
    "ausencia",
    "respuesta automática",
    "afwezig",
    "automatisch antwoord",
    "frånvarande",
    "automatiskt svar",
];

/// Score a message for auto-responder signals.
///
/// Additive rather than a single test, because every individual signal has a
/// real false-positive rate and the expensive mistake — routing a human reply
/// past `Needs you` while pausing their sequence — is the one a single-signal
/// rule makes. `Precedence: bulk` in particular is demoted to a weak signal
/// that cannot reach the threshold on its own.
///
/// `seconds_since_send` is how long after our message this arrived, when we can
/// tell; under two minutes is a strong hint that nobody typed it.
#[must_use]
pub fn score_auto_reply(
    policy: &InboxPolicy,
    message: &InboundMessage,
    seconds_since_send: Option<i64>,
) -> AutoReplyVerdict {
    let mut score = 0_i32;
    let mut signals = serde_json::Map::new();
    // Whether the sender *told* us, as opposed to us inferring it. Only a
    // decisive signal may reach `Certain`; see the tier decision below.
    let mut decisive = false;

    // RFC 3834. `auto-replied` and `auto-generated` are unambiguous; the sender
    // is telling us in the one header that exists for the purpose.
    if let Some(value) = message.auto_submitted.as_deref() {
        let lowered = value.to_ascii_lowercase();
        if lowered.contains("auto-replied") || lowered.contains("auto-generated") {
            score = score.saturating_add(100);
            decisive = true;
            signals.insert("auto_submitted".into(), json!(lowered));
        }
    }
    // Exchange sets this on its own out-of-office replies.
    if let Some(value) = message.auto_response_suppress.as_deref() {
        score = score.saturating_add(60);
        signals.insert("auto_response_suppress".into(), json!(value));
    }
    // A null return path means "do not bounce this to me", which is what an
    // automatic message says and a person's mail client does not.
    if matches!(message.return_path.as_deref(), Some("<>" | "")) {
        score = score.saturating_add(40);
        signals.insert("null_return_path".into(), json!(true));
    }
    if let Some(subject) = message.subject.as_deref() {
        let lowered = subject.to_ascii_lowercase();
        if let Some(fragment) = OOO_SUBJECT_FRAGMENTS
            .iter()
            .find(|fragment| lowered.contains(*fragment))
        {
            score = score.saturating_add(35);
            signals.insert("subject_pattern".into(), json!(fragment));
        }
    }
    if let Some(seconds) = seconds_since_send
        && (0..120).contains(&seconds)
    {
        score = score.saturating_add(25);
        signals.insert("seconds_since_send".into(), json!(seconds));
    }
    // Deliberately weak, and deliberately last: `bulk` and `junk` are set by
    // plenty of ordinary corporate and list-configured senders.
    if let Some(value) = message.precedence.as_deref() {
        let lowered = value.to_ascii_lowercase();
        if lowered.contains("bulk") || lowered.contains("junk") || lowered.contains("auto_reply") {
            score = score.saturating_add(15);
            signals.insert("precedence".into(), json!(lowered));
        }
    }
    if message.list_id.is_some() {
        score = score.saturating_add(10);
        signals.insert("list_id".into(), json!(true));
    }

    // `Certain` requires a decisive signal, not an accumulation. Without the
    // `decisive` term the weak signals add up to exactly the certain bar
    // (subject 35 + null return path 40 + arrived-within-two-minutes 25 = 100),
    // so a person who happens to title their reply "Out of office" and answers
    // quickly from a mailbox with a null return path would be recorded as
    // *certainly* automatic — and a certain auto-reply does not stop the
    // sequence or count as a reply. Heuristics may reach `Likely`, which is
    // reviewable; only the sender saying so reaches `Certain`.
    let tier = if decisive && score >= policy.auto_reply_certain {
        Some(AutoReplyTier::Certain)
    } else if score >= policy.auto_reply_likely {
        Some(AutoReplyTier::Likely)
    } else {
        None
    };
    AutoReplyVerdict {
        score,
        tier,
        signals: serde_json::Value::Object(signals),
    }
}

/// Month names the return-date parser understands, English first because it is
/// the language most auto-replies in B2B outbound are written in.
const MONTHS: &[(&str, u32)] = &[
    ("january", 1),
    ("february", 2),
    ("march", 3),
    ("april", 4),
    ("may", 5),
    ("june", 6),
    ("july", 7),
    ("august", 8),
    ("september", 9),
    ("october", 10),
    ("november", 11),
    ("december", 12),
    ("januar", 1),
    ("februar", 2),
    ("märz", 3),
    ("mai", 5),
    ("juni", 6),
    ("juli", 7),
    ("oktober", 10),
    ("dezember", 12),
    ("janvier", 1),
    ("février", 2),
    ("mars", 3),
    ("avril", 4),
    ("juin", 6),
    ("juillet", 7),
    ("août", 8),
    ("septembre", 9),
    ("octobre", 10),
    ("novembre", 11),
    ("décembre", 12),
];

/// Where a parsed return date came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnDateSource {
    /// Two dates were found; the later one is the return.
    BodyRange,
    /// One date was found.
    BodySingle,
    /// The subject carried it.
    Subject,
}

impl ReturnDateSource {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BodyRange => "body_range",
            Self::BodySingle => "body_single",
            Self::Subject => "subject",
        }
    }
}

/// Find the date an out-of-office says its author is back.
///
/// Handles ISO `2026-03-15`, `15 March`, `March 15`, `15 Mar 2026` and
/// `15.03.2026`, with or without a year; a missing year resolves to the next
/// occurrence at or after `today`, because an auto-reply is never about last
/// spring. When two dates appear the later one wins — "away 3 March until 15
/// March" returns the 15th.
///
/// Returns `None` rather than guessing. A wrong return date silently delays a
/// sequence by weeks, and "no date found" has a defined behaviour: pause for
/// the policy default and put the thread in front of a human.
#[must_use]
pub fn parse_return_date(text: &str, today: NaiveDate) -> Option<(NaiveDate, ReturnDateSource)> {
    let mut found: Vec<NaiveDate> = Vec::new();
    let lowered = text.to_lowercase();
    let tokens: Vec<&str> = lowered
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"'))
        .filter(|token| !token.is_empty())
        .collect();

    for (index, token) in tokens.iter().enumerate() {
        let cleaned = token.trim_matches(|c: char| c == '.' || c == ':');
        // ISO and dotted numeric forms.
        if let Some(date) = parse_numeric_date(cleaned) {
            found.push(date);
            continue;
        }
        // `march 15` / `15 march`, either order, optional following year.
        let Some(month) = month_number(cleaned) else {
            continue;
        };
        let previous = index
            .checked_sub(1)
            .and_then(|prev| tokens.get(prev))
            .and_then(|token| day_number(token));
        let next = tokens
            .get(index.saturating_add(1))
            .and_then(|token| day_number(token));
        let Some(day) = next.or(previous) else {
            continue;
        };
        let year = tokens
            .get(index.saturating_add(2))
            .and_then(|token| year_number(token))
            .or_else(|| {
                tokens
                    .get(index.saturating_add(1))
                    .and_then(|token| year_number(token))
            });
        let candidate = match year {
            Some(year) => NaiveDate::from_ymd_opt(year, month, day),
            None => NaiveDate::from_ymd_opt(today.year(), month, day).map(|date| {
                if date < today {
                    NaiveDate::from_ymd_opt(today.year().saturating_add(1), month, day)
                        .unwrap_or(date)
                } else {
                    date
                }
            }),
        };
        if let Some(date) = candidate {
            found.push(date);
        }
    }

    let source = if found.len() > 1 {
        ReturnDateSource::BodyRange
    } else {
        ReturnDateSource::BodySingle
    };
    found.into_iter().max().map(|date| (date, source))
}

/// `2026-03-15`, `15.03.2026`, `15/03/2026`.
fn parse_numeric_date(token: &str) -> Option<NaiveDate> {
    let parts: Vec<&str> = token.split(['-', '.', '/']).collect();
    let [first, second, third] = parts.as_slice() else {
        return None;
    };
    let first: i32 = first.parse().ok()?;
    let second: u32 = second.parse().ok()?;
    let third: i32 = third.parse().ok()?;
    if first > 31 {
        // Year first: ISO.
        return NaiveDate::from_ymd_opt(first, second, u32::try_from(third).ok()?);
    }
    if third > 31 {
        // Year last. Day-first is the only unambiguous reading we accept: an
        // American `03/15/2026` still parses, because 15 cannot be a month and
        // the fallback below catches it.
        let day = u32::try_from(first).ok()?;
        return NaiveDate::from_ymd_opt(third, second, day)
            .or_else(|| NaiveDate::from_ymd_opt(third, day, second));
    }
    None
}

fn month_number(token: &str) -> Option<u32> {
    MONTHS
        .iter()
        .find(|(name, _)| {
            *name == token
                // Three-letter abbreviations: `mar`, `sep`, `dec`.
                || (token.len() >= 3 && name.starts_with(token))
        })
        .map(|(_, number)| *number)
}

fn day_number(token: &str) -> Option<u32> {
    let cleaned = token.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '.');
    let day: u32 = cleaned.parse().ok()?;
    (1..=31).contains(&day).then_some(day)
}

fn year_number(token: &str) -> Option<i32> {
    let year: i32 = token.parse().ok()?;
    (2000..=2100).contains(&year).then_some(year)
}

/// The next business day at or after `date`.
///
/// A sequence that resumes on a Saturday resumes on a Monday in practice, so it
/// may as well say so.
#[must_use]
pub fn next_business_day(date: NaiveDate) -> NaiveDate {
    let mut candidate = date;
    for _ in 0..7 {
        if !matches!(candidate.weekday(), Weekday::Sat | Weekday::Sun) {
            return candidate;
        }
        candidate = candidate.succ_opt().unwrap_or(candidate);
    }
    candidate
}

// ── The reconstruction ladder ───────────────────────────────────────────────

/// What each rung of the ladder found, gathered by the caller.
///
/// Separating "look these things up" from "decide what they mean" is what makes
/// the decision testable without a database — and the decision is the part that
/// attaches a stranger's reply to somebody's campaign when it is wrong.
#[derive(Debug, Clone, Default)]
pub struct LadderInput {
    /// Rung 1: our VERP return path decoded to a send we know.
    pub verp: Option<(ThreadId, LeadId)>,
    /// Rung 2: `In-Reply-To` or `References` named an id we know.
    pub mime: Option<ThreadMatch>,
    /// Whether that hit came from `In-Reply-To` specifically.
    pub mime_was_in_reply_to: bool,
    /// Rung 3: the provider's conversation id.
    pub provider_thread: Option<ThreadId>,
    /// Rung 4: the quoted region hashed to something we sent.
    pub quoted: Option<ThreadId>,
    /// Rung 5: recent outbound messages to this address.
    pub address_candidates: Vec<AddressCandidate>,
}

/// What the ladder decided.
#[derive(Debug, Clone, PartialEq)]
pub enum LadderOutcome {
    /// Attach to this thread.
    Attach {
        /// The thread.
        thread_id: ThreadId,
        /// Which rung.
        method: MatchMethod,
        /// How much to trust it.
        confidence: MatchConfidence,
        /// How many identifiers agreed.
        signals: i32,
    },
    /// No thread, but we are confident enough about the lead to open one in
    /// `primary` rather than leaving it unmatched.
    NewForLead {
        /// The lead.
        lead_id: LeadId,
        /// Its campaign, when the outbound message named one.
        campaign_id: Option<CampaignId>,
        /// The mailbox the conversation belongs to.
        mailbox_id: Option<MailboxId>,
        /// Which rung.
        method: MatchMethod,
        /// The score that cleared the auto-attach threshold.
        score: f64,
    },
    /// Nothing convincing. The thread is created unmatched, with candidates.
    Unmatched {
        /// The top guesses, best first, for `/inbox/unmatched`.
        candidates: Vec<MatchCandidate>,
        /// Whether the best guess is good enough to put in front of a human
        /// rather than leaving in the unmatched pile.
        needs_you: bool,
    },
}

/// Decide which thread an inbound message belongs to.
///
/// Strongest evidence first. The first rung that hits wins, and the outcome
/// carries which rung it was, so `thread.match_method` can answer "why is this
/// reply in this campaign" without anybody re-deriving it.
///
/// The weakest rung — "we mailed this address recently" — never attaches on its
/// own unless it scores above [`InboxPolicy::auto_attach_score`]. Below that the
/// message becomes a visible unmatched thread with its candidates attached,
/// because a wrong auto-attach corrupts a campaign's reply rate and an unmatched
/// thread costs one click.
#[must_use]
pub fn match_ladder(
    policy: &InboxPolicy,
    input: &LadderInput,
    received_at: DateTime<Utc>,
) -> LadderOutcome {
    if let Some((thread_id, _lead)) = input.verp {
        return LadderOutcome::Attach {
            thread_id,
            method: MatchMethod::Verp,
            confidence: MatchConfidence::High,
            signals: 1,
        };
    }
    if let Some(hit) = input.mime {
        return LadderOutcome::Attach {
            thread_id: hit.thread_id,
            method: if input.mime_was_in_reply_to {
                MatchMethod::InReplyTo
            } else {
                MatchMethod::References
            },
            confidence: MatchConfidence::High,
            signals: i32::try_from(hit.signals).unwrap_or(1),
        };
    }
    if let Some(thread_id) = input.provider_thread {
        return LadderOutcome::Attach {
            thread_id,
            method: MatchMethod::ProviderThread,
            confidence: MatchConfidence::Medium,
            signals: 1,
        };
    }
    if let Some(thread_id) = input.quoted {
        return LadderOutcome::Attach {
            thread_id,
            method: MatchMethod::QuotedBody,
            confidence: MatchConfidence::Medium,
            signals: 1,
        };
    }

    let mut scored: Vec<(f64, &AddressCandidate)> = input
        .address_candidates
        .iter()
        .filter_map(|candidate| {
            candidate
                .lead_id
                .map(|_| (address_score(policy, candidate, received_at), candidate))
        })
        .collect();
    scored.sort_by(|left, right| right.0.total_cmp(&left.0));

    if let Some((score, best)) = scored.first()
        && *score >= policy.auto_attach_score
        && let Some(lead_id) = best.lead_id
    {
        return match best.thread_id {
            Some(thread_id) => LadderOutcome::Attach {
                thread_id,
                method: MatchMethod::Address,
                confidence: MatchConfidence::Low,
                signals: 1,
            },
            None => LadderOutcome::NewForLead {
                lead_id,
                campaign_id: best.campaign_id,
                mailbox_id: best.mailbox_id,
                method: MatchMethod::Address,
                score: *score,
            },
        };
    }

    let needs_you = scored
        .first()
        .is_some_and(|(score, _)| *score >= policy.needs_you_score);
    let candidates = scored
        .into_iter()
        .take(5)
        .filter_map(|(score, candidate)| {
            candidate.lead_id.map(|lead_id| MatchCandidate {
                lead_id,
                campaign_id: candidate.campaign_id,
                signal: "address".to_owned(),
                score,
                evidence: json!({
                    "outbound_at": candidate.occurred_at,
                    "subject": candidate.subject_normalised,
                }),
            })
        })
        .collect();
    LadderOutcome::Unmatched {
        candidates,
        needs_you,
    }
}

/// Score one address candidate: recency, decaying over the lookback window.
///
/// A reply an hour after we mailed somebody is almost certainly to that mail. A
/// reply eighty days later, from an address we mailed once, is a guess — and it
/// is scored like one.
fn address_score(
    policy: &InboxPolicy,
    candidate: &AddressCandidate,
    received_at: DateTime<Utc>,
) -> f64 {
    let age_days = (received_at - candidate.occurred_at).num_days().max(0);
    let window = policy.address_lookback_days.max(1);
    if age_days >= window {
        return 0.0;
    }
    // Linear decay from 0.95 at zero days to 0.10 at the window edge. Chosen
    // conservatively; it is a setting, not a measurement.
    let ratio = f64::from(i32::try_from(age_days).unwrap_or(i32::MAX))
        / f64::from(i32::try_from(window).unwrap_or(i32::MAX));
    0.95_f64 - (0.85_f64 * ratio)
}

// ── Deterministic classification (stage 0) ──────────────────────────────────

/// What stage 0 decided without a model.
#[derive(Debug, Clone, PartialEq)]
pub enum Stage0 {
    /// An explicit unsubscribe request. Always acts, in the safe direction.
    Unsubscribe,
    /// An auto-responder. The sequence pauses; the lead is not marked replied.
    AutoReply(AutoReplyVerdict),
    /// A delivery failure. Leaves the inbox for deliverability entirely.
    Bounce,
    /// Nothing deterministic. Stage 1 may look, or the thread waits for a human.
    Undecided,
}

/// Phrases that are an unsubscribe request in any reasonable reading.
///
/// Deliberately short and unambiguous. A false positive here suppresses a real
/// prospect, so "remove" on its own — which appears in "remove me from that
/// thread" and in "remove the discount" — is not on the list.
const UNSUBSCRIBE_PHRASES: &[&str] = &[
    "unsubscribe",
    "please remove me",
    "remove me from your list",
    "take me off your list",
    "opt me out",
    "do not contact me",
    "don't contact me",
    "stop emailing me",
    "stop contacting me",
];

/// Run the deterministic pass. Always runs, needs no model, costs no tokens.
#[must_use]
pub fn stage0(policy: &InboxPolicy, message: &InboundMessage) -> Stage0 {
    if message.is_dsn || message.is_arf {
        return Stage0::Bounce;
    }
    let verdict = score_auto_reply(policy, message, None);
    if verdict.is_auto_reply() {
        return Stage0::AutoReply(verdict);
    }
    let reply = message.reply_text().to_lowercase();
    // Only the reply text, never the quoted history: our own footer contains
    // the word "unsubscribe" and quoting it back is not a request.
    if UNSUBSCRIBE_PHRASES
        .iter()
        .any(|phrase| reply.contains(phrase))
    {
        return Stage0::Unsubscribe;
    }
    Stage0::Undecided
}

// ── Operator-owned rules ────────────────────────────────────────────────────

/// A rule that fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    /// Which rule.
    pub rule_id: ClassificationRuleId,
    /// What it does.
    pub action: String,
    /// The label it sets, for `set_label`.
    pub label_id: Option<LeadLabelId>,
    /// The text that matched, for the Why panel.
    pub evidence: String,
}

/// Evaluate the operator's rules in priority order; the first hit wins.
///
/// A rule outranks the model, always. It is deterministic, the operator wrote
/// it (or accepted it from a proposal built out of their own corrections), and
/// they can read it — which is the whole reason it beats a probability.
///
/// **`regex` rules are skipped**, and the caller is told: this build does not
/// link a regular-expression engine into `tp-app`, so a regex rule would
/// silently never fire. Skipping it loudly is the honest behaviour; the API
/// refuses to create one.
#[must_use]
pub fn evaluate_rules(
    rules: &[ClassificationRuleRow],
    message: &InboundMessage,
) -> Option<RuleHit> {
    let subject = message.subject.clone().unwrap_or_default();
    let reply = message.reply_text();
    for rule in rules.iter().filter(|rule| rule.enabled) {
        let haystack: String = match rule.applies_to.as_str() {
            "thread_subject" => subject.clone(),
            _ => format!("{subject}\n{reply}"),
        };
        let matched = match rule.match_kind.as_str() {
            "phrase" => contains(&haystack, &rule.pattern, rule.case_sensitive),
            "subject" => contains(&subject, &rule.pattern, rule.case_sensitive),
            "sender_address" => message.from_email.eq_ignore_ascii_case(rule.pattern.trim()),
            "sender_domain" => message
                .from_email
                .rsplit('@')
                .next()
                .is_some_and(|domain| domain.eq_ignore_ascii_case(rule.pattern.trim())),
            "header" => match rule.pattern.split_once(':') {
                Some((name, wanted)) => message
                    .header(name.trim())
                    .is_some_and(|value| contains(value, wanted.trim(), rule.case_sensitive)),
                None => message.header(rule.pattern.trim()).is_some(),
            },
            // Anything else, including `regex`: no match. A regex rule never
            // fires in this build and the API refuses to create one, so this is
            // a belt-and-braces arm rather than the enforcement point.
            _ => false,
        };
        if matched {
            return Some(RuleHit {
                rule_id: rule.id,
                action: rule.action.clone(),
                label_id: rule.label_id,
                evidence: rule.pattern.clone(),
            });
        }
    }
    None
}

fn contains(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.contains(needle)
    } else {
        haystack.to_lowercase().contains(&needle.to_lowercase())
    }
}

// ── The model seam ──────────────────────────────────────────────────────────

/// What a model returned about one message.
#[derive(Debug, Clone)]
pub struct ModelVerdict {
    /// The label it chose.
    pub label_id: LeadLabelId,
    /// Its self-reported confidence. Treated as an ordering, never as a
    /// calibrated probability.
    pub confidence: f64,
    /// The verbatim span it read the answer from. Verified server-side.
    pub evidence_span: String,
    /// One line for the Why panel.
    pub rationale: Option<String>,
    /// Which provider.
    pub provider: String,
    /// Which model.
    pub model_id: String,
    /// Prompt version, so a regression is attributable.
    pub prompt_version: String,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
    /// Wall time.
    pub latency_ms: Option<i32>,
}

/// Why a model could not answer.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ModelError {
    /// No provider is configured. The product works fully without one; this is
    /// not an error condition, it is the default state of a fresh install.
    #[error("no model provider is configured")]
    Unconfigured,
    #[error("no eligible label matched this reply")]
    NoMatch,
    /// The provider failed or returned something unusable.
    #[error("{0}")]
    Failed(String),
}

/// A label that this workspace allows the classifier to apply.
#[derive(Debug, sqlx::FromRow)]
pub struct ReplyLabel {
    pub id: LeadLabelId,
    pub name: String,
    pub description: String,
}

/// The bring-your-own-model seam for classification.
///
/// One method, no vendor in the signature. An instance with no provider
/// configured has no implementation registered and every classification comes
/// out of stage 0 and the operator's rules — which is a working product, not a
/// degraded one.
#[async_trait::async_trait]
pub trait ReplyClassifier: Send + Sync + std::fmt::Debug {
    /// Classify one message against the workspace's labels.
    async fn classify(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        message: &InboundMessage,
        labels: &[ReplyLabel],
    ) -> Result<ModelVerdict, ModelError>;
}

// ── Service ─────────────────────────────────────────────────────────────────

/// Everything the inbox can fail with.
#[derive(Debug, thiserror::Error)]
pub enum InboxError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The thread is not in this workspace, or does not exist.
    #[error("thread not found")]
    NotFound,
    /// Somebody else took the thread first.
    #[error("that thread was assigned to somebody else")]
    AssignmentConflict,
    // No `NoOriginatingMailbox` here. The reply path is
    // `MessageService::compose`, which raises `MessageError::NoOriginatingMailbox`
    // from services/message.rs:1002 and is mapped to `imap_required` by
    // v1/messages.rs:112. This enum carried a variant of the same name that
    // only the deleted `InboxService::reply_from` could construct, so
    // `/threads` documented a failure it could not produce.
    /// A bulk action named more threads than the cap allows.
    #[error("a bulk action may touch at most {cap} threads")]
    BulkTooLarge {
        /// The cap.
        cap: i64,
    },
    /// A rule kind this build cannot evaluate.
    #[error("regular-expression rules are not available in this build")]
    RegexUnsupported,
}

/// The unified inbox.
#[derive(Debug, Clone)]
pub struct InboxService {
    ctx: AppCtx,
    policy: InboxPolicy,
}

/// What one ingested message did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingested {
    /// Already stored. An IMAP sync is at-least-once, so this is the normal
    /// outcome of a retry, not a problem.
    Duplicate,
    /// Stored and attached.
    Stored {
        /// The message row.
        message_id: MessageId,
        /// The thread it joined or created.
        thread_id: ThreadId,
        /// Whether that thread is unmatched and awaiting a human.
        unmatched: bool,
    },
}

impl InboxService {
    /// Build the service with the default policy.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self {
            ctx,
            policy: InboxPolicy::default(),
        }
    }

    /// Override the policy — the hook every test and every settings screen
    /// uses.
    #[must_use]
    pub const fn with_policy(mut self, policy: InboxPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy in force.
    #[must_use]
    pub const fn policy(&self) -> &InboxPolicy {
        &self.policy
    }

    /// Ingest one inbound message.
    ///
    /// Idempotent by construction: the IMAP UID and the `Message-ID` are both
    /// checked before anything is written, and everything after that happens in
    /// one transaction. A worker that dies half way leaves either the whole
    /// message or none of it.
    ///
    /// Nothing here classifies. Classification is a separate job so that a
    /// model outage cannot stall ingestion, and so the thread is readable while
    /// it is still `Classifying…`.
    pub async fn ingest(
        &self,
        workspace: WorkspaceId,
        message: &InboundMessage,
    ) -> Result<Ingested, InboxError> {
        let scope = WorkspaceScope::system_for(workspace);
        let received_at = message.received_at.unwrap_or_else(|| self.ctx.now());
        let mut conn = scope.acquire(self.ctx.pool()).await?;

        if let (Some(mailbox), Some(uid), Some(folder)) = (
            message.mailbox_id,
            message.provider_uid,
            message.provider_folder.as_deref(),
        ) && message::exists_by_provider_uid(
            &mut conn,
            mailbox,
            folder,
            uid,
            message.uid_validity,
        )
        .await?
        {
            return Ok(Ingested::Duplicate);
        }
        if let Some(mime_id) = message.message_id.as_deref()
            && message::exists_by_mime_id(&mut conn, workspace, mime_id).await?
        {
            return Ok(Ingested::Duplicate);
        }

        let mut ancestors = message.references.clone();
        if let Some(parent) = message.in_reply_to.clone()
            && !ancestors.contains(&parent)
        {
            ancestors.push(parent);
        }
        let (reply_text, quoted_text) = split_quoted(message.text_body.as_deref().unwrap_or(""));
        let quoted_hash = quoted_sha256(&quoted_text);
        let outcome = self
            .resolve_thread(
                &mut conn,
                workspace,
                message,
                &ancestors,
                quoted_hash.as_deref(),
                received_at,
            )
            .await?;
        // Every read is done. Give the connection back before opening the
        // write transaction: holding two connections per ingested message would
        // halve the pool under a burst, and a burst is exactly when the inbox
        // is busy.
        drop(conn);

        let verdict = score_auto_reply(&self.policy, message, None);
        let row = Self::build_row(
            workspace,
            message,
            received_at,
            &reply_text,
            &verdict,
            quoted_hash,
        );
        let stored = self
            .write_ingest(
                workspace, &scope, row, message, &ancestors, outcome, &verdict,
            )
            .await?;

        if let Ingested::Stored { thread_id, .. } = &stored {
            self.ctx.bus().publish(EventNotice::new(
                workspace.as_uuid(),
                "message.received",
                thread_id.as_uuid(),
            ));
        }
        Ok(stored)
    }

    async fn resolve_thread(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        message: &InboundMessage,
        ancestors: &[String],
        quoted_hash: Option<&[u8]>,
        received_at: DateTime<Utc>,
    ) -> Result<LadderOutcome, DbError> {
        let mime = message::thread_by_mime_ids(conn, workspace, ancestors).await?;
        if mime.is_none()
            && let Some(mailbox) = message.mailbox_id
            && let Ok(sender) = tp_db::repo::lead::normalize_email(&message.from_email)
            && let Some((lead_id, campaign, direct)) = message::campaign_reply(
                conn,
                workspace,
                mailbox,
                &sender.normalized,
                ancestors,
                message.in_reply_to.as_deref(),
            )
            .await?
        {
            return Ok(LadderOutcome::NewForLead {
                lead_id,
                campaign_id: Some(campaign),
                mailbox_id: Some(mailbox),
                method: if direct {
                    MatchMethod::InReplyTo
                } else {
                    MatchMethod::References
                },
                score: 1.0,
            });
        }
        let provider_thread = match (message.mailbox_id, message.provider_thread_id.as_deref()) {
            (Some(mailbox), Some(id)) => {
                message::thread_by_provider_thread(conn, mailbox, id).await?
            }
            _ => None,
        };
        let quoted = match quoted_hash {
            Some(hash) => message::thread_by_quoted_hash(conn, workspace, hash).await?,
            None => None,
        };
        let since = received_at - Duration::days(self.policy.address_lookback_days);
        let address_candidates =
            message::recent_outbound_to_address(conn, workspace, &message.from_email, since, 10)
                .await?;
        let ladder = LadderInput {
            verp: None,
            mime,
            mime_was_in_reply_to: message
                .in_reply_to
                .as_ref()
                .is_some_and(|parent| ancestors.last() == Some(parent)),
            provider_thread,
            quoted,
            address_candidates,
        };
        Ok(match_ladder(&self.policy, &ladder, received_at))
    }

    /// Assemble the row to store. Pure apart from minting the id.
    fn build_row(
        workspace: WorkspaceId,
        message: &InboundMessage,
        received_at: DateTime<Utc>,
        reply_text: &str,
        verdict: &AutoReplyVerdict,
        quoted_hash: Option<Vec<u8>>,
    ) -> NewMessage {
        let subject_normalised = message.subject.as_deref().map(normalise_subject);
        let mut headers = serde_json::Map::new();
        for (name, value) in &message.headers {
            headers.insert(name.clone(), json!(value));
        }
        if let Some(value) = message.auto_submitted.as_deref() {
            headers.insert("Auto-Submitted".into(), json!(value));
        }
        if let Some(value) = message.precedence.as_deref() {
            headers.insert("Precedence".into(), json!(value));
        }
        NewMessage {
            id: MessageId::new(),
            workspace_id: workspace,
            occurred_at: received_at,
            thread_id: None,
            mailbox_id: message.mailbox_id,
            direction: MessageDirection::Inbound,
            mime_message_id: message.message_id.clone(),
            in_reply_to: message.in_reply_to.clone(),
            reference_ids: message.references.clone(),
            provider_message_id: message.provider_message_id.clone(),
            provider_thread_id: message.provider_thread_id.clone(),
            provider_uid: message.provider_uid,
            provider_folder: message.provider_folder.clone(),
            uid_validity: message.uid_validity,
            subject: message.subject.clone(),
            subject_normalised,
            from_email: message.from_email.clone(),
            from_name: message.from_name.clone(),
            to_emails: message.to_emails.clone(),
            cc_emails: message.cc_emails.clone(),
            reply_to_email: message.reply_to_email.clone(),
            return_path: message.return_path.clone(),
            body_text: message.text_body.clone(),
            body_html: message.html_body.clone(),
            snippet: Some(snippet_of(reply_text, 400)),
            quoted_body_sha256: quoted_hash,
            headers: serde_json::Value::Object(headers),
            size_bytes: None,
            has_attachments: message.has_attachments,
            is_auto_reply: verdict.is_auto_reply(),
            is_dsn: message.is_dsn,
            is_arf: message.is_arf,
            scheduled_send_id: None,
            campaign_id: None,
            step_index: None,
            variant_id: None,
            lead_id: None,
            sent_at: None,
            received_at: Some(received_at),
            raw_available: false,
        }
    }

    /// The write half of [`Self::ingest`]: one transaction, everything or
    /// nothing.
    #[allow(
        clippy::too_many_lines,
        reason = "one transaction, and splitting it would mean passing an open \
                  transaction between functions — which is how a message ends \
                  up stored without its thread counters"
    )]
    async fn write_ingest(
        &self,
        workspace: WorkspaceId,
        scope: &WorkspaceScope,
        mut row: NewMessage,
        message: &InboundMessage,
        ancestors: &[String],
        outcome: LadderOutcome,
        verdict: &AutoReplyVerdict,
    ) -> Result<Ingested, InboxError> {
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let subject_normalised = row.subject_normalised.clone();
        let occurred_at = row.occurred_at;

        let (thread_id, unmatched) = match outcome {
            // The thread already records which rung attached it and how much
            // that was worth; a later message on the same conversation does not
            // rewrite that history.
            LadderOutcome::Attach { thread_id, .. } => {
                let linked = thread::find(&mut tx, workspace, thread_id)
                    .await?
                    .ok_or(InboxError::NotFound)?;
                row.lead_id = linked.lead_id;
                row.campaign_id = linked.campaign_id;
                (thread_id, false)
            }
            LadderOutcome::NewForLead {
                lead_id,
                campaign_id,
                mailbox_id,
                method,
                ..
            } => {
                let thread = NewThread {
                    id: ThreadId::new(),
                    workspace_id: workspace,
                    subject: message.subject.clone(),
                    subject_normalised: subject_normalised.clone(),
                    lead_id: Some(lead_id),
                    campaign_id,
                    mailbox_id: mailbox_id.or(message.mailbox_id),
                    provider_thread_id: message.provider_thread_id.clone(),
                    folder: ThreadFolder::Primary,
                    match_method: method,
                    match_confidence: Some(match method {
                        MatchMethod::InReplyTo | MatchMethod::References => MatchConfidence::High,
                        _ => MatchConfidence::Low,
                    }),
                    match_signal_count: 1,
                };
                thread::insert(&mut tx, &thread).await?;
                row.lead_id = Some(lead_id);
                row.campaign_id = campaign_id;
                (thread.id, false)
            }
            LadderOutcome::Unmatched {
                candidates,
                needs_you,
            } => {
                let thread = NewThread {
                    id: ThreadId::new(),
                    workspace_id: workspace,
                    subject: message.subject.clone(),
                    subject_normalised: subject_normalised.clone(),
                    lead_id: None,
                    campaign_id: None,
                    mailbox_id: message.mailbox_id,
                    provider_thread_id: message.provider_thread_id.clone(),
                    folder: ThreadFolder::Unmatched,
                    match_method: MatchMethod::None,
                    match_confidence: None,
                    match_signal_count: 0,
                };
                thread::insert(&mut tx, &thread).await?;
                if !candidates.is_empty() {
                    thread::replace_match_candidates(&mut tx, workspace, thread.id, &candidates)
                        .await?;
                }
                // `unmatched` here means "left in the unmatched rail". Above the
                // needs-you threshold the thread goes in front of a human
                // instead, and appears in exactly one of the two places.
                (thread.id, !needs_you)
            }
        };

        row.thread_id = Some(thread_id);
        let message_id = row.id;
        message::insert(&mut tx, &row).await?;

        if let Some(mime_id) = row.mime_message_id.as_deref() {
            if !message::record_identifier(
                &mut tx,
                workspace,
                mime_id,
                IdentifierKind::Observed,
                Some((message_id, occurred_at)),
                Some(thread_id),
            )
            .await?
            {
                tx.rollback().await.map_err(DbError::from)?;
                return Ok(Ingested::Duplicate);
            }
            message::resolve_reference_parents(&mut tx, workspace, mime_id, message_id).await?;
        }
        for ancestor in ancestors {
            message::record_identifier(
                &mut tx,
                workspace,
                ancestor,
                IdentifierKind::Referenced,
                None,
                Some(thread_id),
            )
            .await?;
        }
        message::record_references(
            &mut tx,
            workspace,
            message_id,
            occurred_at,
            ancestors,
            row.in_reply_to.as_deref(),
        )
        .await?;

        // Two rules decide whether this lands in front of a human.
        //
        // An auto-responder never does: it is handled by the out-of-office
        // path, which reschedules the step and posts a system card. Neither
        // does a bounce, which belongs to deliverability.
        //
        // And **one home per thread**: an unmatched thread whose best guess was
        // too weak lives in the unmatched rail and only there. Putting it in
        // both places is how `Needs you` stops being a queue that empties.
        let needs_human = !verdict.is_auto_reply() && !row.is_dsn && !row.is_arf && !unmatched;
        thread::apply_message(
            &mut tx,
            workspace,
            thread_id,
            MessageEffect {
                occurred_at,
                inbound: true,
                unread: true,
                has_attachments: row.has_attachments,
                auto_reply: verdict.is_auto_reply(),
                needs_you: needs_human,
            },
        )
        .await?;
        thread::upsert_participant(
            &mut tx,
            workspace,
            thread_id,
            &row.from_email,
            row.from_name.as_deref(),
            "lead",
            occurred_at,
        )
        .await?;
        for recipient in &row.to_emails {
            thread::upsert_participant(
                &mut tx,
                workspace,
                thread_id,
                recipient,
                None,
                "mailbox",
                occurred_at,
            )
            .await?;
        }
        thread::refresh_participants(&mut tx, workspace, thread_id).await?;
        let now = self.ctx.now();
        crate::jobs::automation_run::on_reply(
            &mut tx,
            workspace,
            thread_id,
            &row,
            &stage0(&self.policy, message),
            now,
        )
        .await?;
        crate::services::webhook::record_reply(
            &mut tx,
            workspace,
            thread_id,
            &row,
            verdict.is_auto_reply(),
            now,
        )
        .await?;
        crate::jobs::reply_ingest::enqueue_classification(
            &mut tx, workspace, thread_id, message_id, now,
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;

        Ok(Ingested::Stored {
            message_id,
            thread_id,
            unmatched,
        })
    }

    /// Classify one thread.
    ///
    /// Stage 0 first, then the operator's rules, then the model if one is
    /// configured. Every path can end in an abstention, and an abstention is
    /// stored as a first-class result with its reason — a thread the classifier
    /// declined is a thread a human is asked about, not a thread silently
    /// labelled `Neutral`.
    #[allow(
        clippy::too_many_lines,
        reason = "the three classification stages read as one ordered decision; \
                  splitting them would hide the precedence that is the whole \
                  point — rules outrank the model, and stage 0 outranks both"
    )]
    pub async fn classify(
        &self,
        workspace: WorkspaceId,
        thread_id: ThreadId,
        message: &InboundMessage,
        labels: &[ReplyLabel],
        model: Option<&dyn ReplyClassifier>,
    ) -> Result<ClassificationId, InboxError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rules = thread::list_rules(&mut conn, workspace, true).await?;
        let inbound = message::latest_inbound(&mut conn, workspace, thread_id).await?;
        let inbound_ref = inbound.map(|row| (row.id, row.occurred_at));
        drop(conn);

        let mut new = NewClassification {
            id: ClassificationId::new(),
            workspace_id: workspace,
            thread_id,
            message: inbound_ref,
            outcome: ClassificationOutcome::Abstained,
            label_id: None,
            confidence: None,
            band: None,
            stage: "deterministic".to_owned(),
            rule_id: None,
            evidence_span: None,
            evidence_verified: false,
            rationale: None,
            abstain_reason: Some("below_threshold".to_owned()),
            model_provider: None,
            model_id: None,
            prompt_version: None,
            config_hash: None,
            tokens_in: None,
            tokens_out: None,
            cost_micros: None,
            latency_ms: None,
        };
        let mut label_for_thread: Option<(LeadLabelId, &'static str, Option<f64>)> = None;
        let mut fired_rule: Option<ClassificationRuleId> = None;

        // Stage 0. Deterministic, always runs, costs no tokens, and its
        // decisions act in the safe direction: an unsubscribe request is
        // honoured, an auto-reply reschedules rather than burning the lead, and
        // a bounce leaves the inbox for deliverability.
        //
        // It records an abstention rather than a label, because naming the
        // workspace's `Unsubscribe` label needs the label catalogue and this
        // layer only receives ids. The consequence — suppression, the paused
        // sequence — is applied by the caller from the returned decision, not
        // from the stored label, so nothing is lost by abstaining here.
        let deterministic = stage0(&self.policy, message);
        if deterministic != Stage0::Undecided {
            "deterministic".clone_into(&mut new.stage);
            new.abstain_reason = Some("ambiguous".to_owned());
            new.rationale = Some(match deterministic {
                Stage0::Unsubscribe => {
                    "an explicit unsubscribe request, handled before any model ran".to_owned()
                }
                Stage0::AutoReply(_) => {
                    "scored as an auto-responder; the sequence is rescheduled, not stopped"
                        .to_owned()
                }
                Stage0::Bounce | Stage0::Undecided => {
                    "a delivery failure, handled by deliverability rather than the inbox".to_owned()
                }
            });
        } else if let Some(hit) = evaluate_rules(&rules, message) {
            fired_rule = Some(hit.rule_id);
            "rule".clone_into(&mut new.stage);
            new.rule_id = Some(hit.rule_id);
            new.evidence_span = Some(hit.evidence.clone());
            new.evidence_verified = true;
            new.rationale = Some(format!("matched your rule on `{}`", hit.evidence));
            if hit.action == "set_label"
                && let Some(label) = hit.label_id
            {
                new.outcome = ClassificationOutcome::Labelled;
                new.label_id = Some(label);
                new.abstain_reason = None;
                label_for_thread = Some((label, "rule", None));
            } else if hit.action == "abstain" {
                new.abstain_reason = Some("ambiguous".to_owned());
            }
        } else if let Some(model) = model {
            match model.classify(&self.ctx, workspace, message, labels).await {
                Ok(verdict) => {
                    let verified = evidence_verified(&message.reply_text(), &verdict.evidence_span);
                    let band = band_for(&self.policy, verdict.confidence);
                    "model".clone_into(&mut new.stage);
                    new.confidence = Some(verdict.confidence);
                    new.band = Some(band.as_str().to_owned());
                    new.evidence_span = Some(verdict.evidence_span.clone());
                    new.evidence_verified = verified;
                    new.rationale.clone_from(&verdict.rationale);
                    new.model_provider = Some(verdict.provider.clone());
                    new.model_id = Some(verdict.model_id.clone());
                    new.prompt_version = Some(verdict.prompt_version.clone());
                    new.tokens_in = verdict.tokens_in;
                    new.tokens_out = verdict.tokens_out;
                    new.cost_micros = verdict.cost_micros;
                    new.latency_ms = verdict.latency_ms;
                    if !verified {
                        // The claimed evidence is not in the message. Discard
                        // the answer rather than argue with it.
                        new.abstain_reason = Some("evidence_missing".to_owned());
                    } else if band == ConfidenceBand::Low {
                        new.abstain_reason = Some("below_threshold".to_owned());
                    } else {
                        new.outcome = ClassificationOutcome::Labelled;
                        new.label_id = Some(verdict.label_id);
                        new.abstain_reason = None;
                        label_for_thread = Some((verdict.label_id, "ai", Some(verdict.confidence)));
                    }
                }
                Err(ModelError::Unconfigured) => {
                    new.abstain_reason = Some("llm_unconfigured".to_owned());
                }
                Err(ModelError::NoMatch) => {
                    new.abstain_reason = Some("ambiguous".to_owned());
                }
                Err(ModelError::Failed(detail)) => {
                    new.abstain_reason = Some("model_error".to_owned());
                    new.rationale = Some(detail);
                }
            }
        } else {
            new.abstain_reason = Some("llm_unconfigured".to_owned());
        }

        let scope = WorkspaceScope::system_for(workspace);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        thread::supersede_and_insert_classification(&mut tx, &new, now).await?;
        if let Some((label, set_by, confidence)) = label_for_thread {
            thread::set_label(
                &mut tx,
                workspace,
                thread_id,
                Some(label),
                set_by,
                confidence,
            )
            .await?;
        }
        if let Some(rule) = fired_rule {
            thread::touch_rule(&mut tx, workspace, rule, now).await?;
        }
        tx.commit().await.map_err(DbError::from)?;

        self.ctx.bus().publish(EventNotice::new(
            workspace.as_uuid(),
            "thread.classified",
            thread_id.as_uuid(),
        ));
        Ok(new.id)
    }

    /// A human corrects the classifier.
    ///
    /// Four things happen, and the first is the one that matters: the label
    /// becomes `human`-set, which no later automatic pass may overwrite. The
    /// correction is recorded, it becomes an exemplar, and once enough
    /// corrections share a trigger phrase a rule is **proposed** — proposed,
    /// because a rule the operator did not accept never runs.
    pub async fn correct(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
        to_label: LeadLabelId,
        trigger_phrase: Option<&str>,
        note: Option<&str>,
    ) -> Result<(), InboxError> {
        let now = self.ctx.now();
        let by_user = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;

        let current = thread::current_classification(&mut tx, workspace, thread_id).await?;
        let (classification_id, from_label, from_outcome) =
            current.as_ref().map_or((None, None, None), |row| {
                (Some(row.id), row.label_id, Some(row.outcome))
            });
        thread::record_correction(
            &mut tx,
            workspace,
            thread_id,
            classification_id,
            from_label,
            to_label,
            from_outcome,
            by_user,
            trigger_phrase,
            note,
        )
        .await?;

        let human = NewClassification {
            id: ClassificationId::new(),
            workspace_id: workspace,
            thread_id,
            message: None,
            outcome: ClassificationOutcome::Overridden,
            label_id: Some(to_label),
            confidence: None,
            band: None,
            stage: "human".to_owned(),
            rule_id: None,
            evidence_span: trigger_phrase.map(str::to_owned),
            evidence_verified: trigger_phrase.is_some(),
            rationale: Some("corrected by an operator".to_owned()),
            abstain_reason: None,
            model_provider: None,
            model_id: None,
            prompt_version: None,
            config_hash: None,
            tokens_in: None,
            tokens_out: None,
            cost_micros: None,
            latency_ms: None,
        };
        thread::supersede_and_insert_classification(&mut tx, &human, now).await?;
        thread::set_label(&mut tx, workspace, thread_id, Some(to_label), "human", None).await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// The rules the corrections justify proposing.
    ///
    /// Returns the evidence with the proposal — the phrase, the label and the
    /// count — so the UI can show "5 corrections in 30 days" rather than
    /// "suggested".
    pub async fn rule_proposals(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
    ) -> Result<Vec<thread::RuleProposal>, InboxError> {
        let since = self.ctx.now() - Duration::days(self.policy.rule_proposal_window_days);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let proposals = thread::rule_proposals(
            &mut conn,
            workspace,
            since,
            self.policy.rule_proposal_threshold,
        )
        .await?;
        Ok(proposals)
    }

    /// Accept a proposed rule, or write one by hand.
    ///
    /// Refuses `regex` rules: this build links no regular-expression engine
    /// into `tp-app`, so accepting one would create a rule that silently never
    /// fires. Failing at creation is the honest behaviour.
    pub async fn create_rule(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        rule: thread::NewRule,
    ) -> Result<(), InboxError> {
        if rule.match_kind == "regex" {
            return Err(InboxError::RegexUnsupported);
        }
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        thread::insert_rule(&mut conn, workspace, &rule).await?;
        Ok(())
    }

    /// Record what an out-of-office means and when the sequence resumes.
    ///
    /// The rescheduled step re-enters the normal per-mailbox budget rather than
    /// landing at a fixed instant: return dates cluster on Mondays, and
    /// "return + 1 business day" would otherwise pile a burst onto one mailbox
    /// on one morning. This function decides the *earliest* it may resume; the
    /// send planner decides where it actually lands.
    ///
    /// Loop protection: at or above the policy limit of auto-replies from one
    /// thread in 24 hours, nothing is rescheduled at all. Two autoresponders
    /// answering each other is a mail loop, and we would be driving it.
    pub async fn record_out_of_office(
        &self,
        workspace: WorkspaceId,
        thread_id: ThreadId,
        message: &InboundMessage,
        verdict: &AutoReplyVerdict,
    ) -> Result<OutOfOfficeOutcome, InboxError> {
        let now = self.ctx.now();
        let today = now.date_naive();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let loop_count =
            thread::auto_reply_count_24h(&mut conn, workspace, thread_id, now).await? + 1;
        let row = thread::find(&mut conn, workspace, thread_id)
            .await?
            .ok_or(InboxError::NotFound)?;

        let body = format!(
            "{}\n{}",
            message.subject.clone().unwrap_or_default(),
            message.text_body.clone().unwrap_or_default()
        );
        let parsed = parse_return_date(&body, today);
        let (resolution, resume_after, return_on, source) =
            if loop_count >= self.policy.auto_reply_loop_limit {
                ("loop_suppressed", None, parsed.map(|(date, _)| date), None)
            } else if let Some((date, source)) = parsed {
                let resume = next_business_day(date.succ_opt().unwrap_or(date));
                (
                    "rescheduled",
                    resume.and_hms_opt(0, 0, 0).map(|naive| naive.and_utc()),
                    Some(date),
                    Some(source),
                )
            } else {
                // No date found. Pause for the policy default and put the thread in
                // front of a human, who can read what it actually said.
                let resume = today + Duration::days(self.policy.ooo_default_defer_days);
                (
                    "needs_you",
                    next_business_day(resume)
                        .and_hms_opt(0, 0, 0)
                        .map(|naive| naive.and_utc()),
                    None,
                    None,
                )
            };

        let record = NewOutOfOffice {
            workspace_id: workspace,
            thread_id,
            message: None,
            lead_id: row.lead_id,
            mailbox_id: row.mailbox_id,
            campaign_id: row.campaign_id,
            score: verdict.score,
            tier: match verdict.tier {
                Some(AutoReplyTier::Certain) => "certain".to_owned(),
                _ => "likely".to_owned(),
            },
            signals: verdict.signals.clone(),
            return_on,
            return_parsed_from: source.map(|source| source.as_str().to_owned()),
            loop_count_24h: loop_count,
            resolution: resolution.to_owned(),
            rescheduled_send_id: None,
            resume_after,
        };
        thread::insert_out_of_office(&mut conn, &record).await?;
        if resolution == "needs_you" {
            thread::raise_needs_you(&mut conn, workspace, thread_id).await?;
        }
        Ok(OutOfOfficeOutcome {
            resolution: resolution.to_owned(),
            return_on,
            resume_after,
            loop_count_24h: loop_count,
        })
    }

    // ── Reading ─────────────────────────────────────────────────────────────

    /// One page of the inbox.
    pub async fn list(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        filter: &ThreadFilter,
        cursor: Option<ThreadCursor>,
        limit: i64,
    ) -> Result<Vec<ThreadRow>, InboxError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = thread::list(&mut conn, workspace, filter, cursor, limit.clamp(1, 200)).await?;
        Ok(rows)
    }

    /// The rail counts.
    pub async fn counts(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
    ) -> Result<InboxCounts, InboxError> {
        let viewer = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let counts = thread::counts(&mut conn, workspace, viewer).await?;
        Ok(counts)
    }

    /// One thread.
    pub async fn get(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
    ) -> Result<ThreadRow, InboxError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        thread::find(&mut conn, workspace, thread_id)
            .await?
            .ok_or(InboxError::NotFound)
    }

    // ── Triage ──────────────────────────────────────────────────────────────

    /// Take a thread, refusing if somebody else already holds it.
    ///
    /// The compare-and-swap is the whole point: two operators working the same
    /// queue must not both write a reply to the same prospect. The loser gets a
    /// conflict and sees who has it.
    pub async fn assign(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
        expected: Option<UserId>,
        to_user: Option<UserId>,
    ) -> Result<(), InboxError> {
        let by_user = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let taken =
            thread::assign_if_unchanged(&mut tx, workspace, thread_id, expected, to_user).await?;
        if !taken {
            return Err(InboxError::AssignmentConflict);
        }
        thread::record_assignment(
            &mut tx, workspace, thread_id, expected, to_user, by_user, "human", None,
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// Add an internal note. Never leaves the instance.
    pub async fn add_note(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
        body: &str,
        mentions: &[UserId],
    ) -> Result<ThreadNoteId, InboxError> {
        let author = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let id = thread::add_note(&mut tx, workspace, thread_id, author, body, mentions).await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(id)
    }

    /// A thread's notes.
    pub async fn notes(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
    ) -> Result<Vec<ThreadNoteRow>, InboxError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let notes = thread::list_notes(&mut conn, workspace, thread_id).await?;
        Ok(notes)
    }

    /// Attach an unmatched thread to a lead.
    ///
    /// Also resolves the identifiers we recorded as `referenced`, so the *next*
    /// reply in this chain matches on the strongest rung instead of falling
    /// into the unmatched pile again. Fixing one thread fixes the conversation.
    pub async fn attach_lead(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
        lead_id: LeadId,
        campaign_id: Option<CampaignId>,
    ) -> Result<(), InboxError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        thread::attach_lead(
            &mut tx,
            workspace,
            thread_id,
            lead_id,
            campaign_id,
            MatchMethod::Manual,
        )
        .await?;
        let messages = message::list_for_thread(&mut tx, workspace, thread_id, None, 500).await?;
        let mut ids: Vec<String> = Vec::new();
        for row in &messages {
            message::attach_to_thread(
                &mut tx,
                workspace,
                row.id,
                row.occurred_at,
                thread_id,
                Some(lead_id),
                campaign_id,
            )
            .await?;
            ids.extend(row.reference_ids.iter().cloned());
            if let Some(parent) = row.in_reply_to.clone() {
                ids.push(parent);
            }
            if let Some(own) = row.mime_message_id.clone() {
                ids.push(own);
            }
        }
        ids.sort();
        ids.dedup();
        message::resolve_identifiers(&mut tx, workspace, &ids, thread_id).await?;
        thread::clear_match_candidates(&mut tx, workspace, thread_id).await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// Run a bulk action over an explicit list of threads.
    ///
    /// Designed for the hundredth row: one statement per action over an id
    /// array, not a loop of round trips. The cap is stated and enforced here
    /// rather than left to the caller.
    pub async fn bulk(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        ids: &[ThreadId],
        action: BulkAction,
    ) -> Result<u64, InboxError> {
        let cap = self.policy.bulk_cap;
        if i64::try_from(ids.len()).unwrap_or(i64::MAX) > cap {
            return Err(InboxError::BulkTooLarge { cap });
        }
        let now = self.ctx.now();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let affected = match action {
            BulkAction::Read => thread::set_read(&mut tx, workspace, ids, true).await?,
            BulkAction::Unread => thread::set_read(&mut tx, workspace, ids, false).await?,
            BulkAction::Archive => thread::set_archived(&mut tx, workspace, ids, true, now).await?,
            BulkAction::Unarchive => {
                thread::set_archived(&mut tx, workspace, ids, false, now).await?
            }
            BulkAction::Handle => thread::set_handled(&mut tx, workspace, ids).await?,
            BulkAction::Mute => thread::set_muted(&mut tx, workspace, ids, true).await?,
            BulkAction::Assign(to_user) => {
                thread::assign_bulk(&mut tx, workspace, ids, to_user).await?
            }
            BulkAction::Snooze(until) => {
                thread::snooze(&mut tx, workspace, ids, Some(until), None).await?
            }
            BulkAction::Unsnooze => thread::snooze(&mut tx, workspace, ids, None, None).await?,
            BulkAction::Delete => thread::soft_delete(&mut tx, workspace, ids, now).await?,
        };
        tx.commit().await.map_err(DbError::from)?;
        Ok(affected)
    }

    /// Resolve "select all matching" into ids, capped.
    ///
    /// A bulk action on a filter is a query, not a list the client paged
    /// through — which is what makes selecting 4,000 threads a click rather
    /// than an afternoon.
    pub async fn ids_matching(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        filter: &ThreadFilter,
    ) -> Result<Vec<ThreadId>, InboxError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let ids = thread::ids_matching(&mut conn, workspace, filter, self.policy.bulk_cap).await?;
        Ok(ids)
    }

    /// Mark a thread read and clear its unread counter.
    pub async fn mark_read(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        thread_id: ThreadId,
    ) -> Result<(), InboxError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        message::mark_thread_read(&mut tx, workspace, thread_id, now).await?;
        thread::set_read(&mut tx, workspace, &[thread_id], true).await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    // "Which mailbox does a reply to this thread come from" is answered by
    // `MessageService::resolve_target` (services/message.rs:1000), which is
    // the only path a reply actually takes: `POST /messages` reads
    // `thread.mailbox_id`, and when the caller names a different one it sends
    // from it and attaches a warning saying the conversation will start over
    // at the recipient.
    //
    // There was a second answer here, and it disagreed: its doc promised
    // "there is no parameter here to override it". Nothing called it, so the
    // disagreement never reached a user — but two functions answering one
    // question differently is how a warning becomes a refusal on the day the
    // wrong one gets wired. A caller that only wants the field can read
    // `InboxService::get(..).mailbox_id`.
}

/// What a bulk action does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkAction {
    /// Mark read.
    Read,
    /// Mark unread.
    Unread,
    /// Archive.
    Archive,
    /// Unarchive.
    Unarchive,
    /// Mark handled — the action that empties the queue.
    Handle,
    /// Mute: never enters `needs you` again.
    Mute,
    /// Assign, or unassign with `None`.
    Assign(Option<UserId>),
    /// Sleep until an instant.
    Snooze(DateTime<Utc>),
    /// Wake now.
    Unsnooze,
    /// Local delete. Never deletes at the provider.
    Delete,
}

impl BulkAction {
    /// Parse the action name the API accepts. Unknown names are rejected.
    #[must_use]
    pub fn parse(name: &str, user: Option<UserId>, until: Option<DateTime<Utc>>) -> Option<Self> {
        match name {
            "read" => Some(Self::Read),
            "unread" => Some(Self::Unread),
            "archive" => Some(Self::Archive),
            "unarchive" => Some(Self::Unarchive),
            "handle" => Some(Self::Handle),
            "mute" => Some(Self::Mute),
            "assign" => Some(Self::Assign(user)),
            "snooze" => until.map(Self::Snooze),
            "unsnooze" => Some(Self::Unsnooze),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// What was decided about one out-of-office.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfOfficeOutcome {
    /// `rescheduled`, `needs_you`, or `loop_suppressed`.
    pub resolution: String,
    /// The date they said they are back.
    pub return_on: Option<NaiveDate>,
    /// The earliest the sequence may resume. The planner decides where it
    /// actually lands inside the mailbox's daily budget.
    pub resume_after: Option<DateTime<Utc>>,
    /// How many auto-replies this thread has produced in 24 hours.
    pub loop_count_24h: i32,
}

/// The default inbox view for a fresh session: the queue that empties.
#[must_use]
pub const fn default_view() -> InboxView {
    InboxView::NeedsYou
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    fn inbound(subject: &str, body: &str) -> InboundMessage {
        InboundMessage {
            from_email: "jo@target.example".to_owned(),
            subject: Some(subject.to_owned()),
            text_body: Some(body.to_owned()),
            ..InboundMessage::default()
        }
    }

    #[test]
    fn subject_normalisation_strips_stacked_prefixes_in_several_languages() {
        assert_eq!(normalise_subject("Re: quick question"), "quick question");
        assert_eq!(
            normalise_subject("RE: Re[2]: FWD:  quick   question "),
            "quick question"
        );
        assert_eq!(normalise_subject("AW: Sv: hello"), "hello");
        // A colon that is not a prefix must survive: the subject is a display
        // string as well as a signal.
        assert_eq!(
            normalise_subject("Pricing: the short version"),
            "Pricing: the short version"
        );
    }

    #[test]
    fn quoting_is_split_at_the_attribution_line() {
        let (reply, quoted) = split_quoted(
            "Sure, Tuesday works.\n\nOn Mon, 2 Mar 2026 at 09:00, Ana wrote:\n> original text\n> more",
        );
        assert_eq!(reply, "Sure, Tuesday works.");
        assert!(quoted.contains("original text"));
    }

    #[test]
    fn a_short_quote_does_not_get_a_hash() {
        // A hash over two words would collide across unrelated conversations,
        // and a collision here attaches a stranger's reply to a campaign.
        assert!(quoted_sha256("> hi").is_none());
        let long = "> ".to_owned() + &"the quick brown fox jumps over the lazy dog. ".repeat(4);
        assert!(quoted_sha256(&long).is_some());
    }

    #[test]
    fn the_same_quote_hashes_the_same_after_requoting() {
        let once =
            "> Hello there, this is the original message that was quoted back at us in full.";
        let twice =
            ">> hello there, this is the original message that was quoted back at us in full.";
        assert_eq!(quoted_sha256(once), quoted_sha256(twice));
    }

    #[test]
    fn evidence_must_actually_appear_in_the_message() {
        let body = "Sure — how about Tuesday at 3?";
        assert!(evidence_verified(body, "how about   Tuesday"));
        assert!(!evidence_verified(body, "we have a budget of $50k"));
        assert!(!evidence_verified(body, "   "));
    }

    #[test]
    fn confidence_bands_are_half_open_and_do_not_overlap() {
        let policy = InboxPolicy::default();
        assert_eq!(band_for(&policy, 0.85), ConfidenceBand::High);
        assert_eq!(band_for(&policy, 0.8499), ConfidenceBand::Medium);
        assert_eq!(band_for(&policy, 0.70), ConfidenceBand::Medium);
        assert_eq!(band_for(&policy, 0.6999), ConfidenceBand::Low);
        // Only `high` may drive anything automatic.
        assert!(ConfidenceBand::High.permits_automation());
        assert!(!ConfidenceBand::Medium.permits_automation());
        assert!(!ConfidenceBand::Low.permits_automation());
    }

    #[test]
    fn precedence_bulk_alone_never_reaches_the_auto_reply_threshold() {
        // The expensive mistake: routing a real human reply past `Needs you`
        // while pausing their sequence, because a corporate mail system set
        // `Precedence: bulk`.
        let policy = InboxPolicy::default();
        let mut message = inbound("Re: quick question", "Sounds good, let's talk.");
        message.precedence = Some("bulk".to_owned());
        let verdict = score_auto_reply(&policy, &message, None);
        assert!(!verdict.is_auto_reply(), "score was {}", verdict.score);
    }

    #[test]
    fn rfc_3834_auto_submitted_is_decisive_on_its_own() {
        let policy = InboxPolicy::default();
        let mut message = inbound("Automatic reply: out of office", "I am away.");
        message.auto_submitted = Some("auto-replied".to_owned());
        let verdict = score_auto_reply(&policy, &message, None);
        assert_eq!(verdict.tier, Some(AutoReplyTier::Certain));
    }

    #[test]
    fn several_weak_signals_together_reach_the_likely_tier() {
        let policy = InboxPolicy::default();
        let mut message = inbound("Out of office", "Back soon.");
        message.return_path = Some("<>".to_owned());
        let verdict = score_auto_reply(&policy, &message, Some(3));
        assert_eq!(verdict.tier, Some(AutoReplyTier::Likely));
        assert!(verdict.signals.get("null_return_path").is_some());
    }

    #[test]
    fn a_human_reply_scores_nothing() {
        let policy = InboxPolicy::default();
        let message = inbound("Re: quick question", "Yes — Tuesday works for me.");
        let verdict = score_auto_reply(&policy, &message, None);
        assert_eq!(verdict.score, 0);
        assert!(!verdict.is_auto_reply());
    }

    #[test]
    fn return_dates_parse_in_several_shapes() {
        let today = NaiveDate::from_ymd_opt(2026, 3, 1).expect("valid date");
        for (text, expected) in [
            ("I am away until 2026-03-15.", (2026, 3, 15)),
            ("Back on 15 March.", (2026, 3, 15)),
            ("Back on March 15, 2026.", (2026, 3, 15)),
            ("Away 3 March until 15 March.", (2026, 3, 15)),
            (
                "Ich bin bis zum 15.03.2026 nicht erreichbar.",
                (2026, 3, 15),
            ),
        ] {
            let (date, _) = parse_return_date(text, today)
                .unwrap_or_else(|| panic!("no date parsed from {text}"));
            assert_eq!(
                date,
                NaiveDate::from_ymd_opt(expected.0, expected.1, expected.2).expect("valid date"),
                "parsing {text}"
            );
        }
    }

    #[test]
    fn a_range_is_reported_as_a_range() {
        let today = NaiveDate::from_ymd_opt(2026, 3, 1).expect("valid date");
        let (_, source) = parse_return_date("Away 3 March until 15 March.", today).expect("a date");
        assert_eq!(source, ReturnDateSource::BodyRange);
    }

    #[test]
    fn no_date_is_none_rather_than_a_guess() {
        let today = NaiveDate::from_ymd_opt(2026, 3, 1).expect("valid date");
        assert!(parse_return_date("I am away for a while.", today).is_none());
    }

    #[test]
    fn a_return_lands_on_a_business_day() {
        // 2026-03-14 is a Saturday.
        let saturday = NaiveDate::from_ymd_opt(2026, 3, 14).expect("valid date");
        assert_eq!(
            next_business_day(saturday),
            NaiveDate::from_ymd_opt(2026, 3, 16).expect("valid date")
        );
        let tuesday = NaiveDate::from_ymd_opt(2026, 3, 17).expect("valid date");
        assert_eq!(next_business_day(tuesday), tuesday);
    }

    #[test]
    fn stage_zero_finds_an_unsubscribe_request_in_the_reply_only() {
        let policy = InboxPolicy::default();
        let asking = inbound("Re: hi", "please remove me from your list");
        assert_eq!(stage0(&policy, &asking), Stage0::Unsubscribe);

        // Our own footer quoted back is not a request. This is the false
        // positive that silently suppresses a live prospect.
        let quoting = inbound(
            "Re: hi",
            "Sounds good.\n\nOn Mon, Ana wrote:\n> click here to unsubscribe",
        );
        assert_eq!(stage0(&policy, &quoting), Stage0::Undecided);
    }

    #[test]
    fn stage_zero_never_asserts_a_terminal_state() {
        let policy = InboxPolicy::default();
        let booked = inbound("Re: hi", "Great, the meeting is booked for Tuesday.");
        // The deterministic pass has no opinion: `Meeting booked` is a fact
        // about the world and only a human sets it.
        assert_eq!(stage0(&policy, &booked), Stage0::Undecided);
    }

    #[test]
    fn the_ladder_prefers_our_own_identifiers_over_a_guess() {
        let policy = InboxPolicy::default();
        let known = ThreadId::new();
        let input = LadderInput {
            mime: Some(ThreadMatch {
                thread_id: known,
                signals: 3,
            }),
            mime_was_in_reply_to: true,
            address_candidates: vec![AddressCandidate {
                thread_id: Some(ThreadId::new()),
                lead_id: Some(LeadId::new()),
                campaign_id: None,
                mailbox_id: None,
                occurred_at: at("2026-03-01T09:00:00Z"),
                subject_normalised: None,
            }],
            ..LadderInput::default()
        };
        match match_ladder(&policy, &input, at("2026-03-01T10:00:00Z")) {
            LadderOutcome::Attach {
                thread_id,
                method,
                confidence,
                signals,
            } => {
                assert_eq!(thread_id, known);
                assert_eq!(method, MatchMethod::InReplyTo);
                assert_eq!(confidence, MatchConfidence::High);
                assert_eq!(signals, 3);
            }
            other => panic!("expected an attach, got {other:?}"),
        }
    }

    #[test]
    fn a_stale_address_match_becomes_a_visible_unmatched_thread() {
        let policy = InboxPolicy::default();
        let input = LadderInput {
            address_candidates: vec![AddressCandidate {
                thread_id: None,
                lead_id: Some(LeadId::new()),
                campaign_id: None,
                mailbox_id: None,
                // 80 days old: inside the lookback window, well below the
                // auto-attach threshold.
                occurred_at: at("2026-01-01T09:00:00Z"),
                subject_normalised: Some("quick question".to_owned()),
            }],
            ..LadderInput::default()
        };
        match match_ladder(&policy, &input, at("2026-03-22T09:00:00Z")) {
            LadderOutcome::Unmatched { candidates, .. } => {
                assert_eq!(candidates.len(), 1, "the guess must still be offered");
                let Some(first) = candidates.first() else {
                    panic!("a candidate was asserted");
                };
                assert!(first.score < policy.auto_attach_score);
            }
            other => panic!("expected unmatched, got {other:?}"),
        }
    }

    #[test]
    fn a_fresh_address_match_attaches_and_says_it_was_a_guess() {
        let policy = InboxPolicy::default();
        let lead = LeadId::new();
        let input = LadderInput {
            address_candidates: vec![AddressCandidate {
                thread_id: None,
                lead_id: Some(lead),
                campaign_id: None,
                mailbox_id: None,
                occurred_at: at("2026-03-01T09:00:00Z"),
                subject_normalised: None,
            }],
            ..LadderInput::default()
        };
        match match_ladder(&policy, &input, at("2026-03-01T11:00:00Z")) {
            LadderOutcome::NewForLead {
                lead_id, method, ..
            } => {
                assert_eq!(lead_id, lead);
                assert_eq!(method, MatchMethod::Address);
            }
            other => panic!("expected a new thread for the lead, got {other:?}"),
        }
    }

    #[test]
    fn nothing_at_all_still_produces_a_thread_rather_than_a_drop() {
        let policy = InboxPolicy::default();
        match match_ladder(&policy, &LadderInput::default(), at("2026-03-01T11:00:00Z")) {
            LadderOutcome::Unmatched {
                candidates,
                needs_you,
            } => {
                assert!(candidates.is_empty());
                assert!(
                    !needs_you,
                    "with no candidate it belongs in the unmatched rail"
                );
            }
            other => panic!("inbound must never be dropped, got {other:?}"),
        }
    }

    #[test]
    fn bulk_action_names_are_rejected_when_unknown() {
        assert_eq!(
            BulkAction::parse("archive", None, None),
            Some(BulkAction::Archive)
        );
        assert_eq!(BulkAction::parse("blocklist_everything", None, None), None);
        // `snooze` without a wake time is not a snooze.
        assert_eq!(BulkAction::parse("snooze", None, None), None);
    }

    #[test]
    fn a_regex_rule_is_skipped_rather_than_silently_matching_nothing() {
        let rule = ClassificationRuleRow {
            id: ClassificationRuleId::new(),
            name: "interested".to_owned(),
            enabled: true,
            priority: 100,
            match_kind: "regex".to_owned(),
            pattern: ".*".to_owned(),
            case_sensitive: false,
            applies_to: "inbound".to_owned(),
            label_id: Some(LeadLabelId::new()),
            action: "set_label".to_owned(),
            source: "manual".to_owned(),
            proposed_from_count: 0,
            match_count: 0,
        };
        let message = inbound("Re: hi", "anything at all");
        assert!(evaluate_rules(&[rule], &message).is_none());
    }

    #[test]
    fn a_phrase_rule_outranks_everything_and_reports_its_evidence() {
        let label = LeadLabelId::new();
        let rule = ClassificationRuleRow {
            id: ClassificationRuleId::new(),
            name: "not now".to_owned(),
            enabled: true,
            priority: 10,
            match_kind: "phrase".to_owned(),
            pattern: "circle back next quarter".to_owned(),
            case_sensitive: false,
            applies_to: "inbound".to_owned(),
            label_id: Some(label),
            action: "set_label".to_owned(),
            source: "proposed_from_corrections".to_owned(),
            proposed_from_count: 5,
            match_count: 0,
        };
        let message = inbound("Re: hi", "Let's Circle Back Next Quarter, thanks.");
        let hit = evaluate_rules(&[rule], &message).expect("the rule must fire");
        assert_eq!(hit.label_id, Some(label));
        assert_eq!(hit.evidence, "circle back next quarter");
    }

    #[test]
    fn a_disabled_rule_does_not_fire() {
        let rule = ClassificationRuleRow {
            id: ClassificationRuleId::new(),
            name: "off".to_owned(),
            enabled: false,
            priority: 1,
            match_kind: "phrase".to_owned(),
            pattern: "hello".to_owned(),
            case_sensitive: false,
            applies_to: "inbound".to_owned(),
            label_id: Some(LeadLabelId::new()),
            action: "set_label".to_owned(),
            source: "manual".to_owned(),
            proposed_from_count: 0,
            match_count: 0,
        };
        assert!(evaluate_rules(&[rule], &inbound("hello", "hello")).is_none());
    }

    #[test]
    fn the_policy_defaults_are_the_documented_ones() {
        // These are our policy, not a measurement, and they are asserted here
        // so that a change to them is a deliberate edit with a test in the diff.
        let policy = InboxPolicy::default();
        assert!((policy.confidence_high - 0.85).abs() < f64::EPSILON);
        assert!((policy.confidence_medium - 0.70).abs() < f64::EPSILON);
        assert_eq!(policy.auto_reply_loop_limit, 3);
        assert_eq!(policy.rule_proposal_threshold, 5);
        assert_eq!(policy.bulk_cap, 1000);
    }
}
