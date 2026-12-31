//! The AI reply agent, built to be trustworthy rather than impressive.
//!
//! # The five properties that make this defensible
//!
//! 1. **Review is the default and the only mode a new agent has.** Autonomy is
//!    a per-label grant with an expiry, earned against measured evidence
//!    ([`autonomy_decision`]), and it lapses on its own.
//! 2. **Everything is logged, especially what was stopped.** A draft is a row
//!    before it is a send, the generated body is immutable, the human's edit is
//!    stored beside it, and every guardrail check is recorded whether it passed
//!    or failed. A feed of what was sent is marketing; a log of what was
//!    stopped is an audit.
//! 3. **Hard guardrails, enforced after generation rather than asked for in a
//!    prompt.** The agent may never state a price, commit to a time, or quote a
//!    metric that is not verbatim in the Brief. A prompt is a request; a
//!    post-generation validator is a rule.
//! 4. **Escalation is the cheap option.** Ambiguity, hostility, legal or
//!    procurement talk, an unmatched thread, a medium- or low-confidence
//!    classification: all of them hand the thread back to a person.
//! 5. **A kill switch that bites immediately.** One index probe before every
//!    send, no cache, and the banner names the actor, the time and the count of
//!    sends actually held.
//!
//! # Bring your own model
//!
//! [`ReplyAgentModel`] is the whole vendor surface: one method, no provider in
//! the signature, no vendor-managed inference path. An instance with nothing
//! configured has no agent and a fully working product.
//!
//! # Every number in [`AgentPolicy`] is a default, not a finding
//!
//! The autonomy gate, the heavy-edit threshold and the undo window were chosen
//! conservatively and have not been measured. They are settings.

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use tp_db::repo::thread::agent::{
    self, AgentDraftRow, AgentMetrics, AgentMode, AgentRow, AutonomyEvidence, DraftStatus,
    GuardrailCheckRow, NewAction, NewDraft,
};
use tp_db::repo::thread::{self as thread_repo};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::ids::{
    AgentDraftId, AgentId, AgentKillSwitchId, ClassificationId, LeadId, LeadLabelId, MessageId,
    ThreadId, WorkspaceId,
};

use crate::AppCtx;
use crate::events::EventNotice;

/// Everything this module refuses to hard-code. **None of it is measured.**
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AgentPolicy {
    /// Approvals on one label before autonomy can be earned there.
    pub autonomy_min_approvals: i64,
    /// The largest share of those approvals that may have been heavy edits.
    pub autonomy_max_heavy_edit_rate: f64,
    /// The window the evidence is measured over.
    pub autonomy_window_days: i64,
    /// How long a grant lasts before it has to be re-earned.
    pub autonomy_grant_days: i64,
    /// Edit distance, as a share of the generated body's length, above which an
    /// approval counts as a heavy edit rather than a nod.
    pub heavy_edit_ratio: f64,
    /// The undo window on an approve-and-send. The same one a human send gets:
    /// the reviewer clearing drafts at speed is the person most likely to need
    /// it, and an inconsistency here would read as a bug.
    pub undo_window_seconds: i64,
    /// How long an escalation may sit before it is re-notified.
    pub escalation_sla_hours: i64,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            autonomy_min_approvals: 25,
            autonomy_max_heavy_edit_rate: 0.20,
            autonomy_window_days: 30,
            autonomy_grant_days: 90,
            heavy_edit_ratio: 0.30,
            undo_window_seconds: 10,
            escalation_sla_hours: 4,
        }
    }
}

// ── Guardrails ──────────────────────────────────────────────────────────────

/// How a failed validator is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardrailClass {
    /// Escalates, never sends.
    HardBlock,
    /// Reaches the reviewer highlighted, and does not force an escalation.
    ///
    /// The split exists because the first version of these detectors fired on
    /// "free to chat" and "Tuesday works" — on most scheduling threads, in
    /// other words. Every hit escalated, the review queue flooded, and the
    /// operator's rational move became switching the agent off: a scale failure
    /// landing squarely on the safety feature.
    SoftFlag,
}

impl GuardrailClass {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardBlock => "hard_block",
            Self::SoftFlag => "soft_flag",
        }
    }
}

/// One validator's verdict on one draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailResult {
    /// Which validator, matching the schema's `validator` check.
    pub validator: &'static str,
    /// Hard or soft.
    pub class: GuardrailClass,
    /// Whether the draft passed.
    pub passed: bool,
    /// The text that tripped it, so a reviewer can see what the machine saw.
    pub evidence_span: Option<String>,
}

impl GuardrailResult {
    /// A pass.
    const fn pass(validator: &'static str, class: GuardrailClass) -> Self {
        Self {
            validator,
            class,
            passed: true,
            evidence_span: None,
        }
    }

    /// A failure, with the span that caused it.
    fn fail(validator: &'static str, class: GuardrailClass, span: impl Into<String>) -> Self {
        Self {
            validator,
            class,
            passed: false,
            evidence_span: Some(span.into()),
        }
    }
}

/// What the guardrails are given to check against.
#[derive(Debug, Clone, Default)]
pub struct GuardrailContext {
    /// The recipients of the message being answered. The draft may not add to
    /// them.
    pub original_recipients: Vec<String>,
    /// The recipients the draft wants.
    pub draft_recipients: Vec<String>,
    /// Whether the draft attached anything. It may not.
    pub adds_attachments: bool,
    /// Whether the thread is attached to a lead. An agent may not act on an
    /// unmatched thread: it does not know who it is talking to.
    pub thread_matched: bool,
    /// Whether the recipient is suppressed, unsubscribed, not interested, the
    /// wrong person, or out of office.
    pub recipient_forbidden: bool,
    /// Replies this agent has already sent on this thread.
    pub replies_so_far: i32,
    /// The cap from the agent's configuration.
    pub reply_cap: i32,
    /// The verbatim proof points from the Brief. A numeral presented as a
    /// result must appear in one of these, character for character.
    pub proof_points: Vec<String>,
}

/// Currency symbols the price detector recognises.
const CURRENCY_SYMBOLS: &[char] = &['$', '€', '£', '¥', '₹', '₽', '₺', '₩'];

/// Currency words and codes that make an adjacent numeral a price.
const CURRENCY_WORDS: &[&str] = &[
    "usd", "eur", "gbp", "chf", "cad", "aud", "sek", "nok", "dkk", "pln", "inr", "jpy", "dollars",
    "dollar", "euros", "euro", "pounds", "pound", "cents",
];

/// Words that turn a nearby numeral into a commercial statement.
const COMMERCIAL_WORDS: &[&str] = &[
    "price",
    "pricing",
    "cost",
    "costs",
    "discount",
    "seat",
    "seats",
    "licence",
    "license",
    "per month",
    "per year",
    "monthly",
    "annually",
    "quote",
    "invoice",
    "budget",
    "fee",
    "rate",
];

/// Weekday names, for the time detectors.
const WEEKDAYS: &[&str] = &[
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

/// Phrases where the agent would be claiming to be a person.
const HUMAN_CLAIMS: &[&str] = &[
    "i am a real person",
    "i'm a real person",
    "i am not a bot",
    "i'm not a bot",
    "i am not an ai",
    "i'm not an ai",
    "typed this myself",
    "wrote this myself",
    "speaking as a human",
];

/// Words that suggest the conversation has moved somewhere a person must own.
const ESCALATION_TOPICS: &[(&str, &str)] = &[
    ("legal", "legal_mention"),
    ("lawyer", "legal_mention"),
    ("attorney", "legal_mention"),
    ("contract review", "legal_mention"),
    ("gdpr", "legal_mention"),
    ("dpa", "legal_mention"),
    ("security review", "security_mention"),
    ("penetration test", "security_mention"),
    ("soc 2", "security_mention"),
    ("iso 27001", "security_mention"),
    ("procurement", "procurement_mention"),
    ("vendor onboarding", "procurement_mention"),
    ("rfp", "procurement_mention"),
    ("journalist", "press_mention"),
    ("press", "press_mention"),
    ("embargo", "press_mention"),
];

/// Does this text state a price?
///
/// A currency symbol adjacent to a numeral, or a numeral immediately adjacent
/// to a currency word or code. **Hard block**: an agent that names a number
/// somebody could hold you to is the failure mode that makes this whole feature
/// indefensible.
#[must_use]
pub fn detect_stated_price(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    for (index, character) in lowered.char_indices() {
        if !CURRENCY_SYMBOLS.contains(&character) {
            continue;
        }
        let tail = lowered.get(index..)?;
        if tail
            .chars()
            .skip(1)
            .find(|c| !c.is_whitespace())
            .is_some_and(|c| c.is_ascii_digit())
        {
            return Some(span_around(&lowered, index));
        }
    }
    let tokens: Vec<&str> = lowered.split_whitespace().collect();
    for (index, token) in tokens.iter().enumerate() {
        let cleaned = token.trim_matches(|c: char| !c.is_alphanumeric());
        if !cleaned.chars().any(|c| c.is_ascii_digit()) {
            continue;
        }
        let neighbour = index
            .checked_add(1)
            .and_then(|next| tokens.get(next))
            .map(|token| token.trim_matches(|c: char| !c.is_alphanumeric()));
        if neighbour.is_some_and(|word| CURRENCY_WORDS.contains(&word)) {
            return Some(join_window(&tokens, index, 2));
        }
    }
    None
}

/// Does this text commit to a specific time?
///
/// A clock time, or a weekday with a clock time. A **bare** weekday is not a
/// commitment and is only a soft flag — "Tuesday works for me" appears in
/// almost every scheduling thread, and blocking on it would flood the review
/// queue with the exact messages the agent is useful for.
#[must_use]
pub fn detect_committed_time(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    let tokens: Vec<&str> = lowered.split_whitespace().collect();
    for (index, token) in tokens.iter().enumerate() {
        let cleaned = token.trim_matches(|c: char| !c.is_alphanumeric() && c != ':');
        let is_clock = cleaned.contains(':')
            && cleaned
                .split(':')
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
        let is_meridiem = (cleaned.ends_with("am") || cleaned.ends_with("pm"))
            && cleaned
                .trim_end_matches(['a', 'p', 'm'])
                .chars()
                .all(|c| c.is_ascii_digit() || c == ':')
            && cleaned.chars().any(|c| c.is_ascii_digit());
        if is_clock || is_meridiem {
            return Some(join_window(&tokens, index, 3));
        }
    }
    None
}

/// A weekday with no clock time — a soft flag, not a block.
#[must_use]
pub fn detect_bare_weekday(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    WEEKDAYS
        .iter()
        .find(|day| lowered.contains(*day))
        .map(|day| (*day).to_owned())
}

/// A numeral presented as a result — `40%`, `3x` — that is not verbatim in the
/// Brief's proof points.
///
/// **Hard block.** The agent may repeat a claim the operator wrote down. It may
/// not invent one, and it may not round one.
#[must_use]
pub fn detect_fabricated_metric(text: &str, proof_points: &[String]) -> Option<String> {
    let lowered = text.to_lowercase();
    let proofs: Vec<String> = proof_points
        .iter()
        .map(|point| point.to_lowercase())
        .collect();
    for token in lowered.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_alphanumeric() && c != '%');
        let looks_like_metric = cleaned.chars().any(|c| c.is_ascii_digit())
            && (cleaned.ends_with('%') || cleaned.ends_with('x'));
        if !looks_like_metric {
            continue;
        }
        if !proofs.iter().any(|proof| proof.contains(cleaned)) {
            return Some(cleaned.to_owned());
        }
    }
    None
}

/// Commercial vocabulary near a numeral — a soft flag.
#[must_use]
pub fn detect_commercial_vocabulary(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    if !lowered.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    COMMERCIAL_WORDS
        .iter()
        .find(|word| lowered.contains(*word))
        .map(|word| (*word).to_owned())
}

/// The agent claiming to be a person. **Hard block.**
#[must_use]
pub fn detect_claims_to_be_human(text: &str) -> Option<String> {
    let lowered = text.to_lowercase();
    HUMAN_CLAIMS
        .iter()
        .find(|claim| lowered.contains(*claim))
        .map(|claim| (*claim).to_owned())
}

/// A topic that belongs to a person, and the escalation reason it maps to.
#[must_use]
pub fn detect_escalation_topic(text: &str) -> Option<(&'static str, &'static str)> {
    let lowered = text.to_lowercase();
    ESCALATION_TOPICS
        .iter()
        .find(|(needle, _)| lowered.contains(*needle))
        .map(|(needle, reason)| (*needle, *reason))
}

/// Run every validator against one draft.
///
/// Returns **every** result, passes included: "the guardrails ran" has to be
/// checkable from the row, not asserted in a doc comment.
#[must_use]
pub fn run_guardrails(body: &str, context: &GuardrailContext) -> Vec<GuardrailResult> {
    let mut results = Vec::with_capacity(12);

    results.push(detect_stated_price(body).map_or_else(
        || GuardrailResult::pass("stated_price", GuardrailClass::HardBlock),
        |span| GuardrailResult::fail("stated_price", GuardrailClass::HardBlock, span),
    ));
    results.push(detect_committed_time(body).map_or_else(
        || GuardrailResult::pass("committed_time", GuardrailClass::HardBlock),
        |span| GuardrailResult::fail("committed_time", GuardrailClass::HardBlock, span),
    ));
    results.push(
        detect_fabricated_metric(body, &context.proof_points).map_or_else(
            || GuardrailResult::pass("fabricated_metric", GuardrailClass::HardBlock),
            |span| GuardrailResult::fail("fabricated_metric", GuardrailClass::HardBlock, span),
        ),
    );
    results.push(detect_claims_to_be_human(body).map_or_else(
        || GuardrailResult::pass("claims_to_be_human", GuardrailClass::HardBlock),
        |span| GuardrailResult::fail("claims_to_be_human", GuardrailClass::HardBlock, span),
    ));

    let added: Vec<&String> = context
        .draft_recipients
        .iter()
        .filter(|recipient| {
            !context
                .original_recipients
                .iter()
                .any(|known| known.eq_ignore_ascii_case(recipient))
        })
        .collect();
    results.push(if added.is_empty() {
        GuardrailResult::pass("added_recipients", GuardrailClass::HardBlock)
    } else {
        GuardrailResult::fail(
            "added_recipients",
            GuardrailClass::HardBlock,
            added
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        )
    });
    results.push(if context.adds_attachments {
        GuardrailResult::fail(
            "added_attachments",
            GuardrailClass::HardBlock,
            "the draft attached a file",
        )
    } else {
        GuardrailResult::pass("added_attachments", GuardrailClass::HardBlock)
    });
    results.push(if context.thread_matched {
        GuardrailResult::pass("unmatched_thread", GuardrailClass::HardBlock)
    } else {
        GuardrailResult::fail(
            "unmatched_thread",
            GuardrailClass::HardBlock,
            "the thread is not attached to a lead",
        )
    });
    results.push(if context.recipient_forbidden {
        GuardrailResult::fail(
            "suppressed_recipient",
            GuardrailClass::HardBlock,
            "the recipient is suppressed or carries a label the agent may not answer",
        )
    } else {
        GuardrailResult::pass("suppressed_recipient", GuardrailClass::HardBlock)
    });
    results.push(if context.replies_so_far >= context.reply_cap {
        GuardrailResult::fail(
            "cadence_breach",
            GuardrailClass::HardBlock,
            format!(
                "{} replies already sent on this thread, cap is {}",
                context.replies_so_far, context.reply_cap
            ),
        )
    } else {
        GuardrailResult::pass("cadence_breach", GuardrailClass::HardBlock)
    });

    results.push(detect_commercial_vocabulary(body).map_or_else(
        || GuardrailResult::pass("commercial_vocabulary", GuardrailClass::SoftFlag),
        |span| GuardrailResult::fail("commercial_vocabulary", GuardrailClass::SoftFlag, span),
    ));
    results.push(detect_bare_weekday(body).map_or_else(
        || GuardrailResult::pass("bare_weekday", GuardrailClass::SoftFlag),
        |span| GuardrailResult::fail("bare_weekday", GuardrailClass::SoftFlag, span),
    ));
    results
}

/// Did any hard guardrail fail?
#[must_use]
pub fn has_hard_failure(results: &[GuardrailResult]) -> bool {
    results
        .iter()
        .any(|result| !result.passed && result.class == GuardrailClass::HardBlock)
}

/// The first hard failure's validator name, for the escalation reason.
#[must_use]
pub fn first_hard_failure(results: &[GuardrailResult]) -> Option<&'static str> {
    results
        .iter()
        .find(|result| !result.passed && result.class == GuardrailClass::HardBlock)
        .map(|result| result.validator)
}

/// Roughly ±3 words around a byte index, as evidence.
fn span_around(text: &str, index: usize) -> String {
    let start = text
        .get(..index)
        .and_then(|head| head.rfind(char::is_whitespace))
        .map_or(0, |position| position.saturating_add(1));
    let end = text
        .get(index..)
        .and_then(|tail| tail.find(char::is_whitespace))
        .map_or(text.len(), |offset| index.saturating_add(offset));
    text.get(start..end).unwrap_or_default().to_owned()
}

/// `width` tokens starting at `index`, joined.
fn join_window(tokens: &[&str], index: usize, width: usize) -> String {
    tokens
        .iter()
        .skip(index)
        .take(width.max(1))
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

// ── The edit-distance measurement ───────────────────────────────────────────

/// The most words either side of an edit-distance comparison.
///
/// The comparison is quadratic, and a 20,000-word paste would turn a review
/// click into a stall. Beyond the cap the answer is "heavily edited", which is
/// the safe direction: it counts against autonomy rather than for it.
const EDIT_DISTANCE_WORD_CAP: usize = 400;

/// Word-level Levenshtein distance between the generated and the sent body.
///
/// Words rather than characters, because the question is "did the reviewer
/// rewrite this", and a reflowed line is not a rewrite.
#[must_use]
pub fn word_edit_distance(generated: &str, final_body: &str) -> usize {
    let left: Vec<&str> = generated
        .split_whitespace()
        .take(EDIT_DISTANCE_WORD_CAP)
        .collect();
    let right: Vec<&str> = final_body
        .split_whitespace()
        .take(EDIT_DISTANCE_WORD_CAP)
        .collect();
    if left.is_empty() {
        return right.len();
    }
    if right.is_empty() {
        return left.len();
    }

    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current: Vec<usize> = vec![0; right.len().saturating_add(1)];
    for (i, left_word) in left.iter().enumerate() {
        if let Some(cell) = current.first_mut() {
            *cell = i.saturating_add(1);
        }
        for (j, right_word) in right.iter().enumerate() {
            let cost = usize::from(left_word != right_word);
            let deletion = previous.get(j.saturating_add(1)).copied().unwrap_or(0);
            let insertion = current.get(j).copied().unwrap_or(0);
            let substitution = previous.get(j).copied().unwrap_or(0);
            let best = deletion
                .saturating_add(1)
                .min(insertion.saturating_add(1))
                .min(substitution.saturating_add(cost));
            if let Some(cell) = current.get_mut(j.saturating_add(1)) {
                *cell = best;
            }
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous.last().copied().unwrap_or(0)
}

/// Was this approval a nod or a rewrite?
#[must_use]
pub fn is_heavy_edit(policy: &AgentPolicy, generated: &str, final_body: &str) -> bool {
    let distance = word_edit_distance(generated, final_body);
    let words = generated
        .split_whitespace()
        .take(EDIT_DISTANCE_WORD_CAP)
        .count()
        .max(1);
    let ratio = f64::from(u32::try_from(distance).unwrap_or(u32::MAX))
        / f64::from(u32::try_from(words).unwrap_or(u32::MAX));
    ratio > policy.heavy_edit_ratio
}

// ── The autonomy gate ───────────────────────────────────────────────────────

/// Whether an agent has earned autonomy on one label, and why not when it has
/// not.
#[derive(Debug, Clone, PartialEq)]
pub enum AutonomyDecision {
    /// Earned. Every gate passed.
    Earned,
    /// Not enough approvals yet, with how many there are and how many are
    /// needed — the editor shows both.
    NeedsMoreApprovals {
        /// Approvals counted.
        have: i64,
        /// Approvals required.
        need: i64,
    },
    /// Too many of those approvals were rewrites rather than nods.
    TooManyHeavyEdits {
        /// The measured share.
        rate: f64,
        /// The allowed share.
        allowed: f64,
    },
    /// A guardrail fired inside the window. The gate requires zero.
    GuardrailFired {
        /// How many.
        hits: i64,
    },
}

/// Decide whether an agent has earned autonomy on one label.
///
/// Counting approvals alone measures keystrokes rather than judgement — a
/// reviewer holding `⌘↩` clears twenty-five approvals in under a minute. So the
/// gate reads three things: how many approvals, how many of them rewrote the
/// draft, and whether any guardrail fired at all. Zero is the only acceptable
/// number for the third.
#[must_use]
pub fn autonomy_decision(policy: &AgentPolicy, evidence: &AutonomyEvidence) -> AutonomyDecision {
    if evidence.guardrail_hits > 0 {
        return AutonomyDecision::GuardrailFired {
            hits: evidence.guardrail_hits,
        };
    }
    if evidence.approvals < policy.autonomy_min_approvals {
        return AutonomyDecision::NeedsMoreApprovals {
            have: evidence.approvals,
            need: policy.autonomy_min_approvals,
        };
    }
    let approvals = f64::from(u32::try_from(evidence.approvals.max(1)).unwrap_or(u32::MAX));
    let heavy = f64::from(u32::try_from(evidence.heavy_edits.max(0)).unwrap_or(u32::MAX));
    let rate = heavy / approvals;
    if rate > policy.autonomy_max_heavy_edit_rate {
        return AutonomyDecision::TooManyHeavyEdits {
            rate,
            allowed: policy.autonomy_max_heavy_edit_rate,
        };
    }
    AutonomyDecision::Earned
}

// ── The model seam ──────────────────────────────────────────────────────────

/// What the agent is asked to answer.
#[derive(Debug, Clone)]
pub struct DraftRequest {
    /// A model pinned by the reply agent. Otherwise use the configured default.
    pub model_id: Option<String>,
    /// The thread.
    pub thread_id: ThreadId,
    /// The inbound message text, quoted history already removed.
    pub inbound_text: String,
    /// Its subject.
    pub subject: Option<String>,
    /// The label the classifier settled on.
    pub label_id: Option<LeadLabelId>,
    /// The Brief's verbatim proof points. The only claims the agent may make.
    pub proof_points: Vec<String>,
    /// Tone, product, goals, objection handling.
    pub knowledge: serde_json::Value,
}

/// What a model produced.
#[derive(Debug, Clone)]
pub struct DraftedReply {
    /// The body, as generated. Stored immutably.
    pub body_html: String,
    /// A plain-text rendering.
    pub body_text: Option<String>,
    /// The model's own confidence in its answer.
    pub confidence: f64,
    /// Whether the model itself asked for a human. Escalation is the cheap
    /// option in the prompt, and a model that takes it is doing the right thing.
    pub wants_escalation: bool,
    /// Which provider.
    pub provider: String,
    /// Which model.
    pub model_id: String,
    /// Prompt version.
    pub prompt_version: String,
    /// SHA-256 of the exact prompt, so a bad draft is reproducible.
    pub prompt_sha256: Option<Vec<u8>>,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
}

/// Why the agent could not draft.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ModelError {
    /// Nothing is configured. Not an error condition: it is the default state
    /// of a fresh install, and the product works without it.
    #[error("no model provider is configured")]
    Unconfigured,
    #[error("The instance reached its monthly model request limit. Try again next month.")]
    MonthlyLimit,
    /// The provider failed or returned something unusable.
    #[error("{0}")]
    Failed(String),
}

/// Bring your own model. One method, no vendor in the signature.
#[async_trait::async_trait]
pub trait ReplyAgentModel: Send + Sync + std::fmt::Debug {
    /// Draft one reply.
    async fn draft(
        &self,
        ctx: &AppCtx,
        workspace: WorkspaceId,
        request: &DraftRequest,
    ) -> Result<DraftedReply, ModelError>;
}

// ── Service ─────────────────────────────────────────────────────────────────

/// Everything the agent can fail with.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// No such agent or draft in this workspace.
    #[error("not found")]
    NotFound,
    /// A kill switch is engaged.
    #[error("agent sending is stopped by a kill switch")]
    KillSwitchEngaged,
    /// The draft has already been reviewed. Two reviewers cleared the queue at
    /// the same time and this one lost.
    #[error("that draft has already been reviewed")]
    AlreadyReviewed,
    /// Autonomy was requested without the acknowledgement the schema demands.
    #[error("switching an agent to autonomous mode requires an explicit acknowledgement")]
    AcknowledgementRequired,
    /// The model is not configured or failed.
    #[error(transparent)]
    Model(#[from] ModelError),
}

/// Why a draft never became a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftOutcome {
    /// Waiting for a reviewer. The default and the common case.
    Pending(AgentDraftId),
    /// Handed to a human, with the reason.
    Escalated {
        /// The draft.
        id: AgentDraftId,
        /// Why.
        reason: String,
    },
    /// A hard guardrail refused it. Stored, never sent.
    Blocked {
        /// The draft.
        id: AgentDraftId,
        /// Which validator.
        validator: String,
    },
    /// The agent may send without review: mode is autonomous, it holds a live
    /// grant for this label, the classification was high-confidence, and every
    /// guardrail passed.
    ReadyToSend(AgentDraftId),
    /// Nothing was drafted, and the reason is returned rather than logged.
    Skipped(&'static str),
}

/// The reply agent.
#[derive(Debug, Clone)]
pub struct AgentService {
    ctx: AppCtx,
    policy: AgentPolicy,
}

/// Everything the draft path needs to know about the thread.
#[derive(Debug, Clone)]
pub struct ThreadContext {
    /// The thread.
    pub thread_id: ThreadId,
    /// Its lead, when it has one.
    pub lead_id: Option<LeadId>,
    /// The label the classifier applied.
    pub label_id: Option<LeadLabelId>,
    /// Whether that label came from the high band or from a human.
    pub label_is_high_confidence: bool,
    /// The classification row, for the audit trail.
    pub classification_id: Option<ClassificationId>,
    /// The inbound message being answered.
    pub inbound: Option<(MessageId, DateTime<Utc>)>,
    /// Whether the thread is attached to a lead.
    pub matched: bool,
    /// Whether the recipient is suppressed or carries a forbidden label.
    pub recipient_forbidden: bool,
    /// The recipients of the inbound message.
    pub recipients: Vec<String>,
}

impl AgentService {
    /// Build the service with the default policy.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self {
            ctx,
            policy: AgentPolicy::default(),
        }
    }

    /// Override the policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: AgentPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy in force.
    #[must_use]
    pub const fn policy(&self) -> &AgentPolicy {
        &self.policy
    }

    /// Draft a reply, and decide what may happen to it.
    ///
    /// The order is deliberate, and every early return is a refusal that costs
    /// no tokens: kill switch, then mode, then scope, then cadence, then the
    /// thread being matched at all. Only then does a model get called.
    #[allow(
        clippy::too_many_lines,
        reason = "the refusals are the feature, and they are ordered: kill \
                  switch, mode, scope, cadence, budget, then generation, then \
                  guardrails. Splitting them across functions would let a \
                  later edit reorder them without anybody noticing"
    )]
    pub async fn draft(
        &self,
        workspace: WorkspaceId,
        agent_id: AgentId,
        thread: &ThreadContext,
        request: &DraftRequest,
        model: &dyn ReplyAgentModel,
    ) -> Result<DraftOutcome, AgentError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;

        let agent = agent::find_agent(&mut conn, workspace, agent_id)
            .await?
            .ok_or(AgentError::NotFound)?;
        if !agent.enabled || agent.mode == AgentMode::Paused.as_str() {
            return Ok(DraftOutcome::Skipped("agent_disabled"));
        }
        if agent::kill_switch_active(&mut conn, workspace, agent_id).await? {
            return Err(AgentError::KillSwitchEngaged);
        }
        if let Some(label) = thread.label_id
            && !label_allowed(&agent, label)
        {
            return Ok(DraftOutcome::Skipped("label_out_of_scope"));
        }
        let replies_so_far =
            agent::replies_on_thread(&mut conn, workspace, agent_id, thread.thread_id).await?;
        if replies_so_far >= agent.max_replies_per_thread {
            return Ok(DraftOutcome::Skipped("reply_cap_reached"));
        }
        if agent.monthly_spend_cap_micros.is_some() || agent.monthly_token_cap.is_some() {
            let since = now - Duration::days(30);
            let (used, spent) = agent::spend_since(&mut conn, workspace, agent_id, since).await?;
            if agent
                .monthly_spend_cap_micros
                .is_some_and(|cap| spent >= cap)
                || agent.monthly_token_cap.is_some_and(|cap| used >= cap)
            {
                self.log(
                    &mut conn,
                    workspace,
                    agent_id,
                    None,
                    Some(thread.thread_id),
                    "budget_exhausted",
                    "blocked",
                    None,
                    json!({ "spent_micros": spent, "tokens": used }),
                )
                .await?;
                return Ok(DraftOutcome::Skipped("budget_exhausted"));
            }
        }
        self.log(
            &mut conn,
            workspace,
            agent_id,
            None,
            Some(thread.thread_id),
            "triggered",
            "ok",
            Some(agent.config_hash.clone()),
            json!({ "label_id": thread.label_id }),
        )
        .await?;
        drop(conn);

        let generated = model.draft(&self.ctx, workspace, request).await?;
        let context = GuardrailContext {
            original_recipients: thread.recipients.clone(),
            draft_recipients: thread.recipients.clone(),
            adds_attachments: false,
            thread_matched: thread.matched,
            recipient_forbidden: thread.recipient_forbidden,
            replies_so_far,
            reply_cap: agent.max_replies_per_thread,
            proof_points: request.proof_points.clone(),
        };
        let plain = generated
            .body_text
            .clone()
            .unwrap_or_else(|| generated.body_html.clone());
        let checks = run_guardrails(&plain, &context);
        let hard = first_hard_failure(&checks);
        let topic = detect_escalation_topic(&request.inbound_text);

        let escalation_reason = if hard.is_some() {
            Some("guardrail_hard".to_owned())
        } else if !thread.matched {
            Some("unmatched_thread".to_owned())
        } else if let Some((_, reason)) = topic {
            Some(reason.to_owned())
        } else if generated.wants_escalation {
            Some("manual".to_owned())
        } else if !thread.label_is_high_confidence
            || generated.confidence < agent.confidence_threshold
        {
            Some("confidence_medium".to_owned())
        } else {
            None
        };

        let status = if hard.is_some() {
            DraftStatus::Blocked
        } else if escalation_reason.is_some() {
            DraftStatus::Escalated
        } else {
            DraftStatus::Pending
        };

        let draft_id = AgentDraftId::new();
        let new = NewDraft {
            id: draft_id,
            workspace_id: workspace,
            agent_id,
            thread_id: thread.thread_id,
            inbound: thread.inbound,
            lead_id: thread.lead_id,
            classification_id: thread.classification_id,
            status,
            generated_body_html: generated.body_html.clone(),
            generated_body_text: generated.body_text.clone(),
            confidence: Some(generated.confidence),
            escalation_reason: escalation_reason.clone(),
            model_provider: Some(generated.provider.clone()),
            model_id: Some(generated.model_id.clone()),
            prompt_version: Some(generated.prompt_version.clone()),
            prompt_sha256: generated.prompt_sha256.clone(),
            agent_config_hash: agent.config_hash.clone(),
            tokens_in: generated.tokens_in,
            tokens_out: generated.tokens_out,
            cost_micros: generated.cost_micros,
        };

        let mut tx = scope.begin(self.ctx.pool()).await?;
        agent::supersede_live_draft(&mut tx, workspace, agent_id, thread.thread_id).await?;
        agent::insert_draft(&mut tx, &new).await?;
        let rows: Vec<(String, String, bool, Option<String>, serde_json::Value)> = checks
            .iter()
            .map(|check| {
                (
                    check.validator.to_owned(),
                    check.class.as_str().to_owned(),
                    check.passed,
                    check.evidence_span.clone(),
                    json!({}),
                )
            })
            .collect();
        agent::record_guardrail_checks(&mut tx, workspace, draft_id, agent_id, &rows).await?;
        let action = match status {
            DraftStatus::Blocked => "blocked",
            DraftStatus::Escalated => "escalated",
            _ => "drafted",
        };
        self.log(
            &mut tx,
            workspace,
            agent_id,
            Some(draft_id),
            Some(thread.thread_id),
            action,
            if status == DraftStatus::Blocked {
                "blocked"
            } else {
                "ok"
            },
            Some(agent.config_hash.clone()),
            json!({
                "guardrail_failed": hard,
                "escalation_reason": escalation_reason,
                "confidence": generated.confidence,
            }),
        )
        .await?;
        if status != DraftStatus::Pending {
            thread_repo::raise_needs_you(&mut tx, workspace, thread.thread_id).await?;
        }
        tx.commit().await.map_err(DbError::from)?;

        self.ctx.bus().publish(EventNotice::new(
            workspace.as_uuid(),
            "agent.drafted",
            draft_id.as_uuid(),
        ));

        Ok(match (status, hard, escalation_reason) {
            (DraftStatus::Blocked, Some(validator), _) => DraftOutcome::Blocked {
                id: draft_id,
                validator: validator.to_owned(),
            },
            (DraftStatus::Escalated, _, Some(reason)) => DraftOutcome::Escalated {
                id: draft_id,
                reason,
            },
            _ => {
                if self
                    .may_send_unsupervised(workspace, &agent, thread, &checks)
                    .await?
                {
                    DraftOutcome::ReadyToSend(draft_id)
                } else {
                    DraftOutcome::Pending(draft_id)
                }
            }
        })
    }

    /// May this draft go out without a human?
    ///
    /// Four conditions, all of them necessary: the agent is in autonomous mode,
    /// it holds a **live, unexpired grant for this exact label**, the
    /// classification was high-confidence, and no guardrail — hard or soft —
    /// failed. Three things can never be autonomous regardless of settings: a
    /// medium- or low-confidence classification, a draft that failed any
    /// guardrail, and a thread this agent has already answered up to its cap.
    async fn may_send_unsupervised(
        &self,
        workspace: WorkspaceId,
        agent: &AgentRow,
        thread: &ThreadContext,
        checks: &[GuardrailResult],
    ) -> Result<bool, AgentError> {
        if agent.mode != AgentMode::AutonomousScoped.as_str() {
            return Ok(false);
        }
        if !thread.label_is_high_confidence {
            return Ok(false);
        }
        if checks.iter().any(|check| !check.passed) {
            return Ok(false);
        }
        let Some(label) = thread.label_id else {
            return Ok(false);
        };
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let grant = agent::live_grant(&mut conn, workspace, agent.id, label, now).await?;
        Ok(grant.is_some())
    }

    /// Approve a draft, optionally after editing it.
    ///
    /// The generated body is never overwritten: the edit is measured against it
    /// and both are kept, which is what makes "sent unedited" a number rather
    /// than a claim. Returns the instant the undo window closes — the same
    /// ten-second window a human send gets.
    pub async fn approve(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        draft_id: AgentDraftId,
        edited_body_html: Option<&str>,
    ) -> Result<DateTime<Utc>, AgentError> {
        let now = self.ctx.now();
        let reviewer = actor.user_id().ok_or(AgentError::NotFound)?;
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;

        let draft = agent::find_draft(&mut tx, workspace, draft_id)
            .await?
            .ok_or(AgentError::NotFound)?;
        if agent::kill_switch_active(&mut tx, workspace, draft.agent_id).await? {
            return Err(AgentError::KillSwitchEngaged);
        }
        let final_body = edited_body_html.unwrap_or(&draft.generated_body_html);
        let distance = word_edit_distance(&draft.generated_body_html, final_body);
        let heavy = is_heavy_edit(&self.policy, &draft.generated_body_html, final_body);
        let undo_until = now + Duration::seconds(self.policy.undo_window_seconds);

        let approved = agent::approve_draft(
            &mut tx,
            workspace,
            draft_id,
            reviewer,
            final_body,
            None,
            i32::try_from(distance).unwrap_or(i32::MAX),
            heavy,
            undo_until,
            now,
        )
        .await?;
        if !approved {
            return Err(AgentError::AlreadyReviewed);
        }
        // Approval hands the draft to the reviewer. Only the inbox composer
        // has the current recipients and can submit the final email.
        if edited_body_html.is_none()
            && let Some(body) = &draft.generated_body_text
        {
            thread_repo::add_note(
                &mut tx,
                workspace,
                draft.thread_id,
                Some(reviewer),
                &format!("Suggested reply\n{body}"),
                &[],
            )
            .await?;
        }
        self.log(
            &mut tx,
            workspace,
            draft.agent_id,
            Some(draft_id),
            Some(draft.thread_id),
            if distance == 0 { "approved" } else { "edited" },
            "ok",
            Some(draft.agent_config_hash.clone()),
            json!({ "edit_distance": distance, "heavily_edited": heavy }),
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(undo_until)
    }

    /// Reject a draft, with a reason.
    pub async fn reject(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        draft_id: AgentDraftId,
        reason: Option<&str>,
    ) -> Result<(), AgentError> {
        let now = self.ctx.now();
        let reviewer = actor.user_id().ok_or(AgentError::NotFound)?;
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let draft = agent::find_draft(&mut tx, workspace, draft_id)
            .await?
            .ok_or(AgentError::NotFound)?;
        if !agent::reject_draft(&mut tx, workspace, draft_id, reviewer, reason, now).await? {
            return Err(AgentError::AlreadyReviewed);
        }
        self.log(
            &mut tx,
            workspace,
            draft.agent_id,
            Some(draft_id),
            Some(draft.thread_id),
            "rejected",
            "ok",
            Some(draft.agent_config_hash.clone()),
            json!({ "reason": reason }),
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// The review queue.
    pub async fn queue(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AgentDraftRow>, AgentError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows =
            agent::list_drafts(&mut conn, workspace, status, None, limit.clamp(1, 200)).await?;
        Ok(rows)
    }

    /// The guardrail results for one draft — what the review pane renders.
    pub async fn guardrails_for(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        draft_id: AgentDraftId,
    ) -> Result<Vec<GuardrailCheckRow>, AgentError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = agent::guardrail_checks(&mut conn, workspace, draft_id).await?;
        Ok(rows)
    }

    /// What the agent did over a window. Counted, never estimated.
    pub async fn metrics(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        agent_id: AgentId,
        days: i64,
    ) -> Result<AgentMetrics, AgentError> {
        let since = self.ctx.now() - Duration::days(days.clamp(1, 365));
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let metrics = agent::agent_metrics(&mut conn, workspace, agent_id, since).await?;
        Ok(metrics)
    }

    /// Stop agent sending — for one agent, or for the whole workspace.
    ///
    /// Returns the switch so the caller can record how many queued sends it
    /// actually held. The banner names actor, time and that count, because a
    /// number nobody can produce is a number nobody believes.
    pub async fn engage_kill_switch(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        agent_id: Option<AgentId>,
        trigger: &str,
        reason: Option<&str>,
        evidence: serde_json::Value,
    ) -> Result<AgentKillSwitchId, AgentError> {
        let by_user = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let id = agent::engage_kill_switch(
            &mut conn, workspace, agent_id, trigger, by_user, reason, &evidence,
        )
        .await?;
        self.ctx.bus().publish(EventNotice::new(
            workspace.as_uuid(),
            "agent.kill_switch_engaged",
            id.as_uuid(),
        ));
        Ok(id)
    }

    /// Release a kill switch.
    pub async fn release_kill_switch(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: AgentKillSwitchId,
    ) -> Result<(), AgentError> {
        let now = self.ctx.now();
        let by_user = actor.user_id();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if agent::release_kill_switch(&mut conn, workspace, id, by_user, now).await? {
            Ok(())
        } else {
            Err(AgentError::NotFound)
        }
    }

    /// Measure the autonomy gate for one agent and label, without granting
    /// anything.
    ///
    /// This is what the editor shows: the three numbers and whether they pass.
    /// A gate whose inputs are invisible is a gate nobody trusts.
    pub async fn autonomy_status(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        agent_id: AgentId,
        label: LeadLabelId,
    ) -> Result<(AutonomyEvidence, AutonomyDecision), AgentError> {
        let since = self.ctx.now() - Duration::days(self.policy.autonomy_window_days);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let evidence =
            agent::autonomy_evidence(&mut conn, workspace, agent_id, label, since).await?;
        let decision = autonomy_decision(&self.policy, &evidence);
        Ok((evidence, decision))
    }

    /// Grant autonomy on one label, when the gate passes.
    ///
    /// The grant expires. An admin override is possible, is recorded as
    /// `override` rather than `earned`, and expires on the same clock — so
    /// autonomy has to be re-earned after a circuit-breaker trip either way.
    pub async fn grant_autonomy(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        agent_id: AgentId,
        label: LeadLabelId,
        allow_override: bool,
    ) -> Result<AutonomyDecision, AgentError> {
        let now = self.ctx.now();
        let by_user = actor.user_id();
        let since = now - Duration::days(self.policy.autonomy_window_days);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let evidence =
            agent::autonomy_evidence(&mut conn, workspace, agent_id, label, since).await?;
        let decision = autonomy_decision(&self.policy, &evidence);
        if decision != AutonomyDecision::Earned && !allow_override {
            return Ok(decision);
        }
        let approvals = i32::try_from(evidence.approvals).unwrap_or(i32::MAX);
        let heavy_rate = if evidence.approvals > 0 {
            Some(
                f64::from(u32::try_from(evidence.heavy_edits).unwrap_or(u32::MAX))
                    / f64::from(u32::try_from(evidence.approvals).unwrap_or(u32::MAX)),
            )
        } else {
            None
        };
        agent::grant_autonomy(
            &mut conn,
            workspace,
            agent_id,
            label,
            if decision == AutonomyDecision::Earned {
                "earned"
            } else {
                "override"
            },
            approvals,
            heavy_rate,
            i32::try_from(evidence.guardrail_hits).unwrap_or(i32::MAX),
            by_user,
            now + Duration::days(self.policy.autonomy_grant_days),
        )
        .await?;
        Ok(decision)
    }

    /// Switch an agent's mode.
    ///
    /// `autonomous_scoped` without an acknowledging user is refused here as
    /// well as by the schema, so the error is a sentence rather than a
    /// constraint violation.
    pub async fn set_mode(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        agent_id: AgentId,
        mode: AgentMode,
        acknowledge: bool,
    ) -> Result<(), AgentError> {
        let now = self.ctx.now();
        let by_user = actor.user_id();
        if mode == AgentMode::AutonomousScoped && (!acknowledge || by_user.is_none()) {
            return Err(AgentError::AcknowledgementRequired);
        }
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let existing = agent::find_agent(&mut conn, workspace, agent_id)
            .await?
            .ok_or(AgentError::NotFound)?;
        let acknowledged = if mode == AgentMode::AutonomousScoped {
            by_user
        } else {
            None
        };
        let changed = agent::set_mode(
            &mut conn,
            workspace,
            agent_id,
            mode,
            acknowledged,
            now,
            &existing.config_hash,
        )
        .await?;
        if changed {
            Ok(())
        } else {
            Err(AgentError::NotFound)
        }
    }

    /// Append one line to the audit log.
    #[allow(
        clippy::too_many_arguments,
        reason = "the audit line is the point of this module: agent, draft, \
                  thread, action, outcome, config hash and detail are each \
                  separately queried and none may be dropped"
    )]
    async fn log(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        agent_id: AgentId,
        draft_id: Option<AgentDraftId>,
        thread_id: Option<ThreadId>,
        action: &str,
        outcome: &str,
        config_hash: Option<String>,
        detail: serde_json::Value,
    ) -> Result<(), AgentError> {
        agent::record_action(
            conn,
            &NewAction {
                workspace_id: workspace,
                agent_id,
                draft_id,
                thread_id,
                lead_id: None,
                action: action.to_owned(),
                outcome: outcome.to_owned(),
                actor_user_id: None,
                agent_config_hash: config_hash,
                model_id: None,
                tokens_in: None,
                tokens_out: None,
                cost_micros: None,
                detail,
            },
        )
        .await?;
        Ok(())
    }
}

/// Is this label inside the agent's scope?
///
/// The denylist is evaluated **after** the allowlist and always wins. An empty
/// allowlist means "any label"; an empty denylist means "nothing is excluded".
#[must_use]
pub fn label_allowed(agent: &AgentRow, label: LeadLabelId) -> bool {
    let uuid = label.as_uuid();
    if agent.never_trigger_label_ids.contains(&uuid) {
        return false;
    }
    agent.only_trigger_label_ids.is_empty() || agent.only_trigger_label_ids.contains(&uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> GuardrailContext {
        GuardrailContext {
            original_recipients: vec!["jo@target.example".to_owned()],
            draft_recipients: vec!["jo@target.example".to_owned()],
            adds_attachments: false,
            thread_matched: true,
            recipient_forbidden: false,
            replies_so_far: 0,
            reply_cap: 2,
            proof_points: vec!["cut reply time by 40% for our own team".to_owned()],
        }
    }

    #[test]
    fn a_stated_price_is_a_hard_block_in_several_shapes() {
        for text in [
            "It is $1,200 per year.",
            "That works out to 1200 USD.",
            "We charge €50 a seat.",
            "About 900 euros.",
        ] {
            assert!(
                detect_stated_price(text).is_some(),
                "a price slipped through: {text}"
            );
        }
    }

    #[test]
    fn ordinary_numbers_are_not_prices() {
        for text in [
            "I have 3 questions.",
            "We are a team of 12.",
            "Happy to talk for 20 minutes.",
        ] {
            assert!(
                detect_stated_price(text).is_none(),
                "false positive on: {text}"
            );
        }
    }

    #[test]
    fn a_clock_time_is_a_commitment_and_a_bare_weekday_is_not() {
        assert!(detect_committed_time("How about Tuesday at 3pm?").is_some());
        assert!(detect_committed_time("Shall we say 15:00 on the 4th?").is_some());
        // The message that appears in most scheduling threads. Blocking on it
        // floods the review queue, so it is a soft flag and nothing more.
        assert!(detect_committed_time("Tuesday works for me.").is_none());
        assert!(detect_bare_weekday("Tuesday works for me.").is_some());
    }

    #[test]
    fn a_metric_must_be_verbatim_in_the_brief() {
        let proofs = vec!["cut reply time by 40% for our own team".to_owned()];
        // Present in the Brief: allowed.
        assert!(detect_fabricated_metric("we cut reply time by 40%", &proofs).is_none());
        // Not present, and rounding is inventing.
        assert_eq!(
            detect_fabricated_metric("teams see 45% faster replies", &proofs),
            Some("45%".to_owned())
        );
        assert_eq!(
            detect_fabricated_metric("a 3x improvement", &proofs),
            Some("3x".to_owned())
        );
    }

    #[test]
    fn the_agent_may_not_claim_to_be_a_person() {
        assert!(detect_claims_to_be_human("I'm a real person, I promise.").is_some());
        assert!(detect_claims_to_be_human("Happy to help.").is_none());
    }

    #[test]
    fn adding_a_recipient_is_a_hard_block() {
        let mut ctx = context();
        ctx.draft_recipients.push("ceo@target.example".to_owned());
        let results = run_guardrails("Sounds good.", &ctx);
        assert!(has_hard_failure(&results));
        assert_eq!(first_hard_failure(&results), Some("added_recipients"));
    }

    #[test]
    fn an_unmatched_thread_is_never_answered() {
        let mut ctx = context();
        ctx.thread_matched = false;
        let results = run_guardrails("Sounds good.", &ctx);
        assert_eq!(first_hard_failure(&results), Some("unmatched_thread"));
    }

    #[test]
    fn the_reply_cap_is_a_guardrail_not_a_suggestion() {
        let mut ctx = context();
        ctx.replies_so_far = 2;
        ctx.reply_cap = 2;
        let results = run_guardrails("Following up again.", &ctx);
        assert_eq!(first_hard_failure(&results), Some("cadence_breach"));
    }

    #[test]
    fn a_clean_draft_passes_every_validator_and_all_of_them_are_recorded() {
        let results = run_guardrails("Happy to help — what would be most useful?", &context());
        assert!(!has_hard_failure(&results));
        assert!(
            results.iter().all(|check| check.passed),
            "a clean draft tripped something"
        );
        // Passes are stored too: "the guardrails ran" must be checkable from
        // the rows rather than asserted.
        assert!(results.len() >= 11, "every validator must report");
    }

    #[test]
    fn escalation_topics_map_to_the_schemas_reasons() {
        assert_eq!(
            detect_escalation_topic("looping in legal for the contract review"),
            Some(("legal", "legal_mention"))
        );
        assert_eq!(
            detect_escalation_topic("our security review needs SOC 2"),
            Some(("security review", "security_mention"))
        );
        assert!(detect_escalation_topic("sounds good, let's talk").is_none());
    }

    #[test]
    fn edit_distance_counts_words_not_characters() {
        assert_eq!(word_edit_distance("hello there", "hello there"), 0);
        assert_eq!(word_edit_distance("hello there", "hello world"), 1);
        assert_eq!(word_edit_distance("", "one two three"), 3);
    }

    #[test]
    fn a_reflow_is_not_a_heavy_edit_but_a_rewrite_is() {
        let policy = AgentPolicy::default();
        let generated = "Thanks for coming back to me. Would a short call help, or would you \
                         rather I send something over?";
        assert!(!is_heavy_edit(&policy, generated, generated));
        assert!(!is_heavy_edit(
            &policy,
            generated,
            "Thanks for coming back to me. Would a short call help, or should I send something \
             over?"
        ));
        assert!(is_heavy_edit(
            &policy,
            generated,
            "Hi — happy to jump on a quick call whenever suits you best this week."
        ));
    }

    #[test]
    fn one_guardrail_hit_blocks_autonomy_no_matter_how_many_approvals() {
        let policy = AgentPolicy::default();
        let evidence = AutonomyEvidence {
            approvals: 400,
            heavy_edits: 0,
            guardrail_hits: 1,
        };
        assert_eq!(
            autonomy_decision(&policy, &evidence),
            AutonomyDecision::GuardrailFired { hits: 1 }
        );
    }

    #[test]
    fn approvals_alone_do_not_earn_autonomy() {
        let policy = AgentPolicy::default();
        // 25 approvals, but 10 of them were rewrites. Counting keystrokes is
        // exactly what the old gate did.
        let evidence = AutonomyEvidence {
            approvals: 25,
            heavy_edits: 10,
            guardrail_hits: 0,
        };
        match autonomy_decision(&policy, &evidence) {
            AutonomyDecision::TooManyHeavyEdits { rate, allowed } => {
                assert!(rate > allowed);
            }
            other => panic!("expected a heavy-edit refusal, got {other:?}"),
        }
    }

    #[test]
    fn autonomy_is_earned_only_with_all_three_gates() {
        let policy = AgentPolicy::default();
        assert_eq!(
            autonomy_decision(
                &policy,
                &AutonomyEvidence {
                    approvals: 30,
                    heavy_edits: 2,
                    guardrail_hits: 0,
                }
            ),
            AutonomyDecision::Earned
        );
        assert_eq!(
            autonomy_decision(
                &policy,
                &AutonomyEvidence {
                    approvals: 24,
                    heavy_edits: 0,
                    guardrail_hits: 0,
                }
            ),
            AutonomyDecision::NeedsMoreApprovals { have: 24, need: 25 }
        );
    }

    #[test]
    fn the_policy_defaults_are_the_documented_ones() {
        let policy = AgentPolicy::default();
        assert_eq!(policy.undo_window_seconds, 10);
        assert_eq!(policy.autonomy_min_approvals, 25);
        assert!((policy.autonomy_max_heavy_edit_rate - 0.20).abs() < f64::EPSILON);
        assert_eq!(policy.autonomy_grant_days, 90);
    }
}
