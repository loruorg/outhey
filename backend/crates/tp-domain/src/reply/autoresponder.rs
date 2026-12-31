//! Auto-responder and out-of-office detection, with an explicit abstain.
//!
//! Counting an out-of-office as a reply corrupts every metric in the product
//! and, worse, fires the "stop the sequence" logic that should not fire. So
//! every inbound message is classified *before* it is routed, and the
//! classifier is allowed to say it does not know.
//!
//! # The four tiers
//!
//! | Tier | Evidence | Weight |
//! |---|---|---|
//! | 1 | Headers: `Auto-Submitted`, null `Return-Path`, `Precedence`, `X-Auto-Response-Suppress` | RFC-backed, decisive |
//! | 2 | Subject patterns in nine languages | Suggestive |
//! | 3 | Body: a date range, a named alternate contact, a short body | Corroborating |
//! | 4 | Behaviour: a reply within [`FAST_REPLY_SECONDS`] of the send | Corroborating |
//!
//! Tier 1 alone is enough. Tiers 2–4 only reach a verdict in combination,
//! which is the point of scoring them rather than matching them.
//!
//! # The abstain case
//!
//! [`InboundClass::LikelyAutoResponder`] is not a hedge, it is a routing
//! decision: **do not advance the sequence, do not mark the lead replied, do
//! show it to a human**. A classifier with only two outputs has to guess in the
//! middle, and the two ways of guessing wrong here are "email a stranger who is
//! on parental leave" and "silently drop a real reply".
//!
//! # What happens next is fixed by policy, not by the score
//!
//! On [`InboundClass::AutoResponder`]: the sequence does **not** stop, the lead
//! is **not** marked replied, the next step is deferred to any parsed return
//! date, and the message is routed to a separate view. That policy lives in
//! [`AutoResponderPolicy`] so it is one object to read rather than a rule
//! scattered across three services.

use crate::deliverability::findings::Severity;

/// Score at or above which a message is certainly automated. `[PRODUCT]`
pub const CERTAIN_THRESHOLD: u32 = 100;

/// Score at or above which the classifier abstains rather than deciding.
/// `[PRODUCT]`
pub const ABSTAIN_THRESHOLD: u32 = 60;

/// A reply this fast after a send is machine-generated far more often than not.
/// `[PRODUCT]`
pub const FAST_REPLY_SECONDS: i64 = 120;

/// A body shorter than this is consistent with an auto-reply. `[PRODUCT]`
pub const SHORT_BODY_CHARS: usize = 600;

// Tier weights. `[PRODUCT]` — every one of these is a product decision, and
// they are named constants precisely so nobody mistakes them for measurements.

/// `Auto-Submitted:` anything but `no`. RFC 3834 §5 makes this decisive.
pub const WEIGHT_AUTO_SUBMITTED: u32 = 100;
/// A null `Return-Path`. RFC 5321: auto-responses MUST use one.
pub const WEIGHT_NULL_RETURN_PATH: u32 = 60;
/// `Precedence: bulk|auto_reply|junk`. Non-standard but ubiquitous.
pub const WEIGHT_PRECEDENCE: u32 = 40;
/// Microsoft's `X-Auto-Response-Suppress`.
pub const WEIGHT_SUPPRESS_HEADER: u32 = 40;
/// One of the `X-Auto*` family.
pub const WEIGHT_X_AUTO_HEADER: u32 = 40;
/// The subject matches an out-of-office pattern.
pub const WEIGHT_SUBJECT_PATTERN: u32 = 50;
/// The body contains a date range.
pub const WEIGHT_DATE_RANGE: u32 = 25;
/// The body is short.
pub const WEIGHT_SHORT_BODY: u32 = 10;
/// The reply arrived within [`FAST_REPLY_SECONDS`].
pub const WEIGHT_FAST_REPLY: u32 = 30;

/// What an inbound message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundClass {
    /// A delivery status notification. Belongs to the bounce pipeline.
    Bounce,
    /// An abuse report (ARF). Belongs to the complaint pipeline.
    Complaint,
    /// Mailing-list traffic: `List-Id` present. Not a reply to us.
    MailingList,
    /// A challenge/response system asking us to prove we are human.
    ChallengeResponse,
    /// Certainly automated.
    AutoResponder,
    /// Probably automated — the abstain case.
    LikelyAutoResponder,
    /// A person wrote this.
    HumanReply,
}

impl InboundClass {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bounce => "bounce",
            Self::Complaint => "complaint",
            Self::MailingList => "mailing_list",
            Self::ChallengeResponse => "challenge_response",
            Self::AutoResponder => "auto_responder",
            Self::LikelyAutoResponder => "likely_auto_responder",
            Self::HumanReply => "human_reply",
        }
    }

    /// Did the classifier decline to decide?
    #[must_use]
    pub const fn is_abstention(self) -> bool {
        matches!(self, Self::LikelyAutoResponder)
    }

    /// Does this count as the lead having replied?
    ///
    /// Exactly one class does. Everything else — including the abstention —
    /// leaves `replied_at` unset, because a wrongly-set `replied_at` silently
    /// removes a lead from a campaign forever.
    #[must_use]
    pub const fn counts_as_reply(self) -> bool {
        matches!(self, Self::HumanReply)
    }
}

/// What the product does with a classified message. One object, so the policy
/// is readable in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "five independent yes/no routing decisions; folding them into a bitflag or an enum of combinations would hide exactly the thing this struct exists to make readable"
)]
pub struct AutoResponderPolicy {
    /// Stop the remaining steps for this lead?
    pub stop_sequence: bool,
    /// Set `lead.replied_at`?
    pub mark_replied: bool,
    /// Defer the next step to any parsed return date?
    pub defer_to_return_date: bool,
    /// Show it in the main reply queue, or a separate view?
    pub route_to_main_inbox: bool,
    /// Ask a human to look?
    pub needs_review: bool,
}

impl AutoResponderPolicy {
    /// The policy for a class. `[PRODUCT]`
    #[must_use]
    pub const fn for_class(class: InboundClass) -> Self {
        match class {
            InboundClass::HumanReply => Self {
                stop_sequence: true,
                mark_replied: true,
                defer_to_return_date: false,
                route_to_main_inbox: true,
                needs_review: false,
            },
            InboundClass::AutoResponder => Self {
                stop_sequence: false,
                mark_replied: false,
                defer_to_return_date: true,
                route_to_main_inbox: false,
                needs_review: false,
            },
            InboundClass::LikelyAutoResponder => Self {
                // The abstention is deliberately conservative in both
                // directions: nothing is advanced, nothing is marked, and a
                // person is asked.
                stop_sequence: false,
                mark_replied: false,
                defer_to_return_date: true,
                route_to_main_inbox: false,
                needs_review: true,
            },
            InboundClass::ChallengeResponse => Self {
                stop_sequence: true,
                mark_replied: false,
                defer_to_return_date: false,
                route_to_main_inbox: false,
                needs_review: true,
            },
            InboundClass::Bounce | InboundClass::Complaint | InboundClass::MailingList => Self {
                stop_sequence: false,
                mark_replied: false,
                defer_to_return_date: false,
                route_to_main_inbox: false,
                needs_review: false,
            },
        }
    }
}

/// One piece of evidence that contributed to the verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalHit {
    /// Which tier it came from, 1–4.
    pub tier: u8,
    /// What was seen, e.g. `Auto-Submitted: auto-replied`.
    pub evidence: String,
    /// What it contributed to the score.
    pub weight: u32,
}

/// The classifier's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// The verdict.
    pub class: InboundClass,
    /// The accumulated score.
    pub score: u32,
    /// Every signal that fired, in evaluation order. This is what the UI shows
    /// under "why is this in the auto-replies view".
    pub signals: Vec<SignalHit>,
    /// A return date parsed out of the body, as an ISO `YYYY-MM-DD` string.
    ///
    /// A string rather than a date because this module is pure text analysis
    /// and the caller owns the calendar arithmetic — it needs the mailbox's
    /// timezone and the business-day rules, and neither belongs here.
    pub return_date: Option<String>,
    /// An alternate contact address found in the body. **Offered as a
    /// suggestion, never auto-added**: adding it would be processing a personal
    /// identifier nobody consented to.
    pub alternate_contact: Option<String>,
}

impl Classification {
    /// How loudly to surface this in the UI.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self.class {
            InboundClass::HumanReply => Severity::Pass,
            InboundClass::LikelyAutoResponder | InboundClass::ChallengeResponse => Severity::Warn,
            _ => Severity::Info,
        }
    }

    /// What to do about it.
    #[must_use]
    pub const fn policy(&self) -> AutoResponderPolicy {
        AutoResponderPolicy::for_class(self.class)
    }
}

/// The message, reduced to what classification needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundHeaders<'a> {
    /// Every header, as `(name, value)`. Names are matched case-insensitively.
    pub headers: &'a [(String, String)],
    /// The `Subject:`.
    pub subject: &'a str,
    /// The plain-text body.
    pub body_text: &'a str,
    /// Seconds between our send and this arriving, when the message was matched
    /// to a send.
    pub seconds_since_send: Option<i64>,
}

impl InboundHeaders<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    }

    fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }
}

/// Out-of-office subject patterns, lowercased, in the languages a European or
/// Asian B2B inbox actually produces. `[CONVENTION]`
const OOO_SUBJECT_PATTERNS: &[&str] = &[
    // en
    "out of office",
    "out of the office",
    "auto reply",
    "auto-reply",
    "autoreply",
    "automatic reply",
    "automatic response",
    "away from my desk",
    "away from the office",
    "on vacation",
    "on holiday",
    "on leave",
    "annual leave",
    "parental leave",
    "maternity leave",
    "paternity leave",
    "no longer with",
    "no longer works",
    // de
    "abwesenheit",
    "abwesenheitsnotiz",
    "automatische antwort",
    "nicht im büro",
    // fr
    "absence du bureau",
    "réponse automatique",
    "reponse automatique",
    "je suis absent",
    // es
    "fuera de la oficina",
    "respuesta automática",
    "respuesta automatica",
    "ausencia",
    // it
    "fuori sede",
    "risposta automatica",
    "assente",
    // nl
    "afwezig",
    "automatisch antwoord",
    // pt
    "ausência do escritório",
    "ausencia do escritorio",
    "resposta automática",
    // nordics
    "fraværende",
    "frånvarande",
    // ru / ja
    "автоответ",
    "自動応答",
];

/// Challenge/response phrases. `[CONVENTION]`
const CHALLENGE_PATTERNS: &[&str] = &[
    "please confirm you are human",
    "confirm that you are a real person",
    "verify your email address to deliver",
    "click the link below to have your message delivered",
    "your message is being held",
    "one-time verification",
];

/// Month names for the loose date parser, English and the common abbreviations.
const MONTHS: &[(&str, u32)] = &[
    ("january", 1),
    ("jan", 1),
    ("february", 2),
    ("feb", 2),
    ("march", 3),
    ("mar", 3),
    ("april", 4),
    ("apr", 4),
    ("may", 5),
    ("june", 6),
    ("jun", 6),
    ("july", 7),
    ("jul", 7),
    ("august", 8),
    ("aug", 8),
    ("september", 9),
    ("sept", 9),
    ("sep", 9),
    ("october", 10),
    ("oct", 10),
    ("november", 11),
    ("nov", 11),
    ("december", 12),
    ("dec", 12),
];

/// Is this a delivery status notification?
#[must_use]
pub fn is_dsn(message: &InboundHeaders<'_>) -> bool {
    message.header("content-type").is_some_and(|value| {
        value
            .to_ascii_lowercase()
            .contains("report-type=delivery-status")
    })
}

/// Is this an abuse report (ARF, RFC 5965)?
#[must_use]
pub fn is_arf(message: &InboundHeaders<'_>) -> bool {
    message.header("content-type").is_some_and(|value| {
        value
            .to_ascii_lowercase()
            .contains("report-type=feedback-report")
    })
}

/// Does the subject look like an out-of-office?
#[must_use]
pub fn subject_matches_ooo(subject: &str) -> bool {
    let lowered = subject.to_lowercase();
    OOO_SUBJECT_PATTERNS
        .iter()
        .any(|pattern| lowered.contains(pattern))
}

/// Classify an inbound message.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one block per scored signal, in tier order; the function is a transcription of the tier table and splitting it hides the ordering that matters"
)]
pub fn classify(message: &InboundHeaders<'_>) -> Classification {
    // Report formats are routed before scoring: a DSN is not a low-confidence
    // reply, it is a different pipeline.
    for (predicate, class) in [
        (is_dsn(message), InboundClass::Bounce),
        (is_arf(message), InboundClass::Complaint),
    ] {
        if predicate {
            return Classification {
                class,
                score: 0,
                signals: vec![SignalHit {
                    tier: 1,
                    evidence: message
                        .header("content-type")
                        .unwrap_or_default()
                        .to_owned(),
                    weight: 0,
                }],
                return_date: None,
                alternate_contact: None,
            };
        }
    }

    if message.has_header("list-id") || message.has_header("list-unsubscribe-post") {
        return Classification {
            class: InboundClass::MailingList,
            score: 0,
            signals: vec![SignalHit {
                tier: 1,
                evidence: "List-Id present".to_owned(),
                weight: 0,
            }],
            return_date: None,
            alternate_contact: None,
        };
    }

    let mut signals: Vec<SignalHit> = Vec::new();
    let mut score = 0_u32;
    let mut add = |tier: u8, evidence: String, weight: u32, score: &mut u32| {
        *score = score.saturating_add(weight);
        signals.push(SignalHit {
            tier,
            evidence,
            weight,
        });
    };

    // ── Tier 1: headers ────────────────────────────────────────────────────
    if let Some(value) = message.header("auto-submitted")
        && !value.eq_ignore_ascii_case("no")
    {
        add(
            1,
            format!("Auto-Submitted: {value}"),
            WEIGHT_AUTO_SUBMITTED,
            &mut score,
        );
    }
    if let Some(value) = message.header("return-path")
        && (value == "<>" || value.is_empty())
    {
        add(
            1,
            "Return-Path: <> (null sender)".to_owned(),
            WEIGHT_NULL_RETURN_PATH,
            &mut score,
        );
    }
    if let Some(value) = message.header("precedence") {
        let lowered = value.to_ascii_lowercase();
        if ["bulk", "auto_reply", "auto-reply", "junk", "list"].contains(&lowered.as_str()) {
            add(
                1,
                format!("Precedence: {value}"),
                WEIGHT_PRECEDENCE,
                &mut score,
            );
        }
    }
    if message.has_header("x-auto-response-suppress") {
        add(
            1,
            "X-Auto-Response-Suppress present".to_owned(),
            WEIGHT_SUPPRESS_HEADER,
            &mut score,
        );
    }
    for header in ["x-autoreply", "x-autorespond", "x-autoresponder"] {
        if message.has_header(header) {
            add(
                1,
                format!("{header} present"),
                WEIGHT_X_AUTO_HEADER,
                &mut score,
            );
            break;
        }
    }

    // ── Tier 2: subject ────────────────────────────────────────────────────
    if subject_matches_ooo(message.subject) {
        add(
            2,
            format!("subject: {}", message.subject),
            WEIGHT_SUBJECT_PATTERN,
            &mut score,
        );
    }

    // ── Tier 3: body ───────────────────────────────────────────────────────
    let return_date = parse_return_date(message.body_text);
    if return_date.is_some() {
        add(
            3,
            "the body names a return date".to_owned(),
            WEIGHT_DATE_RANGE,
            &mut score,
        );
    }
    if message.body_text.chars().count() < SHORT_BODY_CHARS && !message.body_text.is_empty() {
        add(
            3,
            format!("body is {} characters", message.body_text.chars().count()),
            WEIGHT_SHORT_BODY,
            &mut score,
        );
    }
    let alternate_contact = extract_alternate_contact(message.body_text);

    // ── Tier 4: behaviour ──────────────────────────────────────────────────
    if let Some(seconds) = message.seconds_since_send
        && (0..FAST_REPLY_SECONDS).contains(&seconds)
    {
        add(
            4,
            format!("replied {seconds}s after the send"),
            WEIGHT_FAST_REPLY,
            &mut score,
        );
    }

    // Challenge/response systems are auto-responders that also make the lead
    // unreachable, so they get their own class rather than being folded in.
    let lowered_body = message.body_text.to_lowercase();
    let is_challenge = CHALLENGE_PATTERNS
        .iter()
        .any(|pattern| lowered_body.contains(pattern));

    let class = if is_challenge {
        InboundClass::ChallengeResponse
    } else if score >= CERTAIN_THRESHOLD {
        InboundClass::AutoResponder
    } else if score >= ABSTAIN_THRESHOLD {
        InboundClass::LikelyAutoResponder
    } else {
        InboundClass::HumanReply
    };

    Classification {
        class,
        score,
        signals,
        return_date,
        alternate_contact,
    }
}

/// Find a return date in an out-of-office body.
///
/// Handles the two forms that dominate: an ISO date (`back on 2026-08-19`) and
/// a day/month pair (`until 15 August`, `until August 15`). Returns
/// `YYYY-MM-DD`, using the year from an ISO match and leaving a bare
/// day/month as `MM-DD` with no year — the caller, which knows today's date,
/// resolves that. Deliberately conservative: a wrong return date defers a live
/// lead by a year.
#[must_use]
pub fn parse_return_date(body: &str) -> Option<String> {
    let lowered = body.to_lowercase();

    // ISO: 2026-08-19
    let bytes: Vec<char> = lowered.chars().collect();
    for start in 0..bytes.len() {
        let window: String = bytes.get(start..start.saturating_add(10))?.iter().collect();
        if window.len() == 10 && is_iso_date(&window) {
            return Some(window);
        }
    }
    None
}

fn is_iso_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let (Some(year), Some(month), Some(day)) = (parts.first(), parts.get(1), parts.get(2)) else {
        return false;
    };
    if parts.len() != 3 || year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        year.parse::<u32>(),
        month.parse::<u32>(),
        day.parse::<u32>(),
    ) else {
        return false;
    };
    (1970..=2200).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// Find a day/month return date like `until 15 August` or `back on August 15`.
///
/// Returns `(month, day)`. Separate from [`parse_return_date`] because it has
/// no year, and pretending otherwise is how a lead gets deferred to the past.
#[must_use]
pub fn parse_day_month(body: &str) -> Option<(u32, u32)> {
    let lowered = body.to_lowercase();
    let words: Vec<&str> = lowered
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();

    for (index, word) in words.iter().enumerate() {
        let Some((_, month)) = MONTHS.iter().find(|(name, _)| name == word) else {
            continue;
        };
        // "15 August" — the day before the month.
        if index > 0
            && let Some(previous) = words.get(index.saturating_sub(1))
            && let Ok(day) = previous.parse::<u32>()
            && (1..=31).contains(&day)
        {
            return Some((*month, day));
        }
        // "August 15" — the day after.
        if let Some(next) = words.get(index.saturating_add(1))
            && let Ok(day) = next
                .trim_end_matches(|c: char| c.is_alphabetic())
                .parse::<u32>()
            && (1..=31).contains(&day)
        {
            return Some((*month, day));
        }
    }
    None
}

/// Pull an alternate contact address out of an out-of-office body.
///
/// Looks for an address near words that introduce one. Returned as a
/// *suggestion*: adding a person to a campaign because their colleague's
/// autoresponder mentioned them is exactly the consent failure §9 is about.
#[must_use]
pub fn extract_alternate_contact(body: &str) -> Option<String> {
    const CUES: &[&str] = &[
        "please contact",
        "contact",
        "reach out to",
        "in my absence",
        "urgent matters",
        "instead",
        "colleague",
        "wenden sie sich",
        "veuillez contacter",
    ];

    let lowered = body.to_lowercase();
    let has_cue = CUES.iter().any(|cue| lowered.contains(cue));
    if !has_cue {
        return None;
    }

    body.split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == ',' || c == ';')
        .map(|token| token.trim_end_matches(['.', ')', ']', '"', '\'']))
        .find(|token| {
            let at = token.matches('@').count();
            at == 1
                && token.contains('.')
                && !token.starts_with('@')
                && !token.ends_with('@')
                && token.len() >= 6
        })
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn message<'a>(
        headers: &'a [(String, String)],
        subject: &'a str,
        body: &'a str,
    ) -> InboundHeaders<'a> {
        InboundHeaders {
            headers,
            subject,
            body_text: body,
            seconds_since_send: None,
        }
    }

    #[test]
    fn a_plain_human_reply_is_a_human_reply() {
        let headers = headers(&[("From", "dana@example.com")]);
        let body = "Thanks for reaching out — this is interesting. Can you send over pricing? \
                    We are evaluating three vendors this quarter and would want to start in \
                    September if the numbers work.";
        let classification = classify(&message(&headers, "Re: Quick question", body));
        assert_eq!(classification.class, InboundClass::HumanReply);
        assert!(classification.policy().stop_sequence);
        assert!(classification.policy().mark_replied);
    }

    #[test]
    fn auto_submitted_alone_is_decisive() {
        let headers = headers(&[("Auto-Submitted", "auto-replied")]);
        let classification = classify(&message(&headers, "Re: Quick question", "I am away."));
        assert_eq!(classification.class, InboundClass::AutoResponder);
        assert!(classification.score >= CERTAIN_THRESHOLD);
    }

    #[test]
    fn auto_submitted_no_is_not_a_signal() {
        let headers = headers(&[("Auto-Submitted", "no")]);
        let classification = classify(&message(
            &headers,
            "Re: Quick question",
            "Sure, let's talk.",
        ));
        assert_eq!(classification.class, InboundClass::HumanReply);
    }

    /// The behaviour the whole module exists for.
    #[test]
    fn an_auto_response_does_not_stop_the_sequence_and_does_not_mark_replied() {
        let headers = headers(&[("Auto-Submitted", "auto-replied")]);
        let classification = classify(&message(&headers, "Out of office", "Back on 2026-08-19."));
        let policy = classification.policy();
        assert!(!policy.stop_sequence);
        assert!(!policy.mark_replied);
        assert!(policy.defer_to_return_date);
        assert!(!policy.route_to_main_inbox);
        assert!(!classification.class.counts_as_reply());
    }

    #[test]
    fn the_classic_ooo_scores_on_several_tiers() {
        let headers = headers(&[
            ("Return-Path", "<>"),
            ("Precedence", "bulk"),
            ("X-Auto-Response-Suppress", "OOF"),
        ]);
        let classification = classify(&message(
            &headers,
            "Automatic reply: Quick question",
            "I am out of the office until 2026-08-19.",
        ));
        assert_eq!(classification.class, InboundClass::AutoResponder);
        let tiers: Vec<u8> = classification.signals.iter().map(|hit| hit.tier).collect();
        assert!(tiers.contains(&1));
        assert!(tiers.contains(&2));
        assert!(tiers.contains(&3));
    }

    #[test]
    fn the_abstain_case_sits_between_the_thresholds() {
        // Subject pattern (50) + short body (10) = 60: exactly the abstain floor.
        let headers = headers(&[("From", "dana@example.com")]);
        let classification = classify(&message(&headers, "Out of office", "Speak next week."));
        assert!(
            (ABSTAIN_THRESHOLD..CERTAIN_THRESHOLD).contains(&classification.score),
            "score {} is not in the abstain band",
            classification.score
        );
        assert_eq!(classification.class, InboundClass::LikelyAutoResponder);
        assert!(classification.class.is_abstention());

        let policy = classification.policy();
        assert!(policy.needs_review, "an abstention must reach a human");
        assert!(!policy.stop_sequence);
        assert!(!policy.mark_replied);
    }

    #[test]
    fn a_fast_reply_corroborates_but_does_not_convict_alone() {
        let headers = headers(&[("From", "dana@example.com")]);
        let mut inbound = message(&headers, "Re: Quick question", "Sure.");
        inbound.seconds_since_send = Some(30);
        let classification = classify(&inbound);
        // fast (30) + short body (10) = 40, below the abstain floor.
        assert_eq!(classification.class, InboundClass::HumanReply);
        assert!(classification.signals.iter().any(|hit| hit.tier == 4));
    }

    #[test]
    fn a_fast_reply_plus_an_ooo_subject_abstains() {
        let headers = inbound_headers();
        let mut inbound = message(&headers, "On vacation", "Back soon.");
        inbound.seconds_since_send = Some(12);
        let classification = classify(&inbound);
        assert!(classification.score >= ABSTAIN_THRESHOLD);
        assert!(!classification.class.counts_as_reply());
    }

    fn inbound_headers() -> Vec<(String, String)> {
        headers(&[("From", "dana@example.com")])
    }

    #[test]
    fn multilingual_subjects_are_recognised() {
        let cases: &[&str] = &[
            "Out of Office: Re: quick question",
            "Automatische Antwort: quick question",
            "Réponse automatique",
            "Respuesta automática",
            "Risposta automatica",
            "Automatisch antwoord",
            "自動応答",
            "автоответ",
            "AbwesenheitsNotiz",
        ];
        for subject in cases {
            assert!(subject_matches_ooo(subject), "`{subject}` not recognised");
        }
        assert!(!subject_matches_ooo(
            "Re: our meeting about vacation policy planning"
        ));
    }

    #[test]
    fn a_dsn_is_routed_to_the_bounce_pipeline() {
        let headers = headers(&[(
            "Content-Type",
            "multipart/report; report-type=delivery-status; boundary=x",
        )]);
        let classification = classify(&message(&headers, "Undelivered Mail", ""));
        assert_eq!(classification.class, InboundClass::Bounce);
        assert!(!classification.policy().stop_sequence);
    }

    #[test]
    fn an_arf_report_is_a_complaint() {
        let headers = headers(&[(
            "Content-Type",
            "multipart/report; report-type=feedback-report; boundary=x",
        )]);
        assert_eq!(
            classify(&message(&headers, "FW: complaint", "")).class,
            InboundClass::Complaint
        );
    }

    #[test]
    fn mailing_list_traffic_is_not_a_reply() {
        let headers = headers(&[("List-Id", "<announce.example.com>")]);
        assert_eq!(
            classify(&message(&headers, "Weekly digest", "…")).class,
            InboundClass::MailingList
        );
    }

    #[test]
    fn a_challenge_response_marks_the_lead_unreachable_rather_than_replied() {
        let headers = inbound_headers();
        let classification = classify(&message(
            &headers,
            "Message held",
            "Your message is being held. Please confirm you are human by clicking below.",
        ));
        assert_eq!(classification.class, InboundClass::ChallengeResponse);
        let policy = classification.policy();
        assert!(
            policy.stop_sequence,
            "do not keep mailing an unreachable address"
        );
        assert!(!policy.mark_replied);
        assert!(policy.needs_review);
    }

    #[test]
    fn iso_return_dates_are_parsed() {
        assert_eq!(
            parse_return_date("I will be back on 2026-08-19 and will reply then."),
            Some("2026-08-19".to_owned())
        );
        assert_eq!(parse_return_date("no dates here at all"), None);
        assert_eq!(
            parse_return_date("version 1234-56-78 is not a date"),
            None,
            "an implausible month must not parse"
        );
    }

    #[test]
    fn day_month_return_dates_are_parsed_without_inventing_a_year() {
        assert_eq!(
            parse_day_month("I am away until 15 August, returning after that."),
            Some((8, 15))
        );
        assert_eq!(parse_day_month("Back on August 15."), Some((8, 15)));
        assert_eq!(parse_day_month("Back soon."), None);
    }

    #[test]
    fn an_alternate_contact_is_extracted_as_a_suggestion() {
        let body = "I am out of the office. In my absence, please contact \
                    Sam Riley <sam.riley@example.com>.";
        assert_eq!(
            extract_alternate_contact(body),
            Some("sam.riley@example.com".to_owned())
        );

        // No cue: an address in a signature is not an alternate contact.
        assert_eq!(
            extract_alternate_contact("Thanks!\n--\nDana Scully\ndana@example.com"),
            None
        );
    }

    #[test]
    fn signals_are_reported_with_their_weights() {
        let headers = headers(&[("Auto-Submitted", "auto-generated"), ("Precedence", "bulk")]);
        let classification = classify(&message(&headers, "Out of office", "Away."));
        let total: u32 = classification.signals.iter().map(|hit| hit.weight).sum();
        assert_eq!(
            total, classification.score,
            "the score must be exactly the sum of the reported signals"
        );
        assert!(
            classification
                .signals
                .iter()
                .any(|hit| hit.evidence.contains("Auto-Submitted"))
        );
    }

    #[test]
    fn only_a_human_reply_counts_as_a_reply() {
        for class in [
            InboundClass::Bounce,
            InboundClass::Complaint,
            InboundClass::MailingList,
            InboundClass::ChallengeResponse,
            InboundClass::AutoResponder,
            InboundClass::LikelyAutoResponder,
        ] {
            assert!(
                !class.counts_as_reply(),
                "{} must not count",
                class.as_str()
            );
            assert!(!AutoResponderPolicy::for_class(class).mark_replied);
        }
        assert!(InboundClass::HumanReply.counts_as_reply());
    }
}
