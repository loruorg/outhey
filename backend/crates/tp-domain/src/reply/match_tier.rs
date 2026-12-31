//! Attaching an inbound message to the send it answers.
//!
//! The tiers, strongest first (`research-deliverability.md` §7.2):
//!
//! | Tier | Evidence | Confidence |
//! |---|---|---|
//! | 1 | `In-Reply-To` / `References` naming a `Message-ID` we generated | High |
//! | 2 | The provider's own thread id (Gmail `threadId`, Graph `conversationId`) | High |
//! | 3 | Our opaque token echoed back in the quoted body | Medium |
//! | 4 | Same mailbox + counterpart address + normalised subject, one candidate | Medium |
//! | 5 | …more than one candidate: the newest, flagged as ambiguous | Low |
//! | 6 | A lead in this workspace with that address, and nothing else | Low |
//!
//! # Why we generate the `Message-ID`
//!
//! Tier 1 only works if we know the id we sent. Letting a provider assign one
//! means the strongest tier is unavailable for every message, and reply
//! matching degrades to subject heuristics — which is why the sender generates
//! `<{ulid}.{workspace}@{domain}>` itself and records what the provider
//! actually used, since SMTP submission through Gmail can still rewrite it.
//!
//! # Never match on subject alone across mailboxes
//!
//! "Quick question" collides constantly. Tier 4's key is always
//! `(mailbox, counterpart address, normalised subject)`, never the subject by
//! itself, and the ambiguous case is reported rather than guessed at silently.

use crate::ids::{LeadId, MailboxId, ScheduledSendId};

/// How far back a subject-based match will look. `[PRODUCT]`
///
/// Ninety days. Long enough for a genuine reply to a quarterly follow-up, short
/// enough that a recycled subject line from last year does not attach to a live
/// campaign.
pub const SUBJECT_MATCH_WINDOW_DAYS: i64 = 90;

/// How the match was made. Stored on the message so the UI can say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MatchMethod {
    /// `In-Reply-To` named a message we sent.
    InReplyTo,
    /// A `References` entry named a message we sent.
    References,
    /// The provider's thread id matched one we recorded.
    ProviderThread,
    /// Our tracking token was echoed in the quoted body.
    Token,
    /// One send matched on (mailbox, address, subject).
    Subject,
    /// Several sends matched; the newest was taken.
    SubjectAmbiguous,
    /// Only the lead could be identified, not the send.
    Address,
}

impl MatchMethod {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InReplyTo => "in_reply_to",
            Self::References => "references",
            Self::ProviderThread => "provider_thread",
            Self::Token => "token",
            Self::Subject => "subject",
            Self::SubjectAmbiguous => "subject_ambiguous",
            Self::Address => "address",
        }
    }

    /// The confidence this method carries.
    #[must_use]
    pub const fn confidence(self) -> Confidence {
        match self {
            Self::InReplyTo | Self::References | Self::ProviderThread => Confidence::High,
            Self::Token | Self::Subject => Confidence::Medium,
            Self::SubjectAmbiguous | Self::Address => Confidence::Low,
        }
    }
}

/// How much to trust a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Header evidence. Safe to stop a sequence on.
    High,
    /// Circumstantial but specific.
    Medium,
    /// A guess, shown as one.
    Low,
}

impl Confidence {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// What the matcher found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyMatch {
    /// The send this answers, when one could be identified.
    pub send: Option<ScheduledSendId>,
    /// The lead, when one could be identified.
    pub lead: Option<LeadId>,
    /// How it was matched.
    pub method: MatchMethod,
    /// How much to trust it.
    pub confidence: Confidence,
    /// The evidence, for the "why is this here" panel — the message id that
    /// matched, or the subject key that was used.
    pub evidence: String,
}

/// A candidate send the heuristic tiers consider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendCandidate {
    /// The send.
    pub send: ScheduledSendId,
    /// Its lead.
    pub lead: LeadId,
    /// When it was sent, as a Unix timestamp in seconds. A plain integer rather
    /// than a `DateTime` because the matcher only ever orders and subtracts.
    pub sent_at_unix: i64,
}

/// The inbound message, reduced to what matching needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundMessage {
    /// The mailbox that received it.
    pub mailbox: MailboxId,
    /// `In-Reply-To`, verbatim.
    pub in_reply_to: Option<String>,
    /// `References`, verbatim.
    pub references: Option<String>,
    /// The provider's thread id, when the connection type has one.
    pub provider_thread_id: Option<String>,
    /// The `From:` address.
    pub from_address: String,
    /// The `Subject:`.
    pub subject: String,
    /// The plain-text body, for token extraction.
    pub body_text: Option<String>,
    /// When it arrived, Unix seconds.
    pub received_at_unix: i64,
}

/// The lookups the matcher needs. Implemented by the repository layer; the
/// matcher itself stays pure and exhaustively testable.
pub trait SendLookup {
    /// Find the send that carried this `Message-ID`.
    fn by_message_id(&self, message_id: &str) -> Option<SendCandidate>;

    /// Find the send whose provider thread id matches, in this mailbox.
    fn by_provider_thread(&self, mailbox: MailboxId, thread_id: &str) -> Option<SendCandidate>;

    /// Find the send that issued this tracking token.
    fn by_token(&self, token: &str) -> Option<SendCandidate>;

    /// Sends to `address` from `mailbox` whose normalised subject matches,
    /// within [`SUBJECT_MATCH_WINDOW_DAYS`].
    fn recent_by_subject_key(
        &self,
        mailbox: MailboxId,
        address: &str,
        normalized_subject: &str,
    ) -> Vec<SendCandidate>;

    /// Any lead in this workspace with this address.
    fn lead_by_address(&self, address: &str) -> Option<LeadId>;
}

/// Extract every `<...>` message id from a header value.
///
/// Handles the folded, comma-free, whitespace-separated form `References`
/// actually arrives in, and tolerates a bare id with no angle brackets, which
/// some clients emit.
#[must_use]
pub fn parse_message_ids(header: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = header;
    while let Some(open) = rest.find('<') {
        let Some(after) = rest.get(open.saturating_add(1)..) else {
            break;
        };
        match after.find('>') {
            Some(close) => {
                if let Some(id) = after.get(..close) {
                    let id = id.trim();
                    if !id.is_empty() {
                        ids.push(id.to_owned());
                    }
                }
                rest = after.get(close.saturating_add(1)..).unwrap_or_default();
            }
            None => break,
        }
    }
    if ids.is_empty() {
        let bare = header.trim();
        if !bare.is_empty() && !bare.contains(char::is_whitespace) && bare.contains('@') {
            ids.push(bare.to_owned());
        }
    }
    ids
}

/// Reply and forward prefixes, in the languages that actually turn up in a
/// European/Asian B2B inbox. `[CONVENTION]`
const REPLY_PREFIXES: &[&str] = &[
    "re", "aw", "antwort", "antw", "sv", "vs", "vá", "rif", "r", "ynt", "odp", "res", "fwd", "fw",
    "wg", "tr", "rv", "enc", "回复", "回覆", "转发", "轉發", "返信", "转发",
];

/// Normalise a subject for heuristic matching.
///
/// Strips any run of reply/forward prefixes — including the numbered
/// `Re[2]:` form — collapses whitespace, lowercases, and removes a trailing
/// helpdesk ticket tag like `[#12345]`, which is the single most common reason
/// an otherwise identical subject fails to match.
#[must_use]
pub fn normalize_subject(subject: &str) -> String {
    let mut working = subject.trim().to_owned();

    // Strip prefixes repeatedly: `Re: Fwd: Re[2]: hello`.
    loop {
        let lowered = working.to_lowercase();
        let Some(colon) = lowered.find(':') else {
            break;
        };
        let Some(head) = lowered.get(..colon) else {
            break;
        };
        let head = head.trim();
        // `Re[2]` / `Re(2)`
        let base = head
            .split_once(['[', '('])
            .map_or(head, |(base, _)| base)
            .trim();
        if !REPLY_PREFIXES.contains(&base) {
            break;
        }
        working = working
            .get(colon.saturating_add(1)..)
            .unwrap_or_default()
            .trim()
            .to_owned();
    }

    // Strip a trailing ticket tag.
    let trimmed = working.trim_end();
    if let Some(open) = trimmed.rfind('[')
        && trimmed.ends_with(']')
        && let Some(tag) = trimmed.get(open..)
        && tag.contains('#')
    {
        working = trimmed.get(..open).unwrap_or_default().trim().to_owned();
    }

    working
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Normalise an address for comparison: lowercased, angle brackets and display
/// name removed.
#[must_use]
pub fn normalize_address(address: &str) -> String {
    let inner = match (address.rfind('<'), address.rfind('>')) {
        (Some(open), Some(close)) if close > open => address
            .get(open.saturating_add(1)..close)
            .unwrap_or(address),
        _ => address,
    };
    inner.trim().to_ascii_lowercase()
}

/// Pull our tracking token out of a quoted reply body.
///
/// The token appears in tracked links as `/o/<token>` or `/u/<token>`, and a
/// reply usually quotes the original, so the link survives. Returns the first
/// token found.
#[must_use]
pub fn extract_tracking_token(body: &str) -> Option<String> {
    for marker in ["/o/", "/u/", "/c/"] {
        let mut rest = body;
        while let Some(index) = rest.find(marker) {
            let after = rest.get(index.saturating_add(marker.len())..).unwrap_or("");
            // The token is base64url with one `.` separating payload from HMAC,
            // so `.` is part of the alphabet — which means the open pixel's
            // `.gif` suffix comes along too and has to be removed.
            let mut token: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            for extension in [".gif", ".png", ".jpg", ".jpeg", ".webp"] {
                if let Some(stripped) = token.strip_suffix(extension) {
                    token = stripped.to_owned();
                    break;
                }
            }
            let token = token.trim_end_matches('.').to_owned();
            // Tokens are HMAC-bearing and long; a two-character run is a false
            // positive from ordinary prose.
            if token.len() >= 16 {
                return Some(token);
            }
            rest = after;
        }
    }
    None
}

/// Match an inbound message to a send, walking the tiers in order.
///
/// `None` means unmatched — which is a real outcome, not a failure: the message
/// still appears in the unified inbox, marked as such. Guessing here is worse
/// than admitting ignorance, because a wrong match stops the wrong lead's
/// sequence.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one block per tier, in priority order; the order is the algorithm and splitting it across helpers makes the precedence invisible"
)]
pub fn match_reply(inbound: &InboundMessage, lookup: &impl SendLookup) -> Option<ReplyMatch> {
    // Tier 1: threading headers. `In-Reply-To` first, then `References` from
    // the nearest ancestor backwards — the nearest ancestor is the message this
    // is actually answering.
    let in_reply_to: Vec<String> = inbound
        .in_reply_to
        .as_deref()
        .map(parse_message_ids)
        .unwrap_or_default();
    for id in &in_reply_to {
        if let Some(candidate) = lookup.by_message_id(id) {
            return Some(ReplyMatch {
                send: Some(candidate.send),
                lead: Some(candidate.lead),
                method: MatchMethod::InReplyTo,
                confidence: MatchMethod::InReplyTo.confidence(),
                evidence: format!("In-Reply-To: <{id}>"),
            });
        }
    }
    let references: Vec<String> = inbound
        .references
        .as_deref()
        .map(parse_message_ids)
        .unwrap_or_default();
    for id in references.iter().rev() {
        if let Some(candidate) = lookup.by_message_id(id) {
            return Some(ReplyMatch {
                send: Some(candidate.send),
                lead: Some(candidate.lead),
                method: MatchMethod::References,
                confidence: MatchMethod::References.confidence(),
                evidence: format!("References: <{id}>"),
            });
        }
    }

    // Tier 2: the provider's own thread id.
    if let Some(thread_id) = inbound.provider_thread_id.as_deref()
        && let Some(candidate) = lookup.by_provider_thread(inbound.mailbox, thread_id)
    {
        return Some(ReplyMatch {
            send: Some(candidate.send),
            lead: Some(candidate.lead),
            method: MatchMethod::ProviderThread,
            confidence: MatchMethod::ProviderThread.confidence(),
            evidence: format!("provider thread {thread_id}"),
        });
    }

    // Tier 3: our token, echoed back in the quote.
    if let Some(body) = inbound.body_text.as_deref()
        && let Some(token) = extract_tracking_token(body)
        && let Some(candidate) = lookup.by_token(&token)
    {
        return Some(ReplyMatch {
            send: Some(candidate.send),
            lead: Some(candidate.lead),
            method: MatchMethod::Token,
            confidence: MatchMethod::Token.confidence(),
            evidence: format!("tracking token {token}"),
        });
    }

    // Tier 4/5: (mailbox, counterpart, normalised subject).
    let address = normalize_address(&inbound.from_address);
    let subject = normalize_subject(&inbound.subject);
    if !subject.is_empty() {
        let mut candidates = lookup.recent_by_subject_key(inbound.mailbox, &address, &subject);
        candidates.retain(|candidate| {
            let age = inbound
                .received_at_unix
                .saturating_sub(candidate.sent_at_unix);
            age >= 0 && age <= SUBJECT_MATCH_WINDOW_DAYS.saturating_mul(86_400)
        });
        candidates.sort_by_key(|candidate| core::cmp::Reverse(candidate.sent_at_unix));

        match candidates.len() {
            0 => {}
            1 => {
                if let Some(candidate) = candidates.first() {
                    return Some(ReplyMatch {
                        send: Some(candidate.send),
                        lead: Some(candidate.lead),
                        method: MatchMethod::Subject,
                        confidence: MatchMethod::Subject.confidence(),
                        evidence: format!("subject `{subject}` from {address}"),
                    });
                }
            }
            count => {
                if let Some(newest) = candidates.first() {
                    return Some(ReplyMatch {
                        send: Some(newest.send),
                        lead: Some(newest.lead),
                        method: MatchMethod::SubjectAmbiguous,
                        confidence: MatchMethod::SubjectAmbiguous.confidence(),
                        evidence: format!(
                            "subject `{subject}` from {address} matched {count} sends; \
                             the newest was taken"
                        ),
                    });
                }
            }
        }
    }

    // Tier 6: we know who it is, not what it answers.
    if let Some(lead) = lookup.lead_by_address(&address) {
        return Some(ReplyMatch {
            send: None,
            lead: Some(lead),
            method: MatchMethod::Address,
            confidence: MatchMethod::Address.confidence(),
            evidence: format!("lead address {address}"),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct Index {
        by_message_id: Vec<(String, SendCandidate)>,
        by_thread: Vec<(String, SendCandidate)>,
        by_token: Vec<(String, SendCandidate)>,
        by_subject: Vec<((String, String), SendCandidate)>,
        leads: Vec<(String, LeadId)>,
    }

    impl SendLookup for Index {
        fn by_message_id(&self, message_id: &str) -> Option<SendCandidate> {
            self.by_message_id
                .iter()
                .find(|(id, _)| id == message_id)
                .map(|(_, candidate)| candidate.clone())
        }

        fn by_provider_thread(
            &self,
            _mailbox: MailboxId,
            thread_id: &str,
        ) -> Option<SendCandidate> {
            self.by_thread
                .iter()
                .find(|(id, _)| id == thread_id)
                .map(|(_, candidate)| candidate.clone())
        }

        fn by_token(&self, token: &str) -> Option<SendCandidate> {
            self.by_token
                .iter()
                .find(|(id, _)| id == token)
                .map(|(_, candidate)| candidate.clone())
        }

        fn recent_by_subject_key(
            &self,
            _mailbox: MailboxId,
            address: &str,
            normalized_subject: &str,
        ) -> Vec<SendCandidate> {
            self.by_subject
                .iter()
                .filter(|((addr, subject), _)| addr == address && subject == normalized_subject)
                .map(|(_, candidate)| candidate.clone())
                .collect()
        }

        fn lead_by_address(&self, address: &str) -> Option<LeadId> {
            self.leads
                .iter()
                .find(|(addr, _)| addr == address)
                .map(|(_, lead)| *lead)
        }
    }

    fn candidate() -> SendCandidate {
        SendCandidate {
            send: ScheduledSendId::new(),
            lead: LeadId::new(),
            sent_at_unix: 1_754_400_000,
        }
    }

    fn inbound() -> InboundMessage {
        InboundMessage {
            mailbox: MailboxId::new(),
            in_reply_to: None,
            references: None,
            provider_thread_id: None,
            from_address: "Dana Scully <dana@example.com>".to_owned(),
            subject: "Re: quick question".to_owned(),
            body_text: None,
            received_at_unix: 1_754_486_400,
        }
    }

    #[test]
    fn message_id_parsing_table() {
        assert_eq!(
            parse_message_ids("<a@example.com>"),
            vec!["a@example.com".to_owned()]
        );
        assert_eq!(
            parse_message_ids("<a@example.com> <b@example.com>\r\n <c@example.com>"),
            vec![
                "a@example.com".to_owned(),
                "b@example.com".to_owned(),
                "c@example.com".to_owned()
            ]
        );
        assert_eq!(
            parse_message_ids("bare@example.com"),
            vec!["bare@example.com".to_owned()]
        );
        assert!(parse_message_ids("").is_empty());
        assert!(parse_message_ids("<unterminated").is_empty());
    }

    #[test]
    fn subject_normalisation_table() {
        let cases: &[(&str, &str)] = &[
            ("Quick question", "quick question"),
            ("Re: Quick question", "quick question"),
            ("RE: RE: Quick   question", "quick question"),
            ("Re[2]: Quick question", "quick question"),
            ("Fwd: Re: Quick question", "quick question"),
            ("AW: Quick question", "quick question"),
            ("Antwort: Quick question", "quick question"),
            ("SV: Quick question", "quick question"),
            ("Rif: Quick question", "quick question"),
            ("Odp: Quick question", "quick question"),
            ("回复: Quick question", "quick question"),
            ("Quick question [#12345]", "quick question"),
            ("Re: Quick question [#12345]", "quick question"),
            // Not a prefix, must survive.
            ("Report: Q3 numbers", "report: q3 numbers"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_subject(input), *expected, "input `{input}`");
        }
    }

    #[test]
    fn address_normalisation() {
        assert_eq!(
            normalize_address("Dana Scully <Dana@Example.COM>"),
            "dana@example.com"
        );
        assert_eq!(normalize_address("  dana@example.com "), "dana@example.com");
    }

    #[test]
    fn in_reply_to_wins_and_is_high_confidence() {
        let target = candidate();
        let index = Index {
            by_message_id: vec![("sent-1@example.com".to_owned(), target.clone())],
            ..Index::default()
        };
        let mut message = inbound();
        message.in_reply_to = Some("<sent-1@example.com>".to_owned());

        let matched = match_reply(&message, &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::InReplyTo);
        assert_eq!(matched.confidence, Confidence::High);
        assert_eq!(matched.send, Some(target.send));
    }

    #[test]
    fn references_are_walked_nearest_ancestor_first() {
        let older = candidate();
        let newer = SendCandidate {
            sent_at_unix: 1_754_400_500,
            ..candidate()
        };
        let index = Index {
            by_message_id: vec![
                ("root@example.com".to_owned(), older),
                ("step2@example.com".to_owned(), newer.clone()),
            ],
            ..Index::default()
        };
        let mut message = inbound();
        message.references = Some("<root@example.com> <step2@example.com>".to_owned());

        let matched = match_reply(&message, &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::References);
        assert_eq!(
            matched.send,
            Some(newer.send),
            "the nearest ancestor is the message being answered"
        );
    }

    #[test]
    fn the_provider_thread_id_is_tier_two() {
        let target = candidate();
        let index = Index {
            by_thread: vec![("thread-abc".to_owned(), target.clone())],
            ..Index::default()
        };
        let mut message = inbound();
        message.provider_thread_id = Some("thread-abc".to_owned());

        let matched = match_reply(&message, &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::ProviderThread);
        assert_eq!(matched.send, Some(target.send));
    }

    #[test]
    fn a_quoted_tracking_token_is_tier_three() {
        let target = candidate();
        let token = "AbCdEf0123456789xyz";
        let index = Index {
            by_token: vec![(token.to_owned(), target.clone())],
            ..Index::default()
        };
        let mut message = inbound();
        message.body_text = Some(format!(
            "Sure, let's talk.\n\n> On Tuesday you wrote:\n> https://track.example.com/o/{token}.gif\n"
        ));

        let matched = match_reply(&message, &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::Token);
        assert_eq!(matched.confidence, Confidence::Medium);
    }

    #[test]
    fn short_slash_runs_are_not_mistaken_for_tokens() {
        assert_eq!(extract_tracking_token("see /o/abc for details"), None);
        assert_eq!(
            extract_tracking_token("https://track.example.com/u/0123456789abcdef01"),
            Some("0123456789abcdef01".to_owned())
        );
    }

    #[test]
    fn one_subject_candidate_is_medium_and_several_are_low() {
        let single = candidate();
        let index = Index {
            by_subject: vec![(
                ("dana@example.com".to_owned(), "quick question".to_owned()),
                single.clone(),
            )],
            ..Index::default()
        };
        let matched = match_reply(&inbound(), &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::Subject);
        assert_eq!(matched.confidence, Confidence::Medium);

        let newest = SendCandidate {
            sent_at_unix: 1_754_480_000,
            ..candidate()
        };
        let index = Index {
            by_subject: vec![
                (
                    ("dana@example.com".to_owned(), "quick question".to_owned()),
                    single,
                ),
                (
                    ("dana@example.com".to_owned(), "quick question".to_owned()),
                    newest.clone(),
                ),
            ],
            ..Index::default()
        };
        let matched = match_reply(&inbound(), &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::SubjectAmbiguous);
        assert_eq!(matched.confidence, Confidence::Low);
        assert_eq!(matched.send, Some(newest.send), "the newest is taken");
        assert!(matched.evidence.contains('2'));
    }

    #[test]
    fn a_subject_match_older_than_the_window_is_ignored() {
        let ancient = SendCandidate {
            sent_at_unix: 1_754_486_400 - (SUBJECT_MATCH_WINDOW_DAYS + 1) * 86_400,
            ..candidate()
        };
        let index = Index {
            by_subject: vec![(
                ("dana@example.com".to_owned(), "quick question".to_owned()),
                ancient,
            )],
            ..Index::default()
        };
        assert!(match_reply(&inbound(), &index).is_none());
    }

    #[test]
    fn the_last_tier_identifies_the_lead_but_not_the_send() {
        let lead = LeadId::new();
        let index = Index {
            leads: vec![("dana@example.com".to_owned(), lead)],
            ..Index::default()
        };
        let matched = match_reply(&inbound(), &index).expect("a match");
        assert_eq!(matched.method, MatchMethod::Address);
        assert_eq!(matched.send, None);
        assert_eq!(matched.lead, Some(lead));
    }

    #[test]
    fn an_unmatched_message_is_none_rather_than_a_guess() {
        assert!(match_reply(&inbound(), &Index::default()).is_none());
    }

    #[test]
    fn a_header_match_beats_a_subject_match() {
        let by_header = candidate();
        let by_subject = candidate();
        let index = Index {
            by_message_id: vec![("sent-1@example.com".to_owned(), by_header.clone())],
            by_subject: vec![(
                ("dana@example.com".to_owned(), "quick question".to_owned()),
                by_subject,
            )],
            ..Index::default()
        };
        let mut message = inbound();
        message.in_reply_to = Some("<sent-1@example.com>".to_owned());
        let matched = match_reply(&message, &index).expect("a match");
        assert_eq!(matched.send, Some(by_header.send));
    }
}
