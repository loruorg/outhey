//! The bounce decision tree: enhanced code, then provider text, then basic code.
//!
//! This is research-deliverability.md §6.3 implemented literally, including the
//! ordering, because the ordering is the whole point:
//!
//! > *"Order matters: a `550` whose text says "rate limited" is **not** a hard
//! > bounce, and suppressing the lead would be wrong. Test this ordering
//! > explicitly."*
//!
//! Misclassifying a soft bounce as hard destroys a lead list — permanently,
//! because suppression is permanent by default (§6.8). Misclassifying a
//! *sender-side* block as a hard bounce is worse still: it suppresses innocent
//! leads one at a time while hiding the real problem, which is that this
//! mailbox's reputation has collapsed.

use core::fmt;

use super::status::{EnhancedStatus, ReplyCode};

/// Where in the SMTP conversation the failure appeared.
///
/// research-deliverability.md §6.1. It matters because a rejection at
/// `RCPT TO` is about the recipient, while the same code at `MAIL FROM` or at
/// end-of-`DATA` is usually about us.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Stage {
    /// TCP connect, banner, or `EHLO`.
    Connect,
    /// `STARTTLS` or the TLS handshake.
    Tls,
    /// `AUTH`.
    Auth,
    /// `MAIL FROM`.
    MailFrom,
    /// `RCPT TO` — a rejection here is about the recipient.
    RcptTo,
    /// `DATA` or the final dot.
    Data,
    /// Not from a live conversation: a DSN that arrived later.
    Dsn,
    /// A provider HTTP API rather than SMTP.
    ProviderApi,
}

/// What the sender should do, and who the problem belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Classification {
    /// The recipient does not exist and never will. Suppress the address.
    Hard,
    /// A `5xx` with no corroborating evidence. research-deliverability.md §6.3
    /// calls this `HARD_UNCONFIRMED`: *"suppress, but flag for review"*.
    ///
    /// Kept distinct from [`Classification::Hard`] so the UI can show
    /// "suppressed on an unrecognised permanent failure" and an operator can
    /// audit the pattern before it eats a list.
    HardUnconfirmed,
    /// Temporary. Retry per §6.4.
    Soft,
    /// The recipient domain does not exist. Suppress the address *and* the
    /// domain (§6.8).
    HardDomain,
    /// The receiver is refusing *us*, not the recipient. Never suppress the
    /// lead.
    Block {
        /// Whose reputation is being refused.
        scope: BlockScope,
    },
    /// We are sending too fast. Cool the mailbox, reduce caps, retry later.
    Throttle,
    /// SPF/DKIM/DMARC/PTR. Stop the mailbox and run the domain checker; sending
    /// more will not help and each attempt is a reputation event.
    AuthFailure,
    /// The message itself is the problem — too large, malformed, bad
    /// encoding. Our bug, not the lead's.
    Content,
    /// A protocol or command error. Our bug.
    Protocol,
    /// Nothing usable was present. Do not act on it; store it.
    Unknown,
}

impl Classification {
    /// Whether this outcome suppresses the recipient address.
    ///
    /// The single most consequential question in the module, so it is one
    /// method with one obvious answer per variant rather than a scatter of
    /// `matches!` at the call sites.
    #[must_use]
    pub const fn suppresses_recipient(&self) -> bool {
        matches!(self, Self::Hard | Self::HardUnconfirmed | Self::HardDomain)
    }

    /// Whether this outcome suppresses the whole recipient domain.
    #[must_use]
    pub const fn suppresses_domain(&self) -> bool {
        matches!(self, Self::HardDomain)
    }

    /// Whether the send should be retried later.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Soft | Self::Throttle)
    }

    /// Whether the *mailbox* should stop sending.
    #[must_use]
    pub const fn halts_mailbox(&self) -> bool {
        matches!(
            self,
            Self::AuthFailure
                | Self::Block {
                    scope: BlockScope::Sender
                }
        )
    }

    /// A stable machine name, for storage and for the API.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::HardUnconfirmed => "hard_unconfirmed",
            Self::Soft => "soft",
            Self::HardDomain => "hard_domain",
            Self::Block {
                scope: BlockScope::Sender,
            } => "block_sender",
            Self::Block {
                scope: BlockScope::Ip,
            } => "block_ip",
            Self::Block {
                scope: BlockScope::Content,
            } => "block_content",
            Self::Block {
                scope: BlockScope::Recipient,
            } => "block_recipient",
            Self::Throttle => "throttle",
            Self::AuthFailure => "auth_failure",
            Self::Content => "content",
            Self::Protocol => "protocol",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Classification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Whose reputation a [`Classification::Block`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum BlockScope {
    /// The sending domain or mailbox. Halt the mailbox.
    Sender,
    /// The sending IP. On an OAuth path this is the provider's IP and there is
    /// nothing to do but back off.
    Ip,
    /// The message content tripped a filter. Changing copy may help.
    Content,
    /// This particular recipient does not accept mail from us — a personal
    /// blocklist, a corporate allow-list. Not a list-quality problem and not a
    /// reputation problem.
    Recipient,
}

/// The classification plus the evidence that produced it.
///
/// The `reason` field is what the UI shows when an operator asks
/// "why was this lead suppressed" — a question that must always be answerable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// What to do.
    pub classification: Classification,
    /// Which rule fired, e.g. `"enhanced 5.1.1"` or
    /// `"text: very low reputation of the sending ip address"`.
    pub reason: String,
    /// The enhanced code, when one was present and well-formed.
    pub enhanced: Option<EnhancedStatus>,
    /// The basic reply code, when one was present.
    pub reply_code: Option<ReplyCode>,
}

impl Verdict {
    fn new(
        classification: Classification,
        reason: impl Into<String>,
        enhanced: Option<EnhancedStatus>,
        reply_code: Option<ReplyCode>,
    ) -> Self {
        Self {
            classification,
            reason: reason.into(),
            enhanced,
            reply_code,
        }
    }
}

/// Vendor-documented and conventional text fragments naming a recipient that
/// does not exist. research-deliverability.md §6.3 `[VENDOR]` `[CONVENTION]`.
///
/// All comparisons are lowercase substring matches on the diagnostic text.
pub const UNKNOWN_USER_PATTERNS: &[&str] = &[
    "user unknown",
    "no such user",
    "recipient not found",
    "does not exist",
    "unknown recipient",
    "invalid recipient",
    "address rejected",
    "no mailbox here",
    "mailbox unavailable",
    "recipient address rejected: user unknown",
    // Gmail 550 5.1.1 [VENDOR]
    "the email account that you tried to reach does not exist",
    "unrouteable address",
    "no such recipient",
    "unknown or illegal alias",
];

/// Text naming a recipient *domain* that does not exist, which suppresses the
/// domain as well as the address (research-deliverability.md §6.8).
pub const UNKNOWN_DOMAIN_PATTERNS: &[&str] = &[
    // Gmail 553 5.1.2 [VENDOR]
    "we weren't able to find the recipient domain",
    "domain not found",
    "host or domain name not found",
    "no such domain",
    "domain does not exist",
    "null mx",
];

/// Text naming a refusal of *us* rather than of the recipient.
/// research-deliverability.md §6.3 `[VENDOR]`.
///
/// These MUST NOT suppress the lead.
pub const SENDER_BLOCK_PATTERNS: &[&str] = &[
    // Gmail 550 5.7.1 [VENDOR]
    "this message is likely unsolicited",
    "very low reputation of the sending ip address",
    "very low reputation of the sending domain",
    "blocked using spamhaus",
    "listed on",
    "blacklist",
    "blocklist",
    " rbl",
    "dnsbl",
    // Microsoft bulk rule [VENDOR]
    "access denied",
    // M365 restricted sender [VENDOR]
    "bad outbound sender",
    "banned sending ip",
    "sender denied",
    "your ip is blocked",
    "poor reputation",
    "spam-signature",
];

/// Text naming a rate limit. research-deliverability.md §6.3 `[VENDOR]`.
pub const RATE_LIMIT_PATTERNS: &[&str] = &[
    // Gmail 421 4.7.28 [VENDOR]
    "rate limited",
    "has been rate limited",
    // Gmail 550 5.7.28 [VENDOR]
    "unusual rate of unsolicited mail",
    "too many messages",
    "throttl",
    "try again later",
    // Gmail [VENDOR]
    "daily smtp relay sending limit exceeded",
    // M365 550 5.7.233 [VENDOR]
    "tenant exceeded its daily limit for sending email to external recipients",
    // Gmail 450 4.2.1 [VENDOR]
    "recipient rate limit",
    "peak smtp relay limit exceeded",
    "too many connections",
    "quota exceeded for this sender",
    "message rate limit",
];

/// Text naming an authentication failure. research-deliverability.md §6.3
/// `[VENDOR]`.
///
/// Note the deliberate absence of bare `"dmarc"`-adjacent words that also occur
/// in benign banner text; each entry here is either a token that only appears
/// in an auth complaint or a full vendor sentence.
pub const AUTH_PATTERNS: &[&str] = &[
    "spf",
    "dkim",
    "dmarc",
    "unauthenticated",
    "not aligned",
    // Gmail 5.7.26 / 4.7.26 [VENDOR]
    "gmail requires all senders to authenticate",
    // Gmail 550 5.7.29 [VENDOR]
    "wasn't sent over a tls connection",
    // Gmail 5.7.25 / 4.7.23 [VENDOR]
    "doesn't have a ptr record",
    "reverse dns",
    "sender verify failed",
];

/// Text naming greylisting. research-deliverability.md §10.5 `[CONVENTION]`.
///
/// Greylisting gets its own retry schedule — a fixed 15 minutes — because the
/// exponential schedule retries either too fast (failing the greylist test) or
/// too slow (wasting the send window).
pub const GREYLIST_PATTERNS: &[&str] = &["greylist", "grey-list", "graylist", "gray-list"];

// A generic deferral is evidence only when the server gave no specific policy code.
const DEFERRAL_PATTERNS: &[&str] = &["deferred due to policy", "temporarily deferred"];

/// Text naming a mailbox that is full.
pub const MAILBOX_FULL_PATTERNS: &[&str] = &[
    "mailbox full",
    "over quota",
    "quota exceeded",
    "insufficient system storage",
    "out of storage",
    "mailbox is full",
];

/// Text naming a message the receiver considers too large.
pub const SIZE_PATTERNS: &[&str] = &[
    "message too large",
    "message size exceeds",
    "size limit exceeded",
    "exceeds size limit",
    "too big",
];

fn matches_any(haystack_lower: &str, needles: &[&'static str]) -> Option<&'static str> {
    needles
        .iter()
        .find(|n| haystack_lower.contains(**n))
        .copied()
}

/// Classify an enhanced status code alone, per the table in
/// research-deliverability.md §6.2.
///
/// Returns `None` for a code the table does not cover, and — deliberately — for
/// `5.7.1`, which is the ambiguous one the decision tree must resolve from text
/// rather than from the code.
// One arm per enhanced status code, in numeric order, so this table can be read
// straight against research-deliverability.md §6.2 and RFC 3463. Merging arms
// that happen to share a classification today would destroy that correspondence
// and make the next revision of the table a diff nobody can check.
#[allow(
    clippy::match_same_arms,
    reason = "one arm per RFC 3463 code, in numeric order, to stay checkable against §6.2"
)]
#[must_use]
pub fn classify_enhanced(status: EnhancedStatus) -> Option<Classification> {
    let key = (status.class().digit(), status.subject(), status.detail());
    Some(match key {
        (5, 1, 1 | 3 | 6) => Classification::Hard,
        (5, 1, 2) => Classification::HardDomain,
        (5, 1, 10) => Classification::HardDomain,
        (5, 2, 1) => Classification::Hard,
        // §6.2 marks 5.2.2 SOFT→HARD after N; the escalation is
        // `bounce::policy`'s job, so on its own it is soft.
        (5, 2, 2) => Classification::Soft,
        (5, 2, 3) | (5, 3, 4) => Classification::Content,
        (5, 4, 4) => Classification::Hard,
        (5, 5, 0..=4) => Classification::Protocol,
        // 5.7.1 is the ambiguous one — resolved by text, not here.
        (5, 7, 1) => return None,
        (5, 7, 13) => Classification::Hard,
        (5, 7, 20..=27) => Classification::AuthFailure,
        (5, 7, 28) => Classification::Block {
            scope: BlockScope::Sender,
        },
        (5, 7, 29) => Classification::AuthFailure,
        (5, 7, 233) => Classification::Throttle,
        (4, 2, 1 | 2) => Classification::Soft,
        (4, 3, 1) => Classification::Soft,
        (4, 3, 2) => Classification::Throttle,
        (4, 4, 1 | 2 | 7) => Classification::Soft,
        (4, 5, 3) => Classification::Throttle,
        (4, 7, 0 | 1) => Classification::Throttle,
        (4, 7, 20..=27) => Classification::AuthFailure,
        (4, 7, 28..=32 | 40) => Classification::Throttle,
        _ => return None,
    })
}

/// The full decision tree of research-deliverability.md §6.3.
///
/// * `reply_code` — the basic three-digit code, if the caller has it.
/// * `enhanced` — the enhanced code, if present. When `None`, one is searched
///   for in `diagnostic`.
/// * `diagnostic` — the free text. Everything after the codes on an SMTP reply
///   line, or the whole `Diagnostic-Code` field of a DSN.
/// * `stage` — where the failure happened.
///
/// # Ordering
///
/// 1. Use the enhanced code when possible. Explicit greylisting resolves
///    ambiguous temporary policy replies (`4.7.0` and `4.7.1`).
/// 2. Sender-block, rate-limit and auth text are checked **before** any generic
///    `5xx → hard` rule. These are sender-side problems; suppressing the lead
///    for one would corrupt the list and hide the real fault.
/// 3. Recipient-not-found text.
/// 4. Fall back to the basic code: `5xx → HardUnconfirmed`, `4xx → Soft`.
// The decision tree of §6.3, in the order §6.3 states it. Splitting it into
// per-step helpers would hide the one property that matters here — that step 2
// is tried before step 4 — behind a call graph.
#[allow(
    clippy::too_many_lines,
    reason = "a single ordered decision tree; the order is the specification"
)]
#[must_use]
pub fn classify(
    reply_code: Option<ReplyCode>,
    enhanced: Option<EnhancedStatus>,
    diagnostic: &str,
    stage: Stage,
) -> Verdict {
    let lower = diagnostic.to_lowercase();
    let enhanced = enhanced.or_else(|| EnhancedStatus::find_in(diagnostic));
    let reply_code = reply_code.or_else(|| ReplyCode::find_in(diagnostic));
    let greylist = matches_any(&lower, GREYLIST_PATTERNS);

    // Step 1 — enhanced code is authoritative when present and well-formed.
    if let Some(status) = enhanced
        && let Some(class) = classify_enhanced(status)
    {
        // A policy code alone cannot distinguish greylisting from a rate limit.
        if status.is_transient()
            && status.subject() == 7
            && matches!(status.detail(), 0 | 1)
            && reply_code.is_none_or(ReplyCode::is_transient)
            && let Some(hit) = greylist
        {
            return Verdict::new(
                Classification::Soft,
                format!("text: {hit} (greylisting)"),
                enhanced,
                reply_code,
            );
        }
        // One refinement the table cannot express: `5.2.2 mailbox full`
        // reported at `RCPT TO` on a domain that also says "inactive" is
        // Gmail's `552 5.2.2` abandoned-mailbox case, which §10.1 lists as
        // a hard bounce.
        if status.subject() == 2
            && status.detail() == 2
            && (lower.contains("inactive") || lower.contains("disabled"))
        {
            return Verdict::new(
                Classification::Hard,
                format!("enhanced {status} with an abandoned-mailbox diagnostic"),
                enhanced,
                reply_code,
            );
        }
        return Verdict::new(class, format!("enhanced {status}"), enhanced, reply_code);
    }

    // Step 2 — provider text for sender-side problems, before any generic rule.
    //
    // A receiver that names greylisting is greylisting, even when the same
    // sentence also carries a rate-limit token. `RATE_LIMIT_PATTERNS` contains
    // the bare phrase `"try again later"`, and *"greylisted, please try again
    // later"* is one of the commonest greylist wordings there is — so without
    // this guard the rate-limit list swallows the greylist notice. The damage
    // is not cosmetic: the verdict becomes `Throttle`, `schema_class` refuses
    // `Throttle` as not-a-bounce, no row is recorded, and the send is never
    // re-slotted. Greylisting exists *to be retried*; a greylisted send that is
    // never retried is a message that is never delivered.
    //
    // The guard is deliberately the intersection of the two lists and nothing
    // wider. Text that names a rate limit and no greylisting is classified
    // exactly as before — the §6.3 ordering test above still holds, because
    // "unusual rate of unsolicited mail … please try again later" names no
    // greylisting.
    let greylist = greylist.or_else(|| matches_any(&lower, DEFERRAL_PATTERNS));
    if let Some(hit) = matches_any(&lower, RATE_LIMIT_PATTERNS)
        && greylist.is_none()
    {
        return Verdict::new(
            Classification::Throttle,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = matches_any(&lower, AUTH_PATTERNS) {
        return Verdict::new(
            Classification::AuthFailure,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = greylist {
        return Verdict::new(
            Classification::Soft,
            format!("text: {hit} (greylisting)"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = matches_any(&lower, SENDER_BLOCK_PATTERNS) {
        return Verdict::new(
            Classification::Block {
                scope: BlockScope::Sender,
            },
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = matches_any(&lower, SIZE_PATTERNS) {
        return Verdict::new(
            Classification::Content,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }

    // Step 3 — recipient-not-found text.
    if let Some(hit) = matches_any(&lower, UNKNOWN_DOMAIN_PATTERNS) {
        return Verdict::new(
            Classification::HardDomain,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = matches_any(&lower, UNKNOWN_USER_PATTERNS) {
        return Verdict::new(
            Classification::Hard,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }
    if let Some(hit) = matches_any(&lower, MAILBOX_FULL_PATTERNS) {
        return Verdict::new(
            Classification::Soft,
            format!("text: {hit}"),
            enhanced,
            reply_code,
        );
    }

    // Step 4 — the basic code.
    match reply_code {
        Some(code) if code.is_permanent() => {
            // A permanent failure that is not about a recipient is not a
            // bounce. At `MAIL FROM`, `AUTH`, `DATA` or `Connect` the recipient
            // was never even named.
            match stage {
                Stage::RcptTo | Stage::Dsn | Stage::ProviderApi => Verdict::new(
                    Classification::HardUnconfirmed,
                    format!("basic {code} at {stage:?} with no recognised diagnostic"),
                    enhanced,
                    reply_code,
                ),
                Stage::Auth | Stage::Tls => Verdict::new(
                    Classification::AuthFailure,
                    format!("basic {code} at {stage:?}"),
                    enhanced,
                    reply_code,
                ),
                Stage::Connect | Stage::MailFrom => Verdict::new(
                    Classification::Block {
                        scope: BlockScope::Sender,
                    },
                    format!("basic {code} at {stage:?}: refused before a recipient was named"),
                    enhanced,
                    reply_code,
                ),
                Stage::Data => Verdict::new(
                    Classification::Content,
                    format!("basic {code} at end-of-DATA"),
                    enhanced,
                    reply_code,
                ),
            }
        }
        Some(code) if code.closes_connection() => Verdict::new(
            Classification::Throttle,
            "basic 421: service closing the channel".to_owned(),
            enhanced,
            reply_code,
        ),
        Some(code) if code.is_transient() => Verdict::new(
            Classification::Soft,
            format!("basic {code}"),
            enhanced,
            reply_code,
        ),
        Some(code) => Verdict::new(
            Classification::Unknown,
            format!("basic {code} is not a failure"),
            enhanced,
            reply_code,
        ),
        None => Verdict::new(
            Classification::Unknown,
            "no code and no recognised diagnostic text".to_owned(),
            enhanced,
            reply_code,
        ),
    }
}

/// Whether a `4xx` looks like greylisting, which gets the fixed 15-minute first
/// retry of research-deliverability.md §10.5 rather than the exponential
/// schedule.
#[must_use]
pub fn is_greylisting(reply_code: Option<ReplyCode>, diagnostic: &str) -> bool {
    let transient = reply_code.is_none_or(ReplyCode::is_transient);
    let lower = diagnostic.to_lowercase();
    transient
        && (matches_any(&lower, GREYLIST_PATTERNS).is_some()
            || matches_any(&lower, DEFERRAL_PATTERNS).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(n: u16) -> Option<ReplyCode> {
        ReplyCode::new(n)
    }

    fn enh(s: &str) -> Option<EnhancedStatus> {
        s.parse().ok()
    }

    #[test]
    fn gmail_no_such_user_is_a_hard_bounce() {
        let v = classify(
            code(550),
            enh("5.1.1"),
            "The email account that you tried to reach does not exist.",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Hard);
        assert!(v.classification.suppresses_recipient());
        assert!(!v.classification.suppresses_domain());
    }

    #[test]
    fn gmail_domain_not_found_suppresses_the_domain_too() {
        let v = classify(
            code(553),
            enh("5.1.2"),
            "We weren't able to find the recipient domain.",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::HardDomain);
        assert!(v.classification.suppresses_recipient());
        assert!(v.classification.suppresses_domain());
    }

    /// The ordering test research-deliverability.md §6.3 asks for by name.
    #[test]
    fn a_550_whose_text_says_rate_limited_is_not_a_hard_bounce() {
        let v = classify(
            code(550),
            None,
            "5.7.0 Our system has detected an unusual rate of unsolicited mail \
             originating from your IP address. Please try again later.",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Throttle);
        assert!(!v.classification.suppresses_recipient());
    }

    #[test]
    fn a_550_71_reputation_block_never_suppresses_the_lead() {
        let v = classify(
            code(550),
            enh("5.7.1"),
            "Our system has detected that this message is likely unsolicited mail.",
            Stage::RcptTo,
        );
        assert_eq!(
            v.classification,
            Classification::Block {
                scope: BlockScope::Sender
            }
        );
        assert!(!v.classification.suppresses_recipient());
        assert!(v.classification.halts_mailbox());
    }

    #[test]
    fn a_550_71_with_unknown_user_text_is_a_hard_bounce() {
        // 5.7.1 falls through to the text tree, and there the recipient-not-
        // found patterns are reached because no sender-side pattern matched.
        let v = classify(
            code(550),
            enh("5.7.1"),
            "Recipient address rejected: User unknown in virtual mailbox table",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Hard);
    }

    #[test]
    fn low_domain_reputation_is_a_sender_block() {
        let v = classify(
            code(550),
            enh("5.7.1"),
            "[2001:db8::1] Our system has detected that this message is \
             suspicious due to the very low reputation of the sending domain.",
            Stage::RcptTo,
        );
        assert!(matches!(v.classification, Classification::Block { .. }));
    }

    #[test]
    fn gmail_authentication_codes_halt_the_mailbox() {
        for c in ["5.7.26", "5.7.23", "4.7.26", "5.7.20"] {
            let v = classify(code(550), enh(c), "", Stage::RcptTo);
            assert_eq!(
                v.classification,
                Classification::AuthFailure,
                "{c} should be an auth failure"
            );
            assert!(v.classification.halts_mailbox());
            assert!(!v.classification.suppresses_recipient());
        }
    }

    #[test]
    fn microsoft_terrl_is_a_throttle_not_a_bounce() {
        let v = classify(
            code(550),
            enh("5.7.233"),
            "Your tenant exceeded its daily limit for sending email to external recipients.",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Throttle);
        assert!(v.classification.is_retryable());
        assert!(!v.classification.suppresses_recipient());
    }

    #[test]
    fn microsoft_bad_outbound_sender_is_a_sender_block() {
        let v = classify(
            code(550),
            enh("5.1.8"),
            "Access denied, bad outbound sender.",
            Stage::RcptTo,
        );
        assert!(matches!(
            v.classification,
            Classification::Block {
                scope: BlockScope::Sender
            }
        ));
    }

    #[test]
    fn mailbox_full_is_soft_on_its_own() {
        let v = classify(code(452), enh("4.2.2"), "Mailbox full", Stage::RcptTo);
        assert_eq!(v.classification, Classification::Soft);
        assert!(v.classification.is_retryable());

        let v = classify(code(552), enh("5.2.2"), "over quota", Stage::RcptTo);
        assert_eq!(
            v.classification,
            Classification::Soft,
            "escalation to hard is bounce::policy's job, not this function's"
        );
    }

    #[test]
    fn an_inactive_full_mailbox_is_hard() {
        // Gmail's `552 5.2.2 ... inactive` — §10.1 lists it as a hard bounce.
        let v = classify(
            code(552),
            enh("5.2.2"),
            "The email account that you tried to reach is over quota and inactive.",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Hard);
    }

    #[test]
    fn explicit_greylisting_resolves_only_temporary_policy_codes() {
        for text in ["4.7.1 Greylisted", "4.7.0 Gray-listed, try again later"] {
            let verdict = classify(code(451), None, text, Stage::RcptTo);
            assert_eq!(verdict.classification, Classification::Soft);
            assert!(verdict.reason.ends_with("(greylisting)"));
        }
        for text in [
            "4.7.1 Rate limited, try again later",
            "4.7.0 Temporarily deferred",
            "4.7.28 Greylisted",
        ] {
            let verdict = classify(code(451), None, text, Stage::RcptTo);
            assert_eq!(verdict.classification, Classification::Throttle);
        }
        let auth = classify(code(451), enh("4.7.26"), "Greylisted", Stage::RcptTo);
        assert_eq!(auth.classification, Classification::AuthFailure);
        let hard = classify(code(550), enh("5.1.1"), "Greylisted", Stage::RcptTo);
        assert_eq!(hard.classification, Classification::Hard);
    }

    #[test]
    fn greylisting_is_soft_and_recognised() {
        let v = classify(
            code(450),
            None,
            "Greylisted, please try again in 300 seconds",
            Stage::RcptTo,
        );
        assert_eq!(v.classification, Classification::Soft);
        assert!(is_greylisting(
            code(450),
            "Greylisted, please try again in 300 seconds"
        ));
        assert!(!is_greylisting(code(550), "greylisted"));
    }

    /// The wording that used to be misread, pinned in both directions.
    ///
    /// `"try again later"` is a `RATE_LIMIT_PATTERNS` token and the rate-limit
    /// list is tested first, so *"greylisted, please try again later"* — an
    /// ordinary greylist notice — was classified `Throttle`. `Throttle` is not
    /// a bounce, so nothing was recorded and the send was never re-slotted:
    /// the product silently failed to deliver to every receiver that greylists
    /// with that phrasing.
    #[test]
    fn a_greylist_notice_that_also_says_try_again_later_is_still_greylisting() {
        let v = classify(
            code(450),
            None,
            "greylisted, please try again later",
            Stage::RcptTo,
        );
        assert_eq!(
            v.classification,
            Classification::Soft,
            "a receiver that names greylisting is greylisting, not a throttle"
        );
        assert!(
            v.reason.ends_with("(greylisting)"),
            "the greylist arm must be the one that fired, because that suffix is \
             what `tp_db::repo::bounce::classifier_arm` reads to name the rule: {}",
            v.reason
        );
        assert!(
            v.classification.is_retryable(),
            "greylisting exists to be retried"
        );

        // The other direction: the carve-out is the intersection and nothing
        // wider. A rate limit that names no greylisting is untouched.
        let throttle = classify(
            code(451),
            None,
            "4.7.28 unusual rate of mail from your IP; please try again later",
            Stage::RcptTo,
        );
        assert_eq!(throttle.classification, Classification::Throttle);
    }

    #[test]
    fn message_too_big_is_our_bug_not_a_bounce() {
        let v = classify(
            code(552),
            enh("5.3.4"),
            "Message too big for system",
            Stage::Data,
        );
        assert_eq!(v.classification, Classification::Content);
        assert!(!v.classification.suppresses_recipient());
    }

    #[test]
    fn unrecognised_5xx_at_rcpt_is_hard_but_flagged() {
        let v = classify(code(550), None, "Computer says no", Stage::RcptTo);
        assert_eq!(v.classification, Classification::HardUnconfirmed);
        assert!(v.classification.suppresses_recipient());
        assert_ne!(v.classification, Classification::Hard);
    }

    #[test]
    fn unrecognised_5xx_before_a_recipient_was_named_is_not_a_bounce() {
        for stage in [Stage::Connect, Stage::MailFrom] {
            let v = classify(code(550), None, "Computer says no", stage);
            assert!(!v.classification.suppresses_recipient(), "{stage:?}");
        }
        let v = classify(code(535), None, "authentication failed", Stage::Auth);
        assert_eq!(v.classification, Classification::AuthFailure);
    }

    #[test]
    fn a_421_is_a_throttle_and_closes_the_connection() {
        let v = classify(code(421), None, "Service not available", Stage::Connect);
        assert_eq!(v.classification, Classification::Throttle);
        assert!(v.reply_code.is_some_and(ReplyCode::closes_connection));
    }

    #[test]
    fn generic_4xx_is_soft() {
        let v = classify(code(451), None, "Local error in processing", Stage::Data);
        assert_eq!(v.classification, Classification::Soft);
    }

    #[test]
    fn nothing_usable_is_unknown_and_does_nothing() {
        let v = classify(None, None, "", Stage::Dsn);
        assert_eq!(v.classification, Classification::Unknown);
        assert!(!v.classification.suppresses_recipient());
        assert!(!v.classification.is_retryable());
        assert!(!v.classification.halts_mailbox());
    }

    #[test]
    fn codes_are_recovered_from_free_text_when_not_supplied() {
        let v = classify(
            None,
            None,
            "smtp; 550 5.1.1 The email account that you tried to reach does not exist.",
            Stage::Dsn,
        );
        assert_eq!(v.classification, Classification::Hard);
        assert_eq!(v.enhanced.map(|e| e.to_string()), Some("5.1.1".to_owned()));
        assert_eq!(v.reply_code.map(ReplyCode::get), Some(550));
    }

    #[test]
    fn every_classification_has_a_distinct_stable_code() {
        let all = [
            Classification::Hard,
            Classification::HardUnconfirmed,
            Classification::Soft,
            Classification::HardDomain,
            Classification::Block {
                scope: BlockScope::Sender,
            },
            Classification::Block {
                scope: BlockScope::Ip,
            },
            Classification::Block {
                scope: BlockScope::Content,
            },
            Classification::Block {
                scope: BlockScope::Recipient,
            },
            Classification::Throttle,
            Classification::AuthFailure,
            Classification::Content,
            Classification::Protocol,
            Classification::Unknown,
        ];
        let mut codes: Vec<&str> = all.iter().map(Classification::code).collect();
        codes.sort_unstable();
        let before = codes.len();
        codes.dedup();
        assert_eq!(before, codes.len(), "duplicate classification code");
    }

    /// A table-driven pass over the whole §6.2 code table, asserting that no
    /// listed code produces a suppression it should not.
    #[test]
    fn the_status_table_never_suppresses_a_transient_code() {
        for c in [
            "4.2.1", "4.2.2", "4.3.1", "4.3.2", "4.4.1", "4.4.2", "4.4.7", "4.5.3", "4.7.0",
            "4.7.1", "4.7.26", "4.7.28",
        ] {
            let v = classify(code(450), enh(c), "", Stage::RcptTo);
            assert!(
                !v.classification.suppresses_recipient(),
                "{c} must never suppress"
            );
        }
    }
}
