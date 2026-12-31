//! RFC 3464 delivery status notification parsing.
//!
//! A DSN is a `multipart/report; report-type=delivery-status` message
//! (RFC 6522, which obsoletes RFC 3462) with up to three parts. The
//! machine-readable one is `message/delivery-status`, and it is the only part
//! worth trusting.
//!
//! # The layering split
//!
//! MIME decomposition is I/O-adjacent work with a large hostile-input surface,
//! so it lives in `tp-mail`. This module takes the *already-extracted*
//! `message/delivery-status` body — a block of RFC 5322-shaped field groups —
//! and turns it into recipients and verdicts. Everything here is pure and
//! table-testable against real bounce fixtures.
//!
//! [`heuristic_parse`] handles the non-conformant majority (§6.5.1) and takes
//! flattened text instead.
//!
//! # The bug this module exists to prevent
//!
//! > *"`Action: delayed` → **not** a bounce; it is a warning that delivery is
//! > still being attempted. Recording delayed DSNs as bounces is a common and
//! > damaging bug."* — research-deliverability.md §6.5

use crate::smtp::classify::{Stage, Verdict, classify};
use crate::smtp::status::{EnhancedStatus, ReplyCode};
use crate::validate::email_addr::EmailAddress;

/// The RFC 3464 §2.3.3 `Action` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DsnAction {
    /// Permanent failure. This is a bounce.
    Failed,
    /// Delivery is **still being attempted**. Not a bounce. Not a suppression.
    Delayed,
    /// Delivered to the final recipient.
    Delivered,
    /// Relayed into an environment that does not report further.
    Relayed,
    /// Expanded into a list; individual results follow separately.
    Expanded,
}

impl DsnAction {
    fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "failed" => Self::Failed,
            "delayed" => Self::Delayed,
            "delivered" => Self::Delivered,
            "relayed" => Self::Relayed,
            "expanded" => Self::Expanded,
            _ => return None,
        })
    }

    /// Whether this action represents a delivery failure that should be acted
    /// on. **Only `failed`.**
    #[must_use]
    pub const fn is_bounce(self) -> bool {
        matches!(self, Self::Failed)
    }

    /// A stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
            Self::Delivered => "delivered",
            Self::Relayed => "relayed",
            Self::Expanded => "expanded",
        }
    }
}

/// One per-recipient group from a `message/delivery-status` part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsnRecipient {
    /// `Final-Recipient:`, with the `rfc822;` type prefix stripped.
    pub final_recipient: Option<EmailAddress>,
    /// `Original-Recipient:` when present — the address as the *sender* wrote
    /// it, before any alias expansion. Preferred for matching back to a send.
    pub original_recipient: Option<EmailAddress>,
    /// The raw final-recipient text, kept even when it did not parse as an
    /// address so an operator can see what the remote MTA actually said.
    pub final_recipient_raw: Option<String>,
    /// `Action:`.
    pub action: DsnAction,
    /// `Status:` — the enhanced code.
    pub status: Option<EnhancedStatus>,
    /// `Diagnostic-Code:` with its `smtp;` type prefix stripped.
    pub diagnostic: Option<String>,
    /// `Remote-MTA:` with its `dns;` type prefix stripped.
    pub remote_mta: Option<String>,
    /// `Last-Attempt-Date:` verbatim.
    pub last_attempt_date: Option<String>,
    /// `Will-Retry-Until:` verbatim. Present on `delayed` reports.
    pub will_retry_until: Option<String>,
}

impl DsnRecipient {
    /// Run the §6.3 decision tree over this recipient's evidence.
    ///
    /// Returns `None` for any action other than `failed` — a `delayed` DSN
    /// carries a `4.x.x` status and a scary diagnostic, and feeding it to the
    /// classifier would record a bounce for a message still in flight.
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        if !self.action.is_bounce() {
            return None;
        }
        let diagnostic = self.diagnostic.as_deref().unwrap_or_default();
        let reply_code = ReplyCode::find_in(diagnostic);
        Some(classify(reply_code, self.status, diagnostic, Stage::Dsn))
    }

    /// The address to match back to a send: `Original-Recipient` when the MTA
    /// gave one, otherwise `Final-Recipient`.
    ///
    /// The distinction matters for aliases. We mailed `sales@acme.com`; the
    /// alias expanded to `bob@acme.com`; `bob` has left. The final recipient is
    /// `bob@acme.com`, which is in nobody's lead list.
    #[must_use]
    pub fn match_address(&self) -> Option<&EmailAddress> {
        self.original_recipient
            .as_ref()
            .or(self.final_recipient.as_ref())
    }
}

/// A parsed `message/delivery-status` part.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dsn {
    /// `Reporting-MTA:` from the per-message group, type prefix stripped.
    pub reporting_mta: Option<String>,
    /// `Arrival-Date:` verbatim.
    pub arrival_date: Option<String>,
    /// `Original-Envelope-Id:` — set when we used one, which makes correlation
    /// exact.
    pub original_envelope_id: Option<String>,
    /// One entry per per-recipient group, in order.
    pub recipients: Vec<DsnRecipient>,
}

impl Dsn {
    /// Recipients whose action is `failed`.
    pub fn failures(&self) -> impl Iterator<Item = &DsnRecipient> {
        self.recipients.iter().filter(|r| r.action.is_bounce())
    }

    /// Whether every recipient in this report is `delayed` — i.e. the report is
    /// purely a delay warning and must not be recorded as a bounce.
    #[must_use]
    pub fn is_delay_only(&self) -> bool {
        !self.recipients.is_empty()
            && self
                .recipients
                .iter()
                .all(|r| r.action == DsnAction::Delayed)
    }
}

/// Parse the body of a `message/delivery-status` part.
///
/// The body is one per-message field group, then one group per recipient,
/// separated by blank lines (RFC 3464 §2.1). Field syntax is RFC 5322, so
/// continuation lines (starting with space or tab) are unfolded first.
///
/// Tolerant by design: an unknown field is ignored, and a group with no
/// `Action` is **skipped rather than defaulted** — guessing `failed` on a
/// malformed report would suppress a lead on no evidence.
#[must_use]
pub fn parse_delivery_status(body: &str) -> Dsn {
    let mut dsn = Dsn::default();

    for (index, group) in split_groups(body).iter().enumerate() {
        let fields = parse_fields(group);
        let get = |name: &str| {
            fields
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };

        // Per-message fields. Only the first group is authoritative, but a
        // later one fills a gap rather than being dropped.
        if index == 0 || dsn.reporting_mta.is_none() {
            if let Some(mta) = get("Reporting-MTA") {
                dsn.reporting_mta = Some(strip_type_prefix(mta));
            }
            if dsn.arrival_date.is_none() {
                dsn.arrival_date = get("Arrival-Date").map(str::to_owned);
            }
            if dsn.original_envelope_id.is_none() {
                dsn.original_envelope_id = get("Original-Envelope-Id").map(str::to_owned);
            }
        }

        let Some(action) = get("Action").and_then(DsnAction::parse) else {
            continue;
        };

        let final_raw = get("Final-Recipient").map(strip_type_prefix);
        dsn.recipients.push(DsnRecipient {
            final_recipient: final_raw
                .as_deref()
                .and_then(|s| EmailAddress::parse(s).ok()),
            original_recipient: get("Original-Recipient")
                .map(strip_type_prefix)
                .and_then(|s| EmailAddress::parse(&s).ok()),
            final_recipient_raw: final_raw,
            action,
            status: get("Status").and_then(|s| s.trim().parse().ok()),
            diagnostic: get("Diagnostic-Code").map(strip_type_prefix),
            remote_mta: get("Remote-MTA").map(strip_type_prefix),
            last_attempt_date: get("Last-Attempt-Date").map(str::to_owned),
            will_retry_until: get("Will-Retry-Until").map(str::to_owned),
        });
    }

    dsn
}

/// Split a delivery-status body into groups on blank lines.
fn split_groups(body: &str) -> Vec<String> {
    let mut groups = Vec::new();
    let mut current = String::new();
    for line in body.lines() {
        if line.trim().is_empty() {
            if !current.trim().is_empty() {
                groups.push(core::mem::take(&mut current));
            }
            current.clear();
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    if !current.trim().is_empty() {
        groups.push(current);
    }
    groups
}

/// Unfold and split `Name: value` fields.
fn parse_fields(group: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in group.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = fields.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            fields.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    fields
}

/// Strip an RFC 3464 `address-type;` or `mta-name-type;` prefix.
///
/// `rfc822; jane@example.com` → `jane@example.com`;
/// `smtp; 550 5.1.1 ...` → `550 5.1.1 ...`.
fn strip_type_prefix(value: &str) -> String {
    match value.split_once(';') {
        // Only strip when the part before the `;` looks like a type token: a
        // short bare word. `550 5.1.1 no; really` must keep its text.
        Some((kind, rest))
            if kind.len() <= 12
                && !kind.trim().is_empty()
                && kind
                    .trim()
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-') =>
        {
            rest.trim().to_owned()
        }
        _ => value.trim().to_owned(),
    }
}

/// What a heuristic parse recovered from a non-conformant bounce.
///
/// research-deliverability.md §6.5.1: many MTAs emit bounces that are not
/// RFC 3464 `multipart/report`. This is the fallback, and everything it returns
/// is lower-confidence than a real DSN — the caller should record it as such.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeuristicBounce {
    /// The first address found that is not one of ours.
    pub recipient: Option<EmailAddress>,
    /// The first basic reply code found.
    pub reply_code: Option<ReplyCode>,
    /// The first enhanced status code found.
    pub status: Option<EnhancedStatus>,
    /// The first `<...>` message identifier found — usually the original
    /// message's `Message-ID` quoted back, which correlates the bounce.
    pub original_message_id: Option<String>,
    /// The line the codes were found on, for the operator-facing explanation
    /// and for the text patterns of the §6.3 tree.
    pub excerpt: Option<String>,
}

impl HeuristicBounce {
    /// Run the §6.3 decision tree over what was recovered.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        classify(
            self.reply_code,
            self.status,
            self.excerpt.as_deref().unwrap_or_default(),
            Stage::Dsn,
        )
    }
}

/// Recover what can be recovered from a bounce that is not a conformant DSN.
///
/// `text` is the flattened text of the message's text parts. `our_addresses`
/// are the addresses belonging to this instance — the mailbox we sent from, the
/// VERP return path — so the recipient search does not "find" ourselves, which
/// is the failure mode that makes a naive regex extract the sender every time.
#[must_use]
pub fn heuristic_parse(text: &str, our_addresses: &[EmailAddress]) -> HeuristicBounce {
    let mut out = HeuristicBounce::default();

    let ours: Vec<String> = our_addresses
        .iter()
        .map(EmailAddress::comparison_key)
        .collect();
    let mut message_ids: Vec<String> = Vec::new();

    for line in text.lines() {
        if out.status.is_none()
            && let Some(status) = EnhancedStatus::find_in(line)
        {
            out.status = Some(status);
            out.excerpt = Some(line.trim().to_owned());
        }
        if out.reply_code.is_none()
            && let Some(code) = ReplyCode::find_in(line)
        {
            out.reply_code = Some(code);
            if out.excerpt.is_none() {
                out.excerpt = Some(line.trim().to_owned());
            }
        }
        if out.recipient.is_none() {
            for candidate in find_addresses(line) {
                if !ours.contains(&candidate.comparison_key()) {
                    out.recipient = Some(candidate);
                    break;
                }
            }
        }
        message_ids.extend(crate::validate::rfc5322::parse_message_ids(line));
    }

    // A `<...>` token is ambiguous: `<jane@example.com>` is both a valid
    // `msg-id` production and the angle-addr form of the recipient, and every
    // bounce quotes the recipient that way. Discard any identifier that is
    // also an address in the report before taking the first survivor.
    let addresses: Vec<String> = out
        .recipient
        .iter()
        .map(EmailAddress::comparison_key)
        .chain(ours.iter().cloned())
        .collect();
    out.original_message_id = message_ids.into_iter().find(|id| {
        let bare = id.trim_start_matches('<').trim_end_matches('>');
        !addresses.contains(&bare.to_lowercase())
    });

    out
}

/// Whether a message looks like an automated bounce at all.
///
/// research-deliverability.md §6.5.1: the entry condition for the heuristic
/// path is a null return path or a `mailer-daemon`/`postmaster` sender. Both
/// are checked here so `tp-mail` does not re-implement the rule.
#[must_use]
pub fn looks_like_bounce(return_path: Option<&str>, from: Option<&str>) -> bool {
    if return_path.is_some_and(|rp| rp.trim() == "<>" || rp.trim().is_empty()) {
        return true;
    }
    from.is_some_and(|f| {
        let lower = f.to_ascii_lowercase();
        let local = lower
            .rsplit('<')
            .next()
            .unwrap_or(&lower)
            .split('@')
            .next()
            .unwrap_or_default();
        matches!(
            local.trim(),
            "mailer-daemon" | "postmaster" | "mail-daemon" | "mailerdaemon"
        )
    })
}

/// Pull every syntactically valid address out of a line.
///
/// Deliberately simple: split on characters that cannot appear in an address,
/// then let `EmailAddress::parse` be the arbiter. One definition of
/// "valid address" in the codebase.
fn find_addresses(line: &str) -> Vec<EmailAddress> {
    line.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''
            )
    })
    .filter(|token| token.contains('@'))
    .filter_map(|token| {
        EmailAddress::parse(token.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'))).ok()
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp::classify::Classification;

    /// The exact example from research-deliverability.md §6.5.
    const GOOGLE_HARD: &str = "\
Reporting-MTA: dns; mx.google.com
Arrival-Date: Tue, 05 Aug 2026 09:14:02 -0700

Final-Recipient: rfc822; jane@example.com
Original-Recipient: rfc822; jane@example.com
Action: failed
Status: 5.1.1
Diagnostic-Code: smtp; 550 5.1.1 The email account that you tried to reach does not exist.
Remote-MTA: dns; aspmx.l.google.com
";

    #[test]
    fn parses_the_reference_dsn() {
        let dsn = parse_delivery_status(GOOGLE_HARD);
        assert_eq!(dsn.reporting_mta.as_deref(), Some("mx.google.com"));
        assert_eq!(
            dsn.arrival_date.as_deref(),
            Some("Tue, 05 Aug 2026 09:14:02 -0700")
        );
        assert_eq!(dsn.recipients.len(), 1);

        let r = dsn.recipients.first().expect("one recipient");
        assert_eq!(r.action, DsnAction::Failed);
        assert_eq!(
            r.final_recipient.as_ref().map(EmailAddress::as_str),
            Some("jane@example.com")
        );
        assert_eq!(r.status.map(|s| s.to_string()), Some("5.1.1".to_owned()));
        assert_eq!(r.remote_mta.as_deref(), Some("aspmx.l.google.com"));
        assert!(
            r.diagnostic
                .as_deref()
                .is_some_and(|d| d.starts_with("550 5.1.1"))
        );

        let v = r.verdict().expect("failed action produces a verdict");
        assert_eq!(v.classification, Classification::Hard);
    }

    #[test]
    fn a_delayed_dsn_is_never_a_bounce() {
        let body = "\
Reporting-MTA: dns; mx.example.net

Final-Recipient: rfc822; jane@example.com
Action: delayed
Status: 4.4.1
Will-Retry-Until: Fri, 08 Aug 2026 09:14:02 -0700
Diagnostic-Code: smtp; 451 4.4.1 No answer from host
";
        let dsn = parse_delivery_status(body);
        let r = dsn.recipients.first().expect("one recipient");
        assert_eq!(r.action, DsnAction::Delayed);
        assert!(!r.action.is_bounce());
        assert!(
            r.verdict().is_none(),
            "a delayed DSN must produce no verdict"
        );
        assert!(dsn.is_delay_only());
        assert_eq!(dsn.failures().count(), 0);
        assert_eq!(
            r.will_retry_until.as_deref(),
            Some("Fri, 08 Aug 2026 09:14:02 -0700")
        );
    }

    #[test]
    fn delivered_and_relayed_are_informational() {
        for action in ["delivered", "relayed", "expanded"] {
            let body = format!(
                "Reporting-MTA: dns; a\n\nFinal-Recipient: rfc822; j@example.com\nAction: {action}\nStatus: 2.0.0\n"
            );
            let dsn = parse_delivery_status(&body);
            let r = dsn.recipients.first().expect("recipient");
            assert!(!r.action.is_bounce(), "{action}");
            assert!(r.verdict().is_none(), "{action}");
        }
    }

    #[test]
    fn multiple_recipients_in_one_report() {
        let body = "\
Reporting-MTA: dns; mx.example.net

Final-Recipient: rfc822; a@example.com
Action: failed
Status: 5.1.1

Final-Recipient: rfc822; b@example.com
Action: delayed
Status: 4.2.2

Final-Recipient: rfc822; c@example.com
Action: failed
Status: 5.2.1
";
        let dsn = parse_delivery_status(body);
        assert_eq!(dsn.recipients.len(), 3);
        assert_eq!(dsn.failures().count(), 2);
        assert!(!dsn.is_delay_only());
    }

    #[test]
    fn folded_diagnostic_code_is_unfolded() {
        let body = "\
Final-Recipient: rfc822; jane@example.com
Action: failed
Status: 5.7.1
Diagnostic-Code: smtp; 550-5.7.1 Our system has detected that this message is
 likely unsolicited mail. To reduce the amount of spam sent to Gmail, this
 message has been blocked.
";
        let dsn = parse_delivery_status(body);
        let r = dsn.recipients.first().expect("recipient");
        let diag = r.diagnostic.as_deref().expect("diagnostic");
        assert!(diag.contains("likely unsolicited mail"));
        assert!(!diag.contains('\n'));

        // ...and the whole point: a sender block, not a hard bounce.
        let v = r.verdict().expect("verdict");
        assert!(!v.classification.suppresses_recipient());
    }

    #[test]
    fn original_recipient_wins_for_matching_when_an_alias_expanded() {
        let body = "\
Final-Recipient: rfc822; bob@acme.com
Original-Recipient: rfc822; sales@acme.com
Action: failed
Status: 5.1.1
";
        let dsn = parse_delivery_status(body);
        let r = dsn.recipients.first().expect("recipient");
        assert_eq!(
            r.match_address().map(EmailAddress::as_str),
            Some("sales@acme.com")
        );
    }

    #[test]
    fn a_group_with_no_action_is_skipped_not_defaulted() {
        let body = "\
Final-Recipient: rfc822; jane@example.com
Status: 5.1.1
";
        let dsn = parse_delivery_status(body);
        assert!(
            dsn.recipients.is_empty(),
            "an Action-less group must not become a bounce"
        );
    }

    #[test]
    fn a_non_address_final_recipient_is_kept_raw() {
        let body = "\
Final-Recipient: rfc822; not an address
Action: failed
Status: 5.1.3
";
        let dsn = parse_delivery_status(body);
        let r = dsn.recipients.first().expect("recipient");
        assert!(r.final_recipient.is_none());
        assert_eq!(r.final_recipient_raw.as_deref(), Some("not an address"));
    }

    #[test]
    fn type_prefix_stripping_does_not_eat_diagnostic_text() {
        assert_eq!(
            strip_type_prefix("rfc822; jane@example.com"),
            "jane@example.com"
        );
        assert_eq!(strip_type_prefix("dns; mx.google.com"), "mx.google.com");
        assert_eq!(strip_type_prefix("smtp; 550 5.1.1 nope"), "550 5.1.1 nope");
        // No type token: keep it whole.
        assert_eq!(
            strip_type_prefix("550 5.1.1 no such user; really"),
            "550 5.1.1 no such user; really"
        );
        assert_eq!(strip_type_prefix("plain value"), "plain value");
    }

    #[test]
    fn empty_body_yields_an_empty_report_not_a_bounce() {
        let dsn = parse_delivery_status("");
        assert!(dsn.recipients.is_empty());
        assert!(!dsn.is_delay_only());
    }

    #[test]
    fn heuristic_parse_of_a_non_conformant_bounce() {
        let text = "\
This is the mail system at host mail.example.net.

I'm sorry to have to inform you that your message could not
be delivered to one or more recipients.

<jane@example.com>: host mx.example.com said: 550 5.1.1
    <jane@example.com>: Recipient address rejected: User unknown in local
    recipient table (in reply to RCPT TO command)

Original message ID: <01JABCDEF.outhey@send.example.org>
";
        let ours = [EmailAddress::parse("bob@send.example.org").expect("addr")];
        let b = heuristic_parse(text, &ours);
        assert_eq!(
            b.recipient.as_ref().map(EmailAddress::as_str),
            Some("jane@example.com")
        );
        assert_eq!(b.reply_code.map(ReplyCode::get), Some(550));
        assert_eq!(b.status.map(|s| s.to_string()), Some("5.1.1".to_owned()));
        assert_eq!(
            b.original_message_id.as_deref(),
            Some("<01JABCDEF.outhey@send.example.org>")
        );
    }

    #[test]
    fn heuristic_parse_does_not_pick_our_own_address_as_the_recipient() {
        let text = "\
From: MAILER-DAEMON@send.example.org
Delivery to the following recipient failed permanently: jane@example.com
550 5.1.1 no such user
";
        let ours = [
            EmailAddress::parse("MAILER-DAEMON@send.example.org").expect("addr"),
            EmailAddress::parse("bob@send.example.org").expect("addr"),
        ];
        let b = heuristic_parse(text, &ours);
        assert_eq!(
            b.recipient.as_ref().map(EmailAddress::as_str),
            Some("jane@example.com")
        );
    }

    #[test]
    fn heuristic_verdict_uses_the_same_decision_tree() {
        let text = "550 5.7.1 Our system has detected that this message is likely unsolicited.";
        let b = heuristic_parse(text, &[]);
        assert!(!b.verdict().classification.suppresses_recipient());
    }

    #[test]
    fn bounce_detection_by_null_return_path_or_daemon_sender() {
        assert!(looks_like_bounce(Some("<>"), None));
        assert!(looks_like_bounce(
            None,
            Some("MAILER-DAEMON@googlemail.com")
        ));
        assert!(looks_like_bounce(
            None,
            Some("Mail Delivery Subsystem <mailer-daemon@googlemail.com>")
        ));
        assert!(looks_like_bounce(None, Some("postmaster@outlook.com")));
        assert!(!looks_like_bounce(
            Some("<bob@example.com>"),
            Some("jane@example.com")
        ));
    }

    #[test]
    fn a_flat_report_with_no_blank_line_still_yields_the_recipient() {
        let body = "\
Reporting-MTA: dns; mx.example.net
Final-Recipient: rfc822; jane@example.com
Action: failed
Status: 5.1.1
";
        let dsn = parse_delivery_status(body);
        assert_eq!(dsn.recipients.len(), 1);
        assert_eq!(dsn.reporting_mta.as_deref(), Some("mx.example.net"));
        assert_eq!(
            dsn.recipients
                .first()
                .and_then(|r| r.final_recipient.as_ref())
                .map(EmailAddress::as_str),
            Some("jane@example.com")
        );
    }

    #[test]
    fn crlf_line_endings_parse_identically() {
        let crlf = GOOGLE_HARD.replace('\n', "\r\n");
        assert_eq!(
            parse_delivery_status(&crlf),
            parse_delivery_status(GOOGLE_HARD)
        );
    }
}
