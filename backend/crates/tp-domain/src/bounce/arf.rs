//! RFC 5965 abuse reporting format parsing.
//!
//! A complaint arrives as a `multipart/report; report-type=feedback-report`
//! message whose middle part is `message/feedback-report`. As with
//! [`super::dsn`], MIME decomposition lives in `tp-mail` and this module parses
//! the extracted part.
//!
//! # The rule that matters
//!
//! `Feedback-Type: not-spam` is a **positive** signal — a recipient marking our
//! mail as not-spam — and suppressing on it would be exactly backwards. Only
//! `abuse` and `fraud` drive suppression (RFC 5965 §7.3 registry;
//! research-deliverability.md §6.7.1).
//!
//! # And the honesty note
//!
//! research-deliverability.md §6.7.2 is blunt that cold email sent through
//! individual Google/Microsoft mailboxes has *almost no complaint telemetry*.
//! This parser is cheap and pays off on the self-hosted-MTA path and for the
//! FBLs that are enrollable. Nothing in the product's safety rails may assume
//! complaint data will exist.

use crate::validate::email_addr::EmailAddress;

/// The RFC 5965 §7.3 `Feedback-Type` registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum FeedbackType {
    /// The recipient reported the message as spam. Suppress.
    Abuse,
    /// The recipient reported the message as phishing or fraud. Suppress.
    Fraud,
    /// A virus report.
    Virus,
    /// A message the recipient explicitly marked as **not** spam. A positive
    /// signal; must never suppress.
    NotSpam,
    /// Anything else in the registry, or an unregistered value.
    Other(String),
}

impl FeedbackType {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "abuse" => Self::Abuse,
            "fraud" => Self::Fraud,
            "virus" => Self::Virus,
            "not-spam" => Self::NotSpam,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Whether this report should suppress the reporting address.
    ///
    /// Only `abuse` and `fraud`. research-deliverability.md §6.7.1.
    #[must_use]
    pub fn suppresses(&self) -> bool {
        matches!(self, Self::Abuse | Self::Fraud)
    }

    /// Whether this is a positive engagement signal rather than a complaint.
    #[must_use]
    pub fn is_positive(&self) -> bool {
        matches!(self, Self::NotSpam)
    }

    /// A stable machine name for storage.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Abuse => "abuse",
            Self::Fraud => "fraud",
            Self::Virus => "virus",
            Self::NotSpam => "not-spam",
            Self::Other(s) => s,
        }
    }
}

/// A parsed `message/feedback-report` part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArfReport {
    /// `Feedback-Type:` — required by RFC 5965 §3.1.
    pub feedback_type: FeedbackType,
    /// `Version:` — RFC 5965 defines version 1.
    pub version: Option<u32>,
    /// `User-Agent:` of the generating system.
    pub user_agent: Option<String>,
    /// `Original-Mail-From:` — the envelope sender we used. On the generic-SMTP
    /// path this is our VERP return path and correlates the complaint exactly.
    pub original_mail_from: Option<EmailAddress>,
    /// `Original-Rcpt-To:` — the address that complained. This is the address
    /// to suppress.
    pub original_rcpt_to: Option<EmailAddress>,
    /// `Arrival-Date:` verbatim.
    pub arrival_date: Option<String>,
    /// `Source-IP:` verbatim, not parsed — an `Ipv6Addr` here would be a
    /// pointless narrowing, and the field is occasionally a hostname.
    pub source_ip: Option<String>,
    /// `Reported-Domain:` — usually our sending domain.
    pub reported_domain: Option<String>,
    /// Every `Reported-URI:`. RFC 5965 permits repetition.
    pub reported_uris: Vec<String>,
    /// `Incidents:` — the number of incidents this one report stands for. A
    /// batched FBL may report 40 complaints as one message; counting it as one
    /// understates the rate.
    pub incidents: Option<u32>,
    /// `Original-Envelope-Id:` when the reporter echoed ours.
    pub original_envelope_id: Option<String>,
    /// `Feedback-ID:` echoed back, when the reporter supports it
    /// (research-deliverability.md §6.7.3).
    pub feedback_id: Option<String>,
}

impl ArfReport {
    /// The address to suppress, if this report calls for suppression.
    ///
    /// Returns `None` for `not-spam` and for anything with no reported
    /// recipient — never guess who complained.
    #[must_use]
    pub fn suppression_target(&self) -> Option<&EmailAddress> {
        if self.feedback_type.suppresses() {
            self.original_rcpt_to.as_ref()
        } else {
            None
        }
    }

    /// How many complaints this report should contribute to a complaint rate.
    ///
    /// `Incidents:` when present, otherwise one.
    #[must_use]
    pub fn incident_count(&self) -> u32 {
        self.incidents.unwrap_or(1).max(1)
    }
}

/// Parse the body of a `message/feedback-report` part.
///
/// Returns `None` when there is no `Feedback-Type`, which RFC 5965 §3.1 makes
/// mandatory: without it there is no report, and defaulting to `abuse` would
/// suppress an address on no evidence.
#[must_use]
pub fn parse_feedback_report(body: &str) -> Option<ArfReport> {
    let fields = parse_fields(body);
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let all = |name: &str| {
        fields
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };

    let feedback_type = FeedbackType::parse(get("Feedback-Type")?);

    Some(ArfReport {
        feedback_type,
        version: get("Version").and_then(|v| v.trim().parse().ok()),
        user_agent: get("User-Agent").map(str::to_owned),
        original_mail_from: get("Original-Mail-From").and_then(parse_angle_addr),
        original_rcpt_to: get("Original-Rcpt-To").and_then(parse_angle_addr),
        arrival_date: get("Arrival-Date").map(str::to_owned),
        source_ip: get("Source-IP").map(|s| s.trim().to_owned()),
        reported_domain: get("Reported-Domain").map(|s| s.trim().to_ascii_lowercase()),
        reported_uris: all("Reported-URI"),
        incidents: get("Incidents").and_then(|v| v.trim().parse().ok()),
        original_envelope_id: get("Original-Envelope-Id").map(str::to_owned),
        feedback_id: get("Feedback-ID").map(str::to_owned),
    })
}

/// Unfold and split `Name: value` fields, keeping repeats in order.
fn parse_fields(body: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in body.lines() {
        if line.trim().is_empty() {
            continue;
        }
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

/// ARF addresses are written `<bob@example.com>`; `EmailAddress::parse` already
/// strips one pair of angle brackets, so this is just the null-path guard.
fn parse_angle_addr(raw: &str) -> Option<EmailAddress> {
    let trimmed = raw.trim();
    if trimmed == "<>" {
        return None;
    }
    EmailAddress::parse(trimmed).ok()
}

/// Build the `Feedback-ID` header value, research-deliverability.md §6.7.3.
///
/// Format: up to 5 colon-separated fields, at most 127 characters, ending with
/// an identifier for the sender. Gmail's FBL for high-volume senders keys on
/// it, and it is harmless where unsupported.
///
/// **Every component must already be an opaque id.** §6.7.3: *"using opaque ids
/// (never a raw workspace name — it appears in Google's UI and potentially in
/// reports)."* This function enforces the shape, not the opacity; passing a
/// human-readable name here is a caller bug that leaks a customer name to a
/// third party.
///
/// Returns `None` when the result would exceed the 127-character limit, so the
/// caller emits no header rather than a truncated one.
#[must_use]
pub fn feedback_id(campaign: &str, segment: &str, kind: &str, sender: &str) -> Option<String> {
    let sanitize = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect()
    };
    let value = format!(
        "{}:{}:{}:{}",
        sanitize(campaign),
        sanitize(segment),
        sanitize(kind),
        sanitize(sender)
    );
    if value.len() > MAX_FEEDBACK_ID_LEN || value.len() < 4 {
        None
    } else {
        Some(value)
    }
}

/// Maximum length of a `Feedback-ID` value. `[VENDOR]`
pub const MAX_FEEDBACK_ID_LEN: usize = 127;

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact example from research-deliverability.md §6.7.1.
    const REFERENCE: &str = "\
Feedback-Type: abuse
User-Agent: SomeGenerator/1.0
Version: 1
Original-Mail-From: <bounces+abc@bounce.example.com>
Original-Rcpt-To: <jane@isp.example>
Arrival-Date: Tue, 05 Aug 2026 09:14:02 -0700
Source-IP: 203.0.113.10
Reported-Domain: example.com
Reported-URI: https://example.com/offer
";

    #[test]
    fn parses_the_reference_report() {
        let r = parse_feedback_report(REFERENCE).expect("parse");
        assert_eq!(r.feedback_type, FeedbackType::Abuse);
        assert_eq!(r.version, Some(1));
        assert_eq!(r.user_agent.as_deref(), Some("SomeGenerator/1.0"));
        assert_eq!(
            r.original_mail_from.as_ref().map(EmailAddress::as_str),
            Some("bounces+abc@bounce.example.com")
        );
        assert_eq!(
            r.original_rcpt_to.as_ref().map(EmailAddress::as_str),
            Some("jane@isp.example")
        );
        assert_eq!(r.source_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(r.reported_domain.as_deref(), Some("example.com"));
        assert_eq!(r.reported_uris, vec!["https://example.com/offer"]);
        assert_eq!(r.incident_count(), 1);
        assert_eq!(
            r.suppression_target().map(EmailAddress::as_str),
            Some("jane@isp.example")
        );
    }

    #[test]
    fn not_spam_is_a_positive_signal_and_never_suppresses() {
        let body = REFERENCE.replace("Feedback-Type: abuse", "Feedback-Type: not-spam");
        let r = parse_feedback_report(&body).expect("parse");
        assert_eq!(r.feedback_type, FeedbackType::NotSpam);
        assert!(r.feedback_type.is_positive());
        assert!(!r.feedback_type.suppresses());
        assert!(r.suppression_target().is_none());
    }

    #[test]
    fn fraud_suppresses_and_virus_does_not() {
        for (raw, suppresses) in [
            ("abuse", true),
            ("fraud", true),
            ("virus", false),
            ("other", false),
            ("not-spam", false),
        ] {
            let body = REFERENCE.replace("Feedback-Type: abuse", &format!("Feedback-Type: {raw}"));
            let r = parse_feedback_report(&body).expect("parse");
            assert_eq!(
                r.feedback_type.suppresses(),
                suppresses,
                "{raw} suppression"
            );
        }
    }

    #[test]
    fn feedback_type_is_case_insensitive() {
        let body = REFERENCE.replace("Feedback-Type: abuse", "Feedback-Type: ABUSE");
        let r = parse_feedback_report(&body).expect("parse");
        assert_eq!(r.feedback_type, FeedbackType::Abuse);
    }

    #[test]
    fn an_unregistered_type_is_preserved_verbatim_and_does_not_suppress() {
        let body = REFERENCE.replace("Feedback-Type: abuse", "Feedback-Type: x-something");
        let r = parse_feedback_report(&body).expect("parse");
        assert_eq!(r.feedback_type.as_str(), "x-something");
        assert!(!r.feedback_type.suppresses());
    }

    #[test]
    fn a_report_with_no_feedback_type_is_not_a_report() {
        assert!(parse_feedback_report("Version: 1\nSource-IP: 203.0.113.10\n").is_none());
        assert!(parse_feedback_report("").is_none());
    }

    #[test]
    fn repeated_reported_uri_fields_are_all_kept() {
        let body = format!("{REFERENCE}Reported-URI: mailto:x@example.com\n");
        let r = parse_feedback_report(&body).expect("parse");
        assert_eq!(r.reported_uris.len(), 2);
    }

    #[test]
    fn incidents_scales_the_complaint_count() {
        let body = format!("{REFERENCE}Incidents: 40\n");
        let r = parse_feedback_report(&body).expect("parse");
        assert_eq!(r.incident_count(), 40);

        // A nonsense zero must not make a complaint disappear.
        let body = format!("{REFERENCE}Incidents: 0\n");
        assert_eq!(
            parse_feedback_report(&body)
                .expect("parse")
                .incident_count(),
            1
        );
    }

    #[test]
    fn a_null_original_mail_from_is_absent_not_an_error() {
        let body = REFERENCE.replace(
            "Original-Mail-From: <bounces+abc@bounce.example.com>",
            "Original-Mail-From: <>",
        );
        let r = parse_feedback_report(&body).expect("parse");
        assert!(r.original_mail_from.is_none());
        // ...and the report is still actionable through the recipient.
        assert!(r.suppression_target().is_some());
    }

    #[test]
    fn folded_fields_are_unfolded() {
        let body = "\
Feedback-Type: abuse
Reported-URI: https://example.com/a/very/long/path
 ?with=a&folded=continuation
";
        let r = parse_feedback_report(body).expect("parse");
        assert_eq!(
            r.reported_uris.first().map(String::as_str),
            Some("https://example.com/a/very/long/path ?with=a&folded=continuation")
        );
    }

    #[test]
    fn crlf_parses_identically() {
        assert_eq!(
            parse_feedback_report(&REFERENCE.replace('\n', "\r\n")),
            parse_feedback_report(REFERENCE)
        );
    }

    #[test]
    fn feedback_id_shape() {
        let id = feedback_id("c1", "s1", "camp", "ws9").expect("built");
        assert_eq!(id, "c1:s1:camp:ws9");
        assert!(id.len() <= MAX_FEEDBACK_ID_LEN);
    }

    #[test]
    fn feedback_id_strips_characters_that_would_break_the_header() {
        let id = feedback_id("c 1:x", "s\r\n1", "camp", "ws9").expect("built");
        assert_eq!(id.matches(':').count(), 3);
        assert!(!id.contains(' ') && !id.contains('\r') && !id.contains('\n'));
    }

    #[test]
    fn an_over_long_feedback_id_is_omitted_not_truncated() {
        assert!(feedback_id(&"a".repeat(200), "s", "c", "w").is_none());
    }
}
