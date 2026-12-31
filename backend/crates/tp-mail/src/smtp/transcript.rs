//! The SMTP transcript: what actually happened on the wire.
//!
//! design-backend.md §10.1 names this the product's headline feature. The
//! category's loudest complaint is "my campaign stopped and I do not know
//! why", and the answer to it is not an error enum — it is the conversation.
//!
//! ```text
//! C: MAIL FROM:<amy@acme.com>
//! S: 250 2.1.0 OK
//! C: RCPT TO:<lead@example.com>
//! S: 550 5.7.28 [2607:f8b0::1] Our system has detected an unusual rate of
//! S:     unsolicited mail originating from your IP address.
//! ```
//!
//! That is a support ticket answered before it is filed.
//!
//! # Redaction is structural, not cosmetic
//!
//! `AUTH PLAIN <base64>` carries a password and `AUTH XOAUTH2 <base64>` carries
//! a bearer token. Both are redacted **at capture**, inside
//! [`Recorder::push_client`], before the bytes reach any `String` that outlives
//! the call. A transcript row must not contain a credential even for someone
//! with direct SQL access — and direct SQL access is a feature of this product,
//! not a breach of it.

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tp_domain::smtp::classify::{Stage, Verdict};
use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};

/// Who spoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Us.
    Client,
    /// Them.
    Server,
}

impl Direction {
    /// The `C:` / `S:` prefix used when rendering a transcript for a human.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Client => "C:",
            Self::Server => "S:",
        }
    }
}

/// One line on the wire, already redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLine {
    /// Milliseconds since the connection was opened. A 90-second gap before a
    /// `250` is the whole diagnosis for a greylisting problem, so the timing is
    /// part of the evidence.
    pub at_ms: u32,
    /// Who sent it.
    pub direction: Direction,
    /// The line, without its CRLF.
    pub text: String,
}

/// What TLS was negotiated.
///
/// The certificate *subject* and SANs are deliberately absent: extracting them
/// needs an X.509 parser, and adding one to this crate for a diagnostic string
/// is not a trade worth making. The chain length and the negotiated parameters
/// answer the questions that actually get asked — "was this encrypted", "did it
/// fall back to TLS 1.0", "did the server present a chain at all".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsInfo {
    /// `TLSv1.3`, `TLSv1.2`, …
    pub protocol: String,
    /// The negotiated cipher suite.
    pub cipher_suite: String,
    /// How many certificates the peer presented.
    pub peer_chain_len: usize,
    /// Whether the handshake happened before EHLO (implicit) or after STARTTLS.
    pub implicit: bool,
}

/// One command and the response it drew.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// Milliseconds since the connection was opened.
    pub at_ms: u32,
    /// The command as sent — **redacted** for `AUTH`.
    pub command: String,
    /// Which part of the conversation this was.
    pub stage: String,
    /// The three-digit reply code, when the server gave one.
    pub code: Option<u16>,
    /// The RFC 3463 enhanced code, when present.
    pub enhanced: Option<String>,
    /// Every response line, verbatim.
    pub lines: Vec<String>,
    /// `tp_domain::smtp::classify`'s verdict code, when the exchange failed.
    pub classification: Option<String>,
    /// Which rule produced that verdict.
    pub reason: Option<String>,
}

/// The whole conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpTranscript {
    /// When the connection was opened.
    pub started_at: DateTime<Utc>,
    /// When it finished, if it did.
    pub finished_at: Option<DateTime<Utc>>,
    /// The host we were told to connect to.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The address we actually connected to, as validated and pinned by the
    /// egress guard.
    pub remote_addr: Option<String>,
    /// What TLS was negotiated, if any.
    pub tls: Option<TlsInfo>,
    /// The EHLO response, verbatim, minus the greeting line.
    pub esmtp_capabilities: Vec<String>,
    /// Every line, in order.
    pub wire: Vec<WireLine>,
    /// The structured per-command view.
    pub exchanges: Vec<Exchange>,
    /// True when the line cap was hit and lines were dropped.
    pub truncated: bool,
}

impl SmtpTranscript {
    /// Render as the `C:`/`S:` text an operator reads in the UI.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.wire {
            out.push_str(line.direction.prefix());
            out.push(' ');
            out.push_str(&line.text);
            out.push('\n');
        }
        if self.truncated {
            out.push_str("… transcript truncated\n");
        }
        out
    }

    /// The last exchange that failed, which is nearly always the interesting one.
    #[must_use]
    pub fn last_failure(&self) -> Option<&Exchange> {
        self.exchanges
            .iter()
            .rev()
            .find(|exchange| exchange.code.is_some_and(|code| code >= 400))
    }

    /// Does the transcript contain anything that looks like a credential?
    ///
    /// Used by the test suite and by a debug assertion in the recorder. A
    /// `true` here is a bug, and a loud one.
    #[must_use]
    pub fn looks_unredacted(&self) -> bool {
        self.wire.iter().any(|line| {
            let upper = line.text.to_ascii_uppercase();
            line.direction == Direction::Client
                && upper.starts_with("AUTH ")
                && !line.text.contains(REDACTED_MARKER)
                // `AUTH LOGIN` with no argument carries nothing.
                && line.text.split_whitespace().count() > 2
        })
    }
}

/// What replaces a credential in the transcript.
pub const REDACTED_MARKER: &str = "<redacted";

/// The line cap.
///
/// A server that streams thousands of lines is either broken or hostile, and
/// either way a transcript that grows without bound is a memory problem and a
/// `jsonb` column problem. 512 lines is far more than any real SMTP
/// conversation and small enough to store forever.
pub const MAX_WIRE_LINES: usize = 512;

/// The per-line cap. Long enough for the longest real ESMTP capability line.
pub const MAX_LINE_BYTES: usize = 2048;

/// Accumulates wire lines as bytes flow past, redacting as it goes.
#[derive(Debug)]
pub struct Recorder {
    started_at: DateTime<Utc>,
    epoch: std::time::Instant,
    lines: Vec<WireLine>,
    client_buf: Vec<u8>,
    server_buf: Vec<u8>,
    /// Set when the server's last line was a `334` SASL challenge, so the very
    /// next client line — which is a bare base64 credential with no verb to
    /// recognise it by — is redacted whole.
    expect_credential: bool,
    truncated: bool,
    /// Index into `lines` of the first line not yet handed to an `Exchange`.
    drained: usize,
}

impl Recorder {
    /// A recorder whose clock starts now.
    #[must_use]
    pub fn new(started_at: DateTime<Utc>) -> Self {
        Self {
            started_at,
            epoch: std::time::Instant::now(),
            lines: Vec::new(),
            client_buf: Vec::new(),
            server_buf: Vec::new(),
            expect_credential: false,
            truncated: false,
            drained: 0,
        }
    }

    /// When recording started.
    #[must_use]
    pub const fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    fn at_ms(&self) -> u32 {
        u32::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u32::MAX)
    }

    /// Feed bytes we wrote to the server.
    pub fn observe_client(&mut self, bytes: &[u8]) {
        for line in split_lines(&mut self.client_buf, bytes) {
            self.push_client(&line);
        }
    }

    /// Feed bytes we read from the server.
    pub fn observe_server(&mut self, bytes: &[u8]) {
        for line in split_lines(&mut self.server_buf, bytes) {
            self.push_server(&line);
        }
    }

    fn push_client(&mut self, line: &str) {
        let redacted = if self.expect_credential {
            self.expect_credential = false;
            format!("{REDACTED_MARKER} {} bytes>", line.len())
        } else {
            redact_command(line)
        };
        self.push(Direction::Client, redacted);
    }

    fn push_server(&mut self, line: &str) {
        // RFC 4954 §4: a `334` reply is the server asking for the next piece of
        // the SASL exchange. Whatever we send next is a secret.
        self.expect_credential = line.starts_with("334");
        self.push(Direction::Server, truncate(line));
    }

    fn push(&mut self, direction: Direction, text: String) {
        if self.lines.len() >= MAX_WIRE_LINES {
            self.truncated = true;
            return;
        }
        let at_ms = self.at_ms();
        self.lines.push(WireLine {
            at_ms,
            direction,
            text,
        });
    }

    /// Lines recorded since the last call, and the marker moves forward.
    ///
    /// This is how an [`Exchange`] gets its exact text: issue a command, then
    /// drain, and everything in between belongs to that command — including a
    /// multi-line rejection that `lettre` collapsed into an error type.
    pub fn drain_new(&mut self) -> Vec<WireLine> {
        let from = self.drained.min(self.lines.len());
        self.drained = self.lines.len();
        self.lines.get(from..).unwrap_or_default().to_vec()
    }

    /// Every line so far.
    #[must_use]
    pub fn lines(&self) -> &[WireLine] {
        &self.lines
    }

    /// Whether the cap was hit.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

/// Accumulate into `buf` and return every completed line.
///
/// A free function rather than a method so that the caller can hold a mutable
/// borrow of one field while pushing into another.
fn split_lines(buf: &mut Vec<u8>, bytes: &[u8]) -> Vec<String> {
    buf.extend_from_slice(bytes);
    let mut out = Vec::new();
    while let Some(index) = buf.iter().position(|b| *b == b'\n') {
        let rest = buf.split_off(index.saturating_add(1));
        let line = std::mem::replace(buf, rest);
        let text = String::from_utf8_lossy(&line);
        out.push(text.trim_end_matches(['\r', '\n']).to_owned());
    }
    // A server that never sends a newline must not make us buffer forever.
    if buf.len() > MAX_LINE_BYTES {
        let keep = buf.split_off(buf.len().saturating_sub(MAX_LINE_BYTES));
        *buf = keep;
    }
    out
}

/// Cut an over-long line down to the cap, marking that it was cut.
fn truncate(line: &str) -> String {
    if line.len() <= MAX_LINE_BYTES {
        return line.to_owned();
    }
    let mut end = MAX_LINE_BYTES;
    while end > 0 && !line.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let head = line.get(..end).unwrap_or_default();
    format!("{head}… <truncated>")
}

/// Redact a client command that carries a credential.
///
/// `AUTH PLAIN AGFteQBodW50ZXIy` becomes `AUTH PLAIN <redacted 16 bytes>`.
/// `AUTH LOGIN` on its own is left alone: it carries nothing, and the
/// credential arrives on the next line, which [`Recorder::push_client`] catches
/// through the `334` challenge.
///
/// The length is kept because "the password we sent was 0 bytes long" is a real
/// diagnosis for a misconfigured secret, and the length alone reveals nothing.
#[must_use]
pub fn redact_command(line: &str) -> String {
    let trimmed = line.trim_start();
    if !trimmed
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("AUTH "))
    {
        return truncate(line);
    }
    let mut parts = trimmed.splitn(3, ' ');
    let verb = parts.next().unwrap_or("AUTH");
    let mechanism = parts.next().unwrap_or_default();
    match parts.next() {
        None => format!("{verb} {mechanism}"),
        Some(secret) => format!(
            "{verb} {mechanism} {REDACTED_MARKER} {} bytes>",
            secret.trim().len()
        ),
    }
}

/// A shared handle to a [`Recorder`], held by the stream wrapper and by the
/// transport driving it.
pub type TranscriptHandle = Arc<Mutex<Recorder>>;

/// Build a fresh handle.
#[must_use]
pub fn new_handle(started_at: DateTime<Utc>) -> TranscriptHandle {
    Arc::new(Mutex::new(Recorder::new(started_at)))
}

/// Assemble an [`Exchange`] from a drained slice of wire lines.
///
/// `stage` drives classification: a `550` at `RCPT TO` is about the recipient,
/// the identical `550` at `MAIL FROM` is about us, and
/// `tp_domain::smtp::classify` needs to be told which it was
/// (research-deliverability.md §6.1).
#[must_use]
pub fn exchange_from(lines: &[WireLine], stage: Stage) -> Exchange {
    let command = lines
        .iter()
        .find(|line| line.direction == Direction::Client)
        .map(|line| line.text.clone())
        .unwrap_or_default();
    let response: Vec<String> = lines
        .iter()
        .filter(|line| line.direction == Direction::Server)
        .map(|line| line.text.clone())
        .collect();
    let joined = response.join(" ");
    let code = ReplyCode::find_in(&joined);
    let enhanced = EnhancedStatus::find_in(&joined);

    let failed = code.is_some_and(|code| !code.is_positive());
    let verdict: Option<Verdict> =
        failed.then(|| tp_domain::smtp::classify::classify(code, enhanced, &joined, stage));

    Exchange {
        at_ms: lines.first().map_or(0, |line| line.at_ms),
        command,
        stage: stage_label(stage).to_owned(),
        code: code.map(ReplyCode::get),
        enhanced: enhanced.map(|status| status.to_string()),
        lines: response,
        classification: verdict
            .as_ref()
            .map(|verdict| verdict.classification.code().to_owned()),
        reason: verdict.map(|verdict| verdict.reason),
    }
}

/// A stable string for a [`Stage`], for storage and for the API.
#[must_use]
pub const fn stage_label(stage: Stage) -> &'static str {
    match stage {
        Stage::Connect => "connect",
        Stage::Tls => "tls",
        Stage::Auth => "auth",
        Stage::MailFrom => "mail_from",
        Stage::RcptTo => "rcpt_to",
        Stage::Data => "data",
        Stage::Dsn => "dsn",
        Stage::ProviderApi => "provider_api",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorder() -> Recorder {
        Recorder::new(Utc::now())
    }

    #[test]
    fn auth_plain_payload_never_reaches_the_transcript() {
        let mut rec = recorder();
        rec.observe_client(b"AUTH PLAIN AGFteUBhY21lLmNvbQBodW50ZXIyMg==\r\n");
        let line = &rec.lines()[0];
        assert!(line.text.starts_with("AUTH PLAIN <redacted"), "{line:?}");
        assert!(!line.text.contains("aHVudGVy"));
        assert!(!line.text.contains("AGFteUBhY21l"));
    }

    #[test]
    fn auth_xoauth2_token_never_reaches_the_transcript() {
        let mut rec = recorder();
        rec.observe_client(b"AUTH XOAUTH2 dXNlcj1hbXlAYWNtZS5jb20BYXV0aD1CZWFyZXIgeWEyOS5G\r\n");
        assert!(rec.lines()[0].text.starts_with("AUTH XOAUTH2 <redacted"));
        assert!(!rec.lines()[0].text.contains("ya29"));
    }

    #[test]
    fn the_line_after_a_334_challenge_is_redacted_whole() {
        let mut rec = recorder();
        rec.observe_client(b"AUTH LOGIN\r\n");
        rec.observe_server(b"334 VXNlcm5hbWU6\r\n");
        rec.observe_client(b"YW15QGFjbWUuY29t\r\n");
        rec.observe_server(b"334 UGFzc3dvcmQ6\r\n");
        rec.observe_client(b"aHVudGVyMjI=\r\n");

        let texts: Vec<&str> = rec.lines().iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts[0], "AUTH LOGIN", "the verb itself carries nothing");
        assert!(texts[2].starts_with("<redacted"), "{texts:?}");
        assert!(texts[4].starts_with("<redacted"), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("aHVudGVyMjI")));
    }

    #[test]
    fn a_credential_flag_does_not_survive_an_unrelated_line() {
        let mut rec = recorder();
        rec.observe_server(b"334 VXNlcm5hbWU6\r\n");
        rec.observe_client(b"YW15\r\n");
        rec.observe_server(b"235 2.7.0 Accepted\r\n");
        rec.observe_client(b"MAIL FROM:<amy@acme.com>\r\n");
        let texts: Vec<&str> = rec.lines().iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts[3], "MAIL FROM:<amy@acme.com>",
            "the envelope is data, not a secret"
        );
    }

    #[test]
    fn partial_writes_are_reassembled_into_lines() {
        let mut rec = recorder();
        rec.observe_client(b"MAIL FR");
        rec.observe_client(b"OM:<amy@acme.com>\r");
        rec.observe_client(b"\nRCPT TO:<lead@example.com>\r\n");
        let texts: Vec<&str> = rec.lines().iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["MAIL FROM:<amy@acme.com>", "RCPT TO:<lead@example.com>"]
        );
    }

    #[test]
    fn the_line_cap_truncates_instead_of_growing() {
        let mut rec = recorder();
        for _ in 0..(MAX_WIRE_LINES + 20) {
            rec.observe_server(b"250-X\r\n");
        }
        assert_eq!(rec.lines().len(), MAX_WIRE_LINES);
        assert!(rec.truncated());
    }

    #[test]
    fn drain_new_yields_each_line_exactly_once() {
        let mut rec = recorder();
        rec.observe_client(b"NOOP\r\n");
        rec.observe_server(b"250 OK\r\n");
        assert_eq!(rec.drain_new().len(), 2);
        assert_eq!(rec.drain_new().len(), 0);
        rec.observe_client(b"QUIT\r\n");
        assert_eq!(rec.drain_new().len(), 1);
    }

    #[test]
    fn an_exchange_carries_the_enhanced_code_and_a_verdict() {
        let lines = vec![
            WireLine {
                at_ms: 10,
                direction: Direction::Client,
                text: "RCPT TO:<nobody@example.com>".into(),
            },
            WireLine {
                at_ms: 40,
                direction: Direction::Server,
                text: "550 5.1.1 <nobody@example.com>: Recipient address rejected: User unknown"
                    .into(),
            },
        ];
        let exchange = exchange_from(&lines, Stage::RcptTo);
        assert_eq!(exchange.code, Some(550));
        assert_eq!(exchange.enhanced.as_deref(), Some("5.1.1"));
        assert_eq!(exchange.classification.as_deref(), Some("hard"));
        assert_eq!(exchange.stage, "rcpt_to");
    }

    #[test]
    fn a_positive_reply_gets_no_verdict() {
        let lines = vec![
            WireLine {
                at_ms: 0,
                direction: Direction::Client,
                text: "MAIL FROM:<amy@acme.com>".into(),
            },
            WireLine {
                at_ms: 5,
                direction: Direction::Server,
                text: "250 2.1.0 Ok".into(),
            },
        ];
        let exchange = exchange_from(&lines, Stage::MailFrom);
        assert_eq!(exchange.code, Some(250));
        assert!(exchange.classification.is_none());
    }

    #[test]
    fn looks_unredacted_catches_a_regression() {
        let mut transcript = SmtpTranscript {
            started_at: Utc::now(),
            finished_at: None,
            host: "smtp.example.com".into(),
            port: 587,
            remote_addr: None,
            tls: None,
            esmtp_capabilities: Vec::new(),
            wire: vec![WireLine {
                at_ms: 0,
                direction: Direction::Client,
                text: "AUTH PLAIN AGFteQBodW50ZXIy".into(),
            }],
            exchanges: Vec::new(),
            truncated: false,
        };
        assert!(transcript.looks_unredacted());
        transcript.wire[0].text = redact_command("AUTH PLAIN AGFteQBodW50ZXIy");
        assert!(!transcript.looks_unredacted());
    }
}
