//! Sending, driven at the `AsyncSmtpConnection` level so the whole
//! conversation is evidence.
//!
//! `AsyncSmtpTransport::send_raw` returns `Result<Response, Error>`: on success
//! one final response, on failure one error. The conversation is gone. This
//! module reimplements that twelve-line send loop — modelled on `lettre`'s own,
//! which was read for the purpose — recording every command and every response
//! as it goes. We keep `lettre`'s dialer types, capability parsing, SASL and
//! error taxonomy, and we get the transcript (design-backend.md §10.1).
//!
//! # The STARTTLS phase is ours
//!
//! `AsyncSmtpConnection::starttls` wraps whatever stream it holds in TLS, which
//! would put the recorder underneath the encryption and turn the transcript
//! into captured ciphertext. So the pre-TLS greeting, `EHLO` and `STARTTLS` are
//! spoken here, on the raw socket, recorded into the same [`Recorder`]; the TLS
//! stream is then wrapped and handed to `connect_with_transport`, which sends
//! the mandatory second `EHLO` (RFC 3207 §4.2).
//!
//! That also lets us enforce RFC 3207 §6: **anything the server sent before the
//! handshake is discarded and the connection refused.** Buffered plaintext at
//! that point is a command-injection attempt, and treating it as ordinary
//! pipelining is the STARTTLS injection bug.
//!
//! [`Recorder`]: crate::smtp::transcript::Recorder

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use lettre::Address;
use lettre::address::Envelope;
use lettre::transport::smtp::client::AsyncSmtpConnection;
use lettre::transport::smtp::commands::{Data, Mail, Noop, Quit, Rcpt};
use lettre::transport::smtp::extension::{ClientId, Extension, MailBodyParameter, MailParameter};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tp_domain::clock::Clock;
use tp_domain::smtp::classify::{Stage, Verdict};
use tp_domain::smtp::status::{EnhancedStatus, ReplyCode};

use crate::egress::{EgressGuard, Purpose};
use crate::error::{MailError, Result};
use crate::smtp::auth::SmtpCredentials;
use crate::smtp::stream::RecordingStream;
use crate::smtp::tls::TlsSettings;
use crate::smtp::transcript::{
    Exchange, Recorder, SmtpTranscript, TlsInfo, TranscriptHandle, exchange_from, new_handle,
};

/// How the connection is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte — SMTPS, conventionally port 465. RFC 8314 §3
    /// prefers this and so do we.
    ImplicitTls,
    /// Plaintext, then `STARTTLS`. **Required**: if the server does not
    /// advertise it, the connection fails rather than sending in the clear.
    StartTls,
    /// `STARTTLS` if offered, plaintext if not.
    ///
    /// For a relay on a trusted network. Never for a user-supplied host: a
    /// downgrade a user cannot see is a downgrade an attacker can arrange.
    StartTlsOpportunistic,
    /// No TLS. Test servers and loopback relays only.
    Plaintext,
}

impl Security {
    /// Is the first byte on the wire encrypted?
    #[must_use]
    pub const fn is_implicit(self) -> bool {
        matches!(self, Self::ImplicitTls)
    }
}

/// Where and how to connect.
#[derive(Debug, Clone)]
pub struct SmtpEndpoint {
    /// The hostname the user supplied. Used for SNI and certificate
    /// verification; never handed to a connector as a name.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The encryption mode.
    pub security: Security,
    /// The name to send in `EHLO`. RFC 5321 §4.1.4 wants a primary host name;
    /// `None` falls back to `lettre`'s default, which is the machine hostname.
    pub ehlo_name: Option<String>,
    /// The budget for the whole conversation.
    pub timeout: Duration,
}

impl SmtpEndpoint {
    /// A submission endpoint: port 587, `STARTTLS` required.
    #[must_use]
    pub fn submission(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 587,
            security: Security::StartTls,
            ehlo_name: None,
            timeout: Duration::from_mins(1),
        }
    }

    /// An SMTPS endpoint: port 465, implicit TLS.
    #[must_use]
    pub fn smtps(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 465,
            security: Security::ImplicitTls,
            ehlo_name: None,
            timeout: Duration::from_mins(1),
        }
    }

    fn client_id(&self) -> ClientId {
        self.ehlo_name
            .clone()
            .map_or_else(ClientId::default, ClientId::Domain)
    }

    /// The pool key: one connection cache entry per host, port and mode.
    #[must_use]
    pub fn pool_key(&self) -> String {
        format!("{}:{}:{:?}", self.host, self.port, self.security)
    }
}

/// One recipient that the server refused, and why.
#[derive(Debug, Clone)]
pub struct RejectedRecipient {
    /// The address, as we sent it.
    pub address: String,
    /// The reply code.
    pub code: Option<u16>,
    /// The enhanced status code.
    pub enhanced: Option<EnhancedStatus>,
    /// The server's text.
    pub message: String,
    /// What `tp_domain::smtp::classify` made of it. This is what decides
    /// whether the lead is suppressed, retried, or left alone.
    pub verdict: Verdict,
}

/// What one send attempt produced.
#[derive(Debug)]
pub struct SendOutcome {
    /// Did the server accept the message for at least one recipient?
    pub accepted: bool,
    /// The final reply code — the one after the terminating dot, when we got
    /// that far.
    pub code: Option<u16>,
    /// The enhanced status of the final reply.
    pub enhanced: Option<EnhancedStatus>,
    /// The final reply text.
    pub message: String,
    /// Where it failed, when it failed.
    pub stage: Stage,
    /// The verdict for the failure, if there was one.
    pub verdict: Option<Verdict>,
    /// Recipients the server took.
    pub accepted_recipients: Vec<String>,
    /// Recipients the server refused, each with its own verdict.
    pub rejected: Vec<RejectedRecipient>,
}

impl SendOutcome {
    /// The queue's question: should this be tried again?
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.verdict
            .as_ref()
            .is_some_and(|verdict| verdict.classification.is_retryable())
    }

    /// The other queue question: should the mailbox stop sending entirely?
    #[must_use]
    pub fn halts_mailbox(&self) -> bool {
        self.verdict
            .as_ref()
            .is_some_and(|verdict| verdict.classification.halts_mailbox())
    }
}

/// Builds connections. Cheap to clone; one per process.
#[derive(Clone)]
pub struct SmtpTransport {
    guard: Arc<EgressGuard>,
    tls: TlsSettings,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SmtpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpTransport").finish_non_exhaustive()
    }
}

impl SmtpTransport {
    /// Build a transport.
    #[must_use]
    pub fn new(guard: Arc<EgressGuard>, tls: TlsSettings, clock: Arc<dyn Clock>) -> Self {
        Self { guard, tls, clock }
    }

    /// Connect, negotiate TLS, and authenticate.
    ///
    /// Every failure short of "the socket never opened" still returns a
    /// transcript, carried on [`ConnectError`]: a rejected `AUTH` is one of the
    /// most common things an operator has to debug, and "authentication failed"
    /// with no `535` line is not a diagnosis.
    pub async fn connect(
        &self,
        endpoint: &SmtpEndpoint,
        credentials: &SmtpCredentials,
    ) -> std::result::Result<SmtpConnection, ConnectError> {
        let started_at = self.clock.now();
        let recorder = new_handle(started_at);
        match tokio::time::timeout(
            endpoint.timeout,
            self.connect_inner(endpoint, credentials, &recorder, started_at),
        )
        .await
        {
            Ok(Ok(connection)) => Ok(connection),
            Ok(Err(error)) => Err(ConnectError {
                transcript: finish_transcript(
                    &recorder,
                    endpoint,
                    None,
                    None,
                    Vec::new(),
                    self.clock.as_ref(),
                ),
                error,
            }),
            Err(_) => Err(ConnectError {
                transcript: finish_transcript(
                    &recorder,
                    endpoint,
                    None,
                    None,
                    Vec::new(),
                    self.clock.as_ref(),
                ),
                error: MailError::Timeout(endpoint.timeout),
            }),
        }
    }

    async fn connect_inner(
        &self,
        endpoint: &SmtpEndpoint,
        credentials: &SmtpCredentials,
        recorder: &TranscriptHandle,
        started_at: chrono::DateTime<Utc>,
    ) -> Result<SmtpConnection> {
        let guarded = self
            .guard
            .connect(Purpose::MailboxMail, &endpoint.host, endpoint.port)
            .await?;
        let peer = guarded.peer;
        let client_id = endpoint.client_id();

        let (mut conn, tls_info) = match endpoint.security {
            Security::ImplicitTls => {
                let tls = self.tls.connect(guarded.stream, &endpoint.host).await?;
                let info = crate::smtp::tls::describe(&tls, true);
                let stream = RecordingStream::new(tls, peer, Arc::clone(recorder));
                let conn =
                    AsyncSmtpConnection::connect_with_transport(Box::new(stream), &client_id)
                        .await
                        .map_err(|err| MailError::Smtp(err.to_string()))?;
                (conn, Some(info))
            }
            Security::Plaintext => {
                let stream = RecordingStream::new(guarded.stream, peer, Arc::clone(recorder));
                let conn =
                    AsyncSmtpConnection::connect_with_transport(Box::new(stream), &client_id)
                        .await
                        .map_err(|err| MailError::Smtp(err.to_string()))?;
                (conn, None)
            }
            Security::StartTls | Security::StartTlsOpportunistic => {
                let required = endpoint.security == Security::StartTls;
                let (socket, upgraded) = self
                    .starttls_phase(guarded.stream, endpoint, recorder, required)
                    .await?;
                if upgraded {
                    let tls = self.tls.connect(socket, &endpoint.host).await?;
                    let info = crate::smtp::tls::describe(&tls, false);
                    let stream = RecordingStream::new(tls, peer, Arc::clone(recorder));
                    let conn =
                        AsyncSmtpConnection::connect_with_transport(Box::new(stream), &client_id)
                            .await
                            .map_err(|err| MailError::Smtp(err.to_string()))?;
                    (conn, Some(info))
                } else {
                    let stream = RecordingStream::new(socket, peer, Arc::clone(recorder));
                    let conn =
                        AsyncSmtpConnection::connect_with_transport(Box::new(stream), &client_id)
                            .await
                            .map_err(|err| MailError::Smtp(err.to_string()))?;
                    (conn, None)
                }
            }
        };

        let capabilities = capabilities_from(recorder);
        let mut exchanges = vec![exchange_from(&drain(recorder), Stage::Connect)];

        if let Some(lettre_credentials) = credentials.to_lettre() {
            let result = conn
                .auth(credentials.mechanisms(), &lettre_credentials)
                .await;
            exchanges.push(exchange_from(&drain(recorder), Stage::Auth));
            if let Err(err) = result {
                conn.abort().await;
                return Err(MailError::Auth(err.to_string()));
            }
        }

        Ok(SmtpConnection {
            conn,
            recorder: Arc::clone(recorder),
            endpoint: endpoint.clone(),
            peer: Some(peer),
            tls: tls_info,
            capabilities,
            exchanges,
            started_at,
            clock: Arc::clone(&self.clock),
        })
    }

    /// Speak the plaintext prologue and, if `STARTTLS` is available, upgrade.
    ///
    /// Returns the socket and whether TLS should now be negotiated on it.
    async fn starttls_phase(
        &self,
        mut socket: TcpStream,
        endpoint: &SmtpEndpoint,
        recorder: &TranscriptHandle,
        required: bool,
    ) -> Result<(TcpStream, bool)> {
        let mut reader = PlainReader::default();

        let (code, _) = reader.read_reply(&mut socket, recorder).await?;
        if !(200..300).contains(&code) {
            return Err(MailError::Smtp(format!("server greeted with {code}")));
        }

        let ehlo = format!("EHLO {}\r\n", endpoint.client_id());
        write_recorded(&mut socket, recorder, ehlo.as_bytes()).await?;
        let (code, lines) = reader.read_reply(&mut socket, recorder).await?;
        if !(200..300).contains(&code) {
            return Err(MailError::Smtp(format!("EHLO refused with {code}")));
        }

        let offers_starttls = lines
            .iter()
            .any(|line| line.to_ascii_uppercase().contains("STARTTLS"));
        if !offers_starttls {
            if required {
                return Err(MailError::Tls(format!(
                    "{} does not offer STARTTLS and the endpoint requires it",
                    endpoint.host
                )));
            }
            return Ok((socket, false));
        }

        write_recorded(&mut socket, recorder, b"STARTTLS\r\n").await?;
        let (code, _) = reader.read_reply(&mut socket, recorder).await?;
        if code != 220 {
            if required {
                return Err(MailError::Tls(format!("STARTTLS refused with {code}")));
            }
            return Ok((socket, false));
        }

        // RFC 3207 §6. Bytes buffered here were sent before the handshake and
        // must not be treated as part of the encrypted session — that is the
        // STARTTLS command-injection bug, and pipelining is not an excuse.
        if !reader.is_drained() {
            return Err(MailError::Tls(
                "the server sent data before the TLS handshake; refusing (RFC 3207 §6)".into(),
            ));
        }
        Ok((socket, true))
    }
}

/// A connect failure that still carries its evidence.
#[derive(Debug)]
pub struct ConnectError {
    /// What went wrong.
    pub error: MailError,
    /// Everything that was said before it did.
    pub transcript: SmtpTranscript,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<ConnectError> for MailError {
    fn from(value: ConnectError) -> Self {
        value.error
    }
}

/// An open, authenticated SMTP session.
///
/// Reusable: `lettre` keeps the connection open, and a mailbox's `lock_key`
/// serialisation upstream guarantees at most one job per mailbox at a time, so
/// a cached connection is never contended (design-backend.md §10.1).
pub struct SmtpConnection {
    conn: AsyncSmtpConnection,
    recorder: TranscriptHandle,
    endpoint: SmtpEndpoint,
    peer: Option<std::net::SocketAddr>,
    tls: Option<TlsInfo>,
    capabilities: Vec<String>,
    exchanges: Vec<Exchange>,
    started_at: chrono::DateTime<Utc>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SmtpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConnection")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("peer", &self.peer)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl SmtpConnection {
    /// The endpoint this session is talking to.
    #[must_use]
    pub fn endpoint(&self) -> &SmtpEndpoint {
        &self.endpoint
    }

    /// The ESMTP capability lines from the last `EHLO`.
    #[must_use]
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// Whether the session is encrypted.
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.conn.is_encrypted()
    }

    /// Is this connection still usable? Sends `NOOP`.
    ///
    /// Called before reusing a pooled connection. A server that dropped an idle
    /// session answers nothing, and finding that out with a `NOOP` is cheaper
    /// than finding it out halfway through `DATA`.
    pub async fn is_alive(&mut self) -> bool {
        if self.conn.has_broken() {
            return false;
        }
        let alive = self.conn.command(Noop).await.is_ok();
        let _ = drain(&self.recorder);
        alive
    }

    /// Send one message.
    ///
    /// Reimplements `AsyncSmtpConnection::send`, recording as it goes:
    ///
    /// 1. `MAIL FROM` with `BODY=8BITMIME` / `SMTPUTF8` when the content needs
    ///    them and the server advertises them. Sending 8-bit content to a
    ///    7-bit-only server produces silent corruption, so a missing capability
    ///    is an error here rather than a gamble.
    /// 2. `RCPT TO` **per recipient**, each rejection classified on its own.
    ///    A batch that loses one address to `550 5.1.1` must still deliver to
    ///    the rest.
    /// 3. `DATA`, then the body, then the terminating dot.
    // The three SMTP phases in one function on purpose: the per-recipient
    // bookkeeping from phase 2 is what phase 3's outcome is built from, and
    // splitting them would mean passing four accumulators across a seam that
    // exists only to satisfy a line count.
    #[allow(
        clippy::too_many_lines,
        reason = "one SMTP conversation; the phases share the accumulators"
    )]
    pub async fn send(&mut self, envelope: &Envelope, body: &[u8]) -> Result<SendOutcome> {
        let mut options = Vec::new();
        if !body.is_ascii() {
            if !self
                .conn
                .server_info()
                .supports_feature(Extension::EightBitMime)
            {
                return Err(MailError::Smtp(
                    "the message needs 8BITMIME and the server does not offer it".into(),
                ));
            }
            options.push(MailParameter::Body(MailBodyParameter::EightBitMime));
        }
        if envelope_has_non_ascii(envelope) {
            if !self
                .conn
                .server_info()
                .supports_feature(Extension::SmtpUtfEight)
            {
                return Err(MailError::Smtp(
                    "the envelope needs SMTPUTF8 and the server does not offer it".into(),
                ));
            }
            options.push(MailParameter::SmtpUtfEight);
        }

        // MAIL FROM.
        let result = self
            .conn
            .command(Mail::new(envelope.from().cloned(), options))
            .await;
        let exchange = exchange_from(&drain(&self.recorder), Stage::MailFrom);
        self.exchanges.push(exchange.clone());
        if result.is_err() {
            self.conn.abort().await;
            return Ok(outcome_from_failure(&exchange, Stage::MailFrom));
        }

        // RCPT TO, one at a time so each rejection is attributable.
        let mut accepted_recipients = Vec::new();
        let mut rejected = Vec::new();
        for recipient in envelope.to() {
            let result = self
                .conn
                .command(Rcpt::new(recipient.clone(), Vec::new()))
                .await;
            let exchange = exchange_from(&drain(&self.recorder), Stage::RcptTo);
            self.exchanges.push(exchange.clone());
            if result.is_ok() {
                accepted_recipients.push(recipient.to_string());
            } else {
                let text = exchange.lines.join(" ");
                let code = exchange.code.and_then(ReplyCode::new);
                let enhanced = EnhancedStatus::find_in(&text);
                rejected.push(RejectedRecipient {
                    address: recipient.to_string(),
                    code: exchange.code,
                    enhanced,
                    message: text.clone(),
                    verdict: tp_domain::smtp::classify::classify(
                        code,
                        enhanced,
                        &text,
                        Stage::RcptTo,
                    ),
                });
            }
        }
        if accepted_recipients.is_empty() {
            self.conn.abort().await;
            let verdict = rejected.first().map(|r| r.verdict.clone());
            return Ok(SendOutcome {
                accepted: false,
                code: rejected.first().and_then(|r| r.code),
                enhanced: rejected.first().and_then(|r| r.enhanced),
                message: rejected
                    .first()
                    .map(|r| r.message.clone())
                    .unwrap_or_default(),
                stage: Stage::RcptTo,
                verdict,
                accepted_recipients,
                rejected,
            });
        }

        // DATA.
        let result = self.conn.command(Data).await;
        let exchange = exchange_from(&drain(&self.recorder), Stage::Data);
        self.exchanges.push(exchange.clone());
        if result.is_err() {
            self.conn.abort().await;
            return Ok(outcome_from_failure(&exchange, Stage::Data));
        }

        // The body and the terminating dot.
        let result = self.conn.message(body).await;
        let exchange = exchange_from(&drain(&self.recorder), Stage::Data);
        self.exchanges.push(exchange.clone());
        let Ok(response) = result else {
            self.conn.abort().await;
            let mut outcome = outcome_from_failure(&exchange, Stage::Data);
            outcome.rejected = rejected;
            return Ok(outcome);
        };
        Ok(SendOutcome {
            accepted: true,
            code: Some(u16::from(response.code())),
            enhanced: EnhancedStatus::find_in(&exchange.lines.join(" ")),
            message: response.message().collect::<Vec<_>>().join(" "),
            stage: Stage::Data,
            verdict: None,
            accepted_recipients,
            rejected,
        })
    }

    /// Close the session politely and take the transcript.
    pub async fn finish(mut self) -> SmtpTranscript {
        if !self.conn.has_broken() {
            let _ = self.conn.command(Quit).await;
            let _ = drain(&self.recorder);
        }
        self.into_transcript()
    }

    /// Take the transcript without sending `QUIT` — for a connection going back
    /// into the pool.
    #[must_use]
    pub fn into_transcript(self) -> SmtpTranscript {
        let mut transcript = finish_transcript(
            &self.recorder,
            &self.endpoint,
            self.peer,
            self.tls.clone(),
            self.exchanges.clone(),
            self.clock.as_ref(),
        );
        transcript.started_at = self.started_at;
        transcript.finished_at = Some(self.clock.now());
        transcript.esmtp_capabilities.clone_from(&self.capabilities);
        transcript
    }

    /// Snapshot the transcript so far, leaving the connection usable.
    ///
    /// This is what a pooled connection records after each send: the session
    /// continues, but the message that just went out gets its own evidence.
    #[must_use]
    pub fn snapshot(&self) -> SmtpTranscript {
        let mut transcript = finish_transcript(
            &self.recorder,
            &self.endpoint,
            self.peer,
            self.tls.clone(),
            self.exchanges.clone(),
            self.clock.as_ref(),
        );
        transcript.started_at = self.started_at;
        transcript.finished_at = Some(self.clock.now());
        transcript.esmtp_capabilities.clone_from(&self.capabilities);
        transcript
    }
}

/// Reads SMTP replies from a plaintext socket, keeping any leftover bytes.
///
/// The leftover is the point: [`PlainReader::is_drained`] is how the STARTTLS
/// phase detects data the server sent before the handshake.
#[derive(Debug, Default)]
struct PlainReader {
    buffer: Vec<u8>,
}

impl PlainReader {
    /// Read one complete reply — a run of `NNN-` continuation lines ending in
    /// an `NNN ` line — returning the code and the text of each line.
    async fn read_reply(
        &mut self,
        socket: &mut TcpStream,
        recorder: &TranscriptHandle,
    ) -> Result<(u16, Vec<String>)> {
        let mut lines: Vec<String> = Vec::new();
        loop {
            while let Some(index) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let rest = self.buffer.split_off(index.saturating_add(1));
                let raw = std::mem::replace(&mut self.buffer, rest);
                let text = String::from_utf8_lossy(&raw)
                    .trim_end_matches(['\r', '\n'])
                    .to_owned();
                let continues = text.as_bytes().get(3).is_some_and(|byte| *byte == b'-');
                lines.push(text);
                if !continues {
                    let code = lines
                        .last()
                        .and_then(|line| line.get(..3))
                        .and_then(|head| head.parse::<u16>().ok())
                        .unwrap_or(0);
                    return Ok((code, lines));
                }
            }
            let mut chunk = [0u8; 1024];
            let read = socket.read(&mut chunk).await.map_err(MailError::Network)?;
            if read == 0 {
                return Err(MailError::Smtp("connection closed mid-reply".into()));
            }
            let fresh = chunk.get(..read).unwrap_or_default();
            record(recorder, true, fresh);
            self.buffer.extend_from_slice(fresh);
            if self.buffer.len() > 64 * 1024 {
                return Err(MailError::Smtp("reply exceeded 64 KiB".into()));
            }
        }
    }

    /// True when nothing arrived that we have not already consumed.
    const fn is_drained(&self) -> bool {
        self.buffer.is_empty()
    }
}

/// Write to the raw socket, recording what was written.
async fn write_recorded(
    socket: &mut TcpStream,
    recorder: &TranscriptHandle,
    bytes: &[u8],
) -> Result<()> {
    socket.write_all(bytes).await.map_err(MailError::Network)?;
    socket.flush().await.map_err(MailError::Network)?;
    record(recorder, false, bytes);
    Ok(())
}

fn record(recorder: &TranscriptHandle, from_server: bool, bytes: &[u8]) {
    let Ok(mut guard) = recorder.lock() else {
        return;
    };
    if from_server {
        guard.observe_server(bytes);
    } else {
        guard.observe_client(bytes);
    }
}

fn drain(recorder: &TranscriptHandle) -> Vec<crate::smtp::transcript::WireLine> {
    recorder
        .lock()
        .map(|mut guard| guard.drain_new())
        .unwrap_or_default()
}

/// The capability lines from the most recent `EHLO`, taken from the wire.
///
/// `lettre`'s `ServerInfo` only keeps the four extensions it models, and the
/// interesting ones for diagnosis — `PIPELINING`, `SIZE 35882577`, a provider's
/// `AUTH` list — are not among them. The wire has all of it.
fn capabilities_from(recorder: &TranscriptHandle) -> Vec<String> {
    let Ok(guard) = recorder.lock() else {
        return Vec::new();
    };
    let mut capabilities = Vec::new();
    for line in guard.lines() {
        if line.direction != crate::smtp::transcript::Direction::Server {
            continue;
        }
        if line.text.starts_with("250") {
            // Drop the code and its separator; keep the keyword and arguments.
            if let Some(rest) = line.text.get(4..) {
                capabilities.push(rest.to_owned());
            }
        } else if line.text.starts_with("220") {
            // A fresh EHLO block follows a greeting or a STARTTLS upgrade; the
            // earlier block described a session that no longer exists.
            capabilities.clear();
        }
    }
    capabilities
}

fn finish_transcript(
    recorder: &TranscriptHandle,
    endpoint: &SmtpEndpoint,
    peer: Option<std::net::SocketAddr>,
    tls: Option<TlsInfo>,
    exchanges: Vec<Exchange>,
    clock: &dyn Clock,
) -> SmtpTranscript {
    // The `Err` arm is a poisoned mutex: a recorder thread panicked mid-write,
    // so the wire log is unusable and the transcript is marked truncated. The
    // timestamp still comes from the injected clock rather than `Utc::now()`,
    // so a frozen-clock test sees a frozen time on this path too.
    let (started_at, wire, truncated) = recorder.lock().map_or_else(
        |_| (clock.now(), Vec::new(), true),
        |guard: std::sync::MutexGuard<'_, Recorder>| {
            (
                guard.started_at(),
                guard.lines().to_vec(),
                guard.truncated(),
            )
        },
    );
    SmtpTranscript {
        started_at,
        finished_at: None,
        host: endpoint.host.clone(),
        port: endpoint.port,
        remote_addr: peer.map(|addr| addr.to_string()),
        tls,
        esmtp_capabilities: Vec::new(),
        wire,
        exchanges,
        truncated,
    }
}

fn outcome_from_failure(exchange: &Exchange, stage: Stage) -> SendOutcome {
    let text = exchange.lines.join(" ");
    let code = exchange.code.and_then(ReplyCode::new);
    let enhanced = EnhancedStatus::find_in(&text);
    SendOutcome {
        accepted: false,
        code: exchange.code,
        enhanced,
        message: text.clone(),
        stage,
        verdict: Some(tp_domain::smtp::classify::classify(
            code, enhanced, &text, stage,
        )),
        accepted_recipients: Vec::new(),
        rejected: Vec::new(),
    }
}

/// Does the envelope need `SMTPUTF8` (RFC 6531)?
fn envelope_has_non_ascii(envelope: &Envelope) -> bool {
    let non_ascii = |address: &Address| !address.to_string().is_ascii();
    envelope.from().is_some_and(non_ascii) || envelope.to().iter().any(non_ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_key_separates_security_modes() {
        let starttls = SmtpEndpoint::submission("smtp.example.com");
        let smtps = SmtpEndpoint::smtps("smtp.example.com");
        assert_ne!(starttls.pool_key(), smtps.pool_key());
    }

    #[test]
    fn non_ascii_envelopes_are_detected() {
        let ascii = Envelope::new(
            Some("amy@acme.com".parse().unwrap()),
            vec!["lead@example.com".parse().unwrap()],
        )
        .unwrap();
        assert!(!envelope_has_non_ascii(&ascii));

        let unicode = Envelope::new(
            Some(Address::new("amy", "acme.com").unwrap()),
            vec![Address::new_dangerous("lead", "exämple.com")],
        )
        .unwrap();
        assert!(envelope_has_non_ascii(&unicode));
    }
}
