//! The SMTP transcript, end to end, against an in-process fake server.
//!
//! No network beyond loopback and no database. The server is a `TcpListener` on
//! `127.0.0.1:0` running a scripted SMTP conversation, so the tests can assert
//! on things a real server would never do on demand: a `550 5.1.1` for one
//! recipient and a `250` for another in the same envelope, a `421` in the
//! middle of `DATA`, a server that refuses `STARTTLS`.
//!
//! # What is actually being tested
//!
//! design-backend.md §10.1 calls the transcript the product's headline feature.
//! Two properties have to hold every time:
//!
//! 1. **The whole conversation is captured**, including the response lines that
//!    `lettre` collapses into an `Error` with no text.
//! 2. **Credentials never appear in it.** The fake server asserts it *received*
//!    a real base64 credential, so a passing redaction test cannot be passing
//!    because nothing was sent.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. Tests may `expect`,
// index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tp_domain::smtp::classify::Stage;
use tp_mail::egress::{EgressGuard, EgressPolicy, StaticResolver};
use tp_mail::lettre;
use tp_mail::smtp::transcript::Direction;
use tp_mail::smtp::{
    Security, SmtpCredentials, SmtpEndpoint, SmtpTransport, TlsSettings, password,
};

// ─── the fake server ────────────────────────────────────────────────────────

/// How the fake server should answer.
#[derive(Debug, Clone)]
struct Script {
    greeting: String,
    ehlo: Vec<String>,
    auth: String,
    mail_from: String,
    /// Per-recipient replies, matched by substring; the fallback is `250`.
    rcpt: Vec<(String, String)>,
    rcpt_default: String,
    data: String,
    end_of_data: String,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            greeting: "220 fake.test ESMTP outhey-fake".into(),
            ehlo: vec![
                "250-fake.test".into(),
                "250-PIPELINING".into(),
                "250-SIZE 35882577".into(),
                "250-8BITMIME".into(),
                "250-SMTPUTF8".into(),
                "250-AUTH PLAIN LOGIN".into(),
                "250 ENHANCEDSTATUSCODES".into(),
            ],
            auth: "235 2.7.0 Accepted".into(),
            mail_from: "250 2.1.0 Ok".into(),
            rcpt: Vec::new(),
            rcpt_default: "250 2.1.5 Ok".into(),
            data: "354 End data with <CR><LF>.<CR><LF>".into(),
            end_of_data: "250 2.0.0 Ok: queued as ABC123".into(),
        }
    }
}

/// What the fake server saw.
#[derive(Debug, Default)]
struct Seen {
    lines: Vec<String>,
}

struct FakeServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Seen>>,
}

impl FakeServer {
    async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let seen = Arc::new(Mutex::new(Seen::default()));
        let seen_for_task = Arc::clone(&seen);

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let script = script.clone();
                let seen = Arc::clone(&seen_for_task);
                tokio::spawn(async move {
                    let _ = serve(socket, script, seen).await;
                });
            }
        });

        Self { addr, seen }
    }

    fn received(&self) -> Vec<String> {
        self.seen.lock().expect("lock").lines.clone()
    }
}

async fn serve(socket: TcpStream, script: Script, seen: Arc<Mutex<Seen>>) -> std::io::Result<()> {
    let (read_half, mut write) = socket.into_split();
    let mut reader = BufReader::new(read_half);

    write
        .write_all(format!("{}\r\n", script.greeting).as_bytes())
        .await?;

    let mut line = String::new();
    let mut in_data = false;
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        seen.lock().expect("lock").lines.push(trimmed.clone());

        if in_data {
            if trimmed == "." {
                in_data = false;
                write
                    .write_all(format!("{}\r\n", script.end_of_data).as_bytes())
                    .await?;
            }
            continue;
        }

        let upper = trimmed.to_ascii_uppercase();
        let reply = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            script.ehlo.join("\r\n")
        } else if upper.starts_with("AUTH") {
            script.auth.clone()
        } else if upper.starts_with("MAIL FROM") {
            script.mail_from.clone()
        } else if upper.starts_with("RCPT TO") {
            script
                .rcpt
                .iter()
                .find(|(needle, _)| trimmed.contains(needle.as_str()))
                .map_or_else(|| script.rcpt_default.clone(), |(_, reply)| reply.clone())
        } else if upper.starts_with("DATA") {
            in_data = true;
            script.data.clone()
        } else if upper.starts_with("QUIT") {
            write.write_all(b"221 2.0.0 Bye\r\n").await?;
            return Ok(());
        } else if upper.starts_with("NOOP") || upper.starts_with("RSET") {
            "250 2.0.0 Ok".to_owned()
        } else {
            "500 5.5.2 Command unrecognized".to_owned()
        };
        write.write_all(format!("{reply}\r\n").as_bytes()).await?;
    }
}

// ─── harness ────────────────────────────────────────────────────────────────

/// A transport whose egress policy permits exactly this test's loopback port.
///
/// Building it this way is itself part of the test: the default policy refuses
/// loopback *and* refuses every port outside the mail allowlist, so a transport
/// that reached the fake server without an explicit opt-in would mean the guard
/// is not in the connect path.
fn transport_for(addr: SocketAddr) -> Arc<SmtpTransport> {
    let policy = EgressPolicy {
        allow_ports_mail: vec![addr.port()],
        ..EgressPolicy::permissive_loopback()
    };
    let guard = Arc::new(EgressGuard::new(
        policy,
        Arc::new(StaticResolver::loopback()),
    ));
    Arc::new(SmtpTransport::new(
        guard,
        TlsSettings::webpki().expect("tls settings"),
        Arc::new(tp_domain::clock::SystemClock),
    ))
}

fn endpoint(addr: SocketAddr) -> SmtpEndpoint {
    SmtpEndpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
        security: Security::Plaintext,
        ehlo_name: Some("acme.com".into()),
        timeout: Duration::from_secs(10),
    }
}

fn envelope(to: &[&str]) -> lettre::address::Envelope {
    lettre::address::Envelope::new(
        Some("amy@acme.com".parse().expect("from")),
        to.iter()
            .map(|address| address.parse().expect("recipient"))
            .collect(),
    )
    .expect("envelope")
}

const BODY: &[u8] = b"From: Amy <amy@acme.com>\r\n\
To: Lead <lead@example.com>\r\n\
Subject: Quick question\r\n\
Message-ID: <abc@acme.com>\r\n\
\r\n\
Hello there.\r\n";

// ─── tests ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_successful_send_records_the_whole_conversation() {
    let server = FakeServer::start(Script::default()).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(
            &endpoint(server.addr),
            &password("amy@acme.com", "hunter22"),
        )
        .await
        .expect("connect");

    let outcome = connection
        .send(&envelope(&["lead@example.com"]), BODY)
        .await
        .expect("send");
    assert!(outcome.accepted, "{outcome:?}");
    assert_eq!(outcome.code, Some(250));
    assert_eq!(outcome.accepted_recipients, vec!["lead@example.com"]);
    assert!(outcome.rejected.is_empty());

    let transcript = connection.finish().await;
    let rendered = transcript.render();

    for expected in [
        "220 fake.test ESMTP",
        "EHLO acme.com",
        "MAIL FROM:<amy@acme.com>",
        "RCPT TO:<lead@example.com>",
        "DATA",
        "250 2.0.0 Ok: queued as ABC123",
    ] {
        assert!(
            rendered.contains(expected),
            "missing `{expected}` in:\n{rendered}"
        );
    }

    assert!(
        transcript
            .wire
            .iter()
            .any(|line| line.direction == Direction::Client),
        "the client half of the conversation is missing"
    );
    assert!(
        transcript
            .esmtp_capabilities
            .iter()
            .any(|capability| capability.starts_with("SIZE ")),
        "capabilities: {:?}",
        transcript.esmtp_capabilities
    );
    assert_eq!(
        transcript.remote_addr.as_deref(),
        Some(server.addr.to_string().as_str()),
        "the transcript records the pinned address that was actually dialled"
    );
    assert!(transcript.finished_at.is_some());

    let stages: Vec<&str> = transcript
        .exchanges
        .iter()
        .map(|exchange| exchange.stage.as_str())
        .collect();
    assert!(stages.contains(&"mail_from"), "{stages:?}");
    assert!(stages.contains(&"rcpt_to"), "{stages:?}");
    assert!(stages.contains(&"data"), "{stages:?}");
}

#[tokio::test]
async fn credentials_are_sent_but_never_recorded() {
    let server = FakeServer::start(Script::default()).await;
    let transport = transport_for(server.addr);

    let connection = transport
        .connect(
            &endpoint(server.addr),
            &password("amy@acme.com", "hunter22-very-secret"),
        )
        .await
        .expect("connect");
    let transcript = connection.finish().await;
    let rendered = transcript.render();

    // The server really did receive a credential — so a clean transcript is
    // evidence of redaction, not of an AUTH that never happened.
    let received = server.received();
    let auth_line = received
        .iter()
        .find(|line| line.to_ascii_uppercase().starts_with("AUTH "))
        .expect("the server must have received an AUTH command");
    assert!(
        auth_line.split_whitespace().count() >= 3,
        "the AUTH command carried no payload: {auth_line}"
    );

    assert!(
        rendered.contains("AUTH PLAIN <redacted"),
        "the AUTH command must be recorded, redacted:\n{rendered}"
    );
    assert!(
        !rendered.contains("hunter22-very-secret"),
        "the password reached the transcript:\n{rendered}"
    );
    let encoded = auth_line.split_whitespace().nth(2).unwrap_or_default();
    assert!(
        !rendered.contains(encoded),
        "the base64 credential reached the transcript:\n{rendered}"
    );
    assert!(
        !transcript.looks_unredacted(),
        "the transcript's own redaction check failed"
    );
}

#[tokio::test]
async fn a_rejected_recipient_is_classified_and_the_rest_still_send() {
    let script = Script {
        rcpt: vec![(
            "nobody@example.com".into(),
            "550 5.1.1 <nobody@example.com>: Recipient address rejected: User unknown in virtual mailbox table".into(),
        )],
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");

    let outcome = connection
        .send(&envelope(&["nobody@example.com", "real@example.com"]), BODY)
        .await
        .expect("send");

    assert!(
        outcome.accepted,
        "one bad address must not sink the whole envelope: {outcome:?}"
    );
    assert_eq!(outcome.accepted_recipients, vec!["real@example.com"]);
    assert_eq!(outcome.rejected.len(), 1);

    let rejected = &outcome.rejected[0];
    assert_eq!(rejected.address, "nobody@example.com");
    assert_eq!(rejected.code, Some(550));
    assert_eq!(
        rejected
            .enhanced
            .map(|status| status.to_string())
            .as_deref(),
        Some("5.1.1")
    );
    assert!(
        rejected.verdict.classification.suppresses_recipient(),
        "a 5.1.1 must suppress the lead: {:?}",
        rejected.verdict
    );
    assert!(
        !rejected.verdict.classification.suppresses_domain(),
        "5.1.1 is about the mailbox, not the domain"
    );

    let transcript = connection.finish().await;
    assert!(
        transcript
            .render()
            .contains("User unknown in virtual mailbox table"),
        "the diagnostic text is the evidence:\n{}",
        transcript.render()
    );
}

#[tokio::test]
async fn a_sender_block_is_never_treated_as_a_bad_lead() {
    let script = Script {
        rcpt: vec![(
            "lead@example.com".into(),
            "550 5.7.1 [203.0.113.9] Our system has detected an unusual rate of unsolicited mail originating from your IP address.".into(),
        )],
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope(&["lead@example.com"]), BODY)
        .await
        .expect("send");

    assert!(!outcome.accepted);
    let rejected = &outcome.rejected[0];
    assert!(
        !rejected.verdict.classification.suppresses_recipient(),
        "suppressing the lead for our own reputation problem would corrupt the list: {:?}",
        rejected.verdict
    );
}

#[tokio::test]
async fn a_failure_at_mail_from_is_attributed_to_that_stage() {
    let script = Script {
        mail_from: "550 5.7.28 Daily user sending limit exceeded".into(),
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope(&["lead@example.com"]), BODY)
        .await
        .expect("send");

    assert!(!outcome.accepted);
    assert_eq!(outcome.stage, Stage::MailFrom);
    assert_eq!(outcome.code, Some(550));
    let verdict = outcome.verdict.as_ref().expect("a verdict");
    assert!(
        !verdict.classification.suppresses_recipient(),
        "a MAIL FROM rejection is about us, not the recipient: {verdict:?}"
    );
}

#[tokio::test]
async fn a_rejection_after_the_dot_is_captured_with_its_text() {
    let script = Script {
        end_of_data: "552 5.3.4 Message size exceeds fixed maximum message size".into(),
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope(&["lead@example.com"]), BODY)
        .await
        .expect("send");

    assert!(!outcome.accepted);
    assert_eq!(outcome.stage, Stage::Data);
    assert_eq!(outcome.code, Some(552));
    assert!(
        outcome.message.contains("size"),
        "the reason must survive: {outcome:?}"
    );

    let transcript = connection.into_transcript();
    let failure = transcript.last_failure().expect("a recorded failure");
    assert_eq!(failure.code, Some(552));
    assert_eq!(failure.enhanced.as_deref(), Some("5.3.4"));
    assert_eq!(failure.stage, "data");
}

#[tokio::test]
async fn a_rejected_auth_still_yields_a_transcript() {
    let script = Script {
        auth: "535 5.7.8 Username and Password not accepted. Learn more at https://support.google.com/mail/?p=BadCredentials".into(),
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);

    let failure = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "wrong"))
        .await
        .expect_err("a 535 must fail the connect");

    let rendered = failure.transcript.render();
    assert!(
        rendered.contains("535 5.7.8"),
        "\"authentication failed\" without the 535 line is not a diagnosis:\n{rendered}"
    );
    assert!(
        rendered.contains("BadCredentials"),
        "the provider's help link is the most useful part:\n{rendered}"
    );
    assert!(
        !rendered.contains("wrong"),
        "the password leaked:\n{rendered}"
    );
    assert!(matches!(failure.error, tp_mail::MailError::Auth(_)));
}

#[tokio::test]
async fn starttls_required_against_a_server_that_does_not_offer_it_fails_closed() {
    let server = FakeServer::start(Script::default()).await;
    let transport = transport_for(server.addr);
    let endpoint = SmtpEndpoint {
        security: Security::StartTls,
        ..endpoint(server.addr)
    };

    let failure = transport
        .connect(&endpoint, &password("amy@acme.com", "pw"))
        .await
        .expect_err("a required STARTTLS must not silently downgrade");

    assert!(
        matches!(failure.error, tp_mail::MailError::Tls(_)),
        "got {:?}",
        failure.error
    );
    assert!(
        !server
            .received()
            .iter()
            .any(|line| line.to_ascii_uppercase().starts_with("AUTH")),
        "credentials must not be sent over an unencrypted session"
    );
    assert!(
        failure.transcript.render().contains("EHLO"),
        "the transcript still shows how far we got:\n{}",
        failure.transcript.render()
    );
}

#[tokio::test]
async fn the_egress_guard_is_in_the_connect_path() {
    let server = FakeServer::start(Script::default()).await;
    // The default policy: loopback denied, and this port not in the mail
    // allowlist. Both reasons are enough on their own.
    let guard = Arc::new(EgressGuard::new(
        EgressPolicy::default(),
        Arc::new(StaticResolver::loopback()),
    ));
    let transport = SmtpTransport::new(
        guard,
        TlsSettings::webpki().expect("tls"),
        Arc::new(tp_domain::clock::SystemClock),
    );

    let failure = transport
        .connect(&endpoint(server.addr), &SmtpCredentials::None)
        .await
        .expect_err("the guard must refuse loopback under the default policy");
    assert!(
        matches!(failure.error, tp_mail::MailError::Egress(_)),
        "got {:?}",
        failure.error
    );
    assert!(
        server.received().is_empty(),
        "the refusal must happen before a byte is written"
    );
}

#[tokio::test]
async fn a_pooled_connection_reports_whether_it_is_still_alive() {
    let server = FakeServer::start(Script::default()).await;
    let transport = transport_for(server.addr);

    let mut connection = transport
        .connect(&endpoint(server.addr), &SmtpCredentials::None)
        .await
        .expect("connect");
    assert!(
        connection.is_alive().await,
        "a fresh connection answers NOOP"
    );

    let transcript = connection.snapshot();
    assert!(
        !transcript.wire.is_empty(),
        "a snapshot must not clear the recorder"
    );
    assert!(
        connection.is_alive().await,
        "snapshotting must not close it"
    );
}
