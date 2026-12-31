//! The send path against an in-process fake SMTP server.
//!
//! No database and no live SMTP server exist in this environment, so this is
//! the closest thing to a real test of transmission there is: a `TcpListener`
//! on `127.0.0.1:0` running a scripted conversation, driven by the *actual*
//! [`SmtpTransport`] the executor uses, carrying a message built by the *actual*
//! MIME builder and signed by the *actual* DKIM signer.
//!
//! # What is being pinned down
//!
//! `services/send.rs` decides between `mark_sent`, `mark_failed` and
//! `mark_indeterminate` from two observable facts and nothing else:
//!
//! * **which stage** the conversation stopped at, and
//! * **whether the server gave a reply code** at that stage.
//!
//! Those two facts are what `SmtpConnection::send` returns, so they can be
//! tested here without a database. The three cases that matter each get a
//! server that behaves badly on demand:
//!
//! | Test | Server | `stage` | `code` | The executor writes |
//! |---|---|---|---|---|
//! | accept | `250` after the dot | `Data` | `Some(250)` | `mark_sent` |
//! | refuse | `552` after the dot | `Data` | `Some(552)` | `mark_failed` |
//! | drop | closes the socket after the dot | `Data` | `None` | `mark_indeterminate` |
//!
//! **The third row is the whole point.** A dropped socket after the terminating
//! dot means the message may be queued at the far end: retrying puts a second
//! copy in a stranger's inbox and marking it failed under-reports a delivery
//! that happened. `code == None` at `Stage::Data` is the discriminator, and if
//! this test ever goes green with `code == Some(_)` the executor will start
//! reporting a definite failure for an unknown outcome.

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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tp_app::jobs::send_email::send::in_band_refusals;
use tp_domain::smtp::classify::Stage;
use tp_mail::dkim::{SignerOptions, SigningKey, keygen, sign_with_all};
use tp_mail::egress::{EgressGuard, EgressPolicy, StaticResolver};
use tp_mail::lettre;
use tp_mail::mime::{Mailbox, OneClickUnsubscribe, OutboundMessage, mint_message_id};
use tp_mail::smtp::{Security, SmtpEndpoint, SmtpTransport, TlsSettings, password};

// ─── the fake server ────────────────────────────────────────────────────────

/// Where the server should hang up without answering.
///
/// A scripted rudeness. Real servers do all of these — Gmail drops idle
/// sessions mid-`DATA` under load, and a NAT gateway will silently eat the
/// reply to a dot — but none of them do it on request, which is why the fake
/// one has to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropAt {
    /// Never. Finish the conversation politely.
    Never,
    /// After `RCPT TO` is read, before any reply. Nothing was delivered.
    Rcpt,
    /// After the `DATA` command is read, before the `354`.
    DataCommand,
    /// **After the terminating dot is read, before the reply.** The message is
    /// in the server's hands and we will never learn what it did with it.
    TerminatingDot,
}

#[derive(Debug, Clone)]
struct Script {
    greeting: String,
    ehlo: Vec<String>,
    auth: String,
    mail_from: String,
    rcpt_default: String,
    data: String,
    end_of_data: String,
    drop_at: DropAt,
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
            rcpt_default: "250 2.1.5 Ok".into(),
            data: "354 End data with <CR><LF>.<CR><LF>".into(),
            end_of_data: "250 2.0.0 Ok: queued as ABC123".into(),
            drop_at: DropAt::Never,
        }
    }
}

/// Everything the server read, including the message body.
#[derive(Debug, Default)]
struct Seen {
    lines: Vec<String>,
    body: Vec<String>,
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

    /// The message as the server read it, one line per line.
    fn body(&self) -> String {
        self.seen.lock().expect("lock").body.join("\n")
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

        if in_data {
            if trimmed == "." {
                seen.lock().expect("lock").lines.push(trimmed.clone());
                if script.drop_at == DropAt::TerminatingDot {
                    // The rudest thing a server can do, and the reason
                    // `mark_indeterminate` exists: it has the whole message and
                    // we will never know what it did with it.
                    return Ok(());
                }
                in_data = false;
                write
                    .write_all(format!("{}\r\n", script.end_of_data).as_bytes())
                    .await?;
            } else {
                seen.lock().expect("lock").body.push(trimmed);
            }
            continue;
        }

        seen.lock().expect("lock").lines.push(trimmed.clone());
        let upper = trimmed.to_ascii_uppercase();
        let reply = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            script.ehlo.join("\r\n")
        } else if upper.starts_with("AUTH") {
            script.auth.clone()
        } else if upper.starts_with("MAIL FROM") {
            script.mail_from.clone()
        } else if upper.starts_with("RCPT TO") {
            if script.drop_at == DropAt::Rcpt {
                return Ok(());
            }
            script.rcpt_default.clone()
        } else if upper.starts_with("DATA") {
            if script.drop_at == DropAt::DataCommand {
                return Ok(());
            }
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
/// loopback *and* every port outside the mail allowlist, so a transport that
/// reached the fake server without an explicit opt-in would mean the guard is
/// not in the send path.
fn transport_for(addr: SocketAddr) -> SmtpTransport {
    let policy = EgressPolicy {
        allow_ports_mail: vec![addr.port()],
        ..EgressPolicy::permissive_loopback()
    };
    let guard = Arc::new(EgressGuard::new(
        policy,
        Arc::new(StaticResolver::loopback()),
    ));
    SmtpTransport::new(
        guard,
        TlsSettings::webpki().expect("tls settings"),
        Arc::new(tp_domain::clock::SystemClock),
    )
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

fn envelope(to: &str) -> lettre::address::Envelope {
    lettre::address::Envelope::new(
        Some("amy@acme.com".parse().expect("from")),
        vec![to.parse().expect("recipient")],
    )
    .expect("envelope")
}

/// A campaign message with everything the MIME layer can carry: threading
/// headers, an RFC 8058 one-click unsubscribe, both body alternatives.
///
/// **The one-click pair here is supplied by this test, not by the executor.**
/// The executor does emit one now — `SendExecutor::embed_tracking` mints it
/// from `tp_db::crypto::token` whenever `campaign_policy.insert_unsubscribe_header`
/// is set — but reaching that code needs a campaign policy and a lead, which
/// needs Postgres. The URI below is a literal, so these assertions prove the
/// *builder* emits the header correctly and say nothing about the executor's
/// gating; `tests/tracking_embed_urls.rs` and `tests/tracking_embed_body.rs`
/// cover the minting and the resulting bytes.
fn campaign_message() -> (String, OutboundMessage) {
    let message_id = mint_message_id("acme.com");
    let message = OutboundMessage {
        message_id: message_id.clone(),
        from: Some(Mailbox::named("Amy Reyes", "amy@acme.com")),
        to: vec![Mailbox::new("dana@example.com")],
        subject: "Quick question about Northwind".into(),
        text_body: Some("Hi Dana, quick question.\r\n".into()),
        html_body: Some("<p>Hi Dana, quick question.</p>".into()),
        in_reply_to: Some("step1@acme.com".into()),
        references: vec!["root@acme.com".into(), "step1@acme.com".into()],
        unsubscribe: Some(OneClickUnsubscribe {
            https_url: "https://app.example.com/u/6f0b1b6e-0000-4000-8000-000000000000".into(),
            mailto: None,
        }),
        date: Some(1_800_000_000),
        ..OutboundMessage::default()
    };
    (message_id, message)
}

/// The signed bytes, and the selector they were signed with.
fn signed_bytes(message: &OutboundMessage) -> Vec<u8> {
    let raw = message.build().expect("the message must build");
    let generated = keygen::generate_rsa(2048).expect("generate an RSA key");
    let key = SigningKey::rsa_pkcs1("acme.com", "tp1", &generated.private_der).expect("load");
    sign_with_all(&[key], &raw, &SignerOptions::default()).expect("sign")
}

// ─── 1. accept ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_signed_campaign_message_reaches_the_server_and_is_accepted() {
    let server = FakeServer::start(Script::default()).await;
    let transport = transport_for(server.addr);
    let (message_id, message) = campaign_message();
    let body = signed_bytes(&message);

    let mut connection = transport
        .connect(
            &endpoint(server.addr),
            &password("amy@acme.com", "hunter22"),
        )
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope("dana@example.com"), &body)
        .await
        .expect("send");

    // The only road to `mark_sent`.
    assert!(outcome.accepted, "{outcome:?}");
    assert_eq!(outcome.code, Some(250));
    assert_eq!(outcome.stage, Stage::Data);
    assert!(outcome.verdict.is_none());
    assert_eq!(outcome.accepted_recipients, vec!["dana@example.com"]);

    // What the server actually read. Each of these is a deliverability
    // requirement the executor is responsible for, asserted against the bytes
    // on the wire rather than against the builder's return value.
    let seen = server.body();
    assert!(
        seen.contains("DKIM-Signature:"),
        "the message went out unsigned:\n{seen}"
    );
    assert!(seen.contains("d=acme.com"), "{seen}");
    assert!(seen.contains("s=tp1"), "{seen}");
    assert!(
        seen.contains(&format!("Message-ID: <{message_id}>")),
        "the minted id must be the one on the wire:\n{seen}"
    );
    assert!(seen.contains("In-Reply-To: <step1@acme.com>"), "{seen}");
    assert!(seen.contains("<root@acme.com>"), "{seen}");
    assert!(
        seen.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"),
        "RFC 8058 needs both headers or neither means anything:\n{seen}"
    );
    assert!(seen.contains("multipart/alternative"), "{seen}");

    let transcript = connection.finish().await;
    assert!(
        !transcript.looks_unredacted(),
        "a credential reached the transcript:\n{}",
        transcript.render()
    );
    assert!(
        !transcript.render().contains("hunter22"),
        "the password leaked into the evidence"
    );
}

// ─── 2. refuse ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_refusal_after_the_dot_carries_a_code_and_is_therefore_definite() {
    let script = Script {
        end_of_data: "552 5.3.4 Message size exceeds fixed maximum message size".into(),
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);
    let (_, message) = campaign_message();
    let body = signed_bytes(&message);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope("dana@example.com"), &body)
        .await
        .expect("send");

    assert!(!outcome.accepted);
    assert_eq!(outcome.stage, Stage::Data);
    // The discriminator: a code at the post-dot stage means the server read the
    // message and said no. That is a fact, and the executor writes `failed`.
    assert_eq!(
        outcome.code,
        Some(552),
        "a definite refusal must carry its code: {outcome:?}"
    );

    let transcript = connection.into_transcript();
    let failure = transcript.last_failure().expect("a recorded failure");
    assert_eq!(failure.code, Some(552));
    assert_eq!(
        failure.enhanced.as_deref(),
        Some("5.3.4"),
        "the enhanced status is what turns \"rejected\" into a diagnosis"
    );
    assert!(
        transcript.render().contains("Message size exceeds"),
        "the server's own words are the evidence:\n{}",
        transcript.render()
    );
}

#[tokio::test]
async fn a_greylisted_recipient_gets_a_first_retry_in_fifteen_minutes() {
    let server = FakeServer::start(Script {
        rcpt_default: "451 4.7.1 Greylisted".into(),
        ..Script::default()
    })
    .await;
    let transport = transport_for(server.addr);
    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let lead = "dana@example.com";
    let outcome = connection
        .send(&envelope(lead), b"Subject: Test\r\n\r\nTest\r\n")
        .await
        .expect("receive the refusal");
    assert_eq!(outcome.stage, Stage::RcptTo);
    assert_eq!(outcome.code, Some(451));
    assert!(server.body().is_empty());
    let refusals = in_band_refusals(&outcome, lead);
    assert_eq!(refusals.len(), 1);
    let refusal = &refusals[0];
    assert_eq!(refusal.schema.class, "soft");
    assert_eq!(refusal.schema.classified_by, "greylist_pattern");
    assert!(!refusal.schema.suppresses_recipient);
    assert_eq!(refusal.retry_delay_secs(1), Some(900));
    assert_eq!(refusal.retry_delay_secs(2), Some(3600));
    assert_eq!(refusal.retry_delay_secs(6), None);
    let copied = in_band_refusals(&outcome, "other@example.com");
    assert_eq!(copied[0].retry_delay_secs(1), None);
}

#[tokio::test]
async fn a_throttle_at_mail_from_is_definite_non_delivery_and_retryable() {
    let script = Script {
        mail_from: "421 4.7.0 Too many concurrent connections; try again later".into(),
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);
    let (_, message) = campaign_message();
    let body = signed_bytes(&message);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope("dana@example.com"), &body)
        .await
        .expect("send");

    assert!(!outcome.accepted);
    assert_eq!(
        outcome.stage,
        Stage::MailFrom,
        "the body was never offered, so nothing can have been delivered"
    );
    assert_eq!(outcome.code, Some(421));
    let verdict = outcome.verdict.as_ref().expect("a classified verdict");
    assert!(
        verdict.classification.is_retryable(),
        "a 421 is a wait, not a dead send: {verdict:?}"
    );
    assert!(
        !verdict.classification.suppresses_recipient(),
        "our own rate limit must never corrupt the list: {verdict:?}"
    );
    assert!(
        !server.body().contains("DKIM-Signature:"),
        "the body must not have been written after a MAIL FROM refusal"
    );
}

// ─── 3. mid-transaction drop ────────────────────────────────────────────────

#[tokio::test]
async fn a_drop_after_the_terminating_dot_yields_no_code_which_is_the_indeterminate_case() {
    let script = Script {
        drop_at: DropAt::TerminatingDot,
        ..Script::default()
    };
    let server = FakeServer::start(script).await;
    let transport = transport_for(server.addr);
    let (message_id, message) = campaign_message();
    let body = signed_bytes(&message);

    let mut connection = transport
        .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
        .await
        .expect("connect");
    let outcome = connection
        .send(&envelope("dana@example.com"), &body)
        .await
        .expect("the send call itself must return, with the unknown outcome described");

    assert!(
        !outcome.accepted,
        "nothing may be reported as sent without a 2xx: {outcome:?}"
    );
    assert_eq!(
        outcome.stage,
        Stage::Data,
        "the body had been offered when the conversation died"
    );
    // THE assertion this file exists for. `None` here is what makes the
    // executor write `mark_indeterminate` instead of `mark_failed`; a code
    // appearing here would silently turn an unknown outcome into a definite
    // one, and the lead would either be retried (a duplicate) or written off.
    assert_eq!(
        outcome.code, None,
        "the server never answered the dot, so there is no code and no verdict to report: \
         {outcome:?}"
    );

    // The message really did leave this process. That is precisely why the
    // outcome is unknown rather than failed.
    let seen = server.body();
    assert!(
        seen.contains(&format!("Message-ID: <{message_id}>")),
        "the whole message reached the server before it hung up:\n{seen}"
    );
    assert!(
        server.received().iter().any(|line| line == "."),
        "the terminating dot was read by the server: {:?}",
        server.received()
    );

    // And the evidence survives the drop.
    let transcript = connection.into_transcript();
    let rendered = transcript.render();
    assert!(rendered.contains("MAIL FROM:<amy@acme.com>"), "{rendered}");
    assert!(rendered.contains("354"), "{rendered}");
    assert!(
        transcript
            .exchanges
            .iter()
            .any(|exchange| exchange.stage == "data"),
        "the data stage must be recorded even though it never concluded: {:?}",
        transcript.exchanges
    );
}

#[tokio::test]
async fn a_drop_before_the_body_is_offered_is_definite_non_delivery() {
    // The other side of the same coin. The socket died just as rudely, but it
    // died before `DATA`, so the recipient provably has nothing and the
    // executor is free to record a failure and hand the ceiling slot back.
    for (drop_at, expected) in [
        (DropAt::Rcpt, Stage::RcptTo),
        (DropAt::DataCommand, Stage::Data),
    ] {
        let server = FakeServer::start(Script {
            drop_at,
            ..Script::default()
        })
        .await;
        let transport = transport_for(server.addr);
        let (_, message) = campaign_message();
        let body = signed_bytes(&message);

        let mut connection = transport
            .connect(&endpoint(server.addr), &password("amy@acme.com", "pw"))
            .await
            .expect("connect");
        let outcome = connection
            .send(&envelope("dana@example.com"), &body)
            .await
            .expect("send");

        assert!(!outcome.accepted, "{drop_at:?}: {outcome:?}");
        assert_eq!(outcome.stage, expected, "{drop_at:?}");
        assert!(
            server.body().is_empty(),
            "{drop_at:?}: the message body must never have been written"
        );
    }
}

// ─── the header that has to be there ────────────────────────────────────────

#[tokio::test]
async fn a_message_whose_unsubscribe_endpoint_is_not_https_never_reaches_the_wire() {
    // RFC 8058 one-click over plaintext is a URL anyone on the path can replay.
    // The builder refuses it, which is why the executor omits the header rather
    // than emitting a `http:` one — and a refusal here means no send at all,
    // not a send with a silently dropped header.
    let (_, mut message) = campaign_message();
    message.unsubscribe = Some(OneClickUnsubscribe {
        https_url: "http://app.example.com/u/abc".into(),
        mailto: None,
    });
    assert!(
        message.build().is_err(),
        "a plaintext one-click endpoint must not build"
    );
}
