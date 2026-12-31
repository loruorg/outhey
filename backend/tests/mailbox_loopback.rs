//! Exercise the real connector, stored credentials and probe writes over TLS.
//! The two local servers support authentication and discovery only.

#![allow(clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::io::{self, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Request, StatusCode};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use tp_app::config::TrustedProxy;
use tp_app::services::identity::Registered;
use tp_db::WorkspaceScope;
use tp_db::repo::mailbox::{readiness, reply_ingestion_ready};
use tp_domain::ids::{MailboxId, WorkspaceId};
use uuid::Uuid;

fn tls(dir: &Path) -> Arc<ServerConfig> {
    // The authority lives only for this test. Trust it in the test context
    // without changing the system store or the application's TLS policy.
    let openssl = |args: &str| {
        let status = Command::new("openssl")
            .current_dir(dir)
            .args(args.split_ascii_whitespace())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("install OpenSSL to run the TLS mailbox test");
        assert!(
            status.success(),
            "OpenSSL could not issue the test certificate"
        );
    };
    // Keep the certificate extensions independent of the host's OpenSSL defaults.
    std::fs::write(
        dir.join("ca.cnf"),
        "[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n\
         keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )
    .expect("certificate authority extensions");
    openssl(
        "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=LocalTestCA -config ca.cnf -extensions ca -keyout ca.key -out ca.pem",
    );
    openssl(
        "req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout server.key -out server.csr",
    );
    std::fs::write(
        dir.join("server.ext"),
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n\
         subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n",
    )
    .expect("certificate extensions");
    openssl(
        "x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile server.ext -out server.pem",
    );
    let cert = CertificateDer::from_pem_file(dir.join("server.pem")).expect("certificate");
    let key = PrivateKeyDer::from_pem_file(dir.join("server.key")).expect("private key");
    Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("test identity"),
    )
}

#[derive(Clone, Copy)]
enum Protocol {
    Imap,
    Smtp,
}

struct Server {
    port: u16,
    password: String,
    authenticated: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Server {
    fn start(protocol: Protocol, tls: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback");
        let port = listener.local_addr().expect("server address").port();
        let password = Uuid::now_v7().to_string();
        let authenticated = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let count = Arc::clone(&authenticated);
        let secret = password.clone();
        let worker = thread::spawn(move || {
            for incoming in listener.incoming() {
                if server_stop.load(Ordering::Acquire) {
                    break;
                }
                let socket = incoming.expect("accept local connection");
                serve(socket, &tls, protocol, &secret, &count).expect("local mail protocol");
            }
        });
        Self {
            port,
            password,
            authenticated,
            stop,
            worker: Some(worker),
        }
    }

    fn endpoint(&self) -> Value {
        json!({"host":"127.0.0.1", "port":self.port, "security":"tls",
               "username":"probe", "password":self.password})
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wake the blocking accept even when an earlier assertion failed.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("local mail server");
            }
        }
    }
}

fn serve(
    socket: TcpStream,
    tls: &Arc<ServerConfig>,
    protocol: Protocol,
    password: &str,
    authenticated: &AtomicUsize,
) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    // A reachability check opens TCP and closes it before the TLS exchange.
    if socket.peek(&mut [0])? == 0 {
        return Ok(());
    }
    let connection = ServerConnection::new(Arc::clone(tls)).expect("TLS connection");
    let mut io = BufReader::new(StreamOwned::new(connection, socket));
    let greeting = match protocol {
        Protocol::Imap => "* OK IMAP4rev1 ready\r\n",
        Protocol::Smtp => "220 localhost ESMTP ready\r\n",
    };
    io.get_mut().write_all(greeting.as_bytes())?;
    let mut line = String::new();
    loop {
        io.get_mut().flush()?;
        line.clear();
        match io.read_line(&mut line) {
            Ok(0) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let command = line.trim_end();
        let reply = match protocol {
            Protocol::Imap => imap_reply(command, password, authenticated),
            Protocol::Smtp => smtp_reply(command, password, authenticated).to_owned(),
        };
        io.get_mut().write_all(reply.as_bytes())?;
    }
}

fn imap_reply(line: &str, secret: &str, count: &AtomicUsize) -> String {
    let mut fields = line.split_ascii_whitespace();
    let tag = fields.next().expect("IMAP tag");
    let args =
        |field: Option<&str>, expected| field.is_some_and(|s| s.trim_matches('"') == expected);
    let data = match fields.next() {
        Some("LOGIN") if args(fields.next(), "probe") && args(fields.next(), secret) => {
            count.fetch_add(1, Ordering::Release);
            ""
        }
        Some("LOGIN") => return format!("{tag} NO invalid login\r\n"),
        Some("ID") => "* ID NIL\r\n",
        Some("CAPABILITY") => "* CAPABILITY IMAP4rev1 ID IDLE MOVE SPECIAL-USE\r\n",
        Some("LIST") => "* LIST (\\HasNoChildren) \"/\" INBOX\r\n* LIST (\\Sent) \"/\" Sent\r\n",
        Some("LOGOUT") => "* BYE logging out\r\n",
        _ => return format!("{tag} BAD unsupported command\r\n"),
    };
    format!("{data}{tag} OK completed\r\n")
}

fn smtp_reply(line: &str, secret: &str, count: &AtomicUsize) -> &'static str {
    let mut fields = line.split_ascii_whitespace();
    let command = fields.next().unwrap_or_default().to_ascii_uppercase();
    assert_ne!(command, "MAIL", "a connection test must not send mail");
    match command.as_str() {
        "EHLO" => "250-localhost\r\n250-AUTH PLAIN\r\n250 SIZE 1048576\r\n",
        "AUTH"
            if fields
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("PLAIN")) =>
        {
            let expected = STANDARD.encode(format!("\0probe\0{secret}"));
            if fields.next() != Some(expected.as_str()) || fields.next().is_some() {
                return "535 5.7.8 Invalid login\r\n";
            }
            count.fetch_add(1, Ordering::Release);
            "235 2.7.0 Authenticated\r\n"
        }
        // The SMTP probe checks the authenticated session before it quits.
        "NOOP" => "250 2.0.0 OK\r\n",
        "QUIT" => "221 2.0.0 Closing\r\n",
        _ => "502 5.5.1 Unsupported command\r\n",
    }
}

struct Api {
    app: axum::Router,
    owner: Registered,
}

impl Api {
    async fn request(&self, path: &str, body: Option<Value>, expected: StatusCode) -> Value {
        let session = &self.owner.session;
        let mut request = Request::builder()
            .uri(format!("/api/v1/{path}"))
            .header(
                "x-workspace-id",
                self.owner.workspace_id.as_uuid().to_string(),
            )
            .header("cookie", format!("tp_session={}", session.token.expose()));
        let body = if let Some(input) = body {
            request = request
                .method("POST")
                .header("content-type", "application/json")
                .header("x-csrf-token", &session.csrf_token)
                .header("idempotency-key", Uuid::now_v7().to_string());
            Body::from(input.to_string())
        } else {
            Body::empty()
        };
        let response = tokio::time::timeout(
            Duration::from_secs(30),
            self.app
                .clone()
                .oneshot(request.body(body).expect("request")),
        )
        .await
        .expect("local API timed out")
        .expect("router");
        assert_eq!(response.status(), expected, "{path}");
        let bytes = axum::body::to_bytes(response.into_body(), 512 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("JSON response")
    }

    async fn get(&self, path: &str) -> Value {
        self.request(path, None, StatusCode::OK).await
    }
}

fn check_probe(probe: &Value) {
    assert_eq!(probe["object"], "connection_test");
    let stages = probe["stages"].as_array().expect("probe stages");
    assert_eq!(stages.len(), 8);
    for number in 1..=8 {
        let stage = stages
            .iter()
            .find(|s| s["number"] == number)
            .expect("stage");
        assert_eq!(stage["ran"], number <= 6, "probe stage {number}");
        assert_eq!(stage["ok"], number <= 6, "probe stage {number}");
    }
    assert_eq!(probe["imap"]["reachable"], true, "IMAP reachability");
    assert_eq!(probe["smtp"]["reachable"], true, "SMTP reachability");
}

async fn verify_authentication_gate(ctx: &tp_app::AppCtx, workspace: WorkspaceId, id: &str) {
    let mailbox = MailboxId::parse(id).expect("mailbox id");
    let mut tx = WorkspaceScope::system_for(workspace)
        .begin(ctx.pool())
        .await
        .expect("scoped transaction");
    let gate = readiness(&mut tx, workspace, mailbox)
        .await
        .expect("mailbox readiness")
        .into_iter()
        .find(|row| row.gate_key == "imap_smtp_authenticate")
        .expect("the probe records readiness before a campaign asks for it");
    assert_eq!(gate.outcome, "pass");
    assert!(!gate.blocking);
    assert_eq!(gate.evidence_count, Some(6));
    assert!(gate.evidence["probe_id"].is_string());
    sqlx::query("delete from mailbox_readiness_state where workspace_id=$1 and mailbox_id=$2 and gate_key='imap_smtp_authenticate'")
        .bind(workspace).bind(mailbox).execute(&mut *tx).await.expect("simulate a missing gate");
    assert_eq!(
        reply_ingestion_ready(&mut tx, workspace, mailbox)
            .await
            .expect("restore from probe"),
        Some(true)
    );
    tx.rollback().await.expect("restore initial gate");
}

#[tokio::test]
#[ignore = "requires OUTHEY_TEST_DATABASE_URL and OpenSSL"]
async fn a_private_tls_mailbox_becomes_active_and_can_warm_and_join_a_draft() {
    let dir = tempfile::tempdir().expect("temporary certificate directory");
    let tls = tls(dir.path());
    let imap = Server::start(Protocol::Imap, Arc::clone(&tls));
    let smtp = Server::start(Protocol::Smtp, tls);
    let ctx = common::TestCtx::on(common::require_database_url())
        .with_system_clock()
        .with_config(|config| {
            let policy = &mut config.egress;
            policy.offline_mode = false;
            policy.allow_private = false;
            policy.allow_cidrs = vec![TrustedProxy::parse("127.0.0.1/32").expect("loopback")];
            policy.allow_ports_mail = vec![imap.port, smtp.port];
            policy.extra_ca_bundle = Some(dir.path().join("ca.pem"));
            policy.dns_resolvers = vec!["127.0.0.1:53".parse().expect("local DNS")];
        })
        .build();
    let owner = common::register_owner(&ctx, "localmail").await;
    let api = Api {
        app: tp_api::router(ctx.clone(), None),
        owner,
    };
    let connected = api.request("mailboxes/imap", Some(json!({
        "email": common::unique_email("sender"), "imap":imap.endpoint(), "smtp":smtp.endpoint(),
        "sender_first_name":"Nora", "sender_last_name":"Lee"
    })), StatusCode::CREATED).await;
    assert_eq!(connected["has_credential"], true);
    assert!(connected["connection_test_skipped"].is_null());
    check_probe(&connected["connection_test"]);
    assert_eq!(connected["mailbox"]["status"], "active");
    let id = connected["mailbox"]["id"].as_str().expect("mailbox id");
    verify_authentication_gate(&ctx, api.owner.workspace_id, id).await;
    let path = format!("mailboxes/{id}");

    let retest = api
        .request(
            &format!("{path}/test_connection"),
            Some(json!({"probe_send":false})),
            StatusCode::OK,
        )
        .await;
    check_probe(&retest);
    for server in [&imap, &smtp] {
        assert_eq!(server.authenticated.load(Ordering::Acquire), 2);
        assert!(!connected.to_string().contains(&server.password));
        assert!(!retest.to_string().contains(&server.password));
    }
    let mailbox = api.get(&path).await;
    assert_eq!(mailbox["status"], "active");
    assert!(mailbox["status_reason"].is_null());
    assert_eq!(mailbox["enabled_for_campaigns"], true);
    assert_eq!(mailbox["sending_blockers"], json!([]));

    let warmup = api
        .request(
            &format!("{path}/warmup/enable"),
            Some(json!({})),
            StatusCode::OK,
        )
        .await;
    assert_eq!(warmup["enabled"], true);
    assert!(warmup["pool_id"].is_string());
    assert_eq!(api.get(&format!("{path}/warmup")).await["enabled"], true);
    let draft = api
        .request(
            "campaigns",
            Some(json!({
                "name":"Studio openings", "start_mode":"manual", "mailbox_ids":[id]
            })),
            StatusCode::CREATED,
        )
        .await;
    assert_eq!(draft["status"], "draft");
    let campaign = draft["id"].as_str().expect("campaign id");
    let senders = api.get(&format!("campaigns/{campaign}/senders")).await;
    assert_eq!(senders["mailbox_ids"], json!([id]));
}
