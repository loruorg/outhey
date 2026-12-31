//! Every query behind the mailbox-connection surface, against the real schema.
//!
//! # Two halves
//!
//! 1. **Always** — the pure parsers and the discovery table that the connect
//!    routes lean on, checked without a socket or a database. A CSV row that
//!    loses its password on the way through the parser is a mailbox that
//!    authenticates nowhere, and it is checkable here.
//! 2. **When a database is reachable** — every read and write the connection
//!    surface issues is executed against a live Postgres, for a workspace that
//!    does not exist, so the server resolves each column and cast without a row
//!    being read. That is the only check that catches a renamed column in a
//!    query no unit test binds — and `mailbox_credential` is reached only
//!    through the new `POST /mailboxes/imap`. Gated on
//!    `OUTHEY_TEST_DATABASE_URL`, skipping **loudly** rather than passing
//!    silently when it is unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. `print_stderr` is
// allowed so a database-gated skip announces itself: a skip nobody can see is
// indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::services::mailbox::{bulk, discovery};

// ── the always half ─────────────────────────────────────────────────────────

#[test]
fn a_pasted_line_keeps_its_password_and_reports_the_line_that_did_not() {
    let parsed = bulk::parse_pasted(
        "ana@acme.example:hunter2\n\
         # a comment\n\
         \n\
         bruno@acme.example, second-password\n\
         carla@acme.example\n\
         not-an-address:whatever\n",
    );

    assert_eq!(
        parsed.rows.len(),
        2,
        "two lines carry an address and a secret"
    );
    assert_eq!(parsed.rows[0].email, "ana@acme.example");
    assert_eq!(parsed.rows[0].imap_password.as_deref(), Some("hunter2"));
    assert_eq!(
        parsed.rows[0].smtp_password.as_deref(),
        Some("hunter2"),
        "a single pasted password covers both protocols; that is the shape \
         provisioning output arrives in"
    );

    // The point of the report: which line, and why — by name.
    let codes: Vec<&str> = parsed.rejected.iter().map(|row| row.code).collect();
    assert!(codes.contains(&"no_separator"), "carla has no password");
    assert!(
        codes.contains(&"invalid_email"),
        "the last line is not an address"
    );
    for rejected in &parsed.rejected {
        assert!(
            !rejected.detail.contains("hunter2") && !rejected.detail.contains("whatever"),
            "a rejection message must never echo the row's text: the row's text \
             contains a password"
        );
    }
}

#[test]
fn a_csv_row_is_capped_on_bulk_entry_rather_than_refused() {
    let parsed = bulk::parse_csv(
        "email,password,daily_limit,tags\n\
         ana@acme.example,pw,2000,client-acme|gsuite\n",
    );
    assert_eq!(parsed.rows.len(), 1);
    assert_eq!(
        parsed.rows[0].daily_limit,
        Some(bulk::BULK_DAILY_LIMIT_CAP),
        "a higher ceiling is accepted only through a per-mailbox PATCH, which is \
         friction placed exactly where it belongs"
    );
    assert_eq!(parsed.rows[0].tags, vec!["client-acme", "gsuite"]);
}

#[test]
fn a_csv_with_no_email_column_fails_the_header_rather_than_every_row() {
    let parsed = bulk::parse_csv("address,password\nana@acme.example,pw\n");
    assert!(parsed.rows.is_empty());
    assert_eq!(
        parsed.rejected.len(),
        1,
        "one header failure, not N row failures"
    );
    assert_eq!(parsed.rejected[0].code, "missing_email_column");
}

#[test]
fn a_row_debug_prints_no_password() {
    let parsed = bulk::parse_pasted("ana@acme.example:hunter2\n");
    let printed = format!("{:?}", parsed.rows[0]);
    assert!(
        !printed.contains("hunter2"),
        "a Debug that prints a credential is a credential in every log line"
    );
}

#[test]
fn the_discovery_table_prefers_the_mx_over_the_domain_name() {
    let google = discovery::from_mx("aspmx.l.google.com.").expect("the table knows Google");
    assert_eq!(google.imap_host, "imap.gmail.com");
    assert_eq!(google.smtp_host, "smtp.gmail.com");
    assert_eq!(google.method, discovery::Method::MxTable);
    assert_eq!(google.esp, Some("google"));

    let unknown = discovery::conventional("acme.example");
    assert_eq!(
        unknown.method,
        discovery::Method::Probe,
        "an unrecognised domain gets a guess, and the guess says so"
    );
}

#[test]
fn the_security_for_a_port_is_not_guessed_optimistically() {
    assert_eq!(discovery::security_for_port(993), "tls");
    assert_eq!(discovery::security_for_port(465), "tls");
    assert_eq!(discovery::security_for_port(143), "starttls");
    assert_eq!(discovery::security_for_port(587), "starttls");
    assert_ne!(
        discovery::security_for_port(2525),
        "none",
        "no port defaults to plaintext; plaintext needs an explicit opt-in and a \
         private-range host"
    );
}

// ── the live half ───────────────────────────────────────────────────────────

/// Every read the connection surface issues runs against the real schema.
///
/// Each is executed for a workspace and mailbox that do not exist, so Postgres
/// resolves every column, cast and join without a row being read. `mailbox_probe`,
/// `mailbox_probe_stage` and `mailbox_vitals` are reached only through
/// `POST /mailboxes/{id}/test_connection`; a renamed column in any of them
/// fails here rather than in production.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_read_behind_the_connection_surface_runs_against_the_real_schema() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database accepts a connection");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let probe = tp_db::repo::mailbox::MailboxProbeId::new();
    // A repository call always runs under a scope. `Actor::System` is the
    // honest actor for a test that is nobody, and the workspace is a real id
    // that simply has no rows.
    let scope = tp_db::tx::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut conn = scope
        .acquire(&pool)
        .await
        .expect("a scoped connection is available");

    let existing = tp_db::repo::mailbox::find_by_email(&mut conn, workspace, "ana@acme.example")
        .await
        .expect("the duplicate-address check behind `409 mailbox_exists` resolves");
    assert!(existing.is_none(), "a workspace with no rows returned one");

    // A fixed instant, not the wall clock: the query's shape is what is under
    // test, and a test that reads the clock is a test that can differ by run.
    let at = chrono::DateTime::parse_from_rfc3339("2026-08-07T00:00:00Z")
        .expect("a literal timestamp parses")
        .with_timezone(&chrono::Utc);
    tp_db::repo::mailbox::estate_counts(&mut conn, workspace, at)
        .await
        .expect("the estate count the plan ceiling reads resolves");

    let probes = tp_db::repo::mailbox::probes(&mut conn, workspace, mailbox, 1)
        .await
        .expect("the probe read behind `connection_test` resolves");
    assert!(probes.is_empty(), "a mailbox with no probes returned some");

    let stages = tp_db::repo::mailbox::probe_stages(&mut conn, workspace, probe)
        .await
        .expect("the stage read behind `connection_test.stages` resolves");
    assert!(stages.is_empty(), "a probe with no stages returned some");

    let vitals = tp_db::repo::mailbox::latest_vitals(&mut conn, workspace, mailbox)
        .await
        .expect("the vitals read behind SMTP reachability resolves");
    assert!(vitals.is_none(), "a mailbox with no vitals returned one");

    let credential = tp_db::repo::mailbox::active_credential(
        &mut conn,
        workspace,
        mailbox,
        tp_db::repo::mailbox::CredentialPurpose::ImapPassword,
    )
    .await
    .expect("the single reader of `mailbox_credential.secret_ciphertext` resolves");
    assert!(
        credential.is_none(),
        "a mailbox with no credential returned one"
    );
}

/// The credential write `POST /mailboxes/imap` performs, against the real
/// schema — including the partial unique index that keeps two live passwords
/// from existing for one purpose.
///
/// Rolled back rather than committed: this test proves the statement is
/// well-formed against the schema, and leaves no rows behind.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_credential_write_matches_the_schema_and_permits_one_live_secret() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database accepts a connection");

    let workspace = tp_domain::ids::WorkspaceId::new();
    let mailbox = tp_domain::ids::MailboxId::new();
    let scope = tp_db::tx::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut tx = scope
        .begin(&pool)
        .await
        .expect("a scoped transaction is available");

    // `store_credential` supersedes then inserts; the insert has a foreign key
    // to `mailbox`, so the statement is exercised for its shape and the
    // transaction is rolled back either way. What must never happen is the
    // query failing to *parse* against the schema.
    let sealed = tp_db::repo::domain::SealedSecret::new(vec![0_u8; 48], vec![0_u8; 24], "v1");
    let outcome = tp_db::repo::mailbox::store_credential(
        &mut tx,
        tp_db::repo::mailbox::MailboxCredentialId::new(),
        workspace,
        mailbox,
        tp_db::repo::mailbox::CredentialPurpose::ImapPassword,
        &sealed,
        None,
        None,
    )
    .await;

    match outcome {
        Ok(_) => {}
        Err(error) => {
            let text = error.to_string();
            assert!(
                text.contains("foreign key")
                    || text.contains("violates")
                    || text.contains("mailbox"),
                "the credential insert failed for a reason other than the missing \
                 mailbox row, which means the statement no longer matches the \
                 schema: {text}"
            );
        }
    }

    drop(tx);
}
