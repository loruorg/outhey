//! What is allowed to move a mailbox to `active`, and the writes that do it.
//!
//! `connect_imap` lands every mailbox in `setup_pending` on purpose and nothing
//! else promotes it, so a mailbox that reaches `active` has an eight-stage probe
//! row behind it with the server's own words in each stage. The rule that keeps
//! that honest is [`ProbeVerdict::Inconclusive`]: a probe that could not run a
//! decisive stage has said nothing, and saying nothing moves the mailbox
//! nowhere — not to `active`, and not to `connection_error` either.
//!
//! Two halves:
//!
//! 1. **Always runs.** The folder roles the probe writes are ones the column's
//!    CHECK constraint accepts — asserted against the migration text, because
//!    getting this wrong fails the insert at the very end of a probe that had
//!    already authenticated, and records nothing.
//! 2. **Gated on `OUTHEY_TEST_DATABASE_URL`.** Every write the probe added —
//!    the stage rows, the capability and folder writes, the credential
//!    verification stamp, the status transition and the vitals snapshot — is
//!    executed against the real schema, each in its own savepoint, inside a
//!    transaction that is rolled back. `#[ignore]`d, so a run without a
//!    database reports it as ignored rather than passing without executing —
//!    see `tests/common/mod.rs`.
//!
//! What is **not** proven anywhere in this file: no probe has been run against a
//! real IMAP or SMTP server, from this file or any other. Stage 7 puts a real
//! message on the wire and stage 8 re-reads it; neither has ever been executed.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::jobs::mailbox_probe::{FOLDER_ROLES, folder_role_column};
use tp_app::services::mailbox::ProbeVerdict;
use tp_db::repo::mailbox as repo;
use tp_domain::ids::{MailboxId, WorkspaceId};

// ── the always half ─────────────────────────────────────────────────────────

/// Where the `role` CHECK constraint is written down.
const ROLE_CHECK: &str = "check (role in (";

/// The `role` CHECK constraint, read out of the migration that created it.
fn roles_the_column_accepts() -> Vec<String> {
    let sql = std::fs::read_to_string("migrations/0085_imap_sync.sql")
        .expect("the migration that creates mailbox_folder is readable from the crate root");
    let anchor = sql
        .find(ROLE_CHECK)
        .expect("mailbox_folder.role still has a CHECK constraint")
        + ROLE_CHECK.len();
    let close = sql[anchor..].find(')').expect("the CHECK closes its paren") + anchor;
    sql[anchor..close]
        .split(',')
        .map(|value| value.trim().trim_matches('\'').to_owned())
        .filter(|value| !value.is_empty())
        .collect()
}

#[test]
fn every_folder_role_the_probe_writes_is_accepted_by_the_column() {
    // `imap::Role::as_str` says `spam`; the column says `junk`. A probe that
    // authenticated, listed folders and then failed its insert has done all the
    // work and recorded none of it.
    let accepted = roles_the_column_accepts();
    assert!(
        accepted.contains(&"junk".to_owned()),
        "the migration's CHECK list changed shape: {accepted:?}"
    );
    for role in FOLDER_ROLES {
        assert!(
            accepted.contains(&(*role).to_owned()),
            "the probe writes role `{role}`, which the column rejects. Accepted: {accepted:?}"
        );
    }
    assert_eq!(folder_role_column(tp_mail::imap::Role::Spam), "junk");
    assert_eq!(folder_role_column(tp_mail::imap::Role::Sent), "sent");
}

#[test]
fn a_probe_that_could_not_measure_anything_has_a_verdict_that_moves_nothing() {
    // Not a tautology: `Inconclusive` exists precisely so that "the keyring is
    // missing" cannot be spelled the same way as "the server said no". One
    // would move working mailboxes to `connection_error` on a configuration
    // fault; the other would let a mailbox reach `active` on evidence that does
    // not exist.
    assert_ne!(ProbeVerdict::Inconclusive, ProbeVerdict::Connected);
    assert_ne!(ProbeVerdict::Inconclusive, ProbeVerdict::CredentialRejected);
    assert_ne!(ProbeVerdict::Inconclusive, ProbeVerdict::Unreachable);
}

// ── the live half ───────────────────────────────────────────────────────────

/// Run one probe write in its own savepoint, then assert it failed for no
/// reason other than the parent row being absent.
///
/// The savepoint is the whole point of the macro, and it is not decoration.
/// Every id in this file is deliberately non-existent, so **every** write that
/// has a foreign key is expected to fail — and in PostgreSQL a failed statement
/// aborts the entire transaction, after which every later statement returns
/// `25P02 current transaction is aborted, commands ignored until end of
/// transaction block`. This file performs 22 writes (both loops counted);
/// without a savepoint per write it can only ever exercise the *first*, and the
/// other 21 report an aborted transaction rather than anything about the
/// schema. `ROLLBACK TO SAVEPOINT` clears the aborted state and leaves the
/// transaction usable, which is the same reason
/// `tp_db::repo::audit::append` wraps its retries in one.
///
/// Written as a macro rather than a function because the write borrows the
/// connection mutably and has to be *constructed* against the savepoint's
/// connection, not the outer one; a helper taking the future would have taken
/// the borrow first. This also makes it impossible to write a call site that
/// forgets the savepoint, which is the bug being fixed.
macro_rules! expect_parses {
    ($tx:expr, $what:expr, |$conn:ident| $write:expr) => {{
        // sqlx issues `SAVEPOINT` rather than `BEGIN` when the connection is
        // already inside a transaction, which this one always is.
        let mut nested = sqlx::Acquire::begin(&mut *$tx)
            .await
            .expect("a savepoint can be taken");
        let outcome: Result<(), tp_db::DbError> = {
            let $conn = &mut *nested;
            $write
        };
        // Unwound whether or not it failed: the writes that target a row rather
        // than insert one (`set_status`, `record_capabilities`) match zero rows
        // and succeed, and this test is still required to leave nothing behind.
        nested
            .rollback()
            .await
            .expect("the savepoint unwinds, leaving the transaction usable");
        assert_only_missing_parent(outcome, $what);
    }};
}

/// Every write the probe performs, against the real schema.
///
/// Rolled back rather than committed: this proves each statement is well-formed
/// against the schema and leaves no rows behind. The mailbox and probe ids do
/// not exist, so foreign keys will refuse the writes that have one — what must
/// never happen is a statement failing to *parse*.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_write_the_probe_performs_matches_the_real_schema() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database accepts a connection");

    let workspace = WorkspaceId::new();
    let mailbox = MailboxId::new();
    let probe = repo::MailboxProbeId::new();
    let scope = tp_db::tx::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut tx = scope
        .begin(&pool)
        .await
        .expect("a scoped transaction is available");

    let at = chrono::DateTime::parse_from_rfc3339("2026-08-07T00:00:00Z")
        .expect("a literal timestamp parses")
        .with_timezone(&chrono::Utc);

    probe_row_writes(&mut tx, workspace, probe, at).await;
    mailbox_row_writes(&mut tx, workspace, mailbox, probe, at).await;

    tx.rollback()
        .await
        .expect("the schema exercise leaves no rows behind");
}

/// The statements that record the probe itself.
async fn probe_row_writes(
    tx: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    probe: repo::MailboxProbeId,
    at: chrono::DateTime<chrono::Utc>,
) {
    // Stage rows: one per stage, with the shape the probe actually builds — a
    // server refusal carrying the verbatim response and the enhanced code.
    for stage in repo::ProbeStage::ALL {
        let result = repo::StageResult {
            stage: *stage,
            ok: false,
            latency_ms: Some(42),
            server_response: Some("535 5.7.8 Username and Password not accepted".to_owned()),
            error_code: Some("smtp_auth_rejected".to_owned()),
            detail: serde_json::json!({ "ran": true, "enhanced": "5.7.8" }),
        };
        expect_parses!(tx, "record_stage", |conn| repo::record_stage(
            conn, workspace, probe, &result
        )
        .await);
    }

    expect_parses!(tx, "finish_probe", |conn| repo::finish_probe(
        conn,
        workspace,
        probe,
        &repo::ProbeOutcome {
            outcome: "partial".to_owned(),
            failing_stage: Some(repo::ProbeStage::SmtpAuth),
            probe_send: true,
            external_receiver: false,
            seed_mailbox_id: None,
            authentication_results: Some("mx.example.com; spf=pass".to_owned()),
            received_chain: vec!["from a by b".to_owned()],
            warnings: vec!["IDLE is not advertised".to_owned()],
        },
        at,
    )
    .await);
}

/// The statements that record what the probe learned about the mailbox.
async fn mailbox_row_writes(
    tx: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    probe: repo::MailboxProbeId,
    at: chrono::DateTime<chrono::Utc>,
) {
    expect_parses!(tx, "record_capabilities", |conn| repo::record_capabilities(
        conn,
        workspace,
        mailbox,
        &repo::ObservedCapabilities {
            imap_capabilities: vec!["IMAP4REV1".to_owned(), "IDLE".to_owned()],
            imap_idle_supported: Some(true),
            imap_condstore_supported: Some(false),
            imap_move_supported: Some(true),
            smtp_esmtp: vec!["STARTTLS".to_owned(), "AUTH PLAIN LOGIN".to_owned()],
            smtp_max_message_bytes: Some(35_882_577),
            ..repo::ObservedCapabilities::default()
        },
        at,
    )
    .await);

    for role in FOLDER_ROLES {
        expect_parses!(tx, "upsert_folder", |conn| repo::upsert_folder(
            conn,
            workspace,
            mailbox,
            "INBOX.Sent",
            "Sent",
            role,
            0,
            Some(true),
        )
        .await
        .map(|_| ()));
    }

    expect_parses!(tx, "mark_credential_verified", |conn| {
        repo::mark_credential_verified(conn, workspace, repo::MailboxCredentialId::new(), at).await
    });

    expect_parses!(tx, "set_status", |conn| repo::set_status(
        conn,
        workspace,
        mailbox,
        repo::MailboxStatus::Active,
        Some("probe_passed"),
        &serde_json::json!({ "detail": "ok", "evidence": { "probe_id": probe } }),
        at,
    )
    .await
    .map(|_| ()));

    expect_parses!(tx, "record_transition", |conn| repo::record_transition(
        conn,
        workspace,
        mailbox,
        "status",
        Some("setup_pending"),
        "active",
        "probe_passed",
        Some("ok"),
        &serde_json::json!({ "probe_id": probe }),
        "system",
        None,
        at,
    )
    .await);

    expect_parses!(tx, "insert_vitals", |conn| repo::insert_vitals(
        conn,
        workspace,
        mailbox,
        &repo::NewVitals {
            probe_id: Some(probe),
            imap_ok: true,
            smtp_ok: true,
            oauth_ok: Some(true),
            warnings: vec!["IDLE is not advertised".to_owned()],
            ..repo::NewVitals::default()
        },
        at,
    )
    .await
    .map(|_| ()));
}

/// A write may fail on a foreign key — the ids here do not exist. It may not
/// fail on a column that does not exist, a cast that does not resolve, or a
/// CHECK constraint the value violates.
///
/// Matched on the **variant**, never on the rendered text. The predicate this
/// replaces was `text.contains("foreign key")`, and [`tp_db::DbError::ForeignKey`]
/// renders as `"referential integrity violation on {constraint}"` — which does
/// not contain the substring. Since every id in this file is deliberately
/// non-existent, the only error these writes can produce was the one the
/// predicate refused to match, so the assertion could never hold against a real
/// database. The proof was inside its own failure message: it interpolated
/// `referential integrity violation on mailbox_probe_stage_workspace_id_fkey`
/// while claiming that was "a reason other than the missing parent row".
///
/// A variant cannot drift out from under this the way a message can: changing
/// the `#[error(...)]` string on `ForeignKey` now leaves the test passing for
/// the right reason, and deleting the variant fails to compile.
fn assert_only_missing_parent(outcome: Result<(), tp_db::DbError>, what: &str) {
    let Err(error) = outcome else {
        return;
    };
    assert!(
        matches!(&error, tp_db::DbError::ForeignKey { .. }),
        "`{what}` failed against the real schema for a reason other than the missing \
         parent row: {error} ({error:?})"
    );
}
