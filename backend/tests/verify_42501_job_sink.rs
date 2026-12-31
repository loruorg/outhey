//! VERIFIER — a **real** `42501` from this schema, driven through the real job
//! pipeline into the real `job.last_error` column, then read back exactly as
//! `v1/jobs.rs` reads it.
//!
//! The fix for the config leak was made at the source (`tp-db/src/error.rs`),
//! and the claim attached to it is a two-sided one. Both sides must be measured
//! against **one and the same error object**, or each half can pass against an
//! error the other half never saw:
//!
//! 1. a tenant reading `GET /v1/jobs/{id}` sees no PostgreSQL-authored text, and
//! 2. an operator can still tell *which* GRANT is missing.
//!
//! A redaction that also blinds the log has traded one defect for another, so
//! assertion (2) is not optional garnish.
//!
//! # Why the 42501 here is raised by the schema and not by a fake
//!
//! `tp-db`'s own unit tests use a hand-rolled `DatabaseError`. That pins the
//! mapping, but it cannot show that this *schema* produces the shape the mapping
//! assumes. This file therefore uses `audit_log_entry`'s append-only trigger
//! (`0011_audit_log.sql`), which is one of the two producers the fix's doc
//! comment names — a real `raise … using errcode = '42501'` arriving over the
//! wire as a real `PgDatabaseError`.
//!
//! Note the fixture row deliberately carries a recognisable personal value in
//! `actor_label`. Nothing in this file asserts that value is absent from the
//! *log* — it is allowed there. It asserts the value never reaches the tenant.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use tp_db::DbError;

mod common;

/// A value that must never appear on the tenant's side of the split.
const PERSONAL: &str = "ada@example.com";

// ── capturing what the operator would see ───────────────────────────────────

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("the capture lock is not poisoned"))
            .into_owned()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the capture lock is not poisoned")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Classify the way shipping code does, with a subscriber attached.
fn classify_capturing_logs(error: sqlx::Error) -> (DbError, String) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    let classified = tracing::subscriber::with_default(subscriber, || DbError::from(error));
    (classified, capture.text())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[allow(
    clippy::too_many_lines,
    reason = "102 lines against a limit of 100, and splitting it would cost more than it \
              buys: the whole point of this test is that the wire facts, the operator log \
              and the tenant's view of ONE real 42501 are asserted against each other in \
              one place, on one fixture, in one transaction. Extracting halves would give \
              two tests that each pass while the pair they assert is broken — the failure \
              mode this file exists to rule out. NOT a licence to keep growing it: a \
              genuinely new scenario is a new test, not more lines here.\n\n\
              This lint was already firing before the change that added this attribute — \
              it is a pre-existing failure, not one that change introduced.\n\n\
              WHY THE EARLIER RUN MISSED IT IS STILL OPEN, and the explanation that used \
              to be written here was wrong. It said a run reporting `exit 0` with five \
              `Checking` lines was 'a cache replay over most targets'. Measured: five \
              `Checking` lines is exactly this workspace's five members (tp-db, tp-app, \
              tp-api, outhey, xtask) and is the signature of a COMPLETE \
              `--all-targets` run — 48s of work that does lint this file, verified by \
              deleting this attribute and watching clippy go red on this target. A real \
              replay here prints ZERO or ONE `Checking` line and finishes in ~0.5s. So \
              the `Checking` count cannot support that conclusion, and the likelier \
              cause — a run without `--all-targets`, which never lints a test target at \
              all — was never checked. Do not treat five `Checking` lines as a replay \
              tell; check the elapsed time instead."
)]
async fn a_real_42501_reaches_the_operator_and_never_the_tenant() {
    let ctx = common::ctx_with_database(common::require_database_url());
    let pool = ctx.pool();

    // ── fixture: one audit row whose label is personal data ─────────────────
    // `seq` is unique per workspace, so a per-run value keeps parallel binaries
    // from colliding on it.
    // `action` is constrained to `^[a-z_]+\.[a-z_]+$`, so the row is identified
    // by its own id rather than by a token smuggled into the action name.
    let seq = i64::from(std::process::id())
        .saturating_mul(1_000)
        .saturating_add(7);
    let row_id = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into audit_log_entry \
             (id, workspace_id, seq, actor_kind, action, hash, actor_label) \
         values ($1, null, $2, 'user', 'probe.verify', '\\x00'::bytea, $3)",
    )
    .bind(row_id)
    .bind(seq)
    .bind(PERSONAL)
    .execute(pool)
    .await
    .expect("the audit fixture inserts");

    // ── the subject: the append-only trigger refusing a DELETE ──────────────
    let raw = sqlx::query("delete from audit_log_entry where id = $1")
        .bind(row_id)
        .execute(pool)
        .await
        .expect_err("audit_log_entry is append-only; DELETE must be refused");

    // Pin the wire facts first, so a schema change that stops producing 42501
    // here is a red test rather than a silently vacuous one.
    let db = raw
        .as_database_error()
        .expect("a trigger raise arrives as a database error");
    assert_eq!(
        db.code().as_deref(),
        Some("42501"),
        "the fixture must actually produce insufficient_privilege, or every \
         assertion below is vacuous"
    );
    let server_words = db.message().to_owned();
    assert!(
        server_words.contains("append-only"),
        "the server's own message should be the trigger's prose; got {server_words}"
    );

    let (classified, logs) = classify_capturing_logs(raw);

    // ── half one: the type carries none of the server's words ───────────────
    assert!(
        matches!(classified, DbError::Config(_)),
        "42501 must classify as `Config`; got {classified:?}"
    );
    let rendered = classified.to_string();
    assert!(
        !rendered.contains(&server_words),
        "the server's message reached `DbError`'s Display, which is what the \
         job mappers stringify into `job.last_error`. Got {rendered}"
    );
    assert!(
        !rendered.contains("append-only") && !rendered.contains("audit_log_entry"),
        "no fragment of the server's message, and no internal object name, may \
         appear on the type. Got {rendered}"
    );
    assert!(
        rendered.contains("42501"),
        "the SQLSTATE must survive or the operator cannot classify it. Got {rendered}"
    );

    // ── half two: the operator still gets everything ────────────────────────
    // This is the half a redaction is most likely to have broken silently.
    assert!(
        !logs.is_empty(),
        "the 42501 arm must emit an operator log line; nothing was captured. A \
         fix that redacts the tenant field and drops the log has traded one \
         defect for another"
    );
    assert!(
        logs.contains(&server_words),
        "the operator's log line must carry the server's own message verbatim \
         — that is the only place the refused object is named. Captured:\n{logs}"
    );
    assert!(
        logs.contains("42501"),
        "the log line must carry the SQLSTATE. Captured:\n{logs}"
    );
    assert!(
        logs.contains("tp_audit_log_guard"),
        "`context` names the PL/pgSQL function that raised, and it is the only \
         field that names this trigger. Captured:\n{logs}"
    );
    // `routine` is the discriminator, and until now nothing asserted it: deleting
    // `routine = …` from the log line left every test in the tree green. The rule
    // was corrected in four places and gated in none, which is half a correction —
    // a rule nothing enforces rots back to whatever the next author assumes.
    //
    // Measured, three producers, one session: a missing GRANT is
    // `aclcheck_error` with NO context; an RLS refusal is `ExecWithCheckOptions`
    // with NO context; only a deliberate raise like this one is
    // `exec_stmt_raise`, with context. So `context` separates this case from the
    // other two but CANNOT separate those two from each other — and they want
    // opposite responses. `routine` separates all three.
    assert!(
        logs.contains(r#"routine="exec_stmt_raise""#),
        "the log line must carry `routine`, which is the discriminator between a \
         missing GRANT (aclcheck_error), an RLS refusal (ExecWithCheckOptions) \
         and a guard raising on purpose (exec_stmt_raise). `context` is NOT — it \
         is absent for the first two. If this field has been dropped, an operator \
         reading a 42501 can no longer tell a missing privilege from this schema \
         working correctly. Captured:\n{logs}"
    );

    // ── the tenant-visible sink, for real ───────────────────────────────────
    // This is the exact chain the job handlers use: a `DbError` is stringified
    // into a `JobFailure`, whose `to_json()` becomes the `job.last_error`
    // column, which `v1/jobs.rs:191` assigns to `JobView.error` **verbatim**.
    let failure = tp_db::queue::JobFailure::retryable("database_error", classified.to_string());
    let last_error = failure.to_json();
    let serialised = serde_json::to_string(&last_error).expect("the failure serialises");

    assert!(
        !serialised.contains(&server_words)
            && !serialised.contains("append-only")
            && !serialised.contains("audit_log_entry")
            && !serialised.contains(PERSONAL),
        "this JSON is `job.last_error`, which `v1/jobs.rs` serialises verbatim \
         into `JobView.error` for any principal holding `Permission::JobRead`. \
         It must contain none of the server's words. Got {serialised}"
    );
    assert!(
        serialised.contains("42501"),
        "and it must still name the SQLSTATE, so a tenant reporting the error \
         gives the operator something to search the log for. Got {serialised}"
    );
}
