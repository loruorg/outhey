//! `DbError` — one error type for the persistence layer.
//!
//! `anyhow` appears only in the binary, `xtask` and tests (design-backend.md
//! §13.1). A library that returns `anyhow::Error` forces every caller to
//! downcast in order to make a decision, and the send path *has* to make
//! decisions: a unique-violation on the outbox means "somebody else already
//! claimed this send" and is not an error at all, while a serialization failure
//! means "retry the whole transaction". Both are `sqlx::Error::Database`
//! underneath. Telling them apart is this type's job.

use std::time::Duration;

/// Everything the persistence layer can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbError {
    /// A query failed for a reason nothing above this layer can act on.
    ///
    /// Never rendered to a user: the HTTP edge maps this to a fixed
    /// `"An internal error occurred."` and logs the real thing against the
    /// request id (design-backend.md §13.3).
    ///
    /// # The Display carries a SQLSTATE, and nothing else from the server
    ///
    /// It used to be the bare string `"database error"`, with the `sqlx::Error`
    /// hanging off it as a `#[source]` — and `to_string()` does not walk a
    /// source chain. Every caller that records a failure as text records
    /// `Display`: [`crate::error::DbError`] reaches
    /// `scheduler_tick.last_error` through `TickError::from`, `job.last_error`
    /// through the job handlers' mappers, and `retention_run.error` through the
    /// retention service. All of them wrote the same five bytes, so a statement
    /// timeout, a server shutdown mid-statement and a function this schema does
    /// not have were one indistinguishable event to an operator, whose only
    /// remaining clue was that `last_duration_ms` happened to equal the
    /// statement budget.
    ///
    /// So the SQLSTATE is in the message — the same choice
    /// [`Self::Serialization`] and [`Self::LockTimeout`] already made, and for
    /// the same reason.
    ///
    /// **`db.message()` is deliberately *not* here.** A SQLSTATE is five
    /// characters from a published appendix and carries no data; server message
    /// text carries row values, as the module's own
    /// [`log_anonymous_integrity_violation`] documents (`Failing row contains
    /// (…)`, `Partition key of the failing row contains (…)`). This variant's
    /// message is written to operator-facing tables and log lines by a dozen
    /// call sites, and a variant whose text can carry a row value is one careless
    /// `with_detail` away from a response body — see the 501 hazard pinned in
    /// `tp-api/src/error.rs`. Adding the code is safe at every one of those
    /// sites; adding the message would not be.
    ///
    /// When there is no SQLSTATE to report — a decode failure, a closed pool —
    /// the parenthesis holds a fixed label authored here, never a string from
    /// the driver or the server.
    #[error("database error ({})", sql_error_kind(.0))]
    Sql(#[source] sqlx::Error),

    /// SQLSTATE `40001` (serialization failure) or `40P01` (deadlock).
    ///
    /// Retryable by construction. [`crate::tx::transaction`] retries it for
    /// you; if it reaches a caller, the retries are already exhausted.
    #[error("transaction conflict (SQLSTATE {sqlstate})")]
    Serialization {
        /// The SQLSTATE that classified it.
        sqlstate: String,
    },

    /// SQLSTATE `55P03` (`lock_not_available`): a statement gave up waiting for
    /// a row lock before `lock_timeout` expired.
    ///
    /// Distinct from [`Self::Serialization`] because the cure is different.
    /// A serialization failure means "your transaction and another one
    /// interleaved badly, run yours again". This means "somebody else is
    /// holding the row and had not let go in time" — nothing about the
    /// statement is wrong, and the honest answer to the client is *later*, not
    /// *never*. The HTTP edge turns it into a `503` with a `Retry-After`; as
    /// [`DbError::Sql`] it was an opaque `500` reading "An internal error
    /// occurred", which is how a queue on `audit_chain_head` came to look like
    /// a broken server.
    #[error("timed out waiting for a database lock (SQLSTATE 55P03)")]
    LockTimeout,

    /// A row that must exist does not.
    ///
    /// Includes "exists but not in this workspace" — RLS filters it out and
    /// the query returns no row, which is exactly the behaviour design-api.md
    /// §1.11 requires: a cross-workspace read is a `404`, never a `403`,
    /// because a `403` confirms the resource exists.
    #[error("{entity} not found")]
    NotFound {
        /// The kind of row, e.g. `"mailbox"`.
        entity: &'static str,
    },

    /// A uniqueness or exclusion constraint refused the write.
    #[error("conflict on {constraint}")]
    Conflict {
        /// The constraint name Postgres reported. Useful, and safe to log.
        constraint: String,
    },

    /// A foreign key pointed at something that is not there.
    #[error("referential integrity violation on {constraint}")]
    ForeignKey {
        /// The constraint name Postgres reported.
        constraint: String,
    },

    /// A check constraint refused the write. Usually a domain bug, not user
    /// input — the domain layer should have rejected it first.
    #[error("check constraint {constraint} refused the write")]
    Check {
        /// The constraint name Postgres reported.
        constraint: String,
    },

    /// Envelope encryption or key handling failed.
    ///
    /// Deliberately opaque: the message must never narrow down what the key
    /// material looks like. Owned by WP-02.
    #[error("{0}")]
    Crypto(String),

    /// The schema is not one this binary can run against.
    ///
    /// # This is the one variant whose `Display` carries the server's own prose
    ///
    /// Stated here rather than left to be discovered. The invariant is usually
    /// written as *no `DbError` variant's `Display` carries server-written text*,
    /// and as a blanket claim that is **false in two places** — a blanket claim
    /// with unstated exceptions being exactly how the previous three audits went
    /// wrong. The two are not equally serious and the test that enumerates them,
    /// `tests::every_db_error_variant_is_classified_for_server_text`, keeps them
    /// in separate categories:
    ///
    /// * [`Self::Conflict`], [`Self::ForeignKey`] and [`Self::Check`] render a
    ///   **constraint name**. Server-supplied, but an identifier this
    ///   repository's own migrations chose, and load-bearing — services branch
    ///   on it. Not derived from any row.
    /// * this variant renders whatever the server said, in the server's words.
    ///
    /// [`MigrationError::Failed`] holds `detail: error.to_string()` from
    /// `sqlx::migrate::MigrateError` (`migrate.rs:313`), and
    /// [`MigrationError::HistoryUnreadable`] does the same at four more sites.
    /// A `MigrateError::Execute` renders the server's own message, so
    /// `DbError::Migration(…).to_string()` can contain PostgreSQL-authored
    /// text.
    ///
    /// **That is deliberate, and it is safe only because of where this variant
    /// can be built.** Every constructor is in [`crate::migrate`], whose public
    /// entry points (`run`, `plan`, `status`) are called from exactly two
    /// places: the `outhey migrate` CLI and the auto-migrate step in
    /// `main.rs`, both of which run before any request is served and neither of
    /// which writes `job.last_error`, `scheduler_tick.last_error` or
    /// `retention_run.error`. No job handler, service or repo can produce it.
    ///
    /// And it is worth having: for a failed migration the database's own message
    /// *is* the entire diagnosis, it goes to an operator's terminal, and there
    /// is no tenant in the room.
    ///
    /// The one route by which this text could have been laundered into a
    /// tenant-visible variant was `v1/billing.rs::db_shape`, which re-wrapped
    /// any unrecognised `DbError`'s `Display` into `Config(String)`. Making
    /// [`Self::Config`] a `&'static str` closed it at the type level; the
    /// reasoning `db_shape` used to carry ("safe because no `DbError` `Display`
    /// carries server text") was **false** for precisely this variant.
    #[error("{0}")]
    Migration(#[from] MigrationError),

    /// A connection could not be obtained inside the acquire timeout.
    #[error("no database connection available within {}s", .waited.as_secs())]
    PoolTimeout {
        /// How long the caller waited.
        waited: Duration,
    },

    /// The database could not be reached at all.
    #[error("cannot reach the database: {detail}")]
    Unreachable {
        /// What the connection attempt reported. Never contains the password:
        /// the DSN is parsed before this is built and only host/port survive.
        detail: String,
    },

    /// Configuration is wrong in a way that cannot produce a working pool.
    ///
    /// # The payload is `&'static str`, and that is the whole safety argument
    ///
    /// This variant's `Display` is `{0}`, so whatever is put in it *is* the
    /// message — and this type's messages reach `job.last_error`, which
    /// `tp-api/src/v1/jobs.rs` serialises verbatim to any principal with
    /// `Permission::JobRead`.
    ///
    /// It used to be `Config(String)`, and every construction site was safe *by
    /// inspection*: one `const`, one authored literal, one `format!` that
    /// deliberately routed the database case away from interpolation, one DSN
    /// parse failure, and one `DbError` re-shaped by `v1/billing.rs::db_shape`.
    /// Inspection is exactly the method that failed here repeatedly — three
    /// separate leak audits were each rigorous about their own sink and silent
    /// about the others — so the payload is now a type that cannot hold the
    /// dangerous thing.
    ///
    /// `&'static str` is the narrowest shape that expresses "authored in this
    /// workspace":
    ///
    /// * `db.message()` and `db.detail()` borrow from a `PgDatabaseError` and
    ///   are **not** `'static`. They no longer type-check here.
    /// * `format!(…)`, `.to_string()` and `.to_owned()` produce `String`. They
    ///   no longer type-check here.
    /// * a `const`, a `static` and a bare literal all coerce. Those are the only
    ///   things that do.
    ///
    /// So the question "can this carry server text" is answered by the compiler
    /// rather than by reading five call sites in four crates. The two sites that
    /// genuinely wanted a dynamic detail — the DSN parse failure in `pool.rs`
    /// and the unreachable non-`Db` billing arm in `jobs/lead_import.rs` — now
    /// log it, which is the split [`log_insufficient_privilege`] and
    /// [`log_anonymous_integrity_violation`] already made twice.
    ///
    /// The escape hatch that remains is `Box::leak`, which nobody reaches for by
    /// accident. A closed enum of reasons would close even that, and was
    /// rejected: the reasons live in four crates (`tp-db`, `tp-app`, `tp-api`),
    /// so the enum would have to be re-exported and every downstream reason
    /// added to `tp-db`, which is more coupling than the residual risk is worth.
    #[error("{0}")]
    Config(&'static str),
    // There is deliberately no `TooManyRetries` variant. Exhausting the retry
    // loop in [`crate::tx`] is not a distinct outcome: the loop returns the
    // **last attempt's own** error, which still carries the SQLSTATE an
    // operator greps for, and [`Self::Serialization`] already documents above
    // that reaching a caller *means* the retries are exhausted. A variant that
    // said only "three attempts all lost" would have to be accepted by
    // [`Self::is_retryable_serialization`] to keep `retention_run.error`
    // classifiable — at which point it would be indistinguishable from
    // `Serialization` to every caller, differing only in its Display text.
    // The variant that used to sit here was constructed on the line after each
    // loop, where control cannot arrive, and matched nowhere.
}

impl DbError {
    /// True when retrying the whole transaction has a real chance of working.
    ///
    /// Only serialization failures and deadlocks qualify. A unique violation is
    /// **not** retryable — it will fail identically forever — and treating it
    /// as retryable is how a queue ends up spinning on a poison row.
    #[must_use]
    pub const fn is_retryable_serialization(&self) -> bool {
        matches!(self, Self::Serialization { .. })
    }

    /// True when the failure is the database being unavailable rather than the
    /// request being wrong. The HTTP edge turns these into `503` with a
    /// `Retry-After`, not `500`.
    #[must_use]
    pub const fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unreachable { .. } | Self::PoolTimeout { .. })
    }

    /// True when the statement lost a race for a lock and nothing about it was
    /// wrong.
    ///
    /// Deliberately **not** folded into [`Self::is_retryable_serialization`].
    /// That predicate drives [`crate::tx::transaction`], which retries the
    /// caller's whole closure; a lock timeout usually means a *contended* row
    /// rather than a conflicting one, and re-running the closure three times
    /// against a row somebody is sitting on turns one slow request into a
    /// slower one. The retry that does help is the narrow one in
    /// [`crate::repo::audit::append`], next to the lock that is known to be
    /// contended on purpose.
    #[must_use]
    pub const fn is_lock_timeout(&self) -> bool {
        matches!(self, Self::LockTimeout)
    }

    /// Build a `NotFound` for an entity name.
    #[must_use]
    pub const fn not_found(entity: &'static str) -> Self {
        Self::NotFound { entity }
    }
}

/// Emit the operator-facing detail for an integrity violation that arrived
/// without a constraint name.
///
/// # Why this is a log line and not a field on the error
///
/// The tempting fix for `constraint: "unknown"` is to carry `db.message()` (or
/// `detail()`) on [`DbError::Check`] and friends. **Do not.** Two reasons, both
/// load-bearing:
///
/// 1. *A field can be rendered; a log line cannot.* `DbError` derives `Debug`
///    and every variant has a `thiserror` `Display`. Both already reach
///    operator-visible strings — and `ApiError`'s `DomainError` arm builds a
///    client-visible `detail` out of `other.to_string()`. A check violation's
///    `DETAIL` famously reads `Failing row contains (…)`, and a `raise`
///    message is whatever the trigger author interpolated. Putting either on
///    the type leaves it one careless `{:?}` or `.to_string()` away from a
///    response body. There is nothing to leak if the value never lands on the
///    type.
/// 2. *The variant shape is load-bearing.* Services match on `constraint`
///    (`starts_with("campaign_")`, `== "verify_too_many_leads"`, …) and around
///    forty call sites build these variants by struct literal. Leaving the
///    shape alone keeps `constraint` — and therefore every client body — exactly
///    what it was.
///
/// So the client keeps today's opaque `500`, and the operator gets the cause
/// against the same request id, in the log.
///
/// # What we log, and why not `routine()`
///
/// `routine()` does **not** name the PL/pgSQL function that raised: for a
/// `raise` it is always the C source routine, `exec_stmt_raise`. Measured
/// against Postgres 17:
///
/// ```text
/// ERROR:  23514: synthetic probe 42
/// CONTEXT:  PL/pgSQL function inline_code_block line 1 at RAISE
/// LOCATION:  exec_stmt_raise, pl_exec.c:3897
/// ```
///
/// The name the operator actually needs is in the `W` (context) field — the
/// procedural-language call stack — which sqlx exposes as
/// `PgDatabaseError::where()`. That is the field that turns "something raised
/// 23514" into "`scheduled_send_guard` line 8 raised it".
///
/// # A raise is not the only nameless 23514
///
/// `no partition of relation "x" found for row` is **also** 23514 and **also**
/// carries no constraint name — it is not a constraint at all. It is
/// distinguishable from a raise by exactly the fields below, measured:
///
/// | field     | PL/pgSQL raise            | missing partition   |
/// |-----------|---------------------------|---------------------|
/// | `context` | `PL/pgSQL function f() …` | absent              |
/// | `routine` | `exec_stmt_raise`         | `ExecFindPartition` |
/// | `table`   | absent                    | the parent table    |
///
/// So both fields earn their place: neither one alone separates the two causes,
/// and telling them apart is the difference between "a guard refused this" and
/// "partition maintenance has fallen behind".
fn log_anonymous_integrity_violation(db: &dyn sqlx::error::DatabaseError) {
    let pg = db.try_downcast_ref::<sqlx::postgres::PgDatabaseError>();
    tracing::warn!(
        sqlstate = db.code().as_deref().unwrap_or("?"),
        // NOT `message`: that name is reserved by tracing for the event's own
        // message and a field called `message` silently displaces it — in the
        // JSON subscriber the two collide on one key.
        db_message = db.message(),
        // `detail` can carry row values, and that is precisely why it is here
        // and not on the error type. Two anonymous shapes reach this line and
        // they differ:
        //
        //   * a PL/pgSQL `raise` has no `DETAIL` unless the author wrote
        //     `using detail = …`;
        //   * "no partition of relation … found for row" (also 23514, also
        //     nameless) always appends
        //     `Partition key of the failing row contains (col) = (value)`.
        //
        // The log is the agreed home for that. The response is not, and the
        // reason the variant stays shapeless is so this string has no route to
        // one.
        detail = pg.and_then(sqlx::postgres::PgDatabaseError::detail),
        // The field that actually names the raising function. Absent fields are
        // skipped by tracing, and for a `raise` most of the rest *are* absent:
        // Postgres only fills `schema`/`table`/`column` in for violations tied
        // to a catalogued object, which an anonymous raise is not. They are
        // logged anyway because a trigger that re-raises a real constraint
        // failure does carry them, and their absence is itself informative.
        context = pg.and_then(sqlx::postgres::PgDatabaseError::r#where),
        routine = pg.and_then(sqlx::postgres::PgDatabaseError::routine),
        schema = pg.and_then(sqlx::postgres::PgDatabaseError::schema),
        table = db.table(),
        column = pg.and_then(sqlx::postgres::PgDatabaseError::column),
        "integrity violation with no constraint name — not a table constraint; \
         see `context` for a PL/pgSQL raise, or `routine=ExecFindPartition` for \
         a missing partition"
    );
}

/// The whole message [`DbError::Config`] carries for SQLSTATE `42501`.
///
/// Authored here, in full, with nothing interpolated. It is a constant rather
/// than a `format!` so that "does this string contain server text" is answered
/// by reading one literal instead of by tracing an argument.
const INSUFFICIENT_PRIVILEGE: &str = "the database role lacks a privilege this query needs (SQLSTATE 42501). The \
     server's own message names the object it refused; that message is in the \
     log line for this request, not here. Check `routine` in that log line \
     first — it separates a missing GRANT (aclcheck_error) from a row-level \
     security refusal (ExecWithCheckOptions) from a guard this schema raises \
     on purpose (exec_stmt_raise) — then the GRANTs in the migration that \
     created the table.";

/// Emit the operator-facing detail for `42501`, `insufficient_privilege`.
///
/// # Why this is a log line and not the error's message
///
/// It **was** the error's message: the arm above built
/// `Config(format!("… ({})", db.message()))`. That is the same mistake
/// [`log_anonymous_integrity_violation`] exists to prevent, except that this
/// one had a *demonstrated* route out rather than a theoretical one, so it is
/// worth writing the route down.
///
/// `DbError::Config`'s `Display` is `#[error("{0}")]`. The job handlers' error
/// mappers build `JobError::…(code, inner.to_string())` from a `DbError` —
/// `jobs/retention.rs`, `jobs/gdpr_erase.rs`, `jobs/export.rs`,
/// `jobs/reply_ingest.rs`, `jobs/webhook_deliver.rs`. That string becomes
/// `job.last_error`, and `tp-api/src/v1/jobs.rs` serialises `job.last_error`
/// **verbatim** into `JobView.error` and into the job history for any principal
/// holding `Permission::JobRead`; `v1/queue.rs` does the same. So a
/// permission-denied raised inside a job put raw PostgreSQL message text into a
/// field a tenant reads.
///
/// Note what that is and is not, because the severity decides how hard to swing
/// and both shapes were measured against this schema on Postgres 17 rather than
/// recalled:
///
/// ```text
/// -- no GRANT on the table
/// ERROR:  42501: permission denied for table probe_leak_nogrant
/// LOCATION:  aclcheck_error, aclchk.c:2843
///
/// -- RLS WITH CHECK refusing a row the role could read
/// ERROR:  42501: new row violates row-level security policy for table "probe_leak_rls"
/// LOCATION:  ExecWithCheckOptions, execMain.c:2199
/// ```
///
/// **Neither carries a `DETAIL` at all** — no `Failing row contains (…)`, no
/// column values, under `VERBOSITY verbose`, including the case where the
/// inserting role *can* read the row it was refused. That is the difference
/// between this and the `23514` that [`log_anonymous_integrity_violation`]
/// handles: a `42501` is refused *before* a row is touched. So what leaked was
/// the name of a database object, and the shape of the deployment around it —
/// schema and infrastructure disclosure, not cross-tenant data disclosure.
/// Real, worth closing, and not an emergency; sized accordingly.
///
/// `detail` is logged below anyway. It was empty in both measurements, absent
/// fields are skipped by tracing, and a future Postgres that starts populating
/// it would be populating it with row values — which is an argument for having
/// the field in the log, and against ever having it on the type.
///
/// The operator loses nothing by this move, and that is the test of it: for a
/// `42501` "which GRANT is missing" is the entire content of the error, and all
/// of it is here, against the same request id as the fixed message the caller
/// gets. This is the split [`log_anonymous_integrity_violation`] made.
///
/// # Not always a missing GRANT, which is why `routine` is logged
///
/// This schema raises `42501` on purpose in at least two places: the
/// append-only trigger on `audit_log_entry` (`0011_audit_log.sql`) refuses an
/// update or delete unless `app.erasure` is `on`, and RLS refuses a bare system
/// scope the workspace insert that `services/identity.rs` documents. A missing
/// GRANT and a guard doing its job are the same SQLSTATE and want opposite
/// responses, and the fixed message above cannot tell them apart — so the field
/// that does is logged. Measured, both producers, same role, same session:
///
/// ```text
/// -- a missing GRANT
/// ERROR:  42501: permission denied for table t_nogrant
/// LOCATION:  aclcheck_error, aclchk.c:2843
///
/// -- RLS refusing on purpose
/// ERROR:  42501: new row violates row-level security policy for table "…"
/// LOCATION:  ExecWithCheckOptions, execMain.c
///
/// -- a trigger refusing on purpose
/// ERROR:  42501: append-only guard refused this
/// CONTEXT:  PL/pgSQL function guard() line 2 at RAISE
/// LOCATION:  exec_stmt_raise, pl_exec.c:3897
/// ```
///
/// **`routine` is the discriminator, not `context`.** This said the opposite
/// until it was measured against all three producers rather than two:
/// `context` is present only for the PL/pgSQL raise, so it separates the
/// trigger from the other two — but RLS and a missing GRANT *both* arrive with
/// no `context`, and they want opposite responses. An operator following the
/// old rule would have read a deliberate RLS refusal as a missing GRANT and
/// gone looking for a privilege to add. `routine` separates all three:
/// `aclcheck_error`, `ExecWithCheckOptions`, `exec_stmt_raise`. `schema`/`table`/`column` are absent from *both* —
/// `aclcheck_error` and `ExecWithCheckOptions` do not call `errtable()`, so
/// unlike a constraint violation there is no structured object name to read and
/// `db_message` is the only place the object is named. They are logged anyway
/// for the reason [`log_anonymous_integrity_violation`] gives: absent fields
/// are skipped by tracing, so they cost nothing, and a producer that does fill
/// them in is worth seeing.
///
/// Note the second shape's message is prose the trigger author wrote, not a
/// server template. One more reason it is not on the error type.
fn log_insufficient_privilege(db: &dyn sqlx::error::DatabaseError) {
    let pg = db.try_downcast_ref::<sqlx::postgres::PgDatabaseError>();
    tracing::error!(
        sqlstate = db.code().as_deref().unwrap_or("42501"),
        // NOT `message`, for the reason spelled out in
        // `log_anonymous_integrity_violation`: tracing reserves that key for
        // the event's own message and the two collide in the JSON subscriber.
        db_message = db.message(),
        // Measured empty for both 42501 shapes on Postgres 17 (see above), and
        // logged regardless: if a future server starts filling it in, what it
        // fills it in with is row values, and the log is the agreed home for
        // those. The error type is not.
        detail = pg.and_then(sqlx::postgres::PgDatabaseError::detail),
        context = pg.and_then(sqlx::postgres::PgDatabaseError::r#where),
        routine = pg.and_then(sqlx::postgres::PgDatabaseError::routine),
        schema = pg.and_then(sqlx::postgres::PgDatabaseError::schema),
        table = db.table(),
        column = pg.and_then(sqlx::postgres::PgDatabaseError::column),
        "insufficient privilege — the application role was refused this \
         operation. Read `routine` before adding a GRANT: `aclcheck_error` is a \
         genuinely missing privilege, while `ExecWithCheckOptions` (RLS) and \
         `exec_stmt_raise` (the audit-log trigger) are this schema refusing on \
         purpose. `context` does not separate them — it is set only for the \
         trigger — and `schema`/`table`/`column` are absent from all three, so \
         `db_message` is the only place the object is named"
    );
}

/// What to put in [`DbError::Sql`]'s message so an operator can tell two
/// database failures apart.
///
/// Returns the SQLSTATE when the server reported one, and otherwise a fixed
/// label naming the kind of driver-side failure. **Every string this can
/// produce is either a five-character SQLSTATE or a literal written here.**
/// Nothing from `db.message()`, `db.detail()` or a `BoxDynError`'s own
/// `Display` is admitted: those carry row values, and this value is written to
/// `scheduler_tick.last_error`, `retention_run.error` and `job.last_error`.
///
/// Most of the interesting failures land in the first arm anyway. The three
/// this was written for — `57014` (statement timeout), `57P01` (the server
/// shut the connection down under a running statement) and `42883`/`42P01` (a
/// function or table this schema does not have) — all report a SQLSTATE, and
/// before this they were the same message. The rest of the match exists so the
/// parenthesis is never empty and never guesses.
fn sql_error_kind(error: &sqlx::Error) -> String {
    // Note which variants cannot arrive here: `From<sqlx::Error>` above sends
    // `Io` to `Unreachable`, `PoolTimedOut` to `PoolTimeout` and `RowNotFound`
    // to `NotFound`, so they never become `Sql`. They are listed anyway rather
    // than left to the fallback, because that routing is one edit away from
    // changing and a wrong label is worse than a coarse one.
    let label = match error {
        sqlx::Error::Database(db) => {
            return db.code().map_or_else(
                || "no SQLSTATE reported".to_owned(),
                |code| format!("SQLSTATE {code}"),
            );
        }
        sqlx::Error::Io(_) => "connection i/o",
        sqlx::Error::Tls(_) => "tls handshake",
        sqlx::Error::Protocol(_) => "wire protocol",
        sqlx::Error::RowNotFound => "no rows",
        sqlx::Error::TypeNotFound { .. } => "type not found",
        sqlx::Error::ColumnIndexOutOfBounds { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::Decode(_) => "column decode",
        sqlx::Error::Encode(_) => "parameter encode",
        sqlx::Error::PoolTimedOut => "pool timeout",
        sqlx::Error::PoolClosed => "pool closed",
        sqlx::Error::WorkerCrashed => "driver worker crashed",
        sqlx::Error::Configuration(_) | sqlx::Error::InvalidArgument(_) => "driver misuse",
        // `sqlx::Error` is `#[non_exhaustive]` and one of its variants is
        // feature-gated, so this arm is required rather than lazy.
        _ => "unclassified",
    };
    label.to_owned()
}

/// Classify a raw sqlx error into something callers can branch on.
///
/// This is the single place SQLSTATE strings are interpreted. Codes are from
/// the PostgreSQL error-code appendix, class 23 (integrity constraint
/// violation) and class 40 (transaction rollback).
impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::RowNotFound => {
                // Callers that care about the entity name construct
                // `NotFound { entity }` themselves; this is the fallback for a
                // `fetch_one` that came back empty.
                Self::NotFound { entity: "row" }
            }
            sqlx::Error::PoolTimedOut => Self::PoolTimeout {
                waited: Duration::ZERO,
            },
            sqlx::Error::Io(io) => Self::Unreachable {
                detail: io.kind().to_string(),
            },
            sqlx::Error::Database(db) => {
                let named = db.constraint();
                let constraint = named.unwrap_or("unknown").to_owned();
                let code = db.code();
                // An integrity violation with no constraint name did not come
                // from a table constraint, so there is nothing in the error a
                // caller can look up. Three things reach here — a PL/pgSQL
                // `raise … using errcode`, `no partition of relation … found
                // for row`, and `updated partition constraint for default
                // partition … would be violated by some row` — and the log line
                // is the only place they are told apart.
                //
                // Only the anonymous case is logged. A *named* violation is
                // already self-describing, and 23505 in particular is routine
                // control flow on the send path, so logging it would be noise.
                if named.is_none() && matches!(code.as_deref(), Some("23505" | "23503" | "23514")) {
                    log_anonymous_integrity_violation(&**db);
                }
                match code.as_deref() {
                    Some(code @ ("40001" | "40P01")) => Self::Serialization {
                        sqlstate: code.to_owned(),
                    },
                    // 55P03 lock_not_available. Class 55 is "object not in
                    // prerequisite state", not class 40, so it never reached
                    // the arm above and fell through to `Sql` — an opaque 500.
                    Some("55P03") => Self::LockTimeout,
                    Some("23505") => Self::Conflict { constraint },
                    Some("23503") => Self::ForeignKey { constraint },
                    Some("23514") => Self::Check { constraint },
                    // 42501 is insufficient_privilege. With forced RLS and a
                    // non-owner application role this is usually a missing
                    // GRANT, which is a deployment problem worth naming — but
                    // this schema also raises it *deliberately*, so the message
                    // stays neutral about which happened and
                    // [`log_insufficient_privilege`] carries the fields that
                    // separate them.
                    //
                    // The server's own text used to be interpolated here. It is
                    // now logged instead, for the reason that whole function
                    // documents: this variant's `Display` reaches
                    // `job.last_error`, which the API serialises verbatim to a
                    // tenant.
                    Some("42501") => {
                        log_insufficient_privilege(&**db);
                        Self::Config(INSUFFICIENT_PRIVILEGE)
                    }
                    _ => Self::Sql(error),
                }
            }
            _ => Self::Sql(error),
        }
    }
}

/// Why the schema and the binary do not agree.
///
/// Each variant is a distinct operator situation with a distinct fix, so each
/// gets its own message rather than one "migration error" with a string in it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MigrationError {
    /// The database has migrations this binary does not know about.
    #[error(
        "the database schema is newer than this binary (database is at {db_version}, \
         this binary embeds up to {binary_version}).\n\n  \
         You have downgraded. A newer schema may contain columns and constraints this \
         build does not understand, and writing to it could corrupt data.\n\n  \
         Fix: run the newer image, or restore the backup taken before the upgrade."
    )]
    DatabaseAhead {
        /// Highest version applied in the database.
        db_version: i64,
        /// Highest version embedded in this binary.
        binary_version: i64,
    },

    /// Migrations are pending and this process was told not to apply them.
    #[error(
        "{count} migration{} pending and TP_AUTO_MIGRATE is false.\n\n  \
         Pending: {versions}\n\n  \
         Fix: run `outhey migrate`, then start this process again.",
        if *count == 1 { " is" } else { "s are" }
    )]
    Pending {
        /// How many migrations have not been applied.
        count: usize,
        /// Their versions, comma separated.
        versions: String,
    },

    /// An applied migration's checksum no longer matches the embedded file.
    #[error(
        "migration {version} ({description}) has been edited after it was applied.\n\n  \
         The database ran one version of this file; this binary embeds a different one. \
         Continuing would leave the schema in a state neither version describes.\n\n  \
         Fix: revert the edit to backend/migrations, and express the change as a new \
         migration. Migrations are forward-only by design (design-backend.md §6.3)."
    )]
    ChecksumMismatch {
        /// The migration version whose checksum changed.
        version: i64,
        /// Its description, from the file name.
        description: String,
    },

    /// sqlx itself failed while applying.
    #[error("migration {version} failed: {detail}")]
    Failed {
        /// Which migration was being applied.
        version: i64,
        /// What the database said.
        detail: String,
    },

    /// The advisory lock could not be taken.
    #[error(
        "another process is applying migrations and has held the lock for more than {}s.\n\n  \
         Fix: wait for it, or if you are certain nothing else is running, check for a \
         stuck connection with `select * from pg_locks where locktype = 'advisory'`.",
        .waited.as_secs()
    )]
    LockTimeout {
        /// How long this process waited for the lock.
        waited: Duration,
    },

    /// The migration tracking table could not be read.
    #[error("cannot read the migration history: {0}")]
    HistoryUnreadable(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `DatabaseError` that reports a SQLSTATE and a message shaped like the
    /// ones that actually leak.
    ///
    /// The message deliberately contains a row value, because the property
    /// under test is that [`DbError::Sql`]'s `Display` takes the five-character
    /// code and *nothing else* from the server.
    #[derive(Debug)]
    struct FakeDbError {
        code: Option<&'static str>,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(FakeDbError::MESSAGE)
        }
    }

    impl std::error::Error for FakeDbError {}

    impl FakeDbError {
        /// Modelled on a real one: `0207`'s missing-partition case measured on
        /// this schema puts a partition key value into `DETAIL`.
        const MESSAGE: &'static str =
            "canceling statement; Failing row contains (ada@example.com, 2035-01-01)";
    }

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            FakeDbError::MESSAGE
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            self.code.map(std::borrow::Cow::Borrowed)
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn sql_error_with_code(code: Option<&'static str>) -> DbError {
        DbError::Sql(sqlx::Error::Database(Box::new(FakeDbError { code })))
    }

    #[test]
    fn an_opaque_sql_error_names_its_sqlstate_and_nothing_else_from_the_server() {
        // The divergence this fixes: every `DbError::Sql` rendered as the same
        // five bytes, because the `sqlx::Error` is a `#[source]` and
        // `to_string()` does not walk a source chain. A statement timeout, a
        // server shutdown and a missing function were one event to an operator
        // reading `scheduler_tick.last_error` or `retention_run.error`.
        assert_eq!(
            sql_error_with_code(Some("57014")).to_string(),
            "database error (SQLSTATE 57014)"
        );
        assert_eq!(
            sql_error_with_code(Some("42883")).to_string(),
            "database error (SQLSTATE 42883)",
            "two different failures must not render identically; that was the \
             whole finding"
        );
    }

    #[test]
    fn the_sql_display_never_carries_server_message_text() {
        // The reason the fix is a SQLSTATE and not `db.message()`. This string
        // is written to `scheduler_tick.last_error`, `retention_run.error` and
        // `job.last_error` by a dozen call sites, and those are read by
        // operators and, one careless `with_detail` away, by clients. A code
        // from a published appendix carries no data. Server text carries rows.
        let rendered = sql_error_with_code(Some("57014")).to_string();
        assert!(
            !rendered.contains("ada@example.com") && !rendered.contains("Failing row"),
            "the server's own message must not reach the Display of this \
             variant. Got {rendered}"
        );
        // Note deliberately *not* asserted: `Debug`. `DbError` derives it and
        // the `#[source]` renders in full, which was true before this change
        // and is documented above `log_anonymous_integrity_violation`. The
        // guarantee here is about `Display`, which is what gets recorded.
    }

    #[test]
    fn a_permission_denied_keeps_the_servers_words_out_of_the_message() {
        // 42501 was the one arm that interpolated `db.message()`, and
        // `Config`'s Display is `{0}` — so whatever it held *was* the message.
        // That matters because this type's messages are not only operator-
        // facing: the job handlers' mappers turn a `DbError` into
        // `JobError::…(code, inner.to_string())`, and `tp-api/src/v1/jobs.rs`
        // serialises the resulting `job.last_error` verbatim to any principal
        // holding `Permission::JobRead`. A permission-denied inside a job put
        // `permission denied for table …` — the name of an internal database
        // object, measured — into a tenant-readable field.
        let error = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
            code: Some("42501"),
        })));
        assert!(
            matches!(error, DbError::Config(_)),
            "42501 must still classify as `Config`: it is a deployment problem, \
             `pool.rs` and `scheduler/lock.rs` put their own deployment problems \
             in the same variant, and `v1/billing.rs::db_shape` preserves the \
             shape. Only the payload changed. Got {error:?}"
        );

        let rendered = error.to_string();
        assert!(
            !rendered.contains(FakeDbError::MESSAGE)
                && !rendered.contains("ada@example.com")
                && !rendered.contains("Failing row"),
            "the server's own message must not reach this variant's Display; it \
             belongs in `log_insufficient_privilege`, which is where an operator \
             reads it. Got {rendered}"
        );
        assert!(
            rendered.contains("42501"),
            "and the SQLSTATE must survive, or an operator cannot tell a missing \
             GRANT from any other `Config` failure — which is the diagnosis this \
             error exists to deliver, and the whole reason the raw text was \
             tempting. Got {rendered}"
        );
    }

    #[test]
    fn no_sqlstate_this_match_handles_renders_the_servers_message() {
        // The invariant that actually protects `job.last_error`, asserted
        // across the whole match rather than one arm at a time.
        // `From<sqlx::Error>` is where the next arm will be added, and the
        // tempting shape for a new arm is exactly the one 42501 had:
        // interpolate `db.message()`, because it reads well in a terminal. It
        // reads well in a tenant's HTTP response too.
        //
        // Every code below is one this match names, plus the three `Sql`
        // fall-throughs `sql_error_kind` was written for.
        for code in [
            "40001", "40P01", "55P03", "23505", "23503", "23514", "42501", "57014", "57P01",
            "42883",
        ] {
            let rendered = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
                code: Some(code),
            })))
            .to_string();
            assert!(
                !rendered.contains("ada@example.com")
                    && !rendered.contains("Failing row")
                    && !rendered.contains(FakeDbError::MESSAGE),
                "SQLSTATE {code} put server message text into a `DbError` \
                 Display. That string is written to `retention_run.error`, \
                 `scheduler_tick.last_error` and `job.last_error`, and the last \
                 of those is served verbatim to tenants. Got {rendered}"
            );
        }
    }

    #[test]
    fn a_sql_error_with_no_sqlstate_says_so_rather_than_guessing() {
        assert_eq!(
            sql_error_with_code(None).to_string(),
            "database error (no SQLSTATE reported)"
        );
        // The non-database variants get a fixed label authored in this file.
        // `WorkerCrashed` is the one every unit test in the tree reaches for.
        assert_eq!(
            DbError::Sql(sqlx::Error::WorkerCrashed).to_string(),
            "database error (driver worker crashed)"
        );
        assert_eq!(
            DbError::Sql(sqlx::Error::PoolClosed).to_string(),
            "database error (pool closed)"
        );
    }

    #[test]
    fn classification_still_reads_the_sqlstate_from_the_source_not_the_message() {
        // Guards against a "simplification" that parsed the new Display back
        // out instead of asking the driver. `55P03` must still become
        // `LockTimeout` and `40001` must still become `Serialization`, both
        // built by `From<sqlx::Error>` from `db.code()`.
        let lock = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
            code: Some("55P03"),
        })));
        assert!(lock.is_lock_timeout(), "got {lock:?}");
        let conflict = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
            code: Some("40001"),
        })));
        assert!(conflict.is_retryable_serialization(), "got {conflict:?}");
    }

    #[test]
    fn a_lock_timeout_is_its_own_class_and_not_a_serialization_failure() {
        // 55P03 used to fall through to `Sql`, which the edge answers with a
        // fixed "An internal error occurred." 500. It is the error a writer
        // gets when it loses its turn in the queue for `audit_chain_head`, and
        // "come back in a second" is both true and actionable where the 500 was
        // neither. Catches: deleting the 55P03 arm in `From<sqlx::Error>`.
        assert!(DbError::LockTimeout.is_lock_timeout());
        assert!(!DbError::LockTimeout.is_retryable_serialization());
        assert!(
            !DbError::LockTimeout.is_unavailable(),
            "the database answered; it is a contended row, not a dead server, and the \
             job runners branch on is_unavailable to decide whether to give up"
        );
        assert!(
            !DbError::Serialization {
                sqlstate: "40001".to_owned()
            }
            .is_lock_timeout(),
            "tx::transaction retries serialization failures; folding lock timeouts in \
             would re-run whole closures against a row somebody is sitting on"
        );
    }

    #[test]
    fn only_serialization_failures_are_retryable() {
        assert!(
            DbError::Serialization {
                sqlstate: "40001".to_owned()
            }
            .is_retryable_serialization()
        );
        assert!(
            !DbError::Conflict {
                constraint: "scheduled_send_unique".to_owned()
            }
            .is_retryable_serialization(),
            "a unique violation will fail identically forever; retrying it spins"
        );
        assert!(!DbError::not_found("mailbox").is_retryable_serialization());
    }

    #[test]
    fn unavailability_is_distinguished_from_a_bad_request() {
        assert!(
            DbError::Unreachable {
                detail: "connection refused".to_owned()
            }
            .is_unavailable()
        );
        assert!(
            DbError::PoolTimeout {
                waited: Duration::from_secs(10)
            }
            .is_unavailable()
        );
        assert!(!DbError::not_found("lead").is_unavailable());
    }

    // ── the whole-type invariant, enumerated ────────────────────────────────

    /// What a variant's `Display` is allowed to contain.
    ///
    /// Three categories, not two. The first draft of this test had two — "carries
    /// server text" and "does not" — and it failed on `Conflict`, correctly: the
    /// blanket claim *no `DbError` variant's `Display` carries server-written
    /// text* is strictly false, and it is false in two different ways that want
    /// different answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Carries {
        /// Nothing from the server at all. Literals, SQLSTATEs, entity names,
        /// durations. A SQLSTATE is five characters from a published appendix
        /// and is not composed by the server in any meaningful sense.
        Authored,
        /// A **constraint name**: server-supplied, but an identifier chosen by
        /// our own migrations rather than anything derived from a row.
        ///
        /// This is a real exception to the blanket claim and it is deliberate.
        /// Services branch on it (`starts_with("campaign_")`,
        /// `== "verify_too_many_leads"`) and roughly forty call sites build these
        /// variants by struct literal, so the field is load-bearing — see
        /// [`log_anonymous_integrity_violation`], which documents why the
        /// *message* and *detail* stay off the type while the name stays on it.
        /// The distinction that matters: `lead_email_unique` names a rule this
        /// repository wrote; `Failing row contains (ada@example.com, …)` names a
        /// tenant's data.
        ConstraintName,
        /// The server's own prose. Exactly one variant, deliberately.
        ServerMessage,
    }

    /// A row value and a server message, standing in for what actually leaks.
    ///
    /// Both shapes are real and measured on this schema: `Failing row contains
    /// (…)` is a `23514`'s `DETAIL`, and `permission denied for table …` is what
    /// the `42501` arm used to interpolate before it became
    /// [`log_insufficient_privilege`].
    const POISON: [&str; 3] = [
        "ada@example.com",
        "Failing row contains",
        "permission denied for table",
    ];

    /// A constraint name shaped like this schema's, for the variants that carry
    /// one legitimately.
    const CONSTRAINT: &str = "lead_workspace_email_unique";

    /// One value of **every** variant, each carrying the most dangerous payload
    /// its shape will accept.
    ///
    /// Kept in step with the enum by
    /// [`every_db_error_variant_is_classified_for_server_text`], whose `match` is
    /// exhaustive: adding a variant to `DbError` stops that test compiling, and
    /// the arm the author is forced to write points back here.
    fn one_of_every_variant() -> Vec<DbError> {
        vec![
            sql_error_with_code(Some("57014")),
            DbError::Serialization {
                sqlstate: "40001".to_owned(),
            },
            DbError::LockTimeout,
            DbError::not_found("lead"),
            DbError::Conflict {
                constraint: CONSTRAINT.to_owned(),
            },
            DbError::ForeignKey {
                constraint: CONSTRAINT.to_owned(),
            },
            DbError::Check {
                constraint: CONSTRAINT.to_owned(),
            },
            // A realistic payload, not `POISON`. `Crypto` is `#[error("{0}")]`
            // over a `String`, so feeding it poison would assert something about
            // this test rather than about the code — see
            // [`the_two_remaining_string_payloads_are_deliberately_still_strings`].
            DbError::Crypto("the stored value did not decrypt".to_owned()),
            DbError::Migration(MigrationError::Failed {
                version: 211,
                detail: format!("{} {}", POISON[1], POISON[0]),
            }),
            DbError::PoolTimeout {
                waited: Duration::from_secs(3),
            },
            // Likewise a realistic payload: `From<sqlx::Error>` builds this from
            // `io.kind().to_string()`, which is a closed set of `std` labels.
            DbError::Unreachable {
                detail: "connection refused".to_owned(),
            },
            DbError::Config("an authored literal, which is all this variant accepts"),
        ]
    }

    /// The invariant this whole file exists for, asserted **across the type**
    /// rather than one arm of `From<sqlx::Error>` at a time.
    ///
    /// # Why the `match` is the mechanism and the assertions are the payload
    ///
    /// `no_sqlstate_this_match_handles_renders_the_servers_message` covers the
    /// classifier. It cannot cover a variant nobody classifies — every variant
    /// below except `Sql` and `Config` is built by struct literal at dozens of
    /// call sites in `tp-app`, and `Migration` is built in `migrate.rs`. A new
    /// variant added tomorrow would be invisible to that test and to every leak
    /// audit written so far.
    ///
    /// `DbError` is `#[non_exhaustive]`, which constrains *downstream* crates
    /// only: inside `tp-db` a `match` with no wildcard must name every variant.
    /// So the `match` below is the tripwire — adding a variant is a **compile
    /// error here**, and the author has to answer "what may this one's `Display`
    /// contain" in the same commit, next to the answer for the other eleven.
    ///
    /// Both non-`Authored` answers are asserted **positively**. An exception
    /// nobody can see is how the blanket claim survived being wrong: if somebody
    /// sanitises `MigrationError` or drops the constraint name, this fails and
    /// points at the reasoning rather than silently widening.
    #[test]
    fn every_db_error_variant_is_classified_for_server_text() {
        for error in one_of_every_variant() {
            // No wildcard. This is the tripwire; see the doc comment.
            let carries = match &error {
                DbError::Sql(_)
                | DbError::Serialization { .. }
                | DbError::LockTimeout
                | DbError::NotFound { .. }
                // Authored in `crate::crypto`; the doc on the variant requires it
                // to stay opaque about key material, and no `sqlx` value reaches
                // it. `POISON` goes in above only to prove the payload is not
                // being sourced from a driver.
                | DbError::Crypto(_)
                // `io::ErrorKind`'s `Display` — "connection refused",
                // "timed out" — from `From<sqlx::Error>`. `pool.rs` parses the
                // DSN before building the pool, so the password never gets here.
                | DbError::Unreachable { .. }
                | DbError::PoolTimeout { .. }
                // `&'static str`. `db.message()` borrows and does not coerce.
                | DbError::Config(_) => Carries::Authored,

                DbError::Conflict { .. } | DbError::ForeignKey { .. } | DbError::Check { .. } => {
                    Carries::ConstraintName
                }

                // The documented exception. CLI and startup only — no job
                // handler, service or repo can construct it. See the variant.
                DbError::Migration(_) => Carries::ServerMessage,
            };

            let rendered = error.to_string();
            match carries {
                Carries::Authored => {
                    for needle in POISON {
                        assert!(
                            !rendered.contains(needle),
                            "`{needle}` reached the `Display` of a variant classified \
                             `Authored`. Either the classification above is now wrong, or a \
                             payload that used to be authored has started carrying the \
                             server's words. This string is written to `job.last_error`, \
                             which `v1/jobs.rs` serialises verbatim to every workspace role \
                             holding `Permission::JobRead`, and to \
                             `notification_delivery.error`, which `v1/notifications.rs` \
                             serialises to every role holding `Permission::WorkspaceRead`. \
                             Got {rendered}"
                        );
                    }
                }
                Carries::ConstraintName => {
                    assert!(
                        rendered.contains(CONSTRAINT),
                        "the constraint name must survive: around forty call sites build \
                         these variants and services branch on the name. Dropping it is a \
                         behaviour change, not a redaction. Got {rendered}"
                    );
                    for needle in POISON {
                        assert!(
                            !rendered.contains(needle),
                            "a variant that may carry a *constraint name* carried `{needle}` \
                             instead. The distinction is the whole licence for this \
                             category: an identifier this repository's migrations chose is \
                             not a value out of a tenant's row. Got {rendered}"
                        );
                    }
                }
                // Pinned positively, and on its own, by the test below.
                Carries::ServerMessage => {}
            }
        }
    }

    /// The two `String` payloads [`DbError::Config`] did **not** take with it,
    /// and the reasoning for leaving each one alone.
    ///
    /// `Config` became a `&'static str` so that `db.message()`, `format!` and
    /// `.to_string()` stop type-checking into it. [`DbError::Crypto`] and
    /// [`DbError::Unreachable`] still hold `String` — the same
    /// `#[error("{{0}}")]`-shaped hazard, on purpose. **The decision is no, for
    /// both, and here is why**, written down because "safe by inspection" is
    /// what failed here repeatedly, and because the previous version of this
    /// doc got one of the two counts wrong in a way worth preserving as a
    /// warning.
    ///
    /// # `Crypto` — 23 shipping construction sites. Decision: keep the `String`.
    ///
    /// Fourteen are authored literals. Eight are
    /// `.map_err(|error| DbError::Crypto(error.to_string()))` over a
    /// `CryptoError` — in `repo::{notification, ai_prompt, webhook}` and
    /// `tp-app`'s `services::verification`. The twenty-third is
    /// `impl From<CryptoError> for DbError` in `crypto/envelope.rs`, which is
    /// the same conversion written once.
    ///
    /// (This doc used to say "24 sites, sixteen literals". It had counted this
    /// test module's own two fixtures, which ship nothing. A count that includes
    /// its own test fixtures is exactly the kind of number nobody re-derives.)
    ///
    /// `&'static str` was weighed and rejected:
    ///
    /// * it deletes the envelope diagnosis at all eight interpolating sites —
    ///   "the ciphertext is 12 bytes; an authenticated one is at least 17",
    ///   "this value was encrypted with key version v3, which is not in
    ///   `TP_ENCRYPTION_KEY`". That is the whole diagnosis for a rotation gone
    ///   wrong, and unlike `Config`'s `42501` arm there is no measured leak on
    ///   the other side of the scale;
    /// * the risk `Config` carried came from *unrelated* call sites converging
    ///   on one `String`. `Crypto`'s eight all convert the same authored enum,
    ///   so "can this carry the server's words" has **one** answer for all
    ///   eight, in one place;
    /// * and that one place is now checked rather than read:
    ///   `crypto::envelope::tests::every_crypto_error_variant_is_authored_in_this_crate`
    ///   matches `CryptoError` exhaustively with no wildcard, so a variant that
    ///   starts carrying a driver's or a server's text is a compile error in the
    ///   same commit.
    ///
    /// # `Unreachable` — **three** shipping construction sites, not one
    ///
    /// This doc used to say "one construction site in `From<sqlx::Error>`,
    /// `io.kind().to_string()`, a closed set of `std` labels". That describes
    /// the safe one. There are two others, and both stringify a **raw
    /// `sqlx::Error`** — the same class as the `commit()` leak that
    /// `backend/tests/db_error_sink_map.rs` was written to gate:
    ///
    /// ```text
    /// error.rs:583    io.kind().to_string()                          closed std labels
    /// migrate.rs:228  error.to_string()                              RAW sqlx::Error
    /// pool.rs:453     format!("gave up after {}s and {n} attempts: {error}")
    ///                                                                RAW sqlx::Error
    /// ```
    ///
    /// A `PgConnection::connect` failure can be a `sqlx::Error::Database` — a
    /// refused password, a database that does not exist — whose `Display` is
    /// `"error returned from database: {0}"` over the `PgDatabaseError`. So
    /// `Unreachable`'s `Display` **can** contain the server's own words.
    ///
    /// It is not a leak, for the reason [`Self::Migration`]'s doc gives about
    /// itself and which nobody had written here: both are startup paths.
    /// `migrate::connect_direct` is private to [`crate::migrate`], whose entry
    /// points run from the `outhey migrate` CLI and `main.rs`'s auto-migrate
    /// step. `pool::connect` has exactly **one** caller in the workspace,
    /// `src/cli/run.rs`, which builds the pool before the router exists. No job
    /// handler, service or repo can reach either, so neither can write
    /// `job.last_error`, `notification_delivery.error` or
    /// `mailbox_oauth_state.error_detail`. The `Unreachable` a request can see
    /// is always the `io.kind()` one.
    ///
    /// That is a **reachability** argument — the weakest kind in this file, and
    /// the kind that expires silently when somebody adds a caller. So it is
    /// pinned from source rather than left as prose:
    /// `db_error_unreachable_is_only_named_where_no_tenant_is_listening` in
    /// `backend/tests/db_error_sink_map.rs` fixes the set of shipping files
    /// allowed to name this variant at all.
    ///
    /// `&'static str` was rejected here too, for a plainer reason: it deletes
    /// `io.kind()`, `pool.rs`'s elapsed-and-attempts count and the DSN
    /// diagnosis — everything an operator reads when the database will not come
    /// up — and it would not even close the hole, because the two risky sites
    /// would move the same text into a `tracing` field and the variant would
    /// simply say less.
    ///
    /// # Neither is a hazard today. Both are the *shape* that was one.
    ///
    /// If a third leak is ever found on this type, these are where to look
    /// first, and `pool.rs:453` is the first of the two.
    #[test]
    fn the_two_remaining_string_payloads_are_deliberately_still_strings() {
        // Not a proof — a proof would be the type, which is the point of the
        // doc above. This pins the two readings, so an author who changes what
        // these carry has to change a test that says what the reading was.
        assert_eq!(
            DbError::Crypto("the value did not decrypt".to_owned()).to_string(),
            "the value did not decrypt",
            "`Crypto` is `#[error(\"{{0}}\")]`: whatever is put in it *is* the message, \
             exactly as `Config` was. Its safety is its 23 call sites and the \
             exhaustive `match` in `crypto::envelope::tests`, not its type"
        );
        assert_eq!(
            DbError::Unreachable {
                detail: "connection refused".to_owned(),
            }
            .to_string(),
            "cannot reach the database: connection refused",
            "and `Unreachable` interpolates its `String` into an authored sentence — but \
             it has THREE construction sites, not the one this doc used to claim, and two \
             of them stringify a raw `sqlx::Error`. Both are startup-only; see the doc"
        );
    }

    /// The `Migration` exception, pinned from the other side.
    ///
    /// Two facts, both load-bearing, and neither of them true of any other
    /// variant: its `Display` *does* render the server's message, and nothing
    /// outside `crate::migrate` can build one. The first is asserted here. The
    /// second is a reachability argument written on the variant — it is not
    /// mechanically checked, and that is stated so nobody mistakes this test for
    /// a proof of it.
    #[test]
    fn the_migration_variant_is_the_stated_exception_and_still_says_what_the_server_said() {
        let rendered = DbError::Migration(MigrationError::Failed {
            version: 211,
            detail: "relation \"lead\" does not exist".to_owned(),
        })
        .to_string();
        assert!(
            rendered.contains("relation \"lead\" does not exist"),
            "a failed migration's whole diagnosis is what the server said, it goes to an \
             operator's terminal, and there is no tenant in the room. If this has been \
             redacted, the reachability argument on `DbError::Migration` has changed and \
             the doc comment needs rewriting rather than this test deleting. Got {rendered}"
        );
    }

    #[test]
    fn a_downgrade_message_names_both_versions_and_the_fix() {
        let error = MigrationError::DatabaseAhead {
            db_version: 76,
            binary_version: 41,
        };
        let text = error.to_string();
        assert!(text.contains("database is at 76"));
        assert!(text.contains("embeds up to 41"));
        assert!(text.contains("restore the backup"));
    }

    #[test]
    fn the_pending_message_agrees_with_itself_grammatically() {
        let one = MigrationError::Pending {
            count: 1,
            versions: "0077".to_owned(),
        }
        .to_string();
        assert!(one.contains("1 migration is pending"), "{one}");

        let many = MigrationError::Pending {
            count: 3,
            versions: "0077, 0078, 0079".to_owned(),
        }
        .to_string();
        assert!(many.contains("3 migrations are pending"), "{many}");
    }

    #[test]
    fn a_checksum_mismatch_explains_that_migrations_are_forward_only() {
        let text = MigrationError::ChecksumMismatch {
            version: 12,
            description: "audit_log".to_owned(),
        }
        .to_string();
        assert!(text.contains("edited after it was applied"));
        assert!(text.contains("forward-only"));
    }

    #[test]
    fn a_row_not_found_maps_to_not_found_not_to_sql() {
        let mapped = DbError::from(sqlx::Error::RowNotFound);
        assert!(matches!(mapped, DbError::NotFound { .. }));
    }

    #[test]
    fn the_sql_variant_never_leaks_its_detail_through_display() {
        // This asserted `mapped.to_string() == "database error"` — `Display` as
        // a *constant*, on the reasoning that anything a database error puts in
        // its message must not reach a client.
        //
        // The reasoning was right and the mechanism was too strong. A constant
        // `Display` also erased the SQLSTATE, and `Display` is what every
        // failure sink records: `scheduler_tick.last_error`,
        // `retention_run.error` and `job.last_error` all wrote the same five
        // bytes for a statement timeout, a shut-down server and a missing
        // function, leaving an operator with `last_duration_ms` as the only
        // clue. So the invariant is now stated as what it always meant —
        // *nothing the server supplied* — rather than as a fixed string, and
        // the SQLSTATE, which the server does not compose and which carries no
        // data, is admitted.
        //
        // The exact strings are pinned by the three tests above. This one keeps
        // the original property, with the driver's own `Display` as the thing
        // that must not appear: for `WorkerCrashed` that is "attempted to
        // communicate with a crashed background worker".
        let mapped = DbError::from(sqlx::Error::WorkerCrashed);
        let rendered = mapped.to_string();
        assert!(
            !rendered.contains(&sqlx::Error::WorkerCrashed.to_string()),
            "the wrapped error's own text must stay behind `source()`, where the \
             log line reads it. Got {rendered}"
        );
        assert!(
            rendered.starts_with("database error"),
            "and the fixed prefix stays, because it is what makes this string \
             safe to put in front of a user if one ever does. Got {rendered}"
        );
    }
}
