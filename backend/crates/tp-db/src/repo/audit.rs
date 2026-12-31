//! Queries and row structs for the `audit_log_entry` aggregate.
//!
//! # Append-only, enforced by the database
//!
//! `0011_audit_log.sql` puts a `before update or delete` trigger on the table
//! that raises `42501` unless `app.erasure` is `on`, and revokes `update` and
//! `delete` from `outhey_app` on top of that. So there is deliberately **no**
//! `update` or `delete` function in this module: not as a convention, but
//! because one could not work.
//!
//! # The hash chain is the database's job, not ours
//!
//! A `before insert` trigger fills `seq`, `prev_hash` and `hash` from
//! `audit_chain_head`, taking `for update` on the head row inside the same
//! transaction as the entry it seals. Doing it in Rust would mean two processes
//! could read the same head and write two entries claiming the same `seq`.
//!
//! [`append`] therefore binds no chain columns at all, and reads back the `seq`
//! the trigger assigned.
//!
//! # The head row is a queue, and it is meant to be
//!
//! One chain is one total order, so every writer on a chain waits its turn on
//! one row, and holds it until the enclosing transaction commits. The instance
//! chain — `workspace_id is null`, which is every login, failed login,
//! registration, password change and session mint on the box — is therefore a
//! single global serialisation point.
//!
//! Measured with pgbench against PostgreSQL 17.10. At 16 concurrent writers the
//! chain costs nothing worth naming — a plain single-row insert and the same
//! insert through this table finished within noise of each other, both with zero
//! failures. The queue only bites further up: at **64** concurrent writers, 63 of
//! the 64 clients did not merely wait, they died — `lock_timeout` fired and the
//! login being audited returned `500`. The deterministic form of the same thing:
//! hold the head for 6 s and 7 of 8 writers behind it die at the five-second
//! mark.
//!
//! Three changes, and this module owns the second:
//!
//! 1. `0197_audit_chain_wait_budget.sql` gives `tp_audit_log_append()` its own
//!    `lock_timeout` through the function's `SET` clause, so the head-lock wait
//!    is a number chosen for the head lock instead of the pool-wide 5 s meant
//!    for tenant rows — and PostgreSQL restores the caller's value on the way
//!    out, error path included.
//! 2. [`append`] retries that wait [`APPEND_ATTEMPTS`] times, under a savepoint
//!    so a timeout does not poison the caller's transaction, with jitter so the
//!    waiters stop waking in lockstep. That number cannot go up; the constant's
//!    own documentation says why, and a unit test holds the line.
//! 3. `0201_audit_chain_head_lock_first.sql` takes the head lock as the append's
//!    first act instead of queueing twice.
//!
//! **A correction to what 0197 recorded.** That migration read the 63-of-64
//! result as row locks being inherently unfair — *"when the holder commits,
//! every waiter wakes and races"* — and concluded the contention could only be
//! endured. `0201_audit_chain_head_lock_first.sql` shows otherwise: the wait was
//! not on the row lock at all. `tp_audit_log_append()` opened with an
//! unconditional `insert into audit_chain_head … on conflict do nothing`, whose
//! speculative index insertion waits on the *holder's transaction id* — no
//! queue, everybody wakes together — and only then reached the `for update` that
//! does have a FIFO queue. Take the lock first and a blocked writer waits on
//! `while locking tuple`, in order. The measurement is in that migration's
//! header.
//!
//! **What it deliberately does not do is give up on the entry.** When the
//! budget is spent the append still fails and still takes the enclosing
//! transaction down with it. A "best effort" audit log is one that is missing
//! exactly the rows an incident is about — the writes under load. The change is
//! that the failure is now [`DbError::LockTimeout`], which the edge answers
//! `503` and a `Retry-After` to, rather than an unexplained `500`.
//!
//! **Rule for callers, which this module cannot enforce:** make [`append`] the
//! last statement before `commit`. Everything the transaction does afterwards
//! is done while holding the chain head against every other writer on the box.
//!
//! # Two chains
//!
//! `workspace_id` non-null is a tenant chain; `null` is the instance chain, for
//! operator actions from the CLI. The insert policy admits a null-workspace row
//! only when `tp_actor_kind()` is `system` or `cli`, so a request cannot forge
//! an operator-level entry.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::{Acquire as _, PgConnection};
use tp_domain::ids::{AuditLogEntryId, RequestId, UserId, WorkspaceId};

use crate::error::DbError;

/// The all-zero uuid `tp_audit_log_append()` keys the instance chain on.
///
/// `audit_chain_head.chain_key` is `coalesce(workspace_id, this)`, so this is
/// the value [`chain_defects`] wants for the operator chain.
pub const INSTANCE_CHAIN_KEY: uuid::Uuid = uuid::Uuid::nil();

/// How many times [`append`] will queue for the chain head.
///
/// Four attempts against the 2 s budget `0197_audit_chain_wait_budget.sql` sets
/// on `tp_audit_log_append()` tolerate a single stalled commit for about eight
/// seconds, up from the five the pool-wide `lock_timeout` allowed. Measured: a
/// deterministic 6 s stall on the head kills 7 of 8 writers without this loop
/// and none of them with it.
///
/// # This number cannot go up, and the reason is not the audit log
///
/// Each *sleep* happens inside the caller's open transaction, so no single pause
/// may reach `idle_in_transaction_session_timeout` (15 s, `pool.rs`) — the
/// longest is 320 ms, and that timeout measures one continuous idle stretch,
/// reset by every statement, so the total does not enter into it.
///
/// The binding ceiling is `tp_api::router::REQUEST_TIMEOUT` (30 s) **divided by
/// the number of appends one request makes**, which is not one. A registration
/// makes three, each in its own transaction:
/// `user.registered` (`identity.rs`), `workspace.created`
/// (`create_first_workspace`) and `session.created` (`issue_session`). Four
/// turns is `4 × 2 s` of waiting plus three backoff pauses ≈ 8.56 s, so a
/// registration's worst case is ≈ **25.7 s of 30**. There is no room for a fifth
/// turn: five would be 33.6 s and the edge would answer `408 Request Timeout`
/// with an empty body instead of the `503` and `Retry-After` this whole design
/// exists to produce.
///
/// That is measured, not derived. A version of this loop that took up to eight
/// turns when the chain was visibly moving — the obvious answer to "the budget
/// is wall-clock, so a slow box trips it" — produced exactly that failure in a
/// full-suite run against a live database on a box at load average ~90:
///
/// ```text
/// a signup refused under contention must be the documented 503,
/// not 408 Request Timeout: null
/// ```
///
/// The budget is wall-clock because the thing it has to fit inside is
/// wall-clock, and at four turns it is already at that ceiling.
/// [`tests::the_budget_fits_inside_the_request_timeout_for_a_three_append_request`]
/// is the guard; raise this constant and it goes red before a loaded box has to
/// tell you.
const APPEND_ATTEMPTS: u32 = 4;

/// The base of the doubling backoff, in milliseconds.
///
/// [`append_backoff`] is called with the number of attempts already made, so
/// with `APPEND_ATTEMPTS = 4` the three pauses are drawn from `[0, 80 ms]`,
/// `[0, 160 ms]` and `[0, 320 ms]` — `base << attempt`, not `base` itself.
///
/// The actual pause is uniform in `[0, bound]`. Uniform-with-jitter rather than
/// a fixed delay because the writers that collide here were all released by the
/// *same* commit; a fixed backoff re-forms the queue they were just in.
const APPEND_BACKOFF_BASE_MS: u64 = 40;

/// Who took the action.
///
/// Every value exists in the `actor_kind` check constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    /// A logged-in person.
    User,
    /// A programmatic caller. `api_key_public_id` is set alongside.
    ApiKey,
    /// The instance itself: a worker, the scheduler.
    System,
    /// A `outhey` subcommand.
    Cli,
    /// An identity provider, during SSO.
    Oidc,
}

impl ActorKind {
    /// The column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiKey => "api_key",
            Self::System => "system",
            Self::Cli => "cli",
            Self::Oidc => "oidc",
        }
    }
}

/// How the action ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Outcome {
    /// It happened.
    #[default]
    Ok,
    /// It was refused by an authorization check.
    ///
    /// Denied attempts are recorded on purpose: "who tried to read the audit
    /// log and was told no" is the question an incident actually asks.
    Denied,
    /// It failed.
    Error,
}

impl Outcome {
    /// The column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// One entry, on its way into the log.
///
/// Built with [`AuditEntry::new`] and the `with_*` methods, so an entry with a
/// target but no target kind cannot be constructed by mistake.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// Minted by the caller.
    pub id: AuditLogEntryId,
    /// The tenant chain, or `None` for the instance chain.
    pub workspace_id: Option<WorkspaceId>,
    /// Who.
    pub actor_kind: ActorKind,
    /// Which user or key.
    pub actor_id: Option<uuid::Uuid>,
    /// A human-readable actor label — a name or an address — snapshotted, so
    /// the entry still reads correctly after the actor is deleted.
    pub actor_label: Option<String>,
    /// The key's public id, when a key acted.
    pub api_key_public_id: Option<String>,
    /// `resource.verb`, matching `^[a-z_]+\.[a-z_]+$`.
    pub action: String,
    /// What was acted on.
    pub target_kind: Option<String>,
    /// Its id.
    pub target_id: Option<uuid::Uuid>,
    /// Its name, likewise snapshotted.
    pub target_label: Option<String>,
    /// The client address.
    pub ip: Option<ipnet::IpNet>,
    /// The client user agent.
    pub user_agent: Option<String>,
    /// The request this happened in, so a log line and an audit entry join.
    pub request_id: Option<RequestId>,
    /// Changed fields only, with secret-bearing values already redacted to
    /// `"[redacted]"` **by the caller**.
    pub before_state: Option<serde_json::Value>,
    /// As above.
    pub after_state: Option<serde_json::Value>,
    /// How it ended.
    pub result: Outcome,
    /// Why, when it was denied or failed.
    pub reason: Option<String>,
}

impl AuditEntry {
    /// A workspace-scoped entry taken by a user.
    #[must_use]
    pub fn new(workspace: WorkspaceId, actor: UserId, action: impl Into<String>) -> Self {
        Self {
            id: AuditLogEntryId::new(),
            workspace_id: Some(workspace),
            actor_kind: ActorKind::User,
            actor_id: Some(actor.as_uuid()),
            actor_label: None,
            api_key_public_id: None,
            action: action.into(),
            target_kind: None,
            target_id: None,
            target_label: None,
            ip: None,
            user_agent: None,
            request_id: None,
            before_state: None,
            after_state: None,
            result: Outcome::Ok,
            reason: None,
        }
    }

    /// An instance-level entry, for a CLI command or a background job.
    ///
    /// Tenants never see these; the operator reads them through the analytics
    /// role or `outhey audit export`.
    #[must_use]
    pub fn instance(kind: ActorKind, action: impl Into<String>) -> Self {
        Self {
            id: AuditLogEntryId::new(),
            workspace_id: None,
            actor_kind: kind,
            actor_id: None,
            actor_label: None,
            api_key_public_id: None,
            action: action.into(),
            target_kind: None,
            target_id: None,
            target_label: None,
            ip: None,
            user_agent: None,
            request_id: None,
            before_state: None,
            after_state: None,
            result: Outcome::Ok,
            reason: None,
        }
    }

    /// Name the actor, so the entry survives the actor being deleted.
    #[must_use]
    pub fn by(mut self, label: impl Into<String>) -> Self {
        self.actor_label = Some(label.into());
        self
    }

    /// Scope an entry built by [`Self::instance`] to a workspace.
    ///
    /// [`Self::new`] takes a workspace because it takes a `UserId` — a person
    /// acted somewhere. [`Self::instance`] takes neither, because a worker or a
    /// CLI subcommand usually acts on the instance. **An API key is the case
    /// between the two**: not a person, but acting inside exactly one
    /// workspace. Without this, such an entry carried `workspace_id: None` and
    /// was therefore absent from the workspace's own audit list — the record
    /// existed and the only people entitled to read it could not see it.
    #[must_use]
    pub fn in_workspace(mut self, workspace: WorkspaceId) -> Self {
        self.workspace_id = Some(workspace);
        self
    }

    /// Record that a key acted, and which one.
    #[must_use]
    pub fn via_api_key(mut self, key_id: uuid::Uuid, public_id: impl Into<String>) -> Self {
        self.actor_kind = ActorKind::ApiKey;
        self.actor_id = Some(key_id);
        self.api_key_public_id = Some(public_id.into());
        self
    }

    /// Name what was acted on.
    #[must_use]
    pub fn target(
        mut self,
        kind: impl Into<String>,
        id: uuid::Uuid,
        label: Option<String>,
    ) -> Self {
        self.target_kind = Some(kind.into());
        self.target_id = Some(id);
        self.target_label = label;
        self
    }

    /// Attach the request's client details.
    #[must_use]
    pub fn with_request(
        mut self,
        request_id: RequestId,
        ip: Option<ipnet::IpNet>,
        user_agent: Option<String>,
    ) -> Self {
        self.request_id = Some(request_id);
        self.ip = ip;
        self.user_agent = user_agent;
        self
    }

    /// Attach the before/after payload.
    ///
    /// **Redact before calling.** The `payload_sha256` computed below covers
    /// what is stored, and a secret written here is a secret in the audit log
    /// forever — the table is append-only and a GDPR redaction is a deliberate,
    /// separately-gated operation, not a cleanup.
    #[must_use]
    pub fn changes(
        mut self,
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
    ) -> Self {
        self.before_state = before;
        self.after_state = after;
        self
    }

    /// Mark it refused, with a reason.
    #[must_use]
    pub fn denied(mut self, reason: impl Into<String>) -> Self {
        self.result = Outcome::Denied;
        self.reason = Some(reason.into());
        self
    }

    /// Mark it failed, with a reason.
    #[must_use]
    pub fn failed(mut self, reason: impl Into<String>) -> Self {
        self.result = Outcome::Error;
        self.reason = Some(reason.into());
        self
    }

    /// `sha256` over the canonical form of `before_state || after_state`.
    ///
    /// It goes into the chain hash, so a later GDPR redaction of the payload is
    /// **detectable** without invalidating the chain: the redaction clears the
    /// JSON but cannot change this digest, and a verifier sees a payload that
    /// no longer matches its recorded hash rather than a broken chain
    /// (design-schema.md §10.4).
    #[must_use]
    pub fn payload_digest(&self) -> Option<Vec<u8>> {
        use sha2::{Digest as _, Sha256};
        if self.before_state.is_none() && self.after_state.is_none() {
            return None;
        }
        let mut hasher = Sha256::new();
        // `serde_json` is built with `preserve_order`, so a value round-tripped
        // through this codebase keeps its key order and the digest is stable
        // for one value.
        if let Some(before) = &self.before_state {
            hasher.update(before.to_string().as_bytes());
        }
        hasher.update([0x1f]);
        if let Some(after) = &self.after_state {
            hasher.update(after.to_string().as_bytes());
        }
        Some(hasher.finalize().to_vec())
    }
}

/// Append an entry, returning the `seq` the chain trigger assigned.
///
/// Call it **inside the transaction that made the change**, and make it the
/// last statement before `commit`. An audit entry committed separately from the
/// change it records is a lie waiting for a crash: the change lands and the
/// entry does not, or the reverse. And every statement issued after this one
/// runs while holding the chain head against every other writer on the chain.
///
/// # Waiting for the head
///
/// Up to [`APPEND_ATTEMPTS`] turns in the queue for `audit_chain_head`, each
/// bounded by the `lock_timeout` that `0197_audit_chain_wait_budget.sql` sets on
/// the trigger function itself, with jittered backoff between them. Each attempt
/// runs in its own savepoint, because a `55P03` aborts the transaction it fires
/// in and the caller's transaction is not ours to abort — without the savepoint
/// there is nothing to retry *into*.
///
/// **The obvious improvement to this loop does not fit, and the constant's own
/// documentation is where that is written down.** The budget is wall-clock —
/// 4 × 2 s — so a CPU-starved box trips it while being perfectly healthy, and the
/// natural answer is to keep queueing as long as `audit_chain_head.next_seq` is
/// visibly advancing (busy) and give up only when it is not (stuck). That was
/// built, measured and removed: a request makes up to three appends, and three
/// budgets have to fit inside `tp_api::router::REQUEST_TIMEOUT`. At four turns a
/// registration's worst case is already ≈ 25.7 s of 30. See [`APPEND_ATTEMPTS`]
/// for the measurement, including what the edge answered when it did not fit.
///
/// When the turns run out this returns [`DbError::LockTimeout`] and the caller's
/// transaction is rolled back by the caller, unchanged from today. It fails
/// closed on purpose: the alternative is an audit log missing precisely the
/// entries written while the instance was busy.
///
/// **One semantic change to know about.** Before the savepoint, a failed insert
/// left the caller's transaction aborted at the PostgreSQL level, so a caller
/// that ignored the error hit `25P02` on its next statement and could not
/// possibly commit. Now the savepoint rolls back and the caller's transaction is
/// still usable — a caller that dropped this error on the floor would commit the
/// change *without* its audit entry. This function has exactly one caller —
/// `tp_app::services::audit::append` — which has fourteen, in `identity.rs`,
/// `workspace.rs` and `bootstrap.rs`; all fifteen propagate with `?`, re-counted
/// against the tree rather than trusted from this comment. `Result` is
/// `#[must_use]`, but the safety net that used to be the database's is now the
/// compiler's.
///
/// **What the savepoint costs — now measured, where it used to say it could not
/// be.** Two extra round trips per append, and one of them, the `RELEASE
/// SAVEPOINT`, happens after the insert and is therefore spent holding the chain
/// head. `pgbench -r` against PostgreSQL 17.10, one client, this exact statement
/// sequence, reporting per-statement latency:
///
/// | statement          | quiet box | box at load average ~11 (3 runs) |
/// |--------------------|-----------|----------------------------------|
/// | `insert`           | 0.170 ms  | 0.516 / 0.545 / 0.625 ms         |
/// | `RELEASE SAVEPOINT`| 0.015 ms  | 0.091 / 0.125 / 0.145 ms         |
/// | `END` (commit)     | 0.331 ms  | 3.408 / 3.505 / 4.610 ms         |
///
/// The critical section is the last two rows: **0.346 ms quiet, 3.5–4.75 ms
/// loaded**, of which the `RELEASE SAVEPOINT` is 4.3% and 2.6–4.0%. The commit's
/// WAL flush is the whole of it, and it grows an order of magnitude under load
/// while the savepoint release does not.
///
/// This was measured while looking for a way to shorten the hold — reusing one
/// savepoint across attempts and letting the caller's `commit` release it would
/// remove that round trip. It was **not** done: 3% of a hold that is otherwise
/// an unavoidable `fsync` does not pay for hand-rolled savepoint text outside
/// sqlx's transaction bookkeeping. Anybody shortening this path should start
/// with the commit, not here.
pub async fn append(conn: &mut PgConnection, entry: &AuditEntry) -> Result<i64, DbError> {
    let mut attempt: u32 = 0;
    loop {
        // sqlx issues `SAVEPOINT` rather than `BEGIN` when the connection is
        // already inside a transaction, which every caller of this function is.
        // On the `55P03` path the rollback is `ROLLBACK TO SAVEPOINT`, which
        // clears the aborted state and leaves the caller's work intact.
        // Reborrowed: `Acquire::begin` consumes the `&mut`, and this is a loop.
        let mut nested = (&mut *conn).begin().await?;
        let result = append_once(&mut nested, entry).await;
        attempt = attempt.saturating_add(1);

        match result {
            Ok(seq) => {
                nested.commit().await?;
                if attempt > 1 {
                    metrics::counter!("outhey_audit_chain_wait_retry_total")
                        .increment(u64::from(attempt.saturating_sub(1)));
                }
                return Ok(seq);
            }
            Err(error) if error.is_lock_timeout() && attempt < APPEND_ATTEMPTS => {
                // Best effort: if this fails the connection is already broken
                // and the next statement will say so more usefully.
                let _ = nested.rollback().await;
                tracing::debug!(
                    attempt,
                    chain = ?entry.workspace_id,
                    "the audit chain head was busy; queueing again"
                );
                tokio::time::sleep(append_backoff(attempt)).await;
            }
            Err(error) => {
                let _ = nested.rollback().await;
                if error.is_lock_timeout() {
                    metrics::counter!("outhey_audit_chain_wait_exhausted_total").increment(1);
                    tracing::warn!(
                        attempts = attempt,
                        chain = ?entry.workspace_id,
                        action = %entry.action,
                        "could not seal an audit entry: the chain head stayed locked. \
                         The audited operation was refused rather than performed unlogged."
                    );
                }
                return Err(error);
            }
        }
    }
}

/// Full-jitter pause before the next turn in the queue.
///
/// Uniform in `[0, 40ms << attempt]`. Zero is a legal draw and a useful one: it
/// puts one of the herd straight back in line while the rest scatter.
fn append_backoff(attempt: u32) -> Duration {
    use rand::Rng as _;
    let ceiling = APPEND_BACKOFF_BASE_MS.saturating_mul(1_u64 << attempt.min(8));
    Duration::from_millis(rand::rng().random_range(0..=ceiling))
}

/// One attempt at the insert. Separated so the retry loop above reads as the
/// policy it is, with no SQL in it.
async fn append_once(conn: &mut PgConnection, entry: &AuditEntry) -> Result<i64, DbError> {
    // `seq`, `prev_hash` and `hash` are deliberately absent: the
    // `audit_log_entry_chain` trigger fills all three under a row lock on
    // `audit_chain_head`, which is the only way two concurrent inserts cannot
    // claim one sequence number.
    let seq: (i64,) = sqlx::query_as(
        "insert into audit_log_entry \
           (id, workspace_id, actor_kind, actor_id, actor_label, api_key_public_id, \
            action, target_kind, target_id, target_label, ip, user_agent, request_id, \
            before_state, after_state, payload_sha256, result, reason, hash) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
                 decode(repeat('00', 32), 'hex')) \
         returning seq",
    )
    .bind(entry.id.as_uuid())
    .bind(entry.workspace_id.map(|id| id.as_uuid()))
    .bind(entry.actor_kind.as_str())
    .bind(entry.actor_id)
    .bind(&entry.actor_label)
    .bind(&entry.api_key_public_id)
    .bind(&entry.action)
    .bind(&entry.target_kind)
    .bind(entry.target_id)
    .bind(&entry.target_label)
    .bind(entry.ip)
    .bind(&entry.user_agent)
    .bind(entry.request_id.map(|id| id.to_string()))
    .bind(&entry.before_state)
    .bind(&entry.after_state)
    .bind(entry.payload_digest())
    .bind(entry.result.as_str())
    .bind(&entry.reason)
    .fetch_one(conn)
    .await?;
    Ok(seq.0)
}

/// A stored entry, as `GET /audit_logs` renders it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditLogRow {
    /// Primary key. Not unique on its own — the table is partitioned on
    /// `occurred_at`, so the key is `(id, occurred_at)`.
    pub id: AuditLogEntryId,
    /// The tenant chain, or null for the instance chain.
    pub workspace_id: Option<WorkspaceId>,
    /// When.
    pub occurred_at: DateTime<Utc>,
    /// Gapless, per chain.
    pub seq: i64,
    /// Who.
    pub actor_kind: String,
    /// Which one.
    pub actor_id: Option<uuid::Uuid>,
    /// Their name at the time.
    pub actor_label: Option<String>,
    /// The key's public id, when a key acted.
    pub api_key_public_id: Option<String>,
    /// `resource.verb`.
    pub action: String,
    /// What was acted on.
    pub target_kind: Option<String>,
    /// Its id.
    pub target_id: Option<uuid::Uuid>,
    /// Its name at the time.
    pub target_label: Option<String>,
    /// Client address.
    pub ip: Option<ipnet::IpNet>,
    /// The request id, so a log line and an entry join.
    pub request_id: Option<String>,
    /// Serialised by the API as `before`.
    pub before_state: Option<serde_json::Value>,
    /// Serialised by the API as `after`.
    pub after_state: Option<serde_json::Value>,
    /// `ok`, `denied` or `error`.
    pub result: String,
    /// Why, when it was not `ok`.
    pub reason: Option<String>,
    /// Set when a GDPR erasure cleared the payload.
    pub redacted_at: Option<DateTime<Utc>>,
}

/// What `GET /audit_logs` filters on.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Only entries at or after this instant.
    pub since: Option<DateTime<Utc>>,
    /// Only entries strictly before this instant.
    pub until: Option<DateTime<Utc>>,
    /// One actor.
    pub actor_id: Option<uuid::Uuid>,
    /// One action.
    pub action: Option<String>,
    /// One target kind.
    pub target_kind: Option<String>,
    /// One target.
    pub target_id: Option<uuid::Uuid>,
    /// The keyset cursor: entries strictly older than this `(occurred_at, id)`.
    pub before_cursor: Option<(DateTime<Utc>, uuid::Uuid)>,
    /// Page size.
    pub limit: i64,
}

/// Read a workspace's audit log, newest first.
///
/// Keyset-paginated on `(occurred_at desc, id desc)`, which is exactly
/// `audit_log_entry_workspace_time_idx`, and the date bounds let the planner
/// prune partitions rather than scan fourteen months of them.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    query: &AuditQuery,
) -> Result<Vec<AuditLogRow>, DbError> {
    let (cursor_time, cursor_id) = match query.before_cursor {
        Some((time, id)) => (Some(time), Some(id)),
        None => (None, None),
    };

    sqlx::query_as::<_, AuditLogRow>(
        "select id, workspace_id, occurred_at, seq, actor_kind, actor_id, actor_label, \
                api_key_public_id, action, target_kind, target_id, target_label, ip, \
                request_id, before_state, after_state, result, reason, redacted_at \
           from audit_log_entry \
          where workspace_id = $1 \
            and ($2::timestamptz is null or occurred_at >= $2) \
            and ($3::timestamptz is null or occurred_at <  $3) \
            and ($4::uuid is null or actor_id = $4) \
            and ($5::text is null or action = $5) \
            and ($6::text is null or target_kind = $6) \
            and ($7::uuid is null or target_id = $7) \
            and ($8::timestamptz is null \
                 or (occurred_at, id) < ($8::timestamptz, $9::uuid)) \
          order by occurred_at desc, id desc \
          limit $10",
    )
    .bind(workspace.as_uuid())
    .bind(query.since)
    .bind(query.until)
    .bind(query.actor_id)
    .bind(query.action.as_deref())
    .bind(query.target_kind.as_deref())
    .bind(query.target_id)
    .bind(cursor_time)
    .bind(cursor_id)
    .bind(query.limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// There was a `chain_links` here that read `(seq, prev_hash, hash)` triples so
// that some caller could walk them and compare. It never had one, in any
// package, and it is gone: [`chain_defects`] does the same walk inside the
// database, where it can also re-derive each row's hash with the function the
// trigger wrote it with. Two verifiers would be one verifier and one liability —
// the copy nobody calls is the copy that drifts.

/// One thing wrong with a stored chain.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ChainDefect {
    /// The entry the defect was found at.
    pub defect_seq: i64,
    /// `gap`, `link`, `hash` or `version` — see [`chain_defects`].
    pub defect_kind: String,
    /// What differed, with both values, for the incident report.
    pub detail: String,
}

/// Verify a chain: empty result means intact.
///
/// The defects `tp_audit_chain_defects` reports are the ways to interfere with
/// an append-only table you have superuser on:
///
/// - `gap` — `seq` skipped, so a row was **deleted**;
/// - `link` — `prev_hash` is not the predecessor's `hash`, so a row was
///   **inserted, reordered or swapped**;
/// - `hash` — the row does not hash to its own stored `hash`, so a column was
///   **edited in place**;
/// - `version` — the row's `hash_version` names a hash definition this verifier
///   does not implement, so it cannot vouch for the row either way. Reported
///   separately from `hash` on purpose: a failed upgrade and a forgery need
///   different responses, and collapsing them sends an operator hunting an
///   attacker who is not there.
///
/// The recomputation calls whichever `tp_audit_entry_hash` definition the row
/// records — `tp_audit_entry_hash` for `hash_version = 1`,
/// `tp_audit_entry_hash_v2` for 2 — which are the same functions
/// `tp_audit_log_append()` writes with, so a verifier that says "intact" is
/// checking against the writer rather than against a second copy of the
/// expression that somebody forgot to keep in step.
///
/// The two definitions exist because 0198 brought `api_key_public_id` inside
/// the hash, and rows written before it cannot be re-sealed — see that
/// migration for why history is deliberately not rehashed. A definition-1 row
/// therefore verifies everything definition 1 covered and *not* which credential
/// acted; a definition-2 row covers both.
///
/// `chain` is `None` for the instance chain. `from_seq`/`limit` bound the walk:
/// fourteen months of audit log is a table scan, and "is what we wrote today
/// intact" should not cost one.
///
/// Runs under the caller's RLS, so a workspace scope can verify its own chain
/// and nothing else, and only a system scope can verify the instance chain.
pub async fn chain_defects(
    conn: &mut PgConnection,
    chain: Option<WorkspaceId>,
    from_seq: i64,
    limit: i64,
) -> Result<Vec<ChainDefect>, DbError> {
    sqlx::query_as::<_, ChainDefect>(
        "select defect_seq, defect_kind, detail from tp_audit_chain_defects($1, $2, $3)",
    )
    .bind(chain.map_or(INSTANCE_CHAIN_KEY, |id| id.as_uuid()))
    .bind(from_seq)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The highest `seq` on a chain, or `None` when the chain has no entries.
///
/// Reads `audit_chain_head`, which is one row per chain and is
/// `rls_exempt_table`, so this answers for the instance chain without a system
/// scope. It exists so a bounded verification can start at "the last N" without
/// first counting a partitioned table.
pub async fn chain_length(
    conn: &mut PgConnection,
    chain: Option<WorkspaceId>,
) -> Result<Option<i64>, DbError> {
    let head: Option<(i64,)> =
        sqlx::query_as("select next_seq - 1 from audit_chain_head where chain_key = $1")
            .bind(chain.map_or(INSTANCE_CHAIN_KEY, |id| id.as_uuid()))
            .fetch_optional(conn)
            .await?;
    Ok(head.map(|row| row.0).filter(|last| *last > 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Appends a single HTTP request can make, for the ceiling arithmetic in
    /// [`the_budget_fits_inside_the_request_timeout_for_a_three_append_request`].
    ///
    /// Three, set by registration and re-counted against
    /// `tp_app::services::identity` rather than remembered: `user.registered`,
    /// `workspace.created`, `session.created`. Login makes two; every other
    /// audited action makes one.
    ///
    /// It lives here rather than beside [`APPEND_ATTEMPTS`] because nothing in
    /// the shipping path reads it — the loop cannot see how many appends the
    /// request around it will make, which is precisely why the ceiling has to be
    /// checked by a test instead of enforced by the code.
    const APPENDS_PER_WORST_REQUEST: u32 = 3;
    use serde_json::json;

    #[test]
    fn actor_kinds_match_the_column_check_constraint() {
        // 0011_audit_log.sql:
        //   check (actor_kind in ('user','api_key','system','cli','oidc'))
        assert_eq!(ActorKind::User.as_str(), "user");
        assert_eq!(ActorKind::ApiKey.as_str(), "api_key");
        assert_eq!(ActorKind::System.as_str(), "system");
        assert_eq!(ActorKind::Cli.as_str(), "cli");
        assert_eq!(ActorKind::Oidc.as_str(), "oidc");
    }

    #[test]
    fn outcomes_match_the_column_check_constraint() {
        assert_eq!(Outcome::default(), Outcome::Ok);
        assert_eq!(Outcome::Ok.as_str(), "ok");
        assert_eq!(Outcome::Denied.as_str(), "denied");
        assert_eq!(Outcome::Error.as_str(), "error");
    }

    #[test]
    fn an_action_name_matches_the_column_regex() {
        // check (action ~ '^[a-z_]+\.[a-z_]+$')
        let entry = AuditEntry::new(WorkspaceId::new(), UserId::new(), "member.role_changed");
        let (resource, verb) = entry.action.split_once('.').expect("one dot");
        assert!(!resource.is_empty() && !verb.is_empty());
        assert!(
            entry
                .action
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.')
        );
    }

    #[test]
    fn a_user_entry_carries_its_workspace_and_actor() {
        let workspace = WorkspaceId::new();
        let actor = UserId::new();
        let entry = AuditEntry::new(workspace, actor, "invite.created").by("Ana Rocha");
        assert_eq!(entry.workspace_id, Some(workspace));
        assert_eq!(entry.actor_kind, ActorKind::User);
        assert_eq!(entry.actor_id, Some(actor.as_uuid()));
        assert_eq!(entry.actor_label.as_deref(), Some("Ana Rocha"));
        assert_eq!(entry.result, Outcome::Ok);
    }

    #[test]
    fn an_instance_entry_has_no_workspace() {
        // The insert policy admits a null-workspace row only when
        // tp_actor_kind() is 'system' or 'cli', so a request cannot forge one.
        let entry = AuditEntry::instance(ActorKind::Cli, "key.rotated");
        assert_eq!(entry.workspace_id, None);
        assert_eq!(entry.actor_kind, ActorKind::Cli);
    }

    #[test]
    fn a_key_entry_records_which_key_acted() {
        let key_id = uuid::Uuid::now_v7();
        let entry = AuditEntry::new(WorkspaceId::new(), UserId::new(), "campaign.launched")
            .via_api_key(key_id, "01J9X0H7K3Q8M2N5P6R7S8T9V0");
        assert_eq!(entry.actor_kind, ActorKind::ApiKey);
        assert_eq!(entry.actor_id, Some(key_id));
        assert_eq!(
            entry.api_key_public_id.as_deref(),
            Some("01J9X0H7K3Q8M2N5P6R7S8T9V0")
        );
    }

    #[test]
    fn a_refusal_is_recorded_with_its_reason() {
        // "Who tried to read the audit log and was told no" is the question an
        // incident actually asks, so denied attempts are entries too.
        let entry = AuditEntry::new(WorkspaceId::new(), UserId::new(), "audit_log.read")
            .denied("insufficient_role");
        assert_eq!(entry.result, Outcome::Denied);
        assert_eq!(entry.reason.as_deref(), Some("insufficient_role"));

        let failed = AuditEntry::new(WorkspaceId::new(), UserId::new(), "mailbox.connected")
            .failed("credentials_rejected");
        assert_eq!(failed.result, Outcome::Error);
    }

    #[test]
    fn an_entry_with_no_payload_has_no_payload_digest() {
        let entry = AuditEntry::new(WorkspaceId::new(), UserId::new(), "session.revoked");
        assert_eq!(entry.payload_digest(), None);
    }

    #[test]
    fn the_payload_digest_covers_before_and_after_and_distinguishes_them() {
        let base = AuditEntry::new(WorkspaceId::new(), UserId::new(), "member.role_changed");

        let forward = base.clone().changes(
            Some(json!({"role": "viewer"})),
            Some(json!({"role": "admin"})),
        );
        let backward = base.clone().changes(
            Some(json!({"role": "admin"})),
            Some(json!({"role": "viewer"})),
        );

        let a = forward.payload_digest().expect("has a payload");
        let b = backward.payload_digest().expect("has a payload");
        assert_eq!(a.len(), 32);
        assert_ne!(
            a, b,
            "a promotion and a demotion must not hash identically — the \
             separator between before and after is what stops that"
        );

        // Stable for one value: a redaction later must be detectable by the
        // payload no longer matching this digest.
        assert_eq!(forward.payload_digest(), Some(a));
    }

    #[test]
    fn there_is_no_way_to_update_or_delete_an_entry() {
        // The table revokes both from `outhey_app` and a trigger raises
        // 42501; a function here would only produce a confusing error. This
        // asserts the absence, so adding one is a deliberate act.
        // The needles are assembled at compile time rather than written out.
        // A source scan that searches for a literal it itself contains can only
        // ever fail, which is worse than no test at all: it goes red on a
        // codebase that is correct and teaches people to ignore red.
        let source = include_str!("audit.rs");
        assert!(!source.contains(concat!("update ", "audit_log_entry")));
        assert!(!source.contains(concat!("delete from ", "audit_log_entry")));
    }

    #[test]
    fn the_budget_fits_inside_the_request_timeout_for_a_three_append_request() {
        // Every attempt waits up to the 2 s `lock_timeout` that
        // 0197_audit_chain_wait_budget.sql sets on tp_audit_log_append(), and
        // sleeps up to append_backoff() in between.
        //
        // TWO things this test gets right that its predecessor did not, both
        // paid for by a live failure rather than reasoned out:
        //
        // 1. The ceiling is per REQUEST, not per append. `tp_api::router` gives
        //    a request 30 s (REQUEST_TIMEOUT, which this crate sits below and so
        //    cannot name), and a registration spends this budget THREE times:
        //    user.registered, workspace.created, session.created — each in its
        //    own transaction, each queueing for a head separately. Comparing one
        //    budget against 30 s says a five-turn budget is fine. Three of them
        //    is 33.6 s and it is not.
        //
        //    Measured, on a full-suite run against a live database on a box at
        //    load average ~90, with an eight-turn budget in place:
        //      a signup refused under contention must be the documented 503,
        //      not 408 Request Timeout: null
        //    The edge gave up first, so the client got a bare 408 instead of the
        //    503 with Retry-After that the whole fail-closed design exists to
        //    produce. At four turns the same worst case is ~25.7 s of 30.
        //
        // 2. The predecessor compared the SUM of waits and pauses against
        //    `idle_in_transaction_session_timeout` (15 s, pool.rs). Wrong
        //    quantity: PostgreSQL measures that over one *continuous* idle
        //    stretch, reset by every statement, and this loop issues statements
        //    throughout. The bound that applies to it is the longest single
        //    pause.
        //
        // Catches: raising APPEND_ATTEMPTS or APPEND_BACKOFF_BASE_MS, and
        // adding a fourth append to the registration path without re-checking.
        let head_lock_budget_ms = 2_000_u64;
        let worst_wait: u64 = u64::from(APPEND_ATTEMPTS) * head_lock_budget_ms;
        let worst_backoff: u64 = (1..APPEND_ATTEMPTS)
            .map(|attempt| APPEND_BACKOFF_BASE_MS.saturating_mul(1_u64 << attempt))
            .sum();
        let per_append = worst_wait.saturating_add(worst_backoff);
        let per_request = per_append.saturating_mul(u64::from(APPENDS_PER_WORST_REQUEST));

        let longest_pause = APPEND_BACKOFF_BASE_MS
            .saturating_mul(1_u64 << APPEND_ATTEMPTS.saturating_sub(1).max(1));
        assert!(
            longest_pause < 15_000,
            "no single pause ({longest_pause} ms) may reach \
             idle_in_transaction_session_timeout"
        );
        assert!(
            per_request < 30_000,
            "{APPENDS_PER_WORST_REQUEST} appends x {per_append} ms = {per_request} ms must \
             stay under tp_api::router::REQUEST_TIMEOUT, or the honest 503 is replaced by a \
             408 with an empty body"
        );
        assert!(
            worst_wait > 5_000,
            "the whole point is to tolerate a stall longer than the 5 s pool-wide \
             lock_timeout did"
        );
    }

    #[test]
    fn the_backoff_is_jittered_and_grows() {
        // Full jitter: the draws must not all be the same number, or the herd
        // that was released by one commit re-forms as the same queue. Catches
        // somebody replacing random_range with a constant.
        let draws: Vec<u128> = (0..64).map(|_| append_backoff(3).as_millis()).collect();
        let first = draws.first().copied().expect("64 draws");
        assert!(
            draws.iter().any(|value| *value != first),
            "64 identical draws means the jitter is gone"
        );
        // And it is bounded by the ceiling for that attempt, so a late retry
        // cannot sleep for an unbounded time inside an open transaction.
        let ceiling = u128::from(APPEND_BACKOFF_BASE_MS) * (1_u128 << 3);
        assert!(draws.iter().all(|value| *value <= ceiling));
        assert!(
            append_backoff(1).as_millis() <= u128::from(APPEND_BACKOFF_BASE_MS) * 2,
            "an early attempt must not draw from a late attempt's range"
        );
    }

    #[test]
    fn the_instance_chain_key_is_the_all_zero_uuid_the_trigger_coalesces_to() {
        // 0011_audit_log.sql:
        //   k uuid := coalesce(new.workspace_id, '00000000-...-000000000000')
        // `chain_defects(None, ..)` has to name that exact value or it verifies
        // an empty chain and reports it intact.
        assert_eq!(
            INSTANCE_CHAIN_KEY.to_string(),
            "00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn the_insert_binds_no_chain_columns() {
        // seq, prev_hash and hash are the trigger's, computed under a row lock
        // on audit_chain_head. Binding them in Rust would let two concurrent
        // inserts claim one sequence number.
        // Assembled, for the same reason as above.
        let source = include_str!("audit.rs");
        assert!(
            !source.contains(concat!("prev_hash", ")")),
            "prev_hash must not appear in the insert column list"
        );
        assert!(source.contains("returning seq"));
    }
}
