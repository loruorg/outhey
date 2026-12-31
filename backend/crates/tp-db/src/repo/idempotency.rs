//! `idempotency_key` — the storage half of `Idempotency-Key` (design-api.md §1.8).
//!
//! The HTTP half lives in `tp_api::extract::idempotency`, which owns validation
//! of the header, the fingerprint, and the mapping to problem documents. This
//! module owns the four statements and nothing else, so the rules below are
//! stated in one place and enforced in one place.
//!
//! # The claim *is* the lock
//!
//! The claim is one `insert … on conflict do update … where expires_at <=
//! now()`, and it is atomic. Two concurrent requests carrying one key produce
//! exactly one [`Claim::Fresh`]; the loser reads the row and learns which of the
//! three refusals applies. There is no `select` first, so there is no window
//! between the check and the claim for the second request to slip through. The
//! conditional update arm is what lets a key be reused after its record has
//! expired but before the retention sweep has removed it.
//!
//! # Everything runs in the caller's transaction
//!
//! [`claim`] and [`complete`] take `&mut PgConnection` rather than a pool, and
//! the caller is expected to hand them the connection its own work is running
//! on. A claim that committed separately could survive a rolled-back request and
//! then block, for 24 hours, the retry that should have succeeded. Same
//! transaction, same fate.
//!
//! # Row-level security applies here
//!
//! Unlike `rate_bucket`, this table is tenant content — it stores response
//! bodies. It has forced RLS on `workspace_id = tp_current_workspace()`, so
//! every call must arrive on a connection scoped by
//! [`crate::WorkspaceScope`](crate::tx::WorkspaceScope). Without the scope these
//! statements see nothing, which would silently look like "no such key".

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgExecutor};
use tp_domain::ids::WorkspaceId;

use crate::error::DbError;

/// How long a record is honoured, in hours (design-api.md §1.8, `[PRODUCT]`).
///
/// Long enough for a retry storm, short enough for the table to stay small. A
/// client retrying a day later genuinely re-executes, and the documentation says
/// so rather than leaving it to be discovered.
pub const RETENTION_HOURS: i64 = 24;

/// The methods the column's check constraint accepts.
pub const CLAIMABLE_METHODS: [&str; 4] = ["POST", "PATCH", "PUT", "DELETE"];

/// The stored record, for the replay path and for operator tooling.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IdempotencyRow {
    /// The tenant that owns the key. Keys are per workspace, never global: two
    /// workspaces choosing the same uuid must not see each other's response.
    pub workspace_id: WorkspaceId,
    /// The client-supplied key.
    pub key: String,
    /// The method of the first request.
    pub method: String,
    /// The path of the first request.
    pub path: String,
    /// SHA-256 of (method, path, sorted query, canonical body).
    pub request_hash: Vec<u8>,
    /// `in_flight` or `complete`.
    pub state: String,
    /// The stored status, once complete.
    pub status_code: Option<i32>,
    /// The stored body, once complete.
    pub response_body: Option<serde_json::Value>,
    /// When the key was claimed.
    pub created_at: DateTime<Utc>,
    /// When the response was stored.
    pub completed_at: Option<DateTime<Utc>>,
    /// When the record stops being honoured.
    pub expires_at: DateTime<Utc>,
}

impl IdempotencyRow {
    /// `true` when the first request is still running.
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        self.state == "in_flight"
    }

    /// The stored response, when there is a complete one.
    ///
    /// Returns `None` for a half-record rather than a defaulted status. The
    /// `idempotency_complete_shape` constraint makes a half-record impossible in
    /// the database, but a caller must never be handed one *as if* it were a
    /// real response — replaying a fabricated `200` is worse than asking the
    /// client to retry.
    #[must_use]
    pub fn stored_response(&self) -> Option<(u16, serde_json::Value)> {
        match (self.status_code, self.response_body.as_ref()) {
            (Some(status), Some(body)) => u16::try_from(status)
                .ok()
                .map(|status| (status, body.clone())),
            _ => None,
        }
    }
}

/// What a claim attempt found.
#[derive(Debug, Clone)]
pub enum Claim {
    /// The key is ours. Run the request, then call [`complete`].
    Fresh,
    /// A live record with this key already exists. The caller decides which
    /// refusal or replay it means, because that decision is an HTTP one.
    Taken(Box<IdempotencyRow>),
}

/// Claim or take over: atomic, and one statement.
///
/// The `do update … where expires_at <= now()` arm takes over a record that is
/// past its retention but has not been swept yet. Without it, a client reusing a
/// key a day later would be told its own long-finished request was still in
/// flight until the retention tick happened to run — and that tick's
/// granularity is a day.
const CLAIM_SQL: &str = r"
insert into idempotency_key
    (workspace_id, key, method, path, request_hash, state, expires_at)
values ($1, $2, $3, $4, $5, 'in_flight', now() + make_interval(hours => $6))
on conflict (workspace_id, key) do update
    set method        = excluded.method,
        path          = excluded.path,
        request_hash  = excluded.request_hash,
        state         = 'in_flight',
        status_code   = null,
        response_body = null,
        created_at    = now(),
        completed_at  = null,
        expires_at    = excluded.expires_at
  where idempotency_key.expires_at <= now()
returning state
";

/// Claim the key, atomically.
///
/// # Errors
///
/// Any database failure, including the check-constraint violation a method
/// outside [`CLAIMABLE_METHODS`] would cause.
pub async fn claim(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &str,
    request_hash: &[u8; 32],
    method: &str,
    path: &str,
) -> Result<Claim, DbError> {
    // `expires_at` is computed by the database, so a clock skew between two app
    // processes cannot make one of them honour a record the other has retired.
    let inserted: Option<(String,)> = sqlx::query_as(CLAIM_SQL)
        .bind(workspace_id.as_uuid())
        .bind(key)
        .bind(method)
        .bind(path)
        .bind(request_hash.as_slice())
        .bind(i32::try_from(RETENTION_HOURS).unwrap_or(24))
        .fetch_optional(&mut *conn)
        .await?;

    if inserted.is_some() {
        return Ok(Claim::Fresh);
    }

    match find(&mut *conn, workspace_id, key).await? {
        Some(row) => Ok(Claim::Taken(Box::new(row))),
        // The record expired between the insert and this read. Rare enough to
        // be a curiosity — at most once per key per day — and the caller turns
        // it into "retry", which is honest, rather than a second insert that
        // could race the same way again.
        None => Ok(Claim::Taken(Box::new(expired_placeholder(
            workspace_id,
            key,
            method,
            path,
        )))),
    }
}

/// Read a live record.
///
/// # Errors
///
/// Any database failure.
pub async fn find<'e, E>(
    executor: E,
    workspace_id: WorkspaceId,
    key: &str,
) -> Result<Option<IdempotencyRow>, DbError>
where
    E: PgExecutor<'e>,
{
    let row = sqlx::query_as::<_, IdempotencyRow>(
        "select workspace_id, key, method, path, request_hash, state, status_code,
                response_body, created_at, completed_at, expires_at
           from idempotency_key
          where workspace_id = $1 and key = $2 and expires_at > now()",
    )
    .bind(workspace_id.as_uuid())
    .bind(key)
    .fetch_optional(executor)
    .await?;
    Ok(row)
}

/// Store the response against the key.
///
/// # Errors
///
/// Any database failure.
pub async fn complete(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &str,
    status: u16,
    body: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query(
        "update idempotency_key
            set state = 'complete', status_code = $3, response_body = $4, completed_at = now()
          where workspace_id = $1 and key = $2",
    )
    .bind(workspace_id.as_uuid())
    .bind(key)
    .bind(i32::from(status))
    .bind(body)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Drop the claim.
///
/// Called when the response was a 5xx, and when the handler failed before it
/// produced one at all. **5xx responses are never stored** (design-api.md §1.8):
/// the first attempt may have done nothing, and a stored 500 would strand the
/// caller behind its own retry for 24 hours.
///
/// # Errors
///
/// Any database failure.
pub async fn release(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &str,
) -> Result<(), DbError> {
    sqlx::query("delete from idempotency_key where workspace_id = $1 and key = $2")
        .bind(workspace_id.as_uuid())
        .bind(key)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Delete expired records.
///
/// A retention tick's job, not a request's. Returns the number removed.
///
/// The statement is deliberately cross-tenant: expiry is not a tenant decision,
/// and a per-workspace sweep would need one scoped transaction per workspace to
/// clear a table whose rows are already unreadable.
///
/// # Errors
///
/// Any database failure.
pub async fn purge_expired<'e, E>(executor: E, batch: i64) -> Result<u64, DbError>
where
    E: PgExecutor<'e>,
{
    // outhey:cross-tenant-ok expiry is instance maintenance; the rows being
    // deleted are past their honoured lifetime for every tenant alike.
    let result = sqlx::query(
        "delete from idempotency_key
          where (workspace_id, key) in (
                select workspace_id, key from idempotency_key
                 where expires_at <= now()
                 limit $1)",
    )
    .bind(batch.max(1))
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// A stand-in for a record that expired between the claim and the read.
///
/// Shaped as `in_flight` with a fingerprint that matches nothing, so the caller
/// answers "retry" rather than replaying something it never read.
fn expired_placeholder(
    workspace_id: WorkspaceId,
    key: &str,
    method: &str,
    path: &str,
) -> IdempotencyRow {
    IdempotencyRow {
        workspace_id,
        key: key.to_owned(),
        method: method.to_owned(),
        path: path.to_owned(),
        request_hash: Vec::new(),
        state: "in_flight".to_owned(),
        status_code: None,
        response_body: None,
        created_at: DateTime::<Utc>::MIN_UTC,
        completed_at: None,
        expires_at: DateTime::<Utc>::MIN_UTC,
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn row(state: &str, status: Option<i32>, body: Option<serde_json::Value>) -> IdempotencyRow {
        IdempotencyRow {
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::nil()),
            key: "0190f2a1-4c3e-7f0a".to_owned(),
            method: "POST".to_owned(),
            path: "/api/v1/campaigns".to_owned(),
            request_hash: vec![0; 32],
            state: state.to_owned(),
            status_code: status,
            response_body: body,
            created_at: DateTime::<Utc>::MIN_UTC,
            completed_at: None,
            expires_at: DateTime::<Utc>::MAX_UTC,
        }
    }

    #[test]
    fn a_complete_record_yields_its_stored_response() {
        let stored = row("complete", Some(201), Some(serde_json::json!({"id": "x"})));
        let (status, body) = stored.stored_response().expect("a complete record replays");
        assert_eq!(status, 201);
        assert_eq!(body["id"], "x");
        assert!(!stored.is_in_flight());
    }

    #[test]
    fn a_half_record_is_never_replayed_as_a_fabricated_response() {
        assert!(row("complete", Some(201), None).stored_response().is_none());
        assert!(
            row("complete", None, Some(serde_json::json!({})))
                .stored_response()
                .is_none()
        );
    }

    #[test]
    fn an_in_flight_record_is_recognised() {
        assert!(row("in_flight", None, None).is_in_flight());
    }

    #[test]
    fn the_expired_placeholder_matches_no_fingerprint_and_replays_nothing() {
        let placeholder =
            expired_placeholder(WorkspaceId::from_uuid(uuid::Uuid::nil()), "k", "POST", "/x");
        assert!(placeholder.is_in_flight());
        assert!(placeholder.stored_response().is_none());
        assert!(
            placeholder.request_hash.is_empty(),
            "an empty hash can equal no real fingerprint, so this can never replay"
        );
    }

    #[test]
    fn the_claimable_methods_are_the_ones_the_column_permits() {
        // `check (method in ('POST','PATCH','PUT','DELETE'))` in
        // 0063_rate_limit_idempotency.sql. A GET here would be a constraint
        // violation at runtime rather than a rejection at the edge.
        assert_eq!(CLAIMABLE_METHODS, ["POST", "PATCH", "PUT", "DELETE"]);
        assert!(!CLAIMABLE_METHODS.contains(&"GET"));
    }

    #[test]
    fn retention_matches_what_the_documentation_promises() {
        assert_eq!(RETENTION_HOURS, 24);
    }

    #[test]
    fn the_claim_is_one_atomic_statement_that_can_take_over_an_expired_record() {
        // Two properties in one statement. If the `where` clause is ever
        // dropped, a repeat with a live key silently re-executes; if the
        // `on conflict` arm is ever dropped, a key becomes unusable for a day
        // after its record expires but before the sweep removes it.
        assert!(CLAIM_SQL.contains("on conflict (workspace_id, key) do update"));
        assert!(CLAIM_SQL.contains("where idempotency_key.expires_at <= now()"));
        assert!(CLAIM_SQL.contains("returning state"));
        assert!(
            !CLAIM_SQL.contains("select"),
            "a select before the insert would be the race this statement exists to close"
        );
    }
}
