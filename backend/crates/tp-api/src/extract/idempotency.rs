//! `Idempotency-Key` — the API-surface half of double-send prevention.
//!
//! Two independent mechanisms protect against a duplicate email, and **neither
//! is sufficient alone** (design-api.md §1.8):
//!
//! - This header protects the *API surface*: a client that retries a timed-out
//!   `POST` gets the first response back rather than starting the work twice.
//! - A unique constraint on `(campaign_id, lead_id, step_id, variant_id)` and a
//!   compare-and-swap on `scheduled_send` protect the *outbox*, where the
//!   duplicate would actually cost a prospect two emails (design-backend.md §9).
//!
//! # The rules
//!
//! | Situation | Result |
//! |---|---|
//! | New key | Claim it, run the request, store the response |
//! | Same key, same fingerprint, complete | Replay the stored response verbatim, with `Idempotent-Replay: true` |
//! | Same key, different fingerprint | `409 idempotency_key_reuse` |
//! | Same key, still running | `409 idempotency_key_in_flight`, `Retry-After: 1` |
//! | Response was 5xx | **Not stored.** A retry after a server error genuinely re-executes |
//!
//! Records live 24 hours. Long enough for a retry storm, short enough for the
//! table to stay small; a client retrying a day later re-executes, and the docs
//! say so loudly.

use axum::response::{IntoResponse as _, Response};
use http::{HeaderMap, HeaderValue, StatusCode};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use tp_db::repo::idempotency as repo;
use tp_domain::ids::WorkspaceId;

use crate::error::{ApiError, ErrorCode};

/// The header name.
pub const HEADER: &str = "idempotency-key";
/// Set on a replayed response.
pub const REPLAY_HEADER: &str = "idempotent-replay";

/// How long a record is honoured.
pub const RETENTION_HOURS: i64 = repo::RETENTION_HOURS;

const MIN_KEY_LEN: usize = 8;
const MAX_KEY_LEN: usize = 255;

/// A validated `Idempotency-Key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Validate a client-supplied key.
    ///
    /// The length floor exists because a one-character key collides across
    /// unrelated requests from the same workspace, and the resulting replay
    /// would return one caller's response to another.
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let trimmed = value.trim();
        if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&trimmed.chars().count()) {
            return Err(ApiError::with_detail(
                ErrorCode::ValidationFailed,
                format!(
                    "Idempotency-Key must be {MIN_KEY_LEN}–{MAX_KEY_LEN} characters; \
                     a UUIDv4 is the recommended shape"
                ),
            ));
        }
        if !trimmed.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return Err(ApiError::with_detail(
                ErrorCode::ValidationFailed,
                "Idempotency-Key must be printable ASCII",
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Read it from request headers, or refuse the request.
    ///
    /// For the endpoints design-api.md §1.8 marks `Idem: req` — campaign
    /// activation, sending or scheduling a message, a bulk import commit, a
    /// credit-consuming call, every billing mutation. These are the operations
    /// where a duplicate costs money, reputation, or a second email to a
    /// prospect, and a client that has not thought about retries should be told
    /// so before it discovers it the expensive way.
    pub fn require(headers: &HeaderMap) -> Result<Self, ApiError> {
        Self::from_headers(headers)?.ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::ValidationFailed,
                "this endpoint requires an Idempotency-Key header (8–255 characters, \
                 a UUIDv4 is the recommended shape). It is required because a duplicate \
                 here is not free — retrying without one can send twice or charge twice.",
            )
        })
    }

    /// Read it from request headers, if present.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, ApiError> {
        let Some(value) = headers.get(HEADER) else {
            return Ok(None);
        };
        let text = value.to_str().map_err(|_| {
            ApiError::with_detail(ErrorCode::ValidationFailed, "Idempotency-Key must be ASCII")
        })?;
        Self::parse(text).map(Some)
    }

    /// The key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// SHA-256 of (method, path, sorted query, canonical body).
///
/// The point is to catch a client that reuses a key for a *different* request —
/// almost always a bug in its retry logic, and one that would otherwise return
/// the wrong response with a 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestFingerprint([u8; 32]);

impl RequestFingerprint {
    /// Compute the fingerprint.
    ///
    /// The query string is sorted so `?a=1&b=2` and `?b=2&a=1` — the same
    /// request — do not look like a key reuse.
    #[must_use]
    pub fn compute(method: &str, path: &str, query: &str, body: &[u8]) -> Self {
        let mut pairs: Vec<&str> = query.split('&').filter(|part| !part.is_empty()).collect();
        pairs.sort_unstable();

        let mut hasher = Sha256::new();
        hasher.update(method.as_bytes());
        hasher.update(b"\n");
        hasher.update(path.as_bytes());
        hasher.update(b"\n");
        hasher.update(pairs.join("&").as_bytes());
        hasher.update(b"\n");
        hasher.update(body);

        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        Self(out)
    }

    /// The raw digest, for the `bytea` column.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// What a claim attempt found.
#[derive(Debug)]
pub enum Claim {
    /// The key is ours. Run the request, then call [`complete`].
    Fresh,
    /// A completed request with this key and this fingerprint. Replay it.
    Replay {
        /// The stored status code.
        status: u16,
        /// The stored body.
        body: serde_json::Value,
    },
}

/// Take the key, or find out why we cannot.
///
/// Runs inside the caller's transaction so the claim commits with whatever the
/// request writes: a claim that committed separately could survive a rolled-back
/// request and block the retry that should have succeeded.
///
/// The `in_flight` row is the lock, and the statement that writes it is a
/// single atomic upsert (`tp_db::repo::idempotency`), so two concurrent requests
/// with one key produce exactly one `Fresh`.
pub async fn claim(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &IdempotencyKey,
    fingerprint: RequestFingerprint,
    method: &str,
    path: &str,
) -> Result<Claim, ApiError> {
    if !repo::CLAIMABLE_METHODS.contains(&method) {
        // The column's check constraint permits POST, PATCH, PUT and DELETE.
        // Refusing here names the mistake; letting it through would surface as
        // a constraint violation and a 500.
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            format!("Idempotency-Key does not apply to {method}; a GET is already idempotent"),
        ));
    }

    let taken = match repo::claim(
        conn,
        workspace_id,
        key.as_str(),
        fingerprint.as_bytes(),
        method,
        path,
    )
    .await
    .map_err(ApiError::from)?
    {
        repo::Claim::Fresh => return Ok(Claim::Fresh),
        repo::Claim::Taken(row) => row,
    };

    // Somebody already has it. Which of the three cases is it?
    if taken.request_hash.as_slice() != fingerprint.as_bytes().as_slice() {
        return Err(ApiError::with_detail(
            ErrorCode::IdempotencyKeyReuse,
            "this Idempotency-Key was used for a different request. \
             Generate a new key for a new request, and reuse a key only when retrying \
             the identical one.",
        ));
    }

    if taken.is_in_flight() {
        return Err(ApiError::new(ErrorCode::IdempotencyKeyInFlight).with_retry_after(1));
    }

    // `idempotency_complete_shape` makes a half-record impossible in the
    // database, but a caller must never be handed one as if it were a real
    // response — a fabricated `200` is worse than asking the client to retry.
    taken.stored_response().map_or_else(
        || Err(ApiError::new(ErrorCode::IdempotencyKeyInFlight).with_retry_after(1)),
        |(status, body)| Ok(Claim::Replay { status, body }),
    )
}

/// Render a stored response, marked as the replay it is.
///
/// The status is replayed with the body, **including a 4xx**: the first request
/// having been rejected is itself the answer, and re-running the handler to
/// produce the same rejection is work nobody needs.
#[must_use]
pub fn replay_response(status: u16, body: &serde_json::Value) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut response = (status, axum::Json(body.clone())).into_response();
    response
        .headers_mut()
        .insert(REPLAY_HEADER, HeaderValue::from_static("true"));
    response
}

/// The claim a handler holds between taking a key and answering.
///
/// Obtained from [`begin`]. Holding one is the promise to call
/// [`Guard::finish`] — a claim that is never finished blocks its own retry for
/// the full retention window, which is the one failure mode of this mechanism
/// that a client cannot work around.
#[derive(Debug, Clone)]
pub struct Guard {
    workspace_id: WorkspaceId,
    key: IdempotencyKey,
}

impl Guard {
    /// The key being held.
    #[must_use]
    pub const fn key(&self) -> &IdempotencyKey {
        &self.key
    }

    /// Store the response, or release the claim if there is nothing worth
    /// storing.
    ///
    /// Must run on the **same** connection and transaction as the work it
    /// describes. A claim that committed separately could outlive a rolled-back
    /// request and then block the retry that should have succeeded.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn finish(
        &self,
        conn: &mut PgConnection,
        status: u16,
        body: &serde_json::Value,
    ) -> Result<(), ApiError> {
        complete(conn, self.workspace_id, &self.key, status, body).await
    }

    /// Release the claim without storing anything.
    ///
    /// For the handler that failed before it produced a response at all. The
    /// next attempt is then a genuinely fresh request rather than a
    /// `409 idempotency_key_in_flight` for the next 24 hours.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn abandon(&self, conn: &mut PgConnection) -> Result<(), ApiError> {
        repo::release(conn, self.workspace_id, self.key.as_str())
            .await
            .map_err(ApiError::from)
    }
}

/// What [`begin`] decided.
#[derive(Debug)]
pub enum Begin {
    /// Run the request, then call [`Guard::finish`].
    Proceed(Guard),
    /// Do not run the request. Return this response instead.
    Replay(Box<Response>),
}

/// Enforce `Idempotency-Key` for one request: claim, replay, or refuse.
///
/// The three outcomes design-api.md §1.8 fixes:
///
/// - a new key is claimed and the handler runs;
/// - a repeat with the **same** key and the **same** fingerprint replays the
///   stored response verbatim, with `Idempotent-Replay: true`;
/// - a repeat with the same key and a **different** fingerprint is
///   `409 idempotency_key_reuse`, because returning the first request's
///   response to a second, different request would be the wrong answer served
///   with a `200`.
///
/// # Errors
///
/// `409 idempotency_key_reuse`, `409 idempotency_key_in_flight`, or a database
/// failure.
pub async fn begin(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &IdempotencyKey,
    fingerprint: RequestFingerprint,
    method: &str,
    path: &str,
) -> Result<Begin, ApiError> {
    match claim(conn, workspace_id, key, fingerprint, method, path).await? {
        Claim::Fresh => Ok(Begin::Proceed(Guard {
            workspace_id,
            key: key.clone(),
        })),
        Claim::Replay { status, body } => {
            Ok(Begin::Replay(Box::new(replay_response(status, &body))))
        }
    }
}

/// Store the response against the key.
///
/// **5xx responses are never stored.** A retry after a server error must
/// genuinely re-execute — the first attempt may have done nothing at all, and
/// replaying a 500 forever would strand the caller.
pub async fn complete(
    conn: &mut PgConnection,
    workspace_id: WorkspaceId,
    key: &IdempotencyKey,
    status: u16,
    body: &serde_json::Value,
) -> Result<(), ApiError> {
    if status >= 500 {
        // Release the claim so the retry is a fresh request rather than an
        // `in_flight` conflict for the next 24 hours.
        return repo::release(conn, workspace_id, key.as_str())
            .await
            .map_err(ApiError::from);
    }

    repo::complete(conn, workspace_id, key.as_str(), status, body)
        .await
        .map_err(ApiError::from)
}

// ── The combinator a handler actually calls ─────────────────────────────────

/// The work a handler does between claiming a key and answering.
///
/// A boxed future rather than a bare `async` closure because it borrows the
/// connection the claim was taken on — the claim and the work have to commit
/// together, so they cannot be on different connections.
pub type Work<'c> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(StatusCode, serde_json::Value), ApiError>>
            + Send
            + 'c,
    >,
>;

/// A `commit` that could not land, as the problem document the caller gets.
///
/// `sqlx::Error` goes through [`tp_db::DbError`] rather than being mapped here,
/// so a failed commit is classified — a serialization failure, a lost
/// connection, a constraint — by the same table that classifies every other
/// database error on the way out.
fn commit_failed(error: sqlx::Error) -> ApiError {
    ApiError::from(tp_db::DbError::from(error))
}

/// A validated key together with the fingerprint of the request that brought
/// it: everything [`Plan::run`] needs, decided before any work begins.
///
/// Built by [`Plan::require`] on the routes design-api.md §1.8 marks
/// `Idem: req` — campaign activation, sending or scheduling a message, a bulk
/// import commit, a credit-consuming call, every billing mutation — and by
/// [`Plan::optional`] on the ones marked `Idem: yes`.
#[derive(Debug, Clone)]
pub struct Plan {
    key: IdempotencyKey,
    fingerprint: RequestFingerprint,
    method: String,
    path: String,
}

impl Plan {
    /// `Idem: req` — refuse the request when the header is absent.
    ///
    /// `body` is the raw bytes as they arrived. Fingerprinting the bytes rather
    /// than a re-serialization of the parsed value is what makes "same key,
    /// different body" detectable at all: two requests that deserialize to the
    /// same struct but differ in a field the struct ignores are the same
    /// request as far as this endpoint is concerned, and two that differ in a
    /// field it reads are not.
    ///
    /// # Errors
    ///
    /// `422 validation_failed` when the header is missing or malformed.
    pub fn require(
        method: &http::Method,
        uri: &http::Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<Self, ApiError> {
        let key = IdempotencyKey::require(headers)?;
        Ok(Self::with_key(key, method, uri, body))
    }

    /// `Idem: yes` — accept a key when one is offered, and carry on when it is
    /// not.
    ///
    /// # Errors
    ///
    /// `422 validation_failed` when a key is present but malformed. A key
    /// nobody can honour is worse than no key: the client believes it has
    /// retry safety it does not have.
    pub fn optional(
        method: &http::Method,
        uri: &http::Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<Option<Self>, ApiError> {
        Ok(
            IdempotencyKey::from_headers(headers)?
                .map(|key| Self::with_key(key, method, uri, body)),
        )
    }

    fn with_key(key: IdempotencyKey, method: &http::Method, uri: &http::Uri, body: &[u8]) -> Self {
        Self {
            key,
            fingerprint: RequestFingerprint::compute(
                method.as_str(),
                uri.path(),
                uri.query().unwrap_or_default(),
                body,
            ),
            method: method.as_str().to_owned(),
            path: uri.path().to_owned(),
        }
    }

    /// The key being held.
    #[must_use]
    pub const fn key(&self) -> &IdempotencyKey {
        &self.key
    }

    /// The fingerprint of the request that brought it.
    #[must_use]
    pub const fn fingerprint(&self) -> RequestFingerprint {
        self.fingerprint
    }

    /// Claim the key on this connection.
    ///
    /// Prefer [`Plan::run`], which cannot forget to finish the claim.
    ///
    /// # Errors
    ///
    /// `409 idempotency_key_reuse`, `409 idempotency_key_in_flight`, or a
    /// database failure.
    pub async fn begin(
        &self,
        conn: &mut PgConnection,
        workspace_id: WorkspaceId,
    ) -> Result<Begin, ApiError> {
        begin(
            conn,
            workspace_id,
            &self.key,
            self.fingerprint,
            &self.method,
            &self.path,
        )
        .await
    }

    /// `begin` → work → [`Guard::finish`], in one call.
    ///
    /// The three outcomes design-api.md §1.8 fixes, without the handler having
    /// to spell any of them out:
    ///
    /// - a **new** key is claimed, `work` runs, and its response is stored;
    /// - a repeat with the **same** key and the **same** fingerprint never
    ///   reaches `work` at all — the stored response is replayed verbatim with
    ///   `Idempotent-Replay: true`, so a retried campaign launch launches once
    ///   and a retried import imports once;
    /// - a repeat with the same key and a **different** fingerprint is
    ///   `409 idempotency_key_reuse`, because handing the first request's
    ///   response to a second, different request would be the wrong answer
    ///   served with a `200`.
    ///
    /// `conn` must be the caller's **transaction**, and the caller commits it.
    /// The claim, the work and the stored response then commit as one: a claim
    /// that committed separately could outlive a rolled-back request and block
    /// the retry that should have succeeded.
    ///
    /// When `work` returns `Err`, the error propagates and the caller's
    /// transaction is never committed, so the claim rolls back with the work and
    /// the retry genuinely re-executes. A handler that wants a rejection
    /// *replayed* instead returns it as `Ok((status, body))` — the stored status
    /// is replayed with the body, 4xx included. A `5xx` handed back that way is
    /// never stored, per [`complete`].
    ///
    /// # Errors
    ///
    /// Whatever `work` returns, the two `409`s above, or a database failure.
    pub async fn run<F>(
        &self,
        conn: &mut PgConnection,
        workspace_id: WorkspaceId,
        work: F,
    ) -> Result<Response, ApiError>
    where
        F: for<'c> FnOnce(&'c mut PgConnection) -> Work<'c> + Send,
    {
        let guard = match self.begin(conn, workspace_id).await? {
            Begin::Replay(response) => return Ok(*response),
            Begin::Proceed(guard) => guard,
        };
        let (status, body) = work(conn).await?;
        guard.finish(conn, status.as_u16(), &body).await?;
        Ok((status, axum::Json(body)).into_response())
    }

    /// `begin` → work → [`Guard::finish`], for work that owns its own
    /// transactions.
    ///
    /// [`Plan::run`] is the better shape and should be preferred: it commits the
    /// claim with the work, so neither can outlive the other. It requires the
    /// work to run on the connection it is handed, and the campaign and lead
    /// services do not — each opens its own scoped transaction internally. This
    /// variant exists for exactly those callers, and it differs in one way that
    /// matters:
    ///
    /// **It never holds a connection across the work.** The claim is taken and
    /// committed on a short transaction, the connection goes back to the pool,
    /// the work runs, and a second short transaction stores the response. The
    /// obvious alternative — hold the claim's transaction open and let the
    /// service acquire a *second* connection underneath it — spends two
    /// connections per in-flight request, and under load enough of those
    /// requests to fill the pool would each be waiting on a connection the
    /// others are holding. That is a pool-wide stall for the whole instance, on
    /// every endpoint, triggered by load rather than by a bug, and it would
    /// never show up in a test.
    ///
    /// The price, stated plainly: between the claim committing and the response
    /// being stored the record is `in_flight`, so a process killed in that
    /// window leaves a key that answers `409 idempotency_key_in_flight` until
    /// its 24-hour retention passes. A client works around it with a new key;
    /// what stops the retry from *duplicating* the effect is the structural
    /// guard on the resource itself — an already-active campaign refuses to
    /// activate, a confirmed import batch refuses to be confirmed again. That is
    /// design-api.md §1.8's "neither is sufficient alone" doing its half of the
    /// job.
    ///
    /// When `work` returns `Err` the claim is released before the error
    /// propagates, so the retry genuinely re-executes. As with [`Plan::run`], a
    /// handler that wants a rejection *replayed* returns it as `Ok((status,
    /// body))`; a `5xx` handed back that way is never stored, per [`complete`].
    ///
    /// # Errors
    ///
    /// Whatever `work` returns, `409 idempotency_key_reuse`,
    /// `409 idempotency_key_in_flight`, or a database failure.
    /// Like [`Plan::run_scoped`], but the stored response is a marker rather
    /// than the real body.
    ///
    /// For routes that return a **plaintext secret** — rolling an API key,
    /// rotating a webhook signing secret. Storing those verbatim would put the
    /// secret in `idempotency_key.response_body` for the whole retention
    /// window, so a value the product otherwise shows exactly once would sit in
    /// a second table for 24 hours. Row-level security still applies there, but
    /// "shown once" and "kept for a day" are different promises, and the
    /// stronger one is the one worth keeping.
    ///
    /// The caller of the original request gets the real secret. A **replay**
    /// gets the marker: the operation happened, it will not happen twice, and
    /// the secret is not recoverable from here. That is the honest answer — the
    /// alternatives are a replay that returns 200 with no secret in it (a lie
    /// to a client that then cannot deploy), or no idempotency at all (a retry
    /// rolls twice and the caller holds neither secret).
    pub async fn run_scoped_sensitive<F, Fut>(
        &self,
        pool: &sqlx::PgPool,
        scope: &tp_db::WorkspaceScope,
        workspace_id: WorkspaceId,
        work: F,
    ) -> Result<Response, ApiError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<(StatusCode, serde_json::Value), ApiError>> + Send,
    {
        self.run_scoped_inner(pool, scope, workspace_id, work, true)
            .await
    }

    pub async fn run_scoped<F, Fut>(
        &self,
        pool: &sqlx::PgPool,
        scope: &tp_db::WorkspaceScope,
        workspace_id: WorkspaceId,
        work: F,
    ) -> Result<Response, ApiError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<(StatusCode, serde_json::Value), ApiError>> + Send,
    {
        self.run_scoped_inner(pool, scope, workspace_id, work, false)
            .await
    }

    /// Run `work` under the claim if the client offered a key, and plainly if
    /// it did not.
    ///
    /// This is the whole body of an `Idem: yes` route, which design-api.md §1.8
    /// defines as "accepts `Idempotency-Key` and deduplicates" — *accepts*, not
    /// *requires*. Written out by hand it is a four-line `match` that is easy
    /// to get subtly wrong in the direction that matters: reaching for
    /// [`Idempotent`] instead of [`MaybeIdempotent`] turns an optional header
    /// into a mandatory one and answers `422` to every client that followed the
    /// specification. That happened on four CRM routes before this existed.
    ///
    /// Two of those four went back: `POST /crm/deals/{id}/move` and `POST
    /// /crm/deals/bulk` are `Idem: req` and use [`Plan::run_scoped`] directly.
    /// The blanket conversion had been too wide — those two append to a
    /// `deal_stage_history` audit trail and fire `deal_stage_changed` with
    /// nothing de-duplicating either, so "accepted, never demanded" let a
    /// timed-out retry write the interval twice. `POST /crm/pipelines` and
    /// `POST /crm/deals` stayed here, where they belong.
    ///
    /// `run_scoped`, not `run`, on the claimed path: services here open their
    /// own transaction, and holding the claim's connection across it spends two
    /// pool connections per in-flight request.
    ///
    /// # Errors
    ///
    /// Whatever `work` returns, plus the two `409`s on the claimed path.
    pub async fn run_optional<F, Fut>(
        plan: Option<Self>,
        pool: &sqlx::PgPool,
        scope: &tp_db::WorkspaceScope,
        workspace_id: WorkspaceId,
        status: StatusCode,
        work: F,
    ) -> Result<Response, ApiError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<serde_json::Value, ApiError>> + Send,
    {
        match plan {
            Some(plan) => {
                plan.run_scoped(pool, scope, workspace_id, move || async move {
                    work().await.map(|body| (status, body))
                })
                .await
            }
            None => Ok((status, axum::Json(work().await?)).into_response()),
        }
    }

    async fn run_scoped_inner<F, Fut>(
        &self,
        pool: &sqlx::PgPool,
        scope: &tp_db::WorkspaceScope,
        workspace_id: WorkspaceId,
        work: F,
        withhold_body: bool,
    ) -> Result<Response, ApiError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<(StatusCode, serde_json::Value), ApiError>> + Send,
    {
        let mut tx = scope.begin(pool).await.map_err(ApiError::from)?;
        let claimed = self.begin(&mut tx, workspace_id).await;
        // The claim is committed either way: on a replay there is nothing to
        // undo, and on a refusal the transaction only ever read.
        let guard = match claimed {
            Ok(Begin::Proceed(guard)) => {
                tx.commit().await.map_err(commit_failed)?;
                guard
            }
            Ok(Begin::Replay(response)) => {
                tx.commit().await.map_err(commit_failed)?;
                return Ok(*response);
            }
            Err(error) => return Err(error),
        };

        let outcome = work().await;

        let mut tx = scope.begin(pool).await.map_err(ApiError::from)?;
        match outcome {
            Ok((status, body)) => {
                // The work has already committed. A failure to *store* its
                // response must not be reported as a failure of the work — that
                // would have the client retry something that already happened.
                // It is logged instead, and the key stays `in_flight` until
                // retention, which asks the client to wait rather than to
                // repeat.
                // What gets *stored* may differ from what gets *returned*. On a
                // sensitive route the caller receives the real secret and the
                // record keeps only a marker, so a replay cannot hand the
                // secret to anyone.
                let stored = if withhold_body {
                    &serde_json::json!({
                        "object": "idempotent_replay_withheld",
                        "detail": "This request was already performed and will not be performed \
                                   again. It returned a secret that is shown once and is not \
                                   stored, so it cannot be replayed. Roll again to obtain a new \
                                   one.",
                    })
                } else {
                    &body
                };
                if let Err(error) = guard.finish(&mut tx, status.as_u16(), stored).await {
                    tracing::error!(
                        %error,
                        key = guard.key().as_str(),
                        "the work succeeded but its idempotent response could not be stored; a \
                         retry of this key will be answered 409 idempotency_key_in_flight until \
                         the record expires"
                    );
                } else if let Err(error) = tx.commit().await.map_err(commit_failed) {
                    tracing::error!(
                        %error,
                        key = guard.key().as_str(),
                        "the work succeeded but its idempotent response could not be committed; a \
                         retry of this key will be answered 409 idempotency_key_in_flight until \
                         the record expires"
                    );
                }
                Ok((status, axum::Json(body)).into_response())
            }
            Err(error) => {
                // Release, so the next attempt is a fresh request rather than a
                // conflict with a claim whose work never happened. A failure
                // here is logged and swallowed: the caller is owed the error
                // that actually stopped their request, not a second one about
                // our bookkeeping.
                if let Err(release) = guard.abandon(&mut tx).await {
                    tracing::warn!(
                        %release,
                        key = guard.key().as_str(),
                        "could not release an idempotency claim after the request failed; the \
                         retry must use a new key until the record expires"
                    );
                } else if let Err(release) = tx.commit().await.map_err(commit_failed) {
                    tracing::warn!(
                        %release,
                        key = guard.key().as_str(),
                        "could not commit the release of an idempotency claim after the request \
                         failed; the retry must use a new key until the record expires"
                    );
                }
                Err(error)
            }
        }
    }
}

/// An `Idem: req` route that carries **no request body**.
///
/// `POST /leads/imports/{id}/confirm` is the shape: the batch id is in the path,
/// there is nothing to send, and a duplicate writes a workspace's leads twice.
/// [`Idempotent`] cannot serve it — it reads and parses a JSON body — so this
/// one is a `FromRequestParts` extractor and fingerprints the method, path and
/// sorted query against an **empty** body.
///
/// Deliberately a distinct type rather than a `FromRequestParts` impl on
/// [`Plan`] itself. A bodyless plan ignores the body, and a route with a body
/// that picked it up by accident would fingerprint two genuinely different
/// requests identically — and then replay the first one's response for the
/// second. Making the caller name the bodyless case keeps that mistake from
/// being a one-word slip.
#[derive(Debug, Clone)]
pub struct IdempotentAction {
    /// The claim to run the work under.
    pub plan: Plan,
}

impl IdempotentAction {
    /// Build the claim from the request line alone.
    ///
    /// The body is `b""` on purpose and not by omission: a bodyless route has
    /// nothing else to distinguish two requests with one key, so the path — and
    /// the resource id in it — is the whole fingerprint.
    ///
    /// # Errors
    ///
    /// `422 validation_failed` when the header is missing or malformed.
    pub fn from_parts(
        method: &http::Method,
        uri: &http::Uri,
        headers: &HeaderMap,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            plan: Plan::require(method, uri, headers, b"")?,
        })
    }
}

impl axum::extract::FromRequestParts<crate::AppState> for IdempotentAction {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &crate::AppState,
    ) -> Result<Self, Self::Rejection> {
        Self::from_parts(&parts.method, &parts.uri, &parts.headers)
    }
}

/// A JSON body on an `Idem: req` route, with its claim plan.
///
/// One extractor rather than four, so a route that requires a key says so in
/// its signature and cannot quietly stop requiring one:
///
/// ```ignore
/// async fn activate(
///     State(state): State<AppState>,
///     scope: ScopedGuarded,
///     Path(id): Path<CampaignId>,
///     Idempotent { body, plan }: Idempotent<ActivateRequest>,
/// ) -> Result<Response, ApiError> {
///     let mut tx = scope.begin(state.ctx.pool()).await?;
///     let response = plan
///         .run(&mut tx, scope.workspace_id(), |conn| {
///             Box::pin(async move { activate_campaign(conn, id, &body).await })
///         })
///         .await?;
///     tx.commit().await?;
///     Ok(response)
/// }
/// ```
///
/// The body is read once. It is deserialized through [`crate::extract::ValidJson`]
/// so the `Content-Type` check, the JSON-Pointer errors and the `Validate` pass
/// are the same ones every other route gets, and the bytes it was parsed from
/// are what the fingerprint covers.
#[derive(Debug, Clone)]
pub struct Idempotent<T> {
    /// The parsed, validated request body.
    pub body: T,
    /// The claim to run the work under.
    pub plan: Plan,
}

impl<T> axum::extract::FromRequest<crate::AppState> for Idempotent<T>
where
    T: serde::de::DeserializeOwned + tp_domain::error::Validate,
{
    type Rejection = ApiError;

    async fn from_request(
        request: axum::extract::Request,
        state: &crate::AppState,
    ) -> Result<Self, Self::Rejection> {
        // The key is checked **before** the body is parsed, and the order is
        // the whole point of doing it in two steps rather than leaving it to
        // `Plan::require` below.
        //
        // A missing `Idempotency-Key` is a property of the request line; a
        // malformed body is a property of the body. When both were wrong the
        // body error won, and the caller was told `/confirm_name is required`
        // by a `DELETE /workspaces/{id}` that would have refused it for having
        // no key even with a perfect body. So the client fixes the body,
        // retries, and only then discovers the header — having learned the
        // wrong lesson about which of its requests are retry-safe.
        //
        // This can only ever turn one `422` into a different, more accurate
        // `422`: without a key `Plan::require` was going to refuse the request
        // anyway, a few lines further down.
        IdempotencyKey::require(request.headers())?;
        let (parts, raw, body) = read_body(request, state).await?;
        let plan = Plan::require(&parts.0, &parts.1, &parts.2, &raw)?;
        Ok(Self { body, plan })
    }
}

/// A JSON body on an `Idem: yes` route: the same, with the key optional.
#[derive(Debug, Clone)]
pub struct MaybeIdempotent<T> {
    /// The parsed, validated request body.
    pub body: T,
    /// The claim, when the client offered a key.
    pub plan: Option<Plan>,
}

impl<T> axum::extract::FromRequest<crate::AppState> for MaybeIdempotent<T>
where
    T: serde::de::DeserializeOwned + tp_domain::error::Validate,
{
    type Rejection = ApiError;

    async fn from_request(
        request: axum::extract::Request,
        state: &crate::AppState,
    ) -> Result<Self, Self::Rejection> {
        let (parts, raw, body) = read_body(request, state).await?;
        let plan = Plan::optional(&parts.0, &parts.1, &parts.2, &raw)?;
        Ok(Self { body, plan })
    }
}

/// Read the body once, keeping the bytes the fingerprint needs.
///
/// The request is rebuilt around the bytes already read and handed to
/// [`crate::extract::ValidJson`] rather than being deserialized here, so the
/// `Content-Type` refusal and the pointer-bearing parse errors stay in one
/// place. `Bytes` is reference-counted, so the rebuild copies nothing.
async fn read_body<T>(
    request: axum::extract::Request,
    state: &crate::AppState,
) -> Result<((http::Method, http::Uri, HeaderMap), bytes::Bytes, T), ApiError>
where
    T: serde::de::DeserializeOwned + tp_domain::error::Validate,
{
    use axum::extract::FromRequest as _;

    let method = request.method().clone();
    let uri = request.uri().clone();
    let headers = request.headers().clone();

    let raw = bytes::Bytes::from_request(request, state)
        .await
        .map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::new(ErrorCode::PayloadTooLarge)
            } else {
                ApiError::with_detail(
                    ErrorCode::MalformedJson,
                    "the request body could not be read",
                )
            }
        })?;

    let mut rebuilt = axum::extract::Request::new(axum::body::Body::from(raw.clone()));
    *rebuilt.method_mut() = method.clone();
    *rebuilt.uri_mut() = uri.clone();
    *rebuilt.headers_mut() = headers.clone();
    let crate::extract::ValidJson(body) =
        crate::extract::ValidJson::<T>::from_request(rebuilt, state).await?;

    Ok(((method, uri, headers), raw, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn a_uuid_shaped_key_is_accepted() {
        let key = IdempotencyKey::parse("0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10").expect("valid");
        assert_eq!(key.as_str(), "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10");
    }

    #[test]
    fn a_short_key_is_refused_because_it_would_collide() {
        let error = IdempotencyKey::parse("abc").expect_err("too short");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        assert!(error.to_string().contains("8–255"));
    }

    #[test]
    fn an_over_long_key_is_refused() {
        assert!(IdempotencyKey::parse(&"x".repeat(256)).is_err());
        assert!(IdempotencyKey::parse(&"x".repeat(255)).is_ok());
    }

    #[test]
    fn control_characters_are_refused() {
        assert!(IdempotencyKey::parse("abcdefgh\u{0}ij").is_err());
        assert!(IdempotencyKey::parse("abcdefgh\nij").is_err());
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_not_rejected() {
        let key = IdempotencyKey::parse("  0190f2a14c3e7f0a  ").expect("valid");
        assert_eq!(key.as_str(), "0190f2a14c3e7f0a");
    }

    #[test]
    fn a_missing_header_is_not_an_error() {
        let headers = HeaderMap::new();
        assert!(
            IdempotencyKey::from_headers(&headers)
                .expect("no header is fine")
                .is_none()
        );
    }

    #[test]
    fn a_present_header_is_validated() {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_static("0190f2a1-4c3e-7f0a"));
        assert!(
            IdempotencyKey::from_headers(&headers)
                .expect("valid")
                .is_some()
        );

        let mut bad = HeaderMap::new();
        bad.insert(HEADER, HeaderValue::from_static("short"));
        assert!(IdempotencyKey::from_headers(&bad).is_err());
    }

    #[test]
    fn the_fingerprint_covers_method_path_query_and_body() {
        let base = RequestFingerprint::compute("POST", "/api/v1/campaigns", "", br#"{"a":1}"#);
        assert_ne!(
            base,
            RequestFingerprint::compute("PATCH", "/api/v1/campaigns", "", br#"{"a":1}"#)
        );
        assert_ne!(
            base,
            RequestFingerprint::compute("POST", "/api/v1/leads", "", br#"{"a":1}"#)
        );
        assert_ne!(
            base,
            RequestFingerprint::compute("POST", "/api/v1/campaigns", "x=1", br#"{"a":1}"#)
        );
        assert_ne!(
            base,
            RequestFingerprint::compute("POST", "/api/v1/campaigns", "", br#"{"a":2}"#)
        );
    }

    #[test]
    fn query_parameter_order_does_not_change_the_fingerprint() {
        // The same request written two ways must not look like a key reuse.
        assert_eq!(
            RequestFingerprint::compute("POST", "/x", "a=1&b=2", b""),
            RequestFingerprint::compute("POST", "/x", "b=2&a=1", b"")
        );
    }

    #[test]
    fn the_fingerprint_is_a_full_sha256() {
        let fingerprint = RequestFingerprint::compute("POST", "/x", "", b"");
        assert_eq!(fingerprint.as_bytes().len(), 32);
        // The `request_hash` column is `bytea check (octet_length(...) = 32)`.
    }

    #[test]
    fn retention_matches_what_the_documentation_promises() {
        assert_eq!(RETENTION_HOURS, 24);
    }

    #[test]
    fn a_required_key_is_refused_by_name_when_it_is_missing() {
        let error = IdempotencyKey::require(&HeaderMap::new()).expect_err("required");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        assert!(error.to_string().contains("Idempotency-Key"));

        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_static("0190f2a1-4c3e-7f0a"));
        assert!(IdempotencyKey::require(&headers).is_ok());
    }

    #[test]
    fn a_replay_says_so_and_repeats_the_stored_status() {
        let response = replay_response(201, &serde_json::json!({"id": "camp_1"}));
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()[REPLAY_HEADER], "true");
        assert_eq!(
            response.headers()[http::header::CONTENT_TYPE],
            "application/json"
        );
    }

    #[test]
    fn a_stored_4xx_is_replayed_rather_than_re_executed() {
        // design-api.md §1.8: "The stored status code is replayed with it,
        // including 4xx." Re-running a handler to reproduce a rejection is
        // work nobody needs, and the second run might not reproduce it.
        let response = replay_response(422, &serde_json::json!({"code": "validation_failed"}));
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response.headers()[REPLAY_HEADER], "true");
    }

    fn uri(path: &str) -> http::Uri {
        path.parse().expect("valid uri")
    }

    #[test]
    fn a_bodyless_action_still_demands_a_key() {
        // `POST /leads/imports/{id}/confirm` sends nothing, and writes a
        // workspace's leads. "No body" must not become "no key".
        let error = IdempotentAction::from_parts(
            &http::Method::POST,
            &uri("/api/v1/leads/imports/0190f2a1/confirm"),
            &HeaderMap::new(),
        )
        .expect_err("required");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        assert!(error.to_string().contains("Idempotency-Key"));
    }

    #[test]
    fn a_bodyless_action_is_fingerprinted_by_the_resource_in_its_path() {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_static("0190f2a1-4c3e-7f0a"));

        let one = IdempotentAction::from_parts(
            &http::Method::POST,
            &uri("/api/v1/leads/imports/0190f2a1/confirm"),
            &headers,
        )
        .expect("valid");
        let same = IdempotentAction::from_parts(
            &http::Method::POST,
            &uri("/api/v1/leads/imports/0190f2a1/confirm"),
            &headers,
        )
        .expect("valid");
        let other_batch = IdempotentAction::from_parts(
            &http::Method::POST,
            &uri("/api/v1/leads/imports/0190f2a2/confirm"),
            &headers,
        )
        .expect("valid");

        assert_eq!(
            one.plan.fingerprint(),
            same.plan.fingerprint(),
            "a byte-identical retry is the same request"
        );
        assert_ne!(
            one.plan.fingerprint(),
            other_batch.plan.fingerprint(),
            "one key reused across two batches must be a conflict, not a replay of the first"
        );
    }

    #[test]
    fn an_impossible_stored_status_degrades_to_200_rather_than_panicking() {
        // `status_code between 100 and 599` in the schema makes this
        // unreachable; a stored response must never be able to take the process
        // down on its way out.
        assert_eq!(replay_response(0, &serde_json::Value::Null).status(), 200);
    }
}

#[cfg(test)]
mod sensitive_tests {
    //! The secret-withholding guarantee, guarded so a refactor cannot quietly
    //! revert it. A rolled API key and a rotated webhook secret are shown once;
    //! if either route ever goes back to plain `run_scoped`, the plaintext
    //! starts living in `idempotency_key.response_body` for the retention
    //! window and nothing else in the suite would notice.

    /// Every route that returns a plaintext secret, and the file it lives in.
    const SECRET_ROUTES: &[(&str, &str)] = &[
        ("api_keys.rs", "POST /api_keys/{id}/roll"),
        ("webhooks.rs", "POST /webhooks/{id}/rotate_secret"),
    ];

    #[test]
    fn secret_returning_routes_withhold_their_body_from_the_idempotency_record() {
        for (file, route) in SECRET_ROUTES {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/v1")
                .join(file);
            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));

            assert!(
                source.contains("run_scoped_sensitive("),
                "{route} ({file}) must use `run_scoped_sensitive`: it returns a secret that is \
                 shown once, and plain `run_scoped` would store that secret verbatim in \
                 `idempotency_key.response_body` for the whole retention window"
            );
            assert!(
                !source.contains("plan.run_scoped("),
                "{route} ({file}) still has a plain `plan.run_scoped(` call — if a second \
                 idempotent route was added here, decide explicitly whether its response is \
                 sensitive rather than inheriting the default"
            );
        }
    }
}
