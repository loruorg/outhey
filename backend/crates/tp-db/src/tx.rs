//! Transactions, and the tenancy scope every one of them carries.
//!
//! # Why these two things live in one module
//!
//! The schema enforces tenant isolation with row-level security, forced on for
//! every workspace-scoped table, against a non-owner application role
//! (`outhey_app`). Every policy reads `tp_current_workspace()`, which reads
//! the `app.workspace_id` session setting. So the setting *is* the isolation
//! boundary: no setting, no rows.
//!
//! That makes "which workspace is this connection acting for" a property of the
//! transaction, not of the query. Putting the scope anywhere other than the
//! place transactions begin invites the one failure mode that matters — a
//! query that runs before the scope is applied, or after it was cleared.
//!
//! # The three layers
//!
//! 1. **Transaction-local.** [`WorkspaceScope::begin`] issues
//!    `set_config(..., true)`, so PostgreSQL restores the previous value at
//!    `COMMIT` or `ROLLBACK`. Nothing to remember, nothing to leak. This is the
//!    normal path and every repository function should take a `&mut PgConnection`
//!    that came from it.
//! 2. **Session, cleared on release.** [`WorkspaceScope::acquire`] is for the
//!    rare read that genuinely should not open a transaction. `after_release`
//!    in [`crate::pool`] clears the settings when the connection goes back, and
//!    discards the connection if it cannot.
//! 3. **Cleared on connect.** Also in [`crate::pool`], so a connection handed to
//!    us by a pooler cannot arrive pre-scoped.
//!
//! # What this does *not* do
//!
//! It does not check that the caller may act for this workspace. That check is
//! the `WorkspaceScope` extractor at the HTTP edge (WP-04), which resolves the
//! workspace from the path, verifies membership and role, and only then calls
//! [`WorkspaceScope::authorized`]. The constructor is named the way it is so
//! that every call site reads as the assertion it is making.

use std::time::Duration;

use futures::future::BoxFuture;
use sqlx::pool::PoolConnection;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use tp_domain::ids::{ApiKeyId, UserId, WorkspaceGroupId, WorkspaceId};

use crate::error::DbError;

/// Who is acting.
///
/// Written into `app.actor_kind` and `app.user_id`, which the audit triggers
/// and a handful of RLS policies read (`tp_is_system()`, and the policies in
/// `0125_notification.sql` and `0143_scheduled_reports.sql` that let instance
/// machinery see rows a member may not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// A logged-in human.
    User(UserId),
    /// A programmatic caller presenting an API key.
    ApiKey(ApiKeyId),
    /// The instance itself: a worker, the scheduler, a CLI command.
    ///
    /// `tp_is_system()` returns true, which a small number of policies use to
    /// let background work touch rows no member owns. Never set from a request
    /// path — an actor kind that a client can choose is not an actor kind.
    System,
    /// An unauthenticated public request (tracking pixel, unsubscribe POST).
    ///
    /// Carries no workspace and can see no tenant rows; the public endpoints
    /// verify an HMAC token and then act through [`Actor::System`] for the
    /// specific write they are permitted to make.
    Anonymous,
}

impl Actor {
    /// The value written into `app.actor_kind`.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::ApiKey(_) => "api_key",
            Self::System => "system",
            Self::Anonymous => "anonymous",
        }
    }

    /// The value written into `app.user_id`, when there is one.
    #[must_use]
    pub const fn user_id(&self) -> Option<UserId> {
        match self {
            Self::User(id) => Some(*id),
            _ => None,
        }
    }
}

/// The tenancy context applied to a connection.
///
/// Construct it through [`Self::authorized`] (after an authorization check) or
/// [`Self::system`] / [`Self::system_for`] (for background work).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceScope {
    workspace: Option<WorkspaceId>,
    workspace_group: Option<WorkspaceGroupId>,
    actor: Actor,
}

impl WorkspaceScope {
    /// A scope for a caller whose right to act for this workspace **has
    /// already been verified**.
    ///
    /// Calling this without having checked membership is the bug this whole
    /// module exists to prevent; the name is the reminder.
    #[must_use]
    pub const fn authorized(workspace: WorkspaceId, actor: Actor) -> Self {
        Self {
            workspace: Some(workspace),
            workspace_group: None,
            actor,
        }
    }

    /// A scope carrying a user but **no workspace**.
    ///
    /// This is the connection the request-level tenancy check itself runs on,
    /// and the resolution of the bootstrapping problem it would otherwise have:
    /// [`Self::authorized`] cannot be constructed until membership is verified,
    /// and membership cannot be read until *some* scope is applied.
    ///
    /// It is safe because the policies say so, not because the code is careful.
    /// `member_tenant_or_self` admits `user_id = tp_current_user()`, and
    /// `workspace_member_visible` admits a workspace this user is a live member
    /// of. So a connection scoped this way sees exactly one thing: the caller's
    /// own memberships and the workspaces they follow from. It cannot see a
    /// campaign, a lead or a mailbox — every one of those policies is keyed on
    /// `tp_current_workspace()`, which is empty here.
    ///
    /// Three callers, and no others should be added without reading the policy
    /// the new query would run under:
    ///
    /// - the tenancy middleware, resolving `X-Workspace-Id` into a role;
    /// - `GET /users/me/workspaces`, the workspace switcher, which by definition
    ///   runs before a workspace is selected;
    /// - `GET /auth/sessions`, which is about the user rather than a tenant.
    #[must_use]
    pub const fn user(user: UserId) -> Self {
        Self {
            workspace: None,
            workspace_group: None,
            actor: Actor::User(user),
        }
    }

    /// Instance-wide system scope, with no workspace.
    ///
    /// Sees only rows whose policy admits `tp_is_system()`, plus the tables
    /// registered in `rls_exempt_table`. It is **not** a bypass: the
    /// application role is `nobypassrls`, so a policy that does not mention
    /// `tp_is_system()` still filters every row.
    #[must_use]
    pub const fn system() -> Self {
        Self {
            workspace: None,
            workspace_group: None,
            actor: Actor::System,
        }
    }

    /// System scope acting inside one workspace — a worker running a job that
    /// belongs to a tenant.
    #[must_use]
    pub const fn system_for(workspace: WorkspaceId) -> Self {
        Self {
            workspace: Some(workspace),
            workspace_group: None,
            actor: Actor::System,
        }
    }

    /// Add the agency group, for the group-scoped API keys and the
    /// cross-workspace roll-up in `0010_access_api_key.sql`.
    #[must_use]
    pub const fn with_group(mut self, group: WorkspaceGroupId) -> Self {
        self.workspace_group = Some(group);
        self
    }

    /// The workspace this scope acts for, if any.
    #[must_use]
    pub const fn workspace_id(&self) -> Option<WorkspaceId> {
        self.workspace
    }

    /// The workspace group this scope acts for, if any.
    #[must_use]
    pub const fn workspace_group_id(&self) -> Option<WorkspaceGroupId> {
        self.workspace_group
    }

    /// Who is acting.
    #[must_use]
    pub const fn actor(&self) -> Actor {
        self.actor
    }

    /// Write the settings onto a connection.
    ///
    /// `local = true` scopes them to the open transaction, which is what
    /// [`Self::begin`] uses. One round trip, four settings — `set_config`
    /// returns its value, so they compose into a single `select`.
    pub async fn apply(&self, conn: &mut PgConnection, local: bool) -> Result<(), DbError> {
        let workspace = self
            .workspace
            .map(|id| id.as_uuid().to_string())
            .unwrap_or_default();
        let group = self
            .workspace_group
            .map(|id| id.as_uuid().to_string())
            .unwrap_or_default();
        let user = self
            .actor
            .user_id()
            .map(|id| id.as_uuid().to_string())
            .unwrap_or_default();

        sqlx::query(
            "select set_config('app.workspace_id',       $1, $5), \
                    set_config('app.workspace_group_id', $2, $5), \
                    set_config('app.user_id',            $3, $5), \
                    set_config('app.actor_kind',         $4, $5)",
        )
        .bind(workspace)
        .bind(group)
        .bind(user)
        .bind(self.actor.kind())
        .bind(local)
        .execute(conn)
        .await?;
        Ok(())
    }

    /// Begin a transaction with this scope applied transaction-locally.
    ///
    /// The settings vanish at `COMMIT` or `ROLLBACK` without any action from
    /// us, which is why this is the path repositories should use.
    pub async fn begin(&self, pool: &PgPool) -> Result<Transaction<'static, Postgres>, DbError> {
        let mut tx = pool.begin().await?;
        self.apply(&mut tx, true).await?;
        Ok(tx)
    }

    /// Take a pooled connection with this scope applied at session level.
    ///
    /// For the reads that genuinely should not open a transaction. The pool's
    /// `after_release` hook clears the settings when the connection goes back
    /// — and drops the connection if the clear fails, because a connection
    /// whose scope we could not clear must not be handed to another tenant.
    pub async fn acquire(&self, pool: &PgPool) -> Result<PoolConnection<Postgres>, DbError> {
        let mut conn = pool.acquire().await?;
        self.apply(&mut conn, false).await?;
        Ok(conn)
    }
}

/// How many times a transaction is retried on a serialization conflict.
const MAX_ATTEMPTS: u32 = 3;

/// Run `f` in a transaction, retrying serialization failures and deadlocks.
///
/// Isolation stays at the default `READ COMMITTED` everywhere. The two places
/// that need more get it without raising isolation: the job claim uses row
/// locks (design-backend.md §8.3) and the send compare-and-swap uses a
/// conditional `UPDATE` (§9.2). Raising isolation globally would put every
/// worker into a retry loop for no benefit.
///
/// **Rule this helper cannot enforce, and which review must:** no transaction
/// may span a network call to anything but Postgres. An SMTP round trip inside
/// an open transaction holds row locks for as long as a remote server takes to
/// answer. The `idle_in_transaction_session_timeout = 15s` set in
/// [`crate::pool`] turns that violation into a loud error rather than a slow
/// mystery.
///
/// # Exhaustion is not a distinct outcome, and the loop shape says so
///
/// The retry arm is guarded by `attempt + 1 < MAX_ATTEMPTS`, so on the final
/// attempt a retryable error falls to the plain `Err` arm and is returned
/// **as-is**. What a caller receives after three lost attempts is therefore the
/// third attempt's own error, still carrying its SQLSTATE — which is what
/// `retention_run.error` records and what an operator greps for.
///
/// This is written as `loop` rather than `for attempt in 0..MAX_ATTEMPTS`
/// precisely so there is no line after it. The `for` form left a reachable-
/// looking tail that the compiler required a value for, and the
/// `DbError::TooManyRetries` that used to fill it was read as live by two
/// separate agents and documented as live once. Control cannot arrive there;
/// with `loop` the type system now agrees, and there is nothing to misread.
/// The retry *count* is not lost by this: `outhey_db_tx_retry_total` moves
/// once per retry, so three attempts show as `0 -> 2`.
pub async fn transaction<T, F>(pool: &PgPool, f: F) -> Result<T, DbError>
where
    F: for<'c> Fn(&'c mut PgConnection) -> BoxFuture<'c, Result<T, DbError>> + Send + Sync,
    T: Send,
{
    let mut attempt = 0;
    loop {
        let mut tx = pool.begin().await?;
        match f(&mut tx).await {
            Ok(value) => {
                tx.commit().await?;
                return Ok(value);
            }
            Err(error) if error.is_retryable_serialization() && attempt + 1 < MAX_ATTEMPTS => {
                // Drop rather than roll back: the transaction is already
                // aborted, and `rollback()` would cost another round trip to
                // tell us so.
                drop(tx);
                metrics::counter!("outhey_db_tx_retry_total").increment(1);
                tokio::time::sleep(retry_backoff(attempt)).await;
                attempt += 1;
            }
            Err(error) => {
                // Best effort. If the rollback fails the connection is broken,
                // and the original error is the one worth reporting.
                let _ = tx.rollback().await;
                return Err(error);
            }
        }
    }
}

/// [`transaction`], with a tenancy scope applied before `f` runs.
pub async fn scoped_transaction<T, F>(
    pool: &PgPool,
    scope: &WorkspaceScope,
    f: F,
) -> Result<T, DbError>
where
    F: for<'c> Fn(&'c mut PgConnection) -> BoxFuture<'c, Result<T, DbError>> + Send + Sync,
    T: Send,
{
    let mut attempt = 0;
    loop {
        let mut tx = scope.begin(pool).await?;
        match f(&mut tx).await {
            Ok(value) => {
                tx.commit().await?;
                return Ok(value);
            }
            Err(error) if error.is_retryable_serialization() && attempt + 1 < MAX_ATTEMPTS => {
                drop(tx);
                metrics::counter!("outhey_db_tx_retry_total").increment(1);
                tokio::time::sleep(retry_backoff(attempt)).await;
                attempt += 1;
            }
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        }
    }
}

/// Full-jitter backoff between transaction retries: 5 ms up to `10 << attempt`.
///
/// Contention here is between workers, not users, so the numbers are small —
/// the point is to break the lockstep that makes two conflicting transactions
/// retry into each other forever, not to wait out a busy server.
fn retry_backoff(attempt: u32) -> Duration {
    use rand::Rng as _;
    let ceiling = 10_u64.saturating_mul(1_u64 << attempt.min(16));
    let millis = rand::rng().random_range(5..=ceiling.max(5));
    Duration::from_millis(millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_kinds_match_the_values_the_policies_test_for() {
        // 0001_foundation.sql: tp_is_system() compares app.actor_kind to
        // 'system'. If this string changes, every system-scoped policy stops
        // matching and background work silently sees nothing.
        assert_eq!(Actor::System.kind(), "system");
        assert_eq!(Actor::User(UserId::new()).kind(), "user");
        assert_eq!(Actor::ApiKey(ApiKeyId::new()).kind(), "api_key");
        assert_eq!(Actor::Anonymous.kind(), "anonymous");
    }

    #[test]
    fn only_a_user_actor_carries_a_user_id() {
        let user = UserId::new();
        assert_eq!(Actor::User(user).user_id(), Some(user));
        assert_eq!(Actor::ApiKey(ApiKeyId::new()).user_id(), None);
        assert_eq!(Actor::System.user_id(), None);
        assert_eq!(Actor::Anonymous.user_id(), None);
    }

    #[test]
    fn an_authorized_scope_carries_its_workspace() {
        let ws = WorkspaceId::new();
        let user = UserId::new();
        let scope = WorkspaceScope::authorized(ws, Actor::User(user));
        assert_eq!(scope.workspace_id(), Some(ws));
        assert_eq!(scope.actor().user_id(), Some(user));
        assert_eq!(scope.workspace_group_id(), None);
    }

    #[test]
    fn the_system_scope_has_no_workspace_so_it_sees_no_tenant_rows() {
        let scope = WorkspaceScope::system();
        assert_eq!(scope.workspace_id(), None);
        assert_eq!(scope.actor(), Actor::System);
    }

    #[test]
    fn a_worker_can_act_as_the_system_inside_one_workspace() {
        let ws = WorkspaceId::new();
        let scope = WorkspaceScope::system_for(ws);
        assert_eq!(scope.workspace_id(), Some(ws));
        assert_eq!(scope.actor(), Actor::System);
    }

    #[test]
    fn a_group_can_be_attached_for_agency_scoped_keys() {
        let group = WorkspaceGroupId::new();
        let scope = WorkspaceScope::authorized(WorkspaceId::new(), Actor::System).with_group(group);
        assert_eq!(scope.workspace_group_id(), Some(group));
    }

    #[test]
    fn backoff_stays_small_and_never_returns_zero() {
        for attempt in 0..MAX_ATTEMPTS {
            for _ in 0..64 {
                let delay = retry_backoff(attempt);
                assert!(delay >= Duration::from_millis(5));
                assert!(
                    delay <= Duration::from_millis(40),
                    "attempt {attempt} produced {delay:?}; contention here is between \
                     workers and should not become a user-visible pause"
                );
            }
        }
    }
}
