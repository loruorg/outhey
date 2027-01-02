//! Queries and row structs for the `user` aggregate, plus the Argon2id
//! password primitives.
//!
//! # Why the hashing lives here and not in `tp-domain`
//!
//! `argon2` is declared in this crate's manifest (design-backend.md §4.4), and
//! deliberately: `tp-domain` is the crate with almost no dependencies, and a
//! 19 MiB-per-call memory-hard function is not a "pure decision" in any useful
//! sense — it is a resource the process has to budget for. What *is* pure is
//! the policy about which passwords are acceptable, and that lives in
//! `tp_domain::auth::password`.
//!
//! # The parameters, and the promise they carry
//!
//! `m=19456 KiB, t=2, p=1` — OWASP's second Argon2id recommendation, chosen in
//! design-backend.md §11.1 so a 512 MiB self-host container is not pushed into
//! swap by a login burst. The parameters travel inside the PHC string, so
//! raising them later is a configuration change plus [`needs_rehash`], not a
//! migration.
//!
//! `0002_identity_user.sql` pins the algorithm at the column:
//!
//! ```sql
//! check (password_hash is null or password_hash like '$argon2id$%')
//! ```
//!
//! so a bcrypt or plain-SHA hash cannot be written into it by accident.
//!
//! # Two things every caller must do
//!
//! 1. **Run [`hash_password`] and [`verify_password`] under `spawn_blocking`.**
//!    Both are CPU- and memory-bound and will stall the async runtime.
//! 2. **Hold a permit from a bounded semaphore while doing it.** At 19 MiB a
//!    call, 200 concurrent logins is 3.8 GB resident — a trivially available
//!    denial of service against a self-hosted box. `tp_app::services::auth`
//!    owns that semaphore.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::auth::lockout::{State as LockoutState, SubjectKind};
use tp_domain::ids::{FileId, SessionId, UserId, WorkspaceId};

use crate::error::DbError;

/// Memory cost, in KiB.
pub const ARGON2_MEMORY_KIB: u32 = 19_456;
/// Time cost — passes over memory.
pub const ARGON2_TIME_COST: u32 = 2;
/// Parallelism (lanes).
pub const ARGON2_PARALLELISM: u32 = 1;
/// Output length, in bytes.
pub const ARGON2_OUTPUT_LEN: usize = 32;

/// Hashing failed. Never carries the password, the salt or the digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    /// The stored string is not a hash this build can read — a corrupted row,
    /// or one written by a different product.
    #[error("the stored password hash is not readable")]
    Unreadable,
    /// The hasher itself failed. Only reachable for an input length no
    /// realistic password reaches.
    #[error("the password could not be hashed")]
    HashFailed,
    /// The runtime parameters are not constructible. Unreachable with the
    /// constants above; present so no code path has to `expect`.
    #[error("the configured Argon2 parameters are not valid")]
    BadParameters,
}

/// The hasher, built from the shipped parameters.
fn hasher() -> Result<Argon2<'static>, PasswordError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_LEN),
    )
    .map_err(|_| PasswordError::BadParameters)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash a password into a PHC string.
///
/// **Blocking.** Call it inside `spawn_blocking`, holding a semaphore permit.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    let salt = SaltString::generate(&mut OsRng);
    hasher()?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| PasswordError::HashFailed)
}

/// Verify a password against a stored PHC string.
///
/// Uses the parameters **inside the stored string**, not the current ones, so
/// a hash written before the cost was raised still verifies. That is the whole
/// reason PHC strings are stored rather than raw digests.
///
/// **Blocking**, as above.
pub fn verify_password(password: &str, stored: &str) -> Result<bool, PasswordError> {
    let parsed = PasswordHash::new(stored).map_err(|_| PasswordError::Unreadable)?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(_) => Err(PasswordError::Unreadable),
    }
}

/// Should this hash be rewritten with the current parameters?
///
/// design-backend.md §11.1: "Rehash on login when the stored parameters differ
/// from current: verify with the stored ones, then re-hash with the current
/// ones inside the same request." A hash whose parameters cannot be read at all
/// also wants rewriting, which is why an unparseable string answers `true`.
#[must_use]
pub fn needs_rehash(stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return true;
    };
    if parsed.algorithm.as_str() != "argon2id" {
        return true;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return true;
    };
    params.m_cost() != ARGON2_MEMORY_KIB
        || params.t_cost() != ARGON2_TIME_COST
        || params.p_cost() != ARGON2_PARALLELISM
}

/// A hash of a random value that nobody knows, for accounts with no password.
///
/// design-backend.md §11.1: "A login for a non-existent account still performs
/// one full verification against a fixed dummy hash before returning the same
/// error. Otherwise response time is a user enumeration oracle."
///
/// A constant input would be a password that everyone with the source can read,
/// so the input is random. Computed once, on first use, so process start does
/// not pay for it.
pub fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        // If hashing somehow fails, fall back to a well-formed PHC string at the
        // same parameters — verifying against it still runs a full Argon2 pass
        // and still answers `false`.
        hash_password(SaltString::generate(&mut OsRng).as_str()).unwrap_or_else(|_| {
            "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHR2YWx1ZQ$\
             AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .to_owned()
        })
    })
}

/// Whether an account may hold a session at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum UserStatus {
    /// Normal.
    Active,
    /// Barred by an operator. Sessions are revoked with `user_suspended`.
    Suspended,
}

/// The `app_user` row, as the identity layer reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserRow {
    /// Primary key.
    pub id: UserId,
    /// The address as typed.
    pub email: String,
    /// `lower(btrim(email))`, generated by the column. Every lookup keys on it.
    pub email_normalized: String,
    /// When the address was proven, if it has been.
    pub email_verified_at: Option<DateTime<Utc>>,
    /// Display name.
    pub name: String,
    /// Avatar, when one was uploaded.
    pub avatar_file_id: Option<FileId>,
    /// BCP 47-ish, `^[a-z]{2}(-[A-Z]{2})?$`.
    pub locale: String,
    /// IANA zone.
    pub timezone: String,
    /// Argon2id PHC string. `None` for an SSO-only account.
    pub password_hash: Option<String>,
    /// When the password last changed.
    pub password_updated_at: Option<DateTime<Utc>>,
    /// An operator-forced reset.
    pub must_change_password: bool,
    /// Password login is not available for this account.
    pub sso_only: bool,
    /// Gates `/system/*` and instance-level audit reads — never anything
    /// workspace-scoped. An instance admin is not an owner of every workspace.
    pub is_instance_admin: bool,
    /// Active or suspended.
    pub status: UserStatus,
    /// Why, when suspended.
    pub suspension_reason: Option<String>,
    /// The workspace this user last used, for the no-`X-Workspace-Id` case.
    pub last_active_workspace_id: Option<WorkspaceId>,
    /// Last successful authentication.
    pub last_login_at: Option<DateTime<Utc>>,
    /// Soft delete: set when a 30-day grace period is running.
    pub scheduled_deletion_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl UserRow {
    /// May this account authenticate right now?
    #[must_use]
    pub fn can_authenticate(&self) -> bool {
        matches!(self.status, UserStatus::Active) && self.scheduled_deletion_at.is_none()
    }
}

/// The column list every `app_user` read shares.
///
/// A macro rather than a `const`, because sqlx 0.9 accepts only a `&'static
/// str` literal as query text — a `format!`-built string is refused outright by
/// its SQL-injection guard, which is a rule worth keeping. `concat!` composes
/// literals at compile time, so every query below is still one literal.
///
/// One definition, so a column added to [`UserRow`] and forgotten in one of
/// five queries is a decode error in every one of them rather than a surprise
/// in the least-used code path.
macro_rules! user_columns {
    () => {
        "id, email, email_normalized, email_verified_at, name, avatar_file_id, \
         locale, timezone, password_hash, password_updated_at, must_change_password, sso_only, \
         is_instance_admin, status, suspension_reason, last_active_workspace_id, last_login_at, \
         scheduled_deletion_at, created_at, updated_at"
    };
}

/// Normalise an address the way the generated column does.
///
/// `lower(btrim(email))`. Anything that keys on the address — a lookup, a
/// lockout row, a login-attempt row — must use this and not its own idea of
/// normalisation, or the limiter counts a different subject from the one the
/// index finds.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// Find a live user by address.
///
/// Soft-deleted rows are excluded: `0002_identity_user.sql` releases the
/// address when a user is deleted, so two rows can share `email_normalized`
/// and only one of them is real.
pub async fn find_by_email(
    conn: &mut PgConnection,
    email: &str,
) -> Result<Option<UserRow>, DbError> {
    sqlx::query_as::<_, UserRow>(concat!(
        "select ",
        user_columns!(),
        " from app_user where email_normalized = $1 and deleted_at is null"
    ))
    .bind(normalize_email(email))
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Find a live user by id.
pub async fn find_by_id(conn: &mut PgConnection, id: UserId) -> Result<Option<UserRow>, DbError> {
    sqlx::query_as::<_, UserRow>(concat!(
        "select ",
        user_columns!(),
        " from app_user where id = $1 and deleted_at is null"
    ))
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// [`find_by_id`], where a missing row is an error rather than a `None`.
pub async fn require(conn: &mut PgConnection, id: UserId) -> Result<UserRow, DbError> {
    find_by_id(conn, id)
        .await?
        .ok_or(DbError::NotFound { entity: "user" })
}

/// What a new account needs.
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Minted by the caller, so the row and its audit entry share a transaction.
    pub id: UserId,
    /// As typed. The normalised form is generated by the column.
    pub email: String,
    /// Display name.
    pub name: String,
    /// PHC string, or `None` for an SSO-only account.
    pub password_hash: Option<String>,
    /// Set when the address arrived already proven — an invitation carries the
    /// address it was sent to, so accepting one proves it.
    pub email_verified_at: Option<DateTime<Utc>>,
    /// The first user of an instance gets this.
    pub is_instance_admin: bool,
    /// BCP 47-ish.
    pub locale: String,
    /// IANA zone.
    pub timezone: String,
}

/// Insert a user.
///
/// A duplicate address surfaces as [`DbError::Conflict`] on
/// `app_user_email_key`; the caller turns that into `409 email_taken` or into
/// an indistinguishable `202`, depending on the instance's signup mode.
pub async fn insert(conn: &mut PgConnection, user: &NewUser) -> Result<UserRow, DbError> {
    sqlx::query_as::<_, UserRow>(concat!(
        "insert into app_user \
           (id, email, name, password_hash, password_updated_at, email_verified_at, \
            is_instance_admin, locale, timezone, sso_only) \
         values ($1, $2, $3, $4, case when $4::text is null then null else now() end, \
                 $5, $6, $7, $8, $4::text is null) \
         returning ",
        user_columns!()
    ))
    .bind(user.id.as_uuid())
    .bind(&user.email)
    .bind(&user.name)
    .bind(&user.password_hash)
    .bind(user.email_verified_at)
    .bind(user.is_instance_admin)
    .bind(&user.locale)
    .bind(&user.timezone)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Replace the password hash.
///
/// Also clears `must_change_password`: the user has just chosen a new one, so
/// the flag has served its purpose. Revoking the other sessions is the caller's
/// job, in the same transaction (design-ops-security.md §10.3.3).
pub async fn set_password_hash(
    conn: &mut PgConnection,
    id: UserId,
    hash: &str,
) -> Result<(), DbError> {
    let affected = sqlx::query(
        "update app_user \
            set password_hash = $2, password_updated_at = now(), must_change_password = false \
          where id = $1 and deleted_at is null",
    )
    .bind(id.as_uuid())
    .bind(hash)
    .execute(conn)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(DbError::NotFound { entity: "user" });
    }
    Ok(())
}

/// Rewrite a hash whose parameters are out of date.
///
/// Distinct from [`set_password_hash`]: this is not a password change, so
/// `password_updated_at` must **not** move — a rehash is invisible to the user
/// and must not look like a credential change in the audit trail. The
/// `password_hash = $3` guard makes it a compare-and-swap, so a rehash racing a
/// real password change loses rather than overwriting it.
pub async fn rehash(
    conn: &mut PgConnection,
    id: UserId,
    new_hash: &str,
    expected_hash: &str,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update app_user set password_hash = $2 \
          where id = $1 and password_hash = $3 and deleted_at is null",
    )
    .bind(id.as_uuid())
    .bind(new_hash)
    .bind(expected_hash)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Record a successful authentication.
pub async fn record_login(conn: &mut PgConnection, id: UserId) -> Result<(), DbError> {
    sqlx::query("update app_user set last_login_at = now(), last_seen_at = now() where id = $1")
        .bind(id.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

/// Remember which workspace this user was last in.
pub async fn set_last_active_workspace(
    conn: &mut PgConnection,
    id: UserId,
    workspace: WorkspaceId,
) -> Result<(), DbError> {
    sqlx::query(
        "update app_user set last_active_workspace_id = $2 \
          where id = $1 and last_active_workspace_id is distinct from $2",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Update the fields `PATCH /users/me` may change.
///
/// Every argument is optional and `None` means "leave unchanged", which is what
/// a JSON `PATCH` means. `avatar_file_id` is doubly optional because clearing
/// it and leaving it alone are different requests.
#[allow(
    clippy::option_option,
    reason = "PATCH tri-state: absent / explicit null / value"
)]
pub async fn update_profile(
    conn: &mut PgConnection,
    id: UserId,
    name: Option<&str>,
    locale: Option<&str>,
    timezone: Option<&str>,
    avatar_file_id: Option<Option<FileId>>,
) -> Result<UserRow, DbError> {
    sqlx::query_as::<_, UserRow>(concat!(
        "update app_user set \
            name     = coalesce($2, name), \
            locale   = coalesce($3, locale), \
            timezone = coalesce($4, timezone), \
            avatar_file_id = case when $5 then $6 else avatar_file_id end \
          where id = $1 and deleted_at is null \
         returning ",
        user_columns!()
    ))
    .bind(id.as_uuid())
    .bind(name)
    .bind(locale)
    .bind(timezone)
    .bind(avatar_file_id.is_some())
    .bind(avatar_file_id.flatten().map(|file| file.as_uuid()))
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound { entity: "user" })
}

/// Mark the address proven.
pub async fn mark_email_verified(conn: &mut PgConnection, id: UserId) -> Result<(), DbError> {
    sqlx::query(
        "update app_user set email_verified_at = coalesce(email_verified_at, now()) where id = $1",
    )
    .bind(id.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Has this instance completed first-run bootstrap?
///
/// `instance_bootstrap` is a one-row table with a `boolean primary key default
/// true check (id)`, so the answer is one index probe and the row cannot be
/// duplicated. `/setup` is `410 setup_complete` once it exists — permanently,
/// with no code path that re-enables it.
pub async fn bootstrap_completed(conn: &mut PgConnection) -> Result<bool, DbError> {
    let exists: Option<bool> = sqlx::query_scalar("select true from instance_bootstrap limit 1")
        .fetch_optional(conn)
        .await?;
    Ok(exists.unwrap_or(false))
}

/// Record that bootstrap happened.
///
/// `on conflict do nothing`, so two racing setup requests produce one bootstrap
/// and the loser sees the row already there — the check-then-act race is closed
/// by the primary key rather than by the handler being careful.
pub async fn complete_bootstrap(
    conn: &mut PgConnection,
    user: UserId,
    workspace: WorkspaceId,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "insert into instance_bootstrap (id, bootstrap_user_id, bootstrap_workspace_id) \
         values (true, $1, $2) on conflict (id) do nothing",
    )
    .bind(user.as_uuid())
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

// ── Lockout ladder and login attempts ───────────────────────────────────────
//
// `login_lockout` is keyed on `(subject_kind, subject)` and `login_attempt` is
// written for every outcome, successful or not. Both tables are pre-authentication
// by definition — the submitted address may match no user at all — which is why
// `0003_identity_tokens.sql` registers them in `rls_exempt_table` and isolates
// them by grant rather than by policy.
//
// The arithmetic is **not** here. `tp_domain::auth::lockout::Policy` decides what
// the next state is; this module only reads the row and writes the answer back,
// which is what makes the ladder assertable to the second without a database.

/// The `login_lockout` columns, as the pure policy sees them.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
struct LockoutRow {
    failure_count: i32,
    first_failure_at: Option<DateTime<Utc>>,
    last_failure_at: Option<DateTime<Utc>>,
    locked_until: Option<DateTime<Utc>>,
    consecutive_lockouts: i32,
}

impl From<LockoutRow> for LockoutState {
    fn from(row: LockoutRow) -> Self {
        Self {
            // A negative count cannot exist — the column checks `>= 0` — but
            // saturating rather than casting keeps the conversion total.
            failure_count: u32::try_from(row.failure_count).unwrap_or(0),
            first_failure_at: row.first_failure_at,
            last_failure_at: row.last_failure_at,
            locked_until: row.locked_until,
            consecutive_lockouts: u32::try_from(row.consecutive_lockouts).unwrap_or(0),
        }
    }
}

/// Read a subject's lockout state. A subject that has never failed is
/// [`LockoutState::default`], not an error.
pub async fn lockout_state(
    conn: &mut PgConnection,
    kind: SubjectKind,
    subject: &str,
) -> Result<LockoutState, DbError> {
    let row = sqlx::query_as::<_, LockoutRow>(
        "select failure_count, first_failure_at, last_failure_at, locked_until, \
                consecutive_lockouts \
           from login_lockout where subject_kind = $1 and subject = $2",
    )
    .bind(kind.as_str())
    .bind(subject)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(LockoutState::from).unwrap_or_default())
}

/// Write a subject's lockout state back.
///
/// One upsert, so two concurrent failed logins against the same address cannot
/// produce a lost update that resets the count to one.
pub async fn write_lockout(
    conn: &mut PgConnection,
    kind: SubjectKind,
    subject: &str,
    state: LockoutState,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into login_lockout \
           (subject_kind, subject, failure_count, first_failure_at, last_failure_at, \
            locked_until, consecutive_lockouts, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, now()) \
         on conflict (subject_kind, subject) do update set \
            failure_count        = excluded.failure_count, \
            first_failure_at     = excluded.first_failure_at, \
            last_failure_at      = excluded.last_failure_at, \
            locked_until         = excluded.locked_until, \
            consecutive_lockouts = excluded.consecutive_lockouts, \
            updated_at           = now()",
    )
    .bind(kind.as_str())
    .bind(subject)
    .bind(i32::try_from(state.failure_count).unwrap_or(i32::MAX))
    .bind(state.first_failure_at)
    .bind(state.last_failure_at)
    .bind(state.locked_until)
    .bind(i32::try_from(state.consecutive_lockouts).unwrap_or(i32::MAX))
    .execute(conn)
    .await?;
    Ok(())
}

/// Clear a subject's lockout after a successful authentication.
///
/// A delete rather than a zeroed row: the row exists only to record an attack
/// in progress, and keeping a zeroed one would make "which addresses are under
/// attack" a query over noise.
pub async fn clear_lockout(
    conn: &mut PgConnection,
    kind: SubjectKind,
    subject: &str,
) -> Result<(), DbError> {
    sqlx::query("delete from login_lockout where subject_kind = $1 and subject = $2")
        .bind(kind.as_str())
        .bind(subject)
        .execute(conn)
        .await?;
    Ok(())
}

/// One row for the `login_attempt` table.
#[derive(Debug, Clone)]
pub struct LoginAttempt {
    /// The normalised address as submitted, whether or not it names a user.
    pub email_normalized: String,
    /// The user, when one matched.
    pub user_id: Option<UserId>,
    /// The client address.
    pub ip: Option<ipnet::IpNet>,
    /// The client user agent.
    pub user_agent: Option<String>,
    /// One of the values in the column's check constraint.
    pub outcome: &'static str,
    /// `totp` or `recovery_code`, when a second factor was involved.
    pub mfa_method: Option<&'static str>,
    /// The session minted, on success.
    pub session_id: Option<SessionId>,
    /// The request this happened in.
    pub request_id: Option<String>,
}

/// Record an attempt. Never fails a login: the caller logs and continues.
pub async fn record_login_attempt(
    conn: &mut PgConnection,
    attempt: &LoginAttempt,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into login_attempt \
           (id, email_normalized, user_id, ip, user_agent, outcome, mfa_method, \
            session_id, request_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(&attempt.email_normalized)
    .bind(attempt.user_id.map(|id| id.as_uuid()))
    .bind(attempt.ip)
    .bind(&attempt.user_agent)
    .bind(attempt.outcome)
    .bind(attempt.mfa_method)
    .bind(attempt.session_id.map(|id| id.as_uuid()))
    .bind(&attempt.request_id)
    .execute(conn)
    .await?;
    Ok(())
}

// ── Single-use link tokens ──────────────────────────────────────────────────
//
// `password_reset_token`, `email_verification_token` and `user_email_change` all
// store `sha256(token)` — see `super::session::link_digest` for why no pepper is
// wanted on a one-shot, short-lived credential.

/// A `password_reset_token` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PasswordResetRow {
    /// Primary key.
    pub id: uuid::Uuid,
    /// Whose reset it is.
    pub user_id: UserId,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
    /// When it was spent.
    pub consumed_at: Option<DateTime<Utc>>,
    /// When a newer request superseded it.
    pub invalidated_at: Option<DateTime<Utc>>,
}

/// Issue a reset token, superseding any live one for the same user.
///
/// `password_reset_token_one_live_per_user` is a partial unique index, so the
/// supersede is not politeness — without it the insert fails.
pub async fn insert_password_reset(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    user_id: UserId,
    token_digest: &[u8; 32],
    expires_at: DateTime<Utc>,
    ip: Option<ipnet::IpNet>,
    user_agent: Option<&str>,
) -> Result<(), DbError> {
    invalidate_password_resets(&mut *conn, user_id, "superseded").await?;
    sqlx::query(
        "insert into password_reset_token \
           (id, user_id, token_sha256, expires_at, created_ip, created_user_agent) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(user_id.as_uuid())
    .bind(token_digest.as_slice())
    .bind(expires_at)
    .bind(ip)
    .bind(user_agent)
    .execute(conn)
    .await?;
    Ok(())
}

/// Resolve a reset token from the link.
///
// outhey:cross-tenant-ok pre-authentication: keyed on a 256-bit token digest,
// which is the only thing the caller has.
pub async fn find_password_reset(
    conn: &mut PgConnection,
    token_digest: &[u8; 32],
) -> Result<Option<PasswordResetRow>, DbError> {
    sqlx::query_as::<_, PasswordResetRow>(
        "select id, user_id, expires_at, consumed_at, invalidated_at \
           from password_reset_token where token_sha256 = $1",
    )
    .bind(token_digest.as_slice())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Spend a reset token. The guard makes it single-use under concurrency.
pub async fn consume_password_reset(
    conn: &mut PgConnection,
    id: uuid::Uuid,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update password_reset_token set consumed_at = now() \
          where id = $1 and consumed_at is null and invalidated_at is null",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Kill every live reset link for a user, recording why.
pub async fn invalidate_password_resets(
    conn: &mut PgConnection,
    user_id: UserId,
    reason: &str,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update password_reset_token \
            set invalidated_at = now(), invalidated_reason = $2 \
          where user_id = $1 and consumed_at is null and invalidated_at is null",
    )
    .bind(user_id.as_uuid())
    .bind(reason)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// An `email_verification_token` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EmailVerificationRow {
    /// Primary key.
    pub id: uuid::Uuid,
    /// Whose address is being proven.
    pub user_id: UserId,
    /// The address, snapshotted — a token issued for one address must not prove
    /// a different one the user switched to in the meantime.
    pub email: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
    /// When it was spent.
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Issue a verification token.
pub async fn insert_email_verification(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    user_id: UserId,
    email: &str,
    token_digest: &[u8; 32],
    expires_at: DateTime<Utc>,
    ip: Option<ipnet::IpNet>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into email_verification_token \
           (id, user_id, email, token_sha256, expires_at, created_ip) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(user_id.as_uuid())
    .bind(email)
    .bind(token_digest.as_slice())
    .bind(expires_at)
    .bind(ip)
    .execute(conn)
    .await?;
    Ok(())
}

/// Resolve a verification token from the link.
///
// outhey:cross-tenant-ok pre-authentication: keyed on a 256-bit token digest.
pub async fn find_email_verification(
    conn: &mut PgConnection,
    token_digest: &[u8; 32],
) -> Result<Option<EmailVerificationRow>, DbError> {
    sqlx::query_as::<_, EmailVerificationRow>(
        "select id, user_id, email, expires_at, consumed_at \
           from email_verification_token where token_sha256 = $1",
    )
    .bind(token_digest.as_slice())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Spend a verification token.
pub async fn consume_email_verification(
    conn: &mut PgConnection,
    id: uuid::Uuid,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update email_verification_token set consumed_at = now() \
          where id = $1 and consumed_at is null",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_round_trips_through_its_hash() {
        let hash = hash_password("bicycle harbour lantern").expect("hashing works");
        assert!(verify_password("bicycle harbour lantern", &hash).expect("verify"));
        assert!(!verify_password("bicycle harbour lanterns", &hash).expect("verify"));
        assert!(!verify_password("", &hash).expect("verify"));
    }

    #[test]
    fn the_hash_is_the_phc_string_the_column_check_demands() {
        // 0002_identity_user.sql:
        //   check (password_hash is null or password_hash like '$argon2id$%')
        let hash = hash_password("bicycle harbour lantern").expect("hashing works");
        assert!(hash.starts_with("$argon2id$"), "{hash}");
        assert!(hash.contains("m=19456"), "{hash}");
        assert!(hash.contains("t=2"), "{hash}");
        assert!(hash.contains("p=1"), "{hash}");
        assert!(hash.contains("v=19"), "{hash}");
    }

    #[test]
    fn the_same_password_hashes_differently_every_time() {
        // A random salt per hash. Two identical passwords must not produce
        // identical column values, or the database becomes a "who shares a
        // password with whom" index.
        let a = hash_password("bicycle harbour lantern").expect("hashing works");
        let b = hash_password("bicycle harbour lantern").expect("hashing works");
        assert_ne!(a, b);
        assert!(verify_password("bicycle harbour lantern", &a).expect("verify"));
        assert!(verify_password("bicycle harbour lantern", &b).expect("verify"));
    }

    #[test]
    fn a_hash_at_the_current_parameters_does_not_want_rehashing() {
        let hash = hash_password("bicycle harbour lantern").expect("hashing works");
        assert!(!needs_rehash(&hash));
    }

    #[test]
    fn a_hash_at_weaker_parameters_wants_rehashing_and_still_verifies_first() {
        // The order that matters: verify with the *stored* parameters, then
        // rehash. Verifying with the current ones would reject every hash
        // written before the cost was raised.
        let weak_params = Params::new(8_192, 1, 1, Some(32)).expect("valid");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, weak_params);
        let salt = SaltString::generate(&mut OsRng);
        let weak = argon
            .hash_password(b"bicycle harbour lantern", &salt)
            .expect("hashing works")
            .to_string();

        assert!(verify_password("bicycle harbour lantern", &weak).expect("verify"));
        assert!(needs_rehash(&weak));

        let fresh = hash_password("bicycle harbour lantern").expect("hashing works");
        assert!(!needs_rehash(&fresh));
    }

    #[test]
    fn an_unreadable_or_foreign_hash_is_refused_and_wants_replacing() {
        for stored in [
            "",
            "not-a-hash",
            "$2b$12$abcdefghijklmnopqrstuv",
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNo",
        ] {
            assert!(needs_rehash(stored), "{stored} should want rehashing");
        }
        assert_eq!(
            verify_password("anything", "not-a-hash"),
            Err(PasswordError::Unreadable)
        );
    }

    #[test]
    fn the_dummy_hash_costs_a_real_verification_and_never_matches_a_guess() {
        let dummy = dummy_hash();
        assert!(!needs_rehash(dummy), "it costs what a real hash costs");
        // Whatever an attacker submits for an address that does not exist, the
        // work done is one full Argon2 pass and the answer is `false`.
        assert_eq!(verify_password("anything at all", dummy), Ok(false));
        assert_eq!(
            verify_password("outhey/timing-equalisation/not-a-password", dummy),
            Ok(false),
            "no value from the source may match"
        );
        // Memoised: the second call returns the same string, not a second hash.
        assert!(std::ptr::eq(dummy, dummy_hash()));
    }

    #[test]
    fn normalisation_matches_the_generated_column() {
        // 0002_identity_user.sql: generated always as (lower(btrim(email)))
        assert_eq!(normalize_email("  Ana@Example.COM "), "ana@example.com");
        assert_eq!(normalize_email("ana@example.com"), "ana@example.com");
        assert_eq!(normalize_email("\tANA@EXAMPLE.COM\n"), "ana@example.com");
    }

    #[test]
    fn every_user_column_the_row_struct_declares_is_selected() {
        // A field added to UserRow and forgotten in USER_COLUMNS is a decode
        // error on whichever query is used least. Checking the text is cheap
        // and catches it here instead.
        for column in [
            "id",
            "email",
            "email_normalized",
            "email_verified_at",
            "name",
            "avatar_file_id",
            "locale",
            "timezone",
            "password_hash",
            "password_updated_at",
            "must_change_password",
            "sso_only",
            "is_instance_admin",
            "status",
            "suspension_reason",
            "last_active_workspace_id",
            "last_login_at",
            "scheduled_deletion_at",
            "created_at",
            "updated_at",
        ] {
            assert!(
                user_columns!().contains(column),
                "{column} is missing from user_columns!()"
            );
        }
    }
}
