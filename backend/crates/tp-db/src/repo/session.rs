//! Queries and row structs for the `session` aggregate, plus the peppered
//! digest that makes a stolen dump useless for impersonation.
//!
//! # The digest, and why it is not a plain SHA-256
//!
//! design-schema.md C-13 settles a disagreement between two design documents
//! in favour of the security model's answer: what is stored is
//! `HMAC-SHA256(session_pepper, token)`. The pepper is derived from
//! `TP_ENCRYPTION_KEY` with HKDF-SHA256, and `TP_ENCRYPTION_KEY` is **not in
//! the database**. So a `pg_dump` — the realistic breach for a self-hosted
//! product, where backups end up in more places than the database does —
//! yields no usable session.
//!
//! The column keeps the name `token_sha256` because it is 32 bytes of SHA-256
//! output either way, and renaming it would have meant a migration for a
//! comment.
//!
//! API keys go the other way, on purpose. See [`super::api_key`].
//!
//! # Fixation
//!
//! There is no `promote_to_authenticated`. A login **always** inserts a new
//! row, and [`NewSession::rotated_from`] records which row it replaced, so "was
//! this session rotated or newly created" is answerable in an incident. A
//! pre-authentication session id can therefore never become an authenticated
//! one, which is what closes session fixation
//! (design-ops-security.md §10.3.3).

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use tp_domain::auth::session::{RevocationReason, RotationReason};
use tp_domain::ids::{SessionId, UserId, WorkspaceId};

use crate::error::DbError;

/// The HKDF salt every derived key in this product shares
/// (design-ops-security.md §10.2.2).
pub const HKDF_SALT: &[u8] = b"outhey/hkdf/v1";

/// The HKDF `info` label for the session pepper.
pub const SESSION_INFO: &[u8] = b"session";

/// Bytes in every digest column in the identity slice.
pub const DIGEST_LEN: usize = 32;

/// A key derived from the master key, held only in memory.
///
/// `Debug` prints nothing. A pepper in a log line is every session on the
/// instance, given the database.
#[derive(Clone)]
pub struct Pepper([u8; DIGEST_LEN]);

impl core::fmt::Debug for Pepper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pepper(<redacted>)")
    }
}

impl Pepper {
    /// Derive one from master key material.
    ///
    /// # Integration point
    ///
    /// WP-02 owns `tp_db::crypto::master`, which will hold the canonical
    /// keyring and derive every label in design-ops-security.md §10.2.2 from
    /// it. Until it lands, this is the derivation for the one label the
    /// identity slice needs, using the same salt, the same KDF and the same
    /// `info` string — so when WP-02 replaces the body, every digest already
    /// written still verifies.
    #[must_use]
    pub fn derive(master_key: &[u8], info: &[u8]) -> Self {
        let hkdf = hkdf::Hkdf::<Sha256>::new(Some(HKDF_SALT), master_key);
        let mut okm = [0_u8; DIGEST_LEN];
        // The only error case is an output longer than 255×32 bytes. Ours is
        // 32. A failure here would leave `okm` zeroed, which is a fixed key
        // rather than an absent one, so it is turned into a distinct value
        // that could not be mistaken for a real derivation.
        if hkdf.expand(info, &mut okm).is_err() {
            okm = Sha256::digest(master_key).into();
        }
        Self(okm)
    }

    /// The session pepper.
    #[must_use]
    pub fn for_sessions(master_key: &[u8]) -> Self {
        Self::derive(master_key, SESSION_INFO)
    }

    /// `HMAC-SHA256(pepper, token)` — the `session.token_sha256` value.
    #[must_use]
    pub fn digest(&self, token: &[u8]) -> [u8; DIGEST_LEN] {
        match Hmac::<Sha256>::new_from_slice(&self.0) {
            Ok(mut mac) => {
                mac.update(token);
                let out = mac.finalize().into_bytes();
                let mut digest = [0_u8; DIGEST_LEN];
                digest.copy_from_slice(&out);
                digest
            }
            // Unreachable: HMAC accepts a key of any length. An all-zero
            // digest matches no stored row, so the impossible branch fails
            // closed rather than open.
            Err(_) => [0_u8; DIGEST_LEN],
        }
    }

    /// The digest as URL-safe base64 — the form the `tp_csrf` cookie carries.
    ///
    /// The CSRF token is derived from the session token under its own HKDF
    /// label rather than minted independently, so the double-submit value is
    /// bound to the session it belongs to: a token lifted from one session does
    /// not validate against another, and there is no third row to keep in step.
    #[must_use]
    pub fn digest_b64(&self, token: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.digest(token))
    }

    /// Constant-time comparison of a presented base64 digest against the one
    /// `token` implies.
    ///
    /// A short-circuiting `==` here is a timing oracle: the attacker controls
    /// both the request rate and the value being compared.
    #[must_use]
    pub fn digest_matches(&self, token: &[u8], presented: &str) -> bool {
        use subtle::ConstantTimeEq as _;
        let expected = self.digest_b64(token);
        expected.len() == presented.len()
            && bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
    }
}

/// `sha256(token)` — the digest used by every single-use link token.
///
/// `invite`, `password_reset_token`, `email_verification_token`,
/// `user_email_change` and `mfa_challenge` all store a plain SHA-256 of a
/// 256-bit CSPRNG value. No pepper: these are one-shot, short-lived, and
/// cannot be replayed after use, so the property a pepper buys — a dump not
/// yielding live credentials — is already provided by the token's lifetime.
#[must_use]
pub fn link_digest(token: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(token).into()
}

/// What kind of client holds a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum ClientKind {
    /// The web app.
    #[default]
    Browser,
    /// A terminal.
    Cli,
    /// A native app.
    Mobile,
}

/// A `session` row joined with the fields authentication needs from its user.
///
/// One query, not two: every authenticated request needs both, and design-
/// backend.md §11.2's whole argument for opaque tokens over JWT is that this
/// join is free because the request was going to hit Postgres anyway.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthenticatedSession {
    /// `session.id`.
    pub id: SessionId,
    /// Whose it is.
    pub user_id: UserId,
    /// Advisory only — the workspace this browser tab last selected.
    /// Authorization is re-read per request and is never trusted from here.
    pub active_workspace_id: Option<WorkspaceId>,
    /// Client address, when one was recorded.
    pub ip: Option<ipnet::IpNet>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// Approximate location from a bundled table. No third-party lookup.
    pub location_hint: Option<String>,
    /// Browser, CLI or mobile.
    pub client_kind: ClientKind,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last activity, written at most once every five minutes.
    pub last_seen_at: DateTime<Utc>,
    /// Idle deadline. Moves with activity.
    pub idle_expires_at: DateTime<Utc>,
    /// Absolute deadline. Never moves.
    pub absolute_expires_at: DateTime<Utc>,
    /// When the second factor was last satisfied.
    pub mfa_satisfied_at: Option<DateTime<Utc>>,
    /// The step-up window.
    pub elevated_until: Option<DateTime<Utc>>,
    /// Revoked, and when.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The user's display name, for the session object.
    pub user_name: String,
    /// The user's address.
    pub user_email: String,
    /// Whether this account has proved ownership of its current address.
    pub email_verified: bool,
    /// `active` or `suspended`. A suspended user's session is refused.
    pub user_status: super::user::UserStatus,
    /// Instance-admin flag, for `/system/*`.
    pub user_is_instance_admin: bool,
    /// Whether the user's account is mid-deletion.
    pub user_scheduled_deletion_at: Option<DateTime<Utc>>,
}

/// The columns a session read selects, with the user join.
macro_rules! session_columns {
    () => {
        "s.id, s.user_id, s.active_workspace_id, s.ip, s.user_agent, s.location_hint, \
         s.client_kind, s.created_at, s.last_seen_at, s.idle_expires_at, s.absolute_expires_at, \
         s.mfa_satisfied_at, s.elevated_until, s.revoked_at, \
         u.name as user_name, u.email as user_email, u.status as user_status, \
         u.email_verified_at is not null as email_verified, \
         u.is_instance_admin as user_is_instance_admin, \
         u.scheduled_deletion_at as user_scheduled_deletion_at"
    };
}

/// A `session` row as the "my devices" list renders it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionSummary {
    /// `session.id`.
    pub id: SessionId,
    /// Whose it is.
    pub user_id: UserId,
    /// Client address.
    pub ip: Option<ipnet::IpNet>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// Approximate location, derived locally.
    pub location_hint: Option<String>,
    /// Browser, CLI or mobile.
    pub client_kind: ClientKind,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last activity.
    pub last_seen_at: DateTime<Utc>,
    /// Idle deadline — what the API reports as `expires_at`.
    pub idle_expires_at: DateTime<Utc>,
    /// Absolute deadline.
    pub absolute_expires_at: DateTime<Utc>,
    /// When the second factor was last satisfied.
    pub mfa_satisfied_at: Option<DateTime<Utc>>,
}

/// What a new session row needs.
#[derive(Debug, Clone)]
pub struct NewSession {
    /// Provider link, when the first factor was OIDC.
    pub oidc_identity_id: Option<uuid::Uuid>,
    /// Minted by the caller.
    pub id: SessionId,
    /// Whose it is.
    pub user_id: UserId,
    /// `HMAC-SHA256(session_pepper, token)`.
    pub token_digest: [u8; DIGEST_LEN],
    /// Client address, already resolved through `TP_TRUSTED_PROXIES`.
    pub ip: Option<ipnet::IpNet>,
    /// Client user agent, truncated by the caller.
    pub user_agent: Option<String>,
    /// From the bundled IP-to-country table.
    pub location_hint: Option<String>,
    /// Browser, CLI or mobile.
    pub client_kind: ClientKind,
    /// Idle deadline.
    pub idle_expires_at: DateTime<Utc>,
    /// Absolute deadline.
    pub absolute_expires_at: DateTime<Utc>,
    /// Set when a second factor was satisfied during this login.
    pub mfa_satisfied_at: Option<DateTime<Utc>>,
    /// Set when the login also granted a step-up window.
    pub elevated_until: Option<DateTime<Utc>>,
    /// The workspace to open on.
    pub active_workspace_id: Option<WorkspaceId>,
    /// The row this one replaces, when this is a rotation.
    pub rotated_from: Option<SessionId>,
    /// Why. Always set, because every session is created by one of the six
    /// events in the column's check constraint.
    pub rotation_reason: RotationReason,
}

/// Insert a session.
pub async fn insert(conn: &mut PgConnection, session: &NewSession) -> Result<SessionId, DbError> {
    sqlx::query(
        "insert into session \
           (id, user_id, token_sha256, ip, user_agent, location_hint, client_kind, \
            idle_expires_at, absolute_expires_at, mfa_satisfied_at, elevated_until, \
            active_workspace_id, rotated_from_session_id, rotation_reason, oidc_identity_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
            coalesce($15, (select oidc_identity_id from session where id = $13 and user_id = $2)))",
    )
    .bind(session.id.as_uuid())
    .bind(session.user_id.as_uuid())
    .bind(session.token_digest.as_slice())
    .bind(session.ip)
    .bind(&session.user_agent)
    .bind(&session.location_hint)
    .bind(session.client_kind)
    .bind(session.idle_expires_at)
    .bind(session.absolute_expires_at)
    .bind(session.mfa_satisfied_at)
    .bind(session.elevated_until)
    .bind(session.active_workspace_id.map(|id| id.as_uuid()))
    .bind(session.rotated_from.map(|id| id.as_uuid()))
    .bind(session.rotation_reason.as_str())
    .bind(session.oidc_identity_id)
    .execute(conn)
    .await?;
    Ok(session.id)
}

/// The authentication hot path: one unique-index probe on the digest.
///
/// Returns the row even when it is revoked or expired, because the caller has
/// to distinguish `401 session_expired` from `401 unauthenticated` and because
/// clearing a stale cookie needs to know there was a session at all. The
/// deadline arithmetic is `tp_domain::auth::session`'s.
pub async fn find_by_token_digest(
    conn: &mut PgConnection,
    digest: &[u8; DIGEST_LEN],
) -> Result<Option<AuthenticatedSession>, DbError> {
    sqlx::query_as::<_, AuthenticatedSession>(concat!(
        "select ",
        session_columns!(),
        " from session s join app_user u on u.id = s.user_id \
          where s.token_sha256 = $1 and u.deleted_at is null"
    ))
    .bind(digest.as_slice())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Push `last_seen_at` and the idle deadline forward.
///
/// Called at most once every five minutes per session — the guard is on the
/// **write**, in `tp_domain::auth::session::should_touch`, not on the read.
/// Writing per request would make `session` the busiest table in the product
/// for no product reason (design-ops-security.md §10.3.3).
pub async fn touch(
    conn: &mut PgConnection,
    id: SessionId,
    idle_expires_at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update session set last_seen_at = now(), idle_expires_at = $2 \
          where id = $1 and revoked_at is null",
    )
    .bind(id.as_uuid())
    .bind(idle_expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record that the second factor was satisfied, and open a step-up window.
pub async fn mark_reauthenticated(
    conn: &mut PgConnection,
    id: SessionId,
    mfa_at: Option<DateTime<Utc>>,
    elevated_until: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update session set mfa_satisfied_at = coalesce($2, mfa_satisfied_at), elevated_until = $3 \
          where id = $1 and revoked_at is null",
    )
    .bind(id.as_uuid())
    .bind(mfa_at)
    .bind(elevated_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// Remember the workspace this tab is on. Advisory only.
pub async fn set_active_workspace(
    conn: &mut PgConnection,
    id: SessionId,
    workspace: WorkspaceId,
) -> Result<(), DbError> {
    sqlx::query(
        "update session set active_workspace_id = $2 \
          where id = $1 and active_workspace_id is distinct from $2",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Revoke one session.
///
/// Idempotent, and it never overwrites an existing revocation: the first
/// reason is the true one, and a later sweep marking it `idle_expired` would
/// erase the fact that a user logged out.
pub async fn revoke(
    conn: &mut PgConnection,
    id: SessionId,
    reason: RevocationReason,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update session set revoked_at = now(), revocation_reason = $2, revoked_by_user_id = $3 \
          where id = $1 and revoked_at is null",
    )
    .bind(id.as_uuid())
    .bind(reason.as_str())
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Revoke every live session for a user, optionally sparing one.
///
/// The "sign out everywhere", "password changed" and "2FA changed" path.
/// Returns how many were ended, because the UI tells the user the number.
pub async fn revoke_all_for_user(
    conn: &mut PgConnection,
    user_id: UserId,
    except: Option<SessionId>,
    reason: RevocationReason,
    by: Option<UserId>,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update session set revoked_at = now(), revocation_reason = $3, revoked_by_user_id = $4 \
          where user_id = $1 and revoked_at is null and ($2::uuid is null or id <> $2)",
    )
    .bind(user_id.as_uuid())
    .bind(except.map(|id| id.as_uuid()))
    .bind(reason.as_str())
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Revoke the sessions a removed member holds **on this workspace**.
///
/// Only the sessions currently pointing at it: removing somebody from one
/// workspace must not log them out of the others, and `active_workspace_id` is
/// where a browser tab's selection lives. Their authorization is re-read per
/// request anyway, so a session on another workspace is already correct.
pub async fn revoke_for_member_removal(
    conn: &mut PgConnection,
    user_id: UserId,
    workspace: WorkspaceId,
    by: Option<UserId>,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update session \
            set revoked_at = now(), revocation_reason = 'member_removed', \
                revoked_by_user_id = $3 \
          where user_id = $1 and active_workspace_id = $2 and revoked_at is null",
    )
    .bind(user_id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// The live sessions for a user, newest activity first.
pub async fn list_for_user(
    conn: &mut PgConnection,
    user_id: UserId,
    limit: i64,
) -> Result<Vec<SessionSummary>, DbError> {
    sqlx::query_as::<_, SessionSummary>(
        "select id, user_id, ip, user_agent, location_hint, client_kind, created_at, \
                last_seen_at, idle_expires_at, absolute_expires_at, mfa_satisfied_at \
           from session \
          where user_id = $1 and revoked_at is null \
          order by last_seen_at desc \
          limit $2",
    )
    .bind(user_id.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Enforce `TP_SESSION_MAX_PER_USER` by revoking the oldest.
///
/// Run after inserting the new session, so the count that matters includes it.
/// Returns how many were evicted.
pub async fn evict_oldest_over_limit(
    conn: &mut PgConnection,
    user_id: UserId,
    max_sessions: i64,
) -> Result<u64, DbError> {
    if max_sessions <= 0 {
        return Ok(0);
    }
    let affected = sqlx::query(
        "update session set revoked_at = now(), revocation_reason = 'max_sessions_exceeded' \
          where id in ( \
                select id from session \
                 where user_id = $1 and revoked_at is null \
                 order by created_at desc \
                 offset $2 )",
    )
    .bind(user_id.as_uuid())
    .bind(max_sessions)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Retire sessions whose deadlines have passed.
///
/// The reaper. The `case` picks the truthful reason: a session that blew both
/// deadlines is reported against the one it could not have avoided.
pub async fn expire_due(conn: &mut PgConnection, limit: i64) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update session \
            set revoked_at = now(), \
                revocation_reason = case when absolute_expires_at <= now() \
                                         then 'absolute_expired' else 'idle_expired' end \
          where id in ( \
                select id from session \
                 where revoked_at is null \
                   and (idle_expires_at <= now() or absolute_expires_at <= now()) \
                 limit $1 )",
    )
    .bind(limit)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

// ── Second factors ──────────────────────────────────────────────────────────

/// A `user_mfa_factor` row.
///
/// The seed is envelope-encrypted with AAD
/// `user_id || 'user_mfa_factor' || 'secret' || id`, so a ciphertext copied
/// onto another user's row fails to open. Opening it is WP-02's
/// `tp_db::crypto::Envelope`; this row carries the three columns it needs.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MfaFactorRow {
    /// Primary key. Part of the AAD.
    pub id: uuid::Uuid,
    /// Whose factor it is. Part of the AAD.
    pub user_id: UserId,
    /// Only `totp` today; the table is shaped for more.
    pub kind: String,
    /// Operator-visible name.
    pub name: String,
    /// XChaCha20-Poly1305 ciphertext of the seed.
    pub secret_ciphertext: Option<Vec<u8>>,
    /// 24-byte nonce.
    pub secret_nonce: Option<Vec<u8>>,
    /// Which master-key version sealed it.
    pub secret_key_id: Option<String>,
    /// `SHA1`, `SHA256` or `SHA512`.
    pub algorithm: String,
    /// 6 or 8.
    pub digits: i16,
    /// 15–120.
    pub step_seconds: i16,
    /// The replay defence. Never accept a step at or below it.
    pub last_accepted_step: Option<i64>,
    /// Enrolment is finished.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// Disabled rather than deleted, so the change is auditable.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

/// The columns an MFA factor read selects.
macro_rules! factor_columns {
    () => {
        "id, user_id, kind, name, secret_ciphertext, secret_nonce, secret_key_id, \
         algorithm, digits, step_seconds, last_accepted_step, confirmed_at, disabled_at, created_at"
    };
}

/// The user's live TOTP factor, if they have one.
///
/// `user_mfa_factor_one_active_totp` guarantees at most one row matches.
pub async fn find_active_totp(
    conn: &mut PgConnection,
    user_id: UserId,
) -> Result<Option<MfaFactorRow>, DbError> {
    sqlx::query_as::<_, MfaFactorRow>(concat!(
        "select ",
        factor_columns!(),
        " from user_mfa_factor \
          where user_id = $1 and kind = 'totp' \
            and confirmed_at is not null and disabled_at is null"
    ))
    .bind(user_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The user's unconfirmed enrolment, if one is in progress.
pub async fn find_pending_totp(
    conn: &mut PgConnection,
    user_id: UserId,
) -> Result<Option<MfaFactorRow>, DbError> {
    sqlx::query_as::<_, MfaFactorRow>(concat!(
        "select ",
        factor_columns!(),
        " from user_mfa_factor \
          where user_id = $1 and kind = 'totp' \
            and confirmed_at is null and disabled_at is null \
          order by created_at desc limit 1"
    ))
    .bind(user_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Start an enrolment. The factor is inert until a code confirms it.
// The sealed-secret triple travels together; splitting it into a struct would
// hide that all three or none must be present.
pub async fn insert_totp_factor(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    user_id: UserId,
    name: &str,
    ciphertext: &[u8],
    nonce: &[u8],
    key_id: &str,
    algorithm: &str,
    digits: i16,
    step_seconds: i16,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into user_mfa_factor \
           (id, user_id, kind, name, secret_ciphertext, secret_nonce, secret_key_id, \
            algorithm, digits, step_seconds) \
         values ($1, $2, 'totp', $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(user_id.as_uuid())
    .bind(name)
    .bind(ciphertext)
    .bind(nonce)
    .bind(key_id)
    .bind(algorithm)
    .bind(digits)
    .bind(step_seconds)
    .execute(conn)
    .await?;
    Ok(())
}

/// Confirm an enrolment, and record the step the confirming code used.
///
/// One statement, so the factor becomes live and its replay floor is set
/// together. Confirming without setting the floor would leave the very code
/// that enrolled the factor usable to log in with.
pub async fn confirm_totp_factor(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    accepted_step: i64,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update user_mfa_factor \
            set confirmed_at = now(), last_accepted_step = $2, last_used_at = now() \
          where id = $1 and confirmed_at is null and disabled_at is null",
    )
    .bind(id)
    .bind(accepted_step)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Record an accepted code.
///
/// The `last_accepted_step < $2` guard makes it a compare-and-swap: two
/// requests presenting the same code concurrently cannot both advance the
/// floor, so exactly one of them can win.
pub async fn record_totp_step(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    step: i64,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update user_mfa_factor \
            set last_accepted_step = $2, last_used_at = now(), failure_count = 0 \
          where id = $1 and (last_accepted_step is null or last_accepted_step < $2)",
    )
    .bind(id)
    .bind(step)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Count a rejected code, for the per-factor failure metric.
pub async fn record_totp_failure(conn: &mut PgConnection, id: uuid::Uuid) -> Result<(), DbError> {
    sqlx::query("update user_mfa_factor set failure_count = failure_count + 1 where id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Disable a factor. Never a delete — the change has to stay auditable.
pub async fn disable_totp_factor(conn: &mut PgConnection, user_id: UserId) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update user_mfa_factor set disabled_at = now() \
          where user_id = $1 and kind = 'totp' and disabled_at is null",
    )
    .bind(user_id.as_uuid())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

// ── Recovery codes ──────────────────────────────────────────────────────────

/// One live `user_recovery_code` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RecoveryCodeRow {
    /// Primary key.
    pub id: uuid::Uuid,
    /// Which batch it belongs to.
    pub batch_id: uuid::Uuid,
    /// 1–20.
    pub ordinal: i16,
    /// Argon2id PHC string (design-schema.md C-14).
    pub code_hash: String,
}

/// Replace the whole set atomically.
///
/// Regenerating supersedes rather than deletes, so "you have 3 codes left" and
/// "these were the codes you were issued in March" both stay answerable.
/// `batch_id` makes "which set is current" one equality rather than a timestamp
/// comparison.
pub async fn replace_recovery_codes(
    conn: &mut PgConnection,
    user_id: UserId,
    batch_id: uuid::Uuid,
    hashes: &[String],
) -> Result<(), DbError> {
    sqlx::query(
        "update user_recovery_code set superseded_at = now() \
          where user_id = $1 and used_at is null and superseded_at is null",
    )
    .bind(user_id.as_uuid())
    .execute(&mut *conn)
    .await?;

    for (index, hash) in hashes.iter().enumerate() {
        let ordinal = i16::try_from(index.saturating_add(1)).unwrap_or(i16::MAX);
        sqlx::query(
            "insert into user_recovery_code (id, user_id, batch_id, ordinal, code_hash) \
             values ($1, $2, $3, $4, $5)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(user_id.as_uuid())
        .bind(batch_id)
        .bind(ordinal)
        .bind(hash)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The user's unused codes from the current batch.
///
/// Verification loads them all — at most ten Argon2id hashes, bounded by the
/// 2FA limiter's 5-per-15-minutes ceiling (design-schema.md C-14).
pub async fn live_recovery_codes(
    conn: &mut PgConnection,
    user_id: UserId,
) -> Result<Vec<RecoveryCodeRow>, DbError> {
    sqlx::query_as::<_, RecoveryCodeRow>(
        "select id, batch_id, ordinal, code_hash from user_recovery_code \
          where user_id = $1 and used_at is null and superseded_at is null \
          order by ordinal",
    )
    .bind(user_id.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Spend a recovery code.
///
/// The `used_at is null` guard makes it single-use under concurrency: two
/// requests presenting the same code produce one success and one `false`.
pub async fn consume_recovery_code(
    conn: &mut PgConnection,
    id: uuid::Uuid,
    ip: Option<ipnet::IpNet>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update user_recovery_code set used_at = now(), used_ip = $2 \
          where id = $1 and used_at is null and superseded_at is null",
    )
    .bind(id)
    .bind(ip)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

// ── The TOTP seed, sealed ───────────────────────────────────────────────────
//
// `user_mfa_factor.secret_ciphertext` is XChaCha20-Poly1305 with AAD
// `user_id || 'user_mfa_factor' || 'secret' || id`, so a ciphertext copied onto
// another user's row fails to open.
//
// # Integration point
//
// WP-02 owns `tp_db::crypto::Envelope`, which will hold the canonical keyring
// and the per-row DEK. Until it lands, this is the sealing for the one column
// the identity slice needs, with the same AEAD, the same AAD and a key derived
// through the same HKDF as every other label — so a secret sealed today opens
// under the envelope tomorrow provided the derivation is preserved.

/// The HKDF `info` label for the MFA-seed key.
pub const MFA_SECRET_INFO: &[u8] = b"mfa-secret";

/// Bytes in an XChaCha20-Poly1305 nonce.
pub const MFA_NONCE_LEN: usize = 24;

/// A sealed TOTP seed, in the three columns the row stores it in.
#[derive(Clone)]
pub struct SealedSecret {
    /// `secret_ciphertext`.
    pub ciphertext: Vec<u8>,
    /// `secret_nonce`.
    pub nonce: Vec<u8>,
    /// `secret_key_id` — the master-key version that sealed it.
    pub key_id: String,
}

impl core::fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SealedSecret {{ key_id: {} }}", self.key_id)
    }
}

/// The additional authenticated data that binds a ciphertext to its row.
fn mfa_aad(user_id: UserId, factor_id: uuid::Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(user_id.as_uuid().as_bytes());
    aad.extend_from_slice(b"user_mfa_factor");
    aad.extend_from_slice(b"secret");
    aad.extend_from_slice(factor_id.as_bytes());
    aad
}

/// Seal a TOTP seed for one factor row.
pub fn seal_totp_secret(
    master_key: &[u8],
    key_version: u32,
    user_id: UserId,
    factor_id: uuid::Uuid,
    plaintext: &[u8],
) -> Result<SealedSecret, DbError> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use rand::TryRngCore as _;

    let key = Pepper::derive(master_key, MFA_SECRET_INFO);
    let cipher = XChaCha20Poly1305::new_from_slice(&key.0)
        .map_err(|_| DbError::Crypto("the MFA seed key is the wrong length".to_owned()))?;

    let mut nonce_bytes = [0_u8; MFA_NONCE_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| DbError::Crypto("no entropy for a nonce".to_owned()))?;
    let nonce = XNonce::from(nonce_bytes);

    let aad = mfa_aad(user_id, factor_id);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| DbError::Crypto("the MFA seed could not be sealed".to_owned()))?;

    Ok(SealedSecret {
        ciphertext,
        nonce: nonce_bytes.to_vec(),
        key_id: key_version.to_string(),
    })
}

/// Open the seed on a factor row.
///
/// Every failure is the same opaque error: a caller that could distinguish
/// "wrong key version" from "tampered ciphertext" would learn something about
/// the key material.
pub fn open_totp_secret(master_key: &[u8], factor: &MfaFactorRow) -> Result<Vec<u8>, DbError> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    let (Some(ciphertext), Some(nonce_bytes)) = (&factor.secret_ciphertext, &factor.secret_nonce)
    else {
        return Err(DbError::Crypto(
            "the factor carries no sealed seed".to_owned(),
        ));
    };
    if nonce_bytes.len() != MFA_NONCE_LEN {
        return Err(DbError::Crypto("the sealed seed is malformed".to_owned()));
    }

    let key = Pepper::derive(master_key, MFA_SECRET_INFO);
    let cipher = XChaCha20Poly1305::new_from_slice(&key.0)
        .map_err(|_| DbError::Crypto("the MFA seed key is the wrong length".to_owned()))?;
    let nonce = XNonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| DbError::Crypto("the sealed seed is malformed".to_owned()))?;
    let aad = mfa_aad(factor.user_id, factor.id);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| DbError::Crypto("the sealed seed did not open".to_owned()))
}

// ── The between-factors challenge ───────────────────────────────────────────

/// An `mfa_challenge` row: what exists between a verified password and a
/// verified second factor, and nothing more.
///
/// No session is minted until the factor is satisfied, which is what stops a
/// half-authenticated cookie from being a session (design-ops-security §10.3.3).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MfaChallengeRow {
    /// The provider link for an OIDC first factor.
    pub oidc_identity_id: Option<uuid::Uuid>,
    /// Primary key.
    pub id: uuid::Uuid,
    /// Whose challenge it is.
    pub user_id: UserId,
    /// When it stops working. Five minutes.
    pub expires_at: DateTime<Utc>,
    /// When it was spent.
    pub consumed_at: Option<DateTime<Utc>>,
    /// How many codes have been tried against it.
    pub attempt_count: i32,
    /// Whether the login asked to be remembered.
    pub remember: bool,
}

/// Open a challenge.
// Every argument is a distinct column of a table written in one place.
pub async fn insert_mfa_challenge(
    conn: &mut PgConnection,
    oidc_identity_id: Option<uuid::Uuid>,
    user_id: UserId,
    token_digest: &[u8; DIGEST_LEN],
    expires_at: DateTime<Utc>,
    remember: bool,
    ip: Option<ipnet::IpNet>,
    user_agent: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into mfa_challenge \
           (id, user_id, token_sha256, expires_at, remember, ip, user_agent, oidc_identity_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(user_id.as_uuid())
    .bind(token_digest.as_slice())
    .bind(expires_at)
    .bind(remember)
    .bind(ip)
    .bind(user_agent)
    .bind(oidc_identity_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Resolve a challenge from the short-lived cookie.
///
// outhey:cross-tenant-ok pre-authentication: keyed on a 256-bit token digest;
// no workspace exists in context between the two factors.
pub async fn find_mfa_challenge(
    conn: &mut PgConnection,
    token_digest: &[u8; DIGEST_LEN],
) -> Result<Option<MfaChallengeRow>, DbError> {
    sqlx::query_as::<_, MfaChallengeRow>(
        "select id, user_id, expires_at, consumed_at, attempt_count, remember, oidc_identity_id \
           from mfa_challenge where token_sha256 = $1",
    )
    .bind(token_digest.as_slice())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Count a wrong code against a challenge, returning the new total.
///
/// The count is on the challenge and not only on the factor, so a single
/// password-verified attempt cannot be used to grind the whole 6-digit space.
pub async fn bump_mfa_challenge(conn: &mut PgConnection, id: uuid::Uuid) -> Result<i32, DbError> {
    let count: Option<(i32,)> = sqlx::query_as(
        "update mfa_challenge set attempt_count = attempt_count + 1 \
          where id = $1 and consumed_at is null returning attempt_count",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(count.map_or(i32::MAX, |(value,)| value))
}

/// Spend a challenge. Single-use under concurrency.
pub async fn consume_mfa_challenge(
    conn: &mut PgConnection,
    id: uuid::Uuid,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update mfa_challenge set consumed_at = now() where id = $1 and consumed_at is null",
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

    const MASTER: &[u8] = b"a 32-byte master key for tests..";

    #[test]
    fn a_sealed_totp_seed_opens_only_on_its_own_row() {
        let user = UserId::new();
        let factor = uuid::Uuid::now_v7();
        let seed = [7_u8; 20];

        let sealed = seal_totp_secret(MASTER, 1, user, factor, &seed).expect("seals");
        assert_eq!(sealed.nonce.len(), MFA_NONCE_LEN);
        assert_eq!(sealed.key_id, "1");
        assert_ne!(sealed.ciphertext, seed.to_vec());
        assert!(!format!("{sealed:?}").contains("ciphertext"));

        let row = |user_id: UserId, id: uuid::Uuid| MfaFactorRow {
            id,
            user_id,
            kind: "totp".to_owned(),
            name: "phone".to_owned(),
            secret_ciphertext: Some(sealed.ciphertext.clone()),
            secret_nonce: Some(sealed.nonce.clone()),
            secret_key_id: Some(sealed.key_id.clone()),
            algorithm: "SHA1".to_owned(),
            digits: 6,
            step_seconds: 30,
            last_accepted_step: None,
            confirmed_at: None,
            disabled_at: None,
            created_at: DateTime::from_timestamp(1_700_000_000, 0).expect("valid instant"),
        };

        assert_eq!(
            open_totp_secret(MASTER, &row(user, factor)).expect("opens"),
            seed.to_vec()
        );
        // The AAD binds the ciphertext to the row: moved to another user, or to
        // another factor id, it does not open.
        assert!(open_totp_secret(MASTER, &row(UserId::new(), factor)).is_err());
        assert!(open_totp_secret(MASTER, &row(user, uuid::Uuid::now_v7())).is_err());
        // And a different master key does not open it either.
        assert!(open_totp_secret(b"a DIFFERENT 32-byte master key..", &row(user, factor)).is_err());
    }

    #[test]
    fn a_tampered_ciphertext_does_not_open() {
        let user = UserId::new();
        let factor = uuid::Uuid::now_v7();
        let sealed = seal_totp_secret(MASTER, 1, user, factor, b"seed").expect("seals");
        let mut broken = sealed.ciphertext.clone();
        if let Some(byte) = broken.first_mut() {
            *byte ^= 0xff;
        }
        let row = MfaFactorRow {
            id: factor,
            user_id: user,
            kind: "totp".to_owned(),
            name: "phone".to_owned(),
            secret_ciphertext: Some(broken),
            secret_nonce: Some(sealed.nonce),
            secret_key_id: Some(sealed.key_id),
            algorithm: "SHA1".to_owned(),
            digits: 6,
            step_seconds: 30,
            last_accepted_step: None,
            confirmed_at: None,
            disabled_at: None,
            created_at: DateTime::from_timestamp(1_700_000_000, 0).expect("valid instant"),
        };
        assert!(open_totp_secret(MASTER, &row).is_err());
    }

    #[test]
    fn the_session_digest_is_a_peppered_hmac_not_a_plain_sha256() {
        // design-schema.md C-13. The distinction is the whole point: with a
        // plain SHA-256 a dump plus a rainbow table is a session; with the
        // pepper, a dump is nothing without TP_ENCRYPTION_KEY.
        let pepper = Pepper::for_sessions(MASTER);
        let token = b"tp_sess_wAyIkQvBnT2wUqvXwLnNwFGkgvJEXAxFCkuXhH0M-eE";

        let peppered = pepper.digest(token);
        let plain = link_digest(token);
        assert_ne!(peppered, plain);
        assert_eq!(peppered.len(), DIGEST_LEN);
    }

    #[test]
    fn the_digest_is_deterministic_for_one_pepper_and_token() {
        let pepper = Pepper::for_sessions(MASTER);
        let token = b"tp_sess_token";
        assert_eq!(pepper.digest(token), pepper.digest(token));
        // A second pepper derived from the same key agrees — otherwise a
        // restart would log everybody out.
        assert_eq!(
            Pepper::for_sessions(MASTER).digest(token),
            pepper.digest(token)
        );
    }

    #[test]
    fn a_different_master_key_produces_a_different_pepper() {
        let token = b"tp_sess_token";
        let a = Pepper::for_sessions(MASTER).digest(token);
        let b = Pepper::for_sessions(b"a DIFFERENT 32-byte master key..").digest(token);
        assert_ne!(a, b);
    }

    #[test]
    fn different_hkdf_labels_do_not_collide() {
        // Every derived key in design-ops-security.md §10.2.2 shares one salt
        // and one input; only `info` separates them. If two labels collided,
        // a session token and a CSRF token would be interchangeable.
        let session = Pepper::derive(MASTER, b"session").digest(b"x");
        let csrf = Pepper::derive(MASTER, b"csrf").digest(b"x");
        let apikey = Pepper::derive(MASTER, b"apikey-pepper").digest(b"x");
        assert_ne!(session, csrf);
        assert_ne!(session, apikey);
        assert_ne!(csrf, apikey);
    }

    #[test]
    fn one_flipped_byte_in_the_token_changes_the_digest() {
        let pepper = Pepper::for_sessions(MASTER);
        let a = pepper.digest(b"tp_sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let b = pepper.digest(b"tp_sess_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab");
        assert_ne!(a, b);
    }

    #[test]
    fn the_pepper_is_never_printed() {
        let pepper = Pepper::for_sessions(MASTER);
        assert_eq!(format!("{pepper:?}"), "Pepper(<redacted>)");
    }

    #[test]
    fn link_digests_are_plain_sha256_of_the_token_text() {
        // invite, password_reset_token, email_verification_token,
        // user_email_change and mfa_challenge all store this.
        let expected: [u8; 32] = Sha256::digest(b"abc").into();
        assert_eq!(link_digest(b"abc"), expected);
        assert_eq!(link_digest(b"abc").len(), DIGEST_LEN);
        assert_ne!(link_digest(b"abc"), link_digest(b"abd"));
    }

    #[test]
    fn every_session_column_the_row_struct_declares_is_selected() {
        for column in [
            "s.id",
            "s.user_id",
            "s.active_workspace_id",
            "s.ip",
            "s.user_agent",
            "s.location_hint",
            "s.client_kind",
            "s.created_at",
            "s.last_seen_at",
            "s.idle_expires_at",
            "s.absolute_expires_at",
            "s.mfa_satisfied_at",
            "s.elevated_until",
            "s.revoked_at",
            "user_name",
            "user_email",
            "email_verified",
            "user_status",
            "user_is_instance_admin",
            "user_scheduled_deletion_at",
        ] {
            assert!(
                session_columns!().contains(column),
                "{column} is missing from session_columns!()"
            );
        }
    }

    #[test]
    fn every_factor_column_the_row_struct_declares_is_selected() {
        for column in [
            "id",
            "user_id",
            "kind",
            "name",
            "secret_ciphertext",
            "secret_nonce",
            "secret_key_id",
            "algorithm",
            "digits",
            "step_seconds",
            "last_accepted_step",
            "confirmed_at",
            "disabled_at",
            "created_at",
        ] {
            assert!(
                factor_columns!().contains(column),
                "{column} is missing from factor_columns!()"
            );
        }
    }
}
