//! Pending OIDC sign-in requests and verified identity links.

use sqlx::PgConnection;
use tp_domain::ids::{SessionId, UserId};
use uuid::Uuid;

use crate::DbError;

/// Start an authorization request. Never retain an expired verifier.
pub async fn begin(
    conn: &mut PgConnection,
    state_digest: &[u8; 32],
    nonce: &str,
    verifier: &str,
) -> Result<(), DbError> {
    sqlx::query("delete from oidc_login_flow where expires_at <= now()")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "insert into oidc_login_flow (id, state_sha256, nonce, code_verifier, expires_at)
         values ($1, $2, $3, $4, now() + interval '10 minutes')",
    )
    .bind(Uuid::now_v7())
    .bind(state_digest.as_slice())
    .bind(nonce)
    .bind(verifier)
    .execute(conn)
    .await?;
    Ok(())
}

/// A concurrent callback must lose before it contacts the token endpoint.
pub async fn consume(
    conn: &mut PgConnection,
    state_digest: &[u8; 32],
) -> Result<Option<(String, String)>, DbError> {
    sqlx::query_as(
        "delete from oidc_login_flow where state_sha256 = $1 and consumed_at is null
           and expires_at > now() returning nonce, code_verifier",
    )
    .bind(state_digest.as_slice())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The subject is stable even when a user's address changes.
#[derive(Debug, sqlx::FromRow)]
pub struct Identity {
    /// Link in the local database.
    pub id: Uuid,
    /// Account which owns the link.
    pub user_id: UserId,
    /// Explicitly disabled links must never be replaced by matching email.
    pub disabled: bool,
}

/// Resolve a subject before considering any email match.
pub async fn find(
    conn: &mut PgConnection,
    issuer: &str,
    subject: &str,
) -> Result<Option<Identity>, DbError> {
    sqlx::query_as(
        "select id, user_id, disabled_at is not null as disabled from oidc_identity
          where issuer = $1 and subject = $2 for update",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Either unique index can reject a simultaneous first sign-in.
pub async fn link(
    conn: &mut PgConnection,
    user: UserId,
    issuer: &str,
    subject: &str,
    email: &str,
    provisioned: bool,
) -> Result<Option<Uuid>, DbError> {
    sqlx::query_scalar(
        "insert into oidc_identity (id, user_id, issuer, subject, email_at_link, auto_provisioned)
         values ($1, $2, $3, $4, $5, $6) on conflict do nothing returning id",
    )
    .bind(Uuid::now_v7())
    .bind(user.as_uuid())
    .bind(issuer)
    .bind(subject)
    .bind(email)
    .bind(provisioned)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Save only the group names needed for role mapping, never the ID token.
pub async fn record_login(
    conn: &mut PgConnection,
    id: Uuid,
    groups: &[String],
) -> Result<(), DbError> {
    sqlx::query("update oidc_identity set groups = $2, last_login_at = now() where id = $1")
        .bind(id)
        .bind(groups)
        .execute(conn)
        .await?;
    Ok(())
}

/// An administrator group never grants a membership. It augments an existing
/// membership only for the session which authenticated with this issuer.
pub async fn grants_admin(
    conn: &mut PgConnection,
    session: SessionId,
    user: UserId,
    issuer: &str,
    groups: &[String],
) -> Result<bool, DbError> {
    sqlx::query_scalar(
        "select exists (
            select 1 from session s join oidc_identity i on s.oidc_identity_id = i.id
            where s.id = $1 and i.user_id = $2 and s.user_id = i.user_id and i.issuer = $3
              and i.groups && $4 and i.disabled_at is null and s.revoked_at is null
        )",
    )
    .bind(session.as_uuid())
    .bind(user.as_uuid())
    .bind(issuer)
    .bind(groups)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}
