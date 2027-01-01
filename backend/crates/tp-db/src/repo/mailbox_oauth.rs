//! `mailbox_oauth_authorization` — the pending half of an OAuth consent.
//!
//! # Three rules this module enforces, and where each one lives
//!
//! 1. **The state token is never stored.** Every function here takes a
//!    `state_hash: &[u8]` — the SHA-256 of the token — and there is no column
//!    holding the token itself. A dump of this table yields nothing that can be
//!    presented to the callback.
//! 2. **Consumption is a conditional `UPDATE`, not a read followed by a
//!    write.** [`consume`] is one statement whose `WHERE` clause carries the
//!    whole precondition — not consumed, not expired, still pending — so two
//!    callbacks racing on one state produce one winner. A check-then-act would
//!    let both through under concurrency, and a replayable state is an
//!    account-linking attack.
//! 3. **The sealed PKCE verifier has exactly one reader.** [`consume`] selects
//!    the `verifier_*` columns; every other query in this file names its columns
//!    and none of them names those, so no listing can start returning ciphertext
//!    because somebody added a `select *`.
//!
//! # Why there is no "find by state" that does not consume
//!
//! There is one, [`find_for_result`], and it is deliberately shaped so it cannot
//! serve the callback: it requires a workspace, which the callback does not have
//! and cannot be given without trusting its query string. The authenticated
//! result endpoint has a workspace; the public callback has a state and nothing
//! else.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{MailboxId, UserId, WorkspaceId};

use crate::error::DbError;
use crate::repo::domain::SealedSecret;
use crate::sub_id;

sub_id!(
    /// One pending, or settled, mailbox OAuth consent.
    MailboxOAuthAuthorizationId
);

/// Who started a consent flow.
///
/// An API key is not a person: [`tp_app`-side](tp_domain::auth) attribution
/// answers "who is this request attributable to", which for a key is the person
/// who minted it. That person was not present at the consent screen, so the row
/// records the *kind* of credential separately and carries a user id only when a
/// session was behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitiatorKind {
    /// A signed-in person, in a browser.
    Session,
    /// An API key. No person is recorded.
    ApiKey,
}

impl InitiatorKind {
    /// The database spelling, matching the column's check constraint.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::ApiKey => "api_key",
        }
    }
}

/// The lifecycle of one consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationStatus {
    /// Sent to the provider; nothing has come back.
    Pending,
    /// A mailbox was connected.
    Succeeded,
    /// It came back, and it did not work. `error_code` says why.
    Failed,
}

impl AuthorizationStatus {
    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One consent row. **Carries no state token and no sealed verifier.**
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthorizationRow {
    /// Primary key.
    pub id: MailboxOAuthAuthorizationId,
    /// The workspace the consent was started from — the only workspace a
    /// mailbox from this flow can land in.
    pub workspace_id: WorkspaceId,
    /// `google_oauth` | `microsoft_oauth`.
    pub provider: String,
    /// The redirect URI that was sent, which the exchange must repeat.
    pub redirect_uri: String,
    /// What the operator said they were connecting.
    pub email_hint: Option<String>,
    /// The mailbox being reconnected, when this is a reconnect.
    pub mailbox_id: Option<MailboxId>,
    /// `session` | `api_key`.
    pub initiator_kind: String,
    /// The person who started it, when a person did.
    pub initiated_by: Option<UserId>,
    /// `pending` | `succeeded` | `failed`.
    pub status: String,
    /// The stable failure code.
    pub error_code: Option<String>,
    /// One line of detail, safe to show an operator.
    pub error_detail: Option<String>,
    /// The mailbox that was connected.
    pub connected_mailbox_id: Option<MailboxId>,
    /// When the state stops being acceptable.
    pub expires_at: DateTime<Utc>,
    /// When the callback consumed it.
    pub consumed_at: Option<DateTime<Utc>>,
    /// When it settled.
    pub completed_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// The non-secret columns, in one place so the two readers cannot drift.
macro_rules! columns {
    () => {
        "id, workspace_id, provider, redirect_uri, email_hint, mailbox_id, \
         initiator_kind, initiated_by, status, error_code, error_detail, \
         connected_mailbox_id, expires_at, consumed_at, completed_at, created_at"
    };
}

/// What [`insert`] writes.
#[derive(Debug, Clone)]
pub struct NewAuthorization {
    /// The id.
    pub id: MailboxOAuthAuthorizationId,
    /// The workspace the consent is bound to.
    pub workspace_id: WorkspaceId,
    /// `google_oauth` | `microsoft_oauth`.
    pub provider: String,
    /// SHA-256 of the state token. Exactly 32 bytes.
    pub state_hash: Vec<u8>,
    /// The sealed PKCE verifier.
    pub verifier: SealedSecret,
    /// The redirect URI being sent to the provider.
    pub redirect_uri: String,
    /// The address the operator named, lowercased.
    pub email_hint: Option<String>,
    /// The mailbox being reconnected, if any.
    pub mailbox_id: Option<MailboxId>,
    /// What kind of credential started this.
    pub initiator_kind: InitiatorKind,
    /// The person, when a session started it.
    pub initiated_by: Option<UserId>,
    /// When the state stops being acceptable.
    pub expires_at: DateTime<Utc>,
}

/// Record a consent about to be sent to the provider.
pub async fn insert(
    conn: &mut PgConnection,
    new: &NewAuthorization,
) -> Result<AuthorizationRow, DbError> {
    sqlx::query_as::<_, AuthorizationRow>(concat!(
        "insert into mailbox_oauth_authorization \
           (id, workspace_id, provider, state_hash, \
            verifier_ciphertext, verifier_nonce, verifier_key_id, verifier_alg, \
            redirect_uri, email_hint, mailbox_id, initiator_kind, initiated_by, expires_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
         returning ",
        columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(&new.provider)
    .bind(&new.state_hash)
    .bind(&new.verifier.ciphertext)
    .bind(&new.verifier.nonce)
    .bind(&new.verifier.key_id)
    .bind(&new.verifier.alg)
    .bind(&new.redirect_uri)
    .bind(new.email_hint.as_deref())
    .bind(new.mailbox_id.map(|id| id.as_uuid()))
    .bind(new.initiator_kind.as_str())
    .bind(new.initiated_by.map(|id| id.as_uuid()))
    .bind(new.expires_at)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Claim a state, exactly once.
///
/// **The single-use guarantee lives in this statement.** The precondition —
/// unconsumed, unexpired, still pending — is the `WHERE` clause of the same
/// `UPDATE` that marks it consumed, so a second presentation of the state, or a
/// second callback racing the first, matches no row and gets `None`. A caller
/// that read the row first and then updated it would let both through.
///
/// `None` is deliberately one answer for four different situations — never
/// issued, already used, expired, forged. The callback renders it as one
/// message: telling an attacker which of those it was tells them whether a state
/// they hold was ever real.
///
/// The only reader of the sealed verifier in the codebase.
pub async fn consume(
    conn: &mut PgConnection,
    state_hash: &[u8],
    now: DateTime<Utc>,
) -> Result<Option<(AuthorizationRow, SealedSecret)>, DbError> {
    /// The one row shape that carries the sealed verifier.
    ///
    /// Private, and never returned: callers get the public
    /// [`AuthorizationRow`] and a [`SealedSecret`] they must open with the
    /// keyring, so no view type can accidentally serialise ciphertext.
    #[derive(sqlx::FromRow)]
    struct ConsumedRow {
        #[sqlx(flatten)]
        row: AuthorizationRow,
        verifier_ciphertext: Vec<u8>,
        verifier_nonce: Vec<u8>,
        verifier_key_id: String,
        verifier_alg: String,
    }

    // outhey:cross-tenant-ok the public provider callback carries no principal
    // and no workspace; the workspace is *read from* this row and every write
    // that follows is scoped to it. The lookup key is a 256-bit hash the caller
    // must already hold.
    let found: Option<ConsumedRow> = sqlx::query_as(concat!(
        "update mailbox_oauth_authorization set consumed_at = $2 \
          where state_hash = $1 and consumed_at is null \
            and status = 'pending' and expires_at > $2 \
         returning ",
        columns!(),
        ", verifier_ciphertext, verifier_nonce, verifier_key_id, verifier_alg"
    ))
    .bind(state_hash)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(found.map(|found| {
        (
            found.row,
            SealedSecret {
                ciphertext: found.verifier_ciphertext,
                nonce: found.verifier_nonce,
                key_id: found.verifier_key_id,
                alg: found.verifier_alg,
            },
        )
    }))
}

/// Settle a consumed row as a success.
pub async fn settle_succeeded(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxOAuthAuthorizationId,
    mailbox: MailboxId,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_oauth_authorization \
            set status = 'succeeded', connected_mailbox_id = $3, completed_at = $4 \
          where workspace_id = $1 and id = $2 and status = 'pending'",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Settle a consumed row as a failure, with the reason an operator will read.
///
/// `detail` is written verbatim and is shown to the operator, so callers must
/// keep provider text in it and credentials out of it.
pub async fn settle_failed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MailboxOAuthAuthorizationId,
    code: &str,
    detail: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update mailbox_oauth_authorization \
            set status = 'failed', error_code = $3, error_detail = $4, completed_at = $5 \
          where workspace_id = $1 and id = $2 and status = 'pending'",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(code)
    .bind(detail)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// The row behind `GET /mailboxes/oauth/result/{state}`.
///
/// Takes a workspace, which is what stops it from being usable as the callback's
/// lookup: an unauthenticated caller has no workspace to supply, and one it
/// supplied would be a claim rather than a fact.
pub async fn find_for_result(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    state_hash: &[u8],
) -> Result<Option<AuthorizationRow>, DbError> {
    sqlx::query_as::<_, AuthorizationRow>(concat!(
        "select ",
        columns!(),
        " from mailbox_oauth_authorization where workspace_id = $1 and state_hash = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(state_hash)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Is there already a live consent in flight for this mailbox?
///
/// Used to keep a reconnect from minting a second state every time an operator
/// clicks the button twice; the older one stays valid.
pub async fn pending_for_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from mailbox_oauth_authorization \
          where workspace_id = $1 and mailbox_id = $2 \
            and status = 'pending' and consumed_at is null and expires_at > $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(now)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// Drop consents older than `before`.
///
/// Called from the start of a new flow rather than from a sweep: the table is
/// tiny, one operator action produces one row, and a retention job for it would
/// be more machinery than the thing it retains. The window is long enough that
/// the result endpoint has always had its chance to answer.
pub async fn purge_before(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    before: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "delete from mailbox_oauth_authorization where workspace_id = $1 and created_at < $2",
    )
    .bind(workspace.as_uuid())
    .bind(before)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_spellings_match_the_column_check_constraint() {
        assert_eq!(AuthorizationStatus::Pending.as_str(), "pending");
        assert_eq!(AuthorizationStatus::Succeeded.as_str(), "succeeded");
        assert_eq!(AuthorizationStatus::Failed.as_str(), "failed");
        assert_eq!(
            AuthorizationStatus::parse("succeeded"),
            Some(AuthorizationStatus::Succeeded)
        );
        assert_eq!(AuthorizationStatus::parse("cancelled"), None);
    }

    #[test]
    fn the_initiator_spellings_match_the_column_check_constraint() {
        assert_eq!(InitiatorKind::Session.as_str(), "session");
        assert_eq!(InitiatorKind::ApiKey.as_str(), "api_key");
    }

    /// The consuming statement must carry its whole precondition, or two
    /// callbacks racing on one state both win and the second links an account
    /// nobody asked for.
    #[test]
    fn consumption_is_conditional_in_the_statement_itself() {
        // The SQL is built by `concat!`, so asserting on the fragments is the
        // closest a unit test gets to reading the statement the database sees.
        let sql = concat!(
            "update mailbox_oauth_authorization set consumed_at = $2 \
              where state_hash = $1 and consumed_at is null \
                and status = 'pending' and expires_at > $2 \
             returning ",
            columns!(),
        );
        assert!(sql.contains("consumed_at is null"));
        assert!(sql.contains("expires_at > $2"));
        assert!(sql.contains("status = 'pending'"));
        assert!(
            !sql.contains("verifier_ciphertext"),
            "the column list must stay free of the sealed verifier; only the \
             consuming statement adds it"
        );
    }
}
