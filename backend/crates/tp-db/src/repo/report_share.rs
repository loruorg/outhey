//! `report_share_link` and `report_share_access` — the revocation record and
//! the audit half of a public share link.
//!
//! # The token is not stored, and that is the design
//!
//! The URL token is an HMAC over `(kind, workspace, nil, nil, share_link_id,
//! expiry)` minted by [`crate::crypto::token`]. This table stores
//! `sha256(token)` and never the token itself, exactly as `0143`'s own comment
//! says: a database dump is then not a set of working share URLs.
//!
//! That gives the reader two independent checks and it needs both:
//!
//! 1. **The MAC**, verified with no database connection at all. A forged or
//!    guessed token costs one HKDF and one HMAC, so a scanner cannot turn `/s/`
//!    into a load amplifier (design-api.md §6.1 rule 1).
//! 2. **The row**, which is the only thing that can say *revoked*. A MAC cannot
//!    be un-signed; if revocation lived in the token there would be no way to
//!    withdraw a link short of rotating the master key and breaking every other
//!    token derived from it.
//!
//! The digest comparison in [`find`]'s caller is constant-time even though
//! the MAC has already verified by then. Belt and braces: the cost is a
//! 32-byte loop and the alternative is reasoning, every time this file changes,
//! about whether the earlier check still runs first.
//!
//! # Why `expires_at` is duplicated
//!
//! The window is inside the MAC *and* in the row. The token's copy is what
//! makes expiry checkable without a query; the row's copy is what the operator
//! sees in the UI and what makes an expired link explicable after the fact.
//! [`create`] writes the same instant into both, and the reader treats either
//! one being past as expired — so an operator who edits the column with SQL
//! shortens the link rather than being ignored.

use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use sqlx::types::ipnet::IpNet;
use tp_domain::ids::{CampaignId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// The digest `report_share_link.token_hash` stores.
///
/// Lives here, beside the column, rather than in the service that mints: there
/// is exactly one definition of "what we keep instead of the token", and the
/// column's `octet_length(token_hash) = 32` CHECK is a statement about *this*
/// function's output.
#[must_use]
pub fn token_digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Compare a stored digest with a presented one without leaking where they
/// differ.
///
/// A `==` on byte slices short-circuits at the first mismatch. That matters
/// less here than on the MAC — by the time this runs the MAC has verified, so
/// the caller already holds a genuine token — but "less" is a property of the
/// current call order, and the call order is exactly the thing an edit changes.
/// Two empty digests are **not** equal: a row whose hash somehow failed to
/// write must not end up authorising every token.
#[must_use]
pub fn digest_matches(stored: &[u8], presented: &[u8]) -> bool {
    stored.len() == presented.len()
        && !stored.is_empty()
        && bool::from(subtle::ConstantTimeEq::ct_eq(stored, presented))
}

/// How the reader classified one fetch of a share URL, for
/// `report_share_access.outcome`.
///
/// `not_found` and `rate_limited` are in the table's CHECK constraint but are
/// deliberately absent here: both describe a request that never resolved to a
/// row, and `report_share_access.share_link_id` is `not null`. There is no row
/// to hang them on, so recording them would need a second table. They stay in
/// the constraint for a future per-instance log; this enum is what *this*
/// module can honestly write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// The report was rendered.
    Served,
    /// The link's window had closed.
    Expired,
    /// The link had been revoked.
    Revoked,
}

impl Access {
    /// The value stored in `report_share_access.outcome`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// One share link, as the API and the public reader see it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ShareLinkRow {
    /// Primary key. This is the `target` inside the token's MAC.
    pub id: Uuid,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The campaign this reports on. `None` for a saved-view link, which this
    /// product does not mint yet.
    pub campaign_id: Option<CampaignId>,
    /// `sha256` of the URL token. Compared in constant time by the reader.
    pub token_hash: Vec<u8>,
    /// The first six characters of the token, so an operator can tell two links
    /// apart in the UI without the product having to keep either one.
    pub token_hint: String,
    /// Operator label.
    pub label: String,
    /// When the window closes. Always set by [`create`]; nullable because 0143
    /// allows a permanent saved-view link.
    pub expires_at: Option<DateTime<Utc>>,
    /// When it was withdrawn.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Who withdrew it, when a person did.
    pub revoked_by: Option<UserId>,
    /// Who minted it, when a person did. `None` for an API key: the key's
    /// *minter* is not the actor, and recording them here would attribute the
    /// link to somebody who was not there.
    pub created_by: Option<UserId>,
    /// Minted.
    pub created_at: DateTime<Utc>,
}

macro_rules! share_link_columns {
    () => {
        "id, workspace_id, campaign_id, token_hash, token_hint, label, expires_at, \
         revoked_at, revoked_by, created_by, created_at"
    };
}

/// Record a new campaign share link.
///
/// `token_hash` must be the sha256 of the token the caller is about to hand
/// back; this module never sees the token. `mode` stays at its `live` default —
/// a snapshot link would need `snapshot_as_of` and a frozen artefact, and
/// nothing renders one yet.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per column of an append-only capability record; \
              bundling them would let a call site omit the digest or the expiry"
)]
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    campaign: CampaignId,
    token_hash: &[u8],
    token_hint: &str,
    label: &str,
    expires_at: DateTime<Utc>,
    created_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<ShareLinkRow, DbError> {
    sqlx::query_as::<_, ShareLinkRow>(concat!(
        "insert into report_share_link \
             (id, workspace_id, campaign_id, token_hash, token_hint, label, \
              expires_at, created_by, created_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning ",
        share_link_columns!()
    ))
    .bind(id)
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(token_hash)
    .bind(token_hint)
    .bind(label)
    .bind(expires_at)
    .bind(created_by.map(|user| user.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One campaign's share links, newest first — revoked ones included.
///
/// An operator needs to see that a link was turned off and when; hiding
/// revoked rows would make the listing look like the link had never existed,
/// which is the same answer as "somebody deleted the audit trail".
pub async fn list_for_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    limit: i64,
) -> Result<Vec<ShareLinkRow>, DbError> {
    sqlx::query_as::<_, ShareLinkRow>(concat!(
        "select ",
        share_link_columns!(),
        " from report_share_link \
          where workspace_id = $1 and campaign_id = $2 \
          order by created_at desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One share link by its id, whatever its state.
///
/// Returns revoked and expired rows too: the reader has to be able to tell
/// those apart from "no such link", and the endpoint — not this function —
/// decides what a caller is told about the difference.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<Option<ShareLinkRow>, DbError> {
    sqlx::query_as::<_, ShareLinkRow>(concat!(
        "select ",
        share_link_columns!(),
        " from report_share_link where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Withdraw a link.
///
/// `campaign` is a predicate and not decoration: the route is
/// `DELETE /campaigns/{campaign_id}/shares/{share_id}`, and without it a caller
/// who may write campaign A could revoke a link belonging to campaign B by
/// naming B's share id under A's path. Both are in the same workspace, so
/// tenancy would not catch it.
///
/// `Ok(false)` covers all four ways this can miss — wrong workspace, wrong
/// campaign, no such id, already revoked — and the API renders every one of
/// them as the same `404`. A second revoke therefore reports `false` and leaves
/// the first one's timestamp, which is the honest record of when the link
/// actually stopped working.
pub async fn revoke(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    id: Uuid,
    revoked_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update report_share_link set revoked_at = $4, revoked_by = $5 \
          where workspace_id = $1 and campaign_id = $2 and id = $3 \
            and revoked_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(id)
    .bind(now)
    .bind(revoked_by.map(|user| user.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Append one access to a link's log.
///
/// `ip_prefix` is already coarsened to a `/24` or `/64` by the caller and
/// `user_agent` is truncated; the schema comment in 0143 asks for both. Failure
/// here must never fail the request — the caller logs and carries on, because a
/// report that refuses to render because its audit row would not write is a
/// worse outcome than an audit row that is missing and noticed.
pub async fn record_access(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    share_link: Uuid,
    outcome: Access,
    ip_prefix: Option<IpNet>,
    user_agent: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into report_share_access \
             (id, share_link_id, workspace_id, accessed_at, ip_prefix, user_agent, outcome) \
         values ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(Uuid::now_v7())
    .bind(share_link)
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(ip_prefix)
    .bind(user_agent)
    .bind(outcome.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_outcome_this_module_writes_is_one_the_table_admits() {
        // `report_share_access_outcome` in 0143 is a CHECK, so a value outside
        // it is a runtime 23514 on a public request path rather than a compile
        // error. This is the cheapest place to catch a typo in `as_str`.
        const ADMITTED: &[&str] = &["served", "expired", "revoked", "rate_limited", "not_found"];
        for outcome in [Access::Served, Access::Expired, Access::Revoked] {
            assert!(
                ADMITTED.contains(&outcome.as_str()),
                "{outcome:?} writes `{}`, which the CHECK constraint refuses",
                outcome.as_str()
            );
        }
    }

    #[test]
    fn the_digest_is_thirty_two_bytes_and_compares_safely() {
        // `octet_length(token_hash) = 32` is a CHECK, so a digest of another
        // width is a 23514 on the mint path rather than a compile error.
        let one = token_digest("a-share-token");
        assert_eq!(one.len(), 32);
        assert!(digest_matches(&one, &token_digest("a-share-token")));
        assert!(!digest_matches(&one, &token_digest("another-token")));
        assert!(
            !digest_matches(&one, one.get(..31).unwrap_or_default()),
            "a truncated digest must not compare equal to its own prefix"
        );
        assert!(
            !digest_matches(&[], &[]),
            "two absent digests must not compare equal, or a row whose hash \
             failed to write would authorise every token"
        );
    }

    #[test]
    fn the_column_list_matches_the_row_struct() {
        // `FromRow` resolves by name, so a column dropped from the macro is a
        // runtime "no column found" on every read rather than a build failure.
        let columns: Vec<&str> = share_link_columns!().split(',').map(str::trim).collect();
        for field in [
            "id",
            "workspace_id",
            "campaign_id",
            "token_hash",
            "token_hint",
            "label",
            "expires_at",
            "revoked_at",
            "revoked_by",
            "created_by",
            "created_at",
        ] {
            assert!(
                columns.contains(&field),
                "`{field}` is on ShareLinkRow and not in the select list"
            );
        }
        assert_eq!(
            columns.len(),
            11,
            "a column was added to the select list without a field to receive it"
        );
    }
}
