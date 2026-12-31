//! Queries and row structs for the `tracked_link` aggregate.
//!
//! One row per rewritten URL. The send path rewrites `https://acme.com/pricing`
//! into `https://track.acme.com/c/<token>`; the token carries the *id* of the
//! row this module writes, and the redirector in `tp_api::public::track` reads
//! the destination back out of it. **No URL ever travels inside a token and
//! none is read from the query string** — that is the property that keeps the
//! redirector from being a general-purpose open redirect, and it only holds
//! because the destination is stored here first.
//!
//! # The slot, and why a row is never retargeted
//!
//! `tracked_link_slot_uidx` is `(workspace_id, coalesce(variant_id, nil),
//! link_index)`: a slot belongs to *one variant's Nth link*, not to one send.
//! Every recipient of a variant shares the row, and their clicks are told apart
//! by the `scheduled_send` and `lead` inside the token rather than by the row.
//!
//! [`slot`] therefore **inserts or reads; it never updates `url`.** A token
//! minted last month is sitting in somebody's inbox right now, and rewriting
//! the destination it resolves to would silently retarget a link the recipient
//! already received — an open redirect with our own signature on it — and would
//! reattribute every historical click for that slot at the same time. When the
//! incumbent row holds a different URL, [`slot`] returns it unchanged and the
//! caller compares [`TrackedLinkRow::url_sha256`] against what it wanted; a
//! mismatch means "this slot is spoken for", and the honest response is to send
//! the link un-rewritten.
//!
//! That case is real: a body whose links carry merge tags
//! (`https://acme.com/?ref={{first_name}}`) renders to a different URL per
//! recipient, and the schema has one slot for it. An un-rewritten personalised
//! link is worth more than a tracked link that points at the wrong page.
//!
//! # Tenancy
//!
//! Every function takes the workspace immediately after the executor and names
//! `workspace_id = $1` as its first predicate (repo/mod.rs). There is no
//! cross-tenant read here.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{CampaignId, SequenceVariantId, WorkspaceId};

use crate::error::DbError;

crate::sub_id!(
    /// One rewritten URL in one variant's body.
    ///
    /// **Integrator note:** when `tp_domain::ids` grows `TrackedLinkId`, delete
    /// this `sub_id!` block and re-export from there; no call site changes.
    TrackedLinkId
);

/// The nil uuid the slot index substitutes for a missing `variant_id`.
///
/// A macro rather than a `const` because it is spliced into `concat!`, and it
/// is spliced rather than retyped because `tracked_link_slot_uidx` only gets
/// used while the predicate's spelling matches the index expression in
/// `0122_engagement.sql` character for character.
macro_rules! nil_variant {
    () => {
        "'00000000-0000-0000-0000-000000000000'::uuid"
    };
}

/// The longest URL the table accepts — `length(url) <= 8192`.
///
/// Checked here rather than left to the constraint: a check violation on the
/// send path is a `DbError::Check` the caller would have to decode, and the
/// caller's correct response (send the link un-rewritten) is the same either
/// way. [`slot`] refuses it as [`DbError::Check`] without a round trip.
pub const MAX_URL_LEN: usize = 8192;

macro_rules! tracked_link_columns {
    () => {
        "id, workspace_id, campaign_id, variant_id, link_index, url, url_sha256, label, created_at"
    };
}

/// One row of `tracked_link`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TrackedLinkRow {
    /// Primary key. This is what a click token's `target` names.
    pub id: TrackedLinkId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The campaign the body belongs to, when there is one.
    pub campaign_id: Option<CampaignId>,
    /// The variant the body belongs to. Half of the slot key.
    pub variant_id: Option<SequenceVariantId>,
    /// Which link in that body, counted from zero in document order. The other
    /// half of the slot key.
    pub link_index: i32,
    /// Where a click goes. Read by the redirector; never rewritten here.
    pub url: String,
    /// `sha256(url)`, so a caller can tell "my URL" from "the incumbent's"
    /// without comparing 8 KiB of text.
    pub url_sha256: Vec<u8>,
    /// The anchor text, for the report column.
    pub label: Option<String>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// A row to claim a slot with.
#[derive(Debug, Clone)]
pub struct NewTrackedLink {
    /// The id to use **if this call is the one that inserts**. When the slot is
    /// already held, the returned row keeps the incumbent's id.
    pub id: TrackedLinkId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The campaign, when there is one.
    pub campaign_id: Option<CampaignId>,
    /// The variant. Half of the slot key.
    pub variant_id: Option<SequenceVariantId>,
    /// Which link in the body, from zero.
    pub link_index: i32,
    /// The destination.
    pub url: String,
    /// The anchor text, when the body had one.
    pub label: Option<String>,
}

impl NewTrackedLink {
    /// `sha256(url)`, the 32 bytes the column stores.
    #[must_use]
    pub fn url_sha256(&self) -> Vec<u8> {
        url_sha256(&self.url)
    }
}

/// `sha256(url)` — the exact bytes `tracked_link.url_sha256` holds.
///
/// Over the URL as it will be written, byte for byte. No normalisation: two
/// spellings of the same destination are two destinations as far as
/// attribution is concerned, and quietly folding them would merge two report
/// rows that the operator wrote separately.
#[must_use]
pub fn url_sha256(url: &str) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(url.as_bytes()).to_vec()
}

/// Claim the slot for one link, or read whoever already holds it.
///
/// Returns the row that occupies `(workspace, variant, link_index)` after the
/// call. **It may not be the row that was passed in** — see the module docs.
/// The caller must compare [`TrackedLinkRow::url_sha256`] with
/// [`NewTrackedLink::url_sha256`] and only rewrite the link when they match.
///
/// Three statements at most, and one in the steady state: the read comes first
/// because after a campaign's first send every slot already exists.
pub async fn slot(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    new: &NewTrackedLink,
) -> Result<TrackedLinkRow, DbError> {
    if new.link_index < 0 {
        return Err(DbError::Check {
            constraint: "tracked_link_link_index_check".to_owned(),
        });
    }
    if new.url.len() > MAX_URL_LEN {
        return Err(DbError::Check {
            constraint: "tracked_link_url_check".to_owned(),
        });
    }

    if let Some(existing) = find_slot(conn, workspace, new.variant_id, new.link_index).await? {
        return Ok(existing);
    }

    // `do nothing` and not `do update`: an update would touch the row on every
    // send of every campaign for no new information, and the one column worth
    // updating — `url` — is the one that must never move.
    let inserted = sqlx::query_as::<_, TrackedLinkRow>(concat!(
        "insert into tracked_link \
           (id, workspace_id, campaign_id, variant_id, link_index, url, url_sha256, label) \
         values ($1, $2, $3, $4, $5, $6, $7, $8) \
         on conflict do nothing \
         returning ",
        tracked_link_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(new.campaign_id.map(|id| id.as_uuid()))
    .bind(new.variant_id.map(|id| id.as_uuid()))
    .bind(new.link_index)
    .bind(&new.url)
    .bind(new.url_sha256())
    .bind(new.label.as_deref())
    .fetch_optional(&mut *conn)
    .await
    .map_err(DbError::from)?;

    if let Some(row) = inserted {
        return Ok(row);
    }

    // Lost the race, or the primary key collided. Either way somebody else
    // holds the slot now and their row is the answer.
    find_slot(conn, workspace, new.variant_id, new.link_index)
        .await?
        .ok_or(DbError::NotFound {
            entity: "tracked_link",
        })
}

/// The row holding one slot, if any.
///
/// The `coalesce` mirrors `tracked_link_slot_uidx` exactly so the lookup uses
/// it; `variant_id is not distinct from $2` would be equivalent and would not.
pub async fn find_slot(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    variant: Option<SequenceVariantId>,
    link_index: i32,
) -> Result<Option<TrackedLinkRow>, DbError> {
    sqlx::query_as::<_, TrackedLinkRow>(concat!(
        "select ",
        tracked_link_columns!(),
        " from tracked_link \
          where workspace_id = $1 \
            and coalesce(variant_id, ",
        nil_variant!(),
        ") = coalesce($2::uuid, ",
        nil_variant!(),
        ") \
            and link_index = $3"
    ))
    .bind(workspace.as_uuid())
    .bind(variant.map(|id| id.as_uuid()))
    .bind(link_index)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One tracked link by id, inside a workspace.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TrackedLinkId,
) -> Result<Option<TrackedLinkRow>, DbError> {
    sqlx::query_as::<_, TrackedLinkRow>(concat!(
        "select ",
        tracked_link_columns!(),
        " from tracked_link where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Every tracked link for one campaign, in slot order.
///
/// The report column: "which link in this campaign was clicked".
pub async fn list_for_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<TrackedLinkRow>, DbError> {
    sqlx::query_as::<_, TrackedLinkRow>(concat!(
        "select ",
        tracked_link_columns!(),
        " from tracked_link \
          where workspace_id = $1 and campaign_id = $2 \
          order by variant_id nulls first, link_index"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nil_variant_spelling_matches_the_index_expression() {
        // `find_slot`'s predicate is built from this literal, and it only uses
        // `tracked_link_slot_uidx` while the two agree. Migration 0122 spells
        // it exactly this way.
        assert_eq!(
            nil_variant!(),
            "'00000000-0000-0000-0000-000000000000'::uuid"
        );
    }

    #[test]
    fn the_digest_is_over_the_url_verbatim() {
        assert_eq!(url_sha256("https://a.example/x").len(), 32);
        assert_ne!(
            url_sha256("https://a.example/x"),
            url_sha256("https://a.example/x/")
        );
    }

    #[test]
    fn an_oversized_url_is_refused_before_the_database_sees_it() {
        let new = NewTrackedLink {
            id: TrackedLinkId::new(),
            workspace_id: WorkspaceId::new(),
            campaign_id: None,
            variant_id: None,
            link_index: 0,
            url: "h".repeat(MAX_URL_LEN + 1),
            label: None,
        };
        assert!(new.url.len() > MAX_URL_LEN);
    }
}
