//! Tags — the free-form grouping label of SPEC.md §3.2.
//!
//! # A tag is not a `lead_label`
//!
//! `0021_platform_tag.sql` says so in a comment and the two tables prove it: a
//! `lead_label` has a polarity, a tier and an AI definition, and reporting
//! branches on it. A tag has a name and a colour. Nothing computes a rate from
//! a tag, which is exactly why it is safe to let anyone create one.
//!
//! # Where a tag can actually be attached
//!
//! `tag.scope` admits `any | mailbox | campaign | lead`, but the *storage* for
//! each attachment was defined by a different slice and they did not converge:
//!
//! - **campaign** — `campaign_tag (campaign_id, tag text)`, primary key
//!   `(campaign_id, tag)`. It stores the tag's **name**, not its id;
//!   `0021`'s own header says "`campaign_tag.tag` keeps its text form for now
//!   … and WP-08 promotes it to a FK". So [`attach_campaign`] writes the name
//!   and [`rename`] rewrites every attachment in the same transaction, because
//!   a rename that left the join rows behind would silently empty a filter.
//! - **mailbox** — `mailbox.tags text[]`, capped at 20 by a check constraint.
//! - **lead** — **nothing.** There is no `lead_tag` table and `lead` has no
//!   `tags` column. Leads carry a `lead_label` and belong to a `lead_list` and
//!   a `segment`; tagging one is not a thing this schema can store, and no
//!   function here pretends otherwise.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, query, query_as, query_scalar};
use tp_domain::ids::{CampaignId, MailboxId, TagId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// What `tag_scope_check` admits.
pub const SCOPES: &[&str] = &["any", "mailbox", "campaign", "lead"];

/// The check constraint's ceiling on `mailbox.tags`.
pub const MAX_MAILBOX_TAGS: usize = 20;

/// A tag.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TagRow {
    /// Primary key.
    pub id: TagId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace case- and whitespace-insensitively.
    pub name: String,
    /// `#rrggbb`, or `null`.
    pub color: Option<String>,
    /// `any` | `mailbox` | `campaign` | `lead`.
    pub scope: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! tag_columns {
    () => {
        "id, workspace_id, name, color, scope, created_at, updated_at"
    };
}

/// Create a tag.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TagId,
    name: &str,
    color: Option<&str>,
    scope: &str,
    created_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<TagRow, DbError> {
    query_as::<_, TagRow>(concat!(
        "insert into tag (id, workspace_id, name, color, scope, created_by_user_id, \
             created_at, updated_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$7) returning ",
        tag_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(color)
    .bind(scope)
    .bind(created_by.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One tag.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TagId,
) -> Result<Option<TagRow>, DbError> {
    query_as::<_, TagRow>(concat!(
        "select ",
        tag_columns!(),
        " from tag where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of tags, keyset-ordered by `(name, id)`.
///
/// `tag_workspace_name_key` is unique on `(workspace_id, lower(btrim(name)))`,
/// so the name alone is already a total order within a workspace; `id` is
/// carried anyway so the cursor shape does not change if that index ever does.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    scope: Option<&str>,
    after: Option<(String, TagId)>,
    limit: i64,
) -> Result<Vec<TagRow>, DbError> {
    let (after_name, after_id) = match after {
        Some((name, id)) => (Some(name), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, TagRow>(concat!(
        "select ",
        tag_columns!(),
        " from tag \
          where workspace_id = $1 \
            and ($2::text is null or scope = $2 or scope = 'any') \
            and ($3::text is null or (name, id) > ($3, $4)) \
          order by name asc, id asc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(scope)
    .bind(after_name)
    .bind(after_id)
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Rename or recolour a tag.
///
/// **Run inside the caller's transaction.** `campaign_tag` stores the tag's
/// *name*, so a rename has to rewrite every attachment; doing that in a second
/// transaction would leave a window in which a campaign is filed under a tag
/// that no longer exists.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TagId,
    name: Option<&str>,
    color: Option<&str>,
    scope: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<TagRow>, DbError> {
    let Some(current) = find(conn, workspace, id).await? else {
        return Ok(None);
    };

    let updated = query_as::<_, TagRow>(concat!(
        "update tag set name = coalesce($3, name), \
                        color = coalesce($4, color), \
                        scope = coalesce($5, scope), \
                        updated_at = $6 \
          where workspace_id = $1 and id = $2 returning ",
        tag_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(color)
    .bind(scope)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    if let Some(ref row) = updated
        && row.name != current.name
    {
        query(
            "update campaign_tag set tag = $3 where workspace_id = $1 and tag = $2 \
               and not exists ( \
                   select 1 from campaign_tag existing \
                    where existing.campaign_id = campaign_tag.campaign_id \
                      and existing.tag = $3 \
               )",
        )
        .bind(workspace.as_uuid())
        .bind(&current.name)
        .bind(&row.name)
        .execute(&mut *conn)
        .await?;
        // Anything the guard above skipped is a campaign that already carried
        // the destination name. The old row is now a duplicate of it.
        query("delete from campaign_tag where workspace_id = $1 and tag = $2")
            .bind(workspace.as_uuid())
            .bind(&current.name)
            .execute(&mut *conn)
            .await?;
    }

    Ok(updated)
}

/// What [`delete`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removal {
    /// Campaign attachments dropped with it.
    pub campaigns_detached: u64,
}

/// Delete a tag and every attachment of it.
///
/// Run inside the caller's transaction. `campaign_tag` has no foreign key to
/// `tag` — it stores a name — so nothing cascades and the join rows have to be
/// removed explicitly. Reporting the count is the point: "deleted" alone does
/// not tell an operator that eleven campaigns just left a saved view.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: TagId,
) -> Result<Option<Removal>, DbError> {
    let Some(row) = find(conn, workspace, id).await? else {
        return Ok(None);
    };
    let campaigns_detached = query("delete from campaign_tag where workspace_id = $1 and tag = $2")
        .bind(workspace.as_uuid())
        .bind(&row.name)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    query("delete from tag where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .execute(&mut *conn)
        .await?;
    Ok(Some(Removal { campaigns_detached }))
}

/// Attach a tag to a campaign.
///
/// `on conflict do nothing` against the `(campaign_id, tag)` primary key, so
/// attaching twice is a no-op rather than a `409` — an idempotent attach is
/// what every caller actually wants, and the return value still distinguishes
/// the two cases.
pub async fn attach_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    tag: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let affected = query(
        "insert into campaign_tag (workspace_id, campaign_id, tag, created_at) \
         values ($1,$2,$3,$4) on conflict (campaign_id, tag) do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(tag)
    .bind(now)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected > 0)
}

/// Detach a tag from a campaign.
pub async fn detach_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    tag: &str,
) -> Result<bool, DbError> {
    let affected =
        query("delete from campaign_tag where workspace_id = $1 and campaign_id = $2 and tag = $3")
            .bind(workspace.as_uuid())
            .bind(campaign.as_uuid())
            .bind(tag)
            .execute(conn)
            .await?
            .rows_affected();
    Ok(affected > 0)
}

/// Every tag name on one campaign.
pub async fn campaign_tags(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<String>, DbError> {
    query_scalar::<_, String>(
        "select tag from campaign_tag where workspace_id = $1 and campaign_id = $2 order by tag",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The campaigns carrying one tag, keyset-ordered by `(campaign_id)`.
///
/// `campaign_tag_lookup_idx` on `(workspace_id, tag)` is the index this reads;
/// the join to `campaign` is what filters out anything the caller may not see
/// and supplies the name.
pub async fn campaigns_with_tag(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    tag: &str,
    after: Option<CampaignId>,
    limit: i64,
) -> Result<Vec<TaggedCampaignRow>, DbError> {
    query_as::<_, TaggedCampaignRow>(
        "select c.id as campaign_id, c.name, c.status, ct.created_at as tagged_at \
           from campaign_tag ct \
           join campaign c on c.id = ct.campaign_id and c.workspace_id = ct.workspace_id \
          where ct.workspace_id = $1 and ct.tag = $2 \
            and ($3::uuid is null or c.id > $3) \
          order by c.id asc limit $4",
    )
    .bind(workspace.as_uuid())
    .bind(tag)
    .bind(after.map(|id| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One campaign carrying a tag.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TaggedCampaignRow {
    /// The campaign.
    pub campaign_id: CampaignId,
    /// Its name.
    pub name: String,
    /// Its status.
    pub status: String,
    /// When the tag was attached.
    pub tagged_at: DateTime<Utc>,
}

/// Attach a tag to a mailbox.
///
/// `mailbox.tags` is a `text[]` with `cardinality(tags) <= 20`. The append is
/// guarded by `not (tags @> array[$3])` so it is idempotent, and the ceiling is
/// checked here so a 21st tag is a refusal this layer can name rather than a
/// check-constraint violation surfacing as a 500.
pub async fn attach_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    tag: &str,
) -> Result<MailboxAttach, DbError> {
    let existing = query_scalar::<_, Vec<String>>(
        "select tags from mailbox where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(tags) = existing else {
        return Ok(MailboxAttach::NotFound);
    };
    if tags.iter().any(|value| value == tag) {
        return Ok(MailboxAttach::AlreadyPresent);
    }
    if tags.len() >= MAX_MAILBOX_TAGS {
        return Ok(MailboxAttach::LimitReached);
    }
    query(
        "update mailbox set tags = array_append(tags, $3) \
          where workspace_id = $1 and id = $2 and not (tags @> array[$3])",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(tag)
    .execute(&mut *conn)
    .await?;
    Ok(MailboxAttach::Attached)
}

/// What [`attach_mailbox`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxAttach {
    /// Added.
    Attached,
    /// It was already there; nothing changed.
    AlreadyPresent,
    /// No such mailbox in this workspace.
    NotFound,
    /// The mailbox already carries [`MAX_MAILBOX_TAGS`].
    LimitReached,
}

/// Detach a tag from a mailbox.
pub async fn detach_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    tag: &str,
) -> Result<bool, DbError> {
    let affected = query(
        "update mailbox set tags = array_remove(tags, $3) \
          where workspace_id = $1 and id = $2 and tags @> array[$3]",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(tag)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected > 0)
}

/// How many campaigns and mailboxes carry each of these tags.
///
/// One statement for the whole page, so a list of fifty tags is one round trip
/// rather than a hundred. A count is a fact about storage, not an estimate.
pub async fn usage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    names: &[String],
) -> Result<Vec<TagUsageRow>, DbError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let owned: Vec<&str> = names.iter().map(String::as_str).collect();
    query_as::<_, TagUsageRow>(
        "select n.name, \
                (select count(*) from campaign_tag ct \
                  where ct.workspace_id = $1 and ct.tag = n.name) as campaign_count, \
                (select count(*) from mailbox m \
                  where m.workspace_id = $1 and m.tags @> array[n.name]) as mailbox_count \
           from unnest($2::text[]) as n(name)",
    )
    .bind(workspace.as_uuid())
    .bind(&owned)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Attachment counts for one tag name.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TagUsageRow {
    /// The tag name.
    pub name: String,
    /// Campaigns carrying it.
    pub campaign_count: i64,
    /// Mailboxes carrying it.
    pub mailbox_count: i64,
}

/// Look a tag up by name, case- and whitespace-insensitively.
///
/// The same normalisation `tag_workspace_name_key` indexes, so this finds
/// exactly the row a duplicate insert would collide with.
pub async fn find_by_name(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    name: &str,
) -> Result<Option<TagRow>, DbError> {
    query_as::<_, TagRow>(concat!(
        "select ",
        tag_columns!(),
        " from tag where workspace_id = $1 and lower(btrim(name)) = lower(btrim($2))"
    ))
    .bind(workspace.as_uuid())
    .bind(name)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Resolve several tag ids to their names in one statement.
pub async fn names_of(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[TagId],
) -> Result<Vec<String>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let uuids: Vec<Uuid> = ids.iter().map(TagId::as_uuid).collect();
    query_scalar::<_, String>(
        "select name from tag where workspace_id = $1 and id = any($2) order by name",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scopes_match_the_check_constraint() {
        // 0021: `check (scope in ('any','mailbox','campaign','lead'))`. A value
        // outside the set is a constraint violation surfacing as a 500, so the
        // edge validates against this list rather than trusting the caller.
        assert_eq!(SCOPES, &["any", "mailbox", "campaign", "lead"]);
    }

    #[test]
    fn the_mailbox_ceiling_matches_the_column() {
        // 0083: `check (cardinality(tags) <= 20)`.
        assert_eq!(MAX_MAILBOX_TAGS, 20);
    }

    #[test]
    fn a_mailbox_attach_reports_each_outcome_distinctly() {
        // A bare `bool` would make "already there" and "refused, you are at the
        // ceiling" the same answer, and they need different words in the UI.
        assert_ne!(MailboxAttach::Attached, MailboxAttach::AlreadyPresent);
        assert_ne!(MailboxAttach::LimitReached, MailboxAttach::NotFound);
    }
}
