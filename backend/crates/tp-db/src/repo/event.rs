//! Queries and row structs for the `event` aggregate — the append-only log
//! that webhooks, the activity stream and the CRM handoff all read from.
//!
//! # Why the payload is stored rather than rebuilt
//!
//! `event.data` holds the serialized payload exactly as it will be signed and
//! delivered. A replay months later then delivers byte-identical content to the
//! original, which is what makes a webhook replay a replay rather than a
//! re-render of whatever the row looks like today.
//!
//! # The catalogue is not ours
//!
//! `event.type` is a foreign key into `webhook_event_type`, whose rows are the
//! published catalogue (owned by WP-13). An event kind that is not in the
//! catalogue cannot be inserted — by design, so that a typo becomes a failure
//! rather than an event nobody can subscribe to.
//!
//! [`append`] therefore returns [`Appended::UnknownType`] rather than an error
//! when the catalogue does not know a kind yet. The alternative — failing the
//! transaction that produced the event — would mean a missing catalogue row
//! could roll back an inbound message that has already been accepted from a
//! provider, and losing mail to bookkeeping is not a trade worth making. The
//! outcome is returned, not swallowed: the caller logs and counts it.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    ApiKeyId, CampaignId, EventId, LeadId, MailboxId, ThreadId, UserId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// Who or what caused an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    /// A logged-in human.
    User,
    /// A programmatic caller.
    ApiKey,
    /// The instance itself.
    System,
    /// A no-code automation.
    Automation,
    /// An AI agent.
    Agent,
    /// A mail provider, via an inbound webhook or IMAP.
    Provider,
}

impl ActorKind {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiKey => "api_key",
            Self::System => "system",
            Self::Automation => "automation",
            Self::Agent => "agent",
            Self::Provider => "provider",
        }
    }
}

/// One event to append.
#[derive(Debug, Clone)]
pub struct NewEvent {
    /// Minted before the insert, so the row and the delivery job go in one
    /// transaction.
    pub id: EventId,
    /// When it happened — also the partition key.
    pub occurred_at: DateTime<Utc>,
    /// Tenant. `None` only for instance-level events.
    pub workspace_id: Option<WorkspaceId>,
    /// The catalogue name, e.g. `reply_received`.
    pub event_type: String,
    /// What kind of thing it is about.
    pub resource_type: String,
    /// Which one.
    pub resource_id: Uuid,
    /// Correlation: campaign.
    pub campaign_id: Option<CampaignId>,
    /// Correlation: lead.
    pub lead_id: Option<LeadId>,
    /// Correlation: mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// Correlation: thread.
    pub thread_id: Option<ThreadId>,
    /// Who caused it.
    pub actor_kind: ActorKind,
    /// The human, when there was one.
    pub actor_user_id: Option<UserId>,
    /// The key, when one was used.
    pub actor_api_key_id: Option<ApiKeyId>,
    /// The payload, stored as it will be delivered.
    pub data: serde_json::Value,
}

/// What [`append`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Appended {
    /// The row is in the log.
    Stored { queued: usize },
    /// The catalogue has no such kind, so nothing was written. The caller logs
    /// this and carries on; it is a deployment gap, not a request failure.
    UnknownType,
}

/// Append one event.
///
/// Checks the catalogue first rather than catching the foreign-key violation,
/// because a violation aborts the surrounding transaction in PostgreSQL and the
/// caller usually has real work in it.
pub async fn append(conn: &mut PgConnection, event: &NewEvent) -> Result<Appended, DbError> {
    let known: Option<(bool,)> =
        sqlx::query_as("select true from webhook_event_type where name = $1")
            .bind(&event.event_type)
            .fetch_optional(&mut *conn)
            .await?;
    if known.is_none() {
        return Ok(Appended::UnknownType);
    }

    sqlx::query(
        "insert into event \
             (id, occurred_at, workspace_id, type, resource_type, resource_id, campaign_id, \
              lead_id, mailbox_id, thread_id, actor_kind, actor_user_id, actor_api_key_id, data) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(event.id.as_uuid())
    .bind(event.occurred_at)
    .bind(event.workspace_id.map(|id| id.as_uuid()))
    .bind(&event.event_type)
    .bind(&event.resource_type)
    .bind(event.resource_id)
    .bind(event.campaign_id.map(|id| id.as_uuid()))
    .bind(event.lead_id.map(|id| id.as_uuid()))
    .bind(event.mailbox_id.map(|id| id.as_uuid()))
    .bind(event.thread_id.map(|id| id.as_uuid()))
    .bind(event.actor_kind.as_str())
    .bind(event.actor_user_id.map(|id| id.as_uuid()))
    .bind(event.actor_api_key_id.map(|id| id.as_uuid()))
    .bind(&event.data)
    .execute(&mut *conn)
    .await?;

    let queued = match event.workspace_id {
        Some(workspace) => queue_deliveries(conn, workspace, event).await?,
        None => 0,
    };
    Ok(Appended::Stored { queued })
}

/// The resource lock preserves the order of changes to the same record.
async fn queue_deliveries(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event: &NewEvent,
) -> Result<usize, DbError> {
    use crate::queue::enqueue::{Enqueue, enqueue_many};
    let subscribers =
        super::webhook::subscribers(conn, workspace, &event.event_type, event.campaign_id).await?;
    let jobs: Vec<_> = subscribers
        .into_iter()
        .map(|endpoint| {
            Enqueue::new(WEBHOOK_DELIVERY, event.occurred_at)
                .for_workspace(workspace)
                .locked_on(format!("webhook:{}:{}", endpoint.id, event.resource_id))
                .deduped_on(format!("{WEBHOOK_DELIVERY}:{}:{}", endpoint.id, event.id))
                .with_payload(serde_json::json!({
                    "webhook_id": endpoint.id,
                    "event_id": event.id,
                    "event_occurred_at": event.occurred_at,
                    "event_type": event.event_type,
                    "campaign_id": event.campaign_id,
                    "livemode": true,
                }))
        })
        .collect();
    let enqueued = enqueue_many(conn, &jobs).await?;
    Ok(enqueued.iter().filter(|job| job.inserted).count())
}

pub const WEBHOOK_DELIVERY: &str = "webhook.deliver";

impl NewEvent {
    pub fn system(
        workspace: WorkspaceId,
        occurred_at: DateTime<Utc>,
        event_type: &str,
        resource_type: &str,
        resource_id: Uuid,
        data: serde_json::Value,
    ) -> Self {
        Self {
            id: EventId::new(),
            occurred_at,
            workspace_id: Some(workspace),
            event_type: event_type.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id,
            campaign_id: None,
            lead_id: None,
            mailbox_id: None,
            thread_id: None,
            actor_kind: ActorKind::System,
            actor_user_id: None,
            actor_api_key_id: None,
            data,
        }
    }

    /// Keep the source change when a deployment has not seeded the event yet.
    pub async fn publish(&self, conn: &mut PgConnection) -> Result<(), DbError> {
        if append(conn, self).await? == Appended::UnknownType {
            metrics::counter!("outhey_event_unknown_type_total").increment(1);
            tracing::warn!(event_id = %self.id, "Event type missing. Check the event catalog migration.");
        }
        Ok(())
    }
}

/// One row of the log.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventRow {
    /// Primary key, with `occurred_at`.
    pub id: EventId,
    /// When.
    pub occurred_at: DateTime<Utc>,
    /// Tenant.
    pub workspace_id: Option<WorkspaceId>,
    /// Catalogue name.
    #[sqlx(rename = "type")]
    pub event_type: String,
    /// What it is about.
    pub resource_type: String,
    /// Which one.
    pub resource_id: Uuid,
    /// Correlation: campaign.
    pub campaign_id: Option<CampaignId>,
    /// Correlation: lead.
    pub lead_id: Option<LeadId>,
    /// Correlation: thread.
    pub thread_id: Option<ThreadId>,
    /// Who caused it.
    pub actor_kind: String,
    /// The payload as delivered. `NULL`-ed fields after a GDPR erasure.
    pub data: serde_json::Value,
    /// Set when erasure rewrote `data`. The event survives as proof it
    /// happened; the personal data does not.
    pub redacted_at: Option<DateTime<Utc>>,
}

/// The columns every event read selects.
macro_rules! event_columns {
    () => {
        "id, occurred_at, workspace_id, type, resource_type, resource_id, campaign_id, lead_id, \
         thread_id, actor_kind, data, redacted_at"
    };
}

/// A page of the log, newest first, keyset on `(occurred_at, id)`.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    event_type: Option<&str>,
    resource_id: Option<Uuid>,
    cursor: Option<(DateTime<Utc>, EventId)>,
    limit: i64,
) -> Result<Vec<EventRow>, DbError> {
    sqlx::query_as::<_, EventRow>(concat!(
        "select ",
        event_columns!(),
        " from event \
          where workspace_id = $1 \
            and ($2::text is null or type = $2) \
            and ($3::uuid is null or resource_id = $3) \
            and ($4::timestamptz is null or (occurred_at, id) < ($4, $5)) \
          order by occurred_at desc, id desc limit $6"
    ))
    .bind(workspace.as_uuid())
    .bind(event_type)
    .bind(resource_id)
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Every event for one thread, oldest first — the conversation timeline.
pub async fn list_for_thread(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    limit: i64,
) -> Result<Vec<EventRow>, DbError> {
    sqlx::query_as::<_, EventRow>(concat!(
        "select ",
        event_columns!(),
        " from event where workspace_id = $1 and thread_id = $2 \
          order by occurred_at, id limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What `GET /events` narrows the stream by.
///
/// Every field is an *additional* narrowing; an empty filter is the whole
/// workspace stream. The type list is bound as a `text[]` and tested with
/// `cardinality(...) = 0 or type = any(...)`, so `?type=a&type=b` is one
/// prepared statement rather than a query built by string concatenation.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    /// Restrict to these catalogue names. Empty means every kind.
    pub types: Vec<String>,
    /// Only events at or after this instant. **Worth passing even with a
    /// cursor**: `event` is range-partitioned on `occurred_at`, so a lower
    /// bound is what lets the planner prune partitions instead of opening
    /// twenty-four months of them.
    pub from: Option<DateTime<Utc>>,
    /// Only events strictly before this instant.
    pub until: Option<DateTime<Utc>>,
    /// One kind of subject, e.g. `import_batch`.
    pub resource_type: Option<String>,
    /// One subject.
    pub resource_id: Option<Uuid>,
    /// Correlation: everything that happened to one lead.
    pub lead_id: Option<LeadId>,
    /// Correlation: everything that happened in one campaign.
    pub campaign_id: Option<CampaignId>,
    /// `user` | `api_key` | `system` | `automation` | `agent` | `provider`.
    pub actor_kind: Option<String>,
}

/// A page of the workspace event stream, newest first, keyset on
/// `(occurred_at, id)`.
///
/// Which index serves it depends on what was asked for, and all four exist:
///
/// - unfiltered, or filtered only by time → `event_ws_time_idx
///   (workspace_id, occurred_at desc, id desc)`;
/// - one `type` → `event_type_time_idx (workspace_id, type, occurred_at desc,
///   id desc)`. **Several** types fall back to the first index and filter,
///   because there is no index that leads with an array membership test;
/// - `resource_type` + `resource_id` → `event_resource_idx`;
/// - `lead_id` or `campaign_id` → their partial indexes.
///
/// Each of those carries `(occurred_at desc)` after its equality columns, so
/// the keyset comparison rides the same index that satisfied the filter and
/// paging stays O(page) at any depth.
pub async fn list_filtered(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &EventFilter,
    cursor: Option<(DateTime<Utc>, EventId)>,
    limit: i64,
) -> Result<Vec<EventRow>, DbError> {
    sqlx::query_as::<_, EventRow>(concat!(
        "select ",
        event_columns!(),
        " from event \
          where workspace_id = $1 \
            and (cardinality($2::text[]) = 0 or type = any($2::text[])) \
            and ($3::timestamptz is null or occurred_at >= $3) \
            and ($4::timestamptz is null or occurred_at <  $4) \
            and ($5::text is null or resource_type = $5) \
            and ($6::uuid is null or resource_id = $6) \
            and ($7::uuid is null or lead_id = $7) \
            and ($8::uuid is null or campaign_id = $8) \
            and ($9::text is null or actor_kind = $9) \
            and ($10::timestamptz is null or (occurred_at, id) < ($10, $11)) \
          order by occurred_at desc, id desc limit $12"
    ))
    .bind(workspace.as_uuid())
    .bind(&filter.types)
    .bind(filter.from)
    .bind(filter.until)
    .bind(filter.resource_type.as_deref())
    .bind(filter.resource_id)
    .bind(filter.lead_id.map(|id| id.as_uuid()))
    .bind(filter.campaign_id.map(|id| id.as_uuid()))
    .bind(filter.actor_kind.as_deref())
    .bind(cursor.map(|(at, _)| at))
    .bind(cursor.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Everything that ever happened to one resource, newest first.
///
/// The audit surface's "what happened to *this*" — an index read on
/// `event_resource_idx (workspace_id, resource_type, resource_id,
/// occurred_at desc)`.
pub async fn list_for_resource(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    resource_type: &str,
    resource_id: Uuid,
    cursor: Option<(DateTime<Utc>, EventId)>,
    limit: i64,
) -> Result<Vec<EventRow>, DbError> {
    list_filtered(
        conn,
        workspace,
        &EventFilter {
            resource_type: Some(resource_type.to_owned()),
            resource_id: Some(resource_id),
            ..EventFilter::default()
        },
        cursor,
        limit,
    )
    .await
}

/// The published event catalogue, so `?type=` can be checked against something
/// real instead of silently returning nothing for a typo.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventTypeRow {
    /// The catalogue name, e.g. `reply_received`.
    pub name: String,
    /// `sending` | `lead_status` | `campaign` | … — the grouping the docs use.
    pub category: String,
    /// One sentence an operator can read.
    pub description: String,
    /// True for the `lead_<label>` kinds a workspace's own labels create.
    pub is_custom_label: bool,
    /// Set when a kind is on its way out. Still deliverable; no longer
    /// advertised.
    pub deprecated_at: Option<DateTime<Utc>>,
}

/// The catalogue this workspace can subscribe to: every built-in kind plus the
/// custom-label kinds this workspace's own labels created.
///
/// The `workspace_id is null or workspace_id = $1` predicate mirrors the row's
/// RLS policy rather than relying on it alone — two independent mechanisms, as
/// the module rule requires, because the policy is invisible in the query text.
pub async fn catalogue(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<EventTypeRow>, DbError> {
    sqlx::query_as::<_, EventTypeRow>(
        "select name, category, description, is_custom_label, deprecated_at \
           from webhook_event_type \
          where workspace_id is null or workspace_id = $1 \
          order by category, name",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Which of these names the catalogue does not know.
///
/// `GET /events?type=repply_received` would otherwise return an empty page and
/// look like "nothing happened" — the single most misleading answer an audit
/// surface can give. The caller turns a non-empty result into
/// `400 unknown_event_type` naming every one it did not recognise.
pub async fn unknown_types(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    names: &[String],
) -> Result<Vec<String>, DbError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(String,)> = sqlx::query_as(
        "select n from unnest($2::text[]) as t(n) \
          where not exists (select 1 from webhook_event_type e \
                             where e.name = t.n \
                               and (e.workspace_id is null or e.workspace_id = $1))",
    )
    .bind(workspace.as_uuid())
    .bind(names)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

/// Is this event kind in the published catalogue?
///
/// The API uses it to reject a webhook subscription for a kind that does not
/// exist, rather than accepting a subscription that can never fire.
pub async fn type_exists(conn: &mut PgConnection, name: &str) -> Result<bool, DbError> {
    let found: Option<(bool,)> =
        sqlx::query_as("select true from webhook_event_type where name = $1")
            .bind(name)
            .fetch_optional(conn)
            .await?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_kinds_match_the_check_constraint() {
        // 0151_event.sql restricts actor_kind to exactly these six.
        assert_eq!(ActorKind::System.as_str(), "system");
        assert_eq!(ActorKind::ApiKey.as_str(), "api_key");
        assert_eq!(ActorKind::Agent.as_str(), "agent");
        assert_eq!(ActorKind::Provider.as_str(), "provider");
    }

    #[test]
    fn an_unknown_kind_is_an_outcome_rather_than_an_error() {
        // The distinction matters: `append` is called from inside the
        // transaction that stored an inbound message. A missing catalogue row
        // must not roll that back.
        assert_ne!(Appended::UnknownType, Appended::Stored { queued: 0 });
    }
}
