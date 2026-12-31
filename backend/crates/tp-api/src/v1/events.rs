//! `events` endpoints — **the workspace event stream an operator reads when
//! reconstructing what happened.**
//!
//! # What this is, and what it is not
//!
//! `GET /audit_logs` answers *"who changed this configuration"*. This answers
//! *"what did the system do"* — a reply arrived, a send bounced, an import
//! finished, a domain check failed. They are different logs with different
//! retention and different permissions, and merging them would make each one
//! worse at its job.
//!
//! `event.data` holds the payload **as it was delivered**, stored rather than
//! rebuilt, so reading an event two months later shows what the webhook
//! subscriber saw and not what the row would render as today.
//!
//! # Filtering, and why an unknown `type` is a `400`
//!
//! A typo in `?type=` would otherwise return an empty page — which reads as
//! *"nothing happened"*, the single most misleading answer an audit surface can
//! give. So the names are checked against the published catalogue first and an
//! unrecognised one is refused by name (`400 unknown_event_type`), with
//! `GET /events/types` there to list the real ones.
//!
//! # Pagination and the indexes it rides
//!
//! Keyset on `(occurred_at desc, id desc)`, never `OFFSET`. Four indexes cover
//! the filter combinations, all of them carrying `occurred_at desc` after their
//! equality columns so the cursor comparison uses the same index that satisfied
//! the filter:
//!
//! | Filter | Index |
//! | --- | --- |
//! | none, or time only | `event_ws_time_idx` |
//! | one `type` | `event_type_time_idx` |
//! | `resource_type` + `resource_id` | `event_resource_idx` |
//! | `lead_id` / `campaign_id` | `event_lead_idx` / `event_campaign_idx` |
//!
//! Several `type` values fall back to `event_ws_time_idx` and filter, because
//! no index leads with an array membership test. `from` is worth passing even
//! with a cursor: `event` is range-partitioned on `occurred_at`, and a lower
//! bound is what prunes partitions instead of opening two years of them.

use axum::Json;
use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use tp_db::repo::event::{self, EventFilter, EventRow};
use tp_domain::auth::Permission;
use tp_domain::ids::{CampaignId, EventId, LeadId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::Scoped;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_events))
        .routes(routes!(list_event_types))
}

/// The only sort this endpoint accepts, so a cursor cannot be replayed against
/// a different ordering.
const SORT: &str = "occurred_at";

/// One event, as the stream renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EventView {
    /// Always `"event"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: EventId,
    /// When it happened. Also the partition key.
    pub occurred_at: DateTime<Utc>,
    /// The workspace. `null` only on an instance-level event, which this
    /// endpoint never returns.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub workspace_id: Option<WorkspaceId>,
    /// The catalogue name, e.g. `reply_received`.
    #[serde(rename = "type")]
    pub event_type: String,
    /// What kind of thing it is about.
    pub resource_type: String,
    /// Which one.
    pub resource_id: uuid::Uuid,
    /// Correlation: campaign.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// Correlation: lead.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// `user` | `api_key` | `system` | `automation` | `agent` | `provider`.
    pub actor_kind: String,
    /// The payload exactly as it was delivered.
    #[schema(value_type = Object)]
    pub data: serde_json::Value,
    /// Set when a GDPR erasure rewrote `data`. **The event survives as proof it
    /// happened; the personal data does not** — so a redacted row is a visible
    /// fact rather than a gap in the log.
    pub redacted_at: Option<DateTime<Utc>>,
}

impl EventView {
    fn new(row: &EventRow) -> Self {
        Self {
            object: "event",
            id: row.id,
            occurred_at: row.occurred_at,
            workspace_id: row.workspace_id,
            event_type: row.event_type.clone(),
            resource_type: row.resource_type.clone(),
            resource_id: row.resource_id,
            campaign_id: row.campaign_id,
            lead_id: row.lead_id,
            actor_kind: row.actor_kind.clone(),
            data: row.data.clone(),
            redacted_at: row.redacted_at,
        }
    }
}

/// Filters for `GET /events`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct EventQuery {
    /// Repeatable. `?type=reply_received&type=email_bounced` means OR.
    #[serde(default, rename = "type")]
    pub event_type: Vec<String>,
    /// Only events at or after this instant. Prunes partitions; pass it when
    /// you can.
    pub from: Option<DateTime<Utc>>,
    /// Only events strictly before this instant.
    pub until: Option<DateTime<Utc>>,
    /// One kind of subject, e.g. `import_batch`.
    pub resource_type: Option<String>,
    /// One subject.
    pub resource_id: Option<uuid::Uuid>,
    /// Everything that happened to one lead.
    pub lead_id: Option<uuid::Uuid>,
    /// Everything that happened in one campaign.
    pub campaign_id: Option<uuid::Uuid>,
    /// `user` | `api_key` | `system` | `automation` | `agent` | `provider`.
    pub actor_kind: Option<String>,
}

/// The `actor_kind` values the schema's CHECK constraint allows.
const ACTOR_KINDS: &[&str] = &[
    "user",
    "api_key",
    "system",
    "automation",
    "agent",
    "provider",
];

/// The `resource_type` values the schema's CHECK constraint allows.
const RESOURCE_TYPES: &[&str] = &[
    "lead",
    "campaign",
    "mailbox",
    "domain",
    "thread",
    "message",
    "scheduled_send",
    "deal",
    "task",
    "job",
    "workspace",
    "member",
    "api_key",
    "webhook",
    "agent",
    "import_batch",
    "placement_test",
    "automation",
    "integration",
    "subscription",
    "incident",
];

impl EventQuery {
    /// Turn the query into a database filter, refusing anything the schema
    /// could not match anyway.
    ///
    /// A value outside a CHECK constraint's set cannot appear in any row, so
    /// accepting it would return an empty page that looks like "nothing
    /// happened". Refusing it by name is the difference between a typo the
    /// caller fixes in a second and one they chase for an afternoon.
    fn to_filter(&self) -> Result<EventFilter, ApiError> {
        if let Some(kind) = self.actor_kind.as_deref()
            && !ACTOR_KINDS.contains(&kind)
        {
            return Err(ApiError::with_detail(
                ErrorCode::InvalidEnumValue,
                format!(
                    "`{kind}` is not an actor kind. Accepted: {}",
                    ACTOR_KINDS.join(", ")
                ),
            ));
        }
        if let Some(kind) = self.resource_type.as_deref()
            && !RESOURCE_TYPES.contains(&kind)
        {
            return Err(ApiError::with_detail(
                ErrorCode::InvalidEnumValue,
                format!(
                    "`{kind}` is not a resource type. Accepted: {}",
                    RESOURCE_TYPES.join(", ")
                ),
            ));
        }
        if let (Some(from), Some(until)) = (self.from, self.until)
            && from >= until
        {
            return Err(ApiError::with_detail(
                ErrorCode::ConflictingParameters,
                "`from` must be before `until`; as supplied the window holds no instant",
            ));
        }

        Ok(EventFilter {
            types: self.event_type.clone(),
            from: self.from,
            until: self.until,
            resource_type: self.resource_type.clone(),
            resource_id: self.resource_id,
            lead_id: self.lead_id.map(LeadId::from_uuid),
            campaign_id: self.campaign_id.map(CampaignId::from_uuid),
            actor_kind: self.actor_kind.clone(),
        })
    }

    /// The fingerprint the cursor is bound to, so changing a filter mid-page is
    /// `400 cursor_mismatch` rather than a silently inconsistent result set.
    fn fingerprint(&self) -> String {
        let mut types = self.event_type.clone();
        types.sort_unstable();
        filter_fingerprint(&[
            ("type", &types.join(",")),
            (
                "from",
                &self.from.map(|at| at.to_rfc3339()).unwrap_or_default(),
            ),
            (
                "until",
                &self.until.map(|at| at.to_rfc3339()).unwrap_or_default(),
            ),
            ("resource_type", self.resource_type.as_deref().unwrap_or("")),
            (
                "resource_id",
                &self
                    .resource_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            ),
            (
                "lead_id",
                &self.lead_id.map(|id| id.to_string()).unwrap_or_default(),
            ),
            (
                "campaign_id",
                &self
                    .campaign_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            ),
            ("actor_kind", self.actor_kind.as_deref().unwrap_or("")),
        ])
    }
}

/// The workspace event stream, newest first.
#[utoipa::path(
    get,
    path = "/events",
    tag = "events",
    params(EventQuery),
    responses(
        (status = 200, description = "A page of events"),
        (status = 400, description = "An unknown event type, an unknown enum value, or a window that holds no instant"),
        (status = 403, description = "Your role does not permit reading the event stream"),
    ),
)]
async fn list_events(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<EventQuery>,
) -> Result<Json<ListResponse<EventView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)?;

    let filter = query.to_filter()?;
    let fingerprint = query.fingerprint();
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let cursor = pagination.cursor(sort, &fingerprint)?;
    let after = cursor.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|at| (at.with_timezone(&Utc), EventId::from_uuid(cursor.id)))
    });

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let workspace = scoped.tenant.workspace_id;

    // Checked *before* the read, so a typo costs one small lookup against a
    // seeded catalogue rather than a scan that finds nothing.
    let unknown = event::unknown_types(&mut conn, workspace, &filter.types).await?;
    if let Some(name) = unknown.first() {
        return Err(ApiError::with_detail(
            ErrorCode::UnknownEventType,
            format!(
                "`{name}` is not a published event type. GET /events/types lists every one this \
                 instance emits."
            ),
        ));
    }

    let rows = event::list_filtered(
        &mut conn,
        workspace,
        &filter,
        after,
        pagination.fetch_limit(),
    )
    .await?;

    let views: Vec<EventView> = rows.iter().map(EventView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.occurred_at.to_rfc3339())],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// One published event kind.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EventTypeView {
    /// Always `"event_type"`.
    pub object: &'static str,
    /// The name to pass to `?type=`.
    pub name: String,
    /// The grouping the documentation uses.
    pub category: String,
    /// One sentence an operator can read.
    pub description: String,
    /// True for the `lead_<label>` kinds this workspace's own labels created.
    pub is_custom_label: bool,
    /// Set when a kind is on its way out. Still emitted and still deliverable;
    /// no longer advertised.
    pub deprecated_at: Option<DateTime<Utc>>,
}

/// A page of event kinds.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EventTypeListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Every kind, built-ins and this workspace's custom labels.
    pub data: Vec<EventTypeView>,
}

/// Every event kind this instance emits.
///
/// Not paginated on purpose: the catalogue is a closed, seeded set plus one row
/// per custom lead label, it is read once to populate a filter control, and a
/// cursor over it would be ceremony with no payoff.
#[utoipa::path(
    get,
    path = "/events/types",
    tag = "events",
    responses(
        (status = 200, description = "The published event catalogue", body = EventTypeListResponse),
        (status = 403, description = "Your role does not permit reading the event stream"),
    ),
)]
async fn list_event_types(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<EventTypeListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = event::catalogue(&mut conn, scoped.tenant.workspace_id).await?;
    Ok(Json(EventTypeListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| EventTypeView {
                object: "event_type",
                name: row.name,
                category: row.category,
                description: row.description,
                is_custom_label: row.is_custom_label,
                deprecated_at: row.deprecated_at,
            })
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "a test assertion must fail loudly"
    )]

    use super::*;

    #[test]
    fn an_enum_value_no_row_could_hold_is_refused_rather_than_returning_nothing() {
        let query = EventQuery {
            actor_kind: Some("robot".to_owned()),
            ..EventQuery::default()
        };
        let error = query.to_filter().expect_err("must be refused");
        assert_eq!(error.code(), ErrorCode::InvalidEnumValue);

        let query = EventQuery {
            resource_type: Some("spreadsheet".to_owned()),
            ..EventQuery::default()
        };
        assert_eq!(
            query.to_filter().expect_err("must be refused").code(),
            ErrorCode::InvalidEnumValue
        );
    }

    #[test]
    fn a_window_that_holds_no_instant_is_a_conflict_and_not_an_empty_page() {
        let at = Utc::now();
        let query = EventQuery {
            from: Some(at),
            until: Some(at),
            ..EventQuery::default()
        };
        assert_eq!(
            query.to_filter().expect_err("must be refused").code(),
            ErrorCode::ConflictingParameters
        );
    }

    #[test]
    fn the_accepted_enum_sets_are_exactly_the_ones_the_schema_allows() {
        // 0151_event.sql fixes both sets with CHECK constraints. A value this
        // list holds that the constraint does not would be accepted here and
        // then match nothing, which is the failure mode `to_filter` exists to
        // prevent.
        assert_eq!(ACTOR_KINDS.len(), 6);
        assert_eq!(RESOURCE_TYPES.len(), 21);
        assert!(RESOURCE_TYPES.contains(&"import_batch"));
        assert!(RESOURCE_TYPES.contains(&"job"));
    }

    #[test]
    fn the_cursor_fingerprint_does_not_depend_on_the_order_types_were_written() {
        // `?type=a&type=b` and `?type=b&type=a` are the same query and must
        // share cursors, or paging breaks for a caller that reorders its
        // parameters.
        let one = EventQuery {
            event_type: vec!["a".to_owned(), "b".to_owned()],
            ..EventQuery::default()
        };
        let other = EventQuery {
            event_type: vec!["b".to_owned(), "a".to_owned()],
            ..EventQuery::default()
        };
        assert_eq!(one.fingerprint(), other.fingerprint());

        let narrowed = EventQuery {
            event_type: vec!["a".to_owned()],
            ..EventQuery::default()
        };
        assert_ne!(one.fingerprint(), narrowed.fingerprint());
    }
}
