//! `audit_logs` endpoints.
//!
//! Read-only, admin and above, and workspace-scoped. There is no write
//! endpoint: entries are appended by the transactions that make the changes
//! they record, and an HTTP route that could append one would make the log
//! forgeable by anybody who could reach it.
//!
//! A **refused** read is itself recorded. "Who tried to read the audit log and
//! was told no" is the question an incident actually asks, which is why
//! `tp_db::repo::audit::Outcome::Denied` exists and why the service writes one
//! before returning the `403`.
//!
//! Pagination is keyset on `(occurred_at desc, id desc)`, matching
//! `audit_log_entry_workspace_time_idx`. The date bounds let the planner prune
//! partitions rather than scan fourteen months of them, which is why `since`
//! and `until` are worth passing even when the cursor alone would do.

use axum::Json;
use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use tp_app::services::workspace::WorkspaceService;
use tp_domain::ids::{AuditLogEntryId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::tenancy::Scoped;

/// The largest page this endpoint serves.
const MAX_LIMIT: i64 = 200;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_audit_logs))
}

/// One entry, as the log screen renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AuditEntryView {
    /// Always `"audit_log_entry"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AuditLogEntryId,
    /// The workspace chain, or null for the instance chain.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: Option<WorkspaceId>,
    /// When.
    pub occurred_at: DateTime<Utc>,
    /// Gapless, per chain. A gap is a deletion, which is the point.
    pub seq: i64,
    /// `user`, `api_key`, `system`, `cli` or `oidc`.
    pub actor_kind: String,
    /// Which one.
    pub actor_id: Option<uuid::Uuid>,
    /// Their name at the time, snapshotted so the entry still reads correctly
    /// after the actor is deleted.
    pub actor_label: Option<String>,
    /// The key's public id, when a key acted.
    pub api_key_public_id: Option<String>,
    /// `resource.verb`.
    pub action: String,
    /// What was acted on.
    pub target_kind: Option<String>,
    /// Its id.
    pub target_id: Option<uuid::Uuid>,
    /// Its name at the time.
    pub target_label: Option<String>,
    /// The client address.
    pub ip: Option<String>,
    /// The request this happened in, so a log line and an entry join.
    pub request_id: Option<String>,
    /// Changed fields only, already redacted at write time.
    pub before: Option<serde_json::Value>,
    /// As above.
    pub after: Option<serde_json::Value>,
    /// `ok`, `denied` or `error`.
    pub result: String,
    /// Why, when it was not `ok`.
    pub reason: Option<String>,
    /// Set when a GDPR erasure cleared the payload. The chain hash still covers
    /// what was there, so a redaction is detectable rather than invisible.
    pub redacted_at: Option<DateTime<Utc>>,
}

impl AuditEntryView {
    fn new(row: tp_db::repo::audit::AuditLogRow) -> Self {
        Self {
            object: "audit_log_entry",
            id: row.id,
            workspace_id: row.workspace_id,
            occurred_at: row.occurred_at,
            seq: row.seq,
            actor_kind: row.actor_kind,
            actor_id: row.actor_id,
            actor_label: row.actor_label,
            api_key_public_id: row.api_key_public_id,
            action: row.action,
            target_kind: row.target_kind,
            target_id: row.target_id,
            target_label: row.target_label,
            ip: row.ip.map(|net| net.addr().to_string()),
            request_id: row.request_id,
            before: row.before_state,
            after: row.after_state,
            result: row.result,
            reason: row.reason,
            redacted_at: row.redacted_at,
        }
    }
}

/// A page of entries.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AuditListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Newest first.
    pub data: Vec<AuditEntryView>,
    /// Pass as `before` to fetch the next page. `null` at the end.
    pub next_cursor: Option<String>,
}

/// Filters for `GET /audit_logs`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct AuditQueryParams {
    /// Only entries at or after this instant.
    pub since: Option<DateTime<Utc>>,
    /// Only entries strictly before this instant.
    pub until: Option<DateTime<Utc>>,
    /// One actor.
    pub actor_id: Option<uuid::Uuid>,
    /// One action, e.g. `member.role_changed`.
    pub action: Option<String>,
    /// One target kind, e.g. `api_key`.
    pub target_kind: Option<String>,
    /// One target.
    pub target_id: Option<uuid::Uuid>,
    /// The keyset cursor from a previous page: `<rfc3339>_<uuid>`.
    pub before: Option<String>,
    /// Page size, 1–200. Default 50.
    pub limit: Option<i64>,
}

/// Read the workspace's audit log.
#[utoipa::path(
    get,
    path = "/audit_logs",
    tag = "audit",
    params(AuditQueryParams),
    responses(
        (status = 200, description = "Entries, newest first", body = AuditListResponse),
        (status = 403, description = "Your role does not permit this; the attempt is recorded"),
    ),
)]
async fn list_audit_logs(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<AuditQueryParams>,
) -> Result<Json<AuditListResponse>, ApiError> {
    let limit = params.limit.unwrap_or(50).clamp(1, MAX_LIMIT);
    let before_cursor = params.before.as_deref().map(parse_cursor).transpose()?;

    let rows = WorkspaceService::new(state.ctx.clone())
        .audit_log(
            &scoped.tenant,
            scoped.principal(),
            &tp_db::repo::audit::AuditQuery {
                since: params.since,
                until: params.until,
                actor_id: params.actor_id,
                action: params.action,
                target_kind: params.target_kind,
                target_id: params.target_id,
                before_cursor,
                // One more than asked for, so "is there another page" is
                // answered by the query rather than by a second round trip.
                limit: limit.saturating_add(1),
            },
        )
        .await?;

    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    let page: Vec<_> = rows
        .into_iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .collect();
    let next_cursor = has_more
        .then(|| page.last())
        .flatten()
        .map(|row| format!("{}_{}", row.occurred_at.to_rfc3339(), row.id.as_uuid()));

    Ok(Json(AuditListResponse {
        object: "list",
        data: page.into_iter().map(AuditEntryView::new).collect(),
        next_cursor,
    }))
}

/// Take a cursor apart into the `(occurred_at, id)` pair the keyset needs.
///
/// The cursor is not signed, and does not need to be: it names a position in a
/// list the caller is already authorised to read, and the query filters by
/// workspace regardless of what the cursor says.
fn parse_cursor(value: &str) -> Result<(DateTime<Utc>, uuid::Uuid), ApiError> {
    let (time, id) = value
        .rsplit_once('_')
        .ok_or_else(|| ApiError::new(ErrorCode::CursorInvalid))?;
    let occurred_at = DateTime::parse_from_rfc3339(time)
        .map_err(|_| ApiError::new(ErrorCode::CursorInvalid))?
        .with_timezone(&Utc);
    let id = uuid::Uuid::parse_str(id).map_err(|_| ApiError::new(ErrorCode::CursorInvalid))?;
    Ok((occurred_at, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_round_trips_and_a_broken_one_is_named() {
        let at = DateTime::parse_from_rfc3339("2026-08-05T13:58:02.114Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        let id = uuid::Uuid::now_v7();
        let cursor = format!("{}_{}", at.to_rfc3339(), id);

        let (parsed_at, parsed_id) = parse_cursor(&cursor).expect("round trips");
        assert_eq!(parsed_at, at);
        assert_eq!(parsed_id, id);

        for bad in [
            "",
            "nonsense",
            "2026-08-05T13:58:02Z",
            "not-a-time_0190",
            &format!("{at}_not-a-uuid"),
        ] {
            assert_eq!(
                parse_cursor(bad).expect_err("must be refused").code(),
                ErrorCode::CursorInvalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_cursor_splits_on_the_last_underscore_so_an_rfc3339_time_survives() {
        // An RFC 3339 timestamp contains no underscore, but a future format
        // change might; splitting from the right keeps the uuid unambiguous.
        let at = DateTime::parse_from_rfc3339("2026-08-05T13:58:02+01:00")
            .expect("valid instant")
            .with_timezone(&Utc);
        let id = uuid::Uuid::now_v7();
        let (parsed_at, parsed_id) =
            parse_cursor(&format!("{}_{}", at.to_rfc3339(), id)).expect("round trips");
        assert_eq!(parsed_at, at);
        assert_eq!(parsed_id, id);
    }

    #[tokio::test]
    async fn the_audit_route_appears_in_the_openapi_document() {
        let app = crate::router::router(crate::test_support::ctx(), None);
        let response = tower::ServiceExt::oneshot(
            app,
            http::Request::builder()
                .uri("/api/v1/openapi.json")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        assert!(
            document["paths"]
                .as_object()
                .expect("paths")
                .contains_key("/audit_logs")
        );
    }
}
