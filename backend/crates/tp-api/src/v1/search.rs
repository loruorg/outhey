//! Match only resources that the caller can open.

use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use tp_app::AppCtx;
use tp_db::DbError;
use tp_domain::auth::Permission;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::middleware::tenancy::Scoped;
use crate::{ApiError, ApiResult, AppState};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(search))
}

#[derive(Deserialize, utoipa::IntoParams)]
struct Search {
    q: String,
}

#[derive(sqlx::FromRow, Serialize, utoipa::ToSchema)]
struct Hit {
    kind: String,
    id: Uuid,
    label: String,
}

#[utoipa::path(get, path = "/search", tag = "search", params(Search), responses(
    (status = 200, description = "Matching leads, campaigns and conversations", body = Vec<Hit>)
))]
async fn search(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    Query(input): Query<Search>,
) -> ApiResult<Json<Vec<Hit>>> {
    let query = input.q.trim();
    if !(2..=120).contains(&query.chars().count()) {
        return Err(ApiError::field(
            "/q",
            "length",
            "Enter 2 to 120 characters.",
        ));
    }
    let can = |permission| {
        scoped
            .tenant
            .require(scoped.principal(), permission)
            .is_ok()
    };
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    let hits = sqlx::query_as::<_, Hit>(
        "SELECT kind, id, label FROM (
           (SELECT 'Campaign' AS kind, id, name AS label, updated_at AS stamp
            FROM campaign WHERE $3 AND workspace_id = $1 AND deleted_at IS NULL
            AND strpos(lower(name),lower($2)) > 0 ORDER BY updated_at DESC LIMIT 5)
           UNION ALL
           (SELECT 'Lead', id, concat_ws(' ', first_name, last_name, email), updated_at
            FROM lead WHERE $4 AND workspace_id = $1 AND deleted_at IS NULL
            AND strpos(lower(concat_ws(' ',first_name,last_name,email)),lower($2)) > 0
            ORDER BY updated_at DESC LIMIT 5)
           UNION ALL
           (SELECT 'Inbox', id, subject, last_message_at
            FROM thread WHERE $5 AND workspace_id = $1 AND deleted_at IS NULL
            AND strpos(lower(subject),lower($2)) > 0 ORDER BY last_message_at DESC NULLS LAST LIMIT 5)
         ) matches ORDER BY stamp DESC NULLS LAST, id",
    )
    .bind(scoped.tenant.workspace_id.as_uuid())
    .bind(query)
    .bind(can(Permission::CampaignRead))
    .bind(can(Permission::LeadRead))
    .bind(can(Permission::InboxRead))
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?;
    Ok(Json(hits))
}
