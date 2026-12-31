//! Run a placement test between two mailboxes controlled by the workspace.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::jobs::placement_test::schedule_seed;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::MailboxId;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::Idempotent;
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_tests, create_test))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct SeedRequest {
    #[schema(value_type=String,format=Uuid)]
    sender_id: MailboxId,
    #[schema(value_type=String,format=Uuid)]
    recipient_id: MailboxId,
}

impl Validate for SeedRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if self.sender_id == self.recipient_id {
            return Err(DomainError::field(
                "/recipient_id",
                "same_mailbox",
                "Select a different receiving mailbox.",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
struct SeedResult {
    id: Uuid,
    sender_id: Uuid,
    recipient_id: Uuid,
    created_at: DateTime<Utc>,
    status: String,
    failure: Option<String>,
    placement: Option<String>,
    folder: Option<String>,
    resolved_at: Option<DateTime<Utc>>,
    attempts: i16,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct QueuedTest {
    id: Uuid,
}

#[utoipa::path(get,path="/placement/tests",tag="placement",
    responses((status=200,description="The 100 most recent mailbox tests",body=[SeedResult])))]
async fn list_tests(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<Vec<SeedResult>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::PlacementRead)
        .map_err(map_auth_error)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let results=sqlx::query_as::<_,SeedResult>(
        "select id,sender_id,recipient_id,created_at,status,failure,placement,folder,resolved_at,attempts
           from warmup_delivery where workspace_id=$1 and purpose='seed' order by created_at desc limit 100"
    ).bind(scoped.tenant.workspace_id.as_uuid()).fetch_all(&mut *conn).await.map_err(tp_db::DbError::from)?;
    Ok(Json(results))
}

#[utoipa::path(post,path="/placement/tests",tag="placement",request_body=SeedRequest,
    params(("Idempotency-Key"=String, Header, description="One key per test")),
    responses(
        (status=202,description="The test is queued",body=QueuedTest),
        (status=403,description="This account cannot start a placement test"),
        (status=422,description="Supply a request key and select two active mailboxes")
    ))]
async fn create_test(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<SeedRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::PlacementWrite)
        .map_err(map_auth_error)?;
    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    if state.ctx.config().egress.offline_mode || state.ctx.keyring().is_none() {
        return Err(ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "Check that the server can send mail and has a master key.",
        ));
    }
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let response = plan
        .run(&mut tx, workspace, move |conn| {
            Box::pin(async move {
                let id = schedule_seed(conn, workspace, body.sender_id, body.recipient_id, now)
                    .await?
                    .ok_or_else(|| {
                        ApiError::with_detail(
                            ErrorCode::ValidationFailed,
                            "Select two active mailboxes in this workspace.",
                        )
                    })?;
                Ok((StatusCode::ACCEPTED, serde_json::json!(QueuedTest { id })))
            })
        })
        .await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tests_require_distinct_mailboxes() {
        let sender_id = MailboxId::new();
        assert!(
            SeedRequest {
                sender_id,
                recipient_id: sender_id
            }
            .validate()
            .is_err()
        );
        assert!(
            SeedRequest {
                sender_id,
                recipient_id: MailboxId::new()
            }
            .validate()
            .is_ok()
        );
    }
}
