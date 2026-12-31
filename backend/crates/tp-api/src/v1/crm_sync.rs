//! Explicit, single-record CRM transfers with a separate preview before every write.

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use tp_app::services::crm_sync::{Change, Remote, external_id, prepare, problem};
use tp_db::repo::{
    crm_sync::Account,
    provider_batch::{self, ProviderRow},
};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::WorkspaceId;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    AppState,
    error::{ApiError, ErrorCode},
    extract::ValidJson,
    middleware::tenancy::{Scoped, ScopedGuarded},
};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, sync))
        .routes(routes!(unlink))
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct Search {
    pub provider: String,
    pub kind: String,
    pub q: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Candidate {
    pub id: Uuid,
    pub label: String,
    pub external_id: Option<String>,
    pub synced_at: Option<DateTime<Utc>>,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub provider: String,
    pub kind: String,
    pub local_id: Uuid,
    pub external_id: String,
    pub direction: String,
    /// Omit to preview. Supply the returned revision to apply the exact changes.
    pub confirm_revision: Option<String>,
}

impl Validate for Selection {
    fn validate(&self) -> Result<(), DomainError> {
        external_id(&self.provider, &self.kind, &self.external_id)?;
        if !matches!(self.direction.as_str(), "push" | "pull") || self.local_id.is_nil() {
            return Err(problem(
                "Select an existing record and choose pull or push.",
            ));
        }
        if self
            .confirm_revision
            .as_deref()
            .is_some_and(|value| value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(problem("Preview the changes before applying them."));
        }
        Ok(())
    }
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Review {
    pub remote_label: String,
    pub revision: String,
    pub changes: Vec<Change>,
    pub note: Option<String>,
    pub applied: bool,
}

fn authorize(scoped: &Scoped, kind: &str, write: bool) -> Result<(), ApiError> {
    let access = match (kind, write) {
        ("contact", false) => Permission::LeadRead,
        ("contact", true) => Permission::LeadWrite,
        ("deal", false) => Permission::CrmRead,
        ("deal", true) => Permission::CrmWrite,
        _ => return Err(problem("Choose a contact or deal.").into()),
    };
    scoped.tenant.require(scoped.principal(), access)?;
    scoped.tenant.require(
        scoped.principal(),
        if write {
            Permission::IntegrationWrite
        } else {
            Permission::IntegrationRead
        },
    )?;
    Ok(())
}

async fn provider(state: &AppState, scoped: &Scoped, slug: &str) -> Result<ProviderRow, ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = provider_batch::find_provider(&mut conn, scoped.tenant.workspace_id, "crm", slug)
        .await?
        .filter(|row| row.enabled && row.has_secret)
        .ok_or_else(|| problem("Connect the CRM account first."))?;
    Ok(row)
}

fn account<'a>(workspace: WorkspaceId, row: &'a ProviderRow, kind: &'a str) -> Account<'a> {
    Account {
        workspace,
        provider: row.id,
        instance: row.base_url.as_deref().unwrap_or_default(),
        kind,
    }
}

#[utoipa::path(get,path="/crm_sync",tag="integrations",params(Search),
    responses((status=200,description="First 50 matching local records",body=[Candidate])))]
async fn list(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(search): Query<Search>,
) -> Result<Json<Vec<Candidate>>, ApiError> {
    authorize(&scoped, &search.kind, false)?;
    let row = provider(&state, &scoped, &search.provider).await?;
    let account = account(scoped.tenant.workspace_id, &row, &search.kind);
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let found = account
        .candidates(&mut conn, search.q.as_deref().unwrap_or_default().trim())
        .await?;
    Ok(Json(
        found
            .into_iter()
            .map(|row| Candidate {
                id: row.id,
                label: row.label,
                external_id: row.external_id,
                synced_at: row.synced_at,
            })
            .collect(),
    ))
}

#[utoipa::path(post,path="/crm_sync/unlink",tag="integrations",request_body=Selection,
    responses((status=204,description="Removed the local ID link. Both records remain.")))]
async fn unlink(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(selection): ValidJson<Selection>,
) -> Result<StatusCode, ApiError> {
    authorize(&scoped, &selection.kind, true)?;
    let row = provider(&state, &scoped, &selection.provider).await?;
    let account = account(scoped.tenant.workspace_id, &row, &selection.kind);
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    account
        .unlink(&mut conn, selection.local_id, &selection.external_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post,path="/crm_sync",tag="integrations",request_body=Selection,
    responses((status=200,description="Preview or confirmed result",body=Review),
              (status=409,description="Record or connection changed. Preview again.")))]
async fn sync(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(selection): ValidJson<Selection>,
) -> Result<Json<Review>, ApiError> {
    let workspace = scoped.tenant.workspace_id;
    authorize(&scoped, &selection.kind, false)?;
    authorize(&scoped, &selection.kind, true)?;
    let row = provider(&state, &scoped, &selection.provider).await?;
    let account = account(workspace, &row, &selection.kind);
    let external = external_id(&row.slug, account.kind, &selection.external_id)?;
    let secret = {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        account.record(&mut conn, selection.local_id).await?;
        provider_batch::provider_secret(&mut conn, workspace, row.id)
            .await?
            .ok_or_else(|| problem("Reconnect this CRM account."))?
    };
    let remote = Remote::new(&state.ctx, workspace, &row, secret, account.kind, external).await?;
    let data = remote.request(None).await?;
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let local = account.record(&mut tx, selection.local_id).await?;
    let push = selection.direction == "push";
    let plan = prepare(&row.slug, account.kind, external, push, &local, &data)?;
    let facts = serde_json::json!([
        workspace,
        row.id,
        row.config_version,
        account.instance,
        account.kind,
        selection.local_id,
        external,
        push,
        local,
        plan.label,
        plan.changes
    ]);
    let revision = format!("{:x}", Sha256::digest(facts.to_string().as_bytes()));
    if let Some(expected) = selection.confirm_revision.as_deref() {
        if expected != revision || !account.current(&mut tx, row.config_version).await? {
            return Err(ApiError::with_detail(
                ErrorCode::ResourceInUse,
                "A record or the connection changed. Preview again.",
            ));
        }
        if !account
            .link(
                &mut tx,
                selection.local_id,
                external,
                &selection.direction,
                state.ctx.now(),
            )
            .await?
        {
            return Err(ApiError::with_detail(
                ErrorCode::ResourceInUse,
                "This record already has a link. Remove the link before changing the ID.",
            ));
        }
        if !plan.patch.is_empty() {
            let patch = serde_json::Value::Object(plan.patch);
            if push {
                remote.request(Some(&patch)).await?;
            } else {
                account
                    .pull(&mut tx, selection.local_id, &patch, state.ctx.now())
                    .await?;
            }
        }
    }
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(Json(Review {
        remote_label: plan.label,
        changes: plan.changes,
        note: plan.note,
        revision,
        applied: selection.confirm_revision.is_some(),
    }))
}
