//! Fill missing lead fields from a connected CRM and show recent outcomes.

use axum::{Json, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use tp_app::jobs::lead_enrich::JOB_KIND;
use tp_db::queue::enqueue::{Enqueue, enqueue_many};
use tp_db::repo::{lead, provider_batch};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::AppState;
use crate::error::ApiError;
use crate::extract::ValidJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Workspace enrichment requests and recent activity.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(submit, history))
}

/// Addresses must belong to leads in this workspace.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct EnrichRequest {
    /// Up to 500 email addresses.
    pub emails: Vec<String>,
}

impl Validate for EnrichRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if !(1..=500).contains(&self.emails.len()) {
            return Err(DomainError::field(
                "/emails",
                "invalid_count",
                "Enter 1 to 500 email addresses.",
            ));
        }
        if self
            .emails
            .iter()
            .any(|email| lead::normalize_email(email.trim()).is_err())
        {
            return Err(DomainError::field(
                "/emails",
                "invalid_address",
                "Check each email address.",
            ));
        }
        Ok(())
    }
}

/// Counts exclude duplicate addresses.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EnrichSubmission {
    /// New jobs.
    pub queued: usize,
    /// Eligible leads that already have a pending job.
    pub pending: usize,
    /// Missing, deleted or suppressed leads.
    pub skipped: usize,
}

/// Queue an enrichment request. The worker reads the current lead before each lookup.
#[utoipa::path(
    post,
    path="/enrichment",
    tag="enrichment",
    request_body=EnrichRequest,
    responses(
        (status=202,description="Queued for lookup",body=EnrichSubmission),
        (status=422,description="Check the CRM settings or the address list"),
    )
)]
async fn submit(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<EnrichRequest>,
) -> Result<(StatusCode, Json<EnrichSubmission>), ApiError> {
    for permission in [
        Permission::EnrichmentInvoke,
        Permission::LeadRead,
        Permission::LeadWrite,
    ] {
        scoped.tenant.require(scoped.principal(), permission)?;
    }
    let mut emails: Vec<String> = body
        .emails
        .iter()
        .filter_map(|value| {
            lead::normalize_email(value.trim())
                .ok()
                .map(|email| email.normalized)
        })
        .collect();
    emails.sort_unstable();
    emails.dedup();
    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let provider = provider_batch::find_provider(&mut tx, workspace, "enrichment", "hubspot")
        .await?
        .filter(|row| {
            row.enabled && row.has_secret && row.quarantined_until.is_none_or(|until| until <= now)
        });
    if provider.is_none() {
        return Err(DomainError::field(
            "/provider",
            "provider_unconfigured",
            "Connect HubSpot with contact read access.",
        )
        .into());
    }
    let leads = provider_batch::enrichment_targets(&mut tx, workspace, &emails).await?;
    let jobs: Vec<_> = leads
        .iter()
        .map(|id| {
            Enqueue::new(JOB_KIND, now)
                .for_workspace(workspace)
                .locked_on(format!("{JOB_KIND}:{workspace}"))
                .deduped_on(format!("{JOB_KIND}:{id}"))
                .with_payload(serde_json::json!({"lead_id":id}))
        })
        .collect();
    let queued = enqueue_many(&mut *tx, &jobs)
        .await?
        .into_iter()
        .filter(|result| result.inserted)
        .count();
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(EnrichSubmission {
            queued,
            pending: leads.len().saturating_sub(queued),
            skipped: emails.len().saturating_sub(leads.len()),
        }),
    ))
}

/// An enrichment attempt and the fields actually written.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EnrichmentActivity {
    /// Address from the current lead.
    pub email: String,
    /// Provider outcome code.
    pub outcome: String,
    /// The worker reused a previous lookup.
    pub cache_hit: bool,
    /// Added lead columns.
    pub fields: Vec<String>,
    /// Attempt time.
    pub created_at: DateTime<Utc>,
}

/// Show the 30 most recent CRM lookups for existing leads.
#[utoipa::path(
    get,
    path="/enrichment",
    tag="enrichment",
    responses((status=200,description="Recent CRM lookups",body=[EnrichmentActivity]))
)]
async fn history(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<Vec<EnrichmentActivity>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = provider_batch::recent_enrichment(&mut conn, scoped.tenant.workspace_id).await?;
    Ok(Json(
        rows.into_iter()
            .map(|row| EnrichmentActivity {
                email: row.email,
                outcome: row.outcome,
                cache_hit: row.cache_hit,
                fields: row.fields,
                created_at: row.created_at,
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_addresses_before_looking_up_contacts() {
        let valid = "lead@example.test".to_owned();
        let request = |emails| EnrichRequest { emails }.validate();
        assert!(request(vec![]).is_err());
        assert!(request(vec![valid.clone(), "missing-domain".to_owned()]).is_err());
        assert!(request(vec![valid.clone(); 500]).is_ok());
        assert!(request(vec![valid; 501]).is_err());
    }
}
