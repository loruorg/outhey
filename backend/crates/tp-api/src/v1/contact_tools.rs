//! Preview locally. A separate request confirms an export, a paid lookup or a local update.
use crate::{
    AppState,
    error::{ApiError, ErrorCode},
    extract::{
        ValidJson,
        idempotency::{IdempotencyKey, Idempotent},
    },
    middleware::tenancy::{Scoped, ScopedGuarded},
};
use axum::{Json, extract::State, http::StatusCode, response::Response};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tp_app::services::contact_tools::{self as service, Details, problem};
use tp_db::repo::{
    contact_tools,
    crm_sync::Account,
    idempotency, lead,
    provider_batch::{self, ProviderRow},
};
use tp_domain::{
    auth::Permission,
    error::{DomainError, Validate},
    ids::LeadId,
};
use utoipa_axum::{router::OpenApiRouter, routes};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(preview))
        .routes(routes!(transfer))
}

#[derive(Debug, Copy, Clone, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    Clay,
    CompanyEnrich,
}

impl Tool {
    fn slug(self) -> &'static str {
        match self {
            Self::Clay => "clay",
            Self::CompanyEnrich => "companyenrich",
        }
    }
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub provider: Tool,
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
}
impl Validate for Selection {
    fn validate(&self) -> Result<(), DomainError> {
        if self.lead_id.as_uuid().is_nil() {
            return Err(problem("Select an active lead."));
        }
        Ok(())
    }
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase", tag = "kind", deny_unknown_fields)]
pub enum Operation {
    Send,
    Lookup,
    Apply { lookup_key: String },
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub selection: Selection,
    pub confirm_revision: String,
    pub operation: Operation,
}
impl Validate for Confirmation {
    fn validate(&self) -> Result<(), DomainError> {
        self.selection.validate()?;
        if self.confirm_revision.len() != 64
            || !self.confirm_revision.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(problem("Preview the lead again before continuing."));
        }
        match (self.selection.provider, &self.operation) {
            (Tool::Clay, Operation::Send) | (Tool::CompanyEnrich, Operation::Lookup) => Ok(()),
            (Tool::CompanyEnrich, Operation::Apply { lookup_key })
                if IdempotencyKey::parse(lookup_key).is_ok() =>
            {
                Ok(())
            }
            _ => Err(problem("Select a valid operation for this connection.")),
        }
    }
}

fn authorize(scoped: &Scoped, provider: Tool) -> Result<(), ApiError> {
    for permission in [
        Permission::LeadRead,
        Permission::LeadExport,
        Permission::IntegrationRead,
        Permission::IntegrationWrite,
    ] {
        scoped.tenant.require(scoped.principal(), permission)?;
    }
    if matches!(provider, Tool::CompanyEnrich) {
        scoped
            .tenant
            .require(scoped.principal(), Permission::LeadWrite)?;
    }
    Ok(())
}

struct Snapshot {
    provider: ProviderRow,
    lead: lead::LeadRow,
    revision: String,
    fields: Value,
}

async fn snapshot(
    scoped: &Scoped,
    conn: &mut sqlx::PgConnection,
    selection: &Selection,
) -> Result<Snapshot, ApiError> {
    let workspace = scoped.tenant.workspace_id;
    let provider = provider_batch::find_provider(conn, workspace, "crm", selection.provider.slug())
        .await?
        .filter(|provider| provider.enabled && provider.has_secret)
        .ok_or_else(|| problem("Connect the provider in Integrations first."))?;
    let account = Account {
        workspace,
        provider: provider.id,
        instance: provider.base_url.as_deref().unwrap_or_default(),
        kind: "contact",
    };
    if !account.current(conn, provider.config_version).await? {
        return Err(stale());
    }
    let lead = contact_tools::eligible(conn, workspace, selection.lead_id)
        .await?
        .ok_or_else(|| problem("Select an active lead outside all suppression lists."))?;
    let fields = match selection.provider {
        Tool::Clay => {
            let email = lead
                .email
                .as_deref()
                .ok_or_else(|| problem("Select a lead with an email address."))?;
            json!({"outhey_lead_id":lead.id,"email":email,"first_name":lead.first_name,"last_name":lead.last_name,
                "title":lead.title,"company_name":lead.company_name,"company_domain":lead.company_domain})
        }
        Tool::CompanyEnrich => {
            if lead.company_name.is_some() && lead.website.is_some() && lead.industry.is_some() {
                return Err(
                    problem("This lead already has a company name, industry and website.").into(),
                );
            }
            json!({"domain":service::domain(lead.company_domain.as_deref().unwrap_or_default())?})
        }
    };
    let facts = json!([
        workspace,
        lead.id,
        lead.updated_at,
        provider.id,
        provider.config_version,
        fields
    ]);
    let revision = hex::encode(Sha256::digest(facts.to_string().as_bytes()));
    Ok(Snapshot {
        provider,
        lead,
        revision,
        fields,
    })
}

fn stale() -> ApiError {
    ApiError::with_detail(
        ErrorCode::ResourceInUse,
        "The lead or connection changed, or the lookup expired. Preview the lead again.",
    )
}

#[utoipa::path(post,path="/contact_tools/preview",tag="integrations",request_body=Selection,
    responses((status=200,description="Local fields to send and their confirmation revision")))]
async fn preview(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<Selection>,
) -> Result<Json<Value>, ApiError> {
    authorize(&scoped, body.provider)?;
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let data = snapshot(&scoped, &mut tx, &body).await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(Json(json!({"fields":data.fields,"revision":data.revision})))
}

fn failed(error: &DomainError) -> (StatusCode, Value) {
    let detail = error
        .field_errors()
        .first()
        .map_or("The provider did not confirm this request.", |field| {
            field.detail.as_str()
        });
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({"code":"provider_error","detail":detail}),
    )
}

async fn apply(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    data: &Snapshot,
    key: &str,
) -> Result<(), ApiError> {
    let workspace = data.lead.workspace_id;
    let saved = idempotency::find(&mut *conn, workspace, key)
        .await?
        .filter(|row| row.path.ends_with("/contact_tools") && row.status_code == Some(200))
        .and_then(|row| row.response_body)
        .filter(|body| {
            body.get("revision").and_then(Value::as_str) == Some(data.revision.as_str())
                && body.get("object").and_then(Value::as_str) == Some("company_lookup")
        })
        .and_then(|body| body.get("changes").cloned())
        .ok_or_else(stale)?;
    let details: Details = serde_json::from_value(saved).map_err(|_| stale())?;
    if details.company_name.is_none() && details.website.is_none() && details.industry.is_none() {
        return Err(problem("There are no fields to apply.").into());
    }
    lead::apply_update(
        conn,
        workspace,
        data.lead.id,
        &details.into_update(),
        lead::WriteMode::FillEmpty,
        state.ctx.now(),
    )
    .await?
    .ok_or_else(stale)?;
    Ok(())
}

#[utoipa::path(post,path="/contact_tools",tag="integrations",request_body=Confirmation,
    params(("Idempotency-Key" = String, Header, description="Reuse this key when you retry the same request.")),
    responses((status=200,description="Clay receipt, company lookup for review, or application receipt"),
              (status=409,description="Selection changed or lookup expired"),
              (status=422,description="Check the Idempotency-Key header, contact selection, and provider settings.")))]
async fn transfer(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<Confirmation>,
) -> Result<Response, ApiError> {
    authorize(&scoped, body.selection.provider)?;
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, || async {
        let mut tx = scope.begin(state.ctx.pool()).await?;
        let data = snapshot(&scoped, &mut tx, &body.selection).await?;
        if data.revision != body.confirm_revision {
            return Err(stale());
        }
        if let Operation::Apply { lookup_key } = &body.operation {
            apply(&state, &mut tx, &data, lookup_key).await?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            return Ok((StatusCode::OK, json!({"object":"company_updated"})));
        }
        let secret = provider_batch::provider_secret(&mut tx, workspace, data.provider.id)
            .await?
            .ok_or_else(stale)?;
        let key = service::open_key(&state.ctx, workspace, &data.provider, secret)?;
        // Cache an uncertain response as well. A retry must never repeat an external action.
        let outcome = match body.selection.provider {
            Tool::Clay => service::send(&state.ctx, key.expose_secret(), &data.fields)
                .await
                .map(|()| json!({"object":"clay_accepted"})),
            Tool::CompanyEnrich => {
                let domain = data.lead.company_domain.as_deref().ok_or_else(stale)?;
                service::lookup(&state.ctx, key.expose_secret(), domain)
                    .await
                    .map(|mut details| {
                        if data.lead.company_name.is_some() {
                            details.company_name = None;
                        }
                        if data.lead.industry.is_some() {
                            details.industry = None;
                        }
                        if data.lead.website.is_some() {
                            details.website = None;
                        }
                        json!({
                            "object": "company_lookup",
                            "revision": data.revision,
                            "changes": details
                        })
                    })
            }
        };
        drop(tx);
        Ok(match outcome {
            Ok(result) => (StatusCode::OK, result),
            Err(error) => failed(&error),
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_server_can_supply_company_changes() {
        let request = |slug: &str| json!({"selection":{"provider":slug,"lead_id":"0195c5d3-0000-7777-8999-012345678999"},"confirm_revision":"a".repeat(64),"operation":{"kind":"apply","lookup_key":"a-saved-result"}});
        assert!(
            serde_json::from_value::<Confirmation>(request("companyenrich"))
                .is_ok_and(|value| value.validate().is_ok())
        );
        let mut forged = request("companyenrich");
        if let Some(value) = forged.as_object_mut() {
            value.insert("changes".to_owned(), json!({"company_name":"forged"}));
        }
        assert!(serde_json::from_value::<Confirmation>(forged).is_err());
        assert!(
            serde_json::from_value::<Confirmation>(request("clay"))
                .is_ok_and(|value| value.validate().is_err())
        );
    }
}
