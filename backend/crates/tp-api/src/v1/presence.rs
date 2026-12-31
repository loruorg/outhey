//! Team activity is ephemeral and scoped to signed-in workspace members.

use axum::{Json, extract::State};
use tp_app::services::identity::Principal;
use tp_db::repo::presence;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::UserId;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::ValidJson;
use crate::middleware::tenancy::ScopedGuarded;

/// Workspace activity routes.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(refresh))
}

const PAGES: &[&str] = &[
    "overview",
    "inbox",
    "calendar",
    "campaigns",
    "leads",
    "forms",
    "discover",
    "pipeline",
    "automations",
    "social",
    "mailboxes",
    "warmup",
    "placement",
    "domains",
    "measure",
    "team",
    "integrations",
    "settings",
    "imports",
    "verification",
    "ai",
    "operations",
    "incidents",
    "tracking-domains",
];

/// Send a new tab ID whenever a hidden tab becomes active.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Pulse {
    /// Random page instance ID. The browser never sends a session ID in this body.
    pub tab_id: Uuid,
    /// A fixed workspace section. Use null to leave.
    pub page: Option<String>,
}

impl Validate for Pulse {
    fn validate(&self) -> Result<(), DomainError> {
        if self.tab_id.is_nil() {
            return Err(DomainError::field(
                "/tab_id",
                "invalid_value",
                "Use a new tab ID.",
            ));
        }
        if self
            .page
            .as_deref()
            .is_some_and(|page| !PAGES.contains(&page))
        {
            return Err(DomainError::field(
                "/page",
                "invalid_value",
                "Use a workspace section name.",
            ));
        }
        Ok(())
    }
}

/// A teammate's current workspace section.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct Colleague {
    /// Account ID. No browser identifiers are returned.
    #[schema(value_type = String, format = Uuid)]
    pub id: UserId,
    /// Display name.
    pub name: String,
    /// Section code.
    pub page: String,
}

/// Update this session and list active colleagues. Hidden tabs send null and receive an empty list.
#[utoipa::path(
    post,
    path="/presence",
    tag="members",
    request_body=Pulse,
    responses(
        (status=200,description="Active colleagues in this workspace",body=[Colleague]),
        (status=403,description="Requires a signed-in member"),
        (status=422,description="Invalid tab or section"),
    )
)]
async fn refresh(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(pulse): ValidJson<Pulse>,
) -> Result<Json<Vec<Colleague>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MemberRead)?;
    let Principal::Session(session) = scoped.principal() else {
        return Err(ApiError::with_detail(
            ErrorCode::InsufficientRole,
            "Use a browser session to share team activity.",
        ));
    };
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let rows = presence::refresh(
        &mut tx,
        scoped.tenant.workspace_id,
        session.user_id,
        session.session_id,
        pulse.tab_id,
        pulse.page.as_deref(),
        state.ctx.now(),
    )
    .await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(Json(
        rows.into_iter()
            .map(|row| Colleague {
                id: row.id,
                name: row.name,
                page: row.page,
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_paths_query_strings_and_record_identifiers() {
        let pulse = |page: &str| Pulse {
            tab_id: Uuid::now_v7(),
            page: Some(page.to_owned()),
        };
        for key in PAGES {
            assert!(pulse(key).validate().is_ok());
        }
        for value in [
            "",
            "/app/inbox",
            "leads?email=person",
            "leads/123",
            "settings/privacy",
        ] {
            assert!(pulse(value).validate().is_err());
        }
    }

    #[test]
    fn leaving_requires_a_real_tab_and_never_accepts_a_user_override() {
        let mut pulse = Pulse {
            tab_id: Uuid::nil(),
            page: None,
        };
        assert!(pulse.validate().is_err());
        pulse.tab_id = Uuid::now_v7();
        assert!(pulse.validate().is_ok());
        let forged =
            serde_json::json!({"tab_id":pulse.tab_id,"page":"team","user_id":Uuid::now_v7()});
        assert!(serde_json::from_value::<Pulse>(forged).is_err());
    }
}
