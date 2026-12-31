//! Search and reveal are separate because only the second can use Apollo credits.

use std::time::Duration;

use axum::{Json, extract::State, response::Response};
use http::{HeaderValue, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tp_app::{AppCtx, services::domain::egress_guard};
use tp_db::crypto::{
    dek,
    envelope::{Aad, Envelope},
};
use tp_db::repo::{lead, provider_batch};
use tp_domain::{
    auth::Permission,
    error::{DomainError, Validate},
};
use tp_mail::egress::Purpose;
use url::Url;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::extract::{Json as Body, idempotency::Idempotent};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::{ApiError, ApiResult, AppState, ErrorCode};

const SEARCH: &str = "https://api.apollo.io/api/v1/mixed_people/api_search";
const MATCH: &str = "https://api.apollo.io/api/v1/people/match";

/// Contact discovery through a workspace search provider.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(status))
        .routes(routes!(search))
        .routes(routes!(reveal))
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::with_detail(ErrorCode::ValidationFailed, message)
}

fn unavailable() -> ApiError {
    ApiError::with_detail(
        ErrorCode::ServiceUnavailable,
        "Apollo did not return a usable result. Check Apollo usage before you retry a reveal.",
    )
}

fn missing_key() -> ApiError {
    invalid("Check the workspace Apollo key and the server encryption settings.")
}

#[derive(Serialize, ToSchema)]
struct DiscoveryStatus {
    connected: bool,
    can_manage: bool,
    can_reveal: bool,
}

fn permit_reveal(scoped: &Scoped) -> ApiResult<()> {
    scoped.principal().require_session()?;
    for permission in [
        Permission::LeadRead,
        Permission::LeadWrite,
        Permission::EnrichmentInvoke,
    ] {
        scoped.tenant.require(scoped.principal(), permission)?;
    }
    Ok(())
}

async fn provider(ctx: &AppCtx, scoped: &Scoped) -> ApiResult<Option<provider_batch::ProviderRow>> {
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    Ok(
        provider_batch::find_provider(&mut conn, scoped.tenant.workspace_id, "search", "apollo")
            .await?
            .filter(|row| {
                row.enabled
                    && row.has_secret
                    && row.quarantined_until.is_none_or(|time| time <= ctx.now())
            }),
    )
}

#[utoipa::path(get, path="/discover", tag="discover", responses((status=200, body=DiscoveryStatus)))]
async fn status(State(ctx): State<AppCtx>, scoped: Scoped) -> ApiResult<Json<DiscoveryStatus>> {
    scoped.principal().require_session()?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    Ok(Json(DiscoveryStatus {
        connected: provider(&ctx, &scoped).await?.is_some(),
        can_manage: scoped
            .tenant
            .require(scoped.principal(), Permission::IntegrationWrite)
            .is_ok(),
        can_reveal: permit_reveal(&scoped).is_ok(),
    }))
}

async fn key(ctx: &AppCtx, scoped: &Scoped) -> ApiResult<HeaderValue> {
    let row = provider(ctx, scoped).await?.ok_or_else(missing_key)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    let (encrypted, nonce, id, _) = provider_batch::provider_secret(&mut conn, workspace, row.id)
        .await?
        .ok_or_else(missing_key)?;
    let secret = Envelope::from_columns(encrypted, &nonce, &id, None).map_err(|_| missing_key())?;
    let bytes = secret
        .open(
            ctx.keyring().ok_or_else(missing_key)?,
            dek::PROVIDER_SECRET,
            &Aad::for_row(workspace.as_uuid(), "provider", "secret", row.id),
        )
        .map_err(|_| missing_key())?;
    let mut header = HeaderValue::from_bytes(&bytes).map_err(|_| missing_key())?;
    header.set_sensitive(true);
    Ok(header)
}

async fn request<T: DeserializeOwned>(ctx: &AppCtx, token: HeaderValue, url: Url) -> ApiResult<T> {
    let http = egress_guard(ctx.config())?
        .http_client(Purpose::Integration, &url)
        .await
        .map_err(|_| unavailable())?;
    let mut response = http
        .post(url)
        .header("x-api-key", token)
        .header("accept", "application/json")
        .header("cache-control", "no-cache")
        .timeout(Duration::from_secs(13))
        .json(&serde_json::json!({}))
        .send()
        .await
        .map_err(|_| unavailable())?;
    match response.status() {
        StatusCode::OK => (),
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
            return Err(invalid(
                "Check the Apollo key and its People Search and People Enrichment permissions.",
            ));
        }
        StatusCode::PAYMENT_REQUIRED => return Err(invalid("Check your Apollo credit balance.")),
        StatusCode::TOO_MANY_REQUESTS => return Err(ApiError::new(ErrorCode::RateLimited)),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            return Err(invalid("Check the filters or run the search again."));
        }
        _ => return Err(unavailable()),
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if data.len().saturating_add(chunk.len()) > 524_288 {
            return Err(unavailable());
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| unavailable())
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct DiscoveryFilters {
    title: String,
    location: String,
    domain: String,
    verified: bool,
    page: u16,
}

impl DiscoveryFilters {
    fn url(&self) -> ApiResult<Url> {
        let title = self.title.trim();
        let location = self.location.trim();
        let domain = self.domain.trim();
        if !(1..=500).contains(&self.page)
            || [title, location, domain]
                .iter()
                .all(|value| value.is_empty())
            || [title, location, domain]
                .iter()
                .any(|value| value.len() > 200 || value.chars().any(char::is_control))
        {
            return Err(invalid(
                "Enter a job title, location or company domain. Use up to 200 bytes per field and pages 1 to 500.",
            ));
        }
        let mut url = Url::parse(SEARCH).map_err(|_| unavailable())?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("page", &self.page.to_string())
                .append_pair("per_page", "20");
            if !title.is_empty() {
                query.append_pair("person_titles[]", title);
            }
            if !location.is_empty() {
                query.append_pair("person_locations[]", location);
            }
            if !domain.is_empty() {
                let host = lead::normalize_host(domain)
                    .filter(|h| h.contains('.') && !domain.contains(['/', '@', ':']))
                    .ok_or_else(|| invalid("Enter a company domain such as example.com."))?;
                query.append_pair(
                    "q_organization_domains_list[]",
                    host.strip_prefix("www.").unwrap_or(&host),
                );
            }
            if self.verified {
                query.append_pair("contact_email_status[]", "verified");
            }
        }
        Ok(url)
    }
}

// A search can never return contact details, even if Apollo adds them to the response.
#[derive(Deserialize, Serialize, ToSchema)]
struct DiscoveryCompany {
    name: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct DiscoveryMatch {
    id: String,
    first_name: Option<String>,
    last_name_obfuscated: Option<String>,
    title: Option<String>,
    organization: Option<DiscoveryCompany>,
    #[serde(default)]
    has_email: bool,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct DiscoveryPage {
    total_entries: u64,
    people: Vec<DiscoveryMatch>,
}

#[utoipa::path(post, path="/discover/search", tag="discover", request_body=DiscoveryFilters,
    responses((status=200, body=DiscoveryPage)))]
async fn search(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Body(filters): Body<DiscoveryFilters>,
) -> ApiResult<Json<DiscoveryPage>> {
    scoped.principal().require_session()?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let url = filters.url()?;
    Ok(Json(request(&ctx, key(&ctx, &scoped).await?, url).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RevealRequest {
    id: String,
    allow_credit_use: bool,
}

impl Validate for RevealRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if !self.allow_credit_use {
            return Err(DomainError::field(
                "/allow_credit_use",
                "required",
                "Confirm that Apollo can use credits.",
            ));
        }
        if !(1..=96).contains(&self.id.len())
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(DomainError::field(
                "/id",
                "invalid",
                "Select a person from the search results.",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct MatchResponse {
    person: Option<RevealedContact>,
}

#[derive(Deserialize, Serialize, ToSchema)]
struct RevealedContact {
    id: String,
    first_name: Option<String>,
    last_name: Option<String>,
    title: Option<String>,
    organization: Option<DiscoveryCompany>,
    email: Option<String>,
    email_status: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct DiscoveryReveal {
    person: Option<RevealedContact>,
}

impl MatchResponse {
    fn contact(self, id: &str) -> ApiResult<DiscoveryReveal> {
        if self.person.as_ref().is_some_and(|p| p.id != id) {
            return Err(unavailable());
        }
        let person = self.person.filter(|p| {
            p.email.as_deref().is_some_and(|email| {
                lead::normalize_email(email).is_ok_and(|address| {
                    address.domain != "email_not_unlocked.com"
                        && !address.normalized.starts_with("email_not_unlocked@")
                })
            })
        });
        Ok(DiscoveryReveal { person })
    }
}

#[utoipa::path(post, path="/discover/reveal", tag="discover", request_body=RevealRequest,
    params(("Idempotency-Key" = String, Header, description="Reuse this key for the same reveal.")),
    responses((status=200, body=DiscoveryReveal),
              (status=422, description="Check the Idempotency-Key header and contact details.")))]
async fn reveal(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<RevealRequest>,
) -> ApiResult<Response> {
    permit_reveal(&scoped)?;
    let token = key(&ctx, &scoped).await?;
    let mut url = Url::parse(MATCH).map_err(|_| unavailable())?;
    url.query_pairs_mut()
        .append_pair("id", &body.id)
        .append_pair("reveal_personal_emails", "false")
        .append_pair("reveal_phone_number", "false");
    plan.run_scoped(
        ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        || async {
            let result: MatchResponse = request(&ctx, token, url).await?;
            let answer =
                serde_json::to_value(result.contact(&body.id)?).map_err(|_| unavailable())?;
            Ok((StatusCode::OK, answer))
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_is_bounded_and_escapes_parameters() -> ApiResult<()> {
        let mut filters = DiscoveryFilters {
            title: "R&D".into(),
            domain: "www.example.com".into(),
            location: String::new(),
            page: 1,
            verified: true,
        };
        let url = filters.url()?;
        assert!(url.as_str().contains("person_titles%5B%5D=R%26D"));
        assert!(
            url.as_str()
                .contains("q_organization_domains_list%5B%5D=example.com")
        );
        assert!(url.as_str().starts_with(SEARCH));
        filters.page = 501;
        assert!(filters.url().is_err());
        filters.page = 1;
        filters.title.clear();
        filters.domain.clear();
        assert!(filters.url().is_err());
        Ok(())
    }

    #[test]
    fn each_reveal_requires_consent_and_one_id() {
        let mut request = RevealRequest {
            id: "contact1".into(),
            allow_credit_use: false,
        };
        assert!(request.validate().is_err());
        request.allow_credit_use = true;
        assert!(request.validate().is_ok());
        request.id.push_str("&reveal_phone_number=true");
        assert!(request.validate().is_err());
    }

    #[test]
    fn search_drops_private_fields_and_reveal_rejects_wrong_ids() -> Result<(), serde_json::Error> {
        let page: DiscoveryPage = serde_json::from_str(
            r#"{"total_entries":1,"people":[{"id":"p","email":"hidden","last_name":"hidden","phone":"hidden"}]}"#,
        )?;
        assert!(!serde_json::to_string(&page)?.contains("hidden"));
        let row: MatchResponse =
            serde_json::from_str(r#"{"person":{"id":"other","email":"person@example.com"}}"#)?;
        assert!(row.contact("p").is_err());
        let row: MatchResponse =
            serde_json::from_str(r#"{"person":{"id":"p","email":"unavailable"}}"#)?;
        assert!(row.contact("p").is_ok_and(|result| result.person.is_none()));
        let row: MatchResponse = serde_json::from_str(
            r#"{"person":{"id":"p","email":"email_not_unlocked@example.com"}}"#,
        )?;
        assert!(row.contact("p").is_ok_and(|result| result.person.is_none()));
        let row: MatchResponse =
            serde_json::from_str(r#"{"person":{"id":"p","email":"person@example.com"}}"#)?;
        assert!(row.contact("p").is_ok_and(|result| result.person.is_some()));
        Ok(())
    }
}
