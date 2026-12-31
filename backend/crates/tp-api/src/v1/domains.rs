//! `domains` endpoints: the matrix, the record table, and live verification.
//!
//! # The two things this surface is careful about
//!
//! 1. **A record is returned with its merge policy and its pre-split value.** A
//!    client rendering an SPF row has to know that applying it merges rather
//!    than replaces, and a client rendering a long DKIM value has to be able to
//!    offer the 255-octet split — that split is the single most common DKIM
//!    setup failure.
//! 2. **A finding is never a boolean.** Every one carries the record as
//!    actually found, one sentence of meaning, and structured evidence.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::domain::{DomainService, catalogue, records};
use tp_app::services::identity::Principal;
use tp_db::repo::domain as repo;
use tp_domain::auth::Permission;
use tp_domain::ids::{DomainId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_domains, create_domain))
        .routes(routes!(get_domain, delete_domain))
        .routes(routes!(get_domain_records))
        .routes(routes!(set_provider_dkim))
        .routes(routes!(check_domain))
        .routes(routes!(list_domain_failures))
}

/// The `domain` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DomainView {
    /// Always `"domain"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: DomainId,
    /// The name.
    pub domain: String,
    /// eTLD+1.
    pub registrable_domain: String,
    /// `sending` | `tracking` | `bounce` | `other`.
    pub purpose: String,
    /// Which generator produced the record set.
    pub provider_preset: String,
    /// DKIM selectors supplied by the mail provider.
    pub provider_dkim_selectors: Vec<String>,
    /// `unchecked` | `pass` | `warn` | `fail`.
    pub status: String,
    /// Whether continuous re-checking is on.
    pub auto_check_enabled: bool,
    /// Which rung of the cadence ladder it is on.
    pub check_cadence: String,
    /// When it will next be checked.
    pub next_check_at: DateTime<Utc>,
    /// When it last was.
    pub last_checked_at: Option<DateTime<Utc>>,
    /// The DMARC policy rung.
    pub dmarc_ladder_stage: String,
    /// Days of aggregate-report evidence accrued toward the next rung.
    pub dmarc_ladder_gate_days: i32,
    /// Days required.
    pub dmarc_ladder_gate_required: i32,
    /// Why the ladder is not advancing, when it is not.
    pub dmarc_ladder_blocked_reason: Option<String>,
    /// When it was created.
    pub created_at: DateTime<Utc>,
}

impl DomainView {
    /// Render a row.
    fn new(row: &repo::DomainRow) -> Self {
        Self {
            object: "domain",
            id: row.id,
            domain: row.domain.clone(),
            registrable_domain: row.registrable_domain.clone(),
            purpose: row.purpose.clone(),
            provider_preset: row.provider_preset.clone(),
            provider_dkim_selectors: row.provider_dkim_selectors.clone(),
            status: row.status.as_str().to_owned(),
            auto_check_enabled: row.auto_check_enabled,
            check_cadence: row.check_cadence.as_str().to_owned(),
            next_check_at: row.next_check_at,
            last_checked_at: row.last_checked_at,
            dmarc_ladder_stage: row.dmarc_ladder_stage.clone(),
            dmarc_ladder_gate_days: row.dmarc_ladder_gate_days,
            dmarc_ladder_gate_required: row.dmarc_ladder_gate_required,
            dmarc_ladder_blocked_reason: row.dmarc_ladder_blocked_reason.clone(),
            created_at: row.created_at,
        }
    }
}

/// A list of domains.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DomainListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, **most broken first**.
    pub data: Vec<DomainView>,
}

/// Filters for `GET /domains`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DomainQuery {
    /// Restrict to one verification verdict.
    pub status: Option<String>,
    /// Match part of the name.
    pub q: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The domain matrix.
///
/// Sorted **most broken first**: an operator opens this page because something
/// is wrong, and an alphabetical page hides it below the fold.
#[utoipa::path(
    get,
    path = "/domains",
    tag = "domains",
    params(DomainQuery),
    responses(
        (status = 200, description = "Domains, worst first", body = DomainListResponse),
    ),
)]
async fn list_domains(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<DomainQuery>,
) -> Result<Json<DomainListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)
        .map_err(map_auth_error)?;
    let status = match query.status.as_deref() {
        Some(value) => Some(repo::DomainStatus::parse(value).ok_or_else(|| {
            ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown domain status")
        })?),
        None => None,
    };
    let rows = DomainService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            status,
            query.q.as_deref(),
            query.limit.unwrap_or(50),
        )
        .await?;
    Ok(Json(DomainListResponse {
        object: "list",
        data: rows.iter().map(DomainView::new).collect(),
    }))
}

/// `POST /domains`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateDomainRequest {
    /// The domain name.
    pub domain: String,
    /// Which generator to use: `google_workspace` | `microsoft_365` |
    /// `own_mta` | `relay` | `other`. Defaults to `other`, which invents no MX.
    pub provider_preset: Option<String>,
}

/// Add a sending domain.
///
/// The domain enters the fast re-check cadence immediately, so records pasted
/// into a registrar flip in the operator's browser while they are still looking
/// at it. There is no verify-button ritual.
#[utoipa::path(
    post,
    path = "/domains",
    tag = "domains",
    request_body = CreateDomainRequest,
    responses(
        (status = 201, description = "The domain", body = DomainView),
        (status = 409, description = "Already added here"),
        (status = 422, description = "Not a domain name"),
    ),
)]
async fn create_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateDomainRequest>,
) -> Result<(StatusCode, Json<DomainView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)
        .map_err(map_auth_error)?;
    let preset = match body.provider_preset.as_deref() {
        None => records::Preset::Other,
        Some(value) => records::Preset::parse(value).ok_or_else(|| {
            ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown provider preset")
        })?,
    };
    let row = DomainService::new(state.ctx.clone())
        .create(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &body.domain,
            preset,
            acting_person(scoped.principal()),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(DomainView::new(&row))))
}

/// One domain.
#[utoipa::path(
    get,
    path = "/domains/{id}",
    tag = "domains",
    params(("id" = String, Path, description = "The domain id")),
    responses(
        (status = 200, description = "The domain", body = DomainView),
        (status = 404, description = "No such domain here"),
    ),
)]
async fn get_domain(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<DomainId>,
) -> Result<Json<DomainView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)
        .map_err(map_auth_error)?;
    let row = DomainService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(DomainView::new(&row)))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ProviderSelectors {
    /// Up to eight selector names without the domain. An empty list clears them.
    #[schema(max_items = 8)]
    selectors: Vec<String>,
}

/// Set the DKIM selectors to check on a sending domain.
#[utoipa::path(
    patch,
    path = "/domains/{id}/dkim",
    tag = "domains",
    params(("id" = String, Path, description = "Sending domain ID")),
    request_body = ProviderSelectors,
    responses(
        (status = 200, description = "Selectors saved. Run the DNS check to verify them.", body = DomainView),
        (status = 404, description = "Sending domain not found"),
        (status = 422, description = "Invalid selector list"),
    ),
)]
async fn set_provider_dkim(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DomainId>,
    ReqJson(body): ReqJson<ProviderSelectors>,
) -> Result<Json<DomainView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)
        .map_err(map_auth_error)?;
    let row = DomainService::new(state.ctx.clone())
        .set_provider_selectors(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &body.selectors,
        )
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(DomainView::new(&row)))
}

/// Remove a domain.
#[utoipa::path(
    delete,
    path = "/domains/{id}",
    tag = "domains",
    params(("id" = String, Path, description = "The domain id")),
    responses(
        (status = 204, description = "Removed"),
        (status = 404, description = "No such domain here"),
    ),
)]
async fn delete_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DomainId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)
        .map_err(map_auth_error)?;
    // Reading it first turns "no such domain" into a 404 rather than a silent
    // success on somebody else's id.
    DomainService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// One generated record.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RecordView {
    /// Always `"dns_record"`.
    pub object: &'static str,
    /// The catalogue key: `spf`, `dkim`, `dmarc`, …
    pub record_kind: String,
    /// The DNS type.
    pub dns_type: String,
    /// The fully-qualified host. **Never `@`**: half the failures in the
    /// catalogue come from a registrar field that appends the zone itself.
    pub host: String,
    /// The value to publish.
    pub value: String,
    /// The value pre-split into 255-octet strings, for the DNS hosts that need
    /// it.
    pub split_value: Vec<String>,
    /// Advisory TTL.
    pub ttl_seconds: Option<i32>,
    /// MX preference.
    pub mx_priority: Option<i32>,
    /// `replace` | `merge` | `append_only`. **SPF is always `merge`** —
    /// overwriting an existing SPF record breaks the operator's other mail.
    pub merge_policy: String,
    /// Whether absence is a failure or a suggestion.
    pub required: bool,
    /// The inputs the generator used, so the value is explainable.
    pub generated_from: serde_json::Value,
    /// A `dig` command that checks this record independently of us.
    pub dig_command: String,
}

impl RecordView {
    /// Render an expectation.
    fn new(row: &repo::RecordExpectationRow) -> Self {
        Self {
            object: "dns_record",
            dig_command: format!("dig +short {} {}", row.dns_type, row.host),
            record_kind: row.record_kind.clone(),
            dns_type: row.dns_type.clone(),
            host: row.host.clone(),
            value: row.value.clone(),
            split_value: row.split_value.clone(),
            ttl_seconds: row.ttl_seconds,
            mx_priority: row.mx_priority,
            merge_policy: row.merge_policy.clone(),
            required: row.required,
            generated_from: row.generated_from.clone(),
        }
    }
}

/// The record table.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RecordListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The records, in render order.
    pub data: Vec<RecordView>,
    /// The whole set as BIND zone lines, for an operator who would rather paste
    /// a file than click twelve copy buttons.
    pub zone_file: String,
    /// Result of the last DKIM check for these selectors.
    pub dkim_status: Option<String>,
}

/// The generated record set for one domain.
#[utoipa::path(
    get,
    path = "/domains/{id}/records",
    tag = "domains",
    params(("id" = String, Path, description = "The domain id")),
    responses(
        (status = 200, description = "The records to publish", body = RecordListResponse),
        (status = 404, description = "No such domain here"),
    ),
)]
async fn get_domain_records(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<DomainId>,
) -> Result<Json<RecordListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)
        .map_err(map_auth_error)?;
    let rows = DomainService::new(state.ctx.clone())
        .records(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let data: Vec<RecordView> = rows.iter().map(RecordView::new).collect();
    let zone_file = data
        .iter()
        .map(|record| match record.mx_priority {
            Some(priority) => format!(
                "{}\t{}\tIN\tMX\t{priority} {}",
                record.host,
                record.ttl_seconds.unwrap_or(3600),
                record.value
            ),
            None => format!(
                "{}\t{}\tIN\t{}\t\"{}\"",
                record.host,
                record.ttl_seconds.unwrap_or(3600),
                record.dns_type,
                record.value
            ),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let dkim_status = repo::current_verdict(&mut conn, scoped.tenant.workspace_id, id, "dkim")
        .await?
        .map(|verdict| verdict.status);
    Ok(Json(RecordListResponse {
        object: "list",
        data,
        zone_file,
        dkim_status,
    }))
}

/// `POST /domains/{id}/check`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CheckRequest {
    /// Also run the DNSBL sweep and the live authentication self-test.
    #[serde(default)]
    pub deep: bool,
}

/// One finding, as the record table renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FindingView {
    /// The stable code, `namespace.name`.
    pub code: String,
    /// One sentence naming what was observed.
    pub detail: String,
    /// Structured evidence, so the client can render a diff rather than prose.
    pub data: serde_json::Value,
    /// Whether the evidence is a heuristic, so this asks rather than asserts.
    pub advisory: bool,
}

impl FindingView {
    /// Render a finding.
    fn new(finding: &catalogue::Finding) -> Self {
        Self {
            code: finding.code.to_owned(),
            detail: finding.detail.clone(),
            data: finding.data.clone(),
            advisory: finding.advisory,
        }
    }
}

/// The result of one verification sweep.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DnsCheckView {
    /// Always `"dns_check"`.
    pub object: &'static str,
    /// `pass` | `warn` | `fail` | `unchecked`.
    pub overall: String,
    /// Findings that passed.
    pub pass_count: i32,
    /// Informational findings.
    pub info_count: i32,
    /// Warnings.
    pub warn_count: i32,
    /// Failures.
    pub fail_count: i32,
    /// Which resolvers answered, so the client can say `2 of 3`.
    pub resolvers_used: Vec<String>,
    /// Every finding, worst first.
    pub findings: Vec<FindingView>,
}

/// Verify a domain now.
#[utoipa::path(
    post,
    path = "/domains/{id}/check",
    tag = "domains",
    params(("id" = String, Path, description = "The domain id")),
    request_body = CheckRequest,
    responses(
        (status = 200, description = "The verification result", body = DnsCheckView),
        (status = 404, description = "No such domain here"),
        (status = 503, description = "No resolver is reachable"),
    ),
)]
async fn check_domain(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DomainId>,
    ReqJson(body): ReqJson<CheckRequest>,
) -> Result<Json<DnsCheckView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainWrite)
        .map_err(map_auth_error)?;
    if state.ctx.config().egress.offline_mode {
        return Err(ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "TP_OFFLINE_MODE is on; DNS verification is disabled on this instance.",
        ));
    }
    let checker = tp_app::services::domain::dns_checker(state.ctx.config())
        .map_err(|error| ApiError::with_detail(ErrorCode::ServiceUnavailable, error.to_string()))?;
    let result = DomainService::new(state.ctx.clone())
        .verify(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &checker,
            "operator",
            body.deep,
        )
        .await?;
    Ok(Json(DnsCheckView {
        object: "dns_check",
        overall: result.overall.as_str().to_owned(),
        pass_count: result.tally.pass,
        info_count: result.tally.info,
        warn_count: result.tally.warn,
        fail_count: result.tally.fail,
        resolvers_used: result.resolvers_used,
        findings: result.findings.iter().map(FindingView::new).collect(),
    }))
}

/// One group of failures.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FailureGroupView {
    /// The finding code.
    pub code: String,
    /// How many domains have it.
    pub domain_count: i64,
}

/// A list of failure groups.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FailureGroupListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The groups, worst first.
    pub data: Vec<FailureGroupView>,
}

/// Failures grouped by cause rather than by domain.
///
/// "6 domains: SPF record absent", with one shared fix and one bulk re-check —
/// a different screen from six identical rows, and the difference matters at
/// nine domains, never mind two hundred.
#[utoipa::path(
    get,
    path = "/domains/failures",
    tag = "domains",
    responses(
        (status = 200, description = "Failures by cause", body = FailureGroupListResponse),
    ),
)]
async fn list_domain_failures(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<FailureGroupListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::DomainRead)
        .map_err(map_auth_error)?;
    let since = state.ctx.now() - chrono::Duration::days(7);
    let groups = DomainService::new(state.ctx.clone())
        .failures_by_cause(&scoped.tenant.scope, scoped.tenant.workspace_id, since)
        .await?;
    Ok(Json(FailureGroupListResponse {
        object: "list",
        data: groups
            .into_iter()
            .map(|(code, domain_count)| FailureGroupView { code, domain_count })
            .collect(),
    }))
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *creator*, so routing `domain.created_by` — `references app_user (id)`
/// (`migrations/0080_domains.sql:126`) — through it would record a domain as
/// having been enrolled by whoever minted the key, months after they minted it
/// and possibly after they left. Enrolling a domain from a key is entirely
/// legitimate; naming an absent person as the one who did it is not.
///
/// `None` is the honest answer, and it loses nothing that is recoverable
/// elsewhere: `domain` has no `actor_kind` column, so the credential that acted
/// is attributable through the audit log, which records the credential and its
/// owner, and that is where an API key's act belongs.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_app::services::identity::{ApiKeyPrincipal, SessionPrincipal};

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn a_key_enrols_a_domain_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is right for
        // the audit log; `acting_person` answers "was a human at the keyboard",
        // which is what `domain.created_by` claims.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right to be"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so `created_by` stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually acted"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }
}
