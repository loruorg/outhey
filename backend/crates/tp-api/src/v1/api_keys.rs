//! `api_keys` endpoints.
//!
//! # The secret is returned once
//!
//! `POST /api_keys` and `POST /api_keys/{id}/roll` are the only responses that
//! ever carry `secret`. There is no endpoint that reveals it again, and every
//! read returns `secret: null` with `secret_prefix` for display. Losing a key
//! means rolling it, which is a deliberate design choice: an endpoint that
//! could re-reveal a secret would make the database a place secrets can be
//! read from, which is exactly what storing only `sha256(key)` avoids.
//!
//! # Rolling keeps the same row
//!
//! A roll mints a new secret **on the same id** and keeps the old one accepted
//! until the grace window closes, so a deploy can overlap. That is why the key
//! id is embedded in the key text: already-deployed credentials keep resolving
//! to the same row through the change.
//!
//! # No escalation
//!
//! A key can never be given a scope its creator does not hold, and the creator's
//! role is snapshotted onto the row. Demoting them narrows the key
//! (design-api.md §2.3, §2.4).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::workspace::{ApiKeyChange, NewApiKeyRequest, WorkspaceService};
use tp_domain::auth::Role;
use tp_domain::auth::token::KeyEnvironment;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{ApiKeyId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::Idempotent;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The most CIDRs an allowlist may carry.
const MAX_ALLOWLIST: usize = 20;
/// The most scopes one key may carry.
const MAX_SCOPES: usize = 60;
/// Default grace window on a roll, in seconds.
const DEFAULT_GRACE: i64 = 3_600;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_scopes))
        .routes(routes!(list_api_keys, create_api_key))
        .routes(routes!(get_api_key, patch_api_key, revoke_api_key))
        .routes(routes!(roll_api_key))
}

/// The `api_key` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ApiKeyView {
    /// Always `"api_key"`.
    pub object: &'static str,
    /// Primary key. Also the value encoded into the key text.
    #[schema(value_type = String, format = Uuid)]
    pub id: ApiKeyId,
    /// The workspace it is bound to.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: Option<WorkspaceId>,
    /// `live` or `test`.
    pub environment: String,
    /// Operator-visible name.
    pub name: String,
    /// What it is for.
    pub description: Option<String>,
    /// The twelve characters the UI shows: `tp_live_01J9X0H7K3Q8…`.
    pub secret_prefix: String,
    /// The full key. Present **only** in the creating response and in a roll.
    pub secret: Option<String>,
    /// Whether `secret` is populated on this response.
    pub secret_shown_once: bool,
    /// The granted scopes, as stored.
    pub scopes: Vec<String>,
    /// The creator's role at creation. The `∩` in `scopes ∩ role`.
    #[schema(value_type = String)]
    pub granted_role: Role,
    /// Set when a role change narrowed the effective scopes.
    pub scopes_downgraded_at: Option<DateTime<Utc>>,
    /// Up to twenty CIDRs. Empty means anywhere.
    pub ip_allowlist: Vec<String>,
    /// Who minted it.
    #[schema(value_type = String, format = Uuid)]
    pub created_by_user_id: Option<UserId>,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// Throttled to one write a minute per key.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Revoked, and when.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Disabled — the creator was removed from the workspace. Restorable.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

impl ApiKeyView {
    fn new(row: &tp_db::repo::api_key::ApiKeyRow, secret: Option<String>) -> Self {
        Self {
            object: "api_key",
            id: row.id,
            workspace_id: row.workspace_id,
            environment: row.environment.clone(),
            name: row.name.clone(),
            description: row.description.clone(),
            secret_prefix: row.secret_prefix.clone(),
            secret_shown_once: secret.is_some(),
            secret,
            scopes: row.scopes.clone(),
            granted_role: row.granted_role,
            scopes_downgraded_at: row.scopes_downgraded_at,
            ip_allowlist: row.ip_allowlist.iter().map(ToString::to_string).collect(),
            created_by_user_id: row.created_by_user_id,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
            disabled_at: row.disabled_at,
            created_at: row.created_at,
        }
    }
}

/// A list of keys.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ApiKeyListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows. Never with a secret.
    pub data: Vec<ApiKeyView>,
}

/// Filters for `GET /api_keys`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ApiKeyQuery {
    /// Include revoked keys. Default `false`.
    pub include_revoked: Option<bool>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The workspace's keys. Never the secret.
#[utoipa::path(
    get,
    path = "/api_keys",
    tag = "api_keys",
    params(ApiKeyQuery),
    responses(
        (status = 200, description = "Keys", body = ApiKeyListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_api_keys(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ApiKeyQuery>,
) -> Result<Json<ApiKeyListResponse>, ApiError> {
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_api_keys(
            &scoped.tenant,
            scoped.principal(),
            query.include_revoked.unwrap_or(false),
            query.limit.unwrap_or(50).clamp(1, 200),
        )
        .await?;
    Ok(Json(ApiKeyListResponse {
        object: "list",
        data: rows.iter().map(|row| ApiKeyView::new(row, None)).collect(),
    }))
}

/// `POST /api_keys`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateApiKeyRequest {
    /// 1–80 characters, unique per workspace among live keys.
    pub name: String,
    /// Up to 500 characters — what this key is for. Shown in the audit log.
    pub description: Option<String>,
    /// `live` (default) or `test`.
    pub environment: Option<String>,
    /// 0–60 scopes. A key with zero is legal and useless.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Up to twenty CIDRs.
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    /// RFC 3339. `null` means no expiry.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Mint a key. The full secret is in this response and nowhere else, ever.
#[utoipa::path(
    post,
    path = "/api_keys",
    tag = "api_keys",
    request_body = CreateApiKeyRequest,
    responses(
        (status = 201, description = "Created, with the secret", body = ApiKeyView),
        (status = 403, description = "A scope you do not hold, or a role that may not mint keys"),
        (status = 409, description = "That name is already in use"),
        (status = 422, description = "An unknown scope or a malformed CIDR"),
    ),
)]
async fn create_api_key(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateApiKeyRequest>,
) -> Result<(StatusCode, Json<ApiKeyView>), ApiError> {
    let mut errors = tp_domain::error::ValidationErrors::default();
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 80 {
        errors.push(tp_domain::error::FieldError::new(
            "/name",
            "invalid_length",
            "a key name is 1–80 characters",
        ));
    }
    if body.scopes.len() > MAX_SCOPES {
        errors.push(tp_domain::error::FieldError::new(
            "/scopes",
            "too_many",
            format!("a key may carry at most {MAX_SCOPES} scopes"),
        ));
    }
    if body.ip_allowlist.len() > MAX_ALLOWLIST {
        errors.push(tp_domain::error::FieldError::new(
            "/ip_allowlist",
            "too_many",
            format!("an allowlist may carry at most {MAX_ALLOWLIST} CIDRs"),
        ));
    }
    let allowlist = parse_allowlist(&body.ip_allowlist, &mut errors);
    errors.into_result().map_err(ApiError::from)?;

    let environment = match body.environment.as_deref() {
        None | Some("live") => KeyEnvironment::Live,
        Some("test") => KeyEnvironment::Test,
        Some(_) => {
            return Err(ApiError::with_detail(
                ErrorCode::InvalidEnumValue,
                "environment must be live or test",
            ));
        }
    };

    let (row, token) = WorkspaceService::new(state.ctx.clone())
        .create_api_key(
            &scoped.tenant,
            scoped.principal(),
            NewApiKeyRequest {
                name,
                description: body.description,
                environment,
                scopes: body.scopes,
                ip_allowlist: allowlist,
                expires_at: body.expires_at,
            },
            &scoped.meta(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ApiKeyView::new(&row, Some(token.expose().to_owned()))),
    ))
}

/// Read one key. Never the secret.
#[utoipa::path(
    get,
    path = "/api_keys/{id}",
    tag = "api_keys",
    params(("id" = String, Path, description = "The key id")),
    responses(
        (status = 200, description = "The key", body = ApiKeyView),
        (status = 404, description = "No such key here"),
    ),
)]
async fn get_api_key(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ApiKeyId>,
) -> Result<Json<ApiKeyView>, ApiError> {
    let row = WorkspaceService::new(state.ctx.clone())
        .get_api_key(&scoped.tenant, scoped.principal(), id)
        .await?;
    Ok(Json(ApiKeyView::new(&row, None)))
}

/// `PATCH /api_keys/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchApiKeyRequest {
    /// New name.
    pub name: Option<String>,
    /// New scope set. Still checked against the caller's role.
    pub scopes: Option<Vec<String>>,
    /// New allowlist.
    pub ip_allowlist: Option<Vec<String>>,
    /// New expiry. Present-and-null clears it; absent leaves it alone.
    #[serde(default, deserialize_with = "double_option")]
    #[allow(
        clippy::option_option,
        reason = "PATCH tri-state: absent / explicit null / value"
    )]
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

/// Update a key's mutable fields.
#[utoipa::path(
    patch,
    path = "/api_keys/{id}",
    tag = "api_keys",
    params(("id" = String, Path, description = "The key id")),
    request_body = PatchApiKeyRequest,
    responses(
        (status = 200, description = "Updated", body = ApiKeyView),
        (status = 403, description = "A scope you do not hold"),
        (status = 404, description = "No such key here"),
    ),
)]
async fn patch_api_key(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ApiKeyId>,
    ReqJson(body): ReqJson<PatchApiKeyRequest>,
) -> Result<Json<ApiKeyView>, ApiError> {
    let mut errors = tp_domain::error::ValidationErrors::default();
    let allowlist = body
        .ip_allowlist
        .as_ref()
        .map(|values| parse_allowlist(values, &mut errors));
    errors.into_result().map_err(ApiError::from)?;

    let row = WorkspaceService::new(state.ctx.clone())
        .update_api_key(
            &scoped.tenant,
            scoped.principal(),
            id,
            ApiKeyChange {
                name: body.name,
                scopes: body.scopes,
                ip_allowlist: allowlist,
                expires_at: body.expires_at,
            },
            &scoped.meta(),
        )
        .await?;
    Ok(Json(ApiKeyView::new(&row, None)))
}

/// `POST /api_keys/{id}/roll`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RollApiKeyRequest {
    /// 0–604800, default 3600. How long the old secret keeps working, so a
    /// deploy can overlap.
    pub grace_seconds: Option<i64>,
}

impl Validate for RollApiKeyRequest {
    /// `grace_seconds` is clamped to 0–604800 by the service rather than
    /// refused, so there is no rule here the shape does not already carry. The
    /// impl exists because [`Idempotent`] deserializes through `ValidJson`.
    fn validate(&self) -> Result<(), DomainError> {
        ValidationErrors::default().into_result()
    }
}

/// Mint a new secret on the same key row.
///
/// `Idem: req` (design-api.md §1.8), and this is the endpoint where a missing
/// key hurts most: the plaintext secret exists in exactly one response, so a
/// client that posts, loses the connection and posts again has rolled twice and
/// holds neither secret. The first roll's secret is now dead and the second's
/// went into a socket nobody was reading. Replaying the stored response is what
/// turns that into a recoverable retry.
///
/// **The consequence, stated rather than buried:** the stored response carries
/// the new secret, so for the 24-hour retention window it lives in
/// `idempotency_key.response_body` — workspace-scoped under forced RLS, and
/// deleted when the record expires. That is a deliberate trade: the alternative
/// is a replay that answers `200` with no secret in it, which is a lie, or no
/// idempotency at all, which is the double roll above.
#[utoipa::path(
    post,
    path = "/api_keys/{id}/roll",
    tag = "api_keys",
    params(("id" = String, Path, description = "The key id")),
    request_body = RollApiKeyRequest,
    responses(
        (status = 200, description = "Rolled, with the new secret", body = ApiKeyView),
        (status = 404, description = "No such live key here"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn roll_api_key(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ApiKeyId>,
    Idempotent { body, plan }: Idempotent<RollApiKeyRequest>,
) -> Result<Response, ApiError> {
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    let principal = scoped.principal().clone();
    let meta = scoped.meta();
    // `run_scoped_sensitive`: this returns the plaintext key, which the product
    // shows exactly once. Storing it verbatim for the retention window would keep
    // it in a second table for a day; a replay gets a marker instead.
    plan.run_scoped_sensitive(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let (row, token) = WorkspaceService::new(ctx)
                .roll_api_key(
                    &tenant,
                    &principal,
                    id,
                    body.grace_seconds.unwrap_or(DEFAULT_GRACE),
                    &meta,
                )
                .await?;
            let payload =
                serde_json::to_value(ApiKeyView::new(&row, Some(token.expose().to_owned())))
                    .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// Revoke a key. Immediate — the next request with it fails.
#[utoipa::path(
    delete,
    path = "/api_keys/{id}",
    tag = "api_keys",
    params(("id" = String, Path, description = "The key id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such live key here"),
    ),
)]
async fn revoke_api_key(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ApiKeyId>,
) -> Result<StatusCode, ApiError> {
    WorkspaceService::new(state.ctx.clone())
        .revoke_api_key(&scoped.tenant, scoped.principal(), id, &scoped.meta())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// One scope in the catalogue.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ScopeView {
    /// `resource:action`.
    pub scope: String,
    /// What holding it grants.
    pub description: String,
    /// What it implies. `write` implies `read` on the same resource.
    pub implies: Vec<String>,
    /// Worth a second look before granting.
    pub is_dangerous: bool,
}

/// The scope catalogue.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ScopeListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<ScopeView>,
}

/// Every scope a key may be given.
///
/// Read from the seeded `api_scope` table rather than from the in-process
/// catalogue, because the table is what the constraint trigger checks against —
/// it is what a key may *actually* be given. A drift between the two is a
/// deployment bug worth being able to see.
#[utoipa::path(
    get,
    path = "/api_keys/scopes",
    tag = "api_keys",
    responses((status = 200, description = "The catalogue", body = ScopeListResponse)),
)]
async fn list_scopes(
    State(state): State<AppState>,
    _scoped: Scoped,
) -> Result<Json<ScopeListResponse>, ApiError> {
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_scopes()
        .await?;
    Ok(Json(ScopeListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| ScopeView {
                scope: row.name,
                description: row.description,
                implies: row.implies,
                is_dangerous: row.is_dangerous,
            })
            .collect(),
    }))
}

/// Parse an allowlist, collecting every bad entry rather than the first.
fn parse_allowlist(
    values: &[String],
    errors: &mut tp_domain::error::ValidationErrors,
) -> Vec<sqlx::types::ipnet::IpNet> {
    let mut parsed = Vec::with_capacity(values.len());
    for (index, value) in values.iter().enumerate() {
        // A bare address is a host route, which is what an operator means when
        // they paste one in. Refusing it would be pedantry.
        let candidate = value
            .parse::<sqlx::types::ipnet::IpNet>()
            .or_else(|_| value.parse::<std::net::IpAddr>().map(host_net));
        match candidate {
            Ok(net) => parsed.push(net),
            Err(_) => errors.push(tp_domain::error::FieldError::new(
                format!("/ip_allowlist/{index}"),
                "invalid_cidr",
                "that is not an IPv4 or IPv6 address or CIDR",
            )),
        }
    }
    parsed
}

/// A bare address as a host route.
fn host_net(ip: std::net::IpAddr) -> sqlx::types::ipnet::IpNet {
    match ip {
        std::net::IpAddr::V4(v4) => {
            sqlx::types::ipnet::IpNet::from(sqlx::types::ipnet::Ipv4Net::from(v4))
        }
        std::net::IpAddr::V6(v6) => {
            sqlx::types::ipnet::IpNet::from(sqlx::types::ipnet::Ipv6Net::from(v6))
        }
    }
}

/// Deserialize an `Option<Option<T>>` where absent and explicit `null` differ.
///
/// serde collapses both to `None` by default, so "clear the expiry" and "leave
/// the expiry alone" would be the same request. They are not: one is a
/// deliberate change to a security-relevant field and the other is an unrelated
/// `PATCH` that must not touch it. `#[serde(default)]` supplies `None` when the
/// key is absent; this runs only when the key is present, so an explicit `null`
/// arrives as `Some(None)`.
#[allow(
    clippy::option_option,
    reason = "the tri-state this function exists to preserve"
)]
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    serde::Deserialize::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_expiry_and_an_explicit_null_are_different_requests() {
        // Absent: leave it alone. Null: clear it. Collapsing the two would make
        // every unrelated PATCH silently remove a key's expiry.
        let absent: PatchApiKeyRequest =
            serde_json::from_str(r#"{"name":"deploy"}"#).expect("parses");
        assert!(absent.expires_at.is_none());

        let cleared: PatchApiKeyRequest =
            serde_json::from_str(r#"{"expires_at":null}"#).expect("parses");
        assert_eq!(cleared.expires_at, Some(None));

        let set: PatchApiKeyRequest =
            serde_json::from_str(r#"{"expires_at":"2027-01-01T00:00:00Z"}"#).expect("parses");
        assert!(matches!(set.expires_at, Some(Some(_))));
    }

    #[test]
    fn an_allowlist_takes_cidrs_and_bare_addresses_and_names_every_bad_entry() {
        let mut errors = tp_domain::error::ValidationErrors::default();
        let parsed = parse_allowlist(
            &[
                "203.0.113.0/24".to_owned(),
                "198.51.100.7".to_owned(),
                "2001:db8::/32".to_owned(),
                "not-an-address".to_owned(),
                "999.1.1.1".to_owned(),
            ],
            &mut errors,
        );
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[1].prefix_len(), 32, "a bare address is a host route");
        // Every offending entry is reported, keyed by its index, so a client
        // fixing five typos does not need five round trips.
        assert_eq!(errors.len(), 2);
        let pointers: Vec<_> = errors
            .as_slice()
            .iter()
            .filter_map(|error| error.pointer.clone())
            .collect();
        assert_eq!(pointers, ["/ip_allowlist/3", "/ip_allowlist/4"]);
    }

    #[test]
    fn a_key_view_never_carries_a_secret_unless_it_was_just_minted() {
        let row = tp_db::repo::api_key::ApiKeyRow {
            id: ApiKeyId::new(),
            workspace_id: Some(WorkspaceId::new()),
            workspace_group_id: None,
            public_id: "01J9X0H7K3Q8M2N5P6R7S8T9V0".to_owned(),
            environment: "live".to_owned(),
            secret_prefix: "01J9X0H7K3Q8".to_owned(),
            name: "deploy".to_owned(),
            description: None,
            secret_sha256: vec![0; 32],
            previous_secret_sha256: None,
            previous_secret_expires_at: None,
            scopes: vec!["campaigns:read".to_owned()],
            granted_role: Role::Admin,
            scopes_downgraded_at: None,
            ip_allowlist: Vec::new(),
            created_by_user_id: Some(UserId::new()),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            disabled_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        let read = ApiKeyView::new(&row, None);
        assert!(read.secret.is_none());
        assert!(!read.secret_shown_once);
        let rendered = serde_json::to_string(&read).expect("serializes");
        // The stored digest must never reach the wire in any form.
        assert!(!rendered.contains("secret_sha256"));

        let minted = ApiKeyView::new(&row, Some("tp_live_x_y".to_owned()));
        assert!(minted.secret_shown_once);
        assert_eq!(minted.secret.as_deref(), Some("tp_live_x_y"));
    }

    #[tokio::test]
    async fn the_api_key_routes_appear_in_the_openapi_document() {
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
        let paths = document["paths"].as_object().expect("paths");
        for path in [
            "/api_keys",
            "/api_keys/{id}",
            "/api_keys/{id}/roll",
            "/api_keys/scopes",
        ] {
            assert!(paths.contains_key(path), "{path} is missing from the spec");
        }
    }
}
