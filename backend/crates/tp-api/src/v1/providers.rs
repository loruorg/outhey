//! `providers` — the operator's own third-party keys.
//!
//! # Bring your own everything
//!
//! A `provider` row is a key the **operator** obtained, from a vendor the
//! operator has an account with, billed to the operator. This instance stores
//! it, uses it, and takes no margin: there is no resold credit, no markup and
//! no per-call rent. `GET /verification/pricing` reports what a call costs from
//! the operator's own rate card, and what the spend ledger says has already
//! been paid.
//!
//! # A key is written once and never read back
//!
//! `api_key` goes in on `PUT` and comes back out of nothing. It is sealed with
//! XChaCha20-Poly1305 under a per-row key whose AAD binds it to
//! `workspace_id || 'provider' || 'secret' || id`, so a row copied between
//! workspaces fails to decrypt rather than quietly authenticating as somebody
//! else. **No response in this module contains key material of any kind** — the
//! most a caller learns is `has_key`, the master key version it was sealed
//! under, and when it was last rotated. An operator who has lost a key pastes a
//! new one; they do not read the old one back out of the API.
//!
//! # Rotating a key invalidates the cache
//!
//! `config_version` is part of the `provider_cache` key, and it advances on
//! every key change and on any change to the base URL or the options. A
//! configuration change therefore invalidates cached answers instead of
//! silently serving results the old configuration bought.
//!
//! # What `test` actually does
//!
//! It makes one real call, and says so. There is no free health endpoint at
//! somebody else's vendor, so a test costs one unit and the response reports
//! `called: true`. When there is nothing to dial — no key, or no adapter
//! compiled into this build — it answers `called: false` with **no latency
//! figure at all**, because a latency for a call that never happened is a
//! fabricated metric.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::verification::VerificationService;
use tp_db::repo::provider_batch::{ProviderConfigInput, ProviderRow};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{ListResponse, Order, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::verification::{DEFAULT_PROBE_ADDRESS, map_error};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_providers))
        .routes(routes!(get_provider, put_provider, delete_provider))
        .routes(routes!(test_provider))
}

/// The only sort this listing accepts.
const SORT: &str = "slug";

/// The `provider.kind` values a workspace may configure.
///
/// Fixed by `provider_kind_chk`. Refusing an unknown one here means the caller
/// gets a `422` naming the set rather than a check-constraint violation
/// surfacing as a `500`.
pub const KINDS: &[&str] = &[
    "crm",
    "verification",
    "enrichment",
    "search",
    "llm",
    "telephony",
    "identity",
];

/// The `provider_config` object. **Never any key material.**
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProviderView {
    /// Always `"provider_config"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: uuid::Uuid,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// One of [`KINDS`].
    pub kind: String,
    /// The adapter identifier.
    pub slug: String,
    /// What the operator called it.
    pub display_name: String,
    /// Whether it takes part in the waterfall.
    pub enabled: bool,
    /// Lower wins in a waterfall.
    pub priority: i32,
    /// The endpoint, when the adapter takes one.
    pub base_url: Option<String>,
    /// Adapter options.
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
    /// Part of the cache key. Advances on any change to the key, the base URL
    /// or the options, so a configuration change invalidates cached answers.
    pub config_version: i32,
    /// The operator's own price list, keyed by capability. Never a resold
    /// credit, never a markup.
    #[schema(value_type = Object)]
    pub rate_card: serde_json::Value,
    /// Its currency.
    pub rate_card_currency: Option<String>,
    /// When it was last set. Render this as a staleness marker beside any
    /// estimate derived from it.
    pub rate_card_set_at: Option<DateTime<Utc>>,
    /// The declared request ceiling, as a decimal string.
    pub max_rps: Option<String>,
    /// The declared concurrency ceiling.
    pub max_concurrency: Option<i32>,
    /// The operator's monthly ceiling, as a decimal string.
    pub monthly_spend_cap: Option<String>,
    /// Whether a key is configured. **This is the most that is ever revealed
    /// about it.**
    pub has_key: bool,
    /// Which master key version sealed it — `v1`, `v2`. Not the key.
    pub key_version: Option<String>,
    /// When the key was last replaced.
    pub key_rotated_at: Option<DateTime<Utc>>,
    /// `unknown` | `ok` | `degraded` | `failing` | `quarantined`. `unknown`
    /// until something has actually been measured.
    pub health_state: String,
    /// When health was last established.
    pub health_checked_at: Option<DateTime<Utc>>,
    /// What the last health check saw.
    #[schema(value_type = Option<Object>)]
    pub health_detail: Option<serde_json::Value>,
    /// Consecutive refused keys. Several across distinct calls, plus a failed
    /// probe, is what quarantines a provider — one refusal during a rotation
    /// must not take it out of the waterfall for a whole workspace.
    pub consecutive_auth_failures: i32,
    /// Time-boxed quarantine.
    pub quarantined_until: Option<DateTime<Utc>>,
    /// Why.
    pub quarantine_reason: Option<String>,
    /// How many calls this instance has made. Measured, not claimed.
    pub calls_total: i64,
    /// How many succeeded. Measured, not claimed.
    pub calls_succeeded: i64,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl ProviderView {
    fn new(row: &ProviderRow) -> Self {
        Self {
            object: "provider_config",
            id: row.id,
            workspace_id: row.workspace_id,
            kind: row.kind.clone(),
            slug: row.slug.clone(),
            display_name: row.display_name.clone(),
            enabled: row.enabled,
            priority: row.priority,
            base_url: row.base_url.clone(),
            options: row.options.clone(),
            config_version: row.config_version,
            rate_card: row.rate_card.clone(),
            rate_card_currency: row.rate_card_currency.clone(),
            rate_card_set_at: row.rate_card_set_at,
            max_rps: row.max_rps.map(|value| value.to_string()),
            max_concurrency: row.max_concurrency,
            monthly_spend_cap: row.monthly_spend_cap.map(|value| value.to_string()),
            has_key: row.has_secret,
            key_version: row.secret_key_id.clone(),
            key_rotated_at: row.secret_last_rotated_at,
            health_state: row.health_state.clone(),
            health_checked_at: row.health_checked_at,
            health_detail: row.health_detail.clone(),
            consecutive_auth_failures: row.consecutive_auth_failures,
            quarantined_until: row.quarantined_until,
            quarantine_reason: row.quarantine_reason.clone(),
            calls_total: row.calls_total,
            calls_succeeded: row.calls_succeeded,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// Query parameters for `GET /providers`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListProvidersQuery {
    /// Narrow to one kind.
    pub kind: Option<String>,
}

/// The providers configured in this workspace.
#[utoipa::path(
    get,
    path = "/providers",
    tag = "providers",
    params(ListProvidersQuery),
    responses(
        (status = 200, description = "A page of provider configurations, secrets masked"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_providers(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListProvidersQuery>,
) -> Result<Json<ListResponse<ProviderView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationRead)?;
    if let Some(kind) = query.kind.as_deref() {
        check_kind(kind)?;
    }
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[("kind", query.kind.as_deref().unwrap_or(""))]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .map(|slug| (slug.to_owned(), cursor.id))
    });

    let rows = VerificationService::new(state.ctx.clone())
        .list_providers(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.kind.as_deref(),
            after,
            pagination.order == Order::Asc,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<ProviderView> = rows.iter().map(ProviderView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.slug)], view.id),
    )?))
}

/// One provider.
#[utoipa::path(
    get,
    path = "/providers/{kind}/{provider}",
    tag = "providers",
    params(
        ("kind" = String, Path, description = "The provider kind"),
        ("provider" = String, Path, description = "The adapter slug"),
    ),
    responses(
        (status = 200, description = "The configuration, secrets masked", body = ProviderView),
        (status = 404, description = "No such provider here"),
    ),
)]
async fn get_provider(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((kind, slug)): Path<(String, String)>,
) -> Result<Json<ProviderView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationRead)?;
    check_kind(&kind)?;
    let row = VerificationService::new(state.ctx.clone())
        .find_provider(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &kind,
            &slug,
        )
        .await
        .map_err(map_error)?;
    Ok(Json(ProviderView::new(&row)))
}

/// `PUT /providers/{kind}/{provider}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PutProviderRequest {
    /// The operator's own API key. Sealed on arrival and never returned.
    /// Omitting it on an update leaves the stored key alone, so a rename does
    /// not require re-pasting a credential.
    pub api_key: Option<String>,
    /// What to call it. Defaults to the slug.
    pub display_name: Option<String>,
    /// The endpoint, for adapters that take one — an OpenAI-compatible base
    /// URL, a self-hosted verifier.
    pub base_url: Option<String>,
    /// Whether it takes part in the waterfall. Defaults to `true`.
    pub enabled: Option<bool>,
    /// Lower wins. Defaults to 100.
    pub priority: Option<i32>,
    /// Adapter options.
    #[schema(value_type = Option<Object>)]
    pub options: Option<serde_json::Value>,
    /// The operator's own price list, keyed by capability, with decimal-string
    /// values: `{"verify.email": "0.004"}`. This is what makes cost visibility
    /// possible at all — this product does not know what a vendor charges.
    #[schema(value_type = Option<Object>)]
    pub rate_card: Option<serde_json::Value>,
    /// The rate card's currency, three lowercase letters.
    pub rate_card_currency: Option<String>,
    /// The declared request ceiling, as a decimal string.
    pub max_rps: Option<String>,
    /// The declared concurrency ceiling.
    pub max_concurrency: Option<i32>,
    /// The operator's monthly ceiling, as a decimal string.
    pub monthly_spend_cap: Option<String>,
}

impl Validate for PutProviderRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if let Some(key) = self.api_key.as_deref()
            && (key.trim().is_empty() || key.chars().count() > 8_192)
        {
            errors.field(
                "/api_key",
                "invalid_length",
                "a key is 1–8192 characters. Omit the field entirely to leave the stored key \
                 alone.",
            );
        }
        if let Some(name) = self.display_name.as_deref()
            && (name.trim().is_empty() || name.chars().count() > 120)
        {
            errors.field("/display_name", "invalid_length", "1–120 characters");
        }
        if let Some(url) = self.base_url.as_deref() {
            match url::Url::parse(url) {
                Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
                _ => errors.field(
                    "/base_url",
                    "invalid_format",
                    "an absolute http or https URL",
                ),
            }
        }
        if let Some(priority) = self.priority
            && !(0..=10_000).contains(&priority)
        {
            errors.field("/priority", "out_of_range", "0–10000; lower wins");
        }
        if self
            .options
            .as_ref()
            .is_some_and(|value| !value.is_object())
        {
            errors.field("/options", "invalid_type", "an object");
        }
        check_rate_card(&mut errors, self.rate_card.as_ref());
        if let Some(currency) = self.rate_card_currency.as_deref()
            && !is_currency(currency)
        {
            errors.field(
                "/rate_card_currency",
                "invalid_format",
                "three lowercase letters, e.g. `usd`",
            );
        }
        if self.rate_card.is_some() && self.rate_card_currency.is_none() {
            errors.field(
                "/rate_card_currency",
                "required",
                "a price list without a currency is not a price list",
            );
        }
        check_decimal(&mut errors, "/max_rps", self.max_rps.as_deref());
        check_decimal(
            &mut errors,
            "/monthly_spend_cap",
            self.monthly_spend_cap.as_deref(),
        );
        if let Some(concurrency) = self.max_concurrency
            && !(1..=10_000).contains(&concurrency)
        {
            errors.field("/max_concurrency", "out_of_range", "1–10000");
        }
        errors.into_result()
    }
}

/// Configure a provider.
///
/// Creates it when the `(kind, slug)` pair is new and updates it otherwise. The
/// row id is stable across updates, which is what keeps a previously stored key
/// decryptable — the AAD binds the ciphertext to that id.
#[utoipa::path(
    put,
    path = "/providers/{kind}/{provider}",
    tag = "providers",
    params(
        ("kind" = String, Path, description = "The provider kind"),
        ("provider" = String, Path, description = "The adapter slug"),
    ),
    request_body = PutProviderRequest,
    responses(
        (status = 200, description = "The configuration, secrets masked", body = ProviderView),
        (status = 422, description = "A malformed key, URL, rate card or slug"),
        (status = 501, description = "This instance has no encryption keyring, so no key can be stored"),
    ),
)]
async fn put_provider(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((kind, slug)): Path<(String, String)>,
    ValidJson(body): ValidJson<PutProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationWrite)?;
    check_kind(&kind)?;
    check_slug(&slug)?;

    let base_url =
        if kind == "crm" && matches!(slug.as_str(), "clay" | "companyenrich") {
            Some(
                tp_app::services::contact_tools::configure(
                    &slug,
                    body.api_key.as_deref().unwrap_or_default(),
                )?
                .to_owned(),
            )
        } else if kind == "crm" {
            if body.api_key.as_deref().is_none_or(|token| {
                token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic())
            }) {
                return Err(
                    tp_app::services::crm_sync::problem("Enter a new CRM access token.").into(),
                );
            }
            Some(
                tp_app::services::crm_sync::origin(
                    &slug,
                    body.base_url.as_deref().unwrap_or_default(),
                )?
                .origin()
                .ascii_serialization(),
            )
        } else {
            body.base_url.clone()
        };

    let config = ProviderConfigInput {
        workspace_id: scoped.tenant.workspace_id,
        kind: kind.clone(),
        slug: slug.clone(),
        display_name: body
            .display_name
            .clone()
            .unwrap_or_else(|| slug.clone())
            .trim()
            .to_owned(),
        enabled: body.enabled.unwrap_or(true),
        priority: body.priority.unwrap_or(100),
        base_url,
        options: body
            .options
            .clone()
            .unwrap_or_else(|| serde_json::json!({})),
        rate_card: body
            .rate_card
            .clone()
            .unwrap_or_else(|| serde_json::json!({})),
        rate_card_currency: body.rate_card_currency.clone(),
        max_rps: body
            .max_rps
            .as_deref()
            .and_then(|value| value.parse::<rust_decimal::Decimal>().ok()),
        max_concurrency: body.max_concurrency,
        monthly_spend_cap: body
            .monthly_spend_cap
            .as_deref()
            .and_then(|value| value.parse::<rust_decimal::Decimal>().ok()),
        created_by_user_id: acting_person(scoped.principal()),
    };

    let row = VerificationService::new(state.ctx.clone())
        .put_provider(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            config,
            body.api_key.as_deref(),
        )
        .await
        .map_err(map_error)?;
    Ok(Json(ProviderView::new(&row)))
}

/// Retire a provider.
///
/// A soft delete: `verification_result.provider_id` and every `provider_call`
/// row point at it, and the spend ledger is evidence. It leaves the waterfall
/// immediately, and the same slug can be configured again afterwards.
#[utoipa::path(
    delete,
    path = "/providers/{kind}/{provider}",
    tag = "providers",
    params(
        ("kind" = String, Path, description = "The provider kind"),
        ("provider" = String, Path, description = "The adapter slug"),
    ),
    responses(
        (status = 204, description = "Retired; its spend history is kept"),
        (status = 404, description = "No such provider here"),
    ),
)]
async fn delete_provider(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((kind, slug)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationWrite)?;
    check_kind(&kind)?;
    VerificationService::new(state.ctx.clone())
        .delete_provider(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &kind,
            &slug,
        )
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /providers/{kind}/{provider}/test`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct TestProviderRequest {
    /// The address to probe with. Defaults to a reserved-domain address that
    /// belongs to nobody.
    pub email: Option<String>,
}

impl Validate for TestProviderRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if let Some(email) = self.email.as_deref()
            && (!email.contains('@') || email.chars().count() > 320)
        {
            errors.field("/email", "invalid_format", "an address to probe with");
        }
        errors.into_result()
    }
}

/// What a test found.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TestProviderResponse {
    /// Always `"provider_test"`.
    pub object: &'static str,
    /// Whether the provider answered.
    pub ok: bool,
    /// Whether a call was actually made. `false` means the answer below is
    /// about this instance's configuration, not about the vendor.
    pub called: bool,
    /// How long it took. Absent when nothing was dialled — reporting a latency
    /// for a call that never happened would be a fabricated metric.
    pub latency_ms: Option<i64>,
    /// The address that was probed, when one was.
    pub probed: Option<String>,
    /// What went wrong, verbatim where the adapter gave a message.
    pub error: Option<String>,
    /// Stated on every response so nobody is surprised by a line on their
    /// vendor invoice.
    pub billing_note: &'static str,
}

/// Dial a provider once.
#[utoipa::path(
    post,
    path = "/providers/{kind}/{provider}/test",
    tag = "providers",
    params(
        ("kind" = String, Path, description = "The provider kind"),
        ("provider" = String, Path, description = "The adapter slug"),
    ),
    request_body = TestProviderRequest,
    responses(
        (status = 200, description = "What the test found", body = TestProviderResponse),
        (status = 404, description = "No such provider here"),
        (status = 422, description = "No key is configured for it"),
    ),
)]
async fn test_provider(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((kind, slug)): Path<(String, String)>,
    ValidJson(body): ValidJson<TestProviderRequest>,
) -> Result<Json<TestProviderResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationWrite)?;
    check_kind(&kind)?;
    let probe = body
        .email
        .as_deref()
        .unwrap_or(DEFAULT_PROBE_ADDRESS)
        .to_owned();

    let outcome = VerificationService::new(state.ctx.clone())
        .test_provider(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &kind,
            &slug,
            &probe,
        )
        .await
        .map_err(map_error)?;

    Ok(Json(TestProviderResponse {
        object: "provider_test",
        ok: outcome.ok,
        called: outcome.called,
        latency_ms: outcome.latency_ms,
        probed: outcome.called.then_some(probe),
        error: outcome.error,
        billing_note: "A test that reaches the vendor is a real call and your vendor may bill for it. \
             This instance takes no margin on it.",
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Refuse a kind the schema would refuse, naming the set.
fn check_kind(kind: &str) -> Result<(), ApiError> {
    if KINDS.contains(&kind) {
        return Ok(());
    }
    Err(ApiError::with_detail(
        ErrorCode::InvalidEnumValue,
        format!(
            "`{kind}` is not a provider kind. Accepted: {}",
            KINDS.join(", ")
        ),
    )
    .with_field_error(tp_domain::FieldError::new(
        "/kind",
        "invalid_enum_value",
        "not a provider kind",
    )))
}

/// Refuse a slug `provider_slug_shape_chk` would refuse.
fn check_slug(slug: &str) -> Result<(), ApiError> {
    let shaped = slug.len() <= 64
        && slug
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if shaped {
        return Ok(());
    }
    Err(ApiError::field(
        "/provider",
        "invalid_format",
        "an adapter slug is 1–64 characters of lowercase letters, digits and underscores, \
         starting with a letter",
    ))
}

/// Three lowercase letters.
fn is_currency(value: &str) -> bool {
    value.len() == 3 && value.chars().all(|c| c.is_ascii_lowercase())
}

/// A rate card is an object of decimal strings, keyed by capability.
fn check_rate_card(errors: &mut ValidationErrors, rate_card: Option<&serde_json::Value>) {
    let Some(value) = rate_card else {
        return;
    };
    let Some(object) = value.as_object() else {
        errors.field(
            "/rate_card",
            "invalid_type",
            "an object keyed by capability, e.g. {\"verify.email\": \"0.004\"}",
        );
        return;
    };
    for (capability, price) in object {
        let ok = price
            .as_str()
            .is_some_and(|text| text.parse::<rust_decimal::Decimal>().is_ok());
        if !ok {
            errors.field(
                format!("/rate_card/{capability}"),
                "invalid_format",
                "a decimal amount as a string, so no price is lost to float rounding",
            );
        }
    }
}

/// An optional decimal string.
fn check_decimal(errors: &mut ValidationErrors, pointer: &str, value: Option<&str>) {
    let Some(text) = value else {
        return;
    };
    match text.parse::<rust_decimal::Decimal>() {
        Ok(parsed) if parsed >= rust_decimal::Decimal::ZERO => {}
        _ => errors.field(
            pointer.to_owned(),
            "invalid_format",
            "a non-negative decimal amount, as a string",
        ),
    }
}

/// The person who configured this provider, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and `provider.created_by_user_id` is `references app_user
/// (id)` (`migrations/0096_provider.sql:48`) — "who connected this vendor". A
/// provider row carries a base URL, a rate card, a spend cap and a stored
/// credential; "who set the spend cap" is a question somebody eventually asks
/// with money attached, and answering it with the name of whoever minted the
/// key is a fabricated answer that reads exactly like a true one.
///
/// `None` is the honest answer. The column is written on **insert only** — the
/// upsert's `do update` set does not touch it — so a key reconfiguring an
/// existing provider still leaves the original configurer's name intact rather
/// than erasing it. `provider` has no `actor_kind` column, so the credential
/// stays attributable through the audit log, which records the credential and
/// its owner.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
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
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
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
    fn a_key_connects_a_provider_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `provider.created_by_user_id` claims.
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
            "an API key is not a person, so `created_by_user_id` stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually configured it"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn only_the_schemas_kinds_are_accepted() {
        for kind in KINDS {
            assert!(check_kind(kind).is_ok(), "{kind}");
        }
        let refused = check_kind("email").expect_err("must refuse");
        assert_eq!(refused.code(), ErrorCode::InvalidEnumValue);
        assert!(
            refused.to_string().contains("verification"),
            "the refusal must name the accepted set"
        );
    }

    #[test]
    fn a_slug_matches_the_check_constraint_rather_than_hitting_it() {
        assert!(check_slug("zerobounce").is_ok());
        assert!(check_slug("my_own_verifier_2").is_ok());
        for bad in [
            "",
            "ZeroBounce",
            "9lives",
            "has-hyphen",
            "has space",
            &"x".repeat(65),
        ] {
            assert!(check_slug(bad).is_err(), "{bad}");
        }
    }

    fn request() -> PutProviderRequest {
        PutProviderRequest {
            api_key: None,
            display_name: None,
            base_url: None,
            enabled: None,
            priority: None,
            options: None,
            rate_card: None,
            rate_card_currency: None,
            max_rps: None,
            max_concurrency: None,
            monthly_spend_cap: None,
        }
    }

    #[test]
    fn an_omitted_key_leaves_the_stored_one_alone_and_is_not_an_error() {
        assert!(
            request().validate().is_ok(),
            "renaming a provider must not require re-pasting its credential"
        );
    }

    #[test]
    fn an_empty_key_is_refused_rather_than_stored() {
        let blank = PutProviderRequest {
            api_key: Some("   ".to_owned()),
            ..request()
        };
        assert!(blank.validate().is_err());
    }

    #[test]
    fn a_price_list_needs_a_currency_and_decimal_strings() {
        let no_currency = PutProviderRequest {
            rate_card: Some(serde_json::json!({ "verify.email": "0.004" })),
            ..request()
        };
        assert!(no_currency.validate().is_err());

        let complete = PutProviderRequest {
            rate_card: Some(serde_json::json!({ "verify.email": "0.004" })),
            rate_card_currency: Some("usd".to_owned()),
            ..request()
        };
        assert!(complete.validate().is_ok());

        // A float would round the price, and a price that rounds is a price
        // that disagrees with the invoice.
        let floaty = PutProviderRequest {
            rate_card: Some(serde_json::json!({ "verify.email": 0.004 })),
            rate_card_currency: Some("usd".to_owned()),
            ..request()
        };
        assert!(floaty.validate().is_err());
    }

    #[test]
    fn a_base_url_must_be_absolute_http() {
        for bad in ["localhost:11434", "ftp://host/x", "/relative"] {
            let request = PutProviderRequest {
                base_url: Some(bad.to_owned()),
                ..request()
            };
            assert!(request.validate().is_err(), "{bad}");
        }
        let good = PutProviderRequest {
            base_url: Some("http://ollama.internal:11434".to_owned()),
            ..request()
        };
        assert!(
            good.validate().is_ok(),
            "a self-hosted endpoint on a private host is the point of bring-your-own"
        );
    }

    #[test]
    fn a_negative_spend_cap_is_refused() {
        let request = PutProviderRequest {
            monthly_spend_cap: Some("-1".to_owned()),
            ..request()
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn the_view_has_no_field_that_could_carry_key_material() {
        // A structural assertion: if somebody adds a ciphertext field to the
        // view, this list stops matching and the test says why.
        let rendered = serde_json::to_value(ProviderView {
            object: "provider_config",
            id: uuid::Uuid::now_v7(),
            workspace_id: WorkspaceId::new(),
            kind: "verification".to_owned(),
            slug: "example".to_owned(),
            display_name: "Example".to_owned(),
            enabled: true,
            priority: 100,
            base_url: None,
            options: serde_json::json!({}),
            config_version: 1,
            rate_card: serde_json::json!({}),
            rate_card_currency: None,
            rate_card_set_at: None,
            max_rps: None,
            max_concurrency: None,
            monthly_spend_cap: None,
            has_key: true,
            key_version: Some("v1".to_owned()),
            key_rotated_at: None,
            health_state: "unknown".to_owned(),
            health_checked_at: None,
            health_detail: None,
            consecutive_auth_failures: 0,
            quarantined_until: None,
            quarantine_reason: None,
            calls_total: 0,
            calls_succeeded: 0,
            created_at: DateTime::UNIX_EPOCH,
            updated_at: DateTime::UNIX_EPOCH,
        })
        .expect("the view serializes");
        let object = rendered.as_object().expect("an object");
        for forbidden in [
            "api_key",
            "secret",
            "secret_ciphertext",
            "ciphertext",
            "nonce",
        ] {
            assert!(
                !object.contains_key(forbidden),
                "`{forbidden}` must never appear on a provider response"
            );
        }
        assert_eq!(object["has_key"], serde_json::json!(true));
        assert_eq!(object["key_version"], serde_json::json!("v1"));
    }
}
