//! `mailboxes/oauth/*` — the consent round trip that connects a Google or
//! Microsoft mailbox.
//!
//! This module is the door. Everything downstream of a mailbox — sending,
//! warmup, the unified inbox, campaigns — was already built and unreachable,
//! because `/mailboxes` was `GET`-only and nothing here existed.
//!
//! # The three routes design-api.md §4.7 fixes, and why they are three
//!
//! | Route | Auth | Why it is separate |
//! | --- | --- | --- |
//! | `POST /mailboxes/oauth/start` | `S:editor` · `K:mailboxes:connect` | Mints the state and returns the consent URL. The only route that knows who is asking. |
//! | `GET /mailboxes/oauth/callback` | **public** | A browser redirect from Google. It carries no credential of ours and cannot be made to. |
//! | `GET /mailboxes/oauth/result/{state}` | `S:editor` · `K:mailboxes:connect` | The authenticated tab asking what the unauthenticated redirect did. |
//!
//! Collapsing the middle one into an authenticated route is impossible: the
//! provider redirects a browser that may not even be the one that started the
//! flow, and demanding a session there would break every connect that happens in
//! a fresh tab.
//!
//! # What the callback is allowed to believe
//!
//! `code` and `state`, and nothing else. Not `hd`, not `authuser`, not a
//! workspace in a query parameter, not a `Host` header. The workspace, the
//! provider, the redirect URI, the reconnect target and the initiating user are
//! all read from the state row. A callback that trusted its query string could
//! be pointed at any workspace by anybody who could make a browser follow a URL.
//!
//! # Nothing here ever returns a credential
//!
//! No response in this module renders an access token, a refresh token or the
//! PKCE verifier. The `state` is returned exactly once, by `start`, and its
//! stored form is a SHA-256. `GET .../result/{state}` answers with a status, a
//! mailbox id and — when it failed — a reason an operator can act on.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::mailbox_oauth::{
    Initiator, MailboxOAuthService, OAuthConnectError, OAuthProvider, Outcome, STATE_TTL_MINUTES,
    StartRequest as ServiceStartRequest,
};
use tp_db::counters::RateClass;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::MailboxId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::middleware::auth::map_auth_error;
use crate::middleware::rate_limit::Class;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The providers this flow can connect, in the spelling design-api.md §4.6.1
/// uses for `mailbox.provider`.
pub const PROVIDERS: &[&str] = &["google_oauth", "microsoft_oauth"];

/// The longest `state` the callback will look at.
///
/// One is 43 characters — 32 random bytes, base64url, unpadded. The bound is
/// generous and still refuses to hash, store or reflect a megabyte somebody put
/// in a query string.
const MAX_STATE_LEN: usize = 128;

/// Routes for this resource group.
///
/// The callback is merged separately so it can carry the `auth` rate-limit
/// class: it is an unauthenticated endpoint that performs a token exchange, and
/// metering it as an ordinary read would let anyone spend the instance's
/// outbound budget by replaying a URL.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(start_oauth))
        .routes(routes!(oauth_result))
        .routes(routes!(reauth_mailbox))
        .routes(routes!(reconnect_mailbox))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(oauth_callback))
                .layer(Extension(Class(RateClass::Auth))),
        )
}

// ── start ───────────────────────────────────────────────────────────────────

/// `POST /mailboxes/oauth/start`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct StartRequest {
    /// `google_oauth` or `microsoft_oauth`.
    pub provider: String,
    /// The address the operator expects to connect.
    ///
    /// **Advisory.** It pre-fills nothing that matters and it is not trusted:
    /// the address that lands on the mailbox is the one the provider says
    /// consented. A hint that disagrees with the grant is not an error, because
    /// the grant is the fact.
    #[serde(default)]
    pub email: Option<String>,
}

impl Validate for StartRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if OAuthProvider::parse(&self.provider).is_none() {
            errors.field(
                "/provider",
                "invalid_enum_value",
                format!("one of {}", PROVIDERS.join(", ")),
            );
        }
        if let Some(email) = self.email.as_deref()
            && (email.trim().is_empty() || email.len() > 320)
        {
            errors.field("/email", "invalid_format", "an email address, or omit it");
        }
        errors.into_result()
    }
}

/// The consent to send the operator to.
///
/// `state` appears here and nowhere else, ever. It is not stored in a form that
/// can be presented, and there is no endpoint that returns it a second time.
///
/// `Debug` is hand-written and prints neither `state` nor `authorize_url`: the
/// URL carries the state in its query string, so a derived `Debug` would leak it
/// into the first log line anybody adds.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct StartResponse {
    /// Always `"mailbox_oauth_start"`.
    pub object: &'static str,
    /// Send the operator's browser here.
    pub authorize_url: String,
    /// The CSRF token. Hold it; `GET /mailboxes/oauth/result/{state}` needs it,
    /// and it is single-use at the callback.
    pub state: String,
    /// When the state stops being acceptable.
    pub expires_at: DateTime<Utc>,
    /// The redirect URI that was sent to the provider.
    ///
    /// Not part of the specified shape and returned anyway: this is the exact
    /// string the operator must have registered with Google or Microsoft, and a
    /// mismatch surfaces at the provider as an opaque `redirect_uri_mismatch`
    /// with no hint about which side is wrong. Printing it turns a support
    /// ticket into a copy and paste.
    pub redirect_uri: String,
}

impl std::fmt::Debug for StartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartResponse")
            .field("object", &self.object)
            .field("authorize_url", &"<redacted: carries the state>")
            .field("state", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Begin an OAuth connection.
///
/// Creates no mailbox. A consent nobody completes leaves one short-lived row and
/// nothing else.
#[utoipa::path(
    post,
    path = "/mailboxes/oauth/start",
    tag = "mailboxes",
    request_body = StartRequest,
    responses(
        (status = 200, description = "Where to send the operator", body = StartResponse),
        (status = 403, description = "This role may not connect mailboxes"),
        (status = 409, description = "That key was used for a different request"),
        (status = 422, description = "Unknown provider"),
        (status = 501, description = "This instance has no OAuth application for that provider; \
                                      the detail names the variables to set"),
    ),
)]
async fn start_oauth(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<StartRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;
    let provider = OAuthProvider::parse(&body.provider)
        .ok_or_else(|| ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown provider"))?;

    let request = ServiceStartRequest {
        provider,
        email_hint: body.email,
        reconnect: None,
    };
    run_start(&state, &scoped, request, plan).await
}

// ── callback ────────────────────────────────────────────────────────────────

/// What the provider puts on the redirect.
///
/// Everything here is attacker-controlled. Only `code` and `state` are read, and
/// `state` is a claim that has to be proved against a stored hash before any of
/// it means anything.
/// `Debug` is hand-written. `code` is a live, single-use credential that
/// exchanges for a refresh token, and `state` is the CSRF token every other type
/// in this module redacts; a derived `Debug` would put both into the first log
/// line anybody adds to the callback's error path.
#[derive(Default, serde::Deserialize, utoipa::IntoParams)]
pub struct CallbackQuery {
    /// The authorization code, on success.
    pub code: Option<String>,
    /// The state this instance minted.
    pub state: Option<String>,
    /// The provider's refusal code, when it refused.
    pub error: Option<String>,
    /// The provider's own words about the refusal.
    pub error_description: Option<String>,
}

impl std::fmt::Debug for CallbackQuery {
    /// Renders presence, never value, for the two secret-bearing fields. The
    /// provider's refusal is not a secret and prints in full — it is the only
    /// thing on this struct an operator needs from a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackQuery")
            .field("code", &self.code.as_ref().map(|_| "<redacted>"))
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

/// The provider's redirect. **Unauthenticated by necessity.**
///
/// Always answers `302` to a page on this instance, because the caller is a
/// browser and a problem document is not something a browser can act on. What
/// went wrong is recorded on the state row and read back through
/// `GET /mailboxes/oauth/result/{state}`.
///
/// The one exception is a request with no usable `state` at all, which is not a
/// callback from anywhere. design-api.md §4.7 marks that `400`; this API renders
/// a missing required parameter as `422 validation_failed`, which is the code
/// every other route in the surface uses for the same fault and the one a
/// client's error handling already branches on.
#[utoipa::path(
    get,
    path = "/mailboxes/oauth/callback",
    tag = "mailboxes",
    params(CallbackQuery),
    responses(
        (status = 302, description = "Back to the app, with the result token"),
        (status = 422, description = "No usable state; this is not a provider redirect"),
    ),
)]
async fn oauth_callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let service = MailboxOAuthService::new(state.ctx.clone());
    // Bounded before it is used for anything, including being echoed into the
    // return URL. A state is 43 characters; anything wildly longer is not one,
    // and hashing or reflecting an unbounded attacker-supplied string is work
    // this endpoint should not be made to do.
    let Some(returned_state) = query
        .state
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= MAX_STATE_LEN)
    else {
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "this endpoint is the OAuth provider's redirect target and is not called directly",
        ));
    };

    // The provider refused, or the operator cancelled at the consent screen.
    // The state is still consumed: a cancelled consent is finished.
    if let Some(error) = query.error.as_deref().filter(|value| !value.is_empty()) {
        let outcome = service
            .abandon(returned_state, error, query.error_description.as_deref())
            .await;
        return Ok(redirect_for(&service, returned_state, outcome));
    }

    let Some(code) = query.code.as_deref().filter(|value| !value.is_empty()) else {
        // A redirect with neither a code nor an error is malformed. It still
        // burns the state, because a state that survives a malformed callback is
        // a state an attacker can retry.
        let outcome = service
            .abandon(
                returned_state,
                "invalid_response",
                Some("the provider returned neither an authorization code nor an error"),
            )
            .await;
        return Ok(redirect_for(&service, returned_state, outcome));
    };

    let outcome = service.complete(returned_state, code).await;
    Ok(redirect_for(&service, returned_state, outcome))
}

/// Turn a callback outcome into the one redirect a browser can act on.
///
/// **An unusable state and a failed connection look the same from here on
/// purpose in one direction only**: an unusable state produces `status=invalid`
/// with no further detail, because expired, forged and already-consumed must be
/// indistinguishable. A state that *was* valid produces `status=ok` or
/// `status=failed`, and the reason is readable through the result endpoint by
/// somebody who has proved they belong to the workspace.
fn redirect_for(
    service: &MailboxOAuthService,
    state: &str,
    outcome: Result<tp_app::services::mailbox_oauth::Completed, OAuthConnectError>,
) -> Response {
    let status = match outcome {
        Ok(completed) => match completed.outcome {
            Outcome::Connected(_) => "ok",
            Outcome::Failed(_) => "failed",
        },
        Err(OAuthConnectError::NotFound) => "invalid",
        Err(error) => {
            // A storage or configuration fault on our side. The operator sees a
            // generic failure; the cause goes to the log, where it belongs.
            tracing::error!(%error, "mailbox oauth callback could not be settled");
            "failed"
        }
    };
    // The location is built from `TP_PUBLIC_URL`. Nothing in the request
    // influences it, so this cannot become an open redirect.
    let location = service.return_url(state, status);
    match axum::http::HeaderValue::from_str(&location) {
        Ok(value) => (StatusCode::FOUND, [(axum::http::header::LOCATION, value)]).into_response(),
        Err(error) => {
            tracing::error!(%error, "TP_PUBLIC_URL does not form a usable redirect target");
            ApiError::new(ErrorCode::InternalError).into_response()
        }
    }
}

// ── result ──────────────────────────────────────────────────────────────────

/// What a consent did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ResultResponse {
    /// Always `"mailbox_oauth_result"`.
    pub object: &'static str,
    /// `pending` | `succeeded` | `failed`.
    pub status: String,
    /// The mailbox that was connected.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// The stable failure code: `provider_denied`, `token_exchange_failed`,
    /// `missing_refresh_token`, `insufficient_scope`, `address_unknown`,
    /// `wrong_account`, `mailbox_exists`, `quota_exceeded`,
    /// `crypto_unavailable`, `storage_failed`.
    pub error: Option<String>,
    /// One sentence an operator can act on, including the provider's own words
    /// where there were any. **Never a token and never a credential.**
    pub error_detail: Option<String>,
    /// Which provider it was for.
    pub provider: String,
    /// When the state stops being acceptable.
    pub expires_at: DateTime<Utc>,
}

/// What happened to a consent this workspace started.
///
/// Bound to the person who started it when a person did: the state travelled
/// through a provider redirect and a browser history, so holding it is not
/// evidence of having begun the flow.
#[utoipa::path(
    get,
    path = "/mailboxes/oauth/result/{state}",
    tag = "mailboxes",
    params(("state" = String, Path, description = "The state returned by /mailboxes/oauth/start")),
    responses(
        (status = 200, description = "The outcome", body = ResultResponse),
        (status = 404, description = "No such authorization here"),
        (status = 410, description = "It expired before it was completed"),
    ),
)]
async fn oauth_result(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(token): Path<String>,
) -> Result<Json<ResultResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;
    let row = MailboxOAuthService::new(state.ctx.clone())
        .result(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &token,
            initiator(scoped.principal()),
        )
        .await
        .map_err(map_error)?;
    Ok(Json(ResultResponse {
        object: "mailbox_oauth_result",
        status: row.status.clone(),
        mailbox_id: row.connected_mailbox_id,
        error: row.error_code.clone(),
        error_detail: row.error_detail.clone(),
        provider: row.provider.clone(),
        expires_at: row.expires_at,
    }))
}

// ── reconnect ───────────────────────────────────────────────────────────────

/// Re-consent an OAuth mailbox whose grant has died.
///
/// design-api.md §4.7's `POST /mailboxes/{id}/reauth`. It mutates nothing: a
/// fresh consent URL is minted and the mailbox is untouched until the provider
/// sends the browser back.
///
/// **The consent must come back as the same address.** Google's account chooser
/// defaults to whichever account the browser last used, and a reconnect that
/// silently repointed a mailbox at a different address would have a whole
/// campaign's follow-ups arrive from the wrong person. The callback refuses that
/// with `wrong_account` and changes nothing.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/reauth",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 200, description = "A fresh consent URL", body = StartResponse),
        (status = 404, description = "No such mailbox here"),
        (status = 409, description = "That mailbox does not connect by OAuth, or that key was \
                                      used for a different request"),
        (status = 501, description = "This instance has no OAuth application for that provider"),
    ),
)]
async fn reauth_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let provider = oauth_provider_of(&state, &scoped, id).await?;
    // `Idem: yes`: the key is honoured when offered and never required. The
    // request has no body, so the fingerprint is the method, the path — which
    // carries the mailbox id — and the sorted query.
    let plan = Plan::optional(&method, &uri, &headers, b"")?;
    run_start(&state, &scoped, provider.request, plan).await
}

/// The `oauth_reconnect` semantics of design-api.md §4.6.3, at a path of its
/// own.
///
/// That row specifies `PATCH /mailboxes/{id}` with `oauth_reconnect: true`
/// answering **`303` with a `Location` to a fresh consent URL rather than
/// mutating anything** — the load-bearing half being that a reconnection is a
/// redirect, not an edit. `PATCH /mailboxes/{id}` is registered by
/// `v1/mailboxes.rs`; this route carries the same behaviour without two handlers
/// claiming one method and path, and that module can delegate to
/// [`MailboxOAuthService::start`] the same way.
///
/// `303 See Other`, not `302`: the caller made a `POST` and must follow with a
/// `GET`, which is the distinction `303` exists for.
///
/// **No idempotency key here, deliberately.** A stored-and-replayed response
/// would have to carry the `Location` header as well as the body, and the
/// sensitive-body path that keeps the `state` out of the idempotency table
/// stores a marker rather than the response. Rather than build a replay that
/// quietly drops the header a client is required to follow, this route mints a
/// fresh consent each time — which is exactly what §4.6.3 says it does. The
/// idempotent form of the same act is `POST /mailboxes/{id}/reauth`.
#[utoipa::path(
    post,
    path = "/mailboxes/{id}/oauth_reconnect",
    tag = "mailboxes",
    params(("id" = String, Path, description = "The mailbox id")),
    responses(
        (status = 303, description = "Follow `Location` to the provider's consent screen"),
        (status = 404, description = "No such mailbox here"),
        (status = 409, description = "That mailbox does not connect by OAuth"),
        (status = 501, description = "This instance has no OAuth application for that provider"),
    ),
)]
async fn reconnect_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MailboxId>,
) -> Result<Response, ApiError> {
    let provider = oauth_provider_of(&state, &scoped, id).await?;
    let started = MailboxOAuthService::new(state.ctx.clone())
        .start(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &provider.request,
            initiator(scoped.principal()),
        )
        .await
        .map_err(map_error)?;
    let view = view_of(&started);
    let location = axum::http::HeaderValue::from_str(&view.authorize_url)
        .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
    Ok((
        StatusCode::SEE_OTHER,
        [(axum::http::header::LOCATION, location)],
        Json(view),
    )
        .into_response())
}

/// A mailbox that can be reconnected, and the consent request for it.
struct Reconnect {
    request: ServiceStartRequest,
}

/// Read the mailbox and refuse anything this flow cannot repair.
///
/// The provider comes from the **mailbox**, never from the caller: a reconnect
/// that could change how a mailbox authenticates is a new connection wearing a
/// repair's clothes.
async fn oauth_provider_of(
    state: &AppState,
    scoped: &ScopedGuarded,
    id: MailboxId,
) -> Result<Reconnect, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxConnect)
        .map_err(map_auth_error)?;

    let row = tp_app::services::mailbox::MailboxService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let provider = OAuthProvider::parse(&row.provider).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            format!(
                "`{}` connects as `{}`, which does not use OAuth. Re-enter its password \
                 instead; there is no consent to renew.",
                row.email, row.provider
            ),
        )
    })?;
    Ok(Reconnect {
        request: ServiceStartRequest {
            provider,
            email_hint: Some(row.email.clone()),
            reconnect: Some(id),
        },
    })
}

// ── the shared body ─────────────────────────────────────────────────────────

/// Render a started consent.
fn view_of(started: &tp_app::services::mailbox_oauth::Started) -> StartResponse {
    StartResponse {
        object: "mailbox_oauth_start",
        authorize_url: started.authorize_url.to_string(),
        state: started.state().to_owned(),
        expires_at: started.expires_at,
        redirect_uri: started.redirect_uri.clone(),
    }
}

/// Start a consent and render it, under an idempotency claim when one was
/// offered.
///
/// `run_scoped_sensitive`, not `run_scoped`: the response carries the `state`,
/// which is a single-use credential the product shows exactly once. Storing it
/// verbatim in `idempotency_key.response_body` would keep it readable for the
/// whole retention window, and "shown once" and "kept for a day" are different
/// promises. A replay therefore gets the marker, which is the honest answer:
/// the consent was minted, it will not be minted twice under this key, and the
/// state is not recoverable from here.
async fn run_start(
    state: &AppState,
    scoped: &ScopedGuarded,
    request: ServiceStartRequest,
    plan: Option<Plan>,
) -> Result<Response, ApiError> {
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let initiator = initiator(scoped.principal());

    let work = move || async move {
        let started = MailboxOAuthService::new(ctx)
            .start(&scope, workspace, &request, initiator)
            .await
            .map_err(map_error)?;
        serde_json::to_value(view_of(&started))
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
    };

    match plan {
        Some(plan) => {
            plan.run_scoped_sensitive(state.ctx.pool(), &scope, workspace, move || async move {
                Ok((StatusCode::OK, work().await?))
            })
            .await
        }
        None => Ok((StatusCode::OK, Json(work().await?)).into_response()),
    }
}

/// The caller, as this flow records them.
///
/// **An API key is not a person.** `Principal::user_id()` answers "who is this
/// attributable to", which for a key is whoever minted it — and that person was
/// not sitting at the consent screen. Recording them as the initiator would let
/// a key's holder read back, through `GET .../result/{state}`, a consent they
/// did not start; matching on the credential instead keeps the two apart.
fn initiator(principal: &Principal) -> Initiator {
    match principal {
        Principal::Session(session) => Initiator::Session(session.user_id),
        Principal::ApiKey(_) => Initiator::ApiKey,
    }
}

/// The one place this module's errors become status codes.
pub fn map_error(error: OAuthConnectError) -> ApiError {
    match error {
        // Not a fault. This instance ships no OAuth client credentials — an
        // OAuth client in an open-source binary is a published secret — so an
        // instance with none configured is correctly configured and has simply
        // not enabled this path. `501` with the variables named.
        OAuthConnectError::NotConfigured { detail, .. } => {
            ApiError::with_detail(ErrorCode::ProviderNotConfigured, detail)
        }
        OAuthConnectError::Validation(detail) => {
            ApiError::with_detail(ErrorCode::ValidationFailed, detail)
        }
        OAuthConnectError::NotFound => ApiError::new(ErrorCode::NotFound),
        OAuthConnectError::Conflict(detail) => {
            ApiError::with_detail(ErrorCode::InvalidStateTransition, detail)
        }
        OAuthConnectError::Quota(detail) => ApiError::with_detail(ErrorCode::QuotaExceeded, detail),
        OAuthConnectError::Expired => ApiError::with_detail(
            ErrorCode::TokenExpired,
            format!(
                "That authorization was never completed and has expired. Consents are valid \
                 for {STATE_TTL_MINUTES} minutes; start a new one."
            ),
        ),
        OAuthConnectError::Crypto => ApiError::with_detail(
            ErrorCode::InternalError,
            "this instance has no encryption keyring configured, so a mailbox credential \
             cannot be sealed",
        ),
        OAuthConnectError::Storage(detail) => ApiError::new(ErrorCode::InternalError)
            .with_source(DomainError::whole_request("storage_failed", detail)),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_provider_is_a_validation_failure_naming_the_set() {
        let error = StartRequest {
            provider: "imap_smtp".to_owned(),
            email: None,
        }
        .validate()
        .expect_err("imap_smtp is not an OAuth provider");
        assert!(error.to_string().contains("google_oauth"), "{error}");
    }

    #[test]
    fn both_specified_providers_are_accepted() {
        for provider in PROVIDERS {
            StartRequest {
                provider: (*provider).to_owned(),
                email: None,
            }
            .validate()
            .expect("the documented providers must validate");
        }
    }

    /// An instance with no OAuth application is not broken, and the error must
    /// say so in words an operator can act on rather than reading as a fault.
    #[test]
    fn an_unconfigured_provider_is_a_501_that_names_the_variables() {
        let error = map_error(OAuthConnectError::NotConfigured {
            provider: "google_oauth",
            detail: "set `TP_GOOGLE_CLIENT_ID` and `TP_GOOGLE_CLIENT_SECRET`".to_owned(),
        });
        assert_eq!(error.code(), ErrorCode::ProviderNotConfigured);
        assert_eq!(
            ErrorCode::ProviderNotConfigured.status(),
            StatusCode::NOT_IMPLEMENTED
        );
    }

    /// Expired, forged and already-consumed must be one answer. This asserts
    /// the half of that which is visible from the API: an unusable state is a
    /// `404` carrying no detail about which of the three it was.
    #[test]
    fn an_unusable_state_reveals_nothing_about_why() {
        let error = map_error(OAuthConnectError::NotFound);
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn an_expired_authorization_is_gone_rather_than_missing() {
        let error = map_error(OAuthConnectError::Expired);
        assert_eq!(error.code(), ErrorCode::TokenExpired);
        assert_eq!(ErrorCode::TokenExpired.status(), StatusCode::GONE);
    }

    /// The response type is the contract that a credential never comes back
    /// out. If a token field is ever added here, this fails.
    #[test]
    fn the_result_response_carries_no_credential_field() {
        let rendered = serde_json::to_value(ResultResponse {
            object: "mailbox_oauth_result",
            status: "succeeded".to_owned(),
            mailbox_id: None,
            error: None,
            error_detail: None,
            provider: "google_oauth".to_owned(),
            expires_at: DateTime::<Utc>::UNIX_EPOCH,
        })
        .expect("serialises");
        let keys: Vec<&str> = rendered
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        for forbidden in ["access_token", "refresh_token", "code", "state", "verifier"] {
            assert!(
                !keys.contains(&forbidden),
                "`{forbidden}` must never be rendered by this surface"
            );
        }
    }

    /// The authorization code exchanges for a refresh token and the state is the
    /// CSRF token. A derived `Debug` would print both; this pins the hand-written
    /// one, because the leak it prevents is invisible until a log is read.
    #[test]
    fn the_callback_query_debug_prints_neither_the_code_nor_the_state() {
        let rendered = format!(
            "{:?}",
            CallbackQuery {
                code: Some("4/0AeanS0ZliveAuthorizationCode".to_owned()),
                state: Some("Ryd3sM9hVQ-theCsrfToken".to_owned()),
                error: Some("access_denied".to_owned()),
                error_description: Some("The user denied the request".to_owned()),
            }
        );
        assert!(
            !rendered.contains("4/0AeanS0ZliveAuthorizationCode"),
            "the authorization code reached a Debug: {rendered}"
        );
        assert!(
            !rendered.contains("Ryd3sM9hVQ-theCsrfToken"),
            "the state reached a Debug: {rendered}"
        );
        // Presence still shows, and the provider's refusal prints in full: that
        // is the whole reason to log this struct at all.
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("access_denied"), "{rendered}");

        // A callback that carried nothing says so rather than saying "<redacted>".
        let empty = format!("{:?}", CallbackQuery::default());
        assert!(!empty.contains("<redacted>"), "{empty}");
    }
}
