//! Session and API-key authentication, as extractors.
//!
//! Applied **per route**, not as a global layer (design-backend.md §15.1 item
//! 11). `/healthz`, `/readyz`, the public tracking endpoints and the OpenAPI
//! document are reached without a credential, and a global auth layer with a
//! growing allow-list of exceptions is how one of those exceptions eventually
//! becomes wrong. An extractor in the handler signature cannot be forgotten by
//! accident: a handler that wants a principal says so, and one that does not
//! never sees one.
//!
//! # Exactly one credential
//!
//! A session cookie **and** a bearer token together is `400 ambiguous_credentials`
//! (design-api.md §2.4). It is never a legitimate request — a browser does not
//! set `Authorization`, and an integration does not carry our cookie — and
//! silently preferring one would let a stolen cookie ride along on an otherwise
//! key-authenticated call.
//!
//! # The client address
//!
//! `X-Forwarded-For` is honoured **only** when `TP_TRUSTED_PROXIES` is
//! configured, and then only for the rightmost entry that is not itself a
//! trusted proxy. With no configured proxies the header is ignored outright: a
//! self-hosted instance reached directly would otherwise let any client choose
//! the address its API key's allowlist is checked against, and its lockout
//! counter keyed on.

use std::net::IpAddr;

use axum::extract::FromRequestParts;
use axum_extra::extract::CookieJar;
use http::request::Parts;
use http::{HeaderMap, header};
use tp_app::AppCtx;
use tp_app::services::identity::{
    AuthError, ClientInfo, IdentityService, Principal, SESSION_COOKIE, SessionPrincipal,
};
use tp_db::repo::session::ClientKind;

use crate::error::{ApiError, ErrorCode};
use crate::{AppState, context};

/// The longest `User-Agent` this API records.
const MAX_USER_AGENT: usize = 512;

/// An authenticated request.
///
/// Carries the raw session token as well as the principal, because the CSRF
/// check derives its expected value from the token and must not have to read
/// the cookie a second time.
#[derive(Debug, Clone)]
pub struct Authenticated {
    /// Who is calling.
    pub principal: Principal,
    /// The presented session token, for cookie-authenticated requests.
    pub session_token: Option<String>,
    /// What the request said about its client.
    pub client: ClientInfo,
}

impl Authenticated {
    /// The session behind this request, or `401`.
    ///
    /// design-api.md §2.6: the endpoints that mint or manage credentials are
    /// session-only, so an API key can never escalate into a login.
    pub fn session(&self) -> Result<&SessionPrincipal, ApiError> {
        self.principal.as_session().ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::Unauthenticated,
                "this endpoint accepts a session cookie only",
            )
        })
    }

    /// True when a browser cookie authenticated this request, which is the
    /// condition under which CSRF applies at all.
    #[must_use]
    pub fn is_cookie_authenticated(&self) -> bool {
        self.session_token.is_some()
    }
}

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Self::read(parts, state, SessionUse::Application).await
    }
}

/// Session status, email proof, named invitations and logout remain available.
/// It requires the same CSRF check as other cookie-authenticated writes.
pub(crate) struct VerificationSession(pub Authenticated);

impl FromRequestParts<AppState> for VerificationSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth = Authenticated::read(parts, state, SessionUse::Verification).await?;
        auth.session()?;
        crate::middleware::csrf::verify(parts, &state.ctx, auth.session_token.as_deref())?;
        Ok(Self(auth))
    }
}

#[derive(Clone, Copy)]
enum SessionUse {
    Application,
    Verification,
}

impl Authenticated {
    async fn read(parts: &Parts, state: &AppState, purpose: SessionUse) -> Result<Self, ApiError> {
        let ctx = &state.ctx;
        let client = client_info(&parts.headers, ctx);
        let service = IdentityService::new(ctx.clone());

        let cookie = CookieJar::from_headers(&parts.headers)
            .get(SESSION_COOKIE)
            .map(|cookie| cookie.value().to_owned());
        let bearer = bearer_token(&parts.headers)?;

        match (cookie, bearer) {
            (Some(_), Some(_)) => Err(ApiError::new(ErrorCode::AmbiguousCredentials)),
            (Some(token), None) => {
                let principal = match purpose {
                    SessionUse::Application => service.authenticate_session(&token).await?,
                    SessionUse::Verification => service.session_for_verification(&token).await?.0,
                };
                Ok(Self {
                    principal: Principal::Session(Box::new(principal)),
                    session_token: Some(token),
                    client,
                })
            }
            (None, Some(key)) => {
                let principal = service.authenticate_api_key(&key, client.ip).await?;
                Ok(Self {
                    principal: Principal::ApiKey(Box::new(principal)),
                    session_token: None,
                    client,
                })
            }
            (None, None) => Err(ApiError::new(ErrorCode::Unauthenticated)),
        }
    }
}

/// An authenticated request whose CSRF token has also been verified.
///
/// Use this on every state-changing handler. A bearer-authenticated request
/// passes straight through — a token is not ambiently attached by a browser, so
/// there is nothing to forge.
#[derive(Debug, Clone)]
pub struct Guarded(pub Authenticated);

impl std::ops::Deref for Guarded {
    type Target = Authenticated;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRequestParts<AppState> for Guarded {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let authenticated = Authenticated::from_request_parts(parts, state).await?;
        crate::middleware::csrf::verify(parts, &state.ctx, authenticated.session_token.as_deref())?;
        Ok(Self(authenticated))
    }
}

/// The `Authorization: Bearer …` value, if the header is present.
///
/// Any other scheme is `401 invalid_auth_scheme` rather than "no credential":
/// a client sending `Basic` has made a mistake worth naming, and treating it as
/// anonymous would produce a confusing `401 unauthenticated` instead.
fn bearer_token(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_| ApiError::new(ErrorCode::InvalidAuthScheme))?;
    let (scheme, token) = text
        .split_once(' ')
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidAuthScheme))?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(ApiError::new(ErrorCode::InvalidAuthScheme));
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(ApiError::new(ErrorCode::InvalidApiKey));
    }
    Ok(Some(token.to_owned()))
}

/// What the request says about its client.
#[must_use]
pub fn client_info(headers: &HeaderMap, ctx: &AppCtx) -> ClientInfo {
    ClientInfo {
        ip: client_ip(headers, ctx),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.chars().take(MAX_USER_AGENT).collect()),
        client_kind: ClientKind::Browser,
        request_id: context::current().map(|current| current.request_id),
    }
}

/// The client address, if it can be determined honestly.
///
/// Returns `None` rather than a guess. `None` is what an API key with an IP
/// allowlist fails closed on, and that is the correct outcome for an instance
/// whose proxy configuration does not let us know who is calling.
#[must_use]
pub fn client_ip(headers: &HeaderMap, ctx: &AppCtx) -> Option<IpAddr> {
    let proxies = &ctx.config().trusted_proxies;
    if proxies.is_empty() {
        // No configured proxy means the header is attacker-controlled.
        return None;
    }
    let forwarded = headers.get("x-forwarded-for")?.to_str().ok()?;
    // Rightmost first: the entries a trusted proxy appended are the ones we can
    // believe, and the first one from the right that is not itself a trusted
    // proxy is the client.
    forwarded
        .split(',')
        .rev()
        .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
        .find(|addr| !proxies.iter().any(|proxy| proxy.contains(*addr)))
}

/// Turn a service refusal into the problem document design-api.md §2 promises.
///
/// Every unauthenticated case is deliberately narrow: `session_expired` when
/// there *was* a session, `unauthenticated` otherwise, and one indistinguishable
/// `invalid_api_key` for a key that is unknown, malformed, revoked, disabled or
/// expired — telling a caller *why* their key is dead tells an attacker their
/// guess named a real key.
#[must_use]
pub fn map_auth_error(error: AuthError) -> ApiError {
    match error {
        AuthError::Unauthenticated => ApiError::new(ErrorCode::Unauthenticated),
        AuthError::SessionExpired => ApiError::new(ErrorCode::SessionExpired),
        AuthError::InvalidApiKey => ApiError::new(ErrorCode::InvalidApiKey),
        AuthError::IpNotAllowed => ApiError::new(ErrorCode::IpNotAllowed),
        AuthError::InvalidCredentials => ApiError::new(ErrorCode::InvalidCredentials),
        AuthError::AccountLocked {
            retry_after_seconds,
        } => ApiError::new(ErrorCode::AccountLocked).with_retry_after(retry_after_seconds),
        AuthError::RegistrationDisabled => ApiError::new(ErrorCode::SignupDisabled),
        AuthError::SsoRequired => ApiError::new(ErrorCode::SsoRequired),
        AuthError::EmailVerificationRequired => ApiError::new(ErrorCode::EmailVerificationRequired),
        AuthError::EmailTaken => ApiError::new(ErrorCode::EmailTaken),
        AuthError::TokenExpired => ApiError::new(ErrorCode::TokenExpired),
        AuthError::InvalidToken => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "that link is not valid or has already been used",
        ),
        AuthError::ReauthRequired => ApiError::with_detail(
            ErrorCode::MfaReauthRequired,
            "re-authenticate at POST /api/v1/auth/reauth and try again",
        ),
        AuthError::NotFound => ApiError::new(ErrorCode::NotFound),
        AuthError::Conflict(detail) => {
            ApiError::with_detail(ErrorCode::InvalidStateTransition, detail)
        }
        AuthError::InsufficientRole { required } => ApiError::with_detail(
            ErrorCode::InsufficientRole,
            format!("this action requires the {required} role"),
        ),
        AuthError::InsufficientScope { required } => ApiError::with_detail(
            ErrorCode::InsufficientScope,
            format!("this key needs the {required} scope"),
        ),
        AuthError::ScopeEscalation { scopes } => ApiError::with_detail(
            ErrorCode::ScopeEscalation,
            format!("you do not hold: {}", scopes.join(", ")),
        ),
        AuthError::AmbiguousCredentials => ApiError::new(ErrorCode::AmbiguousCredentials),
        AuthError::WorkspaceRequired => ApiError::new(ErrorCode::WorkspaceRequired),
        AuthError::WorkspaceMismatch => ApiError::new(ErrorCode::WorkspaceMismatch),
        AuthError::SetupComplete => ApiError::new(ErrorCode::SetupComplete),
        AuthError::Domain(domain) => ApiError::from(domain),
        AuthError::Db(db) => ApiError::from(db),
        AuthError::Internal(detail) => {
            // The text is for the log. The body says nothing about it.
            tracing::error!(detail, "an identity operation failed");
            ApiError::new(ErrorCode::InternalError)
        }
        // `AuthError` is `#[non_exhaustive]`, so a variant added in a later
        // package reaches here. Failing closed with a `500` is the only safe
        // default: an unmapped refusal must never render as a success or as a
        // weaker status than it deserves.
        other => {
            tracing::error!(error = %other, "an unmapped identity refusal reached the edge");
            ApiError::new(ErrorCode::InternalError)
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        map_auth_error(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_app::config::TrustedProxy;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::try_from(*name),
                http::HeaderValue::from_str(value),
            ) {
                map.insert(name, value);
            }
        }
        map
    }

    #[test]
    fn a_bearer_token_is_taken_and_any_other_scheme_is_named() {
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Bearer tp_live_abc")]))
                .expect("parsed")
                .as_deref(),
            Some("tp_live_abc")
        );
        // Case-insensitive, per RFC 9110.
        assert_eq!(
            bearer_token(&headers(&[("authorization", "bearer tp_live_abc")]))
                .expect("parsed")
                .as_deref(),
            Some("tp_live_abc")
        );
        assert_eq!(bearer_token(&HeaderMap::new()).expect("absent"), None);

        for wrong in ["Basic abc", "Token abc", "tp_live_abc"] {
            let rejected =
                bearer_token(&headers(&[("authorization", wrong)])).expect_err("must be refused");
            assert_eq!(rejected.code(), ErrorCode::InvalidAuthScheme, "{wrong}");
        }
        assert_eq!(
            bearer_token(&headers(&[("authorization", "Bearer   ")]))
                .expect_err("empty")
                .code(),
            ErrorCode::InvalidApiKey
        );
    }

    #[tokio::test]
    async fn a_forwarded_address_is_ignored_when_no_proxy_is_trusted() {
        // Otherwise any client picks the address its lockout counter is keyed
        // on and its API key's allowlist is checked against.
        let ctx = crate::test_support::ctx();
        assert!(ctx.config().trusted_proxies.is_empty());
        assert_eq!(
            client_ip(&headers(&[("x-forwarded-for", "203.0.113.9")]), &ctx),
            None
        );
    }

    #[tokio::test]
    async fn the_client_is_the_rightmost_entry_that_is_not_a_trusted_proxy() {
        let mut config = crate::test_support::config();
        config.trusted_proxies = vec![
            TrustedProxy::parse("10.0.0.0/8").expect("valid"),
            TrustedProxy::parse("192.168.0.0/16").expect("valid"),
        ];
        let ctx = crate::test_support::ctx_with(config);

        // A client behind two of our own proxies.
        assert_eq!(
            client_ip(
                &headers(&[("x-forwarded-for", "203.0.113.9, 10.0.0.4, 192.168.1.1")]),
                &ctx
            ),
            Some("203.0.113.9".parse().expect("valid"))
        );
        // A spoofed leftmost entry does not win — the rightmost non-proxy does.
        assert_eq!(
            client_ip(
                &headers(&[("x-forwarded-for", "1.2.3.4, 198.51.100.7, 10.0.0.4")]),
                &ctx
            ),
            Some("198.51.100.7".parse().expect("valid"))
        );
        // Every entry is a trusted proxy: we genuinely do not know.
        assert_eq!(
            client_ip(&headers(&[("x-forwarded-for", "10.0.0.4, 10.0.0.5")]), &ctx),
            None
        );
        // Garbage is skipped rather than accepted.
        assert_eq!(
            client_ip(
                &headers(&[("x-forwarded-for", "203.0.113.9, not-an-ip, 10.0.0.4")]),
                &ctx
            ),
            Some("203.0.113.9".parse().expect("valid"))
        );
    }

    #[tokio::test]
    async fn a_hostile_user_agent_is_bounded() {
        let ctx = crate::test_support::ctx();
        let long = "x".repeat(9000);
        let info = client_info(&headers(&[("user-agent", &long)]), &ctx);
        assert_eq!(
            info.user_agent.map(|value| value.len()),
            Some(MAX_USER_AGENT)
        );
    }

    #[test]
    fn every_refusal_maps_to_the_status_the_contract_promises() {
        use http::StatusCode;
        for (error, expected) in [
            (AuthError::Unauthenticated, StatusCode::UNAUTHORIZED),
            (AuthError::SessionExpired, StatusCode::UNAUTHORIZED),
            (AuthError::InvalidApiKey, StatusCode::UNAUTHORIZED),
            (AuthError::IpNotAllowed, StatusCode::UNAUTHORIZED),
            (AuthError::InvalidCredentials, StatusCode::UNAUTHORIZED),
            (
                AuthError::AccountLocked {
                    retry_after_seconds: 900,
                },
                StatusCode::LOCKED,
            ),
            (AuthError::RegistrationDisabled, StatusCode::NOT_IMPLEMENTED),
            (AuthError::SsoRequired, StatusCode::FORBIDDEN),
            (AuthError::EmailVerificationRequired, StatusCode::FORBIDDEN),
            (AuthError::EmailTaken, StatusCode::CONFLICT),
            (AuthError::TokenExpired, StatusCode::GONE),
            (AuthError::ReauthRequired, StatusCode::FORBIDDEN),
            (AuthError::NotFound, StatusCode::NOT_FOUND),
            (
                AuthError::InsufficientRole {
                    required: tp_domain::auth::Role::Admin,
                },
                StatusCode::FORBIDDEN,
            ),
            (
                AuthError::InsufficientScope {
                    required: "members:write",
                },
                StatusCode::FORBIDDEN,
            ),
            (AuthError::WorkspaceRequired, StatusCode::BAD_REQUEST),
            (AuthError::WorkspaceMismatch, StatusCode::FORBIDDEN),
            (AuthError::SetupComplete, StatusCode::GONE),
        ] {
            assert_eq!(map_auth_error(error).status(), expected);
        }
    }

    #[test]
    fn an_internal_failure_never_leaks_its_reason() {
        let rendered = map_auth_error(AuthError::Internal("the pepper is missing"));
        assert_eq!(rendered.code(), ErrorCode::InternalError);
        let body = rendered.to_problem_json();
        assert!(body.get("detail").is_none());
        assert!(!body.to_string().contains("pepper"));
    }
}
