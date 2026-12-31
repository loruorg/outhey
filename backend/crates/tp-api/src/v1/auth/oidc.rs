//! Browser redirects for OIDC. Neither provider errors nor codes are reflected
//! in the redirect back to the application.

use super::{cookie_header, mfa_cookie, session_cookies};
use crate::{ApiError, AppState, extract::Json as ReqJson, v1::members::LookupQuery};
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use http::{HeaderMap, HeaderValue, header};
use tp_app::{
    AppCtx,
    services::identity::{AuthError, IdentityService, LoginOutcome},
};
use tp_domain::auth::token::LinkToken;
use utoipa_axum::{router::OpenApiRouter, routes};

const COOKIE: &str = "tp_oidc";

pub(super) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(start))
        .routes(routes!(callback))
        .routes(routes!(start_invited))
}

fn redirect(ctx: &AppCtx, target: &str, headers: HeaderMap, cookie: &str) -> Response {
    let mut response = (headers, Redirect::to(target)).into_response();
    flow_headers(ctx, response.headers_mut(), cookie);
    response
}

fn flow_headers(ctx: &AppCtx, headers: &mut HeaderMap, cookie: &str) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    let age = if cookie.is_empty() { 0 } else { 600 };
    if let Some(value) = cookie_header(
        COOKIE,
        cookie,
        Some(age),
        ctx.config().cookies_are_secure(),
        true,
    ) {
        headers.append(header::SET_COOKIE, value);
    }
}

#[utoipa::path(
    get, path = "/auth/oidc/start", tag = "auth",
    responses((status = 303, description = "Start sign-in with the configured provider")),
)]
async fn start(State(state): State<AppState>) -> Response {
    let ctx = &state.ctx;
    match IdentityService::new(ctx.clone()).begin_oidc(None).await {
        Ok(flow) => redirect(ctx, flow.url.as_str(), HeaderMap::new(), &flow.browser),
        Err(_) => redirect(ctx, "/login?sso=unavailable", HeaderMap::new(), ""),
    }
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct Authorization {
    authorization_url: String,
}

// The browser opens this URL directly. A cross-origin redirect from a form
// would violate the site's form-action policy.
#[utoipa::path(
    post, path = "/auth/oidc/invite", tag = "auth",
    request_body = LookupQuery,
    responses((status = 200, description = "Sign in to the invited workspace", body = Authorization)),
)]
async fn start_invited(
    State(state): State<AppState>,
    ReqJson(invite): ReqJson<LookupQuery>,
) -> Result<Response, ApiError> {
    let ctx = &state.ctx;
    let flow = IdentityService::new(ctx.clone())
        .begin_oidc(Some(&invite.token))
        .await?;
    let mut response = axum::Json(Authorization {
        authorization_url: flow.url.into(),
    })
    .into_response();
    flow_headers(ctx, response.headers_mut(), &flow.browser);
    Ok(response)
}

#[derive(serde::Deserialize)]
pub(crate) struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn finish(
    ctx: &AppCtx,
    query: Callback,
    headers: &HeaderMap,
) -> Result<(LoginOutcome, Option<LinkToken>), AuthError> {
    let jar = CookieJar::from_headers(headers);
    let browser = jar.get(COOKIE).ok_or(AuthError::InvalidToken)?;
    let code = query
        .code
        .filter(|_| query.error.is_none())
        .ok_or(AuthError::InvalidToken)?;
    let state = query.state.ok_or(AuthError::InvalidToken)?;
    let client = crate::middleware::auth::client_info(headers, ctx);
    IdentityService::new(ctx.clone())
        .complete_oidc(browser.value(), &state, code, &client)
        .await
}

#[utoipa::path(
    get, path = "/auth/oidc/callback", tag = "auth",
    responses((status = 303, description = "Complete sign-in or request a second factor")),
)]
pub(crate) async fn callback(
    State(state): State<AppState>,
    Query(query): Query<Callback>,
    headers: HeaderMap,
) -> Response {
    let ctx = &state.ctx;
    let Ok((outcome, invite)) = finish(ctx, query, &headers).await else {
        return redirect(ctx, "/login?sso=failed", HeaderMap::new(), "");
    };
    let (default_target, status, cookies) = match outcome {
        LoginOutcome::Authenticated(session) => ("/app", "", session_cookies(ctx, &session)),
        LoginOutcome::MfaRequired { challenge, .. } => (
            "/login?sso=mfa",
            "?sso=mfa",
            mfa_cookie(ctx, challenge.expose()),
        ),
    };
    let invitation = invite.map(|token| format!("/invite{status}#token={}", token.expose()));
    redirect(
        ctx,
        invitation.as_deref().unwrap_or(default_target),
        cookies,
        "",
    )
}
