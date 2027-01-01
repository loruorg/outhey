//! `auth` endpoints: registration, login, second factors, session lifecycle.
//!
//! Every endpoint here is **session-only** (design-api.md §2.6, `K:—`). An API
//! key must never be able to escalate into a login, so the ones that take a
//! credential take [`Authenticated::session`] and refuse a bearer token.
//!
//! # Cookies
//!
//! A successful login sets two:
//!
//! ```text
//! Set-Cookie: tp_session=<43 chars>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=…
//! Set-Cookie: tp_csrf=<43 chars>;    Path=/;           Secure; SameSite=Lax; Max-Age=…
//! ```
//!
//! `tp_session` is `HttpOnly` because nothing in the app needs to read it and
//! script access is how an XSS becomes an account takeover. `tp_csrf` is
//! deliberately **not** `HttpOnly`: the frontend has to read it to put it in
//! `X-CSRF-Token`, which is the whole double-submit mechanism.
//!
//! `Secure` follows `TP_PUBLIC_URL`'s scheme, so a `http://localhost` install
//! works and a real deployment cannot accidentally ship a non-secure cookie.
//!
//! The headers are built by hand rather than through a cookie jar because the
//! jar's `Max-Age` setter wants a `time::Duration` and this crate has no reason
//! to take on that dependency for one field. Every value written is base64url,
//! so there is nothing to escape.
//!
//! # What the responses do not say
//!
//! `POST /auth/password/forgot` answers `202` for an address that has no
//! account, in the same shape as for one that does. `POST /auth/login` answers
//! `401 invalid_credentials` identically for an unknown account and a wrong
//! password. Both are account-enumeration defences and both are load-bearing.
//!
//! # Rate limiting, which is handler-side here and nowhere else
//!
//! Every endpoint in this module is in the `auth` class (design-api.md §3.1):
//! 10 attempts per 15 minutes per IP, 5 per account, **whichever binds first**.
//! The class is deliberately absent from the tower layer that meters the rest of
//! `/api/v1`, because it counts *failures* rather than requests. A layer runs
//! before the handler knows whether the credential was right, so it could only
//! count requests — and a user who signs in successfully ten times in a quarter
//! of an hour would be locked out for succeeding. [`AuthAttempt`] is the
//! handler-side half: `failed` counts, `succeeded` clears the account counter.
//!
//! The IP counter is never cleared by a success. One person signing in from an
//! address does not vouch for the next ten guesses from it.
//!
//! This counter is **not** the account lockout. `IdentityService`'s lockout
//! ladder is, it is consulted before the password is verified, and it refuses a
//! correct guess that arrives after a run of wrong ones. This one is the
//! per-IP and per-account ceiling, and by design it never refuses a caller who
//! got their password right.

pub(super) mod mail;
pub(crate) mod oidc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderValue, header};
use tp_app::AppCtx;
use tp_app::services::billing::BillingService;
use tp_app::services::bootstrap::{BootstrapService, BootstrapState, TokenSource};
use tp_app::services::identity::{
    CSRF_COOKIE, IdentityService, IssuedSession, LoginOutcome, MFA_COOKIE, MfaProof, ReauthProof,
    Registration, SESSION_COOKIE, SessionPrincipal,
};
use tp_app::services::notification::NotificationService;
use tp_app::services::workspace::WorkspaceService;
use tp_domain::auth::Role;
use tp_domain::error::{DomainError, FieldError, Validate, ValidationErrors};
use tp_domain::ids::{SessionId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{Json as ReqJson, ValidJson};
use crate::middleware::auth::{Authenticated, Guarded, VerificationSession};
use crate::middleware::rate_limit::{AuthAttempt, ClientAddress, enforce_for_principal};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .merge(oidc::routes())
        .routes(routes!(setup))
        .routes(routes!(options))
        .routes(routes!(select_workspace))
        .routes(routes!(register))
        .routes(routes!(login))
        .routes(routes!(login_mfa))
        .routes(routes!(logout))
        .routes(routes!(current_session))
        .routes(routes!(forgot_password))
        .routes(routes!(reset_password))
        .routes(routes!(send_email_verification))
        .routes(routes!(verify_email))
        .routes(routes!(mfa_status))
        .routes(routes!(totp_start))
        .routes(routes!(totp_confirm))
        .routes(routes!(totp_disable))
        .routes(routes!(recovery_codes))
        .routes(routes!(reauth))
        .routes(routes!(list_sessions))
        .routes(routes!(revoke_session))
        .routes(routes!(revoke_all_sessions))
        .routes(routes!(accept_invite))
}

// ── Shared representations ──────────────────────────────────────────────────

/// The `user` object (design-api.md §4.2.1).
// The bools are independent facts about an account that the API contract in
// design-api.md §4.2.1 lists as separate JSON keys. Folding them into enums
// would change the wire format to satisfy a lint.
#[allow(
    clippy::struct_excessive_bools,
    reason = "the JSON contract of §4.2.1 is the shape"
)]
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UserView {
    /// Always `"user"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: UserId,
    /// As typed.
    pub email: String,
    /// Whether the address has been proven.
    pub email_verified: bool,
    /// Display name.
    pub name: String,
    /// BCP 47-ish.
    pub locale: String,
    /// IANA zone.
    pub timezone: String,
    /// Whether a confirmed second factor is enrolled.
    pub mfa_enabled: bool,
    /// Whether password login is unavailable for this account.
    pub sso_only: bool,
    /// Gates `/system/*` only. Not an ownership of every workspace.
    pub is_instance_admin: bool,
    /// The workspace this user was last in.
    #[schema(value_type = String, format = Uuid)]
    pub last_active_workspace_id: Option<WorkspaceId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl UserView {
    /// Render a row.
    #[must_use]
    pub fn new(row: &tp_db::repo::user::UserRow, mfa_enabled: bool) -> Self {
        Self {
            object: "user",
            id: row.id,
            email: row.email.clone(),
            email_verified: row.email_verified_at.is_some(),
            name: row.name.clone(),
            locale: row.locale.clone(),
            timezone: row.timezone.clone(),
            mfa_enabled,
            sso_only: row.sso_only,
            is_instance_admin: row.is_instance_admin,
            last_active_workspace_id: row.last_active_workspace_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// One workspace as the switcher renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WorkspaceMembershipView {
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub id: WorkspaceId,
    /// Its name.
    pub name: String,
    /// Its slug.
    pub slug: String,
    /// IANA zone. The days of its reports are days in this zone.
    pub timezone: String,
    /// The caller's effective role in it.
    #[schema(value_type = String)]
    pub role: Role,
    /// When the caller last used it.
    pub last_active_at: Option<DateTime<Utc>>,
}

/// The `session_result` object (design-api.md §4.1.2).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SessionResult {
    /// Always `"session_result"`.
    pub object: &'static str,
    /// `authenticated` or `mfa_required`.
    pub status: &'static str,
    /// The account, when authenticated.
    pub user: Option<UserView>,
    /// Every workspace they belong to.
    pub workspaces: Vec<WorkspaceMembershipView>,
    /// Which one the session opens on.
    #[schema(value_type = String, format = Uuid)]
    pub active_workspace_id: Option<WorkspaceId>,
    /// Whether a second factor is still outstanding.
    pub mfa_required: bool,
    /// The user must verify their current address before they can enter a workspace.
    pub verification_required: bool,
    /// Whether this instance sells plans, so that a workspace needs one to send.
    pub billing_enabled: bool,
    /// What may be presented, when one is.
    pub mfa_methods: Vec<String>,
    /// When the session expires — the earlier of the two deadlines, which is
    /// the honest one: it is when the user will actually be asked to log in.
    pub expires_at: Option<DateTime<Utc>>,
}

/// The `session` object (design-api.md §4.1.3).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SessionView {
    /// Always `"session"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SessionId,
    /// Whose it is.
    #[schema(value_type = String, format = Uuid)]
    pub user_id: UserId,
    /// Whether this is the session making the request.
    pub current: bool,
    /// The client address.
    pub ip: Option<String>,
    /// The client user agent.
    pub user_agent: Option<String>,
    /// From a bundled IP-to-country table. No IP is sent to a third party.
    pub location_hint: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last activity.
    pub last_seen_at: DateTime<Utc>,
    /// The earlier deadline.
    pub expires_at: DateTime<Utc>,
    /// When the second factor was last satisfied.
    pub mfa_satisfied_at: Option<DateTime<Utc>>,
}

impl SessionView {
    fn new(row: &tp_db::repo::session::SessionSummary, current: bool) -> Self {
        Self {
            object: "session",
            id: row.id,
            user_id: row.user_id,
            current,
            ip: row.ip.map(|net| net.addr().to_string()),
            user_agent: row.user_agent.clone(),
            location_hint: row.location_hint.clone(),
            created_at: row.created_at,
            last_seen_at: row.last_seen_at,
            expires_at: row.idle_expires_at.min(row.absolute_expires_at),
            mfa_satisfied_at: row.mfa_satisfied_at,
        }
    }
}

// ── Cookies ─────────────────────────────────────────────────────────────────

/// Build one `Set-Cookie` value.
fn cookie_header(
    name: &str,
    value: &str,
    max_age: Option<i64>,
    secure: bool,
    http_only: bool,
) -> Option<HeaderValue> {
    let mut header = format!("{name}={value}; Path=/; SameSite=Lax");
    if http_only {
        header.push_str("; HttpOnly");
    }
    if secure {
        header.push_str("; Secure");
    }
    if let Some(seconds) = max_age {
        use std::fmt::Write as _;
        let _ = write!(header, "; Max-Age={seconds}");
    }
    HeaderValue::from_str(&header).ok()
}

/// The `Set-Cookie` headers a freshly minted session needs.
///
/// Public because a rotation that happens outside this module — a password
/// change, in `crate::v1::users` — has to re-issue the same pair, and building
/// them a second time by hand is how one of the flags eventually differs.
#[must_use]
pub fn session_cookies_for(ctx: &AppCtx, issued: &IssuedSession) -> HeaderMap {
    session_cookies(ctx, issued)
}

/// The `Set-Cookie` headers a freshly minted session needs.
fn session_cookies(ctx: &AppCtx, issued: &IssuedSession) -> HeaderMap {
    let secure = ctx.config().cookies_are_secure();
    let max_age = (issued.deadlines.effective_expires_at() - ctx.now())
        .num_seconds()
        .max(0);

    let mut headers = HeaderMap::new();
    if let Some(value) = cookie_header(
        SESSION_COOKIE,
        issued.token.expose(),
        issued.remember.then_some(max_age),
        secure,
        // Nothing in the app reads this, and script access is how an XSS
        // becomes an account takeover.
        true,
    ) {
        headers.append(header::SET_COOKIE, value);
    }
    if let Some(value) = cookie_header(
        CSRF_COOKIE,
        &issued.csrf_token,
        issued.remember.then_some(max_age),
        secure,
        // Deliberately readable: the frontend has to copy it into
        // `X-CSRF-Token`, which is the whole double-submit mechanism.
        false,
    ) {
        headers.append(header::SET_COOKIE, value);
    }
    headers
}

/// The `Set-Cookie` headers that remove every identity cookie.
fn cleared_cookies(ctx: &AppCtx) -> HeaderMap {
    let secure = ctx.config().cookies_are_secure();
    let mut headers = HeaderMap::new();
    for (name, http_only) in [
        (SESSION_COOKIE, true),
        (CSRF_COOKIE, false),
        (MFA_COOKIE, true),
    ] {
        if let Some(value) = cookie_header(name, "", Some(0), secure, http_only) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    headers
}

/// The short-lived cookie that exists only between the two login factors.
fn mfa_cookie(ctx: &AppCtx, token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(value) = cookie_header(
        MFA_COOKIE,
        token,
        Some(300),
        ctx.config().cookies_are_secure(),
        true,
    ) {
        headers.append(header::SET_COOKIE, value);
    }
    headers
}

/// Build the `session_result` a completed login returns.
async fn session_result(ctx: &AppCtx, issued: &IssuedSession) -> Result<SessionResult, ApiError> {
    session_view(
        ctx,
        &issued.principal,
        Some(issued.deadlines.effective_expires_at()),
    )
    .await
}

async fn session_view(
    ctx: &AppCtx,
    session: &SessionPrincipal,
    expires_at: Option<DateTime<Utc>>,
) -> Result<SessionResult, ApiError> {
    let identity = IdentityService::new(ctx.clone());
    let user = {
        let mut conn = tp_db::WorkspaceScope::system()
            .acquire(ctx.pool())
            .await
            .map_err(ApiError::from)?;
        tp_db::repo::user::require(&mut conn, session.user_id)
            .await
            .map_err(ApiError::from)?
    };
    let mfa_enabled = identity.has_totp(user.id).await?;
    let verification_required =
        ctx.config().security.require_email_verification && user.email_verified_at.is_none();
    let (workspaces, active_workspace_id) = if verification_required {
        (Vec::new(), None)
    } else {
        (
            WorkspaceService::new(ctx.clone())
                .list_for_session(session, 200)
                .await?,
            session.active_workspace_id,
        )
    };

    Ok(SessionResult {
        object: "session_result",
        status: "authenticated",
        user: Some(UserView::new(&user, mfa_enabled)),
        workspaces: workspaces
            .into_iter()
            .map(|(row, role, last_active_at)| WorkspaceMembershipView {
                id: row.id,
                name: row.name,
                slug: row.slug,
                timezone: row.timezone,
                role,
                last_active_at,
            })
            .collect(),
        active_workspace_id,
        verification_required,
        billing_enabled: BillingService::new(ctx.clone()).enabled(),
        mfa_required: false,
        mfa_methods: Vec::new(),
        expires_at,
    })
}

// ── First-run setup ─────────────────────────────────────────────────────────

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct SignInOptions {
    setup: &'static str,
    registration: bool,
    email: bool,
    password_login: bool,
    oidc: Option<String>,
    minimum_password_length: usize,
}

#[utoipa::path(
    get,
    path = "/auth/options",
    tag = "auth",
    responses((status = 200, description = "Account access methods", body = SignInOptions)),
)]
async fn options(State(state): State<AppState>) -> Result<Json<SignInOptions>, ApiError> {
    let ctx = &state.ctx;
    let setup = match BootstrapService::new(ctx.clone()).state().await? {
        BootstrapState::Complete => "complete",
        BootstrapState::Pending {
            source: TokenSource::NotRequired,
            ..
        } => "local",
        BootstrapState::Pending { .. } => "token",
    };
    Ok(Json(SignInOptions {
        setup,
        registration: !ctx.config().security.disable_registration
            && ctx.config().security.allow_password_login,
        oidc: ctx
            .config()
            .security
            .oidc
            .as_ref()
            .filter(|_| !ctx.config().egress.offline_mode)
            .map(|config| config.display_name.clone()),
        email: NotificationService::new(ctx.clone()).mail_configured(),
        password_login: ctx.config().security.allow_password_login,
        minimum_password_length: IdentityService::new(ctx.clone())
            .password_policy()
            .minimum_length(),
    }))
}

#[utoipa::path(
    post,
    path = "/auth/workspace/{target_workspace_id}",
    tag = "auth",
    params(("target_workspace_id" = String, Path, description = "Workspace to open")),
    responses(
        (status = 204, description = "Workspace selected"),
        (status = 404, description = "No active membership"),
    ),
)]
async fn select_workspace(
    State(state): State<AppState>,
    auth: Guarded,
    axum::extract::Path(target_workspace_id): axum::extract::Path<String>,
) -> Result<StatusCode, ApiError> {
    let session = auth.session()?;
    let target = target_workspace_id
        .parse::<WorkspaceId>()
        .map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    // The current tab can still send the previous workspace in its header.
    let tenant = WorkspaceService::new(state.ctx.clone())
        .resolve(&auth.principal, Some(target))
        .await?;
    IdentityService::new(state.ctx)
        .set_active_workspace(session, tenant.workspace_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/setup` — redeem the boot token and create the first account.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct SetupRequest {
    /// Local installations can omit the token.
    #[serde(default)]
    pub token: String,
    /// The first user's address.
    pub email: String,
    /// Their password.
    pub password: String,
    /// Their name.
    pub name: String,
    /// The first workspace's name. Defaults to `"{name}'s workspace"`.
    pub workspace_name: Option<String>,
    /// IANA zone of the user and the workspace. Defaults to the instance's.
    pub timezone: Option<String>,
}

impl std::fmt::Debug for SetupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The bootstrap token is a credential too: it is the single thing that
        // authorises creating the first admin.
        f.debug_struct("SetupRequest")
            .field("token", &"<redacted>")
            .field("email", &"<redacted>")
            .field("password", &"<redacted>")
            .field("name", &"<redacted>")
            .field("workspace_name", &self.workspace_name)
            .field("timezone", &self.timezone)
            .finish()
    }
}

impl Validate for SetupRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        check_email(&self.email, "/email", &mut errors);
        check_name(&self.name, "/name", &mut errors);
        errors.into_result()
    }
}

/// Complete first-run setup.
///
/// Available exactly once per instance. After `instance_bootstrap` exists this
/// is `410 setup_complete`, permanently, with no code path that re-enables it.
#[utoipa::path(
    post,
    path = "/auth/setup",
    tag = "auth",
    request_body = SetupRequest,
    responses(
        (status = 201, description = "The instance is set up", body = SessionResult),
        (status = 410, description = "Setup already happened"),
        (status = 422, description = "Bad token or weak password"),
    ),
)]
async fn setup(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ValidJson(body): ValidJson<SetupRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let client = crate::middleware::auth::client_info(&headers, ctx);
    // The boot token is a credential, and this endpoint mints the instance's
    // first owner. An unmetered guess at it is the worst one on the surface.
    let attempt = AuthAttempt::new(address).for_account(&body.email);
    let registered = match BootstrapService::new(ctx.clone())
        .complete(
            &body.token,
            Registration {
                email: body.email,
                password: body.password,
                name: body.name,
                workspace_name: body.workspace_name,
                timezone: body.timezone,
            },
            &client,
        )
        .await
    {
        Ok(registered) => registered,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;

    mail::verify_new_user(ctx, &registered).await;
    let result = session_result(ctx, &registered.session).await?;
    Ok((
        StatusCode::CREATED,
        session_cookies(ctx, &registered.session),
        Json(result),
    ))
}

// ── Registration ────────────────────────────────────────────────────────────

/// `POST /auth/register`.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct RegisterRequest {
    /// The address.
    pub email: String,
    /// The password. Length is the only composition rule.
    pub password: String,
    /// The display name.
    pub name: String,
    /// The first workspace's name.
    pub workspace_name: Option<String>,
    /// IANA zone of the user and the workspace. Defaults to the instance's.
    pub timezone: Option<String>,
    /// When present, also joins that workspace.
    pub invite_token: Option<String>,
}

impl std::fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `invite_token` grants workspace membership on presentation, so it is
        // withheld on the same grounds as the password.
        f.debug_struct("RegisterRequest")
            .field("email", &"<redacted>")
            .field("password", &"<redacted>")
            .field("name", &"<redacted>")
            .field("workspace_name", &self.workspace_name)
            .field("timezone", &self.timezone)
            .field("invite_token", &presence(self.invite_token.as_deref()))
            .finish()
    }
}

impl Validate for RegisterRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        check_email(&self.email, "/email", &mut errors);
        check_name(&self.name, "/name", &mut errors);
        errors.into_result()
    }
}

/// Create an account.
///
/// `501 signup_disabled` when `TP_DISABLE_REGISTRATION` is set, which is the
/// **default**: a self-hosted instance reachable from the internet with open
/// signup is a public mail relay waiting to happen. Invitations are unaffected.
#[utoipa::path(
    post,
    path = "/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "Registered and logged in", body = SessionResult),
        (status = 409, description = "That address is already registered"),
        (status = 422, description = "Weak password or invalid field"),
        (status = 501, description = "Registration is disabled on this instance"),
    ),
)]
async fn register(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ValidJson(body): ValidJson<RegisterRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let client = crate::middleware::auth::client_info(&headers, ctx);
    // Each account sends a mail to an address that the caller chose, so an accepted sign-up counts
    // as much as a refused one.
    AuthAttempt::new(address).spend(ctx).await?;
    // `409 email_taken` is an enumeration oracle — it is returned only for an
    // address that already has an account — so it is counted as an attempt.
    // `501 signup_disabled` is not: it is the same answer for every address, and
    // charging for it would let anyone lock out an arbitrary address on an
    // instance where registration is closed. `AuthError::is_failed_attempt`
    // draws that line.
    let attempt = AuthAttempt::new(None).for_account(&body.email);
    let registration = Registration {
        email: body.email,
        password: body.password,
        name: body.name,
        workspace_name: body.workspace_name,
        timezone: body.timezone,
    };
    let identity = IdentityService::new(ctx.clone());
    let result = if let Some(token) = body.invite_token {
        identity
            .register_invited(registration, &client, &token)
            .await
    } else {
        identity.register(registration, &client).await
    };
    let registered = match result {
        Ok(registered) => registered,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;

    mail::verify_new_user(ctx, &registered).await;
    let result = session_result(ctx, &registered.session).await?;
    Ok((
        StatusCode::CREATED,
        session_cookies(ctx, &registered.session),
        Json(result),
    ))
}

// ── Login ───────────────────────────────────────────────────────────────────

/// `POST /auth/login`.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    /// The address.
    pub email: String,
    /// The password.
    pub password: String,
    /// Default `true`. `false` gives a short server-side deadline as well as a
    /// browser-session cookie — a cookie the browser forgets would otherwise
    /// leave a usable row behind for a fortnight.
    #[serde(default = "default_true")]
    pub remember: bool,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &"<redacted>")
            .field("password", &"<redacted>")
            .field("remember", &self.remember)
            .finish()
    }
}

const fn default_true() -> bool {
    true
}

/// Verify a password.
///
/// `401 invalid_credentials` is returned identically, and in the same time
/// envelope, for an unknown account and a wrong password: the unknown path
/// verifies against a dummy Argon2id hash of the same shape.
#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authenticated, or a second factor is needed", body = SessionResult),
        (status = 401, description = "Those credentials are not valid"),
        (status = 403, description = "Single sign-on is required"),
        (status = 423, description = "Too many failed attempts"),
    ),
)]
async fn login(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ReqJson(body): ReqJson<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let client = crate::middleware::auth::client_info(&headers, ctx);
    let attempt = AuthAttempt::new(address).for_account(&body.email);
    let outcome = match IdentityService::new(ctx.clone())
        .login(&body.email, &body.password, body.remember, &client)
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };

    match outcome {
        LoginOutcome::Authenticated(issued) => {
            // The whole point of counting failures rather than requests: this
            // caller proved the password, so the account's failed attempts are
            // forgotten instead of standing between them and their next login.
            attempt.succeeded(ctx).await;
            let result = session_result(ctx, &issued).await?;
            Ok((StatusCode::OK, session_cookies(ctx, &issued), Json(result)))
        }
        // Deliberately **not** cleared here. The password was right, but the
        // login is not finished, and clearing now would give somebody who knows
        // the password an unlimited run at the second factor: each wrong code
        // costs one attempt, and re-running `login` would refund it.
        LoginOutcome::MfaRequired {
            challenge,
            expires_at,
            methods,
        } => Ok((
            StatusCode::OK,
            mfa_cookie(ctx, challenge.expose()),
            Json(SessionResult {
                object: "session_result",
                status: "mfa_required",
                user: None,
                workspaces: Vec::new(),
                active_workspace_id: None,
                mfa_required: true,
                verification_required: false,
                billing_enabled: false,
                mfa_methods: methods.into_iter().map(str::to_owned).collect(),
                expires_at: Some(expires_at),
            }),
        )),
    }
}

/// `POST /auth/login/mfa`.
///
/// Hand-written `Debug`, as [`ProofRequest`]: `code` and `recovery_code` are
/// live second factors. `challenge` is withheld too — it is the bearer token
/// that stands in for the `tp_mfa` cookie, so printing it would hand over the
/// half-completed login it identifies.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct MfaRequest {
    /// A TOTP code.
    pub code: Option<String>,
    /// One of the ten recovery codes.
    pub recovery_code: Option<String>,
    /// The challenge, for a client that cannot use the `tp_mfa` cookie.
    pub challenge: Option<String>,
}

impl std::fmt::Debug for MfaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRequest")
            .field("code", &presence(self.code.as_deref()))
            .field("recovery_code", &presence(self.recovery_code.as_deref()))
            .field("challenge", &presence(self.challenge.as_deref()))
            .finish()
    }
}

impl MfaRequest {
    fn proof(&self) -> Result<MfaProof, ApiError> {
        match (&self.code, &self.recovery_code) {
            (Some(code), None) => Ok(MfaProof::Totp(code.clone())),
            (None, Some(code)) => Ok(MfaProof::RecoveryCode(code.clone())),
            (Some(_), Some(_)) => Err(ApiError::new(ErrorCode::ConflictingParameters)),
            (None, None) => Err(ApiError::validation(vec![FieldError::new(
                "/code",
                "required",
                "a code or a recovery_code is required",
            )])),
        }
    }
}

/// Present the second factor.
#[utoipa::path(
    post,
    path = "/auth/login/mfa",
    tag = "auth",
    request_body = MfaRequest,
    responses(
        (status = 200, description = "Authenticated", body = SessionResult),
        (status = 401, description = "That code is not valid"),
        (status = 410, description = "The challenge expired"),
    ),
)]
async fn login_mfa(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ReqJson(body): ReqJson<MfaRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let challenge = body
        .challenge
        .clone()
        .or_else(|| {
            CookieJar::from_headers(&headers)
                .get(MFA_COOKIE)
                .map(|cookie| cookie.value().to_owned())
        })
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthenticated))?;
    let client = crate::middleware::auth::client_info(&headers, ctx);

    // Keyed on the address alone: the challenge names an account, but reading
    // which one costs a query we would then have to make for every wrong code,
    // and inventing an account subject from a token we have not verified would
    // let a caller spend somebody else's allowance. The per-IP ceiling is the
    // one that binds a code-guessing run, which comes from one place.
    let attempt = AuthAttempt::new(address);
    let outcome = match IdentityService::new(ctx.clone())
        .complete_mfa(&challenge, &body.proof()?, &client)
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    let LoginOutcome::Authenticated(issued) = outcome else {
        // `complete_mfa` only ever returns `Authenticated`; a second challenge
        // would mean a factor that needs a factor.
        return Err(ApiError::new(ErrorCode::InternalError));
    };
    // Now the login is finished, and the account this whole exchange was for is
    // finally known, so the counter the first factor left standing is cleared.
    attempt
        .for_account(&issued.principal.user_email)
        .succeeded(ctx)
        .await;

    let result = session_result(ctx, &issued).await?;
    Ok((StatusCode::OK, session_cookies(ctx, &issued), Json(result)))
}

/// End this session.
#[utoipa::path(
    post,
    path = "/auth/logout",
    tag = "auth",
    responses((status = 204, description = "Signed out")),
)]
async fn logout(
    State(state): State<AppState>,
    VerificationSession(auth): VerificationSession,
) -> Result<impl IntoResponse, ApiError> {
    let session = auth.session()?;
    IdentityService::new(state.ctx.clone())
        .logout(session.session_id, session.user_id)
        .await?;
    Ok((StatusCode::NO_CONTENT, cleared_cookies(&state.ctx)))
}

/// What this session is.
#[utoipa::path(
    get,
    path = "/auth/session",
    tag = "auth",
    responses(
        (status = 200, description = "The current session", body = SessionResult),
        (status = 401, description = "Not signed in"),
    ),
)]
async fn current_session(
    State(state): State<AppState>,
    VerificationSession(auth): VerificationSession,
) -> Result<Json<SessionResult>, ApiError> {
    let ctx = &state.ctx;
    // The per-workspace and per-API-key dimensions, which only exist once the
    // principal has been verified. The layer that meters `/api/v1` runs before
    // the `Authenticated` extractor, so all it can key on is the address; a
    // pre-auth layer keyed on a *claimed* workspace would let any caller spend
    // somebody else's allowance by naming them. The IP dimension has already
    // been counted for this request and is not passed again.
    enforce_for_principal(ctx, tp_db::counters::RateClass::Read, &auth.principal).await?;
    Ok(Json(session_view(ctx, auth.session()?, None).await?))
}

// ── Password reset ──────────────────────────────────────────────────────────

/// `POST /auth/password/forgot`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ForgotRequest {
    /// The address to send a link to.
    pub email: String,
}

/// Reset and verification links are sent to the account email only.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AcceptedResponse {
    /// Always `"accepted"`.
    pub object: &'static str,
    /// Always null for account mail.
    pub link: Option<String>,
}

/// Begin a password reset. Always `202`.
#[utoipa::path(
    post,
    path = "/auth/password/forgot",
    tag = "auth",
    request_body = ForgotRequest,
    responses((status = 202, description = "Accepted, whether or not that address has an account. `link` is always null here", body = AcceptedResponse)),
)]
async fn forgot_password(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ReqJson(body): ReqJson<ForgotRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let client = crate::middleware::auth::client_info(&headers, ctx);
    // The one endpoint in the class with no failure to count: it answers `202`
    // for an address with no account in exactly the same shape as for one that
    // has, which is the enumeration defence, so the handler never learns of a
    // failure either. Left unmetered it is an unmetered way to make this
    // instance send mail to an address of the caller's choosing, so every
    // request is counted here rather than every failure.
    AuthAttempt::new(address)
        .for_account(&body.email)
        .spend(ctx)
        .await?;
    // Neither the response nor the provider's latency should disclose
    // whether an account exists.
    if NotificationService::new(ctx.clone()).mail_configured()
        && let Some((user, token)) = IdentityService::new(ctx.clone())
            .request_password_reset(&body.email, &client)
            .await?
    {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if mail::Purpose::Reset
                .send(&ctx, &user.email, &token)
                .await
                .is_err()
            {
                tracing::warn!(user_id = %user.id.as_uuid(), "Cannot send password reset. Check the mail service.");
            }
        });
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(AcceptedResponse {
            object: "accepted",
            link: None,
        }),
    ))
}

/// `POST /auth/password/reset`.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct ResetRequest {
    /// The token from the link.
    pub token: String,
    /// The new password.
    pub password: String,
}

impl std::fmt::Debug for ResetRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Both fields are credentials: the token is a live account takeover
        // until it is spent, and the password is the account itself.
        f.debug_struct("ResetRequest")
            .field("token", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Finish a password reset. Ends every session the account had.
#[utoipa::path(
    post,
    path = "/auth/password/reset",
    tag = "auth",
    request_body = ResetRequest,
    responses(
        (status = 204, description = "The password was changed"),
        (status = 410, description = "That link expired"),
        (status = 422, description = "Weak password or a spent link"),
    ),
)]
async fn reset_password(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    headers: HeaderMap,
    ReqJson(body): ReqJson<ResetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let client = crate::middleware::auth::client_info(&headers, ctx);
    // Keyed on the address alone: a reset link names its account, but the
    // account is only knowable by looking the token up, and a guessed token
    // names nothing. A run of guesses comes from somewhere, which is what the
    // per-IP ceiling counts.
    let attempt = AuthAttempt::new(address);
    if let Err(error) = IdentityService::new(ctx.clone())
        .reset_password(&body.token, &body.password, &client)
        .await
    {
        return Err(attempt.failed(ctx, error).await);
    }
    Ok((StatusCode::NO_CONTENT, cleared_cookies(ctx)))
}

// ── Email verification ──────────────────────────────────────────────────────

/// Send a verification link to the caller's own address.
#[utoipa::path(
    post,
    path = "/auth/email/verify/send",
    tag = "auth",
    responses(
        (status = 202, description = "A link was issued", body = AcceptedResponse),
        (status = 429, description = "Too many links in a short time"),
    ),
)]
async fn send_email_verification(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    VerificationSession(auth): VerificationSession,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    // The address is not proven, so a loop over this one is a mail bomb signed by this instance.
    AuthAttempt::new(address)
        .for_account(&format!("verify:{}", session.user_id.as_uuid()))
        .spend(ctx)
        .await?;
    let (user, token) = IdentityService::new(ctx.clone())
        .send_email_verification(session.user_id, &auth.client)
        .await?;
    mail::Purpose::Verify.send(ctx, &user.email, &token).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(AcceptedResponse {
            object: "accepted",
            link: None,
        }),
    ))
}

/// `POST /auth/email/verify`.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct VerifyEmailRequest {
    /// The token from the link.
    pub token: String,
}

impl std::fmt::Debug for VerifyEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyEmailRequest")
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Prove an address.
#[utoipa::path(
    post,
    path = "/auth/email/verify",
    tag = "auth",
    request_body = VerifyEmailRequest,
    responses(
        (status = 204, description = "The address is verified"),
        (status = 410, description = "That link expired"),
    ),
)]
async fn verify_email(
    State(state): State<AppState>,
    ReqJson(body): ReqJson<VerifyEmailRequest>,
) -> Result<StatusCode, ApiError> {
    IdentityService::new(state.ctx.clone())
        .verify_email(&body.token)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Second factors ──────────────────────────────────────────────────────────

/// Whether a second factor is on, and how much recovery budget is left.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MfaStatusResponse {
    /// Always `"mfa_status"`.
    pub object: &'static str,
    /// Whether a confirmed, enabled TOTP factor exists.
    pub enabled: bool,
    /// How many codes in the current batch are still unspent.
    ///
    /// The count only — never a code, and never a hash. This is the number a
    /// settings screen needs in order to say "2 left" rather than inventing a
    /// figure or staying silent while a user runs out.
    pub recovery_codes_remaining: usize,
    /// Whether the caller's **active workspace** demands a fresh second factor
    /// for its sensitive operations, or `null` when the caller has no active
    /// workspace and there is therefore no policy to report.
    ///
    /// This is a *workspace* fact on a *user* response, and it is here because
    /// of what its absence caused. `Tenant::require_fresh_mfa` returns `Ok(())`
    /// outright when this is false, so a user could enrol TOTP, look at a
    /// settings screen full of second-factor affordances, and reasonably
    /// conclude that member writes, API-key writes and billing changes were now
    /// protected — when the workspace had never turned the switch on and
    /// nothing on the screen said so. `enabled` answers "do I have a second
    /// factor"; this answers "is it actually demanded of me anywhere", and only
    /// the pair is honest.
    ///
    /// `null` rather than `false` for the workspace-less case on purpose:
    /// "there is no policy here" and "the policy is off" are different
    /// statements, and collapsing them would put a definite claim on a screen
    /// where none is warranted.
    pub workspace_requires_mfa: Option<bool>,
}

/// Report the account's second-factor state.
///
/// This exists because [`IdentityService::recovery_codes_remaining`] was
/// complete and reachable from nowhere: a whole-tree grep found its definition
/// and no caller. The count is the one piece of MFA state a client cannot
/// derive — `mfa_enabled` rides on the user object, but "how many recovery
/// codes are left" has no other source, so a screen that wanted it had to
/// either fabricate it or omit it.
#[utoipa::path(
    get,
    path = "/auth/mfa",
    tag = "auth",
    responses(
        (status = 200, description = "The second-factor state", body = MfaStatusResponse),
        (status = 401, description = "Not signed in"),
    ),
)]
async fn mfa_status(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<MfaStatusResponse>, ApiError> {
    let ctx = &state.ctx;
    enforce_for_principal(ctx, tp_db::counters::RateClass::Read, &auth.principal).await?;
    // An API key is not a person: recovery codes belong to the human who minted
    // the key, not to the key. `session()` refuses a key rather than reporting
    // its minter's second factor to whoever holds it.
    let session = auth.session()?;
    let identity = IdentityService::new(ctx.clone());
    // Resolved rather than extracted: this route is `Authenticated`, not
    // `Scoped`, because a user between workspaces must still be able to read
    // their own second-factor state. So the workspace is best-effort — an
    // `Err` here is `WorkspaceRequired` (no active workspace), which is the
    // `None` case and not a failure of this request. The tenant carries
    // `preferences` already, so this costs no extra query beyond the resolve
    // that every scoped route on the instance performs anyway.
    let workspace_requires_mfa = WorkspaceService::new(ctx.clone())
        .resolve(&auth.principal, None)
        .await
        .ok()
        .map(|tenant| tenant.preferences.require_mfa);
    Ok(Json(MfaStatusResponse {
        object: "mfa_status",
        enabled: identity.has_totp(session.user_id).await?,
        recovery_codes_remaining: identity.recovery_codes_remaining(session.user_id).await?,
        workspace_requires_mfa,
    }))
}

/// What an enrolment hands back so a client can render a QR code.
///
/// `Debug` is written by hand, not derived. Both fields are the live seed —
/// `otpauth_uri` embeds the same base32 in its `secret=` parameter — and a
/// derived `Debug` puts them one `tracing` call or one `dbg!`-shaped mistake
/// away from the log stream. The seed is meant to cross the wire exactly once,
/// to the enrolling user, and never to be written down by this process.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct TotpStartResponse {
    /// Always `"totp_enrolment"`.
    pub object: &'static str,
    /// The base32 seed, for manual entry.
    pub secret: String,
    /// The URI an authenticator app scans. We render no image; the frontend
    /// draws the QR from this (design-backend.md §11.5).
    pub otpauth_uri: String,
}

impl std::fmt::Debug for TotpStartResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not even a length: the seed is a fixed 160 bits, so a length is a
        // constant that only advertises what was withheld.
        f.debug_struct("TotpStartResponse")
            .field("object", &self.object)
            .field("secret", &"<redacted>")
            .field("otpauth_uri", &"<redacted>")
            .finish()
    }
}

/// Begin a TOTP enrolment. The factor is inert until a code confirms it.
#[utoipa::path(
    post,
    path = "/auth/mfa/totp/start",
    tag = "auth",
    responses(
        (status = 200, description = "An enrolment was started", body = TotpStartResponse),
        (status = 409, description = "A second factor is already enrolled"),
    ),
)]
async fn totp_start(
    State(state): State<AppState>,
    auth: Guarded,
) -> Result<Json<TotpStartResponse>, ApiError> {
    // The only MFA route with nothing metering it. It mints 160 bits of entropy
    // and inserts a pending `user_mfa_factor` row on every call, and a pending
    // row is not covered by `user_mfa_factor_one_active_totp` — that index only
    // constrains *confirmed* rows. So an unmetered caller could accumulate
    // pending factors without bound. `find_pending_totp` takes the newest, so
    // the enrolment still behaves; the cost is rows, which is why this is the
    // `Write` class and not an `AuthAttempt` (nothing here is a guess).
    enforce_for_principal(
        &state.ctx,
        tp_db::counters::RateClass::Write,
        &auth.principal,
    )
    .await?;
    let session = auth.session()?;
    let enrolment = IdentityService::new(state.ctx.clone())
        .totp_start(session.user_id, "outhey")
        .await?;
    Ok(Json(TotpStartResponse {
        object: "totp_enrolment",
        secret: enrolment.secret_base32,
        otpauth_uri: enrolment.otpauth_uri,
    }))
}

/// `POST /auth/mfa/totp/confirm`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct TotpConfirmRequest {
    /// The code the authenticator is showing.
    pub code: String,
}

/// The one-time list of recovery codes.
///
/// `Debug` is written by hand for the same reason as [`TotpStartResponse`]:
/// these are single-use passwords in cleartext, and the only copy the user will
/// ever be shown. The count is safe to print and is the one part worth having
/// in a log, because "how much recovery budget was issued" is an operational
/// question; the codes themselves are not.
#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct RecoveryCodesResponse {
    /// Always `"recovery_codes"`.
    pub object: &'static str,
    /// Shown exactly once. There is no endpoint that reveals them again.
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for RecoveryCodesResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryCodesResponse")
            .field("object", &self.object)
            .field(
                "recovery_codes",
                &format_args!("<{} redacted>", self.recovery_codes.len()),
            )
            .finish()
    }
}

/// Confirm an enrolment and receive the first batch of recovery codes.
#[utoipa::path(
    post,
    path = "/auth/mfa/totp/confirm",
    tag = "auth",
    request_body = TotpConfirmRequest,
    responses(
        (status = 200, description = "Enrolled", body = RecoveryCodesResponse),
        (status = 401, description = "That code is not valid"),
    ),
)]
async fn totp_confirm(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    auth: Guarded,
    ReqJson(body): ReqJson<TotpConfirmRequest>,
) -> Result<Json<RecoveryCodesResponse>, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    // "MFA verify" is in the `auth` class, and a six-digit code is guessable in
    // a way a password is not.
    let attempt = AuthAttempt::new(address).for_account(&session.user_email);
    let codes = match IdentityService::new(ctx.clone())
        .totp_confirm(session.user_id, &body.code, &auth.client)
        .await
    {
        Ok(codes) => codes,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;
    Ok(Json(RecoveryCodesResponse {
        object: "recovery_codes",
        recovery_codes: codes,
    }))
}

/// A proof of identity for a step-up: a password, a code, or a recovery code.
///
/// Hand-written `Debug`: every field is a live credential. What is safe, and
/// genuinely useful when diagnosing a rejected step-up, is *which* of the three
/// the caller offered — that is the branch [`Self::proof`] takes — so the impl
/// prints the shape of the request and never its contents.
#[derive(Default, serde::Deserialize, utoipa::ToSchema)]
pub struct ProofRequest {
    /// The account password.
    pub password: Option<String>,
    /// A TOTP code.
    pub code: Option<String>,
    /// A recovery code.
    pub recovery_code: Option<String>,
}

impl std::fmt::Debug for ProofRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofRequest")
            .field("password", &presence(self.password.as_deref()))
            .field("code", &presence(self.code.as_deref()))
            .field("recovery_code", &presence(self.recovery_code.as_deref()))
            .finish()
    }
}

/// Whether an optional credential was supplied, without saying what it was.
///
/// The one fact about a credential that is safe to log. Shared by the two
/// request types on this surface that carry secrets.
const fn presence(value: Option<&str>) -> &'static str {
    if value.is_some() {
        "<supplied>"
    } else {
        "<absent>"
    }
}

impl ProofRequest {
    fn proof(&self) -> Result<ReauthProof, ApiError> {
        match (&self.password, &self.code, &self.recovery_code) {
            (Some(password), None, None) => Ok(ReauthProof::Password(password.clone())),
            (None, Some(code), None) => Ok(ReauthProof::Mfa(MfaProof::Totp(code.clone()))),
            (None, None, Some(code)) => Ok(ReauthProof::Mfa(MfaProof::RecoveryCode(code.clone()))),
            (None, None, None) => Err(ApiError::validation(vec![FieldError::new(
                "/password",
                "required",
                "a password, a code or a recovery_code is required",
            )])),
            _ => Err(ApiError::new(ErrorCode::ConflictingParameters)),
        }
    }
}

/// Turn the second factor off.
#[utoipa::path(
    delete,
    path = "/auth/mfa/totp",
    tag = "auth",
    request_body = ProofRequest,
    responses(
        (status = 204, description = "Disabled"),
        (status = 401, description = "That proof is not valid"),
        (status = 404, description = "No factor is enrolled"),
    ),
)]
async fn totp_disable(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    auth: Guarded,
    ReqJson(body): ReqJson<ProofRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    let attempt = AuthAttempt::new(address).for_account(&session.user_email);
    if let Err(error) = IdentityService::new(ctx.clone())
        .totp_disable(session, &body.proof()?, &auth.client)
        .await
    {
        return Err(attempt.failed(ctx, error).await);
    }
    attempt.succeeded(ctx).await;
    // Every session ended, this one included: an MFA change is what somebody
    // does when they think they have been compromised.
    Ok((StatusCode::NO_CONTENT, cleared_cookies(&state.ctx)))
}

/// Issue a fresh batch of recovery codes, superseding the old one.
#[utoipa::path(
    post,
    path = "/auth/mfa/recovery_codes",
    tag = "auth",
    request_body = ProofRequest,
    responses(
        (status = 200, description = "A new batch", body = RecoveryCodesResponse),
        (status = 401, description = "That proof is not valid"),
    ),
)]
async fn recovery_codes(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    auth: Guarded,
    ReqJson(body): ReqJson<ProofRequest>,
) -> Result<Json<RecoveryCodesResponse>, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    let attempt = AuthAttempt::new(address).for_account(&session.user_email);
    let codes = match IdentityService::new(ctx.clone())
        .regenerate_recovery_codes(session, &body.proof()?)
        .await
    {
        Ok(codes) => codes,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;
    Ok(Json(RecoveryCodesResponse {
        object: "recovery_codes",
        recovery_codes: codes,
    }))
}

/// When a step-up window closes.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReauthResponse {
    /// Always `"reauth"`.
    pub object: &'static str,
    /// Fifteen minutes out.
    pub elevated_until: DateTime<Utc>,
}

/// Re-authenticate, opening a fifteen-minute step-up window.
#[utoipa::path(
    post,
    path = "/auth/reauth",
    tag = "auth",
    request_body = ProofRequest,
    responses(
        (status = 200, description = "Elevated", body = ReauthResponse),
        (status = 401, description = "That proof is not valid"),
    ),
)]
async fn reauth(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    auth: Guarded,
    ReqJson(body): ReqJson<ProofRequest>,
) -> Result<Json<ReauthResponse>, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    // A step-up takes the same password an attacker on a stolen cookie would be
    // guessing, so it is metered like a login.
    let attempt = AuthAttempt::new(address).for_account(&session.user_email);
    let until = match IdentityService::new(ctx.clone())
        .reauth(session, &body.proof()?)
        .await
    {
        Ok(until) => until,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;
    Ok(Json(ReauthResponse {
        object: "reauth",
        elevated_until: until,
    }))
}

// ── Session management ──────────────────────────────────────────────────────

/// A list of sessions.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SessionListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<SessionView>,
}

/// The devices this account is signed in on.
#[utoipa::path(
    get,
    path = "/auth/sessions",
    tag = "auth",
    responses((status = 200, description = "Live sessions", body = SessionListResponse)),
)]
async fn list_sessions(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<SessionListResponse>, ApiError> {
    enforce_for_principal(
        &state.ctx,
        tp_db::counters::RateClass::Read,
        &auth.principal,
    )
    .await?;
    let session = auth.session()?;
    let rows = IdentityService::new(state.ctx.clone())
        .list_sessions(session.user_id, 200)
        .await?;
    Ok(Json(SessionListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| SessionView::new(row, row.id == session.session_id))
            .collect(),
    }))
}

/// Sign one device out.
#[utoipa::path(
    delete,
    path = "/auth/sessions/{id}",
    tag = "auth",
    params(("id" = String, Path, description = "The session id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such session"),
    ),
)]
async fn revoke_session(
    State(state): State<AppState>,
    auth: Guarded,
    axum::extract::Path(id): axum::extract::Path<SessionId>,
) -> Result<StatusCode, ApiError> {
    let session = auth.session()?;
    IdentityService::new(state.ctx.clone())
        .revoke_session(session.user_id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/sessions/revoke_all`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RevokeAllRequest {
    /// Keep the session making the request. Default `true`.
    #[serde(default = "default_true")]
    pub keep_current: bool,
}

/// How many sessions ended.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RevokedResponse {
    /// Always `"revoked"`.
    pub object: &'static str,
    /// The count, because the UI tells the user the number.
    pub revoked: u64,
}

/// Sign out everywhere.
#[utoipa::path(
    post,
    path = "/auth/sessions/revoke_all",
    tag = "auth",
    request_body = RevokeAllRequest,
    responses((status = 200, description = "Sessions ended", body = RevokedResponse)),
)]
async fn revoke_all_sessions(
    State(state): State<AppState>,
    auth: Guarded,
    ReqJson(body): ReqJson<RevokeAllRequest>,
) -> Result<impl IntoResponse, ApiError> {
    enforce_for_principal(
        &state.ctx,
        tp_db::counters::RateClass::Write,
        &auth.principal,
    )
    .await?;
    let session = auth.session()?;
    let keep = body.keep_current.then_some(session.session_id);
    let revoked = IdentityService::new(state.ctx.clone())
        .logout_all(session.user_id, keep)
        .await?;

    let headers = if body.keep_current {
        HeaderMap::new()
    } else {
        cleared_cookies(&state.ctx)
    };
    Ok((
        StatusCode::OK,
        headers,
        Json(RevokedResponse {
            object: "revoked",
            revoked,
        }),
    ))
}

// ── Invitations ─────────────────────────────────────────────────────────────

/// `POST /auth/invites/accept`.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct AcceptInviteRequest {
    /// The token from the link.
    pub token: String,
}

impl std::fmt::Debug for AcceptInviteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptInviteRequest")
            .field("token", &"<redacted>")
            .finish()
    }
}

/// What joining produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AcceptInviteResponse {
    /// Always `"membership"`.
    pub object: &'static str,
    /// The workspace joined.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The role granted.
    #[schema(value_type = String)]
    pub role: Role,
}

/// Join a workspace with an invitation, as a signed-in user.
///
/// The address must match the one the invitation was sent to. An invitation is
/// addressed to a person, and letting somebody else redeem it would make a
/// leaked link a membership.
#[utoipa::path(
    post,
    path = "/auth/invites/accept",
    tag = "auth",
    request_body = AcceptInviteRequest,
    responses(
        (status = 200, description = "Joined", body = AcceptInviteResponse),
        (status = 409, description = "Already used, already a member, or a different address"),
        (status = 410, description = "That invitation expired"),
    ),
)]
async fn accept_invite(
    State(state): State<AppState>,
    ClientAddress(address): ClientAddress,
    VerificationSession(auth): VerificationSession,
    ReqJson(body): ReqJson<AcceptInviteRequest>,
) -> Result<Json<AcceptInviteResponse>, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    // An invitation token is a bearer credential for a membership, so guessing
    // at one is metered like guessing at a password.
    let attempt = AuthAttempt::new(address).for_account(&session.user_email);
    let (workspace_id, role) = match WorkspaceService::new(ctx.clone())
        .accept_invite(
            &body.token,
            session.user_id,
            &session.user_email,
            &auth.client,
        )
        .await
    {
        Ok(joined) => joined,
        Err(error) => return Err(attempt.failed(ctx, error).await),
    };
    attempt.succeeded(ctx).await;
    IdentityService::new(ctx.clone())
        .set_active_workspace(session, workspace_id)
        .await?;
    Ok(Json(AcceptInviteResponse {
        object: "membership",
        workspace_id,
        role,
    }))
}

// ── Shared validation ───────────────────────────────────────────────────────

/// The shape check every address field shares.
///
/// Deliberately not RFC 5322 in full: a pattern that accepts every legal
/// address accepts things no mail server will, and one that rejects the odd
/// legal address rejects a real user. This is the intersection everyone agrees
/// on, and the real proof is the verification link.
pub(crate) fn check_email(value: &str, pointer: &str, errors: &mut ValidationErrors) {
    let trimmed = value.trim();
    let shaped = !trimmed.chars().any(char::is_whitespace)
        && trimmed.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !local.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        });
    if !shaped {
        errors.push(FieldError::new(
            pointer,
            "invalid_email",
            "that does not look like an email address",
        ));
    }
    if trimmed.len() > 254 {
        errors.push(FieldError::new(
            pointer,
            "too_long",
            "an email address may be at most 254 characters",
        ));
    }
}

/// 1–120 characters after trimming.
pub(crate) fn check_name(value: &str, pointer: &str, errors: &mut ValidationErrors) {
    let length = value.trim().chars().count();
    if length == 0 {
        errors.push(FieldError::new(pointer, "required", "a name is required"));
    } else if length > 120 {
        errors.push(FieldError::new(
            pointer,
            "too_long",
            "a name may be at most 120 characters",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_domain::auth::token::SessionToken;

    fn ctx() -> AppCtx {
        crate::test_support::ctx()
    }

    fn issued_on(ctx: &AppCtx, seconds: i64) -> IssuedSession {
        let token = SessionToken::generate().expect("entropy");
        let now = ctx.now();
        IssuedSession {
            remember: true,
            csrf_token: IdentityService::new(ctx.clone()).csrf_token(token.expose()),
            principal: tp_app::services::identity::SessionPrincipal {
                session_id: SessionId::new(),
                user_id: UserId::new(),
                user_name: "Ana".to_owned(),
                user_email: "ana@example.com".to_owned(),
                is_instance_admin: false,
                active_workspace_id: None,
                mfa_satisfied_at: None,
                elevated_until: None,
            },
            token,
            deadlines: tp_domain::auth::session::Deadlines {
                idle_expires_at: now + chrono::Duration::seconds(seconds),
                absolute_expires_at: now + chrono::Duration::days(30),
            },
        }
    }

    fn cookies(headers: &HeaderMap) -> Vec<String> {
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_owned)
            .collect()
    }

    fn find<'a>(set: &'a [String], name: &str) -> &'a str {
        set.iter()
            .find(|value| value.starts_with(&format!("{name}=")))
            .map_or_else(|| panic!("{name} was not set"), String::as_str)
    }

    #[tokio::test]
    async fn browser_session_cookies_expire_on_close() {
        let ctx = ctx();
        let mut issued = issued_on(&ctx, 3600);
        issued.remember = false;
        let set = cookies(&session_cookies(&ctx, &issued));
        assert_eq!(set.len(), 2);
        assert!(set.iter().all(|cookie| !cookie.contains("Max-Age")));
    }

    #[tokio::test]
    async fn the_session_cookie_is_http_only_and_the_csrf_cookie_is_not() {
        // `tp_session` is unreadable by script, because an XSS that can read it
        // is an account takeover. `tp_csrf` must be readable, because the
        // frontend has to copy it into `X-CSRF-Token` — that is the mechanism.
        let ctx = ctx();
        let issued = issued_on(&ctx, 3600);
        let set = cookies(&session_cookies(&ctx, &issued));
        assert_eq!(
            set.len(),
            2,
            "both cookies are set, not one overwriting the other"
        );

        let session = find(&set, SESSION_COOKIE);
        assert!(session.contains("HttpOnly"));
        assert!(session.contains("SameSite=Lax"));
        assert!(session.contains("Path=/"));
        assert!(session.contains(issued.token.expose()));

        let csrf = find(&set, CSRF_COOKIE);
        assert!(!csrf.contains("HttpOnly"));
        assert!(csrf.contains(&issued.csrf_token));
    }

    #[tokio::test]
    async fn the_secure_flag_follows_the_public_url_scheme() {
        // A `http://localhost` install has to work; a real deployment must not
        // ship a cookie without `Secure`.
        let plain = ctx();
        assert!(!plain.config().cookies_are_secure());
        let set = cookies(&session_cookies(&plain, &issued_on(&plain, 3600)));
        assert!(!find(&set, SESSION_COOKIE).contains("Secure"));

        let mut config = crate::test_support::config();
        config.public_url = "https://mail.acme.example".parse().expect("valid url");
        let tls = crate::test_support::ctx_with(config);
        let set = cookies(&session_cookies(&tls, &issued_on(&tls, 3600)));
        assert!(find(&set, SESSION_COOKIE).contains("Secure"));
    }

    #[tokio::test]
    async fn the_cookie_lifetime_matches_the_earlier_deadline() {
        let ctx = ctx();
        let set = cookies(&session_cookies(&ctx, &issued_on(&ctx, 7200)));
        assert!(find(&set, SESSION_COOKIE).contains("Max-Age=7200"));
        assert!(find(&set, CSRF_COOKIE).contains("Max-Age=7200"));
    }

    #[tokio::test]
    async fn logging_out_clears_every_identity_cookie() {
        let set = cookies(&cleared_cookies(&ctx()));
        assert_eq!(set.len(), 3);
        for name in [SESSION_COOKIE, CSRF_COOKIE, MFA_COOKIE] {
            let cookie = find(&set, name);
            assert!(cookie.contains("Max-Age=0"), "{name} was not expired");
            assert!(
                cookie.starts_with(&format!("{name}=;")),
                "{name} kept a value"
            );
        }
    }

    #[tokio::test]
    async fn the_challenge_cookie_is_short_lived_and_unreadable() {
        let set = cookies(&mfa_cookie(&ctx(), "challenge-token"));
        let cookie = find(&set, MFA_COOKIE);
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Max-Age=300"));
    }

    #[test]
    fn a_login_defaults_to_being_remembered() {
        let parsed: LoginRequest =
            serde_json::from_str(r#"{"email":"a@b.co","password":"x"}"#).expect("parses");
        assert!(parsed.remember);
        let explicit: LoginRequest =
            serde_json::from_str(r#"{"email":"a@b.co","password":"x","remember":false}"#)
                .expect("parses");
        assert!(!explicit.remember);
    }

    #[test]
    fn a_second_factor_needs_exactly_one_proof() {
        assert!(
            MfaRequest {
                code: Some("123456".to_owned()),
                recovery_code: None,
                challenge: None,
            }
            .proof()
            .is_ok()
        );
        assert!(
            MfaRequest {
                code: None,
                recovery_code: Some("ABCDE-FGHJK".to_owned()),
                challenge: None,
            }
            .proof()
            .is_ok()
        );
        assert_eq!(
            MfaRequest {
                code: None,
                recovery_code: None,
                challenge: None,
            }
            .proof()
            .expect_err("none")
            .code(),
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            MfaRequest {
                code: Some("123456".to_owned()),
                recovery_code: Some("ABCDE-FGHJK".to_owned()),
                challenge: None,
            }
            .proof()
            .expect_err("both")
            .code(),
            ErrorCode::ConflictingParameters
        );
    }

    #[test]
    fn a_step_up_proof_needs_exactly_one_of_three() {
        assert!(
            ProofRequest {
                password: Some("x".to_owned()),
                ..ProofRequest::default()
            }
            .proof()
            .is_ok()
        );
        assert!(ProofRequest::default().proof().is_err());
        assert_eq!(
            ProofRequest {
                password: Some("x".to_owned()),
                code: Some("123456".to_owned()),
                recovery_code: None,
            }
            .proof()
            .expect_err("two")
            .code(),
            ErrorCode::ConflictingParameters
        );
    }

    #[test]
    fn registration_validates_what_it_can_without_a_database() {
        let bad = RegisterRequest {
            email: "not-an-address".to_owned(),
            password: "irrelevant".to_owned(),
            name: "  ".to_owned(),
            workspace_name: None,
            timezone: None,
            invite_token: None,
        };
        let errors = bad.validate().expect_err("invalid");
        let pointers: Vec<_> = errors
            .field_errors()
            .iter()
            .filter_map(|error| error.pointer.clone())
            .collect();
        assert!(pointers.contains(&"/email".to_owned()));
        assert!(pointers.contains(&"/name".to_owned()));

        let good = RegisterRequest {
            email: "ana@acme.example".to_owned(),
            password: "bicycle harbour lantern".to_owned(),
            name: "Ana Rocha".to_owned(),
            workspace_name: None,
            timezone: None,
            invite_token: None,
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn the_email_check_accepts_real_addresses_and_refuses_obvious_rubbish() {
        for good in [
            "ana@acme.example",
            "ana+tag@acme.co.uk",
            "a@b.co",
            "ana.rocha@mail.acme.example",
        ] {
            let mut errors = ValidationErrors::default();
            check_email(good, "/email", &mut errors);
            assert!(errors.is_empty(), "{good} was refused");
        }
        for bad in [
            "",
            "ana",
            "ana@",
            "@acme.example",
            "ana@acme",
            "ana @acme.co",
        ] {
            let mut errors = ValidationErrors::default();
            check_email(bad, "/email", &mut errors);
            assert!(!errors.is_empty(), "{bad} was accepted");
        }
    }

    /// A label, one type's rendered `Debug`, and the strings it must not
    /// contain.
    ///
    /// Each sentinel is deliberately distinctive so that a substring search
    /// cannot pass by accident.
    fn credential_debug_cases() -> Vec<(&'static str, String, Vec<&'static str>)> {
        const SEED: &str = "JBSWY3DPEHPK3PXP";
        const RECOVERY: &str = "ABCDE-FGHJK";

        vec![
            (
                "TotpStartResponse",
                format!(
                    "{:?}",
                    TotpStartResponse {
                        object: "totp_enrolment",
                        secret: SEED.to_owned(),
                        // The URI embeds the seed; both must go.
                        otpauth_uri: format!("otpauth://totp/outhey:ana?secret={SEED}"),
                    }
                ),
                vec![SEED],
            ),
            (
                "RecoveryCodesResponse",
                format!(
                    "{:?}",
                    RecoveryCodesResponse {
                        object: "recovery_codes",
                        recovery_codes: vec![RECOVERY.to_owned(), "KLMNP-QRSTV".to_owned()],
                    }
                ),
                vec![RECOVERY, "KLMNP-QRSTV"],
            ),
        ]
    }

    /// The request half of [`credential_debug_cases`].
    fn credential_debug_cases_requests() -> Vec<(&'static str, String, Vec<&'static str>)> {
        const PASSWORD: &str = "correct-horse-battery-staple";
        const TOKEN: &str = "tok-a1b2c3d4-live";
        const CODE: &str = "492017";
        const RECOVERY: &str = "ABCDE-FGHJK";

        vec![
            (
                "ProofRequest",
                format!(
                    "{:?}",
                    ProofRequest {
                        password: Some(PASSWORD.to_owned()),
                        code: Some(CODE.to_owned()),
                        recovery_code: Some(RECOVERY.to_owned()),
                    }
                ),
                vec![PASSWORD, CODE, RECOVERY],
            ),
            (
                "MfaRequest",
                format!(
                    "{:?}",
                    MfaRequest {
                        code: Some(CODE.to_owned()),
                        recovery_code: Some(RECOVERY.to_owned()),
                        challenge: Some(TOKEN.to_owned()),
                    }
                ),
                vec![CODE, RECOVERY, TOKEN],
            ),
            (
                "SetupRequest",
                format!(
                    "{:?}",
                    SetupRequest {
                        token: TOKEN.to_owned(),
                        email: "ana@example.com".to_owned(),
                        password: PASSWORD.to_owned(),
                        name: "Ana".to_owned(),
                        workspace_name: None,
                        timezone: None,
                    }
                ),
                vec![TOKEN, PASSWORD],
            ),
            (
                "RegisterRequest",
                format!(
                    "{:?}",
                    RegisterRequest {
                        email: "ana@example.com".to_owned(),
                        password: PASSWORD.to_owned(),
                        name: "Ana".to_owned(),
                        workspace_name: None,
                        timezone: None,
                        invite_token: Some(TOKEN.to_owned()),
                    }
                ),
                vec![PASSWORD, TOKEN],
            ),
            (
                "LoginRequest",
                format!(
                    "{:?}",
                    LoginRequest {
                        email: "ana@example.com".to_owned(),
                        password: PASSWORD.to_owned(),
                        remember: true,
                    }
                ),
                vec![PASSWORD],
            ),
            (
                "ResetRequest",
                format!(
                    "{:?}",
                    ResetRequest {
                        token: TOKEN.to_owned(),
                        password: PASSWORD.to_owned(),
                    }
                ),
                vec![TOKEN, PASSWORD],
            ),
            (
                "VerifyEmailRequest",
                format!(
                    "{:?}",
                    VerifyEmailRequest {
                        token: TOKEN.to_owned()
                    }
                ),
                vec![TOKEN],
            ),
        ]
    }

    /// No credential on this surface may survive its own `Debug` impl.
    ///
    /// This exists because a `#[derive(Debug)]` over a live OAuth
    /// authorization code shipped on this surface once. A derive is the default
    /// and the leak, so the gate has to be a test rather than a convention:
    /// anyone adding a secret-bearing type here and reaching for
    /// `#[derive(Debug)]` fails this, and the fix is a hand-written impl.
    #[test]
    fn no_debug_impl_on_this_surface_prints_a_credential() {
        let cases = credential_debug_cases()
            .into_iter()
            .chain(credential_debug_cases_requests());
        for (label, rendered, forbidden) in cases {
            for secret in forbidden {
                assert!(
                    !rendered.contains(secret),
                    "{label}'s Debug leaked a credential: {rendered}"
                );
            }
        }
    }
}
