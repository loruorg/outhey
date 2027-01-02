//! Login, sessions, second factors, credential lifecycle.
//!
//! The layer that turns the pure decisions in `tp_domain::auth` and the queries
//! in `tp_db::repo::{user, session, api_key}` into the eight or so use cases the
//! HTTP edge calls. Nothing here parses a header or writes a cookie; nothing
//! here decides what a strong password is or how long a lockout lasts.
//!
//! # Three invariants this module exists to hold
//!
//! 1. **A login always inserts a new session row.** There is no promotion of a
//!    pre-authentication row, so a fixated session id can never become an
//!    authenticated one (design-ops-security.md §10.3.3).
//! 2. **Argon2id never runs on the async runtime, and never unbounded.** Every
//!    hash and verify goes through [`spawn_hash`]/[`spawn_verify`], which take a
//!    permit from a process-wide semaphore first. At 19 MiB a call, 200
//!    concurrent logins is 3.8 GB resident — a trivially available denial of
//!    service against a self-hosted box.
//! 3. **An unknown account costs the same as a wrong password.** The unknown
//!    path verifies against [`tp_db::repo::user::dummy_hash`], so the response
//!    time does not answer "does this address have an account".
//!
//! # Which scope each flow runs under, and why
//!
//! Authentication happens before a workspace exists, so it runs on
//! [`tp_db::WorkspaceScope::system`] — `session_self`, `app_user_self`,
//! `user_mfa_factor_self`, `mfa_challenge_authn` and the token tables all admit
//! `tp_is_system()`, and `login_lockout` is registered in `rls_exempt_table`
//! because it is keyed on a submitted address that may match no user at all.
//!
//! Anything that touches a tenant — creating the first workspace, accepting an
//! invitation — switches to [`tp_db::WorkspaceScope::authorized`] the moment the
//! workspace id is known, because `workspace`, `member` and `workspace_preference`
//! have no `tp_is_system()` clause. That is deliberate on the schema's part: no
//! background job has business writing a membership.

pub mod oidc;

use std::net::IpAddr;
use std::sync::OnceLock;

use chrono::{DateTime, Duration, Utc};
use secrecy::ExposeSecret as _;
use sqlx::PgConnection;
use tokio::sync::Semaphore;
use tp_db::repo::session::{
    AuthenticatedSession, ClientKind, MfaFactorRow, NewSession, Pepper, SessionSummary,
};
use tp_db::repo::user::{LoginAttempt, UserRow};
use tp_db::repo::{api_key, session as session_repo, user as user_repo};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::auth::lockout::{Policy as LockoutPolicy, SubjectKind};
use tp_domain::auth::password::Policy as PasswordPolicy;
use tp_domain::auth::session::{
    Deadlines, ELEVATION_WINDOW, Lifetime, RevocationReason, RotationReason,
};
use tp_domain::auth::token::{ApiKeyToken, LinkToken, SessionToken};
use tp_domain::auth::totp::{Algorithm, Totp};
use tp_domain::auth::{Role, session as session_rules};
use tp_domain::error::DomainError;
use tp_domain::ids::{ApiKeyId, RequestId, SessionId, UserId, WorkspaceGroupId, WorkspaceId};

use crate::AppCtx;
use crate::services::audit::{self, RequestMeta};
use crate::services::workspace::WorkspaceService;

/// The cookie carrying the session token.
pub const SESSION_COOKIE: &str = "tp_session";
/// The cookie carrying the double-submit CSRF token.
pub const CSRF_COOKIE: &str = "tp_csrf";
/// The short-lived cookie that exists only between the two login factors.
pub const MFA_COOKIE: &str = "tp_mfa";

/// How long a second-factor challenge lives (design-api.md §4.1.2).
pub const MFA_CHALLENGE_TTL: Duration = Duration::minutes(5);
/// Wrong codes allowed against one challenge before it is spent.
pub const MFA_MAX_ATTEMPTS: i32 = 5;
/// How long a password-reset link lives.
pub const RESET_TOKEN_TTL: Duration = Duration::hours(1);
/// How long an email-verification link lives.
pub const VERIFY_TOKEN_TTL: Duration = Duration::hours(24);
/// How many recovery codes a batch contains.
pub const RECOVERY_CODE_COUNT: usize = 10;
/// Characters per recovery-code group; a code is two groups joined by a dash.
const RECOVERY_GROUP: usize = 5;

/// The HKDF label for the CSRF key. Distinct from the session pepper's, so a
/// session token and a CSRF token are not interchangeable.
const CSRF_INFO: &[u8] = b"csrf";

// ── Argon2id admission control ──────────────────────────────────────────────

/// Concurrent Argon2id calls this process permits.
///
/// One per core, floored at two. The parameters are `m=19456 KiB`, so the
/// ceiling is roughly 19 MiB × cores of transient resident memory — bounded,
/// and bounded by something proportional to the hardware rather than to how
/// many clients decided to log in at once.
fn password_permits() -> &'static Semaphore {
    static PERMITS: OnceLock<Semaphore> = OnceLock::new();
    PERMITS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
        Semaphore::new(cores.max(2))
    })
}

/// Hash a password off the runtime, under a permit.
async fn spawn_hash(password: String) -> Result<String, AuthError> {
    let permit = password_permits()
        .acquire()
        .await
        .map_err(|_| AuthError::Internal("the password limiter closed"))?;
    let hashed = tokio::task::spawn_blocking(move || user_repo::hash_password(&password))
        .await
        .map_err(|_| AuthError::Internal("the hashing task failed"))?;
    drop(permit);
    hashed.map_err(|_| AuthError::Internal("the password could not be hashed"))
}

/// Verify a password off the runtime, under a permit.
///
/// A malformed stored hash is `false`, not an error: an account whose hash
/// column was corrupted must fail to log in, not return a 500 that says so.
///
/// An account with no stored hash accepts no password. It still costs one full
/// verification, so the response time does not show which accounts have one.
async fn spawn_verify(password: String, stored: Option<String>) -> Result<bool, AuthError> {
    let permit = password_permits()
        .acquire()
        .await
        .map_err(|_| AuthError::Internal("the password limiter closed"))?;
    let verdict = tokio::task::spawn_blocking(move || {
        let hash = stored.as_deref().unwrap_or_else(|| user_repo::dummy_hash());
        let matches = user_repo::verify_password(&password, hash).unwrap_or(false);
        stored.is_some() && matches
    })
    .await
    .map_err(|_| AuthError::Internal("the verification task failed"))?;
    drop(permit);
    Ok(verdict)
}

// ── Errors ──────────────────────────────────────────────────────────────────

/// Everything the identity and tenancy services can refuse with.
///
/// One enum for both services, because the HTTP edge needs exactly one
/// `From<…> for ApiError` and because the refusals genuinely overlap: an invite
/// acceptance is an authentication event *and* a membership change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// A request field is invalid.
    #[error("{0}")]
    Domain(#[from] DomainError),
    /// Wrong password, unknown account, or an account that cannot hold a
    /// session. All three, identically.
    #[error("those credentials are not valid")]
    InvalidCredentials,
    /// Too many failures. Carries what `Retry-After` should say.
    #[error("that account is locked")]
    AccountLocked {
        /// Seconds until the lock lifts.
        retry_after_seconds: u64,
    },
    /// Public self-signup is closed on this instance.
    #[error("registration is disabled")]
    RegistrationDisabled,
    /// Password login is not available for this account or instance.
    #[error("single sign-on is required")]
    SsoRequired,
    /// Workspace access requires proof of this account’s email address.
    #[error("verify your email address to open the workspace")]
    EmailVerificationRequired,
    /// The address is already registered.
    #[error("that email address is already in use")]
    EmailTaken,
    /// No credential presented.
    #[error("authentication is required")]
    Unauthenticated,
    /// The session existed and has expired.
    #[error("the session has expired")]
    SessionExpired,
    /// Unknown, malformed, revoked or expired key.
    #[error("that API key is not valid")]
    InvalidApiKey,
    /// The key was presented from outside its allowlist.
    #[error("that key may not be used from this address")]
    IpNotAllowed,
    /// A link token that has passed its expiry.
    #[error("that link has expired")]
    TokenExpired,
    /// A link token that never existed, or has been spent.
    #[error("that link is not valid")]
    InvalidToken,
    /// A sensitive action outside the step-up window.
    #[error("re-authentication is required")]
    ReauthRequired,
    /// The thing does not exist, or the caller may not see it — deliberately
    /// the same answer.
    #[error("not found")]
    NotFound,
    /// A uniqueness or state rule refused the change.
    #[error("{0}")]
    Conflict(&'static str),
    /// The caller's role is too low. Names the role they would need.
    #[error("your role does not permit this")]
    InsufficientRole {
        /// The weakest role that would have been allowed.
        required: Role,
    },
    /// The key lacks a scope.
    #[error("that key is missing a required scope")]
    InsufficientScope {
        /// The scope the route needs.
        required: &'static str,
    },
    /// An attempt to mint a key with a scope the caller does not hold.
    #[error("a key cannot be given a scope you do not hold")]
    ScopeEscalation {
        /// The offending scopes, so the body can name them.
        scopes: Vec<String>,
    },
    /// Two credentials were presented at once.
    #[error("two credentials were presented")]
    AmbiguousCredentials,
    /// A workspace must be selected and was not.
    #[error("a workspace must be selected")]
    WorkspaceRequired,
    /// `X-Workspace-Id` disagreed with a workspace-bound key.
    #[error("that key belongs to a different workspace")]
    WorkspaceMismatch,
    /// First-run setup has already happened. Permanent.
    #[error("setup is already complete")]
    SetupComplete,
    /// Something failed that the caller cannot act on. The text is for the log,
    /// never for the response body.
    #[error("{0}")]
    Internal(&'static str),
}

impl AuthError {
    /// The OS CSPRNG refused. Its own constructor so the call sites read.
    fn entropy() -> Self {
        Self::Internal("the operating system could not supply random bytes")
    }

    /// Is this refusal a **failed attempt at a credential**?
    ///
    /// The `auth` rate-limit class counts failures rather than requests
    /// (design-api.md §3.1), and "failure" there means a guess: a wrong
    /// password, a spent reset link, an invitation token that names nothing, an
    /// address already taken. Those are the events an attacker generates, and
    /// the only ones worth spending an allowance on.
    ///
    /// Everything else answers `false`, and the distinction is load-bearing in
    /// both directions:
    ///
    /// - A `422` from a malformed body and a `501` from an instance with
    ///   registration closed are not guesses. Counting them would let a client
    ///   with a broken retry loop lock out the address it is trying to use, and
    ///   would let anyone lock out an *arbitrary* address on a closed instance
    ///   by posting rubbish at `/auth/register`.
    /// - A `500` or a database failure is our fault, not the caller's. Charging
    ///   a caller for our outage turns a degraded instance into a locked one.
    /// - `ReauthRequired`, `InsufficientRole` and the scope refusals happen to
    ///   callers who already authenticated. They are authorization answers, and
    ///   the request that produced them was not a guess at anything.
    ///
    /// `SsoRequired` counts: it is returned only for an address that exists, so
    /// an unmetered one is an account-enumeration oracle.
    #[must_use]
    pub const fn is_failed_attempt(&self) -> bool {
        match self {
            Self::InvalidCredentials
            | Self::AccountLocked { .. }
            | Self::SsoRequired
            | Self::EmailTaken
            | Self::Unauthenticated
            | Self::SessionExpired
            | Self::InvalidApiKey
            | Self::IpNotAllowed
            | Self::TokenExpired
            | Self::InvalidToken => true,
            // Our fault, the instance's configuration, or an answer to a caller
            // who had already proved who they were.
            Self::Db(_)
            | Self::Domain(_)
            | Self::RegistrationDisabled
            | Self::EmailVerificationRequired
            | Self::ReauthRequired
            | Self::NotFound
            | Self::Conflict(_)
            | Self::InsufficientRole { .. }
            | Self::InsufficientScope { .. }
            | Self::ScopeEscalation { .. }
            | Self::AmbiguousCredentials
            | Self::WorkspaceRequired
            | Self::WorkspaceMismatch
            | Self::SetupComplete
            | Self::Internal(_) => false,
            // Deliberately no wildcard. `AuthError` is `#[non_exhaustive]` for
            // callers outside this crate, but inside it a new variant must stop
            // the build here rather than default into one answer or the other:
            // silently uncounted is an unmetered guess, and silently counted is
            // a lockout nobody decided on.
        }
    }
}

/// `tx.commit()` hands back a bare `sqlx::Error`, and a commit failure is a
/// database failure like any other.
impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        Self::Db(DbError::from(error))
    }
}

// ── Principals ──────────────────────────────────────────────────────────────

/// A caller authenticated by a session cookie.
#[derive(Debug, Clone)]
pub struct SessionPrincipal {
    /// The session row.
    pub session_id: SessionId,
    /// Whose it is.
    pub user_id: UserId,
    /// Their display name, for the audit log's actor label.
    pub user_name: String,
    /// Their address.
    pub user_email: String,
    /// Gates `/system/*`. Never anything workspace-scoped: an instance admin is
    /// not an owner of every workspace.
    pub is_instance_admin: bool,
    /// The workspace this tab last selected. Advisory; authorization is re-read
    /// per request and never trusted from here.
    pub active_workspace_id: Option<WorkspaceId>,
    /// When the second factor was last satisfied.
    pub mfa_satisfied_at: Option<DateTime<Utc>>,
    /// The step-up window.
    pub elevated_until: Option<DateTime<Utc>>,
}

impl SessionPrincipal {
    /// Is the second factor fresh enough for a sensitive action?
    #[must_use]
    pub fn mfa_is_fresh(&self, now: DateTime<Utc>) -> bool {
        session_rules::mfa_is_fresh(self.mfa_satisfied_at, now)
    }

    /// Is this session inside its step-up window?
    #[must_use]
    pub fn is_elevated(&self, now: DateTime<Utc>) -> bool {
        session_rules::is_elevated(self.elevated_until, now)
    }
}

/// A caller authenticated by an API key.
#[derive(Debug, Clone)]
pub struct ApiKeyPrincipal {
    /// The key row.
    pub key_id: ApiKeyId,
    /// The Crockford id, for the audit log.
    pub public_id: String,
    /// Set for a workspace-bound key.
    pub workspace_id: Option<WorkspaceId>,
    /// Set for a group-bound (agency) key.
    pub workspace_group_id: Option<WorkspaceGroupId>,
    /// The granted scope names, as stored.
    pub scopes: Vec<String>,
    /// The creator's role at creation. The `∩` in `scopes ∩ role`.
    pub granted_role: Role,
    /// Who minted it.
    pub created_by_user_id: Option<UserId>,
}

/// Either credential.
#[derive(Debug, Clone)]
pub enum Principal {
    /// A logged-in human.
    Session(Box<SessionPrincipal>),
    /// A programmatic caller.
    ApiKey(Box<ApiKeyPrincipal>),
}

impl Principal {
    /// The `tp_db` actor this principal acts as.
    #[must_use]
    pub fn actor(&self) -> Actor {
        match self {
            Self::Session(session) => Actor::User(session.user_id),
            Self::ApiKey(key) => Actor::ApiKey(key.key_id),
        }
    }

    /// The user behind the request, when there is one. A key created by a user
    /// who has since been removed still names them, which is what the audit log
    /// wants.
    #[must_use]
    pub fn user_id(&self) -> Option<UserId> {
        match self {
            Self::Session(session) => Some(session.user_id),
            Self::ApiKey(key) => key.created_by_user_id,
        }
    }

    /// A human-readable label for the audit log.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Session(session) => session.user_email.clone(),
            Self::ApiKey(key) => format!("api key {}", key.public_id),
        }
    }

    /// The session, when this is one.
    #[must_use]
    pub fn as_session(&self) -> Option<&SessionPrincipal> {
        match self {
            Self::Session(session) => Some(session),
            Self::ApiKey(_) => None,
        }
    }

    /// The key, when this is one.
    #[must_use]
    pub fn as_api_key(&self) -> Option<&ApiKeyPrincipal> {
        match self {
            Self::ApiKey(key) => Some(key),
            Self::Session(_) => None,
        }
    }

    /// Refuse a session-only endpoint to a key.
    ///
    /// design-api.md §2.6: an API key must never be able to escalate into a
    /// login, so `/auth/*`, `/users/me/password`, ownership transfer and
    /// workspace deletion are session-only.
    pub fn require_session(&self) -> Result<&SessionPrincipal, AuthError> {
        self.as_session().ok_or(AuthError::Unauthenticated)
    }
}

/// What a request tells the service about its client.
#[derive(Debug, Clone, Default)]
pub struct ClientInfo {
    /// Resolved through `TP_TRUSTED_PROXIES`.
    pub ip: Option<IpAddr>,
    /// The user agent, truncated by the caller.
    pub user_agent: Option<String>,
    /// Browser, CLI or mobile.
    pub client_kind: ClientKind,
    /// For the audit entry and the `login_attempt` row.
    pub request_id: Option<RequestId>,
}

impl ClientInfo {
    /// The audit metadata this client implies.
    #[must_use]
    pub fn meta(&self) -> RequestMeta {
        RequestMeta {
            request_id: self.request_id,
            ip: self.ip,
            user_agent: self.user_agent.clone(),
        }
    }

    fn ip_net(&self) -> Option<sqlx::types::ipnet::IpNet> {
        self.ip.map(audit::host_net)
    }

    fn subject_ip(&self) -> Option<String> {
        self.ip.map(|ip| ip.to_string())
    }
}

/// A minted session, in the form the edge turns into cookies.
#[derive(Debug, Clone)]
pub struct IssuedSession {
    /// The value for `tp_session`. Never logged.
    pub token: SessionToken,
    /// The value for `tp_csrf`, derived from the token.
    pub csrf_token: String,
    /// The authenticated principal the new row describes.
    pub principal: SessionPrincipal,
    /// Both deadlines, so the edge can set `Max-Age` from the earlier one.
    pub deadlines: Deadlines,
    /// False for a browser-session cookie with no persistent expiration.
    pub remember: bool,
}

/// What `POST /auth/login` produced.
#[derive(Debug, Clone)]
pub enum LoginOutcome {
    /// Fully authenticated.
    Authenticated(Box<IssuedSession>),
    /// The password was right and a second factor is enrolled.
    MfaRequired {
        /// The value for the short-lived `tp_mfa` cookie.
        challenge: LinkToken,
        /// When it stops working.
        expires_at: DateTime<Utc>,
        /// What the user may present.
        methods: Vec<&'static str>,
    },
}

/// What an enrolment hands the client so it can render a QR code.
#[derive(Debug, Clone)]
pub struct TotpEnrolment {
    /// The base32 seed, for manual entry.
    pub secret_base32: String,
    /// The `otpauth://` URI the app scans. We render no image
    /// (design-backend.md §11.5) — the frontend draws the QR from this.
    pub otpauth_uri: String,
}

/// A registration request, already shape-validated by the edge.
#[derive(Debug, Clone)]
pub struct Registration {
    /// As typed.
    pub email: String,
    /// Plaintext, hashed here and never stored.
    pub password: String,
    /// Display name.
    pub name: String,
    /// Defaults to `"{name}'s workspace"`.
    pub workspace_name: Option<String>,
    /// The IANA zone of the browser, for the user and the first workspace. An
    /// unknown one gives way to the instance's default: the person did not type
    /// it and cannot correct it here.
    pub timezone: Option<String>,
}

enum Enrollment<'a> {
    Public,
    Bootstrap,
    Invitation {
        row: &'a tp_db::repo::workspace::invite::InviteRow,
        token: &'a str,
    },
}

/// What registration produced.
#[derive(Debug, Clone)]
pub struct Registered {
    /// The new account.
    pub user: UserRow,
    /// Their first workspace.
    pub workspace_id: WorkspaceId,
    /// The session they are logged in with.
    pub session: IssuedSession,
    /// The verification link's token, when the instance sends one.
    pub verification_token: Option<LinkToken>,
}

/// The second factor a client presented.
#[derive(Debug, Clone)]
pub enum MfaProof {
    /// A TOTP code.
    Totp(String),
    /// One of the ten recovery codes.
    RecoveryCode(String),
}

/// The proof a step-up asks for.
#[derive(Debug, Clone)]
pub enum ReauthProof {
    /// The account password.
    Password(String),
    /// A second-factor code, for an account that has one.
    Mfa(MfaProof),
}

// ── The service ─────────────────────────────────────────────────────────────

/// Identity use cases, over one [`AppCtx`].
#[derive(Debug, Clone)]
pub struct IdentityService {
    ctx: AppCtx,
}

impl IdentityService {
    /// Build one. Cheap — the context is an `Arc`.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The context, for callers that need the clock or the config.
    #[must_use]
    pub fn ctx(&self) -> &AppCtx {
        &self.ctx
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// The active master key: the highest-versioned entry, which is the one
    /// that encrypts. Older versions still decrypt, which is what makes a key
    /// rotation a rollout rather than an outage.
    fn master_key(&self) -> (u32, &str) {
        self.ctx
            .config()
            .security
            .encryption_keys
            .iter()
            .max_by_key(|key| key.version)
            .map_or((0, ""), |key| (key.version, key.material.expose_secret()))
    }

    /// The material for the version a stored envelope names.
    ///
    /// `key_id` is the column value: `v2` for anything the envelope wrote, and
    /// the bare `2` for rows sealed by the identity slice's own seal. Both are
    /// accepted, because both are in databases.
    ///
    /// Falls back to the active key when the column is absent or names a
    /// version this process does not hold. Neither can happen on a healthy
    /// instance — boot refuses a keyring missing a version that ciphertext
    /// still references — and guessing the active key merely reproduces the
    /// open failure the caller would get anyway, opaquely, rather than adding a
    /// second way to fail.
    fn key_material_for(&self, key_id: Option<&str>) -> &str {
        let named = key_id
            .and_then(|value| {
                value
                    .trim()
                    .strip_prefix('v')
                    .unwrap_or(value)
                    .parse::<u32>()
                    .ok()
            })
            .and_then(|version| {
                self.ctx
                    .config()
                    .security
                    .encryption_keys
                    .iter()
                    .find(|key| key.version == version)
            });
        named.map_or_else(|| self.master_key().1, |key| key.material.expose_secret())
    }

    /// The session pepper. `HMAC-SHA256(pepper, token)` is what the column
    /// stores, so a `pg_dump` yields no usable session (design-schema.md C-13).
    fn session_pepper(&self) -> Pepper {
        Pepper::for_sessions(self.master_key().1.as_bytes())
    }

    fn csrf_pepper(&self) -> Pepper {
        Pepper::derive(self.master_key().1.as_bytes(), CSRF_INFO)
    }

    /// The configured session lifetimes.
    fn lifetime(&self) -> Lifetime {
        let security = &self.ctx.config().security;
        Lifetime {
            idle: Duration::from_std(security.session_idle_timeout)
                .unwrap_or_else(|_| Duration::days(7)),
            absolute: Duration::from_std(security.session_absolute_timeout)
                .unwrap_or_else(|_| Duration::days(30)),
        }
    }

    /// The configured lockout ladder.
    #[must_use]
    pub fn lockout_policy(&self) -> LockoutPolicy {
        let security = &self.ctx.config().security;
        LockoutPolicy {
            max_attempts: security.login_max_attempts,
            window: Duration::from_std(security.login_attempt_window)
                .unwrap_or_else(|_| Duration::minutes(15)),
            base_duration: Duration::from_std(security.login_lockout_duration)
                .unwrap_or_else(|_| Duration::minutes(15)),
            max_duration: Duration::hours(24),
        }
    }

    /// The configured password policy.
    #[must_use]
    pub fn password_policy(&self) -> PasswordPolicy {
        let security = &self.ctx.config().security;
        PasswordPolicy::new(security.password_min_length, security.password_breach_check)
    }

    // ── CSRF ────────────────────────────────────────────────────────────────

    /// The CSRF token for a session token.
    ///
    /// Derived rather than stored, and derived from the **session token** rather
    /// than minted independently. That makes the double-submit check strictly
    /// stronger than the classic form: a token lifted from one session does not
    /// validate against another, and there is no third row to keep in step.
    /// The value still travels in `tp_csrf` and comes back in `X-CSRF-Token`,
    /// exactly as design-api.md §2.1 describes.
    #[must_use]
    pub fn csrf_token(&self, session_token: &str) -> String {
        self.csrf_pepper().digest_b64(session_token.as_bytes())
    }

    /// Constant-time comparison of a presented CSRF token against the one this
    /// session token implies.
    #[must_use]
    pub fn csrf_matches(&self, session_token: &str, presented: &str) -> bool {
        self.csrf_pepper()
            .digest_matches(session_token.as_bytes(), presented)
    }

    // ── Authentication ──────────────────────────────────────────────────────

    /// Resolve a session cookie into a principal.
    ///
    /// One indexed probe on the peppered digest, joined to the user — the join
    /// design-backend.md §11.2 argues is free because the request was going to
    /// hit Postgres anyway. Also renews the idle deadline, at most once every
    /// five minutes per session.
    pub async fn authenticate_session(
        &self,
        presented: &str,
    ) -> Result<SessionPrincipal, AuthError> {
        let (session, pending) = self.session_for_verification(presented).await?;
        if pending {
            return Err(AuthError::EmailVerificationRequired);
        }
        Ok(session)
    }

    /// Read the current session for verification or logout. All other
    /// operations must use [`Self::authenticate_session`].
    pub async fn session_for_verification(
        &self,
        presented: &str,
    ) -> Result<(SessionPrincipal, bool), AuthError> {
        // A malformed cookie costs no query.
        let token = SessionToken::parse(presented).ok_or(AuthError::Unauthenticated)?;
        let digest = self.session_pepper().digest(token.as_bytes());
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let found = session_repo::find_by_token_digest(&mut tx, &digest).await?;
        let Some(row) = found else {
            tx.rollback().await.ok();
            return Err(AuthError::Unauthenticated);
        };

        // Revoked, expired, suspended, mid-deletion: all refusals, and the
        // caller distinguishes only "expired" from "not authenticated" because
        // that is the difference the client can act on.
        if row.revoked_at.is_some() {
            tx.rollback().await.ok();
            return Err(AuthError::SessionExpired);
        }
        let deadlines = Deadlines {
            idle_expires_at: row.idle_expires_at,
            absolute_expires_at: row.absolute_expires_at,
        };
        if let Some(expiry) = deadlines.expired(now) {
            // Retire it on the way past, so the reaper has less to do and a
            // replay of the same cookie does not re-run this branch.
            session_repo::revoke(&mut tx, row.id, expiry.revocation_reason(), None).await?;
            tx.commit().await?;
            return Err(AuthError::SessionExpired);
        }
        if !matches!(row.user_status, user_repo::UserStatus::Active)
            || row.user_scheduled_deletion_at.is_some()
        {
            session_repo::revoke(&mut tx, row.id, RevocationReason::UserSuspended, None).await?;
            tx.commit().await?;
            return Err(AuthError::Unauthenticated);
        }

        // The write guard is on the write, not on the read: a write per request
        // would make `session` the busiest table in the product for no product
        // reason (design-ops-security.md §10.3.3).
        if session_rules::should_touch(row.last_seen_at, now) {
            let renewed = self.lifetime().renew(deadlines, now);
            session_repo::touch(&mut tx, row.id, renewed.idle_expires_at).await?;
        }
        tx.commit().await?;

        let pending = self.ctx.config().security.require_email_verification && !row.email_verified;
        Ok((principal_from(&row), pending))
    }

    /// Resolve an `Authorization: Bearer` key into a principal.
    ///
    /// The presented key carries its own row id, so this is one indexed
    /// equality on `public_id` and one constant-time digest comparison — never a
    /// scan over live keys and never a per-row hash, which is what makes
    /// per-key rate limiting affordable.
    pub async fn authenticate_api_key(
        &self,
        presented: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<ApiKeyPrincipal, AuthError> {
        let key = ApiKeyToken::parse(presented).ok_or(AuthError::InvalidApiKey)?;
        let now = self.now();

        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        let row = api_key::find_by_public_id(&mut conn, key.public_id())
            .await?
            .ok_or(AuthError::InvalidApiKey)?;
        drop(conn);

        // Compare **first**, branch on state second. The other order lets the
        // response time distinguish "revoked key, right secret" from "revoked
        // key, wrong secret".
        let matched = row.match_secret(key.as_bytes(), now);
        if matches!(matched, api_key::SecretMatch::None) || !row.is_usable(now) {
            return Err(AuthError::InvalidApiKey);
        }
        if !row.ip_allowed(client_ip) {
            return Err(AuthError::IpNotAllowed);
        }

        // Throttled to one write a minute per key, in the `where` clause rather
        // than in a per-process cache, so N replicas do not write N times.
        if let Some(workspace) = row.workspace_id {
            let scope = WorkspaceScope::authorized(workspace, Actor::ApiKey(row.id));
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            api_key::record_use(&mut conn, row.id, client_ip.map(audit::host_net)).await?;
        }

        Ok(ApiKeyPrincipal {
            key_id: row.id,
            public_id: row.public_id,
            workspace_id: row.workspace_id,
            workspace_group_id: row.workspace_group_id,
            scopes: row.scopes,
            granted_role: row.granted_role,
            created_by_user_id: row.created_by_user_id,
        })
    }

    // ── Registration ────────────────────────────────────────────────────────

    /// Create an account and its first workspace.
    ///
    /// Refused outright when `TP_DISABLE_REGISTRATION` is set — which is the
    /// **default**, because a self-hosted instance reachable from the internet
    /// with open signup is a public mail relay waiting to happen. Invitations
    /// are a different path and are unaffected.
    pub async fn register(
        &self,
        request: Registration,
        client: &ClientInfo,
    ) -> Result<Registered, AuthError> {
        if self.ctx.config().security.disable_registration {
            return Err(AuthError::RegistrationDisabled);
        }
        if !self.ctx.config().security.allow_password_login {
            return Err(AuthError::SsoRequired);
        }
        self.create_account(request, client, Enrollment::Public)
            .await
    }

    /// Bind closed registration to the address on a live invitation.
    pub async fn register_invited(
        &self,
        request: Registration,
        client: &ClientInfo,
        token: &str,
    ) -> Result<Registered, AuthError> {
        if !self.ctx.config().security.allow_password_login {
            return Err(AuthError::SsoRequired);
        }
        let invite = WorkspaceService::new(self.ctx.clone())
            .lookup_invite(token)
            .await?;
        if user_repo::normalize_email(&request.email) != invite.email_normalized {
            return Err(AuthError::InvalidToken);
        }
        self.create_account(
            request,
            client,
            Enrollment::Invitation {
                row: &invite,
                token,
            },
        )
        .await
    }

    /// The setup service has already verified the instance token.
    pub(crate) async fn register_admin(
        &self,
        request: Registration,
        client: &ClientInfo,
    ) -> Result<Registered, AuthError> {
        self.create_account(request, client, Enrollment::Bootstrap)
            .await
    }

    async fn create_account(
        &self,
        request: Registration,
        client: &ClientInfo,
        enrollment: Enrollment<'_>,
    ) -> Result<Registered, AuthError> {
        let name = request.name.trim().to_owned();
        self.password_policy().validate(
            &request.password,
            &[&request.email, &name],
            "/password",
        )?;

        let hash = spawn_hash(request.password).await?;
        let user_id = UserId::new();
        let now = self.now();
        // Turning off the login requirement cannot prove ownership of an
        // address. A later OIDC link needs a verified local address.
        let verified = matches!(enrollment, Enrollment::Invitation { .. });
        let require_verification =
            self.ctx.config().security.require_email_verification && !verified;
        let instance_admin = matches!(enrollment, Enrollment::Bootstrap);

        // Save the user, membership and first-run claim together. A revoked
        // invitation or concurrent setup must roll back every new row.
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let timezone = self.account_zone(&mut tx, request.timezone).await?;
        let user = user_repo::insert(
            &mut tx,
            &user_repo::NewUser {
                id: user_id,
                email: request.email.clone(),
                name: name.clone(),
                password_hash: Some(hash),
                email_verified_at: verified.then_some(now),
                is_instance_admin: instance_admin,
                locale: "en".to_owned(),
                timezone,
            },
        )
        .await
        .map_err(|error| match error {
            DbError::Conflict { .. } => AuthError::EmailTaken,
            other => AuthError::Db(other),
        })?;

        let verification_token = if require_verification {
            Some(self.issue_verification(&mut tx, &user, client).await?)
        } else {
            None
        };
        audit::append(
            &mut tx,
            &audit::instance_action("user.registered", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), Some(user.name.clone())),
        )
        .await?;
        let workspace_id = match enrollment {
            Enrollment::Invitation { row, token } => {
                WorkspaceService::new(self.ctx.clone())
                    .join_invite(&mut tx, row, token, user.id, client)
                    .await?;
                row.workspace_id
            }
            Enrollment::Bootstrap | Enrollment::Public => {
                let workspace_id = WorkspaceId::new();
                let workspace_name = request
                    .workspace_name
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| format!("{name}'s workspace"));
                Self::create_first_workspace(&mut tx, workspace_id, &workspace_name, &user, client)
                    .await?;
                if instance_admin {
                    WorkspaceScope::system().apply(&mut tx, true).await?;
                    if !user_repo::complete_bootstrap(&mut tx, user.id, workspace_id).await? {
                        return Err(AuthError::SetupComplete);
                    }
                    audit::append(
                        &mut tx,
                        &audit::instance_action("instance.bootstrapped", &client.meta())
                            .by(user.email.clone())
                            .target("user", user.id.as_uuid(), Some(user.name.clone())),
                    )
                    .await?;
                }
                workspace_id
            }
        };
        tx.commit().await?;

        let session = self
            .issue_session(SessionRequest {
                user: &user,
                oidc_identity_id: None,
                workspace: Some(workspace_id),
                reason: RotationReason::Login,
                rotated_from: None,
                mfa_satisfied_at: None,
                client,
                remember: true,
            })
            .await?;

        Ok(Registered {
            user,
            workspace_id,
            session,
            verification_token,
        })
    }

    /// The zone of the browser, or the instance's default when it is not known.
    async fn account_zone(
        &self,
        conn: &mut PgConnection,
        browser: Option<String>,
    ) -> Result<String, DbError> {
        match browser {
            Some(zone) if tp_db::repo::workspace::is_known_zone(conn, &zone).await? => Ok(zone),
            _ => Ok(self.ctx.config().features.default_timezone.clone()),
        }
    }

    /// The workspace and its first member must use the same tenant context.
    async fn create_first_workspace(
        tx: &mut PgConnection,
        workspace_id: WorkspaceId,
        name: &str,
        user: &UserRow,
        client: &ClientInfo,
    ) -> Result<(), AuthError> {
        WorkspaceScope::authorized(workspace_id, Actor::User(user.id))
            .apply(tx, true)
            .await?;
        let slug = unique_slug(tx, name).await?;
        tp_db::repo::workspace::insert(tx, workspace_id, name, &slug, &user.timezone, user.id)
            .await?;
        tp_db::repo::workspace::member::insert(
            tx,
            tp_domain::ids::MemberId::new(),
            workspace_id,
            user.id,
            Role::Owner,
            None,
            None,
        )
        .await?;
        tp_db::repo::workspace::ensure_preferences(tx, workspace_id).await?;
        user_repo::set_last_active_workspace(tx, user.id, workspace_id).await?;
        audit::append(
            tx,
            &audit::user_action(
                workspace_id,
                user.id,
                &user.email,
                "workspace.created",
                &client.meta(),
            )
            .target("workspace", workspace_id.as_uuid(), Some(name.to_owned())),
        )
        .await?;
        Ok(())
    }

    // ── Login ───────────────────────────────────────────────────────────────

    /// Verify a password and either mint a session or open a second-factor
    /// challenge.
    ///
    /// Both lockout subjects are consulted — the submitted address and the
    /// client address — because an attack that spreads across many accounts
    /// from one host is the shape the per-account counter cannot see.
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        remember: bool,
        client: &ClientInfo,
    ) -> Result<LoginOutcome, AuthError> {
        let normalized = user_repo::normalize_email(email);
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;

        for (kind, subject) in Self::lockout_subjects(&normalized, client) {
            let state = user_repo::lockout_state(&mut tx, kind, &subject).await?;
            if state.is_locked(now) {
                self.note_attempt(&mut tx, &normalized, None, client, "locked", None, None)
                    .await;
                tx.commit().await?;
                return Err(AuthError::AccountLocked {
                    retry_after_seconds: state.retry_after_seconds(now).unwrap_or(1),
                });
            }
        }

        let found = user_repo::find_by_email(&mut tx, &normalized).await?;

        // The unknown-account path verifies against a real Argon2id hash of the
        // same shape, so the response time does not answer "does this address
        // have an account" (design-api.md §4.1.2).
        let stored = found.as_ref().and_then(|user| user.password_hash.clone());
        // The blocking verify must not hold a transaction open — an Argon2id
        // pass is tens of milliseconds and `idle_in_transaction_session_timeout`
        // is 15 s, but a login burst would still pin connections. Commit the
        // reads, verify, then reopen.
        tx.commit().await?;
        let correct = spawn_verify(password.to_owned(), stored).await?;

        let Some(user) = found else {
            self.record_failure(&normalized, None, client, "unknown_user")
                .await?;
            return Err(AuthError::InvalidCredentials);
        };

        if user.sso_only || !self.ctx.config().security.allow_password_login {
            self.record_failure(&normalized, Some(user.id), client, "sso_required")
                .await?;
            return Err(AuthError::SsoRequired);
        }
        if !correct {
            self.record_failure(&normalized, Some(user.id), client, "invalid_password")
                .await?;
            return Err(AuthError::InvalidCredentials);
        }
        if !user.can_authenticate() {
            self.record_failure(&normalized, Some(user.id), client, "suspended")
                .await?;
            return Err(AuthError::InvalidCredentials);
        }

        // The password was right. Clear both counters before anything else, so
        // a second factor that fails does not leave the account half-locked by
        // an attacker's earlier attempts.
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        for (kind, subject) in Self::lockout_subjects(&normalized, client) {
            user_repo::clear_lockout(&mut tx, kind, &subject).await?;
        }

        // A stale Argon2id profile is rewritten on the one occasion the
        // plaintext is in hand. Compare-and-swap, so a rehash racing a real
        // password change loses rather than overwriting it.
        if let Some(existing) = user.password_hash.clone()
            && user_repo::needs_rehash(&existing)
            && let Ok(fresh) = spawn_hash(password.to_owned()).await
        {
            user_repo::rehash(&mut tx, user.id, &fresh, &existing).await?;
        }

        self.finish_first_factor(tx, &user, client, remember, None)
            .await
    }

    async fn finish_first_factor(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        user: &UserRow,
        client: &ClientInfo,
        remember: bool,
        oidc_identity_id: Option<uuid::Uuid>,
    ) -> Result<LoginOutcome, AuthError> {
        let factor = session_repo::find_active_totp(&mut tx, user.id).await?;
        if factor.is_some() {
            let token = LinkToken::generate().map_err(|_| AuthError::entropy())?;
            let expires_at = self.now() + MFA_CHALLENGE_TTL;
            session_repo::insert_mfa_challenge(
                &mut tx,
                oidc_identity_id,
                user.id,
                &session_repo::link_digest(token.as_bytes()),
                expires_at,
                remember,
                client.ip_net(),
                client.user_agent.as_deref(),
            )
            .await?;
            self.note_attempt(
                &mut tx,
                &user.email_normalized,
                Some(user.id),
                client,
                "mfa_required",
                None,
                None,
            )
            .await;
            tx.commit().await?;
            return Ok(LoginOutcome::MfaRequired {
                challenge: token,
                expires_at,
                methods: vec!["totp", "recovery_code"],
            });
        }
        tx.commit().await?;

        let session = self
            .issue_session(SessionRequest {
                user,
                oidc_identity_id,
                workspace: user.last_active_workspace_id,
                reason: RotationReason::Login,
                rotated_from: None,
                mfa_satisfied_at: None,
                client,
                remember,
            })
            .await?;
        Ok(LoginOutcome::Authenticated(Box::new(session)))
    }

    /// Present the second factor against a challenge and finish the login.
    pub async fn complete_mfa(
        &self,
        challenge_token: &str,
        proof: &MfaProof,
        client: &ClientInfo,
    ) -> Result<LoginOutcome, AuthError> {
        let token = LinkToken::parse(challenge_token).ok_or(AuthError::InvalidToken)?;
        let digest = session_repo::link_digest(token.as_bytes());
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let challenge = session_repo::find_mfa_challenge(&mut tx, &digest)
            .await?
            .ok_or(AuthError::InvalidToken)?;
        if challenge.consumed_at.is_some() {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        if challenge.expires_at <= now {
            tx.rollback().await.ok();
            return Err(AuthError::TokenExpired);
        }
        if challenge.attempt_count >= MFA_MAX_ATTEMPTS {
            session_repo::consume_mfa_challenge(&mut tx, challenge.id).await?;
            tx.commit().await?;
            return Err(AuthError::InvalidCredentials);
        }

        let user = user_repo::require(&mut tx, challenge.user_id).await?;
        if !user.can_authenticate() {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidCredentials);
        }

        let accepted = match proof {
            MfaProof::Totp(code) => {
                self.verify_totp(&mut tx, challenge.user_id, code, now)
                    .await?
            }
            MfaProof::RecoveryCode(code) => {
                self.spend_recovery_code(&mut tx, challenge.user_id, code, client)
                    .await?
            }
        };
        let outcome = match proof {
            MfaProof::Totp(_) if accepted => "mfa_success",
            MfaProof::Totp(_) => "mfa_invalid",
            MfaProof::RecoveryCode(_) if accepted => "recovery_code_used",
            MfaProof::RecoveryCode(_) => "recovery_code_invalid",
        };
        let method = Some(match proof {
            MfaProof::Totp(_) => "totp",
            MfaProof::RecoveryCode(_) => "recovery_code",
        });

        if !accepted {
            session_repo::bump_mfa_challenge(&mut tx, challenge.id).await?;
            self.note_attempt(
                &mut tx,
                &user.email_normalized,
                Some(user.id),
                client,
                outcome,
                method,
                None,
            )
            .await;
            tx.commit().await?;
            return Err(AuthError::InvalidCredentials);
        }

        // Single-use: two requests presenting the same challenge produce one
        // session and one refusal.
        if !session_repo::consume_mfa_challenge(&mut tx, challenge.id).await? {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        self.note_attempt(
            &mut tx,
            &user.email_normalized,
            Some(user.id),
            client,
            outcome,
            method,
            None,
        )
        .await;
        tx.commit().await?;

        let session = self
            .issue_session(SessionRequest {
                user: &user,
                oidc_identity_id: challenge.oidc_identity_id,
                workspace: user.last_active_workspace_id,
                reason: RotationReason::Login,
                rotated_from: None,
                mfa_satisfied_at: Some(now),
                client,
                remember: challenge.remember,
            })
            .await?;
        Ok(LoginOutcome::Authenticated(Box::new(session)))
    }

    // ── Session lifecycle ───────────────────────────────────────────────────

    /// End one session.
    pub async fn logout(&self, session_id: SessionId, by: UserId) -> Result<(), AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        session_repo::revoke(&mut tx, session_id, RevocationReason::Logout, Some(by)).await?;
        tx.commit().await?;
        Ok(())
    }

    /// End every session for a user, optionally sparing the current one.
    pub async fn logout_all(
        &self,
        user_id: UserId,
        keep: Option<SessionId>,
    ) -> Result<u64, AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let ended = session_repo::revoke_all_for_user(
            &mut tx,
            user_id,
            keep,
            RevocationReason::LogoutAll,
            Some(user_id),
        )
        .await?;
        tx.commit().await?;
        Ok(ended)
    }

    /// The user's live sessions, newest activity first.
    pub async fn list_sessions(
        &self,
        user_id: UserId,
        limit: i64,
    ) -> Result<Vec<SessionSummary>, AuthError> {
        let mut conn = WorkspaceScope::user(user_id)
            .acquire(self.ctx.pool())
            .await?;
        Ok(session_repo::list_for_user(&mut conn, user_id, limit).await?)
    }

    /// Revoke one of the user's own sessions.
    ///
    /// The ownership check is the `user_id` predicate plus `session_self`: a
    /// session belonging to somebody else is simply not visible, so this is a
    /// `404` rather than a `403`.
    pub async fn revoke_session(
        &self,
        user_id: UserId,
        session_id: SessionId,
    ) -> Result<(), AuthError> {
        let scope = WorkspaceScope::user(user_id);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let mine = session_repo::list_for_user(&mut tx, user_id, 200)
            .await?
            .into_iter()
            .any(|row| row.id == session_id);
        if !mine {
            tx.rollback().await.ok();
            return Err(AuthError::NotFound);
        }
        session_repo::revoke(
            &mut tx,
            session_id,
            RevocationReason::AdminRevoked,
            Some(user_id),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replace a session with a fresh row.
    ///
    /// The one operation the whole rotation vocabulary exists for: a new id
    /// every time, `rotated_from` recording which row it replaced, and — for
    /// the three reasons that mean "I think I was compromised" — every sibling
    /// session ended in the same transaction.
    pub async fn rotate_session(
        &self,
        current: &SessionPrincipal,
        reason: RotationReason,
        client: &ClientInfo,
    ) -> Result<IssuedSession, AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, current.user_id).await?;

        if reason.revokes_siblings()
            && let Some(sibling_reason) = sibling_revocation(reason)
        {
            session_repo::revoke_all_for_user(
                &mut tx,
                current.user_id,
                Some(current.session_id),
                sibling_reason,
                Some(current.user_id),
            )
            .await?;
        }
        session_repo::revoke(
            &mut tx,
            current.session_id,
            RevocationReason::Logout,
            Some(current.user_id),
        )
        .await?;
        tx.commit().await?;

        self.issue_session(SessionRequest {
            user: &user,
            oidc_identity_id: None,
            workspace: current.active_workspace_id,
            reason,
            rotated_from: Some(current.session_id),
            mfa_satisfied_at: current
                .mfa_satisfied_at
                .filter(|_| !matches!(reason, RotationReason::MfaChange)),
            client,
            remember: true,
        })
        .await
    }

    /// Remember which workspace a tab is on. Advisory only.
    pub async fn set_active_workspace(
        &self,
        principal: &SessionPrincipal,
        workspace: WorkspaceId,
    ) -> Result<(), AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        session_repo::set_active_workspace(&mut tx, principal.session_id, workspace).await?;
        user_repo::set_last_active_workspace(&mut tx, principal.user_id, workspace).await?;
        tx.commit().await?;
        Ok(())
    }

    // ── Passwords ───────────────────────────────────────────────────────────

    /// Change a password from inside a session.
    ///
    /// Ends every other session, and returns a fresh one for this device — the
    /// rotation is the point, not a side effect.
    pub async fn change_password(
        &self,
        principal: &SessionPrincipal,
        current_password: &str,
        new_password: &str,
        client: &ClientInfo,
    ) -> Result<IssuedSession, AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, principal.user_id).await?;
        tx.commit().await?;

        if !spawn_verify(current_password.to_owned(), user.password_hash.clone()).await? {
            return Err(AuthError::InvalidCredentials);
        }
        self.password_policy().validate(
            new_password,
            &[&user.email, &user.name],
            "/new_password",
        )?;
        let hash = spawn_hash(new_password.to_owned()).await?;

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        user_repo::set_password_hash(&mut tx, user.id, &hash).await?;
        user_repo::invalidate_password_resets(&mut tx, user.id, "password_changed").await?;
        audit::append(
            &mut tx,
            &audit::instance_action("user.password_changed", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), Some(user.name.clone())),
        )
        .await?;
        tx.commit().await?;

        self.rotate_session(principal, RotationReason::PasswordChange, client)
            .await
    }

    /// Begin a password reset.
    ///
    /// Returns the token when — and only when — the address names a live
    /// account that may hold a password. The caller answers `202` either way:
    /// an endpoint that distinguishes is an account-enumeration oracle.
    pub async fn request_password_reset(
        &self,
        email: &str,
        client: &ClientInfo,
    ) -> Result<Option<(UserRow, LinkToken)>, AuthError> {
        let normalized = user_repo::normalize_email(email);
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let Some(user) = user_repo::find_by_email(&mut tx, &normalized).await? else {
            tx.rollback().await.ok();
            return Ok(None);
        };
        if user.sso_only || !user.can_authenticate() {
            tx.rollback().await.ok();
            return Ok(None);
        }

        let token = LinkToken::generate().map_err(|_| AuthError::entropy())?;
        user_repo::insert_password_reset(
            &mut tx,
            uuid::Uuid::now_v7(),
            user.id,
            &session_repo::link_digest(token.as_bytes()),
            now + RESET_TOKEN_TTL,
            client.ip_net(),
            client.user_agent.as_deref(),
        )
        .await?;
        audit::append(
            &mut tx,
            &audit::instance_action("user.password_reset_requested", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), None),
        )
        .await?;
        tx.commit().await?;
        Ok(Some((user, token)))
    }

    /// Finish a password reset.
    ///
    /// Ends every session the user has: somebody who has just used a reset link
    /// is, by assumption, somebody who thought they had lost control.
    pub async fn reset_password(
        &self,
        presented: &str,
        new_password: &str,
        client: &ClientInfo,
    ) -> Result<(), AuthError> {
        let token = LinkToken::parse(presented).ok_or(AuthError::InvalidToken)?;
        let digest = session_repo::link_digest(token.as_bytes());
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let row = user_repo::find_password_reset(&mut tx, &digest)
            .await?
            .ok_or(AuthError::InvalidToken)?;
        if row.consumed_at.is_some() || row.invalidated_at.is_some() {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        if row.expires_at <= now {
            tx.rollback().await.ok();
            return Err(AuthError::TokenExpired);
        }
        let user = user_repo::require(&mut tx, row.user_id).await?;
        tx.commit().await?;

        self.password_policy()
            .validate(new_password, &[&user.email, &user.name], "/password")?;
        let hash = spawn_hash(new_password.to_owned()).await?;

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        // Single-use under concurrency: two requests presenting the same link
        // produce one reset and one refusal.
        if !user_repo::consume_password_reset(&mut tx, row.id).await? {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        user_repo::set_password_hash(&mut tx, user.id, &hash).await?;
        session_repo::revoke_all_for_user(
            &mut tx,
            user.id,
            None,
            RevocationReason::PasswordChange,
            None,
        )
        .await?;
        for (kind, subject) in Self::lockout_subjects(&user.email_normalized, client) {
            user_repo::clear_lockout(&mut tx, kind, &subject).await?;
        }
        audit::append(
            &mut tx,
            &audit::instance_action("user.password_reset", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), None),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ── Email verification ──────────────────────────────────────────────────

    /// Issue a verification link for the caller's own address.
    pub async fn send_email_verification(
        &self,
        user_id: UserId,
        client: &ClientInfo,
    ) -> Result<(UserRow, LinkToken), AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, user_id).await?;
        let token = self.issue_verification(&mut tx, &user, client).await?;
        tx.commit().await?;
        Ok((user, token))
    }

    async fn issue_verification(
        &self,
        conn: &mut PgConnection,
        user: &UserRow,
        client: &ClientInfo,
    ) -> Result<LinkToken, AuthError> {
        let token = LinkToken::generate().map_err(|_| AuthError::entropy())?;
        user_repo::insert_email_verification(
            conn,
            uuid::Uuid::now_v7(),
            user.id,
            &user.email,
            &session_repo::link_digest(token.as_bytes()),
            self.now() + VERIFY_TOKEN_TTL,
            client.ip_net(),
        )
        .await?;
        Ok(token)
    }

    /// Prove an address.
    pub async fn verify_email(&self, presented: &str) -> Result<UserId, AuthError> {
        let token = LinkToken::parse(presented).ok_or(AuthError::InvalidToken)?;
        let digest = session_repo::link_digest(token.as_bytes());
        let now = self.now();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let row = user_repo::find_email_verification(&mut tx, &digest)
            .await?
            .ok_or(AuthError::InvalidToken)?;
        if row.consumed_at.is_some() {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        if row.expires_at <= now {
            tx.rollback().await.ok();
            return Err(AuthError::TokenExpired);
        }
        let user = user_repo::require(&mut tx, row.user_id).await?;
        // The token proves the address it was issued for. If the user has since
        // changed theirs, the token is stale and proves nothing.
        if user_repo::normalize_email(&row.email) != user.email_normalized {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        if !user_repo::consume_email_verification(&mut tx, row.id).await? {
            tx.rollback().await.ok();
            return Err(AuthError::InvalidToken);
        }
        user_repo::mark_email_verified(&mut tx, row.user_id).await?;
        tx.commit().await?;
        Ok(row.user_id)
    }

    // ── Second factors ──────────────────────────────────────────────────────

    /// Begin a TOTP enrolment.
    ///
    /// The factor row is inert until a code confirms it, so an abandoned
    /// enrolment cannot lock anybody out. The seed is sealed with the row's own
    /// id in the AAD before it is written.
    pub async fn totp_start(
        &self,
        user_id: UserId,
        label: &str,
    ) -> Result<TotpEnrolment, AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, user_id).await?;
        if session_repo::find_active_totp(&mut tx, user_id)
            .await?
            .is_some()
        {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict("a second factor is already enrolled"));
        }

        let seed = tp_domain::auth::totp::generate_secret().map_err(|_| AuthError::entropy())?;
        let factor_id = uuid::Uuid::now_v7();
        let (version, material) = self.master_key();
        let sealed = session_repo::seal_totp_secret(
            material.as_bytes(),
            version,
            user_id,
            factor_id,
            &seed,
        )?;
        let totp = Totp::default();
        session_repo::insert_totp_factor(
            &mut tx,
            factor_id,
            user_id,
            label,
            &sealed.ciphertext,
            &sealed.nonce,
            &sealed.key_id,
            totp.algorithm.as_str(),
            i16::from(totp.digits),
            i16::from(totp.step_seconds),
        )
        .await?;
        tx.commit().await?;

        Ok(TotpEnrolment {
            secret_base32: tp_domain::auth::totp::encode_base32(&seed),
            otpauth_uri: totp.otpauth_uri(&seed, "outhey", &user.email),
        })
    }

    /// Confirm an enrolment and issue the first batch of recovery codes.
    ///
    /// The confirming code's step becomes the factor's replay floor in the same
    /// statement — confirming without setting it would leave the very code that
    /// enrolled the factor usable to log in with.
    pub async fn totp_confirm(
        &self,
        user_id: UserId,
        code: &str,
        client: &ClientInfo,
    ) -> Result<Vec<String>, AuthError> {
        let now = self.now();
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, user_id).await?;
        let factor = session_repo::find_pending_totp(&mut tx, user_id)
            .await?
            .ok_or(AuthError::NotFound)?;

        let (totp, seed) = self.open_factor(&factor)?;
        let step = totp
            .verify(&seed, code, now.timestamp(), factor.last_accepted_step)
            .map_err(|_| AuthError::InvalidCredentials)?;
        if !session_repo::confirm_totp_factor(&mut tx, factor.id, step).await? {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict("that enrolment is no longer pending"));
        }

        let codes = self.replace_recovery_codes(&mut tx, user_id).await?;
        audit::append(
            &mut tx,
            &audit::instance_action("user.mfa_enrolled", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), None),
        )
        .await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Turn the second factor off. Requires a fresh proof of identity.
    pub async fn totp_disable(
        &self,
        principal: &SessionPrincipal,
        proof: &ReauthProof,
        client: &ClientInfo,
    ) -> Result<(), AuthError> {
        self.verify_reauth(principal, proof).await?;

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let user = user_repo::require(&mut tx, principal.user_id).await?;
        let disabled = session_repo::disable_totp_factor(&mut tx, principal.user_id).await?;
        if disabled == 0 {
            tx.rollback().await.ok();
            return Err(AuthError::NotFound);
        }
        // Recovery codes belong to the factor; superseding the batch with an
        // empty set leaves none live.
        session_repo::replace_recovery_codes(&mut tx, principal.user_id, uuid::Uuid::now_v7(), &[])
            .await?;
        audit::append(
            &mut tx,
            &audit::instance_action("user.mfa_disabled", &client.meta())
                .by(user.email.clone())
                .target("user", user.id.as_uuid(), None),
        )
        .await?;
        tx.commit().await?;

        // An MFA change ends every other session.
        self.rotate_session(principal, RotationReason::MfaChange, client)
            .await
            .map(|_| ())
    }

    /// Issue a fresh batch of recovery codes, superseding the old one.
    pub async fn regenerate_recovery_codes(
        &self,
        principal: &SessionPrincipal,
        proof: &ReauthProof,
    ) -> Result<Vec<String>, AuthError> {
        self.verify_reauth(principal, proof).await?;
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let codes = self
            .replace_recovery_codes(&mut tx, principal.user_id)
            .await?;
        tx.commit().await?;
        Ok(codes)
    }

    /// How many recovery codes remain unspent.
    pub async fn recovery_codes_remaining(&self, user_id: UserId) -> Result<usize, AuthError> {
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        Ok(session_repo::live_recovery_codes(&mut conn, user_id)
            .await?
            .len())
    }

    /// Is a confirmed second factor enrolled?
    pub async fn has_totp(&self, user_id: UserId) -> Result<bool, AuthError> {
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        Ok(session_repo::find_active_totp(&mut conn, user_id)
            .await?
            .is_some())
    }

    // ── Step-up ─────────────────────────────────────────────────────────────

    /// Re-authenticate, opening a fifteen-minute step-up window.
    pub async fn reauth(
        &self,
        principal: &SessionPrincipal,
        proof: &ReauthProof,
    ) -> Result<DateTime<Utc>, AuthError> {
        self.verify_reauth(principal, proof).await?;
        let now = self.now();
        let until = now + ELEVATION_WINDOW;
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let mfa_at = matches!(proof, ReauthProof::Mfa(_)).then_some(now);
        session_repo::mark_reauthenticated(&mut tx, principal.session_id, mfa_at, until).await?;
        tx.commit().await?;
        Ok(until)
    }

    /// Verify a step-up proof without recording anything.
    async fn verify_reauth(
        &self,
        principal: &SessionPrincipal,
        proof: &ReauthProof,
    ) -> Result<(), AuthError> {
        match proof {
            ReauthProof::Password(password) => {
                let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
                let user = user_repo::require(&mut tx, principal.user_id).await?;
                tx.commit().await?;
                if spawn_verify(password.clone(), user.password_hash).await? {
                    Ok(())
                } else {
                    Err(AuthError::InvalidCredentials)
                }
            }
            ReauthProof::Mfa(MfaProof::Totp(code)) => {
                let now = self.now();
                let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
                let accepted = self
                    .verify_totp(&mut tx, principal.user_id, code, now)
                    .await?;
                tx.commit().await?;
                if accepted {
                    Ok(())
                } else {
                    Err(AuthError::InvalidCredentials)
                }
            }
            ReauthProof::Mfa(MfaProof::RecoveryCode(code)) => {
                let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
                let accepted = self
                    .spend_recovery_code(&mut tx, principal.user_id, code, &ClientInfo::default())
                    .await?;
                tx.commit().await?;
                if accepted {
                    Ok(())
                } else {
                    Err(AuthError::InvalidCredentials)
                }
            }
        }
    }

    // ── Internals ───────────────────────────────────────────────────────────

    /// The two lockout subjects a login attempt lands on.
    fn lockout_subjects(email_normalized: &str, client: &ClientInfo) -> Vec<(SubjectKind, String)> {
        let mut subjects = vec![(SubjectKind::Account, email_normalized.to_owned())];
        if let Some(ip) = client.subject_ip() {
            subjects.push((SubjectKind::Ip, ip));
        }
        subjects
    }

    /// Advance both lockout counters and record the attempt.
    async fn record_failure(
        &self,
        email_normalized: &str,
        user_id: Option<UserId>,
        client: &ClientInfo,
        outcome: &'static str,
    ) -> Result<(), AuthError> {
        let now = self.now();
        let policy = self.lockout_policy();
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        for (kind, subject) in Self::lockout_subjects(email_normalized, client) {
            let state = user_repo::lockout_state(&mut tx, kind, &subject).await?;
            let next = policy.on_failure(state, now);
            user_repo::write_lockout(&mut tx, kind, &subject, next).await?;
        }
        self.note_attempt(
            &mut tx,
            email_normalized,
            user_id,
            client,
            outcome,
            None,
            None,
        )
        .await;
        audit::append(
            &mut tx,
            &audit::instance_action("auth.login_failed", &client.meta())
                .by(email_normalized.to_owned())
                .denied(outcome),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Write a `login_attempt` row. Never fails the caller: a lost audit row is
    /// worth a log line, not a refused login.
    async fn note_attempt(
        &self,
        conn: &mut PgConnection,
        email_normalized: &str,
        user_id: Option<UserId>,
        client: &ClientInfo,
        outcome: &'static str,
        mfa_method: Option<&'static str>,
        session_id: Option<SessionId>,
    ) {
        let attempt = LoginAttempt {
            email_normalized: email_normalized.to_owned(),
            user_id,
            ip: client.ip_net(),
            user_agent: client.user_agent.clone(),
            outcome,
            mfa_method,
            session_id,
            request_id: client.request_id.map(|id| id.to_string()),
        };
        if let Err(error) = user_repo::record_login_attempt(conn, &attempt).await {
            tracing::warn!(%error, outcome, "the login attempt could not be recorded");
        }
    }

    /// Mint a session row and its cookies.
    async fn issue_session(&self, request: SessionRequest<'_>) -> Result<IssuedSession, AuthError> {
        let now = self.now();
        let token = SessionToken::generate().map_err(|_| AuthError::entropy())?;
        let digest = self.session_pepper().digest(token.as_bytes());
        let mut deadlines = self.lifetime().issue(now);
        if !request.remember {
            // "Do not remember me" is a browser-session cookie plus a short
            // server deadline. The cookie alone would leave a usable row behind
            // for a fortnight after the browser forgot about it.
            deadlines = Deadlines {
                idle_expires_at: (now + Duration::hours(12)).min(deadlines.absolute_expires_at),
                absolute_expires_at: deadlines.absolute_expires_at.min(now + Duration::hours(12)),
            };
        }
        let session_id = SessionId::new();

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        session_repo::insert(
            &mut tx,
            &NewSession {
                oidc_identity_id: request.oidc_identity_id,
                id: session_id,
                user_id: request.user.id,
                token_digest: digest,
                ip: request.client.ip_net(),
                user_agent: request.client.user_agent.clone(),
                location_hint: None,
                client_kind: request.client.client_kind,
                idle_expires_at: deadlines.idle_expires_at,
                absolute_expires_at: deadlines.absolute_expires_at,
                mfa_satisfied_at: request.mfa_satisfied_at,
                elevated_until: request.mfa_satisfied_at.map(|at| at + ELEVATION_WINDOW),
                active_workspace_id: request.workspace,
                rotated_from: request.rotated_from,
                rotation_reason: request.reason,
            },
        )
        .await?;
        user_repo::record_login(&mut tx, request.user.id).await?;

        let max_sessions = i64::from(self.ctx.config().security.session_max_per_user);
        session_repo::evict_oldest_over_limit(&mut tx, request.user.id, max_sessions).await?;

        self.note_attempt(
            &mut tx,
            &request.user.email_normalized,
            Some(request.user.id),
            request.client,
            "success",
            None,
            Some(session_id),
        )
        .await;
        audit::append(
            &mut tx,
            &audit::instance_action("session.created", &request.client.meta())
                .by(request.user.email.clone())
                .target("session", session_id.as_uuid(), None),
        )
        .await?;
        tx.commit().await?;

        let csrf_token = self.csrf_token(token.expose());
        Ok(IssuedSession {
            csrf_token,
            principal: SessionPrincipal {
                session_id,
                user_id: request.user.id,
                user_name: request.user.name.clone(),
                user_email: request.user.email.clone(),
                is_instance_admin: request.user.is_instance_admin,
                active_workspace_id: request.workspace,
                mfa_satisfied_at: request.mfa_satisfied_at,
                elevated_until: request.mfa_satisfied_at.map(|at| at + ELEVATION_WINDOW),
            },
            token,
            deadlines,
            remember: request.remember,
        })
    }

    /// Open a factor's seed and rebuild its parameters.
    fn open_factor(&self, factor: &MfaFactorRow) -> Result<(Totp, Vec<u8>), AuthError> {
        // The **row's** version, not the active one. A seed sealed under `v1`
        // stays sealed under `v1` until rotation rewrites it, and rotation is
        // online and batched (design-ops-security.md §10.2.4) — so between
        // adding `v2` and finishing the rewrite, opening every seed with the
        // active key would fail every second factor on the instance.
        let material = self.key_material_for(factor.secret_key_id.as_deref());
        let seed = session_repo::open_totp_secret(material.as_bytes(), factor)?;
        let algorithm =
            Algorithm::parse(&factor.algorithm).ok_or(AuthError::Internal("unknown TOTP hash"))?;
        let totp = Totp::new(
            algorithm,
            u8::try_from(factor.digits).unwrap_or(6),
            u8::try_from(factor.step_seconds).unwrap_or(30),
        )
        .ok_or(AuthError::Internal(
            "the stored TOTP parameters are invalid",
        ))?;
        Ok((totp, seed))
    }

    /// Verify a TOTP code and advance the replay floor.
    ///
    /// The floor is advanced with a compare-and-swap, so two requests presenting
    /// the same code concurrently produce exactly one success.
    async fn verify_totp(
        &self,
        conn: &mut PgConnection,
        user_id: UserId,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, AuthError> {
        let Some(factor) = session_repo::find_active_totp(&mut *conn, user_id).await? else {
            return Ok(false);
        };
        let (totp, seed) = self.open_factor(&factor)?;
        let Ok(step) = totp.verify(&seed, code, now.timestamp(), factor.last_accepted_step) else {
            session_repo::record_totp_failure(&mut *conn, factor.id).await?;
            return Ok(false);
        };
        let advanced = session_repo::record_totp_step(&mut *conn, factor.id, step).await?;
        if !advanced {
            session_repo::record_totp_failure(&mut *conn, factor.id).await?;
        }
        Ok(advanced)
    }

    /// Try a presented recovery code against the live batch.
    ///
    /// Every live code is checked, and the Argon2id verifies run off the
    /// runtime. At most ten, bounded further by the challenge's attempt cap.
    async fn spend_recovery_code(
        &self,
        conn: &mut PgConnection,
        user_id: UserId,
        presented: &str,
        client: &ClientInfo,
    ) -> Result<bool, AuthError> {
        let candidate = normalize_recovery_code(presented);
        if candidate.is_empty() {
            return Ok(false);
        }
        let live = session_repo::live_recovery_codes(&mut *conn, user_id).await?;
        for row in live {
            if spawn_verify(candidate.clone(), Some(row.code_hash)).await? {
                return Ok(session_repo::consume_recovery_code(
                    &mut *conn,
                    row.id,
                    client.ip_net(),
                )
                .await?);
            }
        }
        Ok(false)
    }

    /// Mint and store a fresh batch of recovery codes, returning the plaintext
    /// exactly once.
    async fn replace_recovery_codes(
        &self,
        conn: &mut PgConnection,
        user_id: UserId,
    ) -> Result<Vec<String>, AuthError> {
        let mut plaintext = Vec::with_capacity(RECOVERY_CODE_COUNT);
        let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
        for _ in 0..RECOVERY_CODE_COUNT {
            let code = generate_recovery_code()?;
            hashes.push(spawn_hash(normalize_recovery_code(&code)).await?);
            plaintext.push(code);
        }
        session_repo::replace_recovery_codes(conn, user_id, uuid::Uuid::now_v7(), &hashes).await?;
        Ok(plaintext)
    }
}

/// The arguments [`IdentityService::issue_session`] needs.
///
/// A struct rather than seven positional arguments, three of which are
/// `Option`s that would compile in each other's places.
struct SessionRequest<'a> {
    oidc_identity_id: Option<uuid::Uuid>,
    user: &'a UserRow,
    workspace: Option<WorkspaceId>,
    reason: RotationReason,
    rotated_from: Option<SessionId>,
    mfa_satisfied_at: Option<DateTime<Utc>>,
    client: &'a ClientInfo,
    remember: bool,
}

/// The revocation reason a rotation implies for the sessions it ends.
fn sibling_revocation(reason: RotationReason) -> Option<RevocationReason> {
    match reason {
        RotationReason::PasswordChange => Some(RevocationReason::PasswordChange),
        RotationReason::MfaChange => Some(RevocationReason::MfaChange),
        RotationReason::EmailChange => Some(RevocationReason::EmailChange),
        RotationReason::Login | RotationReason::Reauth | RotationReason::PrivilegeChange => None,
    }
}

/// Build a principal from an authenticated session row.
fn principal_from(row: &AuthenticatedSession) -> SessionPrincipal {
    SessionPrincipal {
        session_id: row.id,
        user_id: row.user_id,
        user_name: row.user_name.clone(),
        user_email: row.user_email.clone(),
        is_instance_admin: row.user_is_instance_admin,
        active_workspace_id: row.active_workspace_id,
        mfa_satisfied_at: row.mfa_satisfied_at,
        elevated_until: row.elevated_until,
    }
}

/// A slug that is free right now, with a numeric suffix if the obvious one is
/// taken. The unique index is the real enforcement; this makes the common case
/// a working workspace rather than a conflict the user has to resolve.
async fn unique_slug(conn: &mut PgConnection, name: &str) -> Result<String, AuthError> {
    let base = tp_db::repo::workspace::slugify(name).unwrap_or_else(|| "workspace".to_owned());
    if tp_db::repo::workspace::slug_is_free(&mut *conn, &base).await? {
        return Ok(base);
    }
    for suffix in 2..=64_u32 {
        // 60 characters is the column's ceiling; leave room for the suffix.
        let trimmed: String = base.chars().take(52).collect();
        let candidate = format!("{}-{suffix}", trimmed.trim_end_matches('-'));
        if tp_db::repo::workspace::slug_is_free(&mut *conn, &candidate).await? {
            return Ok(candidate);
        }
    }
    // Fall back to something that cannot collide. Ugly, and it beats refusing
    // to create the workspace.
    Ok(format!(
        "w-{}",
        tp_domain::auth::token::encode_crockford(uuid::Uuid::now_v7())
            .chars()
            .take(20)
            .collect::<String>()
            .to_lowercase()
    ))
}

/// A recovery code: two Crockford-base32 groups joined by a dash.
///
/// Crockford because it excludes `I`, `L`, `O` and `U`, so a code read off a
/// screen and typed back does not turn a `0` into an `O`. Ten characters of it
/// is 50 bits, which is the right order for a value that is Argon2id-hashed and
/// rate-limited.
fn generate_recovery_code() -> Result<String, AuthError> {
    use rand::TryRngCore as _;
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    let mut bytes = [0_u8; RECOVERY_GROUP * 2];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| AuthError::entropy())?;

    let mut code = String::with_capacity(RECOVERY_GROUP * 2 + 1);
    for (index, byte) in bytes.iter().enumerate() {
        if index == RECOVERY_GROUP {
            code.push('-');
        }
        let digit = usize::from(byte % 32);
        code.push(char::from(*ALPHABET.get(digit).unwrap_or(&b'0')));
    }
    Ok(code)
}

/// Fold a presented recovery code into the form that was hashed.
///
/// Dashes, spaces and case are cosmetic. A user reading a code off a printout
/// should not be refused for typing it in lower case.
#[must_use]
pub fn normalize_recovery_code(presented: &str) -> String {
    presented
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> IdentityService {
        IdentityService::new(crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            tp_db::connect_lazy(
                &crate::config::AppConfig::for_tests().database,
                tp_db::Roles::SERVE,
            )
            .expect("a lazy pool needs no database"),
            crate::config::AppConfig::for_tests(),
            tokio_util::sync::CancellationToken::new(),
        )))
    }

    /// A service holding a two-version keyring, as an instance mid-rotation has.
    fn service_mid_rotation() -> IdentityService {
        let mut config = crate::config::AppConfig::for_tests();
        config.security.encryption_keys = vec![
            crate::config::EncryptionKey {
                version: 1,
                material: secrecy::SecretString::from("0123456789abcdef0123456789abcdef"),
            },
            crate::config::EncryptionKey {
                version: 2,
                material: secrecy::SecretString::from("fedcba9876543210fedcba9876543210"),
            },
        ];
        IdentityService::new(crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE)
                .expect("a lazy pool needs no database"),
            config,
            tokio_util::sync::CancellationToken::new(),
        )))
    }

    #[tokio::test]
    async fn an_account_without_a_password_accepts_none() {
        let hash = spawn_hash("bicycle harbour lantern".to_owned())
            .await
            .expect("hashing works");
        for (password, stored, expected) in [
            ("bicycle harbour lantern", Some(hash.clone()), true),
            ("bicycle harbour lanterns", Some(hash), false),
            ("bicycle harbour lantern", None, false),
            ("outhey/timing-equalisation/not-a-password", None, false),
            ("", None, false),
        ] {
            assert_eq!(
                spawn_verify(password.to_owned(), stored).await.ok(),
                Some(expected),
                "{password:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_sealed_seed_is_opened_with_the_version_its_row_names() {
        // Rotation is online and batched, so between adding `v2` and finishing
        // the rewrite there are rows still sealed under `v1`. Opening those
        // with the active key fails every second factor on the instance.
        let service = service_mid_rotation();
        let v1 = "0123456789abcdef0123456789abcdef";
        let v2 = "fedcba9876543210fedcba9876543210";

        assert_eq!(service.master_key(), (2, v2));
        // Both spellings the column carries: `v2` from the envelope, and the
        // bare `1` from the identity slice's own seal.
        assert_eq!(service.key_material_for(Some("v1")), v1);
        assert_eq!(service.key_material_for(Some("1")), v1);
        assert_eq!(service.key_material_for(Some("v2")), v2);
        // Absent or unreadable falls back to the active version, which is what
        // the old code did unconditionally.
        assert_eq!(service.key_material_for(None), v2);
        assert_eq!(service.key_material_for(Some("v9")), v2);
        assert_eq!(service.key_material_for(Some("latest")), v2);
    }

    #[tokio::test]
    async fn a_csrf_token_is_bound_to_its_session_token() {
        // The double-submit value is derived from the session token, so a token
        // lifted from one session does not validate against another. That is
        // the property a randomly minted CSRF cookie does not have.
        let service = service();
        let a = SessionToken::generate().expect("entropy");
        let b = SessionToken::generate().expect("entropy");

        let token_a = service.csrf_token(a.expose());
        assert!(service.csrf_matches(a.expose(), &token_a));
        assert!(!service.csrf_matches(b.expose(), &token_a));
        assert_ne!(token_a, service.csrf_token(b.expose()));
        // And it is not the session token, nor derived with the session pepper.
        assert_ne!(token_a, a.expose());
        assert_ne!(
            token_a.as_bytes(),
            service.session_pepper().digest(a.as_bytes())
        );
    }

    #[tokio::test]
    async fn a_csrf_check_refuses_an_empty_or_truncated_token() {
        let service = service();
        let token = SessionToken::generate().expect("entropy");
        let expected = service.csrf_token(token.expose());
        assert!(!service.csrf_matches(token.expose(), ""));
        assert!(!service.csrf_matches(token.expose(), &expected[..8]));
        assert!(!service.csrf_matches(token.expose(), &format!("{expected}x")));
    }

    #[tokio::test]
    async fn the_configured_lifetimes_reach_the_policy() {
        let service = service();
        let lifetime = service.lifetime();
        assert_eq!(lifetime.idle, Duration::hours(168));
        assert_eq!(lifetime.absolute, Duration::hours(720));

        let lockout = service.lockout_policy();
        assert_eq!(lockout.max_attempts, 10);
        assert_eq!(lockout.window, Duration::minutes(15));
        assert_eq!(lockout.base_duration, Duration::minutes(15));
        assert_eq!(lockout.max_duration, Duration::hours(24));
    }

    #[tokio::test]
    async fn the_password_policy_never_drops_below_the_absolute_minimum() {
        let mut config = crate::config::AppConfig::for_tests();
        config.security.password_min_length = 4;
        let ctx = crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).expect("lazy"),
            config,
            tokio_util::sync::CancellationToken::new(),
        ));
        let service = IdentityService::new(ctx);
        assert_eq!(
            service.password_policy().minimum_length(),
            tp_domain::auth::password::ABSOLUTE_MIN_LENGTH
        );
    }

    #[test]
    fn a_recovery_code_is_readable_and_folds_back_to_what_was_hashed() {
        let code = generate_recovery_code().expect("entropy");
        assert_eq!(code.len(), RECOVERY_GROUP * 2 + 1);
        assert_eq!(code.chars().filter(|c| *c == '-').count(), 1);
        // The excluded letters never appear, so a code read off a screen does
        // not turn a 0 into an O.
        assert!(!code.contains(['I', 'L', 'O', 'U']));

        let folded = normalize_recovery_code(&code);
        assert_eq!(folded.len(), RECOVERY_GROUP * 2);
        assert_eq!(normalize_recovery_code(&code.to_lowercase()), folded);
        assert_eq!(normalize_recovery_code(&code.replace('-', " ")), folded);
        assert_eq!(normalize_recovery_code(&format!("  {code}  ")), folded);
    }

    #[test]
    fn two_recovery_codes_are_never_the_same() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..256 {
            assert!(seen.insert(generate_recovery_code().expect("entropy")));
        }
    }

    #[test]
    fn a_rotation_that_means_compromise_names_the_matching_revocation() {
        assert_eq!(
            sibling_revocation(RotationReason::PasswordChange),
            Some(RevocationReason::PasswordChange)
        );
        assert_eq!(
            sibling_revocation(RotationReason::MfaChange),
            Some(RevocationReason::MfaChange)
        );
        assert_eq!(sibling_revocation(RotationReason::Login), None);
        assert_eq!(sibling_revocation(RotationReason::Reauth), None);
    }

    #[test]
    fn a_key_principal_is_never_mistaken_for_a_session() {
        let key = Principal::ApiKey(Box::new(ApiKeyPrincipal {
            key_id: ApiKeyId::new(),
            public_id: "01J9X0H7K3Q8M2N5P6R7S8T9V0".to_owned(),
            workspace_id: Some(WorkspaceId::new()),
            workspace_group_id: None,
            scopes: vec!["campaigns:read".to_owned()],
            granted_role: Role::Admin,
            created_by_user_id: Some(UserId::new()),
        }));
        assert!(key.as_session().is_none());
        // design-api.md §2.6: a key must never reach a session-only endpoint.
        assert!(matches!(
            key.require_session(),
            Err(AuthError::Unauthenticated)
        ));
        assert!(key.label().starts_with("api key "));
        assert!(matches!(key.actor(), Actor::ApiKey(_)));
    }
}
