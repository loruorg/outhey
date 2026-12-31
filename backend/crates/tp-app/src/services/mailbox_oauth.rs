//! Connecting a Google or Microsoft mailbox by OAuth consent.
//!
//! This is the door the product was missing. `mailbox` could hold an OAuth
//! mailbox, `mailbox_credential` could hold its refresh token, `tp_mail::oauth`
//! could exchange and refresh one — and there was no route that started the
//! consent, so a fresh install could not connect a mailbox at all.
//!
//! # `state` is a CSRF token, not a lookup key
//!
//! The single most commonly botched part of this flow, so it is spelled out.
//!
//! * It is 32 bytes from the OS CSPRNG, base64url-encoded, returned to the
//!   caller **once**. Only its SHA-256 is stored, so a database read yields
//!   nothing that can be presented to the callback.
//! * It expires in [`STATE_TTL_MINUTES`] minutes. A consent screen left open
//!   overnight is not a valid consent tomorrow.
//! * It is **single use**. `mailbox_oauth::consume` claims it with one
//!   conditional `UPDATE`, and the claim is committed *before* the token
//!   exchange runs — so a failed exchange still burns the state. A state that
//!   could be presented twice is an account-linking primitive.
//! * It binds the **workspace** and, when a person started the flow, the
//!   **user**. The callback reads both from the row and never from its own
//!   query string, so a forged callback cannot attach a mailbox to a workspace
//!   its initiator never named.
//! * Every unusable state — expired, forged, already consumed — produces the
//!   same answer. Distinguishing them tells an attacker whether a state they
//!   hold was ever real.
//!
//! # The callback is unauthenticated, so it trusts almost nothing
//!
//! `GET /mailboxes/oauth/callback` is a browser redirect from Google or
//! Microsoft. It carries no session and no key. `code` and `state` are the only
//! two parameters read; everything else in that query string is
//! attacker-controlled noise. The workspace, the provider, the redirect URI, the
//! reconnect target and the initiating user all come out of the state row.
//!
//! # `redirect_uri` comes from `TP_PUBLIC_URL` and nowhere else
//!
//! Never from `Host`, `X-Forwarded-Host` or a request parameter. A
//! header-derived redirect URI is an open redirect at the exact moment an
//! authorization code is in flight, which hands the code to whoever set the
//! header.
//!
//! # No OAuth app configured is a correct state, not a broken one
//!
//! This project ships **no client credentials** and cannot: an OAuth client
//! secret in an open-source binary is a published secret. The operator registers
//! their own app in their own Google Cloud project or Entra tenant and sets
//! `TP_GOOGLE_CLIENT_ID` / `TP_GOOGLE_CLIENT_SECRET` (or the Microsoft pair).
//! With none set, [`MailboxOAuthService::start`] answers
//! [`OAuthConnectError::NotConfigured`], which the API renders as a `501` naming
//! the variables. That is a correctly configured self-hosted instance that has
//! not enabled this path yet.
//!
//! # The refresh token is the mailbox
//!
//! It is envelope-encrypted into `mailbox_credential` under
//! `oauth_refresh_token`, it is never returned by any endpoint, and it is never
//! logged. A grant that comes back without one is refused outright rather than
//! stored: it authenticates today and is dead in an hour, which is the failure
//! that looks like "the mailbox stopped working for no reason a week later".

use std::sync::Arc;

use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use tp_db::WorkspaceScope;
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::repo::domain::SealedSecret;
use tp_db::repo::mailbox as mailbox_repo;
use tp_db::repo::mailbox_oauth as repo;
use tp_domain::ids::{MailboxId, UserId, WorkspaceId};
use tp_mail::oauth::{OAuthClient, TokenSet, google, microsoft, pkce_pair};
use url::Url;

use crate::AppCtx;
use crate::entitlement::enforce;
use crate::services::domain::egress_guard;

/// How long a consent may sit unanswered, in minutes.
///
/// Long enough for an operator to read a Google consent screen and pick the
/// right account; short enough that a state captured from a browser history or
/// a proxy log is dead before anybody reads it.
pub const STATE_TTL_MINUTES: i64 = 15;

/// How long a settled consent is kept so the result endpoint can answer.
pub const RETENTION_HOURS: i64 = 24;

/// The API path the provider redirects back to.
///
/// **This is the value an operator registers with Google or Microsoft**, as
/// `{TP_PUBLIC_URL}{CALLBACK_PATH}`. It is fixed rather than configurable
/// because it must match the route this binary actually mounts, and a mismatch
/// surfaces at the provider as an opaque `redirect_uri_mismatch`.
pub const CALLBACK_PATH: &str = "/api/v1/mailboxes/oauth/callback";

/// Where the browser is sent after the callback has done its work.
///
/// A path under the instance's own public URL. Nothing about it is derived from
/// the request.
pub const RETURN_PATH: &str = "/app/mailboxes";

/// The number of random bytes behind a state token.
const STATE_BYTES: usize = 32;

/// Which provider a consent is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthProvider {
    /// Google Workspace or Gmail.
    Google,
    /// Microsoft 365 or Outlook.
    Microsoft,
}

impl OAuthProvider {
    /// Parse the `provider` field of a request.
    ///
    /// Accepts the `mailbox.provider` spellings design-api.md §4.6.1 fixes, so
    /// a client that read one enum out of the document does not have to learn a
    /// second one for this route.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "google_oauth" | "google" => Some(Self::Google),
            "microsoft_oauth" | "microsoft" => Some(Self::Microsoft),
            _ => None,
        }
    }

    /// The `mailbox.provider` value a connected mailbox carries.
    #[must_use]
    pub const fn as_mailbox_provider(self) -> &'static str {
        match self {
            Self::Google => "google_oauth",
            Self::Microsoft => "microsoft_oauth",
        }
    }

    /// The IMAP host. Both providers publish one fixed host.
    #[must_use]
    pub const fn imap_host(self) -> &'static str {
        match self {
            Self::Google => google::IMAP_HOST,
            Self::Microsoft => microsoft::IMAP_HOST,
        }
    }

    /// The SMTP submission host.
    #[must_use]
    pub const fn smtp_host(self) -> &'static str {
        match self {
            Self::Google => google::SMTP_HOST,
            Self::Microsoft => microsoft::SMTP_HOST,
        }
    }

    /// The environment variables an operator sets to enable this path.
    #[must_use]
    pub const fn env_vars(self) -> (&'static str, &'static str) {
        match self {
            Self::Google => ("TP_GOOGLE_CLIENT_ID", "TP_GOOGLE_CLIENT_SECRET"),
            Self::Microsoft => ("TP_MICROSOFT_CLIENT_ID", "TP_MICROSOFT_CLIENT_SECRET"),
        }
    }

    /// Does this grant actually allow SMTP and IMAP?
    ///
    /// Checked while the operator is still in the flow. A grant missing the mail
    /// scope fails at the first send with a `535` that reads like a bad
    /// password, months after anyone remembers consenting.
    #[must_use]
    pub fn grants_mail_access(self, scopes: &[String]) -> bool {
        match self {
            Self::Google => google::grants_mail_access(scopes),
            Self::Microsoft => microsoft::grants_mail_access(scopes),
        }
    }
}

/// Why a consent could not be started, or could not be read back.
///
/// The callback does not use this: a browser redirect cannot render a problem
/// document, so every failure *after* the state is claimed is recorded on the
/// row and reported through `GET /mailboxes/oauth/result/{state}`.
#[derive(Debug, thiserror::Error)]
pub enum OAuthConnectError {
    /// This instance has no OAuth application for that provider. Not an error
    /// in the instance — a path the operator has not enabled.
    #[error("{detail}")]
    NotConfigured {
        /// Which provider.
        provider: &'static str,
        /// The sentence naming the variables to set.
        detail: String,
    },
    /// The request was well formed and still cannot be honoured.
    #[error("{0}")]
    Validation(String),
    /// No such mailbox, or no such consent, in this workspace.
    #[error("not found")]
    NotFound,
    /// The mailbox is not one this flow can reconnect.
    #[error("{0}")]
    Conflict(String),
    /// The plan's mailbox ceiling is reached.
    #[error("{0}")]
    Quota(String),
    /// The consent expired before anybody asked what happened to it.
    #[error("that authorization has expired")]
    Expired,
    /// No keyring, so nothing can be sealed. A configuration fault.
    #[error("this instance has no encryption keyring configured")]
    Crypto,
    /// Persistence failed.
    #[error("{0}")]
    Storage(String),
}

/// What `POST /mailboxes/oauth/start` produced.
///
/// `state` is returned to the caller **once** and is not recoverable from
/// anywhere afterwards.
///
/// `Debug` is written by hand and prints neither the state nor the authorize
/// URL. A derived one would look safe — `SecretString` redacts itself — while
/// printing the state anyway, because `authorize_url` carries it in its query
/// string. That is the shape of the bug where a value the product promises to
/// show once ends up in a log the first time somebody adds a tracing field.
pub struct Started {
    /// Where to send the operator's browser.
    pub authorize_url: Url,
    /// The CSRF token. Shown once; only its hash is stored.
    pub state: SecretString,
    /// When the state stops being acceptable.
    pub expires_at: DateTime<Utc>,
    /// The redirect URI that was sent, so an operator can confirm what to
    /// register with the provider.
    pub redirect_uri: String,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Started")
            .field("authorize_url", &"<redacted: carries the state>")
            .field("state", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

impl Started {
    /// The state token, for the one caller that puts it in a response body.
    #[must_use]
    pub fn state(&self) -> &str {
        self.state.expose_secret()
    }
}

/// How a consent finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A mailbox was connected, and a probe is queued against it.
    Connected(MailboxId),
    /// It came back and did not work. The code is one of
    /// [`OAuthConnectError`]'s siblings on the row; see the module's failure
    /// catalogue.
    Failed(&'static str),
}

/// The callback's result, once the state has been claimed.
#[derive(Debug, Clone, Copy)]
pub struct Completed {
    /// The workspace the consent was bound to.
    pub workspace_id: WorkspaceId,
    /// What happened.
    pub outcome: Outcome,
}

/// What a consent is being started for.
#[derive(Debug, Clone)]
pub struct StartRequest {
    /// Which provider.
    pub provider: OAuthProvider,
    /// The address the operator says they are connecting. Advisory: the address
    /// that lands on the mailbox is the one the provider returns.
    pub email_hint: Option<String>,
    /// The mailbox being reconnected, when this is a reconnect.
    pub reconnect: Option<MailboxId>,
}

/// Who is starting a consent.
///
/// **An API key is not a person.** `Principal::user_id()` answers "who is this
/// request attributable to", which for a key is the person who minted it — and
/// that person was not at the consent screen. So the caller states the kind, and
/// a user id travels only with a session.
#[derive(Debug, Clone, Copy)]
pub enum Initiator {
    /// A signed-in person.
    Session(UserId),
    /// An API key. Nobody is recorded as having consented.
    ApiKey,
}

impl Initiator {
    const fn kind(self) -> repo::InitiatorKind {
        match self {
            Self::Session(_) => repo::InitiatorKind::Session,
            Self::ApiKey => repo::InitiatorKind::ApiKey,
        }
    }

    const fn user(self) -> Option<UserId> {
        match self {
            Self::Session(user) => Some(user),
            Self::ApiKey => None,
        }
    }
}

/// The OAuth connection flow.
#[derive(Debug, Clone)]
pub struct MailboxOAuthService {
    ctx: AppCtx,
}

impl MailboxOAuthService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    // "Is this instance able to connect mailboxes for this provider" is
    // answered twice already, and neither answer went through here.
    //
    // The capability probe reads the config predicate directly —
    // `config.security.oauth.google_configured()` and its Microsoft twin, at
    // v1/system.rs:137-138 — and the connect path does not ask the question at
    // all: [`Self::client_with_redirect`] fails closed with
    // [`OAuthConnectError::NotConfigured`], which the API renders as a `501`
    // naming the two environment variables to set. A third copy of the
    // predicate could only ever agree with those two or be a bug.
    /// The redirect URI this instance registers with providers.
    ///
    /// Derived from `TP_PUBLIC_URL` and the fixed [`CALLBACK_PATH`]. **Never**
    /// from a request header: `Host` is attacker-controlled, and a redirect URI
    /// an attacker chooses is where the authorization code is delivered.
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.ctx.config().public_url_base())
    }

    /// Where the browser goes after the callback, with the result token on it.
    ///
    /// The token is the state, which the callback has just consumed: it is no
    /// longer usable *as* a state, and `GET /mailboxes/oauth/result/{state}` is
    /// authenticated and workspace-bound, so a leaked return URL buys nothing.
    #[must_use]
    pub fn return_url(&self, state: &str, status: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", state)
            .append_pair("status", status)
            .finish();
        format!(
            "{}{RETURN_PATH}?{query}",
            self.ctx.config().public_url_base()
        )
    }

    /// Start a consent: mint the state, seal the PKCE verifier, record the row,
    /// and return the URL to send the operator to.
    ///
    /// Nothing about the mailbox is created here. A consent that is never
    /// completed leaves one short-lived row and no mailbox.
    pub async fn start(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: &StartRequest,
        initiator: Initiator,
    ) -> Result<Started, OAuthConnectError> {
        let provider = request.provider;
        let client = self.client(provider)?;
        let now = self.ctx.now();
        let expires_at = now + Duration::minutes(STATE_TTL_MINUTES);
        let redirect_uri = self.redirect_uri();

        let email_hint = request
            .email_hint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_lowercase);
        if let Some(hint) = email_hint.as_deref()
            && !looks_like_address(hint)
        {
            return Err(OAuthConnectError::Validation(
                "`email` is not an email address.".to_owned(),
            ));
        }

        let (verifier, challenge) = pkce_pair();
        let state = mint_state()?;
        let id = repo::MailboxOAuthAuthorizationId::new();
        let sealed = self.seal_verifier(workspace, id, &verifier)?;

        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;

        // Housekeeping first, in the same transaction: the table holds one row
        // per operator click and nothing sweeps it, so the flow that creates a
        // row also retires the ones nobody will ask about again.
        repo::purge_before(&mut tx, workspace, now - Duration::hours(RETENTION_HOURS))
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;

        if let Some(mailbox_id) = request.reconnect {
            let mailbox = mailbox_repo::find(&mut tx, workspace, mailbox_id)
                .await
                .map_err(storage("mailbox"))?
                .ok_or(OAuthConnectError::NotFound)?;
            if mailbox.provider != provider.as_mailbox_provider() {
                return Err(OAuthConnectError::Conflict(format!(
                    "That mailbox connects as `{}`, not `{}`. Reconnecting it through this \
                     provider would change how it authenticates, which is a new connection \
                     rather than a repair.",
                    mailbox.provider,
                    provider.as_mailbox_provider()
                )));
            }
        } else if self.ctx.billing_enabled() {
            // Checked before the operator is sent to a consent screen. Learning
            // the plan is full *after* granting Google access to a mailbox is a
            // wasted consent and a support ticket.
            let counts = mailbox_repo::estate_counts(&mut tx, workspace, now)
                .await
                .map_err(storage("mailbox"))?;
            let connected = u64::try_from(counts.total.max(0)).unwrap_or(0);
            enforce::mailboxes(&mut tx, true, workspace, now, connected, 1)
                .await
                .map_err(|refusal| OAuthConnectError::Quota(refusal.to_string()))?;
        }

        repo::insert(
            &mut tx,
            &repo::NewAuthorization {
                id,
                workspace_id: workspace,
                provider: provider.as_mailbox_provider().to_owned(),
                state_hash: state_hash(state.expose_secret()),
                verifier: sealed,
                redirect_uri: redirect_uri.clone(),
                email_hint,
                mailbox_id: request.reconnect,
                initiator_kind: initiator.kind(),
                initiated_by: initiator.user(),
                expires_at,
            },
        )
        .await
        .map_err(storage("mailbox_oauth_authorization"))?;

        tx.commit()
            .await
            .map_err(storage_commit("mailbox_oauth_authorization"))?;

        Ok(Started {
            authorize_url: client.authorize_url(state.expose_secret(), &challenge),
            state,
            expires_at,
            redirect_uri,
        })
    }

    /// Claim a state and connect the mailbox behind it.
    ///
    /// `Err` means the state itself was unusable — never issued, already used,
    /// expired, or forged. The caller renders **one** message for all four.
    /// Everything that goes wrong after the claim is recorded on the row and
    /// reported as `Ok` with [`Outcome::Failed`], because by then the operator
    /// has a state they can ask about.
    pub async fn complete(&self, state: &str, code: &str) -> Result<Completed, OAuthConnectError> {
        let now = self.ctx.now();
        let (row, sealed) = self.claim(state, now).await?;
        let workspace = row.workspace_id;
        let scope = WorkspaceScope::system_for(workspace);

        match self.connect(&row, &sealed, code, now).await {
            Ok(mailbox_id) => {
                self.settle_succeeded(&scope, workspace, row.id, mailbox_id, now)
                    .await?;
                Ok(Completed {
                    workspace_id: workspace,
                    outcome: Outcome::Connected(mailbox_id),
                })
            }
            Err(failure) => {
                self.settle_failed(
                    &scope,
                    workspace,
                    row.id,
                    failure.code,
                    failure.detail.as_deref(),
                    now,
                )
                .await?;
                Ok(Completed {
                    workspace_id: workspace,
                    outcome: Outcome::Failed(failure.code),
                })
            }
        }
    }

    /// Record that the provider itself refused, before any code was issued.
    ///
    /// The state is still consumed: an operator who cancels at the consent
    /// screen and clicks the stale link again must start a fresh flow, not
    /// resume one whose parameters they can no longer see.
    pub async fn abandon(
        &self,
        state: &str,
        provider_error: &str,
        description: Option<&str>,
    ) -> Result<Completed, OAuthConnectError> {
        let now = self.ctx.now();
        let (row, _sealed) = self.claim(state, now).await?;
        let workspace = row.workspace_id;
        let scope = WorkspaceScope::system_for(workspace);
        // The provider's own words, truncated and stripped of control
        // characters: it is rendered back to an operator, and `access_denied`
        // alone does not tell them they picked the wrong Google account.
        let detail = describe_provider_error(provider_error, description);
        self.settle_failed(
            &scope,
            workspace,
            row.id,
            "provider_denied",
            Some(detail.as_str()),
            now,
        )
        .await?;
        Ok(Completed {
            workspace_id: workspace,
            outcome: Outcome::Failed("provider_denied"),
        })
    }

    /// What happened to a consent this workspace started.
    ///
    /// Bound to the initiating **person** when a person started it: the state
    /// travelled through a provider's redirect and a browser's history, and a
    /// second operator holding it is not evidence that they started the flow.
    pub async fn result(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        state: &str,
        caller: Initiator,
    ) -> Result<repo::AuthorizationRow, OAuthConnectError> {
        let mut conn = scope
            .acquire(self.ctx.pool())
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        let row = repo::find_for_result(&mut conn, workspace, &state_hash(state))
            .await
            .map_err(storage("mailbox_oauth_authorization"))?
            .ok_or(OAuthConnectError::NotFound)?;
        if let Some(initiator) = row.initiated_by
            && caller.user() != Some(initiator)
        {
            // `404`, not `403`: confirming that a state exists but belongs to
            // somebody else is itself the fact worth withholding.
            return Err(OAuthConnectError::NotFound);
        }
        if row.status == repo::AuthorizationStatus::Pending.as_str()
            && row.expires_at <= self.ctx.now()
        {
            return Err(OAuthConnectError::Expired);
        }
        Ok(row)
    }

    // ── the pieces ──────────────────────────────────────────────────────────

    /// Claim the state, and commit the claim before anything else runs.
    ///
    /// Committing first is the point. If the claim rode along with the token
    /// exchange in one transaction, a failed exchange would roll it back and the
    /// state would be presentable again — which is exactly the replay this flow
    /// must not permit.
    async fn claim(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<(repo::AuthorizationRow, SealedSecret), OAuthConnectError> {
        let scope = WorkspaceScope::system();
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        let claimed = repo::consume(&mut tx, &state_hash(state), now)
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        tx.commit()
            .await
            .map_err(storage_commit("mailbox_oauth_authorization"))?;
        claimed.ok_or(OAuthConnectError::NotFound)
    }

    async fn settle_succeeded(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: repo::MailboxOAuthAuthorizationId,
        mailbox: MailboxId,
        now: DateTime<Utc>,
    ) -> Result<(), OAuthConnectError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        repo::settle_succeeded(&mut tx, workspace, id, mailbox, now)
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        tx.commit()
            .await
            .map_err(storage_commit("mailbox_oauth_authorization"))
    }

    async fn settle_failed(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: repo::MailboxOAuthAuthorizationId,
        code: &str,
        detail: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), OAuthConnectError> {
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        repo::settle_failed(&mut tx, workspace, id, code, detail, now)
            .await
            .map_err(storage("mailbox_oauth_authorization"))?;
        tx.commit()
            .await
            .map_err(storage_commit("mailbox_oauth_authorization"))
    }

    /// Everything between a claimed state and a connected mailbox.
    async fn connect(
        &self,
        row: &repo::AuthorizationRow,
        sealed: &SealedSecret,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<MailboxId, Failure> {
        let provider = OAuthProvider::parse(&row.provider).ok_or_else(|| {
            Failure::new("storage_failed", "the stored provider is not one of ours")
        })?;
        let verifier = self.open_verifier(row, sealed)?;
        let client = self
            .client_with_redirect(provider, &row.redirect_uri)
            .map_err(|error| Failure::new("provider_not_configured", error.to_string()))?;

        let tokens = client
            .exchange_code(code, verifier.expose_secret())
            .await
            .map_err(|error| Failure::new("token_exchange_failed", error.to_string()))?;

        if tokens.refresh_token.is_none() {
            return Err(Failure::new(
                "missing_refresh_token",
                "The provider issued no refresh token, so this mailbox would stop working \
                 within the hour and could not recover on its own. Remove this app's access \
                 from the account and connect it again; a repeat consent without a fresh \
                 grant returns no refresh token.",
            ));
        }
        if !provider.grants_mail_access(&tokens.scopes) {
            return Err(Failure::new(
                "insufficient_scope",
                "The consent did not include the mail scope, so SMTP and IMAP would reject \
                 this token with a `535` that reads like a bad password. Connect again and \
                 leave every requested permission ticked.",
            ));
        }

        let address = address_from(&tokens).ok_or_else(|| {
            Failure::new(
                "address_unknown",
                "The provider returned no address for the account that consented, so there is \
                 nothing to connect. This normally means the `email` scope was declined.",
            )
        })?;

        let scope = WorkspaceScope::system_for(row.workspace_id);
        match row.mailbox_id {
            Some(mailbox_id) => {
                self.reconnect(&scope, row, mailbox_id, &address, &tokens, now)
                    .await
            }
            None => {
                self.connect_new(&scope, row, provider, &address, &tokens, now)
                    .await
            }
        }
    }

    /// A brand-new mailbox, landing in `setup_pending` with a probe queued.
    async fn connect_new(
        &self,
        scope: &WorkspaceScope,
        row: &repo::AuthorizationRow,
        provider: OAuthProvider,
        address: &str,
        tokens: &TokenSet,
        now: DateTime<Utc>,
    ) -> Result<MailboxId, Failure> {
        let workspace = row.workspace_id;
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(failure_storage)?;

        if mailbox_repo::find_by_email(&mut tx, workspace, address)
            .await
            .map_err(failure_storage)?
            .is_some()
        {
            return Err(Failure::new(
                "mailbox_exists",
                format!("`{address}` is already connected in this workspace."),
            ));
        }

        if self.ctx.billing_enabled() {
            let counts = mailbox_repo::estate_counts(&mut tx, workspace, now)
                .await
                .map_err(failure_storage)?;
            let connected = u64::try_from(counts.total.max(0)).unwrap_or(0);
            enforce::mailboxes(&mut tx, true, workspace, now, connected, 1)
                .await
                .map_err(|refusal| Failure::new("quota_exceeded", refusal.to_string()))?;
        }

        let mailbox = mailbox_repo::insert(
            &mut tx,
            &mailbox_repo::NewMailbox {
                id: MailboxId::new(),
                workspace_id: workspace,
                domain_id: None,
                provider_tenant_id: None,
                email: address.to_owned(),
                provider: provider.as_mailbox_provider().to_owned(),
                sender_first_name: None,
                sender_last_name: None,
                daily_campaign_limit: 50,
                tags: Vec::new(),
                connection: mailbox_repo::ConnectionFacts {
                    imap_host: Some(provider.imap_host().to_owned()),
                    imap_port: Some(993),
                    imap_security: Some("tls".to_owned()),
                    imap_username: Some(address.to_owned()),
                    smtp_host: Some(provider.smtp_host().to_owned()),
                    smtp_port: Some(587),
                    smtp_security: Some("starttls".to_owned()),
                    smtp_username: Some(address.to_owned()),
                    allow_insecure_transport: false,
                    // Deliberately absent. The hosts are the provider's own
                    // published endpoints, not something a lookup discovered,
                    // and none of the catalogue's methods (`mx_table`, `srv`,
                    // `autoconfig`, `probe`) actually ran. Recording one of them
                    // would be a fabricated provenance.
                    discovery_method: None,
                    ..mailbox_repo::ConnectionFacts::default()
                },
                created_by: row.initiated_by,
            },
        )
        .await
        .map_err(failure_storage)?;

        self.store_grant(
            &mut tx,
            workspace,
            mailbox.id,
            row.initiated_by,
            tokens,
            now,
        )
        .await?;
        mailbox_repo::record_transition(
            &mut tx,
            workspace,
            mailbox.id,
            "status",
            None,
            "setup_pending",
            "oauth_connected",
            Some("consent completed; the connection probe decides whether it can send"),
            &serde_json::json!({ "provider": provider.as_mailbox_provider() }),
            actor_kind(row),
            row.initiated_by,
            now,
        )
        .await
        .map_err(failure_storage)?;
        enqueue_probe(
            &mut tx,
            workspace,
            mailbox.id,
            "connect",
            row.initiated_by,
            now,
        )
        .await?;

        tx.commit().await.map_err(commit_failure)?;
        Ok(mailbox.id)
    }

    /// A repair of an existing mailbox: new tokens, same address, probe again.
    async fn reconnect(
        &self,
        scope: &WorkspaceScope,
        row: &repo::AuthorizationRow,
        mailbox_id: MailboxId,
        address: &str,
        tokens: &TokenSet,
        now: DateTime<Utc>,
    ) -> Result<MailboxId, Failure> {
        let workspace = row.workspace_id;
        let mut tx = scope
            .begin(self.ctx.pool())
            .await
            .map_err(failure_storage)?;

        let mailbox = mailbox_repo::find(&mut tx, workspace, mailbox_id)
            .await
            .map_err(failure_storage)?
            .ok_or_else(|| {
                Failure::new(
                    "mailbox_missing",
                    "The mailbox this reconnection was for no longer exists.",
                )
            })?;

        // The check that stops a reconnect from silently repointing a mailbox at
        // whichever account the operator happened to be signed into. Google's
        // account chooser defaults to the last-used account, and without this a
        // reconnect quietly starts sending everyone's follow-ups from the wrong
        // address.
        if !mailbox.email.eq_ignore_ascii_case(address) {
            return Err(Failure::new(
                "wrong_account",
                format!(
                    "You consented as `{address}`, but this mailbox is `{}`. Nothing was \
                     changed. Sign out of the other account, or connect `{address}` as a new \
                     mailbox.",
                    mailbox.email
                ),
            ));
        }

        self.store_grant(
            &mut tx,
            workspace,
            mailbox_id,
            row.initiated_by,
            tokens,
            now,
        )
        .await?;

        // Back to `setup_pending`, not straight to `active`. A refreshed token
        // that authenticates is not evidence that the mailbox can send — that is
        // what the probe is for, and it is the difference between a repair and a
        // mailbox that looks fixed and silently drops mail.
        mailbox_repo::set_status(
            &mut tx,
            workspace,
            mailbox_id,
            mailbox_repo::MailboxStatus::SetupPending,
            None,
            &serde_json::json!({}),
            now,
        )
        .await
        .map_err(failure_storage)?;
        mailbox_repo::record_transition(
            &mut tx,
            workspace,
            mailbox_id,
            "status",
            Some(mailbox.status.as_str()),
            "setup_pending",
            "oauth_reconnected",
            Some("fresh consent stored; the probe decides whether it can send again"),
            &serde_json::json!({ "provider": mailbox.provider }),
            actor_kind(row),
            row.initiated_by,
            now,
        )
        .await
        .map_err(failure_storage)?;
        enqueue_probe(
            &mut tx,
            workspace,
            mailbox_id,
            "reauth",
            row.initiated_by,
            now,
        )
        .await?;

        tx.commit().await.map_err(commit_failure)?;
        Ok(mailbox_id)
    }

    /// Seal the tokens into `mailbox_credential` and record the grant's shape.
    ///
    /// The refresh token is the mailbox. It is sealed under a per-row key whose
    /// AAD binds it to this credential row, so a row copied to another mailbox
    /// fails to decrypt rather than quietly authenticating as somebody else.
    async fn store_grant(
        &self,
        tx: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        created_by: Option<UserId>,
        tokens: &TokenSet,
        now: DateTime<Utc>,
    ) -> Result<(), Failure> {
        let keyring = self.ctx.keyring().cloned().ok_or_else(|| {
            Failure::new("crypto_unavailable", OAuthConnectError::Crypto.to_string())
        })?;

        if let Some(refresh) = tokens.refresh_token.as_ref() {
            let id = mailbox_repo::MailboxCredentialId::new();
            let sealed = seal(
                &keyring,
                workspace,
                "mailbox_credential",
                "secret",
                id.as_uuid(),
                refresh.expose_secret().as_bytes(),
            )?;
            mailbox_repo::store_credential(
                tx,
                id,
                workspace,
                mailbox,
                mailbox_repo::CredentialPurpose::OauthRefreshToken,
                &sealed,
                None,
                created_by,
            )
            .await
            .map_err(failure_storage)?;
        }

        let id = mailbox_repo::MailboxCredentialId::new();
        let sealed = seal(
            &keyring,
            workspace,
            "mailbox_credential",
            "secret",
            id.as_uuid(),
            tokens.access_token.expose_secret().as_bytes(),
        )?;
        mailbox_repo::store_credential(
            tx,
            id,
            workspace,
            mailbox,
            mailbox_repo::CredentialPurpose::OauthAccessToken,
            &sealed,
            tokens.expires_at,
            created_by,
        )
        .await
        .map_err(failure_storage)?;

        // Scopes and expiry are not secrets: they drive the reconnection sweep
        // and the "which scopes did we actually get" panel, so they live on the
        // mailbox row where a screen can read them.
        mailbox_repo::record_oauth_grant(tx, workspace, mailbox, &tokens.scopes, tokens.expires_at)
            .await
            .map_err(failure_storage)?;
        let _ = now;
        Ok(())
    }

    /// Refresh before authentication. Serialize providers that rotate the
    /// refresh token so IMAP and SMTP cannot exchange the same grant twice.
    pub(crate) async fn ensure_fresh(
        &self,
        conn: &mut sqlx::PgConnection,
        row: &mailbox_repo::MailboxRow,
    ) -> Result<(), tp_domain::error::DomainError> {
        use crate::jobs::mailbox_probe::{KeyringOpener, SecretOpener as _};
        use sqlx::Connection as _;
        use tp_domain::error::DomainError;
        use tp_mail::oauth::EXPIRY_SKEW;
        let now = self.ctx.now();
        if row
            .oauth_expires_at
            .is_none_or(|expires| expires > now + EXPIRY_SKEW)
        {
            return Ok(());
        }
        let reconnect = || {
            DomainError::whole_request(
                "oauth_reconnect",
                "Reconnect this mailbox and grant access to mail.",
            )
        };
        let storage_error = || {
            DomainError::whole_request(
                "oauth_storage",
                "Check the database and the encryption keys for this server.",
            )
        };
        let mut tx = conn.begin().await.map_err(|_| storage_error())?;
        let workspace = row.workspace_id;
        let mailbox = row.id;
        let lock=sqlx::query(
            "select id from mailbox where workspace_id=$1 and id=$2 and deleted_at is null and oauth_expires_at <= $3 for update"
        ).bind(workspace.as_uuid()).bind(mailbox.as_uuid()).bind(now+EXPIRY_SKEW)
        .fetch_optional(&mut *tx).await.map_err(|_|storage_error())?;
        if lock.is_none() {
            return tx
                .commit()
                .await
                .map_err(tp_db::DbError::from)
                .map_err(|_| storage_error());
        }
        let current = mailbox_repo::find(&mut tx, workspace, mailbox)
            .await
            .map_err(|_| storage_error())?
            .ok_or_else(reconnect)?;
        let provider = OAuthProvider::parse(&current.provider).ok_or_else(reconnect)?;
        let opener = KeyringOpener::new(self.ctx.keyring().cloned().ok_or_else(storage_error)?);
        let mut open = async |purpose| {
            let (id, sealed) =
                mailbox_repo::active_credential(&mut tx, workspace, mailbox, purpose)
                    .await
                    .map_err(|_| storage_error())?
                    .ok_or_else(reconnect)?;
            opener.open(workspace, id, &sealed)
        };
        let previous = TokenSet {
            access_token: open(mailbox_repo::CredentialPurpose::OauthAccessToken).await?,
            refresh_token: Some(open(mailbox_repo::CredentialPurpose::OauthRefreshToken).await?),
            expires_at: current.oauth_expires_at,
            scopes: current.oauth_scopes,
            token_type: "Bearer".to_owned(),
            id_token: None,
        };
        let client = self.client(provider).map_err(|_| {
            DomainError::whole_request(
                "oauth_configuration",
                "Check the OAuth client settings on this server.",
            )
        })?;
        let tokens = client.ensure_fresh(&previous).await.map_err(|error| {
            if error.is_retryable() {
                DomainError::whole_request(
                    "oauth_unavailable",
                    "The mail provider could not renew the connection. Try again later.",
                )
            } else {
                reconnect()
            }
        })?;
        if !provider.grants_mail_access(&tokens.scopes) {
            return Err(reconnect());
        }
        self.store_grant(&mut tx, workspace, mailbox, None, &tokens, now)
            .await
            .map_err(|_| storage_error())?;
        tx.commit()
            .await
            .map_err(tp_db::DbError::from)
            .map_err(|_| storage_error())
    }

    /// The OAuth client for this instance's registered application.
    fn client(&self, provider: OAuthProvider) -> Result<OAuthClient, OAuthConnectError> {
        let redirect = self.redirect_uri();
        self.client_with_redirect(provider, &redirect)
    }

    /// The same, against a redirect URI that was recorded earlier.
    ///
    /// The exchange must repeat the redirect URI the consent was started with
    /// (RFC 6749 §4.1.3). Taking it from the row rather than recomputing it
    /// means a `TP_PUBLIC_URL` changed mid-flight fails at the provider with a
    /// clear mismatch instead of succeeding against the wrong registration.
    fn client_with_redirect(
        &self,
        provider: OAuthProvider,
        redirect_uri: &str,
    ) -> Result<OAuthClient, OAuthConnectError> {
        let oauth = &self.ctx.config().security.oauth;
        let (id_var, secret_var) = provider.env_vars();
        let not_configured = || OAuthConnectError::NotConfigured {
            provider: provider.as_mailbox_provider(),
            detail: format!(
                "This instance has no {} OAuth application. outhey ships no client \
                 credentials of its own — an OAuth client in an open-source binary is a \
                 published secret — so register an application in your own tenant and set \
                 `{id_var}` and `{secret_var}`. Nothing is broken; this path is simply not \
                 enabled yet.",
                match provider {
                    OAuthProvider::Google => "Google",
                    OAuthProvider::Microsoft => "Microsoft",
                }
            ),
        };

        let guard = egress_guard(self.ctx.config())
            .map_err(|error| OAuthConnectError::Storage(error.to_string()))?;
        let clock = Arc::clone(self.ctx.clock());

        let config = match provider {
            OAuthProvider::Google => {
                let client_id = oauth.google_client_id.clone().ok_or_else(not_configured)?;
                let secret = oauth.google_client_secret.clone();
                if secret.is_none() {
                    return Err(not_configured());
                }
                google::config(client_id, secret, redirect_uri.to_owned())
            }
            OAuthProvider::Microsoft => {
                let client_id = oauth
                    .microsoft_client_id
                    .clone()
                    .ok_or_else(not_configured)?;
                let secret = oauth.microsoft_client_secret.clone();
                if secret.is_none() {
                    return Err(not_configured());
                }
                microsoft::config_for_tenant(
                    &oauth.microsoft_tenant,
                    client_id,
                    secret,
                    redirect_uri.to_owned(),
                )
            }
        }
        .map_err(|error| OAuthConnectError::Validation(error.to_string()))?;

        Ok(OAuthClient::new(config, guard, clock))
    }

    fn seal_verifier(
        &self,
        workspace: WorkspaceId,
        id: repo::MailboxOAuthAuthorizationId,
        verifier: &SecretString,
    ) -> Result<SealedSecret, OAuthConnectError> {
        let keyring = self.ctx.keyring().ok_or(OAuthConnectError::Crypto)?;
        seal(
            keyring,
            workspace,
            "mailbox_oauth_authorization",
            "verifier",
            id.as_uuid(),
            verifier.expose_secret().as_bytes(),
        )
        .map_err(|_| OAuthConnectError::Crypto)
    }

    fn open_verifier(
        &self,
        row: &repo::AuthorizationRow,
        sealed: &SealedSecret,
    ) -> Result<SecretString, Failure> {
        let keyring = self.ctx.keyring().ok_or_else(|| {
            Failure::new("crypto_unavailable", OAuthConnectError::Crypto.to_string())
        })?;
        let aad = Aad::for_row(
            row.workspace_id.as_uuid(),
            "mailbox_oauth_authorization",
            "verifier",
            row.id.as_uuid(),
        );
        let envelope = Envelope::from_columns(
            sealed.ciphertext.clone(),
            &sealed.nonce,
            &sealed.key_id,
            Some(&sealed.alg),
        )
        .map_err(|_| Failure::new("crypto_unavailable", "the stored verifier cannot be read"))?;
        let plaintext = envelope
            .open(keyring, dek::MAILBOX_CREDENTIAL, &aad)
            .map_err(|_| {
                Failure::new(
                    "crypto_unavailable",
                    "the stored verifier cannot be decrypted with the configured keyring",
                )
            })?;
        let text = String::from_utf8(plaintext.to_vec())
            .map_err(|_| Failure::new("crypto_unavailable", "the stored verifier is not text"))?;
        Ok(SecretString::from(text))
    }
}

/// A failure that happens after the state has been claimed.
///
/// Not an [`OAuthConnectError`] on purpose: these are recorded on the row and
/// read back through the result endpoint, never rendered as a problem document,
/// because the caller at that moment is a browser following a redirect.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    detail: Option<String>,
}

impl Failure {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: Some(detail.into()),
        }
    }
}

/// A persistence failure, as the tenant will read it.
///
/// # `Failure::detail` is a tenant-visible sink
///
/// [`OAuthConnectService::complete`] hands `failure.detail` to `settle_failed`,
/// which writes it to `mailbox_oauth_state.error_detail`, and
/// `v1/mailbox_oauth.rs:414` serialises that column into
/// `ResultResponse.error_detail` on `GET /mailboxes/oauth/result/{state}`. It is
/// a response body with two extra hops in front of it.
///
/// This is **not** the same sink as [`OAuthConnectError::Storage`], which also
/// carries a database `Display` but is mapped at the edge to a bare
/// `ApiError::new(ErrorCode::InternalError).with_source(…)` — a 500, whose
/// `detail` `to_problem_json` suppresses, with the cause going to the log. The
/// two look alike in this file and diverge entirely at the edge, which is why
/// each has its own function rather than one shared helper.
///
/// Passing the `DbError`'s whole `Display` through is safe, and safe for one
/// reason: no `DbError` variant's `Display` carries server-written text. That is
/// asserted across the type, with an exhaustive `match` so a new variant cannot
/// slip past, by
/// `tp_db::error::tests::every_db_error_variant_is_classified_for_server_text`.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used directly as a `map_err` combinator, which hands the error over by value"
)]
fn failure_storage(error: tp_db::DbError) -> Failure {
    Failure::new("storage_failed", error.to_string())
}

/// The same, for a `commit()` — which does **not** hand back a `DbError`.
///
/// # This existed as `|error| Failure::new("storage_failed", error.to_string())`
///
/// Identical in shape to [`failure_storage`], and not identical in effect.
/// `PgTransaction::commit` returns a raw [`sqlx::Error`], and
/// `sqlx::Error::Database`'s `Display` is `"error returned from database: {0}"`
/// over the `PgDatabaseError` — which renders `db.message()` verbatim. A commit
/// that trips a deferred constraint, a `42501`, or any statement the server
/// refuses therefore put PostgreSQL's own words into
/// `mailbox_oauth_state.error_detail`, and a browser polling
/// `GET /mailboxes/oauth/result/{state}` read them back.
///
/// That is the same class of disclosure the `42501` arm in `tp-db/src/error.rs`
/// was fixed for — the name of an internal database object and the shape of the
/// deployment around it — reaching a tenant by a route that **never becomes a
/// `DbError`**, and which no audit built around the `DbError` type could see.
/// The invariant lives on that type; a value that skips the type skips the
/// invariant.
///
/// `From<sqlx::Error> for DbError` is the conversion that applies it: a
/// `42501` becomes the authored `INSUFFICIENT_PRIVILEGE` constant and the
/// server's message goes to `log_insufficient_privilege`; anything else becomes
/// `DbError::Sql`, whose `Display` is `"database error (SQLSTATE …)"`. The
/// operator keeps the SQLSTATE, which is the part that diagnoses.
///
/// Sixty-odd other `commit()` sites in this workspace already write
/// `.map_err(DbError::from)`. This one and `jobs/analytics_rollup.rs` were the
/// two that did not.
fn commit_failure(error: sqlx::Error) -> Failure {
    failure_storage(tp_db::DbError::from(error))
}

/// [`storage`], for the one call that hands back a raw [`sqlx::Error`].
///
/// `commit()` is the only place in this file where the error is not already a
/// `DbError`, and the four commits here each spelled their own
/// `|error| OAuthConnectError::Storage(error.to_string())` — which renders
/// `sqlx::Error::Database`'s `Display`, and therefore `db.message()`, the
/// server's own words.
///
/// Unlike [`commit_failure`] this one was **not** a live disclosure: the edge
/// maps `OAuthConnectError::Storage` to a bare 500 whose `detail`
/// `to_problem_json` suppresses, so the text went to the log. It is converted
/// anyway. The two mappers sat four lines apart in this file, looked identical,
/// and differed only in a suppression rule two crates away — which is not a
/// distinction the next person editing either one should have to rediscover.
fn storage_commit(resource: &'static str) -> impl Fn(sqlx::Error) -> OAuthConnectError {
    move |error| storage(resource)(tp_db::DbError::from(error))
}

fn storage(resource: &'static str) -> impl Fn(tp_db::DbError) -> OAuthConnectError {
    move |error| match error {
        tp_db::DbError::NotFound { .. } => OAuthConnectError::NotFound,
        other => OAuthConnectError::Storage(format!("{resource}: {other}")),
    }
}

/// The actor recorded on a transition: a person when a person consented.
const fn actor_kind(row: &repo::AuthorizationRow) -> &'static str {
    if row.initiated_by.is_some() {
        "user"
    } else {
        "system"
    }
}

/// Seal `plaintext` under a per-row key bound to this row's identity.
///
/// The field label is [`dek::MAILBOX_CREDENTIAL`] for both the credential rows
/// and the PKCE verifier. That is safe and deliberate: `per_row` specs feed the
/// **AAD** into the key derivation as well as the label, and the AAD names the
/// table, the column and the row id — so a verifier's key and a credential's key
/// are different keys even though they share a label. Adding a constant to
/// `tp_db::crypto::dek` for a value with a fifteen-minute lifetime would be a
/// shared-file edit for no security gain.
fn seal(
    keyring: &tp_db::crypto::master::Keyring,
    workspace: WorkspaceId,
    table: &str,
    column: &str,
    row_id: uuid::Uuid,
    plaintext: &[u8],
) -> Result<SealedSecret, Failure> {
    let aad = Aad::for_row(workspace.as_uuid(), table, column, row_id);
    let envelope = Envelope::seal(keyring, dek::MAILBOX_CREDENTIAL, &aad, plaintext)
        .map_err(|_| Failure::new("crypto_unavailable", "the secret could not be sealed"))?;
    Ok(SealedSecret {
        ciphertext: envelope.ciphertext,
        nonce: envelope.nonce.to_vec(),
        key_id: envelope.key_id,
        alg: envelope.alg.to_owned(),
    })
}

/// Queue the connection probe.
///
/// **Nothing reaches `active` without this having run.** A token that
/// authenticates but cannot send is the most common silent failure in this
/// category, and an OAuth grant is no exception: Microsoft ships
/// `SmtpClientAuthenticationDisabled = true` on new tenants, so a perfectly
/// valid token still cannot submit mail.
async fn enqueue_probe(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    kind: &str,
    by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<(), Failure> {
    let payload = serde_json::to_value(crate::jobs::mailbox_probe::Payload {
        mailbox_id: mailbox,
        kind: kind.to_owned(),
        probe_send: false,
    })
    .map_err(|error| Failure::new("storage_failed", error.to_string()))?;
    let mut job = tp_db::queue::Enqueue::new(crate::jobs::mailbox_probe::KIND, now)
        .for_workspace(workspace)
        .locked_on(format!("mailbox:{mailbox}"))
        .with_payload(payload);
    if let Some(user) = by {
        job = job.by_user(user);
    }
    tp_db::queue::enqueue(conn, &job)
        .await
        .map(|_| ())
        .map_err(failure_storage)
}

/// Mint a state token from the OS CSPRNG.
fn mint_state() -> Result<SecretString, OAuthConnectError> {
    use rand::TryRngCore as _;

    let mut bytes = [0_u8; STATE_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| OAuthConnectError::Storage("no entropy available".to_owned()))?;
    Ok(SecretString::from(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes),
    ))
}

/// The stored form of a state token.
#[must_use]
pub fn state_hash(state: &str) -> Vec<u8> {
    Sha256::digest(state.as_bytes()).to_vec()
}

/// The address the grant is for, from the OIDC id token.
///
/// The token came straight from the provider's token endpoint over a TLS
/// connection the egress guard pinned, so its claims are read without verifying
/// the signature — OIDC Core §3.1.3.7 allows exactly that for a token obtained
/// directly from the issuer. It is **not** accepted from anywhere else.
fn address_from(tokens: &TokenSet) -> Option<String> {
    let claims = tokens.id_token.as_ref().and_then(|token| {
        let payload = token.expose_secret().split('.').nth(1)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .ok()?;
        serde_json::from_slice::<serde_json::Value>(&bytes).ok()
    })?;
    // `email` on Google, and on Microsoft when the account has one;
    // `preferred_username` is the UPN, which is the sending address for a work
    // account that has no separate mail claim.
    ["email", "preferred_username", "upn"]
        .into_iter()
        .filter_map(|claim| claims.get(claim).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .map(str::to_lowercase)
        .find(|address| looks_like_address(address))
}

/// The shape check the `mailbox.email` column enforces, applied before the
/// insert so a provider oddity is a named failure rather than a `500`.
fn looks_like_address(value: &str) -> bool {
    value.len() >= 3
        && value.len() <= 320
        && value.contains('@')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The provider's refusal, in words an operator can act on.
///
/// Truncated and stripped of control characters: it is rendered back into a UI,
/// and a provider's `error_description` is arbitrary remote text.
fn describe_provider_error(error: &str, description: Option<&str>) -> String {
    let clean = |value: &str| -> String {
        value
            .chars()
            .filter(|c| !c.is_control())
            .take(400)
            .collect::<String>()
    };
    match description.map(clean).filter(|text| !text.is_empty()) {
        Some(text) => format!("{}: {text}", clean(error)),
        None if error.is_empty() => {
            "The provider refused the consent without saying why.".to_owned()
        }
        None => clean(error),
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

    /// The sink test for `mailbox_oauth_state.error_detail`.
    ///
    /// The regression it pins was live: `commit()` hands back a raw
    /// [`sqlx::Error`], whose `Display` for a `Database` variant renders the
    /// server's message verbatim, and that string was written straight to a
    /// column `GET /mailboxes/oauth/result/{state}` serialises. See
    /// [`commit_failure`] for the full route.
    ///
    /// `WorkerCrashed` rather than a fake `DatabaseError`, because the property
    /// is not about one SQLSTATE: it is that **no** `sqlx::Error`'s own `Display`
    /// survives the conversion. `WorkerCrashed`'s text is distinctive and needs
    /// no driver.
    #[test]
    fn a_commit_failure_reaches_the_oauth_result_endpoint_without_the_drivers_words() {
        let raw = sqlx::Error::WorkerCrashed.to_string();
        assert!(
            raw.contains("crashed background worker"),
            "premise of this test: the raw error has distinctive text of its own. Got {raw}"
        );

        let failure = commit_failure(sqlx::Error::WorkerCrashed);
        assert_eq!(
            failure.code, "storage_failed",
            "the stable code is what groups these for an operator, and it is authored here"
        );
        let detail = failure.detail.unwrap_or_default();
        assert!(
            !detail.contains(&raw),
            "the driver's own words reached `mailbox_oauth_state.error_detail`, which \
             `v1/mailbox_oauth.rs:414` serialises into `ResultResponse.error_detail`. \
             This is the defect `commit_failure` exists to close, and the shape it had \
             was `|error| Failure::new(\"storage_failed\", error.to_string())` — which \
             still compiles, and is still wrong. Got {detail}"
        );
        assert!(
            detail.starts_with("database error"),
            "and the caller must still be told it was storage rather than the provider. \
             Got {detail}"
        );
    }

    /// The `DbError` half of the same sink, kept separate from the `sqlx::Error`
    /// half because they are protected by different things.
    ///
    /// [`failure_storage`] is a verbatim passthrough of a `DbError`'s `Display`,
    /// and that is safe only while the type-level invariant holds. Stated here so
    /// the dependency is visible at the sink; enforced in `tp-db`.
    #[test]
    fn the_oauth_result_detail_is_a_passthrough_of_the_db_error_display() {
        let failure = failure_storage(tp_db::DbError::Config("an authored literal"));
        assert_eq!(
            failure.detail.as_deref(),
            Some("an authored literal"),
            "this sink is a passthrough by design. If that has changed, the type-level \
             invariant is no longer what protects this field and the doc on \
             `failure_storage` needs rewriting"
        );
    }

    #[test]
    fn a_state_is_never_stored_in_a_form_that_can_be_presented() {
        let first = mint_state().expect("entropy");
        let second = mint_state().expect("entropy");
        assert_ne!(first.expose_secret(), second.expose_secret());
        assert_eq!(
            first.expose_secret().len(),
            43,
            "32 bytes, base64url, no pad"
        );

        let hashed = state_hash(first.expose_secret());
        assert_eq!(hashed.len(), 32);
        assert!(
            !hashed
                .windows(4)
                .any(|window| first.expose_secret().as_bytes().starts_with(window)),
            "the stored value must not contain the token"
        );
        assert_ne!(hashed, state_hash(second.expose_secret()));
    }

    /// The state must not be printable from a `Started`, by any field.
    ///
    /// `authorize_url` is the trap: `SecretString` redacts itself, so a derived
    /// `Debug` reads as safe while printing the state out of the query string.
    #[test]
    fn debug_prints_neither_the_state_nor_the_url_that_carries_it() {
        let started = Started {
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth?state=SUPERSECRET"
                .parse()
                .expect("valid url"),
            state: SecretString::from("SUPERSECRET"),
            expires_at: DateTime::<Utc>::UNIX_EPOCH,
            redirect_uri: "https://mail.acme.example/api/v1/mailboxes/oauth/callback".to_owned(),
        };
        let rendered = format!("{started:?}");
        assert!(!rendered.contains("SUPERSECRET"), "{rendered}");
        assert!(
            rendered.contains("mailboxes/oauth/callback"),
            "the redirect URI is not a secret and is the one thing an operator has to check: \
             {rendered}"
        );
    }

    #[test]
    fn the_provider_enum_matches_the_mailbox_provider_column() {
        assert_eq!(
            OAuthProvider::parse("google_oauth"),
            Some(OAuthProvider::Google)
        );
        assert_eq!(
            OAuthProvider::parse("microsoft_oauth"),
            Some(OAuthProvider::Microsoft)
        );
        assert_eq!(OAuthProvider::parse("imap_smtp"), None);
        assert_eq!(
            OAuthProvider::Google.as_mailbox_provider(),
            "google_oauth",
            "the value must be one `mailbox.provider`'s check constraint admits"
        );
        assert_eq!(
            OAuthProvider::Microsoft.as_mailbox_provider(),
            "microsoft_oauth"
        );
    }

    #[test]
    fn the_named_environment_variables_are_the_ones_the_config_reads() {
        assert_eq!(
            OAuthProvider::Google.env_vars(),
            ("TP_GOOGLE_CLIENT_ID", "TP_GOOGLE_CLIENT_SECRET")
        );
        assert_eq!(
            OAuthProvider::Microsoft.env_vars(),
            ("TP_MICROSOFT_CLIENT_ID", "TP_MICROSOFT_CLIENT_SECRET")
        );
    }

    fn id_token(claims: &serde_json::Value) -> SecretString {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(claims).expect("json"));
        SecretString::from(format!("header.{payload}.signature"))
    }

    fn token_set(id: Option<SecretString>) -> TokenSet {
        TokenSet {
            access_token: SecretString::from("access"),
            refresh_token: Some(SecretString::from("refresh")),
            expires_at: None,
            scopes: vec![google::MAIL_SCOPE.to_owned()],
            token_type: "Bearer".to_owned(),
            id_token: id,
        }
    }

    #[test]
    fn the_address_comes_from_the_id_token_and_is_lowercased() {
        let tokens = token_set(Some(id_token(
            &serde_json::json!({ "email": "Ana@Acme.com" }),
        )));
        assert_eq!(address_from(&tokens).as_deref(), Some("ana@acme.com"));
    }

    #[test]
    fn a_work_account_with_only_a_upn_still_yields_an_address() {
        let tokens = token_set(Some(id_token(
            &serde_json::json!({ "preferred_username": "ana@acme.onmicrosoft.com" }),
        )));
        assert_eq!(
            address_from(&tokens).as_deref(),
            Some("ana@acme.onmicrosoft.com")
        );
    }

    #[test]
    fn a_grant_with_no_usable_address_is_refused_rather_than_guessed() {
        assert_eq!(address_from(&token_set(None)), None);
        let tokens = token_set(Some(id_token(&serde_json::json!({ "sub": "12345" }))));
        assert_eq!(
            address_from(&tokens),
            None,
            "a subject identifier is not an address; inventing one from it would connect a \
             mailbox nobody named"
        );
        let malformed = token_set(Some(SecretString::from("not-a-jwt")));
        assert_eq!(address_from(&malformed), None);
    }

    #[test]
    fn an_address_with_a_header_injection_attempt_is_refused() {
        let tokens = token_set(Some(id_token(
            &serde_json::json!({ "email": "ana@acme.com\r\nBcc: victim@example.com" }),
        )));
        assert_eq!(address_from(&tokens), None);
    }

    #[test]
    fn a_provider_refusal_keeps_its_own_words_and_drops_control_characters() {
        let text = describe_provider_error("access_denied", Some("user cancelled\r\nX: y"));
        assert!(text.starts_with("access_denied: "), "{text}");
        assert!(!text.contains('\r') && !text.contains('\n'), "{text}");
        assert_eq!(
            describe_provider_error("", None),
            "The provider refused the consent without saying why."
        );
    }

    #[test]
    fn the_mail_scope_is_what_decides_whether_a_grant_is_usable() {
        assert!(OAuthProvider::Google.grants_mail_access(&[google::MAIL_SCOPE.to_owned()]));
        assert!(
            !OAuthProvider::Google
                .grants_mail_access(&["https://www.googleapis.com/auth/gmail.send".to_owned()])
        );
        assert!(!OAuthProvider::Microsoft.grants_mail_access(&[microsoft::IMAP_SCOPE.to_owned()]));
        assert!(OAuthProvider::Microsoft.grants_mail_access(&[
            microsoft::IMAP_SCOPE.to_owned(),
            microsoft::SMTP_SCOPE.to_owned(),
        ]));
    }
}
