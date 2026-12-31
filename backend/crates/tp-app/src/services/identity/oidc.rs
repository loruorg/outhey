//! Bind the authorization request to this browser and the returned subject to
//! one local account. No caller outside this module can assert an identity.

mod provider;

use super::{AuthError, ClientInfo, IdentityService, LoginOutcome, UserRow};
use crate::{
    config::OidcConfig,
    services::{audit, workspace::WorkspaceService},
};
use sqlx::PgConnection;
use tp_db::{
    WorkspaceScope,
    repo::{oidc, session, user, workspace::invite::InviteRow},
};
use tp_domain::{
    auth::token::LinkToken,
    ids::{UserId, WorkspaceId},
};
use url::Url;
use uuid::Uuid;

/// Authorization URL and the separate, `HttpOnly` browser binding.
pub struct SignIn {
    /// Redirect only to an authorization endpoint from issuer discovery.
    pub url: Url,
    /// This value never goes to the provider.
    pub browser: String,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignIn(<redacted>)")
    }
}

struct VerifiedAccount {
    email: String,
    name: String,
    subject: String,
    groups: Vec<String>,
}

impl VerifiedAccount {
    fn from_claims(
        config: &OidcConfig,
        subject: &str,
        email: &str,
        verified: Option<bool>,
        display_name: Option<&str>,
        groups: &[String],
    ) -> Result<Self, AuthError> {
        let email = user::normalize_email(email);
        let (local, domain) = email.split_once('@').ok_or(AuthError::InvalidCredentials)?;
        if verified != Some(true)
            || local.is_empty()
            || !domain.contains('.')
            || domain.contains('@')
            || email.contains(char::is_whitespace)
            || email.len() > 254
            || subject.is_empty()
            || subject.len() > 255
            || (!config.allowed_email_domains.is_empty()
                && !config
                    .allowed_email_domains
                    .iter()
                    .any(|allowed| domain.eq_ignore_ascii_case(allowed.trim())))
        {
            return Err(AuthError::InvalidCredentials);
        }
        let name = display_name
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(local)
            .chars()
            .take(100)
            .collect();
        Ok(Self {
            email,
            name,
            subject: subject.to_owned(),
            groups: groups
                .iter()
                .filter(|group| config.admin_groups.contains(group))
                .cloned()
                .collect(),
        })
    }
}

fn binding(browser: &str, state: &str) -> [u8; 32] {
    session::link_digest(format!("{browser}:{state}").as_bytes())
}

// The invitation stays in the browser. Binding the entire cookie to the
// authorization request prevents replacing the invitation after sign-in.
fn invitation_token(cookie: &str) -> Result<Option<LinkToken>, AuthError> {
    let (browser, token) = cookie
        .split_once('.')
        .map_or((cookie, None), |(id, token)| (id, Some(token)));
    LinkToken::parse(browser).ok_or(AuthError::InvalidToken)?;
    token
        .map(|value| LinkToken::parse(value).ok_or(AuthError::InvalidToken))
        .transpose()
}

impl IdentityService {
    fn oidc_settings(&self) -> Result<&OidcConfig, AuthError> {
        self.ctx
            .config()
            .security
            .oidc
            .as_ref()
            .filter(|_| !self.ctx.config().egress.offline_mode)
            .ok_or(AuthError::NotFound)
    }

    /// Start a single-use request with PKCE, a nonce and a browser cookie.
    pub async fn begin_oidc(&self, invite: Option<&str>) -> Result<SignIn, AuthError> {
        let browser = LinkToken::generate().map_err(|_| AuthError::entropy())?;
        let browser = if let Some(token) = invite {
            WorkspaceService::new(self.ctx.clone())
                .lookup_invite(token)
                .await?;
            format!("{}.{token}", browser.expose())
        } else {
            browser.expose().to_owned()
        };
        let provider =
            provider::Provider::discover(self.ctx.config(), self.oidc_settings()?).await?;
        let (url, state, nonce, verifier) = provider.authorize();
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        oidc::begin(
            &mut conn,
            &binding(&browser, state.secret()),
            nonce.secret(),
            verifier.secret(),
        )
        .await?;
        Ok(SignIn { url, browser })
    }

    /// Consume state before exchanging the code. A valid token still has to
    /// pass the instance access policy and any local second factor.
    pub async fn complete_oidc(
        &self,
        browser: &str,
        state: &str,
        code: String,
        client: &ClientInfo,
    ) -> Result<(LoginOutcome, Option<LinkToken>), AuthError> {
        let config = self.oidc_settings()?;
        let token = invitation_token(browser)?;
        if state.is_empty() || state.len() > 256 || code.is_empty() || code.len() > 8192 {
            return Err(AuthError::InvalidToken);
        }
        let (nonce, verifier) = {
            let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
            oidc::consume(&mut conn, &binding(browser, state))
                .await?
                .ok_or(AuthError::InvalidToken)?
        };
        let provider = provider::Provider::discover(self.ctx.config(), config).await?;
        let account = provider.verify(code, nonce, verifier).await?;
        let mut invite = if let Some(token) = token {
            let row = WorkspaceService::new(self.ctx.clone())
                .lookup_invite(token.expose())
                .await?;
            if row.email_normalized != account.email {
                return Err(AuthError::InvalidCredentials);
            }
            Some((row, token))
        } else {
            None
        };
        let outcome = self
            .sign_in_oidc(&account, config, client, &mut invite)
            .await?;
        Ok((outcome, invite.map(|(_, token)| token)))
    }

    async fn sign_in_oidc(
        &self,
        account: &VerifiedAccount,
        config: &OidcConfig,
        client: &ClientInfo,
        invite: &mut Option<(InviteRow, LinkToken)>,
    ) -> Result<LoginOutcome, AuthError> {
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        let (user, id) = match oidc::find(&mut tx, &config.issuer_url, &account.subject).await? {
            Some(link) if link.disabled => return Err(AuthError::InvalidCredentials),
            Some(link) => (user::require(&mut tx, link.user_id).await?, link.id),
            None => {
                self.link_oidc(&mut tx, account, config, client, invite)
                    .await?
            }
        };
        if user.email_normalized != account.email
            || user.email_verified_at.is_none()
            || !user.can_authenticate()
        {
            return Err(AuthError::InvalidCredentials);
        }
        oidc::record_login(&mut tx, id, &account.groups).await?;
        self.finish_first_factor(tx, &user, client, true, Some(id))
            .await
    }

    async fn link_oidc(
        &self,
        tx: &mut PgConnection,
        account: &VerifiedAccount,
        config: &OidcConfig,
        client: &ClientInfo,
        invite: &mut Option<(InviteRow, LinkToken)>,
    ) -> Result<(UserRow, Uuid), AuthError> {
        let existing = user::find_by_email(tx, &account.email).await?;
        let provisioned = existing.is_none();
        let user = if let Some(user) = existing {
            user
        } else {
            // An administrator issued an invitation. Without one, both the
            // provider and the instance must allow self-registration.
            if invite.is_none()
                && (!config.auto_provision || self.ctx.config().security.disable_registration)
            {
                return Err(AuthError::RegistrationDisabled);
            }
            let mut user = user::insert(
                tx,
                &user::NewUser {
                    id: UserId::new(),
                    email: account.email.clone(),
                    name: account.name.clone(),
                    password_hash: None,
                    email_verified_at: Some(self.now()),
                    is_instance_admin: false,
                    locale: "en".into(),
                    timezone: self.ctx.config().features.default_timezone.clone(),
                },
            )
            .await?;
            let workspace = if let Some((row, token)) = invite.take() {
                WorkspaceService::new(self.ctx.clone())
                    .join_invite(tx, &row, token.expose(), user.id, client)
                    .await?;
                row.workspace_id
            } else {
                let workspace = WorkspaceId::new();
                Self::create_first_workspace(
                    tx,
                    workspace,
                    &format!("{}'s workspace", account.name),
                    &user,
                    client,
                )
                .await?;
                workspace
            };
            WorkspaceScope::system().apply(tx, true).await?;
            user.last_active_workspace_id = Some(workspace);
            user
        };
        let id = oidc::link(
            tx,
            user.id,
            &config.issuer_url,
            &account.subject,
            &account.email,
            provisioned,
        )
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
        audit::append(
            tx,
            &audit::instance_action("oidc.linked", &client.meta()).target(
                "user",
                user.id.as_uuid(),
                None,
            ),
        )
        .await?;
        Ok((user, id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn config() -> OidcConfig {
        OidcConfig {
            issuer_url: "https://id.example.org".to_owned(),
            client_id: "app".to_owned(),
            client_secret: None,
            scopes: vec!["openid".to_owned()],
            display_name: "Sign in".to_owned(),
            auto_provision: true,
            allowed_email_domains: vec!["Example.org".to_owned()],
            admin_groups: vec!["admins".to_owned()],
            redirect_path: "/auth/oidc/callback".to_owned(),
        }
    }

    #[test]
    fn sign_in_requires_verified_addresses_and_exact_domains() {
        let config = config();
        let claims = |email, verified| {
            VerifiedAccount::from_claims(
                &config,
                "one",
                email,
                verified,
                None,
                &["admins".into(), "other".into()],
            )
        };
        for verified in [None, Some(false)] {
            assert!(claims("me@example.org", verified).is_err());
        }
        for email in [
            "me@otherexample.org",
            "me@a.example.org",
            "me@other.org@example.org",
        ] {
            assert!(claims(email, Some(true)).is_err());
        }
        let account = claims("Me@Example.org", Some(true)).expect("verified");
        assert_eq!(account.email, "me@example.org");
        assert_eq!(account.groups, ["admins"]);
    }

    #[test]
    fn a_state_from_another_browser_does_not_match() {
        let browser = LinkToken::generate().expect("entropy");
        let other = LinkToken::generate().expect("entropy");
        let paired = format!("{}.{}", browser.expose(), other.expose());
        assert_eq!(
            invitation_token(&paired).expect("valid").as_ref(),
            Some(&other)
        );
        assert_ne!(binding(&paired, "a"), binding(browser.expose(), "a"));
        assert_ne!(binding(browser.expose(), "a"), binding(other.expose(), "a"));
        assert_ne!(
            binding(browser.expose(), "a"),
            binding(browser.expose(), "b")
        );
    }
}
