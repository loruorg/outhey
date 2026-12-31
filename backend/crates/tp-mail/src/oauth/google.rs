//! Google's OAuth endpoints, scopes and consent quirks.
//!
//! # The three things Google does differently
//!
//! 1. **A refresh token is issued once.** Only when `access_type=offline` and
//!    `prompt=consent` are both sent; a second consent without `prompt=consent`
//!    returns an access token and *no* refresh token. Both parameters are
//!    therefore not optional here, and [`config`] sets them unconditionally.
//! 2. **`https://mail.google.com/` is the scope that grants SMTP and IMAP.**
//!    The narrower `gmail.send` and `gmail.readonly` scopes work with the Gmail
//!    REST API and are rejected by the SMTP and IMAP `XOAUTH2` endpoints, which
//!    produces a `535` that reads like a bad password.
//! 3. **Refresh tokens expire.** A Google Cloud project in "Testing" publishing
//!    status expires them after seven days, which is the most common cause of a
//!    self-hosted install losing every Gmail mailbox a week after setup. Worth
//!    a `doctor` finding, and worth naming in the error text.

use std::sync::Arc;

use secrecy::SecretString;
use tp_domain::clock::Clock;
use url::Url;

use crate::egress::EgressGuard;
use crate::error::{MailError, Result};
use crate::oauth::client::{OAuthClient, ProviderConfig};

/// The consent endpoint.
pub const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";

/// The token endpoint.
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// The scope that grants SMTP and IMAP through `XOAUTH2`.
///
/// The trailing slash is part of it. `https://mail.google.com` without one is
/// not a registered scope and is rejected at consent.
pub const MAIL_SCOPE: &str = "https://mail.google.com/";

/// The scopes we ask for: full mail access plus the address itself, so the
/// mailbox can be labelled without a second API call.
pub const SCOPES: &[&str] = &[
    MAIL_SCOPE,
    "https://www.googleapis.com/auth/userinfo.email",
    "openid",
];

/// Google's SMTP submission host.
pub const SMTP_HOST: &str = "smtp.gmail.com";

/// Google's IMAP host.
pub const IMAP_HOST: &str = "imap.gmail.com";

/// Build the provider configuration.
pub fn config(
    client_id: impl Into<String>,
    client_secret: Option<SecretString>,
    redirect_uri: impl Into<String>,
) -> Result<ProviderConfig> {
    Ok(ProviderConfig {
        provider: "google",
        authorize_url: parse(AUTHORIZE_URL)?,
        token_url: parse(TOKEN_URL)?,
        client_id: client_id.into(),
        client_secret,
        redirect_uri: redirect_uri.into(),
        scopes: SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
        extra_authorize_params: vec![
            // Without this pair there is no refresh token, and the mailbox
            // stops working in an hour with no way to recover but reconsent.
            ("access_type".to_owned(), "offline".to_owned()),
            ("prompt".to_owned(), "consent".to_owned()),
            // Pre-fills the account chooser and stops a user connecting the
            // wrong Google account by muscle memory.
            ("include_granted_scopes".to_owned(), "true".to_owned()),
        ],
    })
}

/// Build a client.
pub fn client(
    client_id: impl Into<String>,
    client_secret: Option<SecretString>,
    redirect_uri: impl Into<String>,
    guard: Arc<EgressGuard>,
    clock: Arc<dyn Clock>,
) -> Result<OAuthClient> {
    Ok(OAuthClient::new(
        config(client_id, client_secret, redirect_uri)?,
        guard,
        clock,
    ))
}

/// Does this grant actually allow SMTP and IMAP?
///
/// Checked immediately after consent. A grant missing [`MAIL_SCOPE`] will fail
/// at the first send with a `535` that looks like a credential problem, and
/// telling the user *now* — while they are still in the connect flow — is the
/// difference between a re-click and a support ticket.
#[must_use]
pub fn grants_mail_access(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == MAIL_SCOPE)
}

fn parse(url: &str) -> Result<Url> {
    url.parse()
        .map_err(|err| MailError::Config(format!("google oauth url `{url}`: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_always_requests_offline_access() {
        let config = config("id", None, "https://app/cb").expect("config");
        let params: Vec<&str> = config
            .extra_authorize_params
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(params.contains(&"access_type"));
        assert!(
            params.contains(&"prompt"),
            "without prompt=consent a re-consent returns no refresh token"
        );
    }

    #[test]
    fn the_mail_scope_keeps_its_trailing_slash() {
        assert!(
            MAIL_SCOPE.ends_with('/'),
            "the slash is part of the scope name"
        );
        assert!(SCOPES.contains(&MAIL_SCOPE));
    }

    #[test]
    fn a_grant_without_the_mail_scope_is_recognised_as_useless_for_smtp() {
        assert!(!grants_mail_access(&[
            "https://www.googleapis.com/auth/gmail.send".to_owned()
        ]));
        assert!(grants_mail_access(&[MAIL_SCOPE.to_owned()]));
    }
}
