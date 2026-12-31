//! Microsoft Entra ID (Azure AD) OAuth for Outlook and Microsoft 365.
//!
//! # The three things Microsoft does differently
//!
//! 1. **The tenant is in the URL.** `common` works for both personal and work
//!    accounts; a specific tenant GUID restricts consent to one organisation.
//!    An operator whose users are all in one tenant should set it, and
//!    [`config_for_tenant`] takes it.
//! 2. **`offline_access` is a scope, not a parameter.** Google uses
//!    `access_type=offline`; Microsoft wants `offline_access` in the scope list,
//!    and omitting it yields no refresh token with no error.
//! 3. **SMTP AUTH is disabled by default on new tenants.** Since 2023 Microsoft
//!    ships `SmtpClientAuthenticationDisabled = true` at the organisation level,
//!    and an `XOAUTH2` login against `smtp.office365.com` then fails with
//!    `535 5.7.139 Authentication unsuccessful, SmtpClientAuthentication is
//!    disabled for the Tenant`. That string is matched by
//!    [`is_tenant_smtp_disabled`] so the mailbox connector can say what the
//!    administrator has to change instead of "authentication failed".

use std::sync::Arc;

use secrecy::SecretString;
use tp_domain::clock::Clock;
use url::Url;

use crate::egress::EgressGuard;
use crate::error::{MailError, Result};
use crate::oauth::client::{OAuthClient, ProviderConfig};

/// The tenant that accepts both work/school and personal accounts.
pub const COMMON_TENANT: &str = "common";

/// The scope granting IMAP through `XOAUTH2`.
pub const IMAP_SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All";

/// The scope granting SMTP through `XOAUTH2`.
pub const SMTP_SCOPE: &str = "https://outlook.office.com/SMTP.Send";

/// The scopes we ask for.
///
/// `offline_access` is what produces a refresh token — Microsoft's equivalent
/// of Google's `access_type=offline`, and just as non-optional.
pub const SCOPES: &[&str] = &[IMAP_SCOPE, SMTP_SCOPE, "offline_access", "openid", "email"];

/// Microsoft's SMTP submission host.
pub const SMTP_HOST: &str = "smtp.office365.com";

/// Microsoft's IMAP host.
pub const IMAP_HOST: &str = "outlook.office365.com";

/// Build the provider configuration for the `common` tenant.
pub fn config(
    client_id: impl Into<String>,
    client_secret: Option<SecretString>,
    redirect_uri: impl Into<String>,
) -> Result<ProviderConfig> {
    config_for_tenant(COMMON_TENANT, client_id, client_secret, redirect_uri)
}

/// Build the provider configuration for a specific tenant.
pub fn config_for_tenant(
    tenant: &str,
    client_id: impl Into<String>,
    client_secret: Option<SecretString>,
    redirect_uri: impl Into<String>,
) -> Result<ProviderConfig> {
    // The tenant lands in a URL path, so it must not be able to escape it.
    // `common/../../evil` would otherwise retarget the token endpoint.
    if tenant.is_empty()
        || !tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return Err(MailError::Config(format!(
            "`{tenant}` is not a valid Entra tenant identifier"
        )));
    }
    Ok(ProviderConfig {
        provider: "microsoft",
        authorize_url: parse(&format!(
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
        ))?,
        token_url: parse(&format!(
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        ))?,
        client_id: client_id.into(),
        client_secret,
        redirect_uri: redirect_uri.into(),
        scopes: SCOPES.iter().map(|scope| (*scope).to_owned()).collect(),
        extra_authorize_params: vec![("response_mode".to_owned(), "query".to_owned())],
    })
}

/// Build a client for the `common` tenant.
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
#[must_use]
pub fn grants_mail_access(scopes: &[String]) -> bool {
    let has = |wanted: &str| {
        scopes
            .iter()
            .any(|scope| scope.eq_ignore_ascii_case(wanted))
    };
    has(IMAP_SCOPE) && has(SMTP_SCOPE)
}

/// Is this SMTP rejection the tenant-level SMTP AUTH switch rather than a bad
/// credential?
///
/// Matching on a vendor string is normally a smell, but this one is stable,
/// documented by Microsoft, and the difference between "reconnect your mailbox"
/// (which will not help) and "ask your administrator to enable SMTP AUTH"
/// (which will).
#[must_use]
pub fn is_tenant_smtp_disabled(diagnostic: &str) -> bool {
    let lower = diagnostic.to_ascii_lowercase();
    lower.contains("smtpclientauthentication is disabled") || lower.contains("5.7.139")
}

fn parse(url: &str) -> Result<Url> {
    url.parse()
        .map_err(|err| MailError::Config(format!("microsoft oauth url `{url}`: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_access_is_requested_as_a_scope() {
        assert!(
            SCOPES.contains(&"offline_access"),
            "without it there is no refresh token and no error saying so"
        );
    }

    #[test]
    fn a_tenant_cannot_escape_the_url_path() {
        assert!(config_for_tenant("common/../../evil", "id", None, "https://app/cb").is_err());
        assert!(config_for_tenant("", "id", None, "https://app/cb").is_err());
        assert!(config_for_tenant("contoso.onmicrosoft.com", "id", None, "https://app/cb").is_ok());
        assert!(
            config_for_tenant(
                "72f988bf-86f1-41af-91ab-2d7cd011db47",
                "id",
                None,
                "https://app/cb"
            )
            .is_ok()
        );
    }

    #[test]
    fn the_tenant_reaches_both_endpoints() {
        let config = config_for_tenant("contoso.onmicrosoft.com", "id", None, "https://app/cb")
            .expect("config");
        assert!(
            config
                .authorize_url
                .as_str()
                .contains("contoso.onmicrosoft.com")
        );
        assert!(
            config
                .token_url
                .as_str()
                .contains("contoso.onmicrosoft.com")
        );
    }

    #[test]
    fn both_mail_scopes_are_required() {
        assert!(!grants_mail_access(&[IMAP_SCOPE.to_owned()]));
        assert!(grants_mail_access(&[
            IMAP_SCOPE.to_owned(),
            SMTP_SCOPE.to_owned()
        ]));
    }

    #[test]
    fn the_tenant_smtp_switch_is_recognised() {
        assert!(is_tenant_smtp_disabled(
            "535 5.7.139 Authentication unsuccessful, SmtpClientAuthentication is disabled for the Tenant."
        ));
        assert!(!is_tenant_smtp_disabled(
            "535 5.7.8 Username and Password not accepted"
        ));
    }
}
