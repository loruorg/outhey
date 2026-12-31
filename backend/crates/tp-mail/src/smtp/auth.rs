//! SMTP credentials: PLAIN, LOGIN and XOAUTH2.
//!
//! The `Debug` impls here are hand-written and print nothing. Every struct in
//! this workspace derives `Debug`, and a derived one on a credential type is a
//! password in a log line waiting to happen.

use core::fmt;

use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use secrecy::{ExposeSecret as _, SecretString};

/// How to authenticate to an SMTP server.
#[derive(Clone)]
pub enum SmtpCredentials {
    /// No `AUTH` at all — a relay on a trusted network, or a warmup peer.
    None,
    /// Username and password. The mechanism is negotiated from the server's
    /// advertised list, preferring `PLAIN`.
    Password {
        /// The authentication identity.
        username: String,
        /// The secret.
        password: SecretString,
    },
    /// An OAuth 2 bearer token, Google's and Microsoft's `XOAUTH2` shape.
    ///
    /// The token is short-lived, so a caller must refresh it before each
    /// connection rather than caching a `SmtpCredentials` value.
    XOAuth2 {
        /// The mailbox address the token was issued for.
        username: String,
        /// The access token.
        access_token: SecretString,
    },
}

impl fmt::Debug for SmtpCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("SmtpCredentials::None"),
            Self::Password { username, .. } => f
                .debug_struct("SmtpCredentials::Password")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::XOAuth2 { username, .. } => f
                .debug_struct("SmtpCredentials::XOAuth2")
                .field("username", username)
                .field("access_token", &"<redacted>")
                .finish(),
        }
    }
}

impl SmtpCredentials {
    /// Does this need an `AUTH` command at all?
    #[must_use]
    pub const fn is_some(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// The mailbox identity, for logging and for the `XOAUTH2` payload.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Password { username, .. } | Self::XOAuth2 { username, .. } => Some(username),
        }
    }

    /// The mechanisms to offer, in preference order.
    ///
    /// `XOAUTH2` is offered alone when a token is present: falling back to
    /// `PLAIN` with a bearer token as the password is a real bug that produces
    /// a baffling `535` — the token would be sent where a password belongs.
    #[must_use]
    pub const fn mechanisms(&self) -> &'static [Mechanism] {
        match self {
            Self::None => &[],
            // PLAIN first: it is one round trip where LOGIN is three, and every
            // server that supports LOGIN and not PLAIN still lands on LOGIN
            // through the negotiation below.
            Self::Password { .. } => &[Mechanism::Plain, Mechanism::Login],
            Self::XOAuth2 { .. } => &[Mechanism::Xoauth2],
        }
    }

    /// Convert to `lettre`'s credential type.
    ///
    /// For `XOAUTH2`, `lettre` builds the
    /// `user=<addr>\x01auth=Bearer <token>\x01\x01` payload itself from a
    /// `Credentials` whose secret is the raw token, so the shape is the same
    /// either way.
    #[must_use]
    pub fn to_lettre(&self) -> Option<Credentials> {
        match self {
            Self::None => None,
            Self::Password { username, password } => Some(Credentials::new(
                username.clone(),
                password.expose_secret().to_owned(),
            )),
            Self::XOAuth2 {
                username,
                access_token,
            } => Some(Credentials::new(
                username.clone(),
                access_token.expose_secret().to_owned(),
            )),
        }
    }
}

/// A convenience constructor for password auth.
#[must_use]
pub fn password(username: impl Into<String>, password: impl Into<String>) -> SmtpCredentials {
    SmtpCredentials::Password {
        username: username.into(),
        password: SecretString::from(password.into()),
    }
}

/// A convenience constructor for `XOAUTH2`.
#[must_use]
pub fn xoauth2(username: impl Into<String>, token: impl Into<String>) -> SmtpCredentials {
    SmtpCredentials::XOAuth2 {
        username: username.into(),
        access_token: SecretString::from(token.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_a_secret() {
        let creds = password("amy@acme.com", "hunter22");
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("amy@acme.com"));
        assert!(!rendered.contains("hunter22"), "{rendered}");

        let creds = xoauth2("amy@acme.com", "ya29.a0AfB_very_secret");
        let rendered = format!("{creds:?}");
        assert!(!rendered.contains("ya29"), "{rendered}");
    }

    #[test]
    fn a_bearer_token_is_never_offered_as_a_password() {
        assert_eq!(
            xoauth2("amy@acme.com", "t").mechanisms(),
            &[Mechanism::Xoauth2],
            "falling back to PLAIN would send the token where a password goes"
        );
    }
}
