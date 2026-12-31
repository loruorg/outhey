//! OAuth 2 token types and the errors that decide what happens to a mailbox.
//!
//! # Why the error taxonomy is the point
//!
//! Every OAuth failure looks the same over the wire — an HTTP 400 with a JSON
//! body — and they demand opposite responses:
//!
//! | `error` | What happened | What to do |
//! |---|---|---|
//! | `invalid_grant` | The user revoked access, changed their password, or the refresh token expired | **Stop.** Retrying is useless; the mailbox needs re-authorisation by a human. |
//! | `invalid_client` | Our client id or secret is wrong | Stop, and tell the *operator*, not the user. |
//! | `temporarily_unavailable`, HTTP 5xx, HTTP 429 | The provider is having a moment | Retry with backoff. |
//!
//! A client that retries `invalid_grant` forever burns quota and never tells
//! anyone the mailbox is dead — which is the single most common way a cold
//! email tool silently stops sending.

use core::fmt;

use chrono::{DateTime, Duration, Utc};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;

/// A live token set.
///
/// `Debug` prints neither token. This type is passed through the mailbox
/// service, logged around, and stored; a derived `Debug` would put a bearer
/// token in a log file the first time someone added `?token` to a tracing span.
#[derive(Clone)]
pub struct TokenSet {
    /// The access token. Short-lived — an hour for both Google and Microsoft.
    pub access_token: SecretString,
    /// The refresh token, when the provider issued one.
    ///
    /// Google issues one **only** on the first consent unless
    /// `prompt=consent&access_type=offline` is sent, and a refresh response
    /// omits it entirely — so a caller that overwrites the stored refresh token
    /// with `None` after a refresh has just destroyed the mailbox's access.
    /// [`TokenSet::merge_refresh`] exists to make that mistake hard.
    pub refresh_token: Option<SecretString>,
    /// When the access token stops working.
    pub expires_at: Option<DateTime<Utc>>,
    /// The scopes actually granted, which can be narrower than those requested.
    pub scopes: Vec<String>,
    /// The token type; `Bearer` in practice.
    pub token_type: String,
    /// The OIDC id token, when one was issued. Carries the mailbox address.
    pub id_token: Option<SecretString>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .field("token_type", &self.token_type)
            .field("id_token", &self.id_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// How long before expiry a token is treated as already expired.
///
/// A token that expires in twenty seconds will expire *during* an SMTP
/// conversation, and the resulting `535` looks exactly like a revoked grant.
/// Refreshing early is free; the failure it prevents is not.
pub const EXPIRY_SKEW: Duration = Duration::minutes(5);

impl TokenSet {
    /// Is this token usable right now?
    #[must_use]
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        match self.expires_at {
            None => true,
            Some(expiry) => expiry > now + EXPIRY_SKEW,
        }
    }

    /// The access token, exposed for the one place that has to put it on the
    /// wire.
    #[must_use]
    pub fn access(&self) -> &str {
        self.access_token.expose_secret()
    }

    /// Carry the previous refresh token forward when the new response omitted
    /// one.
    ///
    /// Both Google and Microsoft return no `refresh_token` on an ordinary
    /// refresh. Storing the new [`TokenSet`] verbatim therefore erases it and
    /// the mailbox dies at the next refresh — with an `invalid_grant` that
    /// looks like the user revoked access. Always route a refresh response
    /// through here.
    #[must_use]
    pub fn merge_refresh(mut self, previous: &Self) -> Self {
        if self.refresh_token.is_none() {
            self.refresh_token.clone_from(&previous.refresh_token);
        }
        if self.scopes.is_empty() {
            self.scopes.clone_from(&previous.scopes);
        }
        self
    }

    /// The `XOAUTH2` SASL payload for `address`.
    ///
    /// `user=<address>\x01auth=Bearer <token>\x01\x01`, base64 encoded by the
    /// SASL layer. Built here so SMTP and IMAP cannot disagree about it.
    #[must_use]
    pub fn xoauth2_payload(&self, address: &str) -> SecretString {
        SecretString::from(format!(
            "user={address}\x01auth=Bearer {}\x01\x01",
            self.access()
        ))
    }
}

/// The provider's JSON token response.
#[derive(Debug, Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    #[serde(default)]
    pub(crate) refresh_token: Option<String>,
    #[serde(default)]
    pub(crate) expires_in: Option<i64>,
    #[serde(default)]
    pub(crate) scope: Option<String>,
    #[serde(default = "default_token_type")]
    pub(crate) token_type: String,
    #[serde(default)]
    pub(crate) id_token: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_owned()
}

impl TokenResponse {
    pub(crate) fn into_set(self, now: DateTime<Utc>) -> TokenSet {
        TokenSet {
            expires_at: self
                .expires_in
                .and_then(|secs| Duration::try_seconds(secs).map(|delta| now + delta)),
            scopes: self
                .scope
                .map(|scope| scope.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default(),
            access_token: SecretString::from(self.access_token),
            refresh_token: self.refresh_token.map(SecretString::from),
            token_type: self.token_type,
            id_token: self.id_token.map(SecretString::from),
        }
    }
}

/// The provider's JSON error body (RFC 6749 §5.2).
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ErrorResponse {
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) error_description: Option<String>,
}

/// What went wrong, in terms the mailbox service can act on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The grant is gone: revoked, expired, or superseded by a password change.
    /// **Not retryable.** The mailbox must be re-authorised by its owner.
    #[error("the authorisation was revoked or has expired; the mailbox must be reconnected ({0})")]
    GrantRevoked(String),

    /// Our client credentials are wrong. An operator problem, not a user one.
    #[error("the OAuth client credentials were rejected ({0})")]
    ClientRejected(String),

    /// The user did not grant everything we need. Reconnecting with the right
    /// scopes fixes it; retrying does not.
    #[error("the granted scopes are insufficient: {0}")]
    InsufficientScope(String),

    /// The provider is unavailable or rate-limiting us. Retryable.
    #[error("the token endpoint is temporarily unavailable ({0})")]
    TemporarilyUnavailable(String),

    /// Anything else the provider said.
    #[error("the token endpoint returned `{code}`: {description}")]
    Provider {
        /// The RFC 6749 `error` code.
        code: String,
        /// The `error_description`, or the raw body.
        description: String,
    },

    /// The response was not a token response at all.
    #[error("the token endpoint returned something unparseable: {0}")]
    Malformed(String),

    /// The request never completed.
    #[error("the token request failed: {0}")]
    Transport(String),
}

impl TokenError {
    /// Would trying again, unchanged, ever work?
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::TemporarilyUnavailable(_) | Self::Transport(_))
    }

    /// Does this mean a human has to reconnect the mailbox?
    ///
    /// The mailbox service turns a `true` here into a paused mailbox and a
    /// notification, and it must never do that for a transient failure.
    #[must_use]
    pub const fn needs_reauthorisation(&self) -> bool {
        matches!(self, Self::GrantRevoked(_) | Self::InsufficientScope(_))
    }

    /// A stable machine name.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::GrantRevoked(_) => "grant_revoked",
            Self::ClientRejected(_) => "client_rejected",
            Self::InsufficientScope(_) => "insufficient_scope",
            Self::TemporarilyUnavailable(_) => "temporarily_unavailable",
            Self::Provider { .. } => "provider_error",
            Self::Malformed(_) => "malformed_response",
            Self::Transport(_) => "transport",
        }
    }

    /// Classify an RFC 6749 §5.2 error body.
    ///
    /// The HTTP status is used only as a tiebreak: providers are inconsistent
    /// about it (Microsoft returns 400 for a revoked grant, Google returns 400
    /// or 401 depending on the endpoint), and the `error` field is the part
    /// both of them get right.
    #[must_use]
    pub(crate) fn classify(status: u16, body: &ErrorResponse) -> Self {
        let description = body
            .error_description
            .clone()
            .unwrap_or_else(|| body.error.clone());
        match body.error.as_str() {
            "invalid_grant" | "unauthorized_client" | "access_denied" => {
                Self::GrantRevoked(description)
            }
            "invalid_client" => Self::ClientRejected(description),
            "insufficient_scope" | "invalid_scope" => Self::InsufficientScope(description),
            "temporarily_unavailable" | "server_error" | "slow_down" => {
                Self::TemporarilyUnavailable(description)
            }
            "" if status >= 500 || status == 429 => Self::TemporarilyUnavailable(description),
            "" => Self::Malformed(format!("HTTP {status} with no error code")),
            code if status >= 500 || status == 429 => {
                Self::TemporarilyUnavailable(format!("{code}: {description}"))
            }
            code => Self::Provider {
                code: code.to_owned(),
                description,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(error: &str) -> ErrorResponse {
        ErrorResponse {
            error: error.to_owned(),
            error_description: Some("detail".into()),
        }
    }

    #[test]
    fn a_revoked_grant_is_never_retried() {
        let err = TokenError::classify(400, &body("invalid_grant"));
        assert!(!err.is_retryable());
        assert!(err.needs_reauthorisation());
        assert_eq!(err.code(), "grant_revoked");
    }

    #[test]
    fn a_bad_client_secret_is_an_operator_problem_not_a_user_one() {
        let err = TokenError::classify(401, &body("invalid_client"));
        assert!(!err.is_retryable());
        assert!(
            !err.needs_reauthorisation(),
            "asking every user to reconnect because we typo'd a secret would be a disaster"
        );
    }

    #[test]
    fn provider_outages_are_retried() {
        for (status, code) in [(503, "temporarily_unavailable"), (500, ""), (429, "")] {
            let err = TokenError::classify(status, &body(code));
            assert!(err.is_retryable(), "{status} {code} -> {err:?}");
        }
    }

    #[test]
    fn a_500_with_an_unknown_code_is_still_retried() {
        let err = TokenError::classify(500, &body("weird_thing"));
        assert!(err.is_retryable(), "{err:?}");
    }

    #[test]
    fn a_refresh_without_a_new_refresh_token_keeps_the_old_one() {
        let now = Utc::now();
        let previous = TokenResponse {
            access_token: "old".into(),
            refresh_token: Some("keep-me".into()),
            expires_in: Some(3600),
            scope: Some("https://mail.google.com/".into()),
            token_type: "Bearer".into(),
            id_token: None,
        }
        .into_set(now);

        let refreshed = TokenResponse {
            access_token: "new".into(),
            refresh_token: None,
            expires_in: Some(3600),
            scope: None,
            token_type: "Bearer".into(),
            id_token: None,
        }
        .into_set(now)
        .merge_refresh(&previous);

        assert_eq!(
            refreshed
                .refresh_token
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret),
            Some("keep-me"),
            "dropping the refresh token here kills the mailbox at the next refresh"
        );
        assert_eq!(
            refreshed.scopes,
            vec!["https://mail.google.com/".to_owned()]
        );
        assert_eq!(refreshed.access(), "new");
    }

    #[test]
    fn freshness_leaves_a_margin() {
        let now = Utc::now();
        let almost_expired = TokenSet {
            access_token: SecretString::from("x"),
            refresh_token: None,
            expires_at: Some(now + Duration::minutes(2)),
            scopes: Vec::new(),
            token_type: "Bearer".into(),
            id_token: None,
        };
        assert!(
            !almost_expired.is_fresh(now),
            "a token expiring in two minutes will expire mid-conversation"
        );
    }

    #[test]
    fn the_xoauth2_payload_has_the_right_shape() {
        let token = TokenSet {
            access_token: SecretString::from("ya29.abc"),
            refresh_token: None,
            expires_at: None,
            scopes: Vec::new(),
            token_type: "Bearer".into(),
            id_token: None,
        };
        assert_eq!(
            token.xoauth2_payload("amy@acme.com").expose_secret(),
            "user=amy@acme.com\x01auth=Bearer ya29.abc\x01\x01"
        );
    }

    #[test]
    fn debug_never_prints_a_token() {
        let token = TokenSet {
            access_token: SecretString::from("ya29.super-secret"),
            refresh_token: Some(SecretString::from("1//refresh-secret")),
            expires_at: None,
            scopes: Vec::new(),
            token_type: "Bearer".into(),
            id_token: None,
        };
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("ya29"), "{rendered}");
        assert!(!rendered.contains("refresh-secret"), "{rendered}");
    }
}
