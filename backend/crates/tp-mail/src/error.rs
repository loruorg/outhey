//! The crate-wide error type.
//!
//! Kept deliberately coarse at the top and precise underneath: callers that
//! only need to decide "retry or not" match on [`MailError`], callers that need
//! to tell an operator *what to fix* reach into the wrapped variant.

use crate::egress::EgressDenial;

/// Result alias for this crate.
pub type Result<T, E = MailError> = core::result::Result<T, E>;

/// Everything `tp-mail` can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MailError {
    /// The egress guard refused the destination. Never retryable, and always
    /// worth an audit entry: someone asked us to connect somewhere we do not go.
    #[error("egress refused: {0}")]
    Egress(#[from] EgressDenial),

    /// `TP_OFFLINE_MODE` is on and something tried to reach the network.
    #[error("offline mode is enabled; refusing outbound {purpose}")]
    Offline {
        /// What was being attempted, for the operator-facing message.
        purpose: &'static str,
    },

    /// DNS resolution or a record lookup failed.
    #[error("dns: {0}")]
    Dns(String),

    /// A TCP connect, TLS handshake or read/write failed.
    #[error("network: {0}")]
    Network(#[source] std::io::Error),

    /// TLS specifically — a bad certificate is worth distinguishing from a
    /// dropped connection, because only one of them is worth retrying.
    #[error("tls: {0}")]
    Tls(String),

    /// The SMTP conversation failed. The transcript is the evidence and is
    /// carried separately by [`crate::smtp::SendOutcome`].
    #[error("smtp: {0}")]
    Smtp(String),

    /// The IMAP conversation failed.
    #[error("imap: {0}")]
    Imap(String),

    /// Authentication was rejected. Distinct from [`MailError::Smtp`] because
    /// it halts the mailbox rather than deferring the send.
    #[error("authentication rejected: {0}")]
    Auth(String),

    /// A message could not be built — usually a header-injection attempt or a
    /// malformed address that got past an earlier validation.
    #[error("message build: {0}")]
    Build(String),

    /// A message could not be parsed. Inbound mail is hostile input; this is an
    /// expected outcome, not an exception.
    #[error("message parse: {0}")]
    Parse(String),

    /// DKIM signing or key generation failed.
    #[error("dkim: {0}")]
    Dkim(String),

    /// An OAuth token operation failed.
    #[error("oauth: {0}")]
    OAuth(#[from] crate::oauth::TokenError),

    /// An outbound HTTP request failed or returned something unusable.
    #[error("http: {0}")]
    Http(String),

    /// An operation exceeded its deadline.
    #[error("timed out after {0:?}")]
    Timeout(std::time::Duration),

    /// A configuration value is unusable. Always an operator error.
    #[error("configuration: {0}")]
    Config(String),
}

impl MailError {
    /// Is retrying this, unchanged, ever going to work?
    ///
    /// Used by the job layer to decide between a retry and a dead-letter. When
    /// in doubt this returns `false`: a job that retries a permanent failure
    /// forever is worse than one that surfaces it.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Network(_) | Self::Dns(_) | Self::Timeout(_) | Self::Http(_)
        )
    }

    /// A stable machine name for metrics and for the API's error catalogue.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Egress(_) => "egress_denied",
            Self::Offline { .. } => "offline_mode",
            Self::Dns(_) => "dns",
            Self::Network(_) => "network",
            Self::Tls(_) => "tls",
            Self::Smtp(_) => "smtp",
            Self::Imap(_) => "imap",
            Self::Auth(_) => "auth",
            Self::Build(_) => "build",
            Self::Parse(_) => "parse",
            Self::Dkim(_) => "dkim",
            Self::OAuth(_) => "oauth",
            Self::Http(_) => "http",
            Self::Timeout(_) => "timeout",
            Self::Config(_) => "config",
        }
    }
}

impl From<std::io::Error> for MailError {
    fn from(value: std::io::Error) -> Self {
        Self::Network(value)
    }
}
