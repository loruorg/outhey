//! The shared authorization-code / refresh flow.
//!
//! Google and Microsoft differ in their endpoints, their scopes and their
//! consent parameters, but the token exchange itself is RFC 6749 §4.1.3 and
//! §6 in both cases — so it lives here once, and
//! [`crate::oauth::google`] / [`crate::oauth::microsoft`] supply the
//! [`ProviderConfig`].
//!
//! Every request goes through the egress guard. The token endpoints are
//! well-known vendor hosts, but they arrive here as configuration and an
//! operator who points `TP_OAUTH_GOOGLE_TOKEN_URL` at something internal must
//! not get a free SSRF.

use std::sync::Arc;

use secrecy::{ExposeSecret as _, SecretString};
use tp_domain::clock::Clock;
use url::Url;

use crate::egress::{EgressGuard, Purpose};
use crate::oauth::token::{ErrorResponse, TokenError, TokenResponse, TokenSet};

/// One provider's endpoints and client registration.
#[derive(Clone)]
pub struct ProviderConfig {
    /// A stable name, for logs and metrics.
    pub provider: &'static str,
    /// Where the user is sent to consent.
    pub authorize_url: Url,
    /// Where codes and refresh tokens are exchanged.
    pub token_url: Url,
    /// Our registered client id.
    pub client_id: String,
    /// Our client secret. Absent for a public client using PKCE only.
    pub client_secret: Option<SecretString>,
    /// The redirect URI registered with the provider. Must match exactly.
    pub redirect_uri: String,
    /// The scopes to request.
    pub scopes: Vec<String>,
    /// Extra parameters for the authorize URL — `access_type=offline`,
    /// `prompt=consent`, `tenant=…`.
    pub extra_authorize_params: Vec<(String, String)>,
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("provider", &self.provider)
            .field("authorize_url", &self.authorize_url.as_str())
            .field("token_url", &self.token_url.as_str())
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("extra_authorize_params", &self.extra_authorize_params)
            .finish()
    }
}

/// Performs token exchanges for one provider.
#[derive(Clone)]
pub struct OAuthClient {
    config: ProviderConfig,
    guard: Arc<EgressGuard>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl OAuthClient {
    /// Build a client.
    #[must_use]
    pub fn new(config: ProviderConfig, guard: Arc<EgressGuard>, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            guard,
            clock,
        }
    }

    /// The provider configuration.
    #[must_use]
    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// The URL to send the user to.
    ///
    /// `state` is the CSRF token and must be a value the caller generated,
    /// stored against the session, and will compare on the way back. A
    /// consent flow without it lets an attacker connect *their* mailbox to
    /// *your* workspace.
    ///
    /// `code_challenge` is the S256 PKCE challenge. Sent even when a client
    /// secret is configured: PKCE costs nothing and closes code interception at
    /// the redirect.
    #[must_use]
    pub fn authorize_url(&self, state: &str, code_challenge: &str) -> Url {
        let mut url = self.config.authorize_url.clone();
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", &self.config.redirect_uri)
                .append_pair("response_type", "code")
                .append_pair("scope", &self.config.scopes.join(" "))
                .append_pair("state", state)
                .append_pair("code_challenge", code_challenge)
                .append_pair("code_challenge_method", "S256");
            for (name, value) in &self.config.extra_authorize_params {
                query.append_pair(name, value);
            }
        }
        url
    }

    /// Exchange an authorization code for tokens (RFC 6749 §4.1.3).
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenSet, TokenError> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", self.config.redirect_uri.clone()),
            ("client_id", self.config.client_id.clone()),
            ("code_verifier", code_verifier.to_owned()),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.expose_secret().to_owned()));
        }
        self.post(form).await
    }

    /// Refresh an access token (RFC 6749 §6).
    ///
    /// The result is merged with `previous` so a response that omits
    /// `refresh_token` — which is the normal case for both providers — does not
    /// erase the one we already hold.
    pub async fn refresh(&self, previous: &TokenSet) -> Result<TokenSet, TokenError> {
        let refresh_token = previous.refresh_token.as_ref().ok_or_else(|| {
            TokenError::GrantRevoked("no refresh token is stored for this mailbox".into())
        })?;
        let mut form = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh_token.expose_secret().to_owned()),
            ("client_id", self.config.client_id.clone()),
        ];
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.expose_secret().to_owned()));
        }
        let refreshed = self.post(form).await?;
        Ok(refreshed.merge_refresh(previous))
    }

    /// Return `previous` if it is still good, otherwise refresh it.
    ///
    /// The one function every caller should use. Reaching for
    /// [`OAuthClient::refresh`] directly means deciding when a token is stale
    /// at each call site, and the skew that decision needs
    /// ([`crate::oauth::token::EXPIRY_SKEW`]) is easy to forget.
    pub async fn ensure_fresh(&self, previous: &TokenSet) -> Result<TokenSet, TokenError> {
        if previous.is_fresh(self.clock.now()) {
            return Ok(previous.clone());
        }
        self.refresh(previous).await
    }

    async fn post(&self, form: Vec<(&str, String)>) -> Result<TokenSet, TokenError> {
        let client = self
            .guard
            .http_client(Purpose::OAuthToken, &self.config.token_url)
            .await
            .map_err(|err| TokenError::Transport(err.to_string()))?;

        // Encoded by hand with `url`'s serializer rather than `reqwest`'s
        // `.form()`: that helper lives behind reqwest's `urlencoded` feature,
        // which this workspace does not enable, and `url` is already here.
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter().map(|(name, value)| (*name, value.as_str())))
            .finish();
        let response = client
            .post(self.config.token_url.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(|err| TokenError::Transport(err.to_string()))?;

        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|err| TokenError::Transport(err.to_string()))?;

        if !(200..300).contains(&status) {
            let parsed: ErrorResponse = serde_json::from_str(&body).unwrap_or_default();
            let error = TokenError::classify(status, &parsed);
            metrics::counter!(
                "outhey_oauth_token_errors_total",
                "provider" => self.config.provider,
                "code" => error.code(),
            )
            .increment(1);
            return Err(error);
        }

        let parsed: TokenResponse = serde_json::from_str(&body).map_err(|err| {
            // Deliberately not including the body: on a success status it holds
            // the access token, and a parse failure is exactly when someone
            // reaches for the log.
            TokenError::Malformed(format!("{err} (body withheld: it carries a token)"))
        })?;
        Ok(parsed.into_set(self.clock.now()))
    }
}

/// Build the PKCE pair: a verifier to keep and an S256 challenge to send.
///
/// The verifier is 32 random bytes, base64url without padding — 43 characters,
/// inside RFC 7636 §4.1's 43–128 range.
///
/// The randomness comes from two `UUIDv4` values, which `uuid` draws from the OS
/// CSPRNG through `getrandom`; the SHA-256 comes from `mail-auth`'s `ring`
/// backend. Neither is a new dependency, and adding `rand` and `sha2` to this
/// crate to produce 32 bytes once per consent flow is not a trade worth making.
#[must_use]
pub fn pkce_pair() -> (SecretString, String) {
    use base64::Engine as _;
    use mail_auth::common::crypto::HashAlgorithm;

    let mut bytes = [0u8; 32];
    let first = uuid::Uuid::new_v4();
    let second = uuid::Uuid::new_v4();
    if let Some(head) = bytes.get_mut(..16) {
        head.copy_from_slice(first.as_bytes());
    }
    if let Some(tail) = bytes.get_mut(16..) {
        tail.copy_from_slice(second.as_bytes());
    }
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);

    let digest = HashAlgorithm::Sha256.hash(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref());
    (SecretString::from(verifier), challenge)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ProviderConfig {
        ProviderConfig {
            provider: "test",
            authorize_url: "https://accounts.example.com/o/oauth2/v2/auth"
                .parse()
                .unwrap(),
            token_url: "https://oauth2.example.com/token".parse().unwrap(),
            client_id: "client-123".into(),
            client_secret: Some(SecretString::from("shhh".to_owned())),
            redirect_uri: "https://app.acme.com/oauth/callback".into(),
            scopes: vec!["https://mail.google.com/".into()],
            extra_authorize_params: vec![
                ("access_type".into(), "offline".into()),
                ("prompt".into(), "consent".into()),
            ],
        }
    }

    #[test]
    fn the_authorize_url_carries_state_and_pkce() {
        let client = OAuthClient::new(
            config(),
            Arc::new(crate::egress::EgressGuard::new(
                crate::egress::EgressPolicy::default(),
                Arc::new(NoResolver),
            )),
            Arc::new(tp_domain::clock::SystemClock),
        );
        let url = client.authorize_url("state-abc", "challenge-xyz");
        let query = url.query().unwrap_or_default();
        assert!(query.contains("state=state-abc"), "{query}");
        assert!(query.contains("code_challenge=challenge-xyz"), "{query}");
        assert!(query.contains("code_challenge_method=S256"), "{query}");
        assert!(query.contains("access_type=offline"), "{query}");
        assert!(query.contains("prompt=consent"), "{query}");
        assert!(
            !query.contains("shhh"),
            "the client secret must never reach the browser: {query}"
        );
    }

    #[test]
    fn pkce_verifiers_are_unique_and_the_right_length() {
        use secrecy::ExposeSecret as _;
        let (first, first_challenge) = pkce_pair();
        let (second, _) = pkce_pair();
        assert_eq!(
            first.expose_secret().len(),
            43,
            "RFC 7636 §4.1 wants 43–128"
        );
        assert_ne!(first.expose_secret(), second.expose_secret());
        assert_eq!(first_challenge.len(), 43, "SHA-256 base64url is 43 chars");
        assert!(!first_challenge.contains('='), "no padding, RFC 7636 §4.2");
    }

    #[test]
    fn the_same_verifier_always_produces_the_same_challenge() {
        // Two runs of the hash over one verifier must agree, or the provider's
        // check fails for reasons nobody will find.
        use secrecy::ExposeSecret as _;
        let (verifier, challenge) = pkce_pair();
        let recomputed = {
            use base64::Engine as _;
            let digest = mail_auth::common::crypto::HashAlgorithm::Sha256
                .hash(verifier.expose_secret().as_bytes());
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
        };
        assert_eq!(challenge, recomputed);
    }

    #[test]
    fn debug_never_prints_the_client_secret() {
        let rendered = format!("{:?}", config());
        assert!(!rendered.contains("shhh"), "{rendered}");
    }

    #[derive(Debug)]
    struct NoResolver;

    impl crate::egress::HostResolver for NoResolver {
        fn resolve_host<'a>(&'a self, _host: &'a str) -> crate::egress::ResolveFuture<'a> {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }
}
