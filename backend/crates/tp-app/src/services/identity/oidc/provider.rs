//! Discovery and authorization-code exchange. The configured issuer may be on
//! a private network. Discovery cannot grant that access to another origin.

use openidconnect::{
    AccessTokenHash, AdditionalClaims, AuthType, AuthorizationCode, Client, ClientId, ClientSecret,
    CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IdTokenFields, IssuerUrl, Nonce, OAuth2TokenResponse as _, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, StandardErrorResponse, StandardTokenResponse,
    TokenResponse as _,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreClientAuthMethod,
        CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm, CoreProviderMetadata, CoreRevocableToken,
        CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
    },
};
use secrecy::ExposeSecret as _;
use std::sync::Arc;
use tp_mail::egress::{EgressGuard, Purpose};
use url::Url;

use super::{AuthError, VerifiedAccount};
use crate::{AppConfig, config::OidcConfig, services::domain::egress_guard};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GroupClaims {
    #[serde(default)]
    groups: Vec<String>,
}
impl AdditionalClaims for GroupClaims {}

type TokenFields = IdTokenFields<
    GroupClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;
type ProviderClient = Client<
    GroupClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<TokenFields, CoreTokenType>,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Clone)]
struct Transport {
    guard: Arc<EgressGuard>,
    issuer: url::Origin,
}

fn transport_error(_: impl std::fmt::Debug) -> std::io::Error {
    std::io::Error::other("The sign-in provider did not return a valid response.")
}

impl openidconnect::AsyncHttpClient<'_> for Transport {
    type Error = std::io::Error;
    type Future = futures::future::BoxFuture<'static, Result<HttpResponse, Self::Error>>;

    fn call(&self, request: HttpRequest) -> Self::Future {
        let transport = self.clone();
        Box::pin(async move { transport.send(request).await })
    }
}

impl Transport {
    async fn send(&self, request: HttpRequest) -> std::io::Result<HttpResponse> {
        let (parts, body) = request.into_parts();
        let url = Url::parse(&parts.uri.to_string()).map_err(transport_error)?;
        let purpose = if url.origin() == self.issuer {
            Purpose::OperatorConfigured
        } else {
            Purpose::OAuthToken
        };
        let client = self
            .guard
            .http_client(purpose, &url)
            .await
            .map_err(transport_error)?;
        let mut response = client
            .request(parts.method, url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        let mut result = HttpResponse::new(Vec::new());
        *result.status_mut() = response.status();
        *result.headers_mut() = std::mem::take(response.headers_mut());
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if result.body().len().saturating_add(chunk.len()) > 1024 * 1024 {
                return Err(std::io::Error::other("Sign-in response too large."));
            }
            result.body_mut().extend_from_slice(&chunk);
        }
        Ok(result)
    }
}

pub(super) struct Provider<'a> {
    client: ProviderClient,
    transport: Transport,
    settings: &'a OidcConfig,
}

fn refused<T>(_: T) -> AuthError {
    AuthError::InvalidCredentials
}

impl<'a> Provider<'a> {
    pub(super) async fn discover(
        config: &'a AppConfig,
        settings: &'a OidcConfig,
    ) -> Result<Self, AuthError> {
        let issuer = IssuerUrl::new(settings.issuer_url.clone()).map_err(refused)?;
        let transport = Transport {
            guard: egress_guard(config)?,
            issuer: issuer.url().origin(),
        };
        let metadata = CoreProviderMetadata::discover_async(issuer, &transport)
            .await
            .map_err(refused)?;
        if metadata.authorization_endpoint().url().scheme() != "https" {
            return Err(AuthError::InvalidCredentials);
        }
        let use_post = metadata
            .token_endpoint_auth_methods_supported()
            .is_some_and(|methods| {
                !methods.contains(&CoreClientAuthMethod::ClientSecretBasic)
                    && methods.contains(&CoreClientAuthMethod::ClientSecretPost)
            });
        let secret = settings
            .client_secret
            .as_ref()
            .map(|secret| ClientSecret::new(secret.expose_secret().to_owned()));
        let redirect = RedirectUrl::new(format!(
            "{}{}",
            config.public_url_base(),
            settings.redirect_path
        ))
        .map_err(refused)?;
        let client = ProviderClient::from_provider_metadata(
            metadata,
            ClientId::new(settings.client_id.clone()),
            secret,
        )
        .set_redirect_uri(redirect);
        let client = if use_post {
            client.set_auth_type(AuthType::RequestBody)
        } else {
            client
        };
        Ok(Self {
            client,
            transport,
            settings,
        })
    }

    pub(super) fn authorize(&self) -> (Url, CsrfToken, Nonce, PkceCodeVerifier) {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                || CsrfToken::new_random_len(32),
                || Nonce::new_random_len(32),
            )
            .add_scopes(
                self.settings
                    .scopes
                    .iter()
                    .filter(|scope| *scope != "openid")
                    .cloned()
                    .map(Scope::new),
            )
            .set_pkce_challenge(challenge)
            .url();
        (url, state, nonce, verifier)
    }

    pub(super) async fn verify(
        &self,
        code: String,
        nonce: String,
        verifier: String,
    ) -> Result<VerifiedAccount, AuthError> {
        let tokens = self
            .client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(refused)?
            .set_pkce_verifier(PkceCodeVerifier::new(verifier))
            .request_async(&self.transport)
            .await
            .map_err(refused)?;
        verify_token(&self.client, self.settings, &tokens, &Nonce::new(nonce))
    }
}

fn verify_token(
    client: &ProviderClient,
    settings: &OidcConfig,
    tokens: &StandardTokenResponse<TokenFields, CoreTokenType>,
    nonce: &Nonce,
) -> Result<VerifiedAccount, AuthError> {
    let id_token = tokens.id_token().ok_or(AuthError::InvalidCredentials)?;
    let verifier = client.id_token_verifier();
    let claims = id_token.claims(&verifier, nonce).map_err(refused)?;
    if let Some(expected) = claims.access_token_hash() {
        let actual = AccessTokenHash::from_token(
            tokens.access_token(),
            id_token.signing_alg().map_err(refused)?,
            id_token.signing_key(&verifier).map_err(refused)?,
        )
        .map_err(refused)?;
        if expected != &actual {
            return Err(AuthError::InvalidCredentials);
        }
    }
    let email = claims
        .email()
        .ok_or(AuthError::InvalidCredentials)?
        .as_str();
    let name = claims
        .name()
        .and_then(|name| name.get(None))
        .map(|name| name.as_str());
    VerifiedAccount::from_claims(
        settings,
        claims.subject().as_str(),
        email,
        claims.email_verified(),
        name,
        &claims.additional_claims().groups,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use openidconnect::{
        AccessToken, Audience, EndUserEmail, IdToken, IdTokenClaims, StandardClaims,
        SubjectIdentifier, core::CoreHmacKey,
    };

    #[test]
    fn verified_tokens_are_bound_to_the_provider_application_and_nonce() {
        let settings = super::super::tests::config();
        let metadata: CoreProviderMetadata = serde_json::from_value(serde_json::json!({
            "issuer": settings.issuer_url,
            "authorization_endpoint": "https://id.example.org/auth",
            "token_endpoint": "https://id.example.org/token",
            "jwks_uri": "https://id.example.org/keys",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["HS256"],
        }))
        .expect("metadata");
        let secret = ClientSecret::new("OIDC provider for a local test only".to_owned());
        let key = CoreHmacKey::new(secret.secret().as_bytes());
        let app = ProviderClient::from_provider_metadata(
            metadata.clone(),
            ClientId::new(settings.client_id.clone()),
            Some(secret.clone()),
        );
        let other = ProviderClient::from_provider_metadata(
            metadata,
            ClientId::new("other".to_owned()),
            Some(secret),
        );
        let nonce = Nonce::new_random();
        let now = Utc::now();
        let claims = IdTokenClaims::new(
            IssuerUrl::new(settings.issuer_url.clone()).expect("issuer"),
            vec![Audience::new(settings.client_id.clone())],
            now + Duration::minutes(5),
            now,
            StandardClaims::new(SubjectIdentifier::new("subject".to_owned()))
                .set_email(Some(EndUserEmail::new("member@example.org".to_owned())))
                .set_email_verified(Some(true)),
            GroupClaims {
                groups: vec!["admins".to_owned()],
            },
        )
        .set_nonce(Some(nonce.clone()));
        let token = IdToken::new(
            claims,
            &key,
            CoreJwsSigningAlgorithm::HmacSha256,
            None,
            None,
        )
        .expect("signed token");
        let response = StandardTokenResponse::new(
            AccessToken::new("example".to_owned()),
            CoreTokenType::Bearer,
            TokenFields::new(Some(token), EmptyExtraTokenFields {}),
        );
        let account = verify_token(&app, &settings, &response, &nonce).expect("verified");
        assert_eq!(account.email, "member@example.org");
        assert_eq!(account.groups, ["admins"]);
        assert!(verify_token(&app, &settings, &response, &Nonce::new_random()).is_err());
        assert!(verify_token(&other, &settings, &response, &nonce).is_err());
    }
}
