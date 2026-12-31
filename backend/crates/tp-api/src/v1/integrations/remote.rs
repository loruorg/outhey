//! Only the server talks to the account, media and action APIs.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use url::Url;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{PostRequest, invalid};
use crate::{ApiError, ApiResult, ErrorCode};

pub(super) const ISSUER: &str = "https://api.vicevox.com";
const AUTHORIZE: &str = "https://vicevox.com/oauth/authorize";
const SCOPES: [&str; 2] = ["content_read", "content_publish"];

pub(super) struct ViceVox {
    http: Client,
    origin: String,
}

#[derive(Deserialize)]
struct Me {
    workspace_grants: Vec<Grant>,
}

#[derive(Deserialize)]
struct Grant {
    workspace_id: Uuid,
    permissions: Vec<String>,
}

#[derive(Deserialize)]
struct AccountPage {
    accounts: Vec<SocialAccount>,
    next_cursor: Option<Uuid>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct SocialAccount {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub platform: String,
    pub handle: Option<String>,
    pub display_name: Option<String>,
    pub label: Option<String>,
    pub status: String,
    #[serde(skip_serializing)]
    pub actions: Vec<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct MediaPage {
    pub items: Vec<SocialMedia>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct SocialMedia {
    pub id: Uuid,
    pub display_name: String,
    pub media_type: String,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct PostPage {
    pub actions: Vec<SocialPost>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct SocialPost {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub account_id: Uuid,
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub params: Caption,
    pub result: Option<PostResult>,
    pub error: Option<PostFailure>,
    pub created_at: DateTime<Utc>,
    pub run_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct Caption {
    text: Option<String>,
    title: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct PostResult {
    url: Option<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
pub(super) struct PostFailure {
    code: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Pending {
    pub client_id: String,
    pub redirect: String,
    pub verifier: String,
}

#[derive(Deserialize, Serialize)]
pub(super) enum Credential {
    Key(String),
    OAuth {
        access: String,
        refresh: String,
        client_id: String,
        expires_at: DateTime<Utc>,
    },
}

impl Credential {
    pub(super) fn access(&self) -> &str {
        match self {
            Self::Key(key) => key,
            Self::OAuth { access, .. } => access,
        }
    }

    pub(super) fn method(&self) -> &'static str {
        match self {
            Self::Key(_) => "key",
            Self::OAuth { .. } => "oauth",
        }
    }
}

#[derive(Deserialize)]
struct Registration {
    client_id: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
}

fn unavailable() -> ApiError {
    ApiError::with_detail(
        ErrorCode::ServiceUnavailable,
        "ViceVox did not answer. Check the post list before you try again.",
    )
}

fn reply_error(status: StatusCode) -> ApiError {
    match status {
        StatusCode::UNAUTHORIZED => invalid("ViceVox refused access. Connect ViceVox again."),
        StatusCode::FORBIDDEN => {
            invalid("Allow access to the account and permission to publish in ViceVox.")
        }
        StatusCode::PAYMENT_REQUIRED => invalid("Check the usage limits in ViceVox."),
        StatusCode::NOT_FOUND => invalid("ViceVox could not find that item. Refresh the list."),
        StatusCode::CONFLICT => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "Check for duplicate text, a paused workspace or a change in post status in ViceVox.",
        ),
        StatusCode::TOO_MANY_REQUESTS => ApiError::with_detail(
            ErrorCode::RateLimited,
            "ViceVox reached a limit. Check the account in ViceVox before you try again.",
        ),
        StatusCode::BAD_REQUEST => {
            invalid("ViceVox refused the request. Check your connection or use an API key.")
        }
        StatusCode::UNPROCESSABLE_ENTITY => {
            invalid("Check the text, media and destination for each selected account.")
        }
        _ => unavailable(),
    }
}

async fn send(request: RequestBuilder) -> ApiResult<reqwest::Response> {
    let response = request.send().await.map_err(|_| unavailable())?;
    if !response.status().is_success() {
        return Err(reply_error(response.status()));
    }
    Ok(response)
}

async fn read<T: DeserializeOwned>(request: RequestBuilder) -> ApiResult<T> {
    send(request).await?.json().await.map_err(|_| unavailable())
}

impl ViceVox {
    pub(super) fn new() -> ApiResult<Self> {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|_| unavailable())?;
        Ok(Self {
            http,
            origin: ISSUER.into(),
        })
    }

    pub(super) async fn register(&self, redirect: &str) -> ApiResult<String> {
        let registration: Registration = read(
            self.http
                .post(format!("{}/oauth/register", self.origin))
                .json(&json!({
                    "client_name": "Outhey",
                    "redirect_uris": [redirect],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none"
                })),
        )
        .await?;
        Ok(registration.client_id)
    }

    pub(super) fn authorize(pending: &Pending, state: Uuid) -> ApiResult<String> {
        let proof = URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()));
        let mut url = Url::parse(AUTHORIZE).map_err(|_| unavailable())?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &pending.client_id)
            .append_pair("redirect_uri", &pending.redirect)
            .append_pair("scope", &SCOPES.join(" "))
            .append_pair("state", &state.to_string())
            .append_pair("code_challenge", &proof)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    pub(super) async fn exchange(
        &self,
        pending: &Pending,
        code: &str,
        now: DateTime<Utc>,
    ) -> ApiResult<Credential> {
        self.token(
            &pending.client_id,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &pending.redirect),
                ("code_verifier", &pending.verifier),
            ],
            now,
        )
        .await
    }

    pub(super) async fn renew(
        &self,
        token: &Credential,
        now: DateTime<Utc>,
    ) -> ApiResult<Option<Credential>> {
        if let Credential::OAuth {
            refresh,
            expires_at,
            client_id,
            ..
        } = token
            && *expires_at <= now + chrono::Duration::minutes(2)
        {
            return self
                .token(
                    client_id,
                    &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
                    now,
                )
                .await
                .map(Some);
        }
        Ok(None)
    }

    async fn token(
        &self,
        client_id: &str,
        params: &[(&str, &str)],
        now: DateTime<Utc>,
    ) -> ApiResult<Credential> {
        let mut form = params.to_vec();
        form.push(("client_id", client_id));
        let reply: TokenResponse = read(
            self.http
                .post(format!("{}/oauth/token", self.origin))
                .form(&form),
        )
        .await?;
        let expires_at = chrono::Duration::try_seconds(reply.expires_in)
            .and_then(|duration| now.checked_add_signed(duration))
            .filter(|at| *at > now)
            .ok_or_else(unavailable)?;
        Ok(Credential::OAuth {
            access: reply.access_token,
            refresh: reply.refresh_token,
            client_id: client_id.into(),
            expires_at,
        })
    }

    pub(super) async fn revoke(&self, token: &Credential) -> ApiResult<()> {
        if let Credential::OAuth {
            client_id, refresh, ..
        } = token
        {
            send(
                self.http
                    .post(format!("{}/oauth/revoke", self.origin))
                    .form(&[("client_id", client_id), ("token", refresh)]),
            )
            .await?;
        }
        Ok(())
    }

    fn get(&self, token: &Credential, path: &str) -> RequestBuilder {
        self.http
            .get(format!("{}/v1/{path}", self.origin))
            .bearer_auth(token.access())
    }

    pub(super) async fn workspaces(&self, token: &Credential) -> ApiResult<Vec<Uuid>> {
        let me: Me = read(self.get(token, "me")).await?;
        let groups: Vec<_> = me
            .workspace_grants
            .into_iter()
            .filter(|group| {
                SCOPES
                    .iter()
                    .all(|scope| group.permissions.iter().any(|p| p == scope))
            })
            .map(|group| group.workspace_id)
            .collect();
        if groups.is_empty() {
            return Err(invalid(
                "Grant content_read and content_publish in the same ViceVox workspace.",
            ));
        }
        Ok(groups)
    }

    pub(super) async fn accounts(
        &self,
        token: &Credential,
        only: Option<Uuid>,
    ) -> ApiResult<Vec<SocialAccount>> {
        let groups = match only {
            Some(id) => vec![id],
            None => self.workspaces(token).await?,
        };
        let mut accounts = Vec::new();
        for workspace in groups {
            let mut cursor = None;
            loop {
                let path = format!("workspaces/{workspace}/accounts?limit=200");
                let page: AccountPage =
                    read(self.get(token, &path).query(&[("cursor", cursor)])).await?;
                accounts.extend(page.accounts.into_iter().filter(|account| {
                    account.workspace_id == workspace
                        && account.actions.iter().any(|kind| kind == "post")
                }));
                if page.next_cursor.is_none() || page.next_cursor == cursor {
                    break;
                }
                cursor = page.next_cursor;
            }
        }
        Ok(accounts)
    }

    pub(super) async fn media(
        &self,
        token: &Credential,
        workspace: Uuid,
        cursor: Option<Uuid>,
    ) -> ApiResult<MediaPage> {
        let path = format!("workspaces/{workspace}/media?status=ready&limit=100");
        read(self.get(token, &path).query(&[("before", cursor)])).await
    }

    pub(super) async fn history(
        &self,
        token: &Credential,
        workspace: Uuid,
        cursor: Option<Uuid>,
        scheduled: bool,
    ) -> ApiResult<PostPage> {
        let path = format!("workspaces/{workspace}/actions?type=post&limit=100");
        let request = self.get(token, &path).query(&[("cursor", cursor)]);
        read(if scheduled {
            request.query(&[("status", "scheduled")])
        } else {
            request
        })
        .await
    }

    pub(super) async fn publish(
        &self,
        token: &Credential,
        workspace: Uuid,
        request: &PostRequest,
        key: &str,
    ) -> ApiResult<PostPage> {
        let url = format!("{}/v1/workspaces/{workspace}/actions", self.origin);
        read(
            self.http
                .post(url)
                .bearer_auth(token.access())
                .header("Idempotency-Key", key)
                .json(&request.payload()),
        )
        .await
    }

    pub(super) async fn action(&self, token: &Credential, id: Uuid) -> ApiResult<SocialPost> {
        read(self.get(token, &format!("actions/{id}"))).await
    }

    pub(super) async fn cancel(&self, token: &Credential, id: Uuid) -> ApiResult<SocialPost> {
        let url = format!("{}/v1/actions/{id}/cancel", self.origin);
        read(self.http.post(url).bearer_auth(token.access())).await
    }
}

#[cfg(test)]
#[path = "remote_tests.rs"]
mod tests;
