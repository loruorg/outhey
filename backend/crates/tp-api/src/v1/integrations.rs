//! Workspace access to social accounts and posts through `ViceVox`.

mod remote;
mod store;

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tp_app::AppCtx;
use tp_domain::auth::Permission;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use self::remote::{Credential, MediaPage, PostPage, SocialAccount, SocialPost, ViceVox};
use self::store::{Connection, Store};
use crate::extract::{IdempotencyKey, Json as Body};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::{ApiError, ApiResult, AppState, ErrorCode};

/// The same routes serve hosted and self-hosted instances.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(status))
        .routes(routes!(start))
        .routes(routes!(finish))
        .routes(routes!(connect_key))
        .routes(routes!(disconnect))
        .routes(routes!(accounts, select_accounts))
        .routes(routes!(media))
        .routes(routes!(history, publish))
        .routes(routes!(get_post))
        .routes(routes!(cancel))
}

fn invalid(detail: &'static str) -> ApiError {
    ApiError::with_detail(ErrorCode::ValidationFailed, detail)
}

fn permits(scoped: &Scoped, permission: Permission) -> bool {
    scoped
        .tenant
        .require(scoped.principal(), permission)
        .is_ok()
}

fn manage(scoped: &Scoped) -> ApiResult<()> {
    scoped.principal().require_session()?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::IntegrationWrite)?;
    Ok(())
}

#[derive(Serialize, ToSchema)]
struct SocialStatus {
    can_manage: bool,
    can_publish: bool,
    connection: Option<SocialLink>,
}

#[derive(Serialize, ToSchema)]
struct SocialLink {
    id: Uuid,
    method: String,
    account_ids: Vec<Uuid>,
}

#[utoipa::path(get, path="/integrations/vicevox", tag="social", responses((status=200, body=SocialStatus)))]
async fn status(State(ctx): State<AppCtx>, scoped: Scoped) -> ApiResult<Json<SocialStatus>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let connection = Store::new(&ctx, &scoped)
        .current()
        .await?
        .map(|(id, method, account_ids)| SocialLink {
            id,
            method,
            account_ids,
        });
    Ok(Json(SocialStatus {
        can_manage: manage(&scoped).is_ok(),
        can_publish: permits(&scoped, Permission::CampaignLaunch),
        connection,
    }))
}

#[derive(Serialize, ToSchema)]
struct SocialAuthorization {
    url: String,
}

#[utoipa::path(post, path="/integrations/vicevox/authorize", tag="social", responses((status=200,body=SocialAuthorization)))]
async fn start(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
) -> ApiResult<Json<SocialAuthorization>> {
    manage(&scoped)?;
    let url = Store::new(&ctx, &scoped)
        .authorize(&ViceVox::new()?)
        .await?;
    Ok(Json(SocialAuthorization { url }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SocialCallback {
    state: Uuid,
    code: String,
    iss: String,
}

#[utoipa::path(post, path="/integrations/vicevox/callback", tag="social", request_body=SocialCallback, responses((status=204)))]
async fn finish(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Body(callback): Body<SocialCallback>,
) -> ApiResult<StatusCode> {
    manage(&scoped)?;
    if callback.iss != remote::ISSUER || callback.code.is_empty() || callback.code.len() > 2048 {
        return Err(invalid(
            "This request did not come from ViceVox. Connect again.",
        ));
    }
    let store = Store::new(&ctx, &scoped);
    let pending = store.take(callback.state).await?;
    let provider = ViceVox::new()?;
    let token = provider
        .exchange(&pending, &callback.code, ctx.now())
        .await?;
    let result = connect(&store, &provider, &token).await;
    if result.is_err() && provider.revoke(&token).await.is_err() {
        return Err(invalid(
            "The connection failed. Remove the grant in ViceVox and try again.",
        ));
    }
    result
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SocialKey {
    key: String,
}

#[utoipa::path(post, path="/integrations/vicevox/key", tag="social", request_body=SocialKey, responses((status=204)))]
async fn connect_key(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Body(body): Body<SocialKey>,
) -> ApiResult<StatusCode> {
    manage(&scoped)?;
    let key = body.key.trim();
    if key.is_empty() || key.len() > 2048 || !key.bytes().all(|ch| ch.is_ascii_graphic()) {
        return Err(invalid("Enter the complete ViceVox API key."));
    }
    connect(
        &Store::new(&ctx, &scoped),
        &ViceVox::new()?,
        &Credential::Key(key.into()),
    )
    .await
}

async fn connect(
    store: &Store<'_>,
    provider: &ViceVox,
    token: &Credential,
) -> ApiResult<StatusCode> {
    provider.workspaces(token).await?;
    store.save(token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
struct SocialDisconnect {
    revoke_failed: bool,
}

#[utoipa::path(delete, path="/integrations/vicevox/{id}", tag="social", params(("id"=Uuid, Path)), responses((status=200, body=SocialDisconnect)))]
async fn disconnect(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SocialDisconnect>> {
    manage(&scoped)?;
    let token = Store::new(&ctx, &scoped).remove(id).await?;
    // A provider outage must never prevent the administrator from deleting a local grant.
    let revoke_failed = ViceVox::new()?.revoke(&token).await.is_err();
    Ok(Json(SocialDisconnect { revoke_failed }))
}

#[utoipa::path(get, path="/integrations/vicevox/accounts", tag="social", responses((status=200, body=[SocialAccount])))]
async fn accounts(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
) -> ApiResult<Json<Vec<SocialAccount>>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    let admin = manage(&scoped).is_ok();
    if !admin && link.account_ids.is_empty() {
        return Ok(Json(Vec::new()));
    }
    let mut accounts = provider
        .accounts(
            &link.token,
            if admin { None } else { link.remote_workspace },
        )
        .await?;
    accounts.retain(|account| admin || link.account_ids.contains(&account.id));
    Ok(Json(accounts))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct SocialSelection {
    connection_id: Uuid,
    account_ids: Vec<Uuid>,
}

fn group_for(selected: &[Uuid], accounts: &[SocialAccount]) -> ApiResult<Option<Uuid>> {
    let mut workspace = None;
    let mut seen = HashSet::new();
    for id in selected {
        let item = accounts
            .iter()
            .find(|account| account.id == *id)
            .ok_or_else(|| invalid("Refresh the list and select an available account."))?;
        if !seen.insert(id) || workspace.is_some_and(|other| item.workspace_id != other) {
            return Err(invalid(
                "Select distinct accounts from one ViceVox workspace.",
            ));
        }
        workspace = Some(item.workspace_id);
    }
    Ok(workspace)
}

#[utoipa::path(post, path="/integrations/vicevox/accounts", tag="social", request_body=SocialSelection, responses((status=204)))]
async fn select_accounts(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Body(body): Body<SocialSelection>,
) -> ApiResult<StatusCode> {
    manage(&scoped)?;
    let provider = ViceVox::new()?;
    let store = Store::new(&ctx, &scoped);
    let link = store.connected(&provider).await?;
    link.check_id(body.connection_id)?;
    let accounts = provider.accounts(&link.token, None).await?;
    let group = group_for(&body.account_ids, &accounts)?;
    store.allow(link.id, group, &body.account_ids).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct Page {
    cursor: Option<Uuid>,
}

#[utoipa::path(get, path="/integrations/vicevox/media", tag="social", params(Page), responses((status=200,body=MediaPage)))]
async fn media(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    Query(page): Query<Page>,
) -> ApiResult<Json<MediaPage>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    Ok(Json(
        provider
            .media(&link.token, link.selected()?, page.cursor)
            .await?,
    ))
}

fn visible(link: &Connection, post: &SocialPost) -> bool {
    post.kind == "post"
        && link.remote_workspace == Some(post.workspace_id)
        && link.account_ids.contains(&post.account_id)
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct PostQuery {
    cursor: Option<Uuid>,
    scheduled: Option<bool>,
}

#[utoipa::path(get, path="/integrations/vicevox/posts", tag="social", params(PostQuery), responses((status=200,body=PostPage)))]
async fn history(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    Query(page): Query<PostQuery>,
) -> ApiResult<Json<PostPage>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    let mut posts = provider
        .history(
            &link.token,
            link.selected()?,
            page.cursor,
            page.scheduled.unwrap_or(false),
        )
        .await?;
    posts.actions.retain(|post| visible(&link, post));
    Ok(Json(posts))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct PostRequest {
    connection_id: Uuid,
    account_ids: Vec<Uuid>,
    #[serde(default)]
    media: Vec<Uuid>,
    text: String,
    title: Option<String>,
    destination: Option<String>,
    run_at: Option<DateTime<Utc>>,
}

impl PostRequest {
    fn validate(&self, link: &Connection, now: DateTime<Utc>) -> ApiResult<()> {
        link.check_id(self.connection_id)?;
        let unique: HashSet<_> = self.account_ids.iter().collect();
        if !(1..=100).contains(&unique.len())
            || unique.len() != self.account_ids.len()
            || self
                .account_ids
                .iter()
                .any(|id| !link.account_ids.contains(id))
        {
            return Err(invalid(
                "Select 1 to 100 different accounts from this workspace.",
            ));
        }
        if self.text.trim().is_empty() && self.media.is_empty() {
            return Err(invalid("Enter the post text or attach media."));
        }
        if let Some(time) = self.run_at
            && (time < now + chrono::Duration::minutes(1)
                || time > now + chrono::Duration::days(30))
        {
            return Err(invalid(
                "Schedule the post between one minute and 30 days from now.",
            ));
        }
        Ok(())
    }

    fn payload(&self) -> Value {
        let mut body = serde_json::Map::from_iter([
            ("type".to_owned(), json!("post")),
            ("account_ids".to_owned(), json!(self.account_ids)),
            ("text".to_owned(), json!(self.text)),
            ("media".to_owned(), json!(self.media)),
        ]);
        if let Some(at) = self.run_at {
            body.insert("run_at".to_owned(), json!(at));
        }
        for (field, value) in [("title", &self.title), ("destination", &self.destination)] {
            if let Some(text) = value
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
            {
                body.insert(field.to_owned(), json!(text));
            }
        }
        Value::Object(body)
    }
}

#[utoipa::path(post, path="/integrations/vicevox/posts", tag="social", request_body=PostRequest,
    params(("Idempotency-Key" = String, Header, description="Reuse this key when you retry the same post.")),
    responses((status=200, body=PostPage)))]
async fn publish(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    headers: HeaderMap,
    Body(body): Body<PostRequest>,
) -> ApiResult<Json<PostPage>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let key = IdempotencyKey::require(&headers)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    body.validate(&link, ctx.now())?;
    let posts = provider
        .publish(&link.token, link.selected()?, &body, key.as_str())
        .await?;
    Ok(Json(posts))
}

async fn checked_post(provider: &ViceVox, link: &Connection, id: Uuid) -> ApiResult<SocialPost> {
    let post = provider.action(&link.token, id).await?;
    if !visible(link, &post) || post.id != id {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    Ok(post)
}

#[utoipa::path(get, path="/integrations/vicevox/posts/{id}", tag="social", params(("id"=Uuid, Path)), responses((status=200,body=SocialPost)))]
async fn get_post(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SocialPost>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    Ok(Json(checked_post(&provider, &link, id).await?))
}

#[utoipa::path(post, path="/integrations/vicevox/posts/{id}/cancel", tag="social", params(("id"=Uuid, Path)), responses((status=200,body=SocialPost)))]
async fn cancel(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<SocialPost>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let provider = ViceVox::new()?;
    let link = Store::new(&ctx, &scoped).connected(&provider).await?;
    let post = checked_post(&provider, &link, id).await?;
    if post.status == "canceled" {
        return Ok(Json(post));
    }
    Ok(Json(provider.cancel(&link.token, id).await?))
}
