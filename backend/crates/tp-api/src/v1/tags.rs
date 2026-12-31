//! `tags` — the free-form grouping label of SPEC.md §3.2.
//!
//! # A tag is not a `lead_label`
//!
//! `lead_label` is the state a lead is in: it has a polarity, reporting divides
//! by it, and the agent guardrails branch on it. A tag has a name and a colour
//! and nothing computes a rate from it. That is why this module is deliberately
//! plain — CRUD, attach, detach, list-by-tag — and why creating one needs no
//! ceremony, while creating a label does.
//!
//! # Where a tag can be attached, and where it cannot
//!
//! `tag.scope` admits `any | mailbox | campaign | lead`, but the storage each
//! attachment needs was defined by a different slice and they did not converge:
//!
//! - **campaign** — `campaign_tag (campaign_id, tag text)`. It stores the tag's
//!   **name**, not its id; `0021_platform_tag.sql` says so and says WP-08 will
//!   promote it to a foreign key. A rename therefore rewrites every attachment
//!   in the same transaction, because a rename that left the join rows behind
//!   would silently empty a saved view.
//! - **mailbox** — `mailbox.tags text[]`, capped at 20 by a check constraint.
//! - **lead** — **nothing.** There is no `lead_tag` table and no `lead.tags`
//!   column. `POST /tags/{id}/leads` is therefore **not implemented**, and it
//!   is not faked with a lead label or a one-lead segment: a lead carries a
//!   `lead_label`, belongs to a `lead_list`, and matches a `segment`, and
//!   pretending a fourth grouping exists would produce an endpoint that
//!   accepted writes nothing could ever read back.
//!
//! The `scope` column is enforced on attach: a tag scoped `campaign` cannot be
//! put on a mailbox. `any` goes anywhere.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_db::repo::tag::{MAX_MAILBOX_TAGS, MailboxAttach, SCOPES, TagRow, TaggedCampaignRow};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{CampaignId, MailboxId, TagId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tags, create_tag))
        .routes(routes!(get_tag, patch_tag, delete_tag))
        .routes(routes!(list_tag_campaigns))
        .routes(routes!(attach_campaign, detach_campaign))
        .routes(routes!(attach_mailbox, detach_mailbox))
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// The `tag` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TagView {
    /// Always `"tag"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: TagId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Display name. Unique per workspace, case- and whitespace-insensitively.
    pub name: String,
    /// `#rrggbb`, or `null`.
    pub color: Option<String>,
    /// What this tag may be attached to: `any` | `mailbox` | `campaign` |
    /// `lead`.
    pub scope: String,
    /// Campaigns carrying it. Present only on the single-tag read, where one
    /// extra statement is affordable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign_count: Option<i64>,
    /// Mailboxes carrying it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox_count: Option<i64>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl TagView {
    fn new(row: &TagRow) -> Self {
        Self {
            object: "tag",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            color: row.color.clone(),
            scope: row.scope.clone(),
            campaign_count: None,
            mailbox_count: None,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }

    fn with_usage(mut self, campaigns: i64, mailboxes: i64) -> Self {
        self.campaign_count = Some(campaigns);
        self.mailbox_count = Some(mailboxes);
        self
    }
}

/// A campaign carrying a tag.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TaggedCampaignView {
    /// Always `"tagged_campaign"`.
    pub object: &'static str,
    /// The campaign.
    #[schema(value_type = String, format = Uuid)]
    pub campaign_id: CampaignId,
    /// Its name.
    pub name: String,
    /// Its status.
    pub status: String,
    /// When the tag was attached.
    pub tagged_at: DateTime<Utc>,
}

impl TaggedCampaignView {
    fn new(row: &TaggedCampaignRow) -> Self {
        Self {
            object: "tagged_campaign",
            campaign_id: row.campaign_id,
            name: row.name.clone(),
            status: row.status.clone(),
            tagged_at: row.tagged_at,
        }
    }
}

/// The result of an attach or a detach.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AttachmentView {
    /// Always `"tag_attachment"`.
    pub object: &'static str,
    /// The tag.
    #[schema(value_type = String, format = Uuid)]
    pub tag_id: TagId,
    /// Its name — which is what `campaign_tag` actually stores.
    pub tag: String,
    /// Whether the tag is on the target now.
    pub attached: bool,
    /// Whether this call is what changed it. `false` means it was already in
    /// that state, which is a success and not a conflict.
    pub changed: bool,
}

/// What a delete removed.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TagDeletedView {
    /// Always `"tag_deleted"`.
    pub object: &'static str,
    /// Campaign attachments dropped with it.
    pub campaigns_detached: u64,
    /// Stated plainly: `mailbox.tags` is an array with no foreign key, so a
    /// deleted tag's name is removed from campaigns and left on mailboxes.
    pub note: &'static str,
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /tags`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateTagRequest {
    /// Display name, 1–40 characters after trimming.
    pub name: String,
    /// `#rrggbb`. Upper or lower case; the column's regex admits both.
    pub color: Option<String>,
    /// `any` (default) | `mailbox` | `campaign` | `lead`.
    pub scope: Option<String>,
}

impl Validate for CreateTagRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        check_name(&mut errors, &self.name);
        check_color(&mut errors, self.color.as_deref());
        check_scope(&mut errors, self.scope.as_deref());
        errors.into_result()
    }
}

/// `PATCH /tags/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchTagRequest {
    /// New name. Every campaign attachment is rewritten with it.
    pub name: Option<String>,
    /// New colour.
    pub color: Option<String>,
    /// New scope.
    pub scope: Option<String>,
}

impl Validate for PatchTagRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if let Some(name) = self.name.as_deref() {
            check_name(&mut errors, name);
        }
        check_color(&mut errors, self.color.as_deref());
        check_scope(&mut errors, self.scope.as_deref());
        errors.into_result()
    }
}

/// The name bound `tag_name_check` enforces: 1–40 characters after trimming.
fn check_name(errors: &mut ValidationErrors, name: &str) {
    let length = name.trim().chars().count();
    if !(1..=40).contains(&length) {
        errors.field(
            "/name",
            "invalid_length",
            "a tag name is 1–40 characters once trimmed",
        );
    }
}

/// `tag.color` is `^#[0-9a-fA-F]{6}$` — six digits, either case, no shorthand.
/// Checked here so a malformed colour is a field error rather than a constraint
/// violation surfacing as a 500.
fn check_color(errors: &mut ValidationErrors, color: Option<&str>) {
    let Some(value) = color else { return };
    let legal = value.len() == 7
        && value.starts_with('#')
        && value
            .get(1..)
            .is_some_and(|body| body.chars().all(|c| c.is_ascii_hexdigit()));
    if !legal {
        errors.field(
            "/color",
            "invalid_format",
            "a colour is `#rrggbb` — six hexadecimal digits, no shorthand",
        );
    }
}

fn check_scope(errors: &mut ValidationErrors, scope: Option<&str>) {
    let Some(value) = scope else { return };
    if !SCOPES.contains(&value) {
        errors.field(
            "/scope",
            "invalid_enum_value",
            format!("scope is one of {SCOPES:?}"),
        );
    }
}

/// Query parameters for `GET /tags`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListTagsQuery {
    /// Only tags attachable to this kind of thing. A tag scoped `any` is always
    /// included, because it is attachable to everything.
    pub scope: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort a tag listing accepts — the order the picker renders.
const SORT: &str = "name";

/// A page of tags.
#[utoipa::path(
    get,
    path = "/tags",
    tag = "tags",
    params(ListTagsQuery),
    responses(
        (status = 200, description = "A page of tags"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_tags(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ListTagsQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<TagView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    if let Some(scope) = query.scope.as_deref()
        && !SCOPES.contains(&scope)
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!("`scope` is one of {SCOPES:?}"),
        ));
    }

    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[("scope", query.scope.as_deref().unwrap_or(""))]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        let name = cursor.keys.first().and_then(serde_json::Value::as_str)?;
        Some((name.to_owned(), TagId::from_uuid(cursor.id)))
    });

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = tp_db::repo::tag::list(
        &mut conn,
        scoped.tenant.workspace_id,
        query.scope.as_deref(),
        after,
        pagination.fetch_limit(),
    )
    .await?;

    let views: Vec<TagView> = rows.iter().map(TagView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.name.clone())],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// Create a tag.
#[utoipa::path(
    post,
    path = "/tags",
    tag = "tags",
    request_body = CreateTagRequest,
    responses(
        (status = 201, description = "The tag", body = TagView),
        (status = 409, description = "That name is taken, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A malformed name, colour or scope"),
    ),
)]
async fn create_tag(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateTagRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let now = state.ctx.now();
    let created_by = acting_person(scoped.principal());
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    // `run_optional` even though this handler takes its own connection rather
    // than calling a service: the claimed path still wants `run_scoped`, which
    // releases the claim's connection before the work runs. Holding it here
    // while `scope.acquire` takes a second one is the two-connections-per-
    // request shape `Plan::run_scoped` exists to avoid.
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let mut conn = scope.acquire(ctx.pool()).await?;
            let row = tp_db::repo::tag::create(
                &mut conn,
                workspace,
                TagId::new(),
                body.name.trim(),
                body.color.as_deref(),
                body.scope.as_deref().unwrap_or("any"),
                created_by,
                now,
            )
            .await?;
            serde_json::to_value(TagView::new(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// One tag, with what carries it.
#[utoipa::path(
    get,
    path = "/tags/{id}",
    tag = "tags",
    params(("id" = String, Path, description = "The tag id")),
    responses(
        (status = 200, description = "The tag", body = TagView),
        (status = 404, description = "No such tag here"),
    ),
)]
async fn get_tag(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<TagId>,
) -> Result<Json<TagView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let usage =
        tp_db::repo::tag::usage(&mut conn, workspace, std::slice::from_ref(&row.name)).await?;
    let (campaigns, mailboxes) = usage
        .first()
        .map_or((0, 0), |row| (row.campaign_count, row.mailbox_count));
    Ok(Json(TagView::new(&row).with_usage(campaigns, mailboxes)))
}

/// Rename or recolour a tag.
///
/// A rename rewrites every `campaign_tag` row in the same transaction, because
/// that table stores the tag's *name*. Doing it in two steps would leave a
/// window in which campaigns are filed under a tag that no longer exists.
#[utoipa::path(
    patch,
    path = "/tags/{id}",
    tag = "tags",
    params(("id" = String, Path, description = "The tag id")),
    request_body = PatchTagRequest,
    responses(
        (status = 200, description = "The tag", body = TagView),
        (status = 404, description = "No such tag here"),
        (status = 409, description = "That name is taken"),
        (status = 422, description = "A malformed name, colour or scope"),
    ),
)]
async fn patch_tag(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<TagId>,
    ValidJson(body): ValidJson<PatchTagRequest>,
) -> Result<Json<TagView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    let name = body.name.as_deref().map(str::trim).map(str::to_owned);
    let color = body.color.clone();
    let scope_value = body.scope.clone();

    let row = tp_db::scoped_transaction(state.ctx.pool(), &scoped.tenant.scope, move |conn| {
        let name = name.clone();
        let color = color.clone();
        let scope_value = scope_value.clone();
        Box::pin(async move {
            tp_db::repo::tag::update(
                conn,
                workspace,
                id,
                name.as_deref(),
                color.as_deref(),
                scope_value.as_deref(),
                now,
            )
            .await
        })
    })
    .await?
    .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(TagView::new(&row)))
}

/// Delete a tag and detach it from every campaign.
#[utoipa::path(
    delete,
    path = "/tags/{id}",
    tag = "tags",
    params(("id" = String, Path, description = "The tag id")),
    responses(
        (status = 200, description = "What was detached", body = TagDeletedView),
        (status = 404, description = "No such tag here"),
    ),
)]
async fn delete_tag(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<TagId>,
) -> Result<Json<TagDeletedView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let removal = tp_db::scoped_transaction(state.ctx.pool(), &scoped.tenant.scope, move |conn| {
        Box::pin(async move { tp_db::repo::tag::delete(conn, workspace, id).await })
    })
    .await?
    .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    // A body rather than `204`: how many campaigns just left a saved view is
    // the one fact worth having after this call, and a `204` cannot carry it.
    Ok(Json(TagDeletedView {
        object: "tag_deleted",
        campaigns_detached: removal.campaigns_detached,
        note: "`mailbox.tags` is a text array with no foreign key to `tag`, so this removed the \
               name from campaigns and left it on any mailbox that carried it. Detach those \
               explicitly if you need them cleared.",
    }))
}

/// The campaigns carrying one tag.
#[utoipa::path(
    get,
    path = "/tags/{id}/campaigns",
    tag = "tags",
    params(("id" = String, Path, description = "The tag id")),
    responses(
        (status = 200, description = "A page of campaigns"),
        (status = 404, description = "No such tag here"),
    ),
)]
async fn list_tag_campaigns(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<TagId>,
    pagination: Pagination,
) -> Result<Json<ListResponse<TaggedCampaignView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let workspace = scoped.tenant.workspace_id;
    let sort = pagination.sort_key(&["id"], "id")?;
    let tag_key = id.as_uuid().to_string();
    let fingerprint = filter_fingerprint(&[("tag", tag_key.as_str())]);
    let after = pagination
        .cursor(sort, &fingerprint)?
        .map(|cursor| CampaignId::from_uuid(cursor.id));

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let rows = tp_db::repo::tag::campaigns_with_tag(
        &mut conn,
        workspace,
        &tag.name,
        after,
        pagination.fetch_limit(),
    )
    .await?;

    let views: Vec<TaggedCampaignView> = rows.iter().map(TaggedCampaignView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(
                    view.campaign_id.as_uuid().to_string(),
                )],
                view.campaign_id.as_uuid(),
            )
        },
    )?))
}

/// Put a tag on a campaign.
///
/// Idempotent: attaching twice is a `200` with `changed: false`, not a `409`.
/// A conflict would make every client write a read-then-write dance for an
/// operation that is naturally a set membership.
#[utoipa::path(
    put,
    path = "/tags/{id}/campaigns/{campaign_id}",
    tag = "tags",
    params(
        ("id" = String, Path, description = "The tag id"),
        ("campaign_id" = String, Path, description = "The campaign id"),
    ),
    responses(
        (status = 200, description = "The attachment", body = AttachmentView),
        (status = 404, description = "No such tag or campaign here"),
        (status = 422, description = "This tag's scope does not admit a campaign"),
    ),
)]
async fn attach_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, campaign_id)): Path<(TagId, CampaignId)>,
) -> Result<Json<AttachmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    require_scope(&tag, "campaign")?;
    // The campaign is read first so a bad id is a `404` rather than a foreign
    // key violation surfacing as a 500.
    if tp_db::repo::campaign::find(&mut conn, workspace, campaign_id)
        .await?
        .is_none()
    {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    let changed =
        tp_db::repo::tag::attach_campaign(&mut conn, workspace, campaign_id, &tag.name, now)
            .await?;
    Ok(Json(AttachmentView {
        object: "tag_attachment",
        tag_id: id,
        tag: tag.name,
        attached: true,
        changed,
    }))
}

/// Take a tag off a campaign.
#[utoipa::path(
    delete,
    path = "/tags/{id}/campaigns/{campaign_id}",
    tag = "tags",
    params(
        ("id" = String, Path, description = "The tag id"),
        ("campaign_id" = String, Path, description = "The campaign id"),
    ),
    responses(
        (status = 200, description = "The attachment", body = AttachmentView),
        (status = 404, description = "No such tag here"),
    ),
)]
async fn detach_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, campaign_id)): Path<(TagId, CampaignId)>,
) -> Result<Json<AttachmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let changed =
        tp_db::repo::tag::detach_campaign(&mut conn, workspace, campaign_id, &tag.name).await?;
    Ok(Json(AttachmentView {
        object: "tag_attachment",
        tag_id: id,
        tag: tag.name,
        attached: false,
        changed,
    }))
}

/// Put a tag on a mailbox.
#[utoipa::path(
    put,
    path = "/tags/{id}/mailboxes/{mailbox_id}",
    tag = "tags",
    params(
        ("id" = String, Path, description = "The tag id"),
        ("mailbox_id" = String, Path, description = "The mailbox id"),
    ),
    responses(
        (status = 200, description = "The attachment", body = AttachmentView),
        (status = 404, description = "No such tag or mailbox here"),
        (status = 409, description = "That mailbox already carries the maximum number of tags"),
        (status = 422, description = "This tag's scope does not admit a mailbox"),
    ),
)]
async fn attach_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, mailbox_id)): Path<(TagId, MailboxId)>,
) -> Result<Json<AttachmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    require_scope(&tag, "mailbox")?;
    let outcome =
        tp_db::repo::tag::attach_mailbox(&mut conn, workspace, mailbox_id, &tag.name).await?;
    let changed = match outcome {
        MailboxAttach::Attached => true,
        MailboxAttach::AlreadyPresent => false,
        MailboxAttach::NotFound => return Err(ApiError::new(ErrorCode::NotFound)),
        MailboxAttach::LimitReached => {
            return Err(ApiError::with_detail(
                ErrorCode::ResourceInUse,
                format!(
                    "a mailbox carries at most {MAX_MAILBOX_TAGS} tags, which is the ceiling the \
                     column enforces. Remove one first."
                ),
            ));
        }
    };
    Ok(Json(AttachmentView {
        object: "tag_attachment",
        tag_id: id,
        tag: tag.name,
        attached: true,
        changed,
    }))
}

/// Take a tag off a mailbox.
#[utoipa::path(
    delete,
    path = "/tags/{id}/mailboxes/{mailbox_id}",
    tag = "tags",
    params(
        ("id" = String, Path, description = "The tag id"),
        ("mailbox_id" = String, Path, description = "The mailbox id"),
    ),
    responses(
        (status = 200, description = "The attachment", body = AttachmentView),
        (status = 404, description = "No such tag here"),
    ),
)]
async fn detach_mailbox(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, mailbox_id)): Path<(TagId, MailboxId)>,
) -> Result<Json<AttachmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxSettingsWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let tag = tp_db::repo::tag::find(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let changed =
        tp_db::repo::tag::detach_mailbox(&mut conn, workspace, mailbox_id, &tag.name).await?;
    Ok(Json(AttachmentView {
        object: "tag_attachment",
        tag_id: id,
        tag: tag.name,
        attached: false,
        changed,
    }))
}

/// A tag scoped to one kind of thing may not be attached to another.
///
/// `any` is the default and goes anywhere; the narrower scopes exist so a
/// picker can be filtered, and enforcing them here is what stops the filter
/// from being decorative.
fn require_scope(tag: &TagRow, wanted: &str) -> Result<(), ApiError> {
    if tag.scope == "any" || tag.scope == wanted {
        return Ok(());
    }
    Err(ApiError::field(
        "/scope",
        "scope_mismatch",
        format!(
            "`{}` is scoped to {} and cannot be attached to a {wanted}. Change its scope to \
             `any` first.",
            tag.name, tag.scope
        ),
    ))
}

/// The person who created this tag, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and `tag.created_by_user_id` is `references app_user(id)`
/// (`migrations/0021_platform_tag.sql:16`) — "who made this tag". A taxonomy
/// created by an integration is entirely ordinary; recording a named colleague
/// as its author, when tags are the vocabulary a whole workspace then argues
/// about, is a fabricated record that nobody can later tell from a true one.
///
/// `None` is the honest answer. `tag` has no `actor_kind` column, so the
/// credential that acted stays attributable through the audit log, which
/// records the credential and its owner.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn a_key_creates_a_tag_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `tag.created_by_user_id` claims.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right to be"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so `created_by_user_id` stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually created it"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    fn row(scope: &str) -> TagRow {
        TagRow {
            id: TagId::new(),
            workspace_id: WorkspaceId::new(),
            name: "Priority".to_owned(),
            color: None,
            scope: scope.to_owned(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn a_name_outside_the_column_bound_is_refused_before_the_database_sees_it() {
        let mut request = CreateTagRequest {
            name: "Priority".to_owned(),
            color: None,
            scope: None,
        };
        assert!(request.validate().is_ok());
        request.name = "   ".to_owned();
        assert!(request.validate().is_err(), "trimmed to nothing");
        request.name = "n".repeat(41);
        assert!(request.validate().is_err(), "over the 40-character bound");
    }

    #[test]
    fn a_colour_must_be_the_exact_shape_the_column_admits() {
        let mut request = CreateTagRequest {
            name: "Priority".to_owned(),
            color: None,
            scope: None,
        };
        for bad in ["#abc", "abcdef", "#abcdefg", "#ghijkl", ""] {
            request.color = Some(bad.to_owned());
            assert!(request.validate().is_err(), "{bad} should be refused");
        }
        // The tag column's regex is `[0-9a-fA-F]`, unlike `lead_label`'s
        // lowercase-only one. Both cases are accepted here on purpose.
        for good in ["#1a2b3c", "#ABCDEF"] {
            request.color = Some(good.to_owned());
            assert!(request.validate().is_ok(), "{good} should be accepted");
        }
    }

    #[test]
    fn an_unknown_scope_is_refused_rather_than_stored() {
        let request = CreateTagRequest {
            name: "Priority".to_owned(),
            color: None,
            scope: Some("lead_label".to_owned()),
        };
        let error = request.validate().expect_err("not a scope");
        assert!(error.to_string().contains("scope"));
    }

    #[test]
    fn a_narrow_scope_is_enforced_on_attach_in_both_directions() {
        assert!(require_scope(&row("any"), "campaign").is_ok());
        assert!(require_scope(&row("any"), "mailbox").is_ok());
        assert!(require_scope(&row("campaign"), "campaign").is_ok());
        let error = require_scope(&row("campaign"), "mailbox")
            .expect_err("a campaign tag is not a mailbox tag");
        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // The refusal is a field error, not a `detail`, so `Display` never sees
        // it — `ApiError`'s `Display` renders the code and the `detail` only.
        // Assert the wire shape a client actually branches on.
        let field = error
            .field_errors()
            .first()
            .expect("the refusal is one field error");
        assert_eq!(field.pointer.as_deref(), Some("/scope"));
        assert_eq!(field.code, "scope_mismatch");
        assert!(
            field.detail.contains("mailbox") && field.detail.contains("campaign"),
            "the detail must name both the scope it has and the one it was asked for: {}",
            field.detail
        );
    }

    #[test]
    fn every_scope_the_column_admits_is_accepted_by_the_edge() {
        // A scope the database allows but the edge refuses would be a column
        // value no client could ever produce.
        for scope in SCOPES {
            let request = CreateTagRequest {
                name: "Priority".to_owned(),
                color: None,
                scope: Some((*scope).to_owned()),
            };
            assert!(request.validate().is_ok(), "{scope} should be accepted");
        }
    }

    #[test]
    fn an_empty_patch_is_valid_and_changes_nothing() {
        assert!(PatchTagRequest::default().validate().is_ok());
    }
}
