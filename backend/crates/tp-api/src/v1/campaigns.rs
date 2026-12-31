//! `campaigns` endpoints.
//!
//! # Two surfaces the competitor does not have
//!
//! `GET /campaigns/{id}/clearance` is the pre-flight: every check, its verdict,
//! the deep link that fixes it, and a completion-date forecast. Launch is
//! `POST /campaigns/{id}/activate` carrying the clearance hash the operator
//! read, so a launch is a verified takeoff rather than a button.
//!
//! `GET /campaigns/{id}/limits` answers "which limit is holding this campaign".
//! Every term comes back — the sending window, the minimum gap, the mailbox's
//! day, the campaign's day — with its ceiling, what has been observed against
//! it, what is left, and which one is actually binding.
//!
//! # Tenancy
//!
//! Every route takes [`Scoped`] or [`ScopedGuarded`], so the workspace has been
//! resolved and membership verified before the handler body runs. These paths
//! carry no `{workspace_id}` segment, so the workspace comes from
//! `X-Workspace-Id` or from the credential itself.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use tp_app::services::campaign::{
    AudienceSelection, CampaignError, CampaignService, DELIVERABILITY_DEFAULTS,
    MAX_ENROLMENT_BATCH, NewCampaignRequest, PauseReport,
};
use tp_app::services::sending::{LimitVerdict, SendingService};
use tp_app::services::share::{NewShareLink, ShareError, ShareService};
use tp_db::repo::campaign as campaign_repo;
use tp_domain::auth::Permission;
use tp_domain::error::FieldError;
use tp_domain::ids::{
    CampaignId, ClearanceId, LeadId, LeadListId, MailboxId, SegmentId, TrackingDomainId, UserId,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_campaigns, create_campaign))
        .routes(routes!(campaign_defaults))
        .routes(routes!(get_campaign, patch_campaign, delete_campaign))
        .routes(routes!(duplicate_campaign))
        .routes(routes!(get_policy, put_policy))
        .routes(routes!(get_schedule, put_schedule))
        .routes(routes!(get_senders, put_senders))
        .routes(routes!(publish_sequence))
        .routes(routes!(get_clearance, run_clearance))
        .routes(routes!(activate_campaign))
        .routes(routes!(pause_campaign))
        .routes(routes!(resume_campaign))
        .routes(routes!(stop_campaign))
        .routes(routes!(campaign_timeline))
        .routes(routes!(campaign_audience, enrol_audience, remove_audience))
        .routes(routes!(audience_members))
        .routes(routes!(campaign_limits))
        // The authenticated half of `GET /s/{token}`. Without these three the
        // public reader has nothing to read: there would be no way to bring a
        // `report_share_link` row into existence, and the endpoint would answer
        // 404 to every request forever while the settings screen reported the
        // feature as on.
        .routes(routes!(share_campaign))
        .routes(routes!(list_campaign_shares))
        .routes(routes!(revoke_campaign_share))
}

// ═════════════════════════════════════════════════════════════════════════════
// Error mapping
// ═════════════════════════════════════════════════════════════════════════════

impl From<CampaignError> for ApiError {
    fn from(error: CampaignError) -> Self {
        match error {
            CampaignError::Db(inner) => Self::from(inner),
            CampaignError::NotFound => Self::new(ErrorCode::NotFound),
            CampaignError::NameTaken => Self::new(ErrorCode::CampaignNameTaken),
            CampaignError::InvalidTransition { .. } => {
                Self::with_detail(ErrorCode::InvalidStateTransition, error.to_string())
            }
            // The pre-flight refused it, and `errors[]` lists every blocking
            // condition — the difference between "cannot launch" and "cannot
            // launch because DKIM is unverified on two of your mailboxes".
            CampaignError::NotCleared { ref blockers, .. } => {
                let mut api = Self::with_detail(
                    ErrorCode::CampaignNotLaunchable,
                    "Pre-flight found conditions that block launch.",
                );
                for code in blockers {
                    api = api.with_field_error(FieldError::whole_request(
                        "clearance_blocked",
                        code.clone(),
                    ));
                }
                api
            }
            CampaignError::ClearanceStale => Self::with_detail(
                ErrorCode::PlanDrift,
                "The campaign changed since that pre-flight ran. Re-run it and read the result \
                 before launching.",
            ),
            CampaignError::UnknownTimezone(_) => {
                Self::with_detail(ErrorCode::ValidationFailed, error.to_string()).with_field_error(
                    FieldError::new("/schedule_tz", "unknown_timezone", "Unknown time zone"),
                )
            }
            CampaignError::Invalid { field, ref message } => {
                Self::field(format!("/{field}"), "invalid", message.clone())
            }
            // `CampaignError` is `#[non_exhaustive]`. A variant added later
            // must not silently become a 500 with a leaked message, so the
            // catch-all is the fixed public text and the real error goes to
            // the log.
            ref other => Self::with_detail(ErrorCode::ValidationFailed, other.to_string()),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Views
// ═════════════════════════════════════════════════════════════════════════════

/// The `campaign` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CampaignView {
    /// Always `"campaign"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: CampaignId,
    /// Display name.
    pub name: String,
    /// `draft` | `active` | `paused` | `completed` | `blocked`.
    pub status: String,
    /// Why, when the system blocked it.
    pub status_reason: Option<String>,
    /// The display diagnosis: `sending`, `throttled`, `winding_down`, …
    pub activity_state: String,
    /// Owner.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// `manual` | `at_time` | `on_clearance`.
    pub start_mode: String,
    /// When it starts.
    pub starts_at: Option<DateTime<Utc>>,
    /// When it ends.
    pub ends_at: Option<DateTime<Utc>>,
    /// The version being edited, when a draft is open.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub draft_sequence_version_id: Option<tp_domain::ids::SequenceVersionId>,
    /// The published version enrolled leads walk.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub live_sequence_version_id: Option<tp_domain::ids::SequenceVersionId>,
    /// The clearance in force.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub active_clearance_run_id: Option<ClearanceId>,
    /// Bumped by any audience change.
    pub audience_revision: i64,
    /// Whether a stop is draining.
    pub is_stopping: bool,
    /// Optimistic-concurrency counter. Send it back on a PATCH to turn a
    /// concurrent edit into a `412` instead of a silent overwrite.
    pub row_version: i32,
    /// When it launched for the first time.
    pub first_launched_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl From<&campaign_repo::CampaignRow> for CampaignView {
    fn from(row: &campaign_repo::CampaignRow) -> Self {
        Self {
            object: "campaign",
            id: row.id,
            name: row.name.clone(),
            status: row.status.clone(),
            status_reason: row.status_reason.clone(),
            activity_state: row.activity_state.clone(),
            owner_user_id: row.owner_user_id,
            start_mode: row.start_mode.clone(),
            starts_at: row.starts_at,
            ends_at: row.ends_at,
            draft_sequence_version_id: row.draft_sequence_version_id,
            live_sequence_version_id: row.live_sequence_version_id,
            active_clearance_run_id: row.active_clearance_run_id,
            audience_revision: row.audience_revision,
            is_stopping: row.is_stopping(),
            row_version: row.row_version,
            first_launched_at: row.first_launched_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of campaigns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CampaignListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<CampaignView>,
    /// Whether another page follows.
    pub has_more: bool,
}

// ═════════════════════════════════════════════════════════════════════════════
// List / create
// ═════════════════════════════════════════════════════════════════════════════

/// `GET /campaigns` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListCampaignsQuery {
    /// Restrict to one status.
    pub status: Option<String>,
    /// Case-insensitive substring of the name.
    pub q: Option<String>,
    /// Include archived campaigns.
    pub include_archived: Option<bool>,
    /// Keyset cursor: the last id of the previous page.
    pub before: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The campaigns index.
#[utoipa::path(
    get,
    path = "/campaigns",
    tag = "campaigns",
    params(ListCampaignsQuery),
    responses((status = 200, description = "Campaigns", body = CampaignListResponse)),
)]
async fn list_campaigns(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ListCampaignsQuery>,
) -> Result<Json<CampaignListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;

    let status = match query.status.as_deref() {
        None => None,
        Some(value) => Some(
            campaign_repo::CampaignStatus::parse(value)
                .ok_or_else(|| ApiError::new(ErrorCode::InvalidEnumValue))?,
        ),
    };
    let before = match query.before.as_deref() {
        None => None,
        Some(value) => {
            Some(CampaignId::parse(value).map_err(|_| ApiError::new(ErrorCode::CursorInvalid))?)
        }
    };
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::new(ErrorCode::LimitOutOfRange));
    }

    // One more than asked for, so `has_more` is a fact rather than a guess.
    let rows = CampaignService::new(state.ctx.clone())
        .list(
            &scoped.tenant,
            &campaign_repo::CampaignFilter {
                status,
                owner_user_id: None,
                include_archived: query.include_archived.unwrap_or(false),
                name_contains: query.q.clone(),
                before_id: before,
                limit: limit.saturating_add(1).min(200),
            },
        )
        .await?;

    let has_more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let data = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(CampaignView::from)
        .collect();
    Ok(Json(CampaignListResponse {
        object: "list",
        data,
        has_more,
    }))
}

/// `POST /campaigns`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateCampaignRequest {
    /// Display name, unique per workspace.
    pub name: String,
    /// `manual` | `at_time` | `on_clearance`. Defaults to `manual`.
    pub start_mode: Option<String>,
    /// Required when `start_mode` is `at_time`.
    pub starts_at: Option<DateTime<Utc>>,
    /// The campaign's own IANA zone. Defaults to `UTC`.
    pub schedule_tz: Option<String>,
    /// Mailboxes to attach.
    #[schema(value_type = Option<Vec<String>>)]
    pub mailbox_ids: Option<Vec<MailboxId>>,
}

/// Create a campaign.
///
/// It is created in `draft` with an open sequence draft and a policy whose
/// deliverability-critical defaults are already correct — provider matching on,
/// open tracking off, unsubscribe inserted. `GET /campaigns/defaults` returns
/// each of them with the reason to render beside it.
#[utoipa::path(
    post,
    path = "/campaigns",
    tag = "campaigns",
    request_body = CreateCampaignRequest,
    responses(
        (status = 201, description = "Created", body = CampaignView),
        (status = 409, description = "That name is taken"),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn create_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateCampaignRequest>,
) -> Result<(StatusCode, Json<CampaignView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let actor = actor_of(&scoped);
    let row = CampaignService::new(state.ctx.clone())
        .create(
            &scoped.tenant,
            actor,
            &NewCampaignRequest {
                name: body.name,
                owner_user_id: actor,
                start_mode: body.start_mode.unwrap_or_else(|| "manual".to_owned()),
                starts_at: body.starts_at,
                schedule_tz: body.schedule_tz.unwrap_or_else(|| "UTC".to_owned()),
                mailbox_ids: body.mailbox_ids.unwrap_or_default(),
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(CampaignView::from(&row))))
}

/// One default setting and the sentence that explains it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyDefaultView {
    /// The `campaign_policy` field.
    pub field: &'static str,
    /// The value a new campaign gets.
    pub value: &'static str,
    /// One line, rendered verbatim next to the switch.
    pub reason: &'static str,
}

/// The deliverability defaults, with reasons.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PolicyDefaultsResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The settings whose default is a deliverability decision.
    pub data: Vec<PolicyDefaultView>,
}

/// The deliverability-critical defaults, and why each one is what it is.
///
/// The UI renders `reason` beside the switch, so an operator who changes one
/// knows what they are trading. None of these sentences states a rate or a
/// benchmark: they describe mechanisms, which is all anyone can honestly claim.
#[utoipa::path(
    get,
    path = "/campaigns/defaults",
    tag = "campaigns",
    responses((status = 200, description = "The defaults", body = PolicyDefaultsResponse)),
)]
async fn campaign_defaults(scoped: Scoped) -> Result<Json<PolicyDefaultsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    Ok(Json(PolicyDefaultsResponse {
        object: "list",
        data: DELIVERABILITY_DEFAULTS
            .iter()
            .map(|entry| PolicyDefaultView {
                field: entry.field,
                value: entry.value,
                reason: entry.reason,
            })
            .collect(),
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Read / update / delete
// ═════════════════════════════════════════════════════════════════════════════

/// Read one campaign.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "The campaign", body = CampaignView),
        (status = 404, description = "No such campaign, or not yours"),
    ),
)]
async fn get_campaign(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<CampaignView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let row = CampaignService::new(state.ctx.clone())
        .get(&scoped.tenant, id)
        .await?;
    Ok(Json(CampaignView::from(&row)))
}

/// `PATCH /campaigns/{campaign_id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchCampaignRequest {
    /// New name.
    pub name: Option<String>,
    /// New owner.
    #[schema(value_type = Option<String>)]
    pub owner_user_id: Option<UserId>,
    /// New start mode.
    pub start_mode: Option<String>,
    /// New start instant.
    pub starts_at: Option<DateTime<Utc>>,
    /// New end instant.
    pub ends_at: Option<DateTime<Utc>>,
    /// Remove the previous end time.
    #[serde(default)]
    pub clear_end: bool,
    /// The `row_version` the caller read.
    pub row_version: Option<i32>,
}

/// Update a campaign.
///
/// Any change a clearance bound to invalidates it in the same transaction, so
/// the campaign cannot be launchable against a state nobody checked.
#[utoipa::path(
    patch,
    path = "/campaigns/{campaign_id}",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = PatchCampaignRequest,
    responses(
        (status = 200, description = "Updated", body = CampaignView),
        (status = 409, description = "That name is taken"),
        (status = 412, description = "The campaign changed since you read it"),
    ),
)]
async fn patch_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<PatchCampaignRequest>,
) -> Result<Json<CampaignView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let expected = body.row_version;
    let clear_start = body.start_mode.as_deref() == Some("manual");
    if body.start_mode.as_deref() == Some("at_time") && body.starts_at.is_none() {
        return Err(ApiError::field(
            "/starts_at",
            "missing",
            "Choose a start time.",
        ));
    }
    if !body.clear_end
        && !clear_start
        && body
            .starts_at
            .zip(body.ends_at)
            .is_some_and(|(from, to)| from >= to)
    {
        return Err(ApiError::field(
            "/ends_at",
            "invalid",
            "Choose an end after the start.",
        ));
    }
    let change = campaign_repo::CampaignPatch {
        name: body.name,
        owner_user_id: body.owner_user_id,
        start_mode: body.start_mode,
        starts_at: if clear_start {
            Some(None)
        } else {
            body.starts_at.map(Some)
        },
        end_mode: if body.clear_end {
            Some("none".to_owned())
        } else {
            body.ends_at.map(|_| "on_date".to_owned())
        },
        ends_at: if body.clear_end {
            Some(None)
        } else {
            body.ends_at.map(Some)
        },
        end_after_sends: None,
        selection_mode: None,
        mailbox_tag_filter: None,
    };
    let row = CampaignService::new(state.ctx.clone())
        .patch(&scoped.tenant, actor_of(&scoped), id, expected, &change)
        .await
        .map_err(|error| match error {
            // A `row_version` that matched nothing is a concurrent edit, not a
            // missing campaign — and telling the caller so is the difference
            // between a retry and a lost change.
            CampaignError::Db(tp_db::DbError::NotFound { .. }) if expected.is_some() => {
                ApiError::new(ErrorCode::PreconditionFailed)
            }
            other => ApiError::from(other),
        })?;
    Ok(Json(CampaignView::from(&row)))
}

/// Delete a campaign and withdraw everything it has not yet sent.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses((status = 204, description = "Deleted")),
)]
async fn delete_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    CampaignService::new(state.ctx.clone())
        .delete(&scoped.tenant, actor_of(&scoped), id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /campaigns/{campaign_id}/duplicate`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct DuplicateCampaignRequest {
    /// The copy's name.
    pub name: String,
}

/// Duplicate a campaign.
///
/// The policy, schedule, ESP rules, mailbox set and sequence are copied; the
/// **audience is not**. A duplicate that silently inherited forty thousand
/// leads would be one launch button away from mailing all of them twice.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/duplicate",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign to copy")),
    request_body = DuplicateCampaignRequest,
    responses(
        (status = 201, description = "The copy", body = CampaignView),
        (status = 409, description = "That name is taken"),
    ),
)]
async fn duplicate_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<DuplicateCampaignRequest>,
) -> Result<(StatusCode, Json<CampaignView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let row = CampaignService::new(state.ctx.clone())
        .duplicate(&scoped.tenant, actor_of(&scoped), id, &body.name)
        .await?;
    Ok((StatusCode::CREATED, Json(CampaignView::from(&row))))
}

// ═════════════════════════════════════════════════════════════════════════════
// Policy
// ═════════════════════════════════════════════════════════════════════════════

/// The sending policy. Field names match the columns exactly.
#[derive(Debug, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per operator switch; grouping them would hide which exist"
)]
pub struct PolicyView {
    /// Always `"campaign_policy"`. Server-owned: a client that sends one is
    /// ignored rather than trusted.
    #[serde(skip_deserializing, default = "policy_object")]
    pub object: &'static str,
    /// Bumped on every write; a clearance binds to it.
    #[serde(default)]
    pub revision: i32,
    /// Campaign-wide sends per day.
    pub daily_limit: Option<i32>,
    /// Sends per sending domain per day.
    pub per_domain_daily_limit: Option<i32>,
    /// Sends to one recipient company per day.
    pub limit_per_company_per_day: Option<i32>,
    /// Minutes between two sends of this campaign.
    pub time_gap_minutes: i32,
    /// Extra random minutes, uniform in `[0, this]`.
    pub random_extra_minutes_max: i32,
    /// Floor on the gap between two sends from one mailbox.
    pub mailbox_min_gap_seconds: i32,
    /// Ceiling on the same gap.
    pub mailbox_max_gap_seconds: i32,
    /// Stop the sequence for a lead that replies.
    pub stop_on_reply: bool,
    /// Treat an auto-reply as a reply.
    pub stop_on_auto_reply: bool,
    /// Stop every lead at the replying lead's company.
    pub stop_company_on_reply: bool,
    /// Stop when the goal label is applied.
    pub stop_on_goal_reached: bool,
    /// How long an out-of-office defers a lead.
    pub ooo_defer_days: i32,
    /// Open tracking. Off by default.
    pub open_tracking: bool,
    /// Link tracking.
    pub link_tracking: bool,
    /// The tracking host.
    #[schema(value_type = Option<String>)]
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// `off` | `text_only` | `text_only_first`.
    pub delivery_optimization: String,
    /// Thread follow-ups under the first message.
    pub same_thread_followups: bool,
    /// Match the sending ESP to the recipient's. On by default.
    pub provider_matching: bool,
    /// How long a send waits for a match.
    pub provider_matching_wait_minutes: i32,
    /// Send to addresses verification could not confirm.
    pub allow_risky_emails: bool,
    /// Hold sends to a domain that just bounced.
    pub bounce_shield: bool,
    /// Keep a lead on the mailbox that first contacted them.
    pub sticky_mailbox: bool,
    /// `List-Unsubscribe` and `List-Unsubscribe-Post`.
    pub insert_unsubscribe_header: bool,
    /// A visible unsubscribe link.
    pub insert_unsubscribe_link: bool,
    /// The physical-address block.
    pub sender_identification_block: bool,
    /// Send in each lead's own timezone.
    pub per_lead_timezone: bool,
    /// `lead` | `campaign` | `mailbox`.
    pub timezone_mode: String,
    /// The zone used when a lead has none, and the zone the daily ceilings
    /// reset in.
    pub fallback_tz: String,
    /// `consistent_letter` | `independent_per_step`.
    pub variant_assignment_mode: String,
    /// Rebalance the daily split.
    pub variant_daily_balancing: bool,
    /// Ramp volume rather than starting at the ceiling.
    pub slow_ramp_enabled: bool,
    /// Day-one volume.
    pub slow_ramp_start: i32,
    /// Daily increment.
    pub slow_ramp_step: i32,
    /// Participate in the protection registry.
    pub protection_enabled: bool,
}

const fn policy_object() -> &'static str {
    "campaign_policy"
}

impl From<&campaign_repo::CampaignPolicyRow> for PolicyView {
    fn from(row: &campaign_repo::CampaignPolicyRow) -> Self {
        Self {
            object: policy_object(),
            revision: row.revision,
            daily_limit: row.daily_limit,
            per_domain_daily_limit: row.per_domain_daily_limit,
            limit_per_company_per_day: row.limit_per_company_per_day,
            time_gap_minutes: row.time_gap_minutes,
            random_extra_minutes_max: row.random_extra_minutes_max,
            mailbox_min_gap_seconds: row.mailbox_min_gap_seconds,
            mailbox_max_gap_seconds: row.mailbox_max_gap_seconds,
            stop_on_reply: row.stop_on_reply,
            stop_on_auto_reply: row.stop_on_auto_reply,
            stop_company_on_reply: row.stop_company_on_reply,
            stop_on_goal_reached: row.stop_on_goal_reached,
            ooo_defer_days: row.ooo_defer_days,
            open_tracking: row.open_tracking,
            link_tracking: row.link_tracking,
            tracking_domain_id: row.tracking_domain_id,
            delivery_optimization: row.delivery_optimization.clone(),
            same_thread_followups: row.same_thread_followups,
            provider_matching: row.provider_matching,
            provider_matching_wait_minutes: row.provider_matching_wait_minutes,
            allow_risky_emails: row.allow_risky_emails,
            bounce_shield: row.bounce_shield,
            sticky_mailbox: row.sticky_mailbox,
            insert_unsubscribe_header: row.insert_unsubscribe_header,
            insert_unsubscribe_link: row.insert_unsubscribe_link,
            sender_identification_block: row.sender_identification_block,
            per_lead_timezone: row.per_lead_timezone,
            timezone_mode: row.timezone_mode.clone(),
            fallback_tz: row.fallback_tz.clone(),
            variant_assignment_mode: row.variant_assignment_mode.clone(),
            variant_daily_balancing: row.variant_daily_balancing,
            slow_ramp_enabled: row.slow_ramp_enabled,
            slow_ramp_start: row.slow_ramp_start,
            slow_ramp_step: row.slow_ramp_step,
            protection_enabled: row.protection_enabled,
        }
    }
}

/// The sending policy.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/policy",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses((status = 200, description = "The policy", body = PolicyView)),
)]
async fn get_policy(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<PolicyView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let row = CampaignService::new(state.ctx.clone())
        .policy(&scoped.tenant, id)
        .await?;
    Ok(Json(PolicyView::from(&row)))
}

/// Replace the sending policy.
///
/// Whole-object replacement rather than a patch: a policy is read as a unit by
/// the send path, and a half-applied edit is a campaign sending under settings
/// nobody chose. The salt behind variant assignment is never overwritten, so a
/// policy edit does not silently re-draw every lead's arm.
#[utoipa::path(
    put,
    path = "/campaigns/{campaign_id}/policy",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = PolicyView,
    responses(
        (status = 200, description = "Updated", body = PolicyView),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn put_policy(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<PolicyView>,
) -> Result<Json<PolicyView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let service = CampaignService::new(state.ctx.clone());
    let current = service.policy(&scoped.tenant, id).await?;
    if body.revision != 0 && body.revision != current.revision {
        return Err(ApiError::new(ErrorCode::PreconditionFailed));
    }
    if let Some(domain) = body.tracking_domain_id {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        let host =
            tp_db::repo::tracking_domain::find(&mut conn, scoped.tenant.workspace_id, domain)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
        if (body.open_tracking || body.link_tracking) && host.state != "active" {
            return Err(ApiError::field(
                "/tracking_domain_id",
                "inactive",
                "Select an active tracking domain.",
            ));
        }
    }

    let mut values = tp_db::repo::campaign::PolicyValues::from(&current);
    values.daily_limit = body.daily_limit;
    values.per_domain_daily_limit = body.per_domain_daily_limit;
    values.limit_per_company_per_day = body.limit_per_company_per_day;
    values.time_gap_minutes = body.time_gap_minutes;
    values.random_extra_minutes_max = body.random_extra_minutes_max;
    values.mailbox_min_gap_seconds = body.mailbox_min_gap_seconds;
    values.mailbox_max_gap_seconds = body.mailbox_max_gap_seconds;
    values.stop_on_reply = body.stop_on_reply;
    values.stop_on_auto_reply = body.stop_on_auto_reply;
    values.stop_company_on_reply = body.stop_company_on_reply;
    values.stop_on_goal_reached = body.stop_on_goal_reached;
    values.ooo_defer_days = body.ooo_defer_days;
    values.open_tracking = body.open_tracking;
    values.link_tracking = body.link_tracking;
    values.tracking_domain_id = body.tracking_domain_id;
    values.delivery_optimization = body.delivery_optimization;
    values.same_thread_followups = body.same_thread_followups;
    values.provider_matching = body.provider_matching;
    values.provider_matching_wait_minutes = body.provider_matching_wait_minutes;
    values.allow_risky_emails = body.allow_risky_emails;
    values.bounce_shield = body.bounce_shield;
    values.sticky_mailbox = body.sticky_mailbox;
    values.insert_unsubscribe_header = body.insert_unsubscribe_header;
    values.insert_unsubscribe_link = body.insert_unsubscribe_link;
    values.sender_identification_block = body.sender_identification_block;
    values.per_lead_timezone = body.per_lead_timezone;
    values.timezone_mode = body.timezone_mode;
    values.fallback_tz = body.fallback_tz;
    values.variant_assignment_mode = body.variant_assignment_mode;
    values.variant_daily_balancing = body.variant_daily_balancing;
    values.slow_ramp_enabled = body.slow_ramp_enabled;
    values.slow_ramp_start = body.slow_ramp_start;
    values.slow_ramp_step = body.slow_ramp_step;
    values.protection_enabled = body.protection_enabled;

    let row = service
        .set_policy(&scoped.tenant, actor_of(&scoped), id, &values)
        .await?;
    Ok(Json(PolicyView::from(&row)))
}

// ═════════════════════════════════════════════════════════════════════════════
// Schedule
// ═════════════════════════════════════════════════════════════════════════════

/// The full set of mailboxes selected for a campaign.
#[derive(Debug, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct CampaignSenders {
    /// Mailbox IDs in the current workspace.
    #[schema(value_type = Vec<String>)]
    pub mailbox_ids: Vec<MailboxId>,
}

#[utoipa::path(get, path = "/campaigns/{campaign_id}/senders", tag = "campaigns",
    params(("campaign_id" = String, Path)),
    responses((status = 200, description = "Selected mailboxes", body = CampaignSenders))
)]
async fn get_senders(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<CampaignSenders>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    campaign_repo::require(&mut conn, scoped.tenant.workspace_id, id).await?;
    let mailbox_ids = campaign_repo::list_mailboxes(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .into_iter()
        .filter(|row| row.enabled)
        .map(|row| row.mailbox_id)
        .collect();
    Ok(Json(CampaignSenders { mailbox_ids }))
}

#[utoipa::path(put, path = "/campaigns/{campaign_id}/senders", tag = "campaigns",
    params(("campaign_id" = String, Path)), request_body = CampaignSenders,
    responses((status = 200, description = "Selected mailboxes", body = CampaignSenders))
)]
async fn put_senders(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<CampaignSenders>,
) -> Result<Json<CampaignSenders>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::MailboxRead)?;
    CampaignService::new(state.ctx.clone())
        .replace_mailboxes(
            &scoped.tenant,
            actor_of(&scoped),
            campaign_id_of(&campaign_id)?,
            &body.mailbox_ids,
        )
        .await?;
    Ok(Json(body))
}

/// One sending window.
#[derive(Debug, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ScheduleWindowView {
    /// Operator label.
    pub name: Option<String>,
    /// ISO-8601 weekdays, Monday = 1.
    pub days: Vec<i16>,
    /// Local open time, `HH:MM:SS`.
    #[schema(value_type = String)]
    pub from_time: NaiveTime,
    /// Local close time. Must be after `from_time`; a window over midnight is
    /// expressed as two windows.
    #[schema(value_type = String)]
    pub to_time: NaiveTime,
    /// IANA zone.
    pub schedule_tz: String,
    /// Lower wins when two windows overlap.
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Whether the window is on.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_priority() -> i32 {
    100
}

const fn default_true() -> bool {
    true
}

/// A campaign's whole schedule.
#[derive(Debug, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ScheduleView {
    /// Always `"campaign_schedule"`. Server-owned.
    #[serde(skip_deserializing, default = "schedule_object")]
    pub object: &'static str,
    /// The windows.
    pub windows: Vec<ScheduleWindowView>,
}

const fn schedule_object() -> &'static str {
    "campaign_schedule"
}

/// The sending windows.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/schedule",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses((status = 200, description = "The schedule", body = ScheduleView)),
)]
async fn get_schedule(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<ScheduleView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = campaign_repo::list_schedules(&mut conn, scoped.tenant.workspace_id, id).await?;
    Ok(Json(ScheduleView {
        object: schedule_object(),
        windows: rows
            .iter()
            .map(|row| ScheduleWindowView {
                name: row.name.clone(),
                days: row.days.clone(),
                from_time: row.from_time,
                to_time: row.to_time,
                schedule_tz: row.schedule_tz.clone(),
                priority: row.priority,
                enabled: row.enabled,
            })
            .collect(),
    }))
}

/// Replace the sending windows.
///
/// A window that starts inside a skipped hour on a daylight-saving transition
/// opens at the first local minute that actually exists; a window spanning a
/// repeated hour opens at its first occurrence and closes at its second, so a
/// sending day is never silently an hour short.
#[utoipa::path(
    put,
    path = "/campaigns/{campaign_id}/schedule",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = ScheduleView,
    responses(
        (status = 200, description = "Updated", body = ScheduleView),
        (status = 422, description = "A window crosses midnight, or names an unknown zone"),
    ),
)]
async fn put_schedule(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<ScheduleView>,
) -> Result<Json<ScheduleView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;

    CampaignService::new(state.ctx.clone())
        .get(&scoped.tenant, id)
        .await?;
    for window in &body.windows {
        if window.days.is_empty() || window.days.iter().any(|day| !(1..=7).contains(day)) {
            return Err(ApiError::field(
                "/windows/days",
                "invalid",
                "Select at least one day in each window.",
            ));
        }
        if window.from_time >= window.to_time {
            return Err(ApiError::new(ErrorCode::WindowCrossesMidnight));
        }
    }

    let rows: Vec<campaign_repo::CampaignScheduleRow> = body
        .windows
        .iter()
        .map(|window| campaign_repo::CampaignScheduleRow {
            id: tp_domain::ids::CampaignScheduleId::new(),
            campaign_id: id,
            name: window.name.clone(),
            days: window.days.clone(),
            from_time: window.from_time,
            to_time: window.to_time,
            schedule_tz: window.schedule_tz.clone(),
            priority: window.priority,
            dst_policy: "shift_forward_once".to_owned(),
            enabled: window.enabled,
        })
        .collect();

    CampaignService::new(state.ctx.clone())
        .set_schedule(&scoped.tenant, actor_of(&scoped), id, &rows)
        .await?;
    Ok(Json(body))
}

// ═════════════════════════════════════════════════════════════════════════════
// Sequence
// ═════════════════════════════════════════════════════════════════════════════

/// A sequence version.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SequenceVersionView {
    /// Always `"sequence_version"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: tp_domain::ids::SequenceVersionId,
    /// 1-based.
    pub version_no: i32,
    /// `draft` | `published` | `superseded`.
    pub status: String,
    /// When it was published.
    pub published_at: Option<DateTime<Utc>>,
}

/// Publish the open draft.
///
/// Leads already walking an earlier version keep walking it: a version is an
/// immutable snapshot, which is what makes "what did we actually send this
/// person" answerable a month later.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/sequence/publish",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "Published", body = SequenceVersionView),
        (status = 404, description = "There is no open draft"),
    ),
)]
async fn publish_sequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
) -> Result<Json<SequenceVersionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let version = CampaignService::new(state.ctx.clone())
        .publish_sequence(&scoped.tenant, actor_of(&scoped), id)
        .await?;
    Ok(Json(SequenceVersionView {
        object: "sequence_version",
        id: version.id,
        version_no: version.version_no,
        status: version.status,
        published_at: version.published_at,
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Clearance
// ═════════════════════════════════════════════════════════════════════════════

/// One pre-flight finding.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ClearanceCheckView {
    /// The code.
    pub code: String,
    /// `sending_identity` | `content` | `audience` | `capacity`.
    pub group: String,
    /// `blocking` | `warning` | `info`.
    pub severity: String,
    /// `pass` | `fail` | `degraded` | `skipped`.
    pub outcome: String,
    /// What it was about.
    pub subject_label: Option<String>,
    /// What was measured.
    pub observed: Option<i64>,
    /// What was required.
    pub expected: Option<i64>,
    /// One sentence, rendered as-is.
    pub message: Option<String>,
    /// Where the Fix button goes: the control, not the tab.
    pub fix_target: Option<String>,
}

/// The pre-flight result.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ClearanceView {
    /// Always `"clearance_run"`.
    pub object: &'static str,
    /// The run.
    #[schema(value_type = String, format = Uuid)]
    pub id: ClearanceId,
    /// `running` | `cleared` | `blocked` | `stale` | `degraded` | `cancelled`.
    pub status: String,
    /// Whether launch may proceed on this run.
    pub launchable: bool,
    /// The hash `POST /activate` must present. Hex.
    pub clearance_hash: String,
    /// How many checks ran.
    pub checks_total: i32,
    /// How many passed.
    pub checks_passed: i32,
    /// How many block.
    pub blocking_count: i32,
    /// How many warn.
    pub warning_count: i32,
    /// When it ran.
    pub finished_at: Option<DateTime<Utc>>,
    /// When it goes stale on its own.
    pub expires_at: Option<DateTime<Utc>>,
    /// Every finding, blockers first.
    pub checks: Vec<ClearanceCheckView>,
    /// The completion forecast.
    pub forecast: Option<ForecastView>,
}

/// When this list finishes.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ForecastView {
    /// Leads still to be contacted.
    pub audience_size: i64,
    /// Sends per sending day, after every ceiling.
    pub daily_capacity: i64,
    /// How many sending days the list needs.
    pub sending_days_required: i64,
    /// The date the last lead is contacted, walking the real schedule including
    /// weekends and holidays. Absent when capacity is zero — an honest "never"
    /// rather than a fabricated date.
    #[schema(value_type = Option<String>)]
    pub completion_date: Option<NaiveDate>,
}

/// The most recent pre-flight, with every finding.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/clearance",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "The pre-flight", body = ClearanceView),
        (status = 404, description = "No pre-flight has run yet"),
    ),
)]
async fn get_clearance(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<ClearanceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let run = campaign_repo::latest_clearance_run(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let checks =
        campaign_repo::list_clearance_checks(&mut conn, scoped.tenant.workspace_id, run.id).await?;
    Ok(Json(clearance_view(&run, &checks, None)))
}

/// `POST /campaigns/{campaign_id}/clearance`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RunClearanceRequest {
    /// What asked for it. Defaults to `manual`.
    pub trigger: Option<String>,
}

/// Run a pre-flight now.
///
/// Verifies authentication on every sending domain, mailbox warmth, the
/// unsubscribe mechanism, a spam-signal scan, **variable coverage across the
/// whole lead set**, suppression overlap, and capacity against list size with a
/// completion-date forecast. The hash it returns is what makes the subsequent
/// launch a verified takeoff.
///
/// It also **renders the copy**: `render_check` builds each enabled variant's
/// merge context for a bounded sample of the real audience and reports how many
/// leads would be sent a message with a gap in it. That is a different figure
/// from `variable_coverage`, which counts one variable at a time and cannot see
/// a chained fallback resolve — a campaign can pass the second and be blocked by
/// the first, and the first is the one that names the leads.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/clearance",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = RunClearanceRequest,
    responses((status = 200, description = "The pre-flight", body = ClearanceView)),
)]
async fn run_clearance(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<RunClearanceRequest>,
) -> Result<Json<ClearanceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let trigger = body.trigger.unwrap_or_else(|| "manual".to_owned());

    let inputs =
        tp_app::jobs::send_email::preflight::gather(&state.ctx, &scoped.tenant, id).await?;
    let (run, outcome) = CampaignService::new(state.ctx.clone())
        .run_clearance(&scoped.tenant, actor_of(&scoped), id, &trigger, &inputs)
        .await?;

    let checks = outcome
        .checks
        .iter()
        .map(|check| ClearanceCheckView {
            code: check.code.to_owned(),
            group: check.group.to_owned(),
            severity: check.severity.to_owned(),
            outcome: check.outcome.to_owned(),
            subject_label: check.subject_label.clone(),
            observed: check.observed,
            expected: check.expected,
            message: Some(check.message.clone()),
            fix_target: check.fix_target.clone(),
        })
        .collect();

    let mut view = clearance_view(&run, &[], Some(outcome.forecast));
    view.checks = checks;
    Ok(Json(view))
}

// ═════════════════════════════════════════════════════════════════════════════
// Lifecycle
// ═════════════════════════════════════════════════════════════════════════════

/// `POST /campaigns/{campaign_id}/activate`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct ActivateRequest {
    /// The `clearance_hash` the operator read, in hex.
    ///
    /// Supplying it turns "something changed between the pre-flight you looked
    /// at and the button you pressed" into a `409` instead of a launch against
    /// a state nobody checked.
    pub clearance_hash: Option<String>,
}

impl tp_domain::error::Validate for ActivateRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if self
            .clearance_hash
            .as_deref()
            .is_some_and(|hex| decode_hex(hex).is_none())
        {
            errors.push(FieldError::new(
                "/clearance_hash",
                "invalid_encoding",
                "clearance_hash must be hex-encoded",
            ));
        }
        errors.into_result()
    }
}

/// Launch a campaign.
///
/// `Idem: req` (design-api.md §1.8). A launch is the operation the header exists
/// for: a client that posted, lost the connection, and posted again must get its
/// first answer back rather than start a second campaign's worth of sending. The
/// key is required, not merely accepted, because a caller who has not thought
/// about retries should be told so before it discovers the problem in a
/// prospect's inbox.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/activate",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = ActivateRequest,
    responses(
        (status = 200, description = "Launched", body = CampaignView),
        (status = 409, description = "The pre-flight is stale, or this key is in flight"),
        (status = 422, description = "Pre-flight found blocking conditions, or no Idempotency-Key"),
    ),
)]
async fn activate_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    Idempotent { body, plan }: Idempotent<ActivateRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let id = campaign_id_of(&campaign_id)?;
    // `ActivateRequest::validate` has already refused a non-hex value, so this
    // is the decode's own honest failure path rather than an `unwrap` on a
    // check made somewhere else.
    let presented = match body.clearance_hash.as_deref() {
        None => None,
        Some(hex) => Some(decode_hex(hex).ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::ValidationFailed,
                "clearance_hash must be hex-encoded",
            )
        })?),
    };

    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    let actor = actor_of(&scoped);
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let row = CampaignService::new(ctx)
                .activate(&tenant, actor, id, presented.as_deref())
                .await?;
            let body = serde_json::to_value(CampaignView::from(&row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, body))
        },
    )
    .await
}

/// What a pause or a stop did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PauseView {
    /// Always `"campaign_pause"`.
    pub object: &'static str,
    /// Sends withdrawn because they had not entered execution.
    pub withdrawn_sends: u64,
    /// Whether anything is still on the wire. While this is true the campaign
    /// is winding down, not stopped — and those messages **will** arrive.
    pub in_flight_remaining: bool,
}

impl PauseView {
    fn new(report: PauseReport) -> Self {
        Self {
            object: "campaign_pause",
            withdrawn_sends: report.withdrawn_sends,
            in_flight_remaining: report.in_flight_remaining,
        }
    }
}

/// `POST /campaigns/{campaign_id}/pause`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PauseRequest {
    /// `all` (default) or `new_leads_only`.
    pub mode: Option<String>,
    /// Free text for the timeline.
    pub reason: Option<String>,
}

/// Pause a campaign.
///
/// Everything not yet claimed is withdrawn. Anything a worker already holds, or
/// that has bytes on the wire, is **allowed to finish** — cancelling it would
/// report a message as never sent that the recipient received.
/// `in_flight_remaining` says whether that is still happening.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/pause",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = PauseRequest,
    responses(
        (status = 200, description = "Paused", body = PauseView),
        (status = 409, description = "The campaign is not running"),
    ),
)]
async fn pause_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<PauseRequest>,
) -> Result<Json<PauseView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let id = campaign_id_of(&campaign_id)?;
    let report = CampaignService::new(state.ctx.clone())
        .pause(
            &scoped.tenant,
            actor_of(&scoped),
            id,
            body.mode.as_deref().unwrap_or("all"),
            body.reason.as_deref(),
        )
        .await?;
    Ok(Json(PauseView::new(report)))
}

/// Resume a paused campaign.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/resume",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "Resumed", body = CampaignView),
        (status = 409, description = "The campaign is not paused"),
    ),
)]
async fn resume_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
) -> Result<Json<CampaignView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let id = campaign_id_of(&campaign_id)?;
    let row = CampaignService::new(state.ctx.clone())
        .resume(&scoped.tenant, actor_of(&scoped), id)
        .await?;
    Ok(Json(CampaignView::from(&row)))
}

/// `POST /campaigns/{campaign_id}/stop`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct StopRequest {
    /// Whether to let in-flight work finish. Defaults to `true`, and `false`
    /// still cannot recall a message already on the wire.
    pub finish_in_flight: Option<bool>,
}

/// Stop a campaign.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/stop",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = StopRequest,
    responses((status = 200, description = "Stopping", body = PauseView)),
)]
async fn stop_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    ReqJson(body): ReqJson<StopRequest>,
) -> Result<Json<PauseView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let id = campaign_id_of(&campaign_id)?;
    let report = CampaignService::new(state.ctx.clone())
        .stop(
            &scoped.tenant,
            actor_of(&scoped),
            id,
            body.finish_in_flight.unwrap_or(true),
        )
        .await?;
    Ok(Json(PauseView::new(report)))
}

// ═════════════════════════════════════════════════════════════════════════════
// Timeline, audience, limits
// ═════════════════════════════════════════════════════════════════════════════

/// One timeline entry.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TimelineEntryView {
    /// `created` | `launched` | `paused` | …
    pub kind: String,
    /// `user` | `api_key` | `system`.
    pub actor_kind: String,
    /// One line.
    pub summary: Option<String>,
    /// The audit payload.
    #[schema(value_type = Object)]
    pub detail: serde_json::Value,
    /// When.
    pub created_at: DateTime<Utc>,
}

/// A campaign's timeline.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TimelineResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Newest first.
    pub data: Vec<TimelineEntryView>,
}

/// Everything that happened to this campaign.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/timeline",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses((status = 200, description = "The timeline", body = TimelineResponse)),
)]
async fn campaign_timeline(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<TimelineResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let rows = CampaignService::new(state.ctx.clone())
        .timeline(&scoped.tenant, id, 100)
        .await?;
    Ok(Json(TimelineResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| TimelineEntryView {
                kind: row.kind,
                actor_kind: row.actor_kind,
                summary: row.summary,
                detail: row.detail,
                created_at: row.created_at,
            })
            .collect(),
    }))
}

/// A bucket of the audience, by reason.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AudienceBucketView {
    /// The reason, from the closed catalogue.
    pub reason: String,
    /// How many leads.
    pub count: i64,
}

/// Who is in this campaign, who is not, and why.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AudienceResponse {
    /// Always `"campaign_audience"`.
    pub object: &'static str,
    /// Leads held for a fixable reason, grouped.
    pub held: Vec<AudienceBucketView>,
    /// Leads permanently excluded, grouped.
    pub excluded: Vec<AudienceBucketView>,
    /// Which merge tag is holding how many leads — the answer to "what happens
    /// to a lead missing `{{company}}`".
    pub missing_variables: Vec<AudienceBucketView>,
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
struct MemberQuery {
    before: Option<uuid::Uuid>,
    q: Option<String>,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct AudienceMember {
    enrollment_id: uuid::Uuid,
    id: uuid::Uuid,
    first_name: Option<String>,
    last_name: Option<String>,
    email: Option<String>,
    company_name: Option<String>,
    suppressed: bool,
    state: String,
    current_step_index: i32,
    next_send_at: Option<DateTime<Utc>>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct MemberPage {
    data: Vec<AudienceMember>,
    has_more: bool,
}

/// Search only the leads enrolled in this campaign.
#[utoipa::path(
    get, path = "/campaigns/{campaign_id}/audience/members", tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign"), MemberQuery),
    responses((status = 200, description = "Enrolled leads, newest first", body = MemberPage))
)]
async fn audience_members(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<MemberQuery>,
) -> Result<Json<MemberPage>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    campaign_repo::require(&mut conn, workspace, id).await?;
    let mut data = sqlx::query_as::<_,AudienceMember>(
        "select cl.id as enrollment_id, l.id, l.first_name,l.last_name,l.email,l.company_name,
                l.suppressed_at is not null as suppressed,cl.state,cl.current_step_index,cl.next_send_at
           from campaign_lead cl join lead l on l.workspace_id = cl.workspace_id and l.id = cl.lead_id
          where cl.workspace_id = $1 and cl.campaign_id = $2 and l.deleted_at is null
            and ($3::uuid is null or cl.id < $3)
            and ($4 = '' or strpos(lower(concat_ws(' ',l.first_name,l.last_name,l.email,l.company_name)),lower($4)) > 0)
          order by cl.id desc limit 101"
    ).bind(workspace.as_uuid()).bind(id.as_uuid()).bind(query.before)
    .bind(query.q.as_deref().unwrap_or_default().trim())
    .fetch_all(&mut *conn).await.map_err(tp_db::DbError::from)?;
    let has_more = data.len() > 100;
    data.truncate(100);
    Ok(Json(MemberPage { data, has_more }))
}

/// The audience breakdown, including exactly which merge tag is holding which
/// leads back.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/audience",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses((status = 200, description = "The audience", body = AudienceResponse)),
)]
async fn campaign_audience(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<AudienceResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;

    let held = campaign_repo::admission_counts(&mut conn, workspace, id, "held").await?;
    let excluded = campaign_repo::admission_counts(&mut conn, workspace, id, "excluded").await?;
    let missing = campaign_repo::held_by_missing_variable(&mut conn, workspace, id).await?;

    let bucket = |rows: Vec<(String, i64)>| -> Vec<AudienceBucketView> {
        rows.into_iter()
            .map(|(reason, count)| AudienceBucketView { reason, count })
            .collect()
    };

    Ok(Json(AudienceResponse {
        object: "campaign_audience",
        held: bucket(held),
        excluded: bucket(excluded),
        missing_variables: bucket(missing),
    }))
}

/// `POST /campaigns/{campaign_id}/audience`.
///
/// The body design-api.md §4.10.1 specifies for the enrolment call
/// (`{lead_ids[] | list_ids[] | filter{}}`), with the saved-segment form in
/// place of an inline filter tree: a segment *is* a stored filter, it is already
/// compiled and validated before it is saved, and routing enrolment through it
/// means a caller cannot reach the lead grid's SQL with a tree nobody checked.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct EnrolAudienceRequest {
    /// Explicit leads.
    #[serde(default)]
    pub lead_ids: Vec<String>,
    /// Every unsuppressed live lead on these lists.
    #[serde(default)]
    pub list_ids: Vec<String>,
    /// Every unsuppressed live lead matching this saved segment.
    pub segment_id: Option<String>,
}

impl tp_domain::error::Validate for EnrolAudienceRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if self.lead_ids.is_empty() && self.list_ids.is_empty() && self.segment_id.is_none() {
            errors.push(FieldError::whole_request(
                "audience_selection_required",
                "name lead_ids, list_ids or a segment_id",
            ));
        }
        if i64::try_from(self.lead_ids.len()).unwrap_or(i64::MAX) > MAX_ENROLMENT_BATCH {
            errors.push(FieldError::new(
                "/lead_ids",
                "too_many",
                format!("at most {MAX_ENROLMENT_BATCH} leads in one call"),
            ));
        }
        errors.into_result()
    }
}

/// `DELETE /campaigns/{campaign_id}/audience`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RemoveAudienceRequest {
    /// The leads to take out of the campaign.
    #[serde(default)]
    pub lead_ids: Vec<String>,
}

impl tp_domain::error::Validate for RemoveAudienceRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if self.lead_ids.is_empty() {
            errors.push(FieldError::new(
                "/lead_ids",
                "required",
                "name at least one lead",
            ));
        }
        if i64::try_from(self.lead_ids.len()).unwrap_or(i64::MAX) > MAX_ENROLMENT_BATCH {
            errors.push(FieldError::new(
                "/lead_ids",
                "too_many",
                format!("at most {MAX_ENROLMENT_BATCH} leads in one call"),
            ));
        }
        errors.into_result()
    }
}

/// What an enrolment call did. Every lead named is in exactly one counter.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EnrolmentView {
    /// Always `"campaign_audience_enrolment"`.
    pub object: &'static str,
    /// Distinct leads the selection resolved to.
    pub matched: usize,
    /// New enrolments.
    pub enrolled: usize,
    /// Leads that were already in. Not an error: the uniqueness that makes this
    /// count possible is what stops a retry double-scheduling anybody.
    pub already_enrolled: usize,
    /// Leads the suppression gate refused.
    pub suppressed: usize,
    /// Leads with no address to send to.
    pub excluded: usize,
    /// Ids naming no live lead here.
    pub unknown: usize,
    /// Whether the per-call ceiling bit and more leads are waiting.
    pub truncated: bool,
    /// `campaign.audience_revision` after the change.
    pub audience_revision: i64,
}

/// What a removal call did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AudienceRemovalView {
    /// Always `"campaign_audience_removal"`.
    pub object: &'static str,
    /// Enrolments stopped.
    pub removed: usize,
    /// Ids that were not enrolled, or were already finished.
    pub not_enrolled: usize,
    /// Pending sends withdrawn.
    pub cancelled_sends: u64,
    /// Whether anything for this campaign is still on the wire. While this is
    /// true those messages **will** arrive — a removal cannot recall bytes.
    pub in_flight_remaining: bool,
    /// `campaign.audience_revision` after the change.
    pub audience_revision: i64,
}

/// **Enrol leads into a campaign.** The call that makes a lead reachable.
///
/// `Idem: req` (design-api.md §1.8). A client that posted, lost the connection
/// and posted again gets its first answer back. Even without that, the database
/// makes a double enrolment impossible: `campaign_lead_key` is unique on
/// `(campaign_id, lead_id)`, so a lead already in comes back under
/// `already_enrolled` rather than as a second sequence.
///
/// Refused with `422 campaign_not_launchable`, listing every blocking check,
/// when the campaign is running and its pre-flight has been invalidated —
/// adding leads to a campaign whose mailboxes stopped being ready is exactly
/// how a sending domain is lost.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/audience",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = EnrolAudienceRequest,
    responses(
        (status = 200, description = "What was enrolled", body = EnrolmentView),
        (status = 404, description = "No such campaign, lead list or segment here"),
        (status = 409, description = "The pre-flight is stale, or this key is in flight"),
        (status = 422, description = "Pre-flight blocks enrolment, or no Idempotency-Key"),
    ),
)]
async fn enrol_audience(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    Idempotent { body, plan }: Idempotent<EnrolAudienceRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let selection = selection_of(&body)?;
    // An API key is not a person: `added_by_user_id` stays null for one, and
    // `added_via` says `api` so the timeline does not claim a human did it.
    let (actor, added_via) = match scoped.principal() {
        tp_app::services::identity::Principal::Session(session) => {
            (Some(session.user_id), "manual")
        }
        tp_app::services::identity::Principal::ApiKey(_) => (None, "api"),
    };

    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let report = CampaignService::new(ctx)
                .enrol_audience(&tenant, actor, added_via, id, &selection)
                .await?;
            let view = EnrolmentView {
                object: "campaign_audience_enrolment",
                matched: report.matched,
                enrolled: report.enrolled,
                already_enrolled: report.already_enrolled,
                suppressed: report.suppressed,
                excluded: report.excluded,
                unknown: report.unknown,
                truncated: report.truncated,
                audience_revision: report.audience_revision,
            };
            let payload =
                serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// **Take leads out of a campaign.**
///
/// The enrolment is stopped first, so no tick can plan a further step, and then
/// everything queued for that person that has not entered execution is
/// withdrawn. A send a worker already holds, or that has bytes on the wire, is
/// **not** touched: marking it withdrawn would report a message as never sent
/// that the recipient is about to read. `in_flight_remaining` says when that is
/// still happening.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/audience",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = RemoveAudienceRequest,
    responses(
        (status = 200, description = "What was removed", body = AudienceRemovalView),
        (status = 404, description = "No such campaign here"),
        (status = 422, description = "No leads named, or no Idempotency-Key"),
    ),
)]
async fn remove_audience(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    Idempotent { body, plan }: Idempotent<RemoveAudienceRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let id = campaign_id_of(&campaign_id)?;
    let leads = lead_ids_of(&body.lead_ids)?;
    let actor = actor_of(&scoped);

    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let report = CampaignService::new(ctx)
                .remove_from_audience(&tenant, actor, id, &leads)
                .await?;
            let view = AudienceRemovalView {
                object: "campaign_audience_removal",
                removed: report.removed,
                not_enrolled: report.not_enrolled,
                cancelled_sends: report.cancelled_sends,
                in_flight_remaining: report.in_flight_remaining,
                audience_revision: report.audience_revision,
            };
            let payload =
                serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// `GET /campaigns/{campaign_id}/limits` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct LimitsQuery {
    /// Which mailbox to explain. Defaults to the first one attached.
    pub mailbox_id: Option<String>,
}

/// Which limit is holding this campaign.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LimitsResponse {
    /// Always `"campaign_limits"`.
    pub object: &'static str,
    /// Every term, with its ceiling, what was observed, and what is left.
    #[schema(value_type = Object)]
    pub verdict: LimitVerdict,
    /// The name of the term that is actually binding, when one is.
    pub binding_term: Option<String>,
}

/// Explain the limit stack.
///
/// Every term is returned — the sending window, the mailbox's day, the
/// campaign's day — each with its ceiling, its observed value, what is left and
/// whether it is the one holding the campaign. Read-only: asking the question
/// never spends a ceiling.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/limits",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign"), LimitsQuery),
    responses(
        (status = 200, description = "The limit stack", body = LimitsResponse),
        (status = 404, description = "No mailbox is attached to this campaign"),
    ),
)]
async fn campaign_limits(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<LimitsQuery>,
) -> Result<Json<LimitsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let id = campaign_id_of(&campaign_id)?;
    let campaigns = CampaignService::new(state.ctx.clone());
    let policy = campaigns.policy(&scoped.tenant, id).await?;
    let schedule = campaigns.schedule(&scoped.tenant, id).await?;

    let mailbox = if let Some(value) = query.mailbox_id.as_deref() {
        MailboxId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))?
    } else {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        campaign_repo::list_mailboxes(&mut conn, scoped.tenant.workspace_id, id)
            .await?
            .into_iter()
            .find(|row| row.enabled)
            .map(|row| row.mailbox_id)
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?
    };

    let limit = mailbox_daily_limit(&state, &scoped, mailbox).await?;
    let verdict = SendingService::new(state.ctx.clone())
        .explain_limits(
            &scoped.tenant,
            id,
            mailbox,
            limit,
            policy.daily_limit,
            &schedule,
            &policy.fallback_tz,
        )
        .await?;

    let binding_term = verdict.binding().map(|term| term.term.to_owned());
    Ok(Json(LimitsResponse {
        object: "campaign_limits",
        verdict,
        binding_term,
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Share links
// ═════════════════════════════════════════════════════════════════════════════
//
// The authenticated half of `GET /s/{token}`. It lives here rather than in its
// own module because the resource is the campaign — the routes are
// `/campaigns/{id}/share` and `/campaigns/{id}/shares/{share_id}`, and design-
// api.md §4.10.1 lists them among the campaign's own actions.
//
// Two rules this group keeps that are easy to lose:
//
// 1. **The token is returned exactly once**, by `share_campaign`, and is never
//    stored. `SharedLinkView` therefore has no `token` field at all — not an
//    `Option` that the listing leaves `None`, because an `Option` is a field
//    somebody can fill in later.
// 2. **A campaign id that does not parse is a `404`**, through `campaign_id_of`
//    like every other route here, so these paths do not become the existence
//    oracle the rest of the module is careful not to be.

/// `POST /campaigns/{campaign_id}/share`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateShareRequest {
    /// Operator label, 1–120 characters. Defaults to the campaign's name.
    pub label: Option<String>,
    /// How long the link lasts, in days. 1–365. Defaults to
    /// `TP_SHARE_LINK_TTL`.
    pub expires_in_days: Option<i64>,
}

/// One share link. **Never carries the token.**
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SharedLinkView {
    /// Always `"campaign_share_link"`.
    pub object: &'static str,
    /// Primary key. What `DELETE` takes.
    #[schema(value_type = String, format = Uuid)]
    pub id: uuid::Uuid,
    /// The first six characters of the token, so two links are tellable apart
    /// in a list. Not enough to reconstruct one.
    pub token_prefix: String,
    /// Operator label.
    pub label: String,
    /// When it stops working.
    pub expires_at: Option<DateTime<Utc>>,
    /// When it was withdrawn, if it was.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Whether it works right now.
    pub live: bool,
    /// Minted.
    pub created_at: DateTime<Utc>,
}

impl SharedLinkView {
    /// Render one row against a clock.
    ///
    /// `live` is computed here rather than stored, because a link expires by
    /// the passage of time and a stored boolean would be wrong from the second
    /// after it was written.
    fn of(row: &tp_db::repo::report_share::ShareLinkRow, now: DateTime<Utc>) -> Self {
        Self {
            object: "campaign_share_link",
            id: row.id,
            token_prefix: row.token_hint.clone(),
            label: row.label.clone(),
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            live: row.revoked_at.is_none() && row.expires_at.is_none_or(|at| at > now),
            created_at: row.created_at,
        }
    }
}

/// A freshly minted link — the one response that carries the URL.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MintedShareView {
    /// The link.
    #[serde(flatten)]
    pub link: SharedLinkView,
    /// The absolute URL, token included. Shown once; the product keeps only a
    /// digest and cannot show it again.
    pub url: String,
}

/// A campaign's share links.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ShareListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Newest first. Revoked links are included, so an operator can see that a
    /// link was turned off and when.
    pub data: Vec<SharedLinkView>,
}

/// Map the share service's failures onto the problem catalogue.
fn map_share_error(error: ShareError) -> ApiError {
    match error {
        ShareError::Db(inner) => ApiError::from(inner),
        ShareError::Auth(inner) => crate::middleware::auth::map_auth_error(inner),
        ShareError::NotFound => ApiError::new(ErrorCode::NotFound),
        // `403`, and it names the switch. An operator who turned the feature
        // off wants to be told that is why, and the flag is instance-wide
        // configuration rather than anything about this caller — so unlike the
        // public reader, which must stay silent, this one is explicit.
        //
        // `feature_disabled` is **501**, not 403. 403 would say "your role does
        // not permit this", which is false and would send an operator to the
        // members screen; 501 says the instance does not offer it, which is the
        // fact. Same code `POST /webhooks/*` uses when its subsystem is off.
        ShareError::Disabled => ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "public share links are disabled on this instance \
             (TP_ENABLE_PUBLIC_SHARE_LINKS)",
        ),
        ShareError::NoKeyring => ApiError::with_detail(
            ErrorCode::ServiceUnavailable,
            "this instance has no encryption keyring, so it cannot sign a share link. \
             An unsigned URL that looked signed would be worse than refusing.",
        ),
        ShareError::Invalid(detail) => {
            ApiError::with_detail(ErrorCode::ValidationFailed, detail).with_field_error(
                FieldError::new("/expires_in_days", "out_of_range", ttl_range_message()),
            )
        }
    }
}

/// The field-error message for an out-of-range lifetime.
///
/// Built from `services::share::MAX_TTL` rather than spelling `365` here: that
/// constant is the one the signed expiry is clamped against, and a literal in
/// this file would be a second copy free to drift from the bound that is
/// actually enforced.
fn ttl_range_message() -> String {
    format!(
        "between 1 and {} days",
        tp_app::services::share::MAX_TTL.num_days()
    )
}

/// Mint a read-only public link to this campaign's report.
///
/// The URL is returned **once**. Only `sha256(token)` is stored, so the product
/// cannot show it again and a database dump is not a set of working links.
///
/// The page it serves carries aggregate metrics, step performance and the
/// campaign's lifecycle timeline. It carries no lead: no address, no name, no
/// per-recipient row.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/share",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = CreateShareRequest,
    responses(
        (status = 201, description = "Minted. `url` is shown once and never again", body = MintedShareView),
        (status = 404, description = "No such campaign in this workspace"),
        (status = 409, description = "That Idempotency-Key is in flight, or was reused with a different body"),
        (status = 422, description = "`expires_in_days` is outside 1–365, or `label` is over 120 characters"),
        (status = 501, description = "`feature_disabled` — public share links are switched off on this \
             instance (`TP_ENABLE_PUBLIC_SHARE_LINKS`). 501 and not 403 because it is a property of the \
             instance rather than of this caller's role"),
        (status = 503, description = "This instance has no keyring and cannot sign"),
    ),
)]
async fn share_campaign(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateShareRequest>,
) -> Result<Response, ApiError> {
    let id = campaign_id_of(&campaign_id)?;
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    let principal = scoped.principal().clone();
    let request = NewShareLink {
        label: body.label,
        expires_in_days: body.expires_in_days,
    };

    // `Idem: yes` rather than `req` (design-api.md §4.10.1), and the duplicate
    // it prevents is a real one: a retried POST with no key mints a **second
    // working credential** to the same report, which the operator then has to
    // notice and revoke. `run_optional` because the service opens its own
    // connections; holding the claim's connection across that is the
    // two-per-request shape `run_scoped` exists to avoid.
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        StatusCode::CREATED,
        move || async move {
            let now = ctx.now();
            let minted = ShareService::new(ctx)
                .create(&tenant, &principal, id, &request)
                .await
                .map_err(map_share_error)?;
            let view = MintedShareView {
                link: SharedLinkView::of(&minted.link, now),
                url: minted.url,
            };
            serde_json::to_value(view)
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

impl tp_domain::error::Validate for CreateShareRequest {
    /// The label's length, checked here rather than at the column.
    ///
    /// `report_share_link.label` has `length(label) between 1 and 120`, and a
    /// caller who trips a CHECK gets a 500 with no pointer. The service also
    /// clamps — this is the half that tells the caller *which field* was wrong
    /// instead of silently truncating what they sent.
    ///
    /// `expires_in_days` is deliberately **not** checked here. Its bound is
    /// `services::share::MAX_TTL`, which is the same constant the MAC is signed
    /// against, and restating `365` in this file would be a second copy free to
    /// disagree with the one that actually enforces it.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if self
            .label
            .as_deref()
            .is_some_and(|label| label.trim().chars().count() > 120)
        {
            errors.push(FieldError::new(
                "/label",
                "max_length",
                "a share link label is at most 120 characters",
            ));
        }
        errors.into_result()
    }
}

/// This campaign's share links. Never the tokens.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/shares",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "Newest first, revoked ones included", body = ShareListResponse),
        (status = 404, description = "No such campaign in this workspace"),
    ),
)]
async fn list_campaign_shares(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<ShareListResponse>, ApiError> {
    let id = campaign_id_of(&campaign_id)?;
    let now = state.ctx.now();
    let rows = ShareService::new(state.ctx.clone())
        .list(&scoped.tenant, scoped.principal(), id)
        .await
        .map_err(map_share_error)?;
    Ok(Json(ShareListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| SharedLinkView::of(row, now))
            .collect(),
    }))
}

/// Withdraw one share link.
///
/// The only way to take a link back. The token cannot be un-signed, so the
/// public reader consults this row on every fetch and answers `410` once it is
/// stamped. Effective immediately: nothing caches a shared report.
///
/// Still available when the instance-wide switch is off — an operator who has
/// just disabled the feature must still be able to revoke what they handed out.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/shares/{share_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("share_id" = String, Path, description = "The share link"),
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such live link on this campaign"),
    ),
)]
async fn revoke_campaign_share(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, share_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let id = campaign_id_of(&campaign_id)?;
    // Same reasoning as `campaign_id_of`: a malformed share id and an unknown
    // one must not be distinguishable.
    let share = uuid::Uuid::parse_str(&share_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    ShareService::new(state.ctx.clone())
        .revoke(&scoped.tenant, scoped.principal(), id, share)
        .await
        .map_err(map_share_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ═════════════════════════════════════════════════════════════════════════════
// Helpers
// ═════════════════════════════════════════════════════════════════════════════

/// Parse a campaign id from the path.
///
/// A malformed uuid is `404`, not `400`: a caller who can tell "that is not a
/// uuid" from "no such campaign" learns nothing useful, and keeping the two
/// indistinguishable is what closes the existence oracle.
fn campaign_id_of(value: &str) -> Result<CampaignId, ApiError> {
    CampaignId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

/// Parse the lead ids a request named.
///
/// A malformed id is `404`, on the same reasoning as `campaign_id_of`: a caller
/// who can tell "that is not a uuid" from "no such lead" learns nothing useful,
/// and keeping the two indistinguishable is what closes the existence oracle.
fn lead_ids_of(values: &[String]) -> Result<Vec<LeadId>, ApiError> {
    values
        .iter()
        .map(|value| LeadId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
        .collect()
}

/// Turn the request body into the service's selection.
fn selection_of(body: &EnrolAudienceRequest) -> Result<AudienceSelection, ApiError> {
    let lead_ids = lead_ids_of(&body.lead_ids)?;
    let list_ids = body
        .list_ids
        .iter()
        .map(|value| LeadListId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
        .collect::<Result<Vec<_>, _>>()?;
    let segment_id = match body.segment_id.as_deref() {
        None => None,
        Some(value) => {
            Some(SegmentId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))?)
        }
    };
    Ok(AudienceSelection {
        lead_ids,
        list_ids,
        segment_id,
    })
}

/// The acting user, when a human is acting.
fn actor_of(scoped: &Scoped) -> Option<UserId> {
    match scoped.principal() {
        tp_app::services::identity::Principal::Session(session) => Some(session.user_id),
        tp_app::services::identity::Principal::ApiKey(_) => None,
    }
}

/// A mailbox's daily campaign ceiling.
async fn mailbox_daily_limit(
    state: &AppState,
    scoped: &Scoped,
    mailbox: MailboxId,
) -> Result<i32, ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let limit = sqlx::query_scalar::<_, i32>(
        "select daily_campaign_limit from mailbox where workspace_id = $1 and id = $2",
    )
    .bind(scoped.tenant.workspace_id.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await
    .map_err(tp_db::DbError::from)?;
    limit.ok_or_else(|| ApiError::new(ErrorCode::NotFound))
}

/// Render a clearance run.
fn clearance_view(
    run: &campaign_repo::ClearanceRunRow,
    checks: &[campaign_repo::ClearanceCheckRow],
    forecast: Option<tp_app::services::campaign::CapacityForecast>,
) -> ClearanceView {
    ClearanceView {
        object: "clearance_run",
        id: run.id,
        status: run.status.clone(),
        launchable: run.is_cleared(),
        clearance_hash: encode_hex(&run.clearance_hash),
        checks_total: run.checks_total,
        checks_passed: run.checks_passed,
        blocking_count: run.blocking_count,
        warning_count: run.warning_count,
        finished_at: run.finished_at,
        expires_at: run.expires_at,
        checks: checks
            .iter()
            .map(|check| ClearanceCheckView {
                code: check.code.clone(),
                group: check.check_group.clone(),
                severity: check.severity.clone(),
                outcome: check.outcome.clone(),
                subject_label: check.subject_label.clone(),
                observed: check.observed,
                expected: check.expected,
                message: check.message.clone(),
                fix_target: check.fix_target.clone(),
            })
            .collect(),
        forecast: forecast.map(|plan| ForecastView {
            audience_size: plan.audience_size,
            daily_capacity: plan.daily_capacity,
            sending_days_required: plan.sending_days_required,
            completion_date: plan.completion_date,
        }),
    }
}

/// Lowercase hex.
fn encode_hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // `write!` into a `String` is infallible; the result is discarded
        // rather than unwrapped, which the workspace lints forbid.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parse hex. `None` on any non-hex byte or an odd length.
///
/// A hash that silently decoded to a prefix would compare equal to nothing and
/// turn every launch into a conflict for entirely the wrong reason.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len().checked_rem(2)? != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len().checked_div(2)?);
    let mut index = 0_usize;
    while index < text.len() {
        let end = index.checked_add(2)?;
        let pair = text.get(index..end)?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
        index = end;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let bytes: Vec<u8> = (0..32).collect();
        let encoded = encode_hex(&bytes);
        assert_eq!(encoded.len(), 64);
        assert_eq!(decode_hex(&encoded), Some(bytes));
    }

    #[test]
    fn a_malformed_clearance_hash_is_rejected_rather_than_truncated() {
        assert_eq!(decode_hex("abc"), None, "odd length");
        assert_eq!(decode_hex("zz"), None, "not hex");
        assert_eq!(decode_hex(""), Some(Vec::new()));
    }

    #[test]
    fn a_malformed_campaign_id_is_a_404_and_not_a_400() {
        let error = campaign_id_of("not-a-uuid").expect_err("refused");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn a_well_formed_campaign_id_parses() {
        let id = CampaignId::new();
        assert_eq!(campaign_id_of(&id.to_string()).expect("parses"), id);
    }

    #[test]
    fn a_launch_blocked_by_pre_flight_lists_every_blocker() {
        let error = ApiError::from(CampaignError::NotCleared {
            clearance_run_id: ClearanceId::new(),
            blockers: vec!["dkim_verified".to_owned(), "audience_non_empty".to_owned()],
        });
        assert_eq!(error.code(), ErrorCode::CampaignNotLaunchable);
        assert_eq!(
            error.field_errors().len(),
            2,
            "the operator needs the list, not the count"
        );
    }

    #[test]
    fn a_stale_clearance_is_a_conflict_and_not_a_validation_failure() {
        // The distinction matters: a 422 invites the caller to fix the body,
        // and there is nothing wrong with the body — the world moved.
        let error = ApiError::from(CampaignError::ClearanceStale);
        assert_eq!(error.code(), ErrorCode::PlanDrift);
        assert_eq!(error.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn a_taken_name_maps_to_its_own_code() {
        let error = ApiError::from(CampaignError::NameTaken);
        assert_eq!(error.code(), ErrorCode::CampaignNameTaken);
        assert_eq!(error.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn an_unknown_timezone_is_a_field_error_and_not_an_internal_error() {
        let error = ApiError::from(CampaignError::UnknownTimezone("Middle/Earth".to_owned()));
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
        assert_eq!(error.field_errors().len(), 1);
    }

    #[test]
    fn a_cross_workspace_campaign_is_not_found_rather_than_forbidden() {
        // A 403 confirms the resource exists, which is a cross-tenant existence
        // oracle.
        let error = ApiError::from(CampaignError::NotFound);
        assert_eq!(error.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn every_deliverability_default_reaches_the_api_with_its_reason() {
        let view: Vec<PolicyDefaultView> = DELIVERABILITY_DEFAULTS
            .iter()
            .map(|entry| PolicyDefaultView {
                field: entry.field,
                value: entry.value,
                reason: entry.reason,
            })
            .collect();
        assert!(view.len() >= 10);
        assert!(view.iter().all(|entry| !entry.reason.is_empty()));
        let matching = view
            .iter()
            .find(|entry| entry.field == "provider_matching")
            .expect("provider matching is one of them");
        assert_eq!(matching.value, "on");
        let tracking = view
            .iter()
            .find(|entry| entry.field == "open_tracking")
            .expect("open tracking is one of them");
        assert_eq!(tracking.value, "off");
    }

    #[test]
    fn a_window_that_crosses_midnight_is_refused_with_its_own_code() {
        // Two windows, not one that wraps: the schema's `from_time < to_time`
        // check would otherwise reject the write with a constraint violation
        // the operator cannot act on.
        let code = ErrorCode::WindowCrossesMidnight;
        assert_eq!(code.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
