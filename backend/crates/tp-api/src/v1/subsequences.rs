//! `subsequences` — moving leads between tracks (design-api.md §4.10.12).
//!
//! # What lives here, and what lives in `sequences.rs`
//!
//! A sub-sequence's *record* — its name, its limits, its re-entry policy — and
//! its triggers are authored through the campaign's step graph, so
//! `GET`/`POST`/`PATCH`/`DELETE /campaigns/{id}/subsequences`, `pause`,
//! `resume` and `…/triggers` are handlers in [`crate::v1::sequences`]. This
//! module owns the rest of §4.10.12: `…/leads`, `…/duplicate`, and the
//! evaluation of the triggers themselves. Splitting it that way keeps one
//! module per *aggregate* rather than one per path prefix, and neither file
//! registers a path the other does.
//!
//! # A lead is in exactly one track
//!
//! `campaign_lead.current_track_id` is a single column, `campaign_lead_key` is
//! unique per `(campaign, lead)`, and `campaign_lead_one_live_sequence_idx` is
//! unique per live lead across campaigns. On top of those three, the move is a
//! compare-and-swap: `where current_track_id is distinct from <target>`. Two
//! concurrent requests moving the same person produce one update and one
//! zero-row no-op, and the second is reported as `already_in_track` rather than
//! moving anybody twice.
//!
//! The move also cancels the vacated track's `planned` sends in the same
//! transaction. That is the part a membership invariant alone does not cover: a
//! lead in exactly one track still receives two emails if the track it left has
//! a follow-up already in the outbox.
//!
//! # An unsure classifier does not branch anybody
//!
//! Entering a sub-sequence cannot be undone — the schema forbids a sub-sequence
//! track from rejoining the main one, and nothing records the step the lead
//! left. So a `lead_label` trigger fires only on a classification the repository
//! trusts. When the live classification abstained, or when a model produced a
//! label whose verbatim evidence span was not found in the message, the lead
//! stays where it is and its thread goes on `Needs you` — the rail the inbox
//! already has. `POST …/leads` reports every one of those, with the reason.
//!
//! # Not implemented here, and why
//!
//! - **`{filter{}}` on `POST …/leads`.** §4.10.12 accepts either `lead_ids[]`
//!   or the §4.11.4 filter tree. Only `lead_ids[]` is implemented; the filter
//!   tree is compiled by the segment service and wiring it in belongs with that
//!   module, not this one. Sending a `filter` is a `422` that says so rather
//!   than a silent no-op.
//! - **A "no open after N days" trigger.** `subsequence_trigger.activity_event`
//!   admits exactly `link_clicked`, `email_opened` and
//!   `completed_without_reply`. There is no column for a day count, so that
//!   rule is not expressible against this schema and is not faked here.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::sequence::SequenceService;
use tp_app::services::subsequence::{
    MAX_LEADS_PER_MOVE, MoveOutcome, SubsequenceError, SubsequenceService, SweepOutcome,
};
use tp_db::repo::subsequence as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{CampaignId, LeadId, SubsequenceId, ThreadId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::Idempotent;
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_track_leads, move_leads, remove_leads))
        .routes(routes!(duplicate_subsequence))
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

impl From<SubsequenceError> for ApiError {
    fn from(error: SubsequenceError) -> Self {
        match error {
            SubsequenceError::Db(inner) => Self::from(inner),
            // A cross-campaign or cross-workspace id is `404`, never `403`: a
            // `403` confirms the resource exists.
            SubsequenceError::NotFound => Self::new(ErrorCode::NotFound),
            SubsequenceError::CampaignNotLaunched => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                "a sub-sequence reacts to behaviour, and a campaign that has never sent has \
                 produced none. Launch the campaign first.",
            ),
            SubsequenceError::TooManyLeads => Self::field(
                "/lead_ids",
                "too_many",
                format!("at most {MAX_LEADS_PER_MOVE} leads may be moved in one request"),
            ),
            SubsequenceError::NoLeads => Self::field(
                "/lead_ids",
                "required",
                "name at least one lead, or set `apply_triggers` to let the rules choose",
            ),
            SubsequenceError::NothingToCopy => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                "this sub-sequence has no track in the campaign's open draft, so there are no \
                 steps to copy.",
            ),
            SubsequenceError::BranchNotCopyable => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                "this sub-sequence contains a branch step, and a branch points at a track by id. \
                 Copying it would either aim the copy at the original's branch — entangling two \
                 sub-sequences — or drop the target and change what the step does. Build the copy \
                 by hand.",
            ),
            SubsequenceError::Invalid {
                ref field,
                ref message,
            } => Self::field(format!("/{field}"), "invalid", message.clone()),
        }
    }
}

/// A path id that is not a uuid names nothing, so it is a `404` — the same
/// answer as an id belonging to another workspace, and for the same reason.
fn campaign_of(value: &str) -> Result<CampaignId, ApiError> {
    value
        .parse::<uuid::Uuid>()
        .map(CampaignId::from_uuid)
        .map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn subsequence_of(value: &str) -> Result<SubsequenceId, ApiError> {
    value
        .parse::<uuid::Uuid>()
        .map(SubsequenceId::from_uuid)
        .map_err(|_| ApiError::new(ErrorCode::NotFound))
}

/// A malformed id in the *body* is a field error naming its position — unlike
/// a path id, the caller can see exactly which element to fix.
fn lead_of(value: &str, index: usize) -> Result<LeadId, ApiError> {
    value
        .parse::<uuid::Uuid>()
        .map(LeadId::from_uuid)
        .map_err(|_| {
            ApiError::field(
                format!("/lead_ids/{index}"),
                "invalid_format",
                "a lead id is a uuid",
            )
        })
}

fn leads_of(values: &[String]) -> Result<Vec<LeadId>, ApiError> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| lead_of(value, index))
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// One lead walking a sub-sequence.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TrackMemberView {
    /// Always `"subsequence_member"`.
    pub object: &'static str,
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// Its enrolment state in the campaign.
    pub state: String,
    /// Position within the sub-sequence's step list.
    pub step_index: i32,
    /// When it joined the campaign.
    pub entered_at: DateTime<Utc>,
    /// When it entered this track.
    pub moved_at: DateTime<Utc>,
    /// The next planned send, when one is scheduled.
    pub next_send_at: Option<DateTime<Utc>>,
}

impl TrackMemberView {
    fn new(row: &repo::MemberRow) -> Self {
        Self {
            object: "subsequence_member",
            lead_id: row.lead_id,
            state: row.state.clone(),
            step_index: row.current_step_index,
            entered_at: row.entered_at,
            moved_at: row.updated_at,
            next_send_at: row.next_send_at,
        }
    }
}

/// One lead a move did not touch.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SkippedLeadView {
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// A closed, machine-readable reason.
    pub reason: &'static str,
    /// One sentence an operator can act on.
    pub explanation: &'static str,
}

impl SkippedLeadView {
    fn new(skip: &repo::Skip) -> Self {
        Self {
            lead_id: skip.lead_id,
            reason: skip.reason.as_str(),
            explanation: skip.reason.explanation(),
        }
    }
}

/// One thread routed to `Needs you` instead of being branched.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReviewedThreadView {
    /// The thread now on the rail.
    #[schema(value_type = String, format = Uuid)]
    pub thread_id: ThreadId,
    /// Whose thread it is.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// `classifier_abstained` | `evidence_unverified`.
    pub reason: &'static str,
    /// Why the lead was left where it is.
    pub explanation: &'static str,
}

/// What a move did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MoveResultView {
    /// Always `"subsequence_move"`.
    pub object: &'static str,
    /// How many leads changed track.
    pub moved_count: usize,
    /// Which ones.
    #[schema(value_type = Vec<String>)]
    pub moved: Vec<LeadId>,
    /// Everything that did not move, with its reason.
    pub skipped: Vec<SkippedLeadView>,
    /// Queued sends cancelled so the vacated track cannot still deliver.
    pub sends_cancelled: u64,
    /// Threads put on `Needs you` because the classifier was not sure enough
    /// to branch on. Empty for a manual move.
    pub sent_to_review: Vec<ReviewedThreadView>,
    /// How many enrolments the trigger rules examined. `0` for a manual move.
    pub examined: usize,
    /// Stated rather than left to be discovered: this ran inline, so the counts
    /// above are final and there is no job to poll.
    pub note: &'static str,
}

const INLINE_NOTE: &str = "This ran inline and the counts are final; there is no job to poll.";

impl MoveResultView {
    fn from_move(outcome: &MoveOutcome) -> Self {
        Self {
            object: "subsequence_move",
            moved_count: outcome.moved.len(),
            moved: outcome.moved.clone(),
            skipped: outcome.skipped.iter().map(SkippedLeadView::new).collect(),
            sends_cancelled: outcome.sends_cancelled,
            sent_to_review: Vec::new(),
            examined: 0,
            note: INLINE_NOTE,
        }
    }

    fn from_sweep(outcome: &SweepOutcome) -> Self {
        Self {
            object: "subsequence_move",
            moved_count: outcome.moved.len(),
            moved: outcome.moved.clone(),
            skipped: Vec::new(),
            sends_cancelled: outcome.sends_cancelled,
            sent_to_review: outcome
                .sent_to_review
                .iter()
                .map(|review| ReviewedThreadView {
                    thread_id: review.thread_id,
                    lead_id: review.lead_id,
                    reason: review.reason.as_str(),
                    explanation: review.reason.explanation(),
                })
                .collect(),
            examined: outcome.examined,
            note: INLINE_NOTE,
        }
    }
}

/// A duplicated sub-sequence.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DuplicateView {
    /// Always `"subsequence_duplicate"`.
    pub object: &'static str,
    /// The new sub-sequence.
    #[schema(value_type = String, format = Uuid)]
    pub id: SubsequenceId,
    /// It is created `draft`, whatever the original's status was: a copy that
    /// started active would begin moving leads the moment it was made.
    pub status: &'static str,
    /// Where its steps landed.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_version_id: uuid::Uuid,
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /campaigns/{id}/subsequences/{sid}/leads`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct MoveLeadsRequest {
    /// The leads to move. Mutually exclusive with `apply_triggers`.
    #[serde(default)]
    pub lead_ids: Vec<String>,
    /// Instead of naming leads, let this sub-sequence's own triggers choose.
    ///
    /// A lead whose live classification is unsure is **not** moved; its thread
    /// goes on `Needs you` and the response says so.
    #[serde(default)]
    pub apply_triggers: bool,
    /// Present only so a `filter` tree is refused out loud rather than ignored.
    pub filter: Option<serde_json::Value>,
}

impl Validate for MoveLeadsRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.filter.is_some() {
            errors.field(
                "/filter",
                "not_implemented",
                "the §4.11.4 filter tree is not accepted here yet. Resolve it with \
                 POST /leads/search and send the ids as `lead_ids`. Refusing is deliberate: \
                 silently ignoring a filter would move the wrong people.",
            );
        }
        if self.apply_triggers && !self.lead_ids.is_empty() {
            errors.field(
                "/apply_triggers",
                "conflicting",
                "name leads or let the triggers choose, not both — otherwise it is not \
                 knowable from the response which of the two decided a given move",
            );
        }
        if !self.apply_triggers && self.lead_ids.is_empty() {
            errors.field(
                "/lead_ids",
                "required",
                "name at least one lead, or set `apply_triggers`",
            );
        }
        if self.lead_ids.len() > MAX_LEADS_PER_MOVE {
            errors.field(
                "/lead_ids",
                "too_many",
                format!("at most {MAX_LEADS_PER_MOVE} leads in one request"),
            );
        }
        errors.into_result()
    }
}

/// `DELETE /campaigns/{id}/subsequences/{sid}/leads`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RemoveLeadsRequest {
    /// The leads to take out of the sub-sequence.
    #[serde(default)]
    pub lead_ids: Vec<String>,
}

impl Validate for RemoveLeadsRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.lead_ids.is_empty() {
            errors.field("/lead_ids", "required", "name at least one lead");
        }
        if self.lead_ids.len() > MAX_LEADS_PER_MOVE {
            errors.field(
                "/lead_ids",
                "too_many",
                format!("at most {MAX_LEADS_PER_MOVE} leads in one request"),
            );
        }
        errors.into_result()
    }
}

/// `POST /campaigns/{id}/subsequences/{sid}/duplicate`. No body.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct DuplicateRequest {}

impl Validate for DuplicateRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort this listing accepts — the order leads entered the campaign.
const SORT: &str = "entered_at";

/// The leads currently walking one sub-sequence.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/leads",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 200, description = "A page of members"),
        (status = 400, description = "The cursor does not match this query"),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn list_track_leads(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
    pagination: Pagination,
) -> Result<Json<ListResponse<TrackMemberView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let subsequence = subsequence_of(&subsequence_id)?;

    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[("subsequence", &subsequence_id)]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        let at = cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|time| time.with_timezone(&Utc))?;
        Some((at, LeadId::from_uuid(cursor.id)))
    });

    let rows = SubsequenceService::new(state.ctx.clone())
        .members(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            subsequence,
            after,
            pagination.fetch_limit(),
        )
        .await?;

    let views: Vec<TrackMemberView> = rows.iter().map(TrackMemberView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.entered_at.to_rfc3339())],
                view.lead_id.as_uuid(),
            )
        },
    )?))
}

/// Move leads onto a sub-sequence's track.
///
/// `Idem: req` (design-api.md §4.10.12). The key is the API-surface half; the
/// structural half is the compare-and-swap on `current_track_id`, which is what
/// makes a lost retry harmless rather than a second enrolment.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/leads",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    request_body = MoveLeadsRequest,
    responses(
        (status = 200, description = "What moved, and what did not", body = MoveResultView),
        (status = 404, description = "No such sub-sequence"),
        (status = 409, description = "The campaign has not launched, or that key is in flight"),
        (status = 422, description = "No leads named, a filter tree, or no Idempotency-Key"),
    ),
)]
async fn move_leads(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
    Idempotent { body, plan }: Idempotent<MoveLeadsRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let subsequence = subsequence_of(&subsequence_id)?;
    let leads = leads_of(&body.lead_ids)?;
    let apply_triggers = body.apply_triggers;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    // `run_scoped`, not `run`: the service opens its own transaction, and
    // holding the claim's connection across it spends two pool connections per
    // in-flight request.
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let service = SubsequenceService::new(ctx);
        let view = if apply_triggers {
            let outcome = service
                .apply_triggers(&scope, workspace, campaign, &[], Some(subsequence))
                .await?;
            MoveResultView::from_sweep(&outcome)
        } else {
            let outcome = service
                .move_leads(&scope, workspace, campaign, subsequence, &leads)
                .await?;
            MoveResultView::from_move(&outcome)
        };
        let body =
            serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::OK, body))
    })
    .await
}

/// Take leads out of a sub-sequence.
///
/// **This stops them in the campaign; it does not put them back on the main
/// track.** `sequence_track_rejoin_only_branch` permits `rejoin_main` only for
/// a `branch`, so a sub-sequence track is always `terminate`, and no column
/// anywhere records the step the lead left. Returning them to the main track
/// would mean restarting it from position zero and re-sending every step they
/// have already had. They are stopped with the `CANCELLED` drop reason, and
/// their queued sends are cancelled with them.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/leads",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    request_body = RemoveLeadsRequest,
    responses(
        (status = 200, description = "What was removed", body = MoveResultView),
        (status = 404, description = "No such sub-sequence"),
        (status = 422, description = "No leads named, or no Idempotency-Key"),
    ),
)]
async fn remove_leads(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
    Idempotent { body, plan }: Idempotent<RemoveLeadsRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let subsequence = subsequence_of(&subsequence_id)?;
    let leads = leads_of(&body.lead_ids)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let outcome = SubsequenceService::new(ctx)
            .remove_leads(&scope, workspace, campaign, subsequence, &leads)
            .await?;
        let body = serde_json::to_value(MoveResultView::from_move(&outcome))
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::OK, body))
    })
    .await
}

/// Copy a sub-sequence, its triggers and its steps into the campaign's open
/// draft.
///
/// The copy is created `draft` whatever the original's status: a duplicate that
/// started `active` would begin moving leads the moment it was made, and the
/// operator who clicked "duplicate" was asking for a starting point, not a
/// second live rule set.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/duplicate",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    request_body = DuplicateRequest,
    responses(
        (status = 201, description = "The copy", body = DuplicateView),
        (status = 404, description = "No such sub-sequence"),
        (status = 409, description = "Nothing to copy, or it contains a branch step"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn duplicate_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
    Idempotent { body: _, plan }: Idempotent<DuplicateRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let subsequence = subsequence_of(&subsequence_id)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let actor = acting_person(scoped.principal());
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        // The copy lands in the open draft, opening one if the campaign has
        // none: a published version is what an enrolled lead is walking, and
        // adding a track to it would rewrite what somebody is already inside.
        let draft = SequenceService::new(ctx.clone())
            .ensure_draft(&scope, workspace, campaign, actor)
            .await
            .map_err(ApiError::from)?;
        let version_id = draft.id.as_uuid();
        let id = SubsequenceService::new(ctx)
            .duplicate(&scope, workspace, campaign, subsequence, draft, actor)
            .await?;
        let body = serde_json::to_value(DuplicateView {
            object: "subsequence_duplicate",
            id,
            status: "draft",
            sequence_version_id: version_id,
        })
        .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::CREATED, body))
    })
    .await
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and duplicating a sub-sequence writes that value into two
/// person columns, both `references app_user(id)`:
///
/// - `subsequence.created_by_user_id` (`migrations/0105_subsequence.sql:33`) on
///   the copy, via `SubsequenceService::duplicate`;
/// - `sequence_version.created_by_user_id`
///   (`migrations/0101_sequence.sql:376`) on the draft this opens when the
///   campaign has none, via `SequenceService::ensure_draft`.
///
/// The second is the one that matters most: a sequence version is what the
/// campaign's history renders as "who opened this draft", and it is the record
/// consulted when somebody asks who changed what a live campaign is about to
/// send. A key duplicating a track would name its minter as the author of a
/// draft they never saw, months after they minted the key.
///
/// `None` is the honest answer. Neither table has an `actor_kind` column, so
/// the credential that acted stays attributable through the audit log, which
/// records the credential and its owner. The copy is created `draft` whatever
/// the original's status, so nothing starts sending on an unattributed change.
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
    fn a_key_duplicates_a_subsequence_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `subsequence.created_by_user_id` and the
        // draft's `sequence_version.created_by_user_id` claim.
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
            "an API key is not a person, so the copy and the draft are authored by nobody"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually duplicated it"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn a_move_must_name_leads_or_ask_the_triggers_but_not_both() {
        let empty = MoveLeadsRequest::default();
        assert!(
            empty.validate().is_err(),
            "an empty move is a no-op request"
        );

        let both = MoveLeadsRequest {
            lead_ids: vec![uuid::Uuid::new_v4().to_string()],
            apply_triggers: true,
            filter: None,
        };
        let error = both.validate().expect_err("naming both is ambiguous");
        assert!(error.to_string().contains("not both"));
    }

    #[test]
    fn a_filter_tree_is_refused_out_loud_rather_than_ignored() {
        // Silently dropping a filter would move whichever leads happened to be
        // in `lead_ids` — which is usually none — and report success.
        let request = MoveLeadsRequest {
            lead_ids: Vec::new(),
            apply_triggers: false,
            filter: Some(serde_json::json!({"field": "email"})),
        };
        let error = request
            .validate()
            .expect_err("a filter is not accepted yet");
        assert!(error.to_string().contains("POST /leads/search"));
    }

    #[test]
    fn a_move_is_capped_at_the_documented_ceiling() {
        fn move_of(count: usize) -> MoveLeadsRequest {
            MoveLeadsRequest {
                lead_ids: (0..count)
                    .map(|_| uuid::Uuid::new_v4().to_string())
                    .collect(),
                apply_triggers: false,
                filter: None,
            }
        }

        // Both sides of the boundary. Refusing `MAX + 1` alone proves only that
        // *some* cap exists at or below it — a cap accidentally set one lower
        // would pass that and silently refuse a move the docs promise.
        assert!(
            move_of(MAX_LEADS_PER_MOVE).validate().is_ok(),
            "exactly {MAX_LEADS_PER_MOVE} is the documented ceiling and must be accepted"
        );
        assert!(
            move_of(MAX_LEADS_PER_MOVE + 1).validate().is_err(),
            "one over the ceiling is refused"
        );

        // The removal path carries its own copy of the check.
        assert!(
            RemoveLeadsRequest {
                lead_ids: move_of(MAX_LEADS_PER_MOVE).lead_ids,
            }
            .validate()
            .is_ok()
        );
        assert!(
            RemoveLeadsRequest {
                lead_ids: move_of(MAX_LEADS_PER_MOVE + 1).lead_ids,
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_removal_must_name_somebody() {
        assert!(RemoveLeadsRequest::default().validate().is_err());
        let one = RemoveLeadsRequest {
            lead_ids: vec![uuid::Uuid::new_v4().to_string()],
        };
        assert!(one.validate().is_ok());
    }

    #[test]
    fn a_malformed_lead_id_is_a_field_error_that_names_its_position() {
        let error = leads_of(&["not-a-uuid".to_owned()]).expect_err("not a uuid");
        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(error.field_errors().len(), 1);
    }

    #[test]
    fn a_malformed_path_id_is_a_404_and_not_a_422() {
        // A 422 here would confirm that the path shape is right and only the id
        // is wrong, which is one bit more than a caller outside the workspace
        // should learn.
        assert_eq!(
            campaign_of("nonsense").expect_err("not a uuid").status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            subsequence_of("nonsense").expect_err("not a uuid").status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn a_campaign_that_never_launched_is_a_conflict_not_a_validation_failure() {
        // Nothing is wrong with the request; the campaign is in a state that
        // forbids it. A 422 would invite the caller to fix a body that is fine.
        let error = ApiError::from(SubsequenceError::CampaignNotLaunched);
        assert_eq!(error.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn a_branch_step_refuses_duplication_with_the_reason_in_the_body() {
        let error = ApiError::from(SubsequenceError::BranchNotCopyable);
        assert_eq!(error.status(), StatusCode::CONFLICT);
        assert!(error.to_string().contains("branch"));
    }
}
