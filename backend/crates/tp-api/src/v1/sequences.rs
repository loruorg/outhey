//! `sequences` endpoints: the step graph, its variants, its merge tags and the
//! record of which variant every lead drew.
//!
//! A sequence is the core object of a cold-email product, and it lives under
//! its campaign — every path here is `/campaigns/{campaign_id}/…`, matching
//! design-api.md §4.10.10–§4.10.12. Publishing the draft is
//! `POST /campaigns/{campaign_id}/sequence/publish` and belongs to
//! [`crate::v1::campaigns`]; everything that *builds* the thing being published
//! is here.
//!
//! # Three things this surface does that the parity target does not
//!
//! **It will not let you send `Hi ,`.** Every merge tag is parsed when the copy
//! is saved, stored with the fallback chain exactly as authored, and refused
//! outright when it names a variable the workspace does not have.
//! `GET /campaigns/{id}/sequence/coverage` answers "how many leads have no
//! value for `{{company_name}}`" from one index lookup, and
//! `…/variables/{key}/missing_leads` lists them so the answer is actionable
//! rather than a number to feel bad about.
//!
//! **Every A/Z assignment is explainable before it happens.**
//! `GET …/steps/{id}/assignments/{lead_id}/explain` reproduces the draw —
//! candidate set, weights, salt, digest, bucket — and writes nothing. The
//! stored assignment keeps the same inputs, so `…/assignments/{lead_id}`
//! replays the history including whatever an override superseded.
//!
//! **A version is immutable once published.** Edits land on the campaign's one
//! open draft, which is branched from live and carries the live steps forward.
//! A lead halfway through version 3 keeps walking version 3, which is what
//! makes "what did we actually send this person" answerable a month later.
//!
//! # Concurrency
//!
//! `sequence_step` and `sequence_variant` carry `row_version`, returned as a
//! strong `ETag` on every read of one. A `PATCH` on a campaign that is `active`
//! **requires** `If-Match` — `428` without it, `412` when it is stale
//! (design-api.md §1.7). On a draft campaign it is honoured when supplied and
//! optional when not.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderValue, header};
use tp_app::services::sequence::{
    AssignmentAuditRow, AssignmentExplanation, Coverage, MissingValueRow, NewStep, NewSubsequence,
    NewTrack, SequenceError, SequenceGraph, SequenceService, StepPatch, SubsequencePatch,
    VariantContent, VariantPatch,
};
use tp_db::repo::sequence as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, FieldError, Validate, ValidationErrors};
use tp_domain::ids::{
    CampaignId, CustomFieldId, LeadId, LeadLabelId, SequenceStepId, SequenceVariantId,
    SequenceVersionId, SubsequenceId, TrackId, UserId, VariantAssignmentId,
};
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
        .routes(routes!(get_sequence))
        .routes(routes!(list_versions, create_version))
        .routes(routes!(get_version))
        .routes(routes!(list_tracks, create_track))
        .routes(routes!(list_steps, create_step))
        .routes(routes!(reorder_steps))
        .routes(routes!(get_step, patch_step, delete_step))
        .routes(routes!(get_conditions, put_conditions))
        .routes(routes!(list_variants, create_variant))
        .routes(routes!(patch_variant, delete_variant))
        .routes(routes!(toggle_variant))
        .routes(routes!(list_variables))
        .routes(routes!(put_variable))
        .routes(routes!(list_missing_leads))
        .routes(routes!(get_coverage))
        .routes(routes!(refresh_coverage))
        .routes(routes!(list_assignments, override_assignment))
        .routes(routes!(get_assignment))
        .routes(routes!(explain_assignment))
        .routes(routes!(list_subsequences, create_subsequence))
        .routes(routes!(
            get_subsequence,
            patch_subsequence,
            delete_subsequence
        ))
        .routes(routes!(pause_subsequence))
        .routes(routes!(resume_subsequence))
        .routes(routes!(list_subsequence_triggers))
}

// ═════════════════════════════════════════════════════════════════════════════
// Error mapping
// ═════════════════════════════════════════════════════════════════════════════

impl From<SequenceError> for ApiError {
    fn from(error: SequenceError) -> Self {
        match error {
            SequenceError::Db(inner) => Self::from(inner),
            // A cross-workspace id is `404`, never `403`: a `403` confirms the
            // resource exists, which is a tenancy oracle.
            SequenceError::NotFound => Self::new(ErrorCode::NotFound),
            SequenceError::NoDraft => Self::with_detail(
                ErrorCode::NotFound,
                "this campaign has no open sequence draft. Open one with \
                 POST /campaigns/{id}/sequence/versions.",
            ),
            SequenceError::NotDraft { .. } => {
                Self::with_detail(ErrorCode::InvalidStateTransition, error.to_string())
            }
            SequenceError::UnknownVariable {
                ref key,
                ref suggestion,
            } => {
                let detail = suggestion.as_ref().map_or_else(
                    || format!("`{{{{{key}}}}}` is not a variable this workspace has."),
                    |near| {
                        format!(
                            "`{{{{{key}}}}}` is not a variable this workspace has. \
                             The closest one is `{near}`."
                        )
                    },
                );
                let mut field = FieldError::new("/body_html", "unknown_variable", detail.clone())
                    .with("variable", key.clone());
                if let Some(near) = suggestion.clone() {
                    field = field.with("did_you_mean", near);
                }
                Self::with_detail(ErrorCode::UnknownVariable, detail).with_field_error(field)
            }
            SequenceError::Template { slot, ref detail } => {
                Self::field(format!("/{slot}"), "template_invalid", detail.clone())
            }
            SequenceError::VariantLimit => Self::new(ErrorCode::VariantLimitReached),
            SequenceError::LastEnabledVariant => Self::with_detail(
                ErrorCode::ResourceInUse,
                "a step must keep at least one enabled variant; disabling the last one would \
                 leave the step unable to send.",
            ),
            SequenceError::Invalid {
                ref field,
                ref message,
            } => Self::field(format!("/{field}"), "invalid", message.clone()),
            SequenceError::CampaignNotLaunched => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                "a sub-sequence reacts to behaviour, and a campaign that has never sent has \
                 produced none. Launch the campaign first.",
            ),
            SequenceError::NoDrawableVariant => Self::with_detail(
                ErrorCode::ValidationFailed,
                "every variant of this step is disabled or paused, so none can be drawn.",
            ),
            SequenceError::PreconditionFailed => Self::new(ErrorCode::PreconditionFailed),
            SequenceError::PreconditionRequired => Self::new(ErrorCode::PreconditionRequired),
            SequenceError::ActorRequired => Self::with_detail(
                ErrorCode::InsufficientRole,
                "a manual variant override records who decided it, so it must be made by a \
                 signed-in user rather than by an API key.",
            ),
            ref other => Self::with_detail(ErrorCode::ValidationFailed, other.to_string()),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Views
// ═════════════════════════════════════════════════════════════════════════════

/// A sequence version: one immutable snapshot of the step graph.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VersionView {
    /// Always `"sequence_version"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SequenceVersionId,
    /// The campaign.
    #[schema(value_type = String, format = Uuid)]
    pub campaign_id: CampaignId,
    /// 1-based, unique per campaign.
    pub version_no: i32,
    /// `draft` | `published` | `superseded`.
    pub status: String,
    /// sha256 of the canonical serialisation of the steps and variants, hex.
    /// `null` on a draft that has never been hashed.
    pub content_hash: Option<String>,
    /// The version this was branched from.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub parent_version_id: Option<SequenceVersionId>,
    /// Operator notes.
    pub notes: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Published.
    pub published_at: Option<DateTime<Utc>>,
    /// Superseded by a later publish.
    pub superseded_at: Option<DateTime<Utc>>,
}

impl From<&repo::SequenceVersionRow> for VersionView {
    fn from(row: &repo::SequenceVersionRow) -> Self {
        Self {
            object: "sequence_version",
            id: row.id,
            campaign_id: row.campaign_id,
            version_no: row.version_no,
            status: row.status.clone(),
            content_hash: row.content_hash.as_deref().map(hex),
            parent_version_id: row.parent_version_id,
            notes: row.notes.clone(),
            created_at: row.created_at,
            published_at: row.published_at,
            superseded_at: row.superseded_at,
        }
    }
}

/// One track: the main spine, a conditional branch, or a sub-sequence's body.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TrackView {
    /// Always `"sequence_track"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: TrackId,
    /// `main` | `branch` | `subsequence`.
    pub kind: String,
    /// Unique within the version.
    pub name: String,
    /// The track a branch forked from.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub parent_track_id: Option<TrackId>,
    /// 0 for a root, 1–3 for a branch.
    pub depth: i16,
    /// Order among siblings.
    pub position: i16,
    /// `rejoin_main` | `terminate`.
    pub on_complete: String,
    /// The sub-sequence this track carries.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub subsequence_id: Option<SubsequenceId>,
}

impl From<&repo::SequenceTrackRow> for TrackView {
    fn from(row: &repo::SequenceTrackRow) -> Self {
        Self {
            object: "sequence_track",
            id: row.id,
            kind: row.kind.clone(),
            name: row.name.clone(),
            parent_track_id: row.parent_track_id,
            depth: row.depth,
            position: row.position,
            on_complete: row.on_complete.clone(),
            subsequence_id: row.subsequence_id,
        }
    }
}

/// One step of one track.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StepView {
    /// Always `"sequence_step"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SequenceStepId,
    /// The version.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_version_id: SequenceVersionId,
    /// The track.
    #[schema(value_type = String, format = Uuid)]
    pub track_id: TrackId,
    /// 1-based within the track.
    pub position: i16,
    /// `email` | `manual_task` | `branch` | `wait` | `update` | `webhook` |
    /// `goal` | `exit`.
    pub r#type: String,
    /// A disabled step is skipped, not deleted.
    pub enabled: bool,
    /// Days on the edge into this step.
    pub delay_days: i32,
    /// Additional hours.
    pub delay_hours: i32,
    /// Additional minutes.
    pub delay_minutes: i32,
    /// The whole delay, in minutes — the number the scheduler actually uses.
    pub delay_minutes_total: i64,
    /// `sending_days` | `calendar_days`. `sending_days` is the honest unit:
    /// "3 days" means three days this campaign can actually send.
    pub delay_day_basis: String,
    /// The earlier step this one threads under.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub thread_under_step_id: Option<SequenceStepId>,
    /// Task title, for `manual_task`.
    pub task_title: Option<String>,
    /// Task body.
    pub task_instructions: Option<String>,
    /// `call` | `linkedin` | `sms` | `other`.
    pub task_channel: Option<String>,
    /// Days until the task is due.
    pub task_due_in_days: Option<i32>,
    /// `campaign_owner` | `lead_owner` | `round_robin`.
    pub task_assignee_strategy: Option<String>,
    /// Days before an untouched task stops holding the lead.
    pub task_timeout_days: i32,
    /// `all` | `any` across condition groups.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub branch_true_track_id: Option<TrackId>,
    /// `continue` | `exit` for a lead that does not match.
    pub branch_on_unmatched: String,
    /// The label a `goal` step applies.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub goal_lead_label_id: Option<LeadLabelId>,
    /// Whether reaching the goal ends the sequence for that lead.
    pub goal_exits_lead: bool,
    /// Free text on an `exit` step.
    pub exit_reason: Option<String>,
    /// Target of a `webhook` step.
    pub webhook_url: Option<String>,
    /// Present when `?expand=variants`.
    pub variants: Option<Vec<VariantView>>,
}

impl From<&repo::SequenceStepRow> for StepView {
    fn from(row: &repo::SequenceStepRow) -> Self {
        Self {
            object: "sequence_step",
            id: row.id,
            sequence_version_id: row.sequence_version_id,
            track_id: row.track_id,
            position: row.position,
            r#type: row.kind.clone(),
            enabled: row.enabled,
            delay_days: row.delay_days,
            delay_hours: row.delay_hours,
            delay_minutes: row.delay_minutes,
            delay_minutes_total: row.delay_minutes_total(),
            delay_day_basis: row.delay_day_basis.clone(),
            thread_under_step_id: row.thread_under_step_id,
            task_title: row.task_title.clone(),
            task_instructions: row.task_instructions.clone(),
            task_channel: row.task_channel.clone(),
            task_due_in_days: row.task_due_in_days,
            task_assignee_strategy: row.task_assignee_strategy.clone(),
            task_timeout_days: row.task_timeout_days,
            branch_combinator: row.branch_combinator.clone(),
            branch_true_track_id: row.branch_true_track_id,
            branch_on_unmatched: row.branch_on_unmatched.clone(),
            goal_lead_label_id: row.goal_lead_label_id,
            goal_exits_lead: row.goal_exits_lead,
            exit_reason: row.exit_reason.clone(),
            webhook_url: row.webhook_url.clone(),
            variants: None,
        }
    }
}

/// One A/Z variant of a step.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VariantView {
    /// Always `"sequence_variant"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SequenceVariantId,
    /// The step.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_step_id: SequenceStepId,
    /// A single upper-case letter, assigned rather than chosen.
    pub label: String,
    /// Single-line. CR and LF are stripped before it is stored, so a
    /// personalisation field can never open a second header.
    pub subject: Option<String>,
    /// HTML body.
    pub body_html: Option<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// Preview text.
    pub preheader: Option<String>,
    /// Operator switch.
    pub enabled: bool,
    /// Relative share of the split, 0–100.
    pub weight: i16,
    /// sha256 of this variant's copy, hex.
    pub content_hash: Option<String>,
    /// Cohort marker: results before this instant are not comparable.
    pub entered_at: DateTime<Utc>,
    /// When it was paused.
    pub paused_at: Option<DateTime<Utc>>,
    /// Whether the pause came from an automatic promotion rather than a person.
    pub paused_by_promotion: bool,
    /// Whether it can be drawn right now.
    pub drawable: bool,
}

impl From<&repo::SequenceVariantRow> for VariantView {
    fn from(row: &repo::SequenceVariantRow) -> Self {
        Self {
            object: "sequence_variant",
            id: row.id,
            sequence_step_id: row.sequence_step_id,
            label: row.label.clone(),
            subject: row.subject.clone(),
            body_html: row.body_html.clone(),
            body_text: row.body_text.clone(),
            preheader: row.preheader.clone(),
            enabled: row.enabled,
            weight: row.weight,
            content_hash: row.content_hash.as_deref().map(hex),
            entered_at: row.entered_at,
            paused_at: row.paused_at,
            paused_by_promotion: row.paused_by_promotion,
            drawable: row.is_drawable(),
        }
    }
}

/// One merge tag, as it was captured when the copy was saved.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VariableView {
    /// Always `"sequence_variable"`.
    pub object: &'static str,
    /// The variant it appears in.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_variant_id: SequenceVariantId,
    /// `first_name`, `company_name`, …
    pub variable_key: String,
    /// `builtin` | `custom_field` | `system`.
    pub source: String,
    /// The custom field, for `custom_field`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub custom_field_id: Option<CustomFieldId>,
    /// Ordered exactly as authored; the last element is the literal.
    pub fallback_chain: Vec<String>,
    /// `fallback_text` | `drop_sentence` | `hold_lead` | `none`.
    ///
    /// `none` is the state pre-flight refuses to launch on: it means a lead
    /// with no value has no answer, which is how `Hi ,` reaches a prospect.
    pub resolution: String,
    /// `title` | `upper` | `lower` | `trim`.
    pub transform: Option<String>,
    /// Which slots it appears in.
    pub slots: Vec<String>,
    /// How many times.
    pub occurrences: i16,
    /// Whether a lead missing this value has an answer.
    pub resolved: bool,
}

impl From<&repo::SequenceVariableRow> for VariableView {
    fn from(row: &repo::SequenceVariableRow) -> Self {
        Self {
            object: "sequence_variable",
            sequence_variant_id: row.sequence_variant_id,
            variable_key: row.variable_key.clone(),
            source: row.source.clone(),
            custom_field_id: row.custom_field_id,
            fallback_chain: row.fallback_chain.clone(),
            resolution: row.resolution.clone(),
            transform: row.transform.clone(),
            slots: row.slots.clone(),
            occurrences: row.occurrences,
            resolved: row.has_resolution(),
        }
    }
}

/// One predicate of a branch step's condition builder.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ConditionView {
    /// Rows sharing a group combine with `group_combinator`; groups combine
    /// with the step's `branch_combinator`.
    pub group_no: i16,
    /// `all` | `any` within the group.
    pub group_combinator: String,
    /// Order within the group.
    pub position: i16,
    /// From the closed catalogue in `0101_sequence.sql`.
    pub predicate: String,
    /// `is` | `contains` | `gt` | …
    pub operator: String,
    /// Invert the whole predicate.
    #[serde(default)]
    pub negate: bool,
    /// The reply label, for `reply_classified`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_label_id: Option<LeadLabelId>,
    /// The custom field, for `lead_field`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub custom_field_id: Option<CustomFieldId>,
    /// A built-in field key, for `lead_field`.
    pub field_key: Option<String>,
    /// The tag, for `has_tag`.
    pub tag: Option<String>,
    /// Scalar comparand.
    pub value_text: Option<String>,
    /// List comparand, and the phrase list for `reply_contains`.
    pub value_list: Option<Vec<String>>,
    /// `exact` | `contains`.
    #[serde(default = "exact")]
    pub match_mode: String,
    /// Case sensitivity of the text comparison.
    #[serde(default)]
    pub case_sensitive: bool,
    /// The bounce class, for `bounced`.
    pub bounce_class: Option<String>,
    /// The day count, for `days_elapsed`.
    pub days: Option<i32>,
}

fn exact() -> String {
    "exact".to_owned()
}

impl From<&repo::BranchConditionRow> for ConditionView {
    fn from(row: &repo::BranchConditionRow) -> Self {
        Self {
            group_no: row.group_no,
            group_combinator: row.group_combinator.clone(),
            position: row.position,
            predicate: row.predicate.clone(),
            operator: row.operator.clone(),
            negate: row.negate,
            lead_label_id: row.lead_label_id,
            custom_field_id: row.custom_field_id,
            field_key: row.field_key.clone(),
            tag: row.tag.clone(),
            value_text: row.value_text.clone(),
            value_list: row.value_list.clone(),
            match_mode: row.match_mode.clone(),
            case_sensitive: row.case_sensitive,
            bounce_class: row.bounce_class.clone(),
            days: row.days,
        }
    }
}

impl ConditionView {
    fn to_row(&self, step: SequenceStepId) -> repo::BranchConditionRow {
        repo::BranchConditionRow {
            sequence_step_id: step,
            group_no: self.group_no,
            group_combinator: self.group_combinator.clone(),
            position: self.position,
            predicate: self.predicate.clone(),
            operator: self.operator.clone(),
            negate: self.negate,
            lead_label_id: self.lead_label_id,
            custom_field_id: self.custom_field_id,
            field_key: self.field_key.clone(),
            tag: self.tag.clone(),
            value_text: self.value_text.clone(),
            value_list: self.value_list.clone(),
            match_mode: self.match_mode.clone(),
            case_sensitive: self.case_sensitive,
            bounce_class: self.bounce_class.clone(),
            days: self.days,
        }
    }
}

/// A sub-sequence: a separate step list attached to a launched campaign.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SubsequenceView {
    /// Always `"subsequence"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SubsequenceId,
    /// The campaign.
    #[schema(value_type = String, format = Uuid)]
    pub campaign_id: CampaignId,
    /// Display name.
    pub name: String,
    /// `draft` | `active` | `paused` | `completed`.
    pub status: String,
    /// `inherit` | `custom` | `none`.
    pub daily_limit_mode: String,
    /// The custom ceiling.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling.
    ///
    /// Named for what it does. SPEC.md §7.13 bans "account", so design-api.md's
    /// `ignore_account_daily_limits` is this field.
    pub ignore_mailbox_daily_limits: bool,
    /// Re-activate when a newly qualifying lead appears.
    pub auto_resume_on_new_match: bool,
    /// `never` | `after_cooldown` | `always`.
    pub re_entry_policy: String,
    /// The cooldown, for `after_cooldown`.
    pub re_entry_cooldown_days: Option<i32>,
    /// Its triggers, when they were read.
    pub triggers: Option<Vec<TriggerView>>,
}

impl From<&repo::SubsequenceRow> for SubsequenceView {
    fn from(row: &repo::SubsequenceRow) -> Self {
        Self {
            object: "subsequence",
            id: row.id,
            campaign_id: row.campaign_id,
            name: row.name.clone(),
            status: row.status.clone(),
            daily_limit_mode: row.daily_limit_mode.clone(),
            daily_limit: row.daily_limit,
            ignore_mailbox_daily_limits: row.ignore_mailbox_daily_limits,
            auto_resume_on_new_match: row.auto_resume_on_new_match,
            re_entry_policy: row.re_entry_policy.clone(),
            re_entry_cooldown_days: row.re_entry_cooldown_days,
            triggers: None,
        }
    }
}

/// One rule that moves a lead into a sub-sequence.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct TriggerView {
    /// `lead_label` | `activity` | `reply_phrase`.
    pub r#type: String,
    /// The reply label, for `lead_label`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_label_id: Option<LeadLabelId>,
    /// `link_clicked` | `email_opened` | `completed_without_reply`.
    pub activity_event: Option<String>,
    /// The phrases, for `reply_phrase`.
    pub phrases: Option<Vec<String>>,
    /// `exact` | `contains`.
    ///
    /// `exact` by default, and deliberately: `contains` makes "not interested"
    /// match a rule written for "interested".
    #[serde(default = "exact")]
    pub match_mode: String,
    /// Case sensitivity.
    #[serde(default)]
    pub case_sensitive: bool,
}

impl From<&repo::SubsequenceTriggerRow> for TriggerView {
    fn from(row: &repo::SubsequenceTriggerRow) -> Self {
        Self {
            r#type: row.kind.clone(),
            lead_label_id: row.lead_label_id,
            activity_event: row.activity_event.clone(),
            phrases: row.phrases.clone(),
            match_mode: row.match_mode.clone(),
            case_sensitive: row.case_sensitive,
        }
    }
}

impl TriggerView {
    fn to_row(&self, subsequence: SubsequenceId, position: i16) -> repo::SubsequenceTriggerRow {
        repo::SubsequenceTriggerRow {
            subsequence_id: subsequence,
            position,
            kind: self.r#type.clone(),
            lead_label_id: self.lead_label_id,
            activity_event: self.activity_event.clone(),
            phrases: self.phrases.clone(),
            match_mode: self.match_mode.clone(),
            case_sensitive: self.case_sensitive,
        }
    }

    fn check(&self, index: usize, errors: &mut ValidationErrors) {
        let pointer = format!("/triggers/{index}");
        match self.r#type.as_str() {
            "lead_label" => {
                if self.lead_label_id.is_none() {
                    errors.push(FieldError::new(
                        pointer,
                        "required",
                        "a lead_label trigger needs the label it watches",
                    ));
                }
            }
            "activity" => {
                if !matches!(
                    self.activity_event.as_deref(),
                    Some("link_clicked" | "email_opened" | "completed_without_reply")
                ) {
                    errors.push(FieldError::new(
                        pointer,
                        "invalid_enum_value",
                        "one of link_clicked, email_opened, completed_without_reply",
                    ));
                }
            }
            "reply_phrase" => {
                let count = self.phrases.as_ref().map_or(0, Vec::len);
                if !(1..=100).contains(&count) {
                    errors.push(FieldError::new(
                        pointer,
                        "out_of_range",
                        "a reply_phrase trigger needs 1–100 phrases",
                    ));
                }
            }
            _ => errors.push(FieldError::new(
                pointer,
                "invalid_enum_value",
                "one of lead_label, activity, reply_phrase",
            )),
        }
        if !matches!(self.match_mode.as_str(), "exact" | "contains") {
            errors.push(FieldError::new(
                format!("/triggers/{index}/match_mode"),
                "invalid_enum_value",
                "one of exact, contains",
            ));
        }
    }
}

/// Coverage of one merge tag across the campaign's audience.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CoverageView {
    /// Always `"variable_coverage"`.
    pub object: &'static str,
    /// The merge tag.
    pub variable_key: String,
    /// Leads in the audience when this was computed.
    pub leads_total: i64,
    /// Leads with a value.
    pub leads_covered: i64,
    /// Leads without one. **This is the number that stops a launch.**
    pub leads_missing: i64,
    /// `leads_covered / leads_total`, 1.0 for an empty audience.
    pub coverage_rate: f64,
    /// The audience revision it was computed against.
    pub audience_revision: i64,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
    /// True when the audience has moved since. A stale figure is labelled
    /// rather than hidden — presenting it as current would be the lie.
    pub stale: bool,
    /// Whether a lead missing this value has an answer at all.
    pub resolved: bool,
}

impl From<&Coverage> for CoverageView {
    fn from(entry: &Coverage) -> Self {
        Self {
            object: "variable_coverage",
            variable_key: entry.row.variable_key.clone(),
            leads_total: entry.row.leads_total,
            leads_covered: entry.row.leads_covered,
            leads_missing: entry.row.leads_missing,
            coverage_rate: entry.row.coverage_rate,
            audience_revision: entry.row.audience_revision,
            computed_at: entry.row.computed_at,
            stale: entry.stale,
            resolved: entry.resolved,
        }
    }
}

/// One lead with no value for a variable.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MissingLeadView {
    /// Always `"lead"`.
    pub object: &'static str,
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub id: LeadId,
    /// Its address — how an operator recognises it.
    pub email: Option<String>,
    /// Its name, when there is one.
    pub full_name: Option<String>,
    /// Where in the campaign it stands.
    pub campaign_state: String,
}

impl From<&MissingValueRow> for MissingLeadView {
    fn from(row: &MissingValueRow) -> Self {
        Self {
            object: "lead",
            id: row.lead_id,
            email: row.email.clone(),
            full_name: row.full_name.clone(),
            campaign_state: row.state.clone(),
        }
    }
}

/// One variant assignment, with every input the draw used.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AssignmentView {
    /// Always `"variant_assignment"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: VariantAssignmentId,
    /// The step.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_step_id: SequenceStepId,
    /// The variant drawn.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_variant_id: SequenceVariantId,
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// The letter.
    pub variant_label: String,
    /// `deterministic_hash` | `sticky_letter` | `daily_balance` |
    /// `manual_override` | `promotion_override` | `holdout`.
    pub method: String,
    /// The salt that was in force.
    pub assignment_salt: String,
    /// The digest, hex. With the salt and the method, this replays the draw.
    pub assignment_hash: String,
    /// The 0–999,999 bucket the digest produced.
    pub bucket: i32,
    /// Who decided, for a manual override.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub decided_by_user_id: Option<UserId>,
    /// Why, when somebody said.
    pub note: Option<String>,
    /// When.
    pub assigned_at: DateTime<Utc>,
    /// When a later assignment replaced it. `null` on the live row.
    pub superseded_at: Option<DateTime<Utc>>,
}

impl From<&AssignmentAuditRow> for AssignmentView {
    fn from(row: &AssignmentAuditRow) -> Self {
        Self {
            object: "variant_assignment",
            id: row.id,
            sequence_step_id: row.sequence_step_id,
            sequence_variant_id: row.sequence_variant_id,
            lead_id: row.lead_id,
            variant_label: row.variant_label.clone(),
            method: row.method.clone(),
            assignment_salt: row.assignment_salt.clone(),
            assignment_hash: hex(&row.assignment_hash),
            bucket: row.bucket,
            decided_by_user_id: row.decided_by_user_id,
            note: row.note.clone(),
            assigned_at: row.assigned_at,
            superseded_at: row.superseded_at,
        }
    }
}

/// One candidate in a split, with the share it holds.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CandidateView {
    /// The variant.
    #[schema(value_type = String, format = Uuid)]
    pub id: SequenceVariantId,
    /// Its letter.
    pub label: String,
    /// Its relative share.
    pub weight: u32,
}

/// The draw, reproduced without writing anything.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ExplanationView {
    /// Always `"variant_assignment_explanation"`.
    pub object: &'static str,
    /// The variant this lead would draw.
    #[schema(value_type = String, format = Uuid)]
    pub sequence_variant_id: SequenceVariantId,
    /// Its letter.
    pub variant_label: String,
    /// How the outcome was decided.
    pub method: String,
    /// The digest, hex.
    pub assignment_hash: String,
    /// The bucket it produced, 0–999,999.
    pub bucket: u32,
    /// The salt in force.
    pub assignment_salt: String,
    /// `consistent_letter` | `independent_per_step`.
    pub assignment_mode: String,
    /// The letter this lead already holds elsewhere in the campaign, when one
    /// decided the outcome.
    pub sticky_label: Option<String>,
    /// The candidates that were in the draw.
    pub candidates: Vec<CandidateView>,
    /// The assignment already on file, when there is one. A difference between
    /// this and `sequence_variant_id` means something overrode the hash — and
    /// the stored row says what.
    pub current: Option<AssignmentView>,
}

impl From<&AssignmentExplanation> for ExplanationView {
    fn from(explanation: &AssignmentExplanation) -> Self {
        Self {
            object: "variant_assignment_explanation",
            sequence_variant_id: explanation.variant_id,
            variant_label: explanation.label.clone(),
            method: explanation.method.to_owned(),
            assignment_hash: hex(&explanation.digest),
            bucket: explanation.bucket,
            assignment_salt: explanation.salt.clone(),
            assignment_mode: explanation.mode.clone(),
            sticky_label: explanation.sticky_label.clone(),
            candidates: explanation
                .candidates
                .iter()
                .map(|candidate| CandidateView {
                    id: candidate.id,
                    label: candidate.label.clone(),
                    weight: candidate.weight,
                })
                .collect(),
            current: explanation.existing.as_ref().map(AssignmentView::from),
        }
    }
}

/// A whole version, as the editor loads it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SequenceView {
    /// Always `"sequence"`.
    pub object: &'static str,
    /// The version this graph belongs to.
    pub version: VersionView,
    /// The tracks.
    pub tracks: Vec<TrackView>,
    /// The steps, each carrying its variants.
    pub steps: Vec<StepView>,
    /// Every merge tag captured against the version.
    pub variables: Vec<VariableView>,
    /// The content hash, hex. **The one hashing scheme for a sequence's
    /// content** — a clearance binds to this value.
    pub content_hash: String,
    /// True when the hash was computed from the current rows rather than read
    /// from a published version. Comparing a draft's computed hash against the
    /// live version's stored one is how "has this diverged" is answered.
    pub content_hash_is_computed: bool,
    /// The variables that still have no answer for a lead with no value.
    /// Non-empty means pre-flight will block a launch.
    pub unresolved_variables: Vec<String>,
}

impl From<&SequenceGraph> for SequenceView {
    fn from(graph: &SequenceGraph) -> Self {
        let mut steps: Vec<StepView> = graph.steps.iter().map(StepView::from).collect();
        for step in &mut steps {
            step.variants = Some(
                graph
                    .variants
                    .iter()
                    .filter(|variant| variant.sequence_step_id == step.id)
                    .map(VariantView::from)
                    .collect(),
            );
        }
        let mut unresolved: Vec<String> = graph
            .variables
            .iter()
            .filter(|variable| !variable.has_resolution())
            .map(|variable| variable.variable_key.clone())
            .collect();
        unresolved.sort_unstable();
        unresolved.dedup();

        Self {
            object: "sequence",
            version: VersionView::from(&graph.version),
            tracks: graph.tracks.iter().map(TrackView::from).collect(),
            steps,
            variables: graph.variables.iter().map(VariableView::from).collect(),
            content_hash: hex(&graph.content_hash),
            content_hash_is_computed: graph.content_hash_is_computed,
            unresolved_variables: unresolved,
        }
    }
}

/// A bounded list. Used where the schema itself caps the row count — 26
/// variants per step, 200 steps per track, 500 tracks per version — so a cursor
/// would be ceremony around a set that cannot grow.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BoundedList<T> {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<T>,
    /// Always `false`: the set is bounded by the schema.
    pub has_more: bool,
}

impl<T> BoundedList<T> {
    fn new(data: Vec<T>) -> Self {
        Self {
            object: "list",
            data,
            has_more: false,
        }
    }
}

/// Lower-case hex. Hashes travel as text because JSON has no byte string, and
/// hex rather than base64 so it matches what the schema's `bytea` prints.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        use std::fmt::Write as _;
        // The write cannot fail on a `String`; the result is discarded rather
        // than unwrapped so a formatting change can never take the process down
        // on the way out of a handler.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ═════════════════════════════════════════════════════════════════════════════
// Shared helpers
// ═════════════════════════════════════════════════════════════════════════════

/// The acting user, when a human is acting.
fn actor_of(scoped: &Scoped) -> Option<UserId> {
    match scoped.principal() {
        tp_app::services::identity::Principal::Session(session) => Some(session.user_id),
        tp_app::services::identity::Principal::ApiKey(_) => None,
    }
}

fn campaign_of(value: &str) -> Result<CampaignId, ApiError> {
    CampaignId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn step_of(value: &str) -> Result<SequenceStepId, ApiError> {
    SequenceStepId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn variant_of(value: &str) -> Result<SequenceVariantId, ApiError> {
    SequenceVariantId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn version_of(value: &str) -> Result<SequenceVersionId, ApiError> {
    SequenceVersionId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn subsequence_of(value: &str) -> Result<SubsequenceId, ApiError> {
    SubsequenceId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

fn lead_of(value: &str) -> Result<LeadId, ApiError> {
    LeadId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
}

/// The `ETag` for a row version: a strong validator, quoted per RFC 9110.
fn etag(row_version: i32) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{row_version}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
}

/// What the client's `If-Match` header asked for.
///
/// Three states rather than `Option<Option<i32>>`, because they are three
/// different requests and the middle one is easy to read as the outer one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Precondition {
    /// No header. On an active campaign this is `428`.
    Absent,
    /// `If-Match: *` — "any current representation". RFC 9110 §13.1.1: the
    /// client asserted the resource exists, not which revision it read. It
    /// satisfies the `428` and pins no version.
    Any,
    /// A validator this API issued.
    Version(i32),
}

impl Precondition {
    /// The version to compare against, when one was named.
    const fn version(self) -> Option<i32> {
        match self {
            Self::Version(value) => Some(value),
            Self::Absent | Self::Any => None,
        }
    }

    const fn is_present(self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// Read `If-Match`, if the client sent one.
fn if_match(headers: &HeaderMap) -> Result<Precondition, ApiError> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(Precondition::Absent);
    };
    let text = value
        .to_str()
        .map_err(|_| ApiError::with_detail(ErrorCode::ValidationFailed, "If-Match must be ASCII"))?
        .trim();
    if text == "*" {
        return Ok(Precondition::Any);
    }
    let inner = text
        .trim_start_matches("W/")
        .trim_matches('"')
        .trim()
        .to_owned();
    inner
        .parse::<i32>()
        .map(Precondition::Version)
        .map_err(|_| {
            ApiError::with_detail(
                ErrorCode::ValidationFailed,
                "If-Match must be an ETag this API issued, e.g. `\"7\"`",
            )
        })
}

/// Resolve the precondition for a step or variant edit.
///
/// design-api.md §1.7: `If-Match` is **required** on a `sequence_step` or
/// `sequence_variant` of an **active** campaign, and its absence is `428`. On a
/// draft campaign a supplied header is still honoured — a client that opts into
/// safety gets it.
async fn precondition(
    state: &AppState,
    scoped: &ScopedGuarded,
    campaign: CampaignId,
    headers: &HeaderMap,
) -> Result<Option<i32>, ApiError> {
    let supplied = if_match(headers)?;
    if supplied.is_present() {
        return Ok(supplied.version());
    }
    let row = tp_app::services::campaign::CampaignService::new(state.ctx.clone())
        .get(&scoped.tenant, campaign)
        .await
        .map_err(ApiError::from)?;
    if row.status == "active" {
        return Err(ApiError::with_detail(
            ErrorCode::PreconditionRequired,
            "this campaign is active, so editing a step or a variant requires the If-Match \
             header from your last read. Two people editing live copy without it is how one \
             of them loses their work silently.",
        ));
    }
    Ok(None)
}

/// Run an `Idem: yes` mutation: under the claim when a key was offered, plainly
/// when it was not.
async fn maybe_idempotent<F, Fut>(
    state: &AppState,
    scoped: &ScopedGuarded,
    plan: Option<Plan>,
    status: StatusCode,
    work: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = Result<serde_json::Value, ApiError>> + Send,
{
    let workspace = scoped.tenant.workspace_id;
    match plan {
        // `run_scoped` rather than `run`: every service call below opens its
        // own transaction, and holding the claim's connection across it would
        // spend two pool connections per in-flight request.
        Some(plan) => {
            plan.run_scoped(
                state.ctx.pool(),
                &scoped.tenant.scope,
                workspace,
                move || async move { work().await.map(|body| (status, body)) },
            )
            .await
        }
        None => Ok((status, Json(work().await?)).into_response()),
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
}

fn service(state: &AppState) -> SequenceService {
    SequenceService::new(state.ctx.clone())
}

/// The version a request is about: the one named, else the open draft.
async fn resolve_version(
    state: &AppState,
    scoped: &Scoped,
    campaign: CampaignId,
    requested: Option<&str>,
) -> Result<SequenceVersionId, ApiError> {
    match requested {
        Some(value) => Ok(service(state)
            .version(
                &scoped.tenant.scope,
                scoped.tenant.workspace_id,
                campaign,
                version_of(value)?,
            )
            .await?
            .id),
        None => Ok(service(state)
            .graph(
                &scoped.tenant.scope,
                scoped.tenant.workspace_id,
                campaign,
                None,
            )
            .await?
            .version
            .id),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The sequence, and its versions
// ═════════════════════════════════════════════════════════════════════════════

/// `?version_id=` selects a specific version; the default is the open draft, or
/// what is live when there is no draft.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct VersionQuery {
    /// The version to read.
    pub version_id: Option<String>,
}

/// The whole step graph of one version.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        VersionQuery,
    ),
    responses(
        (status = 200, description = "The sequence", body = SequenceView),
        (status = 404, description = "No such campaign, or it has no sequence yet"),
    ),
)]
async fn get_sequence(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<SequenceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = query.version_id.as_deref().map(version_of).transpose()?;
    let graph = service(&state)
        .graph(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            version,
        )
        .await?;
    Ok(Json(SequenceView::from(&graph)))
}

/// The only sort a version listing accepts, so a cursor cannot be replayed
/// against a different ordering.
const VERSION_SORT: &str = "version_no";

/// Every version of a campaign's sequence, newest first.
///
/// Keyset-paginated on `version_no`, which is unique per campaign and is the
/// order the list is read in.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/versions",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "A page of versions"),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn list_versions(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    pagination: Pagination,
) -> Result<Json<ListResponse<VersionView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let fingerprint = filter_fingerprint(&[("campaign_id", campaign_id.as_str())]);
    let sort = pagination.sort_key(&[VERSION_SORT], VERSION_SORT)?;
    let cursor = pagination.cursor(sort, &fingerprint)?;

    let rows = service(&state)
        .versions(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            i64::from(pagination.limit).saturating_add(1).max(2),
        )
        .await?;

    // `list_versions` returns the newest first and a campaign holds few
    // versions, so the cursor filters the already-read page rather than issuing
    // a second query against a set that fits in one.
    let after = cursor
        .as_ref()
        .and_then(|cursor| cursor.keys.first())
        .and_then(serde_json::Value::as_i64);
    let views: Vec<VersionView> = rows
        .iter()
        .filter(|row| after.is_none_or(|floor| i64::from(row.version_no) < floor))
        .map(VersionView::from)
        .collect();
    Ok(Json(pagination.into_page(
        views,
        VERSION_SORT,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::from(view.version_no)],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// `POST /campaigns/{id}/sequence/versions`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateVersionRequest {
    /// The version to branch from. Defaults to what is live.
    pub parent_version_id: Option<String>,
}

impl Validate for CreateVersionRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Open a new draft.
///
/// The draft is branched from the version given (or from what is live) and
/// **carries its tracks, steps and variants forward**, so "open a draft" means
/// "edit a copy of what is running" rather than "start from nothing". A campaign
/// may hold exactly one open draft; a second concurrent call is a `409`.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/sequence/versions",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = CreateVersionRequest,
    responses(
        (status = 201, description = "Opened", body = VersionView),
        (status = 404, description = "No such campaign"),
        (status = 409, description = "A draft is already open"),
    ),
)]
async fn create_version(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateVersionRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let parent = body
        .parent_version_id
        .as_deref()
        .map(version_of)
        .transpose()?;
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let row = SequenceService::new(ctx)
                .open_draft(&scope, workspace, campaign, parent, actor)
                .await?;
            to_value(&VersionView::from(&row))
        },
    )
    .await
}

/// One version.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/versions/{version_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("version_id" = String, Path, description = "The version"),
    ),
    responses(
        (status = 200, description = "The version", body = VersionView),
        (status = 404, description = "No such version in this campaign"),
    ),
)]
async fn get_version(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, version_id)): Path<(String, String)>,
) -> Result<Json<VersionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let row = service(&state)
        .version(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            version_of(&version_id)?,
        )
        .await?;
    Ok(Json(VersionView::from(&row)))
}

// ═════════════════════════════════════════════════════════════════════════════
// Tracks — branching and sub-sequence bodies
// ═════════════════════════════════════════════════════════════════════════════

/// The tracks of a version.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/tracks",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        VersionQuery,
    ),
    responses(
        (status = 200, description = "The tracks", body = BoundedList<TrackView>),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn list_tracks(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<BoundedList<TrackView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = resolve_version(&state, &scoped, campaign, query.version_id.as_deref()).await?;
    let rows = service(&state)
        .tracks(&scoped.tenant.scope, scoped.tenant.workspace_id, version)
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(TrackView::from).collect(),
    )))
}

/// `POST /campaigns/{id}/sequence/tracks`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateTrackRequest {
    /// `branch` | `subsequence`.
    pub r#type: String,
    /// Unique within the version, 1–80 characters.
    pub name: String,
    /// The track a branch forks from. Required for `branch`.
    pub parent_track_id: Option<String>,
    /// `rejoin_main` | `terminate`. Only a branch may rejoin.
    #[serde(default = "terminate")]
    pub on_complete: String,
    /// The sub-sequence, for `subsequence`.
    pub subsequence_id: Option<String>,
}

fn terminate() -> String {
    "terminate".to_owned()
}

impl Validate for CreateTrackRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if !matches!(self.r#type.as_str(), "branch" | "subsequence") {
            errors.push(FieldError::new(
                "/type",
                "invalid_enum_value",
                "one of branch, subsequence. The `main` track is created with the version.",
            ));
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 80 {
            errors.push(FieldError::new("/name", "out_of_range", "1–80 characters"));
        }
        if self.r#type == "branch" && self.parent_track_id.is_none() {
            errors.push(FieldError::new(
                "/parent_track_id",
                "required",
                "a branch forks from a track, so it needs one",
            ));
        }
        if self.r#type == "subsequence" && self.subsequence_id.is_none() {
            errors.push(FieldError::new(
                "/subsequence_id",
                "required",
                "a subsequence track carries a sub-sequence, so it needs one",
            ));
        }
        if !matches!(self.on_complete.as_str(), "rejoin_main" | "terminate") {
            errors.push(FieldError::new(
                "/on_complete",
                "invalid_enum_value",
                "one of rejoin_main, terminate",
            ));
        }
        if self.r#type != "branch" && self.on_complete == "rejoin_main" {
            errors.push(FieldError::new(
                "/on_complete",
                "invalid",
                "only a branch can rejoin the main spine",
            ));
        }
        errors.into_result()
    }
}

/// Add a branch or a sub-sequence body to the open draft.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/sequence/tracks",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = CreateTrackRequest,
    responses(
        (status = 201, description = "Created", body = TrackView),
        (status = 404, description = "No such campaign"),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn create_track(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateTrackRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let request = NewTrack {
        kind: body.r#type.clone(),
        name: body.name.clone(),
        parent_track_id: body
            .parent_track_id
            .as_deref()
            .map(|value| TrackId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
            .transpose()?,
        on_complete: body.on_complete.clone(),
        subsequence_id: body
            .subsequence_id
            .as_deref()
            .map(subsequence_of)
            .transpose()?,
    };
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let row = SequenceService::new(ctx)
                .create_track(&scope, workspace, campaign, request, actor)
                .await?;
            to_value(&TrackView::from(&row))
        },
    )
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// Steps
// ═════════════════════════════════════════════════════════════════════════════

/// `GET /campaigns/{id}/steps` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListStepsQuery {
    /// The version. Defaults to the open draft.
    pub version_id: Option<String>,
    /// Restrict to one track.
    pub track_id: Option<String>,
    /// `variants` to inline each step's variants.
    pub expand: Option<String>,
}

/// The steps of a version.
///
/// Not cursor-paginated: `sequence_step_position_range` caps a track at 200
/// steps and `sequence_track_position_range` caps a version at 500 tracks, so
/// the set is bounded by the schema rather than by the audience.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ListStepsQuery,
    ),
    responses(
        (status = 200, description = "The steps", body = BoundedList<StepView>),
        (status = 400, description = "Unknown expand path"),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn list_steps(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<ListStepsQuery>,
) -> Result<Json<BoundedList<StepView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let expand_variants = match query.expand.as_deref() {
        None => false,
        Some("variants") => true,
        Some(_) => return Err(ApiError::new(ErrorCode::InvalidExpand)),
    };
    let campaign = campaign_of(&campaign_id)?;
    let track = query
        .track_id
        .as_deref()
        .map(|value| TrackId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
        .transpose()?;
    let version = query.version_id.as_deref().map(version_of).transpose()?;

    let graph = service(&state)
        .graph(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            version,
        )
        .await?;
    let mut steps: Vec<StepView> = graph
        .steps
        .iter()
        .filter(|step| track.is_none_or(|id| step.track_id == id))
        .map(StepView::from)
        .collect();
    if expand_variants {
        for step in &mut steps {
            step.variants = Some(
                graph
                    .variants
                    .iter()
                    .filter(|variant| variant.sequence_step_id == step.id)
                    .map(VariantView::from)
                    .collect(),
            );
        }
    }
    Ok(Json(BoundedList::new(steps)))
}

/// The `manual_task` body of a step.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct TaskTemplate {
    /// What the person is being asked to do.
    pub title: String,
    /// Longer instructions.
    pub instructions: Option<String>,
    /// `call` | `linkedin` | `sms` | `other`.
    pub channel: String,
    /// Days until it is due.
    pub due_in_days: Option<i32>,
    /// `campaign_owner` | `lead_owner` | `round_robin`.
    pub assignee_strategy: Option<String>,
}

/// `POST /campaigns/{id}/steps`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateStepRequest {
    /// The track. Defaults to the main spine.
    pub track_id: Option<String>,
    /// `email` (default) | `manual_task` | `branch` | `wait` | `update` |
    /// `webhook` | `goal` | `exit`.
    #[serde(default = "email")]
    pub r#type: String,
    /// 0–365. **Step 1 is always 0** — a delay there postpones every launch by
    /// that much, silently.
    #[serde(default)]
    pub delay_days: i32,
    /// 0–23.
    #[serde(default)]
    pub delay_hours: i32,
    /// 0–59.
    #[serde(default)]
    pub delay_minutes: i32,
    /// `sending_days` (default) | `calendar_days`.
    #[serde(default = "sending_days")]
    pub delay_day_basis: String,
    /// The earlier step this one threads under, for a same-thread follow-up.
    pub thread_under_step_id: Option<String>,
    /// Required for `manual_task`.
    pub task_template: Option<TaskTemplate>,
    /// Days before an untouched task stops holding the lead. Default 3.
    #[serde(default = "three")]
    pub task_timeout_days: i32,
    /// `all` | `any`, for `branch`.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes, for `branch`.
    pub branch_true_track_id: Option<String>,
    /// `continue` (default) | `exit` for a lead that does not match.
    #[serde(default = "continue_")]
    pub branch_on_unmatched: String,
    /// The label a `goal` step applies.
    pub goal_lead_label_id: Option<String>,
    /// Whether reaching the goal ends the sequence. Default `true`.
    #[serde(default = "yes")]
    pub goal_exits_lead: bool,
    /// Free text on an `exit` step.
    pub exit_reason: Option<String>,
    /// Target of a `webhook` step.
    pub webhook_url: Option<String>,
    /// Variants to create with the step. The first one is `A`.
    #[serde(default)]
    pub variants: Vec<CreateVariantRequest>,
}

fn email() -> String {
    "email".to_owned()
}
fn sending_days() -> String {
    "sending_days".to_owned()
}
fn continue_() -> String {
    "continue".to_owned()
}
const fn three() -> i32 {
    3
}
const fn yes() -> bool {
    true
}

impl Validate for CreateStepRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if !(0..=365).contains(&self.delay_days) {
            errors.push(FieldError::new("/delay_days", "out_of_range", "0–365"));
        }
        if !(0..=23).contains(&self.delay_hours) {
            errors.push(FieldError::new("/delay_hours", "out_of_range", "0–23"));
        }
        if !(0..=59).contains(&self.delay_minutes) {
            errors.push(FieldError::new("/delay_minutes", "out_of_range", "0–59"));
        }
        if !(1..=90).contains(&self.task_timeout_days) {
            errors.push(FieldError::new(
                "/task_timeout_days",
                "out_of_range",
                "1–90",
            ));
        }
        if self.r#type != "email" && !self.variants.is_empty() {
            errors.push(FieldError::new(
                "/variants",
                "invalid",
                "only an email step sends a message, so only an email step has variants",
            ));
        }
        for (index, variant) in self.variants.iter().enumerate() {
            if let Err(error) = variant.validate() {
                for field in error.field_errors() {
                    let pointer = field.pointer.as_deref().unwrap_or_default();
                    errors.push(FieldError::new(
                        format!("/variants/{index}{pointer}"),
                        field.code,
                        field.detail.clone(),
                    ));
                }
            }
        }
        errors.into_result()
    }
}

/// Append a step to a track of the open draft.
///
/// The step lands on the campaign's draft; when the campaign is `active` and has
/// no draft, one is opened from the live version first. A lead already walking
/// the live version is unaffected until somebody publishes.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/steps",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = CreateStepRequest,
    responses(
        (status = 201, description = "Created", body = StepView),
        (status = 404, description = "No such campaign"),
        (status = 422, description = "A field failed validation, or a merge tag is unknown"),
    ),
)]
async fn create_step(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateStepRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let request = body.to_new_step()?;
    let variants: Vec<(VariantContent, Option<i16>)> = body
        .variants
        .iter()
        .map(|variant| (variant.to_content(), variant.weight))
        .collect();
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let service = SequenceService::new(ctx);
            let (row, created) = service
                .create_step(&scope, workspace, campaign, request, variants, actor)
                .await?;
            let mut view = StepView::from(&row);
            view.variants = Some(created.iter().map(VariantView::from).collect());
            to_value(&view)
        },
    )
    .await
}

impl CreateStepRequest {
    fn to_new_step(&self) -> Result<NewStep, ApiError> {
        let task = self.task_template.as_ref();
        Ok(NewStep {
            track_id: self
                .track_id
                .as_deref()
                .map(|value| TrackId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
                .transpose()?,
            kind: self.r#type.clone(),
            delay_days: self.delay_days,
            delay_hours: self.delay_hours,
            delay_minutes: self.delay_minutes,
            delay_day_basis: self.delay_day_basis.clone(),
            thread_under_step_id: self
                .thread_under_step_id
                .as_deref()
                .map(step_of)
                .transpose()?,
            task_title: task.map(|template| template.title.clone()),
            task_instructions: task.and_then(|template| template.instructions.clone()),
            task_channel: task.map(|template| template.channel.clone()),
            task_due_in_days: task.and_then(|template| template.due_in_days),
            task_assignee_strategy: task.and_then(|template| template.assignee_strategy.clone()),
            task_timeout_days: self.task_timeout_days,
            branch_combinator: self.branch_combinator.clone(),
            branch_true_track_id: self
                .branch_true_track_id
                .as_deref()
                .map(|value| TrackId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
                .transpose()?,
            branch_on_unmatched: self.branch_on_unmatched.clone(),
            goal_lead_label_id: self
                .goal_lead_label_id
                .as_deref()
                .map(|value| {
                    LeadLabelId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound))
                })
                .transpose()?,
            goal_exits_lead: self.goal_exits_lead,
            exit_reason: self.exit_reason.clone(),
            webhook_url: self.webhook_url.clone(),
        })
    }
}

/// One step, with its `ETag`.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    responses(
        (status = 200, description = "The step", body = StepView),
        (status = 404, description = "No such step"),
    ),
)]
async fn get_step(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    campaign_of(&campaign_id)?;
    let (row, version) = service(&state)
        .step(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            step_of(&step_id)?,
        )
        .await?;
    let mut response = Json(StepView::from(&row)).into_response();
    response.headers_mut().insert(header::ETAG, etag(version));
    Ok(response)
}

/// `PATCH /campaigns/{id}/steps/{sid}`. Every field is optional.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchStepRequest {
    /// A disabled step is skipped, not deleted.
    pub enabled: Option<bool>,
    /// 0–365.
    pub delay_days: Option<i32>,
    /// 0–23.
    pub delay_hours: Option<i32>,
    /// 0–59.
    pub delay_minutes: Option<i32>,
    /// `sending_days` | `calendar_days`.
    pub delay_day_basis: Option<String>,
    /// The `manual_task` body.
    pub task_template: Option<TaskTemplate>,
    /// Days before an untouched task stops holding the lead.
    pub task_timeout_days: Option<i32>,
    /// `all` | `any`.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes.
    pub branch_true_track_id: Option<String>,
    /// `continue` | `exit`.
    pub branch_on_unmatched: Option<String>,
    /// Whether reaching a goal ends the sequence.
    pub goal_exits_lead: Option<bool>,
    /// Free text on an `exit` step.
    pub exit_reason: Option<String>,
    /// Target of a `webhook` step.
    pub webhook_url: Option<String>,
}

impl Validate for PatchStepRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self
            .delay_days
            .is_some_and(|value| !(0..=365).contains(&value))
        {
            errors.push(FieldError::new("/delay_days", "out_of_range", "0–365"));
        }
        if self
            .delay_hours
            .is_some_and(|value| !(0..=23).contains(&value))
        {
            errors.push(FieldError::new("/delay_hours", "out_of_range", "0–23"));
        }
        if self
            .delay_minutes
            .is_some_and(|value| !(0..=59).contains(&value))
        {
            errors.push(FieldError::new("/delay_minutes", "out_of_range", "0–59"));
        }
        errors.into_result()
    }
}

/// Change a step.
///
/// `If-Match` is **required** when the campaign is `active` (`428` without it,
/// `412` when stale) and honoured when supplied on a draft campaign. The
/// validator is the `ETag` returned by `GET` on this step.
#[utoipa::path(
    patch,
    path = "/campaigns/{campaign_id}/steps/{step_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    request_body = PatchStepRequest,
    responses(
        (status = 200, description = "Updated", body = StepView),
        (status = 404, description = "No such step"),
        (status = 412, description = "The step changed since you read it"),
        (status = 422, description = "A field failed validation"),
        (status = 428, description = "If-Match is required on a live sequence edit"),
    ),
)]
async fn patch_step(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id)): Path<(String, String)>,
    headers: HeaderMap,
    ValidJson(body): ValidJson<PatchStepRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let expected = precondition(&state, &scoped, campaign, &headers).await?;

    let task = body.task_template.as_ref();
    let patch = StepPatch {
        enabled: body.enabled,
        delay_days: body.delay_days,
        delay_hours: body.delay_hours,
        delay_minutes: body.delay_minutes,
        delay_day_basis: body.delay_day_basis.clone(),
        task_title: task.map(|template| template.title.clone()),
        task_instructions: task.and_then(|template| template.instructions.clone()),
        task_channel: task.map(|template| template.channel.clone()),
        task_due_in_days: task.and_then(|template| template.due_in_days),
        task_assignee_strategy: task.and_then(|template| template.assignee_strategy.clone()),
        task_timeout_days: body.task_timeout_days,
        branch_combinator: body.branch_combinator.clone(),
        branch_true_track_id: body
            .branch_true_track_id
            .as_deref()
            .map(|value| TrackId::parse(value).map_err(|_| ApiError::new(ErrorCode::NotFound)))
            .transpose()?,
        branch_on_unmatched: body.branch_on_unmatched.clone(),
        goal_exits_lead: body.goal_exits_lead,
        exit_reason: body.exit_reason.clone(),
        webhook_url: body.webhook_url.clone(),
    };

    let row = service(&state)
        .patch_step(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            step,
            patch,
            expected,
        )
        .await?;
    let version = service(&state)
        .step(&scoped.tenant.scope, scoped.tenant.workspace_id, step)
        .await
        .map_or(0, |(_, version)| version);
    let mut response = Json(StepView::from(&row)).into_response();
    response.headers_mut().insert(header::ETAG, etag(version));
    Ok(response)
}

/// Remove a step and close the gap it left.
///
/// The positions of the following steps are renumbered in the same transaction,
/// under the deferred unique constraint, so the track never holds a hole.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/steps/{step_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such step"),
    ),
)]
async fn delete_step(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    service(&state)
        .delete_step(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            step_of(&step_id)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /campaigns/{id}/steps/reorder`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ReorderStepsRequest {
    /// The track being reordered.
    pub track_id: String,
    /// **Every** step of that track, exactly once, in the order wanted.
    pub ordered_step_ids: Vec<String>,
}

impl Validate for ReorderStepsRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self.ordered_step_ids.is_empty() {
            errors.push(FieldError::new(
                "/ordered_step_ids",
                "required",
                "list every step of the track",
            ));
        }
        let unique: std::collections::BTreeSet<&String> = self.ordered_step_ids.iter().collect();
        if unique.len() != self.ordered_step_ids.len() {
            errors.push(FieldError::new(
                "/ordered_step_ids",
                "duplicate",
                "a step appears twice; positions must be a permutation",
            ));
        }
        errors.into_result()
    }
}

/// Write a track's steps into exactly the order given.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/steps/reorder",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = ReorderStepsRequest,
    responses(
        (status = 200, description = "The track, reordered", body = BoundedList<StepView>),
        (status = 404, description = "No such campaign or track"),
        (status = 422, description = "The order is not a permutation of the track"),
    ),
)]
async fn reorder_steps(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<ReorderStepsRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let track = TrackId::parse(&body.track_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let order = body
        .ordered_step_ids
        .iter()
        .map(|value| step_of(value))
        .collect::<Result<Vec<_>, _>>()?;
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(&state, &scoped, plan, StatusCode::OK, move || async move {
        let rows = SequenceService::new(ctx)
            .reorder_steps(&scope, workspace, campaign, track, order)
            .await?;
        to_value(&BoundedList::new(
            rows.iter().map(StepView::from).collect::<Vec<_>>(),
        ))
    })
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// Branch conditions
// ═════════════════════════════════════════════════════════════════════════════

/// The conditions of a branch step, in evaluation order.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}/conditions",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    responses(
        (status = 200, description = "The conditions", body = BoundedList<ConditionView>),
        (status = 404, description = "No such step"),
    ),
)]
async fn get_conditions(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id)): Path<(String, String)>,
) -> Result<Json<BoundedList<ConditionView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    campaign_of(&campaign_id)?;
    let rows = service(&state)
        .conditions(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            step_of(&step_id)?,
        )
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(ConditionView::from).collect(),
    )))
}

/// `PUT /campaigns/{id}/steps/{sid}/conditions`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PutConditionsRequest {
    /// The whole set. Sending an empty list clears it.
    pub conditions: Vec<ConditionView>,
}

impl Validate for PutConditionsRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        for (index, condition) in self.conditions.iter().enumerate() {
            if !(1..=20).contains(&condition.group_no) {
                errors.push(FieldError::new(
                    format!("/conditions/{index}/group_no"),
                    "out_of_range",
                    "1–20",
                ));
            }
            if !(1..=50).contains(&condition.position) {
                errors.push(FieldError::new(
                    format!("/conditions/{index}/position"),
                    "out_of_range",
                    "1–50",
                ));
            }
            if !matches!(condition.group_combinator.as_str(), "all" | "any") {
                errors.push(FieldError::new(
                    format!("/conditions/{index}/group_combinator"),
                    "invalid_enum_value",
                    "one of all, any",
                ));
            }
            if !matches!(condition.match_mode.as_str(), "exact" | "contains") {
                errors.push(FieldError::new(
                    format!("/conditions/{index}/match_mode"),
                    "invalid_enum_value",
                    "one of exact, contains",
                ));
            }
        }
        errors.into_result()
    }
}

/// Replace a branch step's whole condition set.
///
/// A whole-set write rather than per-row edits: conditions combine, and a
/// partial update of a combining set is how a branch quietly starts matching
/// something nobody asked for.
#[utoipa::path(
    put,
    path = "/campaigns/{campaign_id}/steps/{step_id}/conditions",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    request_body = PutConditionsRequest,
    responses(
        (status = 200, description = "The conditions", body = BoundedList<ConditionView>),
        (status = 404, description = "No such step"),
        (status = 422, description = "A condition failed validation"),
    ),
)]
async fn put_conditions(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id)): Path<(String, String)>,
    ValidJson(body): ValidJson<PutConditionsRequest>,
) -> Result<Json<BoundedList<ConditionView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let rows: Vec<repo::BranchConditionRow> = body
        .conditions
        .iter()
        .map(|condition| condition.to_row(step))
        .collect();
    let stored = service(&state)
        .set_conditions(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            step,
            rows,
        )
        .await?;
    Ok(Json(BoundedList::new(
        stored.iter().map(ConditionView::from).collect(),
    )))
}

// ═════════════════════════════════════════════════════════════════════════════
// Variants
// ═════════════════════════════════════════════════════════════════════════════

/// The variants of a step, by letter.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}/variants",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    responses(
        (status = 200, description = "The variants", body = BoundedList<VariantView>),
        (status = 404, description = "No such step"),
    ),
)]
async fn list_variants(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id)): Path<(String, String)>,
) -> Result<Json<BoundedList<VariantView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    campaign_of(&campaign_id)?;
    let rows = service(&state)
        .variants(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            step_of(&step_id)?,
        )
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(VariantView::from).collect(),
    )))
}

/// `POST /campaigns/{id}/steps/{sid}/variants`.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateVariantRequest {
    /// ≤ 255 characters. CR and LF are stripped before storage.
    pub subject: Option<String>,
    /// HTML body.
    pub body_html: Option<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// ≤ 150 characters.
    pub preheader: Option<String>,
    /// 0–100. Default 100, which is equal weighting when every variant uses it.
    pub weight: Option<i16>,
}

impl CreateVariantRequest {
    fn to_content(&self) -> VariantContent {
        VariantContent {
            subject: self.subject.clone(),
            body_html: self.body_html.clone(),
            body_text: self.body_text.clone(),
            preheader: self.preheader.clone(),
        }
    }
}

impl Validate for CreateVariantRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self.body_html.is_none() && self.body_text.is_none() {
            errors.push(FieldError::new(
                "/body_html",
                "required",
                "a variant needs a body: body_html, body_text, or both",
            ));
        }
        if self
            .subject
            .as_ref()
            .is_some_and(|value| value.chars().count() > 255)
        {
            errors.push(FieldError::new("/subject", "too_long", "≤ 255 characters"));
        }
        if self
            .preheader
            .as_ref()
            .is_some_and(|value| value.chars().count() > 150)
        {
            errors.push(FieldError::new(
                "/preheader",
                "too_long",
                "≤ 150 characters",
            ));
        }
        if self.weight.is_some_and(|value| !(0..=100).contains(&value)) {
            errors.push(FieldError::new("/weight", "out_of_range", "0–100"));
        }
        errors.into_result()
    }
}

/// The variant, with the merge tags captured from its copy.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VariantWithVariablesView {
    /// The variant.
    #[serde(flatten)]
    pub variant: VariantView,
    /// Every merge tag found in it, with the fallback chain as authored.
    /// A variable with `resolution: "none"` will block a launch — the chain is
    /// captured here, at save time, precisely so that is knowable now rather
    /// than at send time.
    pub variables: Vec<VariableView>,
}

/// Add a variant to a step.
///
/// The letter is assigned, not chosen. Twenty-six is the ceiling and it is
/// structural; the twenty-seventh is `422 variant_limit_reached`.
///
/// Every merge tag in the copy is parsed here. A tag naming something the
/// workspace does not have is refused with the closest custom field named, and
/// a tag with no fallback is stored `resolution: "none"` — which is what
/// pre-flight blocks on.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/steps/{step_id}/variants",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    request_body = CreateVariantRequest,
    responses(
        (status = 201, description = "Created", body = VariantWithVariablesView),
        (status = 404, description = "No such step"),
        (status = 422, description = "Unknown merge tag, or a field failed validation"),
    ),
)]
async fn create_variant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id)): Path<(String, String)>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateVariantRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let content = body.to_content();
    let weight = body.weight;
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let (row, variables) = SequenceService::new(ctx)
                .create_variant(&scope, workspace, campaign, step, content, weight, actor)
                .await?;
            to_value(&VariantWithVariablesView {
                variant: VariantView::from(&row),
                variables: variables.iter().map(VariableView::from).collect(),
            })
        },
    )
    .await
}

/// `PATCH …/variants/{vid}`. Every field is optional.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchVariantRequest {
    /// New subject.
    pub subject: Option<String>,
    /// New HTML body.
    pub body_html: Option<String>,
    /// New text body.
    pub body_text: Option<String>,
    /// New preheader.
    pub preheader: Option<String>,
    /// Operator switch.
    pub enabled: Option<bool>,
    /// 0–100.
    pub weight: Option<i16>,
}

impl Validate for PatchVariantRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self
            .subject
            .as_ref()
            .is_some_and(|value| value.chars().count() > 255)
        {
            errors.push(FieldError::new("/subject", "too_long", "≤ 255 characters"));
        }
        if self.weight.is_some_and(|value| !(0..=100).contains(&value)) {
            errors.push(FieldError::new("/weight", "out_of_range", "0–100"));
        }
        errors.into_result()
    }
}

/// Rewrite a variant's copy.
///
/// The merge tags are re-captured. An operator's chosen `resolution` for a
/// variable that survives the edit is carried forward — re-saving the body must
/// not silently re-arm a tag somebody already decided about.
///
/// `If-Match` is required when the campaign is `active`.
#[utoipa::path(
    patch,
    path = "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        ("variant_id" = String, Path, description = "The variant"),
    ),
    request_body = PatchVariantRequest,
    responses(
        (status = 200, description = "Updated", body = VariantWithVariablesView),
        (status = 404, description = "No such variant"),
        (status = 409, description = "That is the last enabled variant"),
        (status = 412, description = "The variant changed since you read it"),
        (status = 422, description = "Unknown merge tag, or a field failed validation"),
        (status = 428, description = "If-Match is required on a live sequence edit"),
    ),
)]
async fn patch_variant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id, variant_id)): Path<(String, String, String)>,
    headers: HeaderMap,
    ValidJson(body): ValidJson<PatchVariantRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let variant = variant_of(&variant_id)?;
    let expected = precondition(&state, &scoped, campaign, &headers).await?;

    let (row, variables) = service(&state)
        .patch_variant(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            step,
            variant,
            VariantPatch {
                subject: body.subject.clone(),
                body_html: body.body_html.clone(),
                body_text: body.body_text.clone(),
                preheader: body.preheader.clone(),
                enabled: body.enabled,
                weight: body.weight,
            },
            expected,
        )
        .await?;
    let version = service(&state)
        .variant(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            step,
            variant,
        )
        .await
        .map_or(0, |(_, version)| version);
    let mut response = Json(VariantWithVariablesView {
        variant: VariantView::from(&row),
        variables: variables.iter().map(VariableView::from).collect(),
    })
    .into_response();
    response.headers_mut().insert(header::ETAG, etag(version));
    Ok(response)
}

/// Remove a variant.
///
/// Refuses the last drawable one with a `409`: a step with no enabled variant
/// cannot send, and discovering that at enqueue time is worse than being told
/// here.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        ("variant_id" = String, Path, description = "The variant"),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such variant"),
        (status = 409, description = "That is the last enabled variant"),
    ),
)]
async fn delete_variant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id, variant_id)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    service(&state)
        .delete_variant(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            step_of(&step_id)?,
            variant_of(&variant_id)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST …/variants/{vid}/toggle`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ToggleVariantRequest {
    /// `false` pauses it, `true` resumes it.
    pub enabled: bool,
    /// Set when an automatic promotion is doing the pausing rather than a
    /// person. Recorded on the row so an auto-promotion is reversible with a
    /// truthful story attached.
    #[serde(default)]
    pub by_promotion: bool,
}

impl Validate for ToggleVariantRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Pause or resume a variant.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}/toggle",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        ("variant_id" = String, Path, description = "The variant"),
    ),
    request_body = ToggleVariantRequest,
    responses(
        (status = 200, description = "Toggled", body = VariantView),
        (status = 404, description = "No such variant"),
        (status = 409, description = "That is the last enabled variant"),
    ),
)]
async fn toggle_variant(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id, variant_id)): Path<(String, String, String)>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<ToggleVariantRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let variant = variant_of(&variant_id)?;
    let paused = !body.enabled;
    let by_promotion = body.by_promotion;
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(&state, &scoped, plan, StatusCode::OK, move || async move {
        let row = SequenceService::new(ctx)
            .set_variant_paused(
                &scope,
                workspace,
                campaign,
                step,
                variant,
                paused,
                by_promotion,
            )
            .await?;
        to_value(&VariantView::from(&row))
    })
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// Merge tags: capture, resolution, coverage
// ═════════════════════════════════════════════════════════════════════════════

/// Every merge tag captured against a version.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/variables",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        VersionQuery,
    ),
    responses(
        (status = 200, description = "The variables", body = BoundedList<VariableView>),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn list_variables(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<BoundedList<VariableView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = resolve_version(&state, &scoped, campaign, query.version_id.as_deref()).await?;
    let rows = service(&state)
        .variables(&scoped.tenant.scope, scoped.tenant.workspace_id, version)
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(VariableView::from).collect(),
    )))
}

/// `PUT /campaigns/{id}/sequence/variables/{key}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PutVariableRequest {
    /// The version. Defaults to the open draft.
    pub version_id: Option<String>,
    /// `fallback_text` | `drop_sentence` | `hold_lead` | `none`.
    pub resolution: String,
    /// The chain to fall back through. Required for `fallback_text`; the last
    /// element is the literal.
    pub fallback_chain: Option<Vec<String>>,
    /// `title` | `upper` | `lower` | `trim`.
    pub transform: Option<String>,
}

impl Validate for PutVariableRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if !matches!(
            self.resolution.as_str(),
            "fallback_text" | "drop_sentence" | "hold_lead" | "none"
        ) {
            errors.push(FieldError::new(
                "/resolution",
                "invalid_enum_value",
                "one of fallback_text, drop_sentence, hold_lead, none",
            ));
        }
        if self.resolution == "fallback_text"
            && self.fallback_chain.as_ref().is_none_or(Vec::is_empty)
        {
            errors.push(FieldError::new(
                "/fallback_chain",
                "required",
                "a fallback_text resolution needs the text to fall back to",
            ));
        }
        errors.into_result()
    }
}

/// Decide what happens to a lead with no value for one variable.
///
/// This is the control behind the chip in the editor, and the single most
/// consequential setting in the product: `none` is the state that lets `Hi ,`
/// reach a prospect, and pre-flight refuses to launch a campaign that still has
/// one with leads missing the value.
#[utoipa::path(
    put,
    path = "/campaigns/{campaign_id}/sequence/variables/{variable_key}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("variable_key" = String, Path, description = "The merge tag, e.g. `company_name`"),
    ),
    request_body = PutVariableRequest,
    responses(
        (status = 200, description = "The variable, everywhere it appears", body = BoundedList<VariableView>),
        (status = 404, description = "That variable is not used in this version"),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn put_variable(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, variable_key)): Path<(String, String)>,
    ValidJson(body): ValidJson<PutVariableRequest>,
) -> Result<Json<BoundedList<VariableView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = resolve_version(&state, &scoped, campaign, body.version_id.as_deref()).await?;
    let rows = service(&state)
        .set_variable_resolution(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            version,
            &variable_key,
            &body.resolution,
            body.fallback_chain.clone(),
            body.transform.clone(),
        )
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(VariableView::from).collect(),
    )))
}

/// Coverage of every merge tag across the campaign's audience, worst first.
///
/// One index lookup on a cached table, so it is cheap enough to render beside
/// the editor. Each row carries `stale`, which is true when the audience has
/// changed since the figure was computed — `POST …/coverage/refresh`
/// recomputes.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/coverage",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        VersionQuery,
    ),
    responses(
        (status = 200, description = "Coverage per variable", body = BoundedList<CoverageView>),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn get_coverage(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
    Query(query): Query<VersionQuery>,
) -> Result<Json<BoundedList<CoverageView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = resolve_version(&state, &scoped, campaign, query.version_id.as_deref()).await?;
    let rows = service(&state)
        .coverage(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            version,
        )
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(CoverageView::from).collect(),
    )))
}

/// `POST /campaigns/{id}/sequence/coverage/refresh`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RefreshCoverageRequest {
    /// The version. Defaults to the open draft.
    pub version_id: Option<String>,
}

impl Validate for RefreshCoverageRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Recompute coverage against the current audience.
///
/// One aggregate per variable over the campaign's leads. A value counts as
/// present when it is non-null and non-blank after trimming — `" "` is not a
/// company name, and treating it as one is how a space ends up in a subject
/// line.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/sequence/coverage/refresh",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = RefreshCoverageRequest,
    responses(
        (status = 200, description = "Coverage per variable", body = BoundedList<CoverageView>),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn refresh_coverage(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<RefreshCoverageRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let version = resolve_version(&state, &scoped, campaign, body.version_id.as_deref()).await?;
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(&state, &scoped, plan, StatusCode::OK, move || async move {
        let rows = SequenceService::new(ctx)
            .recompute_coverage(&scope, workspace, campaign, version)
            .await?;
        to_value(&BoundedList::new(
            rows.iter().map(CoverageView::from).collect::<Vec<_>>(),
        ))
    })
    .await
}

/// `?after=` is the last lead id of the previous page.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct MissingLeadsQuery {
    /// Keyset cursor: the last `id` of the previous page.
    pub after: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The leads with no value for one variable.
///
/// The drill-down behind "5,160 of 40,019 have no company". Keyset-paginated on
/// `lead.id`, which is the primary key and therefore an index the walk already
/// has — a number without the rows behind it is not actionable, and `OFFSET`
/// over an audience of millions is not affordable.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/sequence/variables/{variable_key}/missing_leads",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("variable_key" = String, Path, description = "The merge tag"),
        MissingLeadsQuery,
    ),
    responses(
        (status = 200, description = "A page of leads", body = BoundedList<MissingLeadView>),
        (status = 404, description = "No such campaign"),
        (status = 422, description = "That variable is not one this instance can resolve"),
    ),
)]
async fn list_missing_leads(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, variable_key)): Path<(String, String)>,
    Query(query): Query<MissingLeadsQuery>,
) -> Result<Json<BoundedList<MissingLeadView>>, ApiError> {
    // The rows carry lead addresses, so this is a lead read as much as a
    // campaign one and takes the stricter of the two scopes.
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let after = query.after.as_deref().map(lead_of).transpose()?;
    let limit = query.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::new(ErrorCode::LimitOutOfRange));
    }
    let rows = service(&state)
        .leads_missing_variable(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            &variable_key,
            after,
            limit.saturating_add(1),
        )
        .await?;
    let has_more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    let data: Vec<MissingLeadView> = rows
        .iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(MissingLeadView::from)
        .collect();
    Ok(Json(BoundedList {
        object: "list",
        data,
        has_more,
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Variant assignment
// ═════════════════════════════════════════════════════════════════════════════

/// `?before=` is the `assigned_at` of the last row of the previous page.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct AssignmentQuery {
    /// Keyset cursor: the `assigned_at` of the last row of the previous page.
    pub before: Option<DateTime<Utc>>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The live assignments for a step, newest first.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}/assignments",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        AssignmentQuery,
    ),
    responses(
        (status = 200, description = "A page of assignments", body = BoundedList<AssignmentView>),
        (status = 404, description = "No such step"),
    ),
)]
async fn list_assignments(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id)): Path<(String, String)>,
    Query(query): Query<AssignmentQuery>,
) -> Result<Json<BoundedList<AssignmentView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let limit = query.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::new(ErrorCode::LimitOutOfRange));
    }
    let rows = service(&state)
        .assignments(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            step_of(&step_id)?,
            query.before,
            limit.saturating_add(1),
        )
        .await?;
    let has_more = i64::try_from(rows.len()).unwrap_or(0) > limit;
    Ok(Json(BoundedList {
        object: "list",
        data: rows
            .iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(AssignmentView::from)
            .collect(),
        has_more,
    }))
}

/// Everything one lead has ever drawn at one step, live row first.
///
/// The supersession chain is the audit: an override does not overwrite the
/// original, so "who got B, and why" stays answerable after the fact.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}/assignments/{lead_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        ("lead_id" = String, Path, description = "The lead"),
    ),
    responses(
        (status = 200, description = "The history", body = BoundedList<AssignmentView>),
        (status = 404, description = "No such step"),
    ),
)]
async fn get_assignment(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id, lead_id)): Path<(String, String, String)>,
) -> Result<Json<BoundedList<AssignmentView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let rows = service(&state)
        .assignment_history(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            step_of(&step_id)?,
            lead_of(&lead_id)?,
        )
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter().map(AssignmentView::from).collect(),
    )))
}

/// Reproduce the draw for one lead, writing nothing.
///
/// Same salt, same candidate set, same function the sending path calls. An A/Z
/// test whose assignment cannot be explained is not testable, so this is the
/// endpoint that makes the explanation checkable **before** a message goes out.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/steps/{step_id}/assignments/{lead_id}/explain",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
        ("lead_id" = String, Path, description = "The lead"),
    ),
    responses(
        (status = 200, description = "The draw, replayed", body = ExplanationView),
        (status = 404, description = "No such step"),
        (status = 422, description = "Every variant of this step is paused"),
    ),
)]
async fn explain_assignment(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, step_id, lead_id)): Path<(String, String, String)>,
) -> Result<Json<ExplanationView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let explanation = service(&state)
        .explain_assignment(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            step_of(&step_id)?,
            lead_of(&lead_id)?,
        )
        .await?;
    Ok(Json(ExplanationView::from(&explanation)))
}

/// `POST /campaigns/{id}/steps/{sid}/assignments`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct OverrideAssignmentRequest {
    /// The lead to pin.
    pub lead_id: String,
    /// The variant to pin it to.
    pub sequence_variant_id: String,
    /// Why. Stored on the row.
    pub note: Option<String>,
}

impl Validate for OverrideAssignmentRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Pin one lead to one variant, on the record.
///
/// Written as `manual_override` with the deciding user, which the schema
/// requires — an override nobody signed is not auditable, so an API key cannot
/// make one. The deterministic digest is still recorded, so the row says what
/// the hash *would* have chosen: "we overrode the hash" and "there was no hash"
/// are different statements.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/steps/{step_id}/assignments",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("step_id" = String, Path, description = "The step"),
    ),
    request_body = OverrideAssignmentRequest,
    responses(
        (status = 201, description = "Recorded", body = AssignmentView),
        (status = 403, description = "An API key cannot sign an override"),
        (status = 404, description = "No such step, variant or lead"),
    ),
)]
async fn override_assignment(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, step_id)): Path<(String, String)>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<OverrideAssignmentRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let step = step_of(&step_id)?;
    let lead = lead_of(&body.lead_id)?;
    let variant = variant_of(&body.sequence_variant_id)?;
    let note = body.note.clone();
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let row = SequenceService::new(ctx)
                .override_assignment(
                    &scope, workspace, campaign, step, lead, variant, actor, note,
                )
                .await?;
            to_value(&AssignmentView::from(&row))
        },
    )
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// Sub-sequences
// ═════════════════════════════════════════════════════════════════════════════

/// Every sub-sequence of a campaign, with its triggers.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/subsequences",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    responses(
        (status = 200, description = "The sub-sequences", body = BoundedList<SubsequenceView>),
        (status = 404, description = "No such campaign"),
    ),
)]
async fn list_subsequences(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(campaign_id): Path<String>,
) -> Result<Json<BoundedList<SubsequenceView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let service = service(&state);
    let rows = service
        .subsequences(&scoped.tenant.scope, scoped.tenant.workspace_id, campaign)
        .await?;
    let triggers = service
        .subsequence_triggers(&scoped.tenant.scope, scoped.tenant.workspace_id, campaign)
        .await?;
    let data = rows
        .iter()
        .map(|row| {
            let mut view = SubsequenceView::from(row);
            view.triggers = Some(
                triggers
                    .iter()
                    .filter(|trigger| trigger.subsequence_id == row.id)
                    .map(TriggerView::from)
                    .collect(),
            );
            view
        })
        .collect();
    Ok(Json(BoundedList::new(data)))
}

/// `POST /campaigns/{id}/subsequences`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateSubsequenceRequest {
    /// ≤ 120 characters.
    pub name: String,
    /// At least one. Multiple triggers on one sub-sequence combine with OR.
    pub triggers: Vec<TriggerView>,
    /// `inherit` (default) | `custom` | `none`.
    #[serde(default = "inherit")]
    pub daily_limit_mode: String,
    /// Required when `custom`.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling. Default `false`.
    ///
    /// design-api.md calls this `ignore_account_daily_limits`; SPEC.md §7.13
    /// bans "account", so the field is named for the thing it actually
    /// bypasses.
    #[serde(default)]
    pub ignore_mailbox_daily_limits: bool,
    /// Default `true`.
    #[serde(default = "yes")]
    pub auto_resume_on_new_match: bool,
    /// `never` (default) | `after_cooldown` | `always`.
    #[serde(default = "never")]
    pub re_entry_policy: String,
    /// Required for `after_cooldown`.
    pub re_entry_cooldown_days: Option<i32>,
}

fn inherit() -> String {
    "inherit".to_owned()
}
fn never() -> String {
    "never".to_owned()
}

impl Validate for CreateSubsequenceRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self.name.trim().is_empty() || self.name.chars().count() > 120 {
            errors.push(FieldError::new("/name", "out_of_range", "1–120 characters"));
        }
        if self.triggers.is_empty() {
            errors.push(FieldError::new(
                "/triggers",
                "required",
                "a sub-sequence with no trigger can never be entered",
            ));
        }
        for (index, trigger) in self.triggers.iter().enumerate() {
            trigger.check(index, &mut errors);
        }
        errors.into_result()
    }
}

/// Attach a sub-sequence to a launched campaign.
///
/// `409` on a campaign that has never sent: a sub-sequence reacts to behaviour,
/// and a campaign that has not launched has produced none.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/subsequences",
    tag = "campaigns",
    params(("campaign_id" = String, Path, description = "The campaign")),
    request_body = CreateSubsequenceRequest,
    responses(
        (status = 201, description = "Created", body = SubsequenceView),
        (status = 404, description = "No such campaign"),
        (status = 409, description = "The campaign has not been launched"),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn create_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(campaign_id): Path<String>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateSubsequenceRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let placeholder = SubsequenceId::new();
    let request = NewSubsequence {
        name: body.name.clone(),
        triggers: body
            .triggers
            .iter()
            .enumerate()
            .map(|(index, trigger)| {
                trigger.to_row(placeholder, i16::try_from(index + 1).unwrap_or(i16::MAX))
            })
            .collect(),
        daily_limit_mode: body.daily_limit_mode.clone(),
        daily_limit: body.daily_limit,
        ignore_mailbox_daily_limits: body.ignore_mailbox_daily_limits,
        auto_resume_on_new_match: body.auto_resume_on_new_match,
        re_entry_policy: body.re_entry_policy.clone(),
        re_entry_cooldown_days: body.re_entry_cooldown_days,
    };
    let actor = actor_of(&scoped);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let ctx = state.ctx.clone();

    maybe_idempotent(
        &state,
        &scoped,
        plan,
        StatusCode::CREATED,
        move || async move {
            let (row, triggers) = SequenceService::new(ctx)
                .create_subsequence(&scope, workspace, campaign, request, actor)
                .await?;
            let mut view = SubsequenceView::from(&row);
            view.triggers = Some(triggers.iter().map(TriggerView::from).collect());
            to_value(&view)
        },
    )
    .await
}

/// One sub-sequence.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 200, description = "The sub-sequence", body = SubsequenceView),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn get_subsequence(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
) -> Result<Json<SubsequenceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let id = subsequence_of(&subsequence_id)?;
    let service = service(&state);
    let row = service
        .subsequence(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            id,
        )
        .await?;
    let triggers = service
        .subsequence_triggers(&scoped.tenant.scope, scoped.tenant.workspace_id, campaign)
        .await?;
    let mut view = SubsequenceView::from(&row);
    view.triggers = Some(
        triggers
            .iter()
            .filter(|trigger| trigger.subsequence_id == id)
            .map(TriggerView::from)
            .collect(),
    );
    Ok(Json(view))
}

/// `PATCH /campaigns/{id}/subsequences/{sid}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchSubsequenceRequest {
    /// ≤ 120 characters.
    pub name: Option<String>,
    /// The whole trigger set, when the caller sends one.
    pub triggers: Option<Vec<TriggerView>>,
    /// `inherit` | `custom` | `none`.
    pub daily_limit_mode: Option<String>,
    /// The custom ceiling.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling.
    pub ignore_mailbox_daily_limits: Option<bool>,
    /// Re-activate on a new match.
    pub auto_resume_on_new_match: Option<bool>,
    /// `never` | `after_cooldown` | `always`.
    pub re_entry_policy: Option<String>,
    /// The cooldown.
    pub re_entry_cooldown_days: Option<i32>,
}

impl Validate for PatchSubsequenceRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::default();
        if self
            .name
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.chars().count() > 120)
        {
            errors.push(FieldError::new("/name", "out_of_range", "1–120 characters"));
        }
        if let Some(triggers) = self.triggers.as_ref() {
            if triggers.is_empty() {
                errors.push(FieldError::new(
                    "/triggers",
                    "required",
                    "sending an empty trigger set would make this sub-sequence unenterable; \
                     delete it instead",
                ));
            }
            for (index, trigger) in triggers.iter().enumerate() {
                trigger.check(index, &mut errors);
            }
        }
        errors.into_result()
    }
}

/// Change a sub-sequence.
#[utoipa::path(
    patch,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    request_body = PatchSubsequenceRequest,
    responses(
        (status = 200, description = "Updated", body = SubsequenceView),
        (status = 404, description = "No such sub-sequence"),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn patch_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
    ValidJson(body): ValidJson<PatchSubsequenceRequest>,
) -> Result<Json<SubsequenceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let campaign = campaign_of(&campaign_id)?;
    let id = subsequence_of(&subsequence_id)?;
    let patch = SubsequencePatch {
        name: body.name.clone(),
        triggers: body.triggers.as_ref().map(|triggers| {
            triggers
                .iter()
                .enumerate()
                .map(|(index, trigger)| {
                    trigger.to_row(id, i16::try_from(index + 1).unwrap_or(i16::MAX))
                })
                .collect()
        }),
        daily_limit_mode: body.daily_limit_mode.clone(),
        daily_limit: body.daily_limit,
        ignore_mailbox_daily_limits: body.ignore_mailbox_daily_limits,
        auto_resume_on_new_match: body.auto_resume_on_new_match,
        re_entry_policy: body.re_entry_policy.clone(),
        re_entry_cooldown_days: body.re_entry_cooldown_days,
    };
    let row = service(&state)
        .patch_subsequence(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign,
            id,
            patch,
        )
        .await?;
    Ok(Json(SubsequenceView::from(&row)))
}

/// Remove a sub-sequence. Its triggers and its track go with it.
#[utoipa::path(
    delete,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn delete_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    service(&state)
        .delete_subsequence(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(&campaign_id)?,
            subsequence_of(&subsequence_id)?,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Stop a sub-sequence taking new leads.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/pause",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 200, description = "Paused", body = SubsequenceView),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn pause_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
) -> Result<Json<SubsequenceView>, ApiError> {
    set_status(&state, &scoped, &campaign_id, &subsequence_id, "paused").await
}

/// Let a sub-sequence take leads again.
#[utoipa::path(
    post,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/resume",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 200, description = "Resumed", body = SubsequenceView),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn resume_subsequence(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
) -> Result<Json<SubsequenceView>, ApiError> {
    set_status(&state, &scoped, &campaign_id, &subsequence_id, "active").await
}

async fn set_status(
    state: &AppState,
    scoped: &ScopedGuarded,
    campaign_id: &str,
    subsequence_id: &str,
    status: &str,
) -> Result<Json<SubsequenceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)?;
    let row = service(state)
        .set_subsequence_status(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            campaign_of(campaign_id)?,
            subsequence_of(subsequence_id)?,
            status,
        )
        .await?;
    Ok(Json(SubsequenceView::from(&row)))
}

/// The triggers of one sub-sequence.
#[utoipa::path(
    get,
    path = "/campaigns/{campaign_id}/subsequences/{subsequence_id}/triggers",
    tag = "campaigns",
    params(
        ("campaign_id" = String, Path, description = "The campaign"),
        ("subsequence_id" = String, Path, description = "The sub-sequence"),
    ),
    responses(
        (status = 200, description = "The triggers", body = BoundedList<TriggerView>),
        (status = 404, description = "No such sub-sequence"),
    ),
)]
async fn list_subsequence_triggers(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((campaign_id, subsequence_id)): Path<(String, String)>,
) -> Result<Json<BoundedList<TriggerView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let campaign = campaign_of(&campaign_id)?;
    let id = subsequence_of(&subsequence_id)?;
    let rows = service(&state)
        .subsequence_triggers(&scoped.tenant.scope, scoped.tenant.workspace_id, campaign)
        .await?;
    Ok(Json(BoundedList::new(
        rows.iter()
            .filter(|trigger| trigger.subsequence_id == id)
            .map(TriggerView::from)
            .collect(),
    )))
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test assertion that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_merge_tag_is_a_422_that_names_the_variable_and_the_near_miss() {
        let error = ApiError::from(SequenceError::UnknownVariable {
            key: "compnay_name".to_owned(),
            suggestion: Some("company_name".to_owned()),
        });
        assert_eq!(error.code(), ErrorCode::UnknownVariable);
        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            error.field_errors().len(),
            1,
            "the author needs the name and the near miss, not a count"
        );
        assert!(error.to_string().contains("company_name"));
    }

    #[test]
    fn the_twenty_seventh_variant_has_its_own_code() {
        let error = ApiError::from(SequenceError::VariantLimit);
        assert_eq!(error.code(), ErrorCode::VariantLimitReached);
        assert_eq!(error.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn removing_the_last_enabled_variant_is_a_conflict_and_not_a_validation_failure() {
        // Nothing is wrong with the request; the resource is in a state that
        // forbids it. A 422 would invite the caller to fix a body that is fine.
        let error = ApiError::from(SequenceError::LastEnabledVariant);
        assert_eq!(error.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn a_live_edit_without_if_match_is_428_and_a_stale_one_is_412() {
        assert_eq!(
            ApiError::from(SequenceError::PreconditionRequired).status(),
            StatusCode::PRECONDITION_REQUIRED
        );
        assert_eq!(
            ApiError::from(SequenceError::PreconditionFailed).status(),
            StatusCode::PRECONDITION_FAILED
        );
    }

    #[test]
    fn a_cross_workspace_sequence_is_not_found_rather_than_forbidden() {
        // A 403 confirms the resource exists, which is a cross-tenant oracle.
        assert_eq!(
            ApiError::from(SequenceError::NotFound).status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn a_subsequence_on_an_unlaunched_campaign_is_a_409() {
        let error = ApiError::from(SequenceError::CampaignNotLaunched);
        assert_eq!(error.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn an_api_key_cannot_sign_a_manual_override() {
        // The row records who decided. A credential is not a person, and an
        // override nobody signed is not auditable.
        let error = ApiError::from(SequenceError::ActorRequired);
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
    }

    fn headers_with(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::IF_MATCH,
            HeaderValue::from_str(value).expect("valid header"),
        );
        headers
    }

    #[test]
    fn if_match_reads_a_quoted_strong_validator() {
        assert_eq!(
            if_match(&headers_with("\"7\"")).expect("valid"),
            Precondition::Version(7)
        );
    }

    #[test]
    fn if_match_accepts_a_weak_validator_and_a_bare_number() {
        assert_eq!(
            if_match(&headers_with("W/\"7\"")).expect("valid"),
            Precondition::Version(7)
        );
        assert_eq!(
            if_match(&headers_with("7")).expect("valid"),
            Precondition::Version(7)
        );
    }

    #[test]
    fn if_match_star_is_present_but_places_no_version_constraint() {
        // RFC 9110: `*` means "any current representation". It satisfies the
        // 428 without pinning a version, which is the correct reading — the
        // client asserted the resource exists, not which revision it read.
        let star = if_match(&headers_with("*")).expect("valid");
        assert_eq!(star, Precondition::Any);
        assert!(star.is_present(), "it satisfies the 428");
        assert_eq!(star.version(), None, "and pins no version");
    }

    #[test]
    fn a_missing_if_match_is_absent_rather_than_an_error() {
        assert_eq!(
            if_match(&HeaderMap::new()).expect("valid"),
            Precondition::Absent
        );
    }

    #[test]
    fn a_malformed_if_match_is_refused_rather_than_ignored() {
        // Silently ignoring it would give the client the safety it asked for
        // in name only, which is worse than refusing.
        let error = if_match(&headers_with("\"not-a-version\"")).expect_err("malformed");
        assert_eq!(error.code(), ErrorCode::ValidationFailed);
    }

    #[test]
    fn the_etag_is_a_quoted_strong_validator() {
        assert_eq!(etag(7).to_str().expect("ascii"), "\"7\"");
    }

    #[test]
    fn hex_is_lower_case_and_zero_padded() {
        assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex(&[]), "");
    }

    #[test]
    fn a_variant_needs_a_body_because_an_empty_send_is_never_intended() {
        let request = CreateVariantRequest {
            subject: Some("Quick question".to_owned()),
            body_html: None,
            body_text: None,
            preheader: None,
            weight: None,
        };
        let error = request.validate().expect_err("no body");
        assert_eq!(error.field_errors().len(), 1);
    }

    #[test]
    fn an_over_long_subject_is_refused_at_save_rather_than_truncated_at_send() {
        let request = CreateVariantRequest {
            subject: Some("x".repeat(256)),
            body_text: Some("hello".to_owned()),
            body_html: None,
            preheader: None,
            weight: None,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_reorder_that_repeats_a_step_is_refused_because_positions_must_be_a_permutation() {
        let request = ReorderStepsRequest {
            track_id: "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10".to_owned(),
            ordered_step_ids: vec!["a".to_owned(), "a".to_owned()],
        };
        let error = request.validate().expect_err("duplicate");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.code == "duplicate")
        );
    }

    #[test]
    fn a_subsequence_needs_at_least_one_trigger() {
        let request = CreateSubsequenceRequest {
            name: "Interested".to_owned(),
            triggers: Vec::new(),
            daily_limit_mode: inherit(),
            daily_limit: None,
            ignore_mailbox_daily_limits: false,
            auto_resume_on_new_match: true,
            re_entry_policy: never(),
            re_entry_cooldown_days: None,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_reply_phrase_trigger_defaults_to_exact_matching() {
        // `contains` makes "not interested" match a rule written for
        // "interested" — the trap the spec names explicitly.
        let trigger: TriggerView = serde_json::from_value(serde_json::json!({
            "type": "reply_phrase",
            "phrases": ["interested"],
        }))
        .expect("valid trigger");
        assert_eq!(trigger.match_mode, "exact");
        assert!(!trigger.case_sensitive);
    }

    #[test]
    fn a_reply_phrase_trigger_with_no_phrase_is_refused_by_pointer() {
        let request = CreateSubsequenceRequest {
            name: "Interested".to_owned(),
            triggers: vec![TriggerView {
                r#type: "reply_phrase".to_owned(),
                lead_label_id: None,
                activity_event: None,
                phrases: None,
                match_mode: exact(),
                case_sensitive: false,
            }],
            daily_limit_mode: inherit(),
            daily_limit: None,
            ignore_mailbox_daily_limits: false,
            auto_resume_on_new_match: true,
            re_entry_policy: never(),
            re_entry_cooldown_days: None,
        };
        let error = request.validate().expect_err("no phrases");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/triggers/0"))
        );
    }

    #[test]
    fn a_branch_track_must_name_the_track_it_forks_from() {
        let request = CreateTrackRequest {
            r#type: "branch".to_owned(),
            name: "Opened but did not reply".to_owned(),
            parent_track_id: None,
            on_complete: terminate(),
            subsequence_id: None,
        };
        let error = request.validate().expect_err("no parent");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/parent_track_id"))
        );
    }

    #[test]
    fn only_a_branch_may_rejoin_the_main_spine() {
        let request = CreateTrackRequest {
            r#type: "subsequence".to_owned(),
            name: "Interested".to_owned(),
            parent_track_id: None,
            on_complete: "rejoin_main".to_owned(),
            subsequence_id: Some("0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10".to_owned()),
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_non_email_step_cannot_carry_variants() {
        let request = CreateStepRequest {
            track_id: None,
            r#type: "wait".to_owned(),
            delay_days: 1,
            delay_hours: 0,
            delay_minutes: 0,
            delay_day_basis: sending_days(),
            thread_under_step_id: None,
            task_template: None,
            task_timeout_days: 3,
            branch_combinator: None,
            branch_true_track_id: None,
            branch_on_unmatched: continue_(),
            goal_lead_label_id: None,
            goal_exits_lead: true,
            exit_reason: None,
            webhook_url: None,
            variants: vec![CreateVariantRequest {
                subject: None,
                body_html: None,
                body_text: Some("hello".to_owned()),
                preheader: None,
                weight: None,
            }],
        };
        let error = request.validate().expect_err("variants on a wait step");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/variants"))
        );
    }

    #[test]
    fn a_nested_variant_error_keeps_its_index_in_the_pointer() {
        let request = CreateStepRequest {
            track_id: None,
            r#type: email(),
            delay_days: 0,
            delay_hours: 0,
            delay_minutes: 0,
            delay_day_basis: sending_days(),
            thread_under_step_id: None,
            task_template: None,
            task_timeout_days: 3,
            branch_combinator: None,
            branch_true_track_id: None,
            branch_on_unmatched: continue_(),
            goal_lead_label_id: None,
            goal_exits_lead: true,
            exit_reason: None,
            webhook_url: None,
            variants: vec![CreateVariantRequest {
                subject: Some("Hi".to_owned()),
                body_html: None,
                body_text: None,
                preheader: None,
                weight: None,
            }],
        };
        let error = request.validate().expect_err("the variant has no body");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/variants/0/body_html")),
            "an error inside a nested object must point at the nested object"
        );
    }

    #[test]
    fn a_delay_outside_the_column_range_is_refused_by_pointer() {
        let request = PatchStepRequest {
            delay_days: Some(400),
            ..PatchStepRequest::default()
        };
        let error = request.validate().expect_err("out of range");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/delay_days"))
        );
    }

    #[test]
    fn a_fallback_text_resolution_without_the_text_is_refused() {
        // `sequence_variable_fallback_needs_chain` would refuse the row, and a
        // constraint violation is a 500 the operator cannot act on.
        let request = PutVariableRequest {
            version_id: None,
            resolution: "fallback_text".to_owned(),
            fallback_chain: None,
            transform: None,
        };
        let error = request.validate().expect_err("no chain");
        assert!(
            error
                .field_errors()
                .iter()
                .any(|field| field.pointer.as_deref() == Some("/fallback_chain"))
        );
    }

    #[test]
    fn hold_lead_needs_no_chain_because_the_lead_is_never_sent_to() {
        let request = PutVariableRequest {
            version_id: None,
            resolution: "hold_lead".to_owned(),
            fallback_chain: None,
            transform: None,
        };
        request.validate().expect("valid");
    }
}
