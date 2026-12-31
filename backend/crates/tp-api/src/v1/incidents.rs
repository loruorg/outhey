//! `incidents` endpoints: what fired, why, what it did, and what to do next.
//!
//! # The evidence is the point
//!
//! When the protection system pauses a campaign, the operator's first question
//! is not "what happened" but "show me". `GET /incidents/{id}` answers it with
//! the four things `0110_protection_incident.sql` freezes at fire time:
//! `triggered_value`, `threshold_value`, `sample_size`, and the whole
//! `evidence` snapshot including the rule as it read then. None of it is
//! recomputed — a recomputed number months later disagrees with the action that
//! was actually taken, which is worse than no number.
//!
//! It also returns the rule's **current** settings alongside, because the case
//! that strands people is somebody editing a threshold after the pause and
//! being unable to reconcile the numbers.
//!
//! # `/analytics/incidents` already exists. Why this too?
//!
//! That surface answers "how often did this fire" — a fixed feed, newest 200,
//! read-only, under `analytics_read`. This one is operational: keyset-paginated
//! over the whole history, filterable by state, severity and scope, and it is
//! where acknowledging and resolving live. Two questions, two surfaces, one
//! table, and neither computes a number the other could disagree with.
//!
//! # Acknowledge and resolve are different acts
//!
//! Acknowledging says a human has seen it. It deliberately does **not** free
//! the (rule, scope) pair to fire again — `incident_open_uk` counts
//! `acknowledged` as live, which is what makes flapping structurally
//! impossible. Only resolution does that, and resuming at full rate requires a
//! typed reason the schema itself enforces.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use tp_app::services::identity::Principal;
use tp_app::services::notification::IncidentService;
use tp_db::repo::incident as repo;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::{IncidentId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, IdempotentAction};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::notifications::map_error;

/// The only sort this list offers. An incident feed is read newest-first.
const SORT_OPENED: &str = "opened_at";

/// The shortest acceptable full-rate resume reason, in characters.
///
/// Ten, matching `incident_resume_reason` in
/// `0110_protection_incident.sql`. Duplicated here so the caller gets a `422`
/// naming the field rather than a check-constraint violation rendered as a
/// `500`.
pub const MIN_RESUME_REASON_CHARS: usize = 10;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_incidents))
        .routes(routes!(get_incident))
        .routes(routes!(acknowledge_incident))
        .routes(routes!(resolve_incident))
}

// ── Views ───────────────────────────────────────────────────────────────────

/// One incident, as the operational surface renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct IncidentView {
    /// Always `"incident"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The rule's stable code, as it read when this fired.
    pub code: String,
    /// `campaign`, `mailbox`, `domain`, `provider`, `recipient_domain`,
    /// `workspace` or `instance`.
    pub scope_kind: String,
    /// Which instance of that scope.
    pub scope_id: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// `open`, `acknowledged`, `resolved` or `expired`.
    pub state: String,
    /// When it fired.
    pub opened_at: DateTime<Utc>,
    /// **What was measured.** `null` when the rule records no value; never
    /// defaulted to zero, which would be a number this product did not measure.
    #[schema(value_type = Option<String>)]
    pub triggered_value: Option<Decimal>,
    /// What it had to stay under.
    #[schema(value_type = Option<String>)]
    pub threshold_value: Option<Decimal>,
    /// How many observations that was over.
    pub sample_size: Option<i32>,
    /// What was done automatically, or `none`.
    pub action_taken: String,
    /// When that happened.
    pub action_at: Option<DateTime<Utc>>,
    /// Who acknowledged it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub acknowledged_by: Option<Uuid>,
    /// When.
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// When it cleared.
    pub resolved_at: Option<DateTime<Utc>>,
    /// `auto_cleared`, `manual`, `expired` or `superseded`.
    pub resolution: Option<String>,
    /// `half_rate`, `full_rate` or `kept_paused`.
    pub resume_mode: Option<String>,
    /// The typed reason, present whenever `resume_mode` is `full_rate`.
    pub resume_reason: Option<String>,
    /// Who decided.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub resume_by: Option<Uuid>,
    /// When.
    pub resume_at: Option<DateTime<Utc>>,
    /// No further action on this (rule, scope) until this instant.
    pub cooldown_until: Option<DateTime<Utc>>,
}

impl From<&repo::IncidentRow> for IncidentView {
    fn from(row: &repo::IncidentRow) -> Self {
        Self {
            object: "incident",
            id: row.id,
            code: row.code.clone(),
            scope_kind: row.scope_kind.clone(),
            scope_id: row.scope_id.clone(),
            severity: row.severity.clone(),
            state: row.state.clone(),
            opened_at: row.opened_at,
            triggered_value: row.triggered_value,
            threshold_value: row.threshold_value,
            sample_size: row.sample_size,
            action_taken: row.action_taken.clone(),
            action_at: row.action_at,
            acknowledged_by: row.acknowledged_by,
            acknowledged_at: row.acknowledged_at,
            resolved_at: row.resolved_at,
            resolution: row.resolution.clone(),
            resume_mode: row.resume_mode.clone(),
            resume_reason: row.resume_reason.clone(),
            resume_by: row.resume_by,
            resume_at: row.resume_at,
            cooldown_until: row.cooldown_until,
        }
    }
}

/// One incident with the frozen evidence and the rule as it stands today.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct IncidentDetailView {
    /// The incident.
    #[serde(flatten)]
    pub incident: IncidentView,
    /// **The frozen snapshot.** Inputs, windows, n, and the rule as it read at
    /// fire time — stored, never recomputed, so the account replays from what
    /// was actually seen.
    #[schema(value_type = Object)]
    pub evidence: serde_json::Value,
    /// The rule's settings **now**, when the rule still exists.
    ///
    /// Alongside the snapshot rather than instead of it: the two disagreeing is
    /// itself the answer when somebody edited a threshold after the pause.
    #[schema(value_type = Option<Object>)]
    pub current_rule: Option<serde_json::Value>,
    /// Whether the snapshot and the live rule still agree on the threshold that
    /// fired. Computed, so nobody has to compare two documents by eye.
    pub rule_changed_since: bool,
}

// ── List ────────────────────────────────────────────────────────────────────

/// Filters for `GET /incidents`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct IncidentQuery {
    /// One exact state: `open`, `acknowledged`, `resolved` or `expired`.
    pub state: Option<String>,
    /// Only `open` and `acknowledged`. Default `true`; pass `false` for the
    /// whole history. Ignored when `state` is set.
    pub live: Option<bool>,
    /// One severity.
    pub severity: Option<String>,
    /// One scope kind.
    pub scope_kind: Option<String>,
    /// One scope instance. Only meaningful alongside `scope_kind`.
    pub scope_id: Option<String>,
    /// One rule code, e.g. `BOUNCE-CAMPAIGN`.
    pub code: Option<String>,
}

/// The incident feed: what fired, what it did, and when.
///
/// Keyset-paginated on `(opened_at, id)`, matching `incident_ws_all_idx`.
#[utoipa::path(
    get,
    path = "/incidents",
    tag = "incidents",
    params(IncidentQuery),
    responses(
        (status = 200, description = "A page of incidents, newest first"),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_incidents(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<IncidentQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<IncidentView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)
        .map_err(map_auth_error)?;

    let live = query.live.unwrap_or(true);
    let fingerprint = filter_fingerprint(&[
        ("state", query.state.as_deref().unwrap_or_default()),
        ("live", if live { "1" } else { "0" }),
        ("severity", query.severity.as_deref().unwrap_or_default()),
        (
            "scope_kind",
            query.scope_kind.as_deref().unwrap_or_default(),
        ),
        ("scope_id", query.scope_id.as_deref().unwrap_or_default()),
        ("code", query.code.as_deref().unwrap_or_default()),
    ]);
    let sort = pagination.sort_key(&[SORT_OPENED], SORT_OPENED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let rows = IncidentService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &repo::IncidentFilter {
                state: query.state,
                live_only: live,
                severity: query.severity,
                scope_kind: query.scope_kind,
                scope_id: query.scope_id,
                code: query.code,
            },
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<IncidentView> = rows.iter().map(IncidentView::from).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_OPENED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.opened_at)], view.id),
    )?))
}

/// One incident and the evidence that justified whatever it did.
///
/// This is the endpoint an operator opens when sending has stopped. It is a
/// complete account: the value, the threshold, the sample, the frozen snapshot,
/// the action, and the rule as it reads today.
#[utoipa::path(
    get,
    path = "/incidents/{id}",
    tag = "incidents",
    params(("id" = String, Path, description = "The incident")),
    responses(
        (status = 200, description = "The incident and its frozen evidence", body = IncidentDetailView),
        (status = 404, description = "No such incident in this workspace"),
    ),
)]
async fn get_incident(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<IncidentId>,
) -> Result<Json<IncidentDetailView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)
        .map_err(map_auth_error)?;
    let detail = IncidentService::new(state.ctx.clone())
        .get(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;

    let current_rule = detail
        .current_rule
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
    let rule_changed_since = detail
        .current_rule
        .as_ref()
        .is_some_and(|rule| rule.act_threshold != detail.incident.threshold_value);

    Ok(Json(IncidentDetailView {
        evidence: detail.incident.evidence.clone(),
        incident: IncidentView::from(&detail.incident),
        current_rule,
        rule_changed_since,
    }))
}

// ── Acknowledge ─────────────────────────────────────────────────────────────

/// Acknowledge an incident: record that a human has seen it.
///
/// Only from `open`. It does **not** free the (rule, scope) pair to fire again
/// — an acknowledged incident is still live as far as `incident_open_uk` is
/// concerned, which is what stops one condition producing a hundred rows. Only
/// resolving does that.
#[utoipa::path(
    post,
    path = "/incidents/{id}/acknowledge",
    tag = "incidents",
    params(("id" = String, Path, description = "The incident")),
    responses(
        (status = 200, description = "Acknowledged", body = IncidentView),
        (status = 404, description = "No such incident in this workspace"),
        (status = 409, description = "It is not open — already acknowledged, resolved or expired"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn acknowledge_incident(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<IncidentId>,
    action: IdempotentAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)
        .map_err(map_auth_error)?;
    let user = require_person(scoped.principal())?;
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    action
        .plan
        .run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
            let row = IncidentService::new(ctx)
                .acknowledge(&scope, workspace, id, user)
                .await
                .map_err(map_error)?;
            let body = serde_json::to_value(IncidentView::from(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
            Ok((StatusCode::OK, body))
        })
        .await
}

// ── Resolve ─────────────────────────────────────────────────────────────────

/// `POST /incidents/{id}/resolve`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct ResolveIncidentRequest {
    /// `half_rate` (the default), `full_rate` or `kept_paused`.
    ///
    /// The middle option is the default by design (flow-analytics §8.3):
    /// resuming a campaign at the rate that just produced an incident is the
    /// decision most likely to reopen it.
    pub resume_mode: Option<String>,
    /// Why. **Required, and at least ten characters, for `full_rate`.** The
    /// database enforces it too; this is where the caller gets a field error
    /// instead of a constraint violation.
    pub resume_reason: Option<String>,
}

impl Validate for ResolveIncidentRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        let mode = self.resume_mode.as_deref().unwrap_or("half_rate");
        let Some(parsed) = repo::ResumeMode::parse(mode) else {
            errors.field(
                "/resume_mode",
                "invalid_enum_value",
                "must be `half_rate`, `full_rate` or `kept_paused`",
            );
            return errors.into_result();
        };
        if parsed.requires_reason() {
            let length = self
                .resume_reason
                .as_deref()
                .map_or(0, |text| text.trim().chars().count());
            if length < MIN_RESUME_REASON_CHARS {
                errors.field(
                    "/resume_reason",
                    "required",
                    format!(
                        "resuming at full rate needs a written reason of at least \
                         {MIN_RESUME_REASON_CHARS} characters"
                    ),
                );
            }
        }
        errors.into_result()
    }
}

/// Resolve an incident and record the resume decision.
///
/// `resolution` is always `manual` here: `auto_cleared` belongs to the
/// evaluator when the measurement recovers, `expired` to retention, and
/// `superseded` to a broader incident subsuming this one. A person clicking
/// resolve is none of those, and recording it as one would make the history
/// lie.
#[utoipa::path(
    post,
    path = "/incidents/{id}/resolve",
    tag = "incidents",
    params(("id" = String, Path, description = "The incident")),
    request_body = ResolveIncidentRequest,
    responses(
        (status = 200, description = "Resolved", body = IncidentView),
        (status = 404, description = "No such incident in this workspace"),
        (status = 409, description = "It is already resolved or expired"),
        (status = 422, description = "A full-rate resume without a written reason, or no Idempotency-Key"),
    ),
)]
async fn resolve_incident(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<IncidentId>,
    Idempotent { body, plan }: Idempotent<ResolveIncidentRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignLaunch)
        .map_err(map_auth_error)?;
    let user = require_person(scoped.principal())?;
    let resume = repo::ResumeMode::parse(body.resume_mode.as_deref().unwrap_or("half_rate"))
        .unwrap_or(repo::ResumeMode::HalfRate);
    let reason = body
        .resume_reason
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;

    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let row = IncidentService::new(ctx)
            .resolve(&scope, workspace, id, user, resume, reason.as_deref())
            .await
            .map_err(map_error)?;
        let body = serde_json::to_value(IncidentView::from(&row))
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))?;
        Ok((StatusCode::OK, body))
    })
    .await
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// The `(opened_at, id)` anchor a cursor carries, if it carries one.
fn keyset(cursor: Option<crate::extract::Cursor>) -> Option<(DateTime<Utc>, Uuid)> {
    let cursor = cursor?;
    let at = cursor
        .keys
        .first()
        .and_then(|value| value.as_str())
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|at| at.with_timezone(&Utc))?;
    Some((at, cursor.id))
}

/// The caller as a person, or a `401`.
///
/// `incident.acknowledged_by` and `resume_by` are foreign keys into `app_user`.
/// Writing anyone but the caller into them would record that somebody
/// acknowledged something they did not — the exact fact the column exists to
/// hold. `401`, not `403`: the honest statement is "this credential cannot be
/// used here", not "you lack a scope".
///
/// This matches on the credential rather than asking
/// [`Principal::user_id`], and the difference is the whole point of the
/// function. `user_id()` answers "who is this request attributable to", and for
/// an API key that is **the person who minted the key** — which is what the
/// audit log wants and is not the same question. Routing an API key through it
/// would stamp a real person's id into `acknowledged_by` for an action they
/// were not present for.
fn require_person(principal: &Principal) -> Result<UserId, ApiError> {
    match principal {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            ErrorCode::Unauthenticated,
            "acknowledging or resolving an incident is recorded against a person; an API key \
             cannot do it",
        )),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;
    use std::str::FromStr as _;
    use tp_app::services::identity::{ApiKeyPrincipal, SessionPrincipal};

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(SessionPrincipal {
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
        Principal::ApiKey(Box::new(ApiKeyPrincipal {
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
    fn the_attribution_accessor_and_the_person_check_answer_different_questions() {
        // This is the trap the fix is against, pinned so it cannot drift back:
        // `user_id()` returns the key's *creator*, and is right to. It is
        // simply not an "is this a person" test.
        let minter = UserId::new();
        assert_eq!(
            api_key_principal(Some(minter)).user_id(),
            Some(minter),
            "attribution still names the minter — that is what the audit log wants"
        );
        assert!(require_person(&api_key_principal(Some(minter))).is_err());
    }

    fn row() -> repo::IncidentRow {
        repo::IncidentRow {
            id: Uuid::now_v7(),
            protection_rule_id: Uuid::now_v7(),
            code: "BOUNCE-CAMPAIGN".to_owned(),
            scope_kind: "campaign".to_owned(),
            scope_id: "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10".to_owned(),
            severity: "critical".to_owned(),
            state: "open".to_owned(),
            opened_at: Utc::now(),
            triggered_value: Decimal::from_str("0.041").ok(),
            threshold_value: Decimal::from_str("0.040").ok(),
            sample_size: Some(240),
            evidence: serde_json::json!({ "window_kind": "attempts", "window_size": 200 }),
            action_taken: "pause_campaign".to_owned(),
            action_at: Some(Utc::now()),
            acknowledged_by: None,
            acknowledged_at: None,
            resolved_at: None,
            resolution: None,
            resume_mode: None,
            resume_reason: None,
            resume_by: None,
            resume_at: None,
            cooldown_until: None,
        }
    }

    #[test]
    fn the_view_carries_the_three_numbers_that_justify_the_action() {
        // Without these an operator is told sending stopped and not why.
        let view = IncidentView::from(&row());
        assert_eq!(view.triggered_value, Decimal::from_str("0.041").ok());
        assert_eq!(view.threshold_value, Decimal::from_str("0.040").ok());
        assert_eq!(view.sample_size, Some(240));
        assert_eq!(view.action_taken, "pause_campaign");
    }

    #[test]
    fn a_missing_measurement_serialises_as_null_and_never_as_zero() {
        // A fabricated `0` is a metric this product did not measure, rendered
        // as if it had. PRODUCT.md forbids exactly that.
        let mut incident = row();
        incident.triggered_value = None;
        incident.sample_size = None;
        let json = serde_json::to_value(IncidentView::from(&incident)).expect("serialises");
        assert!(json["triggered_value"].is_null());
        assert!(json["sample_size"].is_null());
    }

    #[test]
    fn a_full_rate_resume_without_a_reason_is_refused() {
        let bare = ResolveIncidentRequest {
            resume_mode: Some("full_rate".to_owned()),
            resume_reason: None,
        };
        assert!(bare.validate().is_err());

        let too_short = ResolveIncidentRequest {
            resume_mode: Some("full_rate".to_owned()),
            resume_reason: Some("fixed".to_owned()),
        };
        assert!(too_short.validate().is_err());

        let whitespace = ResolveIncidentRequest {
            resume_mode: Some("full_rate".to_owned()),
            resume_reason: Some("           ".to_owned()),
        };
        assert!(
            whitespace.validate().is_err(),
            "eleven spaces is not a reason"
        );
    }

    #[test]
    fn a_full_rate_resume_with_a_real_reason_is_accepted() {
        ResolveIncidentRequest {
            resume_mode: Some("full_rate".to_owned()),
            resume_reason: Some("bounce source was a bad import, now suppressed".to_owned()),
        }
        .validate()
        .expect("a written reason");
    }

    #[test]
    fn the_default_resume_mode_is_half_rate_and_needs_no_reason() {
        // flow-analytics §8.3: the middle option is the default. Resuming at
        // the rate that just produced an incident is the decision most likely
        // to reopen it.
        ResolveIncidentRequest::default()
            .validate()
            .expect("the default needs no reason");
        assert_eq!(
            repo::ResumeMode::parse(
                ResolveIncidentRequest::default()
                    .resume_mode
                    .as_deref()
                    .unwrap_or("half_rate")
            ),
            Some(repo::ResumeMode::HalfRate)
        );
    }

    #[test]
    fn an_unknown_resume_mode_is_a_field_error_not_a_silent_default() {
        let bad = ResolveIncidentRequest {
            resume_mode: Some("resume_everything".to_owned()),
            resume_reason: None,
        };
        let error = bad.validate().expect_err("unknown mode");
        assert_eq!(
            error
                .field_errors()
                .first()
                .and_then(|e| e.pointer.as_deref()),
            Some("/resume_mode")
        );
    }

    #[test]
    fn the_reason_minimum_matches_the_schemas_check_constraint() {
        // `incident_resume_reason`: length(resume_reason) >= 10. A looser value
        // here means the database rejects a request the API accepted, which
        // surfaces as a 500.
        assert_eq!(MIN_RESUME_REASON_CHARS, 10);
    }

    #[test]
    fn every_route_this_module_registers_is_reachable() {
        let router = routes();
        let (_, api) = router.split_for_parts();
        let paths: Vec<&str> = api.paths.paths.keys().map(String::as_str).collect();
        for expected in [
            "/incidents",
            "/incidents/{id}",
            "/incidents/{id}/acknowledge",
            "/incidents/{id}/resolve",
        ] {
            assert!(
                paths.contains(&expected),
                "`{expected}` is not in the OpenAPI document; registered: {paths:?}"
            );
        }
    }

    #[test]
    fn an_api_key_cannot_acknowledge_because_the_column_is_a_person() {
        // This test used to build an unrelated `ApiError` and assert that
        // `Unauthenticated` maps to 401. That is true of the enum and says
        // nothing about acknowledging, so the name was a claim nothing checked.
        // It now calls the function the handlers call.
        //
        // The case that matters is a key **minted by a person**:
        // `Principal::user_id()` returns that person for it, so a
        // `user_id()`-based check would let the key through and stamp their id
        // into `acknowledged_by` for an act they were not present for.
        let minter = UserId::new();
        let error = require_person(&api_key_principal(Some(minter)))
            .expect_err("a key is not a person, whoever created it");
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
        assert!(
            require_person(&api_key_principal(None)).is_err(),
            "a key with no creator is refused for the same reason"
        );

        let user = UserId::new();
        assert_eq!(
            require_person(&session_principal(user)).expect("a session is a person"),
            user,
            "and the id written is the caller's own"
        );
    }
}
