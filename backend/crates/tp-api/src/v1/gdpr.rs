//! `gdpr` endpoints — data-subject requests that actually execute.
//!
//! # Why this module is `gdpr.rs` and not `privacy.rs`
//!
//! `v1/mod.rs` is owned by WP-01, pre-written with every module, and never
//! edited by a later package. It declares `gdpr` and merges `gdpr::routes()`.
//! A new `privacy.rs` would compile, would be tested, and would be reachable
//! from nothing at all — which is precisely the failure this repo has already
//! suffered three times. So the handlers live in the module the router knows
//! about, and `privacy` does not exist.
//!
//! # The three endpoints, and what each one refuses
//!
//! * `POST /gdpr/subject_requests` — `202` with a job. Erasure is minutes of
//!   work across leads, messages, events and the audit chain; no request
//!   timeout survives it. `type: "access"` and `type: "rectification"` are
//!   **refused explicitly** rather than accepted and dropped: an access request
//!   that silently does nothing is worse for the controller than one that was
//!   never accepted.
//! * `GET /gdpr/subject_requests` — the register of requests. Carries the
//!   subject **hash** and never the address, because a list of everyone who
//!   asked to be forgotten is itself a category of personal data nobody should
//!   be accumulating.
//! * `GET /gdpr/subject_requests/{id}/certificate` — the proof. Enumerates
//!   every table touched with counts, states that the suppression hash survives,
//!   and reports whether the signature still verifies against this instance's
//!   keyring.
//!
//! # The property the certificate exists to demonstrate
//!
//! Erasure removes the person and keeps the proof. Nothing in this response
//! contains an address, a name, a message or a lead id — the subject is a
//! `sha256`, the coverage is table names and counts, and the signature is over
//! exactly those. A controller can hand the document to a regulator; a regulator
//! can check it; and nobody reading it learns who was erased.
//!
//! # Why an API key cannot lodge a subject request
//!
//! **`POST /gdpr/subject_requests` requires a session.** See [`require_person`].
//! This is a deliberate narrowing of who may call the route, not a side effect
//! of an attribution fix, and it is written down here because a permission
//! change that is only visible in a diff is a permission change nobody reviewed.
//! The two read routes are unchanged and remain open to API keys: reading a
//! register or a certificate asserts nothing about anybody.
//!
//! # The other rights, and why they are not all the same shape
//!
//! Erasure was the only right this module could execute, and it is one right
//! out of two statutes' worth. The rest arrive here as three additions, each
//! with a different honesty problem to solve:
//!
//! * **[`record_directive`] and its register.** GDPR Art. 18 (restriction),
//!   Art. 21(2) (objection to direct marketing), CPRA §1798.120 (opt out of the
//!   *sale or sharing* of personal information) and §1798.121 (limit sensitive
//!   personal information) are standing instructions a subject attaches to
//!   themselves. Two of them stop mail leaving, through a hash-only
//!   `suppression_entry` the send path already consults. Two of them do not stop
//!   anything, because **this build contains no code that sells or shares** —
//!   they are a register the operator must consult from their own disclosure
//!   paths. The `enforcement` field on every row says which it is, and
//!   [`Enforcement`] is returned to the caller rather than left implied.
//! * **[`list_rights`].** A machine-readable statement of which right has a
//!   mechanism here, which is only partly served, and which is the operator's
//!   problem entirely. It names the endpoints, and
//!   `tests/privacy_rights_manifest.rs` resolves every one of them against the
//!   real router's own OpenAPI document — so an entry claiming a route that is
//!   not mounted fails the suite rather than reassuring somebody. That file
//!   also refuses to let a `what_exists` claim completeness while the row's
//!   `status` says the right is only partly served, and binds the Art. 15
//!   sentence to `tp_app::jobs::export::WORKSPACE_TABLES`. A manifest built
//!   from the code is exactly as honest as the sentence somebody typed into
//!   the code, and for one release that sentence contradicted the two fields
//!   beside it.
//! * **[`retention_disclosure`].** "What is kept, and for how long", read out of
//!   `retention_class` and this workspace's `retention_policy` rather than
//!   recited from a document. It reports the last recorded sweep per class,
//!   because a retention *policy* with no retention *run* is a number nobody has
//!   enforced.
//!
//! # GDPR and CCPA are not the same law, and this module will not pretend
//!
//! The two statutes overlap in wording and diverge in substance. A sale opt-out
//! has no GDPR analogue; an Art. 18 restriction has no CPRA analogue. So the
//! register carries a `regime` alongside the `kind`, [`regime_permitted`]
//! refuses the combinations that would misstate which law was invoked, and the
//! rights manifest lists each statute's rights separately with its own citation
//! rather than merging them into one reassuring list.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use sqlx::Row as _;
use tp_app::jobs::gdpr_erase::{self, Coverage, ERASE_KIND, ErasePayload};
use tp_app::services::identity::Principal;
use tp_app::services::suppression::{NewEntry, SuppressionService};
use tp_db::queue::JobRow;
use tp_db::queue::enqueue::Enqueue;
use tp_db::queue::inspect::{self, JobFilter};
use tp_domain::auth::Permission;
use tp_domain::ids::{ApiKeyId, JobId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::Idempotent;
use crate::extract::json::ValidJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_subject_requests, create_subject_request))
        .routes(routes!(get_certificate))
        .routes(routes!(list_directives, record_directive))
        .routes(routes!(check_directives))
        .routes(routes!(revoke_directive))
        .routes(routes!(list_rights))
        .routes(routes!(retention_disclosure))
}

/// The request types a data subject may make.
pub const REQUEST_TYPES: &[&str] = &["access", "erasure", "rectification"];

/// A subject request, as the API renders it.
///
/// **No address.** The digest is the identifier, everywhere, for the reason in
/// the module docs.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SubjectRequestView {
    /// Always `"subject_request"`.
    pub object: &'static str,
    /// The job id, which is also the request id.
    #[schema(value_type = String, format = Uuid)]
    pub id: JobId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `erasure`. The only type this build executes.
    pub request_type: &'static str,
    /// `queued` | `running` | `succeeded` | `failed` | …
    pub status: String,
    /// Requested.
    pub created_at: DateTime<Utc>,
    /// Completed, when it has.
    pub completed_at: Option<DateTime<Utc>>,
    /// Whether a signed certificate exists for it yet.
    pub certificate_available: bool,
}

impl SubjectRequestView {
    fn new(row: &JobRow, workspace: WorkspaceId) -> Self {
        Self {
            object: "subject_request",
            id: row.id,
            workspace_id: row.workspace_id.unwrap_or(workspace),
            request_type: "erasure",
            status: row.status.as_str().to_owned(),
            created_at: row.created_at,
            completed_at: row.finished_at,
            certificate_available: matches!(row.status, tp_db::queue::JobStatus::Succeeded),
        }
    }
}

/// A page of subject requests.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SubjectRequestListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, newest first.
    pub data: Vec<SubjectRequestView>,
}

/// `POST /gdpr/subject_requests`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateSubjectRequest {
    /// The data subject's address. Normalised and hashed server-side; it is
    /// never stored in the request record.
    pub email: String,
    /// `access` | `erasure` | `rectification`.
    #[serde(rename = "type")]
    pub request_type: String,
    /// An operator note, for the audit trail.
    pub note: Option<String>,
}

impl tp_domain::error::Validate for CreateSubjectRequest {
    /// The two rules that matter — which types exist and which this build
    /// actually executes — need `REQUEST_TYPES` and the explanation that goes
    /// with the refusal, and the address is normalised rather than merely
    /// checked. Both stay in the handler. The impl exists because
    /// [`Idempotent`] deserializes through `ValidJson`.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        tp_domain::error::ValidationErrors::default().into_result()
    }
}

/// Record a data-subject request and start executing it.
///
/// `Idem: req` (design-api.md §1.8). An erasure is irreversible, and a retried
/// `POST` that started a second one would race the first over the same lead rows
/// and the same audit chain head. The dedupe key below already collapses two
/// enqueues into one job; the `Idempotency-Key` is what makes the *second
/// response* the same as the first, so the operator's retry reports the request
/// they actually have rather than looking like a fresh one.
///
/// **Session only.** [`require_person`] refuses an API key with `401`, and the
/// reasoning is on that function.
#[utoipa::path(
    post,
    path = "/gdpr/subject_requests",
    tag = "gdpr",
    request_body = CreateSubjectRequest,
    responses(
        (status = 202, description = "The request, as a job", body = SubjectRequestView),
        (status = 401, description = "An API key may not lodge a subject request; it is recorded against a person"),
        (status = 403, description = "The caller may not act on subject requests"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "An unparseable address, a request type this build does not execute, or no Idempotency-Key"),
    ),
)]
async fn create_subject_request(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<CreateSubjectRequest>,
) -> Result<Response, ApiError> {
    // The same scope that guards bulk lead egress. A subject request reaches
    // every table the export does, and an integration that cannot exfiltrate
    // leads must not be able to erase them either.
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)?;
    // …and, on top of the scope, a person. The certificate this produces names
    // its requester, and there is nowhere in `erasure_certificate` to say "a
    // credential asked". See `require_person`.
    let requester = require_person(scoped.principal())?;

    if !REQUEST_TYPES.contains(&body.request_type.as_str()) {
        return Err(ApiError::field(
            "/type",
            "unknown_type",
            format!("`{}` is not a subject-request type", body.request_type),
        ));
    }
    if body.request_type != "erasure" {
        // Refused, not queued-and-forgotten. An `access` request that is
        // accepted and never fulfilled leaves the controller believing an
        // obligation was met that was not.
        return Err(ApiError::field(
            "/type",
            "not_implemented",
            format!(
                "`{}` is not executed by this build; a subject access request is served today \
                 by POST /exports and a rectification by editing the lead. Only `erasure` \
                 runs here.",
                body.request_type
            ),
        ));
    }

    // Normalise before enqueuing so an unparseable address is a `422` now
    // rather than a dead-lettered job later.
    let normalized = tp_db::repo::lead::normalize_email(&body.email)
        .map_err(|problem| ApiError::field("/email", "invalid_email", problem.to_string()))?;

    let workspace = scoped.tenant.workspace_id;
    let now = state.ctx.now();
    let payload = ErasePayload {
        email: normalized.normalized.clone(),
        note: body.note,
        // The caller, matched on the credential rather than asked of
        // `Principal::user_id()` — which for an API key names its *minter*, a
        // person who did not lodge this request. This value is what
        // `erasure_certificate.requested_by_user_id` ends up holding.
        requested_by_user_id: Some(requester),
        requested_at: Some(now),
    };

    let job = Enqueue::new(ERASE_KIND, now)
        .for_workspace(workspace)
        // Serialised per workspace: two erasures running at once would contend
        // on the audit chain head and on the same lead rows.
        .locked_on(format!("workspace:{workspace}"))
        // Deduped on the subject digest, so a double-click is one erasure.
        .deduped_on(format!(
            "{ERASE_KIND}:{workspace}:{}",
            hex_digest(&normalized.sha256)
        ))
        .with_payload(serde_json::to_value(&payload).unwrap_or(serde_json::Value::Null))
        // `job.enqueued_by` is documented in `0060_queue_job.sql` as "user.id
        // when operator-triggered, else NULL", and `Enqueue::by_user` as "the
        // human who asked for this". Same value, same reason.
        .by_user(requester);

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let enqueued = tp_db::scoped_transaction(ctx.pool(), &scope, move |conn| {
            let job = job.clone();
            Box::pin(async move { tp_db::queue::enqueue::enqueue(&mut *conn, &job).await })
        })
        .await?;

        let row = inspect::get_job(ctx.pool(), &scope, enqueued.id)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
        let payload = serde_json::to_value(SubjectRequestView::new(&row, workspace))
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::ACCEPTED, payload))
    })
    .await
}

/// Query parameters for `GET /gdpr/subject_requests`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct SubjectRequestQuery {
    /// Page size.
    pub limit: Option<i64>,
    /// Filter by job status.
    pub status: Option<String>,
}

/// The register of subject requests.
#[utoipa::path(
    get,
    path = "/gdpr/subject_requests",
    tag = "gdpr",
    params(SubjectRequestQuery),
    responses((status = 200, description = "The requests", body = SubjectRequestListResponse)),
)]
async fn list_subject_requests(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<SubjectRequestQuery>,
) -> Result<Json<SubjectRequestListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AuditRead)?;
    let statuses = query
        .status
        .as_deref()
        .and_then(parse_status)
        .map(|status| vec![status])
        .unwrap_or_default();
    let filter = JobFilter {
        kinds: vec![ERASE_KIND.to_owned()],
        statuses,
        created_after: None,
        created_before: None,
        lock_key_prefix: None,
    };
    let rows = inspect::list_jobs(
        state.ctx.pool(),
        &scoped.tenant.scope,
        &filter,
        None,
        query.limit.unwrap_or(50).clamp(1, 200),
    )
    .await?;
    Ok(Json(SubjectRequestListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| SubjectRequestView::new(row, scoped.tenant.workspace_id))
            .collect(),
    }))
}

/// The certificate: what was erased, and the proof it happened.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CertificateView {
    /// Always `"erasure_certificate"`.
    pub object: &'static str,
    /// The certificate row.
    #[schema(value_type = String, format = Uuid)]
    pub id: uuid::Uuid,
    /// The subject, as `sha256` of the normalised address, hex. **Never the
    /// address**: a register of erased people is itself personal data.
    pub subject_sha256: String,
    /// Every table touched, with counts and nothing else.
    #[schema(value_type = Vec<Object>)]
    pub tables_touched: Vec<Coverage>,
    /// Total rows removed.
    pub rows_deleted: i64,
    /// Total rows kept with their personal fields cleared.
    pub rows_anonymized: i64,
    /// Whether the hash-only suppression entry survives.
    ///
    /// It does, always, and it is the one retention that protects the data
    /// subject rather than the operator: without it, the next CSV import would
    /// make an erased person contactable again.
    pub suppression_hash_retained: bool,
    /// When the erasure finished.
    pub completed_at: DateTime<Utc>,
    /// Hex HMAC over the canonical body.
    pub signature: String,
    /// Whether that signature still verifies against this instance's keyring.
    ///
    /// `false` means the row was edited, or the key that signed it is no longer
    /// loaded. Reported rather than hidden: a certificate that no longer
    /// verifies is exactly the thing a controller needs to know about.
    pub signature_valid: bool,
}

/// The proof for one erasure.
#[utoipa::path(
    get,
    path = "/gdpr/subject_requests/{id}/certificate",
    tag = "gdpr",
    params(("id" = String, Path, description = "The subject-request id")),
    responses(
        (status = 200, description = "The certificate", body = CertificateView),
        (status = 404, description = "No such request in this workspace"),
        (status = 409, description = "The erasure has not finished, so there is nothing to certify"),
    ),
)]
async fn get_certificate(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<JobId>,
) -> Result<Json<CertificateView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AuditRead)?;

    // 404 before 409: a caller who cannot see the request must not learn from
    // the status code that it exists.
    let row = inspect::get_job(state.ctx.pool(), &scoped.tenant.scope, id)
        .await?
        .filter(|row| row.kind == ERASE_KIND)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;

    let certificate = gdpr_erase::certificate_for_job(&state.ctx, &scoped.tenant.scope, id)
        .await
        .map_err(|_| ApiError::new(ErrorCode::NotFound))?;

    let Some(certificate) = certificate else {
        // The job exists but has produced no certificate. `409`, with the
        // status, so the caller can tell "still running" from "failed".
        return Err(ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            format!(
                "this erasure is `{}`; a certificate exists only once it has succeeded",
                row.status.as_str()
            ),
        ));
    };

    Ok(Json(CertificateView {
        object: "erasure_certificate",
        id: certificate.id,
        subject_sha256: certificate.subject_sha256,
        tables_touched: certificate.coverage,
        rows_deleted: certificate.rows_deleted,
        rows_anonymized: certificate.rows_anonymized,
        suppression_hash_retained: certificate.suppression_hash_retained,
        completed_at: certificate.completed_at,
        signature: certificate.signature,
        signature_valid: certificate.signature_valid,
    }))
}

/// The caller as a person, or a `401`.
///
/// # Why this is a refusal and not a null
///
/// Everywhere else in this codebase the answer to "an API key acted, and the
/// column means a person did" is to record `None` — `acting_person` in
/// `mailboxes.rs` does exactly that — and to record *what* acted alongside it,
/// in an `actor_kind` column. Neither move is available here.
///
/// `erasure_certificate` (`0170_data_lifecycle.sql`) has one attribution
/// column, `requested_by_user_id uuid references app_user(id) on delete set
/// null`. There is no `actor_kind`, no `api_key_id`, and the table carries no
/// `update` or `delete` grant, so a row cannot be corrected afterwards. That
/// leaves two possible values for an API key's request:
///
/// * the minter's id — a **false statement in a compliance record**, and the
///   worst instance of it in the repo, because the certificate exists to be
///   relied on later by a regulator who was not present and has no way to check;
/// * `NULL` — which in that column already means "the requester's account was
///   deleted" (`on delete set null`). Writing it for a live API key manufactures
///   an ambiguity in the one document whose purpose is to resolve one, and the
///   job row that might have disambiguated it is archived and then dropped.
///
/// So the honest answer for this route is neither: a credential may not lodge a
/// data-subject request unattended. The controller obligation being discharged
/// is a legal act by a natural person on a data subject's behalf, the erasure is
/// irreversible, and this module already refuses request types it cannot honour
/// rather than accepting them and leaving the controller believing otherwise.
/// Refusing a caller it cannot truthfully attribute is the same rule.
///
/// **This narrows who may call `POST /gdpr/subject_requests`** — previously any
/// principal holding `Permission::LeadExport`, now sessions only. It is a
/// permission change, stated here, in the module docs and in the OpenAPI
/// responses. An integration that needs to automate intake should file requests
/// through a person's session or gain a route of its own; it should not borrow
/// the name of whoever minted its key.
///
/// `401`, not `403`, matching `incidents.rs`: the honest statement is "this
/// credential cannot be used here", not "you lack a scope" — the scope check
/// above has already passed by the time this runs.
///
/// The two read routes are untouched. Reading the register or a certificate
/// makes no claim about anyone, so an API key may still do it.
fn require_person(principal: &Principal) -> Result<UserId, ApiError> {
    match principal {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            ErrorCode::Unauthenticated,
            "a data-subject request is recorded against the person who lodged it, and the \
             erasure certificate has nowhere to say that a credential asked; an API key cannot \
             lodge one",
        )),
    }
}

/// Hex, without pulling a formatting dependency into a dedupe key.
fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

// ── Standing privacy directives ─────────────────────────────────────────────

/// The four standing instructions this build records.
///
/// Deliberately **not** one flag. A sale opt-out and a marketing objection are
/// different demands under different statutes with different consequences, and
/// a single `do_not_process` boolean would let an instance report one as though
/// it discharged the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DirectiveKind {
    /// GDPR Art. 18. "Keep it, stop using it."
    ProcessingRestriction,
    /// GDPR Art. 21(2). Objection to direct marketing, which is absolute.
    MarketingObjection,
    /// CPRA §1798.120. Opt out of the sale **or sharing** of personal
    /// information. No GDPR equivalent.
    SaleOptOut,
    /// CPRA §1798.121. Limit the use and disclosure of sensitive personal
    /// information. No GDPR equivalent.
    SensitivePiLimit,
}

/// Every kind, for the vocabulary check and for the tests.
pub const DIRECTIVE_KINDS: &[DirectiveKind] = &[
    DirectiveKind::ProcessingRestriction,
    DirectiveKind::MarketingObjection,
    DirectiveKind::SaleOptOut,
    DirectiveKind::SensitivePiLimit,
];

/// How the instruction arrived. `gpc` is the Global Privacy Control signal,
/// which CPRA §1798.135(b) requires be treated as a valid opt-out request.
pub const DIRECTIVE_SOURCES: &[&str] = &["web_form", "email", "phone", "api", "operator", "gpc"];

/// The statutes a directive may cite.
pub const DIRECTIVE_REGIMES: &[&str] = &["gdpr", "ccpa", "other"];

/// Whether this build makes a directive bite, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// A hash-only `suppression_entry` is written, and the send path already
    /// consults it on every enqueue and every send. Mail stops.
    Suppression,
    /// Recorded and readable, and **nothing in this build consults it
    /// automatically**. There is no code here that sells or shares personal
    /// information, so there is no disclosure path of ours to gate; the
    /// operator's enrichment provider, CRM sync or exported file is where a
    /// disclosure happens, and gating those is the operator's obligation.
    RegisterOnly,
}

impl DirectiveKind {
    /// The database vocabulary. Matches `privacy_directive_kind`'s CHECK.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessingRestriction => "processing_restriction",
            Self::MarketingObjection => "marketing_objection",
            Self::SaleOptOut => "sale_opt_out",
            Self::SensitivePiLimit => "sensitive_pi_limit",
        }
    }

    /// Parse the wire value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        DIRECTIVE_KINDS
            .iter()
            .copied()
            .find(|kind| kind.as_str() == value)
    }

    /// What this build actually does about it.
    #[must_use]
    pub const fn enforcement(self) -> Enforcement {
        match self {
            Self::ProcessingRestriction | Self::MarketingObjection => Enforcement::Suppression,
            Self::SaleOptOut | Self::SensitivePiLimit => Enforcement::RegisterOnly,
        }
    }

    /// The `suppression_entry.reason` this kind writes, if it writes one.
    ///
    /// `marketing_objection` uses `unsubscribe`, which
    /// `tp_db::repo::suppression::is_unsuppressible` marks unremovable — an
    /// Art. 21(2) objection is the subject's decision and not the operator's to
    /// reverse. `processing_restriction` uses `global_do_not_contact`, which
    /// **is** removable, because a restriction can be lifted when its ground
    /// falls away and a permanent entry would misstate the right.
    #[must_use]
    pub const fn suppression_reason(self) -> Option<&'static str> {
        match self {
            Self::MarketingObjection => Some("unsubscribe"),
            Self::ProcessingRestriction => Some("global_do_not_contact"),
            Self::SaleOptOut | Self::SensitivePiLimit => None,
        }
    }

    /// The statute this kind comes from, verbatim, for the register and the UI.
    #[must_use]
    pub const fn citation(self) -> &'static str {
        match self {
            Self::ProcessingRestriction => "GDPR Art. 18",
            Self::MarketingObjection => "GDPR Art. 21(2)",
            Self::SaleOptOut => "CCPA/CPRA §1798.120",
            Self::SensitivePiLimit => "CCPA/CPRA §1798.121",
        }
    }

    /// The regime assumed when the caller does not name one.
    #[must_use]
    pub const fn default_regime(self) -> &'static str {
        match self {
            Self::ProcessingRestriction | Self::MarketingObjection => "gdpr",
            Self::SaleOptOut | Self::SensitivePiLimit => "ccpa",
        }
    }
}

/// May this kind be recorded as having been made under this statute?
///
/// The check exists because the register is a legal record and the two laws are
/// not interchangeable. There is no sale opt-out in the GDPR and no processing
/// restriction in the CPRA, so those pairings are refused rather than stored:
/// a row saying "Art. 18 restriction, CCPA" would be a false statement about
/// which right was exercised, and this module already refuses request types it
/// cannot honour rather than accepting them quietly.
///
/// `other` is always allowed. An operator may promise a subject any of these
/// contractually, in a jurisdiction with neither statute, and recording that
/// truthfully is better than forcing it to wear a law that does not apply.
#[must_use]
pub fn regime_permitted(kind: DirectiveKind, regime: &str) -> bool {
    match regime {
        "other" => true,
        "gdpr" => matches!(
            kind,
            DirectiveKind::ProcessingRestriction | DirectiveKind::MarketingObjection
        ),
        "ccpa" => matches!(
            kind,
            DirectiveKind::SaleOptOut | DirectiveKind::SensitivePiLimit
        ),
        _ => false,
    }
}

/// A directive, as the API renders it. **No address**, for the same reason the
/// subject-request register carries none.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DirectiveView {
    /// Always `"privacy_directive"`.
    pub object: &'static str,
    /// The directive id.
    #[schema(value_type = String, format = Uuid)]
    pub id: uuid::Uuid,
    /// The subject, as `sha256` of the normalised address, hex.
    pub subject_sha256: String,
    /// Which standing instruction this is.
    pub kind: DirectiveKind,
    /// The statute invoked.
    pub regime: String,
    /// The article or section, verbatim.
    pub citation: &'static str,
    /// What this build does about it.
    pub enforcement: Enforcement,
    /// Whether mail to this subject is now stopped by it. Derived from
    /// `enforcement`, and stated rather than left to be inferred.
    pub stops_sending: bool,
    /// How the instruction arrived.
    pub source: String,
    /// When the subject asked.
    pub requested_at: DateTime<Utc>,
    /// When it was recorded here.
    pub recorded_at: DateTime<Utc>,
    /// `user` | `api_key` | `system`.
    pub actor_kind: String,
    /// The intake reference, if one was supplied. Never an address.
    pub evidence_ref: Option<String>,
    /// When it was withdrawn, if it was.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Why it was withdrawn. Never null when `revoked_at` is set.
    pub revocation_reason: Option<String>,
}

impl DirectiveView {
    /// Build a view from a row, or `None` when the row carries a `kind` this
    /// build does not know.
    ///
    /// A `None` is a schema that has moved ahead of the binary. It is skipped
    /// rather than rendered as a guess, because guessing the kind of a privacy
    /// directive is guessing which right somebody exercised.
    fn from_row(row: &sqlx::postgres::PgRow) -> Option<Self> {
        let kind = DirectiveKind::parse(row.try_get::<String, _>("kind").ok()?.as_str())?;
        let enforcement = kind.enforcement();
        Some(Self {
            object: "privacy_directive",
            id: row.try_get("id").ok()?,
            subject_sha256: hex_digest(&row.try_get::<Vec<u8>, _>("subject_sha256").ok()?),
            kind,
            regime: row.try_get("regime").ok()?,
            citation: kind.citation(),
            enforcement,
            stops_sending: matches!(enforcement, Enforcement::Suppression),
            source: row.try_get("source").ok()?,
            requested_at: row.try_get("requested_at").ok()?,
            recorded_at: row.try_get("recorded_at").ok()?,
            actor_kind: row.try_get("actor_kind").ok()?,
            evidence_ref: row.try_get("evidence_ref").ok()?,
            revoked_at: row.try_get("revoked_at").ok()?,
            revocation_reason: row.try_get("revocation_reason").ok()?,
        })
    }
}

/// The columns every directive read selects.
///
/// A macro rather than a `const`, because `sqlx::query` takes a `SqlSafeStr`
/// and only a `&'static str` is one — a `format!` of the same text is a dynamic
/// SQL string the compiler refuses. `concat!` splices it at compile time, so the
/// three reads share one list and none of them can disagree with
/// [`DirectiveView::from_row`] about which columns exist. The same shape
/// `tp_db::repo::suppression::suppression_columns!` uses, for the same reason.
macro_rules! directive_columns {
    () => {
        "id, subject_sha256, kind, regime, enforcement, source, requested_at, recorded_at, \
         actor_kind, evidence_ref, revoked_at, revocation_reason"
    };
}

/// A page of directives.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DirectiveListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, newest first.
    pub data: Vec<DirectiveView>,
}

/// `POST /gdpr/directives`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RecordDirectiveRequest {
    /// The data subject's address. Normalised and hashed server-side; it is
    /// never stored on the directive.
    pub email: String,
    /// `processing_restriction` | `marketing_objection` | `sale_opt_out` |
    /// `sensitive_pi_limit`.
    pub kind: String,
    /// `gdpr` | `ccpa` | `other`. Defaults to the statute the kind comes from.
    pub regime: Option<String>,
    /// `web_form` | `email` | `phone` | `api` | `operator` | `gpc`.
    pub source: String,
    /// When the subject asked, if that is not now. A form submitted on Friday
    /// and imported on Monday was made on Friday.
    pub requested_at: Option<DateTime<Utc>>,
    /// An intake reference: a form id, a ticket, a message id. Must carry no
    /// `@`, so the register cannot become a list of addresses by way of a
    /// free-text column — the database enforces it too.
    pub evidence_ref: Option<String>,
}

impl tp_domain::error::Validate for RecordDirectiveRequest {
    /// Every rule here needs to say *which* vocabulary was missed and, for the
    /// kind/regime pair, *why the pairing is wrong under which law*. Those
    /// messages stay in the handler where the vocabularies live. The impl
    /// exists because [`ValidJson`] deserialises through it.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        tp_domain::error::ValidationErrors::default().into_result()
    }
}

/// Record a standing privacy directive.
///
/// **No `Idempotency-Key`, and that is deliberate.** A partial unique index on
/// `(workspace_id, subject_sha256, kind) where revoked_at is null` makes a
/// second identical POST a no-op that returns the directive already on file, so
/// a web form that double-submits records one opt-out. Demanding a key would
/// make the *unattended intake path* — the one CPRA §1798.135 exists to protect
/// — fail closed on a header a browser form has no way to mint.
///
/// **An API key may call this, unlike an erasure request.** The reason is in the
/// schema, not in a preference: `privacy_directive` carries `actor_kind`
/// alongside both credential columns, so a credential's record can say a
/// credential made it. `erasure_certificate` has one attribution column and no
/// `actor_kind`, which is exactly why [`require_person`] refuses a key there.
/// The difference between the two routes is a difference between two tables.
#[utoipa::path(
    post,
    path = "/gdpr/directives",
    tag = "gdpr",
    request_body = RecordDirectiveRequest,
    responses(
        (status = 201, description = "The directive, live", body = DirectiveView),
        (status = 403, description = "The caller may not write suppressions"),
        (status = 422, description = "An unparseable address, an unknown kind or source, a kind and regime that name different statutes, or an evidence reference containing an address"),
    ),
)]
async fn record_directive(
    State(state): State<AppState>,
    scoped: Scoped,
    ValidJson(body): ValidJson<RecordDirectiveRequest>,
) -> Result<(StatusCode, Json<DirectiveView>), ApiError> {
    // The same permission that guards the do-not-contact list. A directive that
    // stops mail *is* an entry on that list, and one that does not is a
    // neighbouring register of the same kind of decision.
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionWrite)?;

    let (kind, regime) = parse_directive_terms(&body)?;

    let normalized = tp_db::repo::lead::normalize_email(&body.email)
        .map_err(|problem| ApiError::field("/email", "invalid_email", problem.to_string()))?;

    let (actor_kind, actor_user, actor_key) = directive_actor(scoped.principal());
    let now = state.ctx.now();
    let requested_at = body.requested_at.unwrap_or(now);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;

    // Suppression FIRST, for the same reason `gdpr_erase` suppresses before it
    // erases: a worker or a request that dies between the two writes must leave
    // the subject over-protected rather than under-protected. The other order
    // leaves a subject who asked for mail to stop, with mail still flowing and a
    // register row saying it had been handled.
    if let Some(reason) = kind.suppression_reason() {
        let mut entry = NewEntry::address(normalized.normalized.clone(), reason);
        "hash".clone_into(&mut entry.entry_type);
        entry.value = None;
        entry.value_sha256 = Some(normalized.sha256.clone());
        entry.source = Some(format!("privacy_directive:{}", kind.as_str()));
        entry.evidence_ref = body.evidence_ref.clone();
        SuppressionService::new(state.ctx.clone())
            .add(&scope, workspace, &entry, actor_user)
            .await
            .map_err(|error| {
                ApiError::with_detail(
                    ErrorCode::InternalError,
                    format!("the directive was not recorded because mail could not be stopped first: {error}"),
                )
            })?;
    }

    let subject = normalized.sha256.clone();
    let evidence = body.evidence_ref.clone();
    let regime_value = regime.clone();
    let source = body.source.clone();
    let enforcement = match kind.enforcement() {
        Enforcement::Suppression => "suppression",
        Enforcement::RegisterOnly => "register_only",
    };
    let row = tp_db::scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let subject = subject.clone();
        let evidence = evidence.clone();
        let regime_value = regime_value.clone();
        let source = source.clone();
        Box::pin(async move {
            // `on conflict do nothing` against the partial unique index: a
            // re-submitted form is one directive, not a second one.
            sqlx::query(
                "insert into privacy_directive \
                     (id, workspace_id, subject_sha256, kind, regime, enforcement, source, \
                      requested_at, recorded_at, actor_kind, recorded_by_user_id, \
                      recorded_by_api_key_id, evidence_ref) \
                 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
                 on conflict do nothing",
            )
            .bind(uuid::Uuid::now_v7())
            .bind(workspace.as_uuid())
            .bind(&subject)
            .bind(kind.as_str())
            .bind(&regime_value)
            .bind(enforcement)
            .bind(&source)
            .bind(requested_at)
            .bind(now)
            .bind(actor_kind)
            .bind(actor_user.map(|id| id.as_uuid()))
            .bind(actor_key.map(|id| id.as_uuid()))
            .bind(evidence.as_deref())
            .execute(&mut *conn)
            .await?;

            let row = sqlx::query(concat!(
                "select ",
                directive_columns!(),
                " from privacy_directive \
                  where workspace_id = $1 and subject_sha256 = $2 and kind = $3 \
                    and revoked_at is null"
            ))
            .bind(workspace.as_uuid())
            .bind(&subject)
            .bind(kind.as_str())
            .fetch_optional(&mut *conn)
            .await?;
            Ok::<_, tp_db::DbError>(row)
        })
    })
    .await?;

    let view = row
        .as_ref()
        .and_then(DirectiveView::from_row)
        .ok_or_else(|| ApiError::new(ErrorCode::InternalError))?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// The vocabulary checks for [`record_directive`], lifted out whole.
///
/// Every branch here is a 422 about a *word the caller chose* — a kind, an
/// intake source, a regime, or an evidence reference — decided before anything
/// is written and without touching the request context. Keeping them together
/// is what lets the handler below read as the two writes it actually performs:
/// stop the mail, then record why.
///
/// Returns the parsed kind and the resolved regime, which is the caller's
/// `regime` when it gave one and the kind's own statute when it did not.
fn parse_directive_terms(
    body: &RecordDirectiveRequest,
) -> Result<(DirectiveKind, String), ApiError> {
    let kind = DirectiveKind::parse(&body.kind).ok_or_else(|| {
        ApiError::field(
            "/kind",
            "unknown_kind",
            format!(
                "`{}` is not a directive kind; this build records {}",
                body.kind,
                DIRECTIVE_KINDS
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
    })?;
    if !DIRECTIVE_SOURCES.contains(&body.source.as_str()) {
        return Err(ApiError::field(
            "/source",
            "unknown_source",
            format!(
                "`{}` is not an intake source; this build records {}",
                body.source,
                DIRECTIVE_SOURCES.join(", ")
            ),
        ));
    }
    let regime = body
        .regime
        .clone()
        .unwrap_or_else(|| kind.default_regime().to_owned());
    if !DIRECTIVE_REGIMES.contains(&regime.as_str()) {
        return Err(ApiError::field(
            "/regime",
            "unknown_regime",
            format!(
                "`{regime}` is not a regime; use {}",
                DIRECTIVE_REGIMES.join(", ")
            ),
        ));
    }
    if !regime_permitted(kind, &regime) {
        return Err(ApiError::field(
            "/regime",
            "regime_mismatch",
            format!(
                "`{}` is {} and cannot be recorded as a `{regime}` right; the two statutes are \
                 not interchangeable, and a register that said otherwise would misstate which \
                 right the subject exercised. Use `{}`, or `other` if this is a promise you make \
                 outside either law.",
                kind.as_str(),
                kind.citation(),
                kind.default_regime(),
            ),
        ));
    }
    if let Some(reference) = body.evidence_ref.as_deref()
        && reference.contains('@')
    {
        return Err(ApiError::field(
            "/evidence_ref",
            "address_in_evidence",
            "an intake reference may not contain an address: this register is hash-only so that \
             a list of people who objected cannot become a list of their addresses",
        ));
    }
    Ok((kind, regime))
}

/// The caller, as the three columns `privacy_directive_actor_agrees` permits.
///
/// The inverse of [`require_person`], and the difference is the schema. Here a
/// credential can be named as a credential, so an unattended CPRA intake form
/// posting with an API key records the truth instead of being refused or
/// borrowing its minter's name.
fn directive_actor(principal: &Principal) -> (&'static str, Option<UserId>, Option<ApiKeyId>) {
    match principal {
        Principal::Session(session) => ("user", Some(session.user_id), None),
        Principal::ApiKey(key) => ("api_key", None, Some(key.key_id)),
    }
}

/// Query parameters for `GET /gdpr/directives`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DirectiveQuery {
    /// Page size.
    pub limit: Option<i64>,
    /// Filter by kind.
    pub kind: Option<String>,
    /// `true` to include withdrawn directives. Default `false`.
    pub include_revoked: Option<bool>,
}

/// The register of standing directives.
#[utoipa::path(
    get,
    path = "/gdpr/directives",
    tag = "gdpr",
    params(DirectiveQuery),
    responses(
        (status = 200, description = "The directives", body = DirectiveListResponse),
        (status = 403, description = "The caller may not read suppressions"),
    ),
)]
async fn list_directives(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<DirectiveQuery>,
) -> Result<Json<DirectiveListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionRead)?;
    // An unrecognised kind filters to nothing rather than failing the listing:
    // the same choice `parse_status` makes above, for the same reason.
    let kind = query.kind.clone();
    let include_revoked = query.include_revoked.unwrap_or(false);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;

    let rows = tp_db::scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let kind = kind.clone();
        Box::pin(async move {
            let rows = sqlx::query(concat!(
                "select ",
                directive_columns!(),
                " from privacy_directive \
                  where workspace_id = $1 \
                    and ($2::text is null or kind = $2) \
                    and ($3 or revoked_at is null) \
                  order by recorded_at desc limit $4"
            ))
            .bind(workspace.as_uuid())
            .bind(kind.as_deref())
            .bind(include_revoked)
            .bind(limit)
            .fetch_all(&mut *conn)
            .await?;
            Ok::<_, tp_db::DbError>(rows)
        })
    })
    .await?;

    Ok(Json(DirectiveListResponse {
        object: "list",
        data: rows.iter().filter_map(DirectiveView::from_row).collect(),
    }))
}

/// Query parameters for `GET /gdpr/directives/check`.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct DirectiveCheckQuery {
    /// The address to look up. Hashed here; never stored by this call.
    pub email: String,
}

/// What one subject has on file.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DirectiveCheckResponse {
    /// Always `"privacy_directive_check"`.
    pub object: &'static str,
    /// The subject, as `sha256` of the normalised address, hex.
    pub subject_sha256: String,
    /// Every live directive for them.
    pub directives: Vec<DirectiveView>,
    /// Whether a live directive forbids selling or sharing this subject's data.
    ///
    /// **This is the field an operator's integration must read before disclosing
    /// anything to a third party.** Nothing in this build reads it for them,
    /// because nothing in this build discloses to a third party on its own; see
    /// the module docs and `docs/self-host/privacy.md`.
    pub sale_or_sharing_opted_out: bool,
    /// Whether a live directive limits the use of sensitive personal
    /// information. Same caveat.
    pub sensitive_use_limited: bool,
    /// Whether mail to this subject is stopped by a directive. Unlike the two
    /// fields above, this one is already enforced: the send path consults the
    /// suppression entry these directives write.
    pub sending_stopped: bool,
}

/// Has this subject lodged anything?
///
/// The lookup an operator's own disclosure path is supposed to make. It takes an
/// address because the caller already has one — the register is stored as a
/// digest precisely so that this is the only way in, and nobody can enumerate
/// the people who objected.
#[utoipa::path(
    get,
    path = "/gdpr/directives/check",
    tag = "gdpr",
    params(DirectiveCheckQuery),
    responses(
        (status = 200, description = "What is on file for that subject", body = DirectiveCheckResponse),
        (status = 403, description = "The caller may not read suppressions"),
        (status = 422, description = "An unparseable address"),
    ),
)]
async fn check_directives(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<DirectiveCheckQuery>,
) -> Result<Json<DirectiveCheckResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionRead)?;
    let normalized = tp_db::repo::lead::normalize_email(&query.email)
        .map_err(|problem| ApiError::field("/email", "invalid_email", problem.to_string()))?;

    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let subject = normalized.sha256.clone();
    let rows = tp_db::scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let subject = subject.clone();
        Box::pin(async move {
            let rows = sqlx::query(concat!(
                "select ",
                directive_columns!(),
                " from privacy_directive \
                  where workspace_id = $1 and subject_sha256 = $2 and revoked_at is null \
                  order by recorded_at desc"
            ))
            .bind(workspace.as_uuid())
            .bind(&subject)
            .fetch_all(&mut *conn)
            .await?;
            Ok::<_, tp_db::DbError>(rows)
        })
    })
    .await?;

    let directives: Vec<DirectiveView> = rows.iter().filter_map(DirectiveView::from_row).collect();
    let has = |wanted: DirectiveKind| directives.iter().any(|row| row.kind == wanted);
    Ok(Json(DirectiveCheckResponse {
        object: "privacy_directive_check",
        subject_sha256: hex_digest(&normalized.sha256),
        sale_or_sharing_opted_out: has(DirectiveKind::SaleOptOut),
        sensitive_use_limited: has(DirectiveKind::SensitivePiLimit),
        sending_stopped: directives
            .iter()
            .any(|row| matches!(row.enforcement, Enforcement::Suppression)),
        directives,
    }))
}

/// Query parameters for `DELETE /gdpr/directives/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct RevokeQuery {
    /// Why the subject withdrew it. Mandatory: the register must never show an
    /// instruction that stopped applying for no stated cause.
    pub reason: String,
}

/// Withdraw a directive.
///
/// A soft revocation — the table carries no `DELETE` grant, so "we have no
/// record of your opt-out" is not a state a successful call can produce.
///
/// **Withdrawing a directive does not lift the suppression it wrote.** Removing
/// a do-not-contact entry is its own deliberate act with its own audit trail and
/// its own refusal for `unsubscribe` and `complaint` entries, and quietly
/// re-opening the mail tap as a side effect of a register edit is precisely the
/// accident that machinery exists to prevent. The response says so.
#[utoipa::path(
    delete,
    path = "/gdpr/directives/{id}",
    tag = "gdpr",
    params(("id" = String, Path, description = "The directive id"), RevokeQuery),
    responses(
        (status = 200, description = "The withdrawn directive", body = DirectiveView),
        (status = 403, description = "The caller may not write suppressions"),
        (status = 404, description = "No such live directive in this workspace"),
    ),
)]
async fn revoke_directive(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<uuid::Uuid>,
    Query(query): Query<RevokeQuery>,
) -> Result<Json<DirectiveView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionWrite)?;
    if query.reason.trim().is_empty() {
        return Err(ApiError::field(
            "/reason",
            "reason_required",
            "a withdrawal carries its reason, so the register never shows an instruction that \
             stopped applying for no stated cause",
        ));
    }

    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    let now = state.ctx.now();
    let reason = query.reason.clone();
    // The minter of an API key did not withdraw anything, so the column that
    // means "a person did" stays null for one; `revoked_at` and the reason still
    // record that it happened.
    let by_user = match scoped.principal() {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    };

    let row = tp_db::scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let reason = reason.clone();
        Box::pin(async move {
            let row = sqlx::query(concat!(
                "update privacy_directive \
                    set revoked_at = $3, revoked_by_user_id = $4, revocation_reason = $5 \
                  where workspace_id = $1 and id = $2 and revoked_at is null \
                 returning ",
                directive_columns!()
            ))
            .bind(workspace.as_uuid())
            .bind(id)
            .bind(now)
            .bind(by_user.map(|id| id.as_uuid()))
            .bind(&reason)
            .fetch_optional(&mut *conn)
            .await?;
            Ok::<_, tp_db::DbError>(row)
        })
    })
    .await?;

    row.as_ref()
        .and_then(DirectiveView::from_row)
        .map(Json)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))
}

// ── The rights manifest ─────────────────────────────────────────────────────

/// How well a right is served by this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RightStatus {
    /// A mechanism exists here and executes the right end to end.
    Mechanism,
    /// A mechanism exists and does part of the job. What is missing is named.
    Partial,
    /// The instruction is recorded and readable, and nothing in this build acts
    /// on it automatically.
    RegisterOnly,
    /// Not a software mechanism at all. The operator's practices are the whole
    /// of it, and no dependency can supply them.
    OperatorOnly,
}

/// One right, and the truth about it.
#[derive(Debug, Clone, Copy, serde::Serialize, utoipa::ToSchema)]
pub struct RightEntry {
    /// `gdpr` | `ccpa`.
    pub regime: &'static str,
    /// The article or section, verbatim.
    pub citation: &'static str,
    /// The right's short name.
    pub right: &'static str,
    /// How well it is served.
    pub status: RightStatus,
    /// The endpoints that serve it, as `METHOD /path`, relative to `/api/v1`.
    ///
    /// Every one of these is resolved against the real router's OpenAPI
    /// document by `tests/privacy_rights_manifest.rs`. An entry naming a route
    /// that is not mounted fails the suite.
    pub endpoints: &'static [&'static str],
    /// What this build actually does. No aspiration.
    ///
    /// The one field on this struct nothing used to compare to anything, and
    /// the one that was wrong: it is free text, it is served from a route whose
    /// selling point is being generated from the code, and that provenance
    /// makes it read as more authoritative than the documentation. So
    /// `tests/privacy_rights_manifest.rs` now refuses a completeness claim here
    /// whenever [`Self::status`] is anything but [`RightStatus::Mechanism`],
    /// and binds the sentence describing the export archive to
    /// `tp_app::jobs::export::WORKSPACE_TABLES` in both directions.
    pub what_exists: &'static str,
    /// What the operator still has to do themselves. Never empty, because there
    /// is always something: they are the controller.
    pub operator_must: &'static str,
}

/// The manifest. Two statutes, listed separately, with their own citations.
///
/// This constant is the honest half of the feature and it is deliberately more
/// conservative than the feature list would allow. `Partial` and `RegisterOnly`
/// appear five times between them, and each one names what is missing rather
/// than describing what is present and stopping there.
pub const RIGHTS: &[RightEntry] = &[
    // ── GDPR ────────────────────────────────────────────────────────────────
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 15",
        right: "access",
        status: RightStatus::Partial,
        endpoints: &["POST /exports", "GET /exports/{id}"],
        what_exists: "JSONL in a zip with a signed download: one file per table on the \
             `WORKSPACE_TABLES` list in `crates/tp-app/src/jobs/export.rs`, with the \
             `FORBIDDEN_COLUMNS` credential columns written as `[excluded]`. It is \
             machine-readable and workspace-scoped rather than subject-scoped, and raw MIME \
             (`message_raw`) and four warmup tables are left out by design. The `manifest.json` \
             inside the archive is authoritative for a given build.",
        operator_must: "Extract the individual subject's rows from that archive. There is no per-subject \
             access bundle in this build: `POST /gdpr/subject_requests` refuses `type: access` \
             rather than accepting it and doing nothing.",
    },
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 16",
        right: "rectification",
        status: RightStatus::Partial,
        endpoints: &["PATCH /leads/{id}"],
        what_exists: "The personal fields on a lead are editable and the change is emitted as a \
             `lead_updated` event carrying the previous values, readable at `GET /events`. Two \
             things it is not: `PATCH /leads/{id}` drops `email`, because changing an address \
             changes the lead's identity and would orphan every suppression decision already \
             made about it; and the edit writes no `audit_log_entry`.",
        operator_must: "Take the request and make the correction. There is no subject-facing correction \
             route and no workflow that tracks a rectification to completion, and an inaccurate \
             *address* cannot be corrected in place through this route at all.",
    },
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 17",
        right: "erasure",
        status: RightStatus::Mechanism,
        endpoints: &[
            "POST /gdpr/subject_requests",
            "GET /gdpr/subject_requests",
            "GET /gdpr/subject_requests/{id}/certificate",
        ],
        what_exists: "An erasure job that clears the lead, the messages, the stored MIME, the thread \
             participants, the event payloads and the six redactable audit columns, writes a \
             tombstone and a hash-only suppression so a re-import cannot undo it, and issues a \
             signed certificate naming every table it touched with counts.",
        operator_must: "Erase the subject from anything outside this database — your own backups above all. \
             The certificate covers this instance's tables and says nothing about your snapshots.",
    },
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 18",
        right: "restriction of processing",
        status: RightStatus::Mechanism,
        endpoints: &["POST /gdpr/directives", "GET /gdpr/directives"],
        what_exists: "A `processing_restriction` directive writes a hash-only suppression entry, which \
             the send path consults at enqueue and again at send. Mail stops and the lead is \
             kept, which is what Art. 18 asks for and what erasure would get wrong.",
        operator_must: "Stop any processing outside sending — analytics you run elsewhere, a CRM you sync \
             to. The restriction stops this instance's mail; it cannot stop your other systems.",
    },
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 20",
        right: "data portability",
        status: RightStatus::Partial,
        endpoints: &["POST /exports", "GET /exports/{id}/download"],
        what_exists: "JSONL in a zip: structured, commonly used and machine-readable, which is the Art. 20 \
             test. The download is a signed URL that expires.",
        operator_must: "Scope the archive to the subject before handing it over. A workspace export contains \
             other people's data and giving it to a requester whole is a breach, not a response.",
    },
    RightEntry {
        regime: "gdpr",
        citation: "GDPR Art. 21(2)",
        right: "objection to direct marketing",
        status: RightStatus::Mechanism,
        endpoints: &["POST /gdpr/directives", "GET /gdpr/directives/check"],
        what_exists: "A `marketing_objection` directive writes an `unsubscribe` suppression, which this \
             product refuses to let an operator remove — the objection is absolute and the \
             decision is the subject's. One-click unsubscribe already does the same thing from \
             the recipient's side.",
        operator_must: "Nothing further inside this instance. Honour it in your other channels.",
    },
    // ── CCPA / CPRA. A different statute, listed separately on purpose. ─────
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.100, §1798.110, §1798.115",
        right: "right to know",
        status: RightStatus::Partial,
        endpoints: &["POST /exports", "GET /exports/{id}"],
        what_exists: "The same export that serves Art. 15: the categories collected are visible in the \
             archive's own structure.",
        operator_must: "Answer the parts an export cannot: the business or commercial purpose of collection, \
             and the categories of third parties you disclosed to. Those are facts about your \
             operation, not rows in this database.",
    },
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.105",
        right: "right to delete",
        status: RightStatus::Mechanism,
        endpoints: &["POST /gdpr/subject_requests"],
        what_exists: "The same erasure job and the same signed certificate.",
        operator_must: "Direct your own service providers to delete as well. §1798.105(c)(1) requires it and \
             this instance cannot reach them.",
    },
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.106",
        right: "right to correct",
        status: RightStatus::Partial,
        endpoints: &["PATCH /leads/{id}"],
        what_exists: "The same lead edit that serves Art. 16.",
        operator_must: "Take the request and make the correction; there is no intake workflow.",
    },
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.120, §1798.135",
        right: "opt out of sale or sharing",
        status: RightStatus::RegisterOnly,
        endpoints: &[
            "POST /gdpr/directives",
            "GET /gdpr/directives",
            "GET /gdpr/directives/check",
        ],
        what_exists: "A `sale_opt_out` directive is recorded against the subject's hash, is readable, and \
             accepts `source: gpc` for a Global Privacy Control signal. It changes nothing else, \
             and that is not a defect being hidden: this build contains no code that sells or \
             shares personal information, so there is no disclosure of ours to stop.",
        operator_must: "Gate your own disclosures on `GET /gdpr/directives/check` before every one — an \
             enrichment provider, a CRM sync, an advertising audience upload, a file you send \
             someone. If you do sell or share, you must also publish a `Do Not Sell or Share My \
             Personal Information` link; this software does not host your public site.",
    },
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.121",
        right: "limit use of sensitive personal information",
        status: RightStatus::RegisterOnly,
        endpoints: &["POST /gdpr/directives", "GET /gdpr/directives/check"],
        what_exists: "A `sensitive_pi_limit` directive is recorded and readable. This product's own schema \
             holds business-contact data rather than the §1798.140(ae) categories, so there is \
             nothing here for it to restrict by default.",
        operator_must: "Know whether your custom fields hold sensitive personal information — a free-text \
             column can hold anything — and honour the limit wherever they are used.",
    },
    RightEntry {
        regime: "ccpa",
        citation: "CCPA/CPRA §1798.125",
        right: "non-retaliation",
        status: RightStatus::OperatorOnly,
        endpoints: &[],
        what_exists: "Nothing. There is no mechanism here and there could not be one.",
        operator_must: "Not treat a consumer differently for exercising a right. That is a property of how \
             you behave, and no dependency can supply it.",
    },
];

/// The rights manifest response.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RightsResponse {
    /// Always `"privacy_rights"`.
    pub object: &'static str,
    /// Every right, per statute.
    pub data: &'static [RightEntry],
    /// The sentence this whole endpoint exists to make unavoidable.
    pub controller_notice: &'static str,
}

/// The sentence that must not be softened anywhere this manifest is rendered.
pub const CONTROLLER_NOTICE: &str = "You are the controller and the business. This software supplies mechanisms; compliance is a \
     property of your organisation's practices — your retention policy, your data-processing \
     agreements with sub-processors, your breach notification — and no dependency can supply it \
     for you.";

/// Which rights this build serves, and how honestly.
#[utoipa::path(
    get,
    path = "/gdpr/rights",
    tag = "gdpr",
    responses((status = 200, description = "The rights manifest", body = RightsResponse)),
)]
async fn list_rights(scoped: Scoped) -> Result<Json<RightsResponse>, ApiError> {
    // Readable by anyone who can read the workspace. It contains no personal
    // data at all — it is a statement about this build — and gating it behind an
    // administrative permission would keep it from the person most likely to
    // need it.
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)?;
    Ok(Json(RightsResponse {
        object: "privacy_rights",
        data: RIGHTS,
        controller_notice: CONTROLLER_NOTICE,
    }))
}

// ── What is retained, and for how long ──────────────────────────────────────

/// One retention class as it applies to this workspace.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RetentionClassView {
    /// The catalogue key.
    pub class: String,
    /// What it holds, from the catalogue.
    pub description: String,
    /// The physical table.
    pub target_table: String,
    /// `partition_drop` | `row_delete` | `bytes_only`.
    pub method: String,
    /// The catalogue default. `null` means "keep until something deletes it".
    pub default_days: Option<i32>,
    /// This workspace's override, if it set one.
    pub retain_days: Option<i32>,
    /// What actually applies: the override, else the default. `null` means
    /// nothing prunes this class on a schedule.
    pub effective_days: Option<i32>,
    /// The floor the catalogue will not let a workspace go below.
    pub min_days: i32,
    /// Whether a workspace may change it at all.
    pub tenant_editable: bool,
    /// Whether the table is on `PROTECTED_TABLES` and retention may never touch
    /// it whatever the catalogue says — suppression, tombstones and erasure
    /// certificates.
    pub protected: bool,
    /// When a sweep of this class last completed without failing. **`null`
    /// means no such sweep has ever run**, which is the difference between a
    /// retention policy and a retention practice, and the reason this field is
    /// here rather than a promise.
    ///
    /// Passes that failed outright are excluded, so this never reports an
    /// attempt that blew up as if it had pruned. Passes that were *skipped* are
    /// currently included, and some skip reasons also delete nothing.
    ///
    /// Treat it as evidence that retention is running, **not** as a guarantee
    /// that any specific record is gone. Its precise meaning also varies with
    /// `method` — for a partitioned class it marks every pass, for a row-level
    /// class only a pass that deleted something. Both of those are known
    /// questions, written up against the query in `retention_disclosure`.
    pub last_run_at: Option<DateTime<Utc>>,
}

/// The retention disclosure.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RetentionResponse {
    /// Always `"retention_disclosure"`.
    pub object: &'static str,
    /// Every class in the catalogue, with this workspace's choices applied.
    pub data: Vec<RetentionClassView>,
    /// What is kept forever on purpose, and why.
    pub never_pruned: &'static [&'static str],
    /// What this disclosure does not cover.
    pub not_covered: &'static str,
}

/// What is kept regardless of the catalogue, stated rather than implied.
const NEVER_PRUNED: &[&str] = &[
    "suppression_entry — a do-not-contact decision must outlive the data it protects",
    "lead_tombstone — so a re-import cannot silently resurrect an erased person",
    "erasure_certificate — proof of an erasure outlives the erasure",
];

/// What is kept, and for how long.
#[utoipa::path(
    get,
    path = "/gdpr/retention",
    tag = "gdpr",
    responses(
        (status = 200, description = "The retention disclosure", body = RetentionResponse),
        (status = 403, description = "The caller may not read the workspace"),
    ),
)]
async fn retention_disclosure(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<RetentionResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)?;
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;

    let rows = tp_db::scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        Box::pin(async move {
            // `retention_run` is read through the same scoped connection, so a
            // workspace sees its own runs and the instance-wide ones its policy
            // was applied by, and nobody else's.
            //
            // `status <> 'failed'` keeps this number meaning what it meant
            // before the failed path had a producer at all. A failed pass
            // deletes nothing, and this field is a disclosure: a tenant reading
            // `last_run_at = yesterday` is being told their expired data is
            // gone. Counting an attempt that blew up would turn the fix that
            // made failures *visible* into a way of over-claiming to the person
            // the promise was made to. The failures are still readable — in
            // `retention_run` itself, where an operator looks — and a class
            // that has only ever failed correctly reports `null`, "never run".
            //
            // ─── KNOWN QUESTION, deliberately not answered here ─────────────
            //
            // `'skipped'` is still counted, and a skipped pass also deletes
            // nothing. The CHECK on `retention_run.status` admits four values,
            // but only two writers exist — `record_run` binds `'succeeded'` or
            // `'skipped'`, `record_failure` writes the literal `'failed'` — so
            // nothing writes `'running'` and this predicate means, exactly,
            // *succeeded or skipped*. (Verified against the live catalogue, not
            // inherited.)
            //
            // `'skipped'` is not one thing. `services/retention.rs` produces it
            // for six reasons, and they do not deserve the same treatment:
            //
            //   correctly did nothing — counting these is right
            //     * "not a partition_drop class"
            //     * "unlimited retention"                (nothing ever expires)
            //   a schema or catalogue gap — counting these over-claims
            //     * "`X` has no partition_registry row"
            //     * "the catalogue names no time column"
            //     * "method `X` is not per-workspace work"
            //   a contained failure — counting these over-claims most of all
            //     * "partition maintenance failed for `X` on N partition(s)"
            //
            // That last one is 0209's containment path, and it is uncomfortable
            // in a specific direction: **the better the containment works, the
            // more real failures land in the bucket this disclosure counts.** It
            // over-claims by precisely the argument used to exclude `'failed'`,
            // and the same event is classified differently depending only on
            // whether the PL/pgSQL handler caught it.
            //
            // Not fixed here, and the reason is not oversight:
            //
            //  1. `and status <> 'skipped'` is blunt in the other direction.
            //     Three of the six reasons are legitimate no-ops, and for a
            //     class whose *steady state* is one of them — a `row_delete`
            //     class a workspace set to keep forever, which records
            //     `'skipped'` ("unlimited retention") on every pass and nothing
            //     else, ever — it would report `null`, "never run", for a class
            //     the sweep reaches every hour. That replaces one
            //     undifferentiated answer with another.
            //  2. Separating the six *today* means matching on
            //     `error->>'message'` with a LIKE against English prose authored
            //     in `services/retention.rs`. A compliance surface that breaks
            //     when someone rewords a log string is worse than the
            //     over-claim it fixes.
            //  3. The real defect is the axis, not the predicate. `last_run_at`
            //     is being asked to carry two promises — "the schedule is
            //     working" and "your expired data is gone" — and one timestamp
            //     cannot. The tempting third option, "only count runs that
            //     actually deleted something", does not rescue the second
            //     reading either: `sweep` records a `'succeeded'` row for every
            //     partition_drop class on every pass whether or not a partition
            //     was ripe, so for a class whose partitions come due monthly
            //     that rule would report "never run" for most of the month.
            //
            //     And note what that comparison exposes, which is worse than
            //     the `'skipped'` question and was found while writing this
            //     note: **the two halves of the catalogue already disagree
            //     about what this field measures, today, before any predicate
            //     changes.** `sweep` calls `record_run` unconditionally for
            //     partition classes, while `prune_workspace` calls it only when
            //     `rows_deleted > 0 || rows_blanked > 0 || skipped.is_some()`.
            //     So for a partition class `last_run_at` means "the sweep
            //     reached this class", and for a `row_delete` class it means
            //     "the sweep last deleted something for this class" — two
            //     different promises under one field name, decided by the
            //     class's `method`. Any real fix has to settle that first;
            //     tightening the status predicate on top of it just adds a
            //     third meaning.
            //
            // The shape a fix would take, when someone takes it: give the
            // contained-failure path its own `error->>'code'` (it writes
            // `retention_skipped` today; `retention_contained_failure` would do)
            // so this subquery and an operator's own queries can separate 0209's
            // caught failures from genuine no-ops without parsing prose — then
            // exclude those here alongside `'failed'`, and put the rest of the
            // truth in a second field rather than overloading this one. That is
            // a `ClassReport` shape change plus a new field on a published
            // disclosure, which is a product decision and not a cleanup.
            let rows = sqlx::query(
                "select c.key, c.description, c.target_table, c.method, c.default_days, \
                        c.min_days, c.tenant_editable, p.retain_days, \
                        (select max(r.started_at) from retention_run r \
                          where r.class = c.key and r.status <> 'failed') as last_run_at \
                   from retention_class c \
                   left join retention_policy p \
                     on p.class = c.key and p.workspace_id = $1 \
                  order by c.key",
            )
            .bind(workspace.as_uuid())
            .fetch_all(&mut *conn)
            .await?;
            Ok::<_, tp_db::DbError>(rows)
        })
    })
    .await?;

    let protected = tp_app::services::retention::PROTECTED_TABLES;
    let data = rows
        .iter()
        .filter_map(|row| {
            let default_days: Option<i32> = row.try_get("default_days").ok()?;
            let retain_days: Option<i32> = row.try_get("retain_days").ok()?;
            let target_table: String = row.try_get("target_table").ok()?;
            Some(RetentionClassView {
                class: row.try_get("key").ok()?,
                description: row.try_get("description").ok()?,
                method: row.try_get("method").ok()?,
                protected: protected.contains(&target_table.as_str()),
                target_table,
                default_days,
                retain_days,
                effective_days: retain_days.or(default_days),
                min_days: row.try_get("min_days").ok()?,
                tenant_editable: row.try_get("tenant_editable").ok()?,
                last_run_at: row.try_get("last_run_at").ok()?,
            })
        })
        .collect();

    Ok(Json(RetentionResponse {
        object: "retention_disclosure",
        data,
        never_pruned: NEVER_PRUNED,
        not_covered: "Your database backups. This disclosure describes what this instance prunes from its \
             own tables; nothing here reaches a snapshot you took, and your backup rotation is \
             the retention policy you have to write yourself.",
    }))
}

/// Parse a status filter, ignoring one we do not recognise rather than failing
/// the whole listing on a typo.
fn parse_status(value: &str) -> Option<tp_db::queue::JobStatus> {
    use tp_db::queue::JobStatus;
    match value {
        "queued" => Some(JobStatus::Queued),
        "running" => Some(JobStatus::Running),
        "succeeded" => Some(JobStatus::Succeeded),
        "failed" => Some(JobStatus::Failed),
        "cancelled" => Some(JobStatus::Cancelled),
        "expired" => Some(JobStatus::Expired),
        "dead_lettered" => Some(JobStatus::DeadLettered),
        _ => None,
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
    fn a_session_lodges_the_request_as_itself() {
        let jo = UserId::new();
        assert_eq!(require_person(&session_principal(jo)).ok(), Some(jo));
    }

    #[test]
    fn an_api_key_cannot_lodge_a_subject_request_under_its_minters_name() {
        // The whole point. `user_id()` still names the minter — that is the
        // right answer for the audit log and it is pinned here so the
        // difference between the two questions stays visible — but the
        // certificate names its requester, and the minter did not make this
        // request. A key minted in March cannot lodge an erasure in August
        // under the name of someone who may have left in April.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution is unchanged; it is simply not an `is this a person` test"
        );
        let refusal = require_person(&key).expect_err("an API key is not a person");
        assert_eq!(refusal.code(), ErrorCode::Unauthenticated);
    }

    #[test]
    fn an_instance_provisioned_key_is_refused_for_the_same_reason() {
        // A key with no creator would already have written NULL into
        // `requested_by_user_id`. It is refused too: NULL in that column means
        // "the requester's account was deleted", and a live credential is not
        // that.
        assert!(require_person(&api_key_principal(None)).is_err());
    }

    #[test]
    fn the_three_documented_request_types_are_recognised() {
        for kind in ["access", "erasure", "rectification"] {
            assert!(REQUEST_TYPES.contains(&kind));
        }
        assert!(!REQUEST_TYPES.contains(&"deletion"));
    }

    #[test]
    fn hex_is_hex() {
        assert_eq!(hex_digest(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex_digest(&[]), "");
    }

    #[test]
    fn an_unrecognised_status_filter_is_ignored_rather_than_fatal() {
        assert!(parse_status("nonsense").is_none());
        assert!(parse_status("succeeded").is_some());
    }

    // ── the two statutes stay two statutes ──────────────────────────────────

    #[test]
    fn a_sale_opt_out_cannot_be_recorded_as_a_gdpr_right() {
        // There is no sale opt-out in the GDPR. A register row saying otherwise
        // would misstate which right the subject exercised, on the document a
        // controller would produce to show they honoured it.
        assert!(!regime_permitted(DirectiveKind::SaleOptOut, "gdpr"));
        assert!(!regime_permitted(DirectiveKind::SensitivePiLimit, "gdpr"));
        assert!(regime_permitted(DirectiveKind::SaleOptOut, "ccpa"));
    }

    #[test]
    fn an_article_18_restriction_cannot_be_recorded_as_a_ccpa_right() {
        // And the converse. The CPRA has no restriction-of-processing right;
        // its nearest neighbour is the §1798.121 limit, which is a different
        // demand about a different category of data.
        assert!(!regime_permitted(
            DirectiveKind::ProcessingRestriction,
            "ccpa"
        ));
        assert!(!regime_permitted(DirectiveKind::MarketingObjection, "ccpa"));
        assert!(regime_permitted(
            DirectiveKind::ProcessingRestriction,
            "gdpr"
        ));
    }

    #[test]
    fn every_kind_may_be_a_promise_made_outside_either_law() {
        // An operator in a jurisdiction with neither statute may still offer
        // any of these. Recording that truthfully beats forcing it to wear a
        // law that does not apply.
        for kind in DIRECTIVE_KINDS {
            assert!(regime_permitted(*kind, "other"));
        }
        assert!(!regime_permitted(DirectiveKind::SaleOptOut, "lgpd"));
    }

    #[test]
    fn every_kinds_default_regime_is_one_it_is_allowed_to_claim() {
        // The default must never produce a row the explicit path would refuse.
        for kind in DIRECTIVE_KINDS {
            assert!(
                regime_permitted(*kind, kind.default_regime()),
                "`{}` defaults to a regime it may not be recorded under",
                kind.as_str()
            );
        }
    }

    // ── enforcement is stated, never implied ────────────────────────────────

    #[test]
    fn exactly_the_two_kinds_that_stop_mail_write_a_suppression() {
        // The property that makes `stops_sending` true rather than aspirational:
        // a kind enforced by suppression has a reason to write, and a kind that
        // is register-only has none. A future kind that claimed enforcement
        // without a reason would silently enforce nothing.
        for kind in DIRECTIVE_KINDS {
            assert_eq!(
                matches!(kind.enforcement(), Enforcement::Suppression),
                kind.suppression_reason().is_some(),
                "`{}` claims an enforcement its suppression reason does not back",
                kind.as_str()
            );
        }
    }

    #[test]
    fn a_marketing_objection_is_not_the_operators_to_reverse() {
        // `is_unsuppressible` is what refuses the removal, and it keys off the
        // reason. An Art. 21(2) objection is absolute, so it must land on a
        // reason that machinery already protects.
        let reason = DirectiveKind::MarketingObjection
            .suppression_reason()
            .expect("an objection stops mail");
        assert!(tp_db::repo::suppression::is_unsuppressible(reason));
    }

    #[test]
    fn a_restriction_can_be_lifted_because_the_right_can_be() {
        // The converse, and it is not an oversight: Art. 18 restriction ends
        // when its ground does, so an unremovable entry would misstate it.
        let reason = DirectiveKind::ProcessingRestriction
            .suppression_reason()
            .expect("a restriction stops mail");
        assert!(!tp_db::repo::suppression::is_unsuppressible(reason));
    }

    #[test]
    fn the_reasons_a_directive_writes_are_reasons_the_schema_allows() {
        // A reason outside `suppression_entry_reason_chk` would be a directive
        // that 500s at the moment somebody exercises a right.
        for kind in DIRECTIVE_KINDS {
            if let Some(reason) = kind.suppression_reason() {
                assert!(
                    tp_app::services::suppression::REASONS.contains(&reason),
                    "`{reason}` is not in the schema's reason vocabulary"
                );
            }
        }
    }

    #[test]
    fn a_kind_round_trips_through_its_wire_value() {
        for kind in DIRECTIVE_KINDS {
            assert_eq!(DirectiveKind::parse(kind.as_str()), Some(*kind));
        }
        assert_eq!(DirectiveKind::parse("do_not_sell"), None);
    }

    // ── the manifest tells the truth about itself ───────────────────────────

    #[test]
    fn the_manifest_covers_both_statutes_and_keeps_them_apart() {
        let gdpr = RIGHTS.iter().filter(|r| r.regime == "gdpr").count();
        let ccpa = RIGHTS.iter().filter(|r| r.regime == "ccpa").count();
        assert!(gdpr >= 6, "the six GDPR rights in scope are all listed");
        assert!(ccpa >= 5, "the CPRA rights in scope are all listed");
        for entry in RIGHTS {
            assert!(
                ["gdpr", "ccpa"].contains(&entry.regime),
                "`{}` is not one of the two statutes this manifest describes",
                entry.citation
            );
            // The citation names its own statute. A GDPR row citing a CPRA
            // section is the flattening this whole design exists to prevent.
            let expected = if entry.regime == "gdpr" {
                "GDPR"
            } else {
                "CCPA"
            };
            assert!(
                entry.citation.starts_with(expected),
                "`{}` is filed under {} but cites {expected} nowhere",
                entry.citation,
                entry.regime
            );
        }
    }

    #[test]
    fn the_opt_out_of_sale_is_present_and_is_not_claimed_to_be_enforced() {
        // The gap this package was written to close, and the honesty that has
        // to travel with it. If somebody later upgrades this to `Mechanism`
        // without wiring a disclosure path to `check_directives`, this fails.
        let entry = RIGHTS
            .iter()
            .find(|r| r.right == "opt out of sale or sharing")
            .expect("the CPRA opt-out is the right most likely to be missing");
        assert_eq!(entry.regime, "ccpa");
        assert_eq!(entry.status, RightStatus::RegisterOnly);
        assert!(
            entry.operator_must.contains("/gdpr/directives/check"),
            "an opt-out nothing consults automatically must tell the operator what to consult"
        );
    }

    #[test]
    fn every_right_names_something_the_operator_still_has_to_do() {
        // There is always something: they are the controller. An empty
        // `operator_must` would be this manifest quietly implying the software
        // finished the job.
        for entry in RIGHTS {
            assert!(
                !entry.operator_must.trim().is_empty(),
                "`{}` claims the operator has nothing left to do",
                entry.citation
            );
            assert!(
                !entry.what_exists.trim().is_empty(),
                "`{}` describes no mechanism at all",
                entry.citation
            );
        }
    }

    #[test]
    fn a_right_with_no_mechanism_names_no_endpoint_and_a_served_one_names_at_least_one() {
        for entry in RIGHTS {
            match entry.status {
                RightStatus::OperatorOnly => assert!(
                    entry.endpoints.is_empty(),
                    "`{}` has no mechanism, so it must not point at one",
                    entry.citation
                ),
                _ => assert!(
                    !entry.endpoints.is_empty(),
                    "`{}` claims a mechanism and names no route to it",
                    entry.citation
                ),
            }
        }
    }

    #[test]
    fn the_controller_notice_says_who_is_responsible() {
        // The one sentence that must survive every rewrite of this surface.
        assert!(CONTROLLER_NOTICE.contains("controller"));
        assert!(CONTROLLER_NOTICE.contains("practices"));
        assert!(
            !CONTROLLER_NOTICE
                .to_lowercase()
                .contains("makes you compliant"),
            "no build of this product may claim to make anybody compliant"
        );
    }

    #[test]
    fn the_never_pruned_list_matches_the_tables_retention_actually_protects() {
        // The disclosure names three tables as kept forever. If retention's
        // deny-list stopped protecting one of them, this screen would be
        // promising a survival the sweeper no longer provides.
        for table in ["suppression_entry", "lead_tombstone", "erasure_certificate"] {
            assert!(
                tp_app::services::retention::PROTECTED_TABLES.contains(&table),
                "`{table}` is disclosed as never pruned but is not on the deny-list"
            );
            assert!(
                NEVER_PRUNED.iter().any(|line| line.starts_with(table)),
                "`{table}` is protected but the disclosure does not say so"
            );
        }
    }

    // ── attribution ─────────────────────────────────────────────────────────

    #[test]
    fn an_api_key_records_a_directive_as_a_credential_and_not_as_its_minter() {
        // The inverse of the erasure route's refusal, and the difference is the
        // schema: `privacy_directive` has an `actor_kind` and both credential
        // columns, so a credential can be named as one. An unattended CPRA
        // intake form must not be refused, and must not borrow a person's name.
        let minter = UserId::new();
        let (kind, user, key) = directive_actor(&api_key_principal(Some(minter)));
        assert_eq!(kind, "api_key");
        assert_eq!(user, None, "the minter did not lodge this opt-out");
        assert!(key.is_some(), "the credential that did must be named");
    }

    #[test]
    fn a_session_records_a_directive_as_the_person_it_is() {
        let jo = UserId::new();
        let (kind, user, key) = directive_actor(&session_principal(jo));
        assert_eq!(kind, "user");
        assert_eq!(user, Some(jo));
        assert_eq!(key, None);
    }

    #[test]
    fn the_actor_columns_satisfy_the_schemas_agreement_constraint() {
        // `privacy_directive_actor_agrees` refuses a row that names a person
        // while claiming a credential acted, or vice versa. Checked here so the
        // failure is a test rather than a 500 at the moment of an opt-out.
        for principal in [
            session_principal(UserId::new()),
            api_key_principal(Some(UserId::new())),
            api_key_principal(None),
        ] {
            let (kind, user, key) = directive_actor(&principal);
            let agrees = match kind {
                "user" => user.is_some() && key.is_none(),
                "api_key" => key.is_some(),
                _ => user.is_none() && key.is_none(),
            };
            assert!(agrees, "`{kind}` disagrees with the columns it was given");
        }
    }

    #[test]
    fn the_vocabularies_match_the_migrations_check_constraints() {
        // Hand-checked against `0190_privacy_directives.sql`. A value this
        // module accepts and the schema refuses is a 500 at the moment somebody
        // exercises a right, which is the worst time for one.
        for source in DIRECTIVE_SOURCES {
            assert!(source.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
        }
        assert!(
            DIRECTIVE_SOURCES.contains(&"gpc"),
            "CPRA §1798.135(b) requires a Global Privacy Control signal be honoured as an \
             opt-out request, so the register has to be able to say one arrived"
        );
        assert_eq!(DIRECTIVE_REGIMES, &["gdpr", "ccpa", "other"]);
    }
}
