//! `suppression` endpoints — address, domain and company do-not-contact.
//!
//! # The one refusal this surface makes on the recipient's behalf
//!
//! A `complaint` or `unsubscribe` entry cannot be deleted: `403
//! unsuppression_forbidden`. The decision is the recipient's and it is not the
//! operator's to reverse. Every other entry is removable with a **mandatory
//! reason**, so an unsuppression is auditable and the entry is recoverable.
//!
//! # Checked twice
//!
//! `POST /suppression/check` is the same code the sender calls at enqueue and
//! again at send. Exposing it means an operator can answer "would this send?"
//! without sending, and it means there is exactly one implementation of the
//! rule.
//!
//! # Who is recorded as having added or lifted an entry
//!
//! [`acting_person`], and an API key is recorded as nobody. **Who may call
//! these routes is unchanged** — see that function for why an integration
//! importing a do-not-contact list is legitimate here in a way that an API key
//! lodging a GDPR erasure is not.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::suppression::{NewEntry, Subject, SuppressionError, SuppressionService};
use tp_db::repo::suppression::SuppressionRow;
use tp_domain::auth::Permission;
use tp_domain::ids::{SuppressionEntryId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The separated scope `DELETE /suppression/{id}` needs, over and above the
/// `suppression:write` that `Permission::SuppressionWrite` resolves to.
const UNSUPPRESS_SCOPE: &str = "suppression:unsuppress";

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_entries, create_entry))
        .routes(routes!(bulk_create))
        .routes(routes!(check))
        .routes(routes!(summary))
        .routes(routes!(delete_entry))
}

/// The `suppression_entry` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SuppressionView {
    /// Always `"suppression_entry"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SuppressionEntryId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `email` | `domain` | `company` | `hash`.
    pub entry_type: String,
    /// The normalised value. Absent for a hash-only entry, which by design
    /// carries no plaintext.
    pub value: Option<String>,
    /// Whether a domain entry covers subdomains.
    pub include_subdomains: bool,
    /// Why.
    pub reason: String,
    /// `workspace` or `campaign`.
    pub scope: String,
    /// Whether the operator may remove it. `true` for complaints and
    /// unsubscribes, and `DELETE` on one of those is refused.
    pub unsuppressible: bool,
    /// The bounce, message or thread that caused it.
    pub evidence_ref: Option<String>,
    /// Added.
    pub created_at: DateTime<Utc>,
}

impl SuppressionView {
    fn new(row: &SuppressionRow) -> Self {
        Self {
            object: "suppression_entry",
            id: row.id,
            workspace_id: row.workspace_id,
            entry_type: row.entry_type.clone(),
            value: row.value.clone(),
            include_subdomains: row.include_subdomains,
            reason: row.reason.clone(),
            scope: row.scope.clone(),
            unsuppressible: row.unsuppressible,
            evidence_ref: row.evidence_ref.clone(),
            created_at: row.created_at,
        }
    }
}

/// A page of entries.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SuppressionListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<SuppressionView>,
}

/// Query parameters for `GET /suppression`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct SuppressionQuery {
    /// `email` | `domain` | `company` | `hash`.
    pub entry_type: Option<String>,
    /// Filter by reason.
    pub reason: Option<String>,
    /// Substring search over values.
    pub q: Option<String>,
    /// Page size.
    pub limit: Option<i64>,
}

/// The workspace's suppression list.
#[utoipa::path(
    get,
    path = "/suppressions",
    tag = "suppression",
    params(SuppressionQuery),
    responses((status = 200, description = "The entries", body = SuppressionListResponse)),
)]
async fn list_entries(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<SuppressionQuery>,
) -> Result<Json<SuppressionListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionRead)?;
    let rows = SuppressionService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.entry_type.as_deref(),
            query.reason.as_deref(),
            query.q.as_deref(),
            None,
            query.limit.unwrap_or(100),
        )
        .await?;
    Ok(Json(SuppressionListResponse {
        object: "list",
        data: rows.iter().map(SuppressionView::new).collect(),
    }))
}

/// `POST /suppression`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateSuppressionRequest {
    /// `email` | `domain` | `company` | `hash`. Defaults to `email`.
    pub entry_type: Option<String>,
    /// The address or domain.
    pub value: Option<String>,
    /// A hex `sha256`, for a hash-only entry.
    pub value_sha256_hex: Option<String>,
    /// Whether a domain entry covers subdomains. Defaults to `true` for domain
    /// and company entries.
    pub include_subdomains: Option<bool>,
    /// Why. One of the nine stored reasons.
    pub reason: String,
    /// Free-form provenance.
    pub source: Option<String>,
    /// The bounce, message or thread that caused it.
    pub evidence_ref: Option<String>,
}

impl CreateSuppressionRequest {
    fn into_entry(self) -> Result<NewEntry, ApiError> {
        let entry_type = self.entry_type.unwrap_or_else(|| "email".to_owned());
        let value_sha256 = match self.value_sha256_hex.as_deref() {
            Some(hex) => Some(decode_hex(hex).ok_or_else(|| {
                ApiError::field(
                    "/value_sha256_hex",
                    "invalid_hash",
                    "expected 64 hexadecimal characters",
                )
            })?),
            None => None,
        };
        let include_subdomains = self
            .include_subdomains
            .unwrap_or(matches!(entry_type.as_str(), "domain" | "company"));
        Ok(NewEntry {
            entry_type,
            value: self.value,
            value_sha256,
            include_subdomains,
            reason: self.reason,
            source: self.source,
            scope: "workspace".to_owned(),
            campaign_id: None,
            evidence_ref: self.evidence_ref,
            import_batch_id: None,
        })
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            value
                .get(index..index + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

/// Suppress an address, domain or company.
#[utoipa::path(
    post,
    path = "/suppressions",
    tag = "suppression",
    request_body = CreateSuppressionRequest,
    responses(
        (status = 201, description = "The entry", body = SuppressionView),
        (status = 422, description = "The value or reason was refused"),
    ),
)]
async fn create_entry(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateSuppressionRequest>,
) -> Result<(StatusCode, Json<SuppressionView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionWrite)?;
    let entry = body.into_entry()?;
    let row = SuppressionService::new(state.ctx.clone())
        .add(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &entry,
            // `suppression_entry.created_by_user_id` references `app_user`.
            acting_person(scoped.principal()),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(SuppressionView::new(&row))))
}

/// `POST /suppression/bulk`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkRequest {
    /// The entries.
    pub entries: Vec<CreateSuppressionRequest>,
}

/// What a bulk add did, line by line.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkResponse {
    /// Always `"suppression_bulk_result"`.
    pub object: &'static str,
    /// How many were added or already present.
    pub accepted: usize,
    /// The ones that were refused, each with the line and the reason — a
    /// partly-valid file reports which lines failed rather than failing whole.
    pub refused: Vec<RefusedEntry>,
}

/// One refused line.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RefusedEntry {
    /// Which entry in the request, 0-based.
    pub index: usize,
    /// The value that was refused.
    pub value: Option<String>,
    /// Why.
    pub reason: String,
}

/// Import a suppression list.
#[utoipa::path(
    post,
    path = "/suppressions/bulk",
    tag = "suppression",
    request_body = BulkRequest,
    responses((status = 200, description = "What was accepted", body = BulkResponse)),
)]
async fn bulk_create(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<BulkRequest>,
) -> Result<Json<BulkResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionWrite)?;

    let mut entries = Vec::with_capacity(body.entries.len());
    let mut refused = Vec::new();
    for (index, request) in body.entries.into_iter().enumerate() {
        let value = request.value.clone();
        match request.into_entry() {
            Ok(entry) => entries.push((index, entry)),
            Err(error) => refused.push(RefusedEntry {
                index,
                value,
                reason: error.code().as_str().to_owned(),
            }),
        }
    }

    let service = SuppressionService::new(state.ctx.clone());
    let prepared: Vec<NewEntry> = entries.iter().map(|(_, entry)| entry.clone()).collect();
    let results = service
        .add_many(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &prepared,
            // Same column, once per imported line.
            acting_person(scoped.principal()),
        )
        .await;

    let mut accepted = 0;
    for ((index, entry), result) in entries.iter().zip(results) {
        match result {
            Ok(_) => accepted += 1,
            Err(error) => refused.push(RefusedEntry {
                index: *index,
                value: entry.value.clone(),
                reason: error.to_string(),
            }),
        }
    }
    refused.sort_by_key(|entry| entry.index);

    Ok(Json(BulkResponse {
        object: "suppression_bulk_result",
        accepted,
        refused,
    }))
}

/// `POST /suppression/check`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CheckRequest {
    /// The addresses to check.
    pub emails: Vec<String>,
}

/// What the same check the sender runs would say.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CheckResponse {
    /// Always `"suppression_check"`.
    pub object: &'static str,
    /// One result per address, in the order they were sent.
    pub data: Vec<CheckResult>,
}

/// One address's answer.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CheckResult {
    /// The address, as supplied.
    pub email: String,
    /// Whether a send would be blocked.
    pub suppressed: bool,
    /// What matched: `email` | `hash` | `domain` | `company`.
    pub matched_on: Option<String>,
    /// The stored reason.
    pub reason: Option<String>,
    /// The `drop_reason` code an import or an admission would report.
    pub drop_reason_code: Option<String>,
    /// Whether the entry is instance-level, which no workspace can override.
    pub instance_level: bool,
}

/// Would these addresses be sent to?
///
/// The same call the sender makes at enqueue and again at send, exposed so an
/// operator can ask without sending.
#[utoipa::path(
    post,
    path = "/suppressions/check",
    tag = "suppression",
    request_body = CheckRequest,
    responses((status = 200, description = "One answer per address", body = CheckResponse)),
)]
async fn check(
    State(state): State<AppState>,
    scoped: Scoped,
    ReqJson(body): ReqJson<CheckRequest>,
) -> Result<Json<CheckResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionRead)?;
    let subjects: Vec<Subject> = body
        .emails
        .iter()
        .enumerate()
        .map(|(index, email)| Subject {
            key: index.to_string(),
            email: Some(email.clone()),
            company_domain: None,
        })
        .collect();

    let hits = SuppressionService::new(state.ctx.clone())
        .guard(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &subjects,
            None,
        )
        .await?;

    let data = body
        .emails
        .iter()
        .enumerate()
        .map(|(index, email)| {
            let hit = hits.iter().find(|hit| hit.key == index.to_string());
            CheckResult {
                email: email.clone(),
                suppressed: hit.is_some(),
                matched_on: hit.map(|hit| hit.entry_type.clone()),
                reason: hit.map(|hit| hit.reason.clone()),
                drop_reason_code: hit.map(|hit| hit.drop_reason_code.to_owned()),
                instance_level: hit.is_some_and(|hit| hit.instance_level),
            }
        })
        .collect();

    Ok(Json(CheckResponse {
        object: "suppression_check",
        data,
    }))
}

/// How many entries, by reason.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SummaryResponse {
    /// Always `"suppression_summary"`.
    pub object: &'static str,
    /// One line per reason.
    pub counts_by_reason: Vec<ReasonCount>,
    /// The total.
    pub total: i64,
}

/// One reason and its count.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReasonCount {
    /// The reason.
    pub reason: String,
    /// How many.
    pub count: i64,
}

/// The suppression summary for the settings screen.
#[utoipa::path(
    get,
    path = "/suppressions/summary",
    tag = "suppression",
    responses((status = 200, description = "Counts by reason", body = SummaryResponse)),
)]
async fn summary(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<SummaryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionRead)?;
    let counts = SuppressionService::new(state.ctx.clone())
        .counts_by_reason(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    let total = counts.iter().map(|(_, count)| *count).sum();
    Ok(Json(SummaryResponse {
        object: "suppression_summary",
        counts_by_reason: counts
            .into_iter()
            .map(|(reason, count)| ReasonCount { reason, count })
            .collect(),
        total,
    }))
}

/// Query for `DELETE /suppression/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct RemoveParams {
    /// Why this entry is being removed. **Mandatory** — an unsuppression with
    /// no reason is not auditable.
    pub reason: String,
}

/// Remove an entry.
///
/// Refused with `403 unsuppression_forbidden` for a complaint or an
/// unsubscribe: that decision is the recipient's.
#[utoipa::path(
    delete,
    path = "/suppressions/{id}",
    tag = "suppression",
    params(("id" = String, Path, description = "The entry id"), RemoveParams),
    responses(
        (status = 204, description = "Removed"),
        (status = 403, description = "This suppression cannot be removed"),
        (status = 404, description = "No such entry here"),
    ),
)]
async fn delete_entry(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<SuppressionEntryId>,
    Query(params): Query<RemoveParams>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::SuppressionWrite)?;
    // design-api.md §2.3 item 20 and §4.12: unsuppression is its own scope, so
    // an integration that may *add* entries cannot also remove them. `require`
    // keys off the permission and `suppression:write` shares
    // `Permission::SuppressionWrite` with `suppression:unsuppress`, so the
    // separated scope has to be asserted here or it grants nothing at all.
    if let Some(key) = scoped.principal().as_api_key()
        && !tp_domain::auth::scope::holds(&key.scopes, UNSUPPRESS_SCOPE)
    {
        return Err(ApiError::from(
            tp_app::services::identity::AuthError::InsufficientScope {
                required: UNSUPPRESS_SCOPE,
            },
        ));
    }
    if params.reason.trim().is_empty() {
        return Err(ApiError::field(
            "/reason",
            "required",
            "removing a suppression needs a reason",
        ));
    }
    SuppressionService::new(state.ctx.clone())
        .remove(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            params.reason.trim(),
            // `suppression_entry.removed_by_user_id` references `app_user`, and
            // it is the sharper of the two: an unsuppression is the operator
            // overriding a do-not-contact, and the row says who did it.
            acting_person(scoped.principal()),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** `Principal::user_id()` answers with the key's
/// *minter*, so routing attribution through it would record a real person as
/// having suppressed an address, or — worse — as having lifted a suppression,
/// months after they minted the key and possibly after they left. Both
/// destinations are foreign keys into `app_user`
/// (`0099_suppression_lead_rls.sql`): `created_by_user_id` and
/// `removed_by_user_id`.
///
/// # Why this is a null and not a refusal
///
/// `gdpr.rs` takes the other branch and refuses API keys outright. The
/// difference is what the record is for and what else can carry the truth.
///
/// * A suppression list is **routinely** maintained by machines — the whole
///   point of `POST /suppressions/bulk` is importing one, and hard bounces and
///   complaints already arrive with no person behind them at all. Forbidding
///   keys would break the designed use of the route.
/// * Removal likewise: `UNSUPPRESS_SCOPE` exists precisely so that a key *may*
///   be granted the power to lift an entry separately from adding one. That is
///   a deliberate product decision already taken, and an attribution fix is not
///   the place to reverse it.
/// * The entry keeps its own provenance either way. `reason` is one of nine
///   stored values, `source` is caller-supplied provenance, `evidence_ref`
///   points at the bounce or thread, and a removal carries a **mandatory**
///   `removal_reason`. A null person on a row that still says why is not the
///   evidential hole a certificate with a null requester would be.
///
/// **Who may call these routes is unchanged by this fix.**
///
/// # What is still missing
///
/// `suppression_entry` has no `actor_kind` column, so "an API key added this"
/// cannot be written down — only "no person did", which does not distinguish a
/// credential from the bounce processor. Recording it would need a migration
/// plus `tp_db::repo::suppression` and `tp_app::services::suppression`, none of
/// which is this change. Reported rather than invented.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

impl From<SuppressionError> for ApiError {
    fn from(error: SuppressionError) -> Self {
        match error {
            SuppressionError::Db(error) => Self::from(error),
            SuppressionError::NotFound => Self::new(ErrorCode::NotFound),
            SuppressionError::UnsuppressionForbidden(reason) => Self::with_detail(
                ErrorCode::UnsuppressionForbidden,
                format!(
                    "a {reason} suppression cannot be removed; that decision belongs to the \
                     recipient"
                ),
            ),
            SuppressionError::InvalidAddress { detail, .. } => {
                Self::field("/value", "invalid_email", detail)
            }
            SuppressionError::InvalidDomain(value) => Self::field(
                "/value",
                "invalid_domain",
                format!("`{value}` is not a domain"),
            ),
            SuppressionError::UnknownEntryType(value) => Self::field(
                "/entry_type",
                "invalid_enum_value",
                format!("`{value}` is not one of email, domain, company, hash"),
            ),
            SuppressionError::UnknownReason(value) => Self::field(
                "/reason",
                "invalid_enum_value",
                format!("`{value}` is not a suppression reason"),
            ),
        }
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
mod attribution_tests {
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
    fn a_session_is_recorded_as_itself() {
        let jo = UserId::new();
        assert_eq!(acting_person(&session_principal(jo)), Some(jo));
    }

    #[test]
    fn a_key_does_not_borrow_its_minters_name_to_lift_a_suppression() {
        // The two accessors answer different questions, pinned so the
        // difference stays visible. `user_id()` names the minter and is right
        // to — that is what the audit log wants. `acting_person` answers "was a
        // person at the keyboard", and for a key the answer is no.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution is unchanged; it is simply not an `is this a person` test"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "removed_by_user_id must not name someone who did not lift this entry"
        );
    }

    #[test]
    fn an_instance_provisioned_key_was_already_nobody() {
        // A key with no creator never had a name to borrow, so this case was
        // already correct. The bug only ever showed on user-minted keys, which
        // is why it survived review.
        assert_eq!(acting_person(&api_key_principal(None)), None);
    }
}

#[cfg(test)]
mod path_convention_tests {
    //! Every collection in this API is plural — campaigns, leads, mailboxes,
    //! threads, webhooks, exports. This module shipped singular
    //! (`/suppression/*`) while design-api.md §4.13 specified plural, so the
    //! documented URL and the served URL disagreed. Nothing called either yet,
    //! which is the only reason it was cheap to fix.
    //!
    //! `routes!` derives the served path from the `#[utoipa::path]` annotation,
    //! so this file is the single source of truth for both.

    #[test]
    fn suppression_routes_are_plural_like_every_other_collection() {
        let source = include_str!("suppression.rs");
        assert!(
            !source.contains("path = \"/suppression\"")
                && !source.contains("path = \"/suppression/"),
            "a singular /suppression path is back. Every other collection in this API is plural \
             and design-api.md §4.13 specifies /suppressions/*; a public URL that disagrees with \
             its own documentation is a support ticket nobody can close."
        );
        assert!(
            source.contains("path = \"/suppressions\""),
            "the suppressions collection route is missing entirely"
        );
    }
}
