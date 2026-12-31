//! `imports` endpoints — **where "why is this lead not here?" gets answered,
//! for any lead, forever.**
//!
//! # The binding rule, as a URL space
//!
//! No number shrinks without a named, clickable, recoverable reason. The
//! naming is a CHECK constraint (`import_row_reason_required_chk` makes
//! `reason_code` mandatory on every drop, so a drop cannot be anonymous). This
//! module is the other two thirds:
//!
//! | Question | Endpoint |
//! | --- | --- |
//! | What imports have ever run here? | `GET /imports` |
//! | What did *this* one do? | `GET /imports/{id}`, `GET /imports/{id}/tallies` |
//! | Which rows fell into that bucket? | `GET /imports/{id}/rows?reason_code=…` |
//! | What does that reason mean, and can I get them back? | `GET /imports/drop_reasons` |
//! | Get them back. | `POST /imports/{id}/reimport` |
//! | Do it the same way next week. | `/import_templates` |
//!
//! # Why re-import is not "upload the file again"
//!
//! Because six months later nobody has the file. `import_row.raw` holds every
//! source row byte-for-byte, so the rejected rows can be rebuilt from the
//! database and staged as a **child batch** whose `parent_import_batch_id` is
//! the original. The lineage is what makes "411 rows recovered from batch #118"
//! a join rather than a guess, and what stops the recovered rows being counted
//! twice.
//!
//! # What this module is not
//!
//! `POST /leads/import` and the confirm/revert lifecycle live in
//! [`crate::v1::leads`], with the leads they write. This module owns everything
//! that outlives one upload. The split is by lifetime, not by table.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::import::{ImportError, ImportService, ReimportOverrides};
use tp_db::repo::import_batch::{
    BatchFilter, BatchState, ImportBatchRow, ImportRowRecord, ImportTemplateRow, NewTemplate,
    TemplateChange,
};
use tp_domain::auth::Permission;
use tp_domain::ids::{CampaignId, ImportBatchId, LeadId, LeadListId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::extract::{Json as ReqJson, ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_imports))
        .routes(routes!(list_drop_reasons))
        .routes(routes!(get_import))
        .routes(routes!(import_tallies))
        .routes(routes!(list_import_rows))
        .routes(routes!(reimport))
        .routes(routes!(list_templates, create_template))
        .routes(routes!(get_template, patch_template, delete_template))
}

/// The only sort the batch history accepts.
const SORT: &str = "created_at";

/// The largest page of ledger rows one request returns.
///
/// Higher than the list default because the ledger is what an export walks, and
/// a rejects file of ten thousand rows should not be twenty round trips.
const MAX_ROW_PAGE: i64 = 1_000;

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// One import, as the history renders it.
///
/// Wider than the `import_batch` object [`crate::v1::leads`] returns during an
/// upload: history needs the lineage (`parent_import_batch_id`,
/// `rows_recovered_from_parent`), the provenance (`import_template_id`,
/// `source_kind`, the detections) and the failure, none of which the in-flight
/// view has a use for.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ImportView {
    /// Always `"import_batch"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ImportBatchId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The human-facing `#118`, unique and gapless per workspace.
    pub sequence_number: i64,
    /// The batch this one re-imports, if it is a recovery.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub parent_import_batch_id: Option<ImportBatchId>,
    /// The saved mapping it used, if it used one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub import_template_id: Option<Uuid>,
    /// `file` | `url` | `google_sheets` | … | `discovery`.
    pub source_kind: String,
    /// The uploaded file's name.
    pub file_name: Option<String>,
    /// Its size.
    pub file_bytes: Option<i64>,
    /// Where it is in its lifecycle.
    pub state: String,
    /// Whether anything has been written to `lead` yet. `false` until the
    /// balance sheet was confirmed — which is the whole point of the flow.
    pub has_written_leads: bool,
    /// What the parser detected, and whether an operator overrode it.
    pub detected_encoding: Option<String>,
    /// The field separator it settled on.
    pub detected_delimiter: Option<String>,
    /// Whether a detection was overridden by hand.
    pub detection_overridden: bool,
    /// The four totals that must add up, plus the two that qualify them.
    pub counts: CountsView,
    /// The custom fields this import created.
    pub custom_fields_created: Vec<String>,
    /// Destination list.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub target_lead_list_id: Option<LeadListId>,
    /// Destination campaign.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub target_campaign_id: Option<CampaignId>,
    /// `skip` | `fill_empty` | `overwrite_mapped` | `allow_duplicate`.
    pub dedupe_mode: String,
    /// `list` | `campaign` | `workspace` | `workspace_and_active_campaigns`.
    pub dedupe_scope: String,
    /// The lawful basis recorded for the whole batch.
    pub lawful_basis: String,
    /// How long the raw payloads of successfully imported rows are kept. The
    /// payloads of **rejected** rows are kept regardless, because a drop that
    /// stops being explainable is a drop that stops being recoverable.
    pub raw_retention_days: i16,
    /// Until when the whole batch can be undone.
    pub revertible_until: Option<DateTime<Utc>>,
    /// When it was undone.
    pub reverted_at: Option<DateTime<Utc>>,
    /// Who started it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub created_by_user_id: Option<UserId>,
    /// Started.
    pub created_at: DateTime<Utc>,
    /// When the balance sheet was computed.
    pub reconciled_at: Option<DateTime<Utc>>,
    /// When an operator confirmed it.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// When the write finished.
    pub applied_at: Option<DateTime<Utc>>,
    /// When it failed.
    pub failed_at: Option<DateTime<Utc>>,
    /// Why.
    pub failure_reason: Option<String>,
}

/// The balance sheet's totals.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CountsView {
    /// Rows in the file.
    pub rows_in_file: i64,
    /// Rows the parser understood.
    pub rows_parsed: i64,
    /// Rows it could not.
    pub rows_unparseable: i64,
    /// Leads created.
    pub rows_created: i64,
    /// Leads updated.
    pub rows_updated: i64,
    /// Rows dropped, **every one of which has a reason**.
    pub rows_dropped: i64,
    /// Rows this re-import recovered from its parent. Deliberately not part of
    /// the arithmetic below: a recovered row is also a row in this file, and
    /// counting it in both would inflate the total.
    pub rows_recovered_from_parent: i64,
    /// Whether these are sampled rather than exact.
    pub counts_are_estimate: bool,
    /// How far the scan got.
    pub scanned_rows: i64,
    /// `rows_parsed + rows_unparseable == rows_in_file`, recomputed here from
    /// the stored numbers — so a sheet that does not balance is *visible*
    /// rather than merely plausible.
    pub parse_balances: bool,
    /// `rows_created + rows_updated + rows_dropped == rows_parsed`, likewise.
    pub apply_balances: bool,
}

impl ImportView {
    fn new(row: &ImportBatchRow) -> Self {
        let parse_balances = row.rows_parsed + row.rows_unparseable == row.rows_in_file;
        let apply_balances =
            row.rows_created + row.rows_updated + row.rows_dropped == row.rows_parsed;
        Self {
            object: "import_batch",
            id: row.id,
            workspace_id: row.workspace_id,
            sequence_number: row.sequence_number,
            parent_import_batch_id: row.parent_import_batch_id,
            import_template_id: row.import_template_id,
            source_kind: row.source_kind.clone(),
            file_name: row.file_name.clone(),
            file_bytes: row.file_bytes,
            state: row.state.clone(),
            has_written_leads: row.applied_at.is_some(),
            detected_encoding: row.detected_encoding.clone(),
            detected_delimiter: row.detected_delimiter.clone(),
            detection_overridden: row.detection_overridden,
            counts: CountsView {
                rows_in_file: row.rows_in_file,
                rows_parsed: row.rows_parsed,
                rows_unparseable: row.rows_unparseable,
                rows_created: row.rows_created,
                rows_updated: row.rows_updated,
                rows_dropped: row.rows_dropped,
                rows_recovered_from_parent: row.rows_recovered_from_parent,
                counts_are_estimate: row.counts_are_estimate,
                scanned_rows: row.scanned_rows,
                parse_balances,
                apply_balances,
            },
            custom_fields_created: row.custom_fields_created.clone(),
            target_lead_list_id: row.target_lead_list_id,
            target_campaign_id: row.target_campaign_id,
            dedupe_mode: row.dedupe_mode.clone(),
            dedupe_scope: row.dedupe_scope.clone(),
            lawful_basis: row.lawful_basis.clone(),
            raw_retention_days: row.raw_retention_days,
            revertible_until: row.revertible_until,
            reverted_at: row.reverted_at,
            created_by_user_id: row.created_by_user_id,
            created_at: row.created_at,
            reconciled_at: row.reconciled_at,
            confirmed_at: row.confirmed_at,
            applied_at: row.applied_at,
            failed_at: row.failed_at,
            failure_reason: row.failure_reason.clone(),
        }
    }
}

/// One row of the ledger.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ImportRowView {
    /// Always `"import_row"`.
    pub object: &'static str,
    /// 1-based line number in the source. Also the page key.
    pub row_number: i64,
    /// The source row exactly as read — never normalised, never trimmed.
    #[schema(value_type = Option<Object>)]
    pub raw: Option<serde_json::Value>,
    /// The row after mapping and transforms.
    #[schema(value_type = Option<Object>)]
    pub mapped: Option<serde_json::Value>,
    /// `pending` | `created` | `updated` | `dropped` | `deferred` | `repaired`.
    pub outcome: String,
    /// Why it was dropped. **Never absent on a drop** — the schema will not
    /// store one without it.
    pub reason_code: Option<String>,
    /// Free-form detail beside the closed code.
    pub reason_detail: Option<String>,
    /// A one-click fix, when the failure has an obvious one.
    pub suggested_fix: Option<String>,
    /// The lead this row created or updated.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// The lead it collided with — what makes a duplicate clickable.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub existing_lead_id: Option<LeadId>,
    /// When a repair re-ran it.
    pub repaired_at: Option<DateTime<Utc>>,
    /// When a policy flip put it back in play.
    pub restored_at: Option<DateTime<Utc>>,
    /// When it reached a terminal outcome.
    pub resolved_at: Option<DateTime<Utc>>,
}

impl ImportRowView {
    fn new(record: &ImportRowRecord) -> Self {
        Self {
            object: "import_row",
            row_number: record.row_number,
            raw: record.raw.clone(),
            mapped: record.mapped.clone(),
            outcome: record.outcome.clone(),
            reason_code: record.reason_code.clone(),
            reason_detail: record.reason_detail.clone(),
            suggested_fix: record.suggested_fix.clone(),
            lead_id: record.lead_id,
            existing_lead_id: record.existing_lead_id,
            repaired_at: record.repaired_at,
            restored_at: record.restored_at,
            resolved_at: record.resolved_at,
        }
    }
}

/// A saved column mapping.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TemplateView {
    /// Always `"import_template"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// What the operator called it. Unique per workspace, case-insensitively.
    pub name: String,
    /// `{"csv column": "lead field or custom_fields.key"}`.
    #[schema(value_type = Object)]
    pub mapping: serde_json::Value,
    /// Per-column transforms, in order.
    #[schema(value_type = Object)]
    pub transforms: serde_json::Value,
    /// Identity, suppression and policy rules.
    #[schema(value_type = Object)]
    pub rules: serde_json::Value,
    /// Who saved it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub created_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl TemplateView {
    fn new(row: ImportTemplateRow) -> Self {
        Self {
            object: "import_template",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name,
            mapping: row.mapping,
            transforms: row.transforms,
            rules: row.rules,
            created_by_user_id: row.created_by_user_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /imports
// ─────────────────────────────────────────────────────────────────────────────

/// Filters for `GET /imports`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ImportQuery {
    /// Repeatable. `?state=applied&state=reverted` means OR.
    #[serde(default)]
    pub state: Vec<String>,
    /// Repeatable. One of `file`, `url`, `google_sheets`, `hubspot`,
    /// `pipedrive`, `sql`, `api`, `webhook`, `discovery`.
    #[serde(default)]
    pub source_kind: Vec<String>,
    /// Only imports started at or after this instant.
    pub created_after: Option<DateTime<Utc>>,
    /// Only imports started strictly before this instant.
    pub created_before: Option<DateTime<Utc>>,
    /// Only the re-imports of one batch — the lineage query.
    pub parent_import_batch_id: Option<Uuid>,
}

/// The `source_kind` values the schema's CHECK constraint allows on a batch.
/// Every `import_batch.state` `import_batch_state_chk` admits.
///
/// The refusal message above and the parity test below both read this, so the
/// accepted set cannot be stated in one place and checked in another. The test
/// carries an exhaustive `match` that stops compiling when a `BatchState`
/// variant is added and not listed here.
const BATCH_STATES: &[BatchState] = &[
    BatchState::Staging,
    BatchState::Reconciling,
    BatchState::AwaitingReview,
    BatchState::Applying,
    BatchState::Applied,
    BatchState::Held,
    BatchState::Failed,
    BatchState::Cancelled,
    BatchState::Reverted,
];

const SOURCE_KINDS: &[&str] = &[
    "file",
    "url",
    "google_sheets",
    "hubspot",
    "pipedrive",
    "sql",
    "api",
    "webhook",
    "discovery",
];

impl ImportQuery {
    fn to_filter(&self) -> Result<BatchFilter, ApiError> {
        // A value outside the CHECK constraint's set cannot appear in any row,
        // so accepting it would return an empty page that reads as "no imports
        // did that". Refusing it by name is the difference between a typo
        // caught in a second and one chased for an afternoon.
        for state in &self.state {
            if BatchState::parse(state).is_none() {
                return Err(ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    format!(
                        "`{state}` is not an import state. Accepted: {}",
                        BATCH_STATES
                            .iter()
                            .map(|state| state.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
        }
        for kind in &self.source_kind {
            if !SOURCE_KINDS.contains(&kind.as_str()) {
                return Err(ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    format!(
                        "`{kind}` is not an import source. Accepted: {}",
                        SOURCE_KINDS.join(", ")
                    ),
                ));
            }
        }
        Ok(BatchFilter {
            states: self.state.clone(),
            source_kinds: self.source_kind.clone(),
            created_after: self.created_after,
            created_before: self.created_before,
            parent_import_batch_id: self.parent_import_batch_id.map(ImportBatchId::from_uuid),
        })
    }

    fn fingerprint(&self) -> String {
        let mut states = self.state.clone();
        states.sort_unstable();
        let mut kinds = self.source_kind.clone();
        kinds.sort_unstable();
        filter_fingerprint(&[
            ("state", &states.join(",")),
            ("source_kind", &kinds.join(",")),
            (
                "created_after",
                &self
                    .created_after
                    .map(|at| at.to_rfc3339())
                    .unwrap_or_default(),
            ),
            (
                "created_before",
                &self
                    .created_before
                    .map(|at| at.to_rfc3339())
                    .unwrap_or_default(),
            ),
            (
                "parent_import_batch_id",
                &self
                    .parent_import_batch_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            ),
        ])
    }
}

/// The import history, newest first.
///
/// Keyset on `(created_at desc, id desc)`, which is exactly
/// `import_batch_workspace_idx`, so paging is O(page) however many years of
/// history the workspace holds. `?parent_import_batch_id=` is served by
/// `import_batch_parent_idx` instead.
#[utoipa::path(
    get,
    path = "/imports",
    tag = "imports",
    params(ImportQuery),
    responses(
        (status = 200, description = "A page of imports"),
        (status = 400, description = "An unknown state or source kind"),
        (status = 403, description = "Your role does not permit reading leads"),
    ),
)]
async fn list_imports(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ImportQuery>,
) -> Result<Json<ListResponse<ImportView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;

    let filter = query.to_filter()?;
    let fingerprint = query.fingerprint();
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let cursor = pagination.cursor(sort, &fingerprint)?;
    let after = cursor.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|at| (at.with_timezone(&Utc), ImportBatchId::from_uuid(cursor.id)))
    });

    let rows = ImportService::new(state.ctx.clone())
        .batches(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &filter,
            after,
            pagination.fetch_limit(),
        )
        .await?;

    let views: Vec<ImportView> = rows.iter().map(ImportView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.created_at.to_rfc3339())],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// One import.
#[utoipa::path(
    get,
    path = "/imports/{id}",
    tag = "imports",
    params(("id" = String, Path, description = "The import batch id")),
    responses(
        (status = 200, description = "The import", body = ImportView),
        (status = 403, description = "Your role does not permit reading leads"),
        (status = 404, description = "No such import in this workspace"),
    ),
)]
async fn get_import(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
) -> Result<Json<ImportView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = ImportService::new(state.ctx.clone())
        .batch(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(ImportView::new(&row)))
}

// ─────────────────────────────────────────────────────────────────────────────
// The ledger
// ─────────────────────────────────────────────────────────────────────────────

/// Filters for `GET /imports/{id}/rows`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct RowQuery {
    /// `pending` | `created` | `updated` | `dropped` | `deferred` | `repaired`.
    pub outcome: Option<String>,
    /// One drop bucket, e.g. `SUPPRESSED_BLOCKLIST`. This is the parameter the
    /// balance sheet's clickable buckets link to.
    pub reason_code: Option<String>,
    /// Page boundary: the last `row_number` you saw.
    pub after: Option<i64>,
    /// Page size, 1–1000. Default 50.
    pub limit: Option<i64>,
}

/// The outcomes the schema's CHECK constraint allows.
const OUTCOMES: &[&str] = &[
    "pending", "created", "updated", "dropped", "deferred", "repaired",
];

/// A page of the ledger.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RowListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// In row order, which is also file order.
    pub data: Vec<ImportRowView>,
    /// Pass as `after` to fetch the next page. `null` at the end.
    pub next_after: Option<i64>,
    /// Authoritative "keep paging".
    pub has_more: bool,
}

/// **The per-row outcomes.** Every row of the file, what happened to it, and
/// why.
///
/// Keyset on `row_number`, never `OFFSET`. Three indexes serve it, all of them
/// already scoped to one batch by their leading column: `import_row_number_uidx
/// (import_batch_id, row_number)` unfiltered, `import_row_outcome_idx
/// (import_batch_id, outcome, row_number)` with `?outcome=`, and
/// `import_row_bucket_idx (import_batch_id, reason_code, row_number)` with
/// `?reason_code=`. `import_row` is hash-partitioned on `import_batch_id`, so
/// every one of those prunes to a single partition.
#[utoipa::path(
    get,
    path = "/imports/{id}/rows",
    tag = "imports",
    params(
        ("id" = String, Path, description = "The import batch id"),
        RowQuery,
    ),
    responses(
        (status = 200, description = "A page of the ledger", body = RowListResponse),
        (status = 400, description = "An unknown outcome"),
        (status = 403, description = "Your role does not permit reading leads"),
        (status = 404, description = "No such import in this workspace"),
    ),
)]
async fn list_import_rows(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
    Query(query): Query<RowQuery>,
) -> Result<Json<RowListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;

    if let Some(outcome) = query.outcome.as_deref()
        && !OUTCOMES.contains(&outcome)
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{outcome}` is not a row outcome. Accepted: {}",
                OUTCOMES.join(", ")
            ),
        ));
    }

    let service = ImportService::new(state.ctx.clone());
    // A batch that is not this workspace's must `404` before its ledger is
    // paged, or an unauthorised caller learns a batch id exists by getting an
    // empty page instead of a refusal.
    service
        .batch(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;

    let limit = query.limit.unwrap_or(50).clamp(1, MAX_ROW_PAGE);
    let records = service
        .rows(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.outcome.as_deref(),
            query.reason_code.as_deref(),
            query.after,
            limit.saturating_add(1),
        )
        .await?;

    let has_more = i64::try_from(records.len()).unwrap_or(i64::MAX) > limit;
    let page: Vec<ImportRowView> = records
        .iter()
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(ImportRowView::new)
        .collect();
    let next_after = has_more
        .then(|| page.last().map(|row| row.row_number))
        .flatten();

    Ok(Json(RowListResponse {
        object: "list",
        data: page,
        next_after,
        has_more,
    }))
}

/// One line of an observed tally.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TallyLine {
    /// The outcome or the reason code.
    pub key: String,
    /// How many rows.
    pub count: i64,
}

/// What the ledger actually holds.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TalliesResponse {
    /// Always `"import_tallies"`.
    pub object: &'static str,
    /// Rows per outcome.
    pub by_outcome: Vec<TallyLine>,
    /// Rows per drop reason.
    pub by_reason: Vec<TallyLine>,
    /// What this is for, said rather than implied.
    pub note: &'static str,
}

/// The tallies **counted from the ledger**, not read off the batch.
///
/// `GET /leads/imports/{id}/reconciliation` returns the balance sheet the
/// operator confirmed. This returns what the rows say happened. Comparing the
/// two is how a shortfall that landed *after* confirmation becomes visible
/// instead of merely being a smaller number.
///
/// A `group by` over one batch's rows, served by `import_row_outcome_idx` and
/// `import_row_bucket_idx` and pruned to a single hash partition.
#[utoipa::path(
    get,
    path = "/imports/{id}/tallies",
    tag = "imports",
    params(("id" = String, Path, description = "The import batch id")),
    responses(
        (status = 200, description = "The observed tallies", body = TalliesResponse),
        (status = 403, description = "Your role does not permit reading leads"),
        (status = 404, description = "No such import in this workspace"),
    ),
)]
async fn import_tallies(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
) -> Result<Json<TalliesResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let service = ImportService::new(state.ctx.clone());
    service
        .batch(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    let (outcomes, reasons) = service
        .tallies(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;

    Ok(Json(TalliesResponse {
        object: "import_tallies",
        by_outcome: outcomes
            .into_iter()
            .map(|(key, count)| TallyLine { key, count })
            .collect(),
        by_reason: reasons
            .into_iter()
            .map(|(key, count)| TallyLine { key, count })
            .collect(),
        note: "counted from the row ledger, so it reflects what happened rather than what the \
               balance sheet projected",
    }))
}

/// One reason a row can be dropped.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DropReasonView {
    /// Always `"drop_reason"`.
    pub object: &'static str,
    /// The stable code that appears on every dropped row.
    pub code: String,
    /// Which stage of the pipeline produces it.
    pub phase: String,
    /// The operator-facing label.
    pub label: String,
    /// The sentence shown beside the bucket.
    pub explanation: String,
    /// Whether an operator may flip this bucket back on.
    pub is_policy_choice: bool,
    /// **Whether the rows can be got back** — which is the third leg of the
    /// binding rule and the reason this endpoint exists as more than
    /// documentation.
    pub is_recoverable: bool,
    /// Display order.
    pub display_order: i32,
}

/// A catalogue of reasons.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DropReasonListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// In display order.
    pub data: Vec<DropReasonView>,
}

/// Every reason a row can be dropped, with whether it is recoverable.
///
/// A seeded, closed catalogue: an import cannot invent a reason, because
/// `import_row.reason_code` is a foreign key into it. Not paginated — it is
/// read once to render a legend.
#[utoipa::path(
    get,
    path = "/imports/drop_reasons",
    tag = "imports",
    responses(
        (status = 200, description = "The drop-reason catalogue", body = DropReasonListResponse),
        (status = 403, description = "Your role does not permit reading leads"),
    ),
)]
async fn list_drop_reasons(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<DropReasonListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let rows = ImportService::new(state.ctx.clone())
        .drop_reasons(&scoped.tenant.scope)
        .await?;
    Ok(Json(DropReasonListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| DropReasonView {
                object: "drop_reason",
                code: row.code,
                phase: row.phase,
                label: row.label,
                explanation: row.explanation,
                is_policy_choice: row.is_policy_choice,
                is_recoverable: row.is_recoverable,
                display_order: row.display_order,
            })
            .collect(),
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Re-import
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /imports/{id}/reimport`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct ReimportRequest {
    /// Take only the rows in this bucket. Omitted, it takes every dropped row.
    pub reason_code: Option<String>,
    /// Replace the policy rules for the recovery run — the field that turns
    /// "allow role addresses this once" into one call rather than a
    /// re-configuration.
    #[schema(value_type = Option<Object>)]
    pub rules: Option<serde_json::Value>,
    /// Replace the duplicate policy.
    pub dedupe_mode: Option<String>,
    /// Replace the duplicate scope.
    pub dedupe_scope: Option<String>,
    /// Send the recovered rows to a different list.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub list_id: Option<LeadListId>,
}

/// The duplicate policies `import_batch_dedupe_mode_chk` allows.
const DEDUPE_MODES: &[&str] = &["skip", "fill_empty", "overwrite_mapped", "allow_duplicate"];

/// The duplicate scopes `import_batch_dedupe_scope_chk` allows.
const DEDUPE_SCOPES: &[&str] = &[
    "list",
    "campaign",
    "workspace",
    "workspace_and_active_campaigns",
];

impl tp_domain::error::Validate for ReimportRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if let Some(mode) = self.dedupe_mode.as_deref()
            && !DEDUPE_MODES.contains(&mode)
        {
            errors.push(tp_domain::error::FieldError::new(
                "/dedupe_mode",
                "invalid_enum_value",
                "one of skip, fill_empty, overwrite_mapped, allow_duplicate",
            ));
        }
        if let Some(scope) = self.dedupe_scope.as_deref()
            && !DEDUPE_SCOPES.contains(&scope)
        {
            errors.push(tp_domain::error::FieldError::new(
                "/dedupe_scope",
                "invalid_enum_value",
                "one of list, campaign, workspace, workspace_and_active_campaigns",
            ));
        }
        errors.into_result()
    }
}

/// **Re-import the rows this batch dropped.**
///
/// Rebuilds a file from the stored source rows and stages it as a child batch
/// linked to this one. **Writes nothing to `lead`**: the child lands in
/// `awaiting_review` with its own balance sheet, and
/// `POST /leads/imports/{id}/confirm` is still the only path to a write.
///
/// `Idem: req` (design-api.md §1.8, "bulk lead import commit"). Staging writes
/// no leads, but it writes a batch and every recovered row; a retried request
/// without a key would leave the operator two recovery batches for one
/// recovery and no way to tell which one they were looking at.
///
/// The response is the **child** batch. Its `parent_import_batch_id` names this
/// one and its `rows_recovered_from_parent` says how many rows came across.
#[utoipa::path(
    post,
    path = "/imports/{id}/reimport",
    tag = "imports",
    params(("id" = String, Path, description = "The import batch id to recover from")),
    request_body = ReimportRequest,
    responses(
        (status = 200, description = "The staged child batch", body = ImportView),
        (status = 403, description = "Your role does not permit writing leads"),
        (status = 404, description = "No such import in this workspace"),
        (status = 409, description = "Nothing to recover, too many rows, or that key is in flight"),
        (status = 422, description = "An invalid field, or no Idempotency-Key"),
    ),
)]
async fn reimport(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ImportBatchId>,
    Idempotent { body, plan }: Idempotent<ReimportRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let by = acting_person(scoped.principal());
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let row = ImportService::new(ctx)
            .reimport_rejects(
                &scope,
                workspace,
                id,
                body.reason_code.as_deref(),
                ReimportOverrides {
                    rules: body.rules,
                    dedupe_mode: body.dedupe_mode,
                    dedupe_scope: body.dedupe_scope,
                    target_lead_list_id: body.list_id,
                },
                by,
            )
            .await?;
        let payload = serde_json::to_value(ImportView::new(&row))
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
        Ok((StatusCode::OK, payload))
    })
    .await
}

// ─────────────────────────────────────────────────────────────────────────────
// Templates
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /import_templates`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateTemplateRequest {
    /// What to call it. 1–200 characters, unique per workspace.
    pub name: String,
    /// `{"csv column": "lead field or custom_fields.key"}`.
    #[schema(value_type = Option<Object>)]
    pub mapping: Option<serde_json::Value>,
    /// Per-column transforms, in order.
    #[schema(value_type = Option<Object>)]
    pub transforms: Option<serde_json::Value>,
    /// Identity, suppression and policy rules.
    #[schema(value_type = Option<Object>)]
    pub rules: Option<serde_json::Value>,
}

/// The shapes the schema's CHECK constraints require, enforced here so the
/// caller gets a field error instead of a database refusal.
fn validate_shapes(
    errors: &mut tp_domain::error::ValidationErrors,
    mapping: Option<&serde_json::Value>,
    transforms: Option<&serde_json::Value>,
    rules: Option<&serde_json::Value>,
) {
    if let Some(value) = mapping
        && !value.is_object()
    {
        errors.push(tp_domain::error::FieldError::new(
            "/mapping",
            "invalid_type",
            "must be an object of column name to target field",
        ));
    }
    if let Some(value) = transforms
        && !value.is_array()
    {
        errors.push(tp_domain::error::FieldError::new(
            "/transforms",
            "invalid_type",
            "must be an array, in the order the transforms apply",
        ));
    }
    if let Some(value) = rules
        && !value.is_object()
    {
        errors.push(tp_domain::error::FieldError::new(
            "/rules",
            "invalid_type",
            "must be an object",
        ));
    }
}

/// The name bounds the schema's `import_template_name_len_chk` fixes.
fn validate_name(errors: &mut tp_domain::error::ValidationErrors, name: &str) {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 200 {
        errors.push(tp_domain::error::FieldError::new(
            "/name",
            "out_of_range",
            "must be 1–200 characters",
        ));
    }
}

impl tp_domain::error::Validate for CreateTemplateRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        validate_name(&mut errors, &self.name);
        validate_shapes(
            &mut errors,
            self.mapping.as_ref(),
            self.transforms.as_ref(),
            self.rules.as_ref(),
        );
        errors.into_result()
    }
}

/// `PATCH /import_templates/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchTemplateRequest {
    /// Rename it.
    pub name: Option<String>,
    /// Replace the mapping.
    #[schema(value_type = Option<Object>)]
    pub mapping: Option<serde_json::Value>,
    /// Replace the transforms.
    #[schema(value_type = Option<Object>)]
    pub transforms: Option<serde_json::Value>,
    /// Replace the rules.
    #[schema(value_type = Option<Object>)]
    pub rules: Option<serde_json::Value>,
}

impl tp_domain::error::Validate for PatchTemplateRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if let Some(name) = self.name.as_deref() {
            validate_name(&mut errors, name);
        }
        validate_shapes(
            &mut errors,
            self.mapping.as_ref(),
            self.transforms.as_ref(),
            self.rules.as_ref(),
        );
        errors.into_result()
    }
}

/// Page parameters for `GET /import_templates`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct TemplateQuery {
    /// Page size, 1–200. Default 50.
    pub limit: Option<i64>,
}

/// A page of templates.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TemplateListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Newest first.
    pub data: Vec<TemplateView>,
    /// Authoritative "keep paging".
    pub has_more: bool,
}

/// The saved column mappings.
///
/// Keyset on `(created_at desc, id desc)`. **No composite index serves this
/// ordering** — the table is bounded by how many mappings a workspace chooses
/// to name, which is tens, so the read is a filtered sort over that. Stated
/// here rather than discovered: if a workspace ever holds thousands, this wants
/// `(workspace_id, created_at desc, id desc) where deleted_at is null`.
#[utoipa::path(
    get,
    path = "/import_templates",
    tag = "imports",
    params(TemplateQuery),
    responses(
        (status = 200, description = "The saved mappings", body = TemplateListResponse),
        (status = 403, description = "Your role does not permit reading leads"),
    ),
)]
async fn list_templates(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<TemplateQuery>,
) -> Result<Json<TemplateListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = ImportService::new(state.ctx.clone())
        .templates(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            None,
            limit.saturating_add(1),
        )
        .await?;
    let has_more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    Ok(Json(TemplateListResponse {
        object: "list",
        data: rows
            .into_iter()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(TemplateView::new)
            .collect(),
        has_more,
    }))
}

/// Save a column mapping.
///
/// `Idem: yes` — a duplicate creates a second template, which is untidy rather
/// than expensive, so the key is honoured when offered and not demanded.
#[utoipa::path(
    post,
    path = "/import_templates",
    tag = "imports",
    request_body = CreateTemplateRequest,
    responses(
        (status = 201, description = "The saved mapping", body = TemplateView),
        (status = 403, description = "Your role does not permit writing leads"),
        (status = 409, description = "That name is taken, or that key is in flight"),
        (status = 422, description = "An invalid field"),
    ),
)]
async fn create_template(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateTemplateRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let by = acting_person(scoped.principal());
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let template = NewTemplate {
                name: body.name.trim().to_owned(),
                mapping: body.mapping.unwrap_or_else(|| serde_json::json!({})),
                transforms: body.transforms.unwrap_or_else(|| serde_json::json!([])),
                rules: body.rules.unwrap_or_else(|| serde_json::json!({})),
                created_by_user_id: by,
            };
            let row = ImportService::new(ctx)
                .create_template(&scope, workspace, &template)
                .await?;
            serde_json::to_value(TemplateView::new(row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

/// One saved mapping.
#[utoipa::path(
    get,
    path = "/import_templates/{id}",
    tag = "imports",
    params(("id" = String, Path, description = "The template id")),
    responses(
        (status = 200, description = "The saved mapping", body = TemplateView),
        (status = 403, description = "Your role does not permit reading leads"),
        (status = 404, description = "No such template in this workspace"),
    ),
)]
async fn get_template(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<Uuid>,
) -> Result<Json<TemplateView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = ImportService::new(state.ctx.clone())
        .template(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(TemplateView::new(row)))
}

/// Edit a saved mapping.
#[utoipa::path(
    patch,
    path = "/import_templates/{id}",
    tag = "imports",
    params(("id" = String, Path, description = "The template id")),
    request_body = PatchTemplateRequest,
    responses(
        (status = 200, description = "The edited mapping", body = TemplateView),
        (status = 403, description = "Your role does not permit writing leads"),
        (status = 404, description = "No such template in this workspace"),
        (status = 409, description = "That name is taken"),
        (status = 422, description = "An invalid field"),
    ),
)]
async fn patch_template(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    ReqJson(body): ReqJson<PatchTemplateRequest>,
) -> Result<Json<TemplateView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let change = TemplateChange {
        name: body.name.map(|name| name.trim().to_owned()),
        mapping: body.mapping,
        transforms: body.transforms,
        rules: body.rules,
    };
    let row = ImportService::new(state.ctx.clone())
        .update_template(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &change,
        )
        .await?;
    Ok(Json(TemplateView::new(row)))
}

/// Delete a saved mapping.
///
/// Soft: `import_batch.import_template_id` points at it, and a hard delete
/// would blank the record of which mapping produced a historical batch — part
/// of the answer to "why is this lead not here".
#[utoipa::path(
    delete,
    path = "/import_templates/{id}",
    tag = "imports",
    params(("id" = String, Path, description = "The template id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Your role does not permit writing leads"),
        (status = 404, description = "No such template in this workspace"),
    ),
)]
async fn delete_template(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    ImportService::new(state.ctx.clone())
        .delete_template(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

impl From<ImportError> for ApiError {
    fn from(error: ImportError) -> Self {
        match error {
            ImportError::Db(error) => Self::from(error),
            ImportError::NotFound => Self::new(ErrorCode::NotFound),
            ImportError::NameTaken { ref name } => Self::with_detail(
                ErrorCode::ValidationFailed,
                format!("a saved mapping called `{name}` already exists in this workspace"),
            )
            .with_field_error(tp_domain::FieldError::new(
                "/name",
                "already_exists",
                "a saved mapping with this name already exists",
            )),
            ImportError::NothingToRecover { sequence_number } => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                format!(
                    "import #{sequence_number} dropped no rows matching that filter, so there is \
                     nothing to recover"
                ),
            ),
            ImportError::TooManyToRecover {
                sequence_number,
                dropped,
                limit,
            } => Self::with_detail(
                ErrorCode::PayloadTooLarge,
                format!(
                    "import #{sequence_number} dropped {dropped} rows, more than the {limit} one \
                     re-import rebuilds. Narrow it with `reason_code`, or download the rejects \
                     file and import it in parts."
                ),
            ),
            ImportError::Rebuild(detail) => Self::with_detail(
                ErrorCode::InternalError,
                format!("the rejected rows could not be rebuilt into a file: {detail}"),
            ),
            ImportError::Lead(error) => Self::from(error),
        }
    }
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and this module writes it into two different tables, both
/// `references app_user (id)`:
///
/// - `import_batch.created_by_user_id` (`migrations/0094_import.sql:43`) on a
///   re-import — "who recovered these rejected rows";
/// - `import_template.created_by_user_id` (`migrations/0094_import.sql:9`) on a
///   saved column mapping — "who wrote this mapping".
///
/// A nightly sync recovering rejects through a key minted in March would
/// otherwise record its minter as having reviewed and re-imported them, and a
/// mapping the same key saved would appear in the template list under their
/// name. Both are indistinguishable afterwards from their having done it.
///
/// **A known schema gap, not fixable from this module.** Neither table has an
/// `actor_kind` column, so `None` loses the fact that *a credential* acted
/// rather than nothing at all — it is recorded only in the audit log, which
/// carries the credential and its owner. `None` understates; the previous value
/// asserted something false, and understating is the survivable half. Adding
/// `actor_kind` to these two tables is the fix that would let the row say what
/// the audit log already says.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "a test assertion must fail loudly"
    )]

    use super::*;
    use tp_domain::error::Validate as _;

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
    fn a_key_reimports_and_saves_a_mapping_as_nobody_rather_than_as_its_minter() {
        // Two destinations, one accessor: `import_batch.created_by_user_id` and
        // `import_template.created_by_user_id` are different tables, and both
        // are person columns. `user_id()` still names the minter, which is what
        // the audit log wants; `acting_person` answers "was a person at the
        // keyboard".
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
            "an API key is not a person, so both `created_by_user_id` columns stay null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually acted"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn both_import_authorship_sites_go_through_acting_person() {
        // Two call sites, one rule. Checked against the source because the
        // failure mode is a later edit restoring `scoped.principal().user_id()`
        // in one of them — it compiles, and only one of the two tables starts
        // naming minters again.
        let source = include_str!("imports.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("the module has a shipping half");
        assert_eq!(
            source
                .matches("let by = acting_person(scoped.principal());")
                .count(),
            2,
            "the re-import batch and the saved template must both attribute through \
             `acting_person`"
        );
        // Split so this assertion's own source line does not match the
        // literal it looks for: `tests/attribution_actor_inventory.rs` scans
        // `v1/` for that exact text, and a guard that registers itself as the
        // thing it guards against is noise in the census.
        let credential_owner = concat!(".user_", "id()");
        assert_eq!(
            source.matches(credential_owner).count(),
            0,
            "no shipping line in this module may read the credential's owner into a person column"
        );
    }

    #[test]
    fn a_state_no_row_could_hold_is_refused_rather_than_returning_nothing() {
        let query = ImportQuery {
            state: vec!["finished".to_owned()],
            ..ImportQuery::default()
        };
        assert_eq!(
            query.to_filter().expect_err("must be refused").code(),
            ErrorCode::InvalidEnumValue
        );

        let query = ImportQuery {
            source_kind: vec!["carrier_pigeon".to_owned()],
            ..ImportQuery::default()
        };
        assert_eq!(
            query.to_filter().expect_err("must be refused").code(),
            ErrorCode::InvalidEnumValue
        );
    }

    #[test]
    fn every_state_the_schema_allows_is_accepted_here() {
        // The name is a claim about *every* state, so the body must not be a
        // list somebody typed once. Two guards make it true, and neither is an
        // assertion that can quietly hold over a shrunken list:
        //
        // - the length is a compile-time assertion, so dropping an entry from
        //   `BATCH_STATES` fails the build rather than narrowing this test; and
        // - `position_of` is an exhaustive `match`, so adding a `BatchState`
        //   variant fails the build until it is placed here and in the list.
        const _: () = assert!(
            BATCH_STATES.len() == 9,
            "import_batch_state_chk admits nine states"
        );

        fn position_of(state: BatchState) -> usize {
            match state {
                BatchState::Staging => 0,
                BatchState::Reconciling => 1,
                BatchState::AwaitingReview => 2,
                BatchState::Applying => 3,
                BatchState::Applied => 4,
                BatchState::Held => 5,
                BatchState::Failed => 6,
                BatchState::Cancelled => 7,
                BatchState::Reverted => 8,
            }
        }

        for (position, state) in BATCH_STATES.iter().enumerate() {
            assert_eq!(
                position_of(*state),
                position,
                "every state appears in `BATCH_STATES` exactly once, in order"
            );
            let listed = state.as_str();
            assert_eq!(
                BatchState::parse(listed),
                Some(*state),
                "`{listed}` round-trips through the parser the filter uses"
            );
            let query = ImportQuery {
                state: vec![listed.to_owned()],
                ..ImportQuery::default()
            };
            assert!(
                query.to_filter().is_ok(),
                "`{listed}` is a state a row can hold and must not be a 400"
            );
        }

        // And the refusal message is built from the same list, so it cannot go
        // stale while the parser keeps working.
        let refusal = ImportQuery {
            state: vec!["finished".to_owned()],
            ..ImportQuery::default()
        }
        .to_filter()
        .expect_err("not a state")
        .to_string();
        for state in BATCH_STATES {
            assert!(
                refusal.contains(state.as_str()),
                "the refusal must name `{}`; it said: {refusal}",
                state.as_str()
            );
        }
    }

    #[test]
    fn the_cursor_fingerprint_ignores_the_order_filters_were_written_in() {
        let one = ImportQuery {
            state: vec!["applied".to_owned(), "failed".to_owned()],
            ..ImportQuery::default()
        };
        let other = ImportQuery {
            state: vec!["failed".to_owned(), "applied".to_owned()],
            ..ImportQuery::default()
        };
        assert_eq!(one.fingerprint(), other.fingerprint());
        assert_ne!(one.fingerprint(), ImportQuery::default().fingerprint());
    }

    #[test]
    fn a_template_body_is_checked_against_the_shapes_the_schema_requires() {
        // `import_template_mapping_chk` and friends are CHECK constraints. A
        // body that would violate one must come back as a field error, not as
        // a database refusal the caller cannot act on.
        let body = CreateTemplateRequest {
            name: "Vendor weekly".to_owned(),
            mapping: Some(serde_json::json!([1, 2])),
            transforms: Some(serde_json::json!({"a": 1})),
            rules: Some(serde_json::json!("no")),
        };
        let error = body.validate().expect_err("must be refused");
        // On the pointers, not on `{error:?}`. A Debug string also contains
        // every `detail`, so a run that reported only one field could still
        // pass if another field's prose happened to quote the pointer.
        let pointers: Vec<&str> = error
            .field_errors()
            .iter()
            .filter_map(|field| field.pointer.as_deref())
            .collect();
        assert_eq!(
            pointers,
            vec!["/mapping", "/transforms", "/rules"],
            "all three are reported at once — validation collects, it does not short-circuit"
        );
    }

    #[test]
    fn a_template_name_is_bounded_the_way_the_check_constraint_bounds_it() {
        let empty = CreateTemplateRequest {
            name: "   ".to_owned(),
            ..CreateTemplateRequest::default()
        };
        assert!(empty.validate().is_err());

        let long = CreateTemplateRequest {
            name: "a".repeat(201),
            ..CreateTemplateRequest::default()
        };
        assert!(long.validate().is_err());

        let fine = CreateTemplateRequest {
            name: "Vendor weekly".to_owned(),
            ..CreateTemplateRequest::default()
        };
        assert!(fine.validate().is_ok());
    }

    #[test]
    fn a_reimport_body_refuses_a_dedupe_mode_the_schema_would_refuse() {
        let body = ReimportRequest {
            dedupe_mode: Some("merge_somehow".to_owned()),
            ..ReimportRequest::default()
        };
        assert!(body.validate().is_err());

        let ok = ReimportRequest {
            dedupe_mode: Some("allow_duplicate".to_owned()),
            dedupe_scope: Some("workspace_and_active_campaigns".to_owned()),
            ..ReimportRequest::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn nothing_to_recover_is_a_conflict_and_not_a_not_found() {
        // "That import has no rejected rows" and "no such import" are different
        // facts, and a caller that cannot tell them apart retries the wrong fix.
        let error = ApiError::from(ImportError::NothingToRecover {
            sequence_number: 118,
        });
        assert_eq!(error.code(), ErrorCode::InvalidStateTransition);
        assert!(error.to_string().contains("118"));

        assert_eq!(
            ApiError::from(ImportError::NotFound).code(),
            ErrorCode::NotFound
        );
    }
}
