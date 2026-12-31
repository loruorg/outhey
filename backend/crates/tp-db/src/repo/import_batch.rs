//! Queries and row structs for the `import_batch` aggregate — **the ledger
//! that makes an import recoverable by construction.**
//!
//! # The binding rule, as storage
//!
//! No number shrinks without a named, clickable, recoverable reason. Three
//! tables carry that:
//!
//! - `import_row` keeps **every** source row byte-for-byte in `raw`, with a
//!   `reason_code` that the `import_row_reason_required_chk` constraint makes
//!   mandatory on every drop. A drop is therefore never anonymous, and the
//!   rejects file is a projection of rows that already exist rather than
//!   something assembled after the fact.
//! - `import_reconciliation_line` is the balance sheet, in three phases:
//!   `projected` (computed **before** the write), `resolved` (recomputed
//!   after), and `delta` (what verification changed once it landed). That is
//!   what lets the operator see the shortfall before confirming instead of
//!   discovering a smaller number afterwards.
//! - `import_batch` carries the four totals as columns, with two CHECK
//!   constraints that make the sheet balance *in the database* whenever the
//!   counts are exact, and a third (`import_batch_gate_chk`) that makes
//!   reaching `applying` impossible before `reconciled_at` and `confirmed_at`
//!   are both set.
//!
//! This module never bypasses those constraints; it hands them the values.
//!
//! # "Why is this lead not here", forever
//!
//! [`history_for_lead`] and [`history_for_email`] answer it. The first is an
//! index lookup (`import_row_lead_idx`). The second scans this workspace's
//! staging rows and is bounded and paginated, because there is no expression
//! index on `mapped ->> 'email_normalized'` — writing one is a migration and
//! migrations belong to the schema package. The bound is stated here rather
//! than discovered in production.
//!
//! # What is paginated
//!
//! Everything that can be large: [`rows_page`] (the rejects export and the
//! ledger viewer) and [`rows_by_reason`] (a clicked bucket) are keyset-paged on
//! `row_number`, which `import_row_number_uidx` and `import_row_bucket_idx`
//! serve directly.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::PgConnection;
use tp_domain::ids::{CampaignId, ImportBatchId, LeadId, LeadListId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// The states an import moves through. Mirrors `import_batch_state_chk`.
///
/// Only `applying` writes to `lead`, and it is unreachable until the balance
/// sheet has been computed **and** confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchState {
    /// The file is streaming into `import_row`. Nothing is written to `lead`.
    Staging,
    /// Computing the balance sheet.
    Reconciling,
    /// The balance sheet is on screen. Still nothing written to `lead`.
    AwaitingReview,
    /// The only state that writes to `lead`.
    Applying,
    /// Done.
    Applied,
    /// A scheduled run crossed its drop-rate threshold and stopped to ask.
    Held,
    /// Failed.
    Failed,
    /// Cancelled by an operator.
    Cancelled,
    /// Undone.
    Reverted,
}

impl BatchState {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Reconciling => "reconciling",
            Self::AwaitingReview => "awaiting_review",
            Self::Applying => "applying",
            Self::Applied => "applied",
            Self::Held => "held",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Reverted => "reverted",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "staging" => Self::Staging,
            "reconciling" => Self::Reconciling,
            "awaiting_review" => Self::AwaitingReview,
            "applying" => Self::Applying,
            "applied" => Self::Applied,
            "held" => Self::Held,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "reverted" => Self::Reverted,
            _ => return None,
        })
    }

    /// Whether this state may write to `lead`.
    #[must_use]
    pub const fn writes_leads(self) -> bool {
        matches!(self, Self::Applying)
    }

    /// The legal successors. A transition not listed here is a bug, and
    /// [`set_state`] refuses it rather than storing it.
    #[must_use]
    pub const fn may_move_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Staging,
                Self::Reconciling | Self::Failed | Self::Cancelled
            ) | (
                Self::Reconciling,
                Self::AwaitingReview | Self::Held | Self::Failed | Self::Cancelled,
            ) | (
                Self::AwaitingReview | Self::Held,
                Self::Applying | Self::Cancelled | Self::Reconciling,
            ) | (Self::Applying, Self::Applied | Self::Failed)
                | (Self::Applied, Self::Reverted)
        )
    }
}

/// The batch row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ImportBatchRow {
    /// Primary key.
    pub id: ImportBatchId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The batch this one re-imports, if any — the lineage that makes "411
    /// rows recovered from batch #118" a join rather than a guess.
    pub parent_import_batch_id: Option<ImportBatchId>,
    /// The saved column-mapping template this run used, if it used one.
    pub import_template_id: Option<Uuid>,
    /// Human-facing `#118`, per workspace.
    pub sequence_number: i64,
    /// Where the rows came from.
    pub source_kind: String,
    /// The uploaded file's name.
    pub file_name: Option<String>,
    /// Its size.
    pub file_bytes: Option<i64>,
    /// Its digest.
    pub file_sha256: Option<Vec<u8>>,
    /// What the parser detected — stored because every detection is an
    /// editable control that must show what it detected.
    pub detected_encoding: Option<String>,
    /// Detected field separator.
    pub detected_delimiter: Option<String>,
    /// Detected quote character.
    pub detected_quote_char: Option<String>,
    /// Whether the operator overrode a detection.
    pub detection_overridden: bool,
    /// Column mapping.
    pub mapping: serde_json::Value,
    /// Per-column transforms.
    pub transforms: serde_json::Value,
    /// Identity, suppression and verification rules.
    pub rules: serde_json::Value,
    /// `skip` | `fill_empty` | `overwrite_mapped` | `allow_duplicate`.
    pub dedupe_mode: String,
    /// `list` | `campaign` | `workspace` | `workspace_and_active_campaigns`.
    pub dedupe_scope: String,
    /// Lawful basis recorded for the whole batch.
    pub lawful_basis: String,
    /// Destination list.
    pub target_lead_list_id: Option<LeadListId>,
    /// Destination campaign.
    pub target_campaign_id: Option<CampaignId>,
    /// Current state.
    pub state: String,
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
    /// Rows dropped, every one with a reason.
    pub rows_dropped: i64,
    /// Rows this re-import recovered from its parent.
    pub rows_recovered_from_parent: i64,
    /// Whether the counts are sampled.
    pub counts_are_estimate: bool,
    /// How far the scan got.
    pub scanned_rows: i64,
    /// Projected spend, before the write.
    pub projected_cost_amount: Option<Decimal>,
    /// Its currency.
    pub projected_cost_currency: Option<String>,
    /// `provider_reported` | `operator_rate_card` | `none`.
    pub projected_cost_source: Option<String>,
    /// What was actually spent.
    pub actual_cost_amount: Decimal,
    /// Custom fields this import created.
    pub custom_fields_created: Vec<String>,
    /// How long raw payloads are kept for successfully imported rows.
    pub raw_retention_days: i16,
    /// Until when the whole batch can be reverted.
    pub revertible_until: Option<DateTime<Utc>>,
    /// When it was reverted.
    pub reverted_at: Option<DateTime<Utc>>,
    /// Who started it.
    pub created_by_user_id: Option<UserId>,
    /// Created.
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
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! batch_columns {
    () => {
        "id, workspace_id, parent_import_batch_id, import_template_id, sequence_number, \
         source_kind, file_name, \
         file_bytes, file_sha256, detected_encoding, detected_delimiter, detected_quote_char, \
         detection_overridden, mapping, transforms, rules, dedupe_mode, dedupe_scope, \
         lawful_basis, target_lead_list_id, target_campaign_id, state, rows_in_file, rows_parsed, \
         rows_unparseable, rows_created, rows_updated, rows_dropped, rows_recovered_from_parent, \
         counts_are_estimate, scanned_rows, projected_cost_amount, projected_cost_currency, \
         projected_cost_source, actual_cost_amount, custom_fields_created, raw_retention_days, \
         revertible_until, reverted_at, created_by_user_id, created_at, reconciled_at, \
         confirmed_at, applied_at, failed_at, failure_reason, updated_at"
    };
}

/// Everything needed to open a batch.
#[derive(Debug, Clone)]
pub struct NewBatch {
    /// Where the rows come from.
    pub source_kind: String,
    /// Free-form reference (a URL, a sheet id).
    pub source_ref: Option<String>,
    /// Uploaded file name.
    pub file_name: Option<String>,
    /// Uploaded file size.
    pub file_bytes: Option<i64>,
    /// Uploaded file digest.
    pub file_sha256: Option<Vec<u8>>,
    /// Detected encoding.
    pub detected_encoding: Option<String>,
    /// Detected delimiter.
    pub detected_delimiter: Option<String>,
    /// Detected quote character.
    pub detected_quote_char: Option<String>,
    /// Column mapping.
    pub mapping: serde_json::Value,
    /// Per-column transforms.
    pub transforms: serde_json::Value,
    /// Rules.
    pub rules: serde_json::Value,
    /// Duplicate policy.
    pub dedupe_mode: String,
    /// Duplicate scope.
    pub dedupe_scope: String,
    /// Lawful basis.
    pub lawful_basis: String,
    /// Destination list.
    pub target_lead_list_id: Option<LeadListId>,
    /// Destination campaign.
    pub target_campaign_id: Option<CampaignId>,
    /// The batch this one re-imports.
    pub parent_import_batch_id: Option<ImportBatchId>,
    /// The saved template this run applied, when the operator picked one.
    pub import_template_id: Option<Uuid>,
    /// Retention for raw payloads of successfully imported rows.
    pub raw_retention_days: i16,
    /// Who started it.
    pub created_by_user_id: Option<UserId>,
}

impl Default for NewBatch {
    fn default() -> Self {
        Self {
            source_kind: "file".to_owned(),
            source_ref: None,
            file_name: None,
            file_bytes: None,
            file_sha256: None,
            detected_encoding: None,
            detected_delimiter: None,
            detected_quote_char: None,
            mapping: serde_json::json!({}),
            transforms: serde_json::json!([]),
            rules: serde_json::json!({}),
            dedupe_mode: "fill_empty".to_owned(),
            dedupe_scope: "workspace".to_owned(),
            lawful_basis: "unknown".to_owned(),
            target_lead_list_id: None,
            target_campaign_id: None,
            parent_import_batch_id: None,
            import_template_id: None,
            raw_retention_days: 30,
            created_by_user_id: None,
        }
    }
}

/// Open a batch in `staging`.
///
/// The per-workspace sequence number is assigned inside the same statement, so
/// two concurrent imports cannot be given the same `#118`; the unique index
/// `import_batch_sequence_uidx` is the backstop that turns a race into a
/// retryable conflict rather than a duplicate.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    batch: &NewBatch,
    now: DateTime<Utc>,
) -> Result<ImportBatchRow, DbError> {
    sqlx::query_as::<_, ImportBatchRow>(concat!(
        "insert into import_batch (id, workspace_id, parent_import_batch_id, import_template_id, \
             sequence_number, source_kind, source_ref, file_name, file_bytes, file_sha256, \
             detected_encoding, detected_delimiter, detected_quote_char, mapping, transforms, \
             rules, dedupe_mode, dedupe_scope, lawful_basis, target_lead_list_id, \
             target_campaign_id, raw_retention_days, created_by_user_id, state, created_at, \
             updated_at) \
         select $1, $2, $3, $23, \
                coalesce((select max(sequence_number) from import_batch \
                           where workspace_id = $2), 0) + 1, \
                $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, \
                $21, 'staging', $22, $22 \
         returning ",
        batch_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(batch.parent_import_batch_id.map(|id| id.as_uuid()))
    .bind(&batch.source_kind)
    .bind(&batch.source_ref)
    .bind(&batch.file_name)
    .bind(batch.file_bytes)
    .bind(&batch.file_sha256)
    .bind(&batch.detected_encoding)
    .bind(&batch.detected_delimiter)
    .bind(&batch.detected_quote_char)
    .bind(&batch.mapping)
    .bind(&batch.transforms)
    .bind(&batch.rules)
    .bind(&batch.dedupe_mode)
    .bind(&batch.dedupe_scope)
    .bind(&batch.lawful_basis)
    .bind(batch.target_lead_list_id.map(|id| id.as_uuid()))
    .bind(batch.target_campaign_id.map(|id| id.as_uuid()))
    .bind(batch.raw_retention_days)
    .bind(batch.created_by_user_id.map(|id| id.as_uuid()))
    .bind(now)
    .bind(batch.import_template_id)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One batch.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
) -> Result<Option<ImportBatchRow>, DbError> {
    sqlx::query_as::<_, ImportBatchRow>(concat!(
        "select ",
        batch_columns!(),
        " from import_batch where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The batch list, newest first, keyset-paged on `(created_at, id)`.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<(DateTime<Utc>, ImportBatchId)>,
    limit: i64,
) -> Result<Vec<ImportBatchRow>, DbError> {
    sqlx::query_as::<_, ImportBatchRow>(concat!(
        "select ",
        batch_columns!(),
        " from import_batch where workspace_id = $1 \
            and ($2::timestamptz is null or (created_at, id) < ($2, $3)) \
          order by created_at desc, id desc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move a batch to a new state, refusing a transition the state machine does
/// not have.
///
/// Returns the stored row, so the caller sees what the database actually has
/// rather than what it hoped.
pub async fn set_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    next: BatchState,
    now: DateTime<Utc>,
) -> Result<ImportBatchRow, DbError> {
    let current = find(conn, workspace, id).await?.ok_or(DbError::NotFound {
        entity: "import_batch",
    })?;
    let from = BatchState::parse(&current.state).ok_or(DbError::NotFound {
        entity: "import_batch_state",
    })?;
    if from == next {
        return Ok(current);
    }
    if !from.may_move_to(next) {
        return Err(DbError::Check {
            constraint: format!(
                "import_batch state {} -> {} is not a transition",
                from.as_str(),
                next.as_str()
            ),
        });
    }
    let timestamp_column = match next {
        BatchState::AwaitingReview => Some("reconciled_at"),
        BatchState::Applying => Some("confirmed_at"),
        BatchState::Applied => Some("applied_at"),
        BatchState::Failed => Some("failed_at"),
        BatchState::Reverted => Some("reverted_at"),
        _ => None,
    };
    let sql = timestamp_column.map_or_else(
        || {
            concat!(
                "update import_batch set state = $3, updated_at = $4 \
                  where workspace_id = $1 and id = $2 returning ",
                batch_columns!()
            )
            .to_owned()
        },
        |column| {
            format!(
                "update import_batch set state = $3, {column} = coalesce({column}, $4), \
                        updated_at = $4 where workspace_id = $1 and id = $2 returning {}",
                batch_columns!()
            )
        },
    );
    sqlx::query_as::<_, ImportBatchRow>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(next.as_str())
        .bind(now)
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// Record a failure with its reason.
pub async fn fail(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update import_batch set state = 'failed', failed_at = $3, failure_reason = $4, \
                updated_at = $3 where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

/// The four totals that must add up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchCounts {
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
    /// Rows dropped, each with a reason.
    pub rows_dropped: i64,
    /// Rows recovered from the parent batch.
    pub rows_recovered_from_parent: i64,
    /// How far the scan got.
    pub scanned_rows: i64,
}

impl BatchCounts {
    /// Does the parse half balance?
    #[must_use]
    pub const fn parse_balances(&self) -> bool {
        self.rows_parsed + self.rows_unparseable == self.rows_in_file
    }

    /// Does the apply half balance?
    #[must_use]
    pub const fn apply_balances(&self) -> bool {
        self.rows_created + self.rows_updated + self.rows_dropped == self.rows_parsed
    }

    /// How many rows will actually become usable leads.
    #[must_use]
    pub const fn will_import(&self) -> i64 {
        self.rows_created + self.rows_updated
    }
}

/// Write the totals. The two CHECK constraints on `import_batch` verify the
/// arithmetic, so a caller that gets it wrong gets an error, not a wrong sheet.
pub async fn set_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    counts: BatchCounts,
    counts_are_estimate: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update import_batch set rows_in_file = $3, rows_parsed = $4, rows_unparseable = $5, \
                rows_created = $6, rows_updated = $7, rows_dropped = $8, \
                rows_recovered_from_parent = $9, scanned_rows = $10, \
                counts_are_estimate = $11, updated_at = $12 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(counts.rows_in_file)
    .bind(counts.rows_parsed)
    .bind(counts.rows_unparseable)
    .bind(counts.rows_created)
    .bind(counts.rows_updated)
    .bind(counts.rows_dropped)
    .bind(counts.rows_recovered_from_parent)
    .bind(counts.scanned_rows)
    .bind(counts_are_estimate)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record projected spend and the custom fields the mapping will create.
pub async fn set_projection(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    cost: Option<(Decimal, String, String)>,
    custom_fields_created: &[String],
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update import_batch set projected_cost_amount = $3, projected_cost_currency = $4, \
                projected_cost_source = $5, custom_fields_created = $6, updated_at = $7 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(cost.as_ref().map(|(amount, _, _)| *amount))
    .bind(cost.as_ref().map(|(_, currency, _)| currency.clone()))
    .bind(cost.as_ref().map(|(_, _, source)| source.clone()))
    .bind(custom_fields_created)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Set the revert window once the write lands.
pub async fn set_revertible_until(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    until: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update import_batch set revertible_until = $3, updated_at = $4 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(until)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Staging rows
// ─────────────────────────────────────────────────────────────────────────────

/// One row on its way in.
#[derive(Debug, Clone)]
pub struct StagedRow {
    /// Row id, minted by the caller.
    pub id: Uuid,
    /// 1-based line number in the source.
    pub row_number: i64,
    /// The source row exactly as read. Never normalised, never trimmed — this
    /// is what the rejects file is generated from.
    pub raw: serde_json::Value,
    /// The row after mapping and transforms. `None` while unparsed.
    pub mapped: Option<serde_json::Value>,
    /// `pending` for a row that still has to be judged, `dropped` for one the
    /// parser already refused.
    pub outcome: String,
    /// The reason, mandatory on a drop.
    pub reason_code: Option<String>,
    /// Free-form detail beside the closed reason code.
    pub reason_detail: Option<String>,
    /// A one-click fix suggestion, when the failure has an obvious one.
    pub suggested_fix: Option<String>,
}

/// Insert a chunk of staging rows in one statement.
pub async fn insert_rows(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    rows: &[StagedRow],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if rows.is_empty() {
        return Ok(0);
    }
    let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let numbers: Vec<i64> = rows.iter().map(|row| row.row_number).collect();
    let raw_values: Vec<serde_json::Value> = rows.iter().map(|row| row.raw.clone()).collect();
    let mapped: Vec<Option<serde_json::Value>> =
        rows.iter().map(|row| row.mapped.clone()).collect();
    let outcomes: Vec<String> = rows.iter().map(|row| row.outcome.clone()).collect();
    let reasons: Vec<Option<String>> = rows.iter().map(|row| row.reason_code.clone()).collect();
    let details: Vec<Option<String>> = rows.iter().map(|row| row.reason_detail.clone()).collect();
    let fixes: Vec<Option<String>> = rows.iter().map(|row| row.suggested_fix.clone()).collect();

    let result = sqlx::query(
        "insert into import_row (id, workspace_id, import_batch_id, row_number, raw, mapped, \
             outcome, reason_code, reason_detail, suggested_fix, created_at) \
         select t.id, $1, $2, t.row_number, t.raw, t.mapped, t.outcome, t.reason_code, \
                t.reason_detail, t.suggested_fix, $11 \
           from unnest($3::uuid[], $4::bigint[], $5::jsonb[], $6::jsonb[], $7::text[], \
                       $8::text[], $9::text[], $10::text[]) \
                as t(id, row_number, raw, mapped, outcome, reason_code, reason_detail, \
                     suggested_fix) \
         on conflict (import_batch_id, row_number) do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(&ids)
    .bind(&numbers)
    .bind(&raw_values)
    .bind(&mapped)
    .bind(&outcomes)
    .bind(&reasons)
    .bind(&details)
    .bind(&fixes)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// The verdict for one staged row.
#[derive(Debug, Clone)]
pub struct RowVerdict {
    /// Which row.
    pub row_number: i64,
    /// `created` | `updated` | `dropped` | `deferred` | `repaired`.
    pub outcome: String,
    /// Mandatory on a drop.
    pub reason_code: Option<String>,
    /// Detail beside the code.
    pub reason_detail: Option<String>,
    /// A suggested fix.
    pub suggested_fix: Option<String>,
    /// The lead this row created or updated.
    pub lead_id: Option<LeadId>,
    /// The lead it collided with.
    pub existing_lead_id: Option<LeadId>,
}

/// Write a chunk of verdicts in one statement.
///
/// This is what makes every bucket in the balance sheet clickable: the row
/// carries its reason **and** the lead it collided with, so "show me the 41
/// rows in `SUPPRESSED_BLOCKLIST`" and "which lead is this a duplicate of" are
/// both index reads.
pub async fn set_outcomes(
    conn: &mut PgConnection,
    batch: ImportBatchId,
    verdicts: &[RowVerdict],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if verdicts.is_empty() {
        return Ok(0);
    }
    let numbers: Vec<i64> = verdicts.iter().map(|v| v.row_number).collect();
    let outcomes: Vec<String> = verdicts.iter().map(|v| v.outcome.clone()).collect();
    let reasons: Vec<Option<String>> = verdicts.iter().map(|v| v.reason_code.clone()).collect();
    let details: Vec<Option<String>> = verdicts.iter().map(|v| v.reason_detail.clone()).collect();
    let fixes: Vec<Option<String>> = verdicts.iter().map(|v| v.suggested_fix.clone()).collect();
    let leads: Vec<Option<Uuid>> = verdicts
        .iter()
        .map(|v| v.lead_id.map(|id| id.as_uuid()))
        .collect();
    let existing: Vec<Option<Uuid>> = verdicts
        .iter()
        .map(|v| v.existing_lead_id.map(|id| id.as_uuid()))
        .collect();

    let result = sqlx::query(
        "update import_row r set outcome = t.outcome, reason_code = t.reason_code, \
                reason_detail = t.reason_detail, suggested_fix = t.suggested_fix, \
                lead_id = t.lead_id, existing_lead_id = t.existing_lead_id, \
                resolved_at = case when t.outcome = 'pending' then null else $9 end \
           from unnest($2::bigint[], $3::text[], $4::text[], $5::text[], $6::text[], \
                       $7::uuid[], $8::uuid[]) \
                as t(row_number, outcome, reason_code, reason_detail, suggested_fix, lead_id, \
                     existing_lead_id) \
          where r.import_batch_id = $1 and r.row_number = t.row_number",
    )
    .bind(batch.as_uuid())
    .bind(&numbers)
    .bind(&outcomes)
    .bind(&reasons)
    .bind(&details)
    .bind(&fixes)
    .bind(&leads)
    .bind(&existing)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// One staged row, as the ledger viewer and the rejects export read it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ImportRowRecord {
    /// Row id.
    pub id: Uuid,
    /// Which batch.
    pub import_batch_id: ImportBatchId,
    /// 1-based line number.
    pub row_number: i64,
    /// The source row, byte-for-byte.
    pub raw: Option<serde_json::Value>,
    /// After mapping and transforms.
    pub mapped: Option<serde_json::Value>,
    /// What happened to it.
    pub outcome: String,
    /// Why, when it was dropped.
    pub reason_code: Option<String>,
    /// Detail.
    pub reason_detail: Option<String>,
    /// A suggested fix.
    pub suggested_fix: Option<String>,
    /// The lead it created or updated.
    pub lead_id: Option<LeadId>,
    /// The lead it collided with.
    pub existing_lead_id: Option<LeadId>,
    /// When a repair re-ran it.
    pub repaired_at: Option<DateTime<Utc>>,
    /// When a policy flip restored it.
    pub restored_at: Option<DateTime<Utc>>,
    /// When it reached a terminal outcome.
    pub resolved_at: Option<DateTime<Utc>>,
    /// When it was staged.
    pub created_at: DateTime<Utc>,
}

macro_rules! row_columns {
    () => {
        "id, import_batch_id, row_number, raw, mapped, outcome, reason_code, reason_detail, \
         suggested_fix, lead_id, existing_lead_id, repaired_at, restored_at, resolved_at, \
         created_at"
    };
}

/// A page of a batch's rows, optionally only the dropped ones.
///
/// Keyset-paged on `row_number`, which is also the order the rejects CSV needs,
/// so the export is a straight walk of `import_row_number_uidx`.
pub async fn rows_page(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    outcome: Option<&str>,
    after_row_number: Option<i64>,
    limit: i64,
) -> Result<Vec<ImportRowRecord>, DbError> {
    sqlx::query_as::<_, ImportRowRecord>(concat!(
        "select ",
        row_columns!(),
        " from import_row \
          where workspace_id = $1 and import_batch_id = $2 \
            and ($3::text is null or outcome = $3) \
            and ($4::bigint is null or row_number > $4) \
          order by row_number limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(outcome)
    .bind(after_row_number)
    .bind(limit.clamp(1, 5_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The rows in one drop bucket — the clicked `SUPPRESSED_BLOCKLIST` line.
pub async fn rows_by_reason(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    reason_code: &str,
    after_row_number: Option<i64>,
    limit: i64,
) -> Result<Vec<ImportRowRecord>, DbError> {
    sqlx::query_as::<_, ImportRowRecord>(concat!(
        "select ",
        row_columns!(),
        " from import_row \
          where workspace_id = $1 and import_batch_id = $2 and reason_code = $3 \
            and ($4::bigint is null or row_number > $4) \
          order by row_number limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(reason_code)
    .bind(after_row_number)
    .bind(limit.clamp(1, 5_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The observed drop tally, straight from the ledger.
///
/// The reconciliation lines are what the operator confirmed; this is what
/// actually happened. Comparing the two is how the `delta` phase is computed,
/// and it is a group-by over `import_row_bucket_idx`.
pub async fn tally_by_reason(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as(
        "select reason_code, count(*) from import_row \
          where workspace_id = $1 and import_batch_id = $2 and reason_code is not null \
          group by reason_code order by reason_code",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The observed outcome tally.
pub async fn tally_by_outcome(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as(
        "select outcome, count(*) from import_row \
          where workspace_id = $1 and import_batch_id = $2 group by outcome order by outcome",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Mark rows for re-processing after a policy flip or a repair.
///
/// This is the *recoverable* half of the binding rule: flipping
/// `ROLE_ADDRESS` back on does not re-upload the file, it re-runs exactly the
/// rows that were dropped for that reason.
pub async fn restore_rows(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    reason_code: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update import_row set outcome = 'pending', reason_code = null, reason_detail = null, \
                restored_at = $4, resolved_at = null \
          where workspace_id = $1 and import_batch_id = $2 and reason_code = $3 \
            and outcome = 'dropped'",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(reason_code)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Every import row that touched one lead — the lead drawer's provenance list.
pub async fn history_for_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead: LeadId,
    limit: i64,
) -> Result<Vec<ImportRowRecord>, DbError> {
    sqlx::query_as::<_, ImportRowRecord>(concat!(
        "select ",
        row_columns!(),
        " from import_row \
          where workspace_id = $1 and (lead_id = $2 or existing_lead_id = $2) \
          order by created_at desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(lead.as_uuid())
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// **"Why is this lead not here?"**
///
/// Answers for an address that has no lead at all — the case the competitor
/// cannot answer, because it keeps no per-row record. Every staged row whose
/// mapped identity is this address, across every batch this workspace ever
/// ran, with the reason it was dropped.
///
/// Cost, stated: there is no expression index on
/// `mapped ->> 'email_normalized'`, so this is a bounded scan of this
/// workspace's staging rows using `import_row_workspace_idx (workspace_id,
/// created_at)`. `since` narrows it and `limit` caps it. Adding the index is a
/// migration, and migrations are the schema package's to write.
pub async fn history_for_email(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    email_normalized: &str,
    since: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<ImportRowRecord>, DbError> {
    sqlx::query_as::<_, ImportRowRecord>(concat!(
        "select ",
        row_columns!(),
        " from import_row \
          where workspace_id = $1 and ($3::timestamptz is null or created_at >= $3) \
            and mapped @> jsonb_build_object('email_normalized', $2::text) \
          order by created_at desc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(email_normalized)
    .bind(since)
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// The balance sheet
// ─────────────────────────────────────────────────────────────────────────────

/// Which pass produced a reconciliation line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Computed **before** anything is written. This is the one the operator
    /// confirms.
    Projected,
    /// Recomputed from the ledger after the write.
    Resolved,
    /// What changed afterwards — the post-verification loss, named.
    Delta,
}

impl Phase {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Projected => "projected",
            Self::Resolved => "resolved",
            Self::Delta => "delta",
        }
    }
}

/// One line of the balance sheet.
#[derive(Debug, Clone)]
pub struct ReconciliationLine {
    /// Which section it belongs to.
    pub section: String,
    /// The `drop_reason` code, mandatory in the `dropped` section.
    pub reason_code: Option<String>,
    /// The operator-facing label.
    pub label: String,
    /// How many rows.
    pub row_count: i64,
    /// Whether an operator can flip this bucket back on inline.
    pub is_policy_choice: bool,
    /// Whether it is currently included.
    pub is_included: bool,
    /// Whether the count is sampled.
    pub count_is_estimate: bool,
    /// How many rows were scanned to produce it.
    pub scanned_rows: Option<i64>,
    /// Out of how many.
    pub denominator_rows: Option<i64>,
    /// Attributable spend.
    pub cost_amount: Option<Decimal>,
    /// Its currency.
    pub cost_currency: Option<String>,
    /// `provider_reported` | `operator_rate_card` | `none`. Always stored
    /// beside the number, because a rate-card estimate and a provider-reported
    /// cost are not the same claim.
    pub cost_source: Option<String>,
    /// Units served from cache — the ones that cost nothing.
    pub cached_units: Option<i64>,
    /// Units that will be paid for.
    pub billable_units: Option<i64>,
    /// Display order.
    pub display_order: i32,
}

/// Replace one phase of the balance sheet.
///
/// The unique index `(import_batch_id, phase, section, coalesce(reason_code,
/// ''))` means a recompute upserts rather than duplicating, so a progressive
/// reconciliation can stream partial results into the same rows.
pub async fn upsert_reconciliation(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    phase: Phase,
    lines: &[ReconciliationLine],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if lines.is_empty() {
        return Ok(0);
    }
    let mut written = 0_u64;
    for line in lines {
        let result = sqlx::query(
            "insert into import_reconciliation_line \
                 (id, workspace_id, import_batch_id, phase, section, reason_code, label, \
                  row_count, is_policy_choice, is_included, count_is_estimate, scanned_rows, \
                  denominator_rows, cost_amount, cost_currency, cost_source, cached_units, \
                  billable_units, display_order, computed_at) \
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                     $17, $18, $19, $20) \
             on conflict (import_batch_id, phase, section, coalesce(reason_code, '')) \
             do update set label = excluded.label, row_count = excluded.row_count, \
                    is_policy_choice = excluded.is_policy_choice, \
                    is_included = excluded.is_included, \
                    count_is_estimate = excluded.count_is_estimate, \
                    scanned_rows = excluded.scanned_rows, \
                    denominator_rows = excluded.denominator_rows, \
                    cost_amount = excluded.cost_amount, \
                    cost_currency = excluded.cost_currency, \
                    cost_source = excluded.cost_source, \
                    cached_units = excluded.cached_units, \
                    billable_units = excluded.billable_units, \
                    display_order = excluded.display_order, \
                    computed_at = excluded.computed_at",
        )
        .bind(Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(batch.as_uuid())
        .bind(phase.as_str())
        .bind(&line.section)
        .bind(&line.reason_code)
        .bind(&line.label)
        .bind(line.row_count)
        .bind(line.is_policy_choice)
        .bind(line.is_included)
        .bind(line.count_is_estimate)
        .bind(line.scanned_rows)
        .bind(line.denominator_rows)
        .bind(line.cost_amount)
        .bind(&line.cost_currency)
        .bind(&line.cost_source)
        .bind(line.cached_units)
        .bind(line.billable_units)
        .bind(line.display_order)
        .bind(now)
        .execute(&mut *conn)
        .await?;
        written += result.rows_affected();
    }
    Ok(written)
}

/// One stored balance-sheet line.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReconciliationLineRow {
    /// Which phase.
    pub phase: String,
    /// Which section.
    pub section: String,
    /// The reason code.
    pub reason_code: Option<String>,
    /// The label.
    pub label: String,
    /// The count.
    pub row_count: i64,
    /// Whether it is flippable.
    pub is_policy_choice: bool,
    /// Whether it is included.
    pub is_included: bool,
    /// Whether the count is sampled.
    pub count_is_estimate: bool,
    /// Rows scanned.
    pub scanned_rows: Option<i64>,
    /// Denominator.
    pub denominator_rows: Option<i64>,
    /// Spend.
    pub cost_amount: Option<Decimal>,
    /// Currency.
    pub cost_currency: Option<String>,
    /// Where the number came from.
    pub cost_source: Option<String>,
    /// Cached units.
    pub cached_units: Option<i64>,
    /// Billable units.
    pub billable_units: Option<i64>,
    /// Display order.
    pub display_order: i32,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
}

/// Read one phase of the balance sheet, in display order.
pub async fn reconciliation(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    phase: Option<Phase>,
) -> Result<Vec<ReconciliationLineRow>, DbError> {
    sqlx::query_as::<_, ReconciliationLineRow>(
        "select phase, section, reason_code, label, row_count, is_policy_choice, is_included, \
                count_is_estimate, scanned_rows, denominator_rows, cost_amount, cost_currency, \
                cost_source, cached_units, billable_units, display_order, computed_at \
           from import_reconciliation_line \
          where workspace_id = $1 and import_batch_id = $2 \
            and ($3::text is null or phase = $3) \
          order by phase, display_order, section",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(phase.map(Phase::as_str))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Flip a policy bucket on or off before confirming.
///
/// Only a line the catalogue marks `is_policy_choice` can be flipped, and the
/// flip is stored with the user who made it — so the sheet that was confirmed
/// is provably the sheet that was executed.
pub async fn set_line_included(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    reason_code: &str,
    included: bool,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update import_reconciliation_line set is_included = $4, \
                included_changed_by_user_id = $5 \
          where workspace_id = $1 and import_batch_id = $2 and phase = 'projected' \
            and reason_code = $3 and is_policy_choice = true",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(reason_code)
    .bind(included)
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// The reason catalogue, as seeded by the schema.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DropReasonRow {
    /// The stable code.
    pub code: String,
    /// Which phase of the pipeline produces it.
    pub phase: String,
    /// The operator-facing label.
    pub label: String,
    /// The sentence shown beside the bucket.
    pub explanation: String,
    /// Whether an operator may flip it.
    pub is_policy_choice: bool,
    /// Whether a row dropped for this reason can be recovered from staging.
    pub is_recoverable: bool,
    /// Display order.
    pub display_order: i32,
}

/// The whole reason catalogue. Small, closed, and read once per screen.
pub async fn drop_reasons(conn: &mut PgConnection) -> Result<Vec<DropReasonRow>, DbError> {
    // outhey:cross-tenant-ok drop_reason is a seeded instance-level
    // catalogue with no tenant data; it is registered in rls_exempt_table.
    sqlx::query_as::<_, DropReasonRow>(
        "select code, phase, label, explanation, is_policy_choice, is_recoverable, display_order \
           from drop_reason order by display_order",
    )
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What `GET /imports` narrows the batch history by.
///
/// Every field is an *additional* narrowing; an empty filter is the whole
/// history. Nothing is interpolated — the arrays are bound and tested with
/// `cardinality(...) = 0 or ...`, so one prepared statement serves every
/// combination.
#[derive(Debug, Clone, Default)]
pub struct BatchFilter {
    /// Restrict to these lifecycle states. Empty means every state.
    pub states: Vec<String>,
    /// Restrict to these source kinds. Empty means every kind.
    pub source_kinds: Vec<String>,
    /// Only batches started at or after this instant.
    pub created_after: Option<DateTime<Utc>>,
    /// Only batches started before this instant.
    pub created_before: Option<DateTime<Utc>>,
    /// Only the re-imports of one batch — the lineage query behind
    /// "411 rows recovered from batch #118".
    pub parent_import_batch_id: Option<ImportBatchId>,
}

/// The batch history, newest first, keyset-paged on `(created_at, id)`.
///
/// Served by `import_batch_workspace_idx (workspace_id, created_at desc,
/// id desc)`, which is the whole ordering, so paging is O(page) at any depth.
/// A `parent_import_batch_id` filter is served by `import_batch_parent_idx`
/// instead; a `states` filter narrows in the heap because
/// `import_batch_state_idx` is partial over the *in-flight* states only, and
/// an operator filtering to `applied` is asking about history rather than
/// about what is running now.
pub async fn list_filtered(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &BatchFilter,
    after: Option<(DateTime<Utc>, ImportBatchId)>,
    limit: i64,
) -> Result<Vec<ImportBatchRow>, DbError> {
    sqlx::query_as::<_, ImportBatchRow>(concat!(
        "select ",
        batch_columns!(),
        " from import_batch \
          where workspace_id = $1 \
            and (cardinality($2::text[]) = 0 or state = any($2::text[])) \
            and (cardinality($3::text[]) = 0 or source_kind = any($3::text[])) \
            and ($4::timestamptz is null or created_at >= $4) \
            and ($5::timestamptz is null or created_at <  $5) \
            and ($6::uuid is null or parent_import_batch_id = $6) \
            and ($7::timestamptz is null or (created_at, id) < ($7, $8)) \
          order by created_at desc, id desc limit $9"
    ))
    .bind(workspace.as_uuid())
    .bind(&filter.states)
    .bind(&filter.source_kinds)
    .bind(filter.created_after)
    .bind(filter.created_before)
    .bind(filter.parent_import_batch_id.map(|id| id.as_uuid()))
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A page of one batch's rows, narrowed by outcome **and** by reason.
///
/// [`rows_page`] filters on outcome and [`rows_by_reason`] on reason; the
/// ledger viewer needs both at once ("the dropped rows in the
/// `SUPPRESSED_BLOCKLIST` bucket"), and doing it with two round trips would
/// mean paging one list while filtering the other. `import_row_outcome_idx`
/// serves the outcome path and `import_row_bucket_idx` the reason path; with
/// both set the planner picks one and filters the rest, which is bounded
/// because both are already scoped to a single batch.
pub async fn rows_filtered(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    outcome: Option<&str>,
    reason_code: Option<&str>,
    after_row_number: Option<i64>,
    limit: i64,
) -> Result<Vec<ImportRowRecord>, DbError> {
    sqlx::query_as::<_, ImportRowRecord>(concat!(
        "select ",
        row_columns!(),
        " from import_row \
          where workspace_id = $1 and import_batch_id = $2 \
            and ($3::text is null or outcome = $3) \
            and ($4::text is null or reason_code = $4) \
            and ($5::bigint is null or row_number > $5) \
          order by row_number limit $6"
    ))
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(outcome)
    .bind(reason_code)
    .bind(after_row_number)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record how many rows a re-import recovered from its parent.
///
/// Kept out of [`set_counts`] because the two are written at different moments:
/// the counts are the balance sheet of *this* batch and are rewritten every
/// reconciliation, while the recovered figure is lineage and is written once,
/// when the child batch is opened. It is deliberately not part of either CHECK
/// constraint — a recovered row is also a row in this file, so counting it in
/// the balance sheet would double it.
pub async fn set_recovered_from_parent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ImportBatchId,
    recovered: i64,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update import_batch set rows_recovered_from_parent = $3, updated_at = $4 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(recovered.max(0))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Saved column-mapping templates
// ─────────────────────────────────────────────────────────────────────────────

/// A saved mapping, transform set and rule set — the thing that makes the
/// weekly re-import of the same vendor's CSV a two-click operation instead of
/// forty dropdowns re-chosen from memory.
///
/// The id is a bare `Uuid` rather than a newtype because `tp_domain::ids` has
/// no `ImportTemplateId` and that file is not this package's to edit.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ImportTemplateRow {
    /// Primary key.
    pub id: Uuid,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// What the operator called it.
    pub name: String,
    /// `{"csv column": "lead field or custom_fields.key"}`.
    pub mapping: serde_json::Value,
    /// Per-column transforms, in order.
    pub transforms: serde_json::Value,
    /// Identity, suppression and policy rules.
    pub rules: serde_json::Value,
    /// Who saved it.
    pub created_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! template_columns {
    () => {
        "id, workspace_id, name, mapping, transforms, rules, created_by_user_id, created_at, \
         updated_at"
    };
}

/// Everything needed to save a template.
#[derive(Debug, Clone)]
pub struct NewTemplate {
    /// The operator-facing name. Unique per workspace, case-insensitively.
    pub name: String,
    /// The mapping.
    pub mapping: serde_json::Value,
    /// The transforms.
    pub transforms: serde_json::Value,
    /// The rules.
    pub rules: serde_json::Value,
    /// Who saved it.
    pub created_by_user_id: Option<UserId>,
}

/// Save a template.
///
/// A name already taken in this workspace comes back as
/// [`DbError::Conflict`] from `import_template_name_uidx`, which is partial on
/// `deleted_at is null` — so a deleted template's name is free again.
pub async fn create_template(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    template: &NewTemplate,
    now: DateTime<Utc>,
) -> Result<ImportTemplateRow, DbError> {
    sqlx::query_as::<_, ImportTemplateRow>(concat!(
        "insert into import_template \
             (id, workspace_id, name, mapping, transforms, rules, created_by_user_id, \
              created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $8) returning ",
        template_columns!()
    ))
    .bind(id)
    .bind(workspace.as_uuid())
    .bind(&template.name)
    .bind(&template.mapping)
    .bind(&template.transforms)
    .bind(&template.rules)
    .bind(template.created_by_user_id.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One template.
pub async fn find_template(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<Option<ImportTemplateRow>, DbError> {
    sqlx::query_as::<_, ImportTemplateRow>(concat!(
        "select ",
        template_columns!(),
        " from import_template \
          where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The templates, newest first, keyset-paged on `(created_at, id)`.
///
/// There is no composite index for this ordering; the table is bounded by how
/// many mappings one workspace chooses to name, which is tens, and the read is
/// a filtered sort over that. Stated rather than discovered: if a workspace
/// ever holds thousands, this wants
/// `(workspace_id, created_at desc, id desc) where deleted_at is null`.
pub async fn list_templates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<ImportTemplateRow>, DbError> {
    sqlx::query_as::<_, ImportTemplateRow>(concat!(
        "select ",
        template_columns!(),
        " from import_template \
          where workspace_id = $1 and deleted_at is null \
            and ($2::timestamptz is null or (created_at, id) < ($2, $3)) \
          order by created_at desc, id desc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The fields a template edit may change. `None` leaves a field alone.
#[derive(Debug, Clone, Default)]
pub struct TemplateChange {
    /// Rename it.
    pub name: Option<String>,
    /// Replace the mapping.
    pub mapping: Option<serde_json::Value>,
    /// Replace the transforms.
    pub transforms: Option<serde_json::Value>,
    /// Replace the rules.
    pub rules: Option<serde_json::Value>,
}

/// Edit a template.
///
/// `coalesce($n, column)` per field, so a partial edit is one statement and a
/// concurrent edit of a *different* field is not clobbered by this one.
pub async fn update_template(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    change: &TemplateChange,
    now: DateTime<Utc>,
) -> Result<Option<ImportTemplateRow>, DbError> {
    sqlx::query_as::<_, ImportTemplateRow>(concat!(
        "update import_template set name = coalesce($3, name), \
                mapping = coalesce($4, mapping), transforms = coalesce($5, transforms), \
                rules = coalesce($6, rules), updated_at = $7 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        template_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id)
    .bind(change.name.as_deref())
    .bind(change.mapping.as_ref())
    .bind(change.transforms.as_ref())
    .bind(change.rules.as_ref())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a template.
///
/// Soft, because `import_batch.import_template_id` points at it and a hard
/// delete would blank the record of which mapping produced a historical batch.
pub async fn delete_template(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update import_template set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Undo an import: recycle exactly the leads it created.
///
/// Uses `lead_created_by_batch_idx`, so "undo" is an index scan and not a
/// full-table hunt. Leads the import *updated* are deliberately not touched:
/// reverting a field-fill would need per-field prior values, which live in
/// provenance, and silently reverting them here would be a second unnamed
/// change.
pub async fn revert_created_leads(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ImportBatchId,
    now: DateTime<Utc>,
    recycle_days: i64,
) -> Result<u64, DbError> {
    let until = now + chrono::Duration::days(recycle_days.max(0));
    let result = sqlx::query(
        "update lead set deleted_at = $3, delete_reason_code = 'RECYCLED', \
                recoverable_until = $4, row_version = row_version + 1, updated_at = $3 \
          where workspace_id = $1 and created_by_import_batch_id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(now)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_applying_writes_leads() {
        for state in [
            BatchState::Staging,
            BatchState::Reconciling,
            BatchState::AwaitingReview,
            BatchState::Applied,
            BatchState::Held,
            BatchState::Failed,
            BatchState::Cancelled,
            BatchState::Reverted,
        ] {
            assert!(!state.writes_leads(), "{}", state.as_str());
        }
        assert!(BatchState::Applying.writes_leads());
    }

    #[test]
    fn nothing_reaches_applying_without_passing_through_review() {
        // The gate the schema also enforces: `applying` is reachable only from
        // a state where the balance sheet exists.
        assert!(BatchState::AwaitingReview.may_move_to(BatchState::Applying));
        assert!(BatchState::Held.may_move_to(BatchState::Applying));
        assert!(!BatchState::Staging.may_move_to(BatchState::Applying));
        assert!(!BatchState::Reconciling.may_move_to(BatchState::Applying));
        assert!(!BatchState::Failed.may_move_to(BatchState::Applying));
        assert!(!BatchState::Cancelled.may_move_to(BatchState::Applying));
    }

    #[test]
    fn a_reconciliation_that_balances_is_arithmetic_not_opinion() {
        let counts = BatchCounts {
            rows_in_file: 2_500,
            rows_parsed: 2_494,
            rows_unparseable: 6,
            rows_created: 1_802,
            rows_updated: 511,
            rows_dropped: 181,
            rows_recovered_from_parent: 0,
            scanned_rows: 2_500,
        };
        assert!(counts.parse_balances());
        assert!(counts.apply_balances());
        assert_eq!(counts.will_import(), 2_313);

        let broken = BatchCounts {
            rows_dropped: 180,
            ..counts
        };
        assert!(!broken.apply_balances());
    }

    #[test]
    fn every_state_round_trips_through_its_stored_value() {
        for state in [
            BatchState::Staging,
            BatchState::Reconciling,
            BatchState::AwaitingReview,
            BatchState::Applying,
            BatchState::Applied,
            BatchState::Held,
            BatchState::Failed,
            BatchState::Cancelled,
            BatchState::Reverted,
        ] {
            assert_eq!(BatchState::parse(state.as_str()), Some(state));
        }
        assert_eq!(BatchState::parse("nonsense"), None);
    }

    #[test]
    fn the_three_phases_are_the_ones_the_constraint_allows() {
        for (phase, stored) in [
            (Phase::Projected, "projected"),
            (Phase::Resolved, "resolved"),
            (Phase::Delta, "delta"),
        ] {
            assert_eq!(phase.as_str(), stored);
        }
    }
}
