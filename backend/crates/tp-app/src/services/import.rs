//! Import operations that outlive a single upload: **the batch history, the
//! per-row ledger, the saved mappings, and the re-import of a rejects file.**
//!
//! # Why this is a separate service from `services::lead`
//!
//! [`crate::services::lead::LeadService`] owns one import *in flight* — stage,
//! reconcile, confirm, revert. This module owns everything an operator asks
//! **afterwards**, which is a different question with a different shape:
//!
//! > *"Why is this lead not here?"* — and the answer has to keep working in six
//! > months, for a file nobody kept, run by somebody who has left.
//!
//! The binding product rule is that no number shrinks without a named,
//! clickable, recoverable reason. Naming is done at write time by
//! `import_row.reason_code`, which a CHECK constraint makes mandatory on every
//! drop. This module supplies the other two:
//!
//! - **clickable** — [`ImportService::rows`] pages the ledger by outcome and by
//!   reason, so a bucket on the balance sheet is an index read rather than a
//!   number with nothing behind it;
//! - **recoverable** — [`ImportService::reimport_rejects`] takes the rows a
//!   batch dropped, rebuilds a file from the bytes it stored, and stages it as
//!   a **child batch** whose `parent_import_batch_id` is the original. So
//!   "411 rows recovered from batch #118" is a join, the recovered rows are
//!   counted once, and the operator never re-uploads anything.
//!
//! # Saved mappings
//!
//! `import_template` is the reason the weekly re-import of the same vendor's
//! CSV is two clicks and not forty dropdowns chosen again from memory. A
//! template is a name over `(mapping, transforms, rules)`; applying one is
//! copying those three onto a new batch, which is why there is no "run this
//! template" verb here — a template is not a schedule.

use chrono::{DateTime, Utc};
use tp_db::repo::import_batch::{
    self, BatchFilter, ImportBatchRow, ImportRowRecord, ImportTemplateRow, NewBatch, NewTemplate,
    TemplateChange,
};
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{ImportBatchId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::services::lead::{LeadError, LeadService};

/// How many staged rows one re-import may carry.
///
/// A rejects file is by construction a subset of a file that already imported,
/// so this is a guard-rail and not a product limit: it caps the memory one
/// request can be made to hold while it rebuilds a CSV. Our choice, unmeasured,
/// and stated rather than discovered when a million-row rejects file arrives.
pub const MAX_REIMPORT_ROWS: i64 = 250_000;

/// How many rows are read from the ledger per round trip while rebuilding.
pub const REIMPORT_PAGE: i64 = 1_000;

/// What can go wrong here.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] tp_db::DbError),
    /// No such batch or template in this workspace.
    #[error("not found")]
    NotFound,
    /// A name another template already holds.
    #[error("a template called `{name}` already exists in this workspace")]
    NameTaken {
        /// The name that collided.
        name: String,
    },
    /// The batch has nothing to re-import.
    #[error("import #{sequence_number} dropped no rows, so there is nothing to re-import")]
    NothingToRecover {
        /// The human-facing batch number.
        sequence_number: i64,
    },
    /// The batch dropped more rows than one request will rebuild.
    #[error(
        "import #{sequence_number} dropped {dropped} rows, more than the {limit} a single \
         re-import rebuilds"
    )]
    TooManyToRecover {
        /// The human-facing batch number.
        sequence_number: i64,
        /// How many rows are waiting.
        dropped: i64,
        /// The ceiling.
        limit: i64,
    },
    /// The stored rows could not be turned back into a file.
    #[error("the rejected rows could not be rebuilt into a file: {0}")]
    Rebuild(String),
    /// Staging the rebuilt file failed.
    #[error(transparent)]
    Lead(#[from] LeadError),
}

/// Import history, ledgers and saved mappings.
#[derive(Debug, Clone)]
pub struct ImportService {
    ctx: AppCtx,
}

impl ImportService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── History ─────────────────────────────────────────────────────────────

    /// One page of the batch history, newest first.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn batches(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &BatchFilter,
        after: Option<(DateTime<Utc>, ImportBatchId)>,
        limit: i64,
    ) -> Result<Vec<ImportBatchRow>, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::list_filtered(&mut conn, workspace, filter, after, limit).await?)
    }

    /// One batch.
    ///
    /// # Errors
    ///
    /// [`ImportError::NotFound`] when the batch is not this workspace's, or a
    /// database failure.
    pub async fn batch(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ImportBatchId,
    ) -> Result<ImportBatchRow, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        import_batch::find(&mut conn, workspace, id)
            .await?
            .ok_or(ImportError::NotFound)
    }

    /// One page of a batch's row ledger, narrowed by outcome and/or reason.
    ///
    /// Keyset on `row_number`, which is also the order the rejects export
    /// needs, so paging the ledger and exporting it are the same walk.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn rows(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
        outcome: Option<&str>,
        reason_code: Option<&str>,
        after_row_number: Option<i64>,
        limit: i64,
    ) -> Result<Vec<ImportRowRecord>, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::rows_filtered(
            &mut conn,
            workspace,
            batch,
            outcome,
            reason_code,
            after_row_number,
            limit,
        )
        .await?)
    }

    /// The observed outcome and reason tallies, straight from the ledger.
    ///
    /// The reconciliation lines are what the operator *confirmed*; this is what
    /// actually happened. They are returned together because comparing them is
    /// the point — a divergence is the shortfall the binding rule exists to
    /// make visible.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn tallies(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
    ) -> Result<(Vec<(String, i64)>, Vec<(String, i64)>), ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let outcomes = import_batch::tally_by_outcome(&mut conn, workspace, batch).await?;
        let reasons = import_batch::tally_by_reason(&mut conn, workspace, batch).await?;
        Ok((outcomes, reasons))
    }

    /// The seeded drop-reason catalogue: every code, its label, its
    /// explanation, and whether it is recoverable.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn drop_reasons(
        &self,
        scope: &WorkspaceScope,
    ) -> Result<Vec<import_batch::DropReasonRow>, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::drop_reasons(&mut conn).await?)
    }

    // ── Saved mappings ──────────────────────────────────────────────────────

    /// Save a template.
    ///
    /// # Errors
    ///
    /// [`ImportError::NameTaken`] when the name is already in use in this
    /// workspace, or a database failure.
    pub async fn create_template(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        template: &NewTemplate,
    ) -> Result<ImportTemplateRow, ImportError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        import_batch::create_template(&mut conn, workspace, Uuid::now_v7(), template, now)
            .await
            .map_err(|error| name_taken(error, &template.name))
    }

    /// One template.
    ///
    /// # Errors
    ///
    /// [`ImportError::NotFound`], or a database failure.
    pub async fn template(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<ImportTemplateRow, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        import_batch::find_template(&mut conn, workspace, id)
            .await?
            .ok_or(ImportError::NotFound)
    }

    /// One page of templates, newest first.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn templates(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<Vec<ImportTemplateRow>, ImportError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::list_templates(&mut conn, workspace, after, limit).await?)
    }

    /// Edit a template.
    ///
    /// # Errors
    ///
    /// [`ImportError::NotFound`], [`ImportError::NameTaken`], or a database
    /// failure.
    pub async fn update_template(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
        change: &TemplateChange,
    ) -> Result<ImportTemplateRow, ImportError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        import_batch::update_template(&mut conn, workspace, id, change, now)
            .await
            .map_err(|error| name_taken(error, change.name.as_deref().unwrap_or_default()))?
            .ok_or(ImportError::NotFound)
    }

    /// Delete a template.
    ///
    /// Soft, because `import_batch.import_template_id` points at it: a hard
    /// delete would blank the record of which mapping produced a historical
    /// batch, and that record is part of the answer to "why is this lead not
    /// here".
    ///
    /// # Errors
    ///
    /// [`ImportError::NotFound`], or a database failure.
    pub async fn delete_template(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: Uuid,
    ) -> Result<(), ImportError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if import_batch::delete_template(&mut conn, workspace, id, now).await? {
            Ok(())
        } else {
            Err(ImportError::NotFound)
        }
    }

    // ── Re-import ───────────────────────────────────────────────────────────

    /// **Re-import the rows a batch dropped.**
    ///
    /// Rebuilds a file from `import_row.raw` — the source bytes, kept exactly
    /// as they were read — and stages it as a child batch carrying
    /// `parent_import_batch_id`. Nothing is written to `lead`: the child lands
    /// in `awaiting_review` with its own balance sheet, exactly like any other
    /// import, and the operator confirms it.
    ///
    /// Three properties this shape buys, none of which a "re-upload the file"
    /// flow has:
    ///
    /// 1. **Nothing to keep.** The operator does not need the original file,
    ///    six months later, on a laptop that has been replaced.
    /// 2. **Nothing double-counts.** The lineage link is what makes "411 rows
    ///    recovered from batch #118" a join, and the recovered figure is stored
    ///    on the child rather than added into its balance sheet — a recovered
    ///    row is also a row in the child's file, and counting it in both would
    ///    inflate the total the CHECK constraints police.
    /// 3. **The fixes carry.** `mapping`, `transforms`, `rules`, `dedupe_mode`,
    ///    `dedupe_scope` and the destination list are inherited from the
    ///    parent, and any of them may be overridden — which is what makes
    ///    "these 41 were dropped as role addresses, allow them this once" a
    ///    single call rather than a re-configuration.
    ///
    /// `reason_code` narrows it to one bucket. Omitted, it takes every dropped
    /// row.
    ///
    /// # Errors
    ///
    /// [`ImportError::NotFound`] for a batch that is not this workspace's,
    /// [`ImportError::NothingToRecover`] when it dropped nothing,
    /// [`ImportError::TooManyToRecover`] past [`MAX_REIMPORT_ROWS`],
    /// [`ImportError::Rebuild`] when the stored rows cannot be written back to
    /// CSV, or whatever staging returns.
    pub async fn reimport_rejects(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        parent: ImportBatchId,
        reason_code: Option<&str>,
        overrides: ReimportOverrides,
        by: Option<UserId>,
    ) -> Result<ImportBatchRow, ImportError> {
        let now = self.now();
        let (parent_row, header, rows) = {
            let mut conn = scope.acquire(self.ctx.pool()).await?;
            let parent_row = import_batch::find(&mut conn, workspace, parent)
                .await?
                .ok_or(ImportError::NotFound)?;

            if parent_row.rows_dropped > MAX_REIMPORT_ROWS {
                return Err(ImportError::TooManyToRecover {
                    sequence_number: parent_row.sequence_number,
                    dropped: parent_row.rows_dropped,
                    limit: MAX_REIMPORT_ROWS,
                });
            }

            // The header comes from the stored mapping, whose keys are the
            // file's own columns in the file's own order — so the rebuilt file
            // has the original column order rather than a hash iteration order.
            let header: Vec<String> = parent_row
                .mapping
                .as_object()
                .map(|object| object.keys().cloned().collect())
                .unwrap_or_default();

            let mut rows: Vec<ImportRowRecord> = Vec::new();
            let mut after = None;
            loop {
                let page = import_batch::rows_filtered(
                    &mut conn,
                    workspace,
                    parent,
                    Some("dropped"),
                    reason_code,
                    after,
                    REIMPORT_PAGE,
                )
                .await?;
                let Some(last) = page.last() else { break };
                after = Some(last.row_number);
                rows.extend(page);
                if i64::try_from(rows.len()).unwrap_or(i64::MAX) > MAX_REIMPORT_ROWS {
                    return Err(ImportError::TooManyToRecover {
                        sequence_number: parent_row.sequence_number,
                        dropped: parent_row.rows_dropped,
                        limit: MAX_REIMPORT_ROWS,
                    });
                }
            }
            (parent_row, header, rows)
        };

        let recovered = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        if recovered == 0 {
            return Err(ImportError::NothingToRecover {
                sequence_number: parent_row.sequence_number,
            });
        }

        // The header is only ever the parent's mapping keys, plus any column a
        // raw row carries that the mapping does not name — a column the
        // operator ignored is still in the file, and dropping it here would
        // silently narrow the data on the way back in.
        let header = complete_header(header, &rows);
        let csv = rebuild_csv(&header, &rows).map_err(ImportError::Rebuild)?;

        let batch = NewBatch {
            source_kind: "file".to_owned(),
            file_name: Some(format!(
                "reimport-of-{}{}.csv",
                parent_row.sequence_number,
                reason_code
                    .map(|code| format!("-{code}"))
                    .unwrap_or_default()
            )),
            file_bytes: i64::try_from(csv.len()).ok(),
            mapping: parent_row.mapping.clone(),
            transforms: parent_row.transforms.clone(),
            rules: overrides
                .rules
                .clone()
                .unwrap_or_else(|| parent_row.rules.clone()),
            dedupe_mode: overrides
                .dedupe_mode
                .clone()
                .unwrap_or_else(|| parent_row.dedupe_mode.clone()),
            dedupe_scope: overrides
                .dedupe_scope
                .clone()
                .unwrap_or_else(|| parent_row.dedupe_scope.clone()),
            lawful_basis: parent_row.lawful_basis.clone(),
            target_lead_list_id: overrides
                .target_lead_list_id
                .or(parent_row.target_lead_list_id),
            target_campaign_id: parent_row.target_campaign_id,
            parent_import_batch_id: Some(parent),
            import_template_id: parent_row.import_template_id,
            raw_retention_days: parent_row.raw_retention_days,
            created_by_user_id: by,
            ..NewBatch::default()
        };

        // The mapping is the parent's, so staging must not re-suggest one from
        // the rebuilt header — a re-import that silently re-guessed its columns
        // would produce a different result from the run it is recovering.
        let mapping: Option<std::collections::BTreeMap<String, String>> =
            serde_json::from_value(parent_row.mapping.clone()).ok();

        let child = LeadService::new(self.ctx.clone())
            .start_import(scope, workspace, &csv, &batch, mapping)
            .await?;

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        import_batch::set_recovered_from_parent(&mut conn, workspace, child.id, recovered, now)
            .await?;
        import_batch::find(&mut conn, workspace, child.id)
            .await?
            .ok_or(ImportError::NotFound)
    }
}

/// What a re-import may change about the run it recovers.
///
/// Everything omitted is inherited from the parent, because the default a
/// recovery wants is "the same import, with these rows this time".
#[derive(Debug, Clone, Default)]
pub struct ReimportOverrides {
    /// Replace the policy rules — the field that turns "allow role addresses
    /// this once" into a single call.
    pub rules: Option<serde_json::Value>,
    /// Replace the duplicate policy.
    pub dedupe_mode: Option<String>,
    /// Replace the duplicate scope.
    pub dedupe_scope: Option<String>,
    /// Send the recovered rows to a different list.
    pub target_lead_list_id: Option<tp_domain::ids::LeadListId>,
}

/// Turn a `DbError::Conflict` on the template name index into a named error.
///
/// Every other database error passes through unchanged: guessing that an
/// unrelated failure was a name collision would produce a `409` for a problem
/// the caller cannot fix by renaming.
fn name_taken(error: tp_db::DbError, name: &str) -> ImportError {
    match error {
        tp_db::DbError::Conflict { ref constraint } if constraint.contains("import_template") => {
            ImportError::NameTaken {
                name: name.to_owned(),
            }
        }
        other => ImportError::Db(other),
    }
}

/// The parent's mapped columns, plus every column the stored rows carry that
/// the mapping does not name.
///
/// A column an operator chose to ignore is still data in the file. Rebuilding
/// only the mapped columns would make the recovered file narrower than the one
/// it came from, and the next operator would have no way to notice.
fn complete_header(mut header: Vec<String>, rows: &[ImportRowRecord]) -> Vec<String> {
    let mut seen: std::collections::BTreeSet<String> = header.iter().cloned().collect();
    for row in rows {
        let Some(object) = row.raw.as_ref().and_then(serde_json::Value::as_object) else {
            continue;
        };
        for key in object.keys() {
            if seen.insert(key.clone()) {
                header.push(key.clone());
            }
        }
    }
    header
}

/// Write the stored rows back out as CSV, byte-for-byte in the columns the
/// header names.
///
/// No underscore diagnostic columns: this file is going straight back into the
/// importer, and the downloadable rejects file — which *does* carry them, so a
/// human can see why each row failed — is a different artefact with a different
/// audience.
fn rebuild_csv(header: &[String], rows: &[ImportRowRecord]) -> Result<String, String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer
        .write_record(header)
        .map_err(|error| error.to_string())?;

    for row in rows {
        let object = row.raw.as_ref().and_then(serde_json::Value::as_object);
        let record: Vec<String> = header
            .iter()
            .map(|column| {
                object
                    .and_then(|object| object.get(column))
                    .map(cell_text)
                    .unwrap_or_default()
            })
            .collect();
        writer
            .write_record(&record)
            .map_err(|error| error.to_string())?;
    }

    let bytes = writer.into_inner().map_err(|error| error.to_string())?;
    String::from_utf8(bytes).map_err(|error| error.to_string())
}

/// One JSON value as the cell it came from.
///
/// A string is emitted verbatim — never re-quoted, never trimmed — because the
/// promise `import_row.raw` makes is that it is the source row exactly as read.
/// Anything else is rendered as its JSON text, which is the honest rendering of
/// a value that was not a string to begin with.
fn cell_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "a test assertion must fail loudly")]

    use super::*;

    fn record(number: i64, raw: serde_json::Value) -> ImportRowRecord {
        ImportRowRecord {
            id: Uuid::now_v7(),
            import_batch_id: ImportBatchId::new(),
            row_number: number,
            raw: Some(raw),
            mapped: None,
            outcome: "dropped".to_owned(),
            reason_code: Some("ROLE_ADDRESS".to_owned()),
            reason_detail: None,
            suggested_fix: None,
            lead_id: None,
            existing_lead_id: None,
            repaired_at: None,
            restored_at: None,
            resolved_at: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn a_rebuilt_file_reproduces_the_source_cells_byte_for_byte() {
        let rows = vec![
            record(
                1,
                serde_json::json!({"Email": "  Ada@Example.COM ", "Name": "Ada, \"the\" first"}),
            ),
            record(
                2,
                serde_json::json!({"Email": "grace@example.com", "Name": ""}),
            ),
        ];
        let header = vec!["Email".to_owned(), "Name".to_owned()];
        let csv = rebuild_csv(&header, &rows).unwrap();

        let mut reader = csv::Reader::from_reader(csv.as_bytes());
        let parsed: Vec<Vec<String>> = reader
            .records()
            .map(|record| record.unwrap().iter().map(str::to_owned).collect())
            .collect();

        assert_eq!(parsed[0][0], "  Ada@Example.COM ", "leading space survives");
        assert_eq!(
            parsed[0][1], "Ada, \"the\" first",
            "a comma and a quote survive quoting rather than corrupting the row"
        );
        assert_eq!(parsed[1][1], "");
    }

    #[test]
    fn a_column_the_mapping_ignored_is_still_in_the_rebuilt_file() {
        // The operator ignored `Notes` on the first run. Dropping it here would
        // narrow the data on the way back in, silently.
        let rows = vec![record(
            1,
            serde_json::json!({"Email": "ada@example.com", "Notes": "keep me"}),
        )];
        let header = complete_header(vec!["Email".to_owned()], &rows);
        assert_eq!(header, vec!["Email".to_owned(), "Notes".to_owned()]);

        let csv = rebuild_csv(&header, &rows).unwrap();
        assert!(csv.contains("Notes"));
        assert!(csv.contains("keep me"));
    }

    #[test]
    fn a_row_missing_a_column_writes_an_empty_cell_rather_than_shifting_the_row() {
        // A ragged source file is the normal case, and a shifted row would put
        // one lead's email in another lead's name column.
        let rows = vec![
            record(1, serde_json::json!({"A": "1", "B": "2"})),
            record(2, serde_json::json!({"A": "3"})),
        ];
        let header = vec!["A".to_owned(), "B".to_owned()];
        let csv = rebuild_csv(&header, &rows).unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_bytes());
        let parsed: Vec<Vec<String>> = reader
            .records()
            .map(|record| record.unwrap().iter().map(str::to_owned).collect())
            .collect();
        assert_eq!(parsed[1], vec!["3".to_owned(), String::new()]);
    }

    #[test]
    fn a_non_string_cell_is_rendered_as_its_json_rather_than_guessed_at() {
        assert_eq!(cell_text(&serde_json::Value::Null), "");
        assert_eq!(cell_text(&serde_json::json!("plain")), "plain");
        assert_eq!(cell_text(&serde_json::json!(42)), "42");
        assert_eq!(cell_text(&serde_json::json!(true)), "true");
    }

    #[test]
    fn only_a_template_name_conflict_becomes_a_name_error() {
        let taken = name_taken(
            tp_db::DbError::Conflict {
                constraint: "import_template_name_uidx".to_owned(),
            },
            "Vendor weekly",
        );
        assert!(matches!(taken, ImportError::NameTaken { .. }));

        let unrelated = name_taken(
            tp_db::DbError::Conflict {
                constraint: "lead_identity_uidx".to_owned(),
            },
            "Vendor weekly",
        );
        assert!(matches!(unrelated, ImportError::Db(_)));
    }
}
