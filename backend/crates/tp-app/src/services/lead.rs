//! Leads: the grid, the writes, the import lifecycle, and **the answer to
//! "why is this lead not here?"**
//!
//! # What this service guarantees
//!
//! 1. **Nothing is written to `lead` before a balance sheet exists and an
//!    operator confirms it.** [`Self::start_import`] stages and reconciles;
//!    [`Self::confirm_import`] is the only path to a write, and it refuses a
//!    batch whose sheet is not on screen.
//! 2. **Every lost row is answerable, forever.** [`Self::explain`] takes an
//!    address and returns every import row that ever carried it, with the
//!    reason it was dropped, plus the lead if one exists and the recycle-bin
//!    state if it was deleted.
//! 3. **The grid works at millions of rows.** Every read is keyset-paginated
//!    against a named index, `OFFSET` appears nowhere, and a count is either
//!    exact or labelled an estimate — never an unlabelled number.
//!
//! # What is paginated, and how
//!
//! | Read | Page key | Index |
//! |---|---|---|
//! | `list` / `search` | `(sort column, id)` | `lead_grid_*_idx` |
//! | import batches | `(created_at, id)` | `import_batch_workspace_idx` |
//! | import rows, rejects | `row_number` | `import_row_number_uidx` |
//! | a drop bucket | `row_number` | `import_row_bucket_idx` |
//! | suppression list | `(created_at, id)` | `suppression_entry_browse_idx` |
//!
//! Counts: exact below [`EXACT_COUNT_LIMIT`], the planner's estimate above it,
//! and the source travels with the number. Any destructive, paid or
//! send-affecting bulk action forces an exact count regardless.

use chrono::{DateTime, Duration, Utc};
use tp_db::repo::import_batch::{
    self, BatchState, ImportBatchRow, ImportRowRecord, NewBatch, Phase, ReconciliationLineRow,
};
use tp_db::repo::lead::{
    self, CountSource, LeadCount, LeadCursor, LeadInput, LeadPage, LeadQuery, LeadRow, SortKey,
    SortOrder, normalize_email,
};
use tp_db::repo::{lead_list, segment, suppression};
use tp_db::tx::WorkspaceScope;
use tp_db::{Actor, DbError, scoped_transaction};
use tp_domain::ids::{ImportBatchId, LeadId, LeadListId, SegmentId, UserId, WorkspaceId};

use crate::AppCtx;
use crate::entitlement::{Metric, enforce};
use crate::jobs::lead_import::{
    DropReasonMeta, ImportPhase, MappedRow, detect_delimiter, load_catalogue, rejects_csv,
    run_phase, stage_csv, suggest_mapping,
};
use crate::services::billing::{BillingError, BillingService};
use crate::services::webhook::{Emission, emit};

/// Below this many matching rows the grid counts exactly; above it, the count
/// is the planner's estimate and says so.
///
/// design-ux-flows §2.6.1 chose 50,000. Our number, unmeasured, and a
/// constant rather than a claim.
pub const EXACT_COUNT_LIMIT: i64 = 50_000;

/// The default page size for the grid.
pub const DEFAULT_PAGE_SIZE: i64 = 100;

/// The largest page the grid will serve.
pub const MAX_PAGE_SIZE: i64 = 500;

/// How long a generated rejects file is kept before the sweeper may remove it.
pub const REJECTS_RETENTION_DAYS: i64 = 30;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum LeadError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such lead, list or batch.
    #[error("not found")]
    NotFound,
    /// The address is not an address.
    #[error("`{value}` is not a valid address: {detail}")]
    InvalidAddress {
        /// What was supplied.
        value: String,
        /// Why it was refused.
        detail: String,
    },
    /// The address is on the suppression list. Checked here **and** again at
    /// send time.
    #[error("`{value}` is suppressed ({reason})")]
    Suppressed {
        /// The address.
        value: String,
        /// The stored reason.
        reason: String,
    },
    /// A lead with this identity already exists.
    #[error("a lead with this address already exists in this workspace")]
    Duplicate {
        /// Which lead, so the caller can link to it rather than say "no".
        existing: LeadId,
    },
    /// The filter tree was refused.
    #[error("{0}")]
    Filter(#[from] segment::FilterError),
    /// A cursor from a different query.
    #[error("that cursor was minted for a different sort")]
    CursorMismatch,
    /// The batch is not in a state where this makes sense.
    #[error("an import in `{state}` cannot {action}")]
    BatchState {
        /// Where it is.
        state: String,
        /// What was attempted.
        action: &'static str,
    },
    /// Rendering the rejects file failed.
    #[error("could not render the rejects file: {0}")]
    Rejects(String),
    /// A job could not be run.
    #[error("{0}")]
    Job(String),
    /// The workspace's plan will not hold these contacts, or the subscription
    /// is read-only. Carries the numbers so the `402` says what the ceiling is
    /// and what is in use rather than "upgrade".
    ///
    /// **Unreachable with billing disabled.** Every guard behind this variant
    /// short-circuits to unlimited before reading a row.
    #[error("{0}")]
    Entitlement(#[from] BillingError),
}

/// Leads, as the API uses them.
#[derive(Debug, Clone)]
pub struct LeadService {
    ctx: AppCtx,
}

impl LeadService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── The grid ────────────────────────────────────────────────────────────

    /// One page of the grid.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        query: &LeadQuery,
    ) -> Result<LeadPage, LeadError> {
        if let Some(cursor) = &query.cursor
            && (cursor.sort != query.sort || cursor.order != query.order)
        {
            return Err(LeadError::CursorMismatch);
        }
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead::list(&mut conn, workspace, query).await?)
    }

    /// How many leads match, and how honestly.
    ///
    /// An exact count below the threshold, the planner's estimate above it, and
    /// the source travels with the number so a screen can render `≈ 2.34M`
    /// rather than a confident lie.
    pub async fn count(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        query: &LeadQuery,
    ) -> Result<LeadCount, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let estimate = lead::count_estimate(&mut conn, workspace, query).await?;
        if estimate.value <= EXACT_COUNT_LIMIT {
            return Ok(lead::count_exact(&mut conn, workspace, query).await?);
        }
        Ok(estimate)
    }

    /// The exact count, always.
    ///
    /// **Every destructive, paid or send-affecting bulk action calls this.** An
    /// `≈` at the moment of an irreversible paid action is the failure this
    /// separation exists to prevent.
    pub async fn count_exact(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        query: &LeadQuery,
    ) -> Result<LeadCount, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead::count_exact(&mut conn, workspace, query).await?)
    }

    /// One lead.
    pub async fn find(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadId,
    ) -> Result<LeadRow, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        lead::find(&mut conn, workspace, id)
            .await?
            .ok_or(LeadError::NotFound)
    }

    /// Compile a saved segment's filter into a grid query.
    pub async fn query_from_segment(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SegmentId,
    ) -> Result<LeadQuery, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = segment::find(&mut conn, workspace, id)
            .await?
            .ok_or(LeadError::NotFound)?;
        let node: segment::FilterNode = serde_json::from_value(row.filter).map_err(|error| {
            LeadError::Filter(segment::FilterError::BadValue {
                field: "filter".to_owned(),
                detail: error.to_string(),
            })
        })?;
        Ok(LeadQuery {
            filter: Some(segment::compile(&node)?),
            limit: DEFAULT_PAGE_SIZE,
            ..LeadQuery::default()
        })
    }

    // ── Writes ──────────────────────────────────────────────────────────────

    /// Create one lead.
    ///
    /// Refuses a suppressed address with `Suppressed` rather than creating a
    /// lead that can never be mailed, and refuses a duplicate with the id of
    /// the lead it collided with so the caller can link to it.
    ///
    /// # What happens in the one transaction
    ///
    /// The plan's contact ceiling, the suppression check, the insert, the list
    /// memberships and the `lead_created` event all commit together. The
    /// ceiling in particular is read on the same connection that does the
    /// insert, so a guard that passed and a row that was written cannot
    /// disagree — the failure mode of checking a quota on one connection and
    /// writing on another is two concurrent imports both seeing room for the
    /// last contact.
    ///
    /// With `TP_BILLING_ENABLED=false` the ceiling check is one boolean and
    /// issues no query.
    pub async fn create(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        input: &LeadInput,
        lists: &[LeadListId],
        actor: Option<UserId>,
    ) -> Result<LeadRow, LeadError> {
        let now = self.now();
        let id = LeadId::new();
        let staged = input.clone();
        let lists = lists.to_vec();
        let billing = BillingService::new(self.ctx.clone());
        let billing_enabled = billing.enabled();
        // Read off the scope out here, where the actor still is: inside the
        // closure only the (correctly null for a key) `actor` remains, and a
        // null cannot say which of "a key acted" and "the instance acted" it
        // means.
        let emitted_by = actor_kind(scope);

        let row = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let input = staged.clone();
            let lists = lists.clone();
            Box::pin(async move {
                // ── the plan's contact ceiling ──────────────────────────────
                //
                // First, before anything is written, so a refusal commits an
                // empty transaction rather than rolling back work. The refusal
                // rides out as the `Ok(Err(_))` arm because `scoped_transaction`
                // fixes the error type to `DbError`, and a quota is not one.
                if billing_enabled {
                    let stored = live_contacts(conn, workspace).await?;
                    match enforce::contacts(conn, true, workspace, now, stored, 1).await {
                        Ok(_) => {}
                        Err(BillingError::Db(error)) => return Err(error),
                        Err(refusal) => return Ok(Err(refusal)),
                    }
                }

                if let Some(email) = &input.email {
                    let candidates = vec![suppression::Candidate {
                        key: "0".to_owned(),
                        email_sha256: Some(email.sha256.clone()),
                        email_domain: Some(email.domain.clone()),
                        company_domain: input.company_domain.clone(),
                    }];
                    let hits = suppression::check(conn, workspace, &candidates, None).await?;
                    if let Some(hit) = hits.first() {
                        // Carried out of the transaction as a typed conflict;
                        // `DbError::Check` is the only channel a repo-level
                        // closure has, and the service turns it back into
                        // `Suppressed` below.
                        return Err(DbError::Check {
                            constraint: format!("suppressed:{}", hit.reason),
                        });
                    }
                }
                let row = lead::insert(conn, workspace, id, &input, now).await?;
                for list in &lists {
                    lead_list::add_members(
                        conn,
                        workspace,
                        *list,
                        &[id],
                        lead_list::AddedVia::Api,
                        actor,
                        None,
                        None,
                        now,
                    )
                    .await?;
                }
                // The event and the row commit together. A `lead_created`
                // webhook for a lead whose insert rolled back is worse than no
                // webhook at all.
                emit(
                    conn,
                    workspace,
                    emitted_by,
                    &lead_emission("lead_created", &row, None),
                    now,
                )
                .await?;
                Ok(Ok(row))
            })
        })
        .await;

        match row {
            Ok(Ok(row)) => {
                // Sampled after the commit: a level is the value the workspace
                // actually holds, and sampling before the insert landed would
                // record a number that never existed.
                self.sample_contacts(scope, workspace).await;
                Ok(row)
            }
            Ok(Err(refusal)) => Err(LeadError::Entitlement(refusal)),
            Err(DbError::Check { constraint }) if constraint.starts_with("suppressed:") => {
                Err(LeadError::Suppressed {
                    value: input
                        .email
                        .as_ref()
                        .map_or_else(String::new, |email| email.normalized.clone()),
                    reason: constraint
                        .strip_prefix("suppressed:")
                        .unwrap_or("manual")
                        .to_owned(),
                })
            }
            Err(DbError::Conflict { .. }) => {
                let existing = self.find_by_email(scope, workspace, input).await?;
                Err(
                    existing.map_or(LeadError::NotFound, |row| LeadError::Duplicate {
                        existing: row.id,
                    }),
                )
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn find_by_email(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        input: &LeadInput,
    ) -> Result<Option<LeadRow>, LeadError> {
        let Some(email) = &input.email else {
            return Ok(None);
        };
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead::find_by_email(&mut conn, workspace, &email.normalized).await?)
    }

    /// Update one lead.
    ///
    /// The `lead_updated` event carries the fields as they stood before the
    /// write under `previous`, which is what makes the webhook usable for a
    /// downstream sync: a subscriber that only receives the new state cannot
    /// tell which field moved.
    pub async fn update(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadId,
        input: &LeadInput,
    ) -> Result<LeadRow, LeadError> {
        let now = self.now();
        let staged = input.clone();
        let emitted_by = actor_kind(scope);

        let updated = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let input = staged.clone();
            Box::pin(async move {
                let before = lead::find(conn, workspace, id).await?;
                let Some(after) = lead::apply_update(
                    conn,
                    workspace,
                    id,
                    &input,
                    lead::WriteMode::OverwriteMapped,
                    now,
                )
                .await?
                else {
                    return Ok(None);
                };
                emit(
                    conn,
                    workspace,
                    emitted_by,
                    &lead_emission("lead_updated", &after, before.as_ref().map(lead_payload)),
                    now,
                )
                .await?;
                Ok(Some(after))
            })
        })
        .await?;
        updated.ok_or(LeadError::NotFound)
    }

    /// Move leads to the recycle bin, with a named reason.
    ///
    /// Never a `DELETE`. The reason is mandatory and the rows come back for
    /// [`Self::restore`] until `recoverable_until` passes.
    ///
    /// One `lead_deleted` event per lead, in the same transaction as the
    /// soft-delete, and the stored-contacts level is resampled afterwards so a
    /// workspace that clears the bin is not billed on a peak it no longer holds.
    pub async fn recycle(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        ids: &[LeadId],
        reason_code: &str,
    ) -> Result<u64, LeadError> {
        let now = self.now();
        let ids = ids.to_vec();
        let reason_code = reason_code.to_owned();
        let emitted_by = actor_kind(scope);

        let recycled = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let ids = ids.clone();
            let reason_code = reason_code.clone();
            Box::pin(async move {
                let recycled = lead::soft_delete(
                    conn,
                    workspace,
                    &ids,
                    &reason_code,
                    now,
                    lead::DEFAULT_RECYCLE_DAYS,
                )
                .await?;
                for id in &ids {
                    emit(
                        conn,
                        workspace,
                        emitted_by,
                        &Emission {
                            event_type: "lead_deleted".to_owned(),
                            resource_type: "lead".to_owned(),
                            resource_id: id.as_uuid(),
                            campaign_id: None,
                            data: serde_json::json!({
                                "id": id,
                                "reason_code": reason_code,
                                "recoverable": true,
                            }),
                            previous: None,
                        },
                        now,
                    )
                    .await?;
                }
                Ok(recycled)
            })
        })
        .await?;

        self.sample_contacts(scope, workspace).await;
        Ok(recycled)
    }

    /// Bring recycled leads back.
    ///
    /// Returns the ids that actually came back, so the caller can name the ones
    /// that did not instead of reporting a smaller number.
    pub async fn restore(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        ids: &[LeadId],
    ) -> Result<Vec<LeadId>, LeadError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead::restore(&mut conn, workspace, ids, now).await?)
    }

    // ── "Why is this lead not here?" ────────────────────────────────────────

    /// Everything this workspace knows about one address.
    ///
    /// **The question the competitor cannot answer.** A lead that was never
    /// created still has import rows, and each of those carries the reason it
    /// was dropped and whether that reason is recoverable. A lead that was
    /// deleted still has its recycle-bin state. A lead that is suppressed still
    /// has the entry that suppressed it.
    pub async fn explain(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        address: &str,
    ) -> Result<Explanation, LeadError> {
        let email = normalize_email(address).map_err(|error| LeadError::InvalidAddress {
            value: address.to_owned(),
            detail: error.to_string(),
        })?;
        let mut conn = scope.acquire(self.ctx.pool()).await?;

        let lead_row = lead::find_by_email(&mut conn, workspace, &email.normalized).await?;
        let catalogue = load_catalogue(&mut conn)
            .await
            .map_err(|error| LeadError::Job(error.to_string()))?;

        let history = match &lead_row {
            Some(row) => import_batch::history_for_lead(&mut conn, workspace, row.id, 50).await?,
            None => {
                import_batch::history_for_email(&mut conn, workspace, &email.normalized, None, 50)
                    .await?
            }
        };

        let candidates = vec![suppression::Candidate {
            key: "0".to_owned(),
            email_sha256: Some(email.sha256.clone()),
            email_domain: Some(email.domain.clone()),
            company_domain: lead_row.as_ref().and_then(|row| row.company_domain.clone()),
        }];
        let suppression_hit = suppression::check(&mut conn, workspace, &candidates, None)
            .await?
            .into_iter()
            .next();

        let events = history
            .iter()
            .map(|record| ExplanationEvent {
                import_batch_id: record.import_batch_id,
                row_number: record.row_number,
                outcome: record.outcome.clone(),
                reason_code: record.reason_code.clone(),
                reason_label: record
                    .reason_code
                    .as_ref()
                    .and_then(|code| catalogue.get(code))
                    .map(|meta: &DropReasonMeta| meta.label.clone()),
                explanation: record
                    .reason_code
                    .as_ref()
                    .and_then(|code| catalogue.get(code))
                    .map(|meta| meta.explanation.clone()),
                is_recoverable: record
                    .reason_code
                    .as_ref()
                    .and_then(|code| catalogue.get(code))
                    .is_some_and(|meta| meta.is_recoverable),
                detail: record.reason_detail.clone(),
                suggested_fix: record.suggested_fix.clone(),
                existing_lead_id: record.existing_lead_id,
                at: record.created_at,
            })
            .collect();

        Ok(Explanation {
            email: email.normalized,
            lead: lead_row,
            suppression: suppression_hit,
            events,
        })
    }

    // ── Import ──────────────────────────────────────────────────────────────

    /// What a file looks like before anything is decided.
    ///
    /// Every detection is returned so the screen can render it as an editable
    /// control showing what was detected — a mis-detected delimiter is the
    /// single most common reason a whole file lands in one column.
    #[must_use]
    #[allow(
        clippy::unused_self,
        reason = "a LeadService method for call-site consistency with the rest of the import surface; it will need workspace state as soon as saved mappings land"
    )]
    pub fn preview(&self, body: &str, sample_rows: usize) -> ImportPreview {
        let delimiter = detect_delimiter(body);
        let (header, staged, unparseable) =
            stage_csv(body, delimiter, &std::collections::BTreeMap::new());
        let mapping = suggest_mapping(&header);
        let samples = staged
            .iter()
            .take(sample_rows)
            .filter_map(|row| row.raw.as_object().cloned())
            .map(|object| {
                object
                    .into_iter()
                    .map(|(key, value)| {
                        (
                            key,
                            value
                                .as_str()
                                .map_or_else(|| value.to_string(), str::to_owned),
                        )
                    })
                    .collect()
            })
            .collect();
        ImportPreview {
            delimiter: char::from(delimiter),
            columns: header,
            suggested_mapping: mapping,
            sample_rows: samples,
            rows_seen: i64::try_from(staged.len()).unwrap_or(i64::MAX),
            unparseable_rows: unparseable,
        }
    }

    /// Stage a file and compute the balance sheet.
    ///
    /// **Writes nothing to `lead`.** The batch lands in `awaiting_review` with
    /// its projected reconciliation stored, and stays there until an operator
    /// confirms.
    pub async fn start_import(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        body: &str,
        batch: &NewBatch,
        mapping: Option<std::collections::BTreeMap<String, String>>,
    ) -> Result<ImportBatchRow, LeadError> {
        let now = self.now();
        let delimiter = batch
            .detected_delimiter
            .as_ref()
            .and_then(|value| value.bytes().next())
            .unwrap_or_else(|| detect_delimiter(body));

        let (header, staged, unparseable) = {
            let probe = stage_csv(body, delimiter, &std::collections::BTreeMap::new());
            let mapping = mapping.unwrap_or_else(|| suggest_mapping(&probe.0));
            stage_csv(body, delimiter, &mapping)
        };
        let rows_in_file = i64::try_from(staged.len()).unwrap_or(i64::MAX);

        let id = ImportBatchId::new();
        let mut batch = batch.clone();
        batch.detected_delimiter = Some(char::from(delimiter).to_string());
        if batch.mapping == serde_json::json!({}) {
            batch.mapping = serde_json::to_value(suggest_mapping(&header))
                .unwrap_or_else(|_| serde_json::json!({}));
        }

        let created = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let batch = batch.clone();
            let staged = staged.clone();
            Box::pin(async move {
                let created = import_batch::create(conn, workspace, id, &batch, now).await?;
                for chunk in staged.chunks(500) {
                    import_batch::insert_rows(conn, workspace, id, chunk, now).await?;
                }
                import_batch::set_counts(
                    conn,
                    workspace,
                    id,
                    import_batch::BatchCounts {
                        rows_in_file,
                        rows_parsed: rows_in_file - unparseable,
                        rows_unparseable: unparseable,
                        ..import_batch::BatchCounts::default()
                    },
                    false,
                    now,
                )
                .await?;
                Ok(created)
            })
        })
        .await?;

        run_phase(&self.ctx, workspace, id, ImportPhase::Reconcile)
            .await
            .map_err(|error| LeadError::Job(error.to_string()))?;

        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::find(&mut conn, workspace, id)
            .await?
            .unwrap_or(created))
    }

    /// The balance sheet an operator confirms.
    pub async fn reconciliation(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
        phase: Option<Phase>,
    ) -> Result<Vec<ReconciliationLineRow>, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(import_batch::reconciliation(&mut conn, workspace, batch, phase).await?)
    }

    /// Flip a policy bucket before confirming, and re-run exactly the rows it
    /// dropped.
    ///
    /// This is the recoverable half of the binding rule: turning
    /// `ROLE_ADDRESS` back on does not re-upload the file.
    pub async fn set_bucket_included(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
        reason_code: &str,
        included: bool,
        actor: Option<UserId>,
    ) -> Result<u64, LeadError> {
        let now = self.now();
        let reason_code = reason_code.to_owned();
        let restored = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            let reason_code = reason_code.clone();
            Box::pin(async move {
                import_batch::set_line_included(
                    conn,
                    workspace,
                    batch,
                    &reason_code,
                    included,
                    actor,
                )
                .await?;
                if included {
                    import_batch::restore_rows(conn, workspace, batch, &reason_code, now).await
                } else {
                    Ok(0)
                }
            })
        })
        .await?;
        Ok(restored)
    }

    /// Confirm an import and write the leads.
    ///
    /// Refuses anything that is not sitting on a reviewed balance sheet — the
    /// same gate the schema enforces with `import_batch_gate_chk`, checked
    /// here so the caller gets a sentence rather than a constraint violation.
    ///
    /// # The contact ceiling
    ///
    /// Checked here, against the batch's own reconciled `rows_to_create`, and
    /// **before** the apply phase runs. An operator who is going to be refused
    /// is refused while they are still looking at the balance sheet, not
    /// halfway through a partially-applied file.
    ///
    /// This is a check *before* the write rather than inside it: the write is
    /// [`crate::jobs::lead_import`]'s apply phase, which owns its own
    /// transactions. It is therefore a courtesy gate, not the guarantee — the
    /// number it guards is the reconcile pass's *projection*, read minutes or
    /// hours before the rows are written, and two batches confirmed in the same
    /// minute both pass it.
    ///
    /// The guarantee is
    /// [`crate::jobs::lead_import::apply_chunk`], which resolves the ceiling on
    /// the chunk's own transaction and drops the rows that do not fit with
    /// [`crate::jobs::lead_import::PLAN_LIMIT_CODE`]. This comment used to claim
    /// that each lead was guarded because `Self::create` carries the atomic
    /// check; the apply pass calls `repo::lead::insert` directly and has never
    /// gone anywhere near `create`.
    pub async fn confirm_import(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
    ) -> Result<ImportBatchRow, LeadError> {
        let now = self.now();
        let billing = BillingService::new(self.ctx.clone());
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = import_batch::find(&mut conn, workspace, batch)
            .await?
            .ok_or(LeadError::NotFound)?;
        let state = BatchState::parse(&row.state).ok_or(LeadError::NotFound)?;
        if !matches!(state, BatchState::AwaitingReview | BatchState::Held) {
            return Err(LeadError::BatchState {
                state: row.state,
                action: "be confirmed",
            });
        }
        if billing.enabled() {
            let stored = live_contacts(&mut conn, workspace).await?;
            // On a batch that has been reconciled, `rows_created` holds the
            // projected `will_create` from the balance sheet the operator is
            // looking at — not a number the apply pass has produced yet. That
            // is exactly the figure to guard against.
            let adding = u64::try_from(row.rows_created.max(0)).unwrap_or(0);
            enforce::contacts(&mut conn, true, workspace, now, stored, adding).await?;
        }
        drop(conn);

        run_phase(&self.ctx, workspace, batch, ImportPhase::Apply)
            .await
            .map_err(|error| LeadError::Job(error.to_string()))?;

        let emitted_by = actor_kind(scope);
        let applied = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let Some(applied) = import_batch::find(conn, workspace, batch).await? else {
                    return Ok(None);
                };
                emit(
                    conn,
                    workspace,
                    emitted_by,
                    &Emission {
                        event_type: "import_completed".to_owned(),
                        resource_type: "import_batch".to_owned(),
                        resource_id: batch.as_uuid(),
                        campaign_id: None,
                        data: serde_json::json!({
                            "id": batch,
                            "state": applied.state,
                            "rows_in_file": applied.rows_in_file,
                            "rows_created": applied.rows_created,
                            "rows_updated": applied.rows_updated,
                            "rows_dropped": applied.rows_dropped,
                        }),
                        previous: None,
                    },
                    now,
                )
                .await?;
                Ok(Some(applied))
            })
        })
        .await?;

        self.sample_contacts(scope, workspace).await;
        applied.ok_or(LeadError::NotFound)
    }

    /// Undo an applied import: recycle exactly the leads it created.
    pub async fn revert_import(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
    ) -> Result<u64, LeadError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = import_batch::find(&mut conn, workspace, batch)
            .await?
            .ok_or(LeadError::NotFound)?;
        if row.state != BatchState::Applied.as_str() {
            return Err(LeadError::BatchState {
                state: row.state,
                action: "be reverted",
            });
        }
        if row.revertible_until.is_some_and(|until| until < now) {
            return Err(LeadError::BatchState {
                state: "past its revert window".to_owned(),
                action: "be reverted",
            });
        }
        let recycled = import_batch::revert_created_leads(
            &mut conn,
            workspace,
            batch,
            now,
            lead::DEFAULT_RECYCLE_DAYS,
        )
        .await?;
        import_batch::set_state(&mut conn, workspace, batch, BatchState::Reverted, now).await?;
        Ok(recycled)
    }

    /// One page of a batch's rows, or of one drop bucket.
    pub async fn import_rows(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
        reason_code: Option<&str>,
        after_row_number: Option<i64>,
        limit: i64,
    ) -> Result<Vec<ImportRowRecord>, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(match reason_code {
            Some(code) => {
                import_batch::rows_by_reason(
                    &mut conn,
                    workspace,
                    batch,
                    code,
                    after_row_number,
                    limit,
                )
                .await?
            }
            None => {
                import_batch::rows_page(
                    &mut conn,
                    workspace,
                    batch,
                    Some("dropped"),
                    after_row_number,
                    limit,
                )
                .await?
            }
        })
    }

    /// **The downloadable rejects file.**
    ///
    /// Every original column byte-for-byte plus the underscore columns, which
    /// auto-ignore on re-import — so the operator fixes the file and re-imports
    /// it without stripping anything.
    pub async fn rejects_file(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        batch: ImportBatchId,
    ) -> Result<RejectsFile, LeadError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = import_batch::find(&mut conn, workspace, batch)
            .await?
            .ok_or(LeadError::NotFound)?;
        let catalogue = load_catalogue(&mut conn)
            .await
            .map_err(|error| LeadError::Job(error.to_string()))?;

        // The header comes from the stored mapping, which was built from the
        // file's own header row, so the export reproduces the original column
        // order rather than a set iteration order.
        let header: Vec<String> = row
            .mapping
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default();

        let mut rows = Vec::new();
        let mut after = None;
        loop {
            let page =
                import_batch::rows_page(&mut conn, workspace, batch, Some("dropped"), after, 1_000)
                    .await?;
            if page.is_empty() {
                break;
            }
            after = page.last().map(|record| record.row_number);
            rows.extend(page);
        }

        let body = rejects_csv(&header, &rows, &catalogue, batch)
            .map_err(|error| LeadError::Rejects(error.to_string()))?;
        Ok(RejectsFile {
            filename: format!("rejects-import-{}.csv", row.sequence_number),
            row_count: i64::try_from(rows.len()).unwrap_or(i64::MAX),
            body,
            expires_at: self.now() + Duration::days(REJECTS_RETENTION_DAYS),
        })
    }

    // ── Metering ────────────────────────────────────────────────────────────

    /// Sample the stored-contacts level for this workspace.
    ///
    /// A **level**, not an event: it is billed on the period peak taken from a
    /// daily maximum, so it is resampled after anything that moves the number
    /// and never accumulated. Recorded whether or not billing is enabled —
    /// the usage page is a product surface, and an operator who cannot see how
    /// many contacts they hold is worse off for no reason.
    ///
    /// Failures are logged and swallowed. The leads are already committed;
    /// failing the caller for a counter would make them retry a write that
    /// succeeded.
    async fn sample_contacts(&self, scope: &WorkspaceScope, workspace: WorkspaceId) {
        let stored = {
            let mut conn = match scope.acquire(self.ctx.pool()).await {
                Ok(conn) => conn,
                Err(error) => {
                    tracing::warn!(%error, "could not sample the stored-contacts level");
                    return;
                }
            };
            match lead::count_live(&mut conn, workspace).await {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(%error, "could not count stored contacts");
                    return;
                }
            }
        };
        if let Err(error) = BillingService::new(self.ctx.clone())
            .record_level(scope, workspace, Metric::ContactsStored, stored)
            .await
        {
            tracing::warn!(
                %error,
                stored,
                "the leads were written but the stored-contacts level was not sampled; \
                 the usage page will read low until the next sample"
            );
            metrics::counter!(
                "outhey_usage_record_failed_total",
                "metric" => Metric::ContactsStored.as_str(),
            )
            .increment(1);
        }
    }
}

/// How many live leads the workspace holds, for the contact ceiling.
///
/// Exact, on the caller's connection, so the number the guard compares is the
/// number the same transaction is about to change.
async fn live_contacts(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
) -> Result<u64, DbError> {
    let stored = lead::count_live(conn, workspace).await?;
    Ok(u64::try_from(stored.max(0)).unwrap_or(0))
}

/// Who a lead write is attributed to on the event log, read off the scope
/// rather than guessed from whether a person was named.
///
/// This was `if actor.is_some() { User } else { System }`, and it was usually
/// right only because attribution used to name an API key's *minter* — so a key
/// always arrived carrying a user id. Once `v1/leads.rs` correctly stopped
/// naming an absent person, a key's lead write began arriving with no user id
/// and recording `'system'`: **the instance created this lead**, for a lead a
/// caller created. The fabrication moved rather than disappeared.
///
/// The bug underneath is that a null `actor_user_id` now means two different
/// things — "an API key acted" and "the instance acted" — and no expression
/// over the null can tell them apart. `services/mailbox.rs::emission_actor_kind`
/// reads [`WorkspaceScope::actor`] for the same reason, so `Actor::ApiKey` maps
/// to `ApiKey` **by construction**; this is the same function for the lead
/// stream. `event.actor_kind` has permitted `api_key` since
/// `migrations/0151_event.sql:21`.
///
/// It also restores what the null person column gives up: the event still
/// records that a caller created this lead, it just no longer names someone who
/// was not there.
const fn actor_kind(scope: &WorkspaceScope) -> tp_db::repo::event::ActorKind {
    match scope.actor() {
        Actor::User(_) => tp_db::repo::event::ActorKind::User,
        Actor::ApiKey(_) => tp_db::repo::event::ActorKind::ApiKey,
        // Background work — the import worker, the recycle sweep, retention.
        //
        // `Anonymous` cannot reach a lead write: it holds no
        // `WorkspaceScope::authorized` and can see no tenant rows. Folded in
        // here rather than passed through, because the column's CHECK admits no
        // value for it.
        Actor::System | Actor::Anonymous => tp_db::repo::event::ActorKind::System,
    }
}

/// The lead fields a `lead_*` webhook carries.
///
/// Deliberately not the whole row: `email_sha256` is a suppression-matching
/// primitive and `identity_key` is internal, and neither belongs in a payload
/// that leaves the instance over somebody else's HTTP endpoint.
fn lead_payload(row: &LeadRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.id,
        "email": row.email,
        "first_name": row.first_name,
        "last_name": row.last_name,
        "title": row.title,
        "company_name": row.company_name,
        "company_domain": row.company_domain,
        "country": row.country,
        "email_status": row.email_status,
    })
}

/// One lead lifecycle event, ready for [`emit`].
fn lead_emission(event_type: &str, row: &LeadRow, previous: Option<serde_json::Value>) -> Emission {
    Emission {
        event_type: event_type.to_owned(),
        resource_type: "lead".to_owned(),
        resource_id: row.id.as_uuid(),
        campaign_id: None,
        data: lead_payload(row),
        previous,
    }
}

/// The answer to "why is this lead not here?".
#[derive(Debug)]
pub struct Explanation {
    /// The address, normalised.
    pub email: String,
    /// The lead, if one exists — including a recycled one, so the recycle-bin
    /// state is part of the answer.
    pub lead: Option<LeadRow>,
    /// The suppression that applies, if any.
    pub suppression: Option<suppression::Hit>,
    /// Every import row that ever carried this address, newest first.
    pub events: Vec<ExplanationEvent>,
}

impl Explanation {
    /// A one-line answer, for the UI's headline.
    #[must_use]
    pub fn headline(&self) -> String {
        if let Some(hit) = &self.suppression {
            return format!("Suppressed: {}", hit.reason);
        }
        if let Some(lead) = &self.lead {
            if lead.deleted_at.is_some() {
                return lead.delete_reason_code.clone().map_or_else(
                    || "In the recycle bin".to_owned(),
                    |code| format!("In the recycle bin ({code})"),
                );
            }
            return "This lead is here".to_owned();
        }
        self.events
            .iter()
            .find_map(|event| {
                event
                    .reason_label
                    .clone()
                    .or_else(|| event.reason_code.clone())
            })
            .unwrap_or_else(|| "No record of this address in this workspace".to_owned())
    }
}

/// One thing that happened to an address.
#[derive(Debug, Clone)]
pub struct ExplanationEvent {
    /// Which import.
    pub import_batch_id: ImportBatchId,
    /// Which row of it.
    pub row_number: i64,
    /// What happened.
    pub outcome: String,
    /// The `drop_reason` code.
    pub reason_code: Option<String>,
    /// Its operator-facing label.
    pub reason_label: Option<String>,
    /// The sentence explaining it.
    pub explanation: Option<String>,
    /// Whether the row can be recovered from staging.
    pub is_recoverable: bool,
    /// Free-form detail.
    pub detail: Option<String>,
    /// A one-click fix.
    pub suggested_fix: Option<String>,
    /// The lead it collided with.
    pub existing_lead_id: Option<LeadId>,
    /// When.
    pub at: DateTime<Utc>,
}

/// What a file looks like before anything is decided.
#[derive(Debug, Clone)]
pub struct ImportPreview {
    /// The delimiter that was detected — shown, and editable.
    pub delimiter: char,
    /// The header row.
    pub columns: Vec<String>,
    /// The suggested mapping, which the operator may override entirely.
    pub suggested_mapping: std::collections::BTreeMap<String, String>,
    /// The first few rows, exactly as read.
    pub sample_rows: Vec<std::collections::BTreeMap<String, String>>,
    /// How many rows the sample pass saw.
    pub rows_seen: i64,
    /// How many of them the parser could not read.
    pub unparseable_rows: i64,
}

/// A generated rejects file.
#[derive(Debug, Clone)]
pub struct RejectsFile {
    /// The download name.
    pub filename: String,
    /// How many rows it carries.
    pub row_count: i64,
    /// The CSV.
    pub body: String,
    /// When the sweeper may remove a stored copy.
    pub expires_at: DateTime<Utc>,
}

/// Build a grid query from the query-string surface of design-api.md §4.11.2.
///
/// Kept here rather than in the HTTP layer so the same parsing serves the API,
/// a saved segment and a bulk verb — one filter vocabulary, learned once.
#[must_use]
pub fn query_from_parts(
    list_id: Option<LeadListId>,
    email_status: Vec<String>,
    q: Option<String>,
    suppressed: Option<bool>,
    sort: Option<&str>,
    order: Option<&str>,
    cursor: Option<&str>,
    limit: Option<i64>,
) -> LeadQuery {
    LeadQuery {
        list_id,
        email_status,
        q,
        suppressed,
        sort: sort.and_then(SortKey::parse).unwrap_or_default(),
        order: order.and_then(SortOrder::parse).unwrap_or_default(),
        cursor: cursor.and_then(LeadCursor::parse),
        limit: limit.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, MAX_PAGE_SIZE),
        ..LeadQuery::default()
    }
}

/// Turn a mapped row into a lead input — re-exported so the API's
/// `POST /leads` and the importer agree on every derivation, including the
/// company-domain fallback that company-level suppression depends on.
pub fn input_from_row(row: &MappedRow, source_kind: &str) -> Result<LeadInput, String> {
    crate::jobs::lead_import::to_input(row, source_kind, None).map_err(|refusal| {
        refusal
            .detail
            .unwrap_or_else(|| refusal.reason_code.to_owned())
    })
}

/// How a count should be rendered.
#[must_use]
pub const fn count_is_exact(count: &LeadCount) -> bool {
    matches!(count.source, CountSource::Exact)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn service() -> LeadService {
        let config = crate::config::AppConfig::for_tests();
        let pool = tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).expect("lazy pool");
        LeadService::new(crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            pool,
            config,
            tokio_util::sync::CancellationToken::new(),
        )))
    }

    // ── what acted ──────────────────────────────────────────────────────────

    #[test]
    fn a_lead_written_by_an_api_key_is_not_recorded_as_the_instance() {
        use tp_db::repo::event::ActorKind;

        // The residual the attribution fix left behind. `actor_kind` was
        // `if actor.is_some() { User } else { System }`, which held only while
        // an API key still named its minter; once `v1/leads.rs` stopped naming
        // an absent person, a key's lead write recorded `system` — the instance
        // did it — for a lead a caller created.
        let workspace = WorkspaceId::new();
        let key =
            WorkspaceScope::authorized(workspace, Actor::ApiKey(tp_domain::ids::ApiKeyId::new()));
        assert_eq!(actor_kind(&key), ActorKind::ApiKey);

        let person = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));
        assert_eq!(actor_kind(&person), ActorKind::User);

        // Still `system` for the import worker and the recycle sweep, which is
        // the only thing that should ever have claimed it.
        assert_eq!(actor_kind(&WorkspaceScope::system()), ActorKind::System);
    }

    #[test]
    fn the_lead_actor_kind_comes_from_the_scope_and_not_from_a_null_user_id() {
        // Both of these carry no `actor_user_id`, and they are not the same
        // event: one says a caller's automation created the lead, the other
        // says this instance did.
        let key = WorkspaceScope::authorized(
            WorkspaceId::new(),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
        );
        assert_ne!(
            actor_kind(&key),
            actor_kind(&WorkspaceScope::system()),
            "a caller's key and the instance itself must not record the same actor_kind"
        );
    }

    #[test]
    fn every_lead_actor_kind_is_one_the_event_column_check_admits() {
        // migrations/0151_event.sql:21 — check (actor_kind in
        // ('user','api_key','system','automation','agent','provider')).
        const PERMITTED: [&str; 6] = [
            "user",
            "api_key",
            "system",
            "automation",
            "agent",
            "provider",
        ];
        for actor in [
            Actor::User(UserId::new()),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let scope = WorkspaceScope::authorized(WorkspaceId::new(), actor);
            let kind = actor_kind(&scope).as_str();
            assert!(
                PERMITTED.contains(&kind),
                "`{kind}` is not a value event.actor_kind admits"
            );
        }
    }

    #[tokio::test]
    async fn a_preview_shows_what_was_detected_rather_than_applying_it_silently() {
        let service = service();
        let preview = service.preview("Email;First Name\njo@target.com;Jo\n", 5);
        assert_eq!(preview.delimiter, ';');
        assert_eq!(preview.columns, vec!["Email", "First Name"]);
        assert_eq!(
            preview.suggested_mapping.get("Email").map(String::as_str),
            Some("email")
        );
        assert_eq!(
            preview
                .suggested_mapping
                .get("First Name")
                .map(String::as_str),
            Some("first_name")
        );
        assert_eq!(preview.rows_seen, 1);
        assert_eq!(preview.unparseable_rows, 0);
        assert_eq!(preview.sample_rows.len(), 1);
    }

    #[test]
    fn the_grid_query_clamps_its_page_size_and_defaults_its_sort() {
        let query = query_from_parts(None, Vec::new(), None, None, None, None, None, Some(10_000));
        assert_eq!(query.limit, MAX_PAGE_SIZE);
        assert_eq!(query.sort, SortKey::CreatedAt);
        assert_eq!(query.order, SortOrder::Desc);

        let query = query_from_parts(
            None,
            vec!["valid".to_owned()],
            Some("growth".to_owned()),
            Some(false),
            Some("email"),
            Some("asc"),
            None,
            Some(25),
        );
        assert_eq!(query.limit, 25);
        assert_eq!(query.sort, SortKey::Email);
        assert_eq!(query.order, SortOrder::Asc);
        assert_eq!(query.suppressed, Some(false));
    }

    #[test]
    fn an_unknown_sort_falls_back_to_the_default_rather_than_failing_the_page() {
        let query = query_from_parts(
            None,
            Vec::new(),
            None,
            None,
            Some("whatever"),
            Some("sideways"),
            None,
            None,
        );
        assert_eq!(query.sort, SortKey::CreatedAt);
        assert_eq!(query.order, SortOrder::Desc);
    }

    #[test]
    fn the_explanation_headline_names_the_reason_for_every_shape_of_answer() {
        let suppressed = Explanation {
            email: "jo@target.com".to_owned(),
            lead: None,
            suppression: Some(suppression::Hit {
                key: "0".to_owned(),
                entry_id: None,
                entry_type: "email".to_owned(),
                reason: "unsubscribe".to_owned(),
                drop_reason_code: "SUPPRESSED_UNSUB",
                value: None,
                instance_level: false,
            }),
            events: Vec::new(),
        };
        assert_eq!(suppressed.headline(), "Suppressed: unsubscribe");

        let dropped = Explanation {
            email: "info@target.com".to_owned(),
            lead: None,
            suppression: None,
            events: vec![ExplanationEvent {
                import_batch_id: ImportBatchId::new(),
                row_number: 23,
                outcome: "dropped".to_owned(),
                reason_code: Some("ROLE_ADDRESS".to_owned()),
                reason_label: Some("Role address".to_owned()),
                explanation: Some("Shared mailboxes generate complaints.".to_owned()),
                is_recoverable: true,
                detail: None,
                suggested_fix: None,
                existing_lead_id: None,
                at: DateTime::UNIX_EPOCH,
            }],
        };
        assert_eq!(dropped.headline(), "Role address");
        assert!(dropped.events[0].is_recoverable);

        let unknown = Explanation {
            email: "nobody@target.com".to_owned(),
            lead: None,
            suppression: None,
            events: Vec::new(),
        };
        assert_eq!(
            unknown.headline(),
            "No record of this address in this workspace"
        );
    }

    #[test]
    fn the_exact_count_threshold_is_a_constant_and_not_a_claim() {
        assert_eq!(EXACT_COUNT_LIMIT, 50_000);
        assert!(count_is_exact(&LeadCount {
            value: 10,
            source: CountSource::Exact
        }));
        assert!(!count_is_exact(&LeadCount {
            value: 2_340_000,
            source: CountSource::PlannerEstimate
        }));
    }
}
