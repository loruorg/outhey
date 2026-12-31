//! The pipeline for outbound conversations.
//!
//! # Scope, stated rather than implied
//!
//! This is **not** a CRM and does not try to be one. There are no companies,
//! products, quotes, custom objects or forecasting models, and adding them is
//! not on a roadmap this module knows about. What it does is take the one thing
//! the inbox produces — a reply from a named person, attributable to a
//! campaign, a step and a variant — and give it a stage, an owner and a value,
//! so the question "what did the outbound actually produce" has an answer that
//! is counted rather than estimated.
//!
//! When the operator already has a CRM, the honest move is to hand off rather
//! than compete: [`CrmService::handoff_payload`] is the shape every `deal.*`
//! event carries, and it is deliberately flat enough to map onto a Salesforce
//! or `HubSpot` object without a translation layer.
//!
//! # What automation is allowed to do
//!
//! Exactly one thing: create a deal in the **entry stage** when a
//! high-confidence positive classification lands. It may not move a deal
//! forward, and it may not close one. A model that decides a meeting happened
//! is a model asserting a fact about the world, which is the line this product
//! does not cross — and the `pipeline_stage.entry_stage` column plus
//! [`CrmService::advance_from_classification`] are where that line is drawn in
//! code rather than in prose.

use chrono::Duration;
use serde_json::json;
use tp_db::repo::deal::{
    self, CampaignAttribution, DealFilter, DealRow, NewDeal, OwnerChange, PipelineRow,
    PipelineStageRow, StageHistoryRow, StageSummary,
};
use tp_db::repo::event::{self, ActorKind, Appended, NewEvent};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::ids::{
    ApiKeyId, CampaignId, DealId, EventId, LeadId, MessageId, PipelineId, PipelineStageId,
    SequenceVariantId, ThreadId, UserId, WorkspaceId,
};

use crate::AppCtx;
use crate::events::EventNotice;

/// The stages a fresh workspace gets.
///
/// Named for what an outbound conversation actually does, not for a generic
/// sales process: the first column is "they replied and it was positive", which
/// is the only thing the system can know on its own.
///
/// `(name, probability_pct, is_won, is_lost, entry_stage)`
pub const DEFAULT_STAGES: &[(&str, i16, bool, bool, bool)] = &[
    ("Replied", 10, false, false, true),
    ("In conversation", 25, false, false, false),
    ("Meeting booked", 50, false, false, false),
    ("Proposal", 70, false, false, false),
    ("Won", 100, true, false, false),
    ("Lost", 0, false, true, false),
];

/// Everything the pipeline can fail with.
#[derive(Debug, thiserror::Error)]
pub enum CrmError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// No such pipeline, stage or deal in this workspace.
    #[error("not found")]
    NotFound,
    /// The workspace has no pipeline with an entry stage, so automation has
    /// nowhere to put a deal.
    #[error("this workspace has no pipeline with an entry stage")]
    NoEntryStage,
    /// Automation tried to move a deal past the entry stage.
    #[error("automation may create a deal in the entry stage and nowhere else")]
    AutomationMayNotAdvance,
    /// The stage belongs to a different pipeline than the deal.
    #[error("that stage belongs to a different pipeline")]
    StageMismatch,
    /// A pipeline still holds deals and the caller named nowhere to put them.
    #[error("this pipeline still holds deals; name a pipeline to move them to")]
    PipelineNotEmpty,
}

/// The outbound pipeline.
#[derive(Debug, Clone)]
pub struct CrmService {
    ctx: AppCtx,
}

/// What a classification did to the pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineEffect {
    /// A deal was opened in the entry stage.
    Opened(DealId),
    /// A deal for this lead and campaign already existed. Auto-creation is once
    /// per conversation, so a second positive reply changes nothing.
    AlreadyOpen(DealId),
    /// Nothing happened, and the reason is stated rather than logged and lost.
    Skipped(SkipReason),
}

/// Why a classification did not open a deal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The label is neutral or negative.
    NotPositive,
    /// The classification was medium- or low-band. Only a high-confidence
    /// machine answer, or a human, may drive a pipeline entry.
    ConfidenceTooLow,
    /// The thread has no lead, so there is nobody for the deal to be about.
    NoLead,
    /// The pipeline has auto-creation switched off.
    AutoCreateDisabled,
    /// The workspace has no pipeline yet.
    NoPipeline,
}

impl CrmService {
    /// Build the service.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Create the default pipeline for a workspace that has none.
    ///
    /// Idempotent: a workspace that already has a default pipeline gets it back
    /// unchanged, so this can be called from bootstrap and from the first
    /// classification without either needing to know about the other.
    pub async fn ensure_default_pipeline(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
    ) -> Result<PipelineRow, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        if let Some(existing) = deal::default_pipeline(&mut tx, workspace).await? {
            return Ok(existing);
        }
        let pipeline_id = PipelineId::new();
        deal::insert_pipeline(&mut tx, workspace, pipeline_id, "Outbound", true, true).await?;
        for (index, (name, probability, is_won, is_lost, entry)) in
            DEFAULT_STAGES.iter().enumerate()
        {
            deal::insert_stage(
                &mut tx,
                workspace,
                pipeline_id,
                PipelineStageId::new(),
                name,
                i32::try_from(index).unwrap_or(i32::MAX),
                *probability,
                *is_won,
                *is_lost,
                *entry,
            )
            .await?;
        }
        let created = deal::default_pipeline(&mut tx, workspace)
            .await?
            .ok_or(CrmError::NotFound)?;
        tx.commit().await.map_err(DbError::from)?;
        Ok(created)
    }

    /// Every pipeline, with its stages.
    pub async fn pipelines(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
    ) -> Result<Vec<(PipelineRow, Vec<PipelineStageRow>)>, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let pipelines = deal::list_pipelines(&mut conn, workspace).await?;
        let mut out = Vec::with_capacity(pipelines.len());
        for pipeline in pipelines {
            let stages = deal::list_stages(&mut conn, workspace, pipeline.id).await?;
            out.push((pipeline, stages));
        }
        Ok(out)
    }

    /// A page of deals.
    pub async fn list(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        filter: &DealFilter,
        after: Option<DealId>,
        limit: i64,
    ) -> Result<Vec<DealRow>, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows =
            deal::list_deals(&mut conn, workspace, filter, after, limit.clamp(1, 200)).await?;
        Ok(rows)
    }

    /// One deal.
    pub async fn get(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: DealId,
    ) -> Result<DealRow, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        deal::find_deal(&mut conn, workspace, id)
            .await?
            .ok_or(CrmError::NotFound)
    }

    /// A deal's stage history — what the duration report is computed from.
    pub async fn history(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: DealId,
    ) -> Result<Vec<StageHistoryRow>, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = deal::stage_history(&mut conn, workspace, id).await?;
        Ok(rows)
    }

    /// The board header: count and stated value per stage.
    pub async fn board(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        pipeline: PipelineId,
    ) -> Result<Vec<StageSummary>, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = deal::board_summary(&mut conn, workspace, pipeline).await?;
        Ok(rows)
    }

    /// What each campaign produced, counted from deals.
    pub async fn attribution(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        days: i64,
    ) -> Result<Vec<CampaignAttribution>, CrmError> {
        let since = self.ctx.now() - Duration::days(days.clamp(1, 3650));
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = deal::attribution_by_campaign(&mut conn, workspace, since).await?;
        Ok(rows)
    }

    /// Open a deal on a caller's instruction, as opposed to
    /// [`Self::advance_from_classification`], which is the one path nobody
    /// asked for. Whether that caller was a person or a credential is recorded
    /// rather than assumed — see [`deal_source`].
    pub async fn create(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        mut new: NewDeal,
    ) -> Result<DealId, CrmError> {
        let now = self.ctx.now();
        let by = EventActor::of(actor);
        // `deal.created_by` and `deal_stage_history.source` are the visible half
        // of the same claim: both used to bind the literal `'human'`, so a deal
        // opened through an API key described itself as opened by a person while
        // `by_user` was — correctly — null. `0140_crm_pipeline.sql:74` and `:123`
        // both admit `'api'`, which is what actually happened.
        deal_source(actor).clone_into(&mut new.created_by);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        deal::insert_deal(&mut tx, &new).await?;
        deal::record_stage_entry(
            &mut tx,
            workspace,
            new.id,
            new.stage_id,
            None,
            by.user_id,
            deal_source(actor),
            now,
        )
        .await?;
        self.emit(&mut tx, workspace, "deal_created", &new, by)
            .await?;
        tx.commit().await.map_err(DbError::from)?;
        self.notify(workspace, "deal.created", new.id);
        Ok(new.id)
    }

    /// Move a deal to a stage.
    ///
    /// `source` is recorded on the history row, so "who moved this to Won" is
    /// answerable and an automation cannot masquerade as a person. `automation`
    /// and `classification` are refused anywhere but the entry stage.
    pub async fn move_to_stage(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: DealId,
        stage_id: PipelineStageId,
        source: MoveSource,
        note: Option<&str>,
    ) -> Result<DealRow, CrmError> {
        let now = self.ctx.now();
        let by = EventActor::of(actor);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;

        let current = deal::find_deal(&mut tx, workspace, id)
            .await?
            .ok_or(CrmError::NotFound)?;
        let stage = deal::find_stage(&mut tx, workspace, stage_id)
            .await?
            .ok_or(CrmError::NotFound)?;
        if stage.pipeline_id != current.pipeline_id {
            return Err(CrmError::StageMismatch);
        }
        if !source.is_human() && !stage.entry_stage {
            return Err(CrmError::AutomationMayNotAdvance);
        }

        deal::move_stage(&mut tx, workspace, id, &stage, now).await?;
        let history = deal::record_stage_entry(
            &mut tx,
            workspace,
            id,
            stage_id,
            Some(current.stage_id),
            by.user_id,
            // Caller-declared, and deliberately left that way: `MoveSource` is
            // what the route says this move *is* (a click, an automation, a
            // classification, an external system), which is a different fact
            // from which credential carried it. `by` records the latter.
            source.as_str(),
            now,
        )
        .await?;
        if let Some(text) = note.map(str::trim).filter(|text| !text.is_empty()) {
            deal::annotate_stage_entry(&mut tx, workspace, history, text).await?;
        }

        // The handoff is only real if it fires. An operator whose deals live in
        // Salesforce subscribes to `deal_stage_changed` and to `deal_won` /
        // `deal_lost`; a move that updated the row and told nobody would make
        // the integration story a claim rather than a mechanism.
        let payload = json!({
            "object": "deal",
            "id": id,
            "pipeline_id": current.pipeline_id,
            "stage_id": stage.id,
            "from_stage_id": current.stage_id,
            "stage_name": stage.name,
            "status": if stage.is_won {
                "won"
            } else if stage.is_lost {
                "lost"
            } else {
                "open"
            },
            "lead_id": current.lead_id,
            "title": current.title,
            "value_amount": current.value_amount,
            "value_currency": current.value_currency,
            "moved_by": source.as_str(),
            "attribution": {
                "campaign_id": current.source_campaign_id,
                "step_index": current.source_step_index,
                "variant_id": current.source_variant_id,
                "thread_id": current.source_thread_id,
                "first_reply_message_id": current.first_reply_message_id,
            },
        });
        self.emit_value(
            &mut tx,
            workspace,
            "deal_stage_changed",
            &current,
            by,
            payload.clone(),
        )
        .await?;
        if stage.is_won || stage.is_lost {
            let terminal = if stage.is_won {
                "deal_won"
            } else {
                "deal_lost"
            };
            self.emit_value(&mut tx, workspace, terminal, &current, by, payload)
                .await?;
        }

        let moved = deal::find_deal(&mut tx, workspace, id)
            .await?
            .ok_or(CrmError::NotFound)?;
        tx.commit().await.map_err(DbError::from)?;
        self.notify(workspace, "deal.stage_changed", id);
        Ok(moved)
    }

    // ── Pipelines ───────────────────────────────────────────────────────────

    /// One pipeline with its stages.
    pub async fn pipeline(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: PipelineId,
    ) -> Result<(PipelineRow, Vec<PipelineStageRow>), CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let pipeline = deal::find_pipeline(&mut conn, workspace, id)
            .await?
            .ok_or(CrmError::NotFound)?;
        let stages = deal::list_stages(&mut conn, workspace, id).await?;
        Ok((pipeline, stages))
    }

    /// Build a pipeline the operator described.
    ///
    /// The entry stage is the first one, always, and it is never terminal. That
    /// is not a convenience: `entry_stage` is the one column automation may
    /// write into, so letting a caller mark `Won` as the entry stage would hand
    /// a classifier the power to close deals.
    pub async fn create_pipeline(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        new: &NewPipeline,
    ) -> Result<PipelineId, CrmError> {
        if new.stages.is_empty() {
            return Err(CrmError::NoEntryStage);
        }
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let id = PipelineId::new();
        let is_default =
            new.is_default && deal::default_pipeline(&mut tx, workspace).await?.is_none();
        deal::insert_pipeline(
            &mut tx,
            workspace,
            id,
            &new.name,
            is_default,
            new.auto_create_deals,
        )
        .await?;
        deal::update_pipeline(
            &mut tx,
            workspace,
            id,
            None,
            None,
            Some(new.default_value_amount),
            Some(&new.default_currency),
        )
        .await?;
        for (index, stage) in new.stages.iter().enumerate() {
            let position = i32::try_from(index).unwrap_or(i32::MAX);
            deal::insert_stage(
                &mut tx,
                workspace,
                id,
                PipelineStageId::new(),
                &stage.name,
                position,
                stage.probability_pct,
                stage.is_won,
                stage.is_lost,
                index == 0,
            )
            .await?;
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(id)
    }

    /// Rename a pipeline, retune its defaults, and reorder or rename stages.
    ///
    /// Stage edits address existing stages by id. Adding or removing a column
    /// is not a `PATCH`: a stage that vanishes takes its deals' history with it.
    pub async fn update_pipeline(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: PipelineId,
        change: &PipelineChange,
    ) -> Result<(), CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        if deal::find_pipeline(&mut tx, workspace, id).await?.is_none() {
            return Err(CrmError::NotFound);
        }
        let changed = deal::update_pipeline(
            &mut tx,
            workspace,
            id,
            change.name.as_deref(),
            change.auto_create_deals,
            change.default_value_amount,
            change.default_currency.as_deref(),
        )
        .await?;
        if !changed {
            return Err(CrmError::NotFound);
        }
        if !change.stages.is_empty() {
            let known = deal::list_stages(&mut tx, workspace, id).await?;
            for edit in &change.stages {
                if !known.iter().any(|stage| stage.id == edit.id) {
                    return Err(CrmError::StageMismatch);
                }
            }
            // Two passes, because `pipeline_stage_position_uidx` is not
            // deferrable and a straight rewrite collides with itself.
            if change.stages.iter().any(|edit| edit.position.is_some()) {
                deal::park_stage_positions(&mut tx, workspace, id).await?;
            }
            for edit in &change.stages {
                deal::update_stage(
                    &mut tx,
                    workspace,
                    edit.id,
                    edit.name.as_deref(),
                    edit.position,
                    edit.probability_pct,
                )
                .await?;
            }
            let placed = deal::list_stages(&mut tx, workspace, id).await?;
            let unplaced = placed.iter().any(|stage| stage.position >= 10_000);
            if unplaced {
                // A partial reorder left a column parked out of range. Refusing
                // is better than committing a board whose columns are in an
                // order nobody chose.
                return Err(CrmError::StageMismatch);
            }
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }

    /// Archive a pipeline, moving or refusing its deals first.
    ///
    /// Returns how many deals were moved. Archived, not deleted: the deals hold
    /// the attribution that justified the spend, and a cascade would erase it.
    pub async fn archive_pipeline(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: PipelineId,
        move_deals_to: Option<PipelineId>,
    ) -> Result<u64, CrmError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        if deal::find_pipeline(&mut tx, workspace, id).await?.is_none() {
            return Err(CrmError::NotFound);
        }
        let held = deal::count_pipeline_deals(&mut tx, workspace, id).await?;
        let mut moved = 0;
        if held > 0 {
            let target = move_deals_to.ok_or(CrmError::PipelineNotEmpty)?;
            if target == id {
                return Err(CrmError::StageMismatch);
            }
            if deal::find_pipeline(&mut tx, workspace, target)
                .await?
                .is_none()
            {
                return Err(CrmError::NotFound);
            }
            let landing = deal::entry_stage(&mut tx, workspace, target)
                .await?
                .ok_or(CrmError::NoEntryStage)?;
            moved = deal::repoint_pipeline_deals(&mut tx, workspace, id, &landing, now).await?;
        }
        if !deal::archive_pipeline(&mut tx, workspace, id, now).await? {
            return Err(CrmError::NotFound);
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(moved)
    }

    /// Hand many deals to one owner, or to nobody.
    pub async fn set_owner_bulk(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        ids: &[DealId],
        owner: Option<UserId>,
    ) -> Result<u64, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let changed = deal::set_owner_bulk(&mut conn, workspace, ids, owner).await?;
        Ok(changed)
    }

    /// Delete many deals.
    pub async fn delete_bulk(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        ids: &[DealId],
    ) -> Result<u64, CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let deleted = deal::delete_deals_bulk(&mut conn, workspace, ids).await?;
        Ok(deleted)
    }

    /// Edit the fields a human edits.
    pub async fn update(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: DealId,
        title: Option<&str>,
        value_amount: Option<i64>,
        owner: OwnerChange,
        lost_reason: Option<&str>,
    ) -> Result<(), CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let changed = deal::update_deal(
            &mut conn,
            workspace,
            id,
            title,
            value_amount,
            owner,
            None,
            lost_reason,
        )
        .await?;
        if !changed {
            return Err(CrmError::NotFound);
        }
        self.notify(workspace, "deal.updated", id);
        Ok(())
    }

    /// Delete a deal.
    pub async fn delete(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        id: DealId,
    ) -> Result<(), CrmError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if deal::delete_deal(&mut conn, workspace, id).await? {
            Ok(())
        } else {
            Err(CrmError::NotFound)
        }
    }

    /// Move many deals to one stage.
    ///
    /// Returns how many deals **changed**, which is not how many ids were sent:
    /// an id naming a deal in another workspace, or no deal at all, moves
    /// nothing and is counted as nothing. `BulkResultView` reports the two
    /// numbers side by side so a partial result is visible rather than implied.
    pub async fn move_bulk(
        &self,
        workspace: WorkspaceId,
        actor: Actor,
        ids: &[DealId],
        stage_id: PipelineStageId,
    ) -> Result<u64, CrmError> {
        let now = self.ctx.now();
        let by = EventActor::of(actor);
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let stage = deal::find_stage(&mut tx, workspace, stage_id)
            .await?
            .ok_or(CrmError::NotFound)?;
        let moved = deal::move_stage_bulk(&mut tx, workspace, ids, &stage, now).await?;
        // `'human'` was hardcoded here too, so a bulk move through an API key
        // recorded a person dragging every one of those cards.
        let source = deal_source(actor);
        // Over the deals that moved, never over the ids that were asked for.
        // `deal_stage_history.deal_id` references `deal`, so one unknown id in
        // the list used to fail the whole request on
        // `deal_stage_history_deal_fk` — a `500` that told the caller nothing
        // and rolled back the deals that had moved perfectly well.
        for row in &moved {
            deal::record_stage_entry(
                &mut tx,
                workspace,
                row.id,
                stage_id,
                Some(row.from_stage_id),
                by.user_id,
                source,
                now,
            )
            .await?;
        }
        tx.commit().await.map_err(DbError::from)?;
        Ok(u64::try_from(moved.len()).unwrap_or(u64::MAX))
    }

    /// The one automatic path: a positive, high-confidence classification opens
    /// a deal in the entry stage.
    ///
    /// Three gates, and each refusal is returned rather than logged:
    ///
    /// 1. the label's polarity must be `positive`;
    /// 2. the classification must be human-set or high-band — a medium-band
    ///    model answer explicitly may not enter the pipeline;
    /// 3. the pipeline must have auto-creation on, and an entry stage.
    ///
    /// It never advances a deal. Movement past entry is a human action.
    pub async fn advance_from_classification(
        &self,
        workspace: WorkspaceId,
        input: &ClassificationInput,
    ) -> Result<PipelineEffect, CrmError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);
        let mut tx = scope.begin(self.ctx.pool()).await?;

        let Some(lead_id) = input.lead_id else {
            return Ok(PipelineEffect::Skipped(SkipReason::NoLead));
        };
        if !input.human_set && !input.high_confidence {
            return Ok(PipelineEffect::Skipped(SkipReason::ConfidenceTooLow));
        }
        let polarity = deal::label_polarity(&mut tx, workspace, input.label_id).await?;
        if polarity.as_deref() != Some("positive") {
            return Ok(PipelineEffect::Skipped(SkipReason::NotPositive));
        }
        let Some(pipeline) = deal::default_pipeline(&mut tx, workspace).await? else {
            return Ok(PipelineEffect::Skipped(SkipReason::NoPipeline));
        };
        if !pipeline.auto_create_deals {
            return Ok(PipelineEffect::Skipped(SkipReason::AutoCreateDisabled));
        }
        if let Some(existing) =
            deal::find_automatic(&mut tx, workspace, lead_id, input.campaign_id).await?
        {
            return Ok(PipelineEffect::AlreadyOpen(existing.id));
        }
        let stage = deal::entry_stage(&mut tx, workspace, pipeline.id)
            .await?
            .ok_or(CrmError::NoEntryStage)?;

        let new = NewDeal {
            id: DealId::new(),
            workspace_id: workspace,
            pipeline_id: pipeline.id,
            stage_id: stage.id,
            lead_id: Some(lead_id),
            title: input.title.clone(),
            value_amount: pipeline.default_value_amount,
            value_currency: pipeline.default_currency.clone(),
            owner_user_id: input.owner_user_id,
            source_campaign_id: input.campaign_id,
            source_step_index: input.step_index,
            source_variant_id: input.variant_id,
            source_thread_id: Some(input.thread_id),
            first_reply: input.first_reply,
            created_by: "automatic".to_owned(),
        };
        deal::insert_deal(&mut tx, &new).await?;
        deal::record_stage_entry(
            &mut tx,
            workspace,
            new.id,
            stage.id,
            None,
            None,
            "classification",
            now,
        )
        .await?;
        // The one genuinely automatic path: no caller asked for this deal, a
        // reply classification opened it. `System` here is a fact, not a
        // fallback reached by a null.
        self.emit(
            &mut tx,
            workspace,
            "deal_created",
            &new,
            EventActor::system(),
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        self.notify(workspace, "deal.created", new.id);
        Ok(PipelineEffect::Opened(new.id))
    }

    /// The payload every `deal.*` event carries.
    ///
    /// Flat, fully attributed, and containing no identifier a receiving system
    /// cannot resolve on its own. This is the handoff: an operator who keeps
    /// their deals in Salesforce subscribes to `deal_created` and gets the
    /// campaign, the step, the variant and the reply that produced it, which is
    /// exactly what a CRM cannot reconstruct after the fact.
    #[must_use]
    pub fn handoff_payload(deal: &NewDeal) -> serde_json::Value {
        json!({
            "object": "deal",
            "id": deal.id,
            "pipeline_id": deal.pipeline_id,
            "stage_id": deal.stage_id,
            "lead_id": deal.lead_id,
            "title": deal.title,
            "value_amount": deal.value_amount,
            "value_currency": deal.value_currency,
            "created_by": deal.created_by,
            "attribution": {
                "campaign_id": deal.source_campaign_id,
                "step_index": deal.source_step_index,
                "variant_id": deal.source_variant_id,
                "thread_id": deal.source_thread_id,
                "first_reply_message_id": deal.first_reply.map(|(id, _)| id),
                "first_reply_at": deal.first_reply.map(|(_, at)| at),
            },
        })
    }

    /// Append the event that drives webhooks and the activity stream.
    async fn emit(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        event_type: &str,
        new: &NewDeal,
        by: EventActor,
    ) -> Result<(), CrmError> {
        let event = NewEvent {
            id: EventId::new(),
            occurred_at: self.ctx.now(),
            workspace_id: Some(workspace),
            event_type: event_type.to_owned(),
            resource_type: "deal".to_owned(),
            resource_id: new.id.as_uuid(),
            campaign_id: new.source_campaign_id,
            lead_id: new.lead_id,
            mailbox_id: None,
            thread_id: new.source_thread_id,
            actor_kind: by.kind,
            actor_user_id: by.user_id,
            actor_api_key_id: by.api_key_id,
            data: Self::handoff_payload(new),
        };
        // An event kind the catalogue does not know yet must not roll back the
        // deal that was just created. Counted, so a missing catalogue row shows
        // up as a metric rather than as silence.
        if event::append(conn, &event).await? == Appended::UnknownType {
            metrics::counter!("outhey_event_unknown_type_total").increment(1);
            tracing::warn!(
                event_type,
                "event kind is not in the webhook catalogue; no event was appended"
            );
        }
        Ok(())
    }

    /// Append an event for a deal that already exists.
    ///
    /// The `deal_created` path builds its payload from the [`NewDeal`] it just
    /// inserted; everything after that has a [`DealRow`] instead, and the
    /// attribution has to be carried across from it rather than dropped.
    async fn emit_value(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        event_type: &str,
        row: &DealRow,
        by: EventActor,
        data: serde_json::Value,
    ) -> Result<(), CrmError> {
        let event = NewEvent {
            id: EventId::new(),
            occurred_at: self.ctx.now(),
            workspace_id: Some(workspace),
            event_type: event_type.to_owned(),
            resource_type: "deal".to_owned(),
            resource_id: row.id.as_uuid(),
            campaign_id: row.source_campaign_id,
            lead_id: row.lead_id,
            mailbox_id: None,
            thread_id: row.source_thread_id,
            actor_kind: by.kind,
            actor_user_id: by.user_id,
            actor_api_key_id: by.api_key_id,
            data,
        };
        if event::append(conn, &event).await? == Appended::UnknownType {
            metrics::counter!("outhey_event_unknown_type_total").increment(1);
            tracing::warn!(
                event_type,
                "event kind is not in the webhook catalogue; no event was appended"
            );
        }
        Ok(())
    }

    /// Tell subscribers to refetch. Carries an id and a kind, never content.
    fn notify(&self, workspace: WorkspaceId, kind: &str, id: DealId) {
        self.ctx
            .bus()
            .publish(EventNotice::new(workspace.as_uuid(), kind, id.as_uuid()));
    }
}

/// One column of a pipeline being created.
#[derive(Debug, Clone)]
pub struct NewStage {
    /// Column name.
    pub name: String,
    /// The operator's own estimate. Never multiplied by anything.
    pub probability_pct: i16,
    /// Terminal, won.
    pub is_won: bool,
    /// Terminal, lost.
    pub is_lost: bool,
}

/// A pipeline to create, with its columns left to right.
#[derive(Debug, Clone)]
pub struct NewPipeline {
    /// Name, unique per workspace.
    pub name: String,
    /// Whether a positive reply may open a deal here without being asked.
    pub auto_create_deals: bool,
    /// Make it the workspace default, if the workspace has none yet.
    pub is_default: bool,
    /// What a fresh deal starts at, in minor units.
    pub default_value_amount: i64,
    /// ISO 4217, lowercase.
    pub default_currency: String,
    /// Columns, left to right. The first is the entry stage.
    pub stages: Vec<NewStage>,
}

/// One stage edit inside a `PATCH`. Absent fields are unchanged.
#[derive(Debug, Clone)]
pub struct StageChange {
    /// Which column.
    pub id: PipelineStageId,
    /// New name.
    pub name: Option<String>,
    /// New position, left to right from zero.
    pub position: Option<i32>,
    /// New estimate.
    pub probability_pct: Option<i16>,
}

/// What a `PATCH` on a pipeline is asking to change.
#[derive(Debug, Clone, Default)]
pub struct PipelineChange {
    /// New name.
    pub name: Option<String>,
    /// Turn auto-creation on or off.
    pub auto_create_deals: Option<bool>,
    /// New starting value, minor units.
    pub default_value_amount: Option<i64>,
    /// New currency.
    pub default_currency: Option<String>,
    /// Stage renames and reorders. Empty leaves the board alone.
    pub stages: Vec<StageChange>,
}

/// Who acted, for a `deal.*` event row — the three attribution columns filled
/// together, from the scope's actor rather than inferred from each other.
///
/// `deal_created` and `deal_stage_changed` used to derive `actor_kind` as
/// `if actor_user_id.is_some() { User } else { System }` and hardcode
/// `actor_api_key_id: None`. That was usually right only because attribution
/// used to name an API key's *minter*, so a key always arrived carrying a user
/// id. Once `v1/` correctly stopped naming an absent person, a key's deal write
/// began arriving with no user id and recording `'system'` — **the instance
/// opened this deal** — for a deal a caller opened, while the column that could
/// have said which credential did it stayed null.
///
/// A null `actor_user_id` now means two different things, "an API key acted"
/// and "the instance acted", and no expression over the null can tell them
/// apart. `services/mailbox.rs::emission_actor_kind` reads
/// [`WorkspaceScope::actor`] for the same reason, so `Actor::ApiKey` maps to
/// `ApiKey` **by construction**. Building all three fields in one place is what
/// stops them disagreeing again: a subscriber reconciling its own CRM is told
/// what acted, and — for a key — which credential, which is more than the old
/// fabricated `user` ever told it truthfully.
///
/// `event.actor_kind` has permitted `api_key` since
/// `migrations/0151_event.sql:21`, and `actor_api_key_id` has been on the row
/// since the same migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EventActor {
    /// What kind of thing acted.
    kind: ActorKind,
    /// The person, when a person acted. **Never a key's minter.**
    user_id: Option<UserId>,
    /// The credential, when one acted.
    api_key_id: Option<ApiKeyId>,
}

/// What opened or moved this deal, for the two text columns that say so.
///
/// `deal.created_by` is `check (created_by in ('automatic','human','automation',
/// 'api'))` (`migrations/0140_crm_pipeline.sql:74`) and
/// `deal_stage_history.source` is `check (source in ('human','automation',
/// 'classification','api'))` (`:123`). The three values returned here are in
/// both sets, so one function serves both columns and they cannot drift apart.
///
/// `'api'` is the schema's own word for "an external system did this", and it
/// has been available since that migration went in; `create` and `move_bulk`
/// bound the literal `'human'` regardless. That was the visible half of the same
/// lie `EventActor` fixes on the event row: after the person column was
/// correctly nulled for a key, a deal opened by a credential stored **no owner
/// and still called itself opened by a human** — and `created_by` is what
/// `handoff_payload` ships to a subscriber's CRM.
///
/// Note this is *what acted*, which is not `MoveSource` — that is what the
/// caller declares a move to be, and `move_to_stage` keeps taking it.
const fn deal_source(actor: Actor) -> &'static str {
    match actor {
        Actor::User(_) => "human",
        Actor::ApiKey(_) => "api",
        Actor::System | Actor::Anonymous => "automation",
    }
}

impl EventActor {
    /// Read the three fields off the request's actor.
    const fn of(actor: Actor) -> Self {
        match actor {
            Actor::User(id) => Self {
                kind: ActorKind::User,
                user_id: Some(id),
                api_key_id: None,
            },
            Actor::ApiKey(id) => Self {
                kind: ActorKind::ApiKey,
                user_id: None,
                api_key_id: Some(id),
            },
            // Background work — the classification path below, a retention
            // sweep. `Anonymous` cannot reach a deal write: it holds no
            // `WorkspaceScope::authorized` and can see no tenant rows.
            Actor::System | Actor::Anonymous => Self::system(),
        }
    }

    /// The instance itself, said out loud rather than reached by a null.
    const fn system() -> Self {
        Self {
            kind: ActorKind::System,
            user_id: None,
            api_key_id: None,
        }
    }
}

/// Who is asking for a stage change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveSource {
    /// A person clicked.
    Human,
    /// A no-code automation.
    Automation,
    /// A reply classification.
    Classification,
    /// An external system that actually knows — a calendar, a signature tool.
    Api,
}

impl MoveSource {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Automation => "automation",
            Self::Classification => "classification",
            Self::Api => "api",
        }
    }

    /// Whether this source may move a deal anywhere it likes.
    ///
    /// `Api` counts as human: an external system reporting that a contract was
    /// signed knows something the message text does not, and refusing it would
    /// only push operators into moving deals by hand.
    #[must_use]
    pub const fn is_human(self) -> bool {
        matches!(self, Self::Human | Self::Api)
    }
}

/// What the inbox hands the pipeline when a thread is classified.
#[derive(Debug, Clone)]
pub struct ClassificationInput {
    /// The thread.
    pub thread_id: ThreadId,
    /// The lead, when the thread has one.
    pub lead_id: Option<LeadId>,
    /// The campaign that produced the conversation.
    pub campaign_id: Option<CampaignId>,
    /// Which step.
    pub step_index: Option<i32>,
    /// Which variant.
    pub variant_id: Option<SequenceVariantId>,
    /// The label that was applied.
    pub label_id: tp_domain::ids::LeadLabelId,
    /// Whether a human applied it. A human always qualifies.
    pub human_set: bool,
    /// Whether a machine applied it in the high band.
    pub high_confidence: bool,
    /// What to call the deal.
    pub title: String,
    /// Who owns it — the thread's assignee, when it has one.
    pub owner_user_id: Option<UserId>,
    /// The reply that started it.
    pub first_reply: Option<(MessageId, chrono::DateTime<chrono::Utc>)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_pipeline_has_exactly_one_entry_stage() {
        let entries = DEFAULT_STAGES
            .iter()
            .filter(|(_, _, _, _, entry)| *entry)
            .count();
        assert_eq!(entries, 1, "pipeline_stage_entry_uidx allows exactly one");
    }

    #[test]
    fn the_entry_stage_is_the_first_one() {
        // Automation puts deals in the entry stage, and a deal that appears in
        // the middle of the board is a deal nobody trusts.
        let Some(first) = DEFAULT_STAGES.first() else {
            panic!("the default pipeline has stages");
        };
        assert!(first.4, "the first stage is the entry stage");
        assert_eq!(first.0, "Replied");
    }

    #[test]
    fn won_and_lost_are_terminal_and_never_both() {
        for (name, _, is_won, is_lost, _) in DEFAULT_STAGES {
            assert!(
                !(*is_won && *is_lost),
                "{name} claims to be both won and lost"
            );
        }
        assert!(DEFAULT_STAGES.iter().any(|(_, _, won, _, _)| *won));
        assert!(DEFAULT_STAGES.iter().any(|(_, _, _, lost, _)| *lost));
    }

    #[test]
    fn no_default_stage_is_both_terminal_and_the_entry() {
        // Automation would otherwise be able to close a deal by opening it.
        for (name, _, is_won, is_lost, entry) in DEFAULT_STAGES {
            assert!(
                !(*entry && (*is_won || *is_lost)),
                "{name} would let automation close a deal on arrival"
            );
        }
    }

    #[test]
    fn only_human_and_api_sources_may_move_a_deal_forward() {
        assert!(MoveSource::Human.is_human());
        assert!(MoveSource::Api.is_human());
        // These two read message text. They may open a deal and nothing else.
        assert!(!MoveSource::Classification.is_human());
        assert!(!MoveSource::Automation.is_human());
    }

    #[test]
    fn the_handoff_payload_carries_the_whole_attribution_chain() {
        let deal = NewDeal {
            id: DealId::new(),
            workspace_id: WorkspaceId::new(),
            pipeline_id: PipelineId::new(),
            stage_id: PipelineStageId::new(),
            lead_id: Some(LeadId::new()),
            title: "Acme".to_owned(),
            value_amount: 0,
            value_currency: "usd".to_owned(),
            owner_user_id: None,
            source_campaign_id: Some(CampaignId::new()),
            source_step_index: Some(2),
            source_variant_id: Some(SequenceVariantId::new()),
            source_thread_id: Some(ThreadId::new()),
            first_reply: None,
            created_by: "automatic".to_owned(),
        };
        let payload = CrmService::handoff_payload(&deal);
        let attribution = payload
            .get("attribution")
            .expect("the payload is the handoff; without attribution it is a row");
        assert!(attribution.get("campaign_id").is_some());
        assert!(attribution.get("step_index").is_some());
        assert!(attribution.get("variant_id").is_some());
        assert!(attribution.get("thread_id").is_some());
        assert_eq!(payload.get("object").and_then(|v| v.as_str()), Some("deal"));
    }

    // ── what acted ──────────────────────────────────────────────────────────

    #[test]
    fn a_deal_opened_by_an_api_key_is_not_recorded_as_the_instance() {
        // The residual the attribution fix left behind. `actor_kind` was
        // `if actor_user_id.is_some() { User } else { System }`, which held only
        // while an API key still named its minter; once `v1/` stopped naming an
        // absent person, a key's deal write recorded `system` — the instance did
        // it — while `actor_api_key_id`, which could have said which credential
        // did, stayed hardcoded to `None`.
        let key_id = ApiKeyId::new();
        let by = EventActor::of(Actor::ApiKey(key_id));
        assert_eq!(by.kind, ActorKind::ApiKey);
        assert_eq!(by.user_id, None, "a key's minter was not there");
        assert_eq!(by.api_key_id, Some(key_id), "but the credential was");

        let user = UserId::new();
        let person = EventActor::of(Actor::User(user));
        assert_eq!(person.kind, ActorKind::User);
        assert_eq!(person.user_id, Some(user));
        assert_eq!(person.api_key_id, None);

        // Still the instance for the classification path, which is the only
        // thing that should ever have claimed it.
        assert_eq!(EventActor::of(Actor::System), EventActor::system());
    }

    #[test]
    fn the_deal_actor_comes_from_the_scope_and_not_from_a_null_user_id() {
        // Both of these carry no `actor_user_id`, and they are not the same
        // event: one says a caller's automation opened the deal, the other says
        // this instance did.
        let key = EventActor::of(Actor::ApiKey(ApiKeyId::new()));
        assert_ne!(
            key,
            EventActor::system(),
            "a caller's credential and the instance itself must not record the same event actor"
        );
        assert_ne!(key.kind, EventActor::system().kind);
    }

    #[test]
    fn an_api_key_deal_does_not_call_itself_human_opened() {
        // The visible half: `deal.created_by` rides out to a subscriber's CRM in
        // `handoff_payload`, and both it and `deal_stage_history.source` used to
        // bind the literal `'human'` whoever asked.
        assert_eq!(deal_source(Actor::ApiKey(ApiKeyId::new())), "api");
        assert_eq!(deal_source(Actor::User(UserId::new())), "human");
        assert_eq!(deal_source(Actor::System), "automation");
    }

    #[test]
    fn every_deal_source_is_admitted_by_both_columns_that_take_it() {
        // migrations/0140_crm_pipeline.sql:74 — deal.created_by is
        // check (created_by in ('automatic','human','automation','api')); :123 —
        // deal_stage_history.source is check (source in ('human','automation',
        // 'classification','api')). One function fills both, so every value it
        // returns has to be in the intersection or a create fails mid-write.
        const CREATED_BY: [&str; 4] = ["automatic", "human", "automation", "api"];
        const STAGE_SOURCE: [&str; 4] = ["human", "automation", "classification", "api"];
        for actor in [
            Actor::User(UserId::new()),
            Actor::ApiKey(ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let source = deal_source(actor);
            assert!(
                CREATED_BY.contains(&source),
                "`{source}` is not a value deal.created_by admits"
            );
            assert!(
                STAGE_SOURCE.contains(&source),
                "`{source}` is not a value deal_stage_history.source admits"
            );
        }
    }

    #[test]
    fn every_deal_event_actor_kind_is_one_the_event_column_check_admits() {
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
            Actor::ApiKey(ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let kind = EventActor::of(actor).kind.as_str();
            assert!(
                PERMITTED.contains(&kind),
                "`{kind}` is not a value event.actor_kind admits"
            );
        }
    }
}
