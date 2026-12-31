//! Saved segments, custom field definitions and lead labels — the lead data
//! model, as one use case.
//!
//! These three sit together because they are one screen and one mental model:
//! a segment is a saved question about leads, a custom field is a column that
//! question can ask about, and a label is a value it can ask about. Splitting
//! them across three services would mean three copies of "compile this filter
//! and tell the caller precisely why it was refused".
//!
//! # What this layer is for
//!
//! Shape validation belongs to the DTOs at the edge. What lives here is the
//! part that needs the database to answer:
//!
//! - **The filter round-trip.** A segment stores the *canonical serialization*
//!   of its parsed tree, not the bytes the client sent. So what `GET` returns
//!   recompiles to a [`CompiledFilter`] equal to the one `POST` compiled —
//!   which is the property the whole builder rests on, and which storing raw
//!   input would only accidentally have.
//! - **The preview count.** A real, bounded `count(*)`; see
//!   [`segment::count_bounded`].
//! - **Type-change safety.** Whether every stored value survives a custom
//!   field's new type, answered by reading the values rather than by hoping.
//! - **Label deletion.** Reassign, then delete, in one transaction.

use chrono::{DateTime, Utc};
use tp_db::repo::custom_field::{self, CustomFieldRow};
use tp_db::repo::lead_label::{self, Deletion, LeadLabelRow};
use tp_db::repo::segment::{
    self, BoundedCount, CompiledFilter, FilterError, FilterNode, SegmentRow,
};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::{CustomFieldId, LeadLabelId, SegmentId, UserId, WorkspaceId};

use crate::AppCtx;

/// The visibility values `segment.visibility` admits.
pub const VISIBILITIES: &[&str] = &["private", "workspace"];

/// The shortest description `lead_label_description_required_chk` accepts on an
/// auto-applied label.
///
/// Ten characters is not a quality bar; it is a floor under "the operator typed
/// something". The classifier reads this text as the definition of the label,
/// and a one-word definition is how a model ends up inventing one.
pub const MIN_LABEL_DESCRIPTION: usize = 10;

/// The most values a `422 type_change_unsafe` will name.
///
/// A sample, not the set: an operator needs enough to recognise the shape of
/// the problem, and a response carrying forty thousand offending strings helps
/// nobody.
pub const TYPE_CHANGE_SAMPLE: i64 = 10;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum SegmentError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// No such segment, field or label in this workspace.
    #[error("not found")]
    NotFound,
    /// The filter tree was refused, with the reason the compiler gave.
    #[error(transparent)]
    Filter(#[from] FilterError),
    /// A stored filter no longer parses. Only reachable if a row was written
    /// around this service; reported rather than silently treated as "matches
    /// everything", which is the worst available answer.
    #[error("the stored filter is not a filter tree: {0}")]
    CorruptFilter(String),
    /// The new type would lose values, with a sample of the ones it would lose.
    #[error("changing the type to `{field_type}` would lose {} value(s)", sample.len())]
    TypeChangeUnsafe {
        /// The type that was asked for.
        field_type: String,
        /// Up to [`TYPE_CHANGE_SAMPLE`] of the values that would not cast.
        sample: Vec<String>,
    },
    /// One of the nine built-in labels. Renameable, recolourable, never
    /// deletable.
    #[error("a system label cannot be deleted")]
    SystemLabel,
    /// `ai_auto_apply` was turned on for a label the classifier has no
    /// definition for. `lead_label_description_required_chk` would refuse the
    /// write anyway; catching it here turns a 500 into the `422` design-api.md
    /// §4.11.7 names.
    #[error(
        "an auto-applied label needs a description of at least {MIN_LABEL_DESCRIPTION} characters"
    )]
    LabelDescriptionRequired,
    /// `reassign_to` named a label that is not here, or is the one being
    /// deleted.
    #[error("the reassignment target is not a usable label")]
    BadReassignTarget,
}

/// Segments, custom fields and labels.
#[derive(Debug, Clone)]
pub struct SegmentService {
    ctx: AppCtx,
}

impl SegmentService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── Segments ────────────────────────────────────────────────────────────

    /// A page of saved segments.
    pub async fn list(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        after: Option<(DateTime<Utc>, SegmentId)>,
        limit: i64,
    ) -> Result<Vec<SegmentRow>, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(segment::list(&mut conn, workspace, after, limit).await?)
    }

    /// One saved segment.
    pub async fn find(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SegmentId,
    ) -> Result<SegmentRow, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        segment::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)
    }

    /// Save a filter.
    ///
    /// The tree is compiled **before** it is stored, so a segment that exists
    /// is a segment that runs. What is stored is `serde_json::to_value(&node)`
    /// — the canonical form of the parsed tree, which is what makes the
    /// round-trip exact rather than approximate.
    pub async fn create(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        name: &str,
        description: Option<&str>,
        node: &FilterNode,
        visibility: &str,
        actor: Option<UserId>,
    ) -> Result<SegmentRow, SegmentError> {
        let _compiled = segment::compile(node)?;
        let stored = canonical(node)?;
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(segment::create(
            &mut conn,
            workspace,
            SegmentId::new(),
            name,
            description,
            &stored,
            visibility,
            actor,
            now,
        )
        .await?)
    }

    /// Rename a segment, or replace its filter.
    ///
    /// Replacing the filter clears the cached count in the same statement: a
    /// count that describes the previous question is worse than no count.
    pub async fn update(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SegmentId,
        name: Option<&str>,
        description: Option<&str>,
        node: Option<&FilterNode>,
    ) -> Result<SegmentRow, SegmentError> {
        let stored = match node {
            Some(node) => {
                let _compiled = segment::compile(node)?;
                Some(canonical(node)?)
            }
            None => None,
        };
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        segment::update(
            &mut conn,
            workspace,
            id,
            name,
            description,
            stored.as_ref(),
            now,
        )
        .await?
        .ok_or(SegmentError::NotFound)
    }

    /// Soft-delete a segment.
    pub async fn delete(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SegmentId,
    ) -> Result<(), SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if segment::delete(&mut conn, workspace, id, now).await? {
            Ok(())
        } else {
            Err(SegmentError::NotFound)
        }
    }

    /// Count the leads an **unsaved** filter matches — the builder's live
    /// readout.
    ///
    /// Nothing is written: a filter being typed is not a segment yet.
    pub async fn preview(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        node: &FilterNode,
        limit: i64,
    ) -> Result<BoundedCount, SegmentError> {
        let compiled = segment::compile(node)?;
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(segment::count_bounded(&mut conn, workspace, Some(&compiled), limit).await?)
    }

    /// Recount a saved segment, storing the result only when it is the whole
    /// truth.
    ///
    /// A truncated count is returned to the caller and **not** written:
    /// `segment_count_source_chk` admits `exact`, `planner_estimate` and `hll`,
    /// and a real count stopped at a bound is none of the three. Caching it as
    /// `exact` would understate the segment for as long as the cache lived, and
    /// caching it as `planner_estimate` would claim a provenance it does not
    /// have. So the response tells the truth and the cache stays empty.
    pub async fn refresh_count(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: SegmentId,
        limit: i64,
    ) -> Result<(SegmentRow, BoundedCount), SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let row = segment::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)?;
        let node = parse(&row.filter)?;
        let compiled = segment::compile(&node)?;
        let count = segment::count_bounded(&mut conn, workspace, Some(&compiled), limit).await?;
        let Some(source) = count.storable_source() else {
            return Ok((row, count));
        };
        segment::set_count(&mut conn, workspace, id, count.value, source, now).await?;
        let refreshed = segment::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)?;
        Ok((refreshed, count))
    }

    /// Recompile a stored filter — the read half of the round-trip.
    pub fn recompile(row: &SegmentRow) -> Result<CompiledFilter, SegmentError> {
        let node = parse(&row.filter)?;
        Ok(segment::compile(&node)?)
    }

    // ── Custom fields ───────────────────────────────────────────────────────

    /// A page of custom field definitions.
    pub async fn list_fields(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        include_archived: bool,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CustomFieldRow>, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(custom_field::list(&mut conn, workspace, include_archived, after, limit).await?)
    }

    /// One definition.
    pub async fn find_field(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: CustomFieldId,
    ) -> Result<CustomFieldRow, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        custom_field::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)
    }

    /// Declare a custom field.
    pub async fn create_field(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        key: &str,
        label: &str,
        field_type: &str,
        options: &serde_json::Value,
        default_value: Option<&str>,
    ) -> Result<CustomFieldRow, SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(custom_field::create(
            &mut conn,
            workspace,
            CustomFieldId::new(),
            key,
            label,
            field_type,
            options,
            default_value,
            now,
        )
        .await?)
    }

    /// Edit a definition, refusing a type change that would lose values.
    ///
    /// The safety check reads the stored values, in the same connection, before
    /// the update. It is not a heuristic and not a sample: `uncastable_sample`
    /// returns rows only when rows exist, and an empty result means every
    /// stored value casts.
    pub async fn update_field(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: CustomFieldId,
        label: Option<&str>,
        field_type: Option<&str>,
        options: Option<&serde_json::Value>,
        default_value: Option<&str>,
        archived: Option<bool>,
    ) -> Result<CustomFieldRow, SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let current = custom_field::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)?;

        // A type change, or a narrowed option set on a `select`, is the same
        // question: would any stored value stop being legal?
        let target_type = field_type.unwrap_or(current.field_type.as_str());
        let target_options = options.unwrap_or(&current.options);
        let type_changed = target_type != current.field_type;
        let options_changed = options.is_some_and(|new| new != &current.options);
        if type_changed || (target_type == "select" && options_changed) {
            let sample = custom_field::uncastable_sample(
                &mut conn,
                workspace,
                &current.key,
                target_type,
                target_options,
                TYPE_CHANGE_SAMPLE,
            )
            .await?;
            if !sample.is_empty() {
                return Err(SegmentError::TypeChangeUnsafe {
                    field_type: target_type.to_owned(),
                    sample,
                });
            }
        }

        custom_field::update(
            &mut conn,
            workspace,
            id,
            label,
            field_type,
            options,
            default_value,
            archived,
            now,
        )
        .await?
        .ok_or(SegmentError::NotFound)
    }

    /// Drop a definition, optionally stripping every stored value with it.
    ///
    /// Both statements run in one transaction, so "the column is gone but the
    /// values are still in every lead" is not a state this can leave behind.
    /// Returns how many leads were touched — `0` when `purge_values` was false,
    /// which is the honest report of "the definition went, the data stayed".
    pub async fn delete_field(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: CustomFieldId,
        purge_values: bool,
    ) -> Result<u64, SegmentError> {
        let now = self.now();
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                let Some(row) = custom_field::find(conn, workspace, id).await? else {
                    return Ok(None);
                };
                let purged = if purge_values {
                    custom_field::purge_values(conn, workspace, &row.key, now).await?
                } else {
                    0
                };
                custom_field::delete(conn, workspace, id).await?;
                Ok(Some(purged))
            })
        })
        .await?;
        outcome.ok_or(SegmentError::NotFound)
    }

    /// How many leads carry a value for a definition's key.
    pub async fn field_value_count(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        key: &str,
    ) -> Result<i64, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(custom_field::value_count(&mut conn, workspace, key).await?)
    }

    // ── Labels ──────────────────────────────────────────────────────────────

    /// A page of labels.
    pub async fn list_labels(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        after: Option<(i32, LeadLabelId)>,
        limit: i64,
    ) -> Result<Vec<LeadLabelRow>, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead_label::list(&mut conn, workspace, after, limit).await?)
    }

    /// One label.
    pub async fn find_label(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadLabelId,
    ) -> Result<LeadLabelRow, SegmentError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        lead_label::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)
    }

    /// Create a label. `polarity` is fixed here and forever.
    pub async fn create_label(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        name: &str,
        description: Option<&str>,
        polarity: &str,
        color: Option<&str>,
        ai_auto_apply: bool,
        display_order: i32,
    ) -> Result<LeadLabelRow, SegmentError> {
        if ai_auto_apply && !describes_a_label(description) {
            return Err(SegmentError::LabelDescriptionRequired);
        }
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        Ok(lead_label::create(
            &mut conn,
            workspace,
            LeadLabelId::new(),
            name,
            description,
            polarity,
            color,
            ai_auto_apply,
            display_order,
            now,
        )
        .await?)
    }

    /// Edit a label. There is no polarity parameter, by design.
    pub async fn update_label(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadLabelId,
        name: Option<&str>,
        description: Option<&str>,
        ai_auto_apply: Option<bool>,
        color: Option<&str>,
        display_order: Option<i32>,
    ) -> Result<LeadLabelRow, SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        // Turning auto-apply on is only legal against a description — the one
        // already stored, or the one arriving in the same call. Read it on the
        // connection that will do the write, so a concurrent edit cannot land
        // between the check and the update.
        if ai_auto_apply == Some(true) {
            let current = lead_label::find(&mut conn, workspace, id)
                .await?
                .ok_or(SegmentError::NotFound)?;
            let effective = description.or(current.description.as_deref());
            if !describes_a_label(effective) {
                return Err(SegmentError::LabelDescriptionRequired);
            }
        }
        lead_label::update(
            &mut conn,
            workspace,
            id,
            name,
            description,
            ai_auto_apply,
            color,
            display_order,
            now,
        )
        .await?
        .ok_or(SegmentError::NotFound)
    }

    /// Delete a label, moving everything that referred to it first.
    ///
    /// The reassignment target is verified inside the same transaction as the
    /// move, so a label deleted concurrently cannot become the destination of
    /// ten thousand leads.
    pub async fn delete_label(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadLabelId,
        reassign_to: Option<LeadLabelId>,
    ) -> Result<Reassignment, SegmentError> {
        if reassign_to == Some(id) {
            return Err(SegmentError::BadReassignTarget);
        }
        let now = self.now();
        let outcome = scoped_transaction(self.ctx.pool(), scope, move |conn| {
            Box::pin(async move {
                if let Some(target) = reassign_to
                    && lead_label::find(conn, workspace, target).await?.is_none()
                {
                    return Ok(Err(SegmentError::BadReassignTarget));
                }
                let deletion = lead_label::delete(conn, workspace, id, reassign_to, now).await?;
                Ok(Ok(deletion))
            })
        })
        .await?;

        match outcome? {
            Deletion::NotFound => Err(SegmentError::NotFound),
            Deletion::SystemLabel => Err(SegmentError::SystemLabel),
            Deletion::Deleted {
                leads_moved,
                threads_moved,
            } => Ok(Reassignment {
                leads_moved,
                threads_moved,
                reassigned_to: reassign_to,
            }),
        }
    }

    /// Recount one label's leads.
    pub async fn refresh_label_count(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: LeadLabelId,
    ) -> Result<LeadLabelRow, SegmentError> {
        let now = self.now();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if lead_label::find(&mut conn, workspace, id).await?.is_none() {
            return Err(SegmentError::NotFound);
        }
        lead_label::refresh_count(&mut conn, workspace, id, now).await?;
        lead_label::find(&mut conn, workspace, id)
            .await?
            .ok_or(SegmentError::NotFound)
    }
}

/// What a label deletion moved.
///
/// Reported rather than swallowed: "deleted" without "and 4,102 leads are now
/// unlabelled" is the kind of silence that turns a tidy-up into an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reassignment {
    /// Leads moved off the deleted label.
    pub leads_moved: u64,
    /// Threads moved off it.
    pub threads_moved: u64,
    /// Where they went. `None` means they are now unlabelled.
    pub reassigned_to: Option<LeadLabelId>,
}

/// The canonical stored form of a parsed tree.
///
/// Serializing the *parsed* node rather than echoing the request body is the
/// whole round-trip guarantee: unknown members are dropped at parse time, so
/// what is stored is exactly what the compiler saw, and reading it back cannot
/// produce a different `CompiledFilter`.
fn canonical(node: &FilterNode) -> Result<serde_json::Value, SegmentError> {
    serde_json::to_value(node).map_err(|error| SegmentError::CorruptFilter(error.to_string()))
}

/// Whether this text is a definition the reply classifier can act on.
///
/// Counted in characters, not bytes: a ten-character description in Japanese is
/// a description, and `char_length` is what the check constraint measures too.
fn describes_a_label(description: Option<&str>) -> bool {
    description.is_some_and(|text| text.trim().chars().count() >= MIN_LABEL_DESCRIPTION)
}

/// Parse a stored filter back into a tree.
fn parse(stored: &serde_json::Value) -> Result<FilterNode, SegmentError> {
    serde_json::from_value(stored.clone())
        .map_err(|error| SegmentError::CorruptFilter(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(json: serde_json::Value) -> FilterNode {
        serde_json::from_value(json).expect("a filter tree")
    }

    /// The property the builder rests on: store, read back, recompile, and get
    /// the *same* compiled filter. `CompiledFilter` derives `PartialEq` for
    /// exactly this assertion.
    #[test]
    fn a_stored_filter_recompiles_to_the_same_compiled_filter() {
        let node = tree(serde_json::json!({
            "op": "and",
            "conditions": [
                { "field": "email_status", "op": "in", "value": ["valid", "catch_all"] },
                { "op": "or", "conditions": [
                    { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" },
                    { "field": "title", "op": "icontains", "value": "growth" } ] },
                { "field": "engagement.replied", "op": "eq", "value": false },
                { "field": "last_contacted_at", "op": "before", "value": "2026-06-01T00:00:00Z" }
            ]
        }));
        let first = segment::compile(&node).expect("compiles");

        let stored = canonical(&node).expect("serializes");
        let reparsed = parse(&stored).expect("parses");
        let second = segment::compile(&reparsed).expect("recompiles");

        assert_eq!(first, second, "a saved filter must run as the filter given");
    }

    #[test]
    fn the_canonical_form_is_a_fixed_point() {
        // Round-tripping twice changes nothing, so a segment edited and saved
        // repeatedly does not drift.
        let node = tree(serde_json::json!({
            "op": "or",
            "conditions": [
                { "field": "suppressed", "op": "eq", "value": false },
                { "field": "company_name", "op": "starts_with", "value": "Acme" }
            ]
        }));
        let once = canonical(&node).expect("serializes");
        let twice = canonical(&parse(&once).expect("parses")).expect("serializes");
        assert_eq!(once, twice);
    }

    #[test]
    fn unknown_members_are_dropped_rather_than_stored() {
        // A client that sends an extra member gets it back absent, not
        // silently persisted into a tree the compiler never saw.
        let node = tree(serde_json::json!({
            "field": "title", "op": "icontains", "value": "growth", "colour": "blue"
        }));
        let stored = canonical(&node).expect("serializes");
        assert!(stored.get("colour").is_none());
        assert_eq!(
            segment::compile(&node).expect("compiles"),
            segment::compile(&parse(&stored).expect("parses")).expect("recompiles")
        );
    }

    #[test]
    fn a_refused_filter_never_becomes_a_segment() {
        // Depth 5, one over the bound. `create` compiles before it writes, so
        // this is refused at the door rather than stored and discovered later.
        let mut node = serde_json::json!({ "field": "title", "op": "eq", "value": "x" });
        for _ in 0..5 {
            node = serde_json::json!({ "op": "and", "conditions": [node] });
        }
        let error = segment::compile(&tree(node)).expect_err("too deep");
        assert_eq!(error, FilterError::TooDeep);
    }

    #[test]
    fn a_bounded_count_labels_itself() {
        let exact = BoundedCount {
            value: 42,
            at_least: false,
        };
        assert_eq!(exact.source(), "exact");
        assert_eq!(exact.storable_source(), Some("exact"));

        let floor = BoundedCount {
            value: 50_000,
            at_least: true,
        };
        assert_eq!(floor.source(), "bounded_floor");
        assert_eq!(
            floor.storable_source(),
            None,
            "`segment_count_source_chk` has no word for a floor, so nothing is cached"
        );
    }

    #[test]
    fn the_visibilities_are_the_two_the_column_admits() {
        assert_eq!(VISIBILITIES, &["private", "workspace"]);
    }

    #[test]
    fn auto_apply_needs_a_definition_the_model_can_read() {
        assert!(!describes_a_label(None));
        assert!(!describes_a_label(Some("")));
        // Padding is not a description: the floor is on what survives trimming.
        assert!(!describes_a_label(Some("   warm   ")));
        assert!(describes_a_label(Some(
            "The reply asks for a call or a price."
        )));
    }

    #[test]
    fn the_description_floor_is_counted_in_characters_not_bytes() {
        // Ten CJK characters are thirty bytes. A byte floor would let a short
        // English description through and refuse a perfectly good Japanese one.
        assert!(describes_a_label(Some("返信は価格を尋ねている")));
    }
}
