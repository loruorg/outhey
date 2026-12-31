//! Data retention: what an instance keeps, for how long, and how it lets go.
//!
//! # The rule that shapes everything here
//!
//! **Retention drops partitions. It does not `DELETE`.**
//!
//! `design-schema.md` §7.2 partitions `event`, `message_event`,
//! `webhook_delivery`, `job_archive`, `usage_bucket`, `send_counter` and
//! `rate_bucket` by time *specifically* so that expiry is `DROP TABLE
//! <partition>` — one catalogue write, O(1), no dead tuples. A `DELETE` across
//! a year of `message_event` on a busy instance rewrites tens of millions of
//! rows, generates a dead-tuple storm that autovacuum will chase for hours
//! while the send path competes for the same I/O, and bloats every index on the
//! table. It is an outage with a `WHERE` clause. So the partition-drop path is
//! the primary one, and `row_delete` exists only for the handful of small,
//! unpartitioned tables in the catalogue.
//!
//! # The consequence nobody enjoys: a partition is shared
//!
//! One `event_p202603` holds March for *every* workspace on the instance. That
//! makes a per-workspace partition drop impossible — not difficult, impossible
//! — and it is the reason [`InstanceFloor`] exists. The instance may only drop
//! a partition once **every** workspace with rows in it has stopped being
//! entitled to that data, so the instance-wide retention for a class is the
//! **longest** retention any live workspace is entitled to, and one workspace on
//! an unlimited plan pins the class forever.
//!
//! A workspace that *shortens* its own retention below the instance floor is
//! therefore not served by dropping a partition. It is served by
//! [`RetentionService::purge_workspace`], which does bounded, batched work
//! inside that workspace's scope. That asymmetry is stated rather than hidden,
//! because a product that claims "your 30-day retention is enforced by dropping
//! partitions" while a neighbour's plan keeps the partition alive is lying.
//!
//! # What retention may never touch
//!
//! [`PROTECTED_TABLES`] is a hard deny-list checked before any statement is
//! built, and it is the load-bearing safety property of this module:
//!
//! * **`suppression_entry`, `instance_suppression_entry`, `lead_tombstone`** —
//!   because an expired lead must never become re-contactable as a *side
//!   effect* of housekeeping. Suppression outlives the data it protects, or it
//!   protects nothing.
//! * **`erasure_certificate`** — proof of an erasure has to outlive the job that
//!   performed it.
//! * **`credit_ledger`, `invoice_snapshot`, `provider_call`** — financial
//!   records (design-schema.md §7.2: "retention never touches").
//!
//! The list is enforced in code and asserted in tests, not left to the
//! catalogue, because the catalogue is data and data gets edited.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::{PgConnection, Row as _};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;

use crate::AppCtx;

/// Tables retention may never delete from, drop, or blank — whatever the
/// catalogue says.
///
/// Adding a row to `retention_class` pointing at one of these is a mistake that
/// this list turns into a recorded `skipped` run instead of data loss.
pub const PROTECTED_TABLES: &[&str] = &[
    // Suppression must outlive the data it protects. An erased or expired lead
    // that becomes re-contactable because housekeeping tidied the do-not-contact
    // list is the single worst bug this subsystem could ship.
    "suppression_entry",
    "instance_suppression_entry",
    "lead_tombstone",
    // Proof of erasure outlives the erasure.
    "erasure_certificate",
    // Money.
    "credit_ledger",
    "invoice_snapshot",
    "provider_call",
];

/// Days of retention for a workspace on the free tier.
///
/// research-pricing.md §3.1: Free 30 days, Growth 12 months, Scale 24 months,
/// Enterprise unlimited. A workspace with no entitlement row resolves to Free,
/// because a missing row means billing has never run — and on a self-hosted
/// instance `TP_BILLING_ENABLED` is false and [`plan_retention_days`] is never
/// consulted at all.
pub const FREE_RETENTION_DAYS: i32 = 30;

/// The entitlement feature that buys 12 months (research-pricing.md §4.2).
pub const FEATURE_RETENTION_12M: &str = "retention_12m";
/// The entitlement feature that buys 24 months.
pub const FEATURE_RETENTION_24M: &str = "retention_24m";
/// The entitlement feature that removes the ceiling.
pub const FEATURE_RETENTION_UNLIMITED: &str = "retention_unlimited";

/// Rows touched per statement by a `row_delete` or `bytes_only` pass.
///
/// Small enough that no single statement holds locks long enough to be felt by
/// a request, large enough that a backlog drains in a bounded number of them.
pub const PURGE_BATCH: i64 = 5_000;

/// Statements per class per run, so one enormous backlog cannot starve the
/// other classes or hold the tick past its interval.
pub const MAX_BATCHES_PER_CLASS: usize = 20;

/// What went wrong.
#[derive(Debug, thiserror::Error)]
pub enum RetentionError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The catalogue named a table retention is not allowed to touch.
    #[error("retention class `{class}` targets `{table}`, which retention may never modify")]
    ProtectedTable {
        /// The offending class.
        class: String,
        /// The table it pointed at.
        table: String,
    },
    /// The catalogue named a table or column this schema does not have.
    #[error("retention class `{class}` targets `{object}`, which does not exist in this schema")]
    MissingObject {
        /// The offending class.
        class: String,
        /// What was missing.
        object: String,
    },
    /// No such class.
    #[error("`{0}` is not a retention class")]
    UnknownClass(String),
}

impl RetentionError {
    /// The stable code recorded for this failure.
    ///
    /// One code for every operator-facing sink — `retention_run.error`,
    /// `scheduler_tick.last_error` and `job.last_error` — so "which retention
    /// class is failing, and is it the database or the catalogue" is the same
    /// question in all three places.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Db(_) => "database_error",
            Self::ProtectedTable { .. } | Self::MissingObject { .. } | Self::UnknownClass(_) => {
                "retention_refused"
            }
        }
    }

    /// The operator-facing text recorded alongside [`Self::code`].
    ///
    /// **Not `self.to_string()`.** `Self::Db`'s own `Display` is the fixed
    /// string `"database error"`, which shadows the one thing worth reading;
    /// the value that knows the SQLSTATE is the [`DbError`] inside it. Every
    /// sink that used to call `to_string()` on this type went through that
    /// shadow, which is why three different sinks all recorded the same five
    /// bytes for every possible database failure.
    #[must_use]
    pub fn operator_message(&self) -> String {
        match self {
            Self::Db(inner) => inner.to_string(),
            other => other.to_string(),
        }
    }
}

/// One row of the published retention catalogue.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RetentionClass {
    /// Stable key, e.g. `message_event`.
    pub key: String,
    /// Operator-facing description.
    pub description: String,
    /// Instance default in days. `None` means keep forever.
    pub default_days: Option<i32>,
    /// The physical table acted on.
    pub target_table: String,
    /// `partition_drop` | `row_delete` | `bytes_only`.
    pub method: String,
    /// The floor a workspace may not go below.
    pub min_days: i32,
    /// Whether a workspace may shorten it at all.
    pub tenant_editable: bool,
    /// For `bytes_only`: the column blanked.
    pub payload_column: Option<String>,
    /// The column a cutoff compares against.
    pub time_column: Option<String>,
    /// Set to `now()` alongside the payload, so "purged" stays distinguishable
    /// from "never captured".
    pub purged_at_column: Option<String>,
    /// Rows with this column set survive when the workspace pins incident
    /// evidence.
    pub pin_column: Option<String>,
}

impl RetentionClass {
    /// Is the target on the deny-list?
    #[must_use]
    pub fn targets_protected_table(&self) -> bool {
        PROTECTED_TABLES.contains(&self.target_table.as_str())
    }
}

/// A workspace's chosen override for one class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspacePolicy {
    /// The workspace's chosen days. `None` means "no override".
    pub retain_days: Option<i32>,
    /// Whether the workspace asked for incident-referenced rows to survive.
    pub pin_incident_referenced: bool,
}

impl Default for WorkspacePolicy {
    fn default() -> Self {
        Self {
            retain_days: None,
            pin_incident_referenced: true,
        }
    }
}

/// How long a workspace's data of one class is kept, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EffectiveRetention {
    /// The number of days. `None` means unlimited — never expire.
    pub days: Option<i32>,
    /// Which input decided it, so the settings screen can say "your plan" or
    /// "your setting" rather than showing a number with no provenance.
    pub decided_by: RetentionSource,
}

/// Which input won.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionSource {
    /// The plan's ceiling was the binding constraint.
    Plan,
    /// The workspace asked for something shorter.
    WorkspacePolicy,
    /// The catalogue default applied.
    ClassDefault,
    /// The class floor stopped a shorter request.
    ClassMinimum,
}

/// Resolve the plan ceiling for one workspace from its entitlement features.
///
/// `None` is unlimited. Deliberately total: an unknown feature set, or none at
/// all, resolves to the Free ceiling *only when billing is on*. The caller
/// decides that; see [`RetentionService::effective`].
#[must_use]
pub fn plan_retention_days(features: &[String]) -> Option<i32> {
    if features.iter().any(|f| f == FEATURE_RETENTION_UNLIMITED) {
        return None;
    }
    if features.iter().any(|f| f == FEATURE_RETENTION_24M) {
        return Some(730);
    }
    if features.iter().any(|f| f == FEATURE_RETENTION_12M) {
        return Some(365);
    }
    Some(FREE_RETENTION_DAYS)
}

/// Combine a plan ceiling, a workspace override and the class rules.
///
/// The rules, in order:
///
/// 1. A workspace may only ever ask for something **shorter**. Asking for
///    longer than the plan allows is not an error and is not honoured — it is
///    silently clamped, because the alternative is a settings screen that
///    rejects a number the operator is entitled to want.
/// 2. A class with `tenant_editable = false` ignores the override entirely.
///    `idempotency_key` at one day is a correctness property of the API, not a
///    preference.
/// 3. `min_days` is a floor. Nothing goes below it, ever.
#[must_use]
pub fn resolve(
    class: &RetentionClass,
    plan_days: Option<i32>,
    policy: WorkspacePolicy,
) -> EffectiveRetention {
    let ceiling = match (plan_days, class.default_days) {
        // Both bound it: the shorter wins.
        (Some(plan), Some(default)) => Some((plan.min(default), decided(plan, default))),
        (Some(plan), None) => Some((plan, RetentionSource::Plan)),
        (None, Some(default)) => Some((default, RetentionSource::ClassDefault)),
        (None, None) => None,
    };

    let requested = if class.tenant_editable {
        policy.retain_days
    } else {
        None
    };

    let (days, source) = match (ceiling, requested) {
        (None, None) => {
            return EffectiveRetention {
                days: None,
                decided_by: RetentionSource::Plan,
            };
        }
        (None, Some(days)) => (days, RetentionSource::WorkspacePolicy),
        (Some((ceiling, source)), None) => (ceiling, source),
        (Some((ceiling, source)), Some(days)) => {
            if days < ceiling {
                (days, RetentionSource::WorkspacePolicy)
            } else {
                (ceiling, source)
            }
        }
    };

    if days < class.min_days {
        return EffectiveRetention {
            days: Some(class.min_days),
            decided_by: RetentionSource::ClassMinimum,
        };
    }
    EffectiveRetention {
        days: Some(days),
        decided_by: source,
    }
}

const fn decided(plan: i32, default: i32) -> RetentionSource {
    if plan <= default {
        RetentionSource::Plan
    } else {
        RetentionSource::ClassDefault
    }
}

/// The most days [`resolve`] can ever return for a class, whatever the estate
/// holds — and therefore a floor that is always safe to prune at.
///
/// `resolve` clamps every workspace to `min(plan, default_days)` and then
/// raises anything below `min_days`, so no workspace can resolve above
/// `max(default_days, min_days)`; a class with no `default_days` is unbounded,
/// which is the top of the lattice and means "never drop". That makes this an
/// **upper bound on the instance maximum**, which is the property the fallback
/// below depends on: too long costs disk, too short costs somebody their data.
///
/// The `max` with `min_days` is defensive rather than active. Measured against
/// the shipped catalogue on 2026-08-11, every one of the twelve classes with a
/// `default_days` has `min_days <= default_days` (the closest is
/// `usage_bucket`, 400 against 420), so this returns `default_days` unchanged
/// today. It is written this way so that a future catalogue row with the two
/// transposed cannot make the fallback prune below its own floor.
#[must_use]
pub fn catalogue_ceiling(class: &RetentionClass) -> Option<i32> {
    class.default_days.map(|days| days.max(class.min_days))
}

/// Which reading produced an [`InstanceFloor`].
///
/// Reported rather than inferred, because "365 because a tenant is entitled to
/// it" and "365 because the estate could not be read and the catalogue says so"
/// are the same number for two entirely different reasons, and an operator
/// looking at a partition that did not go away needs to be told which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FloorBasis {
    /// Every live workspace was read and this is their maximum.
    Estate,
    /// `TP_BILLING_ENABLED` is off: there is no plan and no ceiling, so the
    /// catalogue is the instance's own housekeeping choice.
    BillingDisabled,
    /// There are no live workspaces to be entitled to anything.
    EmptyEstate,
    /// The estate is larger than [`MAX_FLOOR_WORKSPACES`], so it was not read
    /// and [`catalogue_ceiling`] stood instead of a partial maximum.
    EstateTooLarge,
}

/// The instance-wide retention for one class: the **longest** any live
/// workspace is entitled to.
///
/// This is what a partition drop must respect, and the reason it is a maximum
/// and not a minimum is worth restating: a partition is shared, so dropping it
/// destroys every workspace's rows in that range at once. Taking the maximum
/// means one Scale workspace keeps March alive for the whole instance. That
/// costs disk. The alternative costs somebody their data, which is not a
/// trade this product makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InstanceFloor {
    /// Days, or `None` for "some workspace is unlimited; never drop".
    pub days: Option<i32>,
    /// How many workspaces were considered.
    pub workspaces: i64,
    /// Where the number came from.
    pub basis: FloorBasis,
}

impl InstanceFloor {
    /// The floor implied by a set of per-workspace resolutions.
    ///
    /// **The caller must pass every live workspace.** A maximum over a subset
    /// is a lower bound on the real one, and this type is consumed by a
    /// partition drop — see [`Estate`], which is the only thing in this tree
    /// that may build the slice.
    #[must_use]
    pub fn from_effective(effective: &[EffectiveRetention]) -> Self {
        let workspaces = i64::try_from(effective.len()).unwrap_or(i64::MAX);
        if effective.is_empty() {
            // No workspaces at all: nothing is entitled to anything, so the
            // catalogue default is the only input left. The caller supplies it.
            return Self {
                days: None,
                workspaces: 0,
                basis: FloorBasis::EmptyEstate,
            };
        }
        if effective.iter().any(|e| e.days.is_none()) {
            return Self {
                days: None,
                workspaces,
                basis: FloorBasis::Estate,
            };
        }
        Self {
            days: effective.iter().filter_map(|e| e.days).max(),
            workspaces,
            basis: FloorBasis::Estate,
        }
    }

    /// The floor the catalogue alone implies, for the readings that could not
    /// use the estate.
    #[must_use]
    pub fn from_catalogue(class: &RetentionClass, basis: FloorBasis) -> Self {
        Self {
            days: catalogue_ceiling(class),
            workspaces: 0,
            basis,
        }
    }
}

/// How many live workspaces the instance floor will read before it refuses to
/// compute one from the estate at all.
///
/// [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`], deliberately, because this
/// descent costs the same order as one sweep page and the instance already
/// budgets that much per tick. It is a **refusal threshold, not a page**: past
/// it the floor falls back to [`catalogue_ceiling`] rather than being computed
/// from the workspaces that happened to be read first.
pub const MAX_FLOOR_WORKSPACES: i64 = tp_db::repo::sweep::WORKSPACES_PER_SWEEP;

/// One live workspace's retention inputs, read where row-level security admits
/// them.
#[derive(Debug, Clone)]
struct EstateRow {
    workspace: WorkspaceId,
    /// The plan ceiling from `entitlement.features`. `None` is unlimited.
    plan_days: Option<i32>,
    /// This workspace's overrides, by class key.
    policies: Vec<(String, WorkspacePolicy)>,
}

/// Why the estate reads the way it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EstateBasis {
    /// `TP_BILLING_ENABLED` is off, so nothing was read: a self-hosted instance
    /// is unlimited by construction and [`plan_retention_days`] is never
    /// consulted.
    BillingDisabled,
    /// Every live workspace was read.
    Complete,
    /// The estate is larger than [`MAX_FLOOR_WORKSPACES`] and **nothing was
    /// kept**. Not "the first five thousand": see [`RetentionService::estate`].
    TooLarge,
}

/// The estate, as the instance floor was able to read it.
///
/// # Why this type exists, and why it holds either everything or nothing
///
/// `entitlement` is a tenant table whose only policy is
/// `workspace_id = tp_current_workspace()`. Under `WorkspaceScope::system()` —
/// no workspace — that predicate is `null`, so the application role sees no
/// entitlement row at all. The read this replaced was a `LEFT JOIN` from
/// `workspace` onto `entitlement`, and a `LEFT JOIN` does not turn invisibility
/// into a zero: it turns it into a **default**. Every workspace came back with
/// `features = '{}'`, [`plan_retention_days`] read that as the Free tier, and
/// the instance floor for every class collapsed to
/// [`FREE_RETENTION_DAYS`] — 30 days — while the tick returned `Ok`. A tenant
/// on `retention_unlimited` would have been pruned to thirty days, silently and
/// irreversibly. Measured on a clean database built by `tp_db::migrate::run`
/// (103 migrations, schema 207), 2026-08-11: on the same seeded row, the owner
/// reads `{retention_12m}` and resolves 365, and `outhey_rls_probe` — a
/// non-superuser member of `outhey_app` — reads `{}` and resolves 30. The
/// same role reads `{retention_12m}` once `app.workspace_id` is set, which is
/// the descent below.
///
/// The repair is the per-workspace descent every other instance-wide sweep in
/// this tree now uses: enumerate `workspace` (which carries a SELECT-only
/// `tp_is_system()` arm) under the bare system scope, then re-enter each
/// workspace under `WorkspaceScope::system_for` and read `entitlement` there,
/// where the ordinary tenant policy admits it. `entitlement` stays unreadable
/// from a bare system scope, which is the point: a `tp_is_system()` arm on it
/// would let every system-scoped connection in the process read every tenant's
/// plan.
///
/// # The awkward part: a maximum is not per-workspace work
///
/// Every other descent in this tree *acts* on each workspace, so a page is
/// progress. The instance floor does not: it is a maximum over the estate, and
/// **a maximum over one page is a lower bound on the real one**. Acting on a
/// lower bound here is a partition drop that destroys the unread half of the
/// estate's data. So this type refuses to hold a partial estate — the choice
/// made deliberately, out of the three available:
///
/// * *Accumulate across a full rotation before acting.* Correct, and it needs a
///   persisted per-class accumulator, a second cursor that must not collide
///   with `retention_prune`'s own, and a rule for what happens mid-rotation. It
///   also stops pruning entirely until the first rotation completes.
/// * **Fall back to a bound that needs no estate at all.** Taken.
///   [`catalogue_ceiling`] is provably `>=` the estate maximum for every class,
///   so using it can only keep data longer than necessary — never shorter. It
///   is also *exactly* what this instance already does when billing is off, so
///   the fallback is a behaviour the product already ships rather than a new
///   one, and pruning does not stop.
/// * *Give `entitlement` another route through RLS.* Rejected: every version of
///   it widens what a system-scoped connection may read.
///
/// The cost of the choice, stated plainly: on an instance with more than
/// [`MAX_FLOOR_WORKSPACES`] live workspaces, partitions are kept for the
/// catalogue's own retention rather than for the shortest span the estate would
/// have allowed. That is disk, and it is visible — [`FloorBasis::EstateTooLarge`]
/// says so on every floor it produces.
#[derive(Debug, Clone)]
pub struct Estate {
    rows: Vec<EstateRow>,
    basis: EstateBasis,
}

impl Estate {
    /// How the estate read.
    #[must_use]
    pub const fn basis(&self) -> EstateBasis {
        self.basis
    }

    /// How many live workspaces were read. Zero for every basis but
    /// [`EstateBasis::Complete`].
    #[must_use]
    pub fn workspaces(&self) -> i64 {
        i64::try_from(self.rows.len()).unwrap_or(i64::MAX)
    }

    /// What one workspace contributes to the floor for one class.
    ///
    /// `None` means the workspace is not in this reading — it was deleted, or
    /// the estate was never read. Exposed because "the floor is 365" is not an
    /// answer an operator can act on and "the floor is 365 because *this*
    /// workspace is entitled to 365" is, and because it is the exact number
    /// `tests/rls_system_scope.rs` compares between the owner and the
    /// application role.
    #[must_use]
    pub fn resolved_for(
        &self,
        workspace: WorkspaceId,
        class: &RetentionClass,
    ) -> Option<EffectiveRetention> {
        self.rows
            .iter()
            .find(|row| row.workspace == workspace)
            .map(|row| resolve(class, row.plan_days, row.policy_for(&class.key)))
    }

    /// The instance-wide floor for one class. Pure: the reading already
    /// happened.
    #[must_use]
    pub fn floor_for(&self, class: &RetentionClass) -> InstanceFloor {
        match self.basis {
            EstateBasis::BillingDisabled => {
                InstanceFloor::from_catalogue(class, FloorBasis::BillingDisabled)
            }
            EstateBasis::TooLarge => {
                InstanceFloor::from_catalogue(class, FloorBasis::EstateTooLarge)
            }
            EstateBasis::Complete => {
                if self.rows.is_empty() {
                    return InstanceFloor::from_catalogue(class, FloorBasis::EmptyEstate);
                }
                let effective: Vec<EffectiveRetention> = self
                    .rows
                    .iter()
                    .map(|row| resolve(class, row.plan_days, row.policy_for(&class.key)))
                    .collect();
                let floor = InstanceFloor::from_effective(&effective);
                if floor.days.is_none() {
                    return floor;
                }
                // The estate maximum can only be shorter than the catalogue
                // ceiling, never longer; if it somehow were, the ceiling wins,
                // because that is the number every other reading here uses.
                InstanceFloor {
                    days: match (floor.days, catalogue_ceiling(class)) {
                        (Some(estate), Some(ceiling)) => Some(estate.min(ceiling)),
                        (days, None) => days,
                        (None, Some(_)) => None,
                    },
                    ..floor
                }
            }
        }
    }
}

impl EstateRow {
    fn policy_for(&self, class: &str) -> WorkspacePolicy {
        self.policies
            .iter()
            .find(|(key, _)| key == class)
            .map_or_else(WorkspacePolicy::default, |(_, policy)| *policy)
    }
}

/// What one class's pass did. Written to `retention_run`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClassReport {
    /// The class.
    pub class: String,
    /// Rows removed by a `row_delete`.
    pub rows_deleted: i64,
    /// Partitions removed by a `partition_drop`.
    pub partitions_dropped: i32,
    /// Rows whose payload was blanked by a `bytes_only`.
    pub rows_blanked: i64,
    /// Rows left alone because they are incident evidence.
    pub rows_pinned: i64,
    /// Set when nothing was attempted, with the reason.
    pub skipped: Option<String>,
}

/// A whole sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SweepReport {
    /// One entry per class considered.
    pub classes: Vec<ClassReport>,
}

impl SweepReport {
    /// Total partitions dropped across the sweep.
    #[must_use]
    pub fn partitions_dropped(&self) -> i32 {
        self.classes.iter().map(|c| c.partitions_dropped).sum()
    }

    /// Total rows removed across the sweep.
    #[must_use]
    pub fn rows_deleted(&self) -> i64 {
        self.classes.iter().map(|c| c.rows_deleted).sum()
    }

    /// Classes that did nothing, and why.
    #[must_use]
    pub fn skipped(&self) -> Vec<(&str, &str)> {
        self.classes
            .iter()
            .filter_map(|c| c.skipped.as_deref().map(|why| (c.class.as_str(), why)))
            .collect()
    }
}

/// Reads the catalogue, resolves policy, and performs the pass.
#[derive(Debug, Clone)]
pub struct RetentionService {
    ctx: AppCtx,
}

impl RetentionService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The published catalogue.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn classes(&self) -> Result<Vec<RetentionClass>, RetentionError> {
        let scope = WorkspaceScope::system();
        let rows = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            Box::pin(async move { load_classes(conn).await })
        })
        .await?;
        Ok(rows)
    }

    /// One workspace's effective retention for every class.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn effective(
        &self,
        workspace: WorkspaceId,
    ) -> Result<Vec<(RetentionClass, EffectiveRetention)>, RetentionError> {
        let billing_enabled = self.ctx.billing_enabled();
        let scope = WorkspaceScope::system_for(workspace);
        let resolved = scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            Box::pin(async move {
                let classes = load_classes(conn).await?;
                // A self-hosted instance is unlimited by construction: no
                // Stripe, no plan, no ceiling. Reading `entitlement` there
                // would find the seeded `self_hosted` row with every limit
                // NULL anyway, but not asking is clearer than asking and
                // ignoring the answer.
                let plan_days = if billing_enabled {
                    plan_retention_days(&load_features(conn, workspace).await?)
                } else {
                    None
                };
                let policies = load_policies(conn, workspace).await?;
                Ok(classes
                    .into_iter()
                    .map(|class| {
                        let policy = policies
                            .iter()
                            .find(|(key, _)| *key == class.key)
                            .map_or_else(WorkspacePolicy::default, |(_, policy)| *policy);
                        let effective = resolve(&class, plan_days, policy);
                        (class, effective)
                    })
                    .collect::<Vec<_>>())
            })
        })
        .await?;
        Ok(resolved)
    }

    /// Read the whole estate's retention inputs, or refuse to read any of it.
    ///
    /// One [`Estate`] serves every class, which is also why this is a separate
    /// call: the sweep resolves fourteen classes and must not descend fourteen
    /// times. See [`Estate`] for what the two answers mean and why there is no
    /// third.
    ///
    /// # Cost
    ///
    /// One indexed page read per [`tp_db::repo::sweep::WORKSPACES_PER_SWEEP`]
    /// workspaces to enumerate the estate, then **one short transaction per
    /// workspace** — the same two reads [`Self::effective`] makes, under the
    /// same `system_for` scope, because that is the only scope row-level
    /// security admits them under. Paid once per `retention_prune` tick
    /// (hourly), and only when billing is on.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn estate(&self) -> Result<Estate, RetentionError> {
        if !self.ctx.billing_enabled() {
            // A self-hosted instance is unlimited by construction: no Stripe,
            // no plan, no ceiling. Reading `entitlement` there would find the
            // seeded `self_hosted` row with every limit NULL anyway, but not
            // asking is clearer than asking and ignoring the answer.
            return Ok(Estate {
                rows: Vec::new(),
                basis: EstateBasis::BillingDisabled,
            });
        }

        let system = WorkspaceScope::system();
        let enumerated = {
            let mut conn = system.acquire(self.ctx.pool()).await?;
            tp_db::repo::sweep::whole_estate(&mut conn, MAX_FLOOR_WORKSPACES).await?
        };
        let ids = match enumerated {
            tp_db::repo::sweep::WholeEstate::LargerThan(ceiling) => {
                tracing::warn!(
                    ceiling,
                    "the instance retention floor fell back to the retention catalogue: the \
                     estate is larger than the descent ceiling, and a maximum over part of it \
                     would prune data the rest is entitled to"
                );
                return Ok(Estate {
                    rows: Vec::new(),
                    basis: EstateBasis::TooLarge,
                });
            }
            tp_db::repo::sweep::WholeEstate::All(ids) => ids,
        };

        let mut rows = Vec::with_capacity(ids.len());
        for workspace in ids {
            // The descent. `entitlement` has no `tp_is_system()` arm and must
            // not grow one; inside the workspace's own scope the ordinary
            // tenant policy admits the row, which is all this needs.
            let scope = WorkspaceScope::system_for(workspace);
            let row = scoped_transaction(self.ctx.pool(), &scope, move |conn| {
                Box::pin(async move {
                    let features = load_features(conn, workspace).await?;
                    let policies = load_policies(conn, workspace).await?;
                    Ok((features, policies))
                })
            })
            .await?;
            rows.push(EstateRow {
                workspace,
                plan_days: plan_retention_days(&row.0),
                policies: row.1,
            });
        }
        Ok(Estate {
            rows,
            basis: EstateBasis::Complete,
        })
    }

    /// The instance-wide floor for one class, over every live workspace.
    ///
    /// A convenience for callers that want exactly one class. The sweep reads
    /// [`Self::estate`] once and calls [`Estate::floor_for`] per class instead;
    /// this would otherwise descend the whole estate fourteen times an hour.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn instance_floor(
        &self,
        class: &RetentionClass,
    ) -> Result<InstanceFloor, RetentionError> {
        Ok(self.estate().await?.floor_for(class))
    }

    /// Drop every expired partition of a `partition_drop` class.
    ///
    /// Implemented by writing the resolved floor into `partition_registry` and
    /// calling `tp_maintain_partitions()`, rather than by issuing `DROP TABLE`
    /// from Rust. Three reasons, and the third is the real one:
    ///
    /// 1. The suffix comparison that makes retention chronological
    ///    (`<parent>_pYYYYMM`, zero-padded, compared lexicographically) already
    ///    lives in that function and must not be reimplemented anywhere else —
    ///    design-schema.md §4 R-13 is the record of what happens when the
    ///    convention and the comparison drift apart.
    /// 2. The same call creates the *runway ahead*, so retention and partition
    ///    creation cannot get out of step.
    /// 3. Rust never composes a `DROP TABLE` with an interpolated identifier.
    ///
    /// # Errors
    ///
    /// Any database failure. A class whose target is on [`PROTECTED_TABLES`] is
    /// refused before any statement runs.
    ///
    /// The floor is a parameter rather than something this reads for itself, so
    /// that the caller has to have obtained an [`Estate`] — and so that one
    /// estate reading serves every class rather than one per class. It is also
    /// the only value this function will prune at: there is deliberately no
    /// path here that computes a floor from a partial estate.
    pub async fn drop_expired_partitions(
        &self,
        class: &RetentionClass,
        floor: InstanceFloor,
    ) -> Result<ClassReport, RetentionError> {
        let mut report = ClassReport {
            class: class.key.clone(),
            ..ClassReport::default()
        };
        if class.method != "partition_drop" {
            report.skipped = Some("not a partition_drop class".to_owned());
            return Ok(report);
        }
        if class.targets_protected_table() {
            return Err(RetentionError::ProtectedTable {
                class: class.key.clone(),
                table: class.target_table.clone(),
            });
        }

        let scope = WorkspaceScope::system();
        let table = class.target_table.clone();
        let now = self.ctx.now();

        let dropped = scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let table = table.clone();
            Box::pin(async move {
                // The registry row is the only place a retention length is
                // written; the maintenance function reads it. `interval_kind`
                // tells us how to convert days into intervals, and a class whose
                // parent is not registered is a schema gap, not a silent no-op.
                let registered: Option<(String,)> = sqlx::query_as(
                    "select interval_kind from partition_registry where table_name = $1",
                )
                .bind(&table)
                .fetch_optional(&mut *conn)
                .await?;
                let Some((interval_kind,)) = registered else {
                    return Ok(None);
                };

                let retain_intervals = floor.days.map(|days| intervals_for(&interval_kind, days));
                sqlx::query(
                    "update partition_registry set retain_intervals = $2 where table_name = $1",
                )
                .bind(&table)
                .bind(retain_intervals)
                .execute(&mut *conn)
                .await?;

                // `failed` is read as well as `dropped`. Since 0209 the
                // maintenance function isolates each registered table and
                // reports a failure instead of aborting the whole registry
                // (task #83) — which means a partition this class was supposed
                // to drop can now silently not be dropped. Reading only
                // `dropped` would turn the outage that fix removed into a
                // clean-looking `retention_run` row saying nothing happened,
                // which is the shape of defect this module already has form
                // for.
                let actions: Vec<(String, String)> = sqlx::query_as(
                    "select action, partition_name from tp_maintain_partitions($1) \
                      where parent = $2 and action in ('dropped', 'failed')",
                )
                .bind(now)
                .bind(&table)
                .fetch_all(&mut *conn)
                .await?;
                let dropped = actions.iter().filter(|(a, _)| a == "dropped").count();
                let failed: Vec<String> = actions
                    .iter()
                    .filter(|(a, _)| a == "failed")
                    .map(|(_, partition)| partition.clone())
                    .collect();
                Ok(Some((i32::try_from(dropped).unwrap_or(i32::MAX), failed)))
            })
        })
        .await?;

        match dropped {
            None => {
                report.skipped = Some(format!("`{}` has no partition_registry row", class.key));
            }
            Some((count, failed)) if !failed.is_empty() => {
                report.partitions_dropped = count;
                // Loud, and recorded: this string lands in `retention_run.error`
                // as well as the log, so "why is this table still growing" is a
                // query and not an archaeology exercise.
                tracing::error!(
                    class = %class.key,
                    table = %class.target_table,
                    partitions = ?failed,
                    "partition maintenance failed for this table; its data is not being pruned. \
                     The usual cause is a row in the table's DEFAULT partition inside the range \
                     of a partition that now needs creating — see the Postgres server log for \
                     the SQLSTATE."
                );
                report.skipped = Some(format!(
                    "partition maintenance failed for `{}` on {} partition(s): {}",
                    class.target_table,
                    failed.len(),
                    failed.join(", ")
                ));
            }
            Some((count, _)) => report.partitions_dropped = count,
        }
        Ok(report)
    }

    /// Bounded per-workspace pruning for classes a partition drop cannot serve.
    ///
    /// This is the path a workspace's *own* shorter retention takes, and every
    /// statement is bounded: at most [`PURGE_BATCH`] rows, at most
    /// [`MAX_BATCHES_PER_CLASS`] statements. An unbounded `DELETE` is the thing
    /// this module exists to avoid; reintroducing one here for the "small"
    /// tables would be the same mistake at a smaller scale.
    ///
    /// # Errors
    ///
    /// Any database failure. A protected table, or a catalogue row naming a
    /// column this schema does not have, is refused before any statement runs.
    pub async fn purge_workspace(
        &self,
        workspace: WorkspaceId,
        class: &RetentionClass,
        effective: EffectiveRetention,
    ) -> Result<ClassReport, RetentionError> {
        let mut report = ClassReport {
            class: class.key.clone(),
            ..ClassReport::default()
        };
        if class.targets_protected_table() {
            return Err(RetentionError::ProtectedTable {
                class: class.key.clone(),
                table: class.target_table.clone(),
            });
        }
        let Some(days) = effective.days else {
            report.skipped = Some("unlimited retention".to_owned());
            return Ok(report);
        };
        let Some(time_column) = class.time_column.clone() else {
            report.skipped = Some("the catalogue names no time column".to_owned());
            return Ok(report);
        };
        let cutoff = self.ctx.now() - Duration::days(i64::from(days));

        let scope = WorkspaceScope::system_for(workspace);
        let class = class.clone();
        let outcome = scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let class = class.clone();
            let time_column = time_column.clone();
            Box::pin(async move {
                let Some(shape) = TableShape::load(conn, &class.target_table).await? else {
                    return Ok(Purged::Skipped(
                        "the target table does not exist".to_owned(),
                    ));
                };
                if !shape.has_column(&time_column) {
                    return Ok(Purged::Skipped(format!(
                        "`{}` has no `{time_column}` column",
                        class.target_table
                    )));
                }
                if !shape.has_column("workspace_id") {
                    // Without a workspace column there is no way to keep the
                    // statement inside one tenant, and a cross-tenant DELETE is
                    // not something this function will improvise.
                    return Ok(Purged::Skipped(format!(
                        "`{}` is not workspace-scoped; it is instance-wide work",
                        class.target_table
                    )));
                }
                match class.method.as_str() {
                    "row_delete" => {
                        delete_rows(conn, &class, &shape, &time_column, cutoff, workspace).await
                    }
                    "bytes_only" => {
                        blank_payload(conn, &class, &shape, &time_column, cutoff, workspace).await
                    }
                    // A partition drop is instance-wide by construction; asking
                    // for it per workspace is a caller error, reported rather
                    // than quietly doing something else.
                    other => Ok(Purged::Skipped(format!(
                        "method `{other}` is not per-workspace work"
                    ))),
                }
            })
        })
        .await?;

        match outcome {
            Purged::Skipped(why) => report.skipped = Some(why),
            Purged::Deleted { rows, pinned } => {
                report.rows_deleted = rows;
                report.rows_pinned = pinned;
            }
            Purged::Blanked { rows, pinned } => {
                report.rows_blanked = rows;
                report.rows_pinned = pinned;
            }
        }
        Ok(report)
    }

    /// Record a run in `retention_run`, so "what did retention do last night"
    /// is a query.
    ///
    /// # Errors
    ///
    /// Any database failure.
    pub async fn record_run(
        &self,
        workspace: Option<WorkspaceId>,
        report: &ClassReport,
        cutoff: DateTime<Utc>,
        started_at: DateTime<Utc>,
    ) -> Result<(), RetentionError> {
        let scope = workspace.map_or_else(WorkspaceScope::system, WorkspaceScope::system_for);
        let now = self.ctx.now();
        let report = report.clone();
        scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let report = report.clone();
            Box::pin(async move {
                let status = if report.skipped.is_some() {
                    "skipped"
                } else {
                    "succeeded"
                };
                let error = report
                    .skipped
                    .as_ref()
                    .map(|why| serde_json::json!({ "code": "retention_skipped", "message": why }));
                sqlx::query(
                    "insert into retention_run \
                         (id, workspace_id, class, started_at, finished_at, status, cutoff, \
                          rows_deleted, partitions_dropped, bytes_freed, rows_pinned, error) \
                     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,0,$10,$11)",
                )
                .bind(uuid::Uuid::now_v7())
                .bind(workspace.map(|id| id.as_uuid()))
                .bind(&report.class)
                .bind(started_at)
                .bind(now)
                .bind(status)
                .bind(cutoff)
                .bind(report.rows_deleted.saturating_add(report.rows_blanked))
                .bind(report.partitions_dropped)
                .bind(report.rows_pinned)
                .bind(error)
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Record a *failed* pass in `retention_run`, so which class failed and why
    /// is a query rather than a log-file hunt.
    ///
    /// # Why this is a separate method and not a third branch of `record_run`
    ///
    /// [`Self::record_run`] takes a [`ClassReport`], and a `ClassReport` is
    /// what a pass produces when it *finishes*. A failed pass has no report —
    /// it has an error — and giving `ClassReport` an error field would mean
    /// every caller that builds one has to decide what to put in it. So the
    /// failed path gets its own writer, and `'failed'` — the status
    /// `0144_retention.sql`'s CHECK has permitted since it was written and
    /// which had no producer anywhere in this tree — finally has exactly one.
    ///
    /// # Ordering: this must not run inside the transaction that just died
    ///
    /// The caller's failure usually *is* an aborted transaction (`57014` and
    /// `40001` both leave one), and any statement sent on that connection
    /// before it is rolled back fails with `25P02`. It is safe here because
    /// [`scoped_transaction`] rolls its transaction back before returning
    /// `Err`, and this method then opens a *new* transaction on a connection
    /// taken fresh from the pool. That is a property of the caller's plumbing
    /// rather than of this method, so it is asserted, not assumed: a failing
    /// sweep that records nothing would be indistinguishable from the hole this
    /// closes.
    ///
    /// # Errors, deliberately absent
    ///
    /// Returns nothing. The failure this records is the one the caller must
    /// propagate — a retryable `40001` reaching the queue's retry loop is the
    /// entire point of 0210 — and a bookkeeping write that also failed must not
    /// replace it with a different error. It is logged instead.
    pub async fn record_failure(
        &self,
        workspace: Option<WorkspaceId>,
        class: &str,
        error: &RetentionError,
        cutoff: DateTime<Utc>,
        started_at: DateTime<Utc>,
    ) {
        let scope = workspace.map_or_else(WorkspaceScope::system, WorkspaceScope::system_for);
        let now = self.ctx.now();
        let blob = serde_json::json!({
            "code": error.code(),
            "message": error.operator_message(),
        });
        let class = class.to_owned();
        let written = {
            let class = class.clone();
            scoped_transaction(self.ctx.pool(), &scope, move |conn| {
                let class = class.clone();
                let blob = blob.clone();
                Box::pin(async move {
                    sqlx::query(
                        "insert into retention_run \
                             (id, workspace_id, class, started_at, finished_at, status, cutoff, \
                              error) \
                         values ($1,$2,$3,$4,$5,'failed',$6,$7)",
                    )
                    .bind(uuid::Uuid::now_v7())
                    .bind(workspace.map(|id| id.as_uuid()))
                    .bind(&class)
                    .bind(started_at)
                    .bind(now)
                    .bind(cutoff)
                    .bind(blob)
                    .execute(&mut *conn)
                    .await?;
                    Ok(())
                })
            })
            .await
        };
        if let Err(recording) = written {
            // Reachable for real: `retention_run.class` is a foreign key onto
            // `retention_class(key)`, so a class deleted from the catalogue
            // between the pass and this write cannot be recorded — and if the
            // database is the thing that is broken, this write is broken too.
            // The original failure is still on its way to the caller.
            tracing::error!(
                class = %class,
                recording_error = %recording,
                original_error = %error.operator_message(),
                "a retention pass failed and the failure could not be recorded in \
                 retention_run"
            );
        }
    }
}

/// The outcome of one bounded pass.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Purged {
    /// Nothing was attempted, and why.
    Skipped(String),
    /// Rows removed.
    Deleted {
        /// How many.
        rows: i64,
        /// How many were left alone as incident evidence.
        pinned: i64,
    },
    /// Payloads blanked.
    Blanked {
        /// How many.
        rows: i64,
        /// How many were left alone as incident evidence.
        pinned: i64,
    },
}

/// The columns a table actually has, read from the catalogue.
///
/// Every identifier this module interpolates into SQL is checked against one of
/// these first. `format!("delete from {table}")` with a value that came out of
/// a database row is only safe because the value was matched against
/// `information_schema` a statement earlier — and that check is here, in one
/// place, rather than repeated at each call site where it could be forgotten.
#[derive(Debug, Clone)]
struct TableShape {
    table: String,
    columns: BTreeSet<String>,
    not_null: BTreeSet<String>,
    types: Vec<(String, String)>,
}

impl TableShape {
    async fn load(conn: &mut PgConnection, table: &str) -> Result<Option<Self>, DbError> {
        // A table name that is not a bare lowercase identifier never reaches the
        // catalogue query, let alone a statement.
        if !is_plain_identifier(table) {
            return Ok(None);
        }
        let rows = sqlx::query(
            "select column_name, is_nullable, data_type \
               from information_schema.columns \
              where table_schema = 'public' and table_name = $1",
        )
        .bind(table)
        .fetch_all(&mut *conn)
        .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut columns = BTreeSet::new();
        let mut not_null = BTreeSet::new();
        let mut types = Vec::with_capacity(rows.len());
        for row in &rows {
            let name: String = row.try_get("column_name").unwrap_or_default();
            let nullable: String = row.try_get("is_nullable").unwrap_or_default();
            let data_type: String = row.try_get("data_type").unwrap_or_default();
            if nullable == "NO" {
                not_null.insert(name.clone());
            }
            types.push((name.clone(), data_type));
            columns.insert(name);
        }
        Ok(Some(Self {
            table: table.to_owned(),
            columns,
            not_null,
            types,
        }))
    }

    fn has_column(&self, column: &str) -> bool {
        is_plain_identifier(column) && self.columns.contains(column)
    }

    fn is_not_null(&self, column: &str) -> bool {
        self.not_null.contains(column)
    }

    fn data_type(&self, column: &str) -> Option<&str> {
        self.types
            .iter()
            .find(|(name, _)| name == column)
            .map(|(_, kind)| kind.as_str())
    }

    /// What to write into a payload column that cannot be `NULL`.
    ///
    /// `smtp_transcript.exchanges` is `jsonb NOT NULL`, so "drop the bytes"
    /// there means an empty array, not a null. The row survives either way,
    /// which is the property that matters: a counting row that disappears takes
    /// the analytics with it.
    fn blank_expression(&self, column: &str) -> Option<&'static str> {
        if !self.is_not_null(column) {
            return Some("null");
        }
        match self.data_type(column)? {
            "jsonb" | "json" => Some("'[]'::jsonb"),
            "text" | "character varying" => Some("''"),
            "bytea" => Some("''::bytea"),
            _ => None,
        }
    }
}

/// Bare lowercase SQL identifiers only. Anything else never becomes SQL.
fn is_plain_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Delete expired rows in bounded batches, newest-safe and pin-aware.
async fn delete_rows(
    conn: &mut PgConnection,
    class: &RetentionClass,
    shape: &TableShape,
    time_column: &str,
    cutoff: DateTime<Utc>,
    workspace: WorkspaceId,
) -> Result<Purged, DbError> {
    let pin = pin_clause(class, shape);
    let pinned = count_pinned(conn, shape, time_column, cutoff, workspace, &pin).await?;
    // `ctid` keeps the batch bound cheap: the subselect finds at most PURGE_BATCH
    // physical row locations and the delete addresses exactly those, so the
    // statement's cost does not grow with how far behind retention has fallen.
    let sql = format!(
        "delete from {table} where ctid = any(array(\
             select ctid from {table} \
              where workspace_id = $1 and {time} < $2{pin} \
              limit {PURGE_BATCH}))",
        table = shape.table,
        time = time_column,
        pin = pin,
    );
    let mut removed = 0_i64;
    for _ in 0..MAX_BATCHES_PER_CLASS {
        // AUDIT (`AssertSqlSafe`): `shape.table`, `time_column` and the pin
        // column were each matched against `information_schema.columns` and
        // `is_plain_identifier` before this string was built, and every value
        // is bound. `PURGE_BATCH` is a compile-time constant.
        let result = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(workspace.as_uuid())
            .bind(cutoff)
            .execute(&mut *conn)
            .await?;
        let affected = i64::try_from(result.rows_affected()).unwrap_or(i64::MAX);
        removed = removed.saturating_add(affected);
        if affected < PURGE_BATCH {
            break;
        }
    }
    Ok(Purged::Deleted {
        rows: removed,
        pinned,
    })
}

/// Blank the payload of expired rows, keeping the counting row.
async fn blank_payload(
    conn: &mut PgConnection,
    class: &RetentionClass,
    shape: &TableShape,
    time_column: &str,
    cutoff: DateTime<Utc>,
    workspace: WorkspaceId,
) -> Result<Purged, DbError> {
    let Some(payload) = class.payload_column.as_deref() else {
        return Ok(Purged::Skipped(
            "the catalogue names no payload column".to_owned(),
        ));
    };
    if !shape.has_column(payload) {
        return Ok(Purged::Skipped(format!(
            "`{}` has no `{payload}` column",
            shape.table
        )));
    }
    let Some(blank) = shape.blank_expression(payload) else {
        return Ok(Purged::Skipped(format!(
            "`{payload}` is NOT NULL and has no defined empty value"
        )));
    };
    let pin = pin_clause(class, shape);
    let pinned = count_pinned(conn, shape, time_column, cutoff, workspace, &pin).await?;

    // Recording the purge is not optional. `raw IS NULL` on its own cannot be
    // told apart from "never captured", and the message log has to be able to
    // render "artefacts purged on 3 Jun (retention 90 days)" instead of an
    // empty tab (design-schema.md §7.5 rule 3).
    let purged_at = class
        .purged_at_column
        .as_deref()
        .filter(|column| shape.has_column(column))
        .map_or_else(String::new, |column| format!(", {column} = now()"));

    let sql = format!(
        "update {table} set {payload} = {blank}{purged_at} \
          where ctid = any(array(\
             select ctid from {table} \
              where workspace_id = $1 and {time} < $2 and {payload} is not null{pin} \
              limit {PURGE_BATCH}))",
        table = shape.table,
        time = time_column,
        pin = pin,
    );
    let mut blanked = 0_i64;
    for _ in 0..MAX_BATCHES_PER_CLASS {
        // AUDIT (`AssertSqlSafe`): same as `delete_rows` — every identifier came
        // from the catalogue and was verified against `information_schema`, and
        // the blank expression is one of four compile-time literals.
        let result = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
            .bind(workspace.as_uuid())
            .bind(cutoff)
            .execute(&mut *conn)
            .await?;
        let affected = i64::try_from(result.rows_affected()).unwrap_or(i64::MAX);
        blanked = blanked.saturating_add(affected);
        if affected < PURGE_BATCH {
            break;
        }
    }
    Ok(Purged::Blanked {
        rows: blanked,
        pinned,
    })
}

/// The `AND` fragment that spares incident evidence, or nothing.
fn pin_clause(class: &RetentionClass, shape: &TableShape) -> String {
    class
        .pin_column
        .as_deref()
        .filter(|column| shape.has_column(column))
        .map_or_else(String::new, |column| format!(" and {column} is null"))
}

/// How many rows the pin spared. Reported so "retention did nothing" and
/// "retention was not allowed to" stay distinguishable.
async fn count_pinned(
    conn: &mut PgConnection,
    shape: &TableShape,
    time_column: &str,
    cutoff: DateTime<Utc>,
    workspace: WorkspaceId,
    pin: &str,
) -> Result<i64, DbError> {
    if pin.is_empty() {
        return Ok(0);
    }
    let sql = format!(
        "select count(*) from {table} \
          where workspace_id = $1 and {time} < $2 and not ({pin_body})",
        table = shape.table,
        time = time_column,
        // `pin` is " and <col> is null"; the negation needs just the predicate.
        pin_body = pin.trim_start_matches(" and "),
    );
    // AUDIT (`AssertSqlSafe`): `shape.table` and `time_column` are verified
    // identifiers and `pin` is a fragment this module built from one.
    let (count,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(cutoff)
        .fetch_one(&mut *conn)
        .await?;
    Ok(count)
}

/// How many whole intervals of `kind` fit in `days`, rounded **up**.
///
/// Rounding up is the safe direction: `retain_intervals` counts whole
/// partitions, and rounding down would drop a partition that still holds days
/// somebody is entitled to. A 30-day retention on a monthly scheme keeps two
/// months, not one.
#[must_use]
pub fn intervals_for(kind: &str, days: i32) -> i32 {
    let days = days.max(0);
    // `div_euclid` rather than `/`: the workspace denies `integer_division`
    // because a silent truncation in a rate or a ratio is a real bug class, and
    // spelling the division out is how a place that genuinely wants floor
    // division says so.
    match kind {
        "day" => days,
        "year" => days.saturating_add(364).div_euclid(365),
        // "month" and anything unrecognised: 30-day months, rounded up. An
        // unrecognised kind erring long keeps data that should have gone;
        // erring short deletes data that should have stayed.
        _ => days.saturating_add(29).div_euclid(30),
    }
}

async fn load_classes(conn: &mut PgConnection) -> Result<Vec<RetentionClass>, DbError> {
    sqlx::query_as::<_, RetentionClass>(
        "select key, description, default_days, target_table, method, min_days, \
                tenant_editable, payload_column, time_column, purged_at_column, pin_column \
           from retention_class order by key",
    )
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

async fn load_features(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<String>, DbError> {
    let row: Option<(Vec<String>,)> =
        sqlx::query_as("select features from entitlement where workspace_id = $1")
            .bind(workspace.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(features,)| features).unwrap_or_default())
}

async fn load_policies(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<(String, WorkspacePolicy)>, DbError> {
    let rows = sqlx::query(
        "select class, retain_days, pin_incident_referenced \
           from retention_policy where workspace_id = $1",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.try_get::<String, _>("class").unwrap_or_default(),
                WorkspacePolicy {
                    retain_days: row.try_get("retain_days").unwrap_or(None),
                    pin_incident_referenced: row.try_get("pin_incident_referenced").unwrap_or(true),
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(method: &str, default_days: Option<i32>, min_days: i32) -> RetentionClass {
        RetentionClass {
            key: "message_event".to_owned(),
            description: "test".to_owned(),
            default_days,
            target_table: "message_event".to_owned(),
            method: method.to_owned(),
            min_days,
            tenant_editable: true,
            payload_column: None,
            time_column: Some("occurred_at".to_owned()),
            purged_at_column: None,
            pin_column: None,
        }
    }

    #[test]
    fn the_pricing_tiers_map_to_the_documented_day_counts() {
        // research-pricing.md §3.1: Free 30 days, Growth 12 months, Scale 24
        // months, Enterprise unlimited.
        assert_eq!(plan_retention_days(&[]), Some(30));
        assert_eq!(
            plan_retention_days(&[FEATURE_RETENTION_12M.to_owned()]),
            Some(365)
        );
        assert_eq!(
            plan_retention_days(&[FEATURE_RETENTION_24M.to_owned()]),
            Some(730)
        );
        assert_eq!(
            plan_retention_days(&[FEATURE_RETENTION_UNLIMITED.to_owned()]),
            None
        );
    }

    #[test]
    fn the_longest_feature_wins_when_several_are_present() {
        let features = vec![
            FEATURE_RETENTION_12M.to_owned(),
            FEATURE_RETENTION_UNLIMITED.to_owned(),
        ];
        assert_eq!(plan_retention_days(&features), None);
    }

    #[test]
    fn a_workspace_may_shorten_but_never_lengthen() {
        let class = class("partition_drop", Some(400), 30);
        let shorter = resolve(
            &class,
            Some(365),
            WorkspacePolicy {
                retain_days: Some(90),
                pin_incident_referenced: true,
            },
        );
        assert_eq!(shorter.days, Some(90));
        assert_eq!(shorter.decided_by, RetentionSource::WorkspacePolicy);

        let longer = resolve(
            &class,
            Some(365),
            WorkspacePolicy {
                retain_days: Some(3_650),
                pin_incident_referenced: true,
            },
        );
        assert_eq!(
            longer.days,
            Some(365),
            "asking for longer than the plan allows is clamped, not honoured"
        );
        assert_eq!(longer.decided_by, RetentionSource::Plan);
    }

    #[test]
    fn a_non_editable_class_ignores_the_workspace_entirely() {
        let mut class = class("row_delete", Some(1), 1);
        class.tenant_editable = false;
        let resolved = resolve(
            &class,
            None,
            WorkspacePolicy {
                retain_days: Some(3_650),
                pin_incident_referenced: true,
            },
        );
        assert_eq!(
            resolved.days,
            Some(1),
            "idempotency at one day is a correctness property, not a preference"
        );
    }

    #[test]
    fn the_class_floor_is_absolute() {
        let class = class("partition_drop", Some(400), 30);
        let resolved = resolve(
            &class,
            None,
            WorkspacePolicy {
                retain_days: Some(1),
                pin_incident_referenced: true,
            },
        );
        assert_eq!(resolved.days, Some(30));
        assert_eq!(resolved.decided_by, RetentionSource::ClassMinimum);
    }

    #[test]
    fn an_unlimited_plan_with_no_class_default_never_expires() {
        let class = class("partition_drop", None, 365);
        let resolved = resolve(&class, None, WorkspacePolicy::default());
        assert_eq!(resolved.days, None);
    }

    #[test]
    fn the_instance_floor_is_the_longest_entitlement_because_a_partition_is_shared() {
        let floor = InstanceFloor::from_effective(&[
            EffectiveRetention {
                days: Some(30),
                decided_by: RetentionSource::Plan,
            },
            EffectiveRetention {
                days: Some(730),
                decided_by: RetentionSource::Plan,
            },
        ]);
        assert_eq!(
            floor.days,
            Some(730),
            "dropping March for the free tenant would drop it for the paying one too"
        );
        assert_eq!(floor.workspaces, 2);
    }

    #[test]
    fn one_unlimited_workspace_pins_the_class_for_the_whole_instance() {
        let floor = InstanceFloor::from_effective(&[
            EffectiveRetention {
                days: Some(30),
                decided_by: RetentionSource::Plan,
            },
            EffectiveRetention {
                days: None,
                decided_by: RetentionSource::Plan,
            },
        ]);
        assert_eq!(floor.days, None);
    }

    #[test]
    fn intervals_round_up_so_a_partition_that_still_holds_live_days_survives() {
        assert_eq!(intervals_for("month", 30), 1);
        assert_eq!(intervals_for("month", 31), 2);
        assert_eq!(intervals_for("month", 400), 14);
        assert_eq!(intervals_for("day", 2), 2);
        assert_eq!(intervals_for("year", 366), 2);
        assert_eq!(
            intervals_for("nonsense", 30),
            1,
            "an unrecognised kind must err long, never short"
        );
    }

    #[test]
    fn suppression_and_the_erasure_record_are_on_the_deny_list() {
        // The property this whole module is judged on: an expired lead must not
        // become re-contactable because retention tidied up.
        for table in [
            "suppression_entry",
            "instance_suppression_entry",
            "lead_tombstone",
            "erasure_certificate",
        ] {
            assert!(
                PROTECTED_TABLES.contains(&table),
                "`{table}` must never be prunable"
            );
        }
    }

    #[test]
    fn money_is_on_the_deny_list() {
        for table in ["credit_ledger", "invoice_snapshot", "provider_call"] {
            assert!(PROTECTED_TABLES.contains(&table));
        }
    }

    #[test]
    fn a_class_pointing_at_a_protected_table_is_refused_by_the_type_not_by_review() {
        let mut class = class("row_delete", Some(30), 1);
        class.target_table = "suppression_entry".to_owned();
        assert!(class.targets_protected_table());
    }

    #[test]
    fn only_bare_lowercase_identifiers_can_ever_become_sql() {
        assert!(is_plain_identifier("message_event"));
        assert!(is_plain_identifier("raw"));
        assert!(!is_plain_identifier("Message_Event"));
        assert!(!is_plain_identifier("message_event; drop table lead"));
        assert!(!is_plain_identifier("\"quoted\""));
        assert!(!is_plain_identifier(""));
        assert!(!is_plain_identifier("1table"));
        assert!(!is_plain_identifier(&"a".repeat(64)));
    }
}
