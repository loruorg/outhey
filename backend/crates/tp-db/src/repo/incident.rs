//! The incident surface: list, read the frozen evidence, acknowledge, resolve.
//!
//! `0110_protection_incident.sql` already writes these rows —
//! `tp_app::jobs::alert_evaluate` opens one whenever a protection rule acts —
//! but nothing could read them back except a hard-coded 200-row feed hanging
//! off `/analytics`. This module is the other half: the operational surface an
//! operator uses when sending has stopped and they need to know **why**.
//!
//! # What "why" means here, exactly
//!
//! Three columns and a document:
//!
//! * `triggered_value` — what was measured;
//! * `threshold_value` — what it had to stay under;
//! * `sample_size` — how many observations that was over;
//! * `evidence` — the inputs, the window, and the rule **as it read at fire
//!   time**, stored rather than recomputed.
//!
//! Storing the snapshot is what makes the account replayable months later after
//! the rule has been edited twice. Recomputing it would produce a number that
//! disagrees with the action that was actually taken, which is worse than no
//! number at all.
//!
//! # Why acknowledging and resolving are separate
//!
//! Acknowledging says "a human has seen this"; resolving says "the condition is
//! over". `incident_open_uk` treats both `open` and `acknowledged` as live, so
//! acknowledging deliberately does **not** free the (rule, scope) pair to fire
//! again — an acknowledged incident still suppresses a duplicate. Only
//! resolution does that, and `alert_evaluate` resolves automatically with
//! `resolution = 'auto_cleared'` when the measurement recovers.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde_json::Value as JsonValue;
use sqlx::PgConnection;
use tp_domain::ids::{IncidentId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;

/// The decimal type the evidence columns use.
///
/// Re-exported because `triggered_value` and `threshold_value` are
/// `numeric(14,6)` and cross this module's public API: a caller that wants to
/// name one should not have to add a `rust_decimal` dependency it does not
/// otherwise want.
pub use rust_decimal::Decimal as EvidenceValue;

/// The live states. Both are "still happening" as far as the partial unique
/// index is concerned, which is why they are named together in every predicate
/// that asks "is this scope already covered".
pub const LIVE_STATES: [&str; 2] = ["open", "acknowledged"];

/// One incident, with everything an operator needs to judge it.
///
/// A superset of `tp_db::repo::analytics::IncidentRow`: that one serves the
/// analytics feed and stops at `resolution`. This carries the resume decision
/// and the cooldown too, because the question "why is this campaign still
/// paused" is answered by `resume_mode` and `cooldown_until`, not by the state.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct IncidentRow {
    /// Primary key.
    pub id: Uuid,
    /// Which rule fired. Kept so the rule's current settings are reachable
    /// even though the incident quotes the ones it fired under.
    pub protection_rule_id: Uuid,
    /// The rule's stable code, denormalised so history survives a rule edit.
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
    /// What was measured.
    pub triggered_value: Option<Decimal>,
    /// What it had to stay under.
    pub threshold_value: Option<Decimal>,
    /// How many observations that was over.
    pub sample_size: Option<i32>,
    /// The frozen snapshot: inputs, windows, n, and the rule at fire time.
    pub evidence: JsonValue,
    /// What was done automatically: `pause_campaign`, `quarantine_mailbox`, …
    pub action_taken: String,
    /// When that happened. `null` when `action_taken` is `none`.
    pub action_at: Option<DateTime<Utc>>,
    /// Who acknowledged it.
    pub acknowledged_by: Option<Uuid>,
    /// When.
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// When it cleared.
    pub resolved_at: Option<DateTime<Utc>>,
    /// `auto_cleared`, `manual`, `expired` or `superseded`.
    pub resolution: Option<String>,
    /// `half_rate`, `full_rate` or `kept_paused`.
    pub resume_mode: Option<String>,
    /// Required, and at least ten characters, when `resume_mode` is
    /// `full_rate`. The schema enforces it; this is where it is read back.
    pub resume_reason: Option<String>,
    /// Who decided.
    pub resume_by: Option<Uuid>,
    /// When.
    pub resume_at: Option<DateTime<Utc>>,
    /// No further action on this (rule, scope) until this instant.
    pub cooldown_until: Option<DateTime<Utc>>,
}

/// Every column an incident read returns.
///
/// A macro rather than a `const` so it composes with `concat!` into a `&'static
/// str`. `sqlx` 0.9 accepts only literal SQL, and a statement assembled with
/// `format!` would need `AssertSqlSafe` — a marker that should be reserved for
/// SQL that genuinely varies, not for a column list that never does.
macro_rules! incident_columns {
    () => {
        "id, protection_rule_id, code, scope_kind, scope_id, severity, state, opened_at, \
         triggered_value, threshold_value, sample_size, evidence, action_taken, action_at, \
         acknowledged_by, acknowledged_at, resolved_at, resolution, resume_mode, resume_reason, \
         resume_by, resume_at, cooldown_until"
    };
}

/// What a caller may narrow the incident list by.
#[derive(Debug, Clone, Default)]
pub struct IncidentFilter {
    /// One exact state.
    pub state: Option<String>,
    /// Only `open` and `acknowledged`. Ignored when `state` is set.
    pub live_only: bool,
    /// One severity.
    pub severity: Option<String>,
    /// One scope kind.
    pub scope_kind: Option<String>,
    /// One scope instance. Only meaningful alongside `scope_kind`.
    pub scope_id: Option<String>,
    /// One rule code.
    pub code: Option<String>,
}

/// A page of incidents, newest first, keyed on `(opened_at, id)`.
///
/// The order and the predicate match `incident_ws_open_idx` and
/// `incident_ws_all_idx`, which is why they are spelled this way rather than
/// the way that reads best.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &IncidentFilter,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<IncidentRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        incident_columns!(),
        " from incident \
          where workspace_id = $1 \
            and ($2::text is null or state = $2) \
            and (not $3 or state in ('open','acknowledged')) \
            and ($4::text is null or severity = $4) \
            and ($5::text is null or scope_kind = $5) \
            and ($6::text is null or scope_id = $6) \
            and ($7::text is null or code = $7) \
            and ($8::timestamptz is null or (opened_at, id) < ($8, $9)) \
          order by opened_at desc, id desc limit $10"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    let rows = sqlx::query_as::<_, IncidentRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(filter.state.as_deref())
        .bind(filter.live_only && filter.state.is_none())
        .bind(filter.severity.as_deref())
        .bind(filter.scope_kind.as_deref())
        .bind(filter.scope_id.as_deref())
        .bind(filter.code.as_deref())
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// One incident by id.
pub async fn get(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
) -> Result<IncidentRow, DbError> {
    const SQL: &str = concat!(
        "select ",
        incident_columns!(),
        " from incident where workspace_id = $1 and id = $2"
    );
    sqlx::query_as::<_, IncidentRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?
        .ok_or(DbError::NotFound { entity: "incident" })
}

/// The rule as it stands **now**, for the one incident that quotes it.
///
/// Returned alongside the frozen evidence so an operator can see both: what the
/// rule said when it fired, and what it says today. A single number would hide
/// the case that matters most — somebody edited the threshold after the pause
/// and cannot work out why the numbers do not add up.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct CurrentRuleRow {
    /// The rule's stable code.
    pub code: String,
    /// Which measurement.
    pub signal: String,
    /// `attempts`, `delivered`, `duration_seconds` or `consecutive_checks`.
    pub window_kind: String,
    /// How big the window is now.
    pub window_size: i32,
    /// The smallest sample the rule will act on now.
    pub min_sample: i32,
    /// Where it warns now.
    pub warn_threshold: Option<Decimal>,
    /// Where it acts now.
    pub act_threshold: Option<Decimal>,
    /// What it does now.
    pub action: String,
    /// Whether that action is armed now.
    pub auto_action_enabled: bool,
    /// Whether it is armed at all now.
    pub enabled: bool,
    /// Whether this is the shipped default or a workspace override.
    pub is_builtin: bool,
}

/// The current settings of the rule an incident cites.
pub async fn current_rule(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
) -> Result<Option<CurrentRuleRow>, DbError> {
    let row = sqlx::query_as::<_, CurrentRuleRow>(
        "select r.code, r.signal, r.window_kind, r.window_size, r.min_sample, \
                r.warn_threshold, r.act_threshold, r.action, r.auto_action_enabled, \
                r.enabled, r.is_builtin \
           from incident i join protection_rule r on r.id = i.protection_rule_id \
          where i.workspace_id = $1 and i.id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row)
}

/// Acknowledge an incident.
///
/// Only from `open`: acknowledging twice is not a state change, and
/// acknowledging something already resolved would rewrite history. `Ok(None)`
/// means the row exists but was not in `open` — the caller turns that into a
/// `409`, which is a different answer from `404`.
pub async fn acknowledge(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
    by: UserId,
    now: DateTime<Utc>,
) -> Result<Option<IncidentRow>, DbError> {
    const SQL: &str = concat!(
        "update incident set state = 'acknowledged', acknowledged_by = $3, acknowledged_at = $4 \
          where workspace_id = $1 and id = $2 and state = 'open' \
         returning ",
        incident_columns!(),
        ""
    );
    let row = sqlx::query_as::<_, IncidentRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(by.as_uuid())
        .bind(now)
        .fetch_optional(conn)
        .await?;
    Ok(row)
}

/// The resume decision recorded when an incident is resolved by hand.
///
/// flow-analytics §8.3: the middle option is the default, and full-rate resume
/// requires a typed reason. The schema's `incident_resume_reason` constraint
/// enforces the second half; this type is what makes the first half reachable
/// from an API without the caller inventing a spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeMode {
    /// Resume at half the previous rate. The default.
    HalfRate,
    /// Resume at the previous rate. Needs a reason of at least ten characters.
    FullRate,
    /// Resolve the incident but leave sending stopped.
    KeptPaused,
}

impl ResumeMode {
    /// The stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HalfRate => "half_rate",
            Self::FullRate => "full_rate",
            Self::KeptPaused => "kept_paused",
        }
    }

    /// Parse the wire spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "half_rate" => Some(Self::HalfRate),
            "full_rate" => Some(Self::FullRate),
            "kept_paused" => Some(Self::KeptPaused),
            _ => None,
        }
    }

    /// Does this choice require a typed reason?
    #[must_use]
    pub const fn requires_reason(self) -> bool {
        matches!(self, Self::FullRate)
    }
}

/// Resolve an incident by hand.
///
/// `resolution` is fixed at `manual`: the other three values mean something
/// specific and none of them is "a person clicked resolve". `auto_cleared` is
/// written by the evaluator when the measurement recovers, `expired` by the
/// retention path, `superseded` when a broader incident subsumes this one.
///
/// `Ok(None)` means the row exists but was not live.
pub async fn resolve(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
    by: UserId,
    resume: ResumeMode,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<IncidentRow>, DbError> {
    const SQL: &str = concat!(
        "update incident set state = 'resolved', resolved_at = $6, resolution = 'manual', \
             resume_mode = $3, resume_reason = $4, resume_by = $5, resume_at = $6 \
          where workspace_id = $1 and id = $2 and state in ('open','acknowledged') \
         returning ",
        incident_columns!(),
        ""
    );
    let row = sqlx::query_as::<_, IncidentRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(resume.as_str())
        .bind(reason)
        .bind(by.as_uuid())
        .bind(now)
        .fetch_optional(conn)
        .await?;
    Ok(row)
}

/// Whether the incident exists at all, for telling `404` from `409`.
pub async fn exists(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
) -> Result<bool, DbError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "select 1::bigint from incident where workspace_id = $1 and id = $2 limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}

/// Incidents opened since `since` that nothing has been notified about yet.
///
/// The producer side of the notification path: `alert_evaluate` opens the row,
/// and this is what finds the ones with no `notification_delivery` referencing
/// them. Written as a `not exists` rather than a flag column on `incident`,
/// because the delivery log is already the authority on what was sent and a
/// second marker could disagree with it.
pub async fn unnotified_since(
    conn: &mut PgConnection,
    since: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<(Uuid, Uuid)>, DbError> {
    // outhey:cross-tenant-ok scheduler: instance-wide sweep for the
    // notification tick. It returns each incident's own `workspace_id`, and the
    // delivery that follows re-enters through a scope built for that workspace.
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "select i.workspace_id, i.id from incident i \
          where i.opened_at >= $1 and i.state in ('open','acknowledged') \
            and not exists (select 1 from notification_delivery d where d.incident_id = i.id) \
          order by i.opened_at limit $2",
    )
    .bind(since)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn the_live_states_match_the_partial_unique_index() {
        // `incident_open_uk` is `where state in ('open','acknowledged')`. A
        // predicate here that named only 'open' would let a second incident be
        // opened for a scope that already has an acknowledged one — the exact
        // flapping the index exists to make impossible.
        assert_eq!(LIVE_STATES, ["open", "acknowledged"]);
    }

    #[test]
    fn only_full_rate_resume_demands_a_reason() {
        // The schema's `incident_resume_reason` check, restated where the API
        // layer reads it. Getting this backwards would either reject every
        // resume or let the riskiest one through unexplained.
        assert!(ResumeMode::FullRate.requires_reason());
        assert!(!ResumeMode::HalfRate.requires_reason());
        assert!(!ResumeMode::KeptPaused.requires_reason());
    }

    #[test]
    fn resume_modes_round_trip_through_their_stored_spelling() {
        for mode in [
            ResumeMode::HalfRate,
            ResumeMode::FullRate,
            ResumeMode::KeptPaused,
        ] {
            assert_eq!(ResumeMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(ResumeMode::parse("resume_everything"), None);
    }

    #[test]
    fn the_stored_spellings_are_the_ones_the_check_constraint_allows() {
        // `0110_protection_incident.sql`: check (resume_mode in
        // ('half_rate','full_rate','kept_paused')). A rename here without a
        // migration is a write that the database refuses at runtime.
        assert_eq!(ResumeMode::HalfRate.as_str(), "half_rate");
        assert_eq!(ResumeMode::FullRate.as_str(), "full_rate");
        assert_eq!(ResumeMode::KeptPaused.as_str(), "kept_paused");
    }

    #[test]
    fn an_explicit_state_filter_overrides_the_live_only_shortcut() {
        // Both are bound into the same query; the `state` filter wins, so
        // `?state=resolved` does not silently return nothing because the
        // default was "live only".
        let filter = IncidentFilter {
            state: Some("resolved".to_owned()),
            live_only: true,
            ..IncidentFilter::default()
        };
        assert!(!(filter.live_only && filter.state.is_none()));
    }
}
