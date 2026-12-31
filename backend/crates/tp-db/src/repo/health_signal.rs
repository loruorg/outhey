//! Health signals: the named, individually thresholded conditions behind
//! "is this mailbox ready".
//!
//! `0086_health_signals.sql` seeds nine of them and computes one row per
//! `(mailbox, signal)` into `mailbox_health_signal`, with ninety days of daily
//! samples beside it. `GET /mailboxes/{id}/health` reads one mailbox's worth.
//! Nothing could read the fleet: "which of my two hundred mailboxes is held
//! back, by which condition, and by how much" had no answer.
//!
//! # Why this is a list of conditions and not a score
//!
//! design-ux-flows.md §2.5.3 and C1 settle it: no composite number ships. A
//! blended score can only fail in the direction the research documents — it
//! reads healthy while mail is landing in spam. So every row this module
//! returns carries the four things that make the claim arguable:
//!
//! * **which signal** — a stable key with a label and the sentence describing
//!   where the number comes from;
//! * **its threshold** — snapshotted at evaluation time on the observation
//!   row, so history does not rewrite itself when an operator edits the policy;
//! * **the observed value** — or an explicit `no_data(reason)`, never `0.0`
//!   or `100%` standing in for "we did not measure this";
//! * **the sample it came from** — numerator, denominator and the coverage
//!   share of the window's volume that measurement actually covers.
//!
//! `no_data` rows are returned rather than hidden, because the reason a signal
//! is unmeasured is itself the answer for two of the nine on the dominant
//! provider.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{MailboxId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;

/// One computed signal for one mailbox, joined to its catalogue definition.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignalObservationRow {
    /// Primary key of the observation.
    pub id: Uuid,
    /// The mailbox it is about.
    pub mailbox_id: MailboxId,
    /// That mailbox's address, so a fleet-wide list is readable without a
    /// second request per row.
    pub mailbox_email: String,
    /// The signal's stable key.
    pub signal_key: String,
    /// Its operator-facing label.
    pub label: String,
    /// Where the number comes from. Rendered verbatim; never paraphrased.
    pub source_description: String,
    /// `trailing_sends` | `trailing_hours` | `trailing_days` | `live`.
    pub window_kind: String,
    /// The window's size in that unit.
    pub window_value: i32,
    /// `lower_is_better` | `higher_is_better` | `binary_clear`.
    pub direction: String,
    /// `ratio` | `count` | `boolean` | `seconds`.
    pub unit: String,
    /// What happens at the act threshold: `throttle_then_pause`, `pause`,
    /// `trend` or `defect`.
    pub action_at_threshold: String,
    /// Whether this signal can zero the rotation weight rather than reduce it.
    pub is_gate: bool,
    /// Whether it moves the rotation multiplier at all.
    pub affects_rotation: bool,
    /// The sample floor below which the signal reports `no_data` rather than a
    /// ratio computed from four events.
    pub min_sample: i32,
    /// The honest limit, printed on the signal rather than in a footnote.
    pub stated_limit: Option<String>,
    /// What cannot be measured here, and why.
    pub unmeasurable_note: Option<String>,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// Why there is no number, when there is not.
    pub no_data_reason: Option<String>,
    /// The observed value. `None` unless `state` is `measured`.
    pub value: Option<f64>,
    /// The numerator behind it.
    pub numerator: Option<i64>,
    /// The denominator — the sample size.
    pub denominator: Option<i64>,
    /// Share of the window's volume this measurement actually covers.
    pub coverage_rate: Option<f64>,
    /// Window start.
    pub window_start: Option<DateTime<Utc>>,
    /// Window end.
    pub window_end: Option<DateTime<Utc>>,
    /// The warn threshold **in force when this was evaluated**.
    pub threshold_warn: Option<f64>,
    /// The act threshold in force when this was evaluated.
    pub threshold_action: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// What the evidence is: `bounce`, `smtp_transcript`, `dmarc_report_row`, …
    pub evidence_kind: Option<String>,
    /// How many rows the evidence query returns.
    pub evidence_count: Option<i64>,
    /// The evidence query itself, as structured parameters.
    pub evidence_query: serde_json::Value,
    /// Free text from the evaluator.
    pub detail: Option<String>,
    /// Which model computed it.
    pub model_version: String,
    /// When.
    pub computed_at: DateTime<Utc>,
}

/// Every column an observation read returns.
macro_rules! observation_columns {
    () => {
        "s.id, s.mailbox_id, mb.email as mailbox_email, s.signal_key, \
         c.label, c.source_description, c.window_kind, c.window_value, c.direction, c.unit, \
         c.action_at_threshold, c.is_gate, c.affects_rotation, c.min_sample, \
         c.stated_limit, c.unmeasurable_note, \
         s.state, s.no_data_reason, s.value::float8 as value, s.numerator, s.denominator, \
         s.coverage_rate::float8 as coverage_rate, s.window_start, s.window_end, \
         s.threshold_warn::float8 as threshold_warn, \
         s.threshold_action::float8 as threshold_action, \
         s.severity, s.evidence_kind, s.evidence_count, s.evidence_query, s.detail, \
         s.model_version, s.computed_at"
    };
}

/// What a caller may narrow the observation list by.
#[derive(Debug, Clone, Default)]
pub struct ObservationFilter {
    /// One signal key.
    pub signal_key: Option<String>,
    /// One severity class.
    pub severity: Option<String>,
    /// One measurement state.
    pub state: Option<String>,
    /// One mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// Only rows that are over their threshold — `warn`, `critical` or `gate`,
    /// and measured. `no_data` is excluded by construction, matching the rule
    /// that an unmeasured signal never enters the attention ranking.
    pub attention_only: bool,
}

/// A page of observations, newest first, keyed on `(computed_at, id)`.
///
/// The join to `health_signal` is what turns a row into an argument: the
/// caller gets the threshold that was in force, the value, the sample, and the
/// sentence saying where the number came from, in one read.
// outhey:cross-tenant-ok `health_signal` is the seeded instance catalogue
// registered in `rls_exempt_table`; it holds no tenant data. The tenant half is
// `mailbox_health_signal`, whose first predicate is `workspace_id = $1`.
pub async fn list_observations(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &ObservationFilter,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<SignalObservationRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        observation_columns!(),
        " from mailbox_health_signal s \
           join health_signal c on c.key = s.signal_key \
           join mailbox mb on mb.id = s.mailbox_id and mb.workspace_id = s.workspace_id \
          where s.workspace_id = $1 \
            and ($2::text is null or s.signal_key = $2) \
            and ($3::text is null or s.severity = $3) \
            and ($4::text is null or s.state = $4) \
            and ($5::uuid is null or s.mailbox_id = $5) \
            and (not $6 or (s.state = 'measured' and s.severity in ('warn','critical','gate'))) \
            and ($7::timestamptz is null or (s.computed_at, s.id) < ($7, $8)) \
          order by s.computed_at desc, s.id desc limit $9"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    sqlx::query_as::<_, SignalObservationRow>(SQL)
        .bind(workspace.as_uuid())
        .bind(filter.signal_key.as_deref())
        .bind(filter.severity.as_deref())
        .bind(filter.state.as_deref())
        .bind(filter.mailbox_id.map(|id| id.as_uuid()))
        .bind(filter.attention_only)
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// One daily sample of one signal for one mailbox.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignalSampleRow {
    /// The day.
    pub observed_on: NaiveDate,
    /// `measured` | `no_data` | `not_applicable`.
    pub state: String,
    /// The value that day. `None` unless `state` is `measured`.
    pub value: Option<f64>,
    /// The numerator.
    pub numerator: Option<i64>,
    /// The denominator — the sample size that day.
    pub denominator: Option<i64>,
    /// Coverage share that day.
    pub coverage_rate: Option<f64>,
    /// `ok` | `warn` | `critical` | `gate` | `unmeasured`.
    pub severity: String,
    /// Which model computed it. A change here is why a series can step without
    /// the underlying behaviour changing, which is why it is returned.
    pub model_version: String,
    /// `quarantine`, `release`, `limit change`, `ramp reset` — the markers the
    /// audit chart draws.
    pub annotation: Option<String>,
}

/// The daily history of one signal on one mailbox, oldest first.
///
/// Bounded by `days` rather than paginated: the table keeps ninety days and the
/// caller must name both the mailbox and the signal, so the result is a
/// fixed-length series, not a growing list.
pub async fn history(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    signal_key: &str,
    days: i32,
) -> Result<Vec<SignalSampleRow>, DbError> {
    sqlx::query_as::<_, SignalSampleRow>(
        "select observed_on, state, value::float8 as value, numerator, denominator, \
                coverage_rate::float8 as coverage_rate, severity, model_version, annotation \
           from mailbox_health_signal_sample \
          where workspace_id = $1 and mailbox_id = $2 and signal_key = $3 \
            and observed_on >= (current_date - make_interval(days => $4)) \
          order by observed_on",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(signal_key)
    .bind(days)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many mailboxes sit in each severity class for one signal.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SignalTallyRow {
    /// The signal.
    pub signal_key: String,
    /// The severity class.
    pub severity: String,
    /// How many mailboxes are in it.
    pub mailbox_count: i64,
}

/// The per-signal tally across the workspace's mailboxes.
///
/// Deliberately a breakdown and not a headline. "Four mailboxes are over the
/// hard-bounce threshold and two are unmeasured" is actionable; a single
/// fleet-health percentage is the number this product exists to replace.
pub async fn tally(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<SignalTallyRow>, DbError> {
    sqlx::query_as::<_, SignalTallyRow>(
        "select s.signal_key, s.severity, count(distinct s.mailbox_id) as mailbox_count \
           from mailbox_health_signal s \
          where s.workspace_id = $1 \
          group by s.signal_key, s.severity \
          order by s.signal_key, s.severity",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}
