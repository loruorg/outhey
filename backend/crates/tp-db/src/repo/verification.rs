//! Queries and row structs for `verification_result`.
//!
//! A verification result is **evidence**, not a cache line. It records what was
//! asserted about an address, who asserted it, what the assertion cost, and —
//! when a later bounce contradicts it — how long the assertion survived. All
//! four are needed to answer "is this provider any good", and none of them can
//! be reconstructed after the fact.
//!
//! # What this module deliberately does not do
//!
//! It does not decide a verdict. The local tier and the operator's provider
//! waterfall live in `tp_app::jobs::lead_verify`; this module stores what they
//! decided and reads it back. Keeping the verdict logic out of the repository
//! is why `send_policy` can be unit-tested with no database at all.
//!
//! # Retention of the raw payload
//!
//! `raw_response` holds the provider's verbatim answer and
//! `raw_retained_until` is when it stops being kept. [`raw_payload`] answers
//! [`RawPayload::Expired`] once that instant passes **without** consulting the
//! sweeper: a row the sweeper has not reached yet must not be readable past its
//! own retention, or the retention setting is a suggestion rather than a
//! promise.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::PgConnection;
use tp_domain::ids::{LeadId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;
use crate::sub_id;

sub_id!(
    /// One stored verification verdict.
    VerificationResultId
);

/// The largest page this module will hand back in one call.
///
/// Above this a caller is walking the table, and walking it a page at a time is
/// what keyset pagination is for.
pub const MAX_PAGE: i64 = 500;

/// One row of `verification_result`.
///
/// `raw_response` is deliberately absent: it is the largest column in the table
/// and only `GET /verification/raw/{id}` wants it. [`Self::has_raw_response`]
/// says whether asking is worthwhile.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VerificationResultRow {
    /// Primary key.
    pub id: VerificationResultId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// The lead this was about, when it was about one. A bare-address check
    /// (`POST /verification/check`) has none, and a result outlives its lead.
    pub lead_id: Option<LeadId>,
    /// The address, normalised.
    pub email_normalized: String,
    /// `valid` | `invalid` | `risky` | `catch_all` | `unknown` |
    /// `verification_failed`.
    pub status: String,
    /// Why a `risky` is risky, when the check said.
    pub sub_status: Option<String>,
    /// The provider's own code, verbatim, next to our normalised status.
    pub provider_raw_code: Option<String>,
    /// `local` or `provider`.
    pub tier: String,
    /// Which provider answered, when one did.
    pub provider_id: Option<Uuid>,
    /// The spend-ledger row this verdict was bought with.
    pub provider_call_id: Option<Uuid>,
    /// Whether the domain published an MX.
    pub mx_found: Option<bool>,
    /// `not_attempted` | `accepted` | `rejected` | `inconclusive`. Always
    /// `not_attempted` from the local tier: SMTP probing ships off.
    pub smtp_check: Option<String>,
    /// A shared mailbox.
    pub role_address: Option<bool>,
    /// A throwaway domain.
    pub disposable: Option<bool>,
    /// A consumer mailbox provider.
    pub free_provider: Option<bool>,
    /// The Secure Email Gateway on the recipient domain, when one was named.
    /// This is *why* `catch_all` came back instead of a verdict.
    pub seg_detected: Option<String>,
    /// The provider's confidence, 0–1.
    pub confidence: Option<f32>,
    /// What this check cost. Zero on a cache hit and on every failure.
    pub cost_amount: Decimal,
    /// The currency of that cost.
    pub cost_currency: Option<String>,
    /// `provider_reported` | `operator_rate_card` | `none`. Stored beside the
    /// number so a screen never renders an estimate as a fact.
    pub cost_source: String,
    /// Whether the answer had already been paid for.
    pub cache_hit: bool,
    /// How long the check took.
    pub latency_ms: Option<i32>,
    /// When a bounce falsified this assertion.
    pub falsified_at: Option<DateTime<Utc>>,
    /// Whole days between the assertion and the bounce that falsified it.
    pub days_to_falsification: Option<i32>,
    /// When the check ran.
    pub checked_at: DateTime<Utc>,
    /// When the verbatim payload stops being kept.
    pub raw_retained_until: Option<DateTime<Utc>>,
    /// Whether there is a verbatim payload to fetch at all.
    pub has_raw_response: bool,
}

/// The column list every read here selects.
macro_rules! result_columns {
    () => {
        "id, workspace_id, lead_id, email_normalized, status, sub_status, provider_raw_code, \
         tier, provider_id, provider_call_id, mx_found, smtp_check, role_address, disposable, \
         free_provider, seg_detected, confidence, cost_amount, cost_currency, cost_source, \
         cache_hit, latency_ms, falsified_at, days_to_falsification, checked_at, \
         raw_retained_until, (raw_response is not null) as has_raw_response"
    };
}

/// One result by id.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: VerificationResultId,
) -> Result<Option<VerificationResultRow>, DbError> {
    sqlx::query_as::<_, VerificationResultRow>(concat!(
        "select ",
        result_columns!(),
        " from verification_result where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The most recent verdict for an address, by its hash.
///
/// Served by `verification_result_latest_idx`. The hash rather than the text so
/// this keeps working after an erasure has cleared the plaintext column.
pub async fn latest_for_email(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    email_sha256: &[u8],
) -> Result<Option<VerificationResultRow>, DbError> {
    sqlx::query_as::<_, VerificationResultRow>(concat!(
        "select ",
        result_columns!(),
        " from verification_result \
          where workspace_id = $1 and email_sha256 = $2 \
          order by checked_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(email_sha256)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The most recent verdict about one lead.
pub async fn latest_for_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: LeadId,
) -> Result<Option<VerificationResultRow>, DbError> {
    sqlx::query_as::<_, VerificationResultRow>(concat!(
        "select ",
        result_columns!(),
        " from verification_result \
          where workspace_id = $1 and lead_id = $2 \
          order by checked_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(lead_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// What a listing may narrow on.
///
/// Every field is optional and `None` means "do not filter", so one struct
/// serves the grid, the drill-down and the provider-accuracy view without three
/// query builders.
#[derive(Debug, Clone, Default)]
pub struct ResultFilter {
    /// One of the six stored statuses.
    pub status: Option<String>,
    /// `local` or `provider`.
    pub tier: Option<String>,
    /// Only results this provider produced.
    pub provider_id: Option<Uuid>,
    /// Only results about this lead.
    pub lead_id: Option<LeadId>,
    /// Substring of the normalised address.
    pub email: Option<String>,
    /// Only assertions a bounce later contradicted.
    pub falsified_only: bool,
    /// Only results checked at or after this instant.
    pub since: Option<DateTime<Utc>>,
}

/// The shared predicate block. Bind order is fixed by both callers below.
macro_rules! result_filters {
    () => {
        " where workspace_id = $1 \
            and ($2::text is null or status = $2) \
            and ($3::text is null or tier = $3) \
            and ($4::uuid is null or provider_id = $4) \
            and ($5::uuid is null or lead_id = $5) \
            and ($6::text is null or email_normalized like '%' || lower($6) || '%') \
            and (not $7 or falsified_at is not null) \
            and ($8::timestamptz is null or checked_at >= $8) "
    };
}

/// A page of results, keyset-paginated on `(checked_at, id)`.
///
/// Two statements rather than one with a direction flag: a `case` in the
/// `order by` is not something the planner can serve from
/// `verification_result_latest_idx`, and an unindexed sort over an evidence
/// table is a table scan that only shows up in production.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &ResultFilter,
    after: Option<(DateTime<Utc>, VerificationResultId)>,
    ascending: bool,
    limit: i64,
) -> Result<Vec<VerificationResultRow>, DbError> {
    const DESC: &str = concat!(
        "select ",
        result_columns!(),
        " from verification_result",
        result_filters!(),
        "  and ($9::timestamptz is null or (checked_at, id) < ($9, $10)) \
          order by checked_at desc, id desc limit $11"
    );
    const ASC: &str = concat!(
        "select ",
        result_columns!(),
        " from verification_result",
        result_filters!(),
        "  and ($9::timestamptz is null or (checked_at, id) > ($9, $10)) \
          order by checked_at asc, id asc limit $11"
    );

    sqlx::query_as::<_, VerificationResultRow>(if ascending { ASC } else { DESC })
        .bind(workspace.as_uuid())
        .bind(filter.status.as_deref())
        .bind(filter.tier.as_deref())
        .bind(filter.provider_id)
        .bind(filter.lead_id.map(|id| id.as_uuid()))
        .bind(filter.email.as_deref())
        .bind(filter.falsified_only)
        .bind(filter.since)
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id.as_uuid()))
        .bind(limit.clamp(1, MAX_PAGE))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// How many results carry each status, for the summary card.
///
/// An exact `count(*)` over one partial index. No estimate, so the caller can
/// render these as facts.
pub async fn counts_by_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: Option<DateTime<Utc>>,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select status, count(*) from verification_result \
          where workspace_id = $1 and ($2::timestamptz is null or checked_at >= $2) \
          group by status order by status",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What [`raw_payload`] found.
#[derive(Debug, Clone)]
pub enum RawPayload {
    /// The verbatim provider answer.
    Present(serde_json::Value),
    /// The result exists, but it never carried a payload — a local-tier verdict
    /// never speaks to a provider, so there is nothing verbatim to show.
    NeverStored,
    /// The retention window closed. Distinct from [`Self::NeverStored`] because
    /// "we deleted it on your schedule" and "there was never one" are different
    /// answers, and only one of them names a setting.
    Expired {
        /// When it stopped being kept.
        retained_until: DateTime<Utc>,
    },
}

/// The verbatim provider payload behind one result.
///
/// Returns `Ok(None)` when there is no such result in this workspace, so the
/// caller answers `404` rather than distinguishing "not yours" from "not here".
pub async fn raw_payload(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: VerificationResultId,
    now: DateTime<Utc>,
) -> Result<Option<RawPayload>, DbError> {
    let row: Option<(Option<serde_json::Value>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "select raw_response, raw_retained_until from verification_result \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?;

    let Some((payload, retained_until)) = row else {
        return Ok(None);
    };
    if let Some(until) = retained_until
        && until <= now
    {
        return Ok(Some(RawPayload::Expired {
            retained_until: until,
        }));
    }
    Ok(Some(
        payload.map_or(RawPayload::NeverStored, RawPayload::Present),
    ))
}

/// Drop payloads whose retention window has closed.
///
/// The row itself is kept — the verdict, its cost and its provenance are the
/// evidence — and only the verbatim vendor response goes. Returns how many rows
/// were cleared.
pub async fn sweep_expired_payloads(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, DbError> {
    // outhey:cross-tenant-ok the retention sweeper runs instance-wide on a
    // system connection; it reads no tenant data, it only nulls one column.
    let affected = sqlx::query(
        "update verification_result set raw_response = null \
          where id in (select id from verification_result \
                        where raw_response is not null and raw_retained_until <= $1 \
                        limit $2)",
    )
    .bind(now)
    .bind(limit.clamp(1, 10_000))
    .execute(conn)
    .await?;
    Ok(affected.rows_affected())
}

/// Record that a hard bounce contradicted an earlier `valid` assertion.
///
/// Only `valid` rows are falsified: a bounce after a `catch_all` or a `risky`
/// confirms what the check already said, and counting those as provider error
/// would make every honest provider look worse than a confident wrong one.
/// `days_to_falsification` is generated by the database from the interval, so a
/// February assertion that bounces in August is reported as list decay rather
/// than as a bad check.
pub async fn falsify_by_bounce(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    email_sha256: &[u8],
    bounce_id: Uuid,
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update verification_result \
            set falsified_at = $4, falsified_by_bounce_id = $3 \
          where workspace_id = $1 and email_sha256 = $2 \
            and status = 'valid' and falsified_at is null and checked_at <= $4",
    )
    .bind(workspace.as_uuid())
    .bind(email_sha256)
    .bind(bounce_id)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(affected.rows_affected())
}

/// One provider's measured accuracy, from this instance's own data.
///
/// **Never a vendor's published number.** `asserted_valid` is how many `valid`
/// verdicts this provider gave; `falsified` is how many of those a hard bounce
/// later contradicted. A caller that renders a rate must refuse to render one
/// below its own sample floor — a single bounce out of three checks is not a
/// 33% error rate, it is no measurement at all.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderAccuracyRow {
    /// The provider.
    pub provider_id: Uuid,
    /// How many `valid` verdicts it gave in the window.
    pub asserted_valid: i64,
    /// How many of those a bounce contradicted.
    pub falsified: i64,
    /// Median-ish: the smallest day bucket observed, when any were.
    pub min_days_to_falsification: Option<i32>,
}

/// Measured accuracy per provider over a window.
pub async fn provider_accuracy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<ProviderAccuracyRow>, DbError> {
    sqlx::query_as::<_, ProviderAccuracyRow>(
        "select provider_id, \
                count(*) as asserted_valid, \
                count(falsified_at) as falsified, \
                min(days_to_falsification) as min_days_to_falsification \
           from verification_result \
          where workspace_id = $1 and provider_id is not null \
            and status = 'valid' and checked_at >= $2 \
          group by provider_id order by provider_id",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What one address's stored evidence cost, summed.
///
/// Returned with its currency because a workspace can have two providers billing
/// in two currencies and adding those together would be a fabricated number.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SpendByCurrencyRow {
    /// ISO 4217, lowercase. `None` when the cost source was `none` — unit
    /// counts only, no price.
    pub cost_currency: Option<String>,
    /// The summed amount.
    pub amount: Decimal,
    /// How many stored results contributed.
    pub results: i64,
}

/// Verification spend over a window, split by currency.
pub async fn spend_since(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<SpendByCurrencyRow>, DbError> {
    sqlx::query_as::<_, SpendByCurrencyRow>(
        "select cost_currency, coalesce(sum(cost_amount), 0) as amount, count(*) as results \
           from verification_result \
          where workspace_id = $1 and checked_at >= $2 \
          group by cost_currency order by cost_currency nulls last",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_defaults_to_filtering_nothing() {
        let filter = ResultFilter::default();
        assert!(filter.status.is_none());
        assert!(filter.provider_id.is_none());
        assert!(
            !filter.falsified_only,
            "a default listing must show every result, not only the contradicted ones"
        );
    }

    #[test]
    fn the_page_ceiling_is_the_one_the_api_can_ask_for() {
        // `MAX_BULK_LIMIT` in the API is 1000; this clamp is the database's own
        // floor under it, so a caller that bypasses the extractor still cannot
        // ask for the table.
        assert_eq!(MAX_PAGE, 500);
    }
}
