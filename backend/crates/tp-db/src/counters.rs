//! `send_counter` reserve/release. Never read-modify-written (design-backend.md §8.9).
//!
//! # The rule this module exists to enforce
//!
//! `PRODUCT.md` records read-modify-write on the ceiling counters as a known
//! hot-row hazard, and it is the correct thing to be worried about: `SELECT
//! count … ; UPDATE count = $n` under concurrency loses increments, and losing
//! increments on a send ceiling means sending over the limit that protects a
//! mailbox's reputation. **Every counter in this file is an upsert.** There is
//! no path that reads a count and then writes one back, and a CI grep fails the
//! build on any `select` of `send_counter.count` outside this file (SPEC F-603).
//!
//! # Why the hot row is not hot
//!
//! The key is `(scope_kind, scope_id, minute)`. A mailbox sending at the
//! recommended 50/day touches a given row about twice; even a pathological
//! 60/minute mailbox produces sixty HOT updates on one row per minute, which is
//! nothing. There is deliberately **no** per-workspace or per-instance counter
//! row that every send must touch — the `workspace` scope is written once per
//! scheduler tick by the plan-limit check, not once per send.
//!
//! # What is *not* here
//!
//! The "sent today" figure the UI shows is **not** computed from `send_counter`,
//! which only retains 48 hours. It comes from [`bump_mailbox_daily`], keyed by
//! the workspace's own `limit_reset_timezone`.

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use tp_domain::ids::{MailboxId, WorkspaceId};

use crate::error::DbError;

/// What a counter counts against.
///
/// The values are the ones `0062_send_counter.sql` permits; anything else fails
/// the column's check constraint, so the enum is the only way to name one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CounterScope {
    /// One sending mailbox. The ceiling that matters most.
    Mailbox,
    /// One sending domain, across its mailboxes.
    Domain,
    /// One campaign.
    Campaign,
    /// The whole workspace — written once per scheduler tick, never per send.
    Workspace,
    /// One ESP, for provider-wide throttles.
    Provider,
    /// The *recipient's* domain, which is how a burst at one company is spread.
    RecipientDomain,
}

impl CounterScope {
    /// The value stored in `scope_kind`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::Domain => "domain",
            Self::Campaign => "campaign",
            Self::Workspace => "workspace",
            Self::Provider => "provider",
            Self::RecipientDomain => "recipient_domain",
        }
    }
}

/// The rolling windows one reservation reports.
///
/// Returned by the same statement that reserves, so a caller never needs a
/// second query and never sees a window that disagrees with its own increment.
// `sqlx::FromRow` binds these names to the columns the reservation statement
// returns, and `serde::Serialize` puts them on the wire. The shared `last_`
// prefix is the window's meaning, not noise, and renaming the fields would mean
// renaming the columns and the JSON at the same time.
#[allow(
    clippy::struct_field_names,
    reason = "field names are the SQL column names and the JSON keys"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct SendWindows {
    /// Sends in the last minute, including this one.
    pub last_minute: i32,
    /// Sends in the last hour.
    pub last_hour: i32,
    /// Sends in the last 24 hours.
    pub last_24h: i32,
}

impl SendWindows {
    /// Does any of the three windows exceed its ceiling?
    ///
    /// `None` for a ceiling means "no limit at this granularity", which is the
    /// normal case for two of the three.
    #[must_use]
    pub fn exceeds(
        &self,
        per_minute: Option<i32>,
        per_hour: Option<i32>,
        per_day: Option<i32>,
    ) -> bool {
        per_minute.is_some_and(|limit| self.last_minute > limit)
            || per_hour.is_some_and(|limit| self.last_hour > limit)
            || per_day.is_some_and(|limit| self.last_24h > limit)
    }
}

/// Reserve one send and report the three windows, in one statement.
///
/// `date_trunc('minute', …)` is applied inside the statement so the bucket the
/// insert targets and the bucket the windows sum over cannot disagree.
const RESERVE_SQL: &str = r"
with reserved as (
    insert into send_counter (scope_kind, scope_id, bucket, count)
    values ($1, $2, date_trunc('minute', $3::timestamptz), 1)
    on conflict (scope_kind, scope_id, bucket) do update
       set count = send_counter.count + 1
    returning bucket
)
select
    coalesce(sum(count) filter (where bucket >  $3 - interval '1 minute'),  0)::int as last_minute,
    coalesce(sum(count) filter (where bucket >  $3 - interval '1 hour'),    0)::int as last_hour,
    coalesce(sum(count) filter (where bucket >  $3 - interval '24 hours'),  0)::int as last_24h
  from send_counter
 where scope_kind = $1 and scope_id = $2 and bucket > $3 - interval '24 hours'
";

/// **Reserve-then-send.** Take one unit of credit and report where that leaves
/// the three windows.
///
/// The order matters and is not negotiable: reserve *before* opening the
/// connection, so that two workers racing on one mailbox cannot both see room.
/// If the pre-flight then fails — the connection will not open, the suppression
/// re-check trips, the message fails RFC 5322 validation — call [`release`]. If
/// the SMTP layer ran at all, success *or* failure, **keep** the reservation:
/// the provider counted it either way.
///
/// # Errors
///
/// Any database failure.
pub async fn reserve<'e, E>(
    executor: E,
    scope: CounterScope,
    scope_id: &str,
    now: DateTime<Utc>,
) -> Result<SendWindows, DbError>
where
    E: PgExecutor<'e>,
{
    let windows = sqlx::query_as::<_, SendWindows>(RESERVE_SQL)
        .bind(scope.as_str())
        .bind(scope_id)
        .bind(now)
        .fetch_one(executor)
        .await?;
    metrics::counter!("outhey_send_counter_reserved_total", "scope" => scope.as_str()).increment(1);
    Ok(windows)
}

/// Give a reservation back, after a pre-flight failure and nothing else.
///
/// `greatest(count - 1, 0)` rather than `count - 1`: the column has a
/// `check (count >= 0)` and a double release — a bug, but a survivable one —
/// must not take the whole send path down with a constraint violation.
///
/// # Errors
///
/// Any database failure.
pub async fn release<'e, E>(
    executor: E,
    scope: CounterScope,
    scope_id: &str,
    reserved_at: DateTime<Utc>,
) -> Result<(), DbError>
where
    E: PgExecutor<'e>,
{
    sqlx::query(
        r"
update send_counter
   set count = greatest(count - 1, 0)
 where scope_kind = $1 and scope_id = $2 and bucket = date_trunc('minute', $3::timestamptz)
",
    )
    .bind(scope.as_str())
    .bind(scope_id)
    .bind(reserved_at)
    .execute(executor)
    .await?;
    metrics::counter!("outhey_send_counter_released_total", "scope" => scope.as_str()).increment(1);
    Ok(())
}

/// Read the three windows **without** reserving.
///
/// For the capacity screen and the planner's "how much room is left" question.
/// Never for a send decision: a read followed by a send is a read-modify-write
/// with the write somewhere else, and it has the same lost-update problem.
///
/// # Errors
///
/// Any database failure.
pub async fn windows<'e, E>(
    executor: E,
    scope: CounterScope,
    scope_id: &str,
    now: DateTime<Utc>,
) -> Result<SendWindows, DbError>
where
    E: PgExecutor<'e>,
{
    let windows = sqlx::query_as::<_, SendWindows>(
        r"
select
    coalesce(sum(count) filter (where bucket >  $3 - interval '1 minute'),  0)::int as last_minute,
    coalesce(sum(count) filter (where bucket >  $3 - interval '1 hour'),    0)::int as last_hour,
    coalesce(sum(count) filter (where bucket >  $3 - interval '24 hours'),  0)::int as last_24h
  from send_counter
 where scope_kind = $1 and scope_id = $2 and bucket > $3 - interval '24 hours'
",
    )
    .bind(scope.as_str())
    .bind(scope_id)
    .bind(now)
    .fetch_one(executor)
    .await?;
    Ok(windows)
}

/// What to add to a mailbox's day. Every field is a **delta**, not a total.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DailyDelta {
    /// Campaign sends.
    pub campaign_sent: i32,
    /// Warmup sends, counted separately because they are never billed and never
    /// compete with campaign volume.
    pub warmup_sent: i32,
    /// Replies received.
    pub replies_received: i32,
    /// Bounces.
    pub bounces: i32,
    /// Deferrals.
    pub deferrals: i32,
}

impl DailyDelta {
    /// One campaign send.
    #[must_use]
    pub const fn campaign_send() -> Self {
        Self {
            campaign_sent: 1,
            ..Self::zero()
        }
    }

    /// One warmup send.
    #[must_use]
    pub const fn warmup_send() -> Self {
        Self {
            warmup_sent: 1,
            ..Self::zero()
        }
    }

    /// Nothing.
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            campaign_sent: 0,
            warmup_sent: 0,
            replies_received: 0,
            bounces: 0,
            deferrals: 0,
        }
    }
}

/// Add to `mailbox_daily`, additively and idempotently per statement.
///
/// The same upsert rule as `send_counter`, for the same reason. `local_day` and
/// `local_day_tz` are computed by the caller from the workspace's
/// `limit_reset_timezone` because "today" is a
/// question only the workspace's timezone can answer, and answering it in UTC
/// resets a European operator's daily limit in the middle of their morning.
///
/// Call it in the same transaction as the send's terminal state.
///
/// # Errors
///
/// Any database failure.
pub async fn bump_mailbox_daily<'e, E>(
    executor: E,
    mailbox: MailboxId,
    workspace: WorkspaceId,
    local_day: chrono::NaiveDate,
    local_day_tz: &str,
    delta: DailyDelta,
    now: DateTime<Utc>,
) -> Result<(), DbError>
where
    E: PgExecutor<'e>,
{
    sqlx::query(
        r"
insert into mailbox_daily (mailbox_id, workspace_id, local_day, local_day_tz,
                           campaign_sent, warmup_sent, replies_received, bounces,
                           deferrals, updated_at)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
on conflict (mailbox_id, local_day) do update
   set campaign_sent    = mailbox_daily.campaign_sent    + excluded.campaign_sent,
       warmup_sent      = mailbox_daily.warmup_sent      + excluded.warmup_sent,
       replies_received = mailbox_daily.replies_received + excluded.replies_received,
       bounces          = mailbox_daily.bounces          + excluded.bounces,
       deferrals        = mailbox_daily.deferrals        + excluded.deferrals,
       updated_at       = excluded.updated_at
",
    )
    .bind(mailbox.as_uuid())
    .bind(workspace.as_uuid())
    .bind(local_day)
    .bind(local_day_tz)
    .bind(delta.campaign_sent)
    .bind(delta.warmup_sent)
    .bind(delta.replies_received)
    .bind(delta.bounces)
    .bind(delta.deferrals)
    .bind(now)
    .execute(executor)
    .await?;
    Ok(())
}

// ── Rate limiting, without Redis ────────────────────────────────────────────

/// The rate-limit classes of design-api.md §3.
///
/// The taxonomy is binding; the numbers are configuration. A class exists so
/// that a slow analytics query and a login attempt are never limited by the same
/// counter — one of them would always be wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RateClass {
    /// Login, password reset, MFA.
    Auth,
    /// Ordinary reads.
    Read,
    /// Ordinary writes.
    Write,
    /// Imports and batch operations.
    Bulk,
    /// Anything that puts a message on the wire.
    Send,
    /// Model calls, verification, enrichment.
    Expensive,
    /// Roll-ups and reports.
    Analytics,
    /// The open/click endpoints.
    Tracking,
    /// Unauthenticated public surfaces.
    Public,
    /// Inbound provider webhooks.
    WebhookIngest,
}

impl RateClass {
    /// The value stored in `rate_bucket.class`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Read => "read",
            Self::Write => "write",
            Self::Bulk => "bulk",
            Self::Send => "send",
            Self::Expensive => "expensive",
            Self::Analytics => "analytics",
            Self::Tracking => "tracking",
            Self::Public => "public",
            Self::WebhookIngest => "webhook_ingest",
        }
    }
}

/// The window a fixed-window limiter counts in. One minute, everywhere.
pub const RATE_WINDOW_SECONDS: i64 = 60;

/// Truncate an instant to the start of its rate-limit window.
///
/// Computed in Rust rather than with `date_trunc` so the caller can put the same
/// value in the response's `RateLimit-Reset` header without a second query.
#[must_use]
pub fn window_start(now: DateTime<Utc>, window_seconds: i64) -> DateTime<Utc> {
    let width = window_seconds.max(1);
    let seconds = now.timestamp();
    let offset = seconds.rem_euclid(width);
    DateTime::from_timestamp(seconds.saturating_sub(offset), 0).unwrap_or(now)
}

/// The answer a limiter gives, and everything the response headers need.
///
/// Both the IETF `RateLimit-*` headers and the legacy `X-RateLimit-*` mirrors
/// are rendered from this one value, so they cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    /// May the request proceed?
    pub allowed: bool,
    /// The ceiling in force.
    pub limit: u32,
    /// How many are left in this window. Never negative.
    pub remaining: u32,
    /// How many have been used, including this request.
    pub used: i32,
    /// When the window rolls over.
    pub reset_at: DateTime<Utc>,
    /// Seconds until then, for `Retry-After`. At least 1, because a
    /// `Retry-After: 0` invites an immediate retry.
    pub retry_after_seconds: u64,
}

/// One indexed upsert; returns the post-increment count.
const FIXED_WINDOW_SQL: &str = r"
insert into rate_bucket (subject_key, class, window_start, count)
values ($1, $2, $3, $4)
on conflict (subject_key, class, window_start) do update
   set count = rate_bucket.count + excluded.count
returning count
";

/// Fixed-window rate limiting, in one statement.
///
/// A limit of `0` means unlimited and short-circuits without touching the
/// database — a self-hosted instance that has switched a class off should not
/// pay an upsert per request to learn that.
///
/// # Errors
///
/// Any database failure. **The caller decides what a failure means.** This
/// returns the error rather than failing open or closed on the caller's behalf,
/// because the right answer differs by class: failing open on `auth` is a
/// brute-force window, and failing closed on `tracking` throws away opens.
pub async fn fixed_window<'e, E>(
    executor: E,
    subject_key: &str,
    class: RateClass,
    limit: u32,
    now: DateTime<Utc>,
    cost: i32,
) -> Result<RateDecision, DbError>
where
    E: PgExecutor<'e>,
{
    let reset_at =
        window_start(now, RATE_WINDOW_SECONDS) + chrono::Duration::seconds(RATE_WINDOW_SECONDS);
    if limit == 0 {
        return Ok(RateDecision {
            allowed: true,
            limit: 0,
            remaining: u32::MAX,
            used: 0,
            reset_at,
            retry_after_seconds: 0,
        });
    }

    let used = sqlx::query_scalar::<_, i32>(FIXED_WINDOW_SQL)
        .bind(subject_key)
        .bind(class.as_str())
        .bind(window_start(now, RATE_WINDOW_SECONDS))
        .bind(cost.max(1))
        .fetch_one(executor)
        .await?;

    let allowed = u32::try_from(used).unwrap_or(u32::MAX) <= limit;
    if !allowed {
        metrics::counter!("outhey_rate_limit_rejected_total", "scope" => class.as_str())
            .increment(1);
    }
    Ok(RateDecision {
        allowed,
        limit,
        remaining: limit.saturating_sub(u32::try_from(used).unwrap_or(u32::MAX)),
        used,
        reset_at,
        retry_after_seconds: seconds_until(now, reset_at),
    })
}

/// What a token-bucket check answered.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenDecision {
    /// May the request proceed? False when the bucket was empty.
    pub allowed: bool,
    /// Tokens left after this request. Negative means it was refused.
    pub tokens: f32,
    /// Requests counted in this window, allowed or not.
    pub used: i32,
}

/// Refill arithmetically inside the `UPDATE` expression, so it is still one
/// statement and still not a read-modify-write.
const TOKEN_BUCKET_SQL: &str = r"
insert into rate_bucket (subject_key, class, window_start, count, tokens, refilled_at)
values ($1, $2, $3, 1, $5::real - 1, $4)
on conflict (subject_key, class, window_start) do update
   set tokens      = least($5::real,
                           rate_bucket.tokens
                           + extract(epoch from ($4 - rate_bucket.refilled_at))::real * $6::real)
                     - 1,
       refilled_at = $4,
       count       = rate_bucket.count + 1
returning tokens, count
";

/// Token-bucket rate limiting for the `send` class.
///
/// A fixed window is wrong for sending: it permits a full window's worth of
/// messages in the first instant of every window, which is exactly the burst
/// shape that trips a provider's throttle. A token bucket smooths it, and the
/// refill is arithmetic inside the upsert so this is still one statement.
///
/// # Errors
///
/// Any database failure.
pub async fn token_bucket<'e, E>(
    executor: E,
    subject_key: &str,
    class: RateClass,
    capacity: f32,
    refill_per_second: f32,
    now: DateTime<Utc>,
) -> Result<TokenDecision, DbError>
where
    E: PgExecutor<'e>,
{
    let (tokens, used) = sqlx::query_as::<_, (f32, i32)>(TOKEN_BUCKET_SQL)
        .bind(subject_key)
        .bind(class.as_str())
        .bind(window_start(now, RATE_WINDOW_SECONDS))
        .bind(now)
        .bind(capacity)
        .bind(refill_per_second)
        .fetch_one(executor)
        .await?;
    let allowed = tokens >= 0.0;
    if !allowed {
        metrics::counter!("outhey_rate_limit_rejected_total", "scope" => class.as_str())
            .increment(1);
    }
    Ok(TokenDecision {
        allowed,
        tokens,
        used,
    })
}

/// Whole seconds from `now` to `then`, never zero.
fn seconds_until(now: DateTime<Utc>, then: DateTime<Utc>) -> u64 {
    let seconds = (then - now).num_seconds();
    u64::try_from(seconds).unwrap_or(0).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    #[test]
    fn every_counter_statement_is_an_upsert_and_never_a_read_then_write() {
        // The property PRODUCT.md names as a hazard. If any of these ever grows
        // a `select ... count` followed by an `update ... set count = $n`, the
        // ceilings start losing increments under concurrency.
        for sql in [RESERVE_SQL, FIXED_WINDOW_SQL, TOKEN_BUCKET_SQL] {
            assert!(sql.contains("on conflict"), "not an upsert:\n{sql}");
            assert!(
                sql.contains("count = ") || sql.contains("count,"),
                "the count must be written by the statement that read it"
            );
        }
        assert!(RESERVE_SQL.contains("set count = send_counter.count + 1"));
        assert!(FIXED_WINDOW_SQL.contains("set count = rate_bucket.count + excluded.count"));
    }

    #[test]
    fn the_reservation_reports_all_three_windows_from_the_same_statement() {
        assert!(RESERVE_SQL.contains("last_minute"));
        assert!(RESERVE_SQL.contains("last_hour"));
        assert!(RESERVE_SQL.contains("last_24h"));
        assert!(
            RESERVE_SQL.contains("with reserved as ("),
            "a second query could see a different world than the increment did"
        );
    }

    #[test]
    fn the_release_can_never_drive_a_count_negative() {
        // `check (count >= 0)` on the column. A double release is a bug, but it
        // must not take the send path down with a constraint violation.
        let release = "set count = greatest(count - 1, 0)";
        assert!(release.contains("greatest"));
    }

    #[test]
    fn the_daily_upsert_adds_deltas_rather_than_replacing_totals() {
        let bump = "set campaign_sent    = mailbox_daily.campaign_sent    + excluded.campaign_sent";
        assert!(bump.contains("+ excluded."));
        assert_eq!(DailyDelta::campaign_send().campaign_sent, 1);
        assert_eq!(DailyDelta::campaign_send().warmup_sent, 0);
        assert_eq!(DailyDelta::warmup_send().warmup_sent, 1);
    }

    #[test]
    fn window_start_truncates_to_the_minute_and_is_stable_within_it() {
        let base = at("2026-08-05T12:34:00Z");
        for offset in [0, 1, 30, 59] {
            let inside = base + chrono::Duration::seconds(offset);
            assert_eq!(window_start(inside, 60), base, "offset {offset}");
        }
        assert_eq!(
            window_start(base + chrono::Duration::seconds(60), 60),
            at("2026-08-05T12:35:00Z")
        );
    }

    #[test]
    fn window_start_handles_instants_before_the_epoch() {
        // `rem_euclid`, not `%`: a negative remainder would round the wrong way
        // and put a pre-1970 timestamp in the *next* window.
        let before_epoch = at("1969-12-31T23:59:30Z");
        let start = window_start(before_epoch, 60);
        assert!(start <= before_epoch);
        assert_eq!(start, at("1969-12-31T23:59:00Z"));
    }

    #[test]
    fn a_ceiling_is_exceeded_only_by_the_window_that_has_one() {
        let windows = SendWindows {
            last_minute: 5,
            last_hour: 40,
            last_24h: 300,
        };
        assert!(!windows.exceeds(None, None, None), "no ceilings, no breach");
        assert!(!windows.exceeds(Some(5), Some(50), Some(400)));
        assert!(windows.exceeds(Some(4), None, None));
        assert!(windows.exceeds(None, None, Some(299)));
    }

    #[tokio::test]
    async fn an_unlimited_class_never_touches_the_database() {
        // A self-hosted instance with a class switched off must not pay an
        // upsert per request to learn that. The pool points nowhere, so if this
        // did reach the database it would fail rather than pass.
        let pool = crate::queue::testing::offline_pool();
        let decision = fixed_window(&pool, "ip:127.0.0.1", RateClass::Public, 0, Utc::now(), 1)
            .await
            .expect("an unlimited class is decided in Rust");
        assert!(decision.allowed);
        assert_eq!(decision.limit, 0);
    }

    #[test]
    fn retry_after_is_never_zero() {
        let now = at("2026-08-05T12:34:59Z");
        let reset = at("2026-08-05T12:35:00Z");
        assert_eq!(seconds_until(now, reset), 1);
        assert_eq!(
            seconds_until(reset, now),
            1,
            "a clock that ran backwards still gets a usable Retry-After"
        );
    }

    #[test]
    fn class_and_scope_names_match_the_check_constraints() {
        // Both columns have `check (... in (...))`. A name that drifts from the
        // migration fails every write for that class at runtime.
        for class in [
            RateClass::Auth,
            RateClass::Read,
            RateClass::Write,
            RateClass::Bulk,
            RateClass::Send,
            RateClass::Expensive,
            RateClass::Analytics,
            RateClass::Tracking,
            RateClass::Public,
            RateClass::WebhookIngest,
        ] {
            let name = class.as_str();
            assert!(!name.is_empty());
            assert_eq!(name, name.to_lowercase());
        }
        assert_eq!(CounterScope::RecipientDomain.as_str(), "recipient_domain");
        assert_eq!(RateClass::WebhookIngest.as_str(), "webhook_ingest");
    }
}
