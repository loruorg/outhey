//! The `rate_bucket` policy layer: one upsert per policy, never a
//! read-modify-write.
//!
//! [`crate::counters`] owns the single-window primitive for the *sending*
//! ceilings and a 60-second API window. This module owns the **policy** shape
//! design-api.md §3.1 specifies: a class is limited along several dimensions at
//! once (per IP, per account, per API key, per workspace), the most restrictive
//! one binds, and the response headers describe that one.
//!
//! # Why the SQL is here and not composed from `counters::fixed_window`
//!
//! `counters::fixed_window` hard-codes a 60-second window, and the `auth` class
//! is 15 minutes. Rather than widen a function the send path depends on, this
//! module keeps its own statement of the **same shape** — an
//! `insert … on conflict do update set count = rate_bucket.count + excluded.count
//! returning count`. `the_statement_is_an_upsert_never_a_read_then_write` below
//! fails the build if that ever stops being true. PRODUCT.md records
//! read-modify-write on a counter as a known hazard: `select count; update count
//! = $n` loses increments under exactly the concurrency a rate limiter exists to
//! survive, and a lost increment is a limit that does not limit.
//!
//! # Evaluation order matters, and it is the caller's to get right
//!
//! [`evaluate`] runs policies **in the order given and stops at the first
//! rejection**. [`policies_for`] therefore orders them narrowest first — IP,
//! account, key, workspace. If the broad workspace counter were bumped by a
//! request an IP limit had already refused, one flooding address would exhaust
//! the whole workspace's budget for every legitimate user on it. Stopping early
//! makes that impossible.
//!
//! # No RLS, and no email in the table
//!
//! `rate_bucket` is a registered `rls_exempt_table`: its rows are opaque subject
//! strings, not tenant content, and the limiter must work on requests that have
//! no workspace yet. Because nothing filters reads of it, an account subject is
//! stored as a **truncated SHA-256 of the normalised address**, never the
//! address — a login limiter should not turn into a list of who has accounts.

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::PgExecutor;
use tp_domain::ids::{ApiKeyId, WorkspaceId};

use crate::counters::RateClass;
use crate::error::DbError;

/// The ordinary API window: one minute (design-api.md §3.1).
pub const WINDOW_SECONDS: i64 = 60;

/// The `auth` window: fifteen minutes.
///
/// Long deliberately. A five-attempt-per-quarter-hour account ceiling is a
/// meaningful brute-force cost; the same five per minute is 7,200 guesses a day.
pub const AUTH_WINDOW_SECONDS: i64 = 900;

/// The column's own ceiling (`check (length(subject_key) between 1 and 200)`).
const MAX_SUBJECT_KEY: usize = 200;

/// Which identity a policy counts against.
///
/// Rendered into the `scope` extension member of the `rate_limited` problem
/// document, which design-api.md §3.2 permits on that one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    /// The calling address. The only dimension available before authentication.
    Ip,
    /// A named account, for the `auth` class. Keyed by digest, never by address.
    Account,
    /// One API key.
    ApiKey,
    /// The whole workspace, across every key and session in it.
    Workspace,
    /// A tracking host, for the open/click endpoints.
    Host,
}

impl Dimension {
    /// The value used in the problem document and the metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Account => "account",
            Self::ApiKey => "key",
            Self::Workspace => "workspace",
            Self::Host => "host",
        }
    }
}

/// One limit to enforce: a subject, a class, a ceiling and a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The name that appears in `RateLimit-Policy`, e.g. `read` or `read-key`.
    pub name: String,
    /// Which identity this counts against.
    pub dimension: Dimension,
    /// The `rate_bucket.subject_key` value.
    pub subject_key: String,
    /// The class, which is also the `rate_bucket.class` value.
    pub class: RateClass,
    /// Requests permitted per window. **`0` means unlimited** — a self-hosted
    /// instance may switch any class off, and that must not cost an upsert.
    pub limit: u32,
    /// Window width in seconds.
    pub window_seconds: i64,
}

impl Policy {
    /// A policy with the ordinary one-minute window.
    #[must_use]
    pub fn per_minute(
        name: impl Into<String>,
        dimension: Dimension,
        subject_key: String,
        class: RateClass,
        limit: u32,
    ) -> Self {
        Self {
            name: name.into(),
            dimension,
            subject_key,
            class,
            limit,
            window_seconds: WINDOW_SECONDS,
        }
    }
}

/// What one policy answered, and everything its headers need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    /// The policy name, for `RateLimit-Policy`.
    pub name: String,
    /// Which identity bound it.
    pub dimension: Dimension,
    /// May the request proceed under this policy?
    pub allowed: bool,
    /// The ceiling in force. `0` means unlimited.
    pub limit: u32,
    /// Requests left in this window. Never negative.
    pub remaining: u32,
    /// The window width, for `RateLimit-Policy`'s `w` parameter.
    pub window_seconds: i64,
    /// When the window rolls over.
    pub reset_at: DateTime<Utc>,
    /// Whole seconds until then. At least 1 — a `Retry-After: 0` invites an
    /// immediate retry, which is the thing being prevented.
    pub retry_after_seconds: u64,
}

impl PolicyDecision {
    /// `true` when this policy places no ceiling at all.
    #[must_use]
    pub const fn is_unlimited(&self) -> bool {
        self.limit == 0
    }
}

/// The outcome of evaluating a class's whole policy set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Every policy that was evaluated, in evaluation order. Short of a
    /// rejection this is all of them; on a rejection it ends at the one that
    /// refused, because nothing after it was counted.
    pub evaluated: Vec<PolicyDecision>,
    /// The policy the headers describe: the refusing one, or failing that the
    /// one closest to exhaustion.
    pub binding: Option<PolicyDecision>,
}

impl Outcome {
    /// May the request proceed?
    #[must_use]
    pub fn allowed(&self) -> bool {
        self.evaluated.iter().all(|decision| decision.allowed)
    }

    /// An outcome for a class with nothing to enforce.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            evaluated: Vec::new(),
            binding: None,
        }
    }
}

/// One indexed upsert; returns the post-increment count.
///
/// The same shape as `counters::FIXED_WINDOW_SQL`, with the window width a
/// parameter of the caller rather than a constant.
const UPSERT_SQL: &str = r"
insert into rate_bucket (subject_key, class, window_start, count)
values ($1, $2, $3, $4)
on conflict (subject_key, class, window_start) do update
   set count = rate_bucket.count + excluded.count
returning count
";

/// Truncate an instant to the start of its window.
///
/// Computed here rather than with `date_trunc` so the same value serves the
/// `RateLimit-Reset` header without a second query.
#[must_use]
pub fn window_start(now: DateTime<Utc>, window_seconds: i64) -> DateTime<Utc> {
    let width = window_seconds.max(1);
    let seconds = now.timestamp();
    let offset = seconds.rem_euclid(width);
    DateTime::from_timestamp(seconds.saturating_sub(offset), 0).unwrap_or(now)
}

/// Count one request against one policy.
///
/// A `limit` of `0` short-circuits without touching the database.
///
/// # Errors
///
/// Any database failure. **The caller decides what a failure means**: the right
/// answer differs by class, and this function will not choose fail-open or
/// fail-closed on the caller's behalf.
pub async fn count<'e, E>(
    executor: E,
    policy: &Policy,
    now: DateTime<Utc>,
    cost: i32,
) -> Result<PolicyDecision, DbError>
where
    E: PgExecutor<'e>,
{
    let width = policy.window_seconds.max(1);
    let start = window_start(now, width);
    let reset_at = start + Duration::seconds(width);
    let retry_after_seconds = seconds_until(now, reset_at);

    if policy.limit == 0 {
        return Ok(PolicyDecision {
            name: policy.name.clone(),
            dimension: policy.dimension,
            allowed: true,
            limit: 0,
            remaining: u32::MAX,
            window_seconds: width,
            reset_at,
            retry_after_seconds,
        });
    }

    let used: i32 = sqlx::query_scalar(UPSERT_SQL)
        .bind(subject_key_for_column(&policy.subject_key))
        .bind(policy.class.as_str())
        .bind(start)
        .bind(cost.max(1))
        .fetch_one(executor)
        .await?;

    let used = u32::try_from(used).unwrap_or(u32::MAX);
    let allowed = used <= policy.limit;
    if !allowed {
        metrics::counter!(
            "outhey_rate_limit_rejected_total",
            "scope" => policy.class.as_str(),
            "dimension" => policy.dimension.as_str(),
        )
        .increment(1);
    }
    Ok(PolicyDecision {
        name: policy.name.clone(),
        dimension: policy.dimension,
        allowed,
        limit: policy.limit,
        remaining: policy.limit.saturating_sub(used),
        window_seconds: width,
        reset_at,
        retry_after_seconds,
    })
}

/// Evaluate a class's policies, narrowest first, stopping at the first refusal.
///
/// # Errors
///
/// The first database failure, unevaluated policies left uncounted.
pub async fn evaluate<'e, E>(
    executor: E,
    policies: &[Policy],
    now: DateTime<Utc>,
) -> Result<Outcome, DbError>
where
    E: PgExecutor<'e> + Copy,
{
    let mut evaluated = Vec::with_capacity(policies.len());
    for policy in policies {
        let decision = count(executor, policy, now, 1).await?;
        let refused = !decision.allowed;
        evaluated.push(decision);
        if refused {
            break;
        }
    }
    let binding = binding_of(&evaluated);
    Ok(Outcome { evaluated, binding })
}

/// The policy the headers describe: the refusing one, else the one closest to
/// exhaustion. An unlimited policy never binds — `RateLimit-Remaining:
/// 4294967295` is not a useful thing to tell a client.
fn binding_of(decisions: &[PolicyDecision]) -> Option<PolicyDecision> {
    if let Some(refused) = decisions.iter().find(|decision| !decision.allowed) {
        return Some(refused.clone());
    }
    decisions
        .iter()
        .filter(|decision| !decision.is_unlimited())
        .min_by_key(|decision| decision.remaining)
        .cloned()
}

/// Forget a subject's counters for a class.
///
/// design-api.md §3.1: on the `auth` class, "failures counted; successes reset
/// the account counter". Without this a user who mistypes a password four times
/// and then succeeds stays one attempt from a lockout for the rest of the
/// window.
///
/// Runs across the partitions of the class, which is affordable because it runs
/// once per successful login and never on a hot path.
///
/// # Errors
///
/// Any database failure.
pub async fn reset<'e, E>(executor: E, subject_key: &str, class: RateClass) -> Result<u64, DbError>
where
    E: PgExecutor<'e>,
{
    let result = sqlx::query("delete from rate_bucket where subject_key = $1 and class = $2")
        .bind(subject_key_for_column(subject_key))
        .bind(class.as_str())
        .execute(executor)
        .await?;
    Ok(result.rows_affected())
}

/// Read a subject's current count without incrementing it.
///
/// For the operator-facing "why am I being limited" surfaces only. **Never call
/// this before a write**: the pair would be the read-modify-write this module
/// exists to avoid.
///
/// # Errors
///
/// Any database failure.
pub async fn peek<'e, E>(
    executor: E,
    subject_key: &str,
    class: RateClass,
    now: DateTime<Utc>,
    window_seconds: i64,
) -> Result<i32, DbError>
where
    E: PgExecutor<'e>,
{
    let used: Option<i32> = sqlx::query_scalar(
        "select count from rate_bucket
          where subject_key = $1 and class = $2 and window_start = $3",
    )
    .bind(subject_key_for_column(subject_key))
    .bind(class.as_str())
    .bind(window_start(now, window_seconds.max(1)))
    .fetch_optional(executor)
    .await?;
    Ok(used.unwrap_or(0))
}

// ── Subject keys ────────────────────────────────────────────────────────────

/// `ip:<addr>` — the subject for an address-keyed policy.
#[must_use]
pub fn ip_subject(addr: std::net::IpAddr) -> String {
    format!("ip:{addr}")
}

/// `ws:<uuid>` — the subject for a workspace-keyed policy.
#[must_use]
pub fn workspace_subject(workspace_id: WorkspaceId) -> String {
    format!("ws:{}", workspace_id.as_uuid())
}

/// `key:<uuid>` — the subject for an API-key-keyed policy.
#[must_use]
pub fn api_key_subject(key_id: ApiKeyId) -> String {
    format!("key:{}", key_id.as_uuid())
}

/// `acct:<digest>` — the subject for an account-keyed `auth` policy.
///
/// The address is normalised (trimmed, lowercased) so `Alice@Example.com` and
/// `alice@example.com ` share one counter — otherwise the ceiling is per
/// spelling, and there are unlimited spellings. It is then hashed, because this
/// table has no row-level security and a login limiter must not double as a
/// directory of who holds an account here.
#[must_use]
pub fn account_subject(identifier: &str) -> String {
    use std::fmt::Write as _;

    let digest = Sha256::digest(identifier.trim().to_lowercase().as_bytes());
    let mut subject = String::from("acct:");
    for byte in digest.iter().take(16) {
        // Writing into a `String` cannot fail; the result is discarded rather
        // than unwrapped so this stays inside the workspace's lint table.
        let _ = write!(subject, "{byte:02x}");
    }
    subject
}

/// `host:<name>` — the subject for the per-tracking-host policy.
#[must_use]
pub fn host_subject(host: &str) -> String {
    format!("host:{}", host.trim().to_lowercase())
}

/// Keep a subject inside the column's 200-character check.
///
/// Every constructor above is well under it; a caller-supplied host is the one
/// that could not be. Truncating merges a few pathological hosts into one
/// bucket, which is a limit that is slightly too strict — the safe direction.
fn subject_key_for_column(subject_key: &str) -> String {
    if subject_key.chars().count() <= MAX_SUBJECT_KEY {
        return subject_key.to_owned();
    }
    subject_key.chars().take(MAX_SUBJECT_KEY).collect()
}

/// Whole seconds from `now` to `then`, never zero.
fn seconds_until(now: DateTime<Utc>, then: DateTime<Utc>) -> u64 {
    let seconds = (then - now).num_seconds();
    u64::try_from(seconds).unwrap_or(0).max(1)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    #[test]
    fn the_statement_is_an_upsert_never_a_read_then_write() {
        // PRODUCT.md names read-modify-write on a counter as a hazard. If this
        // ever becomes `select count` then `update count = $n`, the limiter
        // starts losing increments under exactly the load it exists for.
        assert!(UPSERT_SQL.contains("on conflict (subject_key, class, window_start) do update"));
        assert!(UPSERT_SQL.contains("set count = rate_bucket.count + excluded.count"));
        assert!(UPSERT_SQL.contains("returning count"));
        assert!(
            !UPSERT_SQL.contains("select"),
            "the count must be written by the statement that read it"
        );
    }

    #[test]
    fn windows_are_aligned_so_two_processes_agree_on_the_same_row() {
        let start = window_start(at("2026-08-05T14:32:11.482Z"), 60);
        assert_eq!(start, at("2026-08-05T14:32:00Z"));
        // Fifteen-minute auth windows land on the quarter hour.
        let auth = window_start(at("2026-08-05T14:32:11.482Z"), AUTH_WINDOW_SECONDS);
        assert_eq!(auth, at("2026-08-05T14:30:00Z"));
    }

    #[test]
    fn a_zero_width_window_cannot_divide_by_zero() {
        let now = at("2026-08-05T14:32:11Z");
        assert_eq!(window_start(now, 0), at("2026-08-05T14:32:11Z"));
    }

    #[test]
    fn an_account_subject_carries_no_address() {
        let subject = account_subject("Alice@Example.com");
        assert!(subject.starts_with("acct:"));
        assert!(!subject.contains("alice"));
        assert!(!subject.contains('@'));
        // 16 bytes of digest, hex.
        assert_eq!(subject.len(), "acct:".len() + 32);
    }

    #[test]
    fn address_spelling_does_not_create_a_second_allowance() {
        assert_eq!(
            account_subject("  ALICE@example.com "),
            account_subject("alice@example.com")
        );
    }

    #[test]
    fn subjects_are_namespaced_so_an_ip_can_never_collide_with_a_workspace() {
        let ip = ip_subject("203.0.113.7".parse().expect("valid address"));
        let ws = workspace_subject(WorkspaceId::from_uuid(uuid::Uuid::nil()));
        let key = api_key_subject(ApiKeyId::from_uuid(uuid::Uuid::nil()));
        assert!(ip.starts_with("ip:"));
        assert!(ws.starts_with("ws:"));
        assert!(key.starts_with("key:"));
        assert_ne!(ws, key, "two namespaces, one uuid, must be two buckets");
    }

    #[test]
    fn an_over_long_subject_is_truncated_to_what_the_column_accepts() {
        let long = host_subject(&"a".repeat(500));
        let stored = subject_key_for_column(&long);
        assert_eq!(stored.chars().count(), MAX_SUBJECT_KEY);
        // A short one is passed through byte-exact.
        assert_eq!(subject_key_for_column("ip:198.51.100.4"), "ip:198.51.100.4");
    }

    #[test]
    fn the_refusing_policy_is_the_one_the_headers_describe() {
        let decisions = vec![
            decision("read", Dimension::Workspace, true, 1200, 900),
            decision("read-ip", Dimension::Ip, false, 600, 0),
        ];
        let binding = binding_of(&decisions).expect("one binds");
        assert_eq!(binding.name, "read-ip");
        assert_eq!(binding.dimension, Dimension::Ip);
    }

    #[test]
    fn with_nothing_refused_the_closest_to_exhaustion_binds() {
        let decisions = vec![
            decision("read", Dimension::Workspace, true, 1200, 900),
            decision("read-key", Dimension::ApiKey, true, 600, 12),
        ];
        let binding = binding_of(&decisions).expect("one binds");
        assert_eq!(binding.name, "read-key");
        assert_eq!(binding.remaining, 12);
    }

    #[test]
    fn an_unlimited_policy_never_binds_the_headers() {
        let decisions = vec![
            decision("read", Dimension::Workspace, true, 0, u32::MAX),
            decision("read-ip", Dimension::Ip, true, 600, 599),
        ];
        let binding = binding_of(&decisions).expect("the limited one binds");
        assert_eq!(binding.name, "read-ip");

        assert!(
            binding_of(&[decision("read", Dimension::Workspace, true, 0, u32::MAX)]).is_none(),
            "a class with no ceiling has no policy to describe"
        );
    }

    #[test]
    fn an_outcome_is_refused_when_any_policy_refused() {
        let outcome = Outcome {
            evaluated: vec![
                decision("read", Dimension::Workspace, true, 1200, 900),
                decision("read-ip", Dimension::Ip, false, 600, 0),
            ],
            binding: None,
        };
        assert!(!outcome.allowed());
        assert!(Outcome::unlimited().allowed());
    }

    #[test]
    fn retry_after_is_never_zero() {
        // A `Retry-After: 0` invites the immediate retry the 429 exists to stop.
        let now = at("2026-08-05T14:32:59.999Z");
        let reset = at("2026-08-05T14:33:00Z");
        assert_eq!(seconds_until(now, reset), 1);
        assert_eq!(seconds_until(now, at("2026-08-05T14:00:00Z")), 1);
    }

    #[test]
    fn the_auth_window_is_the_fifteen_minutes_the_spec_states() {
        assert_eq!(AUTH_WINDOW_SECONDS, 900);
        assert_eq!(WINDOW_SECONDS, 60);
    }

    fn decision(
        name: &str,
        dimension: Dimension,
        allowed: bool,
        limit: u32,
        remaining: u32,
    ) -> PolicyDecision {
        PolicyDecision {
            name: name.to_owned(),
            dimension,
            allowed,
            limit,
            remaining,
            window_seconds: 60,
            reset_at: at("2026-08-05T14:33:00Z"),
            retry_after_seconds: 37,
        }
    }
}
